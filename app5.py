import os
import uuid
import secrets
import string
import logging
from io import BytesIO
from urllib.parse import quote

from flask import (
    Flask, request, jsonify, session,
    send_file, send_from_directory
)
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from supabase import create_client

# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

BASE = os.path.dirname(os.path.abspath(__file__))
LIMIT = 1024 ** 3  # 1 GiB per vault
BUCKET = "galaxy-vault"

# These values must be configured in Render > Environment.
URL = os.environ["SUPABASE_URL"]
ANON = os.environ["SUPABASE_ANON_KEY"]
SERVICE = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
FLASK_SECRET = os.environ["FLASK_SECRET_KEY"]

# Use the service-role key only on this server. Never put it in index.html.
db = create_client(URL, SERVICE)

app = Flask(__name__)
app.secret_key = FLASK_SECRET
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(os.getenv("RENDER")),
    MAX_CONTENT_LENGTH=LIMIT + (1024 * 1024)
)

logging.basicConfig(level=logging.INFO)
app.logger.setLevel(logging.INFO)


# ---------------------------------------------------------
# Helpers
# ---------------------------------------------------------

def reply_error(message, status=400):
    return jsonify(success=False, error=message), status


def current_user():
    return session.get("user_id")


def profile_for_code(code):
    result = (
        db.table("vault_profiles")
        .select("id,vault_code,recovery_key_hash")
        .eq("vault_code", code)
        .limit(1)
        .execute()
    )
    return result.data[0] if result.data else None


def clean_folder_name(value):
    value = str(value or "").strip()
    if (not value or len(value) > 40 or value in (".", "..")
            or any(ch in value for ch in "/\\")
            or any(ord(ch) < 32 for ch in value)):
        return None
    return value


def list_files(user_id, folder=""):
    prefix = f"{user_id}/{folder}" if folder else user_id
    result = db.storage.from_(BUCKET).list(prefix)
    files = []
    for item in result or []:
        name = item.get("name", "")
        metadata = item.get("metadata") or {}
        if not name or name.startswith(".") or not metadata:
            continue
        relative_id = f"{folder}/{name}" if folder else name
        files.append({
            "id": relative_id,
            "name": name.split("_", 1)[1] if "_" in name else name,
            "size": int(metadata.get("size") or 0),
            "mime_type": metadata.get("mimetype") or "application/octet-stream",
            "created_at": item.get("created_at") or item.get("updated_at")
        })
    return files


def list_folders(user_id):
    result = db.storage.from_(BUCKET).list(user_id) or []
    folders = []
    for item in result:
        name = item.get("name", "")
        # Supabase represents directory entries without file metadata.
        if name and not name.startswith(".") and not item.get("metadata"):
            folders.append(name)
    return sorted(set(folders), key=str.lower)


def remove_folder_objects(user_id, folder):
    storage = db.storage.from_(BUCKET)
    prefix = f"{user_id}/{folder}"
    while True:
        items = storage.list(prefix, {"limit": 1000, "offset": 0}) or []
        names = [x.get("name") for x in items if x.get("name")]
        if not names:
            break
        storage.remove([f"{prefix}/{name}" for name in names])
        if len(items) < 1000:
            break


def all_user_files(user_id):
    result = list_files(user_id)
    for folder in list_folders(user_id):
        result.extend(list_files(user_id, folder))
    return result


def used_bytes(user_id):
    return sum(file_info["size"] for file_info in all_user_files(user_id))


# ---------------------------------------------------------
# Website
# ---------------------------------------------------------

@app.get("/")
def home():
    return send_from_directory(BASE, "index.html")


# ---------------------------------------------------------
# Session
# ---------------------------------------------------------

@app.get("/api/session")
def check_session():
    user_id = current_user()

    if not user_id:
        return jsonify(authenticated=False)

    try:
        result = (
            db.table("vault_profiles")
            .select("vault_code")
            .eq("id", user_id)
            .limit(1)
            .execute()
        )

        if not result.data:
            session.clear()
            return jsonify(authenticated=False)

        return jsonify(
            authenticated=True,
            vault_code=result.data[0]["vault_code"]
        )

    except Exception:
        app.logger.exception("SESSION CHECK FAILED")
        return reply_error("Could not check your session.", 500)


# ---------------------------------------------------------
# Create Vault / Registration
# ---------------------------------------------------------

@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    requested_code = str(data.get("vault_code", "")).strip().upper()

    if not isinstance(password, str) or len(password) < 8:
        return reply_error("Password must be at least 8 characters.")

    # A custom Vault Code is optional. If omitted, generate a secure one.
    if requested_code and not (
        5 <= len(requested_code) <= 20
        and requested_code.isalnum()
        and requested_code.isascii()
    ):
        return reply_error(
            "Vault Code must contain 5–20 letters or numbers only."
        )

    if requested_code:
        if profile_for_code(requested_code):
            return reply_error(
                "That Vault Code is already taken. Please choose another.",
                409
            )
        codes_to_try = [requested_code]
    else:
        codes_to_try = [
            "".join(
                secrets.choice(string.ascii_uppercase + string.digits)
                for _ in range(12)
            )
            for _ in range(5)
        ]

    for attempt, code in enumerate(codes_to_try, start=1):
        email = code.lower() + "@vault.galaxy.invalid"
        user_id = None

        try:
            app.logger.info(
                "Starting vault creation (attempt %s).", attempt
            )

            created = db.auth.admin.create_user({
                "email": email,
                "password": password,
                "email_confirm": True
            })

            if not created or not created.user:
                raise RuntimeError(
                    "Supabase Auth did not return a created user."
                )

            user_id = created.user.id
            app.logger.info("Supabase Auth user created successfully.")

            recovery_key = secrets.token_urlsafe(24)
            db.table("vault_profiles").insert({
                "id": user_id,
                "vault_code": code,
                "recovery_key_hash": generate_password_hash(recovery_key)
            }).execute()

            app.logger.info("Vault profile row inserted successfully.")
            session.clear()
            session["user_id"] = user_id

            return jsonify(success=True, vault_code=code, recovery_key=recovery_key)

        except Exception:
            app.logger.exception(
                "VAULT CREATION FAILED (attempt %s).", attempt
            )
            if user_id:
                try:
                    db.auth.admin.delete_user(user_id)
                    app.logger.info(
                        "Removed incomplete Auth user after registration failure."
                    )
                except Exception:
                    app.logger.exception(
                        "FAILED TO CLEAN UP INCOMPLETE AUTH USER."
                    )

            if requested_code:
                return reply_error(
                    "Could not create that Vault Code. It may already be taken; please try another.",
                    409
                )

    return reply_error(
        "Could not create a vault. Please try again.",
        500
    )

# ---------------------------------------------------------
# Login
# ---------------------------------------------------------

@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}

    code = str(data.get("vault_code", "")).strip().upper()
    password = data.get("password", "")

    if not code or not isinstance(password, str):
        return reply_error("Enter your Vault Code and password.")

    try:
        profile = profile_for_code(code)

        if not profile:
            return reply_error(
                "Incorrect Vault Code or password.",
                401
            )

        auth_client = create_client(URL, ANON)
        auth_client.auth.sign_in_with_password({
            "email": code.lower() + "@vault.galaxy.invalid",
            "password": password
        })

        session.clear()
        session["user_id"] = profile["id"]

        return jsonify(
            success=True,
            vault_code=code
        )

    except Exception:
        app.logger.exception("LOGIN FAILED")
        return reply_error(
            "Incorrect Vault Code or password.",
            401
        )


# ---------------------------------------------------------
# Security Centre: verify/change password and recovery key
# ---------------------------------------------------------

def verify_vault_password(user_id, password):
    profile = (db.table("vault_profiles").select("vault_code")
               .eq("id", user_id).limit(1).execute())
    if not profile.data:
        return False
    code = profile.data[0]["vault_code"]
    verifier = create_client(URL, ANON)
    verifier.auth.sign_in_with_password({
        "email": code.lower() + "@vault.galaxy.invalid",
        "password": password
    })
    return True


@app.get("/api/security")
def security_status():
    user_id = current_user()
    if not user_id:
        return reply_error("Please log in.", 401)
    try:
        row = (db.table("vault_profiles").select("recovery_key_hash")
               .eq("id", user_id).limit(1).execute())
        if not row.data:
            return reply_error("Vault profile not found.", 404)
        return jsonify(recovery_key_set=bool(row.data[0].get("recovery_key_hash")))
    except Exception:
        app.logger.exception("SECURITY STATUS FAILED")
        return reply_error("Could not load security settings.", 500)


@app.post("/api/verify-password")
def verify_password():
    user_id = current_user()
    if not user_id:
        return reply_error("Please log in.", 401)
    password = (request.get_json(silent=True) or {}).get("password", "")
    if not isinstance(password, str) or not password:
        return reply_error("Enter your current password.")
    try:
        verify_vault_password(user_id, password)
        return jsonify(success=True, message="Password verified successfully.")
    except Exception as exc:
        if "invalid login credentials" in str(exc).lower() or "invalid_credentials" in str(exc).lower():
            return reply_error("Incorrect password.", 401)
        app.logger.exception("PASSWORD VERIFICATION FAILED")
        return reply_error("Could not verify the password.", 500)


@app.post("/api/change-password")
def change_password():
    user_id = current_user()
    if not user_id:
        return reply_error("Please log in.", 401)
    data = request.get_json(silent=True) or {}
    current_password = data.get("current_password", "")
    new_password = data.get("new_password", "")
    if not isinstance(current_password, str) or not current_password:
        return reply_error("Enter your current password.")
    if not isinstance(new_password, str) or len(new_password) < 8:
        return reply_error("New password must be at least 8 characters.")
    try:
        verify_vault_password(user_id, current_password)
        db.auth.admin.update_user_by_id(user_id, {"password": new_password})
        return jsonify(success=True, message="Password changed successfully.")
    except Exception as exc:
        if "invalid login credentials" in str(exc).lower() or "invalid_credentials" in str(exc).lower():
            return reply_error("Your current password is incorrect.", 401)
        app.logger.exception("PASSWORD CHANGE FAILED")
        return reply_error("Could not change the password. Please try again.", 500)


@app.post("/api/recovery-key")
def create_recovery_key():
    user_id = current_user()
    if not user_id:
        return reply_error("Please log in.", 401)
    password = (request.get_json(silent=True) or {}).get("password", "")
    if not isinstance(password, str) or not password:
        return reply_error("Enter your current password to create a recovery key.")
    try:
        verify_vault_password(user_id, password)
        key = secrets.token_urlsafe(24)
        db.table("vault_profiles").update({
            "recovery_key_hash": generate_password_hash(key)
        }).eq("id", user_id).execute()
        return jsonify(success=True, recovery_key=key,
                       message="Save this recovery key now. It will not be shown again.")
    except Exception as exc:
        if "invalid login credentials" in str(exc).lower() or "invalid_credentials" in str(exc).lower():
            return reply_error("Incorrect password.", 401)
        app.logger.exception("RECOVERY KEY GENERATION FAILED")
        return reply_error("Could not create a recovery key.", 500)


@app.post("/api/recover-password")
def recover_password():
    data = request.get_json(silent=True) or {}
    code = str(data.get("vault_code", "")).strip().upper()
    key = data.get("recovery_key", "")
    new_password = data.get("new_password", "")
    if not code or not isinstance(key, str) or not key:
        return reply_error("Enter your Vault Code and Recovery Key.")
    if not isinstance(new_password, str) or len(new_password) < 8:
        return reply_error("New password must be at least 8 characters.")
    try:
        profile = profile_for_code(code)
        stored_hash = profile.get("recovery_key_hash") if profile else None
        if not profile or not stored_hash or not check_password_hash(stored_hash, key):
            return reply_error("Recovery details are incorrect or no recovery key is set.", 401)
        db.auth.admin.update_user_by_id(profile["id"], {"password": new_password})
        return jsonify(success=True, message="Password reset successfully. You can now log in.")
    except Exception:
        app.logger.exception("PASSWORD RECOVERY FAILED")
        return reply_error("Password recovery could not be completed.", 500)


# ---------------------------------------------------------
# Logout
# ---------------------------------------------------------

@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(success=True)


# ---------------------------------------------------------
# List Files
# ---------------------------------------------------------

@app.get("/api/files")
def files():
    user_id = current_user()

    if not user_id:
        return reply_error("Please log in.", 401)

    try:
        folder = request.args.get("folder", "")
        if folder and not clean_folder_name(folder):
            return reply_error("Invalid folder.")
        return jsonify(files=list_files(user_id, folder), folders=list_folders(user_id), current_folder=folder)
    except Exception:
        app.logger.exception("LIST FILES FAILED")
        return reply_error("Could not load your files.", 500)


# ---------------------------------------------------------
# Create / List / Delete Folders (root-level folders)
# ---------------------------------------------------------

@app.get("/api/folders")
def folders():
    user_id = current_user()
    if not user_id:
        return reply_error("Please log in.", 401)
    try:
        return jsonify(folders=list_folders(user_id))
    except Exception:
        app.logger.exception("LIST FOLDERS FAILED")
        return reply_error("Could not load folders.", 500)


@app.post("/api/folders")
def create_folder():
    user_id = current_user()
    if not user_id:
        return reply_error("Please log in.", 401)
    data = request.get_json(silent=True) or {}
    name = clean_folder_name(data.get("name"))
    if not name:
        return reply_error("Folder name must be 1–40 characters and cannot contain slashes.")
    try:
        if name in list_folders(user_id):
            return reply_error("A folder with that name already exists.", 409)
        # A tiny marker object makes an empty folder visible in Supabase Storage.
        db.storage.from_(BUCKET).upload(
            f"{user_id}/{name}/.folderkeep", b"folder",
            {"content-type": "text/plain", "upsert": "false"}
        )
        return jsonify(success=True, folder=name)
    except Exception:
        app.logger.exception("CREATE FOLDER FAILED")
        return reply_error("Could not create folder. Please try another name.", 500)


@app.delete("/api/folders/<folder_name>")
def delete_folder(folder_name):
    user_id = current_user()
    if not user_id:
        return reply_error("Please log in.", 401)
    name = clean_folder_name(folder_name)
    if not name:
        return reply_error("Invalid folder.")
    try:
        if name not in list_folders(user_id):
            return reply_error("Folder not found.", 404)
        remove_folder_objects(user_id, name)
        return jsonify(success=True)
    except Exception:
        app.logger.exception("DELETE FOLDER FAILED")
        return reply_error("Could not delete folder. Please try again.", 500)


# ---------------------------------------------------------
# Storage Usage
# ---------------------------------------------------------

@app.get("/api/storage")
def storage():
    user_id = current_user()

    if not user_id:
        return reply_error("Please log in.", 401)

    try:
        return jsonify(
            used_bytes=used_bytes(user_id),
            limit_bytes=LIMIT
        )
    except Exception:
        app.logger.exception("STORAGE USAGE CHECK FAILED")
        return reply_error("Could not check storage usage.", 500)


# ---------------------------------------------------------
# Upload Files
# ---------------------------------------------------------

@app.post("/api/upload")
def upload():
    user_id = current_user()

    if not user_id:
        return reply_error("Please log in.", 401)

    uploaded_file = request.files.get("file")

    if not uploaded_file or not uploaded_file.filename:
        return reply_error("Choose a file first.")

    original_name = secure_filename(uploaded_file.filename) or "upload"
    content = uploaded_file.read(LIMIT + 1)

    if len(content) > LIMIT:
        return reply_error(
            "This file is larger than the 1 GB vault limit.",
            413
        )

    try:
        if used_bytes(user_id) + len(content) > LIMIT:
            return reply_error(
                "Not enough space. Each vault has a 1 GB limit.",
                413
            )

        object_name = uuid.uuid4().hex + "_" + original_name
        folder = clean_folder_name(request.form.get("folder", "")) if request.form.get("folder") else ""
        if request.form.get("folder") and not folder:
            return reply_error("Invalid destination folder.")
        if folder and folder not in list_folders(user_id):
            return reply_error("Destination folder not found.", 404)
        object_path = f"{user_id}/{folder}/{object_name}" if folder else f"{user_id}/{object_name}"

        db.storage.from_(BUCKET).upload(
            object_path,
            content,
            {
                "content-type": (
                    uploaded_file.mimetype or "application/octet-stream"
                ),
                "upsert": "false"
            }
        )

        return jsonify(success=True)

    except Exception:
        app.logger.exception("FILE UPLOAD FAILED")
        return reply_error("Upload failed. Please try again.", 500)


# ---------------------------------------------------------
# Direct-to-Supabase transfer URLs
# These keep large file bytes away from the Render web server.
# ---------------------------------------------------------

def storage_signed_url(result):
    """Return an absolute Supabase Storage URL across SDK response versions."""
    if isinstance(result, dict):
        value = (result.get("signedURL") or result.get("signedUrl")
                 or result.get("signed_url") or result.get("url"))
    else:
        value = (getattr(result, "signedURL", None)
                 or getattr(result, "signed_url", None)
                 or getattr(result, "url", None))
    if not value:
        raise RuntimeError("Supabase did not return a signed URL.")
    value = str(value)
    if value.startswith("http://") or value.startswith("https://"):
        return value
    if value.startswith("/storage/v1/"):
        return URL.rstrip("/") + value
    if value.startswith("/"):
        return URL.rstrip("/") + "/storage/v1" + value
    return URL.rstrip("/") + "/storage/v1/" + value.lstrip("/")


@app.post("/api/upload-url")
def create_upload_url():
    """Issue a short-lived, single-file upload URL after checking ownership/quota."""
    user_id = current_user()
    if not user_id:
        return reply_error("Please log in.", 401)
    data = request.get_json(silent=True) or {}
    try:
        size = int(data.get("size", -1))
    except (TypeError, ValueError):
        return reply_error("Invalid file size.")
    if size < 0 or size > LIMIT:
        return reply_error("This file is larger than the 1 GB vault limit.", 413)
    original_name = secure_filename(str(data.get("name") or "upload")) or "upload"
    mime_type = str(data.get("mime_type") or "application/octet-stream")[:150]
    folder_value = data.get("folder", "")
    folder = clean_folder_name(folder_value) if folder_value else ""
    if folder_value and not folder:
        return reply_error("Invalid destination folder.")
    try:
        if folder and folder not in list_folders(user_id):
            return reply_error("Destination folder not found.", 404)
        if used_bytes(user_id) + size > LIMIT:
            return reply_error("Not enough space. Each vault has a 1 GB limit.", 413)
        object_name = uuid.uuid4().hex + "_" + original_name
        object_path = f"{user_id}/{folder}/{object_name}" if folder else f"{user_id}/{object_name}"
        result = db.storage.from_(BUCKET).create_signed_upload_url(object_path)
        token = result.get("token") if isinstance(result, dict) else getattr(result, "token", None)
        if not token:
            raise RuntimeError("Supabase did not return an upload token.")
        # Supabase's signed upload REST endpoint accepts a direct PUT with this token.
        upload_url = (f"{URL.rstrip('/')}/storage/v1/object/upload/sign/"
                      f"{BUCKET}/{quote(object_path, safe='/')}?token={quote(str(token), safe='')}")
        return jsonify(success=True, upload_url=upload_url,
                       path=object_path, mime_type=mime_type)
    except Exception:
        app.logger.exception("CREATE SIGNED UPLOAD URL FAILED")
        return reply_error("Could not prepare a direct upload. Please try again.", 500)


@app.get("/api/file-url/<path:file_id>")
def get_file_url(file_id):
    """Return a short-lived signed URL after checking this vault owns the file."""
    user_id = current_user()
    if not user_id:
        return reply_error("Please log in.", 401)
    parts = file_id.split("/")
    if len(parts) not in (1, 2) or any(x in ("", ".", "..") for x in parts) or "\\" in file_id:
        return reply_error("File not found.", 404)
    mode = request.args.get("mode", "download")
    if mode not in ("download", "preview"):
        return reply_error("Invalid file URL mode.")
    try:
        available = {item["id"]: item for item in all_user_files(user_id)}
        info = available.get(file_id)
        if not info:
            return reply_error("File not found.", 404)
        options = {"download": True} if mode == "download" else {}
        result = db.storage.from_(BUCKET).create_signed_url(
            f"{user_id}/{file_id}", 3600, options
        )
        return jsonify(success=True, url=storage_signed_url(result),
                       name=info["name"], mime_type=info["mime_type"])
    except Exception:
        app.logger.exception("CREATE SIGNED FILE URL FAILED")
        return reply_error("Could not prepare this file. Please try again.", 500)


# ---------------------------------------------------------
# Download Files (legacy server-proxied endpoint retained)
# ---------------------------------------------------------

@app.get("/api/download/<path:file_id>")
def download(file_id):
    user_id = current_user()

    if not user_id:
        return reply_error("Please log in.", 401)

    parts = file_id.split("/")
    if len(parts) not in (1, 2) or any(x in ("", ".", "..") for x in parts):
        return reply_error("File not found.", 404)

    try:
        available_files = {file_info["id"]: file_info for file_info in all_user_files(user_id)}
        file_info = available_files.get(file_id)

        if not file_info:
            return reply_error("File not found.", 404)

        content = db.storage.from_(BUCKET).download(f"{user_id}/{file_id}")

        return send_file(
            BytesIO(content),
            as_attachment=True,
            download_name=file_info["name"],
            mimetype=file_info["mime_type"]
        )

    except Exception:
        app.logger.exception("FILE DOWNLOAD FAILED")
        return reply_error("Download failed. Please try again.", 500)


# ---------------------------------------------------------
# Delete Files
# ---------------------------------------------------------

@app.delete("/api/delete/<path:file_id>")
def delete(file_id):
    user_id = current_user()

    if not user_id:
        return reply_error("Please log in.", 401)

    parts = file_id.split("/")
    if len(parts) not in (1, 2) or any(x in ("", ".", "..") for x in parts):
        return reply_error("File not found.", 404)

    try:
        available_ids = {file_info["id"] for file_info in all_user_files(user_id)}

        if file_id not in available_ids:
            return reply_error("File not found.", 404)

        db.storage.from_(BUCKET).remove([f"{user_id}/{file_id}"])

        return jsonify(success=True)

    except Exception:
        app.logger.exception("FILE DELETE FAILED")
        return reply_error("Delete failed. Please try again.", 500)



# ---------------------------------------------------------
# Move / Copy a file between the vault root and folders
# ---------------------------------------------------------

@app.post("/api/file-action")
def file_action():
    user_id = current_user()
    if not user_id:
        return reply_error("Please log in.", 401)

    data = request.get_json(silent=True) or {}
    file_id = str(data.get("file_id", ""))
    action = str(data.get("action", "")).lower()
    destination = data.get("destination", "")
    destination = clean_folder_name(destination) if destination else ""

    parts = file_id.split("/")
    if (len(parts) not in (1, 2) or
            any(part in ("", ".", "..") for part in parts) or
            "\\" in file_id):
        return reply_error("Invalid source file.")
    if action not in ("move", "copy"):
        return reply_error("Choose move or copy.")
    if data.get("destination") and not destination:
        return reply_error("Invalid destination folder.")

    try:
        if destination and destination not in list_folders(user_id):
            return reply_error("Destination folder not found.", 404)

        available = {item["id"]: item for item in all_user_files(user_id)}
        source_info = available.get(file_id)
        if not source_info:
            return reply_error("Source file not found.", 404)

        source_folder = parts[0] if len(parts) == 2 else ""
        if source_folder == destination:
            return reply_error("The file is already in that folder.")

        storage = db.storage.from_(BUCKET)
        source_path = f"{user_id}/{file_id}"
        original_object_name = parts[-1]
        if action == "copy":
            # A fresh storage object ID avoids collisions while preserving its filename.
            visible_name = source_info["name"]
            destination_object_name = uuid.uuid4().hex + "_" + (secure_filename(visible_name) or "copy")
            if used_bytes(user_id) + int(source_info.get("size") or 0) > LIMIT:
                return reply_error("Not enough space to copy this file. Each vault has a 1 GB limit.", 413)
        else:
            destination_object_name = original_object_name

        destination_path = (f"{user_id}/{destination}/{destination_object_name}"
                            if destination else f"{user_id}/{destination_object_name}")
        content = storage.download(source_path)
        storage.upload(destination_path, content, {
            "content-type": source_info.get("mime_type") or "application/octet-stream",
            "upsert": "false"
        })

        if action == "move":
            try:
                storage.remove([source_path])
            except Exception:
                # Roll back the new object if the source could not be removed.
                try:
                    storage.remove([destination_path])
                except Exception:
                    app.logger.exception("MOVE ROLLBACK FAILED")
                raise

        return jsonify(success=True, action=action, destination=destination or "Root")
    except Exception:
        app.logger.exception("FILE MOVE/COPY FAILED")
        return reply_error(f"Could not {action} the file. Please try again.", 500)


# ---------------------------------------------------------
# Permanently Delete Account
# ---------------------------------------------------------

@app.post("/api/delete-account")
def delete_account():
    user_id = current_user()
    if not user_id:
        return reply_error("Please log in again.", 401)

    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    if not isinstance(password, str) or not password:
        return reply_error("Enter your password to confirm account deletion.")

    try:
        profile_result = (
            db.table("vault_profiles")
            .select("vault_code")
            .eq("id", user_id)
            .limit(1)
            .execute()
        )
        if not profile_result.data:
            session.clear()
            return reply_error("Vault account was not found. Please log in again.", 404)

        code = profile_result.data[0]["vault_code"]

        # Verify the password with Supabase Auth before doing anything destructive.
        verifier = create_client(URL, ANON)
        verifier.auth.sign_in_with_password({
            "email": code.lower() + "@vault.galaxy.invalid",
            "password": password
        })

        # Remove root files and all objects inside every folder.
        storage = db.storage.from_(BUCKET)
        while True:
            root_items = storage.list(user_id, {"limit": 1000, "offset": 0}) or []
            root_files = [x.get("name") for x in root_items
                          if x.get("name") and x.get("metadata")]
            if not root_files:
                break
            storage.remove([f"{user_id}/{name}" for name in root_files])
            if len(root_items) < 1000:
                break
        for folder in list_folders(user_id):
            remove_folder_objects(user_id, folder)

        # Delete the Auth identity, then remove any profile row not cascade-deleted.
        db.auth.admin.delete_user(user_id)
        db.table("vault_profiles").delete().eq("id", user_id).execute()
        session.clear()
        return jsonify(success=True, message="Your account and vault files have been permanently deleted.")

    except Exception as exc:
        # Do not reveal whether a Vault Code exists or expose provider internals.
        app.logger.exception("ACCOUNT DELETION FAILED")
        message = str(exc).lower()
        if "invalid login credentials" in message or "invalid_credentials" in message:
            return reply_error("Incorrect password. Your account has not been deleted.", 401)
        return reply_error(
            "Account deletion could not be completed. Please try again or contact support.",
            500
        )

# ---------------------------------------------------------
# Start Server
# ---------------------------------------------------------

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 5000))
    )
