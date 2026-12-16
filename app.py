import os
import uuid
import secrets
import string
import logging
from io import BytesIO

from flask import (
    Flask, request, jsonify, session,
    send_file, send_from_directory
)
from werkzeug.utils import secure_filename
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
        .select("id,vault_code")
        .eq("vault_code", code)
        .limit(1)
        .execute()
    )
    return result.data[0] if result.data else None


def list_files(user_id):
    result = db.storage.from_(BUCKET).list(user_id)
    files = []

    for item in result or []:
        name = item.get("name", "")
        metadata = item.get("metadata") or {}

        if not name or name.startswith("."):
            continue

        files.append({
            "id": name,
            "name": name.split("_", 1)[1] if "_" in name else name,
            "size": int(metadata.get("size") or 0),
            "mime_type": metadata.get("mimetype") or "application/octet-stream",
            "created_at": item.get("created_at") or item.get("updated_at")
        })

    return files


def used_bytes(user_id):
    return sum(file_info["size"] for file_info in list_files(user_id))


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

            db.table("vault_profiles").insert({
                "id": user_id,
                "vault_code": code
            }).execute()

            app.logger.info("Vault profile row inserted successfully.")
            session.clear()
            session["user_id"] = user_id

            return jsonify(success=True, vault_code=code)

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
        return jsonify(files=list_files(user_id))
    except Exception:
        app.logger.exception("LIST FILES FAILED")
        return reply_error("Could not load your files.", 500)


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

        db.storage.from_(BUCKET).upload(
            f"{user_id}/{object_name}",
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
# Download Files
# ---------------------------------------------------------

@app.get("/api/download/<file_id>")
def download(file_id):
    user_id = current_user()

    if not user_id:
        return reply_error("Please log in.", 401)

    if (
        "/" in file_id
        or "\\" in file_id
        or file_id in ("", ".", "..")
    ):
        return reply_error("File not found.", 404)

    try:
        available_files = {
            file_info["id"]: file_info
            for file_info in list_files(user_id)
        }
        file_info = available_files.get(file_id)

        if not file_info:
            return reply_error("File not found.", 404)

        content = db.storage.from_(BUCKET).download(
            f"{user_id}/{file_id}"
        )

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

@app.delete("/api/delete/<file_id>")
def delete(file_id):
    user_id = current_user()

    if not user_id:
        return reply_error("Please log in.", 401)

    if (
        "/" in file_id
        or "\\" in file_id
        or file_id in ("", ".", "..")
    ):
        return reply_error("File not found.", 404)

    try:
        available_ids = {
            file_info["id"]
            for file_info in list_files(user_id)
        }

        if file_id not in available_ids:
            return reply_error("File not found.", 404)

        db.storage.from_(BUCKET).remove([
            f"{user_id}/{file_id}"
        ])

        return jsonify(success=True)

    except Exception:
        app.logger.exception("FILE DELETE FAILED")
        return reply_error("Delete failed. Please try again.", 500)


# ---------------------------------------------------------
# Start Server
# ---------------------------------------------------------

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 5000))
    )
