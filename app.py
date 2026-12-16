import os, uuid, secrets, string
from io import BytesIO
from flask import Flask, request, jsonify, session, send_file, send_from_directory
from werkzeug.utils import secure_filename
from supabase import create_client

BASE = os.path.dirname(os.path.abspath(__file__))
LIMIT = 1024 ** 3  # 1 GB per vault
BUCKET = "galaxy-vault"
URL = os.environ["SUPABASE_URL"]
ANON = os.environ["SUPABASE_ANON_KEY"]
SERVICE = os.environ["SUPABASE_SERVICE_ROLE_KEY"]

db = create_client(URL, SERVICE)  # Server-side only; never expose this key.
app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET_KEY"]
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.getenv("RENDER") is not None,
                  MAX_CONTENT_LENGTH=LIMIT + 1024 * 1024)


def reply_error(message, status=400):
    return jsonify(success=False, error=message), status


def current_user():
    return session.get("user_id")


def profile_for_code(code):
    result = db.table("vault_profiles").select("id,vault_code").eq(
        "vault_code", code).limit(1).execute()
    return result.data[0] if result.data else None


def list_files(user_id):
    result = db.storage.from_(BUCKET).list(user_id)
    files = []
    for item in result or []:
        name = item.get("name", "")
        meta = item.get("metadata") or {}
        if not name or name.startswith("."):
            continue
        files.append({
            "id": name, "name": name.split("_", 1)[1] if "_" in name else name,
            "size": int(meta.get("size") or 0),
            "mime_type": meta.get("mimetype") or "application/octet-stream",
            "created_at": item.get("created_at") or item.get("updated_at")
        })
    return files


def used_bytes(user_id):
    return sum(f["size"] for f in list_files(user_id))


@app.get("/")
def home():
    return send_from_directory(BASE, "index.html")


@app.get("/api/session")
def check_session():
    uid = current_user()
    if not uid:
        return jsonify(authenticated=False)
    row = db.table("vault_profiles").select("vault_code").eq("id", uid).limit(1).execute()
    if not row.data:
        session.clear()
        return jsonify(authenticated=False)
    return jsonify(authenticated=True, vault_code=row.data[0]["vault_code"])


@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    if not isinstance(password, str) or len(password) < 8:
        return reply_error("Password must be at least 8 characters.")
    # Supabase Auth needs an email identifier; this private, non-mailbox address
    # is generated from the Vault Code. Users never need an email address.
    for _ in range(5):
        code = "".join(secrets.choice(string.ascii_uppercase + string.digits)
                       for _ in range(12))
        email = code.lower() + "@vault.galaxy.invalid"
        try:
            created = db.auth.admin.create_user({
                "email": email, "password": password, "email_confirm": True
            })
            uid = created.user.id
            db.table("vault_profiles").insert({"id": uid, "vault_code": code}).execute()
            session.clear()
            session["user_id"] = uid
            return jsonify(success=True, vault_code=code)
        except Exception:
            # A failed profile insert must not leave an orphan Auth account.
            try:
                if "uid" in locals():
                    db.auth.admin.delete_user(uid)
                    del uid
            except Exception:
                pass
    return reply_error("Could not create a vault. Please try again.", 500)


@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    code, password = str(data.get("vault_code", "")).strip().upper(), data.get("password", "")
    if not code or not isinstance(password, str):
        return reply_error("Enter your Vault Code and password.")
    profile = profile_for_code(code)
    if not profile:
        return reply_error("Incorrect Vault Code or password.", 401)
    try:
        auth = create_client(URL, ANON)
        auth.auth.sign_in_with_password({
            "email": code.lower() + "@vault.galaxy.invalid", "password": password
        })
        session.clear()
        session["user_id"] = profile["id"]
        return jsonify(success=True, vault_code=code)
    except Exception:
        return reply_error("Incorrect Vault Code or password.", 401)


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(success=True)


@app.get("/api/files")
def files():
    uid = current_user()
    if not uid:
        return reply_error("Please log in.", 401)
    return jsonify(files=list_files(uid))


@app.get("/api/storage")
def storage():
    uid = current_user()
    if not uid:
        return reply_error("Please log in.", 401)
    return jsonify(used_bytes=used_bytes(uid), limit_bytes=LIMIT)


@app.post("/api/upload")
def upload():
    uid = current_user()
    if not uid:
        return reply_error("Please log in.", 401)
    file = request.files.get("file")
    if not file or not file.filename:
        return reply_error("Choose a file first.")
    original = secure_filename(file.filename) or "upload"
    content = file.read(LIMIT + 1)
    if len(content) > LIMIT:
        return reply_error("This file is larger than the 1 GB vault limit.")
    if used_bytes(uid) + len(content) > LIMIT:
        return reply_error("Not enough space. Each vault has a 1 GB limit.", 413)
    object_name = uuid.uuid4().hex + "_" + original
    try:
        db.storage.from_(BUCKET).upload(
            f"{uid}/{object_name}", content,
            {"content-type": file.mimetype or "application/octet-stream",
             "upsert": "false"}
        )
        return jsonify(success=True)
    except Exception:
        return reply_error("Upload failed. Please try again.", 500)


@app.get("/api/download/<file_id>")
def download(file_id):
    uid = current_user()
    if not uid:
        return reply_error("Please log in.", 401)
    # Only allow a simple object name, always within this user's folder.
    if "/" in file_id or "\\" in file_id or file_id in ("", ".", ".."):
        return reply_error("File not found.", 404)
    try:
        files = {f["id"]: f for f in list_files(uid)}
        info = files.get(file_id)
        if not info:
            return reply_error("File not found.", 404)
        data = db.storage.from_(BUCKET).download(f"{uid}/{file_id}")
        return send_file(BytesIO(data), as_attachment=True,
                         download_name=info["name"],
                         mimetype=info["mime_type"])
    except Exception:
        return reply_error("Download failed.", 500)


@app.delete("/api/delete/<file_id>")
def delete(file_id):
    uid = current_user()
    if not uid:
        return reply_error("Please log in.", 401)
    if "/" in file_id or "\\" in file_id or file_id in ("", ".", ".."):
        return reply_error("File not found.", 404)
    try:
        if file_id not in {f["id"] for f in list_files(uid)}:
            return reply_error("File not found.", 404)
        db.storage.from_(BUCKET).remove([f"{uid}/{file_id}"])
        return jsonify(success=True)
    except Exception:
        return reply_error("Delete failed.", 500)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", 5000)))
