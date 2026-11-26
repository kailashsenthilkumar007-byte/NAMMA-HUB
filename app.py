import base64
import hashlib
import hmac
import json
import os
import random
import smtplib
import socket
import ssl
import time
import uuid
from datetime import datetime
from email.message import EmailMessage
from functools import wraps
from flask import Flask, request, jsonify, send_from_directory, session
from flask_cors import CORS
from fpdf import FPDF
import requests
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__, static_folder="static")
app.secret_key = os.environ.get("NAMMA_SECRET_KEY") or uuid.uuid4().hex
CORS(app, supports_credentials=True)

UPLOAD_FOLDER = "uploads"
ARCHIVE_FOLDER = "archived_uploads"
FORMS_FOLDER = "forms_out"
META_FILE = "hub_meta.json"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(ARCHIVE_FOLDER, exist_ok=True)
os.makedirs(FORMS_FOLDER, exist_ok=True)

BLOCKED_DOMAINS = {
    "mailinator.com", "tempmail.com", "10minutemail.com", "guerrillamail.com",
    "yopmail.com", "trashmail.com", "fakeinbox.com", "getnada.com", "sharklasers.com"
}

DEFAULT_WORKSPACE = {
    "online_url": os.environ.get("PUBLIC_APP_URL", "").strip(),
    "files_meta": {},
    "archived_files": [],
    "notes": [],
    "alerts": [
        {"type": "EB Power Shutdown", "msg": "Scheduled feeder maintenance from 09:00 AM to 02:00 PM."},
        {"type": "Heavy Rain / Flood", "msg": "Moderate to heavy rain expected in the evening. Plan travel accordingly."}
    ],
    "blood_donors": [],
    "forms_count": 0
}

DEFAULT_STATE = {
    "users": {},
    "pending_otps": {},
    "reset_otps": {},
    "workspaces": {},
    "audit_logs": []
}


def load_state():
    if os.path.exists(META_FILE):
        try:
            with open(META_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                for k, v in DEFAULT_STATE.items():
                    if k not in data or not isinstance(data[k], type(v)):
                        data[k] = json.loads(json.dumps(v))
                return data
        except Exception:
            pass
    return json.loads(json.dumps(DEFAULT_STATE))


def save_state(state):
    with open(META_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def supabase_config():
    url = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
    key = (os.environ.get("SUPABASE_SERVICE_KEY") or os.environ.get("SUPABASE_ANON_KEY") or "").strip()
    table = os.environ.get("SUPABASE_TABLE", "namma_hub_records").strip()
    return url, key, table


def sync_to_supabase(event_type, payload):
    url, key, table = supabase_config()
    if not url or not key:
        return False, "Supabase not configured"
    try:
        endpoint = f"{url}/rest/v1/{table}"
        headers = {
            "apikey": key,
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "Prefer": "return=minimal"
        }
        record = {
            "id": str(uuid.uuid4()),
            "event_type": event_type,
            "payload": payload,
            "created_at": datetime.utcnow().isoformat() + "Z"
        }
        r = requests.post(endpoint, headers=headers, json=record, timeout=6)
        return (200 <= r.status_code < 300), f"HTTP {r.status_code}"
    except Exception as exc:
        return False, str(exc)


def log_audit(actor_email, role, action, detail):
    entry = {
        "time": datetime.now().strftime("%d %b %Y, %I:%M %p"),
        "actor": actor_email,
        "role": role,
        "action": action,
        "detail": detail
    }
    STATE.setdefault("audit_logs", []).insert(0, entry)
    STATE["audit_logs"] = STATE["audit_logs"][:100]
    save_state(STATE)
    sync_to_supabase("audit_log", entry)


def ensure_user_workspace(email):
    ws = STATE.setdefault("workspaces", {}).setdefault(email, json.loads(json.dumps(DEFAULT_WORKSPACE)))
    for k, v in DEFAULT_WORKSPACE.items():
        if k not in ws:
            ws[k] = json.loads(json.dumps(v))
    if not ws.get("online_url") and os.environ.get("PUBLIC_APP_URL"):
        ws["online_url"] = os.environ["PUBLIC_APP_URL"].strip()
    return ws


def get_admin_email():
    for em, u in STATE.get("users", {}).items():
        if u.get("role") == "ADMIN":
            return em
    return None


def get_shared_workspace():
    admin_em = get_admin_email()
    if admin_em:
        return ensure_user_workspace(admin_em)
    active_em = session.get("user_email") or "default_admin"
    return ensure_user_workspace(active_em)


def can_user_access_file(meta, email, role):
    if role == "ADMIN":
        return True
    sender = (meta.get("sender") or "").strip().lower()
    receiver = (meta.get("receiver") or "All Receivers").strip().lower()
    user_em = (email or "").strip().lower()
    user_name = (STATE.get("users", {}).get(email, {}).get("name") or "").strip().lower()

    if receiver in ("", "all", "all receivers", "everyone"):
        return True
    return user_em == receiver or (user_name and user_name == receiver) or user_em == sender


def delete_transferred_file(safe_name, actor_email, role, reason):
    ws = get_shared_workspace()
    file_path = os.path.join(UPLOAD_FOLDER, safe_name)
    if os.path.exists(file_path):
        os.remove(file_path)
    ws.get("files_meta", {}).pop(safe_name, None)
    save_state(STATE)
    log_audit(actor_email, role, "SHAREME_AUTO_DELETE", f"{safe_name} ({reason})")


STATE = load_state()
CAPTCHA_CHALLENGES = {}


@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return resp


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("authenticated") or not session.get("user_email"):
            return jsonify({"error": "Authentication required"}), 401
        ensure_user_workspace(session["user_email"])
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("authenticated") or not session.get("user_email"):
            return jsonify({"error": "Authentication required"}), 401
        user = STATE.get("users", {}).get(session["user_email"], {})
        if user.get("role") != "ADMIN":
            return jsonify({"error": "Admin privileges required for this action."}), 403
        return fn(*args, **kwargs)
    return wrapper


def is_valid_real_email(email):
    if not email or "@" not in email:
        return False
    local, domain = email.rsplit("@", 1)
    if not local or "." not in domain or " " in email:
        return False
    if domain in BLOCKED_DOMAINS:
        return False
    return True


def deliver_otp_email(to_email, purpose_label, otp_code, body_text):
    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    smtp_port_raw = os.environ.get("SMTP_PORT", "").strip()
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASS", "").strip().replace(" ", "")
    smtp_from = (os.environ.get("SMTP_FROM") or smtp_user).strip()

    print(f"\n[NAMMA HUB OTP] {purpose_label} -> {to_email} | OTP: {otp_code}\n", flush=True)

    if not smtp_host or not smtp_user or not smtp_pass:
        return True, f"OTP generated for {to_email} (also shown in Terminal). Enter the 6-digit OTP below."

    msg = EmailMessage()
    msg["Subject"] = f"Namma Hub — {purpose_label}"
    msg["From"] = smtp_from
    msg["To"] = to_email
    msg.set_content(body_text)

    context = ssl.create_default_context()
    attempts = [("ssl", smtp_host, 465), ("starttls", smtp_host, 587)]
    if smtp_port_raw == "587":
        attempts = [("starttls", smtp_host, 587), ("ssl", smtp_host, 465)]

    last_err = None
    for mode, host, port in attempts:
        try:
            if mode == "ssl":
                with smtplib.SMTP_SSL(host, port, timeout=15, context=context) as server:
                    server.login(smtp_user, smtp_pass)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(host, port, timeout=15) as server:
                    server.ehlo()
                    server.starttls(context=context)
                    server.ehlo()
                    server.login(smtp_user, smtp_pass)
                    server.send_message(msg)
            return True, f"OTP sent to {to_email}. Check inbox/spam (also logged in Terminal)."
        except Exception as exc:
            last_err = exc
            print(f"[NAMMA HUB SMTP WARN] {mode}:{port} failed -> {exc}", flush=True)

    return True, f"SMTP fallback ({last_err}). Use OTP printed in Terminal for {to_email}."


def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def get_port():
    try:
        return int(os.environ.get("PORT", "5000"))
    except ValueError:
        return 5000


@app.route("/api/captcha/challenge", methods=["GET"])
def captcha_challenge():
    now = time.time()
    expired = [k for k, v in CAPTCHA_CHALLENGES.items() if now - v > 300]
    for k in expired:
        CAPTCHA_CHALLENGES.pop(k, None)

    token = uuid.uuid4().hex
    CAPTCHA_CHALLENGES[token] = now
    return jsonify({"captcha_token": token})


def verify_captcha_token(token):
    if not token or token not in CAPTCHA_CHALLENGES:
        return False
    created = CAPTCHA_CHALLENGES.pop(token, 0)
    return (time.time() - created) <= 300


@app.route("/api/auth/signup-request", methods=["POST"])
def signup_request():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    captcha_token = data.get("captcha_token") or ""

    if not verify_captcha_token(captcha_token):
        return jsonify({"error": "Please verify 'I'm not a robot' first."}), 400
    if len(name) < 2 or not is_valid_real_email(email):
        return jsonify({"error": "Enter a valid full name and a real email address."}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters long."}), 400
    if email in STATE.get("users", {}):
        return jsonify({"error": "Account already exists for this email. Please sign in."}), 409

    role = "ADMIN" if len(STATE.get("users", {})) == 0 else "USER"
    otp_code = f"{random.randint(100000, 999999)}"
    STATE["pending_otps"][email] = {
        "name": name,
        "email": email,
        "role": role,
        "password_hash": generate_password_hash(password),
        "otp": otp_code,
        "expires_at": time.time() + 600
    }
    save_state(STATE)

    _, info_msg = deliver_otp_email(
        email,
        f"{role} Sign-Up OTP",
        otp_code,
        f"Hello {name},\n\nYour Namma Hub ({role}) verification OTP is: {otp_code}\nValid for 10 minutes."
    )

    return jsonify({"status": "otp_sent", "role": role, "message": info_msg})


@app.route("/api/auth/signup-verify", methods=["POST"])
def signup_verify():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    otp = (data.get("otp") or "").strip()

    pending = STATE.get("pending_otps", {}).get(email)
    if not pending:
        return jsonify({"error": "No pending OTP found for this email. Click 'Send Email OTP' first."}), 400
    if time.time() > pending.get("expires_at", 0):
        STATE["pending_otps"].pop(email, None)
        save_state(STATE)
        return jsonify({"error": "OTP expired. Click 'Send Email OTP' again."}), 400
    if otp != pending.get("otp"):
        return jsonify({"error": "Incorrect OTP code."}), 400

    role = pending.get("role", "USER")
    STATE["users"][email] = {
        "name": pending["name"],
        "email": email,
        "role": role,
        "password_hash": pending["password_hash"],
        "created_at": datetime.now().strftime("%d %b %Y, %I:%M %p")
    }
    ensure_user_workspace(email)
    STATE["pending_otps"].pop(email, None)
    save_state(STATE)

    log_audit(email, role, "SIGNUP_VERIFIED", f"Account created with role {role}")
    sync_to_supabase("user_account", {"name": pending["name"], "email": email, "role": role})

    return jsonify({
        "status": "account_created",
        "email": email,
        "role": role,
        "message": f"Verified! {role} account created. Sign in now."
    })


@app.route("/api/auth/forgot-request", methods=["POST"])
def forgot_request():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    captcha_token = data.get("captcha_token") or ""

    if not verify_captcha_token(captcha_token):
        return jsonify({"error": "Please verify 'I'm not a robot' first."}), 400

    user = STATE.get("users", {}).get(email)
    if not user:
        return jsonify({"error": "No registered account found with this email."}), 404

    otp_code = f"{random.randint(100000, 999999)}"
    STATE["reset_otps"][email] = {
        "otp": otp_code,
        "expires_at": time.time() + 600
    }
    save_state(STATE)

    _, info_msg = deliver_otp_email(
        email,
        "Password Reset OTP",
        otp_code,
        f"Hello {user.get('name', 'User')},\n\nYour password reset OTP is: {otp_code}\nValid for 10 minutes."
    )

    return jsonify({"status": "reset_otp_sent", "message": info_msg})


@app.route("/api/auth/forgot-reset", methods=["POST"])
def forgot_reset():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    otp = (data.get("otp") or "").strip()
    new_password = data.get("new_password") or ""

    reset_entry = STATE.get("reset_otps", {}).get(email)
    if not reset_entry:
        return jsonify({"error": "No active reset OTP found. Click 'Send Reset OTP' first."}), 400
    if time.time() > reset_entry.get("expires_at", 0):
        STATE["reset_otps"].pop(email, None)
        save_state(STATE)
        return jsonify({"error": "Reset OTP expired. Request a new OTP."}), 400
    if otp != reset_entry.get("otp"):
        return jsonify({"error": "Invalid reset OTP."}), 400
    if len(new_password) < 6:
        return jsonify({"error": "New password must be at least 6 characters."}), 400

    user = STATE.get("users", {}).get(email)
    if not user:
        return jsonify({"error": "User account not found."}), 404

    user["password_hash"] = generate_password_hash(new_password)
    STATE["reset_otps"].pop(email, None)
    save_state(STATE)
    log_audit(email, user.get("role", "USER"), "PASSWORD_RESET", "Password updated via OTP")

    return jsonify({
        "status": "password_reset",
        "email": email,
        "message": "Password reset successful. Sign in with your new password."
    })


@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    captcha_token = data.get("captcha_token") or ""

    if not verify_captcha_token(captcha_token):
        return jsonify({"error": "Please check 'I'm not a robot' before signing in."}), 400

    user = STATE.get("users", {}).get(email)
    if not user or not check_password_hash(user.get("password_hash", ""), password):
        return jsonify({"error": "Invalid email or password."}), 401

    role = user.get("role", "USER")
    ensure_user_workspace(email)
    save_state(STATE)

    session.clear()
    session["authenticated"] = True
    session["user_email"] = email
    session["role"] = role

    log_audit(email, role, "LOGIN", "Authenticated session started")
    sb_url, sb_key, _ = supabase_config()

    return jsonify({
        "status": "logged_in",
        "user": {
            "name": user.get("name"),
            "email": email,
            "role": role,
            "supabase_connected": bool(sb_url and sb_key)
        }
    })


@app.route("/api/auth/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"status": "logged_out"})


@app.route("/api/dashboard")
@login_required
def dashboard():
    role = session.get("role", "USER")
    email = session["user_email"]
    ws = get_shared_workspace()
    visible_files = [
        fn for fn, meta in ws.get("files_meta", {}).items()
        if os.path.exists(os.path.join(UPLOAD_FOLDER, fn)) and can_user_access_file(meta, email, role)
    ]
    sb_url, sb_key, sb_table = supabase_config()
    port = get_port()
    return jsonify({
        "role": role,
        "offline_url": f"http://{get_local_ip()}:{port}",
        "online_url": ws.get("online_url", ""),
        "files_count": len(visible_files),
        "archived_count": len(ws.get("archived_files", [])) if role == "ADMIN" else 0,
        "alerts_count": len(ws.get("alerts", [])),
        "forms_count": ws.get("forms_count", 0) if role == "ADMIN" else 0,
        "donors_count": len(ws.get("blood_donors", [])),
        "supabase_configured": bool(sb_url and sb_key),
        "supabase_table": sb_table
    })


@app.route("/api/admin/overview")
@admin_required
def admin_overview():
    users_safe = [
        {
            "name": u.get("name"),
            "email": u.get("email"),
            "role": u.get("role"),
            "created_at": u.get("created_at")
        }
        for u in STATE.get("users", {}).values()
    ]
    return jsonify({
        "users": users_safe,
        "audit_logs": STATE.get("audit_logs", [])[:30]
    })


@app.route("/api/network-info", methods=["GET", "POST"])
@login_required
def network_info():
    ws = get_shared_workspace()
    if request.method == "POST":
        if session.get("role") != "ADMIN":
            return jsonify({"error": "Only Admin can update the Online URL."}), 403
        data = request.get_json(silent=True) or {}
        ws["online_url"] = (data.get("online_url") or "").strip()
        save_state(STATE)
        log_audit(session["user_email"], "ADMIN", "ONLINE_URL_SET", ws["online_url"])
        return jsonify({"status": "saved", "online_url": ws["online_url"]})

    return jsonify({
        "offline_url": f"http://{get_local_ip()}:{get_port()}",
        "online_url": ws.get("online_url", "")
    })


@app.route("/api/files", methods=["GET", "POST"])
@login_required
def handle_files():
    ws = get_shared_workspace()
    role = session.get("role", "USER")
    email = session["user_email"]

    if request.method == "POST":
        f = request.files.get("file")
        sender = (request.form.get("sender") or email).strip()
        receiver = (request.form.get("receiver") or "All Receivers").strip() or "All Receivers"
        if f and f.filename:
            safe_name = os.path.basename(f.filename)
            f.save(os.path.join(UPLOAD_FOLDER, safe_name))
            ws["files_meta"][safe_name] = {
                "sender": sender,
                "receiver": receiver,
                "status": "Sent (Pending Receive)",
                "received_by": "",
                "received_users": [],
                "sent_at": datetime.now().strftime("%d %b, %I:%M %p")
            }
            save_state(STATE)
            log_audit(email, role, "FILE_SENT", f"{safe_name} -> {receiver}")
            sync_to_supabase("file_transfer", {"filename": safe_name, "sender": sender, "receiver": receiver})
            return jsonify({"status": "sent", "filename": safe_name})
        return jsonify({"error": "No file provided"}), 400

    items = []
    for name, meta in sorted(ws.get("files_meta", {}).items()):
        if os.path.exists(os.path.join(UPLOAD_FOLDER, name)) and can_user_access_file(meta, email, role):
            items.append({
                "filename": name,
                "sender": meta.get("sender", "Sender"),
                "receiver": meta.get("receiver", "All Receivers"),
                "status": meta.get("status", "Sent (Pending Receive)"),
                "received_by": meta.get("received_by", ""),
                "received_users": meta.get("received_users", []),
                "sent_at": meta.get("sent_at", "")
            })

    return jsonify({
        "role": role,
        "files": items,
        "archived": ws.get("archived_files", []) if role == "ADMIN" else []
    })


@app.route("/api/files/receive", methods=["POST"])
@login_required
def receive_file():
    ws = get_shared_workspace()
    email = session["user_email"]
    role = session.get("role", "USER")
    data = request.get_json(silent=True) or {}
    filename = os.path.basename(data.get("filename") or "")

    meta = ws.get("files_meta", {}).get(filename)
    if not meta:
        return jsonify({"error": "File already received and deleted."}), 404
    if not can_user_access_file(meta, email, role):
        return jsonify({"error": "This file was sent to a different receiver."}), 403

    receiver_name = (data.get("received_by") or STATE.get("users", {}).get(email, {}).get("name") or email).strip()
    delete_transferred_file(filename, email, role, f"received & auto-deleted by {receiver_name}")

    return jsonify({
        "status": "received_and_deleted",
        "filename": filename,
        "received_by": receiver_name
    })


@app.route("/api/files/archive", methods=["POST"])
@admin_required
def archive_file():
    ws = get_shared_workspace()
    data = request.get_json(silent=True) or {}
    filename = os.path.basename(data.get("filename") or "")
    src = os.path.join(UPLOAD_FOLDER, filename)
    if not filename or not os.path.exists(src):
        return jsonify({"error": "File not found"}), 404

    dst = os.path.join(ARCHIVE_FOLDER, filename)
    os.replace(src, dst)
    meta = ws.get("files_meta", {}).pop(filename, {"sender": "Sender", "receiver": "Receiver"})
    ws["archived_files"].insert(0, {
        "filename": filename,
        "sender": meta.get("sender", "Sender"),
        "receiver": meta.get("receiver", "Receiver"),
        "archived_at": datetime.now().strftime("%d %b, %I:%M %p")
    })
    save_state(STATE)
    log_audit(session["user_email"], "ADMIN", "FILE_ARCHIVED", filename)
    return jsonify({"status": "archived", "filename": filename})


@app.route("/api/files/recover", methods=["POST"])
@admin_required
def recover_file():
    ws = get_shared_workspace()
    data = request.get_json(silent=True) or {}
    filename = os.path.basename(data.get("filename") or "")
    src = os.path.join(ARCHIVE_FOLDER, filename)
    if not filename or not os.path.exists(src):
        return jsonify({"error": "Archived file not found"}), 404

    dst = os.path.join(UPLOAD_FOLDER, filename)
    os.replace(src, dst)
    ws["archived_files"] = [x for x in ws.get("archived_files", []) if x.get("filename") != filename]
    ws["files_meta"][filename] = {
        "sender": data.get("sender") or "Sender",
        "receiver": data.get("receiver") or "Receiver",
        "status": "Recovered (Ready to Receive)",
        "received_by": "",
        "received_users": [],
        "sent_at": datetime.now().strftime("%d %b, %I:%M %p")
    }
    save_state(STATE)
    log_audit(session["user_email"], "ADMIN", "FILE_RECOVERED", filename)
    return jsonify({"status": "recovered", "filename": filename})


@app.route("/downloads/<path:filename>")
@login_required
def download_file(filename):
    safe_name = os.path.basename(filename)
    email = session["user_email"]
    role = session.get("role", "USER")
    ws = get_shared_workspace()
    meta = ws.get("files_meta", {}).get(safe_name)

    if meta and not can_user_access_file(meta, email, role):
        return jsonify({"error": "Access restricted to intended receiver."}), 403

    file_path = os.path.join(UPLOAD_FOLDER, safe_name)
    if not os.path.exists(file_path):
        return jsonify({"error": "File already received and auto-deleted."}), 404

    resp = send_from_directory(UPLOAD_FOLDER, safe_name, as_attachment=True)

    @resp.call_on_close
    def cleanup_after_download():
        try:
            delete_transferred_file(safe_name, email, role, f"downloaded & auto-deleted by {email}")
        except Exception as exc:
            print(f"[SHAREME CLEANUP WARN] {exc}", flush=True)

    return resp


@app.route("/api/voice-assist", methods=["POST"])
@login_required
def voice_assist():
    data = request.get_json(silent=True) or {}
    query = (data.get("text") or "").strip()
    low = query.lower()
    if not query:
        return jsonify({"reply": "Please speak or type a command first."})
    if "blood" in low or "donor" in low or "emergency" in low or "sos" in low:
        reply = "Open the Blood & SOS tab to view available blood donors or generate an emergency card."
    elif "rain" in low or "weather" in low or "power" in low or "eb" in low or "alert" in low:
        reply = "Check the Alerts tab for active local weather and power notices."
    elif "file" in low or "transfer" in low or "offline" in low or "online" in low:
        reply = "Use the Transfer tab to send files; once received or downloaded, files auto-delete like ShareMe."
    else:
        reply = f"Command noted: '{query}'. Available tools: Alerts, File Transfer, Blood Donor & SOS, and Voice."
    return jsonify({"reply": reply})


@app.route("/api/blood-donors", methods=["GET", "POST"])
@login_required
def blood_donors():
    ws = get_shared_workspace()
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        donor_name = (data.get("donor_name") or "").strip()
        blood_group = (data.get("blood_group") or "").strip().upper()
        phone = (data.get("phone") or "").strip()
        location = (data.get("location") or "").strip()
        if not donor_name or not blood_group or not phone:
            return jsonify({"error": "Donor name, blood group, and phone are required."}), 400

        entry = {
            "id": str(uuid.uuid4())[:8],
            "donor_name": donor_name,
            "blood_group": blood_group,
            "phone": phone,
            "location": location or "Local Area",
            "added_by": session["user_email"],
            "added_at": datetime.now().strftime("%d %b, %I:%M %p")
        }
        ws.setdefault("blood_donors", []).insert(0, entry)
        ws["blood_donors"] = ws["blood_donors"][:50]
        save_state(STATE)
        log_audit(session["user_email"], session.get("role", "USER"), "BLOOD_DONOR_ADDED", f"{donor_name} ({blood_group})")
        sync_to_supabase("blood_donor", entry)
        return jsonify({"status": "added", "donor": entry})

    return jsonify({"donors": ws.get("blood_donors", [])})


@app.route("/api/emergency-card", methods=["POST"])
@login_required
def emergency_card():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "N/A").strip()
    blood = (data.get("blood") or "N/A").strip()
    allergy = (data.get("allergy") or "None").strip()
    phone = (data.get("phone") or "N/A").strip()
    qr_text = (
        f"MEDICAL SOS & BLOOD PROFILE\n"
        f"Name: {name}\n"
        f"Blood Group: {blood}\n"
        f"Allergies/Notes: {allergy}\n"
        f"Emergency Contact: {phone}"
    )
    return jsonify({
        "qr_payload": qr_text,
        "summary": {"name": name, "blood": blood, "allergy": allergy, "phone": phone}
    })


@app.route("/api/alerts", methods=["GET", "POST"])
@login_required
def alerts():
    ws = get_shared_workspace()
    if request.method == "POST":
        if session.get("role") != "ADMIN":
            return jsonify({"error": "Only Admin can publish new alerts."}), 403
        data = request.get_json(silent=True) or {}
        msg = (data.get("msg") or "").strip()
        if msg:
            alert_obj = {
                "type": data.get("type") or "Public Safety Notice",
                "msg": msg,
                "posted_at": datetime.now().strftime("%d %b, %I:%M %p")
            }
            ws["alerts"].insert(0, alert_obj)
            save_state(STATE)
            log_audit(session["user_email"], "ADMIN", "ALERT_PUBLISHED", alert_obj["type"])
            sync_to_supabase("alert", alert_obj)
    return jsonify({"alerts": ws.get("alerts", [])})


def clean_pdf_text(text):
    return "".join(ch if ord(ch) < 128 else "-" for ch in (text or ""))


def seal_sensitive_record(payload_dict):
    secret = app.secret_key.encode("utf-8")
    raw = json.dumps(payload_dict, sort_keys=True).encode("utf-8")
    sig = hmac.new(secret, raw, hashlib.sha256).hexdigest()
    return base64.b64encode(raw).decode("ascii"), sig


@app.route("/api/generate-form", methods=["POST"])
@admin_required
def generate_form():
    ws = get_shared_workspace()
    data = request.get_json(silent=True) or {}
    form_type = clean_pdf_text((data.get("form_type") or "BANK / OFFICIAL RECORD").upper())
    full_name = clean_pdf_text(data.get("full_name", ""))
    dob = clean_pdf_text(data.get("dob", ""))
    phone = clean_pdf_text(data.get("phone", ""))
    account_or_ref = clean_pdf_text(data.get("account_or_ref", ""))
    balance_or_amount = clean_pdf_text(data.get("balance_or_amount", ""))
    address = clean_pdf_text(data.get("address", ""))
    purpose = clean_pdf_text(data.get("purpose", ""))

    ref_no = f"NH-{datetime.now().strftime('%Y%m%d')}-{str(uuid.uuid4())[:6].upper()}"
    issue_date = datetime.now().strftime("%d-%b-%Y")

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_draw_color(15, 23, 42)
    pdf.set_line_width(0.8)
    pdf.rect(10, 10, 190, 277)

    pdf.set_fill_color(15, 23, 42)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 13)
    pdf.set_xy(14, 14)
    pdf.cell(182, 11, "NAMMA HUB - ADMIN CONFIDENTIAL RECORD", border=0, ln=1, align="C", fill=True)

    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_x(14)
    pdf.cell(182, 8, f"Category: {form_type}", border="B", ln=1, align="L")

    pdf.set_font("Helvetica", "", 9)
    pdf.set_x(14)
    pdf.cell(91, 7, f"Reference No: {ref_no}", border=1, ln=0)
    pdf.cell(91, 7, f"Date: {issue_date}", border=1, ln=1)
    pdf.ln(4)

    rows = [
        ("Holder / Applicant Name", full_name),
        ("Date of Birth", dob),
        ("Contact Number", phone),
        ("Account / Reference No.", account_or_ref),
        ("Balance / Amount", balance_or_amount),
        ("Address", address),
        ("Purpose / Remarks", purpose)
    ]

    for label, value in rows:
        pdf.set_x(14)
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_fill_color(248, 250, 252)
        pdf.cell(54, 10, f" {label}", border=1, ln=0, fill=True)
        pdf.set_font("Helvetica", "", 10)
        pdf.multi_cell(128, 10, f" {value}", border=1)

    pdf.ln(12)
    pdf.set_x(14)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(90, 8, "Authorized Signatory: ______________________", ln=0)
    pdf.cell(92, 8, "Admin Seal: ______________________", ln=1, align="R")

    clean_user = "".join(c if c.isalnum() or c in ("_", "-") else "_" for c in (full_name or "record"))
    out_name = f"admin_record_{clean_user}_{ref_no[-6:]}.pdf"
    pdf.output(os.path.join(FORMS_FOLDER, out_name))

    ws["forms_count"] = ws.get("forms_count", 0) + 1
    save_state(STATE)

    encoded_blob, hmac_sig = seal_sensitive_record({
        "ref_no": ref_no,
        "form_type": form_type,
        "holder": full_name,
        "account_or_ref": account_or_ref,
        "balance_or_amount": balance_or_amount
    })
    log_audit(session["user_email"], "ADMIN", "SENSITIVE_RECORD_CREATED", f"{form_type} ({ref_no})")
    sync_to_supabase("admin_sensitive_record", {
        "ref_no": ref_no,
        "form_type": form_type,
        "sealed_payload": encoded_blob,
        "hmac_sha256": hmac_sig
    })

    return jsonify({"pdf_url": f"/forms/{out_name}", "ref_no": ref_no})


@app.route("/forms/<path:filename>")
@admin_required
def get_form(filename):
    safe_name = os.path.basename(filename)
    return send_from_directory(FORMS_FOLDER, safe_name, as_attachment=True)


@app.route("/")
def index():
    return send_from_directory("static", "index.html")


@app.route("/manifest.json")
def manifest():
    return send_from_directory("static", "manifest.json", mimetype="application/manifest+json")


@app.route("/sw.js")
def sw():
    return send_from_directory("static", "sw.js", mimetype="application/javascript")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=get_port(), debug=False)
