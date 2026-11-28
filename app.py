import os
import re
import gc
import sys
import json
import time
import uuid
import shutil
import socket
import hashlib
import platform
import subprocess
import threading
from html import escape
from datetime import datetime, timedelta
from functools import wraps
from collections import defaultdict

import psutil
import requests
import telebot
from telebot import types
from flask import Flask, send_from_directory, request, jsonify, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet

# ==============================================================================
# 1. إعداد المسارات والتخزين الأساسي (Paths & Storage)
# ==============================================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

USERS_ROOT = os.path.join(BASE_DIR, "USERS")
SERVERS_ROOT = os.path.join(BASE_DIR, "SERVERS")
DATA_DIR = os.path.join(BASE_DIR, "DATA")
LOGS_DIR = os.path.join(DATA_DIR, "logs")
ENCRYPTED_DIR = os.path.join(DATA_DIR, "encrypted")
DOWNLOAD_DIR = os.path.join(DATA_DIR, "downloads")
STORE_DIR = os.path.join(DATA_DIR, "store")
DEPS_CACHE_DIR = os.path.join(DATA_DIR, "deps")
PENDING_UPLOADS_DIR = os.path.join(DATA_DIR, "pending_uploads")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")

USERS_DB = os.path.join(DATA_DIR, "users.json")
SERVERS_DB = os.path.join(DATA_DIR, "servers.json")
FILES_DB = os.path.join(DATA_DIR, "files.json")
STORE_DB = os.path.join(DATA_DIR, "store.json")
SETTINGS_DB = os.path.join(DATA_DIR, "settings.json")
TX_DB = os.path.join(DATA_DIR, "transactions.json")
SECURITY_LOG = os.path.join(DATA_DIR, "security.log")
FERNET_KEY_FILE = os.path.join(DATA_DIR, ".fernet.key")

ISOLATED_ROOT = USERS_ROOT
FIRE_EFFECT_ID = os.environ.get("FIRE_EFFECT_ID") or None
DEV_TELEGRAM = os.environ.get("DEV_TELEGRAM", "https://t.me/Aehabbb")
CHANNEL_EHAB_ME = os.environ.get("CHANNEL_EHAB_ME", "")

KEEPALIVE_INTERVAL = int(os.environ.get("KEEPALIVE_INTERVAL", "600"))
AUTO_RESTART_SERVERS = os.environ.get("AUTO_RESTART_SERVERS", "true").lower() == "true"

for _dir in (
    USERS_ROOT, SERVERS_ROOT, DATA_DIR, LOGS_DIR, ENCRYPTED_DIR,
    DOWNLOAD_DIR, STORE_DIR, DEPS_CACHE_DIR, PENDING_UPLOADS_DIR, UPLOAD_FOLDER
):
    os.makedirs(_dir, exist_ok=True)


def _load_fernet() -> Fernet:
    env_key = os.environ.get("FERNET_KEY", "").strip()
    if env_key:
        return Fernet(env_key.encode("utf-8"))
    if os.path.isfile(FERNET_KEY_FILE):
        with open(FERNET_KEY_FILE, "rb") as f:
            raw = f.read().strip()
            if raw:
                return Fernet(raw)
    key = Fernet.generate_key()
    with open(FERNET_KEY_FILE, "wb") as f:
        f.write(key)
    try:
        os.chmod(FERNET_KEY_FILE, 0o600)
    except Exception:
        pass
    return Fernet(key)


_fernet = _load_fernet()

# ==============================================================================
# 2. إعدادات الأدمن وتيليجرام و Flask
# ==============================================================================
ADMIN_USERNAME = os.environ.get("ADMIN_USER", "ehab7362233")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASS", "ehab#7362233")
ADMIN_PASSWORD_HASH = generate_password_hash(ADMIN_PASSWORD)

TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "8713349409:AAE44l_bVh70tHNABrQA0WbFPNA1JtnZrDM")
TELEGRAM_CHAT_ID = str(os.environ.get("TELEGRAM_CHAT_ID", "1002670694"))
ADMIN_ID = int(os.environ.get("ADMIN_ID", TELEGRAM_CHAT_ID if TELEGRAM_CHAT_ID.lstrip("-").isdigit() else "1002670694"))

_env_admins = [x.strip() for x in os.environ.get("BOT_ADMIN_IDS", "").split(",") if x.strip()]
BOT_ADMIN_IDS = set([str(ADMIN_ID), TELEGRAM_CHAT_ID] + _env_admins)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get(
    "PANEL_SECRET_KEY",
    hashlib.sha256(f"{ADMIN_PASSWORD}:{TELEGRAM_TOKEN}:{BASE_DIR}".encode("utf-8")).hexdigest()
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("HTTPS", "").lower() == "true"
    or os.environ.get("RENDER", "").lower() == "true"
)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=24)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024

bot = telebot.TeleBot(TELEGRAM_TOKEN, parse_mode="HTML", threaded=True)

# ==============================================================================
# 3. هياكل الحالة والأقفال والحماية (State, Locks & Security)
# ==============================================================================
lock = threading.RLock()
_state_lock = threading.RLock()
_boot_guard_lock = threading.Lock()
_BOT_STARTED_FLAG = False
BOOT_TIME = time.time()

running_procs = {}          # srv_id -> (subprocess.Popen, file_obj)
active_processes = {}       # fid -> subprocess.Popen
bot_scripts = {}            # fid -> {"file_name": ..., "owner_id": ..., "process": ...}
running_processes = {}      # fname -> subprocess.Popen
server_states = {}          # srv_id -> status
user_flow_state = {}        # uid -> dict
_cancelled_users = set()
_saved_messages = defaultdict(list)
rate_limit_store = defaultdict(list)
banned_ips = {}

DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".msi", ".scr", ".vbs", ".vbe",
    ".ps1", ".psm1", ".apk", ".ipa", ".dmg", ".iso", ".so", ".dll", ".dylib"
}
ALLOWED_PYTHON_EXTS = {".py", ".txt", ".json", ".env", ".yaml", ".yml", ".cfg", ".ini"}
ALLOWED_JS_EXTS = {".js", ".mjs", ".cjs", ".json", ".env", ".txt"}
MAX_SINGLE_FILE_BYTES = 25 * 1024 * 1024

BLOCKED_CODE_PATTERNS = [
    r"\bmarshal\.loads\s*\(",
    r"\bzlib\.decompress\s*\(",
    r"\bctypes\.",
    r"\bos\.system\s*\(",
    r"\bos\.popen\s*\(",
    r"\bsubprocess\.(run|Popen|call|check_output|check_call)\s*\(",
    r"\b__import__\s*\(",
    r"\beval\s*\(",
    r"\bexec\s*\(",
    r"\bchild_process\b",
    r"\bexecSync\s*\(",
]

BLOCKED_CONSOLE_CMDS = [
    "rm -rf /", "rm -rf /*", ":(){ :|:& };:", "mkfs", "dd if=/dev/zero",
    "shutdown", "reboot", "poweroff", "chmod -R 777 /", "chown -R"
]


def normalize_runtime(rt: str | None) -> str:
    val = (rt or "").strip().lower()
    if val in ("js", "javascript", "node", "nodejs"):
        return "javascript"
    return "python"


def log_security(event: str):
    try:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with lock:
            with open(SECURITY_LOG, "a", encoding="utf-8") as f:
                f.write(f"[{ts}] {event}\n")
    except Exception:
        pass


def get_client_ip() -> str:
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()[:64]
    return (request.remote_addr or "unknown")[:64]


def is_rate_limited(bucket_key: str, max_requests: int = 40, window_seconds: int = 60) -> bool:
    now = time.time()
    with lock:
        q = [t for t in rate_limit_store[bucket_key] if now - t < window_seconds]
        if len(q) >= max_requests:
            rate_limit_store[bucket_key] = q
            return True
        q.append(now)
        rate_limit_store[bucket_key] = q
        return False


def is_safe_file_upload(filename: str, size_bytes: int = 0, expected_runtime: str | None = None) -> tuple[bool, str]:
    clean = os.path.basename(filename or "")
    if not clean or clean in (".", ".."):
        return False, "اسم الملف غير صالح"
    if size_bytes <= 0:
        return False, "الملف فارغ"
    if size_bytes > MAX_SINGLE_FILE_BYTES:
        return False, "حجم الملف يتجاوز الحد المسموح (25MB)"
    ext = os.path.splitext(clean)[1].lower()
    if ext in DANGEROUS_EXTENSIONS:
        return False, f"امتداد الملف ({ext}) محظور لأسباب أمنية"
    rt = normalize_runtime(expected_runtime) if expected_runtime else None
    if rt == "python" and ext not in ALLOWED_PYTHON_EXTS:
        return False, f"امتداد ({ext}) غير مسموح في سيرفر بايثون. المسموح: {', '.join(sorted(ALLOWED_PYTHON_EXTS))}"
    if rt == "javascript" and ext not in ALLOWED_JS_EXTS:
        return False, f"امتداد ({ext}) غير مسموح في سيرفر جافا سكريبت. المسموح: {', '.join(sorted(ALLOWED_JS_EXTS))}"
    return True, "OK"


def enforce_security_or_ban(uid: int, content: str, filename: str, chat_id: int, first_name_raw: str, expected_runtime: str | None = None) -> bool:
    size_b = len(content.encode("utf-8", errors="ignore"))
    ok_f, reason_f = is_safe_file_upload(filename, size_b, expected_runtime=expected_runtime)
    if not ok_f:
        log_security(f"BLOCKED_UPLOAD uid={uid} file={filename} reason={reason_f}")
        send_msg(chat_id, deco("🛡️ رفض أمني", reason_f, first_name_raw))
        return False

    if not is_admin(uid):
        for pat in BLOCKED_CODE_PATTERNS:
            if re.search(pat, content):
                log_security(f"SUSPICIOUS_CODE uid={uid} file={filename} pattern={pat}")
                send_msg(
                    chat_id,
                    deco("🛡️ تنبيه أمني", "تم حظر الملف لاحتوائه على تعليمات أو أوامر خطيرة أو مشبوهة.", first_name_raw)
                )
                return False
    return True


@app.before_request
def security_firewall():
    if request.path in ("/health", "/ping"):
        return None

    ip = get_client_ip()
    now = time.time()
    with lock:
        unblock_at = banned_ips.get(ip, 0)
        if unblock_at > now:
            return jsonify({"success": False, "message": "IP temporarily blocked"}), 403
        elif unblock_at:
            banned_ips.pop(ip, None)

    raw_url = (request.full_path or "").lower()
    suspicious_paths = ["..", "%2e%2e", "/.env", "/etc/passwd", "/proc/self", "wp-admin", "phpmyadmin", ".git/config"]
    if any(sp in raw_url for sp in suspicious_paths):
        log_security(f"FIREWALL_BLOCK ip={ip} path={request.full_path}")
        with lock:
            banned_ips[ip] = now + 600
        return jsonify({"success": False, "message": "Forbidden"}), 403

    if request.method in ("POST", "PUT", "DELETE", "PATCH") and request.path.startswith("/api/"):
        origin = request.headers.get("Origin", "")
        host = request.host_url.rstrip("/")
        if origin and not origin.startswith(host):
            log_security(f"CSRF_BLOCK ip={ip} origin={origin}")
            return jsonify({"success": False, "message": "Invalid origin"}), 403

    limit = 15 if request.path.startswith("/api/auth/") else 150
    if is_rate_limited(f"http:{ip}", max_requests=limit, window_seconds=60):
        log_security(f"RATE_LIMIT ip={ip} path={request.path}")
        return jsonify({"success": False, "message": "Too many requests"}), 429


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self' https: data: blob: 'unsafe-inline' 'unsafe-eval'; "
        "img-src 'self' https: data: blob:; "
        "frame-ancestors 'self';"
    )
    if request.path.startswith("/api/") or request.path in ("/login", "/create", "/admin"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


# ==============================================================================
# 4. قاعدة البيانات والملفات المساعدة
# ==============================================================================
def read_json(path: str) -> dict:
    with lock:
        if not os.path.isfile(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, dict) else {}
        except Exception:
            return {}


def write_json(path: str, data: dict):
    with lock:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.{uuid.uuid4().hex}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, path)


def init_db():
    if not os.path.isfile(USERS_DB):
        write_json(USERS_DB, {})
    if not os.path.isfile(SERVERS_DB):
        write_json(SERVERS_DB, {})
    if not os.path.isfile(FILES_DB):
        write_json(FILES_DB, {})
    if not os.path.isfile(STORE_DB):
        write_json(STORE_DB, {})
    if not os.path.isfile(TX_DB):
        write_json(TX_DB, {"transactions": []})
    if not os.path.isfile(SETTINGS_DB):
        write_json(SETTINGS_DB, {
            "bot_locked": False,
            "channels": [],
            "admins": [ADMIN_ID],
            "python_upload_price": 1.0,
            "js_upload_price": 1.0,
        })


def sanitize_folder_name(name: str) -> str:
    name = (name or "").strip()
    name = re.sub(r"\s+", "-", name)
    name = re.sub(r"[^A-Za-z0-9\-_\.]", "", name)
    name = name.strip(".")
    return name[:100]


def safe_name(name: str) -> str:
    name = (name or "").strip()
    name = os.path.basename(name)
    name = re.sub(r"[^A-Za-z0-9\-_\. ]", "", name).strip()
    if name in ("", ".", ".."):
        return ""
    return name[:150]


def get_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.5)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def format_uptime(seconds: float) -> str:
    secs = max(0, int(seconds))
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h {mins}m"
    return f"{hours}h {mins}m"


def esc(v) -> str:
    return escape(str(v if v is not None else ""))


def deco(title: str, body: str, user_name: str = "") -> str:
    header = f"<b>❖ {escape(title)} ❖</b>"
    if user_name:
        header += f"\n<i>👤 {escape(user_name)}</i>"
    return f"{header}\n━━━━━━━━━━━━━━━━━━━━\n{body}"


def btn(text: str, callback_data: str | None = None, url: str | None = None) -> types.InlineKeyboardButton:
    if url:
        return types.InlineKeyboardButton(text=text, url=url)
    return types.InlineKeyboardButton(text=text, callback_data=callback_data or "noop")


def build_keyboard(structure: list[list[dict]]) -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup()
    for row in structure:
        row_btns = [
            btn(text=item["text"], callback_data=item.get("callback_data"), url=item.get("url"))
            for item in row
        ]
        if row_btns:
            kb.row(*row_btns)
    return kb


def send_msg(chat_id, text: str, reply_markup=None, effect_id=None):
    kwargs = {"parse_mode": "HTML"}
    if reply_markup is not None:
        kwargs["reply_markup"] = reply_markup
    if effect_id:
        kwargs["message_effect_id"] = effect_id
    return bot.send_message(chat_id, text, **kwargs)


def del_msg(chat_id, *msg_ids):
    for mid in msg_ids:
        if mid:
            try:
                bot.delete_message(chat_id, mid)
            except Exception:
                pass


def save_message(chat_id, msg_id):
    if msg_id:
        _saved_messages[chat_id].append(msg_id)


def clear_user_flow(uid: int):
    with lock:
        user_flow_state.pop(uid, None)
        _cancelled_users.discard(uid)


def set_cancel(uid: int, val: bool = True):
    with lock:
        if val:
            _cancelled_users.add(uid)
            user_flow_state.pop(uid, None)
        else:
            _cancelled_users.discard(uid)


def get_date_strings():
    now = datetime.now()
    return now.strftime("%Y-%m-%d"), now.strftime("%H:%M:%S")


def gen_id(length: int = 8) -> str:
    return uuid.uuid4().hex[:length]


# ==============================================================================
# 5. صلاحيات المستخدمين والإعدادات
# ==============================================================================
def get_settings() -> dict:
    s = read_json(SETTINGS_DB)
    s.setdefault("bot_locked", False)
    s.setdefault("channels", [])
    s.setdefault("admins", [ADMIN_ID])
    s.setdefault("python_upload_price", 1.0)
    s.setdefault("js_upload_price", 1.0)
    return s


def save_settings(s: dict):
    write_json(SETTINGS_DB, s)


def is_bot_locked() -> bool:
    return bool(get_settings().get("bot_locked", False))


def get_admins() -> list[int]:
    s = get_settings()
    admins = {ADMIN_ID}
    for x in s.get("admins", []):
        if str(x).lstrip("-").isdigit():
            admins.add(int(x))
    return list(admins)


def is_admin(uid: int) -> bool:
    return str(uid) in BOT_ADMIN_IDS or int(uid) in get_admins()


def is_user_pro(uid: int) -> bool:
    return is_admin(uid)


def ensure_tg_user(tg_user) -> tuple[dict, bool]:
    uid = tg_user.id
    ukey = str(uid)
    with lock:
        users = read_json(USERS_DB)
        is_new = ukey not in users
        if is_new:
            users[ukey] = {
                "tg_id": uid,
                "username": tg_user.username or "",
                "first_name": tg_user.first_name or "مستخدم",
                "last_name": tg_user.last_name or "",
                "points": 10.0 if not is_admin(uid) else 999999.0,
                "balance": 0.0,
                "join_date": datetime.now().strftime("%Y-%m-%d"),
                "is_banned": 0,
                "expiry": None,
                "notifications": True,
            }
            write_json(USERS_DB, users)
        else:
            u = users[ukey]
            if tg_user.username:
                u["username"] = tg_user.username
            if tg_user.first_name:
                u["first_name"] = tg_user.first_name
            write_json(USERS_DB, users)
        return users[ukey], is_new


def check_sub(uid: int) -> bool:
    if is_admin(uid):
        return True
    channels = get_settings().get("channels", [])
    if not channels:
        return True
    for ch in channels:
        uname = (ch.get("username") or "").strip()
        if not uname:
            continue
        try:
            member = bot.get_chat_member(uname, uid)
            if member.status in ("left", "kicked"):
                return False
        except Exception:
            return False
    return True


def locked_msg(chat_id):
    send_msg(chat_id, deco("🔒 وضع الصيانة", "البوت مغلق مؤقتاً للصيانة والتحديث، يرجى المحاولة لاحقاً."))


def sub_msg(chat_id):
    channels = get_settings().get("channels", [])
    if not channels:
        return
    kb = types.InlineKeyboardMarkup(row_width=1)
    for ch in channels:
        ch_username = (ch.get("username") or "").lstrip("@")
        if ch_username:
            ch_title = ch.get("name") or ch_username
            kb.add(btn(f"📢 {ch_title}", url=f"https://t.me/{ch_username}"))
    kb.add(btn("✅ تحقق من الاشتراك", callback_data="check_sub"))
    send_msg(chat_id, deco("🔔 اشتراك مطلوب", "يجب عليك الاشتراك في القنوات التالية لاستخدام البوت:"), kb, effect_id=FIRE_EFFECT_ID)


# ==============================================================================
# 6. مسارات التخزين وتشغيل سيرفرات Python و JavaScript
# ==============================================================================
def get_user_servers_root(owner_key: str, runtime: str | None = None) -> str:
    safe_o = sanitize_folder_name(str(owner_key)) or "unknown"
    base = os.path.join(SERVERS_ROOT, safe_o)
    if runtime:
        return os.path.join(base, normalize_runtime(runtime))
    return base


def get_server_dir(owner_key: str, folder: str, runtime: str | None = None) -> str:
    safe_f = sanitize_folder_name(folder)
    if runtime:
        return os.path.join(get_user_servers_root(owner_key, runtime), safe_f)
    for rt in ("python", "javascript"):
        p = os.path.join(get_user_servers_root(owner_key, rt), safe_f)
        if os.path.isdir(p):
            return p
    return os.path.join(get_user_servers_root(owner_key), safe_f)


def safe_join_server_path(server_dir: str, rel_path: str = "") -> str:
    root = os.path.realpath(server_dir)
    os.makedirs(root, exist_ok=True)
    rel = (rel_path or "").replace("\\", "/").strip().lstrip("/")
    parts = [p for p in rel.split("/") if p and p not in (".", "..")]
    target = os.path.realpath(os.path.join(root, *parts))
    if not (target == root or target.startswith(root + os.sep)):
        raise ValueError("Path traversal attempt blocked")
    return target


def ensure_server_meta(owner_key: str, folder: str, runtime: str = "python", display_name: str | None = None):
    rt = normalize_runtime(runtime)
    sdir = get_server_dir(owner_key, folder, rt)
    os.makedirs(sdir, exist_ok=True)
    meta_path = os.path.join(sdir, "meta.json")
    default_startup = "main.py" if rt == "python" else "index.js"
    base = {
        "display_name": display_name or folder,
        "folder": sanitize_folder_name(folder),
        "runtime": rt,
        "startup_file": default_startup,
        "owner": str(owner_key),
        "banned": False,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    if not os.path.isfile(meta_path):
        write_json(meta_path, base)
    else:
        cur = read_json(meta_path)
        for k, v in base.items():
            cur.setdefault(k, v)
        write_json(meta_path, cur)
    log_path = os.path.join(sdir, "server.log")
    if not os.path.isfile(log_path):
        with open(log_path, "w", encoding="utf-8") as f:
            f.write(f"[SYSTEM] Server initialized ({rt}) at {datetime.now().isoformat()}\n")
    return meta_path


def create_user_server(owner_key: str, server_name: str, runtime: str) -> tuple[bool, str, dict | None]:
    rt = normalize_runtime(runtime)
    folder = sanitize_folder_name(server_name)
    if not folder or len(folder) < 2:
        return False, "اسم السيرفر غير صالح (استخدم حروفاً إنجليزية أو أرقاماً أو _ أو - بطول 2+).", None

    with lock:
        servers_db = read_json(SERVERS_DB)
        srv_id = f"srv_{uuid.uuid4().hex[:10]}"
        sdir = get_server_dir(owner_key, folder, rt)
        if os.path.exists(sdir):
            return False, f"يوجد سيرفر بنفس الاسم (<code>{escape(folder)}</code>) مسبقاً.", None

        os.makedirs(sdir, exist_ok=True)
        startup = "main.py" if rt == "python" else "index.js"
        starter_code = (
            'print("Python server is running!")\n'
            if rt == "python"
            else 'console.log("JavaScript server is running!");\n'
        )
        with open(os.path.join(sdir, startup), "w", encoding="utf-8") as sf:
            sf.write(starter_code)

        ensure_server_meta(owner_key, folder, rt, display_name=server_name.strip())

        record = {
            "id": srv_id,
            "owner": str(owner_key),
            "name": server_name.strip(),
            "folder": folder,
            "runtime": rt,
            "startup_file": startup,
            "dir": sdir,
            "banned": False,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        servers_db[srv_id] = record
        write_json(SERVERS_DB, servers_db)
        log_security(f"SERVER_CREATED id={srv_id} owner={owner_key} runtime={rt} folder={folder}")
        return True, "تم إنشاء السيرفر بنجاح", record


def get_server_by_id(srv_id: str) -> dict | None:
    return read_json(SERVERS_DB).get(srv_id)


def get_user_servers(owner_key: str, runtime: str | None = None) -> list[dict]:
    servers = read_json(SERVERS_DB)
    rt_filter = normalize_runtime(runtime) if runtime else None
    res = []
    for sid, s in servers.items():
        if str(s.get("owner")) == str(owner_key):
            if rt_filter and normalize_runtime(s.get("runtime")) != rt_filter:
                continue
            item = dict(s)
            item["id"] = sid
            res.append(item)
    return res


def save_file_to_server(srv: dict, filename: str, raw_bytes: bytes) -> tuple[bool, str, str]:
    clean_name = safe_name(filename)
    if not clean_name:
        return False, "اسم الملف غير صالح.", ""
    rt = normalize_runtime(srv.get("runtime"))
    ok, reason = is_safe_file_upload(clean_name, len(raw_bytes), expected_runtime=rt)
    if not ok:
        return False, reason, ""

    try:
        dest = safe_join_server_path(srv["dir"], clean_name)
    except Exception as e:
        return False, f"مسار غير آمن: {e}", ""

    try:
        with open(dest, "wb") as f:
            f.write(raw_bytes)
        servers_db = read_json(SERVERS_DB)
        sid = srv.get("id")
        if sid in servers_db:
            if rt == "python" and clean_name.endswith(".py"):
                servers_db[sid]["startup_file"] = clean_name
            elif rt == "javascript" and clean_name.endswith((".js", ".mjs", ".cjs")):
                servers_db[sid]["startup_file"] = clean_name
            write_json(SERVERS_DB, servers_db)
        return True, "تم حفظ الملف بنجاح", dest
    except Exception as e:
        return False, f"فشل حفظ الملف: {e}", ""


def run_server_process(srv: dict) -> tuple[bool, str]:
    sid = srv.get("id")
    if not sid:
        return False, "معرف السيرفر مفقود"
    if srv.get("banned"):
        return False, "السيرفر محظور"

    sdir = srv["dir"]
    rt = normalize_runtime(srv.get("runtime"))
    default_start = "main.py" if rt == "python" else "index.js"
    startup = safe_name(srv.get("startup_file") or default_start)
    script_path = os.path.join(sdir, startup)
    if not os.path.isfile(script_path):
        return False, f"ملف التشغيل غير موجود: {startup}"

    stop_server_process(sid)
    log_path = os.path.join(sdir, "server.log")
    logf = open(log_path, "a", encoding="utf-8", errors="ignore")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    logf.write(f"\n[{now_str}] Starting {startup} ({rt})...\n")
    logf.flush()

    try:
        if rt == "python":
            if os.path.isfile(os.path.join(sdir, "requirements.txt")):
                pip_res = subprocess.run(
                    [sys.executable, "-m", "pip", "install", "-r", "requirements.txt"],
                    cwd=sdir, capture_output=True, text=True, timeout=120
                )
                if pip_res.stdout:
                    logf.write(pip_res.stdout)
                if pip_res.stderr:
                    logf.write(pip_res.stderr)
            cmd = [sys.executable, "-u", script_path]
        else:
            node_bin = shutil.which("node")
            if not node_bin:
                logf.write("[ERROR] Node.js is not installed on this system.\n")
                logf.close()
                return False, "بيئة Node.js غير مثبتة على السيرفر"
            if os.path.isfile(os.path.join(sdir, "package.json")):
                npm_bin = shutil.which("npm")
                if npm_bin:
                    npm_res = subprocess.run(
                        [npm_bin, "install", "--omit=dev"],
                        cwd=sdir, capture_output=True, text=True, timeout=120
                    )
                    if npm_res.stdout:
                        logf.write(npm_res.stdout)
                    if npm_res.stderr:
                        logf.write(npm_res.stderr)
            cmd = [node_bin, script_path]

        proc = subprocess.Popen(
            cmd,
            cwd=sdir,
            stdin=subprocess.PIPE,
            stdout=logf,
            stderr=logf,
            text=True,
            bufsize=1
        )
        with _state_lock:
            running_procs[sid] = (proc, logf)
            server_states[sid] = "Running"
        return True, "تم تشغيل السيرفر بنجاح"
    except Exception as e:
        try:
            logf.write(f"[ERROR] {e}\n")
            logf.close()
        except Exception:
            pass
        return False, str(e)


def stop_server_process(sid: str):
    with _state_lock:
        entry = running_procs.pop(sid, None)
        server_states[sid] = "Offline"
    if entry:
        proc, logf = entry
        try:
            if proc.poll() is None:
                p = psutil.Process(proc.pid)
                for ch in p.children(recursive=True):
                    ch.kill()
                p.kill()
        except Exception:
            pass
        try:
            logf.close()
        except Exception:
            pass


def get_server_runtime_status(srv: dict) -> str:
    if srv.get("banned"):
        return "Banned"
    sid = srv.get("id")
    with _state_lock:
        entry = running_procs.get(sid)
        if entry:
            proc, _ = entry
            if proc.poll() is None:
                return "Running"
        return server_states.get(sid, "Offline")


# ==============================================================================
# 7. القوائم ولوحات التحكم والأزرار
# ==============================================================================
def main_kb(uid: int) -> types.InlineKeyboardMarkup:
    structure = [
        [{"text": "📤 رفع ملف", "callback_data": "upload_file_menu"}],
        [{"text": "🖥️ سيرفراتي", "callback_data": "my_servers"}, {"text": "📁 ملفاتي", "callback_data": "nav_files"}],
        [{"text": "💼 محفظتي", "callback_data": "nav_wallet"}, {"text": "📊 حسابي", "callback_data": "nav_stats"}],
        [{"text": "📜 الشروط والتعليمات", "callback_data": "ehab_5_e"}, {"text": "💻 حالة النظام", "callback_data": "admin_system_status"}],
    ]
    structure.append([{"text": "👨‍💻 تواصل مع المطور", "url": DEV_TELEGRAM}])
    if is_admin(uid):
        structure.append([{"text": "⚙️ لوحة الإدارة", "callback_data": "nav_admin"}])
    return build_keyboard(structure)


def upload_type_kb() -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("🐍 بايثون (Python)", callback_data="srv_create_pick:python"),
        btn("🟨 جافا سكريبت (JS)", callback_data="srv_create_pick:javascript"),
    )
    kb.add(btn("🔙 رجوع للقائمة الرئيسية", callback_data="nav_main"))
    return kb


def confirm_server_kb(runtime: str) -> types.InlineKeyboardMarkup:
    rt = normalize_runtime(runtime)
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("✅ تأكيد إنشاء السيرفر", callback_data=f"srv_confirm_create:{rt}"),
        btn("❌ إلغاء", callback_data="cancel"),
    )
    return kb


def cancel_kb(data: str = "cancel") -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup()
    kb.add(btn("❌ إلغاء", callback_data=data))
    return kb


def back_kb(data: str = "nav_main") -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup()
    kb.add(btn("🔙 رجوع", callback_data=data))
    return kb


def build_home_text(uid: int, first_name_raw: str, chat_id: int) -> str:
    users = read_json(USERS_DB)
    u = users.get(str(uid), {})
    plan_label = "أدمن (مجاني 👑)" if is_admin(uid) else "مستخدم نشط ✅"
    srv_count = len(get_user_servers(str(uid)))
    uptime_str = format_uptime(time.time() - BOOT_TIME)
    return (
        f"<b>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</b>\n"
        f"<b>   🌟 أهلاً بك عزيزي  ⦗ {esc(first_name_raw)} ⦘ 🌟   </b>\n"
        f"<b>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</b>\n\n"
        f"<b>💌 ︙ ايدي المستخدم : <code>{chat_id}</code></b>\n"
        f"<b>💰 ︙ رصيدك المالي : <tg-spoiler>{u.get('balance', 0.0)}</tg-spoiler> ₽</b>\n"
        f"<b>💎 ︙ نقاطك : <code>{u.get('points', 0)}</code></b>\n"
        f"<b>🖥️ ︙ سيرفراتك : <code>{srv_count}</code></b>\n"
        f"<b>🏷 ︙ نوع الحساب : <code>{plan_label}</code></b>\n"
        f"<b>🚀 ︙ التشغيل المستمر : 24/7 (<code>{uptime_str}</code>)</b>\n\n"
        f"<b>💻 ︙ تحكم الآن بكافة الأقسام عبر الأزرار أدناه 👇</b>"
    )


def notify_new_user_to_admins(uid: int, first_name_raw: str, last_name_raw: str, username: str):
    day2, _ = get_date_strings()
    full_name = esc(f"{first_name_raw} {last_name_raw}".strip())
    uname_txt = f"@{esc(username)}" if username else "لا يوجد"
    cap = (
        f"➖ <b>تم دخول شخص جديد إلى البوت 👤•</b>\n"
        f"➖ <b>الاسم:</b> <a href=\"tg://user?id={uid}\">{full_name}</a> 📝•\n"
        f"➖ <b>الحالة:</b> تم التحقق ✅•\n"
        f"➖ <b>الآيدي:</b> <code>{uid}</code> 🆔•\n"
        f"➖ <b>المعرف:</b> {uname_txt} 📮•\n"
        f"📆 <b>التاريخ:</b> {day2}"
    )
    kb = build_keyboard([[{"text": "👤 كشف العضو", "url": f"tg://openmessage?user_id={uid}"}]])
    targets = []
    if CHANNEL_EHAB_ME:
        targets.append(CHANNEL_EHAB_ME)
    for adm in get_admins():
        if str(adm) not in targets:
            targets.append(adm)
    for target in targets:
        try:
            photos = bot.get_user_profile_photos(uid, limit=1)
            if photos and photos.total_count > 0:
                bot.send_photo(target, photos.photos[0][-1].file_id, caption=cap, parse_mode="HTML", reply_markup=kb)
            else:
                bot.send_message(target, cap, parse_mode="HTML", reply_markup=kb)
            break
        except Exception:
            continue


# ==============================================================================
# 8. مسار /start و /admin
# ==============================================================================
@bot.message_handler(commands=["start", "admin"])
def start_cmd(msg):
    try:
        uid = msg.from_user.id
        cid = msg.chat.id
        first_name_raw = msg.from_user.first_name or "مستخدم"
        clear_user_flow(uid)

        if is_bot_locked() and not is_admin(uid):
            del_msg(cid, msg.message_id)
            locked_msg(cid)
            return

        u_data, is_new = ensure_tg_user(msg.from_user)
        if is_new:
            threading.Thread(
                target=notify_new_user_to_admins,
                args=(uid, first_name_raw, msg.from_user.last_name or "", msg.from_user.username or ""),
                daemon=True
            ).start()

        if int(u_data.get("is_banned", 0)) == 1 and not is_admin(uid):
            send_msg(cid, deco("🚫 محظور", "عذراً، تم حظرك من استخدام البوت.", first_name_raw))
            return

        if not check_sub(uid):
            sub_msg(cid)
            return

        del_msg(cid, msg.message_id)
        if (msg.text or "").startswith("/admin") and is_admin(uid):
            admin_panel_by_chat(cid, first_name_raw)
            return

        send_msg(
            cid,
            deco("🏠 القائمة الرئيسية", build_home_text(uid, first_name_raw, cid), first_name_raw),
            main_kb(uid),
            effect_id=FIRE_EFFECT_ID
        )
    except Exception as err:
        log_security(f"START_ERROR uid={getattr(msg.from_user, 'id', '?')} err={err}")
        send_msg(msg.chat.id, deco("⚠️ تنبيه", "حدث خطأ مؤقت أثناء تشغيل القائمة، أعد المحاولة."))


# ==============================================================================
# 9. تدفق إنشاء السيرفر والرفع التلقائي (بايثون / جافا سكريبت)
# ==============================================================================
def open_upload_type_menu(cid: int, uid: int, first_name_raw: str, message_id: int | None = None):
    clear_user_flow(uid)
    if message_id:
        del_msg(cid, message_id)
    text = (
        "اختر نوع السيرفر الذي تريد إنشاءه والرفع إليه:\n\n"
        "• <b>🐍 بايثون (Python)</b>: ملفات <code>.py</code> و <code>requirements.txt</code>.\n"
        "• <b>🟨 جافا سكريبت (JS)</b>: ملفات <code>.js</code> و <code>package.json</code>."
    )
    m = send_msg(cid, deco("📤 رفع ملف", text, first_name_raw), upload_type_kb(), effect_id=FIRE_EFFECT_ID)
    save_message(cid, m.message_id)


def start_server_name_prompt(call, runtime: str):
    uid = call.from_user.id
    cid = call.message.chat.id
    first_name_raw = call.from_user.first_name or "مستخدم"
    rt = normalize_runtime(runtime)
    rt_label = "🟨 جافا سكريبت (JavaScript)" if rt == "javascript" else "🐍 بايثون (Python)"

    with lock:
        user_flow_state[uid] = {
            "step": "awaiting_server_name",
            "runtime": rt,
        }
        _cancelled_users.discard(uid)

    del_msg(cid, call.message.message_id)
    m = send_msg(
        cid,
        deco(
            f"✏️ اسم السيرفر ({rt_label})",
            f"لقد اخترت <b>{rt_label}</b>.\n\n"
            f"اكتب <b>اسم السيرفر</b> مباشرة الآن وأرسله:",
            first_name_raw
        ),
        cancel_kb(),
        effect_id=FIRE_EFFECT_ID
    )
    save_message(cid, m.message_id)


def handle_server_name_input(msg):
    uid = msg.from_user.id
    cid = msg.chat.id
    first_name_raw = msg.from_user.first_name or "مستخدم"
    raw_name = (msg.text or "").strip()
    del_msg(cid, msg.message_id)

    with lock:
        st = user_flow_state.get(uid)
    if not st or st.get("step") != "awaiting_server_name":
        return

    folder = sanitize_folder_name(raw_name)
    if not folder or len(folder) < 2:
        m = send_msg(
            cid,
            deco("❌ اسم غير صالح", "اكتب اسماً واضحاً للسيرفر (أحرف إنجليزية أو أرقام أو _ أو - ، حرفين على الأقل):", first_name_raw),
            cancel_kb(),
        )
        save_message(cid, m.message_id)
        return

    rt = normalize_runtime(st["runtime"])
    rt_label = "🟨 جافا سكريبت (JavaScript)" if rt == "javascript" else "🐍 بايثون (Python)"
    with lock:
        user_flow_state[uid] = {
            "step": "awaiting_confirm_create",
            "runtime": rt,
            "raw_name": raw_name,
            "folder": folder,
        }

    text = (
        f"هل أنت متأكد من إنشاء السيرفر بالبيانات التالية؟\n\n"
        f"• <b>اسم السيرفر:</b> <code>{escape(raw_name)}</code>\n"
        f"• <b>اسم المجلد:</b> <code>{escape(folder)}</code>\n"
        f"• <b>النوع:</b> <b>{rt_label}</b>\n\n"
        f"قم بعمل تأكيد عبر الضغط على زر <b>✅ تأكيد إنشاء السيرفر</b>:"
    )
    send_msg(cid, deco("🔔 تأكيد إنشاء السيرفر", text, first_name_raw), confirm_server_kb(rt), effect_id=FIRE_EFFECT_ID)


def confirm_create_server_callback(call, runtime: str):
    uid = call.from_user.id
    cid = call.message.chat.id
    first_name_raw = call.from_user.first_name or "مستخدم"

    with lock:
        st = user_flow_state.get(uid)
    if not st or st.get("step") != "awaiting_confirm_create":
        bot.answer_callback_query(call.id, "⚠️ انتهت مهلة التأكيد، ابدأ من جديد.", show_alert=True)
        return

    rt = normalize_runtime(st.get("runtime", runtime))
    raw_name = st.get("raw_name") or st.get("folder")
    ok, msg_txt, srv = create_user_server(str(uid), raw_name, rt)
    del_msg(cid, call.message.message_id)

    if not ok or not srv:
        clear_user_flow(uid)
        send_msg(cid, deco("❌ تعذر الإنشاء", msg_txt, first_name_raw), upload_type_kb())
        return

    with lock:
        user_flow_state[uid] = {
            "step": "awaiting_server_file_upload",
            "srv_id": srv["id"],
            "runtime": rt,
            "folder": srv["folder"],
        }

    rt_label = "🟨 جافا سكريبت (JavaScript)" if rt == "javascript" else "🐍 بايثون (Python)"
    exts_hint = "<code>.py</code> أو <code>requirements.txt</code>" if rt == "python" else "<code>.js</code> أو <code>package.json</code>"
    text = (
        f"تم إنشاء السيرفر بنجاح! 🎉\n\n"
        f"• <b>السيرفر:</b> <code>{escape(srv['name'])}</code>\n"
        f"• <b>النوع:</b> <b>{rt_label}</b>\n"
        f"• <b>المسار:</b> <code>{escape(srv['dir'])}</code>\n\n"
        f"📤 يمكنك الآن رفع ملفاتك تلقائياً هنا مباشرة — أرسل ملف {exts_hint}:"
    )
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(btn("🖥️ إدارة السيرفر", callback_data=f"srv_manage:{srv['id']}"))
    kb.add(btn("🏠 القائمة الرئيسية", callback_data="nav_main"))
    send_msg(cid, deco("✅ تم إنشاء السيرفر بنجاح", text, first_name_raw), kb, effect_id=FIRE_EFFECT_ID)


def handle_auto_server_file_upload(msg):
    uid = msg.from_user.id
    cid = msg.chat.id
    first_name_raw = msg.from_user.first_name or "مستخدم"

    with lock:
        st = user_flow_state.get(uid)
    if not st or st.get("step") != "awaiting_server_file_upload":
        return

    srv = get_server_by_id(st.get("srv_id", ""))
    if not srv:
        clear_user_flow(uid)
        send_msg(cid, deco("❌ خطأ", "السيرفر غير موجود.", first_name_raw), back_kb("nav_main"))
        return

    if not msg.document:
        send_msg(cid, deco("📎 أرسل ملفاً", "يرجى إرسال الملف كمستند (Document) لرفعه تلقائياً إلى السيرفر.", first_name_raw), back_kb("nav_main"))
        return

    doc = msg.document
    fname = safe_name(doc.file_name or "")
    rt = normalize_runtime(srv.get("runtime"))
    if not fname:
        send_msg(cid, deco("❌ اسم ملف غير صالح", "اسم الملف غير مقبول.", first_name_raw), back_kb("nav_main"))
        return

    try:
        finfo = bot.get_file(doc.file_id)
        raw_bytes = bot.download_file(finfo.file_path)
    except Exception as e:
        log_security(f"TG_DOWNLOAD_ERR uid={uid} err={e}")
        send_msg(cid, deco("❌ فشل التحميل", "تعذر تحميل الملف من تيليجرام.", first_name_raw), back_kb("nav_main"))
        return

    if fname.endswith((".py", ".js", ".mjs", ".cjs", ".json", ".txt", ".env")):
        text_content = raw_bytes.decode("utf-8", errors="replace")
        if not enforce_security_or_ban(uid, text_content, fname, cid, first_name_raw, expected_runtime=rt):
            return

    ok, info_msg, dest_path = save_file_to_server(srv, fname, raw_bytes)
    if not ok:
        send_msg(cid, deco("❌ فشل الرفع", info_msg, first_name_raw), back_kb("nav_main"))
        return

    auto_started = False
    start_msg = ""
    if fname.endswith((".py", ".js", ".mjs", ".cjs")):
        auto_started, start_msg = run_server_process(srv)

    status_line = "🟢 تم تشغيل السيرفر تلقائياً!" if auto_started else f"ℹ️ الحالة: {escape(start_msg)}"
    text = (
        f"تم رفع الملف <code>{escape(fname)}</code> تلقائياً إلى السيرفر <code>{escape(srv['name'])}</code>!\n\n"
        f"• <b>المسار الكامل:</b> <code>{escape(dest_path)}</code>\n"
        f"• <b>التشغيل:</b> {status_line}\n\n"
        f"يمكنك إرسال ملف آخر الآن أو التحكم بالسيرفر:"
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("▶️ تشغيل / إعادة تشغيل", callback_data=f"srv_run:{srv['id']}"),
        btn("⏹ إيقاف", callback_data=f"srv_stop:{srv['id']}"),
    )
    kb.add(btn("🏠 القائمة الرئيسية", callback_data="nav_main"))
    send_msg(cid, deco("📤 تم الرفع بنجاح", text, first_name_raw), kb, effect_id=FIRE_EFFECT_ID)


# ==============================================================================
# 10. معالج الرسائل وموجه الأزرار
# ==============================================================================
@bot.message_handler(content_types=["text", "document", "photo"], func=lambda m: True)
def general_message_router(msg):
    uid = msg.from_user.id
    cid = msg.chat.id
    first_name_raw = msg.from_user.first_name or "مستخدم"

    if is_bot_locked() and not is_admin(uid):
        locked_msg(cid)
        return

    u_data, _ = ensure_tg_user(msg.from_user)
    if int(u_data.get("is_banned", 0)) == 1 and not is_admin(uid):
        return

    if not check_sub(uid):
        sub_msg(cid)
        return

    with lock:
        st = user_flow_state.get(uid)

    if st:
        step = st.get("step")
        if step == "awaiting_server_name" and msg.content_type == "text":
            handle_server_name_input(msg)
            return
        if step == "awaiting_server_file_upload" and msg.content_type == "document":
            handle_auto_server_file_upload(msg)
            return


@bot.callback_query_handler(func=lambda call: True)
def callback_router(call):
    uid = call.from_user.id
    cid = call.message.chat.id
    data = call.data or ""
    first_name_raw = call.from_user.first_name or "مستخدم"

    try:
        if is_bot_locked() and not is_admin(uid):
            bot.answer_callback_query(call.id, "🔒 البوت مغلق حالياً للصيانة!", show_alert=True)
            locked_msg(cid)
            return

        u_data, _ = ensure_tg_user(call.from_user)
        if int(u_data.get("is_banned", 0)) == 1 and not is_admin(uid):
            bot.answer_callback_query(call.id, "🚫 أنت محظور من استخدام البوت.", show_alert=True)
            return

        if data == "check_sub":
            if check_sub(uid):
                bot.answer_callback_query(call.id, "✅ تم التحقق من الاشتراك!")
                del_msg(cid, call.message.message_id)
                send_msg(cid, deco("🏠 القائمة الرئيسية", build_home_text(uid, first_name_raw, cid), first_name_raw), main_kb(uid))
            else:
                bot.answer_callback_query(call.id, "❌ اشترك في جميع القنوات أولاً.", show_alert=True)
            return

        if not check_sub(uid):
            bot.answer_callback_query(call.id, "❌ يجب الاشتراك في القنوات أولاً.", show_alert=True)
            sub_msg(cid)
            return

        if data in ("cancel", "user_home", "nav_main", "back_main"):
            set_cancel(uid, True)
            bot.answer_callback_query(call.id, "🏠 القائمة الرئيسية")
            del_msg(cid, call.message.message_id)
            send_msg(cid, deco("🏠 القائمة الرئيسية", build_home_text(uid, first_name_raw, cid), first_name_raw), main_kb(uid), effect_id=FIRE_EFFECT_ID)
            return

        if data in ("upload_file_menu", "nav_upload", "nav_upload_py", "nav_upload_js"):
            bot.answer_callback_query(call.id)
            open_upload_type_menu(cid, uid, first_name_raw, call.message.message_id)
            return

        if data.startswith("srv_create_pick:"):
            rt = data.split(":", 1)[1]
            bot.answer_callback_query(call.id)
            start_server_name_prompt(call, rt)
            return

        if data.startswith("srv_confirm_create:"):
            rt = data.split(":", 1)[1]
            bot.answer_callback_query(call.id, "⏳ جاري إنشاء السيرفر...")
            confirm_create_server_callback(call, rt)
            return

        if data == "my_servers":
            bot.answer_callback_query(call.id)
            srvs = get_user_servers(str(uid))
            if not srvs:
                kb = types.InlineKeyboardMarkup()
                kb.add(btn("📤 إنشاء سيرفر الآن", callback_data="upload_file_menu"))
                kb.add(btn("🔙 رجوع", callback_data="nav_main"))
                del_msg(cid, call.message.message_id)
                send_msg(cid, deco("🖥️ سيرفراتي", "لا تملك أي سيرفر بعد. اضغط على (📤 رفع ملف) لإنشاء سيرفر بايثون أو جافا سكريبت.", first_name_raw), kb)
                return
            kb = types.InlineKeyboardMarkup(row_width=1)
            for s in srvs:
                st_lbl = "🟢 يعمل" if get_server_runtime_status(s) == "Running" else "🔴 متوقف"
                rt_icon = "🟨" if normalize_runtime(s.get("runtime")) == "javascript" else "🐍"
                s_title = s.get("name") or s["folder"]
                kb.add(btn(f"{st_lbl} | {rt_icon} {s_title}", callback_data=f"srv_manage:{s['id']}"))
            kb.add(btn("📤 إنشاء سيرفر جديد", callback_data="upload_file_menu"))
            kb.add(btn("🔙 رجوع", callback_data="nav_main"))
            del_msg(cid, call.message.message_id)
            send_msg(cid, deco("🖥️ سيرفراتي", f"عدد السيرفرات: <code>{len(srvs)}</code>", first_name_raw), kb)
            return

        if data.startswith("srv_manage:"):
            sid = data.split(":", 1)[1]
            srv = get_server_by_id(sid)
            if not srv or (str(srv.get("owner")) != str(uid) and not is_admin(uid)):
                bot.answer_callback_query(call.id, "❌ السيرفر غير موجود أو لا تملك صلاحية.", show_alert=True)
                return
            bot.answer_callback_query(call.id)
            rt = normalize_runtime(srv.get("runtime"))
            with lock:
                user_flow_state[uid] = {
                    "step": "awaiting_server_file_upload",
                    "srv_id": sid,
                    "runtime": rt,
                    "folder": srv.get("folder", ""),
                }
            st_lbl = "🟢 يعمل" if get_server_runtime_status(srv) == "Running" else "🔴 متوقف"
            txt = (
                f"• <b>الاسم:</b> <code>{escape(srv.get('name', ''))}</code>\n"
                f"• <b>النوع:</b> <code>{escape(rt)}</code>\n"
                f"• <b>الحالة:</b> {st_lbl}\n"
                f"• <b>ملف البدء:</b> <code>{escape(srv.get('startup_file', ''))}</code>\n"
                f"• <b>المسار:</b> <code>{escape(srv.get('dir', ''))}</code>\n\n"
                f"📤 أرسل أي ملف الآن لرفعه تلقائياً داخل هذا السيرفر."
            )
            kb = types.InlineKeyboardMarkup(row_width=2)
            kb.add(
                btn("▶️ تشغيل", callback_data=f"srv_run:{sid}"),
                btn("⏹ إيقاف", callback_data=f"srv_stop:{sid}"),
            )
            kb.add(
                btn("🗑️ حذف السيرفر", callback_data=f"srv_del:{sid}"),
                btn("🔙 رجوع", callback_data="my_servers"),
            )
            del_msg(cid, call.message.message_id)
            send_msg(cid, deco("🖥️ إدارة السيرفر", txt, first_name_raw), kb)
            return

        if data.startswith("srv_run:"):
            sid = data.split(":", 1)[1]
            srv = get_server_by_id(sid)
            if not srv or (str(srv.get("owner")) != str(uid) and not is_admin(uid)):
                bot.answer_callback_query(call.id, "❌ صلاحية مرفوضة", show_alert=True)
                return
            ok, m_txt = run_server_process(srv)
            bot.answer_callback_query(call.id, f"✅ {m_txt}" if ok else f"❌ {m_txt}", show_alert=True)
            return

        if data.startswith("srv_stop:"):
            sid = data.split(":", 1)[1]
            srv = get_server_by_id(sid)
            if not srv or (str(srv.get("owner")) != str(uid) and not is_admin(uid)):
                bot.answer_callback_query(call.id, "❌ صلاحية مرفوضة", show_alert=True)
                return
            stop_server_process(sid)
            bot.answer_callback_query(call.id, "⏹ تم إيقاف السيرفر.", show_alert=True)
            return

        if data.startswith("srv_del:"):
            sid = data.split(":", 1)[1]
            srv = get_server_by_id(sid)
            if not srv or (str(srv.get("owner")) != str(uid) and not is_admin(uid)):
                bot.answer_callback_query(call.id, "❌ صلاحية مرفوضة", show_alert=True)
                return
            stop_server_process(sid)
            try:
                if os.path.isdir(srv.get("dir", "")):
                    shutil.rmtree(srv["dir"], ignore_errors=True)
            except Exception:
                pass
            with lock:
                sdb = read_json(SERVERS_DB)
                sdb.pop(sid, None)
                write_json(SERVERS_DB, sdb)
            clear_user_flow(uid)
            bot.answer_callback_query(call.id, "🗑️ تم حذف السيرفر.", show_alert=True)
            del_msg(cid, call.message.message_id)
            send_msg(cid, deco("🗑️ تم الحذف", "تم حذف السيرفر وملفاته بنجاح.", first_name_raw), back_kb("my_servers"))
            return

        if data == "nav_wallet":
            users = read_json(USERS_DB)
            u = users.get(str(uid), {})
            status_str = "أدمن مجاني 👑" if is_admin(uid) else "حساب نشط ✅"
            txt = (
                f"• <b>النقاط:</b> <code>{u.get('points', 0)}</code>\n"
                f"• <b>الرصيد المالي:</b> <code>{u.get('balance', 0.0)}</code> ₽\n"
                f"• <b>الحالة:</b> {status_str}"
            )
            del_msg(cid, call.message.message_id)
            send_msg(cid, deco("💼 محفظتي", txt, first_name_raw), back_kb("nav_main"))
            return

        if data == "nav_stats":
            users = read_json(USERS_DB)
            u = users.get(str(uid), {})
            srvs = get_user_servers(str(uid))
            uname_str = u.get("username") or "لا يوجد"
            jdate_str = u.get("join_date") or "اليوم"
            txt = (
                f"• <b>الآيدي:</b> <code>{uid}</code>\n"
                f"• <b>المعرف:</b> @{esc(uname_str)}\n"
                f"• <b>تاريخ الانضمام:</b> <code>{jdate_str}</code>\n"
                f"• <b>عدد السيرفرات:</b> <code>{len(srvs)}</code>\n"
                f"• <b>النقاط:</b> <code>{u.get('points', 0)}</code>"
            )
            del_msg(cid, call.message.message_id)
            send_msg(cid, deco("📊 حسابي", txt, first_name_raw), back_kb("nav_main"))
            return

        if data in ("nav_help", "ehab_5_e"):
            txt = (
                "1. اضغط <b>📤 رفع ملف</b> واختر <b>بايثون</b> أو <b>جافا سكريبت</b>.\n"
                "2. اكتب اسم السيرفر مباشرة ثم اضغط <b>✅ تأكيد إنشاء السيرفر</b>.\n"
                "3. أرسل ملفاتك تلقائياً ليتم حفظها وتشغيلها داخل مجلد معزول مع مراقبة مستمرة 24/7."
            )
            del_msg(cid, call.message.message_id)
            send_msg(cid, deco("📜 الشروط والتعليمات", txt, first_name_raw), back_kb("nav_main"))
            return

        if data == "nav_files":
            srvs = get_user_servers(str(uid))
            files_list = []
            for s in srvs:
                sdir = s.get("dir", "")
                if os.path.isdir(sdir):
                    for fn in sorted(os.listdir(sdir)):
                        if fn not in ("meta.json", "server.log"):
                            files_list.append(f"• <code>{escape(s['folder'])}/{escape(fn)}</code>")
            body = "\n".join(files_list[:30]) if files_list else "لا توجد ملفات مرفوعة في سيرفراتك حالياً."
            del_msg(cid, call.message.message_id)
            send_msg(cid, deco("📁 ملفاتي", body, first_name_raw), back_kb("nav_main"))
            return

        if data == "admin_system_status":
            if not is_admin(uid):
                bot.answer_callback_query(call.id, "❌ للمشرفين فقط.", show_alert=True)
                return
            mem = psutil.virtual_memory()
            disk = psutil.disk_usage(BASE_DIR)
            cpu = psutil.cpu_percent(interval=0.2)
            uptime_str = format_uptime(time.time() - BOOT_TIME)
            txt = (
                f"• <b>CPU:</b> <code>{cpu:.1f}%</code>\n"
                f"• <b>RAM:</b> <code>{mem.percent}%</code>\n"
                f"• <b>Disk:</b> <code>{disk.percent}%</code>\n"
                f"• <b>مدة التشغيل:</b> <code>{uptime_str}</code>\n"
                f"• <b>السيرفرات النشطة:</b> <code>{len(running_procs)}</code>\n"
                f"• <b>النظام:</b> <code>{platform.system()} {platform.release()}</code>"
            )
            del_msg(cid, call.message.message_id)
            send_msg(cid, deco("💻 حالة النظام", txt, first_name_raw), back_kb("nav_main"))
            return

        if data == "nav_admin":
            if not is_admin(uid):
                bot.answer_callback_query(call.id, "❌ للمشرفين فقط.", show_alert=True)
                return
            del_msg(cid, call.message.message_id)
            admin_panel_by_chat(cid, first_name_raw)
            return

        if data == "adm_maintenance_on" and is_admin(uid):
            s = get_settings()
            s["bot_locked"] = True
            save_settings(s)
            bot.answer_callback_query(call.id, "🔒 تم تفعيل وضع الصيانة.", show_alert=True)
            del_msg(cid, call.message.message_id)
            admin_panel_by_chat(cid, first_name_raw)
            return

        if data == "adm_maintenance_off" and is_admin(uid):
            s = get_settings()
            s["bot_locked"] = False
            save_settings(s)
            bot.answer_callback_query(call.id, "🔓 تم إلغاء وضع الصيانة.", show_alert=True)
            del_msg(cid, call.message.message_id)
            admin_panel_by_chat(cid, first_name_raw)
            return

        if data == "adm_speedup" and is_admin(uid):
            gc.collect()
            bot.answer_callback_query(call.id, "⚡ تم تحسين الذاكرة.", show_alert=True)
            return

        bot.answer_callback_query(call.id, "ℹ️ تم تنفيذ الطلب.")
    except Exception as err:
        log_security(f"CALLBACK_ERR uid={uid} data={data} err={err}")
        try:
            bot.answer_callback_query(call.id, "⚠️ حدث خطأ أثناء معالجة الزر.", show_alert=True)
        except Exception:
            pass


def admin_panel_by_chat(cid: int, first_name_raw: str):
    users = read_json(USERS_DB)
    srvs = read_json(SERVERS_DB)
    locked = is_bot_locked()
    maint_str = "مفعل 🔒" if locked else "متوقف 🔓"
    uptime_str = format_uptime(time.time() - BOOT_TIME)
    txt = (
        f"• <b>المستخدمون:</b> <code>{len(users)}</code>\n"
        f"• <b>السيرفرات:</b> <code>{len(srvs)}</code>\n"
        f"• <b>العمليات النشطة:</b> <code>{len(running_procs)}</code>\n"
        f"• <b>مدة التشغيل:</b> <code>{uptime_str}</code>\n"
        f"• <b>وضع الصيانة:</b> {maint_str}"
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("🔒 تفعيل الصيانة", callback_data="adm_maintenance_on"),
        btn("🔓 إيقاف الصيانة", callback_data="adm_maintenance_off"),
    )
    kb.add(
        btn("⚡ تحسين الذاكرة", callback_data="adm_speedup"),
        btn("💻 حالة النظام", callback_data="admin_system_status"),
    )
    kb.add(btn("🔙 القائمة الرئيسية", callback_data="nav_main"))
    send_msg(cid, deco("⚙️ لوحة الإدارة", txt, first_name_raw), kb)


# ==============================================================================
# 11. مسارات الويب و API وخدمات البقاء حياً (Health & KeepAlive)
# ==============================================================================
def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            if request.path.startswith("/api/") or request.headers.get("X-Requested-With") == "XMLHttpRequest":
                return jsonify({"success": False, "message": "Unauthorized"}), 401
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper


@app.route("/health")
@app.route("/ping")
def health_check():
    return jsonify({
        "status": "ok",
        "service": "24/7 HostBot & WebPanel",
        "uptime": format_uptime(time.time() - BOOT_TIME),
        "active_servers": len(running_procs),
    }), 200


@app.route("/")
@app.route("/index.html")
@app.route("/login")
@app.route("/create")
@app.route("/admin")
def serve_spa():
    index_file = os.path.join(BASE_DIR, "index.html")
    if os.path.isfile(index_file):
        return send_from_directory(BASE_DIR, "index.html")
    return jsonify({"success": True, "service": "HostBot Running 24/7"}), 200


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    ip = get_client_ip()
    if is_rate_limited(f"login:{ip}", max_requests=10, window_seconds=120):
        return jsonify({"success": False, "message": "محاولات كثيرة، حاول لاحقاً"}), 429

    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if username.lower() == ADMIN_USERNAME.lower() and check_password_hash(ADMIN_PASSWORD_HASH, password):
        session.clear()
        session.permanent = True
        session["user"] = {"username": ADMIN_USERNAME, "is_admin": True}
        return jsonify({"success": True, "username": ADMIN_USERNAME, "is_admin": True})

    users = read_json(USERS_DB)
    for uid_k, u in users.items():
        if isinstance(u, dict) and (u.get("username") or "").lower() == username.lower():
            if int(u.get("is_banned", 0)) == 1:
                return jsonify({"success": False, "message": "الحساب محظور"}), 403
            pw_hash = u.get("password_hash", "")
            if pw_hash and check_password_hash(pw_hash, password):
                session.clear()
                session.permanent = True
                session["user"] = {"username": u.get("username"), "uid": uid_k, "is_admin": False}
                return jsonify({"success": True, "username": u.get("username"), "is_admin": False})

    return jsonify({"success": False, "message": "بيانات الدخول غير صحيحة"}), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/api/servers", methods=["GET", "POST"])
@login_required
def api_servers():
    u_sess = session.get("user") or {}
    owner = u_sess.get("uid") or u_sess.get("username") or "guest"
    if request.method == "GET":
        all_srvs = list(read_json(SERVERS_DB).values())
        if u_sess.get("is_admin"):
            return jsonify({"success": True, "servers": all_srvs})
        return jsonify({"success": True, "servers": [s for s in all_srvs if str(s.get("owner")) == str(owner)]})

    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    rt = normalize_runtime(data.get("runtime"))
    ok, msg_txt, srv = create_user_server(str(owner), name, rt)
    if not ok:
        return jsonify({"success": False, "message": msg_txt}), 400
    return jsonify({"success": True, "server": srv})


@app.route("/api/servers/<srv_id>/control", methods=["POST"])
@login_required
def api_server_control(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "message": "Server not found"}), 404
    u_sess = session.get("user") or {}
    owner = u_sess.get("uid") or u_sess.get("username")
    if not u_sess.get("is_admin") and str(srv.get("owner")) != str(owner):
        return jsonify({"success": False, "message": "Forbidden"}), 403

    action = ((request.get_json(silent=True) or {}).get("action") or "").lower()
    if action == "stop":
        stop_server_process(srv_id)
        return jsonify({"success": True, "status": "Offline"})
    if action in ("start", "restart"):
        ok, m_txt = run_server_process(srv)
        return jsonify({"success": ok, "message": m_txt, "status": get_server_runtime_status(srv)})
    return jsonify({"success": False, "message": "Invalid action"}), 400


# ==============================================================================
# 12. مراقبة العمليات وإبقاء الخدمة حية 24/7 + إطلاق البوت
# ==============================================================================
def monitor():
    while True:
        try:
            servers_map = read_json(SERVERS_DB)
            with _state_lock:
                tracked_ids = list(running_procs.keys())

            for sid in tracked_ids:
                with _state_lock:
                    proc, logf = running_procs.get(sid, (None, None))
                if not proc or proc.poll() is not None:
                    with _state_lock:
                        running_procs.pop(sid, None)
                    try:
                        if logf:
                            logf.close()
                    except Exception:
                        pass

                    srv = servers_map.get(sid)
                    if AUTO_RESTART_SERVERS and srv and not srv.get("banned") and server_states.get(sid) == "Running":
                        log_security(f"AUTO_RESTART_SERVER sid={sid}")
                        run_server_process(srv)
                    else:
                        with _state_lock:
                            server_states[sid] = "Offline"
        except Exception as err:
            log_security(f"MONITOR_ERR: {err}")
        time.sleep(15)


def keepalive_worker():
    port = int(os.environ.get("PORT", os.environ.get("SERVER_PORT", 30170)))
    external_url = (
        os.environ.get("RENDER_EXTERNAL_URL")
        or os.environ.get("APP_URL")
        or os.environ.get("PUBLIC_URL")
        or ""
    ).strip().rstrip("/")

    while True:
        time.sleep(max(60, KEEPALIVE_INTERVAL))
        try:
            requests.get(f"http://127.0.0.1:{port}/health", timeout=8)
        except Exception:
            pass
        if external_url:
            try:
                requests.get(f"{external_url}/health", timeout=12)
            except Exception as err:
                log_security(f"KEEPALIVE_PING_ERR: {err}")


def run_telegram_bot():
    init_db()
    try:
        bot.remove_webhook()
    except Exception:
        pass

    while True:
        try:
            bot.infinity_polling(
                none_stop=True,
                interval=1,
                timeout=25,
                long_polling_timeout=25,
                skip_pending=True,
            )
        except Exception as e:
            log_security(f"TG_POLLING_ERR: {e}")
            time.sleep(3)


def ensure_background_services():
    global _BOT_STARTED_FLAG
    with _boot_guard_lock:
        if _BOT_STARTED_FLAG:
            return
        init_db()
        threading.Thread(target=monitor, daemon=True, name="ServerMonitor").start()
        threading.Thread(target=keepalive_worker, daemon=True, name="KeepAlive24x7").start()
        threading.Thread(target=run_telegram_bot, daemon=True, name="TelegramBotPolling").start()
        _BOT_STARTED_FLAG = True


# تشغيل الخدمات تلقائياً سواء تم التشغيل عبر Gunicorn أو مباشرة عبر Python
ensure_background_services()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", os.environ.get("SERVER_PORT", 30170)))
    app.run(host="0.0.0.0", port=port, debug=False)
