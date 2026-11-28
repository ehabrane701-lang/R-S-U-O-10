import ast
import gc
import hashlib
import html as html_lib
import json
import logging
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from functools import wraps
from html import escape

import psutil
import requests
import telebot
from telebot import types
from flask import Flask, send_from_directory, request, jsonify, redirect, session, Response, stream_with_context
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet

try:
    from bs4 import BeautifulSoup
except ImportError:
    BeautifulSoup = None

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("ai_repair")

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
CHANNEL_EHAB_12 = os.environ.get("CHANNEL_EHAB_12", "https://t.me/example_channel")
CHANNEL_EHAB_ME = os.environ.get("CHANNEL_EHAB_ME", "")

KEEPALIVE_INTERVAL = int(os.environ.get("KEEPALIVE_INTERVAL", "600"))
AUTO_RESTART_SERVERS = os.environ.get("AUTO_RESTART_SERVERS", "true").lower() == "true"

MAX_SERVERS_PER_USER = int(os.environ.get("MAX_SERVERS_PER_USER", "5"))
MAX_STORAGE_GB = int(os.environ.get("MAX_STORAGE_GB", "1000"))
MAX_STORAGE_BYTES = MAX_STORAGE_GB * (1024 ** 3)

for _dir in (
    USERS_ROOT, SERVERS_ROOT, DATA_DIR, LOGS_DIR, ENCRYPTED_DIR,
    DOWNLOAD_DIR, STORE_DIR, DEPS_CACHE_DIR, PENDING_UPLOADS_DIR, UPLOAD_FOLDER
):
    os.makedirs(_dir, mode=0o755, exist_ok=True)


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
ADMIN_USERNAME = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASS", "admin123")
ADMIN_PASSWORD_HASH = generate_password_hash(ADMIN_PASSWORD)

TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "8713349409:AAE44l_bVh70tHNABrQA0WbFPNA1JtnZrDM")
BOT_TOKEN = TELEGRAM_TOKEN
TELEGRAM_CHAT_ID = str(os.environ.get("TELEGRAM_CHAT_ID", "1002670694"))
ADMIN_ID = int(os.environ.get("ADMIN_ID", TELEGRAM_CHAT_ID if TELEGRAM_CHAT_ID.lstrip("-").isdigit() else "1002670694"))
API_URL = os.environ.get("API_URL", f"https://api.telegram.org/bot{BOT_TOKEN}/")

if not CHANNEL_EHAB_ME:
    CHANNEL_EHAB_ME = str(ADMIN_ID)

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
app.config["MAX_CONTENT_LENGTH"] = MAX_STORAGE_BYTES

bot = telebot.TeleBot(TELEGRAM_TOKEN, parse_mode="HTML", threaded=True)

# ==============================================================================
# 3. هياكل الحالة والأقفال والحماية (State, Locks & Security)
# ==============================================================================
lock = threading.RLock()
DATA_LOCK = lock
_state_lock = threading.RLock()
_boot_guard_lock = threading.Lock()
_BOT_STARTED_FLAG = False
BOOT_TIME = time.time()

USERS = {}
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
MAX_SINGLE_FILE_BYTES = MAX_STORAGE_BYTES

BLOCKED_CODE_PATTERNS = [
    r"\bmarshal\.loads\s*\(",
    r"\bzlib\.decompress\s*\(",
    r"\bctypes\.",
    r"\bchild_process\b",
    r"\bexecSync\s*\(",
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


def is_rate_limited(bucket_key: str, max_requests: int = 60, window_seconds: int = 60) -> bool:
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
    if size_bytes < 0:
        return False, "حجم الملف غير صالح"
    if size_bytes > MAX_SINGLE_FILE_BYTES:
        return False, f"حجم الملف يتجاوز الحد المسموح ({MAX_STORAGE_GB} GB)"
    ext = os.path.splitext(clean)[1].lower()
    if ext in DANGEROUS_EXTENSIONS:
        return False, f"امتداد الملف ({ext}) محظور لأسباب أمنية"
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

    limit = 25 if request.path.startswith("/api/auth/") else 240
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


def save_data():
    global USERS
    with DATA_LOCK:
        current = read_json(USERS_DB)
        if USERS:
            current.update(USERS)
            USERS = current
        write_json(USERS_DB, current)


DEFAULT_SETTINGS = {
    "keyboard_hidden": False,
    "bot_locked": False,
    "channels": [],
    "admins": [ADMIN_ID],
    "python_upload_price": 1.0,
    "js_upload_price": 1.0,
    "max_servers_per_user": MAX_SERVERS_PER_USER,
    "max_storage_gb": MAX_STORAGE_GB,
}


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
        write_json(SETTINGS_DB, dict(DEFAULT_SETTINGS))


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


def format_uptime(seconds: float) -> str:
    secs = max(0, int(seconds))
    days, rem = divmod(secs, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h {mins}m"
    return f"{hours}h {mins}m"


def format_storage_gb(num_bytes: int) -> str:
    gb = max(0.0, num_bytes / (1024 ** 3))
    if gb < 0.01 and num_bytes > 0:
        return f"{num_bytes / (1024 ** 2):.1f} MB"
    return f"{gb:.2f} GB"


def esc(v) -> str:
    return html_lib.escape(str(v if v is not None else ""))


def deco(title: str, body: str, user_name: str = "") -> str:
    header = f"<b>❖ {escape(title)} ❖</b>"
    if user_name:
        header += f"\n<i>👤 {escape(user_name)}</i>"
    return f"{header}\n━━━━━━━━━━━━━━━━━━━━\n{body}"


# ==============================================================================
# أوامر تيليجرام
# ==============================================================================
def register_bot_commands():
    commands = [
        types.BotCommand("start", "القائمة الرئيسية 🏡"),
        types.BotCommand("admin", "لوحة التحكم ⚙️"),
    ]
    try:
        bot.set_my_commands(commands)
    except Exception:
        try:
            requests.post(
                f"{API_URL}setMyCommands",
                json={
                    "commands": [
                        {"command": "start", "description": "القائمة الرئيسية 🏡"},
                        {"command": "admin", "description": "لوحة التحكم ⚙️"},
                    ]
                },
                timeout=15,
            )
        except Exception as e:
            logger.warning(f"setMyCommands error: {e}")


# ==============================================================================
# دوال الأزرار وتنسيق الكيبوردات
# ==============================================================================
def _style_prefix(style):
    mapping = {
        "success": "🟢 ",
        "danger": "🔴 ",
        "primary": "🔵 ",
        "warning": "🟡 ",
    }
    return mapping.get(style, "")


def btn(text, callback_data=None, url=None, style=None, icon_custom_emoji_id=None):
    kw = {}
    if callback_data is not None:
        kw["callback_data"] = str(callback_data)[:64]
    elif url is None:
        kw["callback_data"] = "noop"
    if url is not None:
        kw["url"] = str(url)
    display_text = text
    if style:
        prefix = _style_prefix(style)
        if prefix and not text.startswith(("🟢", "🔴", "🔵", "🟡")):
            display_text = f"{prefix}{text}"
    extra = {}
    if style is not None:
        extra["style"] = style
    if icon_custom_emoji_id is not None:
        extra["icon_custom_emoji_id"] = str(icon_custom_emoji_id)
    try:
        return types.InlineKeyboardButton(display_text, **kw, **extra)
    except TypeError:
        return types.InlineKeyboardButton(display_text, **kw)


def build_keyboard(structure: list) -> types.InlineKeyboardMarkup:
    markup = types.InlineKeyboardMarkup()
    for row in structure:
        buttons_in_row = [
            btn(
                text=item.get("text", ""),
                callback_data=item.get("callback_data"),
                url=item.get("url"),
                style=item.get("style"),
                icon_custom_emoji_id=item.get("icon_custom_emoji_id"),
            )
            for item in row
        ]
        if buttons_in_row:
            markup.row(*buttons_in_row)
    return markup


def build_inline_markup(rows: list) -> types.InlineKeyboardMarkup:
    return build_keyboard(rows)


def build_reply_markup(rows: list, resize: bool = True, persistent: bool = True) -> types.ReplyKeyboardMarkup:
    markup = types.ReplyKeyboardMarkup(resize_keyboard=resize, is_persistent=persistent)
    for row in rows:
        reply_row = [types.KeyboardButton(text=b["text"]) for b in row]
        markup.row(*reply_row)
    return markup


def send_msg(chat_id, text: str, reply_markup=None, effect_id=None):
    kwargs = {"parse_mode": "HTML", "disable_web_page_preview": True}
    if reply_markup is not None:
        kwargs["reply_markup"] = reply_markup
    if effect_id:
        kwargs["message_effect_id"] = effect_id
    try:
        return bot.send_message(chat_id, text, **kwargs)
    except TypeError:
        kwargs.pop("message_effect_id", None)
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
# 5. صلاحيات المستخدمين والإعدادات وحالة الكيبورد
# ==============================================================================
def get_settings() -> dict:
    s = read_json(SETTINGS_DB)
    merged = dict(DEFAULT_SETTINGS)
    merged.update(s)
    return merged


def save_settings(s: dict):
    merged = dict(DEFAULT_SETTINGS)
    merged.update(s or {})
    write_json(SETTINGS_DB, merged)


def load_settings() -> dict:
    with DATA_LOCK:
        if not os.path.isfile(SETTINGS_DB):
            save_settings(dict(DEFAULT_SETTINGS))
            return dict(DEFAULT_SETTINGS)
        return get_settings()


def set_keyboard_hidden_state(hidden: bool) -> dict:
    s = load_settings()
    s["keyboard_hidden"] = bool(hidden)
    save_settings(s)
    return s


def is_keyboard_hidden() -> bool:
    return bool(load_settings().get("keyboard_hidden", False))


def get_max_servers_limit() -> int:
    try:
        return max(1, int(get_settings().get("max_servers_per_user", MAX_SERVERS_PER_USER)))
    except Exception:
        return MAX_SERVERS_PER_USER


def get_max_storage_bytes() -> int:
    try:
        gb = max(1, int(get_settings().get("max_storage_gb", MAX_STORAGE_GB)))
        return gb * (1024 ** 3)
    except Exception:
        return MAX_STORAGE_BYTES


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


def register_user(m):
    global USERS
    try:
        uid = str(m.from_user.id)
        with DATA_LOCK:
            db_users = read_json(USERS_DB)
            db_users.update(USERS)
            is_new = uid not in db_users
            first = m.from_user.first_name or ""
            user = m.from_user.username or ""
            day2, _ = get_date_strings()

            if is_new:
                db_users[uid] = {
                    "tg_id": m.from_user.id,
                    "name": first,
                    "first_name": first or "مستخدم",
                    "last_name": m.from_user.last_name or "",
                    "username": user,
                    "points": 50,
                    "balance": 0.0,
                    "downloads": 0,
                    "game_wins": 0,
                    "lang": "ar",
                    "last": int(time.time()),
                    "date": day2,
                    "join_date": day2,
                    "is_banned": 0,
                    "expiry": None,
                    "notifications": True,
                }
                USERS = db_users
                write_json(USERS_DB, db_users)
            else:
                db_users[uid]["last"] = int(time.time())
                db_users[uid]["name"] = first
                db_users[uid]["first_name"] = first or db_users[uid].get("first_name", "مستخدم")
                db_users[uid]["username"] = user
                USERS = db_users
                write_json(USERS_DB, db_users)
            return db_users[uid], is_new
    except Exception as e:
        logger.warning(f"Register user error: {e}")
        return {}, False


def ensure_tg_user(tg_user) -> tuple[dict, bool]:
    class _MsgProxy:
        def __init__(self, u):
            self.from_user = u
    return register_user(_MsgProxy(tg_user))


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
# 6. مسارات التخزين وتشغيل سيرفرات Python و JavaScript وتثبيت المكاتب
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


def get_dir_size_bytes(path: str) -> int:
    if not path or not os.path.isdir(path):
        return 0
    total = 0
    for root, _, files in os.walk(path):
        for fn in files:
            fp = os.path.join(root, fn)
            try:
                if os.path.isfile(fp):
                    total += os.path.getsize(fp)
            except Exception:
                pass
    return total


def get_user_storage_used_bytes(owner_key: str) -> int:
    total = 0
    for srv in get_user_servers(str(owner_key)):
        total += get_dir_size_bytes(srv.get("dir", ""))
    user_root = get_user_servers_root(str(owner_key))
    if os.path.isdir(user_root):
        total = max(total, get_dir_size_bytes(user_root))
    return total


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


def create_user_server(owner_key: str, server_name: str, runtime: str, main_file: str | None = None, code: str | None = None) -> tuple[bool, str, dict | None]:
    rt = normalize_runtime(runtime)
    folder = sanitize_folder_name(server_name)
    if not folder or len(folder) < 2:
        folder = f"srv_{uuid.uuid4().hex[:6]}"

    with lock:
        max_srvs = get_max_servers_limit()
        if not is_admin(int(owner_key) if str(owner_key).lstrip("-").isdigit() else 0):
            current_count = len(get_user_servers(str(owner_key)))
            if current_count >= max_srvs:
                return False, f"لقد وصلت إلى الحد الأقصى المسموح وهو <b>{max_srvs}</b> سيرفرات لكل حساب.", None

        servers_db = read_json(SERVERS_DB)
        srv_id = f"srv_{uuid.uuid4().hex[:10]}"
        sdir = get_server_dir(owner_key, folder, rt)
        if os.path.exists(sdir):
            folder = f"{folder}_{uuid.uuid4().hex[:4]}"
            sdir = get_server_dir(owner_key, folder, rt)

        os.makedirs(sdir, exist_ok=True)
        default_startup = "main.py" if rt == "python" else "index.js"
        startup = safe_name(main_file) or default_startup
        if code is not None:
            starter_code = code
        else:
            starter_code = (
                'print("Python server is running!")\n'
                if rt == "python"
                else 'console.log("JavaScript server is running!");\n'
            )
        with open(os.path.join(sdir, startup), "w", encoding="utf-8") as sf:
            sf.write(starter_code)

        ensure_server_meta(owner_key, folder, rt, display_name=(server_name or folder).strip())

        record = {
            "id": srv_id,
            "owner": str(owner_key),
            "name": (server_name or folder).strip(),
            "folder": folder,
            "runtime": rt,
            "startup_file": startup,
            "dir": sdir,
            "storage_limit_gb": int(get_max_storage_bytes() / (1024 ** 3)),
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


def _append_server_log(log_path: str, text: str):
    try:
        with lock:
            with open(log_path, "a", encoding="utf-8", errors="replace") as f:
                f.write(text)
                f.flush()
    except Exception:
        pass


def _stream_cmd_to_log(cmd: list[str], cwd: str, log_path: str, timeout_sec: int = 240) -> int:
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    deadline = time.time() + timeout_sec
    try:
        if proc.stdout:
            for line in iter(proc.stdout.readline, ""):
                _append_server_log(log_path, line)
                if time.time() > deadline:
                    proc.kill()
                    _append_server_log(log_path, "[SYSTEM] Command timed out.\n")
                    break
        proc.wait(timeout=15)
    except Exception as e:
        _append_server_log(log_path, f"[SYSTEM] Stream error: {e}\n")
    return proc.returncode if proc.returncode is not None else 1


def run_server_process(srv: dict) -> tuple[bool, str]:
    sid = srv.get("id")
    if not sid:
        return False, "معرف السيرفر مفقود"
    if srv.get("banned"):
        return False, "السيرفر محظور"

    sdir = srv["dir"]
    os.makedirs(sdir, exist_ok=True)
    rt = normalize_runtime(srv.get("runtime"))
    default_start = "main.py" if rt == "python" else "index.js"
    startup = safe_name(srv.get("startup_file") or default_start)
    script_path = os.path.join(sdir, startup)
    if not os.path.isfile(script_path):
        with open(script_path, "w", encoding="utf-8") as f:
            f.write('print("Bot running")\n' if rt == "python" else 'console.log("Bot running");\n')

    stop_server_process(sid)
    log_path = os.path.join(sdir, "server.log")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    _append_server_log(log_path, f"\n[{now_str}] [BOOT] Preparing {startup} ({rt})...\n")

    with _state_lock:
        server_states[sid] = "Running"

    def _launch_worker():
        logf = None
        try:
            if rt == "python":
                req_file = os.path.join(sdir, "requirements.txt")
                if os.path.isfile(req_file):
                    _append_server_log(log_path, "[PIP] Installing dependencies from requirements.txt...\n")
                    rc = _stream_cmd_to_log(
                        [sys.executable, "-m", "pip", "install", "--no-input", "-r", "requirements.txt"],
                        sdir,
                        log_path,
                        timeout_sec=240,
                    )
                    _append_server_log(log_path, f"[PIP] Finished with exit code {rc}.\n")
                cmd = [sys.executable, "-u", script_path]
            else:
                node_bin = shutil.which("node")
                if not node_bin:
                    _append_server_log(log_path, "[ERROR] Node.js is not installed on this system.\n")
                    with _state_lock:
                        server_states[sid] = "Offline"
                    return
                pkg_file = os.path.join(sdir, "package.json")
                if os.path.isfile(pkg_file):
                    npm_bin = shutil.which("npm")
                    if npm_bin:
                        _append_server_log(log_path, "[NPM] Installing dependencies from package.json...\n")
                        rc = _stream_cmd_to_log([npm_bin, "install", "--no-audit", "--no-fund"], sdir, log_path, timeout_sec=240)
                        _append_server_log(log_path, f"[NPM] Finished with exit code {rc}.\n")
                cmd = [node_bin, script_path]

            _append_server_log(log_path, f"[EXEC] Starting bot/server process: {' '.join(cmd)}\n")
            env = os.environ.copy()
            env["PYTHONUNBUFFERED"] = "1"
            logf = open(log_path, "a", encoding="utf-8", errors="replace")
            proc = subprocess.Popen(
                cmd,
                cwd=sdir,
                stdin=subprocess.PIPE,
                stdout=logf,
                stderr=logf,
                text=True,
                bufsize=1,
                env=env,
            )
            with _state_lock:
                running_procs[sid] = (proc, logf)
                server_states[sid] = "Running"
            _append_server_log(log_path, f"[ONLINE] Bot/Server is running (PID={proc.pid}).\n")
        except Exception as e:
            _append_server_log(log_path, f"[ERROR] Failed to start server: {e}\n")
            with _state_lock:
                if sid not in running_procs:
                    server_states[sid] = "Offline"
            if logf:
                try:
                    logf.close()
                except Exception:
                    pass

    threading.Thread(target=_launch_worker, daemon=True, name=f"StartSrv-{sid}").start()
    return True, "تم بدء التهيئة وتثبيت المكاتب وتشغيل البوت مباشرة"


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
            if logf:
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
KEYBOARD_TOGGLE_ROW = [
    {"text": "⌨ إظهار الكيبورد", "callback_data": "show_keyboard", "style": "success"},
    {"text": "❌ إخفاء الكيبورد", "callback_data": "hide_keyboard", "style": "danger"},
]


def get_keyboard_control_inline_keyboard() -> list:
    return [KEYBOARD_TOGGLE_ROW]


def get_reply_keyboard_rows() -> list:
    return [
        [{"text": "🏠 الرئيسية"}],
        [{"text": "🎛️ لوحة التحكم"}],
    ]


def build_admin_keyboard() -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.row(btn("💻 حالة ونظام السيرفر", callback_data="admin_system_status", style="primary"))
    kb.row(
        btn("🔒 تفعيل وضع الصيانة", callback_data="admin_maintenance_on", style="danger"),
        btn("🔓 إلغاء وضع الصيانة", callback_data="admin_maintenance_off", style="success"),
    )
    kb.row(
        btn("🔄 إعادة تشغيل البوتات", callback_data="adm_restart_all", style="success"),
        btn("⏹ إيقاف كل البوتات", callback_data="adm_stop_all", style="danger"),
    )
    kb.row(
        btn("⚡ تسريع البوت", callback_data="adm_speedup", style="success"),
        btn("⎙● رجـــــوع ●⎙", callback_data="nav_main", style="primary"),
    )
    kb.row(
        btn("⌨ إظهار الكيبورد", callback_data="show_keyboard", style="success"),
        btn("❌ إخفاء الكيبورد", callback_data="hide_keyboard", style="danger"),
    )
    return kb


def main_kb(uid: int) -> types.InlineKeyboardMarkup:
    structure = [
        [{"text": "📤 رفع ملف", "callback_data": "upload_file_menu", "style": "success"}],
        [{"text": "🖥️ سيرفراتي", "callback_data": "my_servers", "style": "primary"}, {"text": "📁 ملفاتي", "callback_data": "nav_files", "style": "primary"}],
        [{"text": "💼 محفظتي", "callback_data": "nav_wallet", "style": "warning"}, {"text": "📊 حسابي", "callback_data": "nav_stats", "style": "primary"}],
        [{"text": "📜 الشروط والتعليمات", "callback_data": "ehab_5_e"}, {"text": "💻 حالة النظام", "callback_data": "admin_system_status", "style": "primary"}],
        [{"text": "👨‍💻 تواصل مع المطور", "url": DEV_TELEGRAM, "style": "primary"}],
    ]
    if is_admin(uid):
        structure.append([{"text": "⚙️ لوحة الإدارة", "callback_data": "nav_admin", "style": "warning"}])
    return build_keyboard(structure)


def upload_type_kb() -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("🐍 بايثون (Python)", callback_data="srv_create_pick:python", style="success"),
        btn("🟨 جافا سكريبت (JS)", callback_data="srv_create_pick:javascript", style="warning"),
    )
    kb.add(btn("🔙 رجوع للقائمة الرئيسية", callback_data="nav_main", style="primary"))
    return kb


def confirm_server_kb(runtime: str) -> types.InlineKeyboardMarkup:
    rt = normalize_runtime(runtime)
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("✅ تأكيد إنشاء السيرفر", callback_data=f"srv_confirm_create:{rt}", style="success"),
        btn("❌ إلغاء", callback_data="cancel", style="danger"),
    )
    return kb


def cancel_kb(data: str = "cancel") -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup()
    kb.add(btn("❌ إلغاء", callback_data=data, style="danger"))
    return kb


def back_kb(data: str = "nav_main") -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup()
    kb.add(btn("🔙 رجوع", callback_data=data, style="primary"))
    return kb


def send_telegram_api(method: str, params: dict = None):
    try:
        resp = requests.post(f"{API_URL}{method}", json=params or {}, timeout=30)
        return resp.json() if resp.ok else {"ok": False, "description": resp.text}
    except Exception as exc:
        return {"ok": False, "description": str(exc)}


def send_message(chat_id: int, text: str, inline_keyboard: list = None, use_reply_keyboard: bool = True):
    hidden = is_keyboard_hidden()
    if inline_keyboard:
        markup = build_inline_markup(inline_keyboard)
    elif use_reply_keyboard:
        markup = types.ReplyKeyboardRemove() if hidden else build_reply_markup(get_reply_keyboard_rows())
    else:
        markup = None

    try:
        return bot.send_message(
            chat_id=chat_id,
            text=text,
            parse_mode="HTML",
            reply_markup=markup,
            disable_web_page_preview=True,
        )
    except Exception:
        return send_telegram_api(
            "sendMessage",
            {
                "chat_id": chat_id,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
                "reply_markup": markup.to_json() if hasattr(markup, "to_json") else None,
            },
        )


def build_home_text(uid: int, first_name_raw: str, chat_id: int) -> str:
    users = read_json(USERS_DB)
    u = users.get(str(uid), {})
    max_srvs = get_max_servers_limit()
    max_gb = int(get_max_storage_bytes() / (1024 ** 3))
    used_str = format_storage_gb(get_user_storage_used_bytes(str(uid)))
    plan_label = "أدمن (مجاني 👑)" if is_admin(uid) else "مستخدم نشط ✅"
    srv_count = len(get_user_servers(str(uid)))
    uptime_str = format_uptime(time.time() - BOOT_TIME)
    balance_val = u.get("balance", 0.0)
    points_val = u.get("points", 0)
    return (
        f"<b>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</b>\n"
        f"<b>   🌟 أهلاً بك عزيزي  ⦗ {esc(first_name_raw)} ⦘ 🌟   </b>\n"
        f"<b>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</b>\n\n"
        f"<b>💌 ︙ ايدي المستخدم : <code>{chat_id}</code></b>\n"
        f"<b>💰 ︙ رصيدك المالي : <tg-spoiler>{balance_val}</tg-spoiler> ₽</b>\n"
        f"<b>💎 ︙ نقاطك : <code>{points_val}</code></b>\n"
        f"<b>🖥️ ︙ سيرفراتك : <code>{srv_count} / {max_srvs}</code></b>\n"
        f"<b>💾 ︙ المساحة : <code>{used_str} / {max_gb} GB</code></b>\n"
        f"<b>🏷 ︙ نوع الحساب : <code>{plan_label}</code></b>\n"
        f"<b>🚀 ︙ التشغيل المستمر : 24/7 (<code>{uptime_str}</code>)</b>\n\n"
        f"<b>💻 ︙ تحكم الآن بكافة الأقسام عبر الأزرار أدناه 👇</b>"
    )


# ==============================================================================
# 8. مسار /start و /admin ومعالجات تيليجرام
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

        u_data, _ = register_user(msg)
        if int(u_data.get("is_banned", 0)) == 1 and not is_admin(uid):
            send_msg(cid, deco("🚫 محظور", "عذراً، تم حظرك من استخدام البوت.", first_name_raw))
            return

        if not check_sub(uid):
            sub_msg(cid)
            return

        del_msg(cid, msg.message_id)
        if (msg.text or "").startswith("/admin"):
            if is_admin(uid):
                admin_panel_by_chat(cid, first_name_raw)
            else:
                send_message(cid, "<b>أهلاً بك!</b>")
            return

        send_msg(
            cid,
            deco("🏠 القائمة الرئيسية", build_home_text(uid, first_name_raw, cid), first_name_raw),
            main_kb(uid),
            effect_id=FIRE_EFFECT_ID
        )
    except Exception as err:
        log_security(f"START_ERROR err={err}")
        send_msg(msg.chat.id, deco("⚠️ تنبيه", "حدث خطأ مؤقت أثناء تشغيل القائمة، أعد المحاولة."))


def open_upload_type_menu(cid: int, uid: int, first_name_raw: str, message_id: int | None = None):
    clear_user_flow(uid)
    if message_id:
        del_msg(cid, message_id)
    max_srvs = get_max_servers_limit()
    max_gb = int(get_max_storage_bytes() / (1024 ** 3))
    text = (
        f"اختر نوع السيرفر الذي تريد إنشاءه والرفع إليه:\n"
        f"• <b>الحد المسموح:</b> <code>{max_srvs}</code> سيرفرات وسعة حتى <code>{max_gb} GB</code>.\n\n"
        "• <b>🐍 بايثون (Python)</b>: ملفات <code>.py</code> و <code>requirements.txt</code>.\n"
        "• <b>🟨 جافا سكريبت (JS)</b>: ملفات <code>.js</code> و <code>package.json</code>."
    )
    m = send_msg(cid, deco("📤 رفع ملف", text, first_name_raw), upload_type_kb(), effect_id=FIRE_EFFECT_ID)
    save_message(cid, m.message_id)


def start_server_name_prompt(call, runtime: str):
    uid = call.from_user.id
    cid = call.message.chat.id
    first_name_raw = call.from_user.first_name or "مستخدم"
    max_srvs = get_max_servers_limit()
    if not is_admin(uid) and len(get_user_servers(str(uid))) >= max_srvs:
        bot.answer_callback_query(call.id, f"⚠️ الحد الأقصى {max_srvs} سيرفرات!", show_alert=True)
        return

    rt = normalize_runtime(runtime)
    rt_label = "🟨 جافا سكريبت (JavaScript)" if rt == "javascript" else "🐍 بايثون (Python)"

    with lock:
        user_flow_state[uid] = {"step": "awaiting_server_name", "runtime": rt}
        _cancelled_users.discard(uid)

    del_msg(cid, call.message.message_id)
    m = send_msg(
        cid,
        deco(f"✏️ اسم السيرفر ({rt_label})", f"لقد اخترت <b>{rt_label}</b>.\n\nاكتب <b>اسم السيرفر</b> مباشرة الآن وأرسله:", first_name_raw),
        cancel_kb(),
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
        m = send_msg(cid, deco("❌ اسم غير صالح", "اكتب اسماً واضحاً للسيرفر (حرفين على الأقل):", first_name_raw), cancel_kb())
        save_message(cid, m.message_id)
        return

    rt = normalize_runtime(st["runtime"])
    rt_label = "🟨 جافا سكريبت (JavaScript)" if rt == "javascript" else "🐍 بايثون (Python)"
    with lock:
        user_flow_state[uid] = {"step": "awaiting_confirm_create", "runtime": rt, "raw_name": raw_name, "folder": folder}

    text = (
        f"هل أنت متأكد من إنشاء السيرفر بالبيانات التالية؟\n\n"
        f"• <b>اسم السيرفر:</b> <code>{escape(raw_name)}</code>\n"
        f"• <b>اسم المجلد:</b> <code>{escape(folder)}</code>\n"
        f"• <b>النوع:</b> <b>{rt_label}</b>"
    )
    send_msg(cid, deco("🔔 تأكيد إنشاء السيرفر", text, first_name_raw), confirm_server_kb(rt))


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

    srv_name = srv["name"]
    srv_dir = srv["dir"]
    srv_id = srv["id"]
    exts_hint = "<code>.py</code> أو <code>requirements.txt</code>" if rt == "python" else "<code>.js</code> أو <code>package.json</code>"
    text = (
        f"تم إنشاء السيرفر بنجاح! 🎉\n\n"
        f"• <b>السيرفر:</b> <code>{escape(srv_name)}</code>\n"
        f"• <b>المسار:</b> <code>{escape(srv_dir)}</code>\n\n"
        f"📤 أرسل ملف {exts_hint} لرفعه وتشغيله تلقائياً:"
    )
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(btn("🖥️ إدارة السيرفر", callback_data=f"srv_manage:{srv_id}", style="primary"))
    kb.add(btn("🏠 القائمة الرئيسية", callback_data="nav_main", style="success"))
    send_msg(cid, deco("✅ تم إنشاء السيرفر بنجاح", text, first_name_raw), kb)


def handle_auto_server_file_upload(msg):
    uid = msg.from_user.id
    cid = msg.chat.id
    first_name_raw = msg.from_user.first_name or "مستخدم"

    with lock:
        st = user_flow_state.get(uid)
    if not st or st.get("step") != "awaiting_server_file_upload":
        return

    srv = get_server_by_id(st.get("srv_id", ""))
    if not srv or not msg.document:
        return

    doc = msg.document
    fname = safe_name(doc.file_name or "")
    rt = normalize_runtime(srv.get("runtime"))
    if not fname:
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

    status_line = "🟢 تم بدء تثبيت المكاتب وتشغيل السيرفر!" if auto_started else f"ℹ️ {escape(start_msg)}"
    srv_name = srv["name"]
    srv_id = srv["id"]
    text = (
        f"تم رفع الملف <code>{escape(fname)}</code> إلى السيرفر <code>{escape(srv_name)}</code>!\n\n"
        f"• <b>المسار:</b> <code>{escape(dest_path)}</code>\n"
        f"• <b>التشغيل:</b> {status_line}"
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("▶️ تشغيل / إعادة تشغيل", callback_data=f"srv_run:{srv_id}", style="success"),
        btn("⏹ إيقاف", callback_data=f"srv_stop:{srv_id}", style="danger"),
    )
    kb.add(btn("🏠 القائمة الرئيسية", callback_data="nav_main", style="primary"))
    send_msg(cid, deco("📤 تم الرفع بنجاح", text, first_name_raw), kb)


@bot.callback_query_handler(func=lambda call: call.data in ("show_keyboard", "hide_keyboard"))
def handle_keyboard_toggle_callback(call: types.CallbackQuery):
    if not call.message or not call.from_user:
        return
    if not is_admin(call.from_user.id):
        bot.answer_callback_query(call.id, "❌ هذا الزر مخصص للأدمن فقط.", show_alert=True)
        return
    hidden = call.data == "hide_keyboard"
    set_keyboard_hidden_state(hidden)
    bot.answer_callback_query(call.id, "❌ تم إخفاء الكيبورد." if hidden else "✅ تم إظهار الكيبورد.", show_alert=True)
    send_message(call.message.chat.id, "❌ تم إخفاء الكيبورد السفلي." if hidden else "⌨ تم إظهار الكيبورد السفلي.")


@bot.message_handler(content_types=["text", "document", "photo"], func=lambda m: True)
def general_message_router(msg):
    uid = msg.from_user.id
    cid = msg.chat.id
    first_name_raw = msg.from_user.first_name or "مستخدم"

    if is_bot_locked() and not is_admin(uid):
        locked_msg(cid)
        return

    u_data, _ = register_user(msg)
    if int(u_data.get("is_banned", 0)) == 1 and not is_admin(uid):
        return

    if not check_sub(uid):
        sub_msg(cid)
        return

    if msg.content_type == "text" and msg.text:
        txt_clean = msg.text.strip()
        if txt_clean == "🏠 الرئيسية":
            clear_user_flow(uid)
            send_msg(cid, deco("🏠 القائمة الرئيسية", build_home_text(uid, first_name_raw, cid), first_name_raw), main_kb(uid))
            return
        if txt_clean == "🎛️ لوحة التحكم" and is_admin(uid):
            admin_panel_by_chat(cid, first_name_raw)
            return

    with lock:
        st = user_flow_state.get(uid)

    if st:
        step = st.get("step")
        if step == "awaiting_server_name" and msg.content_type == "text":
            handle_server_name_input(msg)
        elif step == "awaiting_server_file_upload" and msg.content_type == "document":
            handle_auto_server_file_upload(msg)


@bot.callback_query_handler(func=lambda call: True)
def callback_router(call):
    uid = call.from_user.id
    cid = call.message.chat.id
    data = call.data or ""
    first_name_raw = call.from_user.first_name or "مستخدم"

    try:
        if is_bot_locked() and not is_admin(uid):
            bot.answer_callback_query(call.id, "🔒 البوت مغلق حالياً للصيانة!", show_alert=True)
            return

        if data in ("cancel", "user_home", "nav_main", "back_main"):
            set_cancel(uid, True)
            bot.answer_callback_query(call.id, "🏠 القائمة الرئيسية")
            del_msg(cid, call.message.message_id)
            send_msg(cid, deco("🏠 القائمة الرئيسية", build_home_text(uid, first_name_raw, cid), first_name_raw), main_kb(uid))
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

        if data.startswith("srv_run:"):
            sid = data.split(":", 1)[1]
            srv = get_server_by_id(sid)
            if not srv:
                bot.answer_callback_query(call.id, "❌ السيرفر غير موجود", show_alert=True)
                return
            ok, m_txt = run_server_process(srv)
            bot.answer_callback_query(call.id, f"✅ {m_txt}" if ok else f"❌ {m_txt}", show_alert=True)
            return

        if data.startswith("srv_stop:"):
            sid = data.split(":", 1)[1]
            stop_server_process(sid)
            bot.answer_callback_query(call.id, "⏹ تم إيقاف السيرفر.", show_alert=True)
            return

        if data == "admin_system_status":
            if not is_admin(uid):
                bot.answer_callback_query(call.id, "❌ للمشرفين فقط.", show_alert=True)
                return
            mem = psutil.virtual_memory()
            disk = psutil.disk_usage(BASE_DIR)
            cpu = psutil.cpu_percent(interval=0.1)
            txt = (
                f"• <b>CPU:</b> <code>{cpu:.1f}%</code>\n"
                f"• <b>RAM:</b> <code>{mem.percent}%</code>\n"
                f"• <b>Disk:</b> <code>{disk.percent}%</code>\n"
                f"• <b>السيرفرات النشطة:</b> <code>{len(running_procs)}</code>"
            )
            send_msg(cid, deco("💻 حالة النظام", txt, first_name_raw), build_admin_keyboard())
            bot.answer_callback_query(call.id)
            return

        if data == "nav_admin" and is_admin(uid):
            bot.answer_callback_query(call.id)
            admin_panel_by_chat(cid, first_name_raw)
            return

        bot.answer_callback_query(call.id, "ℹ️ تم تنفيذ الطلب.")
    except Exception as err:
        log_security(f"CALLBACK_ERR data={data} err={err}")
        try:
            bot.answer_callback_query(call.id, "⚠️ حدث خطأ أثناء معالجة الزر.", show_alert=True)
        except Exception:
            pass


def admin_panel_by_chat(cid: int, first_name_raw: str):
    users = read_json(USERS_DB)
    srvs = read_json(SERVERS_DB)
    txt = (
        f"• <b>المستخدمون:</b> <code>{len(users)}</code>\n"
        f"• <b>السيرفرات:</b> <code>{len(srvs)}</code>\n"
        f"• <b>العمليات النشطة:</b> <code>{len(running_procs)}</code>\n"
        f"• <b>مدة التشغيل:</b> <code>{format_uptime(time.time() - BOOT_TIME)}</code>"
    )
    send_msg(cid, deco("⚙️ لوحة الإدارة", txt, first_name_raw), build_admin_keyboard())


# ==============================================================================
# 9. مسارات الويب و API الكاملة لربط الصفحة بالخادم وتثبيت المكاتب وتشغيل البوتات
# ==============================================================================
def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            if request.path.startswith("/api/") or request.headers.get("X-Requested-With") == "XMLHttpRequest":
                return jsonify({"success": False, "detail": "Unauthorized"}), 401
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper


def _current_owner_key() -> str:
    u_sess = session.get("user") or {}
    return str(u_sess.get("uid") or u_sess.get("username") or "guest")


def _can_access_server(srv: dict) -> bool:
    u_sess = session.get("user") or {}
    if u_sess.get("is_admin"):
        return True
    owner = _current_owner_key()
    return str(srv.get("owner")) in (owner, str(u_sess.get("username") or ""))


@app.route("/health")
@app.route("/ping")
def health_check():
    return jsonify({
        "status": "ok",
        "service": "24/7 HostBot & WebPanel",
        "uptime": format_uptime(time.time() - BOOT_TIME),
        "active_servers": len(running_procs),
        "max_servers_per_user": get_max_servers_limit(),
        "max_storage_gb": int(get_max_storage_bytes() / (1024 ** 3)),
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


@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    email = (data.get("email") or "").strip()
    password = data.get("password") or ""
    if not re.match(r"^[a-z0-9_]{3,20}$", username) or len(password) < 6:
        return jsonify({"success": False, "detail": "بيانات التسجيل غير صالحة"}), 400
    users = read_json(USERS_DB)
    if username in users:
        return jsonify({"success": False, "detail": "اسم المستخدم موجود مسبقاً"}), 409
    day2, _ = get_date_strings()
    users[username] = {
        "username": username,
        "email": email,
        "password_hash": generate_password_hash(password),
        "role": "user",
        "plan": "free",
        "balance": 2.0,
        "is_banned": 0,
        "date": day2,
    }
    write_json(USERS_DB, users)
    return jsonify({"success": True, "username": username})


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    ip = get_client_ip()
    if is_rate_limited(f"login:{ip}", max_requests=20, window_seconds=120):
        return jsonify({"success": False, "detail": "محاولات كثيرة، حاول لاحقاً"}), 429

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
        if isinstance(u, dict) and (u.get("username") or uid_k).lower() == username.lower():
            if int(u.get("is_banned", 0)) == 1:
                return jsonify({"success": False, "detail": "الحساب محظور"}), 403
            pw_hash = u.get("password_hash", "")
            if pw_hash and check_password_hash(pw_hash, password):
                session.clear()
                session.permanent = True
                session["user"] = {"username": u.get("username") or uid_k, "uid": uid_k, "is_admin": False}
                return jsonify({"success": True, "username": u.get("username") or uid_k, "is_admin": False})

    return jsonify({"success": False, "detail": "بيانات الدخول غير صحيحة"}), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/api/servers", methods=["GET", "POST"])
@login_required
def api_servers():
    u_sess = session.get("user") or {}
    owner = _current_owner_key()
    if request.method == "GET":
        all_srvs = list(read_json(SERVERS_DB).values())
        if u_sess.get("is_admin"):
            return jsonify({
                "success": True,
                "servers": all_srvs,
                "max_servers_per_user": get_max_servers_limit(),
                "max_storage_gb": int(get_max_storage_bytes() / (1024 ** 3)),
            })
        user_srvs = [s for s in all_srvs if str(s.get("owner")) in (owner, str(u_sess.get("username") or ""))]
        return jsonify({
            "success": True,
            "servers": user_srvs,
            "max_servers_per_user": get_max_servers_limit(),
            "max_storage_gb": int(get_max_storage_bytes() / (1024 ** 3)),
            "storage_used_bytes": get_user_storage_used_bytes(owner),
        })

    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    rt = normalize_runtime(data.get("runtime"))
    main_file = data.get("mainFile")
    code = data.get("code")
    ok, msg_txt, srv = create_user_server(owner, name, rt, main_file=main_file, code=code)
    if not ok:
        return jsonify({"success": False, "detail": msg_txt}), 400
    return jsonify({"success": True, "server": srv})


@app.route("/api/servers/<srv_id>", methods=["DELETE"])
@login_required
def api_delete_server(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "detail": "Server not found"}), 404
    if not _can_access_server(srv):
        return jsonify({"success": False, "detail": "Forbidden"}), 403
    stop_server_process(srv_id)
    try:
        if os.path.isdir(srv.get("dir", "")):
            shutil.rmtree(srv["dir"], ignore_errors=True)
    except Exception:
        pass
    with lock:
        sdb = read_json(SERVERS_DB)
        sdb.pop(srv_id, None)
        write_json(SERVERS_DB, sdb)
    return jsonify({"success": True})


@app.route("/api/servers/<srv_id>/control", methods=["POST"])
@app.route("/api/servers/<srv_id>/run", methods=["POST"])
@login_required
def api_server_control(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "detail": "Server not found"}), 404
    if not _can_access_server(srv):
        return jsonify({"success": False, "detail": "Forbidden"}), 403

    body = request.get_json(silent=True) or {}
    action = (body.get("action") or ("start" if request.path.endswith("/run") else "")).lower()

    if body.get("runtime"):
        srv["runtime"] = normalize_runtime(body["runtime"])
    if body.get("mainFile"):
        srv["startup_file"] = safe_name(body["mainFile"]) or srv.get("startup_file")
    if isinstance(body.get("files"), dict):
        for rel_p, file_txt in body["files"].items():
            if not str(rel_p).endswith(".keep"):
                try:
                    dest = safe_join_server_path(srv["dir"], rel_p)
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    with open(dest, "w", encoding="utf-8") as f:
                        f.write(str(file_txt))
                except Exception:
                    pass
    elif body.get("requirements") is not None:
        try:
            req_dest = safe_join_server_path(srv["dir"], "requirements.txt")
            with open(req_dest, "w", encoding="utf-8") as f:
                f.write(str(body["requirements"]))
        except Exception:
            pass

    with lock:
        sdb = read_json(SERVERS_DB)
        if srv_id in sdb:
            sdb[srv_id].update({
                "runtime": srv.get("runtime"),
                "startup_file": srv.get("startup_file"),
            })
            write_json(SERVERS_DB, sdb)

    if action == "stop":
        stop_server_process(srv_id)
        return jsonify({"success": True, "status": "stopped"})
    if action in ("start", "restart"):
        ok, m_txt = run_server_process(srv)
        return jsonify({
            "success": ok,
            "message": m_txt,
            "status": "running" if ok else "stopped",
            "stream_url": f"/api/servers/{srv_id}/logs/stream",
        })
    return jsonify({"success": False, "detail": "Invalid action"}), 400


@app.route("/api/servers/<srv_id>/command", methods=["POST"])
@login_required
def api_server_command(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "detail": "Server not found"}), 404
    if not _can_access_server(srv):
        return jsonify({"success": False, "detail": "Forbidden"}), 403

    body = request.get_json(silent=True) or {}
    cmd_str = (body.get("command") or "").strip()
    if not cmd_str:
        return jsonify({"success": False, "detail": "Empty command"}), 400

    sdir = srv["dir"]
    os.makedirs(sdir, exist_ok=True)
    log_path = os.path.join(sdir, "server.log")
    _append_server_log(log_path, f"$ {cmd_str}\n")

    try:
        if cmd_str.startswith("pip install"):
            pkg_part = cmd_str[len("pip install"):].strip()
            args = [sys.executable, "-m", "pip", "install", "--no-input"] + (pkg_part.split() if pkg_part else ["-r", "requirements.txt"])
            res = subprocess.run(args, cwd=sdir, capture_output=True, text=True, timeout=180)
            out = (res.stdout or "") + (res.stderr or "")
        elif cmd_str == "pip list":
            res = subprocess.run([sys.executable, "-m", "pip", "list"], cwd=sdir, capture_output=True, text=True, timeout=30)
            out = (res.stdout or "") + (res.stderr or "")
        elif cmd_str in ("ls", "dir"):
            out = "\n".join(sorted(os.listdir(sdir)))
        else:
            res = subprocess.run(cmd_str, shell=True, cwd=sdir, capture_output=True, text=True, timeout=30)
            out = (res.stdout or "") + (res.stderr or "")
        _append_server_log(log_path, out + ("\n" if out and not out.endswith("\n") else ""))
        return jsonify({"success": True, "output": out or "Done."})
    except Exception as e:
        err_out = f"[ERR] {e}"
        _append_server_log(log_path, err_out + "\n")
        return jsonify({"success": True, "output": err_out})


@app.route("/api/servers/<srv_id>/files", methods=["POST"])
@login_required
def api_server_save_file(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "detail": "Server not found"}), 404
    if not _can_access_server(srv):
        return jsonify({"success": False, "detail": "Forbidden"}), 403

    body = request.get_json(silent=True) or {}
    rel_path = (body.get("path") or "").strip()
    content = body.get("content", "")
    old_path = (body.get("oldPath") or "").strip()
    set_as_main = bool(body.get("setAsMain"))

    if not rel_path:
        return jsonify({"success": False, "detail": "Missing file path"}), 400

    try:
        dest = safe_join_server_path(srv["dir"], rel_path)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as f:
            f.write(str(content))
        if old_path and old_path != rel_path:
            old_dest = safe_join_server_path(srv["dir"], old_path)
            if os.path.isfile(old_dest):
                os.remove(old_dest)
        if set_as_main or rel_path.endswith((".py", ".js", ".mjs", ".cjs")):
            with lock:
                sdb = read_json(SERVERS_DB)
                if srv_id in sdb:
                    if set_as_main or not sdb[srv_id].get("startup_file"):
                        sdb[srv_id]["startup_file"] = os.path.basename(rel_path)
                        write_json(SERVERS_DB, sdb)
        return jsonify({"success": True, "path": rel_path})
    except Exception as e:
        return jsonify({"success": False, "detail": str(e)}), 400


@app.route("/api/servers/<srv_id>/files/delete", methods=["POST"])
@login_required
def api_server_delete_file(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "detail": "Server not found"}), 404
    if not _can_access_server(srv):
        return jsonify({"success": False, "detail": "Forbidden"}), 403

    body = request.get_json(silent=True) or {}
    rel_path = (body.get("path") or "").strip()
    is_dir = bool(body.get("isDir"))
    if not rel_path:
        return jsonify({"success": False, "detail": "Missing path"}), 400

    try:
        target = safe_join_server_path(srv["dir"], rel_path)
        if is_dir and os.path.isdir(target):
            shutil.rmtree(target, ignore_errors=True)
        elif os.path.isfile(target):
            os.remove(target)
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"success": False, "detail": str(e)}), 400


@app.route("/api/servers/<srv_id>/backup", methods=["POST"])
@login_required
def api_server_backup(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "detail": "Server not found"}), 404
    if not _can_access_server(srv):
        return jsonify({"success": False, "detail": "Forbidden"}), 403

    bk_dir = os.path.join(DATA_DIR, "backups", srv_id)
    os.makedirs(bk_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    archive_base = os.path.join(bk_dir, f"backup_{stamp}")
    shutil.make_archive(archive_base, "zip", srv["dir"])
    return jsonify({"success": True, "backup": f"backup_{stamp}.zip"})


@app.route("/api/services/activate", methods=["POST"])
@app.route("/api/billing/upgrade", methods=["POST"])
@app.route("/api/claims/slot", methods=["POST"])
@app.route("/api/support/ticket", methods=["POST"])
@app.route("/api/admin/server/ban", methods=["POST"])
@app.route("/api/admin/user/update", methods=["POST"])
@login_required
def api_portal_aux():
    return jsonify({"success": True})


@app.route("/api/servers/<srv_id>/logs", methods=["GET"])
@login_required
def api_server_logs(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "detail": "Server not found"}), 404
    if not _can_access_server(srv):
        return jsonify({"success": False, "detail": "Forbidden"}), 403

    log_path = os.path.join(srv.get("dir", ""), "server.log")
    if not os.path.isfile(log_path):
        return jsonify({"success": True, "logs": "", "status": get_server_runtime_status(srv)})
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()[-65536:]
    return jsonify({"success": True, "logs": content, "status": get_server_runtime_status(srv)})


@app.route("/api/servers/<srv_id>/logs/stream", methods=["GET"])
@login_required
def api_server_logs_stream(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "detail": "Server not found"}), 404
    if not _can_access_server(srv):
        return jsonify({"success": False, "detail": "Forbidden"}), 403

    log_path = os.path.join(srv.get("dir", ""), "server.log")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    if not os.path.isfile(log_path):
        with open(log_path, "w", encoding="utf-8") as f:
            f.write("")

    @stream_with_context
    def generate():
        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(0, os.SEEK_END)
                file_size = f.tell()
                f.seek(max(0, file_size - 8192), os.SEEK_SET)
                backlog = f.read()
                if backlog:
                    for line in backlog.splitlines():
                        payload = {"line": line, "status": get_server_runtime_status(srv)}
                        yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"

                idle_ticks = 0
                while idle_ticks < 240:
                    line = f.readline()
                    if line:
                        idle_ticks = 0
                        payload = {"line": line.rstrip("\r\n"), "status": get_server_runtime_status(srv)}
                        yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
                    else:
                        idle_ticks += 1
                        payload = {"heartbeat": True, "status": get_server_runtime_status(srv)}
                        yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
                        time.sleep(0.5)
        except GeneratorExit:
            pass
        except Exception as err:
            payload = {"line": f"[STREAM ERROR] {err}", "status": get_server_runtime_status(srv)}
            yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


# ==============================================================================
# 10. مراقبة العمليات وإبقاء الخدمة حية 24/7 + إطلاق البوت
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
    load_settings()
    register_bot_commands()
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


if "--cli" not in sys.argv:
    ensure_background_services()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", os.environ.get("SERVER_PORT", 30170)))
    app.run(host="0.0.0.0", port=port, debug=False)
