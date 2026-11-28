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
from flask import Flask, send_from_directory, request, jsonify, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet

try:
    from bs4 import BeautifulSoup
except ImportError:
    BeautifulSoup = None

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

# حدود السيرفرات والمساحة التخزينية لكل مستخدم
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
ADMIN_USERNAME = os.environ.get("ADMIN_USER", "ehab7362233")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASS", "ehab#7362233")
ADMIN_PASSWORD_HASH = generate_password_hash(ADMIN_PASSWORD)

TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "8713349409:AAE44l_bVh70tHNABrQA0WbFPNA1JtnZrDM")
BOT_TOKEN = TELEGRAM_TOKEN
TELEGRAM_CHAT_ID = str(os.environ.get("TELEGRAM_CHAT_ID", "1002670694"))
ADMIN_ID = int(os.environ.get("ADMIN_ID", TELEGRAM_CHAT_ID if TELEGRAM_CHAT_ID.lstrip("-").isdigit() else "1002670694"))
API_URL = os.environ.get("API_URL", f"https://api.telegram.org/bot{BOT_TOKEN}/")

if not CHANNEL_EHAB_ME:
    CHANNEL_EHAB_ME = ADMIN_ID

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
        return False, f"حجم الملف يتجاوز الحد المسموح ({MAX_STORAGE_GB} GB)"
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
# تحويل كود PHP (php://input + setMyCommands) إلى Python
# ==============================================================================
def register_bot_commands():
    """
    مقابل كود PHP:
    $update = json_decode(file_get_contents('php://input'));
    if (isset($update)) {
        bot("setMyCommands", ["commands" => json_encode([...])]);
    }
    """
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
# 5. صلاحيات المستخدمين والإعدادات وحالة الكيبورد (DATA/settings.json)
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
                try:
                    notif_text = (
                        f"➖ <b>تم دخول شخص جديد الى البوت 👤•</b>\n"
                        f"➖ <b>إسم الشخص:</b> <a href=\"tg://user?id={uid}\">{esc(first)}</a> 📝•\n"
                        f"➖ <b>الحالة :</b> تم التحقق وليس روبوت ✅️ •\n"
                        f"➖ <b>ايديه :</b> <code>{uid}</code> 🆔️•\n"
                        f"➖ <b>معرف حسابه :</b> @{esc(user)} 📮•\n\n"
                        f"        🔰\n"
                        f"➖➖➖➖➖➖\n"
                        f"📆 - {day2}"
                    )
                    structure = [[
                        {"text": "👤 كشف العضو", "url": f"tg://user?id={uid}", "style": "primary"},
                        {"text": "🔙 العودة إلى البوت", "url": CHANNEL_EHAB_12, "style": "primary"},
                    ]]
                    bot.send_message(
                        CHANNEL_EHAB_ME,
                        notif_text,
                        parse_mode="HTML",
                        reply_markup=build_keyboard(structure),
                    )
                except Exception:
                    pass
            else:
                db_users[uid]["last"] = int(time.time())
                db_users[uid]["name"] = first
                db_users[uid]["first_name"] = first or db_users[uid].get("first_name", "مستخدم")
                db_users[uid]["username"] = user
                USERS = db_users
                write_json(USERS_DB, db_users)
            return db_users[uid], is_new
    except Exception as e:
        print(f"Register user error: {e}")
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


def create_user_server(owner_key: str, server_name: str, runtime: str) -> tuple[bool, str, dict | None]:
    rt = normalize_runtime(runtime)
    folder = sanitize_folder_name(server_name)
    if not folder or len(folder) < 2:
        return False, "اسم السيرفر غير صالح (استخدم حروفاً إنجليزية أو أرقاماً أو _ أو - بطول 2+).", None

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

    owner_key = str(srv.get("owner", ""))
    owner_is_admin = is_admin(int(owner_key)) if owner_key.lstrip("-").isdigit() else False
    if not owner_is_admin:
        max_bytes = get_max_storage_bytes()
        try:
            dest_check = safe_join_server_path(srv["dir"], clean_name)
            existing_file_size = os.path.getsize(dest_check) if os.path.isfile(dest_check) else 0
        except Exception:
            existing_file_size = 0
        projected_total = max(0, get_user_storage_used_bytes(owner_key) - existing_file_size) + len(raw_bytes)
        if projected_total > max_bytes:
            max_gb = int(max_bytes / (1024 ** 3))
            return False, f"المساحة غير كافية! الحد الأقصى المسموح هو <b>{max_gb} GB</b>.", ""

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
KEYBOARD_TOGGLE_ROW = [
    {"text": "⌨ إظهار الكيبورد", "callback_data": "show_keyboard", "style": "success"},
    {"text": "❌ إخفاء الكيبورد", "callback_data": "hide_keyboard", "style": "danger"},
]


def get_keyboard_control_inline_keyboard() -> list:
    return [
        KEYBOARD_TOGGLE_ROW,
    ]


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
        btn("🚫 حظر آيدي", callback_data="adm_ban_id", style="danger"),
        btn("✅ إلغاء حظر آيدي", callback_data="adm_unban_id", style="success"),
    )
    kb.row(
        btn("👥 معرفة المشتركين", callback_data="adm_sub_count", style="primary"),
        btn("📢 إذاعة عامة", callback_data="adm_broadcast", style="success"),
    )
    kb.row(
        btn("📢 إذاعة للقنوات", callback_data="adm_channels_broadcast", style="primary"),
        btn("📢 اشتراك إجباري", callback_data="adm_channels", style="primary"),
    )
    kb.row(
        btn("👥 إدارة المستخدمين", callback_data="adm_users", style="primary"),
        btn("👮 إدارة المشرفين", callback_data="adm_admins", style="primary"),
    )
    kb.row(
        btn("📁 الملفات المتعلقة", callback_data="adm_related_files", style="primary"),
        btn("📊 الاحصائيات", callback_data="adm_stats", style="primary"),
    )
    kb.row(
        btn("🤖 حذف بوتات ", callback_data="adm_bot_manager", style="danger"),
        btn("⚡ تسريع البوت", callback_data="adm_speedup", style="success"),
    )
    kb.row(
        btn("🧹 تنظيف مخلفات ", callback_data="adm_clean", style="danger"),
        btn("➕ إضافة رصيد", callback_data="adm_add_balance", style="success"),
    )
    kb.row(
        btn("➖ خصم رصيد", callback_data="adm_deduct_balance", style="danger"),
        btn("⎙● رجـــــوع ●⎙", callback_data="nav_main", style="primary"),
    )
    # أزرار إظهار وإخفاء الكيبورد مضافة في قائمة الأدمن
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
    ]
    structure.append([{"text": "👨‍💻 تواصل مع المطور", "url": DEV_TELEGRAM, "style": "primary"}])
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


def edit_message(chat_id: int, message_id: int, text: str, inline_keyboard: list = None):
    markup = build_inline_markup(inline_keyboard) if inline_keyboard else None
    try:
        return bot.edit_message_text(
            chat_id=chat_id,
            message_id=message_id,
            text=text,
            parse_mode="HTML",
            reply_markup=markup,
            disable_web_page_preview=True,
        )
    except Exception:
        return send_telegram_api(
            "editMessageText",
            {
                "chat_id": chat_id,
                "message_id": message_id,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
                "reply_markup": markup.to_json() if markup else None,
            },
        )


def answer_callback(callback_id: str, text: str = "", show_alert: bool = False):
    try:
        return bot.answer_callback_query(callback_id, text=text, show_alert=show_alert)
    except Exception:
        return send_telegram_api(
            "answerCallbackQuery",
            {"callback_query_id": callback_id, "text": text, "show_alert": show_alert},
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
    return (
        f"<b>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</b>\n"
        f"<b>   🌟 أهلاً بك عزيزي  ⦗ {esc(first_name_raw)} ⦘ 🌟   </b>\n"
        f"<b>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</b>\n\n"
        f"<b>💌 ︙ ايدي المستخدم : <code>{chat_id}</code></b>\n"
        f"<b>💰 ︙ رصيدك المالي : <tg-spoiler>{u.get('balance', 0.0)}</tg-spoiler> ₽</b>\n"
        f"<b>💎 ︙ نقاطك : <code>{u.get('points', 0)}</code></b>\n"
        f"<b>🖥️ ︙ سيرفراتك : <code>{srv_count} / {max_srvs}</code></b>\n"
        f"<b>💾 ︙ المساحة : <code>{used_str} / {max_gb} GB</code></b>\n"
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
    kb = build_keyboard([[{"text": "👤 كشف العضو", "url": f"tg://openmessage?user_id={uid}", "style": "primary"}]])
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

        u_data, is_new = register_user(msg)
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
        log_security(f"START_ERROR uid={getattr(msg.from_user, 'id', '?')} err={err}")
        send_msg(msg.chat.id, deco("⚠️ تنبيه", "حدث خطأ مؤقت أثناء تشغيل القائمة، أعد المحاولة."))


# ==============================================================================
# 9. تدفق إنشاء السيرفر والرفع التلقائي (بايثون / جافا سكريبت)
# ==============================================================================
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
        send_msg(cid, deco("⚠️ تم بلوغ الحد", f"لديك بالفعل <b>{max_srvs}</b> سيرفرات (الحد الأقصى المسموح).", first_name_raw), back_kb("my_servers"))
        return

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
    max_gb = int(get_max_storage_bytes() / (1024 ** 3))
    text = (
        f"تم إنشاء السيرفر بنجاح! 🎉\n\n"
        f"• <b>السيرفر:</b> <code>{escape(srv['name'])}</code>\n"
        f"• <b>النوع:</b> <b>{rt_label}</b>\n"
        f"• <b>المساحة المتاحة:</b> <code>{max_gb} GB</code>\n"
        f"• <b>المسار:</b> <code>{escape(srv['dir'])}</code>\n\n"
        f"📤 يمكنك الآن رفع ملفاتك تلقائياً هنا مباشرة — أرسل ملف {exts_hint}:"
    )
    kb = types.InlineKeyboardMarkup(row_width=1)
    kb.add(btn("🖥️ إدارة السيرفر", callback_data=f"srv_manage:{srv['id']}", style="primary"))
    kb.add(btn("🏠 القائمة الرئيسية", callback_data="nav_main", style="success"))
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
        btn("▶️ تشغيل / إعادة تشغيل", callback_data=f"srv_run:{srv['id']}", style="success"),
        btn("⏹ إيقاف", callback_data=f"srv_stop:{srv['id']}", style="danger"),
    )
    kb.add(btn("🏠 القائمة الرئيسية", callback_data="nav_main", style="primary"))
    send_msg(cid, deco("📤 تم الرفع بنجاح", text, first_name_raw), kb, effect_id=FIRE_EFFECT_ID)


# ==============================================================================
# 10. معالج الرسائل وموجه الأزرار و أزرار show / hide_keyboard
# ==============================================================================
@bot.callback_query_handler(func=lambda call: call.data in ("show_keyboard", "hide_keyboard"))
def handle_keyboard_toggle_callback(call: types.CallbackQuery):
    if not call.message or not call.from_user:
        return

    user_id = call.from_user.id
    chat_id = call.message.chat.id
    message_id = call.message.message_id
    data = call.data

    if not is_admin(user_id):
        answer_callback(call.id, "❌ هذا الزر مخصص للأدمن فقط.", True)
        return

    if data == "show_keyboard":
        set_keyboard_hidden_state(False)
        answer_callback(call.id, "✅ تم إظهار الكيبورد.", True)
        try:
            bot.edit_message_text(
                chat_id=chat_id,
                message_id=message_id,
                text=deco(
                    "⚙️ لوحة الإدارة",
                    "<b>🎛️ التحكم بالكيبورد</b>\nالحالة الحالية: <b>ظاهر ⌨</b>",
                    call.from_user.first_name or "مستخدم",
                ),
                parse_mode="HTML",
                reply_markup=build_admin_keyboard(),
                disable_web_page_preview=True,
            )
        except Exception:
            pass
        send_message(chat_id, "⌨ تم تفعيل وإظهار الكيبورد السفلي.")

    elif data == "hide_keyboard":
        set_keyboard_hidden_state(True)
        answer_callback(call.id, "✅ تم إخفاء الكيبورد.", True)
        try:
            bot.edit_message_text(
                chat_id=chat_id,
                message_id=message_id,
                text=deco(
                    "⚙️ لوحة الإدارة",
                    "<b>🎛️ التحكم بالكيبورد</b>\nالحالة الحالية: <b>مخفي ❌</b>",
                    call.from_user.first_name or "مستخدم",
                ),
                parse_mode="HTML",
                reply_markup=build_admin_keyboard(),
                disable_web_page_preview=True,
            )
        except Exception:
            pass
        send_message(chat_id, "❌ تم إخفاء الكيبورد السفلي.")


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
            send_msg(cid, deco("🏠 القائمة الرئيسية", build_home_text(uid, first_name_raw, cid), first_name_raw), main_kb(uid), effect_id=FIRE_EFFECT_ID)
            return
        if txt_clean == "🎛️ لوحة التحكم":
            if is_admin(uid):
                admin_panel_by_chat(cid, first_name_raw)
            else:
                send_msg(cid, deco("🏠 القائمة الرئيسية", build_home_text(uid, first_name_raw, cid), first_name_raw), main_kb(uid))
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
            max_srvs = get_max_servers_limit()
            max_gb = int(get_max_storage_bytes() / (1024 ** 3))
            used_str = format_storage_gb(get_user_storage_used_bytes(str(uid)))
            if not srvs:
                kb = types.InlineKeyboardMarkup()
                kb.add(btn("📤 إنشاء سيرفر الآن", callback_data="upload_file_menu", style="success"))
                kb.add(btn("🔙 رجوع", callback_data="nav_main", style="primary"))
                del_msg(cid, call.message.message_id)
                send_msg(cid, deco("🖥️ سيرفراتي", f"لا تملك أي سيرفر بعد (الحد: <code>{max_srvs}</code> سيرفرات، السعة: <code>{max_gb} GB</code>). اضغط على (📤 رفع ملف) لإنشاء سيرفر بايثون أو جافا سكريبت.", first_name_raw), kb)
                return
            kb = types.InlineKeyboardMarkup(row_width=1)
            for s in srvs:
                st_lbl = "🟢 يعمل" if get_server_runtime_status(s) == "Running" else "🔴 متوقف"
                rt_icon = "🟨" if normalize_runtime(s.get("runtime")) == "javascript" else "🐍"
                s_title = s.get("name") or s["folder"]
                kb.add(btn(f"{st_lbl} | {rt_icon} {s_title}", callback_data=f"srv_manage:{s['id']}", style="primary"))
            kb.add(btn("📤 إنشاء سيرفر جديد", callback_data="upload_file_menu", style="success"))
            kb.add(btn("🔙 رجوع", callback_data="nav_main", style="primary"))
            del_msg(cid, call.message.message_id)
            send_msg(cid, deco("🖥️ سيرفراتي", f"عدد السيرفرات: <code>{len(srvs)} / {max_srvs}</code>\nالمساحة المستخدمة: <code>{used_str} / {max_gb} GB</code>", first_name_raw), kb)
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
            srv_size = format_storage_gb(get_dir_size_bytes(srv.get("dir", "")))
            max_gb = int(get_max_storage_bytes() / (1024 ** 3))
            txt = (
                f"• <b>الاسم:</b> <code>{escape(srv.get('name', ''))}</code>\n"
                f"• <b>النوع:</b> <code>{escape(rt)}</code>\n"
                f"• <b>الحالة:</b> {st_lbl}\n"
                f"• <b>حجم السيرفر:</b> <code>{srv_size}</code> (الحد: <code>{max_gb} GB</code>)\n"
                f"• <b>ملف البدء:</b> <code>{escape(srv.get('startup_file', ''))}</code>\n"
                f"• <b>المسار:</b> <code>{escape(srv.get('dir', ''))}</code>\n\n"
                f"📤 أرسل أي ملف الآن لرفعه تلقائياً داخل هذا السيرفر."
            )
            kb = types.InlineKeyboardMarkup(row_width=2)
            kb.add(
                btn("▶️ تشغيل", callback_data=f"srv_run:{sid}", style="success"),
                btn("⏹ إيقاف", callback_data=f"srv_stop:{sid}", style="danger"),
            )
            kb.add(
                btn("🗑️ حذف السيرفر", callback_data=f"srv_del:{sid}", style="danger"),
                btn("🔙 رجوع", callback_data="my_servers", style="primary"),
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
            max_srvs = get_max_servers_limit()
            max_gb = int(get_max_storage_bytes() / (1024 ** 3))
            used_str = format_storage_gb(get_user_storage_used_bytes(str(uid)))
            uname_str = u.get("username") or "لا يوجد"
            jdate_str = u.get("join_date") or u.get("date") or "اليوم"
            txt = (
                f"• <b>الآيدي:</b> <code>{uid}</code>\n"
                f"• <b>المعرف:</b> @{esc(uname_str)}\n"
                f"• <b>تاريخ الانضمام:</b> <code>{jdate_str}</code>\n"
                f"• <b>عدد السيرفرات:</b> <code>{len(srvs)} / {max_srvs}</code>\n"
                f"• <b>المساحة التخزينية:</b> <code>{used_str} / {max_gb} GB</code>\n"
                f"• <b>النقاط:</b> <code>{u.get('points', 0)}</code>"
            )
            del_msg(cid, call.message.message_id)
            send_msg(cid, deco("📊 حسابي", txt, first_name_raw), back_kb("nav_main"))
            return

        if data in ("nav_help", "ehab_5_e"):
            max_srvs = get_max_servers_limit()
            max_gb = int(get_max_storage_bytes() / (1024 ** 3))
            txt = (
                "1. اضغط <b>📤 رفع ملف</b> واختر <b>بايثون</b> أو <b>جافا سكريبت</b>.\n"
                "2. اكتب اسم السيرفر مباشرة ثم اضغط <b>✅ تأكيد إنشاء السيرفر</b>.\n"
                f"3. الحد الأقصى هو <b>{max_srvs} سيرفرات</b> ومساحة إجمالية تصل إلى <b>{max_gb} GB</b> مع تشغيل مستمر 24/7."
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
            send_msg(cid, deco("💻 حالة النظام", txt, first_name_raw), build_admin_keyboard())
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
    kb_status = "مخفي ❌" if is_keyboard_hidden() else "ظاهر ⌨"
    uptime_str = format_uptime(time.time() - BOOT_TIME)
    max_srvs = get_max_servers_limit()
    max_gb = int(get_max_storage_bytes() / (1024 ** 3))
    txt = (
        f"• <b>المستخدمون:</b> <code>{len(users)}</code>\n"
        f"• <b>السيرفرات:</b> <code>{len(srvs)}</code>\n"
        f"• <b>حد السيرفرات/مستخدم:</b> <code>{max_srvs}</code>\n"
        f"• <b>حد المساحة/مستخدم:</b> <code>{max_gb} GB</code>\n"
        f"• <b>العمليات النشطة:</b> <code>{len(running_procs)}</code>\n"
        f"• <b>مدة التشغيل:</b> <code>{uptime_str}</code>\n"
        f"• <b>وضع الصيانة:</b> {maint_str}\n"
        f"• <b>حالة الكيبورد:</b> <b>{kb_status}</b>"
    )
    send_msg(cid, deco("⚙️ لوحة الإدارة", txt, first_name_raw), build_admin_keyboard())


# ==============================================================================
# 11. محرك إصلاح وتعديل الأكواد والمحادثة عبر ptero.pro (النسخة الكاملة)
# ==============================================================================
HOME_URL = "https://ptero.pro"
CHAT_URL = f"{HOME_URL}/wp-json/mlp/v1/chat-stream"

M = HOME_URL
A = CHAT_URL

# Verified active models on ptero.pro
MODELS = {
    "1": {"id": "ling-3.0-flash",               "name": "Ling 3.0 Flash"},
    "2": {"id": "deepseek-v4.1-flash:free",     "name": "DeepSeek v4.1 Flash"},
    "3": {"id": "minimax-m3.1-flash:runware",   "name": "MiniMax M3.1 Flash"},
    "4": {"id": "glm-5.3-flash",                "name": "GLM 5.3 Flash"},
    "5": {"id": "qwen3.7-flash:minirouter",     "name": "Qwen 3.7 Flash"},
}

W = {
    "1": {"id": "ling-3.0-flash",           "name": "Ling 3.0 Flash"},
    "2": {"id": "deepseek-v4.1-flash:free", "name": "DeepSeek v4.1 Flash"},
    "3": {"id": "atria-dawn-preview",       "name": "Atria-Dawn-Preview"},
    "4": {"id": "agnes-2.5-flash",          "name": "Agnes 2.5 Flash"},
    "5": {"id": "agnes-3.0-flash",          "name": "Agnes 3.0 Flash"},
    "6": {"id": "laguna-s-2.1",             "name": "Laguna S 2.1"},
}

DEFAULT_MODEL_ID = "ling-3.0-flash"
FALLBACK_MODELS = [
    "deepseek-v4.1-flash:free",
    "minimax-m3.1-flash:runware",
    "glm-5.3-flash",
    "qwen3.7-flash:minirouter",
    "ling-3.0-flash:free",
    "atria-dawn-preview",
    "agnes-2.5-flash",
    "agnes-3.0-flash",
    "laguna-s-2.1",
]

# Support files up to 20MB
MAX_SOURCE_BYTES = 20 * 1024 * 1024
MAX_OUTPUT_BYTES = 20 * 1024 * 1024

_USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
)
P = _USER_AGENT


class RepairServiceError(RuntimeError):
    """Raised when the selected external AI service cannot process a file."""


def fetch_real_session(retries=2):
    """Fetch real session cookies, CSRF nonce, and guest token from ptero.pro."""
    for attempt in range(retries):
        session_http = requests.Session()
        # NOTE: Do NOT include 'br' or 'zstd' in Accept-Encoding as Python requests
        # cannot decompress Brotli without extra C-extensions, leaving response.text as binary gibberish.
        headers = {
            "User-Agent": _USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "ar-EG,ar;q=0.9,en-US;q=0.8,en;q=0.7",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
        }

        try:
            response = session_http.get(HOME_URL, headers=headers, timeout=25)
            if response.status_code != 200:
                if attempt < retries - 1:
                    time.sleep(1)
                    continue
                return None

            html = response.text
            nonce = None
            patterns = [
                r'var\s+nonce\s*=\s*["\']([a-f0-9]{8,64})["\']',
                r'["\']nonce["\']\s*:\s*["\']([a-f0-9]{8,64})["\']',
                r'data-referral-nonce=["\']([a-f0-9]{8,64})["\']',
                r'x-wp-nonce["\']?\s*[:=]\s*["\']([a-f0-9]{8,64})["\']',
                r'wp_nonce["\']?\s*[:=]\s*["\']([a-f0-9]{8,64})["\']',
                r'mlp_nonce["\']?\s*[:=]\s*["\']([a-f0-9]{8,64})["\']',
                r'data-nonce=["\']([a-f0-9]{8,64})["\']',
            ]

            for pattern in patterns:
                match = re.search(pattern, html, re.IGNORECASE)
                if match:
                    nonce = match.group(1)
                    break

            if not nonce and BeautifulSoup:
                soup = BeautifulSoup(html, "html.parser")
                for script in soup.find_all("script"):
                    text = script.string or script.get_text() or ""
                    if "nonce" in text:
                        match = re.search(r'["\']([a-f0-9]{10})["\']', text)
                        if match:
                            nonce = match.group(1)
                            break

            if not nonce:
                for script in re.findall(r"<script\b[^>]*>(.*?)</script\s*>", html, re.I | re.S):
                    if "nonce" in script.lower():
                        match = re.search(r"""["']([a-f0-9]{10})["']""", script, re.I)
                        if match:
                            nonce = match.group(1)
                            break

            if not nonce:
                if attempt < retries - 1:
                    time.sleep(1)
                    continue
                return None

            guest_token = None
            for cookie in session_http.cookies:
                if any(k in cookie.name.lower() for k in ["mlp", "guest", "token"]):
                    guest_token = cookie.value
                    break

            if not guest_token:
                match = re.search(r'guest[_-]?token["\']?\s*[:=]\s*["\']([a-f0-9]+)["\']', html, re.IGNORECASE)
                guest_token = match.group(1) if match else uuid.uuid4().hex

            return {
                "session": session_http,
                "nonce": nonce,
                "guest_token": guest_token,
                "conversation_id": str(uuid.uuid4()),
            }
        except Exception as ex:
            logger.warning(f"fetch_real_session error (attempt {attempt + 1}): {ex}")
            if attempt < retries - 1:
                time.sleep(1)

    return None


def chat_with_model(model_id, user_message, session_data, model_display_name="AI", stream_print=False):
    """Send a prompt to the model and stream back the reply."""
    payload = {
        "message": user_message,
        "model": model_id,
        "conversation_id": session_data["conversation_id"],
        "attachments": [],
        "history": [],
        "lang": "ar",
        "github_repo": "",
        "mode": "quick",
    }

    headers = {
        "User-Agent": _USER_AGENT,
        "Accept-Encoding": "gzip, deflate",
        "Content-Type": "application/json",
        "sec-ch-ua-platform": '"Android"',
        "sec-ch-ua": '"Chromium";v="120", "Google Chrome";v="120"',
        "sec-ch-ua-mobile": "?1",
        "x-wp-nonce": session_data["nonce"],
        "x-mlp-guest-token": session_data["guest_token"],
        "x-mlp-guest-username": f"user_{session_data['conversation_id'][:6]}",
        "origin": HOME_URL,
        "sec-fetch-site": "same-origin",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
        "referer": f"{HOME_URL}/",
        "accept-language": "ar-EG,ar;q=0.9,en-US;q=0.8,en;q=0.7",
        "priority": "u=1, i",
    }

    try:
        response = session_data["session"].post(
            CHAT_URL, json=payload, headers=headers, stream=True, timeout=(30, 240)
        )

        if response.status_code != 200:
            return None, None

        full_reply = ""
        if stream_print:
            print()
            print(f"{model_display_name}:")

        for line in response.iter_lines():
            if not line:
                continue
            line = line.decode("utf-8", errors="replace")
            if not line.startswith("data:"):
                continue
            data_str = line[5:].strip()
            if not data_str or data_str == "keepalive":
                continue
            try:
                data = json.loads(data_str)
            except json.JSONDecodeError:
                continue

            if "token" in data and isinstance(data["token"], str):
                full_reply += data["token"]
                if stream_print:
                    print(data["token"], end="", flush=True)
            elif data.get("done"):
                if stream_print:
                    print()
                if data.get("conversation_id"):
                    session_data["conversation_id"] = data["conversation_id"]
                return full_reply, data

        return full_reply, None

    except requests.exceptions.RequestException as ex:
        logger.warning(f"chat_with_model request error ({model_id}): {ex}")
        return None, None


def extract_code_from_ai_response(raw_text):
    """
    استخراج الكود النظيف من رد الذكاء الاصطناعي مع التخلص من أي شروحات أو نصوص تمهيدية.
    """
    if not raw_text:
        return ""
    text = raw_text.strip()

    blocks = re.findall(r"```(?:[a-zA-Z0-9_\-\.\+]*\n)?(.*?)(?:```|$)", text, flags=re.DOTALL)
    if blocks:
        clean_blocks = [b.strip() for b in blocks if b.strip()]
        if clean_blocks:
            best_block = max(clean_blocks, key=len)
            if len(best_block) >= 15:
                return best_block

    if text.startswith("```"):
        text = re.sub(r"^```[^\n]*\n", "", text)
        text = re.sub(r"\n```$", "", text)
        return text.strip()

    return text


def repair_source(source, instructions, file_name, model_id=None):
    """
    Return a complete revised source file using the AI model, supporting large files.
    Tries primary model and automatically falls back to secondary models if needed.
    """
    source_bytes_len = len(source.encode("utf-8"))
    if source_bytes_len > MAX_SOURCE_BYTES:
        raise RepairServiceError(
            f"الملف أكبر من الحد المسموح لإرساله للخدمة ({int(MAX_SOURCE_BYTES / (1024 * 1024))} ميجابايت)."
        )

    session_data = fetch_real_session()
    if not session_data:
        raise RepairServiceError("تعذّر الاتصال بخدمة الذكاء الاصطناعي (فشل تهيئة الجلسة مع الخادم).")

    extra_rules = ""
    _stem, ext = os.path.splitext(file_name)
    ext_lower = ext.lower()

    if ext_lower == ".js":
        extra_rules = (
            "\nتوجيهات لملفات JavaScript / Node.js:\n"
            "- إذا كان الكود يستخدم مكتبة node-telegram-bot-api بالصيغة الشائعة: const TelegramBot = require('node-telegram-bot-api'); new TelegramBot(...); فلا تقم بتغييرها ولا تضع دوال فحص تنهي البرنامج بـ process.exit.\n"
            "- حافظ على بناء الجمل البرمجية الصحيحة في Node.js وتأكد من إغلاق الأقواس.\n"
        )
    elif ext_lower == ".php":
        extra_rules = (
            "\nتوجيهات لملفات PHP:\n"
            "- حافظ على علامة البداية <?php واحرص على كتابة كود PHP سليم برمجياً وإغلاق الأقواس والفواصل المنقوطة.\n"
        )
    elif ext_lower == ".py":
        extra_rules = (
            "\nتوجيهات لملفات Python:\n"
            "- تأكد من صحة الصياغة النحوية (Syntax) والمسافات البادئة (Indentation) بدقة.\n"
            "- لا تغير أسماء الدوال أو المتغيرات الأساسية غير المرتبطة بالطلب.\n"
        )

    prompt = (
        "أنت مبرمج محترف متخصص في تصحيح وإصلاح وتعديل ملفات الأكواد البرمجية. "
        "مهمتك: إصلاح الأخطاء وتنفيذ طلب المستخدم بأعلى دقة وبأقل تغييرات ممكنة.\n"
        "شروط صارمة:\n"
        "1. أعد محتوى الملف كاملاً وجاهزاً للتشغيل داخل كتلة كود واحدة فقط: ``` ... ```\n"
        "2. لا تكتب أي شرح أو مقدمات أو كلام بشري قبل أو بعد الكود نهائياً.\n"
        "3. حافظ على التوكنات والمتغيرات الأساسية ومنطق البوت الأصلي.\n"
        "4. لا تضف أي أكواد ضارة أو برمجيات خبيثة.\n\n"
        f"اسم الملف: {file_name}\n"
        f"طلب المستخدم: {instructions}\n"
        f"{extra_rules}\n"
        "محتوى الملف الحالي:\n"
        f"```text\n{source}\n```"
    )

    candidate_models = []
    if model_id:
        candidate_models.append(model_id)
    if DEFAULT_MODEL_ID not in candidate_models:
        candidate_models.append(DEFAULT_MODEL_ID)
    for fm in FALLBACK_MODELS:
        if fm not in candidate_models:
            candidate_models.append(fm)

    for candidate in candidate_models:
        try:
            logger.info(f"جاري إرسال التعديل للنموذج: {candidate}")
            reply, meta = chat_with_model(candidate, prompt, session_data)
            if not reply or not reply.strip():
                session_data = fetch_real_session() or session_data
                continue

            extracted = extract_code_from_ai_response(reply)
            if not extracted or len(extracted.strip()) < 10:
                continue

            if ext_lower == ".py":
                try:
                    ast.parse(extracted, filename=file_name)
                except SyntaxError as syn_err:
                    logger.warning(f"النموذج {candidate} أنتج كود Python به خطأ صياغة ({syn_err})؛ تجربة نموذج بديل...")
                    continue
            elif ext_lower == ".php":
                try:
                    chk = subprocess.run(["php", "-l"], input=extracted.encode("utf-8"), capture_output=True, timeout=5)
                    if chk.returncode != 0:
                        logger.warning(f"النموذج {candidate} أنتج كود PHP به خطأ صياغة؛ تجربة نموذج بديل...")
                        continue
                except Exception:
                    pass

            return extracted

        except Exception as ex:
            logger.warning(f"فشل النموذج {candidate}: {ex}")
            continue

    raise RepairServiceError("تعذّر الحصول على نسخة صالحة وخالية من الأخطاء من خدمة الذكاء الاصطناعي بعد تجربة كافة النماذج.")


def select_model(models_dict=None):
    target_models = models_dict if models_dict is not None else MODELS
    print("النماذج المتاحة:")
    for key, info in target_models.items():
        print(f"  [{key}] {info['name']}")
    while True:
        choice = input("\nاختر رقم النموذج: ").strip()
        if choice in target_models:
            return target_models[choice]
        print("اختيار غير صحيح.")


def main():
    session_data = fetch_real_session()
    if not session_data:
        print("❌ تعذّر الاتصال بخدمة الذكاء الاصطناعي.")
        sys.exit(1)

    model_info = select_model(MODELS)
    print(f"تم اختيار {model_info['name']}. يمكنك البدء بالمحادثة:\n")

    while True:
        try:
            print()
            user_msg = input("أنت: ").strip()
            if not user_msg:
                continue
            if user_msg.lower() in ["exit", "خروج", "quit"]:
                break

            reply, meta = chat_with_model(
                model_info["id"], user_msg, session_data, model_info["name"], stream_print=True
            )
            print()

            if not reply:
                session_data = fetch_real_session()
                if not session_data:
                    break
                reply, meta = chat_with_model(
                    model_info["id"], user_msg, session_data, model_info["name"], stream_print=True
                )
                print()

        except KeyboardInterrupt:
            break
        except Exception as ex:
            print(f"خطأ: {ex}")


# ==============================================================================
# 12. مسارات الويب و API وخدمات البقاء حياً (Health & KeepAlive)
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
            return jsonify({
                "success": True,
                "servers": all_srvs,
                "max_servers_per_user": get_max_servers_limit(),
                "max_storage_gb": int(get_max_storage_bytes() / (1024 ** 3)),
            })
        user_srvs = [s for s in all_srvs if str(s.get("owner")) == str(owner)]
        return jsonify({
            "success": True,
            "servers": user_srvs,
            "max_servers_per_user": get_max_servers_limit(),
            "max_storage_gb": int(get_max_storage_bytes() / (1024 ** 3)),
            "storage_used_bytes": get_user_storage_used_bytes(str(owner)),
        })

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
# 13. مراقبة العمليات وإبقاء الخدمة حية 24/7 + إطلاق البوت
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
            requests.get(f"[http://127.0.0.1](http://127.0.0.1):{port}/health", timeout=8)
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


def run_bot():
    load_settings()
    register_bot_commands()
    bot.infinity_polling(skip_pending=True)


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
    if "--cli" in sys.argv:
        main()
    else:
        port = int(os.environ.get("PORT", os.environ.get("SERVER_PORT", 30170)))
        app.run(host="0.0.0.0", port=port, debug=False)
