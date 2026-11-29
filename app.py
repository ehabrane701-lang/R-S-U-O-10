import hashlib
import io
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import uuid
import zipfile
from collections import defaultdict
from datetime import datetime, timedelta
from functools import wraps
from html import escape

import psutil
import requests
import telebot
from cryptography.fernet import Fernet
from flask import (
    Flask,
    Response,
    jsonify,
    make_response,
    redirect,
    request,
    send_file,
    send_from_directory,
    session,
    stream_with_context,
)
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Integer,
    String,
    Text,
    create_engine,
    text,
)
from sqlalchemy.orm import declarative_base, scoped_session, sessionmaker
from telebot import types
from werkzeug.security import check_password_hash, generate_password_hash

# ==============================================================================
# 1. إعداد السجلات والمسارات والتخزين الأساسي
# ==============================================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("ehab_unified_server_bot")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

USERS_DIR = os.path.join(BASE_DIR, "USERS")
USERS_ROOT = USERS_DIR
SERVERS_ROOT = os.path.join(BASE_DIR, "SERVERS")
DATA_DIR = os.path.join(BASE_DIR, "DATA")
LOGS_DIR = os.path.join(DATA_DIR, "logs")
ENCRYPTED_DIR = os.path.join(DATA_DIR, "encrypted")
DOWNLOAD_DIR = os.path.join(DATA_DIR, "downloads")
STORE_DIR = os.path.join(DATA_DIR, "store")
DEPS_CACHE_DIR = os.path.join(DATA_DIR, "deps")
PENDING_UPLOADS_DIR = os.path.join(DATA_DIR, "pending_uploads")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
BACKUPS_DIR = os.path.join(DATA_DIR, "backups")

USERS_DB = os.path.join(DATA_DIR, "users.json")
SERVERS_DB = os.path.join(DATA_DIR, "servers.json")
FILES_DB = os.path.join(DATA_DIR, "files.json")
STORE_DB = os.path.join(DATA_DIR, "store.json")
SETTINGS_DB = os.path.join(DATA_DIR, "settings.json")
TX_DB = os.path.join(DATA_DIR, "transactions.json")
BALANCE_DB = os.path.join(DATA_DIR, "balances.json")
CHANNELS_DB = os.path.join(DATA_DIR, "channels.json")
WEB_ORDERS_DB = os.path.join(DATA_DIR, "web_orders.json")
NAV_HISTORY_DB = os.path.join(DATA_DIR, "nav_history.json")
FAQ_DB = os.path.join(DATA_DIR, "faq.json")
INVOICES_DB = os.path.join(DATA_DIR, "invoices.json")
TICKETS_DB = os.path.join(DATA_DIR, "tickets.json")
SECURITY_LOG = os.path.join(DATA_DIR, "security.log")
FERNET_KEY_FILE = os.path.join(DATA_DIR, ".fernet.key")

FIRE_EFFECT_ID = os.environ.get("FIRE_EFFECT_ID") or None
DEV_TELEGRAM = os.environ.get("DEV_TELEGRAM", "https://t.me/Aehabbb")

KEEPALIVE_INTERVAL = int(os.environ.get("KEEPALIVE_INTERVAL", "600"))
AUTO_RESTART_SERVERS = os.environ.get("AUTO_RESTART_SERVERS", "true").lower() == "true"

MAX_SERVERS_PER_USER = int(os.environ.get("MAX_SERVERS_PER_USER", "5"))
MAX_STORAGE_GB = int(os.environ.get("MAX_STORAGE_GB", "1000"))
MAX_STORAGE_BYTES = MAX_STORAGE_GB * (1024 ** 3)

for _dir in (
    USERS_DIR,
    USERS_ROOT,
    SERVERS_ROOT,
    DATA_DIR,
    LOGS_DIR,
    ENCRYPTED_DIR,
    DOWNLOAD_DIR,
    STORE_DIR,
    DEPS_CACHE_DIR,
    PENDING_UPLOADS_DIR,
    UPLOAD_FOLDER,
    BACKUPS_DIR,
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
# 2. إعدادات الأدمن والتوكن و Flask و SQLAlchemy و Telegram Bot
# ==============================================================================
ADMIN_USERNAME = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD_RAW = os.environ.get("ADMIN_PASS", "admin123")
ADMIN_PASSWORD = ADMIN_PASSWORD_RAW
ADMIN_PASSWORD_HASH = generate_password_hash(ADMIN_PASSWORD_RAW)

TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "8713349409:AAE44l_bVh70tHNABrQA0WbFPNA1JtnZrDM")
BOT_TOKEN = TELEGRAM_TOKEN
TELEGRAM_CHAT_ID = str(os.environ.get("TELEGRAM_CHAT_ID", "1002670694"))
ADMIN_ID = int(
    os.environ.get("ADMIN_ID", TELEGRAM_CHAT_ID if TELEGRAM_CHAT_ID.lstrip("-").isdigit() else "1002670694")
)
API_URL = os.environ.get("API_URL", f"https://api.telegram.org/bot{BOT_TOKEN}/")

_env_admins = [x.strip() for x in os.environ.get("BOT_ADMIN_IDS", "").split(",") if x.strip()]
BOT_ADMIN_IDS = set([str(ADMIN_ID), TELEGRAM_CHAT_ID] + _env_admins)

app = Flask(__name__, static_folder=None)
app.secret_key = os.environ.get(
    "PANEL_SECRET_KEY",
    hashlib.sha256(f"{ADMIN_PASSWORD_RAW}:{TELEGRAM_TOKEN}:{BASE_DIR}".encode("utf-8")).hexdigest(),
)
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)
app.config["MAX_CONTENT_LENGTH"] = MAX_STORAGE_BYTES
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("HTTPS", "").lower() == "true"
    or os.environ.get("RENDER", "").lower() == "true"
)

DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    DATABASE_URL = f"sqlite:///{os.path.join(BASE_DIR, 'db.sqlite')}"

if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
    pool_recycle=300,
    pool_size=5,
    max_overflow=10,
)
db_session = scoped_session(
    sessionmaker(
        bind=engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
)
Base = declarative_base()
Base.query = db_session.query_property()


@app.teardown_appcontext
def shutdown_session(exception=None):
    db_session.remove()


class User(Base):
    __tablename__ = "users"
    username = Column(String(50), primary_key=True)
    email = Column(String(120), nullable=True)
    password = Column(String(255), nullable=False)
    is_admin = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.now)
    max_servers = Column(Integer, default=MAX_SERVERS_PER_USER)
    expiry_days = Column(Integer, default=365)
    last_login = Column(DateTime, nullable=True)
    telegram_id = Column(String(50), nullable=True)
    api_key = Column(String(128), nullable=True)
    is_unlimited = Column(Boolean, default=False)
    max_file_size_mb = Column(Integer, default=100)
    is_vip = Column(Boolean, default=False)
    is_banned = Column(Boolean, default=False)
    ban_ip = Column(String(100), nullable=True)
    ban_reason = Column(String(200), nullable=True)
    is_pending = Column(Boolean, default=False)
    balance = Column(Float, default=0.0)


class Server(Base):
    __tablename__ = "servers"
    folder = Column(String(100), primary_key=True)
    owner = Column(String(50), nullable=False)
    name = Column(String(100), nullable=False)
    path = Column(String(500), nullable=False)
    type = Column(String(20), default="Python")
    language = Column(String(20), default="python")
    status = Column(String(20), default="Stopped")
    created_at = Column(DateTime, default=datetime.now)
    startup_file = Column(String(200), default="")
    pid = Column(Integer, nullable=True)
    port = Column(Integer, nullable=True)
    plan = Column(String(20), default="free")
    storage_limit = Column(Integer, default=MAX_STORAGE_GB * 1024)
    ram_limit = Column(Integer, default=512)
    cpu_limit = Column(Float, default=0.5)
    start_time = Column(Float, nullable=True)


class Notification(Base):
    __tablename__ = "notifications"
    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(50), nullable=False)
    title = Column(String(200), nullable=False)
    message = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.now)
    is_read = Column(Boolean, default=False)


class Log(Base):
    __tablename__ = "logs"
    id = Column(Integer, primary_key=True, autoincrement=True)
    message = Column(Text)
    timestamp = Column(DateTime, default=datetime.now)


Base.metadata.create_all(bind=engine)

with engine.begin() as conn:
    for stmt in (
        "ALTER TABLE servers ADD COLUMN language VARCHAR(20) DEFAULT 'python'",
        "ALTER TABLE users ADD COLUMN is_pending BOOLEAN DEFAULT 0",
        "ALTER TABLE users ADD COLUMN balance FLOAT DEFAULT 0.0",
        "ALTER TABLE users ADD COLUMN email VARCHAR(120)",
    ):
        try:
            conn.execute(text(stmt))
        except Exception:
            pass

bot = telebot.TeleBot(TELEGRAM_TOKEN, parse_mode="HTML", threaded=True)

# ==============================================================================
# 3. دعم Docker وقواعد البيانات المنفصلة لكل خدمة
# ==============================================================================
DOCKER_AVAILABLE = False
try:
    result_check = subprocess.run(["docker", "info"], capture_output=True, timeout=5)
    DOCKER_AVAILABLE = result_check.returncode == 0
except Exception:
    DOCKER_AVAILABLE = False


def generate_dockerfile(language, server_path):
    if language == "python":
        return """FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt* ./
RUN pip install --no-cache-dir -r requirements.txt 2>/dev/null || echo "no requirements"
COPY . .
ENV PORT=8080
EXPOSE 8080
CMD ["python", "-u", "main.py"]
"""
    if language in ("nodejs", "javascript"):
        return """FROM node:18-slim
WORKDIR /app
COPY package*.json ./
RUN npm install 2>/dev/null || echo "no package.json"
COPY . .
ENV PORT=8080
EXPOSE 8080
CMD ["node", "index.js"]
"""
    return None


def get_container_name(folder):
    return ("elmodmen_" + folder).replace(" ", "_").lower()[:63]


def create_docker_container(folder, language, path, ram_limit=256, cpu_limit=0.5, storage_limit=100):
    if not DOCKER_AVAILABLE:
        return False, "Docker غير متاح على هذا السيرفر"
    container_name = get_container_name(folder)
    dockerfile_path = os.path.join(path, "Dockerfile")
    if not os.path.exists(dockerfile_path):
        content = generate_dockerfile(language, path)
        if content:
            with open(dockerfile_path, "w", encoding="utf-8") as f:
                f.write(content)
    subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
    image_name = ("elmodmen_" + folder + ":latest").lower()[:128]
    build_result = subprocess.run(
        ["docker", "build", "-t", image_name, "."],
        cwd=path,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if build_result.returncode != 0:
        return False, "فشل البناء:\n" + build_result.stderr[-500:]
    run_cmd = [
        "docker",
        "run",
        "-d",
        "--name",
        container_name,
        "--memory",
        f"{ram_limit}m",
        "--cpus",
        str(cpu_limit),
        "--network",
        "none",
        "--security-opt",
        "no-new-privileges",
        "--tmpfs",
        "/tmp:size=50m",
        "-v",
        f"{path}:/app",
        image_name,
    ]
    run_result = subprocess.run(run_cmd, capture_output=True, text=True, timeout=30)
    if run_result.returncode != 0:
        return False, "فشل التشغيل:\n" + run_result.stderr[-500:]
    return True, run_result.stdout.strip()


def stop_docker_container(folder):
    if not DOCKER_AVAILABLE:
        return
    subprocess.run(["docker", "stop", get_container_name(folder)], capture_output=True, timeout=15)


def remove_docker_container(folder):
    if not DOCKER_AVAILABLE:
        return
    cname = get_container_name(folder)
    iname = ("elmodmen_" + folder + ":latest").lower()[:128]
    subprocess.run(["docker", "stop", cname], capture_output=True, timeout=15)
    subprocess.run(["docker", "rm", "-f", cname], capture_output=True, timeout=10)
    subprocess.run(["docker", "rmi", "-f", iname], capture_output=True, timeout=10)


# ==============================================================================
# 4. هياكل الحالة والأقفال والحماية القصوى
# ==============================================================================
lock = threading.RLock()
DATA_LOCK = lock
_state_lock = threading.RLock()
_boot_guard_lock = threading.Lock()
_BOT_STARTED_FLAG = False
BOOT_TIME = time.time()

USERS = {}
running_procs = {}
server_states = {}
user_flow_state = {}
_cancelled_users = set()
_saved_messages = defaultdict(list)
rate_limit_store = defaultdict(list)
banned_ips = {}
API_TOKENS = {}

DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".msi", ".scr", ".vbs", ".vbe",
    ".ps1", ".psm1", ".apk", ".ipa", ".dmg", ".iso", ".so", ".dll", ".dylib",
}
MAX_SINGLE_FILE_BYTES = MAX_STORAGE_BYTES

BLOCKED_CODE_PATTERNS = [
    r"\bmarshal\.loads\s*\(",
    r"\bzlib\.decompress\s*\(",
    r"\bctypes\.",
    r"\bchild_process\b",
    r"\bexecSync\s*\(",
]

DEFAULT_FAQ = [
    {
        "id": "faq_1",
        "q": "متى يتم خصم رصيد المستخدم؟",
        "a": "لا يتم خصم أي رصيد من المستخدم إلا بعد تأكيد الدفع وإتمام الاستلام الفعلي للخدمة بنجاح.",
    },
    {
        "id": "faq_2",
        "q": "كيف يعمل زر الرجوع في البوت؟",
        "a": "يعود زر الرجوع إلى الخطوة السابقة مباشرة عبر سجل التنقل، وعند العودة للرئيسية يعيدك إلى القائمة الرئيسية دون فقدان البيانات.",
    },
    {
        "id": "faq_3",
        "q": "كيف يتم تخزين الخدمات والبيانات؟",
        "a": "تُخزَّن كل خدمة في ملف مستقل داخل مجلد DATA ثم تُجمع وتُدار بالكامل داخل هذا السيرفر الموحد مع حماية صارمة.",
    },
    {
        "id": "faq_4",
        "q": "ما أنواع السيرفرات والمواقع المدعومة؟",
        "a": "يدعم السيرفر مشاريع بايثون (Python) وجافا سكريبت (JavaScript / Node.js) وطلبات المواقع الإلكترونية والويب مع تثبيت تلقائي للمكاتب.",
    },
]


def normalize_runtime(rt: str | None) -> str:
    val = (rt or "").strip().lower()
    if val in ("js", "javascript", "node", "nodejs"):
        return "javascript"
    return val or "python"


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


def is_rate_limited(bucket_key: str, max_requests: int = 120, window_seconds: int = 60) -> bool:
    now = time.time()
    with lock:
        q = [t for t in rate_limit_store[bucket_key] if now - t < window_seconds]
        if len(q) >= max_requests:
            rate_limit_store[bucket_key] = q
            return True
        q.append(now)
        rate_limit_store[bucket_key] = q
        return False


def is_safe_file_upload(filename: str, size_bytes: int = 0) -> tuple[bool, str]:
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


def enforce_security_or_ban(uid: int, content: str, filename: str, chat_id: int, first_name_raw: str) -> bool:
    size_b = len(content.encode("utf-8", errors="ignore"))
    ok_f, reason_f = is_safe_file_upload(filename, size_b)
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
                    deco(
                        "🛡️ تنبيه أمني",
                        "تم حظر الملف لاحتوائه على تعليمات أو أوامر خطيرة أو مشبوهة.",
                        first_name_raw,
                    ),
                )
                return False
    return True


@app.before_request
def security_firewall():
    if request.path in ("/health", "/ping", "/api/ping"):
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
    suspicious_paths = [
        "..",
        "%2e%2e",
        "/.env",
        "/etc/passwd",
        "/proc/self",
        "wp-admin",
        "phpmyadmin",
        ".git/config",
    ]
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

    limit = 30 if request.path.startswith("/api/auth/") or request.path == "/api/login" else 300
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
        "script-src 'self' https: 'unsafe-inline' 'unsafe-eval' blob:; "
        "style-src 'self' https: 'unsafe-inline'; "
        "img-src 'self' https: data: blob:; "
        "connect-src 'self' https: http: ws: wss:; "
        "frame-ancestors 'self';"
    )
    if request.path.startswith("/api/") or request.path in ("/login", "/create", "/admin", "/dashboard"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


# ==============================================================================
# 5. تخزين كل خدمة في ملف منفصل وتجميعها في السيرفر الموحد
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


DEFAULT_SETTINGS = {
    "keyboard_hidden": False,
    "bot_locked": False,
    "channels": [],
    "admins": [ADMIN_ID],
    "python_upload_price": 1.0,
    "js_upload_price": 1.0,
    "website_request_price": 5.0,
    "max_servers_per_user": MAX_SERVERS_PER_USER,
    "max_storage_gb": MAX_STORAGE_GB,
    "paid_code_mode": True,
}


def _hash_password(raw_pass: str) -> str:
    return generate_password_hash(raw_pass)


def _verify_password(stored_hash: str, raw_pass: str) -> bool:
    if not stored_hash or not raw_pass:
        return False
    if stored_hash.startswith(("pbkdf2:", "scrypt:")):
        try:
            return check_password_hash(stored_hash, raw_pass)
        except Exception:
            return False
    if len(stored_hash) == 64:
        return hashlib.sha256(raw_pass.encode("utf-8")).hexdigest() == stored_hash
    return stored_hash == raw_pass


def init_db():
    if not os.path.isfile(USERS_DB):
        write_json(USERS_DB, {})
    if not os.path.isfile(SERVERS_DB):
        write_json(SERVERS_DB, {})
    if not os.path.isfile(FILES_DB):
        write_json(FILES_DB, {})
    if not os.path.isfile(STORE_DB):
        write_json(STORE_DB, {"items": []})
    if not os.path.isfile(TX_DB):
        write_json(TX_DB, {"transactions": []})
    if not os.path.isfile(BALANCE_DB):
        write_json(BALANCE_DB, {"balances": {}, "holds": {}})
    if not os.path.isfile(CHANNELS_DB):
        write_json(CHANNELS_DB, {"channels": []})
    if not os.path.isfile(WEB_ORDERS_DB):
        write_json(WEB_ORDERS_DB, {"orders": []})
    if not os.path.isfile(NAV_HISTORY_DB):
        write_json(NAV_HISTORY_DB, {})
    if not os.path.isfile(FAQ_DB):
        write_json(FAQ_DB, {"items": DEFAULT_FAQ})
    if not os.path.isfile(INVOICES_DB):
        write_json(INVOICES_DB, {"invoices": []})
    if not os.path.isfile(TICKETS_DB):
        write_json(TICKETS_DB, {"tickets": []})
    if not os.path.isfile(SETTINGS_DB):
        write_json(SETTINGS_DB, dict(DEFAULT_SETTINGS))

    admin_user = db_session.query(User).filter_by(username=ADMIN_USERNAME).first()
    if not admin_user:
        admin_user = User(
            username=ADMIN_USERNAME,
            email=f"{ADMIN_USERNAME}@nexusvps.local",
            password=_hash_password(ADMIN_PASSWORD_RAW),
            is_admin=True,
            max_servers=999999,
            expiry_days=3650,
            is_unlimited=True,
            max_file_size_mb=500,
            is_vip=True,
            balance=25.0,
        )
        db_session.add(admin_user)
        try:
            db_session.commit()
        except Exception:
            db_session.rollback()

    users_json = read_json(USERS_DB)
    if ADMIN_USERNAME not in users_json:
        users_json[ADMIN_USERNAME] = {
            "username": ADMIN_USERNAME,
            "email": f"{ADMIN_USERNAME}@nexusvps.local",
            "password": _hash_password(ADMIN_PASSWORD_RAW),
            "role": "admin",
            "plan": "pro",
            "banned": False,
            "balance": 25.0,
            "extraSlots": 0,
            "extraBackups": 5,
            "claimsCount": 0,
            "githubConnected": False,
            "aiProviders": {"OpenAI": True, "Gemini": True, "Claude": False, "DeepSeek": False},
            "createdAt": datetime.now().isoformat(),
        }
        write_json(USERS_DB, users_json)


def get_settings() -> dict:
    s = read_json(SETTINGS_DB)
    merged = dict(DEFAULT_SETTINGS)
    merged.update(s)
    ch_data = read_json(CHANNELS_DB).get("channels")
    if isinstance(ch_data, list):
        merged["channels"] = ch_data
    return merged


def save_settings(s: dict):
    merged = dict(DEFAULT_SETTINGS)
    merged.update(s or {})
    channels_list = merged.get("channels", [])
    write_json(CHANNELS_DB, {"channels": channels_list})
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


def is_admin(uid) -> bool:
    if uid is None:
        return False
    s_uid = str(uid).strip()
    if s_uid == ADMIN_USERNAME or s_uid in BOT_ADMIN_IDS:
        return True
    if s_uid.lstrip("-").isdigit():
        return int(s_uid) in get_admins()
    return False


def get_user_balance(uid_str: str) -> float:
    uid_str = str(uid_str)
    bdata = read_json(BALANCE_DB)
    balances = bdata.get("balances", {})
    if uid_str in balances:
        return round(float(balances[uid_str]), 2)
    users = read_json(USERS_DB)
    if uid_str in users and isinstance(users[uid_str], dict):
        val = float(users[uid_str].get("balance", 0.0))
        balances[uid_str] = val
        write_json(BALANCE_DB, {"balances": balances, "holds": bdata.get("holds", {})})
        return round(val, 2)
    return 0.0


def set_user_balance(uid_str: str, amount: float):
    uid_str = str(uid_str)
    val = round(float(amount), 2)
    bdata = read_json(BALANCE_DB)
    balances = bdata.get("balances", {})
    holds = bdata.get("holds", {})
    balances[uid_str] = val
    write_json(BALANCE_DB, {"balances": balances, "holds": holds})
    users = read_json(USERS_DB)
    if uid_str in users and isinstance(users[uid_str], dict):
        users[uid_str]["balance"] = val
        write_json(USERS_DB, users)
    try:
        u_row = db_session.query(User).filter_by(username=uid_str).first()
        if u_row:
            u_row.balance = val
            db_session.commit()
    except Exception:
        db_session.rollback()


def record_transaction(uid_str: str, tx_type: str, amount: float, status: str, note: str = ""):
    txdata = read_json(TX_DB)
    txs = txdata.get("transactions", [])
    txs.append(
        {
            "id": f"tx_{uuid.uuid4().hex[:10]}",
            "user_id": str(uid_str),
            "type": tx_type,
            "amount": round(float(amount), 2),
            "status": status,
            "note": note,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
    )
    write_json(TX_DB, {"transactions": txs})


def record_invoice(username: str, item: str, amount_str: str, status: str = "مدفوعة"):
    inv_data = read_json(INVOICES_DB)
    invs = inv_data.get("invoices", [])
    invs.insert(
        0,
        {
            "id": f"INV-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:4].upper()}",
            "user": str(username),
            "item": item,
            "amount": amount_str,
            "status": status,
            "date": datetime.now().strftime("%Y-%m-%d"),
        },
    )
    write_json(INVOICES_DB, {"invoices": invs})


def settle_paid_delivery(
    uid_str: str,
    amount: float,
    paid_confirmed: bool,
    delivered_confirmed: bool,
    service_name: str,
) -> tuple[bool, str]:
    cost = round(float(amount), 2)
    if cost <= 0:
        return True, "لا يوجد خصم مالي"
    if not paid_confirmed:
        record_transaction(uid_str, "charge_blocked", cost, "pending_payment", f"لم يتم الدفع: {service_name}")
        return False, "لم يتم خصم أي رصيد لأن الدفع لم يتم تأكيده بعد."
    if not delivered_confirmed:
        record_transaction(uid_str, "charge_blocked", cost, "pending_delivery", f"لم يتم الاستلام: {service_name}")
        return False, "لم يتم خصم أي رصيد لأن الاستلام لم يتم تأكيده بعد."

    current_bal = get_user_balance(uid_str)
    if current_bal < cost:
        record_transaction(uid_str, "charge_failed", cost, "insufficient_balance", f"رصيد غير كافٍ: {service_name}")
        return False, f"رصيدك الحالي ({current_bal}) غير كافٍ لإتمام خصم ({cost}) بعد الدفع والاستلام."

    new_bal = round(current_bal - cost, 2)
    set_user_balance(uid_str, new_bal)
    record_transaction(uid_str, "debit_settled", cost, "paid_and_delivered", f"تم الدفع والاستلام: {service_name}")
    record_invoice(uid_str, service_name, f"€{cost:.2f}", "مدفوعة")
    return True, f"تم تأكيد الدفع والاستلام وخصم {cost} بنجاح. الرصيد المتبقي: {new_bal}"


# ==============================================================================
# 6. إدارة مسار الرجوع خطوة للوراء وسجل التنقل
# ==============================================================================
def push_nav_history(uid: int, step_key: str):
    nav_data = read_json(NAV_HISTORY_DB)
    stack = nav_data.get(str(uid), [])
    if not stack or stack[-1] != step_key:
        stack.append(step_key)
    nav_data[str(uid)] = stack[-20:]
    write_json(NAV_HISTORY_DB, nav_data)


def pop_nav_history(uid: int) -> str:
    nav_data = read_json(NAV_HISTORY_DB)
    stack = nav_data.get(str(uid), [])
    if len(stack) > 1:
        stack.pop()
        prev = stack[-1]
    else:
        stack = ["main"]
        prev = "main"
    nav_data[str(uid)] = stack
    write_json(NAV_HISTORY_DB, nav_data)
    return prev


def reset_nav_history(uid: int):
    nav_data = read_json(NAV_HISTORY_DB)
    nav_data[str(uid)] = ["main"]
    write_json(NAV_HISTORY_DB, nav_data)


# ==============================================================================
# 7. مسارات التخزين وتشغيل السيرفرات وتثبيت المكاتب
# ==============================================================================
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
    return escape(str(v if v is not None else ""))


def deco(title: str, body: str, user_name: str = "") -> str:
    header = f"<b>❖ {escape(title)} ❖</b>"
    if user_name:
        header += f"\n<i>👤 {escape(user_name)}</i>"
    return f"{header}\n━━━━━━━━━━━━━━━━━━━━\n{body}"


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
    for rt in ("python", "javascript", "nodejs", "php"):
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


def get_user_servers(owner_key: str, runtime: str | None = None) -> list[dict]:
    servers = read_json(SERVERS_DB)
    rt_filter = normalize_runtime(runtime) if runtime else None
    res = []
    for sid, s in servers.items():
        if not isinstance(s, dict):
            continue
        if str(s.get("owner")) == str(owner_key):
            if rt_filter and normalize_runtime(s.get("runtime")) != rt_filter:
                continue
            item = dict(s)
            item["id"] = sid
            res.append(item)
    return res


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
    default_startup = "index.js" if rt in ("javascript", "nodejs") else "main.py"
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


def _sync_server_sql_record(record: dict, status_label: str = "Stopped", pid: int | None = None):
    try:
        folder = record.get("folder")
        if not folder:
            return
        row = db_session.query(Server).filter_by(folder=folder).first()
        if not row:
            row = Server(
                folder=folder,
                owner=str(record.get("owner", "")),
                name=str(record.get("name", folder)),
                path=str(record.get("dir", "")),
                type=str(record.get("runtime", "python")).upper(),
                language=normalize_runtime(record.get("runtime")),
                status=status_label,
                startup_file=str(record.get("startup_file", "main.py")),
                pid=pid,
                port=record.get("port"),
                plan="free",
                storage_limit=int(get_max_storage_bytes() / (1024 ** 2)),
                ram_limit=512,
                cpu_limit=0.5,
            )
            db_session.add(row)
        else:
            row.name = str(record.get("name", row.name))
            row.path = str(record.get("dir", row.path))
            row.language = normalize_runtime(record.get("runtime"))
            row.startup_file = str(record.get("startup_file", row.startup_file))
            row.status = status_label
            row.pid = pid
        db_session.commit()
    except Exception:
        db_session.rollback()


def create_user_server(
    owner_key: str,
    server_name: str,
    runtime: str,
    main_file: str | None = None,
    code: str | None = None,
    description: str | None = None,
) -> tuple[bool, str, dict | None]:
    rt = normalize_runtime(runtime)
    folder = sanitize_folder_name(server_name)
    if not folder or len(folder) < 2:
        folder = f"srv_{uuid.uuid4().hex[:6]}"

    with lock:
        u_json = read_json(USERS_DB).get(str(owner_key), {})
        extra_slots = int(u_json.get("extraSlots", 0) or 0)
        max_srvs = get_max_servers_limit() + extra_slots
        if not is_admin(owner_key):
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
        default_startup = "index.js" if rt in ("javascript", "nodejs") else "main.py"
        startup = safe_name(main_file) or default_startup
        if code is not None:
            starter_code = code
        elif rt in ("javascript", "nodejs"):
            starter_code = "console.log('JavaScript server is running!');\nsetInterval(() => {}, 60000);\n"
        else:
            starter_code = "import time\nprint('Python server is running!')\nwhile True:\n    time.sleep(60)\n"

        with open(os.path.join(sdir, startup), "w", encoding="utf-8") as sf:
            sf.write(starter_code)

        ensure_server_meta(owner_key, folder, rt, display_name=(server_name or folder).strip())

        record = {
            "id": srv_id,
            "owner": str(owner_key),
            "name": (server_name or folder).strip(),
            "desc": (description or "").strip(),
            "folder": folder,
            "runtime": rt,
            "startup_file": startup,
            "dir": sdir,
            "status": "stopped",
            "storage_limit_gb": int(get_max_storage_bytes() / (1024 ** 3)),
            "banned": False,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        servers_db[srv_id] = record
        write_json(SERVERS_DB, servers_db)
        _sync_server_sql_record(record, "Stopped")

        files_db = read_json(FILES_DB)
        files_db[srv_id] = [startup, "meta.json", "server.log"]
        write_json(FILES_DB, files_db)

        log_security(f"SERVER_CREATED id={srv_id} owner={owner_key} runtime={rt} folder={folder}")
        return True, "تم إنشاء السيرفر بنجاح", record


def get_server_by_id(srv_id: str) -> dict | None:
    s = read_json(SERVERS_DB).get(srv_id)
    if isinstance(s, dict):
        item = dict(s)
        item["id"] = srv_id
        return item
    return None


def save_file_to_server(srv: dict, filename: str, raw_bytes: bytes) -> tuple[bool, str, str]:
    clean_name = safe_name(filename)
    if not clean_name:
        return False, "اسم الملف غير صالح.", ""
    rt = normalize_runtime(srv.get("runtime"))
    ok, reason = is_safe_file_upload(clean_name, len(raw_bytes))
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
            elif rt in ("javascript", "nodejs") and clean_name.endswith((".js", ".mjs", ".cjs")):
                servers_db[sid]["startup_file"] = clean_name
            write_json(SERVERS_DB, servers_db)

        files_db = read_json(FILES_DB)
        flist = files_db.get(sid, [])
        if clean_name not in flist:
            flist.append(clean_name)
        files_db[sid] = flist
        write_json(FILES_DB, files_db)
        return True, "تم حفظ الملف بنجاح", dest
    except Exception as e:
        return False, f"فشل حفظ الملف: {e}", ""


def _append_server_log(log_path: str, text_line: str):
    try:
        with lock:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            with open(log_path, "a", encoding="utf-8", errors="replace") as f:
                f.write(text_line)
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


def _detect_startup_file(sdir: str, rt: str, preferred: str | None) -> str:
    if preferred:
        cand = safe_name(preferred)
        if cand and os.path.isfile(os.path.join(sdir, cand)):
            return cand
    if rt in ("javascript", "nodejs"):
        for cand in ("index.js", "bot.js", "server.js", "app.js", "main.js"):
            if os.path.isfile(os.path.join(sdir, cand)):
                return cand
        for fn in sorted(os.listdir(sdir)):
            if fn.endswith((".js", ".mjs", ".cjs")):
                return fn
        return preferred or "index.js"
    for cand in ("main.py", "bot.py", "app.py", "run.py", "server.py"):
        if os.path.isfile(os.path.join(sdir, cand)):
            return cand
    for fn in sorted(os.listdir(sdir)):
        if fn.endswith(".py"):
            return fn
    return preferred or "main.py"


def run_server_process(srv: dict) -> tuple[bool, str]:
    sid = srv.get("id")
    if not sid:
        return False, "معرف السيرفر مفقود"
    if srv.get("banned"):
        return False, "السيرفر محظور"

    sdir = srv.get("dir") or get_server_dir(srv.get("owner", "user"), srv.get("folder", sid), srv.get("runtime"))
    os.makedirs(sdir, exist_ok=True)
    rt = normalize_runtime(srv.get("runtime"))
    startup = _detect_startup_file(sdir, rt, srv.get("startup_file"))
    script_path = os.path.join(sdir, startup)
    if not os.path.isfile(script_path):
        with open(script_path, "w", encoding="utf-8") as f:
            if rt in ("javascript", "nodejs"):
                f.write("console.log('Bot running');\nsetInterval(() => {}, 60000);\n")
            else:
                f.write("import time\nprint('Bot running')\nwhile True:\n    time.sleep(60)\n")

    stop_server_process(sid)
    log_path = os.path.join(sdir, "server.log")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    _append_server_log(log_path, f"\n[{now_str}] [BOOT] Preparing {startup} ({rt})...\n")

    with _state_lock:
        server_states[sid] = "Running"

    def _launch_worker():
        logf = None
        try:
            if rt in ("javascript", "nodejs"):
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
                        rc = _stream_cmd_to_log(
                            [npm_bin, "install", "--no-audit", "--no-fund"],
                            sdir,
                            log_path,
                            timeout_sec=240,
                        )
                        _append_server_log(log_path, f"[NPM] Finished with exit code {rc}.\n")
                cmd = [node_bin, script_path]
            else:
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
            _sync_server_sql_record(srv, "Running", pid=proc.pid)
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
    srv = get_server_by_id(sid)
    if srv:
        _sync_server_sql_record(srv, "Stopped", pid=None)


def get_server_runtime_status(srv: dict) -> str:
    if srv.get("banned"):
        return "banned"
    sid = srv.get("id")
    with _state_lock:
        entry = running_procs.get(sid)
        if entry:
            proc, _ = entry
            if proc.poll() is None:
                return "running"
        st = server_states.get(sid, "stopped")
        return "running" if str(st).lower() == "running" else "stopped"


# ==============================================================================
# 8. القوائم ولوحات التحكم ومعالجات تيليجرام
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


def _style_prefix(style):
    mapping = {
        "success": "🟢 ",
        "danger": "🔴 ",
        "primary": "🔵 ",
        "warning": "🟡 ",
    }
    return mapping.get(style, "")


def btn(text_label, callback_data=None, url=None, style=None, icon_custom_emoji_id=None):
    kw = {}
    if callback_data is not None:
        kw["callback_data"] = str(callback_data)[:64]
    elif url is None:
        kw["callback_data"] = "noop"
    if url is not None:
        kw["url"] = str(url)
    display_text = text_label
    if style:
        prefix = _style_prefix(style)
        if prefix and not text_label.startswith(("🟢", "🔴", "🔵", "🟡")):
            display_text = f"{prefix}{text_label}"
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
                text_label=item.get("text", ""),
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


def send_msg(chat_id, text_body: str, reply_markup=None, effect_id=None):
    kwargs = {"parse_mode": "HTML", "disable_web_page_preview": True}
    if reply_markup is not None:
        kwargs["reply_markup"] = reply_markup
    if effect_id:
        kwargs["message_effect_id"] = effect_id
    try:
        return bot.send_message(chat_id, text_body, **kwargs)
    except TypeError:
        kwargs.pop("message_effect_id", None)
        return bot.send_message(chat_id, text_body, **kwargs)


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
                set_user_balance(uid, 0.0)
            else:
                db_users[uid]["last"] = int(time.time())
                db_users[uid]["name"] = first
                db_users[uid]["first_name"] = first or db_users[uid].get("first_name", "مستخدم")
                db_users[uid]["username"] = user
                db_users[uid]["balance"] = get_user_balance(uid)
            USERS = db_users
            write_json(USERS_DB, db_users)
            return db_users[uid], is_new
    except Exception as e:
        logger.warning(f"Register user error: {e}")
        return {}, False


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
            kb.add(btn(f"📢 {ch_title}", url=f"https://t.me/{ch_username}", style="primary"))
    kb.add(btn("✅ تحقق من الاشتراك", callback_data="check_sub", style="success"))
    kb.add(btn("🔙 رجوع", callback_data="nav_back", style="primary"))
    send_msg(
        chat_id,
        deco("🔔 اشتراك مطلوب", "يجب عليك الاشتراك في القنوات التالية لاستخدام البوت:"),
        kb,
        effect_id=FIRE_EFFECT_ID,
    )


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
        btn("🔙 رجوع للخطوة السابقة", callback_data="nav_back", style="primary"),
        btn("🏠 القائمة الرئيسية", callback_data="nav_main", style="primary"),
    )
    return kb


def main_kb(uid: int) -> types.InlineKeyboardMarkup:
    structure = [
        [
            {"text": "📤 رفع ملف", "callback_data": "upload_file_menu", "style": "success"},
            {"text": "🖥️ سيرفراتي", "callback_data": "my_servers", "style": "primary"},
        ],
        [
            {"text": "🌐 طلب موقع إلكتروني", "callback_data": "web_request_menu", "style": "primary"},
            {"text": "❓ الأسئلة الشائعة", "callback_data": "faq_menu", "style": "primary"},
        ],
        [
            {"text": "💻 حالة النظام", "callback_data": "admin_system_status", "style": "primary"},
            {"text": "👨‍💻 تواصل مع المطور", "url": DEV_TELEGRAM, "style": "primary"},
        ],
    ]
    if is_admin(uid):
        structure.append([{"text": "⚙️ لوحة الإدارة", "callback_data": "nav_admin", "style": "success"}])
    return build_keyboard(structure)


def upload_type_kb() -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("🐍 بايثون (Python)", callback_data="srv_create_pick:python", style="success"),
        btn("🟨 جافا سكريبت (JS)", callback_data="srv_create_pick:javascript", style="primary"),
    )
    kb.add(
        btn("🔙 رجوع", callback_data="nav_back", style="primary"),
        btn("🏠 الرئيسية", callback_data="nav_main", style="primary"),
    )
    return kb


def confirm_server_kb(runtime: str) -> types.InlineKeyboardMarkup:
    rt = normalize_runtime(runtime)
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("✅ تأكيد إنشاء السيرفر", callback_data=f"srv_confirm_create:{rt}", style="success"),
        btn("❌ إلغاء", callback_data="cancel", style="danger"),
    )
    kb.add(btn("🔙 رجوع", callback_data="nav_back", style="primary"))
    return kb


def cancel_kb(data: str = "cancel") -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("🔙 رجوع", callback_data="nav_back", style="primary"),
        btn("❌ إلغاء", callback_data=data, style="danger"),
    )
    return kb


def back_kb(data: str = "nav_back") -> types.InlineKeyboardMarkup:
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("🔙 رجوع", callback_data=data, style="primary"),
        btn("🏠 الرئيسية", callback_data="nav_main", style="primary"),
    )
    return kb


def build_home_text(uid: int, first_name_raw: str, chat_id: int) -> str:
    max_srvs = get_max_servers_limit()
    max_gb = int(get_max_storage_bytes() / (1024 ** 3))
    used_str = format_storage_gb(get_user_storage_used_bytes(str(uid)))
    plan_label = "أدمن (كود مدفوع 👑)" if is_admin(uid) else "مستخدم نشط (كود مدفوع ✅)"
    srv_count = len(get_user_servers(str(uid)))
    uptime_str = format_uptime(time.time() - BOOT_TIME)
    balance_val = get_user_balance(str(uid))
    return (
        f"<b><blockquote>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</blockquote></b>\n"
        f"<b>   🌟 أهلاً بك عزيزي  ⦗ {esc(first_name_raw)} ⦘ 🌟   </b>\n"
        f"<b><blockquote>▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱▱</blockquote></b>\n\n"
        f"<b>💌 ︙ ايدي المستخدم : <code>{chat_id}</code></b>\n"
        f"<b>💰 ︙ رصيدك المالي : <tg-spoiler>{balance_val}</tg-spoiler> ₽</b>\n"
        f"<b>🖥️ ︙ سيرفراتك : <code>{srv_count} / {max_srvs}</code></b>\n"
        f"<b>💾 ︙ المساحة : <code>{used_str} / {max_gb} GB</code></b>\n"
        f"<b>🏷 ︙ نوع الحساب : <code>{plan_label}</code></b>\n"
        f"<b>🚀 ︙ التشغيل المستمر : 24/7 (<code>{uptime_str}</code>)</b>\n"
        f"<b>🛡️ ︙ الحماية والرصيد : <u>لا يُخصم الرصيد إلا بعد الدفع والاستلام</u></b>\n\n"
        f"<b>💻 ︙ تحكم الآن بكافة الأقسام عبر الأزرار أدناه 👇</b>"
    )


def build_faq_text() -> str:
    faq_items = read_json(FAQ_DB).get("items") or DEFAULT_FAQ
    lines = []
    for idx, item in enumerate(faq_items, 1):
        lines.append(f"<b>{idx}. ❓ {esc(item.get('q', ''))}</b>")
        lines.append(f"   <i>✅ {esc(item.get('a', ''))}</i>\n")
    return "\n".join(lines)


def render_step_view(uid: int, cid: int, first_name_raw: str, step_key: str, msg_id: int | None = None):
    if msg_id:
        del_msg(cid, msg_id)
    if step_key == "upload_menu":
        push_nav_history(uid, "upload_menu")
        max_srvs = get_max_servers_limit()
        max_gb = int(get_max_storage_bytes() / (1024 ** 3))
        text_body = (
            f"اختر نوع السيرفر الذي تريد إنشاءه والرفع إليه:\n"
            f"• <b>الحد المسموح:</b> <code>{max_srvs}</code> سيرفرات وسعة حتى <code>{max_gb} GB</code>.\n"
            f"• <b>قاعدة الرصيد:</b> لا يُخصم الرصيد إلا بعد الدفع والاستلام.\n\n"
            "• <b>🐍 بايثون (Python)</b>: ملفات <code>.py</code> و <code>requirements.txt</code>.\n"
            "• <b>🟨 جافا سكريبت (JS)</b>: ملفات <code>.js</code> و <code>package.json</code>."
        )
        m = send_msg(cid, deco("📤 رفع ملف", text_body, first_name_raw), upload_type_kb(), effect_id=FIRE_EFFECT_ID)
        save_message(cid, m.message_id)
    elif step_key == "my_servers":
        push_nav_history(uid, "my_servers")
        srvs = get_user_servers(str(uid))
        if not srvs:
            send_msg(
                cid,
                deco("🖥️ سيرفراتي", "لا توجد لديك سيرفرات حالياً. اضغط على رفع ملف لإنشاء سيرفر جديد.", first_name_raw),
                back_kb("nav_back"),
            )
            return
        kb = types.InlineKeyboardMarkup(row_width=1)
        lines = []
        for s in srvs:
            st = get_server_runtime_status(s)
            lines.append(f"• <b>{esc(s.get('name'))}</b> (<code>{esc(s.get('runtime'))}</code>) — <code>{st}</code>")
            kb.add(btn(f"▶️ تشغيل: {s.get('name')}", callback_data=f"srv_run:{s.get('id')}", style="success"))
            kb.add(btn(f"⏹ إيقاف: {s.get('name')}", callback_data=f"srv_stop:{s.get('id')}", style="danger"))
        kb.add(btn("🔙 رجوع", callback_data="nav_back", style="primary"))
        send_msg(cid, deco("🖥️ سيرفراتي", "\n".join(lines), first_name_raw), kb)
    elif step_key == "web_request":
        push_nav_history(uid, "web_request")
        with lock:
            user_flow_state[uid] = {"step": "awaiting_web_request"}
        send_msg(
            cid,
            deco(
                "🌐 طلب موقع إلكتروني",
                "أرسل تفاصيل الموقع الإلكتروني المطلوب (الاسم، الغرض، المزايا)، وسيتم تسجيل الطلب وتخزينه.\n"
                "<b>ملاحظة:</b> لا يتم خصم أي رصيد إلا بعد تأكيد الدفع والاستلام.",
                first_name_raw,
            ),
            cancel_kb(),
        )
    elif step_key == "faq":
        push_nav_history(uid, "faq")
        send_msg(cid, deco("❓ الأسئلة الشائعة", build_faq_text(), first_name_raw), back_kb("nav_back"))
    elif step_key == "admin" and is_admin(uid):
        push_nav_history(uid, "admin")
        admin_panel_by_chat(cid, first_name_raw)
    else:
        reset_nav_history(uid)
        send_msg(
            cid,
            deco("🏠 القائمة الرئيسية", build_home_text(uid, first_name_raw, cid), first_name_raw),
            main_kb(uid),
            effect_id=FIRE_EFFECT_ID,
        )


@bot.message_handler(commands=["start", "admin"])
def start_cmd(msg):
    try:
        uid = msg.from_user.id
        cid = msg.chat.id
        first_name_raw = msg.from_user.first_name or "مستخدم"
        clear_user_flow(uid)
        reset_nav_history(uid)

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
                push_nav_history(uid, "admin")
                admin_panel_by_chat(cid, first_name_raw)
            else:
                send_msg(cid, "<b>أهلاً بك!</b>")
            return

        send_msg(
            cid,
            deco("🏠 القائمة الرئيسية", build_home_text(uid, first_name_raw, cid), first_name_raw),
            main_kb(uid),
            effect_id=FIRE_EFFECT_ID,
        )
    except Exception as err:
        log_security(f"START_ERROR err={err}")
        send_msg(msg.chat.id, deco("⚠️ تنبيه", "حدث خطأ مؤقت أثناء تشغيل القائمة، أعد المحاولة."))


def open_upload_type_menu(cid: int, uid: int, first_name_raw: str, message_id: int | None = None):
    clear_user_flow(uid)
    render_step_view(uid, cid, first_name_raw, "upload_menu", message_id)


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
    push_nav_history(uid, f"srv_name:{rt}")

    with lock:
        user_flow_state[uid] = {"step": "awaiting_server_name", "runtime": rt}
        _cancelled_users.discard(uid)

    del_msg(cid, call.message.message_id)
    m = send_msg(
        cid,
        deco(
            f"✏️ اسم السيرفر ({rt_label})",
            f"لقد اخترت <b>{rt_label}</b>.\n\nاكتب <b>اسم السيرفر</b> مباشرة الآن وأرسله:",
            first_name_raw,
        ),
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
        m = send_msg(
            cid,
            deco("❌ اسم غير صالح", "اكتب اسماً واضحاً للسيرفر (حرفين على الأقل):", first_name_raw),
            cancel_kb(),
        )
        save_message(cid, m.message_id)
        return

    rt = normalize_runtime(st["runtime"])
    rt_label = "🟨 جافا سكريبت (JavaScript)" if rt == "javascript" else "🐍 بايثون (Python)"
    push_nav_history(uid, f"srv_confirm:{rt}")
    with lock:
        user_flow_state[uid] = {
            "step": "awaiting_confirm_create",
            "runtime": rt,
            "raw_name": raw_name,
            "folder": folder,
        }

    text_body = (
        f"هل أنت متأكد من إنشاء السيرفر بالبيانات التالية؟\n\n"
        f"• <b>اسم السيرفر:</b> <code>{escape(raw_name)}</code>\n"
        f"• <b>اسم المجلد:</b> <code>{escape(folder)}</code>\n"
        f"• <b>النوع:</b> <b>{rt_label}</b>"
    )
    send_msg(cid, deco("🔔 تأكيد إنشاء السيرفر", text_body, first_name_raw), confirm_server_kb(rt))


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

    push_nav_history(uid, f"srv_upload:{srv['id']}")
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
    text_body = (
        f"تم إنشاء السيرفر بنجاح! 🎉\n\n"
        f"• <b>السيرفر:</b> <code>{escape(srv_name)}</code>\n"
        f"• <b>المسار:</b> <code>{escape(srv_dir)}</code>\n\n"
        f"📤 أرسل ملف {exts_hint} لرفعه وتشغيله تلقائياً:"
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(btn("▶️ تشغيل السيرفر الآن", callback_data=f"srv_run:{srv_id}", style="success"))
    kb.add(
        btn("🔙 رجوع", callback_data="nav_back", style="primary"),
        btn("🏠 القائمة الرئيسية", callback_data="nav_main", style="primary"),
    )
    send_msg(cid, deco("✅ تم إنشاء السيرفر بنجاح", text_body, first_name_raw), kb)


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
    if not fname:
        return

    try:
        finfo = bot.get_file(doc.file_id)
        raw_bytes = bot.download_file(finfo.file_path)
    except Exception as e:
        log_security(f"TG_DOWNLOAD_ERR uid={uid} err={e}")
        send_msg(cid, deco("❌ فشل التحميل", "تعذر تحميل الملف من تيليجرام.", first_name_raw), back_kb("nav_back"))
        return

    if fname.endswith((".py", ".js", ".mjs", ".cjs", ".json", ".txt", ".env")):
        text_content = raw_bytes.decode("utf-8", errors="replace")
        if not enforce_security_or_ban(uid, text_content, fname, cid, first_name_raw):
            return

    ok, info_msg, dest_path = save_file_to_server(srv, fname, raw_bytes)
    if not ok:
        send_msg(cid, deco("❌ فشل الرفع", info_msg, first_name_raw), back_kb("nav_back"))
        return

    auto_started = False
    start_msg = ""
    if fname.endswith((".py", ".js", ".mjs", ".cjs")):
        auto_started, start_msg = run_server_process(srv)

    status_line = "🟢 تم بدء تثبيت المكاتب وتشغيل السيرفر!" if auto_started else f"ℹ️ {escape(start_msg)}"
    srv_name = srv["name"]
    srv_id = srv["id"]
    text_body = (
        f"تم رفع الملف <code>{escape(fname)}</code> إلى السيرفر <code>{escape(srv_name)}</code>!\n\n"
        f"• <b>المسار:</b> <code>{escape(dest_path)}</code>\n"
        f"• <b>التشغيل:</b> {status_line}"
    )
    kb = types.InlineKeyboardMarkup(row_width=2)
    kb.add(
        btn("▶️ تشغيل / إعادة تشغيل", callback_data=f"srv_run:{srv_id}", style="success"),
        btn("⏹ إيقاف", callback_data=f"srv_stop:{srv_id}", style="danger"),
    )
    kb.add(
        btn("🔙 رجوع", callback_data="nav_back", style="primary"),
        btn("🏠 القائمة الرئيسية", callback_data="nav_main", style="primary"),
    )
    send_msg(cid, deco("📤 تم الرفع بنجاح", text_body, first_name_raw), kb)


def handle_web_request_input(msg):
    uid = msg.from_user.id
    cid = msg.chat.id
    first_name_raw = msg.from_user.first_name or "مستخدم"
    details = (msg.text or "").strip()
    del_msg(cid, msg.message_id)
    clear_user_flow(uid)

    if not details:
        send_msg(cid, deco("❌ طلب فارغ", "يرجى كتابة تفاصيل الموقع الإلكتروني المطلوب.", first_name_raw), back_kb("nav_back"))
        return

    orders_data = read_json(WEB_ORDERS_DB)
    orders = orders_data.get("orders", [])
    order_id = f"web_{uuid.uuid4().hex[:8]}"
    orders.append(
        {
            "id": order_id,
            "user_id": str(uid),
            "username": msg.from_user.username or first_name_raw,
            "details": details,
            "status": "pending_payment_and_delivery",
            "charged": False,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
    )
    write_json(WEB_ORDERS_DB, {"orders": orders})
    send_msg(
        cid,
        deco(
            "✅ تم تسجيل طلب الموقع",
            f"رقم الطلب: <code>{order_id}</code>\n"
            f"تم تخزين طلبك بنجاح. <b>لن يتم خصم أي رصيد إلا بعد تأكيد الدفع والاستلام.</b>",
            first_name_raw,
        ),
        back_kb("nav_back"),
    )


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

    with lock:
        st = user_flow_state.get(uid)

    if st:
        step = st.get("step")
        if step == "awaiting_server_name" and msg.content_type == "text":
            handle_server_name_input(msg)
        elif step == "awaiting_server_file_upload" and msg.content_type == "document":
            handle_auto_server_file_upload(msg)
        elif step == "awaiting_web_request" and msg.content_type == "text":
            handle_web_request_input(msg)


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
            reset_nav_history(uid)
            bot.answer_callback_query(call.id, "🏠 القائمة الرئيسية")
            del_msg(cid, call.message.message_id)
            send_msg(
                cid,
                deco("🏠 القائمة الرئيسية", build_home_text(uid, first_name_raw, cid), first_name_raw),
                main_kb(uid),
            )
            return

        if data == "nav_back":
            clear_user_flow(uid)
            prev_step = pop_nav_history(uid)
            bot.answer_callback_query(call.id, "🔙 رجوع للخطوة السابقة")
            render_step_view(uid, cid, first_name_raw, prev_step, call.message.message_id)
            return

        if data == "check_sub":
            if check_sub(uid):
                bot.answer_callback_query(call.id, "✅ تم التحقق من الاشتراك!")
                del_msg(cid, call.message.message_id)
                reset_nav_history(uid)
                send_msg(
                    cid,
                    deco("🏠 القائمة الرئيسية", build_home_text(uid, first_name_raw, cid), first_name_raw),
                    main_kb(uid),
                )
            else:
                bot.answer_callback_query(call.id, "⚠️ لم يتم الاشتراك في جميع القنوات بعد!", show_alert=True)
            return

        if data in ("upload_file_menu", "nav_upload", "nav_upload_py", "nav_upload_js"):
            bot.answer_callback_query(call.id)
            open_upload_type_menu(cid, uid, first_name_raw, call.message.message_id)
            return

        if data == "my_servers":
            bot.answer_callback_query(call.id)
            render_step_view(uid, cid, first_name_raw, "my_servers", call.message.message_id)
            return

        if data == "web_request_menu":
            bot.answer_callback_query(call.id)
            render_step_view(uid, cid, first_name_raw, "web_request", call.message.message_id)
            return

        if data == "faq_menu":
            bot.answer_callback_query(call.id)
            render_step_view(uid, cid, first_name_raw, "faq", call.message.message_id)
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

        if data == "admin_maintenance_on":
            if not is_admin(uid):
                bot.answer_callback_query(call.id, "❌ للمشرفين فقط.", show_alert=True)
                return
            s = load_settings()
            s["bot_locked"] = True
            save_settings(s)
            bot.answer_callback_query(call.id, "🔒 تم تفعيل وضع الصيانة", show_alert=True)
            admin_panel_by_chat(cid, first_name_raw)
            return

        if data == "admin_maintenance_off":
            if not is_admin(uid):
                bot.answer_callback_query(call.id, "❌ للمشرفين فقط.", show_alert=True)
                return
            s = load_settings()
            s["bot_locked"] = False
            save_settings(s)
            bot.answer_callback_query(call.id, "🔓 تم إلغاء وضع الصيانة", show_alert=True)
            admin_panel_by_chat(cid, first_name_raw)
            return

        if data == "adm_stop_all":
            if not is_admin(uid):
                bot.answer_callback_query(call.id, "❌ للمشرفين فقط.", show_alert=True)
                return
            for sid in list(running_procs.keys()):
                stop_server_process(sid)
            bot.answer_callback_query(call.id, "⏹ تم إيقاف كل السيرفرات النشطة.", show_alert=True)
            return

        if data == "adm_restart_all":
            if not is_admin(uid):
                bot.answer_callback_query(call.id, "❌ للمشرفين فقط.", show_alert=True)
                return
            for sid, srv in read_json(SERVERS_DB).items():
                if isinstance(srv, dict):
                    srv["id"] = sid
                    run_server_process(srv)
            bot.answer_callback_query(call.id, "🔄 تم إعادة تشغيل السيرفرات.", show_alert=True)
            return

        if data == "admin_system_status":
            if not is_admin(uid):
                bot.answer_callback_query(call.id, "❌ للمشرفين فقط.", show_alert=True)
                return
            push_nav_history(uid, "admin_system_status")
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
            push_nav_history(uid, "admin")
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
# 9. مسارات الويب المدمجة و API الكامل (Dashboard, Admin, Bot API & Streams)
# ==============================================================================
def _resolve_auth_user() -> dict | None:
    auth_header = (request.headers.get("Authorization") or "").strip()
    token = ""
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    if not token:
        token = (request.args.get("token") or "").strip()

    now = time.time()
    if token:
        with lock:
            t_info = API_TOKENS.get(token)
            if t_info and t_info.get("exp", 0) > now:
                return {"username": t_info["username"], "is_admin": bool(t_info["is_admin"])}

    if "username" in session:
        uname = str(session["username"])
        u_sess = session.get("user") or {}
        return {"username": uname, "is_admin": bool(u_sess.get("is_admin") or uname == ADMIN_USERNAME)}

    u_sess = session.get("user") or {}
    if u_sess.get("username"):
        uname = str(u_sess["username"])
        return {"username": uname, "is_admin": bool(u_sess.get("is_admin") or uname == ADMIN_USERNAME)}
    return None


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_u = _resolve_auth_user()
        if not auth_u:
            if request.path.startswith("/api/") or request.headers.get("X-Requested-With") == "XMLHttpRequest":
                return jsonify({"success": False, "detail": "Unauthorized"}), 401
            return redirect("/login")
        return fn(*args, **kwargs)

    return wrapper


def _current_owner_key() -> str:
    auth_u = _resolve_auth_user()
    if auth_u and auth_u.get("username"):
        return str(auth_u["username"])
    return "guest"


def _is_current_admin() -> bool:
    auth_u = _resolve_auth_user()
    return bool(auth_u and auth_u.get("is_admin"))


def _can_access_server(srv: dict) -> bool:
    if _is_current_admin():
        return True
    owner = _current_owner_key()
    return str(srv.get("owner")) == owner


def _issue_token(username: str, is_admin_flag: bool) -> str:
    tok = secrets.token_urlsafe(32)
    with lock:
        API_TOKENS[tok] = {
            "username": username,
            "is_admin": bool(is_admin_flag),
            "exp": time.time() + (30 * 86400),
        }
    return tok


def _read_server_files_map(sdir: str) -> dict:
    result = {}
    if not sdir or not os.path.isdir(sdir):
        return result
    skip_dirs = {"__pycache__", ".git", "node_modules", ".venv", "venv"}
    for root_dir, dirs, files in os.walk(sdir):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fn in sorted(files):
            if fn in ("server.log", "meta.json"):
                continue
            full_p = os.path.join(root_dir, fn)
            rel_p = os.path.relpath(full_p, sdir).replace("\\", "/")
            try:
                if os.path.getsize(full_p) > 512 * 1024:
                    continue
                with open(full_p, "r", encoding="utf-8", errors="replace") as f:
                    result[rel_p] = f.read()
            except Exception:
                pass
    return result


def _read_server_logs_list(sdir: str) -> list:
    log_path = os.path.join(sdir or "", "server.log")
    if not os.path.isfile(log_path):
        return []
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
            return lines[-300:]
    except Exception:
        return []


def _enrich_server_payload(srv: dict) -> dict:
    item = dict(srv)
    sdir = item.get("dir") or get_server_dir(item.get("owner", ""), item.get("folder", ""), item.get("runtime"))
    item["dir"] = sdir
    item["status"] = get_server_runtime_status(item)
    item["mainFile"] = item.get("startup_file") or (
        "index.js" if normalize_runtime(item.get("runtime")) in ("javascript", "nodejs") else "main.py"
    )
    item["files"] = _read_server_files_map(sdir)
    item["logs"] = _read_server_logs_list(sdir)
    item.setdefault("ramUsed", 64)
    item.setdefault("ramLimit", 512)
    item.setdefault("diskUsed", max(1, int(get_dir_size_bytes(sdir) / (1024 ** 2))))
    item.setdefault("diskLimit", MAX_STORAGE_GB * 1024)
    item.setdefault("node", "local-unified-node")
    item.setdefault("sshUser", item.get("folder", "user"))
    item.setdefault("netIn", "1.5 MB")
    item.setdefault("netOut", "3.2 MB")
    item.setdefault("domain", f"{item.get('folder', 'app')}.nexusvps.app")
    item.setdefault("backups", [])
    return item


@app.route("/health")
@app.route("/ping")
@app.route("/api/ping", methods=["GET", "POST"])
def health_check():
    return jsonify(
        {
            "status": "ok",
            "timestamp": str(datetime.now()),
            "service": "24/7 Unified HostBot & WebServer",
            "uptime": format_uptime(time.time() - BOOT_TIME),
            "active_servers": len(running_procs),
            "docker_available": DOCKER_AVAILABLE,
            "max_servers_per_user": get_max_servers_limit(),
            "max_storage_gb": int(get_max_storage_bytes() / (1024 ** 3)),
        }
    ), 200


def _serve_html_file(preferred_names: tuple[str, ...], fallback_status: int = 200):
    for fname in preferred_names:
        candidate = os.path.join(BASE_DIR, fname)
        if os.path.isfile(candidate):
            return send_from_directory(BASE_DIR, fname)
    return jsonify({"success": True, "service": "EHAB VPS Unified Server"}), fallback_status


@app.route("/")
def home():
    return _serve_html_file(("index.html", "login.html"))


@app.route("/login")
def login_page():
    return _serve_html_file(("login.html", "index.html"))


@app.route("/dashboard")
@app.route("/index.html")
@app.route("/create")
def dashboard():
    return _serve_html_file(("index.html",))


@app.route("/admin")
def admin_panel():
    return _serve_html_file(("admin_panel.html", "index.html"))


@app.route("/api/register", methods=["POST"])
@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    email = (data.get("email") or "").strip()
    password = (data.get("password") or "").strip()

    if not re.match(r"^[a-z0-9_]{3,20}$", username):
        return jsonify({"success": False, "message": "اسم المستخدم يجب أن يكون بين 3 و 20 حرفاً (أحرف/أرقام/_)"}), 400
    if len(password) < 6:
        return jsonify({"success": False, "message": "كلمة المرور يجب أن تكون 6 أحرف على الأقل"}), 400
    if username == ADMIN_USERNAME:
        return jsonify({"success": False, "message": "لا يمكن استخدام هذا الاسم"}), 400

    with lock:
        users_json = read_json(USERS_DB)
        if username in users_json or db_session.query(User).filter_by(username=username).first():
            return jsonify({"success": False, "message": "اسم المستخدم مستخدم مسبقاً"}), 409

        pw_hash = _hash_password(password)
        new_user = User(
            username=username,
            email=email,
            password=pw_hash,
            is_admin=False,
            max_servers=MAX_SERVERS_PER_USER,
            expiry_days=365,
            max_file_size_mb=500,
            is_pending=False,
            balance=2.0,
        )
        db_session.add(new_user)
        try:
            db_session.commit()
        except Exception:
            db_session.rollback()
            return jsonify({"success": False, "message": "خطأ في إنشاء الحساب، حاول مرة أخرى"}), 500

        users_json[username] = {
            "username": username,
            "email": email,
            "password": pw_hash,
            "role": "user",
            "plan": "free",
            "banned": False,
            "balance": 2.0,
            "extraSlots": 0,
            "extraBackups": 0,
            "claimsCount": 0,
            "githubConnected": False,
            "aiProviders": {"OpenAI": False, "Gemini": True, "Claude": False, "DeepSeek": False},
            "createdAt": datetime.now().isoformat(),
        }
        write_json(USERS_DB, users_json)
        set_user_balance(username, 2.0)

        user_dir = os.path.join(USERS_DIR, username)
        os.makedirs(user_dir, exist_ok=True)
        os.makedirs(os.path.join(user_dir, "SERVERS"), exist_ok=True)

        create_user_server(
            username,
            f"{username}-bot",
            "python",
            main_file="main.py",
            code=f"# مرحباً {username} في EHAB VPS\nprint('تم تشغيل سيرفرك المجاني بنجاح ✅')\n",
            description="سيرفر مجاني تلقائي عند إنشاء الحساب · 1000 جيجا",
        )

    return jsonify({"success": True, "message": "تم إنشاء الحساب بنجاح", "username": username})


@app.route("/api/login", methods=["POST"])
@app.route("/api/auth/login", methods=["POST"])
def api_login():
    ip = get_client_ip()
    if is_rate_limited(f"login:{ip}", max_requests=25, window_seconds=120):
        return jsonify({"success": False, "message": "محاولات كثيرة، حاول لاحقاً"}), 429

    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip().lower()
    password = (data.get("password") or "").strip()

    if username == ADMIN_USERNAME and password == ADMIN_PASSWORD_RAW:
        session.clear()
        session["username"] = ADMIN_USERNAME
        session["user"] = {"username": ADMIN_USERNAME, "is_admin": True}
        session.permanent = True
        tok = _issue_token(ADMIN_USERNAME, True)
        return jsonify(
            {
                "success": True,
                "token": tok,
                "redirect": "/dashboard",
                "username": ADMIN_USERNAME,
                "is_admin": True,
            }
        )

    db_session.expire_all()
    user = db_session.query(User).filter_by(username=username).first()
    users_json = read_json(USERS_DB)
    u_json = users_json.get(username)

    if not user and not u_json:
        return jsonify({"success": False, "message": "المستخدم غير موجود"}), 401

    stored_pw = user.password if user else (u_json or {}).get("password", "")
    if not _verify_password(stored_pw, password):
        return jsonify({"success": False, "message": "كلمة المرور غير صحيحة"}), 401

    if (user and user.is_banned) or (u_json and u_json.get("banned")):
        return jsonify({"success": False, "message": "الحساب محظور"}), 403

    if user and user.is_pending:
        return jsonify({"success": False, "message": "⏳ حسابك لا يزال قيد المراجعة."}), 403

    is_adm = bool((user and user.is_admin) or (u_json and u_json.get("role") == "admin") or username == ADMIN_USERNAME)
    session.clear()
    session["username"] = username
    session["user"] = {"username": username, "uid": username, "is_admin": is_adm}
    session.permanent = True
    tok = _issue_token(username, is_adm)

    if user:
        user.last_login = datetime.now()
        try:
            db_session.commit()
        except Exception:
            db_session.rollback()

    return jsonify(
        {
            "success": True,
            "token": tok,
            "redirect": "/dashboard",
            "username": username,
            "is_admin": is_adm,
        }
    )


@app.route("/api/logout", methods=["GET", "POST"])
@app.route("/logout", methods=["GET", "POST"])
def api_logout():
    auth_header = (request.headers.get("Authorization") or "").strip()
    if auth_header.lower().startswith("bearer "):
        tok = auth_header[7:].strip()
        with lock:
            API_TOKENS.pop(tok, None)
    session.clear()
    if request.path.startswith("/api/"):
        response = make_response(jsonify({"success": True}))
        response.set_cookie("session", "", expires=0)
        return response
    return redirect("/")


@app.route("/api/current_user")
def api_current_user():
    auth_u = _resolve_auth_user()
    if not auth_u:
        return jsonify({"success": False}), 401
    uname = auth_u["username"]
    users_json = read_json(USERS_DB)
    u_json = users_json.get(uname, {})
    u_db = db_session.query(User).filter_by(username=uname).first()
    return jsonify(
        {
            "success": True,
            "username": uname,
            "email": u_json.get("email") or (u_db.email if u_db else ""),
            "is_admin": bool(auth_u["is_admin"]),
            "plan": u_json.get("plan") or ("pro" if (u_db and u_db.is_vip) else "free"),
            "balance": get_user_balance(uname),
            "extraSlots": int(u_json.get("extraSlots", 0) or 0),
            "extraBackups": int(u_json.get("extraBackups", 0) or 0),
            "claimsCount": int(u_json.get("claimsCount", 0) or 0),
            "githubConnected": bool(u_json.get("githubConnected", False)),
            "aiProviders": u_json.get("aiProviders") or {},
        }
    )


@app.route("/api/system/metrics")
def get_metrics():
    return jsonify(
        {
            "cpu": psutil.cpu_percent(),
            "memory": psutil.virtual_memory().percent,
            "disk": psutil.disk_usage(BASE_DIR).percent,
        }
    )


@app.route("/api/faq", methods=["GET"])
def api_faq():
    return jsonify({"success": True, "items": read_json(FAQ_DB).get("items") or DEFAULT_FAQ})


@app.route("/api/portal/state", methods=["GET"])
@login_required
def api_portal_state():
    auth_u = _resolve_auth_user()
    uname = auth_u["username"]
    is_adm = bool(auth_u["is_admin"])
    users_json = read_json(USERS_DB)
    servers_json = read_json(SERVERS_DB)
    invoices_json = read_json(INVOICES_DB).get("invoices", [])
    tickets_json = read_json(TICKETS_DB).get("tickets", [])
    web_orders_json = read_json(WEB_ORDERS_DB).get("orders", [])

    visible_servers = [
        _enrich_server_payload({**s, "id": sid})
        for sid, s in servers_json.items()
        if isinstance(s, dict) and (is_adm or str(s.get("owner")) == uname)
    ]

    safe_users = {}
    for k, v in users_json.items():
        if isinstance(v, dict):
            cp = dict(v)
            cp.pop("password", None)
            cp["balance"] = get_user_balance(k)
            if is_adm or k == uname:
                safe_users[k] = cp

    return jsonify(
        {
            "success": True,
            "currentUser": uname,
            "is_admin": is_adm,
            "users": safe_users,
            "servers": visible_servers,
            "invoices": invoices_json if is_adm else [i for i in invoices_json if i.get("user") == uname],
            "tickets": tickets_json if is_adm else [t for t in tickets_json if t.get("user") == uname],
            "webOrders": web_orders_json if is_adm else [o for o in web_orders_json if str(o.get("user_id")) == uname],
        }
    )


@app.route("/api/servers", methods=["GET", "POST"])
@login_required
def api_servers():
    owner = _current_owner_key()
    is_adm = _is_current_admin()
    if request.method == "GET":
        all_srvs = read_json(SERVERS_DB)
        items = [
            _enrich_server_payload({**s, "id": sid})
            for sid, s in all_srvs.items()
            if isinstance(s, dict) and (is_adm or str(s.get("owner")) == owner)
        ]
        return jsonify(
            {
                "success": True,
                "servers": items,
                "max_servers_per_user": get_max_servers_limit(),
                "max_storage_gb": int(get_max_storage_bytes() / (1024 ** 3)),
                "storage_used_bytes": get_user_storage_used_bytes(owner),
            }
        )

    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    rt = normalize_runtime(data.get("runtime"))
    main_file = data.get("mainFile")
    code = data.get("code")
    desc = data.get("desc")
    target_owner = str(data.get("owner") or owner) if is_adm else owner

    ok, msg_txt, srv = create_user_server(target_owner, name, rt, main_file=main_file, code=code, description=desc)
    if not ok:
        return jsonify({"success": False, "detail": msg_txt, "message": msg_txt}), 400
    return jsonify({"success": True, "server": _enrich_server_payload(srv)})


@app.route("/api/servers/<srv_id>", methods=["DELETE"])
@login_required
def api_delete_server(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "detail": "Server not found"}), 404
    if not _can_access_server(srv):
        return jsonify({"success": False, "detail": "Forbidden"}), 403

    stop_server_process(srv_id)
    remove_docker_container(srv.get("folder", ""))
    try:
        if os.path.isdir(srv.get("dir", "")):
            shutil.rmtree(srv["dir"], ignore_errors=True)
    except Exception:
        pass

    with lock:
        sdb = read_json(SERVERS_DB)
        sdb.pop(srv_id, None)
        write_json(SERVERS_DB, sdb)
        fdb = read_json(FILES_DB)
        fdb.pop(srv_id, None)
        write_json(FILES_DB, fdb)

    try:
        folder_name = srv.get("folder")
        if folder_name:
            row = db_session.query(Server).filter_by(folder=folder_name).first()
            if row:
                db_session.delete(row)
                db_session.commit()
    except Exception:
        db_session.rollback()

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
            sdb[srv_id].update(
                {
                    "runtime": srv.get("runtime"),
                    "startup_file": srv.get("startup_file"),
                }
            )
            write_json(SERVERS_DB, sdb)

    if action == "stop":
        stop_server_process(srv_id)
        return jsonify({"success": True, "status": "stopped"})
    if action in ("start", "restart"):
        ok, m_txt = run_server_process(srv)
        return jsonify(
            {
                "success": ok,
                "message": m_txt,
                "status": "running" if ok else "stopped",
                "stream_url": f"/api/servers/{srv_id}/logs/stream",
            }
        )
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
            pkg_part = cmd_str[len("pip install") :].strip()
            args = [sys.executable, "-m", "pip", "install", "--no-input"] + (
                pkg_part.split() if pkg_part else ["-r", "requirements.txt"]
            )
            res = subprocess.run(args, cwd=sdir, capture_output=True, text=True, timeout=180)
            out = (res.stdout or "") + (res.stderr or "")
        elif cmd_str == "pip list":
            res = subprocess.run([sys.executable, "-m", "pip", "list"], cwd=sdir, capture_output=True, text=True, timeout=30)
            out = (res.stdout or "") + (res.stderr or "")
        elif cmd_str.startswith("npm install"):
            npm_bin = shutil.which("npm")
            if not npm_bin:
                out = "[ERR] npm is not installed.\n"
            else:
                pkg_part = cmd_str[len("npm install") :].strip()
                args = [npm_bin, "install", "--no-audit", "--no-fund"] + (pkg_part.split() if pkg_part else [])
                res = subprocess.run(args, cwd=sdir, capture_output=True, text=True, timeout=180)
                out = (res.stdout or "") + (res.stderr or "")
        elif cmd_str in ("ls", "dir", "ls -la"):
            out = "\n".join(sorted(os.listdir(sdir)))
        elif cmd_str == "clear":
            with open(log_path, "w", encoding="utf-8") as f:
                f.write("[SYSTEM] Console cleared.\n")
            return jsonify({"success": True, "output": "Console cleared."})
        else:
            res = subprocess.run(cmd_str, shell=True, cwd=sdir, capture_output=True, text=True, timeout=30)
            out = (res.stdout or "") + (res.stderr or "")
        _append_server_log(log_path, out + ("\n" if out and not out.endswith("\n") else ""))
        return jsonify({"success": True, "output": out or "Done."})
    except Exception as e:
        err_out = f"[ERR] {e}"
        _append_server_log(log_path, err_out + "\n")
        return jsonify({"success": True, "output": err_out})


@app.route("/api/servers/<srv_id>/logs/stream", methods=["GET"])
@login_required
def api_server_logs_stream(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "detail": "Server not found"}), 404
    if not _can_access_server(srv):
        return jsonify({"success": False, "detail": "Forbidden"}), 403

    sdir = srv.get("dir") or get_server_dir(srv.get("owner", ""), srv.get("folder", ""), srv.get("runtime"))
    log_path = os.path.join(sdir, "server.log")

    @stream_with_context
    def generate():
        last_pos = 0
        if os.path.isfile(log_path):
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                existing = f.read().splitlines()[-80:]
                for ln in existing:
                    yield f"data: {json.dumps({'line': ln, 'status': get_server_runtime_status(srv)})}\n\n"
                last_pos = f.tell()

        idle_ticks = 0
        while idle_ticks < 120:
            if os.path.isfile(log_path):
                with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(last_pos)
                    chunk = f.read()
                    last_pos = f.tell()
                    if chunk:
                        idle_ticks = 0
                        for ln in chunk.splitlines():
                            yield f"data: {json.dumps({'line': ln, 'status': get_server_runtime_status(srv)})}\n\n"
            idle_ticks += 1
            time.sleep(0.6)

    return Response(generate(), mimetype="text/event-stream")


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

    ok_f, reason_f = is_safe_file_upload(rel_path, len(str(content).encode("utf-8", errors="ignore")))
    if not ok_f:
        return jsonify({"success": False, "detail": reason_f}), 400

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


@app.route("/api/servers/<srv_id>/download", methods=["GET"])
@login_required
def api_server_download_zip(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "detail": "Server not found"}), 404
    if not _can_access_server(srv):
        return jsonify({"success": False, "detail": "Forbidden"}), 403

    sdir = srv["dir"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for root_dir, _, files in os.walk(sdir):
            for fn in files:
                fp = os.path.join(root_dir, fn)
                rel = os.path.relpath(fp, sdir)
                zf.write(fp, rel)
    buf.seek(0)
    return send_file(
        buf,
        mimetype="application/zip",
        as_attachment=True,
        download_name=f"{srv.get('folder', srv_id)}.zip",
    )


@app.route("/api/servers/<srv_id>/backup", methods=["POST"])
@login_required
def api_server_backup(srv_id):
    srv = get_server_by_id(srv_id)
    if not srv:
        return jsonify({"success": False, "detail": "Server not found"}), 404
    if not _can_access_server(srv):
        return jsonify({"success": False, "detail": "Forbidden"}), 403

    bk_dir = os.path.join(BACKUPS_DIR, srv_id)
    os.makedirs(bk_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    archive_base = os.path.join(bk_dir, f"backup_{stamp}")
    shutil.make_archive(archive_base, "zip", srv["dir"])
    return jsonify({"success": True, "backup": f"backup_{stamp}.zip"})


@app.route("/api/services/activate", methods=["POST"])
@login_required
def api_services_activate():
    body = request.get_json(silent=True) or {}
    owner = _current_owner_key()
    is_free = bool(body.get("free", False))
    price = float(body.get("price") or 0.0)
    title = (body.get("title") or "خدمة").strip()
    rt = normalize_runtime(body.get("runtime"))
    main_file = body.get("mainFile")
    code = body.get("code")
    custom_path = (body.get("customPath") or "").strip()

    if not is_free and price > 0:
        cur_bal = get_user_balance(owner)
        if cur_bal < price:
            return jsonify({"success": False, "detail": "الرصيد غير كافٍ"}), 400
        set_user_balance(owner, round(cur_bal - price, 2))
        record_transaction(owner, "service_activation", price, "paid", title)
        record_invoice(owner, title + (f" ({custom_path})" if custom_path else ""), f"€{price:.2f}", "مدفوعة")

    srv_slug = re.sub(r"[^a-z0-9-]", "-", (body.get("serviceId") or "srv").lower()).strip("-")[:20]
    srv_name = f"{srv_slug}-{uuid.uuid4().hex[:4]}"
    desc = title + (f" · المسار: {custom_path}" if custom_path else "")
    ok, msg_txt, srv = create_user_server(owner, srv_name, rt, main_file=main_file, code=code, description=desc)
    if not ok:
        return jsonify({"success": False, "detail": msg_txt}), 400

    return jsonify(
        {
            "success": True,
            "server": _enrich_server_payload(srv),
            "balance": get_user_balance(owner),
        }
    )


@app.route("/api/billing/upgrade", methods=["POST"])
@login_required
def api_billing_upgrade():
    owner = _current_owner_key()
    cost = 4.0
    cur_bal = get_user_balance(owner)
    if cur_bal < cost:
        return jsonify({"success": False, "detail": "الرصيد غير كافٍ (€4.00 مطلوبة)"}), 400

    set_user_balance(owner, round(cur_bal - cost, 2))
    record_transaction(owner, "pro_upgrade", cost, "paid", "تفعيل خطة PRO")
    record_invoice(owner, "تفعيل خطة PRO (€4/شهر)", "€4.00", "مدفوعة")

    with lock:
        users_json = read_json(USERS_DB)
        if owner in users_json and isinstance(users_json[owner], dict):
            users_json[owner]["plan"] = "pro"
            write_json(USERS_DB, users_json)

    try:
        u_row = db_session.query(User).filter_by(username=owner).first()
        if u_row:
            u_row.is_vip = True
            db_session.commit()
    except Exception:
        db_session.rollback()

    return jsonify({"success": True, "plan": "pro", "balance": get_user_balance(owner)})


@app.route("/api/claims/slot", methods=["POST"])
@login_required
def api_claims_slot():
    owner = _current_owner_key()
    with lock:
        users_json = read_json(USERS_DB)
        u = users_json.get(owner)
        if not isinstance(u, dict):
            return jsonify({"success": False, "detail": "User not found"}), 404
        claims = int(u.get("claimsCount", 0) or 0)
        if claims >= 2:
            return jsonify({"success": False, "detail": "تم الوصول للحد الأقصى من المطالبات المجانية"}), 400
        u["claimsCount"] = claims + 1
        u["extraSlots"] = int(u.get("extraSlots", 0) or 0) + 1
        write_json(USERS_DB, users_json)
    return jsonify({"success": True, "claimsCount": u["claimsCount"], "extraSlots": u["extraSlots"]})


@app.route("/api/support/ticket", methods=["POST"])
@login_required
def api_support_ticket():
    owner = _current_owner_key()
    body = request.get_json(silent=True) or {}
    subject = (body.get("subject") or body.get("title") or "").strip()
    message = (body.get("message") or body.get("body") or body.get("details") or "").strip()
    priority = (body.get("priority") or "normal").strip().lower()

    if not subject or not message:
        return jsonify({"success": False, "detail": "يرجى إدخال عنوان التذكرة ونص الرسالة"}), 400

    ticket = {
        "id": f"TKT-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}",
        "user": owner,
        "subject": subject[:200],
        "message": message[:4000],
        "priority": priority if priority in ("low", "normal", "high", "urgent") else "normal",
        "status": "open",
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "replies": [],
    }

    with lock:
        t_data = read_json(TICKETS_DB)
        tickets = t_data.get("tickets", [])
        if not isinstance(tickets, list):
            tickets = []
        tickets.insert(0, ticket)
        write_json(TICKETS_DB, {"tickets": tickets})

    log_security(f"SUPPORT_TICKET_CREATED id={ticket['id']} user={owner}")
    return jsonify({"success": True, "ticket": ticket}), 201


# ==============================================================================
# 10. تشغيل البوت والسيرفر بشكل موحد ومستقر 24/7
# ==============================================================================
def _prepare_bot_before_polling():
    try:
        bot.remove_webhook()
    except Exception:
        pass
    try:
        requests.post(
            f"{API_URL}deleteWebhook",
            json={"drop_pending_updates": False},
            timeout=15,
        )
    except Exception:
        pass
    register_bot_commands()


def _bot_polling_loop():
    _prepare_bot_before_polling()
    while True:
        try:
            logger.info("🤖 Telegram Bot Polling is active...")
            bot.infinity_polling(
                timeout=25,
                long_polling_timeout=15,
                skip_pending=False,
            )
        except Exception as e:
            err_str = str(e)
            if "409" in err_str or "Conflict" in err_str:
                logger.warning("409 Conflict detected on getUpdates; resetting webhook and waiting 6s...")
                _prepare_bot_before_polling()
                time.sleep(6)
            else:
                logger.error(f"Bot polling error: {e}")
                time.sleep(4)


def _auto_restart_loop():
    while AUTO_RESTART_SERVERS:
        time.sleep(30)
        try:
            sdb = read_json(SERVERS_DB)
            for sid, srv in sdb.items():
                if not isinstance(srv, dict) or srv.get("banned"):
                    continue
                if str(srv.get("status", "")).lower() == "running":
                    srv_copy = dict(srv)
                    srv_copy["id"] = sid
                    if get_server_runtime_status(srv_copy) != "running":
                        logger.info(f"Auto-restarting server {sid}...")
                        run_server_process(srv_copy)
        except Exception as e:
            logger.debug(f"Auto-restart check skipped: {e}")


def start_background_services():
    global _BOT_STARTED_FLAG
    with _boot_guard_lock:
        if _BOT_STARTED_FLAG:
            return
        _BOT_STARTED_FLAG = True
    init_db()
    threading.Thread(target=_bot_polling_loop, daemon=True, name="TelegramBotPolling").start()
    threading.Thread(target=_auto_restart_loop, daemon=True, name="AutoRestartWatcher").start()


start_background_services()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "10000"))
    app.run(host="0.0.0.0", port=port, threaded=True)
