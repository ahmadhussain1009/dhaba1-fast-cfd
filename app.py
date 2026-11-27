import os, re, csv, io, gzip, hmac, json, time, base64, struct, hashlib, sqlite3, secrets, threading
from datetime import datetime, date
from functools import wraps
from flask import (
    Flask, render_template, request, jsonify, session,
    Response, redirect, abort, g, send_file
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "dhaba.db")
VAULT_PATH = os.path.join(BASE_DIR, ".vault.key")

def _load_master_key() -> bytes:
    if not os.path.exists(VAULT_PATH):
        with open(VAULT_PATH, "w", encoding="utf-8") as f:
            f.write(secrets.token_hex(32))
        try:
            os.chmod(VAULT_PATH, 0o600)
        except OSError:
            pass
    with open(VAULT_PATH, "r", encoding="utf-8") as f:
        raw = f.read().strip()
    return hashlib.sha256(raw.encode("utf-8")).digest()

MASTER_KEY = _load_master_key()

def hkdf_derive(info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(b"konta-dhaba-v3-salt", MASTER_KEY, hashlib.sha256).digest()
    out, prev, counter = b"", b"", 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        out += prev
        counter += 1
    return out[:length]

KEY_SESSION = hkdf_derive(b"session-cookie-key")
KEY_QR      = hkdf_derive(b"qr-hmac-key")
KEY_DB_ENC  = hkdf_derive(b"db-field-enc-key")
KEY_DB_MAC  = hkdf_derive(b"db-field-mac-key")
KEY_TID     = hkdf_derive(b"tid-blind-index-key")
KEY_AUDIT   = hkdf_derive(b"audit-chain-mac-key")
KEY_FACULTY = hkdf_derive(b"faculty-token-key")

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = KEY_SESSION
app.config.update(
    MAX_CONTENT_LENGTH=64 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_NAME="__konta_sid",
    JSON_SORT_KEYS=False,
)

# --- Crypto Primitives: Scrypt, Encrypt-then-MAC (v2), Blind Index, RFC 6238 TOTP ---
def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    if hasattr(hashlib, "scrypt"):
        dk = hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=16384, r=8, p=1, maxmem=33554432, dklen=32)
        return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, 600000, dklen=32)
    return "pbkdf2$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()

def verify_password(pw: str, stored: str) -> bool:
    if not stored or "$" not in stored:
        return False
    parts = stored.split("$")
    if len(parts) != 3:
        return False
    algo, b_salt, b_dk = parts
    try:
        salt = base64.b64decode(b_salt)
        expected = base64.b64decode(b_dk)
    except Exception:
        return False
    if algo == "scrypt" and hasattr(hashlib, "scrypt"):
        dk = hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=16384, r=8, p=1, maxmem=33554432, dklen=len(expected))
        return hmac.compare_digest(dk, expected)
    if algo == "pbkdf2":
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, 600000, dklen=len(expected))
        return hmac.compare_digest(dk, expected)
    return False

def _keystream(nonce: bytes, length: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < length:
        block = hmac.new(KEY_DB_ENC, nonce + struct.pack(">I", ctr), hashlib.sha256).digest()
        out.extend(block)
        ctr += 1
    return bytes(out[:length])

def encrypt_field(plaintext: str) -> str:
    if not plaintext:
        return ""
    pt = plaintext.encode("utf-8")
    nonce = secrets.token_bytes(16)
    ks = _keystream(nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, ks))
    mac = hmac.new(KEY_DB_MAC, b"v2" + nonce + ct, hashlib.sha256).digest()
    return "enc:v2:" + base64.urlsafe_b64encode(nonce + ct + mac).decode("ascii")

def decrypt_field(val: str) -> str:
    if not val:
        return ""
    if not val.startswith("enc:v2:"):
        return val if not val.startswith("enc:v1:") else "[legacy-encrypted]"
    try:
        raw = base64.urlsafe_b64decode(val[7:].encode("ascii"))
        if len(raw) < 48:
            return "[corrupt]"
        nonce, ct, mac = raw[:16], raw[16:-32], raw[-32:]
        expected = hmac.new(KEY_DB_MAC, b"v2" + nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected):
            return "[tampered]"
        ks = _keystream(nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, ks)).decode("utf-8")
    except Exception:
        return "[err]"

def blind_tid(tid: str) -> str:
    clean = re.sub(r"[^0-9A-Za-z]", "", (tid or "")).upper()
    if not clean:
        return ""
    return hmac.new(KEY_TID, clean.encode("utf-8"), hashlib.sha256).hexdigest()

def sign_table_qr(table_no: int) -> str:
    return hmac.new(KEY_QR, f"table:{table_no}".encode("ascii"), hashlib.sha256).hexdigest()[:24]

def verify_table_qr(table_no: int, sig: str) -> bool:
    if not sig or table_no not in list(range(1, 13)) + [99]:
        return False
    return hmac.compare_digest(sign_table_qr(table_no), sig.strip())

def totp_code(secret_b32: str, step_offset: int = 0) -> str:
    pad = "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(secret_b32.upper() + pad, casefold=True)
    counter = int(time.time() // 30) + step_offset
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off:off+4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code:06d}"

def verify_totp(secret_b32: str, user_code: str) -> bool:
    clean = re.sub(r"\D", "", user_code or "")
    if len(clean) != 6 or not secret_b32:
        return False
    return any(hmac.compare_digest(totp_code(secret_b32, d), clean) for d in (-1, 0, 1))

def make_faculty_token() -> str:
    exp = int(time.time()) + 3600
    sig = hmac.new(KEY_FACULTY, f"fac:{exp}".encode(), hashlib.sha256).hexdigest()[:24]
    return f"{exp}.{sig}"

def verify_faculty_token(tok: str) -> bool:
    if not tok or "." not in tok:
        return False
    try:
        exp_s, sig = tok.split(".", 1)
        exp = int(exp_s)
        if exp < int(time.time()):
            return False
        expected = hmac.new(KEY_FACULTY, f"fac:{exp}".encode(), hashlib.sha256).hexdigest()[:24]
        return hmac.compare_digest(sig, expected)
    except Exception:
        return False

# --- Input Sanitization & Trusted IP Extraction ---
def sanitize_text(s, max_len: int = 120) -> str:
    if s is None:
        return ""
    s = re.sub(r"[\x00-\x1f\x7f<>`]", " ", str(s))
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len]

def csv_safe(val) -> str:
    s = str(val if val is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s

def client_ip() -> str:
    # Trusted proxy order: Cloudflare -> PythonAnywhere/Nginx X-Real-IP -> remote_addr
    if os.environ.get("TRUST_CLOUDFLARE") == "1":
        cf = request.headers.get("CF-Connecting-IP", "").strip()
        if cf:
            return cf[:64]
    real_ip = request.headers.get("X-Real-IP", "").strip()
    if real_ip and request.remote_addr in ("127.0.0.1", "::1", None) or os.environ.get("PYTHONANYWHERE_DOMAIN"):
        if real_ip:
            return real_ip[:64]
        xff = request.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[-1].strip()[:64]
    return (request.remote_addr or "0.0.0.0")[:64]

def ua_hash() -> str:
    ua = request.headers.get("User-Agent", "")
    return hashlib.sha256(ua.encode("utf-8", errors="ignore")).hexdigest()[:24]

# --- Thread-Local SQLite Pool + Turbo WAL Pragmas ---
_db_local = threading.local()
_audit_lock = threading.Lock()
_cache_lock = threading.Lock()
_GZIP_CACHE = {}

def get_db() -> sqlite3.Connection:
    conn = getattr(_db_local, "conn", None)
    if conn is None:
        conn = sqlite3.connect(DB_PATH, timeout=15.0, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA temp_store = MEMORY")
        conn.execute("PRAGMA cache_size = -16000")
        conn.execute("PRAGMA mmap_size = 67108864")
        conn.execute("PRAGMA foreign_keys = ON")
        _db_local.conn = conn
    return conn

def db_data_version(conn: sqlite3.Connection) -> int:
    return conn.execute("PRAGMA data_version").fetchone()[0]

def get_setting(key: str, default: str = "") -> str:
    row = get_db().execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default

def set_setting(key: str, value: str, bump: bool = True):
    conn = get_db()
    conn.execute(
        "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(value)),
    )
    if bump:
        bump_state_version(conn)

def get_state_version(conn=None) -> int:
    c = conn or get_db()
    row = c.execute("SELECT value FROM settings WHERE key = 'state_version'").fetchone()
    return int(row["value"]) if row else 1

def bump_state_version(conn=None):
    c = conn or get_db()
    c.execute(
        "INSERT INTO settings(key, value) VALUES('state_version', '2') "
        "ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)"
    )
    with _cache_lock:
        _GZIP_CACHE.clear()

def audit_log(event: str, actor: str, detail: str = ""):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ip = client_ip() if request else "system"
    ev = sanitize_text(event, 48)
    ac = sanitize_text(actor, 48)
    dt = sanitize_text(detail, 200)
    with _audit_lock:
        conn = get_db()
        try:
            conn.execute("BEGIN IMMEDIATE")
            last = conn.execute("SELECT entry_hash FROM security_logs ORDER BY id DESC LIMIT 1").fetchone()
            prev = last["entry_hash"] if last and last["entry_hash"] else "GENESIS"
            payload = f"{prev}|{ts}|{ev}|{ac}|{ip}|{dt}".encode("utf-8")
            eh = hmac.new(KEY_AUDIT, payload, hashlib.sha256).hexdigest()
            conn.execute(
                "INSERT INTO security_logs(ts, event, actor, ip, detail, prev_hash, entry_hash) VALUES(?,?,?,?,?,?,?)",
                (ts, ev, ac, ip, dt, prev, eh),
            )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass

# --- Schema Initialization & Safe v2->v3 Migration ---
DEFAULT_MENU = [
    ("Aloo Paratha", "Breakfast", 120, None, 1, 6),
    ("Anda Paratha", "Breakfast", 150, None, 1, 6),
    ("Cheese Paratha", "Breakfast", 220, None, 1, 7),
    ("Doodh Patti Chai", "Chai & Drinks", 90, None, 1, 3),
    ("Karak Chai", "Chai & Drinks", 100, None, 1, 3),
    ("Cold Drink (Regular)", "Chai & Drinks", 110, 60, 1, 1),
    ("Mineral Water (500ml)", "Chai & Drinks", 70, 80, 1, 1),
    ("Daal Chawal (Full)", "Meals", 220, 50, 1, 5),
    ("Chicken Biryani (Full)", "Meals", 350, 40, 1, 6),
    ("Chicken Karahi (Single)", "Meals", 420, 25, 1, 12),
    ("Tandoori Roti", "Bread", 25, 300, 1, 2),
    ("Garlic Naan", "Bread", 70, 100, 1, 4),
    ("Zinger Burger", "Fast Food", 380, 30, 1, 10),
    ("Fries (Regular)", "Fast Food", 150, 50, 1, 6),
    ("Tissue Papers", "Essentials", 0, None, 1, 1),
    ("Clean Plate / Spoon", "Essentials", 0, None, 1, 1),
    ("Extra Raita / Chutney", "Essentials", 30, None, 1, 1),
]

def _ensure_cols(conn, table, cols_spec):
    existing = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    for col, sql_def in cols_spec:
        if col not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {sql_def}")

def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS menu_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'Meals',
            price INTEGER NOT NULL DEFAULT 0,
            stock INTEGER,
            available INTEGER NOT NULL DEFAULT 1,
            prep_mins INTEGER NOT NULL DEFAULT 5
        )
    """)
    _ensure_cols(conn, "menu_items", [
        ("category", "TEXT NOT NULL DEFAULT 'Meals'"),
        ("price", "INTEGER NOT NULL DEFAULT 0"),
        ("stock", "INTEGER"),
        ("available", "INTEGER NOT NULL DEFAULT 1"),
        ("prep_mins", "INTEGER NOT NULL DEFAULT 5"),
    ])

    conn.execute("""
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_code TEXT UNIQUE NOT NULL,
            order_token TEXT NOT NULL,
            table_no INTEGER NOT NULL,
            order_mode TEXT NOT NULL DEFAULT 'table',
            customer_name TEXT DEFAULT '',
            phone_enc TEXT DEFAULT '',
            room_enc TEXT DEFAULT '',
            tid_enc TEXT DEFAULT '',
            tid_hash TEXT DEFAULT '',
            items_json TEXT NOT NULL,
            note TEXT DEFAULT '',
            total INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'pending',
            payment_method TEXT NOT NULL DEFAULT 'cash',
            payment_verified INTEGER NOT NULL DEFAULT 0,
            ip_addr TEXT DEFAULT '',
            device_id TEXT DEFAULT '',
            hw_hash TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)
    _ensure_cols(conn, "orders", [
        ("order_token", "TEXT NOT NULL DEFAULT ''"),
        ("table_no", "INTEGER NOT NULL DEFAULT 1"),
        ("order_mode", "TEXT NOT NULL DEFAULT 'table'"),
        ("customer_name", "TEXT DEFAULT ''"),
        ("phone_enc", "TEXT DEFAULT ''"),
        ("room_enc", "TEXT DEFAULT ''"),
        ("tid_enc", "TEXT DEFAULT ''"),
        ("tid_hash", "TEXT DEFAULT ''"),
        ("items_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("note", "TEXT DEFAULT ''"),
        ("total", "INTEGER NOT NULL DEFAULT 0"),
        ("status", "TEXT NOT NULL DEFAULT 'pending'"),
        ("payment_method", "TEXT NOT NULL DEFAULT 'cash'"),
        ("payment_verified", "INTEGER NOT NULL DEFAULT 0"),
        ("ip_addr", "TEXT DEFAULT ''"),
        ("device_id", "TEXT DEFAULT ''"),
        ("hw_hash", "TEXT DEFAULT ''"),
        ("created_at", "TEXT NOT NULL DEFAULT ''"),
        ("updated_at", "TEXT NOT NULL DEFAULT ''"),
    ])

    conn.execute("""
        CREATE TABLE IF NOT EXISTS kharcha (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'Kitchen',
            amount INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS bans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_addr TEXT DEFAULT '',
            device_id TEXT DEFAULT '',
            hw_hash TEXT DEFAULT '',
            reason TEXT DEFAULT 'Fake Order',
            created_at TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            event TEXT NOT NULL,
            actor TEXT NOT NULL,
            ip TEXT NOT NULL,
            detail TEXT DEFAULT '',
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        )
    """)
    _ensure_cols(conn, "security_logs", [
        ("ts", "TEXT NOT NULL DEFAULT ''"),
        ("event", "TEXT NOT NULL DEFAULT ''"),
        ("actor", "TEXT NOT NULL DEFAULT ''"),
        ("ip", "TEXT NOT NULL DEFAULT ''"),
        ("detail", "TEXT DEFAULT ''"),
        ("prev_hash", "TEXT NOT NULL DEFAULT 'GENESIS'"),
        ("entry_hash", "TEXT NOT NULL DEFAULT ''"),
    ])

    conn.execute("""
        CREATE TABLE IF NOT EXISTS cart_locks (
            sig TEXT PRIMARY KEY,
            expires_at INTEGER NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            key TEXT PRIMARY KEY,
            fails INTEGER NOT NULL DEFAULT 0,
            locked_until INTEGER NOT NULL DEFAULT 0
        )
    """)

    # Composite indexes for sub-millisecond reads
    conn.execute("CREATE INDEX IF NOT EXISTS idx_orders_status_date ON orders(status, created_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_orders_tid_hash ON orders(tid_hash)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_bans_ip ON bans(ip_addr)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_bans_dev ON bans(device_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_bans_hw ON bans(hw_hash)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cart_locks_exp ON cart_locks(expires_at)")

    # Default settings & credentials (only set if not present)
    defaults = {
        "shop_name": "Dhaba 1 FAST NUCES CFD (Konta Brothers)",
        "shop_open": "1",
        "state_version": "1",
        "session_epoch": "1",
        "stealth_slug": "kb-" + secrets.token_urlsafe(12).replace("-", "").replace("_", "")[:14],
        "webhook_token": secrets.token_urlsafe(24),
        "jazzcash_num": "0300-0000000",
        "jazzcash_title": "Konta Brothers Dhaba 1",
        "totp_enabled": "0",
        "totp_secret_enc": "",
        "pw_counter": hash_password("Dhaba@Cnt26"),
        "pw_admin": hash_password("Konta#Adm26"),
        "pw_owner": hash_password("Owner$Fast26"),
        "pw_faculty": hash_password("Prof@Fast26"),
    }
    for k, v in defaults.items():
        conn.execute("INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)", (k, v))

    # Seed menu if empty
    if conn.execute("SELECT COUNT(*) FROM menu_items").fetchone()[0] == 0:
        conn.executemany(
            "INSERT INTO menu_items(name, category, price, stock, available, prep_mins) VALUES(?,?,?,?,?,?)",
            DEFAULT_MENU,
        )

init_db()

# --- Rate Limiting & Lockout (SQLite-backed, Multi-Worker Safe) ---
def check_lockout(key: str):
    row = get_db().execute("SELECT fails, locked_until FROM login_attempts WHERE key = ?", (key,)).fetchone()
    now = int(time.time())
    if row and row["locked_until"] > now:
        return row["locked_until"] - now
    return 0

def record_failure(key: str):
    now = int(time.time())
    conn = get_db()
    row = conn.execute("SELECT fails FROM login_attempts WHERE key = ?", (key,)).fetchone()
    fails = (row["fails"] + 1) if row else 1
    locked_until = 0
    if fails >= 10:
        locked_until = now + 1800
    elif fails >= 5:
        locked_until = now + 300
    conn.execute(
        "INSERT INTO login_attempts(key, fails, locked_until) VALUES(?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET fails=excluded.fails, locked_until=excluded.locked_until",
        (key, fails, locked_until),
    )

def clear_failures(key: str):
    get_db().execute("DELETE FROM login_attempts WHERE key = ?", (key,))

# --- Security Headers & Per-Request CSP Nonce ---
@app.before_request
def setup_security_context():
    g.csp_nonce = secrets.token_urlsafe(16)
    if request.is_secure or request.headers.get("X-Forwarded-Proto") == "https":
        app.config["SESSION_COOKIE_SECURE"] = True

@app.after_request
def apply_security_headers(resp: Response):
    nonce = getattr(g, "csp_nonce", "")
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=(), payment=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        f"default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        f"style-src 'self'; "
        f"img-src 'self' data:; "
        f"connect-src 'self'; "
        f"font-src 'self'; "
        f"object-src 'none'; "
        f"base-uri 'self'; "
        f"form-action 'self'; "
        f"frame-ancestors 'none'"
    )
    if request.path.startswith("/ops/") or request.path.startswith("/api/"):
        if "Cache-Control" not in resp.headers:
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    elif request.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp

@app.context_processor
def inject_nonce():
    return {"csp_nonce": getattr(g, "csp_nonce", "")}

# --- Prep Time Estimator & Pre-Compressed Bootstrap Cache ---
def estimate_prep_mins(conn=None) -> int:
    c = conn or get_db()
    active = c.execute("SELECT COUNT(*) FROM orders WHERE status IN ('pending', 'preparing')").fetchone()[0]
    return min(45, 7 + active * 2)

def get_bootstrap_gzip_bytes():
    conn = get_db()
    dv = db_data_version(conn)
    sv = get_state_version(conn)
    prep = estimate_prep_mins(conn)
    key = (dv, sv, prep)
    with _cache_lock:
        hit = _GZIP_CACHE.get(key)
        if hit:
            return hit
    rows = conn.execute(
        "SELECT id, name, category, price, stock, available, prep_mins FROM menu_items "
        "WHERE available = 1 ORDER BY category, name"
    ).fetchall()
    menu = []
    cats = []
    seen_cats = set()
    for r in rows:
        if r["category"] not in seen_cats:
            seen_cats.add(r["category"])
            cats.append(r["category"])
        menu.append({
            "id": r["id"],
            "name": r["name"],
            "category": r["category"],
            "price": r["price"],
            "stock": r["stock"],
            "prep_mins": r["prep_mins"],
        })
    payload = {
        "v": sv,
        "prep_mins": prep,
        "shop_open": get_setting("shop_open", "1") == "1",
        "shop_name": get_setting("shop_name", "Dhaba 1 FAST NUCES CFD"),
        "jazzcash_num": get_setting("jazzcash_num", ""),
        "jazzcash_title": get_setting("jazzcash_title", ""),
        "categories": cats,
        "menu": menu,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    gz = gzip.compress(raw, compresslevel=6)
    etag = f'"v{sv}-{prep}-{len(raw)}"'
    with _cache_lock:
        if len(_GZIP_CACHE) > 8:
            _GZIP_CACHE.clear()
        _GZIP_CACHE[key] = (raw, gz, etag)
    return raw, gz, etag

# ==============================================================================
# DECOY HONEYPOT ROUTES (Silent Reconnaissance Trap)
# ==============================================================================
@app.route("/admin")
@app.route("/staff")
@app.route("/login")
@app.route("/panel")
@app.route("/owner")
@app.route("/counter")
@app.route("/dashboard")
@app.route("/wp-admin")
@app.route("/wp-login.php")
@app.route("/phpmyadmin")
def decoy_trap():
    audit_log("honeypot_hit", "anon", f"path={request.path}")
    return Response("Not Found", status=404, mimetype="text/plain")

# ==============================================================================
# PUBLIC CUSTOMER ROUTES (100% Zero-Leak, Zero Staff References)
# ==============================================================================
@app.route("/sw.js")
def service_worker():
    resp = send_file(os.path.join(BASE_DIR, "static", "sw.js"), mimetype="application/javascript")
    resp.headers["Service-Worker-Allowed"] = "/"
    resp.headers["Cache-Control"] = "no-cache"
    return resp

@app.route("/")
def customer_home():
    table_raw = request.args.get("table", "").strip()
    sig = request.args.get("sig", "").strip()
    track = request.args.get("track", "").strip()
    table_no = int(table_raw) if table_raw.isdigit() else 0
    qr_valid = verify_table_qr(table_no, sig)
    qr_mode = "none"
    if qr_valid:
        qr_mode = "hostel" if table_no == 99 else "table"

    t_code, t_tok = "", ""
    if ":" in track and len(track) < 100:
        parts = track.split(":", 1)
        t_code, t_tok = sanitize_text(parts[0], 24), sanitize_text(parts[1], 64)

    cfg = {
        "table": table_no if qr_valid else 0,
        "sig": sig if qr_valid else "",
        "qr_valid": qr_valid,
        "qr_mode": qr_mode,
        "shop_name": get_setting("shop_name", "Dhaba 1 FAST NUCES CFD"),
        "track_code": t_code,
        "track_token": t_tok,
    }
    return render_template("index.html", cfg=cfg)

@app.route("/api/version")
def api_version():
    conn = get_db()
    sv = get_state_version(conn)
    prep = estimate_prep_mins(conn)
    shop_open = get_setting("shop_open", "1") == "1"
    etag = f'"ver-{sv}-{prep}-{int(shop_open)}"'
    if request.headers.get("If-None-Match") == etag:
        return Response(status=304)
    resp = jsonify({"v": sv, "prep_mins": prep, "shop_open": shop_open})
    resp.headers["ETag"] = etag
    resp.headers["Cache-Control"] = "no-cache"
    return resp

@app.route("/api/bootstrap")
def api_bootstrap():
    raw, gz, etag = get_bootstrap_gzip_bytes()
    if request.headers.get("If-None-Match") == etag:
        return Response(status=304)
    if "gzip" in request.headers.get("Accept-Encoding", ""):
        resp = Response(gz, mimetype="application/json")
        resp.headers["Content-Encoding"] = "gzip"
    else:
        resp = Response(raw, mimetype="application/json")
    resp.headers["ETag"] = etag
    resp.headers["Vary"] = "Accept-Encoding"
    resp.headers["Cache-Control"] = "no-cache"
    return resp

@app.route("/api/verify_faculty", methods=["POST"])
def api_verify_faculty():
    ip = client_ip()
    lk_key = f"fac:{ip}"
    wait = check_lockout(lk_key)
    if wait:
        return jsonify({"ok": False, "error": f"Too many tries. Wait {wait}s."}), 429
    data = request.get_json(silent=True) or {}
    key = str(data.get("passkey", "")).strip()
    if verify_password(key, get_setting("pw_faculty", "")):
        clear_failures(lk_key)
        return jsonify({"ok": True, "faculty_token": make_faculty_token()})
    record_failure(lk_key)
    audit_log("faculty_key_fail", "anon", f"ip={ip}")
    return jsonify({"ok": False, "error": "Invalid Faculty VIP Passkey"}), 403

def _is_banned(conn, ip: str, dev: str, hw: str) -> bool:
    row = conn.execute(
        "SELECT id FROM bans WHERE (ip_addr != '' AND ip_addr = ?) "
        "OR (device_id != '' AND device_id = ?) OR (hw_hash != '' AND hw_hash = ?) LIMIT 1",
        (ip, dev, hw),
    ).fetchone()
    return row is not None

@app.route("/api/place_order", methods=["POST"])
def api_place_order():
    if get_setting("shop_open", "1") != "1":
        return jsonify({"ok": False, "error": "Dhaba ordering is currently closed."}), 403

    data = request.get_json(silent=True) or {}
    table_no = int(data.get("table", 0)) if str(data.get("table", "")).isdigit() else 0
    sig = str(data.get("sig", "")).strip()
    if not verify_table_qr(table_no, sig):
        return jsonify({"ok": False, "error": "Invalid QR signature. Please scan the official QR code."}), 403

    order_mode = sanitize_text(data.get("order_mode", "table"), 16).lower()
    # Strict QR-mode isolation
    if table_no == 99:
        if order_mode != "hostel":
            return jsonify({"ok": False, "error": "Hostel QR accepts Girls Hostel orders only."}), 403
    else:
        if order_mode not in ("table", "faculty"):
            return jsonify({"ok": False, "error": "Invalid mode for table QR."}), 403
        if order_mode == "faculty":
            if not verify_faculty_token(str(data.get("faculty_token", ""))):
                return jsonify({"ok": False, "error": "Faculty VIP verification required."}), 403

    ip = client_ip()
    device_id = sanitize_text(data.get("device_id", ""), 64)
    hw_hash = sanitize_text(data.get("hw_hash", ""), 64)
    conn = get_db()
    if _is_banned(conn, ip, device_id, hw_hash):
        audit_log("banned_order_blocked", "anon", f"table={table_no}")
        return jsonify({"ok": False, "error": "This device is blocked from placing orders."}), 403

    raw_items = data.get("items")
    if not isinstance(raw_items, list) or not (1 <= len(raw_items) <= 25):
        return jsonify({"ok": False, "error": "Cart is empty or too large."}), 400

    # Normalize & bound quantities
    cart_map = {}
    for entry in raw_items:
        if not isinstance(entry, dict):
            continue
        iid = entry.get("id")
        qty = entry.get("qty")
        if not isinstance(iid, int) or not isinstance(qty, int) or not (1 <= qty <= 25):
            return jsonify({"ok": False, "error": "Invalid item quantity (1-25 allowed)."}), 400
        cart_map[iid] = cart_map.get(iid, 0) + qty
        if cart_map[iid] > 25:
            return jsonify({"ok": False, "error": "Max 25 per item allowed."}), 400
    if not cart_map:
        return jsonify({"ok": False, "error": "Cart is empty."}), 400

    customer_name = sanitize_text(data.get("customer_name", ""), 48)
    phone = sanitize_text(data.get("phone", ""), 24)
    room = sanitize_text(data.get("room", ""), 48)
    tid = re.sub(r"[^0-9A-Za-z]", "", str(data.get("tid", "")))[:24]
    note = sanitize_text(data.get("note", ""), 140)

    payment_method = "cash"
    t_hash = ""
    if order_mode == "hostel":
        payment_method = "jazzcash"
        if not customer_name or not room or not phone:
            return jsonify({"ok": False, "error": "Name, Hostel Room, and Phone are required."}), 400
        if len(tid) < 8:
            return jsonify({"ok": False, "error": "Valid JazzCash TID is mandatory for Girls Hostel."}), 400
        t_hash = blind_tid(tid)

    # 30-second SQLite-backed cart idempotency lock (multi-worker safe)
    now_ts = int(time.time())
    cart_sig = hashlib.sha256(
        f"{ip}|{device_id}|{table_no}|{order_mode}|{sorted(cart_map.items())}".encode()
    ).hexdigest()

    order_token = secrets.token_hex(16) # 128-bit secret token
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM cart_locks WHERE expires_at <= ?", (now_ts,))
        if conn.execute("SELECT 1 FROM cart_locks WHERE sig = ?", (cart_sig,)).fetchone():
            conn.execute("ROLLBACK")
            return jsonify({"ok": False, "error": "Duplicate order blocked. Please wait 30 seconds."}), 429

        if t_hash:
            if conn.execute("SELECT 1 FROM orders WHERE tid_hash = ? AND status != 'cancelled'", (t_hash,)).fetchone():
                conn.execute("ROLLBACK")
                return jsonify({"ok": False, "error": "This JazzCash TID has already been used."}), 409

        # Atomic price fetch + stock deduction
        final_items = []
        total = 0
        for iid, qty in sorted(cart_map.items()):
            row = conn.execute(
                "SELECT id, name, price, stock, available FROM menu_items WHERE id = ?", (iid,)
            ).fetchone()
            if not row or row["available"] != 1:
                conn.execute("ROLLBACK")
                return jsonify({"ok": False, "error": "An item in your cart is currently unavailable."}), 409
            if row["stock"] is not None:
                cur = conn.execute(
                    "UPDATE menu_items SET stock = stock - ? WHERE id = ? AND available = 1 AND stock >= ?",
                    (qty, iid, qty),
                )
                if cur.rowcount != 1:
                    conn.execute("ROLLBACK")
                    return jsonify({"ok": False, "error": f"{row['name']} just sold out or has insufficient stock."}), 409
            line_total = int(row["price"]) * qty
            total += line_total
            final_items.append({"id": row["id"], "name": row["name"], "price": int(row["price"]), "qty": qty})

        next_id_row = conn.execute("SELECT COALESCE(MAX(id), 1000) + 1 FROM orders").fetchone()
        order_code = f"DHB-{next_id_row[0]}"

        conn.execute(
            """INSERT INTO orders(
                order_code, order_token, table_no, order_mode, customer_name,
                phone_enc, room_enc, tid_enc, tid_hash, items_json, note,
                total, status, payment_method, payment_verified,
                ip_addr, device_id, hw_hash, created_at, updated_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                order_code, order_token, table_no, order_mode, customer_name,
                encrypt_field(phone), encrypt_field(room), encrypt_field(tid), t_hash,
                json.dumps(final_items, separators=(",", ":")), note,
                total, "pending", payment_method, 0,
                ip, device_id, hw_hash, now_str, now_str,
            ),
        )
        conn.execute("INSERT INTO cart_locks(sig, expires_at) VALUES(?, ?)", (cart_sig, now_ts + 30))
        bump_state_version(conn)
        conn.execute("COMMIT")
    except sqlite3.Error as e:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        return jsonify({"ok": False, "error": "Order could not be processed. Please retry."}), 500

    return jsonify({
        "ok": True,
        "order_code": order_code,
        "order_token": order_token,
        "total": total,
        "status": "pending",
        "prep_mins": estimate_prep_mins(),
    })

@app.route("/api/my_orders", methods=["POST"])
def api_my_orders():
    data = request.get_json(silent=True) or {}
    reqs = data.get("orders")
    if not isinstance(reqs, list):
        return jsonify({"orders": []})
    conn = get_db()
    results = []
    for entry in reqs[:15]:
        if not isinstance(entry, dict):
            continue
        code = sanitize_text(entry.get("code", ""), 24)
        tok = str(entry.get("token", "")).strip()
        if not code or not tok:
            continue
        row = conn.execute(
            "SELECT order_code, order_token, table_no, order_mode, items_json, total, status, "
            "payment_method, payment_verified, created_at FROM orders WHERE order_code = ?",
            (code,),
        ).fetchone()
        if row and row["order_token"] and hmac.compare_digest(row["order_token"], tok):
            results.append({
                "order_code": row["order_code"],
                "table_no": row["table_no"],
                "order_mode": row["order_mode"],
                "items": json.loads(row["items_json"] or "[]"),
                "total": row["total"],
                "status": row["status"],
                "payment_method": row["payment_method"],
                "payment_verified": bool(row["payment_verified"]),
                "created_at": row["created_at"],
            })
    return jsonify({"orders": results})

@app.route("/api/order_status/<code>")
def api_order_status(code):
    tok = request.headers.get("X-Order-Token", "") or request.args.get("t", "")
    row = get_db().execute(
        "SELECT order_code, order_token, status, total, payment_verified, updated_at FROM orders WHERE order_code = ?",
        (sanitize_text(code, 24),),
    ).fetchone()
    if not row or not row["order_token"] or not hmac.compare_digest(row["order_token"], tok.strip()):
        return jsonify({"ok": False, "error": "Not found"}), 404
    return jsonify({
        "ok": True,
        "order_code": row["order_code"],
        "status": row["status"],
        "total": row["total"],
        "payment_verified": bool(row["payment_verified"]),
        "updated_at": row["updated_at"],
    })

@app.route("/api/webhook/jazzcash_sms", methods=["POST"])
def api_jazzcash_sms_webhook():
    # Header-only authentication (never leaked in URL query logs)
    provided = request.headers.get("X-Webhook-Token", "").strip()
    expected = get_setting("webhook_token", "")
    if not expected or not hmac.compare_digest(provided, expected):
        audit_log("webhook_auth_fail", "webhook", "bad_header_token")
        return jsonify({"ok": False}), 403

    data = request.get_json(silent=True) or {}
    msg = str(data.get("message", "") or data.get("sms", ""))
    # Parse Rs amount and TID from 8558 JazzCash SMS
    m_amt = re.search(r"Rs\.?\s*([0-9,]+(?:\.[0-9]+)?)", msg, re.IGNORECASE)
    m_tid = re.search(r"(?:TID|Trx\s*ID|ID)\s*[:#-]?\s*([0-9A-Za-z]{8,20})", msg, re.IGNORECASE)
    if not m_amt or not m_tid:
        return jsonify({"ok": False, "matched": False, "reason": "parse_failed"}), 200

    amt = int(float(m_amt.group(1).replace(",", "")))
    tid = m_tid.group(1)
    t_hash = blind_tid(tid)

    conn = get_db()
    conn.execute("BEGIN IMMEDIATE")
    row = conn.execute(
        "SELECT id, order_code, total FROM orders WHERE tid_hash = ? AND payment_verified = 0 AND status != 'cancelled'",
        (t_hash,),
    ).fetchone()
    if row and int(row["total"]) == amt:
        conn.execute(
            "UPDATE orders SET payment_verified = 1, updated_at = ? WHERE id = ?",
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), row["id"]),
        )
        bump_state_version(conn)
        conn.execute("COMMIT")
        audit_log("jazzcash_auto_verified", "webhook", f"order={row['order_code']} amt={amt}")
        return jsonify({"ok": True, "matched": True, "order_code": row["order_code"]})
    conn.execute("COMMIT")
    return jsonify({"ok": True, "matched": False})

# ==============================================================================
# STEALTH STAFF PORTAL (/ops/<SECRET_SLUG>/...)
# ==============================================================================
def _check_slug(slug: str):
    actual = get_setting("stealth_slug", "")
    if not actual or not hmac.compare_digest(slug, actual):
        audit_log("bad_ops_slug", "anon", f"attempted={slug[:18]}")
        abort(404)

def require_staff(roles, check_csrf: bool = False):
    def decorator(fn):
        @wraps(fn)
        def wrapper(slug, *args, **kwargs):
            _check_slug(slug)
            role = session.get("role")
            epoch = session.get("epoch")
            s_ua = session.get("ua_hash")
            last = session.get("last_active", 0)
            now = int(time.time())
            idle_limit = 3600 if role == "counter" else 600
            valid = (
                role in roles
                and str(epoch) == get_setting("session_epoch", "1")
                and s_ua == ua_hash()
                and (now - last) <= idle_limit
            )
            if not valid:
                session.clear()
                if request.path.startswith(f"/ops/{slug}/api/"):
                    return jsonify({"ok": False, "error": "Session expired or unauthorized", "reauth": True}), 401
                return redirect(f"/ops/{slug}")
            if check_csrf:
                tok = request.headers.get("X-CSRF-Token", "")
                if not session.get("csrf") or not hmac.compare_digest(tok, session["csrf"]):
                    return jsonify({"ok": False, "error": "CSRF check failed"}), 403
            # Only extend idle timer on real interactions, not passive polling
            if request.args.get("poll") != "1":
                session["last_active"] = now
            return fn(slug, *args, **kwargs)
        return wrapper
    return decorator

@app.route("/ops/<slug>", methods=["GET"])
def ops_login_page(slug):
    _check_slug(slug)
    role = session.get("role")
    if role in ("counter", "admin", "owner") and str(session.get("epoch")) == get_setting("session_epoch", "1"):
        dest = {"owner": "vault", "admin": "admin", "counter": "counter"}[role]
        return redirect(f"/ops/{slug}/{dest}")
    return render_template(
        "staff_login.html",
        cfg={"slug": slug, "totp_enabled": get_setting("totp_enabled", "0") == "1"},
    )

@app.route("/ops/<slug>/auth", methods=["POST"])
def ops_auth(slug):
    _check_slug(slug)
    ip = client_ip()
    lk_key = f"ops:{ip}"
    wait = check_lockout(lk_key)
    if wait:
        return jsonify({"ok": False, "error": f"Locked due to failed attempts. Wait {wait}s."}), 429

    data = request.get_json(silent=True) or {}
    role = sanitize_text(data.get("role", ""), 16).lower()
    pw = str(data.get("password", ""))
    otp = str(data.get("otp", ""))

    if role not in ("counter", "admin", "owner"):
        return jsonify({"ok": False, "error": "Invalid role"}), 400

    stored_hash = get_setting(f"pw_{role}", "")
    if not verify_password(pw, stored_hash):
        record_failure(lk_key)
        audit_log("staff_login_fail", role, "bad_password")
        return jsonify({"ok": False, "error": "Invalid credentials"}), 401

    if role in ("admin", "owner") and get_setting("totp_enabled", "0") == "1":
        sec = decrypt_field(get_setting("totp_secret_enc", ""))
        if not verify_totp(sec, otp):
            record_failure(lk_key)
            audit_log("staff_totp_fail", role, "bad_otp")
            return jsonify({"ok": False, "error": "Invalid 2FA authenticator code"}), 401

    clear_failures(lk_key)
    session.clear()
    session["role"] = role
    session["epoch"] = get_setting("session_epoch", "1")
    session["ua_hash"] = ua_hash()
    session["last_active"] = int(time.time())
    session["csrf"] = secrets.token_hex(16)
    audit_log("staff_login_ok", role, "unlocked")
    dest = {"owner": "vault", "admin": "admin", "counter": "counter"}[role]
    return jsonify({"ok": True, "redirect": f"/ops/{slug}/{dest}"})

@app.route("/ops/<slug>/logout", methods=["POST"])
@require_staff(("counter", "admin", "owner"), check_csrf=True)
def ops_logout(slug):
    audit_log("staff_logout", session.get("role", "staff"), "manual")
    session.clear()
    return jsonify({"ok": True, "redirect": f"/ops/{slug}"})

@app.route("/ops/<slug>/counter")
@require_staff(("counter", "admin", "owner"))
def ops_counter_page(slug):
    return render_template("staff_counter.html", cfg={
        "slug": slug, "role": session["role"], "csrf": session["csrf"],
        "shop_name": get_setting("shop_name", "Dhaba 1"),
        "t1_url": f"/?table=1&sig={sign_table_qr(1)}",
        "t99_url": f"/?table=99&sig={sign_table_qr(99)}",
    })

@app.route("/ops/<slug>/admin")
@require_staff(("admin", "owner"))
def ops_admin_page(slug):
    return render_template("staff_admin.html", cfg={
        "slug": slug, "role": session["role"], "csrf": session["csrf"],
        "shop_name": get_setting("shop_name", "Dhaba 1"),
        "t1_url": f"/?table=1&sig={sign_table_qr(1)}",
        "t99_url": f"/?table=99&sig={sign_table_qr(99)}",
    })

@app.route("/ops/<slug>/vault")
@require_staff(("owner",))
def ops_vault_page(slug):
    return render_template("staff_owner.html", cfg={
        "slug": slug, "role": session["role"], "csrf": session["csrf"],
        "shop_name": get_setting("shop_name", "Dhaba 1"),
        "t1_url": f"/?table=1&sig={sign_table_qr(1)}",
        "t99_url": f"/?table=99&sig={sign_table_qr(99)}",
    })

# --- Counter APIs ---
@app.route("/ops/<slug>/api/orders")
@require_staff(("counter", "admin", "owner"))
def ops_api_orders(slug):
    conn = get_db()
    today_prefix = date.today().isoformat()
    rows = conn.execute(
        "SELECT * FROM orders WHERE status IN ('pending','preparing','ready') "
        "OR created_at LIKE ? ORDER BY id DESC LIMIT 120",
        (today_prefix + "%",),
    ).fetchall()
    out = []
    for r in rows:
        out.append({
            "id": r["id"],
            "order_code": r["order_code"],
            "table_no": r["table_no"],
            "order_mode": r["order_mode"],
            "customer_name": r["customer_name"],
            "phone": decrypt_field(r["phone_enc"]),
            "room": decrypt_field(r["room_enc"]),
            "tid": decrypt_field(r["tid_enc"]),
            "items": json.loads(r["items_json"] or "[]"),
            "note": r["note"],
            "total": r["total"],
            "status": r["status"],
            "payment_method": r["payment_method"],
            "payment_verified": bool(r["payment_verified"]),
            "created_at": r["created_at"],
        })
    return jsonify({"ok": True, "v": get_state_version(conn), "orders": out})

@app.route("/ops/<slug>/api/order_action", methods=["POST"])
@require_staff(("counter", "admin", "owner"), check_csrf=True)
def ops_api_order_action(slug):
    data = request.get_json(silent=True) or {}
    oid = data.get("id")
    action = sanitize_text(data.get("action", ""), 20).lower()
    if not isinstance(oid, int) or action not in ("preparing", "ready", "served", "cancel", "verify_pay", "fake_ban"):
        return jsonify({"ok": False, "error": "Invalid action"}), 400

    conn = get_db()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM orders WHERE id = ?", (oid,)).fetchone()
        if not row:
            conn.execute("ROLLBACK")
            return jsonify({"ok": False, "error": "Order not found"}), 404

        if action in ("preparing", "ready", "served"):
            conn.execute("UPDATE orders SET status = ?, updated_at = ? WHERE id = ?", (action, now_str, oid))
        elif action == "verify_pay":
            conn.execute("UPDATE orders SET payment_verified = 1, updated_at = ? WHERE id = ?", (now_str, oid))
        elif action in ("cancel", "fake_ban"):
            if row["status"] != "cancelled":
                for it in json.loads(row["items_json"] or "[]"):
                    conn.execute(
                        "UPDATE menu_items SET stock = stock + ? WHERE id = ? AND stock IS NOT NULL",
                        (int(it.get("qty", 0)), int(it.get("id", 0))),
                    )
            conn.execute("UPDATE orders SET status = 'cancelled', updated_at = ? WHERE id = ?", (now_str, oid))
            if action == "fake_ban":
                conn.execute(
                    "INSERT INTO bans(ip_addr, device_id, hw_hash, reason, created_at) VALUES(?,?,?,?,?)",
                    (row["ip_addr"], row["device_id"], row["hw_hash"], f"Fake order {row['order_code']}", now_str),
                )
        bump_state_version(conn)
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        return jsonify({"ok": False, "error": "Action failed"}), 500

    audit_log(f"order_{action}", session["role"], f"order={row['order_code']}")
    return jsonify({"ok": True})

# --- Admin APIs ---
@app.route("/ops/<slug>/api/admin_data")
@require_staff(("admin", "owner"))
def ops_api_admin_data(slug):
    conn = get_db()
    today_prefix = date.today().isoformat() + "%"

    def _stats(where_sql, params):
        rows = conn.execute(
            f"SELECT total, payment_method, items_json FROM orders WHERE status != 'cancelled' {where_sql}",
            params,
        ).fetchall()
        rev = cash = jc = 0
        item_counts = {}
        for r in rows:
            t = int(r["total"])
            rev += t
            if r["payment_method"] == "jazzcash":
                jc += t
            else:
                cash += t
            for it in json.loads(r["items_json"] or "[]"):
                nm = it.get("name", "Item")
                item_counts[nm] = item_counts.get(nm, 0) + int(it.get("qty", 0))
        top_items = sorted(item_counts.items(), key=lambda x: x[1], reverse=True)[:15]
        return {"orders": len(rows), "revenue": rev, "cash": cash, "jazzcash": jc, "top_items": top_items}

    today_s = _stats("AND created_at LIKE ?", (today_prefix,))
    all_s = _stats("", ())
    kh_today = conn.execute("SELECT COALESCE(SUM(amount),0) FROM kharcha WHERE created_at LIKE ?", (today_prefix,)).fetchone()[0]
    kh_all = conn.execute("SELECT COALESCE(SUM(amount),0) FROM kharcha").fetchone()[0]
    today_s["kharcha"] = kh_today
    today_s["profit"] = today_s["revenue"] - kh_today
    all_s["kharcha"] = kh_all
    all_s["profit"] = all_s["revenue"] - kh_all

    menu = [dict(r) for r in conn.execute("SELECT * FROM menu_items ORDER BY category, name").fetchall()]
    kharcha = [dict(r) for r in conn.execute("SELECT * FROM kharcha ORDER BY id DESC LIMIT 40").fetchall()]
    bans = [dict(r) for r in conn.execute("SELECT * FROM bans ORDER BY id DESC LIMIT 50").fetchall()]
    return jsonify({
        "ok": True,
        "shop_open": get_setting("shop_open", "1") == "1",
        "today": today_s,
        "all_time": all_s,
        "menu": menu,
        "kharcha": kharcha,
        "bans": bans,
    })

@app.route("/ops/<slug>/api/menu_save", methods=["POST"])
@require_staff(("admin", "owner"), check_csrf=True)
def ops_api_menu_save(slug):
    data = request.get_json(silent=True) or {}
    iid = data.get("id")
    name = sanitize_text(data.get("name", ""), 64)
    category = sanitize_text(data.get("category", "Meals"), 32) or "Meals"
    try:
        price = max(0, min(50000, int(data.get("price", 0))))
        prep = max(1, min(60, int(data.get("prep_mins", 5))))
        stock_raw = data.get("stock")
        stock = None if stock_raw in ("", None) else max(0, min(10000, int(stock_raw)))
        avail = 1 if data.get("available", True) else 0
    except Exception:
        return jsonify({"ok": False, "error": "Invalid numeric values"}), 400
    if not name:
        return jsonify({"ok": False, "error": "Item name required"}), 400

    conn = get_db()
    if iid:
        conn.execute(
            "UPDATE menu_items SET name=?, category=?, price=?, stock=?, available=?, prep_mins=? WHERE id=?",
            (name, category, price, stock, avail, prep, int(iid)),
        )
    else:
        conn.execute(
            "INSERT INTO menu_items(name, category, price, stock, available, prep_mins) VALUES(?,?,?,?,?,?)",
            (name, category, price, stock, avail, prep),
        )
    bump_state_version(conn)
    audit_log("menu_save", session["role"], f"item={name} price={price} stock={stock}")
    return jsonify({"ok": True})

@app.route("/ops/<slug>/api/menu_delete", methods=["POST"])
@require_staff(("admin", "owner"), check_csrf=True)
def ops_api_menu_delete(slug):
    iid = (request.get_json(silent=True) or {}).get("id")
    if not isinstance(iid, int):
        return jsonify({"ok": False}), 400
    conn = get_db()
    conn.execute("DELETE FROM menu_items WHERE id = ?", (iid,))
    bump_state_version(conn)
    audit_log("menu_delete", session["role"], f"id={iid}")
    return jsonify({"ok": True})

@app.route("/ops/<slug>/api/kharcha_add", methods=["POST"])
@require_staff(("admin", "owner"), check_csrf=True)
def ops_api_kharcha_add(slug):
    data = request.get_json(silent=True) or {}
    title = sanitize_text(data.get("title", ""), 80)
    cat = sanitize_text(data.get("category", "Kitchen"), 32) or "Kitchen"
    try:
        amt = max(1, min(1000000, int(data.get("amount", 0))))
    except Exception:
        return jsonify({"ok": False, "error": "Invalid amount"}), 400
    if not title:
        return jsonify({"ok": False, "error": "Description required"}), 400
    get_db().execute(
        "INSERT INTO kharcha(title, category, amount, created_at) VALUES(?,?,?,?)",
        (title, cat, amt, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    audit_log("kharcha_add", session["role"], f"{title} Rs.{amt}")
    return jsonify({"ok": True})

@app.route("/ops/<slug>/api/kharcha_delete", methods=["POST"])
@require_staff(("admin", "owner"), check_csrf=True)
def ops_api_kharcha_delete(slug):
    kid = (request.get_json(silent=True) or {}).get("id")
    if not isinstance(kid, int):
        return jsonify({"ok": False}), 400
    get_db().execute("DELETE FROM kharcha WHERE id = ?", (kid,))
    audit_log("kharcha_delete", session["role"], f"id={kid}")
    return jsonify({"ok": True})

@app.route("/ops/<slug>/api/toggle_shop", methods=["POST"])
@require_staff(("admin", "owner"), check_csrf=True)
def ops_api_toggle_shop(slug):
    cur = get_setting("shop_open", "1")
    nxt = "0" if cur == "1" else "1"
    set_setting("shop_open", nxt)
    audit_log("shop_toggle", session["role"], f"open={nxt}")
    return jsonify({"ok": True, "shop_open": nxt == "1"})

@app.route("/ops/<slug>/api/unban", methods=["POST"])
@require_staff(("admin", "owner"), check_csrf=True)
def ops_api_unban(slug):
    bid = (request.get_json(silent=True) or {}).get("id")
    if not isinstance(bid, int):
        return jsonify({"ok": False}), 400
    get_db().execute("DELETE FROM bans WHERE id = ?", (bid,))
    audit_log("unban", session["role"], f"ban_id={bid}")
    return jsonify({"ok": True})

# === REVENUE CSV EXPORTS START ===
def _parse_date_range():
    from datetime import timedelta
    today = date.today()
    preset = sanitize_text(request.args.get("preset", ""), 16).lower()
    start = sanitize_text(request.args.get("start", ""), 12)
    end = sanitize_text(request.args.get("end", ""), 12)

    if preset == "today":
        start = end = today.isoformat()
    elif preset == "7d":
        start = (today - timedelta(days=6)).isoformat()
        end = today.isoformat()
    elif preset == "month":
        start = today.replace(day=1).isoformat()
        end = today.isoformat()
    elif preset == "all":
        start = end = ""

    date_re = re.compile(r"^\d{4}-\d{2}-\d{2}$")
    if start and not date_re.match(start):
        start = ""
    if end and not date_re.match(end):
        end = ""

    label = f"{start}_to_{end}" if (start and end) else (start or end or "all_time")
    return start, end, label

def _date_where(start: str, end: str):
    clauses, params = [], []
    if start:
        clauses.append("substr(created_at, 1, 10) >= ?")
        params.append(start)
    if end:
        clauses.append("substr(created_at, 1, 10) <= ?")
        params.append(end)
    return (" AND ".join(clauses), params)

def _build_orders_csv(start: str, end: str) -> str:
    conn = get_db()
    where, params = _date_where(start, end)
    sql = "SELECT * FROM orders" + (f" WHERE {where}" if where else "") + " ORDER BY id DESC"
    rows = conn.execute(sql, params).fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "OrderCode", "DateTime", "Mode", "TableNo", "CustomerName",
        "PaymentMethod", "PaymentVerified", "Status", "TotalRs", "Items", "Note"
    ])
    valid_total = valid_count = 0
    for r in rows:
        items_txt = "; ".join(f"{i.get('qty',0)}x {i.get('name','')}" for i in json.loads(r["items_json"] or "[]"))
        if r["status"] != "cancelled":
            valid_total += int(r["total"])
            valid_count += 1
        w.writerow([
            csv_safe(r["order_code"]), csv_safe(r["created_at"]), csv_safe(r["order_mode"]),
            r["table_no"], csv_safe(r["customer_name"]), csv_safe(r["payment_method"]),
            "Yes" if r["payment_verified"] else "No", csv_safe(r["status"]),
            r["total"], csv_safe(items_txt), csv_safe(r["note"]),
        ])
    w.writerow([])
    w.writerow(["TOTAL VALID ORDERS", valid_count, "", "", "", "", "", "GROSS REVENUE (Rs.)", valid_total, "", ""])
    return "\ufeff" + buf.getvalue()

def _build_daily_revenue_csv(start: str, end: str) -> str:
    conn = get_db()
    where, params = _date_where(start, end)
    o_sql = "SELECT created_at, order_mode, payment_method, status, total FROM orders" + (f" WHERE {where}" if where else "")
    k_sql = "SELECT created_at, amount FROM kharcha" + (f" WHERE {where}" if where else "")

    days = {}
    def _day(d):
        if d not in days:
            days[d] = {
                "valid": 0, "cancelled": 0, "table": 0, "faculty": 0, "hostel": 0,
                "cash": 0, "jazzcash": 0, "gross": 0, "kharcha": 0,
            }
        return days[d]

    for r in conn.execute(o_sql, params).fetchall():
        d = (r["created_at"] or "")[:10] or "unknown"
        rec = _day(d)
        if r["status"] == "cancelled":
            rec["cancelled"] += 1
            continue
        amt = int(r["total"])
        rec["valid"] += 1
        rec["gross"] += amt
        if r["payment_method"] == "jazzcash":
            rec["jazzcash"] += amt
        else:
            rec["cash"] += amt
        m = r["order_mode"]
        if m == "hostel":
            rec["hostel"] += 1
        elif m == "faculty":
            rec["faculty"] += 1
        else:
            rec["table"] += 1

    for r in conn.execute(k_sql, params).fetchall():
        d = (r["created_at"] or "")[:10] or "unknown"
        _day(d)["kharcha"] += int(r["amount"])

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "Date", "ValidOrders", "CancelledOrders", "TableOrders", "FacultyOrders",
        "HostelOrders", "CashRevenueRs", "JazzCashRevenueRs", "GrossRevenueRs",
        "KharchaExpensesRs", "NetProfitRs"
    ])
    tot = {k: 0 for k in ("valid", "cancelled", "table", "faculty", "hostel", "cash", "jazzcash", "gross", "kharcha", "profit")}
    for d in sorted(days.keys(), reverse=True):
        r = days[d]
        prof = r["gross"] - r["kharcha"]
        w.writerow([
            d, r["valid"], r["cancelled"], r["table"], r["faculty"], r["hostel"],
            r["cash"], r["jazzcash"], r["gross"], r["kharcha"], prof
        ])
        for k in ("valid", "cancelled", "table", "faculty", "hostel", "cash", "jazzcash", "gross", "kharcha"):
            tot[k] += r[k]
        tot["profit"] += prof
    w.writerow([])
    w.writerow([
        "TOTAL", tot["valid"], tot["cancelled"], tot["table"], tot["faculty"], tot["hostel"],
        tot["cash"], tot["jazzcash"], tot["gross"], tot["kharcha"], tot["profit"]
    ])
    return "\ufeff" + buf.getvalue()

def _build_item_sales_csv(start: str, end: str) -> str:
    conn = get_db()
    where, params = _date_where(start, end)
    sql = "SELECT items_json FROM orders WHERE status != 'cancelled'" + (f" AND {where}" if where else "")
    menu_meta = {
        r["name"]: {"category": r["category"], "stock": r["stock"]}
        for r in conn.execute("SELECT name, category, stock FROM menu_items").fetchall()
    }
    stats = {}
    for r in conn.execute(sql, params).fetchall():
        for it in json.loads(r["items_json"] or "[]"):
            nm = it.get("name", "Unknown")
            q = int(it.get("qty", 0))
            rev = int(it.get("price", 0)) * q
            if nm not in stats:
                stats[nm] = {"qty": 0, "rev": 0}
            stats[nm]["qty"] += q
            stats[nm]["rev"] += rev

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ItemName", "Category", "QtySold", "AvgUnitPriceRs", "RevenueGeneratedRs", "CurrentStock"])
    tot_q = tot_r = 0
    for nm, st in sorted(stats.items(), key=lambda kv: kv[1]["rev"], reverse=True):
        meta = menu_meta.get(nm, {"category": "Archived", "stock": None})
        avg_p = round(st["rev"] / st["qty"], 2) if st["qty"] else 0
        stk = "Unlimited" if meta["stock"] is None else meta["stock"]
        w.writerow([csv_safe(nm), csv_safe(meta["category"]), st["qty"], avg_p, st["rev"], stk])
        tot_q += st["qty"]
        tot_r += st["rev"]
    w.writerow([])
    w.writerow(["TOTAL", "", tot_q, "", tot_r, ""])
    return "\ufeff" + buf.getvalue()

def _build_kharcha_csv(start: str, end: str) -> str:
    conn = get_db()
    where, params = _date_where(start, end)
    sql = "SELECT created_at, title, category, amount FROM kharcha" + (f" WHERE {where}" if where else "") + " ORDER BY id DESC"
    rows = conn.execute(sql, params).fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["DateTime", "ExpenseTitle", "Category", "AmountRs"])
    tot = 0
    for r in rows:
        tot += int(r["amount"])
        w.writerow([csv_safe(r["created_at"]), csv_safe(r["title"]), csv_safe(r["category"]), r["amount"]])
    w.writerow([])
    w.writerow(["TOTAL KHARCHA", "", "", tot])
    return "\ufeff" + buf.getvalue()

@app.route("/ops/<slug>/api/export_csv")
@app.route("/ops/<slug>/api/export/orders.csv")
@require_staff(("admin", "owner"))
def ops_api_export_csv(slug):
    start, end, label = _parse_date_range()
    csv_text = _build_orders_csv(start, end)
    audit_log("csv_export_orders", session["role"], f"range={label}")
    return Response(
        csv_text.encode("utf-8"),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=dhaba_orders_{label}.csv"},
    )

@app.route("/ops/<slug>/api/export/daily_revenue.csv")
@require_staff(("admin", "owner"))
def ops_api_export_daily_revenue(slug):
    start, end, label = _parse_date_range()
    csv_text = _build_daily_revenue_csv(start, end)
    audit_log("csv_export_daily_rev", session["role"], f"range={label}")
    return Response(
        csv_text.encode("utf-8"),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=dhaba_daily_revenue_{label}.csv"},
    )

@app.route("/ops/<slug>/api/export/item_sales.csv")
@require_staff(("admin", "owner"))
def ops_api_export_item_sales(slug):
    start, end, label = _parse_date_range()
    csv_text = _build_item_sales_csv(start, end)
    audit_log("csv_export_item_sales", session["role"], f"range={label}")
    return Response(
        csv_text.encode("utf-8"),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=dhaba_item_sales_{label}.csv"},
    )

@app.route("/ops/<slug>/api/export/kharcha.csv")
@require_staff(("admin", "owner"))
def ops_api_export_kharcha(slug):
    start, end, label = _parse_date_range()
    csv_text = _build_kharcha_csv(start, end)
    audit_log("csv_export_kharcha", session["role"], f"range={label}")
    return Response(
        csv_text.encode("utf-8"),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=dhaba_kharcha_{label}.csv"},
    )

@app.route("/ops/<slug>/api/export/accounting_pack.zip")
@require_staff(("admin", "owner"))
def ops_api_export_pack(slug):
    import zipfile as _zf
    start, end, label = _parse_date_range()
    mem = io.BytesIO()
    with _zf.ZipFile(mem, "w", _zf.ZIP_DEFLATED) as z:
        z.writestr(f"1_daily_revenue_profit_{label}.csv", _build_daily_revenue_csv(start, end).encode("utf-8"))
        z.writestr(f"2_item_sales_revenue_{label}.csv", _build_item_sales_csv(start, end).encode("utf-8"))
        z.writestr(f"3_detailed_orders_{label}.csv", _build_orders_csv(start, end).encode("utf-8"))
        z.writestr(f"4_kharcha_expenses_{label}.csv", _build_kharcha_csv(start, end).encode("utf-8"))
    audit_log("csv_export_pack", session["role"], f"range={label}")
    return Response(
        mem.getvalue(),
        mimetype="application/zip",
        headers={"Content-Disposition": f"attachment; filename=konta_accounting_pack_{label}.zip"},
    )
# === REVENUE CSV EXPORTS END ===

# --- Owner Vault APIs (Owner ONLY) ---
@app.route("/ops/<slug>/api/vault_data")
@require_staff(("owner",))
def ops_api_vault_data(slug):
    base_url = request.host_url.rstrip("/")
    qrs = []
    for t in list(range(1, 13)) + [99]:
        lbl = "Girls Hostel (Mandatory JazzCash)" if t == 99 else f"Table {t}"
        qrs.append({"table": t, "label": lbl, "url": f"{base_url}/?table={t}&sig={sign_table_qr(t)}"})
    logs = [dict(r) for r in get_db().execute(
        "SELECT id, ts, event, actor, ip, detail FROM security_logs ORDER BY id DESC LIMIT 60"
    ).fetchall()]
    return jsonify({
        "ok": True,
        "stealth_slug": slug,
        "portal_url": f"{base_url}/ops/{slug}",
        "totp_enabled": get_setting("totp_enabled", "0") == "1",
        "shop_name": get_setting("shop_name", ""),
        "jazzcash_num": get_setting("jazzcash_num", ""),
        "jazzcash_title": get_setting("jazzcash_title", ""),
        "webhook_token": get_setting("webhook_token", ""),
        "webhook_url": f"{base_url}/api/webhook/jazzcash_sms",
        "qrs": qrs,
        "logs": logs,
    })

@app.route("/ops/<slug>/api/vault_rotate_password", methods=["POST"])
@require_staff(("owner",), check_csrf=True)
def ops_api_vault_rotate_pw(slug):
    data = request.get_json(silent=True) or {}
    target = sanitize_text(data.get("target", ""), 16).lower()
    new_pw = str(data.get("password", ""))
    if target not in ("counter", "admin", "owner", "faculty"):
        return jsonify({"ok": False, "error": "Invalid target role"}), 400
    if len(new_pw) < 8:
        return jsonify({"ok": False, "error": "Password must be at least 8 characters"}), 400
    set_setting(f"pw_{target}", hash_password(new_pw), bump=False)
    if target in ("counter", "admin", "owner"):
        new_ep = str(int(get_setting("session_epoch", "1")) + 1)
        set_setting("session_epoch", new_ep, bump=False)
        session["epoch"] = new_ep
    audit_log("password_rotated", "owner", f"target={target}")
    return jsonify({"ok": True})

@app.route("/ops/<slug>/api/vault_rotate_slug", methods=["POST"])
@require_staff(("owner",), check_csrf=True)
def ops_api_vault_rotate_slug(slug):
    new_slug = "kb-" + secrets.token_urlsafe(12).replace("-", "").replace("_", "")[:14]
    new_ep = str(int(get_setting("session_epoch", "1")) + 1)
    set_setting("stealth_slug", new_slug, bump=False)
    set_setting("session_epoch", new_ep, bump=False)
    session["epoch"] = new_ep
    audit_log("stealth_slug_rotated", "owner", "all_other_sessions_revoked")
    return jsonify({"ok": True, "new_url": f"/ops/{new_slug}/vault"})

@app.route("/ops/<slug>/api/vault_settings", methods=["POST"])
@require_staff(("owner",), check_csrf=True)
def ops_api_vault_settings(slug):
    data = request.get_json(silent=True) or {}
    if "shop_name" in data:
        set_setting("shop_name", sanitize_text(data["shop_name"], 64))
    if "jazzcash_num" in data:
        set_setting("jazzcash_num", sanitize_text(data["jazzcash_num"], 32))
    if "jazzcash_title" in data:
        set_setting("jazzcash_title", sanitize_text(data["jazzcash_title"], 64))
    if data.get("rotate_webhook"):
        set_setting("webhook_token", secrets.token_urlsafe(24), bump=False)
    audit_log("vault_settings_updated", "owner", "updated")
    return jsonify({"ok": True, "webhook_token": get_setting("webhook_token", "")})

@app.route("/ops/<slug>/api/vault_totp", methods=["POST"])
@require_staff(("owner",), check_csrf=True)
def ops_api_vault_totp(slug):
    data = request.get_json(silent=True) or {}
    action = sanitize_text(data.get("action", ""), 16)
    if action == "setup":
        sec = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
        set_setting("totp_secret_enc", encrypt_field(sec), bump=False)
        uri = f"otpauth://totp/KontaDhabaOS:AdminOwner?secret={sec}&issuer=KontaDhabaOS"
        return jsonify({"ok": True, "secret": sec, "uri": uri})
    if action == "enable":
        code = str(data.get("code", ""))
        sec = decrypt_field(get_setting("totp_secret_enc", ""))
        if not verify_totp(sec, code):
            return jsonify({"ok": False, "error": "Code did not match. Try again."}), 400
        set_setting("totp_enabled", "1", bump=False)
        audit_log("totp_enabled", "owner", "2fa_on")
        return jsonify({"ok": True})
    if action == "disable":
        set_setting("totp_enabled", "0", bump=False)
        audit_log("totp_disabled", "owner", "2fa_off")
        return jsonify({"ok": True})
    return jsonify({"ok": False}), 400

@app.route("/ops/<slug>/api/vault_verify_logs")
@require_staff(("owner",))
def ops_api_vault_verify_logs(slug):
    rows = get_db().execute("SELECT * FROM security_logs ORDER BY id ASC").fetchall()
    prev = "GENESIS"
    for r in rows:
        if r["prev_hash"] != prev:
            return jsonify({"ok": True, "intact": False, "broken_id": r["id"], "count": len(rows)})
        payload = f"{prev}|{r['ts']}|{r['event']}|{r['actor']}|{r['ip']}|{r['detail']}".encode("utf-8")
        expected = hmac.new(KEY_AUDIT, payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, r["entry_hash"]):
            return jsonify({"ok": True, "intact": False, "broken_id": r["id"], "count": len(rows)})
        prev = r["entry_hash"]
    return jsonify({"ok": True, "intact": True, "count": len(rows)})

@app.route("/ops/<slug>/api/vault_backup")
@require_staff(("owner",))
def ops_api_vault_backup(slug):
    tmp_path = os.path.join(BASE_DIR, f".tmp_backup_{secrets.token_hex(6)}.db")
    try:
        dst = sqlite3.connect(tmp_path)
        get_db().backup(dst)
        dst.close()
        with open(tmp_path, "rb") as f:
            blob = f.read()
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
    audit_log("db_backup_download", "owner", f"bytes={len(blob)}")
    return Response(
        blob,
        mimetype="application/x-sqlite3",
        headers={"Content-Disposition": f"attachment; filename=dhaba_backup_{date.today().isoformat()}.db"},
    )

# === LOCAL TEST HUB START ===
def _local_test_enabled() -> bool:
    return (
        os.environ.get("DHABA_TEST_MODE") == "1"
        and not os.environ.get("PYTHONANYWHERE_DOMAIN")
    )

@app.route("/test")
def local_test_hub():
    if not _local_test_enabled():
        abort(404)
    slug = get_setting("stealth_slug", "")
    cfg = {
        "slug": slug,
        "t1_url": f"/?table=1&sig={sign_table_qr(1)}",
        "t5_url": f"/?table=5&sig={sign_table_qr(5)}",
        "t99_url": f"/?table=99&sig={sign_table_qr(99)}",
        "ops_url": f"/ops/{slug}",
        "webhook_token": get_setting("webhook_token", ""),
        "shop_name": get_setting("shop_name", "Dhaba 1 FAST NUCES CFD"),
    }
    return render_template("test_hub.html", cfg=cfg)

@app.route("/test/enter", methods=["POST"])
def local_test_enter():
    if not _local_test_enabled():
        abort(404)
    role = sanitize_text(request.form.get("role", ""), 16).lower()
    if role not in ("counter", "admin", "owner"):
        abort(400)
    slug = get_setting("stealth_slug", "")
    session.clear()
    session["role"] = role
    session["epoch"] = get_setting("session_epoch", "1")
    session["ua_hash"] = ua_hash()
    session["last_active"] = int(time.time())
    session["csrf"] = secrets.token_hex(16)
    dest = {"owner": "vault", "admin": "admin", "counter": "counter"}[role]
    return redirect(f"/ops/{slug}/{dest}")
# === LOCAL TEST HUB END ===

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False, threaded=True)
