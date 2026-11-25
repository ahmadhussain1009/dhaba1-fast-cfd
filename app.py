import os, re, csv, io, gzip, math, hmac, time, base64, struct, hashlib, sqlite3, secrets, threading, socket
from contextlib import closing
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, jsonify, session, Response, send_from_directory

app = Flask(__name__)

def _load_secret(filename, env_name):
    if os.environ.get(env_name):
        return os.environ[env_name]
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)
    if os.path.exists(path):
        with open(path, "r") as f:
            return f.read().strip()
    val = secrets.token_urlsafe(32)
    with open(path, "w") as f:
        f.write(val)
    try: os.chmod(path, 0o600)
    except Exception: pass
    return val

VAULT_KEY = _load_secret(".vault.key", "DHABA_VAULT_KEY").encode()
app.secret_key = hmac.new(VAULT_KEY, b"session-key", hashlib.sha256).hexdigest()
QR_SECRET = hmac.new(VAULT_KEY, b"qr-seed", hashlib.sha256).digest()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=3600)

DB_NAME = os.environ.get("DHABA_DB_PATH", "dhaba.db")
HOSTEL_TABLE = 99
IDLE_TIMEOUT = 600
CACHE_LOCK = threading.Lock()
MENU_CACHE = SETTINGS_CACHE = BANS_CACHE = None
EVENT_VERSION = 1
ORDER_COOLDOWN, LOGIN_ATTEMPTS = {}, {}

def hash_pin(pin: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, 260000)
    return f"pbkdf2_sha256$260000${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"

def verify_pin(pin: str, stored: str) -> bool:
    if not stored: return False
    if not stored.startswith("pbkdf2_sha256$"): return hmac.compare_digest(pin, stored)
    try:
        _, iters, sb64, db64 = stored.split("$", 3)
        cand = hashlib.pbkdf2_hmac("sha256", pin.encode(), base64.b64decode(sb64), int(iters))
        return hmac.compare_digest(cand, base64.b64decode(db64))
    except Exception:
        return False

def encrypt_field(text: str) -> str:
    s = str(text or "")
    if not s or s.startswith("enc:v1:"): return s
    nonce = secrets.token_bytes(16)
    ek = hmac.new(VAULT_KEY, b"enc", hashlib.sha256).digest()
    mk = hmac.new(VAULT_KEY, b"mac", hashlib.sha256).digest()
    raw = s.encode()
    stream = bytearray()
    c = 0
    while len(stream) < len(raw):
        stream.extend(hmac.new(ek, nonce + struct.pack(">I", c), hashlib.sha256).digest())
        c += 1
    cipher = bytes(a ^ b for a, b in zip(raw, stream[:len(raw)]))
    tag = hmac.new(mk, nonce + cipher, hashlib.sha256).digest()[:16]
    return "enc:v1:" + base64.urlsafe_b64encode(nonce + tag + cipher).decode()

def decrypt_field(text: str) -> str:
    s = str(text or "")
    if not s.startswith("enc:v1:"): return s
    try:
        blob = base64.urlsafe_b64decode(s[7:].encode())
        nonce, tag, cipher = blob[:16], blob[16:32], blob[32:]
        ek = hmac.new(VAULT_KEY, b"enc", hashlib.sha256).digest()
        mk = hmac.new(VAULT_KEY, b"mac", hashlib.sha256).digest()
        if not hmac.compare_digest(tag, hmac.new(mk, nonce + cipher, hashlib.sha256).digest()[:16]):
            return "[TAMPERED]"
        stream = bytearray()
        c = 0
        while len(stream) < len(cipher):
            stream.extend(hmac.new(ek, nonce + struct.pack(">I", c), hashlib.sha256).digest())
            c += 1
        return bytes(a ^ b for a, b in zip(cipher, stream[:len(cipher)])).decode()
    except Exception:
        return "[ERR]"

def blind_index(val: str) -> str:
    clean = str(val or "").strip().upper()
    return hmac.new(VAULT_KEY, b"idx:" + clean.encode(), hashlib.sha256).hexdigest()[:24] if clean else ""

def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")

def verify_totp_code(secret_b32: str, code: str) -> bool:
    c = re.sub(r"\s+", "", str(code or ""))
    if not re.match(r"^\d{6}$", c) or not secret_b32: return False
    try:
        key = base64.b32decode(secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8))
        step = int(time.time() // 30)
        for d in (-1, 0, 1):
            dig = hmac.new(key, struct.pack(">Q", step + d), hashlib.sha1).digest()
            off = dig[-1] & 0x0F
            otp = f"{(struct.unpack('>I', dig[off:off+4])[0] & 0x7FFFFFFF) % 1000000:06d}"
            if hmac.compare_digest(otp, c): return True
    except Exception: pass
    return False

def get_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception: return "127.0.0.1"

def get_client_ip():
    xff = request.headers.get("X-Forwarded-For", "")
    return (xff.split(",")[0].strip() if xff else (request.remote_addr or "0.0.0.0"))[:45]

def sanitize_text(val, max_len=80):
    return re.sub(r"[\x00-\x1f\x7f<>]", "", str(val or "")).strip()[:max_len]

def haversine_meters(lat1, lon1, lat2, lon2):
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = math.sin(math.radians(lat2-lat1)/2)**2 + math.cos(p1)*math.cos(p2)*math.sin(math.radians(lon2-lon1)/2)**2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))

def bump_version():
    global EVENT_VERSION
    with CACHE_LOCK: EVENT_VERSION += 1

def invalidate_cache(bans=False):
    global MENU_CACHE, SETTINGS_CACHE, BANS_CACHE
    with CACHE_LOCK:
        MENU_CACHE = SETTINGS_CACHE = None
        if bans: BANS_CACHE = None

def generate_table_sig(t: int) -> str:
    return hmac.new(QR_SECRET, f"TABLE-{t}".encode(), hashlib.sha256).hexdigest()[:12]

def verify_table_sig(t: int, sig: str) -> bool:
    return hmac.compare_digest(generate_table_sig(t), str(sig or "").strip())

def get_db():
    conn = sqlite3.connect(DB_NAME, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA mmap_size = 67108864;")
    return conn

def init_db():
    with closing(get_db()) as conn:
        c = conn.cursor()
        c.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS menu (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, category TEXT NOT NULL, desc TEXT DEFAULT '', price INTEGER NOT NULL, available INTEGER DEFAULT 1, stock_qty INTEGER DEFAULT -1)")
        c.execute("CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY AUTOINCREMENT, order_code TEXT NOT NULL, table_num INTEGER NOT NULL, total_amount INTEGER NOT NULL, status TEXT DEFAULT 'Pending', created_at TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS order_items (id INTEGER PRIMARY KEY AUTOINCREMENT, order_id INTEGER NOT NULL, menu_id INTEGER NOT NULL, item_name TEXT NOT NULL, qty INTEGER NOT NULL, unit_price INTEGER NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS banned_clients (client_id TEXT PRIMARY KEY, reason TEXT NOT NULL, banned_at TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS security_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, table_num INTEGER DEFAULT 0, client_ip TEXT DEFAULT '', device_id TEXT DEFAULT '', reason TEXT NOT NULL, chain_hash TEXT DEFAULT '')")
        c.execute("CREATE TABLE IF NOT EXISTS daily_expenses (id INTEGER PRIMARY KEY AUTOINCREMENT, expense_date TEXT NOT NULL, title TEXT NOT NULL, category TEXT DEFAULT 'Kitchen Supplies', amount INTEGER NOT NULL, created_at TEXT NOT NULL)")

        mcols = [r[1] for r in c.execute("PRAGMA table_info(menu)").fetchall()]
        if "stock_qty" not in mcols: c.execute("ALTER TABLE menu ADD COLUMN stock_qty INTEGER DEFAULT -1")

        cols = [r[1] for r in c.execute("PRAGMA table_info(orders)").fetchall()]
        for col, ddl in [
            ("delivery_note", "TEXT DEFAULT ''"), ("eta_minutes", "INTEGER DEFAULT NULL"),
            ("client_ip", "TEXT DEFAULT ''"), ("device_id", "TEXT DEFAULT ''"), ("hw_hash", "TEXT DEFAULT ''"),
            ("phone", "TEXT DEFAULT ''"), ("payment_method", "TEXT DEFAULT 'CASH'"),
            ("jazzcash_tid", "TEXT DEFAULT ''"), ("tid_hash", "TEXT DEFAULT ''"),
            ("payment_status", "TEXT DEFAULT 'UNPAID'"), ("geo_coords", "TEXT DEFAULT ''"),
            ("is_vip", "INTEGER DEFAULT 0"), ("vip_notes", "TEXT DEFAULT ''")
        ]:
            if col not in cols: c.execute(f"ALTER TABLE orders ADD COLUMN {col} {ddl}")

        lcols = [r[1] for r in c.execute("PRAGMA table_info(security_logs)").fetchall()]
        if "chain_hash" not in lcols: c.execute("ALTER TABLE security_logs ADD COLUMN chain_hash TEXT DEFAULT ''")

        defaults = {
            "dhaba_name": "Dhaba 1 FAST NUCES CFD", "campus_name": "FAST NUCES Chiniot-Faisalabad",
            "is_open": "1", "table_count": "12",
            "counter_pin": hash_pin("Dhaba@Cnt26"), "admin_pin": hash_pin("Konta#Adm26"),
            "owner_pin": hash_pin("Owner$Fast26"), "faculty_key": hash_pin("Prof@Fast26"),
            "jazzcash_number": encrypt_field("0300-0000000"), "jazzcash_title": encrypt_field("Dhaba 1 FAST CFD"),
            "totp_enabled": "0", "totp_secret": encrypt_field(generate_totp_secret()),
            "geofence_enabled": "0", "campus_lat": "31.6015", "campus_lon": "73.0358", "campus_radius_m": "1200",
            "hostel_prepay_only": "1", "sms_webhook_token": secrets.token_hex(16),
            "lan_backup_url": f"http://{get_lan_ip()}:5000"
        }
        for k, v in defaults.items():
            c.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))

        for pk in ("counter_pin", "admin_pin", "owner_pin", "faculty_key"):
            r = c.execute("SELECT value FROM settings WHERE key = ?", (pk,)).fetchone()
            if r and not r["value"].startswith("pbkdf2_sha256$"):
                c.execute("UPDATE settings SET value = ? WHERE key = ?", (hash_pin(r["value"]), pk))
        for ek in ("jazzcash_number", "jazzcash_title", "totp_secret"):
            r = c.execute("SELECT value FROM settings WHERE key = ?", (ek,)).fetchone()
            if r and r["value"] and not r["value"].startswith("enc:v1:"):
                c.execute("UPDATE settings SET value = ? WHERE key = ?", (encrypt_field(r["value"]), ek))

        if c.execute("SELECT COUNT(*) FROM menu").fetchone()[0] == 0:
            c.executemany("INSERT INTO menu (name, category, desc, price, available, stock_qty) VALUES (?, ?, ?, ?, 1, -1)", [
                ("Doodh Patti Chai", "Chai & Beverages", "Rich creamy cardamom milk tea", 80),
                ("Karak Chai", "Chai & Beverages", "Strong aromatic kadak pati chai", 90),
                ("Aloo Paratha", "Paratha & Nashta", "Crispy tawa paratha with spiced potatoes", 120),
                ("Anda Paratha", "Paratha & Nashta", "Flaky golden paratha with fried/omelette egg", 140),
                ("Chicken Cheese Paratha", "Paratha & Nashta", "Loaded BBQ chicken & melted cheese", 250),
                ("Samosa Chaat", "Snacks & Fast Food", "Crispy samosas with chana, yogurt & chutney", 150),
                ("Loaded Fries", "Snacks & Fast Food", "Masala fries with garlic mayo & sauces", 220),
                ("Zinger Burger", "Snacks & Fast Food", "Crunchy spicy chicken fillet burger", 320),
                ("Chicken Biryani", "Desi Meals", "Fragrant spiced chicken biryani with raita", 280),
                ("Cold Drink", "Chai & Beverages", "Chilled 345ml soft drink", 100),
            ])
        conn.commit()

def get_cached_state():
    global MENU_CACHE, SETTINGS_CACHE, BANS_CACHE
    with CACHE_LOCK:
        if MENU_CACHE is not None and SETTINGS_CACHE is not None and BANS_CACHE is not None:
            return MENU_CACHE, SETTINGS_CACHE, BANS_CACHE
    with closing(get_db()) as conn:
        s = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings").fetchall()}
        settings = {
            "dhabaName": s.get("dhaba_name", "Dhaba 1 FAST NUCES CFD"),
            "campusName": s.get("campus_name", "FAST NUCES Chiniot-Faisalabad"),
            "isOpen": s.get("is_open", "1") == "1",
            "tableCount": int(s.get("table_count", "12")),
            "jazzcashNumber": decrypt_field(s.get("jazzcash_number", "")),
            "jazzcashTitle": decrypt_field(s.get("jazzcash_title", "")),
            "totpEnabled": s.get("totp_enabled", "0") == "1",
            "geofenceEnabled": s.get("geofence_enabled", "0") == "1",
            "hostelPrepayOnly": s.get("hostel_prepay_only", "1") == "1",
            "campusLat": float(s.get("campus_lat", "31.6015")),
            "campusLon": float(s.get("campus_lon", "73.0358")),
            "campusRadiusM": int(s.get("campus_radius_m", "1200")),
            "lanBackupUrl": s.get("lan_backup_url", f"http://{get_lan_ip()}:5000"),
        }
        menu = [dict(r) for r in conn.execute("SELECT * FROM menu ORDER BY category, name").fetchall()]
        bans = {r["client_id"] for r in conn.execute("SELECT client_id FROM banned_clients").fetchall()}
    with CACHE_LOCK:
        MENU_CACHE, SETTINGS_CACHE, BANS_CACHE = menu, settings, bans
    return menu, settings, bans

def log_security_event(table_num, client_ip, device_id, reason):
    try:
        with closing(get_db()) as conn:
            prev = conn.execute("SELECT chain_hash FROM security_logs ORDER BY id DESC LIMIT 1").fetchone()
            ph = prev["chain_hash"] if prev and prev["chain_hash"] else "GENESIS"
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            cr = sanitize_text(reason, 140)
            ch = hmac.new(VAULT_KEY, f"{ph}|{ts}|{table_num}|{client_ip}|{cr}".encode(), hashlib.sha256).hexdigest()[:24]
            conn.execute("INSERT INTO security_logs (created_at, table_num, client_ip, device_id, reason, chain_hash) VALUES (?, ?, ?, ?, ?, ?)",
                         (ts, int(table_num or 0), sanitize_text(client_ip, 45), sanitize_text(device_id, 64), cr, ch))
            conn.commit()
    except Exception: pass

def get_csrf_token():
    if "csrf_token" not in session: session["csrf_token"] = secrets.token_hex(24)
    return session["csrf_token"]

def require_csrf(f):
    @wraps(f)
    def w(*a, **kw):
        if not hmac.compare_digest(session.get("csrf_token", ""), request.headers.get("X-CSRF-Token", "")):
            return jsonify({"error": "Session refreshed. Tap again."}), 403
        return f(*a, **kw)
    return w

def require_role(*roles):
    def dec(f):
        @wraps(f)
        def w(*a, **kw):
            r = session.get("role")
            if r not in roles: return jsonify({"error": "Unauthorized"}), 401
            if r in ("admin", "owner"):
                if time.time() - session.get("last_active", 0) > IDLE_TIMEOUT:
                    csrf = session.get("csrf_token")
                    session.clear()
                    if csrf: session["csrf_token"] = csrf
                    return jsonify({"error": "Auto-locked after 10m inactivity"}), 401
                session["last_active"] = time.time()
            return f(*a, **kw)
        return w
    return dec

@app.after_request
def secure_and_gzip(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    if "gzip" in request.headers.get("Accept-Encoding", "").lower() and resp.status_code == 200 and not resp.direct_passthrough and "Content-Encoding" not in resp.headers:
        raw = resp.get_data()
        if len(raw) > 512:
            comp = gzip.compress(raw, compresslevel=5)
            resp.set_data(comp)
            resp.headers["Content-Encoding"] = "gzip"
            resp.headers["Content-Length"] = str(len(comp))
    return resp

@app.route("/sw.js")
def sw(): return send_from_directory("static", "sw.js", mimetype="application/javascript")

@app.route("/")
def index():
    csrf = get_csrf_token()
    raw_t = request.args.get("table", default=None)
    sig = request.args.get("sig", default="").strip()
    _, settings, _ = get_cached_state()
    qr_error, valid_qr, table = "", False, 1
    if raw_t is None and not sig:
        table, sig, valid_qr = 1, generate_table_sig(1), True
    else:
        try: table = int(raw_t)
        except Exception: qr_error, table = "Malformed Table Number.", 0
        if not qr_error:
            if (table < 1 or table > settings["tableCount"]) and table != HOSTEL_TABLE: qr_error = f"Table #{table} does not exist."
            elif not sig or not verify_table_sig(table, sig): qr_error = f"Invalid QR signature for Table #{table}."
            else: valid_qr = True
    return render_template("index.html", table=table, sig=sig, valid_qr=valid_qr, qr_error=qr_error, csrf_token=csrf, lan_ip=get_lan_ip())

@app.route("/api/version")
def api_version():
    etag = f'"v-{EVENT_VERSION}"'
    if request.headers.get("If-None-Match") == etag: return Response(status=304)
    r = jsonify({"v": EVENT_VERSION})
    r.headers["ETag"] = etag
    return r

def _hydrate_order(row, items, staff=False):
    d = dict(row)
    d["items"] = items
    rtid, rph = decrypt_field(d.get("jazzcash_tid", "")), decrypt_field(d.get("phone", ""))
    d["jazzcash_tid"] = rtid if staff else (("***" + rtid[-4:]) if len(rtid) >= 4 else rtid)
    d["phone"] = rph if staff else (("***" + rph[-4:]) if len(rph) >= 4 else "")
    d.pop("tid_hash", None)
    return d

@app.route("/api/bootstrap")
def api_bootstrap():
    table = request.args.get("table", default=1, type=int)
    menu, settings, _ = get_cached_state()
    role = session.get("role")
    is_staff = role in ("counter", "admin", "owner")
    with closing(get_db()) as conn:
        rows = conn.execute("SELECT id, order_code, table_num, total_amount, status, created_at, delivery_note, eta_minutes, phone, payment_method, jazzcash_tid, payment_status, is_vip, vip_notes FROM orders WHERE table_num = ? ORDER BY id DESC LIMIT 5", (table,)).fetchall()
        t_orders = [_hydrate_order(o, [dict(i) for i in conn.execute("SELECT item_name as name, qty, unit_price as price FROM order_items WHERE order_id = ?", (o["id"],)).fetchall()], is_staff) for o in rows]
    return jsonify({"v": EVENT_VERSION, "settings": settings, "menu": menu, "tableOrders": t_orders, "roles": {"counter": is_staff, "admin": role in ("admin", "owner"), "owner": role == "owner"}})

@app.route("/api/place_order", methods=["POST"])
@require_csrf
def api_place_order():
    data = request.get_json(silent=True) or {}
    table, sig, cart = data.get("table"), data.get("sig"), data.get("items", [])
    order_mode = sanitize_text(data.get("order_mode", "dine_in"), 20)
    delivery_note = sanitize_text(data.get("delivery_note", ""), 80)
    device_id, hw_hash = sanitize_text(data.get("device_id", ""), 64), sanitize_text(data.get("hw_hash", ""), 64)
    phone_plain = re.sub(r"[^0-9+]", "", str(data.get("phone", "")))[:16]
    payment_method = sanitize_text(data.get("payment_method", "CASH"), 16).upper()
    if payment_method not in ("CASH", "JAZZCASH"): payment_method = "CASH"
    tid_plain = re.sub(r"[^0-9A-Za-z]", "", str(data.get("jazzcash_tid", "")))[:20]
    payment_status = "PENDING_VERIFY" if payment_method == "JAZZCASH" else "UNPAID"
    client_ip = get_client_ip()
    menu, settings, bans = get_cached_state()

    if f"IP:{client_ip}" in bans or (device_id and f"DEV:{device_id}" in bans) or (hw_hash and f"HW:{hw_hash}" in bans):
        return jsonify({"error": "PERMANENT BAN: This mobile device is blocked due to prank orders."}), 403
    if not isinstance(table, int) or not verify_table_sig(table, sig):
        return jsonify({"error": "Invalid QR signature."}), 403

    geo_coords = ""
    if settings["geofenceEnabled"]:
        try:
            lat_f, lon_f = float(data.get("lat")), float(data.get("lon"))
            dist = haversine_meters(lat_f, lon_f, settings["campusLat"], settings["campusLon"])
            geo_coords = f"{lat_f:.5f},{lon_f:.5f} ({int(dist)}m)"
            if dist > settings["campusRadiusM"]:
                return jsonify({"error": f"Campus Geofence: Orders only inside {settings['campusName']}."}), 403
        except Exception:
            return jsonify({"error": f"Allow Location to confirm you are inside {settings['campusName']}."}), 403

    is_vip, vip_notes = 0, sanitize_text(data.get("vip_notes", ""), 100)
    if order_mode == "faculty":
        fk = sanitize_text(data.get("faculty_key", ""), 32)
        with closing(get_db()) as c:
            row = c.execute("SELECT value FROM settings WHERE key = 'faculty_key'").fetchone()
        if not verify_pin(fk, row["value"] if row else ""):
            return jsonify({"error": "Invalid Faculty VIP Passkey."}), 403
        is_vip = 1
        vip_notes = vip_notes or "Tissue Papers + Clean Crockery"
    elif order_mode == "hostel":
        if table != HOSTEL_TABLE:
            return jsonify({"error": "Girls Hostel orders require the official Girls Hostel QR code."}), 403
        if not delivery_note:
            return jsonify({"error": "Enter Girls Hostel Wing & Room No."}), 400
        if payment_method != "JAZZCASH":
            return jsonify({"error": "Girls Hostel delivery requires JazzCash advance payment & TID."}), 400
    else:
        delivery_note = vip_notes = ""

    now = time.time()
    if client_ip in ORDER_COOLDOWN and (now - ORDER_COOLDOWN[client_ip]) < 6:
        return jsonify({"error": "Please wait a few seconds before placing another order."}), 429
    if not settings["isOpen"]:
        return jsonify({"error": "Dhaba ordering is currently closed."}), 400

    tid_idx = ""
    if payment_method == "JAZZCASH":
        if len(tid_plain) < 8:
            return jsonify({"error": "Enter a valid JazzCash Transaction ID (TID)."}), 400
        tid_idx = blind_index(tid_plain)
        with closing(get_db()) as c:
            dup = c.execute("SELECT order_code FROM orders WHERE (tid_hash = ? OR jazzcash_tid = ?) AND status != 'Cancelled'", (tid_idx, tid_plain)).fetchone()
            if dup:
                return jsonify({"error": f"This JazzCash TID was already used on {dup['order_code']}."}), 400

    if not isinstance(cart, list) or not (1 <= len(cart) <= 25):
        return jsonify({"error": "Cart is empty or invalid."}), 400

    menu_map = {m["id"]: m for m in menu if m["available"]}
    validated, total = [], 0
    for e in cart:
        iid, qty = e.get("id"), e.get("qty")
        if not isinstance(iid, int) or not isinstance(qty, int) or not (1 <= qty <= 20) or iid not in menu_map:
            return jsonify({"error": "Invalid or sold-out item in cart."}), 400
        it = menu_map[iid]
        total += it["price"] * qty
        validated.append((it["id"], it["name"], qty, it["price"]))

    with closing(get_db()) as conn:
        c = conn.cursor()
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        c.execute("INSERT INTO orders (order_code, table_num, total_amount, status, created_at, delivery_note, client_ip, device_id, hw_hash, phone, payment_method, jazzcash_tid, tid_hash, payment_status, geo_coords, is_vip, vip_notes) VALUES ('TMP', ?, ?, 'Pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                  (table, total, ts, delivery_note, client_ip, device_id, hw_hash, encrypt_field(phone_plain), payment_method, encrypt_field(tid_plain), tid_idx, payment_status, geo_coords, is_vip, vip_notes))
        oid = c.lastrowid
        ocode = f"DHB-{1000 + oid}"
        c.execute("UPDATE orders SET order_code = ? WHERE id = ?", (ocode, oid))
        c.executemany("INSERT INTO order_items (order_id, menu_id, item_name, qty, unit_price) VALUES (?, ?, ?, ?, ?)", [(oid, m, n, q, p) for m, n, q, p in validated])
        for m, _, q, _ in validated:
            c.execute("UPDATE menu SET stock_qty = MAX(0, stock_qty - ?), available = CASE WHEN (stock_qty - ?) <= 0 THEN 0 ELSE available END WHERE id = ? AND stock_qty >= 0", (q, q, m))
        conn.commit()

    invalidate_cache()
    ORDER_COOLDOWN[client_ip] = now
    bump_version()
    return jsonify({"success": True, "orderCode": ocode, "total": total})

@app.route("/api/order_status/<order_code>")
def api_single_order_status(order_code):
    code = sanitize_text(order_code, 20).upper()
    if not re.match(r"^DHB-\d+$", code): return jsonify({"error": "Invalid code"}), 400
    is_staff = session.get("role") in ("counter", "admin", "owner")
    with closing(get_db()) as conn:
        row = conn.execute("SELECT id, order_code, table_num, total_amount, status, created_at, delivery_note, eta_minutes, phone, payment_method, jazzcash_tid, payment_status, is_vip, vip_notes FROM orders WHERE order_code = ?", (code,)).fetchone()
        if not row: return jsonify({"error": "Not found"}), 404
        items = [dict(i) for i in conn.execute("SELECT item_name as name, qty, unit_price as price FROM order_items WHERE order_id = ?", (row["id"],)).fetchall()]
    return jsonify(_hydrate_order(row, items, is_staff))

@app.route("/api/unlock", methods=["POST"])
@require_csrf
def api_unlock():
    ip, now = get_client_ip(), time.time()
    rec = LOGIN_ATTEMPTS.get(ip, {"fails": 0, "until": 0})
    if now < rec["until"]: return jsonify({"error": f"Locked for {int(rec['until']-now)+1}s"}), 429
    data = request.get_json(silent=True) or {}
    role, pin, otp = sanitize_text(data.get("role"), 16), sanitize_text(data.get("pin"), 32), sanitize_text(data.get("otp"), 12)
    if role not in ("counter", "admin", "owner"): return jsonify({"error": "Invalid role"}), 400
    with closing(get_db()) as conn:
        rows = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings").fetchall()}
    if verify_pin(pin, rows.get(f"{role}_pin", "")):
        if role in ("admin", "owner") and rows.get("totp_enabled", "0") == "1":
            if not verify_totp_code(decrypt_field(rows.get("totp_secret", "")), otp):
                return jsonify({"error": "Enter 6-digit Authenticator 2FA code"}), 401
        LOGIN_ATTEMPTS.pop(ip, None)
        session.permanent = True
        session["role"], session["last_active"] = role, now
        return jsonify({"success": True})
    rec["fails"] += 1
    if rec["fails"] >= 4: rec["until"], rec["fails"] = now + 120, 0
    LOGIN_ATTEMPTS[ip] = rec
    return jsonify({"error": "Incorrect Password / PIN"}), 401

@app.route("/api/lock", methods=["POST"])
@require_csrf
def api_lock():
    csrf = session.get("csrf_token")
    session.clear()
    if csrf: session["csrf_token"] = csrf
    return jsonify({"success": True})

@app.route("/api/orders")
@require_role("counter", "admin", "owner")
def api_orders():
    with closing(get_db()) as conn:
        orders = conn.execute("SELECT id, order_code, table_num, total_amount, status, created_at, delivery_note, eta_minutes, phone, payment_method, jazzcash_tid, payment_status, geo_coords, is_vip, vip_notes FROM orders ORDER BY id DESC LIMIT 120").fetchall()
        oids = [o["id"] for o in orders]
        by_o = {oid: [] for oid in oids}
        if oids:
            for it in conn.execute(f"SELECT order_id, item_name as name, qty, unit_price as price FROM order_items WHERE order_id IN ({','.join('?'*len(oids))})", oids).fetchall():
                by_o[it["order_id"]].append(dict(it))
    return jsonify([_hydrate_order(o, by_o.get(o["id"], []), True) for o in orders])

@app.route("/api/orders/status", methods=["POST"])
@require_csrf
@require_role("counter", "admin", "owner")
def api_order_status():
    d = request.get_json(silent=True) or {}
    oid, st = d.get("order_id"), sanitize_text(d.get("status"), 20)
    with closing(get_db()) as conn:
        if st == "Completed": conn.execute("UPDATE orders SET status = ?, payment_status = 'VERIFIED' WHERE id = ?", (st, oid))
        else: conn.execute("UPDATE orders SET status = ? WHERE id = ?", (st, oid))
        conn.commit()
    bump_version()
    return jsonify({"success": True})

@app.route("/api/orders/verify_payment", methods=["POST"])
@require_csrf
@require_role("counter", "admin", "owner")
def api_verify_payment():
    d = request.get_json(silent=True) or {}
    oid, dec = d.get("order_id"), sanitize_text(d.get("decision"), 16).upper()
    with closing(get_db()) as conn:
        if dec == "VERIFIED": conn.execute("UPDATE orders SET payment_status = 'VERIFIED', status = CASE WHEN status = 'Pending' THEN 'Preparing' ELSE status END WHERE id = ?", (oid,))
        else: conn.execute("UPDATE orders SET payment_status = 'REJECTED', status = 'Cancelled' WHERE id = ?", (oid,))
        conn.commit()
    bump_version()
    return jsonify({"success": True})

@app.route("/api/webhook/jazzcash_sms", methods=["POST"])
def api_jazzcash_sms_webhook():
    token = request.headers.get("X-Webhook-Token") or request.args.get("token", "")
    data = request.get_json(silent=True) or request.form.to_dict() or {}
    sms_text = str(data.get("text") or data.get("message") or data.get("body") or "")
    with closing(get_db()) as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = 'sms_webhook_token'").fetchone()
        if not row or not hmac.compare_digest(row["value"], token): return jsonify({"error": "Invalid token"}), 401
        tm = re.search(r"(?:TID|Trx ID|ID)[:\s#]*([0-9]{8,14})", sms_text, re.I)
        am = re.search(r"Rs\.?\s*([0-9,]+)", sms_text, re.I)
        if not tm or not am: return jsonify({"ignored": True}), 200
        order = conn.execute("SELECT id, order_code, total_amount FROM orders WHERE tid_hash = ? AND status != 'Cancelled'", (blind_index(tm.group(1)),)).fetchone()
        if not order or int(am.group(1).replace(",", "")) < int(order["total_amount"]): return jsonify({"matched": False}), 200
        conn.execute("UPDATE orders SET payment_status = 'VERIFIED', status = CASE WHEN status = 'Pending' THEN 'Preparing' ELSE status END WHERE id = ?", (order["id"],))
        conn.commit()
    bump_version()
    return jsonify({"success": True, "verified_order": order["order_code"]})

@app.route("/api/orders/eta", methods=["POST"])
@require_csrf
@require_role("counter", "admin", "owner")
def api_order_eta():
    d = request.get_json(silent=True) or {}
    oid, eta = d.get("order_id"), int(d.get("eta_minutes", 0))
    with closing(get_db()) as conn:
        conn.execute("UPDATE orders SET eta_minutes = ?, status = CASE WHEN status = 'Pending' THEN 'Preparing' ELSE status END WHERE id = ?", (eta, oid))
        conn.commit()
    bump_version()
    return jsonify({"success": True})

@app.route("/api/orders/ban", methods=["POST"])
@require_csrf
@require_role("counter", "admin", "owner")
def api_ban_order_client():
    oid = (request.get_json(silent=True) or {}).get("order_id")
    with closing(get_db()) as conn:
        row = conn.execute("SELECT order_code, table_num, client_ip, device_id, hw_hash FROM orders WHERE id = ?", (oid,)).fetchone()
        if row:
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            rsn = f"Fake Order {row['order_code']} (Table #{row['table_num']})"
            for pfx, val in [("IP", row["client_ip"]), ("DEV", row["device_id"]), ("HW", row["hw_hash"])]:
                if val: conn.execute("INSERT OR REPLACE INTO banned_clients (client_id, reason, banned_at) VALUES (?, ?, ?)", (f"{pfx}:{val}", rsn, ts))
            conn.execute("UPDATE orders SET status = 'Cancelled', payment_status = 'REJECTED' WHERE id = ?", (oid,))
            conn.commit()
    invalidate_cache(bans=True)
    bump_version()
    return jsonify({"success": True})

@app.route("/api/admin/ledger")
@require_role("admin", "owner")
def api_admin_ledger():
    period = sanitize_text(request.args.get("period", "today"), 12).lower()
    today_str = datetime.now().strftime("%Y-%m-%d")
    dc = "AND substr(o.created_at, 1, 10) = ?" if period == "today" else ""
    ow = "WHERE substr(created_at, 1, 10) = ?" if period == "today" else ""
    ew = "WHERE expense_date = ?" if period == "today" else ""
    params = (today_str,) if period == "today" else ()
    with closing(get_db()) as conn:
        items = [dict(r) for r in conn.execute(f"SELECT m.id, m.name, m.category, m.price as currentPrice, m.stock_qty as stockQty, m.available, COALESCE(SUM(CASE WHEN o.status='Completed' {dc} THEN oi.qty ELSE 0 END),0) as qtySold, COALESCE(SUM(CASE WHEN o.status IN ('Pending','Preparing','Ready') {dc} THEN oi.qty ELSE 0 END),0) as qtyActive, COALESCE(SUM(CASE WHEN o.status='Completed' {dc} THEN oi.qty*oi.unit_price ELSE 0 END),0) as revenue FROM menu m LEFT JOIN order_items oi ON m.id=oi.menu_id LEFT JOIN orders o ON oi.order_id=o.id GROUP BY m.id ORDER BY qtySold DESC, m.name", params*3).fetchall()]
        totals = dict(conn.execute(f"SELECT COALESCE(SUM(CASE WHEN status='Completed' THEN total_amount ELSE 0 END),0) as totalRevenue, COALESCE(SUM(CASE WHEN status='Completed' AND payment_method='JAZZCASH' THEN total_amount ELSE 0 END),0) as jazzcashRevenue, COALESCE(SUM(CASE WHEN status='Completed' AND payment_method!='JAZZCASH' THEN total_amount ELSE 0 END),0) as cashRevenue, COALESCE(SUM(CASE WHEN status='Completed' THEN 1 ELSE 0 END),0) as completedOrders, COALESCE(SUM(CASE WHEN status='Cancelled' THEN 1 ELSE 0 END),0) as cancelledOrders FROM orders {ow}", params).fetchone())
        texp = int(conn.execute(f"SELECT COALESCE(SUM(amount),0) as e FROM daily_expenses {ew}", params).fetchone()["e"])
        totals.update({"totalExpenses": texp, "netProfit": int(totals["totalRevenue"]) - texp, "dateLabel": today_str if period == "today" else "All-Time"})
        exps = [dict(r) for r in conn.execute(f"SELECT id, expense_date, title, category, amount FROM daily_expenses {ew} ORDER BY id DESC LIMIT 40", params).fetchall()]
    return jsonify({"itemSales": items, "totals": totals, "expenses": exps})

@app.route("/api/admin/expenses", methods=["POST"])
@require_csrf
@require_role("admin", "owner")
def api_admin_expenses():
    d = request.get_json(silent=True) or {}
    with closing(get_db()) as conn:
        if d.get("action") == "delete":
            conn.execute("DELETE FROM daily_expenses WHERE id = ?", (int(d.get("id", 0)),))
        else:
            t, c, a = sanitize_text(d.get("title"), 60), sanitize_text(d.get("category", "Kitchen"), 32), int(d.get("amount", 0))
            if t and a > 0:
                conn.execute("INSERT INTO daily_expenses (expense_date, title, category, amount, created_at) VALUES (?, ?, ?, ?, ?)",
                             (datetime.now().strftime("%Y-%m-%d"), t, c, a, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
    return jsonify({"success": True})

@app.route("/api/admin/menu", methods=["POST"])
@require_csrf
@require_role("admin", "owner")
def api_admin_menu():
    d = request.get_json(silent=True) or {}
    act = d.get("action")
    with closing(get_db()) as conn:
        if act == "add":
            conn.execute("INSERT INTO menu (name, category, desc, price, available, stock_qty) VALUES (?, ?, 'Freshly prepared', ?, 1, -1)",
                         (sanitize_text(d.get("name"), 60), sanitize_text(d.get("category"), 40), int(d.get("price", 0))))
        elif act == "price": conn.execute("UPDATE menu SET price = ? WHERE id = ?", (int(d.get("price", 0)), int(d.get("id", 0))))
        elif act == "stock": conn.execute("UPDATE menu SET available = ? WHERE id = ?", (1 if d.get("available") else 0, int(d.get("id", 0))))
        elif act == "stock_qty":
            rq = str(d.get("stock_qty", "")).strip()
            q = -1 if rq == "" else max(0, int(rq))
            conn.execute("UPDATE menu SET stock_qty = ?, available = ? WHERE id = ?", (q, 0 if q == 0 else 1, int(d.get("id", 0))))
        elif act == "delete": conn.execute("DELETE FROM menu WHERE id = ?", (int(d.get("id", 0)),))
        conn.commit()
    invalidate_cache()
    bump_version()
    return jsonify({"success": True})

@app.route("/api/admin/export_csv")
@require_role("admin", "owner")
def api_export_csv():
    with closing(get_db()) as conn:
        orders = conn.execute("SELECT * FROM orders ORDER BY id DESC").fetchall()
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["Order Code", "Date", "Location", "Payment", "JazzCash TID", "Total (Rs.)", "Status"])
        for o in orders:
            loc = "Girls Hostel" if o["table_num"] == HOSTEL_TABLE else f"Table #{o['table_num']}"
            w.writerow([o["order_code"], o["created_at"], loc, o["payment_method"], decrypt_field(o["jazzcash_tid"] or ""), o["total_amount"], o["status"]])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment;filename=dhaba_ledger.csv"})

@app.route("/api/owner/qr_tokens")
@require_role("owner")
def api_owner_qr_tokens():
    _, s, _ = get_cached_state()
    base = request.host_url.rstrip("/")
    toks = [{"table": t, "label": f"Table #{t}", "sig": generate_table_sig(t), "url": f"{base}/?table={t}&sig={generate_table_sig(t)}"} for t in range(1, s["tableCount"]+1)]
    toks.append({"table": HOSTEL_TABLE, "label": "Girls Hostel Delivery", "sig": generate_table_sig(HOSTEL_TABLE), "url": f"{base}/?table={HOSTEL_TABLE}&sig={generate_table_sig(HOSTEL_TABLE)}"})
    return jsonify(toks)

@app.route("/api/owner/totp_info")
@require_role("owner")
def api_owner_totp_info():
    with closing(get_db()) as conn:
        rows = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings WHERE key IN ('totp_enabled','totp_secret')").fetchall()}
    return jsonify({"enabled": rows.get("totp_enabled", "0") == "1", "secret": decrypt_field(rows.get("totp_secret", ""))})

@app.route("/api/owner/webhook_info")
@require_role("owner")
def api_owner_webhook_info():
    with closing(get_db()) as conn:
        r = conn.execute("SELECT value FROM settings WHERE key = 'sms_webhook_token'").fetchone()
    return jsonify({"url": f"{request.host_url.rstrip('/')}/api/webhook/jazzcash_sms?token={r['value'] if r else ''}"})

@app.route("/api/owner/settings", methods=["POST"])
@require_csrf
@require_role("owner")
def api_owner_settings():
    d = request.get_json(silent=True) or {}
    with closing(get_db()) as conn:
        for f, k in [("dhabaName", "dhaba_name"), ("campusName", "campus_name"), ("lanBackupUrl", "lan_backup_url")]:
            if f in d: conn.execute("UPDATE settings SET value = ? WHERE key = ?", (sanitize_text(d[f], 80), k))
        if "jazzcashNumber" in d: conn.execute("UPDATE settings SET value = ? WHERE key = 'jazzcash_number'", (encrypt_field(sanitize_text(d["jazzcashNumber"], 25)),))
        if "jazzcashTitle" in d: conn.execute("UPDATE settings SET value = ? WHERE key = 'jazzcash_title'", (encrypt_field(sanitize_text(d["jazzcashTitle"], 45)),))
        if "isOpen" in d: conn.execute("UPDATE settings SET value = ? WHERE key = 'is_open'", ("1" if d["isOpen"] else "0",))
        if "geofenceEnabled" in d: conn.execute("UPDATE settings SET value = ? WHERE key = 'geofence_enabled'", ("1" if d["geofenceEnabled"] else "0",))
        if "hostelPrepayOnly" in d: conn.execute("UPDATE settings SET value = ? WHERE key = 'hostel_prepay_only'", ("1" if d["hostelPrepayOnly"] else "0",))
        if "totpEnabled" in d: conn.execute("UPDATE settings SET value = ? WHERE key = 'totp_enabled'", ("1" if d["totpEnabled"] else "0",))
        if d.get("rotateTotp"): conn.execute("UPDATE settings SET value = ? WHERE key = 'totp_secret'", (encrypt_field(generate_totp_secret()),))
        if "tableCount" in d: conn.execute("UPDATE settings SET value = ? WHERE key = 'table_count'", (str(max(1, min(60, int(d["tableCount"])))),))
        if "campusLat" in d: conn.execute("UPDATE settings SET value = ? WHERE key = 'campus_lat'", (str(float(d["campusLat"])),))
        if "campusLon" in d: conn.execute("UPDATE settings SET value = ? WHERE key = 'campus_lon'", (str(float(d["campusLon"])),))
        if "campusRadiusM" in d: conn.execute("UPDATE settings SET value = ? WHERE key = 'campus_radius_m'", (str(int(d["campusRadiusM"])),))
        for rk, sk in [("counterPin", "counter_pin"), ("adminPin", "admin_pin"), ("ownerPin", "owner_pin"), ("facultyKey", "faculty_key")]:
            if rk in d and len(str(d[rk]).strip()) >= 4:
                conn.execute("UPDATE settings SET value = ? WHERE key = ?", (hash_pin(sanitize_text(d[rk], 32)), sk))
        conn.commit()
    invalidate_cache()
    bump_version()
    return jsonify({"success": True})

@app.route("/api/owner/security_feed")
@require_role("owner")
def api_owner_security_feed():
    with closing(get_db()) as conn:
        bans = [dict(r) for r in conn.execute("SELECT client_id, reason, banned_at FROM banned_clients ORDER BY banned_at DESC").fetchall()]
        logs = [dict(r) for r in conn.execute("SELECT created_at, table_num, client_ip, device_id, reason, chain_hash FROM security_logs ORDER BY id DESC LIMIT 30").fetchall()]
    return jsonify({"bans": bans, "logs": logs})

@app.route("/api/owner/unban_all", methods=["POST"])
@require_csrf
@require_role("owner")
def api_owner_unban_all():
    with closing(get_db()) as conn:
        conn.execute("DELETE FROM banned_clients")
        conn.commit()
    invalidate_cache(bans=True)
    return jsonify({"success": True})

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, threaded=True, debug=False)
