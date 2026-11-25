import os
import csv
import io
import json
import hmac
import hashlib
import sqlite3
import secrets
import time
import threading
from datetime import datetime
from flask import Flask, render_template, request, jsonify, session, Response, stream_with_context

app = Flask(__name__)
import socket
app.secret_key = os.environ.get("DHABA_SECRET_KEY", "konta_brothers_dhaba_master_flask_key_2026")
QR_SECRET = os.environ.get("DHABA_QR_SECRET", "konta_brothers_permanent_qr_hmac_seed_2026").encode()

def get_lan_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

COUNTER_PIN = os.environ.get("DHABA_COUNTER_PIN", "849201")
ADMIN_PIN = os.environ.get("DHABA_ADMIN_PIN", "739154")
OWNER_PIN = os.environ.get("DHABA_OWNER_PIN", "96482715")
DB_NAME = os.environ.get("DHABA_DB_PATH", "dhaba.db")

# High-speed in-memory caches & event version counter (thread-safe)
CACHE_LOCK = threading.Lock()
MENU_CACHE = None
SETTINGS_CACHE = None
EVENT_VERSION = 1  # Incremented on every order/menu change for instant SSE push

ORDER_COOLDOWN = {}
COOLDOWN_SECONDS = 20


def bump_version():
    global EVENT_VERSION
    with CACHE_LOCK:
        EVENT_VERSION += 1


def invalidate_cache():
    global MENU_CACHE, SETTINGS_CACHE
    with CACHE_LOCK:
        MENU_CACHE = None
        SETTINGS_CACHE = None


# --- SECURITY HELPERS ---
def generate_table_sig(table_num: int) -> str:
    return hmac.new(QR_SECRET, f"TABLE-{table_num}".encode(), hashlib.sha256).hexdigest()[:12]



def sign_hostel():
    return sign_table(99)

def verify_table_sig(table_num: int, sig: str) -> bool:
    expected = generate_table_sig(table_num)
    return hmac.compare_digest(expected, sig or "")


# --- HIGH-CONCURRENCY DATABASE SETUP ---
def get_db():
    conn = sqlite3.connect(DB_NAME, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA cache_size=-32000;")  # 32MB RAM page cache
    conn.execute("PRAGMA temp_store=MEMORY;")
    return conn


def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    c.execute("""
        CREATE TABLE IF NOT EXISTS menu (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            desc TEXT DEFAULT '',
            price INTEGER NOT NULL,
            available INTEGER DEFAULT 1
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_code TEXT NOT NULL,
            table_num INTEGER NOT NULL,
            total_amount INTEGER NOT NULL,
            status TEXT DEFAULT 'Pending',
            created_at TEXT NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS order_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_id INTEGER NOT NULL,
            menu_id INTEGER NOT NULL,
            item_name TEXT NOT NULL,
            qty INTEGER NOT NULL,
            unit_price INTEGER NOT NULL,
            FOREIGN KEY(order_id) REFERENCES orders(id)
        )
    """)
    # Indexes for instant lookups under 1000+ concurrent users
    c.execute("CREATE INDEX IF NOT EXISTS idx_orders_table ON orders(table_num, id DESC)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status, id DESC)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_order_items_oid ON order_items(order_id)")

    defaults = {
        "dhaba_name": "Dhaba 1 FAST NUCES CFD",
        "is_open": "1",
        "table_count": "12",
        "admin_pin": ADMIN_PIN,
        "owner_pin": OWNER_PIN
    }
    for k, v in defaults.items():
        c.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))

    c.execute("SELECT COUNT(*) FROM menu")
    if c.fetchone()[0] == 0:
        sample_menu = [
            ("Doodh Patti Chai", "Chai & Beverages", "Rich creamy cardamom milk tea boiled to perfection", 80, 1),
            ("Karak Chai", "Chai & Beverages", "Strong aromatic kadak pati chai for late-night study", 90, 1),
            ("Aloo Paratha", "Paratha & Nashta", "Crispy tawa paratha stuffed with spiced mashed potatoes", 120, 1),
            ("Anda Paratha", "Paratha & Nashta", "Flaky golden paratha served with fried/omelette egg", 140, 1),
            ("Chicken Cheese Paratha", "Paratha & Nashta", "Loaded BBQ chicken & melted mozzarella cheese paratha", 250, 1),
            ("Samosa Chaat", "Snacks & Fast Food", "Crushed crispy samosas topped with chana, yogurt & tamarind", 150, 1),
            ("Loaded Fries", "Snacks & Fast Food", "Masala fries drenched in garlic mayo & sauces", 220, 1),
            ("Zinger Burger", "Snacks & Fast Food", "Crunchy spicy chicken fillet with iceberg & signature sauce", 320, 1),
            ("Chicken Biryani", "Desi Meals", "Fragrant Karachi-style spiced chicken biryani with raita", 280, 1),
            ("Cold Drink", "Chai & Beverages", "Chilled 345ml soft drink bottle", 100, 1),
        ]
        c.executemany("INSERT INTO menu (name, category, desc, price, available) VALUES (?, ?, ?, ?, ?)", sample_menu)

    conn.commit()
    conn.close()


def get_cached_menu_and_settings():
    global MENU_CACHE, SETTINGS_CACHE
    with CACHE_LOCK:
        if MENU_CACHE is not None and SETTINGS_CACHE is not None:
            return MENU_CACHE, SETTINGS_CACHE

    conn = get_db()
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    s = {r["key"]: r["value"] for r in rows}
    settings = {
        "dhabaName": s.get("dhaba_name", "Dhaba 1 FAST NUCES CFD"),
        "isOpen": s.get("is_open", "1") == "1",
        "tableCount": int(s.get("table_count", "12")),
    }
    menu = [dict(r) for r in conn.execute("SELECT * FROM menu ORDER BY category, name").fetchall()]
    conn.close()

    with CACHE_LOCK:
        MENU_CACHE = menu
        SETTINGS_CACHE = settings
    return menu, settings


# ================= MAIN SPA SHELL =================
@app.route("/")
def index():
    raw_table = request.args.get("table", default=None)
    sig = request.args.get("sig", default="").strip()
    _, settings = get_cached_menu_and_settings()
    max_tables = settings["tableCount"]

    qr_error = ""
    valid_qr = False
    table = 1

    if raw_table is None and not sig:
        # Direct visit without QR -> default to Table 1 test session
        table = 1
        sig = generate_table_sig(1)
        valid_qr = True
    else:
        try:
            table = int(raw_table)
        except (TypeError, ValueError):
            qr_error = f"Malformed Table Number in QR URL ('{raw_table}')."
            table = 0

        if not qr_error:
            if table < 1 or table > max_tables:
                qr_error = f"Table #{table} does not exist (Configured tables: 1 to {max_tables})."
            elif not sig:
                qr_error = f"Missing security signature (?sig=...) for Table #{table}. Please scan an updated QR card from Owner Panel."
            elif not verify_table_sig(table, sig):
                qr_error = f"Signature mismatch for Table #{table}. This QR code was generated with an old server key—re-print from Owner & QR."
            else:
                valid_qr = True

    return render_template(
        "index.html",
        table=table,
        sig=sig,
        valid_qr=valid_qr,
        qr_error=qr_error,
        lan_ip=get_lan_ip()
    )


# ================= REAL-TIME SSE STREAM (ZERO POLLING OVERHEAD) =================
@app.route("/api/stream")
def api_stream():
    def event_stream():
        last_sent = -1
        while True:
            current = EVENT_VERSION
            if current != last_sent:
                last_sent = current
                yield f"data: {json.dumps({'v': current})}\n\n"
            else:
                yield ": keepalive\n\n"
            time.sleep(0.8)

    return Response(
        stream_with_context(event_stream()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    )


# ================= PUBLIC / STUDENT API =================
@app.route("/api/bootstrap")
def api_bootstrap():
    table = request.args.get("table", default=1, type=int)
    menu, settings = get_cached_menu_and_settings()

    conn = get_db()
    orders_rows = conn.execute(
        "SELECT * FROM orders WHERE table_num = ? ORDER BY id DESC LIMIT 5", (table,)
    ).fetchall()
    table_orders = []
    for o in orders_rows:
        items = [dict(i) for i in conn.execute(
            "SELECT item_name as name, qty, unit_price as price FROM order_items WHERE order_id = ?", (o["id"],)
        ).fetchall()]
        d = dict(o)
        d["items"] = items
        table_orders.append(d)
    conn.close()

    return jsonify({
        "settings": settings,
        "menu": menu,
        "tableOrders": table_orders,
        "roles": {
            "counter": session.get("role") in ("counter", "admin", "owner"),
            "admin": session.get("role") in ("admin", "owner"),
            "owner": session.get("role") == "owner"
        }
    })


@app.route("/api/place_order", methods=["POST"])
def api_place_order():
    data = request.get_json(silent=True) or {}
    table = data.get("table")
    sig = data.get("sig")
    cart = data.get("items", [])

    if not isinstance(table, int) or not verify_table_sig(table, sig):
        return jsonify({"error": "Invalid or tampered Table QR signature."}), 403

    # Rate limiter with periodic cleanup so memory stays flat even with 10,000+ IPs
    client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    now = time.time()
    if len(ORDER_COOLDOWN) > 5000:
        ORDER_COOLDOWN.clear()
    if client_ip in ORDER_COOLDOWN and (now - ORDER_COOLDOWN[client_ip]) < COOLDOWN_SECONDS:
        wait = int(COOLDOWN_SECONDS - (now - ORDER_COOLDOWN[client_ip]))
        return jsonify({"error": f"Cooldown active: wait {wait}s before ordering again."}), 429

    menu, settings = get_cached_menu_and_settings()
    if not settings["isOpen"]:
        return jsonify({"error": "Dhaba ordering is currently paused."}), 400

    if not isinstance(cart, list) or len(cart) == 0 or len(cart) > 25:
        return jsonify({"error": "Cart is empty or invalid."}), 400

    menu_map = {m["id"]: m for m in menu if m["available"]}
    validated_items = []
    grand_total = 0

    for entry in cart:
        item_id = entry.get("id")
        qty = entry.get("qty")
        if not isinstance(item_id, int) or not isinstance(qty, int) or qty < 1 or qty > 20:
            return jsonify({"error": "Invalid item quantity."}), 400
        item = menu_map.get(item_id)
        if not item:
            return jsonify({"error": "One or more selected items are sold out."}), 400
        grand_total += item["price"] * qty
        validated_items.append((item["id"], item["name"], qty, item["price"]))

    conn = get_db()
    c = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute(
        "INSERT INTO orders (order_code, table_num, total_amount, status, created_at) VALUES ('TMP', ?, ?, 'Pending', ?)",
        (table, grand_total, timestamp)
    )
    order_id = c.lastrowid
    order_code = f"DHB-{1000 + order_id}"
    c.execute("UPDATE orders SET order_code = ? WHERE id = ?", (order_code, order_id))

    c.executemany(
        "INSERT INTO order_items (order_id, menu_id, item_name, qty, unit_price) VALUES (?, ?, ?, ?, ?)",
        [(order_id, m_id, m_name, qty, u_price) for m_id, m_name, qty, u_price in validated_items]
    )
    conn.commit()
    conn.close()

    ORDER_COOLDOWN[client_ip] = now
    bump_version()
    return jsonify({"success": True, "orderCode": order_code, "total": grand_total})


# ================= AUTHENTICATION API =================
@app.route("/api/unlock", methods=["POST"])
def api_unlock():
    data = request.get_json(silent=True) or {}
    role = data.get("role")
    pin = str(data.get("pin", "")).strip()

    conn = get_db()
    rows = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings").fetchall()}
    conn.close()

    if role == "counter" and hmac.compare_digest(pin, COUNTER_PIN):
        session["role"] = "counter"
        return jsonify({"success": True})
    if role == "admin" and hmac.compare_digest(pin, rows.get("admin_pin", ADMIN_PIN)):
        session["role"] = "admin"
        return jsonify({"success": True})
    if role == "owner" and hmac.compare_digest(pin, rows.get("owner_pin", OWNER_PIN)):
        session["role"] = "owner"
        return jsonify({"success": True})

    return jsonify({"error": "Incorrect PIN"}), 401


@app.route("/api/lock", methods=["POST"])
def api_lock():
    session.clear()
    return jsonify({"success": True})


# ================= COUNTER & ADMIN API =================
@app.route("/api/orders")
def api_orders():
    if session.get("role") not in ("counter", "admin", "owner"):
        return jsonify({"error": "Unauthorized"}), 401

    conn = get_db()
    orders = conn.execute("SELECT * FROM orders ORDER BY id DESC LIMIT 150").fetchall()
    order_ids = [o["id"] for o in orders]
    items_by_order = {oid: [] for oid in order_ids}
    if order_ids:
        placeholders = ",".join("?" * len(order_ids))
        all_items = conn.execute(
            f"SELECT order_id, item_name as name, qty, unit_price as price FROM order_items WHERE order_id IN ({placeholders})",
            order_ids
        ).fetchall()
        for it in all_items:
            items_by_order[it["order_id"]].append(dict(it))
    conn.close()

    result = []
    for o in orders:
        d = dict(o)
        d["items"] = items_by_order.get(o["id"], [])
        result.append(d)
    return jsonify(result)


@app.route("/api/orders/status", methods=["POST"])
def api_order_status():
    if session.get("role") not in ("counter", "admin", "owner"):
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    order_id = data.get("order_id")
    status = data.get("status")
    if status not in ("Pending", "Preparing", "Ready", "Completed", "Cancelled"):
        return jsonify({"error": "Invalid status"}), 400

    conn = get_db()
    conn.execute("UPDATE orders SET status = ? WHERE id = ?", (status, order_id))
    conn.commit()
    conn.close()
    bump_version()
    return jsonify({"success": True})


@app.route("/api/admin/ledger")
def api_admin_ledger():
    if session.get("role") not in ("admin", "owner"):
        return jsonify({"error": "Unauthorized"}), 401

    conn = get_db()
    item_sales = [dict(r) for r in conn.execute("""
        SELECT m.name, m.category, m.price as currentPrice,
               COALESCE(SUM(CASE WHEN o.status = 'Completed' THEN oi.qty ELSE 0 END), 0) as qtySold,
               COALESCE(SUM(CASE WHEN o.status = 'Completed' THEN oi.qty * oi.unit_price ELSE 0 END), 0) as revenue
        FROM menu m
        LEFT JOIN order_items oi ON m.id = oi.menu_id
        LEFT JOIN orders o ON oi.order_id = o.id
        GROUP BY m.id
        ORDER BY qtySold DESC, m.name ASC
    """).fetchall()]

    totals = dict(conn.execute("""
        SELECT
            COALESCE(SUM(CASE WHEN status = 'Completed' THEN total_amount ELSE 0 END), 0) as totalRevenue,
            COALESCE(SUM(CASE WHEN status = 'Completed' THEN 1 ELSE 0 END), 0) as completedOrders,
            COALESCE(SUM(CASE WHEN status = 'Cancelled' THEN 1 ELSE 0 END), 0) as cancelledOrders
        FROM orders
    """).fetchone())
    conn.close()
    return jsonify({"itemSales": item_sales, "totals": totals})


@app.route("/api/admin/menu", methods=["POST"])
def api_admin_menu():
    if session.get("role") not in ("admin", "owner"):
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    action = data.get("action")
    conn = get_db()

    if action == "add":
        name = str(data.get("name", "")).strip()[:60]
        category = str(data.get("category", "")).strip()[:40]
        price = int(data.get("price", 0))
        if name and category and price > 0:
            conn.execute("INSERT INTO menu (name, category, desc, price, available) VALUES (?, ?, 'Freshly prepared at the dhaba', ?, 1)", (name, category, price))
    elif action == "price":
        item_id = int(data.get("id", 0))
        price = int(data.get("price", 0))
        if item_id and price > 0:
            conn.execute("UPDATE menu SET price = ? WHERE id = ?", (price, item_id))
    elif action == "stock":
        item_id = int(data.get("id", 0))
        avail = 1 if data.get("available") else 0
        conn.execute("UPDATE menu SET available = ? WHERE id = ?", (avail, item_id))
    elif action == "delete":
        item_id = int(data.get("id", 0))
        conn.execute("DELETE FROM menu WHERE id = ?", (item_id,))

    conn.commit()
    conn.close()
    invalidate_cache()
    bump_version()
    return jsonify({"success": True})


@app.route("/api/admin/export_csv")
def api_export_csv():
    if session.get("role") not in ("admin", "owner"):
        return "Unauthorized", 401

    conn = get_db()
    orders = conn.execute("SELECT * FROM orders ORDER BY id DESC").fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Software Developed by Konta Brothers - Transparent Dhaba Ledger"])
    writer.writerow(["Order Code", "Date & Time", "Table #", "Items", "Total (Rs.)", "Status"])
    for o in orders:
        items = conn.execute("SELECT item_name, qty FROM order_items WHERE order_id = ?", (o["id"],)).fetchall()
        items_str = " | ".join([f"{i['qty']}x {i['item_name']}" for i in items])
        writer.writerow([o["order_code"], o["created_at"], o["table_num"], items_str, o["total_amount"], o["status"]])
    conn.close()

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=dhaba_transparent_ledger.csv"}
    )


# ================= OWNER MASTER API =================
@app.route("/api/owner/qr_tokens")
def api_owner_qr_tokens():
    if session.get("role") != "owner":
        return jsonify({"error": "Unauthorized"}), 401

    _, settings = get_cached_menu_and_settings()
    host = request.host
    if "127.0.0.1" in host or "localhost" in host:
        port = host.split(":")[1] if ":" in host else "5000"
        base = f"http://{get_lan_ip()}:{port}"
    else:
        base = request.host_url.rstrip("/")
    tokens = []
    for t in range(1, settings["tableCount"] + 1):
        sig = generate_table_sig(t)
        tokens.append({"table": t, "sig": sig, "url": f"{base}/?table={t}&sig={sig}"})
    return jsonify(tokens)


@app.route("/api/owner/settings", methods=["POST"])
def api_owner_settings():
    if session.get("role") != "owner":
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    conn = get_db()
    if "dhabaName" in data:
        conn.execute("UPDATE settings SET value = ? WHERE key = 'dhaba_name'", (str(data["dhabaName"]).strip()[:40],))
    if "isOpen" in data:
        conn.execute("UPDATE settings SET value = ? WHERE key = 'is_open'", ("1" if data["isOpen"] else "0",))
    if "adminPin" in data and str(data["adminPin"]).strip():
        conn.execute("UPDATE settings SET value = ? WHERE key = 'admin_pin'", (str(data["adminPin"]).strip()[:8],))
    if "tableCount" in data:
        tc = max(1, min(50, int(data["tableCount"])))
        conn.execute("UPDATE settings SET value = ? WHERE key = 'table_count'", (str(tc),))
    conn.commit()
    conn.close()
    invalidate_cache()
    bump_version()
    return jsonify({"success": True})



@app.route("/api/owner/security_feed", methods=["GET"])
def owner_security_feed():
    if session.get("role") != "owner":
        return jsonify({"error": "Unauthorized"}), 401
    with get_db() as conn:
        bans = [dict(r) for r in conn.execute("SELECT client_id, reason FROM banned_clients").fetchall()]
        logs = [dict(r) for r in conn.execute("SELECT created_at, table_num, client_ip, device_id, reason FROM security_logs ORDER BY id DESC LIMIT 25").fetchall()]
    return jsonify({"bans": bans, "logs": logs})

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, threaded=True, debug=False)
