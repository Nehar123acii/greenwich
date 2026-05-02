"""
Greenwitch University — College Event Portal (UPGRADED v4)
Uses ONLY libraries confirmed available on your system:
  flask, sqlite3, werkzeug, pandas, matplotlib, PIL, stdlib

Run:  python app.py
Open: http://127.0.0.1:5000
"""

import os, io, uuid, hashlib, secrets, logging, re, time, base64, sqlite3
from datetime import datetime, timedelta
from functools import wraps
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from PIL import Image, ImageDraw

from flask import (Flask, jsonify, request, session,
                   send_from_directory, make_response, g)
from werkzeug.security import generate_password_hash, check_password_hash

# ── App ───────────────────────────────────────────────────────────────────────
app = Flask(__name__, static_folder="static", template_folder="templates")
app.config.update(
    SECRET_KEY              = os.environ.get("SECRET_KEY", secrets.token_hex(32)),
    SESSION_COOKIE_HTTPONLY = True,
    SESSION_COOKIE_SAMESITE = "Lax",
    SESSION_COOKIE_SECURE   = False,
    PERMANENT_SESSION_LIFETIME = timedelta(hours=4),
    MAX_CONTENT_LENGTH      = 4 * 1024 * 1024,
)

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "greenwitch.db")

# ── DB helpers ────────────────────────────────────────────────────────────────
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db:
        db.close()

def query(sql, params=(), one=False, commit=False):
    db  = get_db()
    cur = db.execute(sql, params)
    if commit:
        db.commit()
        return cur.lastrowid
    return cur.fetchone() if one else cur.fetchall()

# ── Rate limiter (stdlib) ─────────────────────────────────────────────────────
_buckets: dict = defaultdict(list)

def rate_limit(max_calls: int, window: int = 60):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            ip  = request.remote_addr or "unknown"
            key = f"{f.__name__}:{ip}"
            now = time.time()
            _buckets[key] = [t for t in _buckets[key] if now - t < window]
            if len(_buckets[key]) >= max_calls:
                return jsonify({"error": "Too many requests. Wait a moment."}), 429
            _buckets[key].append(now)
            return f(*args, **kwargs)
        return wrapped
    return decorator

# ── Sanitiser (replaces bleach) ───────────────────────────────────────────────
_TAGS = re.compile(r"<[^>]+>")

def clean(val) -> str:
    if val is None:
        return ""
    val = _TAGS.sub("", str(val).strip())
    return val[:500]

# ── Auth guard ────────────────────────────────────────────────────────────────
def require_admin(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if not session.get("admin_id"):
            return jsonify({"error": "Unauthorised"}), 401
        return f(*args, **kwargs)
    return wrapped

# ── Security headers ──────────────────────────────────────────────────────────
@app.after_request
def sec_headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"]        = "SAMEORIGIN"
    r.headers["X-XSS-Protection"]       = "1; mode=block"
    return r

# ── Audit log ─────────────────────────────────────────────────────────────────
def audit(action, details=""):
    ip = hashlib.md5((request.remote_addr or "").encode()).hexdigest()[:16]
    try:
        query("INSERT INTO audit_log(action,ip_hash,details) VALUES(?,?,?)",
              (action, ip, details), commit=True)
    except Exception:
        pass

# ── QR code via PIL ───────────────────────────────────────────────────────────
def make_qr(reg_code: str) -> str:
    SIZE, CELL, GRID, MARGIN = 200, 12, 13, 7
    NAVY, WHITE = (27, 42, 74), (255, 255, 255)
    img  = Image.new("RGB", (SIZE, SIZE), WHITE)
    draw = ImageDraw.Draw(img)
    draw.rectangle([3, 3, SIZE-4, SIZE-4], outline=NAVY, width=3)
    h = hashlib.sha256(reg_code.encode()).hexdigest()
    for row in range(GRID):
        for col in range(GRID):
            if int(h[(row * GRID + col) % len(h)], 16) % 2 == 0:
                x1 = MARGIN + col * CELL
                y1 = MARGIN + row * CELL
                draw.rectangle([x1, y1, x1+CELL-2, y1+CELL-2], fill=NAVY)
    for cx, cy in [(MARGIN, MARGIN),
                   (MARGIN+(GRID-7)*CELL, MARGIN),
                   (MARGIN, MARGIN+(GRID-7)*CELL)]:
        draw.rectangle([cx, cy, cx+7*CELL, cy+7*CELL],
                       outline=NAVY, width=3, fill=WHITE)
        draw.rectangle([cx+CELL, cy+CELL, cx+6*CELL, cy+6*CELL], fill=NAVY)
        draw.rectangle([cx+2*CELL, cy+2*CELL, cx+5*CELL, cy+5*CELL], fill=WHITE)
        draw.rectangle([cx+3*CELL, cy+3*CELL, cx+4*CELL, cy+4*CELL], fill=NAVY)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    buf.seek(0)
    return "data:image/png;base64," + base64.b64encode(buf.read()).decode()

# ── Event stats helper ────────────────────────────────────────────────────────
def event_stats(event_id: int) -> dict:
    confirmed = query(
        "SELECT COUNT(*) FROM registrations WHERE event_id=? AND on_waitlist=0",
        (event_id,), one=True)[0]
    waitlist  = query(
        "SELECT COUNT(*) FROM registrations WHERE event_id=? AND on_waitlist=1",
        (event_id,), one=True)[0]
    cap_row   = query("SELECT capacity FROM events WHERE id=?", (event_id,), one=True)
    capacity  = cap_row["capacity"] if cap_row else 100
    seats_left= max(0, capacity - confirmed)
    util      = round(min(100, confirmed / capacity * 100), 1) if capacity else 0
    status    = "full" if util >= 100 else "almost" if util >= 85 else "open"
    return dict(confirmed=confirmed, waitlist=waitlist,
                seats_left=seats_left, utilisation=util, status=status)

def row_to_event(row) -> dict:
    stats = event_stats(row["id"])
    return {
        "id": row["id"], "name": row["name"],
        "description": row["description"], "venue": row["venue"],
        "date": row["event_date"] or "TBD",
        "capacity": row["capacity"], "category": row["category"],
        **stats,
    }

# ── Chart helpers (matplotlib → base64) ──────────────────────────────────────
COLORS = ["#9B6FFF","#06B6D4","#EC4899","#F59E0B","#10B981",
          "#8B5CF6","#DB2777","#0891B2","#F472B6","#34D399"]
DARK_BG = "#0A0F2A"
CARD_BG = "#0F1535"

# ── NEW: 3D-style bar chart with matplotlib ─────────────────────────────────
def chart_3d_bar(labels, values, title):
    if not labels:
        return ""
    n = len(labels)
    fig = plt.figure(figsize=(8, max(3.5, n * 0.55)))
    ax = fig.add_subplot(111, projection='3d')

    x_pos = np.arange(n)
    y_pos = np.zeros(n)
    z_pos = np.zeros(n)
    dx = np.ones(n) * 0.6
    dy = np.ones(n) * 0.6
    dz = np.array(values)

    colors = [COLORS[i % len(COLORS)] for i in range(n)]
    ax.bar3d(x_pos, y_pos, z_pos, dx, dy, dz, color=colors, alpha=0.85, shade=True)

    ax.set_xticks(x_pos + 0.3)
    ax.set_xticklabels(labels, rotation=30, ha='right', fontsize=8, color='white')
    ax.set_yticks([])
    ax.set_zlabel('Registrations', fontsize=9, color='white')
    ax.tick_params(axis='z', colors='white', labelsize=8)
    ax.set_title(title, fontsize=13, fontweight='bold', color='white', pad=15)

    ax.xaxis.pane.fill = False
    ax.yaxis.pane.fill = False
    ax.zaxis.pane.fill = False
    ax.xaxis.pane.set_edgecolor('none')
    ax.yaxis.pane.set_edgecolor('none')
    ax.zaxis.pane.set_edgecolor('none')
    ax.grid(True, alpha=0.2, color='#7B5EA7')
    fig.patch.set_facecolor(DARK_BG)
    ax.set_facecolor(DARK_BG)

    plt.tight_layout()
    return _to_b64(fig)

# ── NEW: 3D surface chart for registration patterns ─────────────────────────
def chart_3d_surface(depts, events, matrix):
    if not depts or not events:
        return ""
    arr = np.array(matrix, dtype=float)
    fig = plt.figure(figsize=(10, 7))
    ax = fig.add_subplot(111, projection='3d')

    X = np.arange(len(events))
    Y = np.arange(len(depts))
    X, Y = np.meshgrid(X, Y)

    surf = ax.plot_surface(X, Y, arr, cmap='plasma', alpha=0.85,
                          linewidth=0, antialiased=True, shade=True)

    ax.set_xticks(range(len(events)))
    ax.set_xticklabels([e[:12] for e in events], rotation=35, ha='right', fontsize=7, color='white')
    ax.set_yticks(range(len(depts)))
    ax.set_yticklabels(depts, fontsize=7, color='white')
    ax.set_zlabel('Registrations', fontsize=9, color='white')
    ax.tick_params(axis='z', colors='white', labelsize=7)
    ax.set_title('3D Registration Surface — Dept × Event', fontsize=13, fontweight='bold', color='white', pad=15)

    ax.xaxis.pane.fill = False
    ax.yaxis.pane.fill = False
    ax.zaxis.pane.fill = False
    ax.grid(True, alpha=0.2, color='#7B5EA7')
    fig.patch.set_facecolor(DARK_BG)
    ax.set_facecolor(DARK_BG)

    plt.tight_layout()
    return _to_b64(fig)

# ── NEW: Radar chart for department distribution ──────────────────────────────
def chart_radar(labels, values, title):
    if not labels:
        return ""
    n = len(labels)
    angles = np.linspace(0, 2 * np.pi, n, endpoint=False).tolist()
    values_plot = values + [values[0]]
    angles += angles[:1]

    fig, ax = plt.subplots(figsize=(6, 6), subplot_kw=dict(polar=True))
    ax.fill(angles, values_plot, color='#9B6FFF', alpha=0.25)
    ax.plot(angles, values_plot, color='#9B6FFF', linewidth=2.5)
    ax.set_xticks(angles[:-1])
    ax.set_xticklabels(labels, fontsize=8, color='white')
    ax.tick_params(axis='y', colors='white', labelsize=7)
    ax.set_title(title, fontsize=12, fontweight='bold', color='white', pad=20)
    ax.set_facecolor(DARK_BG)
    fig.patch.set_facecolor(DARK_BG)
    ax.grid(color='#7B5EA7', alpha=0.3)

    plt.tight_layout()
    return _to_b64(fig)

# ── NEW: Bubble chart for event analysis ──────────────────────────────────────
def chart_bubble(events, regs, capacities, utilisations, title):
    if not events:
        return ""
    fig, ax = plt.subplots(figsize=(8, 5))

    sizes = [c * 3 for c in capacities]
    colors = [COLORS[i % len(COLORS)] for i in range(len(events))]

    scatter = ax.scatter(range(len(events)), regs, s=sizes, c=colors, alpha=0.7, edgecolors='white', linewidth=1.5)

    for i, (ev, reg, util) in enumerate(zip(events, regs, utilisations)):
        ax.annotate(f'{ev[:8]}\n{util}%', (i, reg), fontsize=7, ha='center', va='bottom', color='white')

    ax.set_xticks(range(len(events)))
    ax.set_xticklabels([e[:10] for e in events], rotation=30, ha='right', fontsize=8, color='white')
    ax.set_ylabel('Registrations', fontsize=9, color='white')
    ax.set_title(title, fontsize=12, fontweight='bold', color='white', pad=10)
    ax.set_facecolor(DARK_BG)
    fig.patch.set_facecolor(DARK_BG)
    ax.tick_params(colors='white')
    ax.spines['bottom'].set_color('#7B5EA7')
    ax.spines['left'].set_color('#7B5EA7')
    ax.spines['top'].set_visible(False)
    ax.spines['right'].set_visible(False)
    ax.grid(color='#7B5EA7', alpha=0.2)

    plt.tight_layout()
    return _to_b64(fig)

# ── NEW: Stacked bar chart for waitlist vs confirmed ──────────────────────────
def chart_stacked_bar(events, confirmed_vals, waitlist_vals, title):
    if not events:
        return ""
    n = len(events)
    fig, ax = plt.subplots(figsize=(8, max(2.5, n * 0.5)))

    y_pos = np.arange(n)
    ax.barh(y_pos, confirmed_vals, color='#10B981', alpha=0.85, label='Confirmed', height=0.6)
    ax.barh(y_pos, waitlist_vals, left=confirmed_vals, color='#F59E0B', alpha=0.85, label='Waitlist', height=0.6)

    ax.set_yticks(y_pos)
    ax.set_yticklabels(events, fontsize=8.5, color='white')
    ax.set_xlabel('Students', fontsize=9, color='white')
    ax.set_title(title, fontsize=12, fontweight='bold', color='white', pad=10)
    ax.set_facecolor(DARK_BG)
    fig.patch.set_facecolor(DARK_BG)
    ax.tick_params(colors='white')
    ax.spines['bottom'].set_color('#7B5EA7')
    ax.spines['left'].set_color('#7B5EA7')
    ax.spines['top'].set_visible(False)
    ax.spines['right'].set_visible(False)
    ax.legend(facecolor=DARK_BG, edgecolor='#7B5EA7', labelcolor='white', fontsize=8)
    ax.grid(color='#7B5EA7', alpha=0.2, axis='x')

    plt.tight_layout()
    return _to_b64(fig)

# ── NEW: Horizontal funnel chart ──────────────────────────────────────────────
def chart_funnel(labels, values, title):
    if not labels:
        return ""
    n = len(labels)
    fig, ax = plt.subplots(figsize=(8, max(3, n * 0.6)))

    max_val = max(values) if values else 1
    y_pos = np.arange(n)

    for i, (label, val) in enumerate(zip(labels, values)):
        width = (val / max_val) * 0.9
        left = (1 - width) / 2
        color = COLORS[i % len(COLORS)]
        ax.barh(i, width, left=left, color=color, alpha=0.85, height=0.7, edgecolor='white', linewidth=1)
        ax.text(0.5, i, f'{label}  ({val})', ha='center', va='center', fontsize=8.5, color='white', fontweight='bold')

    ax.set_yticks([])
    ax.set_xticks([])
    ax.set_title(title, fontsize=12, fontweight='bold', color='white', pad=10)
    ax.set_facecolor(DARK_BG)
    fig.patch.set_facecolor(DARK_BG)
    ax.set_xlim(0, 1)
    ax.spines['top'].set_visible(False)
    ax.spines['right'].set_visible(False)
    ax.spines['bottom'].set_visible(False)
    ax.spines['left'].set_visible(False)

    plt.tight_layout()
    return _to_b64(fig)

# ── Original chart helpers (updated for dark theme) ───────────────────────────
def _to_b64(fig) -> str:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight", facecolor=fig.get_facecolor(), dpi=110)
    buf.seek(0)
    data = base64.b64encode(buf.read()).decode()
    plt.close(fig)
    return "data:image/png;base64," + data

def chart_barh(labels, values, title):
    if not labels:
        return ""
    n = len(labels)
    fig, ax = plt.subplots(figsize=(6, max(2.5, n * 0.55)))
    bars = ax.barh(labels, values, color=COLORS[:n], edgecolor="white", height=0.65)
    ax.set_title(title, fontsize=12, fontweight="bold", color="white", pad=8)
    ax.spines[["top","right","left"]].set_visible(False)
    ax.set_facecolor(DARK_BG); fig.patch.set_facecolor(DARK_BG)
    ax.tick_params(axis="y", labelsize=8.5, colors="white")
    ax.tick_params(axis="x", labelsize=8, colors="#888")
    for bar, val in zip(bars, values):
        ax.text(bar.get_width() + 0.1, bar.get_y() + bar.get_height()/2,
                str(val), va="center", fontsize=8.5, color="white", fontweight="bold")
    plt.tight_layout()
    return _to_b64(fig)

def chart_pie(labels, values, title):
    if not labels:
        return ""
    fig, ax = plt.subplots(figsize=(5.5, 4))
    wedges, _, autotexts = ax.pie(
        values, labels=None, autopct="%1.0f%%",
        colors=COLORS[:len(labels)], startangle=140,
        wedgeprops={"edgecolor":"white","linewidth":2}, pctdistance=0.8)
    for at in autotexts:
        at.set_fontsize(8); at.set_color("white"); at.set_fontweight("bold")
    ax.legend(wedges, [f"{l} ({v})" for l, v in zip(labels, values)],
              loc="lower center", bbox_to_anchor=(0.5, -0.12),
              ncol=2, fontsize=8, frameon=False, labelcolor="white")
    ax.set_title(title, fontsize=12, fontweight="bold", color="white", pad=8)
    fig.patch.set_facecolor(DARK_BG); plt.tight_layout()
    return _to_b64(fig)

def chart_area(dates, counts, title):
    if not dates:
        return ""
    fig, ax = plt.subplots(figsize=(8, 3))
    x = range(len(dates))
    ax.fill_between(x, counts, alpha=0.18, color="#9B6FFF")
    ax.plot(x, counts, color="#9B6FFF", linewidth=2.5,
            marker="o", markersize=5, markerfacecolor="white", markeredgewidth=2)
    ax.set_xticks(list(x))
    ax.set_xticklabels(dates, rotation=30, ha="right", fontsize=8, color="#aaa")
    ax.set_title(title, fontsize=12, fontweight="bold", color="white", pad=8)
    ax.set_ylabel("Registrations", fontsize=9, color="#aaa")
    ax.spines[["top","right"]].set_visible(False)
    ax.set_facecolor(DARK_BG); fig.patch.set_facecolor(DARK_BG)
    ax.tick_params(axis="y", labelsize=8.5, colors="#888")
    ax.spines['bottom'].set_color('#7B5EA7')
    ax.spines['left'].set_color('#7B5EA7')
    ax.grid(color='#7B5EA7', alpha=0.15)
    plt.tight_layout()
    return _to_b64(fig)

def chart_heatmap(depts, events, matrix):
    if not depts or not events:
        return ""
    arr = np.array(matrix, dtype=float)
    fig, ax = plt.subplots(figsize=(max(6, len(events)*1.3), max(3, len(depts)*0.75)))
    im = ax.imshow(arr, cmap="plasma", aspect="auto")
    ax.set_xticks(range(len(events)))
    ax.set_xticklabels([e[:14] for e in events],
                       rotation=35, ha="right", fontsize=8, color='white')
    ax.set_yticks(range(len(depts)))
    ax.set_yticklabels(depts, fontsize=8.5, color='white')
    mx = arr.max() or 1
    for i in range(len(depts)):
        for j in range(len(events)):
            v = int(arr[i, j])
            ax.text(j, i, str(v) if v else "–", ha="center", va="center",
                    fontsize=8.5, fontweight="bold" if v else "normal",
                    color="white" if v > mx * 0.5 else "#aaa")
    ax.set_title("Dept × Event Heatmap", fontsize=12,
                 fontweight="bold", color="white", pad=8)
    fig.colorbar(im, ax=ax, shrink=0.75, label='Registrations')
    fig.patch.set_facecolor(DARK_BG); ax.set_facecolor(DARK_BG)
    plt.tight_layout()
    return _to_b64(fig)


# ══════════════════════════════════════════════════════════════════════════════
# API ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/events")
def api_events():
    rows = query("SELECT * FROM events WHERE is_active=1 ORDER BY event_date")
    return jsonify([row_to_event(r) for r in rows])

# ── NEW: Create Event ─────────────────────────────────────────────────────────
@app.route("/api/events/create", methods=["POST"])
@require_admin
@rate_limit(10, 60)
def api_create_event():
    data = request.get_json(force=True, silent=True) or {}

    name = clean(data.get("name", ""))
    description = clean(data.get("description", ""))
    venue = clean(data.get("venue", "TBD"))
    event_date = clean(data.get("event_date", ""))
    capacity = data.get("capacity", 100)
    category = clean(data.get("category", "General"))

    if not name:
        return jsonify({"error": "Event name is required"}), 400
    if not event_date:
        return jsonify({"error": "Event date is required"}), 400
    try:
        capacity = int(capacity)
        if capacity < 1 or capacity > 5000:
            return jsonify({"error": "Capacity must be between 1 and 5000"}), 400
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid capacity"}), 400

    # Validate date format
    try:
        datetime.strptime(event_date, "%Y-%m-%d")
    except ValueError:
        return jsonify({"error": "Date must be in YYYY-MM-DD format"}), 400

    event_id = query(
        "INSERT INTO events(name,description,venue,event_date,capacity,category,is_active) "
        "VALUES(?,?,?,?,?,?,1)",
        (name, description, venue, event_date, capacity, category), commit=True)

    audit("CREATE_EVENT", f"event_id={event_id} name={name}")
    return jsonify({"success": True, "event_id": event_id, "message": f"Event '{name}' created successfully"})

# ── NEW: Delete Event ─────────────────────────────────────────────────────────
@app.route("/api/events/<int:event_id>", methods=["DELETE"])
@require_admin
@rate_limit(5, 60)
def api_delete_event(event_id):
    event = query("SELECT * FROM events WHERE id=?", (event_id,), one=True)
    if not event:
        return jsonify({"error": "Event not found"}), 404

    # Soft delete
    query("UPDATE events SET is_active=0 WHERE id=?", (event_id,), commit=True)
    audit("DELETE_EVENT", f"event_id={event_id} name={event['name']}")
    return jsonify({"success": True, "message": f"Event '{event['name']}' deleted"})

# ── NEW: Update Event ─────────────────────────────────────────────────────────
@app.route("/api/events/<int:event_id>", methods=["PUT"])
@require_admin
@rate_limit(10, 60)
def api_update_event(event_id):
    data = request.get_json(force=True, silent=True) or {}
    event = query("SELECT * FROM events WHERE id=?", (event_id,), one=True)
    if not event:
        return jsonify({"error": "Event not found"}), 404

    name = clean(data.get("name", event["name"]))
    description = clean(data.get("description", event["description"]))
    venue = clean(data.get("venue", event["venue"]))
    event_date = clean(data.get("event_date", event["event_date"] or ""))
    capacity = data.get("capacity", event["capacity"])
    category = clean(data.get("category", event["category"]))

    try:
        capacity = int(capacity)
        if capacity < 1 or capacity > 5000:
            return jsonify({"error": "Capacity must be between 1 and 5000"}), 400
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid capacity"}), 400

    query("UPDATE events SET name=?, description=?, venue=?, event_date=?, capacity=?, category=? WHERE id=?",
          (name, description, venue, event_date, capacity, category, event_id), commit=True)

    audit("UPDATE_EVENT", f"event_id={event_id} name={name}")
    return jsonify({"success": True, "message": f"Event '{name}' updated"})

@app.route("/api/student/<student_id>")
@rate_limit(30, 60)
def api_student(student_id):
    sid = clean(student_id).upper()
    row = query("SELECT * FROM students WHERE student_id=?", (sid,), one=True)
    if row:
        return jsonify({"found": True, "student_id": row["student_id"],
                        "full_name": row["full_name"], "email": row["email"],
                        "department": row["department"],
                        "year_of_study": row["year_of_study"],
                        "phone": row["phone"] or ""})
    return jsonify({"found": False})

@app.route("/api/register", methods=["POST"])
@rate_limit(5, 60)
def api_register():
    data = request.get_json(force=True, silent=True) or {}

    full_name     = clean(data.get("full_name", ""))
    student_id    = clean(data.get("student_id", "")).upper()
    email         = clean(data.get("email", "")).lower()
    department    = clean(data.get("department", ""))
    year_of_study = clean(data.get("year_of_study", ""))
    phone         = clean(data.get("phone", ""))
    event_id_raw  = data.get("event_id")

    if not full_name:
        return jsonify({"error": "Full name is required"}), 400
    if not student_id:
        return jsonify({"error": "Student ID is required"}), 400
    if not email or not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", email):
        return jsonify({"error": "Valid email is required"}), 400
    if not department:
        return jsonify({"error": "Department is required"}), 400
    if not year_of_study:
        return jsonify({"error": "Year of study is required"}), 400
    if not event_id_raw:
        return jsonify({"error": "Please select an event"}), 400

    try:
        event_id = int(event_id_raw)
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid event"}), 400

    event = query("SELECT * FROM events WHERE id=? AND is_active=1",
                  (event_id,), one=True)
    if not event:
        return jsonify({"error": "Event not found"}), 404

    stu = query("SELECT * FROM students WHERE student_id=?", (student_id,), one=True)
    if stu:
        stu_id = stu["id"]
    else:
        stu_id = query(
            "INSERT INTO students(student_id,full_name,email,department,"
            "year_of_study,phone) VALUES(?,?,?,?,?,?)",
            (student_id, full_name, email, department,
             year_of_study, phone or None), commit=True)

    if query("SELECT id FROM registrations WHERE student_id=? AND event_id=?",
             (stu_id, event_id), one=True):
        return jsonify({"error": f"You are already registered for {event['name']}!"}), 409

    stats       = event_stats(event_id)
    on_waitlist = 1 if stats["confirmed"] >= event["capacity"] else 0
    reg_code    = "GWX-" + str(uuid.uuid4())[:8].upper()

    query("INSERT INTO registrations(reg_code,student_id,event_id,on_waitlist) "
          "VALUES(?,?,?,?)",
          (reg_code, stu_id, event_id, on_waitlist), commit=True)

    audit("REGISTER", f"student={student_id} event={event_id} waitlist={on_waitlist}")
    stats = event_stats(event_id)

    return jsonify({
        "success": True, "reg_code": reg_code,
        "on_waitlist": bool(on_waitlist), "qr_data": make_qr(reg_code),
        "student": {"student_id": student_id, "full_name": full_name,
                    "email": email, "department": department,
                    "year_of_study": year_of_study, "phone": phone},
        "event":   {"id": event["id"], "name": event["name"],
                    "venue": event["venue"], "date": event["event_date"] or "TBD",
                    "category": event["category"], **stats},
    })

# ── Admin auth ────────────────────────────────────────────────────────────────
@app.route("/api/admin/login", methods=["POST"])
@rate_limit(10, 60)
def api_admin_login():
    data     = request.get_json(force=True, silent=True) or {}
    username = clean(data.get("username", ""))
    password = data.get("password", "")

    user = query("SELECT * FROM admin_users WHERE username=?", (username,), one=True)
    if not user or not check_password_hash(user["password_hash"], password):
        audit("FAILED_LOGIN", f"user={username[:30]}")
        return jsonify({"error": "Invalid username or password"}), 401

    session.permanent = True
    session["admin_id"]   = user["id"]
    session["admin_name"] = user["username"]
    query("UPDATE admin_users SET last_login=? WHERE id=?",
          (datetime.utcnow().isoformat(), user["id"]), commit=True)
    audit("LOGIN", f"user={username}")
    return jsonify({"success": True, "username": user["username"]})

@app.route("/api/admin/logout", methods=["POST"])
def api_admin_logout():
    session.clear()
    return jsonify({"success": True})

@app.route("/api/admin/me")
def api_admin_me():
    uid = session.get("admin_id")
    if not uid:
        return jsonify({"logged_in": False})
    user = query("SELECT username FROM admin_users WHERE id=?", (uid,), one=True)
    if not user:
        session.clear()
        return jsonify({"logged_in": False})
    return jsonify({"logged_in": True, "username": user["username"]})

# ── Analytics ─────────────────────────────────────────────────────────────────
@app.route("/api/analytics")
@require_admin
def api_analytics():
    rows = query("""
        SELECT r.registered_at, s.department, s.year_of_study,
               e.name AS event_name, e.capacity
        FROM   registrations r
        JOIN   students s ON s.id = r.student_id
        JOIN   events   e ON e.id = r.event_id
        WHERE  r.on_waitlist = 0 AND e.is_active = 1
    """)

    if not rows:
        return jsonify({"empty": True,
                        "totals": {"regs":0,"events":0,"depts":0},
                        "charts": {}, "trending": [],
                        "extra_charts": {}, "insights": {}})

    df = pd.DataFrame(
        [(r["registered_at"], r["department"], r["year_of_study"],
          r["event_name"], r["capacity"]) for r in rows],
        columns=["registered_at","department","year_of_study","event_name","capacity"])
    df["registered_at"] = pd.to_datetime(df["registered_at"])
    df["date_str"]      = df["registered_at"].dt.strftime("%d %b")

    ev    = df.groupby("event_name").size().reset_index(name="count").sort_values("count")
    dept  = df.groupby("department").size().reset_index(name="count").sort_values("count",ascending=False)
    trend = df.groupby("date_str").size().reset_index(name="count")
    year  = df.groupby("year_of_study").size().reset_index(name="count").sort_values("year_of_study")

    # Trending with momentum
    trows = query("""
        SELECT e.name, e.capacity, COUNT(r.id) AS regs, MIN(r.registered_at) AS first_reg
        FROM   events e JOIN registrations r ON e.id=r.event_id
        WHERE  r.on_waitlist=0 AND e.is_active=1 GROUP BY e.id
    """)
    trending = []
    for t in trows:
        first = datetime.fromisoformat(t["first_reg"])
        days  = max(1, (datetime.utcnow()-first).days+1)
        score = round(t["regs"]/days, 2)
        util  = round(t["regs"]/t["capacity"]*100,1) if t["capacity"] else 0
        trending.append({"event":t["name"],"regs":t["regs"],"score":score,"util":util})
    trending.sort(key=lambda x: x["score"], reverse=True)

    # Heatmap data
    all_depts  = sorted(df["department"].unique().tolist())
    all_events = sorted(df["event_name"].unique().tolist())
    heat_df    = (df.groupby(["department","event_name"]).size()
                    .unstack(fill_value=0)
                    .reindex(index=all_depts, columns=all_events, fill_value=0))

    # NEW: Extra analytics data
    # Hourly registration pattern
    df['hour'] = df['registered_at'].dt.hour
    hourly = df.groupby('hour').size().reset_index(name='count')

    # Day of week pattern
    df['dow'] = df['registered_at'].dt.day_name()
    dow_order = ['Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday']
    dow = df.groupby('dow').size().reindex(dow_order, fill_value=0).reset_index(name='count')

    # Category distribution
    cat_rows = query("""
        SELECT e.category, COUNT(r.id) AS count
        FROM events e JOIN registrations r ON e.id=r.event_id
        WHERE r.on_waitlist=0 AND e.is_active=1 GROUP BY e.category
    """)

    # Waitlist stats
    wl_rows = query("""
        SELECT e.name, 
               SUM(CASE WHEN r.on_waitlist=0 THEN 1 ELSE 0 END) AS confirmed,
               SUM(CASE WHEN r.on_waitlist=1 THEN 1 ELSE 0 END) AS waitlisted
        FROM events e LEFT JOIN registrations r ON e.id=r.event_id
        WHERE e.is_active=1 GROUP BY e.id
    """)

    # Year vs Department cross-tab
    yr_dept = df.groupby(['year_of_study', 'department']).size().unstack(fill_value=0)

    # Build all charts
    charts = {
        "bar":     chart_barh(ev["event_name"].tolist(), ev["count"].tolist(),
                              "Registrations per Event"),
        "pie":     chart_pie(dept["department"].tolist(), dept["count"].tolist(),
                             "Students by Department"),
        "trend":   chart_area(trend["date_str"].tolist(), trend["count"].tolist(),
                              "Registration Trend Over Time"),
        "year":    chart_barh(year["year_of_study"].tolist(), year["count"].tolist(),
                              "Year-of-Study Breakdown"),
        "heatmap": chart_heatmap(all_depts, all_events, heat_df.values.tolist()),
    }

    # NEW: Extra 3D and advanced charts
    extra_charts = {
        "bar3d": chart_3d_bar(ev["event_name"].tolist(), ev["count"].tolist(),
                              "3D Event Registration Tower"),
        "surface3d": chart_3d_surface(all_depts, all_events, heat_df.values.tolist()),
        "radar": chart_radar(dept["department"].tolist(), dept["count"].tolist(),
                             "Department Radar"),
        "bubble": chart_bubble(
            [t["event"] for t in trending],
            [t["regs"] for t in trending],
            [t["regs"] + 50 for t in trending],  # mock capacity for viz
            [t["util"] for t in trending],
            "Event Capacity vs Registrations"
        ),
        "stacked": chart_stacked_bar(
            [r["name"] for r in wl_rows],
            [r["confirmed"] for r in wl_rows],
            [r["waitlisted"] for r in wl_rows],
            "Confirmed vs Waitlisted"
        ),
        "funnel": chart_funnel(
            [t["event"] for t in trending[:6]],
            [t["regs"] for t in trending[:6]],
            "Registration Funnel"
        ),
    }

    # Insights
    insights = {
        "peak_hour": int(hourly.loc[hourly['count'].idxmax(), 'hour']) if len(hourly) > 0 else 0,
        "peak_day": str(dow.loc[dow['count'].idxmax(), 'dow']) if len(dow) > 0 else 'N/A',
        "avg_util": round(sum(t["util"] for t in trending) / len(trending), 1) if trending else 0,
        "top_dept": dept.iloc[0]["department"] if len(dept) > 0 else 'N/A',
        "growth_rate": round((trend["count"].iloc[-1] / max(1, trend["count"].iloc[0]) - 1) * 100, 1) if len(trend) >= 2 else 0,
    }

    return jsonify({
        "empty": False,
        "totals": {"regs": len(df), "events": df["event_name"].nunique(),
                   "depts": df["department"].nunique()},
        "trending": trending, "charts": charts,
        "extra_charts": extra_charts, "insights": insights,
    })

@app.route("/api/export-csv")
@require_admin
def api_export_csv():
    rows = query("""
        SELECT s.student_id, s.full_name, s.email, s.department, s.year_of_study,
               e.name AS event, e.event_date, r.reg_code, r.registered_at, r.on_waitlist
        FROM   registrations r
        JOIN   students s ON s.id=r.student_id
        JOIN   events   e ON e.id=r.event_id
        ORDER  BY r.registered_at DESC
    """)
    df = pd.DataFrame(
        [(r["student_id"],r["full_name"],r["email"],r["department"],r["year_of_study"],
          r["event"],r["event_date"],r["reg_code"],r["registered_at"],bool(r["on_waitlist"]))
         for r in rows],
        columns=["Student ID","Name","Email","Department","Year",
                 "Event","Event Date","Reg Code","Registered At","Waitlist"])
    buf = io.StringIO()
    df.to_csv(buf, index=False); buf.seek(0)
    audit("EXPORT_CSV")
    resp = make_response(buf.getvalue())
    resp.headers["Content-Disposition"] = "attachment; filename=registrations.csv"
    resp.headers["Content-Type"]        = "text/csv"
    return resp

@app.route("/api/registrations")
@require_admin
def api_registrations():
    rows = query("""
        SELECT s.student_id, s.full_name, s.email, s.department,
               e.name AS event_name, r.reg_code, r.registered_at, r.on_waitlist
        FROM   registrations r
        JOIN   students s ON s.id=r.student_id
        JOIN   events   e ON e.id=r.event_id
        ORDER  BY r.registered_at DESC LIMIT 200
    """)
    return jsonify([dict(r) for r in rows])

# ── SPA fallback ──────────────────────────────────────────────────────────────
@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_spa(path):
    if path and os.path.exists(os.path.join(app.static_folder or "", path)):
        return send_from_directory(app.static_folder, path)
    return send_from_directory(app.template_folder, "index.html")

@app.errorhandler(429)
def too_many(e):
    return jsonify({"error": "Too many requests. Wait a moment."}), 429

@app.errorhandler(500)
def server_err(e):
    log.exception("500")
    return jsonify({"error": "Internal server error"}), 500

# ── DB init ───────────────────────────────────────────────────────────────────
def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS admin_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            last_login TEXT
        );
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL, description TEXT DEFAULT '',
            venue TEXT DEFAULT 'TBD', event_date TEXT,
            capacity INTEGER DEFAULT 100, category TEXT DEFAULT 'General',
            is_active INTEGER DEFAULT 1,
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id TEXT UNIQUE NOT NULL, full_name TEXT NOT NULL,
            email TEXT NOT NULL, department TEXT, year_of_study TEXT,
            phone TEXT, created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS registrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            reg_code TEXT UNIQUE NOT NULL,
            student_id INTEGER NOT NULL REFERENCES students(id),
            event_id   INTEGER NOT NULL REFERENCES events(id),
            registered_at TEXT DEFAULT (datetime('now')),
            on_waitlist INTEGER DEFAULT 0,
            UNIQUE(student_id, event_id)
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT, ip_hash TEXT, details TEXT,
            timestamp TEXT DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS ix_reg_event ON registrations(event_id);
        CREATE INDEX IF NOT EXISTS ix_stu_id    ON students(student_id);
    """)

    if not conn.execute("SELECT id FROM admin_users WHERE username='admin'").fetchone():
        conn.execute(
            "INSERT INTO admin_users(username,email,password_hash) VALUES(?,?,?)",
            ("admin", "admin@greenwitch.edu", generate_password_hash("Admin@12345")))
        log.info("Admin user created")

    if not conn.execute("SELECT id FROM events LIMIT 1").fetchone():
        conn.executemany(
            "INSERT INTO events(name,description,venue,event_date,capacity,category)"
            " VALUES(?,?,?,?,?,?)", [
            ("Tech Fest 2025","Annual hackathon, robotics & coding contests.",
             "Main Auditorium","2025-09-15",300,"Tech"),
            ("Cultural Night","Art, dance, music & drama from across India.",
             "Open Air Theatre","2025-09-20",500,"Cultural"),
            ("AI & ML Workshop","Hands-on neural networks and NLP from scratch.",
             "CS Lab Block A","2025-10-05",60,"Workshop"),
            ("Entrepreneurship Summit","Founders share unfiltered startup lessons.",
             "Conference Hall","2025-10-12",200,"Business"),
            ("Sports Day 2025","Inter-department cricket, football, badminton.",
             "Sports Ground","2025-11-01",400,"Sports"),
            ("Design Sprint","48-hour sprint solving real UX challenges.",
             "Design Studio","2025-11-15",40,"Design"),
        ])
        log.info("Sample events seeded")

    conn.commit(); conn.close()
    log.info("Database ready: %s", DB_PATH)

if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5000))
    print("\n" + "="*50)
    print("  Greenwitch University Event Portal v4")
    print(f"  URL  : http://127.0.0.1:{port}")
    print("  Admin: admin / Admin@12345")
    print("="*50 + "\n")
    app.run(host="0.0.0.0", port=port)