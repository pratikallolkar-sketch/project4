import math
import os
import re
import secrets
import sqlite3
from datetime import date, timedelta
from flask import (
    Flask, render_template, request, redirect, url_for,
    g, flash, session, abort,
)

app = Flask(__name__)
app.secret_key = os.urandom(24)  # sessions/CSRF reset on restart (fine for a demo)

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, "db.sqlite")

PER_PAGE = 5
MAX_NIGHTS = 30
MAX_ADVANCE_DAYS = 365

# Room types: price per night and maximum guests
ROOMS = {
    "Standard": {"rate": 1500, "capacity": 2},
    "Deluxe": {"rate": 2500, "capacity": 3},
    "Suite": {"rate": 5000, "capacity": 5},
}

# ---------- Validation rules ----------
NAME_RE = re.compile(r"^[^\W\d_](?:[^\W\d_]|[ .'\-])*$")
EMAIL_RE = re.compile(
    r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}$"
)
PHONE_RE = re.compile(r"^\+?\d{10,15}$")  # checked after removing spaces and hyphens
LIKE_ESCAPE = "\\"


# ---------- CSRF protection ----------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "").encode()
        expected = session.get("_csrf", "").encode()
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, "Invalid or missing CSRF token. Please reload the page.")


# ---------- Database helpers ----------
def get_db():
    """One connection per request."""
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def calculate_cost(room_type, check_in, check_out):
    """Return (nights, total_cost) = nights x nightly rate of the room type."""
    nights = (check_out - check_in).days
    return nights, nights * ROOMS[room_type]["rate"]


def init_db():
    """Delete the old database if it exists, then create a fresh one with sample data."""
    if os.path.exists(DATABASE):
        os.remove(DATABASE)

    conn = sqlite3.connect(DATABASE)
    conn.execute(
        """
        CREATE TABLE bookings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            guest_name TEXT NOT NULL CHECK (length(guest_name) BETWEEN 2 AND 100),
            email TEXT NOT NULL CHECK (length(email) <= 100),
            phone TEXT NOT NULL CHECK (length(phone) BETWEEN 10 AND 16),
            room_type TEXT NOT NULL CHECK (room_type IN ('Standard', 'Deluxe', 'Suite')),
            guests INTEGER NOT NULL CHECK (guests BETWEEN 1 AND 5),
            check_in TEXT NOT NULL,
            check_out TEXT NOT NULL,
            nights INTEGER NOT NULL CHECK (nights > 0),
            total_cost INTEGER NOT NULL CHECK (total_cost >= 0),
            CHECK (check_out > check_in)
        )
        """
    )

    # (name, email, phone, room, guests, start offset in days from today, nights)
    sample = [
        ("Asha Patil", "asha@example.com", "9876543210", "Standard", 2, -75, 2),
        ("Rahul Kulkarni", "rahul@example.com", "9876501234", "Deluxe", 3, -62, 3),
        ("Sneha Joshi", "sneha@example.com", "9123456780", "Suite", 4, -50, 4),
        ("Vikram Rao", "vikram@example.com", "9988776655", "Standard", 1, -41, 1),
        ("Priya Nair", "priya@example.com", "9090909090", "Deluxe", 2, -33, 2),
        ("Arjun Mehta", "arjun@example.com", "9812345678", "Suite", 5, -20, 3),
        ("Kavya Shetty", "kavya@example.com", "9700112233", "Standard", 2, -12, 5),
        ("Manoj Desai", "manoj@example.com", "9345678901", "Deluxe", 3, -5, 2),
        ("Neha Gupta", "neha@example.com", "9456789012", "Standard", 2, 2, 3),
        ("Sanjay Kumar", "sanjay@example.com", "9567890123", "Suite", 3, 9, 2),
        ("Divya Iyer", "divya@example.com", "9678901234", "Deluxe", 2, 16, 4),
        ("Rohan Naik", "rohan@example.com", "9789012345", "Standard", 1, 25, 2),
    ]
    today = date.today()
    rows = []
    for name, email, phone, room, guests, offset, stay in sample:
        ci = today + timedelta(days=offset)
        co = ci + timedelta(days=stay)
        nights, cost = calculate_cost(room, ci, co)
        rows.append((name, email, phone, room, guests, ci.isoformat(), co.isoformat(), nights, cost))

    conn.executemany(
        "INSERT INTO bookings (guest_name, email, phone, room_type, guests, "
        "check_in, check_out, nights, total_cost) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.commit()
    conn.close()


# ---------- Validation ----------
def parse_date(text):
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def validate_booking(exclude_id=None):
    """
    Clean and validate the submitted form.
    Returns (data, errors). On success `data` also holds nights and total_cost,
    calculated on the server (the client's value is never trusted).
    """
    data = {
        "guest_name": " ".join(request.form.get("guest_name", "").split()),
        "email": request.form.get("email", "").strip().lower(),
        "phone": re.sub(r"[ \-]", "", request.form.get("phone", "")),
        "room_type": request.form.get("room_type", "").strip(),
        "guests": request.form.get("guests", "").strip(),
        "check_in": request.form.get("check_in", "").strip(),
        "check_out": request.form.get("check_out", "").strip(),
    }
    errors = {}
    today = date.today()

    # Guest name
    if not data["guest_name"]:
        errors["guest_name"] = "Guest name is required."
    elif not 2 <= len(data["guest_name"]) <= 100:
        errors["guest_name"] = "Name must be 2 to 100 characters."
    elif not NAME_RE.match(data["guest_name"]):
        errors["guest_name"] = "Name may contain only letters, spaces, . ' and -, and must start with a letter."

    # Email
    if not data["email"]:
        errors["email"] = "Email is required."
    elif len(data["email"]) > 100:
        errors["email"] = "Email must be at most 100 characters."
    elif ".." in data["email"] or not EMAIL_RE.match(data["email"]):
        errors["email"] = "Enter a valid email address."

    # Phone
    if not data["phone"]:
        errors["phone"] = "Phone number is required."
    elif not PHONE_RE.match(data["phone"]):
        errors["phone"] = "Enter 10 to 15 digits, with an optional leading + (spaces and hyphens are allowed)."

    # Room type
    if not data["room_type"]:
        errors["room_type"] = "Please select a room type."
    elif data["room_type"] not in ROOMS:
        errors["room_type"] = "Invalid room type."

    # Guests (limited by room capacity)
    guests = None
    if not data["guests"]:
        errors["guests"] = "Number of guests is required."
    elif not data["guests"].isdigit() or int(data["guests"]) < 1:
        errors["guests"] = "Guests must be a whole number of at least 1."
    else:
        guests = int(data["guests"])
        if data["room_type"] in ROOMS and guests > ROOMS[data["room_type"]]["capacity"]:
            cap = ROOMS[data["room_type"]]["capacity"]
            errors["guests"] = f"A {data['room_type']} room allows at most {cap} guests."
        elif guests > 5:
            errors["guests"] = "At most 5 guests are allowed."

    # Dates
    check_in = parse_date(data["check_in"])
    check_out = parse_date(data["check_out"])

    if not data["check_in"]:
        errors["check_in"] = "Check-in date is required."
    elif check_in is None:
        errors["check_in"] = "Enter a valid check-in date."
    elif check_in > today + timedelta(days=MAX_ADVANCE_DAYS):
        errors["check_in"] = f"Bookings can be made at most {MAX_ADVANCE_DAYS} days ahead."
    elif check_in < today:
        # Allow an unchanged past check-in when editing an existing booking
        unchanged = False
        if exclude_id is not None:
            row = get_db().execute(
                "SELECT check_in FROM bookings WHERE id = ?", (exclude_id,)
            ).fetchone()
            unchanged = bool(row and row["check_in"] == data["check_in"])
        if not unchanged:
            errors["check_in"] = "Check-in date cannot be in the past."

    if not data["check_out"]:
        errors["check_out"] = "Check-out date is required."
    elif check_out is None:
        errors["check_out"] = "Enter a valid check-out date."
    elif check_in and check_out <= check_in:
        errors["check_out"] = "Check-out must be after the check-in date."
    elif check_in and (check_out - check_in).days > MAX_NIGHTS:
        errors["check_out"] = f"A stay can be at most {MAX_NIGHTS} nights."

    # Automatic cost calculation (only when everything is valid)
    if not errors:
        data["guests"] = guests
        data["nights"], data["total_cost"] = calculate_cost(
            data["room_type"], check_in, check_out
        )
    return data, errors


def like_pattern(text):
    """Escape LIKE wildcards so % and _ are matched literally."""
    escaped = (
        text.replace(LIKE_ESCAPE, LIKE_ESCAPE * 2)
        .replace("%", LIKE_ESCAPE + "%")
        .replace("_", LIKE_ESCAPE + "_")
    )
    return f"%{escaped}%"


# ---------- Page rendering ----------
def render_page(form=None, errors=None, edit_id=None, status=200):
    """Render the booking list (search + filter + pagination) with an optional form state."""
    db = get_db()

    q = request.args.get("q", "").strip()[:100]
    room_type = request.args.get("room_type", "").strip()
    if room_type not in ROOMS:
        room_type = ""
    page = request.args.get("page", 1, type=int) or 1

    where, params = [], []
    if q:
        pattern = like_pattern(q)
        where.append(
            f"(guest_name LIKE ? ESCAPE '{LIKE_ESCAPE}' "
            f"OR email LIKE ? ESCAPE '{LIKE_ESCAPE}' "
            f"OR phone LIKE ? ESCAPE '{LIKE_ESCAPE}')"
        )
        params += [pattern] * 3
    if room_type:
        where.append("room_type = ?")
        params.append(room_type)
    clause = "WHERE " + " AND ".join(where) if where else ""

    total = db.execute(f"SELECT COUNT(*) FROM bookings {clause}", params).fetchone()[0]
    pages = max(1, math.ceil(total / PER_PAGE))
    page = min(max(page, 1), pages)
    offset = (page - 1) * PER_PAGE

    bookings = db.execute(
        f"SELECT * FROM bookings {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
        params + [PER_PAGE, offset],
    ).fetchall()

    html = render_template(
        "index.html",
        bookings=bookings,
        rooms=ROOMS,
        q=q,
        room_type=room_type,
        page=page,
        pages=pages,
        total=total,
        today=date.today().isoformat(),
        form=form or {
            "guest_name": "", "email": "", "phone": "", "room_type": "",
            "guests": "", "check_in": "", "check_out": "",
        },
        errors=errors or {},
        edit_id=edit_id,
        args={"q": q or None, "room_type": room_type or None, "page": page},
    )
    return html, status


def back_to_list():
    """Redirect to the list, keeping the current search, filter and page."""
    return redirect(
        url_for(
            "index",
            q=request.args.get("q") or None,
            room_type=request.args.get("room_type") or None,
            page=request.args.get("page") or None,
        )
    )


# ---------- Read ----------
@app.route("/")
def index():
    edit_id = request.args.get("edit", type=int)
    form = None
    if edit_id:
        row = get_db().execute(
            "SELECT * FROM bookings WHERE id = ?", (edit_id,)
        ).fetchone()
        if row is None:
            flash("That booking no longer exists.", "warning")
            return back_to_list()
        form = dict(row)
    return render_page(form=form, edit_id=edit_id)


# ---------- Dashboard (analytics) ----------
@app.route("/dashboard")
def dashboard():
    db = get_db()

    summary = db.execute(
        "SELECT COUNT(*) AS n, COALESCE(SUM(total_cost), 0) AS revenue, "
        "COALESCE(AVG(nights), 0) AS avg_nights FROM bookings"
    ).fetchone()

    rows = db.execute(
        "SELECT room_type, COUNT(*) AS c, SUM(total_cost) AS r "
        "FROM bookings GROUP BY room_type"
    ).fetchall()
    counts = {r["room_type"]: r["c"] for r in rows}
    revenue = {r["room_type"]: r["r"] for r in rows}
    room_labels = list(ROOMS)
    room_counts = [counts.get(t, 0) for t in room_labels]
    room_revenue = [revenue.get(t, 0) for t in room_labels]

    rows = db.execute(
        "SELECT substr(check_in, 1, 7) AS month, COUNT(*) AS c "
        "FROM bookings GROUP BY month ORDER BY month"
    ).fetchall()
    month_labels = [r["month"] for r in rows]
    month_values = [r["c"] for r in rows]

    top_room = None
    if summary["n"]:
        top_room = max(zip(room_labels, room_counts), key=lambda x: x[1])[0]

    return render_template(
        "dashboard.html",
        total=summary["n"],
        total_revenue=summary["revenue"],
        avg_nights=round(summary["avg_nights"], 1),
        top_room=top_room,
        room_labels=room_labels,
        room_counts=room_counts,
        room_revenue=room_revenue,
        month_labels=month_labels,
        month_values=month_values,
    )


# ---------- Create ----------
@app.route("/add", methods=["POST"])
def add_booking():
    data, errors = validate_booking()
    if errors:
        return render_page(form=data, errors=errors, status=400)

    db = get_db()
    db.execute(
        "INSERT INTO bookings (guest_name, email, phone, room_type, guests, "
        "check_in, check_out, nights, total_cost) "
        "VALUES (:guest_name, :email, :phone, :room_type, :guests, "
        ":check_in, :check_out, :nights, :total_cost)",
        data,
    )
    db.commit()
    flash(
        f"Booking added: {data['nights']} night(s), total cost Rs. {data['total_cost']:,}.",
        "success",
    )
    return redirect(url_for("index"))


# ---------- Update ----------
@app.route("/update/<int:booking_id>", methods=["POST"])
def update_booking(booking_id):
    db = get_db()
    if db.execute("SELECT 1 FROM bookings WHERE id = ?", (booking_id,)).fetchone() is None:
        flash("That booking no longer exists.", "warning")
        return back_to_list()

    data, errors = validate_booking(exclude_id=booking_id)
    if errors:
        return render_page(form=data, errors=errors, edit_id=booking_id, status=400)

    db.execute(
        "UPDATE bookings SET guest_name = :guest_name, email = :email, phone = :phone, "
        "room_type = :room_type, guests = :guests, check_in = :check_in, "
        "check_out = :check_out, nights = :nights, total_cost = :total_cost "
        "WHERE id = :id",
        {**data, "id": booking_id},
    )
    db.commit()
    flash(
        f"Booking updated: {data['nights']} night(s), total cost Rs. {data['total_cost']:,}.",
        "success",
    )
    return back_to_list()


# ---------- Delete ----------
@app.route("/delete/<int:booking_id>", methods=["POST"])
def delete_booking(booking_id):
    db = get_db()
    cur = db.execute("DELETE FROM bookings WHERE id = ?", (booking_id,))
    db.commit()
    if cur.rowcount:
        flash("Booking deleted.", "success")
    else:
        flash("That booking no longer exists.", "warning")
    return back_to_list()


if __name__ == "__main__":
    init_db()
    app.run(debug=False)