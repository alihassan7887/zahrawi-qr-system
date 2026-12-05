import os, io, base64, sqlite3, secrets
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, abort
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
import qrcode

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "instance" / "attendance.db"
UPLOAD_DIR = ROOT / "static" / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["MAX_CONTENT_LENGTH"] = 3 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"

ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
PUBLIC_URL = os.environ.get("PUBLIC_URL", "http://127.0.0.1:5000").rstrip("/")

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                department TEXT NOT NULL,
                stage TEXT NOT NULL,
                photo_file TEXT,
                consent INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
        """)

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapper

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response

@app.route("/")
def index():
    return render_template("register.html")

@app.route("/register", methods=["POST"])
def register():
    name = request.form.get("full_name", "").strip()
    department = request.form.get("department", "").strip()
    stage = request.form.get("stage", "").strip()
    consent = request.form.get("photo_consent") == "yes"
    photo_data = request.form.get("photo_data", "")

    if not name or not department or not stage:
        flash("يرجى إكمال جميع الحقول.", "error")
        return redirect(url_for("index"))
    if not consent:
        flash("يجب الموافقة صراحةً على التصوير أو إكمال التسجيل دون صورة.", "error")
        return redirect(url_for("index"))

    photo_name = None
    if photo_data:
        try:
            header, encoded = photo_data.split(",", 1)
            if header not in ("data:image/jpeg;base64", "data:image/png;base64"):
                raise ValueError("Unsupported image")
            raw = base64.b64decode(encoded, validate=True)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError("Image too large")
            ext = "jpg" if "jpeg" in header else "png"
            photo_name = secrets.token_hex(16) + "." + ext
            (UPLOAD_DIR / photo_name).write_bytes(raw)
        except Exception:
            flash("تعذر حفظ الصورة. حاول مرة أخرى أو سجّل دون صورة.", "error")
            return redirect(url_for("index"))

    with db() as con:
        con.execute(
            "INSERT INTO students(full_name, department, stage, photo_file, consent, created_at) VALUES(?,?,?,?,?,?)",
            (name, department, stage, photo_name, 1, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        )
    return render_template("success.html", name=name)

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if not ADMIN_PASSWORD:
        return render_template("setup_needed.html"), 503
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # Compare against a password hash derived at startup; do not store plaintext in the database.
        expected = generate_password_hash(ADMIN_PASSWORD)
        if secrets.compare_digest(username, ADMIN_USERNAME) and check_password_hash(expected, password):
            session.clear()
            session["admin"] = True
            return redirect(url_for("dashboard"))
        flash("اسم المستخدم أو كلمة المرور غير صحيحة.", "error")
    return render_template("login.html")

@app.route("/admin/logout", methods=["POST"])
@admin_required
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))

@app.route("/admin")
@admin_required
def dashboard():
    with db() as con:
        rows = con.execute("SELECT * FROM students ORDER BY id DESC").fetchall()
    return render_template("dashboard.html", students=rows, total=len(rows))

@app.route("/admin/delete/<int:student_id>", methods=["POST"])
@admin_required
def delete_student(student_id):
    with db() as con:
        row = con.execute("SELECT photo_file FROM students WHERE id=?", (student_id,)).fetchone()
        if row:
            if row["photo_file"]:
                try:
                    (UPLOAD_DIR / row["photo_file"]).unlink(missing_ok=True)
                except OSError:
                    pass
            con.execute("DELETE FROM students WHERE id=?", (student_id,))
    flash("تم حذف السجل.", "success")
    return redirect(url_for("dashboard"))

@app.route("/admin/export")
@admin_required
def export_csv():
    import csv
    with db() as con:
        rows = con.execute("SELECT id, full_name, department, stage, created_at FROM students ORDER BY id DESC").fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Full name", "Department", "Stage", "Registered at"])
    for row in rows:
        writer.writerow(list(row))
    from flask import Response
    return Response("\ufeff" + output.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=students.csv"})

@app.route("/admin/qr.png")
@admin_required
def qr_code():
    img = qrcode.make(PUBLIC_URL + "/")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return send_file(buf, mimetype="image/png", download_name="registration-qr.png")

@app.route("/health")
def health():
    return {"status": "ok"}

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
