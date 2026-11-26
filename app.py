import sqlite3
import time
import math
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "quicknote_super_secret_key_for_sessions"
DB_NAME = "notes.db"
LOCKOUT_DURATION = 60  

def get_db_connection():
    """Connect to SQLite database and return rows as dictionaries."""
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initialize database tables with users and notes."""
    conn = get_db_connection()
    # Users table
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            failed_attempts INTEGER DEFAULT 0,
            lockout_until REAL DEFAULT 0
        )
    ''')
    
    notes_table = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='notes'").fetchone()
    if notes_table:
        cursor = conn.execute("PRAGMA table_info(notes)")
        columns = [row["name"] for row in cursor.fetchall()]
        if "user_id" not in columns:
            conn.execute("ALTER TABLE notes ADD COLUMN user_id INTEGER DEFAULT 1")
    else:
        conn.execute('''
            CREATE TABLE notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT,
                content TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')
    conn.commit()
    conn.close()

init_db()

@app.route("/register", methods=["GET", "POST"])
def register():
    """User Registration Route."""
    if "user_id" in session:
        return redirect(url_for("index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not password:
            flash("Username and password are required.", "error")
            return render_template("register.html")

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        if len(password) < 4:
            flash("Password must be at least 4 characters long.", "error")
            return render_template("register.html")

        conn = get_db_connection()
        existing_user = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if existing_user:
            conn.close()
            flash("Username already taken. Please choose another one.", "error")
            return render_template("register.html")

        hashed_password = generate_password_hash(password)
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, hashed_password)
        )
        conn.commit()
        conn.close()

        flash("Registration successful! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    """
    User Login Route with 1-Minute Lockout on Incorrect Password.
    """
    if "user_id" in session:
        return redirect(url_for("index"))

    remaining_lockout = 0

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        current_time = time.time()

        conn = get_db_connection()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if not user:
            conn.close()
            flash("User not found. Please check your username or register.", "error")
            return render_template("login.html", remaining_lockout=0)

        lockout_until = user["lockout_until"] or 0
        if current_time < lockout_until:
            conn.close()
            remaining_lockout = math.ceil(lockout_until - current_time)
            flash(f"Account locked due to incorrect password. Please wait {remaining_lockout}s before trying again.", "lockout")
            return render_template("login.html", remaining_lockout=remaining_lockout, username=username)

        if check_password_hash(user["password_hash"], password):
            conn.execute(
                "UPDATE users SET failed_attempts = 0, lockout_until = 0 WHERE id = ?",
                (user["id"],)
            )
            conn.commit()
            conn.close()

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(url_for("index"))
        else:
            new_lockout = current_time + LOCKOUT_DURATION
            conn.execute(
                "UPDATE users SET failed_attempts = failed_attempts + 1, lockout_until = ? WHERE id = ?",
                (new_lockout, user["id"])
            )
            conn.commit()
            conn.close()

            remaining_lockout = LOCKOUT_DURATION
            flash("Incorrect password! You are locked out for 1 minute before you can try again.", "lockout")
            return render_template("login.html", remaining_lockout=remaining_lockout, username=username)

    return render_template("login.html", remaining_lockout=remaining_lockout)

@app.route("/logout")
def logout():
    """Log out the current user."""
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))

@app.route("/", methods=["GET"])
def index():
    """Dashboard: Displays only the logged-in user's notes."""
    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()
    notes = conn.execute(
        "SELECT * FROM notes WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],)
    ).fetchall()
    conn.close()

    return render_template("index.html", notes=notes, username=session.get("username"))

@app.route("/add", methods=["POST"])
def add_note():
    """Add a new note for the logged-in user."""
    if "user_id" not in session:
        return redirect(url_for("login"))

    title = request.form.get("title", "").strip()
    content = request.form.get("content", "").strip()

    if content:
        conn = get_db_connection()
        conn.execute(
            "INSERT INTO notes (user_id, title, content) VALUES (?, ?, ?)",
            (session["user_id"], title if title else "Untitled Note", content)
        )
        conn.commit()
        conn.close()

    return redirect(url_for("index"))

@app.route("/delete/<int:note_id>", methods=["POST"])
def delete_note(note_id):
    """Delete a note only if it belongs to the logged-in user."""
    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()
    conn.execute(
        "DELETE FROM notes WHERE id = ? AND user_id = ?",
        (note_id, session["user_id"])
    )
    conn.commit()
    conn.close()

    return redirect(url_for("index"))

if __name__ == "__main__":
    app.run(debug=True, port=5000)
