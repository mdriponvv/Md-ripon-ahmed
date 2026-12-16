
import os
import sqlite3
import secrets
from flask import (
    Flask, request, redirect, url_for,
    session, render_template_string, flash
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

if not os.path.exists("server_secret.txt"):
    with open("server_secret.txt", "w") as f:
        f.write(secrets.token_hex(32))

with open("server_secret.txt") as f:
    app.secret_key = f.read().strip()

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

DB = "social.db"
UPLOAD_DIR = "static/uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)


def db_connect():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


def init_db():
    db = db_connect()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        text TEXT DEFAULT '',
        image TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS likes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        UNIQUE(post_id, user_id),
        FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        text TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    """)
    db.commit()
    db.close()


def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def valid_csrf():
    import hmac
    token = request.form.get("csrf", "")
    saved = session.get("csrf", "")
    return bool(saved) and hmac.compare_digest(token, saved)


def page(title, body, **kwargs):
    return render_template_string(
        """
        <!doctype html>
        <html>
        <head>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{{ title }}</title>
        <style>
        * { box-sizing: border-box; }
        body { margin:0; font-family:Arial,sans-serif; background:#edf0f5; }
        header { background:#1877f2; color:white; padding:16px;
                 font-size:23px; font-weight:bold; }
        header a { color:white; text-decoration:none; }
        .wrap { max-width:600px; margin:18px auto; padding:0 10px; }
        .card { background:white; padding:16px; margin-bottom:14px;
                border-radius:12px; box-shadow:0 1px 4px #ddd; }
        input, textarea { width:100%; padding:12px; margin:7px 0;
                          border:1px solid #ccc; border-radius:8px; }
        textarea { min-height:75px; resize:vertical; }
        button { background:#1877f2; color:white; border:0;
                 padding:10px 15px; border-radius:7px; cursor:pointer; }
        .danger { background:#d93025; }
        .muted { color:#666; font-size:13px; }
        .postimg { width:100%; max-height:500px; object-fit:contain;
                   background:#eee; border-radius:8px; }
        .profile { width:85px; height:85px; border-radius:50%;
                   object-fit:cover; border:3px solid white; }
        a { color:#1877f2; }
        .comment { background:#f0f2f5; padding:9px;
                   border-radius:10px; margin:6px 0; }
        </style>
        </head>
        <body>
        <header><a href="/">My Social</a></header>
        <main class="wrap">
        {% with messages = get_flashed_messages() %}
          {% for message in messages %}
            <div class="card">{{ message }}</div>
          {% endfor %}
        {% endwith %}
        {{ body|safe }}
        </main>
        </body>
        </html>
        """,
        title=title, body=body, **kwargs
    )


LOGIN = """
<div class="card">
<h2>Login</h2>
<form method="POST">
<input type="hidden" name="csrf" value="{{ token }}">
<input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required>
<button>Login</button>
</form>
<p>New user? <a href="/register">Create Account</a></p>
</div>
"""

REGISTER = """
<div class="card">
<h2>Create Account</h2>
<form method="POST">
<input type="hidden" name="csrf" value="{{ token }}">
<input name="username" placeholder="Username (3-30 characters)" required>
<input name="password" type="password" placeholder="Password (8+ characters)" required>
<button>Register</button>
</form>
<p>Already registered? <a href="/login">Login</a></p>
</div>
"""


@app.route("/")
def home():
    if "user_id" not in session:
        return redirect("/login")

    db = db_connect()
    posts = db.execute("""
        SELECT posts.*, users.username,
        (SELECT COUNT(*) FROM likes WHERE likes.post_id=posts.id) AS like_count,
        (SELECT COUNT(*) FROM comments WHERE comments.post_id=posts.id) AS comment_count,
        EXISTS(SELECT 1 FROM likes
          WHERE likes.post_id=posts.id AND likes.user_id=?) AS liked
        FROM posts JOIN users ON users.id=posts.user_id
        ORDER BY posts.id DESC
    """, (session["user_id"],)).fetchall()

    post_data = []
    for p in posts:
        comments = db.execute("""
            SELECT comments.text, users.username
            FROM comments JOIN users ON users.id=comments.user_id
            WHERE comments.post_id=? ORDER BY comments.id
        """, (p["id"],)).fetchall()
        post_data.append((p, comments))
    db.close()

    body = render_template_string("""
    <div class="card" style="text-align:center">
      <img class="profile" src="/profile.png" alt="Profile">
      <h2>{{ username }}</h2>
      <form method="POST" action="/logout">
        <input type="hidden" name="csrf" value="{{ token }}">
        <button class="danger">Logout</button>
      </form>
    </div>

    <div class="card">
      <h3>Create a post</h3>
      <form method="POST" action="/post" enctype="multipart/form-data">
        <input type="hidden" name="csrf" value="{{ token }}">
        <textarea name="text" placeholder="What's on your mind?"></textarea>
        <p>Choose a photo:</p>
        <input type="file" name="photo" accept="image/png,image/jpeg,image/webp">
        <button>Post</button>
      </form>
    </div>

    {% for post, comments in post_data %}
    <div class="card">
      <b>{{ post["username"] }}</b>
      <p class="muted">{{ post["created_at"] }}</p>
      {% if post["text"] %}<p style="white-space:pre-wrap">{{ post["text"] }}</p>{% endif %}
      {% if post["image"] %}
        <img class="postimg" src="{{ url_for('static', filename='uploads/' + post['image']) }}">
      {% endif %}
      <p>❤️ {{ post["like_count"] }} Likes · 💬 {{ post["comment_count"] }} Comments</p>

      <form method="POST" action="/like/{{ post['id'] }}" style="display:inline">
        <input type="hidden" name="csrf" value="{{ token }}">
        <button>{{ "Unlike" if post["liked"] else "Like" }}</button>
      </form>

      {% if post["user_id"] == user_id %}
      <form method="POST" action="/delete/{{ post['id'] }}" style="display:inline">
        <input type="hidden" name="csrf" value="{{ token }}">
        <button class="danger">Delete</button>
      </form>
      {% endif %}

      <hr>
      {% for c in comments %}
        <div class="comment"><b>{{ c["username"] }}</b>: {{ c["text"] }}</div>
      {% endfor %}
      <form method="POST" action="/comment/{{ post['id'] }}">
        <input type="hidden" name="csrf" value="{{ token }}">
        <input name="text" placeholder="Write a comment..." maxlength="500" required>
        <button>Comment</button>
      </form>
    </div>
    {% else %}
      <div class="card">No posts yet. Create your first post!</div>
    {% endfor %}
    """, username=session["username"], user_id=session["user_id"],
       token=csrf(), post_data=post_data)

    return page("My Social", body)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        if not valid_csrf():
            return "Invalid request", 400
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not 3 <= len(username) <= 30 or not username.replace("_", "").isalnum():
            flash("Username: 3-30 letters, numbers or underscore.")
        elif len(password) < 8:
            flash("Password must be at least 8 characters.")
        else:
            db = db_connect()
            try:
                db.execute(
                    "INSERT INTO users(username,password) VALUES (?,?)",
                    (username, generate_password_hash(password))
                )
                db.commit()
                flash("Account created. Please login.")
                return redirect("/login")
            except sqlite3.IntegrityError:
                flash("Username already exists.")
            finally:
                db.close()

    body = render_template_string(REGISTER, token=csrf())
    return page("Register", body)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if not valid_csrf():
            return "Invalid request", 400
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db = db_connect()
        user = db.execute(
            "SELECT * FROM users WHERE username=?", (username,)
        ).fetchone()
        db.close()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect("/")
        flash("Wrong username or password.")

    body = render_template_string(LOGIN, token=csrf())
    return page("Login", body)


@app.route("/post", methods=["POST"])
def create_post():
    if "user_id" not in session:
        return redirect("/login")
    if not valid_csrf():
        return "Invalid request", 400

    text = request.form.get("text", "").strip()
    photo = request.files.get("photo")
    filename = ""

    if photo and photo.filename:
        data = photo.read(5 * 1024 * 1024 + 1)
        if len(data) > 5 * 1024 * 1024:
            flash("Image is too large. Maximum 5 MB.")
            return redirect("/")
        if data.startswith(b"\\x89PNG\\r\\n\\x1a\\n"):
            ext = ".png"
        elif data.startswith(b"\\xff\\xd8\\xff"):
            ext = ".jpg"
        elif data.startswith(b"RIFF") and data[8:12] == b"WEBP":
            ext = ".webp"
        else:
            flash("Please choose a valid PNG, JPG or WEBP image.")
            return redirect("/")

        filename = secrets.token_hex(16) + ext
        with open(os.path.join(UPLOAD_DIR, filename), "wb") as f:
            f.write(data)

    if not text and not filename:
        flash("Write something or choose a photo.")
        return redirect("/")

    db = db_connect()
    db.execute(
        "INSERT INTO posts(user_id,text,image) VALUES (?,?,?)",
        (session["user_id"], text, filename)
    )
    db.commit()
    db.close()
    return redirect("/")


@app.route("/like/<int:post_id>", methods=["POST"])
def like(post_id):
    if "user_id" not in session:
        return redirect("/login")
    if not valid_csrf():
        return "Invalid request", 400
    db = db_connect()
    exists = db.execute(
        "SELECT id FROM likes WHERE post_id=? AND user_id=?",
        (post_id, session["user_id"])
    ).fetchone()
    if exists:
        db.execute("DELETE FROM likes WHERE id=?", (exists["id"],))
    else:
        db.execute(
            "INSERT OR IGNORE INTO likes(post_id,user_id) VALUES (?,?)",
            (post_id, session["user_id"])
        )
    db.commit()
    db.close()
    return redirect("/")


@app.route("/comment/<int:post_id>", methods=["POST"])
def comment(post_id):
    if "user_id" not in session:
        return redirect("/login")
    if not valid_csrf():
        return "Invalid request", 400
    text = request.form.get("text", "").strip()
    if text and len(text) <= 500:
        db = db_connect()
        db.execute(
            "INSERT INTO comments(post_id,user_id,text) "
            "SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM posts WHERE id=?)",
            (post_id, session["user_id"], text, post_id)
        )
        db.commit()
        db.close()
    return redirect("/")


@app.route("/delete/<int:post_id>", methods=["POST"])
def delete_post(post_id):
    if "user_id" not in session:
        return redirect("/login")
    if not valid_csrf():
        return "Invalid request", 400
    db = db_connect()
    post = db.execute(
        "SELECT image FROM posts WHERE id=? AND user_id=?",
        (post_id, session["user_id"])
    ).fetchone()
    if post:
        db.execute("DELETE FROM posts WHERE id=?", (post_id,))
        db.commit()
        if post["image"]:
            path = os.path.join(UPLOAD_DIR, post["image"])
            if os.path.exists(path):
                os.remove(path)
    db.close()
    return redirect("/")


@app.route("/logout", methods=["POST"])
def logout():
    if not valid_csrf():
        return "Invalid request", 400
    session.clear()
    return redirect("/login")


@app.route("/profile.png")
def profile_image():
    from flask import send_from_directory
    return send_from_directory(".", "profile.png")


@app.errorhandler(413)
def too_large(error):
    return "Upload too large. Maximum image size is 5 MB.", 413


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
