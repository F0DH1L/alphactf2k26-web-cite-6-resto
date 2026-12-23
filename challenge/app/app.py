import json
import os
import secrets
import sqlite3

from flask import Flask, g, jsonify, make_response, redirect, render_template, request
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
DB_PATH = os.environ.get("DB_PATH", "/tmp/app.db")
BOT_USER = "resto-bot"
STAFF_PORTAL_URL = os.environ.get("STAFF_PORTAL_URL", "")

RESERVATIONS = []


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = db()
    conn.execute(
        """
        create table if not exists users (
            username text primary key,
            password_hash text not null,
            role text not null,
            token text not null unique
        )
        """
    )
    conn.execute(
        """
        create table if not exists sessions (
            sid text primary key,
            username text not null
        )
        """
    )
    conn.execute(
        """
        create table if not exists config (
            key text primary key,
            value text not null
        )
        """
    )
    def cfg(key, factory):
        row = conn.execute("select value from config where key=?", (key,)).fetchone()
        if row:
            return row["value"]
        val = factory()
        conn.execute("insert into config(key,value) values (?,?)", (key, val))
        return val
    bot_token = cfg("bot_token", lambda: secrets.token_urlsafe(24))
    bot_session = cfg("admin_session", lambda: secrets.token_urlsafe(32))
    conn.execute("delete from sessions where username = ?", (BOT_USER,))
    conn.execute("delete from users where username = ?", (BOT_USER,))
    conn.execute(
        "insert into users(username, password_hash, role, token) values (?, ?, ?, ?)",
        (BOT_USER, generate_password_hash(secrets.token_hex(32)), "admin", bot_token),
    )
    conn.execute(
        "insert into sessions(sid, username) values (?, ?)",
        (bot_session, BOT_USER),
    )
    conn.commit()
    conn.close()
    return {"bot_token": bot_token, "admin_session": bot_session}


BOOTSTRAP = init_db()
BOT_TOKEN = BOOTSTRAP["bot_token"]
BOT_SESSION = BOOTSTRAP["admin_session"]


def get_user_by_session(sid):
    if not sid:
        return None
    conn = db()
    row = conn.execute(
        """
        select users.username, users.role, users.token
        from sessions join users on sessions.username = users.username
        where sessions.sid = ?
        """,
        (sid,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def get_user_by_token(token):
    if not token:
        return None
    conn = db()
    row = conn.execute(
        "select username, role, token from users where token = ?",
        (token,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def get_user_by_username(username):
    conn = db()
    row = conn.execute(
        "select username, password_hash, role, token from users where username = ?",
        (username,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def session_user():
    return get_user_by_session(request.cookies.get("session"))


def bearer_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return get_user_by_token(auth[7:].strip())


def _api_path(path, name):
    return (
        path == f"/api/{name}" or path.startswith(f"/api/{name}/")
        or path == f"/fr/api/{name}" or path.startswith(f"/fr/api/{name}/")
    )


@app.before_request
def middleware():
    path = request.path

    if _api_path(path, "me"):
        if session_user() is None:
            return jsonify(error="unauthorized"), 401
    elif _api_path(path, "admin"):
        user = bearer_user()
        if user is None:
            return jsonify(error="unauthorized"), 401
        if user["role"] != "admin":
            return jsonify(error="forbidden"), 403
        g.user = user


@app.after_request
def cache_control(response):
    path = request.path
    if path.startswith("/api/") or _api_path(path, "admin"):
        response.headers["Cache-Control"] = "private, no-store"
    return response



def page(title, body_template, user=None, lang="en", **ctx):
    if lang == "fr":
        subtitle = "Restauration universitaire"
        footer = "Cite 6 Resto - Service de restauration universitaire. Ouvert tous les jours pour les résidents inscrits."
        html_lang = "fr"
    else:
        subtitle = "University Residence Dining"
        footer = "Cite 6 Resto - University Residence Services. Open daily for registered residents."
        html_lang = "en"
    body = render_template(body_template, user=user, lang=lang, **ctx)
    return render_template("layout.html", title=title, body=body, user=user, lang=lang, subtitle=subtitle, footer=footer, html_lang=html_lang)


@app.get("/")
def index():
    return page("Cite 6 Resto - Home", "home.html", user=session_user())


@app.get("/menu")
def menu():
    return page("Cite 6 Resto - Menu", "menu.html", user=session_user())


@app.get("/fr/")
def index_fr():
    return page("Cité 6 Resto - Accueil", "home_fr.html", user=None, lang="fr")


@app.get("/fr/menu")
def menu_fr():
    return page("Cité 6 Resto - Menu", "menu_fr.html", user=None, lang="fr")


@app.get("/dashboard")
def dashboard():
    user = session_user()
    if user is None:
        return redirect("/login")
    mine = [r for r in RESERVATIONS if r["user"] == user["username"]]
    rows = list(reversed(mine[-10:]))
    return page("Cite 6 Resto - Reservations", "dashboard.html", user=user, rows=rows, staff_portal_url=STAFF_PORTAL_URL)


@app.post("/reserve")
def reserve():
    user = session_user()
    if user is None:
        return redirect("/login")
    day = (request.form.get("day") or "").strip()
    meal = (request.form.get("meal") or "").strip()
    note = (request.form.get("note") or "").strip()[:120]
    if day and meal in ("Lunch", "Dinner"):
        RESERVATIONS.append({"user": user["username"], "day": day, "meal": meal, "note": note, "status": "Confirmed"})
    return redirect("/dashboard")


@app.get("/feedback")
def feedback_page():
    return page("Cite 6 Resto - Feedback", "feedback.html", user=session_user())


@app.post("/feedback")
def feedback():
    request.get_data()
    if request.form.get("message"):
        return page("Cite 6 Resto - Feedback", "feedback_sent.html", user=session_user())
    return "ok"


@app.get("/register")
def register():
    if session_user():
        return redirect("/dashboard")
    return page("Cite 6 Resto - Register", "register.html")


@app.post("/register")
def register_post():
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    if not username or not password:
        return page("Cite 6 Resto - Register", "message.html", error="Username and password are required.", back_url="/register"), 400
    if len(username) > 40 or len(password) > 120:
        return page("Cite 6 Resto - Register", "message.html", error="Invalid username or password length.", back_url="/register"), 400
    conn = db()
    exists = conn.execute("select username from users where username = ?", (username,)).fetchone()
    if exists:
        conn.close()
        return page("Cite 6 Resto - Register", "message.html", error="Username already exists.", back_url="/register"), 409
    token = secrets.token_urlsafe(24)
    conn.execute(
        "insert into users(username, password_hash, role, token) values (?, ?, ?, ?)",
        (username, generate_password_hash(password), "user", token),
    )
    sid = secrets.token_urlsafe(24)
    conn.execute("insert into sessions(sid, username) values (?, ?)", (sid, username))
    conn.commit()
    conn.close()
    response = redirect("/dashboard")
    response.set_cookie("session", sid, httponly=True, samesite="Lax", path="/")
    return response


@app.get("/status/")
@app.get("/status")
def status_page():
    msg = request.args.get("msg", "All systems operational.")
    return render_template("status.html", msg=msg)


@app.get("/login")
def login():
    if session_user():
        return redirect("/dashboard")
    return page("Cite 6 Resto - Sign in", "login.html")


def create_login_session(user):
    sid = BOT_SESSION if user["username"] == BOT_USER else secrets.token_urlsafe(24)
    conn = db()
    conn.execute("delete from sessions where username = ?", (user["username"],))
    conn.execute("insert into sessions(sid, username) values (?, ?)", (sid, user["username"]))
    conn.commit()
    conn.close()
    response = redirect("/dashboard")
    response.set_cookie("session", sid, httponly=True, samesite="Lax", path="/")
    return response


@app.post("/login")
def login_post():
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    user = get_user_by_username(username)
    if user is None or not check_password_hash(user["password_hash"], password):
        return page("Cite 6 Resto - Sign in", "message.html", error="Invalid username or password.", back_url="/login"), 401
    return create_login_session(user)


@app.post("/login/token")
def login_token():
    token = (request.form.get("token") or "").strip()
    user = get_user_by_token(token)
    if user is None:
        return page("Cite 6 Resto - Sign in", "message.html", error="Invalid access token.", back_url="/login"), 401
    return create_login_session(user)


@app.get("/internal/bootstrap")
def internal_bootstrap():
    return jsonify(bot_token=BOT_TOKEN, admin_session=BOT_SESSION)


@app.get("/logout")
def logout():
    sid = request.cookies.get("session")
    if sid and sid != BOT_SESSION:
        conn = db()
        conn.execute("delete from sessions where sid = ?", (sid,))
        conn.commit()
        conn.close()
    response = redirect("/")
    response.delete_cookie("session")
    return response


def me():
    user = session_user()
    if user is None:
        return jsonify(error="unauthorized"), 401
    return jsonify(user=user["username"], role=user["role"], token=user["token"])


def admin_reservations():
    rows = list(reversed(RESERVATIONS[-20:]))
    return jsonify(
        user=g.user["username"],
        role=g.user["role"],
        total=len(RESERVATIONS),
        reservations=rows,
    )


for _prefix in ("", "/fr"):
    for _name, _view in (("me", me), ("admin/reservations", admin_reservations)):
        endpoint = _name.replace("/", "_")
        if _prefix:
            endpoint = f"{endpoint}_fr"
        app.add_url_rule(f"{_prefix}/api/{_name}", endpoint=endpoint, view_func=_view)


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
