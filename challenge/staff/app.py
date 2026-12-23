import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from html import escape
from urllib.parse import urlparse
from urllib.request import urlopen

from flask import Flask, g, jsonify, make_response, redirect, render_template, request

app = Flask(__name__)

FLAG = os.environ.get("FLAG", "Alphactf{local_test}")
DB_PATH = os.environ.get("DB_PATH", "/tmp/stage2.db")
STAGE1_BOOTSTRAP_URL = os.environ.get("STAGE1_BOOTSTRAP_URL", "http://app:8000/internal/bootstrap")
STATUS_PAGE_URL = os.environ.get("STATUS_PAGE_URL", "")
ALLOWED_URL_SUFFIXES = [s.strip().lower() for s in os.environ.get("ALLOWED_URL_SUFFIXES", "127.0.0.1").split(",") if s.strip()]
COOKIE_DOMAIN = os.environ.get("COOKIE_DOMAIN", "")
ADMIN_USER = "admin"

LOCK = threading.Lock()


def db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _fetch_stage1_bot_token():
    while True:
        try:
            with urlopen(STAGE1_BOOTSTRAP_URL, timeout=5) as r:
                data = json.loads(r.read().decode())
            return data["bot_token"]
        except Exception:
            time.sleep(2)


def init_db():
    conn = db()
    conn.execute("create table if not exists config(key text primary key, value text not null)")
    conn.execute("""create table if not exists sessions(
        sid text primary key,
        username text not null,
        role text not null,
        csrf text not null
    )""")
    conn.execute("""create table if not exists tickets(
        id integer primary key autoincrement,
        title text not null,
        body text not null,
        url text not null,
        status text not null,
        created text not null,
        token_hint text not null
    )""")
    conn.execute("""create table if not exists reviews(
        id integer primary key autoincrement,
        ticket_ref text not null,
        status text not null,
        created text not null,
        token_hint text not null
    )""")
    def cfg(key, factory):
        row = conn.execute("select value from config where key=?", (key,)).fetchone()
        if row:
            return row["value"]
        val = factory()
        conn.execute("insert into config(key,value) values (?,?)", (key, val))
        return val
    support_token = cfg("support_token", _fetch_stage1_bot_token)
    admin_api_token = cfg("admin_api_token", lambda: secrets.token_urlsafe(24))
    admin_pass = cfg("admin_pass", lambda: secrets.token_urlsafe(18))
    conn.commit()
    conn.close()
    return {"support_token": support_token, "admin_api_token": admin_api_token, "admin_pass": admin_pass}


BOOTSTRAP = init_db()
SUPPORT_TOKEN = BOOTSTRAP["support_token"]
ADMIN_API_TOKEN = BOOTSTRAP["admin_api_token"]
ADMIN_PASS = BOOTSTRAP["admin_pass"]

BOOTSTRAP_FILE = os.environ.get("BOOTSTRAP_FILE", "/data/bootstrap.json")
os.makedirs(os.path.dirname(BOOTSTRAP_FILE), exist_ok=True)
_tmp = BOOTSTRAP_FILE + ".tmp"
with open(_tmp, "w") as _f:
    json.dump({"admin_api_token": ADMIN_API_TOKEN, "admin_user": ADMIN_USER, "admin_pass": ADMIN_PASS}, _f)
os.replace(_tmp, BOOTSTRAP_FILE)

SCOPES = {
    SUPPORT_TOKEN: {"ticket:create"},
}


def now_iso():
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())


def page(title, body_template, user=None, **ctx):
    body = render_template(body_template, **ctx)
    return render_template("layout.html", title=title, body=body, user=user)


def get_session():
    sid = request.cookies.get("sid")
    if not sid:
        return None
    conn = db()
    row = conn.execute("select sid, username, role, csrf from sessions where sid=?", (sid,)).fetchone()
    conn.close()
    return dict(row) if row else None


def ensure_session():
    sid = request.cookies.get("sid")
    conn = db()
    sess = None
    if sid:
        row = conn.execute("select sid, username, role, csrf from sessions where sid=?", (sid,)).fetchone()
        sess = dict(row) if row else None
    if sess is None:
        sid = secrets.token_hex(16)
        sess = {"sid": sid, "username": "guest", "role": "anonymous", "csrf": secrets.token_hex(16)}
        conn.execute("insert into sessions(sid,username,role,csrf) values (?,?,?,?)", (sid, sess["username"], sess["role"], sess["csrf"]))
        conn.commit()
        g.new_sid = sid
    conn.close()
    g.sid = sid
    g.sess = sess
    return sess


@app.before_request
def _before():
    ensure_session()


def _cookie_domain_for_host():
    host = (request.host.split(":")[0] or "").lower()
    cd = (COOKIE_DOMAIN or "").strip().lower()
    if not cd:
        return None
    suf = cd.lstrip('.')
    if host == suf or host.endswith('.' + suf):
        return cd
    return None


@app.after_request
def _after(resp):
    new_sid = getattr(g, "new_sid", None)
    if new_sid:
        resp.set_cookie("sid", new_sid, httponly=False, samesite="Lax", path="/", domain=_cookie_domain_for_host())
    return resp


def require_bearer(scope=None):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None, (jsonify({"error": "missing bearer token"}), 401)
    token = auth.split(" ", 1)[1].strip()
    scopes = SCOPES.get(token)
    if scopes is None:
        return None, (jsonify({"error": "invalid token"}), 403)
    if scope and scope not in scopes:
        return None, (jsonify({"error": "insufficient scope", "scopes": sorted(scopes)}), 403)
    return token, None


def require_admin_api():
    token = request.headers.get("X-Admin-Token", "")
    if token != ADMIN_API_TOKEN:
        return jsonify({"error": "unauthorized"}), 401
    return None


@app.get("/")
def index():
    return page("Cite 6 Resto - Staff portal", "index.html", get_session())


@app.get("/portal")
def portal():
    return page("Support console", "portal_token.html", get_session())


@app.post("/portal")
def portal_post():
    token = (request.form.get("token") or "").strip()
    scopes = SCOPES.get(token)
    if not scopes:
        return page("Support console", "message.html", get_session(), message="Invalid token.", back_url="/portal"), 401
    conn = db()
    tickets = [dict(r) for r in conn.execute("select id,title,status,url,created from tickets where token_hint=? order by id desc limit 20", (token[-6:],)).fetchall()]
    conn.close()
    return page("Support console", "portal.html", get_session(), token=token, scopes=sorted(scopes), tickets=tickets, status_page_url=STATUS_PAGE_URL)


def _safe_return_to(value):
    value = (value or "").strip()
    if not value:
        return "/dashboard"
    if value.startswith("/"):
        return value
    p = urlparse(value)
    if p.scheme not in ("http", "https"):
        return "/dashboard"
    host = (p.hostname or "").lower()
    allowed = any(host == suf or host.endswith("." + suf) for suf in ALLOWED_URL_SUFFIXES)
    if not allowed:
        return "/dashboard"
    return value


@app.get("/login")
def login():
    sess = ensure_session()
    return_to = request.args.get("return_to", "/dashboard")
    return page("Staff login", "login.html", get_session(), csrf=sess["csrf"], return_to=return_to)


@app.post("/login")
def login_post():
    sess = ensure_session()
    if request.form.get("csrf") != sess.get("csrf"):
        return page("Login", "message.html", get_session(), message="Invalid CSRF."), 400
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    return_to = _safe_return_to(request.form.get("return_to", "/dashboard"))
    if username != ADMIN_USER or password != ADMIN_PASS:
        return page("Login", "message.html", get_session(), message="Invalid credentials.", back_url="/login", back_label="Try again"), 401
    conn = db()
    with LOCK:
        new_csrf = secrets.token_hex(16)
        conn.execute("update sessions set username=?, role=?, csrf=? where sid=?", (ADMIN_USER, "admin", new_csrf, g.sid))
        conn.commit()
    conn.close()
    g.sess["username"] = ADMIN_USER
    g.sess["role"] = "admin"
    g.sess["csrf"] = new_csrf
    return redirect(return_to)


@app.get("/logout")
def logout():
    sid = getattr(g, "sid", None)
    if sid:
        conn = db()
        with LOCK:
            conn.execute("delete from sessions where sid=?", (sid,))
            conn.commit()
        conn.close()
    resp = make_response(redirect("/"))
    resp.delete_cookie("sid", path="/")
    return resp


@app.get("/dashboard")
def dashboard():
    sess = get_session()
    if not sess or sess.get("role") != "admin":
        return redirect("/login")
    conn = db()
    tickets = [dict(r) for r in conn.execute("select id,title,status,url from tickets order by id desc").fetchall()]
    conn.close()
    return page("Dashboard", "dashboard.html", sess, tickets=tickets)


@app.get("/vault")
def vault():
    sess = get_session()
    if not sess or sess.get("role") != "admin":
        return make_response("Forbidden", 403)
    return make_response(FLAG, 200)


@app.post("/bot/login")
def bot_login():
    data = request.get_json(silent=True) or {}
    token = str(data.get("token") or request.form.get("token") or "")
    if not token or not hmac.compare_digest(token, FLAG):
        return jsonify({"error": "unauthorized"}), 401
    conn = db()
    with LOCK:
        conn.execute(
            "update sessions set username=?, role=?, csrf=? where sid=?",
            (ADMIN_USER, "admin", secrets.token_hex(16), g.sid),
        )
        conn.commit()
    conn.close()
    return jsonify({"ok": True, "role": "admin"})


def _form_or_json():
    data = request.get_json(silent=True)
    if isinstance(data, dict) and data:
        return data, False
    if request.form:
        return request.form, True
    return (data or {}), False


def _allowed_url(url):
    try:
        p = urlparse(url)
    except Exception:
        return False
    host = (p.hostname or "").lower()
    return p.scheme in ("http", "https") and any(host == suf or host.endswith("." + suf) for suf in ALLOWED_URL_SUFFIXES)


@app.post("/tickets")
def create_ticket():
    data, is_form = _form_or_json()
    token = (data.get("token") or "").strip() if is_form else None
    if token:
        scopes = SCOPES.get(token)
        if not scopes or "ticket:create" not in scopes:
            return page("Support console", "message.html", get_session(), message="Invalid token.", back_url="/portal"), 401
    else:
        token, err = require_bearer("ticket:create")
        if err:
            return err
    title = (data.get("title") or "issue").strip()[:120]
    body = (data.get("body") or "").strip()[:1000]
    url = (data.get("url") or "").strip()[:500]
    if url and not _allowed_url(url):
        err = jsonify({"error": "url host is not allowed"}), 400
        if request.form:
            return page("Support console", "message.html", get_session(), message="URL host is not allowed.", back_url="/portal"), 400
        return err
    conn = db()
    with LOCK:
        cur = conn.execute(
            "insert into tickets(title,body,url,status,created,token_hint) values (?,?,?,?,?,?)",
            (title, body, url, "open", now_iso(), token[-6:]),
        )
        conn.commit()
        tid = cur.lastrowid
    conn.close()
    if is_form:
        return page("Ticket created", "ticket_created.html", get_session(), tid=tid, token=token)
    return jsonify({"id": tid, "status": "open"})


@app.get("/tickets")
def list_tickets():
    token, err = require_bearer("ticket:create")
    if err:
        return err
    conn = db()
    rows = conn.execute("select id,title,body,url,status,created,token_hint from tickets order by id desc").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.get("/internal/tickets")
def internal_tickets():
    err = require_admin_api()
    if err:
        return err
    conn = db()
    rows = conn.execute("select id,title,body,url,status,created,token_hint from tickets where status='open' order by id asc").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.post("/internal/tickets/<int:tid>/reviewed")
def internal_reviewed(tid):
    err = require_admin_api()
    if err:
        return err
    conn = db()
    with LOCK:
        row = conn.execute("select id from tickets where id=?", (tid,)).fetchone()
        if not row:
            conn.close()
            return jsonify({"error": "not found"}), 404
        conn.execute("update tickets set status='reviewed' where id=?", (tid,))
        conn.commit()
    conn.close()
    return jsonify({"ok": True})


def _is_valid_ticket_ref(value):
    return value.isdigit() and 1 <= int(value) <= 10**9


@app.post("/reviews/submit")
def reviews_submit():
    data, is_form = _form_or_json()
    token = (data.get("token") or "").strip() if is_form else None
    if token:
        scopes = SCOPES.get(token)
        if not scopes or "ticket:create" not in scopes:
            return page("Support console", "message.html", get_session(), message="Invalid token.", back_url="/portal"), 401
    else:
        token, err = require_bearer("ticket:create")
        if err:
            return err
    ticket_ref = str(data.get("id") or "").strip()[:2000]
    if not ticket_ref:
        if is_form:
            return page("Support console", "message.html", get_session(), message="Missing ticket id.", back_url="/portal"), 400
        return jsonify({"error": "missing id"}), 400
    conn = db()
    with LOCK:
        cur = conn.execute(
            "insert into reviews(ticket_ref,status,created,token_hint) values (?,?,?,?)",
            (ticket_ref, "open", now_iso(), token[-6:]),
        )
        conn.commit()
        rid = cur.lastrowid
    conn.close()
    if is_form:
        return page("Review requested", "review_requested.html", get_session(), ticket_ref=ticket_ref)
    return jsonify({"id": rid, "status": "open", "ticket_id": ticket_ref})


@app.get("/internal/reviews")
def internal_reviews():
    err = require_admin_api()
    if err:
        return err
    conn = db()
    rows = conn.execute("select id,ticket_ref,status,created,token_hint from reviews where status='open' order by id asc").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.post("/internal/reviews/<int:rid>/reviewed")
def internal_reviewed_review(rid):
    err = require_admin_api()
    if err:
        return err
    conn = db()
    with LOCK:
        row = conn.execute("select id from reviews where id=?", (rid,)).fetchone()
        if not row:
            conn.close()
            return jsonify({"error": "not found"}), 404
        conn.execute("update reviews set status='reviewed' where id=?", (rid,))
        conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.get("/tickets/<path:ticket_ref>")
def ticket_open(ticket_ref):
    ticket_ref = (ticket_ref or "").strip()
    if not _is_valid_ticket_ref(ticket_ref):
        return make_response("Not found", 404)
    conn = db()
    row = conn.execute("select id,url from tickets where id=?", (int(ticket_ref),)).fetchone()
    conn.close()
    if not row:
        return make_response("Not found", 404)
    url = (row["url"] or "").strip()
    if not url:
        return page("Ticket", "ticket_no_url.html", get_session(), tid=row['id'])
    if not _allowed_url(url):
        return make_response("Blocked URL", 400)
    return redirect(url)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8002")))
