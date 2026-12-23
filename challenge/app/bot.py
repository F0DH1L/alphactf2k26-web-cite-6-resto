import json
import os
import time
from datetime import datetime, timezone
from urllib.request import urlopen

from h2client import h2_request

HOST = os.environ.get("PROXY_HOST", "reverse-proxy")
PORT = int(os.environ.get("PROXY_PORT", "8080"))
INTERVAL = float(os.environ.get("BOT_INTERVAL", "5"))
LOG_FILE = os.environ.get("BOT_LOG_FILE", "/tmp/bot.log")
APP_BOOTSTRAP_URL = os.environ.get("APP_BOOTSTRAP_URL", "http://127.0.0.1:8000/internal/bootstrap")
AUTHORITY = os.environ.get("BOT_AUTHORITY", "resto.cite6.local")


def log(msg):
    line = f"{datetime.now(timezone.utc).isoformat()} {msg}"
    print(line, flush=True)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception as e:
        print(f"[bot] log write error: {e!r}", flush=True)


def header_map(headers):
    if isinstance(headers, dict):
        return {str(k).lower(): str(v) for k, v in headers.items()}
    return {str(k).lower(): str(v) for k, v in headers}


def fetch_session():
    while True:
        try:
            with urlopen(APP_BOOTSTRAP_URL, timeout=5) as r:
                data = json.loads(r.read().decode())
            session = data["admin_session"]
            log(f"[bot] loaded session from bootstrap")
            return session
        except Exception as e:
            log(f"[bot] bootstrap not ready: {e!r}")
            time.sleep(2)


SESSION = fetch_session()
log(f"[bot] checking reservations dashboard at http://{HOST}:{PORT}/dashboard every {INTERVAL}s log={LOG_FILE}")
# wait for local app to be ready
import urllib.error
for _ in range(60):
    try:
        urlopen("http://127.0.0.1:8000/", timeout=2).read()
        break
    except Exception:
        time.sleep(1)

while True:
    try:
        status, headers, body = h2_request(
            HOST,
            PORT,
            "GET",
            "/dashboard",
            headers={
                "cookie": f"session={SESSION}",
                "user-agent": "cite6-resto-bot/1.0",
            },
            authority=AUTHORITY,
            timeout=10,
        )
        h = header_map(headers)
        location = h.get("location", "")
        ctype = h.get("content-type", "")
        log(
            f"[bot] dashboard check status={status} bytes={len(body)} "
            f"location={location!r} content-type={ctype!r}"
        )
    except Exception as e:
        log(f"[bot] poll error: {e!r}")
    time.sleep(INTERVAL)
