import json
import os
import time

import requests
from playwright.sync_api import sync_playwright

APP_URL = os.environ.get("APP_URL", "http://127.0.0.1:8002")
BOOTSTRAP_FILE = os.environ.get("BOOTSTRAP_FILE", "/data/bootstrap.json")
POLL_INTERVAL = float(os.environ.get("POLL_INTERVAL", "5"))
FLAG = os.environ.get("FLAG", "Alphactf{local_test}")


def log(msg):
    print(msg, flush=True)


def fetch_bootstrap():
    while True:
        try:
            with open(BOOTSTRAP_FILE) as f:
                data = json.load(f)
            log("[adminbot] loaded bootstrap config")
            return data
        except Exception as e:
            log(f"[adminbot] bootstrap not ready: {e!r}")
            time.sleep(2)


def mark_reviewed_review(review_id, admin_api_token):
    try:
        requests.post(
            f"{APP_URL}/internal/reviews/{review_id}/reviewed",
            headers={"X-Admin-Token": admin_api_token},
            timeout=5,
        )
    except Exception as e:
        log(f"[adminbot] mark reviewed error: {e!r}")


def try_bot_login(page):
    try:
        url = page.url
        if "/status" not in url:
            return False
        status = page.evaluate(
            """async (token) => {
                const r = await fetch('/bot/login', {
                    method: 'POST',
                    credentials: 'include',
                    headers: {'content-type': 'application/json'},
                    body: JSON.stringify({token})
                });
                return r.status;
            }""",
            FLAG,
        )
        log(f"[adminbot] bot/login status={status} on {url}")
        return status == 200
    except Exception as e:
        log(f"[adminbot] bot/login error: {e!r}")
        return False


def handle_review(page, review, cfg):
    rid = review.get("id")
    ref = str(review.get("ticket_ref") or "").strip()
    if not ref:
        mark_reviewed_review(rid, cfg["admin_api_token"])
        return
    url = f"{APP_URL}/tickets/{ref}"
    log(f"[adminbot] visiting review {rid}: {url}")
    try:
        page.goto(url, wait_until="domcontentloaded", timeout=10000)
        page.wait_for_timeout(1000)
        for i in range(8):
            log(f"[adminbot] step {i} url={page.url}")
            if "/status" in page.url:
                page.wait_for_timeout(1000)
                try_bot_login(page)
            if "/login" in page.url:
                log(f"[adminbot] login page detected at {page.url}")
                try:
                    page.fill('input[name="username"]', cfg["admin_user"])
                    page.fill('input[name="password"]', cfg["admin_pass"])
                    page.click('button[type="submit"]')
                    page.wait_for_load_state("domcontentloaded", timeout=10000)
                    page.wait_for_timeout(1000)
                except Exception as e:
                    log(f"[adminbot] login step error: {e!r}")
                continue
            try:
                page.wait_for_url("**/login*", timeout=2000)
                continue
            except Exception:
                pass
            if "/status" in page.url:
                try_bot_login(page)
                try:
                    page.goto(f"{APP_URL}/login", wait_until="domcontentloaded", timeout=10000)
                    page.wait_for_timeout(1000)
                except Exception:
                    pass
                continue
            if "/login" not in page.url:
                try:
                    page.goto(f"{APP_URL}/login", wait_until="domcontentloaded", timeout=10000)
                    page.wait_for_timeout(1000)
                except Exception:
                    pass
    except Exception as e:
        log(f"[adminbot] review {rid} error: {e!r}")
    finally:
        try:
            if "/status" in page.url:
                try_bot_login(page)
        except Exception:
            pass
        mark_reviewed_review(rid, cfg["admin_api_token"])


def main():
    cfg = fetch_bootstrap()
    log(f"[adminbot] polling {APP_URL} every {POLL_INTERVAL}s")
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        while True:
            try:
                r = requests.get(
                    f"{APP_URL}/internal/reviews",
                    headers={"X-Admin-Token": cfg["admin_api_token"]},
                    timeout=5,
                )
                r.raise_for_status()
                reviews = r.json()
                for review in reviews:
                    context = browser.new_context()
                    page = context.new_page()
                    try:
                        handle_review(page, review, cfg)
                    finally:
                        context.close()
            except Exception as e:
                log(f"[adminbot] poll error: {e!r}")
            time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
