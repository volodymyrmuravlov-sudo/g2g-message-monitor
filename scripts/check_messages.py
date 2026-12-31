"""Watch the G2G chat list for new/changed messages and alert via Telegram.

Runs as one long-lived session (a single Playwright page left open for
hours, like a real browser tab) instead of restarting a fresh browser every
few minutes. This matters because G2G's SPA checks the stored accessToken's
expiry client-side on every fresh page load/navigation and redirects
straight to /login if it's stale - before ever getting a chance to run its
own normal "401 on an API call -> silently refresh" logic. That logic only
ever fires for a session that's already past the login gate and stays open,
exactly like a human leaving a tab open. So we do the same: load once, never
reload, and just keep re-reading the already-rendered DOM.

State (a SHA-256 hash per visible conversation row: name + last message) is
persisted to state.json in the repo, and committed/pushed periodically
during the watch (not only at the end) so a crash never loses more than one
commit interval's worth of progress. Only hashes are stored - never the raw
message text - since this file lives in git history.
"""
import base64
import hashlib
import json
import os
import random
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
from nacl import encoding, public
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parent.parent
STATE_FILE = REPO_ROOT / "state.json"

INBOX_URL = os.environ.get("G2G_INBOX_URL", "https://www.g2g.com/chat/#/")

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID")

GH_PAT_SECRETS = os.environ.get("GH_PAT_SECRETS")
GITHUB_REPOSITORY = os.environ.get("GITHUB_REPOSITORY")  # "owner/repo", set by Actions

# Keep comfortably under GitHub Actions' 6-hour job limit so the script
# always has time to exit cleanly (final commit/push) instead of being
# killed mid-cycle.
MAX_RUNTIME_SECONDS = int(os.environ.get("G2G_MAX_RUNTIME_SECONDS", str(5 * 3600 + 30 * 60)))
POLL_INTERVAL_SECONDS = int(os.environ.get("G2G_POLL_INTERVAL_SECONDS", "90"))
STATE_COMMIT_INTERVAL_SECONDS = int(os.environ.get("G2G_STATE_COMMIT_INTERVAL_SECONDS", "600"))

# Reads every conversation row currently rendered in the G2G chat sidebar.
# Row structure (confirmed from the live site):
#   .g-channel-item--main  -> contains sender name + last-message preview
#   .g-channel-item--side  -> contains the last-message timestamp
# Both are direct children of the same (unnamed) row wrapper.
FINGERPRINT_JS = """
() => Array.from(document.querySelectorAll('.g-channel-item--main')).map(mainEl => {
    const row = mainEl.parentElement;
    const side = row ? row.querySelector('.g-channel-item--side') : null;
    const name = row ? row.querySelector('.text-dark') : null;
    return {
        name: name ? name.innerText.trim() : '',
        text: mainEl.innerText.trim(),
        time: side ? side.innerText.trim() : '',
    };
})
"""


def load_state() -> dict:
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    return {"known_fingerprints": [], "last_unread_counter": 0}


def save_state(state: dict) -> None:
    STATE_FILE.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")


def commit_and_push_state() -> None:
    """Commit+push state.json if it changed. Called periodically during a
    long watch session (not just at the end), so a mid-session crash or a
    forced job timeout never loses more than one commit interval's worth of
    already-detected messages. Mirrors the retry-with-rebase logic the
    workflow's own final "Commit state" step uses, since this is now doing
    the same job mid-run instead of only once after the process exits."""
    try:
        subprocess.run(["git", "add", "state.json"], cwd=REPO_ROOT, check=True)
        diff = subprocess.run(["git", "diff", "--staged", "--quiet"], cwd=REPO_ROOT)
        if diff.returncode == 0:
            return
        subprocess.run(["git", "commit", "-m", "Update state [skip ci]"], cwd=REPO_ROOT, check=True)
        for attempt in range(5):
            push = subprocess.run(["git", "push"], cwd=REPO_ROOT)
            if push.returncode == 0:
                print("DEBUG: state committed and pushed")
                return
            subprocess.run(["git", "fetch", "origin", "master"], cwd=REPO_ROOT)
            rebase = subprocess.run(["git", "rebase", "origin/master"], cwd=REPO_ROOT)
            if rebase.returncode != 0:
                subprocess.run(["git", "rebase", "--abort"], cwd=REPO_ROOT)
                print("WARNING: rebase conflict while pushing state, will retry next commit interval")
                return
            time.sleep(random.uniform(1, 4))
        print("WARNING: failed to push state after 5 attempts, will retry next commit interval")
    except Exception as exc:
        print(f"WARNING: commit/push of state.json failed: {exc}")


def parse_cookie_editor_json(raw: str) -> list[dict]:
    """Convert a Cookie-Editor / EditThisCookie JSON export into Playwright cookie dicts."""
    exported = json.loads(raw)
    same_site_map = {
        "no_restriction": "None",
        "unspecified": "Lax",
        "lax": "Lax",
        "strict": "Strict",
        "none": "None",
    }
    cookies = []
    for c in exported:
        same_site_raw = str(c.get("sameSite", "lax")).lower()
        cookies.append({
            "name": c["name"],
            "value": c["value"],
            "domain": c["domain"],
            "path": c.get("path", "/"),
            "expires": c.get("expirationDate", -1) if not c.get("session") else -1,
            "httpOnly": c.get("httpOnly", False),
            "secure": c.get("secure", True),
            "sameSite": same_site_map.get(same_site_raw, "Lax"),
        })
    return cookies


def load_cookies(raw: str) -> list[dict]:
    """G2G_COOKIES_JSON holds either a manual Cookie-Editor export (has
    "expirationDate") or a cookie list we persisted ourselves from a prior
    session's context.storage_state() (already Playwright-native) - accept
    either so a manual re-export always keeps working as a fallback."""
    parsed = json.loads(raw)
    if parsed and "expirationDate" in parsed[0]:
        return parse_cookie_editor_json(raw)
    return parsed


def build_storage_state(cookies: list[dict], local_storage_raw: str) -> dict:
    """Combine Playwright cookies with a JSON.stringify(localStorage) dump into
    Playwright's native storage_state format, so the browser context looks
    fully logged in (G2G keeps its auth JWT in localStorage, not cookies)."""
    local_storage: dict = json.loads(local_storage_raw)
    return {
        "cookies": cookies,
        "origins": [
            {
                "origin": "https://www.g2g.com",
                "localStorage": [
                    {"name": k, "value": v} for k, v in local_storage.items()
                ],
            }
        ],
    }


def github_update_secret(name: str, value: str) -> bool:
    """Set a repo secret via the GitHub API (client-side sealed-box
    encryption, as required by the Secrets API). Requires GH_PAT_SECRETS to
    have "Secrets: Read and write" permission on this repo."""
    if not GH_PAT_SECRETS or not GITHUB_REPOSITORY:
        print("WARNING: GH_PAT_SECRETS/GITHUB_REPOSITORY not set, cannot persist refreshed session")
        return False
    headers = {
        "Authorization": f"Bearer {GH_PAT_SECRETS}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    try:
        key_resp = requests.get(
            f"https://api.github.com/repos/{GITHUB_REPOSITORY}/actions/secrets/public-key",
            headers=headers, timeout=15,
        )
        key_resp.raise_for_status()
        key_data = key_resp.json()
        public_key = public.PublicKey(key_data["key"], encoding.Base64Encoder())
        sealed_box = public.SealedBox(public_key)
        encrypted = sealed_box.encrypt(value.encode("utf-8"))
        encrypted_b64 = base64.b64encode(encrypted).decode("utf-8")

        put_resp = requests.put(
            f"https://api.github.com/repos/{GITHUB_REPOSITORY}/actions/secrets/{name}",
            headers=headers,
            json={"encrypted_value": encrypted_b64, "key_id": key_data["key_id"]},
            timeout=15,
        )
        put_resp.raise_for_status()
        return True
    except Exception as exc:
        print(f"WARNING: failed to update secret {name}: {exc}")
        return False


def persist_refreshed_session(context, cookies: list[dict], local_storage: dict) -> None:
    """G2G's own frontend does whatever session housekeeping it normally
    does for a long-lived browser tab (including silently calling its own
    refresh_access when an API call 401s on a stale accessToken) - we never
    call that endpoint ourselves. Just harvest whatever state the real
    browser ends up with, from time to time, and persist it back to the
    GitHub secrets, so a fresh watch session started later (after this job
    ends) begins from the freshest available state rather than the
    original export."""
    try:
        fresh = context.storage_state()
    except Exception as exc:
        print(f"WARNING: failed to read refreshed session state: {exc}")
        return

    fresh_cookies = fresh.get("cookies", [])
    fresh_local_storage = {}
    for origin in fresh.get("origins", []):
        if origin.get("origin") == "https://www.g2g.com":
            fresh_local_storage = {item["name"]: item["value"] for item in origin.get("localStorage", [])}

    new_access_token = fresh_local_storage.get("accessToken")
    if new_access_token and new_access_token != local_storage.get("accessToken"):
        local_storage["accessToken"] = new_access_token
        if github_update_secret("G2G_LOCAL_STORAGE_JSON", json.dumps(fresh_local_storage)):
            print("DEBUG: persisted refreshed accessToken")

    tracked_cookie_names = ("refresh_token", "active_device_token", "long_lived_token")
    old_by_name = {c["name"]: c["value"] for c in cookies}
    new_by_name = {c["name"]: c["value"] for c in fresh_cookies}
    if any(new_by_name.get(n) != old_by_name.get(n) for n in tracked_cookie_names):
        cookies[:] = fresh_cookies
        if github_update_secret("G2G_COOKIES_JSON", json.dumps(fresh_cookies)):
            print("DEBUG: persisted rotated session cookies")


def get_unread_counter(page) -> int | None:
    raw = page.evaluate("() => localStorage.getItem('chatUnread')")
    if not raw:
        return None
    try:
        return json.loads(raw).get("counter")
    except (json.JSONDecodeError, AttributeError):
        return None


def translate_to_uk(text: str) -> str:
    """Best-effort translation to Ukrainian via MyMemory's free public API
    (no key/signup needed, auto-detects source language). Falls back to the
    original text on any failure so a translation hiccup never blocks the
    alert."""
    if not text.strip():
        return text
    try:
        resp = requests.get(
            "https://api.mymemory.translated.net/get",
            params={"q": text[:490], "langpair": "autodetect|uk"},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("responseStatus") != 200:
            return text
        translated = data["responseData"]["translatedText"]
        # MyMemory returns this exact phrase (not a translation) when the
        # detected source language is already Ukrainian - the text was
        # already in Ukrainian, so just keep it as-is.
        if translated.strip().upper() == "PLEASE SELECT TWO DISTINCT LANGUAGES":
            return text
        return translated
    except Exception as exc:
        print(f"WARNING: translation failed: {exc}")
        return text


def message_preview(row: dict) -> str:
    """The message-preview part of row['text'], without the sender name
    (which is joined in front of it via a newline in the DOM)."""
    parts = row["text"].split("\n", 1)
    return parts[1].strip() if len(parts) > 1 else row["text"]


def send_telegram(text: str) -> None:
    # A Telegram delivery failure (bad token, Telegram outage, etc.) must
    # never crash the run - that would skip saving state.json and leave the
    # bot stuck re-detecting (and failing to report) the same messages on
    # every future run. Log it and move on instead.
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        print("Telegram secrets missing, skipping alert:", text)
        return
    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            json={"chat_id": TELEGRAM_CHAT_ID, "text": text},
            timeout=15,
        )
        resp.raise_for_status()
    except Exception as exc:
        print(f"WARNING: Telegram send failed: {exc}")


def get_conversation_rows(page) -> list[dict]:
    return page.evaluate(FINGERPRINT_JS)


def fingerprint(row: dict) -> str:
    # Deliberately excludes row["time"]: G2G's displayed date for a row is
    # recomputed on each render and can flip by a day between two checks
    # for the exact same message, which made stable old conversations look
    # "changed" for no real reason. Name + message text is what actually
    # identifies a distinct message.
    raw = f"{row['name']}|{row['text']}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def last_message_is_own(row: dict) -> bool:
    """True if the row's last-message preview is one you sent yourself
    (G2G prefixes it with 'Ви:' in this account's UI language) rather than
    an incoming message from the other side."""
    return message_preview(row).startswith(("Ви:", "You:"))


SYSTEM_ROW_NAME_MARKERS = (
    "g2g адмінstars", "g2g adminstars",
    "game accounts",  # the "Game Accounts" group chat is G2G's weekly admin ad blast, not a buyer
)
SYSTEM_ROW_TEXT_MARKERS = (
    "заблокували цього користувача",  # "you blocked this user"
    "blocked this user",
    "обліковий запис заблоковано",  # "account suspended"
    "account suspended",
    "ласкаво просимо!",  # G2G's own admin welcome message
    "welcome!",
    "dear seller,",  # G2G Адмін's recurring weekly promo broadcast (e.g. "we have added the below games")
    "шановн",  # Ukrainian-rendered variants of the same "Dear Seller/Customer, ..." admin broadcast prefix
    "top-selling offers",  # G2G's own "listing recommendations" bot spam, sent from randomized-looking usernames
    "you're not listing yet",
)


def is_system_row(row: dict) -> bool:
    """True for G2G's own platform/admin rows (blocked-user notices, account
    status, the admin welcome message) - never real buyer conversations, and
    prone to flaky name/time scraping that causes false "changed" hits."""
    name = row["name"].strip().lower()
    if not name or name in SYSTEM_ROW_NAME_MARKERS:
        return True
    preview = message_preview(row).lower()
    return any(marker in preview for marker in SYSTEM_ROW_TEXT_MARKERS)


def scrape_page(page) -> tuple[int | None, list[dict]]:
    counter = get_unread_counter(page)
    try:
        page.wait_for_selector(".g-channel-item--main", timeout=20000)
        rows = get_conversation_rows(page)
    except Exception:
        rows = []
        print("WARNING: conversation rows not found on page")
    return counter, rows


def run_poll_cycle(page, state: dict, known: set, last_counter: int) -> tuple[set, int, bool]:
    """One scrape-and-alert pass over the already-rendered, already-open
    page. Returns the updated (known_fingerprints, last_unread_counter,
    login_detected) - the caller breaks out of the watch loop and runs its
    normal session-failure handling when login_detected is true."""
    counter, rows = scrape_page(page)
    current_fps = {fingerprint(r): r for r in rows}
    changed_fps = set(current_fps) - known if rows else set()
    new_fps = {
        fp for fp in changed_fps
        if not last_message_is_own(current_fps[fp]) and not is_system_row(current_fps[fp])
    }
    counter_increased = counter is not None and counter > last_counter

    if counter_increased and not new_fps and rows:
        # G2G's own unread counter ticked up but nothing in the already-open
        # page's DOM changed - since we deliberately never reload during a
        # normal cycle (reloading re-triggers the SPA's client-side token
        # expiry check and risks a false "session expired"), the sidebar may
        # simply not be live-updating in place. Reload once to double-check
        # with fresh content before concluding there's nothing to report.
        print("DEBUG: counter increased but no new row detected - reloading once to double-check")
        try:
            page.reload(timeout=45000)
            page.wait_for_load_state("networkidle", timeout=15000)
        except Exception:
            pass
        page.wait_for_timeout(2000)
        if "login" in page.url.lower() or "sign" in page.url.lower():
            return known, last_counter, True
        counter, rows = scrape_page(page)
        current_fps = {fingerprint(r): r for r in rows}
        changed_fps = set(current_fps) - known if rows else set()
        new_fps = {
            fp for fp in changed_fps
            if not last_message_is_own(current_fps[fp]) and not is_system_row(current_fps[fp])
        }
        counter_increased = counter is not None and counter > last_counter

    # Only fall back to the counter when rows couldn't be scraped at all -
    # G2G's own unread counter also goes up for admin/ad broadcasts (e.g.
    # the weekly "Dear Seller, we have added..." message), which is_system_row
    # already excludes from new_fps, so counter_increased alone must not
    # re-introduce an alert for those when we *did* see the rows.
    alert_trigger = bool(new_fps) or (counter_increased and not rows)

    print(
        f"DEBUG chatUnread counter: {counter}. Rows seen: {len(rows)}, changed: {len(changed_fps)}, "
        f"new (excluding own replies): {len(new_fps)}, counter increased: {counter_increased}"
    )

    if known and alert_trigger:
        lines = []
        for fp in list(new_fps)[:5]:
            r = current_fps[fp]
            preview = message_preview(r)[:300]
            translated = translate_to_uk(preview)
            if translated.strip() == preview.strip():
                lines.append(f"{r['name']} ({r['time']}):\n{preview}")
            else:
                lines.append(f"{r['name']} ({r['time']}):\n{translated}\n(ориг.: {preview})")
        header = f"📩 G2G: новое сообщение! Непрочитано: {counter}" if counter is not None else "📩 G2G: новое сообщение!"
        body = "\n\n".join(lines) if lines else INBOX_URL
        send_telegram(f"{header}\n\n{body}")

    if rows:
        known = set(current_fps.keys())
        state["known_fingerprints"] = list(known)
    if counter is not None:
        last_counter = counter
        state["last_unread_counter"] = counter
    state["last_checked_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    save_state(state)
    return known, last_counter, False


def main() -> int:
    cookies_raw = os.environ.get("G2G_COOKIES_JSON")
    local_storage_raw = os.environ.get("G2G_LOCAL_STORAGE_JSON")
    if not cookies_raw or not local_storage_raw:
        print("G2G_COOKIES_JSON / G2G_LOCAL_STORAGE_JSON secret is not set.", file=sys.stderr)
        return 1

    cookies = load_cookies(cookies_raw)
    local_storage = json.loads(local_storage_raw)

    storage_state = build_storage_state(cookies, json.dumps(local_storage))
    state = load_state()
    known = set(state.get("known_fingerprints", []))
    last_counter = state.get("last_unread_counter", 0)

    start_time = time.monotonic()
    last_commit_time = start_time

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        # Pin the UI language to Ukrainian - without this, a fresh browser
        # context sometimes renders G2G in English instead (matching the
        # account's g2g_regional cookie), which made every row's text look
        # "changed" between runs and triggered false new-message alerts.
        context = browser.new_context(
            storage_state=storage_state,
            locale="uk-UA",
            extra_http_headers={"Accept-Language": "uk-UA,uk;q=0.9"},
        )
        page = context.new_page()
        page.goto(INBOX_URL, timeout=45000)
        page.wait_for_timeout(3000)
        try:
            page.wait_for_load_state("networkidle", timeout=15000)
        except Exception:
            pass
        page.wait_for_timeout(2000)

        print(f"DEBUG landed on: {page.url}")
        try:
            print(f"DEBUG title: {page.title()}")
        except Exception as exc:
            print(f"DEBUG title unavailable: {exc}")

        def handle_login_failure() -> None:
            # Only alert once this has happened on two watch sessions in a
            # row - a single occurrence is almost always a transient hiccup
            # that resolves itself on the very next session, and alerting on
            # it just causes unnecessary panic.
            failures = state.get("consecutive_login_failures", 0) + 1
            state["consecutive_login_failures"] = failures
            save_state(state)
            if failures >= 2:
                send_telegram(
                    "⚠️ G2G monitor: сессия истекла (редирект на страницу входа), "
                    f"не восстановилась за {failures} запусков подряд. "
                    "Нужно обновить cookies и localStorage в GitHub Secrets."
                )

        exit_code = 0
        while True:
            current_url = page.url
            if "login" in current_url.lower() or "sign" in current_url.lower():
                handle_login_failure()
                exit_code = 1
                break

            state["consecutive_login_failures"] = 0
            known, last_counter, login_detected = run_poll_cycle(page, state, known, last_counter)
            if login_detected:
                handle_login_failure()
                exit_code = 1
                break

            if time.monotonic() - last_commit_time > STATE_COMMIT_INTERVAL_SECONDS:
                persist_refreshed_session(context, cookies, local_storage)
                commit_and_push_state()
                last_commit_time = time.monotonic()

            if time.monotonic() - start_time > MAX_RUNTIME_SECONDS:
                print("DEBUG: max watch-session runtime reached, ending cleanly")
                break

            time.sleep(POLL_INTERVAL_SECONDS)

        persist_refreshed_session(context, cookies, local_storage)
        browser.close()

    commit_and_push_state()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
