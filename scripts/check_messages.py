"""Check the G2G chat list for new/changed messages and alert via Telegram.

State (a SHA-256 hash per visible conversation row: name + last message +
time) is persisted to state.json in the repo, which the workflow commits
back after every run. Only hashes are stored - never the raw message text -
since this file lives in git history. Any row whose hash is new or changed
since the last run means a new message arrived in that conversation -
regardless of whether G2G moves it to the top of the list.
"""
import base64
import hashlib
import json
import os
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

G2G_USER_ID = os.environ.get("G2G_USER_ID")
GH_PAT_SECRETS = os.environ.get("GH_PAT_SECRETS")
GITHUB_REPOSITORY = os.environ.get("GITHUB_REPOSITORY")  # "owner/repo", set by Actions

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
    "expirationDate") or a cookie list persisted from a prior run's own
    context.storage_state() (already Playwright-native) - accept either so a
    manual re-export always keeps working as a fallback."""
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


# G2G's refresh_access endpoint returns HTTP 440 for a bare requests.post
# call regardless of headers/cookies sent (confirmed: full real-Chrome
# headers plus an explicit Cookie header still get 440), but a real browser
# tab succeeds - this fires the same call as an in-page fetch() from the
# already-authenticated Chromium page instead, so it carries the page's own
# TLS/HTTP fingerprint and automatic same-site cookie attachment rather than
# python-requests'.
REFRESH_ACCESS_JS = """
async ([currentAccessToken, userId, refreshToken, activeDeviceToken, longLivedToken]) => {
    try {
        const resp = await fetch('https://sls.g2g.com/user/refresh_access', {
            method: 'POST',
            credentials: 'include',
            headers: {
                'Authorization': currentAccessToken,
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                user_id: userId,
                refresh_token: refreshToken,
                active_device_token: activeDeviceToken,
                long_lived_token: longLivedToken,
            }),
        });
        const text = await resp.text();
        return {ok: resp.ok, status: resp.status, text};
    } catch (e) {
        return {ok: false, status: 0, text: String(e)};
    }
}
"""


def refresh_g2g_session(page, current_access_token: str) -> dict | None:
    """Call G2G's own token-refresh endpoint (the same one the site itself
    uses when an API call gets a 401) to get a fresh access_token and a
    rotated refresh_token, extending the session without ever needing a
    manual cookie/localStorage re-export. Returns the new token payload, or
    None if the refresh itself failed (caller falls back to the stored,
    possibly-stale session)."""
    session_raw = os.environ.get("G2G_SESSION_JSON")
    if not session_raw or not G2G_USER_ID:
        print("WARNING: G2G_SESSION_JSON/G2G_USER_ID not set, skipping session refresh")
        return None
    session = json.loads(session_raw)

    for attempt in range(3):
        try:
            result = page.evaluate(REFRESH_ACCESS_JS, [
                current_access_token,
                G2G_USER_ID,
                session["refresh_token"],
                session["active_device_token"],
                session["long_lived_token"],
            ])
            if not result.get("ok"):
                raise RuntimeError(f"HTTP {result.get('status')}: {result.get('text')}")
            payload = json.loads(result["text"])["payload"]

            new_session = {
                "refresh_token": payload["refresh_token"],
                "active_device_token": payload["active_device_token"],
                "long_lived_token": payload["long_lived_token"],
            }
            if new_session != session:
                github_update_secret("G2G_SESSION_JSON", json.dumps(new_session))

            return payload
        except Exception as exc:
            # G2G's refresh endpoint occasionally answers with a transient
            # 429/5xx. Retrying a couple of times within the same run avoids
            # falling back to the stale localStorage access token (which is
            # always already expired) and firing a false "session expired"
            # alert for what is really just a few seconds of rate limiting.
            print(f"WARNING: G2G session refresh attempt {attempt + 1}/3 failed: {exc}")
            if attempt < 2:
                time.sleep(5)
    return None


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

    with sync_playwright() as p:
        # Plain headless Chromium is trivially fingerprinted as automation
        # (navigator.webdriver, a handful of missing APIs) and G2G's backend
        # appears to reject the refresh_access call specifically from such a
        # browser - a manual, real-Chrome DevTools session succeeds with the
        # exact same request. These flags/overrides are the standard way to
        # make a headless browser present like a normal one; this remains
        # automation of the account's own session, not an attempt to defeat
        # any check meant to stop someone else from accessing this account.
        browser = p.chromium.launch(
            headless=True,
            args=["--disable-blink-features=AutomationControlled"],
        )
        # Pin the UI language to Ukrainian - without this, a fresh browser
        # context sometimes renders G2G in English instead (matching the
        # account's g2g_regional cookie), which made every row's text look
        # "changed" between runs and triggered false new-message alerts.
        context = browser.new_context(
            storage_state=storage_state,
            locale="uk-UA",
            extra_http_headers={"Accept-Language": "uk-UA,uk;q=0.9"},
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            ),
        )
        context.add_init_script(
            "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
        )
        page = context.new_page()
        page.goto(INBOX_URL, timeout=45000)
        page.wait_for_timeout(3000)

        refreshed = refresh_g2g_session(page, local_storage.get("accessToken", ""))
        if refreshed:
            local_storage["accessToken"] = refreshed["access_token"]
            page.evaluate(
                "token => localStorage.setItem('accessToken', token)",
                refreshed["access_token"],
            )
            print("DEBUG session refresh: success")
            page.reload(timeout=45000)
            page.wait_for_timeout(3000)
        else:
            print("DEBUG session refresh: failed, using stored session as-is")

        # When the stored session is actually invalid, G2G doesn't always
        # redirect immediately - it renders the chat shell first, then an
        # async auth check kicks in and navigates to /login a moment later.
        # Give that a chance to finish before trusting page.url, and never
        # let a mid-navigation read (which blows up with "Execution context
        # was destroyed") crash the whole run before we get to alert.
        try:
            page.wait_for_load_state("networkidle", timeout=10000)
        except Exception:
            pass

        current_url = page.url
        print(f"DEBUG landed on: {current_url}")
        try:
            print(f"DEBUG title: {page.title()}")
        except Exception as exc:
            print(f"DEBUG title unavailable: {exc}")

        if "login" in current_url.lower() or "sign" in current_url.lower():
            browser.close()
            # Only alert once this has happened on two runs in a row (~10
            # minutes) - a single redirect is almost always a transient
            # hiccup (e.g. G2G rate-limiting the refresh_access call for a
            # few seconds) that resolves itself on the very next run, and
            # alerting on it just causes unnecessary panic.
            failures = state.get("consecutive_login_failures", 0) + 1
            state["consecutive_login_failures"] = failures
            save_state(state)
            if failures >= 2:
                send_telegram(
                    "⚠️ G2G monitor: сессия истекла (редирект на страницу входа), "
                    f"не восстановилась за {failures} запусков подряд. "
                    "Нужно обновить cookies и localStorage в GitHub Secrets."
                )
            return 1

        state["consecutive_login_failures"] = 0

        counter = get_unread_counter(page)
        print(f"DEBUG chatUnread counter: {counter}")

        try:
            page.wait_for_selector(".g-channel-item--main", timeout=20000)
            rows = get_conversation_rows(page)
        except Exception:
            rows = []
            print("WARNING: conversation rows not found on page")

        browser.close()

    current_fps = {fingerprint(r): r for r in rows}
    changed_fps = set(current_fps) - known if rows else set()
    # Skip rows whose last message is one you sent yourself (e.g. replied
    # directly in G2G), and G2G's own system/admin rows (blocked-user
    # notices, account status, the admin welcome message) - neither is a
    # real incoming buyer message worth alerting on.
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
        f"Rows seen: {len(rows)}, changed: {len(changed_fps)}, "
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

    state["known_fingerprints"] = list(current_fps.keys()) if rows else state.get("known_fingerprints", [])
    if counter is not None:
        state["last_unread_counter"] = counter
    state["last_checked_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    save_state(state)
    return 0


if __name__ == "__main__":
    sys.exit(main())
