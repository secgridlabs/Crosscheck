"""Selenium harness for Crosscheck's end-to-end tests.

Patterns adapted from Detour's tests/e2e/run_e2e.py (open_privileged,
allow_private_windows, wait_for, click, download prefs).
"""

import json
import os
import socket
import time
import urllib.error
import urllib.request

from selenium import webdriver
from selenium.common.exceptions import WebDriverException
from selenium.webdriver.common.by import By
from selenium.webdriver.firefox.options import Options
from selenium.webdriver.firefox.service import Service

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
EXT_ID = "crosscheck@authz-tester"
UUID = "6c1d2e3f-4a5b-4c6d-8e7f-90a1b2c3d4e5"
BASE = f"moz-extension://{UUID}"


def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # TEST-NET; nothing is sent
        return s.getsockname()[0]
    finally:
        s.close()


LAN = lan_ip()
APP = f"http://{LAN}:18200"
OTHER = f"http://{LAN}:18201"
SCOPE = f"{LAN}:18200"


class Skip(Exception):
    pass


def wait_for(predicate, timeout=10.0, interval=0.1):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if predicate():
                return True
        except Exception:  # noqa: BLE001 - keep polling until the deadline
            pass
        time.sleep(interval)
    return predicate()


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def click(driver, element):
    """Click after centring the element so fixed bars can't cover it."""
    driver.execute_script("arguments[0].scrollIntoView({ block: 'center' });", element)
    element.click()


# ---------------------------------------------------------------- target app


def http(method, path, data=None, cookie=None, headers=None, base=APP):
    req = urllib.request.Request(base + path, data=data, method=method)
    if cookie:
        req.add_header("Cookie", cookie)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def login(user):
    status, body = http("POST", "/login", f"user={user}&password=pw".encode(),
                        headers={"Content-Type": "application/x-www-form-urlencoded"})
    check(status == 200, f"login {user} failed: {status}")
    return json.loads(body)["session"]


def app_log():
    return json.loads(http("GET", "/__log")[1])


def app_state():
    return json.loads(http("GET", "/__state")[1])


def app_reset():
    http("POST", "/__reset", b"")


def replays(path=None, user="any", log=None):
    """Requests the app received that were not made by admin (i.e. replays)."""
    entries = [e for e in (log or app_log()) if e["user"] != "admin"]
    if path is not None:
        entries = [e for e in entries if e["path"] == path]
    if user != "any":
        entries = [e for e in entries if e["user"] == user]
    return entries


# ---------------------------------------------------------------- Firefox


def make_driver(geckodriver, addon, headed, download_dir, dark=None):
    options = Options()
    if not headed:
        options.add_argument("-headless")
    prefs = {
        "extensions.webextensions.uuids": json.dumps({EXT_ID: UUID}),
        "privacy.userContext.enabled": True,
        "browser.download.folderList": 2,
        "browser.download.dir": download_dir,
        "browser.download.useDownloadDir": True,
        "browser.download.always_ask_before_handling_new_types": False,
        "browser.helperApps.neverAsk.saveToDisk": "application/json,text/csv,text/html",
        "browser.download.alwaysOpenPanel": False,
        "dom.events.asyncClipboard.clipboardItem": True,
    }
    if dark is not None:
        prefs["layout.css.prefers-color-scheme.content-override"] = 0 if dark else 1
    for key, value in prefs.items():
        options.set_preference(key, value)
    service = Service(executable_path=geckodriver, env={**os.environ, "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS": "1"})
    driver = webdriver.Firefox(options=options, service=service)
    driver.set_window_size(1280, 1000)
    driver.set_page_load_timeout(30)
    driver.set_script_timeout(60)
    driver.install_addon(addon, temporary=True)
    allow_private_windows(driver)
    time.sleep(1.5)
    return driver


def allow_private_windows(driver):
    """Same as switching on 'Run in Private Windows' in about:addons."""
    with driver.context(driver.CONTEXT_CHROME):
        driver.execute_async_script(
            """
            const done = arguments[arguments.length - 1];
            const { ExtensionPermissions } = ChromeUtils.importESModule("resource://gre/modules/ExtensionPermissions.sys.mjs");
            const { AddonManager } = ChromeUtils.importESModule("resource://gre/modules/AddonManager.sys.mjs");
            (async () => {
              await ExtensionPermissions.add(arguments[0], { permissions: ["internal:privateBrowsingAllowed"], origins: [] });
              const addon = await AddonManager.getAddonByID(arguments[0]);
              await addon.reload();
            })().then(() => done(null), (e) => done(String(e)));
            """,
            EXT_ID,
        )


def open_privileged(driver, url):
    """WebDriver may not navigate to moz-extension:// URLs; open them from browser chrome."""
    before = set(driver.window_handles)
    with driver.context(driver.CONTEXT_CHROME):
        driver.execute_script(
            "gBrowser.selectedTab = gBrowser.addTab(arguments[0], "
            "{ triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal() });",
            url,
        )
    wait_for(lambda: set(driver.window_handles) - before)
    handle = (set(driver.window_handles) - before).pop()
    driver.switch_to.window(handle)
    wait_for(lambda: driver.execute_script("return document.readyState") == "complete")
    return handle


class Harness:
    def __init__(self, driver, download_dir):
        self.driver = driver
        self.download_dir = download_dir
        self.tokens = {u: login(u) for u in ("admin", "manager", "alice", "bob")}
        self.web_handle = driver.current_window_handle
        driver.get(APP + "/login")
        driver.add_cookie({"name": "session", "value": self.tokens["admin"], "path": "/"})
        self.ext_handle = open_privileged(driver, f"{BASE}/popup.html")

    # ----- extension -----

    def ext(self, body, *args, handle=None):
        """Runs JS in the extension popup page, then returns to the window the test was on."""
        try:
            previous = self.driver.current_window_handle
        except Exception:  # noqa: BLE001 - the previous window may have closed
            previous = None
        self.driver.switch_to.window(handle or self.ext_handle)
        try:
            return self._ext(body, *args)
        finally:
            if previous and previous in self.driver.window_handles:
                self.driver.switch_to.window(previous)

    def _ext(self, body, *args):
        script = (
            "const done = arguments[arguments.length - 1];"
            "const args = Array.from(arguments).slice(0, -1);"
            "(async () => {" + body + "})().then("
            "  (value) => done({ ok: true, value }),"
            "  (e) => done({ ok: false, error: String((e && e.message) || e) }));"
        )
        result = self.driver.execute_async_script(script, *args)
        if not result["ok"]:
            raise RuntimeError(result["error"])
        return result["value"]

    def msg(self, message):
        return self.ext("return browser.runtime.sendMessage(args[0]);", message)

    def bg(self, body, *args):
        return self.ext("const bg = await browser.extension.getBackgroundPage();" + body, *args)

    def state(self):
        return self.msg({"type": "getState"})

    def identities(self, **overrides):
        base = [
            {"id": "u2", "name": "Manager", "cookie": f"session={self.tokens['manager']}"},
            {"id": "u3", "name": "Alice", "cookie": f"session={self.tokens['alice']}"},
            {"id": "u4", "name": "Bob", "cookie": f"session={self.tokens['bob']}"},
        ]
        for ident in base:
            ident.update(overrides.get(ident["id"], {}))
        return base

    def settings(self, **patch):
        merged = {
            "consentAccepted": True,
            "enabled": True,
            "identities": self.identities(),
            "unauthEnabled": True,
            "scope": {"include": [SCOPE]},
            "limits": {"intervalMs": 0, "concurrency": 3, "timeoutMs": 3000},
        }
        limits = patch.pop("limits", {})
        merged.update(patch)
        merged["limits"] = {**merged["limits"], **limits}
        return self.msg({"type": "replaceSettings", "settings": merged})

    def results(self):
        return self.msg({"type": "listResults"})

    def row(self, path, rows=None):
        for r in rows or self.results():
            if r["path"] == path:
                return r
        return None

    def wait_idle(self, timeout=30):
        def idle():
            st = self.state()
            if st["counters"]["queue"] or st["counters"]["running"]:
                return False
            return not any(c.get("pending") for r in self.results() for c in r["cells"].values())
        time.sleep(0.4)
        check(wait_for(idle, timeout, 0.25), "replays did not finish in time")
        time.sleep(0.3)

    # ----- browsing as User 1 -----

    def visit(self, path, base=APP):
        self.driver.switch_to.window(self.web_handle)
        try:
            self.driver.get(base + path)
            return self.driver.find_element(By.TAG_NAME, "body").text
        except WebDriverException as error:
            return "ERROR: " + (error.msg or str(error)).splitlines()[0]

    def load_index(self):
        self.visit("/")
        statuses = self.driver.execute_async_script("window.loaded.then(arguments[arguments.length - 1]);")
        check(len(statuses) == 9, f"index fetches: {statuses}")
        return statuses

    def on_html_page(self):
        """Page scripts can't run in Firefox's JSON viewer, so make sure an app HTML page is loaded."""
        self.driver.switch_to.window(self.web_handle)
        if not self.driver.current_url.startswith(APP) or self.driver.execute_script("return document.contentType") != "text/html":
            self.driver.get(APP + "/login")

    def page_fetch(self, path, method="GET", headers=None, body=None):
        self.on_html_page()
        return self.driver.execute_async_script(
            """
            const done = arguments[arguments.length - 1];
            fetch(arguments[0], { method: arguments[1], headers: arguments[2] || {}, body: arguments[3] || undefined })
              .then(async (r) => done({ status: r.status, text: await r.text() }), (e) => done({ status: 0, text: String(e) }));
            """,
            path, method, headers, body,
        )

    def close_extra_tabs(self):
        for handle in list(self.driver.window_handles):
            if handle not in (self.ext_handle, self.web_handle):
                self.driver.switch_to.window(handle)
                self.driver.execute_script("window.onbeforeunload = null;")
                self.driver.close()
        self.driver.switch_to.window(self.web_handle)

    def reset(self):
        self.close_extra_tabs()
        self.msg({"type": "clearResults"})
        self.bg("bg.maxBodyChars = (150 * 1024 * 1024) / 2;")
        self.settings()
        app_reset()

    # ----- extension pages -----

    def open_page(self, page):
        handle = open_privileged(self.driver, f"{BASE}/{page}")
        return handle

    def open_results(self):
        before = set(self.driver.window_handles)
        self.msg({"type": "openResults"})
        check(wait_for(lambda: set(self.driver.window_handles) - before or self.find_results_handle()), "results tab did not open")
        handle = self.find_results_handle()
        self.driver.switch_to.window(handle)
        self.driver.execute_script("try { localStorage.removeItem('crosscheck.columnOrder'); } catch (e) {}")
        self.driver.refresh()
        check(wait_for(lambda: self.driver.execute_script("return document.readyState") == "complete" and
                       self.driver.execute_script("return typeof rows !== 'undefined' && document.querySelector('#thead th') !== null")),
              "results page did not render")
        time.sleep(0.4)
        return handle

    def restart_extension(self):
        """Reloads the add-on, as a Firefox restart would: memory is lost, the profile (storage, IndexedDB) is kept."""
        with self.driver.context(self.driver.CONTEXT_CHROME):
            self.driver.execute_async_script(
                """
                const done = arguments[arguments.length - 1];
                const { AddonManager } = ChromeUtils.importESModule("resource://gre/modules/AddonManager.sys.mjs");
                AddonManager.getAddonByID(arguments[0]).then((a) => a.reload()).then(() => done(null), (e) => done(String(e)));
                """,
                EXT_ID,
            )
        time.sleep(1.5)
        for handle in list(self.driver.window_handles):
            if handle == self.web_handle:
                continue
            try:
                self.driver.switch_to.window(handle)
                if self.driver.current_url.startswith(BASE) or self.driver.current_url.startswith("about:"):
                    self.driver.execute_script("window.onbeforeunload = null;")
                    self.driver.close()
            except WebDriverException:
                pass
        self.driver.switch_to.window(self.web_handle)
        self.ext_handle = open_privileged(self.driver, f"{BASE}/popup.html")

        def answers():
            try:
                return self.msg({"type": "getState"})
            except Exception:  # noqa: BLE001 - background still starting
                return None
        check(wait_for(answers, 20, 0.5), "extension did not come back after the restart")

    def find_results_handle(self):
        current = self.driver.current_window_handle
        found = None
        for handle in self.driver.window_handles:
            self.driver.switch_to.window(handle)
            if self.driver.current_url.startswith(f"{BASE}/results.html"):
                found = handle
                break
        if not found:
            self.driver.switch_to.window(current)
        return found

    def downloads(self, suffix):
        return [os.path.join(self.download_dir, f) for f in os.listdir(self.download_dir) if f.endswith(suffix)]

    def clear_downloads(self):
        for f in os.listdir(self.download_dir):
            os.remove(os.path.join(self.download_dir, f))
