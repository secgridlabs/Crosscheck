"""Crosscheck end-to-end tests: real Firefox + the extension + a deliberately
vulnerable local app.

Usage:
  python tests/e2e/run_e2e.py --geckodriver /path/to/geckodriver [--addon dist/x.zip] [--headed] [-k name] [--screenshots]
"""

import argparse
import csv
import io
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
import traceback

from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.ui import Select

sys.path.insert(0, os.path.dirname(__file__))
import target_app  # noqa: E402
from harness import (APP, BASE, LAN, OTHER, ROOT, SCOPE, Harness, Skip, app_log, app_reset, app_state, check, click,  # noqa: E402
                     make_driver, open_privileged, replays, wait_for)

COLUMNS = ["u2", "u3", "u4", "unauth"]
WHO = {"u2": "manager", "u3": "alice", "u4": "bob", "unauth": None}


def header(entry, name):
    for k, v in entry["headers"].items():
        if k.lower() == name.lower():
            return v
    return None


# ================================================================ setup & safety

def test_01_consent_gate(h):
    h.settings(consentAccepted=False, enabled=False)
    try:
        h.msg({"type": "toggle"})
        raise AssertionError("toggle should be refused before consent")
    except RuntimeError as error:
        check("authorization notice" in str(error), str(error))
    d = h.driver
    d.switch_to.window(h.ext_handle)
    d.refresh()
    check(wait_for(lambda: d.find_element(By.ID, "consent").is_displayed()), "consent notice not shown")
    check(d.find_element(By.ID, "toggle").get_attribute("disabled") is not None, "switch enabled before consent")
    check("authorization notice" in d.find_element(By.ID, "why").text, "reason not shown")
    d.find_element(By.ID, "consent-box").click()
    check(wait_for(lambda: d.find_element(By.ID, "toggle").get_attribute("disabled") is None), "switch still disabled after consent")
    d.find_element(By.ID, "toggle").click()
    check(wait_for(lambda: h.state()["settings"]["enabled"]), "switch did not turn on")


def test_02_empty_scope_tests_nothing(h):
    h.settings(scope={"include": []})
    h.load_index()
    time.sleep(1)
    check(not h.results(), "requests captured with an empty scope")
    check(not replays(), "replays sent with an empty scope")
    d = h.driver
    d.switch_to.window(h.ext_handle)
    d.refresh()
    check(wait_for(lambda: "Scope is empty" in d.find_element(By.ID, "warnings").text), "empty-scope warning missing")
    page = h.open_page("options.html")
    include = d.find_element(By.CSS_SELECTOR, 'textarea[data-bind="scope.include"]')
    include.send_keys(SCOPE)
    click(d, d.find_element(By.ID, "save"))
    check(wait_for(lambda: h.state()["settings"]["scope"]["include"] == [SCOPE]), "scope not saved from Settings page")
    h.close_extra_tabs()
    h.load_index()
    h.wait_idle()
    check(len(h.results()) >= 9, "capture didn't start after adding scope")
    del page


def test_03_out_of_scope_and_static_never_captured(h):
    h.visit("/", base=OTHER)
    h.load_index()
    h.wait_idle()
    log = app_log()
    check(not [e for e in log if e["port"] == "other" and e["user"] != "admin"], "out-of-scope port was replayed")
    check(not replays("/static/app.js", log=log) and not replays("/logo.png", log=log), "static files were replayed")
    paths = {r["path"] for r in h.results()}
    check(not {"/static/app.js", "/logo.png"} & paths, f"static rows: {paths}")
    check(not any(r["host"].endswith(":18201") for r in h.results()), "out-of-scope rows present")


def test_04_unsafe_methods_off_by_default(h):
    h.load_index()
    h.wait_idle()
    h.page_fetch("/api/transfer", "POST", {"Content-Type": "application/json"}, "{}")
    h.wait_idle()
    check(app_state()["transfers"] == 1, f"transfer replayed by default: {app_state()}")
    d = h.driver
    h.open_page("options.html")
    box = d.find_element(By.ID, "allow-unsafe")
    click(d, box)
    check(wait_for(lambda: d.find_element(By.ID, "unsafe-confirm").is_displayed()), "no confirmation shown")
    check(not box.is_selected(), "unsafe replays turned on without confirming")
    click(d, d.find_element(By.ID, "unsafe-yes"))
    click(d, d.find_element(By.ID, "save"))
    check(wait_for(lambda: h.state()["settings"]["filters"]["allowUnsafeMethods"]), "unsafe setting not saved")
    d.switch_to.window(h.ext_handle)
    d.refresh()
    check(wait_for(lambda: "State-changing requests" in d.find_element(By.ID, "warnings").text), "unsafe banner missing in popup")
    h.close_extra_tabs()
    h.page_fetch("/api/transfer", "POST", {"Content-Type": "application/json"}, '{"n":2}')
    h.wait_idle()
    # First original + second original + 3 pasted users (the anonymous replay gets 401 and transfers nothing).
    check(app_state()["transfers"] == 1 + 1 + 3, f"expected 5 transfers, got {app_state()}")
    check(len(replays("/api/transfer")) == 4, "expected 4 replays of the second transfer (3 users + no session)")


def test_05_unsafe_allow_list(h):
    h.settings(filters={"unsafeAllowList": ["POST /api/search"]})
    h.visit("/")
    h.driver.find_element(By.CSS_SELECTOR, "#search button").click()
    h.page_fetch("/api/transfer", "POST", {"Content-Type": "application/json"}, "{}")
    h.wait_idle()
    check(len(replays("/api/search")) == 4, f"search replays: {len(replays('/api/search'))}")
    check(app_state()["transfers"] == 1, "transfer replayed although not on the allow-list")


def test_06_private_window_scope(h):
    if not h.state()["privateAllowed"]:
        raise Skip("private-window permission could not be granted")
    # Private windows have their own cookie jar (no admin session), so don't require one here.
    h.settings(filters={"requireSession": False})
    # /api/public-but-sessioned answers without a session, so it isn't skipped as "failed for User 1".
    win = h.ext("return (await browser.windows.create({ incognito: true, url: args[0] })).id;", APP + "/api/public-but-sessioned?w=private-all")
    check(wait_for(lambda: h.row("/api/public-but-sessioned?w=private-all"), 10), "private-window request not captured with scope 'all'")
    h.ext("await browser.windows.remove(args[0]);", win)
    h.settings(filters={"requireSession": False}, scope={"include": [SCOPE], "windows": "normal"})
    win = h.ext("return (await browser.windows.create({ incognito: true, url: args[0] })).id;", APP + "/api/public-but-sessioned?w=private-normal")
    time.sleep(2.5)
    check(not h.row("/api/public-but-sessioned?w=private-normal"), "private-window request captured with scope 'normal'")
    h.ext("await browser.windows.remove(args[0]);", win)
    h.visit("/api/public-but-sessioned?w=normal-window")
    check(wait_for(lambda: h.row("/api/public-but-sessioned?w=normal-window")), "normal-window request not captured")


def test_07_container_scope(h):
    csid = h.ext("return (await browser.contextualIdentities.create({ name: 'Crosscheck test', color: 'blue', icon: 'fingerprint' })).cookieStoreId;")
    try:
        check(any(c["cookieStoreId"] == csid for c in h.state()["containers"] or []), "container not listed")
        h.settings(filters={"requireSession": False}, scope={"include": [SCOPE], "containers": [csid]})
        tab = h.ext("return (await browser.tabs.create({ cookieStoreId: args[0], url: args[1], active: false })).id;", csid, APP + "/api/public-but-sessioned?c=in")
        check(wait_for(lambda: h.row("/api/public-but-sessioned?c=in"), 10), "container request not captured")
        h.visit("/api/public-but-sessioned?c=out")
        time.sleep(1.5)
        check(not h.row("/api/public-but-sessioned?c=out"), "request outside the container captured")
        h.ext("await browser.tabs.remove(args[0]);", tab)
    finally:
        h.ext("await browser.contextualIdentities.remove(args[0]);", csid)


# ================================================================ core pipeline & isolation

EXPECTED = {
    # path: { column: (verdict, status, reason or None, lowConfidence or None) }
    "/api/orders/1001": {"u2": ("bypassed", 200, "same response as User 1", False), "u3": ("bypassed", 200, None, False),
                         "u4": ("bypassed", 200, None, False), "unauth": ("enforced", 401, "401/403", None)},
    "/api/admin/users": {c: ("enforced", 403, "401/403", None) for c in ("u2", "u3", "u4")} | {"unauth": ("enforced", 401, None, None)},
    "/api/manager/reports": {"u2": ("bypassed", 200, None, False), "u3": ("enforced", 403, None, None), "u4": ("enforced", 403, None, None),
                             "unauth": ("enforced", 302, "redirect to login", None)},
    "/admin": {c: ("enforced", 302, "redirect to login", None) for c in COLUMNS},
    "/api/me": {c: ("enforced", 200, "different response", True) for c in ("u2", "u3", "u4")} | {"unauth": ("enforced", 401, None, None)},
    "/api/public-but-sessioned": {c: ("bypassed", 200, "same response as User 1", None) for c in COLUMNS},
    "/api/report": {c: ("uncertain", 200, "similar response", None) for c in ("u2", "u3", "u4")} | {"unauth": ("enforced", 401, None, None)},
    "/api/hidden/1001": {c: ("enforced", 404, "hidden as not found", True) for c in ("u2", "u3", "u4")} | {"unauth": ("enforced", 401, None, None)},
    "/api/flaky": {c: ("uncertain", 500, "server error", None) for c in ("u2", "u3", "u4")} | {"unauth": ("enforced", 401, None, None)},
    "/api/denied-200": {c: ("enforced", 200, "denied message", None) for c in ("u2", "u3", "u4")} | {"unauth": ("enforced", 401, None, None)},
    "/api/slow": {c: ("error", None, "timeout", None) for c in ("u2", "u3", "u4")} | {"unauth": ("enforced", 401, None, None)},
}


def check_matrix(h, expected):
    rows = h.results()
    problems = []
    for path, cols in expected.items():
        row = h.row(path, rows)
        if not row:
            problems.append(f"{path}: no row")
            continue
        for col, (verdict, status, reason, low) in cols.items():
            cell = row["cells"].get(col) or {}
            got = (cell.get("verdict"), cell.get("status"), cell.get("reason"), cell.get("lowConfidence"))
            if got[0] != verdict or (status is not None and got[1] != status) or (reason and got[2] != reason) or (low is not None and got[3] != low):
                problems.append(f"{path} [{col}] expected {(verdict, status, reason, low)} got {got}")
    check(not problems, "matrix mismatches:\n  " + "\n  ".join(problems))
    return rows


def test_08_expected_matrix(h):
    h.load_index()
    h.visit("/admin")
    start = time.time()
    slow = h.page_fetch("/api/slow")
    check(slow["status"] == 200 and time.time() - start < 3, f"admin's own slow request should load quickly: {slow}")
    h.wait_idle(40)
    rows = check_matrix(h, EXPECTED)
    order = list(h.row("/api/orders/1001", rows)["cells"].keys())
    check(order == COLUMNS, f"column order {order}")
    check(h.row("/api/orders/1001", rows)["verdict"] == "bypassed", "row verdict")


def test_09_session_isolation(h):
    h.load_index()
    h.page_fetch("/api/echo?probe=1")
    h.wait_idle()
    log = app_log()
    d = h.driver
    d.switch_to.window(h.web_handle)
    cookies = {c["name"]: c["value"] for c in d.get_cookies()}
    check(cookies.get("session") == h.tokens["admin"], f"admin session changed: {cookies.get('session')}")
    admin_trackers = {e.get("set_tracker") for e in log if e["user"] == "admin"}
    check(cookies.get("tracker") in admin_trackers, "tracker cookie came from a replay response")
    check(h.page_fetch("/api/admin/users")["status"] == 200, "admin lost access after replays")
    echoes = replays("/api/echo", log=log)
    check(len(echoes) == 4, f"echo replays: {len(echoes)}")
    for e in echoes:
        cookie = header(e, "Cookie")
        if e["user"] is None:
            check(cookie is None and header(e, "Authorization") is None, f"no-session replay carried {cookie}")
        else:
            check(cookie == f"session={h.tokens[e['user']]}", f"{e['user']} replay sent cookie {cookie}")
        check(h.tokens["admin"] not in json.dumps(e["headers"]), "admin session leaked into a replay")
    h.settings(identities=h.identities(u2={"cookieMode": "merge"}))
    h.page_fetch("/api/echo?probe=2")
    h.wait_idle()
    merged = [e for e in replays("/api/echo", user="manager") if e["query"] == "probe=2"][0]
    cookie = header(merged, "Cookie")
    check(f"session={h.tokens['manager']}" in cookie and "tracker=" in cookie and h.tokens["admin"] not in cookie, f"merge mode cookie: {cookie}")


def test_10_no_replay_loop(h):
    h.load_index()
    h.wait_idle()
    rows = h.results()
    check(len(rows) == 10, f"expected 10 rows (index + 9 APIs), got {len(rows)}: {[r['path'] for r in rows]}")
    log = app_log()
    for r in rows:
        n = len(replays(r["path"].split("?")[0], log=log))
        check(n == 4, f"{r['path']}: {n} replays")


def test_11_fan_out_order_and_concurrency(h):
    h.settings(limits={"concurrency": 1})
    h.page_fetch("/api/echo?order=1")
    h.wait_idle()
    users = [e["user"] for e in replays("/api/echo")]
    check(users == ["manager", "alice", "bob", None], f"replay order {users}")
    h.settings(limits={"concurrency": 3})
    target_app.STATE.max_inflight_replays = 0
    h.on_html_page()
    h.driver.execute_async_script("""
      const done = arguments[arguments.length - 1];
      Promise.all([0, 1, 2, 3].map((i) => fetch('/api/wait?ms=400&n=' + i))).then(() => done());""")
    h.wait_idle()
    peak = app_state()["max_inflight_replays"]
    check(2 <= peak <= 3, f"peak concurrent replays {peak}")


def test_12_dedupe(h):
    for i in range(3):
        h.visit(f"/api/orders/1001?_={i}")
    h.wait_idle()
    rows = [r for r in h.results() if r["path"].startswith("/api/orders/1001")]
    check(len(rows) == 1, f"dedupe on: {len(rows)} rows")
    check(h.state()["counters"]["deduped"] == 2, "dedupe counter")
    h.msg({"type": "clearResults"})
    h.settings(limits={"dedupe": False})
    for _ in range(3):
        h.visit("/api/orders/1001")
    h.wait_idle()
    check(len([r for r in h.results() if r["path"] == "/api/orders/1001"]) == 3, "dedupe off should keep 3 rows")


def test_13_pause_resume_stop(h):
    h.msg({"type": "pause"})
    h.visit("/api/item/while-paused")
    time.sleep(1)
    check(not h.row("/api/item/while-paused"), "captured while paused")
    h.msg({"type": "resume"})
    h.visit("/api/item/after-resume")
    check(wait_for(lambda: h.row("/api/item/after-resume")), "not captured after resume")
    h.wait_idle()

    h.settings(limits={"concurrency": 1})
    h.on_html_page()
    h.driver.execute_async_script("""
      const done = arguments[arguments.length - 1];
      Promise.all(['a', 'b'].map((k) => fetch('/api/wait?ms=700&k=' + k))).then(() => done());""")
    time.sleep(0.5)
    h.msg({"type": "pause"})
    check(h.state()["counters"]["queue"] >= 1, "nothing queued at pause")
    at_pause = len(replays("/api/wait"))
    time.sleep(2.0)
    check(len(replays("/api/wait")) <= at_pause + 1, "new replays started while paused")
    h.msg({"type": "resume"})
    h.wait_idle()
    check(len(replays("/api/wait")) == 8, f"after resume: {len(replays('/api/wait'))} replays")

    h.on_html_page()
    h.driver.execute_async_script("""
      const done = arguments[arguments.length - 1];
      Promise.all(['c', 'd'].map((k) => fetch('/api/wait?ms=700&k=' + k))).then(() => done());""")
    time.sleep(0.3)
    h.msg({"type": "toggle"})
    time.sleep(1)
    st = h.state()
    check(st["counters"]["queue"] == 0, "switch off did not clear the queue")
    stopped = [c for r in h.results() for c in r["cells"].values() if c.get("reason") == "stopped"]
    check(stopped, "no cells marked stopped")


def test_14_timeout(h):
    start = time.time()
    slow = h.page_fetch("/api/slow")
    check(time.time() - start < 3 and '"slow": true' in slow["text"], f"admin's request was slowed down: {slow}")
    h.wait_idle(20)
    row = h.row("/api/slow")
    for col in ("u2", "u3", "u4"):
        check((row["cells"][col]["verdict"], row["cells"][col]["reason"]) == ("error", "timeout"), f"{col}: {row['cells'][col]}")
    check(row["cells"]["unauth"]["status"] == 401, "no-session cell")


def test_15_header_conditions(h):
    h.settings(filters={"headerConditions": [{"where": "request", "name": "X-Requested-With", "op": "exists"}]})
    h.load_index()
    h.visit("/api/orders/2002")
    h.wait_idle()
    paths = {r["path"] for r in h.results()}
    check("/api/orders/1001" in paths and "/" not in paths and "/api/orders/2002" not in paths, f"rows: {sorted(paths)}")
    check(len(paths) == 9, f"expected only the 9 fetch requests, got {len(paths)}")


def test_16_multipart(h):
    h.settings(filters={"unsafeAllowList": ["POST /api/upload-text", "POST /api/upload-file"]})
    h.visit("/")
    h.driver.find_element(By.CSS_SELECTOR, "#upload-text button").click()
    wait_for(lambda: "fields" in h.driver.find_element(By.TAG_NAME, "body").text)
    h.visit("/")
    tmp = tempfile.NamedTemporaryFile(suffix=".txt", delete=False)
    tmp.write(b"SECRET-FILE-CONTENT")
    tmp.close()
    h.driver.find_element(By.ID, "doc").send_keys(tmp.name)
    h.driver.find_element(By.CSS_SELECTOR, "#upload-file button").click()
    wait_for(lambda: "fields" in h.driver.find_element(By.TAG_NAME, "body").text)
    h.wait_idle()
    text_row = h.row("/api/upload-text")
    file_row = h.row("/api/upload-file")
    check(text_row and file_row, "upload rows missing")
    for e in replays("/api/upload-text"):
        check('name="title"' in e["body"] and "Hello there" in e["body"] and "multi word comment" in e["body"], f"rebuilt body: {e['body'][:200]}")
    check(all(text_row["cells"][c]["lowConfidence"] for c in COLUMNS), "multipart replays not flagged low confidence")
    file_replays = replays("/api/upload-file")
    check(file_replays and all("SECRET-FILE-CONTENT" not in e["body"] for e in file_replays), "file contents unexpectedly replayed")
    check(all(os.path.basename(tmp.name) in e["body"] for e in file_replays), "file field should be replayed as its name (Firefox only exposes that)")
    full = h.msg({"type": "getResult", "id": file_row["id"]})
    check(any("file contents can't be replayed" in n for n in full["cells"]["u2"]["notes"]), "multipart note missing")
    readme = open(os.path.join(ROOT, "README.md")).read() if os.path.exists(os.path.join(ROOT, "README.md")) else ""
    check("file contents can't be replayed" in readme, "README doesn't document the multipart limitation")


def test_17_match_replace(h):
    ids = h.identities(
        u3={"matchReplace": [
            {"target": "url", "find": "/orders/1001", "replace": "/orders/1003"},
            {"target": "header", "headerName": "X-Tenant-Id", "find": "", "replace": "2"},
            {"target": "body", "find": "q=admin", "replace": "q=alice"},
        ]},
        u4={"matchReplace": [{"target": "url", "find": LAN, "replace": "evil.test"}]},
    )
    h.settings(identities=ids, filters={"unsafeAllowList": ["POST /api/search"]})
    h.page_fetch("/api/orders/1001")
    h.visit("/")
    h.driver.find_element(By.CSS_SELECTOR, "#search button").click()
    h.wait_idle()
    log = app_log()
    alice_orders = [e for e in log if e["user"] == "alice" and e["path"].startswith("/api/orders/")]
    check([e["path"] for e in alice_orders] == ["/api/orders/1003"], f"alice paths {[e['path'] for e in alice_orders]}")
    check(header(alice_orders[0], "X-Tenant-Id") == "2", "header rule not applied")
    manager_orders = [e for e in log if e["user"] == "manager" and e["path"].startswith("/api/orders/")]
    check(manager_orders[0]["path"] == "/api/orders/1001" and header(manager_orders[0], "X-Tenant-Id") is None, "rule leaked to another user")
    admin_orders = [e for e in log if e["user"] == "admin" and e["path"].startswith("/api/orders/")]
    check(admin_orders and header(admin_orders[0], "X-Tenant-Id") is None, "User 1's original was modified")
    check(replays("/api/search", user="alice")[0]["body"] == "q=alice", "body rule not applied")
    check(replays("/api/search", user="manager")[0]["body"] == "q=admin", "body rule leaked")
    check(not [e for e in log if e["user"] == "bob"], "origin-changing rule still sent requests")
    row = h.row("/api/orders/1001")
    check((row["cells"]["u4"]["verdict"], row["cells"]["u4"]["reason"]) == ("skipped", "match-replace-changed-origin"), str(row["cells"]["u4"]))
    check(row["cells"]["u3"]["applied"] == 2, "applied-rule marker")


def test_18_add_identity_later(h):
    h.page_fetch("/api/orders/1001")
    h.wait_idle()
    ids = h.identities() + [{"id": "u5", "name": "Bob again", "cookie": f"session={h.tokens['bob']}"}]
    h.settings(identities=ids)
    row = h.row("/api/orders/1001")
    check((row["cells"]["u5"]["verdict"], row["cells"]["u5"].get("reason")) == ("skipped", "not replayed yet"), str(row["cells"]["u5"]))
    h.msg({"type": "replayAgain", "ids": [row["id"]], "columns": ["u5"]})
    h.wait_idle()
    check(h.row("/api/orders/1001")["cells"]["u5"]["verdict"] == "bypassed", "new column not filled by Replay again")


def test_19_reorder_identities(h):
    h.page_fetch("/api/orders/1001")
    h.wait_idle()
    d = h.driver
    h.open_page("options.html")
    first = d.find_elements(By.CSS_SELECTOR, "#identities .card")[0]
    click(d, first.find_element(By.CSS_SELECTOR, '[data-action="down"]'))
    click(d, d.find_element(By.ID, "save"))
    check(wait_for(lambda: [i["name"] for i in h.state()["settings"]["identities"]] == ["Alice", "Manager", "Bob"]), "order not saved")
    check([i["label"] for i in h.state()["settings"]["identities"]] == ["User 2", "User 3", "User 4"], "labels should follow order")
    h.close_extra_tabs()
    h.open_results()
    heads = [th.text.replace("\n", " ") for th in d.find_elements(By.CSS_SELECTOR, "#thead th")]
    check("Alice" in heads[2] and "Manager" in heads[3] and "Bob" in heads[4], f"headers {heads}")
    csv_text = h.msg({"type": "exportResults", "format": "csv"})
    first_line = csv_text.split("\r\n")[0]
    check(first_line.index("user_2_status") < first_line.index("user_3_status"), first_line)
    row = list(csv.reader(io.StringIO(csv_text)))[1]
    check(row[7] == "200", "alice column first in CSV")


def test_20_disable_identity(h):
    h.page_fetch("/api/item/before-disable")
    h.wait_idle()
    h.settings(identities=h.identities(u3={"enabled": False}))
    h.page_fetch("/api/item/after-disable")
    h.wait_idle()
    check(not replays("/api/item/after-disable", user="alice"), "disabled user still replayed")
    check(len(replays("/api/item/after-disable")) == 3, "others not replayed")
    before = h.row("/api/item/before-disable")
    check(before["cells"]["u3"]["verdict"] == "bypassed", "earlier result for the disabled user was lost")
    h.open_results()
    heads = " ".join(th.text for th in h.driver.find_elements(By.CSS_SELECTOR, "#thead th"))
    check("Alice" in heads and "(disabled)" in heads, "disabled column hidden or unmarked")


# ================================================================ results tab

def results_var(h, expr):
    return h.driver.execute_script(f"return {expr};")


def test_21_matrix_header(h):
    h.load_index()
    h.wait_idle()
    h.open_results()
    heads = [th.text.split("\n") for th in h.driver.find_elements(By.CSS_SELECTOR, "#thead th")]
    titles = [x[0].replace(" ▲", "").replace(" ▼", "").strip() for x in heads]
    check(titles == ["API", "User 1 (browser)", "User 2", "User 3", "User 4", "No session", "Result"], f"titles {titles}")
    check([x[1] for x in heads[2:5]] == ["Manager", "Alice", "Bob"], f"names {heads}")
    colors = [s.value_of_css_property("background-color") for s in h.driver.find_elements(By.CSS_SELECTOR, "#thead .swatch")]
    expected = [i["color"] for i in h.state()["settings"]["identities"]]
    as_rgb = ["rgb({}, {}, {})".format(int(c[1:3], 16), int(c[3:5], 16), int(c[5:7], 16)) for c in expected]
    check(colors[:3] == as_rgb, f"swatch colours {colors} vs {as_rgb}")


def test_22_filters(h):
    h.load_index()
    h.wait_idle()
    rows = h.results()
    h.open_results()
    d = h.driver
    visible = lambda: results_var(h, "visibleResultIds.length")  # noqa: E731
    check(visible() == len(rows), "all rows visible initially")
    d.find_element(By.CSS_SELECTOR, '#chips [data-verdict="bypassed"]').click()
    check(visible() == len([r for r in rows if r["verdict"] == "bypassed"]), "bypassed chip count")
    d.find_element(By.CSS_SELECTOR, '#chips [data-verdict="all"]').click()
    Select(d.find_element(By.ID, "col-filter-col")).select_by_value("u3")
    Select(d.find_element(By.ID, "col-filter-verdict")).select_by_value("enforced")
    check(visible() == len([r for r in rows if r["cells"]["u3"]["verdict"] == "enforced"]), "per-column filter")
    Select(d.find_element(By.ID, "col-filter-col")).select_by_value("")
    d.find_element(By.ID, "search").send_keys("orders")
    check(visible() == 1, "search")
    d.find_element(By.ID, "search").clear()
    d.execute_script("const s = document.getElementById('search'); s.value=''; s.dispatchEvent(new Event('input'));")
    Select(d.find_element(By.ID, "method-filter")).select_by_value("GET")
    check(visible() == len(rows), "method filter")
    Select(d.find_element(By.ID, "host-filter")).select_by_value(SCOPE)
    check(visible() == len(rows), "host filter")
    d.find_element(By.ID, "hide-low").click()
    hidden = [r for r in rows if any(c.get("lowConfidence") for c in r["cells"].values())
              and not any(not c.get("lowConfidence") and c.get("verdict") in ("bypassed", "uncertain") for c in r["cells"].values())]
    check(visible() == len(rows) - len(hidden) and hidden, f"hide low-confidence: {visible()} vs {len(rows)} - {len(hidden)}")


def test_23_sorting(h):
    h.load_index()
    h.wait_idle()
    h.open_results()
    d = h.driver
    d.find_element(By.CSS_SELECTOR, '#thead th[data-sort="unauth"]').click()
    first = results_var(h, "rows[0].r.cells.unauth.verdict")
    check(first == "bypassed", f"most severe no-session result first, got {first}")
    d.find_element(By.CSS_SELECTOR, '#thead th[data-sort="unauth"]').click()
    check(results_var(h, "rows[0].r.cells.unauth.verdict") != "bypassed", "reverse sort")
    d.find_element(By.CSS_SELECTOR, '#thead th[data-sort="path"]').click()
    paths = results_var(h, "rows.map((r) => r.r.path)")
    check(paths == sorted(paths), f"path sort {paths}")
    d.find_element(By.CSS_SELECTOR, '#thead th[data-sort="user1"]').click()
    d.find_element(By.CSS_SELECTOR, '#thead th[data-sort="result"]').click()
    sev = results_var(h, "rows.map((r) => CrosscheckDetect.SEVERITY[r.r.verdict])")
    check(sev == sorted(sev, reverse=True), f"result sort {sev}")


def test_24_group_by_endpoint(h):
    h.page_fetch("/api/orders/1001")
    h.page_fetch("/api/orders/2002")
    h.page_fetch("/api/me")
    h.wait_idle()
    h.open_results()
    d = h.driver
    Select(d.find_element(By.ID, "grouping")).select_by_value("endpoint")
    group = wait_for(lambda: [tr for tr in d.find_elements(By.CSS_SELECTOR, "#tbody tr.group") if "{id}" in tr.text or "/api/orders/" in tr.text])
    groups = [tr for tr in d.find_elements(By.CSS_SELECTOR, "#tbody tr.group") if "/api/orders/" in tr.text]
    check(group and len(groups) == 1 and "(2)" in groups[0].text, f"group rows: {[g.text for g in groups]}")
    groups[0].find_element(By.CSS_SELECTOR, "td").click()
    check(wait_for(lambda: len(d.find_elements(By.CSS_SELECTOR, "#tbody tr.child")) == 2), "group did not expand to 2 requests")
    Select(d.find_element(By.ID, "grouping")).select_by_value("request")


def test_25_column_controls(h):
    h.load_index()
    h.wait_idle()
    h.open_results()
    d = h.driver
    d.find_element(By.ID, "columns-btn").click()
    d.find_element(By.CSS_SELECTOR, '#columns-list input[data-col="u4"]').click()
    check(wait_for(lambda: "Bob" not in d.find_element(By.ID, "thead").text), "column not hidden")
    d.find_element(By.CSS_SELECTOR, '#columns-list input[data-col="u4"]').click()
    check(wait_for(lambda: "Bob" in d.find_element(By.ID, "thead").text), "column not shown again")
    d.find_element(By.ID, "columns-btn").click()
    d.execute_script("moveColumn('unauth', 'u2');")  # same function the header drag-and-drop calls
    order = [th.get_attribute("data-col") for th in d.find_elements(By.CSS_SELECTOR, "#thead th[data-col]")]
    check(order == ["unauth", "u2", "u3", "u4"], f"order after move {order}")
    check([i["id"] for i in h.state()["settings"]["identities"]] == ["u2", "u3", "u4"], "display reorder changed settings")
    d.set_window_size(900, 1000)
    wrap = d.find_element(By.ID, "matrix-wrap")
    d.execute_script("arguments[0].scrollLeft = 400;", wrap)
    time.sleep(0.3)
    wrap_left = wrap.rect["x"]
    api = d.find_element(By.CSS_SELECTOR, "#thead th.sticky1").rect
    user1 = d.find_element(By.CSS_SELECTOR, "#thead th.sticky2").rect
    check(abs(api["x"] - wrap_left) < 3 and abs(user1["x"] - (api["x"] + api["width"])) < 3, f"sticky columns moved: {api} {user1} wrap {wrap_left}")
    d.set_window_size(1280, 1000)


def click_cell(h, idx, col):
    """Scroll the matrix so the cell is fully clear of the sticky columns, then click it."""
    d = h.driver
    d.execute_script("""
      const wrap = document.getElementById('matrix-wrap');
      wrap.scrollTop = Math.max(0, (arguments[0] - 2) * 46);
      renderBody();
      const td = document.querySelector('#tbody tr[data-row="' + arguments[0] + '"] td[data-col="' + arguments[1] + '"]');
      if (td) wrap.scrollLeft = Math.max(0, td.offsetLeft - 460);""", idx, col)
    time.sleep(0.3)
    cell = wait_for(lambda: d.find_element(By.CSS_SELECTOR, f'#tbody tr[data-row="{idx}"] td[data-col="{col}"]'))
    check(cell, "cell not rendered")
    d.find_element(By.CSS_SELECTOR, f'#tbody tr[data-row="{idx}"] td[data-col="{col}"]').click()


def open_row(h, path, col):
    d = h.driver
    idx = h.driver.execute_script("return rows.findIndex((r) => r.r && r.r.path === arguments[0]);", path)
    check(idx >= 0, f"row {path} not in matrix")
    click_cell(h, idx, col)
    check(wait_for(lambda: d.find_element(By.ID, "detail").is_displayed() and len(d.find_elements(By.CSS_SELECTOR, "#panes .pane")) >= 2), "detail did not open")
    time.sleep(0.3)


def pane(h, col):
    return h.driver.find_element(By.CSS_SELECTOR, f'#panes .pane[data-pane="{col}"]')


def test_26_detail_panes(h):
    h.load_index()
    h.wait_idle()
    h.open_results()
    d = h.driver
    open_row(h, "/api/orders/1001", "u3")
    names = [p.get_attribute("data-pane") for p in d.find_elements(By.CSS_SELECTOR, "#panes .pane")]
    check(names == ["user1", "u2", "u3", "u4", "unauth"], f"pane order {names}")
    alice = pane(h, "u3")
    check("••••" in alice.text and h.tokens["alice"] not in alice.text, "secret not masked")
    d.find_element(By.ID, "reveal").click()
    alice = pane(h, "u3")
    sent = replays("/api/orders/1001", user="alice")[0]
    check(f"Cookie: {header(sent, 'Cookie')}" in alice.text, "pane request differs from what the server received")
    check(f"GET {APP}/api/orders/1001" in alice.text, "request line")
    body_before = pane(h, "u3").find_element(By.CSS_SELECTOR, "pre.body").text
    pane(h, "u3").find_element(By.CSS_SELECTOR, '[data-action="pretty"]').click()
    body_after = pane(h, "u3").find_element(By.CSS_SELECTOR, "pre.body").text
    check("\n  " in body_after and body_after != body_before, "pretty JSON toggle")
    for col in ("user1", "u2"):
        pane(h, col).find_element(By.CSS_SELECTOR, '[data-action="pretty"]').click()
    d.find_element(By.ID, "sync-scroll").click() if not d.find_element(By.ID, "sync-scroll").is_selected() else None
    bodies = d.find_elements(By.CSS_SELECTOR, "#panes pre.body")
    d.execute_script("arguments[0].scrollTop = 200; arguments[0].dispatchEvent(new Event('scroll'));", bodies[0])
    check(wait_for(lambda: d.execute_script("return arguments[0].scrollTop;", d.find_elements(By.CSS_SELECTOR, "#panes pre.body")[1]) > 0, 3), "synchronized scrolling")


def test_27_diff(h):
    h.load_index()
    h.page_fetch("/api/big?lines=6000")
    h.wait_idle()
    h.open_results()
    d = h.driver
    open_row(h, "/api/report", "u2")
    Select(d.find_element(By.ID, "diff-a")).select_by_value("user1")
    Select(d.find_element(By.ID, "diff-b")).select_by_value("u2")
    d.find_element(By.ID, "diff-toggle").click()
    view = d.find_element(By.ID, "diff-view")
    check(wait_for(lambda: view.find_elements(By.CSS_SELECTOR, ".ins") and view.find_elements(By.CSS_SELECTOR, ".del")), "no highlighted changes")
    check("Revenue 3003" in view.text and "Revenue 3006" in view.text, "changed numbers not shown")
    check(view.find_elements(By.CSS_SELECTOR, ".skip"), "differences-only did not collapse unchanged lines")
    d.find_element(By.ID, "diff-only").click()
    check(wait_for(lambda: not d.find_element(By.ID, "diff-view").find_elements(By.CSS_SELECTOR, ".skip")), "full diff still collapsed")
    open_row(h, "/api/big?lines=6000", "u2")
    check(wait_for(lambda: "Too large to diff" in d.find_element(By.ID, "diff-view").text), "large-body message")


def test_28_replay_cell_again(h):
    h.page_fetch("/api/orders/1001")
    h.wait_idle()
    h.open_results()
    open_row(h, "/api/orders/1001", "u2")
    before = len(replays("/api/orders/1001", user="manager"))
    pane(h, "u2").find_element(By.CSS_SELECTOR, '[data-action="replay-cell"]').click()
    h.wait_idle()
    check(len(replays("/api/orders/1001", user="manager")) == before + 1, "cell replay did not send exactly one request")
    check(len(replays("/api/orders/1001")) == 5, "other columns were replayed too")


def test_29_add_detector_from_response(h):
    h.page_fetch("/api/report")
    h.wait_idle()
    h.open_results()
    d = h.driver
    open_row(h, "/api/report", "u2")
    before = len(app_log())
    body = pane(h, "u2").find_element(By.CSS_SELECTOR, "pre.body")
    d.execute_script("""
      const pre = arguments[0]; const text = pre.firstChild; const i = text.data.indexOf('Report for');
      const range = document.createRange(); range.setStart(text, i); range.setEnd(text, i + 'Report for'.length);
      const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);""", body)
    d.execute_script("arguments[0].click();", pane(h, "u2").find_element(By.CSS_SELECTOR, '[data-action="add-detector"]'))
    check(wait_for(lambda: d.find_element(By.ID, "rule-dialog").get_attribute("open") is not None), "dialog not open")
    check(d.find_element(By.ID, "rule-body").get_attribute("value") == "Report for", "selection not prefilled")
    Select(d.find_element(By.ID, "rule-outcome")).select_by_value("enforced")
    d.find_element(By.ID, "rule-all-cols").click()
    d.find_element(By.ID, "rule-save").click()
    check(wait_for(lambda: all(h.row("/api/report")["cells"][c]["verdict"] == "enforced" for c in ("u2", "u3", "u4"))), str(h.row("/api/report")["cells"]))
    check(len(app_log()) == before, "re-evaluation sent requests")
    check(any(r["name"] for r in h.state()["settings"]["detection"]["rules"]), "rule not saved")


def test_30_notes_in_exports(h):
    h.page_fetch("/api/orders/1001")
    h.wait_idle()
    h.open_results()
    open_row(h, "/api/orders/1001", "u2")
    note = h.driver.find_element(By.ID, "note")
    note.send_keys("IDOR: customers can read admin orders")
    check(wait_for(lambda: h.row("/api/orders/1001")["note"] == "IDOR: customers can read admin orders"), "note not saved")
    check("IDOR: customers can read admin orders" in h.msg({"type": "exportResults", "format": "csv"}), "note missing from CSV")
    check("IDOR: customers can read admin orders" in h.msg({"type": "exportResults", "format": "html"}), "note missing from HTML")


def test_31_copy_as_curl(h):
    h.page_fetch("/api/orders/1001")
    h.wait_idle()
    h.open_results()
    d = h.driver
    open_row(h, "/api/orders/1001", "u2")
    pane(h, "u2").find_element(By.CSS_SELECTOR, '[data-action="curl"]').click()
    masked = results_var(h, "lastCopied")
    check("<redacted>" in masked and h.tokens["manager"] not in masked, "curl not redacted by default")
    d.find_element(By.ID, "reveal").click()
    pane(h, "u2").find_element(By.CSS_SELECTOR, '[data-action="curl"]').click()
    command = results_var(h, "lastCopied")
    check(h.tokens["manager"] in command, "revealed curl lacks the session")
    out = subprocess.run(["bash", "-c", command], capture_output=True, text=True, timeout=30).stdout
    status = re.search(r"HTTP/1\.[01] (\d{3})", out)
    check(status and status.group(1) == "200", f"curl status: {out[:120]}")
    body = json.loads(out.replace("\r\n", "\n").split("\n\n", 1)[1])
    check(body["id"] == 1001 and body["owner"] == "admin", "curl body differs from the replay")


def test_51_extra_session_headers_masked(h):
    key, token = "sk_e2e_APIKEY_7f3a9c", "tok_e2e_MRSECRET_42b1"
    h.settings(identities=h.identities(
        u2={"headers": [{"name": "X-Api-Key", "value": key}]},
        u3={"matchReplace": [{"target": "header", "headerName": "X-Auth-Token", "find": "", "replace": token}]},
    ))
    h.page_fetch("/api/echo?probe=keys")
    h.wait_idle()
    check(header(replays("/api/echo", user="manager")[0], "X-Api-Key") == key, "pasted header not sent")
    check(header(replays("/api/echo", user="alice")[0], "X-Auth-Token") == token, "match/replace header not sent")
    h.open_results()
    for col, name, secret in (("u2", "X-Api-Key", key), ("u3", "X-Auth-Token", token)):
        open_row(h, "/api/echo?probe=keys", col)
        check(f"{name}: {secret}" not in pane(h, col).text and f"{name}: ••••" in pane(h, col).text, f"{name} not masked in the detail pane")
        pane(h, col).find_element(By.CSS_SELECTOR, '[data-action="curl"]').click()
        copied = results_var(h, "lastCopied")
        check(secret not in copied and f"{name}: <redacted>" in copied, f"{name} in curl without reveal: {copied[:200]}")
    html = h.msg({"type": "exportResults", "format": "html"})
    check(key not in html and token not in html, "extra session header in HTML report without opting in")
    check(key in h.msg({"type": "exportResults", "format": "html", "includeSecrets": True}), "opted-in report lacks the header")


def test_32_keyboard_navigation(h):
    h.load_index()
    h.wait_idle()
    h.open_results()
    d = h.driver
    wrap = d.find_element(By.ID, "matrix-wrap")
    d.execute_script("arguments[0].focus();", wrap)
    wrap.send_keys(Keys.ARROW_DOWN, Keys.ARROW_DOWN)
    check(results_var(h, "focus.row") == 2, "down arrow")
    wrap.send_keys(Keys.ARROW_RIGHT, Keys.ARROW_RIGHT, Keys.ARROW_RIGHT)
    check(results_var(h, "focus.col") == 3, "right arrow")
    check(d.find_elements(By.CSS_SELECTOR, "#tbody td.focused"), "focused cell not shown")
    wrap.send_keys(Keys.ARROW_UP)
    check(results_var(h, "focus.row") == 1, "up arrow")
    wrap.send_keys(Keys.ENTER)
    check(wait_for(lambda: d.find_element(By.ID, "detail").is_displayed()), "Enter did not open detail")
    check(results_var(h, "detail.focusCol") == "u3", "Enter opened the wrong cell")
    d.execute_script("arguments[0].focus();", wrap)
    wrap.send_keys(Keys.ESCAPE)
    check(wait_for(lambda: not d.find_element(By.ID, "detail").is_displayed()), "Escape did not close detail")


def test_33_live_updates_keep_selection(h):
    h.driver.switch_to.window(h.web_handle)
    h.on_html_page()
    h.driver.execute_async_script("""
      const done = arguments[arguments.length - 1];
      (async () => { for (let i = 0; i < 40; i++) await fetch('/api/item/live-' + i); })().then(done);""")
    h.wait_idle()
    handle = h.open_results()
    d = h.driver
    d.execute_script("document.getElementById('matrix-wrap').scrollTop = 600;")
    time.sleep(0.3)
    row = d.find_elements(By.CSS_SELECTOR, "#tbody tr.data")[3]
    selected = row.get_attribute("data-id")
    row.find_element(By.CSS_SELECTOR, "td").click()
    time.sleep(0.5)
    scroll_before = d.execute_script("return document.getElementById('matrix-wrap').scrollTop;")
    h.on_html_page()
    h.driver.execute_async_script("""
      const done = arguments[arguments.length - 1];
      (async () => { for (let i = 0; i < 5; i++) await fetch('/api/item/new-' + i); })().then(done);""")
    h.wait_idle()
    d.switch_to.window(handle)
    check(wait_for(lambda: results_var(h, "results.size") == 45), "new rows did not arrive")
    check(results_var(h, "[...selection]") == [selected], "selection lost")
    check(abs(d.execute_script("return document.getElementById('matrix-wrap').scrollTop;") - scroll_before) < 2, "scroll position jumped")
    check(results_var(h, "detail && detail.id") == selected, "detail view switched rows")


# ================================================================ exports & settings

def test_34_csv_export(h):
    h.page_fetch("/api/orders/1001")
    h.page_fetch("/api/echo?x==cmd")
    h.wait_idle()
    h.clear_downloads()
    h.open_results()
    d = h.driver
    open_row(h, "/api/orders/1001", "u2")
    d.find_element(By.ID, "note").send_keys("=HYPERLINK(\"http://evil\")")
    time.sleep(0.6)
    d.find_element(By.ID, "export-btn").click()
    Select(d.find_element(By.ID, "export-format")).select_by_value("csv")
    Select(d.find_element(By.ID, "export-scope")).select_by_value("all")
    d.find_element(By.ID, "export-go").click()
    check(wait_for(lambda: h.downloads(".csv"), 10), "no CSV downloaded")
    with open(h.downloads(".csv")[0], newline="") as f:
        text = f.read()
    rows = list(csv.reader(io.StringIO(text)))
    head = rows[0]
    check(head[:7] == ["id", "time", "method", "url", "endpoint", "user1_status", "user1_length"], f"head {head[:7]}")
    for prefix in ("user_2", "user_3", "user_4", "no_session"):
        check(f"{prefix}_verdict" in head, f"missing {prefix} columns")
    check(len(head) == 7 + 5 * 4 + 2, f"column count {len(head)}")
    note_row = [r for r in rows[1:] if "/api/orders/1001" in r[3]][0]
    check(note_row[-1].startswith("'="), f"formula not guarded: {note_row[-1]}")
    check(any("x==cmd" in r[3] for r in rows[1:]), "URL with =cmd missing")
    for token in h.tokens.values():
        check(token not in text, "CSV contains a session token")


def test_35_html_report(h):
    evil = "<script>alert(1)</script>"
    h.page_fetch("/api/echo?q=" + evil)
    h.page_fetch("/api/orders/1001")
    h.wait_idle()
    h.clear_downloads()
    h.open_results()
    d = h.driver
    open_row(h, "/api/orders/1001", "u2")
    d.find_element(By.ID, "note").send_keys('"><img src=x onerror=alert(1)>')
    time.sleep(0.6)
    d.find_element(By.ID, "export-btn").click()
    Select(d.find_element(By.ID, "export-format")).select_by_value("html")
    Select(d.find_element(By.ID, "export-scope")).select_by_value("all")
    d.find_element(By.ID, "export-go").click()
    check(wait_for(lambda: h.downloads(".html"), 10), "no HTML downloaded")
    html = open(h.downloads(".html")[0]).read()
    check(not re.search(r"<script", html, re.I), "report contains a script tag")
    check("<img" not in html and evil not in html, "unescaped fuzz string in report")
    check("&lt;script&gt;alert(1)&lt;/script&gt;" in html, "escaped echo body missing")
    check("Comparison matrix" in html and "User 1 (browser)" in html, "matrix missing")
    for token in h.tokens.values():
        check(token not in html, "secret in report without opting in")


def test_36_settings_validation(h):
    d = h.driver
    page = h.open_page("options.html")
    include = d.find_element(By.CSS_SELECTOR, 'textarea[data-bind="scope.include"]')
    include.send_keys("\nbad host")
    check(wait_for(lambda: "bad host" in d.find_element(By.CSS_SELECTOR, '[data-error="scope.include"]').text), "bad host not flagged")
    click(d, d.find_element(By.ID, "save"))
    check("Fix the highlighted" in d.find_element(By.ID, "save-status").text, "save not blocked")
    check(h.state()["settings"]["scope"]["include"] == [SCOPE], "invalid scope saved")
    d.execute_script("const t = arguments[0]; t.value = arguments[1]; t.dispatchEvent(new Event('input', { bubbles: true }));", include, SCOPE)
    login_re = d.find_element(By.CSS_SELECTOR, 'input[data-bind="detection.loginRedirectRegex"]')
    login_re.clear()
    login_re.send_keys("(")
    check(wait_for(lambda: "Invalid regex" in d.find_element(By.CSS_SELECTOR, '[data-error="detection.loginRedirectRegex"]').text), "bad regex not flagged")
    d.execute_script("const t = arguments[0]; t.value = '(log[-_]?in)'; t.dispatchEvent(new Event('input', { bubbles: true }));", login_re)
    card = d.find_elements(By.CSS_SELECTOR, "#identities .card")[0]
    click(d, card.find_element(By.CSS_SELECTOR, '[data-action="add-mr"]'))
    card = d.find_elements(By.CSS_SELECTOR, "#identities .card")[0]
    row = card.find_elements(By.CSS_SELECTOR, ".mr-row")[0]
    row.find_element(By.CSS_SELECTOR, 'input[data-bind$=".find"]').send_keys("(")
    click(d, row.find_element(By.CSS_SELECTOR, 'input[data-bind$=".regex"]'))
    check(wait_for(lambda: "invalid regex" in d.find_element(By.CSS_SELECTOR, '[data-error="identities.0"]').text), "bad match/replace not flagged")
    click(d, d.find_element(By.ID, "save"))
    check("Fix the highlighted" in d.find_element(By.ID, "save-status").text, "save with bad rule not blocked")
    card = d.find_elements(By.CSS_SELECTOR, "#identities .card")[0]
    click(d, card.find_element(By.CSS_SELECTOR, '[data-action="remove-mr"]'))
    for _ in range(7):
        click(d, d.find_element(By.ID, "add-identity"))
    check(d.find_element(By.ID, "add-identity").get_attribute("disabled") is not None, "can add an 11th user")
    check(len(d.find_elements(By.CSS_SELECTOR, "#identities .card")) == 10, "expected 10 cards")
    # Saving 10 users (7 without a session yet) is allowed; the switch must not flip.
    h.msg({"type": "updateSettings", "patch": {"enabled": True}})
    d.switch_to.window(page)
    click(d, d.find_element(By.ID, "save"))
    check(wait_for(lambda: len(h.state()["settings"]["identities"]) == 10), "10 users not saved")
    check(h.state()["settings"]["enabled"], "Save flipped the switch")


def test_37_settings_export_import(h):
    h.clear_downloads()
    d = h.driver
    page = h.open_page("options.html")
    click(d, d.find_element(By.ID, "export"))
    check(wait_for(lambda: h.downloads(".json"), 10), "no settings file")
    data = json.load(open(h.downloads(".json")[0]))
    check(data["format"] == "crosscheck-settings" and all(i["cookie"] == "" for i in data["settings"]["identities"]), "secrets exported without opt-in")
    data["settings"]["identities"].append({"id": "imp", "name": "Imported", "cookie": "session=imported"})
    path = os.path.join(h.download_dir, "import-me.json")
    json.dump(data, open(path, "w"))
    d.switch_to.window(page)
    d.execute_script("document.getElementById('import-file').hidden = false;")
    d.find_element(By.ID, "import-file").send_keys(path)
    check(wait_for(lambda: "Imported 4 user" in d.find_element(By.ID, "import-status").text), d.find_element(By.ID, "import-status").text)
    ids = h.state()["settings"]["identities"]
    check([i["name"] for i in ids] == ["Manager", "Alice", "Bob", "Imported"], f"{[i['name'] for i in ids]}")
    check(ids[0]["cookie"] == f"session={h.tokens['manager']}", "existing secret lost on import")
    d.switch_to.window(page)
    d.find_element(By.ID, "export-secrets").click()
    h.clear_downloads()
    click(d, d.find_element(By.ID, "export"))
    check(wait_for(lambda: h.downloads(".json"), 10), "no settings file (with secrets)")
    with_secrets = json.load(open(h.downloads(".json")[0]))
    check(with_secrets["settings"]["identities"][0]["cookie"] == f"session={h.tokens['manager']}", "secrets missing when opted in")


def test_38_test_identity_button(h):
    h.page_fetch("/api/orders/1001?k=fresh")
    h.wait_idle()
    d = h.driver
    h.open_page("options.html")
    card = d.find_elements(By.CSS_SELECTOR, "#identities .card")[0]
    click(d, card.find_element(By.CSS_SELECTOR, '[data-action="test"]'))
    out = lambda: d.find_elements(By.CSS_SELECTOR, "#identities .card")[0].find_element(By.CSS_SELECTOR, "[data-test-result]").text  # noqa: E731
    check(wait_for(lambda: "this user got 200" in out()), f"test result: {out()}")
    check("% same as User 1" in out(), "similarity not shown")
    cookie = d.find_elements(By.CSS_SELECTOR, "#identities .card")[0].find_element(By.CSS_SELECTOR, 'input[data-bind="identities.0.cookie"]')
    d.execute_script("arguments[0].value = 'session=garbage'; arguments[0].dispatchEvent(new Event('input', { bubbles: true }));", cookie)
    click(d, d.find_elements(By.CSS_SELECTOR, "#identities .card")[0].find_element(By.CSS_SELECTOR, '[data-action="test"]'))
    check(wait_for(lambda: "this user got 401" in out()), f"garbage cookie result: {out()}")


def test_39_right_click_replay(h):
    h.page_fetch("/api/item/warmup")
    h.wait_idle()
    check(h.bg("return bg.menuState(args[0]).enabled;", OTHER + "/x") is False, "menu enabled out of scope")
    check(h.bg("return bg.menuState(args[0]).enabled;", APP + "/x") is True, "menu disabled in scope")
    out = h.bg("return await bg.handleMenuClick({ menuItemId: 'crosscheck-replay-page', pageUrl: args[0] });", APP + "/api/orders/1001?rc=1")
    check(out["ok"], str(out))
    h.wait_idle()
    row = h.row("/api/orders/1001?rc=1")
    check(row and row["source"] == "right-click" and row["cells"]["u2"]["verdict"] == "bypassed", str(row))
    check(h.find_results_handle(), "results tab not opened")
    check(h.driver.execute_script("return detail && detail.id;") == out["id"], "results tab not focused on the row")
    h.msg({"type": "toggle"})
    check(h.bg("return bg.menuState(args[0]).why;", APP + "/x") == "Crosscheck is off", "menu should explain it is off")


def test_40_add_site_to_scope(h):
    out = h.bg("return await bg.handleMenuClick({ menuItemId: 'crosscheck-add-scope', pageUrl: 'https://newsite.test/page' });")
    check(out["ok"] and "newsite.test" in h.state()["settings"]["scope"]["include"], str(out))


# ================================================================ limits & performance

def test_41_memory_caps(h):
    h.settings(limits={"maxResults": 100, "concurrency": 6})
    h.on_html_page()
    h.driver.execute_async_script("""
      const done = arguments[arguments.length - 1];
      (async () => { for (let i = 0; i < 150; i++) await fetch('/api/item/cap-' + i); })().then(done);""")
    h.wait_idle(60)
    rows = h.results()
    check(len(rows) == 100, f"rows {len(rows)}")
    check(rows[0]["path"] == "/api/item/cap-50", f"oldest kept {rows[0]['path']}")
    h.msg({"type": "clearResults"})
    # Each row holds ~5 bodies of ~6k chars (~30k); a 60k cap fits two rows' bodies.
    h.bg("bg.maxBodyChars = 60000;")
    h.on_html_page()
    h.driver.execute_async_script("""
      const done = arguments[arguments.length - 1];
      (async () => { for (let i = 0; i < 6; i++) await fetch('/api/big?lines=700&n=' + i); })().then(done);""")
    h.wait_idle()
    st = h.state()
    check(st["bodiesDiscarded"], "bodies not discarded")
    rows = h.results()
    first = h.msg({"type": "getResult", "id": rows[0]["id"]})
    last = h.msg({"type": "getResult", "id": rows[-1]["id"]})
    check(first["user1"].get("bodyDiscarded") and not last["user1"].get("bodyDiscarded"), "oldest bodies should go first")
    check(len(rows) == 6, "rows must be kept when only bodies are discarded")
    h.open_results()
    check(wait_for(lambda: "Older response bodies discarded" in h.driver.find_element(By.ID, "banners").text, 6), "banner missing")


def test_42_results_performance_5000x11(h):
    ids = [{"id": f"p{i}", "name": f"User {i}", "cookie": f"session={h.tokens['bob']}"} for i in range(10)]
    h.settings(enabled=False, identities=ids)
    h.bg("""
      const cols = [...Array(10).keys()].map((i) => 'p' + i).concat('unauth');
      const verdicts = ['bypassed', 'enforced', 'uncertain', 'enforced', 'error'];
      for (let n = 0; n < 5000; n++) {
        const cells = {};
        cols.forEach((c, k) => { cells[c] = { status: 200, bodyLength: 900 + n % 50, similarity: 0.5 + (k % 5) / 10, verdict: verdicts[(n + k) % 5], reason: 'synthetic', headers: [], bodyText: '' }; });
        bg.addResult({ method: n % 3 ? 'GET' : 'POST', url: 'http://app.test/api/item/' + n + '?x=' + (n % 7), user1: { status: 200, requestHeaders: [], headers: [], bodyText: '', bodyLength: 950 }, cells });
      }""")
    check(len(h.results()) == 1000, "maxResults should cap at 1000 by default")
    h.msg({"type": "clearResults"})
    h.settings(enabled=False, identities=ids, limits={"maxResults": 5000})
    h.bg("""
      const cols = [...Array(10).keys()].map((i) => 'p' + i).concat('unauth');
      const verdicts = ['bypassed', 'enforced', 'uncertain', 'enforced', 'error'];
      for (let n = 0; n < 5000; n++) {
        const cells = {};
        cols.forEach((c, k) => { cells[c] = { status: 200, bodyLength: 900 + n % 50, similarity: 0.5 + (k % 5) / 10, verdict: verdicts[(n + k) % 5], reason: 'synthetic', headers: [], bodyText: '' }; });
        bg.addResult({ method: n % 3 ? 'GET' : 'POST', url: 'http://app.test/api/item/' + n + '?x=' + (n % 7), user1: { status: 200, requestHeaders: [], headers: [], bodyText: '', bodyLength: 950 }, cells });
      }""")
    check(len(h.results()) == 5000, "5000 rows not loaded")
    h.open_results()
    d = h.driver
    timing = d.execute_async_script("""
      const done = arguments[arguments.length - 1];
      (async () => {
        const t0 = performance.now(); await loadResults(); const load = performance.now() - t0;
        let t = performance.now(); filters.search = 'item/42'; recompute(); const filter = performance.now() - t;
        filters.search = ''; t = performance.now(); sort = { key: 'p5', dir: 'desc' }; recompute(); const sortMs = performance.now() - t;
        const wrap = document.getElementById('matrix-wrap'); t = performance.now(); wrap.scrollTop = 120000; renderBody(); const scroll = performance.now() - t;
        return { load, filter, sortMs, scroll, cols: document.querySelectorAll('#thead th').length, domRows: document.querySelectorAll('#tbody tr.data').length };
      })().then(done);""")
    check(timing["cols"] == 14, f"expected 14 header cells (API, User 1, 10 users, No session, Result): {timing['cols']}")
    check(timing["load"] < 1500, f"initial render {timing['load']:.0f} ms")
    check(timing["filter"] < 500 and timing["sortMs"] < 500, f"filter {timing['filter']:.0f} ms, sort {timing['sortMs']:.0f} ms")
    check(timing["scroll"] < 100, f"scroll render {timing['scroll']:.0f} ms")
    check(timing["domRows"] < 80, f"virtualization: {timing['domRows']} rows in the DOM")
    print(f"      perf: load {timing['load']:.0f} ms, filter {timing['filter']:.0f} ms, sort {timing['sortMs']:.0f} ms, scroll {timing['scroll']:.1f} ms")


def test_43_page_speed(h):
    def load_time(n):
        h.driver.switch_to.window(h.web_handle)
        h.driver.get(f"{APP}/?n={n}")
        return h.driver.execute_async_script("window.loaded.then(() => arguments[arguments.length - 1](performance.now()));")
    for i in range(3):
        load_time(f"warm{i}")
    on, off = [], []
    for i in range(20):  # interleave so drift affects both equally
        h.settings(enabled=True)
        on.append(load_time(f"on{i}"))
        h.settings(enabled=False)
        off.append(load_time(f"off{i}"))
    avg_on, avg_off = statistics.mean(on), statistics.mean(off)
    print(f"      page load avg: on {avg_on:.1f} ms, off {avg_off:.1f} ms")
    # 20% of a ~40 ms local load is below timer noise, so allow a 10 ms floor.
    check(avg_on <= avg_off * 1.2 or avg_on - avg_off <= 10, f"Crosscheck slows pages: on {avg_on:.1f} ms vs off {avg_off:.1f} ms")


# ================================================================ history

def history_list(h):
    return h.msg({"type": "historyList"})


def current_session(hl):
    return next((s for s in hl["sessions"] if s["id"] == hl["currentSessionId"]), None)


def wait_saved(h, rows, timeout=15):
    """Waits until auto-save has written the current session with `rows` rows and nothing is pending."""
    def saved():
        hl = history_list(h)
        cur = current_session(hl)
        return hl if cur and cur["rowCount"] == rows and hl["unsaved"] == 0 else None
    if not wait_for(saved, timeout, 0.3):
        hl = history_list(h)
        cur = current_session(hl) or {}
        raise AssertionError(f"session not saved with {rows} rows: current has {cur.get('rowCount')} rows, "
                             f"workspace {[r['path'] for r in h.results()]}, unsaved {hl['unsaved']}, error {hl['error']}")
    return history_list(h)


def idb_rows(h, session_id):
    """Reads saved rows straight from IndexedDB (extension pages share the background's origin)."""
    return h.ext("""
      const db = await new Promise((resolve, reject) => {
        const r = indexedDB.open('crosscheck-history'); r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
      try {
        const rows = await new Promise((resolve, reject) => {
          const q = db.transaction('rows').objectStore('rows').getAll(IDBKeyRange.bound([args[0], ''], [args[0], '\uffff']));
          q.onsuccess = () => resolve(q.result); q.onerror = () => reject(q.error); });
        return rows.map((r) => ({ ...r, requestBody: r.requestBody && r.requestBody.bytes ? { ...r.requestBody, bytes: Array.from(r.requestBody.bytes) } : r.requestBody }));
      } finally { db.close(); }""", session_id)


def fresh_history(h):
    """An app page is open, its own request is cleared away, and only the new (empty) session exists."""
    h.on_html_page()
    h.wait_idle()
    h.msg({"type": "clearResults"})
    h.msg({"type": "historyDeleteOthers"})


def open_history_panel(h):
    d = h.driver
    if not d.find_element(By.ID, "history-panel").is_displayed():
        d.find_element(By.ID, "history-btn").click()
    check(wait_for(lambda: d.find_element(By.ID, "history-panel").is_displayed() and d.find_elements(By.CSS_SELECTOR, "#history-list > *")), "History panel did not open")


def history_item(h, session_id):
    return h.driver.find_element(By.CSS_SELECTOR, f'#history-list [data-session="{session_id}"]')


def test_44_history_autosave_survives_restart(h):
    h.load_index()
    h.wait_idle()
    before = sorted((r["path"], r["verdict"]) for r in h.results())
    hl = wait_saved(h, len(before))
    sid = hl["currentSessionId"]
    check(hl["available"] and hl["autoSave"], "auto-save should be on by default")
    check(current_session(hl)["counts"]["bypassed"] >= 1, "verdict counts missing from the session")
    rows = idb_rows(h, sid)
    check(len(rows) == len(before), f"{len(rows)} rows in IndexedDB, expected {len(before)}")
    blob = json.dumps(rows)
    for user, token in h.tokens.items():
        check(token not in blob, f"{user}'s session token was saved in clear")
    check("[not saved in history]" in blob, "redaction placeholder missing")
    check(any(r["user1"].get("bodyText") for r in rows), "response bodies not saved")

    h.restart_extension()
    check(h.results() == [], "the workspace should start empty after a restart")
    hl = history_list(h)
    check(any(s["id"] == sid for s in hl["sessions"]), "session lost across the restart")
    out = h.msg({"type": "historyLoad", "id": sid})
    check(out["ok"] and out["rows"] == len(before), str(out))
    check(sorted((r["path"], r["verdict"]) for r in h.results()) == before, "loaded rows differ from what was captured")
    detail = h.msg({"type": "getResult", "id": h.row("/api/orders/1001")["id"]})
    check(detail["user1"]["bodyText"] and detail["cells"]["u2"]["bodyText"], "bodies missing after load")
    # Replaying a loaded row uses the sessions in Settings, never the placeholder.
    app_reset()
    check(h.msg({"type": "replayAgain", "ids": [h.row("/api/orders/1001")["id"]]}) == 4, "replay count")
    h.wait_idle()
    sent = replays("/api/orders/1001")
    check(sorted(e["user"] or "anonymous" for e in sent) == ["alice", "anonymous", "bob", "manager"], f"replayed as {[e['user'] for e in sent]}")
    check("[not saved in history]" not in json.dumps(sent), "placeholder sent to the server")


def test_45_history_panel(h):
    d = h.driver
    fresh_history(h)
    h.page_fetch("/api/orders/1001")
    h.wait_idle()
    first = wait_saved(h, 1)["currentSessionId"]
    rh = h.open_results()
    check(wait_for(lambda: d.find_element(By.ID, "session-line").text.startswith("Session: ")), d.find_element(By.ID, "session-line").text)
    open_history_panel(h)
    item = history_item(h, first)
    check("CURRENT" in item.text.upper() and "1 API" in item.text, item.text)
    check(item.find_element(By.CSS_SELECTOR, '[data-action="delete"]').get_attribute("disabled") is not None, "the session in use must not be deletable")
    check(d.find_element(By.ID, "autosave").is_selected(), "auto-save checkbox should start on")

    d.find_element(By.ID, "autosave").click()
    check(wait_for(lambda: h.state()["settings"]["history"]["autoSave"] is False), "auto-save switch not saved")
    h.page_fetch("/api/me")
    h.wait_idle()
    d.switch_to.window(rh)
    check(wait_for(lambda: "1 unsaved" in d.find_element(By.ID, "session-line").text, 8), d.find_element(By.ID, "session-line").text)
    time.sleep(1.5)
    check(history_list(h)["unsaved"] == 1, "auto-save off must not write")
    open_history_panel(h)
    d.find_element(By.ID, "history-save").click()
    check(wait_for(lambda: history_list(h)["unsaved"] == 0), "Save now did not save")
    check(wait_for(lambda: d.find_element(By.ID, "history-status").text.startswith("Saved.")), d.find_element(By.ID, "history-status").text)

    history_item(h, first).find_element(By.CSS_SELECTOR, '[data-action="rename"]').click()
    check(wait_for(lambda: d.find_element(By.CSS_SELECTOR, '[data-role="rename-input"]')), "rename field did not appear")
    d.find_element(By.CSS_SELECTOR, '[data-role="rename-input"]').send_keys("Orders retest" + Keys.ENTER)
    check(wait_for(lambda: "Orders retest" in history_item(h, first).text), "rename not shown")
    check(wait_for(lambda: "Orders retest" in d.find_element(By.ID, "session-line").text), "session line not renamed")

    d.find_element(By.ID, "clear").click()
    check(wait_for(lambda: "stays in History" in d.find_element(By.ID, "clear-text").text), d.find_element(By.ID, "clear-text").text)
    d.find_element(By.ID, "clear-yes").click()
    check(wait_for(lambda: d.find_element(By.ID, "empty-last").is_displayed()), "empty view does not offer the last session")
    check("Orders retest" in d.find_element(By.ID, "empty-last-text").text, d.find_element(By.ID, "empty-last-text").text)
    d.find_element(By.ID, "load-last").click()
    check(wait_for(lambda: d.execute_script("return results.size") == 2), "Load it did not restore the rows")
    check(history_list(h)["currentSessionId"] == first, "loaded session is not current")

    # Unsaved work: loading asks first; "Save first, then load" keeps it as its own session.
    h.msg({"type": "clearResults"})
    h.page_fetch("/api/manager/reports")
    h.wait_idle()
    d.switch_to.window(rh)
    open_history_panel(h)
    count = len(history_list(h)["sessions"])
    history_item(h, first).find_element(By.CSS_SELECTOR, '[data-action="load"]').click()
    check(wait_for(lambda: "will be lost" in history_item(h, first).text), "no warning before discarding unsaved results")
    history_item(h, first).find_element(By.CSS_SELECTOR, '[data-action="load-save-first"]').click()
    check(wait_for(lambda: history_list(h)["currentSessionId"] == first and len(history_list(h)["sessions"]) == count + 1), "Save first, then load")
    check(wait_for(lambda: d.execute_script("return results.size") == 2), "matrix not refreshed after load")

    other = next(s["id"] for s in history_list(h)["sessions"] if s["id"] != first)
    open_history_panel(h)
    history_item(h, other).find_element(By.CSS_SELECTOR, '[data-action="delete"]').click()
    history_item(h, other).find_element(By.CSS_SELECTOR, '[data-action="delete-yes"]').click()
    check(wait_for(lambda: not any(s["id"] == other for s in history_list(h)["sessions"])), "session not deleted")
    check(wait_for(lambda: not d.find_elements(By.CSS_SELECTOR, f'#history-list [data-session="{other}"]')), "deleted session still listed")
    check(d.find_element(By.ID, "history-panel").is_displayed(), "panel closed itself after an inline action")


def test_46_history_private_windows_not_saved(h):
    if not h.state()["privateAllowed"]:
        raise Skip("private-window permission could not be granted")
    h.settings(filters={"requireSession": False})
    win = h.ext("return (await browser.windows.create({ incognito: true, url: args[0] })).id;", APP + "/api/public-but-sessioned?w=hist-private")
    check(wait_for(lambda: h.row("/api/public-but-sessioned?w=hist-private"), 10), "private-window request not captured")
    h.ext("await browser.windows.remove(args[0]);", win)
    h.visit("/api/public-but-sessioned?w=hist-normal")
    check(wait_for(lambda: h.row("/api/public-but-sessioned?w=hist-normal")), "normal request not captured")
    h.wait_idle()

    def saved():
        hl = history_list(h)
        cur = current_session(hl)
        return hl if cur and cur["rowCount"] == 1 and hl["privateNotSaved"] == 1 else None
    check(wait_for(saved, 10, 0.3), f"expected 1 saved row and 1 private row not saved: {history_list(h)}")
    hl = history_list(h)
    check(hl["unsaved"] == 1, "the private row should count as unsaved")
    check([r["path"] for r in idb_rows(h, hl["currentSessionId"])] == ["/api/public-but-sessioned?w=hist-normal"], "private row written to disk")
    check(h.row("/api/public-but-sessioned?w=hist-private")["incognito"] is True, "private row not marked")


def test_47_history_settings_page(h):
    d = h.driver
    handle = h.open_page("options.html")
    sec = d.find_element(By.ID, "sec-history")
    check(d.find_element(By.ID, "history-autosave").is_selected(), "auto-save should default to on in Settings")
    max_input = sec.find_element(By.CSS_SELECTOR, '[data-bind="history.maxSessions"]')
    check(max_input.get_attribute("value") == "50", "default session limit")
    max_input.clear()
    max_input.send_keys("0")
    d.find_element(By.ID, "save").click()
    check(wait_for(lambda: "1 to 500" in sec.find_element(By.CSS_SELECTOR, '[data-error="history"]').text), "range error not shown")
    check(h.state()["settings"]["history"]["maxSessions"] == 50, "an invalid limit was saved")
    max_input.clear()
    max_input.send_keys("7")
    days = sec.find_element(By.CSS_SELECTOR, '[data-bind="history.retentionDays"]')
    days.clear()
    days.send_keys("30")
    sec.find_element(By.CSS_SELECTOR, '[data-bind="history.keepSecrets"]').click()
    d.find_element(By.ID, "history-autosave").click()
    d.find_element(By.ID, "save").click()
    want = {"autoSave": False, "keepSecrets": True, "savePrivate": False, "maxSessions": 7, "retentionDays": 30}
    check(wait_for(lambda: h.state()["settings"]["history"] == want), str(h.state()["settings"]["history"]))
    d.switch_to.window(handle)
    d.find_element(By.ID, "open-history").click()
    check(wait_for(lambda: h.find_results_handle()), "results tab did not open")
    d.switch_to.window(h.find_results_handle())
    check(wait_for(lambda: d.find_element(By.ID, "history-panel").is_displayed()), "History panel not opened from Settings")
    check(not d.find_element(By.ID, "autosave").is_selected(), "panel switch out of sync with Settings")


def test_48_history_save_and_load_5000_rows(h):
    ids = [{"id": f"p{i}", "name": f"User {i}", "cookie": f"session={h.tokens['bob']}"} for i in range(10)]
    h.settings(enabled=False, identities=ids, limits={"maxResults": 5000})
    started = time.time()
    h.bg("""
      const cols = [...Array(10).keys()].map((i) => 'p' + i).concat('unauth');
      const verdicts = ['bypassed', 'enforced', 'uncertain', 'enforced', 'error'];
      const body = JSON.stringify({ items: [...Array(20).keys()].map((i) => ({ id: i, name: 'item ' + i })) });
      for (let n = 0; n < 5000; n++) {
        const cells = {};
        cols.forEach((c, k) => { cells[c] = { status: 200, bodyLength: body.length, similarity: 0.9, verdict: verdicts[(n + k) % 5], reason: 'synthetic',
          requestHeaders: [{ name: 'Cookie', value: 'session=secret-' + c }], headers: [], bodyText: body }; });
        bg.addResult({ method: 'GET', url: 'http://app.test/api/item/' + n, user1: { status: 200, requestHeaders: [{ name: 'Cookie', value: 'session=user1' }], headers: [], bodyText: body, bodyLength: body.length }, cells });
      }""")
    hl = wait_saved(h, 5000, timeout=120)
    save_s = time.time() - started
    sid = hl["currentSessionId"]
    size = current_session(hl)["bytes"]
    h.msg({"type": "clearResults"})
    started = time.time()
    out = h.msg({"type": "historyLoad", "id": sid})
    load_s = time.time() - started
    check(out["ok"] and out["rows"] == 5000, str(out))
    check(len(h.results()) == 5000, "not every row came back")
    check(save_s < 60 and load_s < 20, f"too slow: saved in {save_s:.1f} s, loaded in {load_s:.1f} s")
    print(f"      history: 5000 rows x 12 bodies (~{size / 1048576:.0f} MB) saved in {save_s:.1f} s, loaded in {load_s:.1f} s")


def test_49_history_ui_edge_cases(h):
    d = h.driver
    fresh_history(h)
    h.page_fetch("/api/orders/1001")
    h.wait_idle()
    first = wait_saved(h, 1)["currentSessionId"]
    rh = h.open_results()
    open_history_panel(h)

    # A session name is shown as text, never as HTML.
    evil = '<img src=x onerror="window.__pwned=1"><b id="inj">x</b>'
    check(h.msg({"type": "historyRename", "id": first, "name": evil})["ok"], "rename refused")
    check(wait_for(lambda: evil in history_item(h, first).text), "name not shown literally")
    time.sleep(0.5)
    check(not d.find_elements(By.ID, "inj") and d.execute_script("return !window.__pwned"), "session name was injected as HTML")
    check(evil in d.find_element(By.ID, "session-line").text or wait_for(lambda: evil in d.find_element(By.ID, "session-line").text), "header shows the literal name")

    # Escape cancels a rename without saving.
    history_item(h, first).find_element(By.CSS_SELECTOR, '[data-action="rename"]').click()
    check(wait_for(lambda: d.find_element(By.CSS_SELECTOR, '[data-role="rename-input"]')), "rename field")
    d.find_element(By.CSS_SELECTOR, '[data-role="rename-input"]').send_keys("should not stick" + Keys.ESCAPE)
    check(wait_for(lambda: not d.find_elements(By.CSS_SELECTOR, '[data-role="rename-input"]')), "Escape did not close the field")
    check(history_list(h)["sessions"][0]["name"] == evil, "Escape saved the name")
    check(d.find_element(By.ID, "history-panel").is_displayed(), "Escape closed the whole panel")
    # Cancel button too.
    history_item(h, first).find_element(By.CSS_SELECTOR, '[data-action="rename"]').click()
    d.find_element(By.CSS_SELECTOR, '[data-action="rename-cancel"]').click()
    check(wait_for(lambda: not d.find_elements(By.CSS_SELECTOR, '[data-role="rename-input"]')), "Cancel did not close the field")

    # A second session; delete → Cancel keeps it.
    h.msg({"type": "clearResults"})
    h.page_fetch("/api/me")
    h.wait_idle()
    second = wait_saved(h, 1)["currentSessionId"]
    d.switch_to.window(rh)
    open_history_panel(h)
    check(wait_for(lambda: d.find_elements(By.CSS_SELECTOR, f'#history-list [data-session="{first}"]')), "first session not listed")
    history_item(h, first).find_element(By.CSS_SELECTOR, '[data-action="delete"]').click()
    history_item(h, first).find_element(By.CSS_SELECTOR, '[data-action="delete-no"]').click()
    check(any(s["id"] == first for s in history_list(h)["sessions"]), "Cancel deleted the session")

    # Load with unsaved work → Cancel leaves everything as it was.
    h.msg({"type": "updateSettings", "patch": {"history": {**h.state()["settings"]["history"], "autoSave": False}}})
    h.page_fetch("/api/admin/users")
    h.wait_idle()
    d.switch_to.window(rh)
    open_history_panel(h)
    history_item(h, first).find_element(By.CSS_SELECTOR, '[data-action="load"]').click()
    check(wait_for(lambda: "will be lost" in history_item(h, first).text), "no confirm")
    history_item(h, first).find_element(By.CSS_SELECTOR, '[data-action="load-cancel"]').click()
    check(wait_for(lambda: "will be lost" not in history_item(h, first).text), "confirm did not go away")
    check(history_list(h)["currentSessionId"] == second and len(h.results()) == 2, "Cancel changed the workspace")

    # Reload the current session: unsaved row discarded only after confirming.
    history_item(h, second).find_element(By.CSS_SELECTOR, '[data-action="load"]').click()
    check(wait_for(lambda: "will be lost" in history_item(h, second).text), "reload did not warn")
    history_item(h, second).find_element(By.CSS_SELECTOR, '[data-action="load-discard"]').click()
    check(wait_for(lambda: len(h.results()) == 1 and d.execute_script("return results.size") == 1), "reload did not restore the saved state")

    # Deleted elsewhere (another tab / message): the open panel updates by itself.
    h.msg({"type": "historyDelete", "id": first})
    d.switch_to.window(rh)
    check(wait_for(lambda: not d.find_elements(By.CSS_SELECTOR, f'#history-list [data-session="{first}"]'), 5), "panel kept a deleted session")
    check("1 saved session" in d.find_element(By.ID, "history-usage").text, d.find_element(By.ID, "history-usage").text)

    # Settings → Open History with the results tab already open switches to it and opens the panel.
    d.find_element(By.ID, "history-btn").click()
    check(wait_for(lambda: not d.find_element(By.ID, "history-panel").is_displayed()), "panel did not close")
    handles = set(d.window_handles)
    h.open_page("options.html")
    d.find_element(By.ID, "open-history").click()
    time.sleep(1)
    check(len([x for x in d.window_handles if x not in handles]) == 1, "a second results tab was opened")
    d.switch_to.window(rh)
    check(wait_for(lambda: d.find_element(By.ID, "history-panel").is_displayed()), "existing tab did not open the panel")


def test_50_history_rename_survives_autosave_and_reopen(h):
    d = h.driver
    fresh_history(h)
    h.page_fetch("/api/orders/1001")
    h.wait_idle()
    sid = wait_saved(h, 1)["currentSessionId"]
    rh = h.open_results()
    open_history_panel(h)
    history_item(h, sid).find_element(By.CSS_SELECTOR, '[data-action="rename"]').click()
    check(wait_for(lambda: d.find_element(By.CSS_SELECTOR, '[data-role="rename-input"]')), "rename field")
    d.find_element(By.CSS_SELECTOR, '[data-role="rename-input"]').send_keys("Half typed")
    # Auto-save refreshes the panel while the user is typing.
    for path in ("/api/me", "/api/manager/reports", "/api/admin/users"):
        h.page_fetch(path)
    h.wait_idle()
    wait_saved(h, 4)
    d.switch_to.window(rh)
    time.sleep(1)
    field = d.find_element(By.CSS_SELECTOR, '[data-role="rename-input"]')
    check(field.get_attribute("value") == "Half typed", f"typed text lost: {field.get_attribute('value')!r}")
    field.send_keys(" name" + Keys.ENTER)
    check(wait_for(lambda: history_list(h)["sessions"][0]["name"] == "Half typed name"), "rename after refresh")

    # A stale "will be lost" confirmation doesn't survive closing and reopening the panel.
    h.msg({"type": "updateSettings", "patch": {"history": {**h.state()["settings"]["history"], "autoSave": False}}})
    h.msg({"type": "clearResults"})
    h.page_fetch("/api/me")
    h.wait_idle()
    d.switch_to.window(rh)
    open_history_panel(h)
    history_item(h, sid).find_element(By.CSS_SELECTOR, '[data-action="load"]').click()
    check(wait_for(lambda: "will be lost" in history_item(h, sid).text), "confirm")
    d.find_element(By.ID, "history-btn").click()
    open_history_panel(h)
    check("will be lost" not in history_item(h, sid).text, "stale confirmation shown after reopening")

    # Settings → Open History works twice in a row (tab already at #history…).
    for attempt in (1, 2):
        d.switch_to.window(rh)
        if d.find_element(By.ID, "history-panel").is_displayed():
            d.find_element(By.ID, "history-btn").click()
        check(wait_for(lambda: not d.find_element(By.ID, "history-panel").is_displayed()), "panel did not close")
        opts = h.open_page("options.html")
        d.find_element(By.ID, "open-history").click()
        d.switch_to.window(rh)
        check(wait_for(lambda: d.find_element(By.ID, "history-panel").is_displayed()), f"Open History attempt {attempt} did not open the panel")
        d.switch_to.window(opts)
        d.execute_script("window.onbeforeunload = null;")
        d.close()


TESTS = [
    test_01_consent_gate, test_02_empty_scope_tests_nothing, test_03_out_of_scope_and_static_never_captured,
    test_04_unsafe_methods_off_by_default, test_05_unsafe_allow_list, test_06_private_window_scope, test_07_container_scope,
    test_08_expected_matrix, test_09_session_isolation, test_10_no_replay_loop, test_11_fan_out_order_and_concurrency,
    test_12_dedupe, test_13_pause_resume_stop, test_14_timeout, test_15_header_conditions, test_16_multipart,
    test_17_match_replace, test_18_add_identity_later, test_19_reorder_identities, test_20_disable_identity,
    test_21_matrix_header, test_22_filters, test_23_sorting, test_24_group_by_endpoint, test_25_column_controls,
    test_26_detail_panes, test_27_diff, test_28_replay_cell_again, test_29_add_detector_from_response,
    test_30_notes_in_exports, test_31_copy_as_curl, test_32_keyboard_navigation, test_33_live_updates_keep_selection,
    test_34_csv_export, test_35_html_report, test_36_settings_validation, test_37_settings_export_import,
    test_38_test_identity_button, test_39_right_click_replay, test_40_add_site_to_scope, test_41_memory_caps,
    test_42_results_performance_5000x11, test_43_page_speed,
    test_44_history_autosave_survives_restart, test_45_history_panel, test_46_history_private_windows_not_saved,
    test_47_history_settings_page, test_48_history_save_and_load_5000_rows, test_49_history_ui_edge_cases,
    test_50_history_rename_survives_autosave_and_reopen, test_51_extra_session_headers_masked,
]


# ================================================================ screenshots (44)

def take_screenshots(args, download_dir):
    out = os.path.join(os.path.dirname(__file__), "screenshots")
    os.makedirs(out, exist_ok=True)
    for dark in (False, True):
        suffix = "dark" if dark else "light"
        driver = make_driver(args.geckodriver, args.addon, False, download_dir, dark=dark)
        try:
            h = Harness(driver, download_dir)
            h.settings()
            h.load_index()
            h.visit("/admin")
            h.wait_idle()
            driver.set_window_size(1400, 1100)
            wait_saved(h, len(h.results()))
            h.open_results()
            driver.save_screenshot(os.path.join(out, f"results-{suffix}.png"))
            open_history_panel(h)
            time.sleep(0.3)
            driver.save_screenshot(os.path.join(out, f"history-{suffix}.png"))
            driver.find_element(By.ID, "history-btn").click()
            open_row(h, "/api/orders/1001", "u2")
            driver.execute_script("document.getElementById('detail').scrollIntoView();")
            time.sleep(0.3)
            driver.save_screenshot(os.path.join(out, f"detail-{suffix}.png"))
            h.close_extra_tabs()
            open_privileged(driver, f"{BASE}/options.html")
            time.sleep(0.6)
            driver.save_screenshot(os.path.join(out, f"settings-{suffix}.png"))
            driver.set_window_size(420, 900)
            open_privileged(driver, f"{BASE}/popup.html")
            time.sleep(1.2)
            driver.save_screenshot(os.path.join(out, f"popup-{suffix}.png"))
            driver.set_window_size(400, 900)
            h.open_results()
            driver.save_screenshot(os.path.join(out, f"results-narrow-{suffix}.png"))
        finally:
            driver.quit()
    print(f"screenshots saved to {out}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--geckodriver", required=True)
    parser.add_argument("--addon", default=os.path.join(ROOT, "src"))
    parser.add_argument("--headed", action="store_true")
    parser.add_argument("-k", help="only run tests whose name contains this")
    parser.add_argument("--screenshots", action="store_true", help="also capture light/dark screenshots")
    parser.add_argument("--only-screenshots", action="store_true")
    args = parser.parse_args()
    args.addon = os.path.abspath(args.addon)

    target_app.serve(18200, "main")
    target_app.serve(18201, "other")
    download_dir = tempfile.mkdtemp(prefix="crosscheck-e2e-")
    if args.only_screenshots:
        take_screenshots(args, download_dir)
        return

    driver = make_driver(args.geckodriver, args.addon, args.headed, download_dir)
    results = []
    try:
        h = Harness(driver, download_dir)
        for test in TESTS:
            if args.k and args.k not in test.__name__:
                continue
            started = time.time()
            try:
                h.reset()
                test(h)
                results.append((test.__name__, "PASS", ""))
            except Skip as reason:
                results.append((test.__name__, "SKIP", str(reason)))
            except Exception as error:  # noqa: BLE001 - report each failure and continue
                detail = f"{type(error).__name__}: {error}"
                if not isinstance(error, AssertionError):
                    detail += "\n" + traceback.format_exc(limit=4)
                results.append((test.__name__, "FAIL", detail))
            print(f"{results[-1][1]:4}  {results[-1][0]}  ({time.time() - started:.1f}s)  {results[-1][2]}", flush=True)
    finally:
        try:
            for handle in driver.window_handles:
                driver.switch_to.window(handle)
                driver.execute_script("window.onbeforeunload = null;")
        except Exception:  # noqa: BLE001
            pass
        driver.quit()
    if args.screenshots:
        take_screenshots(args, download_dir)
    failed = [r for r in results if r[1] == "FAIL"]
    skipped = [r for r in results if r[1] == "SKIP"]
    print(f"\n{len(results) - len(failed) - len(skipped)} passed, {len(skipped)} skipped, {len(failed)} failed, of {len(results)}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
