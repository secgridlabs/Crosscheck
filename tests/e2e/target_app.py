"""Deliberately vulnerable local web app for Crosscheck's end-to-end tests.

Never expose this outside a test machine. Accounts: admin (1001), manager (1002),
alice (1003), bob (1004); password "pw". Every response sets a `tracker` cookie
so tests can prove replays never change the browser's cookie jar.

GET /__log returns every request received (with which session made it);
POST /__reset clears the log and counters; GET /__state returns counters.
"""

import json
import secrets
import threading
import time
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

USERS = {"admin": 1001, "manager": 1002, "alice": 1003, "bob": 1004}
CUSTOMERS = {"alice", "bob"}


def _words(seed, n):
    return " ".join(f"{seed}{i}" for i in range(n))


ORDER_1001 = {
    "id": 1001, "owner": "admin", "status": "shipped",
    "items": [{"sku": f"SKU-{i:04d}", "name": f"Widget model {i} deluxe edition", "qty": i % 4 + 1} for i in range(25)],
    "shipping": "12 Admin Street, Springfield, delivered by courier with signature",
}

PUBLIC = {"announcement": "Scheduled maintenance this weekend. " + _words("notice", 40)}

MANAGER_REPORTS = {"title": "Quarterly team report", "rows": [{"team": f"Team {i}", "score": i * 7, "notes": "on track for the quarter goals"} for i in range(20)]}


def profile(user):
    # Very different per user so similarity is low.
    return {
        "user": user, "id": USERS[user],
        "bio": f"{user} " + _words(f"{user}-bio-", 60),
        "activity": [f"{user} did thing {i} at place {user}{i}" for i in range(20)],
    }


def report(user):
    # Same layout for everyone, a few numbers differ: similarity ~0.75.
    base = USERS[user]
    filler = "\n".join(f"section{i} describes the regional performance in detail" for i in range(25))
    return (f"Report for {user}.\nRevenue {base * 3} units.\n{filler}\n"
            f"Margin {base % 97 + 10} percent.\n{filler[:400]}\nVisitors {base * 11} total.\nRefunds {base % 13} cases.")


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.sessions = {}
        self.reset()

    def reset(self):
        with self.lock:
            self.log = []
            self.transfers = 0
            self.inflight = 0
            self.max_inflight_replays = 0
            self.inflight_replays = 0
            self.seq = 0


STATE = State()


def make_handler(port_label):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        # ---------- helpers ----------

        def session_user(self):
            cookie = self.headers.get("Cookie") or ""
            for part in cookie.split(";"):
                name, _, value = part.strip().partition("=")
                if name == "session" and value in STATE.sessions:
                    return STATE.sessions[value], value
            return None, None

        def send(self, status, body=b"", content_type="application/json", extra=()):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            elif isinstance(body, str):
                body = body.encode()
            tracker = secrets.token_hex(6)
            self.entry["set_tracker"] = tracker
            self.entry["status"] = status
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Set-Cookie", f"tracker={tracker}; Path=/")
            for k, v in extra:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def read_body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else b""

        # ---------- dispatch ----------

        def handle_any(self):
            url = urlparse(self.path)
            path = url.path
            query = parse_qs(url.query)
            raw = self.read_body()
            user, session = self.session_user()
            is_replay = user != "admin" or path.startswith("/__")
            with STATE.lock:
                STATE.seq += 1
                self.entry = {
                    "seq": STATE.seq, "t": time.time(), "port": port_label, "method": self.command, "path": path,
                    "query": url.query, "user": user, "session": session,
                    "headers": {k: v for k, v in self.headers.items()}, "body": raw.decode("utf-8", "replace")[:5000],
                }
                if not path.startswith("/__"):
                    STATE.log.append(self.entry)
                if user != "admin" and not path.startswith("/__"):
                    STATE.inflight_replays += 1
                    STATE.max_inflight_replays = max(STATE.max_inflight_replays, STATE.inflight_replays)
            try:
                self.route(path, query, raw, user, session)
            finally:
                if user != "admin" and not path.startswith("/__"):
                    with STATE.lock:
                        STATE.inflight_replays -= 1
            del is_replay

        do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = handle_any

        def route(self, path, query, raw, user, session):
            if path == "/__log":
                with STATE.lock:
                    return self.send(200, list(STATE.log))
            if path == "/__reset":
                STATE.reset()
                return self.send(200, {"ok": True})
            if path == "/__state":
                with STATE.lock:
                    return self.send(200, {"transfers": STATE.transfers, "max_inflight_replays": STATE.max_inflight_replays})
            if path == "/login" and self.command == "POST":
                form = parse_qs(raw.decode())
                name = (form.get("user") or [""])[0]
                if name in USERS and (form.get("password") or [""])[0] == "pw":
                    token = f"{name}-{secrets.token_hex(8)}"
                    STATE.sessions[token] = name
                    return self.send(200, {"ok": True, "session": token}, extra=[("Set-Cookie", f"session={token}; Path=/")])
                return self.send(403, {"error": "bad login"})
            if path == "/login":
                return self.send(200, "<!doctype html><title>Login</title><h1>Please log in</h1>", "text/html")
            if path == "/":
                return self.send(200, INDEX_HTML, "text/html")
            if path == "/static/app.js":
                return self.send(200, "console.log('app');", "application/javascript")
            if path == "/logo.png":
                return self.send(200, b"\x89PNG\r\n\x1a\nfake", "image/png")
            if path == "/api/public-but-sessioned":
                return self.send(200, PUBLIC)
            if path == "/admin":
                if user == "admin":
                    return self.send(200, "<!doctype html><title>Admin</title><h1>Admin console</h1>" + _words("admin-panel-", 50), "text/html")
                return self.send(302, b"", extra=[("Location", "/login?next=/admin")])
            if path == "/api/manager/reports" and not user:
                return self.send(302, b"", extra=[("Location", "/login?next=/api/manager/reports")])

            # Everything below needs a session.
            if not user:
                return self.send(401, {"error": "login required"})

            if path.startswith("/api/orders/"):
                order_id = path.rsplit("/", 1)[-1]
                order = dict(ORDER_1001, id=int(order_id) if order_id.isdigit() else order_id)
                return self.send(200, order)
            if path == "/api/admin/users":
                if user != "admin":
                    return self.send(403, {"error": "forbidden"})
                return self.send(200, {"users": [{"name": n, "id": i, "email": f"{n}@corp.test", "role": "user" if n in CUSTOMERS else n} for n, i in USERS.items()]})
            if path == "/api/manager/reports":
                if user not in ("admin", "manager"):
                    return self.send(403, {"error": "forbidden"})
                return self.send(200, MANAGER_REPORTS)
            if path == "/api/me":
                return self.send(200, profile(user))
            if path == "/api/report":
                return self.send(200, report(user), "text/plain")
            if path.startswith("/api/hidden/"):
                if user != "admin":
                    return self.send(404, {"error": "not found"})
                return self.send(200, {"secret": "hidden admin document", "body": _words("hidden-", 60)})
            if path == "/api/flaky":
                if user != "admin":
                    return self.send(500, {"error": "internal error"})
                return self.send(200, {"data": _words("flaky-", 60)})
            if path == "/api/denied-200":
                if user != "admin":
                    return self.send(200, "<h1>Access denied</h1><p>You do not have permission to view this page.</p>", "text/html")
                return self.send(200, {"data": _words("allowed-", 60)})
            if path == "/api/slow":
                if user != "admin":
                    time.sleep(20)
                return self.send(200, {"slow": True, "user": user})
            if path == "/api/wait":
                time.sleep(float((query.get("ms") or ["300"])[0]) / 1000)
                return self.send(200, {"waited": True, "data": _words("wait-", 30)})
            if path.startswith("/api/item/"):
                return self.send(200, {"item": path.rsplit("/", 1)[-1], "data": _words("item-", 30)})
            if path == "/api/big":
                lines = int((query.get("lines") or ["6000"])[0])
                return self.send(200, "\n".join(f"line {i} {user if i % 1000 == 0 else ''}" for i in range(lines)), "text/plain")
            if path == "/api/echo":
                return self.send(200, {"method": self.command, "path": path, "query": parse_qs(urlparse(self.path).query),
                                       "headers": {k: v for k, v in self.headers.items()}, "body": raw.decode("utf-8", "replace"),
                                       "user": user})
            if path == "/api/transfer" and self.command == "POST":
                with STATE.lock:
                    STATE.transfers += 1
                    count = STATE.transfers
                return self.send(200, {"ok": True, "transfers": count})
            if path == "/api/csrf-token":
                return self.send(200, {"token": f"csrf-{session}"})
            if path == "/api/csrf-action" and self.command == "POST":
                if self.headers.get("X-CSRF-Token") != f"csrf-{session}":
                    return self.send(400, {"error": "bad csrf token"})
                return self.send(200, {"ok": True, "done": _words("csrf-done-", 30)})
            if path == "/api/search" and self.command == "POST":
                q = (parse_qs(raw.decode()).get("q") or [""])[0]
                visible = list(USERS) if user == "admin" else [user]
                return self.send(200, {"q": q, "results": [f"{n}: record matching {q}" for n in visible] + [_words("search-", 25)]})
            if path in ("/api/upload-text", "/api/upload-file") and self.command == "POST":
                ctype = self.headers.get("Content-Type", "")
                message = BytesParser(policy=HTTP).parsebytes(f"Content-Type: {ctype}\r\n\r\n".encode() + raw)
                fields = {}
                for part in message.iter_parts() if message.is_multipart() else []:
                    name = part.get_param("name", header="content-disposition")
                    filename = part.get_filename()
                    payload = part.get_payload(decode=True) or b""
                    fields[name] = {"filename": filename, "size": len(payload)} if filename else payload.decode("utf-8", "replace")
                return self.send(200, {"fields": fields, "data": _words("upload-", 25)})
            return self.send(404, {"error": "no such endpoint"})

    return Handler


INDEX_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Target app</title><script src="/static/app.js"></script></head>
<body>
<h1>Target app</h1><img src="/logo.png" alt="">
<div id="out"></div>
<form id="search" method="post" action="/api/search"><input name="q" value="admin"><button>Search</button></form>
<form id="upload-text" method="post" action="/api/upload-text" enctype="multipart/form-data">
  <input name="title" value="Hello there"><input name="comment" value="multi word comment"><button>Upload text</button></form>
<form id="upload-file" method="post" action="/api/upload-file" enctype="multipart/form-data">
  <input name="label" value="doc"><input type="file" name="doc" id="doc"><button>Upload file</button></form>
<script>
const APIS = ["/api/orders/1001", "/api/admin/users", "/api/manager/reports", "/api/me", "/api/public-but-sessioned",
  "/api/report", "/api/hidden/1001", "/api/flaky", "/api/denied-200"];
window.loaded = Promise.all(APIS.map((p) => fetch(p, { headers: { "X-Requested-With": "XMLHttpRequest" } })
  .then((r) => r.status).catch(() => 0))).then((s) => { document.getElementById("out").textContent = "loaded " + s.join(","); return s; });
</script>
</body></html>"""


def serve(port, label, host="0.0.0.0"):
    server = ThreadingHTTPServer((host, port), make_handler(label))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


if __name__ == "__main__":
    serve(18200, "main")
    serve(18201, "other")
    print("target app on :18200 (in scope) and :18201 (out of scope)")
    while True:
        time.sleep(3600)
