"use strict";

// Runs background.js against a simulated Firefox (`browser` object, webRequest
// pipeline and fetch) so capture, isolation and queueing can be tested in Node.
// Approach adapted from Detour's tests/unit/background.test.js.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const SRC = path.join(__dirname, "..", "..", "src");
const OWN = "moz-extension://test-uuid/";
const LIBS = ["lib/core.js", "lib/body.js", "lib/matchreplace.js", "lib/detect.js", "lib/export.js", "lib/history.js", "background.js"];
const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));
const enc = (s) => new TextEncoder().encode(s);

function event() {
  const listeners = [];
  return { listeners, addListener: (fn) => listeners.push(fn) };
}

const unrefTimeout = (fn, ms) => {
  const t = setTimeout(fn, ms);
  if (t.unref) t.unref();
  return t;
};

/*
 * server(request) -> { status, headers: [{name,value}], body: string } (or a Promise of it)
 * request = { url, method, headers: [{name,value}] (as the target receives them), body: string }
 */
// historyBackend: a backend from lib/history.js (default: a fresh in-memory one), or null for "no IndexedDB".
function makeFirefox({ stored, server, storageDelayMs = 0, historyBackend }) {
  let storageData = stored === undefined ? {} : { settings: stored };
  let nextRequestId = 1000;
  const sent = []; // what the target received from replays
  const jar = { setCookieSeenByBrowser: [] };
  const inFlight = { now: 0, max: 0 };
  const starts = [];
  const filters = new Map();

  const browser = {
    storage: {
      local: {
        get: () => new Promise((resolve) => setTimeout(() => resolve({ ...storageData }), storageDelayMs)),
        set: async (data) => { storageData = { ...storageData, ...JSON.parse(JSON.stringify(data)) }; },
      },
      onChanged: event(),
    },
    webRequest: {
      onBeforeRequest: event(), onSendHeaders: event(), onBeforeSendHeaders: event(),
      onHeadersReceived: event(), onCompleted: event(), onErrorOccurred: event(),
      filterResponseData: (requestId) => {
        const f = { written: [], write(d) { this.written.push(d); }, close() { this.closed = true; }, disconnect() { this.disconnected = true; } };
        filters.set(requestId, f);
        return f;
      },
    },
    browserAction: { setIcon: async () => {}, setTitle: async (d) => { browser._title = d.title; }, setBadgeText: async (d) => { browser._badge = d.text; }, setBadgeBackgroundColor: async () => {} },
    runtime: { id: "crosscheck@test", getURL: (p) => OWN + p, onMessage: event(), sendMessage: async () => {} },
    tabs: { query: async () => [], create: async (o) => ({ id: 77, ...o }), update: async () => ({}) },
    windows: { update: async () => ({}) },
    menus: { removeAll: async () => {}, create: () => {}, update: () => {}, refresh: () => {}, onShown: event(), onClicked: event() },
    contextualIdentities: { query: async () => [] },
    extension: { isAllowedIncognitoAccess: async () => true },
  };

  // Simulated network for replays: runs the extension's webRequest listeners like Firefox would.
  async function fakeFetch(url, init) {
    const requestId = String(nextRequestId++);
    const method = init.method || "GET";
    // Without credentials: "omit" Firefox would attach and store browser cookies.
    if (init.credentials !== "omit") jar.credentialed = (jar.credentialed || 0) + 1;
    const bodyText = init.body ? new TextDecoder().decode(init.body) : "";
    const tagName = Object.keys(init.headers)[0];
    let headers = [{ name: "Host", value: new URL(url).host }, { name: "Accept", value: "*/*" }, { name: tagName, value: init.headers[tagName] }];
    if (init.body) headers.push({ name: "Content-Length", value: String(init.body.byteLength) });
    for (const l of browser.webRequest.onBeforeRequest.listeners) l({ requestId, url, method, type: "xmlhttprequest", tabId: -1, originUrl: `${OWN}_generated_background_page.html`, timeStamp: Date.now() });
    for (const l of browser.webRequest.onBeforeSendHeaders.listeners) {
      const out = l({ requestId, url, method, requestHeaders: headers });
      if (out && out.requestHeaders) headers = out.requestHeaders;
    }
    for (const l of browser.webRequest.onSendHeaders.listeners) l({ requestId, url, requestHeaders: headers });
    const received = { url, method, headers, body: bodyText };
    sent.push(received);
    inFlight.now++;
    inFlight.max = Math.max(inFlight.max, inFlight.now);
    starts.push(Date.now());
    try {
      const response = await Promise.race([
        Promise.resolve(server(received)),
        new Promise((_, reject) => init.signal && init.signal.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" })))),
      ]);
      let responseHeaders = response.headers || [];
      for (const l of browser.webRequest.onHeadersReceived.listeners) {
        const out = l({ requestId, url, statusCode: response.status, responseHeaders });
        if (out && out.responseHeaders) responseHeaders = out.responseHeaders;
      }
      jar.setCookieSeenByBrowser.push(...responseHeaders.filter((h) => /^set-cookie/i.test(h.name)).map((h) => h.value));
      for (const l of browser.webRequest.onCompleted.listeners) l({ requestId, url, timeStamp: Date.now() });
      if (response.status >= 300 && response.status < 400 && init.redirect === "manual") return { type: "opaqueredirect", status: 0, body: null };
      return new Response(response.body || "", { status: response.status });
    } finally {
      inFlight.now--;
    }
  }

  const context = vm.createContext({
    browser, console, URL, URLSearchParams, AbortController, TextEncoder, TextDecoder, Response, Blob,
    crypto: globalThis.crypto, setTimeout: unrefTimeout, clearTimeout, fetch: fakeFetch, structuredClone,
  });
  context.self = context;
  let backend = historyBackend;
  for (const lib of LIBS) {
    vm.runInContext(fs.readFileSync(path.join(SRC, lib), "utf8"), context, { filename: path.join(SRC, lib) });
    if (lib === "lib/history.js") {
      if (backend === undefined) backend = context.CrosscheckHistory.memoryBackend();
      context.CrosscheckHistory.defaultBackend = () => backend;
    }
  }

  // Simulates User 1's browser making a request, end to end.
  let originalId = 1;
  async function browse({ url, method = "GET", type = "xmlhttprequest", tabId = 3, headers, requestBody, status = 200, responseHeaders = [], body = "", originUrl = "http://app.test/", incognito = false, cookieStoreId = "firefox-default" }) {
    const requestId = `o${originalId++}`;
    const reqHeaders = headers || [{ name: "Host", value: new URL(url).host }, { name: "Cookie", value: "session=user1-secret" }, { name: "Accept", value: "*/*" }];
    const details = { requestId, url, method, type, tabId, incognito, cookieStoreId, originUrl, timeStamp: Date.now(), requestBody };
    for (const l of browser.webRequest.onBeforeRequest.listeners) l(details);
    for (const l of browser.webRequest.onSendHeaders.listeners) l({ requestId, url, requestHeaders: reqHeaders });
    for (const l of browser.webRequest.onHeadersReceived.listeners) l({ requestId, url, statusCode: status, responseHeaders });
    const f = filters.get(requestId);
    if (f) {
      if (body) f.ondata({ data: enc(body).buffer });
      f.onstop();
    }
    for (const l of browser.webRequest.onCompleted.listeners) l({ requestId, url, timeStamp: Date.now() });
    await tick(5);
    return { requestId, filter: f };
  }

  const message = (msg) => browser.runtime.onMessage.listeners[0](msg, { id: "crosscheck@test" });
  const run = (code) => vm.runInContext(code, context);
  return { browser, context, sent, jar, inFlight, starts, browse, message, run, filters, storage: () => storageData, history: backend };
}

const SETTINGS = {
  consentAccepted: true,
  enabled: true,
  identities: [
    { id: "u2", name: "Manager", cookie: "session=manager" },
    { id: "u3", name: "Alice", cookie: "session=alice", headers: [{ name: "Authorization", value: "Bearer alice-token" }] },
  ],
  scope: { include: ["app.test"] },
  limits: { intervalMs: 0, concurrency: 2 },
};

// A tiny target: knows who is asking from the Cookie / Authorization header.
function target(req) {
  const cookie = (req.headers.find((h) => h.name.toLowerCase() === "cookie") || {}).value || "";
  const who = /session=(\w+)/.exec(cookie);
  const user = who ? who[1] : null;
  const p = new URL(req.url).pathname;
  const json = (status, obj, extra = []) => ({ status, headers: [{ name: "Content-Type", value: "application/json" }, { name: "Set-Cookie", value: "tracker=evil" }, ...extra], body: JSON.stringify(obj) });
  if (p === "/api/orders/1001") return user ? json(200, ORDER) : json(401, { error: "login" });
  if (p === "/api/admin") return user === "user1" ? json(200, { users: [1, 2, 3] }) : user ? json(403, { error: "forbidden" }) : json(401, {});
  if (p === "/admin") return user === "user1" ? json(200, {}) : { status: 302, headers: [{ name: "Location", value: "/login?next=/admin" }], body: "" };
  if (p === "/api/slow") return new Promise(() => {});
  return json(200, { ok: true, user });
}
const ORDER = { id: 1001, owner: "admin", items: Array.from({ length: 30 }, (_, i) => ({ sku: `item-${i}`, qty: i })) };
const ORDER_BODY = JSON.stringify(ORDER);

async function settle(ff, ms = 60) {
  for (let i = 0; i < 20; i++) {
    await tick(ms / 10);
    const st = await ff.message({ type: "getState" });
    if (st.counters.queue === 0 && st.counters.running === 0) return;
  }
}

async function results(ff) {
  return ff.message({ type: "listResults" });
}

test("settings load before the first request is handled (requests before load are not captured)", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target, storageDelayMs: 30 });
  await ff.browse({ url: "http://app.test/early", body: "x" });
  await tick(40);
  await ff.browse({ url: "http://app.test/late", body: "x" });
  await settle(ff);
  const list = await results(ff);
  assert.deepEqual(Array.from(list, (r) => r.path), ["/late"]);
});

test("candidate filtering: off, out of scope, static, unsafe methods, no session", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://other.test/api", body: "x" });
  await ff.browse({ url: "http://app.test/static/app.js", body: "x" });
  await ff.browse({ url: "http://app.test/api/transfer", method: "POST", body: "x" });
  await ff.browse({ url: "http://app.test/api/nosession", headers: [{ name: "Accept", value: "*/*" }], body: "x" });
  await ff.browse({ url: "http://app.test/img", type: "image", body: "x" });
  await settle(ff);
  assert.equal((await results(ff)).length, 0);
  assert.equal(ff.sent.length, 0, "nothing replayed");
  const off = makeFirefox({ stored: { ...SETTINGS, enabled: false }, server: target });
  await tick(5);
  await off.browse({ url: "http://app.test/api/x", body: "x" });
  assert.equal((await results(off)).length, 0);
});

test("fan-out: each pasted user in column order, then no session; exact headers sent", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, limits: { intervalMs: 0, concurrency: 1 } }, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY, headers: [
    { name: "Host", value: "app.test" }, { name: "Cookie", value: "session=user1-secret" }, { name: "Authorization", value: "Bearer user1" },
    { name: "X-Requested-With", value: "XMLHttpRequest" }, { name: "Proxy-Authorization", value: "Basic proxy" },
  ] });
  await settle(ff);
  assert.equal(ff.sent.length, 3);
  const names = (req) => req.headers.map((h) => h.name.toLowerCase());
  const header = (req, n) => (req.headers.find((h) => h.name.toLowerCase() === n) || {}).value;
  // u2: only its cookie, User 1's Authorization stripped
  assert.equal(header(ff.sent[0], "cookie"), "session=manager");
  assert.equal(header(ff.sent[0], "authorization"), undefined);
  // u3: cookie + its own Authorization
  assert.equal(header(ff.sent[1], "cookie"), "session=alice");
  assert.equal(header(ff.sent[1], "authorization"), "Bearer alice-token");
  // unauth: no session at all
  assert.ok(!names(ff.sent[2]).includes("cookie") && !names(ff.sent[2]).includes("authorization"));
  for (const req of ff.sent) {
    assert.equal(header(req, "x-requested-with"), "XMLHttpRequest", "non-session headers kept");
    assert.ok(!names(req).includes("proxy-authorization"), "proxy credentials never forwarded");
    assert.ok(!names(req).includes("x-crosscheck-replay"), "tag removed by default");
    assert.ok(!JSON.stringify(req.headers).includes("user1-secret"), "User 1's session never leaks into a replay");
  }
  const [row] = await results(ff);
  assert.deepEqual(Object.keys(row.cells), ["u2", "u3", "unauth"]);
  assert.equal(row.cells.u2.verdict, "bypassed");
  assert.equal(row.cells.u3.verdict, "bypassed");
  assert.equal(row.cells.unauth.verdict, "enforced");
  assert.equal(row.verdict, "bypassed");
});

test("Set-Cookie from replays never reaches the browser", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await settle(ff);
  assert.equal(ff.sent.length, 3);
  assert.deepEqual(ff.jar.setCookieSeenByBrowser, []);
  assert.equal(ff.jar.credentialed || 0, 0, "replays must be sent with credentials omitted");
});

test("replays are never captured as originals (no loop)", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  for (let i = 0; i < 5; i++) await ff.browse({ url: `http://app.test/api/item/${i}`, body: `{"i":${i}}` });
  await settle(ff, 200);
  assert.equal((await results(ff)).length, 5);
  assert.equal(ff.sent.length, 15);
  // A request carrying the tag (e.g. from another context) is dropped at the header stage.
  await ff.browse({ url: "http://app.test/api/tagged", headers: [{ name: "Cookie", value: "session=x" }, { name: "X-Crosscheck-Replay", value: "abc" }], body: "x" });
  await settle(ff);
  assert.equal((await results(ff)).length, 5);
});

test("keep replay tag option, cookie merge mode, custom session header names", async () => {
  const stored = {
    ...SETTINGS,
    sessionHeaderNames: ["Cookie", "Authorization", "X-Api-Key"],
    identities: [{ id: "u2", cookie: "session=manager", cookieMode: "merge", headers: [{ name: "X-Api-Key", value: "manager-key" }] }],
    unauthEnabled: false,
    limits: { intervalMs: 0, keepReplayTag: true },
  };
  const ff = makeFirefox({ stored, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/x", body: "{}", headers: [{ name: "Cookie", value: "session=user1-secret; theme=dark" }, { name: "X-Api-Key", value: "user1-key" }] });
  await settle(ff);
  const [req] = ff.sent;
  const header = (n) => (req.headers.find((h) => h.name.toLowerCase() === n) || {}).value;
  assert.equal(header("cookie"), "session=manager; theme=dark", "merge keeps User 1's other cookies, overrides same-named ones");
  assert.equal(header("x-api-key"), "manager-key");
  assert.ok(header("x-crosscheck-replay"), "tag kept when asked");
});

test("Content-Length comes from Firefox; rebuilt urlencoded body is replayed", async () => {
  const stored = { ...SETTINGS, identities: [SETTINGS.identities[0]], unauthEnabled: false, filters: { unsafeAllowList: ["POST /api/search"] } };
  const ff = makeFirefox({ stored, server: target });
  await tick(5);
  await ff.browse({
    url: "http://app.test/api/search", method: "POST", body: "{}",
    headers: [{ name: "Cookie", value: "session=user1-secret" }, { name: "Content-Type", value: "application/x-www-form-urlencoded" }, { name: "Content-Length", value: "999" }],
    requestBody: { formData: { q: ["shoes & socks"], page: ["2"] } },
  });
  await settle(ff);
  const [req] = ff.sent;
  assert.equal(req.method, "POST");
  assert.equal(req.body, "q=shoes+%26+socks&page=2");
  const lengths = req.headers.filter((h) => h.name.toLowerCase() === "content-length");
  assert.deepEqual(lengths.map((h) => h.value), [String(enc(req.body).byteLength)], "one Content-Length, computed by Firefox");
});

test("multipart bodies are rebuilt and flagged low confidence; file uploads skipped", async () => {
  const stored = { ...SETTINGS, identities: [SETTINGS.identities[0]], unauthEnabled: false, filters: { allowUnsafeMethods: true, methods: ["GET", "POST"] } };
  const ff = makeFirefox({ stored, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/upload-text", method: "POST", body: "{}",
    headers: [{ name: "Cookie", value: "session=user1" }, { name: "Content-Type", value: "multipart/form-data; boundary=x" }],
    requestBody: { formData: { title: ["Hello"] } } });
  await ff.browse({ url: "http://app.test/api/upload-raw", method: "POST", body: "{}",
    headers: [{ name: "Cookie", value: "session=user1" }, { name: "Content-Type", value: "application/octet-stream" }],
    requestBody: { raw: [{ file: "/tmp/f" }] } });
  await settle(ff);
  const list = await results(ff);
  const text = list.find((r) => r.path === "/api/upload-text");
  const file = list.find((r) => r.path === "/api/upload-raw");
  assert.equal(text.cells.u2.lowConfidence, true);
  assert.match(ff.sent[0].headers.find((h) => h.name === "Content-Type").value, /^multipart\/form-data; boundary=----crosscheck/);
  assert.match(ff.sent[0].body, /name="title"\r\n\r\nHello\r\n/);
  assert.equal(file.skipReason, "file-upload");
  assert.equal(file.cells.u2.verdict, "skipped");
  assert.equal(ff.sent.length, 1, "file upload not replayed");
});

test("match/replace applies only to its user; origin change refused", async () => {
  const stored = {
    ...SETTINGS,
    identities: [
      { id: "u2", cookie: "session=manager" },
      { id: "u3", cookie: "session=alice", matchReplace: [
        { target: "url", find: "/orders/1001", replace: "/orders/1003" },
        { target: "header", headerName: "X-Tenant-Id", find: "", replace: "2" },
      ] },
      { id: "u4", cookie: "session=bob", matchReplace: [{ target: "url", find: "app.test", replace: "evil.test" }] },
    ],
    unauthEnabled: false,
    limits: { intervalMs: 0, concurrency: 1 },
  };
  const ff = makeFirefox({ stored, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await settle(ff);
  assert.equal(ff.sent.length, 2, "u4 skipped");
  assert.equal(new URL(ff.sent[0].url).pathname, "/api/orders/1001");
  assert.equal(new URL(ff.sent[1].url).pathname, "/api/orders/1003");
  assert.equal(ff.sent[1].headers.find((h) => h.name === "X-Tenant-Id").value, "2");
  assert.ok(!ff.sent[0].headers.some((h) => h.name === "X-Tenant-Id"));
  const [row] = await results(ff);
  assert.equal(row.cells.u4.verdict, "skipped");
  assert.equal(row.cells.u4.reason, "match-replace-changed-origin");
  assert.equal(row.cells.u3.applied, 2);
});

test("redirects: status and Location come from webRequest", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/admin", body: "<html>admin</html>" });
  await settle(ff);
  const [row] = await results(ff);
  for (const col of ["u2", "u3", "unauth"]) {
    assert.equal(row.cells[col].status, 302);
    assert.equal(row.cells[col].location, "/login?next=/admin");
    assert.equal(row.cells[col].reason, "redirect to login");
  }
});

test("concurrency and interval are honoured", async () => {
  const slow = (req) => new Promise((r) => setTimeout(() => r(target(req)), 30));
  const ff = makeFirefox({ stored: { ...SETTINGS, limits: { concurrency: 2, intervalMs: 0 } }, server: slow });
  await tick(5);
  for (let i = 0; i < 4; i++) await ff.browse({ url: `http://app.test/api/c/${i}`, body: "{}" });
  await settle(ff, 600);
  assert.equal(ff.sent.length, 12);
  assert.equal(ff.inFlight.max, 2);

  const spaced = makeFirefox({ stored: { ...SETTINGS, limits: { concurrency: 6, intervalMs: 40 } }, server: target });
  await tick(5);
  await spaced.browse({ url: "http://app.test/api/s", body: "{}" });
  await settle(spaced, 400);
  const gaps = spaced.starts.slice(1).map((t, i) => t - spaced.starts[i]);
  assert.ok(gaps.every((g) => g >= 35), `gaps ${gaps}`);
});

test("pause stops capture and new replays; resume continues; switch off clears the queue", async () => {
  const slow = (req) => new Promise((r) => setTimeout(() => r(target(req)), 20));
  const ff = makeFirefox({ stored: { ...SETTINGS, limits: { concurrency: 1, intervalMs: 0 } }, server: slow });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/p1", body: "{}" });
  await ff.message({ type: "pause" });
  await ff.browse({ url: "http://app.test/api/p2", body: "{}" });
  await tick(80);
  assert.equal((await results(ff)).length, 1, "nothing captured while paused");
  assert.equal(ff.sent.length, 1, "running replay finished, queued ones wait");
  await ff.message({ type: "resume" });
  await settle(ff, 300);
  assert.equal(ff.sent.length, 3);

  await ff.browse({ url: "http://app.test/api/p3", body: "{}" });
  await ff.message({ type: "toggle" });
  await settle(ff, 100);
  const row = (await results(ff)).find((r) => r.path === "/api/p3");
  assert.ok(Object.values(row.cells).some((c) => c.verdict === "skipped" && c.reason === "stopped"));
  assert.equal((await ff.message({ type: "getState" })).counters.queue, 0);
});

test("timeouts produce error cells", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, identities: [SETTINGS.identities[0]], unauthEnabled: false, limits: { intervalMs: 0, timeoutMs: 3000 } }, server: target });
  await tick(5);
  ff.run("settings.limits.timeoutMs = 50;");
  await ff.browse({ url: "http://app.test/api/slow", body: "{}" });
  await tick(150);
  const [row] = await results(ff);
  assert.deepEqual([row.cells.u2.verdict, row.cells.u2.reason], ["error", "timeout"]);
});

test("dedupe, failed originals skipped, and dedupe off", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  for (let i = 0; i < 3; i++) await ff.browse({ url: `http://app.test/api/d?_=${i}&b=1`, body: "{}" });
  await ff.browse({ url: "http://app.test/api/broken", status: 500, body: "{}" });
  await settle(ff);
  assert.equal((await results(ff)).length, 1);
  const st = await ff.message({ type: "getState" });
  assert.equal(st.counters.deduped, 2);
  assert.equal(st.counters.failedOriginals, 1);
  const off = makeFirefox({ stored: { ...SETTINGS, limits: { dedupe: false, intervalMs: 0 } }, server: target });
  await tick(5);
  for (let i = 0; i < 3; i++) await off.browse({ url: "http://app.test/api/d", body: "{}" });
  await settle(off, 200);
  assert.equal((await results(off)).length, 3);
});

test("replays never send User 1's cache validators; a 304 original is not captured and doesn't dedupe the full response", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  const validators = [
    { name: "If-None-Match", value: '"v1"' }, { name: "If-Modified-Since", value: "Mon, 01 Jan 2024 00:00:00 GMT" },
    { name: "If-Match", value: '"v1"' }, { name: "If-Unmodified-Since", value: "Mon, 01 Jan 2024 00:00:00 GMT" }, { name: "If-Range", value: '"v1"' },
  ];
  const headers = [{ name: "Host", value: "app.test" }, { name: "Cookie", value: "session=user1-secret" }, { name: "Accept", value: "*/*" }, ...validators];
  await ff.browse({ url: "http://app.test/api/orders/1001", body: "", status: 304, headers });
  await settle(ff);
  assert.equal((await results(ff)).length, 0, "304 original captured");
  assert.equal((await ff.message({ type: "getState" })).counters.failedOriginals, 1);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY, headers });
  await settle(ff);
  const list = await results(ff);
  assert.equal(list.length, 1, "full response deduped by the earlier 304");
  assert.equal(list[0].user1.status, 200);
  assert.equal(list[0].cells.u2.verdict, "bypassed");
  await ff.run(`handleMenuClick({ menuItemId: "crosscheck-replay-page", pageUrl: "http://app.test/api/orders/1001?rc=1" })`);
  await settle(ff);
  assert.equal(ff.sent.length, 3 + 4, "3 replays + right-click baseline and 3 replays");
  for (const req of ff.sent) {
    for (const v of validators) assert.ok(!req.headers.some((h) => h.name.toLowerCase() === v.name.toLowerCase()), `${v.name} sent to ${req.url}`);
    assert.ok(req.headers.some((h) => h.name === "Accept"), "other headers still copied");
  }
});

test("memory caps: rows over the limit are dropped oldest first; bodies discarded first", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, enabled: true, identities: [], unauthEnabled: true, limits: { maxResults: 100, intervalMs: 0, concurrency: 6 } }, server: target });
  await tick(5);
  for (let i = 0; i < 150; i++) await ff.browse({ url: `http://app.test/api/m/${i}`, body: `{"i":${i}}` });
  await settle(ff, 500);
  const list = await results(ff);
  assert.equal(list.length, 100);
  assert.equal(list[0].path, "/api/m/50");

  const b = makeFirefox({ stored: { ...SETTINGS, identities: [], limits: { intervalMs: 0 } }, server: target });
  await tick(5);
  b.run("maxBodyChars = 3000;");
  for (let i = 0; i < 10; i++) await b.browse({ url: `http://app.test/api/big/${i}`, body: "x".repeat(800) });
  await settle(b, 300);
  const rows = await b.message({ type: "listResults" });
  assert.equal(rows.length, 10, "rows kept");
  const first = await b.message({ type: "getResult", id: rows[0].id });
  const last = await b.message({ type: "getResult", id: rows[9].id });
  assert.equal(first.user1.bodyDiscarded, true);
  assert.equal(last.user1.bodyText, "x".repeat(800));
  assert.equal((await b.message({ type: "getState" })).bodiesDiscarded, true);
});

test("adding a user later: old rows show 'not replayed yet' until Replay again", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, identities: [SETTINGS.identities[0]] }, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await settle(ff);
  await ff.message({ type: "updateSettings", patch: { identities: [...(await ff.message({ type: "getState" })).settings.identities, { id: "u9", cookie: "session=bob" }] } });
  let [row] = await results(ff);
  assert.deepEqual([row.cells.u9.verdict, row.cells.u9.reason], ["skipped", "not replayed yet"]);
  const queued = await ff.message({ type: "replayAgain", ids: [row.id], columns: ["u9"] });
  assert.equal(queued, 1);
  await settle(ff);
  [row] = await results(ff);
  assert.equal(row.cells.u9.verdict, "bypassed");
});

test("Replay again works while paused (explicit request)", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await settle(ff);
  await ff.message({ type: "pause" });
  const before = ff.sent.length;
  const [row] = await results(ff);
  await ff.message({ type: "replayAgain", ids: [row.id] });
  await settle(ff);
  assert.equal(ff.sent.length, before + 3);
});

test("re-evaluate applies new rules without sending requests", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await settle(ff);
  const before = ff.sent.length;
  const st = await ff.message({ type: "getState" });
  await ff.message({ type: "updateSettings", patch: { detection: { ...st.settings.detection, rules: [{ name: "items are public", outcome: "enforced", appliesTo: ["u2"], conditions: [{ type: "bodyContains", value: "item-0" }] }] } } });
  await ff.message({ type: "reevaluate" });
  const [row] = await results(ff);
  assert.equal(row.cells.u2.verdict, "enforced");
  assert.equal(row.cells.u2.reason, "rule: items are public");
  assert.equal(row.cells.u3.verdict, "bypassed", "rule only applies to u2");
  assert.equal(ff.sent.length, before);
});

test("right-click replay respects switch and scope, uses User 1's last session, then replays", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  const click = (info) => ff.run(`handleMenuClick(${JSON.stringify(info)})`);
  assert.equal((await click({ menuItemId: "crosscheck-replay-page", pageUrl: "http://other.test/x" })).ok, false);
  assert.match((await click({ menuItemId: "crosscheck-replay-page", pageUrl: "http://app.test/x" })).message, /Browse this site first/);
  await ff.browse({ url: "http://app.test/api/warmup", body: "{}" });
  await settle(ff);
  const before = ff.sent.length;
  const out = await click({ menuItemId: "crosscheck-replay-link", linkUrl: "http://app.test/api/orders/1001" });
  assert.equal(out.ok, true);
  await settle(ff);
  assert.equal(ff.sent.length, before + 4, "User 1 baseline + 3 columns");
  assert.equal(ff.sent[before].headers.find((h) => h.name === "Cookie").value, "session=user1-secret", "baseline uses User 1's session");
  const row = (await results(ff)).find((r) => r.id === out.id);
  assert.equal(row.source, "right-click");
  assert.equal(row.cells.u2.verdict, "bypassed");
  await click({ menuItemId: "crosscheck-add-scope", pageUrl: "https://new.test/page" });
  assert.ok((await ff.message({ type: "getState" })).settings.scope.include.includes("new.test"));
  await ff.message({ type: "toggle" });
  assert.match((await click({ menuItemId: "crosscheck-replay-page", pageUrl: "http://app.test/x" })).message, /off/);
});

test("right-click replay uses User 1's session from the clicked tab's private window or container", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, identities: [] }, server: target });
  await tick(5);
  const cookie = (v) => [{ name: "Host", value: "app.test" }, { name: "Cookie", value: `session=${v}` }];
  await ff.browse({ url: "http://app.test/api/a", body: "{}", headers: cookie("normal") });
  await ff.browse({ url: "http://app.test/api/b", body: "{}", headers: cookie("private"), incognito: true, cookieStoreId: "firefox-private" });
  await ff.browse({ url: "http://app.test/api/c", body: "{}", headers: cookie("work"), cookieStoreId: "firefox-container-1" });
  await settle(ff);
  const click = async (tab) => {
    const before = ff.sent.length;
    const out = await ff.run(`handleMenuClick(${JSON.stringify({ menuItemId: "crosscheck-replay-page", pageUrl: "http://app.test/api/x" })}, ${JSON.stringify(tab)})`);
    await settle(ff);
    return { out, baseline: out.ok ? ff.sent[before].headers.find((h) => h.name === "Cookie").value : null };
  };
  const work = await click({ incognito: false, cookieStoreId: "firefox-container-1" });
  assert.equal(work.baseline, "session=work", "container tab used another context's session");
  const priv = await click({ incognito: true, cookieStoreId: "firefox-private" });
  assert.equal(priv.baseline, "session=private", "private tab used another context's session");
  assert.equal((await results(ff)).find((r) => r.id === priv.out.id).incognito, true);
  const normal = await click({ incognito: false, cookieStoreId: "firefox-default" });
  assert.equal(normal.baseline, "session=normal");
  assert.equal((await results(ff)).find((r) => r.id === normal.out.id).incognito, false);
  const other = await click({ incognito: false, cookieStoreId: "firefox-container-2" });
  assert.match(other.out.message, /Browse this site first/);
  assert.equal(ff.run(`menuState("http://app.test/x", { incognito: false, cookieStoreId: "firefox-container-2" })`).why, "browse this site first");
  assert.equal(ff.run(`menuState("http://app.test/x", { incognito: true, cookieStoreId: "firefox-private" })`).enabled, true);
});

test("test identity replays a recent request without changing results", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  assert.match((await ff.message({ type: "testIdentity", identity: { cookie: "session=x" } })).message, /Browse the app first/);
  await ff.browse({ url: "http://app.test/api/admin", body: '{"users":[1,2,3]}' });
  await settle(ff);
  const good = await ff.message({ type: "testIdentity", identity: { id: "draft", cookie: "session=manager" } });
  assert.equal(good.status, 403);
  assert.equal(good.user1Status, 200);
  assert.equal((await results(ff)).length, 1);
});

test("toggle requires consent; messages from other extensions are ignored", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, enabled: false, consentAccepted: false }, server: target });
  await tick(5);
  await assert.rejects(ff.message({ type: "toggle" }), /authorization notice/);
  const listener = ff.browser.runtime.onMessage.listeners[0];
  assert.equal(listener({ type: "clearResults" }, { id: "evil@other" }), undefined);
});

test("exports come from the background with columns in order", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await settle(ff);
  const csv = await ff.message({ type: "exportResults", format: "csv" });
  assert.match(csv.split("\r\n")[0], /user_2_status.*user_3_status.*no_session_status/);
  const html = await ff.message({ type: "exportResults", format: "html" });
  assert.ok(!html.includes("user1-secret") && !html.includes("session=manager"), "secrets masked by default");
  const open = await ff.message({ type: "exportResults", format: "html", includeSecrets: true });
  assert.ok(open.includes("session=manager"));
});

test("exports: headers a pasted user or match/replace rule sets are masked in the HTML report, also for earlier rows and users removed since", async () => {
  const keyUser = { id: "u4", name: "Key", cookie: "session=bob", headers: [{ name: "X-Api-Key", value: "sk_live_BOBKEY99" }],
    matchReplace: [{ target: "header", headerName: "X-Auth-Token", find: "", replace: "tok_MR_SECRET99" }] };
  // Echoes the request headers back, as some APIs do.
  const echo = (req) => ({ status: 200, headers: [{ name: "Content-Type", value: "application/json" }], body: JSON.stringify(req.headers) });
  const ff = makeFirefox({ stored: { ...SETTINGS, identities: [SETTINGS.identities[0]] }, server: echo });
  await tick(5);
  const u1 = [{ name: "Host", value: "app.test" }, { name: "Cookie", value: "session=user1-secret" }, { name: "X-Api-Key", value: "u1_KEY_abcdef" }];
  await ff.browse({ url: "http://app.test/api/early", body: "{}", headers: u1 });
  await settle(ff);
  // Added after the first row: that row has no cell for this user yet.
  await ff.message({ type: "updateSettings", patch: { identities: [SETTINGS.identities[0], keyUser] } });
  const leaks = (html) => ["sk_live_BOBKEY99", "tok_MR_SECRET99", "u1_KEY_abcdef", "user1-secret"].filter((s) => html.includes(s));
  // Only Settings knows X-Api-Key is a session header for this row so far.
  assert.deepEqual(leaks(await ff.message({ type: "exportResults", format: "html" })), [], "pasted user's header name ignored");
  await ff.browse({ url: "http://app.test/api/late", body: "{}", headers: u1 });
  await settle(ff);
  assert.ok(ff.sent.some((req) => req.headers.some((h) => h.value === "tok_MR_SECRET99")), "rule applied live");
  assert.deepEqual(leaks(await ff.message({ type: "exportResults", format: "html" })), []);
  const open = await ff.message({ type: "exportResults", format: "html", includeSecrets: true });
  assert.ok(open.includes("sk_live_BOBKEY99") && open.includes("tok_MR_SECRET99") && open.includes("u1_KEY_abcdef"));
  // Removed from Settings: its cells still mark X-Api-Key, so User 1's copy stays masked.
  await ff.message({ type: "updateSettings", patch: { identities: [SETTINGS.identities[0]] } });
  assert.deepEqual(leaks(await ff.message({ type: "exportResults", format: "html" })), [], "removed user's header names forgotten");
});

test("badge counts APIs with a bypass", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await ff.browse({ url: "http://app.test/api/admin", body: '{"users":[1,2,3]}' });
  await settle(ff);
  await tick(300);
  assert.equal(ff.browser._badge, "1");
  assert.match(ff.browser._title, /1 bypassed of 2 APIs, 2 users/);
});

// ---------- history ----------

const REDACTED = "[not saved in history]";
// Values from the simulated extension come from another realm: compare plain copies.
const plain = (v) => JSON.parse(JSON.stringify(v));
const deq = (actual, expected, ...message) => assert.deepEqual(plain(actual), plain(expected), ...message);
// Runs the debounced auto-save now instead of waiting a second.
const flushNow = (ff) => ff.run("inHistoryQueue(() => flushHistory(false))");
const historyState = async (ff) => (await ff.message({ type: "getState" })).history;

test("history: auto-save is on by default and writes rows about a second after capture, with secrets redacted", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY, headers: [
    { name: "Host", value: "app.test" }, { name: "Cookie", value: "session=user1-secret" }, { name: "Accept", value: "*/*" },
  ], responseHeaders: [{ name: "Set-Cookie", value: "session=rotated-secret" }] });
  await settle(ff);
  assert.equal((await ff.history.listSessions()).length, 0, "not written instantly");
  await tick(1200);
  const [session] = await ff.history.listSessions();
  assert.ok(session, "session saved by the timer");
  assert.ok(session.name.startsWith("app.test · "), session.name);
  assert.equal(session.rowCount, 1);
  assert.equal(session.counts.bypassed, 1);
  deq(session.columns.map((c) => c.id), ["u2", "u3", "unauth"]);
  const [row] = await ff.history.getRows(session.id);
  const json = JSON.stringify(row);
  for (const secret of ["user1-secret", "session=manager", "session=alice", "alice-token", "rotated-secret"]) assert.ok(!json.includes(secret), `${secret} must not be saved`);
  assert.equal(row.user1.requestHeaders.find((h) => h.name === "Cookie").value, REDACTED);
  assert.equal(row.cells.u3.requestHeaders.find((h) => h.name === "Authorization").value, REDACTED);
  assert.equal(row.user1.bodyText, ORDER_BODY, "bodies are kept");
  assert.equal(row.cells.u2.bodyText, ORDER_BODY);
  const hs = await historyState(ff);
  assert.equal(hs.currentSessionId, session.id);
  assert.equal(hs.unsaved, 0);
  assert.ok(hs.lastSavedAt);
});

test("history: keeping secrets is opt-in", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, history: { keepSecrets: true } }, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await settle(ff);
  await flushNow(ff);
  const [session] = await ff.history.listSessions();
  const [row] = await ff.history.getRows(session.id);
  assert.equal(row.user1.requestHeaders.find((h) => h.name === "Cookie").value, "session=user1-secret");
  assert.equal(row.cells.u2.requestHeaders.find((h) => h.name === "Cookie").value, "session=manager");
});

test("history: with auto-save off nothing is written until Save now; turning it on saves the rest", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, history: { autoSave: false } }, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await ff.browse({ url: "http://app.test/api/a", body: "{}" });
  await settle(ff);
  await tick(1200);
  assert.equal((await ff.history.listSessions()).length, 0);
  assert.equal((await historyState(ff)).unsaved, 2);
  const saved = await ff.message({ type: "historySave" });
  assert.ok(saved.ok);
  const [session] = await ff.history.listSessions();
  assert.equal((await ff.history.getRows(session.id)).length, 2);
  assert.equal((await historyState(ff)).unsaved, 0);
  await ff.browse({ url: "http://app.test/api/b", body: "{}" });
  await settle(ff);
  assert.equal((await historyState(ff)).unsaved, 1);
  await ff.message({ type: "updateSettings", patch: { history: { autoSave: true } } });
  await tick(1200);
  assert.equal((await ff.history.getRows(session.id)).length, 3, "the unsaved row is saved once auto-save is back on");
  assert.equal((await historyState(ff)).unsaved, 0);
  deq(await ff.message({ type: "historySave" }), { ok: true, sessionId: session.id, privateNotSaved: 0 });
});

test("history: Clear starts a new session; loading restores rows, verdicts, notes, dedupe and replays with current sessions", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, limits: { intervalMs: 0, concurrency: 1 } }, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await ff.browse({ url: "http://app.test/api/admin", body: '{"users":[1,2,3]}' });
  await settle(ff);
  const first = await results(ff);
  await ff.message({ type: "setNote", id: first[0].id, note: "IDOR on orders" });
  await flushNow(ff);
  const firstId = (await historyState(ff)).currentSessionId;
  assert.equal(await ff.message({ type: "clearResults" }), true);
  assert.equal((await results(ff)).length, 0);
  assert.equal((await historyState(ff)).currentSessionId, null);
  await ff.browse({ url: "http://app.test/api/other", body: "{}" });
  await settle(ff);
  await flushNow(ff);
  const list = await ff.message({ type: "historyList" });
  assert.equal(list.sessions.length, 2);
  assert.notEqual(list.currentSessionId, firstId);

  const loaded = await ff.message({ type: "historyLoad", id: firstId });
  deq(loaded, { ok: true, rows: 2, skippedRows: 0, interrupted: 0, overCap: false });
  const rows = await results(ff);
  deq(rows.map((r) => [r.path, r.verdict]), first.map((r) => [r.path, r.verdict]));
  assert.equal(rows[0].note, "IDOR on orders");
  assert.equal((await historyState(ff)).currentSessionId, firstId);
  const detail = await ff.message({ type: "getResult", id: rows[0].id });
  assert.equal(detail.user1.bodyText, ORDER_BODY);
  assert.equal(detail.user1.requestHeaders.find((h) => h.name === "Cookie").value, REDACTED);

  // Same request again: deduped against the loaded session.
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await settle(ff);
  assert.equal((await results(ff)).length, 2);
  // Replay again uses the sessions in Settings, never the redacted placeholder.
  const before = ff.sent.length;
  assert.equal(await ff.message({ type: "replayAgain", ids: [rows[0].id] }), 3);
  await settle(ff);
  const replays = ff.sent.slice(before);
  assert.equal(replays.length, 3);
  const cookie = (req) => (req.headers.find((h) => h.name.toLowerCase() === "cookie") || {}).value;
  deq(replays.map(cookie), ["session=manager", "session=alice", undefined]);
  assert.ok(!JSON.stringify(replays).includes(REDACTED));
  // New captures add to the loaded session with ids that don't collide.
  await ff.browse({ url: "http://app.test/api/new", body: "{}" });
  await settle(ff);
  await flushNow(ff);
  const after = await results(ff);
  assert.equal(new Set(after.map((r) => r.id)).size, 3);
  assert.equal((await ff.history.getRows(firstId)).length, 3);
  assert.equal((await ff.history.getSession(firstId)).rowCount, 3);
});

test("history: loading asks first when results aren't saved; discarding loads anyway", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/a", body: "{}" });
  await settle(ff);
  await flushNow(ff);
  const savedId = (await historyState(ff)).currentSessionId;
  await ff.message({ type: "clearResults" });
  await ff.message({ type: "updateSettings", patch: { history: { autoSave: false } } });
  await ff.browse({ url: "http://app.test/api/b", body: "{}" });
  await settle(ff);
  let reads = 0;
  const getRows = ff.history.getRows.bind(ff.history);
  ff.history.getRows = (id) => {
    reads++;
    return getRows(id);
  };
  const ask = await ff.message({ type: "historyLoad", id: savedId });
  deq(ask, { ok: false, needsConfirm: true, unsaved: 1 });
  assert.equal(reads, 0, "a possibly large session isn't read just to ask");
  assert.equal((await results(ff))[0].path, "/api/b", "nothing changed yet");
  const loaded = await ff.message({ type: "historyLoad", id: savedId, discardUnsaved: true });
  assert.ok(loaded.ok);
  deq((await results(ff)).map((r) => r.path), ["/api/a"]);
  deq(await ff.message({ type: "historyLoad", id: "missing" }), { ok: false, message: "That session no longer exists." });
});

test("history: results from private windows are not saved unless allowed", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/private", body: "{}", incognito: true });
  await settle(ff);
  await flushNow(ff);
  assert.equal((await ff.history.listSessions()).length, 0, "no session for private-only results");
  let hs = await historyState(ff);
  assert.equal(hs.privateNotSaved, 1);
  assert.equal(hs.unsaved, 1);
  assert.equal((await results(ff))[0].incognito, true);
  await ff.browse({ url: "http://app.test/api/normal", body: "{}" });
  await settle(ff);
  await flushNow(ff);
  const [session] = await ff.history.listSessions();
  deq((await ff.history.getRows(session.id)).map((r) => r.path), ["/api/normal"]);
  assert.equal(session.rowCount, 1);
  await ff.message({ type: "updateSettings", patch: { history: { savePrivate: true } } });
  await flushNow(ff);
  assert.equal((await ff.history.getRows(session.id)).length, 2, "allowed later: saved");
  hs = await historyState(ff);
  assert.equal(hs.privateNotSaved, 0);
  assert.equal(hs.unsaved, 0);
});

test("history: replays still running when saved load as skipped, and a late reply can't touch the loaded row", async () => {
  const held = [];
  const server = (req) => (new URL(req.url).pathname === "/api/hold" ? new Promise((resolve) => held.push(() => resolve(target(req)))) : target(req));
  const ff = makeFirefox({ stored: { ...SETTINGS, limits: { intervalMs: 0, concurrency: 6 } }, server });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/hold", body: "{}" });
  await tick(20);
  assert.equal(held.length, 3);
  await flushNow(ff);
  const id = (await historyState(ff)).currentSessionId;
  await ff.message({ type: "clearResults" });
  const loaded = await ff.message({ type: "historyLoad", id });
  assert.equal(loaded.interrupted, 1);
  let [row] = await results(ff);
  deq(Object.values(row.cells).map((c) => [c.verdict, c.reason]), Array(3).fill(["skipped", "not finished before the session was saved"]));
  const charsBefore = ff.run("bodyChars");
  for (const release of held) release();
  await tick(30);
  [row] = await results(ff);
  assert.ok(Object.values(row.cells).every((c) => c.verdict === "skipped"), "stale replies are dropped");
  assert.equal((await historyState(ff)).unsaved, 0, "a stale reply doesn't mark the loaded session as changed");
  assert.equal(ff.run("bodyChars"), charsBefore, "memory accounting unchanged by stale replies");
});

test("history: sessions can be renamed and deleted, but not the one in use; delete others", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  const ids = [];
  for (const p of ["/api/a", "/api/b", "/api/c"]) {
    await ff.browse({ url: `http://app.test${p}`, body: "{}" });
    await settle(ff);
    await flushNow(ff);
    ids.push((await historyState(ff)).currentSessionId);
    if (p !== "/api/c") await ff.message({ type: "clearResults" });
  }
  const renamed = await ff.message({ type: "historyRename", id: ids[0], name: "  Sprint 12 retest  " });
  deq(renamed, { ok: true, name: "Sprint 12 retest" });
  assert.equal((await ff.history.getSession(ids[0])).nameAuto, false);
  const auto = await ff.message({ type: "historyRename", id: ids[0], name: "" });
  assert.ok(auto.name.startsWith("app.test · "));
  await ff.message({ type: "historyRename", id: ids[2], name: "Current one" });
  assert.equal((await historyState(ff)).currentName, "Current one");
  await flushNow(ff);
  await ff.browse({ url: "http://app.test/api/d", body: "{}" });
  await settle(ff);
  await flushNow(ff);
  assert.equal((await ff.history.getSession(ids[2])).name, "Current one", "a custom name survives later saves");

  const refused = await ff.message({ type: "historyDelete", id: ids[2] });
  assert.equal(refused.ok, false);
  assert.match(refused.message, /working in/);
  deq(await ff.message({ type: "historyDelete", id: ids[0] }), { ok: true, deleted: 1 });
  assert.equal(await ff.history.getSession(ids[0]), undefined);
  deq(await ff.history.getRows(ids[0]), [], "rows go with the session");
  deq(await ff.message({ type: "historyDeleteOthers" }), { ok: true, deleted: 1 });
  deq((await ff.history.listSessions()).map((s) => s.id), [ids[2]]);
});

test("history: keeps at most maxSessions, never pruning the session in use", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, history: { maxSessions: 2 } }, server: target });
  await tick(5);
  for (let i = 0; i < 4; i++) {
    await ff.browse({ url: `http://app.test/api/s${i}`, body: "{}" });
    await settle(ff);
    await flushNow(ff);
    if (i < 3) await ff.message({ type: "clearResults" });
    await tick(2);
  }
  const sessions = await ff.history.listSessions();
  assert.equal(sessions.length, 2);
  const current = (await historyState(ff)).currentSessionId;
  assert.ok(sessions.some((s) => s.id === current));
  await ff.message({ type: "updateSettings", patch: { history: { maxSessions: 1 } } });
  await tick(10);
  deq((await ff.history.listSessions()).map((s) => s.id), [current]);
});

test("history: when storage is full auto-save stops, nothing is lost, and Save now retries", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/a", body: "{}" });
  await settle(ff);
  ff.history.failNextWrite(Object.assign(new Error("quota"), { name: "QuotaExceededError" }));
  await flushNow(ff);
  let hs = await historyState(ff);
  assert.equal(hs.blocked, true);
  assert.match(hs.error, /^Storage is full/);
  assert.equal(hs.unsaved, 1);
  await ff.browse({ url: "http://app.test/api/b", body: "{}" });
  await settle(ff);
  await tick(1200);
  assert.equal((await ff.history.listSessions()).length, 0, "blocked: no automatic retries");
  const saved = await ff.message({ type: "historySave" });
  assert.ok(saved.ok);
  hs = await historyState(ff);
  assert.equal(hs.blocked, false);
  assert.equal(hs.error, null);
  assert.equal(hs.unsaved, 0);
  const [session] = await ff.history.listSessions();
  assert.equal((await ff.history.getRows(session.id)).length, 2);
});

test("history: other write errors are reported and retried on the next save", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/a", body: "{}" });
  await settle(ff);
  ff.history.failNextWrite(new Error("disk unplugged"));
  await flushNow(ff);
  let hs = await historyState(ff);
  assert.equal(hs.blocked, false);
  assert.match(hs.error, /disk unplugged/);
  await ff.browse({ url: "http://app.test/api/b", body: "{}" });
  await settle(ff);
  await tick(1200);
  hs = await historyState(ff);
  assert.equal(hs.error, null);
  assert.equal(hs.unsaved, 0);
});

test("history: without IndexedDB results still work and the reason is shown", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target, historyBackend: null });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await settle(ff);
  assert.equal((await results(ff)).length, 1);
  const hs = await historyState(ff);
  assert.equal(hs.available, false);
  assert.match(hs.error, /History is unavailable .*memory only/);
  const list = await ff.message({ type: "historyList" });
  deq(list.sessions, []);
  for (const msg of [{ type: "historySave" }, { type: "historyLoad", id: "x" }, { type: "historyRename", id: "x", name: "y" }, { type: "historyDelete", id: "x" }, { type: "historyDeleteOthers" }]) {
    const outcome = await ff.message(msg);
    assert.equal(outcome.ok, false, msg.type);
    assert.match(outcome.message, /unavailable/, msg.type);
  }
  assert.equal(await ff.message({ type: "clearResults" }), true);
});

test("history: bodies dropped from memory stay in the saved session", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await settle(ff);
  await flushNow(ff);
  ff.run("maxBodyChars = 1000");
  await ff.browse({ url: "http://app.test/api/orders/1001?page=2", body: ORDER_BODY });
  await settle(ff);
  const memory = await ff.message({ type: "getResult", id: (await results(ff))[0].id });
  assert.equal(memory.user1.bodyDiscarded, true, "dropped from memory");
  await flushNow(ff);
  assert.equal((await historyState(ff)).unsaved, 0, "dropping a body from memory isn't a change to save");
  // A real change rewrites the row; the saved bodies are merged back in.
  await ff.message({ type: "setNote", id: memory.id, note: "after the drop" });
  await flushNow(ff);
  const id = (await historyState(ff)).currentSessionId;
  const saved = (await ff.history.getRows(id)).find((r) => r.path === "/api/orders/1001");
  assert.equal(saved.user1.bodyText, ORDER_BODY);
  assert.equal(saved.user1.bodyDiscarded, undefined);
  assert.equal(saved.note, "after the drop");
  assert.equal(saved.cells.u2.bodyText, ORDER_BODY);
  // Loading again brings the bodies back (memory permitting).
  ff.run("maxBodyChars = 75 * 1024 * 1024");
  await ff.message({ type: "historyLoad", id });
  const back = await ff.message({ type: "getResult", id: saved.id });
  assert.equal(back.user1.bodyText, ORDER_BODY);
});

test("history: a loaded session keeps the columns of users removed since", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/orders/1001", body: ORDER_BODY });
  await settle(ff);
  await flushNow(ff);
  const id = (await historyState(ff)).currentSessionId;
  await ff.message({ type: "clearResults" });
  await ff.message({ type: "updateSettings", patch: { identities: [SETTINGS.identities[0]], unauthEnabled: false } });
  await ff.message({ type: "historyLoad", id });
  const state = await ff.message({ type: "getState" });
  deq(state.columns.map((c) => [c.id, !!c.archived, c.enabled]), [["u2", false, true], ["u3", true, false], ["unauth", true, false]]);
  const [row] = await results(ff);
  assert.equal(row.cells.u3.verdict, "bypassed");
  assert.equal(await ff.message({ type: "replayAgain", ids: [row.id] }), 1, "only current users are replayed");
  const csv = await ff.message({ type: "exportResults", format: "csv" });
  assert.ok(csv.split("\n")[0].includes("user_3_verdict"), "exports include the removed user's column");
});

test("history: rows dropped by the row limit are removed from the session too", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, identities: [], limits: { intervalMs: 0, concurrency: 6, maxResults: 100 } }, server: target });
  await tick(5);
  for (let i = 0; i < 100; i++) await ff.browse({ url: `http://app.test/api/n${i}`, body: "{}" });
  await settle(ff);
  await flushNow(ff);
  const id = (await historyState(ff)).currentSessionId;
  assert.equal((await ff.history.getRows(id)).length, 100);
  await ff.browse({ url: "http://app.test/api/n100", body: "{}" });
  await settle(ff);
  await flushNow(ff);
  const rows = await ff.history.getRows(id);
  assert.equal(rows.length, 100);
  assert.ok(!rows.some((r) => r.path === "/api/n0"), "oldest dropped from History as well");
  assert.equal((await ff.history.getSession(id)).rowCount, 100);
});

// ---------- history edge cases (independent review) ----------

const KEY_USER = { id: "u4", name: "Key", cookie: "session=bob", headers: [{ name: "X-Api-Key", value: "k-secret" }] };
const headerOf = (req, name) => (req.headers.find((h) => h.name.toLowerCase() === name.toLowerCase()) || {}).value;

test("history edge: a removed user's header value stays redacted when the row is saved again", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, identities: [...SETTINGS.identities, KEY_USER] }, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/x", body: "{}", headers: [
    { name: "Host", value: "app.test" }, { name: "Cookie", value: "session=user1-secret" }, { name: "X-Api-Key", value: "user1-key" },
  ] });
  await settle(ff);
  await flushNow(ff);
  const id = (await historyState(ff)).currentSessionId;
  await ff.message({ type: "updateSettings", patch: { identities: SETTINGS.identities } });
  const [r] = await results(ff);
  await ff.message({ type: "setNote", id: r.id, note: "re-save" });
  await flushNow(ff);
  const [row] = await ff.history.getRows(id);
  assert.equal(row.note, "re-save");
  assert.ok(!JSON.stringify(row).includes("k-secret"), "removed user's key written in clear");
  assert.ok(!JSON.stringify(row).includes("user1-key"), "User 1's copy of that header written in clear");
  assert.equal(row.cells.u4.requestHeaders.find((h) => h.name === "X-Api-Key").value, REDACTED);
});

test("history edge: match/replace header targets count as the user's secrets", async () => {
  const user = { ...SETTINGS.identities[0], matchReplace: [{ target: "header", headerName: "X-Tenant-Token", find: "", replace: "tenant-secret" }] };
  const ff = makeFirefox({ stored: { ...SETTINGS, identities: [user] }, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/x", body: "{}" });
  await settle(ff);
  await flushNow(ff);
  const [row] = await ff.history.getRows((await historyState(ff)).currentSessionId);
  assert.ok(ff.sent.some((req) => headerOf(req, "X-Tenant-Token") === "tenant-secret"), "rule applied live");
  assert.ok(!JSON.stringify(row).includes("tenant-secret"));
});

test("history edge: merge cookie mode after a load never sends the placeholder", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, identities: [{ ...SETTINGS.identities[0], cookieMode: "merge" }] }, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/x", body: "{}", headers: [{ name: "Host", value: "app.test" }, { name: "Cookie", value: "session=user1-secret; theme=dark" }] });
  await settle(ff);
  assert.equal(headerOf(ff.sent[0], "cookie"), "session=manager; theme=dark", "live merge");
  await flushNow(ff);
  const sid = (await historyState(ff)).currentSessionId;
  await ff.message({ type: "clearResults" });
  await ff.message({ type: "historyLoad", id: sid });
  const before = ff.sent.length;
  await ff.message({ type: "replayAgain", ids: [(await results(ff))[0].id] });
  await settle(ff);
  const sent = ff.sent.slice(before);
  assert.ok(!JSON.stringify(sent).includes(REDACTED));
  assert.equal(headerOf(sent[0], "cookie"), "session=manager", "only the user's own cookie (User 1's wasn't saved)");
});

test("history edge: headers left out of a saved session are dropped from replays, not sent as the placeholder", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, identities: [SETTINGS.identities[0], KEY_USER] }, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/x", body: "{}", headers: [{ name: "Host", value: "app.test" }, { name: "Cookie", value: "session=user1-secret" }, { name: "X-Api-Key", value: "user1key" }] });
  await settle(ff);
  await flushNow(ff);
  const sid = (await historyState(ff)).currentSessionId;
  await ff.message({ type: "clearResults" });
  await ff.message({ type: "historyLoad", id: sid });
  const before = ff.sent.length;
  await ff.message({ type: "replayAgain", ids: [(await results(ff))[0].id] });
  await settle(ff);
  const sent = ff.sent.slice(before);
  deq(sent.map((req) => headerOf(req, "X-Api-Key")), [undefined, "k-secret", undefined]);
});

test("history edge: results that arrive while a session is being read are never wiped silently", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/a", body: "{}" });
  await settle(ff);
  await flushNow(ff);
  const sid = (await historyState(ff)).currentSessionId;
  await ff.message({ type: "clearResults" });
  await ff.browse({ url: "http://app.test/api/b", body: "{}" });
  await settle(ff);
  await flushNow(ff);
  const getRows = ff.history.getRows.bind(ff.history);
  ff.history.getRows = async (id) => {
    await tick(100);
    return getRows(id);
  };
  // Auto-save off so the late capture stays unsaved.
  await ff.message({ type: "updateSettings", patch: { history: { autoSave: false } } });
  const loading = ff.message({ type: "historyLoad", id: sid });
  await tick(20);
  await ff.browse({ url: "http://app.test/api/c-new", body: "{}" });
  await settle(ff);
  deq(await loading, { ok: false, needsConfirm: true, unsaved: 1 });
  assert.ok((await results(ff)).some((r) => r.path === "/api/c-new"), "late capture kept");
  // Agreeing to lose 1 result loads; "save first" saves the late one instead.
  const saved = await ff.message({ type: "historyLoad", id: sid, saveFirst: true });
  assert.ok(saved.ok, JSON.stringify(saved));
  const paths = [];
  for (const s of await ff.history.listSessions()) paths.push(...(await getRows(s.id)).map((r) => r.path));
  assert.ok(paths.includes("/api/c-new"), "save first kept the late capture");
  deq((await results(ff)).map((r) => r.path), ["/api/a"]);
});

test("history edge: discarding only covers the number of results the user agreed to", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, history: { autoSave: false } }, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/a", body: "{}" });
  await settle(ff);
  await ff.message({ type: "historySave" });
  const sid = (await historyState(ff)).currentSessionId;
  await ff.message({ type: "clearResults" });
  await ff.browse({ url: "http://app.test/api/b", body: "{}" });
  await ff.browse({ url: "http://app.test/api/c", body: "{}" });
  await settle(ff);
  deq(await ff.message({ type: "historyLoad", id: sid, discardUnsaved: 1 }), { ok: false, needsConfirm: true, unsaved: 2 });
  assert.ok((await ff.message({ type: "historyLoad", id: sid, discardUnsaved: 2 })).ok);
});

test("history edge: malformed saved rows load safely and replays never stay pending", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.history.write([
    { type: "putSession", value: { id: "sx", name: 5, createdAt: 1, updatedAt: 2, rowCount: 2, columns: [{ id: "gone", label: "<b>x</b>", color: "javascript:1" }, { id: 7 }] } },
    { type: "putRow", value: { sessionId: "sx", id: "r1", url: "http://app.test/z", method: "GET", user1: {}, cells: { u2: { verdict: "enforced", status: 403, requestHeaders: "nope" } } } },
    { type: "putRow", value: { sessionId: "sx", id: "r2", url: 42, method: "GET", user1: {}, cells: {} } },
  ]);
  const list = await ff.message({ type: "historyList" });
  assert.equal(list.sessions[0].name, "5", "names are always text");
  const out = await ff.message({ type: "historyLoad", id: "sx" });
  deq(out, { ok: true, rows: 1, skippedRows: 1, interrupted: 0, overCap: false });
  const state = await ff.message({ type: "getState" });
  const gone = state.columns.find((c) => c.id === "gone");
  assert.equal(gone.color, "#868e96", "unsafe colour replaced");
  assert.ok(!state.columns.some((c) => c.id === 7), "invalid column dropped");
  assert.equal(await ff.message({ type: "replayAgain", ids: ["r1"] }), 3);
  await settle(ff);
  const [row] = await results(ff);
  assert.ok(Object.values(row.cells).every((c) => !c.pending), JSON.stringify(plain(row.cells)));
  // A replay that throws unexpectedly becomes an error cell instead of hanging.
  ff.run("const realPerform = performReplay; performReplay = async () => { throw new Error('boom'); };");
  await ff.message({ type: "replayAgain", ids: ["r1"], columns: ["u2"] });
  await settle(ff);
  assert.equal((await results(ff))[0].cells.u2.verdict, "error");
});

test("history edge: actions sent right at startup don't hang (no deadlock while History opens)", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target, storageDelayMs: 30 });
  const outcomes = await Promise.race([
    Promise.all([
      ff.message({ type: "historyLoad", id: "missing" }),
      ff.message({ type: "historyDelete", id: "missing" }),
      ff.message({ type: "historyRename", id: "missing", name: "x" }),
      ff.message({ type: "historySave" }),
      ff.message({ type: "historyDeleteOthers" }),
    ]),
    tick(2000).then(() => "timeout"),
  ]);
  assert.notEqual(outcomes, "timeout", "history actions deadlocked at startup");
  deq(outcomes.map((o) => o.ok), [false, true, false, false, true]);
  assert.equal(outcomes[2].message, "That session no longer exists.", "rename waits for History to open instead of saying unavailable");
});

test("history edge: if a new session's first save fails, no phantom current session is shown", async () => {
  const ff = makeFirefox({ stored: SETTINGS, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/a", body: "{}" });
  await settle(ff);
  ff.history.failNextWrite(new Error("flaky disk"));
  await flushNow(ff);
  assert.equal((await historyState(ff)).currentSessionId, null);
  await flushNow(ff);
  const hs = await historyState(ff);
  assert.ok(hs.currentSessionId);
  assert.ok(await ff.history.getSession(hs.currentSessionId));
});

test("history edge: a private row saved while allowed keeps updating after the option is turned off", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, history: { savePrivate: true } }, server: target });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/p", body: "{}", incognito: true });
  await settle(ff);
  await flushNow(ff);
  await ff.message({ type: "updateSettings", patch: { history: { savePrivate: false } } });
  const [r] = await results(ff);
  await ff.message({ type: "setNote", id: r.id, note: "later" });
  await flushNow(ff);
  const [row] = await ff.history.getRows((await historyState(ff)).currentSessionId);
  assert.equal(row.note, "later");
  const hs = await historyState(ff);
  assert.equal(hs.privateNotSaved, 0);
  assert.equal(hs.unsaved, 0);
});

test("history edge: retention also applies in a long-running browser", async () => {
  const backend = (() => {
    const b = require("../../src/lib/history.js").memoryBackend();
    return b;
  })();
  const ff = makeFirefox({ stored: { ...SETTINGS, history: { retentionDays: 1 } }, server: target, historyBackend: backend });
  await tick(5);
  await ff.browse({ url: "http://app.test/api/a", body: "{}" });
  await settle(ff);
  await flushNow(ff);
  // A session that ages past the limit while Firefox stays open.
  await backend.write([{ type: "putSession", value: { id: "old", name: "old", createdAt: 0, updatedAt: Date.now() - 3 * 86400000 } }]);
  ff.run("lastPruneAt = 0");
  await ff.message({ type: "setNote", id: (await results(ff))[0].id, note: "tick" });
  await flushNow(ff);
  assert.equal(await backend.getSession("old"), undefined);
  assert.ok(await backend.getSession((await historyState(ff)).currentSessionId));
});

test("history edge: Clear starts dedupe afresh; ids keep counting after loading a long session", async () => {
  const ff = makeFirefox({ stored: { ...SETTINGS, identities: [], limits: { intervalMs: 0, concurrency: 6 } }, server: target });
  await tick(5);
  for (let i = 0; i < 5; i++) await ff.browse({ url: `http://app.test/api/n${i}`, body: "{}" });
  await settle(ff);
  await flushNow(ff);
  const sid = (await historyState(ff)).currentSessionId;
  await ff.message({ type: "clearResults" });
  await ff.browse({ url: "http://app.test/api/n0", body: "{}" });
  await settle(ff);
  assert.equal((await results(ff)).length, 1, "same request is tested again in a new session");
  await flushNow(ff);
  await ff.message({ type: "historyLoad", id: sid });
  await ff.browse({ url: "http://app.test/api/new", body: "{}" });
  await settle(ff);
  const ids = (await results(ff)).map((r) => r.id);
  assert.equal(new Set(ids).size, 6);
});
