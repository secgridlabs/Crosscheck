"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const core = require("../../src/lib/core.js");

const OWN = "moz-extension://abc";
function on(patch = {}) {
  return core.normalizeSettings({
    enabled: true,
    consentAccepted: true,
    identities: [{ id: "u2", cookie: "session=x" }],
    scope: { include: ["app.test", "*.corp.test", "10.0.0.0/8"] },
    ...patch,
  });
}
const req = (url, extra) => ({ url, method: "GET", type: "xmlhttprequest", tabId: 3, incognito: false, cookieStoreId: "firefox-default", originUrl: "http://app.test/", ...extra });
const check = (s, d) => core.checkCandidate(s, core.compileSettings(s), d, OWN);

// ---------- scope patterns (adapted from Detour) ----------

test("scope patterns: exact, wildcard, glob, port, CIDR, IPv6, comments, invalid", () => {
  const { patterns, invalid } = core.compileList(["exact.test", "*.wild.test", "api-*.g.test", "p.test:8443", "10.0.0.0/8", "[::1]:8080", "# c", "bad host", "x:y"]);
  assert.deepEqual(invalid, ["bad host", "x:y"]);
  const m = (host, port) => core.matchesAny(patterns, { host, port });
  assert.ok(m("exact.test", 80) && !m("sub.exact.test", 80));
  assert.ok(m("wild.test", 80) && m("a.b.wild.test", 443));
  assert.ok(m("api-v2.g.test", 80) && !m("www.g.test", 80));
  assert.ok(m("p.test", 8443) && !m("p.test", 443));
  assert.ok(m("10.1.2.3", 80) && !m("11.0.0.1", 80));
  assert.ok(m("::1", 8080) && !m("::1", 80));
});

test("requestTarget handles default ports, IPv6 and junk", () => {
  assert.deepEqual(core.requestTarget("https://A.test/x"), { host: "a.test", port: 443 });
  assert.deepEqual(core.requestTarget("http://[::1]:9/"), { host: "::1", port: 9 });
  assert.equal(core.requestTarget("nope"), null);
});

// ---------- candidate filters ----------

test("candidate: happy path", () => {
  assert.deepEqual(check(on(), req("http://app.test/api/x")), { ok: true });
});

test("candidate: master switch, pause, nothing to test", () => {
  assert.equal(check(on({ enabled: false }), req("http://app.test/a")).reason, "disabled");
  assert.equal(check(on({ paused: true }), req("http://app.test/a")).reason, "paused");
  assert.equal(check(on({ identities: [], unauthEnabled: false }), req("http://app.test/a")).reason, "nothing-to-test");
  assert.equal(check(on({ identities: [{ id: "u2", cookie: "a=b", enabled: false }], unauthEnabled: false }), req("http://app.test/a")).reason, "nothing-to-test");
  assert.equal(check(on({ identities: [] }), req("http://app.test/a")).ok, true, "unauth alone is enough");
});

test("candidate: empty include list tests nothing", () => {
  assert.equal(check(on({ scope: { include: [] } }), req("http://app.test/a")).reason, "scope");
});

test("candidate: exclude list and out-of-scope hosts", () => {
  const s = on({ scope: { include: ["*.corp.test"], exclude: ["sso.corp.test"] } });
  assert.equal(check(s, req("http://app.corp.test/a")).ok, true);
  assert.equal(check(s, req("http://sso.corp.test/a")).reason, "scope");
  assert.equal(check(s, req("http://other.test/a")).reason, "scope");
});

test("candidate: never-replay schemes and own requests", () => {
  for (const url of ["about:blank", "moz-extension://x/p.html", "data:text/plain,1", "blob:http://app.test/1", "file:///etc/hosts"]) {
    assert.equal(check(on(), req(url)).reason, "scheme", url);
  }
  assert.equal(check(on(), req("http://app.test/a", { tabId: -1, originUrl: `${OWN}/_generated_background_page.html` })).reason, "own-request");
  assert.equal(check(on(), req("http://app.test/a", { tabId: -1, originUrl: undefined, documentUrl: `${OWN}/results.html` })).reason, "own-request");
  // A tab the extension opened (e.g. via tabs.create) is real browsing, not a replay.
  assert.equal(check(on(), req("http://app.test/a", { tabId: 7, type: "main_frame", originUrl: `${OWN}/popup.html` })).ok, true);
  assert.equal(check(on({ scope: { include: ["*"] } }), req("ws://app.test/socket")).reason, "scheme");
});

test("candidate: request types and only-XHR", () => {
  assert.equal(check(on(), req("http://app.test/a", { type: "main_frame" })).ok, true);
  for (const type of ["image", "beacon", "ping", "csp_report", "speculative", "script", "stylesheet", "font", "media"]) {
    assert.equal(check(on(), req("http://app.test/a", { type })).reason, "type", type);
  }
  const onlyXhr = on({ filters: { onlyXhr: true } });
  assert.equal(check(onlyXhr, req("http://app.test/a", { type: "main_frame" })).reason, "type");
  assert.equal(check(onlyXhr, req("http://app.test/a")).ok, true);
  const noFrames = on({ filters: { types: ["xmlhttprequest"] } });
  assert.equal(check(noFrames, req("http://app.test/a", { type: "main_frame" })).reason, "type");
});

test("candidate: static extensions skipped (editable)", () => {
  assert.equal(check(on(), req("http://app.test/static/app.js")).reason, "static");
  assert.equal(check(on(), req("http://app.test/logo.PNG")).reason, "static");
  assert.equal(check(on(), req("http://app.test/api/file.json")).ok, true);
  assert.equal(check(on({ filters: { staticExtensions: ["json"] } }), req("http://app.test/api/file.json")).reason, "static");
});

test("candidate: unsafe methods off by default, global switch, allow-list", () => {
  assert.equal(check(on(), req("http://app.test/api/transfer", { method: "POST" })).reason, "method");
  assert.equal(check(on(), req("http://app.test/a", { method: "DELETE" })).reason, "method");
  assert.equal(check(on(), req("http://app.test/a", { method: "HEAD" })).ok, true);
  const global = on({ filters: { allowUnsafeMethods: true, methods: ["GET", "POST"] } });
  assert.equal(check(global, req("http://app.test/a", { method: "POST" })).ok, true);
  assert.equal(check(global, req("http://app.test/a", { method: "DELETE" })).reason, "method", "only ticked unsafe methods");
  const listed = on({ filters: { unsafeAllowList: ["POST /api/search", "PUT /api/drafts/*", "bad entry"] } });
  assert.deepEqual(listed.filters.unsafeAllowList, ["POST /api/search", "PUT /api/drafts/*"]);
  assert.equal(check(listed, req("http://app.test/api/search", { method: "POST" })).ok, true);
  assert.equal(check(listed, req("http://app.test/api/transfer", { method: "POST" })).reason, "method");
  assert.equal(check(listed, req("http://app.test/api/drafts/9", { method: "PUT" })).ok, true);
  assert.equal(check(listed, req("http://app.test/api/search", { method: "PUT" })).reason, "method");
});

test("candidate: safe methods can be unticked", () => {
  const s = on({ filters: { methods: ["GET"] } });
  assert.equal(check(s, req("http://app.test/a", { method: "OPTIONS" })).reason, "method");
});

test("candidate: URL include/exclude regexes", () => {
  const s = on({ filters: { urlInclude: ["/api/"], urlExclude: ["/api/health"] } });
  assert.equal(check(s, req("http://app.test/api/x")).ok, true);
  assert.equal(check(s, req("http://app.test/page")).reason, "url-filter");
  assert.equal(check(s, req("http://app.test/api/health")).reason, "url-filter");
});

test("candidate: window scope and containers", () => {
  assert.equal(check(on({ scope: { include: ["app.test"], windows: "normal" } }), req("http://app.test/a", { incognito: true })).reason, "window");
  assert.equal(check(on({ scope: { include: ["app.test"], windows: "private" } }), req("http://app.test/a")).reason, "window");
  assert.equal(check(on({ scope: { include: ["app.test"], windows: "private" } }), req("http://app.test/a", { incognito: true })).ok, true);
  const c = on({ scope: { include: ["app.test"], containers: ["firefox-container-1"] } });
  assert.equal(check(c, req("http://app.test/a")).reason, "window");
  assert.equal(check(c, req("http://app.test/a", { cookieStoreId: "firefox-container-1" })).ok, true);
});

test("request headers: replay tag, session required, header conditions", () => {
  const s = on({ filters: { headerConditions: [{ where: "request", name: "X-Requested-With", op: "exists" }] } });
  const c = core.compileSettings(s);
  assert.equal(core.checkRequestHeaders(s, c, [{ name: "Cookie", value: "a=b" }, { name: "X-Crosscheck-Replay", value: "1" }]).reason, "replay");
  assert.equal(core.checkRequestHeaders(s, c, [{ name: "Accept", value: "*/*" }]).reason, "no-session");
  assert.equal(core.checkRequestHeaders(s, c, [{ name: "Cookie", value: "  " }]).reason, "no-session");
  assert.equal(core.checkRequestHeaders(s, c, [{ name: "Cookie", value: "a=b" }]).reason, "header-condition");
  assert.equal(core.checkRequestHeaders(s, c, [{ name: "authorization", value: "Bearer x" }, { name: "x-requested-with", value: "XMLHttpRequest" }]).ok, true);
  const noReq = on({ filters: { requireSession: false } });
  assert.equal(core.checkRequestHeaders(noReq, core.compileSettings(noReq), []).ok, true);
  const custom = on({ sessionHeaderNames: ["X-Api-Key"] });
  assert.equal(core.checkRequestHeaders(custom, core.compileSettings(custom), [{ name: "x-api-key", value: "k" }]).ok, true);
});

test("header condition ops: exists, missing, contains, regex (request and response)", () => {
  const s = on({ filters: { headerConditions: [
    { where: "response", name: "Content-Type", op: "contains", value: "JSON" },
    { where: "response", name: "X-Debug", op: "missing" },
    { where: "response", name: "Cache-Control", op: "regex", value: "^no-" },
  ] } });
  const c = core.compileSettings(s);
  assert.equal(core.checkResponseHeaders(c, [{ name: "content-type", value: "application/json" }, { name: "Cache-Control", value: "no-store" }]).ok, true);
  assert.equal(core.checkResponseHeaders(c, [{ name: "content-type", value: "text/html" }, { name: "Cache-Control", value: "no-store" }]).ok, false);
  assert.equal(core.checkResponseHeaders(c, [{ name: "content-type", value: "application/json" }, { name: "Cache-Control", value: "no-store" }, { name: "X-Debug", value: "1" }]).ok, false);
  assert.equal(core.checkResponseHeaders(c, [{ name: "content-type", value: "application/json" }, { name: "Cache-Control", value: "max-age=9" }]).ok, false);
  assert.equal(core.normalizeHeaderCondition({ name: "X", op: "regex", value: "(" }), null, "invalid regex rejected");
});

// ---------- endpoints and dedupe ----------

test("endpointTemplate collapses ids, UUIDs, hex and tokens but not words", () => {
  assert.equal(core.endpointTemplate("get", "http://a/api/orders/1001?x=1"), "GET /api/orders/{id}");
  assert.equal(core.endpointTemplate("GET", "http://a/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301/x"), "GET /u/{id}/x");
  assert.equal(core.endpointTemplate("GET", "http://a/f/deadbeefdeadbeefdeadbeef"), "GET /f/{id}");
  assert.equal(core.endpointTemplate("GET", "http://a/t/abcDEF123_xyz-7890abcdef"), "GET /t/{id}");
  assert.equal(core.endpointTemplate("GET", "http://a/api/v2/users"), "GET /api/v2/users");
  assert.equal(core.endpointTemplate("GET", "http://a/blog/a-very-long-article-slug-about-things"), "GET /blog/a-very-long-article-slug-about-things");
  assert.equal(core.endpointTemplate("GET", "http://a/"), "GET /");
  assert.equal(core.endpointTemplate("GET", "junk"), "GET /");
});

test("dedupeKey sorts query params and drops volatile ones", () => {
  const v = ["_", "t"];
  assert.equal(core.dedupeKey("get", "http://a/x?b=2&a=1&_=99", "h1", v), core.dedupeKey("GET", "http://a/x?a=1&b=2&t=5", "h1", v));
  assert.notEqual(core.dedupeKey("GET", "http://a/x?a=1", "h1", v), core.dedupeKey("GET", "http://a/x?a=2", "h1", v));
  assert.notEqual(core.dedupeKey("GET", "http://a/x", "h1", v), core.dedupeKey("GET", "http://a/x", "h2", v));
  assert.notEqual(core.dedupeKey("GET", "http://a/x", "", v), core.dedupeKey("POST", "http://a/x", "", v));
});

// ---------- paste helper ----------

test("parsePastedSession: cookie line, auth line, header block, bare values, junk", () => {
  assert.deepEqual(core.parsePastedSession("Cookie: session=abc; t=1").cookie, "session=abc; t=1");
  const auth = core.parsePastedSession("Authorization: Bearer eyJ.x.y");
  assert.deepEqual(auth.headers, [{ name: "Authorization", value: "Bearer eyJ.x.y" }]);
  const block = core.parsePastedSession("GET /api HTTP/1.1\nHost: app.test\nCookie: s=1\nAuthorization: Basic Zm9v\nAccept: */*\nX-Api-Key: k", ["Cookie", "Authorization", "X-Api-Key"]);
  assert.equal(block.cookie, "s=1");
  assert.deepEqual(block.headers.map((h) => h.name), ["Authorization", "X-Api-Key"]);
  assert.deepEqual(block.recognized, ["Cookie", "Authorization", "X-Api-Key"]);
  assert.equal(core.parsePastedSession("session=abc").cookie, "session=abc");
  assert.equal(core.parsePastedSession("Bearer abc.def").headers[0].name, "Authorization");
  assert.deepEqual(core.parsePastedSession("hello world").recognized, []);
  assert.deepEqual(core.parsePastedSession("").recognized, []);
});

// ---------- settings ----------

test("normalizeSettings defaults", () => {
  const s = core.normalizeSettings(undefined);
  assert.equal(s.enabled, false);
  assert.equal(s.consentAccepted, false);
  assert.deepEqual(s.identities, []);
  assert.equal(s.unauthEnabled, true);
  assert.deepEqual(s.scope.include, []);
  assert.deepEqual(s.filters.methods, ["GET", "HEAD", "OPTIONS"]);
  assert.equal(s.filters.allowUnsafeMethods, false);
  assert.equal(s.limits.concurrency, 2);
  assert.equal(s.limits.dedupe, true);
});

test("normalizeSettings sanitises garbage", () => {
  const s = core.normalizeSettings({
    enabled: "yes", identities: "nope", scope: 5, filters: { methods: "GET", types: ["main_frame", "evil"] },
    detection: { bypassSimilarity: 7, loginRedirectRegex: "(", rules: [{ conditions: [] }, "x"] },
    limits: { concurrency: 99, intervalMs: -1, maxResults: 1e9 }, ui: { grouping: "nope" }, sessionHeaderNames: ["bad name!"],
  });
  assert.equal(s.enabled, false);
  assert.deepEqual(s.identities, []);
  assert.deepEqual(s.filters.methods, ["GET", "HEAD", "OPTIONS"]);
  assert.deepEqual(s.filters.types, ["main_frame"]);
  assert.equal(s.detection.bypassSimilarity, 0.95);
  assert.equal(s.detection.loginRedirectRegex, core.DEFAULT_SETTINGS.detection.loginRedirectRegex);
  assert.deepEqual(s.detection.rules, []);
  assert.equal(s.limits.concurrency, 2);
  assert.equal(s.limits.intervalMs, 150);
  assert.equal(s.limits.maxResults, 1000);
  assert.equal(s.ui.grouping, "request");
  assert.deepEqual(s.sessionHeaderNames, ["Cookie", "Authorization"]);
});

test("identities: max 10, duplicate ids replaced, labels, colours, headers cleaned", () => {
  const raw = Array.from({ length: 13 }, (_, i) => ({ id: i < 2 ? "dup" : `u${i}`, cookie: `Cookie: s=${i}\r\n`, color: i === 0 ? "#ABCDEF" : "red" }));
  raw[3].headers = [{ name: "Authorization", value: "Bearer\nx" }, { name: "bad name", value: "v" }, "junk"];
  raw[4].id = "unauth";
  const s = core.normalizeSettings({ identities: raw });
  assert.equal(s.identities.length, 10);
  assert.equal(new Set(s.identities.map((i) => i.id)).size, 10);
  assert.equal(s.identities[0].id, "dup");
  assert.notEqual(s.identities[1].id, "dup");
  assert.notEqual(s.identities[4].id, "unauth", "reserved column id replaced");
  assert.equal(s.identities[0].cookie, "s=0");
  assert.equal(s.identities[0].color, "#abcdef");
  assert.equal(s.identities[1].color, core.PALETTE[1]);
  assert.equal(s.identities[0].label, "User 2");
  assert.equal(s.identities[9].label, "User 11");
  assert.deepEqual(s.identities[3].headers, [{ name: "Authorization", value: "Bearerx" }]);
  assert.equal(s.identities[0].cookieMode, "replace");
});

test("match/replace rules are validated", () => {
  const mr = (r) => core.normalizeMatchReplace(r);
  assert.equal(mr({ target: "url", find: "/1001/", replace: "/1003/" }).regex, false);
  assert.equal(mr({ target: "url", find: "(", regex: true }), null, "invalid regex");
  assert.equal(mr({ target: "nope", find: "a" }), null);
  assert.equal(mr({ target: "header", headerName: "bad name", replace: "x" }), null);
  assert.ok(mr({ target: "header", headerName: "X-Tenant-Id", find: "", replace: "2" }), "empty find allowed for headers (add/overwrite)");
  assert.equal(mr({ target: "body", find: "" }), null, "empty find not allowed for body");
});

test("detector rules and conditions are validated", () => {
  const r = core.normalizeRule({ name: "r", appliesTo: ["u2", "unauth", "bad id!"], conditions: [
    { type: "status", value: "302, 401" }, { type: "status", value: "99" }, { type: "bodyRegex", value: "(" },
    { type: "headerContains", name: "X", value: "" }, { type: "similarityBelow", value: 2 }, { type: "lengthLessThan", value: "100" },
    { type: "bodyContains", value: "Denied", not: true }, { type: "nope" },
  ] });
  assert.deepEqual(r.appliesTo, ["u2", "unauth"]);
  assert.deepEqual(r.conditions.map((c) => c.type), ["status", "lengthLessThan", "bodyContains"]);
  assert.equal(r.conditions[0].value, "302,401");
  assert.equal(r.conditions[2].not, true);
  assert.equal(core.normalizeRule({ conditions: [{ type: "nope" }] }), null, "rule without valid conditions dropped");
  assert.equal(core.normalizeRule({ appliesTo: [], conditions: [{ type: "status", value: "401" }] }).appliesTo, "all");
});

test("settings export strips secrets unless asked; import keeps existing secrets", () => {
  const current = core.normalizeSettings({ enabled: true, identities: [{ id: "u2", cookie: "s=secret", headers: [{ name: "Authorization", value: "Bearer t" }] }] });
  const out = core.exportSettings(current, false);
  assert.equal(out.format, "crosscheck-settings");
  assert.equal(out.settings.enabled, false, "exports never carry the switch state");
  assert.equal(out.settings.identities[0].cookie, "");
  assert.equal(out.settings.identities[0].headers[0].value, "");
  assert.equal(core.exportSettings(current, true).settings.identities[0].cookie, "s=secret");
  const back = core.importSettings(JSON.stringify(out), current);
  assert.equal(back.identities[0].cookie, "s=secret");
  assert.equal(back.identities[0].headers[0].value, "Bearer t");
  assert.throws(() => core.importSettings("{", null), /not valid JSON/);
  assert.throws(() => core.importSettings("[1]", null), /does not contain/);
  assert.throws(() => core.importSettings('{"format":"other"}', null), /not a Crosscheck/);
  assert.equal(core.importSettings('{"unauthEnabled":false}', null).unauthEnabled, false);
});

test("settings export without secrets clears match/replace values; import keeps the current value for the same rule", () => {
  const rules = [
    { id: "mr1", target: "header", headerName: "X-Auth-Token", find: "", replace: "tok_SECRET_1" },
    { id: "mr2", target: "url", find: "/orders/1001", replace: "/orders/1003", regex: false, enabled: false },
  ];
  const current = core.normalizeSettings({ identities: [{ id: "u2", cookie: "s=1", matchReplace: rules }] });
  const out = core.exportSettings(current, false);
  const exported = out.settings.identities[0].matchReplace;
  assert.ok(!JSON.stringify(out).includes("tok_SECRET_1"), "replace value exported");
  assert.deepEqual(exported.map((r) => [r.id, r.target, r.headerName, r.find, r.replace, r.enabled]),
    [["mr1", "header", "X-Auth-Token", "", "", true], ["mr2", "url", "", "/orders/1001", "", false]], "rule structure kept");
  assert.equal(core.exportSettings(current, true).settings.identities[0].matchReplace[0].replace, "tok_SECRET_1");
  const back = core.importSettings(JSON.stringify(out), current);
  assert.deepEqual(back.identities[0].matchReplace.map((r) => r.replace), ["tok_SECRET_1", "/orders/1003"]);
  // A file whose rules have no id matches by target, header name and find.
  const noIds = JSON.parse(JSON.stringify(out));
  for (const r of noIds.settings.identities[0].matchReplace) delete r.id;
  noIds.settings.identities[0].matchReplace[0].headerName = "x-auth-token";
  assert.deepEqual(core.importSettings(JSON.stringify(noIds), current).identities[0].matchReplace.map((r) => r.replace), ["tok_SECRET_1", "/orders/1003"]);
  // Values in the file win; another identity's or a different rule's value is never borrowed.
  const edited = JSON.parse(JSON.stringify(out));
  edited.settings.identities[0].matchReplace[0].replace = "tok_NEW";
  edited.settings.identities[0].matchReplace[1] = { target: "url", find: "/other", replace: "" };
  edited.settings.identities.push({ id: "u3", matchReplace: [{ id: "mr1", target: "header", headerName: "X-Auth-Token", find: "", replace: "" }] });
  const merged = core.importSettings(JSON.stringify(edited), current);
  assert.deepEqual(merged.identities[0].matchReplace.map((r) => r.replace), ["tok_NEW", ""]);
  assert.equal(merged.identities[1].matchReplace[0].replace, "");
});

test("maskSecret and formatBytes", () => {
  assert.equal(core.maskSecret("session=abcdef123456"), "••••3456");
  assert.equal(core.maskSecret("short"), "••••");
  assert.equal(core.maskSecret(""), "");
  assert.equal(core.formatBytes(512), "512 B");
  assert.equal(core.formatBytes(5120), "5.0 KB");
  assert.equal(core.formatBytes(30 * 1024), "30 KB");
  assert.equal(core.formatBytes(3 * 1048576), "3.0 MB");
  assert.equal(core.formatBytes(null), "");
});

test("auto labels follow column order; custom labels are kept", () => {
  const s = core.normalizeSettings({ identities: [{ id: "a", label: "User 3" }, { id: "b", label: "User 2" }, { id: "c", label: "Ops lead" }, { id: "d" }] });
  assert.deepEqual(s.identities.map((i) => i.label), ["User 2", "User 3", "Ops lead", "User 5"]);
});
