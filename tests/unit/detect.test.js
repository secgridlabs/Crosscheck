"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const D = require("../../src/lib/detect.js");
const core = require("../../src/lib/core.js");

const words = (n, seed = "w") => Array.from({ length: n }, (_, i) => `${seed}${i}`).join(" ");
function compiled(detection = {}) {
  return D.compileDetection(core.normalizeSettings({ detection }).detection);
}
const original = (extra = {}) => ({ url: "http://app.test/api/x", status: 200, bodyText: words(100), bodyLength: 600, hash: null, requestHeaders: [], requestBodyText: "", ...extra });
const cell = (extra = {}) => ({ status: 200, headers: [], bodyText: words(100), bodyLength: 600, hash: null, ...extra });
const ev = (c, o, cl, col = "u2", det) => D.evaluateCell(compiled(det), o || original(), c, col);

// ---------- normalization ----------

test("normalization pieces", () => {
  assert.equal(D.stripBom("﻿hi"), "hi");
  assert.equal(D.normalizeLineEndings("a\r\nb\rc"), "a\nb\nc");
  assert.equal(D.collapseWhitespace("  a \n\t b  "), "a b");
  assert.equal(D.maskIsoTimestamps("at 2024-05-01T10:20:30.123Z and 2024-05-01 10:20"), "at <ts> and <ts>");
  assert.equal(D.maskEpochs("t=1730851200 ms=1730851200000 n=12345"), "t=<epoch> ms=<epoch> n=12345");
  assert.equal(D.maskUuids("id 3F2504E0-4F89-11D3-9A0C-0305E82C3301."), "id <uuid>.");
  assert.equal(D.maskHexRuns("h=" + "a".repeat(32) + " short=abc123"), "h=<hex> short=abc123");
  assert.equal(D.maskHtmlTokenInputs('<input type="hidden" name="csrf_token" value="xyz">'), '<input type="hidden" name="csrf_token" value="<token>">');
  assert.equal(D.maskHtmlTokenInputs('<input value="xyz" name="authenticity_token">'), '<input value="<token>" name="authenticity_token">');
  assert.equal(D.maskJsonTokenValues('{"csrfToken":"abc","name":"x","expiresAt":"z"}'), '{"csrfToken":"<token>","name":"x","expiresAt":"<token>"}');
});

test("normalizeText applies volatile masking, ignore regexes, and can be turned off", () => {
  const t = '{"token":"t1","when":"2024-01-01T00:00:00Z","req":"8f14e45fceea167a5a36dedd4bea2543"}';
  assert.equal(D.normalizeText(t), '{"token":"<token>","when":"<ts>","req":"<hex>"}');
  assert.equal(D.normalizeText(t, { normalizeVolatile: false }), t);
  assert.equal(D.normalizeText("Hello user-42 there", { ignore: [/user-\d+/i] }), "Hello <ignored> there");
  assert.equal(D.normalizeText(null), "");
});

// ---------- similarity ----------

test("similarity edge cases", () => {
  assert.equal(D.similarity("", ""), 1);
  assert.equal(D.similarity("abc", ""), 0);
  assert.equal(D.similarity(words(50), words(50)), 1);
  const a = D.normalizeText(words(50));
  const b = D.normalizeText(words(50).replace("w25", "CHANGED"));
  const s = D.similarity(a, b);
  assert.ok(s > 0.8 && s < 1, `one word changed: ${s}`);
  assert.ok(D.similarity(words(50, "a"), words(50, "b")) < 0.1);
  assert.equal(D.similarity(D.normalizeText("a  b\n\nc"), D.normalizeText("a b c")), 1, "whitespace-only differences");
  assert.ok(D.similarity("abcd", "abcd ") <= 1);
  assert.equal(D.similarity("abc", "abc"), 1);
  assert.equal(D.similarity("abc", "xyz"), 0, "short strings fall back to whole-string grams");
});

test("similarity: reordered JSON keys score high but not identical", () => {
  const a = D.normalizeText(JSON.stringify({ id: 1, name: "alice", email: "a@x.test", role: "user", city: "Paris" }));
  const b = D.normalizeText(JSON.stringify({ role: "user", city: "Paris", id: 1, name: "alice", email: "a@x.test" }));
  const s = D.similarity(a, b);
  assert.ok(s > 0.5 && s < 1, `${s}`);
});

test("similarity on 256 KiB inputs takes < 50 ms", () => {
  const big = "x ".repeat(4) + Array.from({ length: 40000 }, (_, i) => `word${i % 997}`).join(" ");
  const a = D.normalizeText(big);
  const b = D.normalizeText(big.replace("word5 ", "other "));
  const start = process.hrtime.bigint();
  D.similarity(a, b);
  const ms = Number(process.hrtime.bigint() - start) / 1e6;
  assert.ok(ms < 50, `${ms} ms`);
});

test("lengthRatio", () => {
  assert.equal(D.lengthRatio(0, 0), 1);
  assert.equal(D.lengthRatio(50, 100), 0.5);
  assert.equal(D.lengthRatio(0, 10), 0);
});

// ---------- verdict rules, in order ----------

test("rule 2: 401/403 enforced, even with a body identical to User 1", () => {
  assert.deepEqual([ev(cell({ status: 403 })).verdict, ev(cell({ status: 403 })).reason], ["enforced", "401/403"]);
  assert.equal(ev(cell({ status: 401 })).verdict, "enforced");
});

test("rule 3: redirect to login enforced; redirect elsewhere is not", () => {
  const r = ev(cell({ status: 302, bodyText: "", bodyLength: 0, headers: [{ name: "Location", value: "/login?next=/admin" }] }));
  assert.deepEqual([r.verdict, r.reason], ["enforced", "redirect to login"]);
  assert.equal(ev(cell({ status: 302, bodyText: "", bodyLength: 0, location: "/account/login" })).verdict, "enforced");
  assert.equal(ev(cell({ status: 302, bodyText: "", bodyLength: 0, headers: [{ name: "Location", value: "/dashboard" }] })).reason, "no rule matched");
});

test("rule 4: same response bypassed; similar uncertain; thresholds configurable", () => {
  const same = ev(cell());
  assert.deepEqual([same.verdict, same.reason, same.similarity], ["bypassed", "same response as User 1", 1]);
  // Two changed words out of 100 touch ~10 of 96 five-word shingles: similarity ~0.8.
  const similarBody = words(100).replace("w30 ", "Z30 ").replace("w70 ", "Z70 ");
  const sim = ev(cell({ bodyText: similarBody }));
  assert.equal(sim.verdict, "uncertain");
  assert.equal(sim.reason, "similar response");
  assert.equal(ev(cell({ bodyText: similarBody }), null, null, "u2", { bypassSimilarity: 0.3 }).verdict, "bypassed");
  assert.equal(ev(cell({ bodyLength: 100 })).verdict, "uncertain", "length ratio below 0.95 blocks bypass");
});

test("rule 5: denied message enforced", () => {
  const r = ev(cell({ bodyText: "<h1>Access Denied</h1><p>You do not have permission.</p>", bodyLength: 60 }));
  assert.deepEqual([r.verdict, r.reason], ["enforced", "denied message"]);
  assert.equal(ev(cell({ status: 200, bodyText: "Please log in to continue", bodyLength: 25 })).reason, "denied message");
});

test("rule 6: 404/410 enforced with low confidence", () => {
  const r = ev(cell({ status: 404, bodyText: "Not here", bodyLength: 8 }));
  assert.deepEqual([r.verdict, r.reason, r.lowConfidence], ["enforced", "hidden as not found", true]);
  assert.equal(ev(cell({ status: 410, bodyText: "", bodyLength: 0 })).verdict, "enforced");
});

test("rule 7: 400/422 with an anti-CSRF token is uncertain, never enforced", () => {
  const withHeader = original({ requestHeaders: [{ name: "X-CSRF-Token", value: "t" }] });
  const r = ev(cell({ status: 400, bodyText: "bad request", bodyLength: 11 }), withHeader);
  assert.equal(r.verdict, "uncertain");
  assert.match(r.reason, /anti-CSRF/);
  const withField = original({ requestBodyText: "amount=1&authenticity_token=abc" });
  assert.equal(ev(cell({ status: 422, bodyText: "x", bodyLength: 1 }), withField).verdict, "uncertain");
  const withJson = original({ requestBodyText: '{"_token":"abc"}' });
  assert.equal(ev(cell({ status: 400, bodyText: "x", bodyLength: 1 }), withJson).verdict, "uncertain");
  const withQuery = original({ url: "http://app.test/a?xsrf=1" });
  assert.equal(ev(cell({ status: 400, bodyText: "x", bodyLength: 1 }), withQuery).verdict, "uncertain");
  // Without a token, a 400 falls through to "no rule matched" (also uncertain), never enforced.
  const plain400 = ev(cell({ status: 400, bodyText: "x", bodyLength: 1 }));
  assert.deepEqual([plain400.verdict, plain400.reason], ["uncertain", "no rule matched"]);
});

test("rule 8: 5xx uncertain", () => {
  assert.deepEqual([ev(cell({ status: 500, bodyText: "boom", bodyLength: 4 })).verdict, ev(cell({ status: 503, bodyText: "", bodyLength: 0 })).reason], ["uncertain", "server error"]);
});

test("rule 9: both 2xx but different is enforced with low confidence", () => {
  const r = ev(cell({ bodyText: words(100, "other"), bodyLength: 610 }));
  assert.deepEqual([r.verdict, r.reason, r.lowConfidence], ["enforced", "different response", true]);
});

test("rule 10: anything else uncertain", () => {
  const r = ev(cell({ status: 200 }), original({ status: 500 }));
  assert.deepEqual([r.verdict, r.reason], ["uncertain", "no rule matched"]);
  const redirect = ev(cell({ status: 302, bodyText: "", bodyLength: 0, location: "/dashboard" }));
  assert.deepEqual([redirect.verdict, redirect.reason], ["uncertain", "no rule matched"]);
});

test("order: 403 beats identical body; login redirect beats similarity; denied beats 404", () => {
  assert.equal(ev(cell({ status: 403 })).verdict, "enforced");
  assert.equal(ev(cell({ status: 404, bodyText: "Access denied", bodyLength: 13 })).reason, "denied message");
});

test("binary bodies compare by hash", () => {
  const o = original({ bodyText: null, hash: "abc", bodyLength: 1000 });
  assert.equal(ev(cell({ bodyText: null, hash: "abc", bodyLength: 1000 }), o).verdict, "bypassed");
  assert.equal(ev(cell({ bodyText: null, hash: "def", bodyLength: 1000 }), o).reason, "different response");
});

test("errors and skipped cells pass through", () => {
  assert.deepEqual([ev({ error: "timeout" }).verdict, ev({ error: "timeout" }).reason], ["error", "timeout"]);
  assert.deepEqual([ev({ skipped: "not replayed yet" }).verdict, ev({ skipped: "not replayed yet" }).reason], ["skipped", "not replayed yet"]);
});

test("cell lowConfidence flag is kept (rebuilt multipart)", () => {
  assert.equal(ev(cell({ lowConfidence: true })).lowConfidence, true);
});

// ---------- detector rules ----------

const rule = (r) => core.normalizeRule({ name: "r", ...r });

test("rules run first and can force either outcome", () => {
  const det = { rules: [rule({ outcome: "enforced", conditions: [{ type: "bodyContains", value: "w5" }] })] };
  const r = ev(cell(), null, null, "u2", det);
  assert.deepEqual([r.verdict, r.reason], ["enforced", "rule: r"]);
  const det2 = { rules: [rule({ outcome: "bypassed", conditions: [{ type: "status", value: "403" }] })] };
  assert.equal(ev(cell({ status: 403 }), null, null, "u2", det2).verdict, "bypassed");
});

test("rules: appliesTo columns, first match wins, disabled ignored", () => {
  const det = { rules: [
    rule({ name: "off", enabled: false, outcome: "bypassed", conditions: [{ type: "status", value: "200" }] }),
    rule({ name: "only-u3", appliesTo: ["u3"], outcome: "enforced", conditions: [{ type: "status", value: "200" }] }),
    rule({ name: "first", outcome: "enforced", conditions: [{ type: "status", value: "200" }] }),
    rule({ name: "second", outcome: "bypassed", conditions: [{ type: "status", value: "200" }] }),
  ] };
  assert.equal(ev(cell(), null, null, "u2", det).reason, "rule: first");
  assert.equal(ev(cell(), null, null, "u3", det).reason, "rule: only-u3");
});

test("rules: all vs any, negation", () => {
  const conds = [{ type: "status", value: "200" }, { type: "bodyContains", value: "NOPE" }];
  assert.equal(ev(cell(), null, null, "u2", { rules: [rule({ match: "all", conditions: conds })] }).reason, "same response as User 1");
  assert.equal(ev(cell(), null, null, "u2", { rules: [rule({ match: "any", conditions: conds })] }).reason, "rule: r");
  assert.equal(ev(cell(), null, null, "u2", { rules: [rule({ conditions: [{ type: "bodyContains", value: "NOPE", not: true }] })] }).reason, "rule: r");
});

test("rules: every condition type", () => {
  const c = cell({ status: 302, bodyText: "Upgrade your plan to see this", bodyLength: 300, headers: [{ name: "Location", value: "/upgrade" }, { name: "X-Plan", value: "free-tier" }] });
  const hit = (cond) => ev(c, null, null, "u2", { rules: [rule({ conditions: [cond] })] }).reason === "rule: r";
  assert.ok(hit({ type: "status", value: "301,302" }));
  assert.ok(hit({ type: "bodyContains", value: "upgrade YOUR" }));
  assert.ok(hit({ type: "bodyRegex", value: "plan\\s+to" }));
  assert.ok(hit({ type: "locationRegex", value: "^/upgrade$" }));
  assert.ok(hit({ type: "headerExists", name: "x-plan" }));
  assert.ok(hit({ type: "headerContains", name: "X-Plan", value: "FREE" }));
  assert.ok(hit({ type: "headerRegex", name: "X-Plan", value: "^free-" }));
  assert.ok(hit({ type: "lengthLessThan", value: 301 }));
  assert.ok(!hit({ type: "lengthLessThan", value: 300 }));
  assert.ok(hit({ type: "lengthGreaterThan", value: 299 }));
  assert.ok(hit({ type: "lengthDiffPercentAbove", value: 49 }), "300 vs 600 = 50%");
  assert.ok(!hit({ type: "lengthDiffPercentAbove", value: 50 }));
  assert.ok(hit({ type: "similarityBelow", value: 0.5 }));
  assert.ok(!hit({ type: "similarityAbove", value: 0.5 }));
  assert.ok(!hit({ type: "headerExists", name: "X-None" }));
});

test("rules: regex skipped on bodies over 1 MiB and on binary bodies", () => {
  const big = cell({ bodyText: "a".repeat(1024 * 1024 + 10), bodyLength: 1024 * 1024 + 10 });
  const r = ev(big, null, null, "u2", { rules: [rule({ name: "big", conditions: [{ type: "bodyRegex", value: "a+" }] })] });
  assert.notEqual(r.reason, "rule: big");
  assert.deepEqual(r.ruleSkipped, ["big"]);
  const bin = ev(cell({ bodyText: null, hash: "h" }), original({ bodyText: null, hash: "h" }), null, "u2", { rules: [rule({ name: "bin", conditions: [{ type: "bodyRegex", value: "." }] })] });
  assert.notEqual(bin.reason, "rule: bin");
});

// ---------- rows ----------

test("row verdict ordering and labels", () => {
  const cells = (...v) => v.map((verdict) => ({ verdict }));
  assert.equal(D.rowVerdict(cells("enforced", "bypassed", "uncertain")), "bypassed");
  assert.equal(D.rowVerdict(cells("enforced", "uncertain", "error")), "uncertain");
  assert.equal(D.rowVerdict(cells("enforced", "error")), "error");
  assert.equal(D.rowVerdict(cells("skipped", "enforced")), "enforced");
  assert.equal(D.rowVerdict([]), "skipped");
  assert.equal(D.verdictLabel("bypassed", "unauth"), "Authentication bypass");
  assert.equal(D.verdictLabel("bypassed", "u2"), "Authorization bypass");
  assert.equal(D.verdictLabel("enforced", "u2"), "Enforced");
});

test("re-evaluation from stored data equals live evaluation", () => {
  const det = compiled();
  const o = original();
  const c = cell({ bodyText: words(100).replace("w3 ", "q "), bodyLength: 598 });
  const live = D.evaluateCell(det, o, c, "u2");
  const stored = JSON.parse(JSON.stringify({ o, c }));
  assert.deepEqual(D.evaluateCell(det, stored.o, stored.c, "u2"), live);
});

test("hasCsrfToken", () => {
  assert.ok(D.hasCsrfToken({ url: "http://a/", requestHeaders: [{ name: "x-xsrf-token", value: "1" }] }));
  assert.ok(!D.hasCsrfToken({ url: "http://a/?token_type=x", requestHeaders: [], requestBodyText: "q=1" }));
  assert.ok(D.hasCsrfToken({ url: "http://a/", requestHeaders: [], requestBodyText: '--b\r\nContent-Disposition: form-data; name="csrf"' }));
});
