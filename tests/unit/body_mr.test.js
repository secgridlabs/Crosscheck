"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const B = require("../../src/lib/body.js");
const { applyRules } = require("../../src/lib/matchreplace.js");

const enc = (s) => new TextEncoder().encode(s).buffer;
const dec = (u8) => new TextDecoder().decode(u8);

// Minimal multipart parser used to round-trip rebuilt bodies.
function parseMultipart(text, boundary) {
  const fields = [];
  const parts = text.split(`--${boundary}`);
  assert.equal(parts[parts.length - 1], "--\r\n", "closing boundary");
  for (const part of parts.slice(1, -1)) {
    assert.ok(part.startsWith("\r\n") && part.endsWith("\r\n"), "CRLF framing");
    const [head, ...rest] = part.slice(2, -2).split("\r\n\r\n");
    const name = head.match(/name="([^"]*)"/)[1];
    fields.push([name, rest.join("\r\n\r\n")]);
  }
  return fields;
}

// ---------- body.js ----------

test("no body reported", () => {
  assert.deepEqual(B.rebuildBody(undefined, "", 100), { ok: true, bytes: null, missing: true });
  assert.deepEqual(B.rebuildBody({}, "", 100), { ok: true, bytes: null, missing: true });
});

test("raw parts are concatenated exactly", () => {
  const r = B.rebuildBody({ raw: [{ bytes: enc('{"a":') }, { bytes: enc("1}") }] }, "application/json", 100);
  assert.equal(r.ok, true);
  assert.equal(dec(r.bytes), '{"a":1}');
  assert.equal(r.contentType, undefined, "content type unchanged");
});

test("raw with a file part is skipped", () => {
  assert.deepEqual(B.rebuildBody({ raw: [{ bytes: enc("x") }, { file: "/tmp/a" }] }, "", 100), { ok: false, reason: "file-upload" });
});

test("body errors and size limits", () => {
  assert.deepEqual(B.rebuildBody({ error: "nope" }, "", 100), { ok: false, reason: "body-unavailable" });
  assert.deepEqual(B.rebuildBody({ raw: [{ bytes: enc("12345") }] }, "", 4), { ok: false, reason: "body-too-large" });
  assert.deepEqual(B.rebuildBody({ formData: { a: ["x".repeat(50)] } }, "application/x-www-form-urlencoded", 10), { ok: false, reason: "body-too-large" });
  assert.deepEqual(B.rebuildBody({ formData: { a: ["1"] } }, "text/plain", 100), { ok: false, reason: "body-unavailable" });
});

test("urlencoded rebuild keeps order, repeated keys and unicode", () => {
  const r = B.rebuildBody({ formData: { q: ["a b"], tag: ["x", "y"], "ü": ["€&="] } }, "application/x-www-form-urlencoded; charset=UTF-8", 1000);
  const text = dec(r.bytes);
  assert.equal(text, "q=a+b&tag=x&tag=y&%C3%BC=%E2%82%AC%26%3D");
  assert.deepEqual([...new URLSearchParams(text)], [["q", "a b"], ["tag", "x"], ["tag", "y"], ["ü", "€&="]]);
});

test("multipart rebuild: new boundary, CRLFs, order, unicode, empty values; low confidence", () => {
  const r = B.rebuildBody({ formData: { title: ["Hello"], body: ["line1\r\nline2 ✓"], empty: [""], multi: ["1", "2"], 'we"ird': ["q"] } }, "multipart/form-data; boundary=old", 10000);
  assert.equal(r.rebuilt, "multipart");
  assert.equal(r.lowConfidence, true);
  assert.equal(r.note, B.MULTIPART_NOTE);
  const boundary = r.contentType.match(/boundary=(.+)$/)[1];
  assert.match(boundary, /^----crosscheck[0-9a-f]{24}$/);
  assert.notEqual(boundary, "old");
  assert.deepEqual(parseMultipart(dec(r.bytes), boundary), [
    ["title", "Hello"], ["body", "line1\r\nline2 ✓"], ["empty", ""], ["multi", "1"], ["multi", "2"], ["we%22ird", "q"],
  ]);
});

test("bodyText: text, binary types and garbage bytes", () => {
  assert.equal(B.bodyText(new TextEncoder().encode("héllo"), "text/plain"), "héllo");
  assert.equal(B.bodyText(new Uint8Array([1, 2, 3]), "image/png"), null);
  assert.equal(B.bodyText(new Uint8Array([1, 2, 3]), "application/octet-stream"), null);
  assert.equal(B.bodyText(new Uint8Array(200).map((_, i) => 0xff - (i % 3)), ""), null);
  assert.equal(B.bodyText(null, "text/plain"), "");
});

// ---------- matchreplace.js ----------

const baseReq = () => ({
  url: "https://app.test/api/users/1001/orders?u=1001",
  headers: [{ name: "Cookie", value: "s=2" }, { name: "X-Tenant-Id", value: "1" }],
  bodyText: '{"owner":1001,"csrf":"aaa"}',
});

test("url rule (literal, all occurrences)", () => {
  const out = applyRules([{ id: "r1", enabled: true, target: "url", find: "1001", replace: "1003", regex: false }], baseReq());
  assert.equal(out.url, "https://app.test/api/users/1003/orders?u=1003");
  assert.deepEqual(out.applied, ["r1"]);
});

test("regex rule with $1 groups", () => {
  const out = applyRules([{ id: "r1", enabled: true, target: "url", find: "/users/(\\d+)/", replace: "/users/$1-copy/", regex: true }], baseReq());
  assert.equal(out.url, "https://app.test/api/users/1001-copy/orders?u=1001");
});

test("header rules: replace in value, add, overwrite; case-insensitive name", () => {
  const out = applyRules([
    { id: "a", enabled: true, target: "header", headerName: "x-tenant-id", find: "1", replace: "2", regex: false },
    { id: "b", enabled: true, target: "header", headerName: "X-New", find: "", replace: "yes", regex: false },
    { id: "c", enabled: true, target: "header", headerName: "Cookie", find: "", replace: "s=9", regex: false },
    { id: "d", enabled: true, target: "header", headerName: "X-Missing", find: "zzz", replace: "q", regex: false },
  ], baseReq());
  assert.deepEqual(out.headers, [{ name: "Cookie", value: "s=9" }, { name: "X-Tenant-Id", value: "2" }, { name: "X-New", value: "yes" }]);
  assert.deepEqual(out.applied, ["a", "b", "c"]);
});

test("body rule; skipped with a note for binary/multipart", () => {
  const rule = { id: "b", enabled: true, target: "body", find: '"csrf":"[^"]*"', replace: '"csrf":"mine"', regex: true };
  const out = applyRules([rule], baseReq());
  assert.equal(out.bodyText, '{"owner":1001,"csrf":"mine"}');
  assert.equal(out.bodyChanged, true);
  const skipped = applyRules([rule], { ...baseReq(), bodyText: null });
  assert.equal(skipped.bodyChanged, false);
  assert.match(skipped.notes[0], /skipped/);
});

test("disabled rules ignored; order matters; input not mutated", () => {
  const req = baseReq();
  const out = applyRules([
    { id: "x", enabled: false, target: "url", find: "1001", replace: "9999", regex: false },
    { id: "1", enabled: true, target: "url", find: "1001", replace: "A", regex: false },
    { id: "2", enabled: true, target: "url", find: "A", replace: "B", regex: false },
  ], req);
  assert.equal(out.url, "https://app.test/api/users/B/orders?u=B");
  assert.equal(req.url, "https://app.test/api/users/1001/orders?u=1001");
  assert.equal(req.headers[0].value, "s=2");
});

test("url rule that changes the origin is refused", () => {
  const out = applyRules([{ id: "evil", enabled: true, target: "url", find: "app.test", replace: "other.test", regex: false }], baseReq());
  assert.equal(out.error, "match-replace-changed-origin");
  const port = applyRules([{ id: "p", enabled: true, target: "url", find: "app.test/", replace: "app.test:8443/", regex: false }], baseReq());
  assert.equal(port.error, "match-replace-changed-origin");
});

test("no-op rules are not reported as applied", () => {
  const out = applyRules([{ id: "n", enabled: true, target: "url", find: "zzz", replace: "y", regex: false }], baseReq());
  assert.deepEqual(out.applied, []);
});
