"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { diffLines, collapse } = require("../../src/lib/diff.js");
const X = require("../../src/lib/export.js");
const { buildCurl, shellQuote } = require("../../src/lib/curl.js");

// ---------- diff ----------

const types = (r) => r.ops.map((o) => o.type[0]).join("");

test("diff: identical, all added, all removed", () => {
  assert.equal(types(diffLines("a\nb", "a\nb")), "ee");
  assert.deepEqual(diffLines("", "x\ny"), { ops: [{ type: "insert", text: "x" }, { type: "insert", text: "y" }], added: 2, removed: 0 });
  assert.equal(types(diffLines("x\ny", "")), "dd");
  assert.deepEqual(diffLines("", ""), { ops: [], added: 0, removed: 0 });
});

test("diff: interleaved changes reconstruct both sides", () => {
  const a = "one\ntwo\nthree\nfour\nfive\nsix";
  const b = "zero\none\nTWO\nthree\nfive\nsix\nseven";
  const r = diffLines(a, b);
  const left = r.ops.filter((o) => o.type !== "insert").map((o) => o.text).join("\n");
  const right = r.ops.filter((o) => o.type !== "delete").map((o) => o.text).join("\n");
  assert.equal(left, a);
  assert.equal(right, b);
  assert.equal(r.added, 3);
  assert.equal(r.removed, 2);
});

test("diff: random edits always reconstruct (property check)", () => {
  let seed = 7;
  const rand = (n) => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
  for (let round = 0; round < 200; round++) {
    const a = Array.from({ length: rand(30) }, () => "l" + rand(8));
    const b = a.filter(() => rand(4) !== 0);
    for (let i = 0; i < rand(6); i++) b.splice(rand(b.length + 1), 0, "n" + rand(8));
    const r = diffLines(a.join("\n"), b.join("\n"));
    assert.equal(r.ops.filter((o) => o.type !== "insert").map((o) => o.text).join("\n"), a.join("\n"));
    assert.equal(r.ops.filter((o) => o.type !== "delete").map((o) => o.text).join("\n"), b.join("\n"));
  }
});

test("diff: size cap", () => {
  const big = Array.from({ length: 5001 }, (_, i) => `l${i}`).join("\n");
  assert.deepEqual(diffLines(big, "x"), { tooLarge: true, linesA: 5001, linesB: 1 });
});

test("diff: completely different large inputs fall back without hanging", () => {
  const a = Array.from({ length: 4000 }, (_, i) => `a${i}`).join("\n");
  const b = Array.from({ length: 4000 }, (_, i) => `b${i}`).join("\n");
  const start = Date.now();
  const r = diffLines(a, b);
  assert.equal(r.added, 4000);
  assert.equal(r.removed, 4000);
  assert.ok(Date.now() - start < 3000);
});

test("collapse: differences only", () => {
  const lines = Array.from({ length: 20 }, (_, i) => `l${i}`);
  const changed = [...lines];
  changed[10] = "CHANGED";
  const out = collapse(diffLines(lines.join("\n"), changed.join("\n")).ops, 2);
  assert.deepEqual(out.map((o) => (o.type === "skip" ? `skip${o.count}` : o.type[0])), ["skip8", "e", "e", "d", "i", "e", "e", "skip7"]);
  assert.deepEqual(collapse([{ type: "equal", text: "a" }], 3), [{ type: "equal", text: "a" }]);
});

// ---------- exports ----------

const columns = [{ id: "u2", label: "User 2", name: "Manager" }, { id: "u3", label: "User 3", name: "Alice" }, { id: "unauth", label: "No session" }];
const result = (extra = {}) => ({
  id: "r1", time: Date.UTC(2026, 0, 2), method: "GET", url: "http://app.test/api/orders/1001", path: "/api/orders/1001",
  endpoint: "GET /api/orders/{id}", verdict: "bypassed", note: "",
  user1: { status: 200, bodyLength: 50, requestHeaders: [{ name: "Cookie", value: "session=admin-secret-value" }], headers: [], bodyText: "{}" },
  cells: {
    u2: { status: 200, bodyLength: 50, similarity: 0.99, verdict: "bypassed", reason: "same response as User 1", requestHeaders: [{ name: "Cookie", value: "session=manager-secret-value" }], headers: [], bodyText: "{}" },
    u3: { status: 403, bodyLength: 9, similarity: 0, verdict: "enforced", reason: "401/403", headers: [], bodyText: "Forbidden" },
    unauth: { status: 302, location: "/login", verdict: "enforced", reason: "redirect to login", headers: [], bodyText: "" },
  },
  ...extra,
});

function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (ch === '"') quoted = false; else cell += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ",") { row.push(cell); cell = ""; } else if (ch === "\r" && text[i + 1] === "\n") { row.push(cell); rows.push(row); row = []; cell = ""; i++; } else cell += ch;
  }
  return rows;
}

test("CSV layout with 0, 1 and several identities", () => {
  const none = parseCsv(X.toCsv([result()], [{ id: "unauth", label: "No session" }]));
  assert.deepEqual(none[0], ["id", "time", "method", "url", "endpoint", "user1_status", "user1_length",
    "no_session_status", "no_session_length", "no_session_similarity", "no_session_verdict", "no_session_reason", "overall_verdict", "note"]);
  const one = parseCsv(X.toCsv([result()], [columns[0]]));
  assert.equal(one[0][7], "user_2_status");
  const many = parseCsv(X.toCsv([result()], columns));
  assert.equal(many[0].length, 7 + 5 * 3 + 2);
  assert.deepEqual(many[1].slice(0, 12), ["r1", "2026-01-02T00:00:00.000Z", "GET", "http://app.test/api/orders/1001", "GET /api/orders/{id}", "200", "50", "200", "50", "0.990", "bypassed", "same response as User 1"]);
  const ten = Array.from({ length: 10 }, (_, i) => ({ id: `u${i}`, label: `User ${i + 2}` }));
  assert.equal(parseCsv(X.toCsv([result()], ten))[0].length, 7 + 50 + 2);
  assert.ok(!X.toCsv([result()], columns).includes("secret"), "CSV never contains header values");
});

test("CSV quoting and formula guard", () => {
  assert.equal(X.csvCell('a,"b"'), '"a,""b"""');
  assert.equal(X.csvCell("line\nbreak"), '"line\nbreak"');
  for (const bad of ["=cmd|'/c calc'!A1", "+1", "-1", "@SUM(1)", "\tx", "\rx"]) assert.ok(X.csvCell(bad).replace(/^"/, "").startsWith("'"), bad);
  assert.equal(X.csvCell(null), "");
  const csv = parseCsv(X.toCsv([result({ url: "http://app.test/?q==cmd", note: "=HYPERLINK(1)" })], columns));
  assert.equal(csv[1][csv[1].length - 1], "'=HYPERLINK(1)");
});

const FUZZ = ["<script>alert(1)</script>", '"><img src=x onerror=alert(1)>', "</textarea>", "'single'", "a & b"];

test("HTML report escapes every field (fuzz) and has no scripts", () => {
  for (const evil of FUZZ) {
    const r = result({ url: `http://app.test/${evil}`, path: `/${evil}`, method: evil, note: evil, endpoint: evil });
    r.cells.u2.bodyText = evil;
    r.cells.u2.reason = evil;
    r.cells.u2.headers = [{ name: evil, value: evil }];
    r.cells.u2.requestHeaders.push({ name: "X-Evil", value: evil });
    r.user1.bodyText = evil;
    const cols = [{ id: "u2", label: evil, name: evil }, { id: "unauth", label: "No session" }];
    const html = X.toHtml([r], cols, { title: evil });
    assert.ok(!html.includes(evil), `unescaped in report: ${evil}`);
    assert.ok(!/<script/i.test(html), "no script tags at all");
    assert.ok(!html.includes("<img"), "no injected tags");
    assert.ok(!html.includes("</textarea>"));
    assert.ok(html.includes(X.escapeHtml(evil)));
  }
});

test("HTML report masks session headers unless secrets are included", () => {
  const masked = X.toHtml([result()], columns, {});
  assert.ok(!masked.includes("manager-secret-value") && !masked.includes("admin-secret-value"));
  assert.ok(masked.includes("••••alue"));
  const open = X.toHtml([result()], columns, { includeSecrets: true });
  assert.ok(open.includes("session=manager-secret-value"));
  const custom = X.toHtml([result({ user1: { status: 200, requestHeaders: [{ name: "X-Api-Key", value: "key-123456789" }], headers: [] } })], columns, { sessionNames: ["X-Api-Key"] });
  assert.ok(!custom.includes("key-123456789"));
});

test("maskHeaders masks session headers on its own (independent of body redaction)", () => {
  const headers = [{ name: "Cookie", value: "s=abcdefgh123" }, { name: "authorization", value: "Bearer z" }, { name: "Accept", value: "*/*" }];
  const masked = X.maskHeaders(headers, ["Cookie", "Authorization"], false);
  assert.deepEqual(masked.map((h) => h.value), ["••••h123", "••••", "*/*"]);
  assert.deepEqual(X.maskHeaders(headers, ["Cookie"], true), headers);
});

test("HTML report has summary, matrix, notes and truncation", () => {
  const r = result({ note: "check this" });
  r.cells.u2.bodyText = "x".repeat(30000);
  const html = X.toHtml([r], columns, { title: "T" });
  assert.match(html, /<h2>Summary<\/h2>/);
  assert.match(html, /<h2>Comparison matrix<\/h2>/);
  assert.match(html, /User 1 \(browser\)/);
  assert.match(html, /User 2 · Manager/);
  assert.match(html, /check this/);
  assert.match(html, /truncated to 20 KB/);
  assert.ok(html.indexOf("User 2 · Manager") < html.indexOf("User 3 · Alice"));
  assert.ok(html.indexOf("User 3 · Alice") < html.indexOf("No session</th>"));
});

test("escapeHtml", () => {
  assert.equal(X.escapeHtml(`<a href="x">'&'</a>`), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");
  assert.equal(X.escapeHtml(null), "");
});

// ---------- curl ----------

const bashParses = (cmd) => execFileSync("bash", ["-n"], { input: cmd });

test("curl: GET with masked secrets; reveal on request", () => {
  const req = { method: "GET", url: "http://app.test/a?b=1", headers: [{ name: "Host", value: "app.test" }, { name: "Cookie", value: "s=1" }, { name: "Accept", value: "*/*" }, { name: "Accept-Encoding", value: "gzip" }] };
  const masked = buildCurl(req);
  assert.equal(masked, "curl -i 'http://app.test/a?b=1' -H 'Cookie: <redacted>' -H 'Accept: */*' --compressed");
  assert.ok(buildCurl(req, { reveal: true }).includes("-H 'Cookie: s=1'"));
  bashParses(masked);
});

test("curl: quoting of quotes, $, backticks, newlines, unicode", () => {
  const nasty = `it's $(rm -rf /) \`x\` "q"\nnew ✓`;
  const cmd = buildCurl({ method: "POST", url: "http://app.test/a'b", headers: [{ name: "X-T", value: nasty }], bodyText: nasty });
  assert.ok(cmd.includes("-X 'POST'"));
  bashParses(cmd);
  // Run through the shell and check the exact bytes survive quoting.
  const echoed = execFileSync("bash", ["-c", `printf '%s' ${shellQuote(nasty)}`]).toString();
  assert.equal(echoed, nasty);
});

test("curl: binary body note, replay tag stripped, custom session names", () => {
  const cmd = buildCurl({ method: "PUT", url: "http://a/", headers: [{ name: "X-Crosscheck-Replay", value: "1" }, { name: "X-Api-Key", value: "k" }], bodyBinary: true }, { sessionNames: ["X-Api-Key"] });
  assert.match(cmd, /^# Binary body/);
  assert.ok(cmd.includes("--data-binary @body.bin"));
  assert.ok(!cmd.includes("X-Crosscheck-Replay"));
  assert.ok(cmd.includes("X-Api-Key: <redacted>"));
  bashParses(cmd);
});

test("HTML report redacts session values wherever they appear (echoed in bodies, URLs, notes)", () => {
  const r = result({ url: "http://app.test/api/echo?leak=manager-secret-value", note: "token was manager-secret-value" });
  r.cells.u2.bodyText = '{"headers":{"Cookie":"session=manager-secret-value"},"auth":"Bearer tok-abcdef123"}';
  r.cells.u2.requestHeaders.push({ name: "Authorization", value: "Bearer tok-abcdef123" });
  const html = X.toHtml([r], columns, {});
  assert.ok(!html.includes("manager-secret-value"), "cookie value leaked");
  assert.ok(!html.includes("tok-abcdef123"), "bearer token leaked");
  assert.ok(!html.includes("admin-secret-value"), "User 1 cookie leaked");
  const secrets = X.collectSecrets([r], ["Cookie", "Authorization"]);
  for (const s of ["session=manager-secret-value", "manager-secret-value", "Bearer tok-abcdef123", "tok-abcdef123", "admin-secret-value"]) assert.ok(secrets.includes(s), s);
  assert.ok(secrets.every((s, i) => i === 0 || secrets[i - 1].length >= s.length), "longest first");
  const open = X.toHtml([r], columns, { includeSecrets: true });
  assert.ok(open.includes("manager-secret-value"));
});

test("HTML report treats every header a column marked as a session as secret (pasted users' and match/replace headers)", () => {
  const r = result({ url: "http://app.test/api/echo?k=sk_live_KEY123456", note: "saw tok_MR_SECRET99" });
  r.user1.requestHeaders.push({ name: "X-Api-Key", value: "u1_KEY_abcdef" }, { name: "Authorization", value: "[not saved in history]" });
  r.cells.u2.requestHeaders.push({ name: "X-Api-Key", value: "sk_live_KEY123456" }, { name: "X-Auth-Token", value: "tok_MR_SECRET99" });
  r.cells.u2.secretHeaders = ["cookie", "x-api-key", "x-auth-token"];
  r.cells.u2.bodyText = '{"echo":"sk_live_KEY123456 tok_MR_SECRET99 u1_KEY_abcdef"}';
  const html = X.toHtml([r], columns, {});
  for (const s of ["sk_live_KEY123456", "tok_MR_SECRET99", "u1_KEY_abcdef", "manager-secret-value"]) assert.ok(!html.includes(s), `${s} leaked`);
  assert.ok(html.includes("Authorization: [not saved in history]"), "History placeholder shown as is");
  assert.deepEqual(X.reportSecretNames([r], ["Cookie"]).sort(), ["cookie", "x-api-key", "x-auth-token"]);
  const open = X.toHtml([r], columns, { includeSecrets: true });
  assert.ok(open.includes("sk_live_KEY123456") && open.includes("tok_MR_SECRET99"));
});

test("curl: names from settings and the row's columns (as the results page passes them) are redacted", () => {
  const history = require("../../src/lib/history.js");
  const settings = { sessionHeaderNames: ["Cookie", "Authorization"], identities: [{ headers: [{ name: "X-Api-Key", value: "k" }] }] };
  // A row from History whose user was removed since: only its cell knows the match/replace header.
  const row = { cells: { u9: { secretHeaders: ["cookie", "x-auth-token"] } } };
  const names = [...history.rowSecretNames(history.secretHeaderNames(settings), row)];
  const req = { method: "GET", url: "http://a/", headers: [{ name: "X-Api-Key", value: "sk_live_1" }, { name: "X-Auth-Token", value: "tok_2" }, { name: "Accept", value: "*/*" }] };
  const cmd = buildCurl(req, { sessionNames: names });
  assert.ok(!cmd.includes("sk_live_1") && !cmd.includes("tok_2"), cmd);
  assert.ok(cmd.includes("X-Api-Key: <redacted>") && cmd.includes("X-Auth-Token: <redacted>") && cmd.includes("Accept: */*"));
});
