"use strict";

// "Fails when broken" check: applies one mutation at a time to a
// temporary copy of src/, runs the unit tests, and confirms they fail. A
// mutation that leaves the tests green means a critical behaviour is untested.

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");

const MUTATIONS = [
  // Session isolation
  { name: "replays sent with credentials (browser cookies)", file: "src/background.js", find: 'credentials: "omit",\n      cache: "no-store",\n      redirect: "manual",\n      referrerPolicy: "no-referrer",\n      signal', replace: 'credentials: "include",\n      cache: "no-store",\n      redirect: "manual",\n      referrerPolicy: "no-referrer",\n      signal' },
  { name: "Set-Cookie not stripped from replays", file: "src/background.js", find: "return { responseHeaders: details.responseHeaders.filter((h) => !/^set-cookie2?$/i.test(h.name)) };", replace: "return {};" },
  { name: "replay header rewrite skipped", file: "src/background.js", find: "return { requestHeaders: headers };", replace: "return {};" },
  { name: "User 1's session headers not stripped", file: "src/background.js", find: 'const strip = new Set([...compiled.sessionNames, "proxy-authorization", "content-length", core.REPLAY_TAG, ...CONDITIONAL_HEADERS]);', replace: 'const strip = new Set(["content-length", core.REPLAY_TAG, ...CONDITIONAL_HEADERS]);' },
  { name: "User 1's cache validators copied into replays", file: "src/background.js", find: 'const strip = new Set([...compiled.sessionNames, "proxy-authorization", "content-length", core.REPLAY_TAG, ...CONDITIONAL_HEADERS]);', replace: 'const strip = new Set([...compiled.sessionNames, "proxy-authorization", "content-length", core.REPLAY_TAG]);' },
  { name: "304 originals captured (and dedupe the full response)", file: "src/background.js", find: "if (record.status === 304 || (settings.filters.skipFailedOriginals", replace: "if ((settings.filters.skipFailedOriginals" },
  // Loop, scope, methods
  { name: "replay loop guards removed", file: "src/lib/core.js", edits: [
    { find: 'if (fromSelf && details.tabId === -1) return { ok: false, reason: "own-request" };', replace: "" },
    { find: 'if (headerValue(headers, REPLAY_TAG) !== null) return { ok: false, reason: "replay" };', replace: "" },
  ] },
  { name: "empty scope tests everything", file: "src/lib/core.js", find: "return matchesAny(compiled.include, target) && !matchesAny(compiled.exclude, target);", replace: "return (!compiled.include.length || matchesAny(compiled.include, target)) && !matchesAny(compiled.exclude, target);" },
  { name: "unsafe methods replayed by default", file: "src/lib/core.js", find: "if (!isUnsafeMethod(m)) return settings.filters.methods.includes(m);", replace: "if (true) return true;" },
  // Verdict rules
  { name: "rule 1: detector rules ignored", file: "src/lib/detect.js", find: "if (rule) return done(rule.outcome, `rule: ${rule.name}`, { ruleSkipped });", replace: "" },
  { name: "rule 2: 401/403 not enforced", file: "src/lib/detect.js", find: "if (status === 401 || status === 403)", replace: "if (false)" },
  { name: "rule 3: login redirect not enforced", file: "src/lib/detect.js", find: "if (is3xx(status) && location && compiled.loginRe && compiled.loginRe.test(location))", replace: "if (false)" },
  { name: "rule 4: same response not bypassed", file: "src/lib/detect.js", find: "if (sim >= compiled.bypassSimilarity && ratio >= compiled.bypassLengthRatio)", replace: "if (false)" },
  { name: "rule 4: similar response not uncertain", file: "src/lib/detect.js", find: 'if (sim >= compiled.uncertainSimilarity) return done("uncertain", "similar response", { ruleSkipped });', replace: "" },
  { name: "rule 5: denied message ignored", file: "src/lib/detect.js", find: "if (compiled.deniedRe.test(text))", replace: "if (false)" },
  { name: "rule 6: 404 not enforced", file: "src/lib/detect.js", find: "if ((status === 404 || status === 410) && is2xx(original.status))", replace: "if (false)" },
  { name: "rule 7: CSRF-blocked replay reported as enforced", file: "src/lib/detect.js", find: 'return done("uncertain", "anti-CSRF token may have blocked the replay", { ruleSkipped });', replace: 'return done("enforced", "anti-CSRF token may have blocked the replay", { ruleSkipped });' },
  { name: "rule 8: 5xx not uncertain", file: "src/lib/detect.js", find: "if (status >= 500)", replace: "if (false)" },
  { name: "rule 9: different response not enforced", file: "src/lib/detect.js", find: 'return done("enforced", "different response", { lowConfidence: true, ruleSkipped });', replace: 'return done("uncertain", "different response", { lowConfidence: true, ruleSkipped });' },
  { name: "rule 10: fallback not uncertain", file: "src/lib/detect.js", find: 'return done("uncertain", "no rule matched", { ruleSkipped });', replace: 'return done("enforced", "no rule matched", { ruleSkipped });' },
  // Exports
  { name: "CSV formula guard removed", file: "src/lib/export.js", find: "if (/^[=+\\-@\\t\\r]/.test(text)) text = \"'\" + text;", replace: "" },
  { name: "HTML escaping of < removed", file: "src/lib/export.js", find: '.replace(/</g, "&lt;")', replace: "" },
  { name: "session headers not masked in HTML", file: "src/lib/export.js", find: "if (includeSecrets || !names.includes(h.name.toLowerCase()) || h.value === NOT_SAVED) return h;", replace: "return h;" },
  { name: "HTML report ignores headers columns marked as sessions", file: "src/lib/export.js", find: "o.sessionNames = reportSecretNames(results, o.sessionNames);", replace: "" },
  { name: "HTML report export uses only the session header names", file: "src/background.js", find: "sessionNames: [...history.secretHeaderNames(settings)],", replace: "sessionNames: settings.sessionHeaderNames," },
  { name: "echoed secrets not redacted in HTML", file: "src/lib/export.js", find: "o.redact = o.includeSecrets ? (t) => t : redactor(collectSecrets(results, o.sessionNames));", replace: "o.redact = (t) => t;" },
  { name: "curl secrets not redacted", file: "src/lib/curl.js", find: 'const value = !o.reveal && secret.includes(lower) ? "<redacted>" : h.value;', replace: "const value = h.value;" },
  { name: "settings export keeps match/replace values", file: "src/lib/core.js", find: 'identity.matchReplace = identity.matchReplace.map((r) => ({ ...r, replace: "" }));', replace: "" },
  // Limits and match/replace
  { name: "row limit not enforced", file: "src/background.js", find: "while (results.size > settings.limits.maxResults)", replace: "while (false)" },
  { name: "body memory cap not enforced", file: "src/background.js", find: "if (bodyChars > maxBodyChars) {", replace: "if (false) {" },
  { name: "match/replace origin guard removed", file: "src/lib/matchreplace.js", find: "if (originOf(next) !== origin) {", replace: "if (false) {" },
  // History
  { name: "history: session values saved in clear", file: "src/lib/history.js", find: "value: h.value && names.has(String(h.name).toLowerCase()) ? REDACTED : h.value", replace: "value: h.value" },
  { name: "history: pasted users' own headers not treated as secrets", file: "src/lib/history.js", find: "for (const header of identity.headers || []) names.add(String(header.name).toLowerCase());", replace: "" },
  { name: "history: Set-Cookie saved in clear", file: "src/lib/history.js", find: "if (Array.isArray(out.headers)) out.headers = redactHeaders(out.headers, SET_COOKIE);", replace: "" },
  { name: "history: private-window rows saved", file: "src/background.js", find: "return settings.history.savePrivate || !result.incognito || savedIds.has(result.id);", replace: "return true;" },
  { name: "history: auto-save ignores the switch", file: "src/background.js", find: "if (!force && (!settings.history.autoSave || historyBlocked)) return false;", replace: "if (!force && historyBlocked) return false;" },
  { name: "history: stale replies written into a loaded row", file: "src/background.js", find: "if (results.get(job.resultId) !== result) return;", replace: "if (!results.has(job.resultId)) return;" },
  { name: "history: unfinished replays load as pending", file: "src/lib/history.js", find: "if (cell.pending) {", replace: "if (false) {" },
  { name: "history: pruning deletes the session in use", file: "src/lib/history.js", find: "if (s.id === keepId) continue;", replace: "" },
  { name: "history: load skips the unsaved-results check", file: "src/background.js", find: "if (!saveFirst && unsavedCount() > allowed) return { ok: false, needsConfirm: true, unsaved: unsavedCount() };", replace: "" },
  { name: "history: failed writes forget pending rows", file: "src/background.js", find: "for (const r of rows) dirtyIds.add(r.id);\n    for (const id of removed) removedIds.add(id);", replace: "" },
  { name: "history: bodies dropped from memory lost from History", file: "src/background.js", find: "await keepDiscardedBodies(session.id, row);", replace: "" },
  { name: "history: current session can be deleted", file: "src/background.js", find: "if (ids.includes(current)) return", replace: "if (false) return" },
  { name: "history: rows dropped by the limit stay in History", file: "src/background.js", find: "if (savedIds.has(id)) removedIds.add(id);", replace: "" },
  { name: "history: dedupe keys not restored on load", file: "src/background.js", find: "if (r.dedupeKey) seenKeys.add(r.dedupeKey);", replace: "" },
  { name: "history: removed users' header names forgotten", file: "src/lib/history.js", find: "if (cell && Array.isArray(cell.secretHeaders)) for (const n of cell.secretHeaders) out.add(String(n).toLowerCase());", replace: "" },
  { name: "history: placeholder sent in replays", file: "src/background.js", find: "const user1Headers = result.user1.requestHeaders.filter((h) => h.value !== history.REDACTED);", replace: "const user1Headers = result.user1.requestHeaders;" },
  { name: "history: late captures wiped by a load", file: "src/background.js", find: "if (unsaved > (saveFirst ? privateNotSaved() : allowed)) return { ok: false, needsConfirm: true, unsaved };", replace: "" },
  { name: "history: replay crash leaves cells pending", file: "src/background.js", find: "    cell = await performReplay(result, job.columnId, null);\n  } catch (error) {", replace: "    cell = await performReplay(result, job.columnId, null);\n  } finally {}\n  try {} catch (error) {" },
  { name: "history: phantom session after a failed first save", file: "src/background.js", find: "if (created) currentSession = null;", replace: "" },
  { name: "history: startup deadlock", file: "src/background.js", find: "const historyReady = ready.then(openHistory);\nhistoryReady\n  .then(() => inHistoryQueue(pruneSessions))", replace: "const historyReady = ready.then(openHistory).then(() => inHistoryQueue(pruneSessions));\nhistoryReady" },
];

function copyDir(from, to) {
  fs.mkdirSync(to, { recursive: true });
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const a = path.join(from, entry.name);
    const b = path.join(to, entry.name);
    if (entry.isDirectory()) copyDir(a, b);
    else fs.copyFileSync(a, b);
  }
}

let undetected = 0;
const rows = [];
for (const m of MUTATIONS) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "crosscheck-sabotage-"));
  copyDir(path.join(ROOT, "src"), path.join(dir, "src"));
  copyDir(path.join(ROOT, "tests", "unit"), path.join(dir, "tests", "unit"));
  const file = path.join(dir, m.file);
  let source = fs.readFileSync(file, "utf8");
  for (const e of m.edits || [{ find: m.find, replace: m.replace }]) {
    if (!source.includes(e.find)) throw new Error(`Mutation "${m.name}": target text not found in ${m.file}`);
    source = source.replace(e.find, e.replace);
  }
  fs.writeFileSync(file, source);
  const tests = fs.readdirSync(path.join(dir, "tests", "unit")).map((f) => path.join(dir, "tests", "unit", f));
  const run = spawnSync(process.execPath, ["--test", ...tests], { encoding: "utf8" });
  const failing = [...new Set((run.stdout.match(/^✖ (.+?) \(\d/gm) || []).map((l) => l.replace(/^✖ /, "").replace(/ \(\d.*$/, "")))];
  const caught = run.status !== 0;
  if (!caught) undetected++;
  rows.push({ name: m.name, caught, failing });
  fs.rmSync(dir, { recursive: true, force: true });
}

console.log("Mutation check (each critical behaviour broken on purpose; tests must fail):\n");
for (const r of rows) {
  console.log(`  ${r.caught ? "caught " : "MISSED "} ${r.name}`);
  if (r.caught) console.log(`           failing: ${r.failing.slice(0, 3).join(" | ")}${r.failing.length > 3 ? ` (+${r.failing.length - 3} more)` : ""}`);
}
console.log(`\n${rows.length - undetected}/${rows.length} mutations caught.`);
process.exit(undetected ? 1 : 0);
