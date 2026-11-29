"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const history = require("../../src/lib/history.js");

const enc = (s) => new TextEncoder().encode(s);

function sampleResult(overrides = {}) {
  return {
    id: "r7",
    seq: 7,
    time: 1700000000000,
    method: "POST",
    url: "http://app.test/api/orders?x=1",
    host: "app.test",
    path: "/api/orders?x=1",
    endpoint: "POST /api/orders",
    type: "xmlhttprequest",
    tabId: 4,
    verdict: "bypassed",
    skipReason: null,
    note: "check this",
    source: "browse",
    dedupeKey: "POST http://app.test/api/orders?x=1 abc",
    incognito: false,
    user1: {
      status: 200,
      requestHeaders: [{ name: "Cookie", value: "session=user1-secret" }, { name: "Authorization", value: "Bearer u1" }, { name: "X-Api-Key", value: "k1" }, { name: "Accept", value: "*/*" }],
      requestBodyText: '{"a":1}',
      headers: [{ name: "Content-Type", value: "application/json" }, { name: "Set-Cookie", value: "session=rotated" }],
      bodyText: '{"order":1}',
      bodyLength: 11,
      ms: 12,
    },
    cells: {
      u2: { status: 200, verdict: "bypassed", requestHeaders: [{ name: "Cookie", value: "session=manager" }, { name: "X-Api-Key", value: "k2" }], headers: [{ name: "Content-Type", value: "application/json" }], bodyText: '{"order":1}', rev: 3 },
      unauth: { status: 401, verdict: "enforced", requestHeaders: [{ name: "Accept", value: "*/*" }], headers: [], bodyText: "" },
    },
    _requestBody: { ok: true, bytes: enc('{"a":1}') },
    ...overrides,
  };
}

const SETTINGS = { sessionHeaderNames: ["Cookie", "Authorization", "X-Session"], identities: [{ headers: [{ name: "X-Api-Key", value: "k2" }] }] };

test("secret header names: defaults, configured session headers and every header a pasted user sets", () => {
  const names = history.secretHeaderNames(SETTINGS);
  for (const n of ["cookie", "authorization", "proxy-authorization", "x-session", "x-api-key"]) assert.ok(names.has(n), n);
  assert.ok(!names.has("accept"));
});

test("rowSecretNames adds the header names any column of the row marked as its user's session", () => {
  const names = history.rowSecretNames(history.secretHeaderNames(SETTINGS), { cells: { u9: { secretHeaders: ["Cookie", "X-Auth-Token"] }, unauth: {}, gone: null } });
  for (const n of ["cookie", "authorization", "x-session", "x-api-key", "x-auth-token"]) assert.ok(names.has(n), n);
  assert.ok(!names.has("accept"));
  assert.equal(history.rowSecretNames(["cookie"], null).size, 1);
});

test("serializeRow redacts session values (request) and Set-Cookie (response) without touching the original", () => {
  const result = sampleResult();
  const before = JSON.stringify(result.user1);
  const row = history.serializeRow(result, { names: history.secretHeaderNames(SETTINGS), redact: true });
  const value = (headers, name) => headers.find((h) => h.name === name).value;
  assert.equal(value(row.user1.requestHeaders, "Cookie"), history.REDACTED);
  assert.equal(value(row.user1.requestHeaders, "Authorization"), history.REDACTED);
  assert.equal(value(row.user1.requestHeaders, "X-Api-Key"), history.REDACTED);
  assert.equal(value(row.user1.requestHeaders, "Accept"), "*/*");
  assert.equal(value(row.user1.headers, "Set-Cookie"), history.REDACTED);
  assert.equal(value(row.user1.headers, "Content-Type"), "application/json");
  assert.equal(value(row.cells.u2.requestHeaders, "Cookie"), history.REDACTED);
  assert.equal(value(row.cells.u2.requestHeaders, "X-Api-Key"), history.REDACTED);
  const json = JSON.stringify(row);
  for (const secret of ["user1-secret", "Bearer u1", "session=manager", "session=rotated", '"k1"', '"k2"']) assert.ok(!json.includes(secret), secret);
  assert.equal(JSON.stringify(result.user1), before, "the in-memory result is unchanged");
  // Everything needed to show and replay the row is kept.
  assert.equal(row.user1.bodyText, '{"order":1}');
  assert.equal(row.note, "check this");
  assert.equal(row.dedupeKey, result.dedupeKey);
  assert.equal(row.seq, 7);
  assert.equal(row.cells.u2.rev, 3);
  assert.deepEqual([...row.requestBody.bytes], [...enc('{"a":1}')]);
  assert.equal(row.tabId, undefined, "tab ids mean nothing after a restart");
});

test("serializeRow keeps secrets when asked; empty header values stay empty", () => {
  const result = sampleResult();
  result.user1.requestHeaders.push({ name: "Authorization", value: "" });
  const row = history.serializeRow(result, { names: history.secretHeaderNames(SETTINGS), redact: false });
  assert.equal(row.user1.requestHeaders[0].value, "session=user1-secret");
  assert.equal(row.user1.headers[1].value, "session=rotated");
  const redacted = history.serializeRow(result, { names: history.secretHeaderNames(SETTINGS), redact: true });
  assert.equal(redacted.user1.requestHeaders.at(-1).value, "", "nothing to hide in an empty value");
});

test("restoreRow round-trips a stored row and turns unfinished replays into skipped cells", () => {
  const result = sampleResult();
  result.cells.u3 = { pending: true };
  const stored = structuredClone({ ...history.serializeRow(result, { names: new Set(), redact: false }), sessionId: "s1" });
  const back = history.restoreRow(stored);
  assert.equal(back.id, "r7");
  assert.equal(back.seq, 7);
  assert.equal(back.tabId, -1);
  assert.equal(back.note, "check this");
  assert.equal(back.cells.u2.bodyText, '{"order":1}');
  assert.deepEqual(back.cells.u3, { verdict: "skipped", reason: history.INTERRUPTED });
  assert.equal(back.interrupted, true);
  assert.deepEqual([...back._requestBody.bytes], [...enc('{"a":1}')]);
  assert.equal(history.restoreRow({ ...stored, cells: { u2: stored.cells.u2 } }).interrupted, false);
});

test("restoreRow rejects malformed rows and fills safe defaults", () => {
  for (const bad of [null, "x", {}, { id: 1, url: "u", method: "GET", user1: {}, cells: {} }, { id: "r1", method: "GET", user1: {}, cells: {} },
    { id: "r1", url: "u", method: "GET", cells: {} }, { id: "r1", url: "u", method: "GET", user1: {}, cells: [] }]) {
    assert.equal(history.restoreRow(bad), null, JSON.stringify(bad));
  }
  const minimal = history.restoreRow({ id: "r42", url: "http://a/", method: "GET", user1: {}, cells: { u2: null, u3: { status: 200 } } });
  assert.equal(minimal.seq, 42, "sequence recovered from the id");
  assert.deepEqual(Object.keys(minimal.cells), ["u3"], "non-object cells dropped");
  assert.equal(minimal.note, "");
  assert.equal(minimal.source, "browse");
  assert.equal(minimal._requestBody, null);
  assert.equal(history.restoreRow({ id: "x", url: "http://a/", method: "GET", user1: {}, cells: {} }).seq, 0);
});

test("summarize: verdict counts skip rows still replaying; hosts by frequency; size estimate", () => {
  const rows = [
    sampleResult({ host: "b.test", verdict: "bypassed" }),
    sampleResult({ host: "a.test", verdict: "enforced" }),
    sampleResult({ host: "a.test", verdict: "uncertain", cells: { u2: { pending: true } } }),
    sampleResult({ host: "", verdict: "error", cells: {} }),
  ];
  const s = history.summarize(rows);
  assert.equal(s.rowCount, 4);
  assert.deepEqual(s.counts, { bypassed: 1, uncertain: 0, enforced: 1, skipped: 0, error: 1 });
  assert.deepEqual(s.hosts, ["a.test", "b.test"]);
  assert.ok(s.bytes > 4 * 2048);
  assert.equal(history.approxSize(sampleResult({ user1: {}, cells: {}, _requestBody: null })), 2048);
});

test("names: automatic name shows the main host; custom names are cleaned", () => {
  const name = history.autoName(["app.test", "api.test"], Date.UTC(2026, 10, 13, 9, 30));
  assert.ok(name.startsWith("app.test +1 · "), name);
  assert.ok(history.autoName([], 0).startsWith("No host yet · "));
  assert.equal(history.cleanName("  Sprint\u0007 review\n "), "Sprint  review");
  assert.equal(history.cleanName("x".repeat(500)).length, history.MAX_NAME);
  assert.equal(history.cleanName(null), "");
});

test("pruning: oldest beyond the limit and expired sessions go; the current one never does", () => {
  const day = 24 * 60 * 60 * 1000;
  const now = 100 * day;
  const sessions = [
    { id: "a", updatedAt: now - 1 * day },
    { id: "b", updatedAt: now - 2 * day },
    { id: "c", updatedAt: now - 40 * day },
    { id: "d", updatedAt: now - 50 * day },
  ];
  assert.deepEqual(history.pickPrune(sessions, { maxSessions: 2, retentionDays: 0, now }).sort(), ["c", "d"]);
  assert.deepEqual(history.pickPrune(sessions, { maxSessions: 2, retentionDays: 0, now, keepId: "d" }).sort(), ["b", "c"], "current counts toward the limit");
  assert.deepEqual(history.pickPrune(sessions, { maxSessions: 50, retentionDays: 30, now }).sort(), ["c", "d"]);
  assert.deepEqual(history.pickPrune(sessions, { maxSessions: 50, retentionDays: 30, now, keepId: "d" }), ["c"], "an old current session survives retention");
  assert.deepEqual(history.pickPrune(sessions, { maxSessions: 50, retentionDays: 0, now }), []);
  assert.deepEqual(history.pickPrune(sessions, { maxSessions: 1, retentionDays: 0, now, keepId: "zzz" }).sort(), ["b", "c", "d"], "unknown keepId is ignored");
});

test("quota errors are recognised and explained", () => {
  assert.ok(history.isQuotaError(Object.assign(new Error("x"), { name: "QuotaExceededError" })));
  assert.ok(history.isQuotaError(new Error("The quota has been exceeded.")));
  assert.ok(!history.isQuotaError(new Error("nope")));
  assert.ok(!history.isQuotaError(null));
  assert.match(history.describeError(Object.assign(new Error(), { name: "QuotaExceededError" })), /Storage is full/);
  assert.match(history.describeError(new Error("disk on fire")), /disk on fire/);
});

test("memory backend: atomic writes, rows belong to sessions, copies not references", async () => {
  const db = history.memoryBackend();
  const session = { id: "s1", name: "one", updatedAt: 1 };
  await db.write([{ type: "putSession", value: session }, { type: "putRow", value: { sessionId: "s1", id: "r1", x: 1 } }, { type: "putRow", value: { sessionId: "s1", id: "r2" } }]);
  session.name = "changed";
  assert.equal((await db.getSession("s1")).name, "one");
  assert.equal((await db.getRows("s1")).length, 2);
  assert.equal((await db.getRow("s1", "r1")).x, 1);
  await db.write([{ type: "deleteRow", sessionId: "s1", id: "r2" }, { type: "deleteRow", sessionId: "nope", id: "r1" }]);
  assert.deepEqual((await db.getRows("s1")).map((r) => r.id), ["r1"]);
  await assert.rejects(db.write([{ type: "putSession", value: { id: "s2" } }, { type: "putRow", value: { sessionId: "s2", id: "r1", fn: () => 1 } }]));
  assert.equal(await db.getSession("s2"), undefined, "nothing applied when one value can't be stored");
  db.failNextWrite(new Error("boom"));
  await assert.rejects(db.write([{ type: "putSession", value: { id: "s3" } }]), /boom/);
  await db.write([{ type: "putSession", value: { id: "s3" } }]);
  await db.write([{ type: "deleteSession", id: "s1" }]);
  assert.deepEqual((await db.listSessions()).map((s) => s.id), ["s3"]);
  assert.deepEqual(await db.getRows("s1"), []);
});

test("default backend is unavailable without IndexedDB (Node)", () => {
  assert.equal(history.defaultBackend(), null);
});

// ---------- IndexedDB backend against a small fake IndexedDB ----------
// Models what the backend relies on: async requests, one transaction applying
// its writes at commit (all or nothing), abort(), structured clone on put
// (so uncloneable values throw synchronously), array keys and key ranges.

function cmp(a, b) {
  if (Array.isArray(a) && Array.isArray(b)) {
    for (let i = 0; i < Math.min(a.length, b.length); i++) {
      const c = cmp(a[i], b[i]);
      if (c) return c;
    }
    return a.length - b.length;
  }
  return a < b ? -1 : a > b ? 1 : 0;
}

const FakeKeyRange = {
  bound: (lower, upper) => ({ lower, upper, includes: (k) => cmp(k, lower) >= 0 && cmp(k, upper) <= 0 }),
};

function fakeIndexedDB() {
  const dbs = new Map();
  const later = (fn) => setTimeout(fn, 0);
  const factory = { opens: 0, failOpen: null, blockOpen: false, failCommit: null };
  factory.open = (name, version) => {
    factory.opens++;
    const request = {};
    later(() => {
      if (factory.blockOpen) return request.onblocked && request.onblocked();
      if (factory.failOpen) {
        request.error = factory.failOpen;
        factory.failOpen = null;
        return request.onerror();
      }
      let data = dbs.get(name);
      const upgrade = !data || data.version < version;
      if (!data) dbs.set(name, (data = { version, stores: new Map() }));
      data.version = version;
      const db = {
        objectStoreNames: { contains: (n) => data.stores.has(n) },
        createObjectStore: (n, { keyPath }) => data.stores.set(n, { keyPath, rows: new Map() }),
        close() {
          this.closed = true;
          if (this.onclose) this.onclose();
        },
        transaction(names, mode) {
          if (this.closed) throw new Error("InvalidStateError: database closed");
          const staged = [];
          const tx = { aborted: false, error: null };
          const keyOf = (store, value) => (Array.isArray(store.keyPath) ? store.keyPath.map((k) => value[k]) : value[store.keyPath]);
          const req = (fn) => {
            const r = {};
            later(() => {
              r.result = fn();
              r.onsuccess && r.onsuccess();
            });
            return r;
          };
          tx.objectStore = (n) => {
            const store = data.stores.get(n);
            return {
              put(value) {
                if (mode !== "readwrite") throw new Error("ReadOnlyError");
                const copy = structuredClone(value); // throws DataCloneError like IndexedDB
                staged.push(() => store.rows.set(JSON.stringify(keyOf(store, copy)), { key: keyOf(store, copy), value: copy }));
              },
              delete(keyOrRange) {
                staged.push(() => {
                  for (const [k, row] of store.rows) {
                    const isRange = keyOrRange && !Array.isArray(keyOrRange) && typeof keyOrRange.includes === "function";
                    if (isRange ? keyOrRange.includes(row.key) : cmp(row.key, keyOrRange) === 0) store.rows.delete(k);
                  }
                });
              },
              get: (key) => req(() => {
                const row = store.rows.get(JSON.stringify(key));
                return row ? structuredClone(row.value) : undefined;
              }),
              getAll: (range) => req(() => [...store.rows.values()].filter((r) => !range || range.includes(r.key))
                .sort((a, b) => cmp(a.key, b.key)).map((r) => structuredClone(r.value))),
            };
          };
          tx.abort = () => {
            if (tx.done) throw new Error("InvalidStateError: finished");
            tx.aborted = true;
          };
          later(() => {
            tx.done = true;
            if (tx.aborted) return tx.onabort && tx.onabort();
            if (factory.failCommit) {
              tx.error = factory.failCommit;
              factory.failCommit = null;
              return tx.onabort && tx.onabort();
            }
            for (const apply of staged) apply();
            tx.oncomplete && tx.oncomplete();
          });
          return tx;
        },
      };
      factory.lastDb = db;
      request.result = db;
      if (upgrade && request.onupgradeneeded) request.onupgradeneeded();
      request.onsuccess();
    });
    return request;
  };
  return factory;
}

test("IndexedDB backend: creates its stores, writes atomically, keeps rows per session", async () => {
  const idb = fakeIndexedDB();
  const db = history.idbBackend(idb, FakeKeyRange);
  assert.equal(db.kind, "indexeddb");
  assert.deepEqual(await db.listSessions(), []);
  await db.write([
    { type: "putSession", value: { id: "s1", name: "one" } },
    { type: "putSession", value: { id: "s10", name: "ten" } },
    { type: "putRow", value: { sessionId: "s1", id: "r1", body: new Uint8Array([1, 2]) } },
    { type: "putRow", value: { sessionId: "s1", id: "r2" } },
    { type: "putRow", value: { sessionId: "s10", id: "r1" } },
  ]);
  assert.equal(idb.opens, 1, "one connection is reused");
  assert.equal((await db.getSession("s1")).name, "one");
  assert.deepEqual((await db.getRows("s1")).map((r) => r.id), ["r1", "r2"], "s10's rows are not s1's");
  assert.deepEqual([...(await db.getRow("s1", "r1")).body], [1, 2]);
  assert.equal(await db.getRow("s1", "nope"), undefined);
  await db.write([{ type: "deleteRow", sessionId: "s1", id: "r2" }]);
  assert.deepEqual((await db.getRows("s1")).map((r) => r.id), ["r1"]);
  await db.write([{ type: "deleteSession", id: "s1" }]);
  assert.equal(await db.getSession("s1"), undefined);
  assert.deepEqual(await db.getRows("s1"), []);
  assert.deepEqual((await db.getRows("s10")).map((r) => r.id), ["r1"], "deleting s1 leaves s10 alone");
});

test("IndexedDB backend: a value that can't be stored aborts the whole save", async () => {
  const db = history.idbBackend(fakeIndexedDB(), FakeKeyRange);
  await assert.rejects(db.write([{ type: "putSession", value: { id: "s1" } }, { type: "putRow", value: { sessionId: "s1", id: "r1", fn: () => 1 } }]),
    (error) => error.name === "DataCloneError");
  assert.equal(await db.getSession("s1"), undefined, "nothing written");
});

test("IndexedDB backend: a failed commit (disk full) rejects with the browser's error", async () => {
  const idb = fakeIndexedDB();
  const db = history.idbBackend(idb, FakeKeyRange);
  await db.listSessions();
  idb.failCommit = Object.assign(new Error("full"), { name: "QuotaExceededError" });
  await assert.rejects(db.write([{ type: "putSession", value: { id: "s1" } }]), (error) => history.isQuotaError(error));
  assert.equal(await db.getSession("s1"), undefined);
});

test("IndexedDB backend: open failures are reported and retried; blocked and closed connections recover", async () => {
  const idb = fakeIndexedDB();
  idb.failOpen = new Error("disk unavailable");
  const db = history.idbBackend(idb, FakeKeyRange);
  await assert.rejects(db.listSessions(), /disk unavailable/);
  assert.deepEqual(await db.listSessions(), [], "the next call opens again");
  // Another version of the database wants to upgrade: close, then reopen on the next call.
  idb.lastDb.onversionchange();
  await db.write([{ type: "putSession", value: { id: "s1" } }]);
  assert.equal(idb.opens, 3);
  const blocked = fakeIndexedDB();
  blocked.blockOpen = true;
  await assert.rejects(history.idbBackend(blocked, FakeKeyRange).listSessions(), /in use by an older version/);
  const throwing = { open: () => { throw new Error("SecurityError: no storage in this mode"); } };
  await assert.rejects(history.idbBackend(throwing, FakeKeyRange).listSessions(), /SecurityError/);
});
