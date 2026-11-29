/*
 * Crosscheck history: saved sessions of results.
 * Pure helpers (row serialization, redaction, naming, pruning) plus two storage
 * backends with the same interface: IndexedDB in Firefox and an in-memory one
 * for the Node unit tests.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.CrosscheckHistory = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const SCHEMA = 1;
  const DB_NAME = "crosscheck-history";
  const DB_VERSION = 1;
  // Stored in place of a session header's value when secrets are not kept.
  const REDACTED = "[not saved in history]";
  const INTERRUPTED = "not finished before the session was saved";
  const MAX_NAME = 120;
  const MAX_HOSTS = 10;
  const DAY_MS = 24 * 60 * 60 * 1000;

  const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
  const textLength = (t) => (typeof t === "string" ? t.length : 0);

  function newSessionId() {
    return "s" + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
  }

  // ---------- rows ----------

  // Request headers whose values are sessions: the configured session headers,
  // every header a pasted user sets, and the proxy credentials.
  function secretHeaderNames(settings) {
    const names = new Set(["cookie", "authorization", "proxy-authorization"]);
    for (const name of settings.sessionHeaderNames || []) names.add(String(name).toLowerCase());
    for (const identity of settings.identities || []) {
      for (const header of identity.headers || []) names.add(String(header.name).toLowerCase());
    }
    return names;
  }

  // names plus every header name any column of this row marked as its user's
  // session (even a user removed since); they count for every part of the row.
  function rowSecretNames(names, result) {
    const out = new Set(names);
    for (const cell of Object.values((result && result.cells) || {})) {
      if (cell && Array.isArray(cell.secretHeaders)) for (const n of cell.secretHeaders) out.add(String(n).toLowerCase());
    }
    return out;
  }

  function redactHeaders(headers, names) {
    return headers.map((h) => ({ name: h.name, value: h.value && names.has(String(h.name).toLowerCase()) ? REDACTED : h.value }));
  }

  const SET_COOKIE = new Set(["set-cookie", "set-cookie2"]);

  function serializePart(part, names, redact) {
    if (!isObj(part)) return part;
    const out = { ...part };
    if (redact) {
      const own = Array.isArray(part.secretHeaders) && part.secretHeaders.length ? new Set([...names, ...part.secretHeaders]) : names;
      if (Array.isArray(out.requestHeaders)) out.requestHeaders = redactHeaders(out.requestHeaders, own);
      if (Array.isArray(out.headers)) out.headers = redactHeaders(out.headers, SET_COOKIE);
    }
    return out;
  }

  /*
   * result: a background result. opts: { names: Set of lowercase header names, redact: bool }.
   * Returns a plain object safe to structured-clone into the database.
   */
  function serializeRow(result, opts) {
    // Header names any column marked as a session (even a user removed since) count for every part.
    const names = rowSecretNames(opts.names, result);
    const cells = {};
    for (const [id, cell] of Object.entries(result.cells || {})) cells[id] = serializePart(cell, names, opts.redact);
    return {
      schema: SCHEMA,
      id: result.id,
      seq: result.seq,
      time: result.time,
      method: result.method,
      url: result.url,
      host: result.host,
      path: result.path,
      endpoint: result.endpoint,
      type: result.type,
      verdict: result.verdict,
      skipReason: result.skipReason || null,
      note: result.note || "",
      source: result.source || "browse",
      dedupeKey: result.dedupeKey || null,
      incognito: !!result.incognito,
      user1: serializePart(result.user1, names, opts.redact),
      cells,
      requestBody: result._requestBody || null,
    };
  }

  function seqOf(row) {
    if (Number.isInteger(row.seq) && row.seq > 0) return row.seq;
    const n = Number(String(row.id).replace(/^r/, ""));
    return Number.isInteger(n) && n > 0 ? n : 0;
  }

  // Header lists are always arrays, whatever was stored.
  function withHeaderLists(part) {
    const out = { ...part };
    for (const key of ["requestHeaders", "headers"]) {
      out[key] = Array.isArray(part[key]) ? part[key].filter((h) => isObj(h) && typeof h.name === "string").map((h) => ({ name: h.name, value: String(h.value == null ? "" : h.value) })) : [];
    }
    return out;
  }

  // Turns a stored row back into a background result, or null if it is unusable.
  // Replays that were still running when the row was saved become skipped.
  function restoreRow(row) {
    if (!isObj(row) || typeof row.id !== "string" || typeof row.url !== "string" || typeof row.method !== "string") return null;
    if (!isObj(row.user1) || !isObj(row.cells)) return null;
    const cells = {};
    let interrupted = false;
    for (const [id, cell] of Object.entries(row.cells)) {
      if (!isObj(cell)) continue;
      if (cell.pending) {
        cells[id] = { verdict: "skipped", reason: INTERRUPTED };
        interrupted = true;
      } else {
        cells[id] = withHeaderLists(cell);
      }
    }
    return {
      id: row.id,
      seq: seqOf(row),
      time: Number(row.time) || 0,
      method: row.method,
      url: row.url,
      host: typeof row.host === "string" ? row.host : "",
      path: typeof row.path === "string" ? row.path : "/",
      endpoint: typeof row.endpoint === "string" ? row.endpoint : `${row.method} /`,
      type: typeof row.type === "string" ? row.type : "other",
      tabId: -1,
      user1: withHeaderLists(row.user1),
      cells,
      verdict: row.verdict || "skipped",
      skipReason: row.skipReason || null,
      note: typeof row.note === "string" ? row.note : "",
      source: typeof row.source === "string" ? row.source : "browse",
      dedupeKey: typeof row.dedupeKey === "string" ? row.dedupeKey : null,
      incognito: !!row.incognito,
      interrupted,
      _requestBody: isObj(row.requestBody) ? row.requestBody : null,
    };
  }

  // Rough bytes a row takes on disk (text is UTF-16 in memory, so x2 is an upper bound).
  function approxSize(result) {
    let chars = textLength(result.user1 && result.user1.bodyText) + textLength(result.user1 && result.user1.requestBodyText);
    for (const cell of Object.values(result.cells || {})) chars += textLength(cell.bodyText) + textLength(cell.requestBodyText);
    const body = result._requestBody || result.requestBody;
    const bytes = body && body.bytes && body.bytes.byteLength ? body.bytes.byteLength : 0;
    return chars * 2 + bytes + 2048;
  }

  // ---------- sessions ----------

  function summarize(results) {
    const counts = { bypassed: 0, uncertain: 0, enforced: 0, skipped: 0, error: 0 };
    const hostCounts = new Map();
    let rowCount = 0;
    let bytes = 0;
    for (const r of results) {
      rowCount++;
      bytes += approxSize(r);
      hostCounts.set(r.host, (hostCounts.get(r.host) || 0) + 1);
      const pending = Object.values(r.cells || {}).some((c) => c && c.pending);
      if (!pending && counts[r.verdict] !== undefined) counts[r.verdict]++;
    }
    const hosts = [...hostCounts.entries()].filter(([host]) => host).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, MAX_HOSTS).map(([host]) => host);
    return { rowCount, counts, hosts, bytes };
  }

  function autoName(hosts, createdAt) {
    let when;
    try {
      when = new Date(createdAt).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
    } catch (e) {
      when = new Date(createdAt).toISOString();
    }
    const first = hosts && hosts[0] ? hosts[0] : "No host yet";
    return `${first}${hosts && hosts.length > 1 ? ` +${hosts.length - 1}` : ""} · ${when}`;
  }

  function cleanName(name) {
    return String(name == null ? "" : name).replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, MAX_NAME);
  }

  // Which saved sessions to delete: anything past `retentionDays` (0 = never)
  // and the oldest beyond `maxSessions`. `keepId` (the session in use) is never deleted.
  function pickPrune(sessions, { maxSessions, retentionDays, now, keepId }) {
    const sorted = [...sessions].sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
    let kept = sorted.some((s) => s.id === keepId) ? 1 : 0;
    const remove = [];
    for (const s of sorted) {
      if (s.id === keepId) continue;
      const expired = retentionDays > 0 && now - (s.updatedAt || 0) > retentionDays * DAY_MS;
      if (expired || kept >= maxSessions) remove.push(s.id);
      else kept++;
    }
    return remove;
  }

  function isQuotaError(error) {
    return !!error && (error.name === "QuotaExceededError" || /quota|storage.*full/i.test(String(error.message || "")));
  }

  function describeError(error) {
    if (isQuotaError(error)) return "Storage is full, so auto-save stopped. Delete old sessions in History, then click Save now.";
    return `Could not save to History: ${error && error.message ? error.message : String(error)}`;
  }

  // ---------- backends ----------
  // write(ops) applies ops atomically. ops: { type: "putSession", value } |
  // { type: "deleteSession", id } (and its rows) | { type: "putRow", value } |
  // { type: "deleteRow", sessionId, id }.

  function memoryBackend() {
    const sessions = new Map();
    const rows = new Map(); // sessionId -> Map(rowId -> row)
    let failNext = null;
    const copy = (v) => (v === undefined ? v : structuredClone(v));
    return {
      kind: "memory",
      async write(ops) {
        if (failNext) {
          const error = failNext;
          failNext = null;
          throw error;
        }
        const staged = ops.map((op) => (op.value ? { ...op, value: copy(op.value) } : op)); // clone first: all or nothing
        for (const op of staged) {
          if (op.type === "putSession") sessions.set(op.value.id, op.value);
          else if (op.type === "deleteSession") {
            sessions.delete(op.id);
            rows.delete(op.id);
          } else if (op.type === "putRow") {
            if (!rows.has(op.value.sessionId)) rows.set(op.value.sessionId, new Map());
            rows.get(op.value.sessionId).set(op.value.id, op.value);
          } else if (op.type === "deleteRow") {
            if (rows.has(op.sessionId)) rows.get(op.sessionId).delete(op.id);
          }
        }
      },
      async getSession(id) {
        return copy(sessions.get(id));
      },
      async listSessions() {
        return [...sessions.values()].map(copy);
      },
      async getRows(sessionId) {
        return [...(rows.get(sessionId) || new Map()).values()].map(copy);
      },
      async getRow(sessionId, id) {
        return copy((rows.get(sessionId) || new Map()).get(id));
      },
      failNextWrite(error) {
        failNext = error;
      },
    };
  }

  function idbBackend(idb, KeyRange) {
    let dbPromise = null;

    function open() {
      if (dbPromise) return dbPromise;
      dbPromise = new Promise((resolve, reject) => {
        let request;
        try {
          request = idb.open(DB_NAME, DB_VERSION);
        } catch (error) {
          reject(error);
          return;
        }
        request.onupgradeneeded = () => {
          const db = request.result;
          if (!db.objectStoreNames.contains("sessions")) db.createObjectStore("sessions", { keyPath: "id" });
          if (!db.objectStoreNames.contains("rows")) db.createObjectStore("rows", { keyPath: ["sessionId", "id"] });
        };
        request.onsuccess = () => {
          const db = request.result;
          db.onversionchange = () => db.close();
          db.onclose = () => {
            dbPromise = null;
          };
          resolve(db);
        };
        request.onerror = () => reject(request.error || new Error("could not open the history database"));
        request.onblocked = () => reject(new Error("the history database is in use by an older version of Crosscheck"));
      });
      dbPromise.catch(() => {
        dbPromise = null; // let the next call retry
      });
      return dbPromise;
    }

    const rowRange = (sessionId) => KeyRange.bound([sessionId, ""], [sessionId, "￿"]);

    function promised(request) {
      return new Promise((resolve, reject) => {
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
    }

    async function read(storeName, fn) {
      const db = await open();
      return promised(fn(db.transaction(storeName, "readonly").objectStore(storeName)));
    }

    return {
      kind: "indexeddb",
      async write(ops) {
        const db = await open();
        const tx = db.transaction(["sessions", "rows"], "readwrite");
        const done = new Promise((resolve, reject) => {
          tx.oncomplete = () => resolve();
          tx.onabort = () => reject(tx.error || new Error("the save was cancelled"));
        });
        try {
          const sessions = tx.objectStore("sessions");
          const rows = tx.objectStore("rows");
          for (const op of ops) {
            if (op.type === "putSession") sessions.put(op.value);
            else if (op.type === "deleteSession") {
              sessions.delete(op.id);
              rows.delete(rowRange(op.id));
            } else if (op.type === "putRow") rows.put(op.value);
            else if (op.type === "deleteRow") rows.delete([op.sessionId, op.id]);
          }
        } catch (error) {
          // A value that cannot be stored throws synchronously: undo everything.
          try {
            tx.abort();
          } catch (e) {
            /* already finished */
          }
          await done.catch(() => {});
          throw error;
        }
        return done;
      },
      getSession: (id) => read("sessions", (s) => s.get(id)),
      listSessions: () => read("sessions", (s) => s.getAll()),
      getRows: (sessionId) => read("rows", (s) => s.getAll(rowRange(sessionId))),
      getRow: (sessionId, id) => read("rows", (s) => s.get([sessionId, id])),
    };
  }

  // The backend the extension uses. Unit tests replace this before loading background.js.
  function defaultBackend() {
    if (typeof indexedDB === "undefined" || !indexedDB || typeof IDBKeyRange === "undefined") return null;
    return idbBackend(indexedDB, IDBKeyRange);
  }

  return {
    SCHEMA,
    DB_NAME,
    REDACTED,
    INTERRUPTED,
    MAX_NAME,
    newSessionId,
    secretHeaderNames,
    rowSecretNames,
    serializeRow,
    restoreRow,
    approxSize,
    summarize,
    autoName,
    cleanName,
    pickPrune,
    isQuotaError,
    describeError,
    memoryBackend,
    idbBackend,
    defaultBackend,
  };
});
