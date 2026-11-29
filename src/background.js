/* global CrosscheckCore, CrosscheckBody, CrosscheckMatchReplace, CrosscheckDetect, CrosscheckExport, CrosscheckHistory */
"use strict";

const core = CrosscheckCore;
const bodyLib = CrosscheckBody;
const mr = CrosscheckMatchReplace;
const detect = CrosscheckDetect;
const exporter = CrosscheckExport;
const history = CrosscheckHistory;

const OWN_ORIGIN = browser.runtime.getURL("");
const ALL_URLS = { urls: ["<all_urls>"] };
const MAX_QUEUED_ORIGINALS = 500;
// 150 MiB as UTF-16 chars. A `var` so the e2e suite can lower it from an extension page.
var maxBodyChars = (150 * 1024 * 1024) / 2; // eslint-disable-line no-var
const UI_THROTTLE_MS = 250;
const HISTORY_FLUSH_MS = 1000;
const PRUNE_EVERY_MS = 60 * 60 * 1000; // retention also applies in a long-running browser
const BYPASS_COLOR = "#e03131";
// User 1's cache validators: a replay sending them could get an empty 304 instead of the data.
const CONDITIONAL_HEADERS = ["if-none-match", "if-modified-since", "if-match", "if-unmodified-since", "if-range"];
const encoder = new TextEncoder();

// ---------- state ----------

let settings = core.normalizeSettings({});
let compiled = core.compileSettings(settings);
let detection = detect.compileDetection(settings.detection);
let loaded = false;

const pending = new Map(); // requestId -> original being captured
const results = new Map(); // resultId -> result (insertion order = capture order)
const seenKeys = new Set(); // dedupe keys this session
const replaysById = new Map(); // replayId -> replay state
const replaysByRequest = new Map(); // webRequest requestId -> replayId
const lastSessionByHost = new Map(); // sessionKey() -> User 1's last request headers there
let queue = []; // [{ resultId, columnId }]
let running = 0;
let lastStart = 0;
let pumpTimer = null;
let bodyChars = 0;
const counters = { tested: 0, deduped: 0, skipped: 0, queueFull: 0, bodiesDiscarded: 0 };
let resultSeq = 0;
let cellRev = 0;

// History (saved sessions). The workspace is the `results` map; with auto-save
// on, every change is written to the current session about a second later.
let historyBackend = null; // null while unavailable
let historyError = null; // last problem, shown in the results page
let historyBlocked = false; // storage full: auto-save waits for the user
let historyChain = Promise.resolve(); // serializes every history operation
let historyTimer = null;
let currentSession = null; // { id, name, nameAuto, createdAt } once saved or loaded
let sessionColumns = []; // column snapshot of a loaded session, for users removed since
let lastSavedAt = null;
let lastPruneAt = 0;
const dirtyIds = new Set(); // changed since last saved
const removedIds = new Set(); // dropped from the workspace since last saved
const savedIds = new Set(); // rows the current session holds

// ---------- settings ----------

function applySettings(next) {
  const wasEnabled = settings.enabled;
  const before = settings.history;
  settings = next;
  compiled = core.compileSettings(settings);
  detection = detect.compileDetection(settings.detection);
  if (wasEnabled && !settings.enabled) stopQueue("stopped");
  const after = settings.history;
  if (!before.savePrivate && after.savePrivate) for (const r of results.values()) if (r.incognito) dirtyIds.add(r.id);
  if (!before.autoSave && after.autoSave) historyBlocked = false;
  if (before.maxSessions !== after.maxSessions || before.retentionDays !== after.retentionDays) inHistoryQueue(pruneSessions);
  scheduleHistoryFlush();
  refreshBadge();
  pump();
}

async function loadSettings() {
  try {
    const { settings: stored } = await browser.storage.local.get("settings");
    applySettings(core.normalizeSettings(stored));
  } catch (error) {
    console.error("Crosscheck: could not load settings; using defaults.");
  }
  loaded = true;
}

const ready = loadSettings();

async function saveSettings(next) {
  const normalized = core.normalizeSettings(next);
  await browser.storage.local.set({ settings: normalized });
  applySettings(normalized);
  return normalized;
}

browser.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.settings) applySettings(core.normalizeSettings(changes.settings.newValue));
});

// ---------- helpers ----------

function columnsInOrder() {
  const cols = settings.identities.filter((i) => i.enabled).map((i) => i.id);
  if (settings.unauthEnabled) cols.push("unauth");
  return cols;
}

function columnMeta() {
  const cols = settings.identities.map((i) => ({ id: i.id, label: i.label, name: i.name, color: i.color, enabled: i.enabled }));
  if (settings.unauthEnabled) cols.push({ id: "unauth", label: "No session", name: "", color: "#868e96", enabled: true });
  // Users removed since a loaded session was saved keep a read-only column.
  for (const old of sessionColumns) {
    if (!cols.some((c) => c.id === old.id)) cols.push({ ...old, enabled: false, archived: true });
  }
  return cols;
}

function headerValue(headers, name) {
  return core.headerValue(headers, name);
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function textLength(t) {
  return typeof t === "string" ? t.length : 0;
}

function notifyChanged(id) {
  markDirty(id);
  notifyUi(id);
}

function notifyUi(id) {
  changedIds.add(id);
  if (!uiTimer) uiTimer = setTimeout(flushUi, UI_THROTTLE_MS);
}
const changedIds = new Set();
let uiTimer = null;

function flushUi() {
  uiTimer = null;
  const ids = [...changedIds];
  changedIds.clear();
  refreshBadge();
  browser.runtime.sendMessage({ type: "resultsChanged", ids }).catch(() => {});
}

// ---------- capture (User 1's originals) ----------

// User 1's session differs per private window and per container, so the last
// session seen is kept per host and browsing context.
function sessionKey(host, incognito, cookieStoreId) {
  return `${host} ${incognito ? "private" : "normal"} ${cookieStoreId || (incognito ? "firefox-private" : "firefox-default")}`;
}

function startResponseFilter(record) {
  let filter;
  try {
    filter = browser.webRequest.filterResponseData(record.requestId);
  } catch (error) {
    record.bodyUnavailable = true;
    record.bodyDone = true;
    return;
  }
  record.filter = filter;
  const cap = settings.limits.maxBodyBytes;
  filter.ondata = (event) => {
    // Pass every chunk straight through; keep a copy up to the cap.
    filter.write(event.data);
    if (record.kept < cap) {
      const room = cap - record.kept;
      const chunk = event.data.byteLength > room ? event.data.slice(0, room) : event.data;
      record.chunks.push(chunk);
      record.kept += chunk.byteLength;
    }
    record.received += event.data.byteLength;
    if (record.received > cap) record.truncated = true;
  };
  filter.onstop = () => {
    try {
      filter.close();
    } catch (e) {
      /* already closed */
    }
    record.bodyDone = true;
    maybeFinalize(record);
  };
  filter.onerror = () => {
    record.bodyUnavailable = true;
    record.bodyDone = true;
    maybeFinalize(record);
  };
}

function dropPending(requestId) {
  const record = pending.get(requestId);
  if (!record) return;
  pending.delete(requestId);
  if (record.filter && !record.bodyDone) {
    try {
      record.filter.disconnect();
    } catch (e) {
      /* ignore */
    }
  }
}

browser.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (!loaded) return {};
    const verdict = core.checkCandidate(settings, compiled, details, OWN_ORIGIN);
    if (!verdict.ok) return {};
    const record = {
      requestId: details.requestId,
      method: details.method.toUpperCase(),
      url: details.url,
      type: details.type,
      tabId: details.tabId,
      incognito: !!details.incognito,
      cookieStoreId: details.cookieStoreId,
      time: Date.now(),
      start: details.timeStamp,
      requestBody: details.requestBody,
      chunks: [],
      kept: 0,
      received: 0,
      truncated: false,
      bodyDone: false,
      completed: false,
    };
    pending.set(details.requestId, record);
    startResponseFilter(record);
    return {};
  },
  ALL_URLS,
  ["blocking", "requestBody"]
);

browser.webRequest.onSendHeaders.addListener(
  (details) => {
    const record = pending.get(details.requestId);
    if (!record) return;
    const verdict = core.checkRequestHeaders(settings, compiled, details.requestHeaders);
    if (!verdict.ok) {
      dropPending(details.requestId);
      return;
    }
    record.requestHeaders = details.requestHeaders.map((h) => ({ name: h.name, value: h.value || "" }));
    const contentType = headerValue(record.requestHeaders, "content-type");
    const rebuilt = bodyLib.rebuildBody(record.requestBody, contentType, settings.limits.maxReplayBodyBytes);
    record.requestBody = null;
    if (!rebuilt.ok) {
      record.skipReason = rebuilt.reason;
    } else if (rebuilt.missing && Number(headerValue(record.requestHeaders, "content-length") || 0) > 0) {
      record.skipReason = "body-unavailable";
    } else {
      record.body = rebuilt;
    }
    try {
      lastSessionByHost.set(sessionKey(new URL(record.url).host, record.incognito, record.cookieStoreId), record.requestHeaders);
    } catch (e) {
      /* ignore */
    }
  },
  ALL_URLS,
  ["requestHeaders"]
);

// ---------- replay header rewrite and response capture ----------

browser.webRequest.onBeforeSendHeaders.addListener(
  (details) => {
    const tag = details.requestHeaders.find((h) => h.name.toLowerCase() === core.REPLAY_TAG);
    if (!tag) return {};
    const replay = replaysById.get(tag.value);
    if (!replay) return {};
    replaysByRequest.set(details.requestId, tag.value);
    // Replace the whole header list with exactly what this replay should send.
    // Host and Content-Length come from Firefox's own computation for this request.
    const own = (name) => details.requestHeaders.find((h) => h.name.toLowerCase() === name);
    const headers = replay.headers.filter((h) => !["host", "content-length", core.REPLAY_TAG].includes(h.name.toLowerCase()));
    const host = own("host");
    const length = own("content-length");
    if (host) headers.unshift({ name: "Host", value: host.value });
    if (length) headers.push({ name: "Content-Length", value: length.value });
    if (settings.limits.keepReplayTag) headers.push({ name: "X-Crosscheck-Replay", value: tag.value });
    replay.sentHeaders = headers.filter((h) => h.name.toLowerCase() !== "content-length");
    return { requestHeaders: headers };
  },
  ALL_URLS,
  ["blocking", "requestHeaders"]
);

browser.webRequest.onHeadersReceived.addListener(
  (details) => {
    const replayId = replaysByRequest.get(details.requestId);
    if (replayId) {
      const replay = replaysById.get(replayId);
      const headers = details.responseHeaders.map((h) => ({ name: h.name, value: h.value || "" }));
      if (replay) {
        replay.status = details.statusCode;
        replay.responseHeaders = headers.filter((h) => !/^set-cookie2?$/i.test(h.name));
        replay.location = headerValue(headers, "location");
      }
      // Never let a replay change the browser's cookie jar.
      return { responseHeaders: details.responseHeaders.filter((h) => !/^set-cookie2?$/i.test(h.name)) };
    }
    const record = pending.get(details.requestId);
    if (record) {
      record.status = details.statusCode;
      record.responseHeaders = details.responseHeaders.map((h) => ({ name: h.name, value: h.value || "" }));
      if (!core.checkResponseHeaders(compiled, record.responseHeaders).ok) dropPending(details.requestId);
    }
    return {};
  },
  ALL_URLS,
  ["blocking", "responseHeaders"]
);

browser.webRequest.onCompleted.addListener((details) => {
  replaysByRequest.delete(details.requestId);
  const record = pending.get(details.requestId);
  if (!record) return;
  record.completed = true;
  record.ms = Math.round(details.timeStamp - record.start);
  if (!record.filter) record.bodyDone = true;
  maybeFinalize(record);
}, ALL_URLS);

browser.webRequest.onErrorOccurred.addListener((details) => {
  const replayId = replaysByRequest.get(details.requestId);
  if (replayId) {
    const replay = replaysById.get(replayId);
    if (replay) replay.networkError = details.error;
    replaysByRequest.delete(details.requestId);
  }
  if (pending.has(details.requestId)) {
    pending.delete(details.requestId);
  }
}, ALL_URLS);

function maybeFinalize(record) {
  if (!record.completed || !record.bodyDone || record.finalizing) return;
  record.finalizing = true;
  pending.delete(record.requestId);
  finalizeOriginal(record).catch((error) => console.error("Crosscheck: could not record a request.", error.message));
}

async function finalizeOriginal(record) {
  if (!record.requestHeaders) return; // never saw headers (dropped or replay)
  // A 304 has no body to compare against and is never recorded for dedupe, so
  // the next full response for this request is captured instead.
  if (record.status === 304 || (settings.filters.skipFailedOriginals && !(record.status >= 100 && record.status < 400))) {
    counters.skipped++;
    refreshBadge();
    return;
  }
  const contentType = headerValue(record.responseHeaders, "content-type") || "";
  const bytes = bodyLib.concatBytes(record.chunks);
  record.chunks = null;
  const binary = bodyLib.isBinaryType(contentType);
  let text = record.bodyUnavailable ? "" : bodyLib.bodyText(bytes, contentType);
  let hash = null;
  if (binary || text === null) {
    text = null;
    hash = await sha256Hex(bytes);
  }

  const reqBytes = record.body && record.body.bytes ? record.body.bytes : null;
  const reqHash = reqBytes ? await sha256Hex(reqBytes) : "";
  const key = core.dedupeKey(record.method, record.url, reqHash, settings.filters.volatileParams);
  if (settings.limits.dedupe && seenKeys.has(key)) {
    counters.deduped++;
    refreshBadge();
    return;
  }
  if (queuedOriginals() >= MAX_QUEUED_ORIGINALS) {
    counters.queueFull++;
    refreshBadge();
    return;
  }
  seenKeys.add(key);

  const reqContentType = headerValue(record.requestHeaders, "content-type");
  addResult({
    method: record.method,
    url: record.url,
    type: record.type,
    tabId: record.tabId,
    incognito: record.incognito,
    dedupeKey: key,
    time: record.time,
    skipReason: record.skipReason || null,
    user1: {
      status: record.status,
      requestHeaders: record.requestHeaders,
      requestBodyText: reqBytes ? bodyLib.bodyText(reqBytes, reqContentType) : "",
      headers: record.responseHeaders || [],
      bodyText: text,
      bodyLength: record.bodyUnavailable ? 0 : record.received,
      truncated: record.truncated,
      bodyUnavailable: !!record.bodyUnavailable,
      hash,
      ms: record.ms,
    },
    requestBody: record.body || null,
  });
}

function queuedOriginals() {
  return new Set(queue.map((j) => j.resultId)).size;
}

// Adds a captured (or synthesized) original and queues its replays.
function addResult(input) {
  const seq = ++resultSeq;
  const id = `r${seq}`;
  let path = "/";
  let host = "";
  try {
    const u = new URL(input.url);
    path = u.pathname + u.search;
    host = u.host;
  } catch (e) {
    /* keep defaults */
  }
  const result = {
    id,
    seq,
    time: input.time || Date.now(),
    method: input.method,
    url: input.url,
    host,
    path,
    endpoint: core.endpointTemplate(input.method, input.url),
    type: input.type || "other",
    tabId: input.tabId == null ? -1 : input.tabId,
    user1: input.user1,
    cells: {},
    verdict: "skipped",
    skipReason: input.skipReason || null,
    note: "",
    source: input.source || "browse",
    incognito: !!input.incognito,
    dedupeKey: input.dedupeKey || null,
    _requestBody: input.requestBody || null,
  };
  bodyChars += textLength(result.user1.bodyText);
  if (input.cells) {
    // Already-evaluated cells (restoring or injecting results): nothing to replay.
    for (const [columnId, cell] of Object.entries(input.cells)) {
      result.cells[columnId] = cell;
      bodyChars += textLength(cell.bodyText);
    }
  }
  for (const columnId of input.cells ? [] : columnsInOrder()) {
    if (result.skipReason) result.cells[columnId] = { verdict: "skipped", reason: result.skipReason };
    else {
      result.cells[columnId] = { pending: true };
      queue.push({ resultId: id, columnId, explicit: !!input.explicit });
    }
  }
  updateRowVerdict(result);
  results.set(id, result);
  counters.tested++;
  enforceLimits();
  notifyChanged(id);
  pump();
  return id;
}

function enforceLimits() {
  while (results.size > settings.limits.maxResults) {
    const [oldestId, oldest] = results.entries().next().value;
    removeResult(oldestId, oldest);
  }
  trimBodies();
}

function trimBodies() {
  if (bodyChars > maxBodyChars) {
    for (const result of results.values()) {
      if (bodyChars <= maxBodyChars * 0.9) break;
      // Memory only: the saved copy keeps its bodies, so this is not a change to save.
      if (discardBodies(result)) notifyUi(result.id);
    }
  }
}

function discardBodies(result) {
  let freed = 0;
  const strip = (part) => {
    if (part && typeof part.bodyText === "string" && part.bodyText) {
      freed += part.bodyText.length;
      part.bodyText = "";
      part.bodyDiscarded = true;
    }
  };
  strip(result.user1);
  for (const cell of Object.values(result.cells)) strip(cell);
  if (freed) {
    bodyChars -= freed;
    counters.bodiesDiscarded++;
  }
  return freed > 0;
}

function removeResult(id, result) {
  bodyChars -= textLength(result.user1 && result.user1.bodyText);
  for (const cell of Object.values(result.cells)) bodyChars -= textLength(cell.bodyText);
  results.delete(id);
  queue = queue.filter((j) => j.resultId !== id);
  markRemoved(id);
}

// ---------- replay queue ----------

function stopQueue(reason) {
  for (const job of queue) {
    const result = results.get(job.resultId);
    if (result && result.cells[job.columnId] && result.cells[job.columnId].pending) {
      result.cells[job.columnId] = { verdict: "skipped", reason };
      updateRowVerdict(result);
      notifyChanged(result.id);
    }
  }
  queue = [];
}

// Jobs marked `explicit` (Replay again, right-click) run even while paused or off.
function nextJobIndex() {
  const all = settings.enabled && !settings.paused;
  return queue.findIndex((job) => all || job.explicit);
}

function pump() {
  if (pumpTimer) return;
  while (running < settings.limits.concurrency && nextJobIndex() >= 0) {
    const wait = lastStart + settings.limits.intervalMs - Date.now();
    if (wait > 0) {
      pumpTimer = setTimeout(() => {
        pumpTimer = null;
        pump();
      }, wait);
      return;
    }
    const [job] = queue.splice(nextJobIndex(), 1);
    lastStart = Date.now();
    running++;
    runJob(job).finally(() => {
      running--;
      pump();
    });
  }
}

async function runJob(job) {
  const result = results.get(job.resultId);
  if (!result) return;
  let cell;
  try {
    cell = await performReplay(result, job.columnId, null);
  } catch (error) {
    console.error("Crosscheck: replay failed unexpectedly.", error && error.message);
    cell = { error: "internal error", verdict: "error", reason: "internal error" };
  }
  // The row may have been dropped, or the workspace replaced by a loaded session.
  if (results.get(job.resultId) !== result) return;
  storeCell(result, job.columnId, cell);
}

function storeCell(result, columnId, cell) {
  const previous = result.cells[columnId];
  if (previous) bodyChars -= textLength(previous.bodyText);
  bodyChars += textLength(cell.bodyText);
  cell.rev = ++cellRev;
  result.cells[columnId] = cell;
  updateRowVerdict(result);
  enforceLimits();
  notifyChanged(result.id);
}

function updateRowVerdict(result) {
  result.verdict = detect.rowVerdict(Object.values(result.cells));
}

function originalFacts(result) {
  return {
    url: result.url,
    status: result.user1.status,
    bodyText: result.user1.bodyText,
    bodyLength: result.user1.bodyLength,
    hash: result.user1.hash,
    requestHeaders: result.user1.requestHeaders,
    requestBodyText: result.user1.requestBodyText,
  };
}

function evaluate(result, columnId, cell) {
  return { ...cell, ...detect.evaluateCell(detection, originalFacts(result), cell, columnId) };
}

// Builds the exact request one column sends. Returns { url, method, headers, bytes, bodyText, applied, notes, lowConfidence } or { skip }.
function buildReplayRequest(result, columnId, identityOverride) {
  const identity = columnId === "unauth" ? null : identityOverride || settings.identities.find((i) => i.id === columnId);
  if (columnId !== "unauth" && !identity) return { skip: "user removed" };
  const strip = new Set([...compiled.sessionNames, "proxy-authorization", "content-length", core.REPLAY_TAG, ...CONDITIONAL_HEADERS]);
  // Values left out of a saved session are dropped, never sent as the placeholder.
  const user1Headers = result.user1.requestHeaders.filter((h) => h.value !== history.REDACTED);
  let headers = user1Headers.filter((h) => !strip.has(h.name.toLowerCase()));
  const body = result._requestBody;
  if (body && body.contentType) {
    headers = headers.filter((h) => h.name.toLowerCase() !== "content-type");
    headers.push({ name: "Content-Type", value: body.contentType });
  }
  if (identity) {
    let cookie = identity.cookie;
    if (identity.cookieMode === "merge") {
      const merged = new Map();
      const pairs = (value) => String(value || "").split(";").map((p) => p.trim()).filter(Boolean);
      for (const p of pairs(headerValue(user1Headers, "cookie"))) merged.set(p.split("=")[0], p);
      for (const p of pairs(identity.cookie)) merged.set(p.split("=")[0], p);
      cookie = [...merged.values()].join("; ");
    }
    if (cookie) headers.push({ name: "Cookie", value: cookie });
    for (const h of identity.headers) {
      headers = headers.filter((x) => x.name.toLowerCase() !== h.name.toLowerCase());
      if (h.value) headers.push({ name: h.name, value: h.value });
    }
  }
  let bytes = body && body.bytes ? body.bytes : null;
  const isText = !!bytes && !(body && body.rebuilt);
  const reqText = bytes ? bodyLib.bodyText(bytes, headerValue(headers, "content-type")) : "";
  let url = result.url;
  let applied = [];
  let notes = body && body.note ? [body.note] : [];
  if (identity && identity.matchReplace.length) {
    const out = mr.applyRules(identity.matchReplace, { url, headers, bodyText: isText ? reqText : bytes ? null : "" });
    if (out.error) return { skip: out.error };
    url = out.url;
    headers = out.headers;
    applied = out.applied;
    notes = notes.concat(out.notes);
    if (out.bodyChanged) bytes = encoder.encode(out.bodyText);
  }
  return {
    url,
    method: result.method,
    headers,
    bytes,
    bodyText: bytes ? bodyLib.bodyText(bytes, headerValue(headers, "content-type")) : "",
    applied,
    notes,
    lowConfidence: !!(body && body.lowConfidence),
    // Header names whose values are this user's session: kept with the cell so
    // History redacts them even after the user is removed from Settings.
    secretHeaders: identity
      ? [...new Set(["cookie", ...identity.headers.map((h) => h.name.toLowerCase()),
        ...identity.matchReplace.filter((r) => r.target === "header").map((r) => r.headerName.toLowerCase())])]
      : [],
  };
}

async function readCapped(response, cap) {
  if (!response.body) return { bytes: new Uint8Array(0), total: 0, truncated: false };
  const reader = response.body.getReader();
  const chunks = [];
  let kept = 0;
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (kept < cap) {
      const piece = value.byteLength > cap - kept ? value.slice(0, cap - kept) : value;
      chunks.push(piece);
      kept += piece.byteLength;
    }
  }
  return { bytes: bodyLib.concatBytes(chunks.map((c) => c.buffer.slice(c.byteOffset, c.byteOffset + c.byteLength))), total, truncated: total > cap };
}

// Sends one replay and returns the evaluated cell (does not store it).
async function performReplay(result, columnId, identityOverride) {
  const request = buildReplayRequest(result, columnId, identityOverride);
  if (request.skip) return evaluate(result, columnId, { skipped: request.skip });

  const replayId = Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("");
  const replay = { headers: request.headers, status: null, responseHeaders: [], location: null };
  replaysById.set(replayId, replay);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), settings.limits.timeoutMs);
  const started = Date.now();
  const base = {
    requestMethod: request.method,
    requestUrl: request.url,
    requestBodyText: request.bodyText,
    matchReplaceApplied: request.applied,
    notes: request.notes,
    lowConfidence: request.lowConfidence,
    secretHeaders: request.secretHeaders,
  };
  try {
    const sendBody = request.bytes && !["GET", "HEAD"].includes(request.method);
    const response = await fetch(request.url, {
      method: request.method,
      headers: { [core.REPLAY_TAG]: replayId },
      body: sendBody ? request.bytes : undefined,
      credentials: "omit",
      cache: "no-store",
      redirect: "manual",
      referrerPolicy: "no-referrer",
      signal: controller.signal,
    });
    let bytes = new Uint8Array(0);
    let total = 0;
    let truncated = false;
    if (response.type !== "opaqueredirect") {
      ({ bytes, total, truncated } = await readCapped(response, settings.limits.maxBodyBytes));
    }
    const contentType = headerValue(replay.responseHeaders, "content-type") || "";
    let text = bodyLib.bodyText(bytes, contentType);
    let hash = null;
    if (text === null) hash = await sha256Hex(bytes);
    const cell = {
      ...base,
      status: replay.status != null ? replay.status : response.status,
      headers: replay.responseHeaders,
      location: replay.location,
      bodyText: text,
      bodyLength: total,
      truncated,
      hash,
      ms: Date.now() - started,
      requestHeaders: replay.sentHeaders || request.headers,
    };
    return evaluate(result, columnId, cell);
  } catch (error) {
    const reason = controller.signal.aborted ? "timeout" : `network error${replay.networkError ? `: ${replay.networkError}` : ""}`;
    return evaluate(result, columnId, { ...base, error: reason, ms: Date.now() - started, requestHeaders: request.headers });
  } finally {
    clearTimeout(timer);
    replaysById.delete(replayId);
  }
}

// ---------- actions ----------

function replayAgain(ids, columns) {
  const wanted = columns && columns.length ? columns : columnsInOrder();
  let count = 0;
  for (const id of ids) {
    const result = results.get(id);
    if (!result || result.skipReason) continue;
    for (const columnId of wanted) {
      if (columnId !== "unauth" && !settings.identities.some((i) => i.id === columnId && i.enabled)) continue;
      if (columnId === "unauth" && !settings.unauthEnabled) continue;
      if (queue.some((j) => j.resultId === id && j.columnId === columnId)) continue;
      result.cells[columnId] = { pending: true };
      queue.push({ resultId: id, columnId, explicit: true });
      count++;
    }
    updateRowVerdict(result);
    notifyChanged(id);
  }
  pump();
  return count;
}

function reevaluate() {
  let count = 0;
  for (const result of results.values()) {
    for (const [columnId, cell] of Object.entries(result.cells)) {
      if (cell.pending || cell.error || cell.skipped || cell.status == null || cell.bodyDiscarded || result.user1.bodyDiscarded) continue;
      result.cells[columnId] = evaluate(result, columnId, cell);
      count++;
    }
    updateRowVerdict(result);
    markDirty(result.id);
  }
  flushUiAll();
  return count;
}

function flushUiAll() {
  for (const id of results.keys()) changedIds.add(id);
  flushUi();
}

// Empties the workspace and detaches it from its saved session (which stays in History).
function resetWorkspace() {
  results.clear();
  queue = [];
  seenKeys.clear();
  bodyChars = 0;
  Object.assign(counters, { tested: 0, deduped: 0, skipped: 0, queueFull: 0, bodiesDiscarded: 0 });
  clearTimeout(historyTimer);
  historyTimer = null;
  dirtyIds.clear();
  removedIds.clear();
  savedIds.clear();
  currentSession = null;
  sessionColumns = [];
  lastSavedAt = null;
}

// "Clear" starts a new session: pending changes are saved first.
function clearResults() {
  return inHistoryQueue(async () => {
    await flushHistory(false);
    resetWorkspace();
    flushUiAll();
    browser.runtime.sendMessage({ type: "resultsCleared" }).catch(() => {});
    notifyHistory();
    return true;
  });
}

// ---------- history ----------

// Runs history operations one at a time. Never call this from inside a queued function.
function inHistoryQueue(fn) {
  const run = historyChain.then(fn);
  historyChain = run.catch(() => {});
  return run;
}

async function openHistory() {
  try {
    historyBackend = history.defaultBackend();
    if (!historyBackend) throw new Error("this Firefox profile has no IndexedDB");
    await historyBackend.listSessions(); // opens (or creates) the database
    historyError = null;
  } catch (error) {
    historyBackend = null;
    historyError = `History is unavailable (${error && error.message ? error.message : error}), so results are kept in memory only.`;
  }
}

// Queued history operations await this, so it must never wait on the queue itself.
const historyReady = ready.then(openHistory);
historyReady
  .then(() => inHistoryQueue(pruneSessions))
  .then(() => scheduleHistoryFlush()); // changes made while the database was opening

function notifyHistory() {
  browser.runtime.sendMessage({ type: "historyChanged" }).catch(() => {});
}

function markDirty(id) {
  dirtyIds.add(id);
  scheduleHistoryFlush();
}

function markRemoved(id) {
  dirtyIds.delete(id);
  if (savedIds.has(id)) removedIds.add(id);
  scheduleHistoryFlush();
}

function scheduleHistoryFlush() {
  if (historyTimer || historyBlocked || !historyBackend || !settings.history.autoSave) return;
  historyTimer = setTimeout(() => {
    historyTimer = null;
    inHistoryQueue(() => flushHistory(false));
  }, HISTORY_FLUSH_MS);
}

// Private-window rows are saved only when allowed (or already saved earlier, so they stay current).
function saveable(result) {
  return settings.history.savePrivate || !result.incognito || savedIds.has(result.id);
}

// Rows in the workspace that History does not have (or has an older copy of).
function unsavedCount() {
  let n = 0;
  for (const id of results.keys()) if (!savedIds.has(id) || dirtyIds.has(id)) n++;
  return n;
}

function privateNotSaved() {
  if (settings.history.savePrivate) return 0;
  let n = 0;
  for (const r of results.values()) if (r.incognito && !savedIds.has(r.id)) n++;
  return n;
}

function sessionRecord(session) {
  const summary = history.summarize([...results.values()].filter(saveable));
  if (session.nameAuto) session.name = history.autoName(summary.hosts, session.createdAt);
  return {
    schema: history.SCHEMA,
    id: session.id,
    name: session.name,
    nameAuto: session.nameAuto,
    createdAt: session.createdAt,
    updatedAt: Date.now(),
    rowCount: summary.rowCount,
    counts: summary.counts,
    hosts: summary.hosts,
    bytes: summary.bytes,
    columns: columnMeta().map(({ id, label, name, color }) => ({ id, label, name, color })),
    extensionVersion: browser.runtime.getManifest ? browser.runtime.getManifest().version : "",
  };
}

// Bodies dropped from memory (to stay under the memory cap) stay in History:
// copy them back from the saved row when it is the same cell (same `rev`).
async function keepDiscardedBodies(sessionId, row) {
  const parts = [["user1", row.user1], ...Object.entries(row.cells)];
  if (!parts.some(([, part]) => part && part.bodyDiscarded)) return;
  const old = await historyBackend.getRow(sessionId, row.id);
  if (!old) return;
  for (const [key, part] of parts) {
    if (!part || !part.bodyDiscarded) continue;
    const before = key === "user1" ? old.user1 : old.cells && old.cells[key];
    if (before && !before.bodyDiscarded && typeof before.bodyText === "string" && (key === "user1" || before.rev === part.rev)) {
      part.bodyText = before.bodyText;
      delete part.bodyDiscarded;
    }
  }
}

// Writes what changed since the last save. Auto-save calls this with force=false;
// Save now (and loading or clearing) with force=true or after checking auto-save.
async function flushHistory(force) {
  if (!historyBackend) return false;
  if (!force && (!settings.history.autoSave || historyBlocked)) return false;
  const ids = [...dirtyIds];
  const removed = [...removedIds];
  if (!ids.length && !removed.length) return true;
  const rows = ids.map((id) => results.get(id)).filter((r) => r && saveable(r));
  if (!currentSession && !rows.length) return true; // only private rows so far: nothing to save
  dirtyIds.clear();
  removedIds.clear();
  const created = !currentSession;
  if (created) currentSession = { id: history.newSessionId(), name: "", nameAuto: true, createdAt: Date.now() };
  const session = currentSession;
  const opts = { names: history.secretHeaderNames(settings), redact: !settings.history.keepSecrets };
  try {
    const ops = [];
    for (const r of rows) {
      const row = history.serializeRow(r, opts);
      row.sessionId = session.id;
      await keepDiscardedBodies(session.id, row);
      ops.push({ type: "putRow", value: row });
    }
    for (const id of removed) if (!results.has(id)) ops.push({ type: "deleteRow", sessionId: session.id, id });
    ops.push({ type: "putSession", value: sessionRecord(session) });
    await historyBackend.write(ops);
  } catch (error) {
    // Keep everything pending so the next save retries it.
    for (const r of rows) dirtyIds.add(r.id);
    for (const id of removed) removedIds.add(id);
    if (created) currentSession = null; // never stored: the retry creates it again
    if (history.isQuotaError(error)) historyBlocked = true;
    historyError = history.describeError(error);
    console.error("Crosscheck: could not save results to History.", error && error.name);
    notifyHistory();
    return false;
  }
  for (const r of rows) {
    savedIds.add(r.id);
    if (!results.has(r.id)) removedIds.add(r.id); // dropped while it was being saved
  }
  for (const id of removed) savedIds.delete(id);
  if (removedIds.size) scheduleHistoryFlush();
  historyError = null;
  historyBlocked = false;
  lastSavedAt = Date.now();
  if (created || Date.now() - lastPruneAt > PRUNE_EVERY_MS) await pruneSessions();
  notifyHistory();
  return true;
}

async function pruneSessions() {
  if (!historyBackend) return 0;
  lastPruneAt = Date.now();
  try {
    const sessions = await historyBackend.listSessions();
    const remove = history.pickPrune(sessions, {
      maxSessions: settings.history.maxSessions,
      retentionDays: settings.history.retentionDays,
      now: Date.now(),
      keepId: currentSession && currentSession.id,
    });
    if (remove.length) await historyBackend.write(remove.map((id) => ({ type: "deleteSession", id })));
    return remove.length;
  } catch (error) {
    console.error("Crosscheck: could not tidy History.", error && error.name);
    return 0;
  }
}

function markUnsavedDirty() {
  for (const id of results.keys()) if (!savedIds.has(id)) dirtyIds.add(id);
  historyBlocked = false;
}

function saveNow() {
  return inHistoryQueue(async () => {
    await historyReady;
    if (!historyBackend) return { ok: false, message: historyError || "History is unavailable." };
    if (!results.size && !currentSession) return { ok: false, message: "Nothing to save yet." };
    markUnsavedDirty();
    const ok = await flushHistory(true);
    if (!ok) return { ok: false, message: historyError || "Could not save." };
    const skipped = privateNotSaved();
    return { ok: true, sessionId: currentSession && currentSession.id, privateNotSaved: skipped };
  });
}

function sanitizeColumns(list) {
  return (Array.isArray(list) ? list : [])
    .filter((c) => c && typeof c.id === "string" && c.id.length <= 100)
    .slice(0, 20)
    .map((c) => ({
      id: c.id,
      label: typeof c.label === "string" ? c.label.slice(0, 80) : c.id,
      name: typeof c.name === "string" ? c.name.slice(0, 80) : "",
      color: typeof c.color === "string" && /^#[0-9a-f]{6}$/i.test(c.color) ? c.color : "#868e96",
    }));
}

// Replaces the workspace with a saved session; new captures then add to it.
// discardUnsaved: how many unsaved results the user agreed to lose (true = any).
// saveFirst: save what can be saved, then load, in one step.
function loadSession(id, discardUnsaved, saveFirst) {
  return inHistoryQueue(async () => {
    await historyReady;
    if (!historyBackend) return { ok: false, message: historyError || "History is unavailable." };
    await flushHistory(false);
    const allowed = discardUnsaved === true ? Infinity : Math.max(0, Number(discardUnsaved) || 0);
    if (!saveFirst && unsavedCount() > allowed) return { ok: false, needsConfirm: true, unsaved: unsavedCount() };
    const session = await historyBackend.getSession(id);
    if (!session) return { ok: false, message: "That session no longer exists." };
    const rows = (await historyBackend.getRows(id)).map(history.restoreRow).filter(Boolean);
    rows.sort((a, b) => a.seq - b.seq || a.time - b.time);
    if (saveFirst) {
      markUnsavedDirty();
      if (!(await flushHistory(true))) return { ok: false, message: historyError || "Could not save." };
    }
    // Results can arrive while the session is read: check again right before replacing.
    const unsaved = unsavedCount();
    if (unsaved > (saveFirst ? privateNotSaved() : allowed)) return { ok: false, needsConfirm: true, unsaved };
    resetWorkspace();
    let interrupted = 0;
    for (const r of rows) {
      if (r.interrupted) interrupted++;
      delete r.interrupted;
      r.verdict = detect.rowVerdict(Object.values(r.cells));
      results.set(r.id, r);
      savedIds.add(r.id);
      if (r.dedupeKey) seenKeys.add(r.dedupeKey);
      bodyChars += textLength(r.user1.bodyText);
      for (const cell of Object.values(r.cells)) {
        bodyChars += textLength(cell.bodyText);
        if (Number.isInteger(cell.rev)) cellRev = Math.max(cellRev, cell.rev);
      }
      resultSeq = Math.max(resultSeq, r.seq);
    }
    counters.tested = results.size;
    currentSession = { id: session.id, name: history.cleanName(session.name) || "Session", nameAuto: !!session.nameAuto, createdAt: Number(session.createdAt) || Date.now() };
    sessionColumns = sanitizeColumns(session.columns);
    lastSavedAt = Number(session.updatedAt) || null;
    trimBodies(); // memory only: History keeps the bodies; rows are never dropped on load
    refreshBadge();
    browser.runtime.sendMessage({ type: "workspaceChanged" }).catch(() => {});
    notifyHistory();
    return {
      ok: true,
      rows: results.size,
      skippedRows: (session.rowCount || 0) > rows.length ? session.rowCount - rows.length : 0,
      interrupted,
      overCap: results.size > settings.limits.maxResults,
    };
  });
}

function renameSession(id, name) {
  return inHistoryQueue(async () => {
    await historyReady;
    if (!historyBackend) return { ok: false, message: historyError || "History is unavailable." };
    const session = await historyBackend.getSession(id);
    if (!session) return { ok: false, message: "That session no longer exists." };
    const clean = history.cleanName(name);
    session.nameAuto = !clean;
    session.name = clean || history.autoName(session.hosts || [], session.createdAt);
    await historyBackend.write([{ type: "putSession", value: session }]);
    if (currentSession && currentSession.id === id) {
      currentSession.name = session.name;
      currentSession.nameAuto = session.nameAuto;
    }
    notifyHistory();
    return { ok: true, name: session.name };
  });
}

function deleteSessions(ids) {
  return inHistoryQueue(() => deleteSessionsNow(ids));
}

async function deleteSessionsNow(ids) {
  await historyReady;
  if (!historyBackend) return { ok: false, message: historyError || "History is unavailable." };
  const current = currentSession && currentSession.id;
  const remove = ids.filter((id) => typeof id === "string" && id !== current);
  if (ids.includes(current)) return { ok: false, message: "That is the session you are working in. Clear results first (it starts a new session), then delete it." };
  if (remove.length) await historyBackend.write(remove.map((id) => ({ type: "deleteSession", id })));
  historyBlocked = false;
  if (historyError && historyError.startsWith("Storage is full")) historyError = null;
  scheduleHistoryFlush();
  notifyHistory();
  return { ok: true, deleted: remove.length };
}

function deleteOtherSessions() {
  return inHistoryQueue(async () => {
    await historyReady;
    if (!historyBackend) return { ok: false, message: historyError || "History is unavailable." };
    const sessions = await historyBackend.listSessions();
    const current = currentSession && currentSession.id;
    return deleteSessionsNow(sessions.map((s) => s.id).filter((id) => id !== current));
  });
}

function historyStatus() {
  return {
    available: !!historyBackend,
    error: historyError,
    blocked: historyBlocked,
    autoSave: settings.history.autoSave,
    currentSessionId: currentSession ? currentSession.id : null,
    currentName: currentSession ? currentSession.name : null,
    lastSavedAt,
    unsaved: unsavedCount(),
    privateNotSaved: privateNotSaved(),
  };
}

async function listHistory() {
  await historyReady;
  let sessions = [];
  if (historyBackend) {
    try {
      sessions = await historyBackend.listSessions();
    } catch (error) {
      historyError = `Could not read History: ${error && error.message ? error.message : error}`;
    }
  }
  let usage = null;
  try {
    if (typeof navigator !== "undefined" && navigator.storage && navigator.storage.estimate) {
      const estimate = await navigator.storage.estimate();
      usage = { used: estimate.usage, quota: estimate.quota };
    }
  } catch (e) {
    usage = null;
  }
  sessions.sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  return {
    ...historyStatus(),
    usage,
    sessions: sessions.map((s) => ({
      id: s.id,
      name: history.cleanName(s.name) || "Session",
      nameAuto: !!s.nameAuto,
      createdAt: s.createdAt,
      updatedAt: s.updatedAt,
      rowCount: s.rowCount || 0,
      counts: s.counts || {},
      hosts: s.hosts || [],
      bytes: s.bytes || 0,
      columns: (s.columns || []).length,
    })),
  };
}

// Public shape of a result: no internal fields; bodies optional.
function publicResult(result, withBodies) {
  const cells = {};
  for (const [id, cell] of Object.entries(result.cells)) {
    cells[id] = withBodies ? { ...cell } : summaryCell(cell);
  }
  // Columns added after this row was captured have nothing yet.
  for (const id of columnsInOrder()) {
    if (!cells[id]) cells[id] = withBodies ? { verdict: "skipped", reason: "not replayed yet" } : summaryCell({ verdict: "skipped", reason: "not replayed yet" });
  }
  return {
    id: result.id,
    time: result.time,
    method: result.method,
    url: result.url,
    host: result.host,
    path: result.path,
    endpoint: result.endpoint,
    type: result.type,
    verdict: result.verdict,
    skipReason: result.skipReason,
    note: result.note,
    source: result.source,
    incognito: !!result.incognito,
    user1: withBodies ? { ...result.user1 } : { status: result.user1.status, bodyLength: result.user1.bodyLength, ms: result.user1.ms },
    cells,
  };
}

function summaryCell(cell) {
  return {
    pending: !!cell.pending,
    status: cell.status,
    bodyLength: cell.bodyLength,
    similarity: cell.similarity,
    lengthRatio: cell.lengthRatio,
    verdict: cell.verdict,
    reason: cell.reason,
    lowConfidence: !!cell.lowConfidence,
    location: cell.location || null,
    applied: (cell.matchReplaceApplied || []).length,
    ms: cell.ms,
  };
}

// Every configured column, including disabled users (their earlier results stay visible).
function exportColumns() {
  return columnMeta();
}

function exportResults({ format, ids, includeSecrets }) {
  const list = (ids ? ids.map((id) => results.get(id)).filter(Boolean) : [...results.values()]).map((r) => publicResult(r, true));
  if (format === "csv") return exporter.toCsv(list, exportColumns());
  return exporter.toHtml(list, exportColumns(), {
    includeSecrets: !!includeSecrets,
    // Same names History redacts; toHtml adds each cell's secretHeaders.
    sessionNames: [...history.secretHeaderNames(settings)],
    title: `Crosscheck report${list[0] ? " — " + list[0].host : ""}`,
  });
}

async function testIdentity(identity, resultId) {
  const normalized = core.normalizeIdentity(identity, 0);
  if (!normalized) return { ok: false, message: "That user isn't valid yet." };
  const result = resultId ? results.get(resultId) : [...results.values()].reverse().find((r) => !r.skipReason && r.method === "GET");
  if (!result) return { ok: false, message: "Browse the app first: there is no captured request to test with." };
  const cell = await performReplay(result, normalized.id, normalized);
  if (cell.error) return { ok: false, message: cell.error, url: result.url };
  return { ok: true, url: result.url, status: cell.status, bodyLength: cell.bodyLength, similarity: cell.similarity, verdict: cell.verdict, user1Status: result.user1.status };
}

// Right-click replay: fetch the URL as User 1 (baseline), then as every column.
// tab: the right-clicked tab; its private window and container pick User 1's session.
async function replayUrl(url, tab) {
  const incognito = !!(tab && tab.incognito);
  if (!settings.enabled) return { ok: false, message: "Crosscheck is off." };
  if (!core.inScope(compiled, url)) return { ok: false, message: "That address is out of scope." };
  let host;
  try {
    host = new URL(url).host;
  } catch (e) {
    return { ok: false, message: "Not a web address." };
  }
  const user1Headers = lastSessionByHost.get(sessionKey(host, incognito, tab && tab.cookieStoreId));
  if (!user1Headers) return { ok: false, message: "Browse this site first so Crosscheck knows User 1's session." };
  const replayId = Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("");
  const headers = user1Headers.filter((h) => !["content-length", "content-type", core.REPLAY_TAG, ...CONDITIONAL_HEADERS].includes(h.name.toLowerCase()));
  const replay = { headers, status: null, responseHeaders: [], location: null };
  replaysById.set(replayId, replay);
  const started = Date.now();
  try {
    const response = await fetch(url, { headers: { [core.REPLAY_TAG]: replayId }, credentials: "omit", cache: "no-store", redirect: "manual", referrerPolicy: "no-referrer" });
    const read = response.type === "opaqueredirect" ? { bytes: new Uint8Array(0), total: 0, truncated: false } : await readCapped(response, settings.limits.maxBodyBytes);
    const contentType = headerValue(replay.responseHeaders, "content-type") || "";
    let text = bodyLib.bodyText(read.bytes, contentType);
    const hash = text === null ? await sha256Hex(read.bytes) : null;
    const id = addResult({
      method: "GET",
      url,
      type: "main_frame",
      source: "right-click",
      incognito: !!incognito,
      user1: {
        status: replay.status != null ? replay.status : response.status,
        requestHeaders: replay.sentHeaders || headers,
        requestBodyText: "",
        headers: replay.responseHeaders,
        bodyText: text,
        bodyLength: read.total,
        truncated: read.truncated,
        hash,
        ms: Date.now() - started,
      },
      requestBody: null,
      explicit: true,
    });
    return { ok: true, id };
  } catch (error) {
    return { ok: false, message: "Could not load that address as User 1." };
  } finally {
    replaysById.delete(replayId);
  }
}

async function openResults(focusId) {
  const url = browser.runtime.getURL("results.html");
  const existing = (await browser.tabs.query({})).find((t) => t.url && t.url.startsWith(url));
  if (existing) {
    await browser.tabs.update(existing.id, { active: true });
    await browser.windows.update(existing.windowId, { focused: true }).catch(() => {});
    if (focusId) browser.runtime.sendMessage({ type: "focusResult", id: focusId }).catch(() => {});
    return existing.id;
  }
  const tab = await browser.tabs.create({ url: focusId ? `${url}#${focusId}` : url });
  return tab.id;
}

// ---------- toolbar ----------

function bypassedApis() {
  let n = 0;
  for (const r of results.values()) if (Object.values(r.cells).some((c) => c.verdict === "bypassed")) n++;
  return n;
}

function refreshBadge() {
  const on = settings.enabled;
  const bypassed = bypassedApis();
  const action = browser.browserAction;
  action.setIcon({ path: on ? "icons/on.svg" : "icons/off.svg" });
  action.setBadgeText({ text: on && bypassed ? String(bypassed > 999 ? "999+" : bypassed) : "" });
  action.setBadgeBackgroundColor({ color: BYPASS_COLOR });
  const users = settings.identities.filter((i) => i.enabled).length;
  action.setTitle({
    title: on
      ? `Crosscheck: ${settings.paused ? "PAUSED" : "ON"} — ${bypassed} bypassed of ${results.size} APIs, ${users} user${users === 1 ? "" : "s"}`
      : "Crosscheck: OFF",
  });
}

// ---------- context menu ----------

const MENU = { page: "crosscheck-replay-page", link: "crosscheck-replay-link", scope: "crosscheck-add-scope" };

function webUrl(url) {
  return typeof url === "string" && /^https?:/i.test(url) ? url : null;
}

async function createMenus() {
  await browser.menus.removeAll();
  browser.menus.create({ id: MENU.page, title: "Replay this page with Crosscheck", contexts: ["page", "frame"] });
  browser.menus.create({ id: MENU.link, title: "Replay this link with Crosscheck", contexts: ["link"] });
  browser.menus.create({ id: MENU.scope, title: "Add this site to Crosscheck scope", contexts: ["page", "link", "frame"] });
}

function menuState(url, tab) {
  if (!url) return { enabled: false, why: "not a web page" };
  if (!settings.enabled) return { enabled: false, why: "Crosscheck is off" };
  if (!core.inScope(compiled, url)) return { enabled: false, why: "out of scope" };
  try {
    if (!lastSessionByHost.has(sessionKey(new URL(url).host, tab && tab.incognito, tab && tab.cookieStoreId))) return { enabled: false, why: "browse this site first" };
  } catch (e) {
    return { enabled: false, why: "not a web page" };
  }
  return { enabled: true };
}

browser.menus.onShown.addListener((info, tab) => {
  const pageUrl = webUrl(info.frameUrl) || webUrl(info.pageUrl);
  const linkUrl = webUrl(info.linkUrl);
  const page = menuState(pageUrl, tab);
  const link = menuState(linkUrl, tab);
  browser.menus.update(MENU.page, { enabled: page.enabled, title: page.enabled ? "Replay this page with Crosscheck" : `Replay this page with Crosscheck (${page.why})` });
  browser.menus.update(MENU.link, { enabled: link.enabled, title: link.enabled ? "Replay this link with Crosscheck" : `Replay this link with Crosscheck (${link.why})` });
  browser.menus.update(MENU.scope, { enabled: !!(linkUrl || pageUrl) });
  browser.menus.refresh();
});

async function handleMenuClick(info, tab) {
  const pageUrl = webUrl(info.frameUrl) || webUrl(info.pageUrl);
  const linkUrl = webUrl(info.linkUrl);
  if (info.menuItemId === MENU.scope) {
    const url = linkUrl || pageUrl;
    if (!url) return { ok: false };
    const host = new URL(url).hostname;
    await saveSettings({ ...settings, scope: { ...settings.scope, include: [...settings.scope.include, host] } });
    return { ok: true, host };
  }
  const url = info.menuItemId === MENU.link ? linkUrl : pageUrl;
  if (!url) return { ok: false, message: "Not a web address." };
  const outcome = await replayUrl(url, tab);
  if (outcome.ok) await openResults(outcome.id);
  return outcome;
}

browser.menus.onClicked.addListener((info, tab) => {
  handleMenuClick(info, tab);
});

// ---------- messages ----------

async function listContainers() {
  try {
    const identities = await browser.contextualIdentities.query({});
    return identities.map(({ cookieStoreId, name, color }) => ({ cookieStoreId, name, color }));
  } catch (error) {
    return null;
  }
}

async function getState() {
  await ready;
  const statusCounts = { bypassed: 0, uncertain: 0, enforced: 0, skipped: 0, error: 0 };
  for (const r of results.values()) if (statusCounts[r.verdict] !== undefined && !Object.values(r.cells).some((c) => c.pending)) statusCounts[r.verdict]++;
  return {
    settings,
    columns: columnMeta(),
    counters: {
      apis: results.size,
      bypassed: statusCounts.bypassed,
      uncertain: statusCounts.uncertain,
      enforced: statusCounts.enforced,
      error: statusCounts.error,
      skippedRows: statusCounts.skipped,
      failedOriginals: counters.skipped,
      deduped: counters.deduped,
      queueFull: counters.queueFull,
      queue: queue.length,
      running,
      bypassedApis: bypassedApis(),
    },
    multiplier: columnsInOrder().length,
    privateAllowed: await browser.extension.isAllowedIncognitoAccess(),
    containers: await listContainers(),
    queueFull: counters.queueFull > 0,
    bodiesDiscarded: counters.bodiesDiscarded > 0,
    history: historyStatus(),
  };
}

browser.runtime.onMessage.addListener((message, sender) => {
  if (sender.id !== browser.runtime.id || !message || typeof message !== "object") return undefined;
  switch (message.type) {
    case "getState":
      return getState();
    case "updateSettings":
      return ready.then(() => saveSettings({ ...settings, ...message.patch }));
    case "replaceSettings":
      return ready.then(() => saveSettings(message.settings));
    case "toggle":
      return ready.then(() => {
        if (!settings.enabled && !settings.consentAccepted) throw new Error("Accept the authorization notice first.");
        return saveSettings({ ...settings, enabled: !settings.enabled, paused: false });
      });
    case "pause":
      return ready.then(() => saveSettings({ ...settings, paused: true }));
    case "resume":
      return ready.then(() => saveSettings({ ...settings, paused: false }));
    case "listResults":
      return Promise.resolve([...results.values()].map((r) => publicResult(r, false)));
    case "getResults":
      return Promise.resolve((message.ids || []).map((id) => results.get(id)).filter(Boolean).map((r) => publicResult(r, false)));
    case "getResult": {
      const r = results.get(message.id);
      return Promise.resolve(r ? publicResult(r, true) : null);
    }
    case "clearResults":
      return clearResults();
    case "historyList":
      return listHistory();
    case "historySave":
      return saveNow();
    case "historyLoad":
      return loadSession(String(message.id || ""), message.discardUnsaved === true ? true : Number(message.discardUnsaved) || 0, !!message.saveFirst);
    case "historyRename":
      return renameSession(String(message.id || ""), message.name);
    case "historyDelete":
      return deleteSessions(Array.isArray(message.ids) ? message.ids : [message.id]);
    case "historyDeleteOthers":
      return deleteOtherSessions();
    case "replayAgain":
      return Promise.resolve(replayAgain(message.ids || [], message.columns));
    case "reevaluate":
      return Promise.resolve(reevaluate());
    case "setNote": {
      const r = results.get(message.id);
      if (r) {
        r.note = String(message.note || "").slice(0, 2000);
        notifyChanged(r.id);
      }
      return Promise.resolve(!!r);
    }
    case "exportResults":
      return Promise.resolve(exportResults(message));
    case "testIdentity":
      return ready.then(() => testIdentity(message.identity, message.resultId));
    case "openResults":
      return openResults(message.focusId);
    default:
      return undefined;
  }
});

createMenus();
refreshBadge();
