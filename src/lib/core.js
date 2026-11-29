/*
 * Crosscheck core: settings, scope patterns, interception filters, endpoint
 * templating and dedupe keys. Pure functions only, shared by the background
 * script, the extension pages and the Node unit tests.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.CrosscheckCore = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const MAX_IDENTITIES = 10;
  const MAX_LIST_ENTRIES = 2000;
  const SAFE_METHODS = ["GET", "HEAD", "OPTIONS"];
  const ALL_METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];
  const REQUEST_TYPES = ["main_frame", "sub_frame", "xmlhttprequest", "other"];
  const NEVER_TYPES = ["speculative", "beacon", "ping", "csp_report", "image", "media", "font", "imageset", "object", "websocket", "stylesheet", "script"];
  const NEVER_SCHEMES = /^(about|moz-extension|data|blob|file|chrome|resource|view-source):/i;
  const REPLAY_TAG = "x-crosscheck-replay";
  // Accessible in light and dark themes; one per identity column.
  const PALETTE = ["#1c7ed6", "#7048e8", "#0c8599", "#c2255c", "#5c940d", "#9c36b5", "#1098ad", "#d6336c", "#3b5bdb", "#e67700"];
  const DEFAULT_PORTS = { "http:": 80, "ws:": 80, "https:": 443, "wss:": 443 };

  const DEFAULT_STATIC_EXTENSIONS = [".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3", ".wav", ".pdf", ".zip"];
  const DEFAULT_LOGIN_REGEX = "(log[-_]?in|sign[-_]?in|auth|sso|session|account/login)";
  const DEFAULT_DENIED_REGEX = "(access denied|forbidden|not authori[sz]ed|unauthori[sz]ed|permission denied|please (log|sign) in|session (expired|invalid))";

  const DEFAULT_SETTINGS = Object.freeze({
    version: 1,
    consentAccepted: false,
    enabled: false,
    paused: false,
    identities: [],
    unauthEnabled: true,
    sessionHeaderNames: ["Cookie", "Authorization"],
    scope: { include: [], exclude: [], windows: "all", containers: [] },
    filters: {
      methods: [...SAFE_METHODS],
      allowUnsafeMethods: false,
      unsafeAllowList: [],
      types: [...REQUEST_TYPES],
      onlyXhr: false,
      staticExtensions: DEFAULT_STATIC_EXTENSIONS,
      urlInclude: [],
      urlExclude: [],
      headerConditions: [],
      requireSession: true,
      skipFailedOriginals: true,
      volatileParams: ["_", "t", "ts", "cb", "nonce", "rand"],
    },
    detection: {
      bypassSimilarity: 0.95,
      bypassLengthRatio: 0.95,
      uncertainSimilarity: 0.6,
      loginRedirectRegex: DEFAULT_LOGIN_REGEX,
      deniedRegex: DEFAULT_DENIED_REGEX,
      normalizeVolatile: true,
      ignoreRegexes: [],
      rules: [],
    },
    limits: {
      concurrency: 2,
      intervalMs: 150,
      timeoutMs: 15000,
      maxBodyBytes: 2097152,
      maxReplayBodyBytes: 1048576,
      maxResults: 1000,
      dedupe: true,
      keepReplayTag: false,
    },
    ui: { grouping: "request", hiddenColumns: [], syncScroll: true },
    history: { autoSave: true, keepSecrets: false, savePrivate: false, maxSessions: 50, retentionDays: 0 },
  });

  // ---------- small helpers ----------

  const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
  const bool = (v, d) => (typeof v === "boolean" ? v : d);
  const str = (v, max, d = "") => (typeof v === "string" ? v.slice(0, max) : d);
  const oneOf = (v, list, d) => (list.includes(v) ? v : d);

  function num(v, min, max, d) {
    const n = Number(v);
    return Number.isFinite(n) && n >= min && n <= max ? n : d;
  }

  function newId(prefix = "id") {
    return prefix + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
  }

  function validPort(port) {
    return Number.isInteger(port) && port >= 1 && port <= 65535;
  }

  function escapeRegex(text) {
    return text.replace(/[.+?^${}()|[\]\\]/g, "\\$&");
  }

  // Returns a RegExp or null. Flags limited to i, m, s.
  function compileRegex(source, flags = "") {
    if (typeof source !== "string" || !source || source.length > 1000) return null;
    try {
      return new RegExp(source, flags.replace(/[^ims]/g, ""));
    } catch (e) {
      return null;
    }
  }

  function ipv4ToInt(text) {
    const parts = String(text).split(".");
    if (parts.length !== 4) return null;
    let value = 0;
    for (const part of parts) {
      if (!/^\d{1,3}$/.test(part) || Number(part) > 255) return null;
      value = value * 256 + Number(part);
    }
    return value >>> 0;
  }

  function normalizeList(value, maxLen = 255) {
    const lines = typeof value === "string" ? value.split(/\r?\n/) : Array.isArray(value) ? value : [];
    const seen = new Set();
    const out = [];
    for (const raw of lines) {
      if (typeof raw !== "string") continue;
      const line = raw.trim().slice(0, maxLen);
      if (!line || seen.has(line)) continue;
      seen.add(line);
      out.push(line);
      if (out.length >= MAX_LIST_ENTRIES) break;
    }
    return out;
  }

  // ---------- URLs and scope patterns (adapted from Detour's core.js) ----------

  function requestTarget(url) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch (e) {
      return null;
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (!host) return null;
    const port = parsed.port ? Number(parsed.port) : DEFAULT_PORTS[parsed.protocol] || null;
    return { host, port };
  }

  function parsePattern(line) {
    const source = String(line == null ? "" : line).trim();
    let text = source.toLowerCase();
    if (!text || text.startsWith("#")) return null;
    text = text.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
    const cidr = text.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
    if (cidr) {
      const base = ipv4ToInt(cidr[1]);
      const bits = Number(cidr[2]);
      if (base === null || bits > 32) return { error: true, source };
      return { kind: "cidr", base, bits, port: null, source };
    }
    text = text.replace(/\/.*$/, "");
    let host = text;
    let port = null;
    const bracketed = text.match(/^\[([0-9a-f:.]+)\](?::(\d+))?$/);
    if (bracketed) {
      host = bracketed[1];
      port = bracketed[2] ? Number(bracketed[2]) : null;
    } else if ((text.match(/:/g) || []).length === 1) {
      const [h, p] = text.split(":");
      if (!/^\d+$/.test(p)) return { error: true, source };
      host = h;
      port = Number(p);
    }
    if (!host || !/^[a-z0-9.*\-_:]+$/.test(host) || (port !== null && !validPort(port))) {
      return { error: true, source };
    }
    const glob = (g) => g.split("*").map(escapeRegex).join(".*");
    const regex = host.startsWith("*.")
      ? new RegExp("^(?:.*\\.)?" + glob(host.slice(2)) + "$")
      : new RegExp("^" + glob(host) + "$");
    return { kind: "host", regex, port, source };
  }

  function compileList(lines) {
    const patterns = [];
    const invalid = [];
    for (const line of lines || []) {
      const pattern = parsePattern(line);
      if (!pattern) continue;
      if (pattern.error) invalid.push(pattern.source);
      else patterns.push(pattern);
    }
    return { patterns, invalid };
  }

  function matchesPattern(pattern, target) {
    if (pattern.port !== null && pattern.port !== target.port) return false;
    if (pattern.kind === "cidr") {
      const ip = ipv4ToInt(target.host);
      if (ip === null) return false;
      const mask = pattern.bits === 0 ? 0 : (0xffffffff << (32 - pattern.bits)) >>> 0;
      return ((ip ^ pattern.base) & mask) >>> 0 === 0;
    }
    return pattern.regex.test(target.host);
  }

  function matchesAny(patterns, target) {
    return patterns.some((pattern) => matchesPattern(pattern, target));
  }

  // "POST /api/search", "PUT /api/drafts/*", "* /api/safe/*" -> { method, regex }.
  function parseAllowEntry(line) {
    const m = String(line || "").trim().match(/^([A-Za-z*]+)\s+(\/\S*)$/);
    if (!m) return null;
    const glob = m[2].split("*").map(escapeRegex).join(".*");
    return { method: m[1].toUpperCase(), regex: new RegExp("^" + glob + "$"), source: line };
  }

  // ---------- settings ----------

  function normalizeHeaderPair(h) {
    if (!isObj(h)) return null;
    const name = str(h.name, 100).trim();
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)) return null;
    return { name, value: str(h.value, 8192).replace(/[\r\n]/g, "") };
  }

  function normalizeMatchReplace(rule) {
    if (!isObj(rule)) return null;
    const target = oneOf(rule.target, ["url", "header", "body"], null);
    if (!target) return null;
    const regex = bool(rule.regex, false);
    const find = str(rule.find, 2000);
    const flags = str(rule.flags, 5).replace(/[^ims]/g, "");
    if (regex && find && !compileRegex(find, flags)) return null;
    const headerName = target === "header" ? str(rule.headerName, 100).trim() : "";
    if (target === "header" && !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(headerName)) return null;
    if (!find && target !== "header") return null;
    return {
      id: typeof rule.id === "string" && /^[\w-]{1,40}$/.test(rule.id) ? rule.id : newId("mr"),
      enabled: bool(rule.enabled, true),
      target,
      headerName,
      find,
      replace: str(rule.replace, 8192),
      regex,
      flags,
    };
  }

  function normalizeIdentity(raw, index) {
    if (!isObj(raw)) return null;
    const id = typeof raw.id === "string" && /^[\w-]{1,40}$/.test(raw.id) && raw.id !== "unauth" && raw.id !== "user1"
      ? raw.id : newId("u");
    const headers = (Array.isArray(raw.headers) ? raw.headers : []).map(normalizeHeaderPair).filter(Boolean).slice(0, 30);
    return {
      id,
      // Auto labels ("User 3") follow the column position; custom labels are kept.
      label: !str(raw.label, 30).trim() || /^User \d+$/.test(str(raw.label, 30).trim()) ? `User ${index + 2}` : str(raw.label, 30).trim(),
      name: str(raw.name, 60).trim(),
      color: /^#[0-9a-f]{6}$/i.test(raw.color) ? raw.color.toLowerCase() : PALETTE[index % PALETTE.length],
      enabled: bool(raw.enabled, true),
      cookie: str(raw.cookie, 8192).replace(/^cookie:\s*/i, "").replace(/[\r\n]/g, "").trim(),
      headers,
      cookieMode: oneOf(raw.cookieMode, ["replace", "merge"], "replace"),
      matchReplace: (Array.isArray(raw.matchReplace) ? raw.matchReplace : []).map(normalizeMatchReplace).filter(Boolean).slice(0, 50),
    };
  }

  const HEADER_OPS = ["exists", "missing", "contains", "regex"];

  function normalizeHeaderCondition(c) {
    if (!isObj(c)) return null;
    const name = str(c.name, 100).trim();
    if (!name) return null;
    const op = oneOf(c.op, HEADER_OPS, "exists");
    const value = str(c.value, 1000);
    if (op === "regex" && !compileRegex(value, "i")) return null;
    return { where: oneOf(c.where, ["request", "response"], "request"), name, op, value };
  }

  const CONDITION_TYPES = ["status", "bodyContains", "bodyRegex", "locationRegex", "headerExists", "headerContains",
    "headerRegex", "lengthLessThan", "lengthGreaterThan", "lengthDiffPercentAbove", "similarityBelow", "similarityAbove"];

  function normalizeCondition(c) {
    if (!isObj(c) || !CONDITION_TYPES.includes(c.type)) return null;
    const out = { type: c.type, not: bool(c.not, false), value: "", name: "" };
    switch (c.type) {
      case "status": {
        const codes = String(c.value || "").split(/[\s,]+/).filter(Boolean).map(Number);
        if (!codes.length || codes.some((n) => !Number.isInteger(n) || n < 100 || n > 599)) return null;
        out.value = codes.join(",");
        break;
      }
      case "bodyContains":
        out.value = str(c.value, 2000);
        if (!out.value) return null;
        break;
      case "bodyRegex":
      case "locationRegex":
        out.value = str(c.value, 1000);
        if (!compileRegex(out.value, "i")) return null;
        break;
      case "headerExists":
      case "headerContains":
      case "headerRegex":
        out.name = str(c.name, 100).trim();
        out.value = str(c.value, 1000);
        if (!out.name) return null;
        if (c.type === "headerRegex" && !compileRegex(out.value, "i")) return null;
        if (c.type === "headerContains" && !out.value) return null;
        break;
      case "lengthLessThan":
      case "lengthGreaterThan":
        out.value = num(c.value, 0, 1e9, null);
        if (out.value === null) return null;
        break;
      case "lengthDiffPercentAbove":
        out.value = num(c.value, 0, 100, null);
        if (out.value === null) return null;
        break;
      case "similarityBelow":
      case "similarityAbove":
        out.value = num(c.value, 0, 1, null);
        if (out.value === null) return null;
        break;
    }
    return out;
  }

  function normalizeRule(r) {
    if (!isObj(r)) return null;
    const conditions = (Array.isArray(r.conditions) ? r.conditions : []).map(normalizeCondition).filter(Boolean).slice(0, 20);
    if (!conditions.length) return null;
    let appliesTo = "all";
    if (Array.isArray(r.appliesTo)) {
      const ids = r.appliesTo.filter((x) => typeof x === "string" && /^[\w-]{1,40}$/.test(x));
      appliesTo = ids.length ? [...new Set(ids)] : "all";
    }
    return {
      id: typeof r.id === "string" && /^[\w-]{1,40}$/.test(r.id) ? r.id : newId("rule"),
      name: str(r.name, 80).trim() || "Unnamed rule",
      enabled: bool(r.enabled, true),
      appliesTo,
      outcome: oneOf(r.outcome, ["enforced", "bypassed"], "enforced"),
      match: oneOf(r.match, ["all", "any"], "all"),
      conditions,
    };
  }

  function normalizeMethods(list) {
    const methods = (Array.isArray(list) ? list : []).map((m) => String(m).toUpperCase()).filter((m) => /^[A-Z]{1,10}$/.test(m));
    return [...new Set(methods)];
  }

  // Turns anything (stored data, an imported file, a partial update) into a
  // complete, valid settings object.
  function normalizeSettings(raw) {
    const src = isObj(raw) ? raw : {};
    const d = DEFAULT_SETTINGS;
    const scope = isObj(src.scope) ? src.scope : {};
    const filters = isObj(src.filters) ? src.filters : {};
    const detection = isObj(src.detection) ? src.detection : {};
    const limits = isObj(src.limits) ? src.limits : {};
    const ui = isObj(src.ui) ? src.ui : {};
    const history = isObj(src.history) ? src.history : {};

    const identities = [];
    const ids = new Set();
    for (const candidate of Array.isArray(src.identities) ? src.identities : []) {
      if (identities.length >= MAX_IDENTITIES) break;
      const identity = normalizeIdentity(candidate, identities.length);
      if (!identity) continue;
      while (ids.has(identity.id)) identity.id = newId("u");
      ids.add(identity.id);
      identities.push(identity);
    }

    const sessionHeaderNames = normalizeList(src.sessionHeaderNames, 100).filter((n) => /^[\w-]+$/.test(n));
    const regexOr = (v, fallback) => (compileRegex(v, "i") ? v : fallback);
    const methods = normalizeMethods(filters.methods);
    const types = (Array.isArray(filters.types) ? filters.types : []).filter((t) => REQUEST_TYPES.includes(t));

    return {
      version: 1,
      consentAccepted: bool(src.consentAccepted, false),
      enabled: bool(src.enabled, false),
      paused: bool(src.paused, false),
      identities,
      unauthEnabled: bool(src.unauthEnabled, d.unauthEnabled),
      sessionHeaderNames: sessionHeaderNames.length ? sessionHeaderNames : [...d.sessionHeaderNames],
      scope: {
        include: normalizeList(scope.include),
        exclude: normalizeList(scope.exclude),
        windows: oneOf(scope.windows, ["all", "normal", "private"], "all"),
        containers: Array.isArray(scope.containers)
          ? [...new Set(scope.containers.filter((c) => typeof c === "string" && c.length <= 100))] : [],
      },
      filters: {
        methods: Array.isArray(filters.methods) ? methods : [...d.filters.methods],
        allowUnsafeMethods: bool(filters.allowUnsafeMethods, false),
        unsafeAllowList: normalizeList(filters.unsafeAllowList).filter((l) => parseAllowEntry(l)),
        types: Array.isArray(filters.types) ? types : [...d.filters.types],
        onlyXhr: bool(filters.onlyXhr, false),
        staticExtensions: Array.isArray(filters.staticExtensions)
          ? normalizeList(filters.staticExtensions, 20).map((e) => (e.startsWith(".") ? e : "." + e).toLowerCase())
          : [...d.filters.staticExtensions],
        urlInclude: normalizeList(filters.urlInclude, 1000).filter((r) => compileRegex(r, "i")),
        urlExclude: normalizeList(filters.urlExclude, 1000).filter((r) => compileRegex(r, "i")),
        headerConditions: (Array.isArray(filters.headerConditions) ? filters.headerConditions : [])
          .map(normalizeHeaderCondition).filter(Boolean).slice(0, 20),
        requireSession: bool(filters.requireSession, true),
        skipFailedOriginals: bool(filters.skipFailedOriginals, true),
        volatileParams: Array.isArray(filters.volatileParams) ? normalizeList(filters.volatileParams, 50) : [...d.filters.volatileParams],
      },
      detection: {
        bypassSimilarity: num(detection.bypassSimilarity, 0, 1, d.detection.bypassSimilarity),
        bypassLengthRatio: num(detection.bypassLengthRatio, 0, 1, d.detection.bypassLengthRatio),
        uncertainSimilarity: num(detection.uncertainSimilarity, 0, 1, d.detection.uncertainSimilarity),
        loginRedirectRegex: regexOr(detection.loginRedirectRegex, DEFAULT_LOGIN_REGEX),
        deniedRegex: regexOr(detection.deniedRegex, DEFAULT_DENIED_REGEX),
        normalizeVolatile: bool(detection.normalizeVolatile, true),
        ignoreRegexes: normalizeList(detection.ignoreRegexes, 1000).filter((r) => compileRegex(r, "i")),
        rules: (Array.isArray(detection.rules) ? detection.rules : []).map(normalizeRule).filter(Boolean).slice(0, 100),
      },
      limits: {
        concurrency: Math.round(num(limits.concurrency, 1, 6, d.limits.concurrency)),
        intervalMs: Math.round(num(limits.intervalMs, 0, 5000, d.limits.intervalMs)),
        timeoutMs: Math.round(num(limits.timeoutMs, 3000, 60000, d.limits.timeoutMs)),
        maxBodyBytes: Math.round(num(limits.maxBodyBytes, 1024, 20971520, d.limits.maxBodyBytes)),
        maxReplayBodyBytes: Math.round(num(limits.maxReplayBodyBytes, 1024, 10485760, d.limits.maxReplayBodyBytes)),
        maxResults: Math.round(num(limits.maxResults, 100, 5000, d.limits.maxResults)),
        dedupe: bool(limits.dedupe, true),
        keepReplayTag: bool(limits.keepReplayTag, false),
      },
      ui: {
        grouping: oneOf(ui.grouping, ["request", "endpoint"], "request"),
        hiddenColumns: Array.isArray(ui.hiddenColumns) ? ui.hiddenColumns.filter((c) => typeof c === "string").slice(0, 20) : [],
        syncScroll: bool(ui.syncScroll, true),
      },
      history: {
        autoSave: bool(history.autoSave, d.history.autoSave),
        keepSecrets: bool(history.keepSecrets, false),
        savePrivate: bool(history.savePrivate, false),
        maxSessions: Math.round(num(history.maxSessions, 1, 500, d.history.maxSessions)),
        retentionDays: Math.round(num(history.retentionDays, 0, 3650, d.history.retentionDays)),
      },
    };
  }

  // Precompiles everything the per-request filters need.
  function compileSettings(settings) {
    return {
      include: compileList(settings.scope.include).patterns,
      exclude: compileList(settings.scope.exclude).patterns,
      urlInclude: settings.filters.urlInclude.map((r) => compileRegex(r, "i")),
      urlExclude: settings.filters.urlExclude.map((r) => compileRegex(r, "i")),
      allowList: settings.filters.unsafeAllowList.map(parseAllowEntry).filter(Boolean),
      sessionNames: settings.sessionHeaderNames.map((n) => n.toLowerCase()),
      headerConditions: settings.filters.headerConditions.map((c) => ({
        ...c, nameLower: c.name.toLowerCase(), regex: c.op === "regex" ? compileRegex(c.value, "i") : null,
      })),
      staticExtensions: settings.filters.staticExtensions,
    };
  }

  // ---------- interception filters ----------

  function isUnsafeMethod(method) {
    return !SAFE_METHODS.includes(String(method).toUpperCase());
  }

  function methodAllowed(settings, compiled, method, path) {
    const m = String(method).toUpperCase();
    if (!isUnsafeMethod(m)) return settings.filters.methods.includes(m);
    if (settings.filters.allowUnsafeMethods && settings.filters.methods.includes(m)) return true;
    return compiled.allowList.some((entry) => (entry.method === "*" || entry.method === m) && entry.regex.test(path));
  }

  function inScope(compiled, url) {
    const target = requestTarget(url);
    if (!target) return false;
    return matchesAny(compiled.include, target) && !matchesAny(compiled.exclude, target);
  }

  function windowAllowed(settings, details) {
    const w = settings.scope.windows;
    if (w === "normal" && details.incognito) return false;
    if (w === "private" && !details.incognito) return false;
    const containers = settings.scope.containers;
    return !containers.length || containers.includes(details.cookieStoreId);
  }

  // Stage 1 (onBeforeRequest). `ownOrigin` is this extension's moz-extension:// origin.
  // Returns { ok: true } or { ok: false, reason }.
  function checkCandidate(settings, compiled, details, ownOrigin) {
    const url = details.url || "";
    if (NEVER_SCHEMES.test(url)) return { ok: false, reason: "scheme" };
    // Replays are background fetches: no tab, this extension as the origin. (A tab the
    // extension opens has a real tabId and is ordinary browsing.)
    const fromSelf = ownOrigin && ((details.originUrl || "").startsWith(ownOrigin) || (details.documentUrl || "").startsWith(ownOrigin));
    if (fromSelf && details.tabId === -1) return { ok: false, reason: "own-request" };
    if (!settings.enabled) return { ok: false, reason: "disabled" };
    if (settings.paused) return { ok: false, reason: "paused" };
    if (!settings.identities.some((i) => i.enabled) && !settings.unauthEnabled) return { ok: false, reason: "nothing-to-test" };
    if (NEVER_TYPES.includes(details.type)) return { ok: false, reason: "type" };
    if (settings.filters.onlyXhr ? details.type !== "xmlhttprequest" : !settings.filters.types.includes(details.type)) {
      return { ok: false, reason: "type" };
    }
    if (!inScope(compiled, url)) return { ok: false, reason: "scope" };
    let parsed;
    try {
      parsed = new URL(url);
    } catch (e) {
      return { ok: false, reason: "scheme" };
    }
    if (!/^https?:$/.test(parsed.protocol)) return { ok: false, reason: "scheme" };
    const path = parsed.pathname.toLowerCase();
    if (compiled.staticExtensions.some((ext) => path.endsWith(ext))) return { ok: false, reason: "static" };
    if (!methodAllowed(settings, compiled, details.method, parsed.pathname)) return { ok: false, reason: "method" };
    if (compiled.urlInclude.length && !compiled.urlInclude.some((r) => r.test(url))) return { ok: false, reason: "url-filter" };
    if (compiled.urlExclude.some((r) => r.test(url))) return { ok: false, reason: "url-filter" };
    if (!windowAllowed(settings, details)) return { ok: false, reason: "window" };
    return { ok: true };
  }

  function headerValue(headers, name) {
    const lower = name.toLowerCase();
    const found = (headers || []).find((h) => h.name.toLowerCase() === lower);
    return found ? String(found.value == null ? "" : found.value) : null;
  }

  function hasSession(headers, sessionNames) {
    return (headers || []).some((h) => sessionNames.includes(h.name.toLowerCase()) && String(h.value || "").trim());
  }

  function headerConditionPasses(cond, headers) {
    const value = headerValue(headers, cond.name);
    switch (cond.op) {
      case "exists": return value !== null;
      case "missing": return value === null;
      case "contains": return value !== null && value.toLowerCase().includes(cond.value.toLowerCase());
      case "regex": return value !== null && !!cond.regex && cond.regex.test(value);
      default: return false;
    }
  }

  // Stage 2 (onSendHeaders): tag check, session presence, request header conditions.
  function checkRequestHeaders(settings, compiled, headers) {
    if (headerValue(headers, REPLAY_TAG) !== null) return { ok: false, reason: "replay" };
    if (settings.filters.requireSession && !hasSession(headers, compiled.sessionNames)) return { ok: false, reason: "no-session" };
    for (const cond of compiled.headerConditions) {
      if (cond.where === "request" && !headerConditionPasses(cond, headers)) return { ok: false, reason: "header-condition" };
    }
    return { ok: true };
  }

  // Stage 3 (onHeadersReceived): response header conditions.
  function checkResponseHeaders(compiled, headers) {
    for (const cond of compiled.headerConditions) {
      if (cond.where === "response" && !headerConditionPasses(cond, headers)) return { ok: false, reason: "header-condition" };
    }
    return { ok: true };
  }

  // ---------- endpoints and dedupe ----------

  const ID_SEGMENT = /^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[0-9a-z_-]{20,})$/i;

  // "GET", "https://x/api/orders/1001?x=1" -> "GET /api/orders/{id}"
  function endpointTemplate(method, url) {
    let path = "/";
    try {
      path = new URL(url).pathname;
    } catch (e) {
      /* keep "/" */
    }
    const templ = path.split("/").map((seg) => {
      if (!seg) return seg;
      if (/^[0-9a-f]{16,}$/i.test(seg)) return "{id}";
      // Other long tokens only count as ids when they contain a digit (avoids "/very-long-article-slug-words").
      if (/^[0-9a-z_-]{20,}$/i.test(seg) && !/\d/.test(seg)) return seg;
      return ID_SEGMENT.test(seg) ? "{id}" : seg;
    }).join("/");
    return `${String(method).toUpperCase()} ${templ}`;
  }

  function normalizedUrl(url, volatileParams) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch (e) {
      return String(url);
    }
    const params = [...parsed.searchParams.entries()]
      .filter(([k]) => !volatileParams.includes(k))
      .sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : 1) : a[0] < b[0] ? -1 : 1));
    const query = new URLSearchParams(params).toString();
    return `${parsed.origin}${parsed.pathname}${query ? "?" + query : ""}`;
  }

  function dedupeKey(method, url, bodyHash, volatileParams) {
    return `${String(method).toUpperCase()} ${normalizedUrl(url, volatileParams)} ${bodyHash || ""}`;
  }

  // ---------- paste helper ----------

  // Accepts a raw "Cookie: ..." line, "Authorization: ..." line, a bare cookie
  // string, or a whole pasted header block. Returns what was recognized.
  function parsePastedSession(text, sessionHeaderNames) {
    const names = (sessionHeaderNames || DEFAULT_SETTINGS.sessionHeaderNames).map((n) => n.toLowerCase());
    const result = { cookie: "", headers: [], recognized: [] };
    const lines = String(text || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    let sawHeader = false;
    for (const line of lines) {
      const m = line.match(/^([!#$%&'*+.^_`|~0-9A-Za-z-]+):\s*(.*)$/);
      if (!m || /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) /.test(line)) continue;
      sawHeader = true;
      const [, name, value] = m;
      const lower = name.toLowerCase();
      if (lower === "cookie") {
        result.cookie = value.trim();
        result.recognized.push("Cookie");
      } else if (names.includes(lower) || lower === "authorization") {
        result.headers.push({ name, value: value.trim() });
        result.recognized.push(name);
      }
    }
    if (!sawHeader && lines.length === 1 && /=/.test(lines[0])) {
      result.cookie = lines[0];
      result.recognized.push("Cookie");
    } else if (!sawHeader && lines.length === 1 && /^(Bearer|Basic|Token)\s+\S+/i.test(lines[0])) {
      result.headers.push({ name: "Authorization", value: lines[0] });
      result.recognized.push("Authorization");
    }
    return result;
  }

  // ---------- settings backup ----------

  const EXPORT_FORMAT = "crosscheck-settings";

  function stripSecrets(settings) {
    const copy = normalizeSettings(settings);
    for (const identity of copy.identities) {
      identity.cookie = "";
      identity.headers = identity.headers.map((h) => ({ name: h.name, value: "" }));
      // Replacement values can hold tokens; the rest of each rule is kept.
      identity.matchReplace = identity.matchReplace.map((r) => ({ ...r, replace: "" }));
    }
    return copy;
  }

  function exportSettings(settings, includeSecrets) {
    const copy = includeSecrets ? normalizeSettings(settings) : stripSecrets(settings);
    copy.enabled = false;
    copy.paused = false;
    return { format: EXPORT_FORMAT, version: 1, exportedAt: new Date().toISOString(), settings: copy };
  }

  // Secrets left out of the file are kept from `current` for the same identity id.
  function importSettings(text, current) {
    let data;
    try {
      data = JSON.parse(text);
    } catch (e) {
      throw new Error("The file is not valid JSON.");
    }
    if (!isObj(data)) throw new Error("The file does not contain settings.");
    if (data.format !== undefined && data.format !== EXPORT_FORMAT) throw new Error("This is not a Crosscheck settings file.");
    const imported = normalizeSettings(data.format === EXPORT_FORMAT ? data.settings : data);
    if (current) {
      for (const identity of imported.identities) {
        const old = current.identities.find((i) => i.id === identity.id);
        if (!old) continue;
        if (!identity.cookie) identity.cookie = old.cookie;
        identity.headers = identity.headers.map((h) => {
          if (h.value) return h;
          const same = old.headers.find((o) => o.name.toLowerCase() === h.name.toLowerCase());
          return same ? { name: h.name, value: same.value } : h;
        });
        // Same rule: same id, else same target, header name and find.
        identity.matchReplace = identity.matchReplace.map((r) => {
          if (r.replace) return r;
          const same = old.matchReplace.find((o) => o.id === r.id)
            || old.matchReplace.find((o) => o.target === r.target && o.headerName.toLowerCase() === r.headerName.toLowerCase() && o.find === r.find);
          return same ? { ...r, replace: same.replace } : r;
        });
      }
    }
    return imported;
  }

  // ---------- display helpers ----------

  function maskSecret(value) {
    const s = String(value || "");
    if (!s) return "";
    return "••••" + (s.length > 8 ? s.slice(-4) : "");
  }

  function formatBytes(n) {
    if (n == null) return "";
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
    return `${(n / 1048576).toFixed(1)} MB`;
  }

  return {
    MAX_IDENTITIES,
    SAFE_METHODS,
    ALL_METHODS,
    REQUEST_TYPES,
    REPLAY_TAG,
    PALETTE,
    CONDITION_TYPES,
    HEADER_OPS,
    DEFAULT_SETTINGS,
    DEFAULT_STATIC_EXTENSIONS,
    newId,
    compileRegex,
    escapeRegex,
    normalizeList,
    requestTarget,
    parsePattern,
    compileList,
    matchesAny,
    parseAllowEntry,
    normalizeIdentity,
    normalizeMatchReplace,
    normalizeHeaderCondition,
    normalizeCondition,
    normalizeRule,
    normalizeSettings,
    compileSettings,
    isUnsafeMethod,
    methodAllowed,
    inScope,
    checkCandidate,
    headerValue,
    hasSession,
    checkRequestHeaders,
    checkResponseHeaders,
    endpointTemplate,
    normalizedUrl,
    dedupeKey,
    parsePastedSession,
    stripSecrets,
    exportSettings,
    importSettings,
    maskSecret,
    formatBytes,
  };
});
