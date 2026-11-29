/*
 * Crosscheck detection: body normalization, similarity, detector rules and
 * the verdict for each replay cell. Pure; no browser APIs.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.CrosscheckDetect = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const COMPARE_CAP = 256 * 1024;
  const RULE_REGEX_BODY_CAP = 1024 * 1024;
  const SEVERITY = { bypassed: 5, uncertain: 4, error: 3, enforced: 2, skipped: 1 };

  // ---------- normalization (each step separately testable) ----------

  const stripBom = (t) => t.replace(/^﻿/, "");
  const normalizeLineEndings = (t) => t.replace(/\r\n?/g, "\n");
  const collapseWhitespace = (t) => t.replace(/\s+/g, " ").trim();
  const maskIsoTimestamps = (t) =>
    t.replace(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?\b/g, "<ts>");
  const maskEpochs = (t) => t.replace(/\b\d{13}\b|\b1\d{9}\b/g, "<epoch>");
  const maskUuids = (t) => t.replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "<uuid>");
  const maskHexRuns = (t) => t.replace(/\b[0-9a-f]{32,}\b/gi, "<hex>");
  const maskHtmlTokenInputs = (t) =>
    t.replace(/(<input\b[^>]*\bname\s*=\s*["']?[^"'\s>]*(?:csrf|token|nonce)[^"'\s>]*["']?[^>]*\bvalue\s*=\s*)(["'])[^"']*\2/gi, "$1$2<token>$2")
      .replace(/(<input\b[^>]*\bvalue\s*=\s*)(["'])[^"']*\2([^>]*\bname\s*=\s*["']?[^"'\s>]*(?:csrf|token|nonce))/gi, "$1$2<token>$2$3");
  const maskJsonTokenValues = (t) =>
    t.replace(/("[^"]*(?:csrf|token|nonce|timestamp|expires|signature)[^"]*"\s*:\s*)"(?:[^"\\]|\\.)*"/gi, '$1"<token>"');

  function normalizeText(text, options) {
    if (text == null) return "";
    let t = String(text).slice(0, COMPARE_CAP);
    t = normalizeLineEndings(stripBom(t));
    if (!options || options.normalizeVolatile !== false) {
      t = maskJsonTokenValues(t);
      t = maskHtmlTokenInputs(t);
      t = maskUuids(t);
      t = maskHexRuns(t);
      t = maskIsoTimestamps(t);
      t = maskEpochs(t);
    }
    for (const re of (options && options.ignore) || []) {
      t = t.replace(new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g"), "<ignored>");
    }
    return collapseWhitespace(t);
  }

  // ---------- similarity ----------

  function shingles(text) {
    const words = text.split(" ").filter(Boolean);
    const set = new Set();
    if (words.length >= 20) {
      for (let i = 0; i + 5 <= words.length; i++) set.add(words.slice(i, i + 5).join(" "));
      return { set, words: true };
    }
    if (text.length < 5) {
      if (text) set.add(text);
      return { set, words: false };
    }
    for (let i = 0; i + 5 <= text.length; i++) set.add(text.slice(i, i + 5));
    return { set, words: false };
  }

  function charGrams(text) {
    const set = new Set();
    if (text.length < 5) {
      if (text) set.add(text);
      return set;
    }
    for (let i = 0; i + 5 <= text.length; i++) set.add(text.slice(i, i + 5));
    return set;
  }

  function jaccard(a, b) {
    if (!a.size && !b.size) return 1;
    if (!a.size || !b.size) return 0;
    const [small, large] = a.size < b.size ? [a, b] : [b, a];
    let shared = 0;
    for (const item of small) if (large.has(item)) shared++;
    return shared / (a.size + b.size - shared);
  }

  // Both arguments are normalized text.
  function similarity(a, b) {
    if (!a && !b) return 1;
    if (!a || !b) return 0;
    if (a === b) return 1;
    const sa = shingles(a);
    const sb = shingles(b);
    if (sa.words && sb.words) return jaccard(sa.set, sb.set);
    return jaccard(charGrams(a), charGrams(b));
  }

  function lengthRatio(a, b) {
    if (!a && !b) return 1;
    return Math.min(a, b) / Math.max(a, b);
  }

  // ---------- compile settings ----------

  function toRegex(source, flags = "i") {
    try {
      return new RegExp(source, flags);
    } catch (e) {
      return null;
    }
  }

  function compileDetection(detection) {
    return {
      bypassSimilarity: detection.bypassSimilarity,
      bypassLengthRatio: detection.bypassLengthRatio,
      uncertainSimilarity: detection.uncertainSimilarity,
      normalizeVolatile: detection.normalizeVolatile,
      loginRe: toRegex(detection.loginRedirectRegex),
      deniedRe: toRegex(detection.deniedRegex),
      ignore: detection.ignoreRegexes.map((r) => toRegex(r)).filter(Boolean),
      rules: detection.rules.filter((r) => r.enabled).map((rule) => ({
        ...rule,
        conditions: rule.conditions.map((c) => ({
          ...c,
          regex: /Regex$/.test(c.type) ? toRegex(c.value) : null,
          codes: c.type === "status" ? String(c.value).split(",").map(Number) : null,
        })),
      })),
    };
  }

  // ---------- helpers ----------

  function header(headers, name) {
    const lower = name.toLowerCase();
    const found = (headers || []).find((h) => h.name.toLowerCase() === lower);
    return found ? String(found.value == null ? "" : found.value) : null;
  }

  const is2xx = (s) => s >= 200 && s < 300;
  const is3xx = (s) => s >= 300 && s < 400;
  const CSRF_FIELD = /(^|[^a-z])(csrf|xsrf|_token|authenticity_token)/i;

  // Does the original request carry something that looks like an anti-CSRF token?
  function hasCsrfToken(original) {
    if (header(original.requestHeaders, "x-csrf-token") !== null || header(original.requestHeaders, "x-xsrf-token") !== null) return true;
    try {
      for (const key of new URL(original.url).searchParams.keys()) if (CSRF_FIELD.test(key)) return true;
    } catch (e) {
      /* ignore */
    }
    const body = original.requestBodyText || "";
    if (!body) return false;
    try {
      for (const key of new URLSearchParams(body).keys()) if (CSRF_FIELD.test(key)) return true;
    } catch (e) {
      /* ignore */
    }
    return /"[^"]*(csrf|xsrf|_token|authenticity_token)[^"]*"\s*:/i.test(body) || /name="[^"]*(csrf|xsrf|_token)/i.test(body);
  }

  // ---------- detector rules ----------

  function conditionMatches(c, facts) {
    let result;
    switch (c.type) {
      case "status":
        result = c.codes.includes(facts.status);
        break;
      case "bodyContains":
        result = facts.bodyText !== null && facts.bodyText.toLowerCase().includes(String(c.value).toLowerCase());
        break;
      case "bodyRegex":
        if (facts.bodyText === null) return { match: false };
        if (facts.bodyText.length > RULE_REGEX_BODY_CAP) return { match: false, skipped: "body too large" };
        result = !!c.regex && c.regex.test(facts.bodyText);
        break;
      case "locationRegex":
        result = !!c.regex && facts.location !== null && c.regex.test(facts.location);
        break;
      case "headerExists":
        result = header(facts.headers, c.name) !== null;
        break;
      case "headerContains": {
        const v = header(facts.headers, c.name);
        result = v !== null && v.toLowerCase().includes(String(c.value).toLowerCase());
        break;
      }
      case "headerRegex": {
        const v = header(facts.headers, c.name);
        result = v !== null && !!c.regex && c.regex.test(v);
        break;
      }
      case "lengthLessThan":
        result = facts.length < c.value;
        break;
      case "lengthGreaterThan":
        result = facts.length > c.value;
        break;
      case "lengthDiffPercentAbove":
        result = facts.lengthDiffPercent > c.value;
        break;
      case "similarityBelow":
        result = facts.similarity !== null && facts.similarity < c.value;
        break;
      case "similarityAbove":
        result = facts.similarity !== null && facts.similarity > c.value;
        break;
      default:
        result = false;
    }
    return { match: c.not ? !result : result };
  }

  // First matching rule wins. Returns { rule, skipped: [ruleName] }.
  function matchRules(rules, columnId, facts) {
    const skipped = [];
    for (const rule of rules) {
      if (rule.appliesTo !== "all" && !rule.appliesTo.includes(columnId)) continue;
      const outcomes = rule.conditions.map((c) => conditionMatches(c, facts));
      if (outcomes.some((o) => o.skipped)) skipped.push(rule.name);
      const matched = rule.match === "any" ? outcomes.some((o) => o.match) : outcomes.every((o) => o.match);
      if (matched) return { rule, skipped };
    }
    return { rule: null, skipped };
  }

  // ---------- verdicts ----------

  /*
   * original: { url, status, bodyText (null if binary), bodyLength, hash, requestHeaders, requestBodyText, normalized? }
   * cell:     { status, location, headers, bodyText (null if binary), bodyLength, hash, error?, skipped? }
   * Returns { verdict, reason, lowConfidence, similarity, lengthRatio, ruleSkipped? }.
   */
  function evaluateCell(compiled, original, cell, columnId) {
    if (cell.skipped) return { verdict: "skipped", reason: cell.skipped, lowConfidence: false, similarity: null, lengthRatio: null };
    if (cell.error) return { verdict: "error", reason: cell.error, lowConfidence: false, similarity: null, lengthRatio: null };

    const binary = original.bodyText === null || cell.bodyText === null;
    let sim;
    if (binary) {
      sim = original.hash && cell.hash && original.hash === cell.hash ? 1 : 0;
    } else {
      const options = { normalizeVolatile: compiled.normalizeVolatile, ignore: compiled.ignore };
      const a = original.normalized != null ? original.normalized : normalizeText(original.bodyText, options);
      const b = normalizeText(cell.bodyText, options);
      sim = similarity(a, b);
    }
    const ratio = lengthRatio(original.bodyLength || 0, cell.bodyLength || 0);
    const status = cell.status;
    const location = header(cell.headers, "location") || cell.location || null;
    const base = { similarity: sim, lengthRatio: ratio, lowConfidence: !!cell.lowConfidence };
    const done = (verdict, reason, extra = {}) => ({ ...base, verdict, reason, ...extra });

    const facts = {
      status,
      bodyText: cell.bodyText,
      location,
      headers: cell.headers,
      length: cell.bodyLength || 0,
      lengthDiffPercent: (Math.abs((cell.bodyLength || 0) - (original.bodyLength || 0)) / Math.max(original.bodyLength || 0, 1)) * 100,
      similarity: sim,
    };
    const { rule, skipped } = matchRules(compiled.rules, columnId, facts);
    const ruleSkipped = skipped.length ? skipped : undefined;
    if (rule) return done(rule.outcome, `rule: ${rule.name}`, { ruleSkipped });

    if (status === 401 || status === 403) return done("enforced", "401/403", { ruleSkipped });
    if (is3xx(status) && location && compiled.loginRe && compiled.loginRe.test(location)) {
      return done("enforced", "redirect to login", { ruleSkipped });
    }
    if (is2xx(original.status) && is2xx(status)) {
      if (sim >= compiled.bypassSimilarity && ratio >= compiled.bypassLengthRatio) {
        return done("bypassed", "same response as User 1", { ruleSkipped });
      }
      if (sim >= compiled.uncertainSimilarity) return done("uncertain", "similar response", { ruleSkipped });
    }
    if (cell.bodyText && compiled.deniedRe) {
      const text = normalizeText(cell.bodyText, { normalizeVolatile: false });
      if (compiled.deniedRe.test(text)) return done("enforced", "denied message", { ruleSkipped });
    }
    if ((status === 404 || status === 410) && is2xx(original.status)) {
      return done("enforced", "hidden as not found", { lowConfidence: true, ruleSkipped });
    }
    if ((status === 400 || status === 422) && hasCsrfToken(original)) {
      return done("uncertain", "anti-CSRF token may have blocked the replay", { ruleSkipped });
    }
    if (status >= 500) return done("uncertain", "server error", { ruleSkipped });
    if (is2xx(original.status) && is2xx(status)) {
      return done("enforced", "different response", { lowConfidence: true, ruleSkipped });
    }
    return done("uncertain", "no rule matched", { ruleSkipped });
  }

  function rowVerdict(cells) {
    let worst = null;
    for (const cell of cells) {
      if (!cell || !cell.verdict) continue;
      if (!worst || SEVERITY[cell.verdict] > SEVERITY[worst]) worst = cell.verdict;
    }
    return worst || "skipped";
  }

  function verdictLabel(verdict, columnId) {
    if (verdict === "bypassed") return columnId === "unauth" ? "Authentication bypass" : "Authorization bypass";
    return { enforced: "Enforced", uncertain: "Uncertain", error: "Error", skipped: "Skipped" }[verdict] || verdict;
  }

  return {
    SEVERITY,
    stripBom,
    normalizeLineEndings,
    collapseWhitespace,
    maskIsoTimestamps,
    maskEpochs,
    maskUuids,
    maskHexRuns,
    maskHtmlTokenInputs,
    maskJsonTokenValues,
    normalizeText,
    similarity,
    lengthRatio,
    compileDetection,
    hasCsrfToken,
    matchRules,
    evaluateCell,
    rowVerdict,
    verdictLabel,
  };
});
