/*
 * Applies one identity's match/replace rules to a replay request.
 * Pure; no browser APIs.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.CrosscheckMatchReplace = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  function replaceAll(text, rule) {
    if (rule.regex) {
      let re;
      try {
        re = new RegExp(rule.find, (rule.flags || "").replace(/[^ims]/g, "") + "g");
      } catch (e) {
        return text;
      }
      return text.replace(re, rule.replace);
    }
    return rule.find ? text.split(rule.find).join(rule.replace) : text;
  }

  function originOf(url) {
    try {
      return new URL(url).origin;
    } catch (e) {
      return null;
    }
  }

  /*
   * request: { url, headers: [{ name, value }], bodyText: string|null }
   * bodyText is null when the body is binary or a rebuilt multipart body.
   * Returns { url, headers, bodyText, applied: [ruleId], notes: [string], error? }.
   */
  function applyRules(rules, request) {
    const out = {
      url: request.url,
      headers: request.headers.map((h) => ({ name: h.name, value: h.value })),
      bodyText: request.bodyText,
      bodyChanged: false,
      applied: [],
      notes: [],
    };
    const origin = originOf(request.url);

    for (const rule of rules || []) {
      if (!rule.enabled) continue;
      if (rule.target === "url") {
        const next = replaceAll(out.url, rule);
        if (next === out.url) continue;
        if (originOf(next) !== origin) {
          return { ...out, error: "match-replace-changed-origin", applied: [...out.applied, rule.id] };
        }
        out.url = next;
        out.applied.push(rule.id);
      } else if (rule.target === "header") {
        const lower = rule.headerName.toLowerCase();
        const existing = out.headers.find((h) => h.name.toLowerCase() === lower);
        if (!rule.find) {
          if (existing) existing.value = rule.replace;
          else out.headers.push({ name: rule.headerName, value: rule.replace });
          out.applied.push(rule.id);
        } else if (existing) {
          const next = replaceAll(existing.value, rule);
          if (next !== existing.value) {
            existing.value = next;
            out.applied.push(rule.id);
          }
        }
      } else if (rule.target === "body") {
        if (out.bodyText === null || out.bodyText === undefined) {
          out.notes.push("Body rule skipped: the body is binary or a rebuilt multipart form.");
          continue;
        }
        const next = replaceAll(out.bodyText, rule);
        if (next !== out.bodyText) {
          out.bodyText = next;
          out.bodyChanged = true;
          out.applied.push(rule.id);
        }
      }
    }
    return out;
  }

  return { applyRules };
});
