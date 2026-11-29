/*
 * Builds a "copy as curl" command for a captured or replayed request.
 * Pure; no browser APIs.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.CrosscheckCurl = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  // Headers curl sets itself or that would break the replay.
  const SKIP = ["host", "content-length", "connection", "accept-encoding", "x-crosscheck-replay"];

  function shellQuote(value) {
    return "'" + String(value).replace(/'/g, "'\\''") + "'";
  }

  /*
   * request: { method, url, headers: [{ name, value }], bodyText: string|null, bodyBinary: bool }
   * opts: { reveal: bool, sessionNames: [string] }
   */
  function buildCurl(request, opts) {
    const o = { reveal: false, sessionNames: ["Cookie", "Authorization"], ...opts };
    const secret = o.sessionNames.map((n) => n.toLowerCase());
    const method = String(request.method || "GET").toUpperCase();
    const parts = ["curl", "-i"];
    const hasBody = request.bodyBinary || (request.bodyText != null && request.bodyText !== "");
    if (method !== "GET" || hasBody) parts.push("-X", shellQuote(method));
    parts.push(shellQuote(request.url));
    let compressed = false;
    for (const h of request.headers || []) {
      const lower = h.name.toLowerCase();
      if (lower === "accept-encoding") compressed = true;
      if (SKIP.includes(lower)) continue;
      const value = !o.reveal && secret.includes(lower) ? "<redacted>" : h.value;
      parts.push("-H", shellQuote(`${h.name}: ${value}`));
    }
    if (compressed) parts.push("--compressed");
    if (request.bodyBinary) parts.push("--data-binary", "@body.bin");
    else if (hasBody) parts.push("--data-raw", shellQuote(request.bodyText));
    const command = parts.join(" ");
    return request.bodyBinary ? `# Binary body not included: save it as body.bin first.\n${command}` : command;
  }

  return { buildCurl, shellQuote };
});
