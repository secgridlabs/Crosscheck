/*
 * CSV and self-contained HTML report builders. Pure; no browser APIs.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.CrosscheckExport = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const REPORT_BODY_CAP = 20 * 1024;
  // History's placeholder for a value it did not save (lib/history.js REDACTED): shown as is.
  const NOT_SAVED = "[not saved in history]";
  const VERDICT_TEXT = { bypassed: "Bypassed", enforced: "Enforced", uncertain: "Uncertain", error: "Error", skipped: "Skipped" };

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  // RFC 4180 cell with a guard against spreadsheet formula injection.
  function csvCell(value) {
    let text = value == null ? "" : String(value);
    if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
    return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  }

  function safeLabel(label) {
    return String(label).toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "") || "user";
  }

  function pct(n) {
    return n == null ? "" : `${Math.round(n * 100)}%`;
  }

  /*
   * results: result records (see background.js)
   * columns: [{ id, label, name }] for pasted identities in order, then { id: "unauth", label: "No session" }
   */
  function toCsv(results, columns) {
    const head = ["id", "time", "method", "url", "endpoint", "user1_status", "user1_length"];
    for (const col of columns) {
      const p = col.id === "unauth" ? "no_session" : safeLabel(col.label);
      head.push(`${p}_status`, `${p}_length`, `${p}_similarity`, `${p}_verdict`, `${p}_reason`);
    }
    head.push("overall_verdict", "note");
    const lines = [head.map(csvCell).join(",")];
    for (const r of results) {
      const row = [r.id, new Date(r.time).toISOString(), r.method, r.url, r.endpoint,
        r.user1 ? r.user1.status : "", r.user1 ? r.user1.bodyLength : ""];
      for (const col of columns) {
        const c = (r.cells || {})[col.id] || {};
        row.push(c.status == null ? "" : c.status, c.bodyLength == null ? "" : c.bodyLength,
          c.similarity == null ? "" : c.similarity.toFixed(3), c.verdict || "", c.reason || "");
      }
      row.push(r.verdict || "", r.note || "");
      lines.push(row.map(csvCell).join(","));
    }
    return lines.join("\r\n") + "\r\n";
  }

  function maskHeaders(headers, sessionNames, includeSecrets) {
    const names = sessionNames.map((n) => n.toLowerCase());
    return (headers || []).map((h) => {
      if (includeSecrets || !names.includes(h.name.toLowerCase()) || h.value === NOT_SAVED) return h;
      const v = String(h.value || "");
      return { name: h.name, value: "••••" + (v.length > 8 ? v.slice(-4) : "") };
    });
  }

  // Every session value seen in the exported requests (whole header values and
  // each cookie's value), longest first, so they can be redacted anywhere in the
  // report: headers, bodies and URLs (servers sometimes echo them back).
  function collectSecrets(results, sessionNames) {
    const names = sessionNames.map((n) => n.toLowerCase());
    const found = new Set();
    const add = (v) => {
      const s = String(v || "").trim();
      if (s.length >= 6) found.add(s);
    };
    for (const r of results) {
      const parts = [r.user1 || {}, ...Object.values(r.cells || {})];
      for (const part of parts) {
        for (const h of part.requestHeaders || []) {
          if (!names.includes(h.name.toLowerCase()) || h.value === NOT_SAVED) continue;
          add(h.value);
          for (const pair of String(h.value || "").split(";")) {
            const eq = pair.indexOf("=");
            if (eq > 0) add(pair.slice(eq + 1));
          }
          const scheme = String(h.value || "").match(/^\s*\w+\s+(.+)$/);
          if (scheme) add(scheme[1]);
        }
      }
    }
    return [...found].sort((a, b) => b.length - a.length);
  }

  // The configured secret header names plus every name a column marked as its
  // user's session (cell.secretHeaders), so users removed since stay covered.
  function reportSecretNames(results, sessionNames) {
    const names = new Set(sessionNames.map((n) => n.toLowerCase()));
    for (const r of results) {
      for (const c of Object.values(r.cells || {})) {
        if (c && Array.isArray(c.secretHeaders)) for (const n of c.secretHeaders) names.add(String(n).toLowerCase());
      }
    }
    return [...names];
  }

  function redactor(secrets) {
    if (!secrets.length) return (t) => t;
    return (text) => {
      if (text == null) return text;
      let out = String(text);
      for (const s of secrets) out = out.split(s).join("••••" + s.slice(-4));
      return out;
    };
  }

  function truncate(text) {
    if (text == null) return { text: "(binary body not shown)", cut: false };
    const s = String(text);
    return s.length > REPORT_BODY_CAP ? { text: s.slice(0, REPORT_BODY_CAP), cut: true } : { text: s, cut: false };
  }

  function panelHtml(title, req, res, verdict, opts) {
    const r = opts.redact;
    const reqHeaders = maskHeaders(req.headers, opts.sessionNames, opts.includeSecrets)
      .map((h) => `${h.name}: ${r(h.value)}`).join("\n");
    const resHeaders = (res.headers || []).map((h) => `${h.name}: ${r(h.value)}`).join("\n");
    const reqBody = req.bodyText ? `\n\n${r(req.bodyText)}` : "";
    const body = truncate(r(res.bodyText));
    return `<div class="pane"><h4>${escapeHtml(title)}${verdict ? ` <span class="v ${escapeHtml(verdict.verdict)}">${escapeHtml(VERDICT_TEXT[verdict.verdict] || verdict.verdict)}</span>` : ""}</h4>`
      + (verdict && verdict.reason ? `<p class="reason">${escapeHtml(verdict.reason)}</p>` : "")
      + `<h5>Request</h5><pre>${escapeHtml(`${req.method} ${r(req.url)}\n${reqHeaders}${reqBody}`)}</pre>`
      + `<h5>Response</h5><pre>${escapeHtml(`${res.status == null ? "(no response)" : res.status}\n${resHeaders}\n\n${body.text}`)}</pre>`
      + (body.cut ? `<p class="note">Body truncated to 20 KB in this report.</p>` : "")
      + `</div>`;
  }

  const STYLE = `body{font:13px/1.45 system-ui,sans-serif;margin:24px;color:#1f2328;background:#fff}
h1{font-size:20px}h2{font-size:16px;margin-top:28px}h4{margin:0 0 6px}h5{margin:8px 0 2px;color:#5c6370}
table{border-collapse:collapse;margin:8px 0}td,th{border:1px solid #d0d4da;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#f3f4f6}.v{font-weight:600;padding:1px 6px;border-radius:4px;color:#fff;font-size:11px}
.bypassed{background:#e03131}.enforced{background:#2f9e44}.uncertain{background:#f08c00}.error,.skipped{background:#868e96}
.panes{display:flex;gap:10px;overflow-x:auto}.pane{flex:0 0 360px;border:1px solid #d0d4da;border-radius:8px;padding:8px}
pre{white-space:pre-wrap;word-break:break-all;background:#f8f9fa;padding:6px;border-radius:4px;max-height:420px;overflow:auto;font-size:11px}
.reason,.note{color:#5c6370;font-size:11px;margin:2px 0}section{border-top:1px solid #d0d4da;padding-top:12px;margin-top:16px}`;

  function cellSummary(c) {
    if (!c || !c.verdict) return "";
    const parts = [VERDICT_TEXT[c.verdict] || c.verdict];
    if (c.status != null) parts.push(String(c.status));
    if (c.similarity != null && c.status >= 200 && c.status < 300) parts.push(`${pct(c.similarity)} same`);
    if (c.location) parts.push(`→ ${c.location}`);
    return parts.join(" · ");
  }

  /*
   * opts: { title, includeSecrets, sessionNames (secret header names), generatedAt }
   */
  function toHtml(results, columns, opts) {
    const o = { includeSecrets: false, sessionNames: ["Cookie", "Authorization"], ...opts };
    o.sessionNames = reportSecretNames(results, o.sessionNames);
    o.redact = o.includeSecrets ? (t) => t : redactor(collectSecrets(results, o.sessionNames));
    const rd = o.redact;
    const counts = {};
    for (const col of columns) {
      counts[col.id] = { bypassed: 0, enforced: 0, uncertain: 0, error: 0, skipped: 0 };
      for (const r of results) {
        const v = ((r.cells || {})[col.id] || {}).verdict;
        if (v) counts[col.id][v]++;
      }
    }
    const colName = (c) => (c.id === "unauth" ? "No session" : `${c.label}${c.name ? " · " + c.name : ""}`);
    let html = `<!doctype html><html><head><meta charset="utf-8"><title>${escapeHtml(o.title || "Crosscheck report")}</title><style>${STYLE}</style></head><body>`;
    html += `<h1>${escapeHtml(o.title || "Crosscheck report")}</h1><p>Generated ${escapeHtml(o.generatedAt || new Date().toISOString())} · ${results.length} request(s). For authorized security testing only.</p>`;
    html += `<h2>Summary</h2><table><tr><th>Column</th><th>Bypassed</th><th>Uncertain</th><th>Enforced</th><th>Error</th><th>Skipped</th></tr>`;
    for (const col of columns) {
      const c = counts[col.id];
      html += `<tr><td>${escapeHtml(colName(col))}</td><td>${c.bypassed}</td><td>${c.uncertain}</td><td>${c.enforced}</td><td>${c.error}</td><td>${c.skipped}</td></tr>`;
    }
    html += `</table><h2>Comparison matrix</h2><table><tr><th>API</th><th>User 1 (browser)</th>`;
    html += columns.map((c) => `<th>${escapeHtml(colName(c))}</th>`).join("") + `<th>Result</th></tr>`;
    for (const r of results) {
      html += `<tr><td>${escapeHtml(r.method)} ${escapeHtml(rd(r.path || r.url))}</td><td>${escapeHtml(r.user1 ? r.user1.status : "")}</td>`;
      html += columns.map((c) => {
        const cell = (r.cells || {})[c.id];
        return `<td>${cell && cell.verdict ? `<span class="v ${escapeHtml(cell.verdict)}">${escapeHtml(cellSummary(cell))}</span>` : ""}</td>`;
      }).join("");
      html += `<td><span class="v ${escapeHtml(r.verdict)}">${escapeHtml(VERDICT_TEXT[r.verdict] || r.verdict)}</span></td></tr>`;
    }
    html += `</table><h2>Details</h2>`;
    for (const r of results) {
      html += `<section><h3>${escapeHtml(r.method)} ${escapeHtml(rd(r.url))}</h3>`;
      if (r.note) html += `<p><b>Note:</b> ${escapeHtml(rd(r.note))}</p>`;
      html += `<div class="panes">`;
      const u1 = r.user1 || {};
      html += panelHtml("User 1 (browser)", { method: r.method, url: r.url, headers: u1.requestHeaders, bodyText: u1.requestBodyText }, u1, null, o);
      for (const col of columns) {
        const c = (r.cells || {})[col.id];
        if (!c) continue;
        const req = { method: c.requestMethod || r.method, url: c.requestUrl || r.url, headers: c.requestHeaders, bodyText: c.requestBodyText };
        html += panelHtml(colName(col), req, c, c, o);
      }
      html += `</div></section>`;
    }
    html += `</body></html>`;
    return html;
  }

  return { escapeHtml, csvCell, toCsv, toHtml, maskHeaders, cellSummary, collectSecrets, reportSecretNames };
});
