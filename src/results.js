/* global CrosscheckCore, CrosscheckDetect, CrosscheckDiff, CrosscheckCurl, CrosscheckHistory */
"use strict";

const core = CrosscheckCore;
const detect = CrosscheckDetect;
const differ = CrosscheckDiff;
const curl = CrosscheckCurl;
const historyLib = CrosscheckHistory;
const $ = (id) => document.getElementById(id);
const send = (message) => browser.runtime.sendMessage(message);

const ROW_HEIGHT = 46;
const BUFFER_ROWS = 8;
const ICON = { bypassed: "✕", enforced: "✓", uncertain: "?", error: "!", skipped: "–", pending: "…" };
const SHORT = { bypassed: "Bypassed", enforced: "Enforced", uncertain: "Uncertain", error: "Error", skipped: "Skipped", pending: "Replaying" };
const ORDER_KEY = "crosscheck.columnOrder";

// Page state lives in `var`s so it can be inspected from the console (and by the e2e suite).
/* eslint-disable no-var */
var settings = null;
var columns = []; // [{ id, label, name, color, enabled }] for pasted users + unauth
var displayOrder = [];
var results = new Map();
var rows = [];
var visibleResultIds = [];
var filters = { verdict: "all", search: "", method: "", host: "", col: "", colVerdict: "bypassed", hideLow: false };
var sort = { key: "time", dir: "asc" };
var selection = new Set();
var expanded = new Set();
var focus = { row: 0, col: 0 };
var detail = null; // { id, data, focusCol }
var lastCopied = "";
var paneState = { collapsed: new Set(), pretty: new Set(), diffOn: false };
var historyState = null; // last historyList answer
var historyUi = { renaming: null, renameDraft: null, deleting: null, confirmLoad: null }; // per-item inline states
/* eslint-enable no-var */

// ---------- DOM helper ----------

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") el.className = value;
    else if (key === "text") el.textContent = value;
    else if (key === "style") el.style.cssText = value;
    else if (key === "value") el.value = value;
    else if (key === "checked") el.checked = !!value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    el.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return el;
}

function pill(verdict, text) {
  const v = verdict || "pending";
  return h("span", { class: `pill ${v}` }, `${ICON[v] || ""} ${text || SHORT[v] || v}`);
}

function readStorage(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch (e) {
    return fallback;
  }
}

function writeStorage(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch (e) {
    /* storage unavailable: keep it in memory only */
  }
}

// ---------- columns ----------

function shownColumns() {
  const hidden = new Set(settings.ui.hiddenColumns);
  // Disabled users keep their column so nothing already captured is hidden.
  const known = new Map(columns.map((c) => [c.id, c]));
  const order = displayOrder.filter((id) => known.has(id));
  for (const id of known.keys()) if (!order.includes(id)) order.push(id);
  return order.filter((id) => !hidden.has(id)).map((id) => known.get(id));
}

function columnTitle(col) {
  if (col.id === "user1") return "User 1 (browser)";
  if (col.id === "unauth") return "No session";
  return col.label;
}

// ---------- loading ----------

async function loadState() {
  const state = await send({ type: "getState" });
  settings = state.settings;
  columns = state.columns;
  const saved = readStorage(ORDER_KEY, null);
  displayOrder = Array.isArray(saved) ? saved : columns.map((c) => c.id);
  $("hide-low").checked = filters.hideLow;
  $("grouping").value = settings.ui.grouping;
  $("sync-scroll").checked = settings.ui.syncScroll;
  renderBanners(state);
  renderColumnsPanel();
  renderColumnFilter();
}

async function loadResults() {
  const list = await send({ type: "listResults" });
  results.clear();
  for (const r of list) results.set(r.id, r);
  refreshFilterOptions();
  recompute();
}

function renderBanners(state) {
  const banners = [];
  if (!state.settings.enabled) banners.push("Crosscheck is off: no new requests are captured.");
  else if (state.settings.paused) banners.push("Paused: no new requests are captured.");
  if (state.bodiesDiscarded) banners.push("Older response bodies discarded to save memory.");
  $("banners").replaceChildren(...banners.map((text) => h("span", { class: "banner", text })));
  renderSessionLine(state.history);
  const users = columns.filter((c) => c.id !== "unauth" && c.enabled).length;
  $("subtitle").textContent = `${results.size} request(s) · User 1 (browser) + ${users} pasted user(s)${settings.unauthEnabled ? " + No session" : ""}`;
}

// ---------- filtering, grouping, sorting ----------

function isPending(r) {
  return Object.values(r.cells).some((c) => c.pending);
}

function passes(r) {
  if (filters.verdict !== "all" && (isPending(r) || r.verdict !== filters.verdict)) return false;
  if (filters.col) {
    const c = r.cells[filters.col];
    if (!c || c.pending || c.verdict !== filters.colVerdict) return false;
  }
  if (filters.search && !r.url.toLowerCase().includes(filters.search.toLowerCase())) return false;
  if (filters.method && r.method !== filters.method) return false;
  if (filters.host && r.host !== filters.host) return false;
  if (filters.hideLow) {
    const cells = Object.values(r.cells);
    const hasLow = cells.some((c) => c.lowConfidence);
    const strong = cells.some((c) => !c.lowConfidence && (c.verdict === "bypassed" || c.verdict === "uncertain"));
    if (hasLow && !strong) return false;
  }
  return true;
}

function cellSortKey(cell) {
  if (!cell) return [-1, 0, 0];
  if (cell.pending) return [0, 0, 0];
  return [detect.SEVERITY[cell.verdict] || 0, cell.status || 0, cell.bodyLength || 0];
}

function compareKeys(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if (a[i] < b[i]) return -1;
    if (a[i] > b[i]) return 1;
  }
  return 0;
}

function rowKey(row) {
  const k = sort.key;
  if (row.kind === "group") {
    if (k === "time") return [row.time];
    if (k === "method") return [row.method];
    if (k === "path") return [row.endpoint];
    if (k === "user1") return [row.items.length];
    if (k === "result") return [detect.SEVERITY[row.verdict] || 0];
    return cellSortKey(row.cells[k]);
  }
  const r = row.r;
  if (k === "time") return [r.time];
  if (k === "method") return [r.method];
  if (k === "path") return [r.path];
  if (k === "user1") return [r.user1.status || 0, r.user1.bodyLength || 0];
  if (k === "result") return [detect.SEVERITY[r.verdict] || 0];
  return cellSortKey(r.cells[k]);
}

function sortRows(list) {
  const dir = sort.dir === "asc" ? 1 : -1;
  return list.sort((a, b) => compareKeys(rowKey(a), rowKey(b)) * dir || (a.r && b.r ? a.r.time - b.r.time : 0));
}

function buildGroup(key, items) {
  const cells = {};
  for (const col of columns) {
    let worst = null;
    let pending = 0;
    for (const r of items) {
      const c = r.cells[col.id];
      if (!c) continue;
      if (c.pending) pending++;
      else if (!worst || (detect.SEVERITY[c.verdict] || 0) > (detect.SEVERITY[worst.verdict] || 0)) worst = c;
    }
    cells[col.id] = worst ? { ...worst, count: items.length, pendingCount: pending } : pending ? { pending: true } : null;
  }
  return {
    kind: "group",
    key,
    endpoint: items[0].endpoint,
    method: items[0].method,
    host: items[0].host,
    items,
    cells,
    time: Math.max(...items.map((r) => r.time)),
    verdict: detect.rowVerdict(items.map((r) => ({ verdict: r.verdict }))),
    pending: items.some(isPending),
  };
}

function recompute() {
  const filtered = [...results.values()].filter(passes);
  visibleResultIds = filtered.map((r) => r.id);
  if (settings.ui.grouping === "endpoint") {
    const groups = new Map();
    for (const r of filtered) {
      const key = `${r.host} ${r.endpoint}`;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(r);
    }
    const groupRows = sortRows([...groups.entries()].map(([key, items]) => buildGroup(key, items)));
    rows = [];
    for (const g of groupRows) {
      rows.push(g);
      if (expanded.has(g.key)) {
        for (const child of sortRows(g.items.map((r) => ({ kind: "result", r, child: true })))) rows.push(child);
      }
    }
  } else {
    rows = sortRows(filtered.map((r) => ({ kind: "result", r })));
  }
  focus.row = Math.min(focus.row, Math.max(0, rows.length - 1));
  renderChips();
  renderHead();
  renderBody();
  $("empty").hidden = results.size > 0;
  $("status").textContent = `${visibleResultIds.length} of ${results.size} shown${selection.size ? ` · ${selection.size} selected` : ""}`;
  const users = columns.filter((c) => c.id !== "unauth" && c.enabled).length;
  if (settings) $("subtitle").textContent = `${results.size} request(s) · User 1 (browser) + ${users} pasted user(s)${settings.unauthEnabled ? " + No session" : ""}`;
}

function refreshFilterOptions() {
  const methods = [...new Set([...results.values()].map((r) => r.method))].sort();
  const hosts = [...new Set([...results.values()].map((r) => r.host))].sort();
  const fill = (select, values, label) => {
    const current = select.value;
    select.replaceChildren(h("option", { value: "", text: label }), ...values.map((v) => h("option", { value: v, text: v })));
    select.value = values.includes(current) ? current : "";
  };
  fill($("method-filter"), methods, "All methods");
  fill($("host-filter"), hosts, "All hosts");
}

// ---------- chips and column filter ----------

function renderChips() {
  const counts = { all: results.size, bypassed: 0, uncertain: 0, enforced: 0, skipped: 0, error: 0 };
  for (const r of results.values()) if (!isPending(r) && counts[r.verdict] !== undefined) counts[r.verdict]++;
  const chips = ["all", "bypassed", "uncertain", "enforced", "skipped", "error"].map((v) =>
    h("button", { class: "chip", type: "button", "data-verdict": v, "aria-pressed": String(filters.verdict === v) },
      v === "all" ? "All" : `${ICON[v]} ${SHORT[v]}`, h("span", { class: "n", text: String(counts[v]) })));
  $("chips").replaceChildren(...chips);
}

function renderColumnFilter() {
  const select = $("col-filter-col");
  const current = select.value;
  select.replaceChildren(h("option", { value: "", text: "Any column…" }),
    ...columns.map((c) => h("option", { value: c.id, text: `${columnTitle(c)}${c.name ? " · " + c.name : ""}` })));
  select.value = columns.some((c) => c.id === current) ? current : "";
}

$("chips").addEventListener("click", (event) => {
  const chip = event.target.closest("[data-verdict]");
  if (!chip) return;
  filters.verdict = chip.dataset.verdict;
  recompute();
});
$("search").addEventListener("input", (event) => {
  filters.search = event.target.value;
  recompute();
});
$("method-filter").addEventListener("change", (event) => {
  filters.method = event.target.value;
  recompute();
});
$("host-filter").addEventListener("change", (event) => {
  filters.host = event.target.value;
  recompute();
});
$("col-filter-col").addEventListener("change", (event) => {
  filters.col = event.target.value;
  recompute();
});
$("col-filter-verdict").addEventListener("change", (event) => {
  filters.colVerdict = event.target.value;
  recompute();
});
$("hide-low").addEventListener("change", (event) => {
  filters.hideLow = event.target.checked;
  recompute();
});
$("grouping").addEventListener("change", async (event) => {
  settings.ui.grouping = event.target.value;
  recompute();
  await send({ type: "updateSettings", patch: { ui: { ...settings.ui } } });
});

// ---------- matrix head ----------

function sortMark(key) {
  return sort.key === key ? (sort.dir === "asc" ? " ▲" : " ▼") : "";
}

// Column widths in px. The table gets an explicit width because Firefox only
// honours table-layout: fixed (and so these widths) when the table has one.
function columnWidths() {
  const narrow = window.innerWidth < 600;
  return { api: narrow ? 150 : 300, user1: narrow ? 100 : 150, col: 190, result: 130 };
}

function renderHead() {
  const table = $("matrix");
  const shown = shownColumns();
  const w = columnWidths();
  const colgroup = h("colgroup", {}, h("col", { style: `width:${w.api}px` }), h("col", { style: `width:${w.user1}px` }),
    ...shown.map(() => h("col", { style: `width:${w.col}px` })), h("col", { style: `width:${w.result}px` }));
  const old = table.querySelector("colgroup");
  if (old) old.remove();
  table.prepend(colgroup);
  table.style.width = `${w.api + w.user1 + w.col * shown.length + w.result}px`;
  table.style.setProperty("--api-w", `${w.api}px`);
  const tr = h("tr", {},
    h("th", { class: "sticky1", "data-sort": "path", scope: "col" }, h("div", { class: "colhead" },
      h("span", {}, "API", h("span", { class: "sort", text: sortMark("path") })),
      h("span", { class: "sub" }, h("a", { href: "#", "data-sort-link": "method", text: `method${sortMark("method")}` }), " · ",
        h("a", { href: "#", "data-sort-link": "time", text: `time${sortMark("time")}` })))),
    h("th", { class: "sticky2", "data-sort": "user1", scope: "col" }, h("div", { class: "colhead" },
      h("span", {}, "User 1 (browser)", h("span", { class: "sort", text: sortMark("user1") })),
      h("span", { class: "sub", text: "baseline" }))),
    ...shown.map((col) => h("th", { "data-sort": col.id, "data-col": col.id, draggable: "true", scope: "col", title: "Drag to reorder" },
      h("div", { class: "colhead" },
        h("span", {}, h("span", { class: "swatch", style: `background:${col.color}` }), columnTitle(col), h("span", { class: "sort", text: sortMark(col.id) })),
        h("span", { class: "sub", text: `${col.id === "unauth" ? "anonymous" : col.name || "pasted session"}${col.archived ? " (removed)" : col.enabled ? "" : " (disabled)"}` })))),
    h("th", { "data-sort": "result", scope: "col" }, h("div", { class: "colhead" }, h("span", {}, "Result", h("span", { class: "sort", text: sortMark("result") })))),
  );
  $("thead").replaceChildren(tr);
}

$("thead").addEventListener("click", (event) => {
  const link = event.target.closest("[data-sort-link]");
  const th = event.target.closest("[data-sort]");
  const key = link ? link.dataset.sortLink : th ? th.dataset.sort : null;
  if (!key) return;
  event.preventDefault();
  sort = { key, dir: sort.key === key && sort.dir === "asc" ? "desc" : sort.key === key ? "asc" : key === "time" || key === "path" || key === "method" ? "asc" : "desc" };
  recompute();
});

let dragCol = null;
$("thead").addEventListener("dragstart", (event) => {
  const th = event.target.closest("[data-col]");
  if (!th) return;
  dragCol = th.dataset.col;
  event.dataTransfer.effectAllowed = "move";
  event.dataTransfer.setData("text/plain", dragCol);
});
$("thead").addEventListener("dragover", (event) => {
  const th = event.target.closest("[data-col]");
  if (!th || !dragCol) return;
  event.preventDefault();
  for (const x of $("thead").querySelectorAll("th")) x.classList.toggle("dragover", x === th);
});
$("thead").addEventListener("drop", (event) => {
  const th = event.target.closest("[data-col]");
  if (!th || !dragCol) return;
  event.preventDefault();
  moveColumn(dragCol, th.dataset.col);
  dragCol = null;
});
$("thead").addEventListener("dragend", () => {
  dragCol = null;
  for (const x of $("thead").querySelectorAll("th")) x.classList.remove("dragover");
});

// Moves column `from` to the position of column `to` (display only).
function moveColumn(from, to) {
  const order = shownColumns().map((c) => c.id);
  const hiddenIds = displayOrder.filter((id) => !order.includes(id));
  const fromIndex = order.indexOf(from);
  const toIndex = order.indexOf(to);
  if (fromIndex < 0 || toIndex < 0 || from === to) return;
  order.splice(fromIndex, 1);
  order.splice(toIndex, 0, from);
  displayOrder = [...order, ...hiddenIds];
  writeStorage(ORDER_KEY, displayOrder);
  recompute();
  if (detail) renderDetail();
}

// ---------- matrix body (virtualized) ----------

function apiCell(row) {
  if (row.kind === "group") {
    return h("div", { class: "api" },
      h("span", { class: "path" }, `${expanded.has(row.key) ? "▾" : "▸"} `, h("span", { class: "method", text: row.method }), row.endpoint.replace(/^\S+\s/, ""), ` (${row.items.length})`),
      h("span", { class: "host", text: row.host }));
  }
  const r = row.r;
  return h("div", { class: "api", title: r.url },
    h("span", { class: "path" }, h("span", { class: "method", text: r.method }), r.path),
    h("span", { class: "host", text: `${r.host} · ${new Date(r.time).toLocaleTimeString()}${r.source === "right-click" ? " · right-click" : ""}${r.incognito ? " · private window" : ""}${r.skipReason ? " · skipped: " + r.skipReason : ""}` }));
}

function user1Cell(row) {
  if (row.kind === "group") return h("div", { class: "cell" }, h("span", { class: "line1", text: `${row.items.length} request(s)` }));
  const u = row.r.user1;
  return h("div", { class: "cell" },
    h("span", { class: "line1" }, h("b", { text: String(u.status == null ? "—" : u.status) }), ` · ${core.formatBytes(u.bodyLength)}`),
    h("span", { class: "line2", text: u.ms != null ? `${u.ms} ms` : "" }));
}

function matrixCell(cell, colId, isGroup) {
  if (!cell) return h("div", { class: "cell" }, h("span", { class: "line2", text: "—" }));
  if (cell.pending) return h("div", { class: "cell" }, h("span", { class: "line1" }, pill("pending")), h("span", { class: "line2", text: "waiting for replay" }));
  const label = cell.verdict === "bypassed" ? (colId === "unauth" ? "Auth bypass" : "Bypassed") : SHORT[cell.verdict];
  const line1 = h("span", { class: "line1" }, pill(cell.verdict, label));
  if (cell.status != null) line1.append(h("b", { text: String(cell.status) }));
  if (cell.bodyLength != null && cell.status != null) line1.append(` ${core.formatBytes(cell.bodyLength)}`);
  // Lead with why: the similarity for similarity-based verdicts, otherwise the reason.
  const SIMILARITY_REASONS = ["same response as User 1", "similar response", "different response"];
  const extra = [];
  const is2xx = cell.status >= 200 && cell.status < 300;
  if (cell.location) extra.push(`→ ${cell.location}`);
  else if (cell.reason && !SIMILARITY_REASONS.includes(cell.reason)) extra.push(cell.reason);
  if (!cell.location && cell.similarity != null && is2xx) extra.push(`${Math.round(cell.similarity * 100)}% same`);
  if (cell.lowConfidence) extra.push("low confidence");
  if (cell.applied) extra.push(`✎ ${cell.applied} rule(s)`);
  if (isGroup && cell.count) extra.push(`worst of ${cell.count}`);
  return h("div", { class: "cell", title: `${detect.verdictLabel(cell.verdict, colId)}: ${cell.reason || ""}` },
    line1, h("span", { class: "line2", text: extra.join(" · ") }));
}

function resultCell(row) {
  const pending = row.kind === "group" ? row.pending : isPending(row.r);
  if (pending) return pill("pending");
  const verdict = row.kind === "group" ? row.verdict : row.r.verdict;
  let label = SHORT[verdict];
  if (verdict === "bypassed") {
    const cells = row.kind === "group" ? row.cells : row.r.cells;
    const authz = Object.entries(cells).some(([id, c]) => id !== "unauth" && c && c.verdict === "bypassed");
    label = authz ? "Authz bypass" : "Auth bypass";
  } else if (verdict === "enforced") label = "OK";
  else if (verdict === "uncertain") label = "Check";
  return pill(verdict, label);
}

function renderBody() {
  const wrap = $("matrix-wrap");
  const shown = shownColumns();
  const totalCols = 3 + shown.length;
  const viewport = Math.ceil(wrap.clientHeight / ROW_HEIGHT) || 15;
  const start = Math.max(0, Math.floor(wrap.scrollTop / ROW_HEIGHT) - BUFFER_ROWS);
  const end = Math.min(rows.length, start + viewport + BUFFER_ROWS * 2);
  const out = [];
  if (start > 0) out.push(h("tr", { class: "spacer", "aria-hidden": "true" }, h("td", { colspan: totalCols, style: `height:${start * ROW_HEIGHT}px` })));
  for (let i = start; i < end; i++) {
    const row = rows[i];
    const id = row.kind === "group" ? null : row.r.id;
    const cls = ["data", row.kind === "group" ? "group" : "", row.child ? "child" : "", id && selection.has(id) ? "selected" : ""].filter(Boolean).join(" ");
    const tr = h("tr", { class: cls, "data-row": i, "data-id": id || undefined, "data-group": row.kind === "group" ? row.key : undefined, "aria-rowindex": i + 2 });
    const cells = [
      h("td", { class: "sticky1", "data-c": 0 }, apiCell(row)),
      h("td", { class: "sticky2", "data-c": 1 }, user1Cell(row)),
      ...shown.map((col, k) => h("td", { "data-c": k + 2, "data-col": col.id }, matrixCell((row.kind === "group" ? row.cells : row.r.cells)[col.id], col.id, row.kind === "group"))),
      h("td", { "data-c": shown.length + 2 }, resultCell(row)),
    ];
    tr.append(...cells);
    out.push(tr);
  }
  if (end < rows.length) out.push(h("tr", { class: "spacer", "aria-hidden": "true" }, h("td", { colspan: totalCols, style: `height:${(rows.length - end) * ROW_HEIGHT}px` })));
  $("tbody").replaceChildren(...out);
  updateFocusMark();
}

// Moves the keyboard-focus outline without re-rendering rows: re-rendering on
// focus would replace the cell under the mouse and swallow the click.
function updateFocusMark() {
  for (const el of $("tbody").querySelectorAll("td.focused")) el.classList.remove("focused");
  if (document.activeElement !== $("matrix-wrap")) return;
  const tr = $("tbody").querySelector(`tr[data-row="${focus.row}"]`);
  if (!tr) return;
  const cells = tr.querySelectorAll("td");
  if (cells.length) cells[Math.min(focus.col, cells.length - 1)].classList.add("focused");
}

let scrollQueued = false;
$("matrix-wrap").addEventListener("scroll", () => {
  if (scrollQueued) return;
  scrollQueued = true;
  requestAnimationFrame(() => {
    scrollQueued = false;
    renderBody();
  });
});
window.addEventListener("resize", () => {
  renderHead();
  renderBody();
});

$("tbody").addEventListener("click", (event) => {
  const tr = event.target.closest("tr.data");
  if (!tr) return;
  const index = Number(tr.dataset.row);
  const td = event.target.closest("td");
  focus.row = index;
  focus.col = td ? Number(td.dataset.c) : 0;
  const row = rows[index];
  if (row.kind === "group") {
    if (expanded.has(row.key)) expanded.delete(row.key);
    else expanded.add(row.key);
    recompute();
    return;
  }
  if (event.ctrlKey || event.metaKey) {
    if (selection.has(row.r.id)) selection.delete(row.r.id);
    else selection.add(row.r.id);
    recompute();
    return;
  }
  selection.clear();
  selection.add(row.r.id);
  openDetail(row.r.id, td && td.dataset.col ? td.dataset.col : null);
  recompute();
});

// ---------- keyboard ----------

function ensureRowVisible(index) {
  const wrap = $("matrix-wrap");
  const top = index * ROW_HEIGHT;
  const header = 44;
  if (top < wrap.scrollTop) wrap.scrollTop = top;
  else if (top + ROW_HEIGHT > wrap.scrollTop + wrap.clientHeight - header) wrap.scrollTop = top + ROW_HEIGHT - wrap.clientHeight + header;
}

$("matrix-wrap").addEventListener("keydown", (event) => {
  const maxCol = shownColumns().length + 2;
  let handled = true;
  switch (event.key) {
    case "ArrowDown": focus.row = Math.min(rows.length - 1, focus.row + 1); break;
    case "ArrowUp": focus.row = Math.max(0, focus.row - 1); break;
    case "ArrowRight": focus.col = Math.min(maxCol, focus.col + 1); break;
    case "ArrowLeft": focus.col = Math.max(0, focus.col - 1); break;
    case "Home": focus.row = 0; break;
    case "End": focus.row = Math.max(0, rows.length - 1); break;
    case "Enter": {
      const row = rows[focus.row];
      if (!row) break;
      if (row.kind === "group") {
        if (expanded.has(row.key)) expanded.delete(row.key);
        else expanded.add(row.key);
        recompute();
      } else {
        const col = focus.col >= 2 && focus.col < maxCol ? shownColumns()[focus.col - 2].id : null;
        selection.clear();
        selection.add(row.r.id);
        openDetail(row.r.id, col);
      }
      break;
    }
    case " ": {
      const row = rows[focus.row];
      if (row && row.r) {
        if (selection.has(row.r.id)) selection.delete(row.r.id);
        else selection.add(row.r.id);
      }
      break;
    }
    case "Escape": closeDetail(); break;
    default: handled = false;
  }
  if (!handled) return;
  event.preventDefault();
  ensureRowVisible(focus.row);
  renderBody();
});
$("matrix-wrap").addEventListener("focus", updateFocusMark);
$("matrix-wrap").addEventListener("blur", updateFocusMark);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && detail && !$("rule-dialog").open && document.activeElement !== $("matrix-wrap")) closeDetail();
});

// ---------- detail view ----------

async function openDetail(id, focusCol) {
  const data = await send({ type: "getResult", id });
  if (!data) return;
  const changed = !detail || detail.id !== id;
  detail = { id, data, focusCol: focusCol || (detail && detail.id === id ? detail.focusCol : null) };
  if (changed) {
    paneState.collapsed.clear();
    paneState.pretty.clear();
    $("note").value = data.note || "";
  }
  $("detail").hidden = false;
  renderDetail();
  if (changed) $("detail").scrollIntoView({ block: "nearest" });
}

function closeDetail() {
  detail = null;
  $("detail").hidden = true;
}

function paneColumns() {
  return [{ id: "user1", label: "User 1 (browser)", name: "", color: "var(--muted)" }, ...shownColumns()];
}

// The header names History treats as secrets for this row: session headers,
// every header a pasted user sets, and what the row's columns marked (secretHeaders).
function secretNames(r) {
  return historyLib.rowSecretNames(historyLib.secretHeaderNames(settings), r);
}

function maskedHeaders(headers, r) {
  const reveal = $("reveal").checked;
  const names = secretNames(r);
  return (headers || []).map((h) => ({
    name: h.name,
    value: !reveal && names.has(h.name.toLowerCase()) && h.value !== historyLib.REDACTED ? core.maskSecret(h.value) : h.value,
  }));
}

function prettyBody(text) {
  if (text == null) return { text: "(binary body)", json: false };
  try {
    const parsed = JSON.parse(text);
    return { text: JSON.stringify(parsed, null, 2), json: true };
  } catch (e) {
    return { text, json: false };
  }
}

function headerBlock(headers, compareTo) {
  const pre = h("pre", {});
  const base = new Map((compareTo || []).map((x) => [x.name.toLowerCase(), x.value]));
  for (const header of headers) {
    const line = h("span", {}, `${header.name}: ${header.value}\n`);
    if (compareTo && base.get(header.name.toLowerCase()) !== header.raw) line.className = "changed";
    pre.append(line);
  }
  return pre;
}

function renderDetail() {
  if (!detail) return;
  const r = detail.data;
  $("detail-method").textContent = r.method;
  $("detail-url").textContent = r.url;
  const cols = paneColumns();
  const panes = cols.map((col) => buildPane(col, r));
  $("panes").replaceChildren(...panes);
  const options = cols.map((c) => [c.id, c.id === "user1" ? "User 1 (browser)" : `${columnTitle(c)}${c.name ? " · " + c.name : ""}`]);
  const fill = (select, preferred) => {
    const current = select.value;
    select.replaceChildren(...options.map(([v, t]) => h("option", { value: v, text: t })));
    select.value = options.some(([v]) => v === current) ? current : preferred;
  };
  fill($("diff-a"), "user1");
  fill($("diff-b"), detail.focusCol && cols.some((c) => c.id === detail.focusCol) ? detail.focusCol : (cols[1] || cols[0]).id);
  if (paneState.diffOn) renderDiff();
  $("diff-view").hidden = !paneState.diffOn;
  $("diff-toggle").textContent = paneState.diffOn ? "Hide diff" : "Show diff";
  $("diff-toggle").setAttribute("aria-pressed", String(paneState.diffOn));
}

function partFor(r, colId) {
  if (colId === "user1") {
    const u = r.user1 || {};
    return {
      requestMethod: r.method, requestUrl: r.url, requestHeaders: u.requestHeaders || [], requestBodyText: u.requestBodyText,
      status: u.status, headers: u.headers || [], bodyText: u.bodyText, bodyLength: u.bodyLength, ms: u.ms, bodyDiscarded: u.bodyDiscarded,
    };
  }
  return r.cells[colId] || null;
}

function buildPane(col, r) {
  const part = partFor(r, col.id);
  const pane = h("div", { class: `pane${paneState.collapsed.has(col.id) ? " collapsed" : ""}${detail.focusCol === col.id ? " focused-pane" : ""}`, "data-pane": col.id });
  const verdictBits = [];
  if (part && col.id !== "user1") {
    verdictBits.push(part.pending ? pill("pending") : pill(part.verdict, detect.verdictLabel(part.verdict, col.id)));
  }
  pane.append(h("div", { class: "pane-head" },
    h("div", {}, h("div", { class: "who" }, h("span", { class: "swatch", style: `background:${col.color};width:10px;height:10px;border-radius:50%;display:inline-block` }),
      col.id === "user1" ? "User 1 (browser)" : `${columnTitle(col)}${col.name ? " · " + col.name : ""}`), ...verdictBits),
    h("button", { class: "btn small", type: "button", "data-action": "collapse", "aria-label": "Collapse pane", text: paneState.collapsed.has(col.id) ? "▸" : "▾" })));
  const body = h("div", { class: "pane-body" });
  pane.append(body);
  if (!part) {
    body.append(h("p", { class: "small muted", text: "Not replayed for this request." }));
    return pane;
  }
  if (part.pending) {
    body.append(h("p", { class: "small muted", text: "Replay in progress…" }));
    return pane;
  }
  const meta = [];
  if (col.id !== "user1") {
    if (part.reason) meta.push(part.reason);
    if (part.similarity != null) meta.push(`${Math.round(part.similarity * 100)}% same as User 1`);
    if (part.lengthRatio != null) meta.push(`length ratio ${part.lengthRatio.toFixed(2)}`);
    if (part.lowConfidence) meta.push("low confidence");
  }
  if (part.ms != null) meta.push(`${part.ms} ms`);
  body.append(h("div", { class: "pane-meta", text: meta.join(" · ") }));
  for (const note of part.notes || []) body.append(h("div", { class: "pane-meta", text: `Note: ${note}` }));
  if (part.ruleSkipped) body.append(h("div", { class: "pane-meta", text: `Rules skipped (body too large): ${part.ruleSkipped.join(", ")}` }));

  // Request: highlight what differs from User 1's request.
  const original = r.user1 || {};
  const reqHeaders = maskedHeaders(part.requestHeaders, r).map((x, i) => ({ ...x, raw: (part.requestHeaders || [])[i].value }));
  const urlLine = h("span", { class: col.id !== "user1" && part.requestUrl && part.requestUrl !== r.url ? "changed" : "" }, `${part.requestMethod || r.method} ${part.requestUrl || r.url}`);
  body.append(h("h4", {}, "Request"), h("pre", {}, urlLine));
  body.append(headerBlock(reqHeaders, col.id === "user1" ? null : original.requestHeaders || []));
  if (part.requestBodyText) {
    const changedBody = col.id !== "user1" && part.requestBodyText !== original.requestBodyText;
    body.append(h("pre", { class: changedBody ? "changed" : "" }, part.requestBodyText));
  }
  if (part.matchReplaceApplied && part.matchReplaceApplied.length) {
    body.append(h("div", { class: "pane-meta", text: `Match/replace changed this request (${part.matchReplaceApplied.length} rule(s)); changes are highlighted.` }));
  }

  // Response.
  const statusLine = part.error ? `(no response: ${part.error})` : `${part.status == null ? "—" : part.status}${part.location ? ` → ${part.location}` : ""} · ${core.formatBytes(part.bodyLength)}${part.truncated ? " (truncated)" : ""}`;
  const pretty = paneState.pretty.has(col.id);
  const shown = part.bodyDiscarded ? { text: "(body discarded to save memory)", json: false } : pretty ? prettyBody(part.bodyText) : { text: part.bodyText == null ? "(binary body)" : part.bodyText, json: false };
  body.append(h("h4", {}, "Response",
    h("button", { class: "btn small", type: "button", "data-action": "pretty", text: pretty ? "Raw" : "Pretty JSON" })));
  body.append(h("pre", {}, `${statusLine}\n${(part.headers || []).map((x) => `${x.name}: ${x.value}`).join("\n")}`));
  body.append(h("pre", { class: "body", "data-body": col.id }, shown.text || "(empty body)"));

  const actions = h("div", { class: "pane-actions" },
    h("button", { class: "btn small", type: "button", "data-action": "curl", text: "Copy as curl" }));
  if (col.id !== "user1") {
    actions.append(
      h("button", { class: "btn small", type: "button", "data-action": "replay-cell", text: "Replay this cell again" }),
      h("button", { class: "btn small", type: "button", "data-action": "add-detector", text: "Add detector from this response" }));
  }
  actions.append(h("span", { class: "small muted", "data-copied": col.id }));
  body.append(actions);
  return pane;
}

$("panes").addEventListener("click", async (event) => {
  const button = event.target.closest("[data-action]");
  if (!button || !detail) return;
  const colId = button.closest("[data-pane]").dataset.pane;
  const r = detail.data;
  switch (button.dataset.action) {
    case "collapse":
      if (paneState.collapsed.has(colId)) paneState.collapsed.delete(colId);
      else paneState.collapsed.add(colId);
      renderDetail();
      break;
    case "pretty":
      if (paneState.pretty.has(colId)) paneState.pretty.delete(colId);
      else paneState.pretty.add(colId);
      renderDetail();
      break;
    case "curl": {
      const part = partFor(r, colId);
      lastCopied = curl.buildCurl({
        method: part.requestMethod || r.method,
        url: part.requestUrl || r.url,
        headers: part.requestHeaders || [],
        bodyText: part.requestBodyText,
        bodyBinary: part.requestBodyText === null,
      }, { reveal: $("reveal").checked, sessionNames: [...secretNames(r)] });
      const note = $("panes").querySelector(`[data-copied="${colId}"]`);
      try {
        await navigator.clipboard.writeText(lastCopied);
        note.textContent = $("reveal").checked ? "Copied (with secrets)" : "Copied (secrets redacted)";
      } catch (e) {
        note.textContent = "Couldn't access the clipboard.";
      }
      break;
    }
    case "replay-cell":
      await send({ type: "replayAgain", ids: [r.id], columns: [colId] });
      break;
    case "add-detector":
      openRuleDialog(colId);
      break;
  }
});

// Synchronized scrolling of response bodies.
$("panes").addEventListener("scroll", (event) => {
  const source = event.target;
  if (!$("sync-scroll").checked || !source.matches || !source.matches("pre.body") || source.dataset.syncing) return;
  const ratio = source.scrollTop / Math.max(1, source.scrollHeight - source.clientHeight);
  for (const other of $("panes").querySelectorAll("pre.body")) {
    if (other === source) continue;
    other.dataset.syncing = "1";
    other.scrollTop = ratio * (other.scrollHeight - other.clientHeight);
    requestAnimationFrame(() => delete other.dataset.syncing);
  }
}, true);

$("sync-scroll").addEventListener("change", async (event) => {
  settings.ui.syncScroll = event.target.checked;
  await send({ type: "updateSettings", patch: { ui: { ...settings.ui } } });
});
$("reveal").addEventListener("change", renderDetail);
$("close-detail").addEventListener("click", closeDetail);
$("replay-row").addEventListener("click", async () => {
  if (detail) await send({ type: "replayAgain", ids: [detail.id] });
});

let noteTimer = null;
$("note").addEventListener("input", () => {
  clearTimeout(noteTimer);
  const id = detail && detail.id;
  const value = $("note").value;
  noteTimer = setTimeout(() => {
    if (id) send({ type: "setNote", id, note: value });
  }, 300);
});

// ---------- diff ----------

function diffText(colId) {
  const part = partFor(detail.data, colId);
  if (!part || part.bodyText == null) return null;
  return prettyBody(part.bodyText).text;
}

function renderDiff() {
  const box = $("diff-view");
  const a = diffText($("diff-a").value);
  const b = diffText($("diff-b").value);
  if (a === null || b === null) {
    box.replaceChildren(h("div", { class: "sum", text: "One of these responses is binary or missing, so there is nothing to diff." }));
    return;
  }
  const result = differ.diffLines(a, b);
  if (result.tooLarge) {
    box.replaceChildren(h("div", { class: "sum", text: `Too large to diff (${result.linesA} vs ${result.linesB} lines).` }));
    return;
  }
  const ops = $("diff-only").checked ? differ.collapse(result.ops, 3) : result.ops;
  const lines = ops.map((op) => {
    if (op.type === "skip") return h("div", { class: "skip", text: `… ${op.count} unchanged line(s) …` });
    const sign = op.type === "insert" ? "+ " : op.type === "delete" ? "- " : "  ";
    return h("div", { class: op.type === "insert" ? "ins" : op.type === "delete" ? "del" : "" }, sign + op.text);
  });
  box.replaceChildren(h("div", { class: "sum", text: result.added || result.removed ? `${result.added} line(s) added, ${result.removed} removed` : "No differences." }), ...lines);
}

$("diff-toggle").addEventListener("click", () => {
  paneState.diffOn = !paneState.diffOn;
  renderDetail();
});
for (const id of ["diff-a", "diff-b", "diff-only"]) {
  $(id).addEventListener("change", () => {
    if (paneState.diffOn) renderDiff();
  });
}

// ---------- add detector ----------

let ruleColumn = null;

function openRuleDialog(colId) {
  ruleColumn = colId;
  const part = partFor(detail.data, colId);
  const col = shownColumns().find((c) => c.id === colId) || { label: colId };
  const selected = String(window.getSelection ? window.getSelection() : "").trim().slice(0, 2000);
  $("rule-context").textContent = `${detail.data.method} ${detail.data.path} · ${columnTitle(col)} got ${part.status}`;
  $("rule-name").value = selected ? `Body contains "${selected.slice(0, 40)}"` : `Status ${part.status}`;
  $("rule-outcome").value = part.verdict === "enforced" ? "bypassed" : "enforced";
  $("rule-status").textContent = String(part.status);
  $("rule-use-status").checked = !selected;
  $("rule-body").value = selected;
  $("rule-col").textContent = columnTitle(col);
  $("rule-all-cols").checked = false;
  $("rule-error").textContent = "";
  $("rule-dialog").showModal();
}

$("rule-form").addEventListener("submit", async (event) => {
  if (event.submitter && event.submitter.value !== "save") return;
  event.preventDefault();
  const part = partFor(detail.data, ruleColumn);
  const conditions = [];
  if ($("rule-use-status").checked && part.status != null) conditions.push({ type: "status", value: String(part.status) });
  if ($("rule-body").value.trim()) conditions.push({ type: "bodyContains", value: $("rule-body").value.trim() });
  if (!conditions.length) {
    $("rule-error").textContent = "Choose the status and/or enter text the body contains.";
    return;
  }
  const rule = core.normalizeRule({
    name: $("rule-name").value.trim() || "Detector",
    outcome: $("rule-outcome").value,
    match: "all",
    appliesTo: $("rule-all-cols").checked ? "all" : [ruleColumn],
    conditions,
  });
  const state = await send({ type: "getState" });
  const detectionSettings = { ...state.settings.detection, rules: [...state.settings.detection.rules, rule] };
  await send({ type: "updateSettings", patch: { detection: detectionSettings } });
  await send({ type: "reevaluate" });
  $("rule-dialog").close();
  $("status").textContent = `Rule "${rule.name}" added; results re-evaluated.`;
});

// ---------- toolbar actions ----------

$("reevaluate").addEventListener("click", async () => {
  const n = await send({ type: "reevaluate" });
  $("status").textContent = `Re-evaluated ${n} cell(s) without sending requests.`;
});

$("replay-selected").addEventListener("click", async () => {
  const ids = selection.size ? [...selection] : detail ? [detail.id] : [];
  if (!ids.length) {
    $("status").textContent = "Select rows first (click, or Ctrl/⌘-click for several).";
    return;
  }
  const n = await send({ type: "replayAgain", ids });
  $("status").textContent = `Queued ${n} replay(s).`;
});

$("replay-visible").addEventListener("click", async () => {
  const n = await send({ type: "replayAgain", ids: visibleResultIds });
  $("status").textContent = `Queued ${n} replay(s).`;
});

$("clear").addEventListener("click", async () => {
  const state = await send({ type: "getState" });
  const hs = state.history;
  let text = "Remove all results?";
  if (hs.available && hs.currentSessionId && hs.autoSave && !hs.unsaved) text = "Start a new session? This one stays in History.";
  else if (hs.unsaved) text = `Start a new session? ${hs.unsaved} result(s) aren't saved and will be lost.`;
  else if (hs.currentSessionId) text = "Start a new session? This one stays in History.";
  $("clear-text").textContent = text;
  $("clear").hidden = true;
  $("clear-confirm").hidden = false;
});
$("clear-no").addEventListener("click", () => {
  $("clear").hidden = false;
  $("clear-confirm").hidden = true;
});
$("clear-yes").addEventListener("click", async () => {
  await send({ type: "clearResults" });
  $("clear").hidden = false;
  $("clear-confirm").hidden = true;
});

function togglePanel(button, panel) {
  const open = panel.hidden;
  for (const p of document.querySelectorAll(".popover")) p.hidden = true;
  panel.hidden = !open;
  button.setAttribute("aria-expanded", String(open));
}
$("columns-btn").addEventListener("click", () => togglePanel($("columns-btn"), $("columns-panel")));
$("export-btn").addEventListener("click", () => togglePanel($("export-btn"), $("export-panel")));
$("history-btn").addEventListener("click", () => {
  if ($("history-panel").hidden) openHistoryPanel();
  else togglePanel($("history-btn"), $("history-panel"));
});
document.addEventListener("click", (event) => {
  // Inline confirm buttons replace themselves on click, so check the original target is still attached.
  if (!event.target.isConnected) return;
  if (!event.target.closest(".popover, #columns-btn, #export-btn, #history-btn")) {
    for (const p of document.querySelectorAll(".popover")) p.hidden = true;
    for (const b of ["columns-btn", "export-btn", "history-btn"]) $(b).setAttribute("aria-expanded", "false");
  }
});

function renderColumnsPanel() {
  const hidden = new Set(settings.ui.hiddenColumns);
  $("columns-list").replaceChildren(...columns.map((c) =>
    h("label", { class: "check" }, h("input", { type: "checkbox", "data-col": c.id, checked: !hidden.has(c.id) }),
      `${columnTitle(c)}${c.name ? " · " + c.name : ""}`)));
}

$("columns-list").addEventListener("change", async (event) => {
  const id = event.target.dataset.col;
  const hidden = new Set(settings.ui.hiddenColumns);
  if (event.target.checked) hidden.delete(id);
  else hidden.add(id);
  settings.ui.hiddenColumns = [...hidden];
  recompute();
  if (detail) renderDetail();
  await send({ type: "updateSettings", patch: { ui: { ...settings.ui } } });
});

$("export-go").addEventListener("click", async () => {
  const format = $("export-format").value;
  const ids = $("export-scope").value === "filtered" ? visibleResultIds : undefined;
  const text = await send({ type: "exportResults", format, ids, includeSecrets: $("export-secrets").checked });
  const host = (results.values().next().value || {}).host || "results";
  const blob = new Blob([text], { type: format === "csv" ? "text/csv" : "text/html" });
  const url = URL.createObjectURL(blob);
  const link = h("a", { href: url, download: `crosscheck-${host.replace(/[^\w.-]+/g, "_")}-${new Date().toISOString().slice(0, 10)}.${format}` });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  $("export-panel").hidden = true;
  $("status").textContent = `Exported ${ids ? ids.length : results.size} row(s) as ${format.toUpperCase()}.`;
});

// ---------- history ----------

function timeText(ts) {
  if (!ts) return "";
  const d = new Date(ts);
  const today = new Date().toDateString() === d.toDateString();
  return today ? d.toLocaleTimeString() : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function renderSessionLine(hs) {
  const line = $("session-line");
  if (!hs) return;
  let text = "";
  let cls = "";
  if (!hs.available) {
    text = hs.error || "History is unavailable: results are kept in memory only.";
    cls = "warn";
  } else if (hs.error) {
    text = hs.error;
    cls = "err";
  } else if (!hs.autoSave) {
    text = `Auto-save is off${hs.unsaved ? ` · ${hs.unsaved} unsaved result(s)` : ""}${hs.currentName ? ` · session: ${hs.currentName}` : ""}`;
    cls = hs.unsaved ? "warn" : "";
  } else if (hs.currentName) {
    text = `Session: ${hs.currentName}${hs.lastSavedAt ? ` · saved ${timeText(hs.lastSavedAt)}` : ""}`;
  } else {
    text = "Auto-save is on: results are saved to History as they arrive.";
  }
  if (hs.available && hs.privateNotSaved) text += ` · ${hs.privateNotSaved} from private windows not saved`;
  line.textContent = text;
  line.className = `tagline session-line ${cls}`;
}

function sessionMeta(s) {
  const c = s.counts || {};
  const bits = [];
  if (s.hosts && s.hosts.length) bits.push(s.hosts.slice(0, 3).join(", ") + (s.hosts.length > 3 ? ` +${s.hosts.length - 3}` : ""));
  bits.push(`${s.rowCount} API${s.rowCount === 1 ? "" : "s"}`);
  if (c.bypassed) bits.push(`✕ ${c.bypassed} bypassed`);
  if (c.uncertain) bits.push(`? ${c.uncertain} to check`);
  bits.push(core.formatBytes(s.bytes));
  bits.push(`saved ${timeText(s.updatedAt)}`);
  return bits.join(" · ");
}

function historyItem(s, hs) {
  const current = s.id === hs.currentSessionId;
  const item = h("div", { class: `history-item${current ? " current" : ""}`, "data-session": s.id });
  if (historyUi.renaming === s.id) {
    // Keep what the user has typed: auto-save refreshes the list while they type.
    const value = historyUi.renameDraft !== null ? historyUi.renameDraft : s.nameAuto ? "" : s.name;
    const input = h("input", { type: "text", value, placeholder: s.name, maxlength: String(historyLib.MAX_NAME), "aria-label": "Session name", "data-role": "rename-input" });
    item.append(input,
      h("div", { class: "row" },
        h("button", { class: "btn small primary", type: "button", "data-action": "rename-save", text: "Save name" }),
        h("button", { class: "btn small", type: "button", "data-action": "rename-cancel", text: "Cancel" }),
        h("span", { class: "small muted", text: "Leave empty to use the automatic name." })));
    requestAnimationFrame(() => {
      input.focus();
      input.setSelectionRange(input.value.length, input.value.length);
    });
    return item;
  }
  item.append(h("div", { class: "name" }, s.name, current ? h("span", { class: "badge", text: "Current" }) : null));
  item.append(h("div", { class: "meta", text: sessionMeta(s) }));
  if (historyUi.confirmLoad && historyUi.confirmLoad.id === s.id) {
    item.append(h("div", { class: "confirm" },
      `${historyUi.confirmLoad.unsaved} result(s) in the current view aren't saved and will be lost. `,
      h("button", { class: "btn small danger", type: "button", "data-action": "load-discard", text: "Load anyway" }), " ",
      hs.available ? h("button", { class: "btn small", type: "button", "data-action": "load-save-first", text: "Save first, then load" }) : null, " ",
      h("button", { class: "btn small", type: "button", "data-action": "load-cancel", text: "Cancel" })));
  } else if (historyUi.deleting === s.id) {
    item.append(h("div", { class: "confirm" }, "Delete this session for good? ",
      h("button", { class: "btn small danger", type: "button", "data-action": "delete-yes", text: "Delete" }), " ",
      h("button", { class: "btn small", type: "button", "data-action": "delete-no", text: "Cancel" })));
  } else {
    item.append(h("div", { class: "row" },
      h("button", { class: "btn small", type: "button", "data-action": "load", text: current ? "Reload" : "Load" }),
      h("button", { class: "btn small", type: "button", "data-action": "rename", text: "Rename" }),
      h("button", {
        class: "btn small danger", type: "button", "data-action": "delete", text: "Delete", disabled: current ? true : undefined,
        title: current ? "This is the session you're working in. Clear results to start a new one first." : undefined,
      })));
  }
  return item;
}

function renderHistory() {
  const hs = historyState;
  if (!hs) return;
  $("autosave").checked = hs.autoSave;
  $("autosave").disabled = !hs.available;
  $("history-save").disabled = !hs.available;
  const problem = !hs.available ? hs.error || "History is unavailable." : hs.error || "";
  $("history-error").textContent = problem;
  $("history-error").hidden = !problem;
  let status = hs.autoSave ? "Results are saved automatically as they arrive." : "Auto-save is off: click Save now to keep these results.";
  if (hs.unsaved) status += ` ${hs.unsaved} result(s) not saved yet.`;
  if (hs.privateNotSaved) status += ` Results from private windows aren't saved (you can change this in Settings → History).`;
  if (!$("history-status").dataset.sticky) $("history-status").textContent = status;
  const sessions = hs.sessions || [];
  $("history-list").replaceChildren(...(sessions.length ? sessions.map((s) => historyItem(s, hs))
    : [h("p", { class: "history-empty", text: hs.available ? "No saved sessions yet." : "" })]));
  const usage = hs.usage && hs.usage.used != null ? `Using ${core.formatBytes(hs.usage.used)} of disk` : "";
  $("history-usage").textContent = `${sessions.length} saved session${sessions.length === 1 ? "" : "s"}${usage ? ` · ${usage}` : ""}`;
  $("history-delete-others").disabled = !sessions.some((s) => s.id !== hs.currentSessionId);
}

async function refreshHistory() {
  historyState = await send({ type: "historyList" });
  renderHistory();
  renderEmptyLast();
}

// One-off status message in the panel (kept until the next action).
function historyMessage(text) {
  const el = $("history-status");
  el.textContent = text;
  el.dataset.sticky = "1";
  clearTimeout(historyMessage.timer);
  historyMessage.timer = setTimeout(() => delete el.dataset.sticky, 8000);
}

// discardUnsaved: the number of unsaved results the user agreed to lose (0 = ask first).
async function loadSessionFromUi(id, discardUnsaved, saveFirst) {
  const outcome = await send({ type: "historyLoad", id, discardUnsaved, saveFirst: !!saveFirst });
  if (outcome.needsConfirm) {
    historyUi.confirmLoad = { id, unsaved: outcome.unsaved };
    renderHistory();
    return outcome;
  }
  historyUi.confirmLoad = null;
  if (!outcome.ok) {
    historyMessage(outcome.message || "Could not load that session.");
    renderHistory();
    return outcome;
  }
  const notes = [`Loaded ${outcome.rows} result(s).`];
  if (outcome.interrupted) notes.push(`${outcome.interrupted} row(s) had replays still running when saved; those cells are marked skipped.`);
  if (outcome.overCap) notes.push(`This session has more rows than "Max rows kept" (${settings.limits.maxResults}); new captures will drop the oldest rows from it. Raise the limit in Settings to keep them.`);
  if (outcome.skippedRows) notes.push(`${outcome.skippedRows} saved row(s) could not be read.`);
  historyMessage(notes.join(" "));
  await refreshHistory();
  return outcome;
}

$("history-list").addEventListener("click", async (event) => {
  const button = event.target.closest("[data-action]");
  if (!button) return;
  const id = button.closest("[data-session]").dataset.session;
  const action = button.dataset.action;
  if (action === "load") return loadSessionFromUi(id, 0);
  if (action === "load-discard") return loadSessionFromUi(id, historyUi.confirmLoad ? historyUi.confirmLoad.unsaved : 0);
  if (action === "load-save-first") return loadSessionFromUi(id, 0, true);
  if (action === "load-cancel") historyUi.confirmLoad = null;
  else if (action === "rename") {
    historyUi.renaming = id;
    historyUi.renameDraft = null;
  } else if (action === "rename-cancel") {
    historyUi.renaming = null;
    historyUi.renameDraft = null;
  }
  else if (action === "rename-save") return saveRename(id);
  else if (action === "delete") historyUi.deleting = id;
  else if (action === "delete-no") historyUi.deleting = null;
  else if (action === "delete-yes") {
    historyUi.deleting = null;
    const outcome = await send({ type: "historyDelete", id });
    historyMessage(outcome.ok ? "Session deleted." : outcome.message);
    return refreshHistory();
  }
  renderHistory();
});

async function saveRename(id) {
  const input = $("history-list").querySelector('[data-role="rename-input"]');
  const outcome = await send({ type: "historyRename", id, name: input ? input.value : "" });
  historyUi.renaming = null;
  historyUi.renameDraft = null;
  if (!outcome.ok) historyMessage(outcome.message);
  await refreshHistory();
  const state = await send({ type: "getState" });
  renderSessionLine(state.history);
}

$("history-list").addEventListener("keydown", (event) => {
  if (event.target.dataset.role !== "rename-input") return;
  if (event.key === "Enter") {
    event.preventDefault();
    saveRename(event.target.closest("[data-session]").dataset.session);
  } else if (event.key === "Escape") {
    event.preventDefault();
    event.stopPropagation();
    historyUi.renaming = null;
    historyUi.renameDraft = null;
    renderHistory();
  }
});
$("history-list").addEventListener("input", (event) => {
  if (event.target.dataset.role === "rename-input") historyUi.renameDraft = event.target.value;
});

function openHistoryPanel() {
  historyUi = { renaming: null, renameDraft: null, deleting: null, confirmLoad: null }; // no stale confirmations
  if ($("history-panel").hidden) togglePanel($("history-btn"), $("history-panel"));
  refreshHistory();
}

$("autosave").addEventListener("change", async (event) => {
  const autoSave = event.target.checked;
  await send({ type: "updateSettings", patch: { history: { ...settings.history, autoSave } } });
  settings.history.autoSave = autoSave;
  historyMessage(autoSave ? "Auto-save is on: everything in this view will be saved." : "Auto-save is off: new results are kept in memory until you click Save now.");
  await refreshHistory();
});

$("history-save").addEventListener("click", async () => {
  const outcome = await send({ type: "historySave" });
  historyMessage(outcome.ok
    ? `Saved.${outcome.privateNotSaved ? ` ${outcome.privateNotSaved} result(s) from private windows were not saved.` : ""}`
    : outcome.message);
  await refreshHistory();
});

$("history-delete-others").addEventListener("click", () => {
  $("history-delete-others").hidden = true;
  $("history-delete-others-confirm").hidden = false;
});
$("history-delete-others-no").addEventListener("click", () => {
  $("history-delete-others").hidden = false;
  $("history-delete-others-confirm").hidden = true;
});
$("history-delete-others-yes").addEventListener("click", async () => {
  const outcome = await send({ type: "historyDeleteOthers" });
  $("history-delete-others").hidden = false;
  $("history-delete-others-confirm").hidden = true;
  historyMessage(outcome.ok ? `Deleted ${outcome.deleted} session(s).` : outcome.message);
  await refreshHistory();
});

// Empty view: offer the most recent saved session.
function renderEmptyLast() {
  const hs = historyState;
  const last = hs && hs.available && !results.size ? (hs.sessions || []).find((s) => s.id !== hs.currentSessionId && s.rowCount) : null;
  $("empty-last").hidden = !last;
  if (last) {
    $("empty-last-text").textContent = `Your last saved session is "${last.name}" (${last.rowCount} API${last.rowCount === 1 ? "" : "s"}).`;
    $("load-last").dataset.session = last.id;
  }
}

$("load-last").addEventListener("click", async () => {
  const outcome = await loadSessionFromUi($("load-last").dataset.session, false);
  if (outcome.needsConfirm) {
    const pending = historyUi.confirmLoad;
    openHistoryPanel();
    historyUi.confirmLoad = pending;
    renderHistory();
  }
});

let historyRefreshTimer = null;
function scheduleHistoryRefresh() {
  if (historyRefreshTimer) return;
  historyRefreshTimer = setTimeout(async () => {
    historyRefreshTimer = null;
    const state = await send({ type: "getState" });
    renderSessionLine(state.history);
    if (!$("history-panel").hidden || !results.size) await refreshHistory();
  }, 300);
}

// ---------- live updates ----------

const changed = new Set();
let updateTimer = null;

async function applyUpdates() {
  updateTimer = null;
  const ids = [...changed];
  changed.clear();
  if (!ids.length) return;
  const updated = await send({ type: "getResults", ids });
  const present = new Set(updated.map((r) => r.id));
  for (const id of ids) if (!present.has(id)) results.delete(id);
  for (const r of updated) results.set(r.id, r);
  refreshFilterOptions();
  recompute();
  if (detail && ids.includes(detail.id)) {
    if (present.has(detail.id)) openDetail(detail.id, detail.focusCol);
    else closeDetail();
  }
}

browser.runtime.onMessage.addListener((message) => {
  if (!message || typeof message !== "object") return;
  if (message.type === "resultsChanged") {
    for (const id of message.ids || []) changed.add(id);
    if (!updateTimer) updateTimer = setTimeout(applyUpdates, 250);
  } else if (message.type === "resultsCleared") {
    results.clear();
    selection.clear();
    closeDetail();
    recompute();
    scheduleHistoryRefresh();
  } else if (message.type === "workspaceChanged") {
    selection.clear();
    expanded.clear();
    closeDetail();
    loadState().then(loadResults).then(scheduleHistoryRefresh);
  } else if (message.type === "historyChanged") {
    scheduleHistoryRefresh();
  } else if (message.type === "focusResult") {
    focusResultById(message.id);
  }
});

browser.storage.onChanged.addListener(async (changes, area) => {
  if (area !== "local" || !changes.settings) return;
  await loadState();
  recompute();
  if (detail) renderDetail();
});

async function focusResultById(id) {
  if (!results.has(id)) await loadResults();
  const index = rows.findIndex((row) => row.r && row.r.id === id);
  if (index >= 0) {
    focus.row = index;
    ensureRowVisible(index);
  }
  selection.clear();
  selection.add(id);
  await openDetail(id, null);
  recompute();
}

setInterval(async () => {
  const state = await send({ type: "getState" });
  renderBanners(state);
}, 3000);

// Settings → Open History uses #history-<time>, so it works even when the tab is already there.
window.addEventListener("hashchange", () => {
  if (location.hash.startsWith("#history")) openHistoryPanel();
});

(async function init() {
  await loadState();
  await loadResults();
  await refreshHistory();
  const hash = location.hash.slice(1);
  if (hash.startsWith("history")) openHistoryPanel();
  else if (hash) focusResultById(hash);
})();
