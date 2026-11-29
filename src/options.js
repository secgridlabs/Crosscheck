/* global CrosscheckCore */
"use strict";

const core = CrosscheckCore;
const $ = (id) => document.getElementById(id);
const send = (message) => browser.runtime.sendMessage(message);
const clone = (v) => JSON.parse(JSON.stringify(v));

const CONDITION_LABELS = {
  status: "Status is one of", bodyContains: "Body contains", bodyRegex: "Body matches regex", locationRegex: "Redirect target matches",
  headerExists: "Header exists", headerContains: "Header contains", headerRegex: "Header matches regex",
  lengthLessThan: "Length less than (bytes)", lengthGreaterThan: "Length greater than (bytes)",
  lengthDiffPercentAbove: "Length differs from User 1 by more than %", similarityBelow: "Similarity to User 1 below (0–1)",
  similarityAbove: "Similarity to User 1 above (0–1)",
};
const HEADER_TYPES = ["headerExists", "headerContains", "headerRegex"];
const TYPE_LABELS = { main_frame: "Pages", sub_frame: "Frames", xmlhttprequest: "XHR / fetch", other: "Other" };

let saved = null;
let draft = null;
let containers = null;
let dirty = false;
let unsafeConfirmed = false;

// ---------- tiny DOM builder (never parses HTML) ----------

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") el.className = value;
    else if (key === "text") el.textContent = value;
    else if (key === "value") el.value = value;
    else if (key === "checked") el.checked = !!value;
    else if (key === "style") el.style.cssText = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    el.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return el;
}

function getPath(obj, path) {
  return path.split(".").reduce((o, k) => (o == null ? undefined : o[k]), obj);
}

function setPath(obj, path, value) {
  const keys = path.split(".");
  const last = keys.pop();
  const target = keys.reduce((o, k) => o[k], obj);
  target[last] = value;
}

function field(label, input, extraClass) {
  return h("label", { class: extraClass }, label, input);
}

function bound(tag, path, kind, props = {}) {
  const value = getPath(draft, path);
  const p = { ...props, "data-bind": path, "data-kind": kind };
  if (kind === "checkbox") p.checked = !!value;
  else if (kind === "lines") p.value = (value || []).join("\n");
  else p.value = value == null ? "" : value;
  return h(tag, p);
}

function select(path, options, props = {}) {
  const current = getPath(draft, path);
  return h("select", { ...props, "data-bind": path, "data-kind": "text" },
    options.map(([value, label]) => h("option", { value, selected: value === current ? true : undefined, text: label })));
}

function secretInput(path, placeholder) {
  const input = bound("input", path, "text", { type: "password", autocomplete: "off", spellcheck: "false", placeholder });
  const toggle = h("button", { class: "btn small", type: "button", "data-action": "show", text: "Show" });
  return h("div", { class: "pw" }, input, toggle);
}

// ---------- load ----------

async function load() {
  const state = await send({ type: "getState" });
  saved = state.settings;
  draft = clone(saved);
  containers = state.containers;
  unsafeConfirmed = draft.filters.allowUnsafeMethods;
  renderAll();
  setDirty(false);
}

function renderAll() {
  for (const el of document.querySelectorAll("main > section [data-bind]")) {
    if (el.closest("#identities, #rules, #header-conditions, #methods, #types, #containers")) continue;
    const value = getPath(draft, el.dataset.bind);
    if (el.dataset.kind === "checkbox") el.checked = !!value;
    else if (el.dataset.kind === "lines") el.value = (value || []).join("\n");
    else el.value = value == null ? "" : value;
  }
  $("allow-unsafe").checked = draft.filters.allowUnsafeMethods;
  renderIdentities();
  renderMethods();
  renderTypes();
  renderHeaderConditions();
  renderContainers();
  renderRules();
  validate();
}

// ---------- identities ----------

function renderIdentities() {
  const box = $("identities");
  box.replaceChildren();
  draft.identities.forEach((identity, i) => box.append(identityCard(identity, i)));
  $("add-identity").disabled = draft.identities.length >= core.MAX_IDENTITIES;
  $("identity-count").textContent = `${draft.identities.length} of ${core.MAX_IDENTITIES} users`;
}

function identityCard(identity, i) {
  const p = `identities.${i}`;
  const card = h("div", { class: "card", "data-index": i, "data-kind-card": "identity" });
  const paletteOptions = core.PALETTE.map((c, n) => [c, `Colour ${n + 1}`]);
  if (!core.PALETTE.includes(identity.color)) paletteOptions.unshift([identity.color, "Custom"]);
  card.append(h("div", { class: "card-head" },
    h("span", { class: "handle", title: "Drag to reorder", "aria-hidden": "true", text: "⋮⋮" }),
    h("div", { class: "title" }, h("span", { class: "swatch", style: `background:${identity.color}` }), `Column ${i + 2}`),
    h("label", { class: "check small" }, bound("input", `${p}.enabled`, "checkbox", { type: "checkbox" }), "Enabled"),
    h("button", { class: "btn small", type: "button", "data-action": "up", "aria-label": "Move up", disabled: i === 0 ? true : undefined, text: "↑" }),
    h("button", { class: "btn small", type: "button", "data-action": "down", "aria-label": "Move down", disabled: i === draft.identities.length - 1 ? true : undefined, text: "↓" }),
    h("button", { class: "btn small", type: "button", "data-action": "duplicate", disabled: draft.identities.length >= core.MAX_IDENTITIES ? true : undefined, text: "Duplicate" }),
    h("button", { class: "btn small danger", type: "button", "data-action": "delete", text: "Delete" }),
  ));

  card.append(h("div", { class: "grid" },
    field("Label", bound("input", `${p}.label`, "text", { type: "text", maxlength: "30" })),
    field("Name", bound("input", `${p}.name`, "text", { type: "text", maxlength: "60", placeholder: "e.g. Manager" })),
    field("Colour", select(`${p}.color`, paletteOptions)),
    field("Cookie mode", select(`${p}.cookieMode`, [["replace", "Replace: send only these cookies"], ["merge", "Merge: User 1's cookies, overridden by these"]])),
    h("label", { class: "wide" }, "Paste a session (Cookie line, Authorization line, or a whole header block)",
      h("textarea", { rows: "3", spellcheck: "false", "data-paste": i, placeholder: "Cookie: session=…\nAuthorization: Bearer …" }),
      h("div", { class: "row" },
        h("button", { class: "btn small", type: "button", "data-action": "paste", text: "Fill from paste" }),
        h("span", { class: "small", "data-paste-result": i }))),
    field("Cookie", secretInput(`${p}.cookie`, "session=…; other=…"), "wide"),
  ));

  const headers = h("div", {});
  identity.headers.forEach((header, j) => headers.append(h("div", { class: "list-row" },
    bound("input", `${p}.headers.${j}.name`, "text", { type: "text", placeholder: "Header name", "aria-label": "Header name", spellcheck: "false" }),
    secretInput(`${p}.headers.${j}.value`, "Value"),
    h("button", { class: "btn small danger", type: "button", "data-action": "remove-header", "data-sub": j, "aria-label": "Remove header", text: "✕" }),
  )));
  card.append(h("h3", { text: "Headers" }), headers,
    h("button", { class: "btn small", type: "button", "data-action": "add-header", text: "+ Add header" }));

  const rules = h("div", {});
  identity.matchReplace.forEach((rule, j) => {
    const r = `${p}.matchReplace.${j}`;
    rules.append(h("div", { class: "mr-row" },
      select(`${r}.target`, [["url", "URL"], ["header", "Header"], ["body", "Body"]], { "aria-label": "Target" }),
      bound("input", `${r}.headerName`, "text", { type: "text", placeholder: rule.target === "header" ? "Header name" : "(headers only)", disabled: rule.target === "header" ? undefined : true, "aria-label": "Header name" }),
      bound("input", `${r}.find`, "text", { type: "text", placeholder: rule.target === "header" ? "Find (empty = set header)" : "Find", "aria-label": "Find", spellcheck: "false" }),
      bound("input", `${r}.replace`, "text", { type: "text", placeholder: "Replace with", "aria-label": "Replace", spellcheck: "false" }),
      h("label", { class: "check small" }, bound("input", `${r}.regex`, "checkbox", { type: "checkbox" }), "Regex"),
      h("label", { class: "check small" }, bound("input", `${r}.enabled`, "checkbox", { type: "checkbox" }), "On"),
      h("button", { class: "btn small danger", type: "button", "data-action": "remove-mr", "data-sub": j, "aria-label": "Remove rule", text: "✕" }),
    ));
  });
  card.append(h("h3", { text: "Match and replace (this user's replays only)" }), rules,
    h("button", { class: "btn small", type: "button", "data-action": "add-mr", text: "+ Add rule" }));

  card.append(h("div", { class: "row", style: "margin-top:10px" },
    h("button", { class: "btn small", type: "button", "data-action": "test", text: "Test this user" }),
    h("span", { class: "small", "data-test-result": i, role: "status" })));
  card.append(h("div", { class: "error-text", "data-error": p }));
  return card;
}

$("identities").addEventListener("click", async (event) => {
  const button = event.target.closest("[data-action]");
  if (!button) return;
  const card = button.closest("[data-kind-card=identity]");
  const i = Number(card.dataset.index);
  const list = draft.identities;
  const action = button.dataset.action;
  if (action === "show") {
    const input = button.previousElementSibling;
    input.type = input.type === "password" ? "text" : "password";
    button.textContent = input.type === "password" ? "Show" : "Hide";
    return;
  }
  if (action === "test") return testIdentity(i);
  if (action === "paste") {
    const text = card.querySelector(`[data-paste="${i}"]`).value;
    const parsed = core.parsePastedSession(text, draft.sessionHeaderNames);
    const out = card.querySelector(`[data-paste-result="${i}"]`);
    if (!parsed.recognized.length) {
      out.className = "small error-text";
      out.textContent = "Nothing recognized. Paste a Cookie: or Authorization: line, or a header block.";
      return;
    }
    if (parsed.cookie) list[i].cookie = parsed.cookie;
    for (const header of parsed.headers) {
      const existing = list[i].headers.find((x) => x.name.toLowerCase() === header.name.toLowerCase());
      if (existing) existing.value = header.value;
      else list[i].headers.push(header);
    }
    renderIdentities();
    const after = $("identities").querySelector(`[data-paste-result="${i}"]`);
    after.className = "small ok-text";
    after.textContent = `Recognized: ${parsed.recognized.join(", ")}`;
    setDirty(true);
    return;
  }
  if (action === "up" && i > 0) [list[i - 1], list[i]] = [list[i], list[i - 1]];
  else if (action === "down" && i < list.length - 1) [list[i + 1], list[i]] = [list[i], list[i + 1]];
  else if (action === "duplicate") list.splice(i + 1, 0, { ...clone(list[i]), id: core.newId("u"), label: `User ${list.length + 2}`, color: core.PALETTE[list.length % core.PALETTE.length] });
  else if (action === "delete") list.splice(i, 1);
  else if (action === "add-header") list[i].headers.push({ name: "", value: "" });
  else if (action === "remove-header") list[i].headers.splice(Number(button.dataset.sub), 1);
  else if (action === "add-mr") list[i].matchReplace.push({ id: core.newId("mr"), enabled: true, target: "url", headerName: "", find: "", replace: "", regex: false, flags: "" });
  else if (action === "remove-mr") list[i].matchReplace.splice(Number(button.dataset.sub), 1);
  else return;
  renderIdentities();
  renderRules();
  setDirty(true);
});

async function testIdentity(i) {
  const out = $("identities").querySelector(`[data-test-result="${i}"]`);
  out.className = "small";
  out.textContent = "Testing…";
  const result = await send({ type: "testIdentity", identity: draft.identities[i] });
  if (!result.ok) {
    out.className = "small error-text";
    out.textContent = result.message;
    return;
  }
  out.className = "small";
  const sim = result.similarity == null ? "" : `, ${Math.round(result.similarity * 100)}% same as User 1`;
  out.textContent = `${new URL(result.url).pathname}: User 1 got ${result.user1Status}; this user got ${result.status}, ${core.formatBytes(result.bodyLength)}${sim} (${result.verdict}).`;
}

$("add-identity").addEventListener("click", () => {
  const n = draft.identities.length;
  if (n >= core.MAX_IDENTITIES) return;
  draft.identities.push({ id: core.newId("u"), label: `User ${n + 2}`, name: "", color: core.PALETTE[n % core.PALETTE.length], enabled: true, cookie: "", headers: [], cookieMode: "replace", matchReplace: [] });
  renderIdentities();
  renderRules();
  setDirty(true);
  $("identities").lastElementChild.querySelector("[data-paste]").focus();
});

// Drag to reorder by the handle.
let dragFrom = null;
$("identities").addEventListener("mousedown", (event) => {
  const card = event.target.closest(".card");
  if (card) card.draggable = !!event.target.closest(".handle");
});
$("identities").addEventListener("dragstart", (event) => {
  const card = event.target.closest(".card");
  dragFrom = Number(card.dataset.index);
  card.classList.add("dragging");
  event.dataTransfer.effectAllowed = "move";
  event.dataTransfer.setData("text/plain", String(dragFrom));
});
$("identities").addEventListener("dragover", (event) => {
  const card = event.target.closest(".card");
  if (!card || dragFrom === null) return;
  event.preventDefault();
  for (const c of $("identities").children) c.classList.toggle("drop-target", c === card);
});
$("identities").addEventListener("drop", (event) => {
  const card = event.target.closest(".card");
  if (!card || dragFrom === null) return;
  event.preventDefault();
  const to = Number(card.dataset.index);
  const [moved] = draft.identities.splice(dragFrom, 1);
  draft.identities.splice(to, 0, moved);
  dragFrom = null;
  renderIdentities();
  setDirty(true);
});
$("identities").addEventListener("dragend", () => {
  dragFrom = null;
  for (const c of $("identities").children) c.classList.remove("dragging", "drop-target");
});

// ---------- methods, types, containers ----------

function flagBox(path, value, label, disabled) {
  const list = getPath(draft, path) || [];
  return h("label", {}, h("input", { type: "checkbox", "data-bind": path, "data-kind": "arrayflag", "data-value": value, checked: list.includes(value), disabled: disabled ? true : undefined }), label);
}

function renderMethods() {
  $("methods").replaceChildren(...core.ALL_METHODS.map((m) => flagBox("filters.methods", m, m, core.isUnsafeMethod(m) && !draft.filters.allowUnsafeMethods)));
  $("allowlist-warning").hidden = !draft.filters.unsafeAllowList.filter((l) => l.trim()).length;
}

function renderTypes() {
  $("types").replaceChildren(...core.REQUEST_TYPES.map((t) => flagBox("filters.types", t, TYPE_LABELS[t])));
}

function renderContainers() {
  $("containers-off").hidden = containers !== null;
  if (containers === null) {
    $("containers").replaceChildren();
    return;
  }
  const options = [{ cookieStoreId: "firefox-default", name: "No container" }, ...containers];
  $("containers").replaceChildren(h("span", { class: "small muted", text: "Only these containers (none ticked = all):" }),
    ...options.map((c) => flagBox("scope.containers", c.cookieStoreId, c.name)));
}

$("allow-unsafe").addEventListener("change", (event) => {
  if (event.target.checked && !unsafeConfirmed) {
    event.target.checked = false;
    $("unsafe-confirm").hidden = false;
    return;
  }
  if (!event.target.checked) {
    unsafeConfirmed = false;
    draft.filters.allowUnsafeMethods = false;
    draft.filters.methods = draft.filters.methods.filter((m) => !core.isUnsafeMethod(m));
    renderMethods();
    setDirty(true);
  }
});
$("unsafe-yes").addEventListener("click", () => {
  unsafeConfirmed = true;
  $("unsafe-confirm").hidden = true;
  $("allow-unsafe").checked = true;
  draft.filters.allowUnsafeMethods = true;
  draft.filters.methods = [...new Set([...draft.filters.methods, "POST", "PUT", "PATCH", "DELETE"])];
  renderMethods();
  setDirty(true);
});
$("unsafe-no").addEventListener("click", () => {
  $("unsafe-confirm").hidden = true;
});

// ---------- header conditions ----------

function renderHeaderConditions() {
  const box = $("header-conditions");
  box.replaceChildren();
  draft.filters.headerConditions.forEach((c, k) => {
    const p = `filters.headerConditions.${k}`;
    box.append(h("div", { class: "hc-row", "data-hc": k },
      select(`${p}.where`, [["request", "Request"], ["response", "Response"]], { "aria-label": "Where" }),
      bound("input", `${p}.name`, "text", { type: "text", placeholder: "Header name", "aria-label": "Header name", spellcheck: "false" }),
      select(`${p}.op`, [["exists", "exists"], ["missing", "is missing"], ["contains", "contains"], ["regex", "matches regex"]], { "aria-label": "Condition" }),
      bound("input", `${p}.value`, "text", { type: "text", placeholder: c.op === "exists" || c.op === "missing" ? "(not used)" : "Value", "aria-label": "Value", spellcheck: "false" }),
      h("button", { class: "btn small danger", type: "button", "data-action": "remove-hc", "data-sub": k, "aria-label": "Remove condition", text: "✕" }),
    ), h("div", { class: "error-text", "data-error": p }));
  });
}

$("add-header-condition").addEventListener("click", () => {
  draft.filters.headerConditions.push({ where: "request", name: "", op: "exists", value: "" });
  renderHeaderConditions();
  setDirty(true);
});
$("header-conditions").addEventListener("click", (event) => {
  const button = event.target.closest("[data-action=remove-hc]");
  if (!button) return;
  draft.filters.headerConditions.splice(Number(button.dataset.sub), 1);
  renderHeaderConditions();
  setDirty(true);
});

// ---------- detector rules ----------

function columnChoices() {
  return [...draft.identities.map((i) => [i.id, `${i.label}${i.name ? " · " + i.name : ""}`]), ["unauth", "No session"]];
}

function renderRules() {
  const box = $("rules");
  box.replaceChildren();
  draft.detection.rules.forEach((rule, k) => box.append(ruleCard(rule, k)));
}

function ruleCard(rule, k) {
  const p = `detection.rules.${k}`;
  const card = h("div", { class: "card", "data-rule": k });
  card.append(h("div", { class: "card-head" },
    h("div", { class: "title" }, bound("input", `${p}.name`, "text", { type: "text", "aria-label": "Rule name", maxlength: "80" })),
    h("label", { class: "check small" }, bound("input", `${p}.enabled`, "checkbox", { type: "checkbox" }), "Enabled"),
    h("button", { class: "btn small", type: "button", "data-action": "rule-up", disabled: k === 0 ? true : undefined, "aria-label": "Move rule up", text: "↑" }),
    h("button", { class: "btn small", type: "button", "data-action": "rule-down", disabled: k === draft.detection.rules.length - 1 ? true : undefined, "aria-label": "Move rule down", text: "↓" }),
    h("button", { class: "btn small danger", type: "button", "data-action": "rule-delete", text: "Delete" }),
  ));
  card.append(h("div", { class: "grid" },
    field("Then the replay is", select(`${p}.outcome`, [["enforced", "✓ Enforced"], ["bypassed", "✕ Bypassed"]])),
    field("When", select(`${p}.match`, [["all", "all conditions match"], ["any", "any condition matches"]])),
  ));
  const all = rule.appliesTo === "all";
  const applies = h("div", { class: "checks" },
    h("label", {}, h("input", { type: "checkbox", "data-action": "applies-all", checked: all }), "All columns"),
    ...columnChoices().map(([id, label]) => h("label", {}, h("input", { type: "checkbox", "data-action": "applies", "data-col": id, checked: all || rule.appliesTo.includes(id), disabled: all ? true : undefined }), label)));
  card.append(h("h3", { text: "Applies to" }), applies, h("h3", { text: "Conditions" }));
  rule.conditions.forEach((c, j) => {
    const cp = `${p}.conditions.${j}`;
    card.append(h("div", { class: "cond-row" },
      select(`${cp}.type`, core.CONDITION_TYPES.map((t) => [t, CONDITION_LABELS[t]]), { "aria-label": "Condition type" }),
      bound("input", `${cp}.name`, "text", { type: "text", placeholder: HEADER_TYPES.includes(c.type) ? "Header name" : "(headers only)", disabled: HEADER_TYPES.includes(c.type) ? undefined : true, "aria-label": "Header name" }),
      bound("input", `${cp}.value`, "text", { type: "text", placeholder: c.type === "headerExists" ? "(not used)" : "Value", "aria-label": "Value", spellcheck: "false" }),
      h("label", { class: "check small" }, bound("input", `${cp}.not`, "checkbox", { type: "checkbox" }), "NOT"),
      h("button", { class: "btn small danger", type: "button", "data-action": "cond-remove", "data-sub": j, "aria-label": "Remove condition", text: "✕" }),
    ));
  });
  card.append(h("button", { class: "btn small", type: "button", "data-action": "cond-add", text: "+ Add condition" }), h("div", { class: "error-text", "data-error": p }));
  return card;
}

$("add-rule").addEventListener("click", () => {
  draft.detection.rules.push({ id: core.newId("rule"), name: `Rule ${draft.detection.rules.length + 1}`, enabled: true, appliesTo: "all", outcome: "enforced", match: "all", conditions: [{ type: "bodyContains", value: "", name: "", not: false }] });
  renderRules();
  setDirty(true);
});

$("rules").addEventListener("click", (event) => {
  const el = event.target.closest("[data-action]");
  if (!el) return;
  const k = Number(el.closest("[data-rule]").dataset.rule);
  const rules = draft.detection.rules;
  const rule = rules[k];
  switch (el.dataset.action) {
    case "rule-up": if (k > 0) [rules[k - 1], rules[k]] = [rules[k], rules[k - 1]]; break;
    case "rule-down": if (k < rules.length - 1) [rules[k + 1], rules[k]] = [rules[k], rules[k + 1]]; break;
    case "rule-delete": rules.splice(k, 1); break;
    case "cond-add": rule.conditions.push({ type: "bodyContains", value: "", name: "", not: false }); break;
    case "cond-remove": rule.conditions.splice(Number(el.dataset.sub), 1); break;
    case "applies-all": rule.appliesTo = el.checked ? "all" : columnChoices().map(([id]) => id); break;
    case "applies": {
      const current = rule.appliesTo === "all" ? columnChoices().map(([id]) => id) : rule.appliesTo;
      rule.appliesTo = el.checked ? [...new Set([...current, el.dataset.col])] : current.filter((c) => c !== el.dataset.col);
      break;
    }
    default: return;
  }
  renderRules();
  setDirty(true);
});

// ---------- generic editing ----------

document.querySelector("main").addEventListener("input", onEdit);
document.querySelector("main").addEventListener("change", onEdit);

function onEdit(event) {
  const el = event.target.closest("[data-bind]");
  if (!el) return;
  const path = el.dataset.bind;
  switch (el.dataset.kind) {
    case "checkbox": setPath(draft, path, el.checked); break;
    case "number": setPath(draft, path, el.value === "" ? "" : Number(el.value)); break;
    case "lines": setPath(draft, path, el.value.split("\n")); break;
    case "arrayflag": {
      const list = getPath(draft, path) || [];
      setPath(draft, path, el.checked ? [...new Set([...list, el.dataset.value])] : list.filter((v) => v !== el.dataset.value));
      break;
    }
    default: setPath(draft, path, el.value);
  }
  // Structural fields re-render their section (selects only, so typing keeps focus).
  if (event.type === "change" && el.tagName === "SELECT") {
    if (path.startsWith("identities.")) renderIdentities();
    if (path.startsWith("detection.rules.")) renderRules();
    if (path.startsWith("filters.headerConditions.")) renderHeaderConditions();
  }
  if (path === "filters.unsafeAllowList") renderMethods();
  if (path.startsWith("identities.") && /\.(label|name)$/.test(path)) renderRulesLabelsLater();
  setDirty(true);
  validate();
}

let labelTimer = null;
function renderRulesLabelsLater() {
  clearTimeout(labelTimer);
  labelTimer = setTimeout(() => {
    if (!document.activeElement || !document.activeElement.closest("#rules")) renderRules();
  }, 400);
}

// ---------- validation ----------

const lines = (list) => (list || []).map((l) => String(l).trim()).filter(Boolean);

function validate() {
  const errors = {};
  const warnings = {};
  for (const key of ["scope.include", "scope.exclude"]) {
    const { invalid } = core.compileList(lines(getPath(draft, key)));
    if (invalid.length) errors[key] = `Not understood: ${invalid.slice(0, 5).join(", ")}`;
  }
  for (const key of ["filters.urlInclude", "filters.urlExclude", "detection.ignoreRegexes"]) {
    const bad = lines(getPath(draft, key)).filter((r) => !core.compileRegex(r, "i"));
    if (bad.length) errors[key] = `Invalid regex: ${bad.slice(0, 3).join(", ")}`;
  }
  const badAllow = lines(draft.filters.unsafeAllowList).filter((l) => !core.parseAllowEntry(l));
  if (badAllow.length) errors["filters.unsafeAllowList"] = `Use "METHOD /path" (wildcards with *): ${badAllow.slice(0, 3).join(", ")}`;
  for (const key of ["detection.loginRedirectRegex", "detection.deniedRegex"]) {
    if (!core.compileRegex(getPath(draft, key), "i")) errors[key] = "Invalid regex.";
  }
  const d = draft.detection;
  for (const key of ["bypassSimilarity", "bypassLengthRatio", "uncertainSimilarity"]) {
    if (!(typeof d[key] === "number" && d[key] >= 0 && d[key] <= 1)) errors["detection.loginRedirectRegex"] = errors["detection.loginRedirectRegex"] || "Thresholds must be numbers from 0 to 1.";
  }
  const l = draft.limits;
  const ranges = { concurrency: [1, 6], intervalMs: [0, 5000], timeoutMs: [3000, 60000], maxBodyBytes: [1024, 20971520], maxReplayBodyBytes: [1024, 10485760], maxResults: [100, 5000] };
  for (const [key, [min, max]] of Object.entries(ranges)) {
    if (!(typeof l[key] === "number" && l[key] >= min && l[key] <= max)) errors.limits = `${key} must be between ${min} and ${max}.`;
  }
  const hist = draft.history;
  if (!(Number.isInteger(hist.maxSessions) && hist.maxSessions >= 1 && hist.maxSessions <= 500)) errors.history = "Keep at most 1 to 500 sessions.";
  else if (!(Number.isInteger(hist.retentionDays) && hist.retentionDays >= 0 && hist.retentionDays <= 3650)) errors.history = "Days must be a whole number from 0 (never) to 3650.";
  if (draft.identities.length > core.MAX_IDENTITIES) errors["identities.0"] = `At most ${core.MAX_IDENTITIES} users.`;
  draft.identities.forEach((identity, i) => {
    const key = `identities.${i}`;
    const problems = [];
    identity.headers.forEach((header, j) => {
      if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(header.name)) problems.push(`Header ${j + 1} needs a valid name.`);
    });
    identity.matchReplace.forEach((rule, j) => {
      if (!core.normalizeMatchReplace(rule)) problems.push(`Match/replace rule ${j + 1} is incomplete or has an invalid regex.`);
    });
    if (problems.length) errors[key] = problems.join(" ");
    else if (!identity.cookie.trim() && !identity.headers.some((x) => x.value)) warnings[key] = "No session set yet: this column would behave like No session.";
  });
  draft.filters.headerConditions.forEach((c, k) => {
    if (!core.normalizeHeaderCondition(c)) errors[`filters.headerConditions.${k}`] = "Needs a header name (and a valid regex for \"matches regex\").";
  });
  draft.detection.rules.forEach((rule, k) => {
    const normalized = core.normalizeRule(rule);
    if (!normalized || normalized.conditions.length !== rule.conditions.length) {
      errors[`detection.rules.${k}`] = "Every condition needs a valid value (numbers in range, valid regex, header name where needed).";
    }
  });

  for (const el of document.querySelectorAll("[data-error]")) {
    const key = el.dataset.error;
    el.textContent = errors[key] || warnings[key] || "";
    el.style.color = errors[key] ? "" : "var(--warn)";
  }
  return Object.keys(errors).length === 0;
}

// ---------- save ----------

function setDirty(value, message) {
  dirty = value;
  $("save").disabled = !value;
  $("discard").disabled = !value;
  const status = $("save-status");
  status.className = value ? "dirty" : "";
  status.textContent = message || (value ? "Unsaved changes" : "All changes saved");
}

async function save() {
  if (!validate()) {
    $("save-status").className = "error";
    $("save-status").textContent = "Fix the highlighted problems before saving.";
    return;
  }
  // The switch, pause state and consent belong to the popup; never change them here.
  const { enabled, paused, consentAccepted, ...patch } = clone(draft);
  await send({ type: "updateSettings", patch });
  await load();
  setDirty(false, "Saved");
}

$("save").addEventListener("click", save);
$("discard").addEventListener("click", load);
document.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === "s") {
    event.preventDefault();
    if (dirty) save();
  }
});
window.addEventListener("beforeunload", (event) => {
  if (dirty) event.preventDefault();
});
browser.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !changes.settings) return;
  if (!dirty) load();
  else saved = core.normalizeSettings(changes.settings.newValue);
});

// ---------- backup ----------

$("export").addEventListener("click", () => {
  const data = core.exportSettings(saved, $("export-secrets").checked);
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = h("a", { href: url, download: `crosscheck-settings-${new Date().toISOString().slice(0, 10)}.json` });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

$("import").addEventListener("click", () => $("import-file").click());
$("import-file").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  const status = $("import-status");
  try {
    if (file.size > 2 * 1024 * 1024) throw new Error("The file is too large to be a Crosscheck settings file.");
    const imported = core.importSettings(await file.text(), saved);
    imported.enabled = saved.enabled;
    imported.paused = saved.paused;
    imported.consentAccepted = saved.consentAccepted;
    await send({ type: "replaceSettings", settings: imported });
    await load();
    status.style.color = "var(--ok)";
    status.textContent = `Imported ${imported.identities.length} user(s) from ${file.name}.`;
  } catch (error) {
    status.style.color = "var(--err)";
    status.textContent = `Import failed: ${error.message}`;
  }
});

$("open-history").addEventListener("click", async () => {
  const url = browser.runtime.getURL("results.html");
  const tabs = await browser.tabs.query({});
  const existing = tabs.find((t) => t.url && t.url.startsWith(url));
  if (existing) {
    await browser.tabs.update(existing.id, { active: true, url: `${url}#history-${Date.now()}` });
  } else {
    await browser.tabs.create({ url: `${url}#history-${Date.now()}` });
  }
});

$("reset").addEventListener("click", () => {
  $("reset").hidden = true;
  $("reset-confirm").hidden = false;
});
$("reset-no").addEventListener("click", () => {
  $("reset").hidden = false;
  $("reset-confirm").hidden = true;
});
$("reset-yes").addEventListener("click", async () => {
  await send({ type: "replaceSettings", settings: { ...core.DEFAULT_SETTINGS, consentAccepted: saved.consentAccepted } });
  $("reset").hidden = false;
  $("reset-confirm").hidden = true;
  await load();
  setDirty(false, "Reset to defaults");
});

load();
