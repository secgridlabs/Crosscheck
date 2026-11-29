"use strict";

const $ = (id) => document.getElementById(id);
const send = (message) => browser.runtime.sendMessage(message);
let state = null;

// Why the switch can't be turned on yet (null when it can).
function blocker(s) {
  if (!s.consentAccepted) return "Accept the authorization notice above first.";
  if (!s.identities.some((i) => i.enabled) && !s.unauthEnabled) return "Add a user to test as (Settings), or enable the no-session replay.";
  if (!s.scope.include.length) return "Nothing is in scope yet. Add the target site in Settings.";
  return null;
}

function render() {
  const s = state.settings;
  const c = state.counters;
  const on = s.enabled;
  const why = blocker(s);

  $("consent").hidden = s.consentAccepted;
  $("toggle").textContent = on ? "ON — click to turn off" : "OFF — click to turn on";
  $("toggle").classList.toggle("on", on);
  $("toggle").setAttribute("aria-pressed", String(on));
  $("toggle").disabled = !on && !!why;
  $("why").textContent = !on && why ? why : "";
  $("state-text").textContent = on ? (s.paused ? "Paused" : "Testing") : "Off";
  $("pause").textContent = s.paused ? "Resume" : "Pause";
  $("pause").disabled = !on;

  const box = $("identities");
  box.replaceChildren();
  for (const identity of s.identities) {
    const label = document.createElement("label");
    label.className = "check";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.checked = identity.enabled;
    input.dataset.id = identity.id;
    const swatch = document.createElement("span");
    swatch.className = "swatch";
    swatch.style.background = identity.color;
    label.append(input, swatch, document.createTextNode(`${identity.label}${identity.name ? " · " + identity.name : ""}`));
    box.append(label);
  }
  const unauth = document.createElement("label");
  unauth.className = "check";
  const ui = document.createElement("input");
  ui.type = "checkbox";
  ui.checked = s.unauthEnabled;
  ui.dataset.id = "unauth";
  unauth.append(ui, document.createTextNode("No session"));
  box.append(unauth);
  if (!s.identities.length) {
    const p = document.createElement("p");
    p.className = "small muted";
    p.style.margin = "2px 0";
    p.textContent = "No pasted users yet. Add them in Settings.";
    box.prepend(p);
  }
  $("multiplier").textContent = state.multiplier
    ? `Each request is replayed ${state.multiplier}× (User 1 is your browser session).`
    : "Nothing to replay with.";

  $("c-apis").textContent = c.apis;
  $("c-bypassed").textContent = c.bypassed;
  $("c-uncertain").textContent = c.uncertain;
  $("c-enforced").textContent = c.enforced;
  $("c-skipped").textContent = c.skippedRows + c.failedOriginals + c.deduped;
  $("c-skipped").parentElement.title = `${c.skippedRows} not replayable, ${c.failedOriginals} failed or not modified (304) for User 1, ${c.deduped} duplicates`;
  $("c-queue").textContent = c.queue + c.running;

  const warnings = [];
  if (!s.scope.include.length) warnings.push(["", "Scope is empty, so nothing is tested."]);
  if (s.filters.allowUnsafeMethods || s.filters.unsafeAllowList.length) {
    warnings.push(["", "State-changing requests (POST/PUT/PATCH/DELETE) are being replayed. They may create, change or delete real data as each pasted user."]);
  }
  if (!state.privateAllowed && s.scope.windows !== "normal") warnings.push(["", "Private windows aren't captured until you allow Run in Private Windows for Crosscheck in about:addons."]);
  if (state.queueFull) warnings.push(["error", "The replay queue was full, so some requests weren't tested."]);
  if (state.bodiesDiscarded) warnings.push(["", "Older response bodies were discarded to save memory."]);
  $("warnings").replaceChildren(...warnings.map(([kind, text]) => {
    const div = document.createElement("div");
    div.className = `note ${kind}`;
    div.textContent = text;
    return div;
  }));
}

async function refresh() {
  state = await send({ type: "getState" });
  render();
}

$("toggle").addEventListener("click", async () => {
  await send({ type: "toggle" }).catch(() => {});
  refresh();
});

$("pause").addEventListener("click", async () => {
  await send({ type: state.settings.paused ? "resume" : "pause" });
  refresh();
});

$("consent-box").addEventListener("change", async (event) => {
  if (event.target.checked) await send({ type: "updateSettings", patch: { consentAccepted: true } });
  refresh();
});

$("identities").addEventListener("change", async (event) => {
  const id = event.target.dataset.id;
  if (!id) return;
  if (id === "unauth") {
    await send({ type: "updateSettings", patch: { unauthEnabled: event.target.checked } });
  } else {
    const identities = state.settings.identities.map((i) => (i.id === id ? { ...i, enabled: event.target.checked } : i));
    await send({ type: "updateSettings", patch: { identities } });
  }
  refresh();
});

$("open-results").addEventListener("click", async () => {
  await send({ type: "openResults" });
  window.close();
});

$("settings").addEventListener("click", async () => {
  await browser.runtime.openOptionsPage();
  window.close();
});

refresh();
setInterval(refresh, 1000);
