# Crosscheck — Authorization Tester for Firefox

**For authorized security testing only.** Crosscheck finds broken access control (IDOR, privilege escalation, missing authentication) while you browse normally. It replays each request you make as other users and with no session, then compares the responses side by side.

Version 1.1.1 · Firefox 115+ · Manifest V2 · no data collection · no runtime dependencies

**[→ Install from Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/crosscheck-authorization-test/)**

Source, issues and releases: [github.com/SecGridLabs/Crosscheck](https://github.com/SecGridLabs/Crosscheck)

![Crosscheck popup: replaying as three users plus No session, with live counts of APIs tested, bypassed and enforced](docs/screenshots/popup.png)

![Results matrix: one row per API, one column per user, each cell showing the verdict, status and size](docs/screenshots/results.png)

*Screenshots are from real testing; the target's host names, API paths and data are masked.*

---

## Contents

1. [How it works](#how-it-works)
2. [Install](#install)
3. [Quick start](#quick-start)
4. [Features](#features)
5. [History: saved sessions](#history-saved-sessions)
6. [How verdicts are decided](#how-verdicts-are-decided)
7. [Detector rules](#detector-rules)
8. [Match and replace](#match-and-replace)
9. [Filters: what gets tested](#filters-what-gets-tested)
10. [Settings reference](#settings-reference)
11. [Legal and responsible use](#legal-and-responsible-use)
12. [Safety design](#safety-design)
13. [Permissions](#permissions)
14. [Privacy](#privacy)
15. [Known limitations](#known-limitations)
16. [Troubleshooting](#troubleshooting)
17. [Development](#development)
18. [Testing](#testing)
19. [Releasing](#releasing)
20. [License](#license)

---

## How it works

| Name | Who | Where their session comes from |
| --- | --- | --- |
| **User 1** | Whoever is logged in **in this browser** (usually the most privileged account) | Nothing to configure: their real requests are the baseline |
| **User 2 … User 11** | Other accounts (manager, customer, another customer…) | You paste each one's `Cookie` and/or `Authorization` (or other) header. Up to 10 |
| **No session** | An anonymous visitor | Crosscheck removes every session header |

While User 1 browses, for every in-scope request:

1. Crosscheck records the request and User 1's response.
2. It quietly replays the same request in the background as **each pasted user**, in column order, and once with **no session**.
3. It compares each replay with User 1's response:
   - ✕ **Bypassed** (red): this user got the same data as User 1.
   - ✓ **Enforced** (green): this user was correctly blocked.
   - ? **Uncertain** (amber): needs a human look, or a detector rule.
4. The **Results** tab shows a matrix: one row per API, one column per user.

User 1's browsing is unaffected: same speed, same session, never logged out, never switched to another user.

```
API                        User 1 (browser)  User 2 · Manager   User 3 · Alice     No session        Result
GET  /api/orders/1001      200 · 5.1 KB      ✕ 200 · 99% same   ✕ 200 · 99% same   ✓ 401             ✕ Authz bypass
GET  /api/admin/users      200 · 12 KB       ✓ 403              ✓ 403              ✓ 401             ✓ OK
GET  /admin                200 · 30 KB       ✓ 302 → /login     ✓ 302 → /login     ✓ 302 → /login    ✓ OK
GET  /api/report           200 · 2.0 KB      ? 200 · 81% same   ? 200 · 81% same   ✓ 401             ? Check
```

## Install

**[Install from Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/crosscheck-authorization-test/)** — reviewed and signed by Mozilla, and it updates itself.

**Recommended:** in `about:addons` → Crosscheck, set **Run in Private Windows** to **Allow** if you want private-window traffic tested.

**From source (development):** open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on…**, and pick `src/manifest.json` (or the zip that `npm run build` writes to `dist/`). Firefox removes a temporary add-on when it closes, together with its settings and saved History, so install from Firefox Add-ons if you want History to survive a restart.

## Quick start

1. **Log in as User 1** (e.g. admin) in a normal Firefox tab.
2. Open the Crosscheck popup, tick **"I am authorized to test the sites I put in scope"**, then click **Settings**.
3. Under **Users to test as**, click **+ Add user**. Paste the other user's session into the paste box and click **Fill from paste**. You can paste a `Cookie: …` line, an `Authorization: Bearer …` line, or a whole header block copied from developer tools. Repeat for each user.
4. Under **Scope & filters → Include**, add the target, e.g. `app.example.com`. **Nothing is tested until the scope has an entry.**
5. Click **Save changes**, then turn Crosscheck **ON** in the popup.
6. Browse the app as User 1. Open **Results** from the popup to watch the matrix fill in.

![Settings: one card per user with label, colour, cookie mode, a paste box, headers and match-and-replace rules](docs/screenshots/settings.png)

To check a pasted session works, click **Test this user** on its card: it replays a recent request and shows the status and similarity.

---

## Features

### Capture and replay
- **Every in-scope request is replayed** as each enabled pasted user (in column order) and with no session, at a gentle pace (2 at a time, 150 ms apart by default).
- **Request bodies are rebuilt exactly:** raw bodies byte for byte, URL-encoded forms with key order and repeated keys kept. Multipart forms are rebuilt from Firefox's parsed fields (see [limitations](#known-limitations)).
- **Duplicates are skipped:** the same method + URL (sorted query, cache-buster parameters ignored) + body is tested once per session.
- **Pause / resume:** pausing stops new capture, lets running replays finish and holds the queue. Switching off clears the queue.
- **Right-click** a page or link to **"Replay this page/link with Crosscheck"**. It first fetches the URL as User 1 for a baseline, then replays it as everyone, using the User 1 session last seen in the same kind of window (normal or private) and container as the tab you right-clicked. You can also right-click **"Add this site to Crosscheck scope"**.

### Results tab (the comparison matrix)
- One row per API. Columns: **User 1 (browser)**, then **User 2, 3, …** in your order, then **No session**, then the row **Result**.
- Each cell shows the verdict (icon + colour + word), status code, response size, % same as User 1, redirect target, a "low confidence" marker, and "✎ N rule(s)" when match/replace changed the request. Hover for the reason.
- **Group by endpoint**: `/api/orders/1001` and `/api/orders/1002` become one `GET /api/orders/{id}` row that shows each column's worst verdict and expands to the individual requests.
- **Filters:** overall verdict chips with counts; per-column filter ("rows where *User 3* is Bypassed"); URL search; method and host filters; "hide low-confidence".
- **Sort** by any column (verdict severity, then status, then size), by time, method or path.
- **Columns:** show or hide any column; drag column headers to reorder the view (your settings order isn't changed). The API and User 1 columns stay put when you scroll sideways.
- **Keyboard:** ↑ ↓ ← → move between cells, Enter opens details, Space selects, Esc closes details.
- **Stays smooth with 5,000 rows × 11 columns** (rows are rendered on demand).
- **Live:** cells fill in as replays finish; your selection and scroll position are kept.

### Side-by-side detail view

![Detail view: the same request as User 1 (200 with data) and as each other user and No session (401)](docs/screenshots/detail.png)

- One pane per column, in matrix order, each showing the **exact request that was sent** (method, URL, headers, body) and the **response** (status, headers, body). Parts changed by match/replace are highlighted.
- Session values (Cookie, Authorization, your session header names, and every header a pasted user or a match-and-replace header rule sets) are masked until you tick **Reveal secrets**.
- **Pretty JSON** toggle per pane (bodies are always shown as text, never rendered as HTML).
- **Sync scrolling** of response bodies across panes.
- **Diff** any two columns (User 1 vs the clicked column by default), with added/removed lines highlighted and a "differences only" mode.
- Per pane: **Copy as curl** (those session values are included only after "Reveal secrets"), **Replay this cell again**, **Add detector from this response** (prefilled from the status and any text you've selected).
- A **note** per request, included in exports.

### Users (up to 10)
- Label (auto "User N", following the column order, unless you rename it), display name, colour, enable/disable, reorder (drag or ↑ ↓), duplicate, delete.
- **Cookie mode:**
  - *Replace* (default): send only this user's cookies.
  - *Merge*: start from User 1's cookies and override any with the same name. Only safe when this user's cookies use the same names as User 1's session cookies.
- Any number of extra headers (e.g. `Authorization`, `X-Api-Key`).
- Per-user [match and replace](#match-and-replace) rules.

### Exports
- **CSV** (current view or all rows): per-column status, size, similarity, verdict and reason for any number of users. Cells are guarded against spreadsheet formula injection. CSV never contains header values, so it never contains secrets.
- **HTML report**: a single self-contained file with no scripts, containing a summary, the matrix, and every request/response side by side. Bodies are cut to 20 KB each. Every session value (the same headers as above, including those of users removed since) is redacted everywhere it appears (headers, bodies, URLs, notes) unless you tick "Include cookies and tokens".
- **Settings backup**: export/import JSON. Secrets (cookies, header values and match-and-replace replacement values) are left out unless you opt in. An import without secrets keeps your current ones, including the replacement value of the same rule.

### History
- **Auto-save** (on by default) keeps every result in a saved **session** in this Firefox profile, so results survive a browser restart. Turn it off and on from the results page or Settings.
- **History…** on the results page lists your sessions: load, rename, delete. See [History: saved sessions](#history-saved-sessions).

### Toolbar
- Colour icon when on, grey when off. A red badge counts APIs with at least one bypass. The tooltip reads "Crosscheck: ON — 3 bypassed of 41 APIs, 4 users".
- The popup has the switch (disabled, with the reason, until consent, a user or no-session replay, and a scope are in place), pause, per-user enable checkboxes, the replay multiplier ("each request is replayed 4×"), live counters, warnings, and buttons for Results and Settings.

---

## History: saved sessions

Crosscheck keeps your results in a local database (IndexedDB in your Firefox profile), grouped into **sessions**. A session is one stretch of testing: everything you capture from one **Clear** to the next.

History lasts across Firefox restarts when Crosscheck is [installed permanently](#install). A temporary add-on's History is removed when Firefox closes.

**Auto-save (on by default).** Each new or changed result is written to the current session about a second later. That includes new replays, re-evaluations, notes and Replay again. Close Firefox, come back tomorrow, and your results are still there under **History…**.

**Turning it off.** Untick **Auto-save results** in the History panel (or Settings → History). Results then stay in memory only, and the header shows how many are unsaved. Click **Save now** to write them. Turning auto-save back on saves anything unsaved straight away.

**The History panel** (results page → **History…**):

| Action | What it does |
| --- | --- |
| **Load** | Replaces the matrix with that session. New captures are then added to it, so you can carry on where you left off. If the matrix has results that aren't saved, you're asked first: *Load anyway*, *Save first, then load*, or *Cancel*. |
| **Rename** | Gives the session your own name. Leave it empty to go back to the automatic name (`main host · date`). |
| **Delete** | Removes the session and its results for good (asks first). The session you're working in can't be deleted: Clear first. |
| **Delete all other sessions** | Keeps only the current one. |
| **Save now** | Writes everything not yet saved. |

**Clear starts a new session.** The old one stays in History (anything pending is saved first). When the matrix is empty, the page offers your last saved session with a **Load it** button.

**What is saved:**
- Everything you see: every row, every cell's status, verdict, reason, similarity and timing, the request and response headers and bodies, request bodies (so **Replay again** works on a loaded session), and your notes.
- **Session values are not saved by default.** The values of Cookie, Authorization, your session header names, and every header a pasted user sets are stored as `[not saved in history]`. User 1's `Set-Cookie` values are too. Replays from a loaded session use the sessions in Settings, so they still work. Values that weren't saved are left out of those replays, never sent as the placeholder. So on a loaded session, *Merge* cookie mode can't include User 1's other cookies, and a header only User 1 sent isn't replayed. Header names a user sets through match-and-replace rules count as that user's session headers too, even after the user is removed from Settings. Tick **Keep cookies and tokens in saved results** (Settings → History) to keep them. That setting applies to results saved from then on.
- Response bodies are saved as they are. If an app echoes a token in a body, that token is saved.
- **Results captured in private windows are not saved** unless you tick **Also save results captured in private windows**. The header and the panel say how many weren't saved.
- If response bodies are dropped from memory to stay under the memory cap, the saved copies keep them.
- A saved row that still had replays running is loaded with those cells marked *skipped (not finished before the session was saved)*. Use Replay again to finish them.

**Limits:**
- Up to **50 sessions** by default (1–500); the oldest are deleted first.
- Optionally, delete sessions older than *N* days.
- The session you're working in is never deleted automatically.
- A session mirrors the matrix: rows dropped by **Max rows kept** are dropped from the session too. A session saved with more rows than your current Max rows kept still loads in full; the oldest rows are dropped once you capture more. You're told when that applies.
- The History panel shows how much disk Crosscheck uses. If the disk fills up, auto-save stops with a clear message, keeps everything pending in memory, and resumes after you delete old sessions and click **Save now**.
- If IndexedDB is unavailable (for example, Firefox set to never remember history), Crosscheck says so and keeps results in memory only.

**Users removed since.** Loading a session whose users have since been deleted from Settings still shows their column, marked *(removed)*, with the saved results. Only current users are replayed.

---

## How verdicts are decided

Every replay is compared with **User 1's response to the same request**. The first matching step wins:

1. **Your detector rules** for this column ([below](#detector-rules)).
2. **401 or 403** → Enforced.
3. **Redirect to a login page** (Location matches the login regex) → Enforced.
4. **Both 2xx:**
   - similarity ≥ 0.95 and length ratio ≥ 0.95 → **Bypassed** ("same response as User 1");
   - similarity ≥ 0.60 → Uncertain ("similar response");
   - otherwise continue.
5. **Body says "access denied", "forbidden", "please log in" and similar** → Enforced.
6. **404/410** while User 1 got 2xx → Enforced, *low confidence* (the app may hide resources as "not found").
7. **400/422** and User 1's request carried an anti-CSRF token → **Uncertain**. The token, not access control, may have blocked the replay, so this is never reported as Enforced.
8. **5xx** → Uncertain ("server error").
9. **Both 2xx but different** → Enforced, *low confidence* (e.g. each user sees their own profile).
10. Anything else → Uncertain.

**Similarity** is the overlap of 5-word sequences (or 5-character sequences for short bodies) after removing things that change on every load: timestamps, epoch numbers, UUIDs, long hex strings, and CSRF/nonce/token values in HTML inputs and JSON. Your own "ignore" regexes are applied too. Binary bodies compare by SHA-256.

A **row's** result is its worst cell: Bypassed > Uncertain > Error > Enforced > Skipped. A bypass in the No session column is labelled **Authentication bypass**; in a user column, **Authorization bypass**.

All thresholds and regexes are editable in **Settings → Detection**.

## Detector rules

Rules run before the built-in steps and the first matching rule wins. Each rule has:
- a name and an on/off switch;
- the columns it applies to (all, or chosen users and/or No session);
- an outcome: ✓ Enforced or ✕ Bypassed;
- "all" or "any" conditions must match.

| Condition | Matches when |
| --- | --- |
| Status is one of | status is in the list, e.g. `302,401` |
| Body contains | case-insensitive text match |
| Body matches regex | regex (skipped on bodies over 1 MiB; the cell notes it) |
| Redirect target matches | regex on `Location` |
| Header exists / contains / matches regex | on a named response header |
| Length less / greater than | response size in bytes |
| Length differs from User 1 by more than % | |
| Similarity to User 1 below / above | 0–1 |

Each condition can be negated (NOT). **Re-evaluate** recomputes every verdict from stored responses **without sending anything**. The quickest way to make a rule: select text in a response in the detail view, then click **Add detector from this response**.

## Match and replace

Per user, an ordered list of rules applied **only to that user's replays**, after their session is set:

| Target | Effect | Example |
| --- | --- | --- |
| URL | find → replace in the full URL | `/users/1001/` → `/users/1003/` to request your own vs someone else's records |
| Header | replace in a header's value; with an empty "find", add or overwrite the header | set `X-Tenant-Id` to `2` |
| Body | find → replace in text bodies | swap a CSRF token: regex `"csrf":"[^"]*"` → `"csrf":"<this user's token>"` |

Rules can use regexes with `$1` groups. A URL rule that would change the origin (scheme, host or port) is refused, and the cell shows `match-replace-changed-origin`. Body rules skip binary and rebuilt-multipart bodies (with a note).

## Filters: what gets tested

A request is tested only if **all** of these pass:

1. Crosscheck is on and not paused, and at least one user (or No session) is enabled.
2. **Scope:** host:port is on the include list and not the exclude list. An empty include list tests nothing. Patterns: `example.com`, `*.example.com` (domain and subdomains), `api-*.example.com`, `example.com:8443`, `10.0.0.0/8`, `[::1]:8080`, `#` comments.
3. **Method:** GET, HEAD and OPTIONS by default. POST, PUT, PATCH and DELETE need "Replay state-changing requests" (with confirmation) **or** a matching line on the **unsafe-method allow-list**, e.g. `POST /api/search`, `PUT /api/drafts/*`.
4. **Request type:** pages, frames, XHR/fetch, other (images, scripts, fonts, beacons etc. never). Optionally "only XHR/fetch".
5. Not a **static file** (extension list, editable).
6. Optional **URL include/exclude regexes**.
7. **Header conditions:** request or response header exists / is missing / contains / matches regex.
8. **Window/container scope:** all, normal only or private only, plus optional containers.
9. User 1's request **carried a session** (on by default).
10. User 1 **didn't get an error** (status < 400), by default.

## Settings reference

Stored in `browser.storage.local` under `settings`, validated on every load and import.

| Key | Default | Meaning |
| --- | --- | --- |
| `consentAccepted` | `false` | Authorization notice accepted |
| `enabled` / `paused` | `false` | Master switch / paused |
| `identities` | `[]` | Up to 10 users (label, name, color, enabled, cookie, headers, cookieMode, matchReplace) |
| `unauthEnabled` | `true` | No-session column |
| `sessionHeaderNames` | `Cookie, Authorization` | Stripped from User 1's request before a user's values are added |
| `scope.include` / `scope.exclude` | `[]` | Host patterns |
| `scope.windows` / `scope.containers` | `all` / `[]` | Window and container scope |
| `filters.methods` | `GET, HEAD, OPTIONS` | Allowed methods |
| `filters.allowUnsafeMethods` / `filters.unsafeAllowList` | `false` / `[]` | State-changing replays |
| `filters.types`, `onlyXhr`, `staticExtensions`, `urlInclude`, `urlExclude`, `headerConditions`, `requireSession`, `skipFailedOriginals`, `volatileParams` | see [Filters](#filters-what-gets-tested) | |
| `detection.*` | 0.95 / 0.95 / 0.60, default regexes | Thresholds, regexes, ignore list, rules |
| `limits.concurrency` / `intervalMs` / `timeoutMs` | 2 / 150 / 15000 | Replay pace |
| `limits.maxBodyBytes` / `maxReplayBodyBytes` | 2 MiB / 1 MiB | Kept response / replayed request size |
| `limits.maxResults` | 1000 | Rows kept (100–5000) |
| `limits.dedupe` / `keepReplayTag` | `true` / `false` | |
| `history.autoSave` | `true` | Save results to History as they arrive |
| `history.keepSecrets` | `false` | Keep session header values in saved results |
| `history.savePrivate` | `false` | Also save results captured in private windows |
| `history.maxSessions` | `50` | Sessions kept (1–500), oldest deleted first |
| `history.retentionDays` | `0` | Delete sessions older than this many days (0 = never) |

Saved results live in a separate IndexedDB database (`crosscheck-history`), not in `storage.local`. See [History](#history-saved-sessions).

## Legal and responsible use

**Crosscheck is a security testing tool. Use it only against systems you are authorized to test.**

Crosscheck sends real requests to real servers using sessions you supply. Running it against an application you do not have permission to test is likely to be unlawful: unauthorized access to a computer system is a criminal offence in most jurisdictions, regardless of intent or of whether any data was changed.

### Before you turn it on

You should be able to point to one of these:

- a signed penetration testing agreement or statement of work covering the target;
- a bug bounty programme whose published scope includes the target, and testing that stays inside that scope's rules;
- written authorization from the system owner; or
- an application you own, or one running on infrastructure you control.

"I work here" is not by itself authorization. Internal applications usually still need sign-off from the owning team, and many organizations require testing to run only against staging environments.

The consent checkbox in the popup is a deliberate speed bump, not a legal shield. Ticking it is your assertion that the above is true.

### Things that carry extra risk

- **State-changing replays.** Turning on POST, PUT, PATCH and DELETE replays means Crosscheck will create, modify or delete real data, as other users, without asking again per request. Use the per-path allow-list instead, and only against an environment you are allowed to change. This is off by default for a reason.
- **Other people's sessions.** You are responsible for how you obtained each pasted cookie or token, and for handling it accordingly. Test accounts created for the engagement are the safe answer; a colleague's or customer's live session is not.
- **Scope.** The include list is the only thing standing between your testing and someone else's server. Use exact hosts, keep the list tight, and re-check it before each session. An entry like `*.example.com` can be broader than you intend.
- **Production data.** Captured responses may contain personal data. Saved History and HTML exports hold response bodies in full. Treat them as you would any other evidence from an engagement, and delete them when the engagement closes.

### Findings

If Crosscheck finds a real bypass, report it through the programme's or the owner's disclosure process. Do not use the access it reveals to read, copy or alter data beyond what is needed to demonstrate the issue.

### No warranty

Crosscheck is provided under the [MIT License](LICENSE), **without warranty of any kind**. A verdict of *Enforced* is not proof that an endpoint is secure — see [How verdicts are decided](#how-verdicts-are-decided) and [Known limitations](#known-limitations). The authors accept no liability for any use of this tool, authorized or otherwise.

## Safety design

- **Consent first:** the switch can't be turned on until you confirm you're authorized.
- **Nothing in scope = nothing tested.**
- **No state-changing replays by default.** Turning them on needs an inline confirmation, and the popup shows an amber warning while they're on. The per-path allow-list is the safer alternative.
- **Never replayed:** the extension's own pages, `about:`, `data:`, `blob:`, `file:`, WebSockets, beacons, pings, CSP reports, speculative connections.
- **Session isolation:**
  - Replays are sent with `credentials: "omit"`, so they never send or store browser cookies.
  - Every `Set-Cookie` on a replay response is removed before Firefox sees it.
  - The replay's whole header list is replaced with exactly what that column should send.
  - User 1's cookie jar and login are never touched.
- **No loops:** replays are tagged and recognized, so they're never captured as new requests.
- **Gentle by default:** 2 concurrent, 150 ms apart, 15 s timeout (all adjustable, capped at 6 concurrent).
- **Memory caps:** 1,000 rows and about 150 MiB of bodies. Older bodies are dropped first (verdicts kept), then older rows.
- **Results stay on this computer:** with auto-save on they're kept in IndexedDB in your Firefox profile, with session values left out by default and private-window results not saved. With auto-save off they're in memory only. Delete sessions from History at any time.
- **No logging** of bodies or secrets.
- Request and response content is always shown as text: never `innerHTML`, never rendered.

## Permissions

| Permission | Why |
| --- | --- |
| `webRequest`, `webRequestBlocking` | See User 1's requests; rewrite replay headers; strip `Set-Cookie` from replays |
| `webRequestFilterResponse` | Read User 1's response bodies (`filterResponseData`) while passing them through unchanged |
| `<all_urls>` | webRequest and replays on whatever target you put in scope |
| `storage` | Settings |
| `menus` | Right-click replay and add-to-scope |
| `contextualIdentities`, `cookies` | List containers and read each request's container for the container filter |
| `clipboardWrite` | Copy as curl |
| `unlimitedStorage` | Keep saved sessions (History) from being evicted when the disk is under pressure, and allow large sessions. Firefox shows it as "Store unlimited amount of client-side data". |

No `tabs`, `history`, `downloads` or `notifications` permission is requested.

## Privacy

Crosscheck collects and sends nothing anywhere. The only network requests it makes are the replays you cause by browsing (or by clicking Replay/Test), and they go to the targets you put in scope. Pasted sessions and saved results are stored only in this Firefox profile. See [PRIVACY.md](PRIVACY.md).

## Known limitations

- **Cache validators** (`If-None-Match`, `If-Modified-Since`, `If-Match`, `If-Unmodified-Since`, `If-Range`) are never copied into replays, so a server can't answer `304` and hide a bypass. A `304 Not Modified` from User 1 isn't tested; the next full response is.
- **Multipart forms and file uploads.** Firefox gives extensions only the parsed field values of a `multipart/form-data` request: no original boundary, no file contents. A file field appears simply as its file name. So multipart bodies are rebuilt from the fields with a fresh boundary, file contents can't be replayed, and every multipart replay is marked **low confidence** with a note. Raw bodies that contain a file part are skipped (`file-upload`).
- **WebSocket** messages aren't replayed.
- **Request signing, nonces and single-use tokens** make replays fail for reasons unrelated to access control. Such cells usually show as Uncertain; use match/replace or detector rules.
- **Pasted cookies are sent as a raw header,** so `SameSite`/`Secure`/`Path` attributes don't apply to them.
- **Background replays don't run inside containers.** They don't need to, because no browser cookies are used.
- **Proxies:** replays go through whatever proxy Firefox applies to add-on background traffic. If you use the Detour proxy switcher and want replays in your proxy history, tick Detour's "Proxy Firefox's own background traffic". Turn on "Keep the X-Crosscheck-Replay header" to tell replays apart there.
- **History is per Firefox profile.** Sessions can't be exported and re-imported as a whole yet; use the CSV or HTML export to share results. Removing the add-on (including a temporary add-on when Firefox closes) deletes its saved sessions.
- **Values a match-and-replace rule writes into the URL or body** are saved as they are; only header values are redacted.
- **Re-evaluating a loaded session** can't see session header values that weren't saved, so a detector rule that tests the *contents* of a redacted header (for example "Set-Cookie contains …") won't match on loaded rows.
- **Merge cookie mode** can't tell which of User 1's cookies are session cookies. It only overrides cookies with the same name.
- Very large responses are kept up to 2 MiB (configurable), and only the first 256 KiB is compared.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| Switch is greyed out | The popup says why: accept the notice, add a user (or enable No session), and add a scope entry. |
| Nothing appears in Results | Is the host:port exactly in scope (`app.test:8443` vs `app.test`)? Did User 1's request carry a session? Is it a static file or a filtered type? |
| Every user shows Bypassed | Check the pasted sessions with **Test this user**. Expired sessions often return the same public page. |
| Lots of Uncertain | Add a detector rule (select the tell-tale text, then **Add detector from this response**), or an ignore regex for dynamic content. |
| CSRF-protected actions are Uncertain | Expected. Use a body/header match/replace rule to put the user's own token in. |
| POST requests aren't tested | State-changing replays are off by default. Use the allow-list for safe endpoints. |
| Private windows not tested | Allow Run in Private Windows in about:addons and check the window scope. |

---

## Development

Requirements: Firefox, Node.js 20+, and Python 3.9+ for the end-to-end tests.

```sh
npm test            # unit tests (node:test, no dependencies)
npm run coverage    # line coverage per file (targets: lib 95%, background 80%)
npm run mutation    # breaks each critical behaviour on purpose; tests must fail
npm run lint        # Mozilla's add-on linter (web-ext 8.3.0, pinned)
npm run build       # dist/crosscheck_authorization_tester-<version>.zip
```

**Architecture:**
- **Logic modules** (`src/lib/`): all pure functions, also loaded by the Node tests.
  - `core.js`: settings, scope, filters, endpoints, dedupe, paste helper.
  - `body.js`: request-body rebuild.
  - `matchreplace.js`: match/replace rules.
  - `detect.js`: normalization, similarity, rules, verdicts.
  - `diff.js`: Myers line diff.
  - `export.js`: CSV/HTML.
  - `curl.js`: copy as curl.
  - `history.js`: saved-session rows (serialization, redaction, restore), naming and pruning, plus the IndexedDB backend (and an in-memory one for tests).
- **`src/background.js`** connects them to Firefox: webRequest capture with `filterResponseData`, the replay queue, header rewrite and cookie stripping, the results store (the workspace), auto-save and History, the context menu and the message API.
- **Pages:** `popup`, `results` and `options` never write storage themselves. They message the background, which is the single writer.

## Testing

| Layer | What | Command |
| --- | --- | --- |
| Unit (156 tests) | Every logic module, plus `background.js` running against a simulated Firefox (webRequest pipeline and fetch): isolation, queueing, limits, right-click, re-evaluate, auto-save, load, storage-full and private-window handling | `npm test` |
| Coverage | Per-file line coverage from V8 data | `npm run coverage` |
| Mutation check | 51 deliberate breakages of critical behaviours (20 of them in History); each must make a test fail | `npm run mutation` |
| Lint | Mozilla's validator | `npm run lint` |
| End-to-end (51 tests + screenshots) | Real Firefox with the extension, against a deliberately vulnerable local app (`tests/e2e/target_app.py`: 4 accounts, about 20 endpoints, a request log). Includes the full expected verdict matrix, session isolation, every Results-tab feature, exports, settings, right-click, memory caps, performance, and History (survives an add-on restart, no tokens on disk, the History panel, private windows, 5,000-row save/load, HTML in session names, every cancel path, typing during auto-save) | see below |

End-to-end setup:

```sh
python3 -m venv .venv && .venv/bin/pip install -r tests/e2e/requirements.txt
# geckodriver v0.35.0 for your platform: https://github.com/mozilla/geckodriver/releases/tag/v0.35.0
.venv/bin/python tests/e2e/run_e2e.py --geckodriver /path/to/geckodriver            # src/
.venv/bin/python tests/e2e/run_e2e.py --geckodriver /path/to/geckodriver --addon dist/crosscheck_authorization_tester-1.1.1.zip
.venv/bin/python tests/e2e/run_e2e.py --geckodriver /path/to/geckodriver --only-screenshots   # light/dark screenshots
```

The test app listens on `0.0.0.0:18200` (in scope) and `:18201` (out of scope) and is reached via the machine's LAN IP. Never run it on an untrusted network.

## Releasing

1. Bump `version` in `src/manifest.json` and `package.json`; add a `CHANGELOG.md` entry.
2. Run `npm test && npm run mutation && npm run lint && npm run build`, then run the end-to-end suite on `src/` and on the built zip.
3. Upload the zip as a new version of the [listed add-on](https://addons.mozilla.org/en-US/firefox/addon/crosscheck-authorization-test/): addons.mozilla.org → Developer Hub → Crosscheck → **Upload New Version**. Mozilla reviews and signs it, and existing users update automatically.
4. Keep the add-on ID `crosscheck@authz-tester` unchanged across releases.
5. Tag the release on GitHub and attach the signed `.xpi`.

## License

[MIT](LICENSE)
