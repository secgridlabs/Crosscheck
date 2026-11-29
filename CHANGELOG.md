# Changelog

## 1.1.1

Fixed
- The HTML report, Copy as curl and the detail pane now mask every header a pasted user or a match-and-replace header rule sets (for example `X-Api-Key`), as History already did. This includes rows loaded from History and users removed since.
- Settings export without secrets now also clears match-and-replace replacement values. Importing such a file keeps your current value for the same rule.
- Replays no longer send User 1's cache validators (`If-None-Match` and similar), so a server can't answer `304` and hide a bypass. `304` responses from User 1 are no longer captured, so they can't hide the full response through duplicate detection.
- Right-click replay uses User 1's session from the clicked tab's own private window or container.
- Tests: 156 unit tests (7 new), 51 mutations (5 new), 51 end-to-end tests (1 new).

## 1.1.0

History: results are now kept in saved sessions you can reopen later.
- **Auto-save**, on by default: every new or changed result (replays, re-evaluations, notes) is written to the current session about a second later. Toggle it from the results page (History…) or Settings → History; with it off, **Save now** saves on demand, and turning it back on saves anything pending.
- **History panel** on the results page: load, rename and delete sessions; delete all other sessions; disk usage. Loading asks before discarding unsaved results ("Save first, then load"). A loaded session keeps growing as you browse, and Replay again works on its rows.
- **Clear starts a new session**; the previous one stays in History. The empty results view offers your last session.
- Session values (Cookie, Authorization, your session header names, pasted users' headers, Set-Cookie) are not saved unless you opt in. Results from private windows are not saved unless you opt in.
- Up to 50 sessions by default (1–500), with optional deletion after N days; the session in use is never pruned.
- Robustness: writes are atomic and serialized; a full disk stops auto-save with a clear message and keeps everything pending until you free space; bodies dropped from memory stay in the saved copy; replays that were still running when a session was saved load as skipped; stale replies can't change a loaded session; columns of users removed since a session was saved are kept (marked "removed").
- New permission: `unlimitedStorage`, so saved sessions aren't evicted under disk pressure.
- Settings → Backup text updated; README and PRIVACY updated.
- Hardened after an independent edge-case review:
  - A removed user's header values stay redacted when a row is saved again.
  - Match-and-replace header targets are treated as secrets.
  - Replays from a loaded session drop unsaved values instead of sending the placeholder (fixes *Merge* cookie mode after a load).
  - Results that arrive while a session is being read are never wiped silently, and "Save first, then load" is one step.
  - Malformed saved rows load safely, and a replay that fails unexpectedly becomes an error cell instead of staying pending.
  - No deadlock when History actions arrive while History is still opening at startup.
  - No phantom session after a failed first save.
  - Private rows already saved keep updating.
  - Retention also applies while Firefox stays open.
  - The rename field keeps what you type during auto-save, stale confirmations reset when the panel reopens, and Settings → Open History works every time.
- Tests: 149 unit tests (42 new), 46 mutations (20 new), 50 end-to-end tests (7 new, including a restart of the add-on with IndexedDB inspected for leaked tokens, a 5,000-row save/load, and UI edge cases).

## 1.0.0

First release.
- Replays User 1's in-scope requests as up to 10 pasted users and with no session; compares each with User 1's response.
- Results tab: comparison matrix (User 1 | User 2 … | No session | Result), grouping by endpoint, per-column and overall filters, sorting, column show/hide/reorder with sticky first columns, keyboard navigation, live updates, 5,000 × 11 performance budget.
- Side-by-side detail view with exact requests/responses, masked secrets, pretty JSON, synced scrolling, diff between any two columns, copy as curl, replay a cell, add detector from a response, notes.
- Detection: volatile-token normalization, shingle similarity, 10 ordered built-in rules (CSRF-blocked replays never "enforced"), user detector rules with 12 condition types, ignore regexes, re-evaluate without requests.
- Per-user cookie modes and match/replace (URL, header, body; origin changes refused).
- Filters: scope include/exclude, safe methods by default, unsafe allow-list, request types, static files, URL regexes, header conditions, window/container scope, session required, failed originals skipped, dedupe.
- Safety: consent gate, empty scope tests nothing, credentials omitted and Set-Cookie stripped on replays, loop guard, rate limits, memory caps, results in memory only.
- Exports: CSV (formula-safe, no secrets) and a self-contained HTML report (escaped, secrets redacted everywhere).
- Right-click replay and add-to-scope; settings backup with secret handling.
