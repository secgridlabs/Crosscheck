# Contributing to Crosscheck

Thanks for taking an interest. Issues, ideas and pull requests are all welcome.

Crosscheck is a security testing tool. Please read [Legal and responsible use](README.md#legal-and-responsible-use) before working on it, and never develop or test against an application you are not authorized to test — `tests/e2e/target_app.py` is a deliberately vulnerable local app built for exactly this purpose.

## Getting set up

Crosscheck has **no runtime dependencies and no build step**. The `src/` folder is the extension; it is what ships.

Requirements:

- Firefox (115 or newer)
- Node.js 20+ — unit tests, coverage, mutation checks, lint and packaging
- Python 3.9+ — end-to-end tests only

```sh
git clone https://github.com/SecGridLabs/Crosscheck.git
cd Crosscheck
npm test            # 156 unit tests, no install needed
```

There is no `npm install` step, because there are no dependencies.

## Running it

```sh
npx --yes web-ext@8.3.0 run --source-dir src
```

Or load it by hand: open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → pick `src/manifest.json`. Note that a temporary add-on loses its settings and saved History when Firefox closes.

## Before you open a pull request

```sh
npm test          # 156 unit tests must pass
npm run coverage  # line coverage per file (targets: lib 95%, background 80%)
npm run mutation  # 51 deliberate breakages; each must make a test fail
npm run lint      # Mozilla's add-on validator, the same checks AMO runs
```

For a change that touches capture, replay, History or the results page, also run the end-to-end suite:

```sh
python3 -m venv .venv && .venv/bin/pip install -r tests/e2e/requirements.txt
# geckodriver v0.35.0: https://github.com/mozilla/geckodriver/releases/tag/v0.35.0
.venv/bin/python tests/e2e/run_e2e.py --geckodriver /path/to/geckodriver
```

The suite runs against `tests/e2e/target_app.py`, a local vulnerable app with 4 accounts and about 20 endpoints. It listens on `0.0.0.0:18200` and `:18201` and is reached via your machine's LAN IP — **never run it on an untrusted network.**

## How the code is laid out

- **`src/lib/`** is all pure functions, loaded by the Node tests as well as the extension:
  - `core.js` — settings, scope, filters, endpoints, dedupe, paste helper
  - `body.js` — request-body rebuild
  - `matchreplace.js` — match/replace rules
  - `detect.js` — normalization, similarity, rules, verdicts
  - `diff.js` — Myers line diff
  - `export.js` — CSV/HTML
  - `curl.js` — copy as curl
  - `history.js` — saved-session rows, naming, pruning, IndexedDB backend
- **`src/background.js`** connects them to Firefox: webRequest capture with `filterResponseData`, the replay queue, header rewriting and cookie stripping, the results store, auto-save, menus and the message API.
- **`popup`, `results` and `options`** never write storage themselves. They message the background, which is the single writer.

Keep new logic in `src/lib/` where you can — it is the part that is cheap to test.

## What we look for

Crosscheck replays real requests with real sessions, so a few rules are not negotiable:

- **Session isolation is sacred.** Replays use `credentials: "omit"`, `Set-Cookie` on a replay response is stripped before Firefox sees it, and User 1's cookie jar is never touched. A change that weakens any of these needs a very good argument and a test.
- **Secrets stay redacted by default** in History, exports, Copy as curl and the detail pane. If you add a surface that can show a header value, it must honour the same masking.
- **Nothing becomes state-changing by default.** Unsafe methods stay behind the opt-in and the allow-list.
- **Never render captured content as HTML.** Request and response bodies are always shown as text — no `innerHTML`, no exceptions.
- **New behaviour comes with a test**, and critical behaviour should also get a mutation in `tests/sabotage.js` so we know the test actually catches it.
- **Don't add dependencies**, and no minified or generated code. Keeping every shipped line readable is what makes an AMO review of a tool with these permissions possible.

Keep pull requests focused on one thing.

## Reporting bugs

Open an issue at <https://github.com/SecGridLabs/Crosscheck/issues>. Useful details: Firefox version, OS, the verdict you got versus the one you expected, and whether the request was replayed at all.

**Please redact hostnames, paths, cookies and response bodies from the target you were testing.** A minimal reproduction against a throwaway app is always better than a real one.

**Found a security issue in Crosscheck itself? Please don't open a public issue** — see [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE).
