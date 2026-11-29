# Security policy

## Supported versions

Only the latest released version of Crosscheck receives security fixes. There are no long-term support branches.

| Version | Supported |
| --- | --- |
| 1.1.1 (latest) | ✅ |
| Everything earlier | ❌ |

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through GitHub:

1. Go to <https://github.com/SecGridLabs/Crosscheck/security/advisories/new>
2. Describe the issue, the version you tested, and how to reproduce it.

Please redact anything belonging to a real target — hostnames, paths, cookies, tokens and response bodies. A reproduction against `tests/e2e/target_app.py` or a throwaway app is ideal.

You should get an acknowledgement within a few days. Please give us a reasonable chance to ship a fix before disclosing publicly; we are happy to credit you in the advisory and the changelog unless you would rather stay anonymous.

## What counts as a vulnerability here

Crosscheck handles other people's sessions and the responses they return, so the sharp edges are around isolation and leakage:

- **Session leakage between columns.** A pasted user's cookie or header reaching a replay it does not belong to, or reaching User 1's browser session.
- **Cookie jar contamination.** Any path by which a replay's `Set-Cookie` reaches Firefox, or a replay sends browser cookies despite `credentials: "omit"`.
- **A session reaching the wrong host.** Match-and-replace, a redirect, or any other path that sends a session to an origin other than the one the request was for. Origin-changing URL rules are supposed to be refused.
- **Secrets escaping redaction.** A session value appearing unmasked in saved History, a CSV or HTML export, Copy as curl, or the detail pane without "Reveal secrets" — including for users removed since, and for headers set by match-and-replace rules.
- **Replays escaping scope.** Anything tested that the include list, filters or method rules should have excluded — especially an unsafe method replayed without the opt-in or an allow-list entry.
- **Content injection.** Captured request or response content being rendered or executed anywhere — the results page, the detail view, or the exported HTML report. Bodies must always be treated as text.
- **CSV formula injection** surviving into an export.
- Anything that lets another extension, or a web page, control Crosscheck or read its stored sessions.

## What is out of scope

- **Findings Crosscheck reports about a target application.** Those belong to that application's owner — report them through their disclosure process, not here.
- Detection accuracy. A wrong verdict is a bug, not a vulnerability; open a normal issue. *Enforced* is explicitly not a proof of safety, as [How verdicts are decided](README.md#how-verdicts-are-decided) says.
- Documented limitations in [Known limitations](README.md#known-limitations) — multipart replays, WebSockets, request signing, cache validators, and so on.
- The permissions requested. `<all_urls>`, `webRequestBlocking` and `webRequestFilterResponse` are what the tool needs to do its job, and each is explained in the README.
- Anything that requires an attacker to already have local access to the Firefox profile. Pasted sessions live in `browser.storage.local` and saved results in IndexedDB; both are readable by anyone who can read the profile directory. If that is part of your threat model, turn off auto-save and do not paste long-lived credentials.
- Misuse of the tool against a system you are not authorized to test. That is covered by [Legal and responsible use](README.md#legal-and-responsible-use), not by this policy.

## Scope

This policy covers the Crosscheck extension in this repository. `tests/e2e/target_app.py` is a **deliberately vulnerable** application used to test the extension. Its vulnerabilities are intentional and are not security issues — please do not report them.
