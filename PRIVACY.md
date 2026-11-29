# Crosscheck privacy policy

Crosscheck does not collect, transmit, sell or share any data.

- **Settings**, including sessions you paste (cookies, tokens), are stored only in your Firefox profile (`browser.storage.local`). They are not synced. They leave your computer only inside a settings export that you create yourself, and secrets (cookies, header values and match-and-replace replacement values) are left out of exports unless you choose to include them.
- **Captured requests and responses** are kept in memory and, while **auto-save** is on (the default), saved to a local database (IndexedDB) in your Firefox profile so you can reopen them later from **History**. They are not synced and never leave your computer except in a CSV/HTML export that you create yourself. Exports redact session values unless you opt in.
  - Saved results leave out session values by default: Cookie, Authorization, your session header names, every header a pasted user sets, and `Set-Cookie` are stored as `[not saved in history]`. You can choose to keep them (Settings → History).
  - Response bodies are saved as they are.
  - Results captured in private windows are not saved unless you allow it in Settings → History.
  - Turn auto-save off to keep results in memory only. Delete any saved session from History at any time. Sessions beyond your limit (50 by default), or older than the number of days you choose, are deleted automatically. Removing the add-on deletes all saved sessions.
- **Network requests made by Crosscheck** are the replays of your own in-scope browsing (and the ones you trigger with Replay, Test this user, or the right-click menu). They go only to the targets you put in scope.
- No analytics, telemetry, remote code or third-party services.
