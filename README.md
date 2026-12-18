# Vault PWA – read-only companion

Vault PWA opens the desktop application's encrypted `.vault` file from Google Drive. It requires the Master Password to unlock or refresh. PIN, biometric unlock and password rotation are intentionally unavailable in this candidate; the previous local shortcut design must not be re-enabled.

## Using the PWA

1. Open the trusted HTTPS deployment, install the PWA in Chrome if supported, then connect to Google Drive (read-only consent).
2. Search by exact filename or the beginning of its name (the default is `passwords`, matching the usual `passwords.vault`). If several matching `.vault` files are available, explicitly select the intended file. One matching file is selected automatically and shown before unlocking. Enter the Master Password. Refresh reads the same selected file by its stable Drive ID, not whichever backup was most recently modified.
3. An authenticated encrypted snapshot can be used after a reload or offline. Reconnecting to Google or choosing sign-out clears the local snapshot; first ensure a recoverable encrypted backup exists elsewhere. The app warns before a Google reconnect with an existing snapshot.
4. Favorites changed in the PWA are temporary. Update the desktop vault separately. Clipboard clearing is best effort; system clipboard histories, screenshots and browser extensions are outside the app's control.

## Security model and limits

- Authenticates Fernet ciphertext before AES-CBC decryption and retains the desktop format (16-byte salt, PBKDF2 SHA-256, 480,000 iterations). Entries are decrypted in memory; no master password, PIN, Google token or entry titles are intentionally written to browser storage. JavaScript cannot guarantee physical memory erasure.
- Stores only authenticated ciphertext and its timestamp in one namespaced storage item, plus the non-secret theme choice. Legacy ciphertext migrates only after successful authentication. A failed quota/write leaves the prior encrypted snapshot intact. Failed online authentication never silently falls back to a stale copy.
- Google OAuth token is memory-only, short-lived, and the callback is matched to a short-lived single-use anti-CSRF state. Only read-only Drive requests are made. The existing browser token flow remains a compatibility measure; migrate to a supported modern authorization design separately. Expired/denied/failed requests fail closed; locked requests are cancelled and stale asynchronous results are ignored.
- The app locks on visibility loss, pagehide, restored back/forward navigation and five minutes' inactivity. Rendering uses text nodes for vault content, and static handlers live in an external script with SHA-384 integrity. A strict script CSP disallows inline script; inline **styles** remain for the existing visual layout. The CSP is defense in depth, not a guarantee against compromise. Use a dedicated HTTPS origin: GitHub Pages paths on a shared origin do not isolate same-origin scripts or storage.
- The service worker caches only the version-matched static shell; authorization requests, arbitrary queries and vault files are never cached by the service worker. It preserves unrelated projects' caches. No remote favicons, third-party fonts, notifications exposing entry titles, or automatic keypress password copying.
- No PIN/biometrics until independently reviewed device-bound key wrapping and compatible authenticator verification have been tested. A device passkey must cryptographically gate access to a secret, not merely display a biometric prompt. Local short PIN storage is not a suitable fallback.

## Development and verification

Run `node --check app.js && node --check sw.js` and `node --test tests/*.test.cjs` with Node.js 22. For a real isolated browser test use `python3 -m pip install -r tests/requirements-browser.txt`, `python3 -m playwright install chromium`, then `python3 tests/browser-acceptance.py .`. The browser acceptance harness uses only a synthetic fixture on loopback and a mock Google Drive API. The CI workflow runs these tests without credentials or deployment privileges. No real vault files should enter this repository.

For deployment, first make and verify a recoverable desktop backup. Test the candidate on a separate HTTPS origin, with a disposable Google account and fixture. Close every old PWA tab/window and clear obsolete site data/service worker after backup. Revoke broad grants from older versions and assess whether critical credentials need rotation. The previous design created exposure potential; no compromise is established by this review. A passing CI run does not replace Android device acceptance, live OAuth testing, desktop recovery validation or independent security review.
