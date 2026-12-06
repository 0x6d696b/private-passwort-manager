# Private Vault Client

Hostnames and paths in this public guide are examples; use your private deployment configuration.

An initial browser client for the existing single-owner backend. It supports passkey enrollment/login, another passkey registration, vault initialization/unlock, encrypted entry creation/editing/deletion, and a cryptographically random 24-character password generator. No frontend framework, external CDN, analytics, service worker, localStorage, or IndexedDB is used.

## Everyday use

1. **Sign in:** choose your passkey provider. If your iPhone cannot find a synced Google passkey, enable Chrome in iOS AutoFill & Passwords. Use the same HTTPS hostname on all devices; the sign-in screen includes this guidance.
2. **Unlock:** enter the existing master password. On first setup, choose and confirm a unique master password of at least 16 characters. The passkey and master password remain separate; this interface does not add passkey-based decryption.
3. **Find or add an account:** search visible entry titles/usernames and select an entry to view its read-only details. Use **Copy** beside the username or password; copying a password does not reveal it. Empty fields cannot be copied. Choose **Edit entry** to enable changes and the delete action, or **New password** to create an entry immediately. **Generate a strong password** fills a random 24-character password; save to keep it. Saving returns to read-only details. **Cancel** while editing reloads the saved version; **Close** leaves the details view. Discarding edits and deleting an entry require confirmation.

Copy uses the browser's HTTPS Clipboard API only after a click. If clipboard access is denied or unavailable, the UI offers manual-copy guidance without exposing the value in an error or status message. It does not read the clipboard, copy automatically, or attempt to clear it. A copied value may remain in OS clipboard history or sync to other devices after the vault locks; an already-started copy request cannot be revoked by locking. Locking clears the app's fields and suppresses late copy feedback, not the system clipboard.

The status message and header show whether you are signed out, locked, or unlocked. The desktop list/editor layout stacks on small screens. Locking always clears entry summaries, search text, editor fields, and master-password fields, including when a password was revealed. Automatic locking still discards unsaved work without a prompt: after five minutes, when the tab is hidden, or on page exit. No search terms or decrypted summaries are persisted. **Passkeys & access** contains the additional-passkey action and multi-device guidance; it does not display a device inventory.

## Build and test

Use Node.js 20 or newer (Node 24 is recommended):

```sh
cd client
npm install --ignore-scripts  # first checkout: create and review package-lock.json
npm audit --audit-level=low
npm test
npm run build
```

Once the lockfile exists, use `npm ci --ignore-scripts` for subsequent installs and CI. Commit the lockfile. The only direct dependency is exactly pinned `libsodium-wrappers-sumo`; its sumo build provides Argon2id. Build copies the package's UMD distributions into `dist/vendor/`; no remote requests happen at browser runtime. Do not substitute a CDN.

Build before building the proxy container: its Dockerfile copies `client/dist/`. CI tests/builds the client before container validation. The browser is served by Caddy on the same origin as `/api/*`; backend routes and their security headers remain separate. Never serve the client from an unrelated development origin or relax backend origin checks. In the configured Jenkins installation, merge the passing PR into `main` to rebuild and deploy both containers automatically; see [Jenkins setup](../deploy/jenkins.md). Manual image transfer remains available for installations without that pipeline.

## Encryption format and boundaries

The master password is independent of the login passkey. Argon2id v1.3 derives a 32-byte wrapping key with a random 16-byte salt, 64 MiB memory, three iterations, and parallelism one. A random 32-byte vault key is wrapped with XChaCha20-Poly1305 and a random 24-byte nonce. The envelope matches backend version 1. Existing allowlisted 128/256 MiB envelopes are also accepted; arbitrary parameters are rejected before deriving a key.

Wrapped-key associated data is UTF-8 JSON of `["private-vault",1,"key",owner,vault,kdf,salt]`, with KDF keys ordered `algorithm,version,memory_kib,iterations,parallelism`. Entry associated data is UTF-8 JSON of `["private-vault",1,"entry",owner,vault,entry,nextRevision]`. UUIDs use canonical lowercase strings. All binary API fields are canonical unpadded base64url. Entries contain exactly title, username, password, URL, and notes, encrypted together. Fresh random nonces are generated for every encryption; ciphertext includes the authentication tag. Revision conflicts never silently overwrite records or trigger blind retries.

The dedicated worker retains the key; it does not return it to the UI. It wipes byte buffers where feasible. Locking terminates the worker and clears UI entries and editor fields. It locks after five minutes of unlock time, on tab hiding, and on page exit. JavaScript strings, browser snapshots, OS memory, and previously displayed plaintext cannot be reliably erased. Rendering uses DOM text and form values, never HTML interpolation from entries. Nothing automatically opens stored URLs or copies secrets to a clipboard.

This protects stored vault content against a database-only disclosure and detects ciphertext/context tampering. A compromised browser, extension, operating system, or server that delivers malicious client code can steal unlocked data/master passwords. CSP and worker isolation do not remove that trust boundary. Full-state rollback/deletion is not prevented by AEAD; independent checkpoints and backups remain necessary. Login alone does not decrypt the vault, and neither an administrator nor the age backup identity can recover entries without the master password. There is no master-password reset or migration of synthetic test envelopes.

## First browser validation

Trust the Pi's public Caddy root CA in the browser/OS after verifying its identity, and open `https://vault.home.arpa/` without certificate errors. Use the existing administrator account-provisioning procedure to obtain a short-lived enrollment token; enter it only in the enrollment form. Tokens never go in URLs. Enroll a real passkey, sign in, then create a vault using a unique master password of at least 16 characters. Start with synthetic entries.

Verify enroll/login, wrong-password rejection, creation/edit/deletion, lock and unlock, tab-hide lock, a second browser's revision conflict, reload/login after API restart, and another passkey. Check developer tools for plaintext-free API payloads, absence of persistent browser storage, and CSP/worker errors. Run the disposable container validation after the build. The eight local client tests and static build pass, including real-crypto negative cases and UMD loading in a simulated browser global context. The user-run online npm audit found zero vulnerabilities. Repeat real-device acceptance checks for UI changes; this implementation has not had an independent security review.

The December 6, 2026 interface refresh was additionally checked in headless Chrome at desktop (1280 px) and narrow (390 px) widths using synthetic data, mocked API/passkey responses, the real encryption worker, and the application's restrictive CSP. Checks covered wrong-password rejection, literal rendering of HTML-like entry titles, search/no results, cancel/discard, encrypted save/delete, empty states, manual lock and a simulated tab-hide event, field clearing, and sign-out. This does not replace acceptance testing of the revised UI on a real iPhone/Safari or with a real authenticator. The owner previously verified passkey access from the Mac and iPhone with the prior UI.

Follow-up browser checks covered read-only fields and blocked implicit submission, explicit edit mode, cancel/reload, encrypted create/update returning to details, copy buttons without revealing passwords, empty fields, denied/missing Clipboard API access, direct user activation, and lock during a pending copy. Clipboard writes were intercepted with synthetic data rather than modifying the Mac's real clipboard. Real iPhone clipboard behavior remains a device acceptance check.

Crypto references: [libsodium.js](https://github.com/jedisct1/libsodium.js), [Argon2id API](https://doc.libsodium.org/password_hashing/default_phf), and [XChaCha20-Poly1305](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction).
