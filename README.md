# notes

A local-first markdown scratchpad. Notes are encrypted in the browser and stored in `localStorage`. The server only checks the login; it never sees note content. No sync, single account.

**Live:** [uiseoya.com/credential?service=notes](https://uiseoya.com/credential?service=notes)

---

## Screenshots

| Auth gate | Notes app |
|-----------|-----------|
| ![Credential gate](docs/screenshots/credential.png) | ![Notes app](docs/screenshots/notes.png) |

---

## Features

- Create, edit, delete, and pin notes
- Full-text search across title and body
- Auto-save with 800 ms debounce, flush on page unload
- Word count and relative timestamps
- Pinned notes sort to top
- Dark / light theme toggle

---

## Stack

| Layer | Technology |
|-------|-----------|
| Frontend | Vanilla HTML + React 18 (UMD) + Babel standalone — no build step |
| Styles | CSS custom properties, dark/light themes |
| Auth backend | Flask 3 + Gunicorn (`/notes/api/auth`, `/notes/api/session`, `/notes/api/logout`) |
| Server | nginx:alpine |
| Container | Docker + Docker Compose |

---

## How it works

```
Browser
  └─ /credential?service=notes      ← login form (public)
       POST /notes/api/auth          ← nginx (rate-limited) → Flask
       200 + Set-Cookie: notes_session (signed, HttpOnly, Secure, SameSite=Strict, 12 h)
       browser derives AES key from the password (PBKDF2) → sessionStorage
       └─ /notes                     ← nginx auth_request → Flask /notes/api/session
            localStorage['ej_notes_enc']  ← AES-GCM ciphertext of all notes
```

Access control is enforced by nginx. `/notes`, everything under `/notes/` (including `/notes/index.html`), and `/notes-app.jsx` are served only when the backend accepts the `notes_session` cookie. Without it nginx answers `302 → /credential?service=notes`. The client does not decide access.

The cookie is signed with `NOTES_SESSION_SECRET` (itsdangerous) and expires after 12 hours. Logging out (`lock` button) clears the cookie and the in-tab key. There is no server-side session store, so a stolen cookie stays valid until it expires or the secret is rotated.

---

## Deploy

### Prerequisites

- Docker + Docker Compose

### Steps

```bash
git clone https://github.com/euisuh/notes.git
cd notes
cp .env.example .env
# Edit .env: set NOTES_CREDENTIAL and NOTES_SESSION_SECRET (see .env.example)
docker compose up -d --build
```

Runs on `127.0.0.1:8088` by default. Reverse-proxy through nginx or nginx-proxy-manager for production TLS.

### Environment variables

| Variable | Description | Default |
|----------|-------------|---------|
| `NOTES_CREDENTIAL` | Login credential (`identifier:password`). The password is also the encryption passphrase. | none (login refused) |
| `NOTES_SESSION_SECRET` | Key that signs the session cookie, ≥ 32 chars. Rotating it signs everyone out. | none (login refused) |
| `NOTES_COOKIE_SECURE` | `0` drops the `Secure` cookie flag, for plain-HTTP testing on a non-localhost host only | `1` |
| `KEYRING_CREDENTIAL` | Deprecated fallback, read only when `NOTES_CREDENTIAL` is unset. Kept so existing `.env` files keep working. | — |

### Health check

```bash
curl http://localhost:8088/notes/api/health
# {"status": "ok"}
```

### Tests

```bash
cd backend && python -m unittest -v          # auth backend unit tests
CRED_ID=... CRED_PW=... tests/gate_test.sh   # end-to-end nginx gate, against a running stack
```

CI (`.github/workflows/ci.yml`) runs both: unit tests, then `docker compose up` and the gate test.

### Local dev

The app needs nginx and the backend; a plain static server no longer works because the notes page is gated. Use `docker compose up --build` and open `http://localhost:8088/credential?service=notes`.

---

## Storage

| Key | Where | Content |
|-----|-------|---------|
| `ej_notes_enc` | localStorage | `{"v":1,"iv":"<b64>","ct":"<b64>"}`: AES-GCM-256 encryption of the notes JSON array |
| `ej_notes_salt` | localStorage | Random 16-byte PBKDF2 salt (per browser) |
| `ej_notes_key` | sessionStorage | Raw AES key for the current tab, set at login, removed by `lock` |

The key is PBKDF2-SHA256 over the login password, 600,000 iterations, with the salt above. The decrypted array has the shape:

```json
[{ "id": "uuid", "title": "string", "body": "string", "pinned": false,
   "createdAt": "ISO 8601", "updatedAt": "ISO 8601" }]
```

On first load after upgrading, plaintext notes in `localStorage['ej_notes']` are encrypted into `ej_notes_enc`; the plaintext key is removed only after the ciphertext decrypts back to the same number of notes.

---

## Structure

```
public/
  notes/
    index.html          # Notes app shell (self-contained CSS + fonts)
  credential/
    index.html          # Auth gate shell
  notes-app.jsx         # Full notes app (served only with a valid session)
  credential-app.jsx    # Auth gate (notes service only)
  favicon.ico / favicon.png / robots.txt
backend/
  app.py                # Flask auth: login, session check, logout
  test_app.py           # Backend unit tests
  requirements.txt
  Dockerfile
nginx.conf              # Routes and gate: /notes (auth_request), /credential, /notes/api/
tests/gate_test.sh      # End-to-end gate test
Dockerfile              # nginx image
docker-compose.yml
.env.example
```

---

## Security notes

- The notes page and script are gated server-side by nginx `auth_request`. Opening `/notes/index.html` directly without a valid session redirects to the login page.
- Login attempts are limited to 5 per minute per client IP (burst 5) by nginx; extra attempts get `429`. Behind a reverse proxy all clients share the proxy's IP, so they share that limit.
- The credential is compared in constant time. It is read from the environment only.
- Notes are encrypted at rest in `localStorage` with a key derived from the login password.
- nginx sends `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy` headers. Gated responses also send `Cache-Control: private, no-store`.
- The credential gate is marked `noindex, nofollow`. `robots.txt` disallows all crawlers.

### Limitations

- The encryption protects data at rest in the browser profile. While a tab is unlocked, the raw key sits in that tab's `sessionStorage` (which browsers may write to disk for session restore), readable by any script running on the page; it is not protected against XSS or a compromised browser.
- Changing the password in `NOTES_CREDENTIAL` makes existing encrypted notes unreadable (the app shows a "could not be decrypted" screen and leaves the data untouched). There is no re-encryption or export flow.
- Clearing site data deletes the salt and the notes together. There is no backup or sync.
- Saves are encrypted asynchronously. An edit made in the last ~800 ms before the tab is closed is flushed on `visibilitychange`/`pagehide` on a best-effort basis and can be lost if the browser tears the page down first.
- If existing plaintext notes cannot be encrypted on first load (e.g. storage full), editing is disabled and the plaintext is kept until a reload succeeds.
- Corrupt-payload backups from before this change (`ej_notes_corrupt_*`) are plaintext and are not migrated.
- Sessions are stateless: logout clears the cookie in that browser, but a copied cookie stays valid until it expires (12 h) or `NOTES_SESSION_SECRET` changes.

---

## License

MIT

## License

MIT, see [LICENSE](LICENSE).
