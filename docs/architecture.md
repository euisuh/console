# Architecture

## Overview

```
Browser
  └─ /credential?service=notes   ← auth gate
       POST /notes/api/auth
            │
       notes-backend (Flask)
       reads NOTES_CREDENTIAL, signs cookie with NOTES_SESSION_SECRET
            │
         200 OK + notes_session cookie (HttpOnly)
            │
       /notes                         ← nginx auth_request → /notes/api/session
       localStorage['ej_notes_enc']   ← AES-GCM ciphertext (never leaves browser)
```

## Request routing

```
nginx (port 80)
  ├─ /notes, /notes/*, /notes-app.jsx  → auth_request; 401 → 302 /credential?service=notes
  ├─ /credential                       → public/credential/index.html (public)
  ├─ /notes/api/auth                   → notes-backend:8080, rate-limited 5r/m
  └─ /notes/api/*                      → notes-backend:8080 (Flask)
```

## Auth flow

1. User visits `/credential?service=notes`
2. `credential-app.jsx` renders the login form
3. On submit: `POST /notes/api/auth` with `{id, password}`
4. Flask compares against `NOTES_CREDENTIAL` (fallback `KEYRING_CREDENTIAL`) in constant time; on success sets `notes_session`, a signed, HttpOnly, Secure, SameSite=Strict cookie valid 12 h
5. The browser derives the AES-GCM key from the password (PBKDF2-SHA256, 600k iterations, salt in `localStorage['ej_notes_salt']`) and stores the raw key in `sessionStorage['ej_notes_key']`, then goes to `/notes`
6. nginx calls `/notes/api/session` via `auth_request` for `/notes`, `/notes/*` and `/notes-app.jsx`; 204 serves the file, 401 redirects to the login page
7. `notes-app.jsx` imports the key; if the tab has no key it sends the user back to the login page to re-enter the passphrase

## Notes storage

`localStorage['ej_notes_enc']` holds `{v, iv, ct}`, the AES-GCM encryption of the notes JSON array. Legacy plaintext `ej_notes` is migrated on first load and removed after a successful round-trip. A blob that does not decrypt shows a locked screen and is never overwritten.

## Save behaviour

- Changes debounce 800 ms, then encrypt and write; writes are serialized so an older snapshot never overwrites a newer one
- `visibilitychange` (hidden), `pagehide` and `beforeunload` start a flush of pending edits; because encryption is async this is best-effort

## No-build frontend

React 18 + Babel standalone loaded from unpkg CDN. JSX transpiled in-browser. No npm, no bundler, no build step.

## Container layout

```
docker-compose.yml
  notes-nginx (nginx:alpine)
    COPY public/ → /usr/share/nginx/html/
    port 127.0.0.1:8088:80
    depends_on: notes-backend

  notes-backend (python:3.12-slim + flask + gunicorn)
    backend/app.py
    NOTES_CREDENTIAL, NOTES_SESSION_SECRET from .env
    port :8080 (internal only)
```
