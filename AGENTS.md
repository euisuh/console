# AGENTS.md

Workflow pointer for AI agents working in this repo.

## Repo

**euisuh/notes** — local-first markdown scratchpad with auth gate

## Key paths

| Path | Purpose |
|------|---------|
| `public/notes/index.html` | Notes app shell (self-contained CSS) |
| `public/notes-app.jsx` | Full notes app |
| `public/credential/index.html` | Auth gate shell |
| `public/credential-app.jsx` | Auth gate — SERVICES registry (notes only) |
| `backend/app.py` | Flask auth: `/notes/api/auth`, `/notes/api/session`, `/notes/api/logout` |
| `backend/test_app.py` | Backend unit tests |
| `tests/gate_test.sh` | End-to-end nginx gate test |
| `nginx.conf` | Routing and server-side gate (auth_request) |
| `docker-compose.yml` | Container orchestration |

## Rules

- Never commit `.env`
- No build tools — frontend is CDN React 18 + Babel standalone
- Auth uses `NOTES_CREDENTIAL` (`identifier:password`, fallback `KEYRING_CREDENTIAL`) and `NOTES_SESSION_SECRET`
- Access is enforced by nginx `auth_request`; never gate on client-side flags
- Any logic/feature/config change → feature branch + PR, never direct to `main`
