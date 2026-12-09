# Nova

A full-stack social app: accounts, profiles, friends, direct messages, groups, realtime chat and presence.

**Stack:** Node 20+, Express, SQLite (better-sqlite3), server-side sessions, WebSockets (`ws`). One page front end in `index.html`.

## Run locally
```bash
npm install
npm start          # http://localhost:3000
```
In development (`NODE_ENV` not `production`) an empty database is seeded with demo accounts
(`edwin@nova.local` … password `nova123`). Production never seeds them.

## Environment variables
| Variable | Purpose |
|---|---|
| `SESSION_SECRET` | **Required in production.** Long random string. The server refuses to start without it. |
| `NOVA_DATA_DIR` | Where `nova.sqlite` and `sessions.sqlite` live. Must be a persistent disk in production (`/var/data` on Render). |
| `NOVA_PURGE_DEMO=true` | One-time: deletes any `@nova.local` demo accounts on startup. Remove it afterwards. |
| `NOVA_SEED_DEMO=true` | Force demo seeding (never use in production). |

## Deploy on Render
`render.yaml` defines the web service, a 1 GB persistent disk and a health check at `/api/health`.
SQLite needs the disk, which needs a paid instance; the free tier loses all data on every deploy.

## Security notes
- Passwords: bcrypt. Sessions: httpOnly, SameSite=Lax, Secure in production, regenerated on login.
- Only `index.html` is served; source and database files are never exposed.
- Profile text and images are validated on the server; the UI escapes everything it renders.
- Rate limits on login/signup, messages and friend requests (in-memory, per instance).

## Before a large public launch
Email verification and password reset, blocking/reporting/moderation, Postgres instead of SQLite
(needed for more than one server instance), object storage for images, user-created groups,
automated tests and error monitoring.
