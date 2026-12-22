# Nova

A full-stack social app: accounts, profiles, friends, direct messages, user-created groups (owners can transfer or delete them), realtime chat and presence.

**Stack:** Node 20+, Express, SQLite (better-sqlite3), server-side sessions, WebSockets (`ws`). One page front end in `index.html`.

## Run locally
```bash
npm install
npm start          # http://localhost:3000
```
Sign up in the browser to create your first account. There are no built-in demo accounts or groups.

## Environment variables
| Variable | Purpose |
|---|---|
| `SESSION_SECRET` | **Required in production.** Long random string. The server refuses to start without it. |
| `TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN` | Optional. Keep accounts, logins and messages in a hosted Turso database, so they survive restarts on hosts without a disk. Uploaded files are still stored locally. |
| `NOVA_DATA_DIR` | Where `nova.sqlite` and `sessions.sqlite` live. Must be a persistent disk in production (`/var/data` on Render). |
| `NOVA_MEDIA_MAX_MB` | Total storage allowed for profile pictures/banners (default 2048). Uploads are refused beyond this. |
| `NOVA_PURGE_DEMO=true` | One-time: deletes any `@nova.local` demo accounts on startup. Remove it afterwards. |

## Deploy on Render
`render.yaml` defines the web service, a 1 GB persistent disk and a health check at `/api/health`.
SQLite needs the disk, which needs a paid instance; the free tier loses all data on every deploy.

## Profile pictures and banners
Photos (PNG/JPEG/WebP), GIFs (up to 40 MB) and MP4/MOV videos (up to 100 MB) are allowed, and GIFs/videos
can be up to 10 minutes long. Files are stored on disk under `NOVA_DATA_DIR/media` and served to signed-in users
at `/media/<id>`. The server checks the real file type and reads the GIF/MP4 length itself; fragmented MP4s
are rejected because their length can't be read. Small previews (still frames) are used in chat lists and
messages; the animated version plays on profile views. Media needs a persistent disk, like the database.

## Security notes
- Passwords: bcrypt. Sessions: httpOnly, SameSite=Lax, Secure in production, regenerated on login.
- Only `index.html` is served; source and database files are never exposed.
- Profile text and images are validated on the server; the UI escapes everything it renders.
- Rate limits on login/signup, messages and friend requests (in-memory, per instance).

## Before a large public launch
Email verification and password reset, blocking/reporting/moderation, Postgres instead of SQLite
(needed for more than one server instance), object storage for images, group renaming and
member removal, automated tests and error monitoring.

## Messaging features

- Send photos, GIFs and files (up to 25 MB; photos 8 MB, GIFs 15 MB) in DMs and groups. Programs/scripts (`.exe`, `.bat`, `.js`, ...) are blocked.
- Links in messages ask "Open this link?" before opening.
- Delete your own messages for everyone (🗑 on hover). Deleting a message also deletes its attached file.
- Leave any group you joined from the group's side panel. Owners manage/transfer/delete instead.
- Groups have a picture and banner just like profiles (photo, GIF or MP4/MOV up to 10 minutes), set by the owner in Manage group or when creating one. Anyone can open a group profile.
- Files live in `$NOVA_DATA_DIR/attachments` and are only served to members of that conversation.
- Follow people (followers and following counts on every profile). Profiles support any accent color and a backdrop picture/GIF/video behind the profile. Settings > Appearance changes the whole app: colors, background picture and darkness.
- Group owners can add extra text channels (Manage group > Channels); each has its own messages.

## Voice channels and screen sharing

Group owners can add voice channels (Manage group > Channels); new groups get a "Voice" channel automatically. Anyone in the group can click a voice channel to join, mute, share their screen and leave. Up to 8 people per channel. Audio and screens go directly between people (WebRTC); the server only introduces them (`voice.js`).

The default setup uses free public STUN servers. Most networks work, but some strict firewalls or mobile networks need a TURN relay. To use one, set the `NOVA_ICE_SERVERS` environment variable to a JSON list, for example:
`[{"urls":["stun:stun.l.google.com:19302"]},{"urls":"turn:your.turn.host:3478","username":"user","credential":"pass"}]`
