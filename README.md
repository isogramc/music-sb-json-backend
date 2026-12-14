# music-sb-json-backend

## Authentication

Passwords are stored as bcrypt hashes and are never returned by the API.

| Endpoint | Body | Returns |
| --- | --- | --- |
| `POST /auth/signup` | `{ email, password, fullName, image? }` | `{ user, token }` |
| `POST /auth/login` | `{ email, password }` | `{ user, token }` |
| `GET /auth/me` | header `Authorization: Bearer <token>` | `{ user }` |

- `GET` requests on songs, tracks, challenges and videos are public.
- Creating, editing or deleting songs and tracks needs the `Authorization: Bearer <token>` header, and you can only change your own.
- `/users` is not reachable directly; emails and passwords are stripped from every response.

Set a `JWT_SECRET` environment variable (any long random string) locally in `.env` and on Render.
Without it, a temporary secret is used and everyone is logged out whenever the server restarts.

To convert any plain or old-style passwords in `db.json` to bcrypt hashes: `node scripts/hash-passwords.js`.

## Starter songs

Every new account gets a copy of the songs and tracks in `seed/starter-data.json`, so the app never opens empty.
Existing accounts with no songs can get them with `POST /starter-songs` (logged in). Edit the JSON to change what new users start with.
