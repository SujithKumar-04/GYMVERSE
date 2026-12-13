# GYMVERSE

Gym and diet tracker: food log with nutrition, weight, workouts, rest, sleep, water, profiles, follow, photo and reel posts.
Everything runs from this folder. **No Claude, no AI, no outside service, no npm packages.**

## Run it

Needs Node.js 22.5 or newer (https://nodejs.org). Then:

    cd gymverse
    node server.js

Open http://localhost:3000. To use it from your phone on the same Wi-Fi, open `http://<your-computer-ip>:3000`.

Settings (environment variables, all optional):

| Variable | Default | Meaning |
|---|---|---|
| PORT | 3000 | Port |
| HOST | 0.0.0.0 | Use 127.0.0.1 to allow this computer only |
| DATA_DIR | ./data | Where the database and uploads live |
| COOKIE_SECURE | 0 | Set to 1 when served over https |
| TRUST_PROXY | 0 | Set to 1 behind nginx or similar, so login limits use the real IP |

## What is in the folder

    server.js        The whole backend: accounts, API, database, uploads
    public/          The website (index.html, shim.js)
    data/app.db      SQLite database (created on first run)
    data/uploads/    Photos and videos users post

## How it works

- Passwords are hashed with scrypt and a random salt on the server. Sessions are random tokens in an HttpOnly cookie (stored hashed in the database, 30 days).
- Login and password reset are rate limited (5 wrong tries, then a 1 minute wait).
- Each user's log (food, weights, workouts and so on) is private and stored in the `kv` table.
- A user can make their profile public. Public profiles, posts and uploaded files are visible only to logged-in users.
- The first account created is the admin. The admin can read weekly reports that users choose to share ("Share with trainer"). Nothing else is visible to the admin through the app.
- Forgotten password: each account gets an 8-character recovery code at signup, shown once. There is no email or SMS, so a lost code means the account cannot be reset (see below to reset by hand).
- Uploads: png, jpeg, webp, gif, mp4, webm, up to 32 MB.

## Backup

Stop the server (or just copy while idle) and copy the whole `data/` folder. Restore by putting it back.

## Put it on the internet

1. Get a small Linux server (any VPS) with Node 22.5+.
2. Copy this folder, run it with `COOKIE_SECURE=1 TRUST_PROXY=1 HOST=127.0.0.1 PORT=3000 node server.js` (use pm2 or a systemd service to keep it running).
3. Put nginx or Caddy in front with a free https certificate (Let's Encrypt). Set the max upload size to 32 MB.
4. Back up `data/` regularly.

Do not expose it without https: passwords would travel in plain text.

## Reset a password by hand (lost recovery code)

Delete the account's row is not needed. Easiest: ask the user to sign up again with a new username, or delete the user in the database:

    node -e "const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync('data/app.db');d.prepare('DELETE FROM users WHERE username=?').run('theirname')"

That also deletes their data.

## Known limits

- Nutrition values in the built-in food list are approximate averages per 100 g. Foods not in the list are entered by hand once (per 100 g) and remembered.
- No AI food recognition, no AI coach (removed so nothing depends on Claude). An AI service could be added later on the server side with your own API key.
- Single server, SQLite: fine for hundreds of users, not a huge community. node:sqlite is marked experimental by Node.
- No email or mobile OTP verification; mobile numbers are only a login name.
- No moderation or report tools for posts yet.
