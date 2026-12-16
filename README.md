# Giftarino

A self-hosted gift list with per-user accounts, a SQLite database, and a responsive browser interface.

## Run locally

Install Python dependencies in a virtual environment, then start the development server:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
mkdir -p data
export GIFTARINO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export GIFTARINO_DB="$PWD/data/giftarino.sqlite3"
export GIFTARINO_COOKIE_SECURE=false
flask --app server run --host 127.0.0.1 --port 8000
```

Create a local administrator in a second terminal using the same database path:

```sh
GIFTARINO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')" \
GIFTARINO_DB="$PWD/data/giftarino.sqlite3" \
.venv/bin/flask --app server create-admin YOUR_USERNAME
```

Then open <http://127.0.0.1:8000>. For local development, secure cookies are disabled because localhost is plain HTTP. Keep them enabled behind the HTTPS Caddy route.

## Homelab deployment

Giftarino runs as one independently managed Docker Compose application on Pileated. The app joins the existing external `web` network under the `giftarino-frontend` alias. SQLite data is stored at `/srv/data/giftarino` on the host.

1. Check out this repository under `/srv/apps/giftarino`.
2. Create the persistent data directory and make it writable by the container user (UID 10001):

   ```sh
   sudo install -d -o 10001 -g 10001 -m 0700 /srv/data/giftarino
   ```

3. Create a local `.env` from `.env.example`. Set `GIFTARINO_SECRET_KEY` to the output of `openssl rand -hex 32`. Keep `.env` out of Git.
   Restrict its permissions with `chmod 600 .env`.
4. Start the app:

   ```sh
   docker compose -f compose.yaml -f compose.pileated.yaml up -d --build
   ```

5. Create the initial administrator from the server console. This does not require opening the site or enabling public sign-up:

   ```sh
   docker compose -f compose.yaml -f compose.pileated.yaml exec giftarino flask --app server create-admin YOUR_USERNAME
   ```

   If the account already exists, use `promote-admin YOUR_USERNAME` instead. The account name and password are entered interactively; the password is not stored in the command history.

6. Back up the database with SQLite's online backup API before including it in the homelab's Restic backup:

   ```sh
   docker compose -f compose.yaml -f compose.pileated.yaml exec giftarino flask --app server backup-db
   ```

   The command writes a consistent snapshot under `/srv/data/giftarino/backups/`. Schedule it before the host's Restic run and include that directory in the backup set; retain old snapshots according to the homelab retention policy. Verify a restore before relying on the backup.

7. Add a Caddy site in the homelab ingress configuration:

   ```caddyfile
   giftarino.johnthompson.io {
       encode zstd gzip
       reverse_proxy giftarino-frontend:8000
   }
   ```

   The hostname is proposed; DNS and the live Caddy configuration still need to be updated separately.

The container does not publish a host port. It expects Caddy to be the trusted reverse proxy and enables secure, HttpOnly, SameSite=Lax session cookies. Giftarino is a single-instance app using a local SQLite database; the database must stay on local Pileated storage. Schedule the backup command before Restic and include `/srv/data/giftarino/backups/` in the homelab backup set. The current homelab documentation does not establish that this new path is already covered.

## Accounts and data

- Users create an account with a unique username and a password of at least 12 characters. Passwords are stored as Werkzeug password hashes, not plaintext.
- Gift records are scoped to the signed-in account in the API. Users cannot list, edit, or delete another account’s records.
- Public account creation is disabled by default. An administrator adds accounts from the Users page and gives each person a temporary password; the person must change it at first sign-in. Public sign-up can be explicitly enabled with `GIFTARINO_ALLOW_SIGNUP=true`, but is not needed for normal account management.
- Use `promote-admin USERNAME` from the server console to grant an existing account administrator access. Admin accounts can add standard users; they cannot grant administrator access from the web panel.
- Password recovery is an operator action: run `docker compose -f compose.yaml -f compose.pileated.yaml exec giftarino flask --app server reset-password USERNAME` on the host and follow the hidden password prompts.
- Use **Export** and **Import** in the app to move or back up gift lists. To export ideas from the earlier local-only version, open `http://localhost:8000/export-local.html` in the browser that holds the old list, download the JSON, then use **Import** in the hosted app. Import adds records and leaves existing gifts alone.
- The first visit after sign-in may also offer to import gifts from the same browser's old `localStorage`.
- Gift owners can share individual gifts or select several gifts and share them with another account by username. Shared users can view and edit gifts; only the owner can remove access or delete them. Email-based password recovery is not implemented.

## Features

- Gift ideas with multiple recipients and givers, events, shops, status, wrapping, and comments
- Views by recipient/giver, shop, and wrapping type
- Search, filters, and one-click shopping and wrapping actions
- SQLite persistence on the homelab host
- JSON import/export and a consistent SQLite backup command
- Authenticated API with CSRF protection, secure session cookies, input validation, and sign-in throttling
