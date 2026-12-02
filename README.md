# WaterNodes Bot Panel

A self-hosted Node.js panel for registering users, importing public GitHub repositories, and managing Python or Node.js bot containers. The first account created becomes the administrator. Only administrators can create or delete bots; an administrator can grant and revoke access for registered users.

## Requirements

- Node.js 20 or newer
- Docker Engine and the Docker CLI
- Git
- Run the panel as a dedicated, unprivileged Linux user with permission to use Docker

> **Trust boundary:** Docker access is effectively host-level access. Only trusted administrators should be able to create bots or import repositories. Bot source code runs in containers with CPU, memory, process, capability, and filesystem restrictions, but containers are not a complete security boundary. Bot containers have outbound network access, and their source directories are writable by the bot. Do not expose the Docker socket to bot containers.

## Run locally

```sh
npm install
APP_SECRET="$(openssl rand -base64 48)" npm start
```

Open `http://localhost:3000` and create the first account. That account becomes the administrator. Create later accounts with **Sign up**, then share a bot with their registered email address.

The first account is granted administrator access, so keep the panel private until you have created it. For development over plain HTTP, cookies are not marked `Secure`. In production, set `NODE_ENV=production` and serve the panel behind an HTTPS reverse proxy. The panel listens on `0.0.0.0`; restrict network access until TLS and firewall rules are configured.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `APP_SECRET` | Required | Random secret of at least 32 bytes. Keep it stable: it protects sessions and encrypts saved bot environment variables. |
| `PORT` | `3000` | HTTP port |
| `DATA_DIR` | `./data` | SQLite database and bot source directories |
| `NODE_ENV` | — | Set to `production` to enable secure cookies by default |
| `COOKIE_SECURE` | Based on `NODE_ENV` | Override the cookie `Secure` attribute with `true` or `false` |

Back up `APP_SECRET` and `DATA_DIR` together. Losing or changing the secret makes saved bot environment variables unreadable.

## Bot behavior

- Create bots from a starter template or a public `https://github.com/owner/repository` URL.
- Node.js repositories need a `start` script, a `package.json` main file, or `index.js`, `main.js`, or `bot.js`.
- Python repositories need `main.py` or `bot.py`.
- `package.json` dependencies and `requirements.txt` dependencies are installed inside temporary resource-limited containers before launch.
- Runtime containers are limited to 256 MB RAM, 0.5 CPU, and 128 processes. Their root filesystem is read-only except for `/tmp`; only that bot's source directory is mounted.
- Environment variables are encrypted in SQLite. They are passed to the runtime container and are never displayed again by the panel.
- Users with access can start, stop, view logs, and change environment variables for a shared bot. Administrators can manage every bot.
- Email addresses are not verified in this MVP. Only share bots with accounts whose identity you have confirmed.

## Validation

```sh
npm run check
```
