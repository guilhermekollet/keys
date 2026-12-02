# Keys Cloud API

Stores what Keys devices seal and never holds a key that opens it. The format and the checks devices make are in `Sources/KeysCore`; the plan is in `.claude/plans/keys-cloud.md` (local).

## What it checks
- **Shapes and sizes** of everything devices send (KeysCore's JSON, byte lengths, canonical base64).
- **Who signed it**: each device registers its signing key when it signs in, proving it holds it (a signed, timestamped statement). Vault versions, device lists and deliveries are taken only when signed by the device whose session sends them. The server can't judge whether a device *should* be trusted (devices check the list themselves), but a stolen session token alone can't write anything.
- **The chains**: a vault version or device list is taken only if it is the next one (number one up, naming the hash of the head), so two devices can't both write version N. Epochs are capped: a vault version no higher than the newest device list, a device list at most one above it, so nobody can jam the chain at an epoch no device holds. The hash is computed exactly as KeysCore does (`cloud/vectors` keeps the two in step).
- **Sign-in**: the login secret (a key derived from the master password and the account secret key) hashed with scrypt, plus an authenticator code (TOTP), each code good once. Codes are counted only after a correct login secret, ten per 15 minutes, reserved atomically, so a stranger can't lock anyone out and parallel requests can't try more. Attempts are also limited per address (behind `TRUST_PROXY_HOPS` proxies). An email without an account gets made-up values that stay the same and the same answer to a wrong secret, so the API doesn't say whether one exists.
- **Confirmation for what can't be undone**: replacing envelopes, ending another session and removing a device ask again for the login secret and a fresh code.
- Envelopes are replaced all at once, exactly at the newest device list's epoch.
- **Room**: 256 MiB per account (`QUOTA_MIB`), at most 500 deliveries waiting, reads capped at 8 MiB per request. Old vault versions go once every registered device has gone past them (asking for what follows N says a device holds N); the head always stays. A device that never comes back holds them until it is removed.

### What the apps must do
- **Removing a device**: write the device list without it (under the rotated key) first, then call `POST /devices/:id/remove` with the new envelopes, under one confirmation. Until the server forgets its key, a removed device can still post a correctly signed next version; devices refuse it, but it would block the chain.
- **Pairing**: any session of the account can open a channel, which closes the one open before (a nuisance at worst: only the opener's session and the token holder write to it).

It doesn't read what's sealed: devices open it, check every signature against the device list, and don't trust the server with any of it.

## Endpoints (`/v1`)
| | |
|---|---|
| `POST /signup/start`, `/signup/finish` | Account id, salt and authenticator seed; then the login secret, a code, the device's proof, the envelopes and the first device list |
| `POST /login/start`, `/login/finish` | Salt and rounds for an email; then login secret, code and the device's proof, for a session |
| `POST /logout`, `GET /account`, `GET /sessions` | Sessions (Bearer token) |
| `POST /sessions/:id/end`, `POST /devices/:id/remove` | End another session, or remove a device and its sessions (with confirmation) |
| `GET`/`PUT /envelopes` | The vault key, sealed per way in (`PUT` with confirmation) |
| `GET /vault?after=N`, `POST /vault` | Vault versions |
| `GET /devices?after=N`, `POST /devices` | Device lists |
| `POST`/`GET /deliveries`, `DELETE /deliveries/:id` | Keys sent to one device (a rotation) |
| `POST /pairing`, `PUT`/`GET /pairing/:id/:slot`, `DELETE /pairing/:id` | The pairing relay: commitment, challenge, request, delivery |

## Running
```bash
pnpm install
pnpm test        # PGlite: no database to set up
TEST_DATABASE_URL=postgres://… pnpm test   # or against a real Postgres (a database per test)
DATABASE_URL=postgres://… SECRETS_KEY=$(openssl rand -base64 48) pnpm build && pnpm start
```

Environment: `DATABASE_URL`, `SECRETS_KEY` (32+ characters; encrypts authenticator seeds at rest), `PORT` (3480), `WEB_ORIGIN` (the web app's https origin, once it exists), `SESSION_DAYS` (30), `AUTH_PER_MINUTE` (10), `TRUST_PROXY_HOPS` (1: how many proxies in front set `X-Forwarded-For`; 2 behind Cloudflare and Traefik. The API's port must not be published, or a client could be the first hop and choose its own address), `QUOTA_MIB` (256).
