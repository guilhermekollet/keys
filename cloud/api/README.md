# Keys Cloud API

Stores what Keys devices seal and never holds a key that opens it. The format and the checks devices make are in `Sources/KeysCore`; the plan is in `.claude/plans/keys-cloud.md` (local).

## What it checks
- **Shapes and sizes** of everything devices send (KeysCore's JSON, byte lengths, canonical base64).
- **The chains**: a vault version or device list is taken only if it is the next one (number one up, naming the hash of the head, at an epoch no lower), so two devices can't both write version N. The hash is computed exactly as KeysCore does (`cloud/vectors` keeps the two in step).
- **Sign-in**: the login secret (a key derived from the master password and the account secret key) hashed with scrypt, plus an authenticator code (TOTP), each code good once; ten failures make the account wait 15 minutes; attempts are limited per address. An email without an account gets made-up values that stay the same, so the API doesn't say whether one exists.
- Envelopes are replaced all at once and never at a lower epoch, so after a rotation the old ones are gone.

It doesn't read or judge what's sealed, and doesn't check signatures: devices do, and don't trust the server with it.

## Endpoints (`/v1`)
| | |
|---|---|
| `POST /signup/start`, `/signup/finish` | Account id, salt and authenticator seed; then the login secret, a code, the envelopes and the first device list |
| `POST /login/start`, `/login/finish` | Salt and rounds for an email; then login secret and code, for a session |
| `POST /logout`, `GET /account`, `GET /sessions`, `DELETE /sessions/:id` | Sessions (Bearer token) |
| `GET`/`PUT /envelopes` | The vault key, sealed per way in |
| `GET /vault?after=N`, `POST /vault` | Vault versions |
| `GET /devices?after=N`, `POST /devices` | Device lists |
| `POST`/`GET /deliveries`, `DELETE /deliveries/:id` | Keys sent to one device (a rotation) |
| `POST /pairing`, `PUT`/`GET /pairing/:id/:slot`, `DELETE /pairing/:id` | The pairing relay: commitment, challenge, request, delivery |

## Running
```bash
pnpm install
pnpm test        # PGlite: no database to set up
DATABASE_URL=postgres://… SECRETS_KEY=$(openssl rand -base64 48) pnpm build && pnpm start
```

Environment: `DATABASE_URL`, `SECRETS_KEY` (32+ characters; encrypts authenticator seeds at rest), `PORT` (3480), `WEB_ORIGIN` (the web app's https origin, once it exists), `SESSION_DAYS` (30), `AUTH_PER_MINUTE` (10).
