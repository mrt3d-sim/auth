# auth

Identity service of MRT3D Sim, in Rust: one sign-in for every app, roles and permissions, and signed tokens.

> **Concept/demo — not an official MRT Jakarta product. All operational data is simulated.**

## What it is

MRT3D Sim is a concept demo of a 3D simulation of an MRT Jakarta station (Bundaran HI). Most of it is open to
everybody; controlling the live simulation and editing content need an account. This repo is the small service behind that
(Axum, Askama, SQLx, PostgreSQL).

**This is a portfolio service.** For one to five accounts, a sign-in inside the content service would do, and a product
would take a ready identity provider. This one exists to show how the pieces work.

How it fits:

- An app sends the browser to `/sign-in?return_to=<its own address>` and gets it back signed in. Only `auth` ever sees
  credentials.
- The access token is a JWT (ES256, 10 minutes) in an `HttpOnly` cookie. [api](https://github.com/mrt3d-sim/api) and
  [cms](https://github.com/mrt3d-sim/cms) verify it with the public key set, without a call.
- It shares a PostgreSQL database with them, but keeps everything in its own schema `auth`.
- When it is down, nobody signs in and the controls stop within 10 minutes. The simulation and the views go on.

## Status

Works: accounts on the command line, sign-in, sessions, tokens, the key set, the audit log. Next: the gRPC interface for the
admin, invitations, set-up links, events, Google sign-in and the account page.

## Run it

Needs only Docker; Rust is not required.

```bash
git clone https://github.com/mrt3d-sim/auth.git && cd auth
docker build -t auth .
docker network create auth-demo
docker run -d --name auth-demo-db --network auth-demo -e POSTGRES_HOST_AUTH_METHOD=trust \
  -e POSTGRES_USER=mrt3d -e POSTGRES_DB=mrt3d postgres:18.1-alpine
docker run -d --name auth-demo --network auth-demo -p 127.0.0.1:8083:8083 \
  -e AUTH_POSTGRES_DSN='postgres://mrt3d@auth-demo-db:5432/mrt3d?sslmode=disable' auth
curl localhost:8083/readyz        # {"checks":{"postgres":"ok"},"status":"ready"}
docker exec -it auth-demo /auth user create --login me --role owner
```

Then open <http://localhost:8083>. After sign-in it sends you to the admin of `cms`, which is not part of this demo;
`localhost:8083/v1/session` shows who you are. Use `localhost` and not `127.0.0.1`: cookies belong to a host name.

The first `curl` can fail for a few seconds while PostgreSQL starts. Clean up:

```bash
docker rm -f -v auth-demo auth-demo-db && docker network rm auth-demo
```

The full stack (simulator, api, cms, web and the others) starts with `make up` in the private companion repo
`platform` (members only).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AUTH_POSTGRES_DSN` | none, required | PostgreSQL URL. Never logged |
| `AUTH_ADDR` | `0.0.0.0:8083` | IP address and port to listen on |
| `AUTH_PUBLIC_ORIGIN` | `http://localhost:8083` | Origin of this service in the browser, and the issuer in its tokens. With `https` the cookies are `Secure` |
| `AUTH_ALLOWED_ORIGINS` | ports 8082, 5173, 5174 of `http://localhost` | The apps, separated by commas: where a person may be sent back to, and whose pages may call with cookies. `*` is refused |
| `AUTH_ADMIN_URL` | `http://localhost:8082/admin` | Start page of a person who may do more than control the simulation |
| `AUTH_HOME_URL` | `http://localhost:5173/` | Start page of everybody else |
| `AUTH_COOKIE_DOMAIN` | none | The domain that all hosted apps share |
| `AUTH_SIGNING_KEY` | none | A value of `auth key generate`. Without it the service makes a key at every start, and `auth token mint` refuses |
| `AUTH_SIGNING_KEY_PREVIOUS` | none | The key before, so that tokens it signed still count |

A missing DSN or an invalid value stops the process with exit code 1 and one log line that names the variable.

## Command line

| Command | What it does |
|---|---|
| `auth` | Serves |
| `auth user create --login <name> --role <role> [--role …] [--email …] [--name …]` | Makes an account |
| `auth user set-credentials --login <name>` | Replaces lost credentials and ends all sessions of the account |
| `auth user import-cms` | Copies the accounts of `cms` with their roles. A second run changes nothing; `cms.users` stays as it is |
| `auth token mint --login <name>` | Prints an access token for 10 minutes, for scripts: `Authorization: Bearer` |
| `auth key generate` | Prints a new signing key |

The first two ask twice without showing anything on a terminal, and read one line from stdin otherwise: 15 to 256
characters. Roles at the start: `owner` (everything, locked), `editor`, `operator` (the live controls), `viewer`.

**Change the signing key:** put the old value into `AUTH_SIGNING_KEY_PREVIOUS`, a new one into `AUTH_SIGNING_KEY`, start again, and
remove the old one after 15 minutes. After a leak, leave the previous one empty: every token ends at once, and browsers
refresh by themselves.

## Sign-in and sessions

- **No sign-up**, as a page or as an endpoint. An account is made by an owner, or by invitation.
- **Pages** are HTML from the server, in Indonesian and English, light and dark, down to 390 px. They work without JavaScript;
  a small script adds the language and theme menus.
- **Return address:** parsed as a URL; its origin must be one of the apps, otherwise the start page is used.
- **Stored** is an Argon2id hash (64 MiB, 3 rounds). An unknown username costs the same time and gets the same answer.
- **Limit:** per username 5 attempts and then one per minute, over all 30 and then one per 5 seconds. It slows down and never
  locks. A browser that signed in before has its own 5 attempts, so a flood of guesses does not keep its user out. A
  restart clears the limit.
- **Sessions** end after 12 hours without use and 7 days after sign-in. The refresh token works once; the database has only its
  hash. One that comes back more than 10 seconds later ends the session, because then there is a copy. Within 10 seconds
  it is another tab.
- **Origin:** every POST needs the `Origin` of an app or of this service. Only `GET /v1/session` and `POST /v1/session/refresh` can be
  read by scripts of the apps.
- **Headers:** a content security policy with a nonce, no framing, `no-store`, `Referrer-Policy: strict-origin`.
- **Audit log:** a row for every sign-in, sign-out, start of throttling, reused token and change to an account. The database refuses to
  change or remove one. No network addresses, no e-mail addresses.
- **The last owner** who can really sign in cannot be disabled, emptied or demoted; a trigger in the database refuses it.

## Behaviour

| Situation | What happens |
|---|---|
| Database not there at start | Retries a refused connection for 30 s, then exits with code 1 |
| Database goes away later | `/healthz` 200, `/readyz` 503, pages say so. It recovers without a restart |
| Database hangs | Every answer within about 2 s |
| SIGTERM or SIGINT | Finishes open requests for up to 5 s, then exits with code 0 |

Logs are one JSON object per line on stdout with `ts`, `level`, `service` and `msg`. Every response has an `X-Request-ID`, taken from the
request when it is valid; log lines and audit rows of that request carry it.

The contract lives in the private companion repo `platform` (members only) and is authoritative.

## Tests

`cargo test` runs everything; tests that need PostgreSQL or the contract are skipped when those are missing.
[SETUP.md](SETUP.md) has the commands, also without a Rust installation. `e2e/` runs the real image in Chromium at three sizes and
in WebKit, with a small app on another port: there and back, with and without JavaScript, by keyboard, and axe on every page.

## Licence

Code: MIT ([LICENSE](LICENSE)). Docs: CC BY 4.0 ([LICENSE-docs](LICENSE-docs)). Third-party crates keep their own licences (checked
by `cargo deny`, see `deny.toml`). `public/` also holds the font Archivo (SIL Open Font License 1.1, `public/archivo-OFL.txt`), and
icons in `src/icons.rs` are from Lucide (ISC). The mark is made for this project (`public/logo-*.provenance.json`). Public repo; no
deploy, no hosting.
