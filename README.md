# auth

Identity service of MRT3D Sim, in Rust: one sign-in for the apps that need an account, roles and permissions, and signed tokens.

> **Concept/demo — not an official MRT Jakarta product. All operational data is simulated.**

## What it is

MRT3D Sim is a concept demo of a 3D simulation of an MRT Jakarta station (Bundaran HI). Most of it is open to
everybody; controlling the live simulation and editing content need an account. This repo is the small service behind that
(Axum, Askama, SQLx, PostgreSQL).

**This is a portfolio service.** For one to five accounts, a sign-in inside the content service would do, and a product
would take a ready identity provider. This one exists to show how the pieces work. Product decisions, design and
review are by the owner; most of the code was written with AI coding agents (Claude Code).

![The sign-in page in the light theme: the form, a link for forgotten credentials, and the note that accounts are made by an owner or by invitation](docs/media/sign-in.png)

<img src="docs/media/account.png" width="260" alt="The account page on a phone in the dark theme: username, display name and the form for an e-mail address">

How it fits:

- An app sends the browser to `/sign-in?return_to=<its own address>` and gets it back signed in. Only `auth` ever sees
  credentials.
- The access token is a JWT (ES256, 10 minutes) in an `HttpOnly` cookie. [api](https://github.com/mrt3d-sim/api) and
  [cms](https://github.com/mrt3d-sim/cms) verify it with the public key set, without a call.
- The admin of `cms` manages accounts, roles, invitations and the audit log over gRPC (port 9083). Each call carries the token of the
  person who acts, and `auth` applies the rules itself: nobody gives a right they do not hold.
- When the rights or the credentials of an account change, or its sessions are ended from outside, `auth` says so on RabbitMQ (exchange `mrt3d.auth`), so a token from before stops counting within
  about a second. Without RabbitMQ the 10 minutes of a token are the limit.
- It shares a PostgreSQL database with them, but keeps everything in its own schema `auth`. A role that owns this schema and may
  create no other is enough; when the schema is missing, the role must be able to make it. In RabbitMQ it needs only the rights
  to configure and write `mrt3d.auth`.
- When it is down, nobody signs in and the controls stop within 10 minutes. The simulation and the views go on.

## Status

Works: accounts on the command line, sign-in, sessions, tokens, the key set, the gRPC interface for the admin, invitations and
set-up links by mail, the account page, events, the audit log, and sign-in with Google. The last one is tested only
against a provider of our own, never against Google itself.

## Run it

Needs only Docker; Rust is not required.

```bash
git clone https://github.com/mrt3d-sim/auth.git && cd auth
docker build -t auth .
docker network create auth-demo
docker run -d --name auth-demo-db --network auth-demo -e POSTGRES_HOST_AUTH_METHOD=trust \
  -e POSTGRES_USER=mrt3d -e POSTGRES_DB=mrt3d postgres:18.1-alpine
docker run -d --name auth-demo --network auth-demo -p 127.0.0.1:8083:8083 -e AUTH_DEV_MODE=true \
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

Without building: CI publishes every green commit on `main` as `ghcr.io/mrt3d-sim/auth:main` and `ghcr.io/mrt3d-sim/auth:<full commit SHA>`
(linux/amd64).

The full stack (simulator, api, cms, web and the others) starts with `make up` in the private companion repo
`platform` (members only).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AUTH_POSTGRES_DSN` | none, required | PostgreSQL URL. Never logged |
| `AUTH_ADDR` | `0.0.0.0:8083` | IP address and port to listen on |
| `AUTH_GRPC_ADDR` | `0.0.0.0:9083` | IP address and port of the gRPC interface. For `cms` only; never open it to other machines |
| `AUTH_PUBLIC_ORIGIN` | `http://localhost:8083` | Origin of this service in the browser, and the issuer in its tokens. With `https` the cookies are `Secure` |
| `AUTH_ALLOWED_ORIGINS` | ports 8082, 5173, 5174 of `http://localhost` | The apps, separated by commas: where a person may be sent back to, and whose pages may call with cookies. `*` is refused, and so is `http` anywhere but on localhost, here and in `AUTH_PUBLIC_ORIGIN` |
| `AUTH_CLIENT_ADDRESS_HEADER` | none | The header in which a reverse proxy writes the address of the client, for the limits. Only with a proxy that overwrites it ([SETUP.md](SETUP.md), section 6). Without it the peer is the client |
| `AUTH_ADMIN_URL` | `http://localhost:8082/admin` | Start page of a person who may do more than control the simulation |
| `AUTH_HOME_URL` | `http://localhost:5173/` | Start page of everybody else |
| `AUTH_LANDING_URL` | `http://localhost:4321/` | Where the mark in the header leads: the landing page |
| `AUTH_COOKIE_DOMAIN` | none | The domain that all hosted apps share |
| `AUTH_SIGNING_KEY` | none | A value of `auth key generate`. Required here or in `AUTH_KEY_FILE`, except in development |
| `AUTH_KEY_FILE` | none; in the image `/var/lib/auth/signing-key` | A file with such a value, for example on a volume. In development the service puts the key there that it made, so that it survives a restart and `auth token mint` can use it |
| `AUTH_DEV_MODE` | `false` | `true`: without a key the service makes one, and without a file that key lasts until it stops. Only for one machine; never set it where the service is hosted |
| `AUTH_SIGNING_KEY_PREVIOUS` | none | The key before, so that tokens it signed still count |
| `AUTH_SMTP_URL` | none | Mail server: `smtp://<host>:<port>`, with TLS `smtps://<user>:<key>@<host>:465` or `smtp://<user>:<key>@<host>:587?tls=required` (STARTTLS), both parts percent-encoded. A login without TLS is refused, and with an `https` origin also a mail server on another machine without TLS. Empty: no mail; an admin hands the link over, and nobody can give themselves another address |
| `AUTH_MAIL_FROM` | `mrt3d-sim@localhost` | Sender of the messages |
| `AUTH_AMQP_URL` | none | RabbitMQ, `amqp://…`. Empty: no events |
| `AUTH_GOOGLE_CLIENT_ID`, `AUTH_GOOGLE_CLIENT_KEY` | none | The client for sign-in with Google ([SETUP.md](SETUP.md), section 5). Both or none. Without them there is no button, and the routes answer 404 |
| `AUTH_GOOGLE_ISSUER` | `https://accounts.google.com` | Only for tests, which have a provider of their own. `http` only on localhost |

A missing DSN, a missing signing key or an invalid value stops the process with exit code 1 and one log line that names the variable.
The commands below need no key, except `auth token mint`.

## Command line

| Command | What it does |
|---|---|
| `auth` | Serves |
| `auth user create --login <name> --role <role> [--role …] [--email …] [--name …]` | Makes an account |
| `auth user set-credentials --login <name>` | Replaces lost credentials and ends all sessions of the account. With `AUTH_AMQP_URL` it tells the other services by itself, also when the service is down; the answer says whether they know |
| `auth token mint --login <name>` | Prints an access token for 10 minutes, for scripts that call `api` or gRPC: `Authorization: Bearer`. The HTTP endpoints of `auth` and `cms` read it only from the cookie |
| `auth key generate` | Prints a new signing key |

The first two ask twice without showing anything on a terminal, and read one line from stdin otherwise: 15 to 256
characters. An account has at most 32 roles, so that its token fits in a cookie. Roles at the start: `owner` (everything, locked), `editor`, `operator` (the live controls), `viewer`.

**Change the signing key:** put the old value into `AUTH_SIGNING_KEY_PREVIOUS`, a new one into `AUTH_SIGNING_KEY`, start again, and
remove the old one after 15 minutes. After a leak, leave the previous one empty: every token ends at once, and browsers
refresh by themselves. A key that the service made goes away with its container.

## Sign-in and sessions

- **No sign-up**, as a page or as an endpoint. An account is made by an owner, or by invitation.
- **Pages** are HTML from the server, in Indonesian and English, light and dark, down to 390 px. They work without JavaScript;
  a small script adds the language, theme and account menus and the button that shows what is typed.
- **Links** for an invitation or for new credentials work once. An admin gets one for 72 hours, the page `/forgot` mails one for an hour. The
  code is 32 random bytes; the database has only its hash, and the log only the route. A link from `/forgot` stands beside one that an
  admin made and never ends it, because anybody can ask for one.
- **A link does nothing that its maker could not do now.** It stops working when they are disabled, lose the right to make it, or no
  longer hold everything that the account or the offered roles hold. Another address or a disabled account ends its open links.
  Disabling or deleting a person also revokes the links and invitations they made.
- **A set-up link leaves one way in**, the one that was chosen: credentials remove the Google account, and the other way round.
- **`/forgot`** gives the same answer for every name, in the same time: 3 messages per name and then one in 10 minutes, over all 20 and then
  one per minute (requests for a new address count here too, per account). Without a mail server the page tells the person to ask an owner. A link goes only to an address that the person set, that
  Google verified when they accepted the invitation, that came from the command line, or that was set by somebody who could make a
  set-up link for the account now. Who invites sets the address, too, because they see the link; the person confirms it on `/account`.
  The service does not know who set an address before this rule existed (migration 0007), and sends there.
- **`/account`** is for everybody who is signed in: display name, address and credentials (both ask for the current
  ones; new ones end all other sessions), the Google account, and the open sessions. One's own address changes only here, and nobody
  makes a set-up link for themselves: an open session alone never becomes new credentials.
- **A new address of one's own** waits until its person opens the link that goes there, which is valid for an hour, and presses the
  button. Until then the old one stays in force, for `/forgot` too. The link works only in a session of the same account, because a
  mistyped address belongs to a stranger; for the same reason the message names no account. `/account` shows the waiting address and can
  cancel it. A newer request replaces it, and a set-up link, the command line, a disabled account or an address from an admin ends it.
  To remove the address needs no link, and one that an admin sets counts at once.
- **Google** signs in an account that is linked, and never makes one: an unknown Google account gets a sentence, and nothing about it is
  stored. Linking needs another key: the credentials of the account, an invitation (the address that Google has verified must be the
  invited one) or a set-up link. Only `sub` is stored. Unlinking asks for the credentials too, ends all other sessions, and is refused
  when Google is the last way in. An account with Google alone has no credentials to ask for: what would need them is possible within 15
  minutes after a sign-in with Google, such as choosing the first ones.
- **The way to Google** is the authorization code flow with PKCE (S256), `state` and `nonce`. A signed cookie holds them for 10 minutes
  together with what the person wants; it works once. The ID token is checked for signature (RS256, keys of the provider, kept for an
  hour), issuer, audience, expiry, time of issue and nonce. A restart of `auth` ends the sign-ins that are at Google at that moment.
- **Return address:** parsed as a URL; its origin must be one of the apps (or it is `/account` or the link to confirm an address),
  otherwise the start page is used.
- **Stored** is an Argon2id hash (64 MiB, 3 rounds). An unknown username costs the same time and gets the same answer.
- **New credentials** are 15 to 256 characters, not one character again and again, and not the username.
- **The old address** gets a message when an admin changes it, when it is taken away and when its person asks for another one. The message
  does not name the new one.
- **Limit:** per username 5 attempts and then one per minute, over all 30 and then one per 5 seconds. It slows down and never
  locks. A browser that signed in before has its own 5 attempts, so a flood of guesses does not keep its user out. A
  restart clears the limit.
- **Limits per client address**, asked before the shared ones, so that one client cannot use those up: 15 wrong sign-ins and then one per
  10 seconds, 10 requests on `/forgot` or for a new address and then one per 2 minutes, 20 departures to Google and 20 ways back and then one per
  10 seconds, 30 requests to pages of links and then one per 5 seconds. Over all, 60 people may leave for Google at once and then one
  per second. Beyond that the answer is a page with 429 and `Retry-After`. An IPv6 address counts as its /64. The address is only a
  keyed hash in memory: in no log and no table. Behind Docker on one machine all browsers have the same one.
- **Sessions** end after 12 hours without use and 7 days after sign-in. The refresh token works once; the database has only its
  hash. One that comes back more than 10 seconds later ends the session, because then there is a copy. Within 10 seconds
  it is another tab. A copy that was used within them is found at a later refresh: the session also ends when it has gone on with a
  newer token than the one that comes in.
- **Cookies:** over https the refresh cookie is `__Host-mrt3d_refresh`, which no other site of the domain can set; over http it is
  `mrt3d_refresh`.
- **Origin:** every POST needs the `Origin` of an app or of this service. Only `GET /v1/session` and `POST /v1/session/refresh` can be
  read by scripts of the apps.
- **Headers:** a content security policy with a nonce, no framing, `no-store`, `Referrer-Policy: strict-origin`.
- **Audit log:** a row for every sign-in, sign-out, start of throttling, reused token and change to an account. The database refuses to
  change or remove one. No network addresses, no e-mail addresses.
- **The last owner** who can really sign in cannot be disabled, emptied or demoted; a trigger in the database refuses it.

## Audit actions

What `auth.audit_log.action` can be; the admin has a text for each.

| Action | When |
|---|---|
| `user.created` | A new account |
| `user.updated` | Display name or address, by an admin or on the account page; a new address of one's own when it is confirmed |
| `user.roles_changed` | With `added` and `removed` |
| `user.disabled`, `user.enabled`, `user.deleted` | Status. A deleted account keeps its username and its rows |
| `user.credentials_changed` | On the account page, by a set-up link or on the command line. With `removed` when a set-up link left only Google |
| `user.google_linked`, `user.google_unlinked` | On the account page or by a set-up link; linked also by an invitation |
| `setup_link.created` | By an admin, or on `/forgot` (then without an actor) |
| `role.created`, `role.renamed`, `role.deleted` | Roles |
| `role.permissions_changed` | With `added` and `removed` |
| `invitation.created`, `invitation.revoked`, `invitation.accepted` | Invitations |
| `session.signed_in`, `session.signed_out` | One session |
| `session.revoked` | Sessions ended by an admin or on the account page |
| `session.reused` | A refresh token came back, or the session went on without it, so it ended |
| `session.throttled` | The first refused attempt in a row |
| `token.minted` | `auth token mint` |

## Behaviour

| Situation | What happens |
|---|---|
| Database not there at start | Retries a refused connection for 30 s, then exits with code 1 |
| Database goes away later | `/healthz` 200, `/readyz` 503, pages say so. It recovers without a restart |
| Database hangs | Every answer within about 2 s |
| Google does not answer | The person gets a sentence after 3 s, at most 8 s; every other way to sign in works |
| Google settings removed | Accounts with Google alone cannot sign in; give them a set-up link or use the command line |
| Mail server not there | The call works and answers `email_sent: false`, at once or, when the server is silent, after 8 s; the log says why, without the address. The admin waits for mail (gRPC `CreateUser`, `CreateSetupLink` and `CreateInvitation`), and so does a person who asks for a new address: without the message it does not change. No other page waits |
| RabbitMQ not there | Nothing waits for it. One warning, a new try every 5 s, and the events until then are lost |
| SIGTERM or SIGINT | Finishes open requests for up to 5 s, then exits with code 0 |

Logs are one JSON object per line on stdout with `ts`, `level`, `service` and `msg`. Every response has an `X-Request-ID` that `auth`
makes itself; over gRPC it keeps the one of `cms`. Log lines and audit rows of that request carry it.

The contract lives in the private companion repo `platform` (members only) and is authoritative.

## Tests

`cargo test` runs everything; tests that need PostgreSQL, Mailpit, RabbitMQ or the contract are skipped when those are missing.
[SETUP.md](SETUP.md) has the commands, also without a Rust installation. `e2e/` runs the real image in Chromium at three sizes, and
in WebKit for the sign-in flow and Google, with a small app on another port and a provider that plays Google: there and back, invitations and links by mail, with and
without JavaScript, by keyboard, and axe on every page.

## Licence

Code: MIT ([LICENSE](LICENSE)). Docs: CC BY 4.0 ([LICENSE-docs](LICENSE-docs)). Third-party crates keep their own licences (checked
by `cargo deny`, see `deny.toml`). `public/` also holds the font Archivo (SIL Open Font License 1.1, `public/archivo-OFL.txt`), and
icons in `src/icons.rs` are from Lucide (ISC). The mark is made for this project (`public/logo-*.provenance.json`). Public repo; no
deploy, no hosting.
