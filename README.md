# auth

Identity service of MRT3D Sim, in Rust: one sign-in for the apps that need an account, roles and permissions, and signed tokens.

> **Concept/demo — not an official MRT Jakarta product. All operational data is simulated.**

See it live: <https://mrt3d.didapatria.com>. Watching needs no account.

## What it is

MRT3D Sim is a concept demo: a 3D simulation of an MRT Jakarta station (Bundaran HI). Most of it is open to everybody. You
need an account only to control the live simulation or to edit content. This repo is the small service behind those accounts
(Axum, Askama, SQLx, PostgreSQL).

**This is a portfolio service.** For one to five accounts, a sign-in inside the content service would do, and a product
would take a ready identity provider. This one exists to show how the pieces work. Product decisions, design and
review are by the owner; most of the code was written with AI coding agents (Claude Code).

![The sign-in page in the light theme: on the left the form, the button to sign in with Google, a link for forgotten credentials, and the note that accounts are made by an owner or by invitation; on the right a still of the 3D street in the evening: Entrance A with people before it, and a bicycle rack with a yellow BMX in front](docs/media/sign-in.png)

<img src="docs/media/account.png" width="260" alt="The account page on a phone in the dark theme: username, display name, and the picture with the form to upload another">

How it fits:

- **Sign-in:** an app sends the browser to `/sign-in?return_to=<its own address>` and gets it back signed in. Only `auth`
  ever sees credentials.
- **Tokens:** the access token is a JWT (ES256, 10 minutes) in an `HttpOnly` cookie.
  [api](https://github.com/mrt3d-sim/api) and [cms](https://github.com/mrt3d-sim/cms) fetch the public keys (JWKS) from
  `auth` and verify each token themselves.
- **Administration:** the admin of `cms` manages accounts, roles, invitations and the audit log over gRPC (port 9083). Each
  call carries the token of the person who acts. `auth` applies the rules itself: nobody can give a right they do not hold.
- **Events:** `auth` sends an event through RabbitMQ (exchange `mrt3d.auth`) when the rights or credentials of an account
  change, or when its sessions are ended by an admin, on the account page or because of a copied token. `api` and `cms` then
  refuse older tokens within about a second. Without RabbitMQ, an old token works until it expires, after at most 10 minutes.
- **When `auth` is down:** nobody can sign in, and the live controls stop within 10 minutes. The simulation and the views go on.

## Status

These parts work: accounts on the command line, sign-in, sessions, tokens, the public keys, the gRPC interface for the admin,
invitations and set-up links by mail, the account page with a picture, events, the audit log, and sign-in with Google.

Sign-in with Google is tested only against a provider of our own, never against Google itself.

## Run it

Needs only Docker; Rust is not required. The first `docker build` compiles every dependency: about 8 minutes on an Apple M1
with 8 GB for Docker. The same build again takes seconds.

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

Then open <http://localhost:8083> and sign in as `me`. The service then sends you to the admin of `cms`, which is not part of
this demo. To see who you are, open <http://localhost:8083/v1/session>. Use `localhost` and not `127.0.0.1`: cookies belong
to a host name.

The first `curl` can fail for a few seconds while PostgreSQL starts. Clean up:

```bash
docker rm -f -v auth-demo auth-demo-db && docker network rm auth-demo
```

To skip the build, use the image that CI publishes for every green commit on `main` that changes more than documents (linux/amd64):
`ghcr.io/mrt3d-sim/auth:main` or `ghcr.io/mrt3d-sim/auth:<full commit SHA>`.

The full stack (simulator, api, cms, web and the others) starts with `make up` in the private companion repo
`platform` (members only).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AUTH_POSTGRES_DSN` | none, required | PostgreSQL URL. Never logged |
| `AUTH_ADDR` | `0.0.0.0:8083` | IP address and port to listen on |
| `AUTH_GRPC_ADDR` | `0.0.0.0:9083` | IP address and port of the gRPC interface. For `cms` only; never open it to other machines |
| `AUTH_PUBLIC_ORIGIN` | `http://localhost:8083` | Origin of this service in the browser, and the issuer in its tokens. With `https` the cookies are `Secure` |
| `AUTH_ALLOWED_ORIGINS` | ports 8082, 5173, 5174 of `http://localhost` | Origins of the apps, separated by commas. `auth` sends people back only to these, and only their pages may call it with cookies. `*` is refused |
| `AUTH_CLIENT_ADDRESS_HEADER` | none | Header in which a reverse proxy writes the client address, for the limits ([SETUP.md](SETUP.md), section 6). Set it only if the proxy overwrites that header. Without it, the peer is the client |
| `AUTH_ADMIN_URL` | `http://localhost:8082/admin` | Start page for people who may do more than control the simulation |
| `AUTH_HOME_URL` | `http://localhost:5173/` | Start page for everybody else |
| `AUTH_LANDING_URL` | `http://localhost:4321/` | Where the mark in the header leads: the landing page |
| `AUTH_COOKIE_DOMAIN` | none | The domain that all hosted apps share. The access token and `mrt3d_prefs` are cookies of this domain |
| `AUTH_SIGNING_KEY` | none | A value of `auth key generate`. Required here or in `AUTH_KEY_FILE`, except in development |
| `AUTH_KEY_FILE` | none; in the image `/var/lib/auth/signing-key` | File with such a value, for example on a volume. In development the service saves the key it made there. The key then survives a restart, and `auth token mint` can use it |
| `AUTH_DEV_MODE` | `false` | `true`: the service makes a signing key when it has none. Without a key file, that key lasts until the service stops. Only for one machine; never set it where the service is hosted |
| `AUTH_SIGNING_KEY_PREVIOUS` | none | The key before, so that the tokens it signed stay valid |
| `AUTH_SMTP_URL` | none | Mail server, see below. Empty: no mail |
| `AUTH_MAIL_FROM` | `mrt3d-sim@localhost` | Sender of the messages |
| `AUTH_AMQP_URL` | none | RabbitMQ, `amqp://…`. Empty: no events |
| `AUTH_GOOGLE_CLIENT_ID`, `AUTH_GOOGLE_CLIENT_KEY` | none | The client for sign-in with Google ([SETUP.md](SETUP.md), section 5). Both or none. Without them there is no button, and the routes answer 404 |
| `AUTH_GOOGLE_ISSUER` | `https://accounts.google.com` | Only for tests, which run their own provider. `http` only on localhost |

**Origins:** `AUTH_PUBLIC_ORIGIN` and `AUTH_ALLOWED_ORIGINS` refuse `http`, except on localhost.

**Mail server:** `AUTH_SMTP_URL` has one of these forms. Percent-encode the user and the key.

- without TLS: `smtp://<host>:<port>`
- with TLS: `smtps://<user>:<key>@<host>:465`
- with STARTTLS: `smtp://<user>:<key>@<host>:587?tls=required`

A login without TLS is refused. With an `https` origin, a mail server on another machine must use TLS too. Without a mail
server, an admin hands the links over, and nobody can give themselves another address.

**Database and RabbitMQ rights:** `auth` shares a PostgreSQL database with `api` and `cms`, but keeps everything in its own
schema `auth`. Its database role only has to own that schema. If the schema is missing, the role must be able to create it. In
RabbitMQ, `auth` needs only the rights to configure and write `mrt3d.auth`.

A missing DSN, a missing signing key or an invalid value stops the process with exit code 1 and one log line that names the
variable. The commands below need no signing key, except `auth token mint`.

## Command line

| Command | What it does |
|---|---|
| `auth` | Serves |
| `auth user create --login <name> --role <role> [--role …] [--email …] [--name …]` | Makes an account |
| `auth user set-credentials --login <name>` | Replaces lost credentials and ends all sessions of the account. With `AUTH_AMQP_URL` it tells the other services itself, even when the service is down, and prints whether they know |
| `auth token mint --login <name>` | Prints an access token for 10 minutes, for scripts that call `api` or gRPC: `Authorization: Bearer`. The HTTP endpoints of `auth` and `cms` read it only from the cookie |
| `auth key generate` | Prints a new signing key |

The first two commands read the credentials. On a terminal they ask twice and show nothing; otherwise they read one line from
stdin. Credentials have 15 to 256 characters.

Roles at the start: `owner` (everything, locked), `editor`, `operator` (the live controls) and `viewer`. An account has at most
32 roles, so that its token fits in a cookie.

**Change the signing key:**

1. Put the old value into `AUTH_SIGNING_KEY_PREVIOUS` and a new one into `AUTH_SIGNING_KEY`, then restart.
2. Remove the old value after 15 minutes.

After a leak, leave the previous key empty: every token ends at once, and browsers refresh by themselves. A key that the
service made goes away with its container.

## Sign-in and sessions

**Pages**

- There is **no sign-up**, as a page or as an endpoint. An owner makes an account, or an invitation does.
- The server renders HTML in Indonesian and English, light and dark, down to 320 px.
- The pages work without JavaScript. A small script adds the language, theme and account menus, the accessibility panel and the
  button that shows what is typed.
- **Language and theme** are one choice for every app of the site. They stand in the cookie `mrt3d_prefs`, for example
  `theme=dark&lang=en`, which the scripts of all apps read and write; nothing else depends on it. An address can name them:
  `?theme=light|dark|system` and `?lang=id|en` on a page, on `/v1/session/resume` or on `/v1/session/sign-out`. `auth` keeps
  them with every answer, also with a redirect, and gives them back to the app. A page that is only shown writes nothing.
  Other choices that the apps keep in the cookie, such as `text=large`, stay in it, up to 16 of them: a name of 1 to 16
  lower-case letters, a value of 1 to 16 lower-case letters or digits. Anything else is dropped. An address cannot add one.
- **Accessibility:** the button with the person opens the panel that every app of the site has: text size, wider spacing, high
  contrast, less motion, underlined links and a strong focus ring. These choices stand in the same cookie and count before the
  first paint, without JavaScript too. "Bacakan" (read aloud) says the text of the page with a voice of the browser, and never
  what somebody types. The panel and its styles are copies of `platform/design/a11y.js` and `a11y.css`.

**Links for invitations and new credentials**

- A link works once. A link from an admin is valid for 72 hours, a link from `/forgot` for one hour.
- The code is 32 random bytes. The database keeps only its hash, and the log only the route.
- A link from `/forgot` never ends a link that an admin made, because anybody can ask for one.
- A link can do only what its maker could do now. It stops working when its maker is disabled, loses the right to make it, or
  no longer holds every right of the account or the offered roles.
- Open links of an account end when its address changes or it is disabled. Disabling or deleting a person also revokes the
  links and invitations they made.
- A set-up link leaves one way to sign in, the one that was chosen. New credentials remove the Google account, and a Google
  account removes the credentials.

**`/forgot`**

- It gives the same answer for every name, in the same time.
- Without a mail server, the page tells the person to ask an owner.
- It mails a link only to an address that one of these set:
  - the person
  - Google, which verified it when the person accepted the invitation
  - the command line
  - somebody who could make a set-up link for the account now
- The person who invites also sets the address, because they see the link. The invited person confirms it on `/account`.
- Migration 0007 added this rule. For older addresses the service does not know who set them, and it sends the link.

**`/account`**

- Everybody who is signed in can change their display name, address, credentials and Google account. They also see their
  open sessions and can end the other ones.
- **Picture:** a person can upload a PNG, JPEG or WebP of at most 1.5 MB. While a Google account is linked, its picture is
  shown instead, and each sign-in with Google brings the current one. `auth` crops every picture to a square of at most 256 px,
  drops the metadata and serves it itself, so no app loads anything from Google.
- **GitHub e-mail for commits:** the address that `cms` writes as the author when this person publishes. Only a GitHub noreply
  address is accepted.
- A change of address or credentials asks for the current credentials. New credentials end all other sessions.
- People change their own address only here, and nobody can make a set-up link for themselves. So an open session alone never
  leads to new credentials.

**A new address for your own account**

- The new address waits until you open the link sent to it and press the button. The link is valid for one hour. Until then
  the old address stays in force, for `/forgot` too.
- The link works only in a session of the same account, because a mistyped address belongs to a stranger. For the same reason
  the message names no account.
- `/account` shows the waiting address and can cancel it. A newer request replaces it. A set-up link, the command line,
  disabling the account or an address from an admin ends it.
- Removing the address needs no link. An address that an admin sets is valid at once.
- The old address gets a message when an admin changes it, when it is removed and when its person asks for another one. The
  message does not name the new address.

**Google**

- Google signs in an account that is linked, and never makes one. Somebody with an unknown Google account sees a short
  explanation, and nothing about that account is stored.
- To link an account, a person needs its credentials, an invitation or a set-up link. With an invitation, the address that
  Google has verified must be the invited one. `auth` stores only `sub` and a copy of the profile picture.
- Unlinking also asks for the credentials and ends all other sessions. It is refused when Google is the last way in.
- An account with only Google has no credentials to ask for. Within 15 minutes after a sign-in with Google, its person can
  still do what would need them, such as choosing the first ones.
- The sign-in uses the authorization code flow with PKCE (S256), `state` and `nonce`. A signed cookie holds them for 10
  minutes, together with what the person wants to do. The cookie works once.
- `auth` checks the signature of the ID token (RS256), issuer, audience, expiry, time of issue and nonce. It keeps the keys of
  the provider for an hour.
- A restart of `auth` ends the sign-ins that are at Google at that moment.

**Credentials**

- `auth` stores an Argon2id hash (64 MiB, 3 rounds). An unknown username takes the same time and gets the same answer.
- New credentials have 15 to 256 characters. The username is refused, and so is one character repeated again and again.

**Sessions and cookies**

- A session ends after 12 hours without use, and 7 days after sign-in.
- A refresh token works once, and the database has only its hash. A used token that comes back after more than 10 seconds
  ends the session, because somebody has a copy. Within 10 seconds it is another tab.
- A copy that was used within those 10 seconds is found at a later refresh. The session also ends when it has gone on with a
  newer token than the one that comes in.
- Over https the refresh cookie is `__Host-mrt3d_refresh`, which no other site of the domain can set. Over http it is
  `mrt3d_refresh`.

**Requests**

- **Return address:** `auth` parses it as a URL. Its origin must be one of the apps, or it must be `/account` or the link to
  confirm an address. Otherwise the person goes to the start page.
- **Origin:** every POST needs the `Origin` of an app or of this service. Scripts of the apps can read only
  `GET /v1/session` and `POST /v1/session/refresh`.
- **Headers:** a content security policy with a nonce, no framing, `no-store`, `Referrer-Policy: strict-origin`.

**Audit log**

- It has a row for every sign-in, sign-out, start of throttling, reused token and change to an account. The database refuses
  to change or remove a row. Rows have no network addresses and no e-mail addresses.
- The last owner who can really sign in cannot be disabled, emptied or demoted. A trigger in the database refuses it.

**Limits**

How often something can happen before `auth` refuses it:

| What | For each | At once | Then one per |
|---|---|---|---|
| Wrong sign-ins | client address | 15 | 10 seconds |
| | username | 5 | minute |
| | username, in a browser that signed in before | 5 | minute |
| | everybody together | 30 | 5 seconds |
| Requests on `/forgot` or for a new address | client address | 10 | 2 minutes |
| | name or account | 3 | 10 minutes |
| | everybody together | 20 | minute |
| Departures to Google | client address | 20 | 10 seconds |
| | everybody together | 60 | second |
| Returns from Google | client address | 20 | 10 seconds |
| Requests to pages of links | client address | 30 | 5 seconds |

- The limits slow people down and never lock an account. A browser that signed in before has its own attempts, so a flood of
  guesses does not keep its user out.
- The limit for the client address is checked first, so that one client cannot use up the shared ones.
- Over a limit, the answer is a page with 429 and `Retry-After`. A restart clears all limits.
- An IPv6 address is limited as its /64. The address stays only in memory, as a keyed hash, never in a log or a table.
- Behind Docker on one machine, all browsers have the same address.

## Audit actions

What `auth.audit_log.action` can be; the admin has a text for each.

| Action | When |
|---|---|
| `user.created` | A new account |
| `user.updated` | Display name, address or the e-mail for commits, changed by an admin or on the account page. A person's own new address, when they confirm it |
| `user.roles_changed` | With `added` and `removed` |
| `user.disabled`, `user.enabled`, `user.deleted` | Status. A deleted account keeps its username and its rows |
| `user.credentials_changed` | On the account page, by a set-up link or on the command line. With `removed` when a set-up link left only Google |
| `user.avatar_set`, `user.avatar_removed` | A new picture, uploaded or from Google; a picture removed |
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
| Mail server not there | The call works and answers `email_sent: false`: at once, or after 8 s when the server is silent. The log says why, without the address. Details below |
| RabbitMQ not there | Nothing waits for it. One warning, a new try every 5 s, and the events until then are lost |
| SIGTERM or SIGINT | Finishes open requests for up to 5 s, then exits with code 0 |

**Who waits for mail:** the admin does (gRPC `CreateUser`, `CreateSetupLink` and `CreateInvitation`), and so does a person who
asks for a new address. Without the message, that address does not change. No other page waits.

**Logs** are one JSON object per line on stdout with `ts`, `level`, `service` and `msg`. `auth` gives every response its own
`X-Request-ID`; over gRPC it keeps the one from `cms`. The log lines and audit rows of that request carry the same ID.

The contract lives in the private companion repo `platform` (members only) and is authoritative.

## Tests

`cargo test` runs everything; tests that need PostgreSQL, Mailpit, RabbitMQ or the contract are skipped when those are missing.
[SETUP.md](SETUP.md) has the commands, also without a Rust installation.

`e2e/` tests the real image in Chromium at three sizes, and in WebKit for the sign-in flow and Google. A small app on another
port and a provider that plays Google take part. The tests cover the way to an app and back, invitations and links by mail,
use without JavaScript and by keyboard, and axe on every page.

A push to `main` takes about 5 minutes in CI (December 2026). One that changes only documents skips the image, the browser tests
and publishing; the Rust tests still run.

## Licence

Code: MIT ([LICENSE](LICENSE)). Docs: CC BY 4.0 ([LICENSE-docs](LICENSE-docs)). Third-party crates keep their own licences (checked
by `cargo deny`, see `deny.toml`). `public/` also holds the font Archivo (SIL Open Font License 1.1, `public/archivo-OFL.txt`), and
icons in `src/icons.rs` are from Lucide (ISC). The mark is made for this project (`public/logo-*.provenance.json`). The two pictures
`public/street-*.webp` come from `node scripts/capture.ts sign-in` in [viewer](https://github.com/mrt3d-sim/viewer); their streets are
© [OpenStreetMap contributors](https://www.openstreetmap.org/copyright), ODbL 1.0.

Public repo. The service can be hosted ([SETUP.md](SETUP.md), section 6).
