# Setup (MacBook, this repo only)

> Concept/demo — not an official MRT Jakarta product. All operational data is simulated.

No access to `platform`? The README's Run it steps are enough.

## 1. Prerequisites

1. [Homebrew](https://brew.sh), then Docker Desktop: `brew install --cask docker-desktop`. Open it once.
2. Clone this repo: `git clone https://github.com/mrt3d-sim/auth.git && cd auth`. Optional, members only: clone the private
   companion repo `platform` next to it (contract, compose stack, check-secrets).
3. Rust, only if you want to work without containers (section 3 shows the way without it):

   ```bash
   brew install rustup
   export PATH="$(brew --prefix rustup)/bin:$PATH"   # add this line to ~/.zshrc
   rustup toolchain install                          # reads rust-toolchain.toml
   ```

## 2. Run from source

Start a throwaway PostgreSQL on a free port, then the service:

```bash
docker run -d --name auth-testdb -p 127.0.0.1:55435:5432 -e POSTGRES_HOST_AUTH_METHOD=trust \
  -e POSTGRES_USER=mrt3d -e POSTGRES_DB=mrt3d postgres:18.1-alpine
export AUTH_POSTGRES_DSN='postgres://mrt3d@127.0.0.1:55435/mrt3d?sslmode=disable' AUTH_DEV_MODE=true
cargo run
```

`AUTH_DEV_MODE=true` lets the service make a signing key, which lasts until the service stops.

In a second terminal, set the same variables and make an account: `cargo run -- user create --login me --role owner`. Then
open <http://localhost:8083>. In the compose stack of `platform` the command is
`docker compose exec auth /auth user create --login me --role owner`.

The variables are read from the process environment only; nothing loads `.env` by itself. To use one:
`cp .env.example .env`, fill it in (never commit it), then `set -a; . ./.env; set +a`.

## 3. Test

| Variable | Effect |
|---|---|
| `AUTH_TEST_POSTGRES_DSN` | PostgreSQL server for the integration tests; each test creates and drops its own database `auth_test_*` |
| `AUTH_TEST_SMTP_URL`, `AUTH_TEST_MAILPIT_URL` | a Mailpit for the tests that send mail, and its HTTP address to read it |
| `AUTH_TEST_AMQP_URL` | a RabbitMQ for the tests of the events |
| `AUTH_REQUIRE_INFRA=1` | fail instead of skip when one of the variables above is unset |
| `AUTH_REQUIRE_PLATFORM=1` | fail instead of skip when `../platform` (contract) is missing |

With the database of section 2, a mail server and RabbitMQ:

```bash
docker run -d --name auth-testmail -p 127.0.0.1:51025:1025 -p 127.0.0.1:58025:8025 axllent/mailpit:v1.35.1
docker run -d --name auth-testmq -p 127.0.0.1:55672:5672 rabbitmq:4.2.1-management-alpine
```

With Rust:

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
export AUTH_TEST_POSTGRES_DSN="$AUTH_POSTGRES_DSN" AUTH_TEST_SMTP_URL=smtp://127.0.0.1:51025 \
  AUTH_TEST_MAILPIT_URL=http://127.0.0.1:58025 AUTH_TEST_AMQP_URL=amqp://guest:guest@127.0.0.1:55672/
AUTH_REQUIRE_INFRA=1 cargo test --locked
```

Without Rust, use the official image. The two volumes keep downloads and build output between runs. The command mounts the
parent folder, so that the contract test finds `../platform`:

```bash
docker network create auth-test
for name in auth-testdb auth-testmail auth-testmq; do docker network connect auth-test $name; done
docker run --rm --network auth-test -v "$(dirname "$PWD")":/w -w "/w/$(basename "$PWD")" \
  -v auth-cargo:/usr/local/cargo/registry -v auth-target:/target -e CARGO_TARGET_DIR=/target \
  -e AUTH_TEST_POSTGRES_DSN='postgres://mrt3d@auth-testdb:5432/mrt3d?sslmode=disable' \
  -e AUTH_TEST_SMTP_URL=smtp://auth-testmail:1025 -e AUTH_TEST_MAILPIT_URL=http://auth-testmail:8025 \
  -e AUTH_TEST_AMQP_URL=amqp://guest:guest@auth-testmq:5672/ \
  -e AUTH_REQUIRE_INFRA=1 rust:1.100.1 \
  sh -c 'cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked'
```

Licences and advisories: `brew install cargo-deny`, then `cargo deny check`. CI runs it too.

The tests in a browser need Docker, Node 24 or newer, and pnpm. They test the image `auth`, so build that first. They start
everything else themselves and remove it afterwards: PostgreSQL, Mailpit (port 4480), services (ports from 4400), small apps
(from 4440) and a provider that plays Google (from 4460).

```bash
docker build -t auth .
cd e2e && pnpm install && pnpm exec playwright install chromium webkit
pnpm typecheck && pnpm e2e
pnpm sync:upstream --check     # tokens.css, a11y.css, a11y.js and the mark are those of platform and assets
```

Clean up: `docker rm -f -v auth-testdb auth-testmail auth-testmq && docker network rm auth-test && docker volume rm auth-cargo auth-target`.

## 4. Before each commit (members)

```bash
bash ../platform/scripts/check-secrets.sh .
```

## 5. Sign-in with Google (optional)

Everything else works without it, and no test needs it. To switch it on:

1. In the [Google Cloud console](https://console.cloud.google.com/auth/clients), open your own project and fill in the consent
   screen. Under Data Access it needs `openid`, `.../auth/userinfo.email` and `.../auth/userinfo.profile` (the last one for
   the profile picture; all three are non-sensitive). While it is in testing, add every Google account that may sign in as
   a test user.
2. Create an OAuth client of the type "Web application". Authorized redirect URI, exactly:
   `http://localhost:8083/google/callback`. When hosted, it is the value of `AUTH_PUBLIC_ORIGIN` followed by
   `/google/callback`. The client needs no JavaScript origin.
3. In the untracked `.env`, put the client ID into `AUTH_GOOGLE_CLIENT_ID` and its key into `AUTH_GOOGLE_CLIENT_KEY`. In the
   compose stack that is the `.env` of `platform`. Start the service again.
4. Sign in with your username, open <http://localhost:8083/account> and link your Google account. The form asks for your
   credentials once more. From then on, the button on the sign-in page works for you.

With only one of the two set, the service does not start and says so.

## 6. Hosting

The service can be hosted: CI publishes its image for each green commit on `main` that changes more than documents (README, Run it). Whoever runs it for others
needs this:

1. **TLS at a reverse proxy.** `AUTH_PUBLIC_ORIGIN` and every origin in `AUTH_ALLOWED_ORIGINS` must use `https`; the service
   refuses `http` there, except on localhost. Let only the proxy reach port 8083. Keep port 9083 (gRPC) closed to the outside:
   only `cms` uses it.
2. **The client address.** Let the proxy write it into one header, and name that header in `AUTH_CLIENT_ADDRESS_HEADER`. The
   proxy must overwrite the header and not pass it on. Otherwise everybody can write their own address and has no limit. If
   the header holds a list, `auth` uses the last address. Without the setting, `auth` sees only the
   proxy, and all clients share one limit.
3. **Limits at the proxy.** They come before the limits of the service (README, Sign-in and sessions), which then only have to
   stop slow attempts. For nginx, checked with 1.29:

   ```nginx
   # Empty: no limit, as for the pages without a form and the files.
   map "$request_method $uri" $auth_client {
     default "";
     "~^POST /(sign-in|forgot)$" $binary_remote_addr;
     "~^(GET|POST) /(google|invitations|setup)/" $binary_remote_addr;
   }
   limit_req_zone $auth_client zone=auth:10m rate=30r/m;

   server {
     listen 443 ssl;
     server_name auth.sim.example.org;
     # ssl_certificate and ssl_certificate_key
     location / {
       limit_req zone=auth burst=30 nodelay;
       limit_req_status 429;
       proxy_set_header Host $host;
       proxy_set_header X-Real-IP $remote_addr;
       proxy_pass http://127.0.0.1:8083;
     }
   }
   ```

   With it: `AUTH_CLIENT_ADDRESS_HEADER=X-Real-IP`.

   When another proxy in front of this nginx ends TLS, nginx sees only that proxy, and all clients would share one limit. For
   Caddy, checked with 2.11, let Caddy write the address (`auth-limit` is the host of nginx):

   ```caddyfile
   auth.sim.example.org {
     reverse_proxy auth-limit:8080 {
       header_up X-Real-IP {remote_host}
     }
   }
   ```

   Then nginx needs `listen 8080` without TLS, and `$http_x_real_ip` instead of both `$binary_remote_addr` and `$remote_addr`.
   Let only Caddy reach nginx, and only nginx and the other services reach `auth`. The setting of `auth` stays the same.
4. **A domain for nothing else.** Every host below `AUTH_COOKIE_DOMAIN` gets the access cookie and can set one. So give the
   apps their own sub-domain: for example `auth.sim.example.org` and `cms.sim.example.org`, with
   `AUTH_COOKIE_DOMAIN=sim.example.org`. Never use `example.org` while a blog or a mailing tool lives there. Put every
   app directly below that domain, and only the landing page on the domain itself: the scripts of the pages take the host
   name without its first part as the domain of the cookie with language and theme.
5. **Mail with TLS.** Set `AUTH_SMTP_URL=smtps://<user>:<key>@<host>:465`, or
   `smtp://<user>:<key>@<host>:587?tls=required`. Percent-encode user and key (`@` is `%40`, `/` is `%2F`). A public authority
   must have signed the certificate of the server; the image brings the roots. The admin waits up to 8 s for the mail server,
   and after that gets the link to hand over. Without mail, people cannot give themselves another address.
6. **A signing key.** Set `AUTH_SIGNING_KEY` or `AUTH_KEY_FILE`, and leave `AUTH_DEV_MODE` unset.
