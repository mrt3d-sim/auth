# Setup (MacBook, this repo only)

> Concept/demo — not an official MRT Jakarta product. All operational data is simulated.

No access to `platform`? The README's Run it steps are enough.

## 1. Prerequisites

1. [Homebrew](https://brew.sh), then Docker Desktop: `brew install --cask docker-desktop`. Open it once.
2. Clone this repo: `git clone https://github.com/mrt3d-sim/auth.git && cd auth`. Optional, members only: clone the private companion
   repo `platform` next to it (contract, compose stack, check-secrets).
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
export AUTH_POSTGRES_DSN='postgres://mrt3d@127.0.0.1:55435/mrt3d?sslmode=disable'
cargo run
```

In a second terminal, with the same variable: `cargo run -- user create --login me --role owner`, then open
<http://localhost:8083>. In the compose stack of `platform`: `docker compose exec auth /auth user create --login me --role owner`.

The variables are read from the process environment only; nothing loads `.env` by itself. To use one:
`cp .env.example .env`, fill it in (never commit it), then `set -a; . ./.env; set +a`.

## 3. Test

| Variable | Effect |
|---|---|
| `AUTH_TEST_POSTGRES_DSN` | PostgreSQL server for the integration tests; each test creates and drops its own database `auth_test_*` |
| `AUTH_REQUIRE_INFRA=1` | fail instead of skip when the variable above is unset |
| `AUTH_REQUIRE_PLATFORM=1` | fail instead of skip when `../platform` (contract) is missing |

With Rust and the database of section 2:

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
AUTH_TEST_POSTGRES_DSN="$AUTH_POSTGRES_DSN" AUTH_REQUIRE_INFRA=1 cargo test --locked
```

Without Rust, in the official image (the two volumes keep downloads and build output between runs; the parent folder is mounted so that
the contract test finds `../platform`):

```bash
docker run --rm --network container:auth-testdb -v "$(dirname "$PWD")":/w -w "/w/$(basename "$PWD")" \
  -v auth-cargo:/usr/local/cargo/registry -v auth-target:/target -e CARGO_TARGET_DIR=/target \
  -e AUTH_TEST_POSTGRES_DSN='postgres://mrt3d@127.0.0.1:5432/mrt3d?sslmode=disable' \
  -e AUTH_REQUIRE_INFRA=1 rust:1.100.1 \
  sh -c 'cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked'
```

Licences and advisories: `brew install cargo-deny`, then `cargo deny check`. CI runs it too.

The pages in a browser (Docker, Node 24 or newer and pnpm; it starts its own PostgreSQL, services on the ports from 4400 and small apps
on the ports from 4440, and removes them, but tests the image `auth`, so build that first):

```bash
docker build -t auth .
cd e2e && pnpm install && pnpm exec playwright install chromium webkit
pnpm typecheck && pnpm e2e
pnpm sync:upstream --check     # tokens.css and the mark are those of platform and assets
```

Clean up: `docker rm -f -v auth-testdb && docker volume rm auth-cargo auth-target`.

## 4. Before each commit (members)

```bash
bash ../platform/scripts/check-secrets.sh .
```
