# auth

> Concept/demo — not an official MRT Jakarta product. All operational data is simulated.

## Purpose

Identity service (ADR 0014): accounts, roles and permissions, sign-in for every app, sessions, and signed access tokens that `api` and `cms` verify. It hosts every page on which a person types credentials. Managing accounts happens in the admin of `cms`.

## Stack

- Rust, one crate, one binary: Axum, Askama templates, SQLx, PostgreSQL. No WASM and no JavaScript framework. Go in simulator and api; Rust in cms and auth (NFR-16).
- Exact crate versions in `Cargo.toml` (the same as in `cms` where both use one), committed `Cargo.lock`, toolchain in `rust-toolchain.toml`. The version of Rust also stands in `Dockerfile` and `SETUP.md`; change them together.
- `e2e/` is test tooling only: Playwright in strict TypeScript, pnpm, Node 24 or newer.

## Commands

Status: everything of the contract works. Sign-in with Google was never tried against Google itself.

- `cargo run` — serve on ports 8083 and 9083 (gRPC); needs `AUTH_POSTGRES_DSN`, and a signing key or `AUTH_DEV_MODE=true`
- `cargo run -- user create --login <name> --role <role>`, `-- user set-credentials --login <name>` — hidden prompt on a terminal, else one line from stdin
- `cargo run -- token mint --login <name>` — 10 minute token on stdout; needs `AUTH_SIGNING_KEY` or the key file
- `cargo run -- key generate` — a value for `AUTH_SIGNING_KEY`
- `cargo fmt --check` and `cargo clippy --locked --all-targets -- -D warnings` — lint
- `cargo test --locked` — tests; the variables are in SETUP.md, with a way to run all of this in a container when Rust is not installed
- `cargo deny check` — advisories and licences
- `docker build -t auth .` — image
- `cd e2e && pnpm e2e` — the image `auth` in Chromium and WebKit; `pnpm typecheck`; `pnpm sync:upstream [--check]` — tokens, accessibility panel, mark and proto from the siblings
- `bash ../platform/scripts/check-secrets.sh .` — run before every commit

Full stack: `make up` from `../platform`.

## Modules

| File | Holds |
|---|---|
| `server.rs` | Router, origin check, `no-store`, `App`, `answer` (2 s limit and log for every query) |
| `pages.rs`, `templates/` | The pages and the sign-in form; `render` sets CSP and language |
| `link_pages.rs`, `account_page.rs` | Invitations, set-up links and `/forgot`; `/account` and `/account/confirm/{code}` |
| `avatars.rs` | Pictures: re-encoding (PNG, JPEG, WebP in; a JPEG of 256 px out), storing and `/avatars/{file}` |
| `google.rs`, `google_pages.rs` | The provider, the ID token and the flow cookie; `/google/start`, `/google/callback` and unlinking |
| `grpc.rs`, `proto.rs`, `proto/` | The 25 calls: they translate between messages and `accounts/`, nothing more |
| `access.rs` | The rules, each once: `Actor` (who acts), `Change` (a change with its audit rows and events), `Reason` |
| `accounts/` | `users.rs`, `roles.rs`, `links.rs`: what the admin changes; `linked.rs`: the Google account; `email.rs`: one's own new address, which waits for its link |
| `events.rs`, `mail.rs` | RabbitMQ in the background, and the messages; neither can fail a call |
| `session_api.rs` | `/v1/session*`, the key set, CORS, `Visit` (who sends a request) |
| `session.rs` | Start, rotate and end a session |
| `accounts.rs` | `Person` with permissions, what the command line and the person change |
| `keys.rs`, `cookies.rs`, `return_to.rs`, `limit.rs`, `client.rs`, `hash.rs`, `audit.rs` | One job each |
| `i18n/`, `icons.rs`, `assets.rs`, `head.js`, `public/` | Texts, pictures and files of the pages |
| `main.rs`, `config.rs`, `log.rs` | Command line, settings, log lines |

## Contracts

- `../platform/contracts/auth/` in the private companion repo `platform` (members only). Never edit it here and never invent a field; change it in `platform` first, then here.
- `tests/contract.rs` validates real answers against `openapi.yaml`, fails when an endpoint or status code is not covered, and checks the token fixtures that `cms` and `api` use too.

Platform docs (same private repo): `docs/PRD.md`, `docs/ARCHITECTURE.md`, `docs/decisions/0014-auth-service.md`, `docs/DESIGN.md`.

## Rules

- No credentials in any file, prompt, commit or log. `.env` is untracked; `.env.example` has names only. Never log the DSN, a key, a token, a code, a cookie, an e-mail address or what somebody typed; people appear as their user id. Types that hold a key or a token have no `Debug` (a test looks).
- Sign-in wording (decision 220) only under `src/`, `templates/`, `tests/` and `e2e/`; in migrations, docs and CI write around it: "sign-in credentials", `credential_hash`. The scanner also refuses the word with a quoted value beside it, and any identifier with `database` and an underscore after it. Never the older word with "phrase".
- No sign-up, as a page or as an endpoint; a test asks for the usual addresses.
- The database is shared. Everything here lives in schema `auth`: write `auth.<table>` in every migration and query.
- Never edit an applied migration; add a new file to `migrations/`. Accounts and audit rows are never deleted; the trigger `last_owner` keeps one owner who can sign in.
- Every change to an account, a role or a link runs in `access::begin`, one after the other. A change of roles, a
  disabled and a deleted account, new credentials and sessions ended from outside also have an event with the new version, sent after the commit.
- `src/proto/` is a copy of the contract; change it there and run `pnpm sync:upstream`.
- The page of a link logs its route and never the code; `/forgot` answers the same for every name.
- Every change to what an account may do, its status or its credentials raises `security_version` in the same transaction and writes an audit row. Never credentials, a code, a token or an address in a row.
- Use SQLx queries checked at run time (`sqlx::query`), not the macros that need a database while compiling.
- An address from outside goes through `return_to::checked` before it is used in a redirect or a link.
- Every POST passes the origin check in `server.rs`; a GET changes nothing except `/v1/session/resume` and `/google/callback`, which needs its own cookie and `state`. CORS only for the two routes in `for_scripts`.
- Every action on a page is a form or a link that works without JavaScript; `menu.js` only adds comfort. A refused form comes back with what was typed, except the credentials.
- UI texts are in `src/i18n/id.json` and `en.json`, both in every page; tests find a missing or unused key. Every page extends `templates/base.html`, which has the header, the language, theme, accessibility and account menus and the disclaimer bar (NFR-10, text unchanged).
- `public/tokens.css`, `a11y.css` and `a11y.js` are copies of `platform/design/`; never edit them here. The script in the head knows the same choices; a test compares them.
- `/healthz` never asks the database; every other endpoint answers within about 2 s, the two for Google within 10 s, and the gRPC calls that send mail (`CreateUser`, `CreateSetupLink`, `CreateInvitation`) within 10 s: 2 for the database, then 8 for the mail server. `POST /account/email` within about 12 s: 2 for the database, 8 for the mail server, 2 to take the address back.
- Google never makes an account, and only `sub` is stored, and the picture after `auth` re-encoded it: it is fetched only from
  `*.googleusercontent.com` (or the provider itself), in the background, and a failure never stops a sign-in. No page or app loads
  anything from Google. Tests and CI never ask Google and have no real client; the mock providers are
  `tests/common/provider.rs` and `e2e/provider.ts`. The HTTP client blocks: call it only through `Google::away`.
- Logs: `ts`, `level`, `service`, `msg`, `request_id` (ADR 0012); every 5xx logs its cause. A command logs to stderr, its answer is on stdout.
- README and other docs carry "Concept/demo — not an official MRT Jakarta product. All operational data is simulated." (decision 204).
- Actions in CI are pinned by commit SHA with a version comment.
- Conventional Commits (`feat(scope):`, `fix:`, `chore:`, `docs:`), subject under 72 characters, one logical change per commit, no `Co-Authored-By`.
- Changes reach `main` by a pull request (owner, 2026-12-24), which replaces "push to `main`" in older rules: one branch per topic; `gh pr create --assignee @me` with what, why, evidence and before/after; an independent reviewer agent comments and its findings are mended; with green CI a merge commit, then the branch is deleted. Small useful PRs, never a force-push; on conflicts merge `main` into the branch.
- Public repo. CI publishes each green commit on `main` to GHCR (decision 310); the hosted stack is in `platform/deploy` (ADR 0015).

## Requirements

Owned (PRD `AUTH-*`): AUTH-01 to AUTH-09 are done, and the part of AUTH-10 that publishes.

Applicable NFRs: NFR-09 (Indonesian and English), NFR-10 (disclaimer), NFR-13 (no credentials), NFR-14 (public, hosted), NFR-15 (contract-first), NFR-16 (languages), NFR-17 (runs standalone), NFR-18 (CI: lint, tests, check-secrets), NFR-22 (accessibility).
