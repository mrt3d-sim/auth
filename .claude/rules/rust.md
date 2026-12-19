# Rust rules

- Axum is the only web framework; Askama renders the pages. Handlers stay thin; a rule is a function in its module, and only `session.rs`, `accounts.rs` and `audit.rs` write SQL beyond one lookup.
- Response shapes come from `../platform/contracts/auth/`; change the contract in platform first. Every endpoint and status code is in the contract test.
- SQLx queries checked at run time, always `auth.<table>`. Never edit an applied migration; add a file.
- Standard library and present crates first. A new crate is pinned `=`, with only the features in use, and passes `cargo deny check`.
- No `unwrap` or `expect` outside tests, except where the message says why it cannot fail. No `unsafe`.
- Log with `tracing`: a fixed English message, values in their own fields (ADR 0012). Every 5xx logs its cause.
- Config from environment (names in `.env.example`); an invalid value stops the start, and the message names the variable, not the value.
- `cargo fmt` and `cargo clippy --locked --all-targets -- -D warnings` clean. Tests run against a real PostgreSQL, each in its own database.
