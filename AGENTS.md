# mla-gui — agent guide

## Hard invariants (do not violate)

- **`unsafe_code = "deny"` crate-wide** (`Cargo.toml` `[lints] rust.unsafe_code`).
  Zero `unsafe` in this crate. Cryptography and archive I/O are reached only
  through the safe-Rust `mla` dependency. No `#[allow(unsafe_code)]` — if a task
  seems to need one, stop and reconsider.

## Workflow (mandated)

- **Add deps only via `cargo add`** — never hand-edit `Cargo.toml` versions.
- Hardening passes / pre-release: `cargo +nightly udeps`, `cargo outdated`,
  `cargo audit`, `cargo deny`.
- Lints gate from commit one: `cargo fmt`, `cargo clippy -- -D warnings`.

## Git

Merge fast-forward only (`git merge --ff-only`); never create merge commits.

