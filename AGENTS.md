# mla-gui — agent guide

Native `eframe`/`egui` GUI for MLA (Multi Layer Archive) archives. Pure safe
Rust, edition 2024. Depends on `mla` 2.1.0 for all crypto and archive I/O.

## Layout

- `src/ops.rs` — UI-free, unit-tested core over `mla` (keygen, info, list,
  extract, create, path-safe joins). Errors are human-readable `CoreError`
  strings. **Put archive logic here, never in the UI.**
- `src/app.rs` — `egui` shell: one window, a **File** menu, and two workspaces
  (`Mode::Browse`, `Mode::Create`). Jobs run off-thread over an `mpsc` channel
  (`JobResult`); file dialogs likewise (`DialogResult`). The file view is a
  display tree (`build_tree` / `render_browse`) reused by both workspaces.
- `src/main.rs` — `eframe` entry point.
- `plans/` — untracked implementation plans (history/context only).

## Hard invariants (do not violate)

- **`unsafe_code = "deny"` crate-wide** (`Cargo.toml` `[lints] rust.unsafe_code`).
  Zero `unsafe` in this crate. Cryptography and archive I/O are reached only
  through the safe-Rust `mla` dependency. No `#[allow(unsafe_code)]` — if a task
  seems to need one, stop and reconsider.
- **UI never blocks.** All archive work runs on a worker thread via `spawn_job`
  (64 MiB stack — mla's post-quantum crypto uses large stack buffers); results
  reach the UI through `JobResult`. Keep long work off the `update` path.
- **Extraction stays sandboxed.** Paths are joined through `ops::safe_join`,
  which refuses absolute paths, `..`, and symlink escapes. Don't bypass it.

## Workflow (mandated)

- **Add deps only via `cargo add`** — never hand-edit `Cargo.toml` versions.
- Lints gate from commit one: `cargo fmt`, `cargo clippy -- -D warnings`,
  `cargo test` (mirrors CI in `.github/workflows/ci.yml`).
- Hardening passes / pre-release: `cargo +nightly udeps`, `cargo outdated`,
  `cargo audit`, `cargo deny`.

## Git

Merge fast-forward only (`git merge --ff-only`); never create merge commits.
