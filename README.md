# mla-gui

A native, modern GUI for [MLA](https://github.com/ANSSI-FR/MLA) (Multi Layer
Archive) — the authenticated, encrypted, compressed archive format from
ANSSI-FR. Built in pure Rust with [`eframe`/`egui`](https://github.com/emilk/egui);
no web view, no bundled runtime.

## Features

- **Create** archives from files, with optional per-recipient encryption
  (`.mlapub` keys), signing (`.mlapriv` keys), and Brotli compression
  (levels 0–11).
- **Inspect** an archive's encryption and signature flags without any key.
- **List** entries (lossless, escaped identifiers).
- **Extract** selected entries — or all — to a directory, with path-traversal
  protection (absolute paths, `..`, and symlink escapes are refused).
- **Keygen** — generate an MLA keypair (`<prefix>.mlapub` / `<prefix>.mlapriv`);
  the private key is written `0o600` on Unix.

Operations run on a background thread with an `mpsc` result channel, so the UI
never blocks.

## Install

Prebuilt (unsigned) binaries for Linux, Windows, and macOS are attached to
each [GitHub release](../../releases). Download the archive for your
platform, unpack it, and run `mla-gui`.

On macOS you may need to clear the quarantine flag:
`xattr -d com.apple.quarantine ./mla-gui`.

## Build & run

Requires a stable Rust toolchain (edition 2024).

```sh
cargo run --release
```

## Architecture

- `src/ops.rs` — UI-free, unit-tested core wrapping the `mla` crate. All archive
  logic lives here; errors surface as human-readable `CoreError` strings.
- `src/app.rs` — thin `egui` shell (tabs for create / open / keygen) that drives
  `ops` on a background job.
- `src/main.rs` — `eframe` entry point.

Run the core tests with:

```sh
cargo test
```

## Contributing

See [`AGENTS.md`](AGENTS.md) for hard invariants (notably `unsafe_code = "deny"`)
and the mandated workflow (`cargo add` for deps; `cargo fmt` and
`cargo clippy -- -D warnings` gate every commit).

## License

LGPL-3.0-only.
