# mla-gui

A native, modern GUI for [MLA](https://github.com/ANSSI-FR/MLA) (Multi Layer
Archive) — the authenticated, encrypted, compressed archive format from
ANSSI-FR. Built in pure Rust with [`eframe`/`egui`](https://github.com/emilk/egui);
no web view, no bundled runtime.

## Features

- **Open & browse** an archive in a file-manager view: a breadcrumb tree of its
  entries (`Name` / `Size` / `Type`), navigable by double-clicking folders.
  Enable `File ▸ Settings ▸ Show each entry's SHA-256` to add a
  fourth column with the archive's recorded per-entry hash; it is off by
  default because reading those hashes roughly doubles how long opening an
  archive takes.
- **Inspect** an archive's encryption and signature flags without any key, and
  see signature-verification results once verification keys are supplied.
- **Extract** selected entries — or all — to a directory, with path-traversal
  protection (absolute paths, `..`, and symlink escapes are refused).
- **Create** archives from staged files and folders, with optional
  per-recipient encryption (`.mlapub` keys), signing (`.mlapriv` keys), and
  Brotli compression (levels 0–11). Drag-and-drop staging where the platform
  delivers it (see the Wayland note below).
- **Keygen** — generate an MLA keypair (`<prefix>.mlapub` / `<prefix>.mlapriv`);
  the private key is written `0o600` on Unix.

Everything lives in one window. The **File** menu drives the entry points
(Open / Create / Repair / Generate keys / Settings); Open, Repair, Generate
keys and Settings are modal windows, while Browse and Create are full-window
workspaces. Operations run on a background thread with an `mpsc` result
channel, so the UI never blocks.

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

On Linux, `eframe`/`winit` needs the usual XCB/xkbcommon development headers
(see the CI workflow for the exact package list). Drag-and-drop staging is
disabled under the Wayland winit backend, which delivers no file-drop events;
use the **Add files…** / **Add folder…** buttons there instead.

## Architecture

- `src/ops.rs` — UI-free, unit-tested core wrapping the `mla` crate. All archive
  logic (keygen, info, list, extract, create, path-safe joins) lives here;
  errors surface as human-readable `CoreError` strings.
- `src/app.rs` — thin `egui` shell: a single-window archive manager with a
  **File** menu and two workspaces (`Mode::Browse`, `Mode::Create`). It drives
  `ops` on a background job via an `mpsc` channel and builds a display tree over
  the flat entry list (`render_browse`, reused by both workspaces).
- `src/main.rs` — `eframe` entry point.

Run the tests (core `ops` plus `app` tree/formatting helpers) with:

```sh
cargo test
```

## Contributing

See [`AGENTS.md`](AGENTS.md) for hard invariants (notably `unsafe_code = "deny"`)
and the mandated workflow (`cargo add` for deps; `cargo fmt` and
`cargo clippy -- -D warnings` gate every commit).

## License

LGPL-3.0-only.
