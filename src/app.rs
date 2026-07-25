use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};

use egui_extras::{Column, TableBuilder};

use crate::ops::{self, ArchiveInfo, CreateOptions, EntryMeta, RepairOutcome, Verification};

// Icon glyphs kept as ASCII-safe unicode escapes (repo convention).
const ICON_FOLDER: &str = "\u{1F4C1}"; // file folder
const ICON_FILE: &str = "\u{1F4C4}"; // page
const ICON_LOCK: &str = "\u{1F512}"; // closed lock
const ICON_UNLOCK: &str = "\u{1F513}"; // open lock
const ICON_SIGN: &str = "\u{270D}"; // writing hand
const ICON_CHECK: &str = "\u{2714}"; // check mark
const ICON_WARN: &str = "\u{26A0}"; // warning sign
const ICON_UP: &str = "\u{2B06}"; // up arrow
const ICON_HOME: &str = "\u{1F3E0}"; // house
const ICON_KEY: &str = "\u{1F511}"; // key
const ICON_GEAR: &str = "\u{2699}"; // gear

/// Which workspace the window is showing.
#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum Mode {
    /// Browsing and extracting an opened archive (file-manager view).
    #[default]
    Browse,
    /// Staging files on disk to write a new archive.
    Create,
}

/// Result of a background job, sent back to the UI thread.
enum JobResult {
    Keygen(Result<(PathBuf, PathBuf), String>),
    Info(Result<ArchiveInfo, String>),
    List(Result<(Vec<EntryMeta>, Verification), String>),
    Extract(Result<(usize, Verification), String>),
    Create(Result<usize, String>),
    Repair(Result<RepairOutcome, String>),
    /// Archive info for the Repair dialog's input archive, kept separate from
    /// Browse's `archive_info` so the two dialogs never overwrite each other.
    RepairInfo(Result<ArchiveInfo, String>),
}

/// A file-dialog outcome produced off the UI thread and applied in `update`.
enum DialogResult {
    /// Open dialog: an archive to inspect.
    Archive(PathBuf),
    /// Keygen window: the output prefix.
    KeygenPrefix(PathBuf),
    /// Browse: the extraction output folder.
    ExtractDir(PathBuf),
    /// Create: files staged as inputs.
    AddFiles(Vec<PathBuf>),
    /// Create: a folder whose contents are staged as inputs.
    AddFolder(PathBuf),
    /// Create: the archive path to write, which also starts the create job.
    SaveArchive(PathBuf),
    /// Repair: the damaged archive to salvage.
    RepairArchive(PathBuf),
    /// Repair: the path to write the recovered archive to, which also starts
    /// the repair job.
    RepairOutput(PathBuf),
    /// Keys picked for one of the key slots.
    Keys(KeySlot, Vec<PathBuf>),
}

/// Which key list a `DialogResult::Keys` payload extends.
#[derive(Clone, Copy)]
enum KeySlot {
    Decryption,
    Verification,
    CreateEncrypt,
    CreateSign,
    RepairDecrypt,
    RepairOutEncrypt,
    RepairOutSign,
}

/// What a `multi_key_picker` row did this frame.
#[derive(PartialEq, Eq)]
enum KeyPickerAction {
    Idle,
    /// The add button was clicked; the caller spawns the picker dialog.
    Pick,
    /// The clear button was clicked; the slot was emptied synchronously.
    Cleared,
}

#[derive(Default)]
pub struct MlaGuiApp {
    mode: Mode,
    status: String,
    busy: bool,
    rx: Option<Receiver<JobResult>>,
    dialog_rx: Option<Receiver<Option<DialogResult>>>,

    /// Open-archive modal window visibility.
    show_open: bool,
    /// Keygen modal window visibility.
    show_keygen: bool,
    /// Settings modal window visibility.
    show_settings: bool,
    /// Setting: show each entry's recorded SHA-256 in the Browse file view.
    /// Off by default because switching it on makes every archive listing read
    /// one end-of-entry block per entry, roughly doubling how long an open
    /// takes. When it is off, `list_entries` is asked for `HashRead::Skip` and
    /// the work is never done — not merely hidden.
    show_hash: bool,
    /// True while a List job started solely to pick up recorded hashes (the
    /// user just ticked `show_hash`) is in flight. It re-lists the same
    /// archive with the same keys, so the arriving result must not reset the
    /// user's selection or current folder the way a fresh open does.
    hash_refresh: bool,

    // Browse (open / inspect / extract) state.
    archive_path: Option<PathBuf>,
    archive_info: Option<ArchiveInfo>,
    decryption_keys: Vec<PathBuf>,
    verification_keys: Vec<PathBuf>,
    entries: Vec<EntryMeta>,
    tree: Option<FileTree>,
    /// Current folder inside the archive, as display path components.
    current_path: Vec<String>,
    selected: HashSet<String>,
    extract_dir: Option<PathBuf>,
    verification: Option<Verification>,
    /// True once the user has committed to opening the chosen archive by
    /// clicking "Open" in the Open dialog — as opposed to merely selecting it.
    /// The state bar and browse body reflect an archive only when this is set.
    opened: bool,
    /// True while a List job launched by clicking "Open" is in flight. On
    /// success it promotes to `opened`; on failure it is cleared and `opened`
    /// stays false. Distinguishes a committed-open list from the dialog's
    /// key-change auto-refresh (which never sets this).
    pending_open: bool,

    // Create state.
    create_inputs: Vec<(PathBuf, String)>,
    /// Display tree over `create_inputs`, rebuilt on every mutation of it
    /// (add files/folder, drop, remove selected, clear). Leaf ids are the
    /// stringified index into `create_inputs` (the selection key); sizes come
    /// from each source file's metadata read at rebuild time (0 if unreadable).
    create_tree: Option<FileTree>,
    /// Current folder inside the staging tree, as display path components.
    create_current_path: Vec<String>,
    /// Selected staging entries, keyed by the stringified `create_inputs` index.
    create_selected: HashSet<String>,
    create_output: Option<PathBuf>,
    create_enc_keys: Vec<PathBuf>,
    create_sign_keys: Vec<PathBuf>,
    create_compress: bool,
    create_level: u32,

    /// False under the Wayland winit backend, which delivers no file DnD.
    /// Set once at startup from `WAYLAND_DISPLAY`.
    dnd_available: bool,

    // Keygen state.
    keygen_prefix: Option<PathBuf>,

    // Repair state. Deliberately separate from Browse/Create so a repair in
    // progress never disturbs an opened archive or a staged creation.
    show_repair: bool,
    repair_archive: Option<PathBuf>,
    repair_info: Option<ArchiveInfo>,
    repair_dec_keys: Vec<PathBuf>,
    repair_out_enc_keys: Vec<PathBuf>,
    repair_out_sign_keys: Vec<PathBuf>,
    repair_compress: bool,
    repair_level: u32,
    repair_output: Option<PathBuf>,
}

impl MlaGuiApp {
    /// Build the app. Nothing is persisted across runs: key paths, the
    /// extract dir, the archive, entry list, and selection all start empty.
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        Self {
            status: "Ready".to_owned(),
            create_compress: true,
            create_level: 5,
            repair_compress: true,
            repair_level: 5,
            dnd_available: std::env::var_os("WAYLAND_DISPLAY").is_none(),
            ..Default::default()
        }
    }

    /// Spawn `f` on a worker thread; its `JobResult` is delivered to `update`.
    fn spawn_job<F>(&mut self, ctx: &egui::Context, f: F)
    where
        F: FnOnce() -> JobResult + Send + 'static,
    {
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.busy = true;
        self.status = "Working…".to_owned();
        let ctx = ctx.clone();
        // mla's post-quantum crypto uses large stack buffers; the default 2 MiB
        // thread stack overflows in debug builds, so reserve a generous stack.
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let result = f();
                let _ = tx.send(result);
                ctx.request_repaint();
            })
            .expect("failed to spawn worker thread");
    }

    /// What a listing should do about recorded SHA-256 hashes: read them only
    /// when the Browse view is actually going to show them.
    fn hash_read(&self) -> ops::HashRead {
        if self.show_hash {
            ops::HashRead::Recorded
        } else {
            ops::HashRead::Skip
        }
    }

    fn poll_job(&mut self) {
        let Some(rx) = &self.rx else { return };
        let Ok(result) = rx.try_recv() else { return };
        self.rx = None;
        self.busy = false;
        match result {
            JobResult::Keygen(Ok((pubp, privp))) => {
                self.status = format!("Wrote {} and {}", pubp.display(), privp.display());
            }
            JobResult::Info(Ok(info)) => {
                self.archive_info = Some(info);
                self.status = format!(
                    "Archive: encryption={}, signature={}",
                    info.encryption, info.signature
                );
            }
            JobResult::List(Ok((names, verification))) => {
                self.status = format!(
                    "Listed {} entries · {}",
                    names.len(),
                    verification_text(verification)
                );
                self.verification = Some(verification);
                // A refresh triggered by the SHA-256 setting re-lists the same
                // archive with the same keys; only the hashes differ, so the
                // user's selection and current folder stay valid. A real open
                // or key change starts from the root with nothing selected.
                if self.hash_refresh {
                    self.hash_refresh = false;
                } else {
                    self.selected.clear();
                    self.current_path.clear();
                }
                self.tree = Some(build_tree(&names));
                self.entries = names;
                if self.pending_open {
                    self.opened = true;
                    self.show_open = false;
                    self.pending_open = false;
                }
            }
            JobResult::Extract(Ok((n, verification))) => {
                self.status = format!(
                    "Extracted {n} entries · {}",
                    verification_text(verification)
                );
                self.verification = Some(verification);
            }
            JobResult::Create(Ok(n)) => {
                self.status = format!("Created archive with {n} entries");
            }
            JobResult::Repair(Ok(outcome)) => {
                let out = self
                    .repair_output
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                self.status = if outcome.complete {
                    format!("Recovered archive written to {out} (complete \u{2014} no data lost)")
                } else {
                    format!(
                        "Recovered archive written to {out} (partial \u{2014} stopped at {})",
                        outcome.stop_reason
                    )
                };
                self.show_repair = false;
            }
            JobResult::RepairInfo(Ok(info)) => {
                self.repair_info = Some(info);
            }
            JobResult::Repair(Err(e)) => {
                // Leave the dialog open so the user can adjust keys and retry.
                self.status = format!("Error: {e}");
            }
            JobResult::RepairInfo(Err(e)) => {
                self.repair_info = None;
                self.status = format!("Error: {e}");
            }
            JobResult::List(Err(e)) => {
                // The archive can no longer be listed with the current keys
                // (e.g. the decryption key was removed from an encrypted
                // archive), so the last successful signature-verification
                // result is stale. Clear it so the Open dialog's "Archive
                // state" section reacts to the current key set instead of
                // showing the previous result.
                self.verification = None;
                self.pending_open = false;
                self.hash_refresh = false;
                self.status = format!("Error: {e}");
            }
            JobResult::Keygen(Err(e))
            | JobResult::Info(Err(e))
            | JobResult::Extract(Err(e))
            | JobResult::Create(Err(e)) => {
                self.pending_open = false;
                self.status = format!("Error: {e}");
            }
        }
    }

    /// Run a native file dialog on a worker thread so the UI keeps painting
    /// while it is open; the picked `DialogResult` is applied in `update`. At
    /// most one dialog runs at a time — clicks while one is open are ignored.
    fn spawn_dialog<F>(&mut self, ctx: &egui::Context, f: F)
    where
        F: FnOnce() -> Option<DialogResult> + Send + 'static,
    {
        if self.dialog_rx.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.dialog_rx = Some(rx);
        let ctx = ctx.clone();
        std::thread::Builder::new()
            .spawn(move || {
                let result = f();
                let _ = tx.send(result);
                ctx.request_repaint();
            })
            .expect("failed to spawn dialog thread");
    }

    /// Spawn a multi-select key picker for `slot`, filtered to `.{ext}` files.
    fn spawn_key_dialog(&mut self, ctx: &egui::Context, slot: KeySlot, ext: &'static str) {
        self.spawn_dialog(ctx, move || {
            rfd::FileDialog::new()
                .add_filter("MLA key", &[ext])
                .pick_files()
                .map(|paths| DialogResult::Keys(slot, paths))
        });
    }

    fn poll_dialog(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.dialog_rx else { return };
        let Ok(result) = rx.try_recv() else { return };
        self.dialog_rx = None;
        let Some(result) = result else { return };
        match result {
            DialogResult::Archive(path) => {
                self.archive_path = Some(path.clone());
                self.archive_info = None;
                self.entries.clear();
                self.tree = None;
                self.current_path.clear();
                self.selected.clear();
                self.verification = None;
                self.opened = false;
                self.spawn_job(ctx, move || {
                    JobResult::Info(ops::read_archive_info(&path).map_err(|e| e.to_string()))
                });
            }
            DialogResult::KeygenPrefix(path) => {
                self.keygen_prefix = Some(path);
            }
            DialogResult::ExtractDir(dir) => {
                self.extract_dir = Some(dir);
            }
            DialogResult::AddFiles(paths) => {
                for path in paths {
                    let name = file_name_or(&path, "entry");
                    self.create_inputs.push((path, name));
                }
                self.rebuild_create_tree();
            }
            DialogResult::AddFolder(dir) => match ops::collect_dir_inputs(&dir) {
                Ok(mut inputs) => {
                    self.create_inputs.append(&mut inputs);
                    self.rebuild_create_tree();
                }
                Err(e) => self.status = format!("Error: {e}"),
            },
            DialogResult::SaveArchive(path) => {
                self.create_output = Some(path.clone());
                let opts = CreateOptions {
                    output: path,
                    inputs: self.create_inputs.clone(),
                    encryption_keys: self.create_enc_keys.clone(),
                    signing_keys: self.create_sign_keys.clone(),
                    compression_level: if self.create_compress {
                        Some(self.create_level)
                    } else {
                        None
                    },
                };
                self.spawn_job(ctx, move || {
                    JobResult::Create(ops::create(&opts).map_err(|e| e.to_string()))
                });
            }
            DialogResult::RepairArchive(path) => {
                self.repair_archive = Some(path.clone());
                self.repair_info = None;
                self.spawn_job(ctx, move || {
                    JobResult::RepairInfo(ops::read_archive_info(&path).map_err(|e| e.to_string()))
                });
            }
            DialogResult::RepairOutput(path) => {
                let Some(archive) = self.repair_archive.clone() else {
                    self.status = "Choose a damaged archive first".to_owned();
                    return;
                };
                self.repair_output = Some(path.clone());
                let dec = self.repair_dec_keys.clone();
                let enc = self.repair_out_enc_keys.clone();
                let sign = self.repair_out_sign_keys.clone();
                let level = if self.repair_compress {
                    Some(self.repair_level)
                } else {
                    None
                };
                self.spawn_job(ctx, move || {
                    JobResult::Repair(
                        ops::repair(&archive, &dec, &path, &enc, &sign, level)
                            .map_err(|e| e.to_string()),
                    )
                });
            }
            DialogResult::Keys(slot, paths) => {
                match slot {
                    KeySlot::Decryption => self.decryption_keys.extend(paths),
                    KeySlot::Verification => self.verification_keys.extend(paths),
                    KeySlot::CreateEncrypt => self.create_enc_keys.extend(paths),
                    KeySlot::CreateSign => self.create_sign_keys.extend(paths),
                    KeySlot::RepairDecrypt => self.repair_dec_keys.extend(paths),
                    KeySlot::RepairOutEncrypt => self.repair_out_enc_keys.extend(paths),
                    KeySlot::RepairOutSign => self.repair_out_sign_keys.extend(paths),
                }
                // Adding a decryption/verification key in the Open dialog must
                // refresh the archive-state section, which only a List job
                // computes. Skip while a job is in flight or before an archive
                // is chosen.
                if matches!(slot, KeySlot::Decryption | KeySlot::Verification)
                    && self.archive_path.is_some()
                    && !self.busy
                {
                    let archive = self.archive_path.clone().unwrap();
                    let dec = self.decryption_keys.clone();
                    let ver = self.verification_keys.clone();
                    let hashes = self.hash_read();
                    self.spawn_job(ctx, move || {
                        JobResult::List(
                            ops::list_entries(&archive, &dec, &ver, hashes)
                                .map_err(|e| e.to_string()),
                        )
                    });
                }
            }
        }
    }
}

impl eframe::App for MlaGuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_job();
        self.poll_dialog(&ctx);

        self.menu_bar(ui);
        self.security_banner(ui);
        self.status_bar(ui);
        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_enabled_ui(!self.busy, |ui| match self.mode {
                Mode::Browse => self.browse_body(ui, &ctx),
                Mode::Create => self.create_body(ui, &ctx),
            });
        });
        self.keygen_window(&ctx);
        self.open_dialog(&ctx);
        self.repair_dialog(&ctx);
        self.settings_window(&ctx);
    }
}

// Shell: toolbar, security banner, status bar, keys panel, keygen window.
impl MlaGuiApp {
    fn menu_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("menubar").show(ui, |ui| {
            egui::MenuBar::new().ui(ui, |ui| {
                ui.menu_button("File", |ui| {
                    if ui.button(format!("{ICON_FOLDER} Open\u{2026}")).clicked() {
                        self.mode = Mode::Browse;
                        self.show_open = true;
                        ui.close();
                    }
                    if ui.button(format!("{ICON_FILE} Create")).clicked() {
                        self.mode = Mode::Create;
                        self.show_open = false;
                        ui.close();
                    }
                    if ui.button(format!("{ICON_WARN} Repair\u{2026}")).clicked() {
                        self.show_repair = true;
                        ui.close();
                    }
                    ui.separator();
                    if ui
                        .button(format!("{ICON_KEY} Generate keys\u{2026}"))
                        .clicked()
                    {
                        self.show_keygen = true;
                        ui.close();
                    }
                    ui.separator();
                    if ui.button(format!("{ICON_GEAR} Settings\u{2026}")).clicked() {
                        self.show_settings = true;
                        ui.close();
                    }
                });
                ui.separator();
                ui.label(match self.mode {
                    Mode::Browse => "Browse archive",
                    Mode::Create => "Create archive",
                });
            });
        });
    }

    /// Modal shown by File \u{25B8} Open: pick the archive, the decryption key,
    /// and the verification key, and see the archive's encryption/signature/
    /// verification state. Picking the archive reads its info immediately;
    /// "Open" lists its contents (which also computes verification).
    fn open_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_open {
            return;
        }
        let mut open = true;
        egui::Window::new("Open an archive")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                if ui
                    .button(format!("{ICON_FOLDER} Choose archive (.mla)\u{2026}"))
                    .clicked()
                {
                    self.spawn_dialog(ctx, || {
                        rfd::FileDialog::new()
                            .add_filter("MLA archive", &["mla"])
                            .pick_file()
                            .map(DialogResult::Archive)
                    });
                }
                match &self.archive_path {
                    Some(p) => {
                        ui.monospace(p.display().to_string());
                    }
                    None => {
                        ui.weak("No archive chosen.");
                    }
                }
                ui.add_space(6.0);

                let mut keys_changed = false;
                match multi_key_picker(ui, "Decryption key (.mlapriv)", &mut self.decryption_keys) {
                    KeyPickerAction::Pick => {
                        self.spawn_key_dialog(ctx, KeySlot::Decryption, "mlapriv")
                    }
                    KeyPickerAction::Cleared => keys_changed = true,
                    KeyPickerAction::Idle => {}
                }
                ui.add_space(4.0);
                match multi_key_picker(ui, "Verification key (.mlapub)", &mut self.verification_keys)
                {
                    KeyPickerAction::Pick => {
                        self.spawn_key_dialog(ctx, KeySlot::Verification, "mlapub")
                    }
                    KeyPickerAction::Cleared => keys_changed = true,
                    KeyPickerAction::Idle => {}
                }
                ui.small(
                    "Leave decryption empty for unencrypted archives; leave \
                     verification empty to skip signature checking.",
                );
                // A key was just cleared: re-list so the archive-state section
                // below reflects the new key set without waiting for "Open".
                // (Adding a key re-lists from `poll_dialog` when the pick
                // returns.) Listing is the only op that computes `Verification`.
                // Skip while a job is in flight or before an archive is chosen.
                if keys_changed && self.archive_path.is_some() && !self.busy {
                    let archive = self.archive_path.clone().unwrap();
                    let dec = self.decryption_keys.clone();
                    let ver = self.verification_keys.clone();
                    let hashes = self.hash_read();
                    self.spawn_job(ctx, move || {
                        JobResult::List(
                            ops::list_entries(&archive, &dec, &ver, hashes)
                                .map_err(|e| e.to_string()),
                        )
                    });
                }
                ui.add_space(8.0);
                ui.separator();

                ui.strong("Archive state");
                match self.archive_info {
                    None => {
                        ui.weak("Pick an archive to read its state.");
                    }
                    Some(info) => {
                        if info.encryption {
                            ui.colored_label(
                                egui::Color32::GREEN,
                                format!("{ICON_LOCK} Encrypted"),
                            );
                        } else {
                            ui.colored_label(
                                egui::Color32::GRAY,
                                format!("{ICON_UNLOCK} Not encrypted"),
                            );
                        }
                        if !info.signature {
                            ui.colored_label(egui::Color32::GRAY, "Not signed");
                        } else {
                            match self.verification {
                                Some(Verification::Verified { matched, supplied }) => {
                                    ui.colored_label(
                                        egui::Color32::GREEN,
                                        format!(
                                            "{ICON_CHECK} Signed \u{2013} verified ({matched}/{supplied})"
                                        ),
                                    );
                                }
                                Some(Verification::NotRequested) => {
                                    ui.colored_label(
                                        egui::Color32::YELLOW,
                                        format!(
                                            "{ICON_WARN} Signed \u{2013} not verified (add a verification key)"
                                        ),
                                    );
                                }
                                None => {
                                    ui.colored_label(
                                        egui::Color32::YELLOW,
                                        format!("{ICON_WARN} Signed \u{2013} not yet checked (click Open)"),
                                    );
                                }
                            }
                        }
                    }
                }
                ui.add_space(8.0);
                ui.separator();

                ui.horizontal(|ui| {
                    let can_open = self.archive_path.is_some() && !self.busy;
                    if ui.add_enabled(can_open, egui::Button::new("Open")).clicked() {
                        let archive = self.archive_path.clone().unwrap();
                        let dec = self.decryption_keys.clone();
                        let ver = self.verification_keys.clone();
                        let hashes = self.hash_read();
                        self.spawn_job(ctx, move || {
                            JobResult::List(
                                ops::list_entries(&archive, &dec, &ver, hashes)
                                    .map_err(|e| e.to_string()),
                            )
                        });
                        self.pending_open = true;
                    }
                    if self.busy {
                        ui.spinner();
                    }
                });
            });
        if !open {
            self.show_open = false;
        }
    }

    /// Modal shown by File \u{25B8} Repair\u{2026}: salvage a truncated or
    /// damaged archive into a fresh, valid one. The mla truncated reader never
    /// verifies signatures, so the original signature is always lost.
    fn repair_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_repair {
            return;
        }
        let mut open = true;
        egui::Window::new("Repair a damaged archive")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                if ui
                    .button(format!("{ICON_WARN} Choose damaged archive (.mla)\u{2026}"))
                    .clicked()
                {
                    self.spawn_dialog(ctx, || {
                        rfd::FileDialog::new()
                            .add_filter("MLA archive", &["mla"])
                            .pick_file()
                            .map(DialogResult::RepairArchive)
                    });
                }
                match &self.repair_archive {
                    Some(p) => {
                        ui.monospace(p.display().to_string());
                    }
                    None => {
                        ui.weak("No archive chosen.");
                    }
                }
                ui.add_space(6.0);
                ui.separator();

                ui.strong("Damaged archive state");
                match self.repair_info {
                    None => {
                        ui.weak("Pick an archive to read its state.");
                    }
                    Some(info) => {
                        if info.encryption {
                            ui.colored_label(
                                egui::Color32::GREEN,
                                format!("{ICON_LOCK} Encrypted \u{2013} add its decryption key"),
                            );
                        } else {
                            ui.colored_label(
                                egui::Color32::GRAY,
                                format!("{ICON_UNLOCK} Not encrypted"),
                            );
                        }
                        if info.signature {
                            ui.colored_label(
                                egui::Color32::YELLOW,
                                format!(
                                    "{ICON_SIGN} Signed \u{2013} the signature is not recoverable"
                                ),
                            );
                        } else {
                            ui.colored_label(egui::Color32::GRAY, "Not signed");
                        }
                    }
                }
                ui.small(
                    "Recovery drops the original signature: the recovered archive is \
                     unsigned unless you add a signing key below.",
                );
                ui.add_space(8.0);

                if multi_key_picker(ui, "Decryption key (.mlapriv)", &mut self.repair_dec_keys)
                    == KeyPickerAction::Pick
                {
                    self.spawn_key_dialog(ctx, KeySlot::RepairDecrypt, "mlapriv");
                }
                ui.small("Leave empty for an unencrypted archive.");
                ui.add_space(8.0);
                ui.separator();

                egui::CollapsingHeader::new(format!("{ICON_KEY} Recovered archive options"))
                    .default_open(false)
                    .show(ui, |ui| {
                        if multi_key_picker(
                            ui,
                            "Encrypt for (.mlapub)",
                            &mut self.repair_out_enc_keys,
                        ) == KeyPickerAction::Pick
                        {
                            self.spawn_key_dialog(ctx, KeySlot::RepairOutEncrypt, "mlapub");
                        }
                        if self.repair_out_enc_keys.is_empty() {
                            ui.colored_label(
                                egui::Color32::YELLOW,
                                "No recipient \u{2014} recovered archive will NOT be encrypted.",
                            );
                        }
                        ui.add_space(6.0);
                        if multi_key_picker(
                            ui,
                            "Sign with (.mlapriv)",
                            &mut self.repair_out_sign_keys,
                        ) == KeyPickerAction::Pick
                        {
                            self.spawn_key_dialog(ctx, KeySlot::RepairOutSign, "mlapriv");
                        }
                        if !self.repair_out_sign_keys.is_empty() {
                            ui.colored_label(
                                egui::Color32::YELLOW,
                                "Signing here is a NEW authorship claim, not the original \
                                 signature.",
                            );
                        }
                        ui.add_space(6.0);
                        ui.checkbox(&mut self.repair_compress, "Compress");
                        if self.repair_compress {
                            ui.add(
                                egui::Slider::new(&mut self.repair_level, 0..=11)
                                    .text("compression level"),
                            );
                        }
                    });

                ui.add_space(8.0);
                ui.separator();
                ui.horizontal(|ui| {
                    let can_repair = self.repair_archive.is_some() && !self.busy;
                    if ui
                        .add_enabled(can_repair, egui::Button::new("Recover to\u{2026}"))
                        .clicked()
                    {
                        self.spawn_dialog(ctx, || {
                            rfd::FileDialog::new()
                                .add_filter("MLA archive", &["mla"])
                                .set_file_name("recovered.mla")
                                .save_file()
                                .map(DialogResult::RepairOutput)
                        });
                    }
                    if self.busy {
                        ui.spinner();
                    }
                });
            });
        if !open {
            self.show_repair = false;
        }
    }

    fn security_banner(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("security").show(ui, |ui| {
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| match self.mode {
                Mode::Browse => {
                    if self.opened {
                        if let Some(p) = &self.archive_path {
                            ui.label(format!("{ICON_FOLDER} {}", file_name_or(p, "archive")));
                            ui.separator();
                        }
                        match self.archive_info {
                            Some(info) => {
                                if info.encryption {
                                    ui.colored_label(
                                        egui::Color32::GREEN,
                                        format!("{ICON_LOCK} Encrypted"),
                                    );
                                } else {
                                    ui.colored_label(
                                        egui::Color32::GRAY,
                                        format!("{ICON_UNLOCK} Not encrypted"),
                                    );
                                }
                                ui.separator();
                                match self.verification {
                                    Some(Verification::Verified { matched, supplied }) => {
                                        ui.colored_label(
                                            egui::Color32::GREEN,
                                            format!(
                                                "{ICON_CHECK} Signature verified ({matched}/{supplied})"
                                            ),
                                        );
                                    }
                                    _ => {
                                        if info.signature {
                                            ui.colored_label(
                                                egui::Color32::YELLOW,
                                                format!("{ICON_WARN} Signed \u{2013} not verified"),
                                            );
                                        } else {
                                            ui.colored_label(egui::Color32::GRAY, "Not signed");
                                        }
                                    }
                                }
                            }
                            None => {
                                ui.weak("No archive open");
                            }
                        }
                    } else {
                        ui.weak("No archive open");
                    }
                }
                Mode::Create => {
                    if self.create_enc_keys.is_empty() {
                        ui.colored_label(
                            egui::Color32::YELLOW,
                            format!("{ICON_UNLOCK} Will NOT be encrypted"),
                        );
                    } else {
                        ui.colored_label(
                            egui::Color32::GREEN,
                            format!(
                                "{ICON_LOCK} Encrypted for {} recipient(s)",
                                self.create_enc_keys.len()
                            ),
                        );
                    }
                    ui.separator();
                    if self.create_sign_keys.is_empty() {
                        ui.colored_label(
                            egui::Color32::YELLOW,
                            format!("{ICON_WARN} Will NOT be signed"),
                        );
                    } else {
                        ui.colored_label(egui::Color32::GREEN, format!("{ICON_SIGN} Signed"));
                    }
                }
            });
            ui.add_space(3.0);
        });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("status").show(ui, |ui| {
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                if self.busy {
                    ui.spinner();
                }
                ui.label(&self.status);
            });
            ui.add_space(2.0);
        });
    }

    fn keygen_window(&mut self, ctx: &egui::Context) {
        if !self.show_keygen {
            return;
        }
        let mut open = true;
        egui::Window::new("Generate a key pair")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(
                    "Creates <prefix>.mlapub (share this) and <prefix>.mlapriv (keep secret).",
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Choose output prefix\u{2026}").clicked() {
                        self.spawn_dialog(ctx, || {
                            rfd::FileDialog::new()
                                .set_file_name("mykey")
                                .save_file()
                                .map(DialogResult::KeygenPrefix)
                        });
                    }
                    if let Some(p) = &self.keygen_prefix {
                        ui.monospace(p.display().to_string());
                    }
                });
                ui.add_space(8.0);
                let can_gen = self.keygen_prefix.is_some();
                if ui
                    .add_enabled(can_gen, egui::Button::new("Generate key pair"))
                    .clicked()
                {
                    let prefix = self.keygen_prefix.clone().unwrap();
                    self.spawn_job(ctx, move || {
                        JobResult::Keygen(ops::generate_keypair(&prefix).map_err(|e| e.to_string()))
                    });
                }
            });
        self.show_keygen = open;
    }

    /// Modal shown by File \u{25B8} Settings\u{2026}. One option so far: show
    /// each entry's recorded SHA-256 in the Browse file view. Ticking it while
    /// an archive is open re-lists that archive once, because the entries were
    /// listed without their hashes.
    fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings {
            return;
        }
        let busy = self.busy;
        let can_refresh = self.opened && self.archive_path.is_some() && !busy;
        let mut open = true;
        let mut refresh = false;
        egui::Window::new("Settings")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                let checkbox = egui::Checkbox::new(
                    &mut self.show_hash,
                    "Show each entry's SHA-256 when browsing",
                );
                if ui.add_enabled(!busy, checkbox).changed() && self.show_hash && can_refresh {
                    refresh = true;
                }
                ui.small(
                    "Off by default: reading the hashes makes opening an archive \
                     take about twice as long, because every entry's recorded \
                     hash is read from the archive. Turning this on re-reads the \
                     open archive.",
                );
                if busy {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Working\u{2026}");
                    });
                }
            });
        self.show_settings = open;
        if refresh {
            let archive = self.archive_path.clone().unwrap();
            let dec = self.decryption_keys.clone();
            let ver = self.verification_keys.clone();
            let hashes = self.hash_read();
            self.spawn_job(ctx, move || {
                JobResult::List(
                    ops::list_entries(&archive, &dec, &ver, hashes).map_err(|e| e.to_string()),
                )
            });
            self.hash_refresh = true;
        }
    }
}

// Central bodies.
impl MlaGuiApp {
    fn browse_body(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if !self.opened {
            ui.vertical_centered(|ui| {
                ui.add_space(40.0);
                ui.heading("No archive open");
                ui.label(
                    "Use File \u{25B8} Open\u{2026} to open a .mla archive, \
                     or File \u{25B8} Create to make one.",
                );
            });
            return;
        }
        if let Some(info) = self.archive_info {
            if info.encryption && self.decryption_keys.is_empty() {
                ui.colored_label(
                    egui::Color32::YELLOW,
                    format!(
                        "{ICON_WARN} Encrypted \u{2013} add a decryption key in File \u{25B8} Open\u{2026}."
                    ),
                );
            }
            if info.signature && self.verification_keys.is_empty() {
                ui.colored_label(
                    egui::Color32::YELLOW,
                    format!(
                        "{ICON_WARN} Signed \u{2013} add a verification key in File \u{25B8} Open\u{2026} to authenticate contents."
                    ),
                );
            }
        }
        if self.entries.is_empty() {
            ui.add_space(6.0);
            ui.label("No contents loaded. Open the archive from File \u{25B8} Open\u{2026}.");
            return;
        }
        ui.horizontal_wrapped(|ui| {
            let mut all = all_selected(&self.selected, &self.entries);
            if ui.checkbox(&mut all, "Select all").changed() {
                if all {
                    self.selected = self.entries.iter().map(|m| m.id.clone()).collect();
                } else {
                    self.selected.clear();
                }
            }
            ui.label(format!(
                "{} of {} selected",
                self.selected.len(),
                self.entries.len()
            ));
            ui.separator();
            if ui.button("Output folder\u{2026}").clicked() {
                self.spawn_dialog(ctx, || {
                    rfd::FileDialog::new()
                        .pick_folder()
                        .map(DialogResult::ExtractDir)
                });
            }
            let can_extract = self.extract_dir.is_some() && !self.entries.is_empty();
            let label = if self.selected.is_empty() {
                "Extract all"
            } else {
                "Extract selected"
            };
            if ui
                .add_enabled(can_extract, egui::Button::new(label))
                .clicked()
            {
                let archive = self.archive_path.clone().unwrap();
                let dec = self.decryption_keys.clone();
                let ver = self.verification_keys.clone();
                let sel = self.selected.clone();
                let out = self.extract_dir.clone().unwrap();
                self.spawn_job(ctx, move || {
                    JobResult::Extract(
                        ops::extract(&archive, &dec, &ver, &sel, &out).map_err(|e| e.to_string()),
                    )
                });
            }
        });
        if let Some(d) = &self.extract_dir {
            ui.small(format!("Output folder: {}", d.display()));
        }
        ui.add_space(4.0);
        if let Some(tree) = self.tree.as_ref() {
            render_browse(
                ui,
                "browse-entries",
                tree,
                &mut self.current_path,
                &mut self.selected,
                if self.show_hash {
                    HashColumn::Show
                } else {
                    HashColumn::Hide
                },
            );
        }
    }

    fn create_body(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal_wrapped(|ui| {
            if ui.button("Add files\u{2026}").clicked() {
                self.spawn_dialog(ctx, || {
                    rfd::FileDialog::new()
                        .pick_files()
                        .map(DialogResult::AddFiles)
                });
            }
            if ui.button("Add folder\u{2026}").clicked() {
                self.spawn_dialog(ctx, || {
                    rfd::FileDialog::new()
                        .pick_folder()
                        .map(DialogResult::AddFolder)
                });
            }
            if ui.button("Clear").clicked() {
                self.create_inputs.clear();
                self.create_current_path.clear();
                self.rebuild_create_tree();
            }
            ui.separator();
            let mut all = !self.create_inputs.is_empty()
                && (0..self.create_inputs.len())
                    .all(|i| self.create_selected.contains(&i.to_string()));
            if ui.checkbox(&mut all, "Select all").changed() {
                if all {
                    self.create_selected = (0..self.create_inputs.len())
                        .map(|i| i.to_string())
                        .collect();
                } else {
                    self.create_selected.clear();
                }
            }
            ui.label(format!(
                "{} of {} selected",
                self.create_selected.len(),
                self.create_inputs.len()
            ));
            if ui
                .add_enabled(
                    !self.create_selected.is_empty(),
                    egui::Button::new("Remove selected"),
                )
                .clicked()
            {
                self.remove_selected_inputs();
            }
            ui.separator();
            let can_save = !self.create_inputs.is_empty();
            if ui
                .add_enabled(
                    can_save,
                    egui::Button::new(format!("{ICON_LOCK} Save as\u{2026}")),
                )
                .clicked()
            {
                self.spawn_dialog(ctx, || {
                    rfd::FileDialog::new()
                        .add_filter("MLA archive", &["mla"])
                        .set_file_name("archive.mla")
                        .save_file()
                        .map(DialogResult::SaveArchive)
                });
            }
        });

        egui::CollapsingHeader::new(format!("{ICON_KEY} Encryption & signing"))
            .default_open(false)
            .show(ui, |ui| {
                if multi_key_picker(ui, "Encrypt for (.mlapub)", &mut self.create_enc_keys)
                    == KeyPickerAction::Pick
                {
                    self.spawn_key_dialog(ctx, KeySlot::CreateEncrypt, "mlapub");
                }
                if self.create_enc_keys.is_empty() {
                    ui.colored_label(
                        egui::Color32::YELLOW,
                        "No recipient \u{2014} archive will NOT be encrypted.",
                    );
                }
                ui.add_space(6.0);
                if multi_key_picker(ui, "Sign with (.mlapriv)", &mut self.create_sign_keys)
                    == KeyPickerAction::Pick
                {
                    self.spawn_key_dialog(ctx, KeySlot::CreateSign, "mlapriv");
                }
                if self.create_sign_keys.is_empty() {
                    ui.colored_label(
                        egui::Color32::YELLOW,
                        "No signing key \u{2014} author not authenticated.",
                    );
                }
                ui.add_space(6.0);
                ui.checkbox(&mut self.create_compress, "Compress");
                if self.create_compress {
                    ui.add(
                        egui::Slider::new(&mut self.create_level, 0..=11).text("compression level"),
                    );
                }
            });

        ui.separator();
        self.handle_drops(ui);
        if ui.ctx().input(|i| !i.raw.hovered_files.is_empty()) {
            ui.colored_label(
                egui::Color32::LIGHT_BLUE,
                "Drop files or folders to add them",
            );
        }
        if !self.dnd_available {
            ui.weak(
                "Drag-and-drop isn't available on Wayland \u{2013} use Add files / Add folder.",
            );
        }
        ui.horizontal(|ui| {
            ui.label(format!("{} file(s) staged", self.create_inputs.len()));
            if let Some(p) = &self.create_output {
                ui.separator();
                ui.monospace(format!("\u{2192} {}", p.display()));
            }
        });
        ui.separator();
        if self.create_inputs.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(40.0);
                ui.heading("No files staged");
                ui.label("Add files or a folder above, or drop them here.");
            });
        } else if let Some(tree) = self.create_tree.as_ref() {
            render_browse(
                ui,
                "create-entries",
                tree,
                &mut self.create_current_path,
                &mut self.create_selected,
                HashColumn::Hide,
            );
        }
    }

    /// Rebuild `create_tree` from the current `create_inputs` and clear the
    /// staging selection. Call after every mutation of `create_inputs`
    /// (add files/folder, drop, remove selected, clear). Leaf ids are the
    /// stringified index into `create_inputs` (the selection key used by
    /// `render_browse`'s checkboxes); sizes come from each source file's
    /// metadata (0 when the file can't be read).
    fn rebuild_create_tree(&mut self) {
        let metas: Vec<EntryMeta> = self
            .create_inputs
            .iter()
            .enumerate()
            .map(|(i, (src, name))| EntryMeta {
                id: i.to_string(),
                path: name.clone(),
                size: std::fs::metadata(src).map(|m| m.len()).unwrap_or(0),
                hash: None,
            })
            .collect();
        self.create_tree = if metas.is_empty() {
            None
        } else {
            Some(build_tree(&metas))
        };
        self.create_selected.clear();
    }

    /// Remove every staging entry whose stringified index is in
    /// `create_selected`, then rebuild the tree (which also clears the
    /// selection). Indices are removed high-first so earlier removals do not
    /// shift the indices still to be removed.
    fn remove_selected_inputs(&mut self) {
        let mut idxs: Vec<usize> = self
            .create_selected
            .iter()
            .filter_map(|s| s.parse::<usize>().ok())
            .filter(|&i| i < self.create_inputs.len())
            .collect();
        idxs.sort_unstable_by(|a, b| b.cmp(a));
        for i in idxs {
            self.create_inputs.remove(i);
        }
        self.rebuild_create_tree();
    }

    fn handle_drops(&mut self, ui: &mut egui::Ui) {
        let dropped = ui.ctx().input(|i| i.raw.dropped_files.clone());
        let mut changed = false;
        for file in dropped {
            let Some(path) = file.path else { continue };
            if path.is_dir() {
                match ops::collect_dir_inputs(&path) {
                    Ok(mut inputs) => {
                        self.create_inputs.append(&mut inputs);
                        changed = true;
                    }
                    Err(e) => self.status = format!("Error: {e}"),
                }
            } else {
                let name = file_name_or(&path, "entry");
                self.create_inputs.push((path, name));
                changed = true;
            }
        }
        if changed {
            self.rebuild_create_tree();
        }
    }
}

/// A node in the display tree built from the flat entry list. A node with
/// children is a folder; `leaf` is `Some((raw id, size))` for a file. A node
/// may be both (an archive with entries `a` and `a/b`): rendered as a folder
/// whose own file is listed inside it.
#[derive(Default)]
struct TreeNode {
    /// Child nodes keyed by path component, kept sorted for stable display.
    children: BTreeMap<String, TreeNode>,
    /// `Some((raw entry id, size, recorded SHA-256))` when this node is a file.
    leaf: Option<(String, u64, Option<[u8; 32]>)>,
}

/// The root of the display tree for one archive.
type FileTree = TreeNode;

/// Build a display tree from the flat entry list, splitting each entry's
/// `path` on `/`.
fn build_tree(entries: &[EntryMeta]) -> FileTree {
    let mut root = TreeNode::default();
    for meta in entries {
        let mut parts = meta.path.split('/').filter(|p| !p.is_empty()).peekable();
        if parts.peek().is_none() {
            root.children.entry(meta.id.clone()).or_default().leaf =
                Some((meta.id.clone(), meta.size, meta.hash));
            continue;
        }
        let mut node = &mut root;
        while let Some(part) = parts.next() {
            node = node.children.entry(part.to_owned()).or_default();
            if parts.peek().is_none() {
                node.leaf = Some((meta.id.clone(), meta.size, meta.hash));
            }
        }
    }
    root
}

/// Follow `path` from `root`, returning the node at that folder if it exists.
fn node_at_path<'a>(root: &'a FileTree, path: &[String]) -> Option<&'a TreeNode> {
    let mut node = root;
    for part in path {
        node = node.children.get(part)?;
    }
    Some(node)
}

/// Collect every leaf id in `node`'s subtree (including `node`'s own leaf).
fn collect_ids(node: &TreeNode, out: &mut Vec<String>) {
    if let Some((id, _, _)) = &node.leaf {
        out.push(id.clone());
    }
    for child in node.children.values() {
        collect_ids(child, out);
    }
}

/// True when there is at least one entry and every entry's id is selected.
/// Drives the master select-all checkbox in `browse_body`: an empty
/// selection or a partial selection reads as unchecked.
fn all_selected(selected: &HashSet<String>, entries: &[EntryMeta]) -> bool {
    !entries.is_empty() && entries.iter().all(|m| selected.contains(&m.id))
}

/// Add (`on == true`) or remove (`on == false`) every id in `ids` from the
/// selection set. Used by folder checkboxes to toggle a whole subtree and by
/// file checkboxes for a single entry.
fn set_selected(selected: &mut HashSet<String>, ids: &[String], on: bool) {
    for id in ids {
        if on {
            selected.insert(id.clone());
        } else {
            selected.remove(id);
        }
    }
}

/// Whether a file view shows the trailing SHA-256 column. The Browse view lists
/// archive entries, which carry a recorded hash; Create-staged files never do,
/// so their view hides the column instead of showing a column of dashes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HashColumn {
    Show,
    Hide,
}

/// Render the breadcrumb, an up row, and the current folder's contents as a
/// table (Name / Size / Type, plus SHA-256 when `hash_column` is
/// `HashColumn::Show`) that spans the full width of the panel: every column but
/// the last has a user-draggable separator and the trailing column absorbs
/// whatever width is left, so the header, stripes and rows always reach the
/// right edge. Each row has a checkbox that selects the entry (a folder's
/// checkbox toggles its whole subtree); a folder's name is a button that
/// descends into it on a double-click. Selection and navigation are separate
/// controls, so opening a folder never changes the selection.
/// `id_salt` keys the per-view column widths egui remembers, so the Browse and
/// Create views resize independently.
/// Kept a free function so `tree` (read) and `current_path`/`selected` (write)
/// are disjoint borrows.
fn render_browse(
    ui: &mut egui::Ui,
    id_salt: &str,
    tree: &FileTree,
    current_path: &mut Vec<String>,
    selected: &mut HashSet<String>,
    hash_column: HashColumn,
) {
    ui.horizontal(|ui| {
        if ui.button(ICON_HOME).clicked() {
            current_path.clear();
        }
        let mut truncate_to: Option<usize> = None;
        for (i, part) in current_path.iter().enumerate() {
            ui.label("/");
            if ui.button(part).clicked() {
                truncate_to = Some(i + 1);
            }
        }
        if let Some(n) = truncate_to {
            current_path.truncate(n);
        }
    });
    ui.separator();

    let Some(node) = node_at_path(tree, current_path) else {
        current_path.clear();
        return;
    };

    let row_height = egui::TextStyle::Body
        .resolve(ui.style())
        .size
        .max(ui.spacing().interact_size.y);
    let table_height = ui.available_height();
    let at_root = current_path.is_empty();
    let mut go_up = false;
    let mut navigate_into: Option<String> = None;

    let show_hash = hash_column == HashColumn::Show;
    let mut table = TableBuilder::new(ui)
        .id_salt(id_salt)
        .striped(true)
        .resizable(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        // Fill the panel instead of shrinking to the content, both ways.
        .auto_shrink([false, false])
        .min_scrolled_height(0.0)
        .max_scroll_height(table_height)
        .column(Column::initial(240.0).at_least(160.0).clip(true))
        .column(Column::initial(90.0).at_least(70.0).clip(true));
    // The LAST column must be `remainder`: it is re-fitted to the leftover
    // width every frame, which is what keeps rows reaching the right edge
    // after a window resize or a column drag. So `Type` is fixed-width only
    // when the SHA-256 column follows it. The initial widths above leave room
    // for a full 64-char hash at the default 960px window size.
    table = if show_hash {
        table
            .column(Column::initial(100.0).at_least(80.0).clip(true))
            .column(Column::remainder().at_least(120.0).clip(true))
    } else {
        table.column(Column::remainder().at_least(90.0).clip(true))
    };
    table
        .header(row_height, |mut header| {
            header.col(|ui| {
                ui.strong("Name");
            });
            header.col(|ui| {
                ui.strong("Size");
            });
            header.col(|ui| {
                ui.strong("Type");
            });
            if show_hash {
                header.col(|ui| {
                    ui.strong("SHA-256");
                });
            }
        })
        .body(|mut body| {
            if !at_root {
                body.row(row_height, |mut row| {
                    row.col(|ui| {
                        if ui
                            .selectable_label(false, format!("{ICON_UP} .."))
                            .clicked()
                        {
                            go_up = true;
                        }
                    });
                    row.col(|_| {});
                    row.col(|_| {});
                    if show_hash {
                        row.col(|_| {});
                    }
                });
            }

            // Folders first: a checkbox selects the whole subtree; the name
            // label navigates into the folder on double-click. Selection and
            // navigation are separate controls so opening a folder never
            // changes the selection.
            for (name, child) in &node.children {
                if child.children.is_empty() {
                    continue;
                }
                let mut ids = Vec::new();
                collect_ids(child, &mut ids);
                let total = ids.len();
                let sel = ids.iter().filter(|id| selected.contains(*id)).count();
                let all = total > 0 && sel == total;
                body.row(row_height, |mut row| {
                    row.col(|ui| {
                        let mut checked = all;
                        if ui.checkbox(&mut checked, "").changed() {
                            set_selected(selected, &ids, checked);
                        }
                        // The folder name is a button so it clearly reads as
                        // clickable: it highlights on hover and shows a
                        // pointing-hand cursor. A double-click descends into
                        // the folder (unchanged behavior). Selection stays on
                        // the checkbox above, so navigating never changes
                        // `selected`.
                        if ui
                            .add(egui::Button::new(format!("{ICON_FOLDER} {name}")))
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .double_clicked()
                        {
                            navigate_into = Some(name.clone());
                        }
                    });
                    row.col(|ui| {
                        ui.label(format!("{total} items"));
                    });
                    row.col(|ui| {
                        ui.label("Folder");
                    });
                    if show_hash {
                        row.col(|_| {});
                    }
                });
            }
            // Then files: a checkbox selects the single entry.
            for (name, child) in &node.children {
                if !child.children.is_empty() {
                    continue;
                }
                let Some((id, size, hash)) = &child.leaf else {
                    continue;
                };
                body.row(row_height, |mut row| {
                    row.col(|ui| {
                        let mut checked = selected.contains(id);
                        if ui.checkbox(&mut checked, "").changed() {
                            set_selected(selected, std::slice::from_ref(id), checked);
                        }
                        ui.label(format!("{ICON_FILE} {name}"));
                    });
                    row.col(|ui| {
                        ui.label(format_size(*size));
                    });
                    row.col(|ui| {
                        ui.label(format_type(name));
                    });
                    if show_hash {
                        row.col(|ui| {
                            // Monospace so hashes line up column-wise and are
                            // easy to compare across rows; selectable (egui's
                            // default) so it can be copied with Ctrl+C.
                            ui.monospace(format_hash(hash.as_ref()));
                        });
                    }
                });
            }
        });

    if go_up {
        current_path.pop();
    }
    if let Some(name) = navigate_into {
        current_path.push(name);
    }
}

fn verification_text(v: Verification) -> String {
    match v {
        Verification::NotRequested => "signature not verified".to_owned(),
        Verification::Verified { matched, supplied } => {
            format!("signature verified ({matched}/{supplied} keys)")
        }
    }
}

fn multi_key_picker(ui: &mut egui::Ui, label: &str, slots: &mut Vec<PathBuf>) -> KeyPickerAction {
    let mut action = KeyPickerAction::Idle;
    ui.horizontal(|ui| {
        if ui.button(label).clicked() {
            action = KeyPickerAction::Pick;
        }
        if !slots.is_empty() && ui.small_button("clear").clicked() {
            slots.clear();
            action = KeyPickerAction::Cleared;
        }
    });
    for p in slots.iter() {
        ui.monospace(format!("  {}", p.display()));
    }
    action
}

/// The final path component of `path`, or `fallback` if it has none.
fn file_name_or(path: &std::path::Path, fallback: &str) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| fallback.to_owned())
}

/// A coarse "type" label for the Type column, from the file name's extension.
fn format_type(name: &str) -> String {
    match name.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() => format!("{} file", ext.to_uppercase()),
        _ => "File".to_owned(),
    }
}

/// The recorded SHA-256 as lowercase hex for the SHA-256 column, or an em dash
/// when the archive recorded none for this entry.
fn format_hash(hash: Option<&[u8; 32]>) -> String {
    match hash {
        Some(h) => h.iter().map(|b| format!("{b:02x}")).collect(),
        None => "\u{2014}".to_owned(),
    }
}

/// Format a byte count as a human-readable size using binary (1024) units.
fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(path: &str, id: &str, size: u64) -> EntryMeta {
        EntryMeta {
            id: id.to_owned(),
            path: path.to_owned(),
            size,
            hash: None,
        }
    }

    #[test]
    fn tree_build_nests_by_slash() {
        let entries = vec![
            meta("photos/a.txt", "photos%2fa.txt", 3),
            meta("photos/2024/b.txt", "photos%2f2024%2fb.txt", 6),
            meta("top.txt", "top.txt", 1),
        ];
        let tree = build_tree(&entries);
        assert!(tree.children.contains_key("photos"));
        assert!(tree.children.contains_key("top.txt"));
        let photos = tree.children.get("photos").unwrap();
        assert!(photos.children.contains_key("a.txt"));
        assert!(photos.children.contains_key("2024"));
        // Leaf carries the raw id, not the display component.
        let a = photos.children.get("a.txt").unwrap();
        assert_eq!(a.leaf.as_ref().unwrap().0, "photos%2fa.txt");
    }

    #[test]
    fn tree_leaf_carries_hash() {
        let entries = vec![EntryMeta {
            id: "a.txt".to_owned(),
            path: "a.txt".to_owned(),
            size: 3,
            hash: Some([0xAB; 32]),
        }];
        let tree = build_tree(&entries);
        let a = tree.children.get("a.txt").unwrap();
        assert_eq!(a.leaf.as_ref().unwrap().2, Some([0xAB; 32]));
    }

    #[test]
    fn tree_node_at_path_navigates() {
        let entries = vec![meta("photos/2024/b.txt", "photos%2f2024%2fb.txt", 6)];
        let tree = build_tree(&entries);
        let node = node_at_path(&tree, &["photos".to_owned(), "2024".to_owned()]).unwrap();
        assert!(node.children.contains_key("b.txt"));
        assert!(node_at_path(&tree, &["nope".to_owned()]).is_none());
    }

    #[test]
    fn tree_collect_ids_gathers_descendants() {
        let entries = vec![
            meta("d/a.txt", "d%2fa.txt", 1),
            meta("d/sub/b.txt", "d%2fsub%2fb.txt", 2),
        ];
        let tree = build_tree(&entries);
        let d = tree.children.get("d").unwrap();
        let mut ids = Vec::new();
        collect_ids(d, &mut ids);
        ids.sort();
        assert_eq!(
            ids,
            vec!["d%2fa.txt".to_owned(), "d%2fsub%2fb.txt".to_owned()]
        );
    }

    #[test]
    fn set_selected_adds_and_removes_ids() {
        let mut sel: HashSet<String> = HashSet::new();
        let subtree = vec!["d%2fa.txt".to_owned(), "d%2fsub%2fb.txt".to_owned()];
        // Selecting a whole subtree adds every id.
        set_selected(&mut sel, &subtree, true);
        assert!(sel.contains("d%2fa.txt"));
        assert!(sel.contains("d%2fsub%2fb.txt"));
        // Deselecting removes them again without touching unrelated ids.
        sel.insert("other.txt".to_owned());
        set_selected(&mut sel, &subtree, false);
        assert_eq!(sel.len(), 1);
        assert!(sel.contains("other.txt"));
    }

    #[test]
    fn all_selected_reflects_full_selection() {
        let entries = vec![meta("a.txt", "a.txt", 1), meta("b.txt", "b.txt", 2)];
        let mut sel: HashSet<String> = HashSet::new();
        // Empty selection is not "all".
        assert!(!all_selected(&sel, &entries));
        // Partial selection is not "all".
        sel.insert("a.txt".to_owned());
        assert!(!all_selected(&sel, &entries));
        // Every entry selected is "all".
        sel.insert("b.txt".to_owned());
        assert!(all_selected(&sel, &entries));
        // No entries is never "all".
        assert!(!all_selected(&sel, &[]));
    }

    #[test]
    fn failed_list_clears_stale_verification() {
        // A prior successful listing left a verification result on the app.
        let mut app = MlaGuiApp::default();
        app.verification = Some(Verification::Verified {
            matched: 1,
            supplied: 1,
        });
        // Removing the decryption key makes an encrypted archive unlistable;
        // the worker reports an error. The stale verification must be cleared
        // so the Open dialog no longer shows the old result.
        let (tx, rx) = mpsc::channel();
        tx.send(JobResult::List(Err("no decryption key".to_owned())))
            .unwrap();
        app.rx = Some(rx);
        app.poll_job();
        assert!(app.verification.is_none());
        assert!(!app.pending_open);
    }

    #[test]
    fn repair_complete_sets_success_status() {
        let mut app = MlaGuiApp::default();
        app.show_repair = true;
        app.repair_output = Some(PathBuf::from("/tmp/recovered.mla"));
        let (tx, rx) = mpsc::channel();
        tx.send(JobResult::Repair(Ok(RepairOutcome {
            complete: true,
            stop_reason: "EndOfOriginalArchiveData".to_owned(),
        })))
        .unwrap();
        app.rx = Some(rx);
        app.poll_job();
        assert!(app.status.contains("/tmp/recovered.mla"));
        assert!(app.status.contains("complete"));
        assert!(!app.status.contains("partial"));
        // A clean recovery closes the dialog.
        assert!(!app.show_repair);
    }

    #[test]
    fn repair_partial_reports_stop_reason_and_closes_dialog() {
        let mut app = MlaGuiApp::default();
        app.show_repair = true;
        app.repair_output = Some(PathBuf::from("/tmp/recovered.mla"));
        let (tx, rx) = mpsc::channel();
        tx.send(JobResult::Repair(Ok(RepairOutcome {
            complete: false,
            stop_reason: "UnfinishedEntries { names: [two.bin] }".to_owned(),
        })))
        .unwrap();
        app.rx = Some(rx);
        app.poll_job();
        assert!(app.status.contains("partial"));
        assert!(app.status.contains("two.bin"));
        // A partial recovery still wrote a valid file, so the dialog closes just
        // as it does for a clean recovery.
        assert!(!app.show_repair);
    }

    #[test]
    fn successful_list_sets_verification() {
        // The success path must still populate verification and entries.
        let mut app = MlaGuiApp::default();
        let (tx, rx) = mpsc::channel();
        tx.send(JobResult::List(Ok((
            vec![meta("a.txt", "a.txt", 1)],
            Verification::NotRequested,
        ))))
        .unwrap();
        app.rx = Some(rx);
        app.poll_job();
        assert_eq!(app.verification, Some(Verification::NotRequested));
        assert!(!app.entries.is_empty());
    }

    #[test]
    fn create_tree_nests_by_entry_name() {
        // Staged inputs whose entry names encode a folder structure build the
        // same kind of display tree the Browse view uses. Leaf ids are the
        // stringified create_inputs index (the selection key), never shown.
        let mut app = MlaGuiApp::default();
        app.create_inputs = vec![
            (
                PathBuf::from("/nonexistent/a.txt"),
                "photos/a.txt".to_owned(),
            ),
            (PathBuf::from("/nonexistent/top.txt"), "top.txt".to_owned()),
        ];
        app.rebuild_create_tree();
        let tree = app.create_tree.as_ref().expect("tree built");
        assert!(tree.children.contains_key("photos"));
        assert!(tree.children.contains_key("top.txt"));
        let photos = tree.children.get("photos").unwrap();
        let a = photos.children.get("a.txt").unwrap();
        assert_eq!(a.leaf.as_ref().unwrap().0, "0"); // id = index into create_inputs
        let top = tree.children.get("top.txt").unwrap();
        assert_eq!(top.leaf.as_ref().unwrap().0, "1");
        // Rebuilding always clears the staging selection.
        assert!(app.create_selected.is_empty());
    }

    #[test]
    fn remove_selected_inputs_drops_chosen_entries() {
        let mut app = MlaGuiApp::default();
        app.create_inputs = vec![
            (PathBuf::from("/nonexistent/a.txt"), "a.txt".to_owned()),
            (PathBuf::from("/nonexistent/b.txt"), "b.txt".to_owned()),
            (PathBuf::from("/nonexistent/c.txt"), "c.txt".to_owned()),
        ];
        // Select the first and third staged entries (ids "0" and "2").
        app.create_selected = ["0".to_owned(), "2".to_owned()].into_iter().collect();
        app.remove_selected_inputs();
        // Only "b.txt" remains, and the selection was cleared.
        assert_eq!(app.create_inputs.len(), 1);
        assert_eq!(app.create_inputs[0].1, "b.txt");
        assert!(app.create_selected.is_empty());
        // The tree was rebuilt against the surviving entry.
        let tree = app.create_tree.as_ref().expect("tree rebuilt");
        assert!(tree.children.contains_key("b.txt"));
        assert_eq!(tree.children.len(), 1);
    }

    #[test]
    fn format_hash_renders_lowercase_hex() {
        // Every byte is two lowercase hex digits, zero-padded, in order.
        let mut h = [0u8; 32];
        h[0] = 0x0f;
        h[31] = 0xff;
        let hex = format_hash(Some(&h));
        assert_eq!(hex.len(), 64);
        assert!(hex.starts_with("0f00"));
        assert!(hex.ends_with("00ff"));
        assert_eq!(hex, hex.to_lowercase());
        // An entry with no recorded hash shows an em dash, not an empty cell.
        assert_eq!(format_hash(None), "\u{2014}");
    }

    #[test]
    fn hash_read_follows_the_setting() {
        // The whole point of the setting: with the column hidden, the listing
        // must not pay for the per-entry hash read.
        let mut app = MlaGuiApp::default();
        assert!(!app.show_hash, "the SHA-256 column is off by default");
        assert_eq!(app.hash_read(), ops::HashRead::Skip);
        app.show_hash = true;
        assert_eq!(app.hash_read(), ops::HashRead::Recorded);
    }

    #[test]
    fn hash_refresh_list_keeps_the_users_place() {
        let entries = vec![meta("d/a.txt", "d%2fa.txt", 1)];

        // A listing caused by ticking the SHA-256 setting re-reads the same
        // archive, so the current folder and selection stay put.
        let mut app = MlaGuiApp::default();
        app.hash_refresh = true;
        app.current_path = vec!["d".to_owned()];
        app.selected = HashSet::from(["d%2fa.txt".to_owned()]);
        let (tx, rx) = mpsc::channel();
        tx.send(JobResult::List(Ok((
            entries.clone(),
            Verification::NotRequested,
        ))))
        .unwrap();
        app.rx = Some(rx);
        app.poll_job();
        assert_eq!(app.current_path, vec!["d".to_owned()]);
        assert_eq!(app.selected.len(), 1);
        assert!(!app.hash_refresh, "the flag is one-shot");

        // Any other listing (open, key change) still starts from the root with
        // nothing selected.
        let mut app = MlaGuiApp::default();
        app.current_path = vec!["d".to_owned()];
        app.selected = HashSet::from(["d%2fa.txt".to_owned()]);
        let (tx, rx) = mpsc::channel();
        tx.send(JobResult::List(Ok((entries, Verification::NotRequested))))
            .unwrap();
        app.rx = Some(rx);
        app.poll_job();
        assert!(app.current_path.is_empty());
        assert!(app.selected.is_empty());
    }
}
