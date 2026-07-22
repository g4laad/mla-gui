use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};

use crate::ops::{self, ArchiveInfo, CreateOptions, EntryMeta, Verification};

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
}

#[derive(Default)]
pub struct MlaGuiApp {
    mode: Mode,
    status: String,
    busy: bool,
    rx: Option<Receiver<JobResult>>,

    /// Open-archive modal window visibility.
    show_open: bool,
    /// Keygen modal window visibility.
    show_keygen: bool,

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
}

impl MlaGuiApp {
    /// Build the app, restoring persisted *settings* (key paths, extract dir,
    /// compression prefs) when the `persistence` feature is active. Never the
    /// archive path, entry list, or selection.
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let storage = cc.storage;
        let get = |key: &str| storage.and_then(|s| s.get_string(key));
        Self {
            status: "Ready".to_owned(),
            decryption_keys: split_paths(get("open.decryption_keys")),
            verification_keys: split_paths(get("open.verification_keys")),
            extract_dir: get("open.extract_dir").map(PathBuf::from),
            create_enc_keys: split_paths(get("create.enc_keys")),
            create_sign_keys: split_paths(get("create.sign_keys")),
            create_compress: get("create.compress").map(|s| s == "true").unwrap_or(true),
            create_level: get("create.level")
                .and_then(|s| s.parse().ok())
                .unwrap_or(5),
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
                self.selected.clear();
                self.tree = Some(build_tree(&names));
                self.current_path.clear();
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
            JobResult::List(Err(e)) => {
                // The archive can no longer be listed with the current keys
                // (e.g. the decryption key was removed from an encrypted
                // archive), so the last successful signature-verification
                // result is stale. Clear it so the Open dialog's "Archive
                // state" section reacts to the current key set instead of
                // showing the previous result.
                self.verification = None;
                self.pending_open = false;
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
}

impl eframe::App for MlaGuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_job();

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
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        // Persist convenience *settings* only. Key paths round-trip
        // UTF-8-lossy via `display()`; acceptable for a path cache — these are
        // paths, never key material.
        storage.set_string("open.decryption_keys", join_paths(&self.decryption_keys));
        storage.set_string(
            "open.verification_keys",
            join_paths(&self.verification_keys),
        );
        if let Some(dir) = &self.extract_dir {
            storage.set_string("open.extract_dir", dir.display().to_string());
        }
        storage.set_string("create.enc_keys", join_paths(&self.create_enc_keys));
        storage.set_string("create.sign_keys", join_paths(&self.create_sign_keys));
        storage.set_string("create.compress", self.create_compress.to_string());
        storage.set_string("create.level", self.create_level.to_string());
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
                    ui.separator();
                    if ui
                        .button(format!("{ICON_KEY} Generate keys\u{2026}"))
                        .clicked()
                    {
                        self.show_keygen = true;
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
                    && let Some(path) = rfd::FileDialog::new()
                        .add_filter("MLA archive", &["mla"])
                        .pick_file()
                {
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
                match &self.archive_path {
                    Some(p) => {
                        ui.monospace(p.display().to_string());
                    }
                    None => {
                        ui.weak("No archive chosen.");
                    }
                }
                ui.add_space(6.0);

                let mut keys_changed = multi_key_picker(
                    ui,
                    "Decryption key (.mlapriv)",
                    &["mlapriv"],
                    &mut self.decryption_keys,
                );
                ui.add_space(4.0);
                keys_changed |= multi_key_picker(
                    ui,
                    "Verification key (.mlapub)",
                    &["mlapub"],
                    &mut self.verification_keys,
                );
                ui.small(
                    "Leave decryption empty for unencrypted archives; leave \
                     verification empty to skip signature checking.",
                );
                // A key was just added or cleared: re-list so the archive-state
                // section below reflects the new decryption/verification result
                // without waiting for the user to click "Open". Listing is the
                // only op that computes `Verification`. Skip while a job is in
                // flight or before an archive is chosen.
                if keys_changed && self.archive_path.is_some() && !self.busy {
                    let archive = self.archive_path.clone().unwrap();
                    let dec = self.decryption_keys.clone();
                    let ver = self.verification_keys.clone();
                    self.spawn_job(ctx, move || {
                        JobResult::List(
                            ops::list_entries(&archive, &dec, &ver).map_err(|e| e.to_string()),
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
                        self.spawn_job(ctx, move || {
                            JobResult::List(
                                ops::list_entries(&archive, &dec, &ver).map_err(|e| e.to_string()),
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
                    if ui.button("Choose output prefix\u{2026}").clicked()
                        && let Some(path) =
                            rfd::FileDialog::new().set_file_name("mykey").save_file()
                    {
                        self.keygen_prefix = Some(path);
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
            if ui.button("Select all").clicked() {
                self.selected = self.entries.iter().map(|m| m.id.clone()).collect();
            }
            if ui.button("Select none").clicked() {
                self.selected.clear();
            }
            ui.label(format!(
                "{} of {} selected",
                self.selected.len(),
                self.entries.len()
            ));
            ui.separator();
            if ui.button("Output folder\u{2026}").clicked()
                && let Some(dir) = rfd::FileDialog::new().pick_folder()
            {
                self.extract_dir = Some(dir);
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
            render_browse(ui, tree, &mut self.current_path, &mut self.selected);
        }
    }

    fn create_body(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal_wrapped(|ui| {
            if ui.button("Add files\u{2026}").clicked()
                && let Some(paths) = rfd::FileDialog::new().pick_files()
            {
                for path in paths {
                    let name = file_name_or(&path, "entry");
                    self.create_inputs.push((path, name));
                }
            }
            if ui.button("Add folder\u{2026}").clicked()
                && let Some(dir) = rfd::FileDialog::new().pick_folder()
            {
                match ops::collect_dir_inputs(&dir) {
                    Ok(mut inputs) => self.create_inputs.append(&mut inputs),
                    Err(e) => self.status = format!("Error: {e}"),
                }
            }
            if ui.button("Clear").clicked() {
                self.create_inputs.clear();
            }
            ui.separator();
            let can_save = !self.create_inputs.is_empty();
            if ui
                .add_enabled(
                    can_save,
                    egui::Button::new(format!("{ICON_LOCK} Save as\u{2026}")),
                )
                .clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("MLA archive", &["mla"])
                    .set_file_name("archive.mla")
                    .save_file()
            {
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
        });

        egui::CollapsingHeader::new(format!("{ICON_KEY} Encryption & signing"))
            .default_open(false)
            .show(ui, |ui| {
                multi_key_picker(
                    ui,
                    "Encrypt for (.mlapub)",
                    &["mlapub"],
                    &mut self.create_enc_keys,
                );
                if self.create_enc_keys.is_empty() {
                    ui.colored_label(
                        egui::Color32::YELLOW,
                        "No recipient \u{2014} archive will NOT be encrypted.",
                    );
                }
                ui.add_space(6.0);
                multi_key_picker(
                    ui,
                    "Sign with (.mlapriv)",
                    &["mlapriv"],
                    &mut self.create_sign_keys,
                );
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
        } else {
            render_create_inputs(ui, &mut self.create_inputs);
        }
    }

    fn handle_drops(&mut self, ui: &mut egui::Ui) {
        let dropped = ui.ctx().input(|i| i.raw.dropped_files.clone());
        for file in dropped {
            let Some(path) = file.path else { continue };
            if path.is_dir() {
                match ops::collect_dir_inputs(&path) {
                    Ok(mut inputs) => self.create_inputs.append(&mut inputs),
                    Err(e) => self.status = format!("Error: {e}"),
                }
            } else {
                let name = file_name_or(&path, "entry");
                self.create_inputs.push((path, name));
            }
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
    /// `Some((raw entry id, size))` when this node is itself a file.
    leaf: Option<(String, u64)>,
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
                Some((meta.id.clone(), meta.size));
            continue;
        }
        let mut node = &mut root;
        while let Some(part) = parts.next() {
            node = node.children.entry(part.to_owned()).or_default();
            if parts.peek().is_none() {
                node.leaf = Some((meta.id.clone(), meta.size));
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
    if let Some((id, _)) = &node.leaf {
        out.push(id.clone());
    }
    for child in node.children.values() {
        collect_ids(child, out);
    }
}

/// Render the breadcrumb, an up row, and the current folder's contents as a
/// three-column grid (Name / Size / Type). Double-clicking a folder descends;
/// clicking a row toggles selection (a folder toggles all descendant ids).
/// Kept a free function so `tree` (read) and `current_path`/`selected` (write)
/// are disjoint borrows.
fn render_browse(
    ui: &mut egui::Ui,
    tree: &FileTree,
    current_path: &mut Vec<String>,
    selected: &mut HashSet<String>,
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

    egui::ScrollArea::vertical().show(ui, |ui| {
        egui::Grid::new("entries")
            .num_columns(3)
            .striped(true)
            .min_col_width(80.0)
            .show(ui, |ui| {
                ui.strong("Name");
                ui.strong("Size");
                ui.strong("Type");
                ui.end_row();

                if !current_path.is_empty() {
                    if ui
                        .selectable_label(false, format!("{ICON_UP} .."))
                        .clicked()
                    {
                        current_path.pop();
                    }
                    ui.label("");
                    ui.label("");
                    ui.end_row();
                }

                let mut navigate_into: Option<String> = None;

                // Folders first.
                for (name, child) in &node.children {
                    if child.children.is_empty() {
                        continue;
                    }
                    let mut ids = Vec::new();
                    collect_ids(child, &mut ids);
                    let total = ids.len();
                    let sel = ids.iter().filter(|id| selected.contains(*id)).count();
                    let all = total > 0 && sel == total;
                    let resp = ui.selectable_label(all, format!("{ICON_FOLDER} {name}"));
                    if resp.double_clicked() {
                        navigate_into = Some(name.clone());
                    } else if resp.clicked() {
                        if all {
                            for id in &ids {
                                selected.remove(id);
                            }
                        } else {
                            for id in &ids {
                                selected.insert(id.clone());
                            }
                        }
                    }
                    ui.label(format!("{total} items"));
                    ui.label("Folder");
                    ui.end_row();
                }
                // Then files.
                for (name, child) in &node.children {
                    if !child.children.is_empty() {
                        continue;
                    }
                    let Some((id, size)) = &child.leaf else {
                        continue;
                    };
                    let checked = selected.contains(id);
                    if ui
                        .selectable_label(checked, format!("{ICON_FILE} {name}"))
                        .clicked()
                    {
                        if checked {
                            selected.remove(id);
                        } else {
                            selected.insert(id.clone());
                        }
                    }
                    ui.label(format_size(*size));
                    ui.label(format_type(name));
                    ui.end_row();
                }

                if let Some(name) = navigate_into {
                    current_path.push(name);
                }
            });
    });
}

/// Render the staging list of `(source, entry-name)` inputs as an editable
/// grid. Kept a free function so it borrows only `inputs`.
fn render_create_inputs(ui: &mut egui::Ui, inputs: &mut Vec<(PathBuf, String)>) {
    egui::ScrollArea::vertical().show(ui, |ui| {
        egui::Grid::new("create_inputs")
            .num_columns(3)
            .striped(true)
            .show(ui, |ui| {
                ui.strong("");
                ui.strong("Name in archive");
                ui.strong("Source");
                ui.end_row();
                let mut remove: Option<usize> = None;
                for (i, (path, name)) in inputs.iter_mut().enumerate() {
                    if ui.small_button("\u{2716}").clicked() {
                        remove = Some(i);
                    }
                    ui.add(egui::TextEdit::singleline(name).desired_width(220.0));
                    ui.monospace(path.display().to_string());
                    ui.end_row();
                }
                if let Some(i) = remove {
                    inputs.remove(i);
                }
            });
    });
}

fn verification_text(v: Verification) -> String {
    match v {
        Verification::NotRequested => "signature not verified".to_owned(),
        Verification::Verified { matched, supplied } => {
            format!("signature verified ({matched}/{supplied} keys)")
        }
    }
}

fn multi_key_picker(
    ui: &mut egui::Ui,
    label: &str,
    exts: &[&str],
    slots: &mut Vec<PathBuf>,
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        if ui.button(label).clicked()
            && let Some(paths) = rfd::FileDialog::new()
                .add_filter("MLA key", exts)
                .pick_files()
        {
            slots.extend(paths);
            changed = true;
        }
        if !slots.is_empty() && ui.small_button("clear").clicked() {
            slots.clear();
            changed = true;
        }
    });
    for p in slots.iter() {
        ui.monospace(format!("  {}", p.display()));
    }
    changed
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

/// Restore a persisted `\n`-joined path list. Paths round-trip UTF-8-lossy,
/// acceptable for a convenience cache (these are paths, not secrets).
fn split_paths(s: Option<String>) -> Vec<PathBuf> {
    s.map(|s| s.lines().map(PathBuf::from).collect())
        .unwrap_or_default()
}

/// Serialize a path list as `\n`-joined UTF-8-lossy strings for persistence.
fn join_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(path: &str, id: &str, size: u64) -> EntryMeta {
        EntryMeta {
            id: id.to_owned(),
            path: path.to_owned(),
            size,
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
}
