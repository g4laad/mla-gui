use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};

use crate::ops::{self, ArchiveInfo, CreateOptions, EntryMeta, Verification};

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum Tab {
    #[default]
    Open,
    Create,
    Keygen,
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
    tab: Tab,
    status: String,
    busy: bool,
    rx: Option<Receiver<JobResult>>,

    // Open / inspect / extract state.
    archive_path: Option<PathBuf>,
    archive_info: Option<ArchiveInfo>,
    decryption_keys: Vec<PathBuf>,
    verification_keys: Vec<PathBuf>,
    entries: Vec<EntryMeta>,
    selected: HashSet<String>,
    extract_dir: Option<PathBuf>,
    verification: Option<Verification>,

    // Create state.
    create_inputs: Vec<(PathBuf, String)>,
    create_output: Option<PathBuf>,
    create_enc_keys: Vec<PathBuf>,
    create_sign_keys: Vec<PathBuf>,
    create_compress: bool,
    create_level: u32,

    /// False when running under the Wayland winit backend, which does not
    /// deliver file drag-and-drop events. Set once at startup from
    /// `WAYLAND_DISPLAY`; drives the Create-tab "use the buttons" note.
    dnd_available: bool,

    // Keygen state.
    keygen_prefix: Option<PathBuf>,
}

impl MlaGuiApp {
    /// Build the app, restoring persisted *settings* from `cc.storage` when
    /// the `persistence` feature is active. Only key paths, the extract
    /// directory, and compression prefs are restored — never the archive
    /// path, entry list, or selection.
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
                self.entries = names;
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
            JobResult::Keygen(Err(e))
            | JobResult::Info(Err(e))
            | JobResult::List(Err(e))
            | JobResult::Extract(Err(e))
            | JobResult::Create(Err(e)) => {
                self.status = format!("Error: {e}");
            }
        }
    }
}

impl eframe::App for MlaGuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_job();

        egui::Panel::top("tabs").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading("MLA GUI");
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::Open, "Open / Extract");
                ui.selectable_value(&mut self.tab, Tab::Create, "Create");
                ui.selectable_value(&mut self.tab, Tab::Keygen, "Keygen");
            });
            ui.add_space(4.0);
        });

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

        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_enabled_ui(!self.busy, |ui| match self.tab {
                Tab::Open => self.open_tab(ui, &ctx),
                Tab::Create => self.create_tab(ui, &ctx),
                Tab::Keygen => self.keygen_tab(ui, &ctx),
            });
        });
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        // Persist convenience *settings* only. Key paths round-trip
        // UTF-8-lossy via `display()`; acceptable for a path cache — these are
        // paths, never key material. Archive path, entry list, selection,
        // status, and keygen prefix are intentionally NOT persisted.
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

// Tab bodies.
impl MlaGuiApp {
    fn keygen_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Generate a key pair");
        ui.label("Creates <prefix>.mlapub (share this) and <prefix>.mlapriv (keep secret).");
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            if ui.button("Choose output prefix…").clicked()
                && let Some(path) = rfd::FileDialog::new().set_file_name("mykey").save_file()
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
    }

    fn open_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Open and extract an archive");

        // Archive selection + auto info read.
        ui.horizontal(|ui| {
            if ui.button("Choose .mla archive…").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("MLA archive", &["mla"])
                    .pick_file()
            {
                self.archive_path = Some(path.clone());
                self.archive_info = None;
                self.entries.clear();
                self.selected.clear();
                self.verification = None;
                self.spawn_job(ctx, move || {
                    JobResult::Info(ops::read_archive_info(&path).map_err(|e| e.to_string()))
                });
            }
            if let Some(p) = &self.archive_path {
                ui.monospace(p.display().to_string());
            }
        });

        if let Some(info) = self.archive_info {
            ui.label(format!(
                "Encryption: {} · Signature: {}",
                if info.encryption { "yes" } else { "no" },
                if info.signature { "yes" } else { "no" },
            ));
            if info.encryption && self.decryption_keys.is_empty() {
                ui.colored_label(
                    egui::Color32::YELLOW,
                    "This archive is encrypted — select a decryption private key.",
                );
            }
            if info.signature && self.verification_keys.is_empty() {
                ui.colored_label(
                    egui::Color32::YELLOW,
                    "This archive is signed — select a verification key, or its contents will be UNVERIFIED.",
                );
            }
        }

        ui.add_space(6.0);
        ui.separator();

        // Optional keys.
        multi_key_picker(
            ui,
            "Decryption keys (.mlapriv)",
            &["mlapriv"],
            &mut self.decryption_keys,
        );
        multi_key_picker(
            ui,
            "Verification keys (.mlapub)",
            &["mlapub"],
            &mut self.verification_keys,
        );
        ui.small(
            "Leave the verification key empty to skip signature verification. \
             Leave the decryption key empty for unencrypted archives.",
        );

        ui.add_space(6.0);
        let can_list = self.archive_path.is_some();
        if ui
            .add_enabled(can_list, egui::Button::new("List entries"))
            .clicked()
        {
            let archive = self.archive_path.clone().unwrap();
            let dec = self.decryption_keys.clone();
            let ver = self.verification_keys.clone();
            self.spawn_job(ctx, move || {
                JobResult::List(ops::list_entries(&archive, &dec, &ver).map_err(|e| e.to_string()))
            });
        }

        // Persistent verification verdict after a successful list/extract.
        if let Some(verification) = self.verification {
            match verification {
                Verification::Verified { matched, supplied } => {
                    ui.colored_label(
                        egui::Color32::GREEN,
                        format!("Signature verified ({matched}/{supplied} keys)."),
                    );
                }
                Verification::NotRequested => {
                    let signed_or_unknown = self.archive_info.map(|i| i.signature).unwrap_or(true);
                    if signed_or_unknown {
                        ui.colored_label(
                            egui::Color32::YELLOW,
                            "Contents are NOT authenticated (no verification key used).",
                        );
                    }
                }
            }
        }

        // Entry list with selection.
        if !self.entries.is_empty() {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Select all").clicked() {
                    self.selected = self.entries.iter().map(|m| m.id.clone()).collect();
                }
                if ui.button("Select none").clicked() {
                    self.selected.clear();
                }
                ui.label(format!("{} selected", self.selected.len()));
            });
            egui::ScrollArea::vertical()
                .max_height(260.0)
                .show(ui, |ui| {
                    for meta in &self.entries {
                        let mut checked = self.selected.contains(&meta.id);
                        let label = format!("{}  ({})", meta.id, format_size(meta.size));
                        if ui.checkbox(&mut checked, label).changed() {
                            if checked {
                                self.selected.insert(meta.id.clone());
                            } else {
                                self.selected.remove(&meta.id);
                            }
                        }
                    }
                });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Choose output folder…").clicked()
                    && let Some(dir) = rfd::FileDialog::new().pick_folder()
                {
                    self.extract_dir = Some(dir);
                }
                if let Some(d) = &self.extract_dir {
                    ui.monospace(d.display().to_string());
                }
            });

            let can_extract = self.extract_dir.is_some();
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
        }
    }

    fn create_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Create an archive");

        let dropped = ui.ctx().input(|i| i.raw.dropped_files.clone());
        if !dropped.is_empty() {
            for file in dropped {
                let Some(path) = file.path else { continue };
                if path.is_dir() {
                    match ops::collect_dir_inputs(&path) {
                        Ok(mut inputs) => self.create_inputs.append(&mut inputs),
                        Err(e) => self.status = format!("Error: {e}"),
                    }
                } else {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "entry".to_owned());
                    self.create_inputs.push((path, name));
                }
            }
        }
        if ui.ctx().input(|i| !i.raw.hovered_files.is_empty()) {
            ui.colored_label(
                egui::Color32::LIGHT_BLUE,
                "Drop files or folders to add them",
            );
        }

        // Inputs.
        ui.horizontal(|ui| {
            if ui.button("Add files…").clicked()
                && let Some(paths) = rfd::FileDialog::new().pick_files()
            {
                for path in paths {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "entry".to_owned());
                    self.create_inputs.push((path, name));
                }
            }
            if ui.button("Add folder…").clicked()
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
            ui.label(format!("{} file(s)", self.create_inputs.len()));
        });

        if !self.dnd_available {
            ui.weak("Drag-and-drop isn't available on Wayland — use the buttons above.");
        }

        if !self.create_inputs.is_empty() {
            egui::ScrollArea::vertical()
                .max_height(180.0)
                .show(ui, |ui| {
                    let mut remove: Option<usize> = None;
                    for (i, (path, name)) in self.create_inputs.iter_mut().enumerate() {
                        ui.horizontal(|ui| {
                            if ui.small_button("✖").clicked() {
                                remove = Some(i);
                            }
                            ui.monospace(path.display().to_string());
                            ui.label("→");
                            ui.add(egui::TextEdit::singleline(name).desired_width(200.0));
                        });
                    }
                    if let Some(i) = remove {
                        self.create_inputs.remove(i);
                    }
                });
        }

        ui.add_space(6.0);
        ui.separator();

        // Encryption / signature keys.
        multi_key_picker(
            ui,
            "Encryption keys (.mlapub)",
            &["mlapub"],
            &mut self.create_enc_keys,
        );
        if self.create_enc_keys.is_empty() {
            ui.colored_label(
                egui::Color32::YELLOW,
                "No encryption key — archive will NOT be encrypted.",
            );
        }
        multi_key_picker(
            ui,
            "Signing keys (.mlapriv)",
            &["mlapriv"],
            &mut self.create_sign_keys,
        );
        if self.create_sign_keys.is_empty() {
            ui.colored_label(
                egui::Color32::YELLOW,
                "No signing key — archive will NOT be signed (author not authenticated).",
            );
        }

        ui.add_space(6.0);
        ui.checkbox(&mut self.create_compress, "Compress");
        if self.create_compress {
            ui.add(egui::Slider::new(&mut self.create_level, 0..=11).text("compression level"));
        }

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.button("Output archive…").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("MLA archive", &["mla"])
                    .set_file_name("archive.mla")
                    .save_file()
            {
                self.create_output = Some(path);
            }
            if let Some(p) = &self.create_output {
                ui.monospace(p.display().to_string());
            }
        });

        ui.add_space(6.0);
        let can_create = !self.create_inputs.is_empty() && self.create_output.is_some();
        if ui
            .add_enabled(can_create, egui::Button::new("Create archive"))
            .clicked()
        {
            let opts = CreateOptions {
                output: self.create_output.clone().unwrap(),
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

fn multi_key_picker(ui: &mut egui::Ui, label: &str, exts: &[&str], slots: &mut Vec<PathBuf>) {
    ui.horizontal(|ui| {
        if ui.button(label).clicked()
            && let Some(paths) = rfd::FileDialog::new()
                .add_filter("MLA key", exts)
                .pick_files()
        {
            slots.extend(paths);
        }
        if !slots.is_empty() && ui.small_button("clear").clicked() {
            slots.clear();
        }
    });
    for p in slots.iter() {
        ui.monospace(format!("  {}", p.display()));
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
