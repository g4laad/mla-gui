use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};

use crate::ops::{self, ArchiveInfo, CreateOptions};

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
    List(Result<Vec<String>, String>),
    Extract(Result<usize, String>),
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
    decryption_key: Option<PathBuf>,
    verification_key: Option<PathBuf>,
    entries: Vec<String>,
    selected: HashSet<String>,
    extract_dir: Option<PathBuf>,

    // Create state.
    create_inputs: Vec<(PathBuf, String)>,
    create_output: Option<PathBuf>,
    create_enc_keys: Vec<PathBuf>,
    create_sign_keys: Vec<PathBuf>,
    create_compress: bool,
    create_level: u32,

    // Keygen state.
    keygen_prefix: Option<PathBuf>,
}

impl MlaGuiApp {
    pub fn new() -> Self {
        Self {
            status: "Ready".to_owned(),
            create_compress: true,
            create_level: 5,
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
            JobResult::List(Ok(names)) => {
                self.status = format!("Listed {} entries", names.len());
                self.selected.clear();
                self.entries = names;
            }
            JobResult::Extract(Ok(n)) => {
                self.status = format!("Extracted {n} entries");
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
}

// Tab bodies (filled in Steps 5–7).
impl MlaGuiApp {
    fn open_tab(&mut self, ui: &mut egui::Ui, _ctx: &egui::Context) {
        ui.label("Open / Extract — coming in Step 6");
    }
    fn create_tab(&mut self, ui: &mut egui::Ui, _ctx: &egui::Context) {
        ui.label("Create — coming in Step 7");
    }
    fn keygen_tab(&mut self, ui: &mut egui::Ui, _ctx: &egui::Context) {
        ui.label("Keygen — coming in Step 5");
    }
}
