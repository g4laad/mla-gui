// src/app.rs  (temporary stub, replaced in Step 4)
#[derive(Default)]
pub struct MlaGuiApp;
impl MlaGuiApp {
    pub fn new() -> Self {
        Self
    }
}
impl eframe::App for MlaGuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.label("MLA GUI — scaffold");
        });
    }
}
