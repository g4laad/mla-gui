mod app;
mod ops;

fn main() -> eframe::Result {
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([960.0, 640.0])
            .with_min_inner_size([640.0, 420.0])
            .with_title("MLA GUI"),
        ..Default::default()
    };
    eframe::run_native(
        "MLA GUI",
        native_options,
        Box::new(|cc| Ok(Box::new(app::MlaGuiApp::new(cc)))),
    )
}
