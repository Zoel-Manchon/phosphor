mod core;
mod ui;

fn load_icon() -> egui::IconData {
    // Icono embebido en el binario en tiempo de compilación.
    let bytes = include_bytes!("../assets/icon.png");
    let image = image::load_from_memory(bytes)
        .expect("valid embedded PNG")
        .into_rgba8();
    let (width, height) = image.dimensions();
    egui::IconData {
        rgba: image.into_raw(),
        width,
        height,
    }
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([880.0, 640.0])
            .with_min_inner_size([560.0, 420.0])
            .with_title("phosphor")
            .with_icon(load_icon()),
        ..Default::default()
    };

    eframe::run_native(
        "phosphor",
        options,
        Box::new(|cc| Ok(Box::new(ui::app::HashguardApp::new(cc)))),
    )
}
