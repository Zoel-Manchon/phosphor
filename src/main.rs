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
    let folder = std::env::args_os().nth(1).map(std::path::PathBuf::from);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1040.0, 760.0])
            .with_min_inner_size([640.0, 560.0])
            .with_title("phosphor")
            .with_icon(load_icon()),
        centered: true,
        ..Default::default()
    };

    eframe::run_native(
        "phosphor",
        options,
        Box::new(|cc| Ok(Box::new(ui::app::PhosphorApp::new(cc, folder)))),
    )
}
