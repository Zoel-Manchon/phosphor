mod cli;
mod core;
mod ui;

use cli::Command;
use std::path::PathBuf;
use std::process::ExitCode;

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

fn main() -> ExitCode {
    match cli::parse(std::env::args_os().skip(1)) {
        Command::Gui(folder) => match open_window(folder) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("phosphor: couldn't open the window: {error}");
                ExitCode::FAILURE
            }
        },
        Command::Check { folder, format } => {
            // La clave, por el entorno y no como argumento: los argumentos de
            // un proceso los puede leer cualquiera en la misma máquina.
            let key = std::env::var_os(cli::KEY_VARIABLE).unwrap_or_default();
            let code = cli::check(&folder, key.to_string_lossy().as_bytes(), format, &mut std::io::stdout().lock(), &mut std::io::stderr().lock());
            // Si no se pudo escribir el informe, nadie sabe el resultado.
            ExitCode::from(code.unwrap_or(cli::UNTRUSTED))
        }
        Command::Help => {
            print!("{}", cli::HELP);
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("phosphor {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Invalid(reason) => {
            eprintln!("phosphor: {reason}\n\n{}", cli::HELP);
            ExitCode::from(cli::UNTRUSTED)
        }
    }
}

fn open_window(folder: Option<PathBuf>) -> eframe::Result {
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
