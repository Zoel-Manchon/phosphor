# Compilar phosphor para Windows nativo

Una app de escritorio Rust corre mucho mejor en Windows nativo que en WSL:
GPU real (fluidez), diálogos de carpeta nativos, icono en la barra de tareas y
notificaciones que saltan aunque la ventana esté minimizada.

## Opción A — desarrollar directamente en Windows (recomendada)

1. Instala Rust en Windows con **rustup**: https://rustup.rs (el instalador
   `.exe`). Acepta los valores por defecto; instala también las "Build Tools
   for Visual Studio" si te las pide (las necesita el linker MSVC).
2. Copia el proyecto a una carpeta de Windows (p. ej. `C:\Users\zoel\phosphor`).
   Cópialo desde WSL con:

       cp -r ~/projects/phosphor /mnt/c/Users/zoel/

3. Abre **PowerShell** o **Windows Terminal** en esa carpeta y:

       cargo run --release

   La primera compilación tarda; las siguientes son rápidas.

4. El ejecutable final queda en `target\release\phosphor.exe` — un binario
   único que puedes mover a cualquier sitio y ejecutar con doble clic.

## Opción B — cross-compilar desde WSL a Windows

Desde WSL, sin salir de Linux:

    rustup target add x86_64-pc-windows-gnu
    sudo apt install -y mingw-w64
    cargo build --release --target x86_64-pc-windows-gnu

El `.exe` queda en `target/x86_64-pc-windows-gnu/release/phosphor.exe`.
(La opción A da mejor resultado — el toolchain MSVC nativo produce binarios
más compatibles y con mejor rendimiento gráfico.)

## Icono en el .exe (opcional, pulido final)

Para que el propio archivo `.exe` muestre el icono en el explorador (no solo la
ventana), se usa un *resource* de Windows. Añade a `Cargo.toml`:

    [build-dependencies]
    winres = "0.1"

Crea `build.rs` en la raíz:

    fn main() {
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            let mut res = winres::WindowsResource::new();
            res.set_icon("assets/icon.ico");
            let _ = res.compile();
        }
    }

Necesitas `assets/icon.ico` (convierte el `icon.png` a `.ico` con cualquier
conversor online o ImageMagick: `convert icon.png -define icon:auto-resize=256,128,64,48,32,16 icon.ico`).
La ventana ya muestra el icono vía `include_bytes!` sin esto; el `.ico` es solo
para el archivo en el explorador.
