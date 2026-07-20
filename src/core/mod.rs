//! Núcleo de hashguard: escaneo, hashing, veredictos, vigilancia,
//! exclusiones, firma y export. Cero dependencias de UI.

pub mod baseline;
pub mod ignore;
pub mod integrity;
pub mod report;
pub mod signing;
pub mod watcher;

/// Nombre del archivo de baseline persistido dentro de la carpeta vigilada.
pub const BASELINE_FILENAME: &str = ".phosphor.json";
