//! Núcleo de phosphor: escaneo, hashing, veredictos, vigilancia, exclusiones,
//! firma, persistencia y export. Cero dependencias de UI.

pub mod baseline;
pub mod ignore;
pub mod integrity;
pub mod report;
pub mod signing;
pub mod store;
pub mod task;
pub mod watcher;

/// Nombre del archivo de baseline persistido en la raíz de la carpeta vigilada.
pub const BASELINE_FILENAME: &str = ".phosphor.json";
