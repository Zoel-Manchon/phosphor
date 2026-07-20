//! Vigilancia del filesystem en tiempo real.
//!
//! El watcher corre en su propio hilo (dentro de `notify`) y, cuando el SO
//! reporta cambios en la carpeta vigilada, envía una señal por un canal mpsc.
//! La UI escucha ese canal sin bloquearse y re-verifica cuando llega algo.
//! Así el core (hashing/diff) sigue siendo síncrono y testeable; la
//! concurrencia vive aislada aquí.

use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::path::Path;
use std::sync::mpsc::{channel, Receiver};

/// Un watcher activo. Mientras este valor viva, el hilo de `notify` sigue
/// observando; al hacer drop (elegir otra carpeta, cerrar la app), se detiene.
pub struct FsWatcher {
    _watcher: RecommendedWatcher,
    rx: Receiver<()>,
}

impl FsWatcher {
    /// Empieza a vigilar `root` de forma recursiva.
    pub fn start(root: &Path) -> notify::Result<Self> {
        let (tx, rx) = channel();

        // notify llama a este closure desde su propio hilo en cada evento.
        // Colapsamos cualquier evento a una simple señal "algo cambió":
        // no nos importa el detalle, re-verificaremos la carpeta entera.
        let mut watcher = notify::recommended_watcher(move |result| {
            if let Ok(event) = result {
                if is_relevant(&event) {
                    // Si el receptor ya no existe (UI cerrada), ignoramos el error.
                    let _ = tx.send(());
                }
            }
        })?;

        watcher.watch(root, RecursiveMode::Recursive)?;

        Ok(Self { _watcher: watcher, rx })
    }

    /// Devuelve `true` si ha llegado al menos un evento desde la última llamada,
    /// drenando la cola. No bloquea.
    pub fn changed(&self) -> bool {
        let mut any = false;
        while self.rx.try_recv().is_ok() {
            any = true;
        }
        any
    }
}

/// Filtra ruido: solo nos interesan creaciones, modificaciones y borrados.
fn is_relevant(event: &notify::Event) -> bool {
    use notify::EventKind;
    matches!(
        event.kind,
        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
    )
}
