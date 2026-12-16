//! Vigilancia del filesystem en tiempo real.
//!
//! El watcher corre en su propio hilo (dentro de `notify`) y, cuando el SO
//! reporta cambios en la carpeta vigilada, envía una señal por un canal mpsc
//! y avisa a quien escucha (la UI se despierta al momento, sin sondear).
//! La UI drena ese canal sin bloquearse y re-verifica cuando llega algo.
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
    /// Empieza a vigilar `root` de forma recursiva. `wake` se llama desde el
    /// hilo de `notify` en cada evento relevante.
    pub fn start(root: &Path, wake: impl Fn() + Send + 'static) -> notify::Result<Self> {
        let (tx, rx) = channel();

        // Colapsamos cualquier evento a una simple señal "algo cambió":
        // no nos importa el detalle, re-verificaremos la carpeta entera.
        let mut watcher = notify::recommended_watcher(move |result: notify::Result<notify::Event>| {
            if let Ok(event) = result {
                if is_relevant(&event) {
                    // Si el receptor ya no existe (UI cerrada), ignoramos el error.
                    let _ = tx.send(());
                    wake();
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
/// Las lecturas (`Access`) se descartan, así que hashear no se dispara a sí mismo.
fn is_relevant(event: &notify::Event) -> bool {
    use notify::EventKind;
    matches!(
        event.kind,
        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
    )
}
