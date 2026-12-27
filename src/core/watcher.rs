//! Vigilancia del filesystem en tiempo real.
//!
//! El watcher corre en su propio hilo (dentro de `notify`) y, cuando el SO
//! reporta cambios en la carpeta vigilada, envía una señal por un canal mpsc
//! y avisa a quien escucha (la UI se despierta al momento, sin sondear).
//! La UI drena ese canal sin bloquearse y re-verifica cuando llega algo.
//! Así el core (hashing/diff) sigue siendo síncrono y testeable; la
//! concurrencia vive aislada aquí.

use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use super::ignore::IgnoreSet;
use super::BASELINE_FILENAME;

/// Cada cuánto se comprueba que la carpeta vigilada sigue ahí.
const PRESENCE: Duration = Duration::from_secs(5);

/// Un watcher activo. Mientras este valor viva, el hilo de `notify` sigue
/// observando; al hacer drop (elegir otra carpeta, cerrar la app), se detiene.
pub struct FsWatcher {
    _watcher: RecommendedWatcher,
    rx: Receiver<()>,
    /// Al soltarse, el hilo que comprueba la presencia de la carpeta termina.
    _alive: Sender<()>,
}

impl FsWatcher {
    /// Empieza a vigilar `root` de forma recursiva. `wake` se llama desde el
    /// hilo de `notify` en cada evento relevante. Los cambios en lo que
    /// `ignore` excluye no despiertan a nadie: compilar un proyecto con
    /// `target` excluido re-hasheaba la carpeta entera una y otra vez.
    pub fn start(root: &Path, ignore: IgnoreSet, wake: impl Fn() + Send + Clone + 'static) -> notify::Result<Self> {
        Self::start_with(root, ignore, PRESENCE, wake)
    }

    fn start_with(root: &Path, ignore: IgnoreSet, presence: Duration, wake: impl Fn() + Send + Clone + 'static) -> notify::Result<Self> {
        let (tx, rx) = channel();
        let base = reported_root(root);
        let (vanish_tx, vanish_wake, vanish_root) = (tx.clone(), wake.clone(), root.to_path_buf());

        // Colapsamos cualquier evento a una simple señal "algo cambió":
        // no nos importa el detalle, re-verificaremos la carpeta entera.
        let mut watcher = notify::recommended_watcher(move |result: notify::Result<notify::Event>| {
            if is_relevant(&result, &base, &ignore) {
                // Si el receptor ya no existe (UI cerrada), ignoramos el error.
                let _ = tx.send(());
                wake();
            }
        })?;

        watcher.watch(root, RecursiveMode::Recursive)?;

        // Mover o borrar la propia carpeta puede no generar ningún evento (en
        // Windows, renombrarla es mudo): se mira de vez en cuando si sigue ahí.
        // En su hilo, porque preguntar por una unidad de red caída bloquea.
        let (alive, stopped) = channel::<()>();
        thread::spawn(move || {
            let mut present = true;
            while stopped.recv_timeout(presence) == Err(RecvTimeoutError::Timeout) {
                let now = vanish_root.is_dir();
                if now != std::mem::replace(&mut present, now) {
                    let _ = vanish_tx.send(());
                    vanish_wake();
                }
            }
        });

        Ok(Self { _watcher: watcher, rx, _alive: alive })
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

/// La ruta con la que empiezan los eventos de `root`. Windows e inotify usan la
/// que se les dio; FSEvents, en macOS, siempre la real. Si la carpeta se abría a
/// través de un enlace (`/tmp` ya es uno), ningún evento parecía estar dentro de
/// ella y las exclusiones no se aplicaban.
fn reported_root(root: &Path) -> PathBuf {
    match root.canonicalize() {
        Ok(real) if cfg!(target_os = "macos") => real,
        _ => root.to_path_buf(),
    }
}

/// Filtra ruido: solo nos interesan creaciones, modificaciones y borrados.
/// Las lecturas (`Access`) se descartan, así que hashear no se dispara a sí mismo.
/// Un error, o el aviso de que se perdieron eventos, sí cuenta: no sabemos qué
/// pasó, así que hay que mirar.
fn is_relevant(result: &notify::Result<notify::Event>, root: &Path, ignore: &IgnoreSet) -> bool {
    use notify::EventKind;
    let Ok(event) = result else { return true };
    if event.need_rescan() {
        return true;
    }
    if !matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)) {
        return false;
    }
    event.paths.is_empty() || event.paths.iter().any(|path| !is_excluded(path, root, ignore))
}

/// ¿Es seguro que un evento en `path` no puede cambiar el resultado de una
/// verificación? Ante la duda, no lo es.
fn is_excluded(path: &Path, root: &Path, ignore: &IgnoreSet) -> bool {
    let Ok(relative) = path.strip_prefix(root) else { return false };
    // Nuestro archivo de baseline importa siempre, aunque un patrón como
    // `*.json` case con él: que lo reescriban es justo lo que hay que notar.
    if relative == Path::new(BASELINE_FILENAME) {
        return false;
    }
    if ignore.prunes_dir(relative) {
        return true;
    }
    // Una carpeta llamada `x.log` casa con `*.log`, pero lo que contiene sí se
    // vigila, y moverla entera genera un único evento con su nombre. Solo se
    // descarta si consta que es un archivo.
    ignore.is_ignored(relative) && path.symlink_metadata().is_ok_and(|meta| !meta.is_dir())
}

/// Agrupa ráfagas de eventos: un editor que guarda escribe varias veces
/// seguidas y basta con una sola verificación.
///
/// Se espera a que haya calma, pero con un tope. Sin él, un archivo que se
/// escribe sin parar aplazaba la verificación para siempre, y a un atacante le
/// bastaba con eso para que el resto de cambios no se viera nunca.
#[derive(Debug, Default)]
pub struct Debounce {
    /// Primer y último evento de la ráfaga pendiente.
    burst: Option<(Instant, Instant)>,
}

impl Debounce {
    /// Calma necesaria tras el último evento.
    pub const QUIET: Duration = Duration::from_millis(350);
    /// Espera máxima desde el primero, haya calma o no.
    pub const LIMIT: Duration = Duration::from_secs(2);

    pub fn event(&mut self, now: Instant) {
        let first = self.burst.map_or(now, |(first, _)| first);
        self.burst = Some((first, now));
    }

    pub fn clear(&mut self) {
        self.burst = None;
    }

    /// Cuánto falta para verificar: `None` si no hay nada pendiente, cero si
    /// ya toca.
    pub fn wait(&self, now: Instant) -> Option<Duration> {
        let (first, last) = self.burst?;
        let due = (last + Self::QUIET).min(first + Self::LIMIT);
        Some(due.saturating_duration_since(now))
    }

    pub fn is_due(&self, now: Instant) -> bool {
        self.wait(now).is_some_and(|left| left.is_zero())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::baseline::tests::temp_dir;
    use notify::event::{CreateKind, Flag, ModifyKind, RemoveKind};
    use notify::{Error, Event, EventKind};
    use std::fs;

    fn event(kind: EventKind, path: PathBuf) -> notify::Result<Event> {
        Ok(Event::new(kind).add_path(path))
    }

    /// ¿Avisa el watcher antes de que pase `max`?
    fn signalled_within(watcher: &FsWatcher, max: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < max {
            if watcher.changed() {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
    }

    #[test]
    fn excluded_paths_do_not_wake_anyone() {
        let root = temp_dir("watch_excluded");
        fs::create_dir_all(root.join("target")).unwrap();
        fs::write(root.join("app.log"), b"line").unwrap();
        let ignore = IgnoreSet::default();
        let modify = EventKind::Modify(ModifyKind::Any);

        assert!(!is_relevant(&event(modify, root.join("target").join("debug").join("app")), &root, &ignore));
        assert!(!is_relevant(&event(modify, root.join("app.log")), &root, &ignore));
        assert!(is_relevant(&event(modify, root.join("index.html")), &root, &ignore));
    }

    #[test]
    fn a_folder_that_looks_excluded_still_counts() {
        let root = temp_dir("watch_folder_log");
        fs::create_dir_all(root.join("x.log")).unwrap();
        let ignore = IgnoreSet::default();
        // Entra de una vez con su contenido: un solo evento, el de la carpeta.
        assert!(is_relevant(&event(EventKind::Create(CreateKind::Any), root.join("x.log")), &root, &ignore));
        // Sale de una vez: ya no existe y no se puede saber qué era.
        assert!(is_relevant(&event(EventKind::Remove(RemoveKind::Any), root.join("gone.log")), &root, &ignore));
    }

    #[test]
    fn the_baseline_file_counts_even_if_a_pattern_matches_it() {
        let root = temp_dir("watch_store");
        fs::write(root.join(BASELINE_FILENAME), b"{}").unwrap();
        let ignore = IgnoreSet::from_text("*.json");
        let modify = EventKind::Modify(ModifyKind::Any);
        assert!(is_relevant(&event(modify, root.join(BASELINE_FILENAME)), &root, &ignore));
    }

    #[test]
    fn lost_events_and_errors_trigger_a_check() {
        let root = Path::new("/x");
        let ignore = IgnoreSet::default();
        let overflow = Ok(Event::new(EventKind::Other).set_flag(Flag::Rescan));
        assert!(is_relevant(&overflow, root, &ignore));
        assert!(is_relevant(&Err(Error::generic("watch failed")), root, &ignore));
        assert!(!is_relevant(&Ok(Event::new(EventKind::Other)), root, &ignore));
    }

    #[test]
    fn moving_the_folder_itself_is_noticed_both_ways() {
        let root = temp_dir("watch_moved");
        let away = root.with_extension("away");
        let _ = fs::remove_dir_all(&away);
        let watcher = FsWatcher::start_with(&root, IgnoreSet::default(), Duration::from_millis(30), || {}).unwrap();
        let signalled = || signalled_within(&watcher, Duration::from_secs(5));
        thread::sleep(Duration::from_millis(100));
        watcher.changed();

        fs::rename(&root, &away).unwrap();
        assert!(signalled(), "moving the folder away went unnoticed");
        thread::sleep(Duration::from_millis(100));
        watcher.changed();
        fs::rename(&away, &root).unwrap();
        assert!(signalled(), "the folder coming back went unnoticed");
    }

    #[cfg(unix)]
    #[test]
    fn exclusions_apply_to_a_folder_opened_through_a_link() {
        let real = temp_dir("watch_linked");
        let link = real.with_extension("link");
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let watcher = FsWatcher::start(&link, IgnoreSet::default(), || {}).unwrap();

        // macOS puede contar con retraso la creación de la propia carpeta: se
        // espera a un segundo de calma para no confundirla con lo que sigue.
        let second = Duration::from_secs(1);
        assert!((0..10).any(|_| !signalled_within(&watcher, second)), "the folder never went quiet");

        fs::write(link.join("app.log"), b"line").unwrap();
        assert!(!signalled_within(&watcher, second), "an excluded file asked for a check");
        fs::write(link.join("index.html"), b"page").unwrap();
        assert!(signalled_within(&watcher, 5 * second), "a watched file went unnoticed");
    }

    #[test]
    fn debounce_waits_for_quiet_but_not_forever() {
        let start = Instant::now();
        let mut burst = Debounce::default();
        assert_eq!(burst.wait(start), None);

        burst.event(start);
        assert!(!burst.is_due(start));
        assert!(burst.is_due(start + Debounce::QUIET));

        // Un evento cada 100 ms: nunca hay calma, pero el tope manda.
        for i in 1..=30 {
            burst.event(start + Duration::from_millis(100 * i));
        }
        assert!(burst.is_due(start + Debounce::LIMIT));

        burst.clear();
        assert!(!burst.is_due(start + Debounce::LIMIT));
    }
}
