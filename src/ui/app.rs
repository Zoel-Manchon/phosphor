use crate::core::baseline::{Baseline, Scan, SYMLINK_PREFIX};
use crate::core::ignore::IgnoreSet;
use crate::core::integrity::{diff, unreviewed, Finding, Kind};
use crate::core::store::{self, Loaded};
use crate::core::task::{Poll, Task};
use crate::core::watcher::{Debounce, FsWatcher};
use crate::core::{report, BASELINE_FILENAME};
use crate::ui::theme::{self, Palette};
use crate::ui::widgets::{self, SealState, Variant};
use egui::text::{LayoutJob, TextWrapping};
use egui::{
    pos2, vec2, Align, Align2, Color32, Frame, Id, Key, KeyboardShortcut, Layout, Margin, Modifiers, Panel, RichText,
    Role, Sense, Stroke, StrokeKind, TextEdit, Theme, Ui, UiBuilder, WidgetInfo,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Vigilando, se verifica también cada tanto aunque no llegue ningún evento.
/// Los avisos del sistema se pueden perder (en Windows, si se llena el búfer,
/// ni siquiera se sabe), y así un cambio perdido se ve tarde pero se ve.
const RECHECK: Duration = Duration::from_secs(10 * 60);
/// Con la carpeta ilocalizable se reintenta mucho antes: comprobarlo es barato.
const RETRY: Duration = Duration::from_secs(10);
/// Una carpeta que tarda mucho en verificarse se repasa con menos frecuencia,
/// para no tener el disco leyendo sin parar: como mucho, 1/10 del tiempo.
const RECHECK_LOAD: u32 = 10;

const ANCHORING: &str = "Anchoring…";
const CHECKING: &str = "Checking…";

const ROW_HEIGHT: f32 = 40.0;
/// Margen interior de los campos de la cabecera.
const FIELD_MARGIN: Margin = Margin::symmetric(10, 9);
/// La misma altura que los botones que tienen al lado, sea cual sea la fuente.
const FIELD_HEIGHT: f32 = 40.0;

/// Algo sobre el propio baseline que el operador debe saber.
#[derive(Debug, Clone, PartialEq)]
enum Alert {
    /// Baseline firmado y sin clave para comprobarlo.
    KeyRequired,
    /// La firma no corresponde.
    Tampered,
    /// El archivo no es un baseline legible.
    Corrupt(String),
    /// Hay clave pero el baseline no está firmado (se usa, avisando).
    Unsigned,
    /// Mientras vigilábamos, alguien reescribió o borró el archivo de baseline.
    /// Se sigue comparando con la copia en memoria, que sí es de fiar.
    StoreChanged { removed: bool },
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Tone {
    Info,
    Success,
    Warning,
    Error,
}

struct Status {
    text: String,
    tone: Tone,
}

/// Acciones que confían en el estado actual de la carpeta: piden confirmación.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Confirm {
    /// Aceptar el estado actual como nuevo baseline.
    Accept,
    /// Sustituir un baseline que no se pudo validar.
    Fresh,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum AnchorWhy {
    First,
    Accept,
    Fresh,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum CheckWhy {
    Manual,
    Watch,
    Start,
    /// La carpeta cambió entre la última verificación y el "Accept": se
    /// verifica de nuevo para que el operador vea lo que iba a aceptar.
    Unseen,
}

/// Lo que devuelve un trabajo en segundo plano.
enum Outcome {
    Anchored {
        scan: Result<Scan, String>,
        saved: Result<Option<String>, String>,
        signed: bool,
        why: AnchorWhy,
    },
    /// No se ancló: había cambios que el operador no llegó a ver.
    Unseen,
    Checked {
        scan: Result<Scan, String>,
        store: Result<Option<String>, String>,
        took: Duration,
        why: CheckWhy,
    },
}

struct LastCheck {
    at: Instant,
    files: usize,
}

pub struct PhosphorApp {
    root: Option<PathBuf>,
    path_input: String,
    key: String,
    /// La clave con la que se abrió o ancló el baseline actual.
    applied_key: String,
    show_key: bool,

    reference: Option<Baseline>,
    signed: bool,
    alert: Option<Alert>,
    /// Huella del archivo de baseline tal como lo dejamos (o lo encontramos).
    store_digest: Option<String>,

    findings: Vec<Finding>,
    last_check: Option<LastCheck>,
    /// La última verificación falló entera (carpeta borrada, movida, unidad
    /// desconectada…). Mientras dure no hay veredicto que valga.
    check_error: Option<String>,
    /// Cuándo toca el próximo repaso si no llega ningún evento.
    recheck_at: Option<Instant>,
    /// Hallazgos ya notificados, para no repetir la alerta de escritorio.
    seen: HashSet<(Kind, PathBuf)>,

    exclusions: String,
    show_exclusions: bool,

    watcher: Option<FsWatcher>,
    /// Cambios en disco que aún no se han verificado.
    pending: Debounce,
    task: Option<Task<Outcome>>,
    busy: Option<&'static str>,
    /// Se pidió una verificación mientras otra estaba en curso.
    queued: bool,

    filter: Option<Kind>,
    path_filter: String,

    status: Status,
    confirm: Option<Confirm>,
    /// El botón que abrió el diálogo: al cerrarlo, el foco vuelve a él.
    confirm_from: Option<Id>,
    /// El botón "Exclusions" de la cabecera, para devolverle el foco al
    /// cerrar el panel desde dentro.
    exclusions_button: Option<Id>,
    /// Control que recupera el foco al terminar este frame.
    return_focus: Option<Id>,
    focus_key: bool,
}

impl Default for PhosphorApp {
    fn default() -> Self {
        Self {
            root: None,
            path_input: String::new(),
            key: String::new(),
            applied_key: String::new(),
            show_key: false,
            reference: None,
            signed: false,
            alert: None,
            store_digest: None,
            findings: Vec::new(),
            last_check: None,
            check_error: None,
            recheck_at: None,
            seen: HashSet::new(),
            exclusions: IgnoreSet::default().to_text(),
            show_exclusions: false,
            watcher: None,
            pending: Debounce::default(),
            task: None,
            busy: None,
            queued: false,
            filter: None,
            path_filter: String::new(),
            status: Status {
                text: "Choose a folder to begin.".into(),
                tone: Tone::Info,
            },
            confirm: None,
            confirm_from: None,
            exclusions_button: None,
            return_focus: None,
            focus_key: false,
        }
    }
}

fn plural(n: usize, one: &'static str, many: &'static str) -> &'static str {
    if n == 1 {
        one
    } else {
        many
    }
}

/// 1284 → "1,284".
fn count(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn files(n: usize) -> String {
    format!("{} {}", count(n), plural(n, "file", "files"))
}

fn ago(at: Instant) -> String {
    let secs = at.elapsed().as_secs();
    match secs {
        0..=4 => "just now".into(),
        5..=59 => format!("{secs} s ago"),
        60..=3599 => format!("{} min ago", secs / 60),
        _ => format!("{} h ago", secs / 3600),
    }
}

/// Una huella en corto. De un enlace simbólico se registra su destino, no un
/// hash: recortarlo a ocho letras daba "symlink:" a ambos lados del cambio.
fn brief(digest: &str) -> String {
    match digest.strip_prefix(SYMLINK_PREFIX) {
        Some(target) => format!("link to {target}"),
        None => format!("{}…", digest.get(..8).unwrap_or(digest)),
    }
}

impl PhosphorApp {
    /// `folder`: carpeta a abrir al arrancar (primer argumento de la línea de
    /// comandos), útil para accesos directos y scripts.
    pub fn new(cc: &eframe::CreationContext<'_>, folder: Option<PathBuf>) -> Self {
        theme::apply(&cc.egui_ctx);
        let mut app = Self::default();
        if let Some(folder) = folder {
            app.path_input = folder.display().to_string();
            app.submit_path();
        }
        app
    }

    fn say(&mut self, tone: Tone, text: impl Into<String>) {
        self.status = Status { text: text.into(), tone };
    }

    fn store_path(&self) -> Option<PathBuf> {
        self.root.as_ref().map(|root| root.join(BASELINE_FILENAME))
    }

    fn checked(&self) -> bool {
        self.last_check.is_some()
    }

    fn change_count(&self) -> usize {
        self.findings.iter().filter(|f| f.kind() != Kind::Unreadable).count()
    }

    // ── Acciones ────────────────────────────────────────────────────────

    fn browse(&mut self) {
        let mut dialog = rfd::FileDialog::new().set_title("Choose the folder to protect");
        if let Some(root) = &self.root {
            dialog = dialog.set_directory(root);
        }
        if let Some(dir) = dialog.pick_folder() {
            self.open_folder(dir);
        }
    }

    fn submit_path(&mut self) {
        let dir = PathBuf::from(self.path_input.trim());
        if dir.as_os_str().is_empty() {
            return;
        }
        if dir.is_dir() {
            self.open_folder(dir);
        } else {
            self.say(Tone::Error, format!("“{}” isn't a folder on this computer.", dir.display()));
        }
    }

    fn open_folder(&mut self, dir: PathBuf) {
        // Absoluta: con `phosphor .` los informes decían "." como raíz, y una
        // ruta relativa deja de valer si cambia el directorio de trabajo.
        // Recompuesta por componentes: "C:/a/b/" y "C:\a\b" son la misma
        // carpeta y así se muestran igual en el campo y en la barra de estado.
        let dir: PathBuf = std::path::absolute(&dir).unwrap_or(dir).components().collect();
        self.stop_guarding();
        // Un trabajo de la carpeta anterior ya no interesa: al soltar el Task
        // su resultado se descarta.
        self.task = None;
        self.busy = None;
        self.queued = false;
        self.path_input = dir.display().to_string();
        self.root = Some(dir);
        self.load_baseline();
    }

    fn load_baseline(&mut self) {
        let Some(store) = self.store_path() else { return };
        self.applied_key = self.key.clone();
        self.reference = None;
        self.alert = None;
        self.signed = false;
        self.findings.clear();
        self.last_check = None;
        self.check_error = None;
        self.seen.clear();
        self.filter = None;

        // La huella antes que el contenido: si alguien cambia el archivo entre
        // las dos lecturas, la siguiente verificación lo nota. Al revés, la
        // huella sería la del archivo cambiado y no saltaría nada.
        self.store_digest = store::fingerprint(&store).ok().flatten();
        match store::load(&store, self.key.as_bytes()) {
            Loaded::Trusted { baseline, signed, outdated } => {
                let text = format!(
                    "Baseline opened: {}{}.{}",
                    files(baseline.entries.len()),
                    if signed { ", signature checked" } else { "" },
                    if outdated { " Its signature uses an older format: accept the baseline again to strengthen it." } else { "" }
                );
                self.adopt(baseline, signed);
                self.say(Tone::Info, text);
            }
            Loaded::Unsigned(baseline) => {
                self.adopt(baseline, false);
                self.alert = Some(Alert::Unsigned);
                self.say(Tone::Warning, "This baseline isn't signed, even though you entered a key.");
            }
            Loaded::KeyRequired => {
                self.alert = Some(Alert::KeyRequired);
                self.focus_key = true;
                self.say(Tone::Info, "This baseline is signed. Enter its key to open it.");
            }
            Loaded::Tampered => {
                self.alert = Some(Alert::Tampered);
                self.say(Tone::Error, "Signature check failed.");
            }
            Loaded::Corrupt(reason) => {
                self.alert = Some(Alert::Corrupt(reason));
                self.say(Tone::Error, "The baseline file can't be read.");
            }
            Loaded::Absent => self.say(Tone::Info, "No baseline yet. Anchor one to start."),
        }
    }

    fn adopt(&mut self, baseline: Baseline, signed: bool) {
        if let Some(patterns) = &baseline.ignore {
            self.exclusions = patterns.join("\n");
        }
        self.reference = Some(baseline);
        self.signed = signed;
    }

    fn start_anchor(&mut self, ctx: &egui::Context, why: AnchorWhy) {
        let Some(root) = self.root.clone() else { return };
        // Una verificación en curso no puede hacer que se ignore lo que el
        // operador acaba de confirmar: anclar la sustituye.
        if self.busy == Some(ANCHORING) {
            return;
        }
        self.queued = false;
        let ignore = IgnoreSet::from_text(&self.exclusions);
        let key = self.key.clone();
        self.applied_key = key.clone();
        self.pending.clear();
        self.busy = Some(ANCHORING);
        // Lo que el operador ha podido revisar antes de aceptar.
        let reviewed = match (&self.reference, &self.last_check, why) {
            (Some(reference), Some(_), AnchorWhy::Accept) => Some((reference.clone(), self.findings.clone())),
            _ => None,
        };
        let ctx = ctx.clone();
        self.task = Some(Task::spawn(move || {
            let scan = Baseline::scan(&root, &ignore).map_err(|e| e.to_string());
            if let (Ok(scan), Some((reference, findings))) = (&scan, &reviewed) {
                if !unreviewed(reference, findings, scan, &ignore).is_empty() {
                    ctx.request_repaint();
                    return Outcome::Unseen;
                }
            }
            let saved = match &scan {
                Ok(scan) => {
                    let store = root.join(BASELINE_FILENAME);
                    store::save(&store, &scan.baseline, key.as_bytes())
                        .and_then(|()| store::fingerprint(&store))
                        .map_err(|e| e.to_string())
                }
                Err(_) => Ok(None),
            };
            ctx.request_repaint();
            Outcome::Anchored { scan, saved, signed: !key.is_empty(), why }
        }));
    }

    fn start_check(&mut self, ctx: &egui::Context, why: CheckWhy) {
        let (Some(root), Some(reference)) = (self.root.clone(), self.reference.as_ref()) else {
            return;
        };
        if self.task.is_some() {
            self.queued = true;
            return;
        }
        // Siempre con las reglas guardadas en el baseline, no con las que se
        // estén editando: si no, cada cambio de la lista daría falsos hallazgos.
        let ignore = reference.ignore_set(&IgnoreSet::from_text(&self.exclusions));
        self.pending.clear();
        self.busy = Some(CHECKING);
        let ctx = ctx.clone();
        self.task = Some(Task::spawn(move || {
            let start = Instant::now();
            let scan = Baseline::scan(&root, &ignore).map_err(|e| e.to_string());
            let store = store::fingerprint(&root.join(BASELINE_FILENAME)).map_err(|e| e.to_string());
            ctx.request_repaint();
            Outcome::Checked { scan, store, took: start.elapsed(), why }
        }));
    }

    fn finish(&mut self, ctx: &egui::Context, outcome: Outcome) {
        match outcome {
            Outcome::Anchored { scan, saved, signed, why } => {
                self.finish_anchor(scan, saved, signed, why);
                // Las exclusiones pueden ser otras, y el watcher filtra con ellas.
                if self.watcher.is_some() {
                    let _ = self.watch(ctx);
                }
            }
            Outcome::Unseen => self.start_check(ctx, CheckWhy::Unseen),
            Outcome::Checked { scan, store, took, why } => {
                self.recheck_at = Some(Instant::now() + if scan.is_ok() { RECHECK.max(took * RECHECK_LOAD) } else { RETRY });
                self.finish_check(scan, store, why);
            }
        }
    }

    fn finish_anchor(&mut self, scan: Result<Scan, String>, saved: Result<Option<String>, String>, signed: bool, why: AnchorWhy) {
        let scan = match scan {
            Ok(scan) => scan,
            Err(error) => return self.say(Tone::Error, format!("Couldn't scan the folder: {error}")),
        };
        let total = scan.baseline.entries.len();
        let unreadable = scan.unreadable.len();
        self.alert = None;
        self.check_error = None;
        self.adopt(scan.baseline, signed);
        self.findings = scan
            .unreadable
            .into_iter()
            .map(|u| Finding::Unreadable { path: u.path, reason: u.reason })
            .collect();
        self.seen = self.findings.iter().map(|f| (f.kind(), f.path().to_path_buf())).collect();
        self.last_check = Some(LastCheck { at: Instant::now(), files: total });

        match saved {
            Ok(digest) => {
                self.store_digest = digest;
                let verb = match why {
                    AnchorWhy::First => "Baseline anchored",
                    AnchorWhy::Accept => "Current state accepted as the new baseline",
                    AnchorWhy::Fresh => "Fresh baseline anchored",
                };
                let mut text = format!("{verb}: {}{}.", files(total), if signed { ", signed" } else { "" });
                if unreadable > 0 {
                    text.push_str(&format!(" {} couldn't be read and aren't covered.", files(unreadable)));
                    self.say(Tone::Warning, text);
                } else {
                    self.say(Tone::Success, text);
                }
            }
            Err(error) => {
                self.store_digest = None;
                self.say(
                    Tone::Error,
                    format!("Scanned {}, but the baseline couldn't be saved: {error}. It's kept in memory until you close phosphor.", files(total)),
                );
            }
        }
    }

    fn finish_check(&mut self, scan: Result<Scan, String>, store: Result<Option<String>, String>, why: CheckWhy) {
        let Some(reference) = self.reference.as_ref() else { return };
        match scan {
            Err(error) => {
                // Sin poder mirar no se puede afirmar nada: ni el veredicto
                // anterior ni su lista siguen valiendo. Tampoco tiene sentido
                // decir que alguien borró el archivo de baseline: no se llega
                // ni a la carpeta.
                self.findings.clear();
                self.last_check = None;
                self.say(Tone::Error, "Couldn't check the folder.");
                if self.watcher.is_some() && self.check_error.is_none() {
                    self.notify(format!("{} can't be checked any more", self.folder_name()));
                }
                self.check_error = Some(error);
                return;
            }
            Ok(scan) => {
                let recovered = self.check_error.take().is_some();
                let total = scan.baseline.entries.len();
                self.findings = diff(reference, &scan);
                self.last_check = Some(LastCheck { at: Instant::now(), files: total });

                let current: HashSet<_> = self.findings.iter().map(|f| (f.kind(), f.path().to_path_buf())).collect();
                let previous = std::mem::replace(&mut self.seen, current);
                let fresh = self.seen.difference(&previous).count();
                let unchanged = self.seen == previous;
                let changes = self.change_count();

                match why {
                    CheckWhy::Unseen => self.say(
                        Tone::Warning,
                        "The folder changed after the last check, so nothing was accepted. Review the list, then accept again.",
                    ),
                    CheckWhy::Watch if fresh > 0 => self.say(
                        Tone::Warning,
                        format!("Change detected: {} new {}.", count(fresh), plural(fresh, "finding", "findings")),
                    ),
                    // Nada nuevo (p. ej. nuestra propia escritura): el mensaje
                    // anterior, como "Report saved", sigue siendo el relevante.
                    CheckWhy::Watch if unchanged && !recovered => {}
                    _ if changes == 0 => self.say(Tone::Success, format!("Checked {}. Everything matches.", files(total))),
                    _ => self.say(
                        Tone::Warning,
                        format!("Checked {}: {} {}.", files(total), count(changes), plural(changes, "change", "changes")),
                    ),
                }
                if self.watcher.is_some() && fresh > 0 && why != CheckWhy::Manual {
                    self.notify(format!("{} new {} in {}", count(fresh), plural(fresh, "change", "changes"), self.folder_name()));
                }
            }
        }

        // ¿Sigue el archivo de baseline como lo dejamos?
        if let (Some(known), Ok(now)) = (&self.store_digest, &store) {
            if now.as_ref() != Some(known) {
                let removed = now.is_none();
                let alert = Alert::StoreChanged { removed };
                if self.alert.as_ref() != Some(&alert) {
                    self.notify(format!("The baseline file in {} was {}", self.folder_name(), if removed { "deleted" } else { "rewritten" }));
                }
                self.alert = Some(alert);
                self.say(Tone::Error, "The baseline file changed on disk. Checks keep using the trusted copy in memory.");
            }
        }
    }

    fn restore_store(&mut self) {
        let (Some(store), Some(reference)) = (self.store_path(), self.reference.as_ref()) else {
            return;
        };
        if self.signed && self.key.is_empty() {
            self.focus_key = true;
            return self.say(Tone::Error, "Enter the signing key to restore a signed baseline.");
        }
        match store::save(&store, reference, self.key.as_bytes()).and_then(|()| store::fingerprint(&store)) {
            Ok(digest) => {
                self.store_digest = digest;
                self.signed = !self.key.is_empty();
                self.alert = None;
                self.say(Tone::Success, "Baseline file restored from the copy phosphor kept in memory.");
            }
            Err(error) => self.say(Tone::Error, format!("Couldn't restore the baseline file: {error}")),
        }
    }

    fn toggle_guard(&mut self, ctx: &egui::Context) {
        if self.watcher.is_some() {
            self.stop_guarding();
            return self.say(Tone::Info, "Stopped guarding.");
        }
        match self.watch(ctx) {
            Ok(()) => {
                self.say(Tone::Info, "Guarding. Checking the folder now…");
                // Lo que cambió antes de empezar a vigilar también cuenta.
                self.start_check(ctx, CheckWhy::Start);
            }
            Err(error) => self.say(Tone::Error, format!("Couldn't watch this folder: {error}")),
        }
    }

    /// Pone en marcha el watcher, o lo sustituye por uno nuevo. Si falla, deja
    /// el que hubiera: en el repaso periódico se vuelve a intentar.
    fn watch(&mut self, ctx: &egui::Context) -> Result<(), String> {
        let Some(root) = self.root.clone() else { return Ok(()) };
        let editing = IgnoreSet::from_text(&self.exclusions);
        let ignore = self.reference.as_ref().map_or_else(|| editing.clone(), |r| r.ignore_set(&editing));
        let wake = ctx.clone();
        self.watcher = Some(FsWatcher::start(&root, ignore, move || wake.request_repaint()).map_err(|e| e.to_string())?);
        Ok(())
    }

    fn stop_guarding(&mut self) {
        self.watcher = None;
        self.pending.clear();
        self.recheck_at = None;
    }

    fn folder_name(&self) -> String {
        self.root
            .as_ref()
            .and_then(|r| r.file_name())
            .map_or_else(|| "the protected folder".into(), |n| n.to_string_lossy().into_owned())
    }

    fn export(&mut self, cef: bool) {
        let Some(root) = self.root.clone() else { return };
        let ext = if cef { "cef" } else { "json" };
        // Por defecto fuera de la carpeta vigilada: guardar el informe dentro
        // lo convertiría a su vez en un archivo añadido.
        let mut dialog = rfd::FileDialog::new()
            .set_title("Save report")
            .set_file_name(format!("phosphor-report-{}.{ext}", self.folder_name()))
            .add_filter(ext.to_uppercase(), &[ext]);
        if let Some(parent) = root.parent() {
            dialog = dialog.set_directory(parent);
        }
        let Some(path) = dialog.save_file() else { return };

        let now = report::now_ms();
        let content = if cef {
            report::to_cef(&root, &self.findings, now)
        } else {
            report::to_json(&root, &self.findings, now)
        };
        match std::fs::write(&path, content) {
            Ok(()) if path.starts_with(&root) => self.say(
                Tone::Warning,
                format!("Report saved to {}. It's inside the protected folder, so it shows up as an added file.", path.display()),
            ),
            Ok(()) => self.say(Tone::Success, format!("Report saved to {}.", path.display())),
            Err(error) => self.say(Tone::Error, format!("Couldn't save the report: {error}")),
        }
    }

    fn notify(&self, body: String) {
        // Los tests no deben llenar el escritorio de avisos.
        if cfg!(test) {
            return;
        }
        // En un hilo aparte: en algunos sistemas mostrar la notificación bloquea.
        std::thread::spawn(move || {
            let _ = notify_rust::Notification::new()
                .summary("phosphor: integrity alert")
                .body(&body)
                .show();
        });
    }

    fn poll_background(&mut self, ctx: &egui::Context) {
        if self.watcher.as_ref().is_some_and(FsWatcher::changed) {
            self.pending.event(Instant::now());
        }

        let polled = self.task.as_ref().map(Task::poll);
        match polled {
            Some(Poll::Done(outcome)) => {
                self.task = None;
                self.busy = None;
                self.finish(ctx, outcome);
            }
            Some(Poll::Lost) => {
                self.task = None;
                self.busy = None;
                self.say(Tone::Error, "The scan stopped unexpectedly. Try again.");
            }
            Some(Poll::Pending) | None => {}
        }

        if self.task.is_none() {
            let now = Instant::now();
            let queued = std::mem::take(&mut self.queued);
            let overdue = self.watcher.is_some() && self.recheck_at.is_some_and(|at| at <= now);
            if overdue {
                // Un watcher puede quedarse sordo sin avisar: si borran la
                // carpeta y la vuelven a crear, sigue mirando la antigua.
                let _ = self.watch(ctx);
            }
            if queued || overdue || self.pending.is_due(now) {
                self.start_check(ctx, CheckWhy::Watch);
            }
        }
    }

    fn open_confirm(&mut self, kind: Confirm, from: &egui::Response) {
        self.confirm = Some(kind);
        self.confirm_from = Some(from.id);
    }

    /// Cierra el diálogo y devuelve el foco al botón que lo abrió, para que
    /// quien usa el teclado siga donde estaba.
    fn close_confirm(&mut self) {
        self.confirm = None;
        self.return_focus = self.confirm_from.take();
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        if self.confirm.is_some() {
            if ctx.input(|i| i.key_pressed(Key::Escape)) {
                self.close_confirm();
            }
            return;
        }
        if ctx.input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(Modifiers::COMMAND, Key::O))) {
            self.browse();
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F5)) {
            self.start_check(ctx, CheckWhy::Manual);
        }
    }

    // ── Vistas ──────────────────────────────────────────────────────────

    fn header(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &'static Palette, modal: bool) {
        let frame = Frame::NONE
            .fill(p.sheet)
            .inner_margin(Margin { left: 28, right: 28, top: 14, bottom: 16 });
        Panel::top("header").frame(frame).show(ui, |ui| {
            if modal {
                ui.disable();
            }
            centered(ui, CONTENT_WIDTH, |ui| self.header_contents(ui, ctx, p));
        });
    }

    fn header_contents(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &'static Palette) {
        {
            ui.horizontal(|ui| {
                widgets::logo(ui, 28.0, p);
                ui.label(RichText::new("phosphor").font(theme::bold(20.0)).color(p.ink));
                ui.label(RichText::new("File integrity monitor").color(p.ink_soft));

                // Alineados a la derecha pero añadidos de izquierda a derecha:
                // con un layout right_to_left el orden de Tab saldría al revés
                // de como se leen. Se empuja el grupo con el ancho que midió el
                // frame anterior; si cambia, se repite el frame sin mostrarlo.
                let width_id = ui.make_persistent_id("header_actions_width");
                let width = ui.data(|d| d.get_temp::<f32>(width_id)).unwrap_or(0.0);
                ui.add_space((ui.available_width() - width).max(0.0));
                let group = ui.horizontal(|ui| {
                    let n = IgnoreSet::from_text(&self.exclusions).patterns().len();
                    let exclusions = ui
                        .add(
                            egui::Button::new(RichText::new(format!("Exclusions ({n})")).color(p.ink))
                                .selected(self.show_exclusions)
                                .min_size(vec2(0.0, 40.0)),
                        )
                        .on_hover_text("Choose which files and folders the baseline leaves out");
                    widgets::focus_ring(ui, &exclusions, p);
                    self.exclusions_button = Some(exclusions.id);
                    if exclusions.clicked() {
                        self.show_exclusions = !self.show_exclusions;
                    }

                    let dark = ctx.theme() == Theme::Dark;
                    let (icon, label) = if dark { ("☀", "Switch to light theme") } else { ("🌙", "Switch to dark theme") };
                    let toggle = ui
                        .add(egui::Button::new(RichText::new(icon).size(16.0).color(p.ink)).min_size(vec2(40.0, 40.0)))
                        .on_hover_text(label);
                    toggle.widget_info(|| WidgetInfo::labeled(Role::Button, true, label));
                    widgets::focus_ring(ui, &toggle, p);
                    if toggle.clicked() {
                        ctx.set_theme(if dark { Theme::Light } else { Theme::Dark });
                    }
                });
                let measured = group.response.rect.width();
                if (measured - width).abs() > 0.5 {
                    ui.data_mut(|d| d.insert_temp(width_id, measured));
                    ui.ctx().request_discard("header actions width");
                }
            });
            ui.add_space(10.0);
            if ui.available_width() >= 760.0 {
                ui.horizontal_top(|ui| {
                    let key_width = 320.0;
                    let folder_width = ui.available_width() - key_width - 24.0;
                    ui.allocate_ui(vec2(folder_width, 72.0), |ui| ui.vertical(|ui| self.folder_field(ui, p)));
                    ui.add_space(16.0);
                    ui.allocate_ui(vec2(key_width, 72.0), |ui| ui.vertical(|ui| self.key_field(ui, p)));
                });
            } else {
                self.folder_field(ui, p);
                ui.add_space(6.0);
                self.key_field(ui, p);
            }
        }
    }

    fn folder_field(&mut self, ui: &mut Ui, p: &'static Palette) {
        let label = widgets::field_label(ui, "Protected folder", None, p);
        ui.horizontal(|ui| {
            let browse = widgets::button_width(ui, "Browse…", Variant::Secondary) + ui.spacing().item_spacing.x;
            let hint = if cfg!(windows) { r"C:\path\to\folder" } else { "/path/to/folder" };
            let edit = TextEdit::singleline(&mut self.path_input)
                .font(theme::mono(13.0))
                .hint_text(hint)
                .margin(FIELD_MARGIN)
                .min_size(vec2(0.0, FIELD_HEIGHT))
                .align(Align2::LEFT_CENTER)
                .desired_width((ui.available_width() - browse).max(120.0));
            let response = ui
                .add(edit)
                .labelled_by(label)
                .on_hover_text("Type a path and press Enter, or browse for it (Ctrl+O)");
            if response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                self.submit_path();
            }
            if widgets::button(ui, "Browse…", Variant::Secondary, p)
                .on_hover_text("Choose a folder (Ctrl+O)")
                .clicked()
            {
                self.browse();
            }
        });
    }

    fn key_field(&mut self, ui: &mut Ui, p: &'static Palette) {
        let label = widgets::field_label(ui, "Signing key", Some("(optional)"), p);
        ui.horizontal(|ui| {
            let pending = self.root.is_some() && self.key != self.applied_key;
            let (word, hint) = if self.show_key { ("Hide", "Hide the key") } else { ("Show", "Show the key") };
            let gap = ui.spacing().item_spacing.x;
            let mut reserved = widgets::button_width(ui, word, Variant::Secondary) + gap;
            if pending {
                reserved += widgets::button_width(ui, "Apply key", Variant::Primary) + gap;
            }
            let response = ui
                .add(
                    TextEdit::singleline(&mut self.key)
                        .password(!self.show_key)
                        .hint_text("Leave empty to skip signing")
                        .margin(FIELD_MARGIN)
                        .min_size(vec2(0.0, FIELD_HEIGHT))
                        .align(Align2::LEFT_CENTER)
                        .desired_width((ui.available_width() - reserved).max(100.0)),
                )
                .labelled_by(label)
                .on_hover_text("Signs the baseline when you anchor it, and checks that signature when you open the folder. It's never saved to disk.");
            if std::mem::take(&mut self.focus_key) {
                response.request_focus();
            }
            let entered = response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));

            if widgets::button(ui, word, Variant::Secondary, p).on_hover_text(hint).clicked() {
                self.show_key = !self.show_key;
            }
            if pending {
                let apply = ui.add_enabled_ui(self.task.is_none(), |ui| {
                    widgets::button(ui, "Apply key", Variant::Primary, p)
                        .on_hover_text("Open the baseline again with this key")
                        .clicked()
                });
                if (apply.inner || entered) && self.task.is_none() {
                    self.load_baseline();
                }
            }
        });
    }

    fn exclusions_panel(&mut self, ui: &mut Ui, p: &'static Palette, modal: bool) {
        let frame = Frame::NONE.fill(p.sheet).inner_margin(Margin::same(20));
        Panel::right("exclusions")
            .frame(frame)
            .resizable(true)
            .default_size(320.0)
            .size_range(260.0..=480.0)
            .show(ui, |ui| {
                if modal {
                    ui.disable();
                }
                ui.horizontal(|ui| {
                    let heading = ui.label(RichText::new("Exclusions").font(theme::bold(17.0)).color(p.ink));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if widgets::button(ui, "Close", Variant::Secondary, p).clicked() {
                            self.show_exclusions = false;
                            // El botón desaparece: el foco vuelve al que abrió el panel.
                            self.return_focus = self.exclusions_button;
                        }
                    });
                    heading
                });
                ui.add_space(4.0);
                ui.label(RichText::new("Files and folders that match these patterns are left out of the baseline.").color(p.ink));
                ui.label(
                    RichText::new("One pattern per line: a file or folder name such as node_modules, a wildcard on the file name such as *.log, a folder only such as build/, or a path from the root such as docs/private. Lines starting with # are skipped.")
                        .color(p.ink_soft),
                );
                ui.add_space(6.0);
                let label = widgets::field_label(ui, "Patterns", None, p);
                ui.add(
                    TextEdit::multiline(&mut self.exclusions)
                        .font(theme::mono(13.0))
                        .desired_rows(8)
                        .desired_width(f32::INFINITY)
                        .margin(Margin::same(10)),
                )
                .labelled_by(label);

                let editing = IgnoreSet::from_text(&self.exclusions);
                let note = match &self.reference {
                    Some(reference) if reference.ignore_set(&editing) != editing => Some(
                        "These changes apply the next time you anchor. Until then, checks keep using the patterns saved with the current baseline.",
                    ),
                    Some(_) => None,
                    None => Some("They apply when you anchor the baseline."),
                };
                if let Some(note) = note {
                    notice(ui, p.added, note);
                }
                ui.add_space(4.0);
                if widgets::button(ui, "Restore defaults", Variant::Secondary, p).clicked() {
                    self.exclusions = IgnoreSet::default().to_text();
                }
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Anything excluded is never checked. Keep the list short: a file with an excluded name is a place to hide.")
                        .size(13.0)
                        .color(p.ink_soft),
                );
            });
    }

    fn status_bar(&self, ui: &mut Ui, p: &'static Palette) {
        let frame = Frame::NONE.fill(p.sheet).inner_margin(Margin::symmetric(28, 9));
        Panel::bottom("status").frame(frame).show(ui, |ui| {
            centered(ui, CONTENT_WIDTH, |ui| ui.horizontal(|ui| {
                if let Some(busy) = self.busy {
                    ui.add(egui::Spinner::new().size(12.0).color(p.ink));
                    ui.label(RichText::new(busy).font(theme::bold(13.0)).color(p.ink));
                } else if self.watcher.is_some() {
                    widgets::status_dot(ui, p.ok.fg, true);
                    ui.label(RichText::new("Guarding").font(theme::bold(13.0)).color(p.ok.fg));
                } else {
                    widgets::status_dot(ui, p.ink_soft, false);
                    ui.label(RichText::new("Not guarding").font(theme::bold(13.0)).color(p.ink_soft));
                }
                if let Some(root) = &self.root {
                    ui.add_space(10.0);
                    ui.label(RichText::new(root.display().to_string()).font(theme::mono(12.5)).color(p.ink));
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let color = match self.status.tone {
                        Tone::Info => p.ink_soft,
                        Tone::Success => p.ok.fg,
                        Tone::Warning => p.added.fg,
                        Tone::Error => p.modified.fg,
                    };
                    ui.add(egui::Label::new(RichText::new(&self.status.text).size(13.0).color(color)).truncate());
                });
            }));
        });
    }

    fn welcome(&mut self, ui: &mut Ui, p: &'static Palette) {
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            centered(ui, 560.0, |ui| {
                ui.add_space((ui.available_height() * 0.05).clamp(8.0, 32.0));
                ui.vertical_centered(|ui| {
                    widgets::seal(ui, 104.0, SealState::Empty, p);
                    ui.add_space(10.0);
                    ui.label(RichText::new("Protect a folder").font(theme::bold(28.0)).color(p.ink));
                });
                ui.add_space(4.0);
                {
                    ui.label(
                        RichText::new("Phosphor records a fingerprint of every file in a folder, then tells you the moment any of them is edited, added or removed.")
                            .size(15.0)
                            .color(p.ink_soft),
                    );
                    ui.add_space(14.0);
                    let steps = [
                        ("Choose the folder to protect", "Type its path above and press Enter, or browse for it."),
                        ("Anchor a baseline", "Phosphor records a SHA-256 fingerprint of every file. Enter a signing key first to sign it, so nobody can rewrite it without the key."),
                        ("Start guarding", "From then on, every edit, addition or deletion shows up here as it happens, with a desktop alert."),
                    ];
                    for (i, (title, text)) in steps.iter().enumerate() {
                        ui.horizontal_top(|ui| {
                            let (rect, _) = ui.allocate_exact_size(vec2(28.0, 28.0), Sense::hover());
                            ui.painter().circle(rect.center(), 13.0, p.sheet, Stroke::new(1.5_f32, p.ink));
                            ui.painter().text(rect.center(), Align2::CENTER_CENTER, (i + 1).to_string(), theme::bold(14.0), p.ink);
                            ui.add_space(4.0);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                ui.label(RichText::new(*title).font(theme::bold(15.0)).color(p.ink));
                                ui.label(RichText::new(*text).color(p.ink_soft));
                            });
                        });
                        ui.add_space(6.0);
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if widgets::button(ui, "Choose a folder…", Variant::Primary, p).clicked() {
                            self.browse();
                        }
                        ui.label(RichText::new("or press Ctrl+O").size(13.0).color(p.ink_soft));
                    });
                }
            });
        });
    }

    fn workspace(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &'static Palette, root: &Path) {
        let alarming = matches!(self.alert, Some(Alert::Tampered | Alert::Corrupt(_) | Alert::StoreChanged { .. })) || self.check_error.is_some();
        widgets::card(p, alarming).show(ui, |ui| {
            ui.set_width(ui.available_width());
            self.verdict(ui, ctx, p);
        });
        if self.reference.is_some() {
            ui.add_space(16.0);
            self.changes(ui, p, root);
        }
    }

    /// Sello, titular y explicación del estado actual.
    fn verdict_text(&self, p: &Palette) -> (SealState, String, Color32, String) {
        let sig = if self.signed { "signed with your key" } else { "not signed" };
        match (&self.alert, &self.reference) {
            (Some(Alert::KeyRequired), _) => (
                SealState::Locked,
                "This baseline is signed".into(),
                p.ink,
                "Enter the signing key above to open it. Phosphor checks the signature before it trusts a single fingerprint.".into(),
            ),
            (Some(Alert::Tampered), _) => (
                SealState::Cracked,
                "The baseline's signature doesn't match".into(),
                p.modified.fg,
                format!("Either {BASELINE_FILENAME} was edited outside phosphor, or this isn't the key it was signed with. Check the key first. Anchor a fresh baseline only once you know the folder is clean, because it trusts every file exactly as it is now."),
            ),
            (Some(Alert::Corrupt(reason)), _) => (
                SealState::Cracked,
                "The baseline file can't be read".into(),
                p.modified.fg,
                format!("{BASELINE_FILENAME} exists but isn't a valid baseline ({reason}). It may have been truncated or edited by hand. Anchor a fresh baseline once you know the folder is clean."),
            ),
            (_, Some(_)) if self.check_error.is_some() => (
                SealState::Unreachable,
                "The folder can't be checked".into(),
                p.modified.fg,
                format!(
                    "Phosphor couldn't read this folder ({}). It may have been moved, deleted or disconnected. Until a check succeeds, nothing here says the files are intact.",
                    self.check_error.as_deref().unwrap_or_default()
                ),
            ),
            (Some(Alert::StoreChanged { removed }), Some(_)) => (
                SealState::Cracked,
                if *removed { "The baseline file was deleted" } else { "The baseline file was rewritten" }.into(),
                p.modified.fg,
                format!("Someone changed {BASELINE_FILENAME} while phosphor was guarding. Checks keep using the copy phosphor opened earlier, which is still trustworthy. Restore the file from that copy, then find out who changed it."),
            ),
            (_, None) => (
                SealState::Empty,
                "No baseline yet".into(),
                p.ink,
                "Anchor a baseline to record a fingerprint of every file in this folder as it is now. Enter a signing key first if you want it signed, so nobody can rewrite it without the key.".into(),
            ),
            (_, Some(reference)) => {
                let total = reference.entries.len();
                let Some(check) = &self.last_check else {
                    return (
                        SealState::Pending,
                        format!("Baseline of {}", files(total)),
                        p.ink,
                        format!("The baseline is {sig}. Verify to compare the folder with it, or start guarding to check on every change."),
                    );
                };
                let when = format!("Last checked {}.", ago(check.at));
                let changes = self.change_count();
                let unreadable = self.findings.len() - changes;
                if changes > 0 {
                    (
                        SealState::Broken(changes),
                        format!("{} {} changed since the baseline", count(changes), plural(changes, "file", "files")),
                        p.modified.fg,
                        format!("The baseline holds {} and is {sig}. {when}", files(total)),
                    )
                } else if unreadable > 0 {
                    (
                        SealState::Partial,
                        format!("{} couldn't be checked", files(unreadable)),
                        p.added.fg,
                        format!("Every file phosphor could read matches the baseline. The rest are listed below with the reason. {when}"),
                    )
                } else {
                    let title = match check.files {
                        0 => "The folder is still empty".to_string(),
                        1 => "1 file matches the baseline".to_string(),
                        n => format!("All {} match the baseline", files(n)),
                    };
                    (SealState::Intact, title, p.ok.fg, format!("The baseline is {sig}. {when}"))
                }
            }
        }
    }

    fn verdict(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &'static Palette) {
        let (seal, title, title_color, body) = self.verdict_text(p);
        let seal_size = if ui.available_width() >= 560.0 { 132.0 } else { 92.0 };
        ui.horizontal_top(|ui| {
            widgets::seal(ui, seal_size, seal, p);
            ui.add_space(16.0);
            ui.vertical(|ui| {
                // Con el panel de exclusiones abierto queda menos de 680 px.
                ui.set_max_width(ui.available_width().min(680.0));
                ui.add_space(4.0);
                ui.label(RichText::new(title).font(theme::bold(26.0)).color(title_color));
                ui.add_space(2.0);
                ui.label(RichText::new(body).size(14.5).color(p.ink_soft));
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(10.0, 10.0);
                    self.actions(ui, ctx, p);
                });
                if self.alert == Some(Alert::Unsigned) {
                    ui.add_space(6.0);
                    notice(
                        ui,
                        p.added,
                        "This baseline isn't signed, so anyone who can write to the folder could have rewritten it. If you trust the folder as it is now, accept it as the new baseline to sign it with your key.",
                    );
                }
            });
        });
    }

    fn actions(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &'static Palette) {
        let idle = self.task.is_none();
        match (&self.alert, self.reference.is_some()) {
            (Some(Alert::KeyRequired), _) => {
                if widgets::button(ui, "Enter the key", Variant::Primary, p).clicked() {
                    self.focus_key = true;
                }
            }
            (Some(Alert::Tampered), _) => {
                if widgets::button(ui, "Try the key again", Variant::Primary, p).clicked() {
                    self.focus_key = true;
                }
                let fresh = enabled(ui, idle, |ui| widgets::button(ui, "Anchor a fresh baseline…", Variant::Danger, p));
                if fresh.clicked() {
                    self.open_confirm(Confirm::Fresh, &fresh);
                }
            }
            (Some(Alert::Corrupt(_)), _) => {
                let fresh = enabled(ui, idle, |ui| widgets::button(ui, "Anchor a fresh baseline…", Variant::Danger, p));
                if fresh.clicked() {
                    self.open_confirm(Confirm::Fresh, &fresh);
                }
            }
            (_, false) => {
                if enabled(ui, idle, |ui| widgets::button(ui, "Anchor baseline", Variant::Primary, p)).clicked() {
                    self.start_anchor(ctx, AnchorWhy::First);
                }
            }
            (alert, true) => {
                let store_changed = matches!(alert, Some(Alert::StoreChanged { .. }));
                // Sin acceso a la carpeta no hay dónde restaurarlo.
                if store_changed && self.check_error.is_none() && widgets::button(ui, "Restore the baseline file", Variant::Primary, p).clicked() {
                    self.restore_store();
                }
                let verify_style = if store_changed { Variant::Secondary } else { Variant::Primary };
                if enabled(ui, idle, |ui| widgets::button(ui, "Verify now", verify_style, p).on_hover_text("Compare the folder with its baseline (F5)")).clicked() {
                    self.start_check(ctx, CheckWhy::Manual);
                }
                let guard = if self.watcher.is_some() { "Stop guarding" } else { "Start guarding" };
                if widgets::button(ui, guard, Variant::Secondary, p)
                    .on_hover_text("Check the folder automatically every time a file changes")
                    .clicked()
                {
                    self.toggle_guard(ctx);
                }
                let accept = if self.alert == Some(Alert::Unsigned) && !self.key.is_empty() {
                    "Accept and sign…"
                } else {
                    "Accept as new baseline…"
                };
                let accept = enabled(ui, idle, |ui| widgets::button(ui, accept, Variant::Secondary, p));
                if accept.clicked() {
                    self.open_confirm(Confirm::Accept, &accept);
                }
                if !self.findings.is_empty() {
                    self.export_menu(ui, p);
                }
            }
        }
    }

    fn export_menu(&mut self, ui: &mut Ui, p: &'static Palette) {
        let button = widgets::button(ui, "Export report…", Variant::Secondary, p);
        let popup_id = egui::Popup::default_response_id(&button);
        let keyboard_flag = popup_id.with("keyboard");
        // Abierto con Enter o Espacio: el foco entra en el menú y, al cerrarse,
        // vuelve al botón.
        let by_keyboard = button.clicked()
            && !button.clicked_by(egui::PointerButton::Primary)
            && !egui::Popup::is_id_open(ui.ctx(), popup_id);
        if !egui::Popup::is_id_open(ui.ctx(), popup_id) && ui.data_mut(|d| d.remove_temp::<bool>(keyboard_flag)).is_some() {
            button.request_focus();
        }
        let mut choice = None;
        // Se abre y se cierra con cada clic en el botón; un clic fuera o Escape
        // también lo cierran.
        egui::Popup::from_toggle_button_response(&button)
            .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
            .layout(Layout::top_down_justified(Align::Min))
            .show(|ui| {
                ui.set_min_width(260.0);
                let json = widgets::menu_item(ui, "JSON, structured", p);
                if by_keyboard {
                    json.request_focus();
                    ui.data_mut(|d| d.insert_temp(keyboard_flag, true));
                }
                if json.clicked() {
                    choice = Some(false);
                }
                if widgets::menu_item(ui, "CEF, one line per change (ArcSight)", p).clicked() {
                    choice = Some(true);
                }
                if choice.is_some() {
                    ui.close();
                }
            });
        if let Some(cef) = choice {
            self.export(cef);
        }
    }

    fn changes(&mut self, ui: &mut Ui, p: &'static Palette, root: &Path) {
        let frame = Frame::NONE
            .fill(p.sheet)
            .stroke(Stroke::new(1.0_f32, p.rule))
            .corner_radius(theme::RADIUS_CARD);
        frame.show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(ui.available_height());
            Frame::NONE.inner_margin(Margin::symmetric(20, 12)).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = vec2(6.0, 8.0);
                    ui.label(RichText::new("Changes").font(theme::bold(17.0)).color(p.ink));
                    ui.add_space(10.0);
                    let total = self.findings.len();
                    if widgets::chip(ui, &format!("All {}", count(total)), self.filter.is_none(), None, p).clicked() {
                        self.filter = None;
                    }
                    for kind in Kind::ALL {
                        let n = self.findings.iter().filter(|f| f.kind() == kind).count();
                        if kind == Kind::Unreadable && n == 0 {
                            continue;
                        }
                        let label = format!("{} {}", kind.label(), count(n));
                        if widgets::chip(ui, &label, self.filter == Some(kind), Some(widgets::tone(p, kind)), p).clicked() {
                            self.filter = Some(kind);
                        }
                    }
                    if total > 0 {
                        ui.add_space(12.0);
                        let label = ui.label(RichText::new("Filter").color(p.ink_soft)).id;
                        ui.add(
                            TextEdit::singleline(&mut self.path_filter)
                                .hint_text("Part of a path")
                                // 180 px de texto más el margen (2 × 8 px).
                                .desired_width(196.0)
                                .margin(Margin::symmetric(8, 7)),
                        )
                        .labelled_by(label);
                    }
                });
            });
            let (line, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
            ui.painter().hline(line.x_range(), line.center().y, Stroke::new(1.0_f32, p.rule));

            if !self.checked() {
                let busy = self.task.is_some();
                return empty_state(
                    ui,
                    p,
                    if busy { "Checking the folder…" } else { "Not checked yet" },
                    if busy {
                        "Phosphor is hashing every file. Large folders take a moment, and the window stays usable meanwhile."
                    } else {
                        "Verify to compare the folder with its baseline (F5), or start guarding to check automatically on every change."
                    },
                );
            }
            if self.findings.is_empty() {
                return empty_state(
                    ui,
                    p,
                    "Nothing has changed",
                    if self.watcher.is_some() {
                        "Phosphor checks the folder again the moment a file is created, edited or removed. Changes appear here, with the old and new fingerprint of every edited file."
                    } else {
                        "Verify again any time, or start guarding to check automatically on every change."
                    },
                );
            }

            let needle = self.path_filter.trim().to_lowercase();
            let rows: Vec<&Finding> = self
                .findings
                .iter()
                .filter(|f| self.filter.is_none_or(|k| f.kind() == k))
                .filter(|f| needle.is_empty() || f.path().to_string_lossy().to_lowercase().contains(&needle))
                .collect();
            if rows.is_empty() {
                return empty_state(ui, p, "No changes match this filter", "Clear the filter, or pick another kind of change.");
            }

            let detail = ui.available_width() >= 720.0;
            // La lista se queda dentro del borde y por encima de la curva de las
            // esquinas: el difuminado con el que egui avisa de que hay más filas
            // es un rectángulo opaco, y los taparía.
            let inside = Margin { left: 1, right: 1, top: 0, bottom: 8 };
            Frame::NONE.inner_margin(inside).show(ui, |ui| {
                column_heads(ui, p, detail);
                egui::ScrollArea::vertical()
                    .auto_shrink(false)
                    .show_rows(ui, ROW_HEIGHT, rows.len(), |ui, range| {
                        for index in range {
                            finding_row(ui, p, root, rows[index], index, detail);
                        }
                    });
            });
        });
    }

    fn confirm_dialog(&mut self, ctx: &egui::Context, p: &'static Palette) {
        let Some(kind) = self.confirm else { return };
        // El velo va en la capa de fondo, la de los paneles: se pinta después
        // de ellos, así que los cubre, y la ventana (capa `Middle`) queda encima.
        ctx.layer_painter(egui::LayerId::background())
            .rect_filled(ctx.viewport_rect(), 0.0, Color32::from_black_alpha(120));

        let changes = self.change_count();
        let (title, body, action) = match kind {
            Confirm::Accept => (
                "Accept the current state?",
                if changes > 0 {
                    format!(
                        "Phosphor will trust every file in this folder exactly as it is now, including the {} {} listed. Do this only once you know they're legitimate.",
                        count(changes),
                        plural(changes, "change", "changes")
                    )
                } else {
                    "Phosphor will trust every file in this folder exactly as it is now. Do this only once you know the folder is clean.".to_string()
                },
                "Accept as new baseline",
            ),
            Confirm::Fresh => (
                "Replace the baseline?",
                "The current baseline file will be replaced. Phosphor will trust every file in this folder exactly as it is now, including anything an attacker may have changed. Do this only once you know the folder is clean.".to_string(),
                "Replace the baseline",
            ),
        };
        let key_note = if self.key.is_empty() {
            "The new baseline won't be signed, because no signing key is entered."
        } else {
            "The new baseline will be signed with the key you entered."
        };

        let mut decision = None;
        egui::Window::new(RichText::new(title).font(theme::bold(18.0)).color(p.ink))
            .id(Id::unique("confirm"))
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .frame(Frame::window(&ctx.global_style()).inner_margin(Margin::same(22)))
            .show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.label(RichText::new(body).color(p.ink));
                ui.add_space(2.0);
                ui.label(RichText::new(key_note).color(p.ink_soft));
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if widgets::button(ui, action, Variant::DangerFilled, p).clicked() {
                        decision = Some(true);
                    }
                    let cancel = widgets::button(ui, "Cancel", Variant::Secondary, p);
                    // El foco empieza en la opción segura.
                    if ui.memory(|m| m.focused().is_none()) {
                        cancel.request_focus();
                    }
                    if cancel.clicked() {
                        decision = Some(false);
                    }
                });
            });

        match decision {
            Some(true) => {
                self.close_confirm();
                let why = if kind == Confirm::Accept { AnchorWhy::Accept } else { AnchorWhy::Fresh };
                self.start_anchor(ctx, why);
            }
            Some(false) => self.close_confirm(),
            None => {}
        }
    }
}

/// Ancho máximo del contenido: en ventanas anchas las líneas no se estiran.
const CONTENT_WIDTH: f32 = 1180.0;

/// Columna de ancho máximo `max`, centrada en el espacio disponible.
fn centered<R>(ui: &mut Ui, max: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    let width = ui.available_width().min(max);
    let side = ((ui.available_width() - width) / 2.0).max(0.0);
    // Con un rectángulo y no con el margen de un Frame: los márgenes de egui
    // son i8 y en una ventana ancha el hueco lateral pasa de 127 px.
    let mut column = ui.available_rect_before_wrap();
    column.min.x += side;
    column.max.x = column.min.x + width;
    ui.scope_builder(UiBuilder::new().max_rect(column), |ui| {
        ui.set_width(width);
        add(ui)
    })
    .inner
}

/// Aviso en línea con el tinte de un tono: texto, nunca solo color.
fn notice(ui: &mut Ui, tone: theme::Tone, text: &str) {
    Frame::NONE
        .fill(tone.tint)
        .stroke(Stroke::new(1.0_f32, tone.edge))
        .corner_radius(theme::RADIUS_CONTROL)
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(tone.fg));
        });
}

/// Un control deshabilitado cuando `on` es falso.
fn enabled(ui: &mut Ui, on: bool, add: impl FnOnce(&mut Ui) -> egui::Response) -> egui::Response {
    ui.add_enabled_ui(on, add).inner
}

fn empty_state(ui: &mut Ui, p: &Palette, title: &str, text: &str) {
    Frame::NONE.inner_margin(Margin::symmetric(32, 28)).show(ui, |ui| {
        ui.set_max_width(620.0);
        ui.label(RichText::new(title).font(theme::bold(17.0)).color(p.ink));
        ui.label(RichText::new(text).color(p.ink_soft));
    });
}


const PILL_X: f32 = 20.0;
const PATH_X: f32 = 150.0;
const DETAIL_WIDTH: f32 = 280.0;

fn column_heads(ui: &mut Ui, p: &Palette, detail: bool) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 30.0), Sense::hover());
    let painter = ui.painter();
    let y = rect.center().y;
    let font = theme::bold(12.0);
    painter.text(pos2(rect.left() + PILL_X, y), Align2::LEFT_CENTER, "Kind", font.clone(), p.ink_soft);
    painter.text(pos2(rect.left() + PATH_X, y), Align2::LEFT_CENTER, "Path", font.clone(), p.ink_soft);
    if detail {
        painter.text(pos2(rect.right() - DETAIL_WIDTH, y), Align2::LEFT_CENTER, "Detail", font, p.ink_soft);
    }
    painter.hline(rect.x_range(), rect.bottom(), Stroke::new(1.0_f32, p.rule));
}

fn detail_text(finding: &Finding) -> String {
    match finding {
        Finding::Modified { expected, actual, .. } => format!("was {}  now {}", brief(expected), brief(actual)),
        Finding::Added { .. } => "Not in the baseline".into(),
        Finding::Deleted { .. } => "Missing from disk".into(),
        Finding::Unreadable { reason, .. } => reason.clone(),
    }
}

fn finding_row(ui: &mut Ui, p: &Palette, root: &Path, finding: &Finding, index: usize, detail: bool) {
    let kind = finding.kind();
    let path = finding.path().display().to_string();
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), ROW_HEIGHT), Sense::click());
    // Para lectores de pantalla: clase, ruta y detalle, que con el ratón se
    // leen en la fila y en el tooltip.
    response.widget_info(|| WidgetInfo::labeled(Role::Button, true, format!("{}: {path}. {}", kind.label(), detail_text(finding))));

    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let fill = if response.hovered() || response.has_focus() {
            theme::mix(p.sheet, p.ink, 0.06)
        } else if index % 2 == 1 {
            theme::mix(p.sheet, p.paper, 0.55)
        } else {
            p.sheet
        };
        painter.rect_filled(rect, 0.0, fill);
        if response.has_focus() {
            painter.rect_stroke(rect.shrink(2.0), 6, Stroke::new(2.0_f32, p.focus), StrokeKind::Middle);
        }

        // Etiqueta: tinte + icono + palabra.
        let tone = widgets::tone(p, kind);
        let word = painter.layout_no_wrap(kind.label().to_string(), theme::bold(13.0), tone.fg);
        let pill = egui::Rect::from_min_size(
            pos2(rect.left() + PILL_X, rect.center().y - 12.0),
            vec2(word.size().x + 34.0, 24.0),
        );
        painter.rect_filled(pill, 12.0, tone.tint);
        widgets::kind_icon(painter, pos2(pill.left() + 14.0, pill.center().y), 10.0, kind, tone.fg);
        painter.galley(pos2(pill.left() + 25.0, pill.center().y - word.size().y / 2.0), word, tone.fg);

        let detail_left = rect.right() - DETAIL_WIDTH;
        let path_right = if detail { detail_left - 16.0 } else { rect.right() - 20.0 };
        let path_galley = truncated(ui, path.clone(), theme::mono(13.0), p.ink, path_right - (rect.left() + PATH_X));
        painter.galley(pos2(rect.left() + PATH_X, rect.center().y - path_galley.size().y / 2.0), path_galley, p.ink);

        if detail {
            let font = if kind == Kind::Modified { theme::mono(12.0) } else { theme::body(13.0) };
            let galley = truncated(ui, detail_text(finding), font, p.ink_soft, DETAIL_WIDTH - 20.0);
            painter.galley(pos2(detail_left, rect.center().y - galley.size().y / 2.0), galley, p.ink_soft);
        }
    }

    let response = response.on_hover_ui(|ui| {
        ui.set_max_width(520.0);
        ui.label(RichText::new(&path).font(theme::mono(13.0)));
        match finding {
            Finding::Modified { expected, actual, .. } => {
                ui.label(RichText::new(format!("Baseline  {expected}")).font(theme::mono(11.5)));
                ui.label(RichText::new(format!("Now       {actual}")).font(theme::mono(11.5)));
            }
            other => {
                ui.label(detail_text(other));
            }
        }
        ui.label(RichText::new("Right-click, or press Enter, to copy").size(12.0));
    });

    // El menú de copiar también se abre con el teclado (Enter, Espacio,
    // Shift+F10 o la tecla de menú). Abierto así se ancla bajo la fila, el
    // foco entra en él y, al cerrarse, vuelve a la fila.
    let menu_id = egui::Popup::default_response_id(&response);
    let keyboard_flag = menu_id.with("keyboard");
    let by_keyboard = (response.clicked() && !response.clicked_by(egui::PointerButton::Primary))
        || (response.has_focus() && ui.input(|i| i.key_pressed(Key::Menu) || (i.modifiers.shift && i.key_pressed(Key::F10))));
    if !egui::Popup::is_id_open(ui.ctx(), menu_id) && ui.data_mut(|d| d.remove_temp::<bool>(keyboard_flag)).is_some() {
        response.request_focus();
    }
    let open = if response.secondary_clicked() || by_keyboard {
        Some(egui::SetOpenCommand::Bool(true))
    } else if response.clicked() {
        Some(egui::SetOpenCommand::Bool(false))
    } else {
        None
    };
    let mut menu = egui::Popup::menu(&response).open_memory(open);
    // Con el ratón se abre junto al puntero, como cualquier menú contextual.
    if response.secondary_clicked() || egui::Popup::position_of_id(ui.ctx(), menu_id).is_some() {
        menu = menu.at_pointer_fixed();
    }
    menu.show(|ui| {
        let copy_path = widgets::menu_item(ui, "Copy path", p);
        if by_keyboard {
            copy_path.request_focus();
            ui.data_mut(|d| d.insert_temp(keyboard_flag, true));
        }
        if copy_path.clicked() {
            ui.ctx().copy_text(path.clone());
            ui.close();
        }
        if widgets::menu_item(ui, "Copy full path", p).clicked() {
            ui.ctx().copy_text(root.join(finding.path()).display().to_string());
            ui.close();
        }
        let (expected, actual) = match finding {
            Finding::Modified { expected, actual, .. } => (Some(expected), Some(actual)),
            Finding::Added { actual, .. } => (None, Some(actual)),
            Finding::Deleted { expected, .. } => (Some(expected), None),
            Finding::Unreadable { .. } => (None, None),
        };
        for (label, digest) in [("Copy baseline fingerprint", expected), ("Copy current fingerprint", actual)] {
            if let Some(digest) = digest {
                if widgets::menu_item(ui, label, p).clicked() {
                    ui.ctx().copy_text(digest.clone());
                    ui.close();
                }
            }
        }
    });
}

/// Texto de una línea recortado con «…» al ancho dado.
fn truncated(ui: &Ui, text: String, font: egui::FontId, color: Color32, width: f32) -> std::sync::Arc<egui::Galley> {
    let mut job = LayoutJob::simple_singleline(text, font, color);
    job.wrap = TextWrapping::truncate_at_width(width.max(10.0));
    ui.painter().layout_job(job)
}

impl eframe::App for PhosphorApp {
    /// Todo lo que no dibuja: eframe lo llama antes de cada `ui`, y también con
    /// la ventana oculta o minimizada, así que la vigilancia sigue verificando
    /// y avisando aunque no se vea la ventana.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_background(ctx);
        let now = Instant::now();
        if let Some(wait) = self.pending.wait(now) {
            ctx.request_repaint_after(wait);
        }
        if let (Some(_), Some(at)) = (&self.watcher, self.recheck_at) {
            ctx.request_repaint_after(at.saturating_duration_since(now));
        }
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let p = theme::palette(&ctx);
        self.shortcuts(&ctx);

        let modal = self.confirm.is_some();
        self.header(ui, &ctx, p, modal);
        self.status_bar(ui, p);
        if self.show_exclusions {
            self.exclusions_panel(ui, p, modal);
        }
        let frame = Frame::NONE.fill(p.paper).inner_margin(Margin::symmetric(28, 20));
        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            if modal {
                ui.disable();
            }
            centered(ui, CONTENT_WIDTH, |ui| match self.root.clone() {
                None => self.welcome(ui, p),
                Some(root) => self.workspace(ui, &ctx, p, &root),
            });
        });
        if modal {
            self.confirm_dialog(&ctx, p);
        }
        // Al cerrar un diálogo o un panel, el foco vuelve al botón que lo abrió.
        if let Some(id) = self.return_focus.take() {
            ctx.memory_mut(|m| m.request_focus(id));
        }

        if self.last_check.is_some() {
            // Para que "Last checked 12 s ago" avance.
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::baseline::tests::temp_dir;
    use std::fs;

    /// Bombea el trabajo en segundo plano, como haría eframe en cada frame,
    /// hasta que se cumpla `until` o pase `max`.
    fn pump(app: &mut PhosphorApp, ctx: &egui::Context, max: Duration, until: impl Fn(&PhosphorApp) -> bool) -> bool {
        let start = Instant::now();
        while start.elapsed() < max {
            app.poll_background(ctx);
            if until(app) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    const LONG: Duration = Duration::from_secs(20);

    /// Una carpeta con dos archivos, ya anclada y abierta.
    fn anchored(name: &str) -> (PhosphorApp, egui::Context, PathBuf) {
        let dir = temp_dir(name);
        fs::write(dir.join("a.txt"), b"aaa").unwrap();
        fs::write(dir.join("b.txt"), b"bbb").unwrap();
        let ctx = egui::Context::default();
        let mut app = PhosphorApp::default();
        app.open_folder(dir.clone());
        app.start_anchor(&ctx, AnchorWhy::First);
        assert!(pump(&mut app, &ctx, LONG, |a| a.task.is_none()));
        assert_eq!(app.reference.as_ref().unwrap().entries.len(), 2);
        (app, ctx, dir)
    }

    fn check(app: &mut PhosphorApp, ctx: &egui::Context) {
        app.start_check(ctx, CheckWhy::Manual);
        assert!(pump(app, ctx, LONG, |a| a.task.is_none()));
    }

    #[test]
    fn constant_writes_do_not_postpone_the_check_forever() {
        let (mut app, ctx, dir) = anchored("starvation");
        app.toggle_guard(&ctx);
        assert!(pump(&mut app, &ctx, LONG, |a| a.task.is_none()));
        assert!(app.findings.is_empty());

        // Alguien escribe cada 50 ms, sin dejar nunca una pausa.
        let noisy = dir.join("a.txt");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        let writer = std::thread::spawn(move || {
            let mut n = 0u32;
            while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = fs::write(&noisy, n.to_string());
                n += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let seen = pump(&mut app, &ctx, Duration::from_secs(6), |a| !a.findings.is_empty());
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap();
        assert!(seen, "the change was never checked while writes kept coming");
    }

    fn seal(app: &PhosphorApp) -> SealState {
        app.verdict_text(&theme::LIGHT).0
    }

    #[test]
    fn a_vanished_folder_never_keeps_a_clean_verdict() {
        let (mut app, ctx, dir) = anchored("vanished");
        check(&mut app, &ctx);
        assert_eq!(seal(&app), SealState::Intact);

        let away = dir.with_extension("away");
        let _ = fs::remove_dir_all(&away);
        fs::rename(&dir, &away).unwrap();
        check(&mut app, &ctx);
        assert_eq!(seal(&app), SealState::Unreachable);
        // Que no se llegue a la carpeta no es que alguien borrara el baseline.
        assert_eq!(app.alert, None);
        assert!(!app.checked());

        fs::rename(&away, &dir).unwrap();
        app.start_check(&ctx, CheckWhy::Watch);
        assert!(pump(&mut app, &ctx, LONG, |a| a.task.is_none()));
        assert_eq!(seal(&app), SealState::Intact);
        assert!(app.status.text.contains("Everything matches"), "the error stayed on screen: {}", app.status.text);
    }

    #[test]
    fn guarding_checks_now_and_then_even_without_events() {
        let (mut app, ctx, dir) = anchored("recheck");
        app.toggle_guard(&ctx);
        assert!(pump(&mut app, &ctx, LONG, |a| a.task.is_none()));
        assert!(app.recheck_at.is_some_and(|at| at > Instant::now() + RECHECK / 2));

        // Un watcher sordo: mira otra carpeta y no se entera de nada.
        let elsewhere = temp_dir("recheck_elsewhere");
        app.watcher = Some(FsWatcher::start(&elsewhere, IgnoreSet::default(), || {}).unwrap());
        fs::write(dir.join("a.txt"), b"changed").unwrap();
        app.poll_background(&ctx);
        assert!(app.task.is_none(), "nothing announced the change");

        app.recheck_at = Some(Instant::now());
        assert!(pump(&mut app, &ctx, LONG, |a| a.change_count() == 1));

        // Y el repaso ha cambiado el watcher sordo por uno que sí oye.
        fs::write(dir.join("b.txt"), b"changed").unwrap();
        assert!(pump(&mut app, &ctx, LONG, |a| a.change_count() == 2));
    }

    #[test]
    fn relative_folders_become_absolute() {
        let mut app = PhosphorApp::default();
        app.open_folder(PathBuf::from("."));
        assert!(app.root.as_ref().unwrap().is_absolute());
        assert_ne!(app.folder_name(), "the protected folder");
    }

    #[test]
    fn a_link_shows_its_target_instead_of_a_cut_hash() {
        assert_eq!(brief("0123456789abcdef"), "01234567…");
        assert_eq!(brief("symlink:../evil.sh"), "link to ../evil.sh");
    }

    #[test]
    fn accepting_during_a_check_is_not_ignored() {
        let (mut app, ctx, dir) = anchored("accept_busy");
        fs::write(dir.join("a.txt"), b"changed").unwrap();
        check(&mut app, &ctx);
        assert_eq!(app.change_count(), 1);

        app.start_check(&ctx, CheckWhy::Watch);
        app.start_anchor(&ctx, AnchorWhy::Accept);
        assert!(pump(&mut app, &ctx, LONG, |a| a.task.is_none()));
        assert!(app.findings.is_empty(), "the accepted baseline was never anchored");
    }

    #[test]
    fn accepting_does_not_trust_changes_nobody_saw() {
        let (mut app, ctx, dir) = anchored("accept_unseen");
        fs::write(dir.join("a.txt"), b"legitimate").unwrap();
        check(&mut app, &ctx);

        // Entre la revisión y el "Accept", alguien cuela otro cambio.
        fs::write(dir.join("b.txt"), b"evil").unwrap();
        app.start_anchor(&ctx, AnchorWhy::Accept);
        assert!(pump(&mut app, &ctx, LONG, |a| a.task.is_none()));
        assert_eq!(app.change_count(), 2, "b.txt was trusted without ever being listed");
        assert!(app.status.text.contains("nothing was accepted"));

        // Ahora sí lo ha visto: aceptar de nuevo funciona.
        app.start_anchor(&ctx, AnchorWhy::Accept);
        assert!(pump(&mut app, &ctx, LONG, |a| a.task.is_none()));
        assert_eq!(app.change_count(), 0);
        check(&mut app, &ctx);
        assert_eq!(seal(&app), SealState::Intact);
    }
}
