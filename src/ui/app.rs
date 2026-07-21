use crate::core::baseline::Baseline;
use crate::core::ignore::IgnoreSet;
use crate::core::integrity::{diff, Finding};
use crate::core::signing::{sign, verify, SignedBaseline};
use crate::core::watcher::FsWatcher;
use crate::core::{report, BASELINE_FILENAME};
use crate::ui::theme;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Resultado de intentar cargar un baseline persistido.
enum BaselineLoad {
    Loaded(Baseline),
    Tampered,
    KeyRequired,
    Absent,
}

pub struct HashguardApp {
    tamper_alert: bool,
    root: Option<PathBuf>,
    path_input: String,
    reference: Option<Baseline>,
    findings: Vec<Finding>,
    verified_once: bool,
    status: String,
    ignore: IgnoreSet,
    ignore_text: String,
    show_ignore: bool,
    key: String,
    watcher: Option<FsWatcher>,
    watching: bool,
    last_event: Option<Instant>,
}

impl Default for HashguardApp {
    fn default() -> Self {
        let ignore = IgnoreSet::default();
        Self {
            tamper_alert: false,
            root: None,
            path_input: String::new(),
            reference: None,
            findings: Vec::new(),
            verified_once: false,
            status: "enter a folder path and press ↵".into(),
            ignore_text: ignore.to_text(),
            ignore,
            show_ignore: false,
            key: String::new(),
            watcher: None,
            watching: false,
            last_event: None,
        }
    }
}

impl HashguardApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply(&cc.egui_ctx);
        Self::default()
    }

    fn set_root(&mut self, dir: PathBuf) {
            let store = dir.join(BASELINE_FILENAME);
            self.tamper_alert = false;
            (self.reference, self.status) = match self.load_signed(&store) {
                BaselineLoad::Loaded(reference) => {
                    let status = format!("baseline loaded · {} files", reference.entries.len());
                    (Some(reference), status)
                }
                BaselineLoad::Tampered => {
                    self.tamper_alert = true;
                    (None, "⚠ SIGNATURE INVALID — baseline was tampered with (or wrong key)".into())
                }
                BaselineLoad::KeyRequired => {
                    (None, "signed baseline found — enter the HMAC key and re-select".into())
                }
                BaselineLoad::Absent => (None, "no baseline yet — anchor one".into()),
            };
            self.root = Some(dir);
            self.findings.clear();
            self.verified_once = false;
            self.stop_watching();
        }

fn load_signed(&self, store: &Path) -> BaselineLoad {
        let Ok(text) = std::fs::read_to_string(store) else {
            return BaselineLoad::Absent;
        };
        // ¿Es un baseline firmado? Intentamos el envoltorio primero.
        if let Ok(signed) = serde_json::from_str::<SignedBaseline>(&text) {
            if self.key.is_empty() {
                return BaselineLoad::KeyRequired;
            }
            if !verify(&signed.payload, self.key.as_bytes(), &signed.hmac) {
                return BaselineLoad::Tampered;
            }
            return match serde_json::from_str(&signed.payload) {
                Ok(baseline) => BaselineLoad::Loaded(baseline),
                Err(_) => BaselineLoad::Tampered,
            };
        }
        // Baseline plano (sin firma)
        match Baseline::load(store) {
            Ok(baseline) => BaselineLoad::Loaded(baseline),
            Err(_) => BaselineLoad::Absent,
        }
    }

    fn anchor_baseline(&mut self, root: &Path) {
        match Baseline::scan(root, &self.ignore) {
            Ok(baseline) => {
                let store = root.join(BASELINE_FILENAME);
                let result = if self.key.is_empty() {
                    baseline.save(&store)
                } else {
                    self.save_signed(&baseline, &store)
                };
                self.status = match result {
                    Ok(()) => {
                        let tag = if self.key.is_empty() { "" } else { " (signed)" };
                        format!("baseline anchored{tag} · {} files", baseline.entries.len())
                    }
                    Err(error) => format!("scanned, but persist failed: {error}"),
                };
                self.reference = Some(baseline);
                self.findings.clear();
                self.verified_once = false;
            }
            Err(error) => self.status = format!("scan failed: {error}"),
        }
    }

    fn save_signed(&self, baseline: &Baseline, store: &Path) -> std::io::Result<()> {
        let payload = serde_json::to_string(baseline)?;
        let hmac = sign(&payload, self.key.as_bytes());
        let signed = SignedBaseline { payload, hmac };
        std::fs::write(store, serde_json::to_string_pretty(&signed)?)
    }

    fn verify(&mut self, root: &Path) {
        let Some(reference) = &self.reference else { return };
        match Baseline::scan(root, &self.ignore) {
            Ok(current) => {
                self.findings = diff(reference, &current);
                self.verified_once = true;
                self.status = format!("verified · {} files scanned", current.entries.len());
            }
            Err(error) => self.status = format!("scan failed: {error}"),
        }
    }

    fn rebaseline(&mut self, root: &Path) {
        self.anchor_baseline(root);
        self.status = "re-baselined · current state is now trusted".into();
    }

    fn notify_desktop(&self, count: usize) {
        let _ = notify_rust::Notification::new()
            .summary("phosphor — integrity alert")
            .body(&format!("{count} change(s) detected in guarded folder"))
            .show();
    }

    fn toggle_watch(&mut self, root: &Path) {
        if self.watching {
            self.stop_watching();
            self.status = "watching stopped".into();
        } else {
            match FsWatcher::start(root) {
                Ok(w) => {
                    self.watcher = Some(w);
                    self.watching = true;
                    self.status = "watching for changes…".into();
                }
                Err(error) => self.status = format!("could not watch: {error}"),
            }
        }
    }

    fn stop_watching(&mut self) {
        self.watcher = None;
        self.watching = false;
    }

    fn export(&self, root: &Path, cef: bool) {
        let (content, ext) = if cef {
            (report::to_cef(&self.findings), "cef")
        } else {
            (report::to_json(root, &self.findings), "json")
        };
        let out = root.join(format!("phosphor-report.{ext}"));
        let _ = std::fs::write(out, content);
    }

    fn counts(&self) -> (usize, usize, usize) {
        let mut m = 0;
        let mut a = 0;
        let mut d = 0;
        for f in &self.findings {
            match f {
                Finding::Modified { .. } => m += 1,
                Finding::Added { .. } => a += 1,
                Finding::Deleted { .. } => d += 1,
            }
        }
        (m, a, d)
    }
}

impl eframe::App for HashguardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.watching {
            if let (Some(w), Some(root)) = (&self.watcher, self.root.clone()) {
                if w.changed() {
                    self.last_event = Some(Instant::now());
                    self.verify(&root);
                    let (m, a, d) = self.counts();
                    let total = m + a + d;
                    if total > 0 {
                        self.notify_desktop(total);
                    }
                    self.status = "change detected — re-verified".into();
                }
            }
            ctx.request_repaint_after(Duration::from_millis(400));
        }

        // ── Header ──
        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            if self.tamper_alert {
                egui::Frame::none()
                    .fill(theme::MODIFIED.gamma_multiply(0.15))
                    .stroke(egui::Stroke::new(1.5_f32, theme::MODIFIED))
                    .rounding(4.0)
                    .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new("⚠ BASELINE SIGNATURE INVALID")
                                .color(theme::MODIFIED)
                                .size(18.0)
                                .strong(),
                        );
                        ui.label(
                            egui::RichText::new("The baseline file was modified outside phosphor, or the key is wrong. Re-anchor to trust the current state — or investigate first.")
                                .color(theme::TEXT),
                        );
                    });
                ui.add_space(6.0);
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("◆ PHOSPHOR").color(theme::ACCENT).size(22.0).strong());
                ui.label(egui::RichText::new("── file integrity monitor").color(theme::MUTED));
            });
            ui.add_space(4.0);
            // Barra de ruta manual — funciona sin diálogos nativos (WSL-safe)
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("$ guard").color(theme::MUTED));
                let response = ui.add(
                    egui::TextEdit::singleline(&mut self.path_input)
                        .hint_text("/home/user/folder-to-guard")
                        .desired_width(f32::INFINITY),
                );
                if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    let dir = PathBuf::from(self.path_input.trim());
                    if dir.is_dir() {
                        self.set_root(dir);
                    } else {
                        self.status = "not a directory".into();
                    }
                }
            });
            ui.horizontal(|ui| {
                if ui.button("📁 browse…").clicked() {
                    if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                        self.path_input = dir.display().to_string();
                        self.set_root(dir);
                    }
                }
                ui.label(egui::RichText::new("(or type path above + Enter)").color(theme::MUTED).size(11.0));
                ui.separator();
                ui.label(egui::RichText::new("🔑").color(theme::MUTED));
                ui.add(
                    egui::TextEdit::singleline(&mut self.key)
                        .password(true)
                        .hint_text("HMAC key (optional)")
                        .desired_width(160.0),
                );
            });
            ui.add_space(6.0);
        });

        // ── Status bar ──
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(format!("> {}", self.status)).color(theme::MUTED));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.watching {
                        let fresh = self.last_event.map(|t| t.elapsed() < Duration::from_millis(800)).unwrap_or(false);
                        let dot = if fresh { theme::MODIFIED } else { theme::OK };
                        ui.label(egui::RichText::new("● GUARDING").color(dot).strong());
                    } else {
                        ui.label(egui::RichText::new("○ idle").color(theme::DELETED));
                    }
                });
            });
            ui.add_space(4.0);
        });

        // ── Central ──
        egui::CentralPanel::default().show(ctx, |ui| {
            let Some(root) = self.root.clone() else {
                ui.centered_and_justified(|ui| {
                    ui.label(egui::RichText::new("// enter a folder to begin").color(theme::MUTED).size(16.0));
                });
                return;
            };

            ui.add_space(8.0);
            egui::Frame::none()
                .fill(theme::PANEL)
                .rounding(4.0)
                .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                .stroke(egui::Stroke::new(1.0_f32, theme::BORDER))
                .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                if ui.button("⚓ anchor").clicked() {
                    self.anchor_baseline(&root);
                }
                if self.reference.is_some() {
                    if ui.button("🔍 verify").clicked() {
                        self.verify(&root);
                    }
                    if ui.button("♻ re-baseline").clicked() {
                        self.rebaseline(&root);
                    }
                    let wl = if self.watching { "⏸ stop" } else { "▶ watch" };
                    if ui.button(wl).clicked() {
                        self.toggle_watch(&root);
                    }
                    if !self.findings.is_empty() {
                        if ui.button("⤓ json").clicked() {
                            self.export(&root, false);
                            self.status = "exported phosphor-report.json".into();
                        }
                        if ui.button("⤓ cef").clicked() {
                            self.export(&root, true);
                            self.status = "exported phosphor-report.cef".into();
                        }
                    }
                }
                if ui.button("⚙ ignore").clicked() {
                    self.show_ignore = !self.show_ignore;
                }
                });
            });

            if self.show_ignore {
                ui.add_space(4.0);
                egui::Frame::none().fill(theme::WIDGET).rounding(2.0).inner_margin(8.0).show(ui, |ui| {
                    ui.label(egui::RichText::new("ignore patterns (one per line):").color(theme::MUTED).size(11.0));
                    if ui.add(egui::TextEdit::multiline(&mut self.ignore_text).desired_rows(3).desired_width(f32::INFINITY)).changed() {
                        self.ignore = IgnoreSet::from_text(&self.ignore_text);
                    }
                });
            }

            ui.add_space(4.0);
            let (m, a, d) = self.counts();
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new(format!("− {d}")).color(theme::DELETED));
                    ui.label(egui::RichText::new(format!("+ {a}")).color(theme::ADDED));
                    ui.label(egui::RichText::new(format!("✗ {m}")).color(theme::MODIFIED));
                });
            });

            ui.separator();

            if self.verified_once && self.findings.is_empty() {
                ui.centered_and_justified(|ui| {
                    ui.label(egui::RichText::new("✔ INTEGRITY OK").color(theme::OK).size(28.0).strong());
                });
                return;
            }

            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                for f in &self.findings {
                    let (tag, color, path) = match f {
                        Finding::Modified { path, .. } => ("✗ MODIFIED", theme::MODIFIED, path),
                        Finding::Added { path } => ("+ ADDED   ", theme::ADDED, path),
                        Finding::Deleted { path } => ("− DELETED ", theme::DELETED, path),
                    };
                    egui::Frame::none()
                        .fill(theme::WIDGET)
                        .stroke(egui::Stroke::new(1.0_f32, color.gamma_multiply(0.4)))
                        .rounding(2.0)
                        .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new(tag).color(color).strong());
                                ui.label(egui::RichText::new(path.display().to_string()).color(theme::TEXT));
                            });
                        });
                }
            });
        });
    }
}
