//! Piezas visuales propias: el sello guilloché, botones, chips y etiquetas
//! de hallazgo. Todo se pinta con vectores, sin depender de que la fuente
//! tenga tal o cual glifo.

use crate::core::integrity::Kind;
use crate::ui::theme::{self, Palette, Tone};
use egui::{pos2, vec2, Color32, CornerRadius, Pos2, Rect, Response, RichText, Role, Sense, Shape, Stroke, StrokeKind, Ui, WidgetInfo};
use std::f32::consts::TAU;

/// El estado que muestra el sello.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SealState {
    /// Sin baseline: el sello aún no existe.
    Empty,
    /// Baseline firmado a la espera de la clave.
    Locked,
    /// Baseline cargado, sin verificar todavía.
    Pending,
    /// Todo coincide.
    Intact,
    /// `n` cambios: el sello se abre.
    Broken(usize),
    /// Algunos archivos no se pudieron leer: no hay veredicto completo.
    Partial,
    /// El propio baseline no es de fiar: el sello se agrieta.
    Cracked,
    /// La carpeta entera no se puede leer: no hay veredicto ninguno.
    Unreachable,
}

impl SealState {
    fn describe(self) -> String {
        match self {
            SealState::Empty => "Seal not set: no baseline yet".into(),
            SealState::Locked => "Seal locked: signing key needed".into(),
            SealState::Pending => "Seal set: not checked yet".into(),
            SealState::Intact => "Seal intact".into(),
            SealState::Broken(1) => "Seal broken: 1 change".into(),
            SealState::Broken(n) => format!("Seal broken: {n} changes"),
            SealState::Partial => "Seal incomplete: some files could not be read".into(),
            SealState::Cracked => "Seal cracked: the baseline itself cannot be trusted".into(),
            SealState::Unreachable => "Seal unknown: the folder could not be checked".into(),
        }
    }
}

/// Coordenadas del diseño: el sello vive en una caja de 180 × 180.
const UNIT: f32 = 180.0;

/// Un anillo guilloché: un círculo cuyo radio ondula `n` veces. Varios anillos
/// desfasados forman la trenza típica de billetes y sellos. `gap` (en grados)
/// deja un hueco: así se "abre" el sello cuando hay cambios.
fn ring(center: Pos2, scale: f32, r0: f32, amp: f32, n: f32, phase: f32, gap: Option<(f32, f32)>) -> Vec<Vec<Pos2>> {
    const STEPS: usize = 360;
    let mut runs = vec![Vec::new()];
    for i in 0..=STEPS {
        let deg = i as f32 / STEPS as f32 * 360.0;
        if gap.is_some_and(|(from, to)| deg >= from && deg <= to) {
            if !runs.last().is_some_and(Vec::is_empty) {
                runs.push(Vec::new());
            }
            continue;
        }
        let th = deg.to_radians();
        let r = r0 + amp * (n * th + phase).sin();
        runs.last_mut()
            .expect("runs is never empty")
            .push(center + vec2(th.cos(), th.sin()) * r * scale);
    }
    runs.retain(|run| run.len() > 1);
    runs
}

fn band(painter: &egui::Painter, center: Pos2, scale: f32, spec: (f32, f32, f32, usize), gap: Option<(f32, f32)>, stroke: Stroke) {
    let (r0, amp, n, count) = spec;
    for j in 0..count {
        let phase = j as f32 * TAU / count as f32;
        for run in ring(center, scale, r0, amp, n, phase, gap) {
            painter.add(Shape::line(run, stroke));
        }
    }
}

/// El sello: el elemento que concentra la identidad visual. Su forma (además
/// del color y del texto que lo acompaña) dice el estado de la carpeta.
pub fn seal(ui: &mut Ui, diameter: f32, state: SealState, p: &Palette) -> Response {
    let (rect, response) = ui.allocate_exact_size(vec2(diameter, diameter), Sense::hover());
    response.widget_info(|| WidgetInfo::labeled(Role::Label, true, state.describe()));
    if !ui.is_rect_visible(rect) {
        return response;
    }
    let painter = ui.painter_at(rect.expand(2.0));
    let c = rect.center();
    let s = diameter / UNIT;

    let (ink, tint) = match state {
        SealState::Empty => (p.ink_soft, p.paper),
        SealState::Locked | SealState::Pending => (p.ink, p.paper),
        SealState::Intact => (p.ok.fg, p.ok.tint),
        SealState::Broken(_) | SealState::Cracked | SealState::Unreachable => (p.modified.fg, p.modified.tint),
        SealState::Partial => (p.added.fg, p.added.tint),
    };
    let fine = Stroke::new((0.9 * s).max(0.8), ink);
    let gap = matches!(state, SealState::Broken(_)).then_some((292.0, 338.0));

    if state == SealState::Empty {
        // Solo el contorno, discontinuo: un sello por estampar.
        let dashes = Shape::dashed_line(&circle_points(c, 76.0 * s, 120), Stroke::new(1.5_f32, ink), 6.0, 5.0);
        painter.extend(dashes);
        painter.circle_stroke(c, 44.0 * s, Stroke::new(1.5_f32, ink.gamma_multiply(0.6)));
        return response;
    }

    band(&painter, c, s, (76.0, 5.0, 24.0, 5), gap, fine);
    band(&painter, c, s, (60.0, 6.0, 16.0, 4), gap, Stroke::new(fine.width, ink.gamma_multiply(0.8)));
    painter.circle(c, 44.0 * s, tint, Stroke::new((1.5 * s).max(1.0), ink));

    let thick = Stroke::new(7.0 * s, ink);
    match state {
        SealState::Intact => {
            let pts = [pos2(-18.0, 1.0), pos2(-6.0, 13.0), pos2(18.0, -13.0)].map(|q| c + q.to_vec2() * s);
            painter.add(Shape::line(pts.to_vec(), thick));
        }
        SealState::Broken(n) => {
            let label = if n > 999 { "999+".to_string() } else { n.to_string() };
            let size = if label.len() > 2 { 30.0 } else { 42.0 } * s;
            painter.text(c, egui::Align2::CENTER_CENTER, label, theme::bold(size), ink);
        }
        SealState::Partial | SealState::Unreachable => {
            painter.text(c, egui::Align2::CENTER_CENTER, "?", theme::bold(42.0 * s), ink);
        }
        SealState::Locked => {
            // Candado: cuerpo y arco.
            let body = Rect::from_center_size(c + vec2(0.0, 6.0) * s, vec2(30.0, 22.0) * s);
            painter.rect_filled(body, CornerRadius::from(3.0 * s), ink);
            let arc: Vec<Pos2> = (0..=16)
                .map(|i| {
                    let th = std::f32::consts::PI * (1.0 + i as f32 / 16.0);
                    c + vec2(0.0, -5.0) * s + vec2(th.cos(), th.sin()) * 10.0 * s
                })
                .collect();
            painter.add(Shape::line(arc, Stroke::new(4.0 * s, ink)));
            painter.line_segment([c + vec2(-10.0, -5.0) * s, c + vec2(-10.0, 0.0) * s], Stroke::new(4.0 * s, ink));
            painter.line_segment([c + vec2(10.0, -5.0) * s, c + vec2(10.0, 0.0) * s], Stroke::new(4.0 * s, ink));
        }
        SealState::Pending => {
            painter.circle_filled(c, 6.0 * s, ink);
        }
        SealState::Cracked => {
            let crack: Vec<Pos2> = [(30.0, 34.0), (70.0, 72.0), (60.0, 86.0), (104.0, 118.0), (96.0, 132.0), (150.0, 160.0)]
                .iter()
                .map(|&(x, y)| rect.min + vec2(x, y) * s)
                .collect();
            // Primero un trazo del color del fondo que "corta" la trenza, luego la grieta.
            painter.add(Shape::line(crack.clone(), Stroke::new(7.0 * s, ui.visuals().panel_fill)));
            painter.add(Shape::line(crack, Stroke::new((1.8 * s).max(1.2), ink)));
        }
        SealState::Empty => {}
    }
    response
}

fn circle_points(c: Pos2, r: f32, steps: usize) -> Vec<Pos2> {
    (0..=steps)
        .map(|i| {
            let th = i as f32 / steps as f32 * TAU;
            c + vec2(th.cos(), th.sin()) * r
        })
        .collect()
}

/// Logotipo: un sello en miniatura.
pub fn logo(ui: &mut Ui, size: f32, p: &Palette) {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let painter = ui.painter_at(rect.expand(1.0));
    let s = size / UNIT;
    band(&painter, rect.center(), s, (76.0, 5.0, 24.0, 5), None, Stroke::new(1.0_f32, p.ok.fg));
    painter.circle_filled(rect.center(), 40.0 * s, p.ok.fg);
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Variant {
    /// La acción principal de cada estado: tinta llena.
    Primary,
    /// Acciones secundarias: contorno.
    Secondary,
    /// Acciones que confían en el estado actual o sobrescriben: contorno carmesí.
    Danger,
    /// Confirmación de una acción peligrosa: carmesí lleno.
    DangerFilled,
}

/// Botón con las variantes del sistema y un anillo de foco visible siempre.
pub fn button(ui: &mut Ui, label: &str, variant: Variant, p: &Palette) -> Response {
    let (text, fill, stroke) = match variant {
        Variant::Primary => (RichText::new(label).font(theme::bold(14.0)).color(p.primary_text), p.primary_fill, Stroke::new(1.0_f32, p.primary_fill)),
        Variant::Secondary => (RichText::new(label).color(p.ink), p.sheet, Stroke::new(1.0_f32, p.control)),
        Variant::Danger => (RichText::new(label).font(theme::bold(14.0)).color(p.modified.fg), p.sheet, Stroke::new(1.0_f32, p.modified.fg)),
        Variant::DangerFilled => (RichText::new(label).font(theme::bold(14.0)).color(p.sheet), p.modified.fg, Stroke::new(1.0_f32, p.modified.fg)),
    };
    let response = ui.add(
        egui::Button::new(text)
            .fill(fill)
            .stroke(stroke)
            .corner_radius(theme::RADIUS_CONTROL)
            .min_size(vec2(0.0, 40.0)),
    );
    if response.hovered() && ui.is_enabled() {
        let filled = matches!(variant, Variant::Primary | Variant::DangerFilled);
        ui.painter().rect_filled(response.rect, theme::RADIUS_CONTROL, veil(p, filled));
    }
    focus_ring(ui, &response, p);
    response
}

/// Ancho que ocupará `button` con esta etiqueta, para repartir la fila antes de
/// dibujarlo: así el campo de al lado llega justo hasta él, sea cual sea la fuente.
pub fn button_width(ui: &Ui, label: &str, variant: Variant) -> f32 {
    let font = if variant == Variant::Secondary { egui::TextStyle::Button.resolve(ui.style()) } else { theme::bold(14.0) };
    let text = ui.painter().layout_no_wrap(label.to_owned(), font, Color32::PLACEHOLDER);
    text.size().x + 2.0 * ui.spacing().button_padding.x
}

/// Velo del estado hover: aclara los rellenos oscuros y oscurece los claros.
fn veil(p: &Palette, filled: bool) -> Color32 {
    if filled {
        p.sheet.gamma_multiply(0.16)
    } else {
        p.ink.gamma_multiply(0.07)
    }
}

/// Anillo de foco a 3 px del control: se ve sobre cualquier relleno.
pub fn focus_ring(ui: &Ui, response: &Response, p: &Palette) {
    if response.has_focus() {
        ui.painter()
            .rect_stroke(response.rect.expand(3.0), theme::RADIUS_CONTROL + 3, Stroke::new(2.0_f32, p.focus), StrokeKind::Middle);
    }
}

/// Opción de un menú desplegable. El estilo de menú de egui quita el borde
/// del estado enfocado y solo deja un relleno muy tenue; el anillo de foco se
/// dibuja por dentro para que no lo recorte el marco del menú.
pub fn menu_item(ui: &mut Ui, label: &str, p: &Palette) -> Response {
    let response = ui.button(label);
    if response.has_focus() {
        let radius = ui.visuals().widgets.hovered.corner_radius;
        ui.painter().rect_stroke(response.rect, radius, Stroke::new(2.0_f32, p.focus), StrokeKind::Inside);
    }
    response
}

pub fn tone(p: &Palette, kind: Kind) -> Tone {
    match kind {
        Kind::Modified => p.modified,
        Kind::Added => p.added,
        Kind::Deleted => p.deleted,
        Kind::Unreadable => p.unreadable,
    }
}

/// Icono vectorial de cada clase de hallazgo, centrado en `c`.
pub fn kind_icon(painter: &egui::Painter, c: Pos2, size: f32, kind: Kind, color: Color32) {
    let h = size / 2.0;
    let stroke = Stroke::new((size / 6.0).max(1.5), color);
    match kind {
        Kind::Modified => {
            // Lápiz: trazo diagonal con punta.
            painter.line_segment([c + vec2(-h * 0.7, h * 0.7), c + vec2(h * 0.7, -h * 0.7)], stroke);
            painter.line_segment([c + vec2(-h * 0.7, h * 0.7), c + vec2(-h, h)], Stroke::new(stroke.width * 0.8, color));
        }
        Kind::Added => {
            painter.line_segment([c + vec2(-h, 0.0), c + vec2(h, 0.0)], stroke);
            painter.line_segment([c + vec2(0.0, -h), c + vec2(0.0, h)], stroke);
        }
        Kind::Deleted => {
            painter.line_segment([c + vec2(-h, 0.0), c + vec2(h, 0.0)], stroke);
        }
        Kind::Unreadable => {
            painter.circle_stroke(c, h * 0.85, Stroke::new(stroke.width * 0.8, color));
            painter.line_segment([c + vec2(-h * 0.6, h * 0.6), c + vec2(h * 0.6, -h * 0.6)], Stroke::new(stroke.width * 0.8, color));
        }
    }
}


/// Chip de filtro (radio): seleccionado = tinta llena; si no, el tinte de su clase.
pub fn chip(ui: &mut Ui, label: &str, selected: bool, tone: Option<Tone>, p: &Palette) -> Response {
    let (fg, fill, edge) = match (selected, tone) {
        (true, _) => (p.primary_text, p.primary_fill, p.primary_fill),
        (false, Some(t)) => (t.fg, t.tint, t.edge),
        (false, None) => (p.ink, p.sheet, p.control),
    };
    let text = if selected { RichText::new(label).font(theme::bold(13.0)) } else { RichText::new(label).size(13.0) };
    let response = ui.add(
        egui::Button::new(text.color(fg))
            .fill(fill)
            .stroke(Stroke::new(1.0_f32, edge))
            .corner_radius(17)
            .min_size(vec2(0.0, 32.0)),
    );
    response.widget_info(|| WidgetInfo::selected(Role::RadioButton, true, selected, label));
    if response.hovered() && !selected {
        ui.painter().rect_filled(response.rect, 17, veil(p, false));
    }
    if response.has_focus() {
        ui.painter()
            .rect_stroke(response.rect.expand(3.0), 20, Stroke::new(2.0_f32, p.focus), StrokeKind::Middle);
    }
    response
}

/// Punto de estado: lleno = activo, hueco = inactivo (la forma también informa).
pub fn status_dot(ui: &mut Ui, color: Color32, filled: bool) {
    let (rect, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
    if filled {
        ui.painter().circle_filled(rect.center(), 5.0, color);
    } else {
        ui.painter().circle_stroke(rect.center(), 4.0, Stroke::new(2.0_f32, color));
    }
}

/// Tarjeta: superficie `sheet` con filete, o lavado carmesí si hay alerta.
pub fn card(p: &Palette, alert: bool) -> egui::Frame {
    let (fill, stroke) = if alert {
        (p.alert_wash, Stroke::new(2.0_f32, p.modified.fg))
    } else {
        (p.sheet, Stroke::new(1.0_f32, p.rule))
    };
    egui::Frame::NONE
        .fill(fill)
        .stroke(stroke)
        .corner_radius(theme::RADIUS_CARD)
        .inner_margin(egui::Margin::symmetric(24, 20))
}

/// Encabezado de campo de formulario. Devuelve el id para `labelled_by`.
pub fn field_label(ui: &mut Ui, text: &str, note: Option<&str>, p: &Palette) -> egui::Id {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let id = ui.label(RichText::new(text).font(theme::bold(13.0)).color(p.ink)).id;
        if let Some(note) = note {
            ui.label(RichText::new(note).size(13.0).color(p.ink_soft));
        }
        id
    })
    .inner
}
