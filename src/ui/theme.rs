//! Tema "amber CRT": fósforo ámbar sobre negro, estética terminal de los 80.
//! Toda la identidad visual de phosphor vive aquí.

use egui::{Color32, FontDefinitions, FontFamily, Rounding, Stroke, Visuals};

// ── Paleta fósforo ámbar ────────────────────────────────────────
pub const BG: Color32 = Color32::from_rgb(0x0a, 0x07, 0x02);
pub const PANEL: Color32 = Color32::from_rgb(0x14, 0x0d, 0x04);
pub const WIDGET: Color32 = Color32::from_rgb(0x24, 0x18, 0x08);
pub const WIDGET_HOVER: Color32 = Color32::from_rgb(0x3a, 0x27, 0x0c);
pub const BORDER: Color32 = Color32::from_rgb(0x50, 0x38, 0x14);
pub const TEXT: Color32 = Color32::from_rgb(0xff, 0xb0, 0x33);
pub const MUTED: Color32 = Color32::from_rgb(0x9a, 0x66, 0x1e);
pub const ACCENT: Color32 = Color32::from_rgb(0xff, 0xcc, 0x55);

pub const OK: Color32 = Color32::from_rgb(0x7d, 0xd8, 0x5a);
pub const MODIFIED: Color32 = Color32::from_rgb(0xff, 0x55, 0x33);
pub const ADDED: Color32 = Color32::from_rgb(0xff, 0xcc, 0x55);
pub const DELETED: Color32 = Color32::from_rgb(0x8a, 0x5f, 0x28);

/// Aplica tema + fuente monoespaciada como familia por defecto + espaciado generoso.
pub fn apply(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    if let Some(mono) = fonts.families.get(&FontFamily::Monospace).cloned() {
        fonts.families.insert(FontFamily::Proportional, mono);
    }
    ctx.set_fonts(fonts);

    let mut visuals = Visuals::dark();
    visuals.override_text_color = Some(TEXT);
    visuals.panel_fill = PANEL;
    visuals.window_fill = BG;
    visuals.extreme_bg_color = BG;
    visuals.faint_bg_color = WIDGET;

    visuals.widgets.noninteractive.bg_fill = PANEL;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.bg_fill = WIDGET;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.hovered.bg_fill = WIDGET_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.5_f32, ACCENT);
    visuals.widgets.active.bg_fill = WIDGET_HOVER;
    visuals.widgets.active.bg_stroke = Stroke::new(2.0_f32, ACCENT);
    visuals.widgets.hovered.expansion = 1.0;
    visuals.widgets.active.expansion = 1.0;

    visuals.selection.bg_fill = ACCENT.gamma_multiply(0.3);
    visuals.hyperlink_color = ACCENT;

    let radius = Rounding::same(3.0);
    visuals.widgets.noninteractive.rounding = radius;
    visuals.widgets.inactive.rounding = radius;
    visuals.widgets.hovered.rounding = radius;
    visuals.widgets.active.rounding = radius;

    ctx.set_visuals(visuals);

    ctx.style_mut(|style| {
        style.spacing.item_spacing = egui::vec2(10.0, 10.0);
        style.spacing.button_padding = egui::vec2(14.0, 8.0);
        style.spacing.window_margin = egui::Margin::same(4.0);
        // Tamaños de fuente un punto más grandes y con jerarquía
        use egui::{FontId, TextStyle};
        style.text_styles = [
            (TextStyle::Heading, FontId::monospace(22.0)),
            (TextStyle::Body, FontId::monospace(14.0)),
            (TextStyle::Monospace, FontId::monospace(13.0)),
            (TextStyle::Button, FontId::monospace(14.0)),
            (TextStyle::Small, FontId::monospace(11.0)),
        ]
        .into();
    });
}

/// Helper: un botón "estiloso" con padding propio y borde ámbar.
pub fn action_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let text = egui::RichText::new(label).color(TEXT);
    ui.add(egui::Button::new(text).min_size(egui::vec2(0.0, 30.0)))
}
