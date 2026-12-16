//! Tema "Intaglio": papel de seguridad y tintas de billete.
//!
//! La impresión de seguridad (billetes, sellos, cheques) existe para que
//! cualquier manipulación se note. Phosphor toma de ahí su identidad: fondo
//! de papel salvia, tinta verde de billete para lo íntegro, carmesí
//! calcográfico para lo manipulado y un sello guilloché que se rompe cuando
//! la carpeta deja de coincidir con su baseline.
//!
//! Hay paleta clara y oscura; por defecto se sigue la del sistema. Los pares
//! texto/fondo cumplen WCAG AA (≥ 4.5:1), los bordes de controles ≥ 3:1, y
//! ningún estado se comunica solo con color: siempre lleva icono y palabra.

use egui::{Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Stroke, Theme, Visuals};
use std::sync::Arc;

/// Un color de estado en sus tres usos: texto/icono, fondo suave y borde.
#[derive(Debug, Clone, Copy)]
pub struct Tone {
    pub fg: Color32,
    pub tint: Color32,
    pub edge: Color32,
}

#[derive(Debug)]
pub struct Palette {
    /// Fondo de la ventana: el papel.
    pub paper: Color32,
    /// Tarjetas, cabecera y barra de estado.
    pub sheet: Color32,
    /// Fondo de los campos de texto.
    pub field: Color32,
    /// Filetes entre regiones.
    pub rule: Color32,
    /// Borde de controles (≥ 3:1 sobre `sheet`).
    pub control: Color32,
    pub ink: Color32,
    pub ink_soft: Color32,
    pub primary_fill: Color32,
    pub primary_text: Color32,
    pub focus: Color32,
    /// Fondo de la tarjeta de veredicto cuando hay alerta.
    pub alert_wash: Color32,
    pub ok: Tone,
    pub modified: Tone,
    pub added: Tone,
    pub deleted: Tone,
    pub unreadable: Tone,
}

const fn hex(rgb: u32) -> Color32 {
    Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

const fn tone(fg: u32, tint: u32, edge: u32) -> Tone {
    Tone { fg: hex(fg), tint: hex(tint), edge: hex(edge) }
}

pub const LIGHT: Palette = Palette {
    paper: hex(0xEDF1EB),
    sheet: hex(0xFAFBF8),
    field: hex(0xFFFFFF),
    rule: hex(0xCBD4CB),
    control: hex(0x7E9188),
    ink: hex(0x15302A),
    ink_soft: hex(0x4A5E57),
    primary_fill: hex(0x15302A),
    primary_text: hex(0xFAFBF8),
    focus: hex(0x2C4E8C),
    alert_wash: hex(0xFBEFF1),
    ok: tone(0x1E6B53, 0xDCEBE2, 0x9CC7B2),
    modified: tone(0xA3243C, 0xF6E1E4, 0xE3B7BF),
    added: tone(0x7A5100, 0xF4EAD3, 0xE2CC9E),
    deleted: tone(0x2C4E8C, 0xE0E7F3, 0xB9C7E0),
    unreadable: tone(0x4A5E57, 0xE6EBE5, 0xC3CDC4),
};

pub const DARK: Palette = Palette {
    paper: hex(0x0F1D1A),
    sheet: hex(0x172A25),
    field: hex(0x0F1D1A),
    rule: hex(0x2B433C),
    control: hex(0x5E7D72),
    ink: hex(0xE4EDE7),
    ink_soft: hex(0xA3B6AD),
    primary_fill: hex(0xE4EDE7),
    primary_text: hex(0x0F1D1A),
    focus: hex(0x94B4FF),
    alert_wash: hex(0x2A1A1F),
    ok: tone(0x62C99D, 0x1C3A2F, 0x2F5E4B),
    modified: tone(0xFF8496, 0x3D1D25, 0x6B3340),
    added: tone(0xE9B85F, 0x3A2E14, 0x6A5426),
    deleted: tone(0x94B4FF, 0x1E2A45, 0x3A4F7A),
    unreadable: tone(0xA3B6AD, 0x22352F, 0x3E564D),
};

/// La paleta del tema activo.
pub fn palette(ctx: &egui::Context) -> &'static Palette {
    match ctx.theme() {
        Theme::Dark => &DARK,
        Theme::Light => &LIGHT,
    }
}

/// Familia de la fuente seminegrita (en egui, `strong()` solo cambia el color).
const BOLD: &str = "ui-bold";

pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(BOLD.into()))
}

pub fn body(size: f32) -> FontId {
    FontId::proportional(size)
}

pub fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}

/// Radios (en px enteros, como los pide egui): más grandes cuanto más
/// grande es la superficie.
pub const RADIUS_CARD: u8 = 14;
pub const RADIUS_CONTROL: u8 = 8;

/// Aplica fuentes, ambos temas y el espaciado.
pub fn apply(ctx: &egui::Context) {
    install_fonts(ctx);
    ctx.set_visuals_of(Theme::Light, visuals(&LIGHT, false));
    ctx.set_visuals_of(Theme::Dark, visuals(&DARK, true));
    ctx.all_styles_mut(|style| {
        use egui::TextStyle;
        style.text_styles = [
            (TextStyle::Small, body(12.0)),
            (TextStyle::Body, body(14.0)),
            (TextStyle::Button, body(14.0)),
            (TextStyle::Monospace, mono(13.0)),
            (TextStyle::Heading, bold(22.0)),
        ]
        .into();
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(14.0, 8.0);
        style.spacing.interact_size = egui::vec2(36.0, 32.0);
        style.spacing.menu_margin = egui::Margin::same(8);
        style.spacing.scroll.bar_width = 8.0;
        style.interaction.tooltip_delay = 0.4;
    });
}

fn visuals(p: &Palette, dark: bool) -> Visuals {
    let mut v = if dark { Visuals::dark() } else { Visuals::light() };
    v.override_text_color = None;
    v.panel_fill = p.paper;
    v.window_fill = p.sheet;
    v.window_stroke = Stroke::new(1.0_f32, p.rule);
    v.extreme_bg_color = p.field;
    v.faint_bg_color = p.paper;
    v.code.bg_color = p.paper;
    v.hyperlink_color = p.ok.fg;
    v.warn_fg_color = p.added.fg;
    v.error_fg_color = p.modified.fg;
    v.selection.bg_fill = p.focus.gamma_multiply(0.28);
    // El borde de un campo de texto con foco usa `selection.stroke`.
    v.selection.stroke = Stroke::new(2.0_f32, p.focus);
    v.text_cursor.stroke = Stroke::new(2.0_f32, p.ink);
    v.window_corner_radius = CornerRadius::same(RADIUS_CARD);
    v.menu_corner_radius = CornerRadius::same(RADIUS_CONTROL);
    v.interact_cursor = Some(egui::CursorIcon::PointingHand);

    let hover = mix(p.sheet, p.ink, 0.07);
    let press = mix(p.sheet, p.ink, 0.13);
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = p.sheet;
    w.noninteractive.weak_bg_fill = p.sheet;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.rule);
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.ink);

    w.inactive.bg_fill = p.field;
    w.inactive.weak_bg_fill = p.sheet;
    w.inactive.bg_stroke = Stroke::new(1.0_f32, p.control);
    w.inactive.fg_stroke = Stroke::new(1.0_f32, p.ink);

    w.hovered.bg_fill = hover;
    w.hovered.weak_bg_fill = hover;
    w.hovered.bg_stroke = Stroke::new(1.0_f32, p.ink);
    w.hovered.fg_stroke = Stroke::new(1.5_f32, p.ink);

    // `active` también es el estado con foco de teclado: anillo de 2 px bien visible.
    w.active.bg_fill = press;
    w.active.weak_bg_fill = press;
    w.active.bg_stroke = Stroke::new(2.0_f32, p.focus);
    w.active.fg_stroke = Stroke::new(1.5_f32, p.ink);

    w.open.bg_fill = hover;
    w.open.weak_bg_fill = hover;
    w.open.bg_stroke = Stroke::new(1.0_f32, p.ink);
    w.open.fg_stroke = Stroke::new(1.0_f32, p.ink);

    for state in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
        state.corner_radius = CornerRadius::same(RADIUS_CONTROL);
        state.expansion = 0.0;
    }
    v
}

/// Mezcla lineal de dos colores opacos (`t` = peso de `b`).
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let lerp = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(lerp(a.r(), b.r()), lerp(a.g(), b.g()), lerp(a.b(), b.b()))
}

/// Fuentes del sistema si las hay (más legibles que las de serie de egui,
/// sobre todo la sans de trazo fino), con las de egui siempre de respaldo
/// para glifos que falten. No se descarga ni se incrusta nada.
fn install_fonts(ctx: &egui::Context) {
    const SANS: &[&str] = &[
        "C:/Windows/Fonts/segoeui.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
    ];
    const SANS_BOLD: &[&str] = &[
        "C:/Windows/Fonts/seguisb.ttf",
        "C:/Windows/Fonts/segoeuib.ttf",
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-SemiBold.ttf",
        "/usr/share/fonts/noto/NotoSans-SemiBold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
    ];
    const MONO: &[&str] = &[
        "C:/Windows/Fonts/CascadiaMono.ttf",
        "C:/Windows/Fonts/consola.ttf",
        "/System/Library/Fonts/SFNSMono.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    ];

    let first = |paths: &[&str]| paths.iter().find_map(|p| std::fs::read(p).ok());
    let mut fonts = FontDefinitions::default();

    let add = |fonts: &mut FontDefinitions, name: &str, bytes: Option<Vec<u8>>, family: FontFamily| {
        if let Some(bytes) = bytes {
            fonts.font_data.insert(name.into(), Arc::new(FontData::from_owned(bytes)));
            fonts.families.entry(family).or_default().insert(0, name.into());
        }
    };
    add(&mut fonts, "ui-sans", first(SANS), FontFamily::Proportional);
    add(&mut fonts, "ui-mono", first(MONO), FontFamily::Monospace);

    // La familia seminegrita hereda la cadena de respaldo de la proporcional.
    let fallback = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    fonts.families.insert(FontFamily::Name(BOLD.into()), fallback);
    add(&mut fonts, "ui-sans-bold", first(SANS_BOLD), FontFamily::Name(BOLD.into()));

    ctx.set_fonts(fonts);
}
