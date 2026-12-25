//! Palette, bundled fonts and egui style for PowrX.
//!
//! The interface uses exactly three dark colours (`BG`, `SURFACE`, `RAISED`)
//! plus the text tones. A small set of pale, desaturated tints is reserved for
//! verdicts, severity marks and status dots so colour always carries meaning.

use std::sync::Arc;

use eframe::egui::style::ScrollStyle;
use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, FontId, Rounding, Stroke, Visuals,
};

use powrx::engine::types::{Severity, Verdict};

// ---------------------------------------------------------------------------
// Three dark colours
// ---------------------------------------------------------------------------

/// Window background (`#0A0E12`).
pub const BG: Color32 = Color32::from_rgb(0x0A, 0x0E, 0x12);
/// Card and panel surface (`#11171D`).
pub const SURFACE: Color32 = Color32::from_rgb(0x11, 0x17, 0x1D);
/// Raised inset / active control (`#1A232C`).
pub const RAISED: Color32 = Color32::from_rgb(0x1A, 0x23, 0x2C);

// ---------------------------------------------------------------------------
// Text tones
// ---------------------------------------------------------------------------

pub const TEXT: Color32 = Color32::from_rgb(0xE8, 0xED, 0xF1);
pub const MUTED: Color32 = Color32::from_rgb(0x8A, 0x97, 0xA3);
pub const FAINT: Color32 = Color32::from_rgb(0x5C, 0x68, 0x74);

// ---------------------------------------------------------------------------
// Restrained semantic tints (used sparingly for verdicts and status marks)
// ---------------------------------------------------------------------------

/// Clean / confirmed / positive.
pub const OK: Color32 = Color32::from_rgb(0x8B, 0xD1, 0xA4);
/// Suspicious / caution / caveat.
pub const WARN: Color32 = Color32::from_rgb(0xE0, 0xBE, 0x7A);
/// Malicious / critical.
pub const BAD: Color32 = Color32::from_rgb(0xE6, 0x8E, 0x8E);
/// High severity (pale salmon, distinct from critical).
pub const HIGH: Color32 = Color32::from_rgb(0xE2, 0xA6, 0x8C);
/// Neutral information / selection / progress.
pub const INFO: Color32 = Color32::from_rgb(0x8C, 0xB7, 0xDA);

/// Apply an alpha to any palette colour.
pub fn alpha(color: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
}

/// Soft divider / hairline border.
pub fn line(alpha_value: u8) -> Color32 {
    alpha(FAINT, alpha_value)
}

pub fn verdict_color(verdict: Verdict) -> Color32 {
    match verdict {
        Verdict::Clean => OK,
        Verdict::Suspicious => WARN,
        Verdict::Malicious => BAD,
    }
}

pub fn severity_color(severity: Severity) -> Color32 {
    match severity {
        Severity::Critical => BAD,
        Severity::High => HIGH,
        Severity::Medium => WARN,
        Severity::Low => INFO,
        Severity::Info => FAINT,
    }
}

// ---------------------------------------------------------------------------
// Bundled fonts
// ---------------------------------------------------------------------------

const INTER_REGULAR: &[u8] = include_bytes!("../../assets/fonts/Inter-Regular.ttf");
const INTER_MEDIUM: &[u8] = include_bytes!("../../assets/fonts/Inter-Medium.ttf");
const INTER_SEMIBOLD: &[u8] = include_bytes!("../../assets/fonts/Inter-SemiBold.ttf");
const JETBRAINS_REGULAR: &[u8] = include_bytes!("../../assets/fonts/JetBrainsMono-Regular.ttf");
const JETBRAINS_MEDIUM: &[u8] = include_bytes!("../../assets/fonts/JetBrainsMono-Medium.ttf");

fn named(name: &str) -> FontFamily {
    FontFamily::Name(Arc::from(name))
}

/// Inter Regular. Use for running text.
pub fn regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

/// Inter Medium. Use for labels, chips and controls.
pub fn medium(size: f32) -> FontId {
    FontId::new(size, named("Inter Medium"))
}

/// Inter SemiBold. Use for headings and key numbers.
pub fn semibold(size: f32) -> FontId {
    FontId::new(size, named("Inter SemiBold"))
}

/// JetBrains Mono Regular. Use for hashes, offsets, hex and paths.
pub fn mono(size: f32) -> FontId {
    FontId::new(size, named("PowrX Mono"))
}

/// JetBrains Mono Medium. Use for emphasized monospace values.
pub fn mono_medium(size: f32) -> FontId {
    FontId::new(size, named("PowrX Mono Medium"))
}

// ---------------------------------------------------------------------------
// Installation
// ---------------------------------------------------------------------------

pub fn install(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    fonts
        .font_data
        .insert("inter".to_owned(), FontData::from_static(INTER_REGULAR));
    fonts.font_data.insert(
        "inter-medium".to_owned(),
        FontData::from_static(INTER_MEDIUM),
    );
    fonts.font_data.insert(
        "inter-semibold".to_owned(),
        FontData::from_static(INTER_SEMIBOLD),
    );
    fonts.font_data.insert(
        "jetbrains-mono".to_owned(),
        FontData::from_static(JETBRAINS_REGULAR),
    );
    fonts.font_data.insert(
        "jetbrains-mono-medium".to_owned(),
        FontData::from_static(JETBRAINS_MEDIUM),
    );

    // Keep the built-in fonts as glyph fallbacks (punctuation, arrows,
    // symbols) after our bundled faces.
    let fallback_prop = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let fallback_mono = fonts
        .families
        .get(&FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();

    let with_fallback = |primary: &[&str], fallback: &[String]| -> Vec<String> {
        let mut list: Vec<String> = primary.iter().map(|s| (*s).to_owned()).collect();
        for name in fallback {
            if !list.contains(name) {
                list.push(name.clone());
            }
        }
        list
    };

    fonts.families.insert(
        FontFamily::Proportional,
        with_fallback(&["inter"], &fallback_prop),
    );
    fonts.families.insert(
        named("Inter Medium"),
        with_fallback(&["inter-medium", "inter"], &fallback_prop),
    );
    fonts.families.insert(
        named("Inter SemiBold"),
        with_fallback(&["inter-semibold", "inter"], &fallback_prop),
    );
    fonts.families.insert(
        named("PowrX Mono"),
        with_fallback(&["jetbrains-mono", "inter"], &fallback_mono),
    );
    fonts.families.insert(
        named("PowrX Mono Medium"),
        with_fallback(&["jetbrains-mono-medium", "jetbrains-mono"], &fallback_mono),
    );
    fonts.families.insert(
        FontFamily::Monospace,
        with_fallback(&["jetbrains-mono", "inter"], &fallback_mono),
    );

    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.interact_size = egui::vec2(36.0, 30.0);
    style.spacing.scroll = ScrollStyle::thin();
    style.visuals = visuals();
    ctx.set_style(style);
}

fn visuals() -> Visuals {
    let mut v = Visuals::dark();

    // The three dark colours carry every surface.
    v.panel_fill = BG;
    v.window_fill = SURFACE;
    v.faint_bg_color = SURFACE;
    v.extreme_bg_color = RAISED;
    v.code_bg_color = RAISED;
    v.override_text_color = Some(TEXT);

    v.window_stroke = Stroke::new(1.0_f32, line(80));
    v.window_rounding = Rounding::same(12.0);
    v.menu_rounding = Rounding::same(10.0);

    v.selection.bg_fill = alpha(INFO, 64);
    v.selection.stroke = Stroke::new(1.0_f32, INFO);
    v.hyperlink_color = INFO;

    let w = &mut v.widgets;
    w.noninteractive.bg_fill = SURFACE;
    w.noninteractive.weak_bg_fill = SURFACE;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, line(70));
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.noninteractive.rounding = Rounding::same(8.0);

    w.inactive.bg_fill = RAISED;
    w.inactive.weak_bg_fill = RAISED;
    w.inactive.bg_stroke = Stroke::new(1.0_f32, line(110));
    w.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.inactive.rounding = Rounding::same(8.0);

    w.hovered.bg_fill = RAISED;
    w.hovered.weak_bg_fill = RAISED;
    w.hovered.bg_stroke = Stroke::new(1.0_f32, FAINT);
    w.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.hovered.rounding = Rounding::same(8.0);

    w.active.bg_fill = SURFACE;
    w.active.weak_bg_fill = SURFACE;
    w.active.bg_stroke = Stroke::new(1.0_f32, INFO);
    w.active.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.active.rounding = Rounding::same(8.0);

    w.open.bg_fill = SURFACE;
    w.open.weak_bg_fill = SURFACE;
    w.open.bg_stroke = Stroke::new(1.0_f32, line(120));
    w.open.fg_stroke = Stroke::new(1.0_f32, TEXT);

    v
}
