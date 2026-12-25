//! Custom-painted widgets and layout helpers shared by every page.
//!
//! Everything is drawn with egui's painter so the interface keeps one visual
//! language: three dark surfaces, quiet text tones and small pale status tints.

use eframe::egui::{
    self, Align, Align2, Color32, CursorIcon, FontId, Margin, Painter, Pos2, Rect, Response,
    RichText, Rounding, Sense, Shape, Stroke, Ui, Vec2,
};

use powrx::engine::types::Verdict;

use super::theme;

// ---------------------------------------------------------------------------
// Icons (hand-drawn with painter primitives; no icon font required)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Scan,
    Lock,
    List,
    File,
    Check,
    Cross,
    ChevronDown,
    ChevronRight,
    Copy,
    ArrowRight,
    Refresh,
    Alert,
    Search,
    Clock,
}

pub fn paint_icon(painter: &Painter, rect: Rect, icon: Icon, color: Color32, stroke_w: f32) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.5;
    let pt = |x: f32, y: f32| c + egui::vec2(x * r, y * r);
    let st = Stroke::new(stroke_w, color);

    match icon {
        Icon::Scan => {
            painter.circle_stroke(c, r * 0.56, st);
            painter.circle_filled(c, r * 0.15, color);
            for (dx, dy) in [(1.0, 0.0), (-1.0, 0.0), (0.0, 1.0), (0.0, -1.0)] {
                painter.line_segment([pt(dx * 0.76, dy * 0.76), pt(dx * 0.98, dy * 0.98)], st);
            }
        }
        Icon::Lock => {
            let body = Rect::from_min_max(pt(-0.56, -0.02), pt(0.56, 0.78));
            painter.rect_stroke(body, Rounding::same(2.5), st);
            let arc: Vec<Pos2> = (0..=16)
                .map(|i| {
                    let a = std::f32::consts::PI
                        + std::f32::consts::PI * (i as f32 / 16.0);
                    pt(a.cos() * 0.36, -0.06 + a.sin() * 0.36)
                })
                .collect();
            painter.add(Shape::line(arc, st));
            painter.circle_filled(pt(0.0, 0.38), r * 0.1, color);
        }
        Icon::List => {
            for (y, len) in [(-0.56, 0.86), (0.0, 0.86), (0.56, 0.58)] {
                painter.circle_filled(pt(-0.78, y), r * 0.1, color);
                painter.line_segment([pt(-0.46, y), pt(len, y)], st);
            }
        }
        Icon::File => {
            painter.add(Shape::closed_line(
                vec![
                    pt(-0.55, -0.86),
                    pt(0.12, -0.86),
                    pt(0.55, -0.43),
                    pt(0.55, 0.86),
                    pt(-0.55, 0.86),
                ],
                st,
            ));
            painter.add(Shape::line(
                vec![pt(0.12, -0.86), pt(0.12, -0.43), pt(0.55, -0.43)],
                st,
            ));
        }
        Icon::Check => {
            painter.add(Shape::line(
                vec![pt(-0.66, 0.04), pt(-0.2, 0.5), pt(0.7, -0.48)],
                st,
            ));
        }
        Icon::Cross => {
            painter.line_segment([pt(-0.58, -0.58), pt(0.58, 0.58)], st);
            painter.line_segment([pt(0.58, -0.58), pt(-0.58, 0.58)], st);
        }
        Icon::ChevronDown => {
            painter.add(Shape::line(
                vec![pt(-0.56, -0.26), pt(0.0, 0.3), pt(0.56, -0.26)],
                st,
            ));
        }
        Icon::ChevronRight => {
            painter.add(Shape::line(
                vec![pt(-0.26, -0.56), pt(0.3, 0.0), pt(-0.26, 0.56)],
                st,
            ));
        }
        Icon::Copy => {
            painter.add(Shape::line(
                vec![pt(-0.1, -0.74), pt(-0.74, -0.74), pt(-0.74, 0.12)],
                st,
            ));
            let front = Rect::from_min_max(pt(-0.26, -0.26), pt(0.76, 0.76));
            painter.rect_stroke(front, Rounding::same(2.0), st);
        }
        Icon::ArrowRight => {
            painter.line_segment([pt(-0.72, 0.0), pt(0.64, 0.0)], st);
            painter.add(Shape::line(
                vec![pt(0.2, -0.44), pt(0.64, 0.0), pt(0.2, 0.44)],
                st,
            ));
        }
        Icon::Refresh => {
            let arc: Vec<Pos2> = (0..=22)
                .map(|i| {
                    let a = 0.8 + (i as f32 / 22.0) * 4.8;
                    pt(a.cos() * 0.6, a.sin() * 0.6)
                })
                .collect();
            painter.add(Shape::line(arc, st));
            // Arrow head at the end of the sweep (upper right).
            let tip = pt(0.47, -0.38);
            painter.add(Shape::line(
                vec![pt(0.05, -0.48), tip, pt(0.45, -0.81)],
                st,
            ));
        }
        Icon::Alert => {
            painter.circle_stroke(c, r * 0.78, st);
            painter.line_segment([pt(0.0, -0.4), pt(0.0, 0.12)], st);
            painter.circle_filled(pt(0.0, 0.4), r * 0.1, color);
        }
        Icon::Search => {
            painter.circle_stroke(pt(-0.15, -0.15), r * 0.42, st);
            painter.line_segment([pt(0.17, 0.17), pt(0.68, 0.68)], st);
        }
        Icon::Clock => {
            painter.circle_stroke(c, r * 0.74, st);
            painter.line_segment([pt(0.0, -0.4), pt(0.0, 0.06)], st);
            painter.line_segment([pt(0.0, 0.06), pt(0.34, 0.2)], st);
        }
    }
}

/// The PowrX brand mark: a quiet valve wheel in a rounded tile.
pub fn paint_brand_mark(painter: &Painter, rect: Rect) {
    painter.rect(
        rect,
        Rounding::same(10.0),
        theme::SURFACE,
        Stroke::new(1.0_f32, theme::line(110)),
    );
    let c = rect.center();
    let outer = rect.width() * 0.31;
    painter.circle_stroke(c, outer, Stroke::new(1.5_f32, theme::TEXT));
    painter.circle_filled(c, outer * 0.3, theme::INFO);
    for k in 0..4 {
        let a = std::f32::consts::FRAC_PI_4 + k as f32 * std::f32::consts::FRAC_PI_2;
        let dir = egui::vec2(a.cos(), a.sin());
        painter.line_segment(
            [c + dir * (outer * 0.44), c + dir * outer],
            Stroke::new(1.4_f32, theme::TEXT),
        );
    }
}

// ---------------------------------------------------------------------------
// Surfaces
// ---------------------------------------------------------------------------

/// A bordered surface card that fills the available width.
pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::none()
        .fill(theme::SURFACE)
        .stroke(Stroke::new(1.0_f32, theme::line(70)))
        .rounding(Rounding::same(14.0))
        .inner_margin(Margin::same(22.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// A raised surface used for evidence, code, fields and list rows.
pub fn inset<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    styled_inset(ui, theme::RAISED, Margin::symmetric(14.0, 12.0), add)
}

pub fn styled_inset<R>(
    ui: &mut Ui,
    fill: Color32,
    margin: Margin,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    egui::Frame::none()
        .fill(fill)
        .rounding(Rounding::same(10.0))
        .inner_margin(margin)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// A callout with a tinted left bar and soft tinted background.
pub fn callout<R>(
    ui: &mut Ui,
    tint: Color32,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    egui::Frame::none()
        .fill(theme::alpha(tint, 14))
        .stroke(Stroke::new(1.0_f32, theme::alpha(tint, 52)))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::symmetric(15.0, 13.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

pub fn divider(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, Rounding::ZERO, theme::line(52));
}

pub fn overline(ui: &mut Ui, text: &str) -> Response {
    ui.add(egui::Label::new(
        RichText::new(text)
            .font(theme::medium(10.5))
            .color(theme::MUTED),
    ))
}

pub fn section_title(ui: &mut Ui, text: &str) -> Response {
    ui.add(egui::Label::new(
        RichText::new(text)
            .font(theme::semibold(15.5))
            .color(theme::TEXT),
    ))
}

/// Page heading with an optional status pill aligned to the top right.
pub fn page_heading_with_pill(
    ui: &mut Ui,
    title: &str,
    subtitle: &str,
    pill: Option<(&str, Color32)>,
) {
    if let Some((pill_text, pill_color)) = pill {
        let avail = ui.available_width();
        let left_w = (avail - 260.0).max(280.0);
        ui.horizontal_top(|ui| {
            ui.vertical(|ui| {
                ui.set_width(left_w);
                ui.label(
                    RichText::new(title)
                        .font(theme::semibold(26.0))
                        .color(theme::TEXT),
                );
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(subtitle)
                            .font(theme::regular(13.5))
                            .color(theme::MUTED),
                    )
                    .wrap(),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(Align::Min), |ui| {
                ui.add_space(2.0);
                status_pill(ui, pill_text, pill_color);
            });
        });
    } else {
        ui.label(
            RichText::new(title)
                .font(theme::semibold(26.0))
                .color(theme::TEXT),
        );
        ui.add_space(2.0);
        ui.add(
            egui::Label::new(
                RichText::new(subtitle)
                    .font(theme::regular(13.5))
                    .color(theme::MUTED),
            )
            .wrap(),
        );
    }
    ui.add_space(20.0);
}

/// A row with a painted icon on the left and a wrapping content column on the
/// right. Works for warning notices, check lists and narrative callouts.
pub fn icon_row<R>(
    ui: &mut Ui,
    icon: Icon,
    color: Color32,
    add: impl FnOnce(&mut Ui) -> R,
) -> R {
    ui.horizontal_top(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(16.0, 20.0), Sense::hover());
        paint_icon(
            ui.painter(),
            Rect::from_center_size(
                Pos2::new(rect.center().x, rect.center().y + 1.0),
                Vec2::splat(14.0),
            ),
            icon,
            color,
            1.5,
        );
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
    })
    .inner
}

/// Elide `text` with an ellipsis so it fits `max_width` in `font_id`.
pub fn elide(painter: &Painter, text: &str, font_id: FontId, max_width: f32) -> String {
    if text.is_empty() || max_width <= 0.0 {
        return String::new();
    }
    let full = painter
        .layout_no_wrap(text.to_owned(), font_id.clone(), theme::TEXT)
        .size()
        .x;
    if full <= max_width {
        return text.to_owned();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    while lo < hi {
        let mid = (lo + hi + 1) / 2;
        let mut candidate: String = chars[..mid].iter().collect();
        candidate.push('…');
        let w = painter
            .layout_no_wrap(candidate, font_id.clone(), theme::TEXT)
            .size()
            .x;
        if w <= max_width {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let mut out: String = chars[..lo].iter().collect();
    out.push('…');
    out
}

// ---------------------------------------------------------------------------
// Buttons
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonKind {
    Primary,
    Secondary,
    Ghost,
}

/// A custom-painted button. Returns its clickable [`Response`].
pub fn button(ui: &mut Ui, label: &str, kind: ButtonKind, icon: Option<Icon>) -> Response {
    button_ex(ui, label, kind, icon, true, 0.0)
}

pub fn button_enabled(
    ui: &mut Ui,
    label: &str,
    kind: ButtonKind,
    icon: Option<Icon>,
    enabled: bool,
) -> Response {
    button_ex(ui, label, kind, icon, enabled, 0.0)
}

pub fn button_ex(
    ui: &mut Ui,
    label: &str,
    kind: ButtonKind,
    icon: Option<Icon>,
    enabled: bool,
    min_width: f32,
) -> Response {
    let font = theme::semibold(12.5);
    let measure = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), theme::TEXT)
        .size();
    let pad_x = match kind {
        ButtonKind::Ghost => 10.0,
        _ => 15.0,
    };
    let icon_extra = if icon.is_some() { 16.0 + 8.0 } else { 0.0 };
    let height = 34.0;
    let width = (measure.x + pad_x * 2.0 + icon_extra).max(min_width).ceil();

    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), sense);
    let response = if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    };
    let hovered = enabled && response.hovered();
    let pressed = enabled && response.is_pointer_button_down_on();

    let (fg, mut fill, mut stroke) = match (kind, enabled) {
        (ButtonKind::Primary, true) => (theme::BG, theme::TEXT, Stroke::NONE),
        (ButtonKind::Primary, false) => (
            theme::alpha(theme::BG, 150),
            theme::alpha(theme::TEXT, 46),
            Stroke::NONE,
        ),
        (ButtonKind::Secondary, true) => (
            theme::TEXT,
            theme::RAISED,
            Stroke::new(1.0_f32, theme::line(125)),
        ),
        (ButtonKind::Secondary, false) => (
            theme::line(140),
            theme::alpha(theme::RAISED, 120),
            Stroke::new(1.0_f32, theme::line(50)),
        ),
        (ButtonKind::Ghost, true) => (theme::MUTED, Color32::TRANSPARENT, Stroke::NONE),
        (ButtonKind::Ghost, false) => (theme::line(120), Color32::TRANSPARENT, Stroke::NONE),
    };

    if hovered {
        match kind {
            ButtonKind::Primary => stroke = Stroke::new(1.0_f32, theme::INFO),
            ButtonKind::Secondary => stroke = Stroke::new(1.0_f32, theme::FAINT),
            ButtonKind::Ghost => {
                fill = theme::RAISED;
            }
        }
    }
    if pressed {
        match kind {
            ButtonKind::Primary => fill = theme::alpha(theme::TEXT, 220),
            ButtonKind::Secondary => fill = theme::SURFACE,
            ButtonKind::Ghost => fill = theme::alpha(theme::RAISED, 180),
        }
    }

    // Ghost buttons brighten their label on hover; recompute foreground.
    let fg = match (kind, enabled, hovered) {
        (ButtonKind::Ghost, true, true) => theme::TEXT,
        _ => fg,
    };

    let painter = ui.painter();
    painter.rect(rect, Rounding::same(9.0), fill, stroke);
    let content_w = measure.x + icon_extra;
    let start_x = rect.center().x - content_w * 0.5;
    let cy = rect.center().y;
    if let Some(icon) = icon {
        let icon_rect = Rect::from_center_size(Pos2::new(start_x + 8.0, cy), Vec2::splat(15.0));
        paint_icon(painter, icon_rect, icon, fg, 1.6);
    }
    painter.text(
        Pos2::new(start_x + icon_extra, cy),
        Align2::LEFT_CENTER,
        label,
        font,
        fg,
    );
    response
}

// ---------------------------------------------------------------------------
// Pills, tags and small labels
// ---------------------------------------------------------------------------

/// Neutral or tinted rectangular label (not interactive).
pub fn label_box(
    ui: &mut Ui,
    text: &str,
    font: FontId,
    fg: Color32,
    bg: Color32,
    height: f32,
    pad_x: f32,
    rounding: f32,
) -> Response {
    let measure = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font.clone(), fg)
        .size();
    let size = Vec2::new((measure.x + pad_x * 2.0).ceil(), height);
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(rounding), bg);
    painter.text(rect.center(), Align2::CENTER_CENTER, text, font, fg);
    response
}

/// Small uppercase-ish metadata tag on a raised background.
pub fn tag(ui: &mut Ui, text: &str) -> Response {
    label_box(
        ui,
        text,
        theme::mono(10.5),
        theme::MUTED,
        theme::RAISED,
        21.0,
        7.0,
        6.0,
    )
}

/// Pill with a status dot and tinted outline (verdict, sandbox status).
pub fn status_pill(ui: &mut Ui, text: &str, color: Color32) -> Response {
    let font = theme::medium(11.5);
    let measure = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font.clone(), color)
        .size();
    let height = 26.0;
    let pad = 11.0;
    let dot = 6.0;
    let gap = 7.0;
    let width = (pad * 2.0 + dot + gap + measure.x).ceil();
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    painter.rect(
        rect,
        Rounding::same(height * 0.5),
        theme::alpha(color, 22),
        Stroke::new(1.0_f32, theme::alpha(color, 62)),
    );
    let cy = rect.center().y;
    painter.circle_filled(Pos2::new(rect.left() + pad + dot * 0.5, cy), dot * 0.5, color);
    painter.text(
        Pos2::new(rect.left() + pad + dot + gap, cy),
        Align2::LEFT_CENTER,
        text,
        font,
        color,
    );
    response
}

// ---------------------------------------------------------------------------
// Gauge, progress and spinner
// ---------------------------------------------------------------------------

/// Arc gauge for the capped risk score (0–100), with threshold marks at 28
/// and 65. The verdict tint carries the only strong colour.
pub fn score_gauge(ui: &mut Ui, score: u8, verdict: Verdict) -> Response {
    let side = 150.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(side), Sense::hover());
    let painter = ui.painter();
    let center = Pos2::new(rect.center().x, rect.center().y + 4.0);
    let radius = 58.0;
    let start = 135.0_f32.to_radians();
    let sweep = 270.0_f32.to_radians();
    let color = theme::verdict_color(verdict);
    let stroke_w = 9.0;

    let arc_points = |frac: f32, steps: usize| -> Vec<Pos2> {
        (0..=steps)
            .map(|i| {
                let a = start + sweep * frac * (i as f32 / steps as f32);
                center + egui::vec2(a.cos(), a.sin()) * radius
            })
            .collect()
    };

    // Track.
    painter.add(Shape::line(
        arc_points(1.0, 72),
        Stroke::new(stroke_w, theme::RAISED),
    ));

    // Threshold marks (28 = suspicious, 65 = malicious) sit on the track.
    for (frac, tint) in [(0.28_f32, theme::WARN), (0.65_f32, theme::BAD)] {
        let a = start + sweep * frac;
        let p = center + egui::vec2(a.cos(), a.sin()) * radius;
        painter.circle_filled(p, 2.4, theme::alpha(tint, 230));
    }

    let frac = (score as f32 / 100.0).clamp(0.0, 1.0);
    if frac > 0.0 {
        let steps = ((frac * 72.0).ceil() as usize).max(2);
        let pts = arc_points(frac, steps);
        if let (Some(first), Some(last)) = (pts.first().copied(), pts.last().copied()) {
            if pts.len() >= 2 {
                painter.add(Shape::line(pts, Stroke::new(stroke_w, color)));
                painter.circle_filled(first, stroke_w * 0.5, color);
                painter.circle_filled(last, stroke_w * 0.5, color);
            }
        }
    }

    painter.text(
        Pos2::new(center.x, center.y - 10.0),
        Align2::CENTER_CENTER,
        score.to_string(),
        theme::semibold(38.0),
        theme::TEXT,
    );
    painter.text(
        Pos2::new(center.x, center.y + 20.0),
        Align2::CENTER_CENTER,
        "of 100",
        theme::medium(11.0),
        theme::MUTED,
    );
    painter.text(
        Pos2::new(center.x, center.y + 38.0),
        Align2::CENTER_CENTER,
        "RISK SCORE",
        theme::medium(9.5),
        theme::FAINT,
    );
    response
}

pub fn progress_bar(ui: &mut Ui, fraction: f32, color: Color32) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 8.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(4.0), theme::RAISED);
    let frac = fraction.clamp(0.0, 1.0);
    if frac > 0.0 {
        let fill_width = (width * frac).max(8.0).min(width);
        let fill = Rect::from_min_size(rect.min, Vec2::new(fill_width, rect.height()));
        painter.rect_filled(fill, Rounding::same(4.0), color);
    }
}

pub fn spinner(ui: &mut Ui, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter();
    let center = rect.center();
    let r = size * 0.5 - 2.0;
    painter.circle_stroke(center, r, Stroke::new(2.0_f32, theme::RAISED));
    let time = ui.input(|i| i.time) as f32;
    let a0 = time * 4.2;
    let pts: Vec<Pos2> = (0..=16)
        .map(|i| {
            let a = a0 + (i as f32 / 16.0) * 1.7;
            center + egui::vec2(a.cos(), a.sin()) * r
        })
        .collect();
    painter.add(Shape::line(pts, Stroke::new(2.0_f32, color)));
}

// ---------------------------------------------------------------------------
// Stat tiles
// ---------------------------------------------------------------------------

/// Fixed-size metric tile on the raised surface. Used in the coverage and
/// sandbox pages so rows line up cleanly.
pub fn stat_tile(
    ui: &mut Ui,
    width: f32,
    height: f32,
    label: &str,
    value: &str,
    sub: &str,
    value_color: Option<Color32>,
) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    painter.rect(
        rect,
        Rounding::same(10.0),
        theme::RAISED,
        Stroke::NONE,
    );
    let x = rect.left() + 14.0;
    painter.text(
        Pos2::new(x, rect.top() + 18.0),
        Align2::LEFT_CENTER,
        label,
        theme::medium(9.5),
        theme::FAINT,
    );
    painter.text(
        Pos2::new(x, rect.top() + 44.0),
        Align2::LEFT_CENTER,
        value,
        theme::semibold(19.0),
        value_color.unwrap_or(theme::TEXT),
    );
    let sub_fit = elide(painter, sub, theme::regular(11.0), width - 28.0);
    painter.text(
        Pos2::new(x, rect.top() + 67.0),
        Align2::LEFT_CENTER,
        sub_fit,
        theme::regular(11.0),
        theme::MUTED,
    );
}
