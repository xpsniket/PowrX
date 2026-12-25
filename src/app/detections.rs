//! Detections page: the full rule catalog, searchable and filterable by
//! category. Each row expands to show what the rule inspects and why it
//! matters.

use eframe::egui::{
    self, Align, Align2, CursorIcon, Label, Layout, Pos2, Rect, Response, RichText, Rounding,
    ScrollArea, Sense, Ui, Vec2,
};

use powrx::engine::rules::{RuleDef, RULES};
use powrx::engine::types::Category;

use super::theme;
use super::widgets::{self, ButtonKind, Icon};
use super::App;

const HEADING_SUBTITLE: &str = "The complete detection catalog. Every finding names one of these rules, its weight and the evidence that triggered it.";

impl App {
    pub(super) fn detections_page(&mut self, ui: &mut Ui) {
        ScrollArea::vertical()
            .id_salt("detections-page-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let pill_text = format!("{} RULES", RULES.len());
                widgets::page_heading_with_pill(
                    ui,
                    "Detections",
                    HEADING_SUBTITLE,
                    Some((&pill_text, theme::INFO)),
                );

                // Search and category filters.
                widgets::card(ui, |ui| {
                    let search_w = ui.available_width();
                    widgets::inset(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                            widgets::paint_icon(
                                ui.painter(),
                                rect,
                                Icon::Search,
                                theme::MUTED,
                                1.5,
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.rule_search)
                                    .hint_text("Search by ID, title, engine or reference…")
                                    .font(theme::regular(13.0))
                                    .desired_width((search_w - 100.0).max(120.0))
                                    .frame(false),
                            );
                        });
                    });
                    ui.add_space(10.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                        if widgets::button(
                            ui,
                            "All categories",
                            if self.rule_category.is_none() {
                                ButtonKind::Primary
                            } else {
                                ButtonKind::Secondary
                            },
                            None,
                        )
                        .clicked()
                        {
                            self.rule_category = None;
                        }
                        for category in Category::all() {
                            let selected = self.rule_category == Some(*category);
                            if widgets::button(
                                ui,
                                category.label(),
                                if selected {
                                    ButtonKind::Primary
                                } else {
                                    ButtonKind::Secondary
                                },
                                None,
                            )
                            .clicked()
                            {
                                self.rule_category = if selected { None } else { Some(*category) };
                            }
                        }
                    });
                });

                ui.add_space(14.0);

                let query = self.rule_search.trim().to_lowercase();
                let category_filter = self.rule_category;
                let filtered: Vec<&'static RuleDef> = RULES
                    .iter()
                    .filter(|rule| {
                        category_filter
                            .map(|category| rule.category == category)
                            .unwrap_or(true)
                    })
                    .filter(|rule| rule_matches(rule, &query))
                    .collect();

                let all_open = !filtered.is_empty()
                    && filtered
                        .iter()
                        .all(|rule| self.expanded_rules.contains(rule.id));
                let mut set_all: Option<bool> = None;

                widgets::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Rule catalog ({} of {})",
                                filtered.len(),
                                RULES.len()
                            ))
                            .font(theme::semibold(14.0))
                            .color(theme::TEXT),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if !filtered.is_empty()
                                && widgets::button(
                                    ui,
                                    if all_open { "Collapse all" } else { "Expand all" },
                                    ButtonKind::Ghost,
                                    None,
                                )
                                .clicked()
                            {
                                set_all = Some(!all_open);
                            }
                        });
                    });
                    ui.add_space(6.0);

                    if filtered.is_empty() {
                        ui.add_space(16.0);
                        ui.vertical_centered(|ui| {
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::splat(46.0), Sense::hover());
                            ui.painter().circle_filled(
                                rect.center(),
                                23.0,
                                theme::RAISED,
                            );
                            widgets::paint_icon(
                                ui.painter(),
                                Rect::from_center_size(rect.center(), Vec2::splat(20.0)),
                                Icon::Search,
                                theme::MUTED,
                                1.6,
                            );
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new("No rules match the current filters")
                                    .font(theme::semibold(14.5))
                                    .color(theme::TEXT),
                            );
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new("Try a different search term or clear the category filter.")
                                    .font(theme::regular(12.5))
                                    .color(theme::MUTED),
                            );
                        });
                        ui.add_space(14.0);
                    } else {
                        for (index, rule) in filtered.iter().enumerate() {
                            if index > 0 {
                                widgets::divider(ui);
                            }
                            let open = self.expanded_rules.contains(rule.id);
                            if rule_header(ui, rule, open).clicked() {
                                if open {
                                    self.expanded_rules.remove(rule.id);
                                } else {
                                    self.expanded_rules.insert(rule.id.to_string());
                                }
                            }
                            if open {
                                rule_body(ui, rule);
                            }
                        }
                    }
                });

                if let Some(expand) = set_all {
                    if expand {
                        for rule in &filtered {
                            self.expanded_rules.insert(rule.id.to_string());
                        }
                    } else {
                        for rule in &filtered {
                            self.expanded_rules.remove(rule.id);
                        }
                    }
                }

                ui.add_space(10.0);
                ui.add(
                    Label::new(
                        RichText::new("Weights are additive and capped at 100. A rule with weight 0 is informational and never raises the score on its own.")
                            .font(theme::regular(12.0))
                            .color(theme::FAINT),
                    )
                    .wrap(),
                );
            });
    }
}

fn rule_matches(rule: &RuleDef, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let haystack = format!(
        "{} {} {} {} {} {}",
        rule.id,
        rule.title,
        rule.description,
        rule.engine,
        rule.target,
        rule.category.label()
    )
    .to_lowercase();
    haystack.contains(query) || rule.reference.to_lowercase().contains(query)
}

fn rule_header(ui: &mut Ui, rule: &RuleDef, open: bool) -> Response {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 54.0), Sense::click());
    let response = response.on_hover_cursor(CursorIcon::PointingHand);
    let painter = ui.painter();

    if response.hovered() {
        painter.rect_filled(
            rect.expand2(Vec2::new(-2.0, -1.0)),
            Rounding::same(8.0),
            theme::alpha(theme::RAISED, 115),
        );
    }

    let sev_color = theme::severity_color(rule.severity);
    let dot = Pos2::new(rect.left() + 12.0, rect.center().y);
    painter.circle_filled(dot, 3.6, sev_color);
    let x = rect.left() + 27.0;

    let chevron = Pos2::new(rect.right() - 13.0, rect.center().y);
    widgets::paint_icon(
        painter,
        Rect::from_center_size(chevron, Vec2::splat(14.0)),
        if open {
            Icon::ChevronDown
        } else {
            Icon::ChevronRight
        },
        theme::MUTED,
        1.5,
    );

    let weight_text = if rule.weight == 0 {
        "info".to_string()
    } else {
        format!("+{}", rule.weight)
    };
    let weight_font = theme::mono_medium(11.0);
    let weight_w = painter
        .layout_no_wrap(weight_text.clone(), weight_font.clone(), sev_color)
        .size()
        .x;
    let chip_w = (weight_w + 14.0).ceil();
    let chip_h = 20.0;
    let chip = Rect::from_min_size(
        Pos2::new(rect.right() - 30.0 - chip_w, rect.center().y - chip_h * 0.5),
        Vec2::new(chip_w, chip_h),
    );
    let weight_color = if rule.weight == 0 {
        theme::MUTED
    } else {
        sev_color
    };
    painter.rect_filled(
        chip,
        Rounding::same(6.0),
        if rule.weight == 0 {
            theme::RAISED
        } else {
            theme::alpha(sev_color, 22)
        },
    );
    painter.text(
        chip.center(),
        Align2::CENTER_CENTER,
        weight_text,
        weight_font,
        weight_color,
    );

    let text_right = chip.left() - 12.0;

    let id_font = theme::mono(11.0);
    painter.text(
        Pos2::new(x, rect.top() + 17.0),
        Align2::LEFT_CENTER,
        rule.id,
        id_font.clone(),
        theme::MUTED,
    );
    let id_w = painter
        .layout_no_wrap(rule.id.to_owned(), id_font, theme::MUTED)
        .size()
        .x;
    painter.text(
        Pos2::new(x + id_w + 9.0, rect.top() + 17.0),
        Align2::LEFT_CENTER,
        rule.severity.label(),
        theme::medium(9.5),
        sev_color,
    );

    let title = widgets::elide(
        painter,
        rule.title,
        theme::medium(13.5),
        (text_right - x).max(40.0),
    );
    painter.text(
        Pos2::new(x, rect.top() + 37.0),
        Align2::LEFT_CENTER,
        title,
        theme::medium(13.5),
        theme::TEXT,
    );

    response
}

fn rule_body(ui: &mut Ui, rule: &RuleDef) {
    ui.horizontal_top(|ui| {
        ui.add_space(27.0);
        ui.vertical(|ui| {
            ui.set_width(ui.available_width() - 6.0);
            ui.add(
                Label::new(
                    RichText::new(rule.description)
                        .font(theme::regular(13.0))
                        .color(theme::TEXT),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                meta_pair(ui, "ENGINE", rule.engine);
                meta_pair(ui, "CATEGORY", rule.category.label());
                meta_pair(ui, "TARGET", rule.target);
                if !rule.reference.is_empty() {
                    meta_pair(ui, "REFERENCE", rule.reference);
                }
                if rule.is_informational() {
                    meta_pair(ui, "WEIGHT", "informational");
                } else {
                    meta_pair(ui, "WEIGHT", &format!("+{}", rule.weight));
                }
            });
            ui.add_space(8.0);
        });
    });
}

fn meta_pair(ui: &mut Ui, label: &str, value: &str) {
    ui.label(
        RichText::new(label)
            .font(theme::medium(9.0))
            .color(theme::FAINT),
    );
    ui.label(
        RichText::new(value)
            .font(theme::mono(10.5))
            .color(theme::MUTED),
    );
    ui.add_space(10.0);
}
