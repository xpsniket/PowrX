//! Scan page: drop zone, live worker progress, verdict, findings, coverage and
//! the sandbox receipt.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use eframe::egui::{
    self, Align, Align2, Color32, CursorIcon, Label, Layout, Margin, Pos2, Rect, Response, RichText,
    Rounding, ScrollArea, Sense, Stroke, Ui, Vec2,
};

use powrx::engine::types::*;
use powrx::engine::util::{format_unix_utc, human_bytes};
use powrx::engine::{MALICIOUS_THRESHOLD, SUSPICIOUS_THRESHOLD};
use powrx::sandbox::{
    SandboxError, SandboxErrorKind, SandboxReceipt, SandboxedReport, ENFORCED_BOUNDARIES,
    ENFORCED_BOUNDARIES_NO_JOB,
};

use super::theme;
use super::widgets::{self, ButtonKind, Icon};
use super::App;

// ---------------------------------------------------------------------------
// State shared with the app shell
// ---------------------------------------------------------------------------

pub(crate) enum ScanState {
    Idle,
    Scanning(ScanningJob),
    Done(Box<SandboxedReport>),
    Failed(ScanFailure),
}

pub(crate) struct ScanningJob {
    pub path: PathBuf,
    pub name: String,
    pub percent: u8,
    pub phase: String,
    pub cancel: Arc<AtomicBool>,
    pub cancelling: bool,
}

pub(crate) struct ScanFailure {
    pub path: PathBuf,
    pub kind: SandboxErrorKind,
    pub message: String,
}

pub(crate) enum ScanEvent {
    Progress { percent: u8, phase: String },
    Finished(Result<SandboxedReport, SandboxError>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResultTab {
    Findings,
    Coverage,
    Receipt,
}

const HEADING_SUBTITLE: &str = "Inspect a file for malicious content, hidden executables and disguised types. Every scan runs in a separate worker process.";

impl App {
    pub(super) fn scan_page(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        ScrollArea::vertical()
            .id_salt("scan-page-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                widgets::page_heading_with_pill(
                    ui,
                    "Scan",
                    HEADING_SUBTITLE,
                    Some(("STATIC ANALYSIS · ISOLATED WORKER", theme::INFO)),
                );

                // Move the state out while rendering so page helpers can take
                // `&mut self` without conflicting borrows. Only `Idle` and
                // `Scanning` are put back (a new scan may already have replaced
                // `self.scan`).
                let state = std::mem::replace(&mut self.scan, ScanState::Idle);
                match state {
                    ScanState::Idle => {
                        self.scan_idle(ui, ctx);
                    }
                    ScanState::Scanning(mut job) => {
                        self.scan_scanning(ui, &mut job);
                        self.scan = ScanState::Scanning(job);
                    }
                    ScanState::Done(result) => {
                        let keep = self.scan_done(ui, ctx, &result);
                        if keep {
                            self.scan = ScanState::Done(result);
                        }
                    }
                    ScanState::Failed(failure) => {
                        let keep = self.scan_failed(ui, ctx, &failure);
                        if keep {
                            self.scan = ScanState::Failed(failure);
                        }
                    }
                }
            });
    }
}

// ---------------------------------------------------------------------------
// Idle
// ---------------------------------------------------------------------------

impl App {
    fn scan_idle(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let dragging = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if drop_zone(ui, dragging) {
            self.choose_file(ctx);
        }
        ui.add_space(16.0);
        workflow_steps(ui);
        ui.add_space(16.0);
        honesty_strip(ui);
        ui.add_space(16.0);

        // Quiet capacity note.
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!(
                    "Hard limit {} per file.",
                    human_bytes(MAX_SAMPLE_BYTES)
                ))
                .font(theme::medium(11.0))
                .color(theme::FAINT),
            );
            ui.label(
                RichText::new("Larger files are refused before a copy is staged.")
                    .font(theme::regular(11.0))
                    .color(theme::FAINT),
            );
        });
    }
}

/// Big clickable drop target. Returns true when it was clicked.
fn drop_zone(ui: &mut Ui, dragging: bool) -> bool {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 238.0), Sense::click());
    let response = response.on_hover_cursor(CursorIcon::PointingHand);
    let hovered = response.hovered() || dragging;
    let painter = ui.painter();

    let border = if hovered {
        theme::alpha(theme::INFO, 200)
    } else {
        theme::line(110)
    };
    painter.rect(rect, Rounding::same(16.0), theme::SURFACE, Stroke::new(1.2_f32, border));
    if dragging {
        painter.rect_stroke(
            rect.shrink(5.0),
            Rounding::same(12.0),
            Stroke::new(1.0_f32, theme::alpha(theme::INFO, 80)),
        );
    }

    let cx = rect.center().x;
    let medallion = Pos2::new(cx, rect.top() + 66.0);
    painter.circle_filled(medallion, 29.0, theme::RAISED);
    widgets::paint_icon(
        painter,
        Rect::from_center_size(medallion, Vec2::splat(25.0)),
        Icon::File,
        if hovered { theme::INFO } else { theme::MUTED },
        1.7,
    );

    painter.text(
        Pos2::new(cx, rect.top() + 122.0),
        Align2::CENTER_CENTER,
        "Drop a file to scan",
        theme::semibold(19.0),
        theme::TEXT,
    );
    painter.text(
        Pos2::new(cx, rect.top() + 147.0),
        Align2::CENTER_CENTER,
        "or click anywhere in this panel to choose a file",
        theme::regular(13.0),
        theme::MUTED,
    );

    paint_chip_row(
        painter,
        Pos2::new(cx, rect.top() + 180.0),
        &["Up to 1 GB", "Read-only staging copy", "Never executed"],
    );

    painter.text(
        Pos2::new(cx, rect.bottom() - 22.0),
        Align2::CENTER_CENTER,
        "The host UI never parses sample bytes; it only reads the worker's JSON report.",
        theme::regular(11.0),
        theme::FAINT,
    );

    response.clicked()
}

/// Paint a centered row of small raised chips with the painter only.
fn paint_chip_row(painter: &egui::Painter, center: Pos2, items: &[&str]) {
    let font = theme::medium(10.5);
    let height = 22.0;
    let pad = 9.0;
    let gap = 8.0;
    let widths: Vec<f32> = items
        .iter()
        .map(|text| {
            painter
                .layout_no_wrap((*text).to_owned(), font.clone(), theme::MUTED)
                .size()
                .x
                + pad * 2.0
        })
        .collect();
    let total: f32 =
        widths.iter().sum::<f32>() + gap * items.len().saturating_sub(1) as f32;
    let mut x = center.x - total * 0.5;
    for (text, width) in items.iter().zip(widths) {
        let rect = Rect::from_min_size(
            Pos2::new(x, center.y - height * 0.5),
            Vec2::new(width.ceil(), height),
        );
        painter.rect_filled(rect, Rounding::same(6.0), theme::RAISED);
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            *text,
            font.clone(),
            theme::MUTED,
        );
        x += width + gap;
    }
}

fn workflow_steps(ui: &mut Ui) {
    let steps: [(&str, &str, &str); 3] = [
        (
            "01",
            "Read-only staging",
            "PowrX copies the file to an ephemeral job folder, marks the copy read-only and strips the original path before analysis.",
        ),
        (
            "02",
            "Separate worker process",
            "A fresh worker launched from the same executable parses the copy under a Windows Job Object with time and memory limits.",
        ),
        (
            "03",
            "Explainable report",
            "Every finding names the rule, byte offset and hex evidence. Coverage lists what was inspected — and what was not.",
        ),
    ];
    let gap = 12.0;
    let card_w = ((ui.available_width() - gap * 2.0) / 3.0).floor().max(180.0);
    let inner_w = card_w - 36.0;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        for (num, title, body) in steps {
            egui::Frame::none()
                .fill(theme::SURFACE)
                .stroke(Stroke::new(1.0_f32, theme::line(60)))
                .rounding(Rounding::same(12.0))
                .inner_margin(Margin::same(18.0))
                .show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.set_width(inner_w);
                        ui.set_min_height(118.0);
                        ui.label(
                            RichText::new(num)
                                .font(theme::mono_medium(11.0))
                                .color(theme::INFO),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(title)
                                .font(theme::semibold(14.0))
                                .color(theme::TEXT),
                        );
                        ui.add_space(6.0);
                        ui.add(
                            Label::new(
                                RichText::new(body)
                                    .font(theme::regular(12.5))
                                    .color(theme::MUTED),
                            )
                            .wrap(),
                        );
                    });
                });
        }
    });
}

fn honesty_strip(ui: &mut Ui) {
    widgets::callout(ui, theme::WARN, |ui| {
        widgets::icon_row(ui, Icon::Alert, theme::WARN, |ui| {
            ui.label(
                RichText::new("Process isolation, not kernel isolation.")
                    .font(theme::semibold(12.5))
                    .color(theme::TEXT),
            );
            ui.add_space(2.0);
            ui.add(
                Label::new(
                    RichText::new(
                        "The worker is a separate process under a Job Object, but it shares this OS kernel and network stack with every other process. PowrX never executes the sample: this is static analysis only.",
                    )
                    .font(theme::regular(12.5))
                    .color(theme::MUTED),
                )
                .wrap(),
            );
        });
    });
}

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

impl App {
    fn scan_scanning(&mut self, ui: &mut Ui, job: &mut ScanningJob) {
        widgets::card(ui, |ui| {
            let avail = ui.available_width();
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(Vec2::splat(42.0), Sense::hover());
                ui.painter()
                    .rect_filled(rect, Rounding::same(10.0), theme::RAISED);
                widgets::paint_icon(
                    ui.painter(),
                    Rect::from_center_size(rect.center(), Vec2::splat(21.0)),
                    Icon::File,
                    theme::TEXT,
                    1.7,
                );
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.set_width((avail - 190.0).max(160.0));
                    ui.add_space(1.0);
                    ui.add(
                        Label::new(
                            RichText::new(&job.name)
                                .font(theme::semibold(16.0))
                                .color(theme::TEXT),
                        )
                        .truncate(),
                    );
                    ui.add_space(2.0);
                    let parent = job
                        .path
                        .parent()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default();
                    ui.add(
                        Label::new(
                            RichText::new(format!("in {parent}"))
                                .font(theme::mono(10.5))
                                .color(theme::FAINT),
                        )
                        .truncate(),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let clicked = widgets::button_enabled(
                        ui,
                        if job.cancelling {
                            "Cancelling…"
                        } else {
                            "Cancel scan"
                        },
                        ButtonKind::Secondary,
                        if job.cancelling {
                            None
                        } else {
                            Some(Icon::Cross)
                        },
                        !job.cancelling,
                    )
                    .clicked();
                    if clicked {
                        job.cancelling = true;
                        job.phase = "Cancelling — terminating the worker job…".to_string();
                        job.cancel.store(true, Ordering::SeqCst);
                    }
                });
            });

            ui.add_space(18.0);
            widgets::divider(ui);
            ui.add_space(18.0);

            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("{}%", job.percent))
                        .font(theme::semibold(34.0))
                        .color(theme::TEXT),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    widgets::spinner(ui, 16.0, theme::INFO);
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(if job.cancelling {
                            "Stopping worker"
                        } else {
                            "Worker running"
                        })
                        .font(theme::medium(12.0))
                        .color(theme::MUTED),
                    );
                });
            });

            ui.add_space(6.0);
            widgets::progress_bar(ui, job.percent as f32 / 100.0, theme::INFO);
            ui.add_space(8.0);
            ui.add(
                Label::new(
                    RichText::new(&job.phase)
                        .font(theme::regular(12.5))
                        .color(theme::MUTED),
                )
                .wrap(),
            );

            ui.add_space(18.0);
            widgets::divider(ui);
            ui.add_space(14.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                widgets::tag(ui, "separate worker process");
                widgets::tag(ui, "read-only staged copy");
                widgets::tag(ui, "cancel terminates the job");
                widgets::tag(ui, "static analysis only");
            });
        });

        ui.add_space(12.0);
        ui.add(
            Label::new(
                RichText::new("You can open Sandbox or Detections while the scan runs; progress stays visible in the sidebar. Esc cancels the scan.")
                    .font(theme::regular(12.0))
                    .color(theme::FAINT),
            )
            .wrap(),
        );
    }
}

// ---------------------------------------------------------------------------
// Done: verdict card, tabs and tab bodies
// ---------------------------------------------------------------------------

impl App {
    fn scan_done(&mut self, ui: &mut Ui, ctx: &egui::Context, result: &SandboxedReport) -> bool {
        self.verdict_card(ui, ctx, &result.report);
        ui.add_space(14.0);

        if self.result_tabs(ui, &result.report) {
            // "Scan another file": the state was already moved to Idle.
            self.result_tab = ResultTab::Findings;
            self.expanded_findings.clear();
            return false;
        }

        ui.add_space(14.0);
        match self.result_tab {
            ResultTab::Findings => self.findings_tab(ui, &result.report),
            ResultTab::Coverage => coverage_tab(ui, &result.report),
            ResultTab::Receipt => receipt_tab(ui, &result.report, &result.receipt),
        }
        true
    }

    fn verdict_card(&mut self, ui: &mut Ui, ctx: &egui::Context, report: &ScanReport) {
        let vcolor = theme::verdict_color(report.verdict);
        widgets::card(ui, |ui| {
            let avail = ui.available_width();
            ui.horizontal_top(|ui| {
                let left_w = (avail - 174.0).max(300.0);
                ui.vertical(|ui| {
                    ui.set_width(left_w);
                    ui.label(
                        RichText::new(report.verdict.label())
                            .font(theme::semibold(30.0))
                            .color(vcolor),
                    );
                    ui.add_space(4.0);
                    ui.add(
                        Label::new(
                            RichText::new(&report.summary)
                                .font(theme::regular(14.0))
                                .color(theme::TEXT),
                        )
                        .wrap(),
                    );
                    ui.add_space(14.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                        widgets::label_box(
                            ui,
                            &format!("SCORE {} / 100", report.score),
                            theme::mono_medium(10.5),
                            theme::TEXT,
                            theme::RAISED,
                            23.0,
                            8.0,
                            6.0,
                        );
                        widgets::label_box(
                            ui,
                            &format!(
                                "{} FINDING{}",
                                report.findings.len(),
                                if report.findings.len() == 1 { "" } else { "S" }
                            ),
                            theme::mono_medium(10.5),
                            theme::MUTED,
                            theme::RAISED,
                            23.0,
                            8.0,
                            6.0,
                        );
                        if report.trusted_override {
                            widgets::status_pill(ui, "Trust-list override", theme::OK);
                        }
                        if let Some(hash) = &report.hash_match {
                            let (label, color) = match hash.disposition {
                                HashDisposition::Malicious => ("Blocklist hit", theme::BAD),
                                HashDisposition::Trusted => ("Trust-list hit", theme::OK),
                            };
                            widgets::status_pill(ui, label, color);
                        }
                        if report.type_info.mismatch.is_some() {
                            widgets::status_pill(ui, "Extension mismatch", theme::WARN);
                        }
                    });
                });
                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                    ui.vertical(|ui| {
                        widgets::score_gauge(ui, report.score, report.verdict);
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new(format!(
                                "Suspicious ≥ {} · Malicious ≥ {}",
                                SUSPICIOUS_THRESHOLD, MALICIOUS_THRESHOLD
                            ))
                            .font(theme::medium(10.0))
                            .color(theme::FAINT),
                        );
                    });
                });
            });

            ui.add_space(16.0);
            widgets::divider(ui);
            ui.add_space(12.0);

            // File identity line.
            let modified = match report.modified_unix {
                Some(ts) => format!("modified {}", format_unix_utc(ts)),
                None => "modification time unavailable".to_string(),
            };
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                let (rect, _) = ui.allocate_exact_size(Vec2::new(14.0, 16.0), Sense::hover());
                widgets::paint_icon(ui.painter(), rect, Icon::File, theme::MUTED, 1.4);
                ui.label(
                    RichText::new(&report.file_name)
                        .font(theme::medium(12.5))
                        .color(theme::TEXT),
                );
                ui.label(
                    RichText::new(format!(
                        "· {} · {} · {modified}",
                        human_bytes(report.size_bytes),
                        report.type_info.label
                    ))
                    .font(theme::regular(12.5))
                    .color(theme::MUTED),
                );
            });

            ui.add_space(10.0);

            // SHA-256 with copy button.
            let copied = self
                .copied_hash_at
                .map(|at| at.elapsed().as_millis() < 1800)
                .unwrap_or(false);
            ui.horizontal(|ui| {
                ui.add_space(1.0);
                ui.label(
                    RichText::new("SHA-256")
                        .font(theme::medium(10.0))
                        .color(theme::FAINT),
                );
                ui.add_space(4.0);
                ui.add(
                    Label::new(
                        RichText::new(&report.sha256)
                            .font(theme::mono(12.0))
                            .color(theme::TEXT),
                    )
                    .selectable(true),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let label = if copied { "Copied" } else { "Copy" };
                    let clicked = widgets::button(
                        ui,
                        label,
                        ButtonKind::Secondary,
                        Some(if copied { Icon::Check } else { Icon::Copy }),
                    )
                    .clicked();
                    if clicked {
                        self.copy_text(report.sha256.clone(), ctx);
                    }
                });
            });

            // Hash-intel and trust-override callouts.
            if report.trusted_override {
                ui.add_space(12.0);
                let detail = report
                    .hash_match
                    .as_ref()
                    .map(|h| format!("{} — {} ({})", h.label, h.source, h.layer))
                    .unwrap_or_else(|| "local trust list".to_string());
                hash_callout(
                    ui,
                    theme::OK,
                    "Local trust-list override applied",
                    format!(
                        "{detail}. Heuristic findings are still listed below, but the heuristic score is forced to 0. A trust entry never overrides a malicious hash match."
                    ),
                );
            }
            if let Some(hash) = &report.hash_match {
                match hash.disposition {
                    HashDisposition::Malicious => {
                        ui.add_space(12.0);
                        hash_callout(
                            ui,
                            theme::BAD,
                            "Exact SHA-256 blocklist match",
                            format!(
                                "{} — {} ({}). This verdict is decided by an exact digest match, not by heuristic weights.",
                                hash.label, hash.source, hash.layer
                            ),
                        );
                    }
                    HashDisposition::Trusted if !report.trusted_override => {
                        ui.add_space(12.0);
                        hash_callout(
                            ui,
                            theme::INFO,
                            "Trust-list hash matched, malicious signature takes precedence",
                            format!(
                                "{} — {} ({}). Because a malicious signature also matched, the trust override was not applied.",
                                hash.label, hash.source, hash.layer
                            ),
                        );
                    }
                    HashDisposition::Trusted => {}
                }
            }
        });
    }

    /// Draw the Findings / Coverage / Job receipt tabs. Returns true when
    /// "Scan another file" was clicked.
    fn result_tabs(&mut self, ui: &mut Ui, report: &ScanReport) -> bool {
        let mut chosen: Option<ResultTab> = None;
        let mut scan_another = false;
        ui.horizontal(|ui| {
            if tab_item(
                ui,
                "Findings",
                Some(report.findings.len()),
                self.result_tab == ResultTab::Findings,
            )
            .clicked()
            {
                chosen = Some(ResultTab::Findings);
            }
            if tab_item(
                ui,
                "Coverage",
                Some(report.coverage.layers.len()),
                self.result_tab == ResultTab::Coverage,
            )
            .clicked()
            {
                chosen = Some(ResultTab::Coverage);
            }
            if tab_item(
                ui,
                "Job receipt",
                None,
                self.result_tab == ResultTab::Receipt,
            )
            .clicked()
            {
                chosen = Some(ResultTab::Receipt);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::button(
                    ui,
                    "Scan another file",
                    ButtonKind::Secondary,
                    Some(Icon::ArrowRight),
                )
                .clicked()
                {
                    scan_another = true;
                }
            });
        });
        if let Some(tab) = chosen {
            self.result_tab = tab;
        }
        // One hairline under the whole tab row.
        let (rect, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
        ui.painter()
            .rect_filled(rect, Rounding::ZERO, theme::line(55));
        scan_another
    }

    fn findings_tab(&mut self, ui: &mut Ui, report: &ScanReport) {
        if report.findings.is_empty() {
            widgets::card(ui, |ui| {
                ui.add_space(10.0);
                ui.vertical_centered(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(54.0), Sense::hover());
                    let tint = theme::verdict_color(report.verdict);
                    ui.painter()
                        .circle_filled(rect.center(), 27.0, theme::alpha(tint, 22));
                    widgets::paint_icon(
                        ui.painter(),
                        Rect::from_center_size(rect.center(), Vec2::splat(25.0)),
                        Icon::Check,
                        tint,
                        1.8,
                    );
                    ui.add_space(12.0);
                    ui.label(
                        RichText::new("No detection rules matched")
                            .font(theme::semibold(16.0))
                            .color(theme::TEXT),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(&report.summary)
                            .font(theme::regular(13.0))
                            .color(theme::MUTED),
                    );
                });
                ui.add_space(10.0);

                if !report.coverage.caveats.is_empty() {
                    ui.add_space(8.0);
                    let mut review = false;
                    widgets::callout(ui, theme::WARN, |ui| {
                        ui.horizontal(|ui| {
                            widgets::icon_row(ui, Icon::Alert, theme::WARN, |ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "{} coverage caveat{} — some content was not inspected.",
                                        report.coverage.caveats.len(),
                                        if report.coverage.caveats.len() == 1 { "" } else { "s" }
                                    ))
                                    .font(theme::medium(12.5))
                                    .color(theme::TEXT),
                                );
                                ui.add_space(2.0);
                                ui.add(
                                    Label::new(
                                        RichText::new("A Clean verdict only covers the views that were actually scanned.")
                                            .font(theme::regular(12.0))
                                            .color(theme::MUTED),
                                    )
                                    .wrap(),
                                );
                            });
                            if widgets::button(ui, "Review coverage", ButtonKind::Secondary, None)
                                .clicked()
                            {
                                review = true;
                            }
                        });
                    });
                    if review {
                        self.result_tab = ResultTab::Coverage;
                    }
                }
            });
            return;
        }

        let all_open = report
            .findings
            .iter()
            .all(|f| self.expanded_findings.contains(&f.rule_id));
        let mut set_all: Option<bool> = None;

        widgets::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Findings ({})", report.findings.len()))
                        .font(theme::semibold(14.0))
                        .color(theme::TEXT),
                );
                ui.label(
                    RichText::new("additive weights, capped at 100")
                        .font(theme::regular(12.0))
                        .color(theme::MUTED),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if widgets::button(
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
            ui.add_space(4.0);

            for (index, finding) in report.findings.iter().enumerate() {
                if index > 0 {
                    widgets::divider(ui);
                }
                let open = self.expanded_findings.contains(&finding.rule_id);
                if finding_header(ui, finding, open).clicked() {
                    if open {
                        self.expanded_findings.remove(&finding.rule_id);
                    } else {
                        self.expanded_findings.insert(finding.rule_id.clone());
                    }
                }
                if open {
                    finding_body(ui, finding);
                }
            }
        });

        if let Some(expand) = set_all {
            if expand {
                for finding in &report.findings {
                    self.expanded_findings.insert(finding.rule_id.clone());
                }
            } else {
                self.expanded_findings.clear();
            }
        }

        ui.add_space(10.0);
        ui.add(
            Label::new(
                RichText::new("Click a finding to inspect its byte-level evidence and the rule behind it. Verdicts with a hash match are decided by the exact SHA-256, not by the weights.")
                    .font(theme::regular(12.0))
                    .color(theme::FAINT),
            )
            .wrap(),
        );
    }
}

fn tab_item(ui: &mut Ui, label: &str, count: Option<usize>, selected: bool) -> Response {
    let font = if selected {
        theme::semibold(13.5)
    } else {
        theme::medium(13.5)
    };
    let measure = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), theme::TEXT)
        .size();
    let count_text = count.map(|c| c.to_string());
    let count_font = theme::mono_medium(10.0);
    let count_w = count_text
        .as_ref()
        .map(|c| {
            ui.painter()
                .layout_no_wrap(c.clone(), count_font.clone(), theme::MUTED)
                .size()
                .x
                + 11.0
        })
        .unwrap_or(0.0);
    let pad_x = 9.0;
    let width = pad_x * 2.0
        + measure.x
        + if count_text.is_some() {
            6.0 + count_w + 4.0
        } else {
            0.0
        };
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width.ceil(), 38.0), Sense::click());
    let response = response.on_hover_cursor(CursorIcon::PointingHand);
    let hovered = response.hovered();
    let painter = ui.painter();
    let fg = if selected || hovered {
        theme::TEXT
    } else {
        theme::MUTED
    };
    painter.text(
        Pos2::new(rect.left() + pad_x, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font,
        fg,
    );
    if let Some(text) = count_text {
        let chip = Rect::from_min_size(
            Pos2::new(
                rect.left() + pad_x + measure.x + 6.0,
                rect.center().y - 9.0,
            ),
            Vec2::new(count_w, 18.0),
        );
        painter.rect_filled(chip, Rounding::same(5.0), theme::RAISED);
        painter.text(
            chip.center(),
            Align2::CENTER_CENTER,
            text,
            count_font,
            if selected { theme::MUTED } else { theme::FAINT },
        );
    }
    if selected {
        let bar = Rect::from_min_size(
            Pos2::new(rect.left() + 6.0, rect.bottom() - 2.0),
            Vec2::new(rect.width() - 12.0, 2.0),
        );
        painter.rect_filled(bar, Rounding::same(1.0), theme::INFO);
    }
    response
}

fn hash_callout(ui: &mut Ui, color: Color32, title: &str, body: String) {
    widgets::callout(ui, color, |ui| {
        widgets::icon_row(ui, Icon::Alert, color, |ui| {
            ui.label(
                RichText::new(title)
                    .font(theme::semibold(12.5))
                    .color(theme::TEXT),
            );
            ui.add_space(2.0);
            ui.add(
                Label::new(
                    RichText::new(body)
                        .font(theme::regular(12.5))
                        .color(theme::MUTED),
                )
                .wrap(),
            );
        });
    });
}

fn finding_header(ui: &mut Ui, finding: &Finding, open: bool) -> Response {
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

    let sev_color = theme::severity_color(finding.severity);
    let dot = Pos2::new(rect.left() + 12.0, rect.center().y);
    painter.circle_filled(dot, 3.6, sev_color);

    let x = rect.left() + 27.0;

    // Right: chevron then weight chip.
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

    let weight_text = if finding.weight == 0 {
        "info".to_string()
    } else {
        format!("+{}", finding.weight)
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
    let weight_color = if finding.weight == 0 {
        theme::MUTED
    } else {
        sev_color
    };
    painter.rect_filled(
        chip,
        Rounding::same(6.0),
        if finding.weight == 0 {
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

    // Line 1: rule id + severity.
    let id_font = theme::mono(11.0);
    painter.text(
        Pos2::new(x, rect.top() + 17.0),
        Align2::LEFT_CENTER,
        &finding.rule_id,
        id_font.clone(),
        theme::MUTED,
    );
    let id_w = painter
        .layout_no_wrap(finding.rule_id.clone(), id_font, theme::MUTED)
        .size()
        .x;
    painter.text(
        Pos2::new(x + id_w + 9.0, rect.top() + 17.0),
        Align2::LEFT_CENTER,
        finding.severity.label(),
        theme::medium(9.5),
        sev_color,
    );

    // Line 2: title (elided if very long).
    let title = widgets::elide(
        painter,
        &finding.title,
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

fn finding_body(ui: &mut Ui, finding: &Finding) {
    ui.horizontal_top(|ui| {
        ui.add_space(27.0);
        ui.vertical(|ui| {
            ui.set_width(ui.available_width() - 6.0);

            ui.add(
                Label::new(
                    RichText::new(&finding.detail)
                        .font(theme::regular(13.0))
                        .color(theme::TEXT),
                )
                .wrap(),
            );
            ui.add_space(10.0);

            widgets::inset(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.label(
                        RichText::new("EVIDENCE")
                            .font(theme::medium(9.5))
                            .color(theme::FAINT),
                    );
                    ui.add(
                        Label::new(
                            RichText::new(&finding.evidence.layer)
                                .font(theme::mono(11.5))
                                .color(theme::TEXT),
                        )
                        .wrap(),
                    );
                    if let Some(offset) = finding.evidence.offset {
                        let length = finding
                            .evidence
                            .length
                            .map(|l| format!(" · length {l} B"))
                            .unwrap_or_default();
                        ui.label(
                            RichText::new(format!("· offset 0x{offset:x}{length}"))
                                .font(theme::mono(11.0))
                                .color(theme::MUTED),
                        );
                    }
                });

                if finding.evidence.hex.is_some() || finding.evidence.ascii.is_some() {
                    ui.add_space(10.0);
                    if let Some(hex) = &finding.evidence.hex {
                        ui.label(
                            RichText::new("HEX")
                                .font(theme::medium(9.0))
                                .color(theme::FAINT),
                        );
                        ui.add_space(2.0);
                        ui.add(
                            Label::new(
                                RichText::new(hex)
                                    .font(theme::mono(12.0))
                                    .color(theme::TEXT),
                            )
                            .selectable(true)
                            .wrap(),
                        );
                    }
                    if let Some(ascii) = &finding.evidence.ascii {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("ASCII")
                                .font(theme::medium(9.0))
                                .color(theme::FAINT),
                        );
                        ui.add_space(2.0);
                        ui.add(
                            Label::new(
                                RichText::new(ascii)
                                    .font(theme::mono(12.0))
                                    .color(theme::MUTED),
                            )
                            .selectable(true)
                            .wrap(),
                        );
                    }
                } else {
                    ui.add_space(6.0);
                    ui.add(
                        Label::new(
                            RichText::new("Structural finding: there is no single byte window. The evidence layer above is the view that triggered it.")
                                .font(theme::regular(12.0))
                                .color(theme::MUTED),
                        )
                        .wrap(),
                    );
                }
            });

            ui.add_space(10.0);
            ui.add(
                Label::new(
                    RichText::new(&finding.description)
                        .font(theme::regular(12.5))
                        .color(theme::MUTED),
                )
                .wrap(),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(5.0, 4.0);
                meta_pair(ui, "ENGINE", &finding.engine);
                meta_pair(ui, "CATEGORY", finding.category.label());
                meta_pair(ui, "WEIGHT", &format!("+{}", finding.weight));
                meta_pair(ui, "TECHNIQUE", &finding.technique);
            });
            ui.add_space(12.0);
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

// ---------------------------------------------------------------------------
// Coverage tab
// ---------------------------------------------------------------------------

fn coverage_tab(ui: &mut Ui, report: &ScanReport) {
    let cov = &report.coverage;

    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            widgets::overline(ui, "RAW-BYTE STATISTICS");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(format!(
                        "{} inspected view{} · {} total bytes",
                        cov.layers.len(),
                        if cov.layers.len() == 1 { "" } else { "s" },
                        human_bytes(cov.total_view_bytes)
                    ))
                    .font(theme::regular(11.5))
                    .color(theme::MUTED),
                );
            });
        });
        ui.add_space(10.0);

        let gap = 12.0;
        let tile_w = ((ui.available_width() - gap * 3.0) / 4.0).floor().max(120.0);
        let tile_h = 88.0;
        let full_coverage = cov.raw_coverage_percent >= 99.995;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            widgets::stat_tile(
                ui,
                tile_w,
                tile_h,
                "RAW COVERAGE",
                &format!("{:.2}%", cov.raw_coverage_percent),
                &format!(
                    "{} / {} bytes",
                    human_bytes(cov.raw_bytes_scanned),
                    human_bytes(cov.raw_bytes_total)
                ),
                Some(if full_coverage { theme::OK } else { theme::WARN }),
            );
            widgets::stat_tile(
                ui,
                tile_w,
                tile_h,
                "BYTE ENTROPY",
                &format!("{:.2}", cov.entropy),
                &format!(
                    "bits/byte · peak {:.2} at 0x{:x}",
                    cov.max_block_entropy, cov.max_block_offset
                ),
                None,
            );
            widgets::stat_tile(
                ui,
                tile_w,
                tile_h,
                "ONE BITS",
                &format!("{:.1}%", cov.ones_percent),
                &format!("{} ones · {} B blocks", group_digits(cov.ones), cov.block_size),
                None,
            );
            widgets::stat_tile(
                ui,
                tile_w,
                tile_h,
                "PRINTABLE BYTES",
                &format!("{:.1}%", cov.printable_percent),
                &format!("{:.1}% zero bytes", cov.zero_percent),
                None,
            );
        });
        ui.add_space(8.0);
        ui.add(
            Label::new(
                RichText::new("Statistics cover the raw file bytes only. Extracted, decompressed and decoded views are listed below; derived bytes never count toward raw coverage.")
                    .font(theme::regular(11.5))
                    .color(theme::FAINT),
            )
            .wrap(),
        );
    });

    ui.add_space(14.0);

    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("Inspected views ({})", cov.layers.len()))
                    .font(theme::semibold(14.0))
                    .color(theme::TEXT),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("{} derived", human_bytes(cov.derived_bytes)))
                        .font(theme::regular(11.5))
                        .color(theme::MUTED),
                );
            });
        });
        ui.add_space(6.0);

        if cov.layers.is_empty() {
            ui.label(
                RichText::new("No views were registered for this scan.")
                    .font(theme::regular(12.5))
                    .color(theme::MUTED),
            );
        } else {
            for layer in &cov.layers {
                layer_row(ui, layer);
            }
        }
    });

    ui.add_space(14.0);

    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Coverage caveats")
                    .font(theme::semibold(14.0))
                    .color(theme::TEXT),
            );
            if cov.caveats.is_empty() {
                widgets::label_box(
                    ui,
                    "NONE",
                    theme::mono_medium(9.5),
                    theme::OK,
                    theme::alpha(theme::OK, 20),
                    20.0,
                    7.0,
                    5.0,
                );
            } else {
                widgets::label_box(
                    ui,
                    &format!("{} CAVEAT{}", cov.caveats.len(), if cov.caveats.len() == 1 { "" } else { "S" }),
                    theme::mono_medium(9.5),
                    theme::WARN,
                    theme::alpha(theme::WARN, 20),
                    20.0,
                    7.0,
                    5.0,
                );
            }
        });
        ui.add_space(8.0);
        if cov.caveats.is_empty() {
            widgets::icon_row(ui, Icon::Check, theme::OK, |ui| {
                ui.add(
                    Label::new(
                        RichText::new("No caveats. Every layer that was opened was scanned within the engine's limits.")
                            .font(theme::regular(13.0))
                            .color(theme::MUTED),
                    )
                    .wrap(),
                );
            });
        } else {
            ui.add(
                Label::new(
                    RichText::new("Caveats mark content that was not inspected: encrypted or oversized entries, unsupported filters, unreadable parts or parser limits. A Clean verdict covers only the layers marked Scanned.")
                        .font(theme::regular(12.5))
                        .color(theme::MUTED),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            for (index, caveat) in cov.caveats.iter().enumerate() {
                if index > 0 {
                    ui.add_space(8.0);
                }
                widgets::icon_row(ui, Icon::Alert, theme::WARN, |ui| {
                    ui.add(
                        Label::new(
                            RichText::new(caveat)
                                .font(theme::regular(12.5))
                                .color(theme::TEXT),
                        )
                        .wrap(),
                    );
                });
            }
        }
    });

    if !report.notes.is_empty() {
        ui.add_space(14.0);
        widgets::card(ui, |ui| {
            widgets::section_title(ui, "Analysis notes");
            ui.add_space(8.0);
            for (index, note) in report.notes.iter().enumerate() {
                if index > 0 {
                    ui.add_space(8.0);
                }
                widgets::icon_row(ui, Icon::Alert, theme::FAINT, |ui| {
                    ui.add(
                        Label::new(
                            RichText::new(note)
                                .font(theme::regular(12.5))
                                .color(theme::MUTED),
                        )
                        .wrap(),
                    );
                });
            }
        });
    }
}

fn group_digits(n: u64) -> String {
    let raw = n.to_string();
    let mut out = String::with_capacity(raw.len() + raw.len() / 3);
    let bytes = raw.as_bytes();
    for (index, ch) in bytes.iter().enumerate() {
        if index > 0 && (bytes.len() - index) % 3 == 0 {
            out.push(',');
        }
        out.push(*ch as char);
    }
    out
}

fn layer_row(ui: &mut Ui, layer: &LayerReport) {
    let width = ui.available_width();
    let height = if layer.note.is_some() { 54.0 } else { 34.0 };
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    let tint = match layer.status {
        LayerStatus::Scanned => theme::OK,
        LayerStatus::Partial => theme::WARN,
        LayerStatus::Skipped => theme::FAINT,
    };
    let indent = 4.0 + layer.depth as f32 * 18.0;
    let dot_x = rect.left() + indent + 4.0;
    let name_x = rect.left() + indent + 15.0;
    let name_y = rect.top() + 17.0;

    let bytes_text = human_bytes(layer.bytes);
    let bytes_font = theme::mono(11.0);
    let bytes_w = painter
        .layout_no_wrap(bytes_text.clone(), bytes_font.clone(), theme::MUTED)
        .size()
        .x;
    let bytes_right = rect.right() - 6.0;

    let chip_text = format!("{} · {}", layer.status.label(), layer.kind);
    let chip_font = theme::mono(10.0);
    let chip_text_w = painter
        .layout_no_wrap(chip_text.clone(), chip_font.clone(), theme::MUTED)
        .size()
        .x;
    let chip_w = (chip_text_w + 14.0).ceil();
    let chip_h = 19.0;
    let chip_left = bytes_right - bytes_w - 10.0 - chip_w;
    let name_right = chip_left - 10.0;

    painter.circle_filled(Pos2::new(dot_x, name_y), 3.3, tint);

    let name_font = theme::mono(12.0);
    let name_value = widgets::elide(
        painter,
        &layer.name,
        name_font.clone(),
        (name_right - name_x).max(40.0),
    );
    painter.text(
        Pos2::new(name_x, name_y),
        Align2::LEFT_CENTER,
        name_value,
        name_font,
        if layer.status == LayerStatus::Skipped {
            theme::MUTED
        } else {
            theme::TEXT
        },
    );
    painter.text(
        Pos2::new(bytes_right, name_y),
        Align2::RIGHT_CENTER,
        bytes_text,
        bytes_font,
        theme::MUTED,
    );

    let chip = Rect::from_min_size(
        Pos2::new(chip_left, name_y - chip_h * 0.5),
        Vec2::new(chip_w, chip_h),
    );
    painter.rect_filled(chip, Rounding::same(5.0), theme::RAISED);
    painter.text(
        chip.center(),
        Align2::CENTER_CENTER,
        chip_text,
        chip_font,
        if layer.status == LayerStatus::Partial {
            theme::WARN
        } else {
            theme::MUTED
        },
    );

    if let Some(note) = &layer.note {
        let note_font = theme::regular(11.5);
        let note_text = widgets::elide(
            painter,
            note,
            note_font.clone(),
            (rect.right() - name_x - 8.0).max(40.0),
        );
        painter.text(
            Pos2::new(name_x, rect.top() + 38.0),
            Align2::LEFT_CENTER,
            note_text,
            note_font,
            theme::MUTED,
        );
    }

    painter.line_segment(
        [
            Pos2::new(rect.left() + 4.0, rect.bottom() - 0.5),
            Pos2::new(rect.right() - 4.0, rect.bottom() - 0.5),
        ],
        Stroke::new(1.0_f32, theme::line(36)),
    );
}

// ---------------------------------------------------------------------------
// Receipt tab
// ---------------------------------------------------------------------------

fn enforced_boundaries(job_object_assigned: bool) -> &'static [&'static str] {
    if job_object_assigned {
        ENFORCED_BOUNDARIES
    } else {
        ENFORCED_BOUNDARIES_NO_JOB
    }
}

fn receipt_tab(ui: &mut Ui, report: &ScanReport, receipt: &SandboxReceipt) {
    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                widgets::section_title(ui, "Job receipt");
                ui.add_space(2.0);
                ui.add(
                    Label::new(
                        RichText::new("Generated by the host for this scan. It records what was enforced — and what was not.")
                            .font(theme::regular(12.5))
                            .color(theme::MUTED),
                    )
                    .wrap(),
                );
            });
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                if receipt.job_object_assigned {
                    widgets::status_pill(ui, "Job Object assigned", theme::OK);
                } else {
                    widgets::status_pill(ui, "Process fallback · no Job Object", theme::WARN);
                }
            });
        });
        ui.add_space(14.0);
        widgets::divider(ui);
        ui.add_space(14.0);

        kv_row(ui, "JOB ID", &receipt.job_id, true, theme::TEXT);
        ui.add_space(8.0);

        let worker = format!(
            "pid {} · {}",
            receipt
                .worker_pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            receipt.worker_exe
        );
        kv_row(ui, "WORKER", &worker, true, theme::TEXT);
        ui.add_space(8.0);

        let run_state = format!(
            "{} ms · exit code {} · timed out: {} · cancelled: {}",
            receipt.duration_ms,
            receipt
                .worker_exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "none".to_string()),
            yes_no(receipt.timed_out),
            yes_no(receipt.cancelled)
        );
        kv_row(ui, "RUN", &run_state, false, theme::TEXT);
        ui.add_space(8.0);

        let cleanup = format!(
            "staging removed: {} · stdout protocol ok: {}",
            yes_no(receipt.staging_removed),
            yes_no(receipt.stdout_protocol_ok)
        );
        kv_row(
            ui,
            "CLEANUP",
            &cleanup,
            false,
            if receipt.staging_removed {
                theme::TEXT
            } else {
                theme::WARN
            },
        );
        ui.add_space(8.0);

        let source = match report.modified_unix {
            Some(ts) => format!("sample modified {} · file name passed: {}", format_unix_utc(ts), report.file_name),
            None => format!("sample modification time unavailable · file name passed: {}", report.file_name),
        };
        kv_row(ui, "REQUEST", &source, false, theme::MUTED);
        ui.add_space(12.0);

        ui.label(
            RichText::new(format!(
                "WALL {} s · CPU {} s · MEMORY {} · ACTIVE PROCESSES {}",
                receipt.limits.wall_timeout_ms / 1000,
                receipt.limits.cpu_limit_ms / 1000,
                human_bytes(receipt.limits.memory_limit_bytes),
                receipt.limits.active_process_limit
            ))
            .font(theme::medium(10.0))
            .color(theme::FAINT),
        );

        if let Some(stderr) = &receipt.stderr_excerpt {
            ui.add_space(12.0);
            widgets::inset(ui, |ui| {
                ui.label(
                    RichText::new("WORKER STDERR EXCERPT")
                        .font(theme::medium(9.0))
                        .color(theme::FAINT),
                );
                ui.add_space(4.0);
                ui.add(
                    Label::new(
                        RichText::new(stderr)
                            .font(theme::mono(11.0))
                            .color(theme::MUTED),
                    )
                    .selectable(true)
                    .wrap(),
                );
            });
        }
    });

    ui.add_space(14.0);

    let enforced = enforced_boundaries(receipt.job_object_assigned);
    widgets::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("Enforced for this job ({})", enforced.len()))
                    .font(theme::semibold(14.0))
                    .color(theme::TEXT),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(if receipt.job_object_assigned {
                        "Windows Job Object active"
                    } else {
                        "Process-level controls only"
                    })
                    .font(theme::regular(11.5))
                    .color(theme::MUTED),
                );
            });
        });
        ui.add_space(10.0);
        for (index, item) in enforced.iter().enumerate() {
            if index > 0 {
                ui.add_space(9.0);
            }
            widgets::icon_row(ui, Icon::Check, theme::OK, |ui| {
                ui.add(
                    Label::new(
                        RichText::new(*item)
                            .font(theme::regular(12.5))
                            .color(theme::TEXT),
                    )
                    .wrap(),
                );
            });
        }
    });

    ui.add_space(14.0);

    widgets::callout(ui, theme::WARN, |ui| {
        widgets::icon_row(ui, Icon::Alert, theme::WARN, |ui| {
            ui.label(
                RichText::new("Not enforced — by design")
                    .font(theme::semibold(13.5))
                    .color(theme::TEXT),
            );
            ui.add_space(3.0);
            ui.add(
                Label::new(
                    RichText::new("This is process isolation, not kernel isolation. A user-mode application cannot detach itself from the OS kernel, so these claims would be false:")
                        .font(theme::regular(12.5))
                        .color(theme::MUTED),
                )
                .wrap(),
            );
            ui.add_space(10.0);
            for (index, item) in receipt.not_enforced.iter().enumerate() {
                if index > 0 {
                    ui.add_space(8.0);
                }
                widgets::icon_row(ui, Icon::Cross, theme::WARN, |ui| {
                    ui.add(
                        Label::new(
                            RichText::new(item)
                                .font(theme::regular(12.5))
                                .color(theme::MUTED),
                        )
                        .wrap(),
                    );
                });
            }
        });
    });
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

fn kv_row(ui: &mut Ui, label: &str, value: &str, mono: bool, color: Color32) {
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(98.0);
            ui.add_space(2.0);
            ui.label(
                RichText::new(label)
                    .font(theme::medium(9.5))
                    .color(theme::FAINT),
            );
        });
        ui.vertical(|ui| {
            ui.set_width(ui.available_width());
            let text = if mono {
                RichText::new(value).font(theme::mono(11.5)).color(color)
            } else {
                RichText::new(value).font(theme::regular(12.5)).color(color)
            };
            let mut label = Label::new(text).wrap();
            if mono {
                label = label.selectable(true);
            }
            ui.add(label);
        });
    });
}

// ---------------------------------------------------------------------------
// Failed / cancelled
// ---------------------------------------------------------------------------

impl App {
    fn scan_failed(&mut self, ui: &mut Ui, ctx: &egui::Context, failure: &ScanFailure) -> bool {
        let cancelled = failure.kind == SandboxErrorKind::Cancelled;
        let (title, color, icon) = match failure.kind {
            SandboxErrorKind::Input => ("File could not be read", theme::WARN, Icon::Alert),
            SandboxErrorKind::TooLarge => ("File is too large to scan", theme::WARN, Icon::Alert),
            SandboxErrorKind::Timeout => ("Scan timed out", theme::WARN, Icon::Clock),
            SandboxErrorKind::Cancelled => ("Scan cancelled", theme::INFO, Icon::Cross),
            SandboxErrorKind::Isolation => ("Worker could not be isolated", theme::BAD, Icon::Lock),
            SandboxErrorKind::Worker => ("Worker process failed", theme::BAD, Icon::Alert),
            SandboxErrorKind::Io => ("Staging the sample failed", theme::WARN, Icon::Alert),
            SandboxErrorKind::Internal => ("Scan could not start", theme::BAD, Icon::Alert),
        };

        let mut retry = false;
        let mut choose = false;

        widgets::card(ui, |ui| {
            widgets::icon_row(ui, icon, color, |ui| {
                ui.add_space(1.0);
                ui.label(
                    RichText::new(title)
                        .font(theme::semibold(18.0))
                        .color(theme::TEXT),
                );
                ui.add_space(4.0);
                ui.add(
                    Label::new(
                        RichText::new(&failure.message)
                            .font(theme::regular(13.5))
                            .color(theme::TEXT),
                    )
                    .wrap(),
                );
                ui.add_space(6.0);
                ui.add(
                    Label::new(
                        RichText::new(format!("File: {}", failure.path.display()))
                            .font(theme::mono(11.0))
                            .color(theme::MUTED),
                    )
                    .wrap(),
                );
                ui.add_space(16.0);

                ui.horizontal(|ui| {
                    let primary_label = if cancelled {
                        "Choose another file"
                    } else {
                        "Try again"
                    };
                    let primary_icon = if cancelled { Icon::File } else { Icon::Refresh };
                    if widgets::button(ui, primary_label, ButtonKind::Primary, Some(primary_icon))
                        .clicked()
                    {
                        if cancelled {
                            choose = true;
                        } else {
                            retry = true;
                        }
                    }
                    let secondary_label = if cancelled {
                        "Try again"
                    } else {
                        "Choose another file"
                    };
                    let secondary_icon = if cancelled { Icon::Refresh } else { Icon::File };
                    if widgets::button(
                        ui,
                        secondary_label,
                        ButtonKind::Secondary,
                        Some(secondary_icon),
                    )
                    .clicked()
                    {
                        if cancelled {
                            retry = true;
                        } else {
                            choose = true;
                        }
                    }
                });

                if failure.kind == SandboxErrorKind::Isolation {
                    ui.add_space(14.0);
                    widgets::callout(ui, theme::WARN, |ui| {
                        widgets::icon_row(ui, Icon::Alert, theme::WARN, |ui| {
                            ui.add(
                                Label::new(
                                    RichText::new("PowrX does not fall back to reading or parsing the file without its isolation boundary. The scan was refused.")
                                        .font(theme::regular(12.5))
                                        .color(theme::MUTED),
                                )
                                .wrap(),
                            );
                        });
                    });
                }
                if cancelled {
                    ui.add_space(14.0);
                    ui.add(
                        Label::new(
                            RichText::new("The worker job was terminated and the scan result was discarded. Any staged copy is removed when the job ends.")
                                .font(theme::regular(12.0))
                                .color(theme::MUTED),
                        )
                        .wrap(),
                    );
                }
            });
        });

        ui.add_space(14.0);
        let _ = MAX_SAMPLE_BYTES;
        let _ = HEADING_SUBTITLE;

        if retry {
            self.start_scan(failure.path.clone(), ctx);
        } else if choose {
            self.choose_file(ctx);
        }
        // If either action started a new scan, `self.scan` is now Scanning and
        // the failed state must not be restored.
        !matches!(self.scan, ScanState::Scanning(_))
    }
}

// Re-exported for the receipt page copy of enforced boundaries.
#[allow(dead_code)]
pub(super) fn current_enforced_boundaries() -> &'static [&'static str] {
    #[cfg(windows)]
    {
        ENFORCED_BOUNDARIES
    }
    #[cfg(not(windows))]
    {
        ENFORCED_BOUNDARIES_NO_JOB
    }
}
