//! PowrX desktop interface (egui / glow).
//!
//! The host UI never parses untrusted sample bytes. Choosing or dropping a
//! file starts a background scan thread that asks [`SandboxRunner`] to stage a
//! read-only copy and run the analysis in a separate worker process. The UI
//! only renders the resulting JSON report and sandbox receipt.

mod detections;
mod sandbox;
mod scan;
mod theme;
mod widgets;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Layout, Margin, Pos2, RichText, Rounding, Sense, Stroke, Ui, Vec2,
};

use powrx::engine::types::Category;
use powrx::hash_intel::HashIntel;
use powrx::sandbox::{
    SandboxError, SandboxErrorKind, SandboxLimits, SandboxRunner, SandboxedReport,
};

use scan::{ResultTab, ScanEvent, ScanFailure, ScanState, ScanningJob};
use widgets::Icon;

pub(super) enum Page {
    Scan,
    Sandbox,
    Detections,
}

pub(super) struct App {
    pub(super) page: Page,
    pub(super) scan: ScanState,
    pub(super) scan_rx: Option<Receiver<ScanEvent>>,
    pub(super) result_tab: ResultTab,
    pub(super) expanded_findings: HashSet<String>,
    pub(super) copied_hash_at: Option<Instant>,
    pub(super) intel: HashIntel,
    pub(super) intel_note: Option<String>,
    pub(super) limits: SandboxLimits,
    pub(super) rule_search: String,
    pub(super) rule_category: Option<Category>,
    pub(super) expanded_rules: HashSet<String>,
}

/// Launch the desktop window. Blocks until the user closes it.
pub fn run() -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("PowrX")
            .with_inner_size([1240.0, 820.0])
            .with_min_inner_size([1020.0, 680.0])
            .with_icon(Arc::new(app_icon())),
        ..Default::default()
    };
    eframe::run_native(
        "PowrX",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
    .map_err(|err| err.to_string())
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install(&cc.egui_ctx);
        Self {
            page: Page::Scan,
            scan: ScanState::Idle,
            scan_rx: None,
            result_tab: ResultTab::Findings,
            expanded_findings: HashSet::new(),
            copied_hash_at: None,
            intel: HashIntel::load(),
            intel_note: None,
            limits: SandboxLimits::default(),
            rule_search: String::new(),
            rule_category: None,
            expanded_rules: HashSet::new(),
        }
    }

    fn is_scanning(&self) -> bool {
        matches!(self.scan, ScanState::Scanning(_))
    }

    // -----------------------------------------------------------------------
    // Scan orchestration
    // -----------------------------------------------------------------------

    pub(super) fn start_scan(&mut self, path: PathBuf, ctx: &egui::Context) {
        if self.is_scanning() {
            return;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| path.display().to_string());

        self.page = Page::Scan;
        self.result_tab = ResultTab::Findings;
        self.expanded_findings.clear();
        self.copied_hash_at = None;

        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);
        self.scan = ScanState::Scanning(ScanningJob {
            path: path.clone(),
            name,
            percent: 0,
            phase: "Staging a read-only copy…".to_string(),
            cancel: cancel.clone(),
            cancelling: false,
        });

        let entries = self.intel.entries.clone();
        let limits = self.limits;
        let thread_ctx = ctx.clone();
        let worker_path = path.clone();
        let spawn = std::thread::Builder::new()
            .name("powrx-scan".to_string())
            .spawn(move || {
                let result = match SandboxRunner::current_exe() {
                    Ok(runner) => {
                        let runner = runner.with_limits(limits);
                        let mut progress = |percent: u8, phase: &str| {
                            let _ = tx.send(ScanEvent::Progress {
                                percent,
                                phase: phase.to_owned(),
                            });
                            thread_ctx.request_repaint();
                        };
                        let cancelled = || cancel.load(Ordering::Relaxed);
                        runner.scan_file(&worker_path, &entries, &mut progress, &cancelled)
                    }
                    Err(err) => Err(err),
                };
                let _ = tx.send(ScanEvent::Finished(result));
                thread_ctx.request_repaint();
            });

        if let Err(err) = spawn {
            self.scan_rx = None;
            self.scan = ScanState::Failed(ScanFailure {
                path,
                kind: SandboxErrorKind::Internal,
                message: format!("Could not start the scan thread: {err}"),
            });
        }
    }

    fn poll_scan_events(&mut self) {
        let mut finished: Option<Result<SandboxedReport, SandboxError>> = None;
        if let Some(rx) = &self.scan_rx {
            loop {
                match rx.try_recv() {
                    Ok(ScanEvent::Progress { percent, phase }) => {
                        if let ScanState::Scanning(job) = &mut self.scan {
                            if !job.cancelling {
                                job.percent = percent.min(100);
                                job.phase = phase;
                            }
                        }
                    }
                    Ok(ScanEvent::Finished(result)) => {
                        finished = Some(result);
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        finished = Some(Err(SandboxError {
                            kind: SandboxErrorKind::Worker,
                            message: "The scan thread ended without returning a result.".to_string(),
                        }));
                        break;
                    }
                }
            }
        }
        if let Some(result) = finished {
            self.scan_rx = None;
            let previous_path = match &self.scan {
                ScanState::Scanning(job) => job.path.clone(),
                _ => PathBuf::new(),
            };
            match result {
                Ok(done) => {
                    self.scan = ScanState::Done(Box::new(done));
                    self.result_tab = ResultTab::Findings;
                    self.expanded_findings.clear();
                }
                Err(err) => {
                    self.scan = ScanState::Failed(ScanFailure {
                        path: previous_path,
                        kind: err.kind,
                        message: err.message,
                    });
                }
            }
        }
    }

    fn cancel_scan(&mut self) {
        if let ScanState::Scanning(job) = &mut self.scan {
            if !job.cancelling {
                job.cancelling = true;
                job.phase = "Cancelling — terminating the worker job…".to_string();
                job.cancel.store(true, Ordering::SeqCst);
            }
        }
    }

    pub(super) fn copy_text(&mut self, text: String, ctx: &egui::Context) {
        ctx.copy_text(text);
        self.copied_hash_at = Some(Instant::now());
        ctx.request_repaint_after(Duration::from_millis(80));
    }

    pub(super) fn reload_intel(&mut self) {
        self.intel = HashIntel::load();
        let count = self.intel.entries.len();
        self.intel_note = Some(format!(
            "Reloaded: {} · {} entr{}.",
            self.intel.status.state,
            count,
            if count == 1 { "y" } else { "ies" }
        ));
    }

    fn choose_file(&mut self, ctx: &egui::Context) {
        if self.is_scanning() {
            return;
        }
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Choose a file to scan")
            .pick_file()
        {
            self.start_scan(path, ctx);
        }
    }

    fn handle_escape(&mut self, ctx: &egui::Context) {
        if self.is_scanning() && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.cancel_scan();
        }
    }

    fn handle_drop(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if let Some(path) = dropped.into_iter().next() {
            if !self.is_scanning() {
                self.start_scan(path, ctx);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Sidebar
    // -----------------------------------------------------------------------

    fn sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("powrx-sidebar")
            .resizable(false)
            .exact_width(232.0)
            .frame(
                egui::Frame::none()
                    .fill(theme::BG)
                    .inner_margin(Margin {
                        left: 18.0,
                        right: 18.0,
                        top: 22.0,
                        bottom: 20.0,
                    }),
            )
            .show(ctx, |ui| {
                ui.set_width(ui.available_width());

                // Brand.
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
                    widgets::paint_brand_mark(ui.painter(), rect);
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.add_space(1.0);
                        ui.label(
                            RichText::new("PowrX")
                                .font(theme::semibold(19.0))
                                .color(theme::TEXT),
                        );
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new("LOCAL STATIC ANALYSIS")
                                .font(theme::medium(8.5))
                                .color(theme::FAINT),
                        );
                    });
                });

                ui.add_space(28.0);
                widgets::overline(ui, "WORKSPACE");
                ui.add_space(8.0);

                let scan_trailing = match &self.scan {
                    ScanState::Scanning(job) => Some(format!("{}%", job.percent)),
                    _ => None,
                };
                if nav_item(
                    ui,
                    matches!(self.page, Page::Scan),
                    Icon::Scan,
                    "Scan",
                    scan_trailing,
                )
                .clicked()
                {
                    self.page = Page::Scan;
                }
                if nav_item(
                    ui,
                    matches!(self.page, Page::Sandbox),
                    Icon::Lock,
                    "Sandbox",
                    None,
                )
                .clicked()
                {
                    self.page = Page::Sandbox;
                }
                if nav_item(
                    ui,
                    matches!(self.page, Page::Detections),
                    Icon::List,
                    "Detections",
                    Some(powrx::engine::rules::RULES.len().to_string()),
                )
                .clicked()
                {
                    self.page = Page::Detections;
                }

                // Footer, anchored to the bottom of the sidebar.
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    ui.set_width(ui.available_width());

                    ui.add(
                        egui::Label::new(
                            RichText::new("Process isolation, not kernel isolation.")
                                .font(theme::regular(11.0))
                                .color(theme::FAINT),
                        )
                        .wrap(),
                    );
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(format!(
                            "Engine {} · {} rules",
                            env!("CARGO_PKG_VERSION"),
                            powrx::engine::rules::RULES.len()
                        ))
                        .font(theme::medium(10.5))
                        .color(theme::MUTED),
                    );
                    ui.add_space(6.0);

                    // Local hash-intel state.
                    let loaded = self.intel.status.loaded_path.is_some();
                    let intel_text = format!(
                        "Hash list · {}{}",
                        self.intel.status.state,
                        if loaded {
                            format!(" ({})", self.intel.entries.len())
                        } else {
                            String::new()
                        }
                    );
                    ui.horizontal(|ui| {
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::splat(9.0), Sense::hover());
                        ui.painter().circle_filled(
                            rect.center(),
                            3.0,
                            if loaded { theme::OK } else { theme::FAINT },
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(intel_text)
                                    .font(theme::medium(11.0))
                                    .color(theme::MUTED),
                            )
                            .truncate(),
                        );
                    });
                    ui.add_space(10.0);
                    widgets::divider(ui);
                    ui.add_space(8.0);

                    // Live job state.
                    match &self.scan {
                        ScanState::Scanning(job) => {
                            ui.horizontal(|ui| {
                                widgets::spinner(ui, 13.0, theme::INFO);
                                ui.label(
                                    RichText::new(if job.cancelling {
                                        "Cancelling scan".to_string()
                                    } else {
                                        format!("Scanning · {}%", job.percent)
                                    })
                                    .font(theme::medium(11.5))
                                    .color(theme::TEXT),
                                );
                            });
                        }
                        _ => {
                            ui.horizontal(|ui| {
                                let (rect, _) =
                                    ui.allocate_exact_size(Vec2::splat(9.0), Sense::hover());
                                ui.painter().circle_filled(rect.center(), 3.0, theme::FAINT);
                                ui.label(
                                    RichText::new("Worker idle")
                                        .font(theme::medium(11.5))
                                        .color(theme::MUTED),
                                );
                            });
                        }
                    }
                });
            });
    }

    // -----------------------------------------------------------------------
    // Drag-and-drop overlay
    // -----------------------------------------------------------------------

    fn paint_drop_overlay(&self, ctx: &egui::Context) {
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if !hovering {
            return;
        }
        let screen = ctx.screen_rect();
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("powrx-drop-overlay"),
        ));
        painter.rect_filled(screen, Rounding::ZERO, theme::alpha(theme::BG, 232));
        let rect = screen.shrink(24.0);
        painter.rect(
            rect,
            Rounding::same(18.0),
            theme::SURFACE,
            Stroke::new(1.5_f32, theme::INFO),
        );
        let c = rect.center();
        let scanning = self.is_scanning();
        painter.circle_filled(Pos2::new(c.x, c.y - 48.0), 30.0, theme::alpha(theme::INFO, 26));
        widgets::paint_icon(
            &painter,
            egui::Rect::from_center_size(Pos2::new(c.x, c.y - 48.0), Vec2::splat(26.0)),
            Icon::File,
            theme::INFO,
            1.8,
        );
        painter.text(
            Pos2::new(c.x, c.y + 20.0),
            Align2::CENTER_CENTER,
            if scanning {
                "A scan is already running"
            } else {
                "Drop to scan"
            },
            theme::semibold(22.0),
            theme::TEXT,
        );
        painter.text(
            Pos2::new(c.x, c.y + 48.0),
            Align2::CENTER_CENTER,
            if scanning {
                "Finish or cancel the current scan first."
            } else {
                "Release to stage a read-only copy and launch a separate worker."
            },
            theme::regular(13.0),
            theme::MUTED,
        );
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_scan_events();
        self.handle_escape(ctx);
        self.handle_drop(ctx);

        self.sidebar(ctx);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(theme::BG)
                    .inner_margin(Margin {
                        left: 34.0,
                        right: 34.0,
                        top: 28.0,
                        bottom: 24.0,
                    }),
            )
            .show(ctx, |ui| match self.page {
                Page::Scan => self.scan_page(ui, ctx),
                Page::Sandbox => self.sandbox_page(ui),
                Page::Detections => self.detections_page(ui),
            });

        self.paint_drop_overlay(ctx);

        if self.is_scanning() {
            ctx.request_repaint_after(Duration::from_millis(80));
        }
        if let Some(at) = self.copied_hash_at {
            if at.elapsed() >= Duration::from_millis(1800) {
                self.copied_hash_at = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(80));
            }
        }
    }
}

/// One sidebar navigation row.
fn nav_item(
    ui: &mut Ui,
    selected: bool,
    icon: Icon,
    label: &str,
    trailing: Option<String>,
) -> egui::Response {
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 40.0), Sense::click());
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    let painter = ui.painter();
    let hovered = response.hovered();

    if selected {
        painter.rect_filled(rect, Rounding::same(9.0), theme::RAISED);
        let bar = egui::Rect::from_min_size(
            Pos2::new(rect.left(), rect.center().y - 9.0),
            Vec2::new(2.5, 18.0),
        );
        painter.rect_filled(bar, Rounding::same(2.0), theme::INFO);
    } else if hovered {
        painter.rect_filled(rect, Rounding::same(9.0), theme::alpha(theme::RAISED, 110));
    }

    let fg = if selected || hovered {
        theme::TEXT
    } else {
        theme::MUTED
    };
    let icon_rect = egui::Rect::from_center_size(
        Pos2::new(rect.left() + 25.0, rect.center().y),
        Vec2::splat(16.0),
    );
    widgets::paint_icon(
        painter,
        icon_rect,
        icon,
        if selected { theme::INFO } else { fg },
        1.5,
    );
    painter.text(
        Pos2::new(rect.left() + 44.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        theme::medium(13.5),
        fg,
    );
    if let Some(text) = trailing {
        painter.text(
            Pos2::new(rect.right() - 12.0, rect.center().y),
            Align2::RIGHT_CENTER,
            text,
            theme::mono(10.5),
            if selected {
                theme::INFO
            } else {
                theme::MUTED
            },
        );
    }
    response
}

/// Programmatic window icon: the PowrX valve mark on a rounded dark tile.
fn app_icon() -> egui::IconData {
    const SIZE: usize = 64;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    let center = (SIZE as f32 - 1.0) * 0.5;
    for y in 0..SIZE {
        for x in 0..SIZE {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let qx = (dx.abs() - (center - 10.0)).max(0.0);
            let qy = (dy.abs() - (center - 10.0)).max(0.0);
            let corner_dist = (qx * qx + qy * qy).sqrt() - 10.0;
            let coverage = (0.5 - corner_dist).clamp(0.0, 1.0);
            if coverage <= 0.0 {
                continue;
            }
            let d = (dx * dx + dy * dy).sqrt();
            let mut col = (theme::SURFACE.r(), theme::SURFACE.g(), theme::SURFACE.b());
            if (d - 20.0).abs() < 1.9 {
                col = (theme::TEXT.r(), theme::TEXT.g(), theme::TEXT.b());
            }
            if d < 6.0 {
                col = (theme::INFO.r(), theme::INFO.g(), theme::INFO.b());
            }
            let diag = ((dx + dy).abs()).min((dx - dy).abs()) / std::f32::consts::SQRT_2;
            if d > 8.5 && d < 20.0 && diag < 1.5 {
                col = (theme::TEXT.r(), theme::TEXT.g(), theme::TEXT.b());
            }
            let idx = (y * SIZE + x) * 4;
            rgba[idx] = col.0;
            rgba[idx + 1] = col.1;
            rgba[idx + 2] = col.2;
            rgba[idx + 3] = (coverage * 255.0) as u8;
        }
    }
    egui::IconData {
        rgba,
        width: SIZE as u32,
        height: SIZE as u32,
    }
}
