//! Sandbox page: what the isolation boundary enforces, what it cannot enforce,
//! and the job limits applied to every worker.

use eframe::egui::{Align, Label, Layout, RichText, ScrollArea, Ui, Vec2};

use powrx::engine::types::MAX_SAMPLE_BYTES;
use powrx::engine::util::human_bytes;
use powrx::sandbox::{
    ENFORCED_BOUNDARIES, ENFORCED_BOUNDARIES_NO_JOB, NOT_ENFORCED_BOUNDARIES,
};

use super::scan::ScanState;
use super::theme;
use super::widgets::{self, Icon};
use super::App;

const HEADING_SUBTITLE: &str = "Every scan runs inside a separate worker process with a read-only staged copy, wall-clock and CPU limits and an explicit list of what is — and is not — confined.";

impl App {
    pub(super) fn sandbox_page(&mut self, ui: &mut Ui) {
        ScrollArea::vertical()
            .id_salt("sandbox-page-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let (pill_text, pill_color) = if cfg!(windows) {
                    ("WINDOWS JOB OBJECT · PROCESS ISOLATION", theme::OK)
                } else {
                    ("PROCESS FALLBACK · NO JOB OBJECT", theme::WARN)
                };
                widgets::page_heading_with_pill(
                    ui,
                    "Sandbox",
                    HEADING_SUBTITLE,
                    Some((pill_text, pill_color)),
                );

                // Limits applied to every worker job.
                widgets::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Job limits")
                                .font(theme::semibold(14.0))
                                .color(theme::TEXT),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new("applied to each fresh worker process")
                                    .font(theme::regular(11.5))
                                    .color(theme::MUTED),
                            );
                        });
                    });
                    ui.add_space(12.0);

                    let gap = 12.0;
                    let tile_w = ((ui.available_width() - gap * 3.0) / 4.0)
                        .floor()
                        .max(120.0);
                    let tile_h = 88.0;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        widgets::stat_tile(
                            ui,
                            tile_w,
                            tile_h,
                            "WALL CLOCK",
                            &format!("{} s", self.limits.wall_timeout_ms / 1000),
                            "host terminates the job on timeout",
                            None,
                        );
                        widgets::stat_tile(
                            ui,
                            tile_w,
                            tile_h,
                            "CPU TIME",
                            &format!("{} s", self.limits.cpu_limit_ms / 1000),
                            "user-mode limit enforced by the job",
                            None,
                        );
                        widgets::stat_tile(
                            ui,
                            tile_w,
                            tile_h,
                            "MEMORY CEILING",
                            &human_bytes(self.limits.memory_limit_bytes),
                            "committed memory per job",
                            None,
                        );
                        widgets::stat_tile(
                            ui,
                            tile_w,
                            tile_h,
                            "ACTIVE PROCESSES",
                            &self.limits.active_process_limit.to_string(),
                            "one worker at a time",
                            None,
                        );
                    });
                    ui.add_space(10.0);
                    ui.add(
                        Label::new(
                            RichText::new(format!(
                                "Sample ceiling: {} per file. Files above this size are refused before a copy is staged.",
                                human_bytes(MAX_SAMPLE_BYTES)
                            ))
                            .font(theme::regular(11.5))
                            .color(theme::FAINT),
                        )
                        .wrap(),
                    );
                });

                ui.add_space(14.0);

                // Local hash-intelligence list state.
                let mut reload_intel = false;
                widgets::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Local hash intelligence")
                                .font(theme::semibold(14.0))
                                .color(theme::TEXT),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::button(
                                ui,
                                "Reload list",
                                widgets::ButtonKind::Secondary,
                                Some(Icon::Refresh),
                            )
                            .clicked()
                            {
                                reload_intel = true;
                            }
                        });
                    });
                    ui.add_space(8.0);

                    let loaded = self.intel.status.loaded_path.is_some();
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                        widgets::status_pill(
                            ui,
                            &self.intel.status.state,
                            if loaded { theme::OK } else { theme::MUTED },
                        );
                        if loaded {
                            widgets::stat_tile(
                                ui,
                                150.0,
                                62.0,
                                "ENTRIES",
                                &self.intel.entries.len().to_string(),
                                &format!(
                                    "{} malicious · {} trusted",
                                    self.intel.status.malicious, self.intel.status.trusted
                                ),
                                None,
                            );
                        }
                    });
                    ui.add_space(8.0);
                    if let Some(path) = &self.intel.status.loaded_path {
                        ui.add(
                            Label::new(
                                RichText::new(format!(
                                    "Loaded from {} ({})",
                                    path, self.intel.status.origin
                                ))
                                .font(theme::mono(10.5))
                                .color(theme::MUTED),
                            )
                            .wrap(),
                        );
                        ui.add_space(4.0);
                    }
                    if let Some(note) = &self.intel_note {
                        ui.label(
                            RichText::new(note)
                                .font(theme::regular(12.0))
                                .color(theme::INFO),
                        );
                        ui.add_space(4.0);
                    }
                    ui.add(
                        Label::new(
                            RichText::new(format!(
                                "Built in: {}. Optional local list: %LOCALAPPDATA%\\PowrX\\hashes.txt or hashes.txt next to PowrX.exe (override with POWRX_HASHES).",
                                self.intel.status.builtin
                            ))
                            .font(theme::regular(12.0))
                            .color(theme::MUTED),
                        )
                        .wrap(),
                    );
                    if !self.intel.status.warnings.is_empty() {
                        ui.add_space(8.0);
                        for warning in self.intel.status.warnings.iter().take(5) {
                            widgets::icon_row(ui, Icon::Alert, theme::WARN, |ui| {
                                ui.add(
                                    Label::new(
                                        RichText::new(warning)
                                            .font(theme::regular(12.0))
                                            .color(theme::WARN),
                                    )
                                    .wrap(),
                                );
                            });
                        }
                    }
                });
                if reload_intel {
                    self.reload_intel();
                }

                // Live state of the current worker, when there is one.
                if let ScanState::Scanning(job) = &self.scan {
                    ui.add_space(14.0);
                    widgets::card(ui, |ui| {
                        ui.horizontal(|ui| {
                            widgets::spinner(ui, 15.0, theme::INFO);
                            ui.label(
                                RichText::new(if job.cancelling {
                                    "Worker is being terminated"
                                } else {
                                    "Worker running"
                                })
                                .font(theme::semibold(14.0))
                                .color(theme::TEXT),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!("{}%", job.percent))
                                        .font(theme::mono_medium(11.5))
                                        .color(theme::MUTED),
                                );
                            });
                        });
                        ui.add_space(8.0);
                        widgets::progress_bar(
                            ui,
                            job.percent as f32 / 100.0,
                            theme::INFO,
                        );
                        ui.add_space(6.0);
                        ui.add(
                            Label::new(
                                RichText::new(&job.phase)
                                    .font(theme::regular(12.5))
                                    .color(theme::MUTED),
                            )
                            .wrap(),
                        );
                    });
                }

                ui.add_space(14.0);

                // Enforced boundaries.
                let enforced: &[&str] = if cfg!(windows) {
                    ENFORCED_BOUNDARIES
                } else {
                    ENFORCED_BOUNDARIES_NO_JOB
                };
                widgets::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Enforced for every job ({})", enforced.len()))
                                .font(theme::semibold(14.0))
                                .color(theme::TEXT),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(if cfg!(windows) {
                                    "Windows Job Object active"
                                } else {
                                    "Process-level controls only"
                                })
                                .font(theme::regular(11.5))
                                .color(theme::MUTED),
                            );
                        });
                    });
                    ui.add_space(12.0);
                    for (index, item) in enforced.iter().enumerate() {
                        if index > 0 {
                            ui.add_space(10.0);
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

                // Honest limits: what is deliberately not enforced.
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
                                RichText::new("Process isolation is not kernel isolation. PowrX will not claim boundaries it does not have:")
                                    .font(theme::regular(12.5))
                                    .color(theme::MUTED),
                            )
                            .wrap(),
                        );
                        ui.add_space(10.0);
                        for (index, item) in NOT_ENFORCED_BOUNDARIES.iter().enumerate() {
                            if index > 0 {
                                ui.add_space(8.0);
                            }
                            widgets::icon_row(ui, Icon::Cross, theme::WARN, |ui| {
                                ui.add(
                                    Label::new(
                                        RichText::new(*item)
                                            .font(theme::regular(12.5))
                                            .color(theme::MUTED),
                                    )
                                    .wrap(),
                                );
                            });
                        }
                    });
                });

                ui.add_space(14.0);
                ui.add(
                    Label::new(
                        RichText::new("Each completed scan returns its own job receipt on the Scan page's Job receipt tab, including the worker PID, exit code, duration and staging cleanup status.")
                            .font(theme::regular(12.0))
                            .color(theme::FAINT),
                    )
                    .wrap(),
                );
            });
    }
}
