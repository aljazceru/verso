use crate::state::Screen;
use dioxus::prelude::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const STAGES: &[(&str, &str)] = &[
    ("init", "Parse"),
    ("connect", "Connect"),
    ("sync", "Sync"),
    ("analyze", "Graph"),
    ("detect", "Detect"),
];

#[component]
pub fn LoadingView(
    screen: Signal<Screen>,
    log: Signal<Vec<String>>,
    descriptor: Signal<String>,
    scan_percent: Signal<f32>,
    scan_phase: Signal<String>,
    cancel_flag: Signal<Arc<AtomicBool>>,
    scan_id: Signal<u64>,
) -> Element {
    let _ = scan_id;
    let desc = descriptor();
    let short_desc = shorten_descriptor(&desc);
    let lines = log.read();
    let pct = scan_percent().clamp(0.0, 100.0);
    let phase = scan_phase();
    let current_idx = STAGES.iter().position(|(id, _)| *id == phase).unwrap_or(0);

    rsx! {
        div { class: "loading-view",
            p { class: "kicker", "Scan in progress" }
            h1 { class: "page-title", "Analyzing wallet" }
            p { class: "loading-descriptor", "{short_desc}" }

            div { class: "scan-progress-bar",
                div { class: "scan-progress-fill", style: "width: {pct}%;" }
            }
            p { class: "form-hint", "{pct:.0}% · phase {phase}" }

            div { class: "stage-row",
                for (idx, (_id, label)) in STAGES.iter().enumerate() {
                    {
                        let class = if idx < current_idx {
                            "stage done"
                        } else if idx == current_idx {
                            "stage active"
                        } else {
                            "stage"
                        };
                        rsx! { div { class: "{class}", "{label}" } }
                    }
                }
            }

            button {
                class: "btn-secondary",
                r#type: "button",
                onclick: move |_| {
                    cancel_flag().store(true, Ordering::Relaxed);
                    screen.set(Screen::Input);
                },
                "Cancel scan"
            }

            div { id: "scan-log", class: "log-container",
                if lines.is_empty() {
                    div { class: "log-line",
                        span { class: "log-phase", "init" }
                        span { "Starting…" }
                    }
                }
                for line in lines.iter() {
                    {
                        let (phase, rest) = parse_log_line(line);
                        rsx! {
                            div { class: "log-line",
                                span { class: "log-phase", "{phase}" }
                                span { "{rest}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn shorten_descriptor(desc: &str) -> String {
    let chars: Vec<char> = desc.chars().collect();
    if chars.len() > 72 {
        let start: String = chars.iter().take(36).collect();
        let end: String = chars
            .iter()
            .rev()
            .take(20)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{start}…{end}")
    } else {
        desc.to_string()
    }
}

fn parse_log_line(line: &str) -> (&str, &str) {
    if let Some(rest) = line.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            return (&rest[..close], rest[close + 1..].trim_start_matches(' '));
        }
    }
    ("info", line)
}
