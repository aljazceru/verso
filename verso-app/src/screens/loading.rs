use crate::state::Screen;
use dioxus::prelude::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[component]
pub fn LoadingView(
    screen: Signal<Screen>,
    log: Signal<Vec<String>>,
    descriptor: Signal<String>,
    scan_percent: Signal<f32>,
    cancel_flag: Signal<Arc<AtomicBool>>,
) -> Element {
    let desc = descriptor();
    let short_desc = shorten_descriptor(&desc);
    let lines = log.read();
    let pct = scan_percent().clamp(0.0, 100.0);

    rsx! {
        div { class: "loading-view",
            div { class: "loading-header",
                p { class: "loading-title", "Scanning" }
                p { class: "loading-descriptor", "{short_desc}" }
            }

            div { class: "scan-progress-bar",
                div {
                    class: "scan-progress-fill scan-progress-fill-determinate",
                    style: "width: {pct}%; animation: none; left: 0;",
                }
            }
            p { class: "form-hint", "{pct:.0}%" }

            button {
                class: "btn-secondary",
                onclick: move |_| {
                    cancel_flag().store(true, Ordering::Relaxed);
                    screen.set(Screen::Input);
                },
                "Cancel"
            }

            div {
                id: "scan-log",
                class: "log-container",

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

                div { class: "log-line",
                    span { class: "log-cursor" }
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
            let phase = &rest[..close];
            let msg = rest[close + 1..].trim_start_matches(' ');
            return (phase, msg);
        }
    }
    ("info", line)
}
