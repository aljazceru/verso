use crate::state::Screen;
use dioxus::prelude::*;

#[component]
pub fn ErrorView(
    screen: Signal<Screen>,
    scan_error: Signal<Option<String>>,
    log: Signal<Vec<String>>,
) -> Element {
    let error_msg = scan_error().unwrap_or_else(|| "Unknown error".to_string());
    let lines = log.read();
    let hints = error_hints(&error_msg);

    rsx! {
        div { class: "error-view",
            p { class: "kicker", "Scan failed" }
            h1 { class: "page-title", "The scan could not finish" }

            div { class: "error-card",
                p { class: "error-header", "Error" }
                div { class: "error-message-box", "{error_msg}" }
                if !hints.is_empty() {
                    p { class: "form-label", "Troubleshooting" }
                    ul { class: "hint-list",
                        for hint in hints {
                            li { "{hint}" }
                        }
                    }
                }
            }

            if !lines.is_empty() {
                div { class: "log-container",
                    for line in lines.iter() {
                        div { class: "log-line", "{line}" }
                    }
                }
            }

            div { class: "error-actions",
                button {
                    class: "btn-retry",
                    r#type: "button",
                    onclick: move |_| screen.set(Screen::Input),
                    "Retry"
                }
                button {
                    class: "btn-secondary",
                    r#type: "button",
                    onclick: move |_| {
                        scan_error.set(None);
                        screen.set(Screen::Input);
                    },
                    "Back"
                }
            }
        }
    }
}

fn error_hints(msg: &str) -> Vec<&'static str> {
    let msg = msg.to_lowercase();
    let mut hints = Vec::new();
    if msg.contains("descriptor")
        || msg.contains("checksum")
        || msg.contains("xprv")
        || msg.contains("private")
    {
        hints.push(
            "Paste a public descriptor or xpub/zpub. Private keys and WIF strings are rejected.",
        );
        hints.push("If a checksum is present, keep the #suffix intact. Network must match the selected chain.");
    }
    if msg.contains("txindex") {
        hints.push("Restart Bitcoin Core with -txindex=1 so parent transactions can be resolved.");
    }
    if msg.contains("connect") || msg.contains("connection") || msg.contains("rpc") {
        hints.push("Confirm Bitcoin Core is running, the RPC URL/port is correct, and cookie or user/pass auth matches.");
    }
    if msg.contains("cookie") || msg.contains("auth") || msg.contains("401") {
        hints.push("Use either the cookie file or username/password, not both.");
    }
    if msg.contains("public esplora") || msg.contains("allow-public") {
        hints.push(
            "Public Esplora needs an explicit opt-in. Prefer a local node or local Esplora URL.",
        );
    }
    if msg.contains("timed out") || msg.contains("timeout") {
        hints.push("The backend timed out. Check connectivity or switch to Bitcoin Core RPC.");
    }
    if hints.is_empty() {
        hints.push("Return to the form, verify the descriptor, network, and backend, then retry.");
    }
    hints
}
