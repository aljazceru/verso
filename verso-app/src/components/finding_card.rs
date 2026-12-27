use crate::components::{CopyButton, DetailsPanel, SeverityBadge};
use dioxus::prelude::*;
use verso_core::report::{Finding, FindingType, Severity};

#[component]
pub fn FindingCard(finding: Finding, network: String) -> Element {
    let mut expanded = use_signal(|| false);

    let sev_class = match finding.severity {
        Severity::Critical => "finding-card sev-critical",
        Severity::High => "finding-card sev-high",
        Severity::Medium => "finding-card sev-medium",
        Severity::Low => "finding-card sev-low",
    };

    let card_class = if expanded() {
        format!("{sev_class} expanded")
    } else {
        sev_class.to_string()
    };

    let is_quantum = matches!(
        finding.finding_type,
        FindingType::ExposedPubkey | FindingType::HistoricalExposedPubkey
    );

    rsx! {
        article { class: "{card_class}",
            button {
                class: "card-header",
                r#type: "button",
                aria_expanded: expanded().to_string(),
                onclick: move |_| expanded.set(!expanded()),
                SeverityBadge {
                    finding_type: finding.finding_type.clone(),
                    severity: finding.severity.clone(),
                }
                span { class: "card-description", "{finding.description}" }
                span { class: "chevron", "▾" }
            }

            if expanded() {
                div { class: "card-body",
                    if is_quantum {
                        QuantumDetails { details: finding.details.clone() }
                    } else {
                        DetailsPanel { details: finding.details.clone(), network: network.clone() }
                    }
                    if let Some(ref correction) = finding.correction {
                        div { class: "correction-panel",
                            p { class: "correction-label", "Remediation" }
                            p { class: "correction-text", "{correction}" }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn QuantumDetails(details: serde_json::Value) -> Element {
    let outputs = details
        .get("outputs")
        .or_else(|| details.get("addresses"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let total = details
        .get("total_sats_at_risk")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    rsx! {
        div { class: "quantum-block",
            p { class: "form-label", "Quantum exposure" }
            p { class: "mono", "{total} sats currently at risk" }
            for item in outputs {
                {
                    let address = item.get("address").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let script = item.get("script_type").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let reason = item.get("reason").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let sats = item.get("amount_sats").and_then(|v| v.as_u64()).unwrap_or(0);
                    rsx! {
                        div { class: "quantum-output",
                            div { class: "chain-value-row",
                                span { class: "mono", "{address}" }
                                if !address.is_empty() {
                                    CopyButton { value: address.clone() }
                                }
                            }
                            p { class: "form-hint", "{script} · {reason}" }
                            p { class: "mono", "{sats} sats" }
                        }
                    }
                }
            }
        }
    }
}
