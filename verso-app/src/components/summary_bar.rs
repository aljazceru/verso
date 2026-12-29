use dioxus::prelude::*;
use verso_core::report::{FindingType, Report};

#[component]
pub fn SummaryBar(report: Report) -> Element {
    let (quantum_sats, quantum_utxos) = quantum_exposure(&report);
    let score = report.summary.privacy_score;
    let score_class = if score >= 80 {
        "stat-number quantum-clean"
    } else if score >= 50 {
        "stat-number"
    } else {
        "stat-number quantum-risk"
    };
    let quantum_class = if quantum_sats == 0 {
        "stat-number quantum-clean"
    } else {
        "stat-number quantum-risk"
    };

    rsx! {
        div { class: "summary-strip",
            div { class: "stat-card",
                span { class: "{score_class}", "{score}" }
                span { class: "stat-label", "Privacy score" }
                div { class: "score-meter",
                    span { style: "width: {score}%;" }
                }
            }
            div { class: "stat-card",
                span { class: "{quantum_class}",
                    if quantum_sats == 0 { "0 sats at risk" } else { "{quantum_sats} sats" }
                }
                span { class: "stat-label",
                    if quantum_utxos == 0 {
                        "Quantum exposure · clean"
                    } else {
                        "Quantum exposure · {quantum_utxos} UTXO(s)"
                    }
                }
                p { class: "form-hint quantum-caveat",
                    "On-chain scan cannot see fork-chain reveals (e.g. 2017 BCH claims) or xpubs shared off-chain."
                }
            }
            div { class: "stat-card",
                span { class: "stat-number", "{report.findings.len()}" }
                span { class: "stat-label", "Findings" }
                p { class: "form-hint", "{report.warnings.len()} warning(s)" }
            }
        }
        div { class: "wallet-stats",
            div { class: "stat-card",
                span { class: "stat-number", "{report.stats.total_utxos}" }
                span { class: "stat-label", "UTXOs" }
            }
            div { class: "stat-card",
                span { class: "stat-number", "{report.stats.transactions_analyzed}" }
                span { class: "stat-label", "Transactions" }
            }
            div { class: "stat-card",
                span { class: "stat-number", "{report.stats.addresses_derived}" }
                span { class: "stat-label", "Addresses" }
            }
            div { class: "stat-card",
                span { class: "stat-number", "{report.stats.total_balance_sats}" }
                span { class: "stat-label", "Balance (sats)" }
            }
        }
    }
}

fn quantum_exposure(report: &Report) -> (u64, usize) {
    for finding in report.findings.iter().chain(report.warnings.iter()) {
        if finding.finding_type == FindingType::ExposedPubkey {
            let sats = finding
                .details
                .get("total_sats_at_risk")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let count = finding
                .details
                .get("outputs")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            return (sats, count);
        }
    }
    (0, 0)
}
