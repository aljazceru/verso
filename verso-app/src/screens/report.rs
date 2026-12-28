use crate::components::{CopyButton, FindingCard, SummaryBar};
use crate::state::Screen;
use dioxus::prelude::*;
use verso_core::report::{sort_by_severity, Finding, FindingType, Report, Severity};

#[component]
pub fn ReportView(
    screen: Signal<Screen>,
    report: Signal<Option<verso_core::report::Report>>,
    descriptor: Signal<String>,
    scan_network: Signal<String>,
) -> Element {
    let mut severity_filter = use_signal(|| "all".to_string());
    let mut category_filter = use_signal(|| "all".to_string());
    let mut search = use_signal(String::new);
    let r = report();
    let network = scan_network();
    let descriptor_text = descriptor();

    rsx! {
        div { class: "report-view",
            if let Some(ref rep) = r {
                div { class: "report-header",
                    div {
                        p { class: "kicker", "Scan report" }
                        h1 { class: "page-title",
                            if rep.summary.clean {
                                "No privacy issues detected"
                            } else if !rep.findings.is_empty() {
                                "Privacy findings need attention"
                            } else {
                                "Scan completed with warnings"
                            }
                        }
                    }
                    div { class: "header-actions",
                        CopyButton { value: descriptor_text.clone(), label: Some("Copy descriptors".into()) }
                        button {
                            class: "btn-secondary",
                            r#type: "button",
                            onclick: {
                                let summary = summary_text(rep);
                                move |_| {
                                    let js_value = serde_json::to_string(&summary).unwrap_or_else(|_| "\"\"".into());
                                    let _ = dioxus::document::eval(&format!("navigator.clipboard.writeText({js_value});"));
                                }
                            },
                            "Copy summary"
                        }
                        button {
                            class: "btn-secondary",
                            r#type: "button",
                            onclick: {
                                let json = serde_json::to_string_pretty(rep).unwrap_or_default();
                                move |_| {
                                    let js_value = serde_json::to_string(&json).unwrap_or_else(|_| "\"\"".into());
                                    let js = format!(
                                        "const blob = new Blob([{js_value}], {{type:'application/json'}}); const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = 'verso-report.json'; a.click(); URL.revokeObjectURL(url);"
                                    );
                                    let _ = dioxus::document::eval(&js);
                                }
                            },
                            "Export JSON"
                        }
                        button {
                            class: "btn-secondary",
                            r#type: "button",
                            onclick: move |_| screen.set(Screen::Input),
                            "New scan"
                        }
                    }
                }

                if let Some(banner) = completeness_banner(rep) {
                    div { class: "warn-banner", "{banner}" }
                }

                if rep.summary.clean {
                    div { class: "clean-banner", "Clean — no findings or warnings." }
                } else if !rep.findings.is_empty() {
                    div { class: "issues-banner", "{rep.summary.findings} finding(s) requiring attention" }
                } else {
                    div { class: "warn-banner", "{rep.summary.warnings} warning(s) — review scan completeness." }
                }

                SummaryBar { report: rep.clone() }

                div { class: "filter-bar",
                    input {
                        class: "form-input search-input",
                        placeholder: "Search findings, addresses, txids…",
                        value: search(),
                        oninput: move |e| search.set(e.value()),
                    }
                    for (id, label) in [("all","All severities"), ("critical","Critical"), ("high","High"), ("medium","Medium"), ("low","Low")] {
                        button {
                            class: if severity_filter() == id { "chip active" } else { "chip" },
                            r#type: "button",
                            onclick: move |_| severity_filter.set(id.to_string()),
                            "{label}"
                        }
                    }
                    for (id, label) in [("all","All"), ("privacy","Privacy"), ("quantum","Quantum"), ("warnings","Warnings")] {
                        button {
                            class: if category_filter() == id { "chip active" } else { "chip" },
                            r#type: "button",
                            onclick: move |_| category_filter.set(id.to_string()),
                            "{label}"
                        }
                    }
                }

                {
                    let items = filtered_items(rep, &severity_filter(), &category_filter(), &search());
                    rsx! {
                        div { class: "section-header",
                            "Results"
                            span { class: "section-count", "{items.len()}" }
                        }
                        if items.is_empty() {
                            p { class: "no-issues", "No findings match the current filters." }
                        } else {
                            div { class: "findings-list",
                                for finding in items {
                                    FindingCard { finding, network: network.clone() }
                                }
                            }
                        }
                    }
                }
            } else {
                p { class: "no-issues", "No report available." }
            }
        }
    }
}

fn completeness_banner(report: &Report) -> Option<String> {
    let notes: Vec<String> = report
        .warnings
        .iter()
        .filter(|w| w.finding_type == FindingType::IncompleteScan)
        .map(|w| w.description.clone())
        .collect();
    if notes.is_empty() {
        None
    } else {
        Some(notes.join(" "))
    }
}

fn filtered_items(report: &Report, severity: &str, category: &str, search: &str) -> Vec<Finding> {
    let mut items: Vec<Finding> = match category {
        "warnings" => report.warnings.clone(),
        "quantum" => report
            .findings
            .iter()
            .chain(report.warnings.iter())
            .filter(|f| {
                matches!(
                    f.finding_type,
                    FindingType::ExposedPubkey | FindingType::HistoricalExposedPubkey
                )
            })
            .cloned()
            .collect(),
        "privacy" => report
            .findings
            .iter()
            .filter(|f| {
                !matches!(
                    f.finding_type,
                    FindingType::ExposedPubkey | FindingType::HistoricalExposedPubkey
                )
            })
            .cloned()
            .collect(),
        _ => report
            .findings
            .iter()
            .chain(report.warnings.iter())
            .cloned()
            .collect(),
    };

    items.retain(|f| match severity {
        "critical" => f.severity == Severity::Critical,
        "high" => f.severity == Severity::High,
        "medium" => f.severity == Severity::Medium,
        "low" => f.severity == Severity::Low,
        _ => true,
    });

    let q = search.trim().to_lowercase();
    if !q.is_empty() {
        items.retain(|f| {
            f.description.to_lowercase().contains(&q)
                || f.details.to_string().to_lowercase().contains(&q)
        });
    }
    sort_by_severity(&mut items);
    items
}

fn summary_text(report: &Report) -> String {
    format!(
        "Verso scan: privacy score {}/100, {} finding(s), {} warning(s), {} UTXO(s), {} sats.",
        report.summary.privacy_score,
        report.summary.findings,
        report.summary.warnings,
        report.stats.total_utxos,
        report.stats.total_balance_sats
    )
}
