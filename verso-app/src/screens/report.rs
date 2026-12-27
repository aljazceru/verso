use crate::components::{FindingCard, SummaryBar};
use crate::state::Screen;
use dioxus::prelude::*;
use verso_core::report::sort_by_severity;

#[component]
pub fn ReportView(
    screen: Signal<Screen>,
    report: Signal<Option<verso_core::report::Report>>,
    descriptor: Signal<String>,
    scan_network: Signal<String>,
) -> Element {
    let _ = descriptor;
    let r = report();
    let network = scan_network();

    rsx! {
        div { class: "report-view",
            if let Some(ref rep) = r {
                div { class: "report-header",
                    div { class: "report-title-group",
                        h2 { "Scan Report" }
                        p {
                            if rep.summary.clean {
                                "No privacy issues detected"
                            } else if !rep.findings.is_empty() {
                                "Privacy vulnerabilities found"
                            } else {
                                "Scan completed with warnings"
                            }
                        }
                    }
                    div { class: "header-right",
                        button {
                            class: "btn-secondary",
                            onclick: {
                                let json = serde_json::to_string_pretty(rep).unwrap_or_default();
                                move |_| {
                                    let js_value = serde_json::to_string(&json).unwrap_or_else(|_| "\"\"".into());
                                    let copy_js = format!("navigator.clipboard.writeText({js_value});");
                                    let _ = dioxus::document::eval(&copy_js);
                                }
                            },
                            "Copy JSON"
                        }
                        button {
                            class: "btn-secondary",
                            onclick: move |_| screen.set(Screen::Input),
                            "↩ New Scan"
                        }
                    }
                }

                if rep.summary.clean {
                    div { class: "clean-banner", "✓ Clean — wallet follows good privacy practices" }
                } else if !rep.findings.is_empty() {
                    {
                        let n = rep.summary.findings;
                        let s = if n == 1 { "" } else { "s" };
                        rsx! {
                            div { class: "issues-banner",
                                "⚠ {n} finding{s} requiring attention"
                            }
                        }
                    }
                } else {
                    {
                        let n = rep.summary.warnings;
                        let s = if n == 1 { "" } else { "s" };
                        rsx! {
                            div { class: "issues-banner",
                                "⚠ {n} warning{s} — review scan completeness and advisories"
                            }
                        }
                    }
                }

                SummaryBar { report: rep.clone() }

                if !rep.findings.is_empty() {
                    {
                        let mut findings = rep.findings.clone();
                        sort_by_severity(&mut findings);
                        rsx! {
                            div {
                                div { class: "section-header",
                                    "Findings"
                                    span { class: "section-count", "{findings.len()}" }
                                }
                                div { class: "findings-list",
                                    for finding in findings {
                                        FindingCard { finding, network: network.clone() }
                                    }
                                }
                            }
                        }
                    }
                }

                if !rep.warnings.is_empty() {
                    {
                        let mut warnings = rep.warnings.clone();
                        sort_by_severity(&mut warnings);
                        rsx! {
                            div {
                                div { class: "section-header",
                                    "Warnings"
                                    span { class: "section-count", "{warnings.len()}" }
                                }
                                div { class: "warnings-list",
                                    for warning in warnings {
                                        FindingCard { finding: warning, network: network.clone() }
                                    }
                                }
                            }
                        }
                    }
                }

                if rep.findings.is_empty() && rep.warnings.is_empty() {
                    p { class: "no-issues", "No findings or warnings." }
                }
            } else {
                p { class: "no-issues", "No report available." }
            }
        }
    }
}
