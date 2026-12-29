use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::report::{Finding, FindingType, Report, Severity};

/// Optional metadata for customizing the air-gapped HTML audit report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HtmlReportOptions {
    /// Custom report title (defaults to "Verso — Bitcoin Quantum-Exposure & Privacy Audit").
    pub title: Option<String>,
    /// Bitcoin network label (e.g. "mainnet", "testnet", "regtest").
    pub network: Option<String>,
    /// Number of descriptors/accounts scanned.
    pub wallets_scanned: Option<usize>,
    /// Whether this scan was loaded from a batch descriptor file.
    pub batch_mode: bool,
    /// Number of duplicate entries removed during batch/CLI deduplication.
    pub duplicates_removed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExposedRow {
    address: String,
    script_type: String,
    category: ExposureCategory,
    reason: String,
    amount_sats: u64,
    txid: String,
    vout: u32,
    active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ExposureCategory {
    P2pkOrMultisig,
    TaprootP2tr,
    ReusedP2wpkh,
    ReusedP2shP2wpkh,
    ReusedP2pkh,
    ReusedScriptHash,
    OtherExposed,
    SafeHashLocked,
}

impl ExposureCategory {
    fn label(self) -> &'static str {
        match self {
            Self::P2pkOrMultisig => "P2PK / Bare Multisig",
            Self::TaprootP2tr => "Taproot (P2TR)",
            Self::ReusedP2wpkh => "Reused P2WPKH",
            Self::ReusedP2shP2wpkh => "Reused P2SH-P2WPKH",
            Self::ReusedP2pkh => "Reused P2PKH",
            Self::ReusedScriptHash => "Reused P2WSH / P2SH",
            Self::OtherExposed => "Other Exposed",
            Self::SafeHashLocked => "Safe (Hash-Locked)",
        }
    }

    fn color(self) -> &'static str {
        match self {
            Self::P2pkOrMultisig => "#ef4444",
            Self::TaprootP2tr => "#f97316",
            Self::ReusedP2wpkh => "#f59e0b",
            Self::ReusedP2shP2wpkh => "#eab308",
            Self::ReusedP2pkh => "#ec4899",
            Self::ReusedScriptHash => "#a855f7",
            Self::OtherExposed => "#fb7185",
            Self::SafeHashLocked => "#10b981",
        }
    }

    fn is_reused_hash_locked(self) -> bool {
        matches!(
            self,
            Self::ReusedP2wpkh
                | Self::ReusedP2shP2wpkh
                | Self::ReusedP2pkh
                | Self::ReusedScriptHash
        )
    }

    fn is_script_pubkey_exposed(self) -> bool {
        matches!(self, Self::P2pkOrMultisig | Self::TaprootP2tr)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RiskRating {
    Safe,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskRating {
    fn label(self) -> &'static str {
        match self {
            Self::Safe => "SAFE",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    fn css_class(self) -> &'static str {
        match self {
            Self::Safe => "badge-safe",
            Self::Low => "badge-low",
            Self::Medium => "badge-medium",
            Self::High => "badge-high",
            Self::Critical => "badge-critical",
        }
    }
}

/// Strictly escape all HTML special characters to prevent XSS.
pub fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn format_btc_plain(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    format!("{whole}.{frac:08}")
}

fn format_sats_commas(sats: u64) -> String {
    let s = sats.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (bytes.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

fn classify_script_type(script_type: &str) -> ExposureCategory {
    match script_type {
        "P2pk" | "BareMultisig" => ExposureCategory::P2pkOrMultisig,
        "P2tr" => ExposureCategory::TaprootP2tr,
        "P2wpkh" => ExposureCategory::ReusedP2wpkh,
        "P2shP2wpkh" => ExposureCategory::ReusedP2shP2wpkh,
        "P2pkh" => ExposureCategory::ReusedP2pkh,
        "P2wsh" | "P2sh" => ExposureCategory::ReusedScriptHash,
        _ => ExposureCategory::OtherExposed,
    }
}

fn extract_rows(report: &Report) -> (Vec<ExposedRow>, u64, usize, usize) {
    let mut active_rows = Vec::new();
    let mut historical_rows = Vec::new();

    for finding in &report.findings {
        if finding.finding_type == FindingType::ExposedPubkey {
            if let Some(outputs) = finding.details.get("outputs").and_then(|v| v.as_array()) {
                for item in outputs {
                    let address = item
                        .get("address")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let script_type = item
                        .get("script_type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Unknown")
                        .to_string();
                    let reason = item
                        .get("reason")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Public key exposed on-chain")
                        .to_string();
                    let amount_sats = item
                        .get("amount_sats")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    let txid = item
                        .get("txid")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let vout = item.get("vout").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let category = classify_script_type(&script_type);
                    active_rows.push(ExposedRow {
                        address,
                        script_type,
                        category,
                        reason,
                        amount_sats,
                        txid,
                        vout,
                        active: true,
                    });
                }
            }
        }
    }

    for warning in &report.warnings {
        if warning.finding_type == FindingType::HistoricalExposedPubkey {
            if let Some(addrs) = warning.details.get("addresses").and_then(|v| v.as_array()) {
                for item in addrs {
                    let address = item
                        .get("address")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let script_type = item
                        .get("script_type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Unknown")
                        .to_string();
                    let reason = item
                        .get("reason")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Previously spent address exposed public key")
                        .to_string();
                    let txid = item
                        .get("txid")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let vout = item.get("vout").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    let category = classify_script_type(&script_type);
                    historical_rows.push(ExposedRow {
                        address,
                        script_type,
                        category,
                        reason,
                        amount_sats: 0,
                        txid,
                        vout,
                        active: false,
                    });
                }
            }
        }
    }

    // Deterministic ordering: active rows by amount descending, then address, txid, vout.
    active_rows.sort_by(|a, b| {
        b.amount_sats
            .cmp(&a.amount_sats)
            .then_with(|| a.address.cmp(&b.address))
            .then_with(|| a.txid.cmp(&b.txid))
            .then_with(|| a.vout.cmp(&b.vout))
    });
    historical_rows.sort_by(|a, b| a.address.cmp(&b.address).then_with(|| a.txid.cmp(&b.txid)));

    let vulnerable_sats: u64 = active_rows.iter().map(|r| r.amount_sats).sum();
    let active_count = active_rows.len();
    let historical_count = historical_rows.len();

    let mut all_rows = active_rows;
    all_rows.extend(historical_rows);

    (all_rows, vulnerable_sats, active_count, historical_count)
}

fn compute_quantum_risk(
    total_sats: u64,
    vulnerable_sats: u64,
    active_rows: &[&ExposedRow],
    historical_count: usize,
) -> (u8, RiskRating) {
    if active_rows.is_empty() || vulnerable_sats == 0 {
        if historical_count > 0 {
            return (10, RiskRating::Low);
        }
        return (0, RiskRating::Safe);
    }

    let denom = total_sats.max(vulnerable_sats).max(1);
    let pct = (vulnerable_sats as f64 / denom as f64) * 100.0;
    let has_critical_script = active_rows
        .iter()
        .any(|r| r.category.is_script_pubkey_exposed());
    let has_reused = active_rows
        .iter()
        .any(|r| r.category.is_reused_hash_locked());

    let mut score = pct.round() as i32;
    if has_critical_script {
        score = score.max(40);
        score += 15;
    }
    if has_reused {
        score = score.max(30);
        score += 10;
    }
    let score = score.clamp(1, 100) as u8;

    let rating = if score >= 75 || (has_critical_script && pct >= 50.0) {
        RiskRating::Critical
    } else if score >= 45 || has_critical_script || has_reused {
        RiskRating::High
    } else if score >= 20 {
        RiskRating::Medium
    } else {
        RiskRating::Low
    };

    (score, rating)
}

struct CategoryStat {
    category: ExposureCategory,
    sats: u64,
    utxo_count: usize,
}

fn build_category_stats(
    active_rows: &[&ExposedRow],
    safe_sats: u64,
    safe_utxos: usize,
) -> Vec<CategoryStat> {
    let mut map: BTreeMap<ExposureCategory, (u64, usize)> = BTreeMap::new();
    for row in active_rows {
        let entry = map.entry(row.category).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(row.amount_sats);
        entry.1 += 1;
    }
    if safe_sats > 0 || (active_rows.is_empty() && safe_utxos > 0) {
        map.insert(ExposureCategory::SafeHashLocked, (safe_sats, safe_utxos));
    }

    let mut stats: Vec<CategoryStat> = map
        .into_iter()
        .map(|(category, (sats, utxo_count))| CategoryStat {
            category,
            sats,
            utxo_count,
        })
        .collect();

    // Sort exposed categories by sats descending, keeping SafeHashLocked last for clear visual contrast.
    stats.sort_by(|a, b| {
        let a_safe = a.category == ExposureCategory::SafeHashLocked;
        let b_safe = b.category == ExposureCategory::SafeHashLocked;
        a_safe
            .cmp(&b_safe)
            .then_with(|| b.sats.cmp(&a.sats))
            .then_with(|| a.category.cmp(&b.category))
    });
    stats
}

fn render_svg_donut(stats: &[CategoryStat], total_sats: u64, vulnerable_pct: f64) -> String {
    let radius = 72.0_f64;
    let circumference = 2.0 * std::f64::consts::PI * radius;
    let mut svg = String::new();
    let _ = writeln!(
        svg,
        "<svg viewBox=\"0 0 200 200\" class=\"donut-svg\" role=\"img\" aria-label=\"Quantum exposure breakdown donut chart\">"
    );
    let _ = writeln!(svg, "  <title>Quantum Exposure Breakdown</title>");
    let _ = writeln!(
        svg,
        "  <circle cx=\"100\" cy=\"100\" r=\"{radius}\" fill=\"none\" stroke=\"#1f2937\" stroke-width=\"22\"/>"
    );

    if total_sats > 0 && !stats.is_empty() {
        let mut offset = 0.0_f64;
        for stat in stats {
            if stat.sats == 0 {
                continue;
            }
            let frac = (stat.sats as f64) / (total_sats as f64);
            let seg_len = frac * circumference;
            let _ = writeln!(
                svg,
                "  <circle cx=\"100\" cy=\"100\" r=\"{radius}\" fill=\"none\" stroke=\"{}\" stroke-width=\"22\" stroke-dasharray=\"{seg_len:.2} {circumference:.2}\" stroke-dashoffset=\"{:.2}\" transform=\"rotate(-90 100 100)\"><title>{}: {} BTC ({:.1}%)</title></circle>",
                stat.category.color(),
                -offset,
                escape_html(stat.category.label()),
                format_btc_plain(stat.sats),
                frac * 100.0
            );
            offset += seg_len;
        }
    } else {
        let _ = writeln!(
            svg,
            "  <circle cx=\"100\" cy=\"100\" r=\"{radius}\" fill=\"none\" stroke=\"#10b981\" stroke-width=\"22\"/>"
        );
    }

    let (center_val, center_sub, center_color) = if total_sats == 0 {
        ("0.0%".to_string(), "NO BALANCE", "#9ca3af")
    } else if vulnerable_pct <= 0.0 {
        ("100%".to_string(), "SAFE", "#10b981")
    } else {
        (format!("{vulnerable_pct:.1}%"), "AT RISK", "#f87171")
    };

    let _ = writeln!(
        svg,
        "  <text x=\"100\" y=\"96\" text-anchor=\"middle\" fill=\"{center_color}\" font-size=\"26\" font-weight=\"700\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\">{center_val}</text>"
    );
    let _ = writeln!(
        svg,
        "  <text x=\"100\" y=\"118\" text-anchor=\"middle\" fill=\"#9ca3af\" font-size=\"11\" font-weight=\"600\" letter-spacing=\"1.2\">{center_sub}</text>"
    );
    let _ = writeln!(svg, "</svg>");
    svg
}

fn render_svg_bars(stats: &[CategoryStat], total_sats: u64) -> String {
    if stats.is_empty() {
        return "<div class=\"empty-chart\">No funded UTXOs to chart.</div>".to_string();
    }

    let row_height = 46usize;
    let pad_top = 8usize;
    let height = pad_top + stats.len() * row_height + 6;
    let bar_x = 0.0_f64;
    let bar_max_w = 520.0_f64;

    let mut svg = String::new();
    let _ = writeln!(
        svg,
        "<svg viewBox=\"0 0 540 {height}\" class=\"bars-svg\" role=\"img\" aria-label=\"Exposure by script category horizontal bar chart\">"
    );
    let _ = writeln!(svg, "  <title>Exposure by Script and Category</title>");

    let denom = total_sats.max(1) as f64;
    for (idx, stat) in stats.iter().enumerate() {
        let y = pad_top + idx * row_height;
        let pct = (stat.sats as f64 / denom) * 100.0;
        let fill_w = ((stat.sats as f64 / denom) * bar_max_w)
            .clamp(if stat.sats > 0 { 4.0 } else { 0.0 }, bar_max_w);
        let label = escape_html(stat.category.label());
        let btc = format_btc_plain(stat.sats);
        let utxo_word = if stat.utxo_count == 1 {
            "UTXO"
        } else {
            "UTXOs"
        };

        let _ = writeln!(
            svg,
            "  <text x=\"0\" y=\"{}\" fill=\"#e5e7eb\" font-size=\"12.5\" font-weight=\"600\">{label}</text>",
            y + 13
        );
        let _ = writeln!(
            svg,
            "  <text x=\"520\" y=\"{}\" text-anchor=\"end\" fill=\"#9ca3af\" font-size=\"11.5\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\">{btc} BTC · {} {utxo_word} ({pct:.1}%)</text>",
            y + 13,
            stat.utxo_count
        );
        let _ = writeln!(
            svg,
            "  <rect x=\"{bar_x}\" y=\"{}\" width=\"{bar_max_w}\" height=\"12\" rx=\"6\" fill=\"#1f2937\"/>",
            y + 21
        );
        if fill_w > 0.0 {
            let _ = writeln!(
                svg,
                "  <rect x=\"{bar_x}\" y=\"{}\" width=\"{fill_w:.2}\" height=\"12\" rx=\"6\" fill=\"{}\"><title>{label}: {btc} BTC ({pct:.1}%)</title></rect>",
                y + 21,
                stat.category.color()
            );
        }
    }

    let _ = writeln!(svg, "</svg>");
    svg
}

struct ChecklistItem {
    priority: &'static str,
    priority_class: &'static str,
    title: String,
    detail: String,
}

fn build_migration_checklist(
    report: &Report,
    active_rows: &[&ExposedRow],
    historical_count: usize,
) -> Vec<ChecklistItem> {
    let mut items = Vec::new();

    let reused_rows: Vec<&ExposedRow> = active_rows
        .iter()
        .copied()
        .filter(|r| r.category.is_reused_hash_locked())
        .collect();
    if !reused_rows.is_empty() {
        let sats: u64 = reused_rows.iter().map(|r| r.amount_sats).sum();
        items.push(ChecklistItem {
            priority: "P0",
            priority_class: "prio-p0",
            title: format!(
                "Sweep {} reused hash-locked UTXO(s) ({} BTC) immediately",
                reused_rows.len(),
                format_btc_plain(sats)
            ),
            detail: "These addresses already revealed their raw public key in a prior spending transaction's witness or scriptSig. Sweep the full balance to fresh, single-use P2WPKH (bc1q...) addresses that have never been spent from.".to_string(),
        });
    }

    let script_exposed_rows: Vec<&ExposedRow> = active_rows
        .iter()
        .copied()
        .filter(|r| r.category.is_script_pubkey_exposed())
        .collect();
    if !script_exposed_rows.is_empty() {
        let sats: u64 = script_exposed_rows.iter().map(|r| r.amount_sats).sum();
        let p2pk_count = script_exposed_rows
            .iter()
            .filter(|r| r.category == ExposureCategory::P2pkOrMultisig)
            .count();
        let p2tr_count = script_exposed_rows
            .iter()
            .filter(|r| r.category == ExposureCategory::TaprootP2tr)
            .count();
        items.push(ChecklistItem {
            priority: "P1",
            priority_class: "prio-p1",
            title: format!(
                "Migrate {} Taproot / P2PK UTXO(s) ({} BTC) to fresh hash-locked addresses",
                script_exposed_rows.len(),
                format_btc_plain(sats)
            ),
            detail: format!(
                "Detected {p2tr_count} Taproot (P2TR) and {p2pk_count} P2PK/BareMultisig UTXO(s). Unlike P2WPKH/P2WSH, these scripts publish public key material directly in the output scriptPubKey before spending. Move long-term holdings into fresh single-use P2WPKH (bc1q...) or P2WSH outputs."
            ),
        });
    }

    let has_privacy_cluster_risk = report.findings.iter().any(|f| {
        matches!(
            f.finding_type,
            FindingType::Cioh
                | FindingType::Consolidation
                | FindingType::ClusterMerge
                | FindingType::AddressReuse
        )
    });
    items.push(ChecklistItem {
        priority: "P2",
        priority_class: "prio-p2",
        title: "Enforce single-use addresses and isolate migration sweeps".to_string(),
        detail: if has_privacy_cluster_risk {
            "This audit also detected address reuse or cluster-linking findings. Sweep exposed UTXOs without merging unrelated identity clusters in a single transaction, and verify your wallet routes change to fresh internal (/1/*) hash-locked addresses.".to_string()
        } else {
            "Never reuse receive or change addresses after spending. Confirm your wallet software generates fresh internal (/1/*) P2WPKH change outputs for every transaction.".to_string()
        },
    });

    if historical_count > 0 {
        items.push(ChecklistItem {
            priority: "P2",
            priority_class: "prio-p2",
            title: format!(
                "Retire {historical_count} historically exposed address(es) from payment templates"
            ),
            detail: "These spent addresses currently hold 0 sats, so no funds are at immediate risk. Ensure they are removed from static invoices, exchange allowlists, and recurring deposit templates so no new funds are sent to them.".to_string(),
        });
    }

    items.push(ChecklistItem {
        priority: "P3",
        priority_class: "prio-p3",
        title: "Re-verify zero active exposure and monitor post-quantum standards".to_string(),
        detail: "After sweeping, re-run verso in air-gapped HTML mode to verify 0.00000000 BTC active quantum exposure. Archive reports offline and track Bitcoin post-quantum output proposals (such as BIP-360) for future cold-storage upgrades.".to_string(),
    });

    items
}

fn severity_badge_class(sev: &Severity) -> &'static str {
    match sev {
        Severity::Critical => "badge-critical",
        Severity::High => "badge-high",
        Severity::Medium => "badge-medium",
        Severity::Low => "badge-low",
    }
}

fn severity_text(sev: &Severity) -> &'static str {
    match sev {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
    }
}

fn truncate_middle(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len || max_len < 10 {
        return s.to_string();
    }
    let keep = (max_len - 3) / 2;
    let prefix: String = s.chars().take(keep).collect();
    let suffix: String = s
        .chars()
        .rev()
        .take(keep)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}...{suffix}")
}

/// Render a self-contained, air-gapped, dark-mode executive HTML quantum-exposure
/// and privacy audit report.
///
/// Guarantees:
/// - Zero external network requests, CDNs, fonts, or URLs.
/// - Strict HTML escaping on all dynamic fields (XSS-safe).
/// - Byte-for-byte deterministic output for identical inputs.
pub fn render_html_report(report: &Report, options: &HtmlReportOptions) -> String {
    let title = options
        .title
        .as_deref()
        .unwrap_or("Verso — Bitcoin Quantum-Exposure & Privacy Audit");
    let (all_rows, vulnerable_sats, active_count, historical_count) = extract_rows(report);
    let active_rows: Vec<&ExposedRow> = all_rows.iter().filter(|r| r.active).collect();

    let total_sats = report.stats.total_balance_sats.max(vulnerable_sats);
    let safe_sats = total_sats.saturating_sub(vulnerable_sats);
    let safe_utxos = report.stats.total_utxos.saturating_sub(active_count);

    let vulnerable_pct = if total_sats > 0 {
        (vulnerable_sats as f64 / total_sats as f64) * 100.0
    } else {
        0.0
    };
    let safe_pct = if total_sats > 0 {
        (safe_sats as f64 / total_sats as f64) * 100.0
    } else {
        100.0
    };

    let (quantum_score, risk_rating) =
        compute_quantum_risk(total_sats, vulnerable_sats, &active_rows, historical_count);
    let category_stats = build_category_stats(&active_rows, safe_sats, safe_utxos);
    let donut_svg = render_svg_donut(&category_stats, total_sats, vulnerable_pct);
    let bars_svg = render_svg_bars(&category_stats, total_sats);
    let checklist = build_migration_checklist(report, &active_rows, historical_count);

    // Collect distinct script types deterministically for filter dropdown.
    let mut script_types: Vec<String> = all_rows
        .iter()
        .map(|r| r.script_type.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    script_types.sort();

    let mut html = String::with_capacity(24_576);
    let _ = writeln!(html, "<!DOCTYPE html>");
    let _ = writeln!(html, "<html lang=\"en\">");
    let _ = writeln!(html, "<head>");
    let _ = writeln!(html, "<meta charset=\"utf-8\">");
    let _ = writeln!(
        html,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    );
    let _ = writeln!(
        html,
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;\">"
    );
    let _ = writeln!(html, "<title>{}</title>", escape_html(title));
    let _ = writeln!(html, "<style>{}</style>", CSS_STYLES);
    let _ = writeln!(html, "</head>");
    let _ = writeln!(html, "<body>");
    let _ = writeln!(html, "<div class=\"container\">");

    // ── Header ───────────────────────────────────────────────────────────────
    let _ = writeln!(html, "<header class=\"header\">");
    let _ = writeln!(html, "  <div class=\"header-main\">");
    let _ = writeln!(html, "    <div class=\"brand-row\">");
    let _ = writeln!(html, "      <span class=\"brand-mark\">VERSO</span>");
    let _ = writeln!(
        html,
        "      <span class=\"pill pill-airgap\">AIR-GAPPED · ZERO EXTERNAL REQUESTS</span>"
    );
    if let Some(ref net) = options.network {
        let _ = writeln!(
            html,
            "      <span class=\"pill pill-net\">{}</span>",
            escape_html(&net.to_ascii_uppercase())
        );
    }
    if options.batch_mode {
        let wallet_note = options
            .wallets_scanned
            .map(|n| format!("BATCH PORTFOLIO · {n} ENTRIES"))
            .unwrap_or_else(|| "BATCH PORTFOLIO".to_string());
        let _ = writeln!(
            html,
            "      <span class=\"pill pill-batch\">{}</span>",
            escape_html(&wallet_note)
        );
    } else if let Some(n) = options.wallets_scanned {
        if n > 1 {
            let _ = writeln!(
                html,
                "      <span class=\"pill pill-batch\">{n} DESCRIPTORS</span>"
            );
        }
    }
    let _ = writeln!(html, "    </div>");
    let _ = writeln!(html, "    <h1>{}</h1>", escape_html(title));
    let _ = writeln!(
        html,
        "    <p class=\"subtitle\">Self-contained watch-only quantum exposure &amp; on-chain privacy audit report.{}</p>",
        if options.duplicates_removed > 0 {
            format!(
                " Deduplicated {} repeated batch entry(ies).",
                options.duplicates_removed
            )
        } else {
            String::new()
        }
    );
    let _ = writeln!(html, "  </div>");
    let _ = writeln!(html, "  <div class=\"header-actions\">");
    let _ = writeln!(
        html,
        "    <span class=\"badge {}\">QUANTUM RISK: {}</span>",
        risk_rating.css_class(),
        risk_rating.label()
    );
    let _ = writeln!(
        html,
        "    <button type=\"button\" class=\"btn-print\" id=\"btn-print\">Print / Save PDF</button>"
    );
    let _ = writeln!(html, "  </div>");
    let _ = writeln!(html, "</header>");

    // ── Summary Risk Cards ───────────────────────────────────────────────────
    let _ = writeln!(
        html,
        "<section class=\"cards-grid\" aria-label=\"Summary risk cards\">"
    );

    // Card 1: Total BTC Scanned
    let _ = writeln!(html, "  <article class=\"card\">");
    let _ = writeln!(
        html,
        "    <div class=\"card-label\">Total BTC Scanned</div>"
    );
    let _ = writeln!(
        html,
        "    <div class=\"card-value mono\">{} BTC</div>",
        format_btc_plain(total_sats)
    );
    let _ = writeln!(
        html,
        "    <div class=\"card-sub\">{} sats · {} UTXOs · {} txs · {} addrs</div>",
        format_sats_commas(total_sats),
        report.stats.total_utxos,
        report.stats.transactions_analyzed,
        report.stats.addresses_derived
    );
    let _ = writeln!(html, "  </article>");

    // Card 2: Quantum-Vulnerable BTC
    let vuln_accent = if vulnerable_sats > 0 {
        "value-danger"
    } else {
        "value-safe"
    };
    let _ = writeln!(html, "  <article class=\"card\">");
    let _ = writeln!(
        html,
        "    <div class=\"card-label\">Quantum-Vulnerable BTC</div>"
    );
    let _ = writeln!(
        html,
        "    <div class=\"card-value mono {vuln_accent}\">{} BTC</div>",
        format_btc_plain(vulnerable_sats)
    );
    let _ = writeln!(
        html,
        "    <div class=\"card-sub\">{vulnerable_pct:.1}% of balance · {active_count} exposed UTXO(s) · {} sats</div>",
        format_sats_commas(vulnerable_sats)
    );
    let _ = writeln!(html, "  </article>");

    // Card 3: Safe / Unexposed BTC
    let _ = writeln!(html, "  <article class=\"card\">");
    let _ = writeln!(
        html,
        "    <div class=\"card-label\">Safe / Unexposed BTC</div>"
    );
    let _ = writeln!(
        html,
        "    <div class=\"card-value mono value-safe\">{} BTC</div>",
        format_btc_plain(safe_sats)
    );
    let _ = writeln!(
        html,
        "    <div class=\"card-sub\">{safe_pct:.1}% of balance · {safe_utxos} hash-locked UTXO(s) · {} sats</div>",
        format_sats_commas(safe_sats)
    );
    let _ = writeln!(html, "  </article>");

    // Card 4: Risk Score & Privacy Score
    let _ = writeln!(html, "  <article class=\"card\">");
    let _ = writeln!(
        html,
        "    <div class=\"card-label\">Quantum Risk Score</div>"
    );
    let _ = writeln!(
        html,
        "    <div class=\"card-value-row\"><span class=\"card-value mono\">{quantum_score}/100</span><span class=\"badge {}\">{}</span></div>",
        risk_rating.css_class(),
        risk_rating.label()
    );
    let _ = writeln!(
        html,
        "    <div class=\"card-sub\">Privacy score: {}/100 · {} finding(s) · {} warning(s)</div>",
        report.summary.privacy_score, report.summary.findings, report.summary.warnings
    );
    let _ = writeln!(html, "  </article>");

    let _ = writeln!(html, "</section>");

    // ── Charts Section ───────────────────────────────────────────────────────
    let _ = writeln!(html, "<section class=\"charts-grid\">");
    let _ = writeln!(html, "  <div class=\"panel\">");
    let _ = writeln!(html, "    <h2>Exposure Composition</h2>");
    let _ = writeln!(html, "    <div class=\"donut-wrap\">");
    let _ = writeln!(html, "      {donut_svg}");
    let _ = writeln!(html, "      <ul class=\"legend\">");
    for stat in &category_stats {
        let pct = if total_sats > 0 {
            (stat.sats as f64 / total_sats as f64) * 100.0
        } else {
            0.0
        };
        let _ = writeln!(
            html,
            "        <li><span class=\"swatch\" style=\"background:{}\"></span><span class=\"legend-name\">{}</span><span class=\"legend-val mono\">{:.1}%</span></li>",
            stat.category.color(),
            escape_html(stat.category.label()),
            pct
        );
    }
    if category_stats.is_empty() {
        let _ = writeln!(
            html,
            "        <li><span class=\"swatch\" style=\"background:#10b981\"></span><span class=\"legend-name\">No funded UTXOs</span><span class=\"legend-val mono\">0.0%</span></li>"
        );
    }
    let _ = writeln!(html, "      </ul>");
    let _ = writeln!(html, "    </div>");
    let _ = writeln!(html, "  </div>");

    let _ = writeln!(html, "  <div class=\"panel\">");
    let _ = writeln!(
        html,
        "    <h2>Breakdown by Script &amp; Exposure Category</h2>"
    );
    let _ = writeln!(html, "    {bars_svg}");
    if historical_count > 0 {
        let _ = writeln!(
            html,
            "    <div class=\"info-note\"><strong>Historical exposures:</strong> {historical_count} spent address(es) previously revealed a public key on-chain but currently hold 0 sats. Do not reuse them.</div>"
        );
    }
    let _ = writeln!(html, "  </div>");
    let _ = writeln!(html, "</section>");

    // ── Sortable & Filterable Address Table ──────────────────────────────────
    let _ = writeln!(html, "<section class=\"panel\">");
    let _ = writeln!(html, "  <div class=\"section-head\">");
    let _ = writeln!(html, "    <h2>Quantum-Exposed Addresses &amp; Outputs</h2>");
    let _ = writeln!(
        html,
        "    <span class=\"row-count mono\" id=\"row-count\">{} row(s)</span>",
        all_rows.len()
    );
    let _ = writeln!(html, "  </div>");

    if all_rows.is_empty() {
        let _ = writeln!(
            html,
            "  <div class=\"clean-state\"><div class=\"clean-icon\">✓</div><div><strong>0 Quantum-Exposed UTXOs Detected</strong><p>All scanned funds sit in unexposed hash-locked outputs with no revealed public keys.</p></div></div>"
        );
    } else {
        let _ = writeln!(html, "  <div class=\"controls\">");
        let _ = writeln!(
            html,
            "    <div class=\"filter-group\" role=\"group\" aria-label=\"Filter by status\">"
        );
        let _ = writeln!(
            html,
            "      <button type=\"button\" class=\"filter-btn active\" data-status-filter=\"all\">All ({})</button>",
            all_rows.len()
        );
        let _ = writeln!(
            html,
            "      <button type=\"button\" class=\"filter-btn\" data-status-filter=\"active\">Active Risk ({active_count})</button>"
        );
        let _ = writeln!(
            html,
            "      <button type=\"button\" class=\"filter-btn\" data-status-filter=\"historical\">Historical ({historical_count})</button>"
        );
        let _ = writeln!(html, "    </div>");
        let _ = writeln!(html, "    <div class=\"search-group\">");
        let _ = writeln!(
            html,
            "      <select id=\"script-filter\" class=\"select-input\" aria-label=\"Filter by script type\">"
        );
        let _ = writeln!(
            html,
            "        <option value=\"all\">All script types</option>"
        );
        for st in &script_types {
            let esc = escape_html(st);
            let _ = writeln!(html, "        <option value=\"{esc}\">{esc}</option>");
        }
        let _ = writeln!(html, "      </select>");
        let _ = writeln!(
            html,
            "      <input type=\"search\" id=\"table-search\" class=\"search-input\" placeholder=\"Filter address, txid, reason...\" aria-label=\"Search exposed addresses\">"
        );
        let _ = writeln!(html, "    </div>");
        let _ = writeln!(html, "  </div>");

        let _ = writeln!(html, "  <div class=\"table-wrap\">");
        let _ = writeln!(html, "  <table id=\"exposure-table\">");
        let _ = writeln!(html, "    <thead><tr>");
        let _ = writeln!(html, "      <th data-sort=\"status\">Status</th>");
        let _ = writeln!(html, "      <th data-sort=\"addr\">Address</th>");
        let _ = writeln!(html, "      <th data-sort=\"script\">Script</th>");
        let _ = writeln!(html, "      <th data-sort=\"cat\">Category</th>");
        let _ = writeln!(
            html,
            "      <th data-sort=\"sats\" class=\"num\">Amount (BTC)</th>"
        );
        let _ = writeln!(html, "      <th>Outpoint / Reason</th>");
        let _ = writeln!(html, "    </tr></thead>");
        let _ = writeln!(html, "    <tbody>");

        for row in &all_rows {
            let status_key = if row.active { "active" } else { "historical" };
            let status_label = if row.active { "AT RISK" } else { "HISTORICAL" };
            let status_class = if row.active {
                if row.category.is_script_pubkey_exposed() {
                    "badge-critical"
                } else {
                    "badge-high"
                }
            } else {
                "badge-low"
            };
            let esc_addr = escape_html(&row.address);
            let esc_script = escape_html(&row.script_type);
            let esc_cat = escape_html(row.category.label());
            let esc_reason = escape_html(&row.reason);
            let outpoint = if row.txid.is_empty() {
                String::new()
            } else if row.active {
                format!("{}:{}", truncate_middle(&row.txid, 18), row.vout)
            } else {
                truncate_middle(&row.txid, 18)
            };
            let esc_outpoint = escape_html(&outpoint);
            let esc_txid_full = escape_html(&row.txid);

            let _ = writeln!(
                html,
                "      <tr data-status=\"{status_key}\" data-script=\"{esc_script}\" data-cat=\"{esc_cat}\" data-sats=\"{}\" data-addr=\"{esc_addr}\" data-txid=\"{esc_txid_full}\" data-reason=\"{esc_reason}\">",
                row.amount_sats
            );
            let _ = writeln!(
                html,
                "        <td><span class=\"badge {status_class}\">{status_label}</span></td>"
            );
            let _ = writeln!(
                html,
                "        <td class=\"mono addr-cell\"><span title=\"{esc_addr}\">{esc_addr}</span> <button type=\"button\" class=\"btn-copy\" data-copy=\"{esc_addr}\" title=\"Copy address\">Copy</button></td>"
            );
            let _ = writeln!(html, "        <td class=\"mono\">{esc_script}</td>");
            let _ = writeln!(
                html,
                "        <td><span class=\"dot\" style=\"background:{}\"></span>{esc_cat}</td>",
                row.category.color()
            );
            let _ = writeln!(
                html,
                "        <td class=\"mono num\">{}<div class=\"sub-sats\">{} sats</div></td>",
                format_btc_plain(row.amount_sats),
                format_sats_commas(row.amount_sats)
            );
            let _ = writeln!(
                html,
                "        <td><div class=\"reason-text\">{esc_reason}</div>{}</td>",
                if esc_outpoint.is_empty() {
                    String::new()
                } else {
                    format!(
                        "<div class=\"mono sub-sats\" title=\"{esc_txid_full}\">{esc_outpoint}</div>"
                    )
                }
            );
            let _ = writeln!(html, "      </tr>");
        }

        let _ = writeln!(html, "    </tbody>");
        let _ = writeln!(html, "  </table>");
        let _ = writeln!(html, "  </div>");
    }
    let _ = writeln!(html, "</section>");

    // ── Prioritized Post-Quantum Migration Action Checklist ──────────────────
    let _ = writeln!(html, "<section class=\"panel\">");
    let _ = writeln!(html, "  <h2>Post-Quantum Migration Action Checklist</h2>");
    let _ = writeln!(html, "  <ol class=\"checklist\">");
    for (idx, item) in checklist.iter().enumerate() {
        let _ = writeln!(html, "    <li class=\"check-item\">");
        let _ = writeln!(
            html,
            "      <label class=\"check-label\" for=\"chk-{idx}\">"
        );
        let _ = writeln!(
            html,
            "        <input type=\"checkbox\" id=\"chk-{idx}\" class=\"check-box\">"
        );
        let _ = writeln!(
            html,
            "        <span class=\"prio {}\">{}</span>",
            item.priority_class, item.priority
        );
        let _ = writeln!(html, "        <span class=\"check-body\">");
        let _ = writeln!(
            html,
            "          <strong>{}</strong>",
            escape_html(&item.title)
        );
        let _ = writeln!(html, "          <span>{}</span>", escape_html(&item.detail));
        let _ = writeln!(html, "        </span>");
        let _ = writeln!(html, "      </label>");
        let _ = writeln!(html, "    </li>");
    }
    let _ = writeln!(html, "  </ol>");
    let _ = writeln!(html, "</section>");

    // ── All Privacy & Security Findings and Warnings ─────────────────────────
    let _ = writeln!(html, "<section class=\"panel\">");
    let _ = writeln!(
        html,
        "  <h2>All Audit Findings ({}) &amp; Warnings ({})</h2>",
        report.findings.len(),
        report.warnings.len()
    );
    if report.findings.is_empty() && report.warnings.is_empty() {
        let _ = writeln!(
            html,
            "  <p class=\"muted\">No privacy leaks, warnings, or quantum exposures detected.</p>"
        );
    } else {
        let _ = writeln!(html, "  <div class=\"findings-list\">");
        for f in &report.findings {
            write_finding_card(&mut html, f, "FINDING");
        }
        for w in &report.warnings {
            write_finding_card(&mut html, w, "WARNING");
        }
        let _ = writeln!(html, "  </div>");
    }
    let _ = writeln!(html, "</section>");

    // ── Footer ───────────────────────────────────────────────────────────────
    let _ = writeln!(html, "<footer class=\"footer\">");
    let _ = writeln!(
        html,
        "  <span>Generated by <strong>Verso</strong> · Watch-only, air-gapped HTML audit report · Zero external scripts, fonts, or network calls.</span>"
    );
    let _ = writeln!(html, "</footer>");
    let _ = writeln!(html, "</div>");
    let _ = writeln!(html, "<script>{}</script>", INLINE_JS);
    let _ = writeln!(html, "</body>");
    let _ = writeln!(html, "</html>");

    html
}

fn write_finding_card(html: &mut String, f: &Finding, kind_label: &str) {
    let ftype = escape_html(&format!("{:?}", f.finding_type));
    let desc = escape_html(&f.description);
    let _ = writeln!(html, "    <article class=\"finding-card\">");
    let _ = writeln!(html, "      <div class=\"finding-head\">");
    let _ = writeln!(
        html,
        "        <span class=\"badge {}\">{}</span>",
        severity_badge_class(&f.severity),
        severity_text(&f.severity)
    );
    let _ = writeln!(
        html,
        "        <span class=\"finding-kind\">{kind_label}</span>"
    );
    let _ = writeln!(
        html,
        "        <span class=\"finding-type mono\">{ftype}</span>"
    );
    let _ = writeln!(html, "      </div>");
    let _ = writeln!(html, "      <p class=\"finding-desc\">{desc}</p>");
    if let Some(ref fix) = f.correction {
        let _ = writeln!(
            html,
            "      <p class=\"finding-fix\"><strong>Remediation:</strong> {}</p>",
            escape_html(fix)
        );
    }
    let _ = writeln!(html, "    </article>");
}

const CSS_STYLES: &str = r#"
:root {
  --bg: #0b0f17;
  --surface: #111827;
  --surface-2: #161f31;
  --border: #1f2937;
  --text: #f3f4f6;
  --muted: #9ca3af;
  --accent: #38bdf8;
  --safe: #10b981;
  --warn: #f59e0b;
  --high: #f97316;
  --crit: #ef4444;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
.container { max-width: 1200px; margin: 0 auto; padding: 28px 20px 48px; }
.header {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;
  gap: 16px; padding-bottom: 20px; border-bottom: 1px solid var(--border); margin-bottom: 24px;
}
.brand-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 10px; }
.brand-mark {
  background: linear-gradient(135deg, #38bdf8, #818cf8); color: #0b0f17;
  font-weight: 800; font-size: 12px; letter-spacing: 1.4px; padding: 3px 9px; border-radius: 6px;
}
.pill {
  font-size: 11px; font-weight: 600; letter-spacing: 0.6px; padding: 3px 9px;
  border-radius: 999px; border: 1px solid var(--border); background: var(--surface); color: var(--muted);
}
.pill-airgap { color: #34d399; border-color: rgba(16,185,129,0.35); background: rgba(16,185,129,0.08); }
.pill-net { color: #38bdf8; border-color: rgba(56,189,248,0.35); background: rgba(56,189,248,0.08); }
.pill-batch { color: #c084fc; border-color: rgba(192,132,252,0.35); background: rgba(192,132,252,0.08); }
h1 { margin: 0 0 6px; font-size: 26px; font-weight: 700; letter-spacing: -0.02em; }
h2 { margin: 0 0 16px; font-size: 16px; font-weight: 700; letter-spacing: -0.01em; color: #e5e7eb; }
.subtitle { margin: 0; color: var(--muted); font-size: 14px; }
.header-actions { display: flex; align-items: center; gap: 10px; }
.btn-print {
  background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
  padding: 7px 12px; border-radius: 8px; font-size: 12px; font-weight: 600; cursor: pointer;
}
.btn-print:hover { border-color: var(--accent); color: var(--accent); }
.cards-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 14px; margin-bottom: 20px;
}
.card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
  padding: 18px 20px;
}
.card-label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); font-weight: 600; }
.card-value { font-size: 22px; font-weight: 700; margin: 8px 0 6px; color: var(--text); }
.card-value-row { display: flex; align-items: center; gap: 10px; margin: 8px 0 6px; }
.card-value-row .card-value { margin: 0; }
.card-sub { font-size: 12px; color: var(--muted); }
.value-danger { color: #f87171; }
.value-safe { color: #34d399; }
.badge {
  display: inline-block; font-size: 11px; font-weight: 700; letter-spacing: 0.6px;
  padding: 3px 8px; border-radius: 6px; text-transform: uppercase;
}
.badge-safe { background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.35); }
.badge-low { background: rgba(56,189,248,0.15); color: #38bdf8; border: 1px solid rgba(56,189,248,0.35); }
.badge-medium { background: rgba(245,158,11,0.16); color: #fbbf24; border: 1px solid rgba(245,158,11,0.35); }
.badge-high { background: rgba(249,115,22,0.16); color: #fb923c; border: 1px solid rgba(249,115,22,0.35); }
.badge-critical { background: rgba(239,68,68,0.16); color: #f87171; border: 1px solid rgba(239,68,68,0.35); }
.charts-grid { display: grid; grid-template-columns: minmax(280px, 1fr) minmax(340px, 1.5fr); gap: 16px; margin-bottom: 20px; }
@media (max-width: 860px) { .charts-grid { grid-template-columns: 1fr; } }
.panel {
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
  padding: 20px; margin-bottom: 20px;
}
.charts-grid .panel { margin-bottom: 0; }
.donut-wrap { display: flex; flex-wrap: wrap; align-items: center; gap: 20px; }
.donut-svg { width: 170px; height: 170px; flex-shrink: 0; }
.bars-svg { width: 100%; height: auto; display: block; }
.legend { list-style: none; margin: 0; padding: 0; flex: 1; min-width: 160px; }
.legend li { display: flex; align-items: center; gap: 8px; font-size: 13px; padding: 4px 0; }
.swatch { width: 10px; height: 10px; border-radius: 3px; flex-shrink: 0; }
.legend-name { color: #d1d5db; flex: 1; }
.legend-val { color: var(--muted); font-size: 12px; }
.info-note {
  margin-top: 14px; padding: 10px 12px; border-radius: 8px; font-size: 12.5px;
  background: rgba(56,189,248,0.08); border: 1px solid rgba(56,189,248,0.25); color: #cbd5e1;
}
.empty-chart { color: var(--muted); font-size: 13px; padding: 24px 0; }
.section-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }
.section-head h2 { margin: 0; }
.row-count { font-size: 12px; color: var(--muted); }
.controls { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; margin-bottom: 14px; }
.filter-group, .search-group { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.filter-btn {
  background: var(--surface-2); color: var(--muted); border: 1px solid var(--border);
  padding: 6px 12px; border-radius: 8px; font-size: 12px; font-weight: 600; cursor: pointer;
}
.filter-btn.active { background: rgba(56,189,248,0.14); color: var(--accent); border-color: rgba(56,189,248,0.4); }
.select-input, .search-input {
  background: var(--bg); color: var(--text); border: 1px solid var(--border);
  padding: 6px 10px; border-radius: 8px; font-size: 12.5px;
}
.search-input { min-width: 220px; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th {
  font-size: 11px; text-transform: uppercase; letter-spacing: 0.7px; color: var(--muted);
  user-select: none; white-space: nowrap;
}
th[data-sort] { cursor: pointer; }
th[data-sort]:hover { color: var(--accent); }
.num { text-align: right; white-space: nowrap; }
.addr-cell { max-width: 280px; word-break: break-all; font-size: 12px; }
.btn-copy {
  background: var(--surface-2); color: var(--muted); border: 1px solid var(--border);
  border-radius: 5px; font-size: 10.5px; padding: 2px 6px; margin-left: 6px; cursor: pointer;
}
.btn-copy:hover { color: var(--text); border-color: var(--accent); }
.dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }
.sub-sats { font-size: 11px; color: var(--muted); margin-top: 2px; }
.reason-text { font-size: 12.5px; color: #d1d5db; }
.clean-state {
  display: flex; align-items: center; gap: 14px; padding: 18px; border-radius: 10px;
  background: rgba(16,185,129,0.08); border: 1px solid rgba(16,185,129,0.3);
}
.clean-icon {
  width: 34px; height: 34px; border-radius: 50%; display: grid; place-items: center;
  background: rgba(16,185,129,0.2); color: #34d399; font-weight: 800; font-size: 18px; flex-shrink: 0;
}
.clean-state p { margin: 4px 0 0; color: var(--muted); font-size: 13px; }
.checklist { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
.check-item { background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
.check-label { display: flex; align-items: flex-start; gap: 10px; cursor: pointer; }
.check-box { margin-top: 4px; accent-color: var(--safe); }
.prio {
  font-size: 11px; font-weight: 800; padding: 2px 7px; border-radius: 5px;
  flex-shrink: 0; margin-top: 1px;
}
.prio-p0 { background: rgba(239,68,68,0.2); color: #f87171; }
.prio-p1 { background: rgba(249,115,22,0.2); color: #fb923c; }
.prio-p2 { background: rgba(245,158,11,0.2); color: #fbbf24; }
.prio-p3 { background: rgba(56,189,248,0.2); color: #38bdf8; }
.check-body { display: flex; flex-direction: column; gap: 3px; }
.check-body strong { font-size: 13.5px; color: var(--text); }
.check-body span { font-size: 12.5px; color: var(--muted); }
.findings-list { display: grid; gap: 10px; }
.finding-card { background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
.finding-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 6px; }
.finding-kind { font-size: 10.5px; font-weight: 700; color: var(--muted); letter-spacing: 0.7px; }
.finding-type { font-size: 12.5px; color: var(--accent); font-weight: 600; }
.finding-desc { margin: 0 0 6px; font-size: 13px; color: #e5e7eb; }
.finding-fix { margin: 0; font-size: 12.5px; color: var(--muted); }
.muted { color: var(--muted); font-size: 13px; }
.footer {
  margin-top: 28px; padding-top: 16px; border-top: 1px solid var(--border);
  font-size: 12px; color: var(--muted); text-align: center;
}
@media print {
  body { background: #ffffff; color: #111827; }
  .card, .panel, .check-item, .finding-card { background: #ffffff; border-color: #d1d5db; color: #111827; }
  .btn-print, .controls, .btn-copy { display: none; }
}
"#;

const INLINE_JS: &str = r#"
(function() {
  var printBtn = document.getElementById('btn-print');
  if (printBtn) {
    printBtn.addEventListener('click', function() { window.print(); });
  }

  document.addEventListener('click', function(e) {
    var btn = e.target.closest('.btn-copy');
    if (!btn) return;
    var val = btn.getAttribute('data-copy') || '';
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(val).then(function() {
        var orig = btn.textContent;
        btn.textContent = 'Copied';
        setTimeout(function() { btn.textContent = orig; }, 1200);
      });
    }
  });

  var table = document.getElementById('exposure-table');
  if (!table) return;
  var tbody = table.querySelector('tbody');
  var statusFilter = 'all';
  var scriptFilter = document.getElementById('script-filter');
  var searchInput = document.getElementById('table-search');
  var rowCountEl = document.getElementById('row-count');
  var sortKey = 'sats';
  var sortAsc = false;

  function applyFilters() {
    var rows = Array.prototype.slice.call(tbody.querySelectorAll('tr'));
    var scriptVal = scriptFilter ? scriptFilter.value : 'all';
    var q = searchInput ? searchInput.value.trim().toLowerCase() : '';
    var visible = 0;
    rows.forEach(function(tr) {
      var st = tr.getAttribute('data-status') || '';
      var sc = tr.getAttribute('data-script') || '';
      var hay = (
        (tr.getAttribute('data-addr') || '') + ' ' +
        sc + ' ' +
        (tr.getAttribute('data-cat') || '') + ' ' +
        (tr.getAttribute('data-txid') || '') + ' ' +
        (tr.getAttribute('data-reason') || '')
      ).toLowerCase();
      var ok = (statusFilter === 'all' || st === statusFilter) &&
               (scriptVal === 'all' || sc === scriptVal) &&
               (!q || hay.indexOf(q) !== -1);
      tr.style.display = ok ? '' : 'none';
      if (ok) visible++;
    });
    if (rowCountEl) {
      rowCountEl.textContent = visible + ' row(s)';
    }
  }

  function applySort() {
    var rows = Array.prototype.slice.call(tbody.querySelectorAll('tr'));
    rows.sort(function(a, b) {
      var cmp = 0;
      if (sortKey === 'sats') {
        var na = Number(a.getAttribute('data-sats') || '0');
        var nb = Number(b.getAttribute('data-sats') || '0');
        cmp = na - nb;
      } else {
        var sa = a.getAttribute('data-' + sortKey) || '';
        var sb = b.getAttribute('data-' + sortKey) || '';
        cmp = sa < sb ? -1 : (sa > sb ? 1 : 0);
      }
      if (cmp === 0) {
        var aa = a.getAttribute('data-addr') || '';
        var ab = b.getAttribute('data-addr') || '';
        cmp = aa < ab ? -1 : (aa > ab ? 1 : 0);
      }
      return sortAsc ? cmp : -cmp;
    });
    rows.forEach(function(r) { tbody.appendChild(r); });
  }

  var filterBtns = document.querySelectorAll('.filter-btn');
  filterBtns.forEach(function(btn) {
    btn.addEventListener('click', function() {
      filterBtns.forEach(function(b) { b.classList.remove('active'); });
      btn.classList.add('active');
      statusFilter = btn.getAttribute('data-status-filter') || 'all';
      applyFilters();
    });
  });

  if (scriptFilter) scriptFilter.addEventListener('change', applyFilters);
  if (searchInput) searchInput.addEventListener('input', applyFilters);

  table.querySelectorAll('th[data-sort]').forEach(function(th) {
    th.addEventListener('click', function() {
      var key = th.getAttribute('data-sort');
      if (sortKey === key) {
        sortAsc = !sortAsc;
      } else {
        sortKey = key;
        sortAsc = key !== 'sats';
      }
      applySort();
    });
  });
})();
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{FindingCategory, Stats, Summary};
    use serde_json::json;

    fn sample_exposed_report() -> Report {
        let findings = vec![
            Finding {
                finding_type: FindingType::ExposedPubkey,
                severity: Severity::Critical,
                description:
                    "3 unspent output(s) have exposed public keys (350000 sats at quantum risk)"
                        .into(),
                details: json!({
                    "total_sats_at_risk": 350_000,
                    "outputs": [
                        {
                            "address": "bc1pquantumtaproot0000000000000000000000000000000000000000",
                            "script_type": "P2tr",
                            "reason": "Taproot scriptPubKey publishes the tweaked x-only public key",
                            "amount_sats": 200_000,
                            "txid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "vout": 0
                        },
                        {
                            "address": "bc1qreusedsegwit0000000000000000000000000000",
                            "script_type": "P2wpkh",
                            "reason": "Hashed-pubkey address still holds funds after a prior spend revealed the public key",
                            "amount_sats": 100_000,
                            "txid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "vout": 1
                        },
                        {
                            "address": "script:p2pk_raw_pubkey",
                            "script_type": "P2pk",
                            "reason": "P2PK scriptPubKey contains the raw public key",
                            "amount_sats": 50_000,
                            "txid": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                            "vout": 0
                        }
                    ]
                }),
                correction: Some("Move funds to a fresh P2WPKH address.".into()),
                category: FindingCategory::Finding,
            },
            Finding {
                finding_type: FindingType::AddressReuse,
                severity: Severity::High,
                description: "1 address was reused across multiple receipts".into(),
                details: json!({}),
                correction: Some("Use a new address for each receipt.".into()),
                category: FindingCategory::Finding,
            },
        ];
        let warnings = vec![Finding {
            finding_type: FindingType::HistoricalExposedPubkey,
            severity: Severity::Low,
            description: "1 spent address(es) previously exposed a public key".into(),
            details: json!({
                "addresses": [
                    {
                        "address": "1LegacySpentAddress00000000000000",
                        "script_type": "P2pkh",
                        "reason": "Spending transaction revealed the public key in scriptSig",
                        "amount_sats": 0,
                        "txid": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                        "vout": 0
                    }
                ]
            }),
            correction: None,
            category: FindingCategory::Warning,
        }];
        let summary = Summary::from_findings(&findings, &warnings);
        Report {
            findings,
            warnings,
            stats: Stats {
                transactions_analyzed: 12,
                addresses_derived: 40,
                total_utxos: 5,
                total_balance_sats: 1_000_000,
            },
            summary,
        }
    }

    #[test]
    fn test_escape_html_prevents_xss() {
        let payload = r#"<script>alert("xss")</script>'&"#;
        let escaped = escape_html(payload);
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;&#x27;&amp;"
        );
    }

    #[test]
    fn test_html_report_escapes_malicious_fields() {
        let mut report = sample_exposed_report();
        report.findings[0].details["outputs"][0]["address"] = json!("<img src=x onerror=alert(1)>");
        report.findings[0].details["outputs"][0]["reason"] = json!(r#""><script>evil()</script>"#);
        report.findings[0].description = "desc <b>bold</b> & 'quote'".into();

        let opts = HtmlReportOptions {
            title: Some("Audit <script>pwn()</script>".into()),
            network: Some(r#"mainnet" onmouseover="x"#.into()),
            ..Default::default()
        };

        let html = render_html_report(&report, &opts);
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(!html.contains("<script>evil()</script>"));
        assert!(!html.contains("<script>pwn()</script>"));
        assert!(!html.contains(r#"onmouseover="x""#));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;script&gt;evil()&lt;/script&gt;"));
    }

    #[test]
    fn test_html_report_is_strictly_airgapped_zero_external_urls() {
        let report = sample_exposed_report();
        let html = render_html_report(&report, &HtmlReportOptions::default());

        assert!(html.contains("default-src 'none'"));
        assert!(
            !html.contains("http://"),
            "air-gapped HTML must not contain http:// URLs"
        );
        assert!(
            !html.contains("https://"),
            "air-gapped HTML must not contain https:// URLs"
        );
        assert!(
            !html.contains("<link "),
            "air-gapped HTML must not contain external <link> tags"
        );
        assert!(
            !html.contains("@import"),
            "air-gapped HTML must not contain CSS @import"
        );
    }

    #[test]
    fn test_html_report_is_deterministic() {
        let report = sample_exposed_report();
        let opts = HtmlReportOptions {
            network: Some("mainnet".into()),
            wallets_scanned: Some(3),
            batch_mode: true,
            duplicates_removed: 1,
            ..Default::default()
        };
        let a = render_html_report(&report, &opts);
        let b = render_html_report(&report, &opts);
        assert_eq!(a, b);
    }

    #[test]
    fn test_html_report_contains_cards_svgs_table_and_checklist() {
        let report = sample_exposed_report();
        let opts = HtmlReportOptions {
            network: Some("mainnet".into()),
            wallets_scanned: Some(2),
            batch_mode: true,
            duplicates_removed: 1,
            ..Default::default()
        };
        let html = render_html_report(&report, &opts);

        // Summary cards
        assert!(html.contains("0.01000000 BTC"));
        assert!(html.contains("0.00350000 BTC"));
        assert!(html.contains("0.00650000 BTC"));
        assert!(html.contains("BATCH PORTFOLIO · 2 ENTRIES"));
        assert!(html.contains("Deduplicated 1 repeated batch entry(ies)."));

        // Inline SVGs
        assert!(html.contains("donut-svg"));
        assert!(html.contains("bars-svg"));
        assert!(html.contains("Taproot (P2TR)"));
        assert!(html.contains("Reused P2WPKH"));
        assert!(html.contains("P2PK / Bare Multisig"));
        assert!(html.contains("Safe (Hash-Locked)"));

        // Table rows ordered by sats descending
        let pos_p2tr = html.find("bc1pquantumtaproot").unwrap();
        let pos_wpkh = html.find("bc1qreusedsegwit").unwrap();
        let pos_p2pk = html.find("script:p2pk_raw_pubkey").unwrap();
        let pos_hist = html.find("1LegacySpentAddress").unwrap();
        assert!(pos_p2tr < pos_wpkh && pos_wpkh < pos_p2pk && pos_p2pk < pos_hist);

        // Prioritized checklist
        assert!(html.contains("Post-Quantum Migration Action Checklist"));
        assert!(html.contains("P0"));
        assert!(html.contains("P1"));
        assert!(html.contains("P2"));
        assert!(html.contains("P3"));
    }

    #[test]
    fn test_html_report_clean_wallet() {
        let report = Report {
            findings: vec![],
            warnings: vec![],
            stats: Stats {
                transactions_analyzed: 4,
                addresses_derived: 20,
                total_utxos: 2,
                total_balance_sats: 500_000,
            },
            summary: Summary::from_findings(&[], &[]),
        };
        let html = render_html_report(&report, &HtmlReportOptions::default());
        assert!(html.contains("QUANTUM RISK: SAFE"));
        assert!(html.contains("0 Quantum-Exposed UTXOs Detected"));
        assert!(html.contains("0.00500000 BTC"));
        assert!(html.contains("0.00000000 BTC"));
    }
}
