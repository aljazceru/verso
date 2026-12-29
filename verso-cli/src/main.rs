use clap::{Parser, ValueEnum};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use verso_core::batch::{load_batch_file, merge_and_dedup_descriptors};
use verso_core::html_report::{render_html_report, HtmlReportOptions};
use verso_core::report::{Finding, FindingType, Report, Severity};

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum OutputFormat {
    /// Machine-readable JSON report (default)
    Json,
    /// Human-readable terminal summary
    Text,
    /// Self-contained air-gapped HTML quantum-exposure audit report
    Html,
}

#[derive(Parser, Debug)]
#[command(
    name = "verso",
    version,
    about = "Bitcoin wallet privacy and quantum-exposure analyzer"
)]
struct Cli {
    /// Bitcoin wallet descriptors (one or more; pairs of external+internal)
    #[arg(required_unless_present = "batch", num_args = 0..)]
    descriptors: Vec<String>,

    /// Read descriptors/xpubs from a text file (ignores blank lines and # comments)
    #[arg(long, value_name = "FILE")]
    batch: Option<PathBuf>,

    /// Bitcoin network
    #[arg(long, default_value = "mainnet")]
    network: String,

    /// Backend type: "bitcoind" or "esplora"
    #[arg(long, default_value = "bitcoind")]
    backend: String,

    /// Bitcoind RPC URL (for bitcoind backend)
    #[arg(long)]
    bitcoind_url: Option<String>,

    /// Bitcoind cookie file path (for auth)
    #[arg(long)]
    bitcoind_cookie: Option<PathBuf>,

    /// Bitcoind RPC username
    #[arg(long)]
    bitcoind_user: Option<String>,

    /// Bitcoind RPC password
    #[arg(long)]
    bitcoind_pass: Option<String>,

    /// Esplora API URL (for esplora backend). Prefer a local instance.
    #[arg(long, default_value = "http://127.0.0.1:3002")]
    esplora_url: String,

    /// Allow querying public Esplora servers (blockstream.info / mempool.space)
    #[arg(long)]
    allow_public_esplora: bool,

    /// Known risky txids (CSV of txids)
    #[arg(long)]
    known_risky_txids: Option<String>,

    /// Known exchange txids (CSV of txids)
    #[arg(long)]
    known_exchange_txids: Option<String>,

    /// Max addresses to scan per keychain
    #[arg(long, default_value = "1000")]
    derivation_limit: u32,

    /// Parent-transaction ancestry depth
    #[arg(long, default_value = "6")]
    ancestry_depth: u32,

    /// Data directory for wallet persistence
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Don't persist wallet state (ephemeral scan)
    #[arg(long)]
    no_persist: bool,

    /// Output format: "json" (default), "text", or "html"
    #[arg(long, short = 'f', value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,

    /// Write rendered report to a file instead of stdout
    #[arg(long, short = 'o', value_name = "PATH")]
    output: Option<PathBuf>,

    /// Pretty-print JSON output
    #[arg(long, short = 'p')]
    pretty: bool,
}

fn parse_network(name: &str) -> Result<bitcoin::Network, String> {
    match name {
        "mainnet" | "bitcoin" => Ok(bitcoin::Network::Bitcoin),
        "testnet" | "testnet3" => Ok(bitcoin::Network::Testnet),
        "signet" => Ok(bitcoin::Network::Signet),
        "regtest" => Ok(bitcoin::Network::Regtest),
        "testnet4" => Ok(bitcoin::Network::Testnet4),
        other => Err(format!("Unknown network: {other}")),
    }
}

fn resolve_descriptors(
    cli_descriptors: &[String],
    batch_path: Option<&Path>,
) -> Result<(Vec<String>, bool, usize), String> {
    if let Some(path) = batch_path {
        let batch = load_batch_file(path).map_err(|e| e.to_string())?;
        let (merged, merge_dups) = merge_and_dedup_descriptors(cli_descriptors, &batch.entries);
        let total_dups = batch.duplicates_removed + merge_dups;
        if merged.is_empty() {
            return Err("No descriptors provided".into());
        }
        Ok((merged, true, total_dups))
    } else {
        let (merged, dups) = merge_and_dedup_descriptors(cli_descriptors, &[]);
        if merged.is_empty() {
            return Err("At least one descriptor or --batch <FILE> is required".into());
        }
        Ok((merged, false, dups))
    }
}

fn render_output(
    report: &Report,
    format: OutputFormat,
    pretty: bool,
    html_opts: &HtmlReportOptions,
) -> String {
    match format {
        OutputFormat::Json => {
            if pretty {
                serde_json::to_string_pretty(report).unwrap()
            } else {
                serde_json::to_string(report).unwrap()
            }
        }
        OutputFormat::Text => format_report_text(report),
        OutputFormat::Html => render_html_report(report, html_opts),
    }
}

fn write_or_print_output(
    rendered: &str,
    format: OutputFormat,
    output_path: Option<&Path>,
) -> Result<(), String> {
    if let Some(path) = output_path {
        std::fs::write(path, rendered)
            .map_err(|e| format!("Failed to write report to '{}': {e}", path.display()))?;
        let label = match format {
            OutputFormat::Json => "JSON",
            OutputFormat::Text => "text",
            OutputFormat::Html => "HTML",
        };
        eprintln!("Wrote {label} report to {}", path.display());
    } else if matches!(format, OutputFormat::Json) {
        println!("{rendered}");
    } else {
        print!("{rendered}");
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    let (descriptors, batch_mode, duplicates_removed) =
        match resolve_descriptors(&cli.descriptors, cli.batch.as_deref()) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("Error: {err}");
                std::process::exit(1);
            }
        };

    if batch_mode {
        eprintln!(
            "[batch] Loaded {} unique descriptor/key entry(ies){}",
            descriptors.len(),
            if duplicates_removed > 0 {
                format!(" ({duplicates_removed} duplicate(s) removed)")
            } else {
                String::new()
            }
        );
    }

    let network = match parse_network(cli.network.as_str()) {
        Ok(n) => n,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };

    let backend = match cli.backend.as_str() {
        "bitcoind" => {
            let url = cli.bitcoind_url.clone().unwrap_or_else(|| match network {
                bitcoin::Network::Bitcoin => "http://127.0.0.1:8332".to_string(),
                bitcoin::Network::Regtest => "http://127.0.0.1:18443".to_string(),
                bitcoin::Network::Signet => "http://127.0.0.1:38332".to_string(),
                bitcoin::Network::Testnet | bitcoin::Network::Testnet4 => {
                    "http://127.0.0.1:18332".to_string()
                }
            });
            let auth = if let Some(cookie) = cli.bitcoind_cookie {
                verso_core::config::BitcoindAuth::Cookie(cookie)
            } else if let (Some(user), Some(pass)) = (cli.bitcoind_user, cli.bitcoind_pass) {
                verso_core::config::BitcoindAuth::UserPass { user, pass }
            } else {
                eprintln!(
                    "Error: bitcoind backend requires --bitcoind-cookie or --bitcoind-user/pass"
                );
                std::process::exit(1);
            };
            verso_core::config::BackendConfig::Bitcoind { url, auth }
        }
        "esplora" => {
            if verso_core::config::is_public_esplora_url(&cli.esplora_url) {
                eprintln!(
                    "WARNING: {} is a public Esplora server. Your wallet addresses and transaction \
                     history will be visible to that operator. Prefer Bitcoin Core RPC or a local \
                     Esplora/electrs instance (e.g. http://127.0.0.1:3002). Pass --allow-public-esplora \
                     to proceed.",
                    cli.esplora_url
                );
                if !cli.allow_public_esplora {
                    std::process::exit(1);
                }
            }
            verso_core::config::BackendConfig::Esplora {
                url: cli.esplora_url,
            }
        }
        other => {
            eprintln!("Unknown backend: {}. Use 'bitcoind' or 'esplora'", other);
            std::process::exit(1);
        }
    };

    let known_risky_txids = match cli.known_risky_txids {
        Some(s) => match parse_txids(&s) {
            Ok(set) => Some(set),
            Err(err) => {
                eprintln!("Invalid --known-risky-txids value: {}", err);
                std::process::exit(1);
            }
        },
        None => None,
    };

    let known_exchange_txids = match cli.known_exchange_txids {
        Some(s) => match parse_txids(&s) {
            Ok(set) => Some(set),
            Err(err) => {
                eprintln!("Invalid --known-exchange-txids value: {}", err);
                std::process::exit(1);
            }
        },
        None => None,
    };

    let (progress_tx, mut progress_rx) =
        tokio::sync::mpsc::unbounded_channel::<verso_core::config::ScanProgress>();
    tokio::spawn(async move {
        while let Some(p) = progress_rx.recv().await {
            if let Some(pct) = p.percent {
                eprintln!("[{}] {} ({:.0}%)", p.phase, p.message, pct);
            } else {
                eprintln!("[{}] {}", p.phase, p.message);
            }
        }
    });

    let ephemeral = cli.no_persist || cli.data_dir.is_none();
    let wallets_scanned = descriptors.len();

    let config = verso_core::config::ScanConfig {
        descriptors,
        network,
        backend,
        known_risky_txids,
        known_exchange_txids,
        derivation_limit: cli.derivation_limit,
        data_dir: cli.data_dir,
        ephemeral,
        progress_tx: Some(progress_tx),
        ancestry_depth: cli.ancestry_depth,
        allow_public_esplora: cli.allow_public_esplora,
        ..verso_core::config::ScanConfig::defaults()
    };

    let html_opts = HtmlReportOptions {
        title: None,
        network: Some(cli.network.clone()),
        wallets_scanned: Some(wallets_scanned),
        batch_mode,
        duplicates_removed,
    };

    match verso_core::scan(config).await {
        Ok(report) => {
            let rendered = render_output(&report, cli.format, cli.pretty, &html_opts);
            if let Err(err) = write_or_print_output(&rendered, cli.format, cli.output.as_deref()) {
                eprintln!("Error: {err}");
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    }
}

fn format_btc(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    format!("{whole}.{frac:08} BTC ({sats} sats)")
}

fn severity_label(sev: &Severity) -> &'static str {
    match sev {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
    }
}

fn format_finding_block(out: &mut String, f: &Finding) {
    let _ = writeln!(
        out,
        "  [{:<8}] {:?}: {}",
        severity_label(&f.severity),
        f.finding_type,
        f.description
    );
    if let Some(ref fix) = f.correction {
        let _ = writeln!(out, "             Fix: {fix}");
    }
}

fn format_report_text(report: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== Verso Privacy & Quantum Exposure Audit ===");
    let _ = writeln!(
        out,
        "Score: {}/100  |  Findings: {}  |  Warnings: {}  |  Status: {}",
        report.summary.privacy_score,
        report.summary.findings,
        report.summary.warnings,
        if report.summary.clean {
            "CLEAN"
        } else if !report.findings.is_empty() {
            "FINDINGS DETECTED"
        } else {
            "WARNINGS ONLY"
        }
    );
    let _ = writeln!(
        out,
        "Stats: {} txs | {} addresses | {} UTXOs | {}",
        report.stats.transactions_analyzed,
        report.stats.addresses_derived,
        report.stats.total_utxos,
        format_btc(report.stats.total_balance_sats),
    );

    if let Some(q) = report
        .findings
        .iter()
        .find(|f| f.finding_type == FindingType::ExposedPubkey)
    {
        let sats = q.details["total_sats_at_risk"].as_u64().unwrap_or(0);
        let count = q.details["outputs"].as_array().map_or(0, |arr| arr.len());
        let _ = writeln!(
            out,
            "Quantum risk: {} funded output(s) with exposed pubkeys totaling {}",
            count,
            format_btc(sats)
        );
    }

    if !report.findings.is_empty() {
        let _ = writeln!(out, "\nFindings ({}):", report.findings.len());
        for f in &report.findings {
            format_finding_block(&mut out, f);
        }
    }

    if !report.warnings.is_empty() {
        let _ = writeln!(out, "\nWarnings ({}):", report.warnings.len());
        for w in &report.warnings {
            format_finding_block(&mut out, w);
        }
    }

    if report.summary.clean {
        let _ = writeln!(out, "\nNo privacy leaks or quantum-exposed UTXOs detected.");
    }

    out
}

fn parse_txids(s: &str) -> Result<HashSet<bitcoin::Txid>, String> {
    let mut txids = HashSet::new();
    for raw in s.split(',') {
        let txid_str = raw.trim();
        if txid_str.is_empty() {
            continue;
        }
        let parsed: bitcoin::Txid = txid_str
            .parse()
            .map_err(|_| format!("invalid txid '{}'", txid_str))?;
        txids.insert(parsed);
    }
    Ok(txids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use verso_core::report::{FindingCategory, Stats, Summary};

    fn sample_report() -> Report {
        let findings = vec![Finding {
            finding_type: FindingType::ExposedPubkey,
            severity: Severity::Critical,
            description:
                "1 unspent output(s) have exposed public keys (150000 sats at quantum risk)".into(),
            details: serde_json::json!({
                "total_sats_at_risk": 150_000,
                "outputs": [{
                    "address": "bc1pexample",
                    "script_type": "P2tr",
                    "reason": "Taproot scriptPubKey publishes the tweaked x-only public key",
                    "amount_sats": 150_000,
                    "txid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "vout": 0
                }]
            }),
            correction: Some("Move funds to a fresh P2WPKH address.".into()),
            category: FindingCategory::Finding,
        }];
        let warnings = vec![];
        let summary = Summary::from_findings(&findings, &warnings);
        Report {
            findings,
            warnings,
            stats: Stats {
                transactions_analyzed: 3,
                addresses_derived: 20,
                total_utxos: 1,
                total_balance_sats: 150_000,
            },
            summary,
        }
    }

    #[test]
    fn test_parse_network_aliases() {
        assert_eq!(parse_network("mainnet").unwrap(), bitcoin::Network::Bitcoin);
        assert_eq!(parse_network("bitcoin").unwrap(), bitcoin::Network::Bitcoin);
        assert_eq!(
            parse_network("testnet4").unwrap(),
            bitcoin::Network::Testnet4
        );
        assert_eq!(parse_network("signet").unwrap(), bitcoin::Network::Signet);
        assert_eq!(parse_network("regtest").unwrap(), bitcoin::Network::Regtest);
        assert!(parse_network("unknown").is_err());
    }

    #[test]
    fn test_parse_txids_valid_and_invalid() {
        let valid = "0000000000000000000000000000000000000000000000000000000000000001";
        let set = parse_txids(&format!(" {valid} , ")).unwrap();
        assert_eq!(set.len(), 1);
        assert!(parse_txids("not-a-txid").is_err());
    }

    #[test]
    fn test_format_report_text_includes_quantum_and_findings() {
        let report = sample_report();
        let text = format_report_text(&report);
        assert!(text.contains("Verso Privacy & Quantum Exposure Audit"));
        assert!(text.contains("Quantum risk: 1 funded output(s)"));
        assert!(text.contains("0.00150000 BTC (150000 sats)"));
        assert!(text.contains("[CRITICAL] ExposedPubkey"));
        assert!(text.contains("Fix: Move funds to a fresh P2WPKH address."));
    }

    #[test]
    fn test_cli_parses_html_output_and_batch_flags() {
        let cli = Cli::try_parse_from([
            "verso",
            "--batch",
            "wallets.txt",
            "--format",
            "html",
            "--output",
            "audit.html",
            "--network",
            "mainnet",
        ])
        .expect("CLI should parse --batch + --format html + --output");
        assert_eq!(cli.batch, Some(PathBuf::from("wallets.txt")));
        assert_eq!(cli.format, OutputFormat::Html);
        assert_eq!(cli.output, Some(PathBuf::from("audit.html")));
        assert!(cli.descriptors.is_empty());
    }

    #[test]
    fn test_cli_requires_descriptor_or_batch() {
        let res = Cli::try_parse_from(["verso", "--format", "html"]);
        assert!(res.is_err());
    }

    #[test]
    fn test_cli_combines_positional_and_batch_file() {
        let tmp =
            std::env::temp_dir().join(format!("verso_cli_batch_test_{}.txt", std::process::id()));
        std::fs::write(
            &tmp,
            "# wallets\nwpkh(tpubA/0/*)\ntr(tpubB/<0;1>/*)\nwpkh(tpubA/0/*)\n",
        )
        .unwrap();

        let (merged, batch_mode, dups) =
            resolve_descriptors(&["tr(tpubB/<0;1>/*)".to_string()], Some(&tmp)).unwrap();
        let _ = std::fs::remove_file(&tmp);

        assert!(batch_mode);
        assert_eq!(merged, vec!["tr(tpubB/<0;1>/*)", "wpkh(tpubA/0/*)"]);
        assert_eq!(dups, 2);
    }

    #[test]
    fn test_render_and_write_html_output_to_file() {
        let report = sample_report();
        let opts = HtmlReportOptions {
            network: Some("mainnet".into()),
            wallets_scanned: Some(1),
            batch_mode: false,
            duplicates_removed: 0,
            ..Default::default()
        };
        let rendered = render_output(&report, OutputFormat::Html, false, &opts);
        let tmp =
            std::env::temp_dir().join(format!("verso_cli_html_out_{}.html", std::process::id()));
        write_or_print_output(&rendered, OutputFormat::Html, Some(&tmp)).unwrap();
        let written = std::fs::read_to_string(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);

        assert!(written.starts_with("<!DOCTYPE html>"));
        assert!(written.contains("bc1pexample"));
        assert!(!written.contains("http://"));
        assert!(!written.contains("https://"));
    }
}
