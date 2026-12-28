use clap::{Parser, ValueEnum};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::PathBuf;
use verso_core::report::{Finding, FindingType, Report, Severity};

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum OutputFormat {
    /// Machine-readable JSON report (default)
    Json,
    /// Human-readable terminal summary
    Text,
}

#[derive(Parser, Debug)]
#[command(
    name = "verso",
    version,
    about = "Bitcoin wallet privacy and quantum-exposure analyzer"
)]
struct Cli {
    /// Bitcoin wallet descriptors (one or more; pairs of external+internal)
    #[arg(required = true, num_args = 1..)]
    descriptors: Vec<String>,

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

    /// Output format: "json" (default) or "text"
    #[arg(long, short = 'f', value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,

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

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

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

    let config = verso_core::config::ScanConfig {
        descriptors: cli.descriptors,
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

    match verso_core::scan(config).await {
        Ok(report) => match cli.format {
            OutputFormat::Json => {
                let json = if cli.pretty {
                    serde_json::to_string_pretty(&report).unwrap()
                } else {
                    serde_json::to_string(&report).unwrap()
                };
                println!("{}", json);
            }
            OutputFormat::Text => {
                print!("{}", format_report_text(&report));
            }
        },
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
        let findings = vec![Finding {
            finding_type: FindingType::ExposedPubkey,
            severity: Severity::Critical,
            description:
                "1 unspent output(s) have exposed public keys (150000 sats at quantum risk)".into(),
            details: serde_json::json!({
                "total_sats_at_risk": 150_000,
                "outputs": [{ "address": "bc1p...", "amount_sats": 150_000 }]
            }),
            correction: Some("Move funds to a fresh P2WPKH address.".into()),
            category: FindingCategory::Finding,
        }];
        let warnings = vec![];
        let summary = Summary::from_findings(&findings, &warnings);
        let report = Report {
            findings,
            warnings,
            stats: Stats {
                transactions_analyzed: 3,
                addresses_derived: 20,
                total_utxos: 1,
                total_balance_sats: 150_000,
            },
            summary,
        };
        let text = format_report_text(&report);
        assert!(text.contains("Verso Privacy & Quantum Exposure Audit"));
        assert!(text.contains("Quantum risk: 1 funded output(s)"));
        assert!(text.contains("0.00150000 BTC (150000 sats)"));
        assert!(text.contains("[CRITICAL] ExposedPubkey"));
        assert!(text.contains("Fix: Move funds to a fresh P2WPKH address."));
    }
}
