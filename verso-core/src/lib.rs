pub mod backend;
pub mod batch;
pub mod config;
pub mod detectors;
pub mod error;
pub mod graph;
pub mod html_report;
pub mod report;
pub mod scanner;
pub mod storage;

pub use backend::ChainBackend;
pub use batch::{load_batch_file, merge_and_dedup_descriptors, parse_batch_str, BatchInput};
pub use config::ScanConfig;
pub use error::VersoError;
pub use graph::{
    script_type_from_script, GraphView, InputInfo, MockGraphBuilder, MockWalletGraph, OutputInfo,
    ScriptType, WalletGraph,
};
pub use html_report::{escape_html, render_html_report, HtmlReportOptions};
pub use report::Report;
pub use scanner::Scanner;
pub use storage::{clear_cache, default_data_dir};

use crate::backend::{BitcoindBackend, EsploraBackend};
use crate::config::{is_public_esplora_url, BackendConfig, ScanProgress};
use crate::graph::WalletGraph as WG;
use crate::report::{
    sort_by_severity, warning, Finding, FindingCategory, FindingType, Severity, Stats, Summary,
};

pub async fn scan(config: ScanConfig) -> Result<Report, VersoError> {
    // Progress helper closure
    let send_progress = |phase: &str, message: &str| {
        if let Some(tx) = &config.progress_tx {
            let _ = tx.send(ScanProgress {
                phase: phase.to_string(),
                message: message.to_string(),
                percent: None,
            });
        }
    };

    if config.is_cancelled() {
        return Err(VersoError::InvalidConfig("scan cancelled".into()));
    }

    // 1. Create scanner (parse descriptors + create/load wallet)
    send_progress("init", "Parsing descriptors...");
    let scanner = Scanner::new(&config).await?;
    let descriptor_warnings = scanner.warnings.clone();

    // 2. Create the chain backend
    send_progress("connect", "Connecting to backend...");
    let mut extra_warnings: Vec<Finding> = Vec::new();

    if let BackendConfig::Esplora { url } = &config.backend {
        if is_public_esplora_url(url) {
            extra_warnings.push(warning(
                FindingType::PublicEsplora,
                Severity::High,
                format!(
                    "Scan queried public Esplora server {url}. Address history is visible to that operator. Prefer Bitcoin Core RPC or a local/Tor Esplora instance."
                ),
                serde_json::json!({ "url": url }),
            ));
            if !config.allow_public_esplora {
                return Err(VersoError::InvalidConfig(format!(
                    "refusing to query public Esplora server {url} without explicit opt-in \
                     (--allow-public-esplora). Use Bitcoin Core or a local Esplora URL."
                )));
            }
        }
    }

    let backend: Box<dyn ChainBackend> = match &config.backend {
        BackendConfig::Bitcoind { url, auth } => Box::new(
            BitcoindBackend::new(url, auth, config.network)
                .map_err(|e| VersoError::BackendConnection(e.to_string()))?,
        ),
        BackendConfig::Esplora { url } => Box::new(
            EsploraBackend::new(url, config.network, config.derivation_limit)
                .map_err(|e| VersoError::BackendConnection(e.to_string()))?,
        ),
    };

    let (mut wallets, _) = scanner.into_wallets();

    // 4. Sync each wallet via backend
    send_progress("sync", "Syncing with blockchain...");
    for wallet_kind in wallets.iter_mut() {
        if config.is_cancelled() {
            return Err(VersoError::InvalidConfig("scan cancelled".into()));
        }
        let wallet_mut = wallet_kind.as_mut_wallet();
        backend
            .full_sync(wallet_mut, config.progress_tx.as_ref())
            .await?;
        wallet_kind.persist_if_needed().await?;
    }

    send_progress("analyze", "Building transaction graph...");
    let graph = WG::build(wallets, backend.as_ref(), config.network, &config).await?;

    send_progress("detect", "Running privacy analysis...");
    let all_detectors = detectors::all_detectors();
    let all_findings = detectors::run_all(&all_detectors, &graph, &config);

    let (mut findings, mut warnings): (Vec<_>, Vec<_>) = all_findings
        .into_iter()
        .partition(|f| f.category == FindingCategory::Finding);

    warnings.extend(extra_warnings);

    for note in descriptor_warnings {
        warnings.push(warning(
            FindingType::AmbiguousDescriptor,
            Severity::Low,
            note,
            serde_json::Value::Null,
        ));
    }

    if graph.notes.missing_txindex {
        warnings.push(warning(
            FindingType::IncompleteScan,
            Severity::High,
            "Bitcoin Core appears to be running without -txindex; parent transactions may be missing and some detectors can under-report.",
            serde_json::json!({ "reason": "missing_txindex" }),
        ));
    }
    if !graph.notes.missing_parent_txids.is_empty() {
        warnings.push(warning(
            FindingType::IncompleteScan,
            Severity::Medium,
            format!(
                "{} parent transaction(s) could not be fetched; ancestry-based detectors may be incomplete.",
                graph.notes.missing_parent_txids.len()
            ),
            serde_json::json!({
                "reason": "missing_parent_txs",
                "txids": graph.notes.missing_parent_txids.iter().map(|t| t.to_string()).collect::<Vec<_>>(),
            }),
        ));
    }
    if graph.notes.ancestry_depth_hit {
        warnings.push(warning(
            FindingType::IncompleteScan,
            Severity::Low,
            format!(
                "Ancestry walk stopped at the configured depth limit ({}).",
                config.ancestry_depth
            ),
            serde_json::json!({ "reason": "ancestry_depth", "depth": config.ancestry_depth }),
        ));
    }

    if derivation_limit_reached(&graph, config.derivation_limit) {
        warnings.push(warning(
            FindingType::IncompleteScan,
            Severity::Medium,
            format!(
                "Scan reached derivation_limit ({}) on a used address; later addresses may have been skipped.",
                config.derivation_limit
            ),
            serde_json::json!({ "reason": "derivation_limit", "limit": config.derivation_limit }),
        ));
    }

    sort_by_severity(&mut findings);
    sort_by_severity(&mut warnings);

    let utxos = graph.utxos();
    let stats = Stats {
        transactions_analyzed: graph.our_txids().len(),
        addresses_derived: graph.our_addresses().len(),
        total_utxos: utxos.len(),
        total_balance_sats: utxos.iter().map(|u| u.value_sats).sum(),
    };

    let summary = Summary::from_findings(&findings, &warnings);

    Ok(Report {
        findings,
        warnings,
        stats,
        summary,
    })
}

fn derivation_limit_reached(graph: &crate::graph::WalletGraph, limit: u32) -> bool {
    if limit == 0 {
        return false;
    }
    let used = |addr: &bitcoin::Address| {
        graph.our_txids().iter().any(|txid| {
            graph
                .output_addresses(*txid)
                .iter()
                .any(|o| o.address.as_ref() == Some(addr))
                || graph
                    .input_addresses(*txid)
                    .iter()
                    .any(|i| i.address.as_ref() == Some(addr))
        })
    };
    derivation_limit_reached_for_groups(&graph.keychain_groups(), limit, used)
}

fn derivation_limit_reached_for_groups(
    groups: &[(Vec<bitcoin::Address>, Vec<bitcoin::Address>)],
    limit: u32,
    used: impl Fn(&bitcoin::Address) -> bool,
) -> bool {
    if limit == 0 {
        return false;
    }
    let idx = limit as usize - 1;
    for (external, internal) in groups {
        if external.len() > idx && used(&external[idx]) {
            return true;
        }
        if internal.len() > idx && used(&internal[idx]) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BackendConfig;
    use bitcoin::Network;

    // Standard BDK testnet extended public key (same one used in scanner tests).
    const TPUB: &str = "tpubD6NzVbkrYhZ4XHndKkuB8FifXm8r5FQHwrN6oZuWCz13qb93rtgKvD4PQsqC4HP4yhV3tA2fqr2RbY5mNXfM7RxXUoeABoDtsFUq2zJq6YK";

    fn ext_desc() -> String {
        format!("wpkh({}/0/*)", TPUB)
    }

    fn int_desc() -> String {
        format!("wpkh({}/1/*)", TPUB)
    }

    fn ephemeral_config() -> ScanConfig {
        ScanConfig {
            descriptors: vec![ext_desc(), int_desc()],
            network: Network::Testnet,
            backend: BackendConfig::Esplora {
                url: "https://mempool.space/testnet/api".to_string(),
            },
            derivation_limit: 5,
            allow_public_esplora: true,
            ..ScanConfig::unit_test()
        }
    }

    /// Verify that scanner creation and wallet access work correctly for an
    /// ephemeral wallet (no network I/O required).
    #[tokio::test]
    async fn test_scanner_extract_ephemeral_wallet() {
        let config = ephemeral_config();
        let scanner = Scanner::new(&config).await.expect("Scanner::new failed");
        let (wallets, _) = scanner.into_wallets();
        let _wallet = wallets[0].as_wallet();
    }

    /// Verify the finding/warning partition logic independently.
    #[test]
    fn test_finding_warning_partition() {
        use crate::report::{Finding, FindingCategory, FindingType, Severity};

        let mut f1 = Finding {
            finding_type: FindingType::AddressReuse,
            severity: Severity::High,
            description: "addr reuse".to_string(),
            details: serde_json::Value::Null,
            correction: None,
            category: FindingCategory::Finding,
        };
        let mut f2 = Finding {
            finding_type: FindingType::Dust,
            severity: Severity::Low,
            description: "dust".to_string(),
            details: serde_json::Value::Null,
            correction: None,
            category: FindingCategory::Warning,
        };

        // Clone into a vec and partition.
        f1.category = FindingCategory::Finding;
        f2.category = FindingCategory::Warning;
        let all = vec![f1, f2];
        let (findings, warnings): (Vec<_>, Vec<_>) = all
            .into_iter()
            .partition(|f| f.category == FindingCategory::Finding);

        assert_eq!(findings.len(), 1);
        assert_eq!(warnings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(warnings[0].severity, Severity::Low);
    }

    /// Verify that Stats and Summary are computed correctly for an empty wallet.
    #[test]
    fn test_empty_report_is_clean() {
        use crate::report::{Stats, Summary};

        let findings: Vec<crate::report::Finding> = vec![];
        let warnings: Vec<crate::report::Finding> = vec![];

        let stats = Stats {
            transactions_analyzed: 0,
            addresses_derived: 0,
            total_utxos: 0,
            total_balance_sats: 0,
        };

        let summary = Summary::from_findings(&findings, &warnings);

        assert!(summary.clean);
        assert_eq!(summary.findings, 0);
        assert_eq!(summary.warnings, 0);
        assert_eq!(stats.transactions_analyzed, 0);
        assert_eq!(stats.addresses_derived, 0);
    }

    #[test]
    fn test_derivation_limit_checks_each_pair_and_keychain() {
        use bitcoin::{
            key::{Secp256k1, UntweakedKeypair},
            secp256k1::rand,
            Address, Network, XOnlyPublicKey,
        };

        let addr = || {
            let secp = Secp256k1::new();
            let kp = UntweakedKeypair::new(&secp, &mut rand::thread_rng());
            let (xonly, _) = XOnlyPublicKey::from_keypair(&kp);
            Address::p2tr(&secp, xonly, None, Network::Regtest)
        };

        let first_ext = vec![addr(), addr()];
        let first_int = vec![addr(), addr()];
        let second_ext = vec![addr(), addr()];
        let second_int = vec![addr(), addr()];
        let hit = second_int[1].clone();

        let groups = vec![(first_ext, first_int), (second_ext, second_int)];
        let reached = derivation_limit_reached_for_groups(&groups, 2, |a| *a == hit);
        assert!(
            reached,
            "a used last internal address on the second descriptor pair must trip the limit"
        );
    }
}
