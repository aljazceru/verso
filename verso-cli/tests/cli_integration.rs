use std::process::Command;

use bitcoin::secp256k1::{Keypair, Secp256k1, XOnlyPublicKey};
use bitcoin::{Address, Network, Txid};
use verso_core::detectors::{all_detectors, run_all};
use verso_core::graph::MockGraphBuilder;
use verso_core::html_report::{render_html_report, HtmlReportOptions};
use verso_core::report::{FindingCategory, Report, Stats, Summary};
use verso_core::ScanConfig;

fn make_txid(n: u8) -> Txid {
    let mut bytes = [0u8; 32];
    bytes[0] = n;
    Txid::from_slice(&bytes).expect("valid 32-byte txid")
}

use bitcoin::hashes::Hash as _;

fn p2tr_addr(seed: u8) -> Address {
    let secp = Secp256k1::new();
    let mut sk = [0u8; 32];
    sk[31] = seed.max(1);
    let kp = Keypair::from_seckey_slice(&secp, &sk).unwrap();
    let (xonly, _) = XOnlyPublicKey::from_keypair(&kp);
    Address::p2tr(&secp, xonly, None, Network::Bitcoin)
}

fn p2wpkh_addr(seed: u8) -> Address {
    let secp = Secp256k1::new();
    let mut sk = [0u8; 32];
    sk[31] = seed.max(1);
    let secret = bitcoin::secp256k1::SecretKey::from_slice(&sk).unwrap();
    let pk = bitcoin::CompressedPublicKey(secret.public_key(&secp));
    Address::p2wpkh(&pk, Network::Bitcoin)
}

#[test]
fn test_cli_help_documents_html_output_and_batch() {
    let bin = env!("CARGO_BIN_EXE_verso-cli");
    let out = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run verso-cli --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--batch"));
    assert!(stdout.contains("--output"));
    assert!(stdout.contains("html"));
}

#[test]
fn test_cli_missing_descriptors_and_batch_fails_cleanly() {
    let bin = env!("CARGO_BIN_EXE_verso-cli");
    let out = Command::new(bin)
        .args(["--format", "html"])
        .output()
        .expect("run verso-cli");
    assert!(!out.status.success());
}

#[test]
fn test_cli_batch_missing_file_fails_cleanly() {
    let bin = env!("CARGO_BIN_EXE_verso-cli");
    let out = Command::new(bin)
        .args([
            "--batch",
            "/tmp/verso_does_not_exist_99999.txt",
            "--backend",
            "esplora",
            "--format",
            "html",
        ])
        .output()
        .expect("run verso-cli");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("failed to read batch file"));
}

#[test]
fn test_cli_batch_comments_only_file_fails_cleanly() {
    let bin = env!("CARGO_BIN_EXE_verso-cli");
    let tmp = std::env::temp_dir().join(format!(
        "verso_empty_batch_integ_{}.txt",
        std::process::id()
    ));
    std::fs::write(&tmp, "# just a comment\n\n   # another\n").unwrap();

    let out = Command::new(bin)
        .args([
            "--batch",
            tmp.to_str().unwrap(),
            "--backend",
            "esplora",
            "--format",
            "text",
        ])
        .output()
        .expect("run verso-cli");
    let _ = std::fs::remove_file(&tmp);

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("batch file contains no descriptors or keys"));
}

#[test]
fn test_cli_batch_bare_address_gives_actionable_error() {
    let bin = env!("CARGO_BIN_EXE_verso-cli");
    let tmp =
        std::env::temp_dir().join(format!("verso_addr_batch_integ_{}.txt", std::process::id()));
    std::fs::write(
        &tmp,
        "# bare address test\nbc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\n",
    )
    .unwrap();

    let out = Command::new(bin)
        .args([
            "--batch",
            tmp.to_str().unwrap(),
            "--backend",
            "esplora",
            "--esplora-url",
            "http://127.0.0.1:3002",
            "--format",
            "html",
        ])
        .output()
        .expect("run verso-cli");
    let _ = std::fs::remove_file(&tmp);

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("bare Bitcoin address"));
}

#[test]
fn test_end_to_end_detectors_to_airgapped_html_report() {
    let tr_addr = p2tr_addr(11);
    let reused_wpkh = p2wpkh_addr(12);
    let safe_wpkh = p2wpkh_addr(13);
    let dest = p2wpkh_addr(99);

    let t_tr = make_txid(1);
    let t_reused_1 = make_txid(2);
    let t_reused_spend = make_txid(3);
    let t_reused_2 = make_txid(4);
    let t_safe = make_txid(5);

    let graph = MockGraphBuilder::new()
        .with_address(tr_addr.clone())
        .with_address(reused_wpkh.clone())
        .with_address(safe_wpkh.clone())
        // Funded Taproot UTXO (250_000 sats)
        .with_receive_tx(t_tr, tr_addr.clone(), 250_000)
        .with_utxo(t_tr, 0, tr_addr.clone(), 250_000, 6)
        // Reused P2WPKH: received, spent, then received again (150_000 sats at risk)
        .with_receive_tx(t_reused_1, reused_wpkh.clone(), 200_000)
        .with_spend_tx(
            t_reused_spend,
            vec![(t_reused_1, 0, 200_000)],
            vec![(dest, 195_000, false)],
        )
        .with_receive_tx(t_reused_2, reused_wpkh.clone(), 150_000)
        .with_utxo(t_reused_2, 0, reused_wpkh.clone(), 150_000, 3)
        // Fresh unspent P2WPKH (600_000 sats safe)
        .with_receive_tx(t_safe, safe_wpkh.clone(), 600_000)
        .with_utxo(t_safe, 0, safe_wpkh.clone(), 600_000, 10)
        .build();

    let cfg = ScanConfig::unit_test();
    let all = run_all(&all_detectors(), &graph, &cfg);
    let (findings, warnings): (Vec<_>, Vec<_>) = all
        .into_iter()
        .partition(|f| f.category == FindingCategory::Finding);
    let summary = Summary::from_findings(&findings, &warnings);
    let report = Report {
        findings,
        warnings,
        stats: Stats {
            transactions_analyzed: 5,
            addresses_derived: 3,
            total_utxos: 3,
            total_balance_sats: 1_000_000,
        },
        summary,
    };

    let opts = HtmlReportOptions {
        network: Some("mainnet".into()),
        wallets_scanned: Some(2),
        batch_mode: true,
        duplicates_removed: 0,
        ..Default::default()
    };
    let html = render_html_report(&report, &opts);

    // Exact BTC totals: 0.01000000 total, 0.00400000 vulnerable (40%), 0.00600000 safe (60%)
    assert!(html.contains("0.01000000 BTC"));
    assert!(html.contains("0.00400000 BTC"));
    assert!(html.contains("0.00600000 BTC"));
    assert!(html.contains(&tr_addr.to_string()));
    assert!(html.contains(&reused_wpkh.to_string()));
    assert!(!html.contains(&safe_wpkh.to_string()));
    assert!(html.contains("Taproot (P2TR)"));
    assert!(html.contains("Reused P2WPKH"));
    assert!(html.contains("Safe (Hash-Locked)"));
    assert!(html.contains("P0"));
    assert!(html.contains("P1"));
    assert!(!html.contains("http://"));
    assert!(!html.contains("https://"));

    // Determinism check
    assert_eq!(html, render_html_report(&report, &opts));
}
