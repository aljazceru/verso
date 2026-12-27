use verso_core::report::FindingType;
use verso_tests::regtest_harness::RegtestHarness;

/// A normal wallet that pays someone and receives internal change must not
/// be flagged solely because change landed on the internal keychain.
#[tokio::test]
async fn test_internal_change_is_not_change_detection() {
    let h = RegtestHarness::new();
    h.create_wallet("alice");
    h.create_wallet("bob");
    h.ensure_funds("alice", 1.0);

    let bob_addr = h.new_address("bob");
    // Non-round amount so the round-amount heuristic stays quiet.
    h.send_from("alice", &bob_addr, 0.013579);
    h.mine_blocks(1);

    let report = h.scan_wallet("alice").await;
    let change_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.finding_type == FindingType::ChangeDetection)
        .collect();
    for f in &change_findings {
        let heuristics = f.details["heuristics"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let names: Vec<&str> = heuristics.iter().filter_map(|v| v.as_str()).collect();
        assert!(
            !names.contains(&"internal_keychain"),
            "internal_keychain must not appear in heuristics: {:?}",
            names
        );
    }
}

/// Receiving an output from someone else's consolidation must not be blamed
/// on this wallet.
#[tokio::test]
async fn test_foreign_consolidation_not_flagged() {
    let h = RegtestHarness::new();
    h.create_wallet("alice");
    h.create_wallet("bob");
    h.ensure_funds("bob", 2.0);

    for _ in 0..4 {
        let addr = h.new_address("bob");
        h.send_from("miner", &addr, 0.05);
    }
    h.mine_blocks(1);

    let bob_utxos = h.list_utxos("bob");
    let small: Vec<_> = bob_utxos.iter().take(4).cloned().collect();
    let total: bitcoin::Amount = small.iter().map(|u| u.amount).sum();
    let alice_addr = h.new_address("alice");
    let inputs: Vec<_> = small
        .iter()
        .map(|u| bitcoincore_rpc::json::CreateRawTransactionInput {
            txid: u.txid,
            vout: u.vout,
            sequence: None,
        })
        .collect();
    let mut outputs = std::collections::HashMap::new();
    outputs.insert(
        alice_addr.to_string(),
        total - bitcoin::Amount::from_sat(10_000),
    );
    h.create_and_send("bob", &inputs, &outputs);
    h.mine_blocks(1);

    let report = h.scan_wallet("alice").await;
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.finding_type == FindingType::Consolidation),
        "foreign consolidation must not be reported as this wallet's consolidation: {:?}",
        report.findings
    );
}

/// Consistent RBF/locktime and ordinary 2-output payments must not fingerprint
/// a wallet that otherwise looks default.
#[tokio::test]
async fn test_default_wallet_behavior_not_fingerprinted() {
    let h = RegtestHarness::new();
    h.create_wallet("alice");
    h.create_wallet("bob");
    h.ensure_funds("alice", 2.0);

    for amt in [0.013, 0.027, 0.041] {
        let dest = h.new_address("bob");
        h.send_from("alice", &dest, amt);
        h.mine_blocks(1);
    }

    let report = h.scan_wallet("alice").await;
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.finding_type == FindingType::BehavioralFingerprint),
        "default RBF/locktime/2-output sends must not fingerprint: {:?}",
        report.findings
    );
}
