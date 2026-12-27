use verso_core::report::FindingType;
use verso_tests::regtest_harness::RegtestHarness;

#[tokio::test]
async fn test_fresh_p2wpkh_not_quantum_flagged() {
    let h = RegtestHarness::new();
    h.create_wallet("alice");
    let addr = h.new_address("alice");
    h.send_from("miner", &addr, 0.1);
    h.mine_blocks(1);

    let report = h.scan_wallet("alice").await;
    let flagged = report
        .findings
        .iter()
        .any(|f| f.finding_type == FindingType::ExposedPubkey);
    assert!(
        !flagged,
        "fresh unspent P2WPKH must not be flagged as ExposedPubkey: {:?}",
        report.findings
    );
}

#[tokio::test]
async fn test_taproot_utxo_quantum_flagged() {
    let h = RegtestHarness::new();
    h.create_wallet("alice");
    let addr = h.new_address_tr("alice");
    h.send_from("miner", &addr, 0.1);
    h.mine_blocks(1);

    let descriptors = h.get_all_script_descriptors("alice");
    let config = h.default_scan_config(descriptors);
    let report = verso_core::scan(config).await.unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.finding_type == FindingType::ExposedPubkey),
        "funded Taproot UTXO must be flagged, got {:?}",
        report.findings
    );
}

#[tokio::test]
async fn test_reused_p2wpkh_after_spend_quantum_flagged() {
    let h = RegtestHarness::new();
    h.create_wallet("alice");
    h.create_wallet("bob");
    h.ensure_funds("alice", 1.0);

    let reused = h.new_address("alice");
    let fund_txid = h.send_from("miner", &reused, 0.05);
    h.mine_blocks(1);

    let utxos = h.list_utxos("alice");
    let funded = utxos
        .iter()
        .find(|u| u.txid == fund_txid)
        .expect("funded reused address");
    let bob_addr = h.new_address("bob");
    let inputs = vec![bitcoincore_rpc::json::CreateRawTransactionInput {
        txid: funded.txid,
        vout: funded.vout,
        sequence: None,
    }];
    let mut outputs = std::collections::HashMap::new();
    outputs.insert(
        bob_addr.to_string(),
        funded.amount - bitcoin::Amount::from_sat(5_000),
    );
    h.create_and_send("alice", &inputs, &outputs);
    h.mine_blocks(1);
    h.send_from("miner", &reused, 0.03);
    h.mine_blocks(1);

    let report = h.scan_wallet("alice").await;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.finding_type == FindingType::ExposedPubkey),
        "reused P2WPKH with remaining funds after a spend must be flagged, got {:?}",
        report.findings
    );
}
