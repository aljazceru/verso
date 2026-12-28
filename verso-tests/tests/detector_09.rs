use verso_core::report::FindingType;
use verso_tests::regtest_harness::RegtestHarness;
use verso_tests::scenarios;

#[tokio::test]
async fn test_09_utxo_age_spread_regtest() {
    let h = RegtestHarness::new();
    h.create_wallet("alice");
    scenarios::scenario_09_utxo_age_spread(&h);
    h.mine_blocks(1);
    let report = h.scan_wallet("alice").await;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.finding_type == FindingType::UtxoAgeSpread),
        "Expected UtxoAgeSpread finding but got findings: {:?}, warnings: {:?}",
        report
            .findings
            .iter()
            .map(|f| &f.finding_type)
            .collect::<Vec<_>>(),
        report
            .warnings
            .iter()
            .map(|f| &f.finding_type)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_09_dormant_utxos_regtest() {
    let h = RegtestHarness::new();
    h.create_wallet("alice");
    scenarios::scenario_09_utxo_age_spread(&h);
    // Age the older UTXO past the harness dormant threshold (100 blocks).
    h.mine_blocks(90);
    let report = h.scan_wallet("alice").await;
    assert!(
        report
            .warnings
            .iter()
            .any(|f| f.finding_type == FindingType::DormantUtxos)
            || report
                .findings
                .iter()
                .any(|f| f.finding_type == FindingType::DormantUtxos),
        "Expected DormantUtxos but got findings: {:?}, warnings: {:?}",
        report
            .findings
            .iter()
            .map(|f| &f.finding_type)
            .collect::<Vec<_>>(),
        report
            .warnings
            .iter()
            .map(|f| &f.finding_type)
            .collect::<Vec<_>>()
    );
}
