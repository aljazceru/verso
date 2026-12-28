use verso_core::report::FindingType;
use verso_tests::regtest_harness::RegtestHarness;
use verso_tests::scenarios;

/// Scenario 06 consolidates 4 UTXOs into 1 then spends the result.
/// The detector now inspects historical wallet transactions, so a spent
/// consolidation must still be reported as Consolidation.
#[tokio::test]
async fn test_06_consolidation_regtest() {
    let h = RegtestHarness::new();
    h.create_wallet("alice");
    h.create_wallet("bob");
    h.create_wallet("carol");
    scenarios::scenario_06_consolidation(&h);
    h.mine_blocks(1);
    let report = h.scan_wallet("alice").await;

    let all_types: Vec<&FindingType> = report
        .findings
        .iter()
        .chain(report.warnings.iter())
        .map(|f| &f.finding_type)
        .collect();

    assert!(
        all_types.contains(&&FindingType::Consolidation),
        "Expected Consolidation after a spent multi-input consolidation, got: {:?}",
        all_types
    );
}
