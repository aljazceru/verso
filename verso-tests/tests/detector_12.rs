use verso_core::report::FindingType;
use verso_tests::regtest_harness::RegtestHarness;
use verso_tests::scenarios;

#[tokio::test]
async fn test_12_behavioral_fingerprint_regtest() {
    let h = RegtestHarness::new();
    h.create_wallet("alice");
    h.create_wallet("bob");
    h.create_wallet("carol");
    scenarios::scenario_12_behavioral_fingerprint(&h);
    h.mine_blocks(1);
    let report = h.scan_wallet("alice").await;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.finding_type == FindingType::BehavioralFingerprint)
            || report
                .warnings
                .iter()
                .any(|f| f.finding_type == FindingType::BehavioralFingerprint),
        "Expected to find {:?} but got findings: {:?}, warnings: {:?}",
        FindingType::BehavioralFingerprint,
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
