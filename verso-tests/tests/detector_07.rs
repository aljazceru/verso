use verso_core::report::FindingType;
use verso_tests::regtest_harness::RegtestHarness;
use verso_tests::scenarios;

/// Scenario 07 co-spends a P2WPKH UTXO and a P2TR UTXO.
/// Scanning both wpkh and tr descriptor pairs must mark both inputs as ours
/// so ScriptTypeMixing can fire.
#[tokio::test]
async fn test_07_script_type_mixing_regtest() {
    let h = RegtestHarness::new();
    h.create_wallet("alice");
    h.create_wallet("bob");
    scenarios::scenario_07_script_type_mixing(&h);
    h.mine_blocks(1);

    let descriptors = h.get_all_script_descriptors("alice");
    let config = h.default_scan_config(descriptors);
    let report = verso_core::scan(config).await.unwrap();

    let all_types: Vec<&FindingType> = report
        .findings
        .iter()
        .chain(report.warnings.iter())
        .map(|f| &f.finding_type)
        .collect();

    assert!(
        all_types.contains(&&FindingType::ScriptTypeMixing),
        "Expected ScriptTypeMixing when scanning wpkh+tr descriptors, got: {:?}",
        all_types
    );
}
