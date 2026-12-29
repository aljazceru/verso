use bitcoin::key::{Secp256k1, UntweakedKeypair};
use bitcoin::secp256k1::rand;
use bitcoin::{Address, CompressedPublicKey, Network, PublicKey};
use bitcoincore_rpc::RpcApi;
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
    let finding = report
        .findings
        .iter()
        .find(|f| f.finding_type == FindingType::ExposedPubkey)
        .expect("funded Taproot UTXO must be flagged");
    let output = &finding.details["outputs"][0];
    assert!(
        output
            .get("first_reveal_height")
            .and_then(|v| v.as_u64())
            .is_some(),
        "always-exposed Taproot output must record first_reveal_height, got {output:?}"
    );
    assert!(
        output
            .get("exposure_age_blocks")
            .and_then(|v| v.as_u64())
            .is_some(),
        "always-exposed Taproot output must record exposure_age_blocks, got {output:?}"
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
    let finding = report
        .findings
        .iter()
        .find(|f| f.finding_type == FindingType::ExposedPubkey)
        .unwrap_or_else(|| {
            panic!(
                "reused P2WPKH with remaining funds after a spend must be flagged, got {:?}",
                report.findings
            )
        });
    let output = finding.details["outputs"]
        .as_array()
        .and_then(|arr| arr.first())
        .expect("exposed output details");
    assert!(
        output
            .get("first_reveal_height")
            .and_then(|v| v.as_u64())
            .is_some(),
        "reuse-exposed output must record first_reveal_height, got {output:?}"
    );
    assert!(
        output
            .get("exposure_age_blocks")
            .and_then(|v| v.as_u64())
            .is_some(),
        "reuse-exposed output must record exposure_age_blocks, got {output:?}"
    );
    let caveat = finding.details["scan_caveat"].as_str().unwrap_or("");
    assert!(
        caveat.contains("fork chains") && caveat.contains("off-chain"),
        "quantum report must include fork-chain / off-chain caveats, got {caveat:?}"
    );
}

#[tokio::test]
async fn test_cross_script_same_pubkey_p2pkh_spend_flags_p2wpkh() {
    let h = RegtestHarness::new();
    h.create_wallet("alice");
    h.create_wallet("bob");

    let secp = Secp256k1::new();
    let keypair = UntweakedKeypair::new(&secp, &mut rand::thread_rng());
    let secret = bitcoin::PrivateKey::new(
        bitcoin::secp256k1::SecretKey::from_keypair(&keypair),
        Network::Regtest,
    );
    let pubkey = PublicKey::new(keypair.public_key());
    let compressed = CompressedPublicKey(keypair.public_key());
    let p2pkh = Address::p2pkh(pubkey, Network::Regtest);
    let p2wpkh = Address::p2wpkh(&compressed, Network::Regtest);

    let change_kp = UntweakedKeypair::new(&secp, &mut rand::thread_rng());
    let change_secret = bitcoin::PrivateKey::new(
        bitcoin::secp256k1::SecretKey::from_keypair(&change_kp),
        Network::Regtest,
    );
    let change_pubkey = PublicKey::new(change_kp.public_key());
    let change_compressed = CompressedPublicKey(change_kp.public_key());

    let wif = secret.to_wif();
    let change_wif = change_secret.to_wif();
    let pkh_priv = checksum_descriptor(&h, &format!("pkh({wif})"));
    let wpkh_priv = checksum_descriptor(&h, &format!("wpkh({wif})"));
    import_desc(&h, "alice", &pkh_priv);
    import_desc(&h, "alice", &wpkh_priv);
    import_desc(
        &h,
        "alice",
        &checksum_descriptor(&h, &format!("pkh({change_wif})")),
    );
    import_desc(
        &h,
        "alice",
        &checksum_descriptor(&h, &format!("wpkh({change_wif})")),
    );

    h.send_from("miner", &p2pkh, 0.05);
    h.mine_blocks(1);

    let utxos = h.list_utxos("alice");
    let funded = utxos
        .iter()
        .find(|u| u.address.as_ref().map(|a| a.clone().assume_checked()) == Some(p2pkh.clone()))
        .expect("funded p2pkh");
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

    h.send_from("miner", &p2wpkh, 0.03);
    h.mine_blocks(1);

    let descriptors = vec![
        format!("pkh({})", pubkey),
        format!("pkh({})", change_pubkey),
        format!("wpkh({})", compressed),
        format!("wpkh({})", change_compressed),
    ];
    let config = h.default_scan_config(descriptors);
    let report = verso_core::scan(config).await.unwrap();
    let finding = report
        .findings
        .iter()
        .find(|f| f.finding_type == FindingType::ExposedPubkey)
        .unwrap_or_else(|| {
            panic!(
                "same-key P2WPKH must be flagged after a P2PKH spend, got {:?}",
                report.findings
            )
        });
    let outputs = finding.details["outputs"].as_array().expect("outputs");
    assert!(
        outputs.iter().any(|o| {
            o["address"].as_str() == Some(&p2wpkh.to_string())
                && o["reason"]
                    .as_str()
                    .unwrap_or("")
                    .contains("cross-script-type")
        }),
        "unspent P2WPKH must be flagged as cross-script-type exposure, got {outputs:?}"
    );
}

fn checksum_descriptor(h: &RegtestHarness, desc: &str) -> String {
    let info = h
        .client
        .call::<serde_json::Value>("getdescriptorinfo", &[serde_json::json!(desc)])
        .unwrap();
    let checksum = info["checksum"].as_str().unwrap();
    format!("{desc}#{checksum}")
}

fn import_desc(h: &RegtestHarness, wallet: &str, desc: &str) {
    h.wallet_client(wallet)
        .call::<serde_json::Value>(
            "importdescriptors",
            &[serde_json::json!([{
                "desc": desc,
                "timestamp": "now",
                "active": false,
            }])],
        )
        .unwrap();
}
