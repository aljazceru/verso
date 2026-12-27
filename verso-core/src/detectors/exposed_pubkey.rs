use std::collections::HashSet;

use serde_json::json;

use crate::config::ScanConfig;
use crate::graph::{script_type_from_script, GraphView, ScriptType};
use crate::report::{Finding, FindingCategory, FindingType, Severity};

use super::Detector;

pub struct ExposedPubkeyDetector;

#[derive(Clone)]
struct Exposure {
    address: String,
    script_type: String,
    reason: String,
    sats: u64,
    txid: String,
    vout: u32,
}

impl Detector for ExposedPubkeyDetector {
    fn name(&self) -> &'static str {
        "exposed_pubkey"
    }

    fn index(&self) -> u8 {
        13
    }

    fn detect(&self, graph: &dyn GraphView, _config: &ScanConfig) -> Vec<Finding> {
        let mut findings = Vec::new();

        // Addresses whose pubkey has already appeared in a spending scriptSig/witness.
        let mut spent_addresses: HashSet<String> = HashSet::new();
        let mut spent_scripts: HashSet<Vec<u8>> = HashSet::new();
        for txid in graph.our_txids() {
            for inp in graph.input_addresses(txid) {
                if inp.is_ours {
                    spent_scripts.insert(inp.script.to_bytes());
                    if let Some(addr) = &inp.address {
                        spent_addresses.insert(addr.to_string());
                    }
                }
            }
        }

        let mut at_risk: Vec<Exposure> = Vec::new();
        let mut historical: Vec<Exposure> = Vec::new();
        let mut funded_scripts: HashSet<Vec<u8>> = HashSet::new();

        for utxo in graph.utxos() {
            funded_scripts.insert(utxo.script.to_bytes());
            let st = utxo
                .address
                .as_ref()
                .map(|a| graph.script_type(a))
                .unwrap_or_else(|| script_type_from_script(&utxo.script));
            let addr_str = utxo
                .address
                .as_ref()
                .map(|a| a.to_string())
                .unwrap_or_else(|| format!("script:{}", utxo.script));

            if let Some(reason) = current_exposure_reason(
                &st,
                &addr_str,
                &utxo.script,
                &spent_addresses,
                &spent_scripts,
            ) {
                at_risk.push(Exposure {
                    address: addr_str,
                    script_type: format!("{:?}", st),
                    reason,
                    sats: utxo.value_sats,
                    txid: utxo.txid.to_string(),
                    vout: utxo.vout,
                });
            }
        }

        // Historical: hashed-pubkey addresses that were spent (pubkey revealed) but
        // currently hold no unspent funds.
        let mut seen_hist: HashSet<String> = HashSet::new();
        for txid in graph.our_txids() {
            for inp in graph.input_addresses(txid) {
                if !inp.is_ours {
                    continue;
                }
                if funded_scripts.contains(&inp.script.to_bytes()) {
                    continue;
                }
                let st = inp
                    .address
                    .as_ref()
                    .map(|a| graph.script_type(a))
                    .unwrap_or_else(|| script_type_from_script(&inp.script));
                if !is_hashed_pubkey_type(&st) && st != ScriptType::P2tr {
                    // P2PK / bare multisig are always exposed; if fully spent they
                    // are historical only.
                }
                let addr_str = inp
                    .address
                    .as_ref()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| format!("script:{}", inp.script));
                if !seen_hist.insert(addr_str.clone()) {
                    continue;
                }
                historical.push(Exposure {
                    address: addr_str,
                    script_type: format!("{:?}", st),
                    reason: historical_reason(&st),
                    sats: 0,
                    txid: txid.to_string(),
                    vout: 0,
                });
            }
        }

        if !at_risk.is_empty() {
            let total: u64 = at_risk.iter().map(|e| e.sats).sum();
            let severity = if at_risk.iter().any(|e| {
                e.script_type.contains("P2tr")
                    || e.script_type.contains("P2pk")
                    || e.script_type.contains("BareMultisig")
            }) {
                Severity::Critical
            } else {
                Severity::High
            };

            findings.push(Finding {
                finding_type: FindingType::ExposedPubkey,
                severity,
                description: format!(
                    "{} unspent output(s) have exposed public keys ({} sats at quantum risk)",
                    at_risk.len(),
                    total
                ),
                details: json!({
                    "total_sats_at_risk": total,
                    "outputs": at_risk.iter().map(exposure_json).collect::<Vec<_>>(),
                }),
                correction: Some(
                    "Move currently funded coins off addresses whose public key is already visible \
                     on-chain. Send them to a fresh hashed-pubkey address (P2WPKH / bc1q) that has \
                     never been spent from. Avoid address reuse. Taproot outputs expose the tweaked \
                     x-only key in the scriptPubKey even before spending; treat funded P2TR coins as \
                     quantum-vulnerable until they are moved. Do not leave change on a reused address."
                        .to_string(),
                ),
                category: FindingCategory::Finding,
            });
        }

        if !historical.is_empty() {
            findings.push(Finding {
                finding_type: FindingType::HistoricalExposedPubkey,
                severity: Severity::Low,
                description: format!(
                    "{} spent address(es) previously exposed a public key (no remaining unspent funds)",
                    historical.len()
                ),
                details: json!({
                    "addresses": historical.iter().map(exposure_json).collect::<Vec<_>>(),
                }),
                correction: Some(
                    "These exposures are historical: the coins were already spent. Continue using \
                     fresh hashed-pubkey addresses for new receipts."
                        .to_string(),
                ),
                category: FindingCategory::Warning,
            });
        }

        findings
    }
}

fn current_exposure_reason(
    st: &ScriptType,
    addr: &str,
    script: &bitcoin::ScriptBuf,
    spent_addresses: &HashSet<String>,
    spent_scripts: &HashSet<Vec<u8>>,
) -> Option<String> {
    match st {
        ScriptType::P2tr => {
            Some("Taproot scriptPubKey publishes the tweaked x-only public key".to_string())
        }
        ScriptType::P2pk => Some("P2PK scriptPubKey contains the raw public key".to_string()),
        ScriptType::BareMultisig => {
            Some("Bare multisig scriptPubKey contains raw public keys".to_string())
        }
        ScriptType::P2pkh
        | ScriptType::P2wpkh
        | ScriptType::P2sh
        | ScriptType::P2shP2wpkh
        | ScriptType::P2wsh => {
            let reused_spend =
                spent_addresses.contains(addr) || spent_scripts.contains(&script.to_bytes());
            if reused_spend {
                Some(
                    "Hashed-pubkey address still holds funds after a prior spend revealed the public key"
                        .to_string(),
                )
            } else {
                None
            }
        }
        ScriptType::Unknown => {
            if script_type_from_script(script) == ScriptType::P2pk
                || script_type_from_script(script) == ScriptType::BareMultisig
            {
                Some("Output script contains raw public key material".to_string())
            } else {
                None
            }
        }
    }
}

fn is_hashed_pubkey_type(st: &ScriptType) -> bool {
    matches!(
        st,
        ScriptType::P2pkh
            | ScriptType::P2wpkh
            | ScriptType::P2sh
            | ScriptType::P2shP2wpkh
            | ScriptType::P2wsh
    )
}

fn historical_reason(st: &ScriptType) -> String {
    match st {
        ScriptType::P2tr => "Taproot output key was visible on-chain".to_string(),
        ScriptType::P2pk | ScriptType::BareMultisig => {
            "Raw public key was present in scriptPubKey".to_string()
        }
        _ => "Public key was revealed in scriptSig/witness when the address was spent".to_string(),
    }
}

fn exposure_json(e: &Exposure) -> serde_json::Value {
    json!({
        "address": e.address,
        "script_type": e.script_type,
        "reason": e.reason,
        "amount_sats": e.sats,
        "txid": e.txid,
        "vout": e.vout,
    })
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        hashes::Hash,
        key::{Secp256k1, UntweakedKeypair},
        secp256k1::rand,
        Address, CompressedPublicKey, Network, Txid, XOnlyPublicKey,
    };

    use super::*;
    use crate::config::ScanConfig;
    use crate::graph::MockGraphBuilder;

    fn make_txid(n: u8) -> Txid {
        let mut bytes = [0u8; 32];
        bytes[0] = n;
        Txid::from_byte_array(bytes)
    }

    fn p2wpkh_addr() -> Address {
        let secp = Secp256k1::new();
        let kp = UntweakedKeypair::new(&secp, &mut rand::thread_rng());
        let pk = CompressedPublicKey(kp.public_key());
        Address::p2wpkh(&pk, Network::Regtest)
    }

    fn p2tr_addr() -> Address {
        let secp = Secp256k1::new();
        let kp = UntweakedKeypair::new(&secp, &mut rand::thread_rng());
        let (xonly, _) = XOnlyPublicKey::from_keypair(&kp);
        Address::p2tr(&secp, xonly, None, Network::Regtest)
    }

    #[test]
    fn test_fresh_unspent_p2wpkh_not_flagged() {
        let addr = p2wpkh_addr();
        let txid = make_txid(1);
        let graph = MockGraphBuilder::new()
            .with_address(addr.clone())
            .with_receive_tx(txid, addr.clone(), 100_000)
            .with_utxo(txid, 0, addr.clone(), 100_000, 3)
            .build();
        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        assert!(
            findings
                .iter()
                .all(|f| f.finding_type != FindingType::ExposedPubkey),
            "fresh unspent P2WPKH must not be flagged, got {:?}",
            findings
        );
    }

    #[test]
    fn test_reused_p2wpkh_with_unspent_after_spend_is_flagged() {
        let addr = p2wpkh_addr();
        let recv1 = make_txid(1);
        let spend = make_txid(2);
        let recv2 = make_txid(3);
        let dest = p2wpkh_addr();

        let graph = MockGraphBuilder::new()
            .with_address(addr.clone())
            .with_receive_tx(recv1, addr.clone(), 80_000)
            .with_spend_tx(spend, vec![(recv1, 0, 80_000)], vec![(dest, 70_000, false)])
            .with_receive_tx(recv2, addr.clone(), 50_000)
            .with_utxo(recv2, 0, addr.clone(), 50_000, 2)
            .build();

        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        let current = findings
            .iter()
            .find(|f| f.finding_type == FindingType::ExposedPubkey);
        assert!(
            current.is_some(),
            "reused P2WPKH with remaining funds after a spend must be flagged"
        );
        let f = current.unwrap();
        assert!(matches!(f.severity, Severity::High | Severity::Critical));
        assert_eq!(f.details["total_sats_at_risk"].as_u64().unwrap(), 50_000);
    }

    #[test]
    fn test_taproot_utxo_is_flagged() {
        let addr = p2tr_addr();
        let txid = make_txid(1);
        let graph = MockGraphBuilder::new()
            .with_address(addr.clone())
            .with_receive_tx(txid, addr.clone(), 120_000)
            .with_utxo(txid, 0, addr.clone(), 120_000, 4)
            .build();
        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        let current = findings
            .iter()
            .find(|f| f.finding_type == FindingType::ExposedPubkey)
            .expect("Taproot UTXO must be flagged");
        assert_eq!(current.severity, Severity::Critical);
        assert_eq!(
            current.details["total_sats_at_risk"].as_u64().unwrap(),
            120_000
        );
    }
}
