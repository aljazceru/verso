use std::collections::{HashMap, HashSet};

use bitcoin::hashes::{hash160, Hash};
use bitcoin::script::Instruction;
use bitcoin::{PublicKey, Script, ScriptBuf, Witness};
use serde_json::json;

use crate::config::ScanConfig;
use crate::graph::{script_type_from_script, GraphView, ScriptType};
use crate::report::{Finding, FindingCategory, FindingType, Severity};

use super::Detector;

pub struct ExposedPubkeyDetector;

const BLOCKS_PER_DAY: u32 = 144;
const BLOCKS_PER_YEAR: u32 = 52_560;

const SCAN_CAVEAT: &str = "On-chain scanning cannot see keys revealed on fork chains \
    (for example 2017 Bitcoin Cash claims) or extended public keys shared off-chain \
    with third-party servers.";

#[derive(Clone)]
struct Exposure {
    address: String,
    script_type: String,
    reason: String,
    sats: u64,
    txid: String,
    vout: u32,
    first_reveal_height: Option<u32>,
    exposure_age_blocks: Option<u32>,
}

#[derive(Clone)]
struct NormalizedKey {
    compressed: [u8; 33],
    uncompressed: [u8; 65],
    xonly: [u8; 32],
    hash160_compressed: [u8; 20],
    hash160_uncompressed: [u8; 20],
}

#[derive(Default)]
struct RevealIndex {
    /// Earliest confirmation height at which a lock script became exposed.
    scripts: HashMap<Vec<u8>, Option<u32>>,
    /// Scripts whose own spend revealed a public key.
    spent_scripts: HashSet<Vec<u8>>,
    hash160: HashMap<[u8; 20], Option<u32>>,
    xonly: HashMap<[u8; 32], Option<u32>>,
    keys: Vec<NormalizedKey>,
}

impl RevealIndex {
    fn record_height(slot: &mut Option<u32>, height: Option<u32>) {
        match (*slot, height) {
            (None, h) => *slot = h,
            (Some(prev), Some(h)) if h < prev => *slot = Some(h),
            _ => {}
        }
    }

    fn expose_script(&mut self, script: &Script, height: Option<u32>) {
        let entry = self.scripts.entry(script.to_bytes()).or_insert(height);
        Self::record_height(entry, height);
    }

    fn expose_hash160(&mut self, hash: [u8; 20], height: Option<u32>) {
        let entry = self.hash160.entry(hash).or_insert(height);
        Self::record_height(entry, height);
    }

    fn expose_xonly(&mut self, key: [u8; 32], height: Option<u32>) {
        let entry = self.xonly.entry(key).or_insert(height);
        Self::record_height(entry, height);
        self.expose_script(&p2tr_script(&key), height);
    }

    fn expose_key(&mut self, key: &NormalizedKey, height: Option<u32>) {
        if self
            .keys
            .iter()
            .any(|existing| existing.compressed == key.compressed)
        {
            self.expose_hash160(key.hash160_compressed, height);
            self.expose_hash160(key.hash160_uncompressed, height);
            self.expose_xonly(key.xonly, height);
            for script in equivalent_lock_scripts(key) {
                self.expose_script(&script, height);
            }
            return;
        }
        self.keys.push(key.clone());
        self.expose_hash160(key.hash160_compressed, height);
        self.expose_hash160(key.hash160_uncompressed, height);
        self.expose_xonly(key.xonly, height);
        for script in equivalent_lock_scripts(key) {
            self.expose_script(&script, height);
        }
    }

    fn expose_redeem_script(&mut self, script: &Script, height: Option<u32>) {
        self.expose_script(&p2sh_script(script), height);
        self.expose_script(&p2wsh_script(script), height);
        let nested = p2wsh_script(script);
        self.expose_script(&p2sh_script(&nested), height);
    }

    fn script_height(&self, script: &Script) -> Option<Option<u32>> {
        self.scripts.get(&script.to_bytes()).copied()
    }

    fn hash160_height(&self, hash: &[u8; 20]) -> Option<Option<u32>> {
        self.hash160.get(hash).copied()
    }

    fn xonly_height(&self, key: &[u8; 32]) -> Option<Option<u32>> {
        self.xonly.get(key).copied()
    }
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
        let tip = graph.tip_height();
        let mut index = RevealIndex::default();

        // Always-exposed outputs publish key material at creation time.
        for txid in graph.our_txids() {
            let height = graph.tx_height(txid);
            for out in graph.output_addresses(txid) {
                if !out.is_ours {
                    continue;
                }
                record_always_exposed_output(&mut index, &out.script, height);
            }
        }

        // Spends may reveal pubkeys in scriptSig / witness / redeem scripts.
        for txid in graph.our_txids() {
            let height = graph.tx_height(txid);
            let tx = graph.fetch_tx(txid);
            for (vin, inp) in graph.input_addresses(txid).iter().enumerate() {
                if !inp.is_ours {
                    continue;
                }
                let unlock = tx.and_then(|t| t.input.get(vin));
                let reveal =
                    classify_spend(&inp.script, unlock.map(|i| (&i.script_sig, &i.witness)));
                if !reveal.pubkey_exposed {
                    continue;
                }
                index.spent_scripts.insert(inp.script.to_bytes());
                index.expose_script(&inp.script, height);
                for key in &reveal.keys {
                    index.expose_key(key, height);
                }
                for xonly in &reveal.xonly_keys {
                    index.expose_xonly(*xonly, height);
                }
                if let Some(script) = &reveal.revealed_script {
                    index.expose_redeem_script(script, height);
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

            if let Some((reason, first_reveal)) =
                current_exposure(graph, &index, &st, &utxo.script, utxo.txid)
            {
                at_risk.push(Exposure {
                    address: addr_str,
                    script_type: format!("{:?}", st),
                    reason,
                    sats: utxo.value_sats,
                    txid: utxo.txid.to_string(),
                    vout: utxo.vout,
                    first_reveal_height: first_reveal,
                    exposure_age_blocks: exposure_age(tip, first_reveal),
                });
            }
        }

        at_risk.sort_by(|a, b| {
            b.sats
                .cmp(&a.sats)
                .then_with(|| a.address.cmp(&b.address))
                .then_with(|| a.txid.cmp(&b.txid))
                .then_with(|| a.vout.cmp(&b.vout))
        });

        // Historical: hashed-pubkey addresses that revealed a key on spend but
        // currently hold no unspent funds.
        let mut seen_hist: HashSet<String> = HashSet::new();
        for txid in graph.our_txids() {
            let tx = graph.fetch_tx(txid);
            for (vin, inp) in graph.input_addresses(txid).iter().enumerate() {
                if !inp.is_ours {
                    continue;
                }
                if funded_scripts.contains(&inp.script.to_bytes()) {
                    continue;
                }
                let unlock = tx.and_then(|t| t.input.get(vin));
                let reveal =
                    classify_spend(&inp.script, unlock.map(|i| (&i.script_sig, &i.witness)));
                let st = inp
                    .address
                    .as_ref()
                    .map(|a| graph.script_type(a))
                    .unwrap_or_else(|| script_type_from_script(&inp.script));
                let always = matches!(
                    st,
                    ScriptType::P2tr | ScriptType::P2pk | ScriptType::BareMultisig
                ) || matches!(
                    script_type_from_script(&inp.script),
                    ScriptType::P2tr | ScriptType::P2pk | ScriptType::BareMultisig
                );
                if !reveal.pubkey_exposed && !always {
                    continue;
                }
                let addr_str = inp
                    .address
                    .as_ref()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| format!("script:{}", inp.script));
                if !seen_hist.insert(addr_str.clone()) {
                    continue;
                }
                let first_reveal =
                    historical_first_reveal(graph, &index, &inp.script, txid, always);
                historical.push(Exposure {
                    address: addr_str,
                    script_type: format!("{:?}", st),
                    reason: historical_reason(&st, reveal.conservative_fallback),
                    sats: 0,
                    txid: txid.to_string(),
                    vout: 0,
                    first_reveal_height: first_reveal,
                    exposure_age_blocks: exposure_age(tip, first_reveal),
                });
            }
        }

        historical.sort_by(|a, b| a.address.cmp(&b.address).then_with(|| a.txid.cmp(&b.txid)));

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
                    "scan_caveat": SCAN_CAVEAT,
                }),
                correction: Some(format!(
                    "Move currently funded coins off addresses whose public key is already visible \
                     on-chain. Send them to a fresh hashed-pubkey address (P2WPKH / bc1q) that has \
                     never been spent from. Avoid address reuse. Taproot outputs expose the tweaked \
                     x-only key in the scriptPubKey even before spending; treat funded P2TR coins as \
                     quantum-vulnerable until they are moved. Do not leave change on a reused address. \
                     A key revealed under one address format (P2PKH, P2WPKH, P2SH-P2WPKH, or P2PK) \
                     also exposes the same key under other formats. {SCAN_CAVEAT}"
                )),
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
                    "scan_caveat": SCAN_CAVEAT,
                }),
                correction: Some(format!(
                    "These exposures are historical: the coins were already spent. Continue using \
                     fresh hashed-pubkey addresses for new receipts. {SCAN_CAVEAT}"
                )),
                category: FindingCategory::Warning,
            });
        }

        findings
    }
}

struct SpendReveal {
    pubkey_exposed: bool,
    conservative_fallback: bool,
    keys: Vec<NormalizedKey>,
    xonly_keys: Vec<[u8; 32]>,
    revealed_script: Option<ScriptBuf>,
}

fn classify_spend(prev_script: &Script, unlock: Option<(&ScriptBuf, &Witness)>) -> SpendReveal {
    let st = script_type_from_script(prev_script);
    let (script_sig, witness) = match unlock {
        Some((sig, wit)) => (sig, wit),
        None => {
            return conservative_or_always(st, prev_script);
        }
    };

    let unlock_unavailable = script_sig.is_empty() && witness.is_empty();
    if unlock_unavailable {
        return conservative_or_always(st, prev_script);
    }

    match st {
        ScriptType::P2pk | ScriptType::BareMultisig | ScriptType::P2tr => {
            let mut reveal = SpendReveal {
                pubkey_exposed: true,
                conservative_fallback: false,
                keys: pubkeys_from_script(prev_script),
                xonly_keys: xonly_from_script(prev_script),
                revealed_script: None,
            };
            collect_unlock_keys(script_sig, witness, &mut reveal);
            reveal
        }
        ScriptType::P2pkh | ScriptType::P2wpkh => {
            let mut reveal = SpendReveal {
                pubkey_exposed: true,
                conservative_fallback: false,
                keys: Vec::new(),
                xonly_keys: Vec::new(),
                revealed_script: None,
            };
            collect_unlock_keys(script_sig, witness, &mut reveal);
            reveal
        }
        ScriptType::P2sh | ScriptType::P2shP2wpkh | ScriptType::P2wsh => {
            classify_p2sh_or_p2wsh(st, script_sig, witness)
        }
        ScriptType::Unknown => {
            let mut reveal = SpendReveal {
                pubkey_exposed: false,
                conservative_fallback: false,
                keys: pubkeys_from_script(prev_script),
                xonly_keys: xonly_from_script(prev_script),
                revealed_script: None,
            };
            collect_unlock_keys(script_sig, witness, &mut reveal);
            reveal.pubkey_exposed = !reveal.keys.is_empty()
                || !reveal.xonly_keys.is_empty()
                || script_reveals_pubkey(prev_script);
            reveal
        }
    }
}

fn conservative_or_always(st: ScriptType, prev_script: &Script) -> SpendReveal {
    let always = matches!(
        st,
        ScriptType::P2pk | ScriptType::BareMultisig | ScriptType::P2tr
    ) || matches!(
        script_type_from_script(prev_script),
        ScriptType::P2pk | ScriptType::BareMultisig | ScriptType::P2tr
    );
    let hashed = matches!(
        st,
        ScriptType::P2pkh
            | ScriptType::P2wpkh
            | ScriptType::P2sh
            | ScriptType::P2shP2wpkh
            | ScriptType::P2wsh
    );
    SpendReveal {
        pubkey_exposed: always || hashed,
        conservative_fallback: hashed,
        keys: pubkeys_from_script(prev_script),
        xonly_keys: xonly_from_script(prev_script),
        revealed_script: None,
    }
}

fn classify_p2sh_or_p2wsh(
    st: ScriptType,
    script_sig: &ScriptBuf,
    witness: &Witness,
) -> SpendReveal {
    let mut reveal = SpendReveal {
        pubkey_exposed: false,
        conservative_fallback: false,
        keys: Vec::new(),
        xonly_keys: Vec::new(),
        revealed_script: None,
    };

    let redeem = last_push(script_sig).map(|bytes| ScriptBuf::from_bytes(bytes.to_vec()));
    let witness_items: Vec<&[u8]> = witness.iter().collect();

    // Nested SegWit: P2SH-P2WPKH redeem is the P2WPKH program; pubkey is in the witness.
    if let Some(redeem_script) = redeem.as_ref() {
        if redeem_script.is_p2wpkh() {
            collect_witness_keys(&witness_items, &mut reveal);
            reveal.revealed_script = Some(redeem_script.clone());
            reveal.pubkey_exposed = !reveal.keys.is_empty();
            return reveal;
        }
        if redeem_script.is_p2wsh() {
            if let Some(witness_script) = witness_items.last().copied() {
                return classify_revealed_script(
                    ScriptBuf::from_bytes(witness_script.to_vec()),
                    &witness_items,
                );
            }
            return reveal;
        }
        if matches!(st, ScriptType::P2sh | ScriptType::P2shP2wpkh) {
            return classify_revealed_script(redeem_script.clone(), &witness_items);
        }
    }

    if st == ScriptType::P2wsh {
        if let Some(witness_script) = witness_items.last().copied() {
            return classify_revealed_script(
                ScriptBuf::from_bytes(witness_script.to_vec()),
                &witness_items,
            );
        }
    }

    // Unlock bytes exist but the redeem/witness script could not be recovered.
    reveal.conservative_fallback = true;
    reveal.pubkey_exposed = true;
    reveal
}

fn classify_revealed_script(script: ScriptBuf, witness_items: &[&[u8]]) -> SpendReveal {
    let mut reveal = SpendReveal {
        pubkey_exposed: false,
        conservative_fallback: false,
        keys: pubkeys_from_script(&script),
        xonly_keys: xonly_from_script(&script),
        revealed_script: Some(script.clone()),
    };
    collect_witness_keys(witness_items, &mut reveal);
    reveal.pubkey_exposed = script_reveals_pubkey(&script) || !reveal.keys.is_empty();
    reveal
}

fn collect_unlock_keys(script_sig: &Script, witness: &Witness, reveal: &mut SpendReveal) {
    for push in script_pushes(script_sig) {
        if let Some(key) = normalize_pubkey_bytes(push) {
            reveal.keys.push(key);
        }
    }
    let items: Vec<&[u8]> = witness.iter().collect();
    collect_witness_keys(&items, reveal);
}

fn collect_witness_keys(items: &[&[u8]], reveal: &mut SpendReveal) {
    for item in items {
        if let Some(key) = normalize_pubkey_bytes(item) {
            reveal.keys.push(key);
        }
    }
}

fn record_always_exposed_output(index: &mut RevealIndex, script: &Script, height: Option<u32>) {
    let st = script_type_from_script(script);
    match st {
        ScriptType::P2pk | ScriptType::BareMultisig => {
            index.expose_script(script, height);
            for key in pubkeys_from_script(script) {
                index.expose_key(&key, height);
            }
        }
        ScriptType::P2tr => {
            index.expose_script(script, height);
            for xonly in xonly_from_script(script) {
                index.expose_xonly(xonly, height);
            }
        }
        _ => {}
    }
}

fn current_exposure(
    graph: &dyn GraphView,
    index: &RevealIndex,
    st: &ScriptType,
    script: &Script,
    utxo_txid: bitcoin::Txid,
) -> Option<(String, Option<u32>)> {
    match st {
        ScriptType::P2tr => Some((
            "Taproot scriptPubKey publishes the tweaked x-only public key".to_string(),
            earliest_always_exposed_height(graph, script, utxo_txid),
        )),
        ScriptType::P2pk => Some((
            "P2PK scriptPubKey contains the raw public key".to_string(),
            earliest_always_exposed_height(graph, script, utxo_txid),
        )),
        ScriptType::BareMultisig => Some((
            "Bare multisig scriptPubKey contains raw public keys".to_string(),
            earliest_always_exposed_height(graph, script, utxo_txid),
        )),
        ScriptType::P2pkh
        | ScriptType::P2wpkh
        | ScriptType::P2sh
        | ScriptType::P2shP2wpkh
        | ScriptType::P2wsh => hashed_exposure(index, script),
        ScriptType::Unknown => {
            if script_type_from_script(script) == ScriptType::P2pk
                || script_type_from_script(script) == ScriptType::BareMultisig
            {
                Some((
                    "Output script contains raw public key material".to_string(),
                    earliest_always_exposed_height(graph, script, utxo_txid),
                ))
            } else {
                hashed_exposure(index, script)
            }
        }
    }
}

fn hashed_exposure(index: &RevealIndex, script: &Script) -> Option<(String, Option<u32>)> {
    let reuse_reason =
        "Hashed-pubkey address still holds funds after a prior spend revealed the public key"
            .to_string();
    let cross_reason =
        "Same public key was revealed under another address format (cross-script-type pubkey exposure)"
            .to_string();

    if index.spent_scripts.contains(&script.to_bytes()) {
        let height = index.script_height(script).flatten();
        return Some((reuse_reason, height));
    }

    if let Some(height) = index.script_height(script) {
        return Some((cross_reason, height));
    }

    if let Some(hash) = hash160_from_hashed_script(script) {
        if let Some(height) = index.hash160_height(&hash) {
            return Some((cross_reason, height));
        }
    }

    if let Some(xonly) = xonly_from_p2tr(script) {
        if let Some(height) = index.xonly_height(&xonly) {
            return Some((cross_reason, height));
        }
    }

    None
}

fn earliest_always_exposed_height(
    graph: &dyn GraphView,
    script: &Script,
    utxo_txid: bitcoin::Txid,
) -> Option<u32> {
    let mut earliest = graph.tx_height(utxo_txid);
    for txid in graph.our_txids() {
        let created = graph
            .output_addresses(txid)
            .iter()
            .any(|o| o.is_ours && o.script == *script);
        if created {
            if let Some(h) = graph.tx_height(txid) {
                earliest = Some(match earliest {
                    Some(prev) => prev.min(h),
                    None => h,
                });
            }
        }
    }
    earliest
}

fn historical_first_reveal(
    graph: &dyn GraphView,
    index: &RevealIndex,
    script: &Script,
    spend_txid: bitcoin::Txid,
    always: bool,
) -> Option<u32> {
    if always {
        let mut earliest: Option<u32> = None;
        for txid in graph.our_txids() {
            let created = graph
                .output_addresses(txid)
                .iter()
                .any(|o| o.is_ours && o.script == *script);
            if created {
                if let Some(h) = graph.tx_height(txid) {
                    earliest = Some(match earliest {
                        Some(prev) => prev.min(h),
                        None => h,
                    });
                }
            }
        }
        earliest.or_else(|| graph.tx_height(spend_txid))
    } else {
        index
            .script_height(script)
            .flatten()
            .or_else(|| graph.tx_height(spend_txid))
    }
}

fn historical_reason(st: &ScriptType, _conservative: bool) -> String {
    match st {
        ScriptType::P2tr => "Taproot output key was visible on-chain".to_string(),
        ScriptType::P2pk | ScriptType::BareMultisig => {
            "Raw public key was present in scriptPubKey".to_string()
        }
        _ => "Public key was revealed in scriptSig/witness when the address was spent".to_string(),
    }
}

fn exposure_json(e: &Exposure) -> serde_json::Value {
    let mut value = json!({
        "address": e.address,
        "script_type": e.script_type,
        "reason": e.reason,
        "amount_sats": e.sats,
        "txid": e.txid,
        "vout": e.vout,
    });
    if let Some(height) = e.first_reveal_height {
        value["first_reveal_height"] = json!(height);
    }
    if let Some(age) = e.exposure_age_blocks {
        value["exposure_age_blocks"] = json!(age);
        value["exposure_age"] = json!(format_exposure_age(age));
    }
    value
}

fn exposure_age(tip: Option<u32>, first_reveal: Option<u32>) -> Option<u32> {
    match (tip, first_reveal) {
        (Some(tip), Some(height)) => Some(tip.saturating_sub(height)),
        _ => None,
    }
}

fn format_exposure_age(blocks: u32) -> String {
    if blocks >= BLOCKS_PER_YEAR {
        let years = blocks as f64 / f64::from(BLOCKS_PER_YEAR);
        format!("{blocks} blocks (~{years:.1} years)")
    } else if blocks >= BLOCKS_PER_DAY {
        let days = blocks as f64 / f64::from(BLOCKS_PER_DAY);
        format!("{blocks} blocks (~{days:.1} days)")
    } else {
        format!("{blocks} blocks")
    }
}

fn equivalent_lock_scripts(key: &NormalizedKey) -> Vec<ScriptBuf> {
    let mut out = Vec::new();
    if let Ok(pk) = PublicKey::from_slice(&key.compressed) {
        out.push(ScriptBuf::new_p2pk(&pk));
        out.push(ScriptBuf::new_p2pkh(&pk.pubkey_hash()));
        if let Ok(wpkh) = pk.wpubkey_hash() {
            out.push(ScriptBuf::new_p2wpkh(&wpkh));
            out.push(p2sh_script(&ScriptBuf::new_p2wpkh(&wpkh)));
        }
    }
    if let Ok(pk) = PublicKey::from_slice(&key.uncompressed) {
        out.push(ScriptBuf::new_p2pk(&pk));
        out.push(ScriptBuf::new_p2pkh(&pk.pubkey_hash()));
    }
    out.push(p2tr_script(&key.xonly));
    out
}

fn normalize_pubkey_bytes(bytes: &[u8]) -> Option<NormalizedKey> {
    let pk = PublicKey::from_slice(bytes).ok()?;
    let mut compressed_pk = pk;
    compressed_pk.compressed = true;
    let mut uncompressed_pk = pk;
    uncompressed_pk.compressed = false;
    let compressed: [u8; 33] = compressed_pk.to_bytes().try_into().ok()?;
    let uncompressed: [u8; 65] = uncompressed_pk.to_bytes().try_into().ok()?;
    let mut xonly = [0u8; 32];
    xonly.copy_from_slice(&compressed[1..]);
    Some(NormalizedKey {
        compressed,
        uncompressed,
        xonly,
        hash160_compressed: hash160_bytes(&compressed),
        hash160_uncompressed: hash160_bytes(&uncompressed),
    })
}

fn hash160_bytes(data: &[u8]) -> [u8; 20] {
    hash160::Hash::hash(data).to_byte_array()
}

fn pubkeys_from_script(script: &Script) -> Vec<NormalizedKey> {
    let mut keys = Vec::new();
    for push in script_pushes(script) {
        if let Some(key) = normalize_pubkey_bytes(push) {
            keys.push(key);
        }
    }
    keys
}

fn xonly_from_script(script: &Script) -> Vec<[u8; 32]> {
    let mut keys = Vec::new();
    if let Some(xonly) = xonly_from_p2tr(script) {
        keys.push(xonly);
    }
    let tapscript = script
        .instructions()
        .flatten()
        .any(|ins| matches!(ins, Instruction::Op(bitcoin::opcodes::all::OP_CHECKSIGADD)));
    if tapscript {
        for push in script_pushes(script) {
            if push.len() == 32 {
                let mut xonly = [0u8; 32];
                xonly.copy_from_slice(push);
                keys.push(xonly);
            }
        }
    }
    keys
}

fn xonly_from_p2tr(script: &Script) -> Option<[u8; 32]> {
    if !script.is_p2tr() {
        return None;
    }
    let bytes = script.as_bytes();
    if bytes.len() == 34 {
        let mut xonly = [0u8; 32];
        xonly.copy_from_slice(&bytes[2..]);
        Some(xonly)
    } else {
        None
    }
}

fn hash160_from_hashed_script(script: &Script) -> Option<[u8; 20]> {
    let bytes = script.as_bytes();
    if script.is_p2pkh() && bytes.len() == 25 {
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&bytes[3..23]);
        return Some(hash);
    }
    if script.is_p2wpkh() && bytes.len() == 22 {
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&bytes[2..]);
        return Some(hash);
    }
    None
}

fn script_reveals_pubkey(script: &Script) -> bool {
    let has_key = !pubkeys_from_script(script).is_empty() || !xonly_from_script(script).is_empty();
    has_key && script_has_checksig_family(script)
}

fn script_has_checksig_family(script: &Script) -> bool {
    script.instructions().flatten().any(|ins| match ins {
        Instruction::Op(op) => matches!(
            op,
            bitcoin::opcodes::all::OP_CHECKSIG
                | bitcoin::opcodes::all::OP_CHECKSIGVERIFY
                | bitcoin::opcodes::all::OP_CHECKMULTISIG
                | bitcoin::opcodes::all::OP_CHECKMULTISIGVERIFY
                | bitcoin::opcodes::all::OP_CHECKSIGADD
        ),
        Instruction::PushBytes(_) => false,
    })
}

fn script_pushes(script: &Script) -> Vec<&[u8]> {
    script
        .instructions()
        .flatten()
        .filter_map(|ins| match ins {
            Instruction::PushBytes(bytes) => Some(bytes.as_bytes()),
            Instruction::Op(_) => None,
        })
        .collect()
}

fn last_push(script: &Script) -> Option<&[u8]> {
    script_pushes(script).into_iter().last()
}

fn p2sh_script(redeem: &Script) -> ScriptBuf {
    ScriptBuf::new_p2sh(&bitcoin::ScriptHash::hash(redeem.as_bytes()))
}

fn p2wsh_script(witness_script: &Script) -> ScriptBuf {
    ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::hash(witness_script.as_bytes()))
}

fn p2tr_script(xonly: &[u8; 32]) -> ScriptBuf {
    let mut bytes = Vec::with_capacity(34);
    bytes.push(0x51); // OP_1
    bytes.push(0x20);
    bytes.extend_from_slice(xonly);
    ScriptBuf::from_bytes(bytes)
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

    fn compressed_pk() -> bitcoin::CompressedPublicKey {
        let secp = Secp256k1::new();
        let kp = UntweakedKeypair::new(&secp, &mut rand::thread_rng());
        CompressedPublicKey(kp.public_key())
    }

    fn keypair_pk() -> (bitcoin::secp256k1::SecretKey, PublicKey) {
        let secp = Secp256k1::new();
        let kp = UntweakedKeypair::new(&secp, &mut rand::thread_rng());
        let secret = bitcoin::secp256k1::SecretKey::from_keypair(&kp);
        let pk = PublicKey::new(kp.public_key());
        (secret, pk)
    }

    fn dummy_sig() -> Vec<u8> {
        vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01]
    }

    fn p2pkh_unlock(pk: &PublicKey) -> (ScriptBuf, Vec<Vec<u8>>) {
        let script_sig = bitcoin::script::Builder::new()
            .push_slice(<&bitcoin::script::PushBytes>::try_from(dummy_sig().as_slice()).unwrap())
            .push_key(pk)
            .into_script();
        (script_sig, Vec::new())
    }

    fn p2wpkh_unlock(pk: &PublicKey) -> (ScriptBuf, Vec<Vec<u8>>) {
        (ScriptBuf::new(), vec![dummy_sig(), pk.to_bytes()])
    }

    fn current_finding(findings: &[Finding]) -> Option<&Finding> {
        findings
            .iter()
            .find(|f| f.finding_type == FindingType::ExposedPubkey)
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

    #[test]
    fn test_p2pk_and_bare_multisig_utxos_are_flagged() {
        let pk = compressed_pk();
        let p2pk = bitcoin::ScriptBuf::new_p2pk(&pk.0.into());
        let pk2 = compressed_pk();
        let multisig = bitcoin::blockdata::script::Builder::new()
            .push_int(1)
            .push_key(&bitcoin::PublicKey::from(pk))
            .push_key(&bitcoin::PublicKey::from(pk2))
            .push_int(2)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG)
            .into_script();
        let t1 = make_txid(11);
        let t2 = make_txid(12);

        let graph = MockGraphBuilder::new()
            .with_script_receive_tx(t1, p2pk.clone(), 40_000)
            .with_script_utxo(t1, 0, p2pk, 40_000, 2)
            .with_script_receive_tx(t2, multisig.clone(), 50_000)
            .with_script_utxo(t2, 0, multisig, 50_000, 2)
            .build();

        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        let current = findings
            .iter()
            .find(|f| f.finding_type == FindingType::ExposedPubkey)
            .expect("P2PK and bare multisig must be flagged");
        assert_eq!(
            current.details["total_sats_at_risk"].as_u64().unwrap(),
            90_000
        );
    }

    #[test]
    fn test_p2wsh_and_p2sh_p2wpkh_reuse_after_spend() {
        let pk = compressed_pk();
        let witness_script = bitcoin::ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
        let p2wsh = Address::p2wsh(&witness_script, Network::Regtest);
        let p2sh = Address::p2shwpkh(&pk, Network::Regtest);
        let dest = p2wpkh_addr();

        for addr in [p2wsh, p2sh] {
            let recv1 = make_txid(21);
            let spend = make_txid(22);
            let recv2 = make_txid(23);
            let graph = MockGraphBuilder::new()
                .with_address(addr.clone())
                .with_receive_tx(recv1, addr.clone(), 80_000)
                .with_spend_tx(
                    spend,
                    vec![(recv1, 0, 80_000)],
                    vec![(dest.clone(), 70_000, false)],
                )
                .with_receive_tx(recv2, addr.clone(), 25_000)
                .with_utxo(recv2, 0, addr.clone(), 25_000, 2)
                .build();
            let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
            assert!(
                findings
                    .iter()
                    .any(|f| f.finding_type == FindingType::ExposedPubkey),
                "reused {} after spend must be flagged",
                addr
            );
        }
    }

    #[test]
    fn test_spent_p2tr_is_historical_only() {
        let addr = p2tr_addr();
        let dest = p2wpkh_addr();
        let recv = make_txid(31);
        let spend = make_txid(32);
        let graph = MockGraphBuilder::new()
            .with_address(addr.clone())
            .with_receive_tx(recv, addr.clone(), 90_000)
            .with_spend_tx(spend, vec![(recv, 0, 90_000)], vec![(dest, 80_000, false)])
            .build();
        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        assert!(
            findings
                .iter()
                .all(|f| f.finding_type != FindingType::ExposedPubkey),
            "fully spent Taproot must not be currently at risk"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.finding_type == FindingType::HistoricalExposedPubkey),
            "spent Taproot should appear as historical exposure"
        );
    }

    #[test]
    fn test_second_descriptor_pair_exposed_address() {
        let first = p2wpkh_addr();
        let second = p2wpkh_addr();
        let dest = p2wpkh_addr();
        let recv1 = make_txid(41);
        let spend = make_txid(42);
        let recv2 = make_txid(43);
        let graph = MockGraphBuilder::new()
            .with_address(first.clone())
            .with_address(second.clone())
            .with_receive_tx(make_txid(40), first, 10_000)
            .with_receive_tx(recv1, second.clone(), 80_000)
            .with_spend_tx(spend, vec![(recv1, 0, 80_000)], vec![(dest, 70_000, false)])
            .with_receive_tx(recv2, second.clone(), 30_000)
            .with_utxo(recv2, 0, second, 30_000, 2)
            .build();
        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        let current = findings
            .iter()
            .find(|f| f.finding_type == FindingType::ExposedPubkey)
            .expect("exposed address on the second pair must be flagged");
        assert_eq!(
            current.details["total_sats_at_risk"].as_u64().unwrap(),
            30_000
        );
    }

    #[test]
    fn test_cross_script_p2pkh_spend_flags_same_key_p2wpkh_and_nested() {
        let (_secret, pk) = keypair_pk();
        let compressed = CompressedPublicKey(pk.inner);
        let p2pkh = Address::p2pkh(pk, Network::Regtest);
        let p2wpkh = Address::p2wpkh(&compressed, Network::Regtest);
        let nested = Address::p2shwpkh(&compressed, Network::Regtest);
        let dest = p2wpkh_addr();

        let recv_legacy = make_txid(51);
        let spend = make_txid(52);
        let recv_wpkh = make_txid(53);
        let recv_nested = make_txid(54);

        let graph = MockGraphBuilder::new()
            .with_address(p2pkh.clone())
            .with_address(p2wpkh.clone())
            .with_address(nested.clone())
            .with_receive_tx(recv_legacy, p2pkh.clone(), 80_000)
            .with_spend_tx_unlocks(
                spend,
                vec![(recv_legacy, 0, 80_000)],
                vec![(dest, 70_000, false)],
                vec![p2pkh_unlock(&pk)],
            )
            .with_receive_tx(recv_wpkh, p2wpkh.clone(), 40_000)
            .with_utxo(recv_wpkh, 0, p2wpkh.clone(), 40_000, 2)
            .with_receive_tx(recv_nested, nested.clone(), 15_000)
            .with_utxo(recv_nested, 0, nested.clone(), 15_000, 2)
            .build();

        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        let current = current_finding(&findings).expect("cross-script exposure must be flagged");
        assert_eq!(
            current.details["total_sats_at_risk"].as_u64().unwrap(),
            55_000
        );
        let outputs = current.details["outputs"].as_array().unwrap();
        assert_eq!(outputs.len(), 2);
        for out in outputs {
            let reason = out["reason"].as_str().unwrap();
            assert!(
                reason.contains("cross-script-type"),
                "expected cross-script reason, got {reason}"
            );
        }
        let caveat = current.details["scan_caveat"].as_str().unwrap();
        assert!(caveat.contains("fork chains"));
        assert!(caveat.contains("off-chain"));
    }

    #[test]
    fn test_cross_script_p2pk_output_flags_unspent_p2wpkh() {
        let (_secret, pk) = keypair_pk();
        let compressed = CompressedPublicKey(pk.inner);
        let p2pk = ScriptBuf::new_p2pk(&pk);
        let p2wpkh = Address::p2wpkh(&compressed, Network::Regtest);
        let t1 = make_txid(61);
        let t2 = make_txid(62);

        let graph = MockGraphBuilder::new()
            .with_address(p2wpkh.clone())
            .with_script_receive_tx(t1, p2pk.clone(), 25_000)
            .with_script_utxo(t1, 0, p2pk, 25_000, 3)
            .with_receive_tx(t2, p2wpkh.clone(), 18_000)
            .with_utxo(t2, 0, p2wpkh, 18_000, 3)
            .build();

        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        let current = current_finding(&findings).expect("P2PK must expose the same-key P2WPKH");
        assert_eq!(
            current.details["total_sats_at_risk"].as_u64().unwrap(),
            43_000
        );
        let reasons: Vec<&str> = current.details["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["reason"].as_str())
            .collect();
        assert!(
            reasons.iter().any(|r| r.contains("cross-script-type")),
            "P2WPKH should be flagged via cross-script matching, got {reasons:?}"
        );
    }

    #[test]
    fn test_p2sh_pubkey_redeem_reuse_is_flagged() {
        let (_secret, pk) = keypair_pk();
        let redeem = bitcoin::script::Builder::new()
            .push_key(&pk)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
            .into_script();
        let addr = Address::p2sh(&redeem, Network::Regtest).unwrap();
        let dest = p2wpkh_addr();
        let recv1 = make_txid(71);
        let spend = make_txid(72);
        let recv2 = make_txid(73);
        let script_sig = bitcoin::script::Builder::new()
            .push_slice(<&bitcoin::script::PushBytes>::try_from(dummy_sig().as_slice()).unwrap())
            .push_slice(<&bitcoin::script::PushBytes>::try_from(redeem.as_bytes()).unwrap())
            .into_script();

        let graph = MockGraphBuilder::new()
            .with_address(addr.clone())
            .with_receive_tx(recv1, addr.clone(), 80_000)
            .with_spend_tx_unlocks(
                spend,
                vec![(recv1, 0, 80_000)],
                vec![(dest, 70_000, false)],
                vec![(script_sig, Vec::new())],
            )
            .with_receive_tx(recv2, addr.clone(), 22_000)
            .with_utxo(recv2, 0, addr, 22_000, 2)
            .build();

        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        assert!(
            current_finding(&findings).is_some(),
            "P2SH spend that reveals a pubkey + CHECKSIG must flag reuse"
        );
    }

    #[test]
    fn test_p2sh_hash_preimage_spend_is_not_flagged() {
        let preimage = [7u8; 32];
        let digest = bitcoin::hashes::sha256::Hash::hash(&preimage);
        let redeem = bitcoin::script::Builder::new()
            .push_opcode(bitcoin::opcodes::all::OP_SHA256)
            .push_slice(digest.as_byte_array())
            .push_opcode(bitcoin::opcodes::all::OP_EQUAL)
            .into_script();
        let addr = Address::p2sh(&redeem, Network::Regtest).unwrap();
        let dest = p2wpkh_addr();
        let recv1 = make_txid(81);
        let spend = make_txid(82);
        let recv2 = make_txid(83);
        let script_sig = bitcoin::script::Builder::new()
            .push_slice(preimage)
            .push_slice(<&bitcoin::script::PushBytes>::try_from(redeem.as_bytes()).unwrap())
            .into_script();

        let graph = MockGraphBuilder::new()
            .with_address(addr.clone())
            .with_receive_tx(recv1, addr.clone(), 80_000)
            .with_spend_tx_unlocks(
                spend,
                vec![(recv1, 0, 80_000)],
                vec![(dest, 70_000, false)],
                vec![(script_sig, Vec::new())],
            )
            .with_receive_tx(recv2, addr.clone(), 22_000)
            .with_utxo(recv2, 0, addr, 22_000, 2)
            .build();

        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        assert!(
            current_finding(&findings).is_none(),
            "hash-preimage P2SH spend must not be treated as pubkey-exposed, got {findings:?}"
        );
        assert!(
            findings
                .iter()
                .all(|f| f.finding_type != FindingType::HistoricalExposedPubkey),
            "hash-preimage P2SH must not create historical pubkey exposure"
        );
    }

    #[test]
    fn test_p2wsh_timelock_only_spend_is_not_flagged() {
        let redeem = bitcoin::script::Builder::new()
            .push_int(1)
            .push_opcode(bitcoin::opcodes::all::OP_CLTV)
            .push_opcode(bitcoin::opcodes::all::OP_DROP)
            .push_opcode(bitcoin::opcodes::all::OP_PUSHNUM_1)
            .into_script();
        let addr = Address::p2wsh(&redeem, Network::Regtest);
        let dest = p2wpkh_addr();
        let recv1 = make_txid(91);
        let spend = make_txid(92);
        let recv2 = make_txid(93);

        let graph = MockGraphBuilder::new()
            .with_address(addr.clone())
            .with_receive_tx(recv1, addr.clone(), 80_000)
            .with_spend_tx_unlocks(
                spend,
                vec![(recv1, 0, 80_000)],
                vec![(dest, 70_000, false)],
                vec![(ScriptBuf::new(), vec![redeem.to_bytes()])],
            )
            .with_receive_tx(recv2, addr.clone(), 22_000)
            .with_utxo(recv2, 0, addr, 22_000, 2)
            .build();

        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        assert!(
            current_finding(&findings).is_none(),
            "timelock-only P2WSH spend must not be treated as pubkey-exposed, got {findings:?}"
        );
    }

    #[test]
    fn test_nested_p2sh_p2wsh_multisig_spend_flags_reuse() {
        let (_s1, pk1) = keypair_pk();
        let (_s2, pk2) = keypair_pk();
        let witness_script = bitcoin::script::Builder::new()
            .push_int(1)
            .push_key(&pk1)
            .push_key(&pk2)
            .push_int(2)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG)
            .into_script();
        let addr = Address::p2shwsh(&witness_script, Network::Regtest);
        let redeem = p2wsh_script(&witness_script);
        let dest = p2wpkh_addr();
        let recv1 = make_txid(141);
        let spend = make_txid(142);
        let recv2 = make_txid(143);
        let script_sig = bitcoin::script::Builder::new()
            .push_slice(<&bitcoin::script::PushBytes>::try_from(redeem.as_bytes()).unwrap())
            .into_script();

        let graph = MockGraphBuilder::new()
            .with_address(addr.clone())
            .with_receive_tx(recv1, addr.clone(), 80_000)
            .with_spend_tx_unlocks(
                spend,
                vec![(recv1, 0, 80_000)],
                vec![(dest, 70_000, false)],
                vec![(
                    script_sig,
                    vec![Vec::new(), dummy_sig(), witness_script.to_bytes()],
                )],
            )
            .with_receive_tx(recv2, addr.clone(), 22_000)
            .with_utxo(recv2, 0, addr, 22_000, 2)
            .build();

        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        assert!(
            current_finding(&findings).is_some(),
            "nested P2SH-P2WSH spend that reveals pubkeys must flag reuse"
        );
    }

    #[test]
    fn test_uncompressed_p2pkh_spend_flags_compressed_p2wpkh() {
        let (_secret, mut pk) = keypair_pk();
        pk.compressed = false;
        let compressed = CompressedPublicKey({
            let mut c = pk;
            c.compressed = true;
            c.inner
        });
        let p2pkh = Address::p2pkh(pk, Network::Regtest);
        let p2wpkh = Address::p2wpkh(&compressed, Network::Regtest);
        let dest = p2wpkh_addr();
        let recv_legacy = make_txid(151);
        let spend = make_txid(152);
        let recv_wpkh = make_txid(153);

        let graph = MockGraphBuilder::new()
            .with_address(p2pkh.clone())
            .with_address(p2wpkh.clone())
            .with_receive_tx(recv_legacy, p2pkh, 50_000)
            .with_spend_tx_unlocks(
                spend,
                vec![(recv_legacy, 0, 50_000)],
                vec![(dest, 40_000, false)],
                vec![p2pkh_unlock(&pk)],
            )
            .with_receive_tx(recv_wpkh, p2wpkh.clone(), 11_000)
            .with_utxo(recv_wpkh, 0, p2wpkh, 11_000, 2)
            .build();

        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        let current =
            current_finding(&findings).expect("uncompressed reveal must expose compressed form");
        assert_eq!(
            current.details["total_sats_at_risk"].as_u64().unwrap(),
            11_000
        );
    }

    #[test]
    fn test_p2wsh_multisig_spend_flags_reuse() {
        let (_s1, pk1) = keypair_pk();
        let (_s2, pk2) = keypair_pk();
        let redeem = bitcoin::script::Builder::new()
            .push_int(1)
            .push_key(&pk1)
            .push_key(&pk2)
            .push_int(2)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKMULTISIG)
            .into_script();
        let addr = Address::p2wsh(&redeem, Network::Regtest);
        let dest = p2wpkh_addr();
        let recv1 = make_txid(101);
        let spend = make_txid(102);
        let recv2 = make_txid(103);

        let graph = MockGraphBuilder::new()
            .with_address(addr.clone())
            .with_receive_tx(recv1, addr.clone(), 80_000)
            .with_spend_tx_unlocks(
                spend,
                vec![(recv1, 0, 80_000)],
                vec![(dest, 70_000, false)],
                vec![(
                    ScriptBuf::new(),
                    vec![Vec::new(), dummy_sig(), redeem.to_bytes()],
                )],
            )
            .with_receive_tx(recv2, addr.clone(), 22_000)
            .with_utxo(recv2, 0, addr, 22_000, 2)
            .build();

        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        assert!(
            current_finding(&findings).is_some(),
            "P2WSH multisig spend that reveals pubkeys must flag reuse"
        );
    }

    #[test]
    fn test_nested_p2sh_p2wpkh_witness_pubkey_flags_reuse() {
        let (_secret, pk) = keypair_pk();
        let compressed = CompressedPublicKey(pk.inner);
        let addr = Address::p2shwpkh(&compressed, Network::Regtest);
        let redeem = ScriptBuf::new_p2wpkh(&compressed.wpubkey_hash());
        let dest = p2wpkh_addr();
        let recv1 = make_txid(111);
        let spend = make_txid(112);
        let recv2 = make_txid(113);
        let script_sig = bitcoin::script::Builder::new()
            .push_slice(<&bitcoin::script::PushBytes>::try_from(redeem.as_bytes()).unwrap())
            .into_script();

        let graph = MockGraphBuilder::new()
            .with_address(addr.clone())
            .with_receive_tx(recv1, addr.clone(), 80_000)
            .with_spend_tx_unlocks(
                spend,
                vec![(recv1, 0, 80_000)],
                vec![(dest, 70_000, false)],
                vec![(script_sig, vec![dummy_sig(), pk.to_bytes()])],
            )
            .with_receive_tx(recv2, addr.clone(), 22_000)
            .with_utxo(recv2, 0, addr, 22_000, 2)
            .build();

        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        assert!(
            current_finding(&findings).is_some(),
            "nested P2SH-P2WPKH spend that reveals the witness pubkey must flag reuse"
        );
    }

    #[test]
    fn test_first_reveal_height_and_age_for_taproot_and_reuse() {
        let tr = p2tr_addr();
        let recv_tr = make_txid(121);
        let graph = MockGraphBuilder::new()
            .with_address(tr.clone())
            .with_receive_tx(recv_tr, tr.clone(), 50_000)
            .with_utxo(recv_tr, 0, tr, 50_000, 11)
            .with_tx_height(recv_tr, 100)
            .with_tip_height(250)
            .build();
        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        let current = current_finding(&findings).expect("taproot flagged");
        let out = &current.details["outputs"][0];
        assert_eq!(out["first_reveal_height"].as_u64().unwrap(), 100);
        assert_eq!(out["exposure_age_blocks"].as_u64().unwrap(), 150);
        assert!(out["exposure_age"].as_str().unwrap().contains("days"));

        let (_secret, pk) = keypair_pk();
        let compressed = CompressedPublicKey(pk.inner);
        let addr = Address::p2wpkh(&compressed, Network::Regtest);
        let dest = p2wpkh_addr();
        let recv1 = make_txid(122);
        let spend = make_txid(123);
        let recv2 = make_txid(124);
        let graph = MockGraphBuilder::new()
            .with_address(addr.clone())
            .with_receive_tx(recv1, addr.clone(), 80_000)
            .with_spend_tx_unlocks(
                spend,
                vec![(recv1, 0, 80_000)],
                vec![(dest, 70_000, false)],
                vec![p2wpkh_unlock(&pk)],
            )
            .with_receive_tx(recv2, addr.clone(), 30_000)
            .with_utxo(recv2, 0, addr.clone(), 30_000, 2)
            .with_tx_height(recv1, 40)
            .with_tx_height(spend, 80)
            .with_tx_height(recv2, 90)
            .with_tip_height(200)
            .build();
        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        let current = current_finding(&findings).expect("reuse flagged");
        let out = &current.details["outputs"][0];
        assert_eq!(out["first_reveal_height"].as_u64().unwrap(), 80);
        assert_eq!(out["exposure_age_blocks"].as_u64().unwrap(), 120);

        let historical = findings
            .iter()
            .find(|f| f.finding_type == FindingType::HistoricalExposedPubkey);
        // remaining funds exist, so historical is not required here
        let _ = historical;

        let dest = p2wpkh_addr();
        let recv = make_txid(125);
        let spend_hist = make_txid(126);
        let graph = MockGraphBuilder::new()
            .with_address(addr.clone())
            .with_receive_tx(recv, addr.clone(), 40_000)
            .with_spend_tx_unlocks(
                spend_hist,
                vec![(recv, 0, 40_000)],
                vec![(dest, 30_000, false)],
                vec![p2wpkh_unlock(&pk)],
            )
            .with_tx_height(recv, 40)
            .with_tx_height(spend_hist, 80)
            .with_tip_height(200)
            .build();
        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        let hist = findings
            .iter()
            .find(|f| f.finding_type == FindingType::HistoricalExposedPubkey)
            .expect("spent reuse should be historical");
        let item = &hist.details["addresses"][0];
        assert_eq!(item["first_reveal_height"].as_u64().unwrap(), 80);
        assert_eq!(item["exposure_age_blocks"].as_u64().unwrap(), 120);
    }

    #[test]
    fn test_p2pk_first_reveal_is_creation_height() {
        let (_secret, pk) = keypair_pk();
        let p2pk = ScriptBuf::new_p2pk(&pk);
        let txid = make_txid(131);
        let graph = MockGraphBuilder::new()
            .with_script_receive_tx(txid, p2pk.clone(), 12_000)
            .with_script_utxo(txid, 0, p2pk, 12_000, 5)
            .with_tx_height(txid, 10)
            .with_tip_height(60)
            .build();
        let findings = ExposedPubkeyDetector.detect(&graph, &ScanConfig::unit_test());
        let current = current_finding(&findings).expect("p2pk flagged");
        let out = &current.details["outputs"][0];
        assert_eq!(out["first_reveal_height"].as_u64().unwrap(), 10);
        assert_eq!(out["exposure_age_blocks"].as_u64().unwrap(), 50);
    }
}
