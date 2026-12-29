use std::str::FromStr;

use bdk_sqlite::Store;
use bdk_wallet::{CreateParams, KeychainKind, PersistedWallet, Wallet};
use bitcoin::bip32::Xpub;
use bitcoin::Network;
use miniscript::descriptor::{DescriptorPublicKey, DescriptorXKey};
use miniscript::{Descriptor, ForEachKey};

use crate::config::ScanConfig;
use crate::error::VersoError;
use crate::storage;

/// Holds either an ephemeral (in-memory) wallet or a persisted wallet.
pub enum WalletKind {
    Ephemeral(Wallet),
    Persisted(PersistedWallet<Store>, Store),
}

impl WalletKind {
    pub(crate) fn as_mut_wallet(&mut self) -> &mut Wallet {
        match self {
            WalletKind::Ephemeral(w) => w,
            WalletKind::Persisted(pw, _store) => pw,
        }
    }

    pub fn as_wallet(&self) -> &Wallet {
        match self {
            WalletKind::Ephemeral(w) => w,
            WalletKind::Persisted(pw, _store) => pw,
        }
    }

    pub async fn persist_if_needed(&mut self) -> Result<(), VersoError> {
        match self {
            WalletKind::Ephemeral(_) => Ok(()),
            WalletKind::Persisted(wallet, store) => wallet
                .persist_async(store)
                .await
                .map(|_| ())
                .map_err(|e| VersoError::Storage(e.to_string())),
        }
    }
}

/// Result of parsing user-supplied descriptors.
#[derive(Debug, Clone)]
pub struct ParsedDescriptors {
    /// One (external, internal) pair per script-type wallet.
    pub pairs: Vec<(String, String)>,
    /// Non-fatal notes such as ambiguous bare xpub wrapping.
    pub warnings: Vec<String>,
}

pub struct Scanner {
    pub(crate) wallets: Vec<WalletKind>,
    pub warnings: Vec<String>,
}

impl Scanner {
    pub fn into_wallets(self) -> (Vec<WalletKind>, Vec<String>) {
        (self.wallets, self.warnings)
    }

    /// Parse descriptor strings into one or more (external, internal) pairs.
    ///
    /// Accepted forms:
    /// - a single multipath descriptor (`<0;1>/*`)
    /// - a single descriptor containing `/0/*` (internal auto-derived as `/1/*`)
    /// - two descriptors (external + internal)
    /// - additional pairs for extra script types (`wpkh` + `tr`, …)
    pub fn parse_descriptors(
        descriptors: &[String],
        network: Network,
    ) -> Result<ParsedDescriptors, VersoError> {
        if descriptors.is_empty() {
            return Err(VersoError::DescriptorParse(
                "at least one descriptor is required".into(),
            ));
        }

        let mut warnings = Vec::new();
        let mut normalized = Vec::new();
        for raw in descriptors {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            reject_private_material(trimmed)?;
            let (wrapped, warn) = auto_wrap_key(trimmed)?;
            if let Some(w) = warn {
                warnings.push(w);
            }
            normalized.push(wrapped);
        }

        if normalized.is_empty() {
            return Err(VersoError::DescriptorParse(
                "at least one descriptor is required".into(),
            ));
        }

        let mut pairs = Vec::new();

        if normalized.len() == 1 {
            let single = &normalized[0];
            if is_multipath(single) {
                let (ext, int) = expand_multipath(single)?;
                validate_descriptor(&ext, network)?;
                validate_descriptor(&int, network)?;
                pairs.push((ext, int));
            } else if single.contains("/0/*") {
                validate_descriptor(single, network)?;
                let internal = derive_internal_from_external(single);
                validate_descriptor(&internal, network)?;
                pairs.push((single.clone(), internal));
            } else {
                return Err(VersoError::DescriptorParse(
                    "cannot auto-derive internal keychain: descriptor has no /0/* wildcard path \
                     and is not a multipath descriptor (<0;1>/*)"
                        .to_string(),
                ));
            }
        } else {
            let paired = pair_descriptor_list(&normalized)?;
            for (ext, int) in paired {
                validate_descriptor(&ext, network)?;
                validate_descriptor(&int, network)?;
                pairs.push((ext, int));
            }
        }

        Ok(ParsedDescriptors { pairs, warnings })
    }

    pub async fn new(config: &ScanConfig) -> Result<Self, VersoError> {
        let parsed = Self::parse_descriptors(&config.descriptors, config.network)?;
        let mut wallets = Vec::new();

        for (idx, (ext, int)) in parsed.pairs.iter().enumerate() {
            let mut wallet_kind = if config.ephemeral {
                let wallet = CreateParams::new(ext.clone(), int.clone())
                    .network(config.network)
                    .create_wallet_no_persist()
                    .map_err(|e| VersoError::Wallet(e.to_string()))?;
                WalletKind::Ephemeral(wallet)
            } else {
                let data_dir = config.data_dir.as_deref().ok_or_else(|| {
                    VersoError::InvalidConfig("data_dir must be set when ephemeral is false".into())
                })?;
                let db_path =
                    storage::resolve_db_path_indexed(data_dir, ext, int, config.network, idx);
                let (wallet, store) =
                    storage::open_wallet(ext, int, config.network, &db_path).await?;
                WalletKind::Persisted(wallet, store)
            };

            let limit = config.derivation_limit;
            {
                let w = wallet_kind.as_mut_wallet();
                let _ = w.reveal_addresses_to(KeychainKind::External, limit).count();
                let _ = w.reveal_addresses_to(KeychainKind::Internal, limit).count();
            }
            wallets.push(wallet_kind);
        }

        Ok(Scanner {
            wallets,
            warnings: parsed.warnings,
        })
    }
}

fn reject_private_material(s: &str) -> Result<(), VersoError> {
    let lower = s.to_ascii_lowercase();
    const PRIV_PREFIXES: &[&str] = &["xprv", "tprv", "yprv", "zprv", "uprv", "vprv"];
    for prefix in PRIV_PREFIXES {
        if lower.contains(prefix) {
            return Err(VersoError::DescriptorParse(
                "private key material is not accepted; provide a public descriptor or xpub/zpub"
                    .into(),
            ));
        }
    }

    // WIF private keys: uncompressed (5…), compressed mainnet (K/L…), testnet (9/c…).
    for token in s.split(|c: char| !c.is_ascii_alphanumeric()) {
        if looks_like_wif(token) {
            return Err(VersoError::DescriptorParse(
                "WIF private keys are not accepted; provide a public descriptor or xpub".into(),
            ));
        }
    }
    Ok(())
}

fn looks_like_wif(token: &str) -> bool {
    let len = token.len();
    if !(51..=52).contains(&len) {
        return false;
    }
    let first = token.chars().next().unwrap_or(' ');
    matches!(first, '5' | 'K' | 'L' | '9' | 'c')
        && token.chars().all(
            |c| matches!(c, '1'..='9' | 'A'..='H' | 'J'..='N' | 'P'..='Z' | 'a'..='k' | 'm'..='z'),
        )
}

fn is_multipath(desc: &str) -> bool {
    multipath_pair(desc).is_some()
}

fn multipath_pair(desc: &str) -> Option<(u32, u32)> {
    let start = desc.find('<')?;
    let end = desc[start..].find('>')? + start;
    let inner = &desc[start + 1..end];
    let mut parts = inner.split(';');
    let a = parts.next()?.parse().ok()?;
    let b = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((a, b))
}

fn strip_checksum(desc: &str) -> &str {
    desc.split_once('#').map_or(desc, |(body, _)| body)
}

fn verify_checksum_if_present(desc: &str) -> Result<(), VersoError> {
    if let Some((body, provided)) = desc.split_once('#') {
        let expected = miniscript::descriptor::checksum::desc_checksum(body).map_err(|e| {
            VersoError::DescriptorParse(format!("invalid descriptor checksum: {e}"))
        })?;
        if provided != expected {
            return Err(VersoError::DescriptorParse(format!(
                "invalid descriptor checksum: expected #{expected}, got #{provided}"
            )));
        }
    }
    Ok(())
}

fn derive_internal_from_external(desc: &str) -> String {
    strip_checksum(desc).replace("/0/*", "/1/*")
}

fn expand_multipath(desc: &str) -> Result<(String, String), VersoError> {
    verify_checksum_if_present(desc)?;
    let (ext_idx, int_idx) = multipath_pair(desc)
        .ok_or_else(|| VersoError::DescriptorParse("unsupported multipath descriptor".into()))?;
    let token = format!("<{ext_idx};{int_idx}>");
    let body = strip_checksum(desc);
    Ok((
        body.replace(&token, &ext_idx.to_string()),
        body.replace(&token, &int_idx.to_string()),
    ))
}

fn descriptor_family(desc: &str) -> String {
    let d = desc.trim();
    if d.starts_with("sh(wpkh(") {
        "sh(wpkh)".into()
    } else if d.starts_with("sh(wsh(") {
        "sh(wsh)".into()
    } else if let Some(idx) = d.find('(') {
        d[..idx].to_string()
    } else {
        d.to_string()
    }
}

fn looks_internal(desc: &str) -> bool {
    desc.contains("/1/*") || desc.contains("/1/")
}

fn descriptor_key_stem(desc: &str) -> String {
    let body = strip_checksum(desc);
    body.replace("/0/*", "/{c}/*")
        .replace("/1/*", "/{c}/*")
        .replace("/0/", "/{c}/")
        .replace("/1/", "/{c}/")
}

fn pair_descriptor_list(normalized: &[String]) -> Result<Vec<(String, String)>, VersoError> {
    // Prefer positional pairs when script types match AND the entries actually look
    // like external+internal pairs (never mis-pair multipath descriptors or two
    // separate wallets' /0/* receive descriptors).
    if normalized.len().is_multiple_of(2) {
        let mut positional_ok = true;
        let mut positional = Vec::new();
        for chunk in normalized.chunks(2) {
            let a = &chunk[0];
            let b = &chunk[1];
            let either_multipath = is_multipath(a) || is_multipath(b);
            let both_external = a.contains("/0/*") && b.contains("/0/*");
            let both_internal = looks_internal(a) && looks_internal(b);
            if either_multipath
                || both_external
                || both_internal
                || descriptor_family(a) != descriptor_family(b)
            {
                positional_ok = false;
                break;
            }
            positional.push((a.clone(), b.clone()));
        }
        if positional_ok {
            return Ok(positional);
        }
    }

    // Fall back to pairing receive descriptors with matching change descriptors.
    let mut receives = Vec::new();
    let mut changes = Vec::new();
    for desc in normalized {
        if is_multipath(desc) {
            receives.push(desc.clone());
        } else if looks_internal(desc) {
            changes.push(desc.clone());
        } else {
            receives.push(desc.clone());
        }
    }

    let mut pairs = Vec::new();
    let mut used = vec![false; changes.len()];
    for recv in receives {
        if is_multipath(&recv) {
            pairs.push(expand_multipath(&recv)?);
            continue;
        }
        let family = descriptor_family(&recv);
        let recv_stem = descriptor_key_stem(&recv);
        // Prefer an exact key-stem match first (important when scanning multiple
        // wallets in batch mode), then fall back to matching descriptor family.
        let matched = changes
            .iter()
            .enumerate()
            .find(|(i, c)| !used[*i] && descriptor_key_stem(c) == recv_stem)
            .or_else(|| {
                changes
                    .iter()
                    .enumerate()
                    .find(|(i, c)| !used[*i] && descriptor_family(c) == family)
            });

        if let Some((idx, change)) = matched {
            used[idx] = true;
            pairs.push((recv, change.clone()));
        } else if recv.contains("/0/*") {
            verify_checksum_if_present(&recv)?;
            pairs.push((recv.clone(), derive_internal_from_external(&recv)));
        } else {
            return Err(VersoError::DescriptorParse(format!(
                "descriptor script types do not form matching external/internal pairs: {recv}"
            )));
        }
    }
    if used.iter().any(|u| !u) {
        return Err(VersoError::DescriptorParse(
            "unpaired internal descriptor has no matching external descriptor of the same script type"
                .into(),
        ));
    }
    Ok(pairs)
}

/// If the input looks like a bare extended public key, wrap it with the
/// SLIP-132 implied script type.
fn auto_wrap_key(s: &str) -> Result<(String, Option<String>), VersoError> {
    if !s.contains('(')
        && s.parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .is_ok()
    {
        return Err(VersoError::DescriptorParse(format!(
            "bare Bitcoin address '{s}' cannot be synced directly; provide a watch-only output              descriptor (e.g. wpkh(...), tr(...)) or extended public key (xpub/ypub/zpub)"
        )));
    }
    let bare_prefixes = ["xpub", "ypub", "zpub", "tpub", "upub", "vpub"];
    let is_bare = bare_prefixes.iter().any(|p| s.starts_with(p)) && !s.contains('(');
    if !is_bare {
        return Ok((s.to_string(), None));
    }

    let (normalized, wrapper, warning) = if s.starts_with("ypub") || s.starts_with("upub") {
        (normalize_xpub_version(s)?, "sh(wpkh({}/0/*))", None)
    } else if s.starts_with("zpub") || s.starts_with("vpub") {
        (normalize_xpub_version(s)?, "wpkh({}/0/*)", None)
    } else {
        // Bare xpub/tpub: script type is ambiguous; default to wpkh and warn.
        (
            s.to_string(),
            "wpkh({}/0/*)",
            Some(
                "Bare xpub/tpub script type is ambiguous; wrapped as wpkh(...). \
                 Pass an explicit descriptor (pkh/sh(wpkh)/wpkh/tr) to avoid mis-scanning."
                    .to_string(),
            ),
        )
    };

    Ok((wrapper.replace("{}", &normalized), warning))
}

fn normalize_xpub_version(key: &str) -> Result<String, VersoError> {
    use bitcoin::hashes::{sha256d, Hash};

    const MAINNET_XPUB: [u8; 4] = [0x04, 0x88, 0xB2, 0x1E];
    const TESTNET_TPUB: [u8; 4] = [0x04, 0x35, 0x87, 0xCF];

    let canonical: Option<[u8; 4]> = if key.starts_with("ypub") || key.starts_with("zpub") {
        Some(MAINNET_XPUB)
    } else if key.starts_with("upub") || key.starts_with("vpub") {
        Some(TESTNET_TPUB)
    } else {
        None
    };

    let canonical = match canonical {
        None => return Ok(key.to_string()),
        Some(v) => v,
    };

    let raw = bitcoin::base58::decode(key)
        .map_err(|e| VersoError::DescriptorParse(format!("invalid extended key: {e}")))?;

    if raw.len() < 8 {
        return Err(VersoError::DescriptorParse("extended key too short".into()));
    }

    let payload = &raw[..raw.len() - 4];
    let provided_checksum = &raw[raw.len() - 4..];

    let expected = sha256d::Hash::hash(payload);
    if provided_checksum != &expected[..4] {
        return Err(VersoError::DescriptorParse(
            "invalid extended key: checksum mismatch".into(),
        ));
    }

    let mut new_payload = payload.to_vec();
    new_payload[..4].copy_from_slice(&canonical);
    let new_hash = sha256d::Hash::hash(&new_payload);
    new_payload.extend_from_slice(&new_hash[..4]);

    Ok(bitcoin::base58::encode(&new_payload))
}

/// Validate a descriptor string using miniscript, including checksum when present.
fn validate_descriptor(desc: &str, network: Network) -> Result<(), VersoError> {
    reject_private_material(desc)?;

    let parsed = Descriptor::<DescriptorPublicKey>::from_str(desc)
        .map_err(|e| VersoError::DescriptorParse(e.to_string()))?;

    enforce_descriptor_network(&parsed, network)?;
    Ok(())
}

fn enforce_descriptor_network(
    desc: &Descriptor<DescriptorPublicKey>,
    network: Network,
) -> Result<(), VersoError> {
    let expect_mainnet = matches!(network, Network::Bitcoin);
    let mut mismatch = false;
    desc.for_any_key(|key| {
        if let Some(xkey) = descriptor_xpub(key) {
            let is_mainnet = matches!(xkey.network, bitcoin::NetworkKind::Main);
            if expect_mainnet != is_mainnet {
                mismatch = true;
            }
        }
        false
    });
    if mismatch {
        return Err(VersoError::DescriptorParse(format!(
            "descriptor key network does not match selected network {network}"
        )));
    }
    Ok(())
}

fn descriptor_xpub(key: &DescriptorPublicKey) -> Option<&Xpub> {
    match key {
        DescriptorPublicKey::XPub(DescriptorXKey { xkey, .. }) => Some(xkey),
        DescriptorPublicKey::MultiXPub(x) => Some(&x.xkey),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TPUB: &str = "tpubD6NzVbkrYhZ4XHndKkuB8FifXm8r5FQHwrN6oZuWCz13qb93rtgKvD4PQsqC4HP4yhV3tA2fqr2RbY5mNXfM7RxXUoeABoDtsFUq2zJq6YK";

    fn ext_desc() -> String {
        format!("wpkh({}/0/*)", TPUB)
    }

    fn int_desc() -> String {
        format!("wpkh({}/1/*)", TPUB)
    }

    #[test]
    fn test_invalid_descriptor_returns_error() {
        let bad = vec!["not_a_descriptor".to_string()];
        let result = Scanner::parse_descriptors(&bad, Network::Regtest);
        assert!(
            matches!(result, Err(VersoError::DescriptorParse(_))),
            "Expected DescriptorParse error, got: {:?}",
            result
        );
    }

    #[test]
    fn test_auto_derive_internal_descriptor() {
        let ext = ext_desc();
        let descriptors = vec![ext.clone()];
        let result = Scanner::parse_descriptors(&descriptors, Network::Testnet);
        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);
        let parsed = result.unwrap();
        assert_eq!(parsed.pairs[0].0, ext);
        assert_eq!(
            parsed.pairs[0].1,
            int_desc(),
            "Internal descriptor should use /1/*"
        );
    }

    #[test]
    fn test_two_descriptors_used_directly() {
        let ext = ext_desc();
        let int = int_desc();
        let descriptors = vec![ext.clone(), int.clone()];
        let result = Scanner::parse_descriptors(&descriptors, Network::Testnet);
        assert!(result.is_ok(), "Expected Ok, got: {:?}", result);
        let parsed = result.unwrap();
        assert_eq!(parsed.pairs[0].0, ext);
        assert_eq!(parsed.pairs[0].1, int);
    }

    #[test]
    fn test_single_key_no_path_uses_same_for_both() {
        let desc = format!("wpkh({}/1/2/*)", TPUB);
        let descriptors = vec![desc.clone()];
        let result = Scanner::parse_descriptors(&descriptors, Network::Testnet);
        assert!(
            matches!(result, Err(VersoError::DescriptorParse(_))),
            "Expected DescriptorParse error when no /0/* path present, got: {:?}",
            result
        );
    }

    #[test]
    fn test_empty_descriptors_returns_error() {
        let result = Scanner::parse_descriptors(&[], Network::Regtest);
        assert!(
            matches!(result, Err(VersoError::DescriptorParse(_))),
            "Expected DescriptorParse error for empty input"
        );
    }

    #[test]
    fn test_rejects_xprv() {
        let desc = "wpkh(tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK/0/*)".to_string();
        let result = Scanner::parse_descriptors(&[desc], Network::Testnet);
        assert!(matches!(result, Err(VersoError::DescriptorParse(_))));
    }

    #[test]
    fn test_multipath_descriptor() {
        let desc = format!("wpkh({}/<0;1>/*)", TPUB);
        let parsed = Scanner::parse_descriptors(&[desc], Network::Testnet).unwrap();
        assert_eq!(parsed.pairs.len(), 1);
        assert!(parsed.pairs[0].0.contains("/0/*"));
        assert!(parsed.pairs[0].1.contains("/1/*"));
    }

    #[test]
    fn test_multipath_1_0_preserves_keychain_order() {
        let desc = format!("wpkh({}/<1;0>/*)", TPUB);
        let parsed = Scanner::parse_descriptors(&[desc], Network::Testnet).unwrap();
        assert_eq!(parsed.pairs.len(), 1);
        assert!(
            parsed.pairs[0].0.contains("/1/*"),
            "external keychain must follow the first multipath index, got {}",
            parsed.pairs[0].0
        );
        assert!(
            parsed.pairs[0].1.contains("/0/*"),
            "internal keychain must follow the second multipath index, got {}",
            parsed.pairs[0].1
        );
    }

    #[test]
    fn test_bare_tpub_warns_and_wraps_wpkh() {
        let parsed = Scanner::parse_descriptors(&[TPUB.to_string()], Network::Testnet).unwrap();
        assert!(parsed.pairs[0].0.starts_with("wpkh("));
        assert!(!parsed.warnings.is_empty());
    }

    #[test]
    fn test_network_mismatch_rejected() {
        let desc = ext_desc();
        let result = Scanner::parse_descriptors(&[desc], Network::Bitcoin);
        assert!(matches!(result, Err(VersoError::DescriptorParse(_))));
    }

    #[test]
    fn test_invalid_checksum_rejected() {
        let desc = format!("wpkh({}/0/*)#aaaaaaaa", TPUB);
        let result = Scanner::parse_descriptors(&[desc], Network::Testnet);
        assert!(matches!(result, Err(VersoError::DescriptorParse(_))));
    }

    #[test]
    fn test_single_descriptor_with_valid_checksum_auto_derives_internal() {
        let body = ext_desc();
        let checksum = miniscript::descriptor::checksum::desc_checksum(&body).unwrap();
        let with_checksum = format!("{body}#{checksum}");
        let parsed =
            Scanner::parse_descriptors(std::slice::from_ref(&with_checksum), Network::Testnet)
                .expect("valid checksummed single descriptor should parse");
        assert_eq!(parsed.pairs.len(), 1);
        assert_eq!(parsed.pairs[0].0, with_checksum);
        assert_eq!(parsed.pairs[0].1, int_desc());
    }

    #[test]
    fn test_multipath_descriptor_with_valid_checksum_expands_cleanly() {
        let body = format!("wpkh({}/<0;1>/*)", TPUB);
        let checksum = miniscript::descriptor::checksum::desc_checksum(&body).unwrap();
        let with_checksum = format!("{body}#{checksum}");
        let parsed = Scanner::parse_descriptors(&[with_checksum], Network::Testnet)
            .expect("valid checksummed multipath descriptor should parse");
        assert_eq!(parsed.pairs.len(), 1);
        assert_eq!(parsed.pairs[0].0, ext_desc());
        assert_eq!(parsed.pairs[0].1, int_desc());
    }

    #[test]
    fn test_multipath_descriptor_with_invalid_checksum_rejected() {
        let desc = format!("wpkh({}/<0;1>/*)#aaaaaaaa", TPUB);
        let result = Scanner::parse_descriptors(&[desc], Network::Testnet);
        assert!(matches!(result, Err(VersoError::DescriptorParse(_))));
    }

    #[test]
    fn test_multi_script_pairs() {
        let wpkh_ext = ext_desc();
        let wpkh_int = int_desc();
        let tr_ext = format!("tr({}/0/*)", TPUB);
        let tr_int = format!("tr({}/1/*)", TPUB);
        let parsed =
            Scanner::parse_descriptors(&[wpkh_ext, wpkh_int, tr_ext, tr_int], Network::Testnet)
                .unwrap();
        assert_eq!(parsed.pairs.len(), 2);
    }

    #[test]
    fn test_receive_then_change_descriptors_pair_by_script_type() {
        let wpkh_ext = ext_desc();
        let tr_ext = format!("tr({}/0/*)", TPUB);
        let wpkh_int = int_desc();
        let tr_int = format!("tr({}/1/*)", TPUB);
        let parsed =
            Scanner::parse_descriptors(&[wpkh_ext, tr_ext, wpkh_int, tr_int], Network::Testnet)
                .unwrap();
        assert_eq!(parsed.pairs.len(), 2);
        assert!(parsed.pairs[0].0.starts_with("wpkh("));
        assert!(parsed.pairs[0].1.starts_with("wpkh("));
        assert!(parsed.pairs[1].0.starts_with("tr("));
        assert!(parsed.pairs[1].1.starts_with("tr("));
    }

    #[test]
    fn test_mismatched_positional_pair_is_rejected_when_unpairable() {
        let wpkh_ext = ext_desc();
        let tr_ext = format!("tr({}/0/*)", TPUB);
        let result = Scanner::parse_descriptors(&[wpkh_ext, tr_ext], Network::Testnet);
        // Both look external; each can auto-derive its own internal keychain.
        assert!(result.is_ok(), "got {:?}", result);
        let parsed = result.unwrap();
        assert_eq!(parsed.pairs.len(), 2);
        assert!(parsed.pairs[0].0.starts_with("wpkh("));
        assert!(parsed.pairs[1].0.starts_with("tr("));
    }

    #[tokio::test]
    async fn test_scanner_new_ephemeral() {
        use crate::config::BackendConfig;
        let config = ScanConfig {
            descriptors: vec![ext_desc(), int_desc()],
            network: Network::Testnet,
            backend: BackendConfig::Esplora {
                url: "https://mempool.space/testnet/api".to_string(),
            },
            allow_public_esplora: true,
            ..ScanConfig::unit_test()
        };
        let scanner = Scanner::new(&config).await;
        assert!(
            scanner.is_ok(),
            "Scanner::new should succeed in ephemeral mode: {:?}",
            scanner.err()
        );
    }

    #[test]
    fn test_two_external_descriptors_from_different_wallets_do_not_mis_pair() {
        let a = format!("wpkh({}/0/*)", TPUB);
        let b = format!("wpkh({}/84'/1'/0'/0/*)", TPUB);
        let parsed = Scanner::parse_descriptors(&[a.clone(), b.clone()], Network::Testnet)
            .expect("two separate /0/* wallets should parse into two pairs");
        assert_eq!(parsed.pairs.len(), 2);
        assert_eq!(parsed.pairs[0].0, a);
        assert_eq!(parsed.pairs[0].1, format!("wpkh({}/1/*)", TPUB));
        assert_eq!(parsed.pairs[1].0, b);
        assert_eq!(parsed.pairs[1].1, format!("wpkh({}/84'/1'/0'/1/*)", TPUB));
    }

    #[test]
    fn test_two_multipath_descriptors_expand_independently() {
        let a = format!("wpkh({}/<0;1>/*)", TPUB);
        let b = format!("tr({}/<0;1>/*)", TPUB);
        let parsed = Scanner::parse_descriptors(&[a, b], Network::Testnet)
            .expect("two multipath descriptors should expand cleanly");
        assert_eq!(parsed.pairs.len(), 2);
        assert_eq!(parsed.pairs[0].0, format!("wpkh({}/0/*)", TPUB));
        assert_eq!(parsed.pairs[0].1, format!("wpkh({}/1/*)", TPUB));
        assert_eq!(parsed.pairs[1].0, format!("tr({}/0/*)", TPUB));
        assert_eq!(parsed.pairs[1].1, format!("tr({}/1/*)", TPUB));
    }

    #[test]
    fn test_bare_bitcoin_address_returns_actionable_error() {
        let addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_string();
        let err = Scanner::parse_descriptors(&[addr], Network::Bitcoin).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("bare Bitcoin address"),
            "unexpected error: {msg}"
        );
        assert!(msg.contains("descriptor"), "unexpected error: {msg}");
    }
}
