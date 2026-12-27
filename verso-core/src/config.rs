use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use bitcoin::{Network, Txid};

#[derive(Debug, Clone)]
pub enum BackendConfig {
    Bitcoind { url: String, auth: BitcoindAuth },
    Esplora { url: String },
}

#[derive(Debug, Clone)]
pub enum BitcoindAuth {
    Cookie(PathBuf),
    UserPass { user: String, pass: String },
}

/// Default ancestry depth when walking parent transactions.
pub const DEFAULT_ANCESTRY_DEPTH: u32 = 6;
/// Default parallel transaction-fetch concurrency.
pub const DEFAULT_FETCH_CONCURRENCY: usize = 8;
/// Realistic UTXO age-spread threshold (~1 day of Bitcoin blocks).
pub const DEFAULT_UTXO_AGE_SPREAD_BLOCKS: u32 = 144;
/// Realistic dormant-UTXO threshold (~1 week of Bitcoin blocks).
pub const DEFAULT_UTXO_DORMANT_BLOCKS: u32 = 1008;

#[derive(Clone)]
pub struct ScanConfig {
    pub descriptors: Vec<String>,
    pub network: Network,
    pub backend: BackendConfig,
    pub known_risky_txids: Option<HashSet<Txid>>,
    pub known_exchange_txids: Option<HashSet<Txid>>,
    pub derivation_limit: u32,
    pub data_dir: Option<PathBuf>,
    pub ephemeral: bool,
    pub progress_tx: Option<tokio::sync::mpsc::UnboundedSender<ScanProgress>>,
    /// How many hops of parent transactions to fetch for ancestry analysis.
    pub ancestry_depth: u32,
    /// Maximum concurrent `get_tx` requests while building the graph.
    pub fetch_concurrency: usize,
    /// Minimum confirmation spread between oldest and newest UTXO to flag.
    pub utxo_age_spread_blocks: u32,
    /// Confirmations at or above this value mark a UTXO as dormant.
    pub utxo_dormant_blocks: u32,
    /// When false, public Esplora hosts are rejected unless the caller opts in.
    pub allow_public_esplora: bool,
    /// Cooperative cancellation flag checked during sync and graph fetch.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl std::fmt::Debug for ScanConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanConfig")
            .field("descriptors", &self.descriptors)
            .field("network", &self.network)
            .field("backend", &self.backend)
            .field("known_risky_txids", &self.known_risky_txids)
            .field("known_exchange_txids", &self.known_exchange_txids)
            .field("derivation_limit", &self.derivation_limit)
            .field("data_dir", &self.data_dir)
            .field("ephemeral", &self.ephemeral)
            .field("ancestry_depth", &self.ancestry_depth)
            .field("fetch_concurrency", &self.fetch_concurrency)
            .field("utxo_age_spread_blocks", &self.utxo_age_spread_blocks)
            .field("utxo_dormant_blocks", &self.utxo_dormant_blocks)
            .field("allow_public_esplora", &self.allow_public_esplora)
            .finish()
    }
}

impl ScanConfig {
    /// Sensible production defaults. Callers still fill descriptors, network, and backend.
    pub fn defaults() -> Self {
        Self {
            descriptors: vec![],
            network: Network::Bitcoin,
            backend: BackendConfig::Bitcoind {
                url: "http://127.0.0.1:8332".to_string(),
                auth: BitcoindAuth::Cookie(PathBuf::from("~/.bitcoin/.cookie")),
            },
            known_risky_txids: None,
            known_exchange_txids: None,
            derivation_limit: 1000,
            data_dir: None,
            ephemeral: true,
            progress_tx: None,
            ancestry_depth: DEFAULT_ANCESTRY_DEPTH,
            fetch_concurrency: DEFAULT_FETCH_CONCURRENCY,
            utxo_age_spread_blocks: DEFAULT_UTXO_AGE_SPREAD_BLOCKS,
            utxo_dormant_blocks: DEFAULT_UTXO_DORMANT_BLOCKS,
            allow_public_esplora: false,
            cancel: None,
        }
    }

    /// Unit-test defaults: Esplora placeholder backend and low UTXO-age thresholds
    /// so mock graphs with small confirmation counts still exercise the detector.
    pub fn unit_test() -> Self {
        Self {
            backend: BackendConfig::Esplora {
                url: "http://localhost".to_string(),
            },
            network: Network::Regtest,
            utxo_age_spread_blocks: 10,
            utxo_dormant_blocks: 100,
            allow_public_esplora: true,
            ..Self::defaults()
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .map(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone)]
pub struct ScanProgress {
    pub phase: String,
    pub message: String,
    pub percent: Option<f32>,
}

/// Returns true when `url` points at a well-known public Esplora operator.
pub fn is_public_esplora_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.contains("blockstream.info")
        || lower.contains("mempool.space")
        || lower.contains("mempool.emzy.de")
        || lower.contains("blockstream.com")
}

/// Suggested local / privacy-preserving Esplora endpoints.
pub fn local_esplora_presets() -> &'static [(&'static str, &'static str)] {
    &[
        ("Local electrs / Esplora", "http://127.0.0.1:3002"),
        ("Local Esplora (HTTP)", "http://127.0.0.1:50001"),
        ("Tor local proxy", "http://127.0.0.1:9050"),
    ]
}
