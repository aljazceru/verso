# verso

Bitcoin wallet privacy and quantum-exposure analyzer.

Given one or more public wallet descriptors (or bare `xpub`/`ypub`/`zpub` keys), `verso` syncs transaction history against Bitcoin Core RPC or Esplora and runs 13 heuristic detectors to uncover on-chain privacy leaks and currently funded outputs whose public keys are already exposed on-chain (quantum-vulnerable).

Available as a Rust library (`verso-core`), CLI (`verso-cli`), and desktop GUI (`verso-app`). Private keys (`xprv`/`tprv`/WIF) are always rejected—`verso` is strictly watch-only.

## Crates

| Crate | Description |
|-------|-------------|
| `verso-core` | Library — watch-only scan engine, 13 detectors, and serializable report types. |
| `verso-cli` | Command-line interface with JSON (default), terminal `--format text`, self-contained air-gapped `--format html`, `--output <path>`, and `--batch <file>` portfolio scanning. |
| `verso-app` | Desktop GUI built with Dioxus (dark/light theme, interactive filters, JSON export). |

## Detectors

| # | Detector | What it catches |
|---|----------|-----------------|
| 1 | **Address reuse** | Addresses receiving multiple payments or reused after spending. |
| 2 | **CIOH** | Multi-input transactions linking distinct wallet addresses under common-input-ownership. |
| 3 | **Dust outputs** | Unspent dust UTXOs (potential dust-tracking attacks). |
| 4 | **Dust spending** | Transactions that co-spend dust outputs with larger UTXOs. |
| 5 | **Change detection** | Heuristics (script-type mismatch, round amounts) that expose change outputs. |
| 6 | **Consolidation** | High-fan-in UTXO consolidations that merge wallet history. |
| 7 | **Script type mixing** | Mixing legacy, wrapped SegWit, native SegWit, and Taproot in the same spend. |
| 8 | **Cluster merge** | Spends that merge previously independent UTXO clusters. |
| 9 | **UTXO age** | Large age spreads or dormant-coin spends that narrow heuristic anonymity sets. |
| 10 | **Exchange origin** | Funding paths traceable to user-supplied exchange txids. |
| 11 | **Taint analysis** | Multi-hop ancestry links to user-supplied risky txids. |
| 12 | **Behavioral patterns** | Recurring timing, fee, or structural wallet fingerprints. |
| 13 | **Exposed public keys (quantum)** | Funded outputs whose public keys are already visible on-chain: **P2TR** (tweaked x-only key in `scriptPubKey`), **P2PK**, **bare multisig**, and **reused hashed-pubkey outputs** (P2PKH / P2WPKH / P2SH / P2WSH) that still hold funds after a prior spend. |

## Usage

```sh
verso <DESCRIPTOR> [DESCRIPTOR...] [OPTIONS]
verso --batch wallets.txt [OPTIONS]
```

Supported descriptor inputs:
- Single multipath descriptor: `"wpkh(xpub.../<0;1>/*)"` (with or without BIP-380 `#checksum`)
- Single receive descriptor with `/0/*` (internal `/1/*` is auto-derived, even when a `#checksum` is present)
- Explicit external + internal descriptor pairs across multiple script types (`wpkh`, `tr`, `sh(wpkh)`, `pkh`)
- Bare `zpub` / `ypub` / `xpub` (SLIP-132 auto-wrapped; bare `xpub` emits an ambiguity warning)

### Privacy-first backends

Prefer **Bitcoin Core RPC** or a **local Esplora / electrs** instance. Public Esplora servers (`blockstream.info`, `mempool.space`, etc.) learn every address in your wallet; `verso` refuses to query them unless you explicitly pass `--allow-public-esplora`.

```sh
# Local Bitcoin Core RPC (recommended)
verso "wpkh(xpub.../0/*)" "wpkh(xpub.../1/*)" \
  --network mainnet \
  --backend bitcoind \
  --bitcoind-cookie ~/.bitcoin/.cookie \
  --format text

# Local Esplora / electrs with multipath Taproot descriptor (pretty JSON)
verso "tr(xpub.../<0;1>/*)" \
  --network mainnet \
  --backend esplora \
  --esplora-url http://127.0.0.1:3002 \
  --pretty
```

### Air-gapped HTML Quantum-Exposure Audit Report

Generate a single-file, zero-CDN, dark-mode executive HTML report that works completely offline (enforced via `Content-Security-Policy: default-src 'none'`), complete with summary risk cards, inline SVG donut and horizontal bar charts by script & exposure category, a sortable/filterable exposed-address table, and a prioritized post-quantum migration checklist:

```sh
# Export an air-gapped HTML report to disk
verso "tr(xpub.../<0;1>/*)" \
  --network mainnet \
  --backend bitcoind \
  --bitcoind-cookie ~/.bitcoin/.cookie \
  --format html \
  --output quantum-audit.html
```

### Batch Portfolio Scanning (`--batch`)

Audit multiple wallets and accounts in one pass from a plain-text file (blank lines and `#` comments are ignored, BIP-380 `#checksum` suffixes are preserved, and duplicate entries are deduplicated automatically):

```txt
# wallets.txt — multi-account portfolio audit
wpkh(xpubA.../<0;1>/*)#checksum  # Native SegWit cold storage
tr(xpubB.../<0;1>/*)             # Taproot vault
zpubC...                         # SLIP-132 hardware wallet
```

```sh
# Scan the full portfolio and export an offline HTML audit report
verso --batch wallets.txt \
  --network mainnet \
  --backend bitcoind \
  --bitcoind-cookie ~/.bitcoin/.cookie \
  --format html \
  --output portfolio-quantum-audit.html
```

`--batch` works with all output formats (`--format json`, `--format text`, and `--format html`) and can also be combined with positional descriptors on the command line.

Scans are ephemeral (in-memory) by default unless `--data-dir <PATH>` is provided.

## Build & Test

```sh
# Build release binaries
cargo build --release

# Run unit tests
cargo test --workspace --lib --bins

# Run full regtest integration suite (requires bitcoind on PATH)
cargo build -p verso-cli
cargo test -p verso-tests --tests
```

## License

MIT. See [LICENSE](LICENSE).

## Screenshots
<img width="1121" height="945" alt="image" src="https://github.com/user-attachments/assets/686cfba2-9120-40b9-aa87-0cefdf3e2d4e" />
<img width="1121" height="945" alt="image" src="https://github.com/user-attachments/assets/8bdc85b2-dce1-41b2-9c16-6eb02caf43b1" />
<img width="1191" height="726" alt="image" src="https://github.com/user-attachments/assets/b3562b3e-7976-45ab-9fd6-d729357889e0" />

## Inspiration
This is basically a rewrite of [stealth](https://github.com/LORDBABUINO/stealth/) in a more unified way.
