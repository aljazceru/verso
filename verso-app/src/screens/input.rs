use crate::state::Screen;
use dioxus::core::spawn_forever;
use dioxus::prelude::*;
use std::path::PathBuf;
use verso_core::config::{BackendConfig, BitcoindAuth, ScanConfig};
use verso_core::Scanner;

const MAX_LOG_LINES: usize = 250;

fn push_log_line(log: &mut Vec<String>, line: String) {
    if line.starts_with("[sync]") {
        if let Some(last) = log.last_mut() {
            if last.starts_with("[sync]") {
                *last = line;
                return;
            }
        }
    }
    log.push(line);
    if log.len() > MAX_LOG_LINES {
        let overflow = log.len() - MAX_LOG_LINES;
        log.drain(0..overflow);
    }
}

#[component]
pub fn InputView(
    screen: Signal<Screen>,
    descriptor: Signal<String>,
    report: Signal<Option<verso_core::report::Report>>,
    scan_error: Signal<Option<String>>,
    log: Signal<Vec<String>>,
    rpc_test_status: Signal<Option<String>>,
    scan_percent: Signal<f32>,
    scan_phase: Signal<String>,
    cancel_flag: Signal<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    scan_id: Signal<u64>,
    scan_network: Signal<String>,
) -> Element {
    let mut network = use_signal(|| "mainnet".to_string());
    let mut backend_mode = use_signal(|| "core".to_string());
    let mut esplora_url = use_signal(|| "http://127.0.0.1:3002".to_string());
    let mut allow_public_esplora = use_signal(|| false);
    let mut persist_cache = use_signal(|| true);
    let mut show_advanced = use_signal(|| false);
    let mut known_risky = use_signal(String::new);
    let mut known_exchange = use_signal(String::new);
    let mut derivation_limit = use_signal(|| "1000".to_string());
    let mut ancestry_depth = use_signal(|| "6".to_string());
    let mut bitcoind_url = use_signal(|| "http://127.0.0.1:8332".to_string());
    let mut bitcoind_cookie = use_signal(String::new);
    let mut bitcoind_user = use_signal(String::new);
    let mut bitcoind_pass = use_signal(String::new);
    let mut rpc_test_status = rpc_test_status;
    let mut scan_percent = scan_percent;
    let mut scan_phase = scan_phase;
    let mut cancel_flag = cancel_flag;
    let mut scan_id = scan_id;
    let mut scan_network = scan_network;

    let validation = validate_descriptor_input(&descriptor(), &network());
    let txid_error = txid_list_error(&known_risky()).or_else(|| txid_list_error(&known_exchange()));
    let can_submit = validation.ok && txid_error.is_none() && !descriptor().trim().is_empty();

    let on_submit = move |_| {
        let desc_val = descriptor();
        let descs: Vec<String> = desc_val
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        if descs.is_empty() {
            return;
        }

        let network_parsed = match parse_gui_network(network().as_str()) {
            Ok(n) => n,
            Err(msg) => {
                scan_error.set(Some(msg));
                screen.set(Screen::Error);
                return;
            }
        };
        scan_network.set(network().clone());

        if let Err(err) = Scanner::parse_descriptors(&descs, network_parsed) {
            scan_error.set(Some(err.to_string()));
            screen.set(Screen::Error);
            return;
        }

        let backend = if backend_mode() == "core" {
            let rpc_url = bitcoind_url().trim().to_string();
            if rpc_url.is_empty() {
                scan_error.set(Some("Bitcoind RPC URL cannot be empty.".into()));
                screen.set(Screen::Error);
                return;
            }
            let user = bitcoind_user().trim().to_string();
            let pass = bitcoind_pass().trim().to_string();
            let has_cookie = !bitcoind_cookie().trim().is_empty();
            if has_cookie && (!user.is_empty() || !pass.is_empty()) {
                scan_error.set(Some(
                    "Choose exactly one bitcoind auth method: cookie file OR username/password."
                        .into(),
                ));
                screen.set(Screen::Error);
                return;
            }
            if !(has_cookie || (!user.is_empty() && !pass.is_empty())) {
                scan_error.set(Some(
                    "Bitcoind auth requires either cookie file, or both username and password."
                        .into(),
                ));
                screen.set(Screen::Error);
                return;
            }
            let auth = if has_cookie {
                BitcoindAuth::Cookie(PathBuf::from(bitcoind_cookie().trim()))
            } else {
                BitcoindAuth::UserPass { user, pass }
            };
            BackendConfig::Bitcoind { url: rpc_url, auth }
        } else {
            let url = esplora_url().trim().to_string();
            if url.is_empty() {
                scan_error.set(Some("Esplora URL cannot be empty.".into()));
                screen.set(Screen::Error);
                return;
            }
            if (backend_mode() == "public" || verso_core::config::is_public_esplora_url(&url))
                && !allow_public_esplora()
            {
                scan_error.set(Some(
                    "Public Esplora servers see every address in this wallet. Enable the opt-in checkbox, or use Bitcoin Core / a local Esplora URL.".into(),
                ));
                screen.set(Screen::Error);
                return;
            }
            BackendConfig::Esplora { url }
        };

        let known_risky_txids = match parse_txid_csv(&known_risky()) {
            Ok(v) => v,
            Err(msg) => {
                scan_error.set(Some(msg));
                screen.set(Screen::Error);
                return;
            }
        };
        let known_exchange_txids = match parse_txid_csv(&known_exchange()) {
            Ok(v) => v,
            Err(msg) => {
                scan_error.set(Some(msg));
                screen.set(Screen::Error);
                return;
            }
        };

        let persist = persist_cache();
        let next_id = scan_id().saturating_add(1);
        scan_id.set(next_id);
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        cancel_flag.set(cancel.clone());
        scan_percent.set(0.0);
        scan_phase.set("init".into());
        let public_ok = backend_mode() == "public" || allow_public_esplora();

        let config = ScanConfig {
            descriptors: descs.clone(),
            network: network_parsed,
            backend,
            known_risky_txids,
            known_exchange_txids,
            derivation_limit: derivation_limit().parse().unwrap_or(1000),
            ancestry_depth: ancestry_depth().parse().unwrap_or(6),
            data_dir: persist.then(verso_core::default_data_dir),
            ephemeral: !persist,
            progress_tx: None,
            allow_public_esplora: public_ok,
            cancel: Some(cancel),
            ..ScanConfig::defaults()
        };

        let (progress_tx, mut progress_rx) =
            tokio::sync::mpsc::unbounded_channel::<verso_core::config::ScanProgress>();
        let mut config = config;
        config.progress_tx = Some(progress_tx);

        log.write().clear();
        report.set(None);
        scan_error.set(None);
        screen.set(Screen::Loading);
        {
            let mut lines = log.write();
            push_log_line(
                &mut lines,
                format!(
                    "[init] starting scan: network={:?}, descriptors={}",
                    network_parsed,
                    descs.len()
                ),
            );
        }

        let mut screen_s = screen;
        let mut report_s = report;
        let mut error_s = scan_error;
        let mut log_s = log;

        spawn_forever(async move {
            let scan_task = tokio::task::spawn_blocking(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|err| {
                        verso_core::VersoError::InvalidConfig(format!(
                            "failed to create scan runtime: {err}"
                        ))
                    })?;
                runtime.block_on(verso_core::scan(config))
            });

            let mut scan_percent_s = scan_percent;
            let mut scan_phase_s = scan_phase;
            while let Some(p) = progress_rx.recv().await {
                if let Some(pct) = p.percent {
                    scan_percent_s.set(pct);
                }
                scan_phase_s.set(p.phase.clone());
                let mut lines = log_s.write();
                push_log_line(&mut lines, format!("[{}] {}", p.phase, p.message));
            }

            if scan_id() != next_id {
                return;
            }
            match scan_task.await {
                Ok(Ok(r)) => {
                    if scan_id() != next_id {
                        return;
                    }
                    report_s.set(Some(r));
                    screen_s.set(Screen::Report);
                }
                Ok(Err(e)) => {
                    if scan_id() != next_id || e.to_string().contains("scan cancelled") {
                        return;
                    }
                    error_s.set(Some(e.to_string()));
                    screen_s.set(Screen::Error);
                }
                Err(join_err) => {
                    if scan_id() != next_id {
                        return;
                    }
                    error_s.set(Some(format!("Scan task failed: {join_err}")));
                    screen_s.set(Screen::Error);
                }
            }
        });
    };

    let on_test_rpc = move |_| {
        if backend_mode() != "core" {
            return;
        }
        let rpc_url = bitcoind_url().trim().to_string();
        let user = bitcoind_user().trim().to_string();
        let pass = bitcoind_pass().trim().to_string();
        let has_cookie = !bitcoind_cookie().trim().is_empty();
        if rpc_url.is_empty() {
            rpc_test_status.set(Some("Bitcoind RPC URL cannot be empty.".into()));
            return;
        }
        if !(has_cookie || (!user.is_empty() && !pass.is_empty())) {
            rpc_test_status.set(Some(
                "Bitcoind test requires either cookie file, or both username and password.".into(),
            ));
            return;
        }
        let auth = if has_cookie {
            BitcoindAuth::Cookie(PathBuf::from(bitcoind_cookie().trim()))
        } else {
            BitcoindAuth::UserPass { user, pass }
        };
        rpc_test_status.set(Some("Testing Bitcoin RPC connection...".into()));
        spawn(async move {
            let test_result = tokio::task::spawn_blocking(move || {
                verso_core::backend::test_bitcoind_connection(&rpc_url, &auth)
            })
            .await;
            match test_result {
                Ok(Ok(msg)) => rpc_test_status.set(Some(msg)),
                Ok(Err(err)) => rpc_test_status.set(Some(err.to_string())),
                Err(_) => rpc_test_status.set(Some("RPC test failed".into())),
            }
        });
    };

    rsx! {
        div { class: "input-view",
            p { class: "kicker", "Wallet scan" }
            h1 { class: "page-title", "Inspect privacy and quantum exposure" }
            p { class: "page-lead",
                "Paste public descriptors only. Verso never asks for private keys, and local backends keep address history on your machine."
            }

            div { class: "panel",
                div { class: "form-field",
                    label { class: "form-label", r#for: "descriptor", "Descriptors" }
                    textarea {
                        id: "descriptor",
                        class: "descriptor-input",
                        rows: 4,
                        value: descriptor(),
                        oninput: move |e| descriptor.set(e.value()),
                        placeholder: "wpkh([fingerprint/84'/0'/0']xpub.../0/*)\ntr([fingerprint/86'/0'/0']xpub.../<0;1>/*)"
                    }
                    if !validation.message.is_empty() {
                        p { class: "{validation.class}", "{validation.message}" }
                    } else {
                        p { class: "form-hint",
                            "One descriptor per line. Multipath <0;1>/* and extra script-type pairs are supported."
                        }
                    }
                }

                div { class: "form-field",
                    label { class: "form-label", "Network" }
                    select {
                        class: "form-select",
                        value: network(),
                        onchange: move |e| network.set(e.value()),
                        option { value: "mainnet", "Mainnet" }
                        option { value: "testnet", "Testnet" }
                        option { value: "testnet4", "Testnet4" }
                        option { value: "signet", "Signet" }
                        option { value: "regtest", "Regtest" }
                    }
                }

                p { class: "form-label", "Backend" }
                div { class: "mode-grid",
                    button {
                        class: if backend_mode() == "core" { "mode-card active" } else { "mode-card" },
                        r#type: "button",
                        onclick: move |_| backend_mode.set("core".into()),
                        strong { "Bitcoin Core RPC" }
                        span { "Local node. Best privacy." }
                    }
                    button {
                        class: if backend_mode() == "local" { "mode-card active" } else { "mode-card" },
                        r#type: "button",
                        onclick: move |_| {
                            backend_mode.set("local".into());
                            if verso_core::config::is_public_esplora_url(&esplora_url()) {
                                esplora_url.set("http://127.0.0.1:3002".into());
                            }
                        },
                        strong { "Local / Tor Esplora" }
                        span { "electrs, custom, or Tor proxy URL." }
                    }
                    button {
                        class: if backend_mode() == "public" { "mode-card active" } else { "mode-card" },
                        r#type: "button",
                        onclick: move |_| {
                            backend_mode.set("public".into());
                            esplora_url.set("https://mempool.space/api".into());
                        },
                        strong { "Public Esplora" }
                        span { class: "privacy-badge", "Privacy warning" }
                    }
                }

                if backend_mode() == "core" {
                    div { class: "form-field",
                        label { class: "form-label", "RPC URL" }
                        input { class: "form-input", value: bitcoind_url(), oninput: move |e| bitcoind_url.set(e.value()) }
                    }
                    div { class: "form-row",
                        div { class: "form-field",
                            label { class: "form-label", "Cookie file" }
                            input { class: "form-input", placeholder: "~/.bitcoin/.cookie", value: bitcoind_cookie(), oninput: move |e| bitcoind_cookie.set(e.value()) }
                        }
                        div { class: "form-field",
                            label { class: "form-label", "RPC username" }
                            input { class: "form-input", value: bitcoind_user(), oninput: move |e| bitcoind_user.set(e.value()) }
                        }
                    }
                    div { class: "form-field",
                        label { class: "form-label", "RPC password" }
                        input { class: "form-input", r#type: "password", value: bitcoind_pass(), oninput: move |e| bitcoind_pass.set(e.value()) }
                    }
                    button { class: "btn-secondary", r#type: "button", onclick: on_test_rpc, "Test RPC connection" }
                    if let Some(status) = rpc_test_status() {
                        p { class: "form-hint", "{status}" }
                    }
                } else {
                    div { class: "form-field",
                        label { class: "form-label", "Esplora URL" }
                        input { class: "form-input", value: esplora_url(), oninput: move |e| esplora_url.set(e.value()) }
                    }
                    if backend_mode() == "public" || verso_core::config::is_public_esplora_url(&esplora_url()) {
                        p { class: "inline-warn",
                            "This public server will learn every address in the wallet. Prefer Bitcoin Core or a local/Tor Esplora instance."
                        }
                        label { class: "opt-in",
                            input {
                                r#type: "checkbox",
                                checked: allow_public_esplora(),
                                onchange: move |e| allow_public_esplora.set(e.checked()),
                            }
                            "I understand and opt in to querying a public Esplora server"
                        }
                    }
                }

                button {
                    class: "advanced-toggle",
                    r#type: "button",
                    onclick: move |_| show_advanced.set(!show_advanced()),
                    if show_advanced() { "Hide advanced options" } else { "Show advanced options" }
                }

                if show_advanced() {
                    div { class: "form-field",
                        label { class: "form-label", "Known risky txids" }
                        input { class: "form-input", placeholder: "comma-separated txids", value: known_risky(), oninput: move |e| known_risky.set(e.value()) }
                    }
                    div { class: "form-field",
                        label { class: "form-label", "Known exchange txids" }
                        input { class: "form-input", placeholder: "comma-separated txids", value: known_exchange(), oninput: move |e| known_exchange.set(e.value()) }
                    }
                    if let Some(err) = txid_error.clone() {
                        p { class: "inline-error", "{err}" }
                    }
                    div { class: "form-row",
                        div { class: "form-field",
                            label { class: "form-label", "Derivation limit" }
                            input { class: "form-input", value: derivation_limit(), oninput: move |e| derivation_limit.set(e.value()) }
                        }
                        div { class: "form-field",
                            label { class: "form-label", "Ancestry depth" }
                            input { class: "form-input", value: ancestry_depth(), oninput: move |e| ancestry_depth.set(e.value()) }
                        }
                    }
                    div { class: "cache-row",
                        label { class: "form-label",
                            input {
                                r#type: "checkbox",
                                checked: persist_cache(),
                                onchange: move |e| persist_cache.set(e.checked()),
                            }
                            " Persist SQLite wallet cache between scans"
                        }
                        button {
                            class: "btn-secondary",
                            r#type: "button",
                            onclick: move |_| {
                                match verso_core::clear_cache(&verso_core::default_data_dir()) {
                                    Ok(n) => rpc_test_status.set(Some(format!("Cleared {n} cache file(s)"))),
                                    Err(e) => rpc_test_status.set(Some(format!("Cache clear failed: {e}"))),
                                }
                            },
                            "Clear cache"
                        }
                    }
                }

                if let Some(status) = rpc_test_status() {
                    p { class: "form-hint", "{status}" }
                }

                button {
                    class: "btn-analyze",
                    r#type: "button",
                    onclick: on_submit,
                    disabled: !can_submit,
                    "Analyze wallet"
                }
            }
        }
    }
}

struct DescriptorFeedback {
    ok: bool,
    class: &'static str,
    message: String,
}

fn validate_descriptor_input(raw: &str, network: &str) -> DescriptorFeedback {
    let lines: Vec<String> = raw
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return DescriptorFeedback {
            ok: false,
            class: "form-hint",
            message: String::new(),
        };
    }

    let joined = lines.join("\n").to_ascii_lowercase();
    if ["xprv", "tprv", "yprv", "zprv", "uprv", "vprv"]
        .iter()
        .any(|p| joined.contains(p))
    {
        return DescriptorFeedback {
            ok: false,
            class: "inline-error",
            message: "Private keys are rejected. Paste a public descriptor or xpub/zpub only."
                .into(),
        };
    }

    let network_parsed = match parse_gui_network(network) {
        Ok(n) => n,
        Err(msg) => {
            return DescriptorFeedback {
                ok: false,
                class: "inline-error",
                message: msg,
            }
        }
    };

    match Scanner::parse_descriptors(&lines, network_parsed) {
        Ok(parsed) => {
            let kinds: Vec<String> = parsed
                .pairs
                .iter()
                .map(|(ext, _)| detect_script_type(ext))
                .collect();
            let warn = if parsed.warnings.is_empty() {
                String::new()
            } else {
                format!(" {}", parsed.warnings.join(" "))
            };
            DescriptorFeedback {
                ok: true,
                class: if parsed.warnings.is_empty() {
                    "inline-ok"
                } else {
                    "inline-warn"
                },
                message: format!(
                    "Looks valid · {} keychain pair(s) · {}.{warn}",
                    parsed.pairs.len(),
                    kinds.join(", ")
                ),
            }
        }
        Err(err) => DescriptorFeedback {
            ok: false,
            class: "inline-error",
            message: err.to_string(),
        },
    }
}

fn detect_script_type(desc: &str) -> String {
    let d = desc.trim();
    if d.starts_with("tr(") {
        "Taproot".into()
    } else if d.starts_with("wpkh(") {
        "P2WPKH".into()
    } else if d.starts_with("sh(wpkh(") {
        "P2SH-P2WPKH".into()
    } else if d.starts_with("pkh(") {
        "P2PKH".into()
    } else if d.starts_with("wsh(") {
        "P2WSH".into()
    } else {
        "descriptor".into()
    }
}

fn txid_list_error(raw: &str) -> Option<String> {
    parse_txid_csv(raw).err()
}

fn parse_txid_csv(raw: &str) -> Result<Option<std::collections::HashSet<bitcoin::Txid>>, String> {
    let mut set = std::collections::HashSet::new();
    for part in raw.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        match t.parse::<bitcoin::Txid>() {
            Ok(txid) => {
                set.insert(txid);
            }
            Err(_) => {
                return Err(format!("Malformed txid '{t}'. Use 64 hex characters."));
            }
        }
    }
    if set.is_empty() {
        Ok(None)
    } else {
        Ok(Some(set))
    }
}

fn parse_gui_network(name: &str) -> Result<bitcoin::Network, String> {
    match name {
        "mainnet" | "bitcoin" => Ok(bitcoin::Network::Bitcoin),
        "testnet" | "testnet3" => Ok(bitcoin::Network::Testnet),
        "signet" => Ok(bitcoin::Network::Signet),
        "regtest" => Ok(bitcoin::Network::Regtest),
        "testnet4" => Ok(bitcoin::Network::Testnet4),
        other => Err(format!(
            "Unknown network: {other}. Use mainnet, testnet, testnet4, signet, or regtest."
        )),
    }
}
