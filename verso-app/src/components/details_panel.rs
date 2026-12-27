use dioxus::prelude::*;
use serde_json::to_string as json_stringify;
use serde_json::Value;

#[component]
pub fn DetailsPanel(details: Value, network: String) -> Element {
    rsx! {
        div {
            class: "details-panel",
            {render_value(&details, &network)}
        }
    }
}

fn render_value(v: &Value, network: &str) -> Element {
    match v {
        Value::Object(map) => {
            let rows: Vec<Element> = map
                .iter()
                .map(|(key, val)| {
                    let key = key.clone();
                    let val_elem = render_value(val, network);
                    rsx! {
                        tr {
                            td { class: "detail-key", "{key}" }
                            td { class: "detail-value", {val_elem} }
                        }
                    }
                })
                .collect();
            rsx! {
                table { class: "details-table",
                    {rows.into_iter()}
                }
            }
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                rsx! { span { class: "empty", "(none)" } }
            } else if arr.iter().all(|v| v.is_string()) {
                let items: Vec<Element> = arr
                    .iter()
                    .map(|item| {
                        let s = item.as_str().unwrap_or_default().to_string();
                        rsx! { li { "{s}" } }
                    })
                    .collect();
                rsx! {
                    ul { class: "detail-list",
                        {items.into_iter()}
                    }
                }
            } else {
                let divs: Vec<Element> = arr
                    .iter()
                    .map(|item| {
                        let inner = render_value(item, network);
                        rsx! { div { class: "array-item", {inner} } }
                    })
                    .collect();
                rsx! {
                    div { class: "detail-array",
                        {divs.into_iter()}
                    }
                }
            }
        }
        Value::String(s) => {
            if let Some((kind, url)) = classify_chain_value(s.as_str(), network) {
                let full = s.clone();
                let display = shorten_ascii_or_chars(s);
                let js_value = json_stringify(&full).unwrap_or_else(|_| "\"\"".to_string());
                let copy_js = format!("navigator.clipboard.writeText({js_value});");
                rsx! {
                    span { class: "chain-value-row",
                        a {
                            class: "chain-link",
                            href: "{url}",
                            target: "_blank",
                            rel: "noopener noreferrer",
                            title: format!("Open {kind} on block explorer"),
                            "{display}"
                        }
                        button {
                            class: "copy-btn",
                            onclick: move |_| {
                                let _ = dioxus::document::eval(&copy_js);
                            },
                            "Copy"
                        }
                    }
                }
            } else {
                let s = s.clone();
                rsx! { span { "{s}" } }
            }
        }
        Value::Number(n) => {
            let n = n.to_string();
            rsx! { span { "{n}" } }
        }
        Value::Bool(b) => {
            let b = b.to_string();
            rsx! { span { "{b}" } }
        }
        Value::Null => rsx! { span { class: "null", "null" } },
    }
}

fn explorer_base(network: &str, value: &str) -> Option<&'static str> {
    match network {
        "mainnet" | "bitcoin" => Some("https://mempool.space"),
        "testnet" | "testnet3" => Some("https://mempool.space/testnet"),
        "testnet4" => Some("https://mempool.space/testnet4"),
        "signet" => Some("https://mempool.space/signet"),
        "regtest" => None,
        _ => {
            if value.starts_with("bcrt1") || value.starts_with("tb1") {
                None
            } else {
                Some("https://mempool.space")
            }
        }
    }
}

fn classify_chain_value(value: &str, network: &str) -> Option<(&'static str, String)> {
    if network == "regtest" {
        return None;
    }
    let base = explorer_base(network, value)?;
    if is_txid(value) {
        Some(("transaction", format!("{base}/tx/{value}")))
    } else if is_address(value) {
        // Never send testnet/signet/regtest addresses to the mainnet explorer.
        if (value.starts_with("tb1")
            || value.starts_with("bcrt1")
            || value.starts_with('m')
            || value.starts_with('n')
            || value.starts_with('2'))
            && (network == "mainnet" || network == "bitcoin")
        {
            return None;
        }
        if (value.starts_with("bc1") || value.starts_with('1') || value.starts_with('3'))
            && network != "mainnet"
            && network != "bitcoin"
        {
            return None;
        }
        Some(("address", format!("{base}/address/{value}")))
    } else {
        None
    }
}

fn shorten_ascii_or_chars(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() > 36 {
        let start: String = chars.iter().take(12).collect();
        let end: String = chars
            .iter()
            .rev()
            .take(10)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{start}…{end}")
    } else {
        s.to_string()
    }
}

fn is_txid(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_address(value: &str) -> bool {
    is_base58_address(value) || is_bech32_address(value)
}

fn is_base58_address(value: &str) -> bool {
    let len = value.len();
    if !(26..=50).contains(&len) {
        return false;
    }
    let mut chars = value.chars();
    match chars.next() {
        Some('1' | '3' | '2' | 'm' | 'n' | 'M' | 'N') => {}
        _ => return false,
    }
    const ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    value.chars().all(|c| ALPHABET.contains(c))
}

fn is_bech32_address(value: &str) -> bool {
    let value = value.to_lowercase();
    let len = value.len();
    let has_hrp =
        value.starts_with("bc1") || value.starts_with("tb1") || value.starts_with("bcrt1");
    if !has_hrp || !(14..=90).contains(&len) {
        return false;
    }
    const CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    value.chars().skip(3).all(|c| CHARSET.contains(c))
}
