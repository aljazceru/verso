use dioxus::prelude::*;
use serde_json::to_string as json_stringify;

#[component]
pub fn CopyButton(value: String, label: Option<String>) -> Element {
    let mut copied = use_signal(|| false);
    let caption = if copied() {
        "Copied".to_string()
    } else {
        label.unwrap_or_else(|| "Copy".to_string())
    };
    let class = if copied() {
        "copy-btn copied"
    } else {
        "copy-btn"
    };

    rsx! {
        button {
            class: "{class}",
            r#type: "button",
            onclick: move |_| {
                let js_value = json_stringify(&value).unwrap_or_else(|_| "\"\"".into());
                let copy_js = format!("navigator.clipboard.writeText({js_value});");
                let _ = dioxus::document::eval(&copy_js);
                copied.set(true);
            },
            "{caption}"
        }
    }
}
