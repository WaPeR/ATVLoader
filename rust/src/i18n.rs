use std::sync::OnceLock;

mod table {
    include!("i18n_es.rs");
}

/// Temporary strings used by the Rust port while a phase is still in progress.
/// They are kept separate from the Python translation table on purpose.
const ES_EXTRA: &[(&str, &str)] = &[
    ("WIP", "EN CURSO"),
    ("protocol", "protocolo"),
    ("Port pending — coming in a later phase", "Pendiente de portar — llegará en una fase posterior"),
    (
        "Native protocol stack: pending port (next phase)",
        "Pila de protocolo nativa: pendiente de portar (próxima fase)",
    ),
    ("zsign worker stopped", "el proceso de zsign se detuvo"),
];

fn detect_language() -> &'static str {
    if let Ok(value) = std::env::var("ATVLOADER_LANG") {
        let value = value.trim().to_ascii_lowercase();
        if !value.is_empty() {
            return if value.starts_with("es") { "es" } else { "en" };
        }
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetUserDefaultUILanguage() -> u16;
        }
        let langid = unsafe { GetUserDefaultUILanguage() };
        if (langid & 0x3FF) == 0x0A {
            return "es";
        }
        return "en";
    }
    #[cfg(not(windows))]
    {
        let name = std::env::var("LC_ALL")
            .or_else(|_| std::env::var("LANG"))
            .unwrap_or_default()
            .to_lowercase();
        if name.starts_with("es") {
            "es"
        } else {
            "en"
        }
    }
}

pub fn lang() -> &'static str {
    static LANG: OnceLock<&'static str> = OnceLock::new();
    *LANG.get_or_init(detect_language)
}

pub fn tr(key: &str) -> String {
    if lang() == "es" {
        if let Some((_, value)) = table::ES.iter().find(|(k, _)| *k == key) {
            return (*value).to_string();
        }
        if let Some((_, value)) = ES_EXTRA.iter().find(|(k, _)| *k == key) {
            return (*value).to_string();
        }
    }
    key.to_string()
}

/// Replace `{name}` / `{name:.1}` style placeholders in a translated template.
pub fn trf(key: &str, args: &[(&str, String)]) -> String {
    let template = tr(key);
    let mut out = String::with_capacity(template.len() + 32);
    let mut rest = template.as_str();
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let Some(j_rel) = rest[i + 1..].find('}') else {
            out.push_str(&rest[i..]);
            return out;
        };
        let j = i + 1 + j_rel;
        let token = &rest[i + 1..j];
        let name = token.split([':', '!']).next().unwrap_or(token);
        if let Some((_, value)) = args.iter().find(|(k, _)| *k == name) {
            out.push_str(value);
        } else {
            out.push('{');
            out.push_str(token);
            out.push('}');
        }
        rest = &rest[j + 1..];
    }
    out.push_str(rest);
    out
}
