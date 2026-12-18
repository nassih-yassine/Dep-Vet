//! ASCII-only human output for terminals, locales, and agents that cannot
//! render Unicode box-drawing or status glyphs. Machine formats are untouched.

/// Replace the handful of symbols dep-vet prints with ASCII equivalents.
/// Unknown non-ASCII text (package descriptions, names) is left alone.
pub fn fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '—' | '–' | '─' | '·' => out.push('-'),
            '…' => out.push_str("..."),
            '→' => out.push_str("->"),
            '█' => out.push('#'),
            '░' => out.push('.'),
            '│' | '├' => out.push('|'),
            '└' => out.push('\\'),
            other => out.push(other),
        }
    }
    out
}

/// Whether the environment asks for ASCII output. `DEPVET_ASCII=0`/`false`
/// explicitly opts out; otherwise a non-UTF-8 locale or `TERM=dumb` falls back.
pub fn requested_by_env() -> bool {
    if let Some(value) = crate::settings::get().var_os("DEPVET_ASCII") {
        let Some(text) = value.to_str() else {
            return true;
        };
        return !matches!(
            text.to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no"
        );
    }
    if std::env::var_os("TERM").is_some_and(|term| term == "dumb") {
        return true;
    }
    locale_is_ascii(
        std::env::var_os("LC_ALL")
            .filter(|value| !value.is_empty())
            .or_else(|| std::env::var_os("LC_CTYPE").filter(|value| !value.is_empty()))
            .or_else(|| std::env::var_os("LANG").filter(|value| !value.is_empty()))
            .as_deref(),
    )
}

fn locale_is_ascii(locale: Option<&std::ffi::OsStr>) -> bool {
    let Some(locale) = locale else {
        return false;
    };
    let locale = locale.to_string_lossy().to_ascii_lowercase();
    !(locale.contains("utf-8") || locale.contains("utf8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_human_symbols() {
        assert_eq!(fold("HIGH (exit 2) · npm"), "HIGH (exit 2) - npm");
        assert_eq!(fold("a…b — c → d"), "a...b - c -> d");
        assert_eq!(fold("├── b\n└── c"), "|-- b\n\\-- c");
        assert_eq!(fold("[██░░]"), "[##..]");
    }

    #[test]
    fn leaves_unknown_unicode_and_ascii_untouched() {
        assert_eq!(fold("plain ASCII"), "plain ASCII");
        assert_eq!(fold("café"), "café");
    }

    #[test]
    fn locale_detection_requires_utf8() {
        assert!(locale_is_ascii(Some(std::ffi::OsStr::new("C"))));
        assert!(locale_is_ascii(Some(std::ffi::OsStr::new("POSIX"))));
        assert!(!locale_is_ascii(Some(std::ffi::OsStr::new("en_US.UTF-8"))));
        assert!(!locale_is_ascii(Some(std::ffi::OsStr::new("C.utf8"))));
        assert!(!locale_is_ascii(None));
    }
}
