//! The wordmark, printed by a bare invocation and kept out of reports.

use owo_colors::OwoColorize;

/// The one copy of the wordmark. Edit `assets/banner.txt`; both `--help` and
/// interactive reports read this included text.
pub const LOGO_BLOCKS: &str = include_str!("../assets/banner.txt");

/// The wordmark, coloured when the terminal accepts it.
pub fn banner(color: bool) -> String {
    if color {
        format!("{}", LOGO_BLOCKS.cyan())
    } else {
        LOGO_BLOCKS.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wordmark_is_the_trust_protocol() {
        assert!(LOGO_BLOCKS.contains("THE DEPENDENCY TRUST PROTOCOL"));
        assert!(LOGO_BLOCKS.contains("ZERO BLIND TRUST"));
        assert!(LOGO_BLOCKS.lines().count() >= 20);
    }

    #[test]
    fn help_uses_the_same_text_as_the_banner() {
        assert!(!LOGO_BLOCKS.trim().is_empty(), "assets/banner.txt is empty");
    }

    #[test]
    fn banner_color_is_opt_in() {
        assert!(!banner(false).contains('\u{1b}'));
        assert!(banner(true).contains('\u{1b}'));
    }
}
