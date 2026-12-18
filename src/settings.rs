//! Process configuration parsed once from the environment and CLI flags.
//!
//! Modules read this value instead of scattering `std::env::var` calls. Main
//! installs the CLI-adjusted value before dispatch; library callers and unit
//! tests lazily read the process environment on first use.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::sync::OnceLock;

use crate::cli::Cli;

static SETTINGS: OnceLock<Settings> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct Settings {
    values: HashMap<OsString, OsString>,
    pub offline: bool,
    pub ascii: bool,
    pub allow_insecure_bases: bool,
}

impl Settings {
    pub fn from_env() -> Self {
        let values: HashMap<OsString, OsString> = std::env::vars_os().collect();
        let value = |key: &str| -> Option<String> {
            values
                .get(OsStr::new(key))
                .and_then(|value| value.to_str())
                .map(str::to_string)
        };
        let flag = |key: &str| value(key).is_some_and(|text| text == "1");
        let offline = match values.get(OsStr::new("DEPVET_OFFLINE")) {
            Some(raw) => !raw.to_str().is_some_and(|text| {
                matches!(
                    text.to_ascii_lowercase().as_str(),
                    "" | "0" | "false" | "no"
                )
            }),
            None => false,
        };
        let ascii = flag("DEPVET_ASCII");
        let allow_insecure_bases = flag("DEPVET_ALLOW_INSECURE_BASES");
        Self {
            values,
            offline,
            ascii,
            allow_insecure_bases,
        }
    }

    /// Apply global CLI flags without mutating the process environment.
    pub fn apply_cli(&mut self, cli: &Cli) {
        if cli.offline {
            self.offline = true;
            self.values.insert("DEPVET_OFFLINE".into(), "1".into());
        }
        if cli.ascii {
            self.ascii = true;
            self.values.insert("DEPVET_ASCII".into(), "1".into());
        }
        if cli.dev_registry {
            self.allow_insecure_bases = true;
            self.values
                .insert("DEPVET_ALLOW_INSECURE_BASES".into(), "1".into());
        }
    }

    pub fn var(&self, key: &str) -> Option<String> {
        self.values
            .get(OsStr::new(key))
            .and_then(|value| value.to_str())
            .map(str::to_string)
    }

    pub fn var_os(&self, key: &str) -> Option<OsString> {
        self.values.get(OsStr::new(key)).cloned()
    }

    pub fn has(&self, key: &str) -> bool {
        self.values.contains_key(OsStr::new(key))
    }

    pub fn string_map(&self) -> HashMap<String, String> {
        self.values
            .iter()
            .filter_map(|(key, value)| {
                Some((key.to_str()?.to_string(), value.to_str()?.to_string()))
            })
            .collect()
    }

    pub fn vars(&self) -> impl Iterator<Item = (String, String)> + '_ {
        self.string_map().into_iter()
    }
}

pub fn install(settings: Settings) {
    let _ = SETTINGS.set(settings);
}

pub fn get() -> &'static Settings {
    SETTINGS.get_or_init(Settings::from_env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_reads_flags_and_values() {
        let mut settings = Settings {
            values: HashMap::new(),
            offline: false,
            ascii: false,
            allow_insecure_bases: false,
        };
        settings
            .values
            .insert("DEPVET_EXAMPLE".into(), "value".into());
        assert_eq!(settings.var("DEPVET_EXAMPLE").as_deref(), Some("value"));
        assert!(settings.var_os("DEPVET_EXAMPLE").is_some());
        assert!(settings.has("DEPVET_EXAMPLE"));
        settings
            .values
            .insert("DEPVET_OFFLINE".into(), "false".into());
        let parsed = Settings::from_env();
        assert_eq!(parsed.var("DEPVET_NOT_SET_ANYWHERE"), None);
    }
}
