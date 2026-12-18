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

fn get_key<'a>(values: &'a HashMap<OsString, OsString>, key: &str) -> Option<&'a OsString> {
    #[cfg(windows)]
    {
        values
            .iter()
            .find(|(name, _)| name.to_string_lossy().eq_ignore_ascii_case(key))
            .map(|(_, value)| value)
    }
    #[cfg(not(windows))]
    {
        values.get(OsStr::new(key))
    }
}

fn set_key(values: &mut HashMap<OsString, OsString>, key: &str, value: OsString) {
    #[cfg(windows)]
    {
        values.retain(|name, _| !name.to_string_lossy().eq_ignore_ascii_case(key));
    }
    values.insert(OsString::from(key), value);
}

impl Settings {
    pub fn from_env() -> Self {
        let values: HashMap<OsString, OsString> = std::env::vars_os().collect();
        let value = |key: &str| -> Option<String> {
            get_key(&values, key)
                .and_then(|value| value.to_str())
                .map(str::to_string)
        };
        let flag = |key: &str| value(key).is_some_and(|text| text == "1");
        let offline = match get_key(&values, "DEPVET_OFFLINE") {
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
            set_key(&mut self.values, "DEPVET_OFFLINE", "1".into());
        }
        if cli.ascii {
            self.ascii = true;
            set_key(&mut self.values, "DEPVET_ASCII", "1".into());
        }
        if cli.dev_registry {
            self.allow_insecure_bases = true;
            set_key(&mut self.values, "DEPVET_ALLOW_INSECURE_BASES", "1".into());
        }
    }

    pub fn var(&self, key: &str) -> Option<String> {
        get_key(&self.values, key)
            .and_then(|value| value.to_str())
            .map(str::to_string)
    }

    pub fn var_os(&self, key: &str) -> Option<OsString> {
        get_key(&self.values, key).cloned()
    }

    pub fn has(&self, key: &str) -> bool {
        get_key(&self.values, key).is_some()
    }

    pub fn string_map(&self) -> HashMap<String, String> {
        self.values
            .iter()
            .filter_map(|(key, value)| {
                let key = key.to_str()?;
                #[cfg(windows)]
                let key = key.to_ascii_uppercase();
                #[cfg(not(windows))]
                let key = key.to_string();
                Some((key, value.to_str()?.to_string()))
            })
            .collect()
    }

    pub fn vars(&self) -> impl Iterator<Item = (String, String)> + '_ {
        self.string_map().into_iter()
    }
}

/// Install the process settings once. Returns false when an earlier
/// environment-derived or installed value already fixed the process policy.
pub fn install(settings: Settings) -> bool {
    SETTINGS.set(settings).is_ok()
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
    #[cfg(windows)]
    #[test]
    fn windows_environment_lookups_ignore_case() {
        let mut values = HashMap::new();
        values.insert("DepVet_Offline".into(), "1".into());
        let settings = Settings {
            values,
            offline: false,
            ascii: false,
            allow_insecure_bases: false,
        };
        assert!(settings.has("DEPVET_OFFLINE"));
        assert_eq!(settings.var("depvet_offline").as_deref(), Some("1"));
        let map = settings.string_map();
        assert!(map.contains_key("DEPVET_OFFLINE"), "{map:?}");
    }
}
