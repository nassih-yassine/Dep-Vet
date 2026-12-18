//! Version strings across ecosystems: the leading number (for major-jump
//! labels) and a comparator for versions `semver` cannot parse.

use std::cmp::Ordering;

/// First number in a version, ignoring a leading `v` and a PyPI epoch.
///
/// `v1.9.1` → 1, `1!2.0` → 2, `3.2.0.RELEASE` → 3, `abc` → None.
pub fn leading_number(version: &str) -> Option<u64> {
    let trimmed = version.trim();
    let without_v = trimmed.strip_prefix(['v', 'V']).unwrap_or(trimmed);
    let after_epoch = without_v
        .rsplit_once('!')
        .map(|(_, rest)| rest)
        .unwrap_or(without_v);
    let digits: String = after_epoch
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

/// A version reduced to its leading numeric segments and whatever trailing
/// marker follows (`-rc.1`, `rc1`, `.RELEASE`). Fed only to versions the
/// `semver` crate cannot parse, such as `1.2` or `v1.9.1`.
#[derive(Debug)]
struct VersionKey {
    epoch: u64,
    segments: Vec<u64>,
    prerelease: Option<String>,
    build: Option<String>,
}

pub fn compare_versions(left: &str, right: &str) -> Ordering {
    compare_keys(&version_key(left), &version_key(right))
}

fn version_key(version: &str) -> VersionKey {
    let trimmed = version.trim();
    let without_v = trimmed.strip_prefix(['v', 'V']).unwrap_or(trimmed);
    let (epoch, after_epoch) = match without_v.rsplit_once('!') {
        Some((epoch, rest)) => (epoch.parse().unwrap_or(0), rest),
        None => (0, without_v),
    };

    let mut segments = Vec::new();
    let mut rest = after_epoch;
    while let Some(length) = numeric_prefix_len(rest) {
        segments.push(rest[..length].parse().unwrap_or(0));
        rest = &rest[length..];
        let Some(tail) = rest.strip_prefix('.') else {
            break;
        };
        if !tail.starts_with(|character: char| character.is_ascii_digit()) {
            break;
        }
        rest = tail;
    }

    let (rest, build) = match rest.split_once('+') {
        Some((before, build)) => (before, Some(build.to_ascii_lowercase())),
        None => (rest, None),
    };
    let prerelease = if rest.is_empty() {
        None
    } else {
        Some(
            rest.trim_start_matches(['.', '-', '+'])
                .to_ascii_lowercase(),
        )
    };

    VersionKey {
        epoch,
        segments,
        prerelease,
        build,
    }
}

fn numeric_prefix_len(input: &str) -> Option<usize> {
    let length = input.chars().take_while(char::is_ascii_digit).count();
    (length > 0).then_some(length)
}

fn compare_keys(left: &VersionKey, right: &VersionKey) -> Ordering {
    match left.epoch.cmp(&right.epoch) {
        Ordering::Equal => {}
        other => return other,
    }
    let width = left.segments.len().max(right.segments.len());
    for index in 0..width {
        let left = left.segments.get(index).copied().unwrap_or(0);
        let right = right.segments.get(index).copied().unwrap_or(0);
        match left.cmp(&right) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    match (&left.prerelease, &right.prerelease) {
        (None, None) => {}
        // A release outranks its own prerelease: 2.0.0 > 2.0.0-rc.1.
        (None, Some(_)) => return Ordering::Greater,
        (Some(_), None) => return Ordering::Less,
        (Some(left), Some(right)) => match compare_prerelease(left, right) {
            Ordering::Equal => {}
            other => return other,
        },
    }
    match (&left.build, &right.build) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(left), Some(right)) => compare_prerelease(left, right),
    }
}

/// Compare prerelease markers token by token: numeric runs numerically
/// (`rc10 > rc3`), text lexically, and numeric identifiers sort below text
/// identifiers as SemVer requires (`alpha > 1`).
fn compare_prerelease(left: &str, right: &str) -> Ordering {
    #[derive(PartialEq, Eq)]
    enum Part {
        Number(u64),
        Text(String),
    }
    fn split(text: &str) -> Vec<Part> {
        let mut parts = Vec::new();
        let mut current = String::new();
        let mut numeric: Option<bool> = None;
        for character in text.chars() {
            let is_digit = character.is_ascii_digit();
            match numeric {
                Some(kind) if kind == is_digit => current.push(character),
                Some(_) => {
                    parts.push(part(&current, numeric.unwrap_or(false)));
                    current.clear();
                    current.push(character);
                }
                None => current.push(character),
            }
            numeric = Some(is_digit);
        }
        if !current.is_empty() {
            parts.push(part(&current, numeric.unwrap_or(false)));
        }
        parts
    }
    fn part(text: &str, numeric: bool) -> Part {
        if numeric {
            Part::Number(text.parse().unwrap_or(u64::MAX))
        } else {
            Part::Text(text.to_ascii_lowercase())
        }
    }

    let left = split(left);
    let right = split(right);
    for (left, right) in left.iter().zip(right.iter()) {
        match (left, right) {
            (Part::Number(left), Part::Number(right)) => match left.cmp(right) {
                Ordering::Equal => {}
                other => return other,
            },
            (Part::Text(left), Part::Text(right)) => match left.cmp(right) {
                Ordering::Equal => {}
                other => return other,
            },
            (Part::Number(_), Part::Text(_)) => return Ordering::Less,
            (Part::Text(_), Part::Number(_)) => return Ordering::Greater,
        }
    }
    left.len().cmp(&right.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_leading_number_across_ecosystems() {
        assert_eq!(leading_number("1.2.3"), Some(1));
        assert_eq!(leading_number("v1.9.1"), Some(1));
        assert_eq!(leading_number("1!2.0"), Some(2));
        assert_eq!(leading_number("3.2.0.RELEASE"), Some(3));
        assert_eq!(leading_number("0.0.1"), Some(0));
        assert_eq!(leading_number("  v2.0 "), Some(2));
        assert_eq!(leading_number("abc"), None);
        assert_eq!(leading_number(""), None);
    }

    #[test]
    fn compare_versions_is_a_total_order_across_semver_and_fallback() {
        let versions = ["1.0.0+build", "1.0.0", "1.0"];
        for a in versions {
            for b in versions {
                assert_eq!(
                    compare_versions(a, b),
                    compare_versions(b, a).reverse(),
                    "antisymmetry for {a} vs {b}"
                );
                for c in versions {
                    if compare_versions(a, b) != Ordering::Greater
                        && compare_versions(b, c) != Ordering::Greater
                    {
                        assert_ne!(
                            compare_versions(a, c),
                            Ordering::Greater,
                            "transitivity for {a} <= {b} <= {c}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn orders_versions_the_way_fix_plans_need() {
        use std::cmp::Ordering;
        assert_eq!(compare_versions("1.9.0", "1.10.0"), Ordering::Less);
        assert_eq!(compare_versions("1.0.0-rc.1", "1.0.0"), Ordering::Less);
        assert_eq!(
            compare_versions("1.0.0-rc.10", "1.0.0-rc.2"),
            Ordering::Greater
        );
        assert_eq!(compare_versions("v1.2.3", "1.2.3"), Ordering::Equal);
        assert_eq!(compare_versions("1!2.0", "2.0"), Ordering::Greater);
        assert_eq!(compare_versions("2.0.0rc10", "2.0.0rc3"), Ordering::Greater);
        assert_eq!(compare_versions("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.0-1", "1.0.0-alpha"), Ordering::Less);
        assert_eq!(compare_versions("1.0+10", "1.0+2"), Ordering::Greater);
    }
}
