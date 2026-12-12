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
    segments: Vec<u64>,
    prerelease: Option<String>,
}

pub fn compare_versions(left: &str, right: &str) -> Ordering {
    let left = left.trim();
    let right = right.trim();
    match (semver::Version::parse(left), semver::Version::parse(right)) {
        (Ok(left), Ok(right)) => left.cmp(&right),
        _ => compare_keys(&version_key(left), &version_key(right)),
    }
}

fn version_key(version: &str) -> VersionKey {
    let trimmed = version.trim();
    let without_v = trimmed.strip_prefix(['v', 'V']).unwrap_or(trimmed);
    let after_epoch = without_v
        .rsplit_once('!')
        .map_or(without_v, |(_, rest)| rest);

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

    let prerelease = if rest.is_empty() {
        None
    } else {
        Some(
            rest.trim_start_matches(['.', '-', '+'])
                .to_ascii_lowercase(),
        )
    };

    VersionKey {
        segments,
        prerelease,
    }
}

fn numeric_prefix_len(input: &str) -> Option<usize> {
    let length = input.chars().take_while(char::is_ascii_digit).count();
    (length > 0).then_some(length)
}

fn compare_keys(left: &VersionKey, right: &VersionKey) -> Ordering {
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
        (None, None) => Ordering::Equal,
        // A release outranks its own prerelease: 2.0.0 > 2.0.0-rc.1.
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(left), Some(right)) => left.cmp(right),
    }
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
}
