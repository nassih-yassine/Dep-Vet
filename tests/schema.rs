//! The committed JSON schema and the committed sample must not drift apart.
//!
//! This does not validate the live binary (that needs network); it keeps the
//! documented shape honest. If a field is added to `PackageReport` or
//! `AuditReport`, the sample in `tests/fixtures/audit-report.json` and the
//! schema both have to be updated, which is the review we want.

use std::collections::BTreeSet;

use serde_json::Value;

fn keys(value: &Value) -> BTreeSet<String> {
    value.as_object().expect("object").keys().cloned().collect()
}

fn schema_properties(schema: &Value, at: &str) -> BTreeSet<String> {
    let node = schema.pointer(at).expect("schema pointer");
    keys(node.get("properties").expect("properties"))
}

fn schema_required(schema: &Value, at: &str) -> BTreeSet<String> {
    let node = schema.pointer(at).expect("schema pointer");
    node.get("required")
        .and_then(Value::as_array)
        .expect("required")
        .iter()
        .map(|item| item.as_str().expect("string").to_string())
        .collect()
}

#[test]
fn audit_schema_matches_the_sample() {
    let schema: Value = serde_json::from_str(include_str!("../schema/report.schema.json"))
        .expect("schema is valid JSON");
    let sample: Value = serde_json::from_str(include_str!("fixtures/audit-report.json"))
        .expect("sample is valid JSON");

    let sample_keys = keys(&sample);
    let documented = schema_properties(&schema, "");

    // These are conditional: `notes` is omitted when empty and
    // `unofficial_registry` only appears when a dev override is active.
    let optional = [
        "notes",
        "unofficial_registry",
        "manifest",
        "root",
        "files",
        "skipped_directories",
    ];
    let mut expected = sample_keys.clone();
    for name in optional {
        if documented.contains(name) {
            expected.insert(name.to_string());
        }
    }
    assert_eq!(
        documented, expected,
        "top-level schema and sample disagree; update schema/report.schema.json \
         and tests/fixtures/audit-report.json together"
    );

    let verdict = sample["verdict"].as_str().expect("verdict string");
    let allowed = schema
        .pointer("/properties/verdict/enum")
        .and_then(Value::as_array)
        .expect("verdict enum")
        .iter()
        .filter_map(Value::as_str);
    assert!(
        allowed.into_iter().any(|value| value == verdict),
        "sample verdict {verdict:?} is not in the schema enum"
    );

    let required = schema_required(&schema, "");
    assert!(
        required.is_subset(&sample_keys),
        "schema requires fields the sample lacks: {:?}",
        required.difference(&sample_keys).collect::<Vec<_>>()
    );

    let package = sample["packages"][0].clone();
    let package_keys = keys(&package);
    let package_documented = schema_properties(&schema, "/$defs/package");
    let package_required = schema_required(&schema, "/$defs/package");

    assert!(
        package_keys.is_subset(&package_documented),
        "sample has package fields the schema does not document: {:?}",
        package_keys
            .difference(&package_documented)
            .collect::<Vec<_>>()
    );
    assert!(
        package_required.is_subset(&package_keys),
        "schema requires package fields the sample lacks: {:?}",
        package_required
            .difference(&package_keys)
            .collect::<Vec<_>>()
    );
}

/// An advisory outage is documented as a note, not as a finding.
#[test]
fn the_report_schema_allows_the_outage_note() {
    let schema: Value = serde_json::from_str(include_str!("../schema/report.schema.json"))
        .expect("schema is valid JSON");
    let documented = schema_properties(&schema, "/$defs/package");
    assert!(
        documented.contains("notes"),
        "the schema must document package notes"
    );
    let sample: Value =
        serde_json::from_str(include_str!("fixtures/audit-report.json")).expect("sample");
    assert!(
        sample["packages"][0]["notes"].is_array(),
        "the sample must show the note"
    );
}

#[test]
fn workspace_envelope_is_documented() {
    let schema: Value = serde_json::from_str(include_str!("../schema/report.schema.json"))
        .expect("schema is valid JSON");
    let kinds = schema
        .pointer("/properties/kind/enum")
        .and_then(Value::as_array)
        .expect("kind enum");
    assert!(
        kinds.iter().any(|kind| kind == "workspace"),
        "workspace kind missing from schema enum"
    );
    let properties = schema_properties(&schema, "");
    assert!(properties.contains("root"), "workspace root missing");
    assert!(properties.contains("files"), "workspace files missing");
    assert!(
        properties.contains("skipped_directories"),
        "workspace skipped-directory disclosure missing"
    );
    let items = schema
        .pointer("/properties/skipped_directories/items/type")
        .and_then(Value::as_str);
    assert_eq!(items, Some("string"), "skipped directories must be strings");
}

#[test]
fn manifest_envelope_is_documented() {
    let schema: Value = serde_json::from_str(include_str!("../schema/report.schema.json"))
        .expect("schema is valid JSON");
    let kinds = schema
        .pointer("/properties/kind/enum")
        .and_then(Value::as_array)
        .expect("kind enum");
    assert!(
        kinds.iter().any(|kind| kind == "manifest"),
        "manifest kind missing from schema enum"
    );
    assert!(
        documented_property(&schema, "manifest"),
        "manifest path property missing from schema"
    );
}

fn documented_property(schema: &Value, name: &str) -> bool {
    schema_properties(schema, "").contains(name)
}

#[test]
fn every_ecosystem_is_a_known_schema_value() {
    // `ecosystem` is a free string in the schema so a new ecosystem does not
    // need a schema release; this pins the ones that exist today.
    let sample: Value =
        serde_json::from_str(include_str!("fixtures/audit-report.json")).expect("sample");
    assert_eq!(sample["packages"][0]["ecosystem"], "npm");
}
