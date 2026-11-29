// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The embedded schema's own statements agree with the parser's constants and rules. The `[[open]]`
//! cases in `testing/conformance/cases.toml` judge the parser only: core runs no JSON Schema validator
//! over the settings, and no validator is a dependency here, so the schema is checked structurally.

use sonic_rs::{JsonValueTrait, Value};

use super::*;

fn schema() -> Value {
    sonic_rs::from_str(SETTINGS_SCHEMA).expect("the embedded schema is JSON")
}

/// The schema's defaults are the parser's.
#[test]
fn settings_schema_defaults_are_the_parsers() {
    let schema = schema();
    assert_eq!(
        schema["allOf"][0]["else"]["properties"]["tolerance_secs"]["default"].as_u64(),
        Some(DEFAULT_TOLERANCE_SECS)
    );
    for (branch, text) in [
        (
            "then",
            r#"{"variant":"twilio","origin":"https://edge.example","signing_secret":{"$secret":1}}"#,
        ),
        (
            "else",
            r#"{"variant":"standard-webhooks","signing_secret":{"$secret":1}}"#,
        ),
    ] {
        let settings = Settings::parse(text.as_bytes()).unwrap();
        assert_eq!(
            schema["allOf"][0][branch]["properties"]["subject"]["default"].as_str(),
            Some(settings.variant.default_subject().as_str())
        );
    }
}

/// The schema is judged under core's integer-token profile, and the one count it holds is unsigned.
#[test]
fn settings_schema_states_the_integer_token_profile() {
    let schema = schema();
    assert_eq!(
        schema["x-busbar-settings-profile"].as_str(),
        Some("integer-token-v1")
    );
    assert_eq!(
        schema["properties"]["tolerance_secs"]["x-busbar-integer-token"].as_str(),
        Some("unsigned")
    );
}

/// Extract each negated character class (`[^...]`) from a regex pattern, keeping escapes intact.
fn negated_classes(pattern: &str) -> Vec<&str> {
    let bytes = pattern.as_bytes();
    let mut classes = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'[' && bytes.get(i + 1) == Some(&b'^') {
            let start = i;
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b']' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            classes.push(&pattern[start..i]);
        } else {
            i += 1;
        }
    }
    classes
}

/// The published Twilio origin regex must exclude brackets everywhere `config::parts` rejects them:
/// userinfo, inside bracketed hosts, and anywhere in unbracketed hosts (so `https://hooks]` is
/// refused by the schema just as it is on open).
#[test]
fn twilio_origin_schema_pattern_matches_parser_bracket_rules() {
    let schema = schema();
    let pattern = schema["allOf"][0]["then"]["properties"]["origin"]["pattern"]
        .as_str()
        .expect("twilio origin pattern");
    let (scheme_pattern, authority_pattern) = pattern
        .split_once("://")
        .expect("origin pattern separates scheme and authority");
    // The scheme starts with a letter, as `config::parts` requires.
    assert_eq!(scheme_pattern, "^[A-Za-z][A-Za-z0-9+.-]*");
    assert!(config::parts("1://host").is_none() && config::parts("a1+.-://host").is_some());
    let classes = negated_classes(authority_pattern);
    assert_eq!(
        classes.len(),
        3,
        "expected userinfo, bracketed-host, and unbracketed-host classes: {classes:?}"
    );
    for class in &classes {
        assert!(
            class.contains(r"\[") && class.contains(r"\]"),
            "authority class {class} must exclude both `[` and `]` to match config::parts"
        );
    }
    let bracketed_host = classes[1];
    assert!(
        authority_pattern.contains(&format!(r"\[{bracketed_host}+\]")),
        "classes[1] must be the bracketed-host class: {authority_pattern}"
    );
    assert!(
        bracketed_host.contains('@')
            && bracketed_host.contains(r"\[")
            && bracketed_host.contains(r"\]"),
        "bracketed host class must exclude `@`, `[`, and `]`: {bracketed_host}"
    );
    assert!(config::parts("https://hooks]").is_none());
    assert!(config::parts("https://[user@host]").is_none());
}

#[test]
fn settings_schema_refuses_the_subjects_the_parser_refuses() {
    assert_eq!(
        schema()["properties"]["subject"]["pattern"].as_str(),
        Some(format!("^(?!{})", RESERVED_SUBJECTS.join("|")).as_str())
    );
}
