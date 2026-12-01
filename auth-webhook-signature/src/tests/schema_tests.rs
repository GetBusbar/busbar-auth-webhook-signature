// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The embedded schema's own statements agree with the parser's constants. Which settings the schema
//! and the parser accept or refuse is judged by core against the built image: `[[open]]` cases in
//! `testing/conformance/cases.toml`.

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
