// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The embedded schema and the real settings parser agree on representative settings.

#[path = "../../testing/settings/integer_token.rs"]
mod settings_profile;

use super::*;
use serde_json::{json, Value};

/// A settings object with a literal signing secret added (the schema and the parser both require one).
fn with_secret(mut settings: Value) -> Value {
    if let Some(object) = settings.as_object_mut() {
        object
            .entry("signing_secret")
            .or_insert_with(|| json!("secret"));
    }
    settings
}

fn check(cases: &[(Value, bool)]) {
    let schema: Value = serde_json::from_str(SETTINGS_SCHEMA).expect("schema JSON");
    let validator = settings_profile::validator(&schema).expect("valid settings schema");
    for (settings, accepted) in cases {
        let bytes = serde_json::to_vec(settings).expect("settings JSON");
        let instance = settings_profile::instance(&bytes).expect("settings instance");
        assert_eq!(
            validator.is_valid(&instance),
            *accepted,
            "schema: {settings}"
        );
        assert_eq!(
            Settings::parse(&bytes).is_ok(),
            *accepted,
            "parser: {settings}"
        );
    }
}

#[test]
fn settings_schema_matches_the_settings_parser() {
    let cases: Vec<(Value, bool)> = [
        (json!({"variant":"standard-webhooks"}), true),
        (
            json!({"variant":"standard-webhooks","origin":null,"tolerance_secs":null,"subject":null}),
            true,
        ),
        (
            json!({"variant":"standard-webhooks","tolerance_secs":0,"subject":" "}),
            true,
        ),
        (
            json!({"variant":"standard-webhooks","tolerance_secs":-1}),
            false,
        ),
        (
            json!({"variant":"standard-webhooks","origin":"https://edge.example"}),
            false,
        ),
        (
            json!({"variant":"twilio","origin":"wss://edge.example"}),
            true,
        ),
        (
            json!({"variant":"twilio","origin":"https://[::1]:443","tolerance_secs":null}),
            true,
        ),
        (json!({"variant":"twilio","origin":"1://host:999999"}), true),
        (
            json!({"variant":"twilio","origin":"https://host","tolerance_secs":0}),
            false,
        ),
        (json!({"variant":"twilio"}), false),
        (json!({"variant":"twilio","origin":null}), false),
        (json!({"variant":"standard-webhooks","subject":""}), false),
        (json!({"variant":"unknown"}), false),
        (json!({}), false),
        (json!([]), false),
    ]
    .into_iter()
    .map(|(settings, accepted)| (with_secret(settings), accepted))
    .collect();
    check(&cases);
}

/// The signing secret: a bound reference or a 1.5 literal string, required, and nothing else.
#[test]
fn settings_schema_takes_the_signing_secret_as_a_reference_or_a_literal() {
    let standard = |secret: Value| {
        let mut settings = json!({"variant":"standard-webhooks"});
        if !secret.is_null() {
            settings["signing_secret"] = secret;
        }
        settings
    };
    check(&[
        (standard(Value::Null), false),
        (
            standard(json!("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")),
            true,
        ),
        (standard(json!({"$secret": 1})), true),
        (standard(json!({"$secret": 65535})), true),
        (standard(json!({"$secret": 0})), false),
        (standard(json!({"$secret": 65536})), false),
        (standard(json!({"$secret": "1"})), false),
        (standard(json!({"$secret": 1, "extra": 1})), false),
        (standard(json!({})), false),
        (standard(json!("")), false),
        (standard(json!(5)), false),
        (standard(json!(["secret"])), false),
        (standard(json!(true)), false),
    ]);
}

#[test]
fn settings_schema_origin_authorities_match_the_parser() {
    for (origin, accepted) in [
        ("https://host/", false),
        ("https://host?query", false),
        ("https://host#fragment", false),
        ("https://host:", false),
        ("https://host:abc", false),
        ("https://[]", false),
        ("https://[::1]extra", false),
        ("https://host\n", false),
        ("https://host[a", true),
        ("https://userinfo@host", true),
    ] {
        check(&[(
            with_secret(json!({"variant":"twilio","origin":origin})),
            accepted,
        )]);
    }
}

/// The schema's defaults are the parser's.
#[test]
fn settings_schema_defaults_are_the_parsers() {
    let schema: Value = serde_json::from_str(SETTINGS_SCHEMA).unwrap();
    assert_eq!(
        schema["allOf"][0]["else"]["properties"]["tolerance_secs"]["default"],
        DEFAULT_TOLERANCE_SECS
    );
    for (branch, variant) in [("then", "twilio"), ("else", "standard-webhooks")] {
        let settings = if variant == "twilio" {
            with_secret(json!({"variant":variant,"origin":"https://edge.example"}))
        } else {
            with_secret(json!({"variant":variant}))
        };
        let (config, _) = Settings::parse(&serde_json::to_vec(&settings).unwrap())
            .unwrap()
            .split();
        assert_eq!(
            schema["allOf"][0][branch]["properties"]["subject"]["default"],
            config.subject
        );
    }
}

#[test]
fn settings_schema_integer_tokens_match_native_parser() {
    let schema: serde_json::Value = serde_json::from_str(SETTINGS_SCHEMA).unwrap();
    let profile = settings_profile::validator(&schema).unwrap();
    let standard = jsonschema::validator_for(&schema).unwrap();
    assert_eq!(schema["x-busbar-settings-profile"], "integer-token-v1");
    for (pointer, template, integer, kind) in [(
        r#"/properties/tolerance_secs"#,
        r#"{"variant":"standard-webhooks","signing_secret":"s","tolerance_secs":TOKEN}"#,
        "1",
        "unsigned",
    )] {
        assert_eq!(
            schema.pointer(pointer).unwrap()["x-busbar-integer-token"],
            kind
        );
        for (token, accepted) in [
            (integer.to_string(), true),
            (format!("{integer}.0"), false),
            (format!("{integer}e0"), false),
            (format!("{integer}E+0"), false),
        ] {
            let text = template.replace("TOKEN", &token);
            let value = settings_profile::instance(text.as_bytes()).unwrap();
            assert!(
                standard.is_valid(&value),
                "standard mathematical integer: {text}"
            );
            assert_eq!(profile.is_valid(&value), accepted, "profile: {text}");
            assert_eq!(
                Settings::parse(text.as_bytes()).is_ok(),
                accepted,
                "native: {text}"
            );
        }
        // Do not infer signed negative-zero behavior from a regular expression:
        // the profile must agree with the actual settings parser.
        for token in [
            "null",
            "0",
            "-0",
            "-0.0",
            "0e0",
            "-1",
            "18446744073709551616",
        ] {
            let text = template.replace("TOKEN", token);
            let value = settings_profile::instance(text.as_bytes()).unwrap();
            assert_eq!(
                profile.is_valid(&value),
                Settings::parse(text.as_bytes()).is_ok(),
                "native sign/range: {text}"
            );
        }
    }
}
