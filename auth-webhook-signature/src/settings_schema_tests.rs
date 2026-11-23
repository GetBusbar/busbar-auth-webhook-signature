// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The embedded schema and the real settings parser agree on representative settings. Each
//! settings document is stated as JSON text; `jsonschema` is reached only through the settings
//! profile helper (DEP-3: no test names the JSON crate behind it).

#[path = "../../testing/settings/integer_token.rs"]
mod settings_profile;

use super::*;

/// The secret the cases add when they state none (the schema and the parser both require one).
const SECRET: &str = r#""signing_secret":{"$secret":1}"#;

/// `settings` (a JSON object's text) with [`SECRET`] added when it names no signing secret.
/// Anything that is not an object is returned as it is.
fn with_secret(settings: &str) -> String {
    match settings.strip_prefix('{') {
        Some(_) if settings.contains("\"signing_secret\"") => settings.to_string(),
        Some("}") => format!("{{{SECRET}}}"),
        Some(rest) => format!("{{{SECRET},{rest}"),
        None => settings.to_string(),
    }
}

fn check(cases: &[(String, bool)]) {
    let schema = settings_profile::json(SETTINGS_SCHEMA.as_bytes());
    let validator = settings_profile::validator(&schema).expect("valid settings schema");
    for (settings, accepted) in cases {
        let instance = settings_profile::instance(settings.as_bytes()).expect("settings instance");
        assert_eq!(
            validator.is_valid(&instance),
            *accepted,
            "schema: {settings}"
        );
        assert_eq!(
            Settings::parse(settings.as_bytes()).is_ok(),
            *accepted,
            "parser: {settings}"
        );
    }
}

#[test]
fn settings_schema_matches_the_settings_parser() {
    let cases: Vec<(String, bool)> = [
        (r#"{"variant":"standard-webhooks"}"#, true),
        (
            r#"{"variant":"standard-webhooks","origin":null,"tolerance_secs":null,"subject":null}"#,
            true,
        ),
        (
            r#"{"variant":"standard-webhooks","tolerance_secs":0,"subject":" "}"#,
            true,
        ),
        (
            r#"{"variant":"standard-webhooks","tolerance_secs":-1}"#,
            false,
        ),
        (
            r#"{"variant":"standard-webhooks","origin":"https://edge.example"}"#,
            false,
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example"}"#,
            true,
        ),
        (
            r#"{"variant":"twilio","origin":"https://[::1]:443","tolerance_secs":null}"#,
            true,
        ),
        (r#"{"variant":"twilio","origin":"1://host:999999"}"#, true),
        (
            r#"{"variant":"twilio","origin":"https://host","tolerance_secs":0}"#,
            false,
        ),
        (r#"{"variant":"twilio"}"#, false),
        (r#"{"variant":"twilio","origin":null}"#, false),
        (r#"{"variant":"standard-webhooks","subject":""}"#, false),
        (r#"{"variant":"unknown"}"#, false),
        ("{}", false),
        ("[]", false),
    ]
    .into_iter()
    .map(|(settings, accepted)| (with_secret(settings), accepted))
    .collect();
    check(&cases);
}

/// The signing secret: a bound reference, required, and nothing else in the schema (no literal
/// string: that is the older shape, which only the parser takes).
#[test]
fn settings_schema_takes_the_signing_secret_as_a_reference() {
    let standard = |secret: Option<&str>| match secret {
        None => r#"{"variant":"standard-webhooks"}"#.to_string(),
        Some(secret) => format!(r#"{{"variant":"standard-webhooks","signing_secret":{secret}}}"#),
    };
    check(&[
        (standard(None), false),
        (standard(Some(r#"{"$secret": 1}"#)), true),
        (standard(Some(r#"{"$secret": 65535}"#)), true),
        (standard(Some(r#"{"$secret": 1.0}"#)), false),
        (standard(Some(r#"{"$secret": 1e0}"#)), false),
        (standard(Some(r#"{"$secret": 0}"#)), false),
        (standard(Some(r#"{"$secret": 65536}"#)), false),
        (standard(Some(r#"{"$secret": "1"}"#)), false),
        (standard(Some(r#"{"$secret": 1, "extra": 1}"#)), false),
        (standard(Some("{}")), false),
        (standard(Some(r#""""#)), false),
        (standard(Some("5")), false),
        (standard(Some(r#"["secret"]"#)), false),
        (standard(Some("true")), false),
    ]);
    // The schema names the current shape only. Older settings hold the secret itself: no shape
    // the schema names, and the parser takes them all the same (`open` migrates them).
    let literal = standard(Some(r#""whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw""#));
    let schema = settings_profile::json(SETTINGS_SCHEMA.as_bytes());
    let validator = settings_profile::validator(&schema).expect("valid settings schema");
    let instance = settings_profile::instance(literal.as_bytes()).expect("settings instance");
    assert!(!validator.is_valid(&instance), "schema: {literal}");
    assert!(
        Settings::parse(literal.as_bytes()).is_ok(),
        "parser: {literal}"
    );
}

#[test]
fn settings_schema_origin_authorities_match_the_parser() {
    // Each origin as a JSON string token.
    for (origin, accepted) in [
        (r#""https://host/""#, false),
        (r#""https://host?query""#, false),
        (r#""https://host#fragment""#, false),
        (r#""https://host:""#, false),
        (r#""https://host:abc""#, false),
        (r#""https://[]""#, false),
        (r#""https://[::1]extra""#, false),
        (r#""https://host\n""#, false),
        (r#""https://host[a""#, true),
        (r#""https://userinfo@host""#, true),
    ] {
        check(&[(
            with_secret(&format!(r#"{{"variant":"twilio","origin":{origin}}}"#)),
            accepted,
        )]);
    }
}

/// The schema's defaults are the parser's.
#[test]
fn settings_schema_defaults_are_the_parsers() {
    let schema = settings_profile::json(SETTINGS_SCHEMA.as_bytes());
    assert_eq!(
        schema["allOf"][0]["else"]["properties"]["tolerance_secs"]["default"],
        DEFAULT_TOLERANCE_SECS
    );
    for (branch, variant) in [("then", "twilio"), ("else", "standard-webhooks")] {
        let settings = if variant == "twilio" {
            with_secret(&format!(
                r#"{{"variant":"{variant}","origin":"https://edge.example"}}"#
            ))
        } else {
            with_secret(&format!(r#"{{"variant":"{variant}"}}"#))
        };
        let settings = Settings::parse(settings.as_bytes()).unwrap();
        assert_eq!(
            schema["allOf"][0][branch]["properties"]["subject"]["default"],
            settings.variant.default_subject()
        );
    }
}

#[test]
fn settings_schema_integer_tokens_match_native_parser() {
    let schema = settings_profile::json(SETTINGS_SCHEMA.as_bytes());
    let profile = settings_profile::validator(&schema).unwrap();
    let standard = settings_profile::standard(&schema).unwrap();
    assert_eq!(schema["x-busbar-settings-profile"], "integer-token-v1");
    for (pointer, template, integer, kind) in [(
        r#"/properties/tolerance_secs"#,
        r#"{"variant":"standard-webhooks","signing_secret":{"$secret":1},"tolerance_secs":TOKEN}"#,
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
