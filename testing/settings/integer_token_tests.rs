// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn settings_schema_profile_distinguishes_mathematical_integers_from_tokens() {
    for (kind, minimum, maximum) in [
        ("unsigned", "0".to_string(), u64::MAX.to_string()),
        ("signed", i64::MIN.to_string(), i64::MAX.to_string()),
    ] {
        let schema = json(
            format!(
                r#"{{"x-busbar-settings-profile": "integer-token-v1",
                "type": "integer", "minimum": {minimum}, "maximum": {maximum},
                "x-busbar-integer-token": "{kind}"}}"#
            )
            .as_bytes(),
        );
        let standard = standard(&schema).unwrap();
        let profile = validator(&schema).unwrap();
        for token in ["1.0", "1e0", "1E+0", "0.0", "0e0", "-0.0", "-0e0"] {
            let value = instance(token.as_bytes()).unwrap();
            assert!(standard.is_valid(&value), "standard: {token}");
            assert!(!profile.is_valid(&value), "profile: {token}");
            assert!(profile.validate(&value).is_err(), "validate: {token}");
        }
        for token in ["0", "1", "4294967295"] {
            assert!(profile.is_valid(&instance(token.as_bytes()).unwrap()));
        }
        for token in [
            "true",
            "null",
            "\"1\"",
            "1.5",
            "18446744073709551616",
            "-9223372036854775809",
        ] {
            assert!(!profile.is_valid(&instance(token.as_bytes()).unwrap()));
        }
        // The native settings parser reads an integer field through sonic-rs's typed reader.
        // The profile judges every token as that reader does: one judgement, not a second one
        // from a normalised Value.
        for token in [
            "0",
            "-0",
            "1",
            "-1",
            "0.0",
            "-0.0",
            "0e0",
            "-0e0",
            "1.0",
            "1e0",
            "4294967295",
            "9223372036854775807",
            "9223372036854775808",
            "-9223372036854775808",
            "-9223372036854775809",
            "18446744073709551615",
            "18446744073709551616",
        ] {
            let native = if kind == "signed" {
                sonic_rs::from_str::<i64>(token).is_ok()
            } else {
                sonic_rs::from_str::<u64>(token).is_ok()
            };
            let value = instance(token.as_bytes()).unwrap();
            assert_eq!(profile.is_valid(&value), native, "{kind} native: {token}");
            assert_eq!(
                profile.validate(&value).is_ok(),
                native,
                "{kind} native: {token}"
            );
        }
        assert!(profile.is_valid(&Value::from(i64::MAX)));
        assert_eq!(profile.is_valid(&Value::from(-1)), kind == "signed");
        assert_eq!(profile.is_valid(&Value::from(u64::MAX)), kind == "unsigned");
        assert_eq!(profile.is_valid(&Value::from(i64::MIN)), kind == "signed");
    }
}

#[test]
fn settings_schema_profile_keeps_applicator_branches_and_noninteger_values() {
    let schema = json(
        format!(
            r##"{{"x-busbar-settings-profile": "integer-token-v1",
            "$defs": {{"count": {{"type": "integer", "minimum": 0,
                "maximum": {max}, "x-busbar-integer-token": "unsigned"}}}},
            "type": "object", "properties": {{
                "count": {{"anyOf": [{{"$ref": "#/$defs/count"}}, {{"type": "null"}}]}},
                "ratio": {{"type": "number"}},
                "opaque": {{}}
            }}}}"##,
            max = u32::MAX
        )
        .as_bytes(),
    );
    let profile = validator(&schema).unwrap();
    for text in [
        r#"{"count":0,"ratio":1.0,"opaque":{"n":1e0}}"#,
        r#"{"count":null}"#,
        r#"{"count":4294967295}"#,
    ] {
        assert!(
            profile.is_valid(&instance(text.as_bytes()).unwrap()),
            "{text}"
        );
    }
    for text in [
        r#"{"count":1.0}"#,
        r#"{"count":1e0}"#,
        r#"{"count":4294967296}"#,
    ] {
        assert!(
            !profile.is_valid(&instance(text.as_bytes()).unwrap()),
            "{text}"
        );
    }
    // Through $ref/anyOf the profile still judges each token as the native typed reader does.
    for text in [
        r#"{"count":-0}"#,
        r#"{"count":-0.0}"#,
        r#"{"count":0}"#,
        r#"{"count":-1}"#,
    ] {
        let native =
            sonic_rs::from_str::<std::collections::BTreeMap<String, Option<u32>>>(text).is_ok();
        let value = instance(text.as_bytes()).unwrap();
        assert_eq!(profile.is_valid(&value), native, "native: {text}");
        assert_eq!(profile.validate(&value).is_ok(), native, "native: {text}");
    }
}

#[test]
fn settings_schema_profile_refuses_undeclared_or_unknown_keywords() {
    for schema in [
        r#"{"type": "integer", "x-busbar-integer-token": "unsigned"}"#,
        r#"{"x-busbar-settings-profile": "future"}"#,
        r#"{"x-busbar-settings-profile": "integer-token-v1", "type": "integer",
            "x-busbar-integer-token": true}"#,
        r#"{"x-busbar-settings-profile": "integer-token-v1", "type": "number",
            "x-busbar-integer-token": "unsigned"}"#,
    ] {
        assert!(validator(&json(schema.as_bytes())).is_err(), "{schema}");
    }
    let standard = validator(&json(br#"{"type": "integer"}"#)).unwrap();
    assert!(standard.is_valid(&Value::from(1.0)));
}

#[test]
fn settings_schema_profile_preserves_nullable_integer_type_unions() {
    let schema = json(
        format!(
            r##"{{"x-busbar-settings-profile": "integer-token-v1",
            "$defs": {{"count": {{"type": ["integer", "null"], "minimum": 0,
                "maximum": {max}, "x-busbar-integer-token": "unsigned"}}}},
            "type": "object", "properties": {{"count": {{"$ref": "#/$defs/count"}}}},
            "allOf": [{{"if": {{"required": ["null_only"]}},
                "then": {{"properties": {{"count": {{"type": "null"}}}}}}}}]}}"##,
            max = u64::MAX
        )
        .as_bytes(),
    );
    let profile = validator(&schema).unwrap();
    for text in [
        r#"{}"#,
        r#"{"count":null}"#,
        r#"{"count":0}"#,
        r#"{"count":18446744073709551615}"#,
        r#"{"count":null,"null_only":true}"#,
    ] {
        assert!(
            profile.is_valid(&instance(text.as_bytes()).unwrap()),
            "{text}"
        );
    }
    for text in [
        r#"{"count":1.0}"#,
        r#"{"count":1e0}"#,
        r#"{"count":-1}"#,
        r#"{"count":18446744073709551616}"#,
        r#"{"count":1,"null_only":true}"#,
    ] {
        assert!(
            !profile.is_valid(&instance(text.as_bytes()).unwrap()),
            "{text}"
        );
    }
    let nonnullable = json(
        br#"{"x-busbar-settings-profile":"integer-token-v1",
        "type":"integer", "x-busbar-integer-token":"unsigned"}"#,
    );
    assert!(!validator(&nonnullable).unwrap().is_valid(&Value::Null));
}

#[test]
fn settings_instance_keeps_the_document_and_reads_numbers_as_the_typed_reader() {
    let text = " {\"a\" : [ 1 , \"x\\\"y\\u00e9\" , true , false , null , {\"b\":-2,\"\":[]} ] ,\n\
        \"c\":1.5,\"d\":{},\"a\":0,\"e\":18446744073709551615,\"f\":-9223372036854775808} ";
    assert_eq!(instance(text.as_bytes()).unwrap(), json(text.as_bytes()));
    for token in ["-0", "-0.0", "0e0", "1.0", "18446744073709551616"] {
        let read = instance(token.as_bytes()).unwrap();
        assert_eq!(
            read,
            Value::from(sonic_rs::from_str::<f64>(token).unwrap()),
            "{token}"
        );
        assert!(
            read.as_u64().is_none() && read.as_i64().is_none(),
            "{token}"
        );
    }
    for text in ["", "{", "[1,]", "-", "01", "1e400", "{\"a\":1}x"] {
        assert!(instance(text.as_bytes()).is_err(), "{text:?}");
    }
}
