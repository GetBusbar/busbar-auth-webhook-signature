//! The settings document, the signing-secret shapes and the origin's default-port toggle: the parts of
//! the plugin that need no host. What the signatures do over a request is the SDK auth suite's
//! (`auth-webhook-signature-plugin/tests/suite.rs`).

use super::*;

const SECRET: &str = r#""signing_secret":"twilio-auth-token""#;

#[test]
fn signing_keys_use_shared_byte_custody_without_a_length_cap() {
    let token = "t".repeat(17 * 1024);
    let key: busbar_plugin_abi::secure::SecureVec =
        signing_key(Variant::Twilio, token.as_bytes()).expect("a long token");
    assert_eq!(key.as_slice(), token.as_bytes());
    for (encoded, decoded) in [
        (&b"whsec_Zg=="[..], &b"f"[..]),
        (b"Zm8=", b"fo"),
        (b" Zm9v\n", b"foo"),
    ] {
        let key: busbar_plugin_abi::secure::SecureVec =
            signing_key(Variant::StandardWebhooks, encoded).expect("a base64 key");
        assert_eq!(key.as_slice(), decoded);
    }
    // A decoder may write complete groups before refusing a malformed suffix.
    for malformed in [&b"Zm9v!!!!"[..], b"Zg=", b"Zh==", b"whsec_"] {
        assert!(signing_key(Variant::StandardWebhooks, malformed).is_err());
    }
}

fn parse(text: &str) -> Result<Settings, &'static str> {
    Settings::parse(text.as_bytes())
}

/// Every refusal names what is wrong and never echoes a value.
#[test]
fn settings_refusals_name_what_is_wrong() {
    let cases: &[(&str, &str)] = &[
        ("not json", "settings: not well-formed JSON"),
        ("[]", "settings: must be a JSON object"),
        (
            r#" ["twilio","wss://edge.example.com"]"#,
            "settings: must be a JSON object",
        ),
        (
            "{}",
            "settings.variant: required, `twilio` or `standard-webhooks`",
        ),
        (
            r#"{"variant":"stripe"}"#,
            "settings.variant: must be `twilio` or `standard-webhooks`",
        ),
        (
            r#"{"variant":"standard-webhooks"}"#,
            "settings.signing_secret: required",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":"t","extra":1}"#,
            "settings: an unknown key is set; the keys are `variant`, `origin`, `tolerance_secs`, `subject` and `signing_secret`",
        ),
        (
            r#"{"variant":"standard-webhooks","signing_secret":"t","tolerance_secs":"300"}"#,
            "settings: a value has the wrong type",
        ),
        (
            r#"{"variant":"standard-webhooks","variant":"twilio","signing_secret":"t"}"#,
            "settings: a key is set twice",
        ),
        (
            r#"{"variant":"standard-webhooks","signing_secret":"t","tolerance_secs":-1}"#,
            "settings.tolerance_secs: out of range, a count of seconds from 0",
        ),
        (
            r#"{"variant":"standard-webhooks","signing_secret":"t","tolerance_secs":1e400}"#,
            "settings: a number is out of range",
        ),
        (
            r#"{"variant":"twilio","signing_secret":"t"}"#,
            "settings.origin: required for `twilio`",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com/","signing_secret":"t"}"#,
            "settings.origin: must be scheme://authority, with no path, query or fragment",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":"t","tolerance_secs":1}"#,
            "settings.tolerance_secs: a `standard-webhooks` setting",
        ),
        (
            r#"{"variant":"standard-webhooks","origin":"https://x","signing_secret":"t"}"#,
            "settings.origin: a `twilio` setting",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":"t","subject":""}"#,
            "settings.subject: must not be empty",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":""}"#,
            "settings.signing_secret: must not be empty",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":" \t "}"#,
            "settings.signing_secret: must not be empty",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":5}"#,
            "settings.signing_secret: must be a secret reference or a string",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":{"$secret":0}}"#,
            "settings.signing_secret: not a secret reference",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":{"$secret":70000}}"#,
            "settings.signing_secret: not a secret reference",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":{"$secret":1,"x":1}}"#,
            "settings.signing_secret: must be a secret reference or a string",
        ),
    ];
    for (settings, want) in cases {
        assert_eq!(parse(settings).as_ref().err(), Some(want), "{settings}");
    }
}

/// A number token at `tolerance_secs`: the refusal each token form answers (DES-WEBHOOK-SIG-5 §4.3),
/// as the decoder words it.
#[test]
fn tolerance_number_tokens_answer_by_their_form() {
    const OUT_OF_RANGE: &str = "settings.tolerance_secs: out of range, a count of seconds from 0";
    const WRONG_TYPE: &str = "settings: a value has the wrong type";
    const TOO_BIG: &str = "settings: a number is out of range";
    let bag = |token: &str| {
        format!(
            r#"{{"variant":"standard-webhooks","signing_secret":{{"$secret":1}},"tolerance_secs":{token}}}"#
        )
    };
    for (token, want) in [
        ("-1", OUT_OF_RANGE),
        ("-9223372036854775808", OUT_OF_RANGE),
        ("-9223372036854775809", WRONG_TYPE),
        ("-0", WRONG_TYPE),
        ("18446744073709551616", WRONG_TYPE),
        ("1.0", WRONG_TYPE),
        ("1e0", WRONG_TYPE),
        ("1E+0", WRONG_TYPE),
        ("-0.0", WRONG_TYPE),
        ("0e0", WRONG_TYPE),
        ("1.5", WRONG_TYPE),
        ("1e400", TOO_BIG),
        ("1e999", TOO_BIG),
        ("-1e400", TOO_BIG),
    ] {
        assert_eq!(parse(&bag(token)).err(), Some(want), "{token}");
    }
    let max = parse(&bag("18446744073709551615")).expect("u64::MAX");
    assert_eq!(max.tolerance_secs, Some(u64::MAX));
}

/// Keys are compared decoded, and the first refusal in document order wins over a later one and
/// over the cross-field checks.
#[test]
fn settings_refusals_follow_document_order() {
    let unknown = "settings: an unknown key is set; the keys are `variant`, `origin`, `tolerance_secs`, `subject` and `signing_secret`";
    let escaped = parse(
        r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":{"$secret":1}}"#,
    )
    .expect("an escaped key is its decoded name");
    assert_eq!(
        escaped.signing_secret,
        SigningSecret::Reference(Bound { handle: 1 })
    );
    assert_eq!(
        parse(r#"{"x":1,"variant":"standard-webhooks","signing_secret":{"$secret":1},"tolerance_secs":"a"}"#)
            .err(),
        Some(unknown)
    );
    assert_eq!(
        parse(r#"{"variant":"twilio","origin":"wss://edge.example.com/","signing_secret":{"$secret":0}}"#)
            .err(),
        Some("settings.origin: must be scheme://authority, with no path, query or fragment")
    );
    let deep = format!(
        r#"{{"x":{}{},"variant":"standard-webhooks","signing_secret":{{"$secret":1}}}}"#,
        "[".repeat(100),
        "]".repeat(100)
    );
    assert_eq!(
        parse(&deep).err(),
        Some(unknown),
        "100 deep under an unknown key"
    );
}

/// The whole document is judged well-formed, and nested below 128, before any member is (DES §4.4):
/// a malformed tail outranks an earlier unknown key, and a value nested 128 deep is refused as
/// not well-formed whatever key holds it. A 10,000-deep document is refused, not a stack overflow.
#[test]
fn the_document_is_judged_well_formed_and_shallow_before_its_members() {
    const NOT_WELL_FORMED: &str = "settings: not well-formed JSON";
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    assert_eq!(parse(r#"{"x":1,"variant":"#).err(), Some(NOT_WELL_FORMED));
    assert_eq!(
        parse(&nested(127)).err(),
        Some("settings: must be a JSON object"),
        "127 deep is within the limit"
    );
    for document in [
        nested(128),
        nested(10_000),
        format!(
            r#"{{"x":{},"variant":"standard-webhooks","signing_secret":{{"$secret":1}}}}"#,
            nested(10_000)
        ),
        format!(
            r#"{{"subject":{},"variant":"standard-webhooks","signing_secret":{{"$secret":1}}}}"#,
            nested(128)
        ),
    ] {
        assert_eq!(parse(&document).err(), Some(NOT_WELL_FORMED));
    }
}

/// The two shapes of the signing secret, and what `split` keeps apart.
#[test]
fn the_signing_secret_is_a_bound_reference_or_a_literal() {
    let bound = parse(
        r#"{"variant":"standard-webhooks","signing_secret":{"$secret":7},"tolerance_secs":0,"subject":" "}"#,
    )
    .expect("a bound reference");
    let (config, secret) = bound.split();
    assert_eq!(secret, SigningSecret::Reference(Bound { handle: 7 }));
    assert_eq!(config.variant, Variant::StandardWebhooks);
    assert_eq!(config.tolerance_secs, Some(0));
    assert_eq!(config.subject, " ", "whitespace is retained");

    let literal = parse(&format!(
        r#"{{"variant":"twilio","origin":"wss://edge.example.com",{SECRET}}}"#
    ))
    .expect("a 1.5 literal");
    let (config, secret) = literal.split();
    assert_eq!(secret, SigningSecret::Literal("twilio-auth-token".into()));
    assert_eq!(config.subject, "webhook-signature:twilio", "the default");
}

/// The literal never reaches a Debug line.
#[test]
fn the_signing_secret_is_never_formatted() {
    let literal = parse(&format!(
        r#"{{"variant":"twilio","origin":"wss://edge.example.com",{SECRET}}}"#
    ))
    .expect("settings");
    let shown = format!("{literal:?} {:?}", literal.signing_secret);
    assert!(!shown.contains("twilio-auth-token"), "{shown}");
}

/// The key an instance judges with, from the secret as resolved.
#[test]
fn the_signing_key_is_trimmed_and_checked_per_variant() {
    assert_eq!(
        &signing_key(Variant::Twilio, b" \ttoken\n").expect("a token")[..],
        b"token"
    );
    assert_eq!(
        signing_key(Variant::Twilio, b"").err(),
        Some("settings.signing_secret: the secret is not set")
    );
    assert_eq!(
        signing_key(Variant::Twilio, b"  ").err(),
        Some("settings.signing_secret: the secret is not set")
    );
    assert_eq!(
        signing_key(Variant::Twilio, b"\xff\xfe").err(),
        Some("settings.signing_secret: the secret is not UTF-8")
    );
    let standard = |secret: &[u8]| signing_key(Variant::StandardWebhooks, secret);
    let with_prefix = standard(b"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").expect("a secret");
    let bare = standard(b" MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw\n").expect("the same secret");
    assert_eq!(&with_prefix[..], &bare[..]);
    assert_eq!(with_prefix.len(), 24);
    for bad in [&b"whsec_%%%"[..], b"whsec_", b"!"] {
        assert!(standard(bad).is_err(), "{bad:?}");
    }
}

/// An explicit port is validated without changing the authority that is signed.
#[test]
fn twilio_origin_ports_are_validated_without_changing_signed_authorities() {
    for origin in [
        "https://host:",
        "wss://host:abc",
        "https://[::1]:",
        "wss://[::1]:abc",
    ] {
        // None of these origins holds a character JSON escapes.
        let settings =
            format!(r#"{{"variant":"twilio","origin":"{origin}","signing_secret":"t"}}"#);
        assert!(parse(&settings).is_err(), "{origin}");
    }
    for origin in [
        "https://host",
        "https://host:443",
        "ws://host:80",
        "wss://host:443",
        "wss://host:8443",
        "https://[::1]",
        "wss://[2001:db8::1]:443",
        "https://userinfo@host",
    ] {
        // None of these origins holds a character JSON escapes.
        let settings =
            format!(r#"{{"variant":"twilio","origin":"{origin}","signing_secret":"t"}}"#);
        let parsed = parse(&settings).expect("a valid authority");
        assert_eq!(parsed.origin.as_deref(), Some(origin), "kept as written");
    }
}

/// The other spelling of the origin Twilio's reference validators accept: the scheme's default port
/// added when absent, removed when present, and nothing otherwise.
#[test]
fn the_twilio_url_is_also_tried_with_the_default_port_added_or_removed() {
    let toggled = config::origin_with_default_port_toggled;
    assert_eq!(
        toggled("https://h.example").as_deref(),
        Some("https://h.example:443")
    );
    assert_eq!(
        toggled("https://h.example:443").as_deref(),
        Some("https://h.example")
    );
    assert_eq!(
        toggled("http://h.example").as_deref(),
        Some("http://h.example:80")
    );
    assert_eq!(
        toggled("http://h.example:80").as_deref(),
        Some("http://h.example")
    );
    assert_eq!(
        toggled("wss://h.example").as_deref(),
        Some("wss://h.example:443")
    );
    assert_eq!(
        toggled("ws://h.example:80").as_deref(),
        Some("ws://h.example")
    );
    assert_eq!(
        toggled("https://u@h.example").as_deref(),
        Some("https://u@h.example:443")
    );
    assert_eq!(
        toggled("https://[::1]").as_deref(),
        Some("https://[::1]:443")
    );
    assert_eq!(
        toggled("https://[::1]:443").as_deref(),
        Some("https://[::1]")
    );
    // Mixed-case schemes keep their spelling and their default.
    assert_eq!(toggled("HTTPS://host").as_deref(), Some("HTTPS://host:443"));
    assert_eq!(
        toggled("HtTp://user@host:80").as_deref(),
        Some("HtTp://user@host")
    );
    assert_eq!(toggled("WsS://[::1]").as_deref(), Some("WsS://[::1]:443"));
    assert_eq!(
        toggled("wSs://[2001:db8::1]:443").as_deref(),
        Some("wSs://[2001:db8::1]")
    );
    // An explicit non-default port, a scheme with no default, and a non-origin have no toggle.
    assert_eq!(toggled("https://h.example:8443"), None);
    assert_eq!(toggled("http://h.example:443"), None);
    assert_eq!(toggled("gopher://h.example"), None);
    assert_eq!(toggled("not an origin"), None);
}
