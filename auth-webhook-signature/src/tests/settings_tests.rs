//! The settings document, the signing-secret shapes and the origin's default-port toggle: the parts of
//! the plugin that need no host. What the signatures do over a request is the SDK auth suite's
//! (`testing/conformance/cases.toml`).

use super::*;

const SECRET: &str = r#""signing_secret":"twilio-auth-token""#;

/// The refusal of a signing secret that is neither a secret reference nor an older literal
/// (DES-WEBHOOK-SIG-5 r3 §3).
const NOT_A_REFERENCE: &str =
    "settings.signing_secret: must be a secret reference ({<secret source>: ...}, \
     bound by core to {\"$secret\": n})";

/// The refusal of a secret, resolved or literal, that is blank.
const NOT_SET: &str = "settings.signing_secret: the secret is not set";

#[test]
fn signing_keys_use_shared_byte_custody_without_a_length_cap() {
    let token = "t".repeat(17 * 1024);
    let key: busbar_plugin_sdk::secure::SecureVec =
        signing_key(Variant::Twilio, token.as_bytes()).expect("a long token");
    assert_eq!(key.as_slice(), token.as_bytes());
    for (encoded, decoded) in [
        (&b"whsec_Zg=="[..], &b"f"[..]),
        (b"Zm8=", b"fo"),
        (b" Zm9v\n", b"foo"),
    ] {
        let key: busbar_plugin_sdk::secure::SecureVec =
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
        ("[]", "settings: must be a JSON object with variant and signing_secret; see the plugin README"),
        (
            r#" ["twilio","wss://edge.example.com"]"#,
            "settings: must be a JSON object with variant and signing_secret; see the plugin README",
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
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":{"$secret":1},"extra":1}"#,
            "settings: an unknown key is set; the keys are `variant`, `origin`, `tolerance_secs`, `subject` and `signing_secret`",
        ),
        (
            r#"{"variant":"standard-webhooks","signing_secret":{"$secret":1},"tolerance_secs":"300"}"#,
            "settings: a value has the wrong type",
        ),
        (
            r#"{"variant":"standard-webhooks","variant":"twilio","signing_secret":{"$secret":1}}"#,
            "settings: a key is set twice",
        ),
        (
            r#"{"variant":"standard-webhooks","signing_secret":{"$secret":1},"tolerance_secs":-1}"#,
            "settings.tolerance_secs: out of range, a count of seconds from 0",
        ),
        (
            r#"{"variant":"standard-webhooks","signing_secret":{"$secret":1},"tolerance_secs":1e400}"#,
            "settings: a number is out of range",
        ),
        (
            r#"{"variant":"twilio","signing_secret":{"$secret":1}}"#,
            "settings.origin: required for `twilio`",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com/","signing_secret":{"$secret":1}}"#,
            "settings.origin: must be scheme://authority, with no path, query or fragment",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":{"$secret":1},"tolerance_secs":1}"#,
            "settings.tolerance_secs: a `standard-webhooks` setting",
        ),
        (
            r#"{"variant":"standard-webhooks","origin":"https://x","signing_secret":{"$secret":1}}"#,
            "settings.origin: a `twilio` setting",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":{"$secret":1},"subject":""}"#,
            "settings.subject: must not be empty",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":""}"#,
            NOT_SET,
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":" \t "}"#,
            NOT_SET,
        ),
        (
            r#"{"variant":"standard-webhooks","signing_secret":"whsec_%%%"}"#,
            "settings.signing_secret: the secret is not a standard-webhooks secret (base64, optionally `whsec_`-prefixed)",
        ),
        (
            r#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":5}"#,
            NOT_A_REFERENCE,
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
            NOT_A_REFERENCE,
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
        r#"{"variant":"twilio","origin":"wss://edge.example.com","signing\u005fsecret":{"$secret":1}}"#,
    )
    .expect("an escaped key is its decoded name");
    assert!(matches!(escaped.signing_secret, Secret::Bound(1)));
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

/// The whole document is judged well-formed before any member is (DES §4.4): a malformed tail
/// outranks an earlier unknown key. The reader never recurses, so a document nested 10,000 deep is
/// refused for what it is (not an object, an unknown key, a wrong type), not a stack overflow.
#[test]
fn the_document_is_judged_well_formed_before_its_members_and_never_recursed_into() {
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    assert_eq!(
        parse(r#"{"x":1,"variant":"#).err(),
        Some("settings: not well-formed JSON")
    );
    assert_eq!(
        parse(&nested(10_000)).err(),
        Some("settings: must be a JSON object with variant and signing_secret; see the plugin README")
    );
    assert_eq!(
        parse(&format!(
            r#"{{"x":{},"variant":"standard-webhooks","signing_secret":{{"$secret":1}}}}"#,
            nested(10_000)
        ))
        .err(),
        Some("settings: an unknown key is set; the keys are `variant`, `origin`, `tolerance_secs`, `subject` and `signing_secret`")
    );
    assert_eq!(
        parse(&format!(
            r#"{{"subject":{},"variant":"standard-webhooks","signing_secret":{{"$secret":1}}}}"#,
            nested(10_000)
        ))
        .err(),
        Some("settings: a value has the wrong type")
    );
    assert_eq!(
        parse(&format!(
            r#"{{"variant":"standard-webhooks","signing_secret":{}}}"#,
            nested(10_000)
        ))
        .err(),
        Some(NOT_A_REFERENCE)
    );
}

/// The canonical shape only (DES-WEBHOOK-SIG-5 r3 §3): `null` is an absent `origin`, `tolerance_secs`
/// or `subject`; a `signing_secret` that is not exactly one `$secret` member holding a `u64` token
/// is not a reference, and a `u64` handle outside 1..=65535 is no reference core issues.
#[test]
fn settings_in_no_canonical_shape_are_refused_with_a_remedy() {
    let twilio = |secret: &str| {
        format!(
            r#"{{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":{secret}}}"#
        )
    };
    for secret in [
        "null",
        "true",
        r#"["t"]"#,
        "{}",
        r#"{"$secret":"1"}"#,
        r#"{"$secret":-1}"#,
        r#"{"$secret":1.0}"#,
        r#"{"$secret":1,"$secret":2}"#,
        r#"{"$secret":null}"#,
    ] {
        assert_eq!(
            parse(&twilio(secret)).err(),
            Some(NOT_A_REFERENCE),
            "{secret}"
        );
    }
    assert_eq!(
        parse(&twilio(r#"{"$secret":4294967296}"#)).err(),
        Some("settings.signing_secret: not a secret reference")
    );
    assert_eq!(
        parse(r#"{"variant":null,"signing_secret":{"$secret":1}}"#).err(),
        Some("settings: a value has the wrong type")
    );
    assert_eq!(
        parse(r#"{"variant":"twilio","origin":null,"signing_secret":{"$secret":1}}"#).err(),
        Some("settings.origin: required for `twilio`")
    );
    let absent = parse(
        r#"{"variant":"standard-webhooks","origin":null,"tolerance_secs":null,"subject":null,"signing_secret":{"$secret":1}}"#,
    )
    .expect("null is an absent member");
    assert_eq!(
        (absent.origin, absent.tolerance_secs, absent.subject),
        (None, None, None)
    );
    for malformed in [
        &br#"{"variant":"twilio","origin":"wss://edge.example.com","signing_secret":{"$secret":1}} x"#[..],
        b"{\"variant\":\"tw\xffilio\",\"signing_secret\":{\"$secret\":1}}",
    ] {
        assert_eq!(
            Settings::parse(malformed).err(),
            Some("settings: not well-formed JSON")
        );
    }
    assert_eq!(
        parse("null").err(),
        Some("settings: must be a JSON object with variant and signing_secret; see the plugin README")
    );
}

/// The signing secret is a bound reference in current settings; older settings hold the secret
/// itself, and are read as the signing key that secret makes (the same key `open` makes from a
/// resolved reference), never refused.
#[test]
fn the_signing_secret_is_a_bound_reference_or_an_older_literal() {
    let bound = parse(
        r#"{"variant":"standard-webhooks","signing_secret":{"$secret":7},"tolerance_secs":0,"subject":" "}"#,
    )
    .expect("a bound reference");
    assert!(matches!(bound.signing_secret, Secret::Bound(7)));
    assert_eq!(bound.variant, Variant::StandardWebhooks);
    assert_eq!(bound.tolerance_secs, Some(0));
    assert_eq!(
        bound.subject.as_deref(),
        Some(" "),
        "whitespace is retained"
    );

    let literal = parse(&format!(
        r#"{{"variant":"twilio","origin":"wss://edge.example.com",{SECRET}}}"#
    ))
    .expect("an older literal is migrated, not refused");
    let Secret::Literal(key) = literal.signing_secret else {
        panic!("a literal is read as a literal");
    };
    assert_eq!(&key[..], b"twilio-auth-token");

    let padded = parse(
        r#"{"variant":"standard-webhooks","signing_secret":" whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw\n"}"#,
    )
    .expect("an older literal");
    let Secret::Literal(key) = padded.signing_secret else {
        panic!("a literal is read as a literal");
    };
    let resolved = signing_key(
        Variant::StandardWebhooks,
        b"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
    )
    .expect("the same secret, resolved");
    assert_eq!(&key[..], &resolved[..]);
}

/// No secret reaches a formatted line: a refused literal's line never quotes it, and an accepted
/// document's Debug shows no document text, a literal secret included.
#[test]
fn the_signing_secret_is_never_formatted() {
    let refused = parse(r#"{"variant":"standard-webhooks","signing_secret":"not%base64%"}"#)
        .expect_err("a literal that is no key is refused");
    assert!(!refused.contains("not%base64%"), "{refused}");
    for settings in [
        r#"{"variant":"twilio","origin":"wss://edge.example.com","subject":"who-sends","signing_secret":{"$secret":9}}"#,
        r#"{"variant":"twilio","origin":"wss://edge.example.com","subject":"who-sends","signing_secret":"twilio-auth-token"}"#,
    ] {
        let shown = format!("{:?}", parse(settings).expect("settings"));
        for text in ["edge.example.com", "who-sends", "9", "twilio-auth-token"] {
            assert!(!shown.contains(text), "{shown}");
        }
    }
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
        let settings = format!(
            r#"{{"variant":"twilio","origin":"{origin}","signing_secret":{{"$secret":1}}}}"#
        );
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
        let settings = format!(
            r#"{{"variant":"twilio","origin":"{origin}","signing_secret":{{"$secret":1}}}}"#
        );
        let parsed = parse(&settings).expect("a valid authority");
        assert_eq!(parsed.origin.as_deref(), Some(origin), "kept as written");
    }
}

/// The other spelling of the origin Twilio's reference validators accept: the scheme's default port
/// added when absent, removed when present, and nothing otherwise.
#[test]
fn the_twilio_url_is_also_tried_with_the_default_port_added_or_removed() {
    let toggled = |origin: &str| config::parts(origin)?.default_port_toggled();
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

#[test]
fn twilio_origin_parts_rejects_unmatched_brackets_and_malformed_origins() {
    for bad in [
        "https://[user@host]",
        "https://user[@host",
        "https://user]@host",
        "https://user[a]@host",
        "https://ho[st]",
        "https://host]",
        "https://[[::1]]",
        "https://[a[b]:443",
        "https://[::1",
        "https://[]",
        "://host",
        "1://host",
        "+://host",
        "ht tp://host",
        "no-scheme",
        "https://",
        "https://user@",
        "https://ho st",
        "https://host\t",
        "https://host\n",
        "https://host\x00",
    ] {
        assert!(config::parts(bad).is_none(), "{bad:?}");
    }

    assert!(config::parts("https://[::1]").is_some());
    assert!(config::parts("https://user@[::1]:443").is_some());
}
