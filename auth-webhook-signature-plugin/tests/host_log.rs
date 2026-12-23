// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The lines the image writes to the host's log, driven through its real `open` and `verify` entries.

mod golden;

use std::cell::RefCell;

use busbar_plugin_sdk::host::level;
use busbar_plugin_sdk::host_side::host_vt::{set_log_level, set_log_sink};
use golden::AuthCall;

thread_local! {
    /// The host calls the sink on the thread that runs the entry, so each test sees its own lines only.
    static LINES: RefCell<Vec<(u32, String)>> = const { RefCell::new(Vec::new()) };
}

fn sink(_slot: Option<u32>, level: u32, _error: u32, msg: &str) {
    LINES.with_borrow_mut(|lines| lines.push((level, msg.to_owned())));
}

fn logged(settings: &str, calls: &[AuthCall<'_>]) -> Vec<(u32, String)> {
    set_log_sink(sink);
    set_log_level(level::INFO);
    LINES.with_borrow_mut(Vec::clear);
    let wire = golden::auth(
        &busbar_auth_webhook_signature::PLUGIN,
        settings.as_bytes(),
        calls,
        |_| Vec::new(),
    );
    assert!(wire.contains("\nopen 0 "), "the settings open: {settings}");
    LINES.take()
}

fn call<'a>(headers: &'a [(&'a str, &'a [u8])]) -> AuthCall<'a> {
    AuthCall::Verify {
        method: "GET",
        path: "/hook",
        query: "",
        authority: "edge.example",
        headers,
        body: b"",
        issued: b"",
        flags: 0,
        now_s: 1_700_000_000,
    }
}

#[test]
fn a_rejected_request_is_logged_with_its_variant_subject_and_reason() {
    let twilio = r#"{"variant":"twilio","origin":"https://hooks.example","signing_secret":"tok","subject":"calls"}"#;
    let mismatch: [(&str, &[u8]); 1] = [("x-twilio-signature", b"AAAAAAAAAAAAAAAAAAAAAAAAAAA=")];
    assert_eq!(
        logged(twilio, &[call(&mismatch), call(&[])]),
        [(
            level::INFO,
            r#"webhook-signature: request rejected variant=twilio subject="calls" reason=twilio-mismatch"#
                .to_owned()
        )],
        "one line for the rejection, none for a request that is not this plugin's"
    );
    let standard =
        r#"{"variant":"standard-webhooks","signing_secret":"whsec_aw==","subject":"billing"}"#;
    let partial: [(&str, &[u8]); 1] = [("webhook-id", b"msg_1")];
    assert_eq!(
        logged(standard, &[call(&partial)]),
        [(
            level::INFO,
            r#"webhook-signature: request rejected variant=standard-webhooks subject="billing" reason=partial-headers"#
                .to_owned()
        )]
    );
}

#[test]
fn a_tolerance_over_the_cap_is_warned_about_on_open() {
    let open = |tolerance: u64| {
        logged(
            &format!(
                r#"{{"variant":"standard-webhooks","signing_secret":"whsec_aw==","tolerance_secs":{tolerance}}}"#
            ),
            &[],
        )
    };
    assert_eq!(
        open(43_200),
        [(
            level::WARN,
            "webhook-signature: capping settings.tolerance_secs from 43200 to 43199 seconds"
                .to_owned()
        )]
    );
    assert!(open(43_199).is_empty());
}
