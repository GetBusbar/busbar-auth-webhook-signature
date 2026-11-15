// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The door's Statement, judged through the safe test host (`busbar_plugin_test`): the profile the
//! conformance run asked for, the Statement declaring no needs, and a door that restates its
//! version refused against the honest row.

use busbar_plugin_test::{rendering_of, Auth, Host, Image, LoadError, Mutant, Refused};

#[test]
fn conformance_honors_the_requested_release_profile() {
    assert!(!(cfg!(debug_assertions) && std::env::var_os("BUSBAR_EXPECT_RELEASE").is_some()));
}

#[test]
fn declared_needs_match_the_real_statement() {
    let bytes = rendering_of(busbar_auth_webhook_signature::door).unwrap();
    assert!(busbar_contract::abi::mechanism::rendering::read(&bytes)
        .unwrap()
        .needs
        .is_empty());
    assert!(!include_str!("../../auth-webhook-signature/declares.json").contains("\"needs\""));
}

#[test]
fn a_restated_version_does_not_match_the_honest_row() {
    let host = Host::new(busbar_contract::services::test_caller_binding());
    let restated = Mutant::of(busbar_auth_webhook_signature::door).version("0.0.0-wrong-version");
    assert_eq!(
        host.open(
            Image::<Auth>::mutant_as(restated, busbar_auth_webhook_signature::door),
            "restated-version",
            b"{}",
        )
        .err(),
        Some(Refused::Load(LoadError::StatementMismatch))
    );
}
