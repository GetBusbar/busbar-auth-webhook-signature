// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::auth;

use super::door::exceeds_stated_bound;
use super::signature::Refused;
use super::{Fail, MAX_SIGNED_BODY};

#[test]
fn rejection_keeps_the_operator_reason() {
    let reason = "test-refusal";
    let failure = Fail::from(Refused::Reject(reason));

    assert_eq!(failure.code(), auth::BAD_CREDENTIAL);
    assert_eq!(failure.text(), reason);
}

/// The image states one MiB (`D_BODY_MAX`, checked in the conformance cases); a body of exactly that
/// size is verified and one byte more is not, whatever its signature.
#[test]
fn a_body_over_the_stated_bound_is_never_verified() {
    assert_eq!(MAX_SIGNED_BODY, 1_048_576);
    assert!(!exceeds_stated_bound(0));
    assert!(!exceeds_stated_bound(1_048_576));
    assert!(exceeds_stated_bound(1_048_577));
}
