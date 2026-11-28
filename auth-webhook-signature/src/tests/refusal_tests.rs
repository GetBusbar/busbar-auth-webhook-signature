// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::{auth, Fail, Refused};

#[test]
fn rejection_keeps_the_operator_reason() {
    let reason = "test-refusal";
    let failure = Fail::from(Refused::Reject(reason));

    assert_eq!(failure.code(), auth::BAD_CREDENTIAL);
    assert_eq!(failure.text(), reason);
}

/// The stated `D_BODY_MAX` is one mebibyte (was checked through the harness as `body_max()`; the describe item
/// itself is also a case in `testing/conformance/cases.toml`).
#[test]
fn the_stated_body_bound_is_one_mebibyte() {
    assert_eq!(crate::MAX_SIGNED_BODY, 1_048_576);
}
