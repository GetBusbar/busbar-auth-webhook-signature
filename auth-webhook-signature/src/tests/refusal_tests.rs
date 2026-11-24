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
