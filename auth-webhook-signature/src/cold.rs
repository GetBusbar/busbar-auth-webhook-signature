// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold code the request path ([`crate::door`]) calls: the operator's line for a rejected request.

use std::cell::RefCell;
use std::fmt::Write as _;

use busbar_plugin_sdk::host::{level, HostExt};

thread_local! {
    /// This thread's rejection log line, rewritten in place by every [`log_reject`]: a flood of
    /// rejected requests allocates nothing once it has grown to the longest line.
    static LINE: RefCell<String> = const { RefCell::new(String::new()) };
}

/// Log one rejected request at info: the static variant, the public configured subject (escaped as
/// text) and the reason word. Neither the presented signature nor the signing key is logged, and
/// nothing is written when the host does not log at info.
#[cold]
#[inline(never)]
pub(crate) fn log_reject(h: &impl HostExt, variant: &str, subject: &str, reason: &str) {
    if !h.log_enabled(level::INFO) {
        return;
    }
    LINE.with_borrow_mut(|line| {
        line.clear();
        let _ = write!(
            line,
            "webhook-signature: request rejected variant={variant} subject={subject:?} reason={reason}"
        );
        h.log(level::INFO, line);
    });
}
