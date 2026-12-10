// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `webhook-signature` auth as a droppable `kind: auth` plugin: the logic crate exposes only its
//! `PLUGIN` header, exported here as this image's ONE symbol, `busbar_plugin` (`export!`, whose one
//! `#[unsafe(no_mangle)]` attribute expands inside the SDK crate, so this crate forbids `unsafe_code`,
//! as does the logic crate, which holds no `unsafe` and exports nothing, so a build that
//! links it carries no symbol).
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_auth_webhook_signature::PLUGIN);
