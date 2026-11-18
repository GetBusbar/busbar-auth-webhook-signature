// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Reading the settings document with sonic-rs (DEP-3; DES-WEBHOOK-SIG-5 §4). Boot-time only (`open`
//! and `check`), outside the request-path marker.
//!
//! The document is judged in this order, the first refusal winning:
//! 1. well-formed JSON: sonic-rs's validating skip over the whole document, trailing bytes and UTF-8
//!    included;
//! 2. nesting below [`MAX_DEPTH`], walked through sonic-rs's own strict iterators;
//! 3. one JSON object;
//! 4. its members in document order: an unknown key, a key set twice, then the value's type and
//!    token;
//! 5. a missing `variant`, then a missing `signing_secret`.
//!
//! [`crate::Settings::parse`] then applies the cross-field rules. Every refusal is a
//! `&'static str` naming the field; no parser error text is read or returned, and no value is
//! echoed.

use sonic_rs::{JsonType, JsonValueTrait, LazyValue};

use crate::{Bound, Settings, Variant};

/// The nesting depth refused (the outer container is depth 1), and the text that refuses it: the
/// limit serde_json's recursion check sets.
const MAX_DEPTH: usize = 128;

const NOT_WELL_FORMED: &str = "settings: not well-formed JSON";
const NOT_AN_OBJECT: &str =
    "settings: must be a JSON object with variant and signing_secret; see the plugin README";
const WRONG_TYPE: &str = "settings: a value has the wrong type";
const SET_TWICE: &str = "settings: a key is set twice";
const UNKNOWN_KEY: &str = "settings: an unknown key is set; the keys are `variant`, `origin`, `tolerance_secs`, `subject` and `signing_secret`";
const NUMBER_TOO_BIG: &str = "settings: a number is out of range";
const TOLERANCE_RANGE: &str = "settings.tolerance_secs: out of range, a count of seconds from 0";
const VARIANT_REQUIRED: &str = "settings.variant: required, `twilio` or `standard-webhooks`";
const VARIANT_UNKNOWN: &str = "settings.variant: must be `twilio` or `standard-webhooks`";
const SECRET_REQUIRED: &str = "settings.signing_secret: required";
/// The refusal of a signing secret that is not a reference, with the remedy: the `env` and `file`
/// shorthands are the ones busbar-secret-env and busbar-secret-file declare (DES-WEBHOOK-SIG-5 r3 §3).
const NOT_A_REFERENCE: &str = "settings.signing_secret: must be a secret reference such as {env: NAME} or {file: PATH}; a literal secret is not accepted";

/// The settings document as its members state it; the cross-field rules are the caller's.
///
/// # Errors
/// The refusal line of the first rule the document breaks.
pub(crate) fn read(bytes: &[u8]) -> Result<Settings, &'static str> {
    // Every error of this read is the document's syntax (it reads from memory, into no type), so
    // each one is the same line whatever sonic-rs calls it. The bytes are checked as UTF-8 first:
    // sonic-rs's lazy reader takes its raw text as UTF-8 unchecked (a debug assertion only), so
    // invalid bytes must never reach it.
    let text = std::str::from_utf8(bytes).map_err(|_| NOT_WELL_FORMED)?;
    let document: LazyValue<'_> = sonic_rs::from_str(text).map_err(|_| NOT_WELL_FORMED)?;
    within_depth(document.as_raw_str(), 0)?;
    if document.get_type() != JsonType::Object {
        return Err(NOT_AN_OBJECT);
    }
    members(document.as_raw_str())
}

/// Whether every container in `raw` (one validated JSON value) nests below [`MAX_DEPTH`]. `depth`
/// is the depth of the container holding `raw`.
fn within_depth(raw: &str, depth: usize) -> Result<(), &'static str> {
    match raw.as_bytes().first() {
        Some(b'{') => {
            let depth = deeper(depth)?;
            for entry in sonic_rs::to_object_iter(raw) {
                let (_, value) = entry.map_err(|_| NOT_WELL_FORMED)?;
                within_depth(value.as_raw_str(), depth)?;
            }
            Ok(())
        }
        Some(b'[') => {
            let depth = deeper(depth)?;
            for item in sonic_rs::to_array_iter(raw) {
                let item = item.map_err(|_| NOT_WELL_FORMED)?;
                within_depth(item.as_raw_str(), depth)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn deeper(depth: usize) -> Result<usize, &'static str> {
    let depth = depth + 1;
    if depth >= MAX_DEPTH {
        Err(NOT_WELL_FORMED)
    } else {
        Ok(depth)
    }
}

/// The five keys, each a bit of the seen mask.
const VARIANT: u8 = 1;
const ORIGIN: u8 = 1 << 1;
const TOLERANCE: u8 = 1 << 2;
const SUBJECT: u8 = 1 << 3;
const SECRET: u8 = 1 << 4;

/// The object's members, in document order (every entry, duplicates included; keys decoded).
fn members(raw: &str) -> Result<Settings, &'static str> {
    let mut seen = 0_u8;
    let mut variant = None;
    let mut origin = None;
    let mut tolerance_secs = None;
    let mut subject = None;
    let mut signing_secret = None;
    for entry in sonic_rs::to_object_iter(raw) {
        let (key, value) = entry.map_err(|_| NOT_WELL_FORMED)?;
        let bit = match key.as_ref() {
            "variant" => VARIANT,
            "origin" => ORIGIN,
            "tolerance_secs" => TOLERANCE,
            "subject" => SUBJECT,
            "signing_secret" => SECRET,
            _ => return Err(UNKNOWN_KEY),
        };
        if seen & bit != 0 {
            return Err(SET_TWICE);
        }
        seen |= bit;
        match bit {
            VARIANT => variant = Some(variant_of(&value)?),
            ORIGIN => origin = text_or_absent(&value)?,
            TOLERANCE => tolerance_secs = tolerance_or_absent(&value)?,
            SUBJECT => subject = text_or_absent(&value)?,
            _ => signing_secret = Some(secret_of(&value)?),
        }
    }
    Ok(Settings {
        variant: variant.ok_or(VARIANT_REQUIRED)?,
        origin,
        tolerance_secs,
        subject,
        signing_secret: signing_secret.ok_or(SECRET_REQUIRED)?,
    })
}

fn variant_of(value: &LazyValue<'_>) -> Result<Variant, &'static str> {
    match value.as_str() {
        Some(name) => Variant::named(name).ok_or(VARIANT_UNKNOWN),
        None => Err(WRONG_TYPE),
    }
}

/// A string member, where `null` is the member absent.
fn text_or_absent(value: &LazyValue<'_>) -> Result<Option<String>, &'static str> {
    match value.get_type() {
        JsonType::Null => Ok(None),
        JsonType::String => value
            .as_str()
            .map(|text| Some(text.to_owned()))
            .ok_or(WRONG_TYPE),
        _ => Err(WRONG_TYPE),
    }
}

/// `tolerance_secs`, where `null` is the member absent.
fn tolerance_or_absent(value: &LazyValue<'_>) -> Result<Option<u64>, &'static str> {
    match value.get_type() {
        JsonType::Null => Ok(None),
        JsonType::Number => tolerance(value.as_raw_str()).map(Some),
        _ => Err(WRONG_TYPE),
    }
}

/// A count of seconds from its number token (DES-WEBHOOK-SIG-5 §4.3). The token is read by sonic-rs's
/// typed `u64` reader, the reading the settings schema profile judges with; a token it refuses is
/// answered by its form, never by the reader's error: a negative integer within `i64` is out of
/// the field's range, a fraction or exponent beyond the `f64` range is a number out of range, and
/// anything else (`-0`, a fraction, an integer beyond `u64` or `i64`) has the wrong type.
fn tolerance(token: &str) -> Result<u64, &'static str> {
    if let Ok(seconds) = sonic_rs::from_str::<u64>(token) {
        return Ok(seconds);
    }
    if !token.contains(['.', 'e', 'E']) {
        return if token.parse::<i64>().is_ok_and(|n| n < 0) {
            Err(TOLERANCE_RANGE)
        } else {
            Err(WRONG_TYPE)
        };
    }
    if token.parse::<f64>().is_ok_and(f64::is_infinite) {
        Err(NUMBER_TOO_BIG)
    } else {
        Err(WRONG_TYPE)
    }
}

/// `signing_secret`: a bound reference, an object of exactly one member, `$secret`, holding a `u64`
/// token (its range is [`crate::Settings::parse`]'s). Any other value is refused; a string's text is
/// never read.
fn secret_of(value: &LazyValue<'_>) -> Result<Bound, &'static str> {
    match value.get_type() {
        JsonType::Object => bound(value.as_raw_str()),
        _ => Err(NOT_A_REFERENCE),
    }
}

fn bound(raw: &str) -> Result<Bound, &'static str> {
    let mut members = sonic_rs::to_object_iter(raw);
    let (key, handle) = match members.next() {
        Some(entry) => entry.map_err(|_| NOT_WELL_FORMED)?,
        None => return Err(NOT_A_REFERENCE),
    };
    if members.next().is_some() || key.as_ref() != "$secret" {
        return Err(NOT_A_REFERENCE);
    }
    if handle.get_type() != JsonType::Number {
        return Err(NOT_A_REFERENCE);
    }
    sonic_rs::from_str::<u64>(handle.as_raw_str())
        .map(|handle| Bound { handle })
        .map_err(|_| NOT_A_REFERENCE)
}
