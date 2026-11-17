// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Boot-time settings JSON parser using `sonic-rs`. Returns static field-level errors without echoing input values.

use sonic_rs::{JsonType, JsonValueTrait, LazyValue};

use busbar_plugin_sdk::secure::SecureVec;

use crate::signature::wipe_bytes;
use crate::{Secret, Settings, Variant};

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
const NOT_A_REFERENCE: &str =
    "settings.signing_secret: must be a secret reference ({<secret source>: ...}, \
     bound by core to {\"$secret\": n})";

pub(crate) fn read(bytes: &[u8]) -> Result<Settings, &'static str> {
    // Validate UTF-8 explicitly: sonic-rs's lazy reader assumes valid UTF-8 in release builds.
    let text = std::str::from_utf8(bytes).map_err(|_| NOT_WELL_FORMED)?;
    let document: LazyValue<'_> = sonic_rs::from_str(text).map_err(|_| NOT_WELL_FORMED)?;
    if document.get_type() != JsonType::Object {
        return Err(NOT_AN_OBJECT);
    }
    members(document.as_raw_str())
}

const VARIANT: u8 = 1;
const ORIGIN: u8 = 1 << 1;
const TOLERANCE: u8 = 1 << 2;
const SUBJECT: u8 = 1 << 3;
const SECRET: u8 = 1 << 4;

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

fn tolerance_or_absent(value: &LazyValue<'_>) -> Result<Option<u64>, &'static str> {
    match value.get_type() {
        JsonType::Null => Ok(None),
        JsonType::Number => tolerance(value.as_raw_str()).map(Some),
        _ => Err(WRONG_TYPE),
    }
}

/// Classify non-`u64` number tokens without forwarding parser error text: negative `i64` -> range error,
/// `f64`-overflowing floats -> out-of-range, all other forms -> wrong type.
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

fn secret_of(value: &LazyValue<'_>) -> Result<Secret, &'static str> {
    match value.get_type() {
        JsonType::Object => bound(value.as_raw_str()),
        JsonType::String => secret_text(value.as_raw_str())
            .map(Secret::Literal)
            .ok_or(NOT_A_REFERENCE),
        _ => Err(NOT_A_REFERENCE),
    }
}

/// Decode a JSON string token straight into wiping custody: `LazyValue::as_str` would leave the plaintext of an
/// escaped secret in a freed `String`.
fn secret_text(token: &str) -> Option<SecureVec> {
    let mut rest = token.strip_prefix('"')?.strip_suffix('"')?;
    // No escape is shorter than the UTF-8 it stands for, so this never grows.
    let mut out = SecureVec::with_capacity(rest.len()).ok()?;
    while let Some(at) = rest.find('\\') {
        out.extend(&rest.as_bytes()[..at]).ok()?;
        let kind = *rest.as_bytes().get(at + 1)?;
        rest = rest.get(at + 2..)?;
        let plain = match kind {
            b'"' | b'\\' | b'/' => kind,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'u' => {
                let (decoded, tail) = unicode_escape(rest)?;
                rest = tail;
                let mut cell = [0; 4];
                let pushed = out.extend(decoded.encode_utf8(&mut cell).as_bytes());
                wipe_bytes(&mut cell);
                pushed.ok()?;
                continue;
            }
            _ => return None,
        };
        out.push(plain).ok()?;
    }
    out.extend(rest.as_bytes()).ok()?;
    Some(out)
}

/// The character a `\u` escape names, given the text after its `\u`, and the text after the escape (both halves of
/// a surrogate pair); a lone surrogate is refused.
fn unicode_escape(text: &str) -> Option<(char, &str)> {
    let (first, rest) = hex4(text)?;
    if !(0xd800..=0xdbff).contains(&first) {
        return Some((char::from_u32(first)?, rest));
    }
    let (second, rest) = hex4(rest.strip_prefix("\\u")?)?;
    let low = second.checked_sub(0xdc00).filter(|low| *low < 0x400)?;
    let code = 0x1_0000 + ((first - 0xd800) << 10) + low;
    Some((char::from_u32(code)?, rest))
}

fn hex4(text: &str) -> Option<(u32, &str)> {
    let (digits, rest) = text.split_at_checked(4)?;
    // `from_str_radix` alone would take a leading `+`.
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((u32::from_str_radix(digits, 16).ok()?, rest))
}

fn bound(raw: &str) -> Result<Secret, &'static str> {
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
        .map(Secret::Bound)
        .map_err(|_| NOT_A_REFERENCE)
}
