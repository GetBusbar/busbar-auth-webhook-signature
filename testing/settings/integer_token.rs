// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar settings profile, in addition to JSON Schema 2020-12, and the one place the tests meet
//! `jsonschema` (DEP-3: JSON is sonic-rs; no test names serde_json).
//! Judge only an [`instance`] of the original settings bytes: it reads every number token
//! through sonic-rs's typed reader, the reading the native settings parser uses, so the
//! profile and the parser judge one reading.

use jsonschema::{Keyword, ValidationError, Validator};

/// The JSON value `jsonschema`'s validators judge, named through its own `Json` representation
/// trait (the representation's owned node type) rather than through the crate behind it.
pub type Value = <jsonschema::json::SerdeJson as jsonschema::json::Json>::StringBuffer;

/// `text` (a schema or any document a test states) as a JSON value: sonic-rs's own document,
/// copied node by node into `jsonschema`'s value type. sonic-rs never fills that third-party type
/// itself: with sonic-rs `arbitrary_precision` on, a number would reach it as sonic's exact-number
/// token map (`{"$sonic_rs::private::JsonNumber": "65535"}`) instead of a number (busbar 3605289444:
/// a third-party type is never filled by the exact reader). A number is the first of `u64`, `i64`
/// and `f64` that holds it.
///
/// # Panics
/// When `text` is not JSON: a test states its documents.
#[must_use]
pub fn json(text: &[u8]) -> Value {
    let document: sonic_rs::Value = sonic_rs::from_slice(text).expect("a test states JSON");
    foreign(&document)
}

/// One node of sonic-rs's document as `jsonschema`'s value.
fn foreign(node: &sonic_rs::Value) -> Value {
    use sonic_rs::{JsonContainerTrait, JsonType, JsonValueTrait};
    match node.get_type() {
        JsonType::Null => Value::Null,
        JsonType::Boolean => Value::Bool(node.as_bool() == Some(true)),
        JsonType::Number => match (node.as_u64(), node.as_i64()) {
            (Some(unsigned), _) => Value::from(unsigned),
            (None, Some(signed)) => Value::from(signed),
            (None, None) => Value::from(node.as_f64().expect("a JSON number")),
        },
        JsonType::String => Value::String(node.as_str().unwrap_or_default().to_owned()),
        JsonType::Array => Value::Array(
            node.as_array()
                .map(|items| items.iter().map(foreign).collect())
                .unwrap_or_default(),
        ),
        JsonType::Object => Value::Object(
            node.as_object()
                .map(|members| {
                    members
                        .iter()
                        .map(|(key, value)| (key.to_owned(), foreign(value)))
                        .collect()
                })
                .unwrap_or_default(),
        ),
    }
}

/// The standard JSON Schema 2020-12 validator of `schema`, without the Busbar profile.
///
/// # Errors
/// Refuses an invalid JSON Schema.
pub fn standard(schema: &Value) -> Result<Validator, ValidationError<'static>> {
    jsonschema::validator_for(schema)
}

/// The settings document as the profile judges it.
///
/// Strings, objects and arrays are read as sonic-rs reads them. Each number token is read by
/// sonic-rs's typed reader as `u64`, else `i64`, else `f64`: the first reading a native integer
/// field accepts is the one kept, and a token no integer field accepts stays a non-integer number.
///
/// # Errors
/// Refuses bytes sonic-rs refuses, and a number its typed reader cannot read.
pub fn instance(settings: &[u8]) -> sonic_rs::Result<Value> {
    // Well-formed JSON within sonic-rs's own limits; the walk below relies on it.
    sonic_rs::from_slice::<sonic_rs::Value>(settings)?;
    Tokens {
        text: settings,
        at: 0,
    }
    .value()
}

/// A walk over JSON that sonic-rs has already accepted.
struct Tokens<'t> {
    text: &'t [u8],
    at: usize,
}

impl Tokens<'_> {
    /// The next byte after JSON whitespace.
    fn peek(&mut self) -> u8 {
        while matches!(self.text[self.at], b' ' | b'\t' | b'\n' | b'\r') {
            self.at += 1;
        }
        self.text[self.at]
    }

    fn value(&mut self) -> sonic_rs::Result<Value> {
        Ok(match self.peek() {
            b'{' => {
                self.at += 1;
                let mut object = Vec::new();
                while self.peek() != b'}' {
                    let key = self.string()?;
                    self.peek();
                    self.at += 1; // `:`
                    let value = self.value()?;
                    object.push((key, value));
                    if self.peek() == b',' {
                        self.at += 1;
                    }
                }
                self.at += 1;
                Value::Object(object.into_iter().collect())
            }
            b'[' => {
                self.at += 1;
                let mut array = Vec::new();
                while self.peek() != b']' {
                    array.push(self.value()?);
                    if self.peek() == b',' {
                        self.at += 1;
                    }
                }
                self.at += 1;
                Value::Array(array)
            }
            b'"' => Value::String(self.string()?),
            b't' => self.literal(Value::Bool(true), 4),
            b'f' => self.literal(Value::Bool(false), 5),
            b'n' => self.literal(Value::Null, 4),
            _ => self.number()?,
        })
    }

    fn literal(&mut self, value: Value, len: usize) -> Value {
        self.at += len;
        value
    }

    fn string(&mut self) -> sonic_rs::Result<String> {
        let start = self.at;
        self.at += 1;
        while self.text[self.at] != b'"' {
            self.at += if self.text[self.at] == b'\\' { 2 } else { 1 };
        }
        self.at += 1;
        sonic_rs::from_slice(&self.text[start..self.at])
    }

    fn number(&mut self) -> sonic_rs::Result<Value> {
        let start = self.at;
        while self
            .text
            .get(self.at)
            .is_some_and(|&b| matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
        {
            self.at += 1;
        }
        let token = &self.text[start..self.at];
        if let Ok(unsigned) = sonic_rs::from_slice::<u64>(token) {
            return Ok(Value::from(unsigned));
        }
        if let Ok(signed) = sonic_rs::from_slice::<i64>(token) {
            return Ok(Value::from(signed));
        }
        // The typed reader yields only finite values, so this is always a number.
        sonic_rs::from_slice::<f64>(token).map(Value::from)
    }
}

struct IntegerToken {
    signed: bool,
    nullable: bool,
}

impl<'i> Keyword<'i> for IntegerToken {
    fn validate(&self, instance: &'i Value) -> Result<(), ValidationError<'i>> {
        if self.is_valid(instance) {
            Ok(())
        } else {
            Err(ValidationError::custom("expected a Busbar integer token"))
        }
    }

    fn is_valid(&self, instance: &'i Value) -> bool {
        if instance.is_null() && self.nullable {
            return true;
        }
        if self.signed {
            instance.as_i64().is_some()
        } else {
            instance.as_u64().is_some()
        }
    }
}

/// Compile standard JSON Schema and, when declared, Busbar's integer-token profile.
///
/// # Errors
/// Refuses an unknown profile, a malformed keyword, or an invalid JSON Schema.
pub fn validator(schema: &Value) -> Result<Validator, ValidationError<'_>> {
    let profile = match schema.get("x-busbar-settings-profile") {
        None => false,
        Some(value) if value.as_str() == Some("integer-token-v1") => true,
        Some(_) => return Err(ValidationError::schema("unknown Busbar settings profile")),
    };
    jsonschema::options()
        .with_keyword("x-busbar-integer-token", move |parent, value, _| {
            if !profile {
                return Err(ValidationError::schema(
                    "x-busbar-integer-token requires integer-token-v1 settings profile",
                ));
            }
            let nullable = match parent.get("type") {
                Some(Value::String(kind)) if kind == "integer" => false,
                Some(Value::Array(kinds))
                    if kinds.iter().any(|kind| kind.as_str() == Some("integer"))
                        && kinds
                            .iter()
                            .all(|kind| matches!(kind.as_str(), Some("integer" | "null"))) =>
                {
                    kinds.iter().any(|kind| kind.as_str() == Some("null"))
                }
                _ => {
                    return Err(ValidationError::schema(
                        "x-busbar-integer-token requires integer or integer/null type",
                    ))
                }
            };
            let signed = match value.as_str() {
                Some("signed") => true,
                Some("unsigned") => false,
                _ => {
                    return Err(ValidationError::schema(
                        "x-busbar-integer-token must be signed or unsigned",
                    ));
                }
            };
            Ok(Box::new(IntegerToken { signed, nullable }))
        })
        .build(schema)
}

#[cfg(test)]
#[path = "integer_token_tests.rs"]
mod tests;
