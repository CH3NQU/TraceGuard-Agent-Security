//! Python ordinary JSON and strict canonical JSON occupy separate value domains.
//! Original HTTP bytes remain separate: none of these functions rewrites a body.
//! Ordinary parsing keeps the last duplicate value; strict parsing rejects every
//! duplicate key and non-finite float. See JSON_COMPATIBILITY.md for hard limits.
use crate::Result;
use serde_json::{Map, Number, Value, json};
use std::{collections::HashMap, fmt, str::FromStr};
use unicode_general_category::{GeneralCategory, get_general_category};

/// Parse ordinary Python JSON semantics for finite numbers and scalar Unicode.
/// Integer tokens stay arbitrary precision; float tokens round once to binary64.
pub fn ordinary(raw: &[u8]) -> Result<Value> {
    ordinary_tree(raw)?.to_value()
}

/// K collector.json_payload fallback preserves undecodable input as display text.
/// Unsupported NaN/Infinity/surrogate inputs also take this fallback; callers must
/// not mistake that known compatibility gap for an equivalent successful parse.
pub fn payload(raw: &[u8]) -> Value {
    ordinary(raw).unwrap_or_else(|_| json!({"raw":String::from_utf8_lossy(raw)}))
}

fn number_text(number: &Number) -> Result<String> {
    let text = number.to_string();
    if text.bytes().any(|b| matches!(b, b'.' | b'e' | b'E')) {
        let value = text.parse::<f64>()?;
        if !value.is_finite() {
            return Err("non-finite Python float is not representable in Value".into());
        }
        Ok(float_text(value))
    } else {
        // CPython 3.12 defaults to sys.int_info.default_max_str_digits == 4300.
        // Arbitrary precision means never rounding a long integer through f64.
        if text.trim_start_matches('-').len() > 4300 {
            return Err("integer exceeds Python default 4300-digit limit".into());
        }
        Ok(if text == "-0" { "0".into() } else { text })
    }
}

/// Ryu supplies shortest round-trippable binary64 digits; CPython presentation
/// uses fixed notation for -4 <= exponent < 16 and an explicit decimal otherwise.
fn float_text(value: f64) -> String {
    if value == 0.0 {
        return if value.is_sign_negative() {
            "-0.0"
        } else {
            "0.0"
        }
        .into();
    }
    let mut buffer = ryu::Buffer::new();
    let rendered = buffer.format_finite(value.abs());
    let (mantissa, explicit_exponent) = match rendered.split_once('e') {
        Some((m, e)) => (m, e.parse::<i32>().expect("Ryu exponent")),
        None => (rendered, 0),
    };
    let before = mantissa.find('.').unwrap_or(mantissa.len()) as i32;
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let zeros = digits.bytes().take_while(|b| *b == b'0').count();
    let exponent = explicit_exponent + before - zeros as i32 - 1;
    let digits = digits[zeros..].trim_end_matches('0');
    let mut out = String::new();
    if value.is_sign_negative() {
        out.push('-');
    }
    if !(-4..16).contains(&exponent) {
        out.push(digits.as_bytes()[0] as char);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if exponent < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", exponent.abs()));
    } else {
        let point = exponent + 1;
        if point <= 0 {
            out.push_str("0.");
            out.extend(std::iter::repeat_n('0', (-point) as usize));
            out.push_str(digits);
        } else if point as usize >= digits.len() {
            out.push_str(digits);
            out.extend(std::iter::repeat_n('0', point as usize - digits.len()));
            out.push_str(".0");
        } else {
            let point = point as usize;
            out.push_str(&digits[..point]);
            out.push('.');
            out.push_str(&digits[point..]);
        }
    }
    out
}

/// Python json.dumps(..., ensure_ascii=False, separators=(',', ':')).
pub fn compact(value: &Value) -> Result<Vec<u8>> {
    encode(value, false, false)
}
/// Ledger uses Python's default ensure_ascii=True; events use compact instead.
pub fn compact_ascii(value: &Value) -> Result<Vec<u8>> {
    encode(value, true, false)
}
/// Canonical task/intent JSON also sorts keys recursively by Unicode code point.
pub fn sorted_compact(value: &Value) -> Result<Vec<u8>> {
    encode(value, false, true)
}
fn encode(value: &Value, ascii: bool, sorted: bool) -> Result<Vec<u8>> {
    let mut output = String::new();
    write_json(value, ascii, sorted, &mut output)?;
    Ok(output.into_bytes())
}
fn write_json(value: &Value, ascii: bool, sorted: bool, output: &mut String) -> Result<()> {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(v) => output.push_str(if *v { "true" } else { "false" }),
        Value::Number(n) => output.push_str(&number_text(n)?),
        Value::String(s) => json_string(s, ascii, output),
        Value::Array(values) => {
            output.push('[');
            for (i, v) in values.iter().enumerate() {
                if i != 0 {
                    output.push(',')
                }
                write_json(v, ascii, sorted, output)?;
            }
            output.push(']');
        }
        Value::Object(values) => {
            output.push('{');
            let mut entries = values.iter().collect::<Vec<_>>();
            if sorted {
                entries.sort_by(|a, b| a.0.cmp(b.0));
            }
            for (i, (key, value)) in entries.into_iter().enumerate() {
                if i != 0 {
                    output.push(',')
                }
                json_string(key, ascii, output);
                output.push(':');
                write_json(value, ascii, sorted, output)?;
            }
            output.push('}');
        }
    }
    Ok(())
}
fn json_string(value: &str, ascii: bool, output: &mut String) {
    output.push('"');
    for c in value.chars() {
        match c {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\u{8}' => output.push_str("\\b"),
            '\u{c}' => output.push_str("\\f"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            c if c < '\u{20}' => output.push_str(&format!("\\u{:04x}", c as u32)),
            c if ascii && c >= '\u{7f}' => {
                let mut units = [0; 2];
                for unit in c.encode_utf16(&mut units) {
                    output.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => output.push(c),
        }
    }
    output.push('"');
}

pub fn python_str(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        _ => python_repr(value),
    }
}
fn python_printable(c: char) -> bool {
    c == ' '
        || !matches!(
            get_general_category(c),
            GeneralCategory::Control
                | GeneralCategory::Format
                | GeneralCategory::Surrogate
                | GeneralCategory::PrivateUse
                | GeneralCategory::Unassigned
                | GeneralCategory::LineSeparator
                | GeneralCategory::ParagraphSeparator
                | GeneralCategory::SpaceSeparator
        )
}
pub fn python_repr(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        Value::Bool(v) => if *v { "True" } else { "False" }.into(),
        Value::String(value) => {
            let quote = if value.contains('\'') && !value.contains('"') {
                '"'
            } else {
                '\''
            };
            let mut out = String::from(quote);
            for c in value.chars() {
                match c {
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c if c == quote => {
                        out.push('\\');
                        out.push(c);
                    }
                    c if !python_printable(c) => {
                        let code = c as u32;
                        if code <= 0xff {
                            out.push_str(&format!("\\x{code:02x}"))
                        } else if code <= 0xffff {
                            out.push_str(&format!("\\u{code:04x}"))
                        } else {
                            out.push_str(&format!("\\U{code:08x}"))
                        }
                    }
                    c => out.push(c),
                }
            }
            out.push(quote);
            out
        }
        Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(python_repr)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Object(values) => format!(
            "{{{}}}",
            values
                .iter()
                .map(|(k, v)| format!(
                    "{}: {}",
                    python_repr(&Value::String(k.clone())),
                    python_repr(v)
                ))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Number(number) => number_text(number).unwrap_or_else(|_| {
            // Value cannot contain NaN/Infinity normally. Overflowing exponent
            // Number constructed by a caller still has a Python repr spelling.
            match number.to_string().parse::<f64>() {
                Ok(n) if n.is_infinite() => {
                    if n.is_sign_negative() { "-inf" } else { "inf" }.into()
                }
                _ => number.to_string(),
            }
        }),
    }
}

/// Strict semantic JSON never shares ordinary duplicate-key acceptance.
/// K decodes semantic input as strict UTF-8 str before json.loads, so BOM and
/// UTF-16/32 detection belong exclusively to the ordinary bytes API.
pub fn strict(raw: &[u8]) -> Result<Value> {
    let text = std::str::from_utf8(raw)?;
    parse_python_text(PythonString::from(text), true)?.to_value()
}

/// Python str stores code points, including lone surrogates. This is deliberately
/// not a Rust String: conversion to UTF-8 is an explicit, fallible output step.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PythonString(Vec<u32>);
impl PythonString {
    pub fn code_points(&self) -> &[u32] {
        &self.0
    }
    pub fn from_code_points(points: Vec<u32>) -> Result<Self> {
        if points.iter().any(|p| *p > 0x10ffff) {
            return Err("Python string code point exceeds Unicode range".into());
        }
        Ok(Self(points))
    }
    pub fn to_utf8(&self) -> Result<String> {
        self.0
            .iter()
            .map(|point| {
                char::from_u32(*point).ok_or_else(|| {
                    "Python string cannot be encoded as strict UTF-8: lone surrogate".into()
                })
            })
            .collect()
    }
    pub fn contains_surrogate(&self) -> bool {
        self.0.iter().any(|p| (0xd800..=0xdfff).contains(p))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn truncate(&mut self, length: usize) {
        self.0.truncate(length);
    }
    pub fn equals_str(&self, scalar: &str) -> bool {
        self.0.iter().copied().eq(scalar.chars().map(u32::from))
    }
    fn push_ascii(&mut self, text: &str) {
        debug_assert!(text.is_ascii());
        self.0.extend(text.bytes().map(u32::from));
    }
}
impl From<&str> for PythonString {
    fn from(value: &str) -> Self {
        Self(value.chars().map(u32::from).collect())
    }
}
impl From<String> for PythonString {
    fn from(value: String) -> Self {
        Self::from(value.as_str())
    }
}

/// Ordinary Python JSON is a separate value domain. No reserved strings, fake
/// serde numbers, or null placeholders stand in for NaN, infinity or surrogates.
#[derive(Clone, Debug, PartialEq)]
pub enum OrdinaryValue {
    Null,
    Bool(bool),
    Integer(String),
    Float(f64),
    String(PythonString),
    Array(Vec<OrdinaryValue>),
    Object(Vec<(PythonString, OrdinaryValue)>),
}
impl OrdinaryValue {
    pub fn object() -> Self {
        Self::Object(Vec::new())
    }
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(items) => items
                .iter()
                .find(|(k, _)| k.equals_str(key))
                .map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Self> {
        match self {
            Self::Object(items) => items
                .iter_mut()
                .find(|(k, _)| k.equals_str(key))
                .map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn insert(&mut self, key: impl Into<PythonString>, value: Self) -> Result<()> {
        let Self::Object(items) = self else {
            return Err("ordinary JSON insertion requires object".into());
        };
        let key = key.into();
        if let Some((_, old)) = items.iter_mut().find(|(k, _)| *k == key) {
            *old = value
        } else {
            items.push((key, value))
        }
        Ok(())
    }
    pub fn as_scalar_str(&self) -> Option<String> {
        if let Self::String(s) = self {
            s.to_utf8().ok()
        } else {
            None
        }
    }
    pub fn as_python_str(&self) -> Option<&PythonString> {
        if let Self::String(s) = self {
            Some(s)
        } else {
            None
        }
    }
    pub fn as_array(&self) -> Option<&[Self]> {
        if let Self::Array(a) = self {
            Some(a)
        } else {
            None
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
    pub fn truthy(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(b) => *b,
            Self::Integer(s) => s != "0" && s != "-0",
            Self::Float(f) => *f != 0.0,
            Self::String(s) => !s.is_empty(),
            Self::Array(a) => !a.is_empty(),
            Self::Object(o) => !o.is_empty(),
        }
    }
    /// Full conversion is allowed only when every value is representable. Use
    /// get(...).to_value() for an explicitly selected security field instead of
    /// discarding unsupported unrelated payload values or silently coercing them.
    pub fn to_value(&self) -> Result<Value> {
        match self {
            Self::Null => Ok(Value::Null),
            Self::Bool(b) => Ok(Value::Bool(*b)),
            Self::Integer(s) => {
                validate_integer(s)?;
                Ok(Value::Number(Number::from_str(if s == "-0" {
                    "0"
                } else {
                    s
                })?))
            }
            Self::Float(f) => {
                if !f.is_finite() {
                    return Err("non-finite ordinary float cannot enter strict Value domain".into());
                }
                Ok(Value::Number(Number::from_str(&float_text(*f))?))
            }
            Self::String(s) => Ok(Value::String(s.to_utf8()?)),
            Self::Array(a) => Ok(Value::Array(
                a.iter().map(Self::to_value).collect::<Result<_>>()?,
            )),
            Self::Object(o) => {
                let mut map = Map::new();
                for (k, v) in o {
                    map.insert(k.to_utf8()?, v.to_value()?);
                }
                Ok(Value::Object(map))
            }
        }
    }
    pub fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::Null => Ok(Self::Null),
            Value::Bool(b) => Ok(Self::Bool(*b)),
            Value::String(s) => Ok(Self::String(s.as_str().into())),
            Value::Number(n) => ordinary_tree(n.to_string().as_bytes()),
            Value::Array(a) => Ok(Self::Array(
                a.iter().map(Self::from_value).collect::<Result<_>>()?,
            )),
            Value::Object(o) => Ok(Self::Object(
                o.iter()
                    .map(|(k, v)| Ok((k.as_str().into(), Self::from_value(v)?)))
                    .collect::<Result<_>>()?,
            )),
        }
    }
    /// A disposable view only for detector/policy rules that inspect strings.
    /// Non-finite numeric leaves are irrelevant to those rules and become null.
    /// This projection MUST NOT be persisted or used for identity, task binding,
    /// equality, tool schemas, canonical encoding or authorization snapshots.
    /// Surrogate strings fail rather than disappearing from security inspection.
    pub fn scalar_rule_projection(&self) -> Result<Value> {
        match self {
            Self::Float(f) if !f.is_finite() => Ok(Value::Null),
            Self::Array(a) => Ok(Value::Array(
                a.iter()
                    .map(Self::scalar_rule_projection)
                    .collect::<Result<_>>()?,
            )),
            Self::Object(o) => {
                let mut map = Map::new();
                for (k, v) in o {
                    map.insert(k.to_utf8()?, v.scalar_rule_projection()?);
                }
                Ok(Value::Object(map))
            }
            other => other.to_value(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrdinaryJsonErrorKind {
    Syntax,
    Encoding,
    IntegerLimit,
    NestingLimit,
}
#[derive(Debug)]
pub struct OrdinaryJsonError {
    pub kind: OrdinaryJsonErrorKind,
    message: String,
}
impl fmt::Display for OrdinaryJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for OrdinaryJsonError {}
fn ordinary_error(
    kind: OrdinaryJsonErrorKind,
    message: impl Into<String>,
) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(OrdinaryJsonError {
        kind,
        message: message.into(),
    })
}

fn validate_integer(text: &str) -> Result<()> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return Err("invalid ordinary integer token".into());
    }
    if digits.len() > 4300 {
        return Err(ordinary_error(
            OrdinaryJsonErrorKind::IntegerLimit,
            "integer exceeds Python default 4300-digit limit",
        ));
    }
    Ok(())
}

/// Decode the encodings json.loads(bytes) detects, using Python surrogatepass.
/// UTF-8 overlong encodings, out-of-range code points and malformed sequences
/// remain errors; only the surrogate scalar exclusion is deliberately relaxed.
fn decode_python_bytes(raw: &[u8]) -> Result<PythonString> {
    let (width, little, start) = if raw.starts_with(b"\x00\x00\xfe\xff") {
        (4, false, 4)
    } else if raw.starts_with(b"\xff\xfe\x00\x00") {
        (4, true, 4)
    } else if raw.starts_with(b"\xfe\xff") {
        (2, false, 2)
    } else if raw.starts_with(b"\xff\xfe") {
        (2, true, 2)
    } else if raw.starts_with(b"\xef\xbb\xbf") {
        (1, false, 3)
    } else if raw.len() >= 4 && raw[0] == 0 {
        (if raw[1] == 0 { 4 } else { 2 }, false, 0)
    } else if raw.len() >= 4 && raw[1] == 0 {
        (if raw[2] == 0 && raw[3] == 0 { 4 } else { 2 }, true, 0)
    } else if raw.len() == 2 && raw[0] == 0 {
        (2, false, 0)
    } else if raw.len() == 2 && raw[1] == 0 {
        (2, true, 0)
    } else {
        (1, false, 0)
    };
    let raw = &raw[start..];
    let mut points = Vec::new();
    match width {
        4 => {
            if raw.len() % 4 != 0 {
                return Err("incomplete UTF-32 input".into());
            }
            for bytes in raw.chunks_exact(4) {
                let unit = [bytes[0], bytes[1], bytes[2], bytes[3]];
                let value = if little {
                    u32::from_le_bytes(unit)
                } else {
                    u32::from_be_bytes(unit)
                };
                if value > 0x10ffff {
                    return Err("UTF-32 code point exceeds Unicode range".into());
                }
                points.push(value);
            }
        }
        2 => {
            if raw.len() % 2 != 0 {
                return Err("incomplete UTF-16 input".into());
            }
            let units = raw
                .chunks_exact(2)
                .map(|s| {
                    if little {
                        u16::from_le_bytes([s[0], s[1]])
                    } else {
                        u16::from_be_bytes([s[0], s[1]])
                    }
                })
                .collect::<Vec<_>>();
            let mut i = 0;
            while i < units.len() {
                let high = units[i] as u32;
                i += 1;
                if (0xd800..=0xdbff).contains(&high)
                    && i < units.len()
                    && (0xdc00..=0xdfff).contains(&units[i])
                {
                    let low = units[i] as u32;
                    i += 1;
                    points.push(0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00));
                } else {
                    points.push(high)
                }
            }
        }
        _ => {
            let mut i = 0;
            while i < raw.len() {
                let b = raw[i];
                let (length, min, mut point) = match b {
                    0x00..=0x7f => (1, 0, b as u32),
                    0xc2..=0xdf => (2, 0x80, (b & 0x1f) as u32),
                    0xe0..=0xef => (3, 0x800, (b & 0x0f) as u32),
                    0xf0..=0xf4 => (4, 0x10000, (b & 7) as u32),
                    _ => return Err("invalid UTF-8 JSON input".into()),
                };
                if i + length > raw.len() {
                    return Err("incomplete UTF-8 JSON input".into());
                }
                for byte in &raw[i + 1..i + length] {
                    if byte & 0xc0 != 0x80 {
                        return Err("invalid UTF-8 continuation".into());
                    }
                    point = (point << 6) | u32::from(byte & 0x3f)
                }
                if point < min || point > 0x10ffff {
                    return Err("invalid UTF-8 code point".into());
                }
                points.push(point);
                i += length;
            }
        }
    }
    Ok(PythonString(points))
}

struct OrdinaryParser<'a> {
    input: &'a [u32],
    position: usize,
    reject_duplicates: bool,
}
impl OrdinaryParser<'_> {
    fn peek(&self) -> Option<u32> {
        self.input.get(self.position).copied()
    }
    fn whitespace(&mut self) {
        while self
            .peek()
            .is_some_and(|c| matches!(c, 0x20 | 0x09 | 0x0a | 0x0d))
        {
            self.position += 1
        }
    }
    fn consume(&mut self, c: u32) -> bool {
        if self.peek() == Some(c) {
            self.position += 1;
            true
        } else {
            false
        }
    }
    fn literal(&mut self, text: &str) -> bool {
        let end = self.position + text.len();
        if self
            .input
            .get(self.position..end)
            .is_some_and(|p| p.iter().copied().eq(text.bytes().map(u32::from)))
        {
            self.position = end;
            true
        } else {
            false
        }
    }
    fn value(&mut self, depth: usize) -> Result<OrdinaryValue> {
        if depth > 1000 {
            return Err(ordinary_error(
                OrdinaryJsonErrorKind::NestingLimit,
                "ordinary JSON exceeds 1000-level nesting bound",
            ));
        }
        self.whitespace();
        match self.peek() {
            Some(0x22) => Ok(OrdinaryValue::String(self.string()?)),
            Some(0x7b) => {
                self.position += 1;
                self.whitespace();
                let mut entries: Vec<(PythonString, OrdinaryValue)> = Vec::new();
                let mut positions: HashMap<PythonString, usize> = HashMap::new();
                if self.consume(0x7d) {
                    return Ok(OrdinaryValue::Object(entries));
                }
                loop {
                    self.whitespace();
                    let key = self.string()?;
                    let previous = positions.get(&key).copied();
                    if self.reject_duplicates && previous.is_some() {
                        return Err("duplicate JSON key".into());
                    }
                    self.whitespace();
                    if !self.consume(0x3a) {
                        return Err("JSON object expects colon".into());
                    }
                    let value = self.value(depth + 1)?;
                    if let Some(index) = previous {
                        entries[index].1 = value
                    } else {
                        positions.insert(key.clone(), entries.len());
                        entries.push((key, value));
                    }
                    self.whitespace();
                    if self.consume(0x7d) {
                        break;
                    }
                    if !self.consume(0x2c) {
                        return Err("JSON object expects comma".into());
                    }
                }
                Ok(OrdinaryValue::Object(entries))
            }
            Some(0x5b) => {
                self.position += 1;
                self.whitespace();
                let mut values = Vec::new();
                if self.consume(0x5d) {
                    return Ok(OrdinaryValue::Array(values));
                }
                loop {
                    values.push(self.value(depth + 1)?);
                    self.whitespace();
                    if self.consume(0x5d) {
                        break;
                    }
                    if !self.consume(0x2c) {
                        return Err("JSON array expects comma".into());
                    }
                }
                Ok(OrdinaryValue::Array(values))
            }
            Some(0x6e) if self.literal("null") => Ok(OrdinaryValue::Null),
            Some(0x74) if self.literal("true") => Ok(OrdinaryValue::Bool(true)),
            Some(0x66) if self.literal("false") => Ok(OrdinaryValue::Bool(false)),
            Some(0x4e) if self.literal("NaN") => Ok(OrdinaryValue::Float(f64::NAN)),
            Some(0x49) if self.literal("Infinity") => Ok(OrdinaryValue::Float(f64::INFINITY)),
            Some(0x2d) if self.literal("-Infinity") => Ok(OrdinaryValue::Float(f64::NEG_INFINITY)),
            Some(0x2d | 0x30..=0x39) => self.number(),
            _ => Err("invalid ordinary JSON value".into()),
        }
    }
    fn hex4(&self, position: usize) -> Option<u32> {
        let mut point = 0;
        for digit in self.input.get(position..position + 4)? {
            point = (point << 4)
                | match *digit {
                    0x30..=0x39 => digit - 0x30,
                    0x41..=0x46 => digit - 0x41 + 10,
                    0x61..=0x66 => digit - 0x61 + 10,
                    _ => return None,
                };
        }
        Some(point)
    }
    fn string(&mut self) -> Result<PythonString> {
        if !self.consume(0x22) {
            return Err("JSON string expects opening quote".into());
        }
        let mut output = Vec::new();
        loop {
            let point = self.peek().ok_or("unterminated JSON string")?;
            self.position += 1;
            match point {
                0x22 => return Ok(PythonString(output)),
                0x00..=0x1f => return Err("unescaped JSON control character".into()),
                0x5c => {
                    let escape = self.peek().ok_or("unterminated JSON escape")?;
                    self.position += 1;
                    let code = match escape {
                        0x22 | 0x5c | 0x2f => escape,
                        0x62 => 8,
                        0x66 => 12,
                        0x6e => 10,
                        0x72 => 13,
                        0x74 => 9,
                        0x75 => {
                            let high = self
                                .hex4(self.position)
                                .ok_or("invalid JSON Unicode escape")?;
                            self.position += 4;
                            if (0xd800..=0xdbff).contains(&high)
                                && self.input.get(self.position..self.position + 2)
                                    == Some(&[0x5c, 0x75])
                            {
                                if let Some(low) = self
                                    .hex4(self.position + 2)
                                    .filter(|low| (0xdc00..=0xdfff).contains(low))
                                {
                                    self.position += 6;
                                    0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00)
                                } else {
                                    high
                                }
                            } else {
                                high
                            }
                        }
                        _ => return Err("invalid JSON escape".into()),
                    };
                    output.push(code);
                }
                _ => output.push(point),
            }
        }
    }
    fn number(&mut self) -> Result<OrdinaryValue> {
        let start = self.position;
        self.consume(0x2d);
        if !self.consume(0x30) {
            if !self.peek().is_some_and(|p| (0x31..=0x39).contains(&p)) {
                return Err("JSON number expects digit".into());
            }
            while self.peek().is_some_and(|p| (0x30..=0x39).contains(&p)) {
                self.position += 1
            }
        }
        let mut floating = false;
        if self.consume(0x2e) {
            floating = true;
            let digits = self.position;
            while self.peek().is_some_and(|p| (0x30..=0x39).contains(&p)) {
                self.position += 1
            }
            if digits == self.position {
                return Err("JSON fraction expects digit".into());
            }
        }
        if self.consume(0x65) || self.consume(0x45) {
            floating = true;
            if !self.consume(0x2b) {
                self.consume(0x2d);
            }
            let digits = self.position;
            while self.peek().is_some_and(|p| (0x30..=0x39).contains(&p)) {
                self.position += 1
            }
            if digits == self.position {
                return Err("JSON exponent expects digit".into());
            }
        }
        let token = self.input[start..self.position]
            .iter()
            .map(|c| *c as u8 as char)
            .collect::<String>();
        if floating {
            Ok(OrdinaryValue::Float(token.parse::<f64>()?))
        } else {
            validate_integer(&token)?;
            Ok(OrdinaryValue::Integer(if token == "-0" {
                "0".into()
            } else {
                token
            }))
        }
    }
}
/// Parse the full ordinary Python JSON value domain, including special floats.
pub fn ordinary_tree(raw: &[u8]) -> Result<OrdinaryValue> {
    parse_tree(raw, false)
}
fn parse_tree(raw: &[u8], reject_duplicates: bool) -> Result<OrdinaryValue> {
    let text = decode_python_bytes(raw)
        .map_err(|e| ordinary_error(OrdinaryJsonErrorKind::Encoding, e.to_string()))?;
    parse_python_text(text, reject_duplicates)
}
fn parse_python_text(text: PythonString, reject_duplicates: bool) -> Result<OrdinaryValue> {
    let mut parser = OrdinaryParser {
        input: &text.0,
        position: 0,
        reject_duplicates,
    };
    let value = parser.value(0).map_err(|e| {
        if e.downcast_ref::<OrdinaryJsonError>().is_some() {
            e
        } else {
            ordinary_error(OrdinaryJsonErrorKind::Syntax, e.to_string())
        }
    })?;
    parser.whitespace();
    if parser.position != parser.input.len() {
        return Err(ordinary_error(
            OrdinaryJsonErrorKind::Syntax,
            "trailing data after ordinary JSON value",
        ));
    }
    Ok(value)
}
/// Valid Python JSON never becomes a raw fallback merely because Value is narrow.
/// Like K json_payload, only encoding/syntax errors fall back; integer-conversion
/// and recursion-limit errors propagate instead of becoming an innocent payload.
pub fn payload_tree(raw: &[u8]) -> Result<OrdinaryValue> {
    match ordinary_tree(raw) {
        Ok(value) => Ok(value),
        Err(error)
            if error.downcast_ref::<OrdinaryJsonError>().is_some_and(|e| {
                matches!(
                    e.kind,
                    OrdinaryJsonErrorKind::Syntax | OrdinaryJsonErrorKind::Encoding
                )
            }) =>
        {
            Ok(OrdinaryValue::Object(vec![(
                "raw".into(),
                OrdinaryValue::String(String::from_utf8_lossy(raw).into_owned().into()),
            )]))
        }
        Err(error) => Err(error),
    }
}

fn special_float_text(value: f64, repr: bool) -> String {
    if value.is_nan() {
        if repr { "nan" } else { "NaN" }.into()
    } else if value == f64::INFINITY {
        if repr { "inf" } else { "Infinity" }.into()
    } else if value == f64::NEG_INFINITY {
        if repr { "-inf" } else { "-Infinity" }.into()
    } else {
        float_text(value)
    }
}
fn tree_json_string(value: &PythonString, ascii: bool, output: &mut PythonString) {
    output.push_ascii("\"");
    for &point in &value.0 {
        match point {
            0x22 => output.push_ascii("\\\""),
            0x5c => output.push_ascii("\\\\"),
            8 => output.push_ascii("\\b"),
            12 => output.push_ascii("\\f"),
            10 => output.push_ascii("\\n"),
            13 => output.push_ascii("\\r"),
            9 => output.push_ascii("\\t"),
            0..=0x1f => output.push_ascii(&format!("\\u{point:04x}")),
            point if ascii && point >= 0x7f => {
                if point <= 0xffff {
                    output.push_ascii(&format!("\\u{point:04x}"))
                } else {
                    let code = point - 0x10000;
                    let high = 0xd800 + (code >> 10);
                    let low = 0xdc00 + (code & 0x3ff);
                    output.push_ascii(&format!("\\u{high:04x}\\u{low:04x}"))
                }
            }
            point => output.0.push(point),
        }
    }
    output.push_ascii("\"");
}
fn write_tree(
    value: &OrdinaryValue,
    ascii: bool,
    sort_keys: bool,
    output: &mut PythonString,
    depth: usize,
) -> Result<()> {
    if depth > 1000 {
        return Err("ordinary JSON output exceeds 1000-level nesting bound".into());
    }
    match value {
        OrdinaryValue::Null => output.push_ascii("null"),
        OrdinaryValue::Bool(v) => output.push_ascii(if *v { "true" } else { "false" }),
        OrdinaryValue::Integer(token) => {
            validate_integer(token)?;
            output.push_ascii(if token == "-0" { "0" } else { token })
        }
        OrdinaryValue::Float(value) => output.push_ascii(&special_float_text(*value, false)),
        OrdinaryValue::String(s) => tree_json_string(s, ascii, output),
        OrdinaryValue::Array(values) => {
            output.push_ascii("[");
            for (i, v) in values.iter().enumerate() {
                if i != 0 {
                    output.push_ascii(",")
                }
                write_tree(v, ascii, sort_keys, output, depth + 1)?;
            }
            output.push_ascii("]");
        }
        OrdinaryValue::Object(values) => {
            output.push_ascii("{");
            let mut entries = values.iter().collect::<Vec<_>>();
            if sort_keys {
                entries.sort_by(|a, b| a.0.cmp(&b.0))
            }
            for (i, (key, value)) in entries.into_iter().enumerate() {
                if i != 0 {
                    output.push_ascii(",")
                }
                tree_json_string(key, ascii, output);
                output.push_ascii(":");
                write_tree(value, ascii, sort_keys, output, depth + 1)?;
            }
            output.push_ascii("}");
        }
    }
    Ok(())
}
/// Python json.dumps produces a Python string before any UTF-8 output is attempted.
pub fn dumps_tree(
    value: &OrdinaryValue,
    ensure_ascii: bool,
    sort_keys: bool,
) -> Result<PythonString> {
    let mut output = PythonString::default();
    write_tree(value, ensure_ascii, sort_keys, &mut output, 0)?;
    Ok(output)
}
pub fn compact_tree(value: &OrdinaryValue, ensure_ascii: bool) -> Result<Vec<u8>> {
    Ok(dumps_tree(value, ensure_ascii, false)?
        .to_utf8()?
        .into_bytes())
}
pub fn sorted_compact_tree(value: &OrdinaryValue, ensure_ascii: bool) -> Result<Vec<u8>> {
    Ok(dumps_tree(value, ensure_ascii, true)?
        .to_utf8()?
        .into_bytes())
}
pub fn python_str_tree(value: &OrdinaryValue) -> PythonString {
    match value {
        OrdinaryValue::String(s) => s.clone(),
        _ => python_repr_tree(value),
    }
}
pub fn python_repr_tree(value: &OrdinaryValue) -> PythonString {
    let mut output = PythonString::default();
    match value {
        OrdinaryValue::Null => output.push_ascii("None"),
        OrdinaryValue::Bool(v) => output.push_ascii(if *v { "True" } else { "False" }),
        OrdinaryValue::Integer(token) => output.push_ascii(if token == "-0" { "0" } else { token }),
        OrdinaryValue::Float(value) => output.push_ascii(&special_float_text(*value, true)),
        OrdinaryValue::String(value) => {
            let quote = if value.0.contains(&0x27) && !value.0.contains(&0x22) {
                0x22
            } else {
                0x27
            };
            output.0.push(quote);
            for &point in &value.0 {
                match point {
                    0x5c => output.push_ascii("\\\\"),
                    10 => output.push_ascii("\\n"),
                    13 => output.push_ascii("\\r"),
                    9 => output.push_ascii("\\t"),
                    point if point == quote => {
                        output.0.push(0x5c);
                        output.0.push(point)
                    }
                    point if !char::from_u32(point).is_some_and(python_printable) => {
                        if point <= 0xff {
                            output.push_ascii(&format!("\\x{point:02x}"))
                        } else if point <= 0xffff {
                            output.push_ascii(&format!("\\u{point:04x}"))
                        } else {
                            output.push_ascii(&format!("\\U{point:08x}"))
                        }
                    }
                    point => output.0.push(point),
                }
            }
            output.0.push(quote);
        }
        OrdinaryValue::Array(values) => {
            output.push_ascii("[");
            for (i, v) in values.iter().enumerate() {
                if i != 0 {
                    output.push_ascii(", ")
                }
                output.0.extend(python_repr_tree(v).0)
            }
            output.push_ascii("]");
        }
        OrdinaryValue::Object(values) => {
            output.push_ascii("{");
            for (i, (key, value)) in values.iter().enumerate() {
                if i != 0 {
                    output.push_ascii(", ")
                }
                output
                    .0
                    .extend(python_repr_tree(&OrdinaryValue::String(key.clone())).0);
                output.push_ascii(": ");
                output.0.extend(python_repr_tree(value).0)
            }
            output.push_ascii("}");
        }
    }
    output
}

/// Equality for values originating from default Python json.loads. Object key
/// order is irrelevant, bool/int/float share Python numeric equality, and the
/// json module's singleton NaN compares identically inside containers (while a
/// direct scalar NaN comparison is false). This does not model arbitrary Python
/// objects or distinct NaNs created outside json.loads.
pub fn python_equal_tree(left: &OrdinaryValue, right: &OrdinaryValue) -> bool {
    fn integer_float(integer: &str, float: f64) -> bool {
        if !float.is_finite() || float.fract() != 0.0 {
            return false;
        }
        if float == 0.0 {
            return integer == "0" || integer == "-0";
        }
        // Fixed formatting of an integral binary64 emits its exact integer,
        // avoiding lossy int->f64 conversion above the 53-bit precision boundary.
        integer == format!("{float:.0}")
    }
    fn equal(a: &OrdinaryValue, b: &OrdinaryValue, in_container: bool) -> bool {
        use OrdinaryValue::*;
        match (a, b) {
            (Null, Null) => true,
            (Bool(a), Bool(b)) => a == b,
            (Integer(a), Integer(b)) => {
                a == b || matches!((a.as_str(), b.as_str()), ("0", "-0") | ("-0", "0"))
            }
            (Float(a), Float(b)) => a == b || (in_container && a.is_nan() && b.is_nan()),
            (Integer(a), Float(b)) | (Float(b), Integer(a)) => integer_float(a, *b),
            (Bool(a), Integer(b)) | (Integer(b), Bool(a)) => {
                if *a {
                    b == "1"
                } else {
                    b == "0" || b == "-0"
                }
            }
            (Bool(a), Float(b)) | (Float(b), Bool(a)) => *b == if *a { 1.0 } else { 0.0 },
            (String(a), String(b)) => a == b,
            (Array(a), Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(a, b)| equal(a, b, true))
            }
            (Object(a), Object(b)) => {
                a.len() == b.len()
                    && a.iter().all(|(key, value)| {
                        b.iter()
                            .find(|(k, _)| k == key)
                            .is_some_and(|(_, v)| equal(value, v, true))
                    })
            }
            _ => false,
        }
    }
    equal(left, right, false)
}
