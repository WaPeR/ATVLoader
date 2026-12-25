//! Small XML property-list reader/writer used by the RSD and installation
//! services. Only the value types those services exchange are supported.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    String(String),
    Integer(i64),
    Real(f64),
    Bool(bool),
    Data(Vec<u8>),
    Date(String),
    Array(Vec<Value>),
    Dict(Vec<(String, Value)>),
}

impl Value {
    pub fn dict(entries: Vec<(&str, Value)>) -> Self {
        Value::Dict(
            entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        let Value::Dict(entries) = self else {
            return None;
        };
        entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, value)| value)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Integer(v) => Some(*v),
            Value::Bool(v) => Some(i64::from(*v)),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Integer(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Real(v) => Some(*v),
            Value::Integer(v) => Some(*v as f64),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(v) => Some(*v),
            Value::Integer(v) => Some(*v != 0),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }
}

fn escape_xml(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

fn write_value(out: &mut String, value: &Value, depth: usize) {
    let pad = "\t".repeat(depth);
    match value {
        Value::String(s) => {
            out.push_str(&pad);
            out.push_str("<string>");
            escape_xml(s, out);
            out.push_str("</string>\n");
        }
        Value::Integer(v) => {
            out.push_str(&format!("{pad}<integer>{v}</integer>\n"));
        }
        Value::Real(v) => {
            out.push_str(&format!("{pad}<real>{v}</real>\n"));
        }
        Value::Bool(true) => {
            out.push_str(&format!("{pad}<true/>\n"));
        }
        Value::Bool(false) => {
            out.push_str(&format!("{pad}<false/>\n"));
        }
        Value::Data(bytes) => {
            out.push_str(&pad);
            out.push_str("<data>");
            out.push_str(&STANDARD.encode(bytes));
            out.push_str("</data>\n");
        }
        Value::Date(text) => {
            out.push_str(&pad);
            out.push_str("<date>");
            escape_xml(text, out);
            out.push_str("</date>\n");
        }
        Value::Array(items) => {
            out.push_str(&pad);
            out.push_str("<array>\n");
            for item in items {
                write_value(out, item, depth + 1);
            }
            out.push_str(&pad);
            out.push_str("</array>\n");
        }
        Value::Dict(entries) => {
            out.push_str(&pad);
            out.push_str("<dict>\n");
            for (key, value) in entries {
                out.push_str(&"\t".repeat(depth + 1));
                out.push_str("<key>");
                escape_xml(key, out);
                out.push_str("</key>\n");
                write_value(out, value, depth + 1);
            }
            out.push_str(&pad);
            out.push_str("</dict>\n");
        }
    }
}

pub fn to_xml(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    );
    out.push_str("<plist version=\"1.0\">\n");
    write_value(&mut out, value, 0);
    out.push_str("</plist>\n");
    out.into_bytes()
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn unescape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let Some(end) = after.find(';') else {
            out.push('&');
            out.push_str(after);
            return out;
        };
        let entity = &after[..end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                if let Ok(code) = u32::from_str_radix(&entity[2..], 16) {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                }
            }
            _ if entity.starts_with('#') => {
                if let Ok(code) = entity[1..].parse::<u32>() {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                }
            }
            _ => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }

    fn starts_with(&self, text: &[u8]) -> bool {
        self.remaining().starts_with(text)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn skip_until(&mut self, marker: &[u8]) -> Result<(), String> {
        let Some(rel) = self
            .remaining()
            .windows(marker.len())
            .position(|w| w == marker)
        else {
            return Err(format!(
                "plist: missing {:?} at byte {}",
                String::from_utf8_lossy(marker),
                self.pos
            ));
        };
        self.pos += rel + marker.len();
        Ok(())
    }

    fn skip_misc(&mut self) -> Result<(), String> {
        loop {
            self.skip_ws();
            if self.starts_with(b"<!--") {
                self.pos += 4;
                self.skip_until(b"-->")?;
            } else if self.starts_with(b"<?") {
                self.pos += 2;
                self.skip_until(b"?>")?;
            } else if self.starts_with(b"<!DOCTYPE") {
                self.pos += 9;
                // The DTD may carry an internal subset in brackets.
                let mut depth = 0usize;
                while self.pos < self.bytes.len() {
                    let b = self.bytes[self.pos];
                    self.pos += 1;
                    match b {
                        b'[' => depth += 1,
                        b']' => depth = depth.saturating_sub(1),
                        b'>' if depth == 0 => break,
                        _ => {}
                    }
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Parse an opening tag. Returns ``(name, self_closing)``.
    fn parse_open_tag(&mut self) -> Result<(String, bool), String> {
        if !self.starts_with(b"<") {
            return Err(format!("plist: expected '<' at byte {}", self.pos));
        }
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.bytes.len()
            && !matches!(
                self.bytes[self.pos],
                b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'
            )
        {
            self.pos += 1;
        }
        let name = String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned();
        let mut quote: Option<u8> = None;
        let mut last_non_ws = 0u8;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
                continue;
            }
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => {
                    return Ok((name, last_non_ws == b'/'));
                }
                b' ' | b'\t' | b'\r' | b'\n' => {}
                b if b == b'/' => last_non_ws = b,
                b => last_non_ws = b,
            }
        }
        Err("plist: unterminated tag".to_string())
    }

    fn expect_close(&mut self, name: &str) -> Result<(), String> {
        self.skip_misc()?;
        let needle = format!("</{name}");
        if !self.starts_with(needle.as_bytes()) {
            return Err(format!(
                "plist: expected </{name}> at byte {}",
                self.pos
            ));
        }
        self.skip_until(b">")?;
        Ok(())
    }

    fn parse_text_until_close(&mut self, name: &str) -> Result<String, String> {
        let needle = format!("</{name}>");
        let Some(rel) = self
            .remaining()
            .windows(needle.len())
            .position(|w| w == needle.as_bytes())
        else {
            return Err(format!("plist: missing {needle} at byte {}", self.pos));
        };
        let text = String::from_utf8_lossy(&self.remaining()[..rel]).into_owned();
        self.pos += rel + needle.len();
        Ok(unescape_xml(&text))
    }

    fn parse_value(&mut self) -> Result<Value, String> {
        self.skip_misc()?;
        let (name, self_closing) = self.parse_open_tag()?;
        match name.as_str() {
            "dict" => {
                if self_closing {
                    return Ok(Value::Dict(Vec::new()));
                }
                let mut entries = Vec::new();
                loop {
                    self.skip_misc()?;
                    if self.starts_with(b"</dict") {
                        self.skip_until(b">")?;
                        break;
                    }
                    if !self.starts_with(b"<key") {
                        return Err(format!(
                            "plist: expected <key> in dict at byte {}",
                            self.pos
                        ));
                    }
                    let (key_name, key_self_closing) = self.parse_open_tag()?;
                    if key_name != "key" {
                        return Err("plist: expected <key> in dict".to_string());
                    }
                    let key = if key_self_closing {
                        String::new()
                    } else {
                        self.parse_text_until_close("key")?
                    };
                    let value = self.parse_value()?;
                    entries.push((key, value));
                }
                Ok(Value::Dict(entries))
            }
            "array" => {
                if self_closing {
                    return Ok(Value::Array(Vec::new()));
                }
                let mut items = Vec::new();
                loop {
                    self.skip_misc()?;
                    if self.starts_with(b"</array") {
                        self.skip_until(b">")?;
                        break;
                    }
                    items.push(self.parse_value()?);
                }
                Ok(Value::Array(items))
            }
            "string" | "key" => {
                if self_closing {
                    Ok(Value::String(String::new()))
                } else {
                    Ok(Value::String(self.parse_text_until_close(&name)?))
                }
            }
            "integer" => {
                let text = if self_closing {
                    String::new()
                } else {
                    self.parse_text_until_close("integer")?
                };
                let text = text.trim();
                let value = if let Some(hex) = text
                    .strip_prefix("0x")
                    .or_else(|| text.strip_prefix("0X"))
                {
                    u64::from_str_radix(hex, 16)
                        .map_err(|e| format!("plist: invalid integer {text:?}: {e}"))?
                        as i64
                } else {
                    text.parse::<i64>()
                        .map_err(|e| format!("plist: invalid integer {text:?}: {e}"))?
                };
                Ok(Value::Integer(value))
            }
            "real" => {
                let text = if self_closing {
                    String::new()
                } else {
                    self.parse_text_until_close("real")?
                };
                let value = text
                    .trim()
                    .parse::<f64>()
                    .map_err(|e| format!("plist: invalid real {text:?}: {e}"))?;
                Ok(Value::Real(value))
            }
            "true" | "false" => {
                if !self_closing {
                    self.expect_close(&name)?;
                }
                Ok(Value::Bool(name == "true"))
            }
            "data" => {
                let text = if self_closing {
                    String::new()
                } else {
                    self.parse_text_until_close("data")?
                };
                let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                if clean.is_empty() {
                    return Ok(Value::Data(Vec::new()));
                }
                let bytes = STANDARD
                    .decode(clean.as_bytes())
                    .map_err(|e| format!("plist: invalid base64 data: {e}"))?;
                Ok(Value::Data(bytes))
            }
            "date" => {
                if self_closing {
                    Ok(Value::Date(String::new()))
                } else {
                    Ok(Value::Date(self.parse_text_until_close("date")?))
                }
            }
            other => Err(format!("plist: unsupported element <{other}>")),
        }
    }

    fn parse_document(&mut self) -> Result<Value, String> {
        self.skip_misc()?;
        if !self.starts_with(b"<plist") {
            return Err(format!(
                "plist: document does not start with <plist> at byte {} (head: {:?})",
                self.pos,
                String::from_utf8_lossy(&self.bytes[..self.bytes.len().min(32)])
            ));
        }
        let (name, self_closing) = self.parse_open_tag()?;
        if name != "plist" {
            return Err("plist: expected <plist>".to_string());
        }
        if self_closing {
            return Err("plist: empty plist".to_string());
        }
        let value = self.parse_value()?;
        self.expect_close("plist")?;
        Ok(value)
    }
}

fn read_be_uint(bytes: &[u8], pos: usize, size: usize) -> Result<u64, String> {
    if size == 0 || size > 8 || pos + size > bytes.len() {
        return Err(format!("bplist: invalid integer width {size} at byte {pos}"));
    }
    let mut value = 0u64;
    for byte in &bytes[pos..pos + size] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok(value)
}

fn read_bplist_length(
    bytes: &[u8],
    pos: &mut usize,
    info: u8,
) -> Result<usize, String> {
    if info < 0x0F {
        return Ok(info as usize);
    }
    if *pos >= bytes.len() {
        return Err("bplist: truncated object length".to_string());
    }
    let marker = bytes[*pos];
    *pos += 1;
    if marker & 0xF0 != 0x10 {
        return Err(format!("bplist: invalid length marker 0x{marker:02x}"));
    }
    let width = 1usize << (marker & 0x0F);
    let len = read_be_uint(bytes, *pos, width)?;
    *pos += width;
    usize::try_from(len).map_err(|_| "bplist: object length overflow".to_string())
}

fn parse_object(
    bytes: &[u8],
    offset: usize,
    offset_size: usize,
    ref_size: usize,
    depth: usize,
) -> Result<Value, String> {
    if depth > 512 {
        return Err("bplist: nesting is too deep".to_string());
    }
    if offset >= bytes.len() {
        return Err("bplist: object offset is out of bounds".to_string());
    }
    let marker = bytes[offset];
    let mut pos = offset + 1;
    let info = marker & 0x0F;
    match marker >> 4 {
        0x0 => match info {
            0x8 => Ok(Value::Bool(false)),
            0x9 => Ok(Value::Bool(true)),
            0x0 => Ok(Value::Data(Vec::new())),
            other => Err(format!("bplist: unsupported simple marker 0x{other:x}")),
        },
        0x1 => {
            let size = 1usize << info;
            let raw = read_be_uint(bytes, pos, size)?;
            Ok(Value::Integer(raw as i64))
        }
        0x2 => {
            let size = 1usize << info;
            if pos + size > bytes.len() {
                return Err("bplist: truncated real".to_string());
            }
            let value = if size == 4 {
                f64::from(f32::from_bits(read_be_uint(bytes, pos, 4)? as u32))
            } else if size == 8 {
                f64::from_bits(read_be_uint(bytes, pos, 8)?)
            } else {
                return Err(format!("bplist: unsupported real width {size}"));
            };
            Ok(Value::Real(value))
        }
        0x3 => {
            if pos + 8 > bytes.len() {
                return Err("bplist: truncated date".to_string());
            }
            let secs = f64::from_bits(read_be_uint(bytes, pos, 8)?);
            let unix = secs + 978_307_200.0;
            Ok(Value::Date(format!("{unix:.0}")))
        }
        0x4 => {
            let len = read_bplist_length(bytes, &mut pos, info)?;
            if pos + len > bytes.len() {
                return Err("bplist: truncated data".to_string());
            }
            Ok(Value::Data(bytes[pos..pos + len].to_vec()))
        }
        0x5 => {
            let len = read_bplist_length(bytes, &mut pos, info)?;
            if pos + len > bytes.len() {
                return Err("bplist: truncated ASCII string".to_string());
            }
            Ok(Value::String(
                String::from_utf8_lossy(&bytes[pos..pos + len]).into_owned(),
            ))
        }
        0x6 => {
            let len = read_bplist_length(bytes, &mut pos, info)?;
            let byte_len = len
                .checked_mul(2)
                .ok_or_else(|| "bplist: UTF-16 string is too long".to_string())?;
            if pos + byte_len > bytes.len() {
                return Err("bplist: truncated UTF-16 string".to_string());
            }
            let units: Vec<u16> = bytes[pos..pos + byte_len]
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            Ok(Value::String(String::from_utf16_lossy(&units)))
        }
        0x8 => {
            let size = info as usize + 1;
            let raw = read_be_uint(bytes, pos, size)?;
            Ok(Value::Integer(raw as i64))
        }
        0xA | 0xC => {
            let count = read_bplist_length(bytes, &mut pos, info)?;
            let mut items = Vec::with_capacity(count.min(1024));
            let mut entry_pos = pos;
            for _ in 0..count {
                let index = usize::try_from(read_be_uint(bytes, entry_pos, ref_size)?)
                    .map_err(|_| "bplist: array reference overflow".to_string())?;
                entry_pos += ref_size;
                let object_offset = read_bplist_offset(bytes, offset_size, index)?;
                items.push(parse_object(
                    bytes,
                    object_offset,
                    offset_size,
                    ref_size,
                    depth + 1,
                )?);
            }
            Ok(Value::Array(items))
        }
        0xD => {
            let count = read_bplist_length(bytes, &mut pos, info)?;
            let keys_end = pos
                .checked_add(count.saturating_mul(ref_size))
                .ok_or_else(|| "bplist: dictionary key table overflow".to_string())?;
            if keys_end > bytes.len() {
                return Err("bplist: truncated dictionary keys".to_string());
            }
            let mut entries = Vec::with_capacity(count.min(1024));
            let mut value_pos = keys_end;
            for i in 0..count {
                let key_ref = usize::try_from(read_be_uint(
                    bytes,
                    pos + i * ref_size,
                    ref_size,
                )?)
                .map_err(|_| "bplist: dictionary key reference overflow".to_string())?;
                let value_ref = usize::try_from(read_be_uint(bytes, value_pos, ref_size)?)
                    .map_err(|_| "bplist: dictionary value reference overflow".to_string())?;
                value_pos += ref_size;
                let key_offset = read_bplist_offset(bytes, offset_size, key_ref)?;
                let value_offset = read_bplist_offset(bytes, offset_size, value_ref)?;
                let key = match parse_object(bytes, key_offset, offset_size, ref_size, depth + 1)? {
                    Value::String(key) => key,
                    other => format!("{other:?}"),
                };
                let value = parse_object(bytes, value_offset, offset_size, ref_size, depth + 1)?;
                entries.push((key, value));
            }
            Ok(Value::Dict(entries))
        }
        other => Err(format!("bplist: unsupported object type 0x{other:x}")),
    }
}

fn read_bplist_offset(bytes: &[u8], offset_size: usize, index: usize) -> Result<usize, String> {
    let trailer = &bytes[bytes.len() - 32..];
    let table_offset = read_be_uint(trailer, 24, 8)? as usize;
    let table_pos = table_offset
        .checked_add(
            index
                .checked_mul(offset_size)
                .ok_or_else(|| "bplist: offset table index overflow".to_string())?,
        )
        .ok_or_else(|| "bplist: offset table position overflow".to_string())?;
    if table_pos + offset_size > bytes.len() {
        return Err("bplist: offset table entry is out of bounds".to_string());
    }
    let offset = read_be_uint(bytes, table_pos, offset_size)?;
    usize::try_from(offset).map_err(|_| "bplist: object offset overflow".to_string())
}

pub fn parse_binary(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() < 40 || !bytes.starts_with(b"bplist00") {
        return Err("bplist: invalid header".to_string());
    }
    let trailer = &bytes[bytes.len() - 32..];
    let offset_size = trailer[6] as usize;
    let ref_size = trailer[7] as usize;
    if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) {
        return Err("bplist: invalid trailer sizes".to_string());
    }
    let num_objects = read_be_uint(trailer, 8, 8)?;
    let top_object = read_be_uint(trailer, 16, 8)? as usize;
    if num_objects == 0 || top_object as u64 >= num_objects {
        return Err("bplist: invalid top object".to_string());
    }
    let top_offset = read_bplist_offset(bytes, offset_size, top_object)?;
    parse_object(bytes, top_offset, offset_size, ref_size, 0)
}

/// Parse either an XML or binary property list, as service replies mix both.
pub fn parse(bytes: &[u8]) -> Result<Value, String> {
    if bytes.starts_with(b"bplist00") {
        parse_binary(bytes)
    } else {
        parse_xml(bytes)
    }
}

pub fn parse_xml(bytes: &[u8]) -> Result<Value, String> {
    // Some device replies carry stray XML-invalid control bytes; strip the
    // same set pymobiledevice3 filters before parsing.
    let cleaned;
    let input = if bytes.iter().any(|b| *b < 0x20 && !matches!(*b, 0x09 | 0x0a | 0x0d)) {
        cleaned = bytes
            .iter()
            .copied()
            .filter(|b| *b >= 0x20 || matches!(*b, 0x09 | 0x0a | 0x0d))
            .collect::<Vec<u8>>();
        &cleaned[..]
    } else {
        bytes
    };
    let mut parser = Parser::new(input);
    parser.parse_document()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_nested_plist() {
        let value = Value::dict(vec![
            ("Alpha", Value::String("a < b & c".to_string())),
            ("Num", Value::Integer(-42)),
            ("Big", Value::Integer(0x0100_0000_0000_0006)),
            ("Flag", Value::Bool(true)),
            ("Off", Value::Bool(false)),
            ("Bytes", Value::Data(vec![0, 1, 2, 255])),
            (
                "List",
                Value::Array(vec![Value::String("x".into()), Value::Integer(7)]),
            ),
            (
                "Inner",
                Value::Dict(vec![("k".into(), Value::Real(1.5))]),
            ),
        ]);
        let xml = to_xml(&value);
        let parsed = parse_xml(&xml).expect("parse serialized plist");
        assert_eq!(parsed, value);
    }

    #[test]
    fn parses_plist_with_doctype() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Request</key><string>RSDCheckin &amp; ok</string>
    <key>Count</key><integer>12</integer>
</dict>
</plist>"#;
        let value = parse_xml(xml).unwrap();
        assert_eq!(
            value.get("Request").and_then(Value::as_str),
            Some("RSDCheckin & ok")
        );
        assert_eq!(value.get("Count").and_then(Value::as_i64), Some(12));
    }

    #[test]
    fn parses_binary_plist_reply() {
        let mut bytes = Vec::new();
        for pair in include_str!("bplist_reply.hex").trim().as_bytes().chunks(2) {
            let text = std::str::from_utf8(pair).unwrap();
            bytes.push(u8::from_str_radix(text, 16).unwrap());
        }
        let value = parse(&bytes).expect("parse binary plist");
        assert_eq!(value.get("Status").and_then(Value::as_str), Some("DataComplete"));
        let progress = value.get("InstallProgressDict").unwrap();
        assert_eq!(progress.get("Status").and_then(Value::as_str), Some("Installing"));
        assert_eq!(progress.get("PercentComplete").and_then(Value::as_f64), Some(42.5));
        assert_eq!(progress.get("Flag").and_then(Value::as_bool), Some(true));
        assert_eq!(value.get("Unicode").and_then(Value::as_str), Some("Instalación"));
        assert_eq!(
            value.get("Blob"),
            Some(&Value::Data(vec![0, 1, 255]))
        );
        assert_eq!(
            value.get("List").and_then(Value::as_array),
            Some(&[Value::Integer(1), Value::Integer(2), Value::Integer(3)][..])
        );
    }
}
