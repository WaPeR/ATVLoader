//! Minimal Remote Service Discovery (RSD) client: HTTP/2 transport with the
//! RemoteXPC handshake encoding used by iOS 17+/tvOS 17+ services.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use crate::plist::Value;

const HTTP2_MAGIC: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const ROOT_CHANNEL: u32 = 1;
const REPLY_CHANNEL: u32 = 3;

const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;

const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

const DEFAULT_SETTINGS_MAX_CONCURRENT_STREAMS: u32 = 100;
const DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE: u32 = 16 * 1024 * 1024;
const WINDOW_INCREMENT: u32 = DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE - 65535;

const XPC_WRAPPER_MAGIC: u32 = 0x29B0_0B92;
const XPC_PAYLOAD_MAGIC: u32 = 0x4213_3742;
const XPC_PAYLOAD_PROTOCOL_VERSION: u32 = 5;

const XPC_FLAG_ALWAYS_SET: u32 = 0x0000_0001;
const XPC_FLAG_DATA_PRESENT: u32 = 0x0000_0100;
const XPC_FLAG_INIT_HANDSHAKE: u32 = 0x0040_0000;

const XPC_TYPE_NULL: u32 = 0x0000_1000;
const XPC_TYPE_BOOL: u32 = 0x0000_2000;
const XPC_TYPE_INT64: u32 = 0x0000_3000;
const XPC_TYPE_UINT64: u32 = 0x0000_4000;
const XPC_TYPE_DOUBLE: u32 = 0x0000_5000;
const XPC_TYPE_DATE: u32 = 0x0000_7000;
const XPC_TYPE_DATA: u32 = 0x0000_8000;
const XPC_TYPE_STRING: u32 = 0x0000_9000;
const XPC_TYPE_UUID: u32 = 0x0000_A000;
const XPC_TYPE_ARRAY: u32 = 0x0000_E000;
const XPC_TYPE_DICTIONARY: u32 = 0x0000_F000;

const MESSAGING_PROTOCOL_VERSION: u64 = 7;
const REMOTE_XPC_VERSION_FLAGS: u64 = 0x0100_0000_0000_0006;

#[derive(Debug, Clone)]
pub struct ServiceEntry {
    pub name: String,
    pub port: u16,
    pub uses_remote_xpc: bool,
}

pub struct PeerInfo {
    pub value: Value,
}

impl PeerInfo {
    pub fn services(&self) -> Vec<ServiceEntry> {
        let mut out = Vec::new();
        let Some(Value::Dict(entries)) = self.value.get("Services") else {
            return out;
        };
        for (name, entry) in entries {
            let port = entry.get("Port").and_then(|port| match port {
                Value::String(text) => text.trim().parse::<u16>().ok(),
                other => other
                    .as_u64()
                    .and_then(|p| u16::try_from(p).ok()),
            });
            let Some(port) = port else { continue };
            let uses_remote_xpc = entry
                .get("Properties")
                .and_then(|p| p.get("UsesRemoteXPC"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            out.push(ServiceEntry {
                name: name.clone(),
                port,
                uses_remote_xpc,
            });
        }
        out
    }

    #[allow(dead_code)]
    pub fn service_port(&self, name: &str) -> Option<u16> {
        self.services()
            .into_iter()
            .find(|s| s.name == name)
            .map(|s| s.port)
    }
}

#[derive(Debug, Clone, PartialEq)]
enum XVal {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Double(f64),
    Date(i64),
    Data(Vec<u8>),
    Str(String),
    Uuid([u8; 16]),
    Array(Vec<XVal>),
    Dict(Vec<(String, XVal)>),
}

fn push_pad4_by_body_len(out: &mut Vec<u8>, body_len: usize) {
    let pad = (4 - (body_len % 4)) % 4;
    out.resize(out.len() + pad, 0);
}

fn encode_xval(value: &XVal, out: &mut Vec<u8>) {
    match value {
        XVal::Null => out.extend_from_slice(&XPC_TYPE_NULL.to_le_bytes()),
        XVal::Bool(flag) => {
            out.extend_from_slice(&XPC_TYPE_BOOL.to_le_bytes());
            out.extend_from_slice(&u32::from(*flag).to_le_bytes());
        }
        XVal::Int(v) => {
            out.extend_from_slice(&XPC_TYPE_INT64.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        XVal::UInt(v) => {
            out.extend_from_slice(&XPC_TYPE_UINT64.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        XVal::Double(v) => {
            out.extend_from_slice(&XPC_TYPE_DOUBLE.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        XVal::Date(v) => {
            out.extend_from_slice(&XPC_TYPE_DATE.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        XVal::Data(bytes) => {
            out.extend_from_slice(&XPC_TYPE_DATA.to_le_bytes());
            let body_len = 4 + bytes.len();
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
            push_pad4_by_body_len(out, body_len);
        }
        XVal::Str(text) => {
            let bytes = text.as_bytes();
            out.extend_from_slice(&XPC_TYPE_STRING.to_le_bytes());
            let body_len = 4 + bytes.len() + 1;
            out.extend_from_slice(&((bytes.len() + 1) as u32).to_le_bytes());
            out.extend_from_slice(bytes);
            out.push(0);
            push_pad4_by_body_len(out, body_len);
        }
        XVal::Uuid(bytes) => {
            out.extend_from_slice(&XPC_TYPE_UUID.to_le_bytes());
            out.extend_from_slice(bytes);
        }
        XVal::Array(items) => {
            let mut body = Vec::new();
            body.extend_from_slice(&(items.len() as u32).to_le_bytes());
            for item in items {
                encode_xval(item, &mut body);
            }
            out.extend_from_slice(&XPC_TYPE_ARRAY.to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&body);
        }
        XVal::Dict(entries) => {
            let mut body = Vec::new();
            body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            for (key, item) in entries {
                let key_bytes = key.as_bytes();
                body.extend_from_slice(key_bytes);
                body.push(0);
                let key_len = key_bytes.len() + 1;
                let pad = (4 - (key_len % 4)) % 4;
                body.resize(body.len() + pad, 0);
                encode_xval(item, &mut body);
            }
            out.extend_from_slice(&XPC_TYPE_DICTIONARY.to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&body);
        }
    }
}

fn encode_wrapper(flags: u32, message_id: u64, payload: Option<&XVal>) -> Vec<u8> {
    let mut body = Vec::new();
    if let Some(payload) = payload {
        body.extend_from_slice(&XPC_PAYLOAD_MAGIC.to_le_bytes());
        body.extend_from_slice(&XPC_PAYLOAD_PROTOCOL_VERSION.to_le_bytes());
        encode_xval(payload, &mut body);
    }
    let mut out = Vec::with_capacity(24 + body.len());
    out.extend_from_slice(&XPC_WRAPPER_MAGIC.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(&message_id.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32, String> {
    if *pos + 4 > buf.len() {
        return Err("XPC object truncated (u32)".to_string());
    }
    let value = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(value)
}

fn read_u64(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    if *pos + 8 > buf.len() {
        return Err("XPC object truncated (u64)".to_string());
    }
    let value = u64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    Ok(value)
}

fn take_bytes<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], String> {
    if *pos + len > buf.len() {
        return Err("XPC object truncated (bytes)".to_string());
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn decode_xval(buf: &[u8], pos: &mut usize) -> Result<XVal, String> {
    let typ = read_u32(buf, pos)?;
    match typ {
        XPC_TYPE_NULL => Ok(XVal::Null),
        XPC_TYPE_BOOL => Ok(XVal::Bool(read_u32(buf, pos)? != 0)),
        XPC_TYPE_INT64 => Ok(XVal::Int(read_u64(buf, pos)? as i64)),
        XPC_TYPE_UINT64 => Ok(XVal::UInt(read_u64(buf, pos)?)),
        XPC_TYPE_DOUBLE => {
            let bits = read_u64(buf, pos)?;
            Ok(XVal::Double(f64::from_bits(bits)))
        }
        XPC_TYPE_DATE => Ok(XVal::Date(read_u64(buf, pos)? as i64)),
        XPC_TYPE_DATA => {
            let len = read_u32(buf, pos)? as usize;
            let bytes = take_bytes(buf, pos, len)?.to_vec();
            let pad = (4 - ((4 + len) % 4)) % 4;
            take_bytes(buf, pos, pad)?;
            Ok(XVal::Data(bytes))
        }
        XPC_TYPE_STRING => {
            let len = read_u32(buf, pos)? as usize;
            let raw = take_bytes(buf, pos, len)?;
            let pad = (4 - ((4 + len) % 4)) % 4;
            take_bytes(buf, pos, pad)?;
            let content = raw.strip_suffix(&[0]).unwrap_or(raw);
            Ok(XVal::Str(String::from_utf8_lossy(content).into_owned()))
        }
        XPC_TYPE_UUID => {
            let raw = take_bytes(buf, pos, 16)?;
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(raw);
            Ok(XVal::Uuid(bytes))
        }
        XPC_TYPE_ARRAY => {
            let total_len = read_u32(buf, pos)? as usize;
            let end = pos
                .checked_add(total_len)
                .filter(|end| *end <= buf.len())
                .ok_or_else(|| "XPC array exceeds frame".to_string())?;
            let count = read_u32(buf, pos)? as usize;
            if count > 1_000_000 {
                return Err(format!("XPC array too large ({count} entries)"));
            }
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(decode_xval(buf, pos)?);
            }
            if *pos > end {
                return Err("XPC array overran its declared size".to_string());
            }
            *pos = end;
            Ok(XVal::Array(items))
        }
        XPC_TYPE_DICTIONARY => {
            let total_len = read_u32(buf, pos)? as usize;
            let end = pos
                .checked_add(total_len)
                .filter(|end| *end <= buf.len())
                .ok_or_else(|| "XPC dictionary exceeds frame".to_string())?;
            let count = read_u32(buf, pos)? as usize;
            if count > 1_000_000 {
                return Err(format!("XPC dictionary too large ({count} entries)"));
            }
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let key_start = *pos;
                let Some(rel) = buf[*pos..].iter().position(|b| *b == 0) else {
                    return Err("XPC dictionary key is not terminated".to_string());
                };
                let key = String::from_utf8_lossy(&buf[*pos..*pos + rel]).into_owned();
                *pos += rel + 1;
                let pad = (4 - ((*pos - key_start) % 4)) % 4;
                take_bytes(buf, pos, pad)?;
                let value = decode_xval(buf, pos)?;
                entries.push((key, value));
            }
            if *pos > end {
                return Err("XPC dictionary overran its declared size".to_string());
            }
            *pos = end;
            Ok(XVal::Dict(entries))
        }
        other => Err(format!("unsupported XPC object type 0x{other:08x}")),
    }
}

fn xval_to_value(value: XVal) -> Value {
    match value {
        XVal::Null => Value::Data(Vec::new()),
        XVal::Bool(v) => Value::Bool(v),
        XVal::Int(v) => Value::Integer(v),
        XVal::UInt(v) => {
            if v <= i64::MAX as u64 {
                Value::Integer(v as i64)
            } else {
                Value::Real(v as f64)
            }
        }
        XVal::Double(v) => Value::Real(v),
        XVal::Date(v) => Value::Integer(v),
        XVal::Data(v) => Value::Data(v),
        XVal::Str(v) => Value::String(v),
        XVal::Uuid(v) => Value::Data(v.to_vec()),
        XVal::Array(items) => Value::Array(items.into_iter().map(xval_to_value).collect()),
        XVal::Dict(entries) => Value::Dict(
            entries
                .into_iter()
                .map(|(k, v)| (k, xval_to_value(v)))
                .collect(),
        ),
    }
}

struct Frame {
    typ: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

fn send_frame(
    stream: &mut TcpStream,
    typ: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<(), String> {
    let len = u32::try_from(payload.len()).map_err(|_| "frame too large".to_string())?;
    if len > 0x00FF_FFFF {
        return Err("frame too large for HTTP/2".to_string());
    }
    let mut header = [0u8; 9];
    header[0] = ((len >> 16) & 0xFF) as u8;
    header[1] = ((len >> 8) & 0xFF) as u8;
    header[2] = (len & 0xFF) as u8;
    header[3] = typ;
    header[4] = flags;
    header[5..9].copy_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    stream
        .write_all(&header)
        .and_then(|_| stream.write_all(payload))
        .map_err(|e| format!("RSD send failed: {e}"))
}

fn send_settings(stream: &mut TcpStream) -> Result<(), String> {
    let mut payload = Vec::with_capacity(12);
    for (id, value) in [
        (3u16, DEFAULT_SETTINGS_MAX_CONCURRENT_STREAMS),
        (4u16, DEFAULT_SETTINGS_INITIAL_WINDOW_SIZE),
    ] {
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&value.to_be_bytes());
    }
    send_frame(stream, FRAME_SETTINGS, 0, 0, &payload)
}

fn send_window_update(stream: &mut TcpStream, stream_id: u32, increment: u32) -> Result<(), String> {
    let payload = (increment & 0x7FFF_FFFF).to_be_bytes();
    send_frame(stream, FRAME_WINDOW_UPDATE, 0, stream_id, &payload)
}

fn send_headers(stream: &mut TcpStream, stream_id: u32) -> Result<(), String> {
    send_frame(stream, FRAME_HEADERS, FLAG_END_HEADERS, stream_id, &[])
}

fn send_data(stream: &mut TcpStream, stream_id: u32, flags: u8, data: &[u8]) -> Result<(), String> {
    send_frame(stream, FRAME_DATA, flags, stream_id, data)
}

fn read_frame(stream: &mut TcpStream) -> Result<Frame, String> {
    let mut header = [0u8; 9];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("RSD connection closed: {e}"))?;
    let len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
    if len > 32 * 1024 * 1024 {
        return Err(format!("RSD frame too large ({len} bytes)"));
    }
    let typ = header[3];
    let flags = header[4];
    let stream_id =
        u32::from_be_bytes([header[5] & 0x7F, header[6], header[7], header[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream
            .read_exact(&mut payload)
            .map_err(|e| format!("RSD connection closed mid-frame: {e}"))?;
    }
    Ok(Frame {
        typ,
        flags,
        stream_id,
        payload,
    })
}

fn parse_socket_addr(address: &str, port: u16) -> Result<SocketAddr, String> {
    let text = if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    };
    text.parse::<SocketAddr>()
        .map_err(|e| format!("invalid RSD address {text}: {e}"))
}

pub fn connect_tcp(
    address: &str,
    port: u16,
    connect_timeout: Duration,
    io_timeout: Option<Duration>,
) -> Result<TcpStream, String> {
    let sock = parse_socket_addr(address, port)?;
    let stream = TcpStream::connect_timeout(&sock, connect_timeout)
        .map_err(|e| format!("RSD connect to {sock} failed: {e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(io_timeout);
    let _ = stream.set_write_timeout(io_timeout);
    Ok(stream)
}

/// Open the RSD connection, perform the RemoteXPC handshake and return the
/// device's peer info (including its service port map).
pub fn connect_and_handshake(address: &str, port: u16) -> Result<PeerInfo, String> {
    let mut stream = connect_tcp(address, port, Duration::from_secs(10), Some(Duration::from_secs(20)))?;
    stream
        .write_all(HTTP2_MAGIC)
        .map_err(|e| format!("RSD preface failed: {e}"))?;
    send_settings(&mut stream)?;
    send_window_update(&mut stream, 0, WINDOW_INCREMENT)?;

    // Reproduce the frame order devicectl/remoted expect during HTTP/2 setup.
    send_headers(&mut stream, ROOT_CHANNEL)?;
    let empty_request = encode_wrapper(
        XPC_FLAG_ALWAYS_SET,
        0,
        Some(&XVal::Dict(Vec::new())),
    );
    send_data(&mut stream, ROOT_CHANNEL, 0, &empty_request)?;
    send_headers(&mut stream, REPLY_CHANNEL)?;
    let root_version = encode_wrapper(0x0201, 0, None);
    send_data(&mut stream, ROOT_CHANNEL, 0, &root_version)?;
    let reply_version = encode_wrapper(XPC_FLAG_ALWAYS_SET | XPC_FLAG_INIT_HANDSHAKE, 0, None);
    send_data(&mut stream, REPLY_CHANNEL, 0, &reply_version)?;

    // Wait for the peer's non-ACK SETTINGS.
    loop {
        let frame = read_frame(&mut stream)?;
        match frame.typ {
            FRAME_SETTINGS if frame.flags & FLAG_ACK == 0 => break,
            FRAME_SETTINGS => {}
            FRAME_WINDOW_UPDATE => {}
            FRAME_PING if frame.flags & FLAG_ACK == 0 => {
                send_frame(&mut stream, FRAME_PING, FLAG_ACK, 0, &frame.payload)?;
            }
            other => {
                return Err(format!(
                    "unexpected frame type {other} during RSD HTTP/2 handshake"
                ))
            }
        }
    }
    send_frame(&mut stream, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;

    // Send our RemoteXPC Handshake request.
    let wrapper = handshake_wrapper(crate::pairing::default_handshake_uuid());
    send_data(&mut stream, ROOT_CHANNEL, 0, &wrapper)?;

    let mut recv_buf: Vec<u8> = Vec::new();
    loop {
        let frame = read_frame(&mut stream)?;
        match frame.typ {
            FRAME_DATA => {
                recv_buf.extend_from_slice(&frame.payload);
                while recv_buf.len() >= 24 {
                    let size = u64::from_le_bytes(recv_buf[8..16].try_into().unwrap());
                    let total = 24usize
                        .checked_add(usize::try_from(size).unwrap_or(usize::MAX))
                        .ok_or_else(|| "XPC response size overflow".to_string())?;
                    if total > 64 * 1024 * 1024 {
                        return Err(format!("XPC response too large ({size} bytes)"));
                    }
                    if recv_buf.len() < total {
                        break;
                    }
                    let message: Vec<u8> = recv_buf.drain(..total).collect();
                    let body = &message[24..];
                    if body.is_empty() {
                        continue;
                    }
                    let mut pos = 8; // skip XPC payload magic + protocol version
                    let object = decode_xval(body, &mut pos)?;
                    match object {
                        XVal::Dict(entries) if !entries.is_empty() => {
                            let value = xval_to_value(XVal::Dict(entries));
                            // Keep the connection open until the caller drops
                            // it; peer info is self-contained.
                            return Ok(PeerInfo { value });
                        }
                        _ => {}
                    }
                }
            }
            FRAME_SETTINGS => {
                if frame.flags & FLAG_ACK == 0 {
                    send_frame(&mut stream, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
                }
            }
            FRAME_WINDOW_UPDATE => {}
            FRAME_PING => {
                if frame.flags & FLAG_ACK == 0 {
                    send_frame(&mut stream, FRAME_PING, FLAG_ACK, 0, &frame.payload)?;
                }
            }
            FRAME_GOAWAY => {
                let last = frame
                    .payload
                    .get(..4)
                    .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
                    .unwrap_or(0);
                let code = frame
                    .payload
                    .get(4..8)
                    .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
                    .unwrap_or(0);
                let debug = String::from_utf8_lossy(frame.payload.get(8..).unwrap_or(&[]));
                return Err(format!(
                    "RSD closed the connection (GOAWAY last_stream={last} error={code} debug={debug:?})"
                ));
            }
            FRAME_RST_STREAM => {
                let code = frame
                    .payload
                    .get(..4)
                    .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
                    .unwrap_or(0);
                return Err(format!(
                    "RSD reset stream {} (error {code})",
                    frame.stream_id
                ));
            }
            FRAME_HEADERS => {}
            other => return Err(format!("unexpected RSD frame type {other}")),
        }
    }
}

fn handshake_wrapper(uuid: uuid::Uuid) -> Vec<u8> {
    let handshake = XVal::Dict(vec![
        (
            "MessageType".to_string(),
            XVal::Str("Handshake".to_string()),
        ),
        (
            "MessagingProtocolVersion".to_string(),
            XVal::UInt(MESSAGING_PROTOCOL_VERSION),
        ),
        ("UUID".to_string(), XVal::Uuid(*uuid.as_bytes())),
        (
            "Properties".to_string(),
            XVal::Dict(vec![
                (
                    "RemoteXPCVersionFlags".to_string(),
                    XVal::UInt(REMOTE_XPC_VERSION_FLAGS),
                ),
                (
                    "SensitivePropertiesVisible".to_string(),
                    XVal::Bool(true),
                ),
            ]),
        ),
        ("Services".to_string(), XVal::Dict(Vec::new())),
    ]);
    encode_wrapper(
        XPC_FLAG_ALWAYS_SET | XPC_FLAG_DATA_PRESENT,
        1,
        Some(&handshake),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn handshake_matches_reference_wire_bytes() {
        let uuid = uuid::Uuid::parse_str("A1F6DD22-DA90-3DAA-964F-363062A8F439").unwrap();
        assert_eq!(
            hex(&handshake_wrapper(uuid)),
            "920bb02901010000f0000000000000000100000000000000423713420500000000f00000e0000000050000004d6573736167655479706500009000000a00000048616e647368616b650000004d6573736167696e6750726f746f636f6c56657273696f6e00000000004000000700000000000000555549440000000000a00000a1f6dd22da903daa964f363062a8f43950726f70657274696573000000f000004c0000000200000052656d6f746558504356657273696f6e466c61677300000000400000060000000000000153656e73697469766550726f7065727469657356697369626c650000002000000100000053657276696365730000000000f000000400000000000000"
        );
    }

    #[test]
    fn empty_request_matches_reference_wire_bytes() {
        let wrapper = encode_wrapper(
            XPC_FLAG_ALWAYS_SET,
            0,
            Some(&XVal::Dict(Vec::new())),
        );
        assert_eq!(
            hex(&wrapper),
            "920bb0290100000014000000000000000000000000000000423713420500000000f000000400000000000000"
        );
    }

    #[test]
    fn handshake_requests_match_reference_shape() {
        assert_eq!(
            hex(&encode_wrapper(0x0201, 0, None)),
            "920bb0290102000000000000000000000000000000000000"
        );
        assert_eq!(
            hex(&encode_wrapper(
                XPC_FLAG_ALWAYS_SET | XPC_FLAG_INIT_HANDSHAKE,
                0,
                None
            )),
            "920bb0290100400000000000000000000000000000000000"
        );
    }

    #[test]
    fn xpc_encode_decode_roundtrip() {
        let value = XVal::Dict(vec![
            ("Command".to_string(), XVal::Str("Status".to_string())),
            (
                "ClientOptions".to_string(),
                XVal::Dict(vec![
                    ("B".to_string(), XVal::Bool(true)),
                    (
                        "A".to_string(),
                        XVal::Array(vec![
                            XVal::Str("x".to_string()),
                            XVal::Str("y".to_string()),
                        ]),
                    ),
                ]),
            ),
            ("Id".to_string(), XVal::UInt(0x1234_5678_9ABC_DEF0)),
        ]);
        let mut encoded = Vec::new();
        encode_xval(&value, &mut encoded);
        let mut pos = 0;
        let decoded = decode_xval(&encoded, &mut pos).unwrap();
        assert_eq!(pos, encoded.len());
        assert_eq!(decoded, value);
    }
}

