use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use num_bigint::BigUint;
use num_traits::Zero;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::discovery;
use crate::i18n::{tr, trf};

const RP_MAGIC: &[u8; 9] = b"RPPairing";
const WIRE_PROTOCOL_VERSION: i64 = 19;

const TLV_METHOD: u8 = 0x00;
const TLV_IDENTIFIER: u8 = 0x01;
const TLV_SALT: u8 = 0x02;
const TLV_PUBLIC_KEY: u8 = 0x03;
const TLV_PROOF: u8 = 0x04;
const TLV_ENCRYPTED_DATA: u8 = 0x05;
const TLV_STATE: u8 = 0x06;
const TLV_ERROR: u8 = 0x07;
const TLV_RETRY_DELAY: u8 = 0x08;
const TLV_SIGNATURE: u8 = 0x0A;
const TLV_INFO: u8 = 0x11;

const SRP_N_HEX: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA6\
3B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F2411\
7C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F\
83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08\
CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9\
DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D\
04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7\
ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D8760273\
3EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB31\
43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";
const SRP_GROUP_BYTES: usize = 384;

#[derive(Clone, Debug)]
pub struct PairRecord {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
    pub remote_unlock_host_key: String,
    pub peer_alt_irk: Option<Vec<u8>>,
    pub host_identifier: Option<String>,
}

// ── TLV8 ─────────────────────────────────────────────────────────────────
fn tlv_encode(items: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, data) in items {
        if data.is_empty() {
            out.push(*tag);
            out.push(0);
            continue;
        }
        let mut off = 0usize;
        while off < data.len() {
            let chunk = (data.len() - off).min(255);
            out.push(*tag);
            out.push(chunk as u8);
            out.extend_from_slice(&data[off..off + chunk]);
            off += chunk;
        }
    }
    out
}

fn tlv_decode(data: &[u8]) -> HashMap<u8, Vec<u8>> {
    let mut map: HashMap<u8, Vec<u8>> = HashMap::new();
    let mut i = 0usize;
    while i + 2 <= data.len() {
        let tag = data[i];
        let len = data[i + 1] as usize;
        let start = i + 2;
        let end = start + len;
        if end > data.len() {
            break;
        }
        map.entry(tag).or_default().extend_from_slice(&data[start..end]);
        i = end;
    }
    map
}

fn describe_pairing_error(map: &HashMap<u8, Vec<u8>>) -> String {
    let code = map
        .get(&TLV_ERROR)
        .and_then(|v| v.first())
        .copied()
        .unwrap_or(1);
    let name = match code {
        1 => "UNKNOWN",
        2 => "AUTHENTICATION",
        3 => "BACKOFF",
        4 => "UNKNOWN_PEER",
        5 => "MAX_PEERS",
        6 => "MAX_TRIES",
        7 => "PERMISSION",
        8 => "OWNERSHIP_FAILURE",
        9 => "ACCESS",
        10 => "UNSUPPORTED",
        _ => "UNKNOWN",
    };
    let mut msg = format!("The device rejected pairing: {name}");
    if let Some(delay) = map.get(&TLV_RETRY_DELAY) {
        let mut buf = [0u8; 4];
        for (i, b) in delay.iter().take(4).enumerate() {
            buf[i] = *b;
        }
        msg.push_str(&format!("; retry in {} seconds.", u32::from_le_bytes(buf)));
    }
    msg
}

// ── SRP-6a (RFC 5054, 3072-bit group, SHA-512) ───────────────────────────
fn sha512_parts(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    let out = h.finalize();
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&out);
    arr
}

fn hash_int(parts: &[&[u8]]) -> BigUint {
    BigUint::from_bytes_be(&sha512_parts(parts))
}

fn big_bytes(n: &BigUint) -> Vec<u8> {
    if n.is_zero() {
        vec![0]
    } else {
        n.to_bytes_be()
    }
}

fn pad_group(n: &BigUint) -> Vec<u8> {
    let raw = n.to_bytes_be();
    if raw.len() >= SRP_GROUP_BYTES {
        return raw;
    }
    let mut out = vec![0u8; SRP_GROUP_BYTES - raw.len()];
    out.extend_from_slice(&raw);
    out
}

fn srp_n() -> BigUint {
    BigUint::parse_bytes(SRP_N_HEX.as_bytes(), 16).expect("valid SRP prime")
}

fn srp_k(n: &BigUint) -> BigUint {
    let g = BigUint::from(5u32);
    let g_pad = pad_group(&g);
    hash_int(&[&big_bytes(n), &g_pad])
}

fn srp_password_hash(pin: &str, salt: &[u8]) -> BigUint {
    let inner = sha512_parts(&[format!("Pair-Setup:{pin}").as_bytes()]);
    hash_int(&[salt, &inner])
}

fn srp_scrambler(a: &BigUint, b: &BigUint) -> BigUint {
    hash_int(&[&pad_group(a), &pad_group(b)])
}

fn srp_session_proof(
    salt: &[u8],
    client_public: &BigUint,
    server_public: &BigUint,
    key: &[u8],
) -> [u8; 64] {
    let n = srp_n();
    let g = BigUint::from(5u32);
    let h_n = BigUint::from_bytes_be(&sha512_parts(&[&big_bytes(&n)]));
    let h_g = BigUint::from_bytes_be(&sha512_parts(&[&big_bytes(&g)]));
    let group_hash = big_bytes(&(h_n ^ h_g));
    let h_i = big_bytes(&BigUint::from_bytes_be(&sha512_parts(&[b"Pair-Setup"])));
    let a = big_bytes(client_public);
    let b = big_bytes(server_public);
    sha512_parts(&[&group_hash, &h_i, salt, &a, &b, key])
}

struct SrpClient {
    pin: String,
    private: BigUint,
    public: BigUint,
    key: Vec<u8>,
    proof: [u8; 64],
    expected_server_proof: [u8; 64],
}

impl SrpClient {
    fn new(pin: &str) -> Self {
        let mut buf = [0u8; 128];
        OsRng.fill_bytes(&mut buf);
        let mut private = BigUint::from_bytes_be(&buf);
        if private.is_zero() {
            private = BigUint::from(1u32);
        }
        Self::with_private_pin(pin, private)
    }

    fn with_private_pin(pin: &str, private: BigUint) -> Self {
        let n = srp_n();
        let public = BigUint::from(5u32).modpow(&private, &n);
        Self {
            pin: pin.to_string(),
            private,
            public,
            key: Vec::new(),
            proof: [0u8; 64],
            expected_server_proof: [0u8; 64],
        }
    }

    fn public_bytes(&self) -> Vec<u8> {
        big_bytes(&self.public)
    }

    fn process(&mut self, server_public: &[u8], salt: &[u8]) -> Result<(), String> {
        let n = srp_n();
        let b = BigUint::from_bytes_be(server_public);
        if (&b % &n).is_zero() {
            return Err("invalid SRP public value from the peer".to_string());
        }
        let u = srp_scrambler(&self.public, &b);
        let x = srp_password_hash(&self.pin, salt);
        let k = srp_k(&n);
        let gx = BigUint::from(5u32).modpow(&x, &n);
        let kgx = (&k * &gx) % &n;
        let base = (&b + &n - kgx) % &n;
        let exp = &self.private + &u * &x;
        let premaster = base.modpow(&exp, &n);
        self.key = sha512_parts(&[&big_bytes(&premaster)]).to_vec();
        self.proof = srp_session_proof(salt, &self.public, &b, &self.key);
        let a = big_bytes(&self.public);
        self.expected_server_proof = sha512_parts(&[&a, &self.proof, &self.key]);
        Ok(())
    }

    fn verify_server_proof(&self, proof: &[u8]) -> bool {
        proof == self.expected_server_proof
    }
}

// ── OPACK (subset used by pairing) ───────────────────────────────────────
#[derive(Clone, Debug, PartialEq)]
enum OValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    Array(Vec<OValue>),
    Dict(Vec<(String, OValue)>),
}

fn opack_encode(v: &OValue, out: &mut Vec<u8>) {
    match v {
        OValue::Null => out.push(3),
        OValue::Bool(true) => out.push(1),
        OValue::Bool(false) => out.push(2),
        OValue::Int(n) => {
            if (0..=0x27).contains(n) {
                out.push((*n as u8) + 8);
            } else if (0..=0xff).contains(n) {
                out.push(0x30);
                out.push(*n as u8);
            } else if (-32768..=32767).contains(n) {
                out.push(0x31);
                out.extend_from_slice(&(*n as i16).to_le_bytes());
            } else if (0..=0xffff_ffff).contains(n) {
                out.push(0x32);
                out.extend_from_slice(&(*n as u32).to_le_bytes());
            } else {
                out.push(0x33);
                out.extend_from_slice(&(*n as u64).to_le_bytes());
            }
        }
        OValue::Float(f) => {
            out.push(0x36);
            out.extend_from_slice(&f.to_le_bytes());
        }
        OValue::Str(s) => {
            let bytes = s.as_bytes();
            let len = bytes.len();
            if len <= 0x20 {
                out.push(0x40 + len as u8);
            } else if len <= 0xff {
                out.push(0x61);
                out.push(len as u8);
            } else if len <= 0xffff {
                out.push(0x62);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                out.push(0x63);
                out.extend_from_slice(&(len as u32).to_be_bytes());
            }
            out.extend_from_slice(bytes);
        }
        OValue::Bytes(b) => {
            let len = b.len();
            if len <= 0x20 {
                out.push(0x70 + len as u8);
            } else if len <= 0xff {
                out.push(0x91);
                out.push(len as u8);
            } else if len <= 0xffff {
                out.push(0x92);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                out.push(0x93);
                out.extend_from_slice(&(len as u32).to_be_bytes());
            }
            out.extend_from_slice(b);
        }
        OValue::Array(a) => {
            if a.len() < 15 {
                out.push(0xD0 + a.len() as u8);
            } else {
                out.push(0xDF);
            }
            for item in a {
                opack_encode(item, out);
            }
            if a.len() >= 15 {
                out.push(3);
            }
        }
        OValue::Dict(d) => {
            if d.len() < 15 {
                out.push(0xE0 + d.len() as u8);
            } else {
                out.push(0xEF);
            }
            for (k, val) in d {
                opack_encode(&OValue::Str(k.clone()), out);
                opack_encode(val, out);
            }
            if d.len() >= 15 {
                out.push(3);
                out.push(3);
            }
        }
    }
}

fn opack_decode(data: &[u8]) -> Result<OValue, String> {
    let mut reader = OpackReader {
        data,
        pos: 0,
        refs: Vec::new(),
    };
    let (_, value) = reader.read_obj()?;
    Ok(value)
}

struct OpackReader<'a> {
    data: &'a [u8],
    pos: usize,
    refs: Vec<OValue>,
}

impl<'a> OpackReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.pos + n > self.data.len() {
            return Err("truncated OPACK data".to_string());
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_len(&mut self, code: u8) -> Result<usize, String> {
        Ok(match code {
            1 => self.take(1)?[0] as usize,
            2 => u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as usize,
            3 => u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize,
            4 => u64::from_be_bytes(self.take(8)?.try_into().unwrap()) as usize,
            _ => return Err("invalid OPACK length code".to_string()),
        })
    }

    fn referenceable(&self, t: u8, value: &OValue) -> bool {
        match value {
            OValue::Int(n) => !(-1..=0x27).contains(n),
            OValue::Float(_) => true,
            OValue::Str(s) => !s.is_empty(),
            OValue::Bytes(b) => b.len() > 1,
            _ => {
                let _ = t;
                false
            }
        }
    }

    fn read_obj(&mut self) -> Result<(u8, OValue), String> {
        let t = self.take(1)?[0];
        match t {
            1 => Ok((t, OValue::Bool(true))),
            2 => Ok((t, OValue::Bool(false))),
            3 => Ok((t, OValue::Null)),
            6 => {
                let raw: [u8; 8] = self.take(8)?.try_into().unwrap();
                Ok((t, OValue::Float(f64::from_le_bytes(raw))))
            }
            8..=0x36 if t != 0x34 => {
                let value = match t {
                    0x30 => OValue::Int(self.take(1)?[0] as i64),
                    0x31 => OValue::Int(i16::from_le_bytes(self.take(2)?.try_into().unwrap()) as i64),
                    0x32 => OValue::Int(u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as i64),
                    0x33 => {
                        let v = u64::from_le_bytes(self.take(8)?.try_into().unwrap());
                        OValue::Int(v as i64)
                    }
                    0x35 => OValue::Float(
                        f32::from_le_bytes(self.take(4)?.try_into().unwrap()) as f64,
                    ),
                    0x36 => OValue::Float(f64::from_le_bytes(
                        self.take(8)?.try_into().unwrap(),
                    )),
                    _ => OValue::Int((t - 8) as i64),
                };
                if self.referenceable(t, &value) {
                    self.refs.push(value.clone());
                }
                Ok((t, value))
            }
            0x40..=0x64 => {
                let len = if t <= 0x60 {
                    (t - 0x40) as usize
                } else {
                    self.read_len(t - 0x60)?
                };
                let bytes = self.take(len)?;
                let s = String::from_utf8_lossy(bytes).into_owned();
                let value = OValue::Str(s);
                if self.referenceable(t, &value) {
                    self.refs.push(value.clone());
                }
                Ok((t, value))
            }
            0x70..=0x94 => {
                let len = if t <= 0x90 {
                    (t - 0x70) as usize
                } else {
                    self.read_len(t - 0x90)?
                };
                let bytes = self.take(len)?.to_vec();
                let value = OValue::Bytes(bytes);
                if self.referenceable(t, &value) {
                    self.refs.push(value.clone());
                }
                Ok((t, value))
            }
            0xA0..=0xC4 => {
                let idx = if t <= 0xC0 {
                    (t - 0xA0) as usize
                } else {
                    let n = (t - 0xC0) as usize;
                    let bytes = self.take(n)?;
                    let mut v = 0usize;
                    for (i, b) in bytes.iter().enumerate() {
                        v |= (*b as usize) << (8 * i);
                    }
                    v
                };
                let value = self
                    .refs
                    .get(idx)
                    .cloned()
                    .ok_or_else(|| "OPACK back-reference out of range".to_string())?;
                Ok((t, value))
            }
            0xD0..=0xDF => {
                if t == 0xDF {
                    let mut arr = Vec::new();
                    loop {
                        let (et, v) = self.read_obj()?;
                        if et == 3 {
                            break;
                        }
                        arr.push(v);
                    }
                    Ok((t, OValue::Array(arr)))
                } else {
                    let count = (t - 0xD0) as usize;
                    let mut arr = Vec::with_capacity(count);
                    for _ in 0..count {
                        arr.push(self.read_obj()?.1);
                    }
                    Ok((t, OValue::Array(arr)))
                }
            }
            0xE0..=0xEF => {
                let mut dict = Vec::new();
                if t == 0xEF {
                    loop {
                        let (kt, key) = self.read_obj()?;
                        let (_, val) = self.read_obj()?;
                        if kt == 3 {
                            break;
                        }
                        let key = match key {
                            OValue::Str(s) => s,
                            other => format!("{other:?}"),
                        };
                        dict.push((key, val));
                    }
                } else {
                    let count = (t - 0xE0) as usize;
                    for _ in 0..count {
                        let (_, key) = self.read_obj()?;
                        let (_, val) = self.read_obj()?;
                        let key = match key {
                            OValue::Str(s) => s,
                            other => format!("{other:?}"),
                        };
                        dict.push((key, val));
                    }
                }
                Ok((t, OValue::Dict(dict)))
            }
            _ => Err(format!("invalid OPACK object type 0x{t:02x}")),
        }
    }
}

fn opack_device_info(host_id: &str, hostname: &str) -> Vec<u8> {
    let alt_irk = vec![
        0xe9, 0xe8, 0x2d, 0xc0, 0x6a, 0x49, 0x79, 0x6b, 0x56, 0x6f, 0x74, 0x00, 0x19, 0xb1, 0xc7,
        0x7b,
    ];
    let value = OValue::Dict(vec![
        ("altIRK".to_string(), OValue::Bytes(alt_irk)),
        ("btAddr".to_string(), OValue::Str("11:22:33:44:55:66".to_string())),
        ("mac".to_string(), OValue::Bytes(vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66])),
        (
            "remotepairing_serial_number".to_string(),
            OValue::Str("AAAAAAAAAAAA".to_string()),
        ),
        ("accountID".to_string(), OValue::Str(host_id.to_string())),
        ("model".to_string(), OValue::Str("computer-model".to_string())),
        ("name".to_string(), OValue::Str(hostname.to_string())),
    ]);
    let mut out = Vec::new();
    opack_encode(&value, &mut out);
    out
}

fn opack_alt_irk(data: &[u8]) -> Option<Vec<u8>> {
    let value = opack_decode(data).ok()?;
    let OValue::Dict(dict) = value else {
        return None;
    };
    for (k, v) in dict {
        if k == "altIRK" {
            if let OValue::Bytes(b) = v {
                if b.len() == 16 {
                    return Some(b);
                }
            }
        }
    }
    None
}

// ── crypto helpers ───────────────────────────────────────────────────────
fn hkdf_sha512(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], len: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha512>::new(salt, ikm);
    let mut okm = vec![0u8; len];
    hk.expand(info, &mut okm).expect("valid HKDF length");
    okm
}

fn random32() -> Result<[u8; 32], String> {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    Ok(buf)
}

fn ps_msg05_nonce() -> [u8; 12] {
    *b"\x00\x00\x00\x00PS-Msg05"
}

fn ps_msg06_nonce() -> [u8; 12] {
    *b"\x00\x00\x00\x00PS-Msg06"
}

fn pv_msg03_nonce() -> [u8; 12] {
    *b"\x00\x00\x00\x00PV-Msg03"
}

// ── pairing record storage (~/.pymobiledevice3/remote_<id>.plist) ────────
fn home_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("."))
}

fn records_dir() -> PathBuf {
    home_dir().join(".pymobiledevice3")
}

fn safe_identifier(identifier: &str) -> String {
    identifier
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn record_path(identifier: &str) -> PathBuf {
    records_dir().join(format!("remote_{}.plist", safe_identifier(identifier)))
}

#[cfg(windows)]
fn hostname() -> String {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetComputerNameExW(
            name_type: i32,
            buffer: *mut u16,
            size: *mut u32,
        ) -> i32;
    }
    // ComputerNameDnsHostname = 1 (same casing as Python's platform.node()).
    let mut buf = [0u16; 256];
    let mut size = buf.len() as u32;
    let ok = unsafe { GetComputerNameExW(1, buf.as_mut_ptr(), &mut size) };
    if ok != 0 && size > 0 {
        return String::from_utf16_lossy(&buf[..size as usize]);
    }
    std::env::var("COMPUTERNAME")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "ATVLoader".to_string())
}

#[cfg(not(windows))]
fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("COMPUTERNAME").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "ATVLoader".to_string())
}

fn generate_host_id(hostname: &str) -> String {
    uuid::Uuid::new_v3(&uuid::Uuid::NAMESPACE_DNS, hostname.as_bytes())
        .to_string()
        .to_ascii_uppercase()
}

/// UUID presented in the RSD RemoteXPC handshake (`default_handshake_uuid`
/// in pymobiledevice3): the deterministic host id.
pub(crate) fn default_handshake_uuid() -> uuid::Uuid {
    uuid::Uuid::parse_str(&generate_host_id(&hostname()))
        .unwrap_or_else(|_| uuid::Uuid::new_v3(&uuid::Uuid::NAMESPACE_DNS, hostname().as_bytes()))
}

fn plist_get_value(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let start = xml.find(&needle)? + needle.len();
    let rest = &xml[start..];
    let trimmed = rest.trim_start();
    if let Some(after) = trimmed.strip_prefix("<data>") {
        let end = after.find("</data>")?;
        let clean: String = after[..end].chars().filter(|c| !c.is_whitespace()).collect();
        Some(format!("data:{clean}"))
    } else if let Some(after) = trimmed.strip_prefix("<string>") {
        let end = after.find("</string>")?;
        let s = after[..end]
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">");
        Some(format!("string:{s}"))
    } else {
        None
    }
}

fn decode_plist_data(xml: &str, key: &str) -> Option<Vec<u8>> {
    let value = plist_get_value(xml, key)?;
    let b64 = value.strip_prefix("data:")?;
    STANDARD.decode(b64).ok()
}

fn decode_plist_string(xml: &str, key: &str) -> Option<String> {
    let value = plist_get_value(xml, key)?;
    Some(value.strip_prefix("string:")?.to_string())
}

fn read_pair_record_at(path: &Path) -> Option<PairRecord> {
    let bytes = std::fs::read(path).ok()?;
    let xml = String::from_utf8_lossy(&bytes);
    let public_key = decode_plist_data(&xml, "public_key")?;
    let private_key = decode_plist_data(&xml, "private_key")?;
    let remote_unlock_host_key =
        decode_plist_string(&xml, "remote_unlock_host_key").unwrap_or_default();
    let peer_alt_irk = decode_plist_data(&xml, "peer_alt_irk");
    let host_identifier = decode_plist_string(&xml, "host_identifier");
    Some(PairRecord {
        public_key,
        private_key,
        remote_unlock_host_key,
        peer_alt_irk,
        host_identifier,
    })
}

pub(crate) fn read_pair_record(identifier: &str) -> Option<PairRecord> {
    read_pair_record_at(&record_path(identifier))
}

fn write_pair_record_at(path: &Path, record: &PairRecord) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
    }
    let mut entries: Vec<(String, String)> = Vec::new();
    if let Some(irk) = &record.peer_alt_irk {
        entries.push((
            "peer_alt_irk".to_string(),
            format!("<data>{}</data>", STANDARD.encode(irk)),
        ));
    }
    entries.push((
        "private_key".to_string(),
        format!("<data>{}</data>", STANDARD.encode(&record.private_key)),
    ));
    entries.push((
        "public_key".to_string(),
        format!("<data>{}</data>", STANDARD.encode(&record.public_key)),
    ));
    entries.push((
        "remote_unlock_host_key".to_string(),
        format!("<string>{}</string>", record.remote_unlock_host_key),
    ));
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n",
    );
    for (key, value) in entries {
        xml.push_str(&format!("\t<key>{key}</key>\n\t{value}\n"));
    }
    xml.push_str("</dict>\n</plist>\n");
    std::fs::write(path, xml).map_err(|e| format!("could not write {}: {e}", path.display()))
}

/// Delete pairing records that predate `altIRK` support (same behaviour as
/// `clear_stale_pair_records()` in the Python app).
pub fn clear_stale_pair_records() -> usize {
    let dir = records_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("remote_") || !name.ends_with(".plist") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let xml = String::from_utf8_lossy(&bytes);
        let has_irk = decode_plist_data(&xml, "peer_alt_irk")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        if has_irk {
            continue;
        }
        if std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

// ── RemotePairing protocol ───────────────────────────────────────────────
pub(crate) struct PairConn {
    stream: TcpStream,
    seq: u64,
    encrypted_seq: u64,
    hostname: String,
    host_id: String,
    model: String,
    identifier: String,
    encryption_key: Option<[u8; 32]>,
    client_cipher: Option<ChaCha20Poly1305>,
    server_cipher: Option<ChaCha20Poly1305>,
}

impl PairConn {
    fn connect(address: &str, port: u16) -> Result<TcpStream, String> {
        let addr: SocketAddr = format!("{address}:{port}")
            .parse()
            .map_err(|e| format!("invalid address: {e}"))?;
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
            .map_err(|e| format!("connection failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }

    fn new(stream: TcpStream, identifier: &str) -> Self {
        let hostname = hostname();
        let host_id = generate_host_id(&hostname);
        Self {
            stream,
            seq: 0,
            encrypted_seq: 0,
            hostname,
            host_id,
            model: String::new(),
            identifier: identifier.to_string(),
            encryption_key: None,
            client_cipher: None,
            server_cipher: None,
        }
    }

    fn send_frame(&mut self, body: &[u8]) -> Result<(), String> {
        let len = u16::try_from(body.len()).map_err(|_| "frame too large".to_string())?;
        let mut pkt = Vec::with_capacity(11 + body.len());
        pkt.extend_from_slice(RP_MAGIC);
        pkt.extend_from_slice(&len.to_be_bytes());
        pkt.extend_from_slice(body);
        self.stream
            .write_all(&pkt)
            .map_err(|e| format!("send failed: {e}"))?;
        self.stream
            .flush()
            .map_err(|e| format!("send failed: {e}"))
    }

    fn recv_frame(&mut self) -> Result<Value, String> {
        let mut magic = [0u8; 9];
        self.stream
            .read_exact(&mut magic)
            .map_err(|e| format!("connection closed: {e}"))?;
        if &magic != RP_MAGIC {
            return Err("unexpected remote pairing frame".to_string());
        }
        let mut len_buf = [0u8; 2];
        self.stream
            .read_exact(&mut len_buf)
            .map_err(|e| format!("connection closed: {e}"))?;
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        self.stream
            .read_exact(&mut body)
            .map_err(|e| format!("connection closed: {e}"))?;
        serde_json::from_slice(&body).map_err(|e| format!("invalid response: {e}"))
    }

    fn send_plain_only(&mut self, plain: Value) -> Result<(), String> {
        let envelope = json!({
            "message": {"plain": {"_0": plain}},
            "originatedBy": "host",
            "sequenceNumber": self.seq,
        });
        self.seq += 1;
        let body = serde_json::to_vec(&envelope).map_err(|e| e.to_string())?;
        self.send_frame(&body)
    }

    fn send_plain_request(&mut self, plain: Value) -> Result<Value, String> {
        self.send_plain_only(plain)?;
        self.recv_frame()
    }

    fn send_pairing_data(
        &mut self,
        tlv: &[u8],
        kind: &str,
        sending_host: Option<&str>,
        start_new_session: bool,
    ) -> Result<(), String> {
        let mut inner = Map::new();
        inner.insert("data".to_string(), Value::String(STANDARD.encode(tlv)));
        inner.insert("kind".to_string(), Value::String(kind.to_string()));
        if let Some(host) = sending_host {
            inner.insert(
                "sendingHost".to_string(),
                Value::String(host.to_string()),
            );
        }
        inner.insert(
            "startNewSession".to_string(),
            Value::Bool(start_new_session),
        );
        let plain = json!({
            "event": {"_0": {"pairingData": {"_0": Value::Object(inner)}}}
        });
        self.send_plain_only(plain)
    }

    fn send_receive_pairing_data(
        &mut self,
        tlv: &[u8],
        kind: &str,
        sending_host: Option<&str>,
        start_new_session: bool,
    ) -> Result<Vec<u8>, String> {
        self.send_pairing_data(tlv, kind, sending_host, start_new_session)?;
        let response = self.recv_frame()?;
        let event = plain_event(&response)?;
        pairing_data_from_event(event)
    }

    fn send_pair_verify_failed(&mut self) -> Result<(), String> {
        self.send_plain_only(json!({"event": {"_0": {"pairVerifyFailed": {}}}}))
    }

    pub(crate) fn handshake(&mut self) -> Result<(), String> {
        let plain = json!({
            "request": {"_0": {"handshake": {"_0": {
                "hostOptions": {"attemptPairVerify": true},
                "wireProtocolVersion": WIRE_PROTOCOL_VERSION,
            }}}}
        });
        let response = self.send_plain_request(plain)?;
        let handshake = response
            .pointer("/message/plain/_0/response/_1/handshake/_0")
            .ok_or_else(|| "unexpected handshake response".to_string())?;
        self.model = handshake
            .pointer("/peerDeviceInfo/model")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(())
    }

    pub(crate) fn validate_pairing(&mut self) -> Result<bool, String> {
        let secret_bytes = random32()?;
        let x_secret = StaticSecret::from(secret_bytes);
        let x_public = X25519PublicKey::from(&x_secret).to_bytes();
        let tlv = tlv_encode(&[(TLV_STATE, &[1]), (TLV_PUBLIC_KEY, &x_public)]);
        self.send_pairing_data(&tlv, "verifyManualPairing", None, true)?;
        let response = self.recv_frame()?;
        let event = plain_event(&response)?;
        let data = pairing_data_from_event(event)?;
        let map = tlv_decode(&data);
        if map.contains_key(&TLV_ERROR) {
            self.send_pair_verify_failed()?;
            return Ok(false);
        }
        let peer_pub: [u8; 32] = map
            .get(&TLV_PUBLIC_KEY)
            .and_then(|v| v.as_slice().try_into().ok())
            .ok_or_else(|| "missing pair-verify public key".to_string())?;
        let shared = x_secret.diffie_hellman(&X25519PublicKey::from(peer_pub));
        let shared_bytes = shared.to_bytes();
        let derived = hkdf_sha512(
            &shared_bytes,
            Some(b"Pair-Verify-Encrypt-Salt"),
            b"Pair-Verify-Encrypt-Info",
            32,
        );
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&derived));

        let record = read_pair_record(&self.identifier);
        let (signing_key, host_id) = if let Some(record) = record {
            if record.private_key.len() == 32 {
                let mut secret = [0u8; 32];
                secret.copy_from_slice(&record.private_key);
                (
                    SigningKey::from_bytes(&secret),
                    record
                        .host_identifier
                        .unwrap_or_else(|| self.host_id.clone()),
                )
            } else {
                (SigningKey::from_bytes(&[0u8; 32]), self.host_id.clone())
            }
        } else {
            (SigningKey::from_bytes(&[0u8; 32]), self.host_id.clone())
        };
        let mut signbuf = Vec::new();
        signbuf.extend_from_slice(&x_public);
        signbuf.extend_from_slice(host_id.as_bytes());
        signbuf.extend_from_slice(&peer_pub);
        let signature = signing_key.sign(&signbuf).to_bytes();
        let inner = tlv_encode(&[
            (TLV_IDENTIFIER, host_id.as_bytes()),
            (TLV_SIGNATURE, &signature),
        ]);
        let encrypted = cipher
            .encrypt(Nonce::from_slice(&pv_msg03_nonce()), inner.as_slice())
            .map_err(|e| format!("encrypt failed: {e}"))?;
        let out = tlv_encode(&[(TLV_STATE, &[3]), (TLV_ENCRYPTED_DATA, &encrypted)]);
        let response =
            self.send_receive_pairing_data(&out, "verifyManualPairing", None, false)?;
        let map = tlv_decode(&response);
        if map.contains_key(&TLV_ERROR) {
            self.send_pair_verify_failed()?;
            return Ok(false);
        }
        let client_key = hkdf_sha512(&shared_bytes, None, b"ClientEncrypt-main", 32);
        let server_key = hkdf_sha512(&shared_bytes, None, b"ServerEncrypt-main", 32);
        self.encryption_key = Some(shared_bytes);
        self.client_cipher = Some(ChaCha20Poly1305::new(Key::from_slice(&client_key)));
        self.server_cipher = Some(ChaCha20Poly1305::new(Key::from_slice(&server_key)));
        Ok(true)
    }

    pub(crate) fn psk(&self) -> Option<[u8; 32]> {
        self.encryption_key
    }

    pub(crate) fn encrypted_request(&mut self, request: Value) -> Result<Value, String> {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..8].copy_from_slice(&self.encrypted_seq.to_le_bytes());
        let encrypted = {
            let client = self
                .client_cipher
                .as_ref()
                .ok_or_else(|| "encrypted channel is not ready".to_string())?;
            let plaintext = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
            client
                .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_slice())
                .map_err(|_| "could not encrypt request".to_string())?
        };
        let envelope = json!({
            "message": {"streamEncrypted": {"_0": STANDARD.encode(&encrypted)}},
            "originatedBy": "host",
            "sequenceNumber": self.seq,
        });
        let body = serde_json::to_vec(&envelope).map_err(|e| e.to_string())?;
        self.send_frame(&body)?;
        let response = self.recv_frame()?;
        self.encrypted_seq += 1;
        let encrypted_response = response
            .pointer("/message/streamEncrypted/_0")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("unexpected encrypted response: {response}"))?;
        let ciphertext = STANDARD
            .decode(encrypted_response)
            .map_err(|e| format!("invalid encrypted response: {e}"))?;
        let plain = {
            let server = self
                .server_cipher
                .as_ref()
                .ok_or_else(|| "encrypted channel is not ready".to_string())?;
            server
                .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
                .map_err(|_| "could not decrypt device response".to_string())?
        };
        let value: Value = serde_json::from_slice(&plain)
            .map_err(|e| format!("invalid device response: {e}"))?;
        let resp = value
            .pointer("/response/_1")
            .cloned()
            .ok_or_else(|| format!("unexpected device response: {}", String::from_utf8_lossy(&plain)))?;
        if let Some(err) = resp.get("errorExtended") {
            let desc = err
                .pointer("/_0/userInfo/NSLocalizedDescription")
                .and_then(Value::as_str)
                .unwrap_or("device error");
            return Err(desc.to_string());
        }
        Ok(resp)
    }

    pub(crate) fn create_tcp_listener(&mut self) -> Result<u16, String> {
        let key = self
            .encryption_key
            .ok_or_else(|| "missing encryption key".to_string())?;
        let request = json!({
            "request": {"_0": {"createListener": {
                "key": STANDARD.encode(key),
                "peerConnectionsInfo": [{
                    "owningPID": std::process::id(),
                    "owningProcessName": "CoreDeviceService"
                }],
                "transportProtocolType": "tcp"
            }}}
        });
        let response = self.encrypted_request(request)?;
        let listener = response
            .get("createListener")
            .ok_or_else(|| format!("unexpected createListener response: {response}"))?;
        let port = listener
            .get("port")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("missing listener port: {response}"))?;
        Ok(port as u16)
    }

    fn request_pair_consent(
        &mut self,
        pin_provider: &mut dyn FnMut() -> Option<String>,
    ) -> Result<SrpClient, String> {
        let m1 = tlv_encode(&[(TLV_METHOD, &[0]), (TLV_STATE, &[1])]);
        let host = self.hostname.clone();
        self.send_pairing_data(&m1, "setupManualPairing", Some(&host), true)?;
        let response = self.recv_frame()?;
        let event = plain_event(&response)?.clone();
        let (data, ask_pin) = if let Some(rejected) = event.get("pairingRejectedWithError") {
            let desc = rejected
                .pointer("/wrappedError/userInfo/NSLocalizedDescription")
                .and_then(Value::as_str)
                .unwrap_or("pairing rejected");
            return Err(desc.to_string());
        } else if event.get("awaitingUserConsent").is_some() {
            let response = self.recv_frame()?;
            let event = plain_event(&response)?;
            (pairing_data_from_event(event)?, false)
        } else {
            let data = pairing_data_from_event(&event)?;
            let ask_pin =
                self.model.contains("AppleTV") || self.model.contains("RealityDevice");
            (data, ask_pin)
        };
        let map = tlv_decode(&data);
        if map.contains_key(&TLV_ERROR) {
            return Err(describe_pairing_error(&map));
        }
        let server_public = map
            .get(&TLV_PUBLIC_KEY)
            .cloned()
            .ok_or_else(|| "missing SRP public key".to_string())?;
        let salt = map
            .get(&TLV_SALT)
            .cloned()
            .ok_or_else(|| "missing SRP salt".to_string())?;
        let pin = if ask_pin {
            match pin_provider() {
                Some(pin) => {
                    let trimmed = pin.trim();
                    if trimmed.is_empty() {
                        "000000".to_string()
                    } else {
                        trimmed.to_string()
                    }
                }
                None => return Err(tr("Pairing cancelled")),
            }
        } else {
            "000000".to_string()
        };
        let mut client = SrpClient::new(&pin);
        client.process(&server_public, &salt)?;
        Ok(client)
    }

    fn verify_proof(&mut self, client: &SrpClient) -> Result<(), String> {
        let public = client.public_bytes();
        let tlv = tlv_encode(&[
            (TLV_STATE, &[3]),
            (TLV_PUBLIC_KEY, &public),
            (TLV_PROOF, &client.proof),
        ]);
        let host = self.hostname.clone();
        let response =
            self.send_receive_pairing_data(&tlv, "setupManualPairing", Some(&host), false)?;
        let map = tlv_decode(&response);
        if map.contains_key(&TLV_ERROR) {
            return Err(describe_pairing_error(&map));
        }
        let proof = map
            .get(&TLV_PROOF)
            .ok_or_else(|| "missing server SRP proof".to_string())?;
        if !client.verify_server_proof(proof) {
            return Err("The device rejected pairing: AUTHENTICATION".to_string());
        }
        Ok(())
    }

    fn save_pair_record_on_peer(&mut self, client: &SrpClient) -> Result<PairRecord, String> {
        let setup_key = hkdf_sha512(
            &client.key,
            Some(b"Pair-Setup-Encrypt-Salt"),
            b"Pair-Setup-Encrypt-Info",
            32,
        );
        let sign_material = hkdf_sha512(
            &client.key,
            Some(b"Pair-Setup-Controller-Sign-Salt"),
            b"Pair-Setup-Controller-Sign-Info",
            32,
        );
        let ed_secret = random32()?;
        let signing_key = SigningKey::from_bytes(&ed_secret);
        let ed_public = signing_key.verifying_key().to_bytes();
        let mut signbuf = Vec::new();
        signbuf.extend_from_slice(&sign_material);
        signbuf.extend_from_slice(self.host_id.as_bytes());
        signbuf.extend_from_slice(&ed_public);
        let signature = signing_key.sign(&signbuf).to_bytes();
        let info = opack_device_info(&self.host_id, &self.hostname);
        let inner = tlv_encode(&[
            (TLV_IDENTIFIER, self.host_id.as_bytes()),
            (TLV_PUBLIC_KEY, &ed_public),
            (TLV_SIGNATURE, &signature),
            (TLV_INFO, &info),
        ]);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&setup_key));
        let encrypted = cipher
            .encrypt(Nonce::from_slice(&ps_msg05_nonce()), inner.as_slice())
            .map_err(|e| format!("encrypt failed: {e}"))?;
        let outer = tlv_encode(&[
            (TLV_ENCRYPTED_DATA, &encrypted),
            (TLV_STATE, &[5]),
        ]);
        let host = self.hostname.clone();
        let response =
            self.send_receive_pairing_data(&outer, "setupManualPairing", Some(&host), false)?;
        let map = tlv_decode(&response);
        if map.contains_key(&TLV_ERROR) {
            return Err(describe_pairing_error(&map));
        }
        let encrypted_response = map
            .get(&TLV_ENCRYPTED_DATA)
            .ok_or_else(|| "missing encrypted pairing response".to_string())?;
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&ps_msg06_nonce()),
                encrypted_response.as_slice(),
            )
            .map_err(|_| "could not decrypt device pairing response".to_string())?;
        let inner_map = tlv_decode(&plain);
        let alt_irk = inner_map
            .get(&TLV_INFO)
            .and_then(|info| opack_alt_irk(info));
        Ok(PairRecord {
            public_key: ed_public.to_vec(),
            private_key: ed_secret.to_vec(),
            remote_unlock_host_key: String::new(),
            peer_alt_irk: alt_irk,
            host_identifier: None,
        })
    }
}

fn plain_event(response: &Value) -> Result<&Value, String> {
    response
        .pointer("/message/plain/_0/event/_0")
        .ok_or_else(|| format!("unexpected pairing response: {response}"))
}

fn pairing_data_from_event(event: &Value) -> Result<Vec<u8>, String> {
    if let Some(data) = event
        .pointer("/pairingData/_0/data")
        .and_then(Value::as_str)
    {
        return STANDARD
            .decode(data)
            .map_err(|e| format!("invalid pairing data: {e}"));
    }
    if let Some(rejected) = event.get("pairingRejectedWithError") {
        let desc = rejected
            .pointer("/wrappedError/userInfo/NSLocalizedDescription")
            .and_then(Value::as_str)
            .unwrap_or("pairing rejected");
        return Err(desc.to_string());
    }
    Err(format!("unexpected pairing event: {event}"))
}

/// Pair with an Apple TV over the manual-pairing service. Returns the saved
/// pairing record identifier on success.
/// Open a paired RemotePairing connection and complete pair-verify, leaving
/// the encrypted control channel ready for tunnel requests.
pub(crate) fn connect_verified(
    address: &str,
    port: u16,
    identifier: &str,
) -> Result<PairConn, String> {
    let stream = PairConn::connect(address, port)?;
    let mut conn = PairConn::new(stream, identifier);
    conn.handshake()?;
    if !conn.validate_pairing()? {
        return Err("pairing record was rejected by the device (pair again)".to_string());
    }
    Ok(conn)
}

pub fn pair_device(
    address: &str,
    mut port: u16,
    identifier: &str,
    progress: &dyn Fn(&str),
    mut pin_provider: impl FnMut() -> Option<String>,
) -> Result<(), String> {
    let removed = clear_stale_pair_records();
    if removed > 0 {
        progress(&trf(
            "Removed {count} outdated pairing record(s)",
            &[("count", removed.to_string())],
        ));
    }

    progress(&tr("Getting fresh connection..."));
    let mut effective_identifier = identifier.to_string();
    if let Some(fresh) = discovery::refresh_device(address, Duration::from_secs(5)) {
        port = fresh.port;
        if !fresh.identifier.is_empty() {
            effective_identifier = fresh.identifier.clone();
        }
        progress(&trf(
            "Fresh port: {address}:{port}",
            &[
                ("address", address.to_string()),
                ("port", port.to_string()),
            ],
        ));
    }

    progress(&trf(
        "Connecting to {address}:{port}...",
        &[
            ("address", address.to_string()),
            ("port", port.to_string()),
        ],
    ));
    progress(&tr("Apple TV will show a PIN — enter it when prompted"));

    let stream = PairConn::connect(address, port)?;
    let mut conn = PairConn::new(stream, &effective_identifier);
    conn.handshake()?;

    if conn.validate_pairing()? {
        progress(&tr("Already paired!"));
        return Ok(());
    }

    let client = conn.request_pair_consent(&mut pin_provider)?;
    conn.verify_proof(&client)?;
    let record = conn.save_pair_record_on_peer(&client)?;
    write_pair_record_at(&record_path(&effective_identifier), &record)?;
    progress(&tr("Paired successfully!"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn tlv_roundtrip_and_fragmentation() {
        let big: Vec<u8> = (0..300).map(|i| (i % 256) as u8).collect();
        let encoded = tlv_encode(&[
            (TLV_STATE, &[1]),
            (TLV_PUBLIC_KEY, &big),
            (TLV_PROOF, &[9, 8, 7]),
        ]);
        let map = tlv_decode(&encoded);
        assert_eq!(map.get(&TLV_STATE).unwrap(), &vec![1]);
        assert_eq!(map.get(&TLV_PUBLIC_KEY).unwrap(), &big);
        assert_eq!(map.get(&TLV_PROOF).unwrap(), &vec![9, 8, 7]);
    }

    #[test]
    fn srp_matches_python_reference_vector() {
        let salt = hex("000102030405060708090a0b0c0d0e0f");
        let server_public = hex("59b560c41b1a8d1be675844b72a8ceb08466881af30df0b1fd0251230141ec3ba0743ea385cc359ed05cd6eb16759dad58ff7432435cc0d3547e2d6715893bc4470100248b71ac3785a11a2cd697ca9a561f5d071b02c650fa3ef2d386a20f7964713b6145eafc7dcfa73572fdc0be8f167bfcccfa95fddba0c300740613e45eda1ce4e883a69fa84a58fa7ca8691d689594053ea8f32a448814ff28ad42750e95da54c56c5f090c9eec4eebdf76c6d8dd1c4f571f0e0a40c023bddb1dbfe794e0eb3ee5aea7f172419afff705ed6b6f38e849f57f88cadfcb44472c09a34fc9fcfc3e46b8a0e0e1fd4630182f7adeebdd3e7a0e0f17e8f624ea32f807c732e81062a580f87019e8a3b8dc7b703380157729c9a63705bca89fa552589f6b165a5f2bea4a248199bde3694be7a5acb2718e923120b5b0c72cb4fe299aec3f6cad2d331dcd4535c3f0a278df133540c582ee97a82d13d5d95955d53f094ec7ddd0058f26a8eff2c5a033abc1bf2322bcc4f3080f66aa0572e361f3e9c9ec1097ed");
        let private = BigUint::parse_bytes(
            b"123456789012345678901234567890",
            10,
        )
        .unwrap();
        let mut client = SrpClient::with_private_pin("123456", private);
        assert_eq!(
            client.public_bytes(),
            hex("884e92e2b91855c285e4d1d407cc2cf0f7cc3c35300f493991fd17686a61ecea1652ce1521693d699d7695b48f9a8aed83b2ee63187f8ee439b8fb3e1ed655c91b388940188576779694fdd1251c2408cf9136a276c8a5090128204f6c69806e80afbb72e5e4eb5eb9a514ed3660e2a12cf5f4e718cd953a07418e0c87d82cb0b5b996ca940c03493cfd285fe47d3f6511412bda4fb69cbb430fca2c85219473a1da446cd7099da93f6500dc7b96eec6cc916cde6b6b0f6408dea26ec1f1d5744cbba887287f8e069da963584980037b24acd2a1a2ec6a53d7c51bc636a8f8b8cc116473a58468b6ea71e839bf3adb793882db0fc5af9b104831be561005ad580af30bdc2a1531f5d820cfd406ea4354de40f11cccc2b085046ba636c02c3d790ec375d8fe0df3cd73fda1ed425e360bfa8e8c1a9ae7a23657c47f8639f3b5621e858688e12daab376119f8a312dd8c156c2be2470aa057f93bf564bf1badd3d0b5cdb6346a2de77cf4f66009e9cce265bc39a21933408c6ab215b84c5bca762")
        );
        client.process(&server_public, &salt).unwrap();
        assert_eq!(
            client.key,
            hex("85dacfc87b71ee23fbcc82269c4e21b234ff9f11544574eb8d5868816c3936c9344ba444cec5fee334a97f4cd9f937197fa300b57fe693f8a114857e5470f34d")
        );
        assert_eq!(
            client.proof.to_vec(),
            hex("ee67164ce551c4a75fce8e59521a413876b8ff5dc79ad4018a0532849ef0ac7000435c1c5067e941ee18d3bae1f2aa49729df1d85ce3110939ae196edbe3be82")
        );
        assert!(client.verify_server_proof(
           
            &hex("0421b2e25d7239f6537eb35fccd1603011ff85f7b6b809fd2eacee2a87dc457a9691bfaedfaaf683a7f7cee22bcd1c3abab02db5b6ae88db61ef58a6956a9f24")
        ));
    }

    #[test]
    fn opack_roundtrip_and_alt_irk() {
        let data = opack_device_info("HOST-ID", "TESTHOST");
        assert_eq!(
            opack_alt_irk(&data),
            Some(vec![
                0xe9, 0xe8, 0x2d, 0xc0, 0x6a, 0x49, 0x79, 0x6b, 0x56, 0x6f, 0x74, 0x00, 0x19,
                0xb1, 0xc7, 0x7b
            ])
        );
        let value = opack_decode(&data).unwrap();
        let OValue::Dict(dict) = value else {
            panic!("expected dict");
        };
        assert!(dict
            .iter()
            .any(|(k, v)| k == "accountID" && *v == OValue::Str("HOST-ID".to_string())));
    }

    #[test]
    fn pairing_record_roundtrip() {
        let dir = std::env::temp_dir().join(format!("atvloader_pair_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("remote_test.plist");
        let record = PairRecord {
            public_key: vec![1, 2, 3],
            private_key: vec![4, 5, 6],
            remote_unlock_host_key: String::new(),
            peer_alt_irk: Some(vec![7; 16]),
            host_identifier: None,
        };
        write_pair_record_at(&path, &record).unwrap();
        let back = read_pair_record_at(&path).unwrap();
        assert_eq!(back.public_key, record.public_key);
        assert_eq!(back.private_key, record.private_key);
        assert_eq!(back.peer_alt_irk, record.peer_alt_irk);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
