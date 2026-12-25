//! Minimal TLS 1.2 PSK client (TLS_PSK_WITH_AES_128_GCM_SHA256) used by the
//! RemotePairing TCP tunnel listener on iOS 18.2+/tvOS 18.2+.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce as GcmNonce};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_SERVER_KEY_EXCHANGE: u8 = 12;
const HS_SERVER_HELLO_DONE: u8 = 14;
const HS_CLIENT_KEY_EXCHANGE: u8 = 16;
const HS_FINISHED: u8 = 20;

const CIPHER_PSK_AES_128_GCM_SHA256: u16 = 0x00A8;

pub struct TlsSplit {
    pub reader: TlsReader,
    pub writer: TlsWriter,
}

pub struct TlsReader {
    stream: TcpStream,
    seq: u64,
    key: Aes128Gcm,
    iv: [u8; 4],
}

pub struct TlsWriter {
    stream: TcpStream,
    seq: u64,
    key: Aes128Gcm,
    iv: [u8; 4],
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn prf(secret: &[u8], label: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut full_seed = Vec::with_capacity(label.len() + seed.len());
    full_seed.extend_from_slice(label);
    full_seed.extend_from_slice(seed);
    let mut a = hmac_sha256(secret, &full_seed);
    let mut out = Vec::with_capacity(len + 32);
    while out.len() < len {
        let mut input = Vec::with_capacity(a.len() + full_seed.len());
        input.extend_from_slice(&a);
        input.extend_from_slice(&full_seed);
        out.extend_from_slice(&hmac_sha256(secret, &input));
        a = hmac_sha256(secret, &a);
    }
    out.truncate(len);
    out
}

fn tls_aad(seq: u64, content_type: u8, version: [u8; 2], plain_len: usize) -> [u8; 13] {
    let mut aad = [0u8; 13];
    aad[..8].copy_from_slice(&seq.to_be_bytes());
    aad[8] = content_type;
    aad[9..11].copy_from_slice(&version);
    aad[11..13].copy_from_slice(&(plain_len as u16).to_be_bytes());
    aad
}

fn encrypt_record(
    key: &Aes128Gcm,
    iv: &[u8; 4],
    seq: u64,
    content_type: u8,
    version: [u8; 2],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let explicit = seq.to_be_bytes();
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[..4].copy_from_slice(iv);
    nonce_bytes[4..].copy_from_slice(&explicit);
    let aad = tls_aad(seq, content_type, version, plaintext.len());
    let ciphertext = key
        .encrypt(
            GcmNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "TLS encryption failed".to_string())?;
    let mut payload = Vec::with_capacity(8 + ciphertext.len());
    payload.extend_from_slice(&explicit);
    payload.extend_from_slice(&ciphertext);
    Ok(payload)
}

fn decrypt_record(
    key: &Aes128Gcm,
    iv: &[u8; 4],
    seq: u64,
    content_type: u8,
    version: [u8; 2],
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if payload.len() < 8 + 16 {
        return Err("TLS record too short".to_string());
    }
    let explicit = &payload[..8];
    let ciphertext = &payload[8..];
    let plain_len = ciphertext.len() - 16;
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[..4].copy_from_slice(iv);
    nonce_bytes[4..].copy_from_slice(explicit);
    let aad = tls_aad(seq, content_type, version, plain_len);
    key.decrypt(
        GcmNonce::from_slice(&nonce_bytes),
        Payload {
            msg: ciphertext,
            aad: &aad,
        },
    )
    .map_err(|_| "TLS record authentication failed".to_string())
}

fn write_record(
    stream: &mut TcpStream,
    content_type: u8,
    version: [u8; 2],
    payload: &[u8],
) -> Result<(), String> {
    if payload.len() > 0x4000 + 2048 {
        return Err("TLS record too large".to_string());
    }
    let mut header = [0u8; 5];
    header[0] = content_type;
    header[1..3].copy_from_slice(&version);
    header[3..5].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    stream
        .write_all(&header)
        .map_err(|e| format!("TLS send failed: {e}"))?;
    stream
        .write_all(payload)
        .map_err(|e| format!("TLS send failed: {e}"))?;
    stream.flush().map_err(|e| format!("TLS send failed: {e}"))
}

fn read_record(stream: &mut TcpStream) -> Result<(u8, [u8; 2], Vec<u8>), String> {
    let mut header = [0u8; 5];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("TLS connection closed: {e}"))?;
    let content_type = header[0];
    let version = [header[1], header[2]];
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > 0x4800 {
        return Err("TLS record too large".to_string());
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| format!("TLS connection closed: {e}"))?;
    Ok((content_type, version, payload))
}

fn alert_error(payload: &[u8]) -> String {
    let desc = payload.get(1).copied().unwrap_or(0);
    let name = match desc {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        22 => "record_overflow",
        40 => "handshake_failure",
        42 => "bad_certificate",
        47 => "illegal_parameter",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        100 => "no_renegotiation",
        109 => "missing_extension",
        110 => "unsupported_extension",
        _ => "unknown",
    };
    format!("TLS alert: {name} ({desc})")
}

fn handshake_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    let len = body.len();
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

struct HandshakeReader<'a> {
    stream: &'a mut TcpStream,
    pending: Vec<u8>,
}

impl<'a> HandshakeReader<'a> {
    fn new(stream: &'a mut TcpStream) -> Self {
        Self {
            stream,
            pending: Vec::new(),
        }
    }

    fn fill(&mut self) -> Result<(), String> {
        loop {
            let (ctype, _version, payload) = read_record(self.stream)?;
            match ctype {
                RECORD_HANDSHAKE => {
                    self.pending.extend_from_slice(&payload);
                    return Ok(());
                }
                RECORD_ALERT => return Err(alert_error(&payload)),
                RECORD_CHANGE_CIPHER_SPEC => {
                    // Not expected during the initial plaintext flight.
                    return Err("unexpected TLS ChangeCipherSpec".to_string());
                }
                other => {
                    return Err(format!("unexpected TLS record type {other}"));
                }
            }
        }
    }

    fn next_message(&mut self) -> Result<(u8, Vec<u8>), String> {
        while self.pending.len() < 4 {
            self.fill()?;
        }
        let msg_type = self.pending[0];
        let len = ((self.pending[1] as usize) << 16)
            | ((self.pending[2] as usize) << 8)
            | self.pending[3] as usize;
        while self.pending.len() < 4 + len {
            self.fill()?;
        }
        let raw = self.pending[..4 + len].to_vec();
        self.pending.drain(..4 + len);
        Ok((msg_type, raw))
    }
}

/// Perform the TLS 1.2 PSK handshake over an already-connected TCP stream.
pub fn connect_psk(mut stream: TcpStream, psk: &[u8]) -> Result<TlsSplit, String> {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(20)));

    let mut client_random = [0u8; 32];
    OsRng.fill_bytes(&mut client_random);

    let mut hello_body = Vec::new();
    push_u16(&mut hello_body, 0x0303);
    hello_body.extend_from_slice(&client_random);
    hello_body.push(0); // session id length
    push_u16(&mut hello_body, 2);
    push_u16(&mut hello_body, CIPHER_PSK_AES_128_GCM_SHA256);
    hello_body.push(1);
    hello_body.push(0); // compression: null
    // No extensions.
    let client_hello = handshake_message(HS_CLIENT_HELLO, &hello_body);

    let mut transcript = Vec::new();
    transcript.extend_from_slice(&client_hello);
    write_record(&mut stream, RECORD_HANDSHAKE, [0x03, 0x01], &client_hello)?;

    let mut server_random = [0u8; 32];
    let mut server_hello_seen = false;
    let mut server_done = false;
    {
        let mut hs = HandshakeReader::new(&mut stream);
        while !server_done {
            let (msg_type, raw) = hs.next_message()?;
            let body = &raw[4..];
            transcript.extend_from_slice(&raw);
            match msg_type {
                HS_SERVER_HELLO => {
                    if body.len() < 38 {
                        return Err("truncated TLS ServerHello".to_string());
                    }
                    let version = u16::from_be_bytes([body[0], body[1]]);
                    if version != 0x0303 {
                        return Err(format!("unsupported TLS version 0x{version:04x}"));
                    }
                    server_random.copy_from_slice(&body[2..34]);
                    let mut pos = 34;
                    let sid_len = *body.get(pos).ok_or("truncated ServerHello")? as usize;
                    pos += 1 + sid_len;
                    if pos + 3 > body.len() {
                        return Err("truncated ServerHello".to_string());
                    }
                    let cipher = u16::from_be_bytes([body[pos], body[pos + 1]]);
                    if cipher != CIPHER_PSK_AES_128_GCM_SHA256 {
                        return Err(format!(
                            "device selected unsupported TLS cipher suite 0x{cipher:04x}"
                        ));
                    }
                    let compression = body[pos + 2];
                    if compression != 0 {
                        return Err("unsupported TLS compression".to_string());
                    }
                    server_hello_seen = true;
                }
                HS_SERVER_KEY_EXCHANGE => {
                    // uint16 identity hint length + hint bytes; not needed for the PSK.
                }
                HS_SERVER_HELLO_DONE => {
                    if !body.is_empty() {
                        return Err("invalid ServerHelloDone".to_string());
                    }
                    server_done = true;
                }
                other => {
                    return Err(format!("unexpected TLS handshake message {other}"));
                }
            }
        }
    }
    if !server_hello_seen {
        return Err("missing TLS ServerHello".to_string());
    }

    // RFC 4279 plain PSK premaster secret: uint16(N) || N zero bytes || uint16(N) || PSK.
    let psk_len = psk.len() as u16;
    let mut pms = Vec::with_capacity(4 + psk.len() * 2);
    push_u16(&mut pms, psk_len);
    pms.extend(std::iter::repeat(0u8).take(psk.len()));
    push_u16(&mut pms, psk_len);
    pms.extend_from_slice(psk);

    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(&client_random);
    seed.extend_from_slice(&server_random);
    let master = prf(&pms, b"master secret", &seed, 48);

    let mut key_seed = Vec::with_capacity(64);
    key_seed.extend_from_slice(&server_random);
    key_seed.extend_from_slice(&client_random);
    let key_block = prf(&master, b"key expansion", &key_seed, 40);
    let client_write_key = &key_block[0..16];
    let server_write_key = &key_block[16..32];
    let client_write_iv: [u8; 4] = key_block[32..36].try_into().unwrap();
    let server_write_iv: [u8; 4] = key_block[36..40].try_into().unwrap();
    let client_cipher = Aes128Gcm::new_from_slice(client_write_key)
        .map_err(|_| "invalid client key".to_string())?;
    let server_cipher = Aes128Gcm::new_from_slice(server_write_key)
        .map_err(|_| "invalid server key".to_string())?;

    // ClientKeyExchange with an empty PSK identity.
    let mut cke_body = Vec::new();
    push_u16(&mut cke_body, 0);
    let cke = handshake_message(HS_CLIENT_KEY_EXCHANGE, &cke_body);
    transcript.extend_from_slice(&cke);
    write_record(&mut stream, RECORD_HANDSHAKE, [0x03, 0x03], &cke)?;

    write_record(&mut stream, RECORD_CHANGE_CIPHER_SPEC, [0x03, 0x03], &[1])?;

    let transcript_hash = Sha256::digest(&transcript);
    let client_verify = prf(&master, b"client finished", &transcript_hash, 12);
    let client_finished = handshake_message(HS_FINISHED, &client_verify);
    transcript.extend_from_slice(&client_finished);
    let mut write_seq = 0u64;
    let client_record = encrypt_record(
        &client_cipher,
        &client_write_iv,
        write_seq,
        RECORD_HANDSHAKE,
        [0x03, 0x03],
        &client_finished,
    )?;
    write_seq += 1;
    write_record(&mut stream, RECORD_HANDSHAKE, [0x03, 0x03], &client_record)?;

    // Read ChangeCipherSpec and the server Finished.
    let mut read_seq = 0u64;
    loop {
        let (ctype, version, payload) = read_record(&mut stream)?;
        match ctype {
            RECORD_CHANGE_CIPHER_SPEC => {
                if payload != [1] {
                    return Err("invalid TLS ChangeCipherSpec".to_string());
                }
            }
            RECORD_ALERT => return Err(alert_error(&payload)),
            RECORD_HANDSHAKE => {
                let plain = decrypt_record(
                    &server_cipher,
                    &server_write_iv,
                    read_seq,
                    ctype,
                    version,
                    &payload,
                )?;
                read_seq += 1;
                let mut pos = 0usize;
                let mut verified = false;
                while pos + 4 <= plain.len() {
                    let msg_type = plain[pos];
                    let len = ((plain[pos + 1] as usize) << 16)
                        | ((plain[pos + 2] as usize) << 8)
                        | plain[pos + 3] as usize;
                    if pos + 4 + len > plain.len() {
                        return Err("fragmented TLS Finished".to_string());
                    }
                    let body = &plain[pos + 4..pos + 4 + len];
                    if msg_type == HS_FINISHED {
                        let expected = prf(
                            &master,
                            b"server finished",
                            &Sha256::digest(&transcript),
                            12,
                        );
                        if body != expected {
                            return Err("TLS server Finished verification failed".to_string());
                        }
                        verified = true;
                    }
                    pos += 4 + len;
                }
                if verified {
                    break;
                }
            }
            other => return Err(format!("unexpected TLS record type {other}")),
        }
    }

    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    let read_stream = stream
        .try_clone()
        .map_err(|e| format!("could not split TLS stream: {e}"))?;
    Ok(TlsSplit {
        reader: TlsReader {
            stream: read_stream,
            seq: read_seq,
            key: server_cipher,
            iv: server_write_iv,
        },
        writer: TlsWriter {
            stream,
            seq: write_seq,
            key: client_cipher,
            iv: client_write_iv,
        },
    })
}

impl TlsReader {
    pub fn read_app(&mut self) -> Result<Vec<u8>, String> {
        loop {
            let (ctype, version, payload) = read_record(&mut self.stream)?;
            match ctype {
                RECORD_APPLICATION_DATA => {
                    let plain = decrypt_record(
                        &self.key,
                        &self.iv,
                        self.seq,
                        ctype,
                        version,
                        &payload,
                    )?;
                    self.seq += 1;
                    if !plain.is_empty() {
                        return Ok(plain);
                    }
                }
                RECORD_ALERT => return Err(alert_error(&payload)),
                RECORD_CHANGE_CIPHER_SPEC => continue,
                other => return Err(format!("unexpected TLS record type {other}")),
            }
        }
    }
}

impl TlsWriter {
    pub fn write_app(&mut self, data: &[u8]) -> Result<(), String> {
        let mut offset = 0usize;
        while offset < data.len() {
            let chunk = (data.len() - offset).min(16384);
            let payload = encrypt_record(
                &self.key,
                &self.iv,
                self.seq,
                RECORD_APPLICATION_DATA,
                [0x03, 0x03],
                &data[offset..offset + chunk],
            )?;
            self.seq += 1;
            write_record(
                &mut self.stream,
                RECORD_APPLICATION_DATA,
                [0x03, 0x03],
                &payload,
            )?;
            offset += chunk;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prf_is_deterministic_and_length_limited() {
        let a = prf(b"secret", b"label", b"seed", 100);
        let b = prf(b"secret", b"label", b"seed", 100);
        assert_eq!(a, b);
        assert_eq!(a.len(), 100);
        assert_ne!(a, prf(b"secret2", b"label", b"seed", 100));
    }

    #[test]
    fn record_encryption_roundtrip() {
        let key = Aes128Gcm::new_from_slice(&[7u8; 16]).unwrap();
        let iv = [1u8, 2, 3, 4];
        let payload = encrypt_record(&key, &iv, 5, RECORD_APPLICATION_DATA, [3, 3], b"hello")
            .unwrap();
        let plain =
            decrypt_record(&key, &iv, 5, RECORD_APPLICATION_DATA, [3, 3], &payload).unwrap();
        assert_eq!(plain, b"hello");
    }

    #[test]
    #[ignore]
    fn tls_psk_loopback() {
        let port: u16 = std::env::var("ATVLOADER_TEST_PORT")
            .expect("ATVLOADER_TEST_PORT")
            .parse()
            .unwrap();
        let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let psk: Vec<u8> = (0u8..32).collect();
        let mut split = connect_psk(stream, &psk).unwrap();
        let body = serde_json::to_vec(
            &serde_json::json!({"type": "clientHandshakeRequest", "mtu": 16000}),
        )
        .unwrap();
        let mut packet = Vec::new();
        packet.extend_from_slice(b"CDTunnel");
        packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
        packet.extend_from_slice(&body);
        split.writer.write_app(&packet).unwrap();
        let mut resp = Vec::new();
        loop {
            let chunk = split.reader.read_app().unwrap();
            resp.extend_from_slice(&chunk);
            if resp.len() >= 10 {
                let len = u16::from_be_bytes([resp[8], resp[9]]) as usize;
                if resp.len() >= 10 + len {
                    let value: serde_json::Value =
                        serde_json::from_slice(&resp[10..10 + len]).unwrap();
                    assert_eq!(value["serverRSDPort"], 61110);
                    break;
                }
            }
        }
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60;
        split.writer.write_app(&pkt).unwrap();
        let echo = split.reader.read_app().unwrap();
        assert_eq!(echo, pkt);
    }
}
