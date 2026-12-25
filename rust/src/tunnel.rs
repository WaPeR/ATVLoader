use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::{json, Value};

use crate::discovery;
use crate::i18n::{tr, trf};
use crate::pairing;
use crate::tlspsk::{self, TlsReader, TlsWriter};
use crate::wintun::Wintun;

const REQUESTED_MTU: u32 = 16000;

pub struct TunnelInfo {
    pub rsd_address: String,
    pub rsd_port: u16,
}

pub struct Tunnel {
    _control: pairing::PairConn,
    shutdown: TcpStream,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    _wintun: Arc<Wintun>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.shutdown.shutdown(std::net::Shutdown::Both);
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

pub(crate) struct OpenedTunnel {
    pub control: pairing::PairConn,
    pub reader: TlsReader,
    pub writer: TlsWriter,
    pub shutdown: TcpStream,
    pub client_address: Ipv6Addr,
    pub mtu: u32,
    pub server_address: String,
    pub server_rsd_port: u16,
    pub leftover: Vec<u8>,
}

/// Establish the RemotePairing control channel, TCP tunnel listener and
/// TLS-PSK data stream, stopping just before the OS TUN interface is created.
pub(crate) fn open_tunnel_streams(
    address: &str,
    identifier: &str,
    progress: &dyn Fn(&str),
) -> Result<OpenedTunnel, String> {
    let record = pairing::read_pair_record(identifier)
        .ok_or_else(|| tr("Pairing record not found — pair the Apple TV first"))?;
    let alt_irk = record
        .peer_alt_irk
        .clone()
        .ok_or_else(|| tr("Outdated pairing record (no altIRK) detected"))?;
    if alt_irk.len() != 16 {
        return Err(tr("Outdated pairing record (no altIRK) detected"));
    }

    progress(&tr("Starting tunnel..."));
    let service = discovery::discover_tunnel_service(address, &alt_irk, Duration::from_secs(5))
        .ok_or_else(|| tr("Tunnel service not found — is the Apple TV paired?"))?;
    progress(&trf(
        "Connecting to {address}:{port}...",
        &[
            ("address", address.to_string()),
            ("port", service.port.to_string()),
        ],
    ));

    let mut control = pairing::connect_verified(address, service.port, identifier)?;
    let listener_port = control.create_tcp_listener()?;
    let psk = control
        .psk()
        .ok_or_else(|| "missing tunnel encryption key".to_string())?;

    let ip: IpAddr = address
        .parse()
        .map_err(|e| format!("invalid device address: {e}"))?;
    let sock_addr = SocketAddr::new(ip, listener_port);
    let tcp = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(10))
        .map_err(|e| format!("tunnel connection failed: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let shutdown = tcp
        .try_clone()
        .map_err(|e| format!("could not clone tunnel socket: {e}"))?;
    let split = tlspsk::connect_psk(tcp, &psk)?;
    let mut writer = split.writer;
    let mut reader = split.reader;

    let handshake = json!({"type": "clientHandshakeRequest", "mtu": REQUESTED_MTU});
    let body = serde_json::to_vec(&handshake).map_err(|e| e.to_string())?;
    let mut packet = Vec::with_capacity(10 + body.len());
    packet.extend_from_slice(b"CDTunnel");
    packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
    packet.extend_from_slice(&body);
    writer.write_app(&packet)?;

    let mut response_buf = Vec::new();
    let response: Value = loop {
        let chunk = reader.read_app()?;
        response_buf.extend_from_slice(&chunk);
        if response_buf.len() < 10 {
            continue;
        }
        if &response_buf[..8] != b"CDTunnel" {
            return Err("unexpected tunnel handshake response".to_string());
        }
        let len = u16::from_be_bytes([response_buf[8], response_buf[9]]) as usize;
        if response_buf.len() < 10 + len {
            continue;
        }
        let value: Value = serde_json::from_slice(&response_buf[10..10 + len])
            .map_err(|e| format!("invalid tunnel handshake response: {e}"))?;
        response_buf.drain(..10 + len);
        break value;
    };

    let client_address: Ipv6Addr = response
        .pointer("/clientParameters/address")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("tunnel handshake missing client address: {response}"))?
        .parse()
        .map_err(|e| format!("invalid tunnel client address: {e}"))?;
    let mtu = response
        .pointer("/clientParameters/mtu")
        .and_then(Value::as_u64)
        .unwrap_or(REQUESTED_MTU as u64) as u32;
    let server_address = response
        .get("serverAddress")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("tunnel handshake missing server address: {response}"))?
        .to_string();
    let server_rsd_port = response
        .get("serverRSDPort")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("tunnel handshake missing RSD port: {response}"))?
        as u16;

    Ok(OpenedTunnel {
        control,
        reader,
        writer,
        shutdown,
        client_address,
        mtu,
        server_address,
        server_rsd_port,
        leftover: response_buf,
    })
}

/// Start the full userspace tunnel: Wintun adapter + TLS data plane threads.
pub fn start_tunnel(
    address: &str,
    identifier: &str,
    progress: Arc<dyn Fn(&str) + Send + Sync>,
) -> Result<(Tunnel, TunnelInfo), String> {
    let opened = open_tunnel_streams(address, identifier, &*progress)?;
    let short_id: String = identifier.chars().take(8).collect();
    let interface = if short_id.is_empty() {
        format!("ATVLoader-{}", std::process::id())
    } else {
        format!("ATVLoader-{short_id}")
    };
    let peer_address: Ipv6Addr = opened
        .server_address
        .parse()
        .map_err(|e| format!("invalid RSD IPv6 address: {e}"))?;
    let wintun = Arc::new(Wintun::create(
        &interface,
        opened.client_address,
        opened.mtu,
        peer_address,
    )?);

    let stop = Arc::new(AtomicBool::new(false));

    let w_upload = wintun.clone();
    let stop_upload = stop.clone();
    let mut writer = opened.writer;
    let p_up = progress.clone();
    let upload = thread::spawn(move || {
        let mut seen = 0usize;
        while !stop_upload.load(Ordering::Relaxed) {
            match w_upload.read_packet(100, &stop_upload) {
                Ok(Some(packet)) => {
                    if seen < 4 {
                        seen += 1;
                        let next = packet.get(6).copied().unwrap_or(0);
                        p_up(&format!(
                            "Túnel ↑ paquete de {} bytes (proto {})",
                            packet.len(),
                            next
                        ));
                    }
                    if let Err(err) = writer.write_app(&packet) {
                        p_up(&format!("Túnel ↑ error TLS: {err}"));
                        break;
                    }
                }
                Ok(None) => {
                    if stop_upload.load(Ordering::Relaxed) {
                        break;
                    }
                }
                Err(err) => {
                    p_up(&format!("Túnel ↑ error: {err}"));
                    break;
                }
            }
        }
    });

    let w_download = wintun.clone();
    let stop_download = stop.clone();
    let mut reader = opened.reader;
    let mut buffer = opened.leftover;
    let p_down = progress.clone();
    let download = thread::spawn(move || {
        let mut seen = 0usize;
        loop {
            while buffer.len() >= 40 {
                let payload_len = u16::from_be_bytes([buffer[4], buffer[5]]) as usize;
                let total = 40 + payload_len;
                if buffer.len() < total {
                    break;
                }
                if seen < 4 {
                    seen += 1;
                    p_down(&format!("Túnel ↓ paquete de {total} bytes"));
                }
                let packet: Vec<u8> = buffer.drain(..total).collect();
                if let Err(err) = w_download.write_packet(&packet) {
                    p_down(&format!("Túnel ↓ error: {err}"));
                    return;
                }
            }
            if stop_download.load(Ordering::Relaxed) {
                return;
            }
            match reader.read_app() {
                Ok(chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    buffer.extend_from_slice(&chunk);
                }
                Err(err) => {
                    p_down(&format!("Túnel ↓ error TLS: {err}"));
                    return;
                }
            }
        }
    });

    let info = TunnelInfo {
        rsd_address: opened.server_address.clone(),
        rsd_port: opened.server_rsd_port,
    };
    Ok((
        Tunnel {
            _control: opened.control,
            shutdown: opened.shutdown,
            stop,
            threads: vec![upload, download],
            _wintun: wintun,
        },
        info,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cdtunnel_packet_header_shape() {
        let body = serde_json::to_vec(&json!({"type": "clientHandshakeRequest", "mtu": 16000})).unwrap();
        assert!(body.len() < 65535);
        let mut packet = Vec::new();
        packet.extend_from_slice(b"CDTunnel");
        packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
        packet.extend_from_slice(&body);
        assert_eq!(&packet[..8], b"CDTunnel");
        assert_eq!(u16::from_be_bytes([packet[8], packet[9]]) as usize, body.len());
    }

    #[test]
    #[ignore]
    fn real_tv_tunnel_control_probe() {
        let address =
            std::env::var("ATVLOADER_TEST_IP").unwrap_or_else(|_| "192.168.1.102".to_string());
        let identifier = std::env::var("ATVLOADER_TEST_ID")
            .unwrap_or_else(|_| "06EA6F23-3AD9-43BD-AF78-C07C3611EA9B".to_string());
        let opened = open_tunnel_streams(&address, &identifier, &|msg| println!("[progress] {msg}"))
            .expect("tunnel control handshake");
        println!(
            "client={} mtu={} server={} rsd_port={}",
            opened.client_address, opened.mtu, opened.server_address, opened.server_rsd_port
        );
        assert!(opened.mtu >= 1280);
        assert!(opened.server_rsd_port > 0);
    }
}
