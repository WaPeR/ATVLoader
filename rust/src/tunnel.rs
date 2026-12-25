use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::discovery;
use crate::i18n::{tr, trf};
use crate::pairing;
use crate::tlspsk::{self, TlsReader, TlsWriter};
use crate::wintun::Wintun;

const REQUESTED_MTU: u32 = 16000;

fn tunnel_wants_packet(packet: &[u8]) -> bool {
    if packet.len() < 40 || (packet[0] >> 4) != 6 {
        return false;
    }
    // Only IPv6 belongs in the point-to-point tunnel. Windows floods every
    // interface with IPv4 and IPv6 multicast (mDNS, SSDP, LLMNR, WS-Discovery,
    // MLD...); forwarding that noise wedges the device-side tunnel.
    if packet[24] == 0xff {
        let next = packet[6];
        if next != 58 {
            return false;
        }
        // Keep only IPv6 Neighbor Discovery (RS/RA/NS/NA/Redirect) on multicast.
        let kind = packet.get(40).copied().unwrap_or(0);
        if !matches!(kind, 133..=137) {
            return false;
        }
    }
    true
}

fn build_icmpv6_echo_request(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    ident: u16,
    seq: u16,
) -> Vec<u8> {
    let mut body = vec![128u8, 0, 0, 0];
    body.extend_from_slice(&ident.to_be_bytes());
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(b"ATVLoader");
    let mut sum: u32 = 0;
    for word in [src.octets(), dst.octets()].iter().flat_map(|a| a.chunks_exact(2)) {
        sum += u16::from_be_bytes([word[0], word[1]]) as u32;
    }
    let len = body.len() as u32;
    sum += (len >> 16) + (len & 0xffff) + 58;
    let mut i = 0;
    while i + 1 < body.len() {
        sum += u16::from_be_bytes([body[i], body[i + 1]]) as u32;
        i += 2;
    }
    if i < body.len() {
        sum += (body[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let cksum = !(sum as u16);
    body[2] = (cksum >> 8) as u8;
    body[3] = cksum as u8;
    let mut packet = Vec::with_capacity(40 + body.len());
    packet.extend_from_slice(&[0x60, 0, 0, 0]);
    packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
    packet.push(58);
    packet.push(64);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    packet.extend_from_slice(&body);
    packet
}

fn describe_packet(packet: &[u8]) -> String {
    let len = packet.len();
    if len < 40 || (packet[0] >> 4) != 6 {
        return format!("{len} bytes (non-IPv6)");
    }
    let next = packet[6];
    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&packet[8..24]);
    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&packet[24..40]);
    let src = Ipv6Addr::from(src_bytes);
    let dst = Ipv6Addr::from(dst_bytes);
    let payload = &packet[40..];
    match next {
        58 => {
            let kind = payload.first().copied().unwrap_or(0);
            let code = payload.get(1).copied().unwrap_or(0);
            format!("{len} bytes ICMPv6 type={kind} code={code} {src} -> {dst}")
        }
        6 if payload.len() >= 14 => {
            let sp = u16::from_be_bytes([payload[0], payload[1]]);
            let dp = u16::from_be_bytes([payload[2], payload[3]]);
            let flags = payload[13];
            format!("{len} bytes TCP {src}:{sp} -> {dst}:{dp} flags=0x{flags:02x}")
        }
        17 if payload.len() >= 4 => {
            let sp = u16::from_be_bytes([payload[0], payload[1]]);
            let dp = u16::from_be_bytes([payload[2], payload[3]]);
            format!("{len} bytes UDP {src}:{sp} -> {dst}:{dp}")
        }
        _ => format!("{len} bytes proto={next} {src} -> {dst}"),
    }
}

pub struct TunnelInfo {
    pub rsd_address: String,
    pub rsd_port: u16,
}

pub struct Tunnel {
    _control: pairing::PairConn,
    shutdown: TcpStream,
    stop: Arc<AtomicBool>,
    alive: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    _wintun: Arc<Wintun>,
}

impl Tunnel {
    /// False once either data-plane thread has stopped (error or shutdown).
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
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
    let alive = Arc::new(AtomicBool::new(true));
    let trace = std::env::var_os("ATVLOADER_TRACE_TUNNEL").is_some();

    let w_upload = wintun.clone();
    let stop_upload = stop.clone();
    let alive_upload = alive.clone();
    let mut writer = opened.writer;
    let p_up = progress.clone();
    let keepalive_src = opened.client_address;
    let keepalive_dst = peer_address;
    let upload = thread::spawn(move || {
        let mut seen = 0usize;
        let mut last_tx = Instant::now();
        let mut keepalive_seq = 0u16;
        while !stop_upload.load(Ordering::Relaxed) {
            match w_upload.read_packet(100, &stop_upload) {
                Ok(Some(packet)) => {
                    if tunnel_wants_packet(&packet) {
                        if trace && seen < 200 {
                            seen += 1;
                            p_up(&format!("Túnel ↑ {}", describe_packet(&packet)));
                        } else if seen < 4 {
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
                        last_tx = Instant::now();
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
            if !stop_upload.load(Ordering::Relaxed)
                && last_tx.elapsed() >= Duration::from_secs(5)
            {
                keepalive_seq = keepalive_seq.wrapping_add(1);
                let probe = build_icmpv6_echo_request(
                    keepalive_src,
                    keepalive_dst,
                    0x4154,
                    keepalive_seq,
                );
                if let Err(err) = writer.write_app(&probe) {
                    p_up(&format!("Túnel ↑ error TLS: {err}"));
                    break;
                }
                last_tx = Instant::now();
                if trace {
                    p_up("Túnel ↑ keepalive ICMPv6 echo");
                }
            }
        }
        if !stop_upload.load(Ordering::Relaxed) {
            alive_upload.store(false, Ordering::Relaxed);
        }
    });

    let w_download = wintun.clone();
    let stop_download = stop.clone();
    let alive_download = alive.clone();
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
                if trace && seen < 200 {
                    seen += 1;
                    p_down(&format!("Túnel ↓ {}", describe_packet(&buffer[..total])));
                } else if seen < 4 {
                    seen += 1;
                    p_down(&format!("Túnel ↓ paquete de {total} bytes"));
                }
                let packet: Vec<u8> = buffer.drain(..total).collect();
                if let Err(err) = w_download.write_packet(&packet) {
                    p_down(&format!("Túnel ↓ error: {err}"));
                    alive_download.store(false, Ordering::Relaxed);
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
                    alive_download.store(false, Ordering::Relaxed);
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
            alive,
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
    fn tunnel_filter_drops_host_noise() {
        let ipv4 = vec![0x45u8; 20];
        assert!(!tunnel_wants_packet(&ipv4));

        let mut unicast_udp = vec![0u8; 48];
        unicast_udp[0] = 0x60;
        unicast_udp[6] = 17;
        unicast_udp[24] = 0xfd;
        assert!(tunnel_wants_packet(&unicast_udp));

        let mut multicast_udp = unicast_udp.clone();
        multicast_udp[24] = 0xff;
        assert!(!tunnel_wants_packet(&multicast_udp));

        let mut mld = unicast_udp.clone();
        mld[6] = 0;
        mld[24] = 0xff;
        assert!(!tunnel_wants_packet(&mld));

        let mut ns = vec![0u8; 64];
        ns[0] = 0x60;
        ns[6] = 58;
        ns[24] = 0xff;
        ns[40] = 135;
        assert!(tunnel_wants_packet(&ns));
    }

    #[test]
    fn keepalive_echo_has_valid_checksum() {
        let src: Ipv6Addr = "fd00::2".parse().unwrap();
        let dst: Ipv6Addr = "fd00::1".parse().unwrap();
        let packet = build_icmpv6_echo_request(src, dst, 0x4154, 7);
        assert_eq!(packet.len(), 57);
        assert_eq!(packet[0] >> 4, 6);
        assert_eq!(packet[6], 58);
        assert_eq!(packet[24..40], dst.octets());
        let icmp = &packet[40..];
        assert_eq!(icmp[0], 128);
        let mut sum: u32 = 0;
        for chunk in [src.octets(), dst.octets()].iter().flat_map(|a| a.chunks_exact(2)) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        sum += ((icmp.len() as u32 >> 16) + (icmp.len() as u32 & 0xffff)) + 58;
        for chunk in icmp.chunks_exact(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        if icmp.len() % 2 == 1 {
            sum += (icmp[icmp.len() - 1] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(sum, 0xffff);
    }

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
