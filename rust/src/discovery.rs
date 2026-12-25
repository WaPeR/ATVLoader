use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine as _};

const MDNS_ADDR: &str = "224.0.0.251:5353";
const SERVICE_TYPES: [&str; 2] = [
    "_remotepairing-manual-pairing._tcp.local",
    "_remotepairing._tcp.local",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleTvDevice {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub identifier: String,
    pub auth_tag: String,
    pub paired: bool,
}

fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
    let mut v0 = k0 ^ 0x736F_6D65_7073_6575;
    let mut v1 = k1 ^ 0x646F_7261_6E64_6F6D;
    let mut v2 = k0 ^ 0x6C79_6765_6E65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13);
        *v1 ^= *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16);
        *v3 ^= *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21);
        *v3 ^= *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17);
        *v1 ^= *v2;
        *v2 = v2.rotate_left(32);
    }

    let len = data.len();
    let end = len - (len % 8);
    let mut off = 0usize;
    while off < end {
        let m = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
        off += 8;
    }
    let mut last = ((len & 0xff) as u64) << 56;
    for (i, b) in data[end..].iter().enumerate() {
        last |= (*b as u64) << (8 * i);
    }
    v3 ^= last;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= last;
    v2 ^= 0xff;
    for _ in 0..4 {
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

pub fn validate_auth_tag(alt_irk: &[u8], service_identifier: &str, auth_tag: &str) -> bool {
    if alt_irk.len() != 16 {
        return false;
    }
    let Ok(decoded) = STANDARD.decode(auth_tag) else {
        return false;
    };
    if decoded.len() != 6 {
        return false;
    }
    let key: [u8; 16] = alt_irk.try_into().unwrap();
    let hash = siphash24(&key, service_identifier.as_bytes()).to_le_bytes();
    let computed: Vec<u8> = (0..6).map(|i| hash[5 - i]).collect();
    computed == decoded
}

/// Browse the two RemotePairing Bonjour services the same way the Python app
/// does: try the manual-pairing service first, then the regular one.
pub fn discover_apple_tvs(timeout: Duration) -> Result<Vec<AppleTvDevice>, String> {
    let mut last_error = None;
    for service in SERVICE_TYPES {
        match browse_service(service, timeout, &|_| false) {
            Ok(devices) => {
                if !devices.is_empty() {
                    return Ok(devices);
                }
            }
            Err(err) => last_error = Some(err),
        }
    }
    match last_error {
        Some(err) => Err(err),
        None => Ok(Vec::new()),
    }
}

/// Re-discover one device right before pairing so we get its current
/// (frequently rotating) manual-pairing port. Returns as soon as the service
/// record is complete instead of waiting for the whole browse window.
pub fn refresh_device(address: &str, timeout: Duration) -> Option<AppleTvDevice> {
    for service in SERVICE_TYPES {
        if let Ok(devices) = browse_service(service, timeout, &|s| s.ready()) {
            if let Some(device) = devices.into_iter().find(|d| d.address == address) {
                return Some(device);
            }
        }
    }
    None
}

/// Find the paired device's `_remotepairing._tcp.local` service, matching the
/// advertised `authTag` against the stored `altIRK`.
pub fn discover_tunnel_service(
    address: &str,
    alt_irk: &[u8],
    timeout: Duration,
) -> Option<AppleTvDevice> {
    let service = "_remotepairing._tcp.local";
    let stop = |s: &DnsState| s.matches_tunnel(address, alt_irk);
    let devices = browse_service(service, timeout, &stop).ok()?;
    devices.into_iter().find(|d| {
        d.address == address && validate_auth_tag(alt_irk, &d.identifier, &d.auth_tag)
    })
}

fn browse_service(
    service: &str,
    timeout: Duration,
    stop_when: &dyn Fn(&DnsState) -> bool,
) -> Result<Vec<AppleTvDevice>, String> {
    let socket = UdpSocket::bind("0.0.0.0:0")
        .map_err(|e| format!("could not open UDP socket: {e}"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(120)))
        .map_err(|e| format!("could not configure UDP socket: {e}"))?;
    let dest: SocketAddr = MDNS_ADDR
        .parse()
        .map_err(|e| format!("invalid mDNS address: {e}"))?;

    let service_norm = normalize(service);
    let query = build_query(service, 12);
    socket
        .send_to(&query, dest)
        .map_err(|e| format!("could not send mDNS query: {e}"))?;

    let start = Instant::now();
    let deadline = start + timeout;
    let mut state = DnsState::new(service_norm.clone());
    let mut follow_ups: HashSet<String> = HashSet::new();
    let mut buf = [0u8; 9000];
    let mut last_query = Instant::now();

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match socket.recv_from(&mut buf) {
            Ok((len, _from)) => {
                if let Ok(packet) = parse_packet(&buf[..len]) {
                    state.absorb(&packet);
                    if stop_when(&state) {
                        break;
                    }
                }
                // Ask directly for missing SRV/TXT/A records in case the
                // responder did not include them as additional records.
                for instance in state.ptr_instances.values() {
                    let key = normalize(instance);
                    if !state.srvs.contains_key(&key) && follow_ups.insert(format!("any:{key}"))
                    {
                        let _ = socket.send_to(&build_query(instance, 255), dest);
                    }
                }
                for (_, target) in state.srvs.values() {
                    let key = normalize(target);
                    if !state.addrs.contains_key(&key) && follow_ups.insert(format!("a:{key}")) {
                        let _ = socket.send_to(&build_query(target, 1), dest);
                        let _ = socket.send_to(&build_query(target, 28), dest);
                    }
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                // Retransmit the initial query once if nothing answered yet.
                if state.ptr_instances.is_empty()
                    && last_query.elapsed() >= Duration::from_millis(1000)
                {
                    let _ = socket.send_to(&query, dest);
                    last_query = Instant::now();
                }
            }
            Err(err) => return Err(format!("mDNS receive failed: {err}")),
        }
    }
    Ok(state.into_devices())
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn encode_name(name: &str, out: &mut Vec<u8>) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63) as u8;
        out.push(len);
        out.extend_from_slice(&bytes[..len as usize]);
    }
    out.push(0);
}

fn build_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    encode_name(name, &mut out);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

#[derive(Debug)]
struct ParsedRecord {
    name: String,
    rdata: RData,
}

#[derive(Debug)]
enum RData {
    Ptr(String),
    Srv { port: u16, target: String },
    Txt(Vec<(String, String)>),
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Other,
}

#[derive(Debug)]
struct ParsedPacket {
    records: Vec<ParsedRecord>,
}

fn parse_name(data: &[u8], start: usize) -> Result<(String, usize), ()> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end = start;
    let mut jumped = false;
    let mut hops = 0usize;
    loop {
        if pos >= data.len() || hops > 32 {
            return Err(());
        }
        let len = data[pos];
        if len == 0 {
            if !jumped {
                end = pos + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= data.len() {
                return Err(());
            }
            let ptr = (((len & 0x3F) as usize) << 8) | data[pos + 1] as usize;
            if !jumped {
                end = pos + 2;
                jumped = true;
            }
            if ptr >= data.len() {
                return Err(());
            }
            pos = ptr;
            hops += 1;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err(());
        }
        let n = len as usize;
        pos += 1;
        if pos + n > data.len() {
            return Err(());
        }
        labels.push(String::from_utf8_lossy(&data[pos..pos + n]).into_owned());
        pos += n;
        if !jumped {
            end = pos;
        }
    }
    Ok((labels.join("."), end))
}

fn parse_packet(data: &[u8]) -> Result<ParsedPacket, ()> {
    if data.len() < 12 {
        return Err(());
    }
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let ns = u16::from_be_bytes([data[8], data[9]]) as usize;
    let ar = u16::from_be_bytes([data[10], data[11]]) as usize;
    if qd + an + ns + ar > 4096 {
        return Err(());
    }
    let mut pos = 12usize;
    for _ in 0..qd {
        let (_, next) = parse_name(data, pos)?;
        pos = next + 4;
        if pos > data.len() {
            return Err(());
        }
    }
    let mut records = Vec::with_capacity(an + ns + ar);
    for _ in 0..(an + ns + ar) {
        let (name, next) = parse_name(data, pos)?;
        pos = next;
        if pos + 10 > data.len() {
            return Err(());
        }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        let rdata_start = pos + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > data.len() {
            return Err(());
        }
        let rdata = match rtype {
            12 => {
                let (target, _) = parse_name(data, rdata_start)?;
                RData::Ptr(target)
            }
            33 => {
                if rdlen < 7 {
                    RData::Other
                } else {
                    let port = u16::from_be_bytes([data[rdata_start + 4], data[rdata_start + 5]]);
                    let (target, _) = parse_name(data, rdata_start + 6)?;
                    RData::Srv { port, target }
                }
            }
            16 => {
                let mut entries = Vec::new();
                let mut p = rdata_start;
                while p < rdata_end {
                    let n = data[p] as usize;
                    p += 1;
                    if p + n > rdata_end {
                        break;
                    }
                    let text = String::from_utf8_lossy(&data[p..p + n]).into_owned();
                    p += n;
                    if let Some((k, v)) = text.split_once('=') {
                        entries.push((k.to_ascii_lowercase(), v.to_string()));
                    } else if !text.is_empty() {
                        entries.push((text.to_ascii_lowercase(), String::new()));
                    }
                }
                RData::Txt(entries)
            }
            1 => {
                if rdlen == 4 {
                    RData::A(Ipv4Addr::new(
                        data[rdata_start],
                        data[rdata_start + 1],
                        data[rdata_start + 2],
                        data[rdata_start + 3],
                    ))
                } else {
                    RData::Other
                }
            }
            28 => {
                if rdlen == 16 {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&data[rdata_start..rdata_start + 16]);
                    RData::Aaaa(Ipv6Addr::from(octets))
                } else {
                    RData::Other
                }
            }
            _ => RData::Other,
        };
        records.push(ParsedRecord { name, rdata });
        pos = rdata_end;
    }
    Ok(ParsedPacket { records })
}

struct DnsState {
    service_norm: String,
    ptr_instances: HashMap<String, String>,
    srvs: HashMap<String, (u16, String)>,
    txts: HashMap<String, HashMap<String, String>>,
    addrs: HashMap<String, Vec<IpAddr>>,
}

impl DnsState {
    fn new(service_norm: String) -> Self {
        Self {
            service_norm,
            ptr_instances: HashMap::new(),
            srvs: HashMap::new(),
            txts: HashMap::new(),
            addrs: HashMap::new(),
        }
    }

    fn absorb(&mut self, packet: &ParsedPacket) {
        for record in &packet.records {
            let key = normalize(&record.name);
            match &record.rdata {
                RData::Ptr(instance) => {
                    if key == self.service_norm {
                        let inst_key = normalize(instance);
                        self.ptr_instances
                            .entry(inst_key)
                            .or_insert_with(|| instance.trim_end_matches('.').to_string());
                    }
                }
                RData::Srv { port, target } => {
                    self.srvs
                        .insert(key, (*port, target.trim_end_matches('.').to_string()));
                }
                RData::Txt(entries) => {
                    let map = self.txts.entry(key).or_default();
                    for (k, v) in entries {
                        map.insert(k.clone(), v.clone());
                    }
                }
                RData::A(ip) => {
                    let list = self.addrs.entry(key).or_default();
                    let addr = IpAddr::V4(*ip);
                    if !list.contains(&addr) {
                        list.push(addr);
                    }
                }
                RData::Aaaa(ip) => {
                    let list = self.addrs.entry(key).or_default();
                    let addr = IpAddr::V6(*ip);
                    if !list.contains(&addr) {
                        list.push(addr);
                    }
                }
                RData::Other => {}
            }
        }
    }

    fn ready(&self) -> bool {
        self.ptr_instances.keys().any(|inst| match self.srvs.get(inst) {
            Some((_, target)) => self.addrs.contains_key(&normalize(target)),
            None => false,
        })
    }

    fn matches_tunnel(&self, address: &str, alt_irk: &[u8]) -> bool {
        for (inst_key, _) in &self.ptr_instances {
            let Some((_, target)) = self.srvs.get(inst_key) else {
                continue;
            };
            let Some(addrs) = self.addrs.get(&normalize(target)) else {
                continue;
            };
            if !addrs.iter().any(|a| a.to_string() == address) {
                continue;
            }
            let Some(txt) = self.txts.get(inst_key) else {
                continue;
            };
            let sid = txt.get("identifier").map(String::as_str).unwrap_or("");
            let tag = txt.get("authtag").map(String::as_str).unwrap_or("");
            if validate_auth_tag(alt_irk, sid, tag) {
                return true;
            }
        }
        false
    }

    fn into_devices(self) -> Vec<AppleTvDevice> {
        let mut devices = Vec::new();
        let mut seen = HashSet::new();
        for (inst_key, instance) in &self.ptr_instances {
            let Some((port, target)) = self.srvs.get(inst_key) else {
                continue;
            };
            let target_key = normalize(target);
            let Some(addrs) = self.addrs.get(&target_key) else {
                continue;
            };
            // Prefer IPv4 like zeroconf's parsed_addresses()[0] usually does.
            let address = addrs
                .iter()
                .find(|a| matches!(a, IpAddr::V4(_)))
                .or_else(|| addrs.first())
                .map(|a| a.to_string());
            let Some(address) = address else {
                continue;
            };
            let dedup = format!("{address}:{port}");
            if !seen.insert(dedup) {
                continue;
            }
            let name = instance
                .split("._")
                .next()
                .unwrap_or(instance)
                .to_string();
            let identifier = self
                .txts
                .get(inst_key)
                .and_then(|m| m.get("identifier"))
                .cloned()
                .unwrap_or_default();
            let auth_tag = self
                .txts
                .get(inst_key)
                .and_then(|m| m.get("authtag"))
                .cloned()
                .unwrap_or_default();
            devices.push(AppleTvDevice {
                name,
                address,
                port: *port,
                identifier,
                auth_tag,
                paired: false,
            });
        }
        devices.sort_by(|a, b| a.name.cmp(&b.name).then(a.address.cmp(&b.address)));
        devices
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_rr(
        out: &mut Vec<u8>,
        name: &str,
        rtype: u16,
        rdata: &[u8],
    ) {
        encode_name(name, out);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&120u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }

    #[test]
    fn query_has_service_name_and_ptr_type() {
        let q = build_query("_remotepairing._tcp.local", 12);
        assert_eq!(&q[..2], &[0, 0]);
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1);
        assert!(q.windows(14).any(|w| w == b"_remotepairing"));
        assert_eq!(&q[q.len() - 4..], &[0, 12, 0, 1]);
    }

    #[test]
    fn parse_name_follows_compression_pointer() {
        // "tv.local" at offset 0 (10 bytes), then a pointer to it at offset 10.
        let mut data = vec![2, b't', b'v', 5, b'l', b'o', b'c', b'a', b'l', 0];
        data.extend_from_slice(&[0xC0, 0x00]);
        let (name, end) = parse_name(&data, 10).unwrap();
        assert_eq!(name, "tv.local");
        assert_eq!(end, 12);
    }

    #[test]
    fn parses_pairing_service_response() {
        let service = "_remotepairing._tcp.local";
        let instance = "Living Room._remotepairing._tcp.local";
        let target = "Apple-TV.local";
        let mut packet = Vec::new();
        packet.extend_from_slice(&[0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 3]);
        let mut ptr_rdata = Vec::new();
        encode_name(instance, &mut ptr_rdata);
        push_rr(&mut packet, service, 12, &ptr_rdata);

        let mut srv_rdata = Vec::new();
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&0u16.to_be_bytes());
        srv_rdata.extend_from_slice(&49152u16.to_be_bytes());
        encode_name(target, &mut srv_rdata);
        push_rr(&mut packet, instance, 33, &srv_rdata);

        let mut txt = Vec::new();
        let entry = b"identifier=AA:BB:CC:DD:EE:FF";
        txt.push(entry.len() as u8);
        txt.extend_from_slice(entry);
        push_rr(&mut packet, instance, 16, &txt);
        push_rr(&mut packet, target, 1, &[192, 168, 1, 50]);

        let parsed = parse_packet(&packet).unwrap();
        let mut state = DnsState::new(normalize(service));
        state.absorb(&parsed);
        let devices = state.into_devices();
        assert_eq!(devices.len(), 1);
        let d = &devices[0];
        assert_eq!(d.name, "Living Room");
        assert_eq!(d.address, "192.168.1.50");
        assert_eq!(d.port, 49152);
        assert_eq!(d.identifier, "AA:BB:CC:DD:EE:FF");
    }
}
