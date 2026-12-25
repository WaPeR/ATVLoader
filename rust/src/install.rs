//! Native IPA installation over the RSD tunnel using Apple's
//! `com.apple.streaming_zip_conduit` service: the app is streamed as an
//! uncompressed zip without a central directory and extracted on device.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::DeflateDecoder;

use crate::i18n::{tr, trf};
use crate::plist::{self, Value};
use crate::rsd;

const STAGING_DIR: &str = "PublicStaging";
const STREAMING_SERVICE_PRIMARY: &str = "com.apple.streaming_zip_conduit.shim.remote";
const STREAMING_SERVICE_PLAIN: &str = "com.apple.streaming_zip_conduit";
const ZIP_METADATA_DIR: &str = "META-INF";
const ZIP_METADATA_PATH: &str = "META-INF/com.apple.ZipMetadata.plist";
const CENTRAL_DIRECTORY_SIGNATURE: &[u8] = b"PK\x01\x02";

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const STANDARD_DIRECTORY_MODE: u32 = S_IFDIR | 0o755;
const STANDARD_FILE_MODE: u32 = S_IFREG | 0o644;
const MAX_ENTRY_SIZE: u64 = 0xFFFF_FFFF;

const CHUNK_SIZE: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub enum InstallEvent {
    Log(String),
    UploadPercent(u8),
    InstallPercent { percent: f32, status: Option<String> },
}

#[derive(Debug, Clone)]
struct ZipEntry {
    name: String,
    flags: u16,
    method: u16,
    crc: u32,
    comp_size: u64,
    uncomp_size: u64,
    mode: u32,
    data_offset: usize,
}

enum OutPayload {
    Empty,
    Bytes(Vec<u8>),
    Zip { data_offset: usize, comp_size: usize, method: u16 },
}

struct OutEntry {
    name: String,
    mode: u32,
    crc: u32,
    size: u64,
    payload: OutPayload,
}

fn read_u16(data: &[u8], off: usize) -> Result<u16, String> {
    let slice = data
        .get(off..off + 2)
        .ok_or_else(|| "truncated zip archive".to_string())?;
    Ok(u16::from_le_bytes(slice.try_into().unwrap()))
}

fn read_u32(data: &[u8], off: usize) -> Result<u32, String> {
    let slice = data
        .get(off..off + 4)
        .ok_or_else(|| "truncated zip archive".to_string())?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn read_u64(data: &[u8], off: usize) -> Result<u64, String> {
    let slice = data
        .get(off..off + 8)
        .ok_or_else(|| "truncated zip archive".to_string())?;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}

fn find_eocd(data: &[u8]) -> Result<usize, String> {
    if data.len() < 22 {
        return Err("not a valid zip archive (too small)".to_string());
    }
    let earliest = data.len().saturating_sub(22 + 65535);
    let mut pos = data.len() - 22;
    loop {
        if read_u32(data, pos)? == 0x0605_4B50 {
            let comment_len = read_u16(data, pos + 20)? as usize;
            if pos + 22 + comment_len == data.len() {
                return Ok(pos);
            }
        }
        if pos == earliest {
            break;
        }
        pos -= 1;
    }
    Err("not a valid zip archive (end of central directory not found)".to_string())
}

fn parse_zip(data: &[u8]) -> Result<Vec<ZipEntry>, String> {
    let eocd = find_eocd(data)?;
    let mut total_entries = read_u16(data, eocd + 10)? as u64;
    let mut cd_size = read_u32(data, eocd + 12)? as u64;
    let mut cd_offset = read_u32(data, eocd + 16)? as u64;

    if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        // ZIP64 end of central directory locator immediately precedes the EOCD.
        if eocd >= 20 && read_u32(data, eocd - 20)? == 0x0706_4B50 {
            let z64_off = read_u64(data, eocd - 12)? as usize;
            if read_u32(data, z64_off)? == 0x0606_4B50 {
                total_entries = read_u64(data, z64_off + 32)?;
                cd_size = read_u64(data, z64_off + 40)?;
                cd_offset = read_u64(data, z64_off + 48)?;
            }
        }
    }

    let cd_start = usize::try_from(cd_offset).map_err(|_| "zip central directory offset overflow".to_string())?;
    let cd_len = usize::try_from(cd_size).map_err(|_| "zip central directory size overflow".to_string())?;
    let cd_end = cd_start
        .checked_add(cd_len)
        .filter(|end| *end <= data.len())
        .ok_or_else(|| "zip central directory is out of bounds".to_string())?;

    let mut entries = Vec::new();
    let mut pos = cd_start;
    for _ in 0..total_entries {
        if pos + 46 > cd_end || read_u32(data, pos)? != 0x0201_4B50 {
            return Err("invalid zip central directory entry".to_string());
        }
        let flags = read_u16(data, pos + 8)?;
        let method = read_u16(data, pos + 10)?;
        let crc = read_u32(data, pos + 16)?;
        let mut comp_size = read_u32(data, pos + 20)? as u64;
        let mut uncomp_size = read_u32(data, pos + 24)? as u64;
        let name_len = read_u16(data, pos + 28)? as usize;
        let extra_len = read_u16(data, pos + 30)? as usize;
        let comment_len = read_u16(data, pos + 32)? as usize;
        let external_attr = read_u32(data, pos + 38)?;
        let mut local_offset = read_u32(data, pos + 42)? as u64;
        let name_start = pos + 46;
        let name_end = name_start + name_len;
        let extra_start = name_end;
        let extra_end = extra_start + extra_len;
        let comment_end = extra_end + comment_len;
        if comment_end > cd_end {
            return Err("zip central directory entry overruns directory".to_string());
        }
        let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF || local_offset == 0xFFFF_FFFF {
            let mut extra_pos = extra_start;
            while extra_pos + 4 <= extra_end {
                let id = read_u16(data, extra_pos)?;
                let size = read_u16(data, extra_pos + 2)? as usize;
                let body_start = extra_pos + 4;
                let body_end = body_start + size;
                if body_end > extra_end {
                    break;
                }
                if id == 0x0001 {
                    let mut field = body_start;
                    if uncomp_size == 0xFFFF_FFFF && field + 8 <= body_end {
                        uncomp_size = read_u64(data, field)?;
                        field += 8;
                    }
                    if comp_size == 0xFFFF_FFFF && field + 8 <= body_end {
                        comp_size = read_u64(data, field)?;
                        field += 8;
                    }
                    if local_offset == 0xFFFF_FFFF && field + 8 <= body_end {
                        local_offset = read_u64(data, field)?;
                    }
                }
                extra_pos = body_end;
            }
        }
        pos = comment_end;

        let local = usize::try_from(local_offset)
            .map_err(|_| format!("zip entry {name}: local header offset overflow"))?;
        if local + 30 > data.len() || read_u32(data, local)? != 0x0403_4B50 {
            return Err(format!("zip entry {name}: invalid local header"));
        }
        let local_name_len = read_u16(data, local + 26)? as usize;
        let local_extra_len = read_u16(data, local + 28)? as usize;
        let data_offset = local + 30 + local_name_len + local_extra_len;
        let comp_usize = usize::try_from(comp_size)
            .map_err(|_| format!("zip entry {name}: compressed size overflow"))?;
        if data_offset
            .checked_add(comp_usize)
            .map(|end| end > data.len())
            .unwrap_or(true)
        {
            return Err(format!("zip entry {name}: data is out of bounds"));
        }
        entries.push(ZipEntry {
            name,
            flags,
            method,
            crc,
            comp_size,
            uncomp_size,
            mode: external_attr >> 16,
            data_offset,
        });
    }
    Ok(entries)
}

fn is_dir_mode(mode: u32) -> bool {
    mode & S_IFMT == S_IFDIR
}

fn is_regular_mode(mode: u32) -> bool {
    mode & S_IFMT == S_IFREG
}

fn is_symlink_mode(mode: u32) -> bool {
    mode & S_IFMT == S_IFLNK
}

fn unique_media_name() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let pid = u64::from(std::process::id());
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&nanos.to_le_bytes());
    bytes[8..12].copy_from_slice(&(pid as u32).to_le_bytes());
    bytes[12..16].copy_from_slice(&((seq as u32) ^ ((nanos >> 32) as u32)).to_le_bytes());
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    uuid::Uuid::from_bytes(bytes).to_string()
}

fn build_entry_header(name: &str, mode: u32, crc: u32, size: u64) -> Result<Vec<u8>, String> {
    let standard = if is_dir_mode(mode) {
        STANDARD_DIRECTORY_MODE
    } else {
        STANDARD_FILE_MODE
    };
    let extra: Vec<u8> = if mode != standard {
        let mut extra = Vec::with_capacity(6);
        extra.extend_from_slice(b"SZ");
        extra.extend_from_slice(&2u16.to_le_bytes());
        extra.extend_from_slice(&(mode as u16).to_le_bytes());
        extra
    } else {
        Vec::new()
    };
    let name_bytes = name.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).map_err(|_| "zip entry name too long".to_string())?;
    let extra_len = u16::try_from(extra.len()).map_err(|_| "zip entry extra too long".to_string())?;
    let size_u32 = u32::try_from(size).map_err(|_| format!("{name} is larger than 4 GiB"))?;
    let mut out = Vec::with_capacity(30 + name_bytes.len() + extra.len());
    out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // stored (no compression)
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0x21u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size_u32.to_le_bytes());
    out.extend_from_slice(&size_u32.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&extra_len.to_le_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(&extra);
    Ok(out)
}

fn send_plist(stream: &mut std::net::TcpStream, value: &Value) -> Result<(), String> {
    let payload = plist::to_xml(value);
    let len = u32::try_from(payload.len()).map_err(|_| "plist too large".to_string())?;
    stream
        .write_all(&len.to_be_bytes())
        .and_then(|_| stream.write_all(&payload))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("service send failed: {e}"))
}

fn recv_plist(stream: &mut std::net::TcpStream) -> Result<Value, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("service closed the connection: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 128 * 1024 * 1024 {
        return Err(format!("service reply too large ({len} bytes)"));
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| format!("service closed the connection mid-reply: {e}"))?;
    plist::parse(&payload)
}

fn value_display(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Integer(v) => v.to_string(),
        Value::Real(v) => v.to_string(),
        Value::Bool(v) => v.to_string(),
        other => format!("{other:?}"),
    }
}

fn rsd_checkin(stream: &mut std::net::TcpStream) -> Result<(), String> {
    let checkin = Value::dict(vec![
        ("Label", Value::String("ATVLoader".to_string())),
        ("ProtocolVersion", Value::String("2".to_string())),
        ("Request", Value::String("RSDCheckin".to_string())),
    ]);
    send_plist(stream, &checkin)?;
    let response = recv_plist(stream)?;
    if response.get("Request").and_then(Value::as_str) != Some("RSDCheckin") {
        return Err(format!(
            "unexpected RSD check-in reply: {}",
            value_display(&response)
        ));
    }
    let response = recv_plist(stream)?;
    if response.get("Request").and_then(Value::as_str) != Some("StartService") {
        return Err(format!(
            "unexpected StartService reply: {}",
            value_display(&response)
        ));
    }
    if let Some(err) = response.get("Error") {
        return Err(format!("service refused to start: {}", value_display(err)));
    }
    Ok(())
}

/// Install an already signed `.ipa` on the Apple TV through the existing RSD
/// tunnel. `address`/`rsd_port` are the tunnel handshake's `serverAddress`
/// and `serverRSDPort`.
pub fn install_ipa(
    ipa_path: &Path,
    address: &str,
    rsd_port: u16,
    developer: bool,
    report: &dyn Fn(InstallEvent),
) -> Result<(), String> {
    let data = fs::read(ipa_path)
        .map_err(|e| format!("could not read {}: {e}", ipa_path.display()))?;
    let mut entries = parse_zip(&data)?;
    let original_count = entries.len();

    // Drop any pre-existing streaming metadata; we regenerate it.
    entries.retain(|entry| {
        entry.name != format!("{ZIP_METADATA_DIR}/") && entry.name != ZIP_METADATA_PATH
    });

    let mut total_uncompressed = 0u64;
    for entry in &entries {
        if entry.uncomp_size > MAX_ENTRY_SIZE {
            return Err(format!(
                "{} is larger than 4 GiB, which the streaming format cannot carry",
                entry.name
            ));
        }
        if entry.flags & 0x0001 != 0 {
            return Err(format!("{} is encrypted", entry.name));
        }
        total_uncompressed = total_uncompressed
            .checked_add(entry.uncomp_size)
            .ok_or_else(|| "IPA uncompressed size overflow".to_string())?;
    }

    let metadata = Value::dict(vec![
        (
            "RecordCount",
            Value::Integer((entries.len() + 2) as i64),
        ),
        (
            "StandardDirectoryPerms",
            Value::Integer(STANDARD_DIRECTORY_MODE as i64),
        ),
        (
            "StandardFilePerms",
            Value::Integer(STANDARD_FILE_MODE as i64),
        ),
        (
            "TotalUncompressedBytes",
            Value::Integer(
                i64::try_from(total_uncompressed)
                    .map_err(|_| "IPA uncompressed size overflow".to_string())?,
            ),
        ),
        ("Version", Value::Integer(2)),
    ]);
    let metadata_xml = plist::to_xml(&metadata);

    let mut out_entries: Vec<OutEntry> = Vec::with_capacity(entries.len() + 2);
    out_entries.push(OutEntry {
        name: format!("{ZIP_METADATA_DIR}/"),
        mode: STANDARD_DIRECTORY_MODE,
        crc: 0,
        size: 0,
        payload: OutPayload::Empty,
    });
    out_entries.push(OutEntry {
        name: ZIP_METADATA_PATH.to_string(),
        mode: STANDARD_FILE_MODE,
        crc: crc32fast::hash(&metadata_xml),
        size: metadata_xml.len() as u64,
        payload: OutPayload::Bytes(metadata_xml),
    });
    for entry in &entries {
        let is_dir = entry.name.ends_with('/');
        let (mode, payload, size, crc) = if is_dir {
            let mode = if is_dir_mode(entry.mode) {
                entry.mode
            } else {
                STANDARD_DIRECTORY_MODE
            };
            (mode, OutPayload::Empty, 0, 0)
        } else {
            let mode = if is_symlink_mode(entry.mode) {
                entry.mode
            } else if is_regular_mode(entry.mode) {
                entry.mode
            } else {
                STANDARD_FILE_MODE
            };
            (
                mode,
                OutPayload::Zip {
                    data_offset: entry.data_offset,
                    comp_size: entry.comp_size as usize,
                    method: entry.method,
                },
                entry.uncomp_size,
                entry.crc,
            )
        };
        out_entries.push(OutEntry {
            name: entry.name.clone(),
            mode,
            crc,
            size,
            payload,
        });
    }

    report(InstallEvent::Log(trf(
        "Opening RSD connection to {address}:{port}...",
        &[
            ("address", address.to_string()),
            ("port", rsd_port.to_string()),
        ],
    )));
    let peer = rsd::connect_and_handshake(address, rsd_port)?;
    let services = peer.services();
    let service = services
        .iter()
        .find(|s| s.name == STREAMING_SERVICE_PRIMARY)
        .or_else(|| {
            services
                .iter()
                .find(|s| s.name == STREAMING_SERVICE_PLAIN)
        })
        .or_else(|| {
            services
                .iter()
                .find(|s| s.name.contains("streaming_zip_conduit") && !s.uses_remote_xpc)
        });
    let Some(service) = service else {
        let candidates: Vec<String> = services
            .iter()
            .filter(|s| {
                s.name.contains("streaming")
                    || s.name.contains("afc")
                    || s.name.contains("installation_proxy")
            })
            .map(|s| format!("{}:{}", s.name, s.port))
            .collect();
        return Err(format!(
            "streaming_zip_conduit service is not offered by this device ({} services; matching: {})",
            services.len(),
            candidates.join(", ")
        ));
    };
    report(InstallEvent::Log(trf(
        "RSD ready: {count} services; streaming conduit on port {port}",
        &[
            ("count", services.len().to_string()),
            ("port", service.port.to_string()),
        ],
    )));

    let mut stream = rsd::connect_tcp(
        address,
        service.port,
        Duration::from_secs(10),
        Some(Duration::from_secs(600)),
    )?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
    rsd_checkin(&mut stream)?;
    report(InstallEvent::Log(trf(
        "Connected to streaming conduit; ready to upload {count} entries ({original} original)",
        &[
            ("count", out_entries.len().to_string()),
            ("original", original_count.to_string()),
        ],
    )));

    let media_subdir = format!("{STAGING_DIR}/atvloader-{}.ipa", unique_media_name());
    let setup = Value::dict(vec![
        (
            "InstallOptionsDictionary",
            Value::dict(vec![(
                "PackageType",
                Value::String(
                    if developer { "Developer" } else { "Customer" }.to_string(),
                ),
            )]),
        ),
        ("InstallTransferredDirectory", Value::Bool(true)),
        ("MediaSubdir", Value::String(media_subdir)),
        ("UserInitiatedTransfer", Value::Bool(false)),
    ]);
    send_plist(&mut stream, &setup)?;

    let total_upload: u64 = out_entries
        .iter()
        .map(|e| e.size)
        .sum::<u64>()
        .saturating_add(CENTRAL_DIRECTORY_SIGNATURE.len() as u64);
    let mut uploaded = 0u64;
    let mut last_upload_pct: Option<u8> = None;
    let mut report_upload = |uploaded: u64, force: bool| {
        let pct = if total_upload == 0 {
            100
        } else {
            ((uploaded.min(total_upload) * 100) / total_upload) as u8
        };
        if force || last_upload_pct != Some(pct) {
            last_upload_pct = Some(pct);
            report(InstallEvent::UploadPercent(pct));
        }
    };
    let shown_name = ipa_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| ipa_path.display().to_string());
    report(InstallEvent::Log(trf(
        "Uploading {name} ({size:.1} MB)...",
        &[
            ("name", shown_name),
            ("size", format!("{:.1}", total_upload as f64 / (1024.0 * 1024.0))),
        ],
    )));

    let mut chunk = vec![0u8; CHUNK_SIZE];
    for entry in &out_entries {
        let header = build_entry_header(&entry.name, entry.mode, entry.crc, entry.size)?;
        stream
            .write_all(&header)
            .map_err(|e| format!("upload failed while sending header: {e}"))?;
        match &entry.payload {
            OutPayload::Empty => {}
            OutPayload::Bytes(bytes) => {
                stream
                    .write_all(bytes)
                    .map_err(|e| format!("upload failed on {}: {e}", entry.name))?;
                uploaded += bytes.len() as u64;
                report_upload(uploaded, false);
            }
            OutPayload::Zip {
                data_offset,
                comp_size,
                method,
            } => {
                let end = data_offset + comp_size;
                let compressed = &data[*data_offset..end];
                let mut hasher = crc32fast::Hasher::new();
                let mut written = 0u64;
                match *method {
                    0 => {
                        if compressed.len() as u64 != entry.size {
                            return Err(format!(
                                "{}: stored size mismatch ({} vs {})",
                                entry.name,
                                compressed.len(),
                                entry.size
                            ));
                        }
                        for part in compressed.chunks(CHUNK_SIZE) {
                            stream
                                .write_all(part)
                                .map_err(|e| format!("upload failed on {}: {e}", entry.name))?;
                            hasher.update(part);
                            written += part.len() as u64;
                            uploaded += part.len() as u64;
                            report_upload(uploaded, false);
                        }
                    }
                    8 => {
                        let mut decoder = DeflateDecoder::new(compressed);
                        loop {
                            let n = decoder
                                .read(&mut chunk)
                                .map_err(|e| format!("{}: deflate error: {e}", entry.name))?;
                            if n == 0 {
                                break;
                            }
                            stream
                                .write_all(&chunk[..n])
                                .map_err(|e| format!("upload failed on {}: {e}", entry.name))?;
                            hasher.update(&chunk[..n]);
                            written += n as u64;
                            uploaded += n as u64;
                            report_upload(uploaded, false);
                        }
                    }
                    other => {
                        return Err(format!(
                            "{} uses unsupported zip compression method {other}",
                            entry.name
                        ));
                    }
                }
                if written != entry.size {
                    return Err(format!(
                        "{}: size mismatch after decompression ({} vs {})",
                        entry.name, written, entry.size
                    ));
                }
                if hasher.finalize() != entry.crc {
                    return Err(format!("{}: CRC-32 mismatch", entry.name));
                }
            }
        }
    }
    stream
        .write_all(CENTRAL_DIRECTORY_SIGNATURE)
        .and_then(|_| stream.flush())
        .map_err(|e| format!("upload failed while finishing stream: {e}"))?;
    uploaded += CENTRAL_DIRECTORY_SIGNATURE.len() as u64;
    report_upload(uploaded, true);
    report(InstallEvent::Log(tr("Upload complete. Installing...")));

    let mut last_stage: Option<String> = None;
    loop {
        let response = recv_plist(&mut stream)?;
        if let Some(err) = response.get("Error") {
            return Err(format!(
                "StreamingZipConduit error: {}",
                value_display(err)
            ));
        }
        if let Some(progress) = response.get("InstallProgressDict") {
            if let Some(err) = progress.get("Error") {
                let desc = progress
                    .get("ErrorDescription")
                    .map(value_display)
                    .unwrap_or_default();
                return Err(format!(
                    "install failed: {}{}",
                    value_display(err),
                    if desc.is_empty() {
                        String::new()
                    } else {
                        format!(": {desc}")
                    }
                ));
            }
            if let Some(status) = progress.get("Status").and_then(Value::as_str) {
                if status != "Complete" && last_stage.as_deref() != Some(status) {
                    last_stage = Some(status.to_string());
                    report(InstallEvent::Log(trf(
                        "Stage: {status}",
                        &[("status", status.to_string())],
                    )));
                }
            }
            if let Some(percent) = progress.get("PercentComplete").and_then(Value::as_f64) {
                report(InstallEvent::InstallPercent {
                    percent: percent as f32,
                    status: last_stage.clone(),
                });
            }
        }
        if response.get("Status").and_then(Value::as_str) == Some("DataComplete") {
            break;
        }
    }
    report(InstallEvent::InstallPercent {
        percent: 100.0,
        status: Some("Complete".to_string()),
    });
    report(InstallEvent::Log(tr("Installation complete!")));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_header_shape() {
        let header = build_entry_header(
            "Payload/Demo.app/Info.plist",
            STANDARD_FILE_MODE,
            0x1234_5678,
            42,
        )
        .unwrap();
        assert_eq!(header.len(), 30 + "Payload/Demo.app/Info.plist".len());
        assert_eq!(&header[..4], b"PK\x03\x04");
        assert_eq!(u16::from_le_bytes([header[8], header[9]]), 0);
        assert_eq!(u16::from_le_bytes([header[10], header[11]]), 0);
        assert_eq!(u16::from_le_bytes([header[12], header[13]]), 0x21);
        assert_eq!(read_u32(&header, 14).unwrap(), 0x1234_5678);
        assert_eq!(read_u32(&header, 18).unwrap(), 42);
        assert_eq!(read_u32(&header, 22).unwrap(), 42);
    }

    #[test]
    fn executable_mode_gets_sz_extra() {
        let header = build_entry_header("Payload/Demo.app/Demo", 0o100755, 0, 0).unwrap();
        let name_len = u16::from_le_bytes([header[26], header[27]]) as usize;
        let extra_len = u16::from_le_bytes([header[28], header[29]]) as usize;
        assert_eq!(extra_len, 6);
        let extra = &header[30 + name_len..];
        assert_eq!(extra, &[b'S', b'Z', 2, 0, 0xED, 0x81]);
    }

    #[test]
    fn unique_media_names_differ() {
        assert_ne!(unique_media_name(), unique_media_name());
    }
}
