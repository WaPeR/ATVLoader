//! Minimal Wintun wrapper used by the RemotePairing IPv6 tunnel on Windows.

use std::ffi::c_void;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

const WINTUN_DLL: &[u8] = include_bytes!("../../assets/wintun.dll");
const ERROR_NO_MORE_ITEMS: u32 = 259;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 0x102;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const IP_DAD_STATE_PREFERRED: u32 = 4;
const ERROR_OBJECT_ALREADY_EXISTS: u32 = 0x1392;
const ERROR_OBJECT_ALREADY_EXISTS_HR: u32 = 0x8007_1392;

type Handle = *mut c_void;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(path: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
    fn GetLastError() -> u32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn FormatMessageW(
        flags: u32,
        source: *const c_void,
        message_id: u32,
        language_id: u32,
        buffer: *mut u16,
        size: u32,
        args: *const c_void,
    ) -> u32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn InitializeIpInterfaceEntry(row: *mut MibIpInterfaceRow);
    fn GetIpInterfaceEntry(row: *mut MibIpInterfaceRow) -> u32;
    fn SetIpInterfaceEntry(row: *mut MibIpInterfaceRow) -> u32;
    fn InitializeUnicastIpAddressEntry(row: *mut MibUnicastIpAddressRow);
    fn CreateUnicastIpAddressEntry(row: *mut MibUnicastIpAddressRow) -> u32;
    fn CreateIpNetEntry2(row: *const MibIpNetRow2) -> u32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
union SockaddrInet {
    ipv4: SockaddrIn,
    ipv6: SockaddrIn6,
    si_family: u16,
}

#[repr(C)]
struct MibIpInterfaceRow {
    family: u32,
    interface_luid: u64,
    interface_index: u32,
    max_reassembly_size: u32,
    interface_identifier: u64,
    min_router_advertisement_interval: u32,
    max_router_advertisement_interval: u32,
    advertising_enabled: u8,
    forwarding_enabled: u8,
    weak_host_send: u8,
    weak_host_receive: u8,
    use_automatic_metric: u8,
    use_neighbor_unreachability_detection: u8,
    managed_address_configuration_supported: u8,
    other_stateful_configuration_supported: u8,
    advertise_default_route: u8,
    router_discovery_behavior: u32,
    dad_transmits: u32,
    base_reachable_time: u32,
    retransmit_time: u32,
    path_mtu_discovery_timeout: u32,
    link_local_address_behavior: u32,
    link_local_address_timeout: u32,
    zone_indices: [u32; 16],
    site_prefix_length: u32,
    metric: u32,
    nl_mtu: u32,
    connected: u8,
    supports_wake_up_patterns: u8,
    supports_neighbor_discovery: u8,
    supports_router_discovery: u8,
    reachable_time: u32,
    transmit_offload: u32,
    receive_offload: u32,
    disable_default_routes: u8,
}

#[repr(C)]
struct MibUnicastIpAddressRow {
    address: SockaddrInet,
    interface_luid: u64,
    interface_index: u32,
    prefix_origin: u32,
    suffix_origin: u32,
    valid_lifetime: u32,
    preferred_lifetime: u32,
    on_link_prefix_length: u8,
    skip_as_source: u8,
    dad_state: u32,
    scope_id: u32,
    creation_time_stamp: i64,
}

#[repr(C)]
struct MibIpNetRow2 {
    address: SockaddrInet,
    interface_index: u32,
    interface_luid: u64,
    physical_address: [u8; 32],
    physical_address_length: u32,
    state: i32,
    flags: u8,
    _pad: [u8; 3],
    reachability_time: u32,
}

type FnCreateAdapter =
    unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> Handle;
type FnCloseAdapter = unsafe extern "system" fn(Handle) -> i32;
type FnGetAdapterLuid = unsafe extern "system" fn(Handle, *mut u64);
type FnStartSession = unsafe extern "system" fn(Handle, u32) -> Handle;
type FnEndSession = unsafe extern "system" fn(Handle);
type FnReceivePacket = unsafe extern "system" fn(Handle, *mut u32) -> *mut u8;
type FnReleaseReceivePacket = unsafe extern "system" fn(Handle, *const u8);
type FnAllocateSendPacket = unsafe extern "system" fn(Handle, u32) -> *mut u8;
type FnSendPacket = unsafe extern "system" fn(Handle, *const u8);
type FnGetReadWaitEvent = unsafe extern "system" fn(Handle) -> Handle;

struct WintunApi {
    _module: Handle,
    create_adapter: FnCreateAdapter,
    close_adapter: FnCloseAdapter,
    get_adapter_luid: FnGetAdapterLuid,
    start_session: FnStartSession,
    end_session: FnEndSession,
    receive_packet: FnReceivePacket,
    release_receive_packet: FnReleaseReceivePacket,
    allocate_send_packet: FnAllocateSendPacket,
    send_packet: FnSendPacket,
    get_read_wait_event: FnGetReadWaitEvent,
}

unsafe impl Send for WintunApi {}
unsafe impl Sync for WintunApi {}

static API: OnceLock<WintunApi> = OnceLock::new();

fn win_error(code: u32) -> String {
    let mut buf = [0u16; 256];
    let len = unsafe {
        FormatMessageW(
            0x1000 | 0x0200, // FROM_SYSTEM | IGNORE_INSERTS
            std::ptr::null(),
            code,
            0,
            buf.as_mut_ptr(),
            buf.len() as u32,
            std::ptr::null(),
        )
    };
    if len > 0 {
        String::from_utf16_lossy(&buf[..len as usize])
            .trim()
            .to_string()
    } else {
        format!("Windows error {code}")
    }
}

fn extract_wintun() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .filter(|v| !v.is_empty())
                .map(|p| PathBuf::from(p).join("AppData").join("Local"))
        })
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("ATVLoader").join("bin");
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    let path = dir.join("wintun.dll");
    let needs_write = match std::fs::metadata(&path) {
        Ok(meta) => meta.len() as usize != WINTUN_DLL.len(),
        Err(_) => true,
    };
    if needs_write {
        let tmp = dir.join("wintun.dll.tmp");
        std::fs::write(&tmp, WINTUN_DLL)
            .map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
        if std::fs::rename(&tmp, &path).is_err() {
            let _ = std::fs::remove_file(&path);
            std::fs::rename(&tmp, &path)
                .map_err(|e| format!("could not write {}: {e}", path.display()))?;
        }
    }
    Ok(path)
}

fn load_api() -> Result<&'static WintunApi, String> {
    if let Some(api) = API.get() {
        return Ok(api);
    }
    let path = extract_wintun()?;
    let mut wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let module = unsafe { LoadLibraryW(wide.as_mut_ptr()) };
    if module.is_null() {
        let code = unsafe { GetLastError() };
        return Err(format!(
            "could not load wintun.dll: {}",
            win_error(code)
        ));
    }
    unsafe fn sym<T: Copy>(module: Handle, name: &[u8]) -> Result<T, String> {
        let proc = unsafe { GetProcAddress(module, name.as_ptr()) };
        if proc.is_null() {
            return Err(format!(
                "wintun.dll is missing {}",
                String::from_utf8_lossy(&name[..name.len() - 1])
            ));
        }
        Ok(unsafe { std::mem::transmute_copy(&proc) })
    }
    let api = unsafe {
        WintunApi {
            _module: module,
            create_adapter: sym(module, b"WintunCreateAdapter\0")?,
            close_adapter: sym(module, b"WintunCloseAdapter\0")?,
            get_adapter_luid: sym(module, b"WintunGetAdapterLUID\0")?,
            start_session: sym(module, b"WintunStartSession\0")?,
            end_session: sym(module, b"WintunEndSession\0")?,
            receive_packet: sym(module, b"WintunReceivePacket\0")?,
            release_receive_packet: sym(module, b"WintunReleaseReceivePacket\0")?,
            allocate_send_packet: sym(module, b"WintunAllocateSendPacket\0")?,
            send_packet: sym(module, b"WintunSendPacket\0")?,
            get_read_wait_event: sym(module, b"WintunGetReadWaitEvent\0")?,
        }
    };
    let _ = API.set(api);
    Ok(API.get().expect("Wintun API initialized"))
}

pub struct Wintun {
    api: &'static WintunApi,
    adapter: Handle,
    session: Handle,
    read_event: Handle,
}

unsafe impl Send for Wintun {}
unsafe impl Sync for Wintun {}

impl Wintun {
    pub fn create(
        name: &str,
        address: Ipv6Addr,
        mtu: u32,
        peer: Ipv6Addr,
    ) -> Result<Self, String> {
        let api = load_api()?;
        let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let type_w: Vec<u16> = "ATVLoader"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let adapter = unsafe {
            (api.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), std::ptr::null())
        };
        if adapter.is_null() {
            let code = unsafe { GetLastError() };
            return Err(format!(
                "could not create Wintun adapter (run as administrator): {}",
                win_error(code)
            ));
        }
        let mut wintun = Wintun {
            api,
            adapter,
            session: std::ptr::null_mut(),
            read_event: std::ptr::null_mut(),
        };
        if let Err(err) = wintun.configure(address, mtu, peer) {
            return Err(err);
        }
        let session = unsafe { (api.start_session)(adapter, 0x40_0000) };
        if session.is_null() {
            let code = unsafe { GetLastError() };
            return Err(format!("could not start Wintun session: {}", win_error(code)));
        }
        wintun.session = session;
        let event = unsafe { (api.get_read_wait_event)(session) };
        if event.is_null() {
            return Err("could not get Wintun read event".to_string());
        }
        wintun.read_event = event;
        Ok(wintun)
    }

    fn configure(&self, address: Ipv6Addr, mtu: u32, peer: Ipv6Addr) -> Result<(), String> {
        let mut luid = 0u64;
        unsafe { (self.api.get_adapter_luid)(self.adapter, &mut luid) };

        let if_index: u32;
        let mut row: MibIpInterfaceRow = unsafe { std::mem::zeroed() };
        unsafe {
            InitializeIpInterfaceEntry(&mut row);
            row.family = AF_INET6;
            row.interface_luid = luid;
            let res = GetIpInterfaceEntry(&mut row);
            if res != 0 {
                return Err(format!(
                    "could not read Wintun interface: {}",
                    win_error(res)
                ));
            }
            if_index = row.interface_index;
            row.nl_mtu = mtu;
            // Keep the tunnel below the LAN interfaces so mDNS multicast and
            // other default traffic never get picked up by the tunnel.
            row.use_automatic_metric = 0;
            row.metric = 9999;
            let res = SetIpInterfaceEntry(&mut row);
            if res != 0 {
                return Err(format!(
                    "could not configure Wintun interface: {}",
                    win_error(res)
                ));
            }
        }

        // Also raise the IPv4 interface metric (best effort) for the same reason.
        unsafe {
            let mut v4: MibIpInterfaceRow = std::mem::zeroed();
            InitializeIpInterfaceEntry(&mut v4);
            v4.family = AF_INET;
            v4.interface_luid = luid;
            if GetIpInterfaceEntry(&mut v4) == 0 {
                v4.site_prefix_length = 0;
                v4.use_automatic_metric = 0;
                v4.metric = 9999;
                let _ = SetIpInterfaceEntry(&mut v4);
            }
        }

        let mut addr_row: MibUnicastIpAddressRow = unsafe { std::mem::zeroed() };
        unsafe {
            InitializeUnicastIpAddressEntry(&mut addr_row);
            addr_row.interface_luid = luid;
            addr_row.interface_index = if_index;
            let sa = SockaddrIn6 {
                sin6_family: AF_INET6 as u16,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: address.octets(),
                sin6_scope_id: 0,
            };
            addr_row.address = SockaddrInet { ipv6: sa };
            addr_row.on_link_prefix_length = 64;
            addr_row.dad_state = IP_DAD_STATE_PREFERRED;
            let res = CreateUnicastIpAddressEntry(&mut addr_row);
            if res != 0
                && res != ERROR_OBJECT_ALREADY_EXISTS
                && res != ERROR_OBJECT_ALREADY_EXISTS_HR
            {
                return Err(format!(
                    "could not set Wintun IPv6 address: {}",
                    win_error(res)
                ));
            }
        }

        // Point-to-point link: install a permanent neighbor entry for the
        // device's RSD address so Windows never waits on IPv6 ND.
        let mut net: MibIpNetRow2 = unsafe { std::mem::zeroed() };
        net.address = SockaddrInet {
            ipv6: SockaddrIn6 {
                sin6_family: AF_INET6 as u16,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: peer.octets(),
                sin6_scope_id: 0,
            },
        };
        net.interface_index = if_index;
        net.interface_luid = luid;
        net.physical_address[..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        net.physical_address_length = 6;
        net.state = 6; // NlnsPermanent
        net.flags = 0;
        let res = unsafe { CreateIpNetEntry2(&net) };
        if res != 0
            && res != ERROR_OBJECT_ALREADY_EXISTS
            && res != ERROR_OBJECT_ALREADY_EXISTS_HR
        {
            return Err(format!(
                "could not add Wintun neighbor entry: {}",
                win_error(res)
            ));
        }
        Ok(())
    }

    pub fn read_packet(
        &self,
        timeout_ms: u32,
        stop: &AtomicBool,
    ) -> Result<Option<Vec<u8>>, String> {
        loop {
            if stop.load(Ordering::Relaxed) {
                return Ok(None);
            }
            let mut size = 0u32;
            let ptr = unsafe { (self.api.receive_packet)(self.session, &mut size) };
            if !ptr.is_null() {
                let data = unsafe {
                    std::slice::from_raw_parts(ptr, size as usize).to_vec()
                };
                unsafe { (self.api.release_receive_packet)(self.session, ptr) };
                return Ok(Some(data));
            }
            let err = unsafe { GetLastError() };
            if err != ERROR_NO_MORE_ITEMS {
                return Err(format!("Wintun receive failed: {}", win_error(err)));
            }
            let res = unsafe { WaitForSingleObject(self.read_event, timeout_ms) };
            if res == WAIT_TIMEOUT {
                if stop.load(Ordering::Relaxed) {
                    return Ok(None);
                }
                continue;
            }
            if res != WAIT_OBJECT_0 {
                let code = unsafe { GetLastError() };
                return Err(format!("Wintun wait failed: {}", win_error(code)));
            }
        }
    }

    pub fn write_packet(&self, data: &[u8]) -> Result<(), String> {
        let ptr = unsafe { (self.api.allocate_send_packet)(self.session, data.len() as u32) };
        if ptr.is_null() {
            let code = unsafe { GetLastError() };
            return Err(format!("Wintun send failed: {}", win_error(code)));
        }
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
            (self.api.send_packet)(self.session, ptr);
        }
        Ok(())
    }
}

impl Drop for Wintun {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                (self.api.end_session)(self.session);
                self.session = std::ptr::null_mut();
            }
            if !self.adapter.is_null() {
                (self.api.close_adapter)(self.adapter);
                self.adapter = std::ptr::null_mut();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_struct_layout_matches_sdk() {
        assert_eq!(std::mem::size_of::<MibIpInterfaceRow>(), 176);
        assert_eq!(std::mem::size_of::<MibUnicastIpAddressRow>(), 80);
        assert_eq!(std::mem::size_of::<MibIpNetRow2>(), 88);
        assert_eq!(std::mem::size_of::<SockaddrInet>(), 28);
    }
}
