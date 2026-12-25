#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod discovery;
mod i18n;
mod install;
mod pairing;
mod plist;
mod rsd;
mod theme;
mod tlspsk;
mod tunnel;
mod widgets;
mod wintun;
mod zsign;

#[cfg(windows)]
fn wide_os(text: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    text.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn quote_windows_arg(arg: &std::ffi::OsStr) -> String {
    let text = arg.to_string_lossy();
    if !text.is_empty() && !text.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return text.into_owned();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in text.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat('\\').take(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat('\\').take(backslashes));
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    out.extend(std::iter::repeat('\\').take(backslashes * 2));
    out.push('"');
    out
}

/// Relaunch through the Windows UAC prompt when the tunnel needs Wintun.
/// Returns true when an elevated child was started and this process should exit.
#[cfg(windows)]
fn try_self_elevate() -> bool {
    use std::ffi::{c_void, OsStr};

    #[repr(C)]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: *mut c_void,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: *mut c_void,
        lp_id_list: *mut c_void,
        lp_class: *const u16,
        hkey_class: *mut c_void,
        dw_hot_key: u32,
        h_icon_or_monitor: *mut c_void,
        h_process: *mut c_void,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteExW(info: *mut ShellExecuteInfoW) -> i32;
    }

    if widgets::is_admin() || std::env::var_os("ATVLOADER_NO_ELEVATE").is_some() {
        return false;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let params = std::env::args_os()
        .skip(1)
        .map(|arg| quote_windows_arg(&arg))
        .collect::<Vec<_>>()
        .join(" ");
    let dir = std::env::current_dir().unwrap_or_default();
    let verb = wide_os(OsStr::new("runas"));
    let file = wide_os(exe.as_os_str());
    let params_w = wide_os(OsStr::new(params.as_str()));
    let dir_w = wide_os(dir.as_os_str());
    let mut info = ShellExecuteInfoW {
        cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: 0x0000_0040, // SEE_MASK_NOCLOSEPROCESS
        hwnd: std::ptr::null_mut(),
        lp_verb: verb.as_ptr(),
        lp_file: file.as_ptr(),
        lp_parameters: params_w.as_ptr(),
        lp_directory: dir_w.as_ptr(),
        n_show: 1, // SW_SHOWNORMAL
        h_inst_app: std::ptr::null_mut(),
        lp_id_list: std::ptr::null_mut(),
        lp_class: std::ptr::null(),
        hkey_class: std::ptr::null_mut(),
        dw_hot_key: 0,
        h_icon_or_monitor: std::ptr::null_mut(),
        h_process: std::ptr::null_mut(),
    };
    unsafe { ShellExecuteExW(&mut info) != 0 }
}

fn main() -> eframe::Result {
    #[cfg(windows)]
    {
        if !std::env::var_os("ATVLOADER_SELFTEST_TUNNEL").is_some()
            && !std::env::var_os("ATVLOADER_SELFTEST_INSTALL").is_some()
            && try_self_elevate()
        {
            return Ok(());
        }
    }
    let selftest_install = std::env::var("ATVLOADER_SELFTEST_INSTALL").ok();
    let selftest_tunnel = std::env::var("ATVLOADER_SELFTEST_TUNNEL").ok();
    if selftest_install.is_some() || selftest_tunnel.is_some() {
        let ip = selftest_tunnel
            .or_else(|| std::env::var("ATVLOADER_SELFTEST_IP").ok())
            .unwrap_or_else(|| "192.168.1.102".to_string());
        let id = std::env::var("ATVLOADER_SELFTEST_ID")
            .unwrap_or_else(|_| "DB8C60DE-EF77-44E9-B4E4-9496D63B1FD0".to_string());
        let log_path = std::env::var("ATVLOADER_SELFTEST_LOG").unwrap_or_else(|_| {
            std::env::temp_dir()
                .join("atvloader_selftest.log")
                .to_string_lossy()
                .into_owned()
        });
        let write_log = |line: &str| {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
            {
                let _ = writeln!(f, "{line}");
            }
        };
        let log_path2 = log_path.clone();
        let progress: std::sync::Arc<dyn Fn(&str) + Send + Sync> =
            std::sync::Arc::new(move |msg: &str| {
                use std::io::Write;
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&log_path2)
                {
                    let _ = writeln!(f, "[progress] {msg}");
                }
            });
        write_log("== selftest start ==");
        // Reproduce the GUI flow: the tunnel is built on a worker thread and
        // handed to the UI thread, which keeps it alive during installation.
        let progress_thread = progress.clone();
        let (tx_tunnel, rx_tunnel) =
            std::sync::mpsc::channel::<Result<(tunnel::Tunnel, tunnel::TunnelInfo), String>>();
        std::thread::spawn(move || {
            let result = tunnel::start_tunnel(&ip, &id, progress_thread);
            let _ = tx_tunnel.send(result);
        });
        let tunnel_result = rx_tunnel
            .recv()
            .unwrap_or_else(|_| Err("tunnel worker stopped".to_string()));
        match tunnel_result {
            Ok((_tun, info)) => {
                write_log(&format!(
                    "READY addr={} port={}",
                    info.rsd_address, info.rsd_port
                ));
                let wait_ms = std::env::var("ATVLOADER_SELFTEST_WAIT_MS")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(300);
                write_log(&format!("WAIT {wait_ms} ms"));
                std::thread::sleep(std::time::Duration::from_millis(wait_ms));
                if let Some(ipa) = selftest_install {
                    let log_path3 = log_path.clone();
                    let install_progress = move |event: install::InstallEvent| {
                        use std::io::Write;
                        let line = match event {
                            install::InstallEvent::Log(msg) => format!("[install] {msg}"),
                            install::InstallEvent::UploadPercent(p) => {
                                format!("[install] upload {p}%")
                            }
                            install::InstallEvent::InstallPercent { percent, status } => {
                                format!(
                                    "[install] progress {percent:.0}% {}",
                                    status.unwrap_or_default()
                                )
                            }
                        };
                        if let Ok(mut f) = std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&log_path3)
                        {
                            let _ = writeln!(f, "{line}");
                        }
                    };
                    match rsd::connect_and_handshake(&info.rsd_address, info.rsd_port) {
                        Ok(peer) => {
                            let dump = format!("{:?}", peer.value);
                            write_log(&format!(
                                "PEER keys dump ({} chars): {}",
                                dump.len(),
                                &dump[..dump.len().min(4000)]
                            ));
                            let services = peer.services();
                            write_log(&format!("RSD services: {}", services.len()));
                            for svc in services {
                                write_log(&format!(
                                    "SVC {} port={} remote_xpc={}",
                                    svc.name, svc.port, svc.uses_remote_xpc
                                ));
                            }
                        }
                        Err(err) => write_log(&format!("RSD PROBE ERR {err}")),
                    }
                    match install::install_ipa(
                        std::path::Path::new(&ipa),
                        &info.rsd_address,
                        info.rsd_port,
                        false,
                        &install_progress,
                    ) {
                        Ok(()) => write_log("INSTALL OK"),
                        Err(err) => write_log(&format!("INSTALL ERR {err}")),
                    }
                } else {
                    let target = format!("[{}]:{}", info.rsd_address, info.rsd_port);
                    match target.parse::<std::net::SocketAddr>() {
                        Ok(sock) => match std::net::TcpStream::connect_timeout(
                            &sock,
                            std::time::Duration::from_secs(5),
                        ) {
                            Ok(stream) => {
                                write_log(&format!(
                                    "TCP OK local={:?} peer={:?}",
                                    stream.local_addr(),
                                    stream.peer_addr()
                                ));
                                let _ = stream.shutdown(std::net::Shutdown::Both);
                            }
                            Err(e) => write_log(&format!("TCP FAIL {e}")),
                        },
                        Err(e) => write_log(&format!("ADDR ERR {e}")),
                    }
                    std::thread::sleep(std::time::Duration::from_secs(2));
                }
            }
            Err(err) => write_log(&format!("ERR {err}")),
        }
        write_log("== selftest end ==");
        return Ok(());
    }
    let (rgba, w, h) = theme::icon_rgba(256);
    let icon = eframe::egui::IconData {
        rgba,
        width: w,
        height: h,
    };
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("ATVLoader")
            .with_inner_size([1040.0, 710.0])
            .with_min_inner_size([840.0, 620.0])
            .with_icon(icon),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "ATVLoader",
        options,
        Box::new(|cc| {
            theme::install(&cc.egui_ctx);
            Ok(Box::new(app::AtvApp::new(cc)))
        }),
    )
}
