use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::i18n::{tr, trf};

/// zsign.exe shipped inside the single-file executable.
const EMBEDDED_ZSIGN: &[u8] = include_bytes!("../../zsign.exe");

pub struct SignRequest {
    pub zsign_path: PathBuf,
    pub ipa_path: PathBuf,
    pub p12_path: PathBuf,
    pub password: String,
    pub provision_path: PathBuf,
    pub output_path: PathBuf,
    pub bundle_id: Option<String>,
}

/// Locate an external zsign.exe first (same search order as the Python app),
/// otherwise extract the embedded copy into `%LOCALAPPDATA%\ATVLoader\bin`.
pub fn resolve_zsign() -> Result<PathBuf, String> {
    if let Some(path) = find_external_zsign() {
        return Ok(path);
    }
    extract_embedded_zsign()
}

fn find_external_zsign() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    let mut candidates: Vec<PathBuf> = Vec::new();
    candidates.push(exe_dir.join("zsign.exe"));
    candidates.push(exe_dir.join("zsign"));
    candidates.push(exe_dir.join("bin").join("zsign.exe"));
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("zsign.exe"));
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for entry in std::env::split_paths(&paths) {
            candidates.push(entry.join("zsign.exe"));
            candidates.push(entry.join("zsign"));
        }
    }
    // development convenience: walk up to the repository root
    let mut dir = exe_dir;
    for _ in 0..4 {
        if let Some(parent) = dir.parent() {
            candidates.push(parent.join("zsign.exe"));
            dir = parent;
        }
    }
    candidates.into_iter().find(|c| c.is_file())
}

fn extract_embedded_zsign() -> Result<PathBuf, String> {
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
    let path = dir.join("zsign.exe");
    let needs_write = match std::fs::metadata(&path) {
        Ok(meta) => meta.len() as usize != EMBEDDED_ZSIGN.len(),
        Err(_) => true,
    };
    if needs_write {
        let tmp = dir.join("zsign.exe.tmp");
        std::fs::write(&tmp, EMBEDDED_ZSIGN)
            .map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
        if std::fs::rename(&tmp, &path).is_err() {
            let _ = std::fs::remove_file(&path);
            std::fs::rename(&tmp, &path)
                .map_err(|e| format!("could not write {}: {e}", path.display()))?;
        }
    }
    Ok(path)
}

fn require_file(label: &str, path: &Path) -> Result<(), String> {
    if path.is_file() {
        Ok(())
    } else {
        Err(trf(
            "{label} not found: {path}",
            &[
                ("label", tr(label)),
                ("path", path.display().to_string()),
            ],
        ))
    }
}

/// Run zsign synchronously. Mirrors `sign_ipa()` in the Python app.
pub fn sign_ipa(req: &SignRequest) -> Result<String, String> {
    require_file("zsign", &req.zsign_path)?;
    require_file("IPA", &req.ipa_path)?;
    require_file("Certificate", &req.p12_path)?;
    require_file("Profile", &req.provision_path)?;

    let mut cmd = Command::new(&req.zsign_path);
    cmd.arg("-k")
        .arg(&req.p12_path)
        .arg("-p")
        .arg(&req.password)
        .arg("-m")
        .arg(&req.provision_path)
        .arg("-z")
        .arg("9")
        .arg("-o")
        .arg(&req.output_path);
    if let Some(bid) = req.bundle_id.as_deref() {
        if !bid.is_empty() {
            cmd.arg("-b").arg(bid);
        }
    }
    cmd.arg(&req.ipa_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| trf("zsign error: {error}", &[("error", e.to_string())]))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    let out_handle = thread::spawn(move || {
        let text = read_pipe(stdout);
        let _ = out_tx.send(text);
    });
    let err_handle = thread::spawn(move || {
        let text = read_pipe(stderr);
        let _ = err_tx.send(text);
    });

    let deadline = Instant::now() + Duration::from_secs(300);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break None;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(trf("zsign error: {error}", &[("error", e.to_string())]));
            }
        }
    };
    let _ = out_handle.join();
    let _ = err_handle.join();
    let stdout = out_rx.try_recv().unwrap_or_default();
    let stderr = err_rx.try_recv().unwrap_or_default();

    if timed_out {
        return Err(trf(
            "zsign error: {error}",
            &[("error", "timed out after 300s".to_string())],
        ));
    }

    if status.map(|s| s.success()).unwrap_or(false) && req.output_path.is_file() {
        let mb = std::fs::metadata(&req.output_path)
            .map(|m| m.len() as f64 / 1_048_576.0)
            .unwrap_or(0.0);
        Ok(trf(
            "Signed ({size:.1f} MB)",
            &[("size", format!("{mb:.1}"))],
        ))
    } else {
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        Err(trf(
            "zsign failed: {detail}",
            &[("detail", detail.to_string())],
        ))
    }
}

fn read_pipe<R: Read>(pipe: Option<R>) -> String {
    let Some(mut pipe) = pipe else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = pipe.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "atvloader_test_{}_{}",
            name,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn embedded_zsign_looks_like_pe() {
        assert!(EMBEDDED_ZSIGN.starts_with(b"MZ"));
        assert!(EMBEDDED_ZSIGN.len() > 1_000_000);
    }

    #[test]
    fn missing_inputs_are_reported() {
        let dir = temp_dir("missing");
        let req = SignRequest {
            zsign_path: dir.join("zsign.exe"),
            ipa_path: dir.join("app.ipa"),
            p12_path: dir.join("cert.p12"),
            password: String::new(),
            provision_path: dir.join("prov.mobileprovision"),
            output_path: dir.join("out.ipa"),
            bundle_id: None,
        };
        let err = sign_ipa(&req).unwrap_err();
        assert!(err.contains("zsign"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn embedded_zsign_extracts_to_localappdata() {
        let dir = temp_dir("extract");
        let old = std::env::var_os("LOCALAPPDATA");
        std::env::set_var("LOCALAPPDATA", &dir);
        let path = extract_embedded_zsign().unwrap();
        assert!(path.is_file());
        assert_eq!(std::fs::metadata(&path).unwrap().len() as usize, EMBEDDED_ZSIGN.len());
        let head = std::fs::read(&path).unwrap();
        assert!(head.starts_with(b"MZ"));
        match old {
            Some(v) => std::env::set_var("LOCALAPPDATA", v),
            None => std::env::remove_var("LOCALAPPDATA"),
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sign_ipa_runs_zsign_and_reports_failure() {
        let dir = temp_dir("run");
        let zsign = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("zsign.exe");
        let ipa = dir.join("dummy.ipa");
        let p12 = dir.join("dummy.p12");
        let prov = dir.join("dummy.mobileprovision");
        std::fs::write(&ipa, b"not an ipa").unwrap();
        std::fs::write(&p12, b"not a p12").unwrap();
        std::fs::write(&prov, b"not a profile").unwrap();
        let req = SignRequest {
            zsign_path: zsign,
            ipa_path: ipa,
            p12_path: p12,
            password: String::new(),
            provision_path: prov,
            output_path: dir.join("out.ipa"),
            bundle_id: None,
        };
        let err = sign_ipa(&req).unwrap_err();
        assert!(err.starts_with("zsign"), "unexpected error: {err}");
        assert!(!req.output_path.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
