use std::path::PathBuf;
use std::process::Command;

fn find_rc() -> Option<PathBuf> {
    if let Ok(rc) = std::env::var("RC") {
        let p = PathBuf::from(rc);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(out) = Command::new("where").arg("rc.exe").output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = text.lines().next() {
                let p = PathBuf::from(line.trim());
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "x64",
        Ok("aarch64") => "arm64",
        Ok("x86") => "x86",
        _ => "x64",
    };
    for base in [
        r"C:\Program Files (x86)\Windows Kits\10\bin",
        r"C:\Program Files\Windows Kits\10\bin",
    ] {
        let Ok(entries) = std::fs::read_dir(base) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        for ver in versions.into_iter().rev() {
            let candidate = ver.join(arch).join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../assets/icon.ico");
    println!("cargo:rerun-if-env-changed=ATVLOADER_UAC_MANIFEST");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let Some(rc) = find_rc() else {
        println!("cargo:warning=rc.exe not found; skipping Windows icon/version resource");
        return;
    };
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let icon = manifest_dir
        .join("..")
        .join("assets")
        .join("icon.ico")
        .canonicalize()
        .unwrap_or_else(|_| manifest_dir.join("..").join("assets").join("icon.ico"));
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let manifest_path = out_dir.join("atvloader.manifest");
    let manifest = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.5.0.0" processorArchitecture="*" name="ATVLoader" type="win32"/>
  <description>ATVLoader</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"#;
    std::fs::write(&manifest_path, manifest).expect("write .manifest");
    let manifest_escaped = manifest_path.display().to_string().replace('\\', "\\\\");
    // The manifest makes Windows elevate on launch, but it also gets embedded
    // into cargo's test harness (which must stay runnable without admin). Keep
    // it opt-in for packaging; runtime self-elevation covers normal builds.
    let manifest_line = if std::env::var("ATVLOADER_UAC_MANIFEST")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        format!("1 24 \"{manifest_escaped}\"\n")
    } else {
        String::new()
    };
    let rc_path = out_dir.join("atvloader.rc");
    let res_path = out_dir.join("atvloader.res");
    let icon_escaped = icon.display().to_string().replace('\\', "\\\\");
    let rc_content = format!(
        "{manifest_line}1 ICON \"{icon_escaped}\"\n\
         1 VERSIONINFO\n\
         FILEVERSION 1,5,0,0\n\
         PRODUCTVERSION 1,5,0,0\n\
         FILEFLAGSMASK 0x3fL\n\
         FILEFLAGS 0x0L\n\
         FILEOS 0x40004L\n\
         FILETYPE 0x1L\n\
         FILESUBTYPE 0x0L\n\
         BEGIN\n\
           BLOCK \"StringFileInfo\"\n\
           BEGIN\n\
             BLOCK \"040904b0\"\n\
             BEGIN\n\
               VALUE \"CompanyName\", \"WaPeR\"\n\
               VALUE \"FileDescription\", \"ATVLoader\"\n\
               VALUE \"FileVersion\", \"1.5.0.0\"\n\
               VALUE \"InternalName\", \"ATVLoader\"\n\
               VALUE \"OriginalFilename\", \"ATVLoader.exe\"\n\
               VALUE \"ProductName\", \"ATVLoader\"\n\
               VALUE \"ProductVersion\", \"1.5\"\n\
             END\n\
           END\n\
           BLOCK \"VarFileInfo\"\n\
           BEGIN\n\
             VALUE \"Translation\", 0x409, 1200\n\
           END\n\
         END\n"
    );
    std::fs::write(&rc_path, rc_content).expect("write .rc");
    let status = Command::new(&rc)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .status()
        .expect("run rc.exe");
    if !status.success() {
        panic!("rc.exe failed with status {status}");
    }
    println!("cargo:rustc-link-arg-bins={}", res_path.display());
}
