use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    if let Some(path_os) = env::var_os("PATH") {
        for dir in env::split_paths(&path_os) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let mut kit_roots = Vec::new();
    if let Some(pf86) = env::var_os("ProgramFiles(x86)") {
        kit_roots.push(PathBuf::from(pf86).join("Windows Kits").join("10").join("bin"));
    }
    kit_roots.push(PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin"));
    if let Some(pf) = env::var_os("ProgramFiles") {
        kit_roots.push(PathBuf::from(pf).join("Windows Kits").join("10").join("bin"));
    }

    for kits_root in kit_roots {
        let Ok(entries) = fs::read_dir(&kits_root) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("x64").join("rc.exe"))
            .filter(|p| p.is_file())
            .collect();
        versions.sort();
        if let Some(found) = versions.pop() {
            return Some(found);
        }
    }
    None
}

fn parse_pkg_version(raw: &str) -> (u32, u32, u32, u32) {
    let mut parts = [0u32; 4];
    for (i, seg) in raw.trim().split('.').take(4).enumerate() {
        let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(n) = digits.parse::<u32>() {
            parts[i] = n;
        }
    }
    (parts[0], parts[1], parts[2], parts[3])
}

fn main() {
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=assets/GoLiveRustCord.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico_file = manifest_dir.join("assets").join("GoLiveRustCord.ico");
    if !ico_file.is_file() {
        panic!("Missing assets/GoLiveRustCord.ico");
    }

    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    let (maj, min, pat, bld) = parse_pkg_version(&pkg_ver);
    let ver_quad = format!("{maj}.{min}.{pat}.{bld}");
    let ver_comma = format!("{maj},{min},{pat},{bld}");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let gen_manifest = out_dir.join("app.manifest");
    let gen_rc = out_dir.join("app.rc");

    let manifest_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
      version="{ver_quad}"
      processorArchitecture="amd64"
      name="RicardoMercy.GoLiveRustCord"
      type="win32"/>
  <description>GoLive RustCord</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
          type="win32"
          name="Microsoft.Windows.Common-Controls"
          version="6.0.0.0"
          processorArchitecture="*"
          publicKeyToken="6595b64144ccf1df"
          language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
      <supportedOS Id="{{1f676c76-80e1-4239-95bb-83d0f6d0da78}}"/>
      <supportedOS Id="{{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}}"/>
      <supportedOS Id="{{35138b9a-5d96-4fbd-8e2d-a2440225f93a}}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
"#
    );
    fs::write(&gen_manifest, manifest_xml).expect("Failed to write generated app.manifest");

    let ico_escaped = ico_file.to_string_lossy().replace('\\', "\\\\");
    let manifest_escaped = gen_manifest.to_string_lossy().replace('\\', "\\\\");
    let rc_text = format!(
        r#"1 ICON "{ico_escaped}"
1 24 "{manifest_escaped}"
1 VERSIONINFO
FILEVERSION {ver_comma}
PRODUCTVERSION {ver_comma}
FILEOS 0x40004
FILETYPE 1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "RicardoMercy\0"
      VALUE "FileDescription", "GoLive RustCord\0"
      VALUE "FileVersion", "{ver_quad}\0"
      VALUE "InternalName", "GoLiveRustCord\0"
      VALUE "OriginalFilename", "GoLiveRustCord.exe\0"
      VALUE "ProductName", "GoLive RustCord\0"
      VALUE "ProductVersion", "{pkg_ver}\0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    );
    fs::write(&gen_rc, rc_text).expect("Failed to write generated app.rc");

    let rc_exe = find_rc_exe().expect("Windows SDK rc.exe not found");
    let res_file = out_dir.join("app.res");

    let status = Command::new(rc_exe)
        .current_dir(&manifest_dir)
        .args(["/nologo", "/fo"])
        .arg(&res_file)
        .arg(&gen_rc)
        .status()
        .expect("Failed to execute rc.exe");

    if !status.success() {
        panic!("rc.exe failed with status {status}");
    }

    println!("cargo:rustc-link-arg={}", res_file.display());
}
