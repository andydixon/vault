// SPDX-License-Identifier: GPL-3.0-or-later

//! On Windows targets: embeds assets/icons/vault.ico, version information
//! and a manifest (asInvoker: the app never asks for elevation) into
//! vault-desktop.exe. Needs the Windows SDK's rc.exe (MSVC) or windres
//! (MinGW). Elsewhere it does nothing.

fn main() {
    let ico = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../assets/icons/vault.ico");
    println!("cargo:rerun-if-changed={}", ico.display());
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let v = |k: &str| std::env::var(k).unwrap().parse::<u64>().unwrap();
    let (major, minor, patch) = (
        v("CARGO_PKG_VERSION_MAJOR"),
        v("CARGO_PKG_VERSION_MINOR"),
        v("CARGO_PKG_VERSION_PATCH"),
    );
    let manifest = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity type="win32" name="cx.dixon.vault.desktop" version="{major}.{minor}.{patch}.0" processorArchitecture="*"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
    <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
  </requestedPrivileges></security></trustInfo>
  <asmv3:application><asmv3:windowsSettings>
    <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
  </asmv3:windowsSettings></asmv3:application>
</assembly>
"#
    );
    let ver = major << 48 | minor << 32 | patch << 16;
    let mut res = winresource::WindowsResource::new();
    res.set_icon(ico.to_str().unwrap())
        .set_manifest(&manifest)
        .set("ProductName", "Vault")
        .set("FileDescription", "Vault Desktop")
        .set("ProductVersion", &format!("{major}.{minor}.{patch}"))
        .set_version_info(winresource::VersionInfo::FILEVERSION, ver)
        .set_version_info(winresource::VersionInfo::PRODUCTVERSION, ver);
    if let Err(e) = res.compile() {
        panic!("embedding the Windows icon failed (rc.exe or windres needed): {e}");
    }
}
