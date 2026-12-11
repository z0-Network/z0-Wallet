fn main() {
    // The "fluent" style has light and dark variants on every platform and follows the system
    // color scheme; the app's own palette (ui/theme.slint) keys off the same setting.
    // Display languages: lang/<code>/LC_MESSAGES/z0-wallet-gui.po, one catalog shared with the
    // text made in Rust (src/i18n.rs), so no translation context.
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent".into())
        .with_bundled_translations("lang")
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    slint_build::compile_with_config("ui/app.slint", config).expect("compile ui/app.slint");
    windows_icon();
}

/// Windows: the z0 icon as the exe's resource (Explorer, taskbar, shortcuts). Built with the
/// GNU toolchain's windres (`WINDRES`, else `x86_64-w64-mingw32-windres`, else `windres`);
/// without one the exe keeps the default icon and the build says so.
fn windows_icon() {
    use std::path::PathBuf;
    use std::process::Command;
    println!("cargo:rerun-if-changed=res/z0-wallet.ico");
    println!("cargo:rerun-if-env-changed=WINDRES");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os != "windows" || env != "gnu" {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let ico = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir")).join("res/z0-wallet.ico");
    let rc = out.join("z0-wallet.rc");
    let obj = out.join("z0-wallet-res.o");
    let ico_path = ico.display().to_string().replace(std::path::MAIN_SEPARATOR, "/");
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let nums: Vec<u16> = version.split(['.', '-']).take(3).map(|p| p.parse().unwrap_or(0)).collect();
    let (a, b, c) = (nums.first().copied().unwrap_or(0), nums.get(1).copied().unwrap_or(0), nums.get(2).copied().unwrap_or(0));
    // The exe's file properties name the publisher: z0 Network.
    let rc_text = [
        format!("1 ICON \"{ico_path}\""),
        "1 VERSIONINFO".into(),
        format!("FILEVERSION {a},{b},{c},0"),
        format!("PRODUCTVERSION {a},{b},{c},0"),
        "BEGIN".into(),
        "BLOCK \"StringFileInfo\"".into(),
        "BEGIN".into(),
        "BLOCK \"040904B0\"".into(),
        "BEGIN".into(),
        "VALUE \"CompanyName\", \"z0 Network\"".into(),
        "VALUE \"FileDescription\", \"z0 Wallet\"".into(),
        format!("VALUE \"FileVersion\", \"{version}\""),
        "VALUE \"InternalName\", \"z0-wallet\"".into(),
        "VALUE \"LegalCopyright\", \"z0 Network\"".into(),
        "VALUE \"OriginalFilename\", \"z0 Wallet.exe\"".into(),
        "VALUE \"ProductName\", \"z0 Wallet\"".into(),
        format!("VALUE \"ProductVersion\", \"{version}\""),
        "END".into(),
        "END".into(),
        "BLOCK \"VarFileInfo\"".into(),
        "BEGIN".into(),
        "VALUE \"Translation\", 0x409, 1200".into(),
        "END".into(),
        "END".into(),
    ]
    .join("\n");
    std::fs::write(&rc, rc_text + "\n").expect("write rc");
    let candidates = std::env::var("WINDRES").map(|w| vec![w]).unwrap_or_else(|_| vec!["x86_64-w64-mingw32-windres".into(), "windres".into()]);
    for w in candidates {
        let ok = Command::new(&w).arg("-O").arg("coff").arg("-i").arg(&rc).arg("-o").arg(&obj).status().is_ok_and(|s| s.success());
        if ok {
            println!("cargo:rustc-link-arg-bins={}", obj.display());
            return;
        }
    }
    println!("cargo:warning=no windres found: the Windows exe gets the default icon");
}
