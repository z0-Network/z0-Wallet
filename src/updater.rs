//! Automatic updates for packaged desktop releases.
//!
//! The About page checks the latest GitHub release, downloads the archive for this platform,
//! verifies it against the release's `SHA256SUMS`, unpacks it in the wallet's cache, and asks
//! the user to restart. A copy of the new executable then waits for the old wallet (and its
//! built-in node) to exit, installs by replacing shipped files without touching wallet data,
//! and starts the new version. If anything fails, the previous files are restored.
//!
//! Update checks use the public `releases/latest` redirect instead of the GitHub API, so they
//! do not depend on an unauthenticated API quota.

use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Redirects to the newest published release.
pub const RELEASES_LATEST_URL: &str = "https://github.com/z0-Network/z0-Wallet/releases/latest";
/// Base URL of release downloads; the tag and asset name are appended.
pub const RELEASE_DOWNLOAD_BASE: &str = "https://github.com/z0-Network/z0-Wallet/releases/download";
/// How often automatic checks run while the wallet stays open.
pub const UPDATE_CHECK_INTERVAL_SECS: u64 = 6 * 60 * 60;
/// Upper bound for an update archive. The current desktop archives are about 80-100 MB.
pub const MAX_UPDATE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_SUMS_BYTES: u64 = 64 * 1024;
const WAIT_FOR_RESTART: Duration = Duration::from_secs(300);

/// A user-facing update failure. `message` is always one of the catalogued English strings;
/// `detail` keeps the operating-system or parser detail for the wallet log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateError {
    pub message: String,
    pub detail: Option<String>,
}

impl UpdateError {
    fn new(message: &str) -> Self {
        Self {
            message: message.to_string(),
            detail: None,
        }
    }

    fn detail(message: &str, detail: impl std::fmt::Display) -> Self {
        Self {
            message: message.to_string(),
            detail: Some(detail.to_string()),
        }
    }
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UpdateError {}

/// A newer release fetched from GitHub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    /// Version without the leading `v`, e.g. `1.2.0` (also used in the archive name).
    pub version: String,
    /// Release tag, e.g. `v1.2.0`.
    pub tag: String,
    /// Archive for this operating system and CPU.
    pub asset: String,
    /// HTTPS download URL.
    pub url: String,
    /// Expected lower-case SHA-256 from `SHA256SUMS`.
    pub sha256: String,
}

/// Where a checked release lives. The production constructors use GitHub; tests point this at
/// a local HTTP server.
#[derive(Clone, Debug)]
pub struct ReleaseSource<'a> {
    pub latest_url: &'a str,
    pub download_base: &'a str,
}

impl Default for ReleaseSource<'static> {
    fn default() -> Self {
        Self {
            latest_url: RELEASES_LATEST_URL,
            download_base: RELEASE_DOWNLOAD_BASE,
        }
    }
}

/// An unpacked and ready-to-install update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedUpdate {
    pub version: String,
    /// Private working directory holding the unpacked archive and the apply plan.
    pub work_dir: PathBuf,
    /// The shipped tree that will be copied over the installed tree (the `.app` on macOS).
    pub source_root: PathBuf,
    /// The new executable, run with `--apply-update` after the old wallet exits.
    pub helper_exe: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ApplyPlan {
    version: String,
    /// The wallet that spawned the helper; it must be gone before Windows lets us replace the exe.
    old_pid: u32,
    /// New files to install (a payload directory on Windows/Linux, the `.app` on macOS).
    source: PathBuf,
    /// Files to replace (the directory holding the old program on Windows/Linux, the old `.app`
    /// on macOS).
    target: PathBuf,
    /// The installed executable (or `.app`) to start after a successful install.
    launch: PathBuf,
    /// Written by the old wallet after its event loop and built-in node have stopped.
    wait_file: PathBuf,
    /// Where overwritten files are backed up during the copy (macOS: the old `.app`).
    backup: PathBuf,
    /// Error text for the next wallet start if installing or launching fails.
    error_file: PathBuf,
}

fn user_agent() -> String {
    format!("z0-Wallet/{}", env!("CARGO_PKG_VERSION"))
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(60))
        .timeout_write(Duration::from_secs(60))
        .redirects(5)
        .build()
}

fn safe_component(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// The archive name produced by `packaging/desktop/build.sh` for this OS and CPU.
pub fn asset_name(version: &str, os: &str, arch: &str) -> Result<String, UpdateError> {
    match (os, arch) {
        ("windows", "x86_64") => Ok(format!("z0-wallet-{version}-x86_64-pc-windows-gnu.zip")),
        ("linux", "x86_64") => Ok(format!(
            "z0-wallet-{version}-x86_64-unknown-linux-gnu.tar.gz"
        )),
        ("macos", "x86_64" | "aarch64") => Ok(format!("z0-wallet-{version}-macos-universal.zip")),
        _ => Err(UpdateError::new(
            "Automatic updates are not available for this platform.",
        )),
    }
}

/// The release tag in a `releases/tag/<tag>` URL (query string and fragment ignored).
pub fn tag_from_release_url(url: &str) -> Option<String> {
    let rest = url.split_once("/releases/tag/")?.1;
    let tag = rest.split(['?', '#']).next()?.trim_end_matches('/');
    (safe_component(tag) && tag.len() <= 80).then(|| tag.to_string())
}

/// SHA-256 for `asset` in a `sha256sum`-style manifest. Returns `None` if there is no valid row
/// for the asset.
pub fn parse_checksum(sums: &str, asset: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for line in sums.lines() {
        let mut fields = line.split_whitespace();
        let Some(hash) = fields.next() else { continue };
        let Some(name) = fields.next() else { continue };
        if fields.next().is_some() || name.trim_start_matches('*') != asset {
            continue;
        }
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let hash = hash.to_ascii_lowercase();
        if found.as_ref().is_some_and(|old| old != &hash) {
            return None;
        }
        found = Some(hash);
    }
    found
}

fn read_limited(mut reader: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.by_ref().take(limit + 1).read_to_end(&mut out)?;
    if out.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "response too large",
        ));
    }
    Ok(out)
}

fn fetch_text(url: &str, limit: u64, network_error: &str) -> Result<String, UpdateError> {
    let response = agent()
        .get(url)
        .set("User-Agent", &user_agent())
        .call()
        .map_err(|e| UpdateError::detail(network_error, e))?;
    if response.status() != 200 {
        return Err(UpdateError::detail(
            network_error,
            format!("HTTP {}", response.status()),
        ));
    }
    let bytes = read_limited(response.into_reader(), limit).map_err(|e| {
        UpdateError::detail(
            "Could not check for updates. Check your internet connection and try again.",
            e,
        )
    })?;
    String::from_utf8(bytes).map_err(|e| {
        UpdateError::detail(
            "Could not check for updates. Check your internet connection and try again.",
            e,
        )
    })
}

/// Check the latest release for `current`. `Ok(None)` means this copy is up to date.
pub fn check_for_update(current: &str) -> Result<Option<UpdateInfo>, UpdateError> {
    check_for_update_at(current, ReleaseSource::default())
}

/// Testable form of [`check_for_update`] with explicit release URLs.
pub fn check_for_update_at(
    current: &str,
    source: ReleaseSource<'_>,
) -> Result<Option<UpdateInfo>, UpdateError> {
    let current_version = Version::parse(current).map_err(|e| {
        UpdateError::detail(
            "Could not check for updates. Check your internet connection and try again.",
            e,
        )
    })?;
    let response = agent()
        .get(source.latest_url)
        .set("User-Agent", &user_agent())
        .set("Accept", "text/html")
        .call()
        .map_err(|e| {
            UpdateError::detail(
                "Could not check for updates. Check your internet connection and try again.",
                e,
            )
        })?;
    let final_url = response.get_url().to_string();
    drop(response);
    let tag = tag_from_release_url(&final_url).ok_or_else(|| {
        UpdateError::detail(
            "Could not check for updates. Check your internet connection and try again.",
            &final_url,
        )
    })?;
    let version = tag.strip_prefix('v').unwrap_or(&tag);
    if !safe_component(version) {
        return Err(UpdateError::detail(
            "Could not check for updates. Check your internet connection and try again.",
            &tag,
        ));
    }
    let latest = Version::parse(version).map_err(|e| {
        UpdateError::detail(
            "Could not check for updates. Check your internet connection and try again.",
            e,
        )
    })?;
    if latest <= current_version {
        return Ok(None);
    }

    let asset = asset_name(version, std::env::consts::OS, std::env::consts::ARCH)?;
    let base = source.download_base.trim_end_matches('/');
    let sums_url = format!("{base}/{tag}/SHA256SUMS");
    let sums = fetch_text(
        &sums_url,
        MAX_SUMS_BYTES,
        "Could not check for updates. Check your internet connection and try again.",
    )?;
    let sha256 = parse_checksum(&sums, &asset).ok_or_else(|| {
        UpdateError::detail(
            "Could not check for updates. Check your internet connection and try again.",
            &asset,
        )
    })?;
    Ok(Some(UpdateInfo {
        version: version.to_string(),
        tag: tag.clone(),
        asset: asset.clone(),
        url: format!("{base}/{tag}/{asset}"),
        sha256,
    }))
}

fn download_file(
    info: &UpdateInfo,
    dest: &Path,
    cancel: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>),
) -> Result<(), UpdateError> {
    if info.sha256.len() != 64 || !info.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdateError::new(
            "The downloaded update failed its SHA-256 verification and was removed.",
        ));
    }
    if !safe_component(&info.asset) {
        return Err(UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", &info.asset));
    }
    let parent = dest.parent().ok_or_else(|| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", dest.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("update.bin");
    let tmp = dest.with_file_name(format!(".{file_name}.part"));
    let _ = fs::remove_file(&tmp);

    let result = (|| -> Result<(), UpdateError> {
        if cancel.load(AtomicOrdering::Relaxed) {
            return Err(UpdateError::new("The update was cancelled."));
        }
        let response = agent()
            .get(&info.url)
            .set("User-Agent", &user_agent())
            .call()
            .map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
        if response.status() != 200 {
            return Err(UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", format!("HTTP {}", response.status())));
        }
        let total = response
            .header("Content-Length")
            .and_then(|v| v.parse::<u64>().ok());
        if total.is_some_and(|n| n > MAX_UPDATE_BYTES) {
            return Err(UpdateError::new("Could not download or prepare the update. Check your internet connection and try again."));
        }

        let mut writer = BufWriter::new(
            File::create(&tmp).map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?,
        );
        let mut reader = response.into_reader();
        let mut hasher = Sha256::new();
        let mut downloaded = 0u64;
        let mut last_report = Instant::now();
        let mut buf = [0u8; 64 * 1024];
        progress(0, total);
        loop {
            if cancel.load(AtomicOrdering::Relaxed) {
                return Err(UpdateError::new("The update was cancelled."));
            }
            let n = reader
                .read(&mut buf)
                .map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
            if n == 0 {
                break;
            }
            downloaded += n as u64;
            if downloaded > MAX_UPDATE_BYTES {
                return Err(UpdateError::new("Could not download or prepare the update. Check your internet connection and try again."));
            }
            writer
                .write_all(&buf[..n])
                .map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
            hasher.update(&buf[..n]);
            if last_report.elapsed() >= Duration::from_millis(200) {
                progress(downloaded, total);
                last_report = Instant::now();
            }
        }
        writer
            .flush()
            .map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
        let file = writer
            .into_inner()
            .map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
        file.sync_all()
            .map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
        drop(file);
        if total.is_some_and(|n| n != downloaded) {
            return Err(UpdateError::detail(
                "Could not download or prepare the update. Check your internet connection and try again.",
                format!("incomplete archive: got {downloaded} bytes, expected {total:?}"),
            ));
        }
        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(&info.sha256) {
            return Err(UpdateError::new(
                "The downloaded update failed its SHA-256 verification and was removed.",
            ));
        }
        progress(downloaded, Some(downloaded));
        Ok(())
    })();

    match result {
        Ok(()) => {
            if dest.exists() {
                fs::remove_file(dest).map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
            }
            fs::rename(&tmp, dest).map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn run_tool(command: &mut Command, failure: &str) -> Result<(), UpdateError> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = command
        .output()
        .map_err(|e| UpdateError::detail(failure, e))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(UpdateError::detail(
            failure,
            String::from_utf8_lossy(&output.stderr),
        ))
    }
}

/// Unpack a verified archive into a fresh directory with the platform's archive tool.
pub fn extract_archive(archive: &Path, stage: &Path) -> Result<(), UpdateError> {
    if stage.exists() {
        fs::remove_dir_all(stage).map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
    }
    fs::create_dir_all(stage).map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
    #[cfg(windows)]
    {
        // bsdtar ships with Windows 10 1803+ and Windows 11; it extracts zip archives without a
        // PowerShell host or console window.
        let mut command = Command::new("tar.exe");
        command.arg("-xf").arg(archive).arg("-C").arg(stage);
        return run_tool(&mut command, "Could not download or prepare the update. Check your internet connection and try again.");
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut command = Command::new("tar");
        command
            .arg("-xzf")
            .arg(archive)
            .arg("-C")
            .arg(stage)
            .arg("--no-same-owner");
        return run_tool(&mut command, "Could not download or prepare the update. Check your internet connection and try again.");
    }
    #[cfg(target_os = "macos")]
    {
        let mut command = Command::new("ditto");
        command.arg("-x").arg("-k").arg(archive).arg(stage);
        return run_tool(&mut command, "Could not download or prepare the update. Check your internet connection and try again.");
    }
    #[allow(unreachable_code)]
    Err(UpdateError::new(
        "Automatic updates are not available for this platform.",
    ))
}

fn stage_entries(stage: &Path) -> Result<(PathBuf, PathBuf), UpdateError> {
    let mut found: Vec<(PathBuf, PathBuf)> = Vec::new();
    let dirs = fs::read_dir(stage).map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
    for entry in dirs.flatten() {
        let top = entry.path();
        if !top.is_dir() {
            continue;
        }
        #[cfg(windows)]
        let (source_root, helper_exe) = (top.clone(), top.join("z0 Wallet.exe"));
        #[cfg(all(unix, not(target_os = "macos")))]
        let (source_root, helper_exe) = (top.clone(), top.join("bin").join("z0-wallet-gui"));
        #[cfg(target_os = "macos")]
        let (source_root, helper_exe) = (
            top.join("z0 Wallet.app"),
            top.join("z0 Wallet.app")
                .join("Contents")
                .join("MacOS")
                .join("z0-wallet-gui"),
        );
        #[cfg(not(any(windows, unix)))]
        let (source_root, helper_exe): (PathBuf, PathBuf) =
            (top.clone(), top.join("z0-wallet-gui"));
        if helper_exe.is_file() && source_root.is_dir() {
            found.push((source_root, helper_exe));
        }
    }
    found.sort();
    found.pop().ok_or_else(|| UpdateError::new("Could not download or prepare the update. Check your internet connection and try again."))
}

/// Download, verify and unpack an update. The archive is removed after unpacking to save space.
pub fn download_and_stage(
    info: &UpdateInfo,
    updates_root: &Path,
    progress: impl FnMut(u64, Option<u64>),
) -> Result<StagedUpdate, UpdateError> {
    download_and_stage_until(info, updates_root, &AtomicBool::new(false), progress)
}

fn download_and_stage_until(
    info: &UpdateInfo,
    updates_root: &Path,
    cancel: &AtomicBool,
    progress: impl FnMut(u64, Option<u64>),
) -> Result<StagedUpdate, UpdateError> {
    if !safe_component(&info.version) || !safe_component(&info.asset) {
        return Err(UpdateError::new(
            "Could not check for updates. Check your internet connection and try again.",
        ));
    }
    let work_dir = updates_root.join(&info.version);
    if work_dir.exists() {
        fs::remove_dir_all(&work_dir).map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
    }
    fs::create_dir_all(&work_dir).map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
    let archive = work_dir.join(&info.asset);
    let result = (|| -> Result<StagedUpdate, UpdateError> {
        download_file(info, &archive, cancel, progress)?;
        let stage = work_dir.join("stage");
        extract_archive(&archive, &stage)?;
        let (source_root, helper_exe) = stage_entries(&stage)?;
        let canonical_stage = stage
            .canonicalize()
            .map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
        let canonical_helper = helper_exe
            .canonicalize()
            .map_err(|e| UpdateError::detail("Could not download or prepare the update. Check your internet connection and try again.", e))?;
        if !canonical_helper.starts_with(&canonical_stage) {
            return Err(UpdateError::new("Could not download or prepare the update. Check your internet connection and try again."));
        }
        let _ = fs::remove_file(&archive);
        Ok(StagedUpdate {
            version: info.version.clone(),
            work_dir: work_dir.clone(),
            source_root,
            helper_exe,
        })
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&work_dir);
    }
    result
}

#[derive(Debug)]
struct InstallLayout {
    source: PathBuf,
    target: PathBuf,
    launch: PathBuf,
}

/// Map the current packaged executable to the directory a release archive replaces.
fn installed_layout(staged: &StagedUpdate) -> Result<InstallLayout, UpdateError> {
    let exe = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| {
            UpdateError::detail(
                "Automatic updates are only available for packaged z0 Wallet releases.",
                e,
            )
        })?;
    #[cfg(windows)]
    {
        if exe.file_name().and_then(|n| n.to_str()) != Some("z0 Wallet.exe") {
            return Err(UpdateError::new(
                "Automatic updates are only available for packaged z0 Wallet releases.",
            ));
        }
        let target = exe
            .parent()
            .ok_or_else(|| {
                UpdateError::new(
                    "Automatic updates are only available for packaged z0 Wallet releases.",
                )
            })?
            .to_path_buf();
        return Ok(InstallLayout {
            source: staged.source_root.clone(),
            target,
            launch: exe,
        });
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let bin = exe.parent();
        let target = bin.and_then(Path::parent);
        if bin.and_then(Path::file_name).and_then(|n| n.to_str()) != Some("bin")
            || exe.file_name().and_then(|n| n.to_str()) != Some("z0-wallet-gui")
            || target.is_none()
        {
            return Err(UpdateError::new(
                "Automatic updates are only available for packaged z0 Wallet releases.",
            ));
        }
        return Ok(InstallLayout {
            source: staged.source_root.clone(),
            target: target.unwrap().to_path_buf(),
            launch: exe,
        });
    }
    #[cfg(target_os = "macos")]
    {
        let mut app = None;
        let mut cursor = exe.parent();
        while let Some(path) = cursor {
            if path.extension().and_then(|e| e.to_str()) == Some("app") {
                app = Some(path.to_path_buf());
                break;
            }
            cursor = path.parent();
        }
        let target = app.ok_or_else(|| {
            UpdateError::new(
                "Automatic updates are only available for packaged z0 Wallet releases.",
            )
        })?;
        if !exe.starts_with(target.join("Contents").join("MacOS")) {
            return Err(UpdateError::new(
                "Automatic updates are only available for packaged z0 Wallet releases.",
            ));
        }
        return Ok(InstallLayout {
            source: staged.source_root.clone(),
            target: target.clone(),
            launch: target,
        });
    }
    #[allow(unreachable_code)]
    Err(UpdateError::new(
        "Automatic updates are not available for this platform.",
    ))
}

/// Serialize the apply plan and start the new executable's helper mode. Returns the file the old
/// wallet must create after it has stopped its worker/node and is ready to exit.
pub fn launch_apply_helper(
    staged: &StagedUpdate,
    updates_root: &Path,
) -> Result<PathBuf, UpdateError> {
    let layout = installed_layout(staged)?;
    let wait_file = staged.work_dir.join("restart.ready");
    let backup = if cfg!(target_os = "macos") {
        staged.work_dir.join("backup-app")
    } else {
        staged.work_dir.join("backup")
    };
    let plan = ApplyPlan {
        version: staged.version.clone(),
        old_pid: std::process::id(),
        source: layout.source,
        target: layout.target,
        launch: layout.launch,
        wait_file: wait_file.clone(),
        backup,
        error_file: updates_root.join("last-error.txt"),
    };
    let plan_path = staged.work_dir.join("apply-plan.json");
    if wait_file.exists() {
        fs::remove_file(&wait_file)
            .map_err(|e| UpdateError::detail("Could not start the update installer.", e))?;
    }
    let bytes = serde_json::to_vec_pretty(&plan)
        .map_err(|e| UpdateError::detail("Could not start the update installer.", e))?;
    fs::write(&plan_path, bytes)
        .map_err(|e| UpdateError::detail("Could not start the update installer.", e))?;

    let mut command = Command::new(&staged.helper_exe);
    command
        .arg("--apply-update")
        .arg(&plan_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(dir) = staged.helper_exe.parent() {
        command.current_dir(dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
        .spawn()
        .map_err(|e| UpdateError::detail("Could not start the update installer.", e))?;
    Ok(wait_file)
}

/// Tell the waiting helper that the old wallet has finished its shutdown.
pub fn signal_ready(wait_file: &Path) -> io::Result<()> {
    if let Some(parent) = wait_file.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = wait_file.with_extension("ready.tmp");
    fs::write(&tmp, b"ready")?;
    if wait_file.exists() {
        let _ = fs::remove_file(wait_file);
    }
    fs::rename(tmp, wait_file)
}

/// Read and clear the error left by a failed helper install.
pub fn take_last_error(cache_root: &Path) -> Option<String> {
    let path = cache_root.join("updates").join("last-error.txt");
    let text = fs::read_to_string(&path).ok()?;
    let _ = fs::remove_file(path);
    Some(text)
}

/// Remove downloaded/staged update files. Called on wallet start, when no helper needs them.
pub fn cleanup_cache(cache_root: &Path) {
    let _ = fs::remove_dir_all(cache_root.join("updates"));
}

fn wait_for_restart(wait_file: &Path, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        if wait_file.is_file() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for {} to appear",
                wait_file.display()
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The old wallet writes `wait_file` immediately before returning from `main`; Windows keeps its
/// executable mapped for a moment longer. Wait until the old PID is gone before replacing files.
fn process_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let filter = format!("PID eq {pid}");
        let output = Command::new("tasklist.exe")
            .args(["/FI", filter.as_str(), "/NH", "/FO", "CSV"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        return output
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains(&format!("\"{pid}\"")));
    }
    #[cfg(target_os = "linux")]
    {
        return Path::new("/proc").join(pid.to_string()).exists();
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        return Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
    }
    #[allow(unreachable_code)]
    false
}

fn wait_for_old_process(pid: u32, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while process_alive(pid) {
        if Instant::now() >= deadline {
            return Err(format!(
                "the previous z0 Wallet process ({pid}) did not exit"
            ));
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    Ok(())
}

fn write_install_error(error_file: &Path, detail: &str) {
    if let Some(parent) = error_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(error_file, detail);
}

/// Walk an unpacked payload and collect regular files. Links and special files are refused.
fn collect_regular_files(source: &Path) -> Result<Vec<PathBuf>, String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| format!("read {}: {e}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("read {}: {e}", dir.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_path_buf();
            let md = fs::symlink_metadata(&path)
                .map_err(|e| format!("inspect {}: {e}", path.display()))?;
            if md.file_type().is_symlink() {
                return Err(format!(
                    "update contains a symbolic link: {}",
                    rel.display()
                ));
            } else if md.is_dir() {
                walk(root, &path, out)?;
            } else if md.is_file() {
                out.push(rel);
            } else {
                return Err(format!(
                    "update contains an unsupported file: {}",
                    rel.display()
                ));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(source, source, &mut out)?;
    if out.is_empty() {
        return Err("the unpacked update contains no files".into());
    }
    Ok(out)
}

/// A file-by-file install transaction: all overwritten files are backed up first, new files are
/// staged beside their destinations, and every applied file can be rolled back.
struct InstallTxn {
    source: PathBuf,
    target: PathBuf,
    backup_root: PathBuf,
    entries: Vec<(PathBuf, Option<PathBuf>)>,
    applied: Vec<(PathBuf, Option<PathBuf>)>,
}

impl InstallTxn {
    fn prepare(source: &Path, target: &Path, backup_root: &Path) -> Result<Self, String> {
        let files = collect_regular_files(source)?;
        if backup_root.exists() {
            fs::remove_dir_all(backup_root)
                .map_err(|e| format!("clear {}: {e}", backup_root.display()))?;
        }
        fs::create_dir_all(backup_root)
            .map_err(|e| format!("create {}: {e}", backup_root.display()))?;
        let mut entries = Vec::with_capacity(files.len());
        for rel in files {
            let dest = target.join(&rel);
            let backup = match fs::symlink_metadata(&dest) {
                Ok(md) if md.is_file() && !md.file_type().is_symlink() => {
                    let bp = backup_root.join(&rel);
                    if let Some(parent) = bp.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("create {}: {e}", parent.display()))?;
                    }
                    fs::copy(&dest, &bp).map_err(|e| format!("back up {}: {e}", dest.display()))?;
                    Some(bp)
                }
                Ok(_) => {
                    return Err(format!(
                        "install target is not a regular file: {}",
                        dest.display()
                    ))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("inspect {}: {e}", dest.display())),
            };
            entries.push((rel, backup));
        }
        Ok(Self {
            source: source.to_path_buf(),
            target: target.to_path_buf(),
            backup_root: backup_root.to_path_buf(),
            entries,
            applied: Vec::new(),
        })
    }

    fn apply(&mut self) -> Result<(), String> {
        for (rel, backup) in self.entries.clone() {
            let src = self.source.join(&rel);
            let dest = self.target.join(&rel);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("create {}: {e}", parent.display()))?;
            }
            let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("file");
            let tmp = dest.with_file_name(format!(".{name}.z0-update"));
            let _ = fs::remove_file(&tmp);
            if let Err(e) = fs::copy(&src, &tmp) {
                let _ = fs::remove_file(&tmp);
                return Err(format!("stage {}: {e}", dest.display()));
            }
            self.applied.push((dest.clone(), backup));
            if let Err(first) = fs::rename(&tmp, &dest) {
                // Windows cannot rename a file over an existing destination: replace it explicitly.
                if dest.exists() {
                    if let Err(e) = fs::remove_file(&dest) {
                        let _ = fs::remove_file(&tmp);
                        return Err(format!("replace {}: {first}; {e}", dest.display()));
                    }
                    if let Err(e) = fs::rename(&tmp, &dest) {
                        let _ = fs::remove_file(&tmp);
                        return Err(format!("install {}: {e}", dest.display()));
                    }
                } else {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("install {}: {first}", dest.display()));
                }
            }
        }
        Ok(())
    }

    fn rollback(&mut self) {
        for (dest, backup) in self.applied.drain(..).rev() {
            let _ = fs::remove_file(&dest);
            if let Some(bp) = backup {
                let _ = fs::copy(bp, dest);
            }
        }
        let _ = fs::remove_dir_all(&self.backup_root);
    }

    fn commit(mut self) {
        self.applied.clear();
        let _ = fs::remove_dir_all(&self.backup_root);
    }
}

fn launch_tree(launch: &Path, target: &Path) -> Result<(), String> {
    Command::new(launch)
        .current_dir(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("start {}: {e}", launch.display()))
}

#[cfg(any(windows, target_os = "linux"))]
fn apply_plan_inner(plan: &ApplyPlan) -> Result<(), String> {
    let mut txn = InstallTxn::prepare(&plan.source, &plan.target, &plan.backup)?;
    if let Err(e) = txn.apply() {
        txn.rollback();
        return Err(e);
    }
    if let Err(e) = launch_tree(&plan.launch, &plan.target) {
        txn.rollback();
        return Err(e);
    }
    txn.commit();
    Ok(())
}

#[cfg(target_os = "macos")]
fn launch_app(app: &Path) -> Result<(), String> {
    let status = Command::new("open")
        .arg("-n")
        .arg(app)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("start {}: {e}", app.display()))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("open {} exited with {status}", app.display()))
    }
}

#[cfg(target_os = "macos")]
fn apply_plan_inner(plan: &ApplyPlan) -> Result<(), String> {
    if let Some(parent) = plan.backup.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    if plan.backup.exists() {
        fs::remove_dir_all(&plan.backup)
            .map_err(|e| format!("clear {}: {e}", plan.backup.display()))?;
    }
    let had_old = plan.target.exists();
    if had_old {
        fs::rename(&plan.target, &plan.backup)
            .map_err(|e| format!("move {} aside: {e}", plan.target.display()))?;
    }
    if let Err(e) = fs::rename(&plan.source, &plan.target) {
        if had_old {
            let _ = fs::rename(&plan.backup, &plan.target);
        }
        return Err(format!("install {}: {e}", plan.target.display()));
    }
    if let Err(e) = launch_app(&plan.launch) {
        let _ = fs::rename(&plan.target, &plan.source);
        if had_old {
            let _ = fs::rename(&plan.backup, &plan.target);
        }
        return Err(e);
    }
    if had_old {
        let _ = fs::remove_dir_all(&plan.backup);
    }
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn apply_plan_inner(_plan: &ApplyPlan) -> Result<(), String> {
    Err("automatic updates are not available on this platform".into())
}

fn relaunch_previous(plan: &ApplyPlan) {
    #[cfg(target_os = "macos")]
    {
        let _ = launch_app(&plan.launch);
    }
    #[cfg(any(windows, target_os = "linux"))]
    {
        let _ = launch_tree(&plan.launch, &plan.target);
    }
}

/// Commands sent to the background update service from the UI thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateCommand {
    Check { current: String, automatic: bool },
    Download(UpdateInfo),
    Install(StagedUpdate),
    Shutdown,
}

/// Results sent from the background update service back to the UI thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateEvent {
    UpToDate,
    Available(UpdateInfo),
    Downloading { downloaded: u64, total: Option<u64> },
    Ready(StagedUpdate),
    InstallStarted(PathBuf),
    CheckFailed { automatic: bool, message: String },
    DownloadFailed(String),
    InstallFailed(String),
}

fn log_error(detail: &Option<String>, message: &str) {
    if let Some(detail) = detail {
        crate::log::line(&format!("update: {message} ({detail})"));
    }
}

/// Start the serial background service that checks, downloads and launches the apply helper.
pub fn spawn_service(
    cache_root: PathBuf,
    cancel: Arc<AtomicBool>,
    sink: impl Fn(UpdateEvent) + Send + 'static,
) -> (Sender<UpdateCommand>, std::thread::JoinHandle<()>) {
    let (tx, rx): (Sender<UpdateCommand>, Receiver<UpdateCommand>) = mpsc::channel();
    let handle = std::thread::Builder::new()
        .name("z0-updater".into())
        .spawn(move || {
            let updates_root = cache_root.join("updates");
            while let Ok(command) = rx.recv() {
                match command {
                    UpdateCommand::Check { current, automatic } => match check_for_update(&current)
                    {
                        Ok(Some(info)) => sink(UpdateEvent::Available(info)),
                        Ok(None) => sink(UpdateEvent::UpToDate),
                        Err(e) => {
                            log_error(&e.detail, &e.message);
                            sink(UpdateEvent::CheckFailed {
                                automatic,
                                message: e.message,
                            });
                        }
                    },
                    UpdateCommand::Download(info) => {
                        let result = download_and_stage_until(
                            &info,
                            &updates_root,
                            &cancel,
                            |downloaded, total| {
                                sink(UpdateEvent::Downloading { downloaded, total });
                            },
                        );
                        match result {
                            Ok(staged) => sink(UpdateEvent::Ready(staged)),
                            Err(e) => {
                                if cancel.load(AtomicOrdering::Relaxed) {
                                    break;
                                }
                                log_error(&e.detail, &e.message);
                                sink(UpdateEvent::DownloadFailed(e.message));
                            }
                        }
                    }
                    UpdateCommand::Install(staged) => {
                        match launch_apply_helper(&staged, &updates_root) {
                            Ok(wait_file) => sink(UpdateEvent::InstallStarted(wait_file)),
                            Err(e) => {
                                log_error(&e.detail, &e.message);
                                sink(UpdateEvent::InstallFailed(e.message));
                            }
                        }
                    }
                    UpdateCommand::Shutdown => break,
                }
            }
        })
        .expect("spawn update service");
    (tx, handle)
}

/// Helper mode (`z0-wallet-gui --apply-update <plan.json>`): wait for the old wallet to exit,
/// install the unpacked update, relaunch the wallet, and on any error restore and relaunch it.
pub fn apply_staged_update(plan_path: &Path) -> Result<(), String> {
    let bytes = fs::read(plan_path).map_err(|e| format!("read {}: {e}", plan_path.display()))?;
    let plan: ApplyPlan =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid apply plan: {e}"))?;
    let result = wait_for_restart(&plan.wait_file, WAIT_FOR_RESTART)
        .and_then(|()| wait_for_old_process(plan.old_pid, Duration::from_secs(30)))
        .and_then(|()| apply_plan_inner(&plan));
    if let Err(e) = &result {
        write_install_error(
            &plan.error_file,
            &format!("z0 Wallet {} update failed: {e}", plan.version),
        );
        relaunch_previous(&plan);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn temp(name: &str) -> PathBuf {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("updater-tests")
            .join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap_or_else(|e| panic!("create {}: {e}", p.display()));
        p
    }

    struct Server {
        port: u16,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Server {
        fn start(routes: HashMap<String, (u16, Vec<(String, String)>, Vec<u8>)>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let stop = Arc::new(AtomicBool::new(false));
            let s = stop.clone();
            let thread = std::thread::spawn(move || {
                while !s.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let mut buf = [0u8; 4096];
                            let n = stream.read(&mut buf).unwrap_or(0);
                            let request = String::from_utf8_lossy(&buf[..n]);
                            let path = request
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/")
                                .to_string();
                            let (status, headers, body) = routes
                                .get(&path)
                                .cloned()
                                .unwrap_or_else(|| (404, Vec::new(), b"not found".to_vec()));
                            let mut response = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
                            for (k, v) in headers {
                                response.push_str(&format!("{k}: {v}\r\n"));
                            }
                            response.push_str("\r\n");
                            let _ = stream.write_all(response.as_bytes());
                            let _ = stream.write_all(&body);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                port,
                stop,
                thread: Some(thread),
            }
        }

        fn url(&self, path: &str) -> String {
            format!("http://127.0.0.1:{}{path}", self.port)
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    #[test]
    fn archive_names_match_release_packaging() {
        assert_eq!(
            asset_name("1.2.3", "windows", "x86_64").unwrap(),
            "z0-wallet-1.2.3-x86_64-pc-windows-gnu.zip"
        );
        assert_eq!(
            asset_name("1.2.3", "linux", "x86_64").unwrap(),
            "z0-wallet-1.2.3-x86_64-unknown-linux-gnu.tar.gz"
        );
        assert_eq!(
            asset_name("1.2.3", "macos", "aarch64").unwrap(),
            "z0-wallet-1.2.3-macos-universal.zip"
        );
        assert!(asset_name("1.2.3", "freebsd", "x86_64").is_err());
    }

    #[test]
    fn release_tag_and_checksum_parsing() {
        assert_eq!(
            tag_from_release_url("https://github.com/z0-Network/z0-Wallet/releases/tag/v1.2.3")
                .as_deref(),
            Some("v1.2.3")
        );
        assert_eq!(
            tag_from_release_url("https://github.com/z0-Network/z0-Wallet/releases/tag/v1.2.3?x=1")
                .as_deref(),
            Some("v1.2.3")
        );
        assert_eq!(
            tag_from_release_url("https://github.com/z0-Network/z0-Wallet/releases/latest"),
            None
        );
        assert_eq!(
            tag_from_release_url("https://github.com/x/y/releases/tag/bad%2Ftag"),
            None
        );
        let hash = "a".repeat(64);
        let manifest = format!("{hash}  target.zip\n{}  *other.zip\n", "b".repeat(64));
        assert_eq!(
            parse_checksum(&manifest, "target.zip").as_deref(),
            Some(hash.as_str())
        );
        assert_eq!(
            parse_checksum(&manifest, "other.zip").as_deref(),
            Some("b".repeat(64).as_str())
        );
        assert_eq!(parse_checksum(&manifest, "missing.zip"), None);
        assert_eq!(parse_checksum("xyz  target.zip\n", "target.zip"), None);
        assert_eq!(
            parse_checksum(
                &format!("{hash}  target.zip\n{}  target.zip\n", "c".repeat(64)),
                "target.zip"
            ),
            None
        );
    }

    #[test]
    fn check_and_download_from_a_release_server() {
        let payload = b"verified wallet archive bytes".to_vec();
        let digest = hex::encode(Sha256::digest(&payload));
        let asset = asset_name("2.0.0", std::env::consts::OS, std::env::consts::ARCH).unwrap();
        let sums = format!("{digest}  {asset}\n{}  other.zip\n", "0".repeat(64));
        let mut routes = HashMap::new();
        routes.insert(
            "/releases/latest".into(),
            (
                302,
                vec![("Location".into(), "/releases/tag/v2.0.0".into())],
                Vec::new(),
            ),
        );
        routes.insert(
            "/releases/tag/v2.0.0".into(),
            (200, vec![], b"release page".to_vec()),
        );
        routes.insert(
            "/releases/download/v2.0.0/SHA256SUMS".into(),
            (200, vec![], sums.into_bytes()),
        );
        routes.insert(
            format!("/releases/download/v2.0.0/{asset}"),
            (200, vec![], payload.clone()),
        );
        let server = Server::start(routes);
        let source = ReleaseSource {
            latest_url: Box::leak(server.url("/releases/latest").into_boxed_str()),
            download_base: Box::leak(server.url("/releases/download").into_boxed_str()),
        };
        assert_eq!(
            check_for_update_at("1.1.1", source.clone())
                .unwrap()
                .unwrap()
                .version,
            "2.0.0"
        );
        assert_eq!(check_for_update_at("2.0.0", source.clone()).unwrap(), None);
        assert_eq!(check_for_update_at("2.1.0", source).unwrap(), None);

        let mut info = check_for_update_at(
            "1.1.1",
            ReleaseSource {
                latest_url: Box::leak(server.url("/releases/latest").into_boxed_str()),
                download_base: Box::leak(server.url("/releases/download").into_boxed_str()),
            },
        )
        .unwrap()
        .unwrap();
        let dir = temp("download");
        let dest = dir.join(&info.asset);
        let mut seen = Vec::new();
        let cancel = AtomicBool::new(false);
        download_file(&info, &dest, &cancel, |done, total| {
            seen.push((done, total))
        })
        .unwrap();
        assert_eq!(fs::read(&dest).unwrap(), payload);
        assert!(seen.iter().any(|(d, _)| *d == payload.len() as u64));

        info.sha256 = "0".repeat(64);
        let bad = dir.join("bad.zip");
        let err = download_file(&info, &bad, &cancel, |_, _| {}).unwrap_err();
        assert_eq!(
            err.message,
            "The downloaded update failed its SHA-256 verification and was removed."
        );
        assert!(!bad.exists());
        assert!(!dir.join(".bad.zip.part").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_tree_replaces_shipped_files_and_rolls_back() {
        let root = temp("tree");
        let source = root.join("new");
        let target = root.join("installed");
        let backup = root.join("backup");
        fs::create_dir_all(source.join("bin")).unwrap();
        fs::create_dir_all(source.join("share")).unwrap();
        fs::create_dir_all(target.join("bin")).unwrap();
        fs::write(source.join("bin").join("app"), b"new app").unwrap();
        fs::write(source.join("share").join("data"), b"new data").unwrap();
        fs::write(target.join("bin").join("app"), b"old app").unwrap();
        fs::write(target.join("user.txt"), b"keep me").unwrap();

        let mut txn = InstallTxn::prepare(&source, &target, &backup).unwrap();
        txn.apply().unwrap();
        assert_eq!(
            fs::read(target.join("bin").join("app")).unwrap(),
            b"new app"
        );
        assert_eq!(
            fs::read(target.join("share").join("data")).unwrap(),
            b"new data"
        );
        assert_eq!(fs::read(target.join("user.txt")).unwrap(), b"keep me");
        txn.rollback();
        assert_eq!(
            fs::read(target.join("bin").join("app")).unwrap(),
            b"old app"
        );
        assert!(!target.join("share").join("data").exists());
        assert_eq!(fs::read(target.join("user.txt")).unwrap(), b"keep me");

        let mut txn = InstallTxn::prepare(&source, &target, &backup).unwrap();
        txn.apply().unwrap();
        txn.commit();
        assert_eq!(
            fs::read(target.join("bin").join("app")).unwrap(),
            b"new app"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restart_signal_and_error_round_trip() {
        let root = temp("signal");
        let ready = root.join("work").join("restart.ready");
        assert!(wait_for_restart(&ready, Duration::from_millis(30)).is_err());
        signal_ready(&ready).unwrap();
        wait_for_restart(&ready, Duration::from_millis(30)).unwrap();
        let updates = root.join("updates");
        fs::create_dir_all(&updates).unwrap();
        fs::write(updates.join("last-error.txt"), "failed to copy").unwrap();
        assert_eq!(take_last_error(&root).as_deref(), Some("failed to copy"));
        assert!(take_last_error(&root).is_none());
        cleanup_cache(&root);
        assert!(!updates.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn waits_for_the_previous_wallet_process_to_exit() {
        assert!(process_alive(std::process::id()));
        #[cfg(windows)]
        let mut child = Command::new("cmd.exe")
            .args(["/C", "exit", "0"])
            .spawn()
            .unwrap();
        #[cfg(not(windows))]
        let mut child = Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
        let pid = child.id();
        let _ = child.wait();
        assert!(wait_for_old_process(pid, Duration::from_secs(10)).is_ok());
    }

    #[cfg(windows)]
    fn make_test_archive(source: &Path, archive: &Path) {
        let status = Command::new("powershell.exe")
            .env("Z0_TEST_ARCHIVE_SOURCE", source)
            .env("Z0_TEST_ARCHIVE_DEST", archive)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'; Compress-Archive -LiteralPath $env:Z0_TEST_ARCHIVE_SOURCE -DestinationPath $env:Z0_TEST_ARCHIVE_DEST -Force",
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[cfg(target_os = "linux")]
    fn make_test_archive(source: &Path, archive: &Path) {
        let status = Command::new("tar")
            .arg("-czf")
            .arg(archive)
            .arg("-C")
            .arg(source.parent().unwrap())
            .arg(source.file_name().unwrap())
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[cfg(target_os = "macos")]
    fn make_test_archive(source: &Path, archive: &Path) {
        let status = Command::new("ditto")
            .arg("-c")
            .arg("-k")
            .arg("--keepParent")
            .arg(source)
            .arg(archive)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn stages_a_verified_release_archive() {
        let root = temp("stage");
        let top = root.join("payload-top");
        #[cfg(windows)]
        {
            fs::create_dir_all(&top).unwrap();
            fs::write(top.join("z0 Wallet.exe"), b"new wallet executable").unwrap();
        }
        #[cfg(target_os = "linux")]
        {
            fs::create_dir_all(top.join("bin")).unwrap();
            fs::write(
                top.join("bin").join("z0-wallet-gui"),
                b"new wallet executable",
            )
            .unwrap();
        }
        #[cfg(target_os = "macos")]
        {
            let macos = top.join("z0 Wallet.app").join("Contents").join("MacOS");
            fs::create_dir_all(&macos).unwrap();
            fs::write(macos.join("z0-wallet-gui"), b"new wallet executable").unwrap();
        }
        let archive = root.join("release-archive.zip");
        make_test_archive(&top, &archive);
        let payload = fs::read(&archive).unwrap();
        let digest = hex::encode(Sha256::digest(&payload));
        let asset = asset_name("2.0.0", std::env::consts::OS, std::env::consts::ARCH).unwrap();
        let sums = format!("{digest}  {asset}\n");
        let mut routes = HashMap::new();
        routes.insert(
            "/releases/latest".into(),
            (
                302,
                vec![("Location".into(), "/releases/tag/v2.0.0".into())],
                Vec::new(),
            ),
        );
        routes.insert(
            "/releases/tag/v2.0.0".into(),
            (200, vec![], b"release".to_vec()),
        );
        routes.insert(
            "/releases/download/v2.0.0/SHA256SUMS".into(),
            (200, vec![], sums.into_bytes()),
        );
        routes.insert(
            format!("/releases/download/v2.0.0/{asset}"),
            (200, vec![], payload),
        );
        let server = Server::start(routes);
        let latest = server.url("/releases/latest");
        let download = server.url("/releases/download");
        let info = check_for_update_at(
            "1.0.0",
            ReleaseSource {
                latest_url: &latest,
                download_base: &download,
            },
        )
        .unwrap()
        .unwrap();
        let updates_root = root.join("updates");
        let staged = download_and_stage(&info, &updates_root, |_, _| {}).unwrap();
        assert_eq!(staged.version, "2.0.0");
        assert!(staged.source_root.is_dir());
        assert!(staged.helper_exe.is_file());
        assert!(
            !staged.work_dir.join(&info.asset).exists(),
            "archive is removed after unpacking"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
