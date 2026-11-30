//! Homebrew-owned dry-run preview. There is deliberately no cleanup executor.
use serde::Serialize;
use std::{
    ffi::OsStr,
    fs,
    io::{ErrorKind, Read},
    os::{
        fd::AsRawFd,
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const MAX_OUTPUT: usize = 256 * 1024;
const MAX_ENTRIES: usize = 200;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrewEntry {
    pub path: String,
    pub label: String,
    pub bytes: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrewPreview {
    pub available: bool,
    pub status: String,
    pub version: Option<String>,
    pub entries: Vec<BrewEntry>,
    pub estimated_bytes: Option<String>,
    pub warnings: Vec<String>,
    pub checked_at: String,
    pub raw_summary: Option<String>,
}
impl BrewPreview {
    fn new() -> Self {
        Self{available:false,status:"missing".into(),version:None,entries:vec![],estimated_bytes:None,warnings:vec!["仅调用 Homebrew 自己的 cleanup --dry-run，不删除清理目标；Homebrew 自身仍可能维护缓存或锁文件。".into()],checked_at:chrono::Utc::now().to_rfc3339(),raw_summary:None}
    }
}

/// Discover only the two standard entry points. No caller-supplied path or arguments.
pub fn preview(cancel: &AtomicBool) -> BrewPreview {
    let mut result = BrewPreview::new();
    if cancel.load(Ordering::SeqCst) {
        result.status = "cancelled".into();
        return result;
    }
    if unsafe { libc::geteuid() } == 0 {
        result.status = "failed".into();
        result
            .warnings
            .push("不会以 root 身份运行 Homebrew。".into());
        return result;
    }
    let mut selected = None;
    for candidate in [
        Path::new("/opt/homebrew/bin/brew"),
        Path::new("/usr/local/bin/brew"),
    ] {
        match fs::symlink_metadata(candidate) {
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(_) => {
                result.status = "failed".into();
                result.warnings.push("无法读取固定 Homebrew 入口。".into());
                continue;
            }
            Ok(_) => {
                result.available = true;
            }
        }
        match validate_brew(candidate).and_then(|path| {
            runtime_ready(&path)?;
            Ok(path)
        }) {
            Ok(path) => {
                selected = Some(path);
                break;
            }
            Err(error) => {
                result.status = "failed".into();
                result.warnings.push(error);
            }
        }
    }
    let Some(tool) = selected else {
        return result;
    };
    let user_home = match std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        Some(path) => path,
        None => {
            result.status = "failed".into();
            result
                .warnings
                .push("无法定位当前用户主目录，未执行 Homebrew。".into());
            return result;
        }
    };
    preview_tool(&tool, &user_home, cancel, Duration::from_secs(25), result)
}

fn validate_brew(candidate: &Path) -> Result<PathBuf, String> {
    let path =
        fs::canonicalize(candidate).map_err(|_| "Homebrew 入口无法解析，未执行。".to_string())?;
    if ![
        Path::new("/opt/homebrew/bin/brew"),
        Path::new("/usr/local/Homebrew/bin/brew"),
    ]
    .contains(&path.as_path())
    {
        return Err("Homebrew 入口未指向允许的标准安装位置，未执行。".into());
    }
    validate_executable(&path)?;
    Ok(path)
}

fn validate_executable(path: &Path) -> Result<(), String> {
    let mut current = PathBuf::new();
    let user = unsafe { libc::geteuid() };
    let administrator = admin_group_member();
    for component in path.components() {
        current.push(component);
        let metadata = fs::symlink_metadata(&current)
            .map_err(|_| "无法核验 Homebrew 工具路径。".to_string())?;
        if metadata.file_type().is_symlink()
            || !trusted_permissions(
                metadata.mode(),
                metadata.is_dir(),
                metadata.uid(),
                metadata.gid(),
                user,
                administrator,
            )
        {
            return Err(
                "Homebrew 工具或祖先目录包含链接、非可信所有者或其他账户写权限，未执行。".into(),
            );
        }
        if current == path
            && (!metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o111 == 0)
        {
            return Err("Homebrew 工具不是独立的可执行普通文件，未执行。".into());
        }
        if current != path && !metadata.is_dir() {
            return Err("Homebrew 工具的祖先不是目录，未执行。".into());
        }
    }
    Ok(())
}

fn trusted_permissions(
    mode: u32,
    directory: bool,
    owner: u32,
    group: u32,
    user: u32,
    admin_member: bool,
) -> bool {
    if !(owner == 0 || owner == user) || mode & 0o002 != 0 {
        return false;
    }
    // Standard macOS Homebrew directories are often user:admin 0775. Other
    // local administrators already share the machine's privileged trust domain.
    mode & 0o020 == 0 || (directory && owner == user && group == 80 && admin_member)
}
fn admin_group_member() -> bool {
    if unsafe { libc::getegid() } == 80 {
        return true;
    }
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if !(0..=256).contains(&count) {
        return false;
    }
    let mut groups = vec![0 as libc::gid_t; count as usize];
    let actual = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
    actual >= 0 && groups[..actual as usize].contains(&80)
}

fn runtime_ready(tool: &Path) -> Result<(), String> {
    // Homebrew's utils/ruby.sh may install Portable Ruby/Bundler even for a
    // dry-run. Require an already-initialized matching runtime instead.
    let repository = tool
        .parent()
        .and_then(Path::parent)
        .ok_or("Homebrew 安装目录无效。")?;
    let vendor = repository.join("Library/Homebrew/vendor");
    let version_file = vendor.join("portable-ruby-version");
    let metadata = fs::symlink_metadata(&version_file)
        .map_err(|_| "Homebrew Portable Ruby 尚未就绪；为避免自举下载，未执行预览。".to_string())?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 128 {
        return Err("Homebrew 运行时版本文件无效，未执行预览。".into());
    }
    let version = fs::read_to_string(&version_file)
        .map_err(|_| "无法读取 Homebrew 运行时版本。".to_string())?;
    let version = version.trim();
    if version.is_empty()
        || !version
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
    {
        return Err("Homebrew 运行时版本格式无法核验，未执行。".into());
    }
    let expected = vendor.join("portable-ruby").join(version).join("bin/ruby");
    let current =
        fs::canonicalize(vendor.join("portable-ruby/current/bin/ruby")).map_err(|_| {
            "Homebrew Portable Ruby 尚未初始化；请先自行完成 Homebrew 初始化。".to_string()
        })?;
    if current != expected {
        return Err("Homebrew Portable Ruby 版本需要更新；为避免预览触发安装，未执行。".into());
    }
    validate_executable(&current)?;
    validate_executable(&current.with_file_name("bundle"))?;
    Ok(())
}

fn brew_command(tool: &Path, user_home: &Path) -> Command {
    let mut command = Command::new(tool);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", user_home)
        .env("LANG", "en_US.UTF-8")
        .env("LC_ALL", "en_US.UTF-8");
    for flag in [
        "HOMEBREW_NO_AUTO_UPDATE",
        "HOMEBREW_NO_AUTOREMOVE",
        "HOMEBREW_NO_INSTALL_CLEANUP",
        "HOMEBREW_NO_ANALYTICS",
        "HOMEBREW_NO_ENV_HINTS",
        "HOMEBREW_NO_COLOR",
        "HOMEBREW_NO_EMOJI",
        "HOMEBREW_NO_GITHUB_API",
        "HOMEBREW_NO_BOOTSNAP",
    ] {
        command.env(flag, "1");
    }
    command.current_dir(user_home);
    command
}

fn preview_tool(
    tool: &Path,
    user_home: &Path,
    cancel: &AtomicBool,
    timeout: Duration,
    mut result: BrewPreview,
) -> BrewPreview {
    result.available = true;
    let mut version = brew_command(tool, user_home);
    version.arg("--version");
    match run_bounded(
        &mut version,
        cancel,
        timeout.min(Duration::from_secs(4)),
        16 * 1024,
    ) {
        Ok(output) if output.success => {
            let text = sanitize_output(&String::from_utf8_lossy(&output.stdout));
            result.version = text
                .lines()
                .find_map(|line| {
                    line.strip_prefix("Homebrew ")
                        .filter(|value| !value.is_empty() && value.len() <= 128)
                })
                .map(str::to_owned);
            if result.version.is_none() {
                result.status = "failed".into();
                result
                    .warnings
                    .push("固定工具未返回可核验的 Homebrew 版本，未执行预览。".into());
                return result;
            }
        }
        Ok(output) => {
            apply_failure(&mut result, &output);
            return result;
        }
        Err(error) => {
            result.status = "failed".into();
            result.warnings.push(error);
            return result;
        }
    }
    if cancel.load(Ordering::SeqCst) {
        result.status = "cancelled".into();
        return result;
    }
    let mut command = brew_command(tool, user_home);
    command.args(["cleanup", "--dry-run"]);
    match run_bounded(&mut command, cancel, timeout, MAX_OUTPUT) {
        Ok(output) => {
            let stdout = sanitize_output(&String::from_utf8_lossy(&output.stdout));
            let stderr = sanitize_output(&String::from_utf8_lossy(&output.stderr));
            let (entries, estimated, limited) = parse_preview(&stdout);
            result.entries = entries;
            result.estimated_bytes = estimated;
            let combined = format!("{stdout}\n{stderr}")
                .trim()
                .chars()
                .take(16 * 1024)
                .collect::<String>();
            if !combined.is_empty() {
                result.raw_summary = Some(combined);
            }
            if output.success {
                result.status = if limited { "partial" } else { "ok" }.into();
            } else {
                apply_failure(&mut result, &output);
            }
            if limited {
                result
                    .warnings
                    .push("预览超过展示上限或包含无法识别的条目，列表不是完整处理范围。".into());
            }
            if !stderr.trim().is_empty() {
                result
                    .warnings
                    .push("Homebrew 返回额外说明，请查看原始摘要。".into());
            }
            if result.estimated_bytes.is_none() {
                result.warnings.push(
                    "未取得可核验的整数字节估算；Homebrew 文本容量仅作参考，不代表实际释放量。"
                        .into(),
                );
            }
        }
        Err(error) => {
            result.status = "failed".into();
            result.warnings.push(error);
        }
    }
    result
}

fn apply_failure(result: &mut BrewPreview, output: &ToolOutput) {
    result.status = match output.interrupted {
        Some("cancelled") => "cancelled",
        Some("outputLimit") => "partial",
        _ => "failed",
    }
    .into();
    result.warnings.push(
        match output.interrupted {
            Some("cancelled") => "已取消 Homebrew 预览，已终止本次工具进程组。",
            Some("timeout") => "Homebrew 预览超时，已终止本次工具进程组。",
            Some("outputLimit") => "Homebrew 输出超过上限，已停止读取并终止本次工具。",
            _ => "Homebrew 工具返回失败；没有执行实际 cleanup。",
        }
        .into(),
    );
    let summary = sanitize_output(&String::from_utf8_lossy(&output.stderr));
    if !summary.is_empty() {
        result.raw_summary = Some(summary.chars().take(16 * 1024).collect());
    }
}

fn parse_preview(text: &str) -> (Vec<BrewEntry>, Option<String>, bool) {
    let mut entries = Vec::new();
    let mut estimated = None;
    let mut limited = false;
    for line in text.lines() {
        let line = line.trim();
        let removal = [
            "Would remove: ",
            "Would remove (empty directory): ",
            "Would remove (broken link): ",
        ]
        .iter()
        .find_map(|prefix| line.strip_prefix(prefix));
        if let Some(removal) = removal {
            if entries.len() >= MAX_ENTRIES {
                limited = true;
                continue;
            }
            let (path, description) = removal
                .rsplit_once(" (")
                .filter(|(_, description)| description.ends_with(')'))
                .map(|(path, description)| (path, Some(description.trim_end_matches(')'))))
                .unwrap_or((removal, None));
            if !Path::new(path).is_absolute() || path.len() > 4096 {
                limited = true;
                continue;
            }
            let bytes = description
                .and_then(|detail| detail.rsplit(", ").next())
                .and_then(exact_bytes);
            let label = Path::new(path)
                .file_name()
                .unwrap_or(OsStr::new(path))
                .to_string_lossy()
                .to_string();
            entries.push(BrewEntry {
                path: path.into(),
                label,
                bytes,
            });
        } else if line.contains("would free approximately ") {
            estimated = line
                .split_once("would free approximately ")
                .and_then(|(_, rest)| rest.strip_suffix(" of disk space."))
                .and_then(exact_bytes);
        } else if line.starts_with("Would remove") {
            limited = true;
        }
    }
    (entries, estimated, limited)
}
fn exact_bytes(text: &str) -> Option<String> {
    let digits = text
        .trim()
        .strip_suffix("bytes")
        .or_else(|| text.trim().strip_suffix('B'))?
        .trim();
    if !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit()) {
        digits.parse::<u64>().ok().map(|bytes| bytes.to_string())
    } else {
        None
    }
}

pub(crate) fn sanitize_output(input: &str) -> String {
    let mut plain = String::new();
    let mut chars = input.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '\u{1b}' {
            if chars.next() == Some('[') {
                while let Some(next) = chars.next() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            continue;
        }
        if !character.is_control() || matches!(character, '\n' | '\t') {
            plain.push(character);
        }
    }
    plain
        .lines()
        .map(|line| {
            let lower = line.to_ascii_lowercase();
            if [
                "authorization:",
                "bearer ",
                "api_key=",
                "token=",
                "password=",
            ]
            .iter()
            .any(|key| lower.contains(key))
            {
                return "[含凭据的工具输出已隐藏]".into();
            }
            line.split_whitespace()
                .map(|part| {
                    if part.to_ascii_lowercase().contains("https://")
                        || part.to_ascii_lowercase().contains("http://")
                    {
                        "[URL已隐藏]"
                    } else {
                        part
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<String>>()
        .join("\n")
}

pub(crate) struct ToolOutput {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub interrupted: Option<&'static str>,
}
/// Fixed-call-site helper, not an IPC command. Pipes are nonblocking and bounded;
/// cancellation, timeout and output limits kill/reap the dedicated process group.
pub(crate) fn run_bounded(
    command: &mut Command,
    cancel: &AtomicBool,
    timeout: Duration,
    limit: usize,
) -> Result<ToolOutput, String> {
    if cancel.load(Ordering::SeqCst) {
        return Ok(ToolOutput {
            success: false,
            stdout: vec![],
            stderr: vec![],
            interrupted: Some("cancelled"),
        });
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = command
        .spawn()
        .map_err(|_| "无法启动受限的只读系统检查。".to_string())?;
    let mut stdout = child.stdout.take().ok_or("系统检查未提供输出通道。")?;
    let mut stderr = child.stderr.take().ok_or("系统检查未提供错误通道。")?;
    for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            kill_group(&mut child);
            return Err("无法限制系统检查的输出通道。".into());
        }
    }
    let started = Instant::now();
    let mut output = ToolOutput {
        success: false,
        stdout: vec![],
        stderr: vec![],
        interrupted: None,
    };
    let mut out_done = false;
    let mut err_done = false;
    let mut exit = None;
    loop {
        if cancel.load(Ordering::SeqCst) {
            output.interrupted = Some("cancelled");
            break;
        }
        if started.elapsed() >= timeout {
            output.interrupted = Some("timeout");
            break;
        }
        for (reader, bytes, done) in [
            (
                &mut stdout as &mut dyn Read,
                &mut output.stdout,
                &mut out_done,
            ),
            (
                &mut stderr as &mut dyn Read,
                &mut output.stderr,
                &mut err_done,
            ),
        ] {
            if *done {
                continue;
            }
            let mut buffer = [0u8; 4096];
            for _ in 0..16 {
                match reader.read(&mut buffer) {
                    Ok(0) => {
                        *done = true;
                        break;
                    }
                    Ok(count) => {
                        bytes.extend_from_slice(&buffer[..count]);
                        if bytes.len() > limit {
                            output.interrupted = Some("outputLimit");
                            break;
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        output.interrupted = Some("ioError");
                        break;
                    }
                }
            }
        }
        if output.stdout.len() + output.stderr.len() > limit {
            output.interrupted = Some("outputLimit");
        }
        if output.interrupted.is_some() {
            break;
        }
        // Do not reap a leader while descendants still hold its pipes: retaining
        // the PID prevents a later killpg from targeting a reused process group.
        if out_done && err_done {
            match child.try_wait() {
                Ok(status) => {
                    if status.is_some() {
                        exit = status;
                    }
                }
                Err(_) => {
                    output.interrupted = Some("ioError");
                    break;
                }
            }
        }
        if exit.is_some() && out_done && err_done {
            output.success = exit.unwrap().success();
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    if output.interrupted.is_some() {
        kill_group(&mut child);
    } else {
        let _ = child.wait();
    }
    output.stdout.truncate(limit);
    let rest = limit.saturating_sub(output.stdout.len());
    output.stderr.truncate(rest);
    Ok(output)
}
fn kill_group(child: &mut std::process::Child) {
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn fake(script: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("brew");
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        (dir, path)
    }
    #[test]
    fn parses_only_preview_paths_and_exact_bytes() {
        let(entries,total,limited)=parse_preview("Would remove: /opt/homebrew/Cellar/foo/old (2 files, 120 bytes)\nWould remove (broken link): /opt/homebrew/bin/old\n==> This operation would free approximately 120 bytes of disk space.");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].bytes.as_deref(), Some("120"));
        assert_eq!(total.as_deref(), Some("120"));
        assert!(!limited);
        assert!(exact_bytes("1.2MB").is_none());
    }
    #[test]
    fn fixed_dry_run_arguments_and_environment_do_not_execute_cleanup() {
        let(dir,tool)=fake("if [ \"$1\" = --version ]; then printf 'Homebrew 4.6.0\\n'; exit; fi\n[ \"$#\" = 2 ] && [ \"$1\" = cleanup ] && [ \"$2\" = --dry-run ] || exit 4\n[ \"$HOMEBREW_NO_AUTO_UPDATE\" = 1 ] && [ \"$HOMEBREW_NO_AUTOREMOVE\" = 1 ] || exit 5\nprintf 'Would remove: /opt/homebrew/cache/example (128 bytes)\\n'");
        let result = preview_tool(
            &tool,
            dir.path(),
            &AtomicBool::new(false),
            Duration::from_secs(1),
            BrewPreview::new(),
        );
        assert_eq!(result.status, "ok");
        assert_eq!(result.entries.len(), 1);
    }
    #[test]
    fn timeout_cancellation_and_output_are_bounded() {
        let (dir, tool) = fake("while :; do :; done");
        let mut command = Command::new(&tool);
        let start = Instant::now();
        let output = run_bounded(
            &mut command,
            &AtomicBool::new(false),
            Duration::from_millis(80),
            1024,
        )
        .unwrap();
        assert_eq!(output.interrupted, Some("timeout"));
        assert!(start.elapsed() < Duration::from_secs(2));
        let mut command = Command::new(&tool);
        assert_eq!(
            run_bounded(
                &mut command,
                &AtomicBool::new(true),
                Duration::from_secs(1),
                1024
            )
            .unwrap()
            .interrupted,
            Some("cancelled")
        );
        drop(dir);
        let(_dir,tool)=fake("while :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; done");
        let mut command = Command::new(&tool);
        let output = run_bounded(
            &mut command,
            &AtomicBool::new(false),
            Duration::from_secs(1),
            1024,
        )
        .unwrap();
        assert_eq!(output.interrupted, Some("outputLimit"));
        assert!(output.stdout.len() + output.stderr.len() <= 1024);
    }
    #[test]
    fn output_redacts_urls_credentials_and_caps_entries() {
        let safe=sanitize_output("\u{1b}[31mWarning\u{1b}[0m https://host/?secret=abc\nAuthorization: Bearer private\u{0}");
        assert!(!safe.contains("abc"));
        assert!(!safe.contains("private"));
        assert!(!safe.contains('\u{1b}'));
        let text = (0..205)
            .map(|n| format!("Would remove: /opt/homebrew/{n}\n"))
            .collect::<String>();
        let (entries, _, limited) = parse_preview(&text);
        assert_eq!(entries.len(), 200);
        assert!(limited);
    }
    #[test]
    fn rejects_unapproved_tool_and_missing_runtime() {
        let (_dir, tool) = fake("exit 0");
        assert!(validate_brew(&tool).is_err());
        assert!(runtime_ready(&tool).is_err());
    }
    #[test]
    fn accepts_standard_user_admin_directories_but_not_writable_files() {
        assert!(trusted_permissions(0o40775, true, 501, 80, 501, true));
        assert!(!trusted_permissions(0o40777, true, 501, 80, 501, true));
        assert!(!trusted_permissions(0o100775, false, 501, 80, 501, true));
        assert!(!trusted_permissions(0o40775, true, 502, 80, 501, true));
        assert!(!trusted_permissions(0o40775, true, 501, 20, 501, true));
        assert!(!trusted_permissions(0o40775, true, 501, 80, 501, false));
    }
    #[test]
    fn cancellation_after_spawn_stops_tool_without_waiting_for_deadline() {
        let (_dir, tool) = fake("while :; do :; done");
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let signal = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            stop.store(true, Ordering::SeqCst);
        });
        let mut command = Command::new(tool);
        let started = Instant::now();
        let result = run_bounded(&mut command, &cancel, Duration::from_secs(3), 1024).unwrap();
        signal.join().unwrap();
        assert_eq!(result.interrupted, Some("cancelled"));
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
