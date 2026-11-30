//! Bounded, read-only application metadata. Matching a bundle ID or Team ID is
//! an attribution clue, never proof of exclusive ownership or deletion authority.
use serde::Serialize;
use std::{
    collections::{BTreeSet, HashMap},
    ffi::{CString, OsStr},
    fs,
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

const MAX_APPS: usize = 512;
const MAX_CHILDREN: usize = 4096;
const MAX_FOLDERS: usize = 64;
const MAX_PLIST: u64 = 1024 * 1024;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnershipEvidence {
    pub status: String,
    pub bundle_id: Option<String>,
    pub version: Option<String>,
    pub team_id: Option<String>,
    pub app_paths: Vec<String>,
    pub shared_groups: Vec<String>,
    pub message: String,
}
#[derive(Clone, Debug)]
struct Application {
    path: PathBuf,
    bundle_id: String,
    version: Option<String>,
    dev: u64,
    ino: u64,
}
#[derive(Clone, Debug, Default)]
struct Signature {
    team_id: Option<String>,
    groups: Vec<String>,
    warning: Option<String>,
}
pub struct OwnershipInventory<'a> {
    applications: Vec<Application>,
    warnings: Vec<String>,
    incomplete: bool,
    cancel: &'a AtomicBool,
    signatures: Mutex<HashMap<PathBuf, Signature>>,
}

/// Inspect only standard installation directories and one nesting level.
pub fn collect<'a>(home: &Path, cancel: &'a AtomicBool) -> Result<OwnershipInventory<'a>, String> {
    let roots = [
        PathBuf::from("/Applications"),
        PathBuf::from("/System/Applications"),
        home.join("Applications"),
    ];
    collect_roots(&roots, cancel)
}

fn collect_roots<'a>(
    roots: &[PathBuf],
    cancel: &'a AtomicBool,
) -> Result<OwnershipInventory<'a>, String> {
    let mut result = OwnershipInventory {
        applications: vec![],
        warnings: vec![],
        incomplete: false,
        cancel,
        signatures: Mutex::new(HashMap::new()),
    };
    let started = Instant::now();
    let mut attempted = 0usize;
    for root in roots {
        if cancel.load(Ordering::SeqCst) {
            result.incomplete = true;
            result.warnings.push("应用归属检查已取消。".into());
            break;
        }
        let directory = match open_directory(root) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                result.incomplete = true;
                result
                    .warnings
                    .push(format!("未能安全读取安装目录：{}", root.display()));
                continue;
            }
        };
        let mut stack = vec![(root.clone(), directory, 0usize)];
        while let Some((path, fd, depth)) = stack.pop() {
            if cancel.load(Ordering::SeqCst)
                || started.elapsed() > Duration::from_secs(8)
                || result.applications.len() >= MAX_APPS
            {
                result.incomplete = true;
                result
                    .warnings
                    .push("应用归属检查达到取消、时间或数量上限，未宣称完整。".into());
                break;
            }
            let children = match directory_names(&fd) {
                Ok(children) => children,
                Err(_) => {
                    result.incomplete = true;
                    result
                        .warnings
                        .push(format!("安装目录枚举不完整：{}", path.display()));
                    continue;
                }
            };
            for name in children {
                if cancel.load(Ordering::SeqCst)
                    || started.elapsed() > Duration::from_secs(8)
                    || attempted >= MAX_APPS
                {
                    result.incomplete = true;
                    result
                        .warnings
                        .push("应用元数据枚举因取消、时间或数量上限而不完整。".into());
                    break;
                }
                let child = path.join(&name);
                let app = name.to_string_lossy().ends_with(".app");
                if app {
                    attempted += 1;
                    if result.applications.len() >= MAX_APPS {
                        result.incomplete = true;
                        break;
                    }
                    match read_application(&fd, &name, &child) {
                        Ok(application) => result.applications.push(application),
                        Err(_) => {
                            result.incomplete = true;
                            result
                                .warnings
                                .push(format!("应用元数据未能核验：{}", child.display()));
                        }
                    }
                } else if depth == 0 {
                    if stack.len() >= MAX_FOLDERS {
                        result.incomplete = true;
                        continue;
                    }
                    if let Ok(directory) = open_directory_at(&fd, &name) {
                        stack.push((child, directory, 1));
                    }
                }
            }
        }
    }
    result
        .applications
        .sort_by(|left, right| left.path.cmp(&right.path));
    result
        .applications
        .dedup_by(|left, right| left.dev == right.dev && left.ino == right.ino);
    result.warnings.truncate(32);
    Ok(result)
}

impl OwnershipInventory<'_> {
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
    pub fn inspect(&self, expected_bundle_ids: &[&str]) -> OwnershipEvidence {
        let mut evidence = OwnershipEvidence {
            status: "unknown".into(),
            bundle_id: None,
            version: None,
            team_id: None,
            app_paths: vec![],
            shared_groups: vec![],
            message: String::new(),
        };
        if expected_bundle_ids.is_empty()
            || expected_bundle_ids.iter().any(|id| !valid_bundle_id(id))
        {
            evidence.message = "规则没有可核验的预期 bundle ID，未推断应用归属。".into();
            return evidence;
        }
        if self.cancel.load(Ordering::SeqCst) {
            evidence.message = "本次应用归属检查已取消。".into();
            return evidence;
        }
        let matches = self
            .applications
            .iter()
            .filter(|app| expected_bundle_ids.contains(&app.bundle_id.as_str()))
            .collect::<Vec<_>>();
        if matches.is_empty() {
            evidence.status = if self.incomplete {
                "unknown"
            } else {
                "notFound"
            }
            .into();
            evidence.message = if self.incomplete {
                "安装目录检查不完整，未能确认应用归属。"
            } else {
                "未在已检查的标准安装目录中找到预期 bundle ID；不等于软件已卸载。"
            }
            .into();
            return evidence;
        }
        let mut ids = BTreeSet::new();
        let mut versions = BTreeSet::new();
        let mut teams = BTreeSet::new();
        let mut groups = BTreeSet::new();
        let mut warnings = Vec::new();
        let mut known_versions = 0usize;
        let mut known_teams = 0usize;
        let signature_started = Instant::now();
        let mut signature_attempts = 0usize;
        for app in &matches {
            ids.insert(app.bundle_id.clone());
            if let Some(version) = &app.version {
                versions.insert(version.clone());
                known_versions += 1;
            }
            if evidence.app_paths.len() < 32 {
                evidence.app_paths.push(app.path.display().to_string());
            }
            let signature = {
                let mut cache = match self.signatures.lock() {
                    Ok(cache) => cache,
                    Err(_) => {
                        evidence.message = "签名线索缓存不可用，未确认归属。".into();
                        return evidence;
                    }
                };
                cache
                    .entry(app.path.clone())
                    .or_insert_with(|| {
                        if signature_attempts >= 8
                            || signature_started.elapsed() > Duration::from_secs(4)
                        {
                            Signature {
                                warning: Some("签名线索检查达到上限".into()),
                                ..Signature::default()
                            }
                        } else {
                            signature_attempts += 1;
                            read_signature(app, self.cancel)
                        }
                    })
                    .clone()
            };
            if let Some(team) = signature.team_id {
                teams.insert(team);
                known_teams += 1;
            }
            groups.extend(signature.groups);
            if let Some(warning) = signature.warning {
                warnings.push(warning);
            }
        }
        evidence.status = if matches.len() > 1 {
            "multiple"
        } else if self.incomplete {
            "unknown"
        } else {
            "matched"
        }
        .into();
        evidence.bundle_id = single(ids);
        evidence.version = if known_versions == matches.len() {
            single(versions)
        } else {
            None
        };
        evidence.team_id = if known_teams == matches.len() {
            single(teams)
        } else {
            None
        };
        evidence.shared_groups = groups.into_iter().collect();
        evidence.message = if matches.len() > 1 {
            "发现多个匹配安装副本；不能仅按缓存目录名称判断唯一所属版本。"
        } else {
            "Info.plist 的 bundle ID 与规则预期匹配，仅作为应用归属线索。"
        }
        .into();
        if self.incomplete {
            evidence.message.push_str(" 标准目录枚举不完整。");
        }
        if matches.len() > evidence.app_paths.len() {
            evidence.message.push_str(" 安装副本路径仅展示前若干项。");
        }
        if !evidence.shared_groups.is_empty() {
            evidence
                .message
                .push_str(" 发现共享 App Group 声明；同组可能被多个应用使用。");
        }
        if !warnings.is_empty() {
            evidence
                .message
                .push_str(" 签名或 entitlement 未完整核验。");
        }
        evidence
            .message
            .push_str(" Team ID、签名或 App Group 相同不代表文件独占归属，也不增加清理权限。");
        if self.cancel.load(Ordering::SeqCst) {
            evidence.status = "unknown".into();
            evidence.message = "应用签名线索检查已取消；已取得的元数据不构成处理许可。".into();
        }
        evidence
    }
}
fn single(values: BTreeSet<String>) -> Option<String> {
    if values.len() == 1 {
        values.into_iter().next()
    } else {
        None
    }
}
fn valid_bundle_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value.contains('.')
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

fn read_application(parent: &fs::File, name: &OsStr, path: &Path) -> Result<Application, String> {
    let app = open_directory_at(parent, name).map_err(|_| "无法安全打开应用目录".to_string())?;
    let metadata = app
        .metadata()
        .map_err(|_| "无法读取应用目录身份".to_string())?;
    let contents = open_directory_at(&app, OsStr::new("Contents"))
        .map_err(|_| "应用没有安全的 Contents 目录".to_string())?;
    let name = CString::new("Info.plist").unwrap();
    let descriptor = unsafe {
        libc::openat(
            contents.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err("无法安全读取应用 Info.plist".into());
    }
    let file = unsafe { fs::File::from_raw_fd(descriptor) };
    let info = file
        .metadata()
        .map_err(|_| "无法核验 Info.plist".to_string())?;
    if !info.is_file() || info.len() > MAX_PLIST {
        return Err("Info.plist 类型或大小无效".into());
    }
    let mut bytes = vec![];
    file.take(MAX_PLIST + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "无法读取 Info.plist".to_string())?;
    if bytes.len() as u64 > MAX_PLIST {
        return Err("Info.plist 超过上限".into());
    }
    let plist = plist::parse(&bytes)?;
    let bundle_id = plist
        .string("CFBundleIdentifier")
        .filter(|id| valid_bundle_id(id))
        .ok_or("Info.plist 缺少有效 bundle ID")?;
    let version = plist
        .string("CFBundleShortVersionString")
        .or_else(|| plist.string("CFBundleVersion"))
        .filter(|value| {
            !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
        });
    Ok(Application {
        path: path.into(),
        bundle_id,
        version,
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

fn read_signature(app: &Application, cancel: &AtomicBool) -> Signature {
    let metadata = match fs::symlink_metadata(&app.path) {
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.dev() == app.dev
                && metadata.ino() == app.ino =>
        {
            metadata
        }
        _ => {
            return Signature {
                warning: Some("应用目录已变化".into()),
                ..Signature::default()
            }
        }
    };
    let _ = metadata;
    let mut command = Command::new("/usr/bin/codesign");
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C")
        .args(["-d", "--verbose=4", "--entitlements", ":-", "--"])
        .arg(&app.path);
    let output =
        match crate::brew::run_bounded(&mut command, cancel, Duration::from_secs(2), 128 * 1024) {
            Ok(output) if output.success => output,
            _ => {
                return Signature {
                    warning: Some("无法读取签名声明".into()),
                    ..Signature::default()
                }
            }
        };
    let stderr = String::from_utf8_lossy(&output.stderr);
    let team_id = stderr
        .lines()
        .find_map(|line| line.trim().strip_prefix("TeamIdentifier="))
        .filter(|team| {
            !team.is_empty() && team.len() <= 32 && team.bytes().all(|c| c.is_ascii_alphanumeric())
        })
        .map(str::to_owned);
    let (groups, warning) = if output.stdout.is_empty() {
        (vec![], None)
    } else {
        match plist::parse(&output.stdout) {
            Ok(plist) => (plist.strings("com.apple.security.application-groups"), None),
            Err(_) => (vec![], Some("无法解析 entitlement 声明".into())),
        }
    };
    Signature {
        team_id,
        groups,
        warning,
    }
}

fn open_directory(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}
fn open_directory_at(parent: &fs::File, name: &OsStr) -> std::io::Result<fs::File> {
    let name = CString::new(name.as_encoded_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid directory name")
    })?;
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { fs::File::from_raw_fd(descriptor) })
    }
}
fn directory_names(directory: &fs::File) -> Result<Vec<std::ffi::OsString>, String> {
    use std::os::unix::ffi::OsStringExt;
    let duplicated = unsafe { libc::dup(directory.as_raw_fd()) };
    if duplicated < 0 {
        return Err("无法枚举安装目录".into());
    }
    let stream = unsafe { libc::fdopendir(duplicated) };
    if stream.is_null() {
        unsafe {
            libc::close(duplicated);
        }
        return Err("无法枚举安装目录".into());
    }
    let mut names = vec![];
    let mut over = false;
    let mut failed = false;
    loop {
        set_errno(0);
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            failed = get_errno() != 0;
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if names.len() >= MAX_CHILDREN {
            over = true;
            break;
        }
        names.push(std::ffi::OsString::from_vec(name.to_vec()));
    }
    unsafe {
        libc::closedir(stream);
    }
    if over {
        return Err("安装目录条目超过上限".into());
    }
    if failed {
        return Err("安装目录枚举失败".into());
    }
    names.sort();
    Ok(names)
}
#[cfg(target_os = "macos")]
fn set_errno(value: i32) {
    unsafe {
        *libc::__error() = value;
    }
}
#[cfg(target_os = "macos")]
fn get_errno() -> i32 {
    unsafe { *libc::__error() }
}
#[cfg(not(target_os = "macos"))]
fn set_errno(value: i32) {
    unsafe {
        *libc::__errno_location() = value;
    }
}
#[cfg(not(target_os = "macos"))]
fn get_errno() -> i32 {
    unsafe { *libc::__errno_location() }
}

#[cfg(target_os = "macos")]
mod plist {
    use std::{
        ffi::{c_void, CString},
        ptr,
    };
    type Ref = *const c_void;
    const UTF8: u32 = 0x08000100;
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFDataCreate(allocator: Ref, bytes: *const u8, length: isize) -> Ref;
        fn CFPropertyListCreateWithData(
            allocator: Ref,
            data: Ref,
            options: usize,
            format: *mut isize,
            error: *mut Ref,
        ) -> Ref;
        fn CFGetTypeID(value: Ref) -> usize;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFArrayGetTypeID() -> usize;
        fn CFStringCreateWithCString(
            allocator: Ref,
            text: *const libc::c_char,
            encoding: u32,
        ) -> Ref;
        fn CFStringGetLength(value: Ref) -> isize;
        fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
        fn CFStringGetCString(
            value: Ref,
            buffer: *mut libc::c_char,
            size: isize,
            encoding: u32,
        ) -> u8;
        fn CFDictionaryGetValue(dictionary: Ref, key: Ref) -> Ref;
        fn CFArrayGetCount(array: Ref) -> isize;
        fn CFArrayGetValueAtIndex(array: Ref, index: isize) -> Ref;
        fn CFRelease(value: Ref);
    }
    pub(super) struct Dictionary(Ref);
    impl Drop for Dictionary {
        fn drop(&mut self) {
            unsafe {
                CFRelease(self.0);
            }
        }
    }
    pub(super) fn parse(bytes: &[u8]) -> Result<Dictionary, String> {
        let data = unsafe { CFDataCreate(ptr::null(), bytes.as_ptr(), bytes.len() as isize) };
        if data.is_null() {
            return Err("无法分配属性列表数据".into());
        }
        let plist = unsafe {
            CFPropertyListCreateWithData(ptr::null(), data, 0, ptr::null_mut(), ptr::null_mut())
        };
        unsafe {
            CFRelease(data);
        }
        if plist.is_null() {
            return Err("属性列表格式无效".into());
        }
        if unsafe { CFGetTypeID(plist) != CFDictionaryGetTypeID() } {
            unsafe {
                CFRelease(plist);
            }
            return Err("属性列表不是字典".into());
        }
        Ok(Dictionary(plist))
    }
    fn string(value: Ref) -> Option<String> {
        if value.is_null() || unsafe { CFGetTypeID(value) != CFStringGetTypeID() } {
            return None;
        }
        let length = unsafe { CFStringGetMaximumSizeForEncoding(CFStringGetLength(value), UTF8) };
        if !(0..=4096).contains(&length) {
            return None;
        }
        let mut buffer = vec![0u8; length as usize + 1];
        if unsafe {
            CFStringGetCString(
                value,
                buffer.as_mut_ptr().cast(),
                buffer.len() as isize,
                UTF8,
            )
        } == 0
        {
            return None;
        }
        let end = buffer.iter().position(|byte| *byte == 0)?;
        String::from_utf8(buffer[..end].to_vec()).ok()
    }
    impl Dictionary {
        fn value(&self, key: &str) -> Ref {
            let key = CString::new(key).unwrap();
            let key = unsafe { CFStringCreateWithCString(ptr::null(), key.as_ptr(), UTF8) };
            if key.is_null() {
                return ptr::null();
            }
            let value = unsafe { CFDictionaryGetValue(self.0, key) };
            unsafe {
                CFRelease(key);
            }
            value
        }
        pub(super) fn string(&self, key: &str) -> Option<String> {
            string(self.value(key))
        }
        pub(super) fn strings(&self, key: &str) -> Vec<String> {
            let array = self.value(key);
            if array.is_null() || unsafe { CFGetTypeID(array) != CFArrayGetTypeID() } {
                return vec![];
            }
            let count = unsafe { CFArrayGetCount(array) }.clamp(0, 64);
            (0..count)
                .filter_map(|index| string(unsafe { CFArrayGetValueAtIndex(array, index) }))
                .filter(|value| value.len() <= 255 && !value.chars().any(char::is_control))
                .collect()
        }
    }
}
#[cfg(not(target_os = "macos"))]
mod plist {
    pub(super) struct Dictionary;
    pub(super) fn parse(_: &[u8]) -> Result<Dictionary, String> {
        Err("此平台尚未提供应用属性列表解析".into())
    }
    impl Dictionary {
        pub(super) fn string(&self, _: &str) -> Option<String> {
            None
        }
        pub(super) fn strings(&self, _: &str) -> Vec<String> {
            vec![]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    fn application(root: &Path, name: &str, id: &str) {
        let path = root.join(name).join("Contents");
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("Info.plist"),format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{id}</string><key>CFBundleShortVersionString</key><string>1.2.3</string></dict></plist>")).unwrap();
    }
    #[test]
    fn bounded_inventory_matches_multiple_and_avoids_deep_walks() {
        let dir = tempfile::tempdir().unwrap();
        application(dir.path(), "Editor.app", "com.example.editor");
        application(
            dir.path(),
            "Utilities/Editor Copy.app",
            "com.example.editor",
        );
        application(
            dir.path(),
            "Nested/TooDeep/Hidden.app",
            "com.example.hidden",
        );
        let cancel = AtomicBool::new(false);
        let inventory = collect_roots(&[dir.path().into()], &cancel).unwrap();
        assert_eq!(inventory.applications.len(), 2);
        assert_eq!(inventory.applications[0].version.as_deref(), Some("1.2.3"));
        assert_eq!(
            inventory
                .applications
                .iter()
                .filter(|app| app.bundle_id == "com.example.editor")
                .count(),
            2
        );
        for app in &inventory.applications {
            inventory.signatures.lock().unwrap().insert(
                app.path.clone(),
                Signature {
                    team_id: Some("EXAMPLETEAM".into()),
                    groups: vec!["group.example.shared".into()],
                    warning: None,
                },
            );
        }
        let evidence = inventory.inspect(&["com.example.editor"]);
        assert_eq!(evidence.status, "multiple");
        assert_eq!(evidence.shared_groups, ["group.example.shared"]);
        assert!(evidence.message.contains("不代表文件独占归属"));
    }
    #[test]
    fn links_and_invalid_plists_do_not_become_attribution() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        application(outside.path(), "Outside.app", "com.example.outside");
        symlink(
            outside.path().join("Outside.app"),
            dir.path().join("Linked.app"),
        )
        .unwrap();
        let bad = dir.path().join("Broken.app/Contents");
        fs::create_dir_all(&bad).unwrap();
        fs::write(bad.join("Info.plist"), b"not a plist").unwrap();
        let cancel = AtomicBool::new(false);
        let inventory = collect_roots(&[dir.path().into()], &cancel).unwrap();
        assert!(inventory.applications.is_empty());
        assert_eq!(
            inventory.inspect(&["com.example.outside"]).status,
            "unknown"
        );
    }
    #[test]
    fn cancellation_and_missing_have_distinct_statuses() {
        let dir = tempfile::tempdir().unwrap();
        let stop = AtomicBool::new(true);
        let inventory = collect_roots(&[dir.path().into()], &stop).unwrap();
        assert_eq!(inventory.inspect(&["com.example.editor"]).status, "unknown");
        let running = AtomicBool::new(false);
        let inventory = collect_roots(&[dir.path().into()], &running).unwrap();
        assert_eq!(
            inventory.inspect(&["com.example.editor"]).status,
            "notFound"
        );
        assert_eq!(inventory.inspect(&[]).status, "unknown");
    }
}
