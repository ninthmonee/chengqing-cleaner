use serde::Serialize;
use std::{
    collections::HashMap,
    ffi::{CStr, CString},
    fs::{File, OpenOptions},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

#[derive(Clone)]
struct Node {
    path: PathBuf,
    parent_id: Option<String>,
    dev: libc::dev_t,
    ino: libc::ino_t,
}
pub struct StorageService {
    home: PathBuf,
    excluded: PathBuf,
    nodes: Mutex<HashMap<String, Node>>,
    home_dev: libc::dev_t,
    home_ino: libc::ino_t,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageEntry {
    pub id: String,
    pub name: String,
    pub path: String,
    pub kind: String,
    pub logical_bytes: String,
    pub file_count: u64,
    pub complete: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReport {
    pub node_id: String,
    pub parent_id: Option<String>,
    pub path: String,
    pub entries: Vec<StorageEntry>,
    pub logical_bytes: String,
    pub file_count: u64,
    pub complete: bool,
    pub cancelled: bool,
    pub warnings: Vec<String>,
    pub sampled_at: String,
}

struct Walk<'a> {
    cancel: &'a AtomicBool,
    start: Instant,
    visited: usize,
    warnings: Vec<String>,
    hardlinks: bool,
    incomplete: bool,
}
impl Walk<'_> {
    fn stopped(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
            || self.visited >= 100_000
            || self.start.elapsed() > Duration::from_secs(8)
    }
    fn note(&mut self, text: &str) {
        self.incomplete = true;
        if self.warnings.len() < 20 && !self.warnings.iter().any(|x| x == text) {
            self.warnings.push(text.into());
        }
    }
}
impl StorageService {
    pub fn new(home: &Path, excluded: &Path) -> Result<Self, String> {
        let home = std::fs::canonicalize(home).map_err(|_| "无法定位用户目录")?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&home)
            .map_err(|_| "用户目录不可访问")?;
        let identity = stat_fd(&directory)?;
        if is_placeholder(&identity) {
            return Err("用户目录为云占位状态，未继续枚举".into());
        }
        Ok(Self {
            home,
            excluded: std::fs::canonicalize(excluded).map_err(|_| "无法定位应用目录")?,
            nodes: Mutex::new(HashMap::new()),
            home_dev: identity.st_dev,
            home_ino: identity.st_ino,
        })
    }
    pub fn inspect(
        &self,
        node_id: Option<String>,
        cancel: &AtomicBool,
    ) -> Result<StorageReport, String> {
        let id = node_id.unwrap_or_else(|| "home".into());
        let node = {
            let mut nodes = self.nodes.lock().map_err(|_| "空间目录状态不可用")?;
            if id == "home" {
                nodes.clear();
                nodes.insert(
                    id.clone(),
                    Node {
                        path: self.home.clone(),
                        parent_id: None,
                        dev: self.home_dev,
                        ino: self.home_ino,
                    },
                );
            }
            nodes
                .get(&id)
                .cloned()
                .ok_or("此目录索引已失效，请从用户目录重新检查")?
        };
        let fd = self.open_directory(&node.path)?;
        let root_stat = stat_fd(&fd)?;
        if root_stat.st_dev != node.dev || root_stat.st_ino != node.ino {
            return Err("目录身份已变化，请从用户目录重新检查".into());
        }
        if is_placeholder(&root_stat) {
            return Err("云占位目录未继续枚举，请保留并通过所属应用查看".into());
        }
        let mut walk = Walk {
            cancel,
            start: Instant::now(),
            visited: 0,
            warnings: Vec::new(),
            hardlinks: false,
            incomplete: false,
        };
        let children = match read_names(&fd, cancel, walk.start) {
            Ok(names) => names,
            Err(_) if cancel.load(Ordering::SeqCst) => {
                walk.note("空间检查已取消，尚未完成枚举");
                Vec::new()
            }
            Err(error) => return Err(error),
        };
        let mut entries = Vec::new();
        let mut total = 0u64;
        let mut files = 0u64;
        let mut discovered = HashMap::new();
        for name in children {
            if walk.stopped() {
                walk.note("达到时间、数量上限或已取消，排行仅包含已检查部分");
                break;
            }
            let path = node.path.join(&name);
            if path.starts_with(&self.excluded) {
                continue;
            }
            let stat = match stat_at(&fd, &name) {
                Ok(s) => s,
                Err(_) => {
                    walk.note("部分内容无法读取，未将未知大小记为零占用");
                    continue;
                }
            };
            if stat.st_dev != root_stat.st_dev
                || stat.st_mode as u32 & libc::S_IFMT as u32 == libc::S_IFLNK as u32
            {
                walk.note("链接或其他卷的内容已跳过");
                continue;
            }
            if is_placeholder(&stat) {
                walk.note("云占位内容未读取或触发下载");
                continue;
            }
            let kind = match stat.st_mode as u32 & libc::S_IFMT as u32 {
                x if x == libc::S_IFDIR as u32 => "directory",
                x if x == libc::S_IFREG as u32 => "file",
                _ => {
                    walk.note("特殊文件已跳过");
                    continue;
                }
            };
            let (size, count, complete) = self.measure(&path, root_stat.st_dev, 0, &mut walk);
            total = total.saturating_add(size);
            files = files.saturating_add(count);
            let entry_id = uuid::Uuid::new_v4().to_string();
            if kind == "directory" {
                discovered.insert(
                    entry_id.clone(),
                    Node {
                        path: path.clone(),
                        parent_id: Some(id.clone()),
                        dev: stat.st_dev,
                        ino: stat.st_ino,
                    },
                );
            }
            entries.push(StorageEntry {
                id: entry_id,
                name: name.to_string_lossy().into_owned(),
                path: path.display().to_string(),
                kind: kind.into(),
                logical_bytes: size.to_string(),
                file_count: count,
                complete,
            });
        }
        entries.sort_by(|a, b| {
            b.logical_bytes
                .parse::<u64>()
                .unwrap_or(0)
                .cmp(&a.logical_bytes.parse::<u64>().unwrap_or(0))
                .then(a.name.cmp(&b.name))
        });
        if entries.len() > 200 {
            entries.truncate(200);
            walk.warnings
                .push("仅展示占用前 200 项，汇总包含本次已检查的其他项目".into());
        }
        let mut nodes = self.nodes.lock().map_err(|_| "空间目录状态不可用")?;
        if nodes.len() + entries.len() > 10_000 {
            return Err("目录索引达到上限，请从用户目录重新检查".into());
        }
        for entry in &entries {
            if let Some(node) = discovered.remove(&entry.id) {
                nodes.insert(entry.id.clone(), node);
            }
        }
        if walk.hardlinks {
            walk.warnings
                .push("发现硬链接；逻辑大小按路径累计，不能当作实际占用或可释放空间".into());
        }
        walk.warnings
            .push("只读统计文件元数据，不包含本应用数据；逻辑大小不等于可释放空间".into());
        Ok(StorageReport {
            node_id: id,
            parent_id: node.parent_id,
            path: node.path.display().to_string(),
            entries,
            logical_bytes: total.to_string(),
            file_count: files,
            complete: !walk.incomplete,
            cancelled: cancel.load(Ordering::SeqCst),
            warnings: walk.warnings,
            sampled_at: chrono::Utc::now().to_rfc3339(),
        })
    }
    fn measure(
        &self,
        path: &Path,
        dev: libc::dev_t,
        depth: usize,
        walk: &mut Walk<'_>,
    ) -> (u64, u64, bool) {
        if path.starts_with(&self.excluded) {
            return (0, 0, true);
        }
        if walk.stopped() || depth > 64 {
            walk.note("达到时间、数量或深度上限，部分目录未检查完成");
            return (0, 0, false);
        }
        walk.visited += 1;
        let (parent, name) = match self.parent(path) {
            Ok(x) => x,
            Err(_) => {
                walk.note("部分目录不可访问或已变化");
                return (0, 0, false);
            }
        };
        let stat = match stat_at(&parent, &name) {
            Ok(x) => x,
            Err(_) => {
                walk.note("部分文件不可访问或已变化");
                return (0, 0, false);
            }
        };
        if stat.st_dev != dev {
            walk.note("其他文件系统未继续枚举");
            return (0, 0, false);
        }
        #[cfg(target_os = "macos")]
        if stat.st_flags & 0x40000000 != 0 {
            walk.note("云占位内容未读取或触发下载");
            return (0, 0, false);
        }
        let kind = stat.st_mode as u32 & libc::S_IFMT as u32;
        if kind == libc::S_IFREG as u32 {
            if stat.st_nlink > 1 {
                walk.hardlinks = true;
            }
            return (stat.st_size.max(0) as u64, 1, true);
        }
        if kind != libc::S_IFDIR as u32 {
            walk.note("链接或特殊文件未跟随");
            return (0, 0, false);
        }
        let fd = match self.open_directory(path) {
            Ok(x) => x,
            Err(_) => {
                walk.note("部分目录无法读取");
                return (0, 0, false);
            }
        };
        let current = match stat_fd(&fd) {
            Ok(x) => x,
            Err(_) => {
                walk.note("部分目录状态无法核验");
                return (0, 0, false);
            }
        };
        if current.st_dev != stat.st_dev || current.st_ino != stat.st_ino {
            walk.note("检查期间目录身份变化");
            return (0, 0, false);
        }
        let names = match read_names(&fd, walk.cancel, walk.start) {
            Ok(x) => x,
            Err(_) => {
                walk.note("部分目录无法完整枚举");
                return (0, 0, false);
            }
        };
        let (mut size, mut files, mut complete) = (0u64, 0u64, true);
        for name in names {
            if walk.stopped() {
                walk.note("达到时间、数量上限或已取消，部分目录未完成");
                complete = false;
                break;
            }
            let (s, n, c) = self.measure(&path.join(name), dev, depth + 1, walk);
            size = size.saturating_add(s);
            files = files.saturating_add(n);
            complete &= c;
        }
        (size, files, complete)
    }
    fn open_directory(&self, path: &Path) -> Result<File, String> {
        let relative = path
            .strip_prefix(&self.home)
            .map_err(|_| "目录不在当前用户范围")?;
        let mut fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.home)
            .map_err(|_| "用户目录不可访问")?;
        let identity = stat_fd(&fd)?;
        if identity.st_dev != self.home_dev || identity.st_ino != self.home_ino {
            return Err("用户目录身份已变化，未继续检查".into());
        }
        for part in relative.components() {
            let Component::Normal(name) = part else {
                return Err("目录包含特殊路径".into());
            };
            let expected = stat_at(&fd, name)?;
            if expected.st_dev != self.home_dev || is_placeholder(&expected) {
                return Err("其他卷或云占位目录未继续枚举".into());
            }
            let name = CString::new(name.as_bytes()).map_err(|_| "目录名称无效")?;
            let raw = unsafe {
                libc::openat(
                    fd.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw < 0 {
                return Err("目录已变化、不可访问或包含链接".into());
            }
            fd = unsafe { File::from_raw_fd(raw) };
            let current = stat_fd(&fd)?;
            if current.st_dev != self.home_dev
                || current.st_dev != expected.st_dev
                || current.st_ino != expected.st_ino
                || is_placeholder(&current)
            {
                return Err("目录身份、卷或云状态已变化".into());
            }
        }
        Ok(fd)
    }
    fn parent(&self, path: &Path) -> Result<(File, std::ffi::OsString), String> {
        Ok((
            self.open_directory(path.parent().ok_or("无效目录")?)?,
            path.file_name().ok_or("无效名称")?.to_os_string(),
        ))
    }
}
fn is_placeholder(stat: &libc::stat) -> bool {
    #[cfg(target_os = "macos")]
    {
        stat.st_flags & 0x40000000 != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = stat;
        false
    }
}
fn stat_fd(fd: &File) -> Result<libc::stat, String> {
    let mut stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
        return Err("目录状态读取失败".into());
    }
    Ok(stat)
}
fn stat_at(fd: &File, name: &std::ffi::OsStr) -> Result<libc::stat, String> {
    let name = CString::new(name.as_bytes()).map_err(|_| "名称无效")?;
    let mut stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            fd.as_raw_fd(),
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err("文件状态读取失败".into());
    }
    Ok(stat)
}
fn read_names(
    fd: &File,
    cancel: &AtomicBool,
    start: Instant,
) -> Result<Vec<std::ffi::OsString>, String> {
    let raw = unsafe { libc::dup(fd.as_raw_fd()) };
    if raw < 0 {
        return Err("目录句柄不可用".into());
    }
    let dir = unsafe { libc::fdopendir(raw) };
    if dir.is_null() {
        unsafe { libc::close(raw) };
        return Err("目录无法枚举".into());
    }
    let mut names = Vec::new();
    let error = loop {
        #[cfg(target_os = "macos")]
        unsafe {
            *libc::__error() = 0;
        }
        #[cfg(target_os = "linux")]
        unsafe {
            *libc::__errno_location() = 0;
        }
        if names.len() % 64 == 0
            && (cancel.load(Ordering::SeqCst) || start.elapsed() > Duration::from_secs(8))
        {
            break true;
        }
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            break std::io::Error::last_os_error()
                .raw_os_error()
                .is_some_and(|n| n != 0);
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if names.len() >= 100_000 {
            break true;
        }
        names.push(std::ffi::OsStr::from_bytes(name).to_os_string());
    };
    unsafe { libc::closedir(dir) };
    if error {
        return Err("目录枚举不完整或超过上限".into());
    }
    names.sort();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranks_and_drills_down_without_modifying_files_or_following_links() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let data = home.join("private");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(home.join("nested")).unwrap();
        std::fs::write(home.join("nested/keep"), b"123456").unwrap();
        std::fs::write(home.join("tiny"), b"x").unwrap();
        std::fs::write(data.join("secret"), b"ignore").unwrap();
        std::os::unix::fs::symlink(tmp.path(), home.join("outside")).unwrap();
        let service = StorageService::new(&home, &data).unwrap();
        let report = service.inspect(None, &AtomicBool::new(false)).unwrap();
        assert_eq!(report.logical_bytes, "7");
        assert_eq!(report.entries[0].name, "nested");
        assert!(!report.complete);
        let sub = service
            .inspect(Some(report.entries[0].id.clone()), &AtomicBool::new(false))
            .unwrap();
        assert_eq!(sub.parent_id.as_deref(), Some("home"));
        assert_eq!(sub.logical_bytes, "6");
        assert_eq!(std::fs::read(home.join("nested/keep")).unwrap(), b"123456");
        assert!(service
            .inspect(Some("../../anything".into()), &AtomicBool::new(false))
            .is_err());
    }
    #[test]
    fn cancellation_is_explicit_and_does_not_report_a_complete_empty_scan() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("private");
        std::fs::create_dir(&data).unwrap();
        std::fs::write(tmp.path().join("keep"), b"keep").unwrap();
        let service = StorageService::new(tmp.path(), &data).unwrap();
        let report = service.inspect(None, &AtomicBool::new(true)).unwrap();
        assert!(report.cancelled && !report.complete);
        assert!(tmp.path().join("keep").exists());
    }
    #[test]
    fn stale_directory_ids_reject_replacement_and_changed_volume_identity() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let data = home.join("private");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir(home.join("folder")).unwrap();
        std::fs::write(home.join("folder/original"), b"original").unwrap();
        let mut service = StorageService::new(&home, &data).unwrap();
        let first = service.inspect(None, &AtomicBool::new(false)).unwrap();
        let stale = first
            .entries
            .iter()
            .find(|entry| entry.name == "folder")
            .unwrap()
            .id
            .clone();
        std::fs::rename(home.join("folder"), home.join("old-folder")).unwrap();
        std::fs::create_dir(home.join("folder")).unwrap();
        std::fs::write(home.join("folder/replacement"), b"replacement").unwrap();
        assert!(service
            .inspect(Some(stale), &AtomicBool::new(false))
            .err()
            .unwrap()
            .contains("身份"));
        assert_eq!(
            std::fs::read(home.join("folder/replacement")).unwrap(),
            b"replacement"
        );
        assert!(service.inspect(None, &AtomicBool::new(false)).is_ok());
        service.home_dev = service.home_dev.wrapping_add(1);
        assert!(service.inspect(None, &AtomicBool::new(false)).is_err());
    }
}
