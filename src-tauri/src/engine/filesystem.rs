use super::*;
use std::ffi::{CStr, CString, OsString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;

fn cstring(name: &std::ffi::OsStr) -> Result<CString> {
    CString::new(name.as_bytes()).map_err(error)
}
fn parent_beneath(root: &Path, path: &Path) -> Result<(OwnedFd, CString)> {
    let relative = path.strip_prefix(root).map_err(|_| "目标越出授权根目录")?;
    let mut components: Vec<_> = relative.components().collect();
    let leaf = components.pop().ok_or("不能操作授权根目录本身")?;
    let Component::Normal(leaf) = leaf else {
        return Err("无效文件名".into());
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root)
        .map_err(error)?;
    let mut fd: OwnedFd = file.into();
    for component in components {
        let Component::Normal(name) = component else {
            return Err("路径包含越界或特殊目录".into());
        };
        let name = cstring(name)?;
        let raw = unsafe {
            libc::openat(
                fd.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(format!(
                "目录已改变、权限不足或包含符号链接：{}",
                std::io::Error::last_os_error()
            ));
        }
        fd = unsafe { OwnedFd::from_raw_fd(raw) };
    }
    Ok((fd, cstring(leaf)?))
}
pub(super) fn directory_identity(root: &Path, path: &Path) -> Result<DirectoryIdentity> {
    let stat = if path == root {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(root)
            .map_err(error)?;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut stat) } != 0 {
            return Err(error(std::io::Error::last_os_error()));
        }
        stat
    } else {
        metadata_beneath(root, path)?
    };
    if stat.st_mode as u32 & libc::S_IFMT as u32 != libc::S_IFDIR as u32 {
        return Err("恢复父目录已改变或包含符号链接".into());
    }
    Ok(DirectoryIdentity {
        path: path.into(),
        dev: stat.st_dev as u64,
        ino: stat.st_ino as u64,
    })
}
pub(super) fn create_private_dir(root: &Path, path: &Path) -> Result<()> {
    let (parent, name) = parent_beneath(root, path)?;
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0
        && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST)
    {
        return Err(error(std::io::Error::last_os_error()));
    }
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err("应用私有目录不能是符号链接或不可访问目录".into());
    }
    let child = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(child.as_raw_fd(), &mut stat) } != 0
        || stat.st_uid != unsafe { libc::geteuid() }
    {
        return Err("应用私有目录所有者不匹配".into());
    }
    if unsafe { libc::fchmod(child.as_raw_fd(), 0o700) } != 0 {
        return Err(error(std::io::Error::last_os_error()));
    }
    sync_directory(parent.as_raw_fd())
}
pub(super) fn write_private_new(root: &Path, path: &Path, data: &[u8]) -> Result<()> {
    let (parent, name) = parent_beneath(root, path)?;
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if raw < 0 {
        return Err(error(std::io::Error::last_os_error()));
    }
    let mut file = unsafe { File::from_raw_fd(raw) };
    file.write_all(data)
        .and_then(|_| file.sync_all())
        .map_err(error)?;
    sync_directory(parent.as_raw_fd())
}
pub(super) fn remove_private_file(root: &Path, path: &Path) -> Result<()> {
    let (parent, name) = parent_beneath(root, path)?;
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(error(e));
        }
    }
    sync_directory(parent.as_raw_fd())
}
pub(super) fn metadata_beneath(root: &Path, path: &Path) -> Result<libc::stat> {
    let (parent, name) = parent_beneath(root, path)?;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(error(std::io::Error::last_os_error()));
    }
    Ok(stat)
}
pub(super) fn exists_beneath(root: &Path, path: &Path) -> Result<bool> {
    let (parent, name) = parent_beneath(root, path)?;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        return Ok(true);
    }
    let e = std::io::Error::last_os_error();
    if e.kind() == std::io::ErrorKind::NotFound {
        Ok(false)
    } else {
        Err(error(e))
    }
}
pub(super) fn read_dir_beneath(root: &Path, path: &Path) -> Result<Vec<PathBuf>> {
    let (parent, name) = parent_beneath(root, path)?;
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(error(std::io::Error::last_os_error()));
    }
    let dir = unsafe { libc::fdopendir(raw) };
    if dir.is_null() {
        unsafe { libc::close(raw) };
        return Err(error(std::io::Error::last_os_error()));
    }
    let mut paths = Vec::new();
    let mut failure = None;
    loop {
        #[cfg(target_os = "macos")]
        unsafe {
            *libc::__error() = 0;
        }
        #[cfg(target_os = "linux")]
        unsafe {
            *libc::__errno_location() = 0;
        }
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(0) {
                failure = Some(error(e));
            }
            break;
        }
        let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if paths.len() >= 100000 {
            failure = Some("目录超过十万成员上限，覆盖不完整".into());
            break;
        }
        paths.push(path.join(std::ffi::OsStr::from_bytes(bytes)));
    }
    unsafe { libc::closedir(dir) };
    if let Some(e) = failure {
        return Err(e);
    }
    paths.sort();
    Ok(paths)
}
fn root_for<'a>(home: &'a Path, data: &'a Path, path: &Path) -> Result<&'a Path> {
    if path.starts_with(data) {
        Ok(data)
    } else if path.starts_with(home) {
        Ok(home)
    } else {
        Err("文件不在授权用户目录或私有隔离区".into())
    }
}
fn verify_entry(fd: i32, name: &CString, member: &Member) -> Result<()> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(fd, name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(error(std::io::Error::last_os_error()));
    }
    let (mtime, mtime_ns) = (stat.st_mtime, stat.st_mtime_nsec);
    if stat.st_mode as u32 & libc::S_IFMT as u32 != libc::S_IFREG as u32
        || stat.st_dev as u64 != member.dev
        || stat.st_ino as u64 != member.ino
        || stat.st_size as u64 != member.size
        || mtime != member.mtime
        || mtime_ns != member.mtime_ns
        || stat.st_mode as u32 != member.mode
        || stat.st_nlink as u64 != member.nlink
        || stat.st_ctime != member.ctime
        || stat.st_ctime_nsec != member.ctime_ns
    {
        return Err("文件身份或修改状态已改变，操作已停止".into());
    }
    Ok(())
}
fn same_volume(fd: i32, dev: u64) -> Result<()> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(error(std::io::Error::last_os_error()));
    }
    if stat.st_dev as u64 != dev {
        return Err("跨文件系统操作已拒绝".into());
    }
    Ok(())
}
fn sync_directory(fd: i32) -> Result<()> {
    if unsafe { libc::fsync(fd) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINVAL) {
            return Err(error(e));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn move_no_clobber(
    home: &Path,
    data: &Path,
    source: &Path,
    target: &Path,
    member: &Member,
) -> Result<()> {
    move_no_clobber_checked(home, data, source, target, member, None)
}
pub(super) fn move_no_clobber_checked(
    home: &Path,
    data: &Path,
    source: &Path,
    target: &Path,
    member: &Member,
    expected_parent: Option<&DirectoryIdentity>,
) -> Result<()> {
    let (source_parent, source_name) = parent_beneath(root_for(home, data, source)?, source)?;
    let (target_parent, target_name) = parent_beneath(root_for(home, data, target)?, target)?;
    same_volume(source_parent.as_raw_fd(), member.dev)?;
    same_volume(target_parent.as_raw_fd(), member.dev)?;
    if let Some(expected) = expected_parent {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(target_parent.as_raw_fd(), &mut stat) } != 0
            || stat.st_dev as u64 != expected.dev
            || stat.st_ino as u64 != expected.ino
        {
            return Err("确认后的目标父目录身份已变化".into());
        }
    }
    verify_entry(source_parent.as_raw_fd(), &source_name, member)?;
    #[cfg(target_os = "macos")]
    let result = unsafe {
        unsafe extern "C" {
            fn renameatx_np(
                fromfd: libc::c_int,
                from: *const libc::c_char,
                tofd: libc::c_int,
                to: *const libc::c_char,
                flags: libc::c_uint,
            ) -> libc::c_int;
        }
        renameatx_np(
            source_parent.as_raw_fd(),
            source_name.as_ptr(),
            target_parent.as_raw_fd(),
            target_name.as_ptr(),
            0x00000004,
        )
    };
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            source_parent.as_raw_fd(),
            source_name.as_ptr(),
            target_parent.as_raw_fd(),
            target_name.as_ptr(),
            1u32,
        ) as i32
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let result = {
        return Err("此平台尚未实现无覆盖移动".into());
    };
    if result != 0 {
        return Err(format!(
            "无覆盖移动失败：{}",
            std::io::Error::last_os_error()
        ));
    }
    sync_directory(source_parent.as_raw_fd())?;
    sync_directory(target_parent.as_raw_fd())?;
    Ok(())
}

pub(super) fn unlink_verified(data: &Path, path: &Path, member: &Member) -> Result<()> {
    let (parent, name) = parent_beneath(data, path)?;
    same_volume(parent.as_raw_fd(), member.dev)?;
    verify_entry(parent.as_raw_fd(), &name, member)?;
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw < 0 {
        return Err(error(std::io::Error::last_os_error()));
    }
    let opened = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(opened.as_raw_fd(), &mut stat) } != 0
        || stat.st_ino as u64 != member.ino
        || stat.st_dev as u64 != member.dev
    {
        return Err("暂存文件身份已变化".into());
    }
    verify_entry(parent.as_raw_fd(), &name, member)?;
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(error(std::io::Error::last_os_error()));
    }
    sync_directory(parent.as_raw_fd())?;
    Ok(())
}

pub(super) fn available_restore_name(path: &Path) -> Result<PathBuf> {
    let parent = path.parent().ok_or("恢复目录无效")?;
    let stem = path.file_stem().ok_or("恢复文件名无效")?;
    for n in 1..10000 {
        let mut name = OsString::from(stem);
        name.push(format!(" (澄清恢复 {n})"));
        if let Some(extension) = path.extension() {
            name.push(".");
            name.push(extension);
        }
        let candidate = parent.join(name);
        match fs::symlink_metadata(&candidate) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Err(e) => return Err(error(e)),
            Ok(_) => {}
        }
    }
    Err("无法分配无冲突恢复文件名".into())
}
