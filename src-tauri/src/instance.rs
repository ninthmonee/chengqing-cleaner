use std::{
    fs::{File, OpenOptions},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::OpenOptionsExt,
    },
    path::Path,
};

/// Keep this descriptor alive until the engine and its recovery work have stopped.
/// The lock file stays in place: unlinking it could let a second inode be locked.
pub struct InstanceLock {
    _file: File,
}

impl InstanceLock {
    pub fn acquire(directory: &Path) -> Result<Self, String> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(directory)
            .map_err(|_| "应用数据目录不是可访问的普通目录".to_string())?;
        let raw = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                c".instance.lock".as_ptr(),
                libc::O_RDWR
                    | libc::O_CREAT
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | libc::O_NONBLOCK,
                0o600,
            )
        };
        if raw < 0 {
            return Err("无法建立应用数据目录的独占锁".into());
        }
        let file = unsafe { File::from_raw_fd(raw) };
        let metadata = file
            .metadata()
            .map_err(|_| "无法建立应用数据目录的独占锁".to_string())?;
        if !metadata.is_file() {
            return Err("应用数据目录的锁文件无效".into());
        }
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            return Err(if error.kind() == std::io::ErrorKind::WouldBlock {
                "此数据目录已有澄清实例正在使用，请先退出另一实例后重试".into()
            } else {
                format!("无法取得应用数据目录的独占锁：{error}")
            });
        }
        Ok(Self { _file: file })
    }
}

#[cfg(test)]
mod tests {
    use super::InstanceLock;

    #[test]
    fn excludes_another_instance_until_the_owner_exits() {
        let directory = tempfile::tempdir().unwrap();
        let owner = InstanceLock::acquire(directory.path()).unwrap();
        assert!(InstanceLock::acquire(directory.path()).is_err());
        drop(owner);
        assert!(InstanceLock::acquire(directory.path()).is_ok());
    }

    #[test]
    fn refuses_a_symbolic_link_without_changing_its_target() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("unrelated-file");
        std::fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, directory.path().join(".instance.lock")).unwrap();
        assert!(InstanceLock::acquire(directory.path()).is_err());
        assert_eq!(std::fs::read(target).unwrap(), b"keep");
    }

    #[test]
    fn refuses_a_linked_data_directory_before_creating_any_file() {
        let directory = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let link = directory.path().join("linked-data");
        std::os::unix::fs::symlink(target.path(), &link).unwrap();
        assert!(InstanceLock::acquire(&link).is_err());
        assert!(!target.path().join(".instance.lock").exists());
    }
}
