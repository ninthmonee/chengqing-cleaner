use serde::Serialize;
use std::{ffi::CString, path::Path, time::Instant};
use sysinfo::System;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    pub disk_name: String,
    pub total_bytes: String,
    pub available_bytes: String,
    pub used_bytes: String,
    pub cpu_percent: Option<f32>,
    pub memory_used_bytes: Option<String>,
    pub memory_total_bytes: Option<String>,
    pub sampled_at: String,
    pub startup_notices: Vec<String>,
}

pub struct Metrics {
    system: System,
    last_cpu_sample: Instant,
    cpu: Option<f32>,
}

impl Metrics {
    pub fn new() -> Self {
        let mut system = System::new();
        system.refresh_cpu_usage();
        Self {
            system,
            last_cpu_sample: Instant::now(),
            cpu: None,
        }
    }

    pub fn read(&mut self, home: &Path) -> Result<Overview, String> {
        let (total, available) = disk_space(home)?;
        self.system.refresh_memory();
        let memory_total = self.system.total_memory();
        if self.last_cpu_sample.elapsed() >= sysinfo::MINIMUM_CPU_UPDATE_INTERVAL {
            self.system.refresh_cpu_usage();
            self.cpu = Some(self.system.global_cpu_usage().clamp(0.0, 100.0));
            self.last_cpu_sample = Instant::now();
        }
        Ok(Overview {
            disk_name: "用户目录所在卷".into(),
            total_bytes: total.to_string(),
            available_bytes: available.to_string(),
            used_bytes: total.saturating_sub(available).to_string(),
            cpu_percent: self.cpu,
            memory_used_bytes: (memory_total > 0).then(|| self.system.used_memory().to_string()),
            memory_total_bytes: (memory_total > 0).then(|| memory_total.to_string()),
            sampled_at: chrono::Utc::now().to_rfc3339(),
            startup_notices: Vec::new(),
        })
    }
}

pub fn disk_space(path: &Path) -> Result<(u64, u64), String> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "磁盘路径无效")?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return Err(format!(
            "无法读取磁盘容量：{}",
            std::io::Error::last_os_error()
        ));
    }
    let stats = unsafe { stats.assume_init() };
    let block = stats.f_frsize as u64;
    Ok((
        (stats.f_blocks as u64).saturating_mul(block),
        (stats.f_bavail as u64).saturating_mul(block),
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_actual_capacity_and_handles_unknown_path() {
        let dir = tempfile::tempdir().unwrap();
        let (total, free) = super::disk_space(dir.path()).unwrap();
        assert!(total > 0 && free <= total);
        assert!(super::disk_space(&dir.path().join("missing")).is_err());
    }
}
