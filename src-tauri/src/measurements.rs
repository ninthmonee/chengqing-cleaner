use chrono::{Duration, Utc};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::{
    collections::HashSet,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Mutex,
};

pub struct Measurements(Mutex<Connection>);
pub struct Observation {
    pub before_available: u64,
    pub after_available: u64,
    pub before_at: String,
    pub after_at: String,
    pub volume_id: String,
}
impl Measurements {
    pub fn new(directory: &Path) -> Result<Self, String> {
        if !std::fs::symlink_metadata(directory)
            .map_err(|_| "无法核验空间记录目录".to_string())?
            .is_dir()
        {
            return Err("空间记录目录不能是链接或特殊文件".into());
        }
        // macOS /var is a system alias for /private/var. Resolve legitimate
        // ancestors before SQLite's NOFOLLOW check, after rejecting a linked leaf.
        let directory =
            std::fs::canonicalize(directory).map_err(|_| "无法定位空间记录目录".to_string())?;
        // SQLite also opens sidecar files; validate them before opening any store.
        for name in [
            "space.sqlite3",
            "space.sqlite3-wal",
            "space.sqlite3-shm",
            "space.sqlite3-journal",
        ] {
            match std::fs::symlink_metadata(directory.join(name)) {
                Ok(metadata) if !metadata.is_file() || metadata.nlink() != 1 => {
                    return Err("空间记录文件不是独立普通文件，拒绝打开".into());
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("无法核验空间记录文件".into()),
            }
        }
        let path = directory.join("space.sqlite3");
        let db = Connection::open_with_flags(
            &path,
            OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|e| e.to_string())?;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .and_then(|file| file.set_permissions(std::fs::Permissions::from_mode(0o600)))
            .map_err(|_| "无法保护空间记录文件权限".to_string())?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS measurements(request_id TEXT PRIMARY KEY,completed_at TEXT NOT NULL,delta TEXT NOT NULL,event_ids TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS measured_events(event_id TEXT PRIMARY KEY,request_id TEXT NOT NULL);")
            .map_err(|e| e.to_string())?;
        let columns = {
            let mut query = db
                .prepare("PRAGMA table_info(measurements)")
                .map_err(|e| e.to_string())?;
            let rows = query
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<HashSet<_>, _>>()
                .map_err(|e| e.to_string())?
        };
        for column in [
            "before_available",
            "after_available",
            "before_at",
            "volume_id",
            "metric_kind",
            "interference",
        ] {
            if !columns.contains(column) {
                db.execute(
                    &format!("ALTER TABLE measurements ADD COLUMN {column} TEXT"),
                    [],
                )
                .map_err(|e| e.to_string())?;
            }
        }
        Ok(Self(Mutex::new(db)))
    }
    pub fn record(
        &self,
        request: &str,
        observation: Observation,
        events: &[String],
    ) -> Result<Option<String>, String> {
        let mut db = self.0.lock().map_err(|_| "空间记录暂不可用")?;
        let existing: Option<String> = db
            .query_row(
                "SELECT delta FROM measurements WHERE request_id=?1",
                [request],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if existing.is_some() || events.is_empty() {
            return Ok(existing);
        }
        let unique: HashSet<_> = events.iter().collect();
        let delta = (observation.after_available as i128 - observation.before_available as i128)
            .to_string();
        let tx = db.transaction().map_err(|e| e.to_string())?;
        for event in unique {
            tx.execute(
                "INSERT INTO measured_events(event_id,request_id) VALUES(?1,?2)",
                params![event, request],
            )
            .map_err(|_| "删除事件已有空间测量，未重复累计".to_string())?;
        }
        tx.execute(
            "INSERT INTO measurements(request_id,completed_at,delta,event_ids,before_available,after_available,before_at,volume_id,metric_kind,interference) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'statvfs.f_bavail','unknown')",
            params![
                request,
                observation.after_at,
                delta,
                serde_json::to_string(events).map_err(|e| e.to_string())?,
                observation.before_available.to_string(),observation.after_available.to_string(),
                observation.before_at,observation.volume_id
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some(delta))
    }
    pub fn total(&self, days: Option<u32>) -> Result<Option<String>, String> {
        let db = self.0.lock().map_err(|_| "空间记录暂不可用")?;
        let cut = days
            .map(|d| (Utc::now() - Duration::days(d.min(36500) as i64)).to_rfc3339())
            .unwrap_or_default();
        let mut statement = db
            .prepare("SELECT delta FROM measurements WHERE completed_at>=?1")
            .map_err(|e| e.to_string())?;
        let values = statement
            .query_map([cut], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut total = 0i128;
        let mut count = 0;
        for value in values {
            total += value
                .map_err(|e| e.to_string())?
                .parse::<i128>()
                .map_err(|_| "空间测量数据损坏")?;
            count += 1;
        }
        Ok((count > 0).then(|| total.to_string()))
    }
}

#[cfg(test)]
mod tests {
    fn sample(before: u64, after: u64) -> super::Observation {
        super::Observation {
            before_available: before,
            after_available: after,
            before_at: chrono::Utc::now().to_rfc3339(),
            after_at: chrono::Utc::now().to_rfc3339(),
            volume_id: "fixture-volume".into(),
        }
    }
    #[test]
    fn measurements_are_signed_and_events_are_not_counted_twice() {
        let directory = tempfile::tempdir().unwrap();
        let measurements = super::Measurements::new(directory.path()).unwrap();
        assert_eq!(measurements.total(None).unwrap(), None);
        assert_eq!(
            measurements
                .record("a", sample(100, 80), &["delete-1".into()])
                .unwrap(),
            Some("-20".into())
        );
        assert_eq!(
            measurements
                .record("a", sample(100, 1000), &["delete-1".into()])
                .unwrap(),
            Some("-20".into())
        );
        assert!(measurements
            .record("b", sample(100, 1000), &["delete-1".into()])
            .is_err());
        assert_eq!(measurements.total(None).unwrap(), Some("-20".into()));
    }

    #[test]
    fn upgrades_existing_records_and_retains_the_sample_basis() {
        let directory = tempfile::tempdir().unwrap();
        let old = rusqlite::Connection::open(directory.path().join("space.sqlite3")).unwrap();
        old.execute_batch("CREATE TABLE measurements(request_id TEXT PRIMARY KEY,completed_at TEXT NOT NULL,delta TEXT NOT NULL,event_ids TEXT NOT NULL); INSERT INTO measurements VALUES('legacy','2026-01-01T00:00:00+00:00','7','[]');").unwrap();
        drop(old);
        let measurements = super::Measurements::new(directory.path()).unwrap();
        assert_eq!(measurements.total(None).unwrap(), Some("7".into()));
        measurements
            .record("new", sample(100, 125), &["delete-new".into()])
            .unwrap();
        let db = measurements.0.lock().unwrap();
        let basis:(String,String,String,String,String)=db.query_row("SELECT before_available,after_available,volume_id,metric_kind,interference FROM measurements WHERE request_id='new'",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))).unwrap();
        assert_eq!(
            basis,
            (
                "100".into(),
                "125".into(),
                "fixture-volume".into(),
                "statvfs.f_bavail".into(),
                "unknown".into()
            )
        );
    }

    #[test]
    fn linked_database_or_sidecar_is_rejected_before_any_store_is_opened() {
        for name in [
            "space.sqlite3",
            "space.sqlite3-wal",
            "space.sqlite3-shm",
            "space.sqlite3-journal",
        ] {
            let directory = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let target = outside.path().join("keep.sqlite3");
            let external = rusqlite::Connection::open(&target).unwrap();
            external
                .execute_batch(
                    "CREATE TABLE keep(value TEXT); INSERT INTO keep VALUES('untouched');",
                )
                .unwrap();
            drop(external);
            let before = std::fs::read(&target).unwrap();
            std::os::unix::fs::symlink(&target, directory.path().join(name)).unwrap();
            assert!(super::Measurements::new(directory.path()).is_err());
            assert_eq!(std::fs::read(&target).unwrap(), before);
            if name != "space.sqlite3" {
                assert!(!directory.path().join("space.sqlite3").exists());
            }
        }
    }

    #[test]
    fn hard_linked_database_is_not_modified() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("external.sqlite3");
        std::fs::write(&target, b"keep").unwrap();
        std::fs::hard_link(&target, directory.path().join("space.sqlite3")).unwrap();
        assert!(super::Measurements::new(directory.path()).is_err());
        assert_eq!(std::fs::read(target).unwrap(), b"keep");
    }

    #[test]
    fn linked_store_directory_is_refused_before_creating_a_database() {
        let directory = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let link = directory.path().join("linked");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        assert!(super::Measurements::new(&link).is_err());
        assert!(!outside.path().join("space.sqlite3").exists());
    }
}
