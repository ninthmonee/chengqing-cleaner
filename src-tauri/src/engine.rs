use crate::models::*;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use uuid::Uuid;

#[path = "engine/filesystem.rs"]
mod filesystem;
#[path = "engine/policy.rs"]
mod policy;
#[cfg(test)]
#[path = "engine/policy_tests.rs"]
mod policy_tests;
#[path = "engine/scanner.rs"]
mod scanner;
#[cfg(test)]
#[path = "engine/tests.rs"]
mod tests;

type Result<T> = std::result::Result<T, String>;
fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn id() -> String {
    Uuid::new_v4().to_string()
}
fn now() -> String {
    Utc::now().to_rfc3339()
}
fn parse_bytes(s: &str) -> u64 {
    s.parse().unwrap_or(0)
}
fn json<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(error)
}
fn decode<T: DeserializeOwned>(value: &str) -> Result<T> {
    serde_json::from_str(value).map_err(error)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Member {
    path: PathBuf,
    dev: u64,
    ino: u64,
    size: u64,
    allocated: u64,
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
    mode: u32,
    #[serde(default)]
    nlink: u64,
}
impl Member {
    fn from_stat(path: &Path, m: &libc::stat) -> Result<Self> {
        if m.st_mode as u32 & libc::S_IFMT as u32 != libc::S_IFREG as u32 {
            return Err("目标不是普通文件，拒绝处理".into());
        }
        Ok(Self {
            path: path.into(),
            dev: m.st_dev as u64,
            ino: m.st_ino as u64,
            size: m.st_size.max(0) as u64,
            allocated: (m.st_blocks.max(0) as u64).saturating_mul(512),
            mtime: m.st_mtime,
            mtime_ns: m.st_mtime_nsec,
            ctime: m.st_ctime,
            ctime_ns: m.st_ctime_nsec,
            mode: m.st_mode as u32,
            nlink: m.st_nlink as u64,
        })
    }
    #[cfg(test)]
    fn read(path: &Path) -> Result<Self> {
        let m = fs::symlink_metadata(path).map_err(error)?;
        if !m.is_file() || m.file_type().is_symlink() {
            return Err("目标不是普通文件，拒绝处理".into());
        }
        Ok(Self {
            path: path.to_path_buf(),
            dev: m.dev(),
            ino: m.ino(),
            size: m.len(),
            allocated: m.blocks().saturating_mul(512),
            mtime: m.mtime(),
            mtime_ns: m.mtime_nsec(),
            ctime: m.ctime(),
            ctime_ns: m.ctime_nsec(),
            mode: m.mode(),
            nlink: m.nlink(),
        })
    }
    fn matches(&self, m: &Self, moved: bool) -> bool {
        m.dev == self.dev
            && m.ino == self.ino
            && m.size == self.size
            && m.mtime == self.mtime
            && m.mtime_ns == self.mtime_ns
            && m.mode == self.mode
            && m.nlink == self.nlink
            && (moved || (m.ctime == self.ctime && m.ctime_ns == self.ctime_ns))
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct DirectoryIdentity {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Manifest {
    id: String,
    root: PathBuf,
    members: Vec<Member>,
    tree_digest: String,
    selector: String,
    recursive: bool,
    processes: Vec<String>,
    issues: Vec<String>,
    executable: bool,
    #[serde(default)]
    policy_revision: u64,
    #[serde(default)]
    rule_id: String,
    #[serde(default)]
    rule_version: u32,
    #[serde(default)]
    exclusions: Vec<String>,
    #[serde(default)]
    includes: Vec<String>,
    #[serde(default)]
    app_id: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PlannedEntry {
    item: ScanItem,
    manifest_id: String,
    vault_id: Option<String>,
    restore_targets: Vec<PathBuf>,
    #[serde(default)]
    vault_members: Vec<VaultMember>,
    #[serde(default)]
    restore_parents: Vec<DirectoryIdentity>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPlan {
    view: Plan,
    entries: Vec<PlannedEntry>,
    #[serde(default)]
    policy_revision: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct VaultMember {
    original: Member,
    isolated: PathBuf,
    #[serde(default)]
    isolated_identity: Option<Member>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredVault {
    view: VaultEntry,
    item: ScanItem,
    members: Vec<VaultMember>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Operation {
    id: String,
    batch_id: String,
    item: ScanItem,
    member: Member,
    source: PathBuf,
    target: Option<PathBuf>,
    kind: String,
    phase: String,
    vault_id: Option<String>,
    reason: String,
    #[serde(default)]
    source_identity: Option<Member>,
    #[serde(default)]
    applied_identity: Option<Member>,
    #[serde(default)]
    target_parent: Option<DirectoryIdentity>,
    #[serde(default)]
    completed_at: Option<String>,
}

#[derive(Clone)]
pub struct Engine {
    home: PathBuf,
    data_dir: PathBuf,
    vault_dir: PathBuf,
    db: Arc<Mutex<Connection>>,
    write_lock: Arc<Mutex<()>>,
    writes_enabled: Arc<AtomicBool>,
}
impl Engine {
    pub fn new(data_dir: PathBuf, home: PathBuf) -> Result<Self> {
        fs::create_dir_all(&data_dir).map_err(error)?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&data_dir)
            .map_err(error)?;
        if directory.metadata().map_err(error)?.uid() != unsafe { libc::geteuid() } {
            return Err("应用数据目录所有者不匹配".into());
        }
        let data_dir = fs::canonicalize(data_dir).map_err(error)?;
        let home = fs::canonicalize(home).map_err(error)?;
        if home.starts_with(&data_dir) {
            return Err("应用数据目录不能覆盖用户目录或其祖先".into());
        }
        directory
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(error)?;
        let vault_dir = data_dir.join("Vault");
        for p in [
            &vault_dir,
            &data_dir.join("Intents"),
            &data_dir.join("DeleteStaging"),
        ] {
            filesystem::create_private_dir(&data_dir, p)?;
        }
        let db_path = data_dir.join("ledger.sqlite3");
        for path in [
            &db_path,
            &data_dir.join("ledger.sqlite3-wal"),
            &data_dir.join("ledger.sqlite3-shm"),
        ] {
            match fs::symlink_metadata(path) {
                Ok(m)
                    if !m.is_file()
                        || m.file_type().is_symlink()
                        || m.nlink() != 1
                        || m.uid() != unsafe { libc::geteuid() } =>
                {
                    return Err("账本或其附属文件不是独立的私有普通文件".into())
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(error(e)),
            }
        }
        let connection = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(error)?;
        connection
            .busy_timeout(std::time::Duration::from_secs(10))
            .map_err(error)?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS documents(kind TEXT NOT NULL,id TEXT NOT NULL,payload TEXT NOT NULL,PRIMARY KEY(kind,id));
            CREATE TABLE IF NOT EXISTS confirmations(token TEXT PRIMARY KEY,plan_id TEXT NOT NULL,digest TEXT NOT NULL,expires TEXT NOT NULL,consumed INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY,execution_id TEXT UNIQUE NOT NULL,result TEXT NOT NULL);").map_err(error)?;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&db_path)
            .and_then(|f| f.set_permissions(fs::Permissions::from_mode(0o600)))
            .map_err(error)?;
        let engine = Self {
            home,
            data_dir,
            vault_dir,
            db: Arc::new(Mutex::new(connection)),
            write_lock: Arc::new(Mutex::new(())),
            writes_enabled: Arc::new(AtomicBool::new(true)),
        };
        engine.initialize_policy()?;
        Ok(engine)
    }
    fn save<T: Serialize>(&self, kind: &str, key: &str, value: &T) -> Result<()> {
        let payload = json(value)?;
        self.db.lock().map_err(error)?.execute("INSERT INTO documents(kind,id,payload) VALUES(?1,?2,?3) ON CONFLICT(kind,id) DO UPDATE SET payload=excluded.payload", params![kind,key,payload]).map_err(error)?;
        Ok(())
    }
    fn current_member(&self, path: &Path) -> Result<Member> {
        let root = if path.starts_with(&self.data_dir) {
            &self.data_dir
        } else {
            &self.home
        };
        Member::from_stat(path, &filesystem::metadata_beneath(root, path)?)
    }
    fn member_matches(&self, member: &Member, path: &Path, moved: bool) -> bool {
        self.current_member(path)
            .map(|current| member.matches(&current, moved))
            .unwrap_or(false)
    }
    fn path_exists(&self, path: &Path) -> bool {
        let root = if path.starts_with(&self.data_dir) {
            &self.data_dir
        } else {
            &self.home
        };
        filesystem::exists_beneath(root, path).unwrap_or(true)
    }
    fn load<T: DeserializeOwned>(&self, kind: &str, key: &str) -> Result<T> {
        let payload: Option<String> = self
            .db
            .lock()
            .map_err(error)?
            .query_row(
                "SELECT payload FROM documents WHERE kind=?1 AND id=?2",
                params![kind, key],
                |r| r.get(0),
            )
            .optional()
            .map_err(error)?;
        decode(&payload.ok_or_else(|| format!("记录不存在或已失效：{kind}"))?)
    }
    fn list<T: DeserializeOwned>(&self, kind: &str) -> Result<Vec<T>> {
        let db = self.db.lock().map_err(error)?;
        let mut stmt = db
            .prepare("SELECT payload FROM documents WHERE kind=?1 ORDER BY rowid")
            .map_err(error)?;
        let rows = stmt
            .query_map([kind], |r| r.get::<_, String>(0))
            .map_err(error)?;
        rows.map(|r| decode(&r.map_err(error)?)).collect()
    }
    pub fn scope_options(&self) -> Vec<ScopeOption> {
        scanner::scope_options()
    }
    pub fn get_item(&self, snapshot_id: &str, item_id: &str) -> Result<ScanItem> {
        self.load::<ScanResult>("scans", snapshot_id)?
            .items
            .into_iter()
            .find(|i| i.id == item_id)
            .ok_or_else(|| "项目不属于此扫描快照".into())
    }
    pub fn get_plan(&self, plan_id: &str) -> Result<Plan> {
        Ok(self.load::<StoredPlan>("plans", plan_id)?.view)
    }
    pub fn scan(&self, scope_ids: Vec<String>, cancel: &AtomicBool) -> Result<ScanResult> {
        scanner::scan(self, scope_ids, cancel)
    }
    pub fn prepare_plan(
        &self,
        snapshot_id: &str,
        item_ids: Vec<String>,
        method: &str,
    ) -> Result<Plan> {
        let _guard = self.write_lock.lock().map_err(error)?;
        if !["quarantine", "delete"].contains(&method) {
            return Err("不支持的处理方式".into());
        }
        let scan: ScanResult = self.load("scans", snapshot_id)?;
        let requested: BTreeSet<_> = item_ids.into_iter().collect();
        if requested.is_empty() || requested.len() > 10000 {
            return Err("请选择有效范围内的项目".into());
        }
        let mut entries = Vec::new();
        let mut paths = HashSet::new();
        let protections = self.list_protections()?;
        for item_id in &requested {
            let mut item = scan
                .items
                .iter()
                .find(|i| &i.id == item_id)
                .cloned()
                .ok_or("所选项目不属于此扫描")?;
            let manifest: Manifest = self.load("manifests", &item.manifest_id)?;
            self.ensure_manifest_policy(&manifest)?;
            if manifest
                .members
                .iter()
                .any(|m| !paths.insert(m.path.clone()))
            {
                return Err("所选清单存在重叠，请重新扫描".into());
            }
            if item.ready {
                if let Err(reason) = scanner::revalidate(self, &manifest) {
                    item.ready = false;
                    item.reason = reason;
                }
            }
            if let Some(reason) =
                Self::protection_reason(&protections, &item.app_id, &manifest.root).or_else(|| {
                    manifest.members.iter().find_map(|member| {
                        Self::protection_reason(&protections, &item.app_id, &member.path)
                    })
                })
            {
                item.ready = false;
                item.recommendation = "retain".into();
                item.reason = reason.clone();
                item.conditions.push(reason);
            }
            entries.push(PlannedEntry {
                manifest_id: item.manifest_id.clone(),
                item,
                vault_id: None,
                restore_targets: Vec::new(),
                vault_members: Vec::new(),
                restore_parents: Vec::new(),
            });
        }
        let kept = scan
            .items
            .iter()
            .filter(|i| !requested.contains(&i.id))
            .map(|i| format!("{} · {}", i.app_name, i.name))
            .collect();
        self.store_plan(Some(snapshot_id.into()), method.into(), entries, kept)
    }
    pub fn prepare_restore(&self, vault_ids: Vec<String>) -> Result<Plan> {
        self.prepare_restore_with_rename(vault_ids, false)
    }
    pub fn prepare_restore_with_rename(
        &self,
        vault_ids: Vec<String>,
        rename_conflicts: bool,
    ) -> Result<Plan> {
        self.prepare_vault_plan(vault_ids, "restore", rename_conflicts)
    }
    pub fn prepare_purge(&self, vault_ids: Vec<String>) -> Result<Plan> {
        self.prepare_vault_plan(vault_ids, "purge", false)
    }
    fn prepare_vault_plan(
        &self,
        vault_ids: Vec<String>,
        method: &str,
        rename: bool,
    ) -> Result<Plan> {
        let _guard = self.write_lock.lock().map_err(error)?;
        let ids: BTreeSet<_> = vault_ids.into_iter().collect();
        if ids.is_empty() || ids.len() > 10000 {
            return Err("请选择隔离条目".into());
        }
        let mut entries = Vec::new();
        for vault_id in ids {
            let vault: StoredVault = self.load("vault", &vault_id)?;
            if vault.members.is_empty() {
                return Err("隔离条目已处理，请刷新".into());
            }
            let mut item = vault.item.clone();
            item.id = vault.view.item_id.clone();
            item.ready = true;
            item.file_count = vault.members.len() as u64;
            item.size_bytes = vault
                .members
                .iter()
                .map(|m| m.original.size)
                .sum::<u64>()
                .to_string();
            let mut targets = Vec::new();
            let mut parents = Vec::new();
            for member in &vault.members {
                if method == "purge" {
                    if let Some(reason) = self.is_protected(&item.app_id, &member.original.path)? {
                        item.ready = false;
                        item.reason = reason;
                    }
                }
                if !member
                    .isolated_identity
                    .as_ref()
                    .map(|identity| {
                        identity.nlink == 1
                            && self.member_matches(identity, &member.isolated, false)
                    })
                    .unwrap_or(false)
                {
                    item.ready = false;
                    item.reason =
                        "隔离内容身份、ctime 或硬链接状态已变化，或缺少完整隔离后身份，需人工核对"
                            .into();
                }
                if method == "restore" {
                    let mut target = member.original.path.clone();
                    if self.path_exists(&target) {
                        if rename {
                            target = filesystem::available_restore_name(&target)?;
                        } else {
                            item.ready = false;
                            item.reason =
                                "原位置已有同名内容；可选择恢复为新名称，默认不覆盖".into();
                        }
                    }
                    if !target.starts_with(&self.home) {
                        item.ready = false;
                        item.reason = "恢复目标不在原授权用户目录".into();
                    }
                    match target.parent().ok_or("无效恢复父目录").and_then(|parent| {
                        filesystem::directory_identity(&self.home, parent)
                            .map_err(|_| "恢复父目录不可访问或已改变")
                    }) {
                        Ok(parent) => parents.push(parent),
                        Err(reason) => {
                            item.ready = false;
                            item.reason = reason.into();
                        }
                    }
                    targets.push(target);
                }
            }
            if method == "purge" && vault.view.status != "quarantined" {
                item.ready = false;
                item.reason = "待核对隔离条目禁止清除，请先恢复或人工核实".into();
            }
            entries.push(PlannedEntry {
                manifest_id: item.manifest_id.clone(),
                item,
                vault_id: Some(vault_id),
                restore_targets: targets,
                vault_members: vault.members,
                restore_parents: parents,
            });
        }
        self.store_plan(None, method.into(), entries, Vec::new())
    }
    fn store_plan(
        &self,
        snapshot_id: Option<String>,
        method: String,
        entries: Vec<PlannedEntry>,
        kept: Vec<String>,
    ) -> Result<Plan> {
        let items: Vec<_> = entries
            .iter()
            .map(|e| PlanItem {
                item_id: e.item.id.clone(),
                app_name: e.item.app_name.clone(),
                name: e.item.name.clone(),
                size_bytes: e.item.size_bytes.clone(),
                file_count: e.item.file_count,
                ready: e.item.ready,
                reason: e.item.reason.clone(),
                impact: e.item.impact.clone(),
                source_vault_id: e.vault_id.clone(),
                destination_preview: e
                    .restore_targets
                    .iter()
                    .take(5)
                    .map(|p| p.display().to_string())
                    .collect(),
                destination_count: e.restore_targets.len() as u64,
            })
            .collect();
        let view = Plan {
            id: id(),
            snapshot_id,
            method,
            digest: String::new(),
            created_at: now(),
            expires_at: (Utc::now() + Duration::minutes(5)).to_rfc3339(),
            ready_count: items.iter().filter(|i| i.ready).count(),
            pending_count: items.iter().filter(|i| !i.ready).count(),
            total_bytes: items
                .iter()
                .map(|i| parse_bytes(&i.size_bytes))
                .sum::<u64>()
                .to_string(),
            items,
            kept,
        };
        let mut stored = StoredPlan {
            view,
            entries,
            policy_revision: self.policy_revision()?,
        };
        stored.view.digest = format!("{:x}", Sha256::digest(json(&stored)?.as_bytes()));
        self.save("plans", &stored.view.id, &stored)?;
        Ok(stored.view)
    }
    pub fn confirm_plan(&self, plan_id: &str, digest: &str) -> Result<String> {
        let _guard = self.write_lock.lock().map_err(error)?;
        let stored: StoredPlan = self.load("plans", plan_id)?;
        self.ensure_plan_policy(&stored)?;
        let plan = stored.view;
        if plan.digest != digest
            || DateTime::parse_from_rfc3339(&plan.expires_at).map_err(error)? <= Utc::now()
        {
            return Err("方案已过期或内容不匹配，请重新审阅".into());
        }
        let token = id();
        self.db
            .lock()
            .map_err(error)?
            .execute(
                "INSERT INTO confirmations(token,plan_id,digest,expires) VALUES(?1,?2,?3,?4)",
                params![token, plan_id, digest, plan.expires_at],
            )
            .map_err(error)?;
        Ok(token)
    }
    fn previous_request(&self, plan_id: &str, request_id: &str) -> Result<Option<ExecutionResult>> {
        let s: Option<String> = self
            .db
            .lock()
            .map_err(error)?
            .query_row(
                "SELECT result FROM requests WHERE id=?1",
                [request_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(error)?;
        if let Some(payload) = s {
            let result: ExecutionResult = decode(&payload)?;
            let batch: Batch = self.load("batches", &result.batch_id)?;
            if batch.plan.id != plan_id {
                return Err("此请求标识已绑定另一方案，不可复用".into());
            }
            Ok(Some(result))
        } else {
            Ok(None)
        }
    }
    pub fn execute_plan(
        &self,
        plan_id: &str,
        confirmation: &str,
        request_id: &str,
        stop: &AtomicBool,
    ) -> Result<ExecutionResult> {
        let _guard = self.write_lock.lock().map_err(error)?;
        if request_id.is_empty() || request_id.len() > 200 {
            return Err("无效请求标识".into());
        }
        if let Some(previous) = self.previous_request(plan_id, request_id)? {
            return Ok(previous);
        }
        if !self.writes_enabled.load(Ordering::SeqCst) {
            return Err("账本或文件状态需要核对，新的写操作已禁用".into());
        }
        let plan: StoredPlan = self.load("plans", plan_id)?;
        self.ensure_plan_policy(&plan)?;
        let execution_id = id();
        let batch_id = id();
        let mut result = ExecutionResult {
            id: execution_id.clone(),
            batch_id: batch_id.clone(),
            status: "running".into(),
            method: plan.view.method.clone(),
            items: Vec::new(),
            completed_bytes: "0".into(),
            pending_count: 0,
            failed_count: 0,
        };
        let batch = Batch {
            id: batch_id.clone(),
            plan: plan.view.clone(),
            source: "desktop".into(),
            created_at: now(),
            result: Some(result.clone()),
        };
        {
            let mut db = self.db.lock().map_err(error)?;
            let tx = db.transaction().map_err(error)?;
            let permit: Option<(String, String, String, i64)> = tx
                .query_row(
                    "SELECT plan_id,digest,expires,consumed FROM confirmations WHERE token=?1",
                    [confirmation],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .map_err(error)?;
            let (p, d, expiry, used) = permit.ok_or("缺少后端确认授权")?;
            if p != plan_id
                || d != plan.view.digest
                || used != 0
                || DateTime::parse_from_rfc3339(&expiry).map_err(error)? <= Utc::now()
            {
                return Err("确认已失效或已使用，请重新审阅".into());
            }
            tx.execute(
                "UPDATE confirmations SET consumed=1 WHERE token=?1 AND consumed=0",
                [confirmation],
            )
            .map_err(error)?;
            tx.execute(
                "INSERT INTO requests(id,execution_id,result) VALUES(?1,?2,?3)",
                params![request_id, execution_id, json(&result)?],
            )
            .map_err(error)?;
            tx.execute(
                "INSERT INTO documents(kind,id,payload) VALUES('batches',?1,?2)",
                params![batch_id, json(&batch)?],
            )
            .map_err(error)?;
            tx.commit().map_err(error)?;
        }
        for entry in &plan.entries {
            let outcome = if stop.load(Ordering::SeqCst) {
                Self::outcome(
                    &entry.item,
                    "skipped",
                    "用户停止了后续处理",
                    0,
                    0,
                    entry.vault_id.clone(),
                )
            } else if !entry.item.ready {
                Self::outcome(
                    &entry.item,
                    "pending",
                    &entry.item.reason,
                    0,
                    0,
                    entry.vault_id.clone(),
                )
            } else {
                match self.execute_entry(entry, &plan.view.method, &batch_id, stop) {
                    Ok(o) => o,
                    Err(reason) => {
                        Self::outcome(&entry.item, "failed", &reason, 0, 0, entry.vault_id.clone())
                    }
                }
            };
            result.items.push(outcome);
            if !self.writes_enabled.load(Ordering::SeqCst) {
                break;
            }
        }
        result.completed_bytes = result
            .items
            .iter()
            .map(|o| parse_bytes(&o.size_bytes))
            .sum::<u64>()
            .to_string();
        result.pending_count = result
            .items
            .iter()
            .filter(|o| o.status == "pending")
            .count();
        result.failed_count = result
            .items
            .iter()
            .filter(|o| ["failed", "partial", "needsReconciliation"].contains(&o.status.as_str()))
            .count();
        result.status = if result.failed_count > 0 {
            "partial"
        } else if result.items.iter().any(|o| o.status == "skipped") {
            "stopped"
        } else {
            "completed"
        }
        .into();
        let mut batch = batch;
        batch.result = Some(result.clone());
        let persisted = (|| {
            let mut db = self.db.lock().map_err(error)?;
            let tx = db.transaction().map_err(error)?;
            tx.execute(
                "UPDATE requests SET result=?1 WHERE id=?2",
                params![json(&result)?, request_id],
            )
            .map_err(error)?;
            tx.execute(
                "UPDATE documents SET payload=?1 WHERE kind='batches' AND id=?2",
                params![json(&batch)?, batch_id],
            )
            .map_err(error)?;
            tx.commit().map_err(error)
        })();
        if let Err(e) = persisted {
            self.writes_enabled.store(false, Ordering::SeqCst);
            return Err(format!("文件状态已变更但结果落账失败；请重启核对：{e}"));
        }
        Ok(result)
    }
    fn outcome(
        item: &ScanItem,
        status: &str,
        reason: &str,
        size: u64,
        count: u64,
        vault_id: Option<String>,
    ) -> ItemOutcome {
        ItemOutcome {
            item_id: item.id.clone(),
            name: item.name.clone(),
            status: status.into(),
            reason: reason.into(),
            size_bytes: size.to_string(),
            file_count: count,
            vault_id,
        }
    }
    fn execute_entry(
        &self,
        entry: &PlannedEntry,
        method: &str,
        batch_id: &str,
        stop: &AtomicBool,
    ) -> Result<ItemOutcome> {
        let (members, source_vault) = if let Some(vault_id) = &entry.vault_id {
            let vault: StoredVault = self.load("vault", vault_id)?;
            if entry.vault_members.is_empty() || vault.members != entry.vault_members {
                return Err("隔离区成员清单已变化，旧确认失效，请重新审阅".into());
            }
            if method == "purge" && vault.view.status != "quarantined" {
                return Err("此隔离条目处于待核对状态，禁止清除".into());
            }
            if method == "restore" {
                if entry.restore_targets.len() != entry.vault_members.len()
                    || entry.restore_parents.len() != entry.vault_members.len()
                {
                    return Err("恢复目标清单不完整，请重新审阅".into());
                }
                for parent in &entry.restore_parents {
                    if filesystem::directory_identity(&self.home, &parent.path)? != *parent {
                        return Err("确认后的恢复父目录身份已变化，请重新审阅".into());
                    }
                }
            }
            for member in &entry.vault_members {
                if method == "purge" {
                    if let Some(reason) =
                        self.is_protected(&entry.item.app_id, &member.original.path)?
                    {
                        return Err(reason);
                    }
                }
                if !member
                    .isolated_identity
                    .as_ref()
                    .map(|identity| {
                        identity.nlink == 1
                            && self.member_matches(identity, &member.isolated, false)
                    })
                    .unwrap_or(false)
                {
                    return Err("隔离文件身份或硬链接状态已变化，请重新核对".into());
                }
            }
            (entry.vault_members.clone(), Some(vault))
        } else {
            let manifest: Manifest = self.load("manifests", &entry.manifest_id)?;
            self.ensure_manifest_policy(&manifest)?;
            if let Some(reason) = self.is_protected(&entry.item.app_id, &manifest.root)? {
                return Err(reason);
            }
            scanner::revalidate(self, &manifest)?;
            (
                manifest
                    .members
                    .iter()
                    .map(|m| VaultMember {
                        original: m.clone(),
                        isolated: PathBuf::new(),
                        isolated_identity: None,
                    })
                    .collect(),
                None,
            )
        };
        let vault_id = if method == "quarantine" {
            Some(id())
        } else {
            entry.vault_id.clone()
        };
        let mut done = 0u64;
        let mut bytes = 0u64;
        let mut failures = Vec::new();
        for (index, member) in members.iter().enumerate() {
            if stop.load(Ordering::SeqCst) {
                failures.push("用户停止了剩余文件".into());
                break;
            }
            let (source, target, kind) = match method {
                "quarantine" => (
                    member.original.path.clone(),
                    Some(self.vault_dir.join(vault_id.as_ref().unwrap()).join(id())),
                    "quarantine",
                ),
                "delete" => (
                    member.original.path.clone(),
                    Some(self.data_dir.join("DeleteStaging").join(id())),
                    "delete",
                ),
                "restore" => (
                    member.isolated.clone(),
                    Some(
                        entry
                            .restore_targets
                            .get(index)
                            .cloned()
                            .ok_or("恢复清单已失效")?,
                    ),
                    "restore",
                ),
                "purge" => (member.isolated.clone(), None, "delete"),
                _ => return Err("不支持的处理方式".into()),
            };
            let mut op = Operation {
                id: id(),
                batch_id: source_vault
                    .as_ref()
                    .map(|v| v.view.batch_id.clone())
                    .unwrap_or_else(|| batch_id.into()),
                item: entry.item.clone(),
                member: member.original.clone(),
                source,
                target,
                kind: kind.into(),
                phase: "intent".into(),
                vault_id: vault_id.clone(),
                reason: String::new(),
                source_identity: Some(
                    member
                        .isolated_identity
                        .clone()
                        .unwrap_or_else(|| member.original.clone()),
                ),
                applied_identity: None,
                target_parent: if method == "restore" {
                    entry.restore_parents.get(index).cloned()
                } else {
                    None
                },
                completed_at: None,
            };
            let applied = self.apply_operation(&mut op, method);
            match applied {
                Ok(()) => {
                    done += 1;
                    bytes = bytes.saturating_add(member.original.size);
                }
                Err(e) => {
                    failures.push(e);
                    if op.phase == "needsReconciliation"
                        || !self.writes_enabled.load(Ordering::SeqCst)
                    {
                        break;
                    }
                }
            }
        }
        let status = if failures.is_empty() {
            match method {
                "quarantine" => "quarantined",
                "restore" => "restored",
                _ => "deleted",
            }
        } else if done > 0 {
            "partial"
        } else {
            "failed"
        };
        Ok(Self::outcome(
            &entry.item,
            status,
            &if failures.is_empty() {
                "逐文件操作与身份核验完成；文件占用不等于磁盘净释放".into()
            } else {
                failures.join("；")
            },
            bytes,
            done,
            vault_id,
        ))
    }
    fn persist_intent(&self, op: &Operation) -> Result<()> {
        self.save("operations", &op.id, op)?;
        let path = self
            .data_dir
            .join("Intents")
            .join(format!("{}.json", op.id));
        filesystem::write_private_new(&self.data_dir, &path, json(op)?.as_bytes())
    }
    fn apply_operation(&self, op: &mut Operation, method: &str) -> Result<()> {
        if method != "restore" {
            if let Some(reason) = self.is_protected(&op.item.app_id, &op.member.path)? {
                return Err(reason);
            }
        }
        let source_identity = op
            .source_identity
            .clone()
            .unwrap_or_else(|| op.member.clone());
        if source_identity.nlink != 1 || !self.member_matches(&source_identity, &op.source, false) {
            return Err("文件身份、内容或修改时间已变化，未执行".into());
        }
        if let Some(target) = &op.target {
            let parent = target.parent().ok_or("无效目标")?;
            if method == "quarantine" {
                filesystem::create_private_dir(&self.data_dir, parent)?;
            }
            if self.path_exists(target) {
                return Err("目标已有同名文件或目标状态不可核实，不覆盖".into());
            }
            let root = if parent.starts_with(&self.data_dir) {
                &self.data_dir
            } else {
                &self.home
            };
            let current_parent = filesystem::directory_identity(root, parent)?;
            if let Some(expected) = &op.target_parent {
                if current_parent != *expected {
                    return Err("确认后的恢复父目录身份已变化".into());
                }
            }
            if current_parent.dev != op.member.dev {
                return Err("跨卷项目不会复制后删除，原文件保留".into());
            }
            op.target_parent = Some(current_parent);
        }
        self.persist_intent(op)?;
        let action = (|| {
            if let Some(target) = &op.target {
                filesystem::move_no_clobber_checked(
                    &self.home,
                    &self.data_dir,
                    &op.source,
                    target,
                    &source_identity,
                    op.target_parent.as_ref(),
                )?;
                let after = self.current_member(target)?;
                if !source_identity.matches(&after, true) {
                    return Err("移动后的身份不匹配，已停止并保留待核对内容".into());
                }
                op.applied_identity = Some(after.clone());
                op.phase = "moved".into();
                self.save("operations", &op.id, op)?;
                if method == "delete" {
                    op.phase = "staged".into();
                    self.save("operations", &op.id, op)?;
                    filesystem::unlink_verified(&self.data_dir, target, &after)?;
                }
            } else {
                filesystem::unlink_verified(&self.data_dir, &op.source, &source_identity)?;
            }
            Ok(())
        })();
        if let Err(e) = action {
            op.phase = if op
                .target
                .as_ref()
                .map(|p| self.path_exists(p))
                .unwrap_or(false)
                || !self.path_exists(&op.source)
            {
                "needsReconciliation"
            } else {
                "failed"
            }
            .into();
            op.reason = e;
            if self.save("operations", &op.id, op).is_err() {
                self.writes_enabled.store(false, Ordering::SeqCst);
            }
            return Err(op.reason.clone());
        }
        op.phase = "applied".into();
        op.completed_at = Some(now());
        if let Err(e) = self.save("operations", &op.id, op) {
            self.writes_enabled.store(false, Ordering::SeqCst);
            return Err(format!(
                "文件操作已完成但实际完成时间未能落账，必须核对：{e}"
            ));
        }
        if let Err(e) = self.finalize_operation(op) {
            self.writes_enabled.store(false, Ordering::SeqCst);
            return Err(format!("操作已变更文件，账本写入失败，必须核对：{e}"));
        }
        let _ = filesystem::remove_private_file(
            &self.data_dir,
            &self
                .data_dir
                .join("Intents")
                .join(format!("{}.json", op.id)),
        );
        Ok(())
    }
    fn finalize_operation(&self, op: &Operation) -> Result<()> {
        let completed_at = op
            .completed_at
            .as_ref()
            .ok_or("缺少已持久化的实际完成时刻，不能补记成功")?;
        DateTime::parse_from_rfc3339(completed_at).map_err(error)?;
        if op.kind != "delete" {
            let target = op.target.as_ref().ok_or("缺少移动目标")?;
            let after = op
                .applied_identity
                .as_ref()
                .ok_or("缺少操作后完整身份，必须核对")?;
            if !self.member_matches(after, target, false) {
                return Err("移动完成后内容又发生变化，未补记成功".into());
            }
        }
        let mut db = self.db.lock().map_err(error)?;
        let tx = db.transaction().map_err(error)?;
        let event_exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM documents WHERE kind='events' AND id=?1)",
                [&op.id],
                |r| r.get(0),
            )
            .map_err(error)?;
        if event_exists {
            return Ok(());
        }
        if let Some(vault_id) = &op.vault_id {
            let old: Option<String> = tx
                .query_row(
                    "SELECT payload FROM documents WHERE kind='vault' AND id=?1",
                    [vault_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(error)?;
            let mut vault: StoredVault = if let Some(s) = old {
                decode(&s)?
            } else {
                StoredVault {
                    view: VaultEntry {
                        id: vault_id.clone(),
                        batch_id: op.batch_id.clone(),
                        item_id: op.item.id.clone(),
                        app_name: op.item.app_name.clone(),
                        name: op.item.name.clone(),
                        original_path: op.item.path_display.clone(),
                        isolated_at: completed_at.clone(),
                        size_bytes: "0".into(),
                        file_count: 0,
                        status: "quarantined".into(),
                        restore_limit: "恢复不覆盖同名文件；恢复位置与外部软件状态需再次核对"
                            .into(),
                    },
                    item: op.item.clone(),
                    members: Vec::new(),
                }
            };
            if op.kind == "quarantine" {
                vault.members.push(VaultMember {
                    original: op.member.clone(),
                    isolated: op.target.clone().ok_or("缺少隔离目标")?,
                    isolated_identity: op.applied_identity.clone(),
                });
            } else {
                vault.members.retain(|m| m.isolated != op.source);
            }
            vault.view.file_count = vault.members.len() as u64;
            vault.view.size_bytes = vault
                .members
                .iter()
                .map(|m| m.original.size)
                .sum::<u64>()
                .to_string();
            if vault.members.is_empty() {
                vault.view.status = if op.kind == "restore" {
                    "restored"
                } else {
                    "deleted"
                }
                .into();
            }
            tx.execute("INSERT INTO documents(kind,id,payload) VALUES('vault',?1,?2) ON CONFLICT(kind,id) DO UPDATE SET payload=excluded.payload",params![vault_id,json(&vault)?]).map_err(error)?;
        }
        let event = LedgerEvent {
            id: op.id.clone(),
            operation_id: op.id.clone(),
            batch_id: op.batch_id.clone(),
            item_id: op.item.id.clone(),
            kind: op.kind.clone(),
            status: "success".into(),
            name: op.item.name.clone(),
            app_name: op.item.app_name.clone(),
            size_bytes: op.member.size.to_string(),
            file_count: 1,
            occurred_at: completed_at.clone(),
            reason: "身份核验后的实际文件操作；不推断磁盘已释放空间".into(),
        };
        tx.execute(
            "INSERT INTO documents(kind,id,payload) VALUES('events',?1,?2)",
            params![event.id, json(&event)?],
        )
        .map_err(error)?;
        let mut final_op = op.clone();
        final_op.phase = "recorded".into();
        tx.execute(
            "UPDATE documents SET payload=?1 WHERE kind='operations' AND id=?2",
            params![json(&final_op)?, op.id],
        )
        .map_err(error)?;
        if op.kind == "restore" {
            let pending: Vec<String> = {
                let mut stmt = tx.prepare("SELECT payload FROM documents WHERE kind='operations' AND json_extract(payload,'$.phase')='needsReconciliation' AND json_extract(payload,'$.target')=?1").map_err(error)?;
                let rows = stmt
                    .query_map([op.source.display().to_string()], |row| {
                        row.get::<_, String>(0)
                    })
                    .map_err(error)?;
                rows.collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(error)?
            };
            for payload in pending {
                let mut prior: Operation = decode(&payload)?;
                if op.target.as_ref() == Some(&prior.source)
                    && prior.member.dev == op.member.dev
                    && prior.member.ino == op.member.ino
                {
                    prior.phase = "resolved".into();
                    prior.reason = "中断暂存内容已通过另一份确认恢复，原操作不补计成功".into();
                    tx.execute(
                        "UPDATE documents SET payload=?1 WHERE kind='operations' AND id=?2",
                        params![json(&prior)?, prior.id],
                    )
                    .map_err(error)?;
                }
            }
        }
        tx.commit().map_err(error)
    }
    pub fn list_vault(&self) -> Result<Vec<VaultEntry>> {
        let mut views = Vec::new();
        let mut entities = HashSet::new();
        for vault in self
            .list::<StoredVault>("vault")?
            .into_iter()
            .filter(|v| !v.members.is_empty())
        {
            let mut view = vault.view;
            let mut bytes = 0u64;
            let mut count = 0u64;
            let mut changed = false;
            for member in vault.members {
                match self.current_member(&member.isolated) {
                    Ok(current) => {
                        count += 1;
                        if entities.insert((current.dev, current.ino)) {
                            bytes = bytes.saturating_add(current.size);
                        }
                        if !member
                            .isolated_identity
                            .as_ref()
                            .map(|expected| expected.matches(&current, false))
                            .unwrap_or(false)
                        {
                            changed = true;
                        }
                    }
                    Err(_) => changed = true,
                }
            }
            view.size_bytes = bytes.to_string();
            view.file_count = count;
            if changed {
                view.status = "needsReconciliation".into();
                view.restore_limit = "隔离内容缺失、身份／硬链接状态变化或无法读取；当前占用仅计可核实的仍存文件，禁止直接清除".into();
            }
            views.push(view);
        }
        Ok(views)
    }
    pub fn history(&self, days: Option<u32>) -> Result<History> {
        self.history_for_period(days)
    }
    pub fn pending_items(&self) -> Result<Vec<ScanItem>> {
        self.active_pending_items()
    }
    pub fn history_for_period(&self, days: Option<u32>) -> Result<History> {
        let cut = days.map(|d| Utc::now() - Duration::days(d.min(36500) as i64));
        let inside = |time: &str| {
            cut.map(|c| {
                DateTime::parse_from_rfc3339(time)
                    .map(|t| t >= c)
                    .unwrap_or(false)
            })
            .unwrap_or(true)
        };
        let events: Vec<LedgerEvent> = self
            .list::<LedgerEvent>("events")?
            .into_iter()
            .filter(|e| inside(&e.occurred_at))
            .collect();
        let all_batches: Vec<Batch> = self.list("batches")?;
        let pending_count = self.pending_items()?.len();
        let batches = all_batches
            .into_iter()
            .filter(|b| inside(&b.created_at) || events.iter().any(|e| e.batch_id == b.id))
            .collect();
        let sum_kind = |kind: &str| {
            events
                .iter()
                .filter(|e| e.kind == kind && e.status == "success")
                .map(|e| parse_bytes(&e.size_bytes))
                .sum::<u64>()
                .to_string()
        };
        Ok(History {
            deleted_bytes: sum_kind("delete"),
            restored_bytes: sum_kind("restore"),
            quarantined_bytes: sum_kind("quarantine"),
            current_vault_bytes: self
                .list_vault()?
                .iter()
                .map(|v| parse_bytes(&v.size_bytes))
                .sum::<u64>()
                .to_string(),
            batches,
            events,
            pending_count,
        })
    }
    pub fn recover_startup(&self) -> Result<Vec<String>> {
        let _guard = self.write_lock.lock().map_err(error)?;
        let mut messages = Vec::new();
        for mut op in self.list::<Operation>("operations")? {
            if ["recorded", "failed", "resolved"].contains(&op.phase.as_str()) {
                continue;
            }
            let source_identity = op.source_identity.as_ref().unwrap_or(&op.member);
            let source_ok = self.member_matches(source_identity, &op.source, false);
            let target_ok = op
                .target
                .as_ref()
                .zip(op.applied_identity.as_ref())
                .map(|(path, expected)| {
                    expected.nlink == 1 && self.member_matches(expected, path, false)
                })
                .unwrap_or(false);
            let target_parent_ok = op
                .target_parent
                .as_ref()
                .map(|expected| {
                    let root = if expected.path.starts_with(&self.data_dir) {
                        &self.data_dir
                    } else {
                        &self.home
                    };
                    filesystem::directory_identity(root, &expected.path)
                        .map(|current| current == *expected)
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            let completion_known = op
                .completed_at
                .as_deref()
                .and_then(|time| DateTime::parse_from_rfc3339(time).ok())
                .is_some();
            if op.kind != "delete"
                && target_ok
                && target_parent_ok
                && completion_known
                && !self.path_exists(&op.source)
            {
                self.finalize_operation(&op)?;
                let _ = filesystem::remove_private_file(
                    &self.data_dir,
                    &self
                        .data_dir
                        .join("Intents")
                        .join(format!("{}.json", op.id)),
                );
                messages.push("已核对持久化的移动后身份，补记一次中断的移动操作".into());
            } else if source_ok
                && !op
                    .target
                    .as_ref()
                    .map(|path| self.path_exists(path))
                    .unwrap_or(false)
            {
                op.phase = "failed".into();
                op.reason = "重启核对：源文件仍在且身份未变，未确认发生文件变更".into();
                self.save("operations", &op.id, &op)?;
            } else {
                op.phase = "needsReconciliation".into();
                op.reason =
                    "缺少持久化实际完成时刻或操作后身份，或状态冲突／删除结果无法证明；禁止自动重试".into();
                self.save("operations", &op.id, &op)?;
                messages.push(format!("{}：{}", op.item.name, op.reason));
                if op.kind != "restore" {
                    if op
                        .target
                        .as_ref()
                        .and_then(|target| self.current_member(target).ok())
                        .is_some()
                    {
                        self.preserve_recovery_target(&op)?;
                    }
                } else if let Some(vault_id) = &op.vault_id {
                    let mut vault: StoredVault = self.load("vault", vault_id)?;
                    vault.view.status = "needsReconciliation".into();
                    vault.view.restore_limit =
                        "恢复中断且最终位置状态不明；未补计成功，请人工核对原位置与隔离清单".into();
                    self.save("vault", vault_id, &vault)?;
                }
            }
        }
        let mut batches: Vec<Batch> = self.list("batches")?;
        for batch in &mut batches {
            if let Some(result) = &mut batch.result {
                if result.status == "running" {
                    result.status = "needsReconciliation".into();
                    self.save("batches", &batch.id, batch)?;
                    self.db
                        .lock()
                        .map_err(error)?
                        .execute(
                            "UPDATE requests SET result=?1 WHERE execution_id=?2",
                            params![
                                json(batch.result.as_ref().unwrap())?,
                                batch.result.as_ref().unwrap().id
                            ],
                        )
                        .map_err(error)?;
                }
            }
        }
        Ok(messages)
    }
    fn preserve_recovery_target(&self, op: &Operation) -> Result<()> {
        let target = op.target.clone().ok_or("缺少暂存路径")?;
        let current = self.current_member(&target)?;
        let vault_id = if op.kind == "quarantine" {
            op.vault_id.clone().ok_or("缺少隔离标识")?
        } else {
            format!("recovery-{}", op.id)
        };
        let old: Option<String> = self
            .db
            .lock()
            .map_err(error)?
            .query_row(
                "SELECT payload FROM documents WHERE kind='vault' AND id=?1",
                [&vault_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(error)?;
        let mut vault: StoredVault = if let Some(payload) = old {
            decode(&payload)?
        } else {
            StoredVault {
                view: VaultEntry {
                    id: vault_id.clone(),
                    batch_id: op.batch_id.clone(),
                    item_id: op.item.id.clone(),
                    app_name: op.item.app_name.clone(),
                    name: format!("待核对：{}", op.item.name),
                    original_path: op.member.path.display().to_string(),
                    isolated_at: now(),
                    size_bytes: "0".into(),
                    file_count: 0,
                    status: "needsReconciliation".into(),
                    restore_limit: String::new(),
                },
                item: op.item.clone(),
                members: Vec::new(),
            }
        };
        vault.view.status = "needsReconciliation".into();
        vault.view.restore_limit =
            "中断后的暂存内容；禁止清除。身份一致时仅可经新确认恢复当前内容，否则须人工核对".into();
        if !vault.members.iter().any(|member| member.isolated == target) {
            let same_entity = current.dev == op.member.dev && current.ino == op.member.ino;
            vault.members.push(VaultMember {
                original: Member {
                    path: op.member.path.clone(),
                    ..current.clone()
                },
                isolated: target,
                isolated_identity: if same_entity { Some(current) } else { None },
            });
        }
        vault.view.size_bytes = vault
            .members
            .iter()
            .map(|member| member.original.size)
            .sum::<u64>()
            .to_string();
        vault.view.file_count = vault.members.len() as u64;
        self.save("vault", &vault_id, &vault)
    }
}
