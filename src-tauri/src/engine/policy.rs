use super::*;
use unicode_normalization::UnicodeNormalization;

fn components(path: &Path) -> Option<Vec<String>> {
    if !path.is_absolute() {
        return None;
    }
    path.components()
        .map(|component| match component {
            Component::RootDir => Some("/".into()),
            Component::Normal(value) => value
                .to_str()
                .map(|text| text.nfd().flat_map(char::to_lowercase).collect()),
            _ => None,
        })
        .collect()
}
fn match_key(kind: &str, value: &str) -> Result<String> {
    match kind {
        "app" if !value.is_empty() => Ok(value.into()),
        "path" => json(&components(Path::new(value)).ok_or("保留路径不是可验证的绝对组件路径")?),
        _ => Err("不支持的永久保留类型".into()),
    }
}
pub(super) fn reason_for(protections: &[Protection], app_id: &str, path: &Path) -> Option<String> {
    if protections.is_empty() {
        return None;
    }
    let candidate = components(path);
    for protection in protections {
        let matches = match protection.kind.as_str() {
            "app" => protection.value == app_id,
            "path" => match (components(Path::new(&protection.value)), candidate.as_ref()) {
                (Some(parent), Some(candidate)) => candidate.starts_with(&parent),
                _ => return Some("永久保留策略或目标路径无法验证，保持原状".into()),
            },
            _ => return Some("永久保留策略类型无法验证，保持原状".into()),
        };
        if matches {
            return Some(format!("已永久保留：{}", protection.label));
        }
    }
    None
}

impl Engine {
    pub(super) fn initialize_policy(&self) -> Result<()> {
        self.db.lock().map_err(error)?.execute_batch("CREATE TABLE IF NOT EXISTS cleaner_policy_meta(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL CHECK(revision>0));
            INSERT OR IGNORE INTO cleaner_policy_meta(id,revision) VALUES(1,1);
            CREATE TABLE IF NOT EXISTS cleaner_protections(id TEXT PRIMARY KEY,kind TEXT NOT NULL CHECK(kind IN ('path','app')),value TEXT NOT NULL,match_key TEXT NOT NULL,label TEXT NOT NULL,created_at TEXT NOT NULL,UNIQUE(kind,match_key));
            CREATE TABLE IF NOT EXISTS cleaner_pending_cancellations(resource_key TEXT PRIMARY KEY,through_plan_rowid INTEGER NOT NULL,cancelled_at TEXT NOT NULL);") .map_err(error)
    }
    pub fn policy_revision(&self) -> Result<u64> {
        let revision: i64 = self
            .db
            .lock()
            .map_err(error)?
            .query_row(
                "SELECT revision FROM cleaner_policy_meta WHERE id=1",
                [],
                |row| row.get(0),
            )
            .map_err(error)?;
        u64::try_from(revision)
            .ok()
            .filter(|v| *v > 0)
            .ok_or_else(|| "永久保留策略版本无效，写操作保持禁用".into())
    }
    pub fn list_protections(&self) -> Result<Vec<Protection>> {
        let db = self.db.lock().map_err(error)?;
        let mut statement = db
            .prepare(
                "SELECT id,kind,value,label,created_at FROM cleaner_protections ORDER BY rowid",
            )
            .map_err(error)?;
        let rows = statement
            .query_map([], |row| {
                Ok(Protection {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    value: row.get(2)?,
                    label: row.get(3)?,
                    created_at: row.get(4)?,
                })
            })
            .map_err(error)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(error)
    }
    pub(super) fn protection_reason(
        protections: &[Protection],
        app_id: &str,
        path: &Path,
    ) -> Option<String> {
        reason_for(protections, app_id, path)
    }
    pub fn is_protected(&self, app_id: &str, path: &Path) -> Result<Option<String>> {
        Ok(reason_for(&self.list_protections()?, app_id, path))
    }
    pub(super) fn trusted_resource(
        &self,
        snapshot_id: &str,
        item_id: &str,
    ) -> Result<(ScanItem, Manifest, String)> {
        let item = self.get_item(snapshot_id, item_id)?;
        let manifest: Manifest = self.load("manifests", &item.manifest_id)?;
        if !manifest.root.starts_with(&self.home) || components(&manifest.root).is_none() {
            return Err("快照资源不在已授权用户目录中".into());
        }
        if item.app_id.is_empty() {
            return Err("快照缺少应用身份，不能建立永久保留或待处理记录".into());
        }
        let key = format!(
            "{:x}",
            Sha256::digest(json(&(item.app_id.as_str(), components(&manifest.root)))?.as_bytes())
        );
        Ok((item, manifest, key))
    }
    pub fn protect_item(
        &self,
        snapshot_id: &str,
        item_id: &str,
        kind: &str,
    ) -> Result<Vec<Protection>> {
        let _guard = self.write_lock.lock().map_err(error)?;
        let (item, manifest, _) = self.trusted_resource(snapshot_id, item_id)?;
        let (value, label) = match kind {
            "app" => (item.app_id.clone(), item.app_name.clone()),
            "path" => (
                manifest.root.to_str().ok_or("资源路径不能无损表示")?.into(),
                format!("{} · {}", item.app_name, item.name),
            ),
            _ => return Err("只能保留此项目的路径或应用".into()),
        };
        let key = match_key(kind, &value)?;
        {
            let mut db = self.db.lock().map_err(error)?;
            let transaction = db.transaction().map_err(error)?;
            let exists:bool=transaction.query_row("SELECT EXISTS(SELECT 1 FROM cleaner_protections WHERE kind=?1 AND match_key=?2)",params![kind,key],|row|row.get(0)).map_err(error)?;
            if !exists {
                transaction.execute("INSERT INTO cleaner_protections(id,kind,value,match_key,label,created_at) VALUES(?1,?2,?3,?4,?5,?6)",params![id(),kind,value,key,label,now()]).map_err(error)?;
                let updated=transaction.execute("UPDATE cleaner_policy_meta SET revision=revision+1 WHERE id=1 AND revision<9223372036854775807",[]).map_err(error)?;
                if updated != 1 {
                    return Err("保留策略版本无法更新，未保存变更".into());
                }
            }
            transaction.commit().map_err(error)?;
        }
        self.list_protections()
    }
    pub fn remove_protection(&self, protection_id: &str) -> Result<Vec<Protection>> {
        let _guard = self.write_lock.lock().map_err(error)?;
        {
            let mut db = self.db.lock().map_err(error)?;
            let transaction = db.transaction().map_err(error)?;
            let deleted = transaction
                .execute(
                    "DELETE FROM cleaner_protections WHERE id=?1",
                    [protection_id],
                )
                .map_err(error)?;
            if deleted>0 && transaction.execute("UPDATE cleaner_policy_meta SET revision=revision+1 WHERE id=1 AND revision<9223372036854775807",[]).map_err(error)?!=1 {return Err("保留策略版本无法更新，未移除规则".into());}
            transaction.commit().map_err(error)?;
        }
        self.list_protections()
    }
    pub(super) fn ensure_manifest_policy(&self, manifest: &Manifest) -> Result<()> {
        if manifest.policy_revision == 0 || manifest.policy_revision != self.policy_revision()? {
            return Err("永久保留策略已变化或旧清单未绑定策略版本，请重新扫描并审阅".into());
        }
        Ok(())
    }
    pub(super) fn ensure_plan_policy(&self, plan: &StoredPlan) -> Result<()> {
        if plan.policy_revision == 0 || plan.policy_revision != self.policy_revision()? {
            return Err("永久保留策略已变化，旧确认失效，请重新扫描并审阅".into());
        }
        if plan.view.method == "restore" {
            return Ok(());
        }
        let db = self.db.lock().map_err(error)?;
        let plan_rowid: i64 = db
            .query_row(
                "SELECT rowid FROM documents WHERE kind='plans' AND id=?1",
                [&plan.view.id],
                |row| row.get(0),
            )
            .map_err(error)?;
        for entry in &plan.entries {
            let manifest: Manifest = decode(
                &db.query_row(
                    "SELECT payload FROM documents WHERE kind='manifests' AND id=?1",
                    [&entry.manifest_id],
                    |row| row.get::<_, String>(0),
                )
                .map_err(error)?,
            )?;
            let key = format!(
                "{:x}",
                Sha256::digest(
                    json(&(entry.item.app_id.as_str(), components(&manifest.root)))?.as_bytes()
                )
            );
            let watermark:Option<i64>=db.query_row("SELECT through_plan_rowid FROM cleaner_pending_cancellations WHERE resource_key=?1",[key],|row|row.get(0)).optional().map_err(error)?;
            if watermark.is_some_and(|through| plan_rowid <= through) {
                return Err(
                    "此资源的待处理意向已取消，旧方案不能重新启用它，请明确建立新方案".into(),
                );
            }
        }
        Ok(())
    }
    pub fn cancel_pending(&self, snapshot_id: &str, item_id: &str) -> Result<Vec<ScanItem>> {
        let _guard = self.write_lock.lock().map_err(error)?;
        let (_, _, resource) = self.trusted_resource(snapshot_id, item_id)?;
        {
            let mut db = self.db.lock().map_err(error)?;
            let transaction = db.transaction().map_err(error)?;
            let through: i64 = transaction
                .query_row("SELECT COALESCE(MAX(rowid),0) FROM documents", [], |row| {
                    row.get(0)
                })
                .map_err(error)?;
            transaction.execute("INSERT INTO cleaner_pending_cancellations(resource_key,through_plan_rowid,cancelled_at) VALUES(?1,?2,?3) ON CONFLICT(resource_key) DO UPDATE SET through_plan_rowid=MAX(through_plan_rowid,excluded.through_plan_rowid),cancelled_at=excluded.cancelled_at",params![resource,through,now()]).map_err(error)?;
            transaction.commit().map_err(error)?;
        }
        self.pending_items()
    }
    pub(super) fn active_pending_items(&self) -> Result<Vec<ScanItem>> {
        let (batches, cancellations) = {
            let db = self.db.lock().map_err(error)?;
            let batches = {
                let mut statement=db.prepare("SELECT b.payload,COALESCE(p.rowid,b.rowid) FROM documents b LEFT JOIN documents p ON p.kind='plans' AND p.id=json_extract(b.payload,'$.plan.id') WHERE b.kind='batches' ORDER BY b.rowid").map_err(error)?;
                let rows = statement
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                    })
                    .map_err(error)?;
                rows.collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(error)?
            };
            let cancellations = {
                let mut statement = db
                    .prepare(
                        "SELECT resource_key,through_plan_rowid FROM cleaner_pending_cancellations",
                    )
                    .map_err(error)?;
                let rows = statement
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                    })
                    .map_err(error)?;
                rows.collect::<std::result::Result<std::collections::HashMap<_, _>, _>>()
                    .map_err(error)?
            };
            (batches, cancellations)
        };
        let protections = self.list_protections()?;
        let mut pending = std::collections::BTreeMap::new();
        for (payload, plan_rowid) in batches {
            let batch: Batch = decode(&payload)?;
            let Some(snapshot) = batch.plan.snapshot_id else {
                continue;
            };
            let Some(result) = batch.result else {
                continue;
            };
            for outcome in result.items {
                if !["pending", "quarantined", "deleted", "restored"]
                    .contains(&outcome.status.as_str())
                {
                    continue;
                }
                let (mut item, manifest, key) =
                    self.trusted_resource(&snapshot, &outcome.item_id)?;
                if outcome.status == "pending" {
                    if cancellations
                        .get(&key)
                        .is_some_and(|through| plan_rowid <= *through)
                    {
                        continue;
                    }
                    item.ready = false;
                    item.recommendation = "review".into();
                    item.reason = format!(
                        "待处理意向，需重新检查并建立新方案。保存时原因：{}",
                        outcome.reason
                    );
                    if let Some(reason) = reason_for(&protections, &item.app_id, &manifest.root)
                        .or_else(|| {
                            manifest.members.iter().find_map(|member| {
                                reason_for(&protections, &item.app_id, &member.path)
                            })
                        })
                    {
                        item.recommendation = "retain".into();
                        item.reason = reason.clone();
                        if !item.conditions.contains(&reason) {
                            item.conditions.push(reason);
                        }
                    }
                    pending.insert(key, item);
                } else {
                    pending.remove(&key);
                }
            }
        }
        Ok(pending.into_values().collect())
    }
    pub fn pending_scope(&self, snapshot_id: &str, item_id: &str) -> Result<String> {
        Ok(self.trusted_resource(snapshot_id, item_id)?.0.scope)
    }
    #[cfg(test)]
    pub fn recheck_pending(&self, snapshot_id: &str, item_id: &str) -> Result<ScanResult> {
        self.recheck_pending_with_cancel(snapshot_id, item_id, &AtomicBool::new(false))
    }
    pub fn recheck_pending_with_cancel(
        &self,
        snapshot_id: &str,
        item_id: &str,
        cancel: &AtomicBool,
    ) -> Result<ScanResult> {
        let scope = self.pending_scope(snapshot_id, item_id)?;
        self.scan(vec![scope], cancel)
    }
}
