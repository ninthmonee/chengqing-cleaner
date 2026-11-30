use super::*;
use tempfile::TempDir;

pub(super) fn fixture() -> (TempDir, Engine, PathBuf) {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let engine = Engine::new(temp.path().join("private"), home.clone()).unwrap();
    let home = engine.home.clone();
    (temp, engine, home)
}
pub(super) fn seed(engine: &Engine, home: &Path) -> (ScanResult, PathBuf) {
    let root = home.join("cache");
    fs::create_dir_all(&root).unwrap();
    let file = root.join("sample.bin");
    fs::write(&file, b"fixture cache").unwrap();
    let member = Member::read(&file).unwrap();
    let manifest = Manifest {
        id: id(),
        root: root.clone(),
        members: vec![member.clone()],
        tree_digest: String::new(),
        selector: "all".into(),
        recursive: true,
        processes: Vec::new(),
        issues: Vec::new(),
        executable: true,
        policy_revision: engine.policy_revision().unwrap(),
        rule_id: "legacy-fixture".into(),
        rule_version: 0,
        exclusions: Vec::new(),
        includes: Vec::new(),
        app_id: "fixture".into(),
    };
    let mut result = engine
        .scan(vec!["downloads".into()], &AtomicBool::new(false))
        .unwrap();
    let (members, digest, issues) =
        scanner::collect(engine, &root, true, &AtomicBool::new(false)).unwrap();
    let manifest = Manifest {
        members,
        tree_digest: digest,
        issues,
        ..manifest
    };
    let item = ScanItem {
        id: id(),
        snapshot_id: result.id.clone(),
        app_id: "fixture".into(),
        app_name: "Fixture".into(),
        name: "Test cache".into(),
        category: "cache".into(),
        scope: "cache".into(),
        size_bytes: member.size.to_string(),
        allocated_bytes: member.allocated.to_string(),
        file_count: 1,
        recommendation: "clean".into(),
        ready: true,
        reason: "Temporary test fixture".into(),
        impact: "Fixture only".into(),
        path_display: root.display().to_string(),
        conditions: Vec::new(),
        evidence: Vec::new(),
        manifest_id: manifest.id.clone(),
    };
    engine.save("manifests", &manifest.id, &manifest).unwrap();
    result.items.push(item);
    engine.save("scans", &result.id, &result).unwrap();
    (result, file)
}
pub(super) fn execute(engine: &Engine, plan: &Plan, request: &str) -> ExecutionResult {
    let token = engine.confirm_plan(&plan.id, &plan.digest).unwrap();
    engine
        .execute_plan(&plan.id, &token, request, &AtomicBool::new(false))
        .unwrap()
}

#[test]
fn quarantine_restore_conflict_rename_and_accounting() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let plan = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
        .unwrap();
    let result = execute(&engine, &plan, "isolate");
    assert_eq!(result.items[0].status, "quarantined");
    assert!(!file.exists());
    let vault = engine.list_vault().unwrap();
    assert_eq!(vault.len(), 1);
    fs::write(&file, b"existing user data").unwrap();
    let blocked = engine.prepare_restore(vec![vault[0].id.clone()]).unwrap();
    assert!(!blocked.items[0].ready);
    let rename = engine
        .prepare_restore_with_rename(vec![vault[0].id.clone()], true)
        .unwrap();
    assert!(rename.items[0].ready);
    let restored = execute(&engine, &rename, "restore");
    assert_eq!(restored.items[0].status, "restored");
    assert_eq!(fs::read(&file).unwrap(), b"existing user data");
    assert_eq!(
        fs::read(file.parent().unwrap().join("sample (澄清恢复 1).bin")).unwrap(),
        b"fixture cache"
    );
    assert!(engine.list_vault().unwrap().is_empty());
    let history = engine.history(None).unwrap();
    assert_eq!(history.deleted_bytes, "0");
    assert_eq!(history.quarantined_bytes, "13");
    assert_eq!(history.restored_bytes, "13");
    assert_eq!(history.current_vault_bytes, "0");
}
#[test]
fn stale_manifest_does_not_move_new_or_changed_data() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let plan = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
        .unwrap();
    let new = file.parent().unwrap().join("new-user-file");
    fs::write(&new, b"new data").unwrap();
    let result = execute(&engine, &plan, "stale");
    assert_eq!(result.items[0].status, "failed");
    assert!(file.exists() && new.exists());
    assert!(engine.list_vault().unwrap().is_empty());
    assert!(engine.history(None).unwrap().events.is_empty());
}
#[test]
fn retry_is_idempotent_even_after_confirmation_consumed() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let plan = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "delete")
        .unwrap();
    let first = execute(&engine, &plan, "unique-request");
    let second = engine
        .execute_plan(
            &plan.id,
            "invalid-token",
            "unique-request",
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_eq!(first.id, second.id);
    assert_eq!(engine.history(None).unwrap().events.len(), 1);
    assert_eq!(engine.history(None).unwrap().deleted_bytes, "13");
    assert!(!file.exists());
}
#[test]
fn symlink_parent_replacement_cannot_escape_home() {
    use std::os::unix::fs::symlink;
    let (temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let plan = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
        .unwrap();
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("sample.bin"), b"outside data").unwrap();
    fs::remove_file(&file).unwrap();
    fs::remove_dir(file.parent().unwrap()).unwrap();
    symlink(&outside, home.join("cache")).unwrap();
    let result = execute(&engine, &plan, "symlink");
    assert_eq!(result.items[0].status, "failed");
    assert_eq!(
        fs::read(outside.join("sample.bin")).unwrap(),
        b"outside data"
    );
}
#[test]
fn quarantine_then_purge_counts_delete_once() {
    let (_temp, engine, home) = fixture();
    let (scan, _) = seed(&engine, &home);
    let plan = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
        .unwrap();
    execute(&engine, &plan, "q");
    let vault = engine.list_vault().unwrap();
    let purge = engine.prepare_purge(vec![vault[0].id.clone()]).unwrap();
    execute(&engine, &purge, "p");
    let h = engine.history(None).unwrap();
    assert_eq!(h.deleted_bytes, "13");
    assert_eq!(h.quarantined_bytes, "13");
    assert_eq!(h.current_vault_bytes, "0");
}
#[test]
fn confirmation_wrong_digest_and_replay_rejected() {
    let (_temp, engine, home) = fixture();
    let (scan, _) = seed(&engine, &home);
    let plan = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
        .unwrap();
    assert!(engine.confirm_plan(&plan.id, "wrong").is_err());
    let token = engine.confirm_plan(&plan.id, &plan.digest).unwrap();
    engine
        .execute_plan(&plan.id, &token, "one", &AtomicBool::new(false))
        .unwrap();
    assert!(engine
        .execute_plan(&plan.id, &token, "two", &AtomicBool::new(false))
        .is_err());
}
#[test]
fn readonly_and_cancelled_coverage_are_honest() {
    let (_temp, engine, home) = fixture();
    let models = home.join(".ollama/models");
    fs::create_dir_all(&models).unwrap();
    fs::write(models.join("weights"), b"model").unwrap();
    let scan = engine
        .scan(
            vec!["models".into(), "old".into(), "residual".into()],
            &AtomicBool::new(false),
        )
        .unwrap();
    assert!(scan.items.iter().all(|i| !i.ready));
    assert_eq!(
        scan.coverage
            .iter()
            .filter(|c| c.status == "unsupported")
            .count(),
        2
    );
    let cancelled = engine
        .scan(vec!["cache".into()], &AtomicBool::new(true))
        .unwrap();
    assert!(cancelled.cancelled);
    assert_eq!(cancelled.coverage[0].status, "cancelled");
    assert!(cancelled.items.is_empty());
}
#[test]
fn interrupted_move_is_reconciled_but_ambiguous_delete_not_invented() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let member = Member::read(&file).unwrap();
    let target = engine.vault_dir.join("recover").join("member");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    let mut op = Operation {
        id: id(),
        batch_id: "batch".into(),
        item: scan.items[0].clone(),
        member: member.clone(),
        source: file.clone(),
        target: Some(target.clone()),
        kind: "quarantine".into(),
        phase: "intent".into(),
        vault_id: Some("recover".into()),
        reason: String::new(),
        source_identity: None,
        applied_identity: None,
        target_parent: None,
        completed_at: None,
    };
    engine.persist_intent(&op).unwrap();
    filesystem::move_no_clobber(&engine.home, &engine.data_dir, &file, &target, &member).unwrap();
    op.applied_identity = Some(engine.current_member(&target).unwrap());
    op.target_parent =
        Some(filesystem::directory_identity(&engine.data_dir, target.parent().unwrap()).unwrap());
    op.phase = "moved".into();
    op.completed_at = Some(now());
    engine.save("operations", &op.id, &op).unwrap();
    engine.recover_startup().unwrap();
    assert_eq!(engine.list_vault().unwrap().len(), 1);
    assert_eq!(engine.history(None).unwrap().events.len(), 1);
    engine.recover_startup().unwrap();
    assert_eq!(engine.history(None).unwrap().events.len(), 1);
}

#[test]
fn real_rule_scan_is_readonly_and_does_not_follow_symlinks() {
    use std::os::unix::fs::symlink;
    let (temp, engine, home) = fixture();
    let cache = home.join("Library/Caches/com.microsoft.VSCode");
    fs::create_dir_all(cache.join("Cache")).unwrap();
    fs::write(cache.join("Cache/cache.bin"), b"known-cache").unwrap();
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret"), b"outside-secret").unwrap();
    symlink(&outside, cache.join("Cache/redirect")).unwrap();
    let downloads = home.join("Downloads");
    fs::create_dir_all(&downloads).unwrap();
    fs::write(downloads.join("installer.dmg"), b"installer").unwrap();
    fs::write(downloads.join("personal.txt"), b"personal").unwrap();
    let data = home.join("Library/Containers/com.tencent.xinWeChat/Data/Documents");
    fs::create_dir_all(&data).unwrap();
    fs::write(data.join("chat.db"), b"private-chat").unwrap();
    let scan = engine
        .scan(
            vec!["cache".into(), "downloads".into(), "data".into()],
            &AtomicBool::new(false),
        )
        .unwrap();
    let cache_item = scan.items.iter().find(|i| i.app_id == "vscode").unwrap();
    assert_eq!(cache_item.file_count, 1);
    assert_eq!(cache_item.size_bytes, "11");
    assert!(!cache_item.ready);
    assert!(cache_item.conditions.iter().any(|c| c.contains("符号链接")));
    assert!(scan.items.iter().any(|i| i.category == "installer"));
    assert!(!scan.items.iter().any(|i| i.name == "personal.txt"));
    assert!(scan
        .items
        .iter()
        .filter(|i| i.scope == "data")
        .all(|i| !i.ready));
    assert_eq!(fs::read(data.join("chat.db")).unwrap(), b"private-chat");
    assert_eq!(
        fs::read(cache.join("Cache/cache.bin")).unwrap(),
        b"known-cache"
    );
    assert_eq!(fs::read(outside.join("secret")).unwrap(), b"outside-secret");
    assert!(engine.history(None).unwrap().events.is_empty());
}

#[test]
fn pending_resources_deduplicate_across_new_scan_ids() {
    let (_temp, engine, home) = fixture();
    let models = home.join(".ollama/models");
    fs::create_dir_all(&models).unwrap();
    fs::write(models.join("weights"), b"model").unwrap();
    for request in ["pending-one", "pending-two"] {
        let scan = engine
            .scan(vec!["models".into()], &AtomicBool::new(false))
            .unwrap();
        let plan = engine
            .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
            .unwrap();
        let result = execute(&engine, &plan, request);
        assert_eq!(result.pending_count, 1);
    }
    assert_eq!(engine.pending_items().unwrap().len(), 1);
    assert_eq!(engine.history(None).unwrap().pending_count, 1);
    assert_eq!(fs::read(models.join("weights")).unwrap(), b"model");
}

#[test]
fn interrupted_delete_staging_remains_restorable_and_is_never_auto_purged() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let member = Member::read(&file).unwrap();
    let target = engine
        .data_dir
        .join("DeleteStaging")
        .join("interrupted-file");
    let op = Operation {
        id: id(),
        batch_id: "interrupted-batch".into(),
        item: scan.items[0].clone(),
        member: member.clone(),
        source: file.clone(),
        target: Some(target.clone()),
        kind: "delete".into(),
        phase: "intent".into(),
        vault_id: None,
        reason: String::new(),
        source_identity: None,
        applied_identity: None,
        target_parent: None,
        completed_at: None,
    };
    engine.persist_intent(&op).unwrap();
    filesystem::move_no_clobber(&engine.home, &engine.data_dir, &file, &target, &member).unwrap();
    engine.recover_startup().unwrap();
    assert!(target.exists());
    assert!(!file.exists());
    assert!(engine.history(None).unwrap().events.is_empty());
    let entries = engine.list_vault().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].status, "needsReconciliation");
    assert!(
        !engine
            .prepare_purge(vec![entries[0].id.clone()])
            .unwrap()
            .items[0]
            .ready
    );
    engine.recover_startup().unwrap();
    assert!(target.exists());
    assert_eq!(engine.history(None).unwrap().deleted_bytes, "0");
}

#[test]
fn descriptor_move_never_overwrites_existing_target() {
    let (_temp, engine, home) = fixture();
    let (_scan, file) = seed(&engine, &home);
    let member = Member::read(&file).unwrap();
    let target = engine.vault_dir.join("occupied");
    fs::write(&target, b"existing target").unwrap();
    assert!(
        filesystem::move_no_clobber(&engine.home, &engine.data_dir, &file, &target, &member)
            .is_err()
    );
    assert_eq!(fs::read(&file).unwrap(), b"fixture cache");
    assert_eq!(fs::read(&target).unwrap(), b"existing target");
}

fn fixture_with_two_files(engine: &Engine, home: &Path) -> (ScanResult, Vec<PathBuf>) {
    let (mut scan, first) = seed(engine, home);
    let second = first.parent().unwrap().join("second.bin");
    fs::write(&second, b"second cache").unwrap();
    let mut manifest: Manifest = engine
        .load("manifests", &scan.items[0].manifest_id)
        .unwrap();
    let (members, digest, issues) =
        scanner::collect(engine, &manifest.root, true, &AtomicBool::new(false)).unwrap();
    manifest.members = members;
    manifest.tree_digest = digest;
    manifest.issues = issues;
    scan.items[0].size_bytes = manifest
        .members
        .iter()
        .map(|m| m.size)
        .sum::<u64>()
        .to_string();
    scan.items[0].file_count = manifest.members.len() as u64;
    engine.save("manifests", &manifest.id, &manifest).unwrap();
    engine.save("scans", &scan.id, &scan).unwrap();
    (scan, vec![first, second])
}
pub(super) fn quarantine_fixture(engine: &Engine, scan: &ScanResult) -> StoredVault {
    let plan = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
        .unwrap();
    let result = execute(engine, &plan, &id());
    assert_eq!(result.items[0].status, "quarantined");
    engine
        .load("vault", result.items[0].vault_id.as_ref().unwrap())
        .unwrap()
}
fn extra_quarantine_operation(engine: &Engine, vault: &StoredVault, source: &Path) {
    let member = Member::read(source).unwrap();
    let mut op = Operation {
        id: id(),
        batch_id: vault.view.batch_id.clone(),
        item: vault.item.clone(),
        member: member.clone(),
        source: source.into(),
        target: Some(engine.vault_dir.join(&vault.view.id).join(id())),
        kind: "quarantine".into(),
        phase: "intent".into(),
        vault_id: Some(vault.view.id.clone()),
        reason: String::new(),
        source_identity: Some(member),
        applied_identity: None,
        target_parent: None,
        completed_at: None,
    };
    engine.apply_operation(&mut op, "quarantine").unwrap();
}

#[test]
fn frozen_purge_never_expands_to_new_vault_members() {
    let (_temp, engine, home) = fixture();
    let (scan, _) = seed(&engine, &home);
    let vault = quarantine_fixture(&engine, &scan);
    let purge = engine.prepare_purge(vec![vault.view.id.clone()]).unwrap();
    assert_eq!(purge.items[0].file_count, 1);
    let extra = home.join("cache/late.bin");
    fs::write(&extra, b"late approved cache").unwrap();
    extra_quarantine_operation(&engine, &vault, &extra);
    let result = execute(&engine, &purge, "frozen-purge");
    assert_eq!(result.items[0].status, "failed");
    assert_eq!(result.completed_bytes, "0");
    let current: StoredVault = engine.load("vault", &vault.view.id).unwrap();
    assert_eq!(current.members.len(), 2);
    assert!(current.members.iter().all(|m| m.isolated.exists()));
    assert_eq!(engine.history(None).unwrap().deleted_bytes, "0");
}

#[test]
fn frozen_restore_does_not_remap_remaining_members_to_wrong_paths() {
    let (_temp, engine, home) = fixture();
    let (scan, paths) = fixture_with_two_files(&engine, &home);
    let vault = quarantine_fixture(&engine, &scan);
    let restore = engine.prepare_restore(vec![vault.view.id.clone()]).unwrap();
    assert_eq!(restore.items[0].destination_count, 2);
    assert_eq!(restore.items[0].destination_preview.len(), 2);
    let first = &vault.members[0];
    let mut purge_one = Operation {
        id: id(),
        batch_id: vault.view.batch_id.clone(),
        item: vault.item.clone(),
        member: first.original.clone(),
        source: first.isolated.clone(),
        target: None,
        kind: "delete".into(),
        phase: "intent".into(),
        vault_id: Some(vault.view.id.clone()),
        reason: String::new(),
        source_identity: first.isolated_identity.clone(),
        applied_identity: None,
        target_parent: None,
        completed_at: None,
    };
    engine.apply_operation(&mut purge_one, "purge").unwrap();
    let result = execute(&engine, &restore, "stale-restore");
    assert_eq!(result.items[0].status, "failed");
    assert!(paths.iter().all(|p| !p.exists()));
    let remaining: StoredVault = engine.load("vault", &vault.view.id).unwrap();
    assert_eq!(remaining.members.len(), 1);
    assert!(remaining.members[0].isolated.exists());
}

#[test]
fn restore_rejects_replaced_target_parent_identity() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let vault = quarantine_fixture(&engine, &scan);
    let restore = engine.prepare_restore(vec![vault.view.id.clone()]).unwrap();
    fs::rename(file.parent().unwrap(), home.join("old-cache-directory")).unwrap();
    fs::create_dir(home.join("cache")).unwrap();
    let result = execute(&engine, &restore, "replaced-parent");
    assert_eq!(result.items[0].status, "failed");
    assert!(!file.exists());
    assert!(vault.members[0].isolated.exists());
}

#[test]
fn isolated_ctime_changes_invalidate_prepared_purge_and_restore() {
    let (_temp, engine, home) = fixture();
    let (scan, _) = seed(&engine, &home);
    let vault = quarantine_fixture(&engine, &scan);
    let purge = engine.prepare_purge(vec![vault.view.id.clone()]).unwrap();
    let file = &vault.members[0].isolated;
    let mode = fs::metadata(file).unwrap().permissions().mode();
    std::thread::sleep(std::time::Duration::from_millis(2));
    fs::set_permissions(file, fs::Permissions::from_mode(mode ^ 0o100)).unwrap();
    fs::set_permissions(file, fs::Permissions::from_mode(mode)).unwrap();
    let result = execute(&engine, &purge, "ctime-stale");
    assert_eq!(result.items[0].status, "failed");
    assert!(file.exists());
    assert!(
        !engine
            .prepare_restore(vec![vault.view.id.clone()])
            .unwrap()
            .items[0]
            .ready
    );
    assert_eq!(
        engine.list_vault().unwrap()[0].status,
        "needsReconciliation"
    );
    assert_eq!(engine.history(None).unwrap().deleted_bytes, "0");
}

#[test]
fn private_directory_symlinks_never_chmod_or_create_external_files() {
    use std::os::unix::fs::symlink;
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    fs::create_dir(&home).unwrap();
    let data = temp.path().join("data");
    fs::create_dir(&data).unwrap();
    let outside = temp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o705)).unwrap();
    symlink(&outside, data.join("Intents")).unwrap();
    assert!(Engine::new(data, home).is_err());
    assert_eq!(
        fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
        0o705
    );
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn replaced_private_intents_and_vault_directories_cannot_escape() {
    use std::os::unix::fs::symlink;
    for child in ["Intents", "Vault"] {
        let (temp, engine, home) = fixture();
        let (scan, file) = seed(&engine, &home);
        let plan = engine
            .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
            .unwrap();
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::remove_dir(engine.data_dir.join(child)).unwrap();
        symlink(&outside, engine.data_dir.join(child)).unwrap();
        let result = execute(&engine, &plan, &id());
        assert_eq!(result.items[0].status, "failed");
        assert!(file.exists());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }
}

#[test]
fn linked_ledger_is_refused_without_modifying_external_database() {
    use std::os::unix::fs::symlink;
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    fs::create_dir(&home).unwrap();
    let data = temp.path().join("data");
    fs::create_dir(&data).unwrap();
    let outside = temp.path().join("outside.sqlite");
    {
        let db = Connection::open(&outside).unwrap();
        db.execute("CREATE TABLE sentinel(value TEXT)", []).unwrap();
    }
    symlink(&outside, data.join("ledger.sqlite3")).unwrap();
    assert!(Engine::new(data, home).is_err());
    let db = Connection::open(outside).unwrap();
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name='documents'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn hardlinked_scan_entities_are_deduplicated_and_readonly() {
    let (_temp, engine, home) = fixture();
    let cache = home.join("Library/Caches/com.microsoft.VSCode/Cache");
    fs::create_dir_all(&cache).unwrap();
    let first = cache.join("one");
    let second = cache.join("two");
    fs::write(&first, b"hardlink").unwrap();
    fs::hard_link(&first, &second).unwrap();
    let scan = engine
        .scan(vec!["cache".into()], &AtomicBool::new(false))
        .unwrap();
    let item = scan.items.iter().find(|i| i.app_id == "vscode").unwrap();
    assert_eq!(item.file_count, 2);
    assert_eq!(item.size_bytes, "16");
    assert_eq!(
        item.allocated_bytes,
        (fs::metadata(&first).unwrap().blocks() * 512).to_string()
    );
    assert!(!item.ready);
    assert!(item.conditions.iter().any(|c| c.contains("硬链接")));
    let plan = engine
        .prepare_plan(&scan.id, vec![item.id.clone()], "delete")
        .unwrap();
    let result = execute(&engine, &plan, "hardlink-pending");
    assert_eq!(result.items[0].status, "pending");
    assert!(first.exists() && second.exists());
}

#[test]
fn new_hardlink_to_isolated_file_invalidates_restore_and_purge() {
    let (_temp, engine, home) = fixture();
    let (scan, _) = seed(&engine, &home);
    let vault = quarantine_fixture(&engine, &scan);
    let purge = engine.prepare_purge(vec![vault.view.id.clone()]).unwrap();
    let alias = home.join("user-alias");
    fs::hard_link(&vault.members[0].isolated, &alias).unwrap();
    let result = execute(&engine, &purge, "isolated-hardlink");
    assert_eq!(result.items[0].status, "failed");
    assert!(alias.exists());
    assert!(
        !engine
            .prepare_restore(vec![vault.view.id.clone()])
            .unwrap()
            .items[0]
            .ready
    );
}

#[test]
fn different_plan_cannot_reuse_an_existing_request_id() {
    let (_temp, engine, home) = fixture();
    let (scan, _) = seed(&engine, &home);
    let first = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
        .unwrap();
    execute(&engine, &first, "bound-request");
    let vault = engine.list_vault().unwrap();
    let second = engine.prepare_purge(vec![vault[0].id.clone()]).unwrap();
    let permit = engine.confirm_plan(&second.id, &second.digest).unwrap();
    assert!(engine
        .execute_plan(
            &second.id,
            &permit,
            "bound-request",
            &AtomicBool::new(false)
        )
        .is_err());
    assert_eq!(engine.list_vault().unwrap().len(), 1);
    assert_eq!(engine.history(None).unwrap().deleted_bytes, "0");
}

#[test]
fn missing_vault_content_is_not_counted_as_current_storage_or_deleted_success() {
    let (_temp, engine, home) = fixture();
    let (scan, _) = seed(&engine, &home);
    let vault = quarantine_fixture(&engine, &scan);
    fs::remove_file(&vault.members[0].isolated).unwrap();
    let view = engine.list_vault().unwrap();
    assert_eq!(view[0].status, "needsReconciliation");
    assert_eq!(view[0].size_bytes, "0");
    assert_eq!(engine.history(None).unwrap().current_vault_bytes, "0");
    assert_eq!(engine.history(None).unwrap().deleted_bytes, "0");
    assert!(!engine.prepare_purge(vec![vault.view.id]).unwrap().items[0].ready);
}

#[test]
fn expired_confirmation_performs_no_file_operation() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let plan = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "delete")
        .unwrap();
    let token = engine.confirm_plan(&plan.id, &plan.digest).unwrap();
    engine
        .db
        .lock()
        .unwrap()
        .execute(
            "UPDATE confirmations SET expires='2000-01-01T00:00:00Z' WHERE token=?1",
            [&token],
        )
        .unwrap();
    assert!(engine
        .execute_plan(&plan.id, &token, "expired", &AtomicBool::new(false))
        .is_err());
    assert!(file.exists());
    assert!(engine.history(None).unwrap().events.is_empty());
}

#[test]
fn interrupted_move_without_post_identity_is_pending_until_explicit_restore() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let member = Member::read(&file).unwrap();
    let target = engine.data_dir.join("DeleteStaging").join("unknown-move");
    let op = Operation {
        id: id(),
        batch_id: "unknown-batch".into(),
        item: scan.items[0].clone(),
        member: member.clone(),
        source: file.clone(),
        target: Some(target.clone()),
        kind: "delete".into(),
        phase: "intent".into(),
        vault_id: None,
        reason: String::new(),
        source_identity: Some(member.clone()),
        applied_identity: None,
        target_parent: None,
        completed_at: None,
    };
    engine.persist_intent(&op).unwrap();
    filesystem::move_no_clobber(&engine.home, &engine.data_dir, &file, &target, &member).unwrap();
    engine.recover_startup().unwrap();
    assert!(engine.history(None).unwrap().events.is_empty());
    let vault = engine.list_vault().unwrap();
    assert_eq!(vault[0].status, "needsReconciliation");
    let restore = engine.prepare_restore(vec![vault[0].id.clone()]).unwrap();
    assert!(restore.items[0].ready);
    let result = execute(&engine, &restore, "manual-recovery");
    assert_eq!(result.items[0].status, "restored");
    assert_eq!(fs::read(&file).unwrap(), b"fixture cache");
    assert!(engine.recover_startup().unwrap().is_empty());
    assert_eq!(engine.history(None).unwrap().deleted_bytes, "0");
}

#[test]
fn non_utf8_descendant_is_explicitly_partial_and_never_executable() {
    use std::os::unix::ffi::OsStringExt;
    let (_temp, engine, home) = fixture();
    let cache = home.join("Library/Caches/com.microsoft.VSCode/Cache");
    fs::create_dir_all(&cache).unwrap();
    fs::write(cache.join("normal"), b"normal").unwrap();
    let invalid = cache.join(std::ffi::OsString::from_vec(vec![b'x', 0xff]));
    if let Err(error) = fs::write(&invalid, b"non-utf8") {
        assert!(matches!(
            error.raw_os_error(),
            Some(libc::EPERM | libc::EINVAL | libc::EILSEQ)
        ));
        assert!(!invalid.exists());
        eprintln!("当前文件系统拒绝非法 UTF-8 名称，未创建测试文件；支持此名称的文件系统会继续验证实际 partial 分支：{error}");
        return;
    }
    let scan = engine
        .scan(vec!["cache".into()], &AtomicBool::new(false))
        .unwrap();
    let item = scan.items.iter().find(|i| i.app_id == "vscode").unwrap();
    assert!(!item.ready);
    assert!(item.conditions.iter().any(|c| c.contains("无损表示")));
    assert_eq!(scan.coverage[0].status, "partial");
    assert_eq!(fs::read(invalid).unwrap(), b"non-utf8");
}

#[test]
fn later_intent_failure_preserves_completed_bytes_events_and_vault_members() {
    let (_temp, engine, home) = fixture();
    let (scan, paths) = fixture_with_two_files(&engine, &home);
    let plan = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
        .unwrap();
    engine.db.lock().unwrap().execute_batch("CREATE TRIGGER fail_second_intent BEFORE INSERT ON documents WHEN NEW.kind='operations' AND json_extract(NEW.payload,'$.source') LIKE '%/second.bin' BEGIN SELECT RAISE(ABORT,'injected second intent failure'); END;").unwrap();
    let result = execute(&engine, &plan, "partial-intent-failure");
    assert_eq!(result.status, "partial");
    assert_eq!(result.items[0].status, "partial");
    assert_eq!(result.completed_bytes, "13");
    assert_eq!(result.items[0].file_count, 1);
    assert!(!paths[0].exists());
    assert!(paths[1].exists());
    let history = engine.history(None).unwrap();
    assert_eq!(history.quarantined_bytes, "13");
    assert_eq!(history.deleted_bytes, "0");
    assert_eq!(history.events.len(), 1);
    assert_eq!(history.current_vault_bytes, "13");
    assert_eq!(engine.list_vault().unwrap()[0].file_count, 1);
}

#[test]
fn dangling_restore_target_is_a_conflict_and_rename_preserves_the_link() {
    use std::os::unix::fs::symlink;
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let vault = quarantine_fixture(&engine, &scan);
    let missing = home.join("missing-target");
    symlink(&missing, &file).unwrap();
    assert!(!file.exists());
    assert!(fs::symlink_metadata(&file)
        .unwrap()
        .file_type()
        .is_symlink());
    let default = engine.prepare_restore(vec![vault.view.id.clone()]).unwrap();
    assert!(!default.items[0].ready);
    let renamed = engine
        .prepare_restore_with_rename(vec![vault.view.id.clone()], true)
        .unwrap();
    assert!(renamed.items[0].ready);
    assert!(renamed.items[0].destination_preview[0].contains("澄清恢复"));
    let result = execute(&engine, &renamed, "dangling-link-rename");
    assert_eq!(result.items[0].status, "restored");
    assert_eq!(fs::read_link(&file).unwrap(), missing);
    assert_eq!(
        fs::read(file.parent().unwrap().join("sample (澄清恢复 1).bin")).unwrap(),
        b"fixture cache"
    );
}

#[test]
fn recovered_move_uses_persisted_yesterday_completion_time_for_period_totals() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let member = Member::read(&file).unwrap();
    let target = engine.vault_dir.join("yesterday").join("member");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    let completed = chrono::Local::now()
        .date_naive()
        .pred_opt()
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_local_timezone(chrono::Local)
        .earliest()
        .unwrap()
        .with_timezone(&Utc)
        .to_rfc3339();
    let mut op = Operation {
        id: id(),
        batch_id: "historical-batch".into(),
        item: scan.items[0].clone(),
        member: member.clone(),
        source: file.clone(),
        target: Some(target.clone()),
        kind: "quarantine".into(),
        phase: "intent".into(),
        vault_id: Some("yesterday".into()),
        reason: String::new(),
        source_identity: Some(member.clone()),
        applied_identity: None,
        target_parent: None,
        completed_at: None,
    };
    engine.persist_intent(&op).unwrap();
    filesystem::move_no_clobber(&engine.home, &engine.data_dir, &file, &target, &member).unwrap();
    op.applied_identity = Some(engine.current_member(&target).unwrap());
    op.target_parent =
        Some(filesystem::directory_identity(&engine.data_dir, target.parent().unwrap()).unwrap());
    op.completed_at = Some(completed.clone());
    op.phase = "applied".into();
    engine.save("operations", &op.id, &op).unwrap();
    let data = engine.data_dir.clone();
    drop(engine);
    let reopened = Engine::new(data, home).unwrap();
    reopened.recover_startup().unwrap();
    let all = reopened.history(None).unwrap();
    assert_eq!(all.events.len(), 1);
    assert_eq!(all.events[0].occurred_at, completed);
    assert_eq!(reopened.list_vault().unwrap()[0].isolated_at, completed);
    assert_eq!(all.quarantined_bytes, "13");
    assert_eq!(reopened.history(Some(1)).unwrap().quarantined_bytes, "0");
    assert_eq!(reopened.history(Some(7)).unwrap().quarantined_bytes, "13");
}

#[test]
fn complete_identity_without_persisted_completion_time_does_not_invent_event_date() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let member = Member::read(&file).unwrap();
    let target = engine.vault_dir.join("legacy-no-time").join("member");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    let mut op = Operation {
        id: id(),
        batch_id: "legacy-batch".into(),
        item: scan.items[0].clone(),
        member: member.clone(),
        source: file.clone(),
        target: Some(target.clone()),
        kind: "quarantine".into(),
        phase: "intent".into(),
        vault_id: Some("legacy-no-time".into()),
        reason: String::new(),
        source_identity: Some(member.clone()),
        applied_identity: None,
        target_parent: None,
        completed_at: None,
    };
    engine.persist_intent(&op).unwrap();
    filesystem::move_no_clobber(&engine.home, &engine.data_dir, &file, &target, &member).unwrap();
    op.applied_identity = Some(engine.current_member(&target).unwrap());
    op.target_parent =
        Some(filesystem::directory_identity(&engine.data_dir, target.parent().unwrap()).unwrap());
    op.phase = "moved".into();
    engine.save("operations", &op.id, &op).unwrap();
    engine.recover_startup().unwrap();
    assert!(engine.history(None).unwrap().events.is_empty());
    assert_eq!(
        engine.list_vault().unwrap()[0].status,
        "needsReconciliation"
    );
    assert!(target.exists());
}
