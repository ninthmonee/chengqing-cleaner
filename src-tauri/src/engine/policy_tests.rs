use super::tests::{execute, fixture, quarantine_fixture, seed};
use super::*;

fn pending_model(engine: &Engine, home: &Path) -> ScanResult {
    let folder = home.join(".ollama/models");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("weights"), b"model fixture").unwrap();
    engine
        .scan(vec!["models".into()], &AtomicBool::new(false))
        .unwrap()
}
fn save_pending(engine: &Engine, scan: &ScanResult, request: &str) -> Plan {
    let plan = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
        .unwrap();
    let result = execute(engine, &plan, request);
    assert_eq!(result.items[0].status, "pending");
    plan
}

#[test]
fn protections_are_derived_from_trusted_snapshot_and_are_idempotent() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let revision = engine.policy_revision().unwrap();
    assert!(engine.protect_item(&scan.id, "unknown", "path").is_err());
    assert!(engine
        .protect_item("unknown", &scan.items[0].id, "path")
        .is_err());
    assert!(engine
        .protect_item(&scan.id, &scan.items[0].id, "shell")
        .is_err());
    let first = engine
        .protect_item(&scan.id, &scan.items[0].id, "path")
        .unwrap();
    let second = engine
        .protect_item(&scan.id, &scan.items[0].id, "path")
        .unwrap();
    assert_eq!(first, second);
    assert_eq!(first.len(), 1);
    assert_eq!(Path::new(&first[0].value), file.parent().unwrap());
    assert_eq!(engine.policy_revision().unwrap(), revision + 1);
    engine.remove_protection("missing").unwrap();
    assert_eq!(engine.policy_revision().unwrap(), revision + 1);
}

#[test]
fn protection_matching_is_component_bounded_unicode_normalized_and_app_exact() {
    let protection = Protection {
        id: id(),
        kind: "path".into(),
        value: "/Users/person/Cache/Café".into(),
        label: "保留路径".into(),
        created_at: now(),
    };
    assert!(Engine::protection_reason(
        &[protection.clone()],
        "app",
        Path::new("/Users/person/cache/cafe\u{301}/child.bin")
    )
    .is_some());
    assert!(Engine::protection_reason(
        &[protection.clone()],
        "app",
        Path::new("/Users/person/Cache/Café2/child.bin")
    )
    .is_none());
    assert!(Engine::protection_reason(
        &[protection],
        "app",
        Path::new("/Users/person/Cache2/Café/child.bin")
    )
    .is_none());
    let app = Protection {
        id: id(),
        kind: "app".into(),
        value: "com.vendor.editor".into(),
        label: "Editor".into(),
        created_at: now(),
    };
    assert!(
        Engine::protection_reason(&[app.clone()], "com.vendor.editor", Path::new("/any/path"))
            .is_some()
    );
    assert!(Engine::protection_reason(
        &[app.clone()],
        "com.vendor.editor.helper",
        Path::new("/any/path")
    )
    .is_none());
    assert!(
        Engine::protection_reason(&[app], "com.vendor.other", Path::new("/any/path")).is_none()
    );
}

#[test]
fn protection_changes_invalidate_old_confirmation_even_after_removal() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let plan = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "delete")
        .unwrap();
    let token = engine.confirm_plan(&plan.id, &plan.digest).unwrap();
    let protections = engine
        .protect_item(&scan.id, &scan.items[0].id, "path")
        .unwrap();
    assert!(engine
        .execute_plan(
            &plan.id,
            &token,
            "protected-old-plan",
            &AtomicBool::new(false)
        )
        .is_err());
    assert!(file.exists());
    engine.remove_protection(&protections[0].id).unwrap();
    assert!(engine
        .execute_plan(
            &plan.id,
            &token,
            "removed-still-old-plan",
            &AtomicBool::new(false)
        )
        .is_err());
    assert!(engine.confirm_plan(&plan.id, &plan.digest).is_err());
    assert!(engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "delete")
        .is_err());
    assert!(file.exists());
    assert!(engine.history(None).unwrap().events.is_empty());
    let (fresh, _) = seed(&engine, &home);
    let fresh_plan = engine
        .prepare_plan(&fresh.id, vec![fresh.items[0].id.clone()], "quarantine")
        .unwrap();
    assert_eq!(
        execute(&engine, &fresh_plan, "new-explicit-plan").items[0].status,
        "quarantined"
    );
}

#[test]
fn protections_survive_engine_restart_without_changing_source_files() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let entries = engine
        .protect_item(&scan.id, &scan.items[0].id, "app")
        .unwrap();
    let revision = engine.policy_revision().unwrap();
    let data = engine.data_dir.clone();
    drop(engine);
    let reopened = Engine::new(data, home).unwrap();
    assert_eq!(reopened.list_protections().unwrap(), entries);
    assert_eq!(reopened.policy_revision().unwrap(), revision);
    assert!(reopened.is_protected("fixture", &file).unwrap().is_some());
    assert_eq!(fs::read(file).unwrap(), b"fixture cache");
}

#[test]
fn policy_mutation_and_revision_are_atomic_when_database_write_fails() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let before = engine.policy_revision().unwrap();
    engine.db.lock().unwrap().execute_batch("CREATE TRIGGER fail_policy_revision BEFORE UPDATE ON cleaner_policy_meta BEGIN SELECT RAISE(ABORT,'injected policy revision failure'); END;").unwrap();
    assert!(engine
        .protect_item(&scan.id, &scan.items[0].id, "path")
        .is_err());
    assert!(engine.list_protections().unwrap().is_empty());
    assert_eq!(engine.policy_revision().unwrap(), before);
    assert!(file.exists());
}

#[test]
fn unreadable_policy_fails_closed_before_any_file_change() {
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
        .execute("DROP TABLE cleaner_protections", [])
        .unwrap();
    let result = engine
        .execute_plan(
            &plan.id,
            &token,
            "policy-unavailable",
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_eq!(result.items[0].status, "failed");
    assert!(file.exists());
    assert!(engine.list::<LedgerEvent>("events").unwrap().is_empty());
}

#[test]
fn policy_updates_use_the_same_gate_as_file_execution() {
    let (_temp, engine, home) = fixture();
    let (scan, _) = seed(&engine, &home);
    let guard = engine.write_lock.lock().unwrap();
    let clone = engine.clone();
    let scan_id = scan.id.clone();
    let item_id = scan.items[0].id.clone();
    let (send, receive) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        send.send(clone.protect_item(&scan_id, &item_id, "path"))
            .unwrap();
    });
    assert!(matches!(
        receive.recv_timeout(std::time::Duration::from_millis(40)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    assert!(engine.list_protections().unwrap().is_empty());
    drop(guard);
    assert_eq!(
        receive
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap()
            .unwrap()
            .len(),
        1
    );
    worker.join().unwrap();
}

#[test]
fn protected_original_location_blocks_purge_but_keeps_restore_available() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let vault = quarantine_fixture(&engine, &scan);
    engine
        .protect_item(&scan.id, &scan.items[0].id, "path")
        .unwrap();
    let purge = engine.prepare_purge(vec![vault.view.id.clone()]).unwrap();
    assert!(!purge.items[0].ready);
    assert!(purge.items[0].reason.contains("永久保留"));
    let result = execute(&engine, &purge, "protected-purge");
    assert_eq!(result.items[0].status, "pending");
    assert!(vault.members[0].isolated.exists());
    let member = &vault.members[0];
    let mut op = Operation {
        id: id(),
        batch_id: vault.view.batch_id.clone(),
        item: vault.item.clone(),
        member: member.original.clone(),
        source: member.isolated.clone(),
        target: None,
        kind: "delete".into(),
        phase: "intent".into(),
        vault_id: Some(vault.view.id.clone()),
        reason: String::new(),
        source_identity: member.isolated_identity.clone(),
        applied_identity: None,
        target_parent: None,
        completed_at: None,
    };
    assert!(engine.apply_operation(&mut op, "purge").is_err());
    assert!(member.isolated.exists());
    let restore = engine.prepare_restore(vec![vault.view.id]).unwrap();
    assert!(restore.items[0].ready);
    assert_eq!(
        execute(&engine, &restore, "protected-restoration").items[0].status,
        "restored"
    );
    assert_eq!(fs::read(file).unwrap(), b"fixture cache");
    assert_eq!(engine.history(None).unwrap().deleted_bytes, "0");
}

#[test]
fn cancelled_pending_is_stable_across_snapshots_restart_and_new_explicit_intent() {
    let (_temp, engine, home) = fixture();
    let first = pending_model(&engine, &home);
    save_pending(&engine, &first, "first-model-plan");
    let second = pending_model(&engine, &home);
    save_pending(&engine, &second, "second-model-plan");
    assert_ne!(first.id, second.id);
    assert_eq!(engine.pending_items().unwrap().len(), 1);
    assert!(engine
        .cancel_pending(&first.id, &first.items[0].id)
        .unwrap()
        .is_empty());
    assert_eq!(engine.history(None).unwrap().pending_count, 0);
    assert_eq!(engine.history(None).unwrap().batches.len(), 2);
    let data = engine.data_dir.clone();
    drop(engine);
    let reopened = Engine::new(data, home.clone()).unwrap();
    assert!(reopened.pending_items().unwrap().is_empty());
    let new = pending_model(&reopened, &home);
    save_pending(&reopened, &new, "new-explicit-model-intent");
    assert_eq!(reopened.pending_items().unwrap().len(), 1);
    assert_eq!(
        fs::read(home.join(".ollama/models/weights")).unwrap(),
        b"model fixture"
    );
}

#[test]
fn cancellation_also_invalidates_prepared_but_not_yet_executed_old_plan() {
    let (_temp, engine, home) = fixture();
    let scan = pending_model(&engine, &home);
    save_pending(&engine, &scan, "existing-pending");
    let prepared = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
        .unwrap();
    let token = engine.confirm_plan(&prepared.id, &prepared.digest).unwrap();
    engine.cancel_pending(&scan.id, &scan.items[0].id).unwrap();
    let before = engine.history(None).unwrap().batches.len();
    assert!(engine
        .execute_plan(
            &prepared.id,
            &token,
            "late-submission-of-old-plan",
            &AtomicBool::new(false)
        )
        .is_err());
    assert_eq!(engine.history(None).unwrap().batches.len(), before);
    assert!(engine.pending_items().unwrap().is_empty());
    let new = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "quarantine")
        .unwrap();
    assert_eq!(
        execute(&engine, &new, "explicitly-renewed-plan").pending_count,
        1
    );
    assert_eq!(engine.pending_items().unwrap().len(), 1);
}

#[test]
fn pending_recheck_is_readonly_new_snapshot_and_never_reactivates_cancelled_intent() {
    let (_temp, engine, home) = fixture();
    let scan = pending_model(&engine, &home);
    save_pending(&engine, &scan, "pending-for-recheck");
    engine.cancel_pending(&scan.id, &scan.items[0].id).unwrap();
    let rechecked = engine.recheck_pending(&scan.id, &scan.items[0].id).unwrap();
    assert_ne!(rechecked.id, scan.id);
    assert!(rechecked.items.iter().all(|item| !item.ready));
    assert!(engine.pending_items().unwrap().is_empty());
    assert!(engine.history(None).unwrap().events.is_empty());
    assert_eq!(engine.history(None).unwrap().batches.len(), 1);
    assert_eq!(
        fs::read(home.join(".ollama/models/weights")).unwrap(),
        b"model fixture"
    );
    let cancelled = engine
        .recheck_pending_with_cancel(&scan.id, &scan.items[0].id, &AtomicBool::new(true))
        .unwrap();
    assert!(cancelled.cancelled);
    assert!(engine.pending_items().unwrap().is_empty());
}

#[test]
fn legacy_plan_and_manifest_without_policy_revision_require_new_review() {
    let (_temp, engine, home) = fixture();
    let (scan, file) = seed(&engine, &home);
    let plan = engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "delete")
        .unwrap();
    let mut stored: serde_json::Value = serde_json::from_str(
        &engine
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT payload FROM documents WHERE kind='plans' AND id=?1",
                [&plan.id],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
    )
    .unwrap();
    stored.as_object_mut().unwrap().remove("policy_revision");
    engine
        .db
        .lock()
        .unwrap()
        .execute(
            "UPDATE documents SET payload=?1 WHERE kind='plans' AND id=?2",
            params![stored.to_string(), plan.id],
        )
        .unwrap();
    assert!(engine.confirm_plan(&plan.id, &plan.digest).is_err());
    let mut manifest: serde_json::Value = serde_json::from_str(
        &engine
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT payload FROM documents WHERE kind='manifests' AND id=?1",
                [&scan.items[0].manifest_id],
                |row| row.get::<_, String>(0),
            )
            .unwrap(),
    )
    .unwrap();
    for name in [
        "policy_revision",
        "rule_id",
        "rule_version",
        "exclusions",
        "includes",
        "app_id",
    ] {
        manifest.as_object_mut().unwrap().remove(name);
    }
    engine
        .db
        .lock()
        .unwrap()
        .execute(
            "UPDATE documents SET payload=?1 WHERE kind='manifests' AND id=?2",
            params![manifest.to_string(), scan.items[0].manifest_id],
        )
        .unwrap();
    assert!(engine
        .prepare_plan(&scan.id, vec![scan.items[0].id.clone()], "delete")
        .is_err());
    assert!(engine
        .protect_item(&scan.id, &scan.items[0].id, "path")
        .is_ok());
    assert!(file.exists());
}
