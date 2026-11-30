mod brew;
mod engine;
mod instance;
mod measurements;
mod metrics;
mod models;
mod ownership;
mod services;
mod storage;

use engine::Engine;
use measurements::Measurements;
use models::*;
use serde::Serialize;
use services::{
    AdviceContext, AdviceResult, ConnectionTestResult, SaveProviderRequest, SettingsService,
    SettingsSnapshot, TestProviderRequest,
};
use std::{
    collections::{HashMap, HashSet},
    fs::OpenOptions,
    io::Write,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};
use tauri::{Emitter, Manager, State, WebviewWindow};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanStatus {
    id: String,
    status: String,
    phase: String,
    result: Option<ScanResult>,
    error: Option<String>,
}
struct ScanJob {
    owner: String,
    cancel: Arc<AtomicBool>,
    view: ScanStatus,
}
struct AppState {
    engine: Engine,
    settings: Arc<SettingsService>,
    metrics: Arc<Mutex<metrics::Metrics>>,
    measurements: Arc<Measurements>,
    home: PathBuf,
    scans: Arc<Mutex<HashMap<String, ScanJob>>>,
    busy: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    write_owner: Arc<Mutex<Option<String>>>,
    plan_owners: Mutex<HashMap<String, String>>,
    startup_notices: Vec<String>,
    storage: Arc<storage::StorageService>,
    inspecting: Arc<AtomicBool>,
    inspection_cancel: Arc<AtomicBool>,
    _instance_lock: instance::InstanceLock,
}
struct BusyGuard(Arc<AtomicBool>);
impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}
struct WriteOwnerGuard(Arc<Mutex<Option<String>>>);
impl Drop for WriteOwnerGuard {
    fn drop(&mut self) {
        if let Ok(mut owner) = self.0.lock() {
            *owner = None;
        }
    }
}
fn acquire(busy: &Arc<AtomicBool>) -> Result<BusyGuard, String> {
    busy.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .map_err(|_| "已有检查或文件处理正在进行，请完成或取消后再试".to_string())?;
    Ok(BusyGuard(busy.clone()))
}
fn main_only(window: &WebviewWindow) -> Result<(), String> {
    if window.label() == "main" {
        Ok(())
    } else {
        Err("此操作仅可在完整窗口中执行".into())
    }
}
fn known_window(window: &WebviewWindow) -> Result<(), String> {
    if ["main", "tray"].contains(&window.label()) {
        Ok(())
    } else {
        Err("未知窗口来源".into())
    }
}
fn bind_plan(state: &AppState, window: &WebviewWindow, plan: &Plan) -> Result<(), String> {
    state
        .plan_owners
        .lock()
        .map_err(|_| "方案状态不可用")?
        .insert(plan.id.clone(), window.label().into());
    Ok(())
}
fn owned_plan(state: &AppState, window: &WebviewWindow, id: &str) -> Result<(), String> {
    known_window(window)?;
    if state
        .plan_owners
        .lock()
        .map_err(|_| "方案状态不可用")?
        .get(id)
        .is_some_and(|owner| owner == window.label())
    {
        Ok(())
    } else {
        Err("方案不属于当前窗口，请重新审阅".into())
    }
}
fn join_error(error: impl std::fmt::Display) -> String {
    format!("后台任务未能完成：{error}")
}

fn run_scan_safely(
    scan: impl FnOnce() -> Result<ScanResult, String>,
) -> Result<ScanResult, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(scan))
        .unwrap_or_else(|_| Err("扫描异常中断，未完成的范围不计入扫描结果".into()))
}

#[tauri::command]
async fn get_overview(
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Result<metrics::Overview, String> {
    known_window(&window)?;
    let metrics = state.metrics.clone();
    let home = state.home.clone();
    let notices = if window.label() == "main" {
        state.startup_notices.clone()
    } else {
        Vec::new()
    };
    tauri::async_runtime::spawn_blocking(move || {
        let mut overview = metrics
            .lock()
            .map_err(|_| "系统状态不可用".to_string())?
            .read(&home)?;
        overview.startup_notices = notices;
        Ok(overview)
    })
    .await
    .map_err(join_error)?
}
#[tauri::command]
fn get_scopes(
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Result<Vec<ScopeOption>, String> {
    known_window(&window)?;
    Ok(state.engine.scope_options())
}

#[tauri::command]
fn start_scan(
    window: WebviewWindow,
    state: State<'_, AppState>,
    scope_ids: Vec<String>,
    source: Option<String>,
) -> Result<String, String> {
    known_window(&window)?;
    if source.is_some_and(|source| source != window.label()) {
        return Err("扫描来源不匹配".into());
    }
    if scope_ids.is_empty() || scope_ids.len() > 10 {
        return Err("请选择有效的检查范围".into());
    }
    if window.label() == "tray"
        && scope_ids
            .iter()
            .any(|id| !["cache", "browser", "dev"].contains(&id.as_str()))
    {
        return Err("菜单栏只允许检查可重建缓存".into());
    }
    queue_scan(&window, &state, scope_ids, None)
}
fn queue_scan(
    window: &WebviewWindow,
    state: &AppState,
    scope_ids: Vec<String>,
    pending: Option<(String, String)>,
) -> Result<String, String> {
    let guard = acquire(&state.busy)?;
    let id = uuid::Uuid::new_v4().to_string();
    let cancel = Arc::new(AtomicBool::new(false));
    let view = ScanStatus {
        id: id.clone(),
        status: "running".into(),
        phase: "正在枚举所选范围，采集文件与归属证据…".into(),
        result: None,
        error: None,
    };
    let scans = state.scans.clone();
    {
        let mut map = scans.lock().map_err(|_| "扫描状态不可用")?;
        if map.len() > 50 {
            map.retain(|_, job| job.view.status == "running");
        }
        map.insert(
            id.clone(),
            ScanJob {
                owner: window.label().into(),
                cancel: cancel.clone(),
                view,
            },
        );
    }
    let engine = state.engine.clone();
    let task_id = id.clone();
    let app = window.app_handle().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let result = run_scan_safely(|| match pending {
            Some((snapshot, item)) => engine.recheck_pending_with_cancel(&snapshot, &item, &cancel),
            None => engine.scan(scope_ids, &cancel),
        });
        if let Ok(mut scans) = scans.lock() {
            if let Some(job) = scans.get_mut(&task_id) {
                match result {
                    Ok(result) => {
                        job.view.status = if result.cancelled {
                            "cancelled"
                        } else {
                            "complete"
                        }
                        .into();
                        job.view.phase = format!("已检查 {} 类内容", result.items.len());
                        job.view.result = Some(result);
                    }
                    Err(error) => {
                        job.view.status = "failed".into();
                        job.view.phase = "扫描未完成".into();
                        job.view.error = Some(error);
                    }
                }
            }
        }
        let _ = app.emit("scan-updated", &task_id);
    });
    Ok(id)
}
#[tauri::command]
fn get_scan_status(
    window: WebviewWindow,
    state: State<'_, AppState>,
    task_id: String,
) -> Result<ScanStatus, String> {
    known_window(&window)?;
    let scans = state.scans.lock().map_err(|_| "扫描状态不可用")?;
    let job = scans.get(&task_id).ok_or("扫描任务不存在")?;
    if job.owner != window.label() {
        return Err("扫描任务不属于当前窗口".into());
    }
    Ok(job.view.clone())
}
#[tauri::command]
fn cancel_scan(
    window: WebviewWindow,
    state: State<'_, AppState>,
    task_id: String,
) -> Result<(), String> {
    known_window(&window)?;
    let scans = state.scans.lock().map_err(|_| "扫描状态不可用")?;
    let job = scans.get(&task_id).ok_or("扫描任务不存在")?;
    if job.owner != window.label() {
        return Err("扫描任务不属于当前窗口".into());
    }
    job.cancel.store(true, Ordering::SeqCst);
    Ok(())
}
#[tauri::command]
async fn prepare_plan(
    window: WebviewWindow,
    state: State<'_, AppState>,
    snapshot_id: String,
    item_ids: Vec<String>,
    method: String,
) -> Result<Plan, String> {
    known_window(&window)?;
    let engine = state.engine.clone();
    let tray = window.label() == "tray";
    let plan = tauri::async_runtime::spawn_blocking(move || {
        if tray {
            if method != "quarantine" {
                return Err("菜单栏只允许隔离缓存".into());
            }
            for id in &item_ids {
                let item = engine.get_item(&snapshot_id, id)?;
                if item.category != "cache" || !item.ready || item.recommendation != "clean" {
                    return Err("菜单栏只允许处理已验证的可重建缓存".into());
                }
            }
        }
        engine.prepare_plan(&snapshot_id, item_ids, &method)
    })
    .await
    .map_err(join_error)??;
    bind_plan(&state, &window, &plan)?;
    Ok(plan)
}
#[tauri::command]
async fn prepare_restore(
    window: WebviewWindow,
    state: State<'_, AppState>,
    vault_ids: Vec<String>,
    rename_conflicts: Option<bool>,
) -> Result<Plan, String> {
    main_only(&window)?;
    let engine = state.engine.clone();
    let plan = tauri::async_runtime::spawn_blocking(move || {
        if rename_conflicts.unwrap_or(false) {
            engine.prepare_restore_with_rename(vault_ids, true)
        } else {
            engine.prepare_restore(vault_ids)
        }
    })
    .await
    .map_err(join_error)??;
    bind_plan(&state, &window, &plan)?;
    Ok(plan)
}
#[tauri::command]
async fn prepare_purge(
    window: WebviewWindow,
    state: State<'_, AppState>,
    vault_ids: Vec<String>,
) -> Result<Plan, String> {
    main_only(&window)?;
    let engine = state.engine.clone();
    let plan = tauri::async_runtime::spawn_blocking(move || engine.prepare_purge(vault_ids))
        .await
        .map_err(join_error)??;
    bind_plan(&state, &window, &plan)?;
    Ok(plan)
}
#[tauri::command]
async fn confirm_plan(
    window: WebviewWindow,
    state: State<'_, AppState>,
    plan_id: String,
    digest: String,
) -> Result<Option<String>, String> {
    owned_plan(&state, &window, &plan_id)?;
    let engine = state.engine.clone();
    let id = plan_id.clone();
    let plan = tauri::async_runtime::spawn_blocking(move || engine.get_plan(&id))
        .await
        .map_err(join_error)??;
    if plan.digest != digest {
        return Err("方案内容已变化，请重新审阅".into());
    }
    if window.label() == "tray" && plan.method != "quarantine" {
        return Err("菜单栏没有此处理权限".into());
    }
    let method = match plan.method.as_str() {
        "delete" => "永久删除",
        "purge" => "彻底清除隔离内容",
        "restore" => "恢复文件",
        _ => "移入隔离区",
    };
    let names = plan
        .items
        .iter()
        .take(10)
        .map(|item| {
            format!(
                "• {} · {}（{} 个文件）",
                item.app_name, item.name, item.file_count
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let boundary = if ["delete", "purge"].contains(&plan.method.as_str()) {
        "此操作无法通过隔离区恢复。"
    } else if plan.method == "restore" {
        "恢复不会覆盖已有同名文件。"
    } else {
        "同盘隔离仍占空间，可在隔离区尝试恢复。"
    };
    let omitted = if plan.items.len() > 10 {
        format!(
            "\n另有 {} 类内容，完整范围以审阅清单为准。",
            plan.items.len() - 10
        )
    } else {
        String::new()
    };
    let destinations = if plan.method == "restore" {
        let paths = plan
            .items
            .iter()
            .flat_map(|item| item.destination_preview.iter())
            .take(5)
            .map(|path| format!("→ {}", path.escape_debug()))
            .collect::<Vec<_>>();
        let count: u64 = plan.items.iter().map(|item| item.destination_count).sum();
        let remainder = count.saturating_sub(paths.len() as u64);
        let more = if remainder > 0 {
            format!("\n另有 {remainder} 个目标，将按所审阅的固定方案恢复。")
        } else {
            String::new()
        };
        format!(
            "\n\n恢复目标（特殊字符以转义形式显示）：\n{}{more}",
            paths.join("\n")
        )
    } else {
        String::new()
    };
    let message=format!("{method}\n\n{names}{omitted}\n\n共 {} 类内容，{} 字节；{} 项可处理，{} 项保留待处理。{destinations}\n\n{boundary}\n执行前会再次核对文件身份和当前条件。",plan.items.len(),plan.total_bytes,plan.ready_count,plan.pending_count);
    let app = window.app_handle().clone();
    let approved = tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .message(message)
            .title("澄清 · 确认处理范围")
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom(
                "确认本次方案".into(),
                "取消".into(),
            ))
            .blocking_show()
    })
    .await
    .map_err(join_error)?;
    if !approved {
        return Ok(None);
    }
    let engine = state.engine.clone();
    tauri::async_runtime::spawn_blocking(move || engine.confirm_plan(&plan_id, &digest).map(Some))
        .await
        .map_err(join_error)?
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExecutionReply {
    #[serde(flatten)]
    result: ExecutionResult,
    net_change_bytes: Option<String>,
    measurement_warning: Option<String>,
}
#[tauri::command]
async fn execute_plan(
    window: WebviewWindow,
    state: State<'_, AppState>,
    plan_id: String,
    confirmation: String,
    request_id: String,
) -> Result<ExecutionReply, String> {
    owned_plan(&state, &window, &plan_id)?;
    let guard = acquire(&state.busy)?;
    state.stop.store(false, Ordering::SeqCst);
    *state.write_owner.lock().map_err(|_| "执行状态不可用")? = Some(window.label().into());
    let engine = state.engine.clone();
    let stop = state.stop.clone();
    let measurements = state.measurements.clone();
    let home = state.home.clone();
    let write_owner = state.write_owner.clone();
    let reply = tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let _owner = WriteOwnerGuard(write_owner);
        let before = metrics::disk_space(&home).ok().map(|(_, free)| free);
        let before_at = chrono::Utc::now().to_rfc3339();
        use std::os::unix::fs::MetadataExt;
        let volume_id = std::fs::metadata(&home).ok().map(|metadata| metadata.dev());
        let before_events: HashSet<_> = engine
            .history(None)?
            .events
            .into_iter()
            .filter(|e| e.kind == "delete" && e.status == "success")
            .map(|e| e.id)
            .collect();
        let result = engine.execute_plan(&plan_id, &confirmation, &request_id, &stop)?;
        let mut warning = None;
        let net = if ["delete", "purge"].contains(&result.method.as_str()) {
            match (
                before,
                metrics::disk_space(&home).ok(),
                engine.history(None),
            ) {
                (Some(before), Some((_, after)), Ok(history)) => {
                    let events = history
                        .events
                        .into_iter()
                        .filter(|e| {
                            e.kind == "delete"
                                && e.status == "success"
                                && !before_events.contains(&e.id)
                        })
                        .map(|e| e.id)
                        .collect::<Vec<_>>();
                    let observation = measurements::Observation {
                        before_available: before,
                        after_available: after,
                        before_at,
                        after_at: chrono::Utc::now().to_rfc3339(),
                        volume_id: volume_id
                            .map(|id| id.to_string())
                            .unwrap_or_else(|| "unknown".into()),
                    };
                    let volume_unchanged = volume_id.is_some()
                        && std::fs::metadata(&home).ok().map(|m| m.dev()) == volume_id;
                    let measurement = if volume_unchanged {
                        measurements.record(&request_id, observation, &events)
                    } else {
                        Err("磁盘卷已变化，空间测量不计入汇总".into())
                    };
                    match measurement {
                        Ok(net) => net,
                        Err(error) => {
                            warning = Some(error);
                            None
                        }
                    }
                }
                _ => {
                    warning = Some("文件结果已记录，但磁盘容量测量未完成".into());
                    None
                }
            }
        } else {
            None
        };
        Ok::<_, String>(ExecutionReply {
            result,
            net_change_bytes: net,
            measurement_warning: warning,
        })
    })
    .await
    .map_err(join_error);
    let _ = window.app_handle().emit("ledger-changed", ());
    reply?
}
#[tauri::command]
fn stop_execution(window: WebviewWindow, state: State<'_, AppState>) -> Result<(), String> {
    known_window(&window)?;
    let owner = state.write_owner.lock().map_err(|_| "执行状态不可用")?;
    if owner.is_none() || (window.label() != "main" && owner.as_deref() != Some(window.label())) {
        return Err("当前窗口没有可停止的文件处理".into());
    }
    state.stop.store(true, Ordering::SeqCst);
    Ok(())
}
#[tauri::command]
async fn list_vault(
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Result<Vec<VaultEntry>, String> {
    main_only(&window)?;
    let engine = state.engine.clone();
    tauri::async_runtime::spawn_blocking(move || engine.list_vault())
        .await
        .map_err(join_error)?
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoryReply {
    #[serde(flatten)]
    history: History,
    net_change_bytes: Option<String>,
}
#[tauri::command]
async fn list_history(
    window: WebviewWindow,
    state: State<'_, AppState>,
    period_days: Option<u32>,
) -> Result<HistoryReply, String> {
    main_only(&window)?;
    let engine = state.engine.clone();
    let measurements = state.measurements.clone();
    tauri::async_runtime::spawn_blocking(move || {
        Ok(HistoryReply {
            history: engine.history_for_period(period_days)?,
            net_change_bytes: measurements.total(period_days)?,
        })
    })
    .await
    .map_err(join_error)?
}
#[tauri::command]
async fn get_pending(
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Result<Vec<ScanItem>, String> {
    main_only(&window)?;
    let engine = state.engine.clone();
    tauri::async_runtime::spawn_blocking(move || engine.pending_items())
        .await
        .map_err(join_error)?
}

#[tauri::command]
async fn list_protections(
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Result<Vec<Protection>, String> {
    main_only(&window)?;
    let engine = state.engine.clone();
    tauri::async_runtime::spawn_blocking(move || engine.list_protections())
        .await
        .map_err(join_error)?
}
#[tauri::command]
async fn protect_item(
    window: WebviewWindow,
    state: State<'_, AppState>,
    snapshot_id: String,
    item_id: String,
    kind: String,
) -> Result<Vec<Protection>, String> {
    main_only(&window)?;
    let guard = acquire(&state.busy)?;
    let engine = state.engine.clone();
    let protections = tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        engine.protect_item(&snapshot_id, &item_id, &kind)
    })
    .await
    .map_err(join_error)??;
    let _ = window.app_handle().emit("policy-changed", ());
    Ok(protections)
}
#[tauri::command]
async fn remove_protection(
    window: WebviewWindow,
    state: State<'_, AppState>,
    id: String,
) -> Result<Vec<Protection>, String> {
    main_only(&window)?;
    let guard = acquire(&state.busy)?;
    let engine = state.engine.clone();
    let protections = tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        engine.remove_protection(&id)
    })
    .await
    .map_err(join_error)??;
    let _ = window.app_handle().emit("policy-changed", ());
    Ok(protections)
}
#[tauri::command]
async fn cancel_pending(
    window: WebviewWindow,
    state: State<'_, AppState>,
    snapshot_id: String,
    item_id: String,
) -> Result<Vec<ScanItem>, String> {
    main_only(&window)?;
    let guard = acquire(&state.busy)?;
    let engine = state.engine.clone();
    let pending = tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        engine.cancel_pending(&snapshot_id, &item_id)
    })
    .await
    .map_err(join_error)??;
    let _ = window.app_handle().emit("pending-changed", ());
    Ok(pending)
}
#[tauri::command]
fn recheck_pending(
    window: WebviewWindow,
    state: State<'_, AppState>,
    snapshot_id: String,
    item_id: String,
) -> Result<String, String> {
    main_only(&window)?;
    let scope = state.engine.pending_scope(&snapshot_id, &item_id)?;
    queue_scan(&window, &state, vec![scope], Some((snapshot_id, item_id)))
}
#[tauri::command]
async fn get_homebrew_preview(
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Result<brew::BrewPreview, String> {
    main_only(&window)?;
    let guard = acquire(&state.busy)?;
    let inspection = acquire(&state.inspecting)?;
    state.inspection_cancel.store(false, Ordering::SeqCst);
    let cancel = state.inspection_cancel.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let _inspection = inspection;
        brew::preview(&cancel)
    })
    .await
    .map_err(join_error)
}
#[tauri::command]
async fn inspect_storage(
    window: WebviewWindow,
    state: State<'_, AppState>,
    node_id: Option<String>,
) -> Result<storage::StorageReport, String> {
    main_only(&window)?;
    let guard = acquire(&state.busy)?;
    let inspection = acquire(&state.inspecting)?;
    state.inspection_cancel.store(false, Ordering::SeqCst);
    let cancel = state.inspection_cancel.clone();
    let storage = state.storage.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = guard;
        let _inspection = inspection;
        storage.inspect(node_id, &cancel)
    })
    .await
    .map_err(join_error)?
}
#[tauri::command]
fn cancel_inspection(window: WebviewWindow, state: State<'_, AppState>) -> Result<(), String> {
    main_only(&window)?;
    if !state.inspecting.load(Ordering::SeqCst) {
        return Err("当前没有可取消的只读检查".into());
    }
    state.inspection_cancel.store(true, Ordering::SeqCst);
    Ok(())
}
fn summary_text(history: &History, net: Option<String>, period: Option<u32>) -> String {
    let period = period
        .map(|d| format!("最近 {d} 天"))
        .unwrap_or_else(|| "全部记录".into());
    format!("# 澄清 · {period}总结\n\n生成时间：{}\n\n- 涉及批次：{}\n- 本期删除文件占用：{} 字节\n- 本期恢复文件占用：{} 字节\n- 当前隔离存量：{} 字节（全部期间，仅计可读取的仍存文件）\n- 当前待处理：{} 项\n- 磁盘可用量观测净变化：{}\n\n同盘隔离仍占空间；文件占用不等于可释放空间。无法读取的隔离内容可能未计入存量，请到隔离区核对。磁盘净变化为同一口径下的观测差值，可能受其他应用、快照及延迟回收影响，干扰状态未知。失败、跳过和待处理不计入成功。\n",chrono::Local::now().format("%Y-%m-%d %H:%M:%S %:z"),history.batches.len(),history.deleted_bytes,history.restored_bytes,history.current_vault_bytes,history.pending_count,net.map(|value|format!("{value} 字节")).unwrap_or_else(||"未复核".into()))
}
#[tauri::command]
async fn generate_summary(
    window: WebviewWindow,
    state: State<'_, AppState>,
    period_days: Option<u32>,
) -> Result<String, String> {
    main_only(&window)?;
    let engine = state.engine.clone();
    let measurements = state.measurements.clone();
    tauri::async_runtime::spawn_blocking(move || {
        Ok(summary_text(
            &engine.history_for_period(period_days)?,
            measurements.total(period_days)?,
            period_days,
        ))
    })
    .await
    .map_err(join_error)?
}
#[tauri::command]
async fn export_summary(
    window: WebviewWindow,
    state: State<'_, AppState>,
    period_days: Option<u32>,
) -> Result<Option<String>, String> {
    main_only(&window)?;
    let engine = state.engine.clone();
    let measurements = state.measurements.clone();
    let app = window.app_handle().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let text = summary_text(
            &engine.history_for_period(period_days)?,
            measurements.total(period_days)?,
            period_days,
        );
        let Some(file) = app
            .dialog()
            .file()
            .set_title("导出清理总结")
            .set_file_name(format!(
                "澄清总结-{}.md",
                chrono::Local::now().format("%Y%m%d-%H%M%S")
            ))
            .add_filter("Markdown", &["md"])
            .blocking_save_file()
        else {
            return Ok(None);
        };
        let path = file.into_path().map_err(|_| "请选择本机保存位置")?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|_| "无法创建报告文件；请使用未占用的文件名")?;
        file.write_all(text.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|_| "报告写入未完成")?;
        Ok(Some(path.display().to_string()))
    })
    .await
    .map_err(join_error)?
}
#[tauri::command]
async fn get_settings(
    window: WebviewWindow,
    state: State<'_, AppState>,
) -> Result<SettingsSnapshot, String> {
    known_window(&window)?;
    let settings = state.settings.clone();
    let mut snapshot = tauri::async_runtime::spawn_blocking(move || settings.get())
        .await
        .map_err(join_error)??;
    if window.label() == "tray" {
        snapshot.providers.clear();
        snapshot.default_provider_id = None;
    }
    Ok(snapshot)
}
#[tauri::command]
async fn update_preferences(
    window: WebviewWindow,
    state: State<'_, AppState>,
    theme: Option<String>,
    scope_ids: Option<Vec<String>>,
) -> Result<SettingsSnapshot, String> {
    main_only(&window)?;
    let settings = state.settings.clone();
    let snapshot =
        tauri::async_runtime::spawn_blocking(move || settings.update_preferences(theme, scope_ids))
            .await
            .map_err(join_error)??;
    let _ = window.app_handle().emit("settings-changed", ());
    Ok(snapshot)
}
#[tauri::command]
async fn save_provider(
    window: WebviewWindow,
    state: State<'_, AppState>,
    request: SaveProviderRequest,
) -> Result<SettingsSnapshot, String> {
    main_only(&window)?;
    let settings = state.settings.clone();
    tauri::async_runtime::spawn_blocking(move || settings.save_provider(request))
        .await
        .map_err(join_error)?
}
#[tauri::command]
async fn remove_provider(
    window: WebviewWindow,
    state: State<'_, AppState>,
    id: String,
) -> Result<SettingsSnapshot, String> {
    main_only(&window)?;
    let settings = state.settings.clone();
    tauri::async_runtime::spawn_blocking(move || settings.remove_provider(&id))
        .await
        .map_err(join_error)?
}
#[tauri::command]
async fn test_provider(
    window: WebviewWindow,
    state: State<'_, AppState>,
    request: TestProviderRequest,
) -> Result<ConnectionTestResult, String> {
    main_only(&window)?;
    state.settings.test_provider(request).await
}
#[tauri::command]
async fn request_ai_advice(
    window: WebviewWindow,
    state: State<'_, AppState>,
    snapshot_id: String,
    item_id: String,
    question: Option<String>,
) -> Result<AdviceResult, String> {
    main_only(&window)?;
    let engine = state.engine.clone();
    let item =
        tauri::async_runtime::spawn_blocking(move || engine.get_item(&snapshot_id, &item_id))
            .await
            .map_err(join_error)??;
    let context = AdviceContext {
        item_id: item.id,
        snapshot_id: item.snapshot_id,
        evidence_ids: item.evidence.iter().map(|e| e.id.clone()).collect(),
        application_name: item.app_name,
        category: item.category,
        size_bytes: item.size_bytes,
        recommendation: item.recommendation,
        impact: item.impact,
        preconditions: item.conditions,
        evidence: item.evidence.iter().map(|e| e.label.clone()).collect(),
        question,
    };
    state.settings.advice(context).await
}
#[tauri::command]
fn show_main(
    window: WebviewWindow,
    app: tauri::AppHandle,
    view: Option<String>,
) -> Result<(), String> {
    known_window(&window)?;
    let main = app.get_webview_window("main").ok_or("主窗口不可用")?;
    main.show().map_err(join_error)?;
    main.set_focus().map_err(join_error)?;
    if let Some(view) = view {
        if !["home", "results", "vault", "history"].contains(&view.as_str()) {
            return Err("未知页面".into());
        }
        let _ = main.emit("navigate", view);
    }
    if let Some(tray) = app.get_webview_window("tray") {
        let _ = tray.hide();
    }
    Ok(())
}
#[tauri::command]
fn hide_tray(window: WebviewWindow) -> Result<(), String> {
    if window.label() != "tray" {
        return Err("仅用于菜单栏面板".into());
    }
    window.hide().map_err(join_error)
}
#[tauri::command]
fn open_privacy_settings(window: WebviewWindow) -> Result<(), String> {
    main_only(&window)?;
    std::process::Command::new("/usr/bin/open")
        .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")
        .spawn()
        .map_err(|_| "无法打开系统隐私设置")?;
    Ok(())
}

const TRAY_WIDTH: f64 = 344.0;
const TRAY_HEIGHT: f64 = 520.0;

fn tray_panel_origin(
    anchor: (f64, f64),
    scale: f64,
    area: (f64, f64, f64, f64),
) -> tauri::PhysicalPosition<i32> {
    let (left, top, width, height) = area;
    let rightmost = (left + width - TRAY_WIDTH * scale).max(left);
    let bottommost = (top + height - TRAY_HEIGHT * scale).max(top);
    tauri::PhysicalPosition::new(
        (anchor.0 - TRAY_WIDTH * scale / 2.0).clamp(left, rightmost) as i32,
        (anchor.1 + 16.0 * scale).clamp(top, bottommost) as i32,
    )
}

fn make_tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::{
        menu::{Menu, MenuItem},
        tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
        WebviewUrl, WebviewWindowBuilder,
    };
    let panel = WebviewWindowBuilder::new(app, "tray", WebviewUrl::App("index.html?tray=1".into()))
        .title("澄清 · 本机状态")
        .inner_size(TRAY_WIDTH, TRAY_HEIGHT)
        .resizable(false)
        .decorations(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .visible(false)
        .build()?;
    let hide = panel.clone();
    panel.on_window_event(move |event| {
        if let tauri::WindowEvent::Focused(false) = event {
            let _ = hide.hide();
        }
    });
    let open = MenuItem::with_id(app, "open", "打开澄清", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "退出澄清", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &quit])?;
    let mut pixels = vec![0u8; 32 * 32 * 4];
    for y in 0..32 {
        for x in 0..32 {
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let r = (dx * dx + dy * dy).sqrt();
            if (11.0..13.0).contains(&r) || (r < 8.5 && dy > 0.0) {
                let i = (y * 32 + x) * 4;
                pixels[i + 3] = 255;
            }
        }
    }
    TrayIconBuilder::with_id("chengqing-status")
        .icon(tauri::image::Image::new_owned(pixels, 32, 32))
        .icon_as_template(true)
        .tooltip("澄清 · 磁盘与缓存")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
            "quit" => {
                let state = app.state::<AppState>();
                if !state.busy.load(Ordering::SeqCst) {
                    app.exit(0);
                } else {
                    app.dialog()
                        .message("扫描或文件处理仍在进行，请先停止后续处理，再退出澄清。")
                        .title("任务进行中")
                        .show(|_| {});
                }
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                position,
                ..
            } = event
            {
                if let Some(panel) = tray.app_handle().get_webview_window("tray") {
                    if panel.is_visible().unwrap_or(false) {
                        let _ = panel.hide();
                    } else {
                        let monitor = panel
                            .available_monitors()
                            .unwrap_or_default()
                            .into_iter()
                            .find(|monitor| {
                                let origin = monitor.position();
                                let size = monitor.size();
                                position.x >= origin.x as f64
                                    && position.y >= origin.y as f64
                                    && position.x < origin.x as f64 + size.width as f64
                                    && position.y < origin.y as f64 + size.height as f64
                            })
                            .or_else(|| panel.current_monitor().ok().flatten());
                        if let Some(monitor) = monitor {
                            let area = monitor.work_area();
                            let _ = panel.set_position(tray_panel_origin(
                                (position.x, position.y),
                                monitor.scale_factor(),
                                (
                                    area.position.x as f64,
                                    area.position.y as f64,
                                    area.size.width as f64,
                                    area.size.height as f64,
                                ),
                            ));
                        }
                        let _ = panel.show();
                        let _ = panel.set_focus();
                        let _ = panel.emit("refresh-overview", ());
                    }
                }
            }
        })
        .build(app)?;
    Ok(())
}

pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let data = app.path().app_data_dir()?;
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or("无法定位用户目录")?;
            #[cfg(debug_assertions)]
            let data = std::env::var_os("CHENGQING_DATA_DIR")
                .map(PathBuf::from)
                .unwrap_or(data);
            #[cfg(debug_assertions)]
            let home = std::env::var_os("CHENGQING_SCAN_HOME")
                .map(PathBuf::from)
                .unwrap_or(home);
            std::fs::create_dir_all(&data)?;
            // Recovery must never inspect another process's in-flight intents.
            let instance_lock = instance::InstanceLock::acquire(&data)?;
            let engine = Engine::new(data.clone(), home.clone())?;
            let recovery = engine.recover_startup()?;
            let state = AppState {
                _instance_lock: instance_lock,
                engine,
                settings: Arc::new(SettingsService::new(data.join("Settings"))?),
                metrics: Arc::new(Mutex::new(metrics::Metrics::new())),
                measurements: Arc::new(Measurements::new(&data)?),
                home: home.clone(),
                scans: Arc::new(Mutex::new(HashMap::new())),
                busy: Arc::new(AtomicBool::new(false)),
                stop: Arc::new(AtomicBool::new(false)),
                write_owner: Arc::new(Mutex::new(None)),
                plan_owners: Mutex::new(HashMap::new()),
                startup_notices: recovery.clone(),
                storage: Arc::new(storage::StorageService::new(&home, &data)?),
                inspecting: Arc::new(AtomicBool::new(false)),
                inspection_cancel: Arc::new(AtomicBool::new(false)),
            };
            app.manage(state);
            make_tray(app)?;
            if let Some(main) = app.get_webview_window("main") {
                let hide = main.clone();
                main.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        api.prevent_close();
                        let _ = hide.hide();
                    }
                });
                if !recovery.is_empty() {
                    let _ = main.emit("recovery-notice", recovery);
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_overview,
            get_scopes,
            start_scan,
            get_scan_status,
            cancel_scan,
            prepare_plan,
            prepare_restore,
            prepare_purge,
            confirm_plan,
            execute_plan,
            stop_execution,
            list_vault,
            list_history,
            get_pending,
            list_protections,
            protect_item,
            remove_protection,
            cancel_pending,
            recheck_pending,
            get_homebrew_preview,
            inspect_storage,
            cancel_inspection,
            generate_summary,
            export_summary,
            get_settings,
            update_preferences,
            save_provider,
            remove_provider,
            test_provider,
            request_ai_advice,
            show_main,
            hide_tray,
            open_privacy_settings
        ])
        .build(tauri::generate_context!())
        .expect("澄清无法启动");
    app.run(|handle, event| match event {
        tauri::RunEvent::ExitRequested { api, .. } => {
            if handle.state::<AppState>().busy.load(Ordering::SeqCst) {
                api.prevent_exit();
                handle
                    .dialog()
                    .message("任务仍在进行，请停止扫描或后续处理，待当前文件操作记账后退出。")
                    .title("任务进行中")
                    .show(|_| {});
            }
        }
        #[cfg(target_os = "macos")]
        tauri::RunEvent::Reopen {
            has_visible_windows: false,
            ..
        } => {
            if let Some(window) = handle.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }
        _ => {}
    });
}

#[cfg(test)]
mod runtime_tests {
    use super::*;

    #[test]
    fn a_panicked_scan_fails_and_releases_the_file_task_slot() {
        let busy = Arc::new(AtomicBool::new(false));
        {
            let _guard = acquire(&busy).unwrap();
            assert!(acquire(&busy).is_err());
            let result = run_scan_safely(|| panic!("injected scan failure"));
            assert!(result.unwrap_err().contains("扫描异常中断"));
        }
        assert!(acquire(&busy).is_ok());
    }

    #[test]
    fn tray_panel_stays_on_the_clicked_monitor_including_negative_origins() {
        let left_monitor = (-1920.0, 24.0, 1920.0, 1056.0);
        let left = tray_panel_origin((-1900.0, 12.0), 1.0, left_monitor);
        assert_eq!(left, tauri::PhysicalPosition::new(-1920, 28));
        let right = tray_panel_origin((-10.0, 12.0), 1.0, left_monitor);
        assert_eq!(right.x, -344);
        let scaled = tray_panel_origin((2800.0, 20.0), 2.0, (0.0, 48.0, 2880.0, 1700.0));
        assert_eq!(scaled, tauri::PhysicalPosition::new(2192, 52));
    }
}
