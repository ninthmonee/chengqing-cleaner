use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Protection {
    pub id: String,
    pub kind: String,
    pub value: String,
    pub label: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeOption {
    pub id: String,
    pub name: String,
    pub description: String,
    pub group: String,
    pub recommended: bool,
    pub supported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    pub scope_id: String,
    pub status: String,
    pub message: String,
    pub item_count: usize,
    pub file_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub id: String,
    pub label: String,
    pub checked_at: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanItem {
    pub id: String,
    pub snapshot_id: String,
    pub app_id: String,
    pub app_name: String,
    pub name: String,
    pub category: String,
    pub scope: String,
    pub size_bytes: String,
    pub allocated_bytes: String,
    pub file_count: u64,
    pub recommendation: String,
    pub ready: bool,
    pub reason: String,
    pub impact: String,
    pub path_display: String,
    pub conditions: Vec<String>,
    pub evidence: Vec<Evidence>,
    pub manifest_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub id: String,
    pub started_at: String,
    pub finished_at: String,
    pub cancelled: bool,
    pub coverage: Vec<Coverage>,
    pub items: Vec<ScanItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanItem {
    pub item_id: String,
    pub app_name: String,
    pub name: String,
    pub size_bytes: String,
    pub file_count: u64,
    pub ready: bool,
    pub reason: String,
    pub impact: String,
    pub source_vault_id: Option<String>,
    #[serde(default)]
    pub destination_preview: Vec<String>,
    #[serde(default)]
    pub destination_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub id: String,
    pub snapshot_id: Option<String>,
    pub method: String,
    pub digest: String,
    pub created_at: String,
    pub expires_at: String,
    pub items: Vec<PlanItem>,
    pub kept: Vec<String>,
    pub ready_count: usize,
    pub pending_count: usize,
    pub total_bytes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultEntry {
    pub id: String,
    pub batch_id: String,
    pub item_id: String,
    pub app_name: String,
    pub name: String,
    pub original_path: String,
    pub isolated_at: String,
    pub size_bytes: String,
    pub file_count: u64,
    pub status: String,
    pub restore_limit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemOutcome {
    pub item_id: String,
    pub name: String,
    pub status: String,
    pub reason: String,
    pub size_bytes: String,
    pub file_count: u64,
    pub vault_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionResult {
    pub id: String,
    pub batch_id: String,
    pub status: String,
    pub method: String,
    pub items: Vec<ItemOutcome>,
    pub completed_bytes: String,
    pub pending_count: usize,
    pub failed_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerEvent {
    pub id: String,
    pub batch_id: String,
    pub item_id: String,
    pub operation_id: String,
    pub kind: String,
    pub status: String,
    pub name: String,
    pub app_name: String,
    pub size_bytes: String,
    pub file_count: u64,
    pub occurred_at: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Batch {
    pub id: String,
    pub plan: Plan,
    pub source: String,
    pub created_at: String,
    pub result: Option<ExecutionResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct History {
    pub batches: Vec<Batch>,
    pub events: Vec<LedgerEvent>,
    pub current_vault_bytes: String,
    pub deleted_bytes: String,
    pub restored_bytes: String,
    pub quarantined_bytes: String,
    pub pending_count: usize,
}
