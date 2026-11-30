import { invoke, isTauri } from '@tauri-apps/api/core';
import type { Advice, Batch, Coverage, HomebrewPreview, Protection, StorageReport, Evidence, ExecutionResult, History, Item, Method, Overview, Plan, ProviderRequest, ProviderTest, ScanResult, ScanStatus, Scope, Settings, Theme, VaultEntry } from './types';
export const desktop = isTauri();
export async function command<T>(name: string, args: Record<string, unknown> = {}): Promise<T> {
  if (!desktop) throw new Error('此操作需要澄清桌面应用。浏览器预览不能访问系统、文件或密钥。');
  try { return await invoke<T>(name, args); }
  catch (error) { throw new Error(typeof error === 'string' ? error : error instanceof Error ? error.message : JSON.stringify(error)); }
}
interface WireItem { id: string; snapshotId: string; appId: string; appName: string; name: string; category: string; scope: string; sizeBytes: string; allocatedBytes: string; fileCount: number; recommendation: string; ready: boolean; reason: string; impact: string; pathDisplay: string; conditions: string[]; evidence: (Evidence & { checkedAt: string; source: string })[]; }
interface WireScan { id: string; items: WireItem[]; coverage: Coverage[]; cancelled: boolean; startedAt: string; finishedAt: string; }
interface WirePlan { id: string; digest: string; method: Method; items: { itemId: string; appName: string; name: string; sizeBytes: string; fileCount: number; ready: boolean; reason: string; impact: string; destinationPreview?: string[]; destinationCount?: number }[]; kept: string[]; totalBytes: string; readyCount: number; pendingCount: number; expiresAt: string; }
interface WireExecution { netChangeBytes?: string | null; measurementWarning?: string | null; id: string; batchId: string; status: string; items: { itemId: string; name: string; status: string; reason: string; sizeBytes: string }[]; completedBytes: string; pendingCount: number; failedCount: number; }
interface WireVault { id: string; batchId: string; itemId: string; appName: string; name: string; originalPath: string; isolatedAt: string; sizeBytes: string; status: string; restoreLimit: string; }
interface WireHistory { netChangeBytes?: string | null; batches: { id: string; plan: WirePlan; createdAt: string; result: WireExecution | null }[]; events: { id: string; batchId: string; kind: string; status: string; name: string; sizeBytes: string; occurredAt: string; reason: string }[]; currentVaultBytes: string; deletedBytes: string; restoredBytes: string; }
const item = (row: WireItem): Item => ({ ...row, scopeId: row.scope, bytes: row.sizeBytes, advice: row.recommendation, userData: ['data', 'user_data', 'userData', 'preferences'].includes(row.category), path: row.pathDisplay, evidence: row.evidence.map(e => ({ ...e, detail: e.source + ' · ' + e.checkedAt })) });
const scan = (row: WireScan): ScanResult => ({ ...row, snapshotId: row.id, items: row.items.map(item) });
const plan = (row: WirePlan): Plan => ({ ...row, items: row.items.map(i => ({ ...i, bytes: i.sizeBytes })), warnings: [] });
const execution = (row: WireExecution): ExecutionResult => ({ batchId: row.batchId, status: row.status, results: row.items.map(i => ({ ...i, bytes: i.sizeBytes, message: i.reason })), succeededBytes: row.completedBytes, pendingCount: row.pendingCount, failedCount: row.failedCount, netChangeBytes: row.netChangeBytes ?? null, measurementWarning: row.measurementWarning });
export const api = {
  overview: async () => { const row = await command<Overview & { volumeName: string }>('get_overview'); return { ...row, diskName: row.diskName || row.volumeName }; },
  scopes: () => command<Scope[]>('get_scopes'),
  openPrivacySettings: () => command<void>('open_privacy_settings'),
  settings: () => command<Settings>('get_settings'),
  preferences: (theme?: Theme, scopeIds?: string[]) => command<Settings>('update_preferences', { theme: theme ?? null, scopeIds: scopeIds ?? null }),
  scan: (scopeIds: string[], source = 'main') => command<string>('start_scan', { scopeIds, source }),
  scanStatus: async (taskId: string): Promise<ScanStatus> => { const row = await command<Omit<ScanStatus, 'result'> & { result?: WireScan | null }>('get_scan_status', { taskId }); return { ...row, result: row.result ? scan(row.result) : undefined }; },
  stopExecution: () => command<void>('stop_execution'),
  cancelScan: (taskId: string) => command<void>('cancel_scan', { taskId }),
  plan: async (snapshotId: string, itemIds: string[], method: Method) => plan(await command<WirePlan>('prepare_plan', { snapshotId, itemIds, method })),
  restorePlan: async (vaultIds: string[], renameConflicts = false) => plan(await command<WirePlan>('prepare_restore', { vaultIds, renameConflicts })),
  purgePlan: async (vaultIds: string[]) => plan(await command<WirePlan>('prepare_purge', { vaultIds })),
  confirm: (value: Plan) => command<string | null>('confirm_plan', { planId: value.id, digest: value.digest }),
  execute: async (value: Plan, confirmation: string, requestId: string) => execution(await command<WireExecution>('execute_plan', { planId: value.id, confirmation, requestId })),
  vault: async (): Promise<VaultEntry[]> => (await command<WireVault[]>('list_vault')).map(row => ({ ...row, bytes: row.sizeBytes, quarantinedAt: row.isolatedAt })),
  history: async (periodDays: number | null): Promise<History> => { const row = await command<WireHistory>('list_history', { periodDays }); return { batches: row.batches.map((b): Batch => ({ id: b.id, createdAt: b.createdAt, method: b.plan.method, selectedCount: b.plan.items.length, pendingCount: b.plan.pendingCount, totalBytes: b.plan.totalBytes, selected: b.plan.items.map(i => i.appName + ' · ' + i.name), kept: b.plan.kept, result: b.result ? execution(b.result) : null, events: row.events.filter(e => e.batchId === b.id).map(e => ({ ...e, type: e.kind, bytes: e.sizeBytes, time: e.occurredAt, message: e.reason })) })), deletedBytes: row.deletedBytes, restoredBytes: row.restoredBytes, vaultBytes: row.currentVaultBytes, netChangeBytes: row.netChangeBytes ?? null }; },
  protections: () => command<Protection[]>('list_protections'),
  protectItem: (snapshotId: string, itemId: string, kind: 'path' | 'app') => command<Protection[]>('protect_item', { snapshotId, itemId, kind }),
  removeProtection: (id: string) => command<Protection[]>('remove_protection', { id }),
  cancelPending: async (snapshotId: string, itemId: string) => (await command<WireItem[]>('cancel_pending', { snapshotId, itemId })).map(item),
  recheckPending: (snapshotId: string, itemId: string) => command<string>('recheck_pending', { snapshotId, itemId }),
  homebrew: () => command<HomebrewPreview>('get_homebrew_preview'),
  storage: (nodeId: string | null = null) => command<StorageReport>('inspect_storage', { nodeId }),
  cancelInspection: () => command<void>('cancel_inspection'),
  pending: async () => (await command<WireItem[]>('get_pending')).map(item),
  summary: (periodDays: number | null) => command<string>('generate_summary', { periodDays }),
  exportSummary: (periodDays: number | null) => command<string | null>('export_summary', { periodDays }),
  saveProvider: (request: ProviderRequest) => command<Settings>('save_provider', { request }),
  removeProvider: (id: string) => command<Settings>('remove_provider', { id }),
  testProvider: async (request: ProviderRequest): Promise<ProviderTest> => { const { id, model, endpoint, apiKey } = request; const row = await command<{ connected: boolean; modelAvailable: boolean; message: string }>('test_provider', { request: { id, model, endpoint, apiKey } }); return { ok: row.connected && row.modelAvailable, message: row.message }; },
  advice: (snapshotId: string, itemId: string) => command<Advice & { providerId: string }>('request_ai_advice', { snapshotId, itemId, question: null }).then(row => ({ ...row, provider: row.providerId })),
  showMain: (view?: string) => command<void>('show_main', { view: view ?? null }),
  hideTray: () => command<void>('hide_tray'),
};
