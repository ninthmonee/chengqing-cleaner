export type Bytes = string;
export type Theme = 'forest' | 'glacier' | 'ocean' | 'silver' | 'obsidian' | 'moon' | 'rose' | 'polar';
export type Method = 'quarantine' | 'delete' | 'restore' | 'purge';
export interface Scope { id: string; name: string; description: string; group: string; recommended: boolean; supported: boolean; }
export interface Overview { totalBytes: Bytes; availableBytes: Bytes; usedBytes: Bytes; diskName: string; cpuPercent: number | null; memoryUsedBytes: Bytes | null; memoryTotalBytes: Bytes | null; sampledAt: string; startupNotices?: string[]; vaultBytes?: Bytes; }
export interface Evidence { id: string; label: string; detail?: string; source?: string; checkedAt?: string; }
export interface Item { id: string; snapshotId: string; appId: string; appName: string; name: string; category: string; scopeId: string; bytes: Bytes; allocatedBytes: Bytes; fileCount: number; advice: string; reason: string; impact: string; conditions: string[]; ready: boolean; userData: boolean; path: string; evidence: Evidence[]; checkedAt?: string; }
export interface Coverage { scopeId: string; status: string; message?: string; }
export interface ScanResult { snapshotId: string; items: Item[]; coverage: Coverage[]; cancelled?: boolean; startedAt?: string; finishedAt?: string; }
export interface ScanStatus { id: string; status: 'running' | 'complete' | 'cancelled' | 'failed'; phase: string; error?: string | null; result?: ScanResult | null; }
export interface PlanItem { itemId: string; appName: string; name: string; bytes: Bytes; fileCount: number; ready: boolean; reason: string; impact: string; destinationPreview?: string[]; destinationCount?: number; }
export interface Plan { id: string; digest: string; method: Method; items: PlanItem[]; kept: string[]; totalBytes: Bytes; readyCount: number; pendingCount: number; warnings: string[]; expiresAt: string; }
export interface OperationResult { itemId: string; name: string; status: string; bytes: Bytes; message?: string; }
export interface ExecutionResult { batchId: string; status: string; results: OperationResult[]; succeededBytes: Bytes; pendingCount: number; failedCount: number; netChangeBytes?: string | null; measurementWarning?: string | null; }
export interface VaultEntry { id: string; itemId: string; appName: string; name: string; originalPath: string; bytes: Bytes; quarantinedAt: string; batchId: string; status: string; restoreLimit?: string; }
export interface HistoryEvent { id: string; type: string; status: string; name: string; bytes: Bytes; time: string; message?: string; }
export interface Batch { id: string; createdAt: string; method: Method; selectedCount: number; pendingCount: number; totalBytes: Bytes; events: HistoryEvent[]; selected?: string[]; kept?: string[]; result?: ExecutionResult | null; }
export interface History { batches: Batch[]; deletedBytes: Bytes; restoredBytes: Bytes; vaultBytes: Bytes; netChangeBytes: string | null; }
export interface Provider { id: string; model: string; endpoint: string; hasKey: boolean; }
export interface Settings { theme: Theme; scopeIds: string[]; defaultProviderId: string | null; providers: Provider[]; }
export interface ProviderRequest { id: string; model: string; endpoint: string; apiKey?: string; makeDefault: boolean; }
export interface ProviderTest { ok: boolean; message: string; }
export interface Advice { text: string; provider?: string; model?: string; evidenceIds?: string[]; itemId?: string; snapshotId?: string; }
export interface Protection { id: string; kind: 'path' | 'app'; value: string; label: string; createdAt: string; }
export interface HomebrewPreview { available: boolean; status: 'ok' | 'missing' | 'failed' | 'cancelled' | 'partial'; version?: string | null; entries: { path: string; label: string; bytes?: Bytes | null }[]; estimatedBytes?: Bytes | null; warnings: string[]; checkedAt: string; rawSummary?: string | null; }
export interface StorageEntry { id: string; name: string; path: string; kind: 'directory' | 'file'; logicalBytes: Bytes; fileCount: number; complete: boolean; }
export interface StorageReport { nodeId: string; parentId: string | null; path: string; entries: StorageEntry[]; logicalBytes: Bytes; fileCount: number; complete: boolean; cancelled: boolean; warnings: string[]; sampledAt: string; }
