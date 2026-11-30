import type { Item } from './types';
export function bytes(value: string | number | null | undefined): string {
  if (value == null) return '—';
  const n = Number(value);
  if (!Number.isFinite(n)) return '—';
  const negative = n < 0 ? '−' : '';
  const magnitude = Math.abs(n);
  if (magnitude < 1000) return negative + magnitude.toFixed(0) + ' B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let amount = magnitude / 1000, index = 0;
  while (amount >= 1000 && index < units.length - 1) { amount /= 1000; index++; }
  return negative + amount.toLocaleString('zh-CN', { maximumFractionDigits: 2 }) + ' ' + units[index];
}
export const total = (items: Pick<Item, 'bytes'>[]) => items.reduce((sum, item) => sum + BigInt(item.bytes || '0'), 0n).toString();
export function date(value?: string | number | null): string {
  if (value == null) return '—';
  const parsed = new Date(typeof value === 'number' && value < 1e12 ? value * 1000 : value);
  return Number.isNaN(parsed.getTime()) ? String(value) : parsed.toLocaleString('zh-CN', { hour12: false });
}
export const errorText = (error: unknown) => error instanceof Error ? error.message : String(error);
export const statusName = (status: string) => ({ success: '成功', succeeded: '成功', quarantined: '已隔离', deleted: '已删除', restored: '已恢复', failed: '失败', skipped: '已跳过', pending: '待条件满足', needs_review: '需重新审阅', conflict: '同名冲突', incomplete: '待核对', cancelled: '已取消', complete: '完成', completed: '完成', partial: '部分完成', stopped: '已停止', needsReconciliation: '待核对', notFound: '未发现目标', noItems: '未发现目标', unsupported: '尚不支持', inaccessible: '不可访问', running: '进行中', partialSuccess: '部分完成', denied: '权限不足', checked: '已检查', quarantine: '隔离', delete: '删除', restore: '恢复', purge: '彻底清除' }[status] || status);
export const recommended = (item: Item) => item.ready && ['clean', 'recommend_clean', '建议清理'].includes(item.advice);
export const adviceName = (item: Item) => ({ clean: '建议清理', recommend_clean: '建议清理', keep: '建议保留', retain: '建议保留', pending: '条件处理', review: '待确认' }[item.advice] || item.advice);
