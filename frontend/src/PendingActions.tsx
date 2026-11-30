import { Button } from './shared';
export function PendingActions({ busy, onRecheck, onCancel }: { busy: boolean; onRecheck: () => void; onCancel: () => void }) {
  return <div className="pending-row-actions" aria-label="待处理操作"><Button disabled={busy} icon="refresh" onClick={onRecheck}>重新检查所属范围</Button><Button disabled={busy} variant="ghost" onClick={onCancel}>取消处理意向</Button></div>;
}
