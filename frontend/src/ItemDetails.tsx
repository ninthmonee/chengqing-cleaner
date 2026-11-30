import { bytes, date } from './format';
import { Button } from './shared';
import type { Item } from './types';

export function ItemDetails({ item, onAI, onProtect, protectedItem = false, pathProtected = false, appProtected = false, busy = false }: {
  item: Item;
  onAI: () => void;
  onProtect?: (kind: 'path' | 'app') => void;
  protectedItem?: boolean;
  pathProtected?: boolean;
  appProtected?: boolean;
  busy?: boolean;
}) {
  const ownership = item.evidence.filter(evidence => evidence.source === 'local-application-inventory');
  const reasons = item.evidence.filter(evidence => evidence.source !== 'local-application-inventory');
  return <div className="file-details" id={'detail-' + item.id}>
    {!!ownership.length && <section><h3>软件归属</h3><ul className="evidence-items">{ownership.map(evidence => <li key={evidence.id}>{evidence.label}{evidence.checkedAt && <small>核对时间：{date(evidence.checkedAt)}</small>}</li>)}</ul></section>}
    <section className="detail-section"><h3>建议依据</h3><p>{item.reason}</p><ul className="evidence-items">{reasons.map(evidence => <li key={evidence.id}>{evidence.label}{evidence.checkedAt && <small>核对时间：{date(evidence.checkedAt)}</small>}</li>)}</ul></section>
    <section className="detail-section"><h3>处理影响</h3><p>{item.impact}</p></section>
    <section className="detail-section"><h3>处理条件与恢复限制</h3><p>{item.fileCount} 个普通文件 · 逻辑大小 {bytes(item.bytes)} · 分配占用 {bytes(item.allocatedBytes)}</p>{item.conditions.map((condition, index) => <p key={index}>{condition}</p>)}<p>隔离后恢复需检查权限和同名冲突；删除后无法通过隔离区恢复。</p><code className="file-path">{item.path}</code></section>
    {onProtect && <section className="detail-section"><h3>始终保留</h3><p>{protectedItem ? '此内容已在保护名单中，不会加入处理方案。' : '保护此位置或所属应用后，后续扫描与推荐会保留这些内容。'}</p><div className="detail-actions"><Button icon="shield" disabled={busy || pathProtected} onClick={() => onProtect('path')}>始终保留此位置</Button><Button icon="shield" disabled={busy || appProtected} onClick={() => onProtect('app')}>始终保留此应用</Button></div></section>}
    <div className="ai-file-entry"><div><strong>AI 解释</strong><small>仅发送类别和证据摘要；由你主动请求。</small></div><Button icon="spark" onClick={onAI} disabled={busy}>询问 AI</Button></div>
  </div>;
}
