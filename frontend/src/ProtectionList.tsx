import { date } from './format';
import { Button, Empty, Icon } from './shared';
import type { Protection } from './types';

export function ProtectionList({ protections, busy, onRemove }: { protections: Protection[]; busy: boolean; onRemove: (id: string) => void }) {
  return <section aria-label="保护名单">
    <p className="settings-description">保护的位置或应用不会加入处理方案。解除保护只改变之后的检查与推荐，不会自动清理文件。</p>
    {protections.length ? <div className="protection-list">{protections.map(entry => <article className="protection-entry" key={entry.id}>
      <div className="protection-entry-heading"><Icon name="shield" /><div className="od-field"><strong>{entry.label}</strong><small>{entry.kind === 'app' ? '整个应用' : '文件或目录位置'} · {date(entry.createdAt)}</small></div></div>
      {entry.kind === 'path' && <code className="file-path">{entry.value}</code>}<Button variant="ghost" disabled={busy} onClick={() => onRemove(entry.id)}>解除保护</Button>
    </article>)}</div> : <Empty icon="shield">暂无保护项。在扫描结果的详情中选择“始终保留”即可加入。</Empty>}
  </section>;
}
