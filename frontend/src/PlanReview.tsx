import { bytes } from './format';
import { Icon } from './shared';
import type { Plan } from './types';

export function PlanContents({ plan }: { plan: Plan }) {
  return <>
    <div className="review-intro"><span className="badge good">{plan.readyCount} 项可处理</span><span className="badge warn">{plan.pendingCount} 项待条件满足</span><span>{bytes(plan.totalBytes)}</span></div>
    {plan.items.map(item => <div className="review-row" key={item.itemId}>
      <Icon name={item.ready ? 'check' : 'clock'} />
      <div className="od-field"><strong>{item.appName} · {item.name}</strong><small>{item.ready ? item.impact : item.reason}</small>
        {!!item.destinationPreview?.length && <><small>恢复目标：</small>{item.destinationPreview.map(path => <code className="file-path" key={path}>{path}</code>)}{(item.destinationCount || 0) > item.destinationPreview.length && <small>另有 {(item.destinationCount || 0) - item.destinationPreview.length} 个已冻结恢复目标，系统确认中再次核对数量。</small>}</>}
      </div><span className="mono">{bytes(item.bytes)}</span>
    </div>)}
    {!!plan.kept.length && <section className="review-section"><h2>本次保留</h2><p className="kept-line">{plan.kept.join('；')}</p></section>}
    {plan.warnings.map((text, index) => <div className="notice" key={index}>{text}</div>)}
  </>;
}
