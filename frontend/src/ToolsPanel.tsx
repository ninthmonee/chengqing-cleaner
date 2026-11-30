import { useEffect, useRef, useState } from 'react';
import { api } from './client';
import { bytes, date, errorText } from './format';
import { Button, Empty, ErrorBox, Heading, Icon, Metric } from './shared';
import type { HomebrewPreview, StorageReport } from './types';

type Tab = 'storage' | 'homebrew';
const brewStatus = { ok: '预览完成', missing: '未找到 Homebrew', failed: '预览失败', cancelled: '已取消', partial: '部分结果' };
export function ToolsPanel({ onBack, disabled, onBusy }: { onBack: () => void; disabled: boolean; onBusy: (busy: boolean) => void }) {
  const [tab, setTab] = useState<Tab>('storage');
  const [storage, setStorage] = useState<StorageReport | null>(null), [brew, setBrew] = useState<HomebrewPreview | null>(null);
  const [loading, setLoading] = useState(false), [cancelling, setCancelling] = useState(false), [error, setError] = useState(''), [failedStorageRequest, setFailedStorageRequest] = useState(false);
  const active = useRef(true), busy = useRef(false), version = useRef(0), requestedNode = useRef<string | null>(null);
  useEffect(() => { active.current = true; return () => { active.current = false; version.current++; if (busy.current) void api.cancelInspection().catch(() => {}); onBusy(false); }; }, [onBusy]);
  async function inspect(kind: Tab, nodeId: string | null = null) {
    if (busy.current || disabled) return;
    busy.current = true; const current = ++version.current;
    setLoading(true); setCancelling(false); setError(''); onBusy(true);
    if (kind === 'storage') requestedNode.current = nodeId;
    try {
      if (kind === 'storage') { const next = await api.storage(nodeId); if (active.current && current === version.current) { setStorage(next); setFailedStorageRequest(false); } }
      else { const next = await api.homebrew(); if (active.current && current === version.current) setBrew(next); }
    } catch (e) { if (active.current && current === version.current) { setError(errorText(e)); if (kind === 'storage') setFailedStorageRequest(true); } }
    finally { if (active.current && current === version.current) { busy.current = false; setLoading(false); setCancelling(false); onBusy(false); } }
  }
  async function cancel() { if (!busy.current || cancelling) return; setCancelling(true); try { await api.cancelInspection(); } catch (e) { setCancelling(false); setError(errorText(e)); } }
  const blocked = disabled || loading;
  const rows = storage ? [...storage.entries].sort((a, b) => Number(BigInt(b.logicalBytes) - BigInt(a.logicalBytes))) : [];
  return <>
    <div className="backline"><Button icon="back" variant="ghost" disabled={loading} onClick={onBack}>返回清理</Button></div>
    <Heading title="空间与工具">只读查看占用和工具建议，不执行文件清理。</Heading>
    <div className="tools-tabs" role="tablist" aria-label="只读工具">{(['storage', 'homebrew'] as const).map(value => <button type="button" key={value} role="tab" id={'tools-tab-' + value} aria-controls={'tools-panel-' + value} aria-selected={tab === value} tabIndex={tab === value ? 0 : -1} className={'filter ' + (tab === value ? 'active' : '')} disabled={loading} onClick={() => { setTab(value); setError(''); }} onKeyDown={event => { if (!loading && ['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) { event.preventDefault(); const next = event.key === 'Home' ? 'storage' : event.key === 'End' ? 'homebrew' : value === 'storage' ? 'homebrew' : 'storage'; setTab(next); requestAnimationFrame(() => document.getElementById('tools-tab-' + next)?.focus()); } }}>{value === 'storage' ? '空间排行' : 'Homebrew'}</button>)}</div>
    {error && <ErrorBox text={error} dismiss={() => setError('')} />}
    <div className="tools-actions">
      {tab === 'storage' && <><Button disabled={blocked || !storage?.parentId} icon="back" onClick={() => void inspect('storage', storage?.parentId || null)}>上一级</Button><Button disabled={blocked} onClick={() => void inspect('storage', null)}>用户目录</Button></>}
      <Button disabled={blocked} icon="refresh" onClick={() => void inspect(tab, tab === 'storage' ? requestedNode.current : null)}>{tab === 'homebrew' ? '生成只读预览' : failedStorageRequest ? '重试上次请求' : storage ? '重新检查此目录' : '检查用户目录'}</Button>
      {loading && <Button disabled={cancelling} onClick={() => void cancel()}>{cancelling ? '正在停止…' : '取消检查'}</Button>}
    </div>
    {tab === 'storage' && failedStorageRequest && !loading && <p className="tools-warning">上次请求未成功，当前仍显示先前取得的结果。可重试上次请求或重新选择目录。</p>}
    {loading && <div className="tools-progress" role="status"><progress aria-label="正在只读检查，无法预先确定总量" /><p>{tab === 'storage' ? '正在统计目录大小。' : '正在读取 Homebrew 预览。'}总量尚未确定，取消后会显示已取得的结果或原因。</p></div>}
    {disabled && <p className="notice report-notice">请先完成或取消当前扫描与文件处理，再使用只读工具。</p>}
    <section role="tabpanel" id="tools-panel-storage" aria-labelledby="tools-tab-storage" hidden={tab !== 'storage'}>
      {storage ? <><div className="tools-path"><code>{storage.path}</code><small>采样于 {date(storage.sampledAt)}</small></div><div className="result-stats"><Metric label="已检查逻辑大小" value={bytes(storage.logicalBytes)} /><Metric label="已检查文件数" value={storage.fileCount} /><Metric label="覆盖" value={storage.cancelled ? '已取消 · 部分结果' : storage.complete ? '本次范围完整' : '部分结果'} /></div>{(!storage.complete || storage.cancelled) && <p className="notice report-notice">这里只包含已检查内容，不能作为整个目录的完整大小。</p>}{storage.warnings.map((warning, index) => <p className="tools-warning" key={index}>{warning}</p>)}<div className="storage-list">{rows.length ? rows.map(entry => <div className="storage-row" key={entry.id}><span className="app-token"><Icon name={entry.kind === 'directory' ? 'folder' : 'box'} /></span><div className="od-field"><strong>{entry.name}</strong><small>{entry.kind === 'directory' ? '目录' : '文件'} · {entry.fileCount} 个文件{entry.complete ? '' : ' · 部分结果'}</small></div><span className="mono">{bytes(entry.logicalBytes)}</span>{entry.kind === 'directory' ? <Button disabled={blocked} aria-label={'查看目录 ' + entry.name} onClick={() => void inspect('storage', entry.id)}>查看</Button> : <span />}</div>) : <Empty>当前检查范围没有可显示的项目。</Empty>}</div></> : !loading && <Empty icon="folder">选择“检查用户目录”开始统计，再逐级查看目录。此入口没有删除操作。</Empty>}
    </section>
    <section role="tabpanel" id="tools-panel-homebrew" aria-labelledby="tools-tab-homebrew" hidden={tab !== 'homebrew'}>
      {brew ? <><Heading title={brewStatus[brew.status] || brew.status}>{brew.version || ''} · {date(brew.checkedAt)}</Heading><p className="tools-description">Homebrew 提供的只读候选不代表已经释放空间。此页面不会执行 cleanup，也不会替你删除条目。</p>{brew.estimatedBytes != null && <div className="result-stats"><Metric label="候选估算大小" value={bytes(brew.estimatedBytes)} /></div>}{brew.warnings.map((warning, index) => <p className="tools-warning" key={index}>{warning}</p>)}{brew.entries.length ? <div className="brew-list">{brew.entries.map((entry, index) => <article className="brew-entry" key={entry.path + ':' + index}><div className="od-row"><strong className="od-fill">{entry.label}</strong><span className="mono">{entry.bytes == null ? '大小未知' : bytes(entry.bytes)}</span></div><code className="file-path">{entry.path}</code></article>)}</div> : <Empty>{brew.status === 'missing' ? '本机未找到可用的 Homebrew。' : brew.status === 'ok' ? '工具没有返回候选条目。' : '没有取得可展示的候选，请查看原因后重试。'}</Empty>}{brew.rawSummary && <details className="tool-output"><summary>工具说明</summary><pre>{brew.rawSummary}</pre></details>}</> : !loading && <Empty icon="box">生成 Homebrew 只读预览，查看其报告的候选及限制。</Empty>}
    </section>
  </>;
}
