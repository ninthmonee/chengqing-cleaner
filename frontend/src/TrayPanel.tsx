import { useEffect, useRef, useState } from 'react';
import { listen } from '@tauri-apps/api/event';
import { api, desktop } from './client';
import { bytes, errorText, recommended, statusName, total } from './format';
import { Button, ErrorBox, Icon } from './shared';
import { useScan } from './useScan';
import type { ExecutionResult, Overview, Plan, ScanResult } from './types';

export function TrayPanel() {
  const [overview, setOverview] = useState<Overview | null>(null), [snapshot, setSnapshot] = useState<ScanResult | null>(null);
  const [step, setStep] = useState<'idle' | 'review' | 'done'>('idle'), [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false), [error, setError] = useState(''), [note, setNote] = useState('');
  const [executing, setExecuting] = useState(false), [stopping, setStopping] = useState(false), [result, setResult] = useState<ExecutionResult | null>(null);
  const [retry, setRetry] = useState(false);
  const busyRef = useRef(false);
  const attemptRef = useRef<{ plan: Plan; confirmation: string; requestId: string } | null>(null);
  const scan = useScan(value => { setSnapshot(value); setStep('review'); setConfirmed(false); attemptRef.current = null; setRetry(false); });
  const candidates = (snapshot?.items || []).filter(item => item.category === 'cache' && recommended(item));
  const hide = () => { void api.hideTray().catch(e => setError(errorText(e))); };
  const showMain = (view?: string) => { void api.showMain(view).catch(e => setError(errorText(e))); };
  useEffect(() => {
    if (!desktop) return;
    let active = true;
    const refresh = () => {
      void api.overview().then(value => { if (active) setOverview(value); }).catch(e => { if (active) setError(errorText(e)); });
      void api.settings().then(value => { if (active) document.documentElement.dataset.theme = value.theme; }).catch(e => { if (active) setError(errorText(e)); });
    };
    refresh();
    const timer = setInterval(refresh, 15000);
    const events = [listen('settings-changed', refresh), listen('refresh-overview', refresh), listen('policy-changed', () => { if (attemptRef.current) { setNote('保护名单已变化，请先重试核对当前处理请求。'); return; } setSnapshot(null); setStep('idle'); setConfirmed(false); setRetry(false); setNote('保护名单已更新，请重新扫描缓存后再审阅。'); })];
    const escape = (event: KeyboardEvent) => { if (event.key === 'Escape') { event.preventDefault(); hide(); } };
    document.addEventListener('keydown', escape);
    return () => { active = false; clearInterval(timer); events.forEach(event => { void event.then(stop => stop()).catch(() => {}); }); document.removeEventListener('keydown', escape); };
  }, []);
  async function run(action: () => Promise<void>) {
    if (busyRef.current) return;
    busyRef.current = true; setBusy(true); setError('');
    try { await action(); } catch (e) { setError(errorText(e)); }
    finally { busyRef.current = false; setBusy(false); }
  }
  async function execute() {
    await run(async () => {
      if (!snapshot) return;
      let attempt = attemptRef.current;
      if (!attempt) {
        const plan = await api.plan(snapshot.snapshotId, candidates.map(item => item.id), 'quarantine');
        const confirmation = await api.confirm(plan);
        if (!confirmation) { setNote('已取消系统确认，文件未处理。'); return; }
        attempt = { plan, confirmation, requestId: crypto.randomUUID() };
        attemptRef.current = attempt;
      }
      setExecuting(true);
      let value: ExecutionResult;
      try { value = await api.execute(attempt.plan, attempt.confirmation, attempt.requestId); }
      catch (e) { setRetry(true); throw new Error('执行结果尚未确认。请重试核对同一请求，不会重新提交处理授权。' + errorText(e)); }
      finally { setExecuting(false); setStopping(false); }
      attemptRef.current = null; setRetry(false); setResult(value); setStep('done'); setSnapshot(null); setConfirmed(false); setNote('');
    });
  }
  const begin = () => void run(async () => { setNote(''); setResult(null); await scan.start(['cache', 'browser', 'dev'], 'tray'); });
  return <div className="tray-app">
    <header className="popover-heading"><strong className="od-row"><Icon name="shield" />澄清 · 本机状态</strong><button type="button" className="icon-button" aria-label="收起面板" onClick={hide}><Icon name="close" /></button></header>
    {error && <ErrorBox text={error} dismiss={() => setError('')} />}{scan.error && <ErrorBox text={scan.error} />}
    {!desktop ? <p>系统信息与文件操作需要桌面运行环境。</p> : <>
      <div className="popover-disk"><span className="muted small">磁盘可用</span><strong className="tray-disk-number">{overview ? bytes(overview.availableBytes) : '读取中…'}</strong><small>{overview?.diskName} {overview ? '/ ' + bytes(overview.totalBytes) : ''}</small></div>
      <div className="popover-metrics"><div className="od-stat"><span>CPU 使用率</span><strong>{overview?.cpuPercent == null ? '采样中' : overview.cpuPercent.toFixed(1) + '%'}</strong></div><div className="od-stat"><span>内存使用</span><strong>{overview?.memoryUsedBytes == null ? '尚无读数' : bytes(overview.memoryUsedBytes)}</strong><small>{overview?.memoryTotalBytes ? '/ ' + bytes(overview.memoryTotalBytes) : ''}</small></div></div>
      <div className="quick-scan">
        {scan.running ? <><h3>正在只读扫描缓存</h3><p role="status">{scan.status?.phase}</p><progress aria-label="正在扫描，总量尚未确定" /><Button onClick={() => void scan.cancel()} disabled={scan.cancelling}>{scan.cancelling ? '正在取消…' : '取消扫描'}</Button></> : step === 'review' ? <>
          <h3>确认缓存隔离</h3><p>{snapshot?.cancelled ? '仅包含取消前已检查的缓存。' : '应用、浏览器与构建缓存。'}同盘隔离仍占空间。</p>
          {snapshot && <details><summary>检查覆盖与限制</summary>{snapshot.coverage.map(row => <p key={row.scopeId}>{statusName(row.status)}：{row.message}</p>)}</details>}
          {candidates.map(item => <div className="quick-review" key={item.id}><span className="od-field"><strong>{item.appName} · {item.name}</strong><small>{item.impact}</small></span><span className="mono">{bytes(item.bytes)}</span></div>)}
          {!candidates.length ? <p>本次没有可直接隔离的缓存。完整窗口可另行扫描查看待处理原因。</p> : <><p>逻辑大小：{bytes(total(candidates))}</p><label className="quick-choice"><input type="checkbox" checked={confirmed} disabled={busy || retry} onChange={e => setConfirmed(e.target.checked)} />我已了解重建影响，同意先隔离。</label><Button variant="primary" disabled={!confirmed || busy} onClick={() => void execute()}>{busy ? '正在处理…' : retry ? '重试核对同一请求' : '继续并确认隔离'}</Button>{executing && <Button disabled={stopping} onClick={() => { setStopping(true); void api.stopExecution().then(() => setNote('已请求停止后续处理；已完成的操作不会撤销。')).catch(e => { setError(errorText(e)); setStopping(false); }); }}>{stopping ? '正在停止后续处理…' : '停止后续处理'}</Button>}</>}
          <Button variant="ghost" disabled={busy || retry} onClick={() => { setStep('idle'); setConfirmed(false); }}>返回</Button>
        </> : step === 'done' && result ? <>
          <h3>处理结果：{statusName(result.status)}</h3><p>成功处理逻辑大小 {bytes(result.succeededBytes)}；失败或部分完成 {result.failedCount} 项，待处理 {result.pendingCount} 项。</p>
          {result.results.map((row, index) => <p key={row.itemId + ':' + index}>{row.name} · {statusName(row.status)}{row.message ? '：' + row.message : ''}</p>)}
          {result.measurementWarning && <ErrorBox text={result.measurementWarning} />}<Button onClick={() => showMain('history')}>查看完整记录</Button><Button onClick={() => showMain('vault')}>查看隔离内容</Button><Button variant="ghost" onClick={begin} disabled={busy}>重新扫描缓存</Button>
        </> : <><h3>从缓存开始</h3><p>只读检查后先审阅影响，再确认隔离。不会直接删除。</p><Button variant="primary" icon="scan" disabled={busy} onClick={begin}>扫描缓存</Button></>}
        {note && <p role="status">{note}</p>}
      </div>
    </>}
    <div className="popover-foot"><button type="button" className="text-button" onClick={() => showMain()}>打开完整窗口 <Icon name="chevron" /></button></div>
  </div>;
}
