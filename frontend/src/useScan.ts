import { useEffect, useRef, useState } from 'react';
import { api } from './client';
import { errorText } from './format';
import type { ScanResult, ScanStatus } from './types';

export function useScan(onComplete: (result: ScanResult, kind: 'scan' | 'recheck') => void) {
  const [taskId, setTaskId] = useState<string | null>(null);
  const [status, setStatus] = useState<ScanStatus | null>(null);
  const [error, setError] = useState('');
  const [cancelling, setCancelling] = useState(false);
  const [starting, setStarting] = useState(false);
  const owner = useRef<string | 'starting' | null>(null);
  const cancelQueued = useRef(false);
  const kindRef = useRef<'scan' | 'recheck'>('scan');
  const callback = useRef(onComplete);
  callback.current = onComplete;
  useEffect(() => {
    if (!taskId) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const next = await api.scanStatus(taskId!);
        if (!active) return;
        setStatus(next);
        setError('');
        if (next.status !== 'running') {
          owner.current = null;
          setTaskId(null);
          setCancelling(false);
          if (next.result) callback.current(next.result, kindRef.current);
          else setError(next.error || (next.status === 'cancelled' ? '扫描已取消，未产生完整项目。' : '扫描未完成，没有有效结果。'));
          return;
        }
      } catch (e) {
        if (active) setError('暂时无法读取扫描状态，任务状态尚未确认，将继续核对：' + errorText(e));
      }
      if (active) timer = setTimeout(() => void poll(), 600);
    }
    void poll();
    return () => { active = false; clearTimeout(timer); };
  }, [taskId]);
  async function begin(kind: 'scan' | 'recheck', request: () => Promise<string>) {
    if (owner.current) throw new Error('当前窗口已有检查任务，请等待完成或取消。');
    owner.current = 'starting'; kindRef.current = kind;
    cancelQueued.current = false; setCancelling(false);
    setStarting(true); setError('');
    try {
      const id = await request();
      owner.current = id;
      setStatus({ id, status: 'running', phase: kind === 'recheck' ? '正在重新检查所选项目' : '正在启动只读扫描' });
      setTaskId(id);
      if (cancelQueued.current) { try { await api.cancelScan(id); } catch (e) { setCancelling(false); setError(errorText(e)); } }
    } catch (e) { owner.current = null; throw e; }
    finally { setStarting(false); }
  }
  const start = (scopeIds: string[], source = 'main') => begin('scan', () => api.scan(scopeIds, source));
  const recheck = (snapshotId: string, itemId: string) => begin('recheck', () => api.recheckPending(snapshotId, itemId));
  async function cancel() {
    const id = owner.current;
    if (!id || cancelling) return;
    if (id === 'starting') { cancelQueued.current = true; setCancelling(true); return; }
    setCancelling(true);
    try { await api.cancelScan(id); }
    catch (e) { setCancelling(false); setError(errorText(e)); }
  }
  return { running: starting || !!taskId, status, error, cancelling, start, recheck, cancel };
}
