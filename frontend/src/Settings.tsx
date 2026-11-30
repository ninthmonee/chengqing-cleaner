import { useRef, useState } from 'react';
import { ProtectionList } from './ProtectionList';
import { api } from './client';
import { errorText } from './format';
import { Button, Dialog, ErrorBox } from './shared';
import type { Protection, ProviderRequest, Settings, Theme } from './types';
export const themes: { id: Theme; name: string; description: string }[] = [
  { id: 'forest', name: '森林夜色', description: '深灰 · 绿色' }, { id: 'glacier', name: '冰川白昼', description: '冷白 · 青绿色' }, { id: 'ocean', name: '深海蓝', description: '深蓝灰 · 浅蓝' }, { id: 'silver', name: '银雾灰', description: '浅灰 · 钴蓝' }, { id: 'obsidian', name: '曜石黑', description: '炭黑 · 浅金' }, { id: 'moon', name: '月光紫', description: '墨紫 · 浅紫' }, { id: 'rose', name: '玫瑰石', description: '灰白 · 玫瑰红' }, { id: 'polar', name: '极地青', description: '冰白 · 青色' },
];
const providers = [
  { id: 'openai', name: 'OpenAI', endpoint: 'https://api.openai.com/v1', model: 'gpt-4.1-mini', keyRequired: true },
  { id: 'deepseek', name: 'DeepSeek', endpoint: 'https://api.deepseek.com/v1', model: 'deepseek-chat', keyRequired: true },
  { id: 'anthropic', name: 'Anthropic', endpoint: 'https://api.anthropic.com/v1', model: 'claude-sonnet-4-20250514', keyRequired: true },
  { id: 'qwen', name: '通义千问', endpoint: 'https://dashscope.aliyuncs.com/compatible-mode/v1', model: 'qwen-plus', keyRequired: true },
  { id: 'ollama', name: 'Ollama', endpoint: 'http://127.0.0.1:11434/v1', model: 'llama3.2', keyRequired: false },
  { id: 'custom', name: '自定义接口', endpoint: '', model: '', keyRequired: false },
];
export function SettingsDialog({ settings, protections, onProtections, onSettings, onClose, policyBusy = false, initialTab = 'ai' }: { settings: Settings; protections: Protection[]; onProtections: (value: Protection[]) => void; onSettings: (value: Settings) => void; onClose: () => void; policyBusy?: boolean; initialTab?: 'ai' | 'appearance' | 'protection' }) {
  const [tab, setTab] = useState(initialTab), [id, setId] = useState(settings.defaultProviderId || 'openai');
  const [drafts, setDrafts] = useState<Record<string, ProviderRequest>>({});
  const [busy, setBusy] = useState(''), [error, setError] = useState(''), [note, setNote] = useState(''), [visibleKey, setVisibleKey] = useState(false), [removing, setRemoving] = useState(false);
  const busyRef = useRef(false);
  const provider = providers.find(p => p.id === id)!;
  const isDefault = settings.defaultProviderId === id;
  const saved = settings.providers.find(p => p.id === id);
  const draft = drafts[id] || { id, apiKey: '', endpoint: saved?.endpoint || provider.endpoint, model: saved?.model || provider.model, makeDefault: !settings.defaultProviderId || settings.defaultProviderId === id };
  const change = (key: keyof ProviderRequest, value: string | boolean) => { setDrafts(old => ({ ...old, [id]: { ...draft, [key]: value } })); setNote(''); setError(''); };
  async function perform(action: string) {
    if (busyRef.current) return; busyRef.current = true; setBusy(action); setError(''); setNote('');
    try {
      if (action === 'remove') { onSettings(await api.removeProvider(id)); setRemoving(false); setDrafts(old => { const next = { ...old }; delete next[id]; return next; }); setNote('配置与安全存储中的密钥已移除。'); }
      else {
        if (!draft.model.trim() || /\s/.test(draft.model.trim())) throw new Error('请填写不含空格的模型 ID。');
        let address: URL; try { address = new URL(draft.endpoint); } catch { throw new Error('请填写完整的 HTTP(S) 接口基础地址。'); }
        if (!['http:', 'https:'].includes(address.protocol) || address.username || address.password || address.search || address.hash) throw new Error('请填写不含凭据、查询参数或片段的 HTTP(S) 基础地址。');
        if (provider.keyRequired && !draft.apiKey?.trim() && !saved?.hasKey) throw new Error('请填写 API Key。');
        if (action === 'test') { const result = await api.testProvider({ ...draft, apiKey: draft.apiKey?.trim() || undefined }); setNote(result.message); if (!result.ok) setError(result.message || '连接测试未通过。'); }
        else { onSettings(await api.saveProvider({ ...draft, makeDefault: isDefault || !settings.defaultProviderId || draft.makeDefault, apiKey: draft.apiKey?.trim() || undefined })); setDrafts(old => ({ ...old, [id]: { ...draft, apiKey: '' } })); setNote('配置已保存；密钥由系统安全存储管理。'); }
      }
    } catch (e) { setError(errorText(e)); } finally { busyRef.current = false; setBusy(''); }
  }
  const changeTheme = async (theme: Theme) => { if (busyRef.current) return; busyRef.current = true; setBusy('theme'); setError(''); try { onSettings(await api.preferences(theme)); } catch (e) { setError(errorText(e)); } finally { busyRef.current = false; setBusy(''); } };
  return <Dialog title="设置" kind="app-settings-dialog" onClose={onClose} busy={!!busy}>
    <div className="settings-tabs" role="tablist" aria-label="设置分类">{(['ai', 'appearance', 'protection'] as const).map((key, index, tabs) => <button type="button" id={'tab-' + key} role="tab" aria-selected={tab === key} aria-controls={'panel-' + key} tabIndex={tab === key ? 0 : -1} className="settings-tab" disabled={!!busy} key={key} onClick={() => { setTab(key); setError(''); setNote(''); }} onKeyDown={event => { if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) { event.preventDefault(); if (busyRef.current) return; const next = event.key === 'Home' ? tabs[0] : event.key === 'End' ? tabs[tabs.length - 1] : tabs[(index + (event.key === 'ArrowLeft' ? tabs.length - 1 : 1)) % tabs.length]; setTab(next); requestAnimationFrame(() => document.getElementById('tab-' + next)?.focus()); } }}>{key === 'ai' ? '供应商配置' : key === 'appearance' ? '外观主题' : '保护名单'}</button>)}</div>
    <div className="settings-scroll">{(['ai', 'appearance', 'protection'] as const).filter(key => key !== tab).map(key => <div key={key} role="tabpanel" id={'panel-' + key} aria-labelledby={'tab-' + key} hidden />)}<div role="tabpanel" id={'panel-' + tab} aria-labelledby={'tab-' + tab}>
      {error && <ErrorBox text={error} dismiss={() => setError('')} />}
      {tab === 'protection' ? <><ProtectionList protections={protections} busy={!!busy || policyBusy} onRemove={id => { if (busyRef.current || policyBusy) return; busyRef.current = true; setBusy('protection'); setError(''); void api.removeProtection(id).then(value => { onProtections(value); setNote('已解除保护。重新扫描后可独立选择是否处理。'); }).catch(error => setError(errorText(error))).finally(() => { busyRef.current = false; setBusy(''); }); }} />{note && <p role="status" className="theme-note">{note}</p>}</> : tab === 'appearance' ? <><div className="theme-grid">{themes.map(t => <button type="button" className={'theme-option theme-' + t.id} key={t.id} aria-pressed={settings.theme === t.id} disabled={!!busy} onClick={() => void changeTheme(t.id)}><span className="theme-mini"><span className="theme-mini-body"><span className="theme-mini-orb" /></span></span><strong>{t.name}</strong><small>{t.description}</small></button>)}</div><p className="theme-note">主题即时应用并保存至本地设置。</p></> : <>
        <label className="llm-field"><span>模型供应商</span><select value={id} disabled={!!busy} onChange={e => { setId(e.target.value); setVisibleKey(false); setError(''); setNote(''); setRemoving(false); }}>{providers.map(p => <option key={p.id} value={p.id}>{p.name}{settings.defaultProviderId === p.id ? ' · 默认' : settings.providers.some(x => x.id === p.id) ? ' · 已配置' : ''}</option>)}</select></label>
        <div className="provider-heading"><h3>{provider.name}</h3><span className="badge">{saved ? '已配置' : '尚未配置'}</span></div>
        <form onSubmit={e => { e.preventDefault(); void perform('save'); }}><fieldset disabled={!!busy} className="provider-form-fields"><div className="llm-field"><label htmlFor="provider-key">API Key {provider.keyRequired ? '（必填）' : '（可选）'}</label><div className="ai-key-control"><input id="provider-key" aria-describedby="provider-key-hint" type={visibleKey ? 'text' : 'password'} autoComplete="off" spellCheck={false} value={draft.apiKey || ''} onChange={e => change('apiKey', e.target.value)} placeholder={saved?.hasKey ? '已安全保存；留空保留原密钥' : '填写 API Key'} maxLength={512} /><button type="button" className="ai-key-toggle" aria-label={visibleKey ? '隐藏密钥' : '显示密钥'} aria-pressed={visibleKey} onClick={() => setVisibleKey(!visibleKey)}>{visibleKey ? '隐藏' : '显示'}</button></div><small id="provider-key-hint">{saved?.hasKey ? '留空保留已保存密钥；更改接口来源时须重新填写。' : '密钥仅保存至系统钥匙串。'}</small></div>
        <label className="llm-field"><span>默认模型</span><input value={draft.model} onChange={e => change('model', e.target.value)} required maxLength={128} spellCheck={false} /><small>填写账户或本机实际可用的模型 ID。</small></label>
        <label className="llm-field"><span>接口基础地址</span><input type="url" value={draft.endpoint} onChange={e => change('endpoint', e.target.value)} required maxLength={512} spellCheck={false} /><small>无需添加 /chat/completions 或 /messages。</small></label>
        <label className="confirm-label"><input type="checkbox" checked={isDefault || !settings.defaultProviderId || draft.makeDefault} onChange={e => change('makeDefault', e.target.checked)} disabled={!settings.defaultProviderId || isDefault} />设为默认建议模型</label>{isDefault && <small>切换默认模型时，请选择其他供应商并设为默认。</small>}</fieldset>
        <div className="ai-test-result" role="status">{busy === 'test' ? '正在连接供应商，请稍候…' : note || '测试将查询模型是否可用，不生成内容。'}</div>
        <p className="ai-settings-foot">AI 仅在你点击“请求解释”后接收该项的归属、类别、大小和证据摘要。不发送文件正文、完整路径或密钥，不更改勾选，不执行文件操作。</p>
        <div className="settings-panel-actions"><Button onClick={() => void perform('test')} disabled={!!busy}>测试连接</Button><button type="submit" className="btn primary" disabled={!!busy}>{busy === 'save' ? '正在保存…' : '保存配置'}</button></div></form>
        {saved && <div className="provider-remove">{removing ? <div className="notice">移除此供应商配置及密钥？<div className="dialog-actions"><Button onClick={() => setRemoving(false)} disabled={!!busy}>取消</Button><Button variant="danger" onClick={() => void perform('remove')} disabled={!!busy}>确认移除</Button></div></div> : <Button variant="ghost" onClick={() => setRemoving(true)} disabled={!!busy}>移除配置</Button>}</div>}
      </>}
    </div><div className="dialog-actions"><Button onClick={onClose} disabled={!!busy}>完成</Button></div></div>
  </Dialog>;
}
