import type { Item, Protection } from './types';
// This is presentation filtering. The native executor independently enforces policy.
export function protectionFor(item: Item, protections: Protection[], kind?: Protection['kind']): Protection | undefined {
  const path = item.path.normalize('NFD').toLowerCase();
  return protections.find(entry => (!kind || entry.kind === kind) && (entry.kind === 'app'
    ? entry.value === item.appId
    : path === entry.value.normalize('NFD').toLowerCase() || path.startsWith(entry.value.normalize('NFD').toLowerCase().replace(/\/+$/, '') + '/')));
}
