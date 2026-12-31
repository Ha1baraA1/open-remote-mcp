import type { Location, NavigateFunction } from 'react-router';

type EntryKeys = { key: string; listSourceKey?: string };
type RouteEntry = Pick<Location, 'pathname' | 'search'> & EntryKeys;
type BrowserNavigation = {
  currentEntry: NavigationHistoryEntry | null;
  entries(): NavigationHistoryEntry[];
  updateCurrentEntry(options: { state: { consoleRoute: EntryKeys } }): void;
};

// Navigation API entries survive a reload. Keep only the router keys there, never page data or drafts.
const navigation = typeof window === 'undefined' ? undefined : (window as Window & { navigation?: BrowserNavigation }).navigation;
const entries = new Map<number, RouteEntry>();

export function instanceSettingsTab(path: string) {
  if (/^\/admin\/maintenance\/*$/i.test(path)) return 'maintenance';
  if (/^\/admin\/settings\/*$/i.test(path)) return 'general';
  return null;
}

function privateRoute(pathname: string, search: string) {
  return pathname.startsWith('/tokens/secret/') || pathname.startsWith('/devices/token/') ||
    new URLSearchParams(search).has('q');
}

export function rememberLocation({ key, pathname, search, state }: Location) {
  const current = window.history.state;
  if (!Number.isSafeInteger(current?.idx) || (current.key ?? 'default') !== key) return;
  const previous = entries.get(current.idx);
  entries.delete(current.idx);
  if (privateRoute(pathname, search)) return;
  const native = navigation?.currentEntry;
  const known = native?.getState()?.consoleRoute;
  const keys: EntryKeys = { key };
  // Changing list filters while a detail is open can replace the list on the next Back.
  const source = state?.listSourceKey;
  if (typeof source === 'string' && (
    (previous?.pathname === pathname && (source === previous.key || source === previous.listSourceKey)) ||
    (known?.key === key && known.listSourceKey === source)
  )) keys.listSourceKey = source;
  if (navigation && native && known?.key !== key) navigation.updateCurrentEntry({ state: { consoleRoute: keys } });
  entries.set(current.idx, { ...keys, pathname, search });
  if (entries.size > 50) entries.delete(entries.keys().next().value!);
}

function previousEntry(index: number, distance: number): RouteEntry | undefined {
  if (!navigation?.currentEntry) return entries.get(index - distance);
  const entry = navigation.entries()[navigation.currentEntry.index - distance];
  const keys = entry?.getState()?.consoleRoute;
  if (!entry?.sameDocument || !entry.url || typeof keys?.key !== 'string') return;
  const { pathname, search } = new URL(entry.url);
  if (!privateRoute(pathname, search)) return { ...keys, pathname, search };
}

export function hasListEntry(location: Location): boolean {
  if (typeof window === 'undefined') return false;
  const current = window.history.state;
  const listKey = location.state?.listEntryKey;
  if (!Number.isSafeInteger(current?.idx) || current.idx < 1 || current.key !== location.key || typeof listKey !== 'string') return false;
  const previous = previousEntry(current.idx, 1);
  return previous?.pathname === location.pathname && (previous.key === listKey || previous.listSourceKey === listKey);
}

export function returnToOrigin(navigate: NavigateFunction, location: Location, path: string) {
  const current = window.history.state;
  if (current && (current.key ?? 'default') !== location.key) return;
  // A drawer or an in-module drill-down may sit between the page and its external origin.
  const start = Number.isSafeInteger(current?.idx) ? current.idx : 0;
  for (let distance = 1; distance <= start; distance++) {
    const entry = previousEntry(start, distance);
    if (!entry) break;
    if (entry.pathname + entry.search === path) {
      if (location.pathname === '/admin/audit' && entry.pathname === location.pathname &&
          entry.key !== location.state.auditOriginKey) break;
      void navigate(-distance);
      return;
    }
    if (entry.pathname !== location.pathname) break;
  }
  // An unverified device deep link might now point at a different generation.
  const target = new URL(path, 'http://console.local');
  if (target.pathname === '/devices' || target.pathname === '/policies') target.searchParams.delete('device');
  void navigate(target.pathname + target.search, { replace: true });
}

export function parseReturnPath(raw: unknown): URL | null {
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.startsWith('//') || raw.includes('\\')) return null;
  if (/[\r\n\t]/.test(raw)) return null;
  const target = new URL(raw, 'http://console.local');
  return target.origin === 'http://console.local' && !privateRoute(target.pathname, target.search) ? target : null;
}

export function configOrigin(state: unknown, deviceId: string) {
  const fallback = { kind: 'list', path: '/devices' } as const;
  if (!state || typeof state !== 'object' || !('deviceOrigin' in state) || !('returnTo' in state)) return fallback;
  const target = parseReturnPath(state.returnTo);
  if (!target) return fallback;
  const path = target.pathname + target.search;
  if (state.deviceOrigin === 'versions' && target.pathname === '/versions') return { kind: 'versions', path } as const;
  if (target.pathname !== '/devices') return fallback;
  if (state.deviceOrigin === 'detail' && target.searchParams.get('device') === deviceId) return { kind: 'detail', path } as const;
  if (state.deviceOrigin === 'list' && !target.searchParams.has('device')) return { kind: 'list', path } as const;
  return fallback;
}

// The policy target can change while the source drawer stays on the original registration.
export function policyDeviceOrigin(state: unknown) {
  if (!state || typeof state !== 'object' || !('returnTo' in state)) return null;
  const target = parseReturnPath(state.returnTo);
  if (!target) return null;
  const path = target.pathname + target.search;
  if (target.pathname === '/devices' && !target.searchParams.has('device')) return { kind: 'list', path } as const;
  if (!('policyOrigin' in state)) return null;
  const source = state.policyOrigin;
  if (!source || typeof source !== 'object' || !('id' in source) || !('generation' in source) ||
      typeof source.id !== 'string' || !/^[a-z][a-z0-9-]{0,31}$/.test(source.id) ||
      typeof source.generation !== 'string' || !source.generation) return null;
  const { id, generation } = source;
  if (target.pathname === '/versions') return { kind: 'versions', path, id, generation } as const;
  if (target.pathname === '/devices' && target.searchParams.get('device') === id) {
    return { kind: 'detail', path, id, generation } as const;
  }
  return null;
}

export function policyVisitOrigin(location: Location, deviceId: string | null) {
  const source = parseReturnPath(location.state?.returnTo);
  return deviceId && source?.pathname === '/policies' && source.searchParams.get('device') === deviceId
    ? source.pathname + source.search : null;
}
