import { useEffect, useEffectEvent, useLayoutEffect, useMemo, useState } from 'react';

import { useViewMode, type ViewMode } from '@/components/page/view-toggle';
import { consoleScopeSignal } from '@/lib/api';

export const tokenStatuses = ['all', 'active', 'expired'] as const;

type Filters = {
  entry: string;
  searchQuery: string;
  statusFilter: typeof tokenStatuses[number];
  viewMode: ViewMode;
};
type Focus = 'search' | 'status' | 'view' | { row: string; grant: string | undefined; details: boolean };
type Snapshot = { filters: Filters; focus: Focus | null };

// Match the console's scroll history. Neither the router nor Web Storage receives the search text.
const visits = new Map<string, Snapshot>();
consoleScopeSignal.addEventListener('abort', () => visits.clear(), { once: true });

function listFocus(target: HTMLElement): Focus | null {
  if (target.matches('.access-title, .access-actions button')) {
    const row = target.closest<HTMLElement>('.access-card, .access-table tr')!;
    return { row: row.id, grant: row.dataset.tokenGrant, details: !target.matches('.access-title') };
  }
  if (target.closest('.search-field')) return 'search';
  if (target.matches('.token-toolbar select, .token-toolbar .filter-chip')) return 'status';
  if (target.matches('.view-toggle-button')) return 'view';
  return null;
}

function restoreFocus(focus: Focus) {
  const toolbar = document.querySelector('.grant-toolbar, .token-toolbar');
  const search = toolbar?.querySelector<HTMLInputElement>('input[type="search"]');
  let target: HTMLElement | null | undefined;
  if (focus === 'status') {
    const chip = toolbar?.querySelector<HTMLElement>('.filter-chip[aria-pressed="true"]');
    target = chip?.offsetHeight ? chip : toolbar?.querySelector('select');
  } else if (focus === 'view') {
    target = toolbar?.querySelector('.view-toggle-button[aria-pressed="true"]');
  } else if (focus !== 'search') {
    const row = document.getElementById(focus.row);
    if (row && row.dataset.tokenGrant === focus.grant) {
      target = row.querySelector<HTMLButtonElement>(focus.details ? '.access-actions button' : '.access-title');
    }
  }
  (target?.offsetHeight ? target : search)?.focus({ preventScroll: true });
  if (target && typeof focus === 'object') target.scrollIntoView({ block: 'nearest' });
}

export function useCredentialList(field: 'token' | 'grant', key: string, detail: boolean, ready: boolean) {
  const entry = field + ':' + key;
  const saved = useMemo(() => visits.get(entry), [entry]);
  const [preferredMode, setPreferredMode] = useViewMode(`remote-mcp.${field}s.view`, 'compact');
  const [edits, setEdits] = useState<Filters>();
  const filters: Filters = edits?.entry === entry ? edits : saved?.filters ?? {
    entry, searchQuery: '', statusFilter: 'all', viewMode: preferredMode,
  };

  function remember(next: Filters, focus: Focus | null) {
    if (consoleScopeSignal.aborted) return;
    visits.delete(entry);
    visits.set(entry, { filters: next, focus });
    if (visits.size > 50) visits.delete(visits.keys().next().value!);
  }

  function update(next: Filters) {
    remember(next, visits.get(entry)?.focus ?? null);
    setEdits(next);
  }

  const track = useEffectEvent((event: FocusEvent) => {
    const target = event.target;
    if (!(target instanceof HTMLElement) || !target.closest('[data-page-frame]') || target.closest('dialog')) return;
    const focus = listFocus(target);
    if (focus) remember(filters, focus);
  });
  useLayoutEffect(() => {
    if (detail) return;
    const onFocus = (event: FocusEvent) => track(event);
    document.addEventListener('focusin', onFocus);
    return () => document.removeEventListener('focusin', onFocus);
  }, [detail]);

  useEffect(() => {
    if (detail || !ready) return;
    const focus = visits.get(entry)?.focus;
    if (focus) restoreFocus(focus);
  }, [detail, entry, ready]);

  return {
    ...filters,
    setSearchQuery: (searchQuery: string) => update({ ...filters, searchQuery }),
    setStatusFilter: (statusFilter: Filters['statusFilter']) => update({ ...filters, statusFilter }),
    changeViewMode: (viewMode: ViewMode) => {
      setPreferredMode(viewMode);
      update({ ...filters, viewMode });
    },
  };
}
