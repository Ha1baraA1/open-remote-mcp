import type { QueryCache, QueryKey } from '@tanstack/react-query';

import { isAccessDenied } from './api';

function resourceKey(key: QueryKey) {
  if (key[0] === 'job-detail') return ['jobs'];
  if (key[0] === 'admin') return key.slice(0, key[1] === 'audit' ? 3 : 2);
  return key.slice(0, 1);
}

// A resource 403 revokes its cached projections, not the session. A later 5xx must not resurrect them.
export function clearDeniedData(cache: QueryCache, queryKey: QueryKey, error: Error) {
  if (!isAccessDenied(error)) return;
  const resource = resourceKey(queryKey);
  for (const entry of cache.getAll()) {
    const key = resourceKey(entry.queryKey);
    if (!resource.every((part, index) => part === key[index])) continue;
    if (!entry.getObserversCount()) {
      cache.remove(entry);
      continue;
    }
    if (!entry.isActive() && entry.state.data === undefined) continue;
    if (entry.state.fetchStatus !== 'idle') void entry.cancel({ silent: true });
    entry.setState({
      data: undefined, dataUpdatedAt: 0, dataUpdateCount: entry.state.dataUpdateCount + 1,
      error, status: 'error', fetchStatus: 'idle',
    });
  }
}
