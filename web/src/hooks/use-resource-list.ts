import { useQuery, useQueryClient } from '@tanstack/react-query';

import { useToast } from '@/components/overlays/toast';
import { useI18n, type MessageKey } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { usePendingIds } from './use-pending-ids';

type Resource = 'approvals' | 'grants' | 'tokens';

export function useResourceList<K extends Resource, T extends Record<K, { id: string }[]>>(
  resource: K, get: (path: string, signal: AbortSignal) => Promise<T>, enabled = true,
) {
  const { t, translateNotice } = useI18n();
  const { notify } = useToast();
  const client = useQueryClient();
  const pending = usePendingIds();
  const queryKey = queryKeys[resource];
  const query = useQuery({
    queryKey, enabled, queryFn: ({ signal }) => get(`/api/${resource}`, signal),
    ...(resource === 'approvals' ? { staleTime: 0 } : {}),
  });

  async function removed(id: string, noticeCode: string | undefined, fallback: MessageKey, action?: { label: string; to: string }) {
    await client.cancelQueries({ queryKey });
    // Resolving one approval does not advance the list's "last synced" time.
    const updatedAt = resource === 'approvals' ? client.getQueryState(queryKey)?.dataUpdatedAt : undefined;
    client.setQueryData<T>(queryKey, current => current && {
      ...current, [resource]: current[resource].filter(row => row.id !== id),
    }, { updatedAt });
    notify({ tone: 'success', text: translateNotice(noticeCode) ?? t(fallback), action });
  }

  async function onSettled(_result: unknown, _error: unknown, { id }: { id: string }) {
    try {
      await client.invalidateQueries({ queryKey });
    } finally {
      pending.end(id);
    }
  }

  return { query, pending, removed, onSettled };
}
