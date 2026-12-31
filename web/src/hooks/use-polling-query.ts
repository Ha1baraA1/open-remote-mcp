import {
  focusManager,
  hashKey,
  onlineManager,
  useMutation,
  useQuery,
  useQueryClient,
  type QueryClient,
  type QueryKey,
} from '@tanstack/react-query';
import { useEffect } from 'react';

import { ApiProblemError, apiGet, consoleScopeSignal, refreshPassively } from '@/lib/api';
import { clearDeniedData } from '@/lib/query-cache';

export function pollPassively(client: QueryClient, queryKey: QueryKey) {
  if (consoleScopeSignal.aborted || !focusManager.isFocused() || !onlineManager.isOnline()) return;
  void refreshPassively(() => client.refetchQueries({ queryKey, exact: true, type: 'active' }, { cancelRefetch: false }));
}

export async function refreshPollingQuery<T>(client: QueryClient, queryKey: QueryKey, path: string): Promise<void> {
  await client.cancelQueries({ queryKey, exact: true });
  const cache = client.getQueryCache();
  const query = cache.find({ queryKey, exact: true });
  if (!query) return;
  const revision = query.state.dataUpdateCount;
  // Cache eviction, permission loss and newer writes all supersede this read.
  const current = () => cache.get(query.queryHash) === query && query.state.dataUpdateCount === revision;
  let data: T;
  try {
    data = await apiGet<T>(path);
  } catch (error) {
    // A manual read is outside the cache, so even a fetch for this exact key must be stopped on denial.
    if (error instanceof ApiProblemError && cache.get(query.queryHash) === query) clearDeniedData(cache, queryKey, error);
    throw error;
  }
  if (!current()) return;
  await client.cancelQueries({ queryKey, exact: true });
  consoleScopeSignal.throwIfAborted();
  if (current()) client.setQueryData(queryKey, data);
}

// Active navigation and manual refreshes renew builtin sessions; scheduled polls send X-Console-Passive: 1.
export function usePollingQuery<T>(queryKey: QueryKey, path: string, interval: number, staleTime = 0) {
  const client = useQueryClient();
  const keyHash = hashKey(queryKey);
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => apiGet<T>(path, signal),
    staleTime,
  });
  const manual = useMutation({
    mutationFn: (request: { key: QueryKey; path: string; previousError: Error | null }) =>
      refreshPollingQuery<T>(client, request.key, request.path),
  });
  const sameQuery = manual.variables !== undefined && hashKey(manual.variables.key) === keyHash;
  const refreshing = sameQuery && manual.isPending;
  useEffect(() => {
    if (interval <= 0 || refreshing) return;
    const timer = globalThis.setInterval(() => pollPassively(client, queryKey), interval);
    return () => globalThis.clearInterval(timer);
  }, [client, interval, keyHash, refreshing]);
  const { data, dataUpdatedAt, errorUpdatedAt, isPending } = query;
  // A retry clears the mutation error immediately. Keep it until this scope gets a newer read.
  const manualError = sameQuery && manual.submittedAt >= Math.max(dataUpdatedAt, errorUpdatedAt)
    ? manual.isPending ? manual.variables.previousError : manual.error
    : null;
  return {
    data, dataUpdatedAt, isPending, isFetchedAfterMount: query.isFetchedAfterMount, isSuccess: query.isSuccess,
    isFetching: query.isFetching || refreshing,
    refresh: () => manual.mutate({ key: queryKey, path, previousError: manualError }),
    error: manualError ?? query.error,
  };
}
