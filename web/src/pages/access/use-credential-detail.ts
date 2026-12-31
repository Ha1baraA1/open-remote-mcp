import { useQueryClient } from '@tanstack/react-query';
import { useCallback, useEffect, useState } from 'react';
import { useLocation, useNavigate, useNavigationType, useSearchParams } from 'react-router';

import { queryKeys } from '@/lib/query-keys';
import { hasListEntry, parseReturnPath, returnToOrigin } from '@/lib/return-navigation';
import { useCredentialList } from './use-credential-list';

export function useCredentialDetail(field: 'grant' | 'token', ready: boolean) {
  const client = useQueryClient();
  const location = useLocation();
  const navigate = useNavigate();
  const navigationType = useNavigationType();
  const [params, setParams] = useSearchParams();
  const id = params.get(field);
  const origin = parseReturnPath(location.state?.returnTo);
  const returnTo = origin && origin.pathname + origin.search;
  const listEntryKey = id && typeof location.state?.listEntryKey === 'string' ? location.state.listEntryKey : null;
  const list = useCredentialList(field, listEntryKey ?? location.key, Boolean(id), ready);
  const fromDevice = Boolean(id && !listEntryKey && (origin?.pathname === '/versions'
    || (origin?.pathname === '/devices' && origin.searchParams.get('device'))));
  const restore = navigationType === 'POP' && id !== null && Boolean(listEntryKey || returnTo);
  const [verifiedKey, setVerifiedKey] = useState<string | null>(null);

  const openDetail = useCallback((id: string, button: HTMLButtonElement, tokenGrantId?: string) => {
    button.focus({ preventScroll: true });
    const next = new URLSearchParams(params);
    next.set(field, id);
    setParams(next, { state: {
      listEntryKey: location.key,
      ...(returnTo && { returnTo }),
      ...(tokenGrantId && { tokenGrantId }),
    } });
  }, [field, location.key, params, returnTo, setParams]);

  const closeDetail = useCallback(() => {
    if (hasListEntry(location)) {
      void navigate(-1);
      return;
    }
    if (fromDevice && returnTo) {
      returnToOrigin(navigate, location, returnTo);
      return;
    }
    const next = new URLSearchParams(params);
    next.delete(field);
    setParams(next, { replace: true, state: returnTo ? { returnTo } : null });
  }, [field, fromDevice, location, navigate, params, returnTo, setParams]);

  // Another session may have revoked or rotated a credential before its event reached this tab.
  useEffect(() => {
    if (!restore) {
      setVerifiedKey(null);
      return;
    }
    const queryKey = field === 'grant' ? queryKeys.grants : queryKeys.tokens;
    const query = client.getQueryCache().find({ queryKey, exact: true })!;
    const revision = query.state.dataUpdateCount;
    let current = true;
    void client.refetchQueries({ queryKey, exact: true }).then(() => {
      if (!current || window.history.state?.key !== location.key) return;
      // A cancelled refetch can resolve with its previous successful data.
      const { status, fetchStatus, dataUpdateCount } = query.state;
      if (status !== 'success' || fetchStatus !== 'idle' || dataUpdateCount === revision) closeDetail();
      else setVerifiedKey(location.key);
    });
    return () => { current = false; };
  }, [client, closeDetail, field, location.key, restore]);

  return {
    list, id, openDetail, closeDetail, fromDevice,
    verifying: restore && verifiedKey !== location.key,
    tokenGrantId: location.state?.tokenGrantId as string | undefined,
  };
}
