import { useQueryClient } from '@tanstack/react-query';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { useLocation, useNavigate, useNavigationType } from 'react-router';

import { queryKeys } from '@/lib/query-keys';
import { hasListEntry } from '@/lib/return-navigation';

// Keep the editor kind and registration in the console session. A history entry
// identifies only its parent, never an edit, release selection or confirmation.
export function useDeviceModal<T>() {
  const client = useQueryClient();
  const location = useLocation();
  const navigate = useNavigate();
  const navigationType = useNavigationType();
  const { key, pathname, search, state } = location;
  const modal = state?.deviceModal === true && typeof state.listEntryKey === 'string';
  const entry: string = modal ? state.listEntryKey : key;
  const [closing, setClosing] = useState(false);
  const [verified, setVerified] = useState<string | null>(null);
  const target = useMemo(() => modal ? client.getQueryData<T>(['device-modal', pathname, entry]) : null,
    [client, entry, modal, pathname]);

  const openDialog = useCallback((target: T) => {
    client.setQueryData(['device-modal', pathname, key], target);
    void navigate(pathname + search, { state: { ...state, deviceModal: true, listEntryKey: key } });
  }, [client, key, navigate, pathname, search, state]);

  const closeDialog = useCallback(() => {
    if (window.history.state?.key === key) setClosing(true);
  }, [key]);

  useEffect(() => {
    if (!modal) {
      setClosing(false);
      setVerified(null);
      return;
    }
    // Explicit dismissal first unmounts any draft and confirmation guards.
    if (closing || !target) {
      if (hasListEntry(location)) void navigate(-1);
      else void navigate(pathname + search, { replace: true, state: {
        returnTo: state.returnTo, deviceGeneration: state.deviceGeneration,
      } });
      return;
    }
    if (navigationType !== 'POP') return;
    let active = true;
    void client.refetchQueries({ queryKey: queryKeys.devices, exact: true }, { cancelRefetch: false, throwOnError: true })
      .then(() => { if (active) setVerified(key); }, () => { if (active) closeDialog(); });
    return () => { active = false; };
  }, [client, closeDialog, closing, key, location, modal, navigate, navigationType, pathname, search, state, target]);

  const dialog = closing || (navigationType === 'POP' && verified !== key) ? null : target;
  return { entry, dialog, openDialog, closeDialog };
}
