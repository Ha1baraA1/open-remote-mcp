import { useMutation, useMutationState, useQueryClient } from '@tanstack/react-query';
import { useContext } from 'react';

import { useToast } from '@/components/overlays/toast';
import { useMountedRef } from '@/hooks/use-mounted';
import { apiDelete, ApiProblemError, consoleScopeSignal, isReauthCancelled, PROBLEM_CODES, refreshPassively } from '@/lib/api';
import { deviceKey, type Device, type DeviceInventory } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { SessionContext, type Session } from '@/lib/session-account';

const mutationKey = ['device-delete'] as const;

export function useDeviceDeletion() {
  const { authScope, userId } = useContext(SessionContext)!;
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const client = useQueryClient();
  const mounted = useMountedRef();
  // The same registration stays locked across navigation and until the reconciliation read completes.
  const deleting = useMutationState({
    filters: { mutationKey, status: 'pending' },
    select: operation => deviceKey(operation.state.variables as Device),
  });
  const refresh = () => refreshPassively(() => client.invalidateQueries({ queryKey: queryKeys.devices, exact: true }));
  const { mutate } = useMutation({
    mutationKey,
    gcTime: 0,
    networkMode: 'always',
    retry: false,
    mutationFn: async (device: Device) => {
      const key = deviceKey(device);
      const canSubmit = () => {
        const session = client.getQueryData<Session>(queryKeys.session);
        const inventory = client.getQueryState<DeviceInventory>(queryKeys.devices);
        if (!mounted.current || consoleScopeSignal.aborted) return false;
        if (session?.authScope === authScope && session.userId === userId && inventory?.status === 'success' &&
            !inventory.isInvalidated && inventory.data!.devices.some(row => deviceKey(row) === key)) return true;
        notify({ tone: 'warning', text: t('devices.deleteUnavailable') });
        return false;
      };
      if (!canSubmit()) return;
      const result = await apiDelete(`/api/devices/${encodeURIComponent(device.id)}`, {
        ifMatch: `"${device.generation}"`, userConfirmed: true, beforeRetry: canSubmit,
      });
      if (result?.ok !== true) throw new ApiProblemError(200, { code: PROBLEM_CODES.INVALID_RESPONSE });
      await client.cancelQueries({ queryKey: queryKeys.devices, exact: true });
      client.setQueryData<DeviceInventory>(queryKeys.devices, inventory => inventory && ({
        ...inventory, devices: inventory.devices.filter(row => deviceKey(row) !== key),
      }));
      if (mounted.current) notify({ tone: 'success', text: t('notice.device_deleted') });
      void refresh();
    },
    onError: async (error, device) => {
      if (isReauthCancelled(error) || consoleScopeSignal.aborted) return;
      if (error instanceof ApiProblemError && error.status >= 400 && error.status < 500 && error.status !== 408) {
        if (mounted.current) notify({
          tone: 'error', text: t('devices.deleteRejected', { id: device.id, reason: translateError(error, 'devices.actionFailed') }),
        });
        await refresh();
        return;
      }
      // A lost reply may follow a committed delete. Only a newer inventory can resolve the outcome.
      const prior = client.getQueryState(queryKeys.devices)?.dataUpdateCount;
      await refresh();
      if (!mounted.current || consoleScopeSignal.aborted) return;
      const latest = client.getQueryState<DeviceInventory>(queryKeys.devices)!;
      const confirmed = latest.status === 'success' && !latest.isInvalidated && prior !== undefined && latest.dataUpdateCount > prior;
      const row = latest.data?.devices.find(row => row.id === device.id);
      const text = !confirmed ? 'devices.deleteUnconfirmed'
        : !row ? 'devices.deleteAbsent'
        : row.generation === device.generation ? 'devices.deletePresent' : 'devices.deleteReplaced';
      notify({ tone: 'warning', text: t(text, { id: device.id }) });
    },
  });
  return { deleting, remove: mutate };
}
