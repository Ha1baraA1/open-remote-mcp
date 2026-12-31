import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useId, useState } from 'react';

import { ConfirmDialog, discardConfirmation } from '@/components/overlays/confirm-dialog';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { useToast } from '@/components/overlays/toast';
import {
  OutputRedactionCard,
  type BaselineSummary,
  type OutputRedaction,
  type OutputRedactionSnapshot,
} from '@/components/settings/output-redaction';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { ApiProblemError, apiGet, apiPut } from '@/lib/api';
import { deviceKey, type Device } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';

type DevicePolicy = {
  outputRedaction: OutputRedaction;
  baseline: BaselineSummary;
  revision: string;
};

export function DeviceRedactionDialog({ device, fromDetail, onClose }: { device: Device; fromDetail: boolean; onClose: () => void }) {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const title = useId();
  const client = useQueryClient();
  const queryKey = queryKeys.deviceRedaction(deviceKey(device));
  const path = `/api/devices/${encodeURIComponent(device.id)}/output-redaction`;
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => apiGet<DevicePolicy>(path, signal),
  });
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const save = useMutation({
    gcTime: 0,
    mutationFn: ({ outputRedaction, expectedRevision }: { outputRedaction: OutputRedaction; expectedRevision: string }) =>
      apiPut<DevicePolicy>(
        path,
        { outputRedaction, expectedRevision },
        { ifMatch: `"${device.generation}"` },
      ),
    onSuccess: async saved => {
      await client.cancelQueries({ queryKey });
      client.setQueryData(queryKey, saved);
      void client.invalidateQueries({ queryKey: queryKeys.devices });
    },
    onError: err => {
      if (err instanceof ApiProblemError && (err.status === 412 || err.status === 404)) {
        notify({
          tone: 'error',
          text: translateError(err, err.status === 412 ? 'error.device_changed' : 'error.not_found'),
        });
        void client.invalidateQueries({ queryKey: queryKeys.devices });
        onClose();
      }
    },
  });

  async function handleReload(): Promise<OutputRedactionSnapshot | undefined> {
    const result = await query.refetch();
    if (result.error instanceof ApiProblemError && (result.error.status === 404 || result.error.status === 412)) {
      notify({
        tone: 'error',
        text: translateError(result.error, result.error.status === 412 ? 'error.device_changed' : 'error.not_found'),
      });
      void client.invalidateQueries({ queryKey: queryKeys.devices });
      onClose();
      return undefined;
    }
    return result.data
      ? { outputRedaction: result.data.outputRedaction, revision: result.data.revision }
      : undefined;
  }

  const loadingFallback = (
    <div className="device-redaction">
      {query.isPending && <p className="hint" role="status">{t('common.loading')}</p>}
      {query.error && <Notice error>{translateError(query.error, 'error.request_failed')}
        <Button disabled={query.isFetching} onClick={() => void query.refetch()}>{t('common.refresh')}</Button>
      </Notice>}
    </div>
  );

  return (
    <>
      <OutputRedactionCard
        initial={query.data?.outputRedaction}
        revision={query.data?.revision}
        baseline={query.data?.baseline}
        previewPath={`${path}/preview`}
        disabled={save.isPending}
        onSave={(outputRedaction, expectedRevision) => save.mutateAsync({ outputRedaction, expectedRevision })}
        onReload={handleReload}
        fallback={loadingFallback}
        renderLayout={({ body, footer, dirty, busy }) => {
          const handleClose = () => {
            if (dirty) {
              setConfirmDiscard(true);
              return;
            }
            onClose();
          };
          return (
            <ModalDialog
              open
              wide
              busy={save.isPending || busy}
              dirty={dirty}
              protectDraft
              ariaLabelledBy={title}
              onClose={handleClose}
              bodyClassName={query.isPending ? 'modal-body--loading' : undefined}
              header={<h2 id={title}>{t('redaction.title')}{!fromDetail && <> · <code>{device.id}</code></>}</h2>}
              footer={<>
                {!dirty && <Button disabled={save.isPending || busy} onClick={onClose}>{t('common.dismiss')}</Button>}
                {footer}
              </>}
            >
              <div className="device-redaction">{body}</div>
            </ModalDialog>
          );
        }}
      />
      <ConfirmDialog
        confirmation={confirmDiscard ? discardConfirmation(t, onClose) : null}
        onCancel={() => setConfirmDiscard(false)}
      />
    </>
  );
}
