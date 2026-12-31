import { useQuery } from '@tanstack/react-query';
import { useId, useState } from 'react';

import { Timestamp } from '@/components/indicators/timestamp';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { EmptyState, LastRead, LoadError, LoadingState } from '@/components/page/state';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { apiGet } from '@/lib/api';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { ConfigSummary } from './effective-view';
import { Changes, useConfigLabels } from './status-banners';
import type { Change, VersionMeta, VersionRow } from './types';

type VersionDetail = { version: VersionMeta | VersionRow; changes: Change[] };
type HistoryProps = {
  id: string; generation: string; path: string; audit: boolean; busy: boolean; canModify: boolean; canStrip: boolean;
  onRollback: (version: number) => void; onStrip: (version: number, fields: string[]) => void;
};

export function VersionHistory({ id, generation, path, audit, busy, canModify, canStrip, onRollback, onStrip }: HistoryProps) {
  const { t, translateError } = useI18n();
  const labels = useConfigLabels();
  const titleId = useId();
  const [selected, select] = useState<number | null>(null);
  const versionsKey = [...queryKeys.configVersions(id, audit), generation];
  const versions = useQuery({
    queryKey: versionsKey,
    queryFn: ({ signal }) => apiGet<{ versions: VersionRow[] }>(`${path}/versions`, signal),
  });
  const detail = useQuery({
    queryKey: [...versionsKey, selected],
    queryFn: ({ signal }) => apiGet<VersionDetail>(`${path}/versions/${selected}`, signal),
    enabled: selected !== null,
  });
  const rows = versions.data?.versions;
  const selectedRow = rows?.find(row => row.version === selected);
  const isAlreadyActive = Boolean(selectedRow?.desired && selectedRow?.applied);
  const data = detail.data;
  const fullVersion = !audit && data && 'config' in data.version ? data.version : null;
  return (
    <div className="card-list" aria-busy={versions.isFetching}>
      {versions.error && <LoadError disabled={versions.isFetching} onRetry={() => void versions.refetch()}>
        {translateError(versions.error, 'deviceConfig.loadFailed')}
        {!!rows?.length && <LastRead at={versions.dataUpdatedAt} />}
      </LoadError>}
      {versions.isPending && <LoadingState label={t('deviceConfig.loading')} />}
      {versions.isSuccess && rows?.length === 0 && (
        <EmptyState compact kind="history" title={t('deviceConfig.noVersions')}>
          {!audit && <p className="hint">{t('deviceConfig.firstVersion')}</p>}
        </EmptyState>
      )}
      {rows && rows.length > 0 && (
        <div className="table-surface">
          <table className="data-table">
            <thead><tr>
              <th scope="col">{t('deviceConfig.col.version')}</th>
              <th scope="col">{t('deviceConfig.col.source')}</th>
              <th scope="col">{t('deviceConfig.col.by')}</th>
              <th scope="col">{t('deviceConfig.col.time')}</th>
              <th scope="col">{t('deviceConfig.col.changes')}</th>
              <th scope="col" className="actions-heading">{t('common.actions')}</th>
            </tr></thead>
            <tbody>{rows.map(row => (
              <tr key={row.version}>
                <td data-label={t('deviceConfig.col.version')}>v{row.version} {row.desired && <span className="badge info">{t('deviceConfig.desired')}</span>} {row.applied && <span className="badge success">{t('deviceConfig.applied')}</span>}</td>
                <td data-label={t('deviceConfig.col.source')}>{labels.source(row.source)}{row.sourceVersion ? ` v${row.sourceVersion}` : ''}</td>
                <td data-label={t('deviceConfig.col.by')}>{row.createdByName || row.createdBy}</td>
                <td data-label={t('deviceConfig.col.time')}><Timestamp value={row.createdAt} /></td>
                <td data-label={t('deviceConfig.col.changes')}>{row.changes.length ? t('deviceConfig.changeCount', { count: row.changes.length }) : '—'}</td>
                <td><div className="actions actions-end">
                  <Button className="compact" disabled={busy} onClick={() => select(row.version)}>{t('deviceConfig.view')}</Button>
                </div></td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}
      <ModalDialog
        open={selected !== null}
        onClose={() => select(null)}
        ariaLabelledBy={titleId}
        header={<h2 id={titleId}>{t('deviceConfig.versionTitle', { version: selected ?? 0 })}</h2>}
        footer={
          <>
            <Button onClick={() => select(null)}>{t('common.dismiss')}</Button>
            {fullVersion && (fullVersion.unsupportedFields.length > 0
              ? <Button disabled={!canStrip} onClick={() => { select(null); onStrip(fullVersion.version, fullVersion.unsupportedFields); }}>{t('deviceConfig.strip')}</Button>
              : (
                <Button
                  variant="primary"
                  disabled={!canModify || isAlreadyActive}
                  title={isAlreadyActive ? t('deviceConfig.alreadyActiveVersion') : undefined}
                  onClick={() => { select(null); onRollback(fullVersion.version); }}
                >
                  {isAlreadyActive ? t('deviceConfig.alreadyActiveVersion') : t('deviceConfig.rollback')}
                </Button>
              )
            )}
          </>
        }
      >
        <div className="card-list" aria-busy={detail.isFetching}>
          {detail.error && <LoadError disabled={detail.isFetching} onRetry={() => void detail.refetch()}>
            {translateError(detail.error, 'deviceConfig.loadFailed')}
            {data && <LastRead at={detail.dataUpdatedAt} />}
          </LoadError>}
          {detail.isPending && <LoadingState variant="detail" label={t('deviceConfig.loading')} />}
          {data && <>
            <p className="hint">
              {labels.source(data.version.source)} · {data.version.createdByName || data.version.createdBy} · <Timestamp value={data.version.createdAt} />
              {selectedRow?.desired && <> {' '}<span className="badge info">{t('deviceConfig.desired')}</span></>}
              {selectedRow?.applied && <> {' '}<span className="badge success">{t('deviceConfig.applied')}</span></>}
            </p>
            {fullVersion && <>
              {fullVersion.unsupportedFields.length > 0 && <Notice error>{t('deviceConfig.unsupportedFields', { fields: fullVersion.unsupportedFields.join(', ') })}</Notice>}
              {fullVersion.missingFields.length > 0 && <Notice warning>{t('deviceConfig.missingFields', { fields: fullVersion.missingFields.join(', ') })}</Notice>}
              <ConfigSummary config={fullVersion.config} />
            </>}
            <h3>{t(audit ? 'deviceConfig.savedChanges' : 'deviceConfig.diffFromCurrent')}</h3>
            <Changes changes={data.changes} />
          </>}
        </div>
      </ModalDialog>
    </div>
  );
}
