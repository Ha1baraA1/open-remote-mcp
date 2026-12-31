import { useQuery } from '@tanstack/react-query';
import { useId, useLayoutEffect, useRef, useState } from 'react';

import { ModalDialog } from '@/components/overlays/modal-dialog';
import { LoadError } from '@/components/page/state';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { useMountedRef } from '@/hooks/use-mounted';
import { usePendingAction } from '@/hooks/use-pending-action';
import { ApiProblemError, apiGet, apiPost, isReauthCancelled } from '@/lib/api';
import { deviceKey, formatReleaseOption, formatVersion, resolveDevicePlatform, type Device, type VersionSummary } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';

export type ReleaseScope =
  | { kind: 'single'; device: Device; canSetTarget: boolean }
  | { kind: 'batch'; devices: Device[]; outside: ReadonlySet<string> };

type Review = { release: VersionSummary | null; scope: string };

export function versionReviewScope(source: string, devices: Device[]) {
  return JSON.stringify([source, devices.map(device => [
    deviceKey(device), device.enabled, device.agent?.canUpdate, device.agent?.os,
    device.agent?.arch, device.agent?.variant, device.agent?.version, device.targetVersion,
  ] as const).sort(([a], [b]) => a.localeCompare(b))]);
}

export function UpdateDeviceVersion({ scope, releaseSourceUrl, disabled, checking = false, fromDetail = false, onTarget, onClose }: {
  scope: ReleaseScope;
  releaseSourceUrl: string;
  disabled: boolean;
  checking?: boolean;
  fromDetail?: boolean;
  onTarget: (release: VersionSummary | null) => Promise<boolean>;
  onClose: (saved: boolean) => void;
}) {
  const { locale, t, translateError } = useI18n();
  const mounted = useMountedRef();
  const { pending: saving, run: runSave } = usePendingAction();
  const titleID = useId();
  const cancel = useRef<HTMLButtonElement>(null);
  const picker = useRef<HTMLSelectElement>(null);
  const clear = useRef<HTMLButtonElement>(null);
  const restorePicker = useRef(false);
  const [selectionId, setSelectionId] = useState('');
  const [review, setReview] = useState<Review | null>(null);
  const [saveError, setSaveError] = useState<unknown>(null);
  const devices = scope.kind === 'single' ? [scope.device] : scope.devices;
  const canSetTarget = scope.kind === 'batch' || scope.canSetTarget;
  const assignedCount = devices.filter(device => device.targetVersion).length;
  const targets = devices.map(device => [deviceKey(device), device.agent?.os, device.agent?.arch, device.agent?.variant]);
  // A live inventory refresh must not silently change the targets under an open confirmation.
  const reviewScope = versionReviewScope(releaseSourceUrl, devices);
  const catalog = useQuery({
    queryKey: [
      ...(scope.kind === 'single' ? queryKeys.deviceReleases(scope.device.id) : [...queryKeys.devices, 'batch-releases']),
      releaseSourceUrl, targets,
    ],
    queryFn: ({ signal }) => scope.kind === 'single'
      ? apiGet<{ versions: VersionSummary[] }>(`/api/devices/${encodeURIComponent(scope.device.id)}/releases`, signal)
      : apiPost<{ versions: VersionSummary[] }>('/api/updates/compatible-versions', { deviceIds: scope.devices.map(device => device.id) }, { signal, broadcast: false }),
    enabled: canSetTarget,
  });
  const versions = catalog.data?.versions;
  const selected = versions?.find(item => item.selectionId === selectionId);
  const unchanged = selected && devices.every(device => device.targetVersion === selected.version && !device.updateStatus?.lastAbort);
  const canChoose = canSetTarget && selected && !unchanged && !catalog.isError && !catalog.isFetching;
  const clearing = review?.release === null;
  const proposal = review ? review.release : selected;
  // The server sorts compatible releases by descending precedence, ignoring build metadata.
  const releaseOrder = proposal && versions ? versions.map(item => item.version.split('+')[0]) : [];
  const proposedIndex = proposal ? releaseOrder.indexOf(proposal.version.split('+')[0]) : -1;
  const stale = review && (review.scope !== reviewScope || (!clearing && !catalog.isFetching && !catalog.isError && !selected));
  const canSave = review && !stale && (clearing ? assignedCount > 0 : canChoose);
  let title: string;
  if (scope.kind === 'batch') {
    const count = clearing ? assignedCount : devices.length;
    title = t(!review ? 'versions.reviewTitle' : clearing ? 'versions.reviewClear' : 'versions.reviewSwitch', { count });
  } else if (review) {
    title = t(clearing ? 'versions.singleClear' : 'versions.singleSwitch', { id: scope.device.id });
  } else {
    title = fromDetail ? t('devices.updateVersion') : t('devices.updateTitle', { id: scope.device.id });
  }

  function downgradeRisk(current: string | undefined) {
    if (!proposal) return null;
    const currentIndex = current ? releaseOrder.indexOf(current.split('+')[0]) : -1;
    if (currentIndex >= 0 && proposedIndex <= currentIndex) return null;
    return <span className="version-risk">{t(currentIndex < 0 ? 'versions.checkDowngrade' : 'versions.downgrade')}</span>;
  }

  function backToSelection() {
    restorePicker.current = true;
    setReview(null);
    setSaveError(null);
  }

  useLayoutEffect(() => {
    if (review) cancel.current!.focus({ preventScroll: true });
    else if (restorePicker.current && !saving) {
      restorePicker.current = false;
      const select = picker.current;
      const control = select && !select.disabled ? select : clear.current ?? cancel.current!;
      control.focus();
    }
  }, [review, saving]);

  function save() {
    if (disabled || !canSave) return;
    void runSave(async () => {
      setSaveError(null);
      try {
        if (await onTarget(review.release) && mounted.current) onClose(true);
      } catch (err) {
        if (!mounted.current || isReauthCancelled(err)) return;
        setSaveError(err);
        if (err instanceof ApiProblemError && err.code === 'agent_release_selection_changed') {
          restorePicker.current = true;
          setReview(null);
          setSelectionId('');
          void catalog.refetch();
        }
      }
    });
  }

  return (
    <ModalDialog
      open
      wide={scope.kind === 'batch'}
      busy={saving && !checking}
      onBack={review && !saving ? backToSelection : undefined}
      dirty={Boolean(review || selected)}
      ariaLabelledBy={titleID}
      onClose={() => onClose(false)}
      header={<>
        <h2 id={titleID}>{title}</h2>
        {scope.kind === 'single' && (
          <p className="hint">
            {fromDetail && !review && <><code>{scope.device.id}</code> · </>}
            {resolveDevicePlatform(scope.device) || '—'}{scope.device.agent && ` / ${scope.device.agent.arch}`}
            {scope.device.agent && scope.device.agent.variant !== 'standard' && ` · ${scope.device.agent.variant}`}
            {!scope.device.online && ` · ${t('devices.status.offline')}`}
          </p>
        )}
      </>}
      bodyClassName={scope.kind === 'single' ? 'version-single-body' : undefined}
      footer={
        <>
          {review && (
            <Button variant="ghost" disabled={saving} onClick={backToSelection}>
              {t('versions.changeTarget')}
            </Button>
          )}
          <Button ref={cancel} disabled={saving} onClick={() => onClose(false)}>{t('common.cancel')}</Button>
          {review ? (
            <Button key="confirm" variant={clearing ? 'outline' : 'primary'} className={clearing ? 'danger' : undefined}
              disabled={saving || disabled || !canSave} onClick={save}>
              {saving ? t('common.saving') : t(clearing ? 'versions.confirmClear' : 'devices.saveTargetVersion')}
            </Button>
          ) : (
            <Button key="review" variant="primary" disabled={disabled || !canChoose}
              onClick={() => setReview({ release: selected!, scope: reviewScope })}>
              {t('versions.review')}
            </Button>
          )}
        </>
      }
    >
      {!review && canSetTarget && catalog.isPending && <p className="hint" role="status">{t('devices.loadingVersions')}</p>}
      {canSetTarget && !clearing && catalog.error != null && (
        <LoadError disabled={catalog.isFetching} onRetry={() => void catalog.refetch()}>
          {translateError(catalog.error, 'error.agent_release_catalog_unavailable')}
        </LoadError>
      )}
      {!review && versions?.length === 0 && (
        <p className="hint">{t(scope.kind === 'batch' ? 'versions.noCommonVersions' : 'devices.noCompatibleVersions')}</p>
      )}
      {scope.kind === 'single' && !review && selectionId && catalog.isSuccess && !selected && (
        <Notice warning>{t('error.agent_release_selection_changed')}</Notice>
      )}
      {!review && canSetTarget && !!versions?.length && (
        <label className="field">
          {t(scope.kind === 'batch' ? 'versions.commonVersion' : 'versions.newTarget')}
          <select
            ref={picker}
            name="version"
            value={selected?.selectionId ?? ''}
            onChange={event => { setSelectionId(event.currentTarget.value); setSaveError(null); }}
            disabled={saving || disabled || catalog.isError}
            required
          >
            <option value="" disabled>{t('devices.chooseVersion')}</option>
            {versions.map(item => {
              const label = formatReleaseOption(item, locale, t('devices.prerelease'));
              return (
                <option key={item.selectionId} value={item.selectionId}>
                  {scope.kind === 'single' && item.version === scope.device.agent?.version ? t('devices.installedVersionOption', { version: label }) : label}
                </option>
              );
            })}
          </select>
        </label>
      )}
      {!review && assignedCount > 0 && (
        <Button ref={clear} variant="ghost" className="danger version-clear-target" disabled={saving || disabled}
          onClick={() => { setReview({ release: null, scope: reviewScope }); setSaveError(null); }}>
          {scope.kind === 'single'
            ? t('devices.clearTargetVersion', { version: scope.device.targetVersion! })
            : t('versions.clearTargets', { count: assignedCount })}
        </Button>
      )}
      {stale && <Notice warning>{t('versions.stale')}</Notice>}
      {scope.kind === 'batch' && scope.outside.size > 0 && (
        <p className="version-review-outside">{t('versions.hiddenSelectedCount', { count: scope.outside.size })}</p>
      )}
      {scope.kind === 'single' && (
        <div className="version-single-summary" role="status">
          <dl>
            <dt>{t(scope.device.online ? 'devices.agentVersion' : 'devices.lastAgentVersion')}</dt>
            <dd>{scope.device.agent?.version
              ? <code>{formatVersion(scope.device.agent.version)}</code> : t('devices.unknownAgentVersion')}</dd>
            <dt>{t('versions.assignedTarget')}</dt>
            <dd>{scope.device.targetVersion
              ? <code>{formatVersion(scope.device.targetVersion)}</code> : t('versions.unassigned')}</dd>
            <dt>{t(clearing ? 'versions.singleChange' : 'versions.singleProposed')}</dt>
            <dd>{proposal ? <code>{formatVersion(proposal.version)}</code>
              : t(clearing ? 'versions.cleared' : 'versions.noSelection')}</dd>
          </dl>
          {proposal && !unchanged && (
            <div className="version-single-risks">
              {downgradeRisk(scope.device.agent?.version)}
              {proposal.prerelease && <span className="version-risk">{t('devices.prerelease')}</span>}
            </div>
          )}
          {(review || selected) && (
            <p className="hint">
              {t(clearing ? 'versions.clearHint' : unchanged ? 'versions.unchanged'
                : scope.device.online ? 'versions.singleHint' : 'versions.whenOnline')}
            </p>
          )}
        </div>
      )}
      {scope.kind === 'batch' && (review || selected) && (
        <p className="hint" role="status">
          {t(clearing ? 'versions.clearHint' : unchanged ? 'versions.unchanged' : 'versions.saveHint')}
        </p>
      )}
      {saveError != null && <Notice error>{translateError(saveError, 'devices.updateTargetFailed')}</Notice>}
      {scope.kind === 'batch' && <div className="version-review">
        <table className="data-table">
          <thead>
            <tr>
              <th scope="col">{t('devices.table.device')}</th>
              <th scope="col">{t('devices.agentVersion')}</th>
              <th scope="col">{t(review ? 'versions.proposed' : 'devices.targetVersion')}</th>
            </tr>
          </thead>
          <tbody>
            {devices.map(device => {
              const current = device.agent?.version;
              return (
                <tr key={deviceKey(device)}>
                  <th scope="row">
                    <code>{device.id}</code>
                    <div className="hint">
                      {resolveDevicePlatform(device) || '—'}{device.agent && ` / ${device.agent.arch}`}
                      {device.agent && device.agent.variant !== 'standard' && ` · ${device.agent.variant}`}
                    </div>
                    {scope.outside.has(device.id) && <span className="badge">{t('versions.outside')}</span>}
                  </th>
                  <td>
                    <code>{current ? formatVersion(current) : t('devices.unknownAgentVersion')}</code>
                    {!device.online && <div className="hint">{t('versions.lastReported')}</div>}
                  </td>
                  <td>
                    {review ? (
                      <>
                        {device.targetVersion && <span className="hint"><code>{device.targetVersion}</code> → </span>}
                        {review.release
                          ? <code>{formatVersion(review.release.version)}</code>
                          : t(device.targetVersion ? 'versions.cleared' : 'versions.notAssigned')}
                        {downgradeRisk(current)}
                        {!device.online && !clearing && <div className="hint">{t('versions.whenOnline')}</div>}
                      </>
                    ) : device.targetVersion ? <code>{formatVersion(device.targetVersion)}</code> : '—'}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>}
    </ModalDialog>
  );
}
