import { useQuery } from '@tanstack/react-query';
import { ArrowRight, ArrowUpCircle, ChevronRight, ClipboardCheck, KeyRound, Monitor, Pencil, Power, Settings2, SlidersHorizontal, Trash2 } from 'lucide-react';
import { useEffect, useId, useMemo, useRef, useState } from 'react';
import type { FormEvent, KeyboardEvent, MouseEvent } from 'react';
import { Link, useLocation } from 'react-router';

import { credentialHints } from '@/components/credentials/credential-hints';
import { Timestamp } from '@/components/indicators/timestamp';
import { ConfirmDialog, discardConfirmation } from '@/components/overlays/confirm-dialog';
import { HelpTip } from '@/components/overlays/help-tip';
import { SideDrawer } from '@/components/overlays/side-drawer';
import { Button, buttonClassName } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { useMountedRef } from '@/hooks/use-mounted';
import { usePendingAction } from '@/hooks/use-pending-action';
import { apiGet, isReauthCancelled } from '@/lib/api';
import type { GrantsPayload, TokensPayload } from '@/lib/credentials';
import { effectiveDeviceVisibility, type AllowedVisibilityMode } from '@/lib/device-scope';
import { deviceKey, formatVersion, isDeviceUpdatePending } from '@/lib/device-status';
import type { Device } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { policyVisitOrigin } from '@/lib/return-navigation';
import { DeviceDescriptionField, useDeviceDescription } from './device-description-field';
import { DeviceConfigLink, DeviceIdentity, DeviceIndicatorButton, DeviceSummary, DeviceUpdateDetails } from './device-item';
import type { DeviceAction } from './device-item';
import { DeviceTelemetryDetails } from './device-telemetry';

type AssociatedAuthorizationRow = {
  id: string;
  name: string;
  createdAt: string;
  to: string;
  visibilityMode: AllowedVisibilityMode;
} & ({ kind: 'oauth' } | { kind: 'pat'; tokenGrantId: string });

type DeviceDetailActions = {
  busy: boolean;
  canDelete: boolean;
  issuing: boolean;
  updatesConfigured: boolean;
  onDescription: (device: Device, description: string) => Promise<boolean>;
  onVisibility: (device: Device, visible: boolean) => void;
  onAction: (device: Device, action: DeviceAction) => void;
  onContext: (key: string) => void;
  onReview: (key: string) => void;
  onRuntime: (key: string) => void;
  onRedaction: (key: string) => void;
  onFollowLink: (href: string, scrollTop: number) => void;
  onOpenUpdate: (key: string) => void;
};

type DeviceDetailDrawerProps = {
  device: Device;
  onClose: () => void;
  actions?: DeviceDetailActions;
  returnLink?: string | null;
  returnScrollTop?: number;
};

export function DeviceDetailDrawer({ device, onClose, actions, returnLink, returnScrollTop }: DeviceDetailDrawerProps) {
  const { t, translateError } = useI18n();
  const location = useLocation();
  const returnTo = location.pathname + location.search;
  const shortcutsId = useId();
  const managementId = useId();
  const updateId = useId();
  const authorizationsId = useId();
  const authDetailsId = useId();
  const visibilityId = useId();
  const visibilityHintId = useId();
  const [authOpen, setAuthOpen] = useState(() => Boolean(returnLink?.startsWith('/grants') || returnLink?.startsWith('/tokens')));
  const [editing, setEditing] = useState(false);
  const [discardNote, setDiscardNote] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { pending: saving, run: runSave } = usePendingAction();
  const mounted = useMountedRef();
  const editor = useRef<HTMLInputElement>(null);
  const editButton = useRef<HTMLButtonElement>(null);
  const description = useDeviceDescription(device.description);
  const disabled = saving || Boolean(actions?.busy);
  const dirty = editing && description.normalized !== device.description;
  const canSave = actions && dirty && !disabled && !description.invalid;

  useEffect(() => {
    if (editing) editor.current?.focus({ preventScroll: true });
  }, [editing]);

  function beginEditingDescription() {
    setError(null);
    description.onChange(device.description);
    setEditing(true);
  }

  function closeEditor() {
    setEditing(false);
    requestAnimationFrame(() => {
      if (mounted.current) editButton.current?.focus({ preventScroll: true });
    });
  }

  function cancelEditor() {
    if (dirty) setDiscardNote(true);
    else closeEditor();
  }

  async function saveDescription(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canSave) return;
    await runSave(async () => {
      setError(null);
      try {
        const saved = await actions.onDescription(device, description.normalized);
        if (saved && mounted.current) closeEditor();
      } catch (err) {
        if (mounted.current && !isReauthCancelled(err)) setError(err ?? true);
      }
    });
  }

  function handleEditorKeyDown(event: KeyboardEvent<HTMLFormElement>) {
    if (event.nativeEvent.isComposing) return;
    if (event.key === 'Escape' && !saving) {
      event.preventDefault();
      cancelEditor();
    } else if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
      event.preventDefault();
      event.currentTarget.requestSubmit();
    }
  }

  const updateStatus = device.updateStatus;
  const targetVersion = device.targetVersion || (updateStatus?.phase !== 'idle' ? updateStatus?.targetVersion : undefined);
  const reported = device.agent && formatVersion(device.agent.version);
  const target = targetVersion && formatVersion(targetVersion);
  const canSetTarget = actions?.updatesConfigured && device.agent?.canUpdate;
  const showUpdate = canSetTarget || !!device.targetVersion;
  const pendingUpdate = isDeviceUpdatePending(device);
  const offline = !device.online && device.offlineSince;
  const roots = device.allowedRoots;
  const hasEnvironmentDetails = Boolean(device.shell || device.hostEnv?.hostname || device.hostEnv?.osUser ||
    roots?.length || device.capabilities?.length);
  const hasEnvironment = device.workspace || hasEnvironmentDetails;
  const hasReport = device.online || device.agent || offline || device.hostEnv || hasEnvironment;

  const grantsQuery = useQuery({
    queryKey: queryKeys.grants,
    queryFn: ({ signal }) => apiGet<GrantsPayload>('/api/grants', signal),
  });
  const tokensQuery = useQuery({
    queryKey: queryKeys.tokens,
    queryFn: ({ signal }) => apiGet<TokensPayload>('/api/tokens', signal),
  });

  const { associatedRows, grantCount, hints, unincludedGrantCount, unincludedTokenCount } = useMemo(() => {
    const rows: AssociatedAuthorizationRow[] = [];
    let unincludedGrants = 0;
    let unincludedTokens = 0;
    for (const grant of grantsQuery.data?.grants ?? []) {
      const effective = effectiveDeviceVisibility(grant.deviceScope, device);
      if (!effective.allowed) {
        unincludedGrants++;
        continue;
      }
      rows.push({
        id: grant.id,
        name: grant.client.name,
        createdAt: grant.issuedAt,
        kind: 'oauth',
        to: `/grants?grant=${encodeURIComponent(grant.id)}`,
        visibilityMode: effective.mode,
      });
    }
    const grantCount = rows.length;
    for (const token of tokensQuery.data?.tokens ?? []) {
      if (token.expired) continue;
      const effective = effectiveDeviceVisibility(token.deviceScope, device);
      if (!effective.allowed) {
        unincludedTokens++;
        continue;
      }
      rows.push({
        id: token.id,
        name: token.name,
        createdAt: token.createdAt,
        kind: 'pat',
        tokenGrantId: token.grantId,
        to: `/tokens?token=${encodeURIComponent(token.id)}`,
        visibilityMode: effective.mode,
      });
    }
    return {
      associatedRows: rows,
      grantCount,
      hints: {
        oauth: credentialHints(rows.slice(0, grantCount)),
        pat: credentialHints(rows.slice(grantCount)),
      },
      unincludedGrantCount: unincludedGrants,
      unincludedTokenCount: unincludedTokens,
    };
  }, [device, grantsQuery.data?.grants, tokensQuery.data?.tokens]);

  const authPending = grantsQuery.isPending || tokensQuery.isPending;
  const authError = grantsQuery.error ?? tokensQuery.error;
  const authReady = !authPending && authError == null;
  const tokenCount = associatedRows.length - grantCount;
  const checkingAuth = grantsQuery.isFetching || tokensQuery.isFetching;
  const restore = useRef(returnLink ? { href: returnLink, top: returnScrollTop } : null);

  useEffect(() => {
    if (!restore.current || (authOpen && (authPending || checkingAuth))) return;
    const { href, top } = restore.current;
    restore.current = null;
    const body = document.getElementById(managementId)!.closest('.side-drawer-body')!;
    const target = Array.from(body.querySelectorAll('a')).find(link => link.getAttribute('href') === href);
    if (top !== undefined) body.scrollTop = top;
    target?.focus();
  }, [authOpen, authPending, checkingAuth, managementId]);

  function guardDisabledLink(event: MouseEvent<HTMLAnchorElement>) {
    if (disabled) event.preventDefault();
    else {
      const link = event.currentTarget;
      actions?.onFollowLink(link.pathname + link.search, link.closest('.side-drawer-body')!.scrollTop);
    }
  }

  return <>
    <SideDrawer
      title={device.id}
      busy={disabled}
      dirty={dirty}
      confirmDiscard
      onClose={onClose}
      heading={(
        <div className="device-detail-heading">
          <DeviceIdentity variant="detail" device={device} />
        </div>
      )}
    >
      {() => <>
        {(actions || device.description) && <section className="device-detail-description" aria-label={t('devices.note')}>
          {editing ? (
            <form className="stack device-description-form" onSubmit={saveDescription} onKeyDown={handleEditorKeyDown} aria-busy={saving}>
              {error != null && <Notice error>{translateError(error, 'devices.saveDescriptionFailed')}</Notice>}
              <DeviceDescriptionField {...description} ref={editor} readOnly={disabled} shortcutsId={shortcutsId} />
              <div className="actions device-description-actions">
                <span className="hint" id={shortcutsId}>{t('devices.editorShortcuts')}</span>
                <div className="actions">
                  <Button disabled={saving} onClick={cancelEditor}>{t('common.cancel')}</Button>
                  <Button variant="primary" type="submit" disabled={!canSave}>{saving ? t('common.saving') : t('devices.saveDescription')}</Button>
                </div>
              </div>
            </form>
          ) : (
            <div className="device-description">
              <DeviceSummary key={device.description} value={device.description || t('devices.noDescription')} path={false} detail />
              {actions && <Button ref={editButton} variant="ghost" className="device-note-button" disabled={disabled}
                aria-label={t(device.description ? 'devices.editNote' : 'devices.addNote')} onClick={beginEditingDescription}>
                <Pencil className="icon" aria-hidden="true" /><span>{t(device.description ? 'devices.editNote' : 'devices.addNote')}</span>
              </Button>}
            </div>
          )}
        </section>}

        <section className="device-detail-section device-detail-overview" aria-label={t('devices.connectionHeading')}>
          {!hasReport && <p className="hint device-report-empty">{t('devices.awaitingReport')}</p>}
          <dl className="facts device-facts">
            {hasReport && <>
              <dt>{t(device.online ? 'devices.agentVersion' : 'devices.lastAgentVersion')}</dt>
              <dd>{reported ? <code className="device-reported-version">{reported}</code> : t('devices.unknownAgentVersion')}</dd>
            </>}
            {device.connectedAt && <>
              <dt>{t('devices.connectedAt')}</dt><dd><Timestamp value={device.connectedAt} relative /></dd>
            </>}
            {offline && <><dt>{t('devices.offlineSince')}</dt><dd><Timestamp value={offline} relative /></dd></>}
            {target && target !== reported && <>
              <dt>{t('devices.targetVersion')}</dt><dd><code>{target}</code></dd>
            </>}
            {device.instanceConflict && <>
              <dt>{t('devices.instanceConflict')}</dt>
              <dd>
                <p className="device-diagnostic-warning">{t('devices.instanceConflictHint')}</p>
                {device.instanceConflict.previousHostname && <p><code>{device.instanceConflict.previousHostname}</code></p>}
                <p><Timestamp value={device.instanceConflict.replacedAt} relative /></p>
              </dd>
            </>}
            {updateStatus && (updateStatus.phase !== 'idle' || updateStatus.lastAbort) && <>
              <dt>{t('devices.updateStatus')}</dt><dd><DeviceUpdateDetails status={updateStatus} target={targetVersion} /></dd>
            </>}
          </dl>
          <DeviceTelemetryDetails device={device} />
        </section>

        <section className="device-detail-section" aria-labelledby={managementId}>
          <h3 id={managementId}>{t('devices.managementHeading')}</h3>
          <div className="device-environment-actions">
            {!actions && (
              <Link
                className={buttonClassName('ghost')}
                to={`/devices?device=${encodeURIComponent(device.id)}`}
                state={{ returnTo, deviceGeneration: device.generation }}
                aria-disabled={disabled || undefined}
                onClick={guardDisabledLink}
              >
                <Monitor className="icon" aria-hidden="true" />{t('nav.devices')}
                <ArrowRight className="icon" aria-hidden="true" />
              </Link>
            )}
            <DeviceConfigLink
              device={device}
              disabled={disabled}
              variant={actions ? 'detail' : 'versions'}
              returnTo={returnTo}
              onClick={guardDisabledLink}
            />
            <Link
              className={buttonClassName('ghost')}
              to={`/policies?device=${encodeURIComponent(device.id)}`}
              state={{
                returnTo, policyDeviceGeneration: device.generation,
                policyOrigin: { id: device.id, generation: device.generation },
              }}
              aria-disabled={disabled || undefined}
              onClick={event => {
                if (policyVisitOrigin(location, device.id) && event.button === 0 &&
                    !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
                  event.preventDefault();
                  if (!disabled) onClose();
                } else guardDisabledLink(event);
              }}
            >
              <Settings2 className="icon" aria-hidden="true" />{t('nav.policies')}
              <ArrowRight className="icon" aria-hidden="true" />
            </Link>
            {actions && <>
              <DeviceIndicatorButton kind="context" variant="detail" device={device} disabled={disabled} onClick={() => actions.onContext(deviceKey(device))} />
              <Button variant="ghost" data-device-indicator="review" aria-haspopup="dialog" disabled={disabled} onClick={() => actions.onReview(deviceKey(device))}>
                <ClipboardCheck className="icon" aria-hidden="true" />{t('context.reviewOpen')}
              </Button>
              <DeviceIndicatorButton kind="redaction" variant="detail" device={device} disabled={disabled} onClick={() => actions.onRedaction(deviceKey(device))} />
              {device.enabled && device.online && (
                <Button variant="ghost" data-device-indicator="runtime" aria-haspopup="dialog" disabled={disabled} onClick={() => actions.onRuntime(deviceKey(device))}>
                  <SlidersHorizontal className="icon" aria-hidden="true" />{t('deviceRuntime.open')}
                </Button>
              )}
              {showUpdate && <>
                <Button variant="ghost" data-device-indicator="update" aria-haspopup="dialog" aria-describedby={pendingUpdate ? updateId : undefined}
                  disabled={disabled} onClick={() => actions.onOpenUpdate(deviceKey(device))}>
                  <ArrowUpCircle className="icon" aria-hidden="true" />
                  {t('devices.updateVersion')}
                </Button>
                {pendingUpdate && <span className="badge warning" id={updateId}>{t('devices.updatePendingShort')}</span>}
              </>}
            </>}
          </div>
        </section>

        {hasReport && <section className="device-detail-section device-detail-environment">
          <h3>{t('devices.environmentHeading')}</h3>
          {!hasEnvironment && <p className="hint">{t('devices.environmentMissing')}</p>}
          {device.workspace && <dl className="facts device-facts">
            <dt>{t('devices.workspace')}</dt><dd><code>{device.workspace}</code></dd>
          </dl>}
          {device.workspace && !hasEnvironmentDetails && <p className="hint">{t('devices.noRoots')}</p>}
          {hasEnvironmentDetails && <details className="device-disclosure device-detail-paths">
            <summary>
              <ChevronRight className="icon" aria-hidden="true" />
              {t('devices.environmentDetails')}
              <span className="device-root-count">
                {roots?.length ? t('devices.rootCount', { count: roots.length }) : t('devices.noRoots')}
              </span>
            </summary>
            {roots && roots.length > 0 && <ul className="device-detail-roots" aria-label={t('devices.allowedRoots')}>
              {roots.map(root => <li key={root}><code>{root}</code></li>)}
            </ul>}
            <dl className="facts device-facts">
              {device.shell && <><dt>{t('devices.shell')}</dt><dd><code>{device.shell}</code></dd></>}
              {device.hostEnv?.hostname && <><dt>{t('devices.hostname')}</dt><dd><code>{device.hostEnv.hostname}</code></dd></>}
              {device.hostEnv?.osUser && <><dt>{t('devices.osUser')}</dt><dd><code>{device.hostEnv.osUser}</code></dd></>}
            </dl>
            {device.capabilities && device.capabilities.length > 0 && <>
              <h4>{t('devices.capabilitiesHeading')}</h4>
              <ul className="device-detail-capabilities">
                {device.capabilities.map(cap => (
                  <li key={cap.name}>
                    <code>{cap.name}({cap.params?.join(', ')})</code>
                    <span>{t(`policies.${cap.effectiveMode}`)}</span>
                    {cap.requireApproval && <span>{t('policies.agentAsk')}</span>}
                    <span className="hint">{t('devices.capabilityTimeout', { seconds: cap.maxTimeoutSeconds })}</span>
                    <p>{cap.summary}</p>
                  </li>
                ))}
              </ul>
            </>}
          </details>}
        </section>}

        <section className="device-detail-section" aria-labelledby={visibilityId}>
          <div className="device-detail-section-header">
            <div className="field-label-row">
              <h3 id={visibilityId}>{actions ? t('devices.showInMCPList') : t(device.mcpVisible ? 'devices.defaultVisible' : 'devices.defaultHidden')}</h3>
              <HelpTip label={t('common.helpFor', { title: t('devices.showInMCPList') })} content={t('devices.visibilityHint')} />
            </div>
            {actions && (
              <button
                type="button"
                className="toggle-switch device-detail-visibility-switch"
                role="switch"
                aria-checked={device.mcpVisible}
                aria-labelledby={visibilityId}
                aria-describedby={visibilityHintId}
                aria-disabled={disabled || undefined}
                onClick={() => { if (!disabled) actions.onVisibility(device, !device.mcpVisible); }}
              >
                <span className="toggle-switch-track" aria-hidden="true" />
              </button>
            )}
          </div>
          <p className="hint device-detail-visibility-hint" id={visibilityHintId}>{t('devices.visibilitySwitchHint')}</p>
        </section>

        <section className="device-detail-section device-detail-authorizations" aria-labelledby={authorizationsId}>
          <h3 id={authorizationsId}>
            {authReady ? (
              <Button variant="ghost" className="device-auth-toggle" aria-expanded={authOpen} aria-controls={authDetailsId}
                onClick={() => setAuthOpen(open => !open)}>
                <ChevronRight className="icon" aria-hidden="true" />
                <span>{t('devices.authorizationsHeading')} ({associatedRows.length})</span>
                {associatedRows.length > 0 && <span className="device-auth-count">
                  {grantCount > 0 && `${t('devices.authTypeOAuth')} ${grantCount}`}
                  {grantCount > 0 && tokenCount > 0 && ' · '}
                  {tokenCount > 0 && `${t('devices.authTypePAT')} ${tokenCount}`}
                </span>}
              </Button>
            ) : t('devices.authorizationsHeading')}
          </h3>
          {authError != null ? (
            <Notice error>{translateError(authError, 'devices.authLoadFailed')}</Notice>
          ) : authPending && (
            <p className="hint" role="status">{t('devices.authLoading')}</p>
          )}
          {authReady && !device.enabled && associatedRows.length > 0 && <p className="hint">{t('devices.authPausedHint')}</p>}
          {authReady && <div id={authDetailsId} hidden={!authOpen}>
            {associatedRows.length === 0 ? <p className="hint">{t('devices.authEmpty')}</p> : (
              <ul className="device-auth-list" aria-labelledby={authorizationsId}>
                {associatedRows.map((row, index) => {
                  const hint = hints[row.kind].get(row.id);
                  const visibility = t(`deviceScope.effective.${row.visibilityMode}`);
                  const rowId = `${authDetailsId}-${index}`;
                  return (
                    <li key={`${row.kind}:${row.id}`}>
                      <Link
                        className="device-auth-link"
                        to={row.to}
                        state={row.kind === 'pat' ? { returnTo, tokenGrantId: row.tokenGrantId } : { returnTo }}
                        aria-describedby={`${rowId}-kind ${rowId}-visibility${hint ? ` ${rowId}-hint` : ''}`}
                        aria-disabled={disabled || undefined}
                        onClick={guardDisabledLink}
                      >
                        {row.name}
                      </Link>
                      <span id={`${rowId}-kind`} className="device-auth-kind">
                        {row.kind === 'oauth' ? t('devices.authTypeOAuth') : t('devices.authTypePAT')}
                      </span>
                      <span id={`${rowId}-visibility`} className="device-auth-access">
                        {device.enabled ? visibility : t('devices.visibilityWhenEnabled', { visibility })}
                      </span>
                      {hint && <span id={`${rowId}-hint`} className="device-auth-hint">{hint}</span>}
                    </li>
                  );
                })}
              </ul>
            )}
            {(unincludedGrantCount > 0 || unincludedTokenCount > 0) && (
              <p className="hint device-auth-unincluded-prompt">
                {t('devices.unincludedPromptLead')}{' '}
                {unincludedGrantCount > 0 && (
                  <Link
                    className="device-auth-link"
                    to="/grants"
                    state={{ returnTo }}
                    aria-disabled={disabled || undefined}
                    onClick={guardDisabledLink}
                  >
                    {t('devices.openGrantsToAllow', { count: unincludedGrantCount })}
                  </Link>
                )}
                {unincludedGrantCount > 0 && unincludedTokenCount > 0 && ' / '}
                {unincludedTokenCount > 0 && (
                  <Link
                    className="device-auth-link"
                    to="/tokens"
                    state={{ returnTo }}
                    aria-disabled={disabled || undefined}
                    onClick={guardDisabledLink}
                  >
                    {t('devices.openTokensToAllow', { count: unincludedTokenCount })}
                  </Link>
                )}{' '}
                {t('devices.unincludedPromptTail')}
              </p>
            )}
          </div>}
        </section>

        {actions && (
          <details className="device-disclosure device-detail-lifecycle">
            <summary><ChevronRight className="icon" aria-hidden="true" />{t('devices.lifecycleHeading')}</summary>
            <div className="device-lifecycle-actions">
              <Button variant="ghost" disabled={disabled || actions.issuing} onClick={() => actions.onAction(device, 'rotate')}>
                <KeyRound className="icon" aria-hidden="true" />
                {t('devices.rotateToken')}
              </Button>
              <Button variant="ghost" disabled={disabled} onClick={() => actions.onAction(device, 'enabled')}>
                <Power className="icon" aria-hidden="true" />
                {device.enabled ? t('common.disable') : t('common.enable')}
              </Button>
              <Button variant="ghost" className="danger" disabled={!actions.canDelete} aria-disabled={disabled || undefined}
                onClick={() => { if (!disabled) actions.onAction(device, 'delete'); }}>
                <Trash2 className="icon" aria-hidden="true" />
                {t('common.delete')}
              </Button>
              {!actions.canDelete && <p className="hint">{t('devices.deleteUnavailable')}</p>}
            </div>
          </details>
        )}
      </>}
    </SideDrawer>
    <ConfirmDialog confirmation={discardNote ? discardConfirmation(t, closeEditor) : null} onCancel={() => setDiscardNote(false)} />
  </>;
}
