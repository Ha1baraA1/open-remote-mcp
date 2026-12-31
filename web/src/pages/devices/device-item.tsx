import * as Popover from '@radix-ui/react-popover';
import {
  AlertTriangle, ArrowRight, ChevronDown, ChevronRight, Clock, Cog, Eye, EyeOff, FileText, KeyRound, MemoryStick, Monitor,
  MoreHorizontal, Network, PauseCircle, Power, Settings2, ShieldCheck, Trash2,
} from 'lucide-react';
import { memo, type MouseEventHandler, useId, useLayoutEffect, useRef, useState } from 'react';
import { Link } from 'react-router';

import { DeviceStatusIndicator } from '@/components/indicators/device-status';
import { PlatformIcon } from '@/components/indicators/platform-icon';
import { Timestamp } from '@/components/indicators/timestamp';
import type { ViewMode } from '@/components/page/view-toggle';
import { Button, buttonClassName } from '@/components/ui/button';
import { CopyButton } from '@/components/ui/copy-button';
import {
  configStatusNeedsAttention, deviceKey, formatConfigStatus, formatDeviceUpdateAbort, formatVersion,
  getDeviceStatus, isDeviceUpdatePending, resolveDevicePlatform,
} from '@/lib/device-status';
import type { Device } from '@/lib/device-status';
import { useI18n, type MessageKey } from '@/lib/i18n';
import { formatDeviceTelemetry } from './device-telemetry';
import type { FormattedDeviceTelemetry } from './device-telemetry';

export type DeviceAction = 'rotate' | 'enabled' | 'delete';

function DeviceIdCode({ id, split }: { id: string; split: boolean }) {
  if (!split || id.length <= 20) {
    return <code title={id}>{id}</code>;
  }
  const head = id.slice(0, -7);
  const tail = id.slice(-7);
  return (
    <code className="device-id-split" title={id}>
      <span className="device-id-head">{head}</span>
      <span className="device-id-tail">{tail}</span>
    </code>
  );
}

export function resolveMatchedDevicePath(device: Device, query: string): string | null {
  const needle = query.trim().toLowerCase();
  if (!needle) return null;
  const primaryMatched = [
    device.id,
    device.description,
    resolveDevicePlatform(device),
  ].some(value => value.toLowerCase().includes(needle));
  if (primaryMatched) return null;
  const candidates = [device.workspace, ...(device.allowedRoots ?? []), device.shell];
  return candidates.find(candidate => Boolean(candidate) && candidate.toLowerCase().includes(needle)) ?? null;
}

export function DeviceIdentity({ device, onOpenDetail, titleId, variant = 'card' }: {
  device: Device;
  onOpenDetail?: (key: string) => void;
  titleId?: string;
  variant?: 'card' | 'compact' | 'detail';
}) {
  const { t } = useI18n();
  const platform = resolveDevicePlatform(device);
  const isDetail = variant === 'detail';
  const idCode = <DeviceIdCode id={device.id} split={!isDetail} />;
  return (
    <div className="device-identity">
      <span className={isDetail ? 'card-icon' : 'device-platform-icon'} title={!isDetail && platform ? platform : undefined}>
        <PlatformIcon platform={platform} />
      </span>
      <span className="device-identity-name" id={titleId}>
        {onOpenDetail ? (
          <button type="button" className="device-identity-button" aria-haspopup="dialog"
            aria-label={t('nav.viewDeviceAria', { id: device.id })} onClick={() => onOpenDetail(deviceKey(device))}>
            {idCode}
          </button>
        ) : idCode}
      </span>
      <CopyButton
        text={device.id}
        variant="ghost"
        className="copy-inline"
        ariaLabel={t('devices.copyIdAria', { id: device.id })}
        title={t('devices.copyIdTitle')}
        copiedTitle={t('devices.copiedIdTitle')}
      />
      {isDetail && (
        <span className="device-detail-status">
          <DeviceStatusIndicator device={device} />
          {platform && <span>{platform}</span>}
          {device.agent?.variant && device.agent.variant !== 'standard' &&
            <span title={t('devices.agentVariant')}>{device.agent.variant}</span>}
          {!device.mcpVisible && <span>{t('devices.hiddenFromMCPList')}</span>}
        </span>
      )}
    </div>
  );
}

export function DeviceStatusBadge({ device }: { device: Device }) {
  const { t } = useI18n();
  const status = getDeviceStatus(device);
  return <span className={`badge${status.tone ? ` ${status.tone}` : ''}`}>{t(status.label)}</span>;
}

export function DeviceIndicatorButton({ device, kind, variant, disabled, onClick }: {
  device: Device;
  kind: 'context' | 'redaction';
  variant: 'menu' | 'compact' | 'detail';
  disabled: boolean;
  onClick: () => void;
}) {
  const { t } = useI18n();
  const context = kind === 'context';
  const Icon = context ? FileText : ShieldCheck;
  const mode = device.redactionMode;
  const configured = context ? device.hasContext : mode === 'device' || mode === 'combined';
  const name = t(context ? 'context.deviceOpen' : 'redaction.open');
  const status = context ? t(configured ? 'context.configured' : 'context.notConfigured') : t(`redaction.mode.${mode}`);
  const label = `${name} · ${status}`;
  const statusId = useId();
  return <>
    <button
      type="button"
      className={variant === 'menu' ? 'menu-item' : buttonClassName(variant === 'compact' ? 'ghost' : 'outline', 'device-indicator-button')}
      data-device-indicator={kind}
      aria-haspopup="dialog"
      aria-label={variant === 'compact' ? label : name}
      aria-describedby={variant === 'detail' ? statusId : undefined}
      title={label}
      disabled={disabled}
      onClick={onClick}
    >
      <Icon className="icon" aria-hidden="true" />
      {variant !== 'compact' && name}
      {variant !== 'detail' && configured && <span className="device-status-dot" aria-hidden="true" />}
    </button>
    {variant === 'detail' && <span className="badge" id={statusId}>{status}</span>}
  </>;
}

export function DeviceConfigLink({ device, disabled, variant, returnTo, onClick }: {
  device: Device;
  disabled: boolean;
  variant: 'card' | 'compact' | 'menu' | 'detail' | 'versions';
  returnTo: string;
  onClick: MouseEventHandler<HTMLAnchorElement>;
}) {
  const { t } = useI18n();
  const statusId = useId();
  const isCompact = variant === 'compact';
  const inDrawer = variant === 'detail' || variant === 'versions';
  if (isCompact && !device.canRead) return <span className="hint">{t('devices.noConfigReport')}</span>;

  let hint: MessageKey = 'deviceConfig.open';
  if (!device.canRead) hint = 'deviceConfig.noReport';
  else if (!device.canEdit) hint = device.requiresOnline ? 'deviceConfig.requiresOnline' : 'deviceConfig.readOnly';
  else if (!device.online && device.canQueue) hint = 'deviceConfig.offline';

  const label = t(device.canRead && !device.canEdit ? 'devices.snapshot'
    : variant === 'card' ? 'devices.configShort'
    : inDrawer && !device.online && device.canRead ? 'deviceConfig.openOffline' : 'deviceConfig.open');
  const status = (isCompact || inDrawer) && (device.canRead ? device.configStatus && formatConfigStatus(t, device.configStatus) : t('devices.noConfigReport'));
  const warning = configStatusNeedsAttention(device.configStatus);
  const className = variant === 'menu' ? 'menu-item' : variant === 'card' ? buttonClassName('outline', 'device-card-config-btn')
    : buttonClassName(inDrawer ? 'ghost' : 'outline', 'device-config-button');
  const name = isCompact ? t(device.canEdit ? 'devices.viewConfigFor' : 'devices.viewSnapshotFor', { id: device.id }) : undefined;
  const content = <><Cog className="icon" aria-hidden="true" />{!isCompact && label}</>;
  const badge = status && <span className={warning ? 'badge warning' : 'badge'} id={statusId}>{status}</span>;
  const entry = disabled || !device.canRead ? (
    <button type="button" className={className} disabled aria-label={name} title={t(hint)}>{content}</button>
  ) : (
    <Link
      className={className}
      to={`/devices/config/${encodeURIComponent(device.id)}`}
      state={{ deviceOrigin: inDrawer ? variant : 'list', deviceGeneration: device.generation, returnTo }}
      aria-label={name}
      aria-describedby={status ? statusId : undefined}
      title={t(hint)}
      onClick={onClick}
    >
      {content}
      {inDrawer && <ArrowRight className="icon" aria-hidden="true" />}
    </Link>
  );
  return isCompact ? <div className="device-config-cell">{badge}{entry}</div> : <>{entry}{badge}</>;
}

export function DeviceUpdateDetails({ status, target }: { status: NonNullable<Device['updateStatus']>; target?: string }) {
  const { t } = useI18n();
  const { phase, lastAbort, targetVersion } = status;
  return (
    <div className="device-update-details">
      {phase !== 'idle' && (
        <p>
          <span className={`badge ${phase === 'committed' ? 'success' : 'warning'}`}>{t(`devices.updatePhase.${phase}`)}</span>
          {targetVersion && targetVersion !== target && <> <code>{formatVersion(targetVersion)}</code></>}
        </p>
      )}
      {lastAbort && (
        <>
          <p className="device-diagnostic-warning">
            {formatDeviceUpdateAbort(t, lastAbort)}
          </p>
          {lastAbort.message && <p>{lastAbort.message}</p>}
          <p><Timestamp value={lastAbort.at} relative /></p>
        </>
      )}
    </div>
  );
}

type DeviceItemActions = {
  device: Device;
  busy: boolean;
  canDelete: boolean;
  issuing: boolean;
  returnTo: string;
  onAction: (device: Device, action: DeviceAction) => void;
  onOpenDetail: (key: string) => void;
  onFollowLink: (key: string, selector: '.device-more-btn' | '.device-policy-link' | '.device-card-config-btn' | '.device-config-button') => void;
  onContext: (key: string) => void;
  onRedaction: (key: string) => void;
};

function DeviceOverflowMenu({
  device, busy: disabled, canDelete, issuing, returnTo, onAction, onOpenDetail, onFollowLink, onContext, onRedaction,
}: DeviceItemActions) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const skipFocusRestore = useRef(false);
  const key = deviceKey(device);

  function openModal(run: () => void) {
    skipFocusRestore.current = true;
    triggerRef.current?.focus({ preventScroll: true });
    setOpen(false);
    run();
  }

  function trigger(action: DeviceAction) {
    if (action !== 'enabled' || device.enabled) {
      skipFocusRestore.current = true;
      triggerRef.current?.focus({ preventScroll: true });
    }
    setOpen(false);
    onAction(device, action);
  }

  return (
    <Popover.Root open={open} onOpenChange={setOpen}>
      <Popover.Trigger asChild>
        <Button
          ref={triggerRef}
          variant="ghost"
          className="device-more-btn"
          aria-label={t('devices.moreActions')}
          title={t('devices.moreActions')}
          data-device-menu={device.id}
        >
          <MoreHorizontal className="icon" aria-hidden="true" />
        </Button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          className="popover-surface menu-popover"
          align="end"
          sideOffset={6}
          collisionPadding={12}
          data-device-menu={device.id}
          onCloseAutoFocus={event => {
            if (skipFocusRestore.current) {
              event.preventDefault();
              skipFocusRestore.current = false;
            }
          }}
        >
          <button type="button" className="menu-item" disabled={disabled} onClick={() => openModal(() => onOpenDetail(key))}>
            <Monitor className="icon" aria-hidden="true" />
            {t('common.details')}
          </button>
          {device.canRead && (
            <DeviceConfigLink variant="menu" device={device} disabled={disabled} returnTo={returnTo}
              onClick={() => { onFollowLink(key, '.device-more-btn'); setOpen(false); }} />
          )}
          <DeviceIndicatorButton kind="context" variant="menu" device={device} disabled={disabled} onClick={() => openModal(() => onContext(key))} />
          <DeviceIndicatorButton kind="redaction" variant="menu" device={device} disabled={disabled} onClick={() => openModal(() => onRedaction(key))} />
          <Link
            className="menu-item"
            to={'/policies?device=' + encodeURIComponent(device.id)}
            state={{ returnTo, policyDeviceGeneration: device.generation }}
            aria-disabled={disabled || undefined}
            onClick={event => {
              if (disabled) {
                event.preventDefault();
                return;
              }
              onFollowLink(key, '.device-more-btn');
              setOpen(false);
            }}
          >
            <Settings2 className="icon" aria-hidden="true" />
            {t('nav.policies')}
          </Link>
          <div className="menu-separator" role="separator" />
          <button type="button" className="menu-item" disabled={disabled || issuing} onClick={() => trigger('rotate')}>
            <KeyRound className="icon" aria-hidden="true" />
            {t('devices.rotateToken')}
          </button>
          <button type="button" className="menu-item" disabled={disabled} onClick={() => trigger('enabled')}>
            <Power className="icon" aria-hidden="true" />
            {device.enabled ? t('common.disable') : t('common.enable')}
          </button>
          <div className="menu-separator device-danger-separator" role="separator" />
          <button type="button" className="menu-item danger" disabled={disabled || !canDelete} onClick={() => trigger('delete')}>
            <Trash2 className="icon" aria-hidden="true" />
            {t('common.delete')}
          </button>
          {!canDelete && <p className="hint">{t('devices.deleteUnavailable')}</p>}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

export function DeviceVersion({ device }: { device: Device }) {
  const { t } = useI18n();
  const current = device.agent?.version;
  const updating = Boolean(device.updateStatus && device.updateStatus.phase !== 'idle');
  const target = (updating && device.updateStatus?.targetVersion) || device.targetVersion;
  const showTarget = target && (!current || formatVersion(target) !== formatVersion(current));
  return (
    <div className="device-version" title={t(device.online ? 'devices.agentVersion' : 'devices.lastAgentVersion')}>
      {current ? <code>{formatVersion(current)}</code> : t('devices.unknownAgentVersion')}
      {showTarget && <span className="device-version-change"><span role="img" aria-label={t('devices.targetVersion')}>→</span> <code>{formatVersion(target)}</code></span>}
    </div>
  );
}

export function DeviceUpdateBadges({ device }: { device: Device }) {
  const { t } = useI18n();
  const phase = device.updateStatus?.phase !== 'idle' ? device.updateStatus?.phase : undefined;
  const aborted = device.updateStatus?.lastAbort;
  return (
    <>
      {phase && (
        <span className={'badge device-alert device-update-badge ' + (phase === 'committed' ? 'success' : 'warning')}>
          {t(`devices.updatePhase.${phase}`)}
        </span>
      )}
      {aborted && (
        <span className="badge warning device-alert device-update-badge">
          {t('devices.updateAbortedShort')}
        </span>
      )}
    </>
  );
}

function DeviceWarning({ children }: { children: string }) {
  return (
    <span className="badge warning device-alert">
      <AlertTriangle className="icon" aria-hidden="true" />
      {children}
    </span>
  );
}

function DeviceCardFooter({ device, values, busy, returnTo, onOpenDetail, onConfig }: {
  device: Device;
  values: FormattedDeviceTelemetry | null;
  busy: boolean;
  returnTo: string;
  onOpenDetail: () => void;
  onConfig: () => void;
}) {
  const { t } = useI18n();
  return (
    <>
      {!device.enabled ? (
        <span className="device-inline-state">
          <PauseCircle className="icon" aria-hidden="true" />
          <span>{t('devices.connectionPaused')}</span>
        </span>
      ) : device.online ? (
        values ? (
          <span className="device-inline-metrics" title={t('devices.healthHeading')}>
            <span><Network className="icon" aria-hidden="true" />{t('devices.latency')} <b>{values.rtt}</b></span>
            <span><MemoryStick className="icon" aria-hidden="true" />{t('devices.memoryShort')} <b>{values.memoryPercentLabel ?? values.memory}</b></span>
          </span>
        ) : (
          <span className="device-inline-state">
            {t('devices.telemetryUnavailable')}
          </span>
        )
      ) : device.offlineSince ? (
        <span className="device-inline-state">
          <Clock className="icon" aria-hidden="true" />
          <span>{t('devices.lastOnline')} · <Timestamp value={device.offlineSince} relative /></span>
        </span>
      ) : (
        <span className="device-inline-state">
          {t(device.agent ? 'devices.lastOnlineUnavailable' : 'devices.awaitingFirstConnection')}
        </span>
      )}
      <div className="device-card-footer">
        <span className="device-card-visibility" title={t('devices.visibilityHint')}>
          {device.mcpVisible ? <Eye className="icon" aria-hidden="true" /> : <EyeOff className="icon device-hidden-indicator" aria-hidden="true" />}
          {t(device.mcpVisible ? 'devices.defaultVisible' : 'devices.defaultHidden')}
        </span>
        {device.canRead && (
          <DeviceConfigLink variant="card" device={device} disabled={busy} returnTo={returnTo} onClick={onConfig} />
        )}
        <Button variant="ghost" className="device-card-details" aria-haspopup="dialog"
          aria-label={`${t('common.details')} · ${device.id}`} onClick={onOpenDetail}>
          {t('common.details')}<ChevronRight className="icon" aria-hidden="true" />
        </Button>
      </div>
    </>
  );
}

export function DeviceSummary({ value, path, detail = false }: { value: string; path: boolean; detail?: boolean }) {
  const { t } = useI18n();
  const id = useId();
  const summary = useRef<HTMLParagraphElement>(null);
  const [expanded, setExpanded] = useState(false);
  const [truncated, setTruncated] = useState(false);

  useLayoutEffect(() => {
    if (expanded) return;
    const element = summary.current;
    if (!element) return;
    const measure = () => setTruncated(element.scrollHeight > element.clientHeight + 1);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, [expanded, value]);

  const toggleLabel = detail
    ? t(expanded ? 'devices.collapseNote' : 'devices.expandNote')
    : t(expanded ? 'devices.collapseSummary' : 'devices.expandSummary');
  return (
    <div className="device-summary">
      <p id={id} ref={summary} className={path ? 'device-card-summary is-path' : 'device-card-summary'} data-expanded={expanded || undefined}>
        {path ? <code>{value}</code> : value}
      </p>
      {truncated || expanded ? (
        <Button variant="ghost" className="device-summary-toggle" aria-expanded={expanded} aria-controls={id}
          aria-label={toggleLabel}
          onClick={() => setExpanded(open => !open)}>
          <ChevronDown className="icon" aria-hidden="true" />
          {detail && toggleLabel}
        </Button>
      ) : detail && <span className="device-summary-label">{t('devices.note')}</span>}
    </div>
  );
}

export const DeviceItem = memo(function DeviceItem({ viewMode, searchQuery, ...actions }: DeviceItemActions & {
  viewMode: ViewMode;
  searchQuery: string;
}) {
  const { device, busy, returnTo, onOpenDetail, onFollowLink, onContext, onRedaction } = actions;
  const { locale, t } = useI18n();
  const compact = viewMode === 'compact';
  const key = deviceKey(device);
  const telemetry = device.online ? device.telemetry : undefined;
  const values = telemetry && (!compact || telemetry.pendingResults > 0) ? formatDeviceTelemetry(telemetry, locale, t) : null;
  const pendingVersion = isDeviceUpdatePending(device) ? device.targetVersion : undefined;
  const titleId = 'device-title-' + device.id;
  const stateClasses = [!device.online && 'is-offline', !device.enabled && 'is-disabled'].filter(Boolean).join(' ');
  const openDetail = () => onOpenDetail(key);
  const pendingAlert = telemetry && telemetry.pendingResults > 0 && values ? (
    <DeviceWarning>
      {t('devices.pendingSummary', { count: values.pendingResults, bytes: values.pendingResultBytes })}
    </DeviceWarning>
  ) : null;
  const conflictAlert = device.instanceConflict ? (
    <DeviceWarning>{t('devices.instanceConflict')}</DeviceWarning>
  ) : null;
  const hasConfigAlert = device.canRead && configStatusNeedsAttention(device.configStatus);
  const configAlert = hasConfigAlert ? (
    <span className="badge warning">
      <AlertTriangle className="icon" aria-hidden="true" />
      {`${t('deviceConfig.open')} · ${formatConfigStatus(t, device.configStatus)}`}
    </span>
  ) : null;
  const hasUpdateAlert = Boolean(device.updateStatus && (device.updateStatus.phase !== 'idle' || device.updateStatus.lastAbort));

  const overflowMenu = <DeviceOverflowMenu {...actions} />;

  if (compact) {
    return (
      <tr className={('device-row ' + stateClasses).trim()} id={'device-' + device.id} data-device-card role="row" aria-labelledby={titleId}>
        <td role="cell" data-label={t('devices.table.device')}>
          <DeviceIdentity variant="compact" device={device} onOpenDetail={onOpenDetail} titleId={titleId} />
          {(pendingAlert || conflictAlert) && <div className="device-alerts">{conflictAlert}{pendingAlert}</div>}
        </td>
        <td role="cell" data-label={t('devices.table.status')}>
          <DeviceStatusIndicator device={device} />
        </td>
        <td role="cell" data-label={t('devices.table.visibility')}>
          {t(device.mcpVisible ? 'devices.mcpVisible' : 'devices.mcpHidden')}
        </td>
        <td role="cell" data-label={t('devices.table.config')}>
          <DeviceConfigLink variant="compact" device={device} disabled={busy} returnTo={returnTo}
            onClick={() => onFollowLink(key, '.device-config-button')} />
        </td>
        <td role="cell" data-label={t('devices.table.version')}>
          <DeviceVersion device={device} />
          {hasUpdateAlert && (
            <div className="device-row-update-badges">
              <DeviceUpdateBadges device={device} />
            </div>
          )}
        </td>
        <td role="cell" data-label={t('devices.table.actions')}>
          <div className="device-actions">
            <DeviceIndicatorButton kind="context" variant="compact" device={device} disabled={busy} onClick={() => onContext(key)} />
            <DeviceIndicatorButton kind="redaction" variant="compact" device={device} disabled={busy} onClick={() => onRedaction(key)} />
            <Link
              className={buttonClassName('ghost', 'device-policy-link')}
              to={'/policies?device=' + encodeURIComponent(device.id)}
              state={{ returnTo, policyDeviceGeneration: device.generation }}
              onClick={() => onFollowLink(key, '.device-policy-link')}
              aria-label={t('nav.policies')}
              title={t('nav.policies')}
            >
              <Settings2 className="icon" aria-hidden="true" />
            </Link>
            {overflowMenu}
          </div>
        </td>
      </tr>
    );
  }

  const matchedPath = resolveMatchedDevicePath(device, searchQuery);
  const showAlerts = Boolean(conflictAlert || pendingAlert || hasUpdateAlert || pendingVersion || configAlert);

  return (
    <section className={('card device-card ' + stateClasses).trim()} id={'device-' + device.id} data-device-card aria-labelledby={titleId}>
      <div className="device-card-content" onClick={event => {
        const target = event.target;
        if (!(target instanceof Element) || !event.currentTarget.contains(target) ||
            target.closest('button, a, .device-card-state, .device-alerts')) return;
        if (window.getSelection()?.type === 'Range') return;
        event.currentTarget.querySelector<HTMLButtonElement>('.device-identity-button')!.focus({ preventScroll: true });
        openDetail();
      }}>
        <div className="device-card-heading">
          <DeviceIdentity variant="card" device={device} onOpenDetail={onOpenDetail} titleId={titleId} />
          <div className="device-card-state">
            <DeviceStatusIndicator device={device} />
            {overflowMenu}
          </div>
        </div>
        {showAlerts && (
          <div className="device-alerts">
            {conflictAlert}
            {pendingAlert}
            <DeviceUpdateBadges device={device} />
            {pendingVersion && !hasUpdateAlert && (
              <span className="badge warning device-alert device-update-badge">
                {t(device.online ? 'devices.updatePending' : 'devices.updateWhenOnline', { version: formatVersion(pendingVersion) })}
              </span>
            )}
            {configAlert}
          </div>
        )}
        {matchedPath ? <DeviceSummary key="path" value={matchedPath} path />
          : device.description ? <DeviceSummary key={device.description} value={device.description} path={false} /> : null}
      </div>
      <DeviceCardFooter
        device={device}
        values={values}
        busy={busy}
        returnTo={returnTo}
        onOpenDetail={openDetail}
        onConfig={() => onFollowLink(key, '.device-card-config-btn')}
      />
    </section>
  );
});
