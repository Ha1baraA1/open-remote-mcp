import { useMutation, useQueryClient } from '@tanstack/react-query';
import { FileText, SlidersHorizontal } from 'lucide-react';
import { lazy, Suspense, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState, type RefObject } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router';

import { useSecretIssuance } from '@/components/credentials/create-credential';
import { Timestamp } from '@/components/indicators/timestamp';
import { ConfirmDialog } from '@/components/overlays/confirm-dialog';
import type { Confirmation } from '@/components/overlays/confirm-dialog';
import { useToast } from '@/components/overlays/toast';
import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { EmptyState, LastRead, LoadingState, ToolbarPlaceholder } from '@/components/page/state';
import { useViewMode, ViewToggle, type ViewMode } from '@/components/page/view-toggle';
import { Button } from '@/components/ui/button';
import { FilterOption } from '@/components/ui/filter-option';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import { SearchInput } from '@/components/ui/search-input';
import { useMountedRef } from '@/hooks/use-mounted';
import { usePendingIds } from '@/hooks/use-pending-ids';
import { usePollingQuery } from '@/hooks/use-polling-query';
import { apiPatch, apiPost, apiPut, isAccessDenied, isReauthCancelled, refreshPassively } from '@/lib/api';
import { configStatusNeedsAttention, deviceKey, isDeviceUpdatePending, resolveDevicePlatform } from '@/lib/device-status';
import type { Device, DeviceInventory, VersionSummary } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { hasListEntry, policyVisitOrigin, returnToOrigin } from '@/lib/return-navigation';
import { SessionContext } from '@/lib/session-account';
import { CreateDevice } from './create-device';
import { DeviceDetailDrawer } from './device-detail-drawer';
import { DeviceItem } from './device-item';
import type { DeviceAction } from './device-item';
import { useDeviceDeletion } from './use-device-deletion';
import { useDeviceModal } from './use-device-modal';

const UpdateDeviceVersion = lazy(() =>
  import('./agent-releases').then(mod => ({ default: mod.UpdateDeviceVersion })),
);
const DeviceRedactionDialog = lazy(() =>
  import('./device-redaction').then(mod => ({ default: mod.DeviceRedactionDialog })),
);
const AgentRuntimeDialog = lazy(() =>
  import('./agent-runtime').then(mod => ({ default: mod.AgentRuntimeDialog })),
);
const ContextEditorDialog = lazy(() =>
  import('./context-editor-dialog').then(mod => ({ default: mod.ContextEditorDialog })),
);

const statusFilters = ['all', 'online', 'offline', 'disabled'] as const;
type StatusFilter = (typeof statusFilters)[number];
const sortModes = ['attention', 'idAsc', 'idDesc'] as const;
type SortMode = (typeof sortModes)[number];

export type DeviceListSnapshot = {
  focus: { key: string; selector: string } | null;
  detailKey: string | null;
  detailLink: { href: string; scrollTop: number } | null;
  query: string;
  sortMode: SortMode;
  showMcpHidden: boolean;
  filtersOpen: boolean;
  viewMode: ViewMode;
};

function parseStatusFilter(raw: string | null): StatusFilter {
  if (raw === 'online' || raw === 'offline' || raw === 'disabled') return raw;
  return 'all';
}

function deviceAttentionTier(device: Device): number {
  const hasAlert = Boolean(device.instanceConflict) ||
    Boolean(device.updateStatus?.lastAbort) ||
    configStatusNeedsAttention(device.configStatus) ||
    (device.online && (device.telemetry?.pendingResults ?? 0) > 0);
  if (hasAlert) return 0;
  if (device.enabled && !device.online) return 1;
  const hasPending = Boolean(device.updateStatus && device.updateStatus.phase !== 'idle') ||
    isDeviceUpdatePending(device) ||
    device.configStatus === 'queued' ||
    device.configStatus === 'publishing';
  if (hasPending) return 2;
  if (device.enabled && device.online) return 3;
  return 4;
}

const confirmations = {
  rotate: ['devices.confirmRotateTitle', 'devices.confirmRotateBody', 'devices.rotateToken'],
  enabled: ['devices.confirmDisableTitle', 'devices.confirmDisableBody', 'devices.confirmDisableAction'],
  delete: ['devices.confirmDeleteTitle', 'devices.confirmDeleteBody', 'devices.confirmDeleteAction'],
} as const;

type DeviceChange = { device: Device } & (
  | { kind: 'description'; description: string }
  | { kind: 'visibility'; visible: boolean }
  | { kind: 'target'; release: VersionSummary | null }
  | { kind: 'enabled'; enabled: boolean }
  | { kind: 'rotate' }
);

type DeviceDialog = { key: string; kind: 'runtime' | 'update' | 'redaction' | 'context' | 'review' } | { kind: 'global' };

type ChangeResult = { noticeCode?: string; device?: Device; secretPath?: string };

const VIEW_STORAGE_KEY = 'remote-mcp.devices.view';
const DEVICE_COLUMNS = ['device', 'status', 'visibility', 'config', 'version', 'actions'] as const;

function matchesDevice(device: Device, query: string) {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  return [
    device.id,
    device.description,
    resolveDevicePlatform(device),
    device.workspace,
    device.shell,
    ...(device.allowedRoots ?? []),
  ].some(value => value.toLowerCase().includes(needle));
}

function commitDeviceChange(change: DeviceChange): Promise<ChangeResult> {
  const path = `/api/devices/${encodeURIComponent(change.device.id)}`;
  const options = { ifMatch: `"${change.device.generation}"` };
  switch (change.kind) {
    case 'description':
      return apiPatch<ChangeResult>(path, { description: change.description }, options);
    case 'visibility':
      return apiPatch<ChangeResult>(path, { mcpVisible: change.visible }, options);
    case 'target':
      return apiPut<ChangeResult>(`${path}/update-target`, change.release
        ? { version: change.release.version, selectionId: change.release.selectionId }
        : { version: null }, options);
    case 'enabled':
      return apiPut<ChangeResult>(`${path}/enabled`, { enabled: change.enabled }, change.enabled ? options : { ...options, userConfirmed: true });
    case 'rotate':
      return apiPost<ChangeResult>(`${path}/rotate-token`, {}, { ...options, userConfirmed: true });
  }
}

export function DevicesPage({ listSnapshot }: { listSnapshot: RefObject<Map<string, DeviceListSnapshot>> }) {
  const { t, tRich, translateNotice, translateError } = useI18n();
  const { authScope, userId } = useContext(SessionContext)!;
  const { notify } = useToast();
  const location = useLocation();
  const navigate = useNavigate();
  const returnTo = location.pathname + location.search;
  const listOrigin = location.state?.returnTo;
  const [searchParams, setSearchParams] = useSearchParams();
  const mounted = useMountedRef();
  const queryClient = useQueryClient();
  const { has: updating, begin: beginBusy, end: endBusy } = usePendingIds();
  const { deleting, remove } = useDeviceDeletion();
  const isDeviceBusy = (key: string) => updating(key) || deleting.includes(key);
  const { data, isFetching, error: loadError, dataUpdatedAt, refresh } =
    usePollingQuery<DeviceInventory>(queryKeys.devices, '/api/devices', 15_000, 0);
  const denied = isAccessDenied(loadError);
  const { mutateAsync: commitChange } = useMutation({ mutationFn: commitDeviceChange, gcTime: 0 });
  const { entry, dialog, openDialog, closeDialog } = useDeviceModal<DeviceDialog>();
  // Host paths in search terms stay in this console session, outside URLs and browser history.
  const [saved] = useState(() => listSnapshot.current.get(entry));
  const urlDeviceId = searchParams.get('device');
  const [checkingReturn, setCheckingReturn] = useState(isFetching && Boolean(saved || urlDeviceId));
  const inventory = checkingReturn || denied ? undefined : data;
  const devices = inventory?.devices;
  const loading = !devices && !loadError;
  const updatesConfigured = inventory?.updatesConfigured ?? false;
  const [query, setQuery] = useState(saved ? saved.query : '');
  const [sortMode, setSortMode] = useState<SortMode>(saved ? saved.sortMode : 'attention');
  const [showMcpHidden, setShowMcpHidden] = useState(saved ? saved.showMcpHidden : true);
  const [filtersOpen, setFiltersOpen] = useState(saved ? saved.filtersOpen : false);
  const [viewMode, changeViewMode] = useViewMode(VIEW_STORAGE_KEY, 'cards', saved?.viewMode);
  const [detail, setDetail] = useState(() => saved?.detailKey
    ? { entry, key: saved.detailKey, returnLink: saved.detailLink } : null);
  const detailKey = detail?.entry === entry ? detail.key : null;
  const [action, setAction] = useState<{ key: string; kind: DeviceAction; authScope: string; userId: string } | null>(null);

  const statusFilter = parseStatusFilter(searchParams.get('status'));
  const focus = useRef(saved?.focus ?? null);
  const detailLink = useRef(saved?.detailLink ?? null);
  const restoredEntry = useRef<string | null>(null);

  useLayoutEffect(() => {
    if (checkingReturn && !isFetching && !loadError) setCheckingReturn(false);
  }, [checkingReturn, isFetching, loadError]);

  useLayoutEffect(() => {
    const entries = listSnapshot.current;
    return () => {
      entries.delete(entry);
      entries.set(entry, {
        query, sortMode, showMcpHidden, filtersOpen, viewMode, detailKey,
        focus: focus.current, detailLink: detailLink.current,
      });
      if (entries.size > 50) entries.delete(entries.keys().next().value!);
    };
  }, [detailKey, entry, filtersOpen, listSnapshot, query, showMcpHidden, sortMode, viewMode]);

  useLayoutEffect(() => {
    if (!devices || restoredEntry.current === entry) return;
    restoredEntry.current = entry;
    const source = listSnapshot.current.get(entry)?.focus;
    if (!source) return;
    const original = devices.find(device => deviceKey(device) === source.key);
    const row = original && document.getElementById('device-' + original.id);
    row?.querySelector<HTMLElement>(source.selector)?.focus({ preventScroll: true });
  }, [devices, entry, listSnapshot]);

  const changeStatusFilter = useCallback((next: StatusFilter) => {
    setSearchParams(prev => {
      const updated = new URLSearchParams(prev);
      if (next === 'all') updated.delete('status');
      else updated.set('status', next);
      return updated;
    }, { replace: true, state: location.state });
  }, [location.state, setSearchParams]);

  const detailDevice = detailKey && devices?.find(device => deviceKey(device) === detailKey);
  const activeDevice = dialog && dialog.kind !== 'global' && devices?.find(device => deviceKey(device) === dialog.key);
  const canDelete = (device: Device) => !loadError && Boolean(device.id && device.generation);
  const actionDevice = action && action.authScope === authScope && action.userId === userId && devices?.find(device =>
    deviceKey(device) === action.key && (action.kind !== 'enabled' || device.enabled) && (action.kind !== 'delete' || canDelete(device)));

  // Forward may recreate the drawer after the original button was unmounted.
  useLayoutEffect(() => {
    if (!dialog || dialog.kind === 'global' || detailKey !== dialog.key) return;
    const selector = `.device-environment-actions [data-device-indicator="${dialog.kind}"]`;
    document.querySelector<HTMLElement>(selector)?.focus();
  }, [detailKey, dialog]);

  const clearDetail = useCallback(() => {
    setSearchParams(prev => {
      const updated = new URLSearchParams(prev);
      updated.delete('device');
      return updated;
    }, { replace: true, state: listOrigin ? { returnTo: listOrigin } : null });
  }, [listOrigin, setSearchParams]);

  const closeDetail = useCallback(() => {
    const policy = policyVisitOrigin(location, urlDeviceId);
    if (hasListEntry(location)) void navigate(-1);
    else if (policy) returnToOrigin(navigate, location, policy);
    else clearDetail();
  }, [clearDetail, location, navigate, urlDeviceId]);

  const openDetail = useCallback((key: string) => {
    const device = devices?.find(candidate => deviceKey(candidate) === key);
    if (!device) return;
    const selector = ['.device-more-btn', '.device-card-details']
      .find(selector => document.activeElement?.matches(selector)) ?? '.device-identity-button';
    focus.current = { key, selector };
    detailLink.current = null;
    setSearchParams(prev => {
      const updated = new URLSearchParams(prev);
      updated.set('device', device.id);
      return updated;
    }, { state: { ...location.state, listEntryKey: location.key, deviceGeneration: device.generation } });
  }, [devices, location.key, location.state, setSearchParams]);

  useEffect(() => {
    if (!urlDeviceId || (!devices && !denied)) return;
    const found = devices?.find(device => device.id === urlDeviceId);
    const generation: unknown = location.state?.deviceGeneration;
    if (!found || (generation !== undefined && generation !== found.generation) || (detailKey && detailKey !== deviceKey(found))) {
      // Retire a stale detail in place so Forward cannot keep reopening it.
      if (location.state?.deviceModal) closeDialog();
      else clearDetail();
    } else if (!detailKey) {
      setDetail({ entry, key: deviceKey(found), returnLink: null });
    }
  }, [clearDetail, closeDialog, denied, detailKey, devices, entry, location.state, urlDeviceId]);

  useEffect(() => {
    if (dialog && dialog.kind !== 'global' && (devices || denied) && !activeDevice) closeDialog();
    if (action && !actionDevice) setAction(null);
  }, [action, actionDevice, activeDevice, closeDialog, denied, devices, dialog]);

  const issuance = useSecretIssuance('devices');
  const { begin: beginIssuance, end: endIssuance, reveal } = issuance;

  const rememberLinkSource = useCallback((key: string, selector: string) => {
    focus.current = { key, selector };
  }, []);

  const openRedaction = useCallback((key: string) => openDialog({ key, kind: 'redaction' }), [openDialog]);
  const openRuntime = useCallback((key: string) => openDialog({ key, kind: 'runtime' }), [openDialog]);
  const openContext = useCallback((key: string) => openDialog({ key, kind: 'context' }), [openDialog]);
  const openUpdate = useCallback((key: string) => openDialog({ key, kind: 'update' }), [openDialog]);

  const writeForDevice = useCallback(async (
    change: DeviceChange,
    onResult?: () => void,
  ): Promise<boolean> => {
    const key = deviceKey(change.device);
    if (!beginBusy(key)) return false;
    if (change.kind === 'rotate' && !beginIssuance()) {
      endBusy(key);
      return false;
    }
    let reauthCancelled = false;
    try {
      const result = await commitChange(change);
      if (mounted.current) onResult?.();

      const updated = result.device;
      if (updated) {
        await queryClient.cancelQueries({ queryKey: queryKeys.devices, exact: true });
        queryClient.setQueryData<DeviceInventory>(queryKeys.devices, current => {
          if (!current) return current;
          const rows = current.devices.map(row => deviceKey(row) === key ? updated : row);
          return { ...current, devices: rows };
        });
      }

      if (mounted.current) {
        if (change.kind === 'rotate') {
          reveal(result);
        } else {
          const notice = translateNotice(result.noticeCode);
          if (notice) notify({ tone: 'success', text: notice });
        }
      }
      return true;
    } catch (error) {
      if (change.kind === 'rotate') endIssuance();
      reauthCancelled = isReauthCancelled(error);
      throw error;
    } finally {
      endBusy(key);
      if (!reauthCancelled) {
        void refreshPassively(() => queryClient.invalidateQueries({ queryKey: queryKeys.devices }));
      }
    }
  }, [beginBusy, beginIssuance, commitChange, endBusy, endIssuance, mounted, notify, queryClient, reveal, translateNotice]);

  const updateDescription = useCallback((device: Device, description: string) =>
    writeForDevice({ device, kind: 'description', description }, () => {
      setQuery(current => matchesDevice(device, current) && !matchesDevice({ ...device, description }, current) ? '' : current);
    }),
  [writeForDevice]);

  const updateVisibility = useCallback(async (device: Device, visible: boolean) => {
    try {
      await writeForDevice({ device, kind: 'visibility', visible });
    } catch (err) {
      if (mounted.current && !isReauthCancelled(err)) {
        notify({ tone: 'error', text: translateError(err, 'devices.saveVisibilityFailed') });
      }
    }
  }, [mounted, notify, translateError, writeForDevice]);

  const applyAction = useCallback(async (device: Device, action: 'enabled' | 'rotate') => {
    try {
      const change: DeviceChange = action === 'enabled'
        ? { device, kind: action, enabled: !device.enabled }
        : { device, kind: action };
      await writeForDevice(change);
    } catch (err) {
      if (mounted.current && !isReauthCancelled(err)) {
        notify({ tone: 'error', text: translateError(err, 'devices.actionFailed') });
      }
    }
  }, [mounted, notify, translateError, writeForDevice]);

  const requestAction = useCallback((device: Device, action: DeviceAction) => {
    if (action === 'enabled' && !device.enabled) {
      void applyAction(device, action);
      return;
    }
    setAction({ key: deviceKey(device), kind: action, authScope, userId });
  }, [applyAction, authScope, userId]);

  let confirmation: Confirmation | null = null;
  if (action && actionDevice) {
    const { kind } = action;
    const [title, body, label] = confirmations[kind];
    confirmation = {
      title: t(title),
      body: t(body, { id: actionDevice.id }),
      action: t(label),
      target: kind === 'delete' ? { kind: 'device', value: actionDevice.id } : undefined,
      onAccept: () => {
        if (kind === 'delete') remove(actionDevice);
        else void applyAction(actionDevice, kind);
      },
    };
  }

  const { hiddenCount, onlineCount, visibleCount, hasUpdatableDevice, matching } = useMemo(() => {
    let hiddenCount = 0;
    let onlineCount = 0;
    let visibleCount = 0;
    let hasUpdatableDevice = false;
    const matching: Device[] = [];
    for (const device of devices ?? []) {
      const status = !device.enabled ? 'disabled' : device.online ? 'online' : 'offline';
      if (status === 'online') onlineCount++;
      if (device.enabled && device.mcpVisible) visibleCount++;
      if (device.agent?.canUpdate) hasUpdatableDevice = true;
      if (statusFilter !== 'all' && statusFilter !== status) continue;
      if (!matchesDevice(device, query)) continue;
      if (!showMcpHidden && !device.mcpVisible) {
        hiddenCount++;
        continue;
      }
      matching.push(device);
    }
    matching.sort((a, b) => {
      if (sortMode === 'attention') {
        const tierDiff = deviceAttentionTier(a) - deviceAttentionTier(b);
        if (tierDiff !== 0) return tierDiff;
      }
      return sortMode === 'idDesc' ? b.id.localeCompare(a.id) : a.id.localeCompare(b.id);
    });
    return { hiddenCount, onlineCount, visibleCount, hasUpdatableDevice, matching };
  }, [devices, query, showMcpHidden, sortMode, statusFilter]);

  const total = devices?.length ?? 0;
  const lastUpdated = total > 0 && !loadError ? new Date(dataUpdatedAt).toISOString() : null;
  const hasFilters = statusFilter !== 'all' || !showMcpHidden;
  const filtered = Boolean(query.trim()) || hasFilters;
  const deviceItems = matching.map(device => (
    <DeviceItem
      key={deviceKey(device)}
      device={device}
      busy={isDeviceBusy(deviceKey(device))}
      canDelete={canDelete(device)}
      issuing={issuance.pending}
      viewMode={viewMode}
      searchQuery={query}
      returnTo={returnTo}
      onAction={requestAction}
      onRedaction={openRedaction}
      onContext={openContext}
      onOpenDetail={openDetail}
      onFollowLink={rememberLinkSource}
    />
  ));

  const resultCount = t('devices.foundCount', { count: matching.length });
  const filterLabel = statusFilter !== 'all' ? t(`devices.status.${statusFilter}`)
    : showMcpHidden ? t('devices.filters') : t('devices.visibleOnly');
  const toolbar = devices && (total > 0 || query !== '' || hasFilters) && (
    <div className="page-toolbar device-controls">
      <SearchInput
        value={query}
        onChange={setQuery}
        label={t('devices.searchLabel')}
        placeholder={t('devices.searchLabel')}
        clearLabel={t('devices.clearSearch')}
        controlsId="device-inventory"
      />

      <Button
        className="filter-toggle device-filters-toggle"
        data-active={filtered || sortMode !== 'attention' || undefined}
        aria-label={`${t('devices.filters')} · ${statusFilter === 'all' && showMcpHidden ? '' : filterLabel + ' '}${resultCount}`}
        aria-expanded={filtersOpen}
        aria-controls="device-filters"
        onClick={() => setFiltersOpen(open => !open)}
      >
        <SlidersHorizontal className="icon" aria-hidden="true" />
        {filterLabel} <span>{devices && matching.length}</span>
      </Button>
      <div id="device-filters" className="device-filter-bar" data-open={filtersOpen || undefined}>
        <div className="filter-group" role="group" aria-label={t('devices.filterAria')}>
          {statusFilters.map(status => (
            <FilterOption key={status} selected={statusFilter === status} onSelect={() => changeStatusFilter(status)}>
              {t(status === 'all' ? 'common.all' : `devices.status.${status}`)}
            </FilterOption>
          ))}
        </div>
        <label className="device-visibility-filter">
          <input
            type="checkbox"
            aria-controls="device-inventory"
            checked={showMcpHidden}
            onChange={event => setShowMcpHidden(event.currentTarget.checked)}
          />
          {t('devices.showMCPHiddenDevices')}
          <span className="device-hidden-count" aria-hidden={!hiddenCount} title={t('devices.hiddenExcluded', { count: hiddenCount })}>
            <span aria-hidden="true">−{hiddenCount}</span>
            <span className="sr-only">{t('devices.hiddenExcluded', { count: hiddenCount })}</span>
          </span>
        </label>
        <select
          className="device-sort-select"
          aria-label={t('devices.sortAria')}
          value={sortMode}
          onChange={event => setSortMode(sortModes[event.currentTarget.selectedIndex])}
        >
          {sortModes.map(mode => <option key={mode} value={mode}>{t(`devices.sort.${mode}`)}</option>)}
        </select>
      </div>
      <span role="status" className="device-match-count">{devices && resultCount}</span>
      <ViewToggle value={viewMode} onChange={changeViewMode} />
    </div>
  );

  return (
    <>
      <PageFrame
        className="device-page"
        layout="list"
        busy={isFetching}
        flowControlsOnPhone
        heading={(
          <div className="device-page-heading">
            <PageHeader
              title={t('nav.devices')}
              meta={loading ? <span className="device-meta-loading loading-delay" aria-hidden="true" /> : total > 0 && (
                <>
                  {t('devices.summary', { online: onlineCount, total, visible: visibleCount })}
                  {lastUpdated && <> · {tRich('devices.refreshedAt', { time: <Timestamp value={lastUpdated} relative /> })}</>}
                </>
              )}
              help={t('devices.pageHelp')}
              actions={
                <>
                  <Button
                    variant="ghost"
                    className="device-indicator-button device-global-context-btn"
                    aria-haspopup="dialog"
                    title={inventory ? `${t('context.globalOpen')} · ${t(inventory.hasGlobalContext ? 'context.configured' : 'context.notConfigured')}` : t('context.globalOpen')}
                    onClick={() => openDialog({ kind: 'global' })}
                  >
                    <FileText className="icon" aria-hidden="true" />
                    <span className="device-action-label">{t('context.globalOpen')}</span>
                    {inventory?.hasGlobalContext && <span className="device-status-dot" aria-hidden="true" />}
                  </Button>
                  <RefreshButton loading={isFetching} label={t('devices.refresh')} onClick={refresh} />
                  <CreateDevice issuance={issuance} />
                </>
              }
            />
          </div>
        )}
        filters={loading ? <ToolbarPlaceholder /> : toolbar}
      >
        {loadError != null && (
          <Notice error>
            {translateError(loadError, 'devices.loadFailed')}
            {total > 0 && <LastRead at={dataUpdatedAt} />}
          </Notice>
        )}
        {loading && <LoadingState label={t('devices.loading')} />}
        {!loadError && !updatesConfigured && hasUpdatableDevice && (
          <p className="hint">{t('error.agent_updates_unconfigured')}</p>
        )}

        {devices && (
          <section id="device-inventory" data-device-list>
            {!loadError && total === 0 && (
              <EmptyState kind="devices" title={t('devices.emptyTitle')}>
                <p className="hint">{t('devices.emptyHint')}</p>
              </EmptyState>
            )}
            {!loadError && total > 0 && deviceItems.length === 0 && (
              <EmptyState kind="search" title={t('devices.noMatches')}>
                {hasFilters && (
                  <Button onClick={() => { setQuery(''); changeStatusFilter('all'); setShowMcpHidden(true); }}>
                    {t('common.clearFilters')}
                  </Button>
                )}
              </EmptyState>
            )}
            {deviceItems.length > 0 && (
              viewMode === 'compact' ? (
                <div className="table-surface">
                  <table className="data-table device-compact-list" role="table" aria-label={t('nav.devices')}>
                    <thead role="rowgroup">
                      <tr role="row">
                        {DEVICE_COLUMNS.map(column => (
                          <th key={column} role="columnheader" scope="col" className={column === 'actions' ? 'actions-heading' : undefined}>
                            {t(`devices.table.${column}`)}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody role="rowgroup">{deviceItems}</tbody>
                  </table>
                </div>
              ) : (
                <div className="card-list device-list">{deviceItems}</div>
              )
            )}
          </section>
        )}
      </PageFrame>
      {detail && detailDevice && (
        <DeviceDetailDrawer
          key={detail.key}
          device={detailDevice}
          onClose={closeDetail}
          returnLink={detail.returnLink?.href}
          returnScrollTop={detail.returnLink?.scrollTop}
          actions={{
            busy: isDeviceBusy(detail.key),
            canDelete: canDelete(detailDevice),
            issuing: issuance.pending,
            updatesConfigured,
            onDescription: updateDescription,
            onVisibility: updateVisibility,
            onAction: requestAction,
            onContext: openContext,
            onReview: key => openDialog({ key, kind: 'review' }),
            onRuntime: openRuntime,
            onRedaction: openRedaction,
            onFollowLink: (href, scrollTop) => { detailLink.current = { href, scrollTop }; },
            onOpenUpdate: openUpdate,
          }}
        />
      )}
      <Suspense fallback={null}>
        {dialog?.kind === 'redaction' && activeDevice && (
          <DeviceRedactionDialog key={dialog.key} device={activeDevice} fromDetail={detailKey === dialog.key} onClose={closeDialog} />
        )}
        {(dialog?.kind === 'context' || dialog?.kind === 'review') && activeDevice && (
          <ContextEditorDialog
            key={dialog.key}
            mode={dialog.kind === 'review' ? 'review' : 'device'}
            fromDetail={detailKey === dialog.key}
            device={activeDevice}
            onClose={closeDialog}
          />
        )}
        {dialog?.kind === 'global' && <ContextEditorDialog key="global" mode="global" onClose={closeDialog} />}
        {dialog?.kind === 'runtime' && activeDevice && (
          <AgentRuntimeDialog key={dialog.key} id={activeDevice.id} fromDetail={detailKey === dialog.key} onClose={closeDialog} />
        )}
        {dialog?.kind === 'update' && activeDevice && inventory && (
          <UpdateDeviceVersion
            key={dialog.key}
            fromDetail={detailKey === dialog.key}
            scope={{ kind: 'single', device: activeDevice, canSetTarget: updatesConfigured && !!activeDevice.agent?.canUpdate }}
            releaseSourceUrl={inventory.releaseSourceUrl}
            disabled={isDeviceBusy(dialog.key)}
            onTarget={release => writeForDevice({ device: activeDevice, kind: 'target', release })}
            onClose={closeDialog}
          />
        )}
      </Suspense>
      <ConfirmDialog confirmation={confirmation} onCancel={() => setAction(null)} />
    </>
  );
}
