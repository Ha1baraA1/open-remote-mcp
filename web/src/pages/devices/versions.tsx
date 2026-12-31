import { useMutation, useQueryClient } from '@tanstack/react-query';
import { ChevronDown, SlidersHorizontal, X } from 'lucide-react';
import { memo, useCallback, useEffect, useEffectEvent, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate, useNavigationType } from 'react-router';

import { ModalDialog } from '@/components/overlays/modal-dialog';
import { useToast } from '@/components/overlays/toast';
import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { EmptyState, LastRead, LoadingState, ToolbarPlaceholder } from '@/components/page/state';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import { SearchInput } from '@/components/ui/search-input';
import { useMountedRef } from '@/hooks/use-mounted';
import { apiPut, consoleScopeSignal, isAccessDenied } from '@/lib/api';
import { deviceKey, formatVersion, isDeviceUpdatePending, resolveDevicePlatform, useDeviceInventory } from '@/lib/device-status';
import type { Device, VersionSummary } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { hasListEntry } from '@/lib/return-navigation';
import { UpdateDeviceVersion, versionReviewScope, type ReleaseScope } from './agent-releases';
import { DeviceDetailDrawer } from './device-detail-drawer';
import { DeviceStatusBadge, DeviceUpdateBadges, DeviceVersion } from './device-item';
import { useDeviceModal } from './use-device-modal';

type VersionDialog =
  | { kind: 'single'; key: string }
  | { kind: 'batch' | 'selection' };

const updateFilters = ['', 'pending', 'switching', 'aborted'] as const;

type VersionSnapshot = {
  query: string;
  platform: string;
  version: string;
  updateFilter: typeof updateFilters[number];
  filtersOpen: boolean;
  selection: string[];
  drawerTop: number;
  returnLink: string | null;
};

function canUpdate(device: Device): boolean {
  return device.enabled && Boolean(device.agent?.canUpdate);
}

function matchesUpdate(device: Device, filter: typeof updateFilters[number]): boolean {
  const switching = Boolean(device.updateStatus && device.updateStatus.phase !== 'idle');
  switch (filter) {
    case '': return true;
    case 'pending': return !switching && isDeviceUpdatePending(device);
    case 'switching': return switching;
    case 'aborted': return Boolean(device.updateStatus?.lastAbort);
  }
}

function reportedVersion(device: Device): string {
  return device.agent?.version ? formatVersion(device.agent.version) : '';
}

const VersionDeviceRow = memo(function VersionDeviceRow({ device, batch, selected, configured, onSelect, onOpenDetail, onUpdate }: {
  device: Device;
  batch: boolean;
  selected: boolean;
  configured: boolean;
  onSelect: (key: string, selected: boolean) => void;
  onOpenDetail: (key: string) => void;
  onUpdate: (key: string) => void;
}) {
  const { t } = useI18n();
  const { agent } = device;
  const key = deviceKey(device);
  const eligible = canUpdate(device);
  const switchVersion = configured && eligible;
  const unavailable = !device.enabled ? t('devices.status.disabled')
    : !agent ? t('versions.noAgent') : !agent.canUpdate ? t('versions.unsupported') : undefined;
  return (
    <tr data-device-key={key} data-selected={selected || undefined}>
      {configured && (
        <td className="version-select-cell">
          <input
            type="checkbox"
            aria-label={t('versions.selectDevice', { id: device.id })}
            title={unavailable}
            checked={selected}
            disabled={!eligible}
            onChange={event => onSelect(key, event.currentTarget.checked)}
          />
        </td>
      )}
      <th scope="row" className="version-id-cell">
        <button type="button" className="device-identity-button" aria-haspopup="dialog" onClick={() => onOpenDetail(key)}>
          <code>{device.id}</code>
        </button>
        {configured && unavailable && <div className="hint">{unavailable}</div>}
      </th>
      <td className="version-platform">
        {resolveDevicePlatform(device) || '—'}{agent?.arch && ` / ${agent.arch}`}
        {agent?.variant && agent.variant !== 'standard' && (
          <> <span className="badge" title={t('devices.agentVariant')}>{agent.variant}</span></>
        )}
      </td>
      <td className="version-reported">
        <div className="version-summary">
          {!device.online && agent?.version && <span className="hint">{t('versions.lastReported')}</span>}
          <DeviceVersion device={device} />
          <DeviceUpdateBadges device={device} />
        </div>
      </td>
      <td className="version-status"><DeviceStatusBadge device={device} /></td>
      <td className="version-update-cell">
        <Button className="compact" aria-haspopup="dialog" disabled={batch && switchVersion}
          onClick={() => switchVersion ? onUpdate(key) : onOpenDetail(key)}>
          {t(switchVersion ? 'versions.switchVersion' : 'common.details')}
        </Button>
      </td>
    </tr>
  );
});

export function VersionsPage() {
  const { key, state } = useLocation();
  const detail = typeof state?.versionDevice === 'string' && typeof state.listEntryKey === 'string';
  const entry: string = detail || state?.deviceModal === true ? state.listEntryKey : key;
  return <VersionList key={entry} entry={entry} detail={detail ? state.versionDevice : null} />;
}

function VersionList({ entry, detail }: { entry: string; detail: string | null }) {
  const { t, translateError, translateNotice } = useI18n();
  const { notify } = useToast();
  const mounted = useMountedRef();
  const queryClient = useQueryClient();
  const location = useLocation();
  const navigate = useNavigate();
  const navigationType = useNavigationType();
  const { entry: sourceKey, dialog, openDialog, closeDialog } = useDeviceModal<VersionDialog>();
  const listRef = useRef<HTMLDivElement>(null);
  const drawerRef = useRef<HTMLDivElement>(null);
  const [saved, setSaved] = useState(() => queryClient.getQueryData<VersionSnapshot>(['versions-return', entry]));
  const inventoryQuery = useDeviceInventory();
  const { refetch, error: loadError, isFetching, dataUpdatedAt } = inventoryQuery;
  const denied = isAccessDenied(loadError);
  // Never restore a device or a selection from the inventory cached before leaving.
  const [verifiedEntry, setVerifiedEntry] = useState(saved || detail ? '' : sourceKey);
  const checking = navigationType === 'POP' && verifiedEntry !== sourceKey;
  useEffect(() => {
    if (!checking) {
      setVerifiedEntry(sourceKey);
      return;
    }
    let active = true;
    void refetch({ cancelRefetch: false }).then(result => {
      if (active && result.isSuccess) setVerifiedEntry(sourceKey);
    });
    return () => { active = false; };
  }, [checking, sourceKey, refetch]);
  const inventory = denied || checking ? undefined : inventoryQuery.data;
  const loading = !inventory && !loadError;
  const hasDevices = Boolean(inventory && inventory.devices.length > 0);
  const configured = Boolean(inventory?.updatesConfigured);
  const [query, setQuery] = useState(saved ? saved.query : '');
  const [platform, setPlatform] = useState(saved ? saved.platform : '');
  const [version, setVersion] = useState(saved ? saved.version : '');
  const [updateFilter, setUpdateFilter] = useState<typeof updateFilters[number]>(saved ? saved.updateFilter : '');
  const [filtersOpen, setFiltersOpen] = useState(saved ? saved.filtersOpen : false);
  const [selection, setSelection] = useState<string[]>(saved ? saved.selection : []);
  const [checkingTargets, setCheckingTargets] = useState(false);
  const targetAttempt = useRef(0);
  useLayoutEffect(() => {
    if (!dialog) {
      // Forward can reopen the same history key before a canceled check resolves.
      targetAttempt.current++;
      setCheckingTargets(false);
    }
  }, [dialog]);
  const deviceId = detail || (dialog?.kind === 'single' ? dialog.key : null);
  const activeDevice = deviceId ? inventory?.devices.find(device => deviceKey(device) === deviceId) : undefined;
  const fromRow = useRef<string | null>(null);
  const openDetail = useCallback((key: string) => {
    void navigate(location.pathname + location.search, {
      state: { ...location.state, listEntryKey: entry, versionDevice: key },
    });
  }, [entry, location, navigate]);
  const closeDetail = useCallback(() => {
    if (hasListEntry(location)) void navigate(-1);
    else void navigate(location.pathname + location.search, { replace: true });
  }, [location, navigate]);
  const openUpdate = useCallback((key: string) => openDialog({ kind: 'single', key }), [openDialog]);
  const selectedSet = useMemo(() => new Set(selection), [selection]);
  const { platforms, versions, filteredDevices, visibleEligible, requested, outside } = useMemo(() => {
    const platforms = new Set<string>();
    const versions = new Set<string>();
    const filteredDevices: Device[] = [];
    const requested: Device[] = [];
    const outside = new Set<string>();
    const needle = query.trim().toLowerCase();
    // Keep active choices visible if the last matching device changes during a refresh.
    if (platform) platforms.add(platform);
    if (version) versions.add(version);
    if (inventory) {
      for (const device of inventory.devices) {
        const os = resolveDevicePlatform(device);
        const reported = reportedVersion(device);
        if (os) platforms.add(os);
        if (reported) versions.add(reported);
        const matches = device.id.toLowerCase().includes(needle) &&
          (!platform || platform === os) && (!version || version === reported) && matchesUpdate(device, updateFilter);
        if (matches) filteredDevices.push(device);
        if (inventory.updatesConfigured && canUpdate(device) && selectedSet.has(deviceKey(device))) {
          requested.push(device);
          if (!matches) outside.add(device.id);
        }
      }
    }
    return {
      platforms: [...platforms].sort(),
      versions: [...versions].sort(),
      filteredDevices,
      visibleEligible: filteredDevices.filter(canUpdate),
      requested, outside,
    };
  }, [inventory, platform, query, selectedSet, updateFilter, version]);

  const batch = requested.length > 0;
  let review: ReleaseScope | null = null;
  if (configured && dialog?.kind === 'single' && activeDevice && canUpdate(activeDevice)) {
    review = { kind: 'single', device: activeDevice, canSetTarget: true };
  } else if (dialog?.kind === 'batch' && batch && requested.length === selection.length) {
    review = { kind: 'batch', devices: requested, outside };
  }
  const dialogExpired = dialog?.kind === 'selection' ? !batch : Boolean(dialog && !review);
  const detailExpired = Boolean(detail && (inventory || denied) && !activeDevice);
  const visibleSelectedCount = requested.length - outside.size;
  const allSelected = visibleEligible.length > 0 && visibleSelectedCount === visibleEligible.length;
  const indeterminate = visibleSelectedCount > 0 && !allSelected;

  const saveView = useEffectEvent(() => {
    if (!inventory || consoleScopeSignal.aborted) return;
    const drawer = drawerRef.current;
    queryClient.setQueryData<VersionSnapshot>(['versions-return', entry], {
      query, platform, version, updateFilter, filtersOpen,
      selection: requested.map(deviceKey),
      drawerTop: drawer?.querySelector('.side-drawer-body')?.scrollTop ?? 0,
      returnLink: drawer?.querySelector('a:focus')?.getAttribute('href') ?? null,
    });
  });
  useLayoutEffect(() => () => saveView(), [entry]);

  useLayoutEffect(() => {
    if (!inventory || !listRef.current) return;
    if (detail) {
      fromRow.current = detail;
    } else if (fromRow.current) {
      const row = listRef.current.querySelector<HTMLElement>(`[data-device-key="${CSS.escape(fromRow.current)}"] .device-identity-button`);
      row?.focus({ preventScroll: true });
      fromRow.current = null;
    }
  }, [detail, inventory]);

  useEffect(() => {
    if (detailExpired) closeDetail();
  }, [closeDetail, detailExpired]);

  useEffect(() => {
    if (!inventory && !denied) return;
    if (dialogExpired) closeDialog();
    if (denied) queryClient.removeQueries({ queryKey: ['versions-return', entry] });
    if (saved) setSaved(undefined);
    // A replacement device must never inherit a selection or an open review.
    if (requested.length !== selection.length) setSelection(requested.map(deviceKey));
  }, [closeDialog, denied, dialogExpired, entry, inventory, queryClient, requested, saved, selection.length]);

  const { isPending: saving, mutateAsync: saveTargets } = useMutation({
    mutationFn: ({ devices, release }: { devices: Device[]; release: VersionSummary | null }) =>
      apiPut('/api/updates/targets', {
        deviceIds: devices.map(device => device.id),
        generations: Object.fromEntries(devices.map(device => [device.id, device.generation])),
        version: release ? release.version : null,
        selectionId: release?.selectionId,
      }),
    onSuccess: (result, { release }) => {
      if (!mounted.current) return;
      notify({ tone: 'success', text: translateNotice(result.noticeCode) ?? t(release ? 'notice.agent_targets_saved' : 'notice.agent_targets_cleared') });
    },
    onSettled: () => { void queryClient.invalidateQueries({ queryKey: queryKeys.devices }); },
  });

  const selectDevice = useCallback((key: string, checked: boolean) => {
    setSelection(current => checked ? [...current, key] : current.filter(selected => selected !== key));
  }, []);

  function toggleVisibleAll(checked: boolean) {
    const visibleKeys = new Set(visibleEligible.map(deviceKey));
    setSelection(current => checked
      ? [...new Set([...current, ...visibleKeys])]
      : current.filter(key => !visibleKeys.has(key)));
  }

  function clearFilters() {
    setQuery('');
    setPlatform('');
    setVersion('');
    setUpdateFilter('');
  }

  const filterCount = [platform, version, updateFilter].filter(Boolean).length;
  const selectAllLabel = t('versions.selectAll', { count: visibleEligible.length });
  const toolbar = inventory && (hasDevices || query !== '' || filterCount > 0) && (
    <div className="page-toolbar version-toolbar">
      <SearchInput
        value={query}
        onChange={setQuery}
        label={t('versions.searchLabel')}
        placeholder={t('versions.searchLabel')}
        clearLabel={t('devices.clearSearch')}
        controlsId="version-device-list"
      />
      <Button className="filter-toggle version-filter-toggle" aria-expanded={filtersOpen}
        aria-controls="version-filters" data-active={filterCount > 0 || undefined} onClick={() => setFiltersOpen(!filtersOpen)}>
        <SlidersHorizontal className="icon" aria-hidden="true" />
        {t('common.filters')}{filterCount > 0 && <strong>{filterCount}</strong>}
      </Button>
      <div className="version-filters" id="version-filters" data-open={filtersOpen || undefined}>
        <select aria-label={t('versions.platform')} value={platform} onChange={event => setPlatform(event.currentTarget.value)}>
          <option value="">{t('versions.allPlatforms')}</option>
          {platforms.map(os => <option key={os} value={os}>{os}</option>)}
        </select>
        <select aria-label={t('devices.agentVersion')} value={version} onChange={event => setVersion(event.currentTarget.value)}>
          <option value="">{t('devices.agentVersion')}</option>
          {versions.map(item => <option key={item} value={item}>{item}</option>)}
        </select>
        <select aria-label={t('versions.updateStatus')} value={updateFilter}
          onChange={event => setUpdateFilter(updateFilters[event.currentTarget.selectedIndex])}>
          <option value="">{t('versions.updateStatus')}</option>
          <option value="pending">{t('versions.filterPending')}</option>
          <option value="switching">{t('versions.filterSwitching')}</option>
          <option value="aborted">{t('versions.filterAborted')}</option>
        </select>
      </div>
      <div className="version-batch-bar" aria-live="polite">
        {batch ? (
          <>
            <Button className="version-selection" aria-haspopup="dialog" onClick={() => openDialog({ kind: 'selection' })}>
              <span className="sr-only">{t('versions.showSelection')} </span>
              <span>
                {t('versions.selectedCount', { count: requested.length })}
                {outside.size > 0 && <span className="version-outside"> {t('versions.hiddenSelectedCount', { count: outside.size })}</span>}
              </span>
              <ChevronDown className="icon" aria-hidden="true" />
            </Button>
            <Button variant="ghost" className="version-clear" title={t('deviceScope.clearSelection')}
              aria-label={t('deviceScope.clearSelection')} onClick={() => setSelection([])}>
              <X className="icon" aria-hidden="true" /><span>{t('deviceScope.clearSelection')}</span>
            </Button>
            <Button variant="primary" aria-haspopup="dialog" onClick={() => openDialog({ kind: 'batch' })}>
              {t('versions.chooseTarget')}
            </Button>
          </>
        ) : (
          <span className="hint">{t(filterCount || query.trim() ? 'versions.matches' : 'versions.summary', {
            eligible: visibleEligible.length, total: filteredDevices.length,
          })}</span>
        )}
      </div>
    </div>
  );

  return (
    <>
      <PageFrame
        layout="list"
        className="versions-page"
        busy={isFetching}
        heading={(
          <PageHeader
            title={t('nav.versions')}
            help={t('versions.help')}
            lead={hasDevices && !loadError && !configured ? t('error.agent_updates_unconfigured') : undefined}
            actions={<RefreshButton loading={isFetching} label={t('common.refresh')} onClick={() => {
              void refetch().then(result => { if (result.isSuccess) setVerifiedEntry(sourceKey); });
            }} />}
          />
        )}
        filters={loading ? <ToolbarPlaceholder /> : toolbar}
      >
        {loadError != null && (
          <Notice error>
            {translateError(loadError, 'devices.loadFailed')}
            {hasDevices && <LastRead at={dataUpdatedAt} />}
          </Notice>
        )}
        {loading && <LoadingState label={t('devices.loading')} />}
        {inventory && (
          <div id="version-device-list" ref={listRef} className="stack version-form">
            {!loadError && !hasDevices && <EmptyState kind="versions" title={t('devices.emptyTitle')} />}
            {!loadError && hasDevices && filteredDevices.length === 0 && (
              <EmptyState kind="search" title={t('devices.noMatches')}>
                {filterCount > 0 && <Button onClick={clearFilters}>{t('common.clearFilters')}</Button>}
              </EmptyState>
            )}
            {filteredDevices.length > 0 && (
              <div className="table-surface">
                <table className="data-table version-device-table">
                  <caption className="sr-only">{t('versions.deviceVersions')}</caption>
                  <colgroup>
                    {configured && <col className="version-check-col" />}
                    <col className="version-name-col" />
                    <col className="version-platform-col" />
                    <col />
                    <col className="version-status-col" />
                    <col className="version-action-col" />
                  </colgroup>
                  <thead className={configured ? 'selection-header' : undefined}>
                    <tr>
                      {configured && (
                        <th scope="col" className="version-select-cell">
                          <label title={selectAllLabel}>
                            <input
                              type="checkbox"
                              ref={input => { if (input) input.indeterminate = indeterminate; }}
                              aria-label={selectAllLabel}
                              checked={allSelected}
                              disabled={visibleEligible.length === 0}
                              onChange={event => toggleVisibleAll(event.currentTarget.checked)}
                            />
                            <span>{selectAllLabel}</span>
                          </label>
                        </th>
                      )}
                      <th scope="col">{t('devices.table.device')}</th>
                      <th scope="col">{t('versions.platform')}</th>
                      <th scope="col">{t('devices.table.version')}</th>
                      <th scope="col">{t('versions.status')}</th>
                      <th scope="col" className="actions-heading">{t('common.actions')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredDevices.map(device => (
                      <VersionDeviceRow
                        key={deviceKey(device)}
                        device={device}
                        selected={selectedSet.has(deviceKey(device))}
                        batch={batch}
                        configured={configured}
                        onSelect={selectDevice}
                        onOpenDetail={openDetail}
                        onUpdate={openUpdate}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </PageFrame>
      {detail && activeDevice && (
        <div ref={drawerRef} className="version-drawer">
          <DeviceDetailDrawer key={detail} device={activeDevice} onClose={closeDetail}
            returnLink={saved?.returnLink} returnScrollTop={saved?.drawerTop} />
        </div>
      )}
      {!detail && dialog?.kind === 'selection' && batch && (
        <ModalDialog open ariaLabelledBy="version-selected"
          header={<h2 id="version-selected">{t('versions.showSelection')} · {requested.length}</h2>}
          footer={<Button onClick={closeDialog}>{t('versions.back')}</Button>}
          onClose={closeDialog}
        >
          {requested.map(device => (
            <div className="version-selection-row" key={deviceKey(device)}>
              <code>{device.id}</code>
              {outside.has(device.id) && <span className="badge">{t('versions.outside')}</span>}
              <Button variant="ghost" aria-label={t('versions.remove', { id: device.id })}
                onClick={() => selectDevice(deviceKey(device), false)}>
                {t('versions.removeLabel')}
              </Button>
            </div>
          ))}
        </ModalDialog>
      )}
      {!detail && inventory && review && (
        <UpdateDeviceVersion
          scope={review}
          releaseSourceUrl={inventory.releaseSourceUrl}
          disabled={saving}
          checking={checkingTargets}
          onTarget={async release => {
            const devices = review.kind === 'single' ? [review.device] : review.devices;
            const attempt = ++targetAttempt.current;
            setCheckingTargets(true);
            const fresh = await refetch({ throwOnError: true }).finally(() => {
              if (targetAttempt.current === attempt) setCheckingTargets(false);
            });
            if (!mounted.current || targetAttempt.current !== attempt || window.history.state?.key !== location.key || !fresh.isSuccess) return false;
            const reviewed = new Set(devices.map(deviceKey));
            const latest = fresh.data.devices.filter(device => reviewed.has(deviceKey(device)) && canUpdate(device));
            if (!fresh.data.updatesConfigured ||
                versionReviewScope(fresh.data.releaseSourceUrl, latest) !== versionReviewScope(inventory.releaseSourceUrl, devices)) {
              notify({ tone: 'warning', text: t('versions.stale') });
              return false;
            }
            await saveTargets({ devices: release ? devices : devices.filter(device => device.targetVersion), release });
            return true;
          }}
          onClose={saved => {
            closeDialog();
            if (saved && review.kind === 'batch') setSelection([]);
          }}
        />
      )}
    </>
  );
}
