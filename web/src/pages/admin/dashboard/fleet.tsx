import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { useLocation } from 'react-router';

import { ModalDialog } from '@/components/overlays/modal-dialog';
import { EmptyState } from '@/components/page/state';
import { SearchInput } from '@/components/ui/search-input';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { DashboardPagination, pageSize } from './pagination';
import type { DashboardDevice, DashboardDeviceKey, DashboardFleetFilter, DashboardOwners } from './types';

const statusTones = { online: 'success', offline: '', disabled: 'warning' };
type FleetOrigin = DashboardDeviceKey & {
  search: string;
  status: DashboardFleetFilter;
  page: number;
  scrollTop: number;
};

export function DashboardFleet({ filter, devices, owners, startup, failure, directoryNotice, onClose, onSelect }: {
  filter: DashboardFleetFilter;
  devices: DashboardDevice[];
  owners: DashboardOwners;
  startup: boolean;
  failure: ReactNode;
  directoryNotice: ReactNode;
  onClose: () => void;
  onSelect: (device: DashboardDevice, status: DashboardFleetFilter) => void;
}) {
  const { t, locale } = useI18n();
  const client = useQueryClient();
  const location = useLocation();
  const originKey = [...queryKeys.adminDashboard, 'fleet-origin', location.key];
  const [origin] = useState(() => client.getQueryData<FleetOrigin>(originKey));
  const [search, setSearch] = useState(origin?.search ?? '');
  const [status, setStatus] = useState(origin?.status ?? filter);
  const [page, setPage] = useState(origin?.page ?? 1);
  const list = useRef<HTMLUListElement>(null);
  const selected = useRef<HTMLButtonElement>(null);
  const term = search.trim().toLowerCase();
  const matches = devices.filter(device =>
    (status === 'all' || device.status === status) &&
    (!term || device.deviceId.includes(term) || owners.get(device.ownerUserId)!.search.includes(term)));
  const unresolved = term !== '' && !matches.length && directoryNotice;
  const showCount = matches.length > 0 || (!failure && !unresolved);
  const filtered = term !== '' || status !== 'all';
  const pages = Math.ceil(matches.length / pageSize);
  const current = Math.min(page, Math.max(1, pages));
  const rows = matches.slice((current - 1) * pageSize, current * pageSize);

  useLayoutEffect(() => {
    list.current!.parentElement!.scrollTop = 0;
  }, [current, status, term]);
  const restoring = useRef(origin);
  useEffect(() => {
    if (restoring.current && selected.current) {
      list.current!.parentElement!.scrollTop = restoring.current.scrollTop;
      selected.current.focus({ preventScroll: true });
      selected.current.scrollIntoView({ block: 'nearest' });
      restoring.current = undefined;
    }
  }, [owners]);

  function inspect(device: DashboardDevice) {
    // Keep searches in the session cache only. Match the registration again when returning.
    client.setQueryData<FleetOrigin>(originKey, {
      deviceId: device.deviceId, ownerUserId: device.ownerUserId, generation: device.generation,
      search, status, page: current, scrollTop: list.current!.parentElement!.scrollTop,
    });
    onSelect(device, status);
  }

  return (
    <ModalDialog open wide onClose={onClose} bodyClassName="dashboard-detail-body dashboard-fleet"
      ariaLabelledBy="dashboard-fleet-title" ariaDescribedBy="dashboard-fleet-hint"
      header={<>
        <h2 id="dashboard-fleet-title">
          {t('dashboardFleet.title')}
          {showCount && <> · <span role="status">{t('dashboardFleet.summary', { count: new Intl.NumberFormat(locale).format(matches.length) })}</span></>}
        </h2>
        <span id="dashboard-fleet-hint" className="hint">{t(startup ? 'dashboardFleet.startup' : 'dashboardFleet.hint')}</span>
        <div className="dashboard-fleet-filters">
          <SearchInput value={search} onChange={value => { setSearch(value); setPage(1); }}
            placeholder={t('dashboardFleet.search')} label={t('dashboardFleet.search')} clearLabel={t('devices.clearSearch')}
            controlsId="dashboard-fleet-list" />
          <select aria-label={t('devices.filterAria')} value={status}
            onChange={event => { setStatus(event.currentTarget.value as DashboardFleetFilter); setPage(1); }}>
            <option value="all">{t('common.all')}</option>
            <option value="online">{t('devices.status.online')}</option>
            <option value="offline">{t('devices.status.offline')}</option>
            <option value="disabled">{t('devices.status.disabled')}</option>
          </select>
        </div>
      </>}
      footer={pages > 1 ? <DashboardPagination current={current} pages={pages} onChange={setPage} /> : undefined}
    >
      {failure}
      <ul ref={list} id="dashboard-fleet-list">
        {rows.map(device => (
          <li key={device.generation} className="dashboard-fleet-row">
            <button type="button" className="dashboard-device-select" onClick={() => inspect(device)}
              aria-label={t('dashboardDevices.select', { device: device.deviceId, owner: owners.get(device.ownerUserId)!.label })}
              title={t('dashboardFleet.inspect', { device: device.deviceId })}
              ref={origin?.deviceId === device.deviceId && origin.ownerUserId === device.ownerUserId &&
                origin.generation === device.generation ? selected : null}>
              <code><bdi>{device.deviceId}</bdi></code>
            </button>
            <span className="hint"><span className="sr-only">{t('adminAudit.ownerDisplayName')} </span><bdi>{owners.get(device.ownerUserId)!.label}</bdi></span>
            <span className={`badge ${statusTones[device.status]}`}>{t(`devices.status.${device.status}`)}</span>
          </li>
        ))}
      </ul>
      {!matches.length && !failure && (unresolved ||
        <EmptyState kind={filtered ? 'search' : 'devices'} compact className="dashboard-empty"
          title={t(filtered ? 'devices.noMatches' : 'devices.emptyTitle')} />)}
    </ModalDialog>
  );
}
