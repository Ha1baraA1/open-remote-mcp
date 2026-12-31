import { useQueryClient } from '@tanstack/react-query';
import { ChevronRight } from 'lucide-react';
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';

import { HelpTip } from '@/components/overlays/help-tip';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { EmptyState } from '@/components/page/state';
import { SearchInput } from '@/components/ui/search-input';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { hasListEntry } from '@/lib/return-navigation';
import { DashboardPagination, overviewLimit, pageSize } from './pagination';
import type { DashboardDevice, DashboardOwners, DashboardRankedDevice } from './types';

const orders = [
  ['callsDesc', 'calls', 'dashboard.callsDesc'],
  ['callsAsc', 'calls', 'dashboard.callsAsc'],
  ['failedDesc', 'failedJobs', 'dashboardDevices.failedDesc'],
  ['failedAsc', 'failedJobs', 'dashboardDevices.failedAsc'],
  ['exceptionsDesc', 'exceptionCalls', 'dashboard.exceptionsDesc'],
  ['exceptionsAsc', 'exceptionCalls', 'dashboard.exceptionsAsc'],
  ['nonzeroDesc', 'nonzeroExit', 'dashboardDevices.nonzeroDesc'],
  ['nonzeroAsc', 'nonzeroExit', 'dashboardDevices.nonzeroAsc'],
  ['p95Desc', 'p95Ms', 'dashboard.p95Desc'],
  ['p95Asc', 'p95Ms', 'dashboard.p95Asc'],
] as const;
type Metric = (typeof orders)[number][1];
type RankOrigin = { query: string; page: number; key: string; top: number };

function rankKey({ deviceId, ownerUserId, generation }: DashboardDevice) {
  return JSON.stringify([deviceId, ownerUserId, generation]);
}

export function DashboardDevices({
  devices, owners, mode, range, unattributedCalls, hubCalls, retentionDays, onSelect, heading, failure, directoryNotice,
}: {
  devices: DashboardRankedDevice[];
  owners: DashboardOwners;
  mode: 'all' | 'sync' | 'async';
  range: '24h' | '7d';
  unattributedCalls: number;
  hubCalls: number;
  retentionDays: number;
  onSelect: (device: DashboardDevice) => void;
  heading: ReactNode;
  failure: ReactNode;
  directoryNotice: ReactNode;
}) {
  const { t, locale } = useI18n();
  const numbers = new Intl.NumberFormat(locale);
  const client = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();
  const [params, setParams] = useSearchParams();
  const originKey = [...queryKeys.adminDashboard, 'device-rank', location.key];
  const [origin] = useState(() => client.getQueryData<RankOrigin>(originKey));
  const [query, setQuery] = useState(origin ? origin.query : '');
  const dialog = useRef<HTMLDialogElement>(null);
  const launcher = useRef<HTMLAnchorElement>(null);
  const source = useRef<HTMLButtonElement>(null);
  const open = params.get('devices') === 'all';
  const detail = useRef<{ source: string | undefined; sort: string } | null>(null);
  const asyncMode = mode === 'async';
  const choices = orders.filter(([, key]) => asyncMode || key !== 'failedJobs');
  const [sort, metric] = choices.find(([id]) => id === params.get('deviceSort')) ?? (asyncMode ? orders[2] : orders[0]);
  const ascending = sort.endsWith('Asc');
  const ranked = useMemo(() => devices.slice().sort((a, b) => {
    const left = a.metrics[metric];
    const right = b.metrics[metric];
    if (left === right) return a.deviceId.localeCompare(b.deviceId) || a.ownerUserId.localeCompare(b.ownerUserId);
    if (left === undefined) return 1;
    if (right === undefined) return -1;
    return ascending ? left - right : right - left;
  }), [ascending, devices, metric]);
  const needle = query.trim().toLowerCase();
  const matching = needle ? ranked.filter(device =>
    device.deviceId.includes(needle) || owners.get(device.ownerUserId)!.search.includes(needle),
  ) : ranked;
  const unresolved = needle !== '' && !matching.length && directoryNotice;
  const showCount = matching.length > 0 || (!failure && !unresolved);
  const [page, setPage] = useState(() => {
    if (!origin || !open) return 1;
    const index = matching.findIndex(device => rankKey(device) === origin.key);
    return index < 0 ? origin.page : Math.floor(index / pageSize) + 1;
  });
  const pages = Math.max(1, Math.ceil(matching.length / pageSize));
  const current = Math.min(page, pages);
  const all = new URLSearchParams(params);
  all.set('devices', 'all');
  const columns: Metric[] = asyncMode
    ? ['calls', 'failedJobs', 'exceptionCalls', 'nonzeroExit', 'p95Ms']
    : ['calls', 'exceptionCalls', 'nonzeroExit', 'p95Ms'];
  const overviewColumns = metric === 'p95Ms' ? columns : columns.filter(key => key !== 'p95Ms');
  const compact: Metric[] = asyncMode
    ? ['calls', 'failedJobs', metric === 'p95Ms' || metric === 'nonzeroExit' ? metric : 'exceptionCalls']
    : ['calls', 'exceptionCalls', metric === 'p95Ms' ? metric : 'nonzeroExit'];
  const labels = {
    calls: t('dashboard.calls'), failedJobs: t('dashboardDevices.failed'), exceptionCalls: t('dashboard.exceptionsShort'),
    nonzeroExit: t('dashboard.nonzeroExit'), p95Ms: t('dashboard.p95Short'),
  };
  const shortLabels = { ...labels, failedJobs: t('dashboardDevices.failedShort'), nonzeroExit: t('dashboardDevices.nonzeroShort'), p95Ms: 'P95 ms' };
  const maxima = useMemo(() => {
    const max = { calls: 0, failedJobs: 0, exceptionCalls: 0 };
    for (const { metrics } of devices) {
      max.calls = Math.max(max.calls, metrics.calls);
      max.failedJobs = Math.max(max.failedJobs, metrics.failedJobs);
      max.exceptionCalls = Math.max(max.exceptionCalls, metrics.exceptionCalls);
    }
    return max;
  }, [devices]);

  useLayoutEffect(() => {
    if (dialog.current) dialog.current.querySelector<HTMLElement>('.dashboard-detail-body')!.scrollTop = 0;
  }, [current, open, query, sort]);

  useLayoutEffect(() => {
    if (open) {
      detail.current = { source: location.state?.listEntryKey, sort };
      return;
    }
    const previous = detail.current;
    if (!previous) return;
    detail.current = null;
    launcher.current?.focus({ preventScroll: true });
    // Back restores the overview URL from before the user changed the ordering in the dialog.
    if (previous.sort !== sort && previous.source &&
      (previous.source === location.key || previous.source === location.state?.listSourceKey)) {
      const next = new URLSearchParams(params);
      next.set('deviceSort', previous.sort);
      setParams(next, { replace: true, state: { ...location.state, listSourceKey: previous.source } });
    }
  }, [open, location, params, setParams, sort]);

  // A login search may only match after the user directory arrives.
  const restoring = useRef(origin);
  useEffect(() => {
    if (!restoring.current || !source.current) return;
    if (dialog.current) dialog.current.querySelector<HTMLElement>('.dashboard-detail-body')!.scrollTop = restoring.current.top;
    source.current.focus({ preventScroll: true });
    restoring.current = undefined;
  }, [owners]);

  function select(device: DashboardRankedDevice) {
    client.setQueryData<RankOrigin>(originKey, {
      query: open ? query : '', page: open ? current : 1, key: rankKey(device),
      top: dialog.current ? dialog.current.querySelector<HTMLElement>('.dashboard-detail-body')!.scrollTop : 0,
    });
    onSelect(device);
  }

  function close() {
    if (hasListEntry(location)) {
      void navigate(-1);
      return;
    }
    const next = new URLSearchParams(params);
    next.delete('devices');
    setParams(next, { replace: true, state: location.state });
  }

  const sorting = (
    <select className="dashboard-device-sort" aria-label={t('dashboardDevices.sort')} value={sort}
      disabled={devices.length === 0} onChange={event => {
        const next = new URLSearchParams(params);
        next.set('deviceSort', event.currentTarget.value);
        setPage(1);
        setParams(next, { replace: true, state: location.state });
      }}>
      {choices.map(([id, key, label]) => (
        <option key={id} value={id} aria-label={t(label)}>{shortLabels[key]} {id.endsWith('Asc') ? '↑' : '↓'}</option>
      ))}
    </select>
  );
  const table = (rows: DashboardRankedDevice[], full: boolean) => (
    <div className="dashboard-table-scroll">
      <table className="dashboard-table dashboard-device-table" data-complete={full || devices.length <= overviewLimit || undefined}
        aria-label={t(full ? 'dashboardDevices.all' : 'dashboardDevices.title')}>
        <thead><tr>
          <th scope="col">{t('dashboardDevices.device')}</th>
          {(full ? columns : overviewColumns).map(key => (
            <th key={key} scope="col" data-metric={key} data-compact={compact.includes(key) || undefined}
              aria-sort={key === metric ? ascending ? 'ascending' : 'descending' : undefined}>
              <span>{labels[key]}</span><span>{shortLabels[key]}</span>
            </th>
          ))}
        </tr></thead>
        <tbody>
          {rows.map(device => {
            const key = rankKey(device);
            const owner = owners.get(device.ownerUserId)!.label;
            return (
              <tr key={key} data-device-id={device.deviceId}>
                <th scope="row">
                  <div className="dashboard-ranked-device">
                    <button type="button" className="dashboard-device-select" onClick={() => select(device)}
                      ref={full === open && key === origin?.key ? source : null}
                      aria-label={t('dashboardDevices.select', { device: device.deviceId, owner })}
                      title={t('dashboardFleet.inspect', { device: device.deviceId })}>
                      <code>{device.deviceId}</code>
                    </button>
                    <span key={owner} title={owner}>{owner}</span>
                  </div>
                </th>
                {(full ? columns : overviewColumns).map(column => {
                  const value = device.metrics[column];
                  const max = column === 'p95Ms' || column === 'nonzeroExit' ? 0 : maxima[column];
                  return (
                    <td key={column} data-metric={column} data-compact={compact.includes(column) || undefined}>
                      {max > 0 && value !== undefined && value > 0 && (
                        <span className="dashboard-cell" aria-hidden="true" style={{ transform: `scaleX(${value / max})` }} />
                      )}
                      {value === undefined ? <span aria-label={t('dashboard.noSample')}>—</span> : numbers.format(value)}
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
      {!rows.length && !failure && full === open && (unresolved ||
        <EmptyState kind={devices.length ? 'search' : 'devices'} compact className="dashboard-empty"
          title={t(devices.length ? 'dashboardDevices.noMatches' : 'dashboardDevices.empty')} />)}
    </div>
  );

  return (
    <>
      <div className="dashboard-row dashboard-tools-heading dashboard-devices-heading">
        <div className="dashboard-heading">
          {heading}
          <HelpTip label={t('common.helpFor', { title: t('dashboardDevices.title') })}
            content={`${t('dashboardDevices.hint')} ${t('dashboardDevices.retention', { days: retentionDays })}`} />
          {(devices.length > 0 || !failure) && (
            <span className="hint">{t('dashboardDevices.count', { count: numbers.format(devices.length) })}</span>
          )}
          {devices.length > overviewLimit && <span className="hint dashboard-top-tools">· {t('dashboardDevices.top', { count: overviewLimit })}</span>}
        </div>
        <div className="dashboard-tool-actions">
          {devices.length > overviewLimit && (
            <Link ref={launcher} className="dashboard-view-all" to={{ search: all.toString() }} aria-haspopup="dialog"
              state={{ ...location.state, listEntryKey: location.key }} onClick={() => { setPage(1); setQuery(''); }}>
              {t('dashboard.viewAll')} <ChevronRight className="icon" aria-hidden="true" />
            </Link>
          )}
          {sorting}
        </div>
      </div>
      {table(ranked.slice(0, overviewLimit), false)}
      {(asyncMode || unattributedCalls > 0 || hubCalls > 0) && <div className="dashboard-row hint dashboard-device-note">
        {asyncMode && <span>{t('dashboardDevices.distinction')}</span>}
        {(unattributedCalls > 0 || hubCalls > 0) && <span>
          {t('dashboardDevices.excluded', { unattributed: numbers.format(unattributedCalls), hub: numbers.format(hubCalls) })}
        </span>}
      </div>}
      {open && (
        <ModalDialog open wide dialogRef={dialog} ariaLabelledBy="dashboard-device-title" bodyClassName="dashboard-detail-body"
          onClose={close}
          header={<>
            <h2 id="dashboard-device-title">{t('dashboardDevices.all')}
              {showCount && <> · {numbers.format(matching.length)} / {numbers.format(devices.length)}</>}
            </h2>
            <span className="hint">{t(`dashboard.${range}`)} · {t(mode === 'all' ? 'common.all' : `dashboard.${mode}`)} · {t('dashboard.excludingHub')}</span>
            <div className="dashboard-device-filters">
              <SearchInput value={query} onChange={value => { setQuery(value); setPage(1); }}
                label={t('dashboardDevices.search')} placeholder={t('dashboardDevices.device')} clearLabel={t('devices.clearSearch')} />
              {sorting}
            </div>
          </>}
          footer={pages > 1 ? <DashboardPagination current={current} pages={pages} onChange={setPage} /> : undefined}
        >
          {failure}
          {table(matching.slice((current - 1) * pageSize, current * pageSize), true)}
        </ModalDialog>
      )}
    </>
  );
}
