import * as Popover from '@radix-ui/react-popover';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, ArrowUpRight, ChevronDown, ClipboardCheck, MemoryStick, Monitor, TriangleAlert } from 'lucide-react';
import { useContext, useLayoutEffect, useMemo, useRef, useState, type Ref } from 'react';
import { Link, useLocation, useNavigate, useNavigationType, useSearchParams } from 'react-router';

import { Timestamp, useSecondsClock } from '@/components/indicators/timestamp';
import { HelpTip } from '@/components/overlays/help-tip';
import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { EmptyState } from '@/components/page/state';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import { usePollingQuery } from '@/hooks/use-polling-query';
import { ApiProblemError, isAccessDenied } from '@/lib/api';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { hasListEntry } from '@/lib/return-navigation';
import { accountLogin, distinguishAccounts, SessionContext } from '@/lib/session-account';
import { formatTime } from '@/lib/time';
import { adminUsersQuery } from '@/pages/admin/user-directory';
import { DashboardDevices } from './devices';
import { DashboardFleet } from './fleet';
import { HistoryChart, type ChartSelection, type DashboardHistory } from './history';
import { DashboardRanking, exceptions, type Duration, type ResultMetrics } from './ranking';
import {
  fleetFilters, type DashboardDevice, type DashboardDeviceKey, type DashboardFleetFilter, type DashboardOwners,
  type DashboardRankedDevice, type DeviceMetrics,
} from './types';

const windows = ['startup', '24h', '7d'] as const;
const modes = ['all', 'sync', 'async'] as const;
const deviceSources = [...fleetFilters, 'ranking'] as const;

type DeviceStats = {
  devices: (DashboardDevice & { metrics?: DeviceMetrics })[];
  selected?: DashboardDeviceKey;
  unattributedCalls: number;
  hubCalls: number;
};
const sorts = ['callsDesc', 'callsAsc', 'exceptionsDesc', 'exceptionsAsc', 'p95Desc', 'p95Asc'] as const;
const authLabels = { oauth: 'OAuth', pat: 'PAT' };

type JobMetrics = Duration & {
  status: 'succeeded' | 'failed' | 'cancelled' | 'denied' | 'approval_timeout';
  completions: number;
};
type RuntimeTarget = 'offline' | 'pending' | 'orphaned' | 'results';
type DashboardOrigin = {
  selection: ChartSelection | undefined;
  status?: JobMetrics['status'];
  maintenance?: boolean;
  runtime?: RuntimeTarget;
};
type Totals = Duration & {
  calls: number;
  ok: number;
  nonzeroExit: number;
  exceptionCalls: number;
  truncated: number;
};
type DashboardSnapshot = {
  sampledAt: string;
  processStartedAt: string;
  version: string;
  paused: boolean;
  maxMemoryRatio: number;
  onlineDevices: number;
  pendingSync: number;
  pendingAsync: number;
  activeCalls: number;
  activeJobs: number;
  orphanedJobs: number;
  exceptionCalls: number;
  pendingResults: number;
  tools: (ResultMetrics & { name: string; hub: boolean })[];
  authStats?: (ResultMetrics & { authType: keyof typeof authLabels })[];
  jobs: JobMetrics[];
  history?: DashboardHistory;
  totals?: Totals;
  deviceStatsAvailable?: boolean;
  retentionDays?: number;
  deviceStats?: DeviceStats;
} & (
  | { totalDevices: number; offlineDevices: number; disabledDevices: number }
  | { totalDevices?: never }
);

function statusAudit(status: JobMetrics['status'], history: DashboardHistory | undefined, device: DashboardDeviceKey | undefined) {
  const params = new URLSearchParams({ kind: 'jobs', mode: 'async', status });
  if (history) {
    // Filter by the server's exact completion window, including sub-millisecond precision.
    params.set('finishedFrom', history.finishedFrom);
    params.set('finishedTo', history.finishedTo);
    if (device) {
      params.set('userId', device.ownerUserId);
      params.set('device', device.deviceId);
      params.set('generation', device.generation);
    }
  }
  return `/admin/audit?${params}`;
}

function dashboardQuery(range: (typeof windows)[number], mode: (typeof modes)[number], includeHub: boolean,
  devices: boolean, device: DashboardDeviceKey | undefined) {
  const params = new URLSearchParams({ window: range, mode });
  if (mode !== 'async' && includeHub && !device) params.set('includeHub', 'true');
  if (devices) params.set('devices', 'true');
  if (device) {
    params.set('device', device.deviceId);
    params.set('userId', device.ownerUserId);
    params.set('generation', device.generation);
  }
  return params;
}

function sameDevice(device: DashboardDeviceKey, requested: DashboardDeviceKey) {
  return device.deviceId === requested.deviceId && device.ownerUserId === requested.ownerUserId &&
    device.generation === requested.generation;
}

function deviceRoute(params: URLSearchParams): DashboardDeviceKey | 'invalid' | undefined {
  const fields = ['device', 'userId', 'generation'];
  if (!fields.some(key => params.has(key))) return;
  const scopeID = /^[A-Za-z0-9_-]{1,128}$/;
  if (fields.some(key => params.getAll(key).length !== 1) ||
      !/^[a-z][a-z0-9-]{0,31}$/.test(params.get('device')!) ||
      !scopeID.test(params.get('generation')!) || !scopeID.test(params.get('userId')!) ||
      params.getAll('window').length !== 1 || !['24h', '7d'].includes(params.get('window')!) ||
      params.getAll('mode').length > 1 || params.has('mode') && !modes.some(mode => mode === params.get('mode')) ||
      params.has('includeHub') && (params.getAll('includeHub').length > 1 || params.get('includeHub') !== 'false')) return 'invalid';
  return { deviceId: params.get('device')!, ownerUserId: params.get('userId')!, generation: params.get('generation')! };
}

function resultTotals(snapshot: DashboardSnapshot): Totals {
  if (snapshot.totals) return snapshot.totals;
  // Older Hubs expose mutually exclusive outcomes per tool and no overall latency sample.
  return snapshot.tools.reduce((sum, tool) => ({
    calls: sum.calls + tool.calls,
    ok: sum.ok + tool.ok,
    nonzeroExit: sum.nonzeroExit + tool.nonzeroExit,
    exceptionCalls: snapshot.exceptionCalls,
    truncated: sum.truncated + tool.truncated,
  }), { calls: 0, ok: 0, nonzeroExit: 0, exceptionCalls: 0, truncated: 0 });
}

const placeholder = <span className="dashboard-placeholder loading-delay" aria-hidden="true" />;
const pollInterval = 30_000;

function SampleTime({ value }: { value: string }) {
  const { t } = useI18n();
  const stale = useSecondsClock() - Date.parse(value) >= 2 * pollInterval;
  return (
    <span className={stale ? 'badge warning' : undefined}>
      {t(stale ? 'dashboard.stale' : 'dashboard.sampledAt')} <Timestamp value={value} />
    </span>
  );
}

function RuntimeStats({ snapshot, returnTo, onOpen, region, onFollow }: {
  snapshot: DashboardSnapshot | undefined;
  returnTo: string;
  onOpen: (filter: DashboardFleetFilter) => void;
  region: Ref<HTMLElement>;
  onFollow: (target: RuntimeTarget) => void;
}) {
  const { locale, t } = useI18n();
  const { devices } = useContext(SessionContext)!;
  const offline = devices.filter(device => !device.online).length;
  const count = new Intl.NumberFormat(locale).format;
  const split = (sync: number, async: number) => t('dashboard.split', { sync: count(sync), async: count(async) });
  function link(target: RuntimeTarget) {
    return { state: { returnTo }, 'data-runtime': target, onClick: () => onFollow(target) };
  }

  function fleetCount(filter: DashboardFleetFilter, value: number) {
    const label = t(filter === 'all' ? 'dashboard.totalDevices' : `dashboard.${filter}`);
    const number = count(value);
    const target = t('dashboardFleet.open', { label, count: number });
    const counter = snapshot?.deviceStatsAvailable ? (
      <button type="button" className="dashboard-fleet-link" data-fleet={filter} aria-haspopup="dialog"
        onClick={() => onOpen(filter)} aria-label={target} title={target}>{number}</button>
    ) : filter === 'all' ? number : <b>{number}</b>;
    return filter === 'all' ? counter : <span>{label} {counter}</span>;
  }

  return (
    <section className="card dashboard-current" aria-labelledby="dashboard-current" aria-busy={!snapshot} ref={region} tabIndex={-1}>
      <div className="dashboard-row">
        <h2 id="dashboard-current">{t('dashboard.current')}</h2>
        {snapshot && offline > 0 && (
          <Link to="/devices?status=offline" {...link('offline')}>
            {t('dashboard.offlineDrilldown', { count: count(offline) })} <ArrowUpRight className="icon" aria-hidden="true" />
          </Link>
        )}
      </div>
      <dl className="dashboard-stats">
        <div className="dashboard-stat">
          <dt><Monitor className="icon" aria-hidden="true" />{t(snapshot && snapshot.totalDevices === undefined ? 'dashboard.onlineDevices' : 'dashboard.totalDevices')}</dt>
          <dd>{!snapshot ? placeholder : snapshot.totalDevices === undefined ? count(snapshot.onlineDevices) : fleetCount('all', snapshot.totalDevices)}</dd>
          {(!snapshot || snapshot.totalDevices !== undefined) && (
            <dd className="dashboard-stat-detail">
              {snapshot ? <>
                {fleetCount('online', snapshot.onlineDevices)}
                {fleetCount('offline', snapshot.offlineDevices)}
                {fleetCount('disabled', snapshot.disabledDevices)}
              </> : placeholder}
            </dd>
          )}
        </div>
        <div className="dashboard-stat">
          <dt><ClipboardCheck className="icon" aria-hidden="true" />{t('dashboard.pending')}</dt>
          <dd>{snapshot ? (
            <Link to="/admin/audit?kind=approvals" {...link('pending')}
              aria-label={t('dashboard.pendingAudit', { count: count(snapshot.pendingSync + snapshot.pendingAsync) })}>
              {count(snapshot.pendingSync + snapshot.pendingAsync)} <ArrowUpRight className="icon" aria-hidden="true" />
            </Link>
          ) : placeholder}</dd>
          {snapshot && snapshot.pendingSync + snapshot.pendingAsync > 0 && (
            <dd className="dashboard-stat-detail">{split(snapshot.pendingSync, snapshot.pendingAsync)}</dd>
          )}
        </div>
        <div className="dashboard-stat">
          <dt><Activity className="icon" aria-hidden="true" />{t('dashboard.active')}</dt>
          <dd>{snapshot ? count(snapshot.activeCalls + snapshot.activeJobs) : placeholder}</dd>
          {snapshot && (snapshot.activeCalls + snapshot.activeJobs > 0 || snapshot.orphanedJobs > 0) && (
            <dd className="dashboard-stat-detail">
              {snapshot.activeCalls + snapshot.activeJobs > 0 && split(snapshot.activeCalls, snapshot.activeJobs)}
              {snapshot.orphanedJobs > 0 && (
                <Link className="badge warning" to="/admin/audit?kind=jobs&mode=async&status=orphaned" {...link('orphaned')}>
                  {t('dashboard.orphaned', { count: count(snapshot.orphanedJobs) })}
                </Link>
              )}
            </dd>
          )}
        </div>
        <div className="dashboard-stat" data-alert={(snapshot && snapshot.pendingResults > 0) || undefined}>
          <dt><TriangleAlert className="icon" aria-hidden="true" />{t('dashboard.pendingResults')}</dt>
          <dd>{snapshot ? count(snapshot.pendingResults) : placeholder}</dd>
          {snapshot && snapshot.pendingResults > 0 && (
            <dd className="dashboard-stat-detail">
              <Link to="/devices" {...link('results')}>{t('dashboard.myDevices')}</Link>
            </dd>
          )}
        </div>
      </dl>
    </section>
  );
}

function Outcomes({ totals, overall, p95Label, hint, showP95 }: {
  totals: Totals | undefined;
  overall: string;
  p95Label: string;
  hint: string;
  showP95: boolean;
}) {
  const { locale, t } = useI18n();
  const count = new Intl.NumberFormat(locale).format;
  const percentage = new Intl.NumberFormat(locale, { style: 'percent', maximumFractionDigits: 2 }).format;
  const results = ['ok', 'nonzeroExit', 'exceptionCalls'] as const;

  return (
    <>
      <div className="dashboard-row">
        <div className="dashboard-heading">
          {t('dashboard.totalCalls')}
          <HelpTip label={t('common.helpFor', { title: t('dashboard.results') })}
            content={totals && !showP95 ? `${t('dashboard.resultsHint')}\n\n${p95Label} · ${overall}\n${hint}` : t('dashboard.resultsHint')} />
          <strong className="dashboard-total">{totals ? count(totals.calls) : placeholder}</strong>
        </div>
        {showP95 && <div className="dashboard-heading dashboard-overall">
          {p95Label}
          <HelpTip label={t('common.helpFor', { title: p95Label })} content={hint} />
          <strong>{totals ? overall : placeholder}</strong>
        </div>}
      </div>
      <div className={totals ? 'dashboard-stack' : 'dashboard-stack loading-delay'} aria-hidden="true">
        {totals && totals.calls > 0 && results.map(key => (
          <span key={key} data-outcome={key} style={{ width: `${totals[key] / totals.calls * 100}%` }} />
        ))}
      </div>
      <dl className="dashboard-legend">
        {results.map(key => (
          <div key={key} data-outcome={key}>
            <dt>{t(key === 'exceptionCalls' ? 'dashboard.exceptionsShort' : `dashboard.${key}Short`)}</dt>
            <dd>
              <strong>{totals ? count(totals[key]) : placeholder}</strong>
              {totals && totals.calls > 0 && <span>{percentage(totals[key] / totals.calls)}</span>}
            </dd>
          </div>
        ))}
      </dl>
    </>
  );
}

export function DashboardPage() {
  const [params] = useSearchParams();
  const { t } = useI18n();
  const device = deviceRoute(params);
  if (device === 'invalid') {
    return (
      <Notice error>
        {t('dashboard.deviceInvalid')} <Link to="/admin/dashboard?window=24h&rank=devices" state={{ focusDeviceRanking: true }}>
          {t('dashboard.openDeviceRanking')}
        </Link>
      </Notice>
    );
  }
  return <DashboardView key={device && JSON.stringify(device)} device={device} />;
}

function DashboardView({ device }: { device: DashboardDeviceKey | undefined }) {
  const { locale, t, translateError } = useI18n();
  const location = useLocation();
  const navigate = useNavigate();
  const navigationType = useNavigationType();
  const client = useQueryClient();
  const originKey = [...queryKeys.adminDashboard, 'origin', location.key];
  const [origin] = useState(() => client.getQueryData<DashboardOrigin>(originKey));
  const [selection, setSelection] = useState(origin?.selection);
  const source = useRef<HTMLAnchorElement>(null);
  const runtime = useRef<HTMLElement>(null);
  const restoring = useRef(Boolean(origin?.status || origin?.maintenance || origin?.runtime));
  const returnTo = location.pathname + location.search;
  const [params, setParams] = useSearchParams();
  const rank = params.get('rank') ?? '';
  const byDevice = !device && rank === 'devices';
  const byAuth = rank === 'auth';
  const requestedRange = windows.find(value => value === params.get('window')) ?? 'startup';
  const range = (byDevice || byAuth) && requestedRange === 'startup' ? '24h' : requestedRange;
  const mode = modes.find(value => value === params.get('mode')) ?? 'all';
  const includeHub = params.get('includeHub') === 'true';
  const fleet = fleetFilters.find(value => value === params.get('fleet'));
  const sort = sorts.find(value => value === params.get('sort')) ?? 'callsDesc';
  const deviceSort = params.get('deviceSort');
  const showP95 = byDevice ? deviceSort === 'p95Asc' || deviceSort === 'p95Desc' : sort.startsWith('p95');
  const base = dashboardQuery(range, mode, includeHub, false, undefined).toString();
  const known = client.getQueryData<DashboardSnapshot>([...queryKeys.adminDashboard, base]);
  const [legacy, setLegacy] = useState(false);
  const needsDevices = Boolean(device || !legacy && (fleet || byDevice) && (!known || known.deviceStatsAvailable));
  const query = needsDevices ? dashboardQuery(range, mode, includeHub, true, device).toString() : base;
  const request = usePollingQuery<DashboardSnapshot>(
    [...queryKeys.adminDashboard, query], `/api/admin/dashboard?${query}`, pollInterval,
  );
  const { error, isFetching, refresh } = request;
  // Only an instance view can omit the optional projection when an older Hub rejects it.
  if (!device && needsDevices && error instanceof ApiProblemError && error.status === 400) setLegacy(true);
  // Each newly opened registration or fleet needs a successful read before cached data can be shown.
  const [verified, setVerified] = useState<string>();
  const [rejectedAt, setRejectedAt] = useState<number>();
  const rejected = device && error instanceof ApiProblemError && error.status < 500;
  if (rejected && rejectedAt !== request.dataUpdatedAt) setRejectedAt(request.dataUpdatedAt);
  const verifying = typeof window !== 'undefined' && (!verified ||
    needsDevices && (verified !== query || !request.isFetchedAfterMount) ||
    device && rejectedAt === request.dataUpdatedAt);
  if (verified !== query && request.isFetchedAfterMount && request.isSuccess) setVerified(query);
  const response = verifying ? undefined : request.data;
  const stats = response?.deviceStatsAvailable && response.deviceStats && Array.isArray(response.deviceStats.devices)
    ? response.deviceStats : undefined;
  const selected = device && stats?.selected && sameDevice(stats.selected, device)
    ? stats.devices.find(row => sameDevice(row, device)) : undefined;
  // A legacy server may silently ignore a filter. Only accept a confirmed identity and completion window.
  const unconfirmed = device && response && (!stats || !selected || !response.history || !response.totals ||
    !Array.isArray(response.history.buckets) || response.history.buckets.length !== (range === '24h' ? 24 : 7) ||
    response.history.finishedFrom !== response.history.buckets[0].from ||
    response.history.finishedTo !== response.sampledAt || response.history.finishedTo !== response.history.buckets.at(-1)!.to ||
    stats.hubCalls !== 0 || stats.unattributedCalls !== 0 || response.tools.some(tool => tool.hub));
  const snapshot = unconfirmed || rejected ? undefined : response;
  const { authMode } = useContext(SessionContext)!;
  const roster = snapshot && stats;
  const directoryNeeded = Boolean(roster && roster.devices.length && (fleet || byDevice || selected && (
    !selected.ownerDisplayName || selected.ownerDisplayName === selected.ownerUserId ||
    roster.devices.some(row => row.ownerUserId !== selected.ownerUserId && row.ownerDisplayName === selected.ownerDisplayName)
  )));
  const directory = useQuery({ ...adminUsersQuery, enabled: directoryNeeded, retry: false });
  const users = directoryNeeded && directory.isSuccess ? directory.data.users : undefined;
  const owners = useMemo<DashboardOwners>(() => {
    if (!roster) return new Map();
    const labels = new Map(roster.devices.map(row => [row.ownerUserId, row.ownerDisplayName]));
    const logins = new Map<string, string>();
    if (users) {
      for (const user of users) {
        const name = labels.get(user.userId);
        if (name === undefined) continue;
        logins.set(user.userId, accountLogin(user, authMode));
        if (!name || name === user.userId) labels.set(user.userId, user.displayName);
      }
    }
    distinguishAccounts(labels, t('adminAudit.ownerUnavailable'), logins);
    return new Map(Array.from(labels, ([id, label]) => [id, {
      label, search: [label, logins.get(id)].join('\n').toLowerCase(),
    }]));
  }, [authMode, roster, t, users]);
  const isPending = request.isPending || (!snapshot && isFetching);
  const numbers = useMemo(() => new Intl.NumberFormat(locale), [locale]);
  const denied = isAccessDenied(error);
  const scopedHeading = useRef<HTMLDivElement>(null);
  const rankToggle = useRef<HTMLDivElement>(null);
  const deviceSource = device && hasListEntry(location)
    ? deviceSources.find(value => value === location.state.dashboardSource) : undefined;
  const enteringDevice = useRef(deviceSource && !restoring.current && !fleet);
  const enteringRanking = useRef<string | undefined>(byDevice && navigationType !== 'POP' && location.state?.focusDeviceRanking ? rank : undefined);
  const previousFleet = useRef<{ filter: DashboardFleetFilter; key: string } | undefined>(undefined);
  useLayoutEffect(() => {
    if (denied) {
      restoring.current = false;
      setSelection(undefined);
    } else if (snapshot && restoring.current) {
      restoring.current = false;
      // An alert can clear while its destination is open. Restore only after a fresh, authorized read.
      const target = origin?.runtime
        ? runtime.current!.querySelector<HTMLElement>(`[data-runtime="${origin.runtime}"]`) ?? runtime.current
        : source.current;
      target?.focus({ preventScroll: true });
    }
    // Selecting the current registration keeps this view mounted. Closing its list should focus the counter instead.
    const closedFleet = !fleet && previousFleet.current;
    const reselected = closedFleet && deviceSource && location.state.listEntryKey === closedFleet.key;
    if (snapshot && (enteringDevice.current || reselected)) {
      enteringDevice.current = false;
      const heading = scopedHeading.current!;
      heading.focus({ preventScroll: true });
      if (navigationType === 'PUSH') {
        const viewport = heading.closest<HTMLElement>('[data-page-scroll]')!;
        viewport.scrollTop = window.matchMedia('(width < 48rem)').matches
          ? viewport.scrollTop + heading.getBoundingClientRect().top - viewport.getBoundingClientRect().top - 4 : 0;
      }
    } else if (snapshot && closedFleet) {
      document.querySelector<HTMLButtonElement>(`.dashboard-fleet-link[data-fleet="${closedFleet.filter}"]`)?.focus({ preventScroll: true });
    }
    if (!isPending && enteringRanking.current === rank) {
      enteringRanking.current = undefined;
      const toggle = rankToggle.current;
      // Switching projections can remount the buttons. Do not take focus back if the user has moved on.
      if (toggle && (document.activeElement === document.body || toggle.contains(document.activeElement))) {
        toggle.querySelector<HTMLButtonElement>('[aria-pressed=true]')!.focus({ preventScroll: true });
        toggle.scrollIntoView({ block: 'nearest' });
      }
    }
    previousFleet.current = fleet && { filter: fleet, key: location.key };
  }, [denied, snapshot, fleet, navigationType, deviceSource, location, origin, rank, isPending]);
  // Retain only instance-wide gauges while loading a different statistics window.
  const [last, setLast] = useState(snapshot);
  const live = denied ? undefined : snapshot ?? last;
  if (live !== last) setLast(live);
  const rows = useMemo(() => {
    if (!snapshot || byDevice) return [];
    const groups = byAuth
      ? snapshot.authStats?.map(({ authType, ...metrics }) => ({ ...metrics, name: authLabels[authType], hub: false }))
      : snapshot.tools;
    if (!groups) return [];
    const sorted = groups.map(group => ({
      ...group,
      exceptionCount: exceptions.reduce((sum, key) => sum + group[key], 0),
    }));
    const order = sort.endsWith('Desc') ? -1 : 1;
    if (sort === 'callsDesc' || sort === 'callsAsc') {
      return sorted.sort((a, b) => order * (a.calls - b.calls));
    }
    if (sort === 'exceptionsDesc' || sort === 'exceptionsAsc') {
      return sorted.sort((a, b) => order * (a.exceptionCount - b.exceptionCount));
    }
    return sorted.sort((a, b) => {
      const left = a.p95Overflow ? Infinity : a.p95Ms ?? a.p95UpperMs;
      const right = b.p95Overflow ? Infinity : b.p95Ms ?? b.p95UpperMs;
      if (left === right) return 0;
      if (left === undefined) return 1;
      if (right === undefined) return -1;
      return order * (left - right);
    });
  }, [snapshot, sort, byDevice, byAuth]);

  const deviceReturn = t(deviceSource ? `dashboard.return.${deviceSource}` : 'dashboard.viewDeviceRanking');
  function backToDevices() {
    if (deviceSource && hasListEntry(location)) {
      void navigate(-1);
      return;
    }
    setParams({ window: range, mode, rank: 'devices' }, { replace: true, state: { focusDeviceRanking: true } });
  }

  if (denied || device && (unconfirmed || error && !snapshot)) {
    return (
      <Notice error>
        <div className="realtime-notice">
          {denied ? translateError(error, 'dashboard.loadFailed')
            : error instanceof ApiProblemError && error.status === 409 ? t('dashboard.deviceChanged')
            : unconfirmed || error instanceof ApiProblemError && error.status === 400
              ? t('dashboard.deviceUnconfirmed') : translateError(error, 'dashboard.loadFailed')}
          {device && !denied && <Button onClick={backToDevices}>{deviceReturn}</Button>}
          <Button onClick={refresh} disabled={isFetching}>{t('common.retry')}</Button>
        </div>
      </Notice>
    );
  }

  function p95(duration: Duration) {
    if (duration.p95Overflow && duration.p95MaxBucketMs !== undefined) {
      return t('dashboard.p95Overflow', { seconds: numbers.format(duration.p95MaxBucketMs / 1000) });
    }
    const ms = duration.p95Ms ?? duration.p95UpperMs;
    return ms === undefined ? t('dashboard.noSample') : numbers.format(ms);
  }

  const p95Label = t(range === 'startup' ? 'dashboard.p95Upper' : 'dashboard.p95Short');
  const history = range === 'startup' ? undefined : snapshot?.history;
  const auditStatus = t(history ? 'dashboard.auditWindow' : 'dashboard.auditStatus');
  const measurement = t(range === 'startup' ? 'dashboard.histogram' : 'dashboard.measured');
  const p95Hint = `${t(`dashboard.timing.${mode}`)} · ${measurement}\n\n${t(range === 'startup' ? 'dashboard.p95StartupHint' : 'dashboard.p95HistoryHint')}`;
  const hubQuery = mode !== 'async' && includeHub ? '&includeHub=true' : '';
  const jobsLink = `/jobs?mode=${mode}${hubQuery}`;
  const memoryPercent = live && live.maxMemoryRatio >= 0.8
    ? numbers.format(Math.round(live.maxMemoryRatio * 100))
    : '';
  const memoryWarning = memoryPercent && t('dashboard.highMemory', { percent: memoryPercent });
  const version = live && (live.version.startsWith('hub/') ? live.version : `Hub ${live.version}`);
  const loadingRows = byAuth ? 2 : last && last.tools.length > 0 ? last.tools.length : 3;
  const totals = snapshot && resultTotals(snapshot);
  const categories = exceptions.map(key => ({
    key, count: snapshot ? snapshot.tools.reduce((sum, tool) => sum + tool[key], 0) : 0,
  })).sort((a, b) => b.count - a.count);
  const top = categories.filter(item => item.count > 0).slice(0, 3);
  const owner = selected && owners.get(selected.ownerUserId)!.label;
  const ranked = byDevice && range !== 'startup' && stats && !stats.selected && snapshot?.retentionDays !== undefined &&
    stats.devices.every((row): row is DashboardRankedDevice => row.metrics !== undefined)
    ? { range, devices: stats.devices, retentionDays: snapshot.retentionDays, hubCalls: stats.hubCalls, unattributedCalls: stats.unattributedCalls }
    : undefined;
  const dialogOpen = Boolean(fleet && stats || ranked && params.get('devices') === 'all' ||
    !byAuth && rows.length && params.get('tools') === 'all');
  const failure = error != null && !isPending && (
    <Notice error>
      <div className="realtime-notice">
        <span>{translateError(error, 'dashboard.loadFailed')}
          {live && <> {t('dashboard.lastSample')} <Timestamp value={live.sampledAt} relative={false} /></>}
        </span>
        {dialogOpen && <Button onClick={refresh} disabled={isFetching}>{t('common.retry')}</Button>}
        {fleet && !stats && <Button onClick={closeFleet}>{t('common.dismiss')}</Button>}
      </div>
    </Notice>
  );
  const directoryNotice = directoryNeeded && (directory.isPending ? (
    <p className="hint loading-delay" role="status">{t('common.loading')}</p>
  ) : directory.isError && (
    <Notice warning>
      <div className="realtime-notice">
        {t('adminAudit.ownersLoadFailed')}
        <Button onClick={() => void directory.refetch()} disabled={directory.isFetching}>{t('common.retry')}</Button>
      </div>
    </Notice>
  ));
  function update(key: 'window' | 'mode' | 'includeHub' | 'sort' | 'rank', value: string) {
    // A second control can change before React has rendered the preceding navigation.
    const next = new URLSearchParams(window.location.search);
    if (key === 'rank' && value !== (next.get('rank') ?? '')) {
      enteringRanking.current = value;
      // Startup counters group by tool only. Move both controls in one navigation.
      if (!['24h', '7d'].includes(next.get('window') ?? '')) next.set('window', '24h');
    }
    if (key === 'window' && value === 'startup') next.delete('rank');
    if (key !== 'sort' && key !== 'rank' && value !== next.get(key)) {
      setSelection(undefined);
      next.delete('deviceSort');
    }
    next.delete('devices');
    next.delete('tools');
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true, state: location.state });
  }
  function selectDevice(row: DashboardDevice, dashboardSource: (typeof deviceSources)[number]) {
    client.setQueryData<DashboardOrigin>(originKey, { selection });
    const next = new URLSearchParams({
      window: range === 'startup' ? '24h' : range, mode,
      device: row.deviceId, userId: row.ownerUserId, generation: row.generation,
    });
    if (params.has('sort')) next.set('sort', sort);
    setParams(next, { state: { listEntryKey: location.key, dashboardSource } });
  }
  function openFleet(filter: DashboardFleetFilter) {
    const next = new URLSearchParams(params);
    next.set('fleet', filter);
    setParams(next, { state: { listEntryKey: location.key } });
  }
  function closeFleet() {
    if (hasListEntry(location)) {
      void navigate(-1);
      return;
    }
    const next = new URLSearchParams(params);
    next.delete('fleet');
    setParams(next, { replace: true });
  }
  const modeLabel = (value: (typeof modes)[number]) => value === 'all' ? t('common.all') : t(`dashboard.${value}`);
  const rankHeading = (
    <div ref={rankToggle} className="view-toggle dashboard-rank-toggle" role="group" aria-label={t('dashboard.ranking')}>
      <Button className="view-toggle-button" aria-pressed={!byDevice && !byAuth} onClick={() => update('rank', '')}>
        {t('dashboard.byTool')}
      </Button>
      {!device && <Button className="view-toggle-button" aria-pressed={byDevice} onClick={() => update('rank', 'devices')}>
        {t('dashboard.byDevice')}
      </Button>}
      <Button className="view-toggle-button" aria-pressed={byAuth} onClick={() => update('rank', 'auth')}>
        {t('dashboard.byAuth')}
      </Button>
    </div>
  );

  return (
    <PageFrame
      layout="overview"
      heading={(
        <PageHeader
          title={t('nav.dashboard')}
          help={live && live.totalDevices === undefined
            ? t('dashboard.devicesUnavailable') + '\n\n' + t('dashboard.scope') : t('dashboard.scope')}
          meta={live ? (
            <span className="dashboard-times">
              <SampleTime value={live.sampledAt} />
              <Popover.Root>
                <Popover.Trigger asChild>
                  <Button variant="ghost" className="dashboard-hub">
                    Hub
                    <ChevronDown className="icon" aria-hidden="true" />
                  </Button>
                </Popover.Trigger>
                <Popover.Portal>
                  <Popover.Content className="popover-surface dashboard-hub-info" aria-label="Hub" sideOffset={6} collisionPadding={12}>
                    <strong>{version}</strong>
                    <span>{t('dashboard.processStartedAt')} <Timestamp value={live.processStartedAt} relative={false} /></span>
                    <span>{t('dashboard.sampledAt')} <Timestamp value={live.sampledAt} relative={false} /></span>
                    {memoryWarning && <span className="badge warning">{memoryWarning}</span>}
                  </Popover.Content>
                </Popover.Portal>
              </Popover.Root>
              {memoryWarning && <span className="badge warning dashboard-memory" aria-label={memoryWarning} title={memoryWarning}>
                <MemoryStick className="icon" aria-hidden="true" />
                <span>{memoryWarning}</span><span>{memoryPercent}%</span>
              </span>}
            </span>
          ) : isPending && <span className="dashboard-times">{placeholder}</span>}
          actions={<RefreshButton loading={isFetching} label={t(error != null ? 'common.retry' : 'common.refresh')} onClick={refresh} />}
        />
      )}
    >
      {!dialogOpen && failure}
      {live?.paused && (
        <Notice warning>
          {t('notice.paused')} <Link to="/admin/maintenance" state={{ returnTo }} ref={origin?.maintenance ? source : null}
            onClick={() => client.setQueryData<DashboardOrigin>(originKey, { selection, maintenance: true })}>
            {t('nav.maintenance')}
          </Link>
        </Notice>
      )}
      {(live || isPending) && <RuntimeStats snapshot={live} returnTo={returnTo} onOpen={openFleet} region={runtime}
        onFollow={runtime => client.setQueryData<DashboardOrigin>(originKey, { selection, runtime })} />}
      {fleet && (stats ? (
        <DashboardFleet filter={fleet} devices={stats.devices} owners={owners} startup={range === 'startup'}
          failure={failure} directoryNotice={directoryNotice} onSelect={selectDevice} onClose={closeFleet} />
      ) : !isPending && !failure && (
        <Notice warning>
          {t('dashboard.deviceUnavailable')}
          <Button onClick={closeFleet}>{t('common.dismiss')}</Button>
        </Notice>
      ))}
      {isPending && <span className="sr-only" role="status">{t('common.loading')}</span>}

      <section className="card dashboard-section" aria-labelledby="dashboard-title">
        {device && (
          <div className="dashboard-row dashboard-device-scope" tabIndex={-1} ref={scopedHeading}>
            <div>
              <strong>{t('dashboard.deviceScope')}</strong>
              {selected ? <>
                <code><bdi>{selected.deviceId}</bdi></code>
                {/* A resolved login can add lines after the shell starts restoring the audit scroll position. */}
                <span>{t('adminAudit.ownerDisplayName')} <bdi key={owner}>{owner}</bdi></span>
              </> : placeholder}
            </div>
            <Button onClick={backToDevices}>{deviceReturn}</Button>
          </div>
        )}
        <div className="dashboard-toolbar">
          <h2 id="dashboard-title">{t('dashboard.tools')}</h2>
          <div className="dashboard-filters">
            <div className="view-toggle" role="group" aria-label={t('dashboard.window')}>
              {windows.map(value => (
                <Button key={value} className="view-toggle-button" aria-pressed={value === range}
                  disabled={Boolean(device && value === 'startup')} onClick={() => update('window', value)}>
                  {t(`dashboard.${value}`)}
                </Button>
              ))}
            </div>
            <select aria-label={t('dashboard.window')} value={range}
              onChange={event => update('window', event.currentTarget.value)}>
              {windows.map(value => <option key={value} value={value} disabled={Boolean(device && value === 'startup')}>{t(`dashboard.${value}`)}</option>)}
            </select>
            <div className="view-toggle" role="group" aria-label={t('execution.mode')}>
              {modes.map(value => (
                <Button key={value} className="view-toggle-button" aria-pressed={value === mode} onClick={() => update('mode', value)}>
                  {modeLabel(value)}
                </Button>
              ))}
            </div>
            <select aria-label={t('execution.mode')} value={mode}
              onChange={event => update('mode', event.currentTarget.value)}>
              {modes.map(value => <option key={value} value={value}>{modeLabel(value)}</option>)}
            </select>
            <label title={t(device ? 'dashboard.excludingHub' : mode === 'async' ? 'dashboard.noHub' : 'execution.includeHub')}>
              <input type="checkbox" checked={mode !== 'async' && includeHub} aria-label={t('execution.includeHub')}
                disabled={Boolean(device) || mode === 'async'} onChange={event => update('includeHub', event.currentTarget.checked ? 'true' : '')} />
              <span>{t('execution.includeHub')}</span>
              <span>{t('execution.hubTools')}</span>
              <span>Hub</span>
            </label>
          </div>
        </div>
        {(snapshot || isPending) && <div className="dashboard-overview" aria-busy={isPending}>
          <div className="dashboard-outcomes">
            <Outcomes totals={totals} overall={snapshot?.totals ? p95(snapshot.totals) : t('dashboard.p95Unavailable')}
              p95Label={p95Label} hint={p95Hint} showP95={showP95} />
            <div className="dashboard-row dashboard-exceptions">
              <div className="dashboard-heading">
                {t('dashboard.truncated')} <strong>{totals ? numbers.format(totals.truncated) : placeholder}</strong>
                <HelpTip label={t('common.helpFor', { title: t('dashboard.truncated') })} content={t('dashboard.truncatedHint')} />
              </div>
              <Popover.Root>
                <Popover.Trigger asChild>
                  <Button variant="ghost" disabled={!snapshot}>
                    {history && top.length > 0
                      ? `${t(`dashboard.${top[0].key}`)} ${numbers.format(top[0].count)}`
                      : t('dashboard.breakdown')}
                    <ChevronDown className="icon" aria-hidden="true" />
                  </Button>
                </Popover.Trigger>
                <Popover.Portal>
                  <Popover.Content className="popover-surface dashboard-categories" aria-label={t('dashboard.breakdown')}
                    sideOffset={6} collisionPadding={12}>
                    <strong>{t('dashboard.exceptions')} {totals && numbers.format(totals.exceptionCalls)}</strong>
                    <dl id="dashboard-categories">
                      {categories.map(({ key, count }) => (
                        <div className="dashboard-row" key={key}>
                          <dt>{t(`dashboard.${key}`)}</dt><dd>{numbers.format(count)}</dd>
                        </div>
                      ))}
                    </dl>
                    {device || mode === 'async' && history ? (
                      <p className="hint">{t(mode === 'async' ? 'dashboard.statusHint' : 'dashboard.deviceAuditLimit')}</p>
                    ) : (
                      <>
                        <p className="hint">{t('dashboard.retainedOnly')}</p>
                        <Link to={`/admin/audit?kind=jobs&mode=${mode}&status=failed${hubQuery}`} state={{ returnTo }}>
                          {t('dashboard.failureAuditLink')}
                        </Link>
                      </>
                    )}
                  </Popover.Content>
                </Popover.Portal>
              </Popover.Root>
            </div>
          </div>
          {history ? (
            <HistoryChart history={history} hourly={range === '24h'} selection={selection} onSelect={setSelection} />
          ) : isPending && range !== 'startup' ? (
            <div className="dashboard-history" aria-hidden="true">
              <div className="dashboard-row">{placeholder}{placeholder}</div>
              <div className="dashboard-bars dashboard-stack loading-delay" />
              <div className="dashboard-row">{placeholder}{placeholder}{placeholder}</div>
              <div className="dashboard-row">{placeholder}{placeholder}</div>
            </div>
          ) : (
            <div className="dashboard-issues">
              <div className="dashboard-row">
                <strong>{t('dashboard.topIssues')}</strong>
                {snapshot && range !== 'startup' && <span className="hint">{t('dashboard.historyUnavailable')}</span>}
              </div>
              {!snapshot ? placeholder : top.length === 0 ? !failure && <span className="hint">{t('dashboard.none')}</span> : (
                <dl>
                  {top.map(({ key, count }) => (
                    <div key={key}>
                      <dt>{t(`dashboard.${key}`)}</dt>
                      <dd>
                        <span aria-hidden="true" style={{ width: `${count / top[0].count * 100}%` }} />
                        {numbers.format(count)}
                      </dd>
                    </div>
                  ))}
                </dl>
              )}
            </div>
          )}
        </div>}
        {ranked ? (
          <DashboardDevices {...ranked} owners={owners} mode={mode} heading={rankHeading}
            failure={failure} directoryNotice={directoryNotice} onSelect={row => selectDevice(row, 'ranking')} />
        ) : byDevice ? (
          <div className="dashboard-device-guide">
            {rankHeading}
            {isPending ? placeholder : snapshot && (
              <>
                <p role="status">{t('dashboard.deviceUnavailable')}</p>
                <Link to="/admin/audit?kind=devices" state={{ returnTo }}>{t('dashboard.deviceAudit')}</Link>
                <Link to="/devices" state={{ returnTo }}>{t('dashboard.myDevices')}</Link>
              </>
            )}
          </div>
        ) : byAuth && snapshot && !snapshot.authStats ? (
          <div className="dashboard-device-guide">
            {rankHeading}
            <p role="status">{t('dashboard.authUnavailable')}</p>
          </div>
        ) : <DashboardRanking rows={rows} byAuth={byAuth} showP95={showP95} heading={rankHeading} failure={failure}
          loadingRows={isPending ? loadingRows : snapshot ? 0 : undefined}
          p95={p95} p95Label={p95Label} p95Hint={p95Hint}
          scope={[
            t(`dashboard.${range}`), modeLabel(mode), t(`dashboard.${sort}`),
            selected ? `${selected.deviceId} · ${owner}` : t(mode !== 'async' && includeHub ? 'execution.hubTools' : 'dashboard.excludingHub'),
          ].join(' · ')}>
          {['full', 'short'].map(size => (
            <select key={size} className={`dashboard-sort-${size}`} aria-label={t(byAuth ? 'dashboard.sortAuth' : 'dashboard.sortTools')} value={sort}
              disabled={rows.length === 0} onChange={event => update('sort', event.currentTarget.value)}>
              {sorts.map(key => (
                <option key={key} value={key} aria-label={t(`dashboard.${key}`)}>
                  {size === 'full' ? t(`dashboard.${key}`) :
                    `${key.startsWith('p95') ? 'P95' : t(key.startsWith('exceptions') ? 'dashboard.exceptionsShort' : 'dashboard.calls')} ${key.endsWith('Asc') ? '↑' : '↓'}`}
                </option>
              ))}
            </select>
          ))}
        </DashboardRanking>}
        {!byDevice && snapshot && !failure && (byAuth ? snapshot.authStats?.length === 0 : !rows.length) && (
          <EmptyState kind="tools" compact className="dashboard-empty" title={t('dashboard.empty')}>
            {!device && <Link to={jobsLink} state={{ returnTo }}>{t('dashboard.viewRecords')} <ArrowUpRight className="icon" aria-hidden="true" /></Link>}
          </EmptyState>
        )}
      </section>

      {mode === 'async' && (isPending || (snapshot && snapshot.jobs.length > 0)) && (
        <section className="card dashboard-section" aria-labelledby="dashboard-jobs-title">
          <div className="dashboard-heading">
            <h2 id="dashboard-jobs-title">{t('dashboard.jobStatuses')}</h2>
            <HelpTip label={t('common.helpFor', { title: t('dashboard.jobStatuses') })}
              content={`${t('dashboard.statusHint')}\n\n${t(range === 'startup' ? 'dashboard.timingJobs' : 'dashboard.timing.async')} · ${measurement}`} />
          </div>
          {snapshot && <p className="hint dashboard-timing">{history
            ? t('dashboard.statusWindow', { from: formatTime(history.finishedFrom), to: formatTime(history.finishedTo) })
            : t(range === 'startup' ? 'dashboard.startupAudit' : 'dashboard.legacyAudit')}</p>}
          <div className="dashboard-table-scroll" role="region" aria-labelledby="dashboard-jobs-title" tabIndex={0}>
            <table className="dashboard-table dashboard-jobs-table">
              <thead><tr>
                <th scope="col">{t('dashboard.status')}</th>
                <th scope="col">{t('dashboard.completions')}</th>
                {showP95 && <th scope="col">{p95Label}</th>}
                <th scope="col">{t('dashboard.audit')}</th>
              </tr></thead>
              <tbody>
                {isPending && <tr aria-hidden="true"><th>{placeholder}</th><td>{placeholder}</td>{showP95 && <td>{placeholder}</td>}<td>{placeholder}</td></tr>}
                {snapshot && snapshot.jobs.map(job => (
                  <tr key={job.status}>
                    <th scope="row">{t(`jobs.status.${job.status}`)}</th>
                    <td>{numbers.format(job.completions)}</td>
                    {showP95 && <td>{p95(job)}</td>}
                    <td>
                      <Link className="dashboard-drilldown" to={statusAudit(job.status, history, device)} state={{ returnTo }}
                        ref={origin?.status === job.status ? source : null}
                        onClick={() => client.setQueryData<DashboardOrigin>(originKey, { status: job.status, selection })}
                        aria-label={`${t(`jobs.status.${job.status}`)} · ${auditStatus}`}>
                        {auditStatus}
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </PageFrame>
  );
}
