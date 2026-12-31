import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ChevronDown, ChevronRight, ChevronUp, LockKeyhole } from 'lucide-react';
import { Fragment, startTransition, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Link, useLocation, useNavigationType, useSearchParams } from 'react-router';

import {
  CallFlags, executionMs, ExecutionPagination, ExecutionToolbar, normalizeDeviceFilterInput, readExecutionView, writeExecutionView,
  type ExecutionPage, type ExecutionRecord, type ExecutionView,
} from '@/components/execution/records';
import { TimeoutBadge, type timeoutMessages } from '@/components/indicators/approval-timeout';
import { isJobStatus, JOB_STATUSES, StatusBadge } from '@/components/indicators/job-status';
import { Timestamp, useSecondsClock } from '@/components/indicators/timestamp';
import { ConfirmDialog, type Confirmation } from '@/components/overlays/confirm-dialog';
import { HelpTip } from '@/components/overlays/help-tip';
import { SideDrawer } from '@/components/overlays/side-drawer';
import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { EmptyState, LastRead, LoadingState, RefreshError } from '@/components/page/state';
import { TabBar, type TabItem } from '@/components/page/tab-bar';
import { Button } from '@/components/ui/button';
import { CopyIdentifier } from '@/components/ui/copy-button';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import { SearchInput } from '@/components/ui/search-input';
import { apiGet, ApiProblemError, isAccessDenied, PROBLEM_CODES } from '@/lib/api';
import type { ApprovalSource } from '@/lib/approval';
import { formatDeviceUpdateAbort, formatPlatform, getDeviceStatus } from '@/lib/device-status';
import { useI18n, type MessageKey } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { accountLogin, distinguishAccounts, SessionContext } from '@/lib/session-account';
import { formatJobDuration } from '@/lib/time';
import { adminUsersQuery } from './user-directory';

const auditFields = {
  devices: ['ownerDisplayName', 'id', 'status', 'enabled', 'lastSeenAt'],
  jobs: ['ownerDisplayName', 'deviceId', 'toolName', 'clientName', 'status', 'execMs', 'createdAt'],
  approvals: ['ownerDisplayName', 'deviceId', 'toolName', 'clientName', 'mode', 'expiresAt'],
  tokens: ['ownerDisplayName', 'name', 'createdAt', 'lastUsedAt', 'expiresAt'],
  grants: ['ownerDisplayName', 'clientName', 'issuedAt', 'lastUsedAt', 'expiresAt'],
} as const;
const auditIdLabels = {
  jobs: 'jobs.id',
  approvals: 'adminAudit.approvalId',
  tokens: 'adminAudit.tokenId',
  grants: 'common.grantId',
} as const;
type AuditKind = keyof typeof auditFields;
type BoundedAuditKind = Exclude<AuditKind, 'jobs'>;
type AuditFilterChange = {
  view?: ExecutionView;
  status?: string;
  device?: string;
  userId?: string;
  clearFinished?: boolean;
  clearGeneration?: boolean;
};
type AuditField = (typeof auditFields)[AuditKind][number] | 'finishedAt';
type AuditRow = {
  id: string;
  approvalSource?: ApprovalSource;
  ownerUserId: string;
  ownerDisplayName: string;
} & Record<string, unknown>;
const syncStatuses = ['succeeded', 'failed', 'cancelled'] as const;
const terminalStatuses = [...syncStatuses, 'denied', 'approval_timeout'] as const;
type FinishedWindow = {
  finishedFrom: string; finishedTo: string; start: bigint; end: bigint;
  statuses: readonly string[]; generation: string | null;
};
const auditScopeId = /^[A-Za-z0-9_-]{1,128}$/;

function auditNanoseconds(raw: string | undefined) {
  if (typeof raw !== 'string') return null;
  const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z$/.exec(raw);
  if (!match) return null;
  const seconds = new Date(match[1] + 'Z');
  if (!Number.isFinite(seconds.valueOf()) || seconds.toISOString().slice(0, 19) !== match[1]) return null;
  // The store uses signed Unix nanoseconds. Date alone would merge adjacent boundaries.
  const nanos = BigInt(seconds.valueOf()) * 1_000_000n + BigInt((match[2] ?? '').padEnd(9, '0'));
  return BigInt.asIntN(64, nanos) === nanos ? nanos : null;
}

function readFinishedWindow(params: URLSearchParams, status: string, device: string): FinishedWindow | 'invalid' | null {
  const finishedFrom = params.get('finishedFrom');
  const finishedTo = params.get('finishedTo');
  const generation = params.get('generation');
  if (finishedFrom === null && finishedTo === null && generation === null) return null;
  if (generation !== null) {
    const owner = params.get('userId');
    if (!auditScopeId.test(generation) || !owner || !auditScopeId.test(owner) ||
        !device || params.get('device') !== device) return 'invalid';
  }
  if (!finishedFrom || !finishedTo || params.get('mode') !== 'async' || params.has('cursor') ||
      (params.has('includeHub') && params.get('includeHub') !== 'false') ||
      (params.has('status') && (!status || params.get('status') !== status))) return 'invalid';
  for (const key of ['kind', 'mode', 'includeHub', 'status', 'finishedFrom', 'finishedTo', 'device', 'userId', 'generation']) {
    const values = params.getAll(key);
    if (values.length > 1 || (values.length === 1 && !values[0].trim())) return 'invalid';
  }
  const statuses = status ? status.split(',') : terminalStatuses;
  if (!statuses.every(item => terminalStatuses.some(option => option === item))) return 'invalid';
  const start = auditNanoseconds(finishedFrom);
  const end = auditNanoseconds(finishedTo);
  if (start === null || end === null || start >= end) return 'invalid';
  return { finishedFrom, finishedTo, start, end, statuses, generation };
}

async function loadAuditJobs(params: URLSearchParams, range: FinishedWindow | null, signal: AbortSignal) {
  const result = await apiGet<ExecutionPage & { finishedFrom?: string; finishedTo?: string; generation?: string }>(
    `/api/admin/audit/jobs?${params}`, signal,
  );
  if (!range) return result;
  const owner = params.get('userId');
  const device = params.get('device');
  // An older Hub may return an unfiltered page. Never label it with a dashboard interval.
  if (result?.finishedFrom !== range.finishedFrom || result.finishedTo !== range.finishedTo ||
      result.generation !== (range.generation ?? undefined) ||
      !Array.isArray(result.jobs) || !Number.isSafeInteger(result.total) || result.total < result.jobs.length ||
      !Number.isSafeInteger(result.page) || result.page < 1 || result.jobs.some(job => {
        if (!job || job.mode !== 'async' || !range.statuses.includes(job.status) ||
            (owner && job.ownerUserId !== owner) || (device && job.deviceId !== device)) return true;
        const at = auditNanoseconds(job.finishedAt);
        return at === null || at < range.start || at > range.end;
      })) {
    throw new ApiProblemError(200, { code: PROBLEM_CODES.INVALID_RESPONSE });
  }
  return result;
}

function useAuditSnapshot<K extends BoundedAuditKind>(kind: K, enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.adminAudit(kind),
    enabled,
    queryFn: async ({ signal }) => {
      const result = await apiGet<Record<K, AuditRow[]>>(`/api/admin/audit/${kind}`, signal);
      if (!Array.isArray(result?.[kind])) throw new ApiProblemError(200, { code: PROBLEM_CODES.INVALID_RESPONSE });
      return result;
    },
    select: result => result[kind],
  });
}

type AuditDeviceUpdate = {
  targetVersion: string;
  phase: 'idle' | 'preparing' | 'draining' | 'committed';
  lastAbort?: { version: string; stage: string; reason: string; at: string };
};

type AuditFact = {
  id: string;
  label: string;
  value: ReactNode;
};

type AuditRowDetail = {
  facts: AuditFact[];
  identifiers: AuditFact[];
  actions: ReactNode[];
};

const auditKinds = Object.keys(auditFields) as AuditKind[];
const auditTimeFields = new Set<AuditField>(['lastSeenAt', 'createdAt', 'finishedAt', 'expiresAt', 'lastUsedAt', 'issuedAt']);
const boundedAuditPageSize = 15;

type SnapshotView = {
  search: string;
  visibleCount: number;
  expandedKey: string | null;
  exact?: { ownerId: string; field: 'id' | 'clientId'; value: string };
};
const initialSnapshot: SnapshotView = { search: '', visibleCount: boundedAuditPageSize, expandedKey: null };
type AuditOrigin = { snapshot: SnapshotView; scrollTop: number; target: AuditKind };
type AuditView = {
  snapshots: Record<BoundedAuditKind, SnapshotView>;
  origins: [string, AuditOrigin][];
  scrollPositions: [AuditKind, number][];
  optionsOpen: boolean;
  jobSearch: string;
  sortIndex: number;
  page: number;
  limit: number;
  selectedId: string;
  source: string | undefined;
};
const auditViewKey = (scope: string, entry: string) => ['admin', 'audit-return', scope, entry] as const;
const createdSorts = ['created_desc', 'created_asc', 'duration_desc', 'duration_asc'] as const;
const finishedSorts = ['finished_desc', 'finished_asc', 'duration_desc', 'duration_asc'] as const;

function AuditExpiry({ expiresAt, action }: { expiresAt: string; action: keyof typeof timeoutMessages }) {
  const { t } = useI18n();
  const now = useSecondsClock();
  return (
    <div className="admin-audit-badges">
      <Timestamp value={expiresAt} relative={false} />
      <TimeoutBadge action={action} />
      {Date.parse(expiresAt) <= now && <span className="badge warning">{t('approvals.expired')}</span>}
    </div>
  );
}

export function parseAuditKindParam(raw: string | null): AuditKind {
  if (raw && (auditKinds as readonly string[]).includes(raw)) {
    return raw as AuditKind;
  }
  return 'devices';
}

export function parseAuditJobStatusParam(raw: string | null): string {
  if (!raw) return '';
  const seen = new Set<string>();
  const parts: string[] = [];
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed || !isJobStatus(trimmed) || seen.has(trimmed)) return '';
    seen.add(trimmed);
    parts.push(trimmed);
  }
  return parts.join(',');
}

function isValidAuditTimestamp(value: unknown): value is string {
  return typeof value === 'string' && value !== '' && !value.startsWith('0001-') && Number.isFinite(Date.parse(value));
}

function matchesBoundedAuditRow(row: AuditRow, normalizedQuery: string, userFilter: string): boolean {
  if (userFilter && row.ownerUserId !== userFilter) {
    return false;
  }
  if (!normalizedQuery) return true;
  for (const field of ['ownerDisplayName', 'ownerUserId', 'id', 'deviceId', 'toolName', 'name', 'clientName', 'clientId', 'grantId', 'platform', 'mode']) {
    const value = row[field];
    if (typeof value === 'string' && value.toLowerCase().includes(normalizedQuery)) {
      return true;
    }
  }
  return false;
}

function AuditDeviceStatusCell({ row }: { row: AuditRow }) {
  const { t } = useI18n();
  const status = getDeviceStatus({
    enabled: Boolean(row.enabled),
    online: Boolean(row.online),
    offlineSince: typeof row.offlineSince === 'string' ? row.offlineSince : null,
    lastSeenAt: typeof row.lastSeenAt === 'string' ? row.lastSeenAt : null,
  });
  const updateStatus = (row.updateStatus && typeof row.updateStatus === 'object')
    ? row.updateStatus as AuditDeviceUpdate
    : undefined;
  const lastAbort = updateStatus?.lastAbort;
  const abortTitle = lastAbort ? formatDeviceUpdateAbort(t, lastAbort) : undefined;

  return (
    <div className="admin-audit-badges">
      <span className={`badge${status.tone ? ` ${status.tone}` : ''}`}>{t(status.label)}</span>
      {typeof row.platform === 'string' && row.platform !== '' && (
        <span className="badge">{formatPlatform(row.platform)}</span>
      )}
      {Boolean(row.instanceConflict) && (
        <span className="badge danger" title={t('devices.instanceConflictHint')}>
          {t('devices.instanceConflict')}
        </span>
      )}
      {lastAbort ? (
        <span className="badge danger" title={abortTitle}>
          {t('devices.updateAbortedShort')}
        </span>
      ) : updateStatus && updateStatus.phase !== 'idle' ? (
        <span className={`badge ${updateStatus.phase === 'committed' ? 'success' : 'warning'}`}>
          {t(`devices.updatePhase.${updateStatus.phase}`)}
        </span>
      ) : null}
    </div>
  );
}

export function AdminAuditPage() {
  const { t, translateError } = useI18n();
  const { authMode, authScope } = useContext(SessionContext)!;
  const queryClient = useQueryClient();
  const location = useLocation();
  const navigationType = useNavigationType();
  const [searchParams, setSearchParams] = useSearchParams();
  const auditBackTo = location.pathname + location.search;
  // Restore the exact history entry before its first read. Neither the search text nor the rows go in history.state.
  const [saved] = useState(() => navigationType === 'POP'
    ? queryClient.getQueryData<AuditView>(auditViewKey(authScope, location.key)) : undefined);
  const pendingSource = useRef(saved?.source);
  const sourceLink = useRef<HTMLAnchorElement>(null);

  const kind = parseAuditKindParam(searchParams.get('kind'));
  const view = readExecutionView(searchParams);
  const jobStatusFilter = parseAuditJobStatusParam(searchParams.get('status'));
  const rawDevice = searchParams.get('device') ?? '';
  const { valid: validUrlDevice, normalized: jobDeviceFilter } = normalizeDeviceFilterInput(rawDevice);
  const windowParam = readFinishedWindow(searchParams, jobStatusFilter, validUrlDevice ? jobDeviceFilter : '');
  const finishedWindow = windowParam === 'invalid' ? null : windowParam;
  const generation = finishedWindow?.generation;
  const columns: readonly AuditField[] = kind === 'jobs' && finishedWindow
    ? auditFields.jobs.map(field => field === 'createdAt' ? 'finishedAt' : field) : auditFields[kind];
  const [pendingFilters, setPendingFilters] = useState<{
    entry: string; change: ExecutionView | 'reset' | 'release' | 'interval' | { ownerId: string; device: string };
  } | null>(null);
  const pendingChange = pendingFilters && pendingFilters.entry === location.key ? pendingFilters.change : null;
  const urlDeviceInput = validUrlDevice ? jobDeviceFilter : rawDevice;
  const userFilter = (searchParams.get('userId') ?? '').trim();
  const [optionsOpen, setOptionsOpen] = useState(saved ? saved.optionsOpen : false);
  const [snapshots, setSnapshots] = useState<Record<BoundedAuditKind, SnapshotView>>(saved ? saved.snapshots : {
    devices: initialSnapshot, approvals: initialSnapshot, tokens: initialSnapshot, grants: initialSnapshot,
  });
  const snapshot = kind === 'jobs' ? initialSnapshot : snapshots[kind];
  const panel = useRef<HTMLDivElement>(null);
  const scrollPositions = useRef(new Map<AuditKind, number>(saved?.scrollPositions));
  const origins = useRef(new Map<string, AuditOrigin>(saved?.origins));
  const activeEntry = useRef(location.key);
  const [deviceInput, setDeviceInput] = useState(urlDeviceInput);
  const [jobSearch, setJobSearch] = useState(saved ? saved.jobSearch : '');
  const [q, setQuery] = useState(jobSearch.trim());
  // Changing the time column preserves the selected direction or duration sort.
  const executionSorts = finishedWindow ? finishedSorts : createdSorts;
  const [sortIndex, setSortIndex] = useState(saved ? saved.sortIndex : 0);
  const sort = executionSorts[sortIndex];
  const [page, setPage] = useState(saved ? saved.page : 1);
  const [limit, setLimit] = useState(saved ? saved.limit : 20);
  const [selectedId, setSelectedId] = useState(saved ? saved.selectedId : '');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const invalidDeviceInput = !validUrlDevice || !normalizeDeviceFilterInput(deviceInput).valid;
  const invalidJobs = invalidDeviceInput || windowParam === 'invalid';
  const jobStatus = view.mode === 'sync'
    ? jobStatusFilter.split(',').filter(status => syncStatuses.some(option => option === status)).join(',')
    : jobStatusFilter;

  const syncAuditParams = useCallback((patch: AuditFilterChange & { kind?: AuditKind }, jump = false) => {
    if (patch.kind) {
      const scrollTop = panel.current!.closest<HTMLElement>('[data-page-scroll]')!.scrollTop;
      scrollPositions.current.set(kind, scrollTop);
      if (jump) {
        // Keep search text and the expanded row in this audit session, outside history.state.
        const saved = origins.current;
        saved.set(location.key, { snapshot, scrollTop, target: patch.kind });
        if (saved.size > 50) saved.delete(saved.keys().next().value!);
      }
      setDrawerOpen(false);
    }
    setSearchParams(current => {
      const next = new URLSearchParams(current);
      if (patch.view) writeExecutionView(next, patch.view);
      if (patch.clearFinished || patch.clearGeneration) next.delete('generation');
      if (patch.clearFinished) {
        next.delete('finishedFrom');
        next.delete('finishedTo');
        next.delete('cursor');
      }
      if (patch.kind === 'devices') next.delete('kind');
      else if (patch.kind) next.set('kind', patch.kind);
      for (const key of ['status', 'device', 'userId'] as const) {
        const value = patch[key];
        if (value === '') next.delete(key);
        else if (value !== undefined) next.set(key, value);
      }
      return next;
    }, {
      replace: !jump,
      state: jump ? { returnTo: auditBackTo, auditOriginKey: location.key } : location.state,
    });
  }, [auditBackTo, kind, location.key, location.state, setSearchParams, snapshot]);

  const changeJobFilters = useCallback((patch: AuditFilterChange) => {
    // Reset the page and anchor in the router transition, before issuing any read for the new filters.
    startTransition(() => {
      if (patch.device !== undefined) setDeviceInput(patch.device);
      if (patch.userId !== undefined) scrollPositions.current.clear();
      else scrollPositions.current.delete('jobs');
      setPage(1);
      setSelectedId('');
      syncAuditParams(patch);
    });
  }, [syncAuditParams]);

  function updateSnapshot(target: BoundedAuditKind, next: SnapshotView) {
    setSnapshots(current => ({ ...current, [target]: next }));
  }

  useEffect(() => {
    setDeviceInput(urlDeviceInput);
  }, [urlDeviceInput]);

  useEffect(() => {
    if (kind !== 'jobs' || generation) return;
    const { normalized, valid } = normalizeDeviceFilterInput(deviceInput);
    if (!valid || (validUrlDevice && normalized === jobDeviceFilter)) return;
    const timer = window.setTimeout(() => changeJobFilters({ device: normalized }), 250);
    return () => window.clearTimeout(timer);
  }, [changeJobFilters, deviceInput, generation, jobDeviceFilter, kind, validUrlDevice]);

  useEffect(() => {
    const search = jobSearch.trim();
    if (q === search) return;
    const timer = window.setTimeout(() => {
      setPage(1);
      setQuery(search);
    }, search ? 250 : 0);
    return () => window.clearTimeout(timer);
  }, [jobSearch, q]);

  const params = new URLSearchParams({ mode: view.mode, page: String(page), limit: String(limit), sort });
  if (view.mode !== 'async' && view.includeHub) params.set('includeHub', 'true');
  if (jobStatus) params.set('status', jobStatus);
  if (finishedWindow) {
    params.set('finishedFrom', finishedWindow.finishedFrom);
    params.set('finishedTo', finishedWindow.finishedTo);
  }
  if (jobDeviceFilter) params.set('device', jobDeviceFilter);
  if (userFilter) params.set('userId', userFilter);
  if (generation) params.set('generation', generation);
  if (q) params.set('q', q);
  const scope = params.toString();
  if (selectedId) params.set('anchor', selectedId);
  const jobsKey = useMemo(() => [...queryKeys.adminAudit('jobs'), scope, selectedId], [scope, selectedId]);
  const jobsAuditQuery = useQuery({
    queryKey: jobsKey,
    enabled: kind === 'jobs' && !invalidJobs,
    staleTime: 0,
    ...(generation && { gcTime: 0 }),
    queryFn: ({ signal }) => loadAuditJobs(params, finishedWindow, signal),
    // An anchor can move the page, but only rows from the identical authorized scope may bridge that read.
    placeholderData: (previous, query) => previous && query?.state.status === 'success' &&
      query.queryKey[3] === scope && previous.jobs.some(row => row.id === selectedId) ? previous : undefined,
  });

  // Only link device configurations after confirming ownership, including on cold deep links.
  const directoryEnabled = !searchParams.has('generation') && windowParam !== 'invalid';
  const devicesQuery = useAuditSnapshot('devices', kind === 'devices' || (kind === 'jobs' && directoryEnabled) || kind === 'approvals');
  const usersQuery = useQuery({ ...adminUsersQuery, enabled: directoryEnabled });
  const approvalsQuery = useAuditSnapshot('approvals', kind === 'approvals');
  const tokensQuery = useAuditSnapshot('tokens', kind === 'tokens');
  const grantsQuery = useAuditSnapshot('grants', kind === 'grants');
  const boundedAuditQuery = {
    devices: devicesQuery, approvals: approvalsQuery, tokens: tokensQuery, grants: grantsQuery,
  }[kind === 'jobs' ? 'devices' : kind];
  const activeQuery = kind === 'jobs' ? jobsAuditQuery : boundedAuditQuery;
  const denied = [jobsAuditQuery, devicesQuery, approvalsQuery, grantsQuery, tokensQuery, usersQuery]
    .find(query => isAccessDenied(query.error));
  const [checkedEntry, setCheckedEntry] = useState(() => typeof window === 'undefined' ? location.key : null);
  const checking = checkedEntry !== location.key && (navigationType === 'POP' || checkedEntry === null);
  useLayoutEffect(() => {
    if (checkedEntry === location.key) return;
    if (checkedEntry === null) {
      // A new time window can miss the jobs cache while still sharing old owners, devices and related records.
      void queryClient.resetQueries({ queryKey: ['admin', 'audit'] });
      void queryClient.resetQueries({ queryKey: queryKeys.adminUsers });
    } else if (checking) {
      // The devices query may have stayed enabled on the child route. Drop its old read before restoring a row.
      const queryKey = kind === 'jobs' ? jobsKey : queryKeys.adminAudit(kind);
      void queryClient.resetQueries({ queryKey, exact: true });
      if (kind === 'jobs' || kind === 'approvals') void queryClient.resetQueries({ queryKey: queryKeys.adminAudit('devices') });
      if (directoryEnabled) void queryClient.resetQueries({ queryKey: queryKeys.adminUsers });
    }
    setCheckedEntry(location.key);
  }, [checkedEntry, checking, directoryEnabled, jobsKey, kind, location.key, queryClient]);
  const activeError = kind === 'jobs' && invalidJobs ? null : activeQuery.error;
  const deviceChanged = kind === 'jobs' && generation && activeError instanceof ApiProblemError && activeError.status === 409;
  const rangeRejected = deviceChanged || kind === 'jobs' && finishedWindow && activeError instanceof ApiProblemError &&
    (activeError.status === 400 || activeError.status === 422 || activeError.status === 501 || activeError.code === PROBLEM_CODES.INVALID_RESPONSE);
  const activePending = (checking || activeQuery.isPending) && !(kind === 'jobs' && invalidJobs);
  const activeFetching = activeQuery.isFetching;
  const jobData = checking || invalidJobs || rangeRejected || (generation && jobsAuditQuery.error) ? undefined : jobsAuditQuery.data;
  const loadedDevices = checking || (kind === 'jobs' && (!jobData || generation)) ? undefined : devicesQuery.data;
  const loadedApprovals = checking ? undefined : approvalsQuery.data;
  const loadedTokens = checking ? undefined : tokensQuery.data;
  const loadedGrants = checking ? undefined : grantsQuery.data;
  const allBoundedRows = checking || kind === 'jobs' ? undefined : boundedAuditQuery.data;

  // Pinned queries discard their pages on filter changes. Keep only the name verified for this registration.
  const registrationKey = generation && !checking && !denied && !activeError
    ? JSON.stringify([authScope, generation, userFilter, jobDeviceFilter]) : null;
  const [registrationOwner, setRegistrationOwner] = useState<{ key: string; name: string } | null>(null);
  const verifiedName = registrationKey && jobData?.jobs[0]?.ownerDisplayName;
  useLayoutEffect(() => {
    if (!registrationKey) setRegistrationOwner(null);
    else if (verifiedName) setRegistrationOwner({ key: registrationKey, name: verifiedName });
  }, [registrationKey, verifiedName]);

  const loadedExecutions = useMemo(() => {
    if (checking) return [];
    if (generation) return jobData ? jobData.jobs : [];
    const seen = new Map<string, ExecutionRecord>();
    const entries = queryClient.getQueriesData<ExecutionPage & { generation?: string }>({
      queryKey: queryKeys.adminAudit('jobs'), predicate: query => query.state.status === 'success',
    });
    for (const [, data] of entries) {
      if (!data || data.generation) continue;
      for (const record of data.jobs) seen.set(record.id, record);
    }
    return Array.from(seen.values());
  }, [checking, generation, jobData, kind, queryClient]);
  const loadedJobs = useMemo(() => loadedExecutions.filter(record => record.mode === 'async'), [loadedExecutions]);

  const remoteDevices = useMemo(() => {
    const devices = new Map<string, AuditRow>();
    if (loadedDevices) {
      for (const row of loadedDevices) devices.set(JSON.stringify([row.ownerUserId, row.id]), row);
    }
    return devices;
  }, [loadedDevices]);

  const { owners, selectedNameMissing } = useMemo(() => {
    const labels = new Map<string, string>();
    const logins = new Map<string, string>();
    // A sparse tab must not renumber names already disambiguated in the same authorized view.
    const resources = !checking && directoryEnabled
      ? [devicesQuery.data, loadedApprovals, loadedGrants, loadedTokens, loadedExecutions]
      : [kind === 'jobs' ? jobData?.jobs : allBoundedRows];
    for (const items of resources) {
      if (!items) continue;
      for (const { ownerUserId: id, ownerDisplayName: name } of items) {
        if (generation && id !== userFilter) continue;
        if (!labels.has(id) || (name && name !== id)) labels.set(id, name);
      }
    }
    if (!checking && directoryEnabled && usersQuery.data) {
      for (const user of usersQuery.data.users) {
        logins.set(user.userId, accountLogin(user, authMode));
        labels.set(user.userId, user.displayName || labels.get(user.userId) || '');
      }
    }
    if (userFilter && !labels.has(userFilter)) {
      labels.set(userFilter, registrationOwner?.key === registrationKey ? registrationOwner.name : '');
    }
    const selectedName = labels.get(userFilter)?.trim();
    return {
      selectedNameMissing: Boolean(userFilter) && !logins.get(userFilter) && (!selectedName || selectedName === userFilter),
      owners: distinguishAccounts(labels, t('adminAudit.ownerUnavailable'), logins),
    };
  }, [allBoundedRows, authMode, checking, devicesQuery.data, directoryEnabled, generation, jobData, kind, loadedApprovals,
    loadedExecutions, loadedGrants, loadedTokens, registrationKey, registrationOwner, t, userFilter, usersQuery.data]);

  const rows = useMemo<AuditRow[]>(() => {
    if (kind === 'jobs') return jobData ? jobData.jobs : [];
    if (!allBoundedRows) return [];
    const term = snapshot.search.trim().toLowerCase();
    return allBoundedRows.filter(row => snapshot.exact
      ? (!userFilter || row.ownerUserId === userFilter) && row.ownerUserId === snapshot.exact.ownerId &&
        row[snapshot.exact.field] === snapshot.exact.value
      : matchesBoundedAuditRow(row, term, userFilter));
  }, [allBoundedRows, jobData, kind, snapshot, userFilter]);

  const visibleRows = kind === 'jobs' ? rows : rows.slice(0, snapshot.visibleCount);
  const selected = kind === 'jobs' && jobData ? jobData.jobs.find(row => row.id === selectedId) : undefined;

  useLayoutEffect(() => {
    if (denied || activePending) return;
    const scroll = panel.current!.closest<HTMLElement>('[data-page-scroll]')!;
    scroll.scrollTop = scrollPositions.current.get(kind) ?? 0;
  }, [activePending, denied, kind]);

  useLayoutEffect(() => {
    if (denied) {
      pendingSource.current = undefined;
      origins.current.clear();
      queryClient.removeQueries({ queryKey: ['admin', 'audit-return'] });
    }
    if (activeEntry.current === location.key) return;
    pendingSource.current = undefined;
    const origin = navigationType === 'POP' && origins.current.get(location.key);
    if (origin) {
      if (kind !== 'jobs' && snapshot !== origin.snapshot) {
        updateSnapshot(kind, origin.snapshot);
        return;
      }
      if (activePending) return;
      const root = panel.current!;
      root.closest<HTMLElement>('[data-page-scroll]')!.scrollTop = origin.scrollTop;
      const selector = kind === 'jobs' ? 'tr[data-current] .admin-audit-expand-btn'
        : `.admin-audit-extra [data-audit-target="${origin.target}"]`;
      root.querySelector<HTMLButtonElement>(selector)?.focus({ preventScroll: true });
    }
    activeEntry.current = location.key;
  }, [activePending, denied, kind, location.key, navigationType, queryClient, snapshot]);

  useLayoutEffect(() => {
    if (denied || kind !== 'jobs' || !selectedId || jobsAuditQuery.isFetching || !jobData) return;
    if (!selected) {
      setDrawerOpen(false);
      setSelectedId('');
      return;
    }
    if (!pendingSource.current) panel.current!.querySelector('[data-current]')!.scrollIntoView({ block: 'nearest' });
  }, [denied, jobData, jobsAuditQuery.isFetching, kind, selected, selectedId]);

  useLayoutEffect(() => {
    if (!pendingSource.current || denied) return;
    if (activePending || activeFetching || devicesQuery.isFetching || (directoryEnabled && usersQuery.isFetching)) {
      const cancel = () => { pendingSource.current = undefined; };
      const input = new AbortController();
      for (const event of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
        window.addEventListener(event, cancel, { capture: true, passive: true, signal: input.signal });
      }
      return () => input.abort();
    }
    pendingSource.current = undefined;
    if (activeError || devicesQuery.error || !sourceLink.current) return;
    sourceLink.current.focus({ preventScroll: true });
    sourceLink.current.scrollIntoView({ block: 'nearest' });
  }, [activeError, activeFetching, activePending, denied, devicesQuery.error, devicesQuery.isFetching, directoryEnabled, usersQuery.isFetching]);

  function isApproval(row: AuditRow): row is AuditRow & { onTimeout: keyof typeof timeoutMessages; expiresAt: string } {
    return kind === 'approvals' && 'onTimeout' in row;
  }

  function isExecution(_row: AuditRow): _row is AuditRow & ExecutionRecord {
    return kind === 'jobs';
  }

  const hasActiveFilters = Boolean((userFilter && !generation) || (kind === 'jobs'
    ? jobStatusFilter || deviceInput || jobSearch || view.mode !== 'async' || windowParam
    : snapshot.search || snapshot.exact));

  function resetJobs(userId: string, device: string, jump: boolean) {
    startTransition(() => {
      setDeviceInput(device);
      setJobSearch('');
      setQuery('');
      setPage(1);
      setSelectedId('');
      scrollPositions.current.delete('jobs');
      syncAuditParams({
        kind: jump ? 'jobs' : undefined, view: { mode: 'async', includeHub: false }, status: '', device, userId, clearFinished: true,
      }, jump);
    });
  }

  function clearFilters() {
    if (kind === 'jobs') {
      resetJobs('', '', false);
    } else {
      updateSnapshot(kind, initialSnapshot);
      if (!generation) syncAuditParams({ userId: '' });
    }
  }

  function refreshAudit() {
    if (directoryEnabled) void usersQuery.refetch();
    if ((kind === 'jobs' && directoryEnabled) || kind === 'approvals') void devicesQuery.refetch();
    if (kind === 'jobs') {
      if (!invalidJobs) void jobsAuditQuery.refetch();
    } else {
      void boundedAuditQuery.refetch();
    }
  }

  function jumpToBoundedRecord(targetKind: BoundedAuditKind, ownerId: string, searchTerm: string, exactField: 'id' | 'clientId' = 'id') {
    scrollPositions.current.delete(targetKind);
    updateSnapshot(targetKind, {
      ...initialSnapshot, exact: { ownerId, field: exactField, value: searchTerm },
    });
    syncAuditParams({ kind: targetKind, userId: ownerId }, true);
  }

  function buildRowDetail(row: AuditRow): AuditRowDetail {
    const { ownerUserId: ownerId, id } = row;
    const facts: AuditFact[] = [
      { id: 'owner', label: t('adminAudit.ownerDisplayName'), value: owners.get(ownerId) },
    ];
    const identifiers: AuditFact[] = [];
    function identify(labelKey: MessageKey, value: string, copyKey?: MessageKey) {
      const label = t(labelKey);
      const copy = copyKey ? t(copyKey) : t('adminAudit.copyIdentifier', { label });
      identifiers.push({ id: labelKey, label, value: <CopyIdentifier value={value} copyAria={copy} copyTitle={copy} /> });
    }
    if (isExecution(row)) {
      facts.push(
        { id: 'client', label: t('common.client'), value: renderCell(row, 'clientName') },
        { id: 'createdAt', label: t('adminAudit.createdAt'), value: renderCell(row, 'createdAt') },
        { id: 'execMs', label: t('jobs.execDuration'), value: renderCell(row, 'execMs') },
      );
      if (row.mode === 'sync') {
        identify('execution.callId', id, 'execution.copyCallId');
        if (row.requestId) identify('execution.requestId', row.requestId, 'execution.copyRequestId');
        facts.push({ id: 'authType', label: t('execution.authType'), value: row.authType === 'oauth' ? 'OAuth' : 'PAT' });
        if (row.outcomeSource) facts.push({ id: 'source', label: t('execution.source'), value: row.outcomeSource });
        if (row.outcomeReason) facts.push({ id: 'reason', label: t('execution.reason'), value: row.outcomeReason });
      } else identify('jobs.id', id, 'jobs.copyId');
    } else {
      if (kind !== 'devices') identify(auditIdLabels[kind], id);
      const fields: readonly AuditField[] = kind === 'devices' ? ['enabled']
        : kind === 'approvals' ? ['clientName']
        : [kind === 'tokens' ? 'createdAt' : 'issuedAt', 'lastUsedAt'];
      for (const field of fields) facts.push({ id: field, label: columnLabel(field), value: renderCell(row, field) });
    }
    identify('adminAudit.ownerUserId', ownerId);
    const grantId = typeof row.grantId === 'string' ? row.grantId : '';
    const clientId = typeof row.clientId === 'string' ? row.clientId : '';
    if (grantId && grantId !== id) identify('common.grantId', grantId);
    if (clientId && clientId !== grantId) identify('adminAudit.clientId', clientId);
    const actions: ReactNode[] = [];
    function addJobScope(count: number, device = '') {
      if (count) {
        facts.push({ id: 'loadedJobs', label: t('adminAudit.relatedLoaded'), value: t('adminAudit.matchedJobs', { count }) });
      }
      actions.push(
        <Button key="filter-jobs" data-audit-target="jobs" variant="ghost" onClick={() => {
          if (generation) setPendingFilters({ entry: location.key, change: { ownerId, device } });
          else resetJobs(ownerId, device, true);
        }}>
          {t(device ? 'adminAudit.filterDeviceJobs' : 'adminAudit.filterOwnerJobs')}
        </Button>,
      );
    }

    if (kind === 'devices') {
      if (isValidAuditTimestamp(row.connectedAt)) {
        facts.push({ id: 'connectedAt', label: t('adminAudit.connectedAt'), value: <Timestamp value={row.connectedAt} /> });
      }
      if (isValidAuditTimestamp(row.offlineSince) && row.offlineSince !== row.lastSeenAt) {
        facts.push({ id: 'offlineSince', label: t('adminAudit.offlineSince'), value: <Timestamp value={row.offlineSince} /> });
      }
      if (isValidAuditTimestamp(row.createdAt)) {
        facts.push({ id: 'createdAt', label: t('adminAudit.createdAt'), value: <Timestamp value={row.createdAt} /> });
      }
      if (isValidAuditTimestamp(row.updatedAt) && row.updatedAt !== row.createdAt) {
        facts.push({ id: 'updatedAt', label: t('adminAudit.updatedAt'), value: <Timestamp value={row.updatedAt} /> });
      }
      const updateStatus = (row.updateStatus && typeof row.updateStatus === 'object')
        ? row.updateStatus as AuditDeviceUpdate
        : undefined;
      if (updateStatus?.targetVersion) {
        facts.push({ id: 'targetVersion', label: t('adminAudit.targetVersion'), value: <code>{updateStatus.targetVersion}</code> });
      }
      if (updateStatus?.lastAbort && isValidAuditTimestamp(updateStatus.lastAbort.at)) {
        facts.push({
          id: 'lastAbort',
          label: t('devices.updateAbortedShort'),
          value: (
            <span>
              {formatDeviceUpdateAbort(t, updateStatus.lastAbort)} · <Timestamp value={updateStatus.lastAbort.at} />
            </span>
          ),
        });
      }
      const conflict = (row.instanceConflict && typeof row.instanceConflict === 'object')
        ? row.instanceConflict as { replacedAt?: string }
        : undefined;
      if (conflict && isValidAuditTimestamp(conflict.replacedAt)) {
        facts.push({ id: 'instanceConflict', label: t('devices.instanceConflict'), value: <Timestamp value={conflict.replacedAt} /> });
      }
      if (id) actions.push(renderDeviceConfigLink(row, id, 'detail'));
      addJobScope(loadedJobs.filter(job => job.ownerUserId === ownerId && job.deviceId === id).length, id);
    } else if (kind === 'jobs') {
      if (row.approvalSource) {
        facts.push({ id: 'approvalSource', label: t('approvals.source'), value: t(`approvals.source.${row.approvalSource}`) });
      }
      if (typeof row.approvedBy === 'string' && row.approvedBy !== '') {
        const approver = owners.get(row.approvedBy);
        facts.push({ id: 'approvedBy', label: t('jobs.approvedBy'), value: approver || t('adminAudit.ownerUnavailable') });
        identify('adminAudit.approverId', row.approvedBy);
      }
      if (isValidAuditTimestamp(row.approvedAt)) {
        facts.push({ id: 'approvedAt', label: t('jobs.approvedAt'), value: <Timestamp value={row.approvedAt} /> });
      }
      if (isValidAuditTimestamp(row.approvalExpiresAt)) {
        facts.push({ id: 'approvalExpiresAt', label: t('jobs.approvalExpires'), value: <Timestamp value={row.approvalExpiresAt} /> });
      }
      if (isValidAuditTimestamp(row.queuedAt)) {
        facts.push({ id: 'queuedAt', label: t('jobs.queuedAt'), value: <Timestamp value={row.queuedAt} /> });
      }
      if (isValidAuditTimestamp(row.queuedExpiresAt)) {
        facts.push({ id: 'queuedExpiresAt', label: t('jobs.dispatchExpires'), value: <Timestamp value={row.queuedExpiresAt} /> });
      }
      if (isValidAuditTimestamp(row.startedAt)) {
        facts.push({ id: 'startedAt', label: t('jobs.started'), value: <Timestamp value={row.startedAt} /> });
      }
      if (isValidAuditTimestamp(row.finishedAt)) {
        facts.push({ id: 'finishedAt', label: t('jobs.finished'), value: <Timestamp value={row.finishedAt} /> });
      }
      if (typeof row.timeoutSeconds === 'number' && row.timeoutSeconds > 0) {
        facts.push({ id: 'timeoutSeconds', label: t('jobs.timeout'), value: t('jobs.seconds', { seconds: row.timeoutSeconds }) });
      }
      if (typeof row.errorCode === 'string' && row.errorCode !== '') {
        facts.push({ id: 'errorCode', label: t('jobs.errorCode'), value: <code>{row.errorCode}</code> });
      }
      if (typeof row.exitCode === 'number') {
        facts.push({ id: 'exitCode', label: t('jobs.exitCode'), value: <code>{String(row.exitCode)}</code> });
      }

      const matchedGrant = grantId && loadedGrants?.find(g => g.ownerUserId === ownerId && g.id === grantId);
      if (matchedGrant) {
        actions.push(
          <Button key="related-grant" variant="ghost" onClick={() => jumpToBoundedRecord('grants', ownerId, grantId)}>
            {t('adminAudit.viewRelatedGrant')}
          </Button>,
        );
      }
    } else if (kind === 'approvals') {
      facts.push({ id: 'expiry', label: t('approvals.expiresAt'), value: renderCell(row, 'expiresAt') });
      if (!clientId.startsWith('pat:') && clientId && loadedGrants?.some(g => g.ownerUserId === ownerId && g.clientId === clientId)) {
        actions.push(
          <Button key="client-grants" data-audit-target="grants" variant="ghost" onClick={() => jumpToBoundedRecord('grants', ownerId, clientId, 'clientId')}>
            {t('adminAudit.viewClientGrants')}
          </Button>,
        );
      }
      if (row.mode === 'async' && typeof row.deviceId === 'string' && row.deviceId) {
        const count = loadedJobs.filter(job => job.ownerUserId === ownerId && job.deviceId === row.deviceId && job.id === id).length;
        addJobScope(count, row.deviceId);
      }
    } else if (kind === 'grants') {
      facts.push({ id: 'refreshable', label: t('adminAudit.refreshable'), value: t(row.refreshable ? 'adminAudit.yes' : 'adminAudit.no') });
      if (row.refreshable && isValidAuditTimestamp(row.absoluteExpiresAt)) {
        facts.push({ id: 'absoluteExpiresAt', label: t('adminAudit.absoluteExpiresAt'), value: <Timestamp value={row.absoluteExpiresAt} /> });
      }
      addJobScope(loadedJobs.filter(job => job.ownerUserId === ownerId && job.grantId === id).length);
    } else if (kind === 'tokens') {
      addJobScope(loadedJobs.filter(job => job.ownerUserId === ownerId
        && ((grantId && job.grantId === grantId) || job.clientId === `pat:${id}`)).length);
      const matchingApprovals = loadedApprovals?.filter(ap => ap.ownerUserId === ownerId && ap.clientId === `pat:${id}`);
      if (matchingApprovals && matchingApprovals.length > 0) {
        actions.push(
          <Button key="related-approvals" data-audit-target="approvals" variant="ghost" onClick={() => jumpToBoundedRecord('approvals', ownerId, `pat:${id}`, 'clientId')}>
            {t('nav.approvals')} ({matchingApprovals.length})
          </Button>,
        );
      }
    }
    if (kind === 'jobs' || kind === 'approvals') {
      const token = loadedTokens?.find(item => item.ownerUserId === ownerId
        && ((grantId && item.grantId === grantId) || `pat:${item.id}` === clientId));
      if (token) {
        const name = typeof token.name === 'string' && token.name && token.name !== token.id ? token.name : t('adminAudit.unnamedToken');
        actions.push(
          <Button key="related-token" data-audit-target="tokens" variant="ghost" onClick={() => jumpToBoundedRecord('tokens', ownerId, token.id)}>
            {t('adminAudit.viewRelatedToken', { name })}
          </Button>,
        );
      }
    }

    return { facts, identifiers, actions };
  }

  function columnLabel(field: AuditField) {
    if (field === 'finishedAt') return t('jobs.finished');
    if (kind === 'grants' && field === 'lastUsedAt') return t('grants.lastUsed');
    if (kind === 'approvals' && field === 'expiresAt') return t('approvals.expiresAt');
    if (field === 'clientName') return t('common.client');
    if (field === 'id' || field === 'deviceId') return t('jobs.device');
    if (field === 'execMs') return t('jobs.execDuration');
    return t(`adminAudit.${field}`);
  }

  function renderDeviceConfigLink(row: AuditRow, deviceId: string, entry: 'cell' | 'detail') {
    const device = remoteDevices.get(JSON.stringify([row.ownerUserId, deviceId]));
    if (!device) return <code>{deviceId}</code>;
    // The audit directory identifies a registration by owner, ID and creation timestamp.
    const source = isValidAuditTimestamp(device.createdAt)
      ? JSON.stringify([kind, row.ownerUserId, row.id, deviceId, device.createdAt, entry]) : undefined;
    const action = t('adminAudit.viewDeviceConfig');
    return (
      <Link
        key="config"
        className={entry === 'detail' ? 'button ghost' : undefined}
        ref={source && source === saved?.source ? sourceLink : undefined}
        to={`/admin/audit/devices/${encodeURIComponent(deviceId)}/config`}
        state={{ auditBackTo, auditOwnerId: row.ownerUserId }}
        onClick={event => {
          if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
          const scroll = panel.current!.closest<HTMLElement>('[data-page-scroll]')!;
          scrollPositions.current.set(kind, scroll.scrollTop);
          queryClient.setQueryData<AuditView>(auditViewKey(authScope, location.key), {
            snapshots, origins: [...origins.current], scrollPositions: [...scrollPositions.current],
            optionsOpen, jobSearch, sortIndex, page: jobData ? jobData.page : page, limit, selectedId, source,
          });
        }}
        aria-label={entry === 'cell' ? `${action} · ${deviceId}` : undefined}
        title={entry === 'cell' ? action : undefined}
      >
        {entry === 'detail' ? action : <code>{deviceId}</code>}
      </Link>
    );
  }

  function renderCell(row: AuditRow, field: AuditField) {
    if (field === 'ownerDisplayName') return owners.get(row.ownerUserId);
    if (field === 'id') {
      return renderDeviceConfigLink(row, row.id, 'cell');
    }
    if (kind === 'devices' && field === 'status') {
      return <AuditDeviceStatusCell row={row} />;
    }
    if (isExecution(row)) {
      if (field === 'execMs') {
        const duration = row.mode === 'sync' ? row.durationMs : executionMs(row);
        return duration === undefined ? '—' : formatJobDuration(duration);
      }
      if (row.mode === 'sync' && field === 'deviceId' && !row.deviceId) {
        return <span className="badge">{t('execution.controlPlane')}</span>;
      }
      if (field === 'status') return row.mode === 'async' ? <StatusBadge status={row.status} /> : (
        <div className="admin-audit-badges">
          <StatusBadge status={row.status} />
          {row.exitCode !== undefined && <span>{t('jobs.exitCode')} {row.exitCode}</span>}
          <CallFlags call={row} />
        </div>
      );
      if (view.mode === 'all' && field === 'toolName') {
        return <div className="admin-audit-badges">
          <code>{row.toolName}</code>
          <span className="badge">{t(`dashboard.${row.mode}`)}</span>
        </div>;
      }
    }
    if (field === 'deviceId' && typeof row.deviceId === 'string' && row.deviceId !== '') {
      return renderDeviceConfigLink(row, row.deviceId, 'cell');
    }
    if (field === 'clientName' && (!row.clientName || row.clientName === row.clientId)) {
      return t('adminAudit.unnamedClient');
    }
    if (field === 'name' && (!row.name || row.name === row.id)) return t('adminAudit.unnamedToken');
    if (field === 'mode' && (row.mode === 'sync' || row.mode === 'async')) return t(`approvals.${row.mode}`);

    const value = row[field];
    if (kind === 'tokens' && field === 'lastUsedAt' && value == null) return t('tokens.neverUsed');
    if (kind === 'tokens' && field === 'expiresAt' && value == null) return t('tokens.expiryNever');
    if (field === 'expiresAt' && isApproval(row)) {
      return <AuditExpiry expiresAt={row.expiresAt} action={row.onTimeout} />;
    }
    if (value == null || value === '') return '—';
    if (typeof value === 'boolean') return t(value ? 'adminAudit.yes' : 'adminAudit.no');
    if (auditTimeFields.has(field)) {
      if (!isValidAuditTimestamp(value)) return '—';
      return <Timestamp value={value} relative={field === 'lastSeenAt' || field === 'lastUsedAt'} />;
    }
    return String(value);
  }

  const availableStatuses = finishedWindow ? terminalStatuses : view.mode === 'sync' ? syncStatuses : JOB_STATUSES;
  const customStatus = jobStatus !== '' && !availableStatuses.some(status => status === jobStatus);

  const auditTabs: TabItem<AuditKind>[] = useMemo(() => {
    const counts: Partial<Record<AuditKind, number>> = {
      devices: devicesQuery.isError ? undefined : loadedDevices?.length,
      approvals: approvalsQuery.isError ? undefined : loadedApprovals?.length,
      tokens: tokensQuery.isError ? undefined : loadedTokens?.length,
      grants: grantsQuery.isError ? undefined : loadedGrants?.length,
    };
    return auditKinds.map(option => ({
      id: option,
      label: t(`adminAudit.kind.${option}`),
      count: counts[option],
      countAriaLabel: counts[option] === undefined ? undefined : t('adminAudit.snapshotCount', { count: counts[option] }),
    }));
  }, [approvalsQuery.isError, devicesQuery.isError, grantsQuery.isError, tokensQuery.isError,
    loadedApprovals, loadedDevices, loadedGrants, loadedTokens, t]);

  if (denied) {
    return (
      <Notice error>
        {translateError(denied.error, 'error.request_failed')}
        <Button onClick={() => void denied.refetch()} disabled={denied.isFetching}>{t('common.retry')}</Button>
      </Notice>
    );
  }

  function filterConfirmation(): Confirmation | null {
    if (!pendingChange) return null;
    if (pendingChange === 'reset') return {
      title: t('adminAudit.resetTitle'),
      body: t(generation ? 'adminAudit.resetRegistrationHint' : 'adminAudit.resetHint'),
      action: t('adminAudit.resetAction'),
      onAccept: clearFilters,
    };
    if (pendingChange === 'release' || pendingChange === 'interval') {
      const removeInterval = pendingChange === 'interval';
      return {
        title: t('adminAudit.releaseRegistrationTitle'),
        body: t(removeInterval ? 'adminAudit.releaseIntervalHint' : 'adminAudit.releaseRegistrationHint', {
          device: jobDeviceFilter, owner: owners.get(userFilter)!,
        }),
        action: t(removeInterval ? 'adminAudit.releaseInterval' : 'adminAudit.releaseRegistration'),
        onAccept: () => changeJobFilters({ clearGeneration: true, clearFinished: removeInterval }),
      };
    }
    if ('ownerId' in pendingChange) return {
      title: t('adminAudit.releaseRegistrationTitle'),
      body: t('adminAudit.relatedRegistrationHint'),
      action: t('adminAudit.releaseInterval'),
      onAccept: () => resetJobs(pendingChange.ownerId, pendingChange.device, true),
    };
    return {
      title: t('adminAudit.switchModeTitle'),
      body: t(generation ? 'adminAudit.switchRegistrationHint' : 'adminAudit.switchModeHint', { mode: t(`execution.${pendingChange.mode}`) }),
      action: t('adminAudit.switchMode'),
      onAccept: () => changeJobFilters({ view: pendingChange, clearFinished: true }),
    };
  }

  const registrationLabel = generation && t('adminAudit.currentRegistration', {
    device: jobDeviceFilter, owner: owners.get(userFilter)!,
  });
  const ownerTitle = owners.get(userFilter);
  const executionOptions = kind === 'jobs' && (
    <div className="audit-execution" id="admin-audit-execution">
      <ExecutionToolbar
        search={null}
        view={view}
        onChange={next => {
          if (finishedWindow && next.mode !== 'async') setPendingFilters({ entry: location.key, change: next });
          else changeJobFilters({ view: next });
        }}
        device={{
          value: generation ? jobDeviceFilter : deviceInput, choices: [], onInput: setDeviceInput, clearLabel: t('adminAudit.clearDevice'),
          fixed: registrationLabel && (
            <Button className="audit-registration compact" aria-label={registrationLabel} title={registrationLabel}
              onClick={() => setPendingFilters({ entry: location.key, change: 'release' })}>
              <LockKeyhole className="icon" aria-hidden="true" />
              <span>{t('adminAudit.registration', { device: jobDeviceFilter })}</span>
            </Button>
          ),
        }}
        status={{
          value: jobStatus, label: t('adminAudit.statusFilterLabel'),
          options: [
            { value: '', label: t(finishedWindow ? 'adminAudit.allTerminal' : 'adminAudit.allStatuses') },
            ...(customStatus ? [{ value: jobStatus, label: jobStatus }] : []),
            ...availableStatuses.map(value => ({ value, label: t(`jobs.status.${value}` as MessageKey) })),
          ],
        }}
        onApply={({ device, status, includeHub }) => {
          changeJobFilters({ view: { ...view, includeHub }, status: status === jobStatus ? jobStatusFilter : status, device });
        }}
      />
      <select
        className="audit-sort"
        aria-label={t('adminAudit.sort')}
        value={sort}
        onChange={event => {
          setSortIndex(event.currentTarget.selectedIndex);
          setPage(1);
        }}
      >
        {executionSorts.map(value => <option key={value} value={value}>{t(`adminAudit.${value}`)}</option>)}
      </select>
    </div>
  );

  const summary = kind === 'jobs'
    ? jobData && jobData.total > 0 && t('adminAudit.jobCount', { count: jobData.total, shown: jobData.jobs.length })
    : allBoundedRows && t('adminAudit.snapshotSummary', {
      count: allBoundedRows.length, matched: rows.length, shown: visibleRows.length,
    });
  const controls = (
    <div className="audit-controls" data-options={kind === 'jobs' ? (optionsOpen ? 'open' : 'closed') : undefined}>
      <div className="audit-scope">
        <SearchInput
          key={kind}
          value={kind === 'jobs' ? jobSearch : snapshot.search}
          onChange={kind === 'jobs' ? setJobSearch : search => updateSnapshot(kind, { ...initialSnapshot, search })}
          label={t(kind === 'jobs' ? 'adminAudit.jobSearch' : 'adminAudit.searchLabel')}
          placeholder={t(kind !== 'jobs' ? 'adminAudit.searchPlaceholder'
            : generation ? 'adminAudit.deviceJobSearch' : 'adminAudit.jobSearch')}
          clearLabel={t('devices.clearSearch')}
          controlsId="admin-audit-panel"
        />
        <select
          className="admin-toolbar-select"
          aria-label={t('adminAudit.userFilterLabel')}
          disabled={Boolean(generation)}
          title={generation ? `${ownerTitle} · ${t('adminAudit.lockedOwner')}` : ownerTitle}
          value={userFilter}
          onChange={event => changeJobFilters({ userId: event.currentTarget.value })}
        >
          <option value="">{t('adminAudit.allUsers')}</option>
          {Array.from(owners, ([ownerId, label]) => <option key={ownerId} value={ownerId}>{label}</option>)}
        </select>
        <Button className="audit-reset" variant="ghost" disabled={!hasActiveFilters}
          onClick={() => kind === 'jobs' ? setPendingFilters({ entry: location.key, change: 'reset' }) : clearFilters()}>
          {t(kind === 'jobs' ? 'adminAudit.resetAll' : 'common.clearFilters')}
        </Button>
        {kind === 'jobs' && (
          <Button className="audit-options-toggle filter-toggle" aria-expanded={optionsOpen} aria-controls="admin-audit-execution"
            title={optionsOpen ? t('adminAudit.hideOptions') : t('adminAudit.moreOptions') + ' · ' + t(`adminAudit.${sort}`)}
            onClick={() => setOptionsOpen(!optionsOpen)}>
            {optionsOpen ? t('adminAudit.hideOptions') : <>
              <span>{t('adminAudit.moreOptions')} · </span>
              {t(`execution.${view.mode}`)}
            </>}
            {optionsOpen ? <ChevronUp className="icon" aria-hidden="true" /> : <ChevronDown className="icon" aria-hidden="true" />}
          </Button>
        )}
        <span className="hint audit-summary" role="status">
          {(kind === 'tokens' || kind === 'grants') && t(kind === 'tokens' ? 'adminAudit.activeTokens' : 'adminAudit.activeGrants')}
          {kind === 'jobs' ? summary : !!allBoundedRows?.length && <>
            <span className="audit-summary-full">{summary}</span>
            <span className="audit-summary-small">{t('adminAudit.snapshotShown', { matched: rows.length, shown: visibleRows.length })}</span>
          </>}
          {kind === 'jobs' && jobStatus !== jobStatusFilter && t('adminAudit.asyncStatusPaused')}
        </span>
      </div>
      {kind !== 'jobs' && snapshot.exact && (
        <div className="actions">
          <span className="hint">{t('adminAudit.exactMatch')}</span>
          <Button variant="ghost" onClick={() => updateSnapshot(kind, initialSnapshot)}>{t('adminAudit.clearRelation')}</Button>
        </div>
      )}
      {executionOptions}
      {kind === 'jobs' && finishedWindow && (
        <div className="audit-finished-window">
          <strong>
            {t('adminAudit.finishWindow')}
            <HelpTip label={t('adminAudit.preciseWindow')} content={t('adminAudit.windowHint', {
              from: finishedWindow.finishedFrom, to: finishedWindow.finishedTo,
            })} />
          </strong>
          <span className="audit-finished-times">
            <Timestamp value={finishedWindow.finishedFrom} relative={false} />
            <span>–</span>
            <Timestamp value={finishedWindow.finishedTo} relative={false} />
          </span>
          <Button variant="ghost" onClick={() => {
            if (generation) setPendingFilters({ entry: location.key, change: 'interval' });
            else changeJobFilters({ clearFinished: true });
          }}>
            {t('adminAudit.clearWindow')}
          </Button>
        </div>
      )}
    </div>
  );

  function renderDetail(detail: AuditRowDetail) {
    return (
      <div className="admin-audit-extra-body">
        <dl className="facts admin-audit-extra-facts">
          {detail.facts.map(fact => (
            <Fragment key={fact.id}>
              <dt>{fact.label}</dt>
              <dd>{fact.value}</dd>
            </Fragment>
          ))}
        </dl>
        {detail.actions.length > 0 && <div className="actions admin-audit-extra-actions">{detail.actions}</div>}
        <details className="audit-identifiers disclosure">
          <summary>{t('adminAudit.identifiers')}</summary>
          <dl className="facts admin-audit-extra-facts">
            {detail.identifiers.map(item => (
              <Fragment key={item.id}><dt>{item.label}</dt><dd>{item.value}</dd></Fragment>
            ))}
          </dl>
        </details>
      </div>
    );
  }

  function openExecution(id: string) {
    setSelectedId(id);
    setDrawerOpen(true);
  }

  return (
    <PageFrame
      className="audit-frame"
      layout="list"
      busy={activePending || activeFetching}
      flowControlsOnPhone
      heading={(
        <PageHeader
          title={t('nav.audit')}
          meta={t('adminAudit.scope')}
          help={t('adminAudit.scopeHint')}
          actions={(
            <RefreshButton
              loading={activeFetching}
              disabled={kind === 'jobs' && invalidJobs}
              label={t('common.refresh')}
              onClick={refreshAudit}
            />
          )}
        />
      )}
      tabs={(
        <TabBar
          ariaLabel={t('adminAudit.resourceType')}
          tabs={auditTabs}
          activeTab={kind}
          panelId="admin-audit-panel"
          idPrefix="admin-audit-tab"
          preserveScroll
          onSelect={nextKind => syncAuditParams({ kind: nextKind })}
        />
      )}
      filters={kind === 'jobs' && windowParam === 'invalid' ? (
        <Notice error>
          {t(searchParams.has('generation') ? 'adminAudit.invalidRegistration' : 'adminAudit.invalidWindow')}
          <Button onClick={clearFilters}>{t('adminAudit.resetWindow')}</Button>
        </Notice>
      ) : controls}
      dock={kind === 'jobs' && jobData && jobData.total > 0 && (
        <ExecutionPagination
          page={jobData.page}
          total={jobData.total}
          limit={limit}
          onPage={next => {
            setSelectedId('');
            const root = panel.current!;
            const scroll = root.closest<HTMLElement>('[data-page-scroll]')!;
            const top = scroll.scrollTop + root.getBoundingClientRect().top - scroll.getBoundingClientRect().top;
            scrollPositions.current.set('jobs', top);
            scroll.scrollTop = top;
            setPage(next);
          }}
          onLimit={next => {
            setPage(1);
            setLimit(next);
          }}
        />
      )}
    >
      <div ref={panel} id="admin-audit-panel" role="tabpanel" aria-labelledby={`admin-audit-tab-${kind}`} className="stack audit-results">
        {directoryEnabled && usersQuery.error && (
          <Notice error>{t('adminAudit.ownersLoadFailed')} {translateError(usersQuery.error, 'error.request_failed')}</Notice>
        )}
        {kind === 'jobs' && invalidDeviceInput && <Notice error>{t('error.device_id_invalid')}</Notice>}
        {activeError && (
          <RefreshError loading={activeFetching} onRetry={refreshAudit}>
            {deviceChanged ? t('error.device_changed') : rangeRejected
              ? t(generation ? 'adminAudit.registrationUnavailable' : 'adminAudit.windowUnavailable')
              : translateError(activeError, 'error.request_failed')}
            {(kind === 'jobs' ? jobData && jobData.total > 0 : !!allBoundedRows?.length) &&
              <LastRead at={activeQuery.dataUpdatedAt} />}
          </RefreshError>
        )}
        {activeQuery.isSuccess && !activePending && !(kind === 'jobs' && invalidJobs) && rows.length === 0 && (
          <EmptyState kind={hasActiveFilters ? 'search' : kind} compact
            title={t(hasActiveFilters ? 'adminAudit.noMatches' : 'adminAudit.empty')}>
            {selectedNameMissing && (
              <details key={userFilter} className="audit-owner-info">
                <summary>{t('adminAudit.identifiers')}</summary>
                <span>{t('adminAudit.ownerUserId')}</span>
                <CopyIdentifier value={userFilter} copyAria={t('adminAudit.copyIdentifier', { label: t('adminAudit.ownerUserId') })}
                  copyTitle={t('adminAudit.ownerUserId')} />
              </details>
            )}
          </EmptyState>
        )}

        {(activePending || visibleRows.length > 0) && (
          <div className="table-surface">
            <table className={`data-table audit-table audit-${kind}`} aria-busy={activePending}>
              <thead>
                <tr>
                  {columns.map(field => <th scope="col" key={field}>{columnLabel(field)}</th>)}
                  <th scope="col" className="admin-audit-expand-col">
                    <span className="sr-only">{t('common.details')}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {activePending && (
                  <tr className="audit-loading">
                    <td colSpan={columns.length + 1}><LoadingState /></td>
                  </tr>
                )}
                {visibleRows.map((row, index) => {
                  const execution = kind === 'jobs';
                  const rowKey = kind === 'devices' ? `devices:${row.ownerUserId}:${row.id}:${row.createdAt}`
                    : `${kind}:${row.ownerUserId}:${row.id}`;
                  const isExpanded = snapshot.expandedKey === rowKey;
                  const detailId = `audit-extra-${kind}-${index}`;
                  const detailLabel = t(execution ? 'adminAudit.executionDetails' : isExpanded ? 'adminAudit.collapseRow' : 'adminAudit.expandRow');
                  const DetailIcon = execution ? ChevronRight : isExpanded ? ChevronUp : ChevronDown;
                  return (
                    <Fragment key={rowKey}>
                      <tr
                        data-expanded={isExpanded || undefined}
                        data-current={execution && selectedId === row.id || undefined}
                        className={execution ? 'admin-call-row' : 'audit-resource-row'}
                        onClick={execution ? event => {
                          if (event.target instanceof Element && event.target.closest('a, button')) return;
                          event.currentTarget.querySelector<HTMLButtonElement>('.admin-audit-expand-btn')!.focus({ preventScroll: true });
                          openExecution(row.id);
                        } : undefined}
                      >
                        {columns.map(field => (
                          <td key={field} data-field={field} data-label={columnLabel(field)}
                            title={field === 'ownerDisplayName' ? owners.get(row.ownerUserId) : undefined}>
                            {renderCell(row, field)}
                          </td>
                        ))}
                        <td className="admin-audit-expand-cell">
                          <Button
                            variant="ghost"
                            className="admin-audit-expand-btn"
                            aria-haspopup={execution ? 'dialog' : undefined}
                            aria-expanded={execution ? undefined : isExpanded}
                            aria-controls={isExpanded ? detailId : undefined}
                            aria-label={detailLabel}
                            title={detailLabel}
                            onClick={() => {
                              if (kind === 'jobs') openExecution(row.id);
                              else updateSnapshot(kind, { ...snapshot, expandedKey: isExpanded ? null : rowKey });
                            }}
                          >
                            <DetailIcon className="icon" aria-hidden="true" />
                          </Button>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr id={detailId} className="admin-audit-extra">
                          <td colSpan={columns.length + 1}>{renderDetail(buildRowDetail(row))}</td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {kind !== 'jobs' && rows.length > visibleRows.length && (
          <div>
            <Button onClick={() => updateSnapshot(kind, { ...snapshot, visibleCount: snapshot.visibleCount + boundedAuditPageSize })}>
              {t('adminAudit.loadMore')}
            </Button>
          </div>
        )}
        <ConfirmDialog confirmation={filterConfirmation()} onCancel={() => setPendingFilters(null)} />
        {drawerOpen && selected && (
          <SideDrawer
            title={t('adminAudit.executionDetails')}
            onClose={() => setDrawerOpen(false)}
            heading={(
              <div className="admin-audit-heading">
                <strong>{owners.get(selected.ownerUserId)}</strong>
                <code>{selected.deviceId || t('execution.controlPlane')}</code>
                <code>{selected.toolName}</code>
                <span className="badge">{t(`dashboard.${selected.mode}`)}</span>
                <StatusBadge status={selected.status} />
                {selected.mode === 'sync' && <CallFlags call={selected} />}
              </div>
            )}
          >
            {() => (
              <>
                <p className="hint">{t('execution.metadataOnly')}</p>
                {renderDetail(buildRowDetail(selected))}
              </>
            )}
          </SideDrawer>
        )}
      </div>
    </PageFrame>
  );
}
