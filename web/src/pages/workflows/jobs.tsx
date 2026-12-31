import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowDown, ArrowUp, ChevronsUpDown, ChevronLeft, ChevronRight, Maximize2, Minimize2, X } from 'lucide-react';
import { startTransition, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate, useNavigationType, useSearchParams } from 'react-router';

import {
  CallFlags, executionMs, ExecutionPagination, ExecutionToolbar, normalizeDeviceFilterInput, readExecutionView, writeExecutionView,
  type ExecutionPage, type ExecutionRecord, type Job,
} from '@/components/execution/records';
import { isJobStatus, JOB_STATUSES, StatusBadge, type JobStatus } from '@/components/indicators/job-status';
import { ConfirmDialog, type Confirmation } from '@/components/overlays/confirm-dialog';
import { SideDrawer } from '@/components/overlays/side-drawer';
import { useToast } from '@/components/overlays/toast';
import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { EmptyState, LastRead, LoadError, LoadingState } from '@/components/page/state';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import { SearchInput } from '@/components/ui/search-input';
import { usePendingIds } from '@/hooks/use-pending-ids';
import { ApiProblemError, apiGet, apiPost, isAccessDenied, isReauthCancelled } from '@/lib/api';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { hasListEntry } from '@/lib/return-navigation';
import { SessionContext } from '@/lib/session-account';
import { formatJobDuration, formatTime, formatTimeFull } from '@/lib/time';
import {
  executionWarning, isActiveJob, JobDetailPanel, SyncCallDetailPanel, type JobDetail, type SyncCallDetail,
} from './job-detail';
import { mergeProgress } from './job-progress';

const WRAP_STORAGE_KEY = 'remote-mcp.jobs.wrap';

function readWrapPreference(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    return window.localStorage.getItem(WRAP_STORAGE_KEY) === '1';
  } catch {
    return false;
  }
}

function writeWrapPreference(wrap: boolean) {
  if (typeof window === 'undefined') return;
  try {
    window.localStorage.setItem(WRAP_STORAGE_KEY, wrap ? '1' : '0');
  } catch {
    // Ignore storage quota or privacy-mode errors.
  }
}

type StatusFilter = 'all' | 'active' | JobStatus;
type SortField = 'created' | 'duration';
type SortOrder = `${SortField}_${'asc' | 'desc'}`;
type Position = { page: number; limit: number; sort: SortOrder; query: string };
type SavedList = { position: Position; highlight: string; top: number; detailFilters?: string };
const initialPosition: Position = { page: 1, limit: 20, sort: 'created_desc', query: '' };
const listMemory = (key: string) => ['jobs', 'return', key] as const;

const statuses: StatusFilter[] = ['all', 'active', ...JOB_STATUSES];
const syncStatuses = new Set<StatusFilter>(['all', 'failed', 'succeeded', 'cancelled']);
const narrowLayout = typeof window !== 'undefined' ? window.matchMedia('(width < 68rem), (height < 37.5rem)') : null;

function Target({ record }: { record: ExecutionRecord }) {
  const { targetSummary, toolName } = record;
  if (!targetSummary) return <code title={toolName}>{toolName}</code>;
  const text = targetSummary.trim().replace(/\s*\r?\n\s*/g, ' ↵ ');
  // Only the redacted preview belongs in the list. Preserve the executable and the distinguishing suffix.
  const separator = toolName === 'run_command' ? text.search(/\s/) : -1;
  const prefix = separator < 0 ? '' : text.slice(0, separator);
  const tail = text.slice(separator + 1).trimStart();
  return (
    <>
      <code title={toolName}>{toolName}</code>
      <code className="job-list-item-target" title={targetSummary}>
        {prefix && <bdi className="jobs-command">{prefix}</bdi>}
        {tail && <span className="jobs-tail"><bdi>{tail}</bdi></span>}
      </code>
    </>
  );
}

function JobRow({ item, selected, opensDrawer, onSelect }: {
  item: ExecutionRecord;
  selected: boolean;
  opensDrawer: boolean;
  onSelect: () => void;
}) {
  const { t } = useI18n();
  const duration = item.mode === 'sync' ? item.durationMs : executionMs(item);
  const created = formatTime(item.createdAt);
  const error = item.exitCode !== undefined && item.exitCode !== 0
    ? `${t('jobs.exitCode')} ${item.exitCode}` : item.errorCode;
  return (
    <button
      type="button"
      className="job-list-item jobs-columns"
      aria-current={selected ? 'true' : undefined}
      aria-haspopup={opensDrawer ? 'dialog' : undefined}
      onClick={onSelect}
    >
      <time dateTime={item.createdAt} title={formatTimeFull(item.createdAt)}>
        <span>{created.slice(0, 10)}</span> {created.slice(11)}
      </time>
      <code className="job-device" title={item.deviceId}>{item.deviceId || t('execution.controlPlane')}</code>
      <span className="job-target"><Target record={item} /></span>
      <span className="job-mode">{t(`dashboard.${item.mode}`)}</span>
      <span className="job-result">
        <StatusBadge status={item.status} />
        {error && <small title={error}>{error}</small>}
        {item.mode === 'sync' && (item.truncated || item.redacted) && (
          <span className="job-flags"><CallFlags call={item} /></span>
        )}
      </span>
      <span className="job-duration">{duration === undefined ? '—' : formatJobDuration(duration)}</span>
      <ChevronRight className="icon job-arrow" aria-hidden="true" />
    </button>
  );
}

export function JobsPage() {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const { devices } = useContext(SessionContext)!;
  const queryClient = useQueryClient();
  const location = useLocation();
  const navigationType = useNavigationType();
  const navigate = useNavigate();
  const [urlParams, setParams] = useSearchParams();
  const memoryKey: string = typeof location.state?.listSourceKey === 'string' ? location.state.listSourceKey : location.key;
  const saved = useMemo(() => queryClient.getQueryData<SavedList>(listMemory(memoryKey)), [queryClient, memoryKey]);
  // A split view can change filters while the list's history entry sits behind the detail.
  const restoredFilters = navigationType === 'POP' && saved?.detailFilters !== undefined && saved.detailFilters !== urlParams.toString()
    ? saved.detailFilters : null;
  const params = restoredFilters === null ? urlParams : new URLSearchParams(restoredFilters);
  const view = readExecutionView(params, 'all');
  const rawStatus = params.get('status');
  const status: StatusFilter = rawStatus === 'active' || rawStatus && isJobStatus(rawStatus) ? rawStatus : 'all';
  const inactiveStatus = view.mode === 'sync' && !syncStatuses.has(status);
  const effectiveStatus = inactiveStatus ? 'all' : status;
  const rawDevice = params.get('device') ?? '';
  const { normalized: device, valid } = normalizeDeviceFilterInput(rawDevice);
  const [deviceInput, setDeviceInput] = useState(rawDevice);
  const [position, setPosition] = useState(saved ? saved.position : initialPosition);
  const { page, limit, sort, query } = position;
  const [keyword, setKeyword] = useState(query);
  const [narrow, setNarrow] = useState(() => narrowLayout?.matches ?? false);
  const [wide, setWide] = useState(false);
  const [edge, setEdge] = useState<'first' | 'last'>();
  const [highlight, setHighlight] = useState(saved ? saved.highlight : '');
  const [confirmJobId, setConfirmJobId] = useState<string>();
  const [wrapLines, setWrapLines] = useState(readWrapPreference);
  const { has: isCancelling, any: cancelling, begin: beginCancel, end: endCancel } = usePendingIds();
  const listRef = useRef<HTMLDivElement>(null);
  const scrollTop = useRef(0);
  const restoreList = useRef(saved);
  const restoreFocus = useRef(false);
  const job = params.get('job');
  const call = params.get('call');
  const selectedJob = view.mode !== 'sync' && job?.startsWith('job_') ? job : null;
  const selectedCall = view.mode !== 'async' && !selectedJob && call?.startsWith('call_') ? call : null;
  const selected = selectedJob || selectedCall;
  const fromList = Boolean(selected && hasListEntry(location));
  const [direct, setDirect] = useState(Boolean(selected && !fromList));
  const anchor = edge ? '' : selected || highlight;
  const [entry, setEntry] = useState(memoryKey);
  if (entry !== memoryKey) {
    setEntry(memoryKey);
    // POP can change the entry without unmounting this route. Restore before starting any reads.
    if (navigationType === 'POP' || (navigationType === 'PUSH' && !selected)) {
      const restored = saved ? saved.position : initialPosition;
      setPosition(restored);
      setKeyword(restored.query);
      setDeviceInput(rawDevice);
      setHighlight(saved ? saved.highlight : '');
      setEdge(undefined);
      setWide(false);
      setDirect(Boolean(selected && !fromList));
    }
  }

  useLayoutEffect(() => {
    if (restoredFilters !== null) {
      setParams(restoredFilters, { replace: true, state: { ...location.state, listSourceKey: memoryKey } });
    }
  }, [restoredFilters, location.state, memoryKey, setParams]);

  // Build edits from the browser URL. A second action can arrive before the router renders the previous one.
  const updateUrl = useCallback((next: URLSearchParams) => {
    const state = { ...location.state };
    if (!next.has('job') && !next.has('call')) delete state.listEntryKey;
    setParams(next, { replace: true, state });
  }, [location.state, setParams]);

  const changeFilters = useCallback((next: URLSearchParams) => {
    // Reset pagination in the same transition as the URL so page one never reads the previous filters.
    startTransition(() => {
      setDeviceInput(next.get('device') ?? '');
      setDirect(false);
      setHighlight('');
      setEdge(undefined);
      setPosition(current => ({ ...current, page: 1 }));
      updateUrl(next);
    });
  }, [updateUrl]);

  useEffect(() => {
    if (!narrowLayout) return;
    const resize = (event: MediaQueryListEvent) => setNarrow(event.matches);
    narrowLayout.addEventListener('change', resize);
    return () => narrowLayout.removeEventListener('change', resize);
  }, []);

  useEffect(() => {
    if (keyword.trim() === query) return;
    const timer = window.setTimeout(() => {
      setDirect(false);
      setHighlight('');
      setEdge(undefined);
      setPosition(current => ({ ...current, page: 1, query: keyword.trim() }));
    }, keyword.trim() ? 200 : 0);
    return () => window.clearTimeout(timer);
  }, [keyword, query]);

  useEffect(() => {
    setDeviceInput(rawDevice);
  }, [rawDevice]);

  useEffect(() => {
    if (deviceInput === rawDevice) return;
    const timer = window.setTimeout(() => {
      const next = new URLSearchParams(window.location.search);
      if (deviceInput.trim()) next.set('device', deviceInput.trim());
      else next.delete('device');
      changeFilters(next);
    }, 250);
    return () => window.clearTimeout(timer);
  }, [changeFilters, deviceInput, rawDevice]);

  const request = new URLSearchParams({ page: String(page), limit: String(limit), sort });
  writeExecutionView(request, { mode: view.mode, includeHub: view.mode !== 'async' && view.includeHub });
  if (effectiveStatus !== 'all') {
    request.set('status', effectiveStatus === 'active' ? 'pending_approval,queued,running,orphaned' : effectiveStatus);
  }
  if (device) request.set('device', device);
  if (query) request.set('q', query);
  const scope = request.toString();
  if (anchor) request.set('anchor', anchor);
  const list = useQuery({
    queryKey: queryKeys.jobs(scope, anchor),
    enabled: valid,
    staleTime: 0,
    queryFn: ({ signal }) => apiGet<ExecutionPage>(`/api/jobs?${request}`, signal),
    // Selecting a row in the same scope does not invalidate its siblings.
    placeholderData: (previous, previousQuery) => previous && previousQuery?.state.status === 'success' && previousQuery.queryKey[1] === scope &&
      previous.jobs.some(item => item.id === anchor) ? previous : undefined,
  });
  const denied = isAccessDenied(list.error);
  // A cached page from an earlier visit must not flash before its permissions are checked.
  const [checking, setChecking] = useState(() => typeof window !== 'undefined' && list.data !== undefined);
  useLayoutEffect(() => {
    if (checking && list.isFetchedAfterMount && list.isSuccess) setChecking(false);
  }, [checking, list.isFetchedAfterMount, list.isSuccess]);
  const pendingSearch = keyword.trim() !== query || deviceInput !== rawDevice;
  const loading = pendingSearch || (valid && (list.isPending || (checking && list.isFetching)));
  const inScope = valid && !denied && !checking && !pendingSearch;
  const data = inScope && !(list.error && list.data?.total === 0) ? list.data : undefined;
  // Only the last page shown on this visit can bridge a filter change. Never reuse it on rejection or re-entry.
  const [lastPage, setLastPage] = useState<{ data: ExecutionPage; limit: number }>();
  const updating = loading && valid && !checking && !list.error && lastPage !== undefined && lastPage.data.total > 0;
  if (!updating && lastPage?.data !== data) setLastPage(data && { data, limit });
  const visible = updating ? lastPage.data : data;
  const visibleLimit = updating ? lastPage.limit : limit;
  const index = visible ? visible.jobs.findIndex(item => item.id === anchor) : -1;
  const item = visible?.jobs[index];
  const showDetail = Boolean(selected && (inScope || updating) && (direct || item || edge));
  const jobId = showDetail && !edge ? selectedJob : null;
  const callId = showDetail && !edge ? selectedCall : null;

  const callQuery = useQuery({
    queryKey: queryKeys.jobDetail(callId || ''),
    enabled: Boolean(callId),
    staleTime: 0,
    queryFn: ({ signal }) => apiGet<SyncCallDetail>(`/api/jobs/calls/${encodeURIComponent(callId!)}`, signal),
  });
  const detailKey = queryKeys.jobDetail(jobId || '');
  const detailQuery = useQuery({
    queryKey: detailKey,
    enabled: Boolean(jobId),
    staleTime: 0,
    queryFn: async ({ signal }) => {
      const previous = queryClient.getQueryData<JobDetail>(detailKey);
      const progress = new URLSearchParams({ since_seq: String(previous?.lastSeq ?? 0) });
      if (previous?.streamGeneration) progress.set('stream_generation', previous.streamGeneration);
      const update = await apiGet<JobDetail>(`/api/jobs/${encodeURIComponent(jobId!)}?${progress}`, signal);
      return mergeProgress(previous, update);
    },
  });
  const detail = detailQuery.isFetchedAfterMount ? detailQuery.data : undefined;
  const detailError = callId ? callQuery.error : detailQuery.error;
  const unavailable = isAccessDenied(detailError) || detailError instanceof ApiProblemError && detailError.status === 404;

  // Save navigation only, never server rows or output. A resource denial clears this cache with the jobs.
  useLayoutEffect(() => {
    if (denied || edge) return;
    const key = listMemory(memoryKey);
    queryClient.setQueryData<SavedList>(key, { position, highlight: anchor, top: scrollTop.current });
    return () => {
      // React may resize the list before cleanup. Only update an entry that has not been revoked.
      queryClient.setQueryData<SavedList>(key, previous => previous && { ...previous, top: scrollTop.current });
    };
  }, [queryClient, memoryKey, position, anchor, denied, edge]);
  useLayoutEffect(() => {
    restoreList.current = saved;
  }, [saved]);
  useLayoutEffect(() => {
    if (!fromList || !item || updating) return;
    const filters = new URLSearchParams(location.search);
    filters.delete('job');
    filters.delete('call');
    queryClient.setQueryData<SavedList>(listMemory(location.state.listEntryKey), previous => ({
      position, highlight: item.id, top: previous ? previous.top : 0, detailFilters: filters.toString(),
    }));
  }, [queryClient, fromList, item, location.search, location.state, position, updating]);

  const select = useCallback((record: ExecutionRecord) => {
    const next = new URLSearchParams(window.location.search);
    const opening = !next.has('job') && !next.has('call');
    next.delete('job');
    next.delete('call');
    next.set(record.mode === 'sync' ? 'call' : 'job', record.id);
    setDirect(false);
    setEdge(undefined);
    if (opening) {
      scrollTop.current = listRef.current!.scrollTop;
      const state = { ...location.state, listEntryKey: memoryKey };
      delete state.listSourceKey;
      setParams(next, { state });
    } else updateUrl(next);
  }, [memoryKey, location.state, setParams, updateUrl]);

  const clearSelection = useCallback(() => {
    const next = new URLSearchParams(window.location.search);
    next.delete('job');
    next.delete('call');
    setHighlight(item ? item.id : '');
    restoreFocus.current = Boolean(item);
    setEdge(undefined);
    setDirect(false);
    setWide(false);
    updateUrl(next);
  }, [item, updateUrl]);

  function close() {
    if (hasListEntry(location)) void navigate(-1);
    else clearSelection();
  }

  useLayoutEffect(() => {
    // A cached page can predate an insertion. Resolve the boundary against a fresh read.
    if (!data || list.isPlaceholderData || list.isFetching || list.error) return;
    if (edge) {
      const next = data.jobs.at(edge === 'first' ? 0 : -1);
      if (next) select(next);
      else clearSelection();
    } else if (!item && !direct && selected) {
      clearSelection();
    }
  }, [data, list.isPlaceholderData, list.isFetching, list.error, item, direct, selected, edge, clearSelection, select]);

  useLayoutEffect(() => {
    if (!data || !listRef.current) return;
    const restored = restoreList.current;
    restoreList.current = undefined;
    if (restored) listRef.current.scrollTop = restored.top;
    const row = listRef.current.querySelector<HTMLButtonElement>('[aria-current="true"]');
    if (row) {
      // After dismissal, later reading can move away from the highlighted row.
      const returningFromDetail = restoreFocus.current || restored?.detailFilters !== undefined;
      if (selected || returningFromDetail) row.scrollIntoView({ block: 'nearest' });
      if (!selected && (restored || returningFromDetail)) {
        const bounds = listRef.current.getBoundingClientRect();
        const rect = row.getBoundingClientRect();
        if (returningFromDetail || (rect.top >= bounds.top && rect.bottom <= bounds.bottom)) row.focus({ preventScroll: true });
      }
    } else if (!edge && !restored) {
      listRef.current.scrollTop = 0;
    }
    restoreFocus.current = false;
    scrollTop.current = listRef.current.scrollTop;
  }, [memoryKey, scope, index, selected, edge, narrow, wide, Boolean(data), Boolean(list.error)]);

  const { mutate: cancelJob } = useMutation({
    mutationFn: (id: string) => apiPost<{ job: Job }>(`/api/jobs/${encodeURIComponent(id)}/cancel`, undefined, { userConfirmed: true }),
    onSuccess: ({ job }) => {
      const { status } = job;
      const warning = executionWarning(job);
      if (warning) {
        notify({ tone: 'warning', text: t(warning) });
      } else if (status === 'cancelled') {
        notify({ tone: 'success', text: t('jobs.cancelled') });
      } else {
        notify({
          tone: 'warning',
          text: t(isActiveJob(job) ? 'jobs.cancelUnconfirmed' : 'jobs.cancelAlreadyFinished', {
            status: t(`jobs.status.${status}`),
          }),
        });
      }
    },
    onError: error => {
      if (isReauthCancelled(error)) return;
      notify({ tone: 'error', text: translateError(error, 'jobs.cancelFailed') });
    },
    onSettled: async (_result, _error, id) => {
      try {
        await Promise.all([
          queryClient.invalidateQueries({ queryKey: ['jobs'] }),
          queryClient.invalidateQueries({ queryKey: queryKeys.jobDetail(id) }),
        ]);
      } finally {
        endCancel(id);
      }
    },
  });

  const confirmingJob = !updating && jobId && jobId === confirmJobId && detail && !detailError && isActiveJob(detail.job)
    ? detail.job : undefined;
  useEffect(() => {
    if (confirmJobId && !confirmingJob) setConfirmJobId(undefined);
  }, [confirmJobId, confirmingJob]);

  const confirmation: Confirmation | null = confirmingJob ? {
    title: t('jobs.cancelTitle'),
    body: t('jobs.cancelBody', {
      device: confirmingJob.deviceId, tool: confirmingJob.toolName, created: formatTime(confirmingJob.createdAt),
    }),
    action: t('jobs.cancel'),
    onAccept: () => { if (beginCancel(confirmingJob.id)) cancelJob(confirmingJob.id); },
  } : null;

  function changePage(next: number, selectEdge?: 'first' | 'last') {
    if (next === data?.page) return;
    setDirect(false);
    setHighlight('');
    setPosition({ ...position, page: next });
    setEdge(selectEdge);
  }

  function move(delta: -1 | 1) {
    if (!data || index < 0) return;
    const next = data.jobs[index + delta];
    if (next) select(next);
    else changePage(data.page + delta, delta === 1 ? 'first' : 'last');
  }

  function refresh() {
    void list.refetch();
    if (jobId) void detailQuery.refetch({ cancelRefetch: false });
    if (callId) void callQuery.refetch();
  }

  function sortControl(field: SortField) {
    const active = sort.startsWith(field);
    const desc = sort.endsWith('desc');
    const Icon = active ? desc ? ArrowDown : ArrowUp : ChevronsUpDown;
    const label = t(field === 'created' ? 'jobs.createdColumn' : 'jobs.durationColumn');
    return (
      <Button
        variant="ghost"
        aria-pressed={active}
        aria-label={active ? `${label} · ${t(desc ? 'jobs.descending' : 'jobs.ascending')}` : label}
        onClick={() => {
          setHighlight('');
          setEdge(undefined);
          setPosition({ ...position, page: 1, sort: `${field}_${active && desc ? 'asc' : 'desc'}` });
        }}
      >
        {label}<Icon className="icon" aria-hidden="true" />
      </Button>
    );
  }

  const filtered = Boolean(device || query) || effectiveStatus !== 'all' || view.mode !== 'all';
  const toolbar = (
    <ExecutionToolbar
      view={view}
      onChange={nextView => {
        if (view.mode === nextView.mode && view.includeHub === nextView.includeHub) return;
        const next = new URLSearchParams(window.location.search);
        writeExecutionView(next, nextView);
        if (nextView.mode === 'sync') next.delete('job');
        if (nextView.mode === 'async') next.delete('call');
        changeFilters(next);
      }}
      device={{
        value: devices.length > 0 && valid ? device : deviceInput, choices: devices, onInput: setDeviceInput,
        clearLabel: t('jobs.removeDevice', { device: deviceInput }),
      }}
      status={{
        value: status, label: t('jobs.statusFilterLabel'),
        options: statuses.map(value => {
          const disabled = view.mode === 'sync' && !syncStatuses.has(value);
          const label = value === 'all' ? t('jobs.filterAll') : value === 'active' ? t('jobs.filterActive') : t(`jobs.status.${value}`);
          return { value, disabled, label: disabled ? t('jobs.asyncOnly', { status: label }) : label };
        }),
      }}
      onApply={({ device, status, includeHub }) => {
        const next = new URLSearchParams(window.location.search);
        if (device) next.set('device', device);
        else next.delete('device');
        if (status === 'all') next.delete('status');
        else next.set('status', status);
        if (includeHub) next.set('includeHub', 'true');
        else next.delete('includeHub');
        changeFilters(next);
      }}
      search={(
        <SearchInput value={keyword} onChange={setKeyword} label={t('jobs.searchLabel')}
          placeholder={t('jobs.searchHint')} clearLabel={t('jobs.clearQuery')} controlsId="jobs-list" />
      )}
    />
  );

  const ordinal = visible && item ? (visible.page - 1) * visibleLimit + index + 1 : 0;
  const navigation = (
    <div className="jobs-navigation">
      <Button variant="ghost" aria-label={t('jobs.previousRecord')} title={t('jobs.previousRecord')}
        disabled={ordinal <= 1} onClick={() => move(-1)}><ChevronLeft className="icon" /></Button>
      <span>{ordinal ? `${ordinal} / ${visible!.total}` : '—'}</span>
      <Button variant="ghost" aria-label={t('jobs.nextRecord')} title={t('jobs.nextRecord')}
        disabled={!ordinal || ordinal === visible?.total} onClick={() => move(1)}><ChevronRight className="icon" /></Button>
      {!narrow && <>
        <Button variant="ghost" aria-label={t(wide ? 'jobs.narrow' : 'jobs.widen')} title={t(wide ? 'jobs.narrow' : 'jobs.widen')}
          onClick={() => setWide(!wide)}>{wide ? <Minimize2 className="icon" /> : <Maximize2 className="icon" />}</Button>
        <Button variant="ghost" aria-label={t('jobs.close')} title={t('jobs.close')} onClick={close}><X className="icon" /></Button>
      </>}
    </div>
  );
  const onToggleWrap = useCallback(() => {
    writeWrapPreference(!wrapLines);
    setWrapLines(!wrapLines);
  }, [wrapLines]);
  const listFailure = valid && !loading && list.error && (
    <LoadError disabled={list.isFetching} onRetry={refresh}>
      {translateError(list.error, 'jobs.loadFailed')}
      {data && <LastRead at={list.dataUpdatedAt} />}
    </LoadError>
  );
  const panel = (
    <>
      {direct && data && !item && !detailError && <Notice info>{t('jobs.outside')}</Notice>}
      {edge ? (
        listFailure || <LoadingState variant="detail" className="jobs-detail-loading" label={t('jobs.loading')} />
      ) : jobId ? (
        <JobDetailPanel
          key={jobId}
          summary={!unavailable && item?.mode === 'async' ? item : undefined}
          detail={unavailable ? undefined : detail}
          detailError={detailQuery.error}
          updatedAt={detailQuery.dataUpdatedAt}
          refreshing={detailQuery.isFetching}
          cancelling={isCancelling(jobId)}
          wrapLines={wrapLines}
          onToggleWrap={onToggleWrap}
          onRetry={() => void detailQuery.refetch({ cancelRefetch: false })}
          onRequestCancel={setConfirmJobId}
        />
      ) : callId && (
        <SyncCallDetailPanel
          key={callId}
          summary={!unavailable && item?.mode === 'sync' ? item : undefined}
          detail={unavailable || !callQuery.isFetchedAfterMount ? undefined : callQuery.data}
          detailError={callQuery.error}
          updatedAt={callQuery.dataUpdatedAt}
          refreshing={callQuery.isFetching}
          wrapLines={wrapLines}
          onToggleWrap={onToggleWrap}
          onRetry={() => void callQuery.refetch({ cancelRefetch: false })}
        />
      )}
    </>
  );
  const busy = pendingSearch || list.isFetching || callQuery.isFetching || detailQuery.isFetching;
  return (
    <>
      <PageFrame
        layout="workspace"
        className="jobs-page"
        busy={busy}
        heading={(
          <PageHeader
            title={t('nav.jobs')}
            help={t('jobs.help')}
            actions={<RefreshButton loading={busy}
              disabled={cancelling || !valid} label={t('common.refresh')} onClick={refresh} />}
          />
        )}
        filters={toolbar}
      >
        {!valid && !pendingSearch && <Notice error>{t('error.device_id_invalid')}</Notice>}
        {(!edge || !showDetail) && listFailure}
        <div className="jobs-layout" data-split={showDetail && !narrow || undefined} data-wide={wide && showDetail && !narrow || undefined}>
          <div className="jobs-list-panel">
            <div className="jobs-columns jobs-table-head" role="group" aria-label={t('jobs.sortBy')}>
              <span className="jobs-sort-label">{t('jobs.sortBy')}</span>
              {sortControl('created')}
              <span>{t('jobs.device')}</span>
              <span className="job-target"><span>{t('jobs.tool')}</span><span>{t('execution.targetSummary')}</span></span>
              <span>{t('jobs.modeColumn')}</span>
              <span>{t('jobs.outcomeColumn')}</span>
              {sortControl('duration')}
            </div>
            {updating && <span role="status" className="jobs-updating loading-delay">{t('jobs.loading')}</span>}
            <div className="jobs-results" inert={updating}>
              <div id="jobs-list" ref={listRef}
                onScroll={event => { scrollTop.current = event.currentTarget.scrollTop; }}>
                {loading && !updating && <LoadingState className="jobs-placeholder" label={t('jobs.loading')} />}
                {visible?.total === 0 && !(showDetail && detailError) && (
                  <EmptyState compact kind={filtered ? 'search' : 'jobs'} title={t(filtered ? 'jobs.noMatches' : 'jobs.empty')} />
                )}
                {visible && visible.jobs.map(record => (
                  <JobRow key={record.id} item={record} selected={record.id === anchor}
                    opensDrawer={narrow} onSelect={() => select(record)} />
                ))}
              </div>
              {visible && visible.total > 0 && <ExecutionPagination
                page={visible.page} total={visible.total} limit={visibleLimit}
                onPage={next => changePage(next, selected ? 'first' : undefined)}
                onLimit={next => {
                  setHighlight('');
                  setEdge(undefined);
                  setPosition({ ...position, limit: next, page: 1 });
                }}
              />}
            </div>
          </div>
          {showDetail && (narrow ? (
            <SideDrawer title={t(selectedCall ? 'execution.details' : 'jobs.details')} heading={navigation} onClose={close}>
              {() => panel}
            </SideDrawer>
          ) : <aside className="jobs-inspector" inert={updating}>{navigation}{panel}</aside>)}
        </div>
      </PageFrame>
      <ConfirmDialog confirmation={confirmation} onCancel={() => setConfirmJobId(undefined)} />
    </>
  );
}
