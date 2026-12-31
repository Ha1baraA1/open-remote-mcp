import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, ChevronRight } from 'lucide-react';
import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Link, type Location, useLocation, useNavigate, useSearchParams } from 'react-router';

import { TimeoutBadge, timeoutMessages } from '@/components/indicators/approval-timeout';
import { StatusBadge, type JobStatus } from '@/components/indicators/job-status';
import { Timestamp, useSecondsClock } from '@/components/indicators/timestamp';
import { SideDrawer } from '@/components/overlays/side-drawer';
import { useToast } from '@/components/overlays/toast';
import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { EmptyState, LastRead, LoadError, LoadingState } from '@/components/page/state';
import { TabBar } from '@/components/page/tab-bar';
import { Button } from '@/components/ui/button';
import { CopyButton } from '@/components/ui/copy-button';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import { SearchInput } from '@/components/ui/search-input';
import { useResourceList } from '@/hooks/use-resource-list';
import { ApiProblemError, apiGet, apiPost, isAccessDenied, isReauthCancelled, refreshPassively } from '@/lib/api';
import { approvalHistoryUrl, type ApprovalReasonCode, type ApprovalResult } from '@/lib/approval';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { hasListEntry, rememberLocation } from '@/lib/return-navigation';
import { formatJobDuration } from '@/lib/time';
import { ApprovalArguments, approvalPreview, approvalTarget } from './approval-arguments';

type ApprovalSummary = {
  id: string;
  mode: 'sync' | 'async';
  deviceId: string;
  toolName: string;
  clientId: string;
  reasonCode: ApprovalReasonCode;
  onTimeout: keyof typeof timeoutMessages;
};
type Approval = ApprovalSummary & {
  clientName: string;
  ownerDisplayName: string;
  ownerUserId: string;
  expiresAt: string;
  arguments: string;
  credentialBound?: boolean;
  scope?: {
    workspace: string;
    allowedRootsSha256: string;
    allowedRootCount: number;
    platform: string;
  };
} & ({ argumentsTruncated: true; argumentsBytes: number } | { argumentsTruncated?: false });
type Decision = 'approve' | 'deny';
type Review = Approval & { preview: ReturnType<typeof approvalPreview> };
type ApprovalRecord = ApprovalSummary & ApprovalResult & {
  requestId: string;
  createdAt: string;
  humanTimeoutSeconds: number;
  humanStartedAt?: string;
  upstreamName: string;
  model: string;
  modelDecision: '' | Decision | 'escalate';
  decidedBy: string;
  resolvedAt: string;
  executionId: string;
  executionStatus: JobStatus | '';
};
type HistoryPage = { items: ApprovalRecord[]; nextCursor?: string };

function markExecutionOrigin(location: Location, id: string | null) {
  const current = window.history.state;
  if ((current?.key ?? 'default') !== location.key) return;
  const next = { ...current };
  if (id) next.approvalOrigin = id;
  else delete next.approvalOrigin;
  // Keep the router key and its in-memory filters. replaceState clears the Navigation API entry metadata.
  window.history.replaceState(next, '');
  rememberLocation(location);
}

function ExecutionLink({ id, to, returnTo, label }: { id: string; to: string; returnTo: string; label: string }) {
  const location = useLocation();
  const link = useRef<HTMLAnchorElement>(null);
  useEffect(() => {
    if (window.history.state?.approvalOrigin !== id) return;
    // The drawer's native dialog takes initial focus when it opens.
    const frame = requestAnimationFrame(() => {
      if (window.history.state?.approvalOrigin !== id) return;
      link.current?.focus();
      markExecutionOrigin(location, null);
    });
    return () => cancelAnimationFrame(frame);
  }, [id, location]);

  return (
    <Link
      ref={link}
      to={to}
      state={{ returnTo }}
      onClick={event => {
        if (event.button === 0 && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) {
          markExecutionOrigin(location, id);
        }
      }}
    >
      {label}
    </Link>
  );
}

function HistoryDetail({ record, returnTo }: { record: ApprovalRecord; returnTo: string }) {
  const { t } = useI18n();
  const modelEnd = record.humanStartedAt ?? record.resolvedAt;
  const execution = record.mode === 'sync'
    ? `/jobs?mode=sync&call=${encodeURIComponent(record.executionId)}`
    : `/jobs?job=${encodeURIComponent(record.executionId)}`;
  return (
    <section className="approval-history">
      <div className="card-heading">
        <h2><code>{record.deviceId}</code> · <code>{record.toolName}</code></h2>
        <span className="badge info">{t(`approvals.${record.mode}`)}</span>
      </div>
      <dl className="facts">
        <dt>{t('approvals.result')}</dt>
        <dd><span className={record.outcome === 'approved' ? 'badge success' : 'badge'}>{t(`approvals.outcome.${record.outcome}`)}</span></dd>
        <dt>{t('approvals.executionStatus')}</dt>
        <dd className="approval-related">
          {record.executionStatus ? <>
            <StatusBadge status={record.executionStatus} />
            <ExecutionLink id={record.id} to={execution} returnTo={returnTo} label={t('approvals.viewExecution')} />
          </> : t('approvals.noExecution')}
        </dd>
        {record.upstreamName && <><dt>{t('upstreams.name')}</dt><dd>{record.upstreamName}</dd></>}
        {record.model && <><dt>{t('upstreams.model')}</dt><dd>{record.model}</dd></>}
        {record.modelDecision && <><dt>{t('approvals.modelDecision')}</dt><dd>{t(`approvals.model.${record.modelDecision}`)}</dd></>}
        {record.model && (record.modelDecision || record.humanStartedAt) && record.reasonCode !== 'interrupted' && <>
          <dt>{t('approvals.modelDuration')}</dt><dd>{formatJobDuration(Date.parse(modelEnd) - Date.parse(record.createdAt))}</dd>
        </>}
        {record.reasonCode && <><dt>{t('approvals.reason')}</dt><dd>{t(`approvals.reason.${record.reasonCode}`)}</dd></>}
        {record.source && <>
          <dt>{t('approvals.source')}</dt>
          <dd>{t(`approvals.source.${record.source}`)} {record.decidedBy && <code>{record.decidedBy}</code>}</dd>
        </>}
        <dt>{t('approvals.resolvedAt')}</dt><dd><Timestamp value={record.resolvedAt} relative={false} /></dd>
        <dt>{t('approvals.id')}</dt><dd><code>{record.id}</code></dd>
        <dt>{t('grants.clientId')}</dt><dd><code>{record.clientId}</code></dd>
        {record.requestId && <><dt>{t('execution.requestId')}</dt><dd><code>{record.requestId}</code></dd></>}
        <dt>{t('adminAudit.createdAt')}</dt><dd><Timestamp value={record.createdAt} relative={false} /></dd>
        {record.humanStartedAt && <>
          <dt>{t('approvals.humanStartedAt')}</dt><dd><Timestamp value={record.humanStartedAt} relative={false} /></dd>
          <dt>{t('approvals.humanTimeout')}</dt>
          <dd>{t('jobs.seconds', { seconds: record.humanTimeoutSeconds })} <TimeoutBadge action={record.onTimeout} /></dd>
        </>}
      </dl>
    </section>
  );
}

// Reloading a deep link or fetching a newer page can move the selected record outside the loaded rows.
function ReviewById({ id, returnTo }: { id: string; returnTo: string }) {
  const { t, translateError } = useI18n();
  const lookup = useQuery({
    queryKey: [...queryKeys.approvals, 'review', id],
    queryFn: ({ signal }) => apiGet<HistoryPage>(`/api/approvals/history?id=${encodeURIComponent(id)}`, signal),
    staleTime: 0,
    gcTime: 0,
  });
  const record = isAccessDenied(lookup.error) ? undefined : lookup.data?.items.find(item => item.id === id);
  return (
    <div aria-busy={lookup.isFetching}>
      {lookup.error && <LoadError disabled={lookup.isFetching} onRetry={() => void lookup.refetch()}>
        {translateError(lookup.error, 'approvals.refreshFailed')}
        {record && <LastRead at={lookup.dataUpdatedAt} />}
      </LoadError>}
      {lookup.isPending && <LoadingState label={t('approvals.loading')} variant="detail" />}
      {record && <HistoryDetail record={record} returnTo={returnTo} />}
      {lookup.isSuccess && !record && <Notice warning>{t('approvals.historyUnavailable')}</Notice>}
    </div>
  );
}

function HistoryList({ pages, returnTo }: { pages: HistoryPage[]; returnTo: string }) {
  const { t } = useI18n();
  const location = useLocation();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const activeId = params.get('review');
  const rows = pages.flatMap(page => page.items);
  const active = rows.find(item => item.id === activeId);
  const selectedRow = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    selectedRow.current?.focus({ preventScroll: true });
    selectedRow.current?.scrollIntoView({ block: 'nearest' });
  }, [activeId]);
  useEffect(() => {
    if (activeId) return;
    // The shell restores the previous pixel offset first. Newer reviews may have moved the focused row.
    const frame = requestAnimationFrame(() => {
      const row = document.activeElement;
      if (row?.matches('.approval-history-row')) row.scrollIntoView({ block: 'nearest' });
    });
    return () => cancelAnimationFrame(frame);
  }, [activeId]);
  function closeReview() {
    if (hasListEntry(location)) void navigate(-1);
    else setParams({ view: 'history' }, { replace: true, state: location.state });
  }
  return (
    <div className="approval-history-list">
      <div className="approval-history-head" aria-hidden="true">
        <span>{t('approvals.resolvedAt')}</span>
        <span>{t('jobs.device')}</span>
        <span>{t('jobs.tool')}</span>
        <span>{t('approvals.result')}</span>
        <span>{t('approvals.source')}</span>
        <span>{t('approvals.executionStatus')}</span>
      </div>
      {rows.map(record => (
        <button
          key={record.id}
          type="button"
          className="approval-history-row"
          aria-haspopup="dialog"
          aria-current={record === active || undefined}
          ref={record === active ? selectedRow : null}
          onClick={() => setParams({ view: 'history', review: record.id }, {
            state: { ...location.state, listEntryKey: location.key },
          })}
        >
          <Timestamp value={record.resolvedAt} relative={false} />
          <code title={record.deviceId}>{record.deviceId}</code>
          <code title={record.toolName}>{record.toolName}</code>
          <span className={record.outcome === 'approved' ? 'badge success' : 'badge'}>
            <span className="sr-only">{t('approvals.result')} </span>{t(`approvals.outcome.${record.outcome}`)}
          </span>
          <span className="approval-source">{record.source ? t(`approvals.source.${record.source}`) : '—'}</span>
          <span className="approval-execution">
            <span className="sr-only">{t('approvals.executionStatus')} </span>
            {record.executionStatus && <span className="approval-run-label" aria-hidden="true">{t('approvals.run')}</span>}
            {record.executionStatus ? <StatusBadge status={record.executionStatus} /> : t('approvals.noRun')}
          </span>
          <ChevronRight className="icon" aria-hidden="true" />
        </button>
      ))}
      {activeId && (
        <SideDrawer title={t('approvals.historyDetails')} heading={<h2>{t('approvals.historyDetails')}</h2>} onClose={closeReview}>
          {() => active
            ? <HistoryDetail record={active} returnTo={returnTo} />
            : <ReviewById id={activeId} returnTo={returnTo} />}
        </SideDrawer>
      )}
    </div>
  );
}

function remainingSeconds(expiresAt: string, now = Date.now()): number {
  const expiresMs = Date.parse(expiresAt);
  if (Number.isNaN(expiresMs)) return 0;
  return Math.max(0, Math.ceil((expiresMs - now) / 1000));
}

function ApprovalExpiryWatcher({
  approvals,
  onExpired,
}: {
  approvals: readonly Approval[];
  onExpired: () => void;
}) {
  const now = useSecondsClock();
  const seenExpiredIds = useRef<Set<string>>(new Set());
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    const activeIds = new Set(approvals.map(item => item.id));
    for (const seenId of seenExpiredIds.current) {
      if (!activeIds.has(seenId)) seenExpiredIds.current.delete(seenId);
    }

    let newlyExpired = false;
    for (const approval of approvals) {
      if (remainingSeconds(approval.expiresAt, now) === 0 && !seenExpiredIds.current.has(approval.id)) {
        seenExpiredIds.current.add(approval.id);
        newlyExpired = true;
      }
    }

    if (newlyExpired && timerRef.current === null) {
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        onExpired();
      }, 1000);
    }
  }, [approvals, now, onExpired]);

  useEffect(() => () => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  return null;
}

function ApprovalCountdown({ expiresAt }: { expiresAt: string }) {
  const { t } = useI18n();
  const now = useSecondsClock();
  const seconds = remainingSeconds(expiresAt, now);

  return (
    <span className={`badge ${seconds < 15 ? 'danger' : 'warning'} countdown`}>
      {seconds ? t('approvals.secondsLeft', { seconds }) : t('approvals.expired')}
    </span>
  );
}

function ApprovalActions({ approval, resolving, canApprove, onResolve }: {
  approval: Approval;
  resolving: boolean;
  canApprove: boolean;
  onResolve: (id: string, decision: Decision) => void;
}) {
  const { t } = useI18n();
  const now = useSecondsClock();
  const expired = remainingSeconds(approval.expiresAt, now) === 0;
  const busy = resolving || expired;

  return (
    <div className="approval-actions">
      {expired
        ? <p role="status">{t('approvals.expired')} · <Link to={approvalHistoryUrl(approval.id)}>{t('approvals.viewReview')}</Link></p>
        : <p className="hint">{t('approvals.reviewBeforeApproval')}</p>}
      <Button className="danger" disabled={busy} onClick={() => onResolve(approval.id, 'deny')}>{t('approvals.deny')}</Button>
      <Button variant="primary" disabled={busy || !canApprove} onClick={() => onResolve(approval.id, 'approve')}>{t('approvals.approve')}</Button>
    </div>
  );
}

function matchesApproval(approval: Approval, normalizedQuery: string): boolean {
  if (!normalizedQuery) return true;
  return [
    approval.id,
    approval.deviceId,
    approval.toolName,
    approval.clientName,
    approval.clientId,
    approval.ownerDisplayName,
    approval.ownerUserId,
    approval.scope?.platform ?? '',
    approval.scope?.workspace ?? '',
    approval.mode,
  ].some(value => value.toLowerCase().includes(normalizedQuery));
}

const ApprovalDetail = memo(function ApprovalDetail({
  approval,
  resolving,
  returnTo,
  onResolve,
}: {
  approval: Review;
  resolving: boolean;
  returnTo: string;
  onResolve: (id: string, decision: Decision) => void;
}) {
  const { t } = useI18n();
  const { notify } = useToast();
  const { preview } = approval;

  return (
    <section className="approval-detail" data-approval-id={approval.id}>
      <div className="approval-identity">
        <h2><code>{approval.deviceId}</code> · <code>{approval.toolName}</code></h2>
        <span className="badge info">{t(approval.mode === 'async' ? 'approvals.async' : 'approvals.sync')}</span>
        <ApprovalCountdown expiresAt={approval.expiresAt} />
        <TimeoutBadge action={approval.onTimeout} />
      </div>
      <div className="approval-scroll" tabIndex={0} role="region" aria-label={t('approvals.historyDetails')}>
        <dl className="approval-context">
          {approval.reasonCode && <>
            <dt>{t('approvals.handoff')}</dt><dd>{t(`approvals.reason.${approval.reasonCode}`)}</dd>
          </>}
          <dt>{t('common.user')}</dt><dd>{approval.ownerDisplayName}</dd>
          <dt>{t('common.client')}</dt><dd>{approval.clientName === approval.clientId ? t('common.unnamedClient') : approval.clientName}</dd>
          {approval.scope && <>
            <dt>{t('approvals.scopeWorkspace')}</dt><dd><code>{approval.scope.workspace || t('approvals.scopeUnknown')}</code></dd>
          </>}
          {approval.credentialBound && <>
            <dt>{t('approvals.scopeCredential')}</dt><dd>{t('approvals.scopeBoundDevice')}</dd>
          </>}
        </dl>
        <details className="disclosure">
          <summary>{t(approval.scope ? 'approvals.verifyClientAndScope' : 'approvals.verifyClient')}</summary>
          <dl className="facts">
            <dt>{t('approvals.id')}</dt><dd><code>{approval.id}</code></dd>
            <dt>{t('approvals.expiresAt')}</dt><dd><Timestamp value={approval.expiresAt} relative={false} /></dd>
            <dt>{t('grants.clientId')}</dt><dd><code>{approval.clientId}</code></dd>
            {approval.scope && <>
              <dt>{t('approvals.scopePlatform')}</dt><dd><code>{approval.scope.platform || t('approvals.scopeUnknown')}</code></dd>
              <dt>{t('approvals.scopeRootCount')}</dt><dd>{approval.scope.allowedRootCount}</dd>
              <dt>{t('approvals.scopeRoots')}</dt><dd><code>{approval.scope.allowedRootsSha256}</code></dd>
            </>}
          </dl>
        </details>
        <div className="approval-args-block">
          <div className="approval-args-header">
            <span className="approval-args-title">{t('approvals.argumentsAria')}</span>
            {preview && <CopyButton
              text={preview.copy}
              variant="ghost"
              label={t(approval.argumentsTruncated ? 'approvals.copyTruncatedArgs' : 'approvals.copyArgs')}
              copiedLabel={t('common.copied')}
              timeoutMs={1800}
              onCopied={approval.argumentsTruncated
                ? () => notify({ tone: 'warning', text: t('approvals.copiedTruncatedToast') })
                : undefined}
            />}
          </div>
          {approval.argumentsTruncated && (
            <Notice warning>{t('approvals.argsTruncated', { bytes: approval.argumentsBytes })}</Notice>
          )}
          {preview ? <ApprovalArguments
            toolName={approval.toolName}
            preview={preview}
            truncated={approval.argumentsTruncated === true}
          /> : <Notice error>{t('approvals.previewUnavailable')}</Notice>}
        </div>
        {approval.mode === 'async' && (
          <ExecutionLink id={approval.id} to={`/jobs?job=${encodeURIComponent(approval.id)}`} returnTo={returnTo} label={t('approvals.viewJobs')} />
        )}
      </div>
      <ApprovalActions approval={approval} resolving={resolving} canApprove={preview !== null} onResolve={onResolve} />
    </section>
  );
});

type QueuePosition = { selectedId: string | undefined; reading: boolean };

function ApprovalList({
  approvals, matches, filtered, focusedId, returnTo, isResolving, onResolve,
}: {
  approvals: Approval[];
  matches: Review[];
  filtered: boolean;
  focusedId: string | null;
  returnTo: string;
  isResolving: (id: string) => boolean;
  onResolve: (id: string, decision: Decision) => void;
}) {
  const { t } = useI18n();
  const { notify } = useToast();
  const { key } = useLocation();
  const queryClient = useQueryClient();
  const [position, setPosition] = useState<QueuePosition>(() => {
    if (focusedId) return { selectedId: focusedId, reading: true };
    const cached = queryClient.getQueryData<QueuePosition>([...queryKeys.approvals, 'queue', key]);
    if (cached) return cached;
    if (typeof window !== 'undefined') {
      const origin = window.history.state?.approvalOrigin;
      if (typeof origin === 'string' && origin) return { selectedId: origin, reading: true };
      const navigation = (window as Window & { navigation?: { canGoForward: boolean } }).navigation;
      if (navigation?.canGoForward) return { selectedId: undefined, reading: false };
    }
    return { selectedId: matches[0]?.id, reading: approvals.length === 1 };
  });
  const { selectedId, reading } = position;
  const previous = useRef(approvals);
  const list = useRef<HTMLDivElement>(null);
  const selectedRow = useRef<HTMLButtonElement>(null);
  const back = useRef<HTMLButtonElement>(null);
  const selected = matches.find(item => item.id === selectedId);
  const removed = selectedId && !approvals.some(item => item.id === selectedId);

  useLayoutEffect(() => {
    queryClient.setQueryData([...queryKeys.approvals, 'queue', key], position);
  }, [key, queryClient, position]);

  useEffect(() => {
    const known = new Set(previous.current.map(item => item.id));
    previous.current = approvals;
    const count = approvals.filter(item => !known.has(item.id)).length;
    if (!focusedId && count > 0) notify({ text: t('approvals.newPending', { count }) });
  }, [approvals, focusedId, notify, t]);

  useLayoutEffect(() => {
    if (selectedRow.current) selectedRow.current.scrollIntoView({ block: 'nearest' });
    else if (list.current) list.current.scrollTop = 0;
  }, [matches, reading, selectedId]);

  function showQueue() {
    setPosition({ selectedId, reading: false });
    requestAnimationFrame(() => (selectedRow.current ?? list.current)?.focus({ preventScroll: true }));
  }

  const unavailable = removed && (
    <Notice warning>
      {t('approvals.noLongerPending')}{' '}
      <Link to={approvalHistoryUrl(selectedId)}>{t('approvals.viewReview')}</Link>
    </Notice>
  );
  if (!matches.length && !removed) {
    if (filtered) return <EmptyState kind="search" title={t('approvals.noMatches')} />;
    return (
      <EmptyState kind="approvals" title={t('approvals.emptyTitle')}>
        <Link to="/jobs" state={{ returnTo }}>{t('approvals.viewJobs')}</Link>
      </EmptyState>
    );
  }

  const showDetail = reading && Boolean(selected || removed);
  return (
    <div
      className="approval-workspace"
      data-reading={showDetail || undefined}
      data-direct={Boolean(focusedId) || !matches.length || undefined}
      onKeyDown={event => {
        if (event.key === 'Escape' && !event.defaultPrevented && back.current?.offsetWidth) showQueue();
      }}
    >
      {!focusedId && matches.length > 0 && (
        <div id="approval-list" className="approval-queue" ref={list} tabIndex={-1} aria-label={t('approvals.pending')} role="region">
          {matches.map(item => (
            <button
              key={item.id}
              type="button"
              className="approval-queue-row"
              data-request-id={item.id}
              aria-current={selected === item || undefined}
              ref={selected === item ? selectedRow : null}
              onClick={() => {
                setPosition({ selectedId: item.id, reading: true });
                requestAnimationFrame(() => back.current?.focus({ preventScroll: true }));
              }}
            >
              <span className="approval-queue-main">
                <code title={item.deviceId}>{item.deviceId}</code>
                <code title={item.toolName}>{item.toolName}</code>
                <ApprovalCountdown expiresAt={item.expiresAt} />
              </span>
              <span className="approval-queue-sub">
                <span title={item.clientName}>{item.clientName}</span>
                <code>
                  <span className="sr-only">{t('approvals.queueTarget')} </span>
                  {approvalTarget(item.toolName, item.argumentsTruncated ? null : item.preview?.value, item.id)}
                </code>
                <TimeoutBadge action={item.onTimeout} />
              </span>
            </button>
          ))}
        </div>
      )}
      <div className="approval-inspector">
        {!focusedId && matches.length > 0 && (
          <Button className="approval-back" ref={back} variant="ghost" onClick={showQueue}>
            <ArrowLeft className="icon" aria-hidden="true" />{t('approvals.returnQueue')}
          </Button>
        )}
        {selected ? (
          <ApprovalDetail
            key={selected.id}
            approval={selected}
            resolving={isResolving(selected.id)}
            returnTo={returnTo}
            onResolve={onResolve}
          />
        ) : unavailable || <p className="detail-hint">{t('approvals.selectRequest')}</p>}
      </div>
    </div>
  );
}

type ApprovalsData = { approvals: Approval[] };
type ApprovalFilters = { entry: string; search: string; allowOnly: boolean; historyQuery: string };

export function ApprovalsPage() {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const location = useLocation();
  const queryClient = useQueryClient();
  const [params, setParams] = useSearchParams();
  const history = params.get('view') === 'history';
  const focusedId = params.get('id');
  const review = history && !focusedId ? params.get('review') : null;
  const entry: string = review && hasListEntry(location) ? location.state.listEntryKey : location.key;
  // Share only the list entry key with its drawer. Search terms stay in the session query cache.
  const saved = useMemo(() => queryClient.getQueryData<ApprovalFilters>([...queryKeys.approvals, 'filters', entry])
    ?? { entry, search: '', allowOnly: false, historyQuery: '' }, [entry, queryClient]);
  const [edits, setEdits] = useState<ApprovalFilters>();
  const filters = edits?.entry === entry ? edits : saved;
  const { search, allowOnly, historyQuery } = filters;
  const updateFilters = useCallback((next: ApprovalFilters) => {
    queryClient.setQueryData([...queryKeys.approvals, 'filters', next.entry], next);
    setEdits(next);
  }, [queryClient]);
  const cleanSearch = useMemo(() => {
    if (!params.has('q')) return location.search;
    const next = new URLSearchParams(params);
    next.delete('q');
    return next.size ? '?' + next : '';
  }, [location.search, params]);
  const returnTo = location.pathname + cleanSearch;
  useEffect(() => {
    if (location.search !== cleanSearch) setParams(cleanSearch, { replace: true, state: location.state });
  }, [cleanSearch, location.search, location.state, setParams]);
  useEffect(() => {
    const q = search.trim();
    if (!history || focusedId || q === historyQuery) return;
    const timer = window.setTimeout(() => updateFilters({ ...filters, historyQuery: q }), 250);
    return () => window.clearTimeout(timer);
  }, [filters, history, focusedId, historyQuery, search, updateFilters]);
  const { query, pending, removed, onSettled } = useResourceList('approvals', apiGet<ApprovalsData>, !history);
  const historyKey = useMemo(() => [...queryKeys.approvals, 'history', focusedId, historyQuery], [focusedId, historyQuery]);
  const records = useInfiniteQuery({
    queryKey: historyKey,
    enabled: history,
    staleTime: 0,
    initialPageParam: '',
    queryFn: ({ signal, pageParam }) => {
      const params = new URLSearchParams({ limit: '25' });
      if (focusedId) params.set('id', focusedId);
      if (historyQuery) params.set('q', historyQuery);
      if (pageParam) params.set('cursor', pageParam);
      return apiGet<HistoryPage>(`/api/approvals/history?${params}`, signal);
    },
    getNextPageParam: page => page.nextCursor,
  });
  // A tab switch reuses both observers. Wait for the first fresh read on each visit, not every passive refresh.
  const activeKey = history ? historyKey : queryKeys.approvals;
  const priorRead = useMemo(() => queryClient.getQueryState(activeKey)!.dataUpdateCount, [activeKey, queryClient]);
  const verified = typeof window === 'undefined' || queryClient.getQueryState(activeKey)!.dataUpdateCount > priorRead;
  const searching = history && !focusedId && search.trim() !== historyQuery;
  const historyData = history && !searching && verified && !isAccessDenied(records.error) ? records.data : undefined;
  const focusedRecord = history && focusedId ? historyData?.pages[0].items.find(item => item.id === focusedId) : undefined;
  const waitingSince = focusedRecord?.mode === 'sync' && focusedRecord.outcome === 'approved' && !focusedRecord.executionId
    ? focusedRecord.resolvedAt : undefined;
  const { refetch: refreshHistory } = records;
  useEffect(() => {
    // Sync history is queued after the tool returns, without a completion event.
    if (!waitingSince || Date.now() - Date.parse(waitingSince) > 30_000) return;
    const timer = window.setTimeout(() => void refreshPassively(() => refreshHistory()), 1500);
    return () => window.clearTimeout(timer);
  }, [focusedId, waitingSince, refreshHistory]);
  const { begin: beginResolving } = pending;
  const approvals = !history && verified && !isAccessDenied(query.error) ? query.data?.approvals : undefined;

  const handlePassiveExpiryRefresh = useCallback(() => {
    void refreshPassively(() => query.refetch());
    void refreshPassively(() => queryClient.invalidateQueries({ queryKey: queryKeys.session }));
  }, [query, queryClient]);

  const { mutate: resolveApproval } = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: Decision }) =>
      apiPost(`/api/approvals/${encodeURIComponent(id)}/resolve`, { decision }),
    onSuccess: (result, { id, decision }) =>
      removed(id, result.noticeCode, decision === 'approve' ? 'notice.approval_approved' : 'notice.approval_denied',
        { label: t('approvals.viewReview'), to: approvalHistoryUrl(id) }),
    onError: error => {
      if (isReauthCancelled(error)) return;
      const unavailable = error instanceof ApiProblemError && error.code === 'approval_unavailable';
      notify({
        tone: unavailable ? 'info' : 'error',
        text: translateError(error, 'approvals.confirmFailed'),
      });
    },
    onSettled: (result, error, variables) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.session });
      void queryClient.invalidateQueries({ queryKey: ['jobs'] });
      void queryClient.invalidateQueries({ queryKey: queryKeys.jobDetail(variables.id) });
      return onSettled(result, error, variables);
    },
  });

  const resolve = useCallback((id: string, decision: Decision) => {
    const current = queryClient.getQueryState<ApprovalsData>(queryKeys.approvals);
    const request = current?.data?.approvals.find(item => item.id === id);
    if (current?.status !== 'success' || current.dataUpdateCount <= priorRead || !request ||
        !remainingSeconds(request.expiresAt) || !beginResolving(id)) return;
    resolveApproval({ id, decision });
  }, [beginResolving, priorRead, queryClient, resolveApproval]);

  const normalizedQuery = search.trim().toLowerCase();
  // ApprovalHub merges the async and sync queues in expiry order.
  const reviews = useMemo(() => approvals?.map(item => ({
    ...item, preview: approvalPreview(item.toolName, item.arguments),
  })), [approvals]);
  const matchingApprovals = useMemo(() => reviews?.filter(item => {
    if (focusedId) return item.id === focusedId;
    if (allowOnly && item.onTimeout !== 'allow') return false;
    return matchesApproval(item, normalizedQuery) || t(timeoutMessages[item.onTimeout]).toLowerCase().includes(normalizedQuery);
  }), [reviews, focusedId, allowOnly, normalizedQuery, t]);

  const active = history ? records : query;
  const busy = searching || active.isFetching;
  const error = searching ? null : active.error;
  const showQueue = approvals && matchingApprovals && (!error || matchingApprovals.length > 0);
  const hasHistory = historyData && historyData.pages[0].items.length > 0;
  const showHistory = historyData && (hasHistory || (review && !error));
  const retainSnapshot = history ? (focusedId ? Boolean(focusedRecord) : hasHistory) : showQueue;

  const toolbar = focusedId ? (
    <div className="page-toolbar approval-toolbar">
      <Link to={history ? '/approvals?view=history' : '/approvals'}>{t(history ? 'approvals.allHistory' : 'approvals.allPending')}</Link>
    </div>
  ) : (
    <div className="page-toolbar approval-toolbar">
      <SearchInput
        value={search}
        onChange={search => updateFilters({ ...filters, search })}
        label={t(history ? 'approvals.historySearch' : 'approvals.searchLabel')}
        placeholder={t(history ? 'approvals.historySearchHint' : 'approvals.searchPlaceholder')}
        clearLabel={t('devices.clearSearch')}
        controlsId="approval-panel"
      />
      {!history && (
        <label className="approval-filter">
          <input type="checkbox" checked={allowOnly} onChange={event => updateFilters({ ...filters, allowOnly: event.currentTarget.checked })} />
          {t('approvals.onlyAllow')}
        </label>
      )}
      {showQueue && !error && (
        <span className="hint approval-synced" role="status">
          {matchingApprovals.length === approvals.length
            ? t('approvals.count', { count: approvals.length })
            : t('approvals.pendingMatches', { count: matchingApprovals.length, total: approvals.length })}
          {' · '}{t('approvals.lastSynced')} <Timestamp value={new Date(query.dataUpdatedAt).toISOString()} relative />
        </span>
      )}
    </div>
  );

  return (
    <>
      {approvals && approvals.length > 0 && (
        <ApprovalExpiryWatcher approvals={approvals} onExpired={handlePassiveExpiryRefresh} />
      )}
      <PageFrame
        layout="list"
        busy={busy}
        className={history ? undefined : 'approvals-pending'}
        heading={(
          <PageHeader
            title={t('approvals.heading')}
            help={t(history ? 'approvals.historyHint' : 'approvals.help')}
            actions={
              <RefreshButton loading={busy} disabled={pending.any}
                label={t('approvals.manualRefresh')} onClick={() => void (history ? records.refetch() : query.refetch())} />
            }
          />
        )}
        tabs={<TabBar
          ariaLabel={t('nav.approvals')}
          tabs={[{ id: 'pending', label: t('approvals.pending') }, { id: 'history', label: t('approvals.history') }]}
          activeTab={history ? 'history' : 'pending'}
          panelId="approval-panel"
          idPrefix="approval-tab"
          onSelect={tab => setParams(tab === 'history' ? { view: 'history' } : {}, { state: location.state })}
        />}
        filters={toolbar}
      >
        <div id="approval-panel" role="tabpanel" className="approval-panel" aria-labelledby={history ? 'approval-tab-history' : 'approval-tab-pending'}>
          {error && <Notice error>
            {translateError(error, 'approvals.refreshFailed')}
            {retainSnapshot && <LastRead at={active.dataUpdatedAt} />}
          </Notice>}
          {(searching || (!verified && !error)) &&
            <LoadingState label={t('approvals.loading')} variant={focusedId || review ? 'detail' : 'list'} />}
          {history ? <>
            {historyData && !error && !review && !focusedRecord && focusedId &&
              <Notice warning>{t('approvals.historyUnavailable')}</Notice>}
            {historyData && !error && !review && !focusedId && !hasHistory && (historyQuery
              ? <EmptyState kind="search" title={t('approvals.historyNoMatches')} />
              : <EmptyState kind="history" title={t('approvals.historyEmpty')} />)}
            {focusedRecord && <HistoryDetail record={focusedRecord} returnTo={returnTo} />}
            {!focusedId && showHistory && <HistoryList pages={historyData.pages} returnTo={returnTo} />}
            {historyData && records.hasNextPage && <div>
              <Button disabled={records.isFetching} onClick={() => void records.fetchNextPage()}>
                {t(records.isFetchingNextPage ? 'common.loading' : records.isFetchNextPageError ? 'common.retry' : 'jobs.loadMore')}
              </Button>
            </div>}
          </> : showQueue && (
            <ApprovalList
              key={location.key}
              approvals={approvals}
              matches={matchingApprovals}
              filtered={Boolean(normalizedQuery) || allowOnly}
              focusedId={focusedId}
              returnTo={returnTo}
              isResolving={id => query.isError || pending.has(id)}
              onResolve={resolve}
            />
          )}
        </div>
      </PageFrame>
    </>
  );
}
