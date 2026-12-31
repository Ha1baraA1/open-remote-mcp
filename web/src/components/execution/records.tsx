import { ChevronLeft, ChevronRight, SlidersHorizontal, X } from 'lucide-react';
import { useId, useState, type ReactNode } from 'react';
import { Link, useLocation } from 'react-router';

import type { JobStatus } from '@/components/indicators/job-status';
import { Timestamp } from '@/components/indicators/timestamp';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { Button } from '@/components/ui/button';
import { CopyIdentifier } from '@/components/ui/copy-button';
import { SearchInput } from '@/components/ui/search-input';
import { approvalHistoryUrl, type ApprovalResult, type ApprovalSource } from '@/lib/approval';
import { useI18n } from '@/lib/i18n';
import { formatJobDuration } from '@/lib/time';

type ExecutionMetadata = {
  id: string;
  deviceId: string;
  toolName: string;
  targetSummary?: string;
  grantId: string;
  clientId: string;
  clientName: string;
  ownerDisplayName: string;
  ownerUserId: string;
  createdAt: string;
  approval?: ApprovalResult;
  errorCode?: string;
  exitCode?: number;
};

export type Job = ExecutionMetadata & {
  mode: 'async';
  status: JobStatus;
  approvalSource?: ApprovalSource;
  approvalExpiresAt?: string;
  approvedBy?: string;
  approvedAt?: string;
  queuedAt?: string;
  queuedExpiresAt?: string;
  startedAt?: string;
  finishedAt?: string;
  timeoutSeconds: number;
  execMs?: number;
};

export type SyncCall = ExecutionMetadata & {
  mode: 'sync';
  status: 'succeeded' | 'failed' | 'cancelled';
  authType: 'oauth' | 'pat';
  requestId: string;
  durationMs: number;
  outcomeSource: string;
  outcomeReason: string;
  isError: boolean;
  truncated: boolean;
  redacted: boolean;
};

export function elapsedMs(start?: string, finish?: string) {
  if (!start || !finish) return undefined;
  const duration = Date.parse(finish) - Date.parse(start);
  return duration >= 0 ? duration : undefined;
}

export function executionMs(job: Job) {
  return job.execMs ?? elapsedMs(job.startedAt, job.finishedAt);
}

export type ExecutionRecord = Job | SyncCall;
export type ExecutionPage = { jobs: ExecutionRecord[]; total: number; page: number };
export type ExecutionView = { mode: 'async' | 'sync' | 'all'; includeHub: boolean };

export function normalizeDeviceFilterInput(raw: string | null): { normalized: string; valid: boolean } {
  const normalized = (raw ?? '').trim().toLowerCase();
  return { normalized, valid: normalized === '' || /^[a-z][a-z0-9-]{0,31}$/.test(normalized) };
}

export function readExecutionView(params: URLSearchParams, defaultMode: ExecutionView['mode'] = 'async'): ExecutionView {
  const mode = params.get('mode');
  return {
    mode: mode === 'sync' || mode === 'all' || mode === 'async' ? mode : defaultMode,
    includeHub: params.get('includeHub') === 'true',
  };
}

export function writeExecutionView(params: URLSearchParams, view: ExecutionView) {
  params.set('mode', view.mode);
  if (view.includeHub) params.set('includeHub', 'true');
  else params.delete('includeHub');
}

const modes = ['all', 'async', 'sync'] as const;
type ExecutionFilters = { device: string; status: string; includeHub: boolean };
type StatusOption = { value: string; label: string; disabled?: boolean };

export function ExecutionToolbar({ view, onChange, search, device, status, onApply }: {
  view: ExecutionView;
  onChange: (view: ExecutionView) => void;
  search: ReactNode;
  device: { value: string; choices: readonly { id: string }[]; onInput: (value: string) => void; clearLabel: string; fixed?: ReactNode };
  status: { value: string; label: string; options: StatusOption[] };
  onApply: (filters: ExecutionFilters) => void;
}) {
  const { t } = useI18n();
  const [draft, setDraft] = useState<ExecutionFilters | null>(null);
  const panelId = useId();
  const applied = { device: device.value, status: status.value, includeHub: view.includeHub };
  const empty = { device: device.fixed ? device.value : '', status: status.options[0].value, includeHub: false };
  const values = draft ?? applied;
  const invalid = draft && !normalizeDeviceFilterInput(draft.device).valid;
  const currentStatus = status.options.find(option => option.value === applied.status)!;
  const showStatus = applied.status !== empty.status && !currentStatus.disabled;
  const showHub = applied.includeHub && view.mode !== 'async';
  const count = Number(showStatus) + Number(showHub) + Number(Boolean(applied.device));
  const label = (mode: ExecutionView['mode']) => t(`execution.${mode}`);
  function removable(label: string, action: string, next: ExecutionFilters) {
    return (
      <Button className="compact" variant="ghost" aria-label={action} title={action} onClick={() => onApply(next)}>
        <span>{label}</span><X className="icon" aria-hidden="true" />
      </Button>
    );
  }
  function edit(next: ExecutionFilters) {
    if (draft) setDraft(next);
    else onApply(next);
  }
  function apply() {
    if (values.device !== applied.device || values.status !== applied.status || values.includeHub !== applied.includeHub) {
      onApply({ ...values, device: values.device.trim() });
    }
    setDraft(null);
  }
  const filters = (
    <>
      {device.fixed ? (
        draft ? <input aria-label={t('jobs.deviceFilterLabel')} value={device.value} disabled /> : device.fixed
      ) : device.choices.length > 0 ? (
        <select className="jobs-device-select" aria-label={t('jobs.deviceFilterLabel')} value={values.device}
          onChange={event => edit({ ...values, device: event.currentTarget.value })}>
          <option value="">{t('jobs.deviceSelectAll')}</option>
          {values.device && !device.choices.some(d => d.id === values.device) && <option>{values.device}</option>}
          {device.choices.map(d => <option key={d.id}>{d.id}</option>)}
        </select>
      ) : draft ? (
        <input type="text" aria-label={t('jobs.deviceFilterLabel')} placeholder={t('jobs.deviceFilterPlaceholder')}
          value={draft.device} onChange={event => setDraft({ ...draft, device: event.currentTarget.value })} />
      ) : (
        <SearchInput value={values.device} onChange={device.onInput}
          label={t('jobs.deviceFilterLabel')} placeholder={t('jobs.deviceFilterPlaceholder')} clearLabel={device.clearLabel} />
      )}
      {invalid && <p className="field-error" role="alert">{t('error.device_id_invalid')}</p>}
      <select aria-label={status.label} value={values.status} onChange={event => edit({ ...values, status: event.currentTarget.value })}>
        {status.options.map(option => (
          <option key={option.value} value={option.value} disabled={option.disabled}>{option.label}</option>
        ))}
      </select>
      <label className="execution-hub">
        <input
          type="checkbox"
          aria-label={t('execution.includeHub')}
          disabled={view.mode === 'async'}
          checked={values.includeHub && view.mode !== 'async'}
          onChange={event => edit({ ...values, includeHub: event.currentTarget.checked })}
        />
        {t(view.mode === 'async' ? 'execution.hubSyncOnly' : 'execution.hubTools')}
      </label>
    </>
  );
  return (
    <div className="page-toolbar execution-toolbar">
      <div className="view-toggle" role="group" aria-label={t('execution.mode')}>
        {modes.map(mode => (
          <Button
            key={mode}
            className="view-toggle-button"
            aria-pressed={view.mode === mode}
            onClick={() => onChange({ ...view, mode })}
          >
            {label(mode)}
          </Button>
        ))}
      </div>
      <select
        className="execution-mode-select"
        aria-label={t('execution.mode')}
        value={view.mode}
        onChange={event => onChange({ ...view, mode: modes[event.currentTarget.selectedIndex] })}
      >
        {modes.map(mode => <option key={mode} value={mode}>{label(mode)}</option>)}
      </select>
      {search}
      <Button
        className="filter-toggle execution-filter-button"
        aria-haspopup="dialog"
        aria-label={count ? t('execution.filterCount', { count }) : t('common.filters')}
        data-active={count > 0 || undefined}
        onClick={() => setDraft(applied)}
      >
        <SlidersHorizontal className="icon" aria-hidden="true" />
        <span>{t('common.filters')}</span>
        {count > 0 && <strong>{count}</strong>}
      </Button>
      {!draft && <div className="execution-filters">{filters}</div>}
      {count > 0 && <div className="execution-filter-summary">
        {showStatus && removable(currentStatus.label, t('jobs.removeStatus', { status: currentStatus.label }),
          { ...applied, status: empty.status })}
        {device.fixed || (applied.device && removable(applied.device, t('jobs.removeDevice', { device: applied.device }), { ...applied, device: '' }))}
        {showHub && removable(t('execution.hubTools'), t('jobs.excludeHub'), { ...applied, includeHub: false })}
      </div>}
      <ModalDialog
        open={draft !== null}
        onClose={() => setDraft(null)}
        ariaLabelledBy={panelId}
        header={<h2 id={panelId}>{t('common.filters')}</h2>}
        bodyClassName="execution-mobile-filters"
        footer={<>
          <Button onClick={() => setDraft(empty)}>{t('jobs.resetFields')}</Button>
          <Button variant="primary" disabled={Boolean(invalid)} onClick={apply}>{t('execution.showResults')}</Button>
        </>}
      >
        {filters}
      </ModalDialog>
    </div>
  );
}

export function ExecutionPagination({ page, total, limit, onPage, onLimit }: {
  page: number;
  total: number;
  limit: number;
  onPage: (page: number) => void;
  onLimit: (limit: number) => void;
}) {
  const { t } = useI18n();
  const pages = Math.max(1, Math.ceil(total / limit));
  const start = total ? (page - 1) * limit + 1 : 0;
  const end = Math.min(total, page * limit);
  const first = Math.max(1, Math.min(page - 1, pages - 2));
  const numbers = [1, first, first + 1, first + 2, pages].filter((n, i, list) => n <= pages && list.indexOf(n) === i);
  return (
    <nav className="execution-pagination" aria-label={t('execution.pagination')}>
      <span className="execution-range" role="status">
        <span>{start}–{end} / </span>{t('execution.total', { count: total })}
      </span>
      <label className="execution-page-size">
        <select aria-label={t('execution.pageSize')} title={t('execution.pageSize')} value={limit} onChange={e => onLimit(Number(e.target.value))}>
          {[20, 50, 100].map(size => <option key={size} value={size}>{size}</option>)}
        </select>
        <span aria-hidden="true">{t('execution.perPage')}</span>
      </label>
      <div className="execution-page-controls">
        <Button variant="ghost" disabled={page === 1} aria-label={t('execution.previousPage')} onClick={() => onPage(page - 1)}>
          <ChevronLeft className="icon" aria-hidden="true" />
        </Button>
        <div className="execution-page-numbers">
          {numbers.map((n, i) => (
            <span key={n}>
              {i > 0 && n > numbers[i - 1] + 1 && <span aria-hidden="true">…</span>}
              <Button aria-label={t('execution.goPage', { n })} aria-current={page === n ? 'page' : undefined}
                variant="ghost" onClick={() => onPage(n)}>{n}</Button>
            </span>
          ))}
        </div>
        <label className="execution-page-picker">
          <span className="sr-only">{t('execution.page')}</span>
          {pages <= 200 ? (
            <select value={page} disabled={pages === 1} onChange={e => onPage(Number(e.target.value))}>
              {Array.from({ length: pages }, (_, i) => <option key={i + 1}>{i + 1}</option>)}
            </select>
          ) : (
            <input key={page} type="number" min="1" max={pages} defaultValue={page}
              onKeyDown={e => { if (e.key === 'Enter') e.currentTarget.blur(); }}
              onBlur={({ currentTarget }) => {
                if (currentTarget.validity.valid && currentTarget.value) onPage(currentTarget.valueAsNumber);
                else currentTarget.value = String(page);
              }} />
          )}
          <span aria-hidden="true">/ {pages}</span>
        </label>
        <Button variant="ghost" disabled={page === pages} aria-label={t('execution.nextPage')} onClick={() => onPage(page + 1)}>
          <ChevronRight className="icon" aria-hidden="true" />
        </Button>
      </div>
    </nav>
  );
}

export function CallFlags({ call }: { call: SyncCall }) {
  const { t } = useI18n();
  return (
    <>
      {call.truncated && <span className="badge warning">{t('jobs.resultTruncated')}</span>}
      {call.redacted && <span className="badge" title={t('execution.redactedHint')}>{t('execution.redacted')}</span>}
    </>
  );
}

export function ExecutionApproval({ record, compact = false }: { record: ExecutionRecord; compact?: boolean }) {
  const { t } = useI18n();
  const location = useLocation();
  const returnTo = location.pathname + location.search;
  const className = compact ? 'approval-related approval-related-compact' : 'approval-related';
  if (record.mode === 'async' && record.status === 'pending_approval') {
    return (
      <div className={className}>
        {record.approvalExpiresAt ? (
          <>
            <span>{t('jobs.awaitingHuman')}</span>
            <Link to={`/approvals?id=${encodeURIComponent(record.id)}`} state={{ returnTo }}>{t('approvals.reviewNow')}</Link>
          </>
        ) : <span>{t('jobs.awaitingModel')}</span>}
      </div>
    );
  }
  const { approval } = record;
  if (!approval) return null;
  return (
    <div className={className}>
      {!compact && <span>{t('approvals.result')}</span>}
      <span className={approval.outcome === 'approved' ? 'badge success' : 'badge'}>{t(`approvals.outcome.${approval.outcome}`)}</span>
      {approval.source && <span>{t(`approvals.source.${approval.source}`)}</span>}
      <Link to={approvalHistoryUrl(approval.id)} state={{ returnTo }}>{t('approvals.viewReview')}</Link>
    </div>
  );
}

export function SyncCallMetadataFacts({ call, className }: { call: SyncCall; className: string }) {
  const { t } = useI18n();
  return (
    <dl className={`facts ${className}`}>
      <dt>{t('execution.callId')}</dt><dd><CopyIdentifier value={call.id} copyAria={t('execution.copyCallId')} copyTitle={t('execution.copyCallId')} /></dd>
      {call.requestId && (
        <>
          <dt>{t('execution.requestId')}</dt>
          <dd><CopyIdentifier value={call.requestId} copyAria={t('execution.copyRequestId')} copyTitle={t('execution.copyRequestId')} /></dd>
        </>
      )}
      <dt>{t('common.user')}</dt><dd>{call.ownerDisplayName}</dd>
      <dt>{t('adminAudit.ownerUserId')}</dt><dd><code>{call.ownerUserId}</code></dd>
      <dt>{t('common.client')}</dt><dd>{call.clientName}</dd>
      {call.clientName !== call.clientId && <><dt>{t('adminAudit.clientId')}</dt><dd><code>{call.clientId}</code></dd></>}
      <dt>{t('execution.authType')}</dt><dd>{call.authType === 'oauth' ? 'OAuth' : 'PAT'}</dd>
      {call.grantId && <><dt>{t('common.grantId')}</dt><dd><code>{call.grantId}</code></dd></>}
      <dt>{t('jobs.created')}</dt><dd><Timestamp value={call.createdAt} relative={false} /></dd>
      <dt>{t('jobs.execDuration')}</dt><dd>{formatJobDuration(call.durationMs)}</dd>
      {call.outcomeSource && <><dt>{t('execution.source')}</dt><dd><code>{call.outcomeSource}</code></dd></>}
      {call.outcomeReason && <><dt>{t('execution.reason')}</dt><dd><code>{call.outcomeReason}</code></dd></>}
      {call.errorCode && <><dt>{t('jobs.errorCode')}</dt><dd><code>{call.errorCode}</code></dd></>}
      {call.exitCode !== undefined && <><dt>{t('jobs.exitCode')}</dt><dd>{call.exitCode}</dd></>}
    </dl>
  );
}
