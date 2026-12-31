import { ArrowDown, ChevronRight, FileText, History, SquareTerminal, WrapText } from 'lucide-react';
import { memo, useId, useLayoutEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from 'react';

import {
  elapsedMs, executionMs, ExecutionApproval, SyncCallMetadataFacts, type ExecutionRecord, type Job, type SyncCall,
} from '@/components/execution/records';
import { StatusBadge } from '@/components/indicators/job-status';
import { Timestamp } from '@/components/indicators/timestamp';
import { LastRead, LoadingState } from '@/components/page/state';
import { nextTabIndex } from '@/components/page/tab-bar';
import { Button } from '@/components/ui/button';
import { CopyButton, CopyIdentifier } from '@/components/ui/copy-button';
import { Notice } from '@/components/ui/notice';
import { ApiProblemError } from '@/lib/api';
import { useI18n, type MessageKey } from '@/lib/i18n';
import { formatJobDuration } from '@/lib/time';
import {
  formatByteSize, measureUtf8Bytes, outputViews, parseExecutionResult, splitLogLines,
  type JobProgress, type OutputView, type TerminalOutput,
} from './job-progress';

export type JobDetail = JobProgress & { job: Job; result?: unknown };
export type SyncCallDetail = { call: SyncCall; result?: unknown };

type ViewerProps = { wrapLines: boolean; onToggleWrap: () => void };
type PanelProps = ViewerProps & { detailError: unknown; updatedAt: number; refreshing: boolean; onRetry: () => void };

export function isActiveJob(job: Job) {
  return job.status === 'pending_approval' || job.status === 'queued' || job.status === 'running' || job.status === 'orphaned';
}

export function executionWarning(job: Job): MessageKey | undefined {
  if (job.errorCode === 'approval_context_changed') return 'jobs.approvalContextChanged';
  if (job.status === 'cancelled' && job.startedAt) return 'jobs.stopUnknown';
  if (job.errorCode && ['execution_outcome_unknown', 'agent_disconnected', 'agent_restarted', 'execution_timeout'].includes(job.errorCode)) {
    return 'jobs.outcomeUnknown';
  }
}

export const JobDetailPanel = memo(function JobDetailPanel({
  summary, detail, cancelling, onRequestCancel, ...props
}: PanelProps & {
  summary?: Job;
  detail?: JobDetail;
  cancelling: boolean;
  onRequestCancel: (id: string) => void;
}) {
  const { t } = useI18n();
  return (
    <RecordPanel
      {...props}
      key={detail?.job.id ?? summary?.id}
      record={detail?.job ?? summary}
      mode="async"
      ready={detail !== undefined}
      progress={detail}
      result={detail?.result}
      action={detail && isActiveJob(detail.job) && (
        <Button
          className="danger compact jobs-cancel-button"
          disabled={cancelling || props.detailError != null}
          onClick={() => onRequestCancel(detail.job.id)}
        >
          {t('jobs.cancel')}
        </Button>
      )}
    />
  );
});

export const SyncCallDetailPanel = memo(function SyncCallDetailPanel({
  summary, detail, ...props
}: PanelProps & { summary?: SyncCall; detail?: SyncCallDetail }) {
  return (
    <RecordPanel
      {...props}
      key={detail?.call.id ?? summary?.id}
      record={detail?.call ?? summary}
      mode="sync"
      ready={detail !== undefined}
      result={detail?.result}
    />
  );
});

const detailTabs = [
  { key: 'output', label: 'jobs.output', Icon: SquareTerminal },
  { key: 'target', label: 'execution.targetSummary', Icon: FileText },
  { key: 'timeline', label: 'jobs.timelineSummary', Icon: History },
] as const;
type DetailTab = typeof detailTabs[number]['key'];

function RecordPanel({
  mode, record, ready, result, progress, action, detailError, updatedAt, refreshing, onRetry, ...viewer
}: PanelProps & {
  mode: ExecutionRecord['mode'];
  record: ExecutionRecord | undefined;
  ready: boolean;
  result: unknown;
  progress?: JobProgress;
  action?: ReactNode;
}) {
  const { t, translateError } = useI18n();
  const base = useId();
  const [tab, setTab] = useState<DetailTab>('output');
  const { terminal, truncated, exitCode } = useMemo(() => parseExecutionResult(result), [result]);
  const effectiveExitCode = record?.exitCode ?? exitCode;
  const job = record?.mode === 'async' ? record : undefined;
  const warning = job && executionWarning(job);
  const queued = job && elapsedMs(job.queuedAt, job.startedAt);
  const duration = record?.mode === 'sync' ? record.durationMs : job && executionMs(job);
  const unavailable = detailError instanceof ApiProblemError && detailError.status === 404;
  function showTab(next: DetailTab) {
    setTab(next);
    document.getElementById(`${base}-${next}`)!.focus({ preventScroll: true });
  }

  return (
    <section className="jobs-detail" aria-busy={refreshing} aria-label={t(mode === 'sync' ? 'execution.details' : 'jobs.details')}>
      <div className="jobs-detail-summary">
        {record && (
          <>
            <div className="jobs-detail-identity">
              <h3>
                <code title={record.deviceId}>{record.deviceId || t('execution.controlPlane')}</code>
                <span aria-hidden="true">/</span>
                <code title={record.toolName}>{record.toolName}</code>
              </h3>
              <StatusBadge status={record.status} />
              {effectiveExitCode !== undefined && (
                <span className={effectiveExitCode === 0 ? 'badge success' : 'badge danger'}>
                  {t('jobs.exitCode')} {effectiveExitCode}
                </span>
              )}
              {action}
            </div>
            <div className="jobs-detail-times">
              <span>{t(job?.finishedAt ? 'jobs.finishedOn' : 'jobs.createdOn')} <Timestamp value={job?.finishedAt ?? record.createdAt} relative={false} /></span>
              <span>{t(`execution.${record.mode}`)}</span>
              {queued !== undefined && <span>{t('jobs.queueDuration')} {formatJobDuration(queued)}</span>}
              {duration !== undefined && <span>{t('jobs.execDuration')} {formatJobDuration(duration)}</span>}
              {record.errorCode && record.errorCode !== 'nonzero_exit' && <code className="jobs-detail-error">{record.errorCode}</code>}
              {(truncated || (record.mode === 'sync' && record.truncated)) && <span className="badge warning">{t('jobs.resultTruncated')}</span>}
              {progress?.eventsTruncated && <span className="badge warning">{t('jobs.eventsGap')}</span>}
              <ExecutionApproval record={record} compact />
            </div>
            {record.mode === 'sync' && record.redacted && (
              <p className="jobs-detail-warning">{t('jobs.redactedForClient')}</p>
            )}
            {warning && <p className="jobs-detail-warning" role="status">{t(warning)}</p>}
          </>
        )}
        {detailError != null && (
          <Notice error>
            <p>
              {unavailable && mode === 'sync' ? t('execution.callUnavailable') : translateError(detailError, 'jobs.detailFailed')}
              {ready && <LastRead at={updatedAt} />}
            </p>
            <Button className="compact" disabled={refreshing} onClick={onRetry}>{t('common.retry')}</Button>
          </Notice>
        )}
      </div>
      {!ready && detailError == null && <LoadingState variant="detail" className="jobs-detail-loading" label={t('jobs.loading')} />}
      {record && ready && (
        <>
          <div
            className="jobs-detail-tabs"
            role="tablist"
            aria-label={t('jobs.detailTabs')}
            onKeyDown={event => {
              const current = detailTabs.findIndex(item => item.key === tab);
              const next = nextTabIndex(event.key, current, detailTabs.length);
              if (next === undefined) return;
              event.preventDefault();
              showTab(detailTabs[next].key);
            }}
          >
            {detailTabs.map(({ key, label, Icon }) => (
              <button
                key={key}
                id={`${base}-${key}`}
                type="button"
                role="tab"
                aria-selected={key === tab}
                aria-controls={`${base}-panel-${key}`}
                tabIndex={key === tab ? 0 : -1}
                onClick={() => setTab(key)}
              >
                <Icon className="icon" aria-hidden="true" />
                {t(label)}
              </button>
            ))}
          </div>
          <div
            className="jobs-output-panel"
            id={`${base}-panel-output`}
            role="tabpanel"
            aria-labelledby={`${base}-output`}
            hidden={tab !== 'output'}
          >
            {record.targetSummary && (
              <button className="jobs-target-bar" type="button" aria-label={t('jobs.showTarget')} onClick={() => showTab('target')}>
                <code>{record.targetSummary}</code>
                <span>{t('jobs.showTarget')}</span>
                <ChevronRight className="icon" aria-hidden="true" />
              </button>
            )}
            <OutputViewer
              {...viewer}
              visible={tab === 'output'}
              record={record}
              terminal={terminal}
              result={result}
              progress={progress}
              failed={record.status !== 'succeeded' || (effectiveExitCode !== undefined && effectiveExitCode !== 0)}
            />
          </div>
          <div
            className="jobs-target-panel"
            id={`${base}-panel-target`}
            role="tabpanel"
            tabIndex={0}
            aria-labelledby={`${base}-target`}
            hidden={tab !== 'target'}
          >
            <div className="jobs-target-heading">
              <h3>{t('execution.targetSummary')}</h3>
              {record.targetSummary && (
                <CopyButton
                  text={record.targetSummary}
                  className="compact"
                  variant="ghost"
                  label={t('execution.copyTarget')}
                  copiedLabel={t('common.copied')}
                />
              )}
            </div>
            {record.targetSummary ? (
              <>
                <pre className="jobs-target-summary">{record.targetSummary}</pre>
                <p className="hint">{t('jobs.summaryNotice')}</p>
              </>
            ) : <p className="hint">{t('jobs.noTarget')}</p>}
            <dl className="facts">
              <dt>{t('jobs.device')}</dt><dd><code>{record.deviceId || t('execution.controlPlane')}</code></dd>
              <dt>{t('jobs.tool')}</dt><dd><code>{record.toolName}</code></dd>
              <dt>{t('common.client')}</dt><dd>{record.clientName}</dd>
              <dt>{t('execution.mode')}</dt><dd>{t(`execution.${record.mode}`)}</dd>
            </dl>
          </div>
          <div
            className="jobs-meta-panel"
            id={`${base}-panel-timeline`}
            role="tabpanel"
            tabIndex={0}
            aria-labelledby={`${base}-timeline`}
            hidden={tab !== 'timeline'}
          >
            {record.mode === 'sync' ? <SyncCallMetadataFacts call={record} className="jobs-meta-facts" /> : (
              <dl className="facts jobs-meta-facts">
                <dt>{t('jobs.created')}</dt><dd><Timestamp value={record.createdAt} relative={false} /></dd>
                {record.status === 'pending_approval' && record.approvalExpiresAt && <><dt>{t('jobs.approvalExpires')}</dt><dd><Timestamp value={record.approvalExpiresAt} relative /></dd></>}
                {!record.approval && record.approvalSource && <><dt>{t('approvals.source')}</dt><dd>{t(`approvals.source.${record.approvalSource}`)}</dd></>}
                {record.approvedBy === record.ownerUserId && <><dt>{t('jobs.approvedBy')}</dt><dd>{record.ownerDisplayName}</dd></>}
                {record.approvedAt && <><dt>{t('jobs.approvedAt')}</dt><dd><Timestamp value={record.approvedAt} relative={false} /></dd></>}
                {record.queuedAt && <><dt>{t('jobs.queuedAt')}</dt><dd><Timestamp value={record.queuedAt} relative={false} /></dd></>}
                {record.queuedExpiresAt && isActiveJob(record) && <><dt>{t('jobs.dispatchExpires')}</dt><dd><Timestamp value={record.queuedExpiresAt} /></dd></>}
                {queued !== undefined && <><dt>{t('jobs.queueDuration')}</dt><dd>{formatJobDuration(queued)}</dd></>}
                {record.startedAt && <><dt>{t('jobs.started')}</dt><dd><Timestamp value={record.startedAt} relative={false} /></dd></>}
                {record.finishedAt && <><dt>{t('jobs.finished')}</dt><dd><Timestamp value={record.finishedAt} relative={false} /></dd></>}
                {duration !== undefined && <><dt>{t('jobs.execDuration')}</dt><dd>{formatJobDuration(duration)}</dd></>}
                {record.errorCode && <><dt>{t('jobs.errorCode')}</dt><dd><code>{record.errorCode}</code></dd></>}
                <dt>{t('jobs.timeout')}</dt><dd>{t('jobs.seconds', { seconds: record.timeoutSeconds })}</dd>
                <dt>{t('jobs.id')}</dt>
                <dd>
                  <CopyIdentifier value={record.id} copyAria={t('jobs.copyId')} copyTitle={t('jobs.copyId')} />
                  <p className="hint">{t('jobs.idUse')}</p>
                </dd>
                <dt>{t('common.user')}</dt><dd>{record.ownerDisplayName}</dd>
                <dt>{t('common.client')}</dt><dd>{record.clientName}</dd>
                {record.grantId && <><dt>{t('common.grantId')}</dt><dd><code>{record.grantId}</code></dd></>}
              </dl>
            )}
          </div>
        </>
      )}
    </section>
  );
}

const OutputViewer = memo(function OutputViewer({
  record, visible, result, terminal, failed, progress, wrapLines, onToggleWrap,
}: ViewerProps & {
  record: ExecutionRecord;
  visible: boolean;
  result: unknown;
  terminal: TerminalOutput | null;
  failed: boolean;
  progress?: JobProgress;
}) {
  const { t } = useI18n();
  const running = record.mode === 'async' && isActiveJob(record);
  const { streams, views, preferred } = outputViews({
    terminal, running, failed,
    hasResult: result != null,
    hasHistory: progress !== undefined && (progress.events.length > 0 || progress.eventsTruncated),
  });
  const [selected, setSelected] = useState<OutputView>();
  const view = selected && views.includes(selected) ? selected : preferred;
  const [following, setFollowing] = useState(true);
  const viewport = useRef<HTMLDivElement>(null);
  const positions = useRef(new Map<OutputView, [number, number]>());
  const live = running && view === 'live';
  const chunks = useMemo(() => {
    if (view === 'live' && progress) return progress.events;
    if (view === 'json') return [{ stream: 'stdout', chunk: JSON.stringify(result, null, 2) }];
    if (!terminal) return [];
    if (view === 'stdout' || view === 'stderr') return [{ stream: view, chunk: terminal[view] }];
    const { stdout, stderr } = terminal;
    return [
      { stream: 'stdout', chunk: stdout.endsWith('\n') ? stdout : stdout + '\n' },
      { stream: 'stderr', chunk: stderr },
    ];
  }, [progress, result, terminal, view]);
  const rawText = useMemo(() => chunks.map(item => item.chunk).join(''), [chunks]);
  const split = useMemo(() => splitLogLines(chunks), [chunks]);
  const byteCount = useMemo(() => measureUtf8Bytes(rawText), [rawText]);

  useLayoutEffect(() => {
    if (!visible || !view) return;
    const [left, top] = positions.current.get(view) ?? [0, 0];
    viewport.current!.scrollTo(left, top);
  }, [view, visible]);

  useLayoutEffect(() => {
    if (visible && live && following) viewport.current!.scrollTop = viewport.current!.scrollHeight;
  }, [visible, live, following, chunks, wrapLines]);

  const labels = {
    combined: t('jobs.tabCombined'),
    stdout: t('jobs.tabStdout'),
    stderr: t('jobs.tabStderr'),
    live: t(running ? 'jobs.tabLive' : 'jobs.tabStreamHistory'),
    json: t(terminal ? 'jobs.tabRawJson' : 'jobs.tabJson'),
  };
  const copyLabel = t(view === 'json' ? 'jobs.copyResult' : 'jobs.copyOutput');
  const gutterStyle = { '--gutter-ch': split.gutterChars } as CSSProperties;

  function emptyMessage() {
    if (view !== 'live') return t(view ? 'jobs.emptyStream' : 'jobs.noResult');
    if (progress?.eventsTruncated) return t('jobs.missingProgressHistory');
    if (record.mode === 'async' && record.status === 'pending_approval') {
      return t(record.approvalExpiresAt ? 'jobs.awaitingHuman' : 'jobs.awaitingModel');
    }
    return t(running ? 'jobs.noEvents' : 'jobs.noResult');
  }

  return (
    <div className="jobs-terminal-card">
      {view && (
        <div className="jobs-viewer-toolbar">
          {views.length === 1 ? <strong>{labels[view]}</strong> : (
            <select
              aria-label={t('jobs.viewerTabsAria')}
              value={view}
              onChange={event => setSelected(views[event.currentTarget.selectedIndex])}
            >
              {streams.length > 0 && (
                <optgroup label={t('jobs.result')}>
                  {streams.map(key => <option key={key} value={key}>{labels[key]}</option>)}
                </optgroup>
              )}
              {views.slice(streams.length).map(key => <option key={key} value={key}>{labels[key]}</option>)}
            </select>
          )}
          {split.totalLines > 0 && (
            <>
              <span className="jobs-viewer-stats">
                {t('jobs.lineCount', { count: split.totalLines })} · {formatByteSize(byteCount)}
              </span>
              <div className="jobs-viewer-tools">
                {live && following && <span className="jobs-following-badge">{t('jobs.followingLive')}</span>}
                <Button
                  variant="ghost"
                  className="compact jobs-toolbar-btn"
                  aria-label={t('jobs.wrapLines')}
                  aria-pressed={wrapLines}
                  title={t('jobs.wrapLinesTitle')}
                  onClick={onToggleWrap}
                >
                  <WrapText className="icon" aria-hidden="true" />
                  <span>{t('jobs.wrapLines')}</span>
                </Button>
                <CopyButton
                  key={view}
                  text={rawText}
                  variant="ghost"
                  className="compact jobs-toolbar-btn"
                  ariaLabel={copyLabel}
                  label={copyLabel}
                  title={copyLabel}
                  copiedLabel={t('common.copied')}
                />
              </div>
            </>
          )}
        </div>
      )}
      {view === 'combined' && <p className="jobs-viewer-note">{t('jobs.combinedOrder')}</p>}
      {view === 'live' && split.totalLines > 0 && <p className="jobs-viewer-note">{t('jobs.eventOrder')}</p>}
      <div
        ref={viewport}
        className="jobs-viewer-viewport"
        style={gutterStyle}
        role="region"
        aria-label={view ? labels[view] : t('jobs.output')}
        tabIndex={0}
        onScroll={event => {
          if (!visible || !view) return;
          const el = event.currentTarget;
          positions.current.set(view, [el.scrollLeft, el.scrollTop]);
          if (live) setFollowing(el.scrollHeight - el.scrollTop - el.clientHeight <= 24);
        }}
      >
        {split.totalLines === 0 ? (
          <div className="jobs-viewer-empty">
            <p className="hint">{emptyMessage()}</p>
          </div>
        ) : split.fastMode ? (
          <div className={`jobs-log-fast${wrapLines ? ' is-wrapped' : ''}`}>
            {!wrapLines && (
              <div className="jobs-log-fast-gutter" aria-hidden="true">{split.fastGutterText}</div>
            )}
            <div className={`jobs-log-fast-code${view === 'stderr' ? ' is-stderr' : ''}`}>
              {chunks.length === 1
                ? chunks[0].chunk
                : chunks.map((item, idx) => (
                  <span key={idx} className={item.stream === 'stderr' ? 'jobs-stderr' : undefined}>{item.chunk}</span>
                ))}
            </div>
          </div>
        ) : (
          <div className={`jobs-log-lines${wrapLines ? ' is-wrapped' : ''}`}>
            {split.lines.map(line => (
              <div
                key={line.number}
                className={`jobs-log-line${line.stream === 'stderr' ? ' is-stderr' : ''}`}
                data-ln={line.number}
              >
                <span className="jobs-log-text">
                  {line.segments ? (
                    line.segments.map((seg, i) => (
                      <span key={i} className={seg.stream === 'stderr' ? 'jobs-stderr' : undefined}>{seg.text}</span>
                    ))
                  ) : line.text ? line.text : <br />}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {live && !following && split.totalLines > 0 && (
        <Button className="compact jobs-follow-pill" onClick={() => setFollowing(true)}>
          <ArrowDown className="icon" aria-hidden="true" />
          {t('jobs.followLive')}
        </Button>
      )}
    </div>
  );
});
