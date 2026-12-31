import { useI18n, type MessageKey } from '@/lib/i18n';

export const JOB_STATUSES = [
  'pending_approval',
  'queued',
  'running',
  'orphaned',
  'succeeded',
  'failed',
  'cancelled',
  'denied',
  'approval_timeout',
] as const;

export type JobStatus = (typeof JOB_STATUSES)[number];

const JOB_STATUS_SET: ReadonlySet<string> = new Set(JOB_STATUSES);

export function isJobStatus(value: string): value is JobStatus {
  return JOB_STATUS_SET.has(value);
}

export function StatusBadge({ status }: { status: JobStatus }) {
  const { t } = useI18n();
  const tone = status === 'succeeded'
    ? 'success'
    : status === 'failed' || status === 'denied' || status === 'approval_timeout'
      ? 'danger'
      : status === 'pending_approval' || status === 'orphaned'
        ? 'warning'
        : 'info';
  return <span className={`badge ${tone}`}>{t(`jobs.status.${status}` as MessageKey)}</span>;
}
