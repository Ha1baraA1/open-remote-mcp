import { useEffect, useState } from 'react';

import { ConfirmDialog } from '@/components/overlays/confirm-dialog';
import { EditableSetting, useFormAction } from '@/components/settings/setting-form';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { useLeaveProtection } from '@/hooks/use-leave-protection';
import { usePendingAction } from '@/hooks/use-pending-action';
import { ApiProblemError } from '@/lib/api';
import type { ApprovalDefaults } from '@/lib/approval';
import { useI18n } from '@/lib/i18n';

export type ExecutionRetention = {
  retentionDays: number;
  maxRetainedJobs: number;
};

type LimitSettingProps = {
  revision: string;
  onReload: () => Promise<boolean>;
} & ({
  kind: 'approval';
  initial: ApprovalDefaults;
  onSave: (approvalDefaults: ApprovalDefaults, expectedRevision: string, reviewed: boolean) => Promise<unknown>;
} | {
  kind: 'retention';
  initial: ExecutionRetention;
  onSave: (executionRetention: ExecutionRetention, expectedRevision: string, reviewed: boolean) => Promise<unknown>;
});

type Draft = { first: string; second: string; revision: string };

export function LimitSetting(props: LimitSettingProps) {
  const { t, translateError } = useI18n();
  const { busy: saving, attempt, error, clearError } = useFormAction();
  const { pending: reloading, run: reload } = usePendingAction();
  const busy = saving || reloading;
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [review, setReview] = useState<Draft | null>(null);
  const approval = props.kind === 'approval';
  const first = approval ? props.initial.syncHumanTimeoutSeconds : props.initial.retentionDays;
  const second = approval ? props.initial.asyncHumanTimeoutSeconds : props.initial.maxRetainedJobs;
  const firstMax = approval ? 90 : 365, secondMax = approval ? 86400 : 5000;
  const current = draft ?? { first: String(first), second: String(second), revision: props.revision };
  const nextFirst = Number(current.first), nextSecond = Number(current.second);
  const valid = Number.isInteger(nextFirst) && nextFirst >= 1 && nextFirst <= firstMax &&
    Number.isInteger(nextSecond) && nextSecond >= 1 && nextSecond <= secondMax;
  const tighter = valid && (nextFirst < first || nextSecond < second);
  const stale = current.revision !== props.revision || error instanceof ApiProblemError && error.status === 409;
  const action = t(approval ? 'adminSettings.saveTimeouts' : 'adminSettings.saveRetention');
  const warning = t(approval ? 'adminSettings.approvalScope' : 'adminSettings.retentionScope');
  useLeaveProtection(busy ? 'saving' : draft ? 'draft' : null);
  useEffect(() => { if (stale) setReview(null); }, [stale]);

  function edit(next: Draft) {
    if (!stale) clearError();
    setReview(null);
    setDraft(Number(next.first) === first && Number(next.second) === second ? null : next);
  }

  function save() {
    if (busy || !draft || !valid || stale || (tighter && review !== draft)) return;
    void attempt(async () => {
      if (props.kind === 'approval') {
        await props.onSave({ syncHumanTimeoutSeconds: nextFirst, asyncHumanTimeoutSeconds: nextSecond }, draft.revision, tighter);
      } else {
        await props.onSave({ retentionDays: nextFirst, maxRetainedJobs: nextSecond }, draft.revision, tighter);
      }
      setDraft(null);
      setOpen(false);
    });
  }

  const summary = approval ? <>
    <span>{t('adminSettings.syncSeconds', { count: first })}</span>
    <span>{second >= 120 && second % 60 === 0 ? t('adminSettings.asyncMinutes', { count: second / 60 })
      : t('adminSettings.asyncSeconds', { count: second })}</span>
  </> : <>
    <span>{t('adminSettings.keepDays', { count: first })}</span>
    <span>{t('adminSettings.keepJobs', { count: second })}</span>
  </>;

  return (
    <EditableSetting id={approval ? 'approval-defaults-title' : 'execution-retention-title'}
      title={t(approval ? 'adminSettings.approvalDefaults' : 'adminSettings.executionRetention')}
      help={t(approval ? 'adminSettings.approvalDefaultsHint' : 'adminSettings.executionRetentionHint')}
      summary={summary} open={open} onToggle={setOpen} busy={busy} dirty={draft !== null}>
      <form onSubmit={event => {
        event.preventDefault();
        if (busy || !draft || stale || !valid) return;
        if (tighter) setReview(draft);
        else save();
      }}>
        <div className="settings-grid">
          <label className="field">
            {t(approval ? 'adminSettings.syncTimeout' : 'adminSettings.retentionDays')}
            <input name={approval ? 'syncHumanTimeoutSeconds' : 'retentionDays'} type="number" required min={1}
              max={firstMax} disabled={busy} value={current.first}
              onChange={event => edit({ ...current, first: event.currentTarget.value })} />
          </label>
          <label className="field">
            {t(approval ? 'adminSettings.asyncTimeout' : 'adminSettings.maxRetainedJobs')}
            <input name={approval ? 'asyncHumanTimeoutSeconds' : 'maxRetainedJobs'} type="number" required min={1}
              max={secondMax} disabled={busy} value={current.second}
              onChange={event => edit({ ...current, second: event.currentTarget.value })} />
          </label>
        </div>
        {stale ? <Notice warning>{t('adminSettings.approvalConflict')}</Notice>
          : error != null ? <Notice error>{translateError(error, 'error.request_failed')}</Notice>
            : tighter && <p className="settings-warning">{warning}</p>}
        <div className="actions actions-end">
          {draft && <span className="hint">{t('adminSettings.unsaved')}</span>}
          <Button disabled={busy} onClick={() => {
            if (stale) {
              void reload(async () => {
                if (!await props.onReload()) return;
                clearError();
                setDraft(null);
              });
            } else {
              clearError();
              setDraft(null);
              setOpen(false);
            }
          }}>{t(stale ? 'adminSettings.reload' : 'common.cancel')}</Button>
          <Button type="submit" variant="primary" aria-label={action} disabled={busy || !draft || !valid || stale}>
            {t('common.save')}
          </Button>
        </div>
      </form>
      <ConfirmDialog confirmation={review && review === draft && tighter && !stale ? {
        title: t(approval ? 'adminSettings.confirmTimeouts' : 'adminSettings.confirmRetention'),
        body: (
          <div className="stack">
            {nextFirst !== first && (
              <p>{t(approval ? 'adminSettings.reviewSync' : 'adminSettings.reviewDays', { previous: first, next: nextFirst })}</p>
            )}
            {nextSecond !== second && (
              <p>{t(approval ? 'adminSettings.reviewAsync' : 'adminSettings.reviewJobs', { previous: second, next: nextSecond })}</p>
            )}
            {approval && <p>{t('adminSettings.timeoutScope')}</p>}
            <strong>{approval ? warning : t('adminSettings.cleanupWarning')}</strong>
          </div>
        ),
        action,
        onAccept: save,
      } : null} onCancel={() => setReview(null)} />
    </EditableSetting>
  );
}
