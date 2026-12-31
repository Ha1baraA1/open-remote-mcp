import { Eye, EyeOff } from 'lucide-react';
import { useId, useState } from 'react';

import { ModalDialog } from '@/components/overlays/modal-dialog';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { apiPost, apiPut } from '@/lib/api';
import { useI18n } from '@/lib/i18n';
import type { MessageKey } from '@/lib/i18n';
import { Changes, useConfigLabels } from './status-banners';
import type { Outcome, Review, StripResult } from './types';

type ReviewResult = { kind: 'published'; data: Outcome } | { kind: 'strip'; data: StripResult };

export async function submitConfigReview(path: string, review: Review, generation: string): Promise<ReviewResult> {
  const options = { ifMatch: `"${generation}"`, userConfirmed: review.kind !== 'strip' };
  switch (review.kind) {
    case 'publish':
      return { kind: 'published', data: await apiPut<Outcome>(path, {
        ...review.base, config: review.config, confirmEscalation: review.plan.escalations.length > 0,
      }, options) };
    case 'rollback':
      return { kind: 'published', data: await apiPost<Outcome>(`${path}/rollback`, {
        ...review.base, version: review.version, confirmEscalation: review.plan.escalations.length > 0,
      }, options) };
    case 'adopt':
      return { kind: 'published', data: await apiPost<Outcome>(`${path}/adopt`, {
        ...review.base, secrets: review.secrets, confirmEscalation: review.plan.escalations.length > 0,
      }, options) };
    case 'strip':
      return { kind: 'strip', data: await apiPost<StripResult>(`${path}/strip-unsupported`, {
        ...review.base, version: review.version,
      }, { ...options, broadcast: false }) };
  }
}

type AdoptFieldsProps = {
  review: Extract<Review, { kind: 'adopt' }>; busy: boolean; onChange: (name: string, value: string | null) => void;
};

function AdoptFields({ review, busy, onChange }: AdoptFieldsProps) {
  const { t } = useI18n();
  const id = useId();
  const [visible, setVisible] = useState<Set<string>>(() => new Set());
  return (
    <>
      <p>{t('deviceConfig.adoptBody')}</p>
      {review.names.map((name, index) => {
        const showing = visible.has(name);
        const supplied = Object.hasOwn(review.secrets, name);
        const explicitEmpty = supplied && review.secrets[name] === '';
        const inputId = `${id}-${index}`;
        return (
          <div className="field" key={name}>
            <label htmlFor={explicitEmpty ? undefined : inputId}>{name}</label>
            {explicitEmpty ? (
              <div className="actions config-empty-secret-row">
                <span className="badge">{t('deviceConfig.envEmptySelected')}</span>
                <Button disabled={busy} onClick={() => onChange(name, null)}>{t('deviceConfig.envEditValue')}</Button>
              </div>
            ) : (
              <>
                <div className="config-secret-input">
                  <textarea id={inputId} rows={2} className={showing ? undefined : 'config-secret-masked'} value={supplied ? review.secrets[name] : ''}
                    autoComplete="off" spellCheck={false} disabled={busy}
                    onChange={event => onChange(name, event.currentTarget.value || null)} />
                  <Button disabled={busy} aria-label={t(showing ? 'deviceConfig.hideSecret' : 'deviceConfig.showSecret')} aria-pressed={showing}
                    onClick={() => setVisible(current => {
                      const next = new Set(current);
                      if (next.has(name)) next.delete(name);
                      else next.add(name);
                      return next;
                    })}>
                    {showing ? <EyeOff className="icon" aria-hidden="true" /> : <Eye className="icon" aria-hidden="true" />}
                  </Button>
                </div>
                {!supplied && <div><Button disabled={busy} onClick={() => onChange(name, '')}>{t('deviceConfig.envUseEmpty')}</Button></div>}
              </>
            )}
          </div>
        );
      })}
    </>
  );
}

const reviewTitles: Record<Review['kind'], MessageKey> = {
  publish: 'deviceConfig.reviewTitle', rollback: 'deviceConfig.rollbackTitle',
  adopt: 'deviceConfig.adoptTitle', strip: 'deviceConfig.unsupportedTitle',
};

type DialogProps = {
  review: Review | null; dirty: boolean; busy: boolean; stale: boolean; offline: boolean; reauthIncomplete: boolean;
  onAccept: (review: Review) => void; onClose: () => void; onAdoptSecret: (name: string, value: string | null) => void;
};

export function ConfigReviewDialogs({ review, dirty, busy, stale, offline, reauthIncomplete, onAccept, onClose, onAdoptSecret }: DialogProps) {
  const { t } = useI18n();
  const { field } = useConfigLabels();
  const titleId = useId();
  if (!review) return null;
  const escalations = review.kind === 'strip' ? [] : review.plan.escalations;
  const highRisk = review.kind !== 'strip';
  const needsInput = review.kind === 'adopt' && review.names.some(name => !Object.hasOwn(review.secrets, name));
  const actionLabel = review.kind === 'strip' ? 'deviceConfig.strip' : escalations.length ? 'deviceConfig.confirmEscalation' : 'deviceConfig.publish';
  return (
    <ModalDialog
      open
      busy={busy}
      role={highRisk ? 'alertdialog' : 'dialog'}
      ariaLabelledBy={titleId}
      onClose={onClose}
      header={<h2 id={titleId}>{t(reviewTitles[review.kind])}</h2>}
      footer={
        <>
          <Button data-autofocus="true" disabled={busy} onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" disabled={busy || stale || needsInput} onClick={() => onAccept(review)}>
            {t(busy ? review.kind === 'strip' ? 'deviceConfig.checking' : 'deviceConfig.publishing' : actionLabel)}
          </Button>
        </>
      }
    >
      <div className="stack">
        {(review.kind === 'publish' || review.kind === 'rollback') && <>
          {review.kind === 'rollback' && <p>{t('deviceConfig.rollbackBody', { version: review.version })}</p>}
          {review.plan.changes.length > 0 ? <Changes changes={review.plan.changes} />
            : <p className="hint">{t('deviceConfig.matchesReported')}</p>}
          {review.plan.missingFields.length > 0 && <Notice warning>{t('deviceConfig.missingFields', { fields: review.plan.missingFields.join(', ') })}</Notice>}
        </>}
        {review.kind === 'adopt' && <>
          <AdoptFields review={review} busy={busy} onChange={onAdoptSecret} />
          {review.plan.changes.length > 0 && <Changes changes={review.plan.changes} />}
        </>}
        {review.kind === 'strip' && <p>{t('deviceConfig.unsupportedFields', { fields: review.fields.join(', ') })}</p>}
        {dirty && review.kind !== 'publish' && <p className="hint">{t('deviceConfig.replaceDraftConfirm')}</p>}
        {escalations.length > 0 && (
          <Notice warning>
            <strong>{t('deviceConfig.escalationTitle')}</strong>
            <ul className="config-list">{escalations.map((item, index) => <li key={`${item.field}:${index}`}>
              {field(item.field)}{item.detail && <> · <code>{item.detail}</code></>}
            </li>)}</ul>
            <p>{t('deviceConfig.escalationBody')}</p>
          </Notice>
        )}
        {highRisk && offline && !stale && <Notice warning>{t('deviceConfig.offline')}</Notice>}
        {highRisk && <p className="hint">{t('deviceConfig.reauthNeeded')}</p>}
        {reauthIncomplete && <Notice warning>{t('deviceConfig.reauthIncomplete')}</Notice>}
        {stale && <Notice warning>{t('deviceConfig.reviewStale')}</Notice>}
      </div>
    </ModalDialog>
  );
}
