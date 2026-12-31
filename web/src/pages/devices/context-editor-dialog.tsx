import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useId, useRef, useState, type ReactNode } from 'react';

import { Timestamp } from '@/components/indicators/timestamp';
import { ConfirmDialog, discardConfirmation } from '@/components/overlays/confirm-dialog';
import { HelpTip } from '@/components/overlays/help-tip';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { useToast } from '@/components/overlays/toast';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { OptionalMark } from '@/components/ui/optional-mark';
import { apiGet, apiPut, ApiProblemError, isReauthCancelled } from '@/lib/api';
import { trimUnicodeEnd, trimUnicodeSpace } from '@/lib/device-description';
import type { Device } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';

type GlobalContextDocument = {
  instructions: string;
  maxBytes: number;
  recommendedChars: number;
  updatedAt?: string;
};

type DeviceContextDocument = {
  context: string;
  maxBytes: number;
};

type DeviceReviewRulesDocument = {
  deviceId: string;
  instructions: string;
  revision: string;
  maxRunes: number;
};

type DeviceEditorProps = {
  device: Device;
  fromDetail?: boolean;
  onClose: () => void;
};

type ContextEditorDialogProps =
  | { mode: 'global'; onClose: () => void }
  | ({ mode: 'device' | 'review' } & DeviceEditorProps);

function utf8Bytes(text: string): number {
  return new TextEncoder().encode(text).length;
}

function runeCount(text: string): number {
  return Array.from(text).length;
}

export function hasInvalidReviewControls(text: string): boolean {
  for (const ch of text) {
    const code = ch.codePointAt(0)!;
    if ((code < 0x20 && ch !== '\n' && ch !== '\r' && ch !== '\t') || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

function BudgetMeter({
  value,
  recommended,
  overLimit,
  countText,
  overBudgetText,
}: {
  value: number;
  recommended: number;
  overLimit: boolean;
  countText: string;
  overBudgetText: string;
}) {
  const overBudget = !overLimit && value > recommended;
  const fillPercent = recommended > 0 ? Math.min(100, Math.round((value / recommended) * 100)) : 0;
  const tone = overLimit ? 'danger' : overBudget ? 'warning' : 'ok';
  return (
    <div className="context-budget">
      <div className="context-budget-bar" aria-hidden="true">
        <div className={`context-budget-fill context-budget-fill--${tone}`} style={{ width: `${fillPercent}%` }} />
      </div>
      <div className="context-budget-meta">
        {overBudget && (
          <span className="context-over-budget">
            {overBudgetText}
          </span>
        )}
        <span className={overLimit ? 'field-count over-limit' : overBudget ? 'field-count over-budget' : 'field-count'} role="status">
          {countText}
        </span>
      </div>
    </div>
  );
}

function GlobalContextDialog({ onClose }: { onClose: () => void }) {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const client = useQueryClient();
  const titleId = useId();
  const formId = useId();
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const query = useQuery<GlobalContextDocument>({
    queryKey: queryKeys.globalContext,
    queryFn: ({ signal }) => apiGet<GlobalContextDocument>('/api/context', signal),
  });
  const [draft, setDraft] = useState<string | null>(null);
  const [confirmDiscard, setConfirmDiscard] = useState(false);

  const loaded = query.data?.instructions ?? '';
  const current = draft ?? loaded;
  const normalized = draft === null ? loaded : trimUnicodeEnd(draft.replace(/\r\n?/g, '\n'));
  const dirty = normalized !== loaded;
  const bytes = utf8Bytes(normalized);
  const chars = runeCount(normalized);
  const overLimit = query.data !== undefined && bytes > query.data.maxBytes;
  const invalid = overLimit || normalized.includes('\0');

  const save = useMutation<GlobalContextDocument, Error, { value: string }>({
    gcTime: 0,
    mutationFn: ({ value }) => apiPut<GlobalContextDocument>('/api/context', { instructions: value }),
    onSuccess: saved => {
      client.setQueryData(queryKeys.globalContext, saved);
      void client.invalidateQueries({ queryKey: queryKeys.devices });
      notify({ tone: 'success', text: t('context.saved') });
      onClose();
    },
    onError: err => {
      if (isReauthCancelled(err)) save.reset();
    },
  });

  function requestClose() {
    if (dirty) {
      setConfirmDiscard(true);
      return;
    }
    onClose();
  }

  function submit() {
    if (save.isPending || !query.data || !dirty || invalid) return;
    save.mutate({ value: normalized });
  }

  return (
    <>
      <ModalDialog
        open
        wide
        busy={save.isPending}
        dirty={dirty}
        protectDraft
        ariaLabelledBy={titleId}
        onClose={requestClose}
        bodyClassName={query.isPending ? 'modal-body--loading' : undefined}
        header={<h2 id={titleId}>{t('context.globalHeading')}</h2>}
        footer={
          query.data ? (
            <div className="actions">
              <Button type="button" disabled={save.isPending} onClick={requestClose}>{t('common.cancel')}</Button>
              <Button variant="primary" type="submit" form={formId} disabled={save.isPending || !dirty || invalid}>
                {save.isPending ? t('common.saving') : t('common.save')}
              </Button>
            </div>
          ) : (
            <Button type="button" onClick={onClose}>{t('common.cancel')}</Button>
          )
        }
      >
        <div className="context-editor">
          {query.isPending && <p className="hint" role="status">{t('common.loading')}</p>}
          {query.error != null && (
            <Notice error>
              {translateError(query.error, 'context.loadFailed')}
              <Button disabled={query.isFetching} onClick={() => void query.refetch()}>{t('common.refresh')}</Button>
            </Notice>
          )}
          {query.data && (
            <form id={formId} className="stack context-editor-form" onSubmit={event => { event.preventDefault(); submit(); }} aria-busy={save.isPending}>
              {save.error != null && !isReauthCancelled(save.error) && <Notice error>{translateError(save.error, 'context.saveFailed')}</Notice>}
              <div className="field">
                <div className="field-label-row">
                  <label htmlFor={`${formId}-context`}>{t('context.editorLabel')}<OptionalMark /></label>
                  <HelpTip
                    side="bottom"
                    label={t('common.helpFor', { title: t('context.editorLabel') })}
                    content={t('context.globalHelp', { recommended: query.data.recommendedChars })}
                  />
                  {query.data.updatedAt && (
                    <span className="hint context-updated">{t('context.updatedAt')} <Timestamp value={query.data.updatedAt} relative={false} /></span>
                  )}
                </div>
                <p className="hint context-editor-security" id={`${formId}-security`}>{t('context.globalHint')}</p>
                <textarea
                  ref={textareaRef}
                  id={`${formId}-context`}
                  aria-describedby={`${formId}-security`}
                  className="context-editor-textarea"
                  name="context"
                  rows={16}
                  value={current}
                  onChange={event => setDraft(event.target.value)}
                  placeholder={t('context.placeholder')}
                  readOnly={save.isPending}
                  aria-invalid={invalid || undefined}
                  spellCheck={false}
                />
                <BudgetMeter
                  value={chars}
                  recommended={query.data.recommendedChars}
                  overLimit={invalid}
                  countText={t('context.globalCount', { chars, recommended: query.data.recommendedChars, bytes, limit: query.data.maxBytes })}
                  overBudgetText={t('context.globalOverRecommended', { recommended: query.data.recommendedChars })}
                />
                {invalid && (
                  <span className="context-over-limit" role="alert">
                    {overLimit ? t('context.overLimit', { limit: query.data.maxBytes }) : t('error.context_invalid')}
                  </span>
                )}
                {!normalized && (
                  <Button variant="ghost" className="compact" disabled={save.isPending} onClick={() => {
                    setDraft(t('context.globalTemplate'));
                    textareaRef.current?.focus({ preventScroll: true });
                  }}>
                    {t('context.insertTemplate')}
                  </Button>
                )}
              </div>
            </form>
          )}
        </div>
      </ModalDialog>
      <ConfirmDialog
        confirmation={confirmDiscard ? discardConfirmation(t, onClose) : null}
        onCancel={() => setConfirmDiscard(false)}
      />
    </>
  );
}

function DeviceTextDialog({
  title, busy, dirty, onClose, onSave, children,
}: {
  title: string;
  busy: boolean;
  dirty: boolean;
  onClose: () => void;
  onSave: (() => void) | null;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const titleId = useId();
  const formId = useId();
  const [confirmDiscard, setConfirmDiscard] = useState(false);

  function requestClose() {
    if (dirty) setConfirmDiscard(true);
    else onClose();
  }

  return (
    <>
      <ModalDialog
        open
        wide
        busy={busy}
        dirty={dirty || busy}
        protectDraft
        ariaLabelledBy={titleId}
        onClose={requestClose}
        header={<h2 id={titleId}>{title}</h2>}
        footer={
          <>
            <Button disabled={busy} onClick={requestClose}>{t('common.cancel')}</Button>
            <Button variant="primary" type="submit" form={formId} disabled={busy || !onSave}>
              {busy ? t('common.saving') : t('common.save')}
            </Button>
          </>
        }
      >
        <form id={formId} className="device-text-editor" aria-busy={busy} onSubmit={event => {
          event.preventDefault();
          if (!busy && onSave) onSave();
        }}>
          {children}
        </form>
      </ModalDialog>
      <ConfirmDialog
        confirmation={confirmDiscard ? discardConfirmation(t, onClose) : null}
        onCancel={() => setConfirmDiscard(false)}
      />
    </>
  );
}

function DeviceContextDialog({ device, fromDetail, onClose }: DeviceEditorProps) {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const client = useQueryClient();
  const hintId = useId();
  const textarea = useRef<HTMLTextAreaElement>(null);
  const path = `/api/devices/${encodeURIComponent(device.id)}/context`;
  const key = queryKeys.deviceContext(device.id, device.generation);
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => apiGet<DeviceContextDocument>(path, signal),
  });
  const [draft, setDraft] = useState<string | null>(null);
  const loaded = query.data === undefined ? '' : query.data.context;
  const normalized = draft === null ? loaded : trimUnicodeEnd(draft.replace(/\r\n?/g, '\n'));
  const dirty = normalized !== loaded;
  const bytes = utf8Bytes(normalized);
  const overLimit = query.data !== undefined && bytes > query.data.maxBytes;
  const invalid = overLimit || normalized.includes('\0');

  const save = useMutation({
    gcTime: 0,
    mutationFn: (context: string) => apiPut<DeviceContextDocument>(path, { context }, { ifMatch: `"${device.generation}"` }),
    onSuccess: saved => {
      client.setQueryData(key, saved);
      void client.invalidateQueries({ queryKey: queryKeys.devices });
      notify({ tone: 'success', text: t('context.saved') });
      onClose();
    },
  });

  return (
    <DeviceTextDialog
      title={fromDetail ? t('context.deviceOpen') : t('context.deviceOpen') + ' · ' + device.id}
      busy={save.isPending}
      dirty={dirty}
      onClose={onClose}
      onSave={query.data && dirty && !invalid ? () => save.mutate(normalized) : null}
    >
      {query.isPending && <p className="hint" role="status">{t('common.loading')}</p>}
      {query.error && (
        <Notice error>
          {translateError(query.error, 'context.loadFailed')}
          <Button disabled={query.isFetching} onClick={() => void query.refetch()}>{t('common.refresh')}</Button>
        </Notice>
      )}
      {query.data && (
        <>
          {save.error && !isReauthCancelled(save.error) && <Notice error>{translateError(save.error, 'context.saveFailed')}</Notice>}
          <p className="hint" id={hintId}>{t('context.clientNotice')}</p>
          <textarea
            ref={textarea}
            aria-label={t('context.editorLabel')}
            aria-describedby={`${hintId} ${hintId}-count`}
            className="context-editor-textarea"
            name="context"
            value={draft ?? loaded}
            onChange={event => setDraft(event.target.value)}
            placeholder={t('context.placeholder')}
            readOnly={save.isPending}
            aria-invalid={invalid || undefined}
            spellCheck={false}
          />
          <div className="field-footnote">
            {invalid ? (
              <span className="context-over-limit" role="alert">
                {overLimit ? t('context.overLimit', { limit: query.data.maxBytes }) : t('error.context_invalid')}
              </span>
            ) : !normalized && (
              <Button variant="ghost" className="compact" disabled={save.isPending} onClick={() => {
                setDraft(t('context.deviceTemplate'));
                textarea.current?.focus({ preventScroll: true });
              }}>{t('context.template')}</Button>
            )}
            <span id={hintId + '-count'} className={invalid ? 'field-count over-limit' : 'field-count'} role="status">
              {t('context.bytes', { bytes, limit: query.data.maxBytes })}
            </span>
          </div>
        </>
      )}
    </DeviceTextDialog>
  );
}

function DeviceReviewDialog({ device, fromDetail, onClose }: DeviceEditorProps) {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const client = useQueryClient();
  const hintId = useId();
  const impactId = useId();
  const path = `/api/devices/${encodeURIComponent(device.id)}/review-rules`;
  const key = queryKeys.deviceReviewRules(device.id, device.generation);
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => apiGet<DeviceReviewRulesDocument>(path, signal),
  });
  const review = query.data;
  const [draft, setDraft] = useState<{ text: string; baseRevision: string } | null>(null);
  const loaded = review === undefined ? '' : review.instructions;
  const normalized = draft === null ? loaded : trimUnicodeSpace(draft.text.replace(/\r\n?/g, '\n'));
  const dirty = normalized !== loaded;
  const runes = runeCount(normalized);
  const invalid = hasInvalidReviewControls(normalized) || (review !== undefined && runes > review.maxRunes);
  const save = useMutation({
    gcTime: 0,
    mutationFn: (body: { instructions: string; expectedRevision: string }) =>
      apiPut<DeviceReviewRulesDocument>(path, body, { ifMatch: `"${device.generation}"`, userConfirmed: true }),
    onSuccess: saved => {
      client.setQueryData(key, saved);
      void client.invalidateQueries({ queryKey: queryKeys.devices });
      void client.invalidateQueries({ queryKey: queryKeys.approvalUpstreams });
      notify({ tone: 'success', text: t('context.reviewRulesSaved') });
      onClose();
    },
  });

  // A refresh must not rebase a user's draft onto someone else's rules.
  const conflict = !save.isPending && (
    (draft !== null && review !== undefined && draft.baseRevision !== review.revision)
    || (save.error instanceof ApiProblemError && save.error.status === 409)
  );

  return (
    <DeviceTextDialog
      title={fromDetail ? t('context.reviewOpen') : t('context.reviewOpen') + ' · ' + device.id}
      busy={save.isPending}
      dirty={dirty}
      onClose={onClose}
      onSave={review && draft && dirty && !invalid && !conflict
        ? () => save.mutate({ instructions: normalized, expectedRevision: draft.baseRevision }) : null}
    >
      {query.isPending && <p className="hint" role="status">{t('common.loading')}</p>}
      {query.error && (
        <Notice error>
          {translateError(query.error, 'context.reviewRulesLoadFailed')}
          <Button disabled={query.isFetching} onClick={() => void query.refetch()}>{t('common.refresh')}</Button>
        </Notice>
      )}
      {review && (
        <>
          {conflict ? (
            <Notice warning>
              {t('context.reviewRulesConflict')}
              <Button disabled={query.isFetching} onClick={async () => {
                const result = await query.refetch();
                if (result.isSuccess) {
                  save.reset();
                  setDraft(null);
                }
              }}>{t('context.discardReviewDraft')}</Button>
            </Notice>
          ) : save.error && !isReauthCancelled(save.error) && (
            <Notice error>{translateError(save.error, 'context.reviewRulesSaveFailed')}</Notice>
          )}
          <p className="hint" id={hintId}>{t('context.reviewNotice')}</p>
          <textarea
            aria-label={t('context.reviewRulesLabel')}
            aria-describedby={`${hintId} ${hintId}-count ${impactId}`}
            className="context-editor-textarea"
            name="instructions"
            value={draft === null ? loaded : draft.text}
            onChange={event => setDraft({
              text: event.target.value,
              baseRevision: draft === null ? review.revision : draft.baseRevision,
            })}
            placeholder={t('context.reviewRulesPlaceholder')}
            readOnly={save.isPending || (conflict && query.isFetching)}
            aria-invalid={invalid || undefined}
            spellCheck={false}
          />
          <div className="field-footnote">
            {invalid && <span className="context-over-limit" role="alert">{t('error.device_review_rules_invalid')}</span>}
            <span id={hintId + '-count'} className={invalid ? 'field-count over-limit' : 'field-count'} role="status">
              {t('context.reviewCount', { runes, limit: review.maxRunes })}
            </span>
          </div>
          <p className="hint" id={impactId}>{t('context.reviewImpact')}</p>
        </>
      )}
    </DeviceTextDialog>
  );
}

export function ContextEditorDialog(props: ContextEditorDialogProps) {
  if (props.mode === 'global') return <GlobalContextDialog onClose={props.onClose} />;
  if (props.mode === 'review') return <DeviceReviewDialog {...props} />;
  return <DeviceContextDialog {...props} />;
}
