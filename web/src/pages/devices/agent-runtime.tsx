import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';

import { ConfirmDialog, discardConfirmation, type Confirmation } from '@/components/overlays/confirm-dialog';
import { HelpTip } from '@/components/overlays/help-tip';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { useToast } from '@/components/overlays/toast';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { OptionalMark } from '@/components/ui/optional-mark';
import { Switch } from '@/components/ui/switch';
import { useMountedRef } from '@/hooks/use-mounted';
import { ApiProblemError, apiGet, apiPut, isAccessDenied, isReauthCancelled } from '@/lib/api';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';

type RuntimeState = {
  debug: boolean;
  logOutput: 'stdout' | 'file';
  logDirectory?: string;
  logFile?: string;
};

type RuntimeSnapshot = {
  revision: string;
  state: RuntimeState;
  defaultLogDirectory?: string;
  logFallback?: boolean;
};

type RuntimeForm = {
  snapshot: RuntimeSnapshot;
  debug: boolean;
  logOutput: RuntimeState['logOutput'];
  logDirectory: string;
};

type RuntimeChange = { reset: true } | Omit<RuntimeState, 'logFile'>;

function snapshotToForm(snapshot: RuntimeSnapshot): RuntimeForm {
  return {
    snapshot,
    debug: snapshot.state.debug,
    logOutput: snapshot.state.logOutput,
    logDirectory: snapshot.state.logDirectory ?? '',
  };
}

export function AgentRuntimeDialog({ id, fromDetail, onClose }: { id: string; fromDetail: boolean; onClose: () => void }) {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const mounted = useMountedRef();
  const queryClient = useQueryClient();
  const titleID = useId();
  const formId = useId();
  const feedback = useRef<HTMLDivElement>(null);
  const [draft, setDraft] = useState<RuntimeForm | null>(null);
  const [review, setReview] = useState<'discard' | 'reload' | { restoreRevision: string } | null>(null);
  const [requireRefresh, setRequireRefresh] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  const path = `/api/devices/${encodeURIComponent(id)}/runtime`;
  const queryKey = queryKeys.deviceRuntime(id);
  const runtime = useQuery({
    queryKey,
    queryFn: ({ signal }) => apiGet<RuntimeSnapshot>(path, signal),
    staleTime: 0,
  });
  const { mutateAsync: saveRuntime, isPending: saving, variables } = useMutation({
    mutationFn: (body: RuntimeChange & { revision: string }) => apiPut<RuntimeSnapshot>(path, body),
    onSuccess: () => queryClient.invalidateQueries({ queryKey, exact: true }),
  });

  const { isFetching: loading, error: loadError } = runtime;
  const unavailable = isAccessDenied(loadError) || isAccessDenied(saveError) ||
    (loadError instanceof ApiProblemError && loadError.status === 404) ||
    (saveError instanceof ApiProblemError && saveError.status === 404);
  const current = !unavailable && runtime.isSuccess && runtime.isFetchedAfterMount ? runtime.data : undefined;
  const form = unavailable ? null : draft ?? (current ? snapshotToForm(current) : null);
  const active = current?.state;
  const defaultLogDirectory = form?.snapshot.defaultLogDirectory;
  const changed = draft !== null && form !== null;
  const stale = changed && draft.snapshot.revision !== current?.revision;
  const blocked = requireRefresh || stale || loadError !== null;
  const canWrite = form !== null && !blocked && !loading && !saving;
  const restoring = saving && variables && 'reset' in variables;

  useEffect(() => {
    if (unavailable) {
      setDraft(null);
      setReview(null);
    } else if (review && typeof review === 'object' && (!canWrite || review.restoreRevision !== current?.revision)) {
      setReview(null);
    }
  }, [unavailable, review, canWrite, current?.revision]);

  function close() {
    if (saving) return;
    if (changed) setReview('discard');
    else onClose();
  }

  async function load() {
    const result = await runtime.refetch();
    if (result.isSuccess && mounted.current) {
      setRequireRefresh(false);
      setDraft(null);
      setSaveError(null);
    }
  }

  function edit(changes: Partial<Omit<RuntimeForm, 'snapshot'>>) {
    if (!form) return;
    const next = { ...form, ...changes };
    const original = form.snapshot.state;
    const dirty = next.debug !== original.debug || next.logOutput !== original.logOutput ||
      (next.logOutput === 'file' && next.logDirectory !== (original.logDirectory ?? ''));
    setDraft(dirty ? next : null);
    setSaveError(null);
  }

  async function apply(change: RuntimeChange) {
    if (!canWrite) return;
    // A device event can invalidate the reviewed revision before React renders the new snapshot.
    const latest = queryClient.getQueryState<RuntimeSnapshot>(queryKey);
    if (latest?.status !== 'success' || latest.fetchStatus !== 'idle' || latest.isInvalidated ||
      latest.data?.revision !== form.snapshot.revision) return;
    setSaveError(null);
    try {
      await saveRuntime({ revision: form.snapshot.revision, ...change });
      if (!mounted.current) return;
      setDraft(null);
      notify({ tone: 'success', text: t('reset' in change ? 'deviceRuntime.restored' : 'deviceRuntime.applied') });
    } catch (error) {
      if (!mounted.current || isReauthCancelled(error)) return;
      if (!(error instanceof ApiProblemError) || ![
        'agent_runtime_rejected', 'agent_runtime_busy', 'agent_runtime_log_destination', 'invalid_request',
      ].includes(error.code)) {
        // Require a new snapshot after a stale revision or an unconfirmed write.
        setRequireRefresh(true);
      }
      setSaveError(error);
    }
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!form || !changed) return;
    void apply({
      debug: form.debug,
      logOutput: form.logOutput,
      ...(form.logOutput === 'file' && { logDirectory: form.logDirectory }),
    });
  }

  const error = loadError ?? saveError;
  const errorText = error == null ? '' : translateError(error, loadError ? 'deviceRuntime.loadFailed' : 'error.agent_runtime_unconfirmed');
  const detail = error instanceof ApiProblemError ? error.detail : undefined;
  const warning = stale && !saving && !errorText;
  useLayoutEffect(() => {
    feedback.current?.scrollIntoView({ block: 'nearest' });
  }, [error, warning]);

  let confirmation: Confirmation | null = null;
  if (review === 'discard') {
    confirmation = discardConfirmation(t, onClose);
  } else if (review === 'reload') {
    confirmation = {
      title: t('common.discardTitle'),
      body: t('deviceRuntime.reloadHint'),
      action: t('deviceRuntime.reload'),
      onAccept: load,
    };
  } else if (review && canWrite && review.restoreRevision === current?.revision) {
    confirmation = {
      title: t('deviceRuntime.restoreTitle', { id }),
      body: <div className="stack">
        <p>{t('deviceRuntime.restoreImpact')}</p>
        {changed && <strong>{t('deviceRuntime.restoreDraft')}</strong>}
      </div>,
      action: t('deviceRuntime.confirmRestore'),
      onAccept: () => { void apply({ reset: true }); },
    };
  }

  return <>
    <ModalDialog
      open
      busy={saving}
      dirty={changed || saving}
      protectDraft
      backdropDismiss
      ariaLabelledBy={titleID}
      onClose={close}
      header={
        <>
          <h2 id={titleID}>{fromDetail ? t('deviceRuntime.detailTitle') : t('deviceRuntime.title', { id })}</h2>
          <p className="hint">{t('deviceRuntime.lifetime')}</p>
        </>
      }
      footer={
        <>
          {changed && !blocked && (
            <Button variant="ghost" className="agent-runtime-undo" disabled={saving}
              onClick={() => { setDraft(null); setSaveError(null); }}>{t('deviceRuntime.undo')}</Button>
          )}
          <Button disabled={saving} onClick={close}>{t('common.cancel')}</Button>
          {blocked || !form ? (
            <Button disabled={loading || saving} onClick={() => changed ? setReview('reload') : void load()}>
              {t(changed ? 'deviceRuntime.reload' : 'common.refresh')}
            </Button>
          ) : (
            <Button variant="primary" type="submit" form={formId} disabled={!canWrite || !changed}>
              {t(saving && !restoring ? 'deviceRuntime.applying' : 'deviceRuntime.apply')}
            </Button>
          )}
        </>
      }
    >
      {loading && !form && <p className="hint" role="status">{t('deviceRuntime.loading')}</p>}
      {current?.logFallback && <Notice warning>{t('deviceRuntime.logFallback')}</Notice>}
      {(errorText || warning) && (
        <div ref={feedback}>
          {errorText ? <Notice error><p>{errorText}</p>{detail && detail !== errorText && <p>{detail}</p>}</Notice>
            : <Notice warning>{t('error.agent_runtime_conflict')}</Notice>}
        </div>
      )}
      {active && (
        <div className="agent-runtime-current">
          <strong>{t(requireRefresh ? 'deviceRuntime.previous' : 'deviceRuntime.active')}</strong>
          <span>{t(active.debug && !current.logFallback ? 'deviceRuntime.debugOn' : 'deviceRuntime.debugOff')} · {t(
            active.logOutput === 'file' ? 'deviceRuntime.file' : 'deviceRuntime.stdout'
          )}</span>
          {active.logFile && <p>{t('deviceRuntime.logFile')} <code>{active.logFile}</code></p>}
          {!active.logFile && active.logDirectory && <p>{t('deviceRuntime.logDirectory')} <code>{active.logDirectory}</code></p>}
        </div>
      )}
      <form id={formId} className="stack" onSubmit={save} aria-busy={loading || saving}>
        {form && (
          <>
            {changed && <strong className="agent-runtime-draft">{t('deviceRuntime.draft')}</strong>}
            <div className="stack agent-runtime-debug">
              <Switch checked={form.debug} onCheckedChange={debug => edit({ debug })} disabled={saving || blocked} label={t('deviceRuntime.debug')} />
              <p className="hint">{t('deviceRuntime.debugHint')}</p>
            </div>
            <div className="field">
              <label htmlFor={`${titleID}-log-output`}>{t('deviceRuntime.logOutput')}</label>
              <select
                id={`${titleID}-log-output`}
                value={form.logOutput}
                onChange={event => edit({ logOutput: event.currentTarget.value === 'file' ? 'file' : 'stdout' })}
                disabled={saving || blocked}
              >
                <option value="stdout">{t('deviceRuntime.stdout')}</option>
                <option value="file">{t('deviceRuntime.file')}</option>
              </select>
            </div>
            {form.logOutput === 'file' && (
              <div className="field">
                <div className="field-label-row">
                  <label htmlFor={`${titleID}-log-directory`}>{t('deviceRuntime.logDirectory')}{defaultLogDirectory && <OptionalMark />}</label>
                  <HelpTip label={t('common.helpFor', { title: t('deviceRuntime.logDirectory') })} content={t('deviceRuntime.logFileHelp')} />
                </div>
                <input
                  id={`${titleID}-log-directory`}
                  className="agent-runtime-path"
                  value={form.logDirectory}
                  placeholder={defaultLogDirectory}
                  onChange={event => edit({ logDirectory: event.currentTarget.value })}
                  onFocus={event => event.currentTarget.scrollIntoView({ block: 'nearest' })}
                  aria-describedby={`${titleID}-log-directory-hint`}
                  autoComplete="off"
                  spellCheck={false}
                  disabled={saving || blocked}
                  required={!defaultLogDirectory}
                />
                <p className="hint" id={`${titleID}-log-directory-hint`}>
                  {t(defaultLogDirectory ? 'deviceRuntime.logDirectoryDefaultHint' : 'deviceRuntime.logDirectoryHint')}
                </p>
              </div>
            )}
          </>
        )}
      </form>
      {form && (
        <div className="agent-runtime-restore">
          <Button disabled={!canWrite} onClick={() => setReview({ restoreRevision: form.snapshot.revision })}>
            {t(restoring ? 'deviceRuntime.restoring' : 'deviceRuntime.restore')}
          </Button>
          <p className="hint">{t('deviceRuntime.restoreHint')}</p>
        </div>
      )}
    </ModalDialog>
    <ConfirmDialog confirmation={confirmation} onCancel={() => setReview(null)} />
  </>;
}
