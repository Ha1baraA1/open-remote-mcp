import { useQuery, useQueryClient, type UseQueryResult } from '@tanstack/react-query';
import { type Ref, useContext, useId, useLayoutEffect, useRef } from 'react';
import { useLocation, useParams } from 'react-router';

import { ModalDialog } from '@/components/overlays/modal-dialog';
import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { LastRead, LoadingState, ToolbarPlaceholder } from '@/components/page/state';
import { TabBar } from '@/components/page/tab-bar';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import { useMountedRef } from '@/hooks/use-mounted';
import { usePendingAction } from '@/hooks/use-pending-action';
import { apiGet, ApiProblemError, apiPost, isReauthCancelled, PROBLEM_CODES } from '@/lib/api';
import { configStatusIsError, formatConfigStatus } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { SessionContext } from '@/lib/session-account';
import { ConfigEditor } from './config-editor';
import { EffectiveView, HostConstraints } from './effective-view';
import { ConfigReviewDialogs, submitConfigReview } from './review-dialogs';
import { ConfigStatusBanners, FieldErrors, useConfigLabels } from './status-banners';
import { configBase, draftFromEdit, isCurrentBase, toPayload } from './types';
import type { ConfigBase, Overview, Plan, Review, Tab } from './types';
import { clearRecovery, useConfigDraft } from './use-config-draft';
import { VersionHistory } from './version-history';

export function DeviceConfigPage({ audit = false }: { audit?: boolean }) {
  const { id = '' } = useParams();
  const location = useLocation();
  const title = useRef<HTMLHeadingElement>(null);
  const focusedEntry = useRef<string | null>(null);
  const { userId } = useContext(SessionContext)!;
  const path = `${audit ? '/api/admin/audit/devices' : '/api/devices'}/${encodeURIComponent(id)}/config`;
  const query = useQuery({
    queryKey: queryKeys.deviceConfig(id, audit), queryFn: ({ signal }) => apiGet<Overview>(path, signal),
    refetchOnMount: 'always', gcTime: 0,
  });
  useLayoutEffect(() => {
    // The first report remounts the editor. Keep any focus the user moved outside it while waiting.
    if (focusedEntry.current !== location.key || document.activeElement === document.body) {
      title.current!.focus({ preventScroll: true });
      focusedEntry.current = location.key;
    }
  }, [location.key, query.data?.generation]);
  // Recreating an ID must retire its editor, review dialogs and in-memory secrets together.
  return <DeviceConfig key={JSON.stringify([audit, id, userId, query.data?.generation])}
    id={id} audit={audit} userId={userId} path={path} query={query} titleRef={title} />;
}

type ConfigProps = {
  id: string; audit: boolean; userId: string; path: string; query: UseQueryResult<Overview>; titleRef: Ref<HTMLHeadingElement>;
};

function DeviceConfig({ id, audit, userId, path, query, titleRef }: ConfigProps) {
  const { t, translateError } = useI18n();
  const location = useLocation();
  const labels = useConfigLabels();
  const tabsId = useId();
  const client = useQueryClient();
  const mounted = useMountedRef();
  const { pending: busy, run } = usePendingAction();
  const key = queryKeys.deviceConfig(id, audit);
  const expectedOwner: unknown = audit ? location.state?.auditOwnerId : undefined;
  const expectedGeneration: unknown = audit
    ? client.getQueryData(['device-config', 'audit-registration', location.key, id])
    : location.state?.deviceGeneration;
  const verifying = (expectedGeneration !== undefined || expectedOwner !== undefined) && !query.isFetchedAfterMount;
  const replaced = query.data && (
    (audit && (query.data.deviceId !== id || !query.data.ownerUserId || !query.data.generation)) ||
    (expectedOwner !== undefined && query.data.ownerUserId !== expectedOwner) ||
    (expectedGeneration !== undefined && query.data.generation !== expectedGeneration)
  );
  const overview = verifying || replaced ? undefined : query.data;
  const loading = (query.isPending || verifying) && !query.error;
  useLayoutEffect(() => {
    // Only the config API reports generation. Pin its first verified read for Forward and refresh.
    if (audit && overview && query.isFetchedAfterMount && expectedGeneration === undefined) {
      client.setQueryData(['device-config', 'audit-registration', location.key, id], overview.generation);
    }
  }, [audit, client, expectedGeneration, id, location.key, overview, query.isFetchedAfterMount]);
  const { state, dispatch, draft, edit, dirty, conflict, refreshNeeded, waitingForCommit, recoveryFields, blocker } = useConfigDraft({ overview, audit, userId, id, busy });
  const canEdit = Boolean(!audit && overview?.generation && overview.canEdit && (overview.online || overview.canQueue));
  const canStrip = canEdit && !query.error && !busy && !refreshNeeded;
  const canModify = canStrip && !conflict;
  const canReview = canModify && dirty && state.acknowledged;
  const tabs: Tab[] = canEdit || dirty || state.tab === 'edit' ? ['effective', 'edit', 'history'] : ['effective', 'history'];

  function refresh() {
    void query.refetch();
    if (state.tab === 'history') void client.invalidateQueries({ queryKey: queryKeys.configVersions(id, audit) });
  }

  function fail(error: unknown, base: ConfigBase) {
    const text = translateError(error, 'deviceConfig.actionFailed');
    if (error instanceof ApiProblemError) {
      if (error.code === 'config_stale' || error.code === PROBLEM_CODES.DEVICE_CHANGED) {
        dispatch({ type: 'stale', base, message: { error: true, text } });
        void query.refetch();
        return;
      }
      if (error.code === 'config_read_only' || error.code === 'config_requires_online') void query.refetch();
      if (error.code === 'config_invalid' && error.errors?.length) {
        dispatch({ type: 'feedback', message: null, errors: error.errors });
        return;
      }
      if (error.code === 'unsupported_fields' && error.fields?.length) {
        dispatch({ type: 'feedback', message: { error: true, text: t('deviceConfig.unsupportedFields', { fields: error.fields.join(', ') }) }, errors: [] });
        return;
      }
    }
    dispatch({ type: 'feedback', message: { error: true, text }, errors: [] });
  }

  function verifyFreshBase(base: ConfigBase): boolean {
    if (!overview) return false;
    const current = client.getQueryData<Overview>(key);
    if (current?.generation !== overview.generation || !isCurrentBase(base, current)) {
      fail(new ApiProblemError(409, { code: 'config_stale' }), base);
      return false;
    }
    return true;
  }

  function check() {
    if (!canReview || !draft || !overview) return;
    const names = new Set<string>();
    for (const row of draft.env) {
      const name = row.name.trim();
      if (!name && (row.value !== '' || row.requiresValue || row.restore)) {
        dispatch({ type: 'feedback', message: { error: true, text: t('deviceConfig.envNameRequired') }, errors: [] });
        return;
      }
      if (name && names.has(name)) {
        dispatch({ type: 'feedback', message: null, errors: [{ field: `terminal.env.${name}`, code: 'duplicate' }] });
        return;
      }
      if (name && row.requiresValue) {
        dispatch({ type: 'feedback', message: { error: true, text: t('deviceConfig.envValueRequired', { name }) }, errors: [] });
        return;
      }
      if (name) names.add(name);
    }
    const base = configBase(overview);
    const config = toPayload(draft);
    void run(async () => {
      dispatch({ type: 'feedback', message: null, errors: [] });
      try {
        const plan = await apiPost<Plan>(`${path}/check`, { ...base, config }, { ifMatch: `"${overview.generation}"`, broadcast: false });
        if (!mounted.current || !verifyFreshBase(base)) return;
        if (plan.unsupportedFields.length > 0) {
          const text = t('deviceConfig.unsupportedFields', { fields: plan.unsupportedFields.join(', ') });
          dispatch({ type: 'feedback', message: { error: true, text }, errors: plan.fields });
        } else if (plan.valid && plan.matchesDesired) {
          dispatch({ type: 'feedback', message: { warning: true, text: t('deviceConfig.matchesDesired') } });
        } else if (plan.valid) {
          dispatch({ type: 'review', review: { kind: 'publish', base, config, plan } });
        } else {
          dispatch({ type: 'feedback', message: plan.fields.length ? null : { error: true, text: t('error.config_invalid') }, errors: plan.fields });
        }
      } catch (error) { if (mounted.current) fail(error, base); }
    });
  }

  function rollback(version: number) {
    if (!overview || !canModify) return;
    const base = configBase(overview);
    const capturedEdited = state.edited;
    void run(async () => {
      dispatch({ type: 'feedback', message: null, errors: [] });
      try {
        const plan = await apiPost<Plan>(`${path}/check`, { ...base, version }, { ifMatch: `"${overview.generation}"`, broadcast: false });
        if (!mounted.current || !verifyFreshBase(base)) return;
        if (plan.unsupportedFields.length > 0) {
          dispatch({ type: 'review', review: { kind: 'strip', base, version, fields: plan.unsupportedFields, edited: capturedEdited } });
        } else if (plan.valid) {
          dispatch({ type: 'review', review: { kind: 'rollback', version, base, plan } });
        } else {
          dispatch({ type: 'feedback', message: plan.fields.length ? null : { error: true, text: t('error.config_invalid') }, errors: plan.fields });
        }
      } catch (error) { if (mounted.current) fail(error, base); }
    });
  }

  function adopt() {
    if (!overview?.reported || !canModify) return;
    const base = configBase(overview);
    const names = Object.entries(overview.reported.terminal.env).filter(([, value]) => !value.ref).map(([name]) => name).sort();
    void run(async () => {
      dispatch({ type: 'feedback', message: null, errors: [] });
      try {
        const plan = await apiPost<Plan>(`${path}/check`, { ...base, adopt: true }, { ifMatch: `"${overview.generation}"`, broadcast: false });
        if (!mounted.current || !verifyFreshBase(base)) return;
        if (plan.unsupportedFields.length > 0) {
          const text = t('deviceConfig.unsupportedFields', { fields: plan.unsupportedFields.join(', ') });
          dispatch({ type: 'feedback', message: { error: true, text }, errors: plan.fields });
        } else if (plan.valid) {
          dispatch({ type: 'review', review: { kind: 'adopt', base, plan, names, secrets: {} } });
        } else {
          dispatch({ type: 'feedback', message: plan.fields.length ? null : { error: true, text: t('error.config_invalid') }, errors: plan.fields });
        }
      } catch (error) { if (mounted.current) fail(error, base); }
    });
  }

  function accept(review: Review) {
    if (!overview || !isCurrentBase(review.base, overview) ||
        !(review.kind === 'strip' ? canStrip && review.edited === state.edited : canModify)) return;
    void run(async () => {
      dispatch({ type: 'review', review });
      try {
        const result = await submitConfigReview(path, review, overview.generation);
        if (result.kind === 'strip') {
          if (!mounted.current || review.kind !== 'strip' || !verifyFreshBase(review.base)) return;
          const { config, envMeta, removed } = result.data;
          dispatch({ type: 'strip', review, draft: draftFromEdit(config, review.base, envMeta), message: {
            warning: true, text: `${t('deviceConfig.stripped')} ${removed.join(', ')}`,
          } });
          return;
        }
        if (mounted.current) {
          const outcome = result.data;
          const text = [
            `${t('deviceConfig.versionPublished', { version: outcome.version })} ${formatConfigStatus(t, outcome.status)}`,
            outcome.result && labels.result(outcome.result), outcome.message,
            outcome.staleSessions && t('deviceConfig.staleSessions', { count: outcome.staleSessions }),
          ].filter(Boolean).join(' · ');
          clearRecovery();
          dispatch({
            type: 'publish', committed: { expectedVersion: outcome.version, stateRevision: outcome.stateRevision },
            message: { error: configStatusIsError(outcome.status), warning: outcome.status !== 'applied', text },
            errors: outcome.errors ?? [],
          });
        }
        await Promise.all([false, true].flatMap(scope => [
          client.invalidateQueries({ queryKey: queryKeys.deviceConfig(id, scope) }),
          client.invalidateQueries({ queryKey: queryKeys.configVersions(id, scope) }),
        ]));
      } catch (error) {
        if (!mounted.current || isReauthCancelled(error)) return;
        if (error instanceof ApiProblemError) {
          if (error.code === PROBLEM_CODES.REAUTH_REQUIRED) { dispatch({ type: 'reauthIncomplete' }); return; }
          if (error.code === 'escalation_required' && review.kind !== 'strip') {
            const escalations = error.escalations ?? [];
            dispatch({ type: 'review', review: { ...review, plan: { ...review.plan, escalations } } });
            return;
          }
          if (error.code === 'unsupported_fields' && review.kind === 'rollback') {
            dispatch({ type: 'review', review: { kind: 'strip', base: review.base, version: review.version, fields: error.fields ?? [], edited: state.edited } });
            return;
          }
          if (error.code === 'config_secrets_required' && review.kind === 'adopt' && error.names?.length) {
            dispatch({ type: 'review', review: { ...review, names: [...new Set([...review.names, ...error.names])] } });
            return;
          }
        }
        dispatch({ type: 'review', review: null });
        fail(error, review.base);
      }
    });
  }

  function strip(version: number, fields: string[]) {
    if (overview && canStrip) dispatch({ type: 'review', review: { kind: 'strip', version, fields, base: configBase(overview), edited: state.edited } });
  }

  function discard() {
    clearRecovery();
    dispatch({ type: 'discard' });
  }

  const baseVersion = draft?.baseVersion;
  const reviewStale = Boolean(state.review && overview && (!canEdit || query.error || refreshNeeded || !isCurrentBase(state.review.base, overview) ||
    (state.review.kind === 'strip' ? state.review.edited !== state.edited : conflict)));
  const editFormId = `${tabsId}-edit-form`;
  const canDiscardDraft = !busy && dirty && !refreshNeeded;
  const tabItems = tabs.map(tab => ({ id: tab, label: t(`deviceConfig.tab.${tab}`) }));

  return (
    <>
      <PageFrame
        layout="settings"
        busy={query.isFetching}
        className="device-config"
        heading={(
          <PageHeader
            title={t('deviceConfig.pageTitle', { id })}
            titleRef={titleRef}
            help={t('deviceConfig.lead')}
            meta={audit ? t('deviceConfig.auditLead') : undefined}
            actions={<RefreshButton loading={query.isFetching} disabled={busy} label={t('common.refresh')} onClick={refresh} />}
          />
        )}
        tabs={loading ? <ToolbarPlaceholder /> : overview ? (
          <TabBar
            ariaLabel={t('deviceConfig.pageTitle', { id })}
            tabs={tabItems}
            activeTab={state.tab}
            panelId={`${tabsId}-panel`}
            idPrefix={tabsId}
            onSelect={tab => {
              document.getElementById(`${tabsId}-panel`)!.closest<HTMLElement>('[data-page-scroll]')!.scrollTop = 0;
              dispatch({ type: 'tab', tab });
            }}
          />
        ) : undefined}
        dock={overview && state.tab === 'edit' && draft ? (
          <div className="config-banner-inline">
            <span className={dirty ? 'state-dot warning' : 'hint'} role="status">{t(dirty ? 'deviceConfig.dirty' : 'deviceConfig.clean')}</span>
            <div className="actions actions-end">
              <Button disabled={!canDiscardDraft} onClick={discard} aria-label={t('deviceConfig.discard')}>
                <span>{t('deviceConfig.discard')}</span><span>{t('deviceConfig.discardShort')}</span>
              </Button>
              <Button variant="primary" type="submit" form={editFormId} disabled={!canReview}
                aria-label={t(busy ? 'deviceConfig.checking' : 'deviceConfig.review')}>
                {busy ? t('deviceConfig.checking') : <>
                  <span>{t('deviceConfig.review')}</span><span>{t('deviceConfig.reviewShort')}</span>
                </>}
              </Button>
            </div>
          </div>
        ) : undefined}
      >
        {state.message && <Notice error={state.message.error} warning={state.message.warning}
          onDismiss={() => dispatch({ type: 'feedback', message: null })}>{state.message.text}</Notice>}
        <FieldErrors errors={state.errors} />
        {query.error && <Notice error>
          {translateError(query.error, 'deviceConfig.loadFailed')}{overview && <LastRead at={query.dataUpdatedAt} />}
        </Notice>}
        {waitingForCommit && !query.isFetching && <Notice warning>{t('deviceConfig.publishedRefreshFailed')}</Notice>}
        {replaced && !verifying && <Notice error>{t('error.device_changed')}</Notice>}
        {loading && <LoadingState variant="settings" label={t('deviceConfig.loading')} />}
        {overview && <>
          {conflict && <Notice error>
            <p>{baseVersion === overview.desiredVersion || baseVersion === undefined
                ? t('deviceConfig.draftConflictRefresh')
                : t('deviceConfig.draftConflict', { base: baseVersion, current: overview.desiredVersion })}</p>
            <div className="actions">
              <Button disabled={busy || query.isFetching || refreshNeeded} onClick={discard}>{t('deviceConfig.discardConflict')}</Button>
            </div>
          </Notice>}
          {state.omissions.length > 0 && <Notice warning>
            <p>{t('deviceConfig.recoveryOmitted', { fields: recoveryFields })}</p>
            {!state.acknowledged && <Button onClick={() => dispatch({ type: 'acknowledge' })}>{t('deviceConfig.recoveryAcknowledge')}</Button>}
          </Notice>}
          <div className="card-list" id={`${tabsId}-panel`} role="tabpanel" tabIndex={0} aria-labelledby={`${tabsId}-${state.tab}`}>
            <ConfigStatusBanners overview={overview} audit={audit} blocked={!canModify} tab={state.tab} baseVersion={baseVersion}
              onRepublish={() => rollback(overview.desiredVersion)} onAdopt={adopt} />
            {state.tab === 'effective' && <EffectiveView overview={overview} audit={audit} />}
            {state.tab === 'edit' && draft && <>
              <ConfigEditor formId={editFormId} draft={draft} windows={overview.platform === 'windows'} shells={overview.capabilities?.shells ?? []}
                busy={busy} disabled={!canStrip} canReview={canReview}
                onChange={patch => edit({ ...draft, ...patch })} onReview={check} />
              <HostConstraints overview={overview} />
            </>}
            {state.tab === 'edit' && !draft && waitingForCommit && query.isFetching && <LoadingState variant="settings" label={t('deviceConfig.loading')} />}
            {state.tab === 'history' && <VersionHistory id={id} generation={overview.generation} path={path} audit={audit} busy={busy} canModify={canModify} canStrip={canStrip}
              onRollback={rollback} onStrip={strip} />}
          </div>
        <ConfigReviewDialogs review={state.review} dirty={dirty} busy={busy} stale={reviewStale} offline={!overview.online} reauthIncomplete={state.reauthIncomplete}
          onAccept={accept} onClose={() => dispatch({ type: 'review', review: null })}
          onAdoptSecret={(name, value) => dispatch({ type: 'adoptSecret', name, value })} />
      </>}
      {!busy && blocker.state === 'blocked' && <ModalDialog open role="alertdialog" onClose={blocker.reset} ariaLabelledBy={`${tabsId}-leave`}
        header={<h2 id={`${tabsId}-leave`}>{t('deviceConfig.leaveTitle')}</h2>}
        footer={
          <>
            <Button data-autofocus="true" onClick={blocker.reset}>{t('common.cancel')}</Button>
            <Button className="danger" onClick={blocker.proceed}>{t('deviceConfig.leaveAction')}</Button>
          </>
        }
      >
        <p>{t('deviceConfig.leaveBody')}</p>
      </ModalDialog>}
      </PageFrame>
    </>
  );
}
