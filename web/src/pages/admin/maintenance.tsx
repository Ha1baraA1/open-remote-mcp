import { skipToken, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useContext, useEffect, useImperativeHandle, useLayoutEffect, useRef, useState, type Ref } from 'react';

import { Countdown } from '@/components/indicators/timestamp';
import { ConfirmDialog, type Confirmation } from '@/components/overlays/confirm-dialog';
import { useToast } from '@/components/overlays/toast';
import { LastRead, LoadingState } from '@/components/page/state';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { useLeaveProtection } from '@/hooks/use-leave-protection';
import { useMountedRef } from '@/hooks/use-mounted';
import {
  apiGet, apiPost, apiPut, ApiProblemError, consoleScopeSignal, isAccessDenied, isReauthCancelled, PROBLEM_CODES,
  ReauthCancelledError, refreshPassively, WARNING_CODES, type MutationResult,
} from '@/lib/api';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { SessionContext, type Session } from '@/lib/session-account';

type Maintenance = {
  instanceHost: string;
  paused: boolean;
  debugAvailable: boolean;
  debugEnabled: boolean;
  debugUntil?: string;
};
type Action = { paused: boolean } | { level: 'debug' | 'info' } | 'revoke-all';
type Actor = Pick<Session, 'authScope' | 'userId'>;
type Review = Actor & { state: Maintenance; readAt: number; action: Action };

// Use the dashboard's one-minute freshness window without adding a maintenance poll.
const statusLifetime = 60_000;

function revocationKey(authScope: string, userId: string, host: string | undefined) {
  return ['unconfirmed-instance-revocation', authScope, userId, host] as const;
}

function RevocationNotice({ host }: { host: string }) {
  const { t } = useI18n();
  const { authScope, userId } = useContext(SessionContext)!;
  // Both snapshots list active credentials. Neither can identify which write affected them.
  const audit = useQuery({
    queryKey: [...queryKeys.adminAudit('revoke-all'), authScope, userId, host],
    retry: false,
    staleTime: 0,
    gcTime: 0,
    queryFn: async ({ signal }) => {
      const [tokens, grants] = await refreshPassively(() => Promise.all([
        apiGet<{ tokens: unknown[] }>('/api/admin/audit/tokens', signal),
        apiGet<{ grants: unknown[] }>('/api/admin/audit/grants', signal),
      ]));
      if (!Array.isArray(tokens?.tokens) || !Array.isArray(grants?.grants)) {
        throw new ApiProblemError(200, { code: PROBLEM_CODES.INVALID_RESPONSE });
      }
      return { tokens: tokens.tokens.length, grants: grants.grants.length };
    },
  });
  return (
    <Notice error>
      {t('maintenance.revokeUnknown')}{' '}
      {audit.isFetching ? t('maintenance.auditChecking')
        : audit.isSuccess && !audit.isPaused ? t('maintenance.auditCounts', audit.data) : t('maintenance.auditUnavailable')}{' '}
      {t('maintenance.auditNext')}
    </Notice>
  );
}

async function readMaintenance(signal: AbortSignal): Promise<Maintenance> {
  const state = await apiGet<Maintenance>('/api/admin/maintenance', signal);
  if (typeof state?.paused !== 'boolean' || typeof state.debugAvailable !== 'boolean' || typeof state.debugEnabled !== 'boolean') {
    throw new ApiProblemError(200, { code: PROBLEM_CODES.INVALID_RESPONSE });
  }
  // Older Hubs omit the canonical host. Never substitute the browser's alias.
  if (typeof state.instanceHost !== 'string' || /[\s/?#@]/.test(state.instanceHost)) state.instanceHost = '';
  return state;
}

async function changeMaintenance(action: Action, beforeRetry: () => Promise<boolean>) {
  if (action === 'revoke-all') {
    const result = await apiPost('/api/admin/maintenance/revoke-all', {}, { userConfirmed: true, beforeRetry });
    if (result?.ok === true && result.noticeCode === 'revoke_all') return result;
  } else if ('paused' in action) {
    const result = await apiPut<MutationResult & { paused: boolean }>('/api/admin/maintenance/paused', action,
      { userConfirmed: action.paused, beforeRetry });
    if (result?.paused === action.paused && result.noticeCode === (action.paused ? 'paused' : 'resumed')) return result;
  } else {
    const result = await apiPut<MutationResult & { debugEnabled: boolean }>('/api/admin/maintenance/log-level', action, { beforeRetry });
    if (result?.debugEnabled === (action.level === 'debug') && result.noticeCode === 'log_' + action.level) return result;
  }
  throw new ApiProblemError(200, { code: PROBLEM_CODES.INVALID_RESPONSE });
}

export function MaintenancePage({ refreshRef }: { refreshRef: Ref<() => void> }) {
  const { t, translateNotice, translateError } = useI18n();
  const session = useContext(SessionContext)!;
  const { authScope, userId } = session;
  const { notify } = useToast();
  const mounted = useMountedRef();
  const client = useQueryClient();
  const [intent, setIntent] = useState<Review | null>(null);
  const { data, dataUpdatedAt, error: loadError, isFetching, isFetchedAfterMount, isPaused, isPending, isStale, refetch } = useQuery({
    queryKey: queryKeys.adminMaint,
    queryFn: ({ signal }) => readMaintenance(signal),
    staleTime: statusLifetime,
    refetchOnMount: 'always',
  });
  const maintenance = isAccessDenied(loadError) ? undefined : data;
  // Even a temporary loss of access invalidates an outstanding authentication prompt.
  const generation = useRef(0);
  useLayoutEffect(() => () => { generation.current++; }, [authScope, userId, maintenance, loadError]);
  // Keep the lock across tab changes. Realtime invalidations and passive reads must never clear it.
  const { data: revokeUnknown } = useQuery<boolean>({
    queryKey: revocationKey(authScope, userId, maintenance?.instanceHost),
    queryFn: skipToken,
    gcTime: Infinity,
  });
  const debugUntil = maintenance?.debugEnabled ? maintenance.debugUntil : undefined;
  useEffect(() => {
    if (!debugUntil) return;
    // Only the Hub can confirm expiry. A fast client clock must not turn DEBUG off locally.
    const delay = Date.parse(debugUntil) - Date.now();
    if (!(delay > 0)) return;
    const timer = window.setTimeout(() => {
      void refreshPassively(() => refetch({ cancelRefetch: false }));
    }, delay);
    return () => window.clearTimeout(timer);
  }, [debugUntil, refetch]);

  function currentAdmin(actor: Actor) {
    const login = client.getQueryState<Session>(queryKeys.session);
    return mounted.current && !consoleScopeSignal.aborted && login?.status === 'success' &&
      login.fetchStatus === 'idle' && !login.isInvalidated && login.data!.role === 'admin' &&
      login.data!.userId === actor.userId && login.data!.authScope === actor.authScope;
  }

  const { mutate, isPending: busy, data: result, error: actionError, variables, reset } = useMutation({
    mutationKey: queryKeys.adminMaint,
    networkMode: 'always',
    retry: false,
    gcTime: 0,
    mutationFn: async (review: Review) => {
      const started = generation.current;
      const current = () => {
        const status = client.getQueryState<Maintenance>(queryKeys.adminMaint);
        // Background tabs can defer the stale timer until after an activation event.
        const age = Date.now() - review.readAt;
        const valid = age >= 0 && age < statusLifetime && generation.current === started && currentAdmin(review) &&
          status?.status === 'success' && status.fetchStatus === 'idle' && !status.isInvalidated && status.data === review.state;
        if (!valid && mounted.current) notify({ tone: 'warning', text: t('maintenance.reviewExpired') });
        return valid;
      };
      if (!current()) throw new ReauthCancelledError();
      return changeMaintenance(review.action, async () => {
        await Promise.all([queryKeys.session, queryKeys.adminMaint].map(queryKey =>
          client.refetchQueries({ queryKey, exact: true, type: 'active' }, { cancelRefetch: false })));
        return current();
      });
    },
    onSuccess: result => {
      if (!result.warnings?.includes(WARNING_CODES.JOB_INVALIDATION_DEFERRED)) {
        notify({ tone: 'success', text: translateNotice(result.noticeCode) ?? t('maintenance.actionDone') });
      }
    },
    onError: (error, review) => {
      if (review.action === 'revoke-all' && !consoleScopeSignal.aborted && !isReauthCancelled(error) && !rejected(error)) {
        client.setQueryData(revocationKey(review.authScope, review.userId, review.state.instanceHost), true);
      }
    },
    onSettled: () => refreshPassively(() => client.invalidateQueries({ queryKey: queryKeys.adminMaint })),
  });
  useLeaveProtection(busy ? 'saving' : null);

  const expired = maintenance && isStale && !isFetching && !isPaused && !loadError;
  const disabled = busy || !isFetchedAfterMount || isStale || isFetching || isPaused || loadError !== null;
  const revokeDisabled = disabled || revokeUnknown || !maintenance?.instanceHost;
  function review(state: Maintenance, action: Action): Review {
    return { state, action, authScope, userId, readAt: dataUpdatedAt };
  }

  function submit(review: Review) {
    if (disabled || (review.action === 'revoke-all' && revokeDisabled) || client.isMutating({ mutationKey: queryKeys.adminMaint })) return;
    mutate(review);
  }

  const validIntent = intent && intent.state === maintenance && intent.readAt === dataUpdatedAt &&
    intent.authScope === authScope && intent.userId === userId &&
    !(intent.action === 'revoke-all' ? revokeDisabled : disabled);
  useEffect(() => {
    if (!validIntent) setIntent(null);
  }, [validIntent]);
  const confirmation: Confirmation | null = !validIntent ? null : intent.action === 'revoke-all' ? {
    title: t('maintenance.confirmRevokeAllTitle'),
    body: t('maintenance.confirmRevokeAllBody'),
    action: t('maintenance.revokeAllAction'),
    target: { kind: 'instance', value: intent.state.instanceHost },
    onAccept: () => submit(intent),
  } : {
    title: t('maintenance.confirmPauseTitle'),
    body: t('maintenance.confirmPauseBody'),
    action: t('maintenance.pause'),
    onAccept: () => submit(intent),
  };

  async function refresh() {
    if (busy || isFetching) return;
    const before = client.getQueryState(queryKeys.adminMaint)!.dataUpdateCount;
    const [status] = await Promise.all([
      refetch(),
      client.getQueryState(queryKeys.session)?.status === 'error' && client.refetchQueries({ queryKey: queryKeys.session }),
    ]);
    const latest = client.getQueryState<Maintenance>(queryKeys.adminMaint);
    if (!currentAdmin(session) || !status.isSuccess || latest?.status !== 'success' || latest.fetchStatus !== 'idle' ||
      latest.isInvalidated || latest.dataUpdateCount <= before || latest.data !== status.data) return;
    const key = revocationKey(authScope, userId, status.data.instanceHost);
    if (client.getQueryData(key)) client.setQueryData(key, false);
  }
  useImperativeHandle(refreshRef, () => refresh);

  return (
    <div className="maintenance-panel">
      {isPending && !isPaused && <LoadingState variant="settings" label={t('maintenance.loading')} />}
      {(loadError || isPaused || expired) && (
        <Notice error>
          <div className="realtime-notice">
            <span>
              {t(expired ? 'maintenance.expired' : 'maintenance.unconfirmed')} {loadError && translateError(loadError, 'maintenance.loadFailed')}{' '}
              {maintenance && <LastRead at={dataUpdatedAt} />}
            </span>
            <Button disabled={isFetching || busy} onClick={refresh}>{t('common.retry')}</Button>
          </div>
        </Notice>
      )}
      {actionError && !isReauthCancelled(actionError) && (variables.action !== 'revoke-all' || rejected(actionError)) && (
        <Notice error onDismiss={reset}>{rejected(actionError)
          ? <>{t('maintenance.rejected')} {translateError(actionError, 'error.request_failed')}</>
          : t('maintenance.confirmFailed')}</Notice>
      )}
      {result?.warnings?.includes(WARNING_CODES.JOB_INVALIDATION_DEFERRED) && (
        <Notice warning onDismiss={reset}>
          {translateNotice(result.noticeCode) ?? t('maintenance.actionDone')} {t('maintenance.jobInvalidationDeferred')}
        </Notice>
      )}
      {maintenance && (
        <>
          <section className="settings-row" aria-labelledby="maintenance-execution">
            <div className="settings-summary">
              <h2 id="maintenance-execution">{t('maintenance.executionTitle')}</h2>
              <div className="settings-value">
                <span className={maintenance.paused ? 'state-dot warning' : 'state-dot success'}>
                  {t(maintenance.paused ? 'maintenance.paused' : 'maintenance.running')}
                </span>
              </div>
              {maintenance.paused ? (
                <Button variant="primary" disabled={disabled} onClick={() => submit(review(maintenance, { paused: false }))}>
                  {t('maintenance.resume')}
                </Button>
              ) : (
                <Button disabled={disabled} onClick={() => setIntent(review(maintenance, { paused: true }))}>
                  {t('maintenance.pause')}
                </Button>
              )}
            </div>
            {maintenance.paused && <p className="hint">{t('maintenance.resumeHint')}</p>}
          </section>
          {maintenance.debugAvailable && (
            <section className="settings-row" aria-labelledby="maintenance-logs">
              <div className="settings-summary">
                <h2 id="maintenance-logs">{t('maintenance.hubLogsTitle')}</h2>
                <div className="settings-value">
                  <span className={maintenance.debugEnabled ? 'state-dot warning' : 'state-dot'}>
                    {maintenance.debugEnabled ? 'DEBUG' : 'INFO'}
                  </span>
                  {debugUntil && <Countdown value={debugUntil} label="maintenance.debugCountdown" className="maintenance-countdown hint" />}
                </div>
                <Button disabled={disabled} onClick={() => submit(review(maintenance, { level: maintenance.debugEnabled ? 'info' : 'debug' }))}>
                  {t(maintenance.debugEnabled ? 'maintenance.restoreInfo' : 'maintenance.enableDebug')}
                </Button>
              </div>
            </section>
          )}
          <section className="settings-row maintenance-danger" aria-labelledby="maintenance-danger">
            <div className="settings-summary">
              <h2 id="maintenance-danger">{t('maintenance.revokeAllTitle')}</h2>
              <div className="settings-value">{t('maintenance.revokeAllHint')}</div>
              <Button className="danger" disabled={revokeDisabled} onClick={() => setIntent(review(maintenance, 'revoke-all'))}>
                {t('maintenance.revokeAllAction')}
              </Button>
            </div>
            {!maintenance.instanceHost && <Notice warning>{t('maintenance.hostMissing')}</Notice>}
            {revokeUnknown && <RevocationNotice host={maintenance.instanceHost} />}
          </section>
        </>
      )}
      <ConfirmDialog confirmation={confirmation} onCancel={() => setIntent(null)} />
    </div>
  );
}

function rejected(error: unknown) {
  return error instanceof ApiProblemError && error.status >= 400 && error.status < 500 && error.status !== 408;
}
