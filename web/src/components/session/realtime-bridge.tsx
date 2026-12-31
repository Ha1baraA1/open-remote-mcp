import { focusManager, onlineManager, useIsFetching, useQueryClient } from '@tanstack/react-query';
import type { Query, QueryFilters } from '@tanstack/react-query';
import { useEffect, useEffectEvent, useRef, useState } from 'react';
import { useLocation } from 'react-router';

import { useToast } from '@/components/overlays/toast';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import {
  closeConsoleScope,
  consoleScopeSignal,
  probeConsoleSession,
  refreshPassively,
  setWriteBroadcaster,
} from '@/lib/api';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import type { Session, SessionSummary } from '@/lib/session-account';

const RECONNECT_MS = [1000, 2000, 4000, 8000, 30_000];
const DISCONNECT_NOTICE_MS = 10_000;
const HIDDEN_SLEEP_MS = 30_000;
const SESSION_PROBE_MS = 5000;
const BROADCAST_COALESCE_MS = 120;
export const READY_FRESH_MS = 1_000;

type DeviceEvent = { deviceId: string; kind: 'online' | 'offline' | 'updated' | 'deleted' };
type ApprovalEvent = { pendingCount: number; delta: number };
type SessionEvent = { action: 'revoked' | 'sudo_updated' };
type SessionBroadcastMessage = string | { type: 'invalidate'; authScope: string };

type ReadySnapshot = Pick<Session, 'authScope'> & Partial<SessionSummary>;

export function sessionSummaryChanged(cached: Session | undefined, snapshot: ReadySnapshot): boolean {
  if (!cached) return false;
  if (snapshot.pendingApprovalCount !== undefined && snapshot.pendingApprovalCount !== cached.pendingApprovalCount) {
    return true;
  }
  if (snapshot.sudoUntil !== undefined && snapshot.sudoUntil !== cached.sudoUntil) {
    return true;
  }
  if (snapshot.devices !== undefined) {
    if (snapshot.devices.length !== cached.devices.length) return true;
    for (let i = 0; i < snapshot.devices.length; i++) {
      const next = snapshot.devices[i];
      const prev = cached.devices[i];
      if (next.id !== prev.id || next.online !== prev.online) return true;
    }
  }
  return false;
}

export function shouldSkipInitialReadyRefresh(
  query: Pick<Query, 'state'>,
  now = Date.now(),
  freshMs = READY_FRESH_MS,
): boolean {
  const { status, fetchStatus, dataUpdatedAt } = query.state;
  if (dataUpdatedAt === 0 && fetchStatus === 'fetching') return true;
  return status === 'success' && dataUpdatedAt > 0 && now - dataUpdatedAt < freshMs;
}

export function RealtimeBridge({ authScope }: { authScope: string }) {
  const client = useQueryClient();
  const { t } = useI18n();
  const { notify } = useToast();
  const { pathname, search } = useLocation();
  const [disconnected, setDisconnected] = useState(false);
  const [streamLimited, setStreamLimited] = useState(false);
  const reconnectNowRef = useRef<(() => void) | null>(null);
  const fetching = useIsFetching({ type: 'active' }) > 0;

  const notifyDevice = useEffectEvent((id: string, online: boolean) => {
    const viewingDevice = pathname === '/devices' && new URLSearchParams(search).get('device') === id;
    notify({
      tone: online ? 'success' : 'warning',
      text: t(online ? 'toast.deviceOnline' : 'toast.deviceOffline', { id }),
      action: viewingDevice || (online && pathname === '/devices')
        ? undefined
        : { label: t('toast.viewDevice'), to: `/devices?device=${encodeURIComponent(id)}` },
    });
  });
  const notifyApproval = useEffectEvent((count: number) => {
    const params = new URLSearchParams(search);
    if (pathname === '/approvals' && params.get('view') !== 'history' && !params.get('id')) return;
    notify({
      tone: 'warning',
      text: t('toast.newApproval', { count }),
      action: { label: t('toast.reviewApproval'), to: '/approvals' },
    });
  });

  useEffect(() => {
    let stream: EventSource | undefined;
    let streamReady = false;
    let initialReadyDone = false;
    let probe: AbortController | undefined;
    let retryTimer: number | undefined;
    let noticeTimer: number | undefined;
    let sleepTimer: number | undefined;
    let broadcastTimer: number | undefined;
    let retries = 0;
    let asleep = false;
    let stopped = false;

    const queuedRefresh = new Set<Query>();

    function invalidatePassively(filters: QueryFilters) {
      // Defer offline reads until we can start them with the passive marker.
      const refetchType = onlineManager.isOnline() ? 'active' : 'none';
      void refreshPassively(() => client.invalidateQueries({ ...filters, refetchType }, { cancelRefetch: false }));
    }

    function refresh(filters: QueryFilters = {}) {
      if (consoleScopeSignal.aborted) return;
      // An in-flight read may already have taken its snapshot. Let it finish
      // and coalesce subsequent events into one fresh read for that query.
      for (const query of client.getQueryCache().findAll({ ...filters, type: 'active', fetchStatus: 'fetching' })) {
        if (!query.promise || queuedRefresh.has(query)) continue;
        queuedRefresh.add(query);
        const followUp = () => {
          queuedRefresh.delete(query);
          if (!stopped && !consoleScopeSignal.aborted && query.isActive()) {
            invalidatePassively({ queryKey: query.queryKey, exact: true });
          }
        };
        void query.promise.then(followUp, followUp);
      }
      invalidatePassively(filters);
    }

    function resume() {
      if (!consoleScopeSignal.aborted && focusManager.isFocused() && onlineManager.isOnline()) {
        void refreshPassively(() => client.refetchQueries({ type: 'active', stale: true }, { cancelRefetch: false }));
      }
    }

    function invalidate(...keys: ReadonlyArray<readonly unknown[]>) {
      for (const queryKey of keys) refresh({ queryKey });
    }

    function onDevice({ deviceId, kind }: DeviceEvent) {
      invalidate(queryKeys.session, queryKeys.devices, queryKeys.deviceRuntime(deviceId), queryKeys.deviceReleases(deviceId),
        queryKeys.deviceConfig(deviceId), queryKeys.deviceConfig(deviceId, true),
        queryKeys.policies(), queryKeys.adminAudit('devices'));
      if (kind === 'updated' || kind === 'deleted') {
        invalidate(queryKeys.grants, queryKeys.tokens, queryKeys.deviceContextAll(deviceId),
          queryKeys.deviceReviewRulesAll(deviceId), queryKeys.approvalUpstreams,
          queryKeys.adminAudit('grants'), queryKeys.adminAudit('tokens'));
      }
      if (kind === 'online') invalidate(queryKeys.tokens);
      if (kind !== 'online' && kind !== 'offline') return;
      const summary = client.getQueryData<Session>(queryKeys.session);
      if (!summary) return;
      const previous = summary.devices.find(device => device.id === deviceId);
      const online = kind === 'online';
      if (previous?.online === online || (!previous && !online)) return;
      notifyDevice(deviceId, online);
    }

    function closeStream() {
      stream?.close();
      stream = undefined;
      streamReady = false;
    }

    function clearNotice() {
      window.clearTimeout(noticeTimer);
      noticeTimer = undefined;
      setDisconnected(false);
      setStreamLimited(false);
    }

    function startNoticeTimer() {
      if (noticeTimer === undefined) {
        noticeTimer = window.setTimeout(() => setDisconnected(true), DISCONNECT_NOTICE_MS);
      }
    }

    function reconnect(atLimit = false) {
      if (stopped || asleep || consoleScopeSignal.aborted) return;
      const baseDelay = atLimit
        ? RECONNECT_MS[RECONNECT_MS.length - 1]
        : RECONNECT_MS[Math.min(retries++, RECONNECT_MS.length - 1)];
      retryTimer = window.setTimeout(() => {
        retryTimer = undefined;
        connect();
      }, baseDelay * (0.75 + Math.random() * 0.5));
    }

    async function probeSession() {
      const controller = new AbortController();
      probe = controller;
      let atLimit = false;
      try {
        const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(SESSION_PROBE_MS)]);
        const result = await probeConsoleSession(signal);
        atLimit = result.eventStreamLimit;
      } catch {
        // The API layer ends the scope on an authoritative terminal response.
      } finally {
        if (probe === controller) probe = undefined;
      }
      if (!controller.signal.aborted && !stopped && !asleep) {
        setStreamLimited(atLimit);
        if (atLimit) {
          window.clearTimeout(noticeTimer);
          noticeTimer = undefined;
          setDisconnected(true);
        }
        reconnect(atLimit);
      }
    }

    function connect() {
      if (stopped || asleep || stream || consoleScopeSignal.aborted) return;
      startNoticeTimer();
      const source = new EventSource('/api/events');
      stream = source;
      let ready = false;

      function listen<T>(name: string, onMessage: (payload: T) => void) {
        source.addEventListener(name, event => {
          if (stream !== source || consoleScopeSignal.aborted || (!ready && name !== 'ready')) return;
          let payload: T;
          try {
            payload = JSON.parse((event as MessageEvent<string>).data) as T;
          } catch {
            return;
          }
          onMessage(payload);
        });
      }

      listen<ReadySnapshot>('ready', snapshot => {
        if (snapshot?.authScope !== authScope) {
          closeStream();
          closeConsoleScope('changed');
          return;
        }
        ready = true;
        streamReady = true;
        retries = 0;
        clearNotice();
        const isFirstReady = !initialReadyDone;
        initialReadyDone = true;
        if (isFirstReady && !sessionSummaryChanged(client.getQueryData<Session>(queryKeys.session), snapshot)) {
          const now = Date.now();
          refresh({ predicate: query => !shouldSkipInitialReadyRefresh(query, now) });
          return;
        }
        // The subscription reconnected or summary diverged. Refresh reads that
        // may have missed updates before it opened, including sidebar summary.
        refresh();
      });
      listen<DeviceEvent>('devices', onDevice);
      listen<{ deviceId: string }>('device_config', ({ deviceId }) => {
        invalidate(queryKeys.devices, queryKeys.deviceConfig(deviceId), queryKeys.deviceConfig(deviceId, true),
          queryKeys.configVersions(deviceId), queryKeys.configVersions(deviceId, true),
          queryKeys.policies(), queryKeys.adminAudit('devices'));
      });
      listen<ApprovalEvent>('approvals', ({ pendingCount, delta }) => {
        invalidate(queryKeys.session, queryKeys.approvals, queryKeys.adminAudit('approvals'));
        if (delta > 0) notifyApproval(pendingCount);
      });
      listen<{ jobId: string; progressOnly?: boolean }>('jobs', ({ jobId, progressOnly }) => {
        invalidate(queryKeys.jobDetail(jobId));
        if (!progressOnly) invalidate(['jobs'], queryKeys.adminAudit('jobs'), [...queryKeys.approvals, 'history']);
      });
      listen('grants', () => invalidate(queryKeys.grants, queryKeys.adminAudit('grants')));
      listen<{ scope: 'device' | 'global' }>('policies', ({ scope }) => {
        invalidate(queryKeys.policies(), queryKeys.devices);
        if (scope === 'global') invalidate(queryKeys.policies(true));
        if (scope === 'device') invalidate(queryKeys.approvalUpstreams);
      });
      listen('tokens', () => invalidate(queryKeys.tokens, queryKeys.adminAudit('tokens')));
      listen<SessionEvent>('session', event => {
        if (event.action === 'revoked') {
          closeStream();
          closeConsoleScope('revoked');
        } else if (event.action === 'sudo_updated') {
          invalidate(queryKeys.session, queryKeys.account);
        }
      });
      listen('resync', () => refresh());
      source.onerror = () => {
        if (stream !== source) return;
        closeStream();
        startNoticeTimer();
        void probeSession();
      };
    }

    function retryNow() {
      if (stopped || asleep || consoleScopeSignal.aborted) return;
      window.clearTimeout(retryTimer);
      retryTimer = undefined;
      probe?.abort();
      probe = undefined;
      retries = 0;
      if (!streamReady) {
        closeStream();
        connect();
      }
    }
    reconnectNowRef.current = retryNow;

    function visibilityChanged() {
      window.clearTimeout(sleepTimer);
      if (document.visibilityState === 'hidden') {
        sleepTimer = window.setTimeout(() => {
          asleep = true;
          closeStream();
          probe?.abort();
          window.clearTimeout(retryTimer);
          retryTimer = undefined;
          clearNotice();
        }, HIDDEN_SLEEP_MS);
      } else if (asleep) {
        asleep = false;
        retries = 0;
        connect();
      } else if (!stream && retryTimer !== undefined) {
        window.clearTimeout(retryTimer);
        retryTimer = undefined;
        retries = 0;
        connect();
      }
    }

    const sessions = typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel('remote-mcp.console-session');
    if (sessions) {
      setWriteBroadcaster(scope => {
        if (scope === authScope) {
          sessions.postMessage({ type: 'invalidate', authScope: scope } satisfies SessionBroadcastMessage);
        }
      });
      sessions.onmessage = ({ data }: MessageEvent<unknown>) => {
        if (typeof data === 'string') {
          if (data !== authScope) {
            void probeConsoleSession(AbortSignal.timeout(SESSION_PROBE_MS)).catch(() => {});
          }
          return;
        }
        if (data && typeof data === 'object' && (data as { type?: unknown }).type === 'invalidate') {
          const msgScope = (data as { authScope?: unknown }).authScope;
          if (typeof msgScope !== 'string') return;
          if (msgScope !== authScope) {
            void probeConsoleSession(AbortSignal.timeout(SESSION_PROBE_MS)).catch(() => {});
            return;
          }
          if (stopped || consoleScopeSignal.aborted) return;
          if (asleep || document.visibilityState === 'hidden') {
            void client.invalidateQueries({ refetchType: 'none' });
            return;
          }
          if (!streamReady) {
            refresh();
            return;
          }
          const receivedAt = Date.now();
          window.clearTimeout(broadcastTimer);
          broadcastTimer = window.setTimeout(() => {
            broadcastTimer = undefined;
            if (stopped || asleep || consoleScopeSignal.aborted) return;
            invalidatePassively({
              predicate: query => query.state.fetchStatus !== 'fetching' && query.state.dataUpdatedAt < receivedAt,
            });
          }, BROADCAST_COALESCE_MS);
        }
      };
      sessions.postMessage(authScope);
    }
    document.addEventListener('visibilitychange', visibilityChanged);
    const unsubscribeFocus = focusManager.subscribe(resume);
    const unsubscribeOnline = onlineManager.subscribe(resume);
    visibilityChanged();
    connect();
    return () => {
      stopped = true;
      reconnectNowRef.current = null;
      setWriteBroadcaster(undefined);
      sessions?.close();
      closeStream();
      probe?.abort();
      window.clearTimeout(retryTimer);
      window.clearTimeout(noticeTimer);
      window.clearTimeout(sleepTimer);
      window.clearTimeout(broadcastTimer);
      document.removeEventListener('visibilitychange', visibilityChanged);
      unsubscribeFocus();
      unsubscribeOnline();
    };
  }, [authScope, client]);

  function handleManualRefresh() {
    reconnectNowRef.current?.();
    void client.invalidateQueries();
  }

  return disconnected && (
    <Notice warning>
      <div className="realtime-notice">
        <span>{t(streamLimited ? 'app.realtimeStreamLimit' : 'app.realtimeDisconnected')}</span>
        <RefreshButton loading={fetching} label={t('common.refresh')} onClick={handleManualRefresh} />
      </div>
    </Notice>
  );
}
