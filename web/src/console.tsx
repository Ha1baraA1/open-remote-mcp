import { focusManager, QueryCache, QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query';
import { Component, lazy, Suspense, useEffect, useRef, useState, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { createBrowserRouter, Navigate, Outlet, Route, RouterProvider, Routes, useLocation } from 'react-router';

import { ToastProvider } from '@/components/overlays/toast';
import { LoadingState, RefreshError } from '@/components/page/state';
import { LeaveProtection } from '@/components/session/leave-protection';
import { RealtimeBridge } from '@/components/session/realtime-bridge';
import { ReauthHost } from '@/components/session/reauth';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import { ConsoleLayout } from '@/layout/console-layout';
import { preload } from '@/layout/navigation';
import { apiGet, ApiProblemError, bindConsoleScope, closeConsoleScope, consoleScopeSignal } from '@/lib/api';
import { clearDeviceDraft } from '@/lib/device-config-draft';
import { I18nProvider, loadInitialCatalog, useI18n } from '@/lib/i18n';
import { clearDeniedData } from '@/lib/query-cache';
import { queryKeys } from '@/lib/query-keys';
import { rememberLocation } from '@/lib/return-navigation';
import { SessionContext, type Session } from '@/lib/session-account';
import { applyTheme, loadTheme } from '@/lib/theme';
import { catalogLoadFailure } from '@/locales';
import { getActiveLocale } from '@/locales/active';
import { DevicesPage, type DeviceListSnapshot } from '@/pages/devices';

const ApprovalsPage = lazy(() => preload.approvals().then(m => ({ default: m.ApprovalsPage })));
const DashboardPage = lazy(() => preload.dashboard().then(m => ({ default: m.DashboardPage })));
const JobsPage = lazy(() => preload.jobs().then(m => ({ default: m.JobsPage })));
const GrantsPage = lazy(() => preload.grants().then(m => ({ default: m.GrantsPage })));
const TokensPage = lazy(() => preload.tokens().then(m => ({ default: m.TokensPage })));
const TokenSecretPage = lazy(() => import('@/pages/access/token-secret').then(m => ({ default: m.TokenSecretPage })));
const PoliciesPage = lazy(() => preload.policies().then(m => ({ default: m.PoliciesPage })));
const DeviceConfigPage = lazy(() => import('@/pages/device-config').then(m => ({ default: m.DeviceConfigPage })));
const SecretPage = lazy(() => import('@/pages/devices/secret').then(m => ({ default: m.SecretPage })));
const VersionsPage = lazy(() => preload.versions().then(m => ({ default: m.VersionsPage })));
const AccountSettingsPage = lazy(() => import('@/pages/access/account-settings').then(m => ({ default: m.AccountSettingsPage })));
const AdminUsersPage = lazy(() => import('@/pages/admin/users').then(m => ({ default: m.AdminUsersPage })));
const InstanceSettingsPage = lazy(() => preload.settings().then(m => ({ default: m.InstanceSettingsPage })));
const AdminAuditPage = lazy(() => import('@/pages/admin/audit').then(m => ({ default: m.AdminAuditPage })));
const AdminOIDCPage = lazy(() => import('@/pages/admin/oidc').then(m => ({ default: m.AdminOIDCPage })));

applyTheme(loadTheme());

const queryCache = new QueryCache({
  onError: (error, query) => clearDeniedData(queryCache, query.queryKey, error),
});
const queryClient = new QueryClient({
  queryCache,
  defaultOptions: {
    queries: {
      staleTime: 30_000,
      // RealtimeBridge marks automatic refetches as passive.
      refetchOnWindowFocus: false,
      refetchOnReconnect: false,
      retry: (count, err) => !(err instanceof ApiProblemError && err.status < 500) && count < 1,
    },
    mutations: { retry: false },
  },
});
focusManager.setEventListener(onFocus => {
  const handleFocus = () => onFocus();
  document.addEventListener('visibilitychange', handleFocus);
  window.addEventListener('focus', handleFocus);
  return () => {
    document.removeEventListener('visibilitychange', handleFocus);
    window.removeEventListener('focus', handleFocus);
  };
});

type ErrorBoundaryProps = {
  resetKey: string;
  fallbackMessage: string;
  retryLabel: string;
  children: ReactNode;
};

type ErrorBoundaryState = {
  error: Error | null;
};

function isChunkLoadError(error: Error): boolean {
  if (error.name === 'ChunkLoadError') return true;
  return /ChunkLoadError|Failed to fetch dynamically imported module|Importing a module script failed/i.test(error.message);
}

class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error) {
      this.setState({ error: null });
    }
  }

  handleRetry = () => {
    if (this.state.error && isChunkLoadError(this.state.error)) {
      window.location.reload();
      return;
    }
    this.setState({ error: null });
  };

  render() {
    if (this.state.error) {
      return (
        <Notice error>
          <div className="error-boundary-row">
            <span>{this.state.error.message || this.props.fallbackMessage}</span>
            <Button variant="ghost" onClick={this.handleRetry}>{this.props.retryLabel}</Button>
          </div>
        </Notice>
      );
    }
    return this.props.children;
  }
}

function Console() {
  const { pathname } = useLocation();
  const { t, translateError } = useI18n();
  const deviceList = useRef(new Map<string, DeviceListSnapshot>());
  const { data: account, error, isFetching, refetch } = useQuery({
    queryKey: queryKeys.session,
    queryFn: async ({ signal }) => {
      const session = await apiGet<Session>('/api/session', signal);
      if (!import.meta.env.VITE_CONSOLE_READ_ONLY_PREVIEW) bindConsoleScope(session);
      return session;
    },
  });

  return (
    <SessionContext.Provider value={account ?? null}>
      <ConsoleLayout>
        {!account && error != null && (
          <RefreshError loading={isFetching} onRetry={() => void refetch()}>
            {translateError(error, 'error.request_failed')}
          </RefreshError>
        )}
        {account && !import.meta.env.VITE_CONSOLE_READ_ONLY_PREVIEW && <RealtimeBridge authScope={account.authScope} />}
        {!account && error == null && (
          <div className="page-loading" aria-busy="true"><LoadingState /></div>
        )}
        {account && <ErrorBoundary resetKey={pathname} fallbackMessage={t('error.request_failed')} retryLabel={t('common.retry')}>
          <Suspense fallback={<div className="page-loading" aria-busy="true"><LoadingState /></div>}>
            <Routes>
              <Route path="/" element={<Navigate replace to="/devices" />} />
              <Route element={<LeaveProtection><Outlet /></LeaveProtection>}>
                <Route path="/devices" element={<DevicesPage listSnapshot={deviceList} />} />
                <Route path="/versions" element={<VersionsPage />} />
                <Route path="/devices/token/:id" element={<SecretPage />} />
                <Route path="/tokens" element={<TokensPage />} />
                <Route path="/tokens/secret/:id" element={<TokenSecretPage />} />
                <Route path="/account" element={<AccountSettingsPage authMode={account.authMode} />} />
                <Route path="/grants" element={<GrantsPage />} />
              </Route>
              <Route path="/devices/config/:id" element={<DeviceConfigPage />} />
              <Route path="/policies" element={<PoliciesPage />} />
              <Route path="/approvals" element={<ApprovalsPage />} />
              <Route path="/jobs" element={<JobsPage />} />
              <Route path="/admin/*" element={account.role !== 'admin' ? <Notice error>{t('error.forbidden')}</Notice> : <Routes>
                <Route path="users" element={<LeaveProtection><AdminUsersPage /></LeaveProtection>} />
                <Route path="oidc-providers" element={<LeaveProtection><AdminOIDCPage /></LeaveProtection>} />
                <Route path="policies" element={<PoliciesPage admin />} />
                <Route element={<LeaveProtection><InstanceSettingsPage /></LeaveProtection>}>
                  <Route path="settings" element={null} />
                  <Route path="maintenance" element={null} />
                </Route>
                <Route path="dashboard" element={<DashboardPage />} />
                <Route path="audit" element={<AdminAuditPage />} />
                <Route path="audit/devices/:id/config" element={<DeviceConfigPage audit />} />
                <Route path="*" element={<Notice error>{t('app.pageNotFound')}</Notice>} />
              </Routes>} />
              <Route path="*" element={<Notice error>{t('app.pageNotFound')}</Notice>} />
            </Routes>
          </Suspense>
        </ErrorBoundary>}
      </ConsoleLayout>
      {account && <ReauthHost />}
    </SessionContext.Provider>
  );
}

const router = createBrowserRouter([{
  path: '*',
  element: <Console />,
}]);

rememberLocation(router.state.location);
router.subscribe(({ location }) => rememberLocation(location));

function ConsoleSession() {
  const { t } = useI18n();
  const [closed, setClosed] = useState(consoleScopeSignal.aborted);

  useEffect(() => {
    const onClose = () => setClosed(true);
    const restored = (event: PageTransitionEvent) => {
      if (event.persisted) closeConsoleScope('revoked');
    };
    consoleScopeSignal.addEventListener('abort', onClose, { once: true });
    window.addEventListener('pageshow', restored);
    if (consoleScopeSignal.aborted) onClose();
    return () => {
      consoleScopeSignal.removeEventListener('abort', onClose);
      window.removeEventListener('pageshow', restored);
    };
  }, []);

  function reopen() {
    switch (consoleScopeSignal.reason) {
      case 'logout': window.location.replace('/auth/login'); break;
      case 'changed': window.location.replace('/devices'); break;
      default: window.location.reload();
    }
  }

  useEffect(() => {
    if (!closed) return;
    queryClient.clear();
    try { clearDeviceDraft(); } catch { /* This browser disabled session storage. */ }
    reopen();
  }, [closed]);

  if (closed) {
    return <div className="page"><Notice info>
      <div className="realtime-notice">
        <span>{t('app.sessionChanged')}</span>
        <RefreshButton loading={false} label={t('common.refresh')} onClick={reopen} />
      </div>
    </Notice></div>;
  }
  return (
    <ToastProvider>
      <QueryClientProvider client={queryClient}>
        <RouterProvider router={router} />
      </QueryClientProvider>
    </ToastProvider>
  );
}

const root = createRoot(document.getElementById('root')!);

void loadInitialCatalog().then(initialCatalog => {
  root.render(
    <I18nProvider initialCatalog={initialCatalog}>
      <ConsoleSession />
    </I18nProvider>,
  );
}, () => {
  const locale = getActiveLocale();
  const { error, reload } = catalogLoadFailure[locale];
  document.documentElement.lang = locale;
  root.render(
    <div className="page">
      <div className="notice notice-error">
        <span className="notice-body" role="alert">{error}</span>
        <Button variant="ghost" onClick={() => window.location.reload()}>{reload}</Button>
      </div>
    </div>,
  );
});
