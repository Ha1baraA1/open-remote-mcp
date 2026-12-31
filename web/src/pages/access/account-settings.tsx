import * as Popover from '@radix-ui/react-popover';
import { skipToken, useIsFetching, useIsMutating, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Ellipsis, Fingerprint, KeyRound, Link2, Monitor, Pencil, ShieldAlert, ShieldCheck, Ticket, Trash2 } from 'lucide-react';
import { useCallback, useContext, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { Link, useLocation, useSearchParams } from 'react-router';

import { Countdown } from '@/components/indicators/timestamp';
import { ConfirmDialog, discardConfirmation, type Confirmation } from '@/components/overlays/confirm-dialog';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { useToast } from '@/components/overlays/toast';
import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { EmptyState, LastRead, LoadError, LoadingState, ToolbarPlaceholder } from '@/components/page/state';
import { TabBar, type TabItem } from '@/components/page/tab-bar';
import { useFormAction } from '@/components/settings/setting-form';
import { Button, buttonClassName } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { SearchInput } from '@/components/ui/search-input';
import {
  ApiProblemError, apiDelete, apiGet, apiPatch, apiPost, apiPut, consoleScopeSignal, isAccessDenied, isReauthCancelled,
  PROBLEM_CODES, signOutAfter, WARNING_CODES, type MutationResult,
} from '@/lib/api';
import type { GrantsPayload, TokensPayload } from '@/lib/credentials';
import { useI18n, type Locale } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { SessionContext, usernamePattern, type ConsoleAuthMode, type Session } from '@/lib/session-account';
import { formatTime } from '@/lib/time';
import { getActiveLocale } from '@/locales/active';
import { ApprovalUpstreams } from './approval-upstreams';

type Provider = {
  id: string;
  displayName: string;
  enabled: boolean;
  enabledForConsole: boolean;
  enabledForOAuth: boolean;
  linked: boolean;
};

type Identity = {
  providerId: string;
  issuer: string;
  subject: string;
  email: string;
  displayName: string;
  createdAt: string;
};

type Account = {
  userId: string;
  username: string;
  displayName: string;
  role: 'admin' | 'user';
  status: 'active' | 'disabled';
  hasPassword: boolean;
  oauthEnabled: boolean;
  sudoUntil: string | null;
  providers: Provider[];
  identities: Identity[];
};

type AccountTab = 'security' | 'identities' | 'approval-upstreams';
type RevocationNotice = 'stale' | 'denied' | 'checking' | 'unavailable' | 'empty' | 'remaining';
type RevocationReview = { scope: string; generation: number };
const revokeMutationKey = ['account', 'revoke-all'] as const;

function visibleUsername(account: Account) {
  return account.username === account.userId ? '' : account.username;
}

function revocationScope(account: Account | undefined, session: Session | null | undefined, locale: Locale) {
  if (!session || account?.status !== 'active' || !account.userId || session.userId !== account.userId
    || session.role !== account.role || session.username !== account.username || session.displayName !== account.displayName) return null;
  if (!visibleUsername(account) && (!account.displayName || account.displayName === account.userId)) return null;
  return JSON.stringify([session.authScope, account.userId, account.username, account.displayName, account.role, locale]);
}

type IdentityEntry =
  | {
      key: string;
      kind: 'linked';
      providerId: string;
      providerName: string;
      enabled: boolean;
      enabledForConsole: boolean;
      enabledForOAuth: boolean;
      identity: Identity;
    }
  | {
      key: string;
      kind: 'available';
      providerId: string;
      providerName: string;
      enabled: boolean;
      enabledForConsole: boolean;
      enabledForOAuth: boolean;
    };

function avatarInitial(name: string, fallback: string): string {
  const first = Array.from((name || fallback).trim())[0];
  return (first || '?').toUpperCase();
}

function buildIdentityEntries(account: Account, builtin: boolean): IdentityEntry[] {
  const providerMap = new Map(account.providers.map(item => [item.id, item]));
  const entries: IdentityEntry[] = [];

  for (const identity of account.identities) {
    const provider = providerMap.get(identity.providerId);
    entries.push({
      key: `linked:${identity.providerId}:${identity.issuer}:${identity.subject}`,
      kind: 'linked',
      providerId: identity.providerId,
      providerName: provider ? provider.displayName : identity.issuer,
      enabled: Boolean(provider && provider.enabled),
      enabledForConsole: Boolean(provider && provider.linked && provider.enabledForConsole),
      enabledForOAuth: Boolean(provider && provider.linked && provider.enabledForOAuth),
      identity,
    });
  }

  for (const provider of account.providers) {
    const bindable = provider.enabled
      && ((builtin && provider.enabledForConsole) || (account.oauthEnabled && provider.enabledForOAuth))
      && !provider.linked;
    if (!bindable) continue;
    entries.push({
      key: `available:${provider.id}`,
      kind: 'available',
      providerId: provider.id,
      providerName: provider.displayName,
      enabled: provider.enabled,
      enabledForConsole: provider.enabledForConsole,
      enabledForOAuth: provider.enabledForOAuth,
    });
  }

  return entries;
}

function matchesIdentityEntry(entry: IdentityEntry, normalizedQuery: string): boolean {
  if (!normalizedQuery) return true;
  if (entry.providerId.toLowerCase().includes(normalizedQuery)) return true;
  if (entry.providerName.toLowerCase().includes(normalizedQuery)) return true;
  if (entry.kind === 'linked') {
    const { email, displayName, subject, issuer } = entry.identity;
    return email.toLowerCase().includes(normalizedQuery)
      || displayName.toLowerCase().includes(normalizedQuery)
      || subject.toLowerCase().includes(normalizedQuery)
      || issuer.toLowerCase().includes(normalizedQuery);
  }
  return false;
}

export function AccountSettingsPage({ authMode }: { authMode: ConsoleAuthMode }) {
  const { locale, t, translateError, translateNotice } = useI18n();
  const { notify } = useToast();
  const builtin = authMode === 'builtin';
  const session = useContext(SessionContext);
  const queryClient = useQueryClient();
  const location = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();
  const paramSection = searchParams.get('section');
  const paramProvider = searchParams.get('provider') || null;
  const activeTab: AccountTab = paramSection === 'approval-upstreams' ? paramSection
    : paramSection === 'identities' || paramProvider ? 'identities' : 'security';

  const accountQuery = useQuery({
    queryKey: queryKeys.account,
    queryFn: ({ signal }) => apiGet<Account>('/api/account', signal),
  });
  const tokensQuery = useQuery({
    queryKey: queryKeys.tokens,
    enabled: activeTab === 'security',
    queryFn: ({ signal }) => apiGet<TokensPayload>('/api/tokens', signal),
  });
  const grantsQuery = useQuery({
    queryKey: queryKeys.grants,
    enabled: activeTab === 'security',
    queryFn: ({ signal }) => apiGet<GrantsPayload>('/api/grants', signal),
  });
  const upstreamFetching = useIsFetching({ queryKey: queryKeys.approvalUpstreams, exact: true });
  const denied = isAccessDenied(accountQuery.error);
  const account = denied ? undefined : accountQuery.data;
  const loginName = account ? visibleUsername(account) : '';
  const profileName = account && account.displayName && account.displayName !== account.userId ? account.displayName : loginName;
  const activeTokensCount = useMemo(
    () => tokensQuery.data?.tokens.filter(token => !token.expired).length,
    [tokensQuery.data?.tokens],
  );

  const [identityQuery, setIdentityQuery] = useState('');

  const [profileOpen, setProfileOpen] = useState(false);
  const [profileDraft, setProfileDraft] = useState('');
  const displayName = profileDraft.trim();
  const profileDirty = account !== undefined && displayName !== account.displayName;
  const [passwordOpen, setPasswordOpen] = useState(false);
  const [passwordState, setPasswordState] = useState<'empty' | 'partial' | 'complete'>('empty');
  const [reauthOpen, setReauthOpen] = useState(false);
  const [discardTarget, setDiscardTarget] = useState<'profile' | 'password' | null>(null);
  const [validationError, setValidationError] = useState<'accountSettings.passwordMismatch' | 'accountSettings.passwordLength'>();
  const [deferred, setDeferred] = useState(false);
  const [confirmation, setConfirmation] = useState<(Confirmation & { review?: RevocationReview }) | null>(null);
  // Preserve an unresolved outcome across SPA navigation, never the typed confirmation.
  const noticeKey = useMemo(() => ['account-revocation', session?.authScope, session?.userId] as const,
    [session?.authScope, session?.userId]);
  const { data: revokeNotice } = useQuery<RevocationNotice | null>({
    queryKey: noticeKey, queryFn: skipToken, initialData: null, gcTime: Infinity,
  });
  const setRevokeNotice = useCallback((notice: RevocationNotice | null) => {
    queryClient.setQueryData(noticeKey, notice);
  }, [noticeKey, queryClient]);
  const revokeScope = activeTab === 'security' && accountQuery.isSuccess ? revocationScope(account, session, locale) : null;
  const revokeGeneration = useRef(0);

  // A pending L1 prompt may outlive this page or a temporary change of identity.
  useLayoutEffect(() => () => { revokeGeneration.current++; }, [revokeScope]);

  useLayoutEffect(() => {
    if (confirmation?.review && confirmation.review.scope !== revokeScope) {
      setConfirmation(null);
      setRevokeNotice('stale');
    }
  }, [confirmation, revokeScope, setRevokeNotice]);

  const tabScrollRef = useRef<Record<AccountTab, number>>({ security: 0, identities: 0, 'approval-upstreams': 0 });
  const restoringTab = useRef<AccountTab | null>(null);
  const tabsId = useId();
  const panelId = `${tabsId}-panel`;
  const modalTitleId = useId();
  const formId = useId();

  const { busy: formBusy, error, clearError, attempt } = useFormAction(() => {
    setValidationError(undefined);
    setDeferred(false);
  });
  const busy = useIsMutating({ mutationKey: revokeMutationKey }) > 0 || formBusy;

  useLayoutEffect(() => {
    if (!denied) return;
    setProfileOpen(false);
    setProfileDraft('');
    setPasswordOpen(false);
    setReauthOpen(false);
    setDiscardTarget(null);
    setConfirmation(null);
    setIdentityQuery('');
  }, [denied]);

  const selectTab = useCallback((nextTab: AccountTab) => {
    const scrollHost = document.querySelector<HTMLElement>('[data-page-scroll]');
    if (scrollHost) {
      tabScrollRef.current[activeTab] = scrollHost.scrollTop;
      restoringTab.current = nextTab;
    }
    setSearchParams(current => {
      const next = new URLSearchParams(current);
      if (nextTab === 'security') next.delete('section');
      else next.set('section', nextTab);
      if (nextTab !== 'identities') next.delete('provider');
      return next.toString() === current.toString() ? current : next;
    }, { replace: true, state: location.state });
  }, [activeTab, location.state, setSearchParams]);

  // A scheduled frame can run before the router commits the new panel, in
  // which case the outgoing, shorter panel clamps the saved offset to zero.
  useLayoutEffect(() => {
    if (restoringTab.current !== activeTab) return;
    restoringTab.current = null;
    const host = document.querySelector<HTMLElement>('[data-page-scroll]');
    if (host) host.scrollTop = tabScrollRef.current[activeTab];
  }, [activeTab]);

  // Highlight and scroll to targeted provider when arriving with ?section=identities&provider=<id>.
  useEffect(() => {
    if (activeTab !== 'identities' || !paramProvider || !account) return;
    const frame = window.requestAnimationFrame(() => {
      document.querySelector<HTMLElement>(`[data-provider-id="${CSS.escape(paramProvider)}"]`)
        ?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [account, activeTab, paramProvider]);

  function refreshAccount() {
    void queryClient.invalidateQueries({ queryKey: queryKeys.account });
    void queryClient.invalidateQueries({ queryKey: queryKeys.session });
  }

  function reportSaved(result: MutationResult) {
    refreshAccount();
    void queryClient.invalidateQueries({ queryKey: queryKeys.tokens });
    void queryClient.invalidateQueries({ queryKey: queryKeys.grants });
    notify({ tone: 'success', text: translateNotice(result.noticeCode, t('accountSettings.saved')) ?? t('accountSettings.saved') });
    setDeferred(result.warnings?.includes(WARNING_CODES.JOB_INVALIDATION_DEFERRED) ?? false);
  }

  function action(operation: () => Promise<MutationResult>, redirectLogin = false) {
    return attempt(async () => {
      if (redirectLogin) {
        await signOutAfter(operation);
      } else {
        reportSaved(await operation());
      }
      return true;
    });
  }

  async function checkRevocation() {
    setRevokeNotice('checking');
    // A list request started before the write cannot establish its outcome.
    await Promise.all([queryKeys.tokens, queryKeys.grants].map(async queryKey => {
      await queryClient.cancelQueries({ queryKey });
      await queryClient.invalidateQueries({ queryKey });
    }));
    const tokens = queryClient.getQueryState<TokensPayload>(queryKeys.tokens);
    const grants = queryClient.getQueryState<GrantsPayload>(queryKeys.grants);
    if (tokens?.status !== 'success' || tokens.isInvalidated || !tokens.data
      || grants?.status !== 'success' || grants.isInvalidated || !grants.data) {
      setRevokeNotice('unavailable');
      return;
    }
    setRevokeNotice(tokens.data.tokens.some(token => !token.expired) || grants.data.grants.length ? 'remaining' : 'empty');
  }

  const { mutateAsync: revokeTokens } = useMutation({
    mutationKey: revokeMutationKey, networkMode: 'always', gcTime: 0, retry: false,
    mutationFn: submitRevocation,
  });

  async function submitRevocation({ scope, generation }: RevocationReview) {
    function stillCurrent() {
      const owner = queryClient.getQueryState<Account>(queryKeys.account);
      const login = queryClient.getQueryState<Session>(queryKeys.session);
      const current = revokeGeneration.current === generation
        && owner?.status === 'success' && owner.fetchStatus === 'idle' && !owner.isInvalidated
        && login?.status === 'success' && login.fetchStatus === 'idle' && !login.isInvalidated
        && revocationScope(owner.data, login.data, getActiveLocale()) === scope;
      if (!current) setRevokeNotice('stale');
      return current;
    }

    if (!stillCurrent()) return;
    setRevokeNotice(null);
    let result: MutationResult;
    try {
      result = await apiPost('/api/account/tokens/revoke-all', {}, {
        userConfirmed: true,
        beforeRetry: async () => {
          // Share the post-password reads that ReauthHost has already started.
          await Promise.all([queryKeys.session, queryKeys.account].map(queryKey =>
            queryClient.refetchQueries({ queryKey, type: 'active' }, { cancelRefetch: false })));
          return stillCurrent();
        },
      });
    } catch (error) {
      if (isReauthCancelled(error) || consoleScopeSignal.aborted) return;
      if (error instanceof ApiProblemError && error.status >= 400 && error.status < 500 && error.status !== 408) {
        setRevokeNotice('denied');
        throw error;
      }
      await checkRevocation();
      return;
    }
    if (result?.ok === true && result.noticeCode === 'tokens_revoked') reportSaved(result);
    else await checkRevocation();
  }

  function confirmRevokeTokens() {
    if (!account || !revokeScope) return;
    const review = { scope: revokeScope, generation: revokeGeneration.current };
    const impact = t('accountSettings.revokeTokensHint');
    setConfirmation({
      review,
      title: t('accountSettings.revokeTokensTitle'),
      body: loginName ? impact : (
        <div className="stack">
          <p>{impact}</p>
          <p>{t('accountSettings.currentAccount')} <strong><bdi>{account.displayName}</bdi></strong></p>
        </div>
      ),
      action: t('accountSettings.revokeTokens'),
      target: loginName ? { kind: 'username', value: loginName } : { kind: 'phrase', value: t('accountSettings.revokePhrase') },
      onAccept: () => { void attempt(() => revokeTokens(review)); },
    });
  }

  function openProfileModal() {
    if (!account) return;
    clearError();
    setProfileDraft(account.displayName);
    setProfileOpen(true);
  }

  function requestCloseProfile() {
    if (busy) return;
    if (profileDirty) {
      setDiscardTarget('profile');
      return;
    }
    setProfileOpen(false);
  }

  async function submitProfile(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!displayName || !profileDirty) return;
    const ok = await attempt(async () => {
      const saved = await apiPatch<{ displayName: string }>('/api/account/profile', { displayName });
      await queryClient.cancelQueries({ queryKey: queryKeys.account });
      queryClient.setQueryData<Account>(queryKeys.account, current => current && { ...current, displayName: saved.displayName });
      refreshAccount();
      notify({ tone: 'success', text: t('accountSettings.saved') });
      return true;
    });
    if (ok) setProfileOpen(false);
  }

  function openPasswordModal() {
    clearError();
    setValidationError(undefined);
    setPasswordState('empty');
    setPasswordOpen(true);
  }

  function requestClosePassword() {
    if (busy) return;
    if (passwordState !== 'empty') {
      setDiscardTarget('password');
      return;
    }
    setPasswordOpen(false);
  }

  async function savePassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!account) return;
    const form = event.currentTarget;
    const fields = new FormData(form);
    const password = String(fields.get('password') ?? '');
    clearError();
    if (password !== fields.get('confirm')) {
      setValidationError('accountSettings.passwordMismatch');
      return;
    }
    const size = new TextEncoder().encode(password).length;
    if (size < 12 || size > 1024) {
      setValidationError('accountSettings.passwordLength');
      return;
    }

    const hasExistingPassword = account.hasPassword;
    const currentPassword = hasExistingPassword ? String(fields.get('currentPassword') ?? '') : undefined;
    const username = !hasExistingPassword && !account.username
      ? String(fields.get('username') ?? '').trim()
      : undefined;

    if (hasExistingPassword && !currentPassword) return;
    if (!hasExistingPassword && !account.username && !username) return;

    const payload: Record<string, string> = { password };
    if (currentPassword !== undefined) payload.currentPassword = currentPassword;
    if (username !== undefined) payload.username = username;

    const saved = await action(async () => {
      if (builtin && hasExistingPassword && currentPassword !== undefined) {
        if (!sudoVerified) {
          await apiPost('/api/account/reauth/password', { password: currentPassword });
          refreshAccount();
        }
        try {
          return await apiPut('/api/account/password', payload, { skipReauthPrompt: true });
        } catch (err) {
          if (sudoVerified && err instanceof ApiProblemError && err.status === 403 && err.code === PROBLEM_CODES.REAUTH_REQUIRED) {
            await apiPost('/api/account/reauth/password', { password: currentPassword });
            refreshAccount();
            return await apiPut('/api/account/password', payload, { skipReauthPrompt: true });
          }
          throw err;
        }
      }
      return await apiPut('/api/account/password', payload, { userConfirmed: true });
    }, builtin);

    if (saved) {
      form.reset();
      setPasswordState('empty');
      setPasswordOpen(false);
    }
  }

  function start(path: string, nextPath = '/account') {
    return attempt(async () => {
      const { location } = await apiPost<{ location: string }>(path, { next: nextPath });
      if (!location) throw new Error(t('error.request_failed'));
      window.location.assign(location);
    });
  }

  async function verifyPassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const password = String(new FormData(form).get('password') ?? '');
    const verified = await attempt(async () => {
      await apiPost('/api/account/reauth/password', { password });
      refreshAccount();
      notify({ tone: 'success', text: t('accountSettings.verified') });
      return true;
    });
    if (verified) {
      form.reset();
      setReauthOpen(false);
    }
  }

  function confirm(title: string, body: string, onAccept: () => void) {
    setConfirmation({ title, body, action: t('accountSettings.confirm'), onAccept });
  }

  function confirmClearPassword() {
    confirm(
      t('accountSettings.clearPasswordTitle'),
      t(builtin ? 'accountSettings.clearBuiltinPassword' : 'accountSettings.clearOAuthPassword'),
      () => { void action(() => apiDelete('/api/account/password', { userConfirmed: true }), builtin); },
    );
  }

  const identityEntries = useMemo(
    () => (account ? buildIdentityEntries(account, builtin) : []),
    [account, builtin],
  );
  const searchableIdentities = identityEntries.length >= 5 || identityQuery !== '';
  const normalizedIdentityQuery = identityQuery.trim().toLowerCase();
  const matchingIdentities = useMemo(
    () => identityEntries.filter(entry => matchesIdentityEntry(entry, normalizedIdentityQuery)),
    [identityEntries, normalizedIdentityQuery],
  );

  const linkedIdentityCount = accountQuery.isError && !account?.identities.length ? undefined : account?.identities.length;
  const tabs: readonly TabItem<AccountTab>[] = useMemo(() => [
    { id: 'security', label: t('accountSettings.tabSecurity') },
    {
      id: 'identities',
      label: t('accountSettings.tabIdentities'),
      count: linkedIdentityCount,
      countAriaLabel: linkedIdentityCount !== undefined ? t('accountSettings.tabIdentitiesCountAria', { count: linkedIdentityCount }) : undefined,
    },
    { id: 'approval-upstreams', label: t('upstreams.title') },
  ], [linkedIdentityCount, t]);

  function identityCaption(identity: Identity) {
    if (identity.email) return identity.email;
    if (identity.displayName && identity.displayName !== identity.subject) return identity.displayName;
    return t('accountSettings.linkedAt', { time: formatTime(identity.createdAt) });
  }

  function renderIdentityAction(entry: IdentityEntry, needsSignIn: boolean) {
    if (entry.kind === 'linked') {
      const { identity } = entry;
      return (
        <Button
          className="danger compact"
          disabled={busy || needsSignIn}
          onClick={() => confirm(
            t('accountSettings.unlinkTitle', { provider: entry.providerName, account: identityCaption(identity) }),
            t(builtin ? 'accountSettings.retainSignIn' : 'accountSettings.unlinkOAuthHint'),
            () => {
              const path = `/api/account/oidc/${encodeURIComponent(identity.providerId)}/unbind`;
              void action(() => apiPost(path, { issuer: identity.issuer, subject: identity.subject }, { userConfirmed: true }));
            },
          )}
        >
          {t('accountSettings.unlink')}
        </Button>
      );
    }
    const nextUrl = `/account?section=identities&provider=${encodeURIComponent(entry.providerId)}`;
    return (
      <Button
        className="compact"
        disabled={busy}
        onClick={() => { void start(`/api/account/oidc/${encodeURIComponent(entry.providerId)}/bind`, nextUrl); }}
      >
        {t('accountSettings.link')}
      </Button>
    );
  }

  function renderIdentity(entry: IdentityEntry, account: Account) {
    const highlighted = paramProvider === entry.providerId;
    const linked = entry.kind === 'linked';
    const needsSignIn = linked && builtin && !(account.hasPassword && account.username)
      && !identityEntries.some(other => other !== entry && other.kind === 'linked' && other.enabled && other.enabledForConsole);
    const routes: string[] = [];
    if (entry.enabled && entry.enabledForConsole && builtin) routes.push(t('accountSettings.routeConsole'));
    if (entry.enabled && entry.enabledForOAuth && account.oauthEnabled) routes.push(t('accountSettings.routeOAuth'));
    const provider = (
      <div className="identity-provider-cell">
        <span className="identity-mark" aria-hidden="true"><Fingerprint className="icon" /></span>
        <div className="identity-provider-copy">
          <h3>{entry.providerName}</h3>
          {linked && <span className="identity-caption">{identityCaption(entry.identity)}</span>}
          {needsSignIn && <p className="hint">{t('accountSettings.retainSignIn')}</p>}
        </div>
      </div>
    );
    const status = (
      <span className={linked && routes.length > 0 ? 'state-dot success' : 'state-dot'}>
        {t(linked ? 'accountSettings.statusLinked' : 'accountSettings.statusUnlinked')}
      </span>
    );
    const signIn = (
      <span className="identity-routes">
        {!entry.enabled ? t('accountSettings.providerDisabled') : routes.length ? routes.join(' · ') : t('accountSettings.routeNone')}
      </span>
    );
    return (
      <tr key={entry.key} data-provider-id={entry.providerId} className={highlighted ? 'identity-highlighted' : undefined}>
        <td>{provider}</td>
        <td data-label={t('accountSettings.tableStatus')}>{status}</td>
        <td data-label={t('accountSettings.tableRoutes')}>{signIn}</td>
        <td>{renderIdentityAction(entry, needsSignIn)}</td>
      </tr>
    );
  }

  const reauthProviders = account?.providers.filter(provider => provider.enabled && provider.enabledForConsole && provider.linked) ?? [];
  const sudoVerified = Boolean(account?.sudoUntil && Date.parse(account.sudoUntil) > Date.now());

  return (
    <>
      <PageFrame
        className="account-settings"
        layout="settings"
        busy={accountQuery.isFetching || (activeTab === 'approval-upstreams' && upstreamFetching > 0)}
        heading={<PageHeader title={t('nav.account')} />}
        tabs={(
          <TabBar
            preserveScroll
            ariaLabel={t('nav.account')}
            tabs={tabs}
            activeTab={activeTab}
            panelId={panelId}
            idPrefix={tabsId}
            onSelect={selectTab}
          />
        )}
      >
        {!profileOpen && !passwordOpen && !reauthOpen && error != null && (
          <Notice error onDismiss={clearError}>{translateError(error, 'error.request_failed')}</Notice>
        )}
        {deferred && <Notice warning onDismiss={() => setDeferred(false)}>{t('warning.job_invalidation_deferred')}</Notice>}
        <div id={panelId} role="tabpanel" aria-labelledby={`${tabsId}-${activeTab}`} className="account-panel">
          {accountQuery.error && <LoadError compact disabled={accountQuery.isFetching} onRetry={refreshAccount}>
            {translateError(accountQuery.error, 'error.request_failed')}
            {account && (activeTab !== 'identities' || matchingIdentities.length > 0) && <LastRead at={accountQuery.dataUpdatedAt} />}
          </LoadError>}
          {accountQuery.isPending && <>
            {activeTab === 'identities' && <ToolbarPlaceholder />}
            <LoadingState variant={activeTab === 'identities' ? 'list' : 'settings'} />
          </>}
          {account && (activeTab === 'approval-upstreams' ? <ApprovalUpstreams /> : activeTab === 'security' ? (
              <>
                <div className="account-section-heading">
                  <h2>{t('accountSettings.profile')}</h2>
                  <Button disabled={busy} onClick={openProfileModal}>
                    <Pencil className="icon" aria-hidden="true" />
                    {t('accountSettings.editProfile')}
                  </Button>
                </div>
                <section className="card account-profile-bar" aria-label={t('accountSettings.profile')}>
                  <span className="account-avatar" aria-hidden="true">
                    {avatarInitial(profileName, loginName)}
                  </span>
                  <div className="account-profile-main">
                    <h3>{profileName || t('accountSettings.currentAccount')}</h3>
                    <div className="account-profile-meta">
                      <dl>
                        {loginName && loginName !== profileName && (
                          <div>
                            <dt className="sr-only">{t('accountSettings.username')}</dt>
                            <dd>{loginName}</dd>
                            <span aria-hidden="true">·</span>
                          </div>
                        )}
                        <div>
                          <dt className="sr-only">{t('accountSettings.role')}</dt>
                          <dd>{t(account.role === 'admin' ? 'adminUsers.adminRole' : 'adminUsers.userRole')}</dd>
                        </div>
                      </dl>
                    </div>
                  </div>
                </section>

                <h2>{t('accountSettings.access')}</h2>
                <div className="card account-sheet">
                  {(builtin || account.oauthEnabled) && (
                    <div className="account-row">
                      <span className="card-icon"><KeyRound className="icon" aria-hidden="true" /></span>
                      <div className="account-row-main">
                        <h3 className="account-row-title">
                          <span>{t('accountSettings.localPassword')}</span>
                          <span className={`state-dot ${account.hasPassword ? 'success' : ''}`}>
                            {t(account.hasPassword ? 'accountSettings.passwordSet' : 'accountSettings.passwordUnset')}
                          </span>
                        </h3>
                        <p className="hint">{t(!builtin ? 'accountSettings.passwordOAuthOnly'
                          : account.oauthEnabled ? 'accountSettings.passwordBoth' : 'accountSettings.passwordConsoleOnly')}</p>
                      </div>
                      <div className="account-row-actions">
                        <Button disabled={busy} onClick={openPasswordModal}>
                          {t(account.hasPassword ? 'accountSettings.changePassword' : 'accountSettings.setPassword')}
                        </Button>
                        {account.hasPassword && (
                          <Popover.Root>
                            <Popover.Trigger asChild>
                              <Button
                                variant="ghost"
                                className="icon-button compact"
                                disabled={busy}
                                aria-label={t('accountSettings.morePasswordActions')}
                                title={t('accountSettings.morePasswordActions')}
                              >
                                <Ellipsis className="icon" aria-hidden="true" />
                              </Button>
                            </Popover.Trigger>
                            <Popover.Portal>
                              <Popover.Content align="end" sideOffset={6} collisionPadding={12} className="popover-surface menu-popover">
                                <Popover.Close asChild>
                                  <button type="button" className="menu-item danger" onClick={confirmClearPassword}>
                                    <Trash2 className="icon" aria-hidden="true" />
                                    <span>{t('accountSettings.clearPassword')}</span>
                                  </button>
                                </Popover.Close>
                              </Popover.Content>
                            </Popover.Portal>
                          </Popover.Root>
                        )}
                      </div>
                    </div>
                  )}

                  <div className="account-row">
                    <span className="card-icon"><Ticket className="icon" aria-hidden="true" /></span>
                    <div className="account-row-main">
                      <h3 className="account-row-title">
                        <span>{t('accountSettings.accessTokensRow')}</span>
                        {tokensQuery.isError ? <span className="hint">{t('error.tokens_unavailable')}</span> : activeTokensCount !== undefined && (
                          <span className="muted-inline">
                            {t('accountSettings.activeTokensCount', { count: activeTokensCount })}
                          </span>
                        )}
                      </h3>
                      <p className="hint">{t('accountSettings.tokensPurpose')}</p>
                    </div>
                    <div className="account-row-actions">
                      <Link
                        className={buttonClassName()}
                        to="/tokens"
                        state={{ returnTo: location.pathname + location.search }}
                      >
                        {t('accountSettings.manageTokens')}
                      </Link>
                    </div>
                  </div>

                  <div className="account-row">
                    <span className="card-icon"><Link2 className="icon" aria-hidden="true" /></span>
                    <div className="account-row-main">
                      <h3 className="account-row-title">
                        <span>{t('accountSettings.grantsRow')}</span>
                        {grantsQuery.isError ? <span className="hint">{t('error.grants_unavailable')}</span> : grantsQuery.data && (
                          <span className="muted-inline">
                            {t('accountSettings.activeTokensCount', { count: grantsQuery.data.grants.length })}
                          </span>
                        )}
                      </h3>
                      <p className="hint">{t('accountSettings.grantsPurpose')}</p>
                    </div>
                    <div className="account-row-actions">
                      <Link className={buttonClassName()} to="/grants" state={{ returnTo: location.pathname + location.search }}>
                        {t('accountSettings.manageGrants')}
                      </Link>
                    </div>
                  </div>

                  {builtin && (
                    <>
                      <div className="account-row">
                        <span className="card-icon"><ShieldCheck className="icon" aria-hidden="true" /></span>
                        <div className="account-row-main">
                          <div className="account-row-title">
                            <h3>{t('accountSettings.sensitiveActionsRow')}</h3>
                            {sudoVerified ? (
                              <Countdown className="state-dot success" value={account.sudoUntil} label="accountSettings.sudoRemaining" />
                            ) : (
                              <span className="state-dot">{t('accountSettings.unverified')}</span>
                            )}
                          </div>
                          <p className="hint">{t('accountSettings.reauthenticateHint')}</p>
                        </div>
                        <div className="account-row-actions">
                          <Button
                            disabled={busy || (!account.hasPassword && reauthProviders.length === 0)}
                            onClick={() => { clearError(); setReauthOpen(true); }}
                          >
                            {t(sudoVerified ? 'accountSettings.reverifyIdentity' : 'accountSettings.verifyIdentity')}
                          </Button>
                        </div>
                      </div>

                      <div className="account-row">
                        <span className="card-icon"><Monitor className="icon" aria-hidden="true" /></span>
                        <div className="account-row-main">
                          <h3 className="account-row-title">{t('accountSettings.consoleSessionsRow')}</h3>
                          <p className="hint">{t('accountSettings.revokeSessionsHint')}</p>
                        </div>
                        <div className="account-row-actions">
                          <Button
                            disabled={busy}
                            onClick={() => setConfirmation({
                              title: t('accountSettings.revokeSessionsTitle'),
                              body: t('accountSettings.revokeSessionsHint'),
                              action: t('accountSettings.revokeSessions'),
                              onAccept: () => { void action(() => apiPost('/api/account/sessions/revoke-all', {}, { userConfirmed: true }), true); },
                            })}
                          >
                            {t('accountSettings.revokeSessions')}
                          </Button>
                        </div>
                      </div>
                    </>
                  )}
                </div>
                <section className="card account-sheet danger-zone" aria-label={t('accountSettings.revokeTokens')}>
                  <div className="account-row">
                    <span className="card-icon danger-icon"><ShieldAlert className="icon" aria-hidden="true" /></span>
                    <div className="account-row-main">
                      <h2 className="account-row-title">{t('accountSettings.revokeTokens')}</h2>
                      <p className="hint" id={`${formId}-revoke-summary`}>{t('accountSettings.revokeTokensSummary')}</p>
                    </div>
                    <div className="account-row-actions">
                      <Button className="danger" disabled={busy || !revokeScope || revokeNotice === 'checking' || revokeNotice === 'unavailable'}
                        aria-describedby={`${formId}-revoke-summary`} onClick={confirmRevokeTokens}>
                        {t('accountSettings.revokeTokensAction')}
                      </Button>
                    </div>
                  </div>
                  {!accountQuery.isError && (!revokeScope || revokeNotice === 'stale') ? (
                    <Notice warning>
                      {t(!revokeScope ? 'accountSettings.revokeNoTarget' : 'accountSettings.revoke.stale')}
                      <Button disabled={busy || accountQuery.isFetching} onClick={() => {
                        if (revokeNotice === 'stale') setRevokeNotice(null);
                        refreshAccount();
                      }}>{t('common.refresh')}</Button>
                    </Notice>
                  ) : revokeNotice && (
                    <Notice warning>
                      {t(`accountSettings.revoke.${revokeNotice}`)}
                      {revokeNotice === 'unavailable' && (
                        <Button disabled={busy} onClick={() => { void attempt(checkRevocation); }}>{t('accountSettings.checkAccess')}</Button>
                      )}
                    </Notice>
                  )}
                </section>
              </>
            ) : (
              <>
                <div className="account-section-heading">
                  <h2>{t('accountSettings.tabIdentities')}</h2>
                  {linkedIdentityCount !== undefined &&
                    <span className="muted-inline">{t('accountSettings.tabIdentitiesCountAria', { count: linkedIdentityCount })}</span>}
                  {searchableIdentities && (
                    <SearchInput
                      value={identityQuery}
                      onChange={setIdentityQuery}
                      label={t('accountSettings.searchIdentitiesLabel')}
                      placeholder={t('accountSettings.searchIdentitiesPlaceholder')}
                      clearLabel={t('common.clearFilters')}
                    />
                  )}
                </div>
                {accountQuery.isSuccess && identityEntries.length === 0 && (
                  <EmptyState kind="identities" compact title={t('accountSettings.noAvailableProviders')}>
                    <p className="hint">{t('accountSettings.noIdentities')}</p>
                  </EmptyState>
                )}
                {accountQuery.isSuccess && identityEntries.length > 0 && matchingIdentities.length === 0 && (
                  <EmptyState kind="search" compact title={t('accountSettings.noMatchingIdentities')} />
                )}
                {matchingIdentities.length > 0 && (
                  <div className="table-surface">
                    <table className="data-table identity-table" aria-label={t('accountSettings.tabIdentities')}>
                      <thead>
                        <tr>
                          <th scope="col">{t('accountSettings.tableProvider')}</th>
                          <th scope="col">{t('accountSettings.tableStatus')}</th>
                          <th scope="col">{t('accountSettings.tableRoutes')}</th>
                          <th scope="col" className="actions-heading">{t('common.actions')}</th>
                        </tr>
                      </thead>
                      <tbody>{matchingIdentities.map(entry => renderIdentity(entry, account))}</tbody>
                    </table>
                  </div>
                )}
                {matchingIdentities.length > 0 && (
                  <p className="hint">{t(builtin ? 'accountSettings.linkedSignIn' : 'accountSettings.proxyIdentitiesHint')}</p>
                )}
              </>
            ))}
        </div>
      </PageFrame>

      {/* Edit Profile Modal */}
      {account && (
        <ModalDialog
          open={profileOpen}
          busy={busy}
          dirty={profileDirty}
          ariaLabelledBy={`${modalTitleId}-profile`}
          onClose={requestCloseProfile}
          header={<h2 id={`${modalTitleId}-profile`}>{t('accountSettings.editProfileTitle')}</h2>}
          footer={(
            <>
              <Button disabled={busy} onClick={requestCloseProfile}>{t('common.cancel')}</Button>
              <Button
                variant="primary"
                type="submit"
                form={`${formId}-profile`}
                disabled={busy || !displayName || !profileDirty}
              >
                {busy ? t('common.saving') : t('common.save')}
              </Button>
            </>
          )}
        >
          {profileOpen && error != null && (
            <Notice error onDismiss={clearError}>{translateError(error, 'error.request_failed')}</Notice>
          )}
          <form id={`${formId}-profile`} className="stack" onSubmit={submitProfile}>
            <label className="field">
              {t('accountSettings.displayName')}
              <input
                data-autofocus="true"
                name="displayName"
                value={profileDraft}
                required
                maxLength={128}
                readOnly={busy}
                onChange={event => setProfileDraft(event.currentTarget.value)}
              />
            </label>
            <dl className="facts">
              <dt>{t('accountSettings.username')}</dt>
              <dd>{loginName || t('accountSettings.usernameUnset')}</dd>
              <dt>{t('accountSettings.role')}</dt>
              <dd>{t(account.role === 'admin' ? 'adminUsers.adminRole' : 'adminUsers.userRole')}</dd>
            </dl>
          </form>
        </ModalDialog>
      )}

      {/* Set / Change Local Password Modal */}
      {account && (builtin || account.oauthEnabled) && (
        <ModalDialog
          open={passwordOpen}
          busy={busy}
          dirty={passwordState !== 'empty'}
          ariaLabelledBy={`${modalTitleId}-password`}
          onClose={requestClosePassword}
          header={(
            <h2 id={`${modalTitleId}-password`}>
              {t(account.hasPassword ? 'accountSettings.changePassword' : 'accountSettings.setPassword')}
            </h2>
          )}
          footer={(
            <>
              <Button disabled={busy} onClick={requestClosePassword}>{t('common.cancel')}</Button>
              <Button variant="primary" type="submit" form={`${formId}-password`} disabled={busy || passwordState !== 'complete'}>
                {t('accountSettings.savePassword')}
              </Button>
            </>
          )}
        >
          {passwordOpen && error != null && (
            <Notice error onDismiss={clearError}>{translateError(error, 'error.request_failed')}</Notice>
          )}
          {passwordOpen && validationError && (
            <Notice error onDismiss={() => setValidationError(undefined)}>{t(validationError)}</Notice>
          )}
          {passwordOpen && (
            <form
              id={`${formId}-password`}
              className="stack"
              onInput={event => {
                const values = Array.from(new FormData(event.currentTarget).values());
                setPasswordState(values.every(Boolean) ? 'complete' : values.some(Boolean) ? 'partial' : 'empty');
              }}
              onSubmit={savePassword}
            >
              {account.hasPassword && (
                <label className="field">
                  {t('accountSettings.currentPassword')}
                  <input
                    data-autofocus="true"
                    name="currentPassword"
                    type="password"
                    required
                    maxLength={1024}
                    autoComplete="current-password"
                    readOnly={busy}
                  />
                </label>
              )}
              {!account.hasPassword && !account.username && (
                <label className="field">
                  {t('accountSettings.localUsername')}
                  <input
                    data-autofocus="true"
                    name="username"
                    required
                    maxLength={64}
                    pattern={usernamePattern}
                    autoComplete="username"
                    readOnly={busy}
                  />
                  <span className="hint">{t('accountSettings.usernameFormat')}</span>
                </label>
              )}
              <label className="field">
                {t('accountSettings.newPassword')}
                <input
                  data-autofocus={!account.hasPassword && Boolean(account.username)}
                  name="password"
                  type="password"
                  required
                  maxLength={1024}
                  autoComplete="new-password"
                  readOnly={busy}
                />
                <span className="hint">{t('accountSettings.passwordLength')}</span>
              </label>
              <label className="field">
                {t('accountSettings.confirmNewPassword')}
                <input name="confirm" type="password" required autoComplete="new-password" readOnly={busy} />
              </label>
              <p className="hint">{t(builtin ? 'accountSettings.builtinPasswordHint' : 'accountSettings.oauthPasswordHint')}</p>
            </form>
          )}
        </ModalDialog>
      )}

      {/* Built-in Reauthentication Modal */}
      {account && builtin && (
        <ModalDialog
          open={reauthOpen}
          busy={busy}
          ariaLabelledBy={`${modalTitleId}-reauth`}
          onClose={() => { if (!busy) setReauthOpen(false); }}
          header={<h2 id={`${modalTitleId}-reauth`}>{t('accountSettings.reauthenticate')}</h2>}
          footer={<Button disabled={busy} onClick={() => setReauthOpen(false)}>{t('common.cancel')}</Button>}
        >
          {reauthOpen && error != null && (
            <Notice error onDismiss={clearError}>{translateError(error, 'error.request_failed')}</Notice>
          )}
          <p className="hint">{t('accountSettings.reauthenticateHint')}</p>
          <Countdown value={account.sudoUntil} label="accountSettings.sudoRemaining" />
          {account.hasPassword && (
            <form className="stack" onSubmit={verifyPassword}>
              <label className="field">
                {t('accountSettings.password')}
                <input data-autofocus="true" name="password" type="password" autoComplete="current-password" required readOnly={busy} />
              </label>
              <div className="actions">
                <Button type="submit" variant="primary" disabled={busy}>{t('accountSettings.verify')}</Button>
              </div>
            </form>
          )}
          {reauthProviders.length > 0 && (
            <div className="actions">
              {reauthProviders.map(provider => (
                <Button
                  key={provider.id}
                  disabled={busy}
                  onClick={() => { void start(`/api/account/reauth/oidc/${encodeURIComponent(provider.id)}`); }}
                >
                  {provider.displayName}
                </Button>
              ))}
            </div>
          )}
        </ModalDialog>
      )}

      <ConfirmDialog
        confirmation={discardTarget ? discardConfirmation(t, () => {
          if (discardTarget === 'profile') setProfileOpen(false);
          if (discardTarget === 'password') {
            setPasswordState('empty');
            setPasswordOpen(false);
          }
        }) : null}
        onCancel={() => setDiscardTarget(null)}
      />

      <ConfirmDialog confirmation={confirmation} onCancel={() => setConfirmation(null)} />
    </>
  );
}
