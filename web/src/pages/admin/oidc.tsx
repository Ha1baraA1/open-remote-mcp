import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus } from 'lucide-react';
import { Fragment, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type { ChangeEvent, FormEvent } from 'react';

import { Timestamp } from '@/components/indicators/timestamp';
import { ConfirmDialog, discardConfirmation, type Confirmation } from '@/components/overlays/confirm-dialog';
import { HelpTip } from '@/components/overlays/help-tip';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { SideDrawer } from '@/components/overlays/side-drawer';
import { useToast } from '@/components/overlays/toast';
import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { CountPlaceholder, EmptyState, LastRead, LoadingState, RefreshError, ToolbarPlaceholder } from '@/components/page/state';
import { useViewMode, ViewToggle } from '@/components/page/view-toggle';
import { Button } from '@/components/ui/button';
import { CopyButton } from '@/components/ui/copy-button';
import { Notice } from '@/components/ui/notice';
import { OptionalMark } from '@/components/ui/optional-mark';
import { RefreshButton } from '@/components/ui/refresh-button';
import { SearchInput } from '@/components/ui/search-input';
import { usePendingAction } from '@/hooks/use-pending-action';
import { ApiProblemError, apiDelete, apiGet, apiPost, apiPut, isAccessDenied, isReauthCancelled } from '@/lib/api';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { SessionContext } from '@/lib/session-account';

type Provider = {
  providerId: string;
  displayName: string;
  issuer: string;
  clientId: string;
  clientSecretEnv: string;
  scopes: string[];
  groupsClaim: string;
  usernameClaim: string;
  allowedGroups: string[];
  allowedEmails: string[];
  enabled: boolean;
  enabledForConsole: boolean;
  enabledForOAuth: boolean;
  allowSignup: boolean;
  configVersion: number;
  redirectUris: [console: string] | [console: string, oauth: string];
  etag: string;
};

type ProviderList = { providers: Provider[]; canEncryptSecrets: boolean };
type DeleteTarget = Pick<Provider, 'providerId' | 'etag'>;
type InstanceAccess = { builtin: boolean; oauth: boolean | undefined; registration: boolean | undefined };
type ProviderAccess = Pick<Provider, 'enabled' | 'enabledForConsole' | 'enabledForOAuth' | 'allowSignup'>;
const providersPath = '/api/admin/oidc-providers';
const providerIdPattern = '[a-z0-9][a-z0-9\\-]{0,31}';

function origin(value: string): string {
  try {
    return new URL(value).origin;
  } catch {
    return '';
  }
}

function list(value: string, separator: RegExp): string[] {
  return value.split(separator).map(item => item.trim()).filter(Boolean);
}

function staleProvider(error: unknown): boolean {
  return error instanceof ApiProblemError && (error.status === 404 || error.status === 409);
}

function staleDeletion(error: unknown): boolean {
  return error instanceof ApiProblemError && (error.status === 404 || error.status === 412 || error.status === 428);
}

function matchesProvider(provider: Provider, normalizedQuery: string): boolean {
  if (!normalizedQuery) return true;
  return [provider.displayName, provider.providerId, provider.issuer, provider.clientId]
    .some(value => value.toLowerCase().includes(normalizedQuery));
}

function AccessSummary({ provider, instance, changes }: {
  provider: ProviderAccess;
  instance: InstanceAccess;
  changes?: Partial<ProviderAccess>;
}) {
  const { t } = useI18n();
  const { enabled, enabledForConsole, enabledForOAuth, allowSignup } = provider;
  const consoleActive = enabled && enabledForConsole && instance.builtin;
  // MCP OAuth accepts linked identities only. Signup is exclusive to Console login.
  const routes = [
    {
      label: t('accountSettings.routeConsole'), configured: enabledForConsole, active: consoleActive,
      reason: t('oidcAdmin.consoleProxy'), changed: changes?.enabledForConsole,
    },
    {
      label: t('accountSettings.routeOAuth'), configured: enabledForOAuth, active: enabled && instance.oauth,
      reason: t(instance.oauth === undefined ? 'oidcAdmin.oauthUnknown' : 'oidcAdmin.oauthOff'),
      changed: changes?.enabledForOAuth,
    },
    {
      label: t('oidcAdmin.signup'), configured: allowSignup, active: consoleActive && instance.registration,
      reason: t(!consoleActive ? 'oidcAdmin.signupConsoleOnly' : instance.registration === undefined ? 'oidcAdmin.signupUnknown' : 'oidcAdmin.signupOff'),
      changed: changes?.allowSignup || changes?.enabledForConsole === false,
    },
  ].filter(route => route.configured);
  const available = routes.filter(route => route.active).map(route => route.label);
  const inactive = routes.filter(route => route.active === false);
  const unknown = routes.filter(route => route.active === undefined);
  const impacts = enabled ? inactive.filter(route => changes?.enabled || route.changed) : [];
  const noAccess = enabled && !available.length && !unknown.length &&
    (changes?.enabled || changes?.enabledForConsole === false || changes?.enabledForOAuth === false);
  return (
    <div className="oidc-access">
      <dl>
        <dt>{t(changes ? 'oidcAdmin.afterSave' : 'oidcAdmin.available')}</dt>
        <dd>{available.join(' · ') || t(unknown.length ? 'oidcAdmin.pending' : 'accountSettings.routeNone')}</dd>
        {inactive.length > 0 && (
          <>
            <dt>{t('oidcAdmin.configuredOnly')}</dt>
            <dd>
              <span>{inactive.map(route => route.label).join(' · ')}</span>
              <HelpTip label={t('oidcAdmin.routeHelp')} content={enabled
                ? inactive.map(route => route.reason).join(' ')
                : t('accountSettings.providerDisabled')} />
            </dd>
          </>
        )}
      </dl>
      {unknown.map(route => <p key={route.label} className="hint">{route.reason}</p>)}
      {noAccess && <p className="oidc-access-impact">{t('oidcAdmin.noLogin')}</p>}
      {impacts.length > 0 && <p className="oidc-access-impact">{impacts.map(route => route.reason).join(' ')}</p>}
    </div>
  );
}

function Editor({
  provider, canEncrypt, instance, disable, onClose, onSaved, onStale,
}: {
  provider: Provider | null;
  canEncrypt: boolean;
  instance: InstanceAccess;
  disable: boolean;
  onClose: () => void;
  onSaved: (saved: Provider) => Promise<void>;
  onStale: () => void;
}) {
  const { translateError, t, tRich } = useI18n();
  const [initial] = useState(() => ({
    providerId: provider ? provider.providerId : '',
    displayName: provider ? provider.displayName : '',
    issuer: provider ? provider.issuer : '',
    clientId: provider ? provider.clientId : '',
    clientSecret: '',
    clientSecretEnv: '',
    scopes: provider ? provider.scopes.join(' ') : 'openid',
    groupsClaim: provider ? provider.groupsClaim : 'groups',
    usernameClaim: provider ? provider.usernameClaim : 'preferred_username',
    allowedGroups: provider ? provider.allowedGroups.join('\n') : '',
    allowedEmails: provider ? provider.allowedEmails.join('\n') : '',
    enabled: provider ? provider.enabled : true,
    enabledForConsole: provider ? provider.enabledForConsole : true,
    enabledForOAuth: provider ? provider.enabledForOAuth : true,
    allowSignup: provider ? provider.allowSignup : false,
  }));
  const [changes, setChanges] = useState<Partial<typeof initial>>(() => disable ? { enabled: false } : {});
  const draft = { ...initial, ...changes };
  const { clientSecret: secret, clientSecretEnv, ...settings } = draft;
  const { providerId, displayName, issuer, clientId } = settings;
  const clientSecret = canEncrypt ? secret : '';
  const [error, setError] = useState<unknown>(null);
  const [validationError, setValidationError] = useState<'oidcAdmin.exclusiveCredentials' | 'oidcAdmin.credentialsRequired'>();
  const [tested, setTested] = useState(false);
  const editSequence = useRef(0);
  const [retryAt, setRetryAt] = useState<number | null>(null);
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const { pending: busy, run } = usePendingAction();
  const formRef = useRef<HTMLFormElement>(null);
  const changedOrigin = !!provider && origin(issuer) !== origin(provider.issuer);
  const needsCredential = !provider || changedOrigin;
  const dirty = Object.keys(changes).length > 0;
  const missingCredential = needsCredential && !clientSecret && !clientSecretEnv.trim();
  const complete = [providerId, displayName, issuer, clientId].every(value => value.trim() !== '');
  const canSave = !busy && dirty && complete && !missingCredential;
  const canTest = !busy && retryAt === null;

  function requestClose() {
    if (dirty) {
      setConfirmDiscard(true);
      return;
    }
    onClose();
  }

  useEffect(() => {
    if (retryAt === null) return;
    const timer = window.setTimeout(() => setRetryAt(null), Math.max(0, retryAt - Date.now()));
    return () => window.clearTimeout(timer);
  }, [retryAt]);

  function edit<K extends keyof typeof initial>(key: K, value: typeof initial[K]) {
    editSequence.current++;
    setTested(false);
    setValidationError(undefined);
    setChanges(current => {
      const next = { ...current };
      if (value === initial[key]) delete next[key];
      else next[key] = value;
      // Credentials entered for one issuer must never follow a change of origin.
      if (key === 'issuer' && origin(current.issuer ?? initial.issuer) !== origin(next.issuer ?? initial.issuer)) {
        delete next.clientSecret;
        delete next.clientSecretEnv;
      }
      return next;
    });
  }

  function input(name: 'providerId' | 'displayName' | 'issuer' | 'clientId' | 'clientSecret' | 'clientSecretEnv'
    | 'scopes' | 'groupsClaim' | 'usernameClaim' | 'allowedGroups' | 'allowedEmails') {
    return {
      name, value: draft[name],
      onChange: (event: ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => edit(name, event.currentTarget.value),
    };
  }

  function checkbox(name: 'enabled' | 'enabledForConsole' | 'enabledForOAuth' | 'allowSignup') {
    return {
      name, checked: draft[name],
      onChange: (event: ChangeEvent<HTMLInputElement>) => edit(name, event.currentTarget.checked),
    };
  }

  async function submit(test: boolean) {
    const form = formRef.current;
    if (!form || !(test ? canTest : canSave) || !form.reportValidity()) return;
    setError(null);
    setValidationError(undefined);
    setTested(false);
    const testedEdit = editSequence.current;
    if (clientSecret && clientSecretEnv) {
      setValidationError('oidcAdmin.exclusiveCredentials');
      return;
    }
    if (missingCredential) {
      setValidationError('oidcAdmin.credentialsRequired');
      return;
    }
    const path = `${providersPath}/${encodeURIComponent(providerId)}`;
    const fields = {
      ...settings,
      scopes: list(draft.scopes, /[\s,]+/),
      allowedGroups: list(draft.allowedGroups, /[,\r\n]+/),
      allowedEmails: list(draft.allowedEmails, /[,\r\n]+/),
      configVersion: provider ? provider.configVersion : 0,
      ...(clientSecret && { clientSecret }),
      ...(clientSecretEnv && { clientSecretEnv }),
      ...(changedOrigin && clientSecretEnv && clientSecretEnv === provider?.clientSecretEnv && { clientSecretReentered: true }),
    };

    await run(async () => {
      try {
        if (test) {
          await apiPost(`${path}/test`, fields, { broadcast: false });
          if (testedEdit === editSequence.current) setTested(true);
        } else {
          const saved = provider ? await apiPut<Provider>(path, fields) : await apiPost<Provider>(providersPath, fields);
          await onSaved(saved);
        }
      } catch (err) {
        if (isReauthCancelled(err) || (test && testedEdit !== editSequence.current)) return;
        setError(err);
        if (staleProvider(err)) onStale();
        if (test && err instanceof ApiProblemError && err.status === 429 && err.retryAfter && Number.isFinite(err.retryAfter) && err.retryAfter > 0) {
          setRetryAt(Date.now() + Math.min(err.retryAfter * 1000, 2_147_483_647));
        }
      }
    });
  }

  return (
    <>
      <ModalDialog
        open
        wide
        busy={busy}
        dirty={dirty}
        protectDraft
        onClose={requestClose}
        ariaLabelledBy="oidc-editor-title"
        header={<h2 id="oidc-editor-title">{t(provider ? 'oidcAdmin.editTitle' : 'oidcAdmin.addTitle')}</h2>}
        footer={
          <>
            <div className="oidc-editor-feedback">
              {validationError && <Notice error>{t(validationError)}</Notice>}
              {error != null && <Notice error>{staleProvider(error) ? t('oidcAdmin.staleEditor') : translateError(error, 'error.request_failed')}</Notice>}
              {retryAt !== null && <Notice warning>{tRich('oidcAdmin.testRetryAt', { time: <Timestamp value={new Date(retryAt).toISOString()} relative={false} /> })}</Notice>}
              {tested && <Notice>{t('oidcAdmin.testSucceeded')}</Notice>}
            </div>
            <Button disabled={busy} onClick={requestClose}>{t('common.cancel')}</Button>
            <Button disabled={!canTest} onClick={() => { void submit(true); }}>{t('oidcAdmin.test')}</Button>
            <Button type="submit" form="oidc-editor-form" variant="primary" disabled={!canSave}>{t('common.save')}</Button>
          </>
        }
      >
        <form
          id="oidc-editor-form"
          ref={formRef}
          className="oidc-editor-form"
          inert={busy}
          aria-busy={busy}
          onSubmit={(event: FormEvent<HTMLFormElement>) => { event.preventDefault(); void submit(false); }}
        >
          <section className="oidc-form-section" aria-labelledby="oidc-sec-access">
            <h3 id="oidc-sec-access" className="oidc-form-section-title">{t('oidcAdmin.sectionAccess')}</h3>
            <div className="oidc-checkbox-grid">
              <label><input type="checkbox" {...checkbox('enabled')} /> {t('oidcAdmin.enabled')}</label>
              <label><input type="checkbox" {...checkbox('enabledForConsole')} /> {t('oidcAdmin.enabledForConsole')}</label>
              <label><input type="checkbox" {...checkbox('enabledForOAuth')} /> {t('oidcAdmin.enabledForOAuth')}</label>
              <label><input type="checkbox" {...checkbox('allowSignup')} /> {t('oidcAdmin.allowSignup')}</label>
            </div>
            <div aria-live="polite">
              <AccessSummary provider={draft} instance={instance} changes={!provider || dirty ? changes : undefined} />
              {provider && provider.enabled && !draft.enabled && (
                <Notice warning>{t('oidcAdmin.disableImpact', { provider: provider.displayName, id: provider.providerId })}</Notice>
              )}
            </div>
          </section>
          <section className="oidc-form-section" aria-labelledby="oidc-sec-basic">
            <h3 id="oidc-sec-basic" className="oidc-form-section-title">{t('oidcAdmin.sectionBasic')}</h3>
            <div className="oidc-form-grid">
              <label className="field">{t('oidcAdmin.providerId')}
                {provider
                  ? <input name="providerId" readOnly value={provider.providerId} />
                  : <input data-autofocus="true" {...input('providerId')} pattern={providerIdPattern} required />}
                {!provider && <span className="hint">{t('oidcAdmin.providerIdHint')}</span>}
              </label>
              <label className="field">{t('accountSettings.displayName')}
                <input data-autofocus={!!provider} {...input('displayName')} required />
              </label>
              <label className="field">{t('oidcAdmin.issuer')}
                <input {...input('issuer')} type="url" required />
              </label>
              <label className="field">{t('oidcAdmin.clientId')}
                <input {...input('clientId')} required />
              </label>
            </div>
          </section>

          <section className="oidc-form-section" aria-labelledby="oidc-sec-credentials">
            <h3 id="oidc-sec-credentials" className="oidc-form-section-title">{t('oidcAdmin.sectionCredentials')}</h3>
            {provider && !changedOrigin && (
              <p className="hint">{provider.clientSecretEnv
                ? t('oidcAdmin.retainEnv', { name: provider.clientSecretEnv })
                : t('oidcAdmin.retainCredential')}</p>
            )}
            {changedOrigin && <p className="hint">{t('oidcAdmin.changedOrigin')}</p>}
            {!canEncrypt ? <p className="hint">{t('oidcAdmin.encryptionUnavailable')}</p>
              : !provider && <p className="hint">{t('oidcAdmin.enterCredential')}</p>}
            <div className="oidc-form-grid">
              <label className="field oidc-field-span">
                <span>{t('oidcAdmin.clientSecret')}{(!needsCredential || clientSecretEnv || !canEncrypt) && <OptionalMark />}</span>
                <input
                  {...input('clientSecret')}
                  type="password"
                  autoComplete="new-password"
                  disabled={!canEncrypt}
                  aria-invalid={!!validationError}
                />
              </label>
              <label className="field oidc-field-span">
                <span>{t('oidcAdmin.secretEnv')}{(!needsCredential || clientSecret) && <OptionalMark />}</span>
                <input
                  {...input('clientSecretEnv')}
                  aria-invalid={!!validationError}
                  placeholder="REMOTE_MCP_OIDC_SECRET_…"
                />
              </label>
            </div>
          </section>

          <section className="oidc-form-section" aria-labelledby="oidc-sec-claims">
            <div className="field-label-row">
              <h3 id="oidc-sec-claims" className="oidc-form-section-title">{t('oidcAdmin.sectionClaims')}</h3>
              <HelpTip label={t('common.helpFor', { title: t('oidcAdmin.sectionClaims') })} content={t('oidcAdmin.claimsHelp')} />
            </div>
            <div className="oidc-form-grid">
              <label className="field oidc-field-span">
                <span>{t('oidcAdmin.scopes')}<OptionalMark /></span>
                <input {...input('scopes')} />
              </label>
              <label className="field">
                <span>{t('oidcAdmin.groupsClaim')}<OptionalMark /></span>
                <input {...input('groupsClaim')} />
              </label>
              <label className="field">
                <span>{t('oidcAdmin.usernameClaim')}<OptionalMark /></span>
                <input {...input('usernameClaim')} />
              </label>
              <p className="hint oidc-field-span">{t('oidcAdmin.accessHint')}</p>
              <label className="field">
                <span>{t('oidcAdmin.allowedGroups')}<OptionalMark /></span>
                <textarea rows={2} {...input('allowedGroups')} />
              </label>
              <label className="field">
                <span>{t('oidcAdmin.allowedEmails')}<OptionalMark /></span>
                <textarea rows={2} {...input('allowedEmails')} />
              </label>
            </div>
          </section>
        </form>
      </ModalDialog>
      <ConfirmDialog
        confirmation={confirmDiscard ? discardConfirmation(t, onClose) : null}
        onCancel={() => setConfirmDiscard(false)}
      />
    </>
  );
}

export function AdminOIDCPage() {
  const { t, translateError, translateNotice } = useI18n();
  const { notify } = useToast();
  const builtin = useContext(SessionContext)!.authMode === 'builtin';
  const queryClient = useQueryClient();
  const [viewMode, changeViewMode] = useViewMode('remote-mcp.admin-oidc.view');
  const [searchQuery, setSearchQuery] = useState('');
  const providersQuery = useQuery({
    queryKey: queryKeys.adminOIDC,
    queryFn: ({ signal }) => apiGet<ProviderList>(providersPath, signal),
  });
  const account = useQuery({
    queryKey: queryKeys.account,
    queryFn: ({ signal }) => apiGet<{ oauthEnabled: boolean }>('/api/account', signal),
  });
  const settings = useQuery({
    queryKey: queryKeys.adminSettings,
    queryFn: ({ signal }) => apiGet<{ allowSelfRegistration: boolean; selfRegistrationAvailable: boolean }>('/api/admin/settings', signal),
    enabled: builtin,
  });
  const instance: InstanceAccess = {
    builtin,
    oauth: account.isSuccess ? account.data.oauthEnabled : undefined,
    registration: settings.isSuccess ? settings.data.selfRegistrationAvailable && settings.data.allowSelfRegistration : undefined,
  };
  const queries = builtin ? [providersQuery, account, settings] : [providersQuery, account];
  const accessFailure = queries.find(query => isAccessDenied(query.error));
  const denied = !!accessFailure;
  const failed = accessFailure ?? queries.find(query => query.isError);
  const busy = queries.some(query => query.isFetching);
  const pending = queries.some(query => query.isPending);
  const data = denied || pending ? undefined : providersQuery.data;
  const providers = failed && data?.providers.length === 0 ? undefined : data?.providers;
  const [editing, setEditing] = useState<{ provider: Provider | null; disable: boolean } | null>(null);
  const [selectedId, setSelectedId] = useState<string>();
  const selected = providers?.find(provider => provider.providerId === selectedId);
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);

  useEffect(() => {
    if (denied) {
      setEditing(null);
      setSelectedId(undefined);
      setConfirmation(null);
    }
  }, [denied]);

  function refresh() {
    for (const query of queries) void query.refetch();
  }

  function refreshProviders() {
    void queryClient.invalidateQueries({ queryKey: queryKeys.adminOIDC });
  }

  async function updateProviders(apply: (providers: Provider[]) => Provider[]) {
    await queryClient.cancelQueries({ queryKey: queryKeys.adminOIDC });
    queryClient.setQueryData<ProviderList>(queryKeys.adminOIDC, current => current && { ...current, providers: apply(current.providers) });
    refreshProviders();
    void queryClient.invalidateQueries({ queryKey: queryKeys.account });
  }

  const remove = useMutation({
    mutationFn: ({ providerId, etag }: DeleteTarget) => apiDelete(`${providersPath}/${encodeURIComponent(providerId)}`, { ifMatch: etag, userConfirmed: true }),
    onSuccess: async (result, target) => {
      await updateProviders(items => items.filter(row => row.providerId !== target.providerId || row.etag !== target.etag));
      notify({
        tone: 'success',
        text: translateNotice(result.noticeCode, t('notice.oidc_provider_deleted')) ?? t('notice.oidc_provider_deleted'),
      });
    },
    onError: err => {
      if (isReauthCancelled(err)) {
        remove.reset();
        return;
      }
      if (staleDeletion(err)) refreshProviders();
    },
  });

  function confirmDelete({ displayName, providerId, etag }: Provider) {
    setConfirmation({
      title: t('oidcAdmin.deleteTitle'),
      body: t('oidcAdmin.deleteHint', { provider: displayName === providerId ? displayName : `${displayName} (${providerId})` }),
      action: t('common.delete'),
      onAccept: () => remove.mutate({ providerId, etag }),
    });
  }

  async function saved(provider: Provider, created: boolean) {
    await updateProviders(items => created
      ? [...items, provider]
      : items.map(row => row.providerId === provider.providerId ? provider : row));
    setEditing(null);
    notify({ tone: 'success', text: t('adminSettings.saved') });
  }

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const matchingProviders = useMemo(() => {
    if (!providers) return [];
    const names = new Set<string>();
    const duplicates = new Set<string>();
    for (const provider of providers) {
      if (names.has(provider.displayName)) duplicates.add(provider.displayName);
      names.add(provider.displayName);
    }
    return providers.filter(provider => matchesProvider(provider, normalizedQuery)).map(provider => ({
      provider,
      name: duplicates.has(provider.displayName) ? `${provider.displayName} (${provider.providerId})` : provider.displayName,
    }));
  }, [normalizedQuery, providers]);

  function renderProviderActions(provider: Provider) {
    const compact = viewMode === 'compact';
    return (
      <div className={compact ? 'actions actions-end' : 'actions card-actions'}>
        <Button className={compact ? 'compact' : undefined} aria-haspopup="dialog" onClick={() => setSelectedId(provider.providerId)}>
          {t('common.details')}
        </Button>
        <Button className={compact ? 'compact' : undefined} disabled={remove.isPending} onClick={() => setEditing({ provider, disable: false })}>
          {t('oidcAdmin.edit')}
        </Button>
        <Button className={compact ? 'danger compact' : 'danger'} disabled={remove.isPending} onClick={() => confirmDelete(provider)}>
          {t('common.delete')}
        </Button>
      </div>
    );
  }

  const toolbar = pending && !failed ? <ToolbarPlaceholder /> : providers && providers.length > 0 ? (
    <div className="page-toolbar oidc-toolbar">
      <SearchInput
        value={searchQuery}
        onChange={setSearchQuery}
        label={t('oidcAdmin.searchLabel')}
        placeholder={t('oidcAdmin.searchPlaceholder')}
        clearLabel={t('devices.clearSearch')}
      />
      <ViewToggle value={viewMode} onChange={changeViewMode} />
    </div>
  ) : undefined;

  const blocked = remove.isError && remove.error instanceof ApiProblemError && remove.error.code === 'oidc_provider_in_use'
    ? remove.variables
    : undefined;
  const blockedProvider = blocked
    ? providers?.find(provider => provider.providerId === blocked.providerId && provider.etag === blocked.etag)
    : undefined;

  return (
    <>
      <PageFrame
        layout="list"
        busy={busy}
        heading={(
          <PageHeader
            title={t('nav.oidcProviders')}
            meta={pending && !failed ? <CountPlaceholder /> : providers && providers.length > 0 && t('oidcAdmin.count', { count: providers.length })}
            actions={
              <div className="actions">
                <RefreshButton
                  loading={busy}
                  disabled={remove.isPending}
                  label={t('common.refresh')}
                  onClick={refresh}
                />
                <Button variant="primary" disabled={!data || remove.isPending} aria-label={t('oidcAdmin.add')} onClick={() => setEditing({ provider: null, disable: false })}>
                  <Plus className="icon" aria-hidden="true" /><span className="create-label">{t('oidcAdmin.add')}</span>
                </Button>
              </div>
            }
          />
        )}
        filters={toolbar}
      >
        {failed && (
          <RefreshError loading={busy} disabled={remove.isPending} onRetry={refresh}>
            {translateError(failed.error, 'error.request_failed')}
            {matchingProviders.length > 0 && <LastRead at={failed.dataUpdatedAt} />}
          </RefreshError>
        )}
        {remove.error && data && (
          <Notice error onDismiss={() => remove.reset()}>
            {blocked && <strong>{blocked.providerId}</strong>}
            <p>{staleDeletion(remove.error) ? t('oidcAdmin.staleDelete') : translateError(remove.error, 'error.request_failed')}</p>
            {blockedProvider && blockedProvider.enabled && (
              <div className="oidc-disable">
                <p>{t('oidcAdmin.disableImpact', { provider: blockedProvider.displayName, id: blockedProvider.providerId })}</p>
                <Button onClick={() => {
                  remove.reset();
                  setEditing({ provider: blockedProvider, disable: true });
                }}>{t('oidcAdmin.reviewDisable')}</Button>
              </div>
            )}
          </Notice>
        )}
        {pending && !failed && <LoadingState />}
        {providers?.length === 0 && <EmptyState kind="oidc" title={t('oidcAdmin.empty')} />}

        {!!providers?.length && (
          matchingProviders.length === 0 ? (
            !failed && <EmptyState kind="search" title={t('oidcAdmin.noMatches')} />
          ) : viewMode === 'compact' ? (
            <div className="table-surface">
              <table className="data-table admin-oidc-table" aria-label={t('nav.oidcProviders')}>
                <thead>
                  <tr>
                    <th scope="col">{t('accountSettings.tableProvider')}</th>
                    <th scope="col">{t('oidcAdmin.routesLabel')}</th>
                    <th scope="col">{t('oidcAdmin.issuer')}</th>
                    <th scope="col">{t('oidcAdmin.clientId')}</th>
                    <th scope="col" className="actions-heading">{t('common.actions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {matchingProviders.map(({ provider, name }) => (
                    <tr key={provider.providerId}>
                      <td data-label={t('accountSettings.tableProvider')}>
                        <div className="oidc-name">
                          <strong>{name}</strong>
                          <span className={`state-dot${provider.enabled ? ' success' : ''}`}>
                            {t(provider.enabled ? 'adminUsers.active' : 'adminUsers.disabled')}
                          </span>
                        </div>
                      </td>
                      <td data-label={t('oidcAdmin.routesLabel')}>
                        <AccessSummary provider={provider} instance={instance} />
                      </td>
                      <td data-label={t('oidcAdmin.issuer')}><code>{provider.issuer}</code></td>
                      <td data-label={t('oidcAdmin.clientId')}><code>{provider.clientId}</code></td>
                      <td data-label={t('common.actions')}>{renderProviderActions(provider)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="card-list oidc-provider-cards">
              {matchingProviders.map(({ provider, name }) => (
                <section className="card" key={provider.providerId}>
                  <header className="admin-card-heading">
                    <h2>{name}</h2>
                    <span className={`state-dot${provider.enabled ? ' success' : ''}`}>
                      {t(provider.enabled ? 'adminUsers.active' : 'adminUsers.disabled')}
                    </span>
                  </header>
                  <div className="oidc-card-info">
                    <AccessSummary provider={provider} instance={instance} />
                    <dl className="facts oidc-provider-facts">
                      <dt>{t('oidcAdmin.issuer')}</dt><dd><code>{provider.issuer}</code></dd>
                      <dt>{t('oidcAdmin.clientId')}</dt><dd><code>{provider.clientId}</code></dd>
                    </dl>
                  </div>
                  {renderProviderActions(provider)}
                </section>
              ))}
            </div>
          )
        )}
      </PageFrame>
      {selected && (
        <SideDrawer
          title={t('oidcAdmin.details', { provider: selected.displayName })}
          heading={<h2>{selected.displayName}</h2>}
          onClose={() => setSelectedId(undefined)}
        >
          {() => (
            <div className="oidc-provider-details">
              <AccessSummary provider={selected} instance={instance} />
              <dl className="facts oidc-provider-facts">
                <dt>{t('oidcAdmin.providerId')}</dt><dd><code>{selected.providerId}</code></dd>
                <dt>{t('oidcAdmin.issuer')}</dt><dd><code>{selected.issuer}</code></dd>
                <dt>{t('oidcAdmin.clientId')}</dt><dd><code>{selected.clientId}</code></dd>
              </dl>
              <dl className="oidc-redirects">
                {selected.redirectUris.map((uri, index) => {
                  const route = t(index === 0 ? 'accountSettings.routeConsole' : 'accountSettings.routeOAuth');
                  const copyLabel = t('oidcAdmin.copyRedirectUri', { route });
                  return (
                    <Fragment key={uri}>
                      <dt>{t('oidcAdmin.redirectUri', { route })}</dt>
                      <dd className="oidc-redirect">
                        <code>{uri}</code>
                        <CopyButton text={uri} className="compact" label={t('common.copy')}
                          ariaLabel={copyLabel} title={copyLabel} copiedTitle={t('common.copied')} copiedLabel={t('common.copied')} />
                      </dd>
                    </Fragment>
                  );
                })}
              </dl>
            </div>
          )}
        </SideDrawer>
      )}
      {editing && data && (
        <Editor
          provider={editing.provider}
          disable={editing.disable}
          instance={instance}
          canEncrypt={data.canEncryptSecrets}
          onClose={() => setEditing(null)}
          onSaved={provider => saved(provider, editing.provider === null)}
          onStale={refreshProviders}
        />
      )}
      <ConfirmDialog confirmation={data ? confirmation : null} onCancel={() => setConfirmation(null)} />
    </>
  );
}
