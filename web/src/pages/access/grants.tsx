import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Pencil } from 'lucide-react';
import { Fragment, memo, useCallback, useEffect, useMemo, useState } from 'react';

import { credentialHints } from '@/components/credentials/credential-hints';
import { Timestamp } from '@/components/indicators/timestamp';
import { ConfirmDialog, type Confirmation } from '@/components/overlays/confirm-dialog';
import { SideDrawer } from '@/components/overlays/side-drawer';
import { useToast } from '@/components/overlays/toast';
import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { EmptyState, LastRead, LoadError, LoadingState, ToolbarPlaceholder } from '@/components/page/state';
import { ViewToggle } from '@/components/page/view-toggle';
import { Button } from '@/components/ui/button';
import { CopyIdentifier } from '@/components/ui/copy-button';
import { RefreshButton } from '@/components/ui/refresh-button';
import { SearchInput } from '@/components/ui/search-input';
import { useResourceList } from '@/hooks/use-resource-list';
import { ApiProblemError, apiDelete, apiGet, apiPut, isAccessDenied, isReauthCancelled, WARNING_CODES } from '@/lib/api';
import type { Grant, GrantsPayload } from '@/lib/credentials';
import {
  summarizeDeviceScope,
  type DeviceScope,
  type ScopeDeviceSummary,
} from '@/lib/device-scope';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { formatTime } from '@/lib/time';
import { CredentialActions, CredentialHeading } from './credential-heading';
import {
  DeviceScopeForm,
  DeviceScopeInlineSummary,
  DeviceScopeReadonlyDetail,
  useDeviceScopeDraft,
  type ScopeMutationResult,
} from './device-scope-editor';
import { useCredentialDetail } from './use-credential-detail';

type GrantItemProps = {
  compact: boolean;
  grant: Grant;
  issuedHint: string | undefined;
  devices: readonly ScopeDeviceSummary[];
  onOpenDetail: (id: string, trigger: HTMLButtonElement) => void;
};

function matchesGrant(grant: Grant, normalizedQuery: string): boolean {
  if (!normalizedQuery) return true;
  return grant.client.name.toLowerCase().includes(normalizedQuery)
    || grant.client.id.toLowerCase().includes(normalizedQuery)
    || grant.id.toLowerCase().includes(normalizedQuery)
    || grant.ownerDisplayName.toLowerCase().includes(normalizedQuery)
    || grant.email.toLowerCase().includes(normalizedQuery)
    || grant.ownerUserId.toLowerCase().includes(normalizedQuery);
}

const GrantItem = memo(function GrantItem({ compact, grant, issuedHint, devices, onOpenDetail }: GrantItemProps) {
  const { t } = useI18n();
  const open = (trigger: HTMLButtonElement) => onOpenDetail(grant.id, trigger);
  const identity = <CredentialHeading kind="grant" name={grant.client.name} timestamp={grant.issuedAt} hint={issuedHint} onOpen={open} />;
  const actions = <CredentialActions onOpen={open} />;

  if (compact) return (
    <tr id={`grant-${grant.id}`} className="grant-row" data-grant-card role="row">
      <td role="cell">{identity}</td>
      <td role="cell" className="access-row-scope"><DeviceScopeInlineSummary scope={grant.deviceScope} devices={devices} compact /></td>
      <td role="cell" className="access-secondary"><Timestamp value={grant.lastUsedAt} relative /></td>
      <td role="cell" className="access-row-expiry">
        <Timestamp value={grant.expiresAt} relative={false} />
        <div className="grant-expiry-kind">{grant.refreshable ? t('grants.refreshExpires') : t('grants.accessExpires')}</div>
      </td>
      <td role="cell">{actions}</td>
    </tr>
  );

  const scopeStats = summarizeDeviceScope(grant.deviceScope, devices);
  return (
    <section id={`grant-${grant.id}`} className="card access-card" data-grant-card>
      {identity}
      <dl className="access-scope">
        <dt>{t('grants.deviceAccess')}</dt>
        <dd>
          <DeviceScopeInlineSummary scope={grant.deviceScope} devices={devices} compact />
          {scopeStats.authorizedCount > 0 && (
            <span className="muted-inline">
              {t('grants.cardScopeCounts', { authorized: scopeStats.authorizedCount, visible: scopeStats.visibleCount })}
            </span>
          )}
        </dd>
      </dl>
      <dl className="access-times">
        <div><dt>{t('grants.lastUsed')}</dt><dd><Timestamp value={grant.lastUsedAt} /></dd></div>
        <div><dt>{grant.refreshable ? t('grants.refreshExpires') : t('grants.accessExpires')}</dt><dd><Timestamp value={grant.expiresAt} relative={false} /></dd></div>
      </dl>
      {actions}
    </section>
  );
});

function GrantDetailDrawer({ grant, issuedHint, devices, disabled, fromDevice, onClose, onRevoke }: {
  grant: Grant;
  issuedHint: string | undefined;
  devices: readonly ScopeDeviceSummary[];
  disabled: boolean;
  fromDevice: boolean;
  onClose: () => void;
  onRevoke: (grant: Grant) => void;
}) {
  const { t, translateNotice, translateError } = useI18n();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const { client } = grant;
  const savedScope = grant.deviceScope;
  const [editingScope, setEditingScope] = useState(false);
  const draft = useDeviceScopeDraft({
    savedScope,
    savedRevision: grant.scopeRevision,
    devices,
  });

  const { mutate: saveScope, isPending: savingScope } = useMutation({
    mutationFn: ({ nextScope, expectedRevision }: { nextScope: DeviceScope; expectedRevision: string }) =>
      apiPut<ScopeMutationResult>(`/api/grants/${encodeURIComponent(grant.id)}/device-scope`, {
        deviceScope: nextScope,
        expectedScopeRevision: expectedRevision,
      }),
    onSuccess: (result, { nextScope, expectedRevision }) => {
      queryClient.setQueryData<GrantsPayload>(queryKeys.grants, current => current && {
        ...current,
        grants: current.grants.map(item => item.id === grant.id && item.scopeRevision === expectedRevision
          ? { ...item, deviceScope: nextScope, scopeRevision: result.scopeRevision }
          : item),
      });
      draft.resetDraft();
      setEditingScope(false);
      notify({ tone: 'success', text: translateNotice(result.noticeCode) ?? t('notice.grant_scope_updated') });
      if (result.warnings?.includes(WARNING_CODES.JOB_INVALIDATION_DEFERRED)) {
        notify({ tone: 'warning', text: t('warning.job_invalidation_deferred') });
      }
      void queryClient.invalidateQueries({ queryKey: queryKeys.grants });
    },
    onError: err => {
      if (isReauthCancelled(err)) return;
      if (err instanceof ApiProblemError && err.status === 404) {
        notify({ tone: 'error', text: translateError(err, 'error.not_found') });
        void queryClient.invalidateQueries({ queryKey: queryKeys.grants });
        onClose();
        return;
      }
      draft.recordSaveFailure(err);
    },
  });

  function startEditingScope() {
    draft.resetDraft();
    setEditingScope(true);
  }

  function cancelEditingScope() {
    draft.resetDraft();
    setEditingScope(false);
  }

  function handleReloadScope() {
    void draft.reloadBaseline(() => queryClient.refetchQueries({ queryKey: queryKeys.grants, exact: true }, { throwOnError: true }));
  }

  return (
    <SideDrawer
      title={issuedHint ? `${client.name} · ${issuedHint}` : client.name}
      busy={savingScope || draft.reloading || disabled}
      dirty={editingScope && draft.hasChanges}
      confirmDiscard
      heading={<CredentialHeading drawer kind="grant" name={client.name} timestamp={grant.issuedAt} hint={issuedHint} />}
      onClose={onClose}
    >
      {close => editingScope ? (
        <DeviceScopeForm
          kind="grants"
          draft={draft}
          saving={savingScope}
          disabled={disabled}
          onReload={handleReloadScope}
          onCancel={cancelEditingScope}
          onSave={() => saveScope({ nextScope: draft.normalizedDraft, expectedRevision: draft.expectedScopeRevision })}
        />
      ) : <>
        <section className="grant-detail-section" aria-label={t('grants.authorization')}>
          <h3>{t('grants.authorization')}</h3>
          <dl className="facts grant-detail-facts">
            {grant.email && <><dt>{t('grants.email')}</dt><dd>{grant.email}</dd></>}
            <dt>{t('grants.lastUsed')}</dt><dd><Timestamp value={grant.lastUsedAt} relative={false} /></dd>
            <dt>{grant.refreshable ? t('grants.refreshExpires') : t('grants.accessExpires')}</dt><dd><Timestamp value={grant.expiresAt} relative={false} /></dd>
            {grant.refreshable && <><dt>{t('grants.absoluteExpiry')}</dt><dd><Timestamp value={grant.absoluteExpiresAt} relative={false} /></dd></>}
          </dl>
        </section>
        <section className="grant-detail-section" aria-label={t('grants.deviceAccess')}>
          <div className="grant-detail-section-header">
            <h3>{t('grants.deviceAccess')}</h3>
            <Button variant="ghost" disabled={disabled} onClick={startEditingScope}>
              <Pencil className="icon" aria-hidden="true" />{t('common.edit')}
            </Button>
          </div>
          <DeviceScopeReadonlyDetail scope={savedScope} devices={devices} />
        </section>
        <details className="grant-client-details">
          <summary>{t('grants.clientDetails')}</summary>
          <dl className="facts grant-detail-facts">
            <dt>{t('common.grantId')}</dt>
            <dd><CopyIdentifier value={grant.id} copyAria={t('grants.copyIdAria', { id: grant.id })} copyTitle={t('grants.copyIdTitle')} /></dd>
            <dt>{t('grants.clientId')}</dt>
            <dd><CopyIdentifier value={client.id} copyAria={t('grants.copyClientIdAria', { id: client.id })} copyTitle={t('grants.copyClientIdTitle')} /></dd>
            <dt>{t('grants.registration')}</dt><dd>{client.static ? t('grants.static') : t('grants.dynamic')}</dd>
            <dt>{t('grants.authMethod')}</dt><dd><code>{client.authMethod}</code></dd>
            <dt>{t('grants.redirectUris')}</dt><dd>{client.redirectUris?.length ? client.redirectUris.map(uri => <p key={uri}><code>{uri}</code></p>) : '—'}</dd>
            <dt>{t('grants.grantTypes')}</dt><dd>{client.grantTypes?.length ? client.grantTypes.map((type, index) => <Fragment key={type}>{index > 0 ? ' ' : null}<code>{type}</code></Fragment>) : '—'}</dd>
          </dl>
        </details>
        <div className="grant-detail-actions">
          <Button className="danger" disabled={disabled} onClick={() => fromDevice ? onRevoke(grant) : close(() => onRevoke(grant))}>
            {t('grants.revokeAction')}
          </Button>
        </div>
      </>}
    </SideDrawer>
  );
}

function recentlyUsedFirst(a: Grant, b: Grant): number {
  const first = a.lastUsedAt.slice(0, -1);
  const second = b.lastUsedAt.slice(0, -1);
  return first < second ? 1 : first > second ? -1 : 0;
}

export function GrantsPage() {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const { query, pending, removed, onSettled } = useResourceList('grants', apiGet<GrantsPayload>);
  const { begin: beginRevoking } = pending;
  const denied = isAccessDenied(query.error);
  const payload = denied ? undefined : query.data;
  const { id: paramGrantId, openDetail, closeDetail, fromDevice, verifying, list } = useCredentialDetail('grant', Boolean(payload));
  const grants = useMemo(() => payload?.grants.slice().sort(recentlyUsedFirst), [payload]);
  const issuedHints = useMemo(() => grants && credentialHints(
    grants.map(grant => ({ id: grant.id, name: grant.client.name, createdAt: grant.issuedAt })),
  ), [grants]);
  const mcpUrl = payload?.mcpUrl;
  const { viewMode, changeViewMode, searchQuery, setSearchQuery } = list;
  const ready = query.isSuccess && !verifying;
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);
  const detailGrant = grants?.find(grant => grant.id === paramGrantId);

  useEffect(() => {
    if (denied || paramGrantId) setConfirmation(null);
  }, [denied, paramGrantId]);

  useEffect(() => {
    if (!verifying && paramGrantId && (denied || grants && !detailGrant)) closeDetail();
  }, [closeDetail, denied, detailGrant, grants, paramGrantId, verifying]);

  const { mutate: revokeGrant } = useMutation({
    mutationFn: ({ id }: { id: string }) => apiDelete(`/api/grants/${encodeURIComponent(id)}`, { userConfirmed: true }),
    onSuccess: async (result, { id }) => {
      await removed(id, result.noticeCode, 'notice.grant_revoked');
      if (result.warnings?.includes(WARNING_CODES.JOB_INVALIDATION_DEFERRED)) {
        notify({ tone: 'warning', text: t('warning.job_invalidation_deferred') });
      }
    },
    onError: error => {
      if (isReauthCancelled(error)) return;
      notify({ tone: 'error', text: translateError(error, 'grants.revokeConfirmFailed') });
    },
    onSettled,
  });

  const requestRevoke = useCallback((grant: Grant) => {
    setConfirmation({
      title: t('grants.confirmRevokeTitle'),
      body: t('grants.confirmRevokeBody', { client: grant.client.name, issued: issuedHints?.get(grant.id) ?? formatTime(grant.issuedAt) }),
      action: t('grants.confirmRevokeAction'),
      onAccept: () => {
        const current = queryClient.getQueryState<GrantsPayload>(queryKeys.grants);
        if (!current?.data || isAccessDenied(current.error) || !current.data.grants.some(item => item.id === grant.id)) {
          notify({ tone: 'warning', text: t('error.not_found') });
          return;
        }
        if (beginRevoking(grant.id)) revokeGrant({ id: grant.id });
      },
    });
  }, [beginRevoking, issuedHints, notify, queryClient, revokeGrant, t]);

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const matchingGrants = useMemo(
    () => (grants && normalizedQuery ? grants.filter(grant => matchesGrant(grant, normalizedQuery)) : grants),
    [grants, normalizedQuery],
  );

  const items = matchingGrants?.map(grant => (
    <GrantItem
      key={grant.id}
      compact={viewMode === 'compact'}
      grant={grant}
      issuedHint={issuedHints?.get(grant.id)}
      devices={payload!.devices}
      onOpenDetail={openDetail}
    />
  ));

  const mcpEndpointBadge = mcpUrl ? (
    <span className="grant-mcp-endpoint">
      <span className="grant-mcp-label">{t('grants.mcpEndpoint')}</span>
      <CopyIdentifier
        value={mcpUrl}
        copyAria={t('grants.copyMcpEndpoint')}
        copyTitle={t('grants.copyMcpEndpoint')}
        compact
      />
    </span>
  ) : null;

  const toolbar = grants && grants.length > 0 ? (
    <div className="page-toolbar grant-toolbar">
      <SearchInput
        value={searchQuery}
        onChange={setSearchQuery}
        label={t('grants.searchLabel')}
        placeholder={t('grants.searchPlaceholder')}
        clearLabel={t('devices.clearSearch')}
        controlsId="grant-inventory"
      />
      {mcpEndpointBadge}
      <ViewToggle value={viewMode} onChange={changeViewMode} />
    </div>
  ) : query.isPending ? <ToolbarPlaceholder /> : undefined;

  return (
    <>
      <PageFrame
        layout="list"
        busy={query.isFetching || verifying}
        flowControlsOnPhone
        heading={(
          <PageHeader
            title={t('nav.grants')}
            meta={grants?.length ? t('grants.activeCount', { count: grants.length }) : undefined}
            help={t('grants.help')}
            actions={
              <RefreshButton loading={query.isFetching} disabled={pending.any} label={t('grants.refresh')} onClick={() => void query.refetch()} />
            }
          />
        )}
        filters={toolbar}
      >
        {query.error && (
          <LoadError compact disabled={query.isFetching || pending.any} onRetry={() => void query.refetch()}>
            {translateError(query.error, 'grants.loadFailed')}
            {!!grants?.length && <LastRead at={query.dataUpdatedAt} />}
          </LoadError>
        )}
        {query.isPending && <LoadingState label={t('grants.loading')} />}
        {verifying && payload && <span className="sr-only" role="status">{t('grants.loading')}</span>}
        {ready && grants?.length === 0 && (
          <EmptyState kind="grants" title={t('grants.emptyTitle')}>{mcpEndpointBadge}</EmptyState>
        )}
        {!!grants?.length && (
          <section id="grant-inventory" inert={verifying}>
            {matchingGrants?.length === 0 ? (
              ready && <EmptyState kind="search" title={t('grants.noMatches')} compact />
            ) : viewMode === 'cards' ? (
              <div className="card-list access-cards">{items}</div>
            ) : (
              <div className="table-surface">
                <table className="data-table access-table grant-compact-list" role="table" aria-label={t('nav.grants')}>
                  <thead role="rowgroup"><tr role="row">
                    <th role="columnheader" scope="col">{t('common.client')}</th>
                    <th role="columnheader" scope="col">{t('grants.deviceAccess')}</th>
                    <th role="columnheader" scope="col" className="access-secondary">{t('grants.lastUsed')}</th>
                    <th role="columnheader" scope="col">{t('grants.expires')}</th>
                    <th role="columnheader" scope="col" className="actions-heading">{t('common.actions')}</th>
                  </tr></thead>
                  <tbody role="rowgroup">{items}</tbody>
                </table>
              </div>
            )}
          </section>
        )}
      </PageFrame>
      {!verifying && detailGrant && (
        <GrantDetailDrawer
          key={detailGrant.id}
          grant={detailGrant}
          issuedHint={issuedHints?.get(detailGrant.id)}
          devices={payload!.devices}
          disabled={pending.has(detailGrant.id)}
          fromDevice={fromDevice}
          onClose={closeDetail}
          onRevoke={requestRevoke}
        />
      )}
      <ConfirmDialog confirmation={denied || (paramGrantId && !fromDevice) ? null : confirmation} onCancel={() => setConfirmation(null)} />
    </>
  );
}
