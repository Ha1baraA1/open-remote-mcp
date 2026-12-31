import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Pencil } from 'lucide-react';
import { memo, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';

import { CreateCredential, CredentialField, useSecretIssuance, type Issuance, type IssuedSecret } from '@/components/credentials/create-credential';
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
import { FilterOption } from '@/components/ui/filter-option';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import { SearchInput } from '@/components/ui/search-input';
import { useResourceList } from '@/hooks/use-resource-list';
import { ApiProblemError, apiDelete, apiGet, apiPost, apiPut, isAccessDenied, isReauthCancelled, WARNING_CODES } from '@/lib/api';
import type { AccessToken, TokensPayload, ToolGroup } from '@/lib/credentials';
import {
  defaultNewDeviceScope,
  deviceScopeEquals,
  pruneDeviceScope,
  type DeviceScope,
  type ScopeDeviceSummary,
} from '@/lib/device-scope';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { formatTime } from '@/lib/time';
import { CredentialActions, CredentialHeading } from './credential-heading';
import {
  DeviceScopeEditor,
  DeviceScopeForm,
  DeviceScopeInlineSummary,
  DeviceScopeReadonlyDetail,
  useDeviceScopeDraft,
  type ScopeMutationResult,
} from './device-scope-editor';
import { useCredentialDetail } from './use-credential-detail';
import { tokenStatuses } from './use-credential-list';

type TokenInput = {
  name: string;
  expiresInDays: number;
  deviceScope: DeviceScope;
  allowedTools: string[];
};

const READ_ONLY_TOOLS = [
  'read_file',
  'read_image',
  'list_directory',
  'get_file_info',
  'search_files',
  'search_content',
];

const toolPresets = [
  ['all', 'tokens.scopeAllTools'],
  ['readonly', 'tokens.scopeReadOnly'],
  ['custom', 'tokens.scopeCustomTools'],
] as const;

type ToolPreset = (typeof toolPresets)[number][0];

const DEFAULT_EXPIRY_DAYS = 90;
const expiryOptions = [7, 30, 90, 365, 0] as const;
const RUN_CAPABILITY_TOOL = 'run_capability';

export function TokenToolGroups({
  toolGroups,
  selectedTools,
  disabled,
  onToggle,
}: {
  toolGroups: readonly ToolGroup[];
  selectedTools: readonly string[];
  disabled: boolean;
  onToggle: (tool: string) => void;
}) {
  const { t, translateToolGroup } = useI18n();
  const capabilityHintId = useId();
  const hasWildcardCapability = selectedTools.includes(RUN_CAPABILITY_TOOL);

  return (
    <div className="token-tool-groups">
      {!selectedTools.length && <p className="hint" role="status">{t('tokens.selectTool')}</p>}
      {toolGroups.map(group => {
        const hasWildcardChoice = group.tools.includes(RUN_CAPABILITY_TOOL);
        return (
          <div key={group.id} className="token-tool-group">
            <strong className="hint">{translateToolGroup(group.id)}</strong>
            {hasWildcardChoice && (
              <p id={capabilityHintId} className="hint">{t('tokens.capabilitiesScopeHint')}</p>
            )}
            <div className="token-tool-choices">
              {group.tools.map(tool => {
                const isWildcard = tool === RUN_CAPABILITY_TOOL;
                return (
                  <label
                    key={tool}
                    className="inline-copy-row"
                    title={isWildcard ? t('tokens.capabilitiesScopeHint') : undefined}
                  >
                    <input
                      type="checkbox"
                      checked={selectedTools.includes(tool)}
                      disabled={disabled}
                      aria-describedby={isWildcard ? capabilityHintId : undefined}
                      onChange={() => onToggle(tool)}
                    />
                    <code>{tool}</code>
                    {isWildcard && (
                      <span className="badge warning">{t('tokens.runCapabilityWildcardBadge')}</span>
                    )}
                  </label>
                );
              })}
            </div>
            {hasWildcardChoice && hasWildcardCapability && (
              <Notice warning>{t('tokens.runCapabilityWildcardWarning')}</Notice>
            )}
          </div>
        );
      })}
    </div>
  );
}

function matchesToken(token: AccessToken, normalizedQuery: string): boolean {
  if (!normalizedQuery) return true;
  return token.name.toLowerCase().includes(normalizedQuery)
    || token.id.toLowerCase().includes(normalizedQuery)
    || token.grantId.toLowerCase().includes(normalizedQuery)
    || token.ownerDisplayName.toLowerCase().includes(normalizedQuery)
    || token.ownerUserId.toLowerCase().includes(normalizedQuery);
}

function CreateTokenModal({ payload, issuance }: { payload: TokensPayload; issuance: Issuance }) {
  const { t } = useI18n();
  const { devices } = payload;
  const defaultScope = useMemo(() => defaultNewDeviceScope(devices), [devices]);
  const [name, setName] = useState('');
  const [expiresInDays, setExpiresInDays] = useState<typeof expiryOptions[number]>(DEFAULT_EXPIRY_DAYS);
  const [toolPreset, setToolPreset] = useState<ToolPreset>('all');
  const [deviceScope, setDeviceScope] = useState(defaultScope);
  const [selectedTools, setTools] = useState<string[]>([]);
  const unavailableTools = toolPreset === 'custom'
    ? selectedTools.filter(tool => !payload.toolGroups.some(group => group.tools.includes(tool)))
    : [];
  const trimmedName = name.trim();
  const dirty = name !== '' || expiresInDays !== DEFAULT_EXPIRY_DAYS
    || toolPreset !== 'all' || !deviceScopeEquals(deviceScope, defaultScope);

  function resetDraft() {
    setName('');
    setExpiresInDays(DEFAULT_EXPIRY_DAYS);
    setToolPreset('all');
    setDeviceScope(defaultScope);
    setTools([]);
  }

  const input: TokenInput = {
    name: trimmedName,
    expiresInDays,
    deviceScope: pruneDeviceScope(deviceScope, devices),
    allowedTools: toolPreset === 'all' ? [] : toolPreset === 'readonly' ? READ_ONLY_TOOLS : selectedTools,
  };
  const deviceSummary = input.deviceScope.mode === 'all'
    ? t('deviceScope.modeAll')
    : t('tokens.selectedDevices', { count: Object.keys(input.deviceScope.devices).length });
  const toolSummary = toolPreset === 'all' ? t('tokens.scopeAllTools')
    : toolPreset === 'readonly' ? t('tokens.scopeReadOnly')
    : t(input.allowedTools.includes(RUN_CAPABILITY_TOOL) ? 'tokens.customFutureTools' : 'tokens.customToolsCount', { count: input.allowedTools.length });
  const expiryLabel = (days: typeof expiryOptions[number]) => days ? t(`tokens.expiry${days}d`) : t('tokens.expiryNever');

  return (
    <CreateCredential
      issuance={issuance}
      invalid={!trimmedName || (toolPreset === 'custom' && (!selectedTools.length || unavailableTools.length > 0))}
      dirty={dirty}
      onOpen={resetDraft}
      body={() => input}
      summary={(
        <div className="token-create-summary" role="status">
          <strong>{deviceSummary} · {expiryLabel(expiresInDays)}</strong>
          <span>{toolSummary}</span>
        </div>
      )}
    >
      {saving => <>
        <div className="token-create-basic">
          <CredentialField
            name="name"
            value={name}
            onChange={setName}
            label={t('tokens.nameLabel')}
            pattern="[^\p{Cc}]+"
            maxLength={128}
            placeholder={t('tokens.namePlaceholder')}
            readOnly={saving}
            error={t('error.access_token_name_invalid')}
          />
          <label className="field">
            {t('tokens.expiryLabel')}
            <select name="expiresInDays" value={expiresInDays} onChange={event => setExpiresInDays(expiryOptions[event.currentTarget.selectedIndex])} disabled={saving}>
              {expiryOptions.map(days => <option key={days} value={days}>{expiryLabel(days)}</option>)}
            </select>
          </label>
        </div>
        <details className="token-scope-group token-devices">
          <summary>{t('tokens.devicesScopeLabel')} · {deviceSummary}</summary>
          <p className="hint">{t('tokens.devicesScopeHint')}</p>
          <DeviceScopeEditor
            devices={devices}
            value={deviceScope}
            onChange={setDeviceScope}
            disabled={saving}
          />
        </details>
        <fieldset className="field token-scope-group">
          <legend className="form-group-legend">{t('tokens.toolsScopeLabel')}</legend>
          <p className="hint">{t('tokens.toolsScopeHint')}</p>
          <div className="token-tool-presets">
            {toolPresets.map(([preset, label]) => (
              <label key={preset} className="inline-copy-row">
                <input type="radio" name="tool_preset" checked={toolPreset === preset} disabled={saving} onChange={() => setToolPreset(preset)} />
                <span>{t(label)}</span>
              </label>
            ))}
          </div>
          {unavailableTools.length > 0 && (
            <Notice warning>
              {t('tokens.toolsUnavailable')} <code>{unavailableTools.join(', ')}</code>
              <Button disabled={saving} onClick={() => setTools(selectedTools.filter(tool => !unavailableTools.includes(tool)))}>
                {t('tokens.removeUnavailableTools')}
              </Button>
            </Notice>
          )}
          {toolPreset === 'custom' && (
            <TokenToolGroups
              toolGroups={payload.toolGroups}
              selectedTools={selectedTools}
              disabled={saving}
              onToggle={tool => setTools(current => current.includes(tool)
                ? current.filter(item => item !== tool) : [...current, tool])}
            />
          )}
        </fieldset>
      </>}
    </CreateCredential>
  );
}

function TokenTools({ tools }: { tools: string[] }) {
  const { t } = useI18n();
  if (!tools.length) return t('tokens.scopeAllTools');
  if (tools.length === 1) {
    return tools[0] === RUN_CAPABILITY_TOOL ? (
      <span className="inline-copy-row">
        <code>{tools[0]}</code>
        <span className="badge warning">{t('tokens.runCapabilityWildcardBadge')}</span>
      </span>
    ) : <code>{tools[0]}</code>;
  }
  const readOnly = tools.length === READ_ONLY_TOOLS.length && READ_ONLY_TOOLS.every(tool => tools.includes(tool));
  return (
    <details className="token-tools">
      <summary>
        {readOnly ? t('tokens.scopeReadOnly') : t('tokens.customToolsCount', { count: tools.length })}
        {tools.includes(RUN_CAPABILITY_TOOL) && <span className="badge warning">{t('tokens.runCapabilityWildcardBadge')}</span>}
      </summary>
      <code>{tools.join(', ')}</code>
    </details>
  );
}

function timestamp(value: string | undefined, fallback: string, relative = true) {
  return value ? <Timestamp value={value} relative={relative} /> : <span className="muted-inline">{fallback}</span>;
}

type TokenItemProps = {
  compact: boolean;
  token: AccessToken;
  createdHint: string | undefined;
  devices: readonly ScopeDeviceSummary[];
  onOpenDetail: (id: string, trigger: HTMLButtonElement, grantId: string) => void;
};

const TokenItem = memo(function TokenItem({ compact, token, createdHint, devices, onOpenDetail }: TokenItemProps) {
  const { t } = useI18n();
  const open = (trigger: HTMLButtonElement) => onOpenDetail(token.id, trigger, token.grantId);
  const identity = <CredentialHeading kind="token" name={token.name} timestamp={token.createdAt} hint={createdHint} onOpen={open} />;
  const actions = <CredentialActions onOpen={open} />;

  if (compact) return (
    <tr id={`token-${token.id}`} data-token-grant={token.grantId} role="row">
      <td role="cell">{identity}</td>
      <td role="cell" className="access-row-status">
        <span className={`state-dot ${token.expired ? 'warning' : 'success'}`}>
          {token.expired ? t('tokens.statusExpired') : t('tokens.statusActive')}
        </span>
      </td>
      <td role="cell" className="access-row-scope">
        <DeviceScopeInlineSummary scope={token.deviceScope} devices={devices} compact />
      </td>
      <td role="cell" className="access-secondary"><TokenTools tools={token.allowedTools} /></td>
      <td role="cell" className="access-secondary">{timestamp(token.lastUsedAt, t('tokens.neverUsed'))}</td>
      <td role="cell" className="access-row-expiry">{timestamp(token.expiresAt, t('tokens.expiryNever'), false)}</td>
      <td role="cell">{actions}</td>
    </tr>
  );

  return (
    <section id={`token-${token.id}`} data-token-grant={token.grantId} className="card access-card">
      <div className="token-card-heading">
        {identity}
        <span className={`badge ${token.expired ? 'warning' : 'success'}`}>
          {token.expired ? t('tokens.statusExpired') : t('tokens.statusActive')}
        </span>
      </div>
      <dl className="access-scope">
        <dt>{t('tokens.table.scope')}</dt>
        <dd><DeviceScopeInlineSummary scope={token.deviceScope} devices={devices} /></dd>
        <dt>{t('tokens.table.tools')}</dt>
        <dd><TokenTools tools={token.allowedTools} /></dd>
      </dl>
      <dl className="access-times">
        <div><dt>{t('tokens.lastUsed')}</dt><dd>{timestamp(token.lastUsedAt, t('tokens.neverUsed'))}</dd></div>
        <div><dt>{t('tokens.expiresAt')}</dt><dd>{timestamp(token.expiresAt, t('tokens.expiryNever'), false)}</dd></div>
      </dl>
      {actions}
    </section>
  );
});

function TokenDetailDrawer({
  token, openedGrantId, createdHint, devices, disabled, issuing, fromDevice, onClose, onRotate, onRevoke,
}: {
  token: AccessToken;
  openedGrantId: string;
  createdHint: string | undefined;
  devices: readonly ScopeDeviceSummary[];
  disabled: boolean;
  issuing: boolean;
  fromDevice: boolean;
  onClose: () => void;
  onRotate: (token: AccessToken) => void;
  onRevoke: (token: AccessToken) => void;
}) {
  const { t, translateNotice, translateError } = useI18n();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const [reviewedGrantId, setReviewedGrantId] = useState(openedGrantId);
  const [editingScope, setEditingScope] = useState(false);
  const draft = useDeviceScopeDraft({
    savedScope: token.deviceScope,
    savedRevision: token.scopeRevision,
    devices,
  });

  const readCachedGrantId = useCallback(() => queryClient.getQueryData<TokensPayload>(queryKeys.tokens)
    ?.tokens.find(item => item.id === token.id)?.grantId, [queryClient, token.id]);

  const rotated = !draft.hasChanges && draft.conflictError === null && token.grantId !== reviewedGrantId;
  useEffect(() => {
    if (!rotated) return;
    // An explicit reload can clear the draft before the parent renders the refreshed grant.
    if (token.grantId !== readCachedGrantId()) return;
    notify({ tone: 'warning', text: t('tokens.rotatedScopeNotice') });
    onClose();
  }, [notify, onClose, readCachedGrantId, rotated, t, token.grantId]);

  const { mutate: saveScope, isPending: saving } = useMutation({
    mutationFn: ({ nextScope, expectedRevision }: { nextScope: DeviceScope; expectedRevision: string }) =>
      apiPut<ScopeMutationResult>(`/api/tokens/${encodeURIComponent(token.id)}/device-scope`, {
        deviceScope: nextScope,
        expectedScopeRevision: expectedRevision,
      }),
    onSuccess: (result, { nextScope, expectedRevision }) => {
      queryClient.setQueryData<TokensPayload>(queryKeys.tokens, current => current && {
        ...current,
        tokens: current.tokens.map(item => item.id === token.id && item.scopeRevision === expectedRevision
          ? { ...item, deviceScope: nextScope, scopeRevision: result.scopeRevision }
          : item),
      });
      notify({ tone: 'success', text: translateNotice(result.noticeCode) ?? t('notice.access_token_scope_updated') });
      if (result.warnings?.includes(WARNING_CODES.JOB_INVALIDATION_DEFERRED)) {
        notify({ tone: 'warning', text: t('warning.job_invalidation_deferred') });
      }
      void queryClient.invalidateQueries({ queryKey: queryKeys.tokens });
      draft.resetDraft();
      setEditingScope(false);
    },
    onError: err => {
      if (isReauthCancelled(err)) return;
      if (err instanceof ApiProblemError && err.status === 404) {
        notify({ tone: 'error', text: translateError(err, 'error.not_found') });
        void queryClient.invalidateQueries({ queryKey: queryKeys.tokens });
        onClose();
        return;
      }
      draft.recordSaveFailure(err);
    },
  });

  function handleReloadScope() {
    void draft.reloadBaseline(async () => {
      await queryClient.refetchQueries({ queryKey: queryKeys.tokens, exact: true }, { throwOnError: true });
      const grantId = readCachedGrantId();
      if (grantId !== undefined) setReviewedGrantId(grantId);
    });
  }

  if (rotated) return null;
  const title = createdHint ? `${token.name} · ${createdHint}` : token.name;

  return (
    <SideDrawer
      title={editingScope ? t('tokens.editScopeTitle', { name: title }) : title}
      busy={saving || draft.reloading || disabled}
      dirty={editingScope && draft.hasChanges}
      confirmDiscard
      heading={<CredentialHeading drawer kind="token" name={token.name} timestamp={token.createdAt} hint={createdHint} />}
      onClose={onClose}
    >
      {close => editingScope && !token.expired ? (
        <DeviceScopeForm
          kind="tokens"
          draft={draft}
          disabled={disabled}
          saving={saving}
          onReload={handleReloadScope}
          onCancel={() => { draft.resetDraft(); setEditingScope(false); }}
          onSave={() => saveScope({ nextScope: draft.normalizedDraft, expectedRevision: draft.expectedScopeRevision })}
        />
      ) : <>
        <section className="grant-detail-section">
          {token.expired && <Notice warning>{t('tokens.expiredScopeNotice')}</Notice>}
          <dl className="facts grant-detail-facts">
            <dt>{t('tokens.table.status')}</dt><dd>{t(token.expired ? 'tokens.statusExpired' : 'tokens.statusActive')}</dd>
            <dt>{t('tokens.lastUsed')}</dt><dd>{timestamp(token.lastUsedAt, t('tokens.neverUsed'), false)}</dd>
            <dt>{t('tokens.expiresAt')}</dt><dd>{timestamp(token.expiresAt, t('tokens.expiryNever'), false)}</dd>
            <dt>{t('tokens.table.tools')}</dt><dd><TokenTools tools={token.allowedTools} /></dd>
          </dl>
          <p className="hint">{t('tokens.toolsScopeHint')}</p>
        </section>
        <section className="grant-detail-section" aria-label={t('grants.deviceAccess')}>
          <div className="grant-detail-section-header">
            <h3>{t('grants.deviceAccess')}</h3>
            {!token.expired && (
              <Button variant="ghost" disabled={disabled || issuing} onClick={() => setEditingScope(true)}>
                <Pencil className="icon" aria-hidden="true" />{t('tokens.editScopeAction')}
              </Button>
            )}
          </div>
          <DeviceScopeReadonlyDetail scope={token.deviceScope} devices={devices} />
        </section>
        <div className="grant-detail-actions">
          {!token.expired && (
            <Button disabled={disabled || issuing} onClick={() => fromDevice ? onRotate(token) : close(() => onRotate(token))}>
              {t('tokens.rotateAction')}
            </Button>
          )}
          <Button className="danger" disabled={disabled} onClick={() => fromDevice ? onRevoke(token) : close(() => onRevoke(token))}>
            {t('tokens.revokeAction')}
          </Button>
        </div>
      </>}
    </SideDrawer>
  );
}

export function TokensPage() {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const { query, pending, removed, onSettled } = useResourceList('tokens', apiGet<TokensPayload>);
  const { begin, end } = pending;
  const denied = isAccessDenied(query.error);
  const payload = denied ? undefined : query.data;
  const { id: paramTokenId, tokenGrantId, openDetail, closeDetail: closeRoutedDetail, fromDevice, verifying, list } =
    useCredentialDetail('token', Boolean(payload));
  const { viewMode, changeViewMode, searchQuery, setSearchQuery, statusFilter, setStatusFilter } = list;
  const ready = query.isSuccess && !verifying;
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);
  const issuance = useSecretIssuance('tokens');
  const { pending: issuing, begin: beginIssuance, end: endIssuance, reveal } = issuance;

  const tokens = payload?.tokens;
  const createdHints = useMemo(() => tokens && credentialHints(tokens), [tokens]);
  // Opening another token for inspection must not navigate during a one-time secret issuance.
  const [localId, inspectDuringIssuance] = useState<string | null>(null);
  const selectedId = paramTokenId ?? localId;
  const detailToken = tokens?.find(item => item.id === selectedId || item.grantId === selectedId);
  const closeDetail = useCallback(() => {
    if (paramTokenId) closeRoutedDetail();
    else inspectDuringIssuance(null);
  }, [closeRoutedDetail, paramTokenId]);

  useEffect(() => {
    if (denied || selectedId) setConfirmation(null);
  }, [denied, selectedId]);

  useEffect(() => {
    if (!verifying && selectedId && (denied || tokens && !detailToken)) closeDetail();
  }, [closeDetail, denied, detailToken, selectedId, tokens, verifying]);

  const { mutate: changeToken } = useMutation({
    mutationFn: async ({ id, action }: { id: string; action: 'rotate' | 'revoke' }) => {
      const path = `/api/tokens/${encodeURIComponent(id)}`;
      return action === 'rotate'
        ? { action, result: await apiPost<IssuedSecret>(`${path}/rotate`, {}, { userConfirmed: true }) }
        : { action, result: await apiDelete(path, { userConfirmed: true }) };
    },
    gcTime: 0,
    onSuccess: async ({ action, result }, { id }) => {
      if (action === 'rotate') {
        reveal(result);
      } else {
        await removed(id, result.noticeCode, 'notice.access_token_revoked');
      }
      if (result.warnings?.includes(WARNING_CODES.JOB_INVALIDATION_DEFERRED)) {
        notify({ tone: 'warning', text: t('warning.job_invalidation_deferred') });
      }
    },
    onError: (error, { action }) => {
      if (action === 'rotate') endIssuance();
      if (isReauthCancelled(error)) return;
      notify({
        tone: 'error', text: translateError(error, action === 'rotate' ? 'tokens.rotateFailed' : 'tokens.revokeFailed'),
      });
    },
    onSettled,
  });

  function requestChange(token: AccessToken, action: 'rotate' | 'revoke') {
    const rotate = action === 'rotate';
    setConfirmation({
      title: t(rotate ? 'tokens.confirmRotateTitle' : 'tokens.confirmRevokeTitle'),
      body: t(rotate ? 'tokens.confirmRotateBody' : 'tokens.confirmRevokeBody', {
        name: token.name, created: createdHints?.get(token.id) ?? formatTime(token.createdAt),
      }),
      action: t(rotate ? 'tokens.confirmRotateAction' : 'tokens.confirmRevokeAction'),
      onAccept: () => {
        // A token keeps its ID across rotations, but a different grant has not been reviewed.
        const state = queryClient.getQueryState<TokensPayload>(queryKeys.tokens);
        const current = state?.data?.tokens.find(item => item.id === token.id);
        if (!current || isAccessDenied(state?.error) || current.grantId !== token.grantId || (rotate && current.expired)) {
          notify({ tone: 'warning', text: t('tokens.reviewChanged') });
          return;
        }
        if (!begin(token.id)) return;
        if (!rotate || beginIssuance()) changeToken({ id: token.id, action });
        else end(token.id);
      },
    });
  }

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const { counts, matchingTokens } = useMemo(() => {
    const tally = { all: 0, active: 0, expired: 0 };
    const filtered: AccessToken[] = [];
    if (!tokens) return { counts: tally, matchingTokens: filtered };
    for (const token of tokens) {
      tally.all++;
      if (token.expired) tally.expired++;
      else tally.active++;
      const statusOk = statusFilter === 'all' || (statusFilter === 'expired' ? token.expired : !token.expired);
      if (statusOk && matchesToken(token, normalizedQuery)) {
        filtered.push(token);
      }
    }
    return { counts: tally, matchingTokens: filtered };
  }, [normalizedQuery, statusFilter, tokens]);

  const items = matchingTokens.map(token => (
    <TokenItem
      key={token.id}
      compact={viewMode === 'compact'}
      token={token}
      createdHint={createdHints?.get(token.id)}
      devices={payload!.devices}
      onOpenDetail={issuing ? inspectDuringIssuance : openDetail}
    />
  ));

  const statusLabel = (key: typeof tokenStatuses[number]) =>
    t(key === 'all' ? 'common.all' : key === 'active' ? 'tokens.statusActive' : 'tokens.statusExpired');
  const toolbarRef = useRef<HTMLDivElement>(null);
  function showAllStatuses() {
    const controls = toolbarRef.current!;
    const select = controls.querySelector('select')!;
    const all = controls.querySelector<HTMLButtonElement>('.filter-chip')!;
    (select.offsetHeight ? select : all).focus();
    setStatusFilter('all');
  }
  const toolbar = tokens && tokens.length > 0 ? (
    <div ref={toolbarRef} className="page-toolbar token-toolbar">
      <SearchInput
        value={searchQuery}
        onChange={setSearchQuery}
        label={t('tokens.searchLabel')}
        placeholder={t('tokens.searchPlaceholder')}
        clearLabel={t('devices.clearSearch')}
      />
      <div className="filter-group" role="group" aria-label={t('tokens.filterAria')}>
        {tokenStatuses.map(key => (
          <FilterOption key={key} selected={statusFilter === key} onSelect={() => setStatusFilter(key)}>
            <span>{statusLabel(key)}</span>{' '}
            <span className="filter-chip-count">{counts[key]}</span>
          </FilterOption>
        ))}
      </div>
      <select
        aria-label={t('tokens.filterAria')}
        value={statusFilter}
        onChange={event => setStatusFilter(tokenStatuses[event.currentTarget.selectedIndex])}
      >
        {tokenStatuses.map(key => <option key={key} value={key}>{statusLabel(key)} ({counts[key]})</option>)}
      </select>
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
            title={t('nav.tokens')}
            help={t('tokens.help')}
            actions={
              <div className="actions">
                <RefreshButton loading={query.isFetching} disabled={pending.any} label={t('common.refresh')} onClick={() => void query.refetch()} />
                {payload && !verifying && <CreateTokenModal payload={payload} issuance={issuance} />}
              </div>
            }
          />
        )}
        filters={toolbar}
      >
        {query.error && (
          <LoadError compact disabled={query.isFetching || pending.any} onRetry={() => void query.refetch()}>
            {translateError(query.error, 'tokens.loadFailed')}
            {!!tokens?.length && <LastRead at={query.dataUpdatedAt} />}
          </LoadError>
        )}
        {query.isPending && <LoadingState label={t('tokens.loading')} />}
        {verifying && payload && <span className="sr-only" role="status">{t('tokens.loading')}</span>}
        {ready && tokens?.length === 0 && <EmptyState kind="tokens" title={t('tokens.emptyTitle')} />}
        {!!tokens?.length && (
          matchingTokens.length === 0 ? (
            ready && (counts[statusFilter] === 0 ? (
              <EmptyState kind="search" title={t(statusFilter === 'expired' ? 'tokens.noExpired' : 'tokens.noActive')} compact>
                <Button onClick={showAllStatuses}>{t('tokens.showAll')}</Button>
              </EmptyState>
            ) : <EmptyState kind="search" title={t('tokens.noMatches')} compact />)
          ) : viewMode === 'compact' ? (
            <div className="table-surface" inert={verifying}>
              <table className="data-table access-table token-table" role="table" aria-label={t('nav.tokens')}>
                <thead role="rowgroup">
                  <tr role="row">
                    <th scope="col">{t('tokens.table.name')}</th>
                    <th scope="col">{t('tokens.table.status')}</th>
                    <th scope="col">{t('tokens.table.scope')}</th>
                    <th scope="col" className="access-secondary">{t('tokens.table.tools')}</th>
                    <th scope="col" className="access-secondary">{t('tokens.table.lastUsed')}</th>
                    <th scope="col">{t('tokens.table.expires')}</th>
                    <th scope="col" className="actions-heading">{t('common.actions')}</th>
                  </tr>
                </thead>
                <tbody role="rowgroup">{items}</tbody>
              </table>
            </div>
          ) : (
            <div className="card-list access-cards" inert={verifying}>{items}</div>
          )
        )}
      </PageFrame>
      {!verifying && detailToken && (
        <TokenDetailDrawer
          key={detailToken.id}
          token={detailToken}
          openedGrantId={tokenGrantId ?? detailToken.grantId}
          createdHint={createdHints?.get(detailToken.id)}
          devices={payload!.devices}
          disabled={pending.has(detailToken.id)}
          issuing={issuing}
          fromDevice={fromDevice}
          onClose={closeDetail}
          onRotate={token => requestChange(token, 'rotate')}
          onRevoke={token => requestChange(token, 'revoke')}
        />
      )}
      <ConfirmDialog confirmation={denied || (selectedId && !fromDevice) ? null : confirmation} onCancel={() => setConfirmation(null)} />
    </>
  );
}
