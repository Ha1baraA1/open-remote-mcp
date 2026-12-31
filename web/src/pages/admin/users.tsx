import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus } from 'lucide-react';
import { useContext, useEffect, useId, useMemo, useState } from 'react';
import type { FormEvent } from 'react';

import { Timestamp } from '@/components/indicators/timestamp';
import { ConfirmDialog, type Confirmation } from '@/components/overlays/confirm-dialog';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { useToast } from '@/components/overlays/toast';
import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { CountPlaceholder, EmptyState, LastRead, LoadingState, RefreshError, ToolbarPlaceholder } from '@/components/page/state';
import { useViewMode, ViewToggle } from '@/components/page/view-toggle';
import { SettingForm, useFormAction } from '@/components/settings/setting-form';
import { Button } from '@/components/ui/button';
import { CopyButton } from '@/components/ui/copy-button';
import { Notice } from '@/components/ui/notice';
import { OptionalMark } from '@/components/ui/optional-mark';
import { RefreshButton } from '@/components/ui/refresh-button';
import { SearchInput } from '@/components/ui/search-input';
import { usePendingAction } from '@/hooks/use-pending-action';
import { apiPost, apiPut, ApiProblemError, isAccessDenied, isReauthCancelled, PROBLEM_CODES, WARNING_CODES } from '@/lib/api';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { accountLogin, distinguishAccounts, SessionContext, usernamePattern, type ConsoleAuthMode } from '@/lib/session-account';
import { adminUsersQuery, usersPath, type User, type Users } from './user-directory';

type ResetLink = { resetLink: string; expiresAt: string };
type IssuedLink = ResetLink & { account: string; purpose: 'activation' | 'reset' };
type UserChange = { id: string } & (
  | { path: 'role'; body: { role: User['role'] } }
  | { path: 'status'; body: { status: User['status'] } }
  | { path: 'proxy-username'; body: { proxyUsername: string } }
);

const emptyUser = { username: '', displayName: '', proxyUsername: '' };
const jobWarnings = ['job_execution_unknown', 'job_cancel_sent_unconfirmed', WARNING_CODES.JOB_INVALIDATION_DEFERRED] as const;

function accountLabel(user: User, authMode: ConsoleAuthMode) {
  const login = accountLogin(user, authMode);
  const name = user.displayName === user.userId ? '' : user.displayName;
  return login && name && login !== name ? `${name} (${login})` : name || login;
}

export function AdminUsersPage() {
  const { t, translateError, translateNotice } = useI18n();
  const { notify } = useToast();
  const { userId, authMode } = useContext(SessionContext)!;
  const builtin = authMode === 'builtin';
  const proxy = authMode === 'proxy_header';
  const queryClient = useQueryClient();
  const [viewMode, changeViewMode] = useViewMode('remote-mcp.admin-users.view', 'compact');
  const [searchQuery, setSearchQuery] = useState('');
  const createTitleId = useId();
  const linkTitleId = useId();
  const createFormId = useId();
  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState(emptyUser);
  const [createError, setCreateError] = useState<unknown>(null);
  const { pending: creating, run: runCreate } = usePendingAction();
  const canCreate = !creating && (builtin ? draft.username : draft.proxyUsername).trim() !== '';

  const usersQuery = useQuery(adminUsersQuery);
  const updateUser = useMutation({
    mutationFn: ({ id, path, body }: UserChange) => apiPut(
      `${usersPath}/${encodeURIComponent(id)}/${path}`,
      body,
      { userConfirmed: true },
    ),
  });
  const [link, setLink] = useState<IssuedLink | null>(null);
  const [editingId, setEditingId] = useState<string>();
  const [warnings, setWarnings] = useState<string[]>([]);
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);

  const { busy, error, clearError, attempt } = useFormAction(() => setWarnings([]));

  function openCreateModal() {
    setCreateError(null);
    setDraft(emptyUser);
    setCreateOpen(true);
  }

  function closeCreateModal() {
    if (creating) return;
    setCreateOpen(false);
  }

  function update(change: UserChange) {
    return attempt(async () => {
      const result = await updateUser.mutateAsync(change);
      await queryClient.cancelQueries({ queryKey: queryKeys.adminUsers });
      queryClient.setQueryData<Users>(queryKeys.adminUsers, current => current && {
        users: current.users.map(user => user.userId === change.id ? { ...user, ...change.body } : user),
      });
      void queryClient.invalidateQueries({ queryKey: queryKeys.adminUsers });
      if (change.id === userId) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.session });
      }
      setWarnings(result.warnings ?? []);
      notify({
        tone: 'success',
        text: translateNotice(result.noticeCode, t('notice.user_updated')) ?? t('notice.user_updated'),
      });
      return true;
    });
  }

  function resetLink(id: string, account: string) {
    return attempt(async () => {
      const result = await apiPost<ResetLink & { userId: string }>(`${usersPath}/${encodeURIComponent(id)}/reset-link`, {}, { userConfirmed: true });
      if (result.userId !== id) throw new ApiProblemError(200, { code: PROBLEM_CODES.INVALID_RESPONSE });
      // Access to the directory may have been revoked while the one-time link was in flight.
      if (!queryClient.getQueryData<Users>(queryKeys.adminUsers)?.users.some(user => user.userId === id)) return;
      setLink({ ...result, account, purpose: 'reset' });
    });
  }

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canCreate) return;
    await runCreate(async () => {
      setCreateError(null);
      try {
        const { username, displayName } = draft;
        if (builtin) {
          const { user, resetLink, expiresAt } = await apiPost<ResetLink & { user: User }>(usersPath, { username, displayName });
          if (queryClient.getQueryData(queryKeys.adminUsers)) {
            setLink({ resetLink, expiresAt, account: accountLabel(user, authMode), purpose: 'activation' });
          }
        } else {
          await apiPost(usersPath, draft);
        }
        void queryClient.invalidateQueries({ queryKey: queryKeys.adminUsers });
        setCreateOpen(false);
        notify({ tone: 'success', text: t('adminUsers.createdToast') });
      } catch (err) {
        if (!isReauthCancelled(err)) setCreateError(err);
      }
    });
  }

  const denied = isAccessDenied(usersQuery.error);
  const users = denied ? undefined : usersQuery.data?.users;
  useEffect(() => {
    if (!denied) return;
    setEditingId(undefined);
    setLink(null);
    setConfirmation(null);
    setCreateOpen(false);
  }, [denied]);
  const accounts = useMemo(() => {
    if (!users) return [];
    const labels = distinguishAccounts(new Map(users.map(user => [user.userId, accountLabel(user, authMode)])),
      t('adminAudit.ownerUnavailable'), new Map());
    return users.map(user => ({ user, account: labels.get(user.userId)! }));
  }, [authMode, t, users]);
  const editing = accounts.find(({ user }) => user.userId === editingId);
  const normalizedQuery = searchQuery.trim().toLowerCase();
  const matchingUsers = accounts.filter(({ user }) => !normalizedQuery || [user.displayName, user.username, user.userId]
    .some(value => value.toLowerCase().includes(normalizedQuery))
    || (proxy && user.proxyUsername.toLowerCase().includes(normalizedQuery)));

  const compact = viewMode === 'compact';
  const userItems = matchingUsers.map(({ user, account }) => {
    const active = user.status === 'active';
    const isSelf = user.userId === userId;
    const selfDemoteBlocked = isSelf && user.role === 'admin';
    const selfDisableBlocked = isSelf && active;
    const selfLockId = selfDemoteBlocked || selfDisableBlocked
      ? `self-lock-${compact ? 'row' : 'card'}-${user.userId}`
      : undefined;
    const role = t(user.role === 'admin' ? 'adminUsers.adminRole' : 'adminUsers.userRole');
    const status = t(active ? 'adminUsers.active' : 'adminUsers.disabled');
    const roleAction = t(user.role === 'admin' ? 'adminUsers.makeUser' : 'adminUsers.makeAdmin');
    const identity = (
      <>
        <div className="admin-user-primary">
          {compact ? <strong>{account}</strong> : <h2>{account}</h2>}
          {!compact && <span className="muted-inline">{role}</span>}
          {proxy && !user.proxyUsername && <span className="badge warning">{t('adminUsers.unbound')}</span>}
          {isSelf && <span className="badge">{t('adminUsers.currentSessionBadge')}</span>}
        </div>
        {selfLockId && (
          <span id={selfLockId} className="hint admin-self-lock-note">
            {t(selfDemoteBlocked && selfDisableBlocked ? 'adminUsers.selfLockoutHint'
              : selfDemoteBlocked ? 'adminUsers.selfDemoteDisabledHint' : 'adminUsers.selfDisableDisabledHint')}
          </span>
        )}
      </>
    );
    const size = compact ? 'compact' : undefined;
    const buttons = (
      <div className={compact ? 'actions actions-end' : 'actions card-actions'}>
        {proxy && (
          <Button className={size} disabled={busy || Boolean(editing)} onClick={() => setEditingId(user.userId)}>
            {t('adminUsers.editBinding')}
          </Button>
        )}
        <Button
          className={size}
          disabled={busy || selfDemoteBlocked}
          aria-describedby={selfDemoteBlocked ? selfLockId : undefined}
          onClick={() => setConfirmation({
            title: t('adminUsers.changeRoleTitle'),
            body: t(user.role === 'admin' ? 'adminUsers.demoteHint' : 'adminUsers.promoteHint', { account }),
            action: roleAction,
            onAccept: () => { void update({ id: user.userId, path: 'role', body: { role: user.role === 'admin' ? 'user' : 'admin' } }); },
          })}
        >
          {roleAction}
        </Button>
        <Button
          className={active && !selfDisableBlocked ? (compact ? 'danger compact' : 'danger') : size}
          disabled={busy || selfDisableBlocked}
          aria-describedby={selfDisableBlocked ? selfLockId : undefined}
          onClick={() => setConfirmation({
            title: t(active ? 'adminUsers.disableTitle' : 'adminUsers.enableTitle'),
            body: t(active ? 'adminUsers.disableHint' : 'adminUsers.enableHint', { account }),
            action: t(active ? 'common.disable' : 'common.enable'),
            onAccept: () => { void update({ id: user.userId, path: 'status', body: { status: active ? 'disabled' : 'active' } }); },
          })}
        >
          {t(active ? 'common.disable' : 'common.enable')}
        </Button>
        {builtin && user.username !== '' && active && (
          <Button
            className={size}
            disabled={busy}
            onClick={() => setConfirmation({
              title: t('adminUsers.resetTitle'),
              body: t('adminUsers.resetHint', { account }),
              action: t('adminUsers.resetPassword'),
              onAccept: () => { void resetLink(user.userId, account); },
            })}
          >
            {t('adminUsers.resetPassword')}
          </Button>
        )}
      </div>
    );

    return compact ? (
      <tr key={user.userId}>
        <td data-label={t('common.user')}>{identity}</td>
        <td className="admin-user-role" data-label={t('accountSettings.role')}>{role}</td>
        <td data-label={t('adminAudit.status')}>
          <span className={active ? 'badge success' : 'badge'}>{status}</span>
        </td>
        <td data-label={t('common.actions')}>{buttons}</td>
      </tr>
    ) : (
      <section className="card" key={user.userId}>
        <header className="admin-card-heading">
          <div>{identity}</div>
          <span className={active ? 'state-dot success' : 'state-dot'}>{status}</span>
        </header>
        {buttons}
      </section>
    );
  });

  const toolbar = users && (users.length > 0 || searchQuery) ? (
    <div className="page-toolbar">
      <SearchInput
        value={searchQuery}
        onChange={setSearchQuery}
        label={t('adminUsers.searchLabel')}
        placeholder={t(proxy ? 'adminUsers.searchProxyPlaceholder' : 'adminUsers.searchPlaceholder')}
        clearLabel={t('devices.clearSearch')}
      />
      <ViewToggle value={viewMode} onChange={changeViewMode} />
    </div>
  ) : undefined;

  return (
    <>
      <PageFrame
        layout="list"
        busy={usersQuery.isFetching}
        heading={(
          <PageHeader
            title={t('nav.users')}
            meta={usersQuery.isPending ? <CountPlaceholder /> : users && users.length > 0 && t('adminUsers.count', { count: users.length })}
            actions={
              <div className="actions">
                <RefreshButton
                  loading={usersQuery.isFetching}
                  disabled={busy}
                  label={t('common.refresh')}
                  onClick={() => { void usersQuery.refetch(); }}
                />
                <Button variant="primary" disabled={busy || !users} aria-label={t('adminUsers.create')} onClick={openCreateModal}>
                  <Plus className="icon" aria-hidden="true" /><span className="create-label">{t('adminUsers.create')}</span>
                </Button>
              </div>
            }
          />
        )}
        filters={usersQuery.isPending ? <ToolbarPlaceholder /> : toolbar}
      >
        {usersQuery.error && <RefreshError loading={usersQuery.isFetching} disabled={busy} onRetry={() => void usersQuery.refetch()}>
          {translateError(usersQuery.error, 'error.request_failed')}{!!users?.length && <LastRead at={usersQuery.dataUpdatedAt} />}
        </RefreshError>}
        {error != null && <Notice error onDismiss={clearError}>{translateError(error, 'error.request_failed')}</Notice>}
        {jobWarnings.map(code => warnings.includes(code) && (
          <Notice key={code} warning onDismiss={() => setWarnings(current => current.filter(value => value !== code))}>
            {t(`warning.${code}`)}
          </Notice>
        ))}
        {editing && (
          <section className="card admin-settings-section" aria-labelledby="binding-heading">
            <h2 id="binding-heading">{t('adminUsers.bindingFor', { account: editing.account })}</h2>
            <SettingForm
              name="proxyUsername"
              type="text"
              label={t('adminUsers.proxyUsername')}
              placeholder={t('adminUsers.proxyUsernamePlaceholder')}
              helpTip={t('adminUsers.proxyUsernameHint')}
              maxLength={128}
              initial={editing.user.proxyUsername}
              disabled={busy}
              onCancel={() => setEditingId(undefined)}
              confirmChange={next => ({
                title: t(next ? 'adminUsers.changeProxyTitle' : 'adminUsers.clearProxyTitle'),
                body: next
                  ? t('adminUsers.changeProxyHint', { account: editing.account, previous: editing.user.proxyUsername || t('adminUsers.unbound'), next })
                  : t('adminUsers.clearProxyHint', { account: editing.account, previous: editing.user.proxyUsername }),
                action: t(next ? 'adminUsers.confirmProxyChange' : 'adminUsers.clearProxy'),
              })}
              onSave={async proxyUsername => {
                const saved = await update({ id: editing.user.userId, path: 'proxy-username', body: { proxyUsername } });
                if (saved) setEditingId(undefined);
                return saved;
              }}
            />
          </section>
        )}

        {usersQuery.isPending && <LoadingState />}
        {usersQuery.isSuccess && matchingUsers.length === 0 && (normalizedQuery
          ? <EmptyState kind="search" compact title={t('adminUsers.noMatches')} />
          : <EmptyState kind="users" title={t('adminUsers.empty')} />)}
        {matchingUsers.length > 0 && (
          compact ? (
            <div className="table-surface">
              <table className="data-table admin-users-table" aria-label={t('nav.users')}>
                <thead>
                  <tr>
                    <th scope="col">{t('common.user')}</th>
                    <th scope="col">{t('accountSettings.role')}</th>
                    <th scope="col">{t('adminAudit.status')}</th>
                    <th scope="col" className="actions-heading">{t('common.actions')}</th>
                  </tr>
                </thead>
                <tbody>{userItems}</tbody>
              </table>
            </div>
          ) : (
            <div className="card-list admin-user-cards">{userItems}</div>
          )
        )}
      </PageFrame>

      <ModalDialog
        open={createOpen}
        busy={creating}
        dirty={Object.values(draft).some(Boolean)}
        protectDraft
        ariaLabelledBy={createTitleId}
        onClose={closeCreateModal}
        header={<h2 id={createTitleId}>{t('adminUsers.create')}</h2>}
        footer={
          <>
            <Button disabled={creating} onClick={closeCreateModal}>{t('common.cancel')}</Button>
            <Button type="submit" form={createFormId} variant="primary" disabled={!canCreate}>
              {creating ? t('adminUsers.creating') : t('adminUsers.create')}
            </Button>
          </>
        }
      >
        {createError != null && <Notice error>{translateError(createError, 'error.request_failed')}</Notice>}
        <p className="hint">{t(builtin ? 'adminUsers.createBuiltinHint' : 'adminUsers.createProxyHint')}</p>
        <form
          id={createFormId}
          className="stack"
          onSubmit={create}
          aria-busy={creating}
        >
          {proxy && (
            <label className="field">{t('adminUsers.proxyUsername')}
              <input data-autofocus="true" name="proxyUsername" required maxLength={128} readOnly={creating}
                value={draft.proxyUsername} onChange={event => setDraft({ ...draft, proxyUsername: event.currentTarget.value })} />
            </label>
          )}
          <label className="field">
            <span>{t('accountSettings.username')}{proxy && <OptionalMark />}</span>
            <input data-autofocus={builtin} name="username" required={builtin} maxLength={64} pattern={usernamePattern} readOnly={creating}
              value={draft.username} onChange={event => setDraft({ ...draft, username: event.currentTarget.value })} />
          </label>
          <label className="field">
            <span>{t('accountSettings.displayName')}<OptionalMark /></span>
            <input name="displayName" maxLength={128} readOnly={creating}
              value={draft.displayName} onChange={event => setDraft({ ...draft, displayName: event.currentTarget.value })} />
          </label>
        </form>
      </ModalDialog>

      {link && users && (
        <ModalDialog
          open
          ariaLabelledBy={linkTitleId}
          onClose={() => setLink(null)}
          header={<h2 id={linkTitleId}>{t(link.purpose === 'activation' ? 'adminUsers.activationLink' : 'adminUsers.passwordLink')}</h2>}
        >
          <p><strong>{t('adminUsers.linkFor', { account: link.account })}</strong></p>
          <p className="hint">{t('adminUsers.resetLinkNotice')} <Timestamp value={link.expiresAt} relative={false} /></p>
          <div className="inline-copy-row">
            <code>{link.resetLink}</code>
            <CopyButton text={link.resetLink} label={t('common.copy')} copiedLabel={t('common.copied')} />
          </div>
        </ModalDialog>
      )}
      <ConfirmDialog confirmation={confirmation} onCancel={() => setConfirmation(null)} />
    </>
  );
}
