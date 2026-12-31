import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useContext } from 'react';

import { useToast } from '@/components/overlays/toast';
import { LastRead, LoadingState, RefreshError } from '@/components/page/state';
import { OutputRedactionCard, type OutputRedaction } from '@/components/settings/output-redaction';
import { SettingForm, useFormAction } from '@/components/settings/setting-form';
import { Notice } from '@/components/ui/notice';
import { Switch } from '@/components/ui/switch';
import { useMountedRef } from '@/hooks/use-mounted';
import { apiGet, apiPatch, ApiProblemError, isAccessDenied, isReauthCancelled, ReauthCancelledError } from '@/lib/api';
import type { ApprovalDefaults } from '@/lib/approval';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { SessionContext, type Session } from '@/lib/session-account';
import { LimitSetting, type ExecutionRetention } from './approval-settings';

type Settings = {
  approvalDefaults: ApprovalDefaults;
  approvalDefaultsRevision: string;
  executionRetention: ExecutionRetention;
  executionRetentionRevision: string;
  allowSelfRegistration: boolean;
  agentReleaseUrl: string;
  agentReleaseConfigured: boolean;
  selfRegistrationAvailable: boolean;
  outputRedaction: OutputRedaction;
  outputRedactionRevision: string;
};
type SettingUpdate =
  | { approvalDefaults: ApprovalDefaults; expectedRevision: string }
  | { executionRetention: ExecutionRetention; expectedRevision: string }
  | { allowSelfRegistration: boolean }
  | { agentReleaseUrl: string }
  | { outputRedaction: OutputRedaction; expectedRevision: string };
const settingsPath = '/api/admin/settings';

export function AdminSettingsPage() {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const session = useContext(SessionContext)!;
  const mounted = useMountedRef();
  const queryClient = useQueryClient();
  const settingsQuery = useQuery({
    queryKey: queryKeys.adminSettings,
    queryFn: ({ signal }) => apiGet<Settings>(settingsPath, signal),
  });
  const settings = isAccessDenied(settingsQuery.error) ? undefined : settingsQuery.data;
  const update = useMutation({
    mutationKey: queryKeys.adminSettings,
    networkMode: 'always',
    retry: false,
    gcTime: 0,
    mutationFn: async ({ body, reviewed }: { body: SettingUpdate; reviewed: boolean }) => {
      function current() {
        const actor = queryClient.getQueryState<Session>(queryKeys.session);
        const state = queryClient.getQueryState<Settings>(queryKeys.adminSettings);
        if (!mounted.current || actor?.status !== 'success' || actor.data!.role !== 'admin' ||
          actor.data!.userId !== session.userId || actor.data!.authScope !== session.authScope ||
          state?.status !== 'success') return false;
        const actual = state.data!;
        if ('approvalDefaults' in body) return actual.approvalDefaultsRevision === body.expectedRevision;
        if ('executionRetention' in body) return actual.executionRetentionRevision === body.expectedRevision;
        if ('outputRedaction' in body) return actual.outputRedactionRevision === body.expectedRevision;
        if ('agentReleaseUrl' in body) return actual.agentReleaseConfigured && actual.agentReleaseUrl === settings!.agentReleaseUrl;
        return actual.selfRegistrationAvailable && actual.allowSelfRegistration === settings!.allowSelfRegistration;
      }
      function check() {
        if (current()) return true;
        if (mounted.current) notify({ tone: 'warning', text: t('adminSettings.reviewExpired') });
        return false;
      }
      if (!check()) throw new ReauthCancelledError();
      return apiPatch<Settings>(settingsPath, body, { userConfirmed: reviewed, beforeRetry: async () => {
        await Promise.all([queryKeys.session, queryKeys.adminSettings].map(queryKey =>
          queryClient.refetchQueries({ queryKey, exact: true, type: 'active' }, { cancelRefetch: false })));
        return check();
      } });
    },
    onError: async error => {
      if (isReauthCancelled(error) || error instanceof ApiProblemError && error.status >= 400 && error.status < 500 && error.status !== 408) return;
      notify({ tone: 'warning', text: t('adminSettings.saveUnknown') });
      await settingsQuery.refetch();
    },
    onSuccess: async (saved, { body }) => {
      await queryClient.cancelQueries({ queryKey: queryKeys.adminSettings });
      queryClient.setQueryData<Settings>(queryKeys.adminSettings, current => {
        if (!current) return;
        if ('approvalDefaults' in body) {
          return { ...current, approvalDefaults: saved.approvalDefaults, approvalDefaultsRevision: saved.approvalDefaultsRevision };
        }
        if ('executionRetention' in body) {
          return { ...current, executionRetention: saved.executionRetention, executionRetentionRevision: saved.executionRetentionRevision };
        }
        if ('outputRedaction' in body) {
          return {
            ...current,
            outputRedaction: saved.outputRedaction,
            outputRedactionRevision: saved.outputRedactionRevision,
          };
        }
        return 'allowSelfRegistration' in body
          ? { ...current, allowSelfRegistration: saved.allowSelfRegistration }
          : { ...current, agentReleaseUrl: saved.agentReleaseUrl };
      });
      void queryClient.invalidateQueries({ queryKey: queryKeys.adminSettings });
      if ('outputRedaction' in body) {
        void queryClient.invalidateQueries({ queryKey: ['device-redaction'] });
      }
      if ('approvalDefaults' in body) {
        void queryClient.invalidateQueries({ queryKey: ['policies'] });
        notify({ tone: 'success', text: t('adminSettings.saved') });
      }
      if ('executionRetention' in body) {
        void queryClient.invalidateQueries({ queryKey: ['jobs'] });
        void queryClient.invalidateQueries({ queryKey: ['approvals'] });
        void queryClient.invalidateQueries({ queryKey: queryKeys.adminAudit('jobs') });
        notify({ tone: 'success', text: t('adminSettings.retentionSaved') });
      }
      if ('agentReleaseUrl' in body) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.devices });
      }
    },
  });

  const registration = useFormAction();
  const source = useFormAction();

  async function reloadSettings() {
    return (await settingsQuery.refetch()).isSuccess;
  }

  async function save(body: { allowSelfRegistration: boolean } | { agentReleaseUrl: string }) {
    await update.mutateAsync({ body, reviewed: false });
    notify({ tone: 'success', text: t('adminSettings.saved') });
    return true;
  }

  return (
    <>
      {settingsQuery.error && <RefreshError loading={settingsQuery.isFetching} disabled={update.isPending} onRetry={reloadSettings}>
        {translateError(settingsQuery.error, 'error.request_failed')}{settings && <LastRead at={settingsQuery.dataUpdatedAt} />}
      </RefreshError>}
      {settingsQuery.isPending && <LoadingState variant="settings" />}
      {settings && (
        <div className="admin-settings">
          <section className="settings-row" aria-labelledby="registration-title">
            <div className="settings-summary">
              <h2 id="registration-title">{t('adminSettings.registration')}</h2>
              <div className="settings-value">
                {t(settings.selfRegistrationAvailable ? 'adminSettings.registrationHint' : 'adminSettings.registrationUnavailable')}
              </div>
              {settings.selfRegistrationAvailable && <Switch checked={settings.allowSelfRegistration} disabled={registration.busy}
                label={t('adminSettings.allowRegistration')}
                onCheckedChange={allowSelfRegistration => { void registration.attempt(() => save({ allowSelfRegistration })); }} />}
            </div>
            {registration.error != null && <Notice error onDismiss={registration.clearError}>
              {translateError(registration.error, 'error.request_failed')}
            </Notice>}
          </section>
          {settings.agentReleaseConfigured ? (
            <SettingForm
              name="agentReleaseUrl"
              type="url"
              label={t('adminSettings.releaseUrl')}
              placeholder={t('adminSettings.defaultSource')}
              initial={settings.agentReleaseUrl}
              disabled={source.busy}
              clearError={source.clearError}
              helpTip={t('adminSettings.releaseHint')}
              onSave={agentReleaseUrl => source.attempt(() => save({ agentReleaseUrl }))}
              row={{
                id: 'release-source-title', title: t('adminSettings.releaseSource'), scope: t('adminSettings.releaseScope'),
                summary: settings.agentReleaseUrl ? <code>{settings.agentReleaseUrl}</code> : t('adminSettings.defaultSource'),
                error: source.error != null && <Notice error onDismiss={source.clearError}>
                  {translateError(source.error, 'error.request_failed')}
                </Notice>,
              }}
            />
          ) : (
            <section className="settings-row" aria-labelledby="release-source-title">
              <div className="settings-summary">
                <h2 id="release-source-title">{t('adminSettings.releaseSource')}</h2>
                <div className="settings-value"><span className="state-dot">{t('adminSettings.releasesUnavailable')}</span></div>
              </div>
            </section>
          )}
          <LimitSetting kind="approval" initial={settings.approvalDefaults} revision={settings.approvalDefaultsRevision}
            onReload={reloadSettings}
            onSave={(approvalDefaults, expectedRevision, reviewed) =>
              update.mutateAsync({ body: { approvalDefaults, expectedRevision }, reviewed })} />
          <LimitSetting kind="retention" initial={settings.executionRetention} revision={settings.executionRetentionRevision}
            onReload={reloadSettings}
            onSave={(executionRetention, expectedRevision, reviewed) =>
              update.mutateAsync({ body: { executionRetention, expectedRevision }, reviewed })} />
          <OutputRedactionCard
            initial={settings.outputRedaction}
            revision={settings.outputRedactionRevision}
            previewPath={`${settingsPath}/preview-redaction`}
            disabled={false}
            onSave={(outputRedaction, expectedRevision) =>
              update.mutateAsync({ body: { outputRedaction, expectedRevision }, reviewed: false })}
            onReload={async () => {
              const result = await settingsQuery.refetch();
              return result.isSuccess
                ? { outputRedaction: result.data.outputRedaction, revision: result.data.outputRedactionRevision }
                : undefined;
            }}
          />
        </div>
      )}
    </>
  );
}
