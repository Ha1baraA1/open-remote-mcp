import { Timestamp } from '@/components/indicators/timestamp';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { configStatusIsError, formatConfigStatus } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import type { MessageKey } from '@/lib/i18n';
import type { Change, FieldError, Overview, Tab } from './types';

const fieldKeys: Record<string, MessageKey> = {
  workspace: 'deviceConfig.field.workspace', 'files.allowed_roots': 'deviceConfig.field.allowedRoots', 'files.deny_names': 'deviceConfig.field.denyNames',
  'files.deny_paths': 'deviceConfig.field.denyPaths', 'files.readonly_paths': 'deviceConfig.field.readonlyPaths', search: 'deviceConfig.field.search',
  'terminal.shell': 'deviceConfig.field.shell', 'terminal.login_env': 'deviceConfig.field.loginEnv', 'terminal.env': 'deviceConfig.field.env',
};
const codeKeys: Record<string, MessageKey> = {
  required: 'deviceConfig.code.required', invalid: 'deviceConfig.code.invalid', duplicate: 'deviceConfig.code.duplicate', too_many: 'deviceConfig.code.tooMany',
  too_large: 'deviceConfig.code.tooLarge', platform_mismatch: 'deviceConfig.code.platform', not_directory: 'deviceConfig.code.notDirectory',
  outside_boundary: 'deviceConfig.code.outsideBoundary', shell_not_allowed: 'deviceConfig.code.shellNotAllowed', shell_unavailable: 'deviceConfig.code.shellUnavailable',
  isolated_path: 'deviceConfig.code.isolatedPath', reserved_env: 'deviceConfig.code.reservedEnv', unsupported_field: 'deviceConfig.code.unsupported',
};
const managedKeys: Record<string, MessageKey> = {
  ok: 'deviceConfig.managed.ok', absent: 'deviceConfig.managed.absent', reset: 'deviceConfig.managed.reset',
  ignored: 'deviceConfig.managed.ignored', incompatible: 'deviceConfig.managed.incompatible',
};
const sourceKeys: Record<string, MessageKey> = {
  published: 'deviceConfig.source.published', rollback: 'deviceConfig.source.rollback', adopted: 'deviceConfig.source.adopted',
};
const resultKeys: Record<string, MessageKey> = {
  rejected: 'deviceConfig.result.rejected', busy: 'deviceConfig.result.busy', unavailable: 'deviceConfig.result.unavailable', ignored: 'deviceConfig.result.ignored',
  unsupported_schema: 'deviceConfig.result.schema', conflict: 'deviceConfig.result.conflict', unconfirmed: 'deviceConfig.result.unconfirmed', unsupported_fields: 'deviceConfig.result.unsupportedFields',
};
const attemptKeys: Record<string, MessageKey> = {
  sent: 'deviceConfig.attempt.sent', rejected: 'deviceConfig.status.rejected', conflict: 'deviceConfig.status.conflict',
};

export function useConfigLabels() {
  const { t } = useI18n();
  const lookup = (keys: Record<string, MessageKey>, key: string, fallback = key) => Object.hasOwn(keys, key) ? t(keys[key]) : fallback;
  return {
    field: (name: string) => name.startsWith('terminal.env.')
      ? `${t('deviceConfig.field.env')} ${name.slice('terminal.env.'.length)}`
      : lookup(fieldKeys, name.replace(/\[\d+\]$/, ''), name),
    code: (error: FieldError) => lookup(codeKeys, error.code, error.detail ?? error.message ?? error.code),
    managed: (value: string) => lookup(managedKeys, value),
    source: (value: string) => lookup(sourceKeys, value),
    result: (value: string) => lookup(resultKeys, value),
    attempt: (value: string) => lookup(attemptKeys, value),
  };
}

function show(value: unknown) {
  if (value === undefined || value === null || value === '') return '—';
  return typeof value === 'string' ? value : JSON.stringify(value);
}

export function Changes({ changes }: { changes: Change[] }) {
  const { t } = useI18n();
  const { field } = useConfigLabels();
  if (!changes.length) return <p className="hint">{t('deviceConfig.noChanges')}</p>;
  return (
    <div className="config-change">
      {changes.map((change, index) => (
        <div key={`${change.field}:${change.op}:${index}`} className="config-change-row">
          <span>{field(change.field)}</span>
          <span className="badge">{t(`deviceConfig.op.${change.op}`)}</span>
          <span>
            {change.op !== 'add' && <code>{show(change.before)}</code>}
            {change.op === 'change' && ' → '}
            {change.op !== 'remove' && <code>{show(change.after)}</code>}
          </span>
        </div>
      ))}
    </div>
  );
}

function FieldErrorList({ errors, diagnostic = false }: { errors?: FieldError[]; diagnostic?: boolean }) {
  const labels = useConfigLabels();
  if (!errors?.length) return null;
  return (
    <ul className="config-list">
      {errors.map((error, index) => {
        const detail = diagnostic
          ? <><code>{error.code}</code>{(error.detail || error.message) && ` · ${error.detail ?? error.message}`}</>
          : labels.code(error);
        return (
          <li key={`${error.field}:${error.code}:${index}`}>
            {error.field ? <>{labels.field(error.field)}: {detail}</> : detail}
          </li>
        );
      })}
    </ul>
  );
}

export function FieldErrors({ errors }: { errors: FieldError[] }) {
  return errors.length ? <Notice error><FieldErrorList errors={errors} /></Notice> : null;
}

type StatusProps = {
  overview: Overview; audit: boolean; blocked: boolean; tab: Tab; baseVersion: number | undefined;
  onRepublish: () => void; onAdopt: () => void;
};

export function ConfigStatusBanners({ overview, audit, blocked, tab, baseVersion, onRepublish, onAdopt }: StatusProps) {
  const { t, tRich } = useI18n();
  const labels = useConfigLabels();
  const { attempt, degraded, fallbacks, startupDiff, desiredVersion, appliedVersion, reportedVersion, managedState, status } = overview;
  const effective = tab === 'effective';
  const aligned = status === 'applied' && desiredVersion === appliedVersion && appliedVersion === reportedVersion;
  const compare = !aligned && (desiredVersion > 0 || appliedVersion > 0 || reportedVersion > 0);
  const editSource = tab === 'edit' && baseVersion !== undefined && (
    <span className="hint config-edit-source">
      {baseVersion ? t('deviceConfig.editVersion', { version: baseVersion }) : t('deviceConfig.editLocal')}
    </span>
  );
  const source = managedState === 'ok' && reportedVersion > 0 ? t('deviceConfig.managedVersion', { version: reportedVersion })
    : managedState === 'absent' ? t('deviceConfig.localSource') : labels.managed(managedState);
  const diverged = overview.status === 'diverged';
  const unmanagedAdoptable = effective && !audit && status === 'unmanaged' && overview.reported !== null && overview.canEdit;
  const unsupported = overview.desired?.unsupportedFields ?? [];
  const tone = status === 'applied' ? 'success' : configStatusIsError(status) ? 'danger' : status === 'unmanaged' ? '' : 'warning';
  const auditOwner = audit && overview.ownerUserId ? (
    <strong>{overview.ownerDisplayName && overview.ownerDisplayName !== overview.ownerUserId
      ? overview.ownerDisplayName : t('adminAudit.ownerUnavailable')}</strong>
  ) : null;
  return (
    <>
      {auditOwner && <Notice warning>{tRich('deviceConfig.auditOwnerNotice', { owner: auditOwner })}</Notice>}
      {(effective || compare || status !== 'unmanaged' && !aligned) ? (
        <div className="config-summary">
          {effective && source && (overview.reported || overview.reportedAt) && <h2>{source}</h2>}
          <span className={`badge ${tone}`}>{formatConfigStatus(t, status)}</span>
          {editSource}
          {compare && tab !== 'edit' && <span className="hint">{t('deviceConfig.versionLine', {
            desired: desiredVersion ? `v${desiredVersion}` : '—',
            applied: appliedVersion ? `v${appliedVersion}` : '—',
            reported: reportedVersion ? `v${reportedVersion}` : managedState === 'absent' ? t('deviceConfig.localSource') : '—',
          })}</span>}
          {effective && <>
            <span className={`state-dot ${overview.online ? 'success' : 'warning'}`}>{t(overview.online ? 'deviceConfig.online' : 'deviceConfig.offlineShort')}</span>
            {overview.reportedAt && <span className="hint">{t('deviceConfig.reportedAt')} <Timestamp value={overview.reportedAt} relative /></span>}
            {!audit && !overview.localRestrictionsSet && overview.canRead && <span className="hint">{t('deviceConfig.noRestrictions')}</span>}
          </>}
        </div>
      ) : editSource}
      {!audit && !overview.canRead && <Notice warning>{t('deviceConfig.noReport')}</Notice>}
      {!audit && overview.canRead && !overview.canEdit && <Notice warning>
        {t(overview.requiresOnline ? 'deviceConfig.requiresOnline' : 'deviceConfig.readOnly')}
      </Notice>}
      {tab !== 'history' && !overview.online && overview.canQueue && <Notice warning>
        {t(overview.status === 'queued' ? 'deviceConfig.queuedOffline' : 'deviceConfig.offline')}
      </Notice>}
      {unmanagedAdoptable && (
        <Notice info>
          <div className="config-banner-inline">
            <span>{t('deviceConfig.unmanagedBanner')}</span>
            <Button variant={overview.online ? 'primary' : 'outline'} disabled={blocked} onClick={onAdopt}>
              {t(overview.online ? 'deviceConfig.adoptNow' : 'deviceConfig.queueAdopt')}
            </Button>
          </div>
        </Notice>
      )}
      {degraded && (
        <Notice error>
          <strong>{t('deviceConfig.degraded')}</strong> · <code>{degraded.code}</code>
          {degraded.message && <p>{degraded.message}</p>}
          <FieldErrorList errors={degraded.errors} diagnostic />
        </Notice>
      )}
      {startupDiff.length > 0 && (
        <Notice warning>
          <details>
            <summary>{t('deviceConfig.drift')}</summary>
            <Changes changes={startupDiff} />
          </details>
        </Notice>
      )}
      {fallbacks.length > 0 && (
        <Notice warning>
          <strong>{t('deviceConfig.fallback')}</strong>
          <ul className="config-list">
            {fallbacks.map((fallback, index) => <li key={`${fallback.field}:${index}`}>
              {labels.field(fallback.field)} · <code>{fallback.reason}</code>
              {!audit && <div><code>{show(fallback.configured)}</code> → <code>{show(fallback.effective)}</code></div>}
            </li>)}
          </ul>
        </Notice>
      )}
      {unsupported.length > 0 && <Notice error>{t('deviceConfig.unsupportedDesired', { fields: unsupported.join(', ') })}</Notice>}
      {attempt && (
        <Notice error={Boolean(attempt.error)} warning>
          <strong>{t('deviceConfig.attempt', { version: attempt.version, state: labels.attempt(attempt.state) })}</strong>
          {attempt.at && <> · <Timestamp value={attempt.at} relative /></>}
          {attempt.error && <>
            <p>{labels.result(attempt.error.result)} · <code>{attempt.error.result}</code>{attempt.error.message && ` · ${attempt.error.message}`}</p>
            <FieldErrorList errors={attempt.error.errors} diagnostic />
          </>}
        </Notice>
      )}
      {diverged && (
        <Notice error>
          <p>{t('deviceConfig.diverged', { reason: labels.managed(overview.managedState) })}</p>
          {!audit && <Changes changes={overview.pendingChanges} />}
          {!audit && effective && <div className="actions">
            <Button disabled={blocked || !overview.canEdit || !overview.desired} onClick={onRepublish}>{t('deviceConfig.republish')}</Button>
            <Button disabled={blocked || !overview.canEdit} onClick={onAdopt}>{t('deviceConfig.adopt')}</Button>
          </div>}
        </Notice>
      )}
      {!diverged && overview.pendingChanges.length > 0 && status !== 'applied' && (effective
        ? <section className="card"><h2>{t('deviceConfig.pendingChanges')}</h2><Changes changes={overview.pendingChanges} /></section>
        : <details className="disclosure">
            <summary>{t('deviceConfig.pendingChanges')} · {overview.pendingChanges.length}</summary>
            <Changes changes={overview.pendingChanges} />
          </details>)}
    </>
  );
}
