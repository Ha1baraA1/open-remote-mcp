import { AlertTriangle } from 'lucide-react';
import { useCallback, useId, useMemo, useRef, useState } from 'react';

import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { SearchInput } from '@/components/ui/search-input';
import { ApiProblemError, type MutationResult } from '@/lib/api';
import {
  countVisibilityOverrides,
  defaultNewDeviceScope,
  deviceScopeEquals,
  effectiveDeviceVisibility,
  normalizeDeviceScope,
  pruneDeviceScope,
  scopeAllowsDevice,
  summarizeDeviceScope,
  type DeviceScope,
  type DeviceScopeMode,
  type DeviceScopeRule,
  type DeviceScopeSummary,
  type DeviceVisibilityMode,
  type ScopeDeviceSummary,
} from '@/lib/device-scope';
import { useI18n, type MessageKey } from '@/lib/i18n';

const SEARCHABLE_DEVICE_THRESHOLD = 8;

function matchesScopeDevice(device: ScopeDeviceSummary, normalizedQuery: string): boolean {
  if (!normalizedQuery) return true;
  return device.id.toLowerCase().includes(normalizedQuery)
    || device.description.toLowerCase().includes(normalizedQuery);
}

function ScopeSummaryBar({
  scope,
  summary,
  devices,
}: {
  scope: DeviceScope;
  summary: DeviceScopeSummary;
  devices: readonly ScopeDeviceSummary[];
}) {
  const { t } = useI18n();
  const hiddenCount = summary.authorizedCount - summary.visibleCount;
  const overrideCount = countVisibilityOverrides(scope, devices);
  const showHiddenHint = hiddenCount > 0 || devices.some(device => !device.mcpVisible);

  return (
    <div className="device-scope-summary-bar" role="status">
      <div className="device-scope-stats">
        <strong>{t('deviceScope.statAuthorized', { count: summary.authorizedCount })}</strong>
        <span aria-hidden="true">·</span>
        <span>{t('deviceScope.statVisible', { count: summary.visibleCount })}</span>
        <span aria-hidden="true">·</span>
        <span>{t('deviceScope.statHidden', { count: hiddenCount })}</span>
        {summary.disabledAuthorizedCount > 0 && (
          <>
            <span aria-hidden="true">·</span>
            <span className="device-scope-stat-warn">
              {t('deviceScope.statDisabled', { count: summary.disabledAuthorizedCount })}
            </span>
          </>
        )}
        {overrideCount > 0 && (
          <>
            <span aria-hidden="true">·</span>
            <span className="muted-inline">{t('deviceScope.overrideCount', { count: overrideCount })}</span>
          </>
        )}
      </div>
      {showHiddenHint && <p className="hint device-scope-note">{t('deviceScope.hiddenCallHint')}</p>}
    </div>
  );
}

function ScopeRiskNotices({
  scope,
  summary,
  showAllWarning = false,
}: {
  scope: DeviceScope;
  summary: DeviceScopeSummary;
  showAllWarning?: boolean;
}) {
  const { t } = useI18n();
  let message: string | null = null;
  if (scope.mode === 'all') {
    if (showAllWarning) message = t('deviceScope.riskAll');
  } else if (Object.keys(scope.devices).length === 0) {
    message = t('deviceScope.riskNoneSelected');
  } else if (summary.authorizedCount === 0 && summary.disabledAuthorizedCount > 0) {
    message = t('deviceScope.riskAllDisabled');
  }
  if (!message) return null;
  return (
    <p className="device-scope-risk" role="status">
      <AlertTriangle className="icon" aria-hidden="true" />
      <span>{message}</span>
    </p>
  );
}

type DeviceScopeEditorProps = {
  devices: readonly ScopeDeviceSummary[];
  value: DeviceScope;
  onChange: (next: DeviceScope) => void;
  disabled?: boolean;
};

export function DeviceScopeEditor({
  devices,
  value,
  onChange,
  disabled = false,
}: DeviceScopeEditorProps) {
  const { t } = useI18n();
  const radioName = useId();
  const [query, setQuery] = useState('');
  const lastSelectedDevices = useRef<Record<string, DeviceScopeRule> | null>(
    value.mode === 'selected' ? { ...value.devices } : null,
  );

  const summary = useMemo(() => summarizeDeviceScope(value, devices), [devices, value]);
  const isAllMode = value.mode === 'all';
  const showScaleTools = devices.length >= SEARCHABLE_DEVICE_THRESHOLD || query !== '';
  const normalizedQuery = query.trim().toLowerCase();

  const filteredDevices = useMemo(
    () => (normalizedQuery ? devices.filter(row => matchesScopeDevice(row, normalizedQuery)) : devices),
    [devices, normalizedQuery],
  );

  const outsideFilterSelectedCount = useMemo(() => {
    if (isAllMode || !normalizedQuery) return 0;
    let count = 0;
    for (const row of devices) {
      if (!matchesScopeDevice(row, normalizedQuery) && scopeAllowsDevice(value, row.id)) count++;
    }
    return count;
  }, [devices, isAllMode, normalizedQuery, value]);

  const hasEnabledTarget = useMemo(
    () => filteredDevices.some(row => row.enabled && !scopeAllowsDevice(value, row.id)),
    [filteredDevices, value],
  );
  const hasAnySelected = Object.keys(value.devices).length > 0;

  function handleModeChange(nextMode: DeviceScopeMode) {
    if (nextMode === value.mode) return;
    if (nextMode === 'all') {
      lastSelectedDevices.current = { ...value.devices };
      onChange(normalizeDeviceScope({ mode: 'all', devices: value.devices }));
      return;
    }
    if (lastSelectedDevices.current !== null) {
      onChange({ mode: 'selected', devices: { ...lastSelectedDevices.current } });
      return;
    }
    const base = defaultNewDeviceScope(devices);
    const merged: Record<string, DeviceScopeRule> = {};
    for (const [id, rule] of Object.entries(base.devices)) {
      merged[id] = { visibility: Object.hasOwn(value.devices, id) ? value.devices[id].visibility : rule.visibility };
    }
    onChange({ mode: 'selected', devices: merged });
  }

  function handleToggleDevice(deviceId: string, checked: boolean) {
    const nextDevices: Record<string, DeviceScopeRule> = { ...value.devices };
    if (checked) {
      nextDevices[deviceId] = { visibility: 'inherit' };
    } else {
      delete nextDevices[deviceId];
    }
    lastSelectedDevices.current = nextDevices;
    onChange({ mode: 'selected', devices: nextDevices });
  }

  function handleSelectAllEnabled() {
    const nextDevices: Record<string, DeviceScopeRule> = { ...value.devices };
    for (const row of filteredDevices) {
      if (!row.enabled) continue;
      if (!Object.hasOwn(nextDevices, row.id)) {
        nextDevices[row.id] = { visibility: 'inherit' };
      }
    }
    lastSelectedDevices.current = nextDevices;
    onChange({ mode: 'selected', devices: nextDevices });
  }

  function handleClearSelection() {
    const nextDevices: Record<string, DeviceScopeRule> = {};
    lastSelectedDevices.current = nextDevices;
    onChange({ mode: 'selected', devices: nextDevices });
  }

  function handleVisibilityChange(deviceId: string, visibility: DeviceVisibilityMode) {
    const nextDevices: Record<string, DeviceScopeRule> = { ...value.devices };
    if (isAllMode && visibility === 'inherit') {
      delete nextDevices[deviceId];
    } else {
      nextDevices[deviceId] = { visibility };
    }
    if (!isAllMode) {
      lastSelectedDevices.current = nextDevices;
    }
    onChange({ mode: value.mode, devices: nextDevices });
  }

  return (
    <div className="device-scope-editor">
      <div className="device-scope-modes" role="radiogroup" aria-label={t('deviceScope.modeLegend')}>
        <label className="device-scope-mode-option">
          <input
            type="radio"
            name={radioName}
            value="selected"
            checked={!isAllMode}
            disabled={disabled}
            onChange={() => handleModeChange('selected')}
          />
          <span>{t('deviceScope.modeSelected')}</span>
        </label>
        <label className="device-scope-mode-option">
          <input
            type="radio"
            name={radioName}
            value="all"
            checked={isAllMode}
            disabled={disabled}
            onChange={() => handleModeChange('all')}
          />
          <span>{t('deviceScope.modeAll')}</span>
        </label>
      </div>

      {showScaleTools && (
        <div className="device-scope-toolbar">
          <SearchInput
            value={query}
            onChange={setQuery}
            label={t('deviceScope.searchLabel')}
            placeholder={t('deviceScope.searchPlaceholder')}
            clearLabel={t('common.clearFilters')}
          />
          {!isAllMode && (
            <div className="device-scope-batch-actions">
              <Button
                variant="ghost"
                disabled={disabled || !hasEnabledTarget}
                onClick={handleSelectAllEnabled}
              >
                {t('deviceScope.selectAllEnabled')}
              </Button>
              <Button
                variant="ghost"
                disabled={disabled || !hasAnySelected}
                onClick={handleClearSelection}
              >
                {t('deviceScope.clearSelection')}
              </Button>
            </div>
          )}
        </div>
      )}

      {normalizedQuery !== '' && devices.length > 0 && (
        <div className="device-scope-filter-meta">
          <span>{t('deviceScope.filterStatus', { matched: filteredDevices.length, total: devices.length })}</span>
          {!isAllMode && outsideFilterSelectedCount > 0 && (
            <>
              <span aria-hidden="true"> · </span>
              <span>{t('deviceScope.filterOutsideSelected', { count: outsideFilterSelectedCount })}</span>
            </>
          )}
        </div>
      )}

      {devices.length === 0 ? (
        <p className="device-scope-empty">{t('deviceScope.emptyDevices')}</p>
      ) : filteredDevices.length === 0 ? (
        <p className="device-scope-empty">{t('deviceScope.noMatchingDevices')}</p>
      ) : (
        <div className="device-scope-list">
          {filteredDevices.map(row => {
            const allowed = scopeAllowsDevice(value, row.id);
            const currentVisibility = Object.hasOwn(value.devices, row.id)
              ? value.devices[row.id].visibility
              : 'inherit';
            const rowClasses = [
              'device-scope-row',
              !allowed && 'is-disallowed',
              !row.enabled && 'is-disabled',
            ].filter(Boolean).join(' ');

            return (
              <div key={row.id} className={rowClasses} data-scope-device={row.id}>
                <div className="device-scope-device">
                  <label className="device-scope-check">
                    <input
                      type="checkbox"
                      checked={allowed}
                      disabled={disabled || isAllMode}
                      onChange={event => handleToggleDevice(row.id, event.currentTarget.checked)}
                    />
                    <code>{row.id}</code>
                    {!row.mcpVisible && <span className="badge">{t('deviceScope.defaultHiddenBadge')}</span>}
                    {!row.enabled && <span className="badge warning">{t('devices.status.disabled')}</span>}
                  </label>
                  {(row.description || !row.enabled) && (
                    <div className="device-scope-meta" title={row.description || undefined}>
                      {row.description && <span className="device-scope-description">{row.description}</span>}
                      {row.description && !row.enabled && <span aria-hidden="true"> · </span>}
                      {!row.enabled && (
                        <span className="device-scope-disabled-note">{t('deviceScope.disabledNote')}</span>
                      )}
                    </div>
                  )}
                </div>

                {allowed && (
                  <div className="device-scope-control">
                    <select
                      className="device-scope-select"
                      aria-label={t('deviceScope.visibilityAria', { id: row.id })}
                      value={currentVisibility}
                      disabled={disabled}
                      onChange={event => handleVisibilityChange(row.id, event.currentTarget.value as DeviceVisibilityMode)}
                    >
                      <option value="inherit">
                        {row.mcpVisible ? t('deviceScope.inheritVisible') : t('deviceScope.inheritHidden')}
                      </option>
                      <option value="visible">{t('deviceScope.forceVisible')}</option>
                      <option value="hidden">{t('deviceScope.forceHidden')}</option>
                    </select>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      <ScopeSummaryBar scope={value} summary={summary} devices={devices} />
      <ScopeRiskNotices scope={value} summary={summary} showAllWarning />
    </div>
  );
}

export function DeviceScopeInlineSummary({
  scope,
  devices,
  compact = false,
}: {
  scope: DeviceScope;
  devices: readonly ScopeDeviceSummary[];
  compact?: boolean;
}) {
  const { t } = useI18n();
  if (scope.mode === 'all') {
    const overrides = countVisibilityOverrides(scope, devices);
    return (
      <span className="device-scope-inline">
        <span>{t('deviceScope.modeAllShort')}</span>
        {overrides > 0 && (
          <span className="badge">{t('deviceScope.overrideCount', { count: overrides })}</span>
        )}
      </span>
    );
  }

  const ids = Object.keys(scope.devices);
  if (ids.length === 0) {
    return <span className="badge warning">{t('deviceScope.noneAuthorized')}</span>;
  }

  const limit = compact ? 2 : 5;
  const shown = ids.slice(0, limit);
  const remaining = ids.length - shown.length;
  return (
    <span className="device-scope-inline" title={ids.join(', ')}>
      {shown.map(id => <code key={id}>{id}</code>)}
      {remaining > 0 && (
        <span className="badge">{t('deviceScope.moreDevices', { count: remaining })}</span>
      )}
    </span>
  );
}

export function DeviceScopeReadonlyDetail({
  scope,
  devices,
}: {
  scope: DeviceScope;
  devices: readonly ScopeDeviceSummary[];
}) {
  const { t } = useI18n();
  const [showUnauthorized, setShowUnauthorized] = useState(false);
  const summary = useMemo(() => summarizeDeviceScope(scope, devices), [devices, scope]);

  const { authorizedRows, unauthorizedRows } = useMemo(() => {
    if (scope.mode === 'all') {
      return { authorizedRows: devices, unauthorizedRows: [] as ScopeDeviceSummary[] };
    }
    const authorized: ScopeDeviceSummary[] = [];
    const unauthorized: ScopeDeviceSummary[] = [];
    for (const row of devices) {
      if (scopeAllowsDevice(scope, row.id)) authorized.push(row);
      else unauthorized.push(row);
    }
    return { authorizedRows: authorized, unauthorizedRows: unauthorized };
  }, [devices, scope]);

  const displayedRows = scope.mode === 'all' || showUnauthorized
    ? [...authorizedRows, ...unauthorizedRows]
    : authorizedRows;

  return (
    <div className="device-scope-detail">
      <div className="device-scope-detail-mode">
        <span className="badge info">
          {scope.mode === 'all' ? t('deviceScope.modeAll') : t('deviceScope.modeSelected')}
        </span>
      </div>

      {devices.length > 0 && <ScopeSummaryBar scope={scope} summary={summary} devices={devices} />}
      <ScopeRiskNotices scope={scope} summary={summary} />

      {devices.length === 0 ? (
        <p className="hint">{t('deviceScope.emptyDevices')}</p>
      ) : (
        <>
          {displayedRows.length > 0 && (
            <div className="device-scope-list">
              {displayedRows.map(row => {
                const effective = effectiveDeviceVisibility(scope, row);
                const badgeTone = !effective.allowed ? '' : effective.visible ? ' success' : ' warning';
                return (
                  <div
                    key={row.id}
                    className={['device-scope-row', !effective.allowed && 'is-disallowed', !row.enabled && 'is-disabled'].filter(Boolean).join(' ')}
                    data-scope-device={row.id}
                  >
                    <div className="device-scope-device">
                      <div className="device-scope-check">
                        <code>{row.id}</code>
                        {!row.enabled && <span className="badge warning">{t('devices.status.disabled')}</span>}
                      </div>
                      {row.description && (
                        <div className="device-scope-meta" title={row.description}>
                          <span className="device-scope-description">{row.description}</span>
                        </div>
                      )}
                    </div>
                    <div className="device-scope-control">
                      {!row.enabled && effective.allowed && <span className="device-scope-disabled-note">{t('deviceScope.disabledNote')}</span>}
                      <span className={`badge${row.enabled ? badgeTone : ''}`}>
                        {t(`deviceScope.effective.${effective.mode}`)}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
          {scope.mode === 'selected' && unauthorizedRows.length > 0 && (
            <Button
              variant="ghost"
              className="device-scope-collapse-toggle"
              aria-expanded={showUnauthorized}
              onClick={() => setShowUnauthorized(current => !current)}
            >
              {showUnauthorized
                ? t('deviceScope.collapseUnauthorized')
                : t('deviceScope.expandUnauthorized', { count: unauthorizedRows.length })}
            </Button>
          )}
        </>
      )}
    </div>
  );
}

export type ScopeMutationResult = MutationResult & {
  scopeRevision: string;
};

type ScopeDraftState = {
  baselineScope: DeviceScope;
  baselineRevision: string;
  draft: DeviceScope;
};

export function useDeviceScopeDraft({
  savedScope,
  savedRevision,
  devices,
}: {
  savedScope: DeviceScope;
  savedRevision: string;
  devices: readonly ScopeDeviceSummary[];
}) {
  const [editState, setEditState] = useState<ScopeDraftState | null>(null);
  const [conflictError, setConflictError] = useState<ApiProblemError | null>(null);
  const [saveError, setSaveError] = useState<unknown>(null);
  const [reloading, setReloading] = useState(false);

  const activeDraft = editState ? editState.draft : savedScope;
  const normalizedDraft = useMemo(
    () => pruneDeviceScope(activeDraft, devices),
    [activeDraft, devices],
  );
  const expectedScopeRevision = editState ? editState.baselineRevision : savedRevision;
  const baselineDrifted = editState !== null && (
    editState.baselineRevision !== savedRevision
    || !deviceScopeEquals(editState.baselineScope, savedScope)
  );
  const hasConflict = conflictError !== null;
  const hasChanges = editState !== null && (
    !deviceScopeEquals(normalizedDraft, editState.baselineScope)
    || hasConflict
    || baselineDrifted
  );
  const canSave = hasChanges && !baselineDrifted && !hasConflict && !reloading;

  const updateDraft = useCallback((next: DeviceScope) => {
    setEditState(current => {
      const baselineScope = current ? current.baselineScope : savedScope;
      const baselineRevision = current ? current.baselineRevision : savedRevision;
      if (
        conflictError === null
        && baselineRevision === savedRevision
        && deviceScopeEquals(pruneDeviceScope(next, devices), baselineScope)
      ) {
        return null;
      }
      return { baselineScope, baselineRevision, draft: next };
    });
    setSaveError(null);
  }, [conflictError, devices, savedRevision, savedScope]);

  const recordSaveFailure = useCallback((err: unknown) => {
    if (err instanceof ApiProblemError && err.status === 409) {
      setConflictError(err);
      setSaveError(null);
      return;
    }
    setSaveError(err);
  }, []);

  const resetDraft = useCallback(() => {
    setEditState(null);
    setConflictError(null);
    setSaveError(null);
  }, []);

  const reloadBaseline = useCallback(async (fetchLatest: () => Promise<unknown>) => {
    setReloading(true);
    try {
      await fetchLatest();
      setEditState(null);
      setConflictError(null);
      setSaveError(null);
    } catch (error) {
      setSaveError(error);
    } finally {
      setReloading(false);
    }
  }, []);

  return {
    savedScope,
    devices,
    activeDraft,
    normalizedDraft,
    expectedScopeRevision,
    baselineDrifted,
    conflictError,
    saveError,
    reloading,
    hasChanges,
    canSave,
    updateDraft,
    recordSaveFailure,
    clearSaveError: () => setSaveError(null),
    resetDraft,
    reloadBaseline,
  };
}

export function DeviceScopeForm({
  kind, draft, disabled, saving, onReload, onCancel, onSave,
}: {
  kind: 'grants' | 'tokens';
  draft: ReturnType<typeof useDeviceScopeDraft>;
  disabled: boolean;
  saving: boolean;
  onReload: () => void;
  onCancel: () => void;
  onSave: () => void;
}) {
  const { t } = useI18n();
  const { devices, savedScope, normalizedDraft, reloading } = draft;
  let added = 0;
  let removed = 0;
  let changed = 0;
  for (const device of devices) {
    const before = effectiveDeviceVisibility(savedScope, device);
    const after = effectiveDeviceVisibility(normalizedDraft, device);
    if (!before.allowed && after.allowed) added++;
    if (before.allowed && !after.allowed) removed++;
    if (before.allowed && after.allowed && before.mode !== after.mode) changed++;
  }
  return (
    <section className="access-scope-form" aria-label={t('grants.deviceAccess')}>
      <DeviceScopeConflictNotice
        conflictError={draft.conflictError}
        baselineDrifted={draft.baselineDrifted}
        saveError={draft.saveError}
        reloading={reloading}
        saving={saving}
        driftMessageKey={`${kind}.baselineDrifted`}
        fallbackErrorKey={`${kind}.saveScopeFailed`}
        onReload={onReload}
        onDismissError={draft.clearSaveError}
      />
      <div className="access-scope-body">
        <DeviceScopeEditor
          devices={devices}
          value={draft.activeDraft}
          onChange={draft.updateDraft}
          disabled={disabled || saving || reloading}
        />
      </div>
      <footer className="access-scope-footer">
        <strong role="status">
          {t(normalizedDraft.mode === 'all' ? 'deviceScope.modeAll' : 'deviceScope.modeSelected')}
          {' · '}{t('deviceScope.changes', { added, removed, changed })}
        </strong>
        <p className="hint">{t('deviceScope.saveImpact')}</p>
        <div className="actions actions-end">
          <Button variant="ghost" disabled={saving || reloading} onClick={onCancel}>{t('common.cancel')}</Button>
          <Button variant="primary" disabled={disabled || saving || !draft.canSave} onClick={onSave}>
            {saving ? t('common.saving') : t('common.save')}
          </Button>
        </div>
      </footer>
    </section>
  );
}

export function DeviceScopeConflictNotice({
  conflictError,
  baselineDrifted,
  saveError,
  reloading,
  saving,
  driftMessageKey,
  fallbackErrorKey,
  onReload,
  onDismissError,
}: {
  conflictError: ApiProblemError | null;
  baselineDrifted: boolean;
  saveError: unknown;
  reloading: boolean;
  saving: boolean;
  driftMessageKey: MessageKey;
  fallbackErrorKey: MessageKey;
  onReload: () => void;
  onDismissError: () => void;
}) {
  const { t, translateError } = useI18n();
  return (
    <>
      {conflictError !== null ? (
        <Notice error>
          <div className="realtime-notice" data-scope-conflict="">
            <span>{translateError(conflictError, 'error.device_scope_conflict')}</span>
            <Button variant="ghost" disabled={reloading || saving} onClick={onReload}>
              {t('deviceScope.reloadAndReview')}
            </Button>
          </div>
        </Notice>
      ) : baselineDrifted ? (
        <Notice warning>
          <div className="realtime-notice" data-scope-drift="">
            <span>{t(driftMessageKey)}</span>
            <Button variant="ghost" disabled={reloading || saving} onClick={onReload}>
              {t('deviceScope.reloadAndReview')}
            </Button>
          </div>
        </Notice>
      ) : null}
      {saveError != null && (
        <Notice error onDismiss={onDismissError}>
          {translateError(saveError, fallbackErrorKey)}
        </Notice>
      )}
    </>
  );
}
