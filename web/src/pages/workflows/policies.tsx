import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, ChevronDown, ChevronRight, Columns3, Settings2 } from 'lucide-react';
import { useCallback, useContext, useEffect, useEffectEvent, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Link, useBlocker, useLocation, useNavigate, useSearchParams } from 'react-router';

import { DeviceStatusIndicator } from '@/components/indicators/device-status';
import { PlatformIcon } from '@/components/indicators/platform-icon';
import { ConfirmDialog, type Confirmation } from '@/components/overlays/confirm-dialog';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { useToast } from '@/components/overlays/toast';
import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { EmptyState, LastRead, LoadingState, ToolbarPlaceholder } from '@/components/page/state';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import { SearchInput } from '@/components/ui/search-input';
import { ApiProblemError, apiGet, apiPatch, apiPut, isAccessDenied, isReauthCancelled, PROBLEM_CODES } from '@/lib/api';
import { resolveDevicePlatform, useDeviceInventory, type Device } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { hasListEntry, parseReturnPath, policyDeviceOrigin } from '@/lib/return-navigation';
import { SessionContext } from '@/lib/session-account';
import {
  hasOverride, loosensPolicy, matchesPolicy, modelCoverage, policyChanged, policyPayload, previewRule, sameRule,
  type PolicyCell, type PolicyFilter, type Rule, type ToolEdit,
} from '@/lib/policy-rules';
import { ApprovalSummary, ModelDisclosure, PolicyEditor, type ModelSummary, type SkippedTool } from './policy-editor';

type GlobalScope = { id: '*'; name: string; generation?: never };
type DeviceScope = { id: string; name: string; generation: string };
type PolicyTarget = Pick<DeviceScope, 'id' | 'generation'>;
type Scope = GlobalScope | DeviceScope;
type PolicyTool = { name: string; title?: string; cells: PolicyCell[] };
type PolicyGroup = { id: string; name: string; tools: PolicyTool[] };
type PolicyMatrix = {
  scopes: [GlobalScope, ...DeviceScope[]];
  groups: PolicyGroup[];
};
type PolicyChange = {
  groupId: string;
  scope: Scope;
  group: boolean;
  target: string;
  edits: ToolEdit[];
};

type PolicyDraft = {
  scope: Scope;
  edits: Record<string, ToolEdit>;
  skippedByGroup: Record<string, SkippedTool[]>;
};

type StagedPolicyItem = ToolEdit & { groupLabel: string; loosens: boolean; stale: boolean };

function findToolCell(tool: PolicyTool, scopeId: string): PolicyCell {
  return tool.cells.find(cell => cell.scope === scopeId)!;
}

function DeviceIdentity({ scope, device }: { scope: DeviceScope; device: Device | undefined }) {
  const platform = device && resolveDevicePlatform(device);
  return (
    <span className="policy-device">
      {platform && <PlatformIcon platform={platform} />}
      <code title={scope.name}>{scope.name}</code>
    </span>
  );
}

function EffectiveRule({ tool, cell, upstream, draft }: {
  tool: PolicyTool;
  cell: PolicyCell;
  upstream: ModelSummary | null;
  draft?: ToolEdit;
}) {
  const { t } = useI18n();
  if (cell.unsupported) return <span className="hint">{t('policies.unsupportedCapability')}</span>;
  const { effective } = cell;
  const edit = { cell, tool: tool.name, rule: cell.explicit, global: findToolCell(tool, '*').explicit };
  return (
    <>
      <strong className="policy-effective-value">
        <span className="policy-dot" data-mode={effective.mode} aria-hidden="true" />
        {t(`policies.${effective.mode}`)}
      </strong>
      <ApprovalSummary edit={edit} applied={effective} view="tip" upstream={upstream} />
      {effective.onTimeout === 'allow' && <strong className="policy-expiry-allow">{t('policies.expiresAllow')}</strong>}
      {draft && (
        <span className="policy-preview">{t('policies.planned', { mode: t(`policies.${previewRule(draft.rule, draft.cell).mode}`) })}</span>
      )}
    </>
  );
}

function SettingSource({ cell, global }: { cell: PolicyCell; global: boolean }) {
  const { t } = useI18n();
  if (cell.unsupported) return <>—</>;
  return (
    <>
      {cell.explicit.mode ? t(`policies.${cell.explicit.mode}`) :
        t(global ? 'policies.defaultValue' : 'policies.reviewInheritValue', { mode: t(`policies.${cell.inherited.mode}`) })}
      {!cell.explicit.mode && hasOverride(cell.explicit) && <span className="policy-time-override">{t('policies.timeoutOverride')}</span>}
    </>
  );
}

function Restriction({ cell }: { cell: PolicyCell }) {
  const { t } = useI18n();
  if (cell.unsupported) return <>—</>;
  if (cell.inherited.mode === 'deny') return <>{t('policies.reviewSkippedGlobalDeny')}</>;
  if (cell.agentDisabled) return <span title={t('policies.agentDisabledTooltip')}>{t('policies.agentDisabled')}</span>;
  if (cell.agentAsk) return <span title={t('policies.agentAskTooltip')}>{t('policies.agentAsk')}</span>;
  return <span className="muted-inline">{t(cell.explicit.mode ? 'policies.deviceValue' : 'policies.globalDefault')}</span>;
}

type Filters = { query: string; filter: PolicyFilter };
const noFilters: Filters = { query: '', filter: 'all' };
const splitLayout = typeof window !== 'undefined' ? window.matchMedia('(min-width: 80rem) and (min-height: 37.5rem)') : null;
type PolicyView = {
  source: 'device' | 'providers' | 'global' | 'search' | 'paneSearch' | PolicyTarget;
  lastDevice: PolicyTarget | null;
  devicesFilter: Filters;
  drillDevicesFilter: Filters;
  toolsFilter: Filters;
  comparisonFilter: Filters;
  drillFilter: Filters;
  collapsedGroups: Record<string, boolean>;
  positions: [string, number][];
};

export function PoliciesPage({ admin = false }: { admin?: boolean }) {
  const { t, translateError, translateToolGroup } = useI18n();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const { role } = useContext(SessionContext)!;
  const reviewTitleId = useId();
  const overviewTitleId = useId();
  const [overviewOpen, setOverviewOpen] = useState(false);
  const toolbarRef = useRef<HTMLDivElement>(null);
  const devicePane = useRef<HTMLElement>(null);
  const [split, setSplit] = useState(() => Boolean(splitLayout?.matches));
  useEffect(() => {
    if (!splitLayout) return;
    const resize = () => setSplit(splitLayout.matches);
    splitLayout.addEventListener('change', resize);
    return () => splitLayout.removeEventListener('change', resize);
  }, []);
  const location = useLocation();
  const navigate = useNavigate();
  const returnTo = location.pathname + location.search;
  const referrer = parseReturnPath(location.state?.returnTo);
  const fromUpstreams = referrer?.pathname === '/account' && referrer.searchParams.get('section') === 'approval-upstreams';
  const saved = useMemo(() => queryClient.getQueryData<PolicyView>(['policy-view', location.key]), [location.key, queryClient]);
  const scrollPositions = useRef(new Map(saved?.positions));
  const [searchParams, setSearchParams] = useSearchParams();
  const focusedDevice = !admin ? searchParams.get('device') : null;
  const comparing = !admin && !focusedDevice && searchParams.get('axis') === 'tool';
  const fromTool = focusedDevice && searchParams.get('fromTool');
  const [lastDevice, setLastDevice] = useState<PolicyTarget | null>(saved ? saved.lastDevice : null);
  const initialFilter = !admin && searchParams.get('mode') === 'auto' ? 'auto' : 'all';
  const [devicesFilter, setDevicesFilter] = useState<Filters>(saved ? saved.devicesFilter : { query: '', filter: initialFilter });
  const [toolsFilter, setToolsFilter] = useState<Filters>(saved ? saved.toolsFilter : { query: '', filter: initialFilter });
  const [comparisonFilter, setComparisonFilter] = useState(saved ? saved.comparisonFilter : noFilters);
  const [drillDevicesFilter, setDrillDevicesFilter] = useState(saved ? saved.drillDevicesFilter : noFilters);
  const [drillFilter, setDrillFilter] = useState<Filters>(saved ? saved.drillFilter : { query: fromTool || '', filter: 'all' });
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>(saved ? saved.collapsedGroups : {});

  const [draft, setDraft] = useState<PolicyDraft | null>(null);
  const [editor, setEditor] = useState<PolicyChange | null>(null);
  const [editorDirty, setEditorDirty] = useState(false);
  const [reviewOpen, setReviewOpen] = useState(false);
  const [batchConflict, setBatchConflict] = useState(false);
  const [batchFeedback, setBatchFeedback] = useState<{ error?: boolean; warning?: boolean; text: string } | null>(null);
  const [pendingSwitchAction, setPendingSwitchAction] = useState<{ target: PolicyTarget | null; run: () => void } | null>(null);

  const queryKey = useMemo(() => queryKeys.policies(admin), [admin]);

  // An external visit can reuse a policy matrix cached before the device was registered again.
  const [checkingTarget, setCheckingTarget] = useState(() => typeof window !== 'undefined' && Boolean(focusedDevice));
  const { data: snapshot, dataUpdatedAt, error: loadError, isFetching, isFetchedAfterMount, isSuccess, isPending, refetch } = useQuery({
    queryKey,
    refetchOnMount: focusedDevice ? 'always' : true,
    queryFn: async ({ signal }) => admin
      ? { ...await apiGet<PolicyMatrix>('/api/admin/policies', signal), approvalUpstream: null }
      : apiGet<PolicyMatrix & { approvalUpstream: ModelSummary }>('/api/policies', signal),
  });
  if (checkingTarget && isFetchedAfterMount && isSuccess) setCheckingTarget(false);
  const denied = isAccessDenied(loadError);
  const matrix = denied || checkingTarget ? undefined : snapshot;

  const invalidateLinkedWorkflowQueries = useCallback(async () => {
    const tasks: Promise<unknown>[] = [
      queryClient.invalidateQueries({ queryKey }),
      queryClient.invalidateQueries({ queryKey: queryKeys.session }),
      queryClient.invalidateQueries({ queryKey: queryKeys.devices }),
      queryClient.invalidateQueries({ queryKey: queryKeys.approvals }),
      queryClient.invalidateQueries({ queryKey: ['jobs'] }),
      queryClient.invalidateQueries({ queryKey: ['job-detail'] }),
    ];
    if (admin) {
      tasks.push(queryClient.invalidateQueries({ queryKey: queryKeys.policies(false) }));
    }
    await Promise.all(tasks);
  }, [admin, queryClient, queryKey]);

  const deviceScopes = useMemo(() => {
    if (!matrix) return [];
    const [, ...devices] = matrix.scopes;
    return devices;
  }, [matrix]);
  const expectedGeneration = location.state?.policyDeviceGeneration;
  const focusedScopeEntry = focusedDevice ? deviceScopes.find(scope =>
    scope.id === focusedDevice && (expectedGeneration === undefined || scope.generation === expectedGeneration)) : undefined;
  const origin = policyDeviceOrigin(location.state);
  const atSource = origin && origin.kind !== 'list' &&
    origin.id === focusedScopeEntry?.id && origin.generation === focusedScopeEntry.generation;
  const editScope = admin ? matrix?.scopes[0] : focusedScopeEntry;
  // A missing deep-link target must never expose another device for editing.
  const unresolvedTarget = Boolean(focusedDevice && !focusedScopeEntry);
  const loading = (!matrix || unresolvedTarget) && (isPending || isFetching);
  const activeDraft = draft && editScope && draft.scope.id === editScope.id
    && draft.scope.generation === editScope.generation ? draft : null;

  const tools = useMemo(() => matrix ? matrix.groups.flatMap(group => group.tools) : [], [matrix]);
  const toolsByName = useMemo(() => new Map(tools.map(tool => [tool.name, tool])), [tools]);
  const stagedItems = useMemo((): StagedPolicyItem[] => {
    if (!matrix || !activeDraft) return [];
    const items: StagedPolicyItem[] = [];
    for (const group of matrix.groups) {
      const groupLabel = translateToolGroup(group.id, group.name);
      for (const tool of group.tools) {
        const edit = activeDraft.edits[tool.name];
        if (!edit) continue;
        const current = findToolCell(tool, activeDraft.scope.id);
        items.push({
          ...edit, groupLabel, loosens: loosensPolicy(edit),
          stale: policyChanged(edit.cell, current),
        });
      }
    }
    return items;
  }, [activeDraft, matrix, translateToolGroup]);

  const skippedItems = useMemo((): (SkippedTool & { groupLabel: string })[] => {
    if (!matrix || !activeDraft) return [];
    const list: (SkippedTool & { groupLabel: string })[] = [];
    for (const group of matrix.groups) {
      const groupSkipped = activeDraft.skippedByGroup[group.id];
      if (!groupSkipped || groupSkipped.length === 0) continue;
      const groupLabel = translateToolGroup(group.id, group.name);
      for (const entry of groupSkipped) {
        // A skipped batch item can still have its own staged change.
        if (!activeDraft.edits[entry.tool]) list.push({ ...entry, groupLabel });
      }
    }
    return list;
  }, [activeDraft, matrix, translateToolGroup]);

  const isDraftDirty = activeDraft !== null;
  const hasUnsaved = isDraftDirty || (editor !== null && editorDirty);
  const lostTool = activeDraft && stagedItems.length !== Object.keys(activeDraft.edits).length;
  const dirtyRef = useRef(false);
  dirtyRef.current = hasUnsaved;

  const clearDraft = useCallback(() => {
    dirtyRef.current = false;
    setDraft(null);
    setReviewOpen(false);
    setBatchConflict(false);
  }, []);

  useEffect(() => {
    if (!denied) return;
    setEditor(null);
    setOverviewOpen(false);
    setPendingSwitchAction(null);
    setBatchFeedback(null);
    clearDraft();
  }, [clearDraft, denied]);

  // An open editor has the same generation constraint as a staged draft.
  useEffect(() => {
    const target = editor?.scope ?? draft?.scope;
    if (!matrix || !target) return;
    const liveScope = matrix.scopes.find(scope => scope.id === target.id);
    if (!liveScope || liveScope.generation !== target.generation) {
      setEditor(null);
      setPendingSwitchAction(null);
      clearDraft();
      setBatchFeedback({ warning: true, text: t('policies.deviceChangedBanner', { device: target.id }) });
    }
  }, [clearDraft, draft, editor, matrix, t]);

  useEffect(() => { setEditor(null); }, [focusedDevice, admin]);

  useLayoutEffect(() => {
    if (!hasUnsaved) return;
    const handleBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', handleBeforeUnload);
    return () => window.removeEventListener('beforeunload', handleBeforeUnload);
  }, [hasUnsaved]);

  const blocker = useBlocker(({ currentLocation, nextLocation }) => {
    if (!dirtyRef.current) return false;
    if (currentLocation.pathname !== nextLocation.pathname) return true;
    return new URLSearchParams(currentLocation.search).get('device') !== new URLSearchParams(nextLocation.search).get('device');
  });

  const batchMutation = useMutation({
    mutationFn: ({ scope, changes }: { scope: Scope; changes: ReturnType<typeof policyPayload>[] }) =>
      admin
        ? apiPut<void>('/api/admin/policies', { changes })
        : apiPatch<void>(`/api/policies/${encodeURIComponent(scope.id)}`, { changes }, { ifMatch: `"${scope.generation}"` }),
    onSuccess: async (_, { scope, changes }) => {
      clearDraft();
      setBatchFeedback(null);
      notify({ tone: 'success', text: t('policies.batchSaved', { device: scope.name, count: changes.length }) });
      await invalidateLinkedWorkflowQueries();
    },
    onError: async (error, { scope, changes }) => {
      const { id: deviceId, name: deviceLabel } = scope;
      if (isReauthCancelled(error)) return;
      if (isAccessDenied(error)) {
        clearDraft();
        setBatchFeedback({ error: true, text: translateError(error, 'policies.saveFailed', { target: deviceLabel }) });
        await queryClient.invalidateQueries({ queryKey });
        return;
      }
      if (error instanceof ApiProblemError && error.code === 'policy_saved_recheck') {
        // Already committed on the server: never replay the batch; clear draft, warn, and resync.
        clearDraft();
        setBatchFeedback(null);
        notify({ tone: 'warning', text: translateError(error, 'policies.saveUnconfirmed', { target: deviceLabel }) });
        await invalidateLinkedWorkflowQueries();
        return;
      }
      if (error instanceof ApiProblemError && error.status === 409 && error.code === 'policy_conflict') {
        setBatchConflict(true);
        setBatchFeedback({ error: true, text: translateError(error, 'error.policy_conflict') });
        await queryClient.invalidateQueries({ queryKey });
        return;
      }
      if (error instanceof ApiProblemError && error.status === 412 && error.code === PROBLEM_CODES.DEVICE_CHANGED) {
        clearDraft();
        setBatchFeedback({ error: true, text: translateError(error, 'error.device_changed') });
        await Promise.all([
          queryClient.invalidateQueries({ queryKey }),
          queryClient.invalidateQueries({ queryKey: queryKeys.devices }),
        ]);
        return;
      }
      const rejected = error instanceof ApiProblemError && error.status >= 400 && error.status < 500;
      if (rejected) {
        setBatchFeedback({ error: true, text: translateError(error, 'policies.saveFailed', { target: deviceLabel }) });
        return;
      }
      // Outcome unknown (e.g. 503 action_unconfirmed or transport drop): never replay automatically; verify via fresh read first.
      setReviewOpen(false);
      setBatchFeedback({ warning: true, text: translateError(error, 'policies.saveUnconfirmed', { target: deviceLabel }) });
      await invalidateLinkedWorkflowQueries();
      const fresh = queryClient.getQueryData<PolicyMatrix>(queryKey);
      if (fresh) {
        const allPersisted = changes.every(item => {
          for (const group of fresh.groups) {
            const tool = group.tools.find(candidate => candidate.name === item.tool);
            if (tool) {
              const cell = tool.cells.find(cell => cell.scope === deviceId);
              return cell && sameRule(cell.explicit, item);
            }
          }
          return false;
        });
        if (allPersisted) clearDraft();
      }
    },
  });

  const hasConflictState = batchConflict || Boolean(lostTool) || stagedItems.some(item => item.stale);
  const editorStale = Boolean(editor && (
    editor.scope.generation !== editScope?.generation || editor.scope.id !== editScope?.id ||
    editor.edits.some(edit => {
      const tool = toolsByName.get(edit.tool);
      return !tool || policyChanged(edit.cell, findToolCell(tool, edit.cell.scope));
    })
  ));

  function openEditor(scope: Scope, group: PolicyGroup, item?: PolicyTool) {
    const selection = item ? [item] : group.tools;
    const edits = selection.map(tool => {
      const cell = findToolCell(tool, scope.id);
      return activeDraft?.edits[tool.name] ?? { tool: tool.name, cell, rule: cell.explicit, global: findToolCell(tool, '*').explicit };
    });
    const label = item ? item.name : t('policies.batchTitle', { group: translateToolGroup(group.id, group.name) });
    setEditor({ groupId: group.id, scope, group: !item, target: `${scope.name} · ${label}`, edits });
  }

  function applyChange(edits: ToolEdit[], skipped: SkippedTool[]) {
    if (!editor || editorStale) return;
    const { scope, groupId, group } = editor;
    setEditor(null);
    setBatchFeedback(null);
    const nextEdits = { ...activeDraft?.edits };
    const nextSkipped = { ...activeDraft?.skippedByGroup };
    for (const edit of edits) {
      if (sameRule(edit.rule, edit.cell.explicit)) delete nextEdits[edit.tool];
      else nextEdits[edit.tool] = edit;
    }
    if (group) nextSkipped[groupId] = skipped;
    else if (nextSkipped[groupId]) nextSkipped[groupId] = nextSkipped[groupId].filter(entry => entry.tool !== edits[0].tool);
    setDraft(Object.keys(nextEdits).length ? { scope, edits: nextEdits, skippedByGroup: nextSkipped } : null);
  }

  const { data: inventory } = useDeviceInventory(!admin && deviceScopes.length > 0);
  const devicesById = useMemo(() => {
    const generations = new Map(deviceScopes.map(scope => [scope.id, scope.generation]));
    return new Map(inventory?.devices.filter(device => generations.get(device.id) === device.generation)
      .map(device => [device.id, device]));
  }, [deviceScopes, inventory]);
  function deviceStatus(scope: DeviceScope) {
    const live = devicesById.get(scope.id);
    return live && <DeviceStatusIndicator device={live} />;
  }
  const coverage = useMemo(() => matrix && modelCoverage(matrix.groups), [matrix]);
  const comparedTool = comparing ? toolsByName.get(searchParams.get('tool') || '') : undefined;
  const choosingTool = comparing && !comparedTool;
  const deviceList = !admin && !focusedDevice && !comparing && deviceScopes.length > 0;
  const readOnly = !admin && deviceScopes.length === 0;
  const toolScope = editScope ?? (readOnly ? matrix?.scopes[0] : undefined);
  const [currentFilter, setCurrentFilter] = deviceList ? [devicesFilter, setDevicesFilter] as const
    : comparedTool ? [comparisonFilter, setComparisonFilter] as const
    : fromTool ? [drillFilter, setDrillFilter] as const : [toolsFilter, setToolsFilter] as const;
  const { filter, query } = currentFilter;
  const search = query.trim().toLowerCase();
  const viewKey = comparing ? `tool:${comparedTool?.name || ''}` : `device:${focusedDevice || ''}:${fromTool || ''}`;
  function scrollHost() {
    const frame = toolbarRef.current?.closest('.page-frame');
    return frame?.matches('[data-page-scroll]') ? frame : frame?.querySelector('[data-page-scroll]');
  }
  // Keep search text and reading position in this console session, never in the URL or history state.
  function rememberView(source: PolicyView['source'], drill = drillFilter) {
    scrollPositions.current.set(viewKey, scrollHost()!.scrollTop);
    queryClient.setQueryData<PolicyView>(['policy-view', location.key], {
      source, lastDevice, devicesFilter, toolsFilter, comparisonFilter, drillFilter: drill,
      drillDevicesFilter: comparedTool ? comparisonFilter : drillDevicesFilter, collapsedGroups,
      positions: [...scrollPositions.current],
    });
  }
  // Replacing A with B keeps the original history step. Restore the latest matching row on Back.
  useLayoutEffect(() => {
    if (!focusedScopeEntry || fromTool || !hasListEntry(location)) return;
    queryClient.setQueryData<PolicyView>(['policy-view', location.state.listEntryKey], previous =>
      previous && { ...previous, devicesFilter, toolsFilter, source: focusedScopeEntry, lastDevice: focusedScopeEntry });
  }, [devicesFilter, focusedScopeEntry, fromTool, location, queryClient, toolsFilter]);
  const viewReady = Boolean(matrix && !unresolvedTarget);
  // Browser Back may leave without a link click. Record the edited search in this visit only.
  const rememberSearch = useEffectEvent(() => {
    if (!viewReady || admin) return;
    const active = document.activeElement;
    if (active === toolbarRef.current!.querySelector('input')) rememberView('search');
    else if (active === devicePane.current?.querySelector('input')) rememberView('paneSearch');
  });
  useLayoutEffect(() => {
    rememberSearch();
  }, [devicesFilter.query, toolsFilter.query, comparisonFilter.query, drillDevicesFilter.query, drillFilter.query]);
  const previousView = useRef(viewKey);
  useLayoutEffect(() => {
    if (!viewReady) return;
    const switchedView = previousView.current !== viewKey;
    previousView.current = viewKey;
    const host = scrollHost()!;
    host.scrollTop = scrollPositions.current.get(viewKey) ?? 0;
    const source = saved?.source;
    if (source === 'search') {
      toolbarRef.current!.querySelector('input')!.focus({ preventScroll: true });
    } else if (source === 'paneSearch') {
      const control = devicePane.current?.querySelector('input') ?? toolbarRef.current!.querySelector<HTMLElement>('.policy-list-return')!;
      control.focus({ preventScroll: true });
    } else if (typeof source === 'string') {
      host.closest('.page-frame')!.querySelector<HTMLElement>(`[data-policy-source="${source}"]`)?.focus({ preventScroll: true });
    } else if (source) {
      const row = host.querySelector<HTMLElement>(`[data-policy-device="${CSS.escape(source.id)}"]`);
      const control = row?.dataset.generation === source.generation ? row : toolbarRef.current!.querySelector('input')!;
      control.focus({ preventScroll: true });
      const frame = requestAnimationFrame(() => control.scrollIntoView({ block: 'nearest' }));
      return () => cancelAnimationFrame(frame);
    } else if (focusedDevice) {
      const row = devicePane.current?.querySelector<HTMLElement>('[aria-current="true"]');
      (row || toolbarRef.current!.querySelector<HTMLElement>('.policy-list-return')!).focus({ preventScroll: true });
      row?.scrollIntoView({ block: 'nearest' });
    } else if (switchedView && document.activeElement === document.body && !admin) {
      toolbarRef.current!.querySelector<HTMLElement>('.policy-tool-select, input')!.focus({ preventScroll: true });
    }
  }, [admin, focusedDevice, saved, viewKey, viewReady]);

  function navigateTo(params: URLSearchParams, target: PolicyTarget | null, beforeSwitch?: () => void) {
    const navigate = () => {
      scrollPositions.current.set(viewKey, scrollHost()?.scrollTop ?? 0);
      beforeSwitch?.();
      setBatchFeedback(null);
      setSearchParams(params, { replace: true, state: { ...location.state, policyDeviceGeneration: target?.generation } });
    };
    if (isDraftDirty) setPendingSwitchAction({ target, run: navigate });
    else navigate();
  }

  function openDevice(scope: DeviceScope) {
    // Forward can revisit this drill-down after the entire workspace has unmounted.
    const drill: Filters = comparedTool ? { query: comparedTool.name, filter: 'all' } : drillFilter;
    rememberView({ id: scope.id, generation: scope.generation }, drill);
    const next = new URLSearchParams({ device: scope.id });
    if (comparedTool) {
      next.set('fromTool', comparedTool.name);
      setDrillFilter(drill);
      setDrillDevicesFilter(comparisonFilter);
    } else {
      setLastDevice(scope);
      if (toolsFilter.filter === 'auto') next.set('mode', 'auto');
    }
    setBatchFeedback(null);
    setSearchParams(next, {
      state: { ...location.state, listEntryKey: location.key, policyDeviceGeneration: scope.generation },
    });
  }

  function showDevice(device: PolicyTarget | null) {
    const next = new URLSearchParams();
    if (device) next.set('device', device.id);
    if (fromTool && device) next.set('fromTool', fromTool);
    else if ((device ? toolsFilter : devicesFilter).filter === 'auto') next.set('mode', 'auto');
    navigateTo(next, device, () => { if (!fromTool) setLastDevice(device); });
  }

  const hasPolicyList = Boolean(focusedDevice) && hasListEntry(location);
  const listAction = t(fromTool ? 'policies.compareThisTool' : hasPolicyList ? 'policies.backToList' : 'policies.viewList');
  function leaveDevice() {
    if (hasListEntry(location)) void navigate(-1);
    else if (fromTool) compare(fromTool);
    else showDevice(null);
  }

  function compare(tool?: string) {
    const next = new URLSearchParams({ axis: 'tool' });
    if (tool) next.set('tool', tool);
    navigateTo(next, null, () => { if (focusedScopeEntry && !fromTool) setLastDevice(focusedScopeEntry); });
  }

  const cellsByDevice = useMemo(() => {
    const byDevice = new Map<string, PolicyCell[]>();
    for (const scope of deviceScopes) byDevice.set(scope.id, []);
    for (const tool of tools) {
      for (const cell of tool.cells) if (cell.scope !== '*') byDevice.get(cell.scope)!.push(cell);
    }
    return byDevice;
  }, [deviceScopes, tools]);

  const [deviceFilter, setDeviceFilter] = fromTool ? [drillDevicesFilter, setDrillDevicesFilter] as const
    : comparedTool ? [comparisonFilter, setComparisonFilter] as const : [devicesFilter, setDevicesFilter] as const;
  const deviceSearch = deviceFilter.query.trim().toLowerCase();
  const deviceFiltered = Boolean(deviceSearch || deviceFilter.filter !== 'all');
  const deviceTool = fromTool ? toolsByName.get(fromTool) : comparedTool;
  const comparedCells = new Map(deviceTool?.cells.map(cell => [cell.scope, cell]));
  const searchedDevices = deviceScopes.filter(scope =>
    (!fromTool || (deviceTool && !comparedCells.get(scope.id)!.unsupported)) && scope.name.toLowerCase().includes(deviceSearch));
  function deviceMatches(scope: DeviceScope, selection: PolicyFilter) {
    if (selection === 'all') return true;
    if (deviceTool) return matchesPolicy(comparedCells.get(scope.id)!, selection);
    return cellsByDevice.get(scope.id)!.some(cell => matchesPolicy(cell, selection));
  }
  const visibleDevices = searchedDevices.filter(scope => deviceMatches(scope, deviceFilter.filter));
  const searchedGroups = matrix ? matrix.groups.map(group => {
    const groupMatch = !search || translateToolGroup(group.id, group.name).toLowerCase().includes(search) ||
      group.id.toLowerCase().includes(search) || group.name.toLowerCase().includes(search);
    const matches = group.tools.filter(tool => fromTool && query === fromTool ? tool.name === fromTool : groupMatch || tool.name.toLowerCase().includes(search) ||
      tool.title?.toLowerCase().includes(search) ||
      tool.cells.some(cell => (!toolScope || cell.scope === toolScope.id) && cell.summary?.toLowerCase().includes(search)));
    return { group, matches };
  }) : [];
  function toolMatches(tool: PolicyTool, selection: PolicyFilter) {
    if (toolScope) return matchesPolicy(findToolCell(tool, toolScope.id), selection);
    return tool.cells.some(cell => cell.scope !== '*' && matchesPolicy(cell, selection));
  }
  const visibleGroups = searchedGroups.map(({ group, matches }) => ({
    group, visible: matches.filter(tool => toolMatches(tool, filter)),
  }));
  const visibleTools = visibleGroups.flatMap(({ visible }) => visible);
  const showingDevices = Boolean(deviceList || comparedTool);
  const matched = showingDevices ? visibleDevices.length : visibleTools.length;
  const searchedTools = searchedGroups.flatMap(({ matches }) => matches);
  const filtered = Boolean(search || filter !== 'all');
  const emptyDevices = showingDevices || (readOnly && !tools.length);
  const showEmpty = !loadError && !hasConflictState && !batchFeedback?.error;
  const filterLabels = {
    all: t('common.all'),
    configured: t(admin ? 'policies.onlyConfigured' : 'policies.onlyOverrides'),
    different: t('policies.different'),
    restricted: t('policies.agentRestriction'),
    auto: t('policies.onlyAuto'),
  };
  const availableFilters: PolicyFilter[] = admin ? ['all', 'configured', 'auto'] : ['all', 'configured', 'different', 'restricted', 'auto'];
  const deviceChoices = availableFilters.map(value => ({
    value, label: filterLabels[value], count: searchedDevices.filter(scope => deviceMatches(scope, value)).length,
  }));
  const choices = showingDevices ? deviceChoices : availableFilters.map(value => ({
    value,
    label: filterLabels[value],
    count: searchedTools.filter(tool => toolMatches(tool, value)).length,
  }));
  function changeFilter(value: PolicyFilter, nextQuery = query) {
    setCurrentFilter({ query: nextQuery, filter: value });
    if (comparing || admin || fromTool) return;
    const next = new URLSearchParams(searchParams);
    if (value === 'auto') next.set('mode', 'auto');
    else next.delete('mode');
    setSearchParams(next, { replace: true, state: location.state });
  }

  const searchLabel = t(showingDevices ? 'policies.filterDevices' : 'policies.searchPlaceholder');
  const canCompare = !admin && deviceScopes.length > 0;
  function viewPolicies(scope: DeviceScope) {
    return (
      <Button variant="ghost" aria-label={t('policies.viewPoliciesFor', { id: scope.id })}
        data-policy-device={scope.id} data-generation={scope.generation} onClick={() => openDevice(scope)}>
        {t('policies.viewPolicies')}
      </Button>
    );
  }
  const index = split && focusedScopeEntry && (
    <aside ref={devicePane} className="policy-device-pane" aria-label={t('nav.devices')}>
      <SearchInput value={deviceFilter.query} onChange={value => setDeviceFilter({ ...deviceFilter, query: value })}
        label={t('policies.filterDevices')} placeholder={t('policies.filterDevices')} clearLabel={t('devices.clearSearch')} />
      <div className="policy-device-filters">
        <span>{t('nav.devices')} · {visibleDevices.length}</span>
        <select aria-label={t('policies.deviceFilter')} value={deviceFilter.filter}
          onChange={event => setDeviceFilter({ ...deviceFilter, filter: deviceChoices[event.currentTarget.selectedIndex].value })}>
          {deviceChoices.map(({ value, label, count }) => <option key={value} value={value}>{label} · {count}</option>)}
        </select>
      </div>
      {visibleDevices.length ? (
        <ul className="policy-device-list">
          {visibleDevices.map(scope => (
            <li key={scope.id + ':' + scope.generation}>
              <Button variant="ghost" aria-label={t('policies.viewPoliciesFor', { id: scope.id })}
                aria-current={scope === focusedScopeEntry || undefined} disabled={batchMutation.isPending}
                data-policy-device={scope.id} data-generation={scope.generation}
                onClick={() => { if (scope !== focusedScopeEntry) showDevice(scope); }}>
                <DeviceIdentity scope={scope} device={devicesById.get(scope.id)} />
              </Button>
              {deviceStatus(scope)}
            </li>
          ))}
        </ul>
      ) : showEmpty && (
        <EmptyState compact kind={deviceFiltered ? 'search' : 'devices'} title={t('policies.noDevices')}>
          {deviceFilter.filter !== 'all' && <Button onClick={() => {
            setDeviceFilter(noFilters);
            devicePane.current!.querySelector('input')!.focus();
          }}>{t('common.clearFilters')}</Button>}
        </EmptyState>
      )}
    </aside>
  );
  const toolbar = (
    <div className="policy-toolbar" ref={toolbarRef}>
      {canCompare && (
        <div className="policy-navigation" data-preserve-control-scroll="">
          <div className="view-toggle" role="group" aria-label={t('nav.policies')}>
            <Button className="view-toggle-button" aria-pressed={!comparing} disabled={batchMutation.isPending}
              onClick={() => { if (comparing) showDevice(lastDevice); }}>{t('policies.byDevice')}</Button>
            <Button className="view-toggle-button" aria-pressed={comparing} disabled={batchMutation.isPending}
              onClick={() => {
                if (fromTool) leaveDevice();
                else if (!comparing) compare(!deviceList && visibleTools.length === 1 ? visibleTools[0].name : undefined);
              }}>{t('policies.compareByTool')}</Button>
          </div>
          <div className="policy-context">
            {comparing ? (
              <select className="policy-tool-select" aria-label={t('policies.toolPicker')} value={comparedTool?.name || ''}
                onChange={event => compare(event.currentTarget.value)}>
                <option value="">{t('policies.toolPicker')}</option>
                {tools.map(tool => <option key={tool.name} value={tool.name}>{tool.name}</option>)}
              </select>
            ) : focusedScopeEntry ? (
              <>
                <Button className="policy-list-return" variant="ghost" disabled={batchMutation.isPending} onClick={leaveDevice}>
                  {hasPolicyList && <ArrowLeft className="icon" aria-hidden="true" />}
                  {listAction}
                </Button>
                <DeviceIdentity scope={focusedScopeEntry} device={devicesById.get(focusedScopeEntry.id)} />
                {!split && deviceStatus(focusedScopeEntry)}
                {!atSource && (
                  <Link className="policy-device-link" to={`/devices?device=${encodeURIComponent(focusedScopeEntry.id)}`}
                    data-policy-source="device" onClick={() => rememberView('device')}
                    aria-label={t('policies.viewDevice')}
                    title={t('nav.viewDeviceAria', { id: focusedScopeEntry.id })}
                    state={{ returnTo, deviceGeneration: focusedScopeEntry.generation }}>
                    <span>{t('policies.viewDevice')}</span><span>{t('common.details')}</span>
                  </Link>
                )}
              </>
            ) : (
              <>
                {filtered && matched > 0 ? (
                  <Button variant="ghost" onClick={() => changeFilter('all', '')}>{t('policies.showAllDevices')}</Button>
                ) : <span className="muted-inline">{filtered
                  ? `${t('nav.devices')} · ${matched} / ${deviceScopes.length}` : t('policies.indexHeading')}</span>}
                {coverage && coverage.rules > 0 && <span className="hint">{t('policies.coverage', coverage)}</span>}
              </>
            )}
          </div>
          <Button variant="ghost" className="policy-overview" title={t('policies.matrixAria')} aria-label={t('policies.matrixAria')}
            onClick={() => setOverviewOpen(true)}>
            <Columns3 className="icon" aria-hidden="true" /><span>{t('policies.matrixAria')}</span>
          </Button>
        </div>
      )}
      <div className="policy-conditions">
        <SearchInput value={query} onChange={value => setCurrentFilter({ query: value, filter })}
          label={searchLabel} placeholder={searchLabel} clearLabel={t('devices.clearSearch')} />
        <div className="filter-group">
          {choices.map(({ value, label, count }) => (
            <Button key={value} className="filter-chip" aria-pressed={filter === value} onClick={() => changeFilter(value)}>
              {label}<span className="filter-chip-count">{count}</span>
            </Button>
          ))}
        </div>
        <select className="policy-filter-picker" aria-label={t('common.filters')} value={filter}
          onChange={event => changeFilter(choices[event.currentTarget.selectedIndex].value)}>
          {choices.map(({ value, label, count }) => <option key={value} value={value}>{label} · {count}</option>)}
        </select>
      </div>
    </div>
  );

  const anyLoosening = stagedItems.some(item => item.loosens);
  const draftDock = editScope && isDraftDirty && (
    <div className="policy-draft-dock" data-policy-draft-dock="">
      <div className="policy-draft-dock-summary" role="status">
        <span>{t('policies.draftSummary', { device: editScope.name, count: stagedItems.length })}</span>
        {skippedItems.length > 0 && <span className="badge">{t('policies.draftSkippedCount', { count: skippedItems.length })}</span>}
        {anyLoosening && <span className="badge">{t('policies.reviewLooseningBadge')}</span>}
      </div>
      <div className="actions">
        <Button disabled={batchMutation.isPending} onClick={() => { clearDraft(); setBatchFeedback(null); }}>
          {t('policies.discardDraft')}
        </Button>
        <Button variant="primary" disabled={batchMutation.isPending} onClick={() => setReviewOpen(true)}>
          {t('policies.reviewChanges', { count: stagedItems.length })}
        </Button>
      </div>
    </div>
  );

  const leaveConfirmation: Confirmation | null = useMemo(() => {
    if (!editScope || !hasUnsaved) return null;
    const body = [
      editorDirty && editor && t('policies.leaveEditor', { target: editor.target }),
      isDraftDirty && t('policies.leaveBody', { device: editScope.name, count: stagedItems.length }),
    ].filter(Boolean).join(' ');
    if (pendingSwitchAction) {
      return {
        title: t('policies.leaveTitle'),
        body,
        action: t('policies.leaveAction'),
        onAccept: () => {
          const { target, run } = pendingSwitchAction;
          setPendingSwitchAction(null);
          // A live refresh can replace the requested registration while the discard prompt is open.
          if (target && !queryClient.getQueryData<PolicyMatrix>(queryKey)?.scopes.some(scope =>
            scope.id === target.id && scope.generation === target.generation)) {
            notify({ tone: 'warning', text: t('policies.targetUnavailable', { device: target.id }) });
            return;
          }
          clearDraft();
          run();
        },
      };
    }
    if (blocker.state === 'blocked') {
      return {
        title: t('policies.leaveTitle'),
        body,
        action: t('policies.leaveAction'),
        onAccept: () => {
          setEditor(null);
          clearDraft();
          blocker.proceed();
        },
      };
    }
    return null;
  }, [blocker, clearDraft, editScope, editor, editorDirty, hasUnsaved, isDraftDirty, notify, pendingSwitchAction, queryClient, queryKey, stagedItems.length, t]);

  const dismissLeaveConfirmation = useCallback(() => {
    if (pendingSwitchAction) {
      setPendingSwitchAction(null);
    } else if (blocker.state === 'blocked') {
      blocker.reset();
    }
  }, [blocker, pendingSwitchAction]);

  const formatModeLabel = (rule: Rule, cell: PolicyCell) => {
    if (rule.mode) return t(`policies.${rule.mode}`);
    const mode = t(`policies.${cell.inherited.mode}`);
    return t(admin ? 'policies.defaultValue' : 'policies.reviewInheritValue', { mode });
  };

  const frame = admin ? { layout: 'settings' as const } : { layout: 'workspace' as const, index };
  const disabled = batchMutation.isPending || hasConflictState;
  const countColumns = canCompare ? 5 : 4;
  return (
    <>
      <PageFrame {...frame} className="policy-workspace" busy={isFetching} flowControlsOnPhone
        heading={(
          <PageHeader
            title={t(admin ? 'nav.globalPolicies' : 'nav.policies')}
            help={`${t('policies.notice')}\n\n${t('policies.restrictions')}\n\n${t('policies.reauthHint')}`}
            lead={admin ? t('policies.globalHint') : readOnly && tools.length > 0 && !unresolvedTarget && t('policies.modeReadOnly')}
            actions={
              <RefreshButton loading={isFetching} disabled={batchMutation.isPending}
                label={t('policies.refresh')} onClick={() => { void refetch(); }} />
            }
          />
        )}
        filters={loading ? (
          <div className="policy-loading-toolbar">
            {!admin && <div className="policy-loading-navigation"><ToolbarPlaceholder /><ToolbarPlaceholder /></div>}
            <ToolbarPlaceholder />
          </div>
        ) : matrix && !unresolvedTarget && toolbar}
        dock={draftDock}
      >
        {loading && <LoadingState label={t('policies.loading')} />}
        {loadError && !loading && (
          <Notice error>
            {translateError(loadError, 'policies.loadFailed')}
            {viewReady && (matched > 0 || comparedTool) && <LastRead at={dataUpdatedAt} />}
          </Notice>
        )}
        {batchFeedback && !denied && (
          <Notice error={batchFeedback.error} warning={batchFeedback.warning} onDismiss={() => setBatchFeedback(null)}>
            {batchFeedback.text}
          </Notice>
        )}
        {hasConflictState && isDraftDirty && (
          <Notice error>
            <p>{t('policies.conflictBanner')}</p>
            <Button disabled={batchMutation.isPending} onClick={() => { clearDraft(); setBatchFeedback(null); void refetch(); }}>
              {t('policies.leaveAction')}
            </Button>
          </Notice>
        )}
        {focusedDevice && !focusedScopeEntry && matrix && !isFetching && !loadError && (
          <div data-policy-target-unavailable="">
            <Notice warning>
              <p>{t('policies.targetUnavailable', { device: focusedDevice })}</p>
              <Button onClick={leaveDevice}>{listAction}</Button>
            </Notice>
          </div>
        )}
        {matrix && !unresolvedTarget && (
          <>
            <div className="policy-matrix table-surface" data-policy-matrix="">
              {deviceList ? (
                <table className="policy-table policy-devices" aria-label={t('policies.indexHeading')}>
                  <thead><tr>
                    <th>{t('nav.devices')}</th>
                    <th>{t('devices.table.status')}</th>
                    <th>{t('policies.onlyOverrides')}</th>
                    <th>{t('policies.different')}</th>
                    <th>{t('policies.agentRestriction')}</th>
                    <th>{t('common.actions')}</th>
                  </tr></thead>
                  <tbody>
                    {visibleDevices.map(scope => {
                      const cells = cellsByDevice.get(scope.id)!;
                      return (
                        <tr key={scope.id}>
                          <th scope="row"><DeviceIdentity scope={scope} device={devicesById.get(scope.id)} /></th>
                          <td className="policy-status">{deviceStatus(scope)}</td>
                          <td data-label={t('policies.shortOverrides')}>{cells.filter(cell => matchesPolicy(cell, 'configured')).length}</td>
                          <td data-label={t('policies.shortDifferent')}>{cells.filter(cell => matchesPolicy(cell, 'different')).length}</td>
                          <td data-label={t('policies.shortRestricted')}>{cells.filter(cell => matchesPolicy(cell, 'restricted')).length}</td>
                          <td className="policy-view">{viewPolicies(scope)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : choosingTool ? (
                <table className="policy-table policy-choose" aria-label={t('policies.toolPicker')}>
                  <thead><tr><th>{t('policies.toolPicker')}</th><th>{t('policies.readOnlyGlobal')}</th></tr></thead>
                  <tbody>
                    {visibleTools.map(tool => {
                      const cell = findToolCell(tool, '*');
                      return (
                        <tr key={tool.name}>
                          <th scope="row"><Button variant="ghost" onClick={() => compare(tool.name)}>
                            <code>{tool.name}</code><ChevronRight className="icon" aria-hidden="true" />
                          </Button></th>
                          <td><EffectiveRule tool={tool} cell={cell} upstream={matrix.approvalUpstream} /></td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : comparedTool ? (
                <table className="policy-table policy-comparison" data-policy-comparison="" aria-label={t('policies.compareTool', { tool: comparedTool.name })}>
                  <thead><tr>
                    <th>{t('nav.devices')}</th>
                    <th>{t('devices.table.status')}</th>
                    <th>{t('policies.effectiveMode')}</th>
                    <th>{t('policies.reason')}</th>
                    <th>{t('policies.explicitMode')}</th>
                    <th>{t('common.actions')}</th>
                  </tr></thead>
                  <tbody>
                    {[matrix.scopes[0], ...visibleDevices].map(scope => {
                      const cell = comparedCells.get(scope.id)!;
                      return (
                        <tr key={scope.id}>
                          <th scope="row">
                            {scope.generation !== undefined ? (
                              <DeviceIdentity scope={scope} device={devicesById.get(scope.id)} />
                            ) : t('policies.readOnlyGlobal')}
                            {cell.summary && <span className="policy-capability-summary">{cell.summary}</span>}
                          </th>
                          <td className="policy-status">{scope.generation !== undefined && deviceStatus(scope)}</td>
                          <td><EffectiveRule tool={comparedTool} cell={cell} upstream={matrix.approvalUpstream} /></td>
                          <td className="policy-reason">{scope.id === '*' ? '—' : <Restriction cell={cell} />}</td>
                          <td className="policy-setting"><SettingSource cell={cell} global={scope.id === '*'} /></td>
                          <td className="policy-view">{scope.generation !== undefined && !cell.unsupported && viewPolicies(scope)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              ) : toolScope && (
                <table className="policy-table policy-tools" aria-label={toolScope.name}>
                  <thead><tr>
                    <th>{t('policies.groupOrTool')}</th>
                    <th>{t('policies.effectiveMode')}</th>
                    {canCompare && <th>{t('policies.reason')}</th>}
                    <th>{t(canCompare ? 'policies.explicitMode' : 'policies.globalDefault')}</th>
                    <th>{t('common.actions')}</th>
                  </tr></thead>
                  {visibleGroups.map(({ group, visible }) => {
                    if (!visible.length) return null;
                    const label = translateToolGroup(group.id, group.name);
                    const partial = visible.length < group.tools.length;
                    const forced = Boolean(search) || filter !== 'all';
                    const expanded = forced || !collapsedGroups[group.id];
                    return (
                      <tbody data-policy-group={group.id} key={group.id}>
                        <tr className="policy-group">
                          <th colSpan={countColumns} scope="rowgroup">
                            <div className="policy-group-bar">
                              <button type="button" className="policy-group-toggle" aria-expanded={expanded}
                                aria-label={t('policies.toggleGroup', { group: label })} disabled={forced}
                                onClick={() => setCollapsedGroups(current => ({ ...current, [group.id]: !current[group.id] }))}>
                                {expanded ? <ChevronDown className="icon" aria-hidden="true" /> : <ChevronRight className="icon" aria-hidden="true" />}
                                <span>{label}</span>
                                <span className="policy-group-count">{partial ? `${visible.length}/${group.tools.length}` : visible.length}</span>
                              </button>
                              {partial ? <span className="hint">{t('policies.partialGroupFiltered')}</span> :
                                editScope && (admin || expanded) && (
                                  <Button className="policy-batch" variant="ghost" disabled={disabled}
                                    aria-label={t('policies.batchTitle', { group: label })}
                                    onClick={() => openEditor(editScope, group)}>
                                    <Settings2 className="icon" aria-hidden="true" />
                                    {t('policies.groupBatchLabel', { count: group.tools.length })}
                                  </Button>
                                )}
                            </div>
                          </th>
                        </tr>
                        {expanded && visible.map(tool => {
                          const cell = findToolCell(tool, toolScope.id);
                          const draft = activeDraft?.edits[tool.name];
                          return (
                            <tr key={tool.name} data-policy-tool={tool.name} data-policy-scope={cell.scope}
                              data-policy-value={cell.explicit.mode} data-effective={cell.effective.mode}
                              data-draft={draft ? '' : undefined}>
                              <th scope="row">
                                <code>{tool.name}</code>
                                {cell.summary && <span className="policy-capability-summary">{cell.summary}</span>}
                              </th>
                              <td><EffectiveRule tool={tool} cell={cell} upstream={matrix.approvalUpstream} draft={draft} /></td>
                              {canCompare && <td className="policy-reason"><Restriction cell={cell} /></td>}
                              <td className="policy-setting">
                                <SettingSource cell={cell} global={!canCompare} />
                                {draft && <span className="policy-preview">{t('policies.draftBadge')} · {formatModeLabel(draft.rule, cell)}</span>}
                              </td>
                              <td className="policy-actions">
                                {canCompare && (
                                  <Button variant="ghost" aria-label={t('policies.compareTool', { tool: tool.name })} disabled={batchMutation.isPending}
                                    onClick={() => compare(tool.name)}>{t('policies.compare')}</Button>
                                )}
                                {editScope && !cell.agentDisabled && (
                                  <Button aria-label={t('policies.editTarget', { target: `${toolScope.name} · ${tool.name}` })}
                                    disabled={disabled} onClick={() => openEditor(editScope, group, tool)}>
                                    {t('common.edit')}
                                  </Button>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    );
                  })}
                </table>
              )}
              {!matched && showEmpty && (
                <EmptyState compact kind={filtered ? 'search' : emptyDevices ? 'devices' : 'policies'}
                  title={filtered ? t(showingDevices ? 'policies.noDevices' : 'policies.noMatches')
                    : t(emptyDevices ? 'devices.emptyTitle' : 'policies.empty')}>
                  {filter !== 'all' && <Button onClick={() => {
                    changeFilter('all', '');
                    toolbarRef.current!.querySelector('input')!.focus();
                  }}>{t('common.clearFilters')}</Button>}
                </EmptyState>
              )}
              {!admin && (!fromUpstreams || role === 'admin') && (
                <nav className="approval-related policy-links" aria-label={t('policies.relatedSettings')}>
                  {!fromUpstreams && (
                    <Link to="/account?section=approval-upstreams"
                      state={{ returnTo, allModelRules: deviceList && filter === 'auto' && !search }}
                      data-policy-source="providers" onClick={() => rememberView('providers')}>
                      {t('policies.providerSettings')}
                    </Link>
                  )}
                  {role === 'admin' && <Link to="/admin/policies" state={{ returnTo }}
                    data-policy-source="global" onClick={() => rememberView('global')}>
                    {t('nav.globalPolicies')}
                  </Link>}
                </nav>
              )}
            </div>
          </>
        )}
      </PageFrame>

      {overviewOpen && matrix && !unresolvedTarget && <ModalDialog wide open onClose={() => setOverviewOpen(false)} ariaLabelledBy={overviewTitleId}
        header={<h2 id={overviewTitleId}>{t('policies.matrixAria')}</h2>}>
        <div className="policy-overview-scroll">
          <table className="policy-table">
            <thead><tr>
              <th>{t('policies.groupOrTool')}</th>
              {deviceScopes.map(scope => <th key={scope.id}>{scope.name}</th>)}
            </tr></thead>
            <tbody>
              {tools.map(tool => (
                <tr key={tool.name}>
                  <th scope="row"><Button variant="ghost" onClick={() => { setOverviewOpen(false); compare(tool.name); }}>
                    <code>{tool.name}</code>
                  </Button></th>
                  {tool.cells.map(cell => cell.scope !== '*' && (
                    <td key={cell.scope}>{cell.unsupported ? '—' : t(`policies.${cell.effective.mode}`)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </ModalDialog>}
      {editor && matrix && editor.scope.id === editScope?.id && editor.scope.generation === editScope.generation && (
        <PolicyEditor title={editor.target} edits={editor.edits} group={editor.group} stale={editorStale}
          upstream={matrix.approvalUpstream} onClose={() => setEditor(null)} onApply={applyChange} onDirtyChange={setEditorDirty} />
      )}
      {editScope && <ModalDialog
        wide
        open={reviewOpen && isDraftDirty}
        onClose={() => { if (!batchMutation.isPending) setReviewOpen(false); }}
        busy={batchMutation.isPending}
        ariaLabelledBy={reviewTitleId}
        header={
          <h2 id={reviewTitleId}>
            {t('policies.reviewTitle', { device: editScope.name })}
          </h2>
        }
        footer={
          <>
            <Button disabled={batchMutation.isPending} onClick={() => setReviewOpen(false)}>
              {t('policies.keepEditing')}
            </Button>
            <Button
              variant="primary"
              disabled={batchMutation.isPending || hasConflictState || stagedItems.length === 0}
              onClick={() => batchMutation.mutate({ scope: editScope, changes: stagedItems.map(policyPayload) })}
            >
              {batchMutation.isPending
                ? t('policies.savingBatch')
                : t('policies.saveBatch', { count: stagedItems.length })}
            </Button>
          </>
        }
      >
        <p className="hint">{admin ? t('policies.reviewGlobal') : t('policies.reviewLead', { device: editScope.name })}</p>
        {(hasConflictState || batchFeedback?.error) && (
          <Notice error>
            <p>{batchFeedback?.text ?? t('policies.conflictBanner')}</p>
          </Notice>
        )}
        {anyLoosening && !hasConflictState && (
          <Notice warning>
            <p>{t('policies.reauthHint')}</p>
          </Notice>
        )}
        <div className="policy-review-section" data-policy-review-changes="">
          <div className="policy-review-heading">
            {t('policies.reviewChangesHeading', { count: stagedItems.length })}
          </div>
          <ul className="policy-review-list">
            {stagedItems.map(item => (
              <li key={item.tool} className="policy-review-item" data-review-tool={item.tool}>
                <span className="policy-review-item-tool">
                  <span className="muted-inline">{item.groupLabel}</span>
                  <code>{item.tool}</code>
                  {item.loosens && <span className="badge">{t('policies.reviewLooseningBadge')}</span>}
                  {item.cell.summary && <span className="policy-capability-summary">{item.cell.summary}</span>}
                </span>
                <span className="policy-review-item-transition">
                  {item.cell.explicit.mode !== item.rule.mode && (
                    <>
                      <span>{formatModeLabel(item.cell.explicit, item.cell)}</span>
                      <span aria-hidden="true">→</span>
                    </>
                  )}
                  <strong>{formatModeLabel(item.rule, item.cell)}</strong>
                </span>
                <ApprovalSummary edit={item} applied={previewRule(item.rule, item.cell)} view="changes" />
              </li>
            ))}
          </ul>
        </div>
        {matrix && <ModelDisclosure upstream={matrix.approvalUpstream} edits={stagedItems} />}
        {skippedItems.length > 0 && (
          <div className="policy-review-section" data-policy-review-skipped="">
            <div className="policy-review-heading">
              {t('policies.reviewSkippedHeading', { count: skippedItems.length })}
            </div>
            <ul className="policy-review-list">
              {skippedItems.map(item => (
                <li key={item.tool} className="policy-review-item" data-review-skipped-tool={item.tool}>
                  <span className="policy-review-item-tool">
                    <span className="muted-inline">{item.groupLabel}</span>
                    <code>{item.tool}</code>
                  </span>
                  <span className="muted-inline">
                    {t(item.reason)}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </ModalDialog>}

      <ConfirmDialog
        confirmation={leaveConfirmation}
        onCancel={dismissLeaveConfirmation}
        onDismiss={() => setPendingSwitchAction(null)}
      />
    </>
  );
}
