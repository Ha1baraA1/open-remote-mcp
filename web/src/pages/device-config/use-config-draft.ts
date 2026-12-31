import { useEffect, useMemo, useReducer, useRef } from 'react';
import { useBlocker } from 'react-router';

import { clearDeviceDraft, saveDeviceDraft, takeDeviceDraft } from '@/lib/device-config-draft';
import type { Draft, DraftOmission, RecoveredDraft } from '@/lib/device-config-draft';
import { useI18n } from '@/lib/i18n';
import type { MessageKey } from '@/lib/i18n';
import { registerReauthNavigationGuard } from '@/lib/reauth-navigation';
import { configBase, draftConflicts, draftFrom, isCurrentBase } from './types';
import type { ConfigBase, FieldError, Overview, Review, Tab } from './types';

type Feedback = { error?: boolean; warning?: boolean; text: string };
type State = {
  tab: Tab; edited: Draft | null; omissions: DraftOmission[]; acknowledged: boolean;
  committed: ConfigBase | null; staleBase: ConfigBase | null; review: Review | null; reauthIncomplete: boolean;
  message: Feedback | null; errors: FieldError[];
};
type Action =
  | { type: 'tab'; tab: Tab }
  | { type: 'edit'; draft: Draft }
  | { type: 'recover'; recovered: RecoveredDraft; latest: Draft; message: Feedback }
  | { type: 'acknowledge' }
  | { type: 'discard' }
  | { type: 'review'; review: Review | null }
  | { type: 'adoptSecret'; name: string; value: string | null }
  | { type: 'reauthIncomplete' }
  | { type: 'publish'; committed: ConfigBase; message: Feedback; errors: FieldError[] }
  | { type: 'strip'; review: Extract<Review, { kind: 'strip' }>; draft: Draft; message: Feedback }
  | { type: 'stale'; base: ConfigBase; message: Feedback }
  | { type: 'feedback'; message: Feedback | null; errors?: FieldError[] };

const initialState: State = {
  tab: 'effective', edited: null, omissions: [], acknowledged: true,
  committed: null, staleBase: null, review: null, reauthIncomplete: false, message: null, errors: [],
};

function reducer(state: State, action: Action): State {
  switch (action.type) {
    case 'tab': return { ...state, tab: action.tab };
    case 'edit': return { ...state, edited: action.draft, message: null, errors: [] };
    case 'recover': {
      if (state.edited) return state;
      const { draft, baseVersion, baseStateRevision, omittedFields } = action.recovered;
      const edited = { ...action.latest, ...draft, baseVersion, baseStateRevision };
      if (draft.env) edited.env = draft.env.map((row, i) => ({ ...row, key: i + 1 }));
      return {
        ...state, edited, tab: 'edit', omissions: omittedFields,
        acknowledged: omittedFields.length === 0, message: action.message,
      };
    }
    case 'acknowledge': return { ...state, acknowledged: true };
    case 'discard': return { ...state, edited: null, omissions: [], acknowledged: true, message: null, errors: [], staleBase: null };
    case 'review': return { ...state, review: action.review, reauthIncomplete: false };
    case 'adoptSecret': {
      if (state.review?.kind !== 'adopt') return state;
      const secrets = { ...state.review.secrets, [action.name]: action.value ?? '' };
      if (action.value === null) delete secrets[action.name];
      return { ...state, review: { ...state.review, secrets } };
    }
    case 'reauthIncomplete': return { ...state, reauthIncomplete: true };
    case 'publish': return {
      ...state, edited: null, omissions: [], acknowledged: true, review: null, reauthIncomplete: false, staleBase: null,
      committed: action.committed, message: action.message, errors: action.errors,
    };
    case 'strip': {
      if (state.review !== action.review || state.edited !== action.review.edited) return state;
      return {
        ...state, edited: action.draft, tab: 'edit', omissions: [], acknowledged: true, review: null,
        reauthIncomplete: false, message: action.message, errors: [],
      };
    }
    case 'stale': return { ...state, staleBase: action.base, review: null, message: action.message, errors: [] };
    case 'feedback': return { ...state, message: action.message, errors: action.errors ?? state.errors };
  }
}

const omissionKeys: Record<DraftOmission, MessageKey> = {
  workspace: 'deviceConfig.field.workspace', allowedRoots: 'deviceConfig.field.allowedRoots', denyNames: 'deviceConfig.field.denyNames',
  denyPaths: 'deviceConfig.field.denyPaths', readonlyPaths: 'deviceConfig.field.readonlyPaths', engine: 'deviceConfig.engine',
  ignoreFiles: 'deviceConfig.recoveryIgnoreFiles', ignoreRules: 'deviceConfig.recoveryIgnoreRules', shell: 'deviceConfig.field.shell',
  loginEnv: 'deviceConfig.field.loginEnv', env: 'deviceConfig.field.env', envName: 'deviceConfig.envName', envValue: 'deviceConfig.envValue',
};

export function clearRecovery() {
  try { clearDeviceDraft(); } catch { /* Only resumable, sanitized draft fields are stored. */ }
}

// Compare the editable state before payload conversion drops unfinished rows or explicit empty-value choices.
function matchesBaseline(draft: Draft, base: Draft) {
  return draft.baseVersion === base.baseVersion && draft.baseStateRevision === base.baseStateRevision &&
    draft.workspace === base.workspace && draft.allowedRoots === base.allowedRoots && draft.denyNames === base.denyNames &&
    draft.denyPaths === base.denyPaths && draft.readonlyPaths === base.readonlyPaths && draft.engine === base.engine &&
    draft.shell === base.shell && draft.loginEnv === base.loginEnv &&
    draft.ignoreFiles.length === base.ignoreFiles.length &&
    draft.ignoreFiles.every((file, i) => file.root === base.ignoreFiles[i].root && file.file === base.ignoreFiles[i].file) &&
    draft.ignoreRules.length === base.ignoreRules.length &&
    draft.ignoreRules.every((rule, i) => rule.path === base.ignoreRules[i].path && rule.mode === base.ignoreRules[i].mode) &&
    draft.env.length === base.env.length && draft.env.every((row, i) => {
      const original = base.env[i];
      return row.name === original.name && row.mode === original.mode && row.value === original.value &&
        row.fromVersion === original.fromVersion && row.requiresValue === original.requiresValue;
    });
}

export function useConfigDraft({ overview, audit, userId, id, busy }: { overview?: Overview; audit: boolean; userId: string; id: string; busy: boolean }) {
  const { t } = useI18n();
  const [state, dispatch] = useReducer(reducer, initialState);
  const suppressUnload = useRef(false);
  const recoveryAttempted = useRef(false);
  const { committed, staleBase } = state;
  const waitingForCommit = Boolean(committed && (!overview ||
    overview.stateRevision < committed.stateRevision || overview.desiredVersion < committed.expectedVersion));
  const refreshNeeded = waitingForCommit || Boolean(overview && staleBase && isCurrentBase(staleBase, overview));
  const latest = useMemo(() => {
    if (audit || !overview || refreshNeeded) return null;
    const base = configBase(overview);
    if (overview.desired) return draftFrom(overview.desired.config, base, overview.desired.envMeta);
    return overview.reported ? draftFrom(overview.reported, base) : null;
  }, [audit, overview, refreshNeeded]);
  const dirty = state.edited !== null;
  const draft = state.edited ?? latest;
  const conflict = Boolean(state.edited && overview && (refreshNeeded || draftConflicts(state.edited, overview)));
  const hasAdoptInput = state.review?.kind === 'adopt' && Object.keys(state.review.secrets).length > 0;
  const unsaved = !audit && (dirty || hasAdoptInput);
  const blocker = useBlocker(({ currentLocation, nextLocation }) => (busy || unsaved) && currentLocation.pathname !== nextLocation.pathname);
  useEffect(() => {
    if (busy && blocker.state === 'blocked') blocker.reset();
  }, [busy, blocker]);
  const generation = overview?.generation;
  const recoveryFields = state.omissions.map(field => t(omissionKeys[field])).join(', ');

  function edit(next: Draft) {
    clearRecovery();
    dispatch(latest && matchesBaseline(next, latest) ? { type: 'discard' } : { type: 'edit', draft: next });
  }

  useEffect(() => {
    if (!latest || !userId || !generation || recoveryAttempted.current) return;
    recoveryAttempted.current = true;
    try {
      const recovered = takeDeviceDraft(userId, id, generation);
      if (recovered) dispatch({ type: 'recover', recovered, latest, message: { warning: true, text: t('deviceConfig.recovered') } });
    } catch {
      dispatch({ type: 'feedback', message: { error: true, text: t('deviceConfig.recoveryReadFailed') } });
    }
  }, [latest, id, generation, userId, t]);

  useEffect(() => {
    if (!unsaved) return;
    const unregister = registerReauthNavigationGuard(() => {
      if (!draft || !userId || !generation) throw new Error(t('deviceConfig.recoverySaveFailed'));
      let omissions: DraftOmission[];
      try { omissions = saveDeviceDraft(userId, id, generation, draft); }
      catch { throw new Error(t('deviceConfig.recoverySaveFailed')); }
      const lost = new Set(omissions);
      if (hasAdoptInput) lost.add('envValue');
      if (lost.size && !window.confirm(t('deviceConfig.recoveryConfirm', { fields: Array.from(lost, key => t(omissionKeys[key])).join(', ') }))) {
        clearRecovery();
        throw new Error(t('deviceConfig.recoveryCancelled'));
      }
      suppressUnload.current = true;
      return () => { suppressUnload.current = false; };
    });
    const warn = (event: BeforeUnloadEvent) => {
      if (suppressUnload.current) {
        suppressUnload.current = false;
        return;
      }
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', warn);
    return () => {
      unregister();
      window.removeEventListener('beforeunload', warn);
    };
  }, [unsaved, draft, hasAdoptInput, id, generation, userId, t]);

  return { state, dispatch, draft, edit, dirty, conflict, refreshNeeded, waitingForCommit, recoveryFields, blocker };
}
