import type { Escalation } from '@/lib/api';
import type { Draft, EnvMeta } from '@/lib/device-config-draft';

type EnvReport = { ref?: string; set?: boolean };
type SearchConfig = { engine?: string; ignore_files?: { root: string; file: string }[] | null; ignore_rules?: { path: string; mode: string }[] | null };
export type FileRestrictions = { deny_names: string[] | null; deny_paths: string[] | null; readonly_paths: string[] | null };
type FilesConfig = FileRestrictions & { allowed_roots: string[] | null };
export type Reported = {
  workspace: string; files: FilesConfig; search: SearchConfig;
  terminal: { shell: string; login_env: boolean; env: Record<string, EnvReport> };
};
export type Change = { field: string; op: 'add' | 'remove' | 'change'; before?: unknown; after?: unknown };
export type FieldError = { field: string; code: string; message?: string; detail?: string };
export type { Escalation };
export type VersionMeta = {
  version: number; source: string; sourceVersion?: number; createdBy: string; createdByName?: string; createdAt: string;
  config: Reported; envMeta: Record<string, EnvMeta>; unsupportedFields: string[]; missingFields: string[];
};
export type Shell = { path: string; family: string; source: string; auto?: boolean; supported: boolean; allowed: boolean };
type Restrictions = FileRestrictions & {
  root_boundaries: string[] | null; deny_tools: string[] | null; shells: string[] | null;
};
export type Overview = {
  deviceId: string; ownerUserId?: string; ownerDisplayName?: string;
  generation: string; online: boolean; platform?: string; status: string; stateRevision: number;
  desiredVersion: number; appliedVersion: number; reportedVersion: number; managedState: string; reportedAt?: string;
  degraded?: { code: string; message?: string; errors?: FieldError[] };
  startupConfig: Reported | null; startupDiff: Change[];
  fallbacks: { field: string; reason: string; configured: string; effective: string }[];
  attempt?: { version: number; state: string; at?: string; error?: { result: string; errors?: FieldError[]; message?: string } };
  isolatedPaths: string[]; reported: Reported | null; desired: VersionMeta | null; pendingChanges: Change[];
  localRestrictions: Restrictions | null; localRestrictionsSet: boolean;
  capabilities: { configSchema: number; managedFields: { name: string }[]; shells: Shell[] } | null;
  canRead: boolean; canEdit: boolean; canQueue: boolean; requiresOnline: boolean;
};
export type VersionRow = {
  version: number; source: string; sourceVersion?: number; createdBy: string; createdByName?: string; createdAt: string;
  desired: boolean; applied: boolean; changes: Change[];
};
export type Outcome = { version: number; stateRevision: number; status: string; result?: string; errors?: FieldError[]; message?: string; staleSessions?: number };
export type Plan = { valid: boolean; fields: FieldError[]; unsupportedFields: string[]; missingFields: string[]; escalations: Escalation[]; changes: Change[]; matchesDesired: boolean };
type EditPayload = {
  workspace: string; files: FilesConfig; search: SearchConfig;
  terminal: { shell: string; login_env: boolean | null; env: Record<string, { value?: string | null; keep?: boolean; fromVersion?: number }> };
};
export type StripResult = { config: EditPayload; removed: string[]; envMeta: Record<string, EnvMeta> };
export type Tab = 'effective' | 'edit' | 'history';
export type ConfigBase = { expectedVersion: number; stateRevision: number };
export type Review = { base: ConfigBase } & (
  | { kind: 'publish'; plan: Plan; config: EditPayload }
  | { kind: 'rollback'; version: number; plan: Plan }
  | { kind: 'adopt'; names: string[]; plan: Plan; secrets: Record<string, string> }
  | { kind: 'strip'; version: number; fields: string[]; edited: Draft | null }
);

const joinLines = (items: string[] | null) => items?.join('\n') ?? '';
const splitLines = (value: string) => value.split('\n').map(line => line.trim()).filter(Boolean);

function envMetaFor(meta: Record<string, EnvMeta> | undefined, name: string) {
  return meta && Object.hasOwn(meta, name) ? meta[name] : undefined;
}

export function configBase(data: Pick<Overview, 'desiredVersion' | 'stateRevision'>): ConfigBase {
  return { expectedVersion: data.desiredVersion, stateRevision: data.stateRevision };
}

export function isCurrentBase(base: ConfigBase, overview: Pick<Overview, 'desiredVersion' | 'stateRevision'>) {
  return base.expectedVersion === overview.desiredVersion && base.stateRevision === overview.stateRevision;
}

export function draftConflicts(draft: Pick<Draft, 'baseVersion' | 'baseStateRevision'>, overview: Pick<Overview, 'desiredVersion' | 'stateRevision'>) {
  return draft.baseVersion !== overview.desiredVersion || draft.baseStateRevision !== overview.stateRevision;
}

export function draftFrom(source: Reported, base: ConfigBase, meta?: Record<string, EnvMeta>): Draft {
  return {
    baseVersion: base.expectedVersion, baseStateRevision: base.stateRevision,
    workspace: source.workspace, allowedRoots: joinLines(source.files.allowed_roots), denyNames: joinLines(source.files.deny_names),
    denyPaths: joinLines(source.files.deny_paths), readonlyPaths: joinLines(source.files.readonly_paths),
    engine: source.search.engine || 'auto',
    ignoreFiles: source.search.ignore_files ?? [],
    ignoreRules: source.search.ignore_rules ?? [],
    shell: source.terminal.shell, loginEnv: source.terminal.login_env,
    env: Object.entries(source.terminal.env).sort(([a], [b]) => a.localeCompare(b)).map(([name, env], index) => ({
      key: index + 1, name, mode: !env.ref && meta ? 'keep' : 'value', fromVersion: 0,
      value: env.ref ?? '', hashed: !env.ref, requiresValue: !env.ref && !meta, meta: envMetaFor(meta, name),
    })),
  };
}

export function toPayload(draft: Draft): EditPayload {
  const env: EditPayload['terminal']['env'] = Object.create(null);
  for (const row of draft.env) {
    const name = row.name.trim();
    if (!name) continue;
    env[name] = row.mode === 'keep' ? { keep: true } : row.mode === 'from' ? { fromVersion: row.fromVersion } : { value: row.value };
  }
  return {
    workspace: draft.workspace.trim(),
    files: { allowed_roots: splitLines(draft.allowedRoots), deny_names: splitLines(draft.denyNames), deny_paths: splitLines(draft.denyPaths), readonly_paths: splitLines(draft.readonlyPaths) },
    search: { engine: draft.engine, ignore_files: draft.ignoreFiles, ignore_rules: draft.ignoreRules },
    terminal: { shell: draft.shell, login_env: draft.loginEnv, env },
  };
}

export function draftFromEdit(edit: EditPayload, base: ConfigBase, meta: Record<string, EnvMeta>): Draft {
  const draft = draftFrom({
    workspace: edit.workspace, files: edit.files, search: edit.search,
    terminal: { shell: edit.terminal.shell, login_env: edit.terminal.login_env ?? true, env: {} },
  }, base);
  return {
    ...draft,
    env: Object.entries(edit.terminal.env).map(([name, entry], index) => ({
      key: index + 1, name, mode: entry.fromVersion ? 'from' : entry.keep ? 'keep' : 'value', value: entry.value ?? '',
      fromVersion: entry.fromVersion ?? 0, hashed: Boolean(entry.fromVersion || entry.keep), meta: envMetaFor(meta, name), requiresValue: false,
    })),
  };
}
