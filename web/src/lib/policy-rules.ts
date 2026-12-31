import type { ApprovalDefaults } from '@/lib/approval';

export type TimeoutAction = 'allow' | 'deny';
export type Mode = 'allow' | 'auto' | 'ask' | 'deny';
type PolicyAction = { mode: 'auto'; onTimeout: TimeoutAction } | { mode: Exclude<Mode, 'auto'>; onTimeout?: never };
export type Rule = (PolicyAction | { mode: ''; onTimeout?: never }) & {
  [K in keyof ApprovalDefaults]: number | null;
};
export type AppliedRule = PolicyAction & ApprovalDefaults;
export type PolicyCell = {
  scope: string;
  summary?: string;
  explicit: Rule;
  inherited: AppliedRule;
  effective: AppliedRule;
  revision: string;
  agentDisabled: boolean;
  agentAsk: boolean;
  unsupported?: boolean;
};
export type ToolEdit = { tool: string; cell: PolicyCell; global: Rule; rule: Rule };

export function modelCoverage(groups: readonly { tools: readonly { cells: readonly PolicyCell[] }[] }[]) {
  const devices = new Set<string>();
  let rules = 0;
  for (const group of groups) {
    for (const tool of group.tools) {
      for (const cell of tool.cells) {
        if (cell.scope === '*' || cell.unsupported || cell.effective.mode !== 'auto') continue;
        devices.add(cell.scope);
        rules++;
      }
    }
  }
  return { devices: devices.size, rules };
}

export function hasOverride(rule: Rule) {
  return rule.mode !== '' || rule.syncHumanTimeoutSeconds !== null || rule.asyncHumanTimeoutSeconds !== null;
}

export function sameRule(a: Rule, b: Rule) {
  return a.mode === b.mode && a.onTimeout === b.onTimeout
    && a.syncHumanTimeoutSeconds === b.syncHumanTimeoutSeconds && a.asyncHumanTimeoutSeconds === b.asyncHumanTimeoutSeconds;
}

export type PolicyFilter = 'all' | 'configured' | 'different' | 'restricted' | 'auto';

export function matchesPolicy(cell: PolicyCell, filter: PolicyFilter) {
  if (cell.unsupported) return false;
  switch (filter) {
    case 'all': return true;
    case 'configured': return hasOverride(cell.explicit);
    case 'different': return !sameRule(cell.effective, cell.inherited);
    case 'restricted': return cell.agentAsk || cell.agentDisabled;
    case 'auto': return cell.effective.mode === 'auto';
  }
}

export function policyChanged(saved: PolicyCell, current: PolicyCell) {
  return current.revision !== saved.revision || current.summary !== saved.summary || current.unsupported !== saved.unsupported
    || current.agentDisabled !== saved.agentDisabled || current.agentAsk !== saved.agentAsk;
}

export function changeMode(rule: Rule, mode: Rule['mode'], inherited: AppliedRule): Rule {
  const clear = mode === 'allow' || mode === 'deny' || (!mode && (inherited.mode === 'allow' || inherited.mode === 'deny'));
  const times = {
    syncHumanTimeoutSeconds: clear ? null : rule.syncHumanTimeoutSeconds,
    asyncHumanTimeoutSeconds: clear ? null : rule.asyncHumanTimeoutSeconds,
  };
  return mode === 'auto'
    ? { mode, onTimeout: rule.mode === 'auto' ? rule.onTimeout : 'deny', ...times }
    : { mode, ...times };
}

// Only preview unsaved changes. Saved cells use the server's effective projection.
export function previewRule(rule: Rule, cell: PolicyCell, includeHost = true): AppliedRule {
  const { inherited } = cell;
  const times = {
    syncHumanTimeoutSeconds: rule.syncHumanTimeoutSeconds ?? inherited.syncHumanTimeoutSeconds,
    asyncHumanTimeoutSeconds: rule.asyncHumanTimeoutSeconds ?? inherited.asyncHumanTimeoutSeconds,
  };
  const action = rule.mode === '' ? inherited : rule;
  if (inherited.mode === 'deny' || action.mode === 'deny' || (includeHost && cell.agentDisabled)) return { mode: 'deny', ...times };
  if (includeHost && cell.agentAsk) return { mode: 'ask', ...times };
  return action.mode === 'auto' ? { mode: 'auto', onTimeout: action.onTimeout, ...times } : { mode: action.mode, ...times };
}

const ranks = { allow: 0, auto: 1, ask: 2, deny: 3 };

export function loosensPolicy({ cell, rule }: ToolEdit) {
  const before = previewRule(cell.explicit, cell, false);
  const after = previewRule(rule, cell, false);
  return ranks[after.mode] < ranks[before.mode]
    || (before.mode === 'auto' && after.mode === 'auto' && after.onTimeout === 'allow'
      && (before.onTimeout === 'deny' || after.syncHumanTimeoutSeconds < before.syncHumanTimeoutSeconds
        || after.asyncHumanTimeoutSeconds < before.asyncHumanTimeoutSeconds));
}

export function policyPayload({ tool, cell, rule }: ToolEdit) {
  return { tool, ...rule, expectedRevision: cell.revision };
}
