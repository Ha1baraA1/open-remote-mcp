import { useId, useLayoutEffect, useState } from 'react';

import { HelpTip } from '@/components/overlays/help-tip';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import type { ApprovalDefaults } from '@/lib/approval';
import { useI18n } from '@/lib/i18n';
import { changeMode, previewRule, sameRule, type AppliedRule, type Rule, type TimeoutAction, type ToolEdit } from '@/lib/policy-rules';

export type ModelSummary = { configured: boolean; model: string };

const outboundFields: Record<string, string> = {
  read_file: 'path, start_line, end_line, tail_lines, include_total_lines, line_numbers, allow_lossy',
  read_image: 'path, max_dimension',
  get_file_info: 'path',
  list_directory: 'path, depth, max_entries, include_ignored',
  search_files: 'path, pattern, exclude, max_results, include_ignored',
  search_content: 'path, pattern, glob, context_lines, max_results, include_ignored',
  move_file: 'source, destination, create_parents',
  write_file: 'path, condition (if_absent / if_revision), content, mode',
  edit_file: 'path, condition (if_revision), old_text, new_text / start_line, end_line, expected_start_prefix, expected_end_prefix, new_text / edits[]',
  run_command: 'command, cwd, stdin, env, timeout_seconds',
  session_list: '{}',
  session_start: 'name, cwd, env',
  session_read: 'name, lines',
  session_kill: 'name',
};

export function supportsAuto(tool: string) {
  return Object.hasOwn(outboundFields, tool) || tool.startsWith('cap.');
}

export function needsApproval(rule: Rule) {
  return rule.mode === 'ask' || rule.mode === 'auto';
}

function modelLabel(upstream: ModelSummary | null, t: ReturnType<typeof useI18n>['t']) {
  if (upstream === null) return t('policies.accountModels');
  return upstream.configured ? t('policies.model', { model: upstream.model }) : t('policies.noModel');
}

export function ModelDisclosure({ upstream, edits }: { upstream: ModelSummary | null; edits: ToolEdit[] }) {
  const { t } = useI18n();
  const tools = edits.filter(({ rule, cell }) => previewRule(rule, cell, false).mode === 'auto').map(edit => edit.tool);
  if (!tools.length) return null;
  return (
    <div className="policy-disclosure">
      <strong>{modelLabel(upstream, t)}</strong>
      <p className="hint">{t('policies.modelFallback')}</p>
      {tools.some(tool => tool === 'write_file' || tool === 'edit_file' || tool === 'run_command') &&
        <Notice warning>{t('policies.privateCode')}</Notice>}
      <details className="disclosure">
        <summary>{t('policies.sentFields', { count: tools.length })}</summary>
        <p className="hint">{t('policies.outbound')}</p>
        <dl>
          {tools.map(tool => (
            <div key={tool}>
              <dt><code>{tool}</code></dt>
              <dd><code>{outboundFields[tool] ?? t('policies.capabilityOutboundFields')}</code></dd>
            </div>
          ))}
        </dl>
        {tools.some(tool => tool === 'write_file' || tool === 'edit_file') && <p className="hint">{t('policies.fileConditionHint')}</p>}
        {tools.some(tool => tool === 'run_command' || tool === 'session_start') && <p className="hint">{t('policies.envHint')}</p>}
      </details>
    </div>
  );
}

export function ApprovalSummary(props: {
  edit: ToolEdit;
  applied: AppliedRule;
} & ({ view: 'tip'; upstream: ModelSummary | null } | { view: 'preview' | 'changes' })) {
  const { t } = useI18n();
  const { edit, applied, view } = props;
  const { rule, cell, global } = edit;
  const compare = view === 'changes';
  const active = needsApproval(applied);
  if (!active && !compare) return null;
  function duration(field: keyof ApprovalDefaults) {
    const changed = compare && rule[field] !== cell.explicit[field];
    if (compare && !changed && !active) return null;
    const key = field === 'syncHumanTimeoutSeconds' ? 'policies.syncValue' : 'policies.asyncValue';
    function label(setting: Rule, value: AppliedRule) {
      const source = setting[field] !== null
        ? t(cell.scope === '*' ? 'policies.globalDefault' : 'policies.deviceValue')
        : t(cell.scope !== '*' && global[field] !== null ? 'policies.globalDefault' : 'policies.instanceDefault');
      return t(key, { seconds: value[field], source });
    }
    const next = active ? label(rule, applied) : t('policies.restore');
    return changed && (needsApproval(cell.effective) || cell.explicit[field] !== null)
      ? `${label(cell.explicit, cell.effective)} → ${next}`
      : next;
  }
  const times = [duration('syncHumanTimeoutSeconds'), duration('asyncHumanTimeoutSeconds')].filter(Boolean).join(' · ');
  // Review the configured expiry action even if the Agent currently forces human approval.
  const action = compare ? previewRule(rule, cell, false).onTimeout : applied.onTimeout;
  const previous = compare && action ? previewRule(cell.explicit, cell, false).onTimeout : undefined;
  if (view === 'tip') {
    const expiry = applied.mode === 'ask' ? t('policies.expiresWithoutRunning')
      : action && t(action === 'allow' ? 'policies.expiresAllow' : 'policies.expiresDeny');
    const summary = expiry ? `${times} · ${expiry}` : times;
    const content = applied.mode === 'auto' && cell.scope !== '*'
      ? `${modelLabel(props.upstream, t)}\n${summary}` : summary;
    return <HelpTip label={t('policies.approvalDetails', { target: `${cell.scope} · ${edit.tool}` })} content={content} />;
  }
  const forced = compare && cell.agentAsk && applied.mode === 'ask';
  if (!times && !action && !forced) return null;
  return (
    <span className="policy-approval-summary">
      {times}
      {action && (
        <>{times && ' · '}{forced && <>{t('policies.explicitMode')} · </>}{previous && previous !== action && <>{t(previous === 'allow' ? 'policies.expiresAllow' : 'policies.expiresDeny')} → </>}
          {action === 'allow'
            ? <strong className="policy-expiry-allow">{t('policies.expiresAllow')}</strong>
            : t('policies.expiresDeny')}
        </>
      )}
      {forced && <> · <span title={t('policies.agentAskTooltip')}>{t('policies.agentAsk')}</span></>}
      {applied.mode === 'ask' && <> · {t('policies.expiresWithoutRunning')}</>}
    </span>
  );
}

type Deadline = 'keep' | 'inherit' | '' | number;

function DeadlineField({ group, field, value, onChange }: {
  group: boolean;
  field: keyof ApprovalDefaults;
  value: Deadline;
  onChange: (value: Deadline) => void;
}) {
  const { t } = useI18n();
  const id = useId();
  const sync = field === 'syncHumanTimeoutSeconds';
  const entry = value !== 'keep' && value !== 'inherit';
  return (
    <div className="field">
      <label htmlFor={id}>{t(sync ? 'policies.syncDeadline' : 'policies.asyncDeadline')}</label>
      {group && (
        <select id={id} value={entry ? '' : value} onChange={event => {
          const choice = event.currentTarget.value;
          if (choice === 'keep' || choice === 'inherit' || choice === '') onChange(choice);
        }}>
          <option value="keep">{t('policies.keep')}</option>
          <option value="inherit">{t('policies.restore')}</option>
          <option value="">{t('policies.setDeadline')}</option>
        </select>
      )}
      {entry && (
        <input id={group ? undefined : id} name={field} type="number" min={1} max={sync ? 90 : 86400}
          aria-label={t(sync ? 'policies.syncDeadline' : 'policies.asyncDeadline')}
          placeholder={group ? undefined : t('policies.inherit')}
          required={group} value={value} onChange={({ currentTarget }) => onChange(currentTarget.value === '' ? '' : currentTarget.valueAsNumber)} />
      )}
    </div>
  );
}

function deadline(value: Deadline, current: number | null) {
  if (value === 'keep') return current;
  return value === '' || value === 'inherit' ? null : value;
}

export type SkippedTool = {
  tool: string;
  reason: 'policies.reviewSkippedAgentDisabled' | 'policies.reviewSkippedGlobalDeny'
    | 'policies.unsupportedCapability' | 'policies.autoBlocked';
};

export function PolicyEditor({ title, edits, group, upstream, stale, onApply, onClose, onDirtyChange }: {
  title: string;
  edits: ToolEdit[];
  group: boolean;
  upstream: ModelSummary | null;
  stale: boolean;
  onApply: (edits: ToolEdit[], skipped: SkippedTool[]) => void;
  onClose: () => void;
  onDirtyChange: (dirty: boolean) => void;
}) {
  const { t } = useI18n();
  const id = useId();
  const first = edits[0];
  const [mode, setMode] = useState<Rule['mode'] | 'keep'>(group ? 'keep' : first.rule.mode);
  const [sync, setSync] = useState<Deadline>(group ? 'keep' : first.rule.syncHumanTimeoutSeconds ?? '');
  const [asyncSeconds, setAsync] = useState<Deadline>(group ? 'keep' : first.rule.asyncHumanTimeoutSeconds ?? '');
  const [action, setAction] = useState<TimeoutAction | 'keep'>(group ? 'keep' : first.rule.onTimeout ?? 'deny');
  const [confirmed, setConfirmed] = useState(false);
  const skipped: SkippedTool[] = [];
  const next: ToolEdit[] = [];
  for (const edit of edits) {
    const { cell, tool } = edit;
    const reason = cell.unsupported ? 'policies.unsupportedCapability'
      : cell.agentDisabled ? 'policies.reviewSkippedAgentDisabled'
      : cell.inherited.mode === 'deny' && (mode === 'allow' || mode === 'ask' || mode === 'auto') ? 'policies.reviewSkippedGlobalDeny'
      : mode === 'auto' && !supportsAuto(tool) ? 'policies.autoBlocked' : null;
    if (reason) {
      skipped.push({ tool, reason });
      continue;
    }
    const rule = mode === 'keep' || mode === edit.rule.mode ? edit.rule : changeMode(edit.rule, mode, cell.inherited);
    const clearDormant = !group && rule.mode === '' && edit.rule.mode === '' && sync === '' && asyncSeconds === '';
    const times = (needsApproval(previewRule(rule, cell)) && rule.mode !== 'allow') || clearDormant ? {
      syncHumanTimeoutSeconds: deadline(sync, rule.syncHumanTimeoutSeconds),
      asyncHumanTimeoutSeconds: deadline(asyncSeconds, rule.asyncHumanTimeoutSeconds),
    } : {};
    const updated: Rule = rule.mode === 'auto' && action !== 'keep' ? { ...rule, ...times, onTimeout: action } : { ...rule, ...times };
    next.push({ ...edit, rule: updated });
  }
  const needsConfirmation = next.some(({ rule, cell }) => previewRule(rule, cell, false).onTimeout === 'allow');
  const originals = new Map(edits.map(edit => [edit.tool, edit.rule]));
  const dirty = next.some(edit => !sameRule(edit.rule, originals.get(edit.tool)!));
  useLayoutEffect(() => {
    onDirtyChange(dirty);
    return () => onDirtyChange(false);
  }, [dirty, onDirtyChange]);
  const canStage = !stale && dirty && (!needsConfirmation || confirmed);
  const canChangeMode = edits.some(({ cell }) => !cell.agentDisabled && !cell.unsupported && cell.inherited.mode !== 'deny');
  const canAuto = edits.some(({ cell, tool }) => !cell.agentDisabled && !cell.unsupported && cell.inherited.mode !== 'deny' && supportsAuto(tool));
  const canChangeDeadline = next.some(({ rule, cell }) => rule.mode !== 'allow' && needsApproval(previewRule(rule, cell)));
  const global = first.cell.scope === '*';
  return (
    <ModalDialog open dirty={dirty} onClose={onClose} ariaLabelledBy={id}
      header={<div className="field-label-row">
        <h2 id={id}>{title}</h2>
        <HelpTip label={t('common.helpFor', { title: t('policies.editApproval') })}
          content={t(group ? 'policies.groupDeadlinesHint' : 'policies.deadlinesHint')} side="bottom" />
      </div>}
      footer={<>
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button type="submit" form={id + '-form'} variant="primary" disabled={!canStage}>
          {t('policies.stage')}
        </Button>
      </>}
    >
      <form id={id + '-form'} className="policy-editor" onSubmit={event => {
        event.preventDefault();
        if (canStage) onApply(next, skipped);
      }}>
        {stale && <Notice error>{t('policies.conflictBanner')}</Notice>}
        {!group && (
          <div className="policy-editor-saved">
            <strong>{t('policies.effectiveValue', { mode: t(`policies.${first.cell.effective.mode}`) })}</strong>
            {first.cell.agentAsk && <span>{t('policies.agentAskTooltip')}</span>}
            {first.cell.inherited.mode === 'deny' && <span>{t('policies.reviewSkippedGlobalDeny')}</span>}
            {!supportsAuto(first.tool) && <span>{t('policies.autoBlocked')}</span>}
            {first.cell.summary && <span>{first.cell.summary}</span>}
          </div>
        )}
        <label className="field">{t(global ? 'policies.globalDefault' : 'policies.explicitMode')}
          <select name="mode" value={mode} onChange={event => {
            const value = event.currentTarget.value;
            if (value === 'keep' || value === '' || value === 'allow' || value === 'auto' || value === 'ask' || value === 'deny') {
              setMode(value);
              setConfirmed(false);
            }
          }}>
            {group && <option value="keep">{t('policies.keep')}</option>}
            <option value="">{group ? t(global ? 'policies.restoreDefault' : 'policies.inherit')
              : t(global ? 'policies.defaultValue' : 'policies.reviewInheritValue', { mode: t(`policies.${first.cell.inherited.mode}`) })}</option>
            <option value="allow" disabled={!canChangeMode}>{t('policies.allow')}</option>
            <option value="auto" disabled={!canAuto}>{t('policies.auto')}</option>
            <option value="ask" disabled={!canChangeMode}>{t('policies.ask')}</option>
            <option value="deny">{t('policies.deny')}</option>
          </select>
        </label>
        <ModelDisclosure upstream={upstream} edits={next} />
        {next.some(({ rule }) => rule.mode === 'auto') && (
          <label className="field">{t('policies.onTimeout')}
            <select name="onTimeout" value={action} onChange={event => {
              const value = event.currentTarget.value;
              if (value === 'keep' || value === 'allow' || value === 'deny') setAction(value);
              setConfirmed(false);
            }}>
              {group && <option value="keep">{t('policies.keep')}</option>}
              <option value="deny">{t('policies.timeoutDeny')}</option>
              <option value="allow">{t('policies.timeoutAllow')}</option>
            </select>
          </label>
        )}
        {needsConfirmation && (
          <label className="policy-confirm">
            <input type="checkbox" required checked={confirmed} onChange={event => setConfirmed(event.currentTarget.checked)} />
            {t('policies.confirmAllow')}
          </label>
        )}
        {canChangeDeadline && (
          <div className="policy-deadlines">
            <DeadlineField group={group} field="syncHumanTimeoutSeconds" value={sync} onChange={setSync} />
            <DeadlineField group={group} field="asyncHumanTimeoutSeconds" value={asyncSeconds} onChange={setAsync} />
          </div>
        )}
        {!group && first.rule.mode === '' && mode === '' && !canChangeDeadline && (sync !== '' || asyncSeconds !== '') && (
          <Button onClick={() => { setSync(''); setAsync(''); }}>{t('policies.restore')}</Button>
        )}
        {skipped.length > 0 && (
          <div className="policy-review-section">
            <strong>{t('policies.reviewSkippedHeading', { count: skipped.length })}</strong>
            {skipped.map(item => <div key={item.tool}><code>{item.tool}</code> · {t(item.reason)}</div>)}
          </div>
        )}
        {next.length > 0 && <div className="policy-review-section">
          <strong>{t('policies.previewEffective', { count: next.length })}</strong>
          <ul className="policy-review-list">
            {next.map(edit => {
              const applied = previewRule(edit.rule, edit.cell);
              return (
                <li key={edit.tool} className="policy-review-item">
                  <code>{edit.tool}</code>
                  <span>{sameRule(edit.rule, originals.get(edit.tool)!) && t('policies.unchanged')} <strong>{t(`policies.${applied.mode}`)}</strong></span>
                  <ApprovalSummary edit={edit} applied={applied} view="preview" />
                  {edit.cell.agentAsk && <span className="hint">{t('policies.agentAskTooltip')}</span>}
                </li>
              );
            })}
          </ul>
        </div>}
      </form>
    </ModalDialog>
  );
}
