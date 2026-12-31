import { FlaskConical, Plus } from 'lucide-react';
import { useId, useState, type ReactElement } from 'react';

import { ConfirmDialog, discardConfirmation, type Confirmation } from '@/components/overlays/confirm-dialog';
import { HelpTip } from '@/components/overlays/help-tip';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { useI18n } from '@/lib/i18n';
import type { Proposal, Providers, SavedProvider } from './approval-upstreams';

export type RuleSet = { id: string; name: string; instructions: string };
export type RuleSetInput = Omit<RuleSet, 'id'> & { id?: string };
export const ruleSetLimit = 32;

export function invalidName(name: string) {
  return Array.from(name).length > 80 || /\p{Cc}/u.test(name);
}

function RuleUsage({ providers }: { providers: SavedProvider[] }) {
  const { t } = useI18n();
  return (
    <div className="upstream-rule-usage">
      {providers.length === 0 ? t('upstreams.unused') : providers.map(item => (
        <span className={item.active ? 'badge success' : 'badge'} key={item.id}>
          {item.name}{item.active && ' · ' + t('upstreams.active')}
        </span>
      ))}
    </div>
  );
}

export function RuleSetList({ data, busy, onEdit, onDelete }: {
  data: Providers;
  busy: boolean;
  onEdit: (initial: RuleSet | null) => void;
  onDelete: (item: RuleSet) => void;
}) {
  const { t } = useI18n();
  const full = data.ruleSets.length >= ruleSetLimit;
  return (
    <details className="upstream-rules">
      <summary>{t('upstreams.ruleSets', { count: data.ruleSets.length })}</summary>
      <div className="actions">
        <Button disabled={busy || full} onClick={() => onEdit(null)}>
          <Plus className="icon" aria-hidden="true" />{t('upstreams.addRuleSet')}
        </Button>
        <HelpTip label={t('common.helpFor', { title: t('upstreams.rules') })} content={t('upstreams.ruleHint')} />
        {full && <span className="hint">{t('upstreams.ruleLimit')}</span>}
      </div>
      {data.ruleSets.map(item => {
        const refs = data.items.filter(provider => provider.ruleSetId === item.id);
        return (
          <section className="upstream-rule-row" aria-label={item.name} key={item.id}>
            <div>
              <strong>{item.name}</strong>
              <RuleUsage providers={refs} />
            </div>
            <div className="actions">
              <Button disabled={busy} onClick={() => onEdit(item)}>{t('common.edit')}</Button>
              <Button className="danger" disabled={busy || refs.length > 0} onClick={() => onDelete(item)}>{t('common.delete')}</Button>
              {refs.length > 0 && <HelpTip label={t('upstreams.inUse')} content={t('upstreams.unlink')} />}
            </div>
          </section>
        );
      })}
    </details>
  );
}

export function RuleSetEditor({ initial, data, inline, stale, busy, feedback, clearError, onClose, onSave, targets, onTest }: {
  initial: RuleSet | null;
  data: Providers;
  inline: boolean;
  stale: boolean;
  busy: boolean;
  feedback: ReactElement;
  clearError: () => void;
  onClose: () => void;
  onSave: (input: RuleSetInput, confirmed: boolean) => void;
  targets: Proposal[];
  onTest: (target: Proposal, instructions: string) => void;
}) {
  const { t } = useI18n();
  const title = useId();
  const form = useId();
  const [name, setName] = useState(initial?.name ?? '');
  const [text, setText] = useState(initial?.instructions ?? t('upstreams.example'));
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);
  const refs = initial ? data.items.filter(item => item.ruleSetId === initial.id) : [];
  const [target, setTarget] = useState(() => {
    const preferred = refs.find(item => item.active) ?? refs[0] ?? data.items.find(item => item.active);
    return targets.find(item => item.save.id === preferred?.id) ?? targets[0];
  });
  const instructions = text.trim();
  const length = Array.from(instructions).length;
  const invalid = length === 0 || length > 2000 || /(?![\n\r\t])\p{Cc}/u.test(instructions);
  const cleanName = name.trim();
  const badName = invalidName(cleanName);
  const duplicate = data.ruleSets.some(rule => rule.name === cleanName && rule.id !== initial?.id);
  const dirty = initial ? cleanName !== initial.name || instructions !== initial.instructions
    : cleanName !== '' || text !== t('upstreams.example');
  const disabled = busy || stale || invalid;
  const cannotSave = disabled || !dirty || !cleanName || badName || duplicate;

  function close() {
    if (dirty) setConfirmation(discardConfirmation(t, onClose));
    else onClose();
  }

  return <>
    <ModalDialog open wide busy={busy} dirty={dirty} protectDraft onClose={close} ariaLabelledBy={title}
      header={<h2 id={title}>{t(initial ? 'upstreams.editRuleSet' : 'upstreams.addRuleSet')}</h2>}
      footer={<>
        <Button disabled={busy} onClick={close}>{t('common.cancel')}</Button>
        <Button type="submit" form={form} disabled={cannotSave} variant="primary">
          {t(busy ? 'common.saving' : inline ? 'upstreams.saveAndSelect' : 'common.save')}
        </Button>
      </>}>
      <form id={form} className="upstream-editor" onChange={clearError} onSubmit={event => {
        event.preventDefault();
        if (cannotSave) return;
        const input = { id: initial?.id, name: cleanName, instructions };
        if (!refs.length) return onSave(input, false);
        setConfirmation({
          title: t('upstreams.updateRuleSet', { name: cleanName }),
          body: <>{t('upstreams.affects')}<RuleUsage providers={refs} /></>,
          action: t('common.save'), onAccept: () => onSave(input, true),
        });
      }}>
        <label className="field">
          {t('upstreams.ruleName')}
          <input name="ruleName" data-autofocus="true" required disabled={busy} value={name}
            aria-invalid={badName || duplicate} onChange={event => setName(event.currentTarget.value)} />
        </label>
        {(badName || duplicate) &&
          <Notice error>{t(duplicate ? 'upstreams.duplicateRule' : 'upstreams.invalidName')}</Notice>}
        <div className="field">
          <div className="field-label-row">
            <label htmlFor={form + '-rules'}>{t('upstreams.instructions')}</label>
            <HelpTip label={t('common.helpFor', { title: t('upstreams.rules') })} content={t('upstreams.ruleHint')} />
            <span className={invalid ? 'field-count over-limit' : 'field-count'}>{length} / 2000</span>
          </div>
          <textarea id={form + '-rules'} name="instructions" rows={6} required disabled={busy} value={text}
            aria-invalid={invalid} onChange={event => setText(event.currentTarget.value)} />
          {invalid && <Notice error>{t('upstreams.invalidInstructions')}</Notice>}
        </div>
        {initial && <div className="field">
          {t('upstreams.affects')}
          <RuleUsage providers={refs} />
        </div>}
        <div className="upstream-rule-test">
          {inline ? <div className="field">
            {target ? t('upstreams.testDraft', { name: target.save.name }) : t('upstreams.incompleteDraft')}
          </div> : <label className="field">
            {t('upstreams.testProvider')}
            <select name="testProvider" disabled={busy || stale || !target} value={target?.save.id ?? ''}
              onChange={event => setTarget(targets[event.currentTarget.selectedIndex])}>
              {!target && <option value="">{t('upstreams.noProvider')}</option>}
              {targets.map(({ save }) => <option value={save.id} key={save.id}>{save.name}</option>)}
            </select>
          </label>}
          <Button disabled={disabled || !target} onClick={() => onTest(target, instructions)}>
            <FlaskConical className="icon" aria-hidden="true" />{t('upstreams.test')}
          </Button>
        </div>
        {feedback}
      </form>
    </ModalDialog>
    <ConfirmDialog confirmation={confirmation} onCancel={() => setConfirmation(null)} />
  </>;
}
