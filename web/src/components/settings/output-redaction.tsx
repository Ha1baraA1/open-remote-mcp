import { ChevronDown, CircleCheck, LockKeyhole, Plus, Trash2 } from 'lucide-react';
import { useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';

import { HelpTip } from '@/components/overlays/help-tip';
import { useToast } from '@/components/overlays/toast';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { OptionalMark } from '@/components/ui/optional-mark';
import { Switch } from '@/components/ui/switch';
import { useLeaveProtection } from '@/hooks/use-leave-protection';
import { ApiProblemError, apiPost, isReauthCancelled } from '@/lib/api';
import { useI18n, type MessageKey } from '@/lib/i18n';
import { EditableSetting } from './setting-form';

export const MAX_REDACTION_SAMPLE_BYTES = 8192;
const MAX_REDACTION_PATTERN_BYTES = 512;
const MAX_EXCEPTIONS = 64;

const textEncoder = new TextEncoder();

export function utf8ByteLength(value: string): number {
  return textEncoder.encode(value).byteLength;
}

const categories = ['phones', 'publicIPs', 'privateIPs'] as const;
type Rule = { name?: string; pattern: string; exceptions: string[] };
export type OutputRedaction = {
  enabled: boolean;
  phones: boolean;
  publicIPs: boolean;
  privateIPs: boolean;
  exceptions: string[];
  rules: Rule[];
};
export type BaselineSummary = Pick<OutputRedaction, 'enabled' | typeof categories[number]> & {
  ruleCount: number;
};
type Preview = { preview: string; baselinePreview?: string; revision?: string };
type PreviewState = Preview & { propRevisionAtFetch: string };
export type OutputRedactionSnapshot = {
  outputRedaction: OutputRedaction;
  revision: string;
};

function stringArrayEquals(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function outputRedactionEquals(a: OutputRedaction, b: OutputRedaction): boolean {
  if (
    a.enabled !== b.enabled
    || a.phones !== b.phones
    || a.publicIPs !== b.publicIPs
    || a.privateIPs !== b.privateIPs
    || !stringArrayEquals(a.exceptions, b.exceptions)
    || a.rules.length !== b.rules.length
  ) {
    return false;
  }
  for (let i = 0; i < a.rules.length; i++) {
    const ra = a.rules[i];
    const rb = b.rules[i];
    if (
      (ra.name ?? '') !== (rb.name ?? '')
      || ra.pattern !== rb.pattern
      || !stringArrayEquals(ra.exceptions, rb.exceptions)
    ) {
      return false;
    }
  }
  return true;
}

type RedactionRuleFieldErrors = {
  name?: MessageKey;
  pattern?: MessageKey;
  exceptions?: MessageKey;
};

type RedactionValidationResult = {
  ruleErrors: Record<number, RedactionRuleFieldErrors>;
  firstRuleIndex?: number;
  topLevelError?: MessageKey;
};

const nonBlank = (values: string[]) => values.filter(value => value.trim() !== '');

function invalidExceptions(values: string[]) {
  const entries = nonBlank(values);
  return entries.length > MAX_EXCEPTIONS || entries.some(item => utf8ByteLength(item) > MAX_REDACTION_PATTERN_BYTES);
}

export function validateOutputRedactionDraft(values: OutputRedaction): RedactionValidationResult {
  const ruleErrors: Record<number, RedactionRuleFieldErrors> = {};
  let firstRuleIndex: number | undefined;

  for (let index = 0; index < values.rules.length; index++) {
    const rule = values.rules[index];
    const entry: RedactionRuleFieldErrors = {};
    const rawName = rule.name ?? '';
    const trimmedName = rawName.trim();
    if ([...trimmedName].length > 64 || /[\x00-\x1f\x7f]/.test(rawName)) {
      entry.name = 'redaction.ruleNameInvalid';
    }
    if (rule.pattern.trim() === '') {
      entry.pattern = 'redaction.rulePatternRequired';
    } else if (utf8ByteLength(rule.pattern) > MAX_REDACTION_PATTERN_BYTES || /[\r\n\x00]/.test(rule.pattern)) {
      entry.pattern = 'redaction.rulePatternTooLong';
    }
    if (invalidExceptions(rule.exceptions)) entry.exceptions = 'redaction.exceptionsInvalid';
    if (entry.name || entry.pattern || entry.exceptions) {
      ruleErrors[index] = entry;
      if (firstRuleIndex === undefined) firstRuleIndex = index;
    }
  }

  const topLevelError = invalidExceptions(values.exceptions) ? 'redaction.exceptionsInvalid' : undefined;
  return { ruleErrors, firstRuleIndex, topLevelError };
}

export function parseRedactionProblemErrors(err: unknown): RedactionValidationResult | null {
  if (!(err instanceof ApiProblemError) || !err.errors?.length) return null;
  const ruleErrors: Record<number, RedactionRuleFieldErrors> = {};
  let firstRuleIndex: number | undefined;
  let topLevelError: MessageKey | undefined;

  for (const problem of err.errors) {
    const match = /^rules\[(\d+)\]\.(pattern|name|exceptions)$/.exec(problem.field);
    if (match) {
      const index = Number(match[1]);
      const field = match[2] as keyof RedactionRuleFieldErrors;
      const entry = ruleErrors[index] ?? {};
      if (field === 'pattern') {
        entry.pattern = problem.code === 'required'
          ? 'redaction.rulePatternRequired'
          : problem.code === 'too_large'
            ? 'redaction.rulePatternTooLong'
            : 'redaction.rulePatternInvalid';
      } else if (field === 'name') {
        entry.name = 'redaction.ruleNameInvalid';
      } else {
        entry.exceptions = 'redaction.exceptionsInvalid';
      }
      ruleErrors[index] = entry;
      if (firstRuleIndex === undefined || index < firstRuleIndex) {
        firstRuleIndex = index;
      }
    } else if (problem.field === 'exceptions') {
      topLevelError = 'redaction.exceptionsInvalid';
    }
  }

  if (firstRuleIndex === undefined && topLevelError === undefined) return null;
  return { ruleErrors, firstRuleIndex, topLevelError };
}

function firstValidationMessageKey(result: RedactionValidationResult): MessageKey | undefined {
  if (result.firstRuleIndex !== undefined) {
    const entry = result.ruleErrors[result.firstRuleIndex];
    return entry?.pattern ?? entry?.name ?? entry?.exceptions;
  }
  return result.topLevelError;
}

function ExceptionField({ label, entries, disabled, placeholder, error, onChange }: {
  label: string;
  entries: string[];
  disabled: boolean;
  placeholder: string;
  error?: MessageKey;
  onChange: (entries: string[]) => void;
}) {
  const { t } = useI18n();
  const count = nonBlank(entries).length;
  return (
    <label className="field">
      <span>{label}<OptionalMark /></span>
      <textarea rows={2} spellCheck={false} disabled={disabled} placeholder={placeholder}
        value={entries.join('\n')} aria-invalid={error || count > MAX_EXCEPTIONS ? true : undefined}
        onChange={({ target: { value } }) => onChange(value === '' ? [] : value.split('\n'))} />
      <span className="field-footnote">
        {error
          ? <span className="redaction-field-error" role="alert">{t(error)}</span>
          : <span>{t('redaction.exceptionsLimit')}</span>}
        <span className={count > MAX_EXCEPTIONS ? 'field-count over-limit' : 'field-count'}>{count} / {MAX_EXCEPTIONS}</span>
      </span>
    </label>
  );
}

function InheritedBaseline({ baseline }: { baseline: BaselineSummary }) {
  const { t } = useI18n();
  return <div className="redaction-inherited">
    <div className="actions">
      <LockKeyhole className="icon" aria-hidden="true" />
      <strong>{t(baseline.enabled ? 'redaction.inherited' : 'redaction.noBaseline')}</strong>
      {baseline.enabled && <>
        <span className="badge">{t('redaction.secrets')}</span>
        {categories.map(key => baseline[key] && <span key={key} className="badge">{t(`redaction.${key}`)}</span>)}
        <span className="muted-inline">{t('redaction.ruleCount', { count: baseline.ruleCount })}</span>
      </>}
    </div>
  </div>;
}

type OutputRedactionRenderParts = {
  body: ReactNode;
  footer: ReactNode;
  dirty: boolean;
  busy: boolean;
};

export function OutputRedactionCard({
  initial,
  revision,
  disabled,
  onSave,
  onReload,
  previewPath,
  baseline,
  fallback,
  renderLayout,
}: {
  initial?: OutputRedaction;
  revision?: string;
  disabled: boolean;
  onSave: (settings: OutputRedaction, expectedRevision: string) => Promise<unknown>;
  onReload?: () => Promise<OutputRedactionSnapshot | undefined>;
  previewPath: string;
  baseline?: BaselineSummary;
  fallback?: ReactNode;
  renderLayout?: (parts: OutputRedactionRenderParts) => ReactNode;
}) {
  if (!initial || !revision) {
    if (renderLayout) return <>{renderLayout({ body: fallback ?? null, footer: null, dirty: false, busy: false })}</>;
    return <>{fallback}</>;
  }
  return (
    <OutputRedactionEditor
      initial={initial}
      revision={revision}
      disabled={disabled}
      onSave={onSave}
      onReload={onReload}
      previewPath={previewPath}
      baseline={baseline}
      renderLayout={renderLayout}
    />
  );
}

type RedactionDraftState = {
  baselineInitial: OutputRedaction;
  baselineRevision: string;
  draft: OutputRedaction;
};

function OutputRedactionEditor({
  initial,
  revision,
  disabled,
  onSave,
  onReload,
  previewPath,
  baseline,
  renderLayout,
}: {
  initial: OutputRedaction;
  revision: string;
  disabled: boolean;
  onSave: (settings: OutputRedaction, expectedRevision: string) => Promise<unknown>;
  onReload?: () => Promise<OutputRedactionSnapshot | undefined>;
  previewPath: string;
  baseline?: BaselineSummary;
  renderLayout?: (parts: OutputRedactionRenderParts) => ReactNode;
}) {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const [editState, setEditState] = useState<RedactionDraftState | null>(null);
  const [open, setOpen] = useState(false);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [editingProtection, setEditingProtection] = useState(false);
  const [previewOpen, setPreviewOpen] = useState(false);
  const focusNewRule = useRef(false);
  const ruleName = useRef<HTMLInputElement>(null);
  const policy = useRef<HTMLDivElement>(null);
  const lastControl = useRef<HTMLElement>(null);
  const previewSection = useRef<HTMLDivElement>(null);
  const previewButton = useRef<HTMLButtonElement>(null);
  const previewFeedback = useRef<HTMLDivElement>(null);
  const [sample, setSample] = useState('13800138000  8.8.8.8  127.0.0.1  TOKEN=demo\ncorp-123456  corp-000000');
  const [preview, setPreview] = useState<PreviewState>();
  const [submitting, setSubmitting] = useState<'preview' | 'save' | null>(null);
  const busy = submitting !== null;
  const previewing = submitting === 'preview';
  const [reloading, setReloading] = useState(false);
  const [conflictMessage, setConflictMessage] = useState<string | null>(null);
  const [previewDrifted, setPreviewDrifted] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [ruleErrors, setRuleErrors] = useState<Record<number, RedactionRuleFieldErrors>>({});
  const [exceptionError, setExceptionError] = useState<MessageKey>();
  const draft = editState ? editState.draft : null;
  useLeaveProtection(!renderLayout && draft ? (busy || reloading ? 'saving' : 'draft') : null);
  const values = draft ?? initial;
  const preflight = useMemo(() => validateOutputRedactionDraft(values), [values]);
  const expectedRevision = editState ? editState.baselineRevision : revision;
  const liveDrifted = editState !== null && revision !== editState.baselineRevision;
  const hasConflictOrDrift = conflictMessage !== null || liveDrifted || previewDrifted;
  const activePreview = preview && (
    revision === preview.propRevisionAtFetch
    || revision === preview.revision
  )
    ? preview
    : undefined;
  const locked = disabled || busy || reloading;
  const helpSide = baseline ? 'bottom' : 'top';
  const sampleBytes = utf8ByteLength(sample);
  const sampleOverLimit = sampleBytes > MAX_REDACTION_SAMPLE_BYTES;
  const showProtection = Boolean(baseline) || editingProtection;
  const showPreview = Boolean(baseline) || previewOpen;
  const exceptionsIssue = exceptionError ?? preflight.topLevelError;

  useLayoutEffect(() => {
    if (!focusNewRule.current) return;
    focusNewRule.current = false;
    ruleName.current!.focus({ preventScroll: true });
    ruleName.current!.scrollIntoView({ block: 'center' });
  }, [expanded, values.rules.length]);

  useLayoutEffect(() => {
    if (previewOpen) previewSection.current!.scrollIntoView({ block: 'start' });
  }, [previewOpen]);

  useLayoutEffect(() => {
    const feedback = previewFeedback.current;
    if (!feedback) return;
    feedback.focus({ preventScroll: true });
    feedback.scrollIntoView({ block: 'start' });
  }, [activePreview, previewError]);

  function returnToRules() {
    const invalid = policy.current!.querySelector<HTMLElement>('[aria-invalid=true]:not([hidden] *)');
    const previous = lastControl.current;
    const target = invalid || (previous?.offsetWidth ? previous : policy.current!.querySelector<HTMLElement>('[role=switch]')!);
    target.focus({ preventScroll: true });
    target.scrollIntoView({ block: 'center' });
  }

  function change(patch: Partial<OutputRedaction> | null, editedRule?: number) {
    if (patch === null) {
      setEditState(null);
      setConflictMessage(null);
      setPreviewDrifted(false);
    } else {
      const next = { ...values, ...patch };
      setEditState(!hasConflictOrDrift && outputRedactionEquals(initial, next) ? null : {
        baselineInitial: editState ? editState.baselineInitial : initial,
        baselineRevision: expectedRevision,
        draft: next,
      });
    }
    setSaveError(null);
    setPreviewError(null);
    if (editedRule !== undefined) {
      setRuleErrors(current => {
        if (!current[editedRule]) return current;
        const next = { ...current };
        delete next[editedRule];
        return next;
      });
    } else if (patch === null || patch.rules !== undefined) {
      setRuleErrors({});
    }
    if (patch === null || patch.exceptions !== undefined) setExceptionError(undefined);
    setPreview(undefined);
  }

  function editRule(index: number, patch: Partial<Rule>) {
    change({ rules: values.rules.map((rule, i) => i === index ? { ...rule, ...patch } : rule) }, index);
  }

  async function reloadAndReview() {
    if (!onReload || locked) return;
    setReloading(true);
    try {
      const fresh = await onReload();
      if (!fresh) return;
      setConflictMessage(null);
      setPreviewDrifted(false);
      setSaveError(null);
      setPreviewError(null);
      setPreview(undefined);
      setRuleErrors({});
      setExceptionError(undefined);
      setEditState(current => {
        if (!current) return null;
        if (baseline && outputRedactionEquals(fresh.outputRedaction, current.baselineInitial)) {
          return {
            baselineInitial: fresh.outputRedaction,
            baselineRevision: fresh.revision,
            draft: current.draft,
          };
        }
        return null;
      });
    } finally {
      setReloading(false);
    }
  }

  function applyValidationFailure(result: RedactionValidationResult, save: boolean) {
    setRuleErrors(result.ruleErrors);
    setExceptionError(result.topLevelError);
    if (result.topLevelError) setEditingProtection(true);
    if (result.firstRuleIndex !== undefined) {
      setExpanded(result.firstRuleIndex);
    }
    const key = firstValidationMessageKey(result);
    const message = key ? t(key) : t('error.output_redaction_invalid');
    if (save) {
      setSaveError(message);
    } else {
      setPreviewError(message);
    }
  }

  async function submit(save: boolean) {
    if (locked) return;
    if (save) {
      setSaveError(null);
    } else {
      setPreviewError(null);
      if (sample.trim() === '') {
        setPreviewError(t('redaction.sampleEmpty'));
        return;
      }
      if (sampleBytes > MAX_REDACTION_SAMPLE_BYTES) {
        setPreviewError(t('redaction.sampleTooLarge', { limit: MAX_REDACTION_SAMPLE_BYTES }));
        return;
      }
    }

    if (preflight.firstRuleIndex !== undefined || preflight.topLevelError !== undefined) {
      applyValidationFailure(preflight, save);
      return;
    }

    const outputRedaction: OutputRedaction = {
      ...values,
      exceptions: nonBlank(values.exceptions),
      rules: values.rules.map(rule => ({ ...rule, name: rule.name?.trim(), exceptions: nonBlank(rule.exceptions) })),
    };

    setSubmitting(save ? 'save' : 'preview');
    try {
      if (save) {
        if (hasConflictOrDrift) return;
        await onSave(outputRedaction, expectedRevision);
        setPreview(undefined);
        setEditState(null);
        setConflictMessage(null);
        setPreviewDrifted(false);
        setRuleErrors({});
        setExceptionError(undefined);
        setSaveError(null);
        setPreviewError(null);
        setOpen(false);
        notify({ tone: 'success', text: t('adminSettings.saved') });
      } else {
        setPreview(undefined);
        const nextPreview = await apiPost<Preview>(previewPath, { outputRedaction, sample }, { broadcast: false });
        setPreview({ ...nextPreview, propRevisionAtFetch: revision });
        if (nextPreview.revision !== undefined) {
          if (editState !== null && nextPreview.revision !== editState.baselineRevision) {
            setPreviewDrifted(true);
          } else if (editState === null && nextPreview.revision !== revision && onReload) {
            void onReload();
          }
        }
      }
    } catch (err) {
      if (isReauthCancelled(err)) return;
      if (save && err instanceof ApiProblemError && err.status === 409) {
        setConflictMessage(translateError(err, 'error.output_redaction_conflict'));
        setSaveError(null);
        return;
      }
      if (baseline && save && err instanceof ApiProblemError && (err.status === 412 || err.status === 404)) {
        return;
      }
      const parsed = parseRedactionProblemErrors(err);
      if (parsed) {
        applyValidationFailure(parsed, save);
        return;
      }
      if (save) {
        setSaveError(translateError(err, 'error.request_failed'));
      } else if (err instanceof ApiProblemError && err.status === 405) {
        setPreviewError(t('redaction.previewUnavailable'));
      } else {
        setPreviewError(translateError(err, 'redaction.previewFailed'));
      }
    } finally {
      setSubmitting(null);
    }
  }

  const conflict = hasConflictOrDrift && (
    <Notice error={conflictMessage !== null} warning={conflictMessage === null}>
      <div className="realtime-notice" data-redaction-conflict="">
        <span>{conflictMessage ?? t('redaction.baselineDrifted')}</span>
        {onReload && (
          <Button variant="ghost" disabled={locked} onClick={() => { void reloadAndReview(); }}>
            {t(baseline ? 'redaction.reloadAndReview' : 'adminSettings.reload')}
          </Button>
        )}
      </div>
    </Notice>
  );
  const enable = <Switch checked={values.enabled} disabled={locked} onCheckedChange={enabled => change({ enabled })}
    label={t(baseline ? 'redaction.enableDevice' : 'redaction.enable')} />;
  const previewTitle = t(draft ? 'redaction.draftPreview' : 'redaction.previewTitle');
  const controls = <>
    {baseline && conflict}
    {baseline && <InheritedBaseline baseline={baseline} />}
    {baseline ? <div className="redaction-group">
      <div className="redaction-heading">
        <span className="redaction-title-row">
          <h3>{t('redaction.deviceRules')}</h3>
          <HelpTip side={helpSide} label={t('redaction.scopeHelpLabel')} content={t('redaction.deviceScopeHelp')} />
        </span>
        {enable}
      </div>
      {!values.enabled && <p className="hint">{t('redaction.disabledDraft')}</p>}
    </div> : <div className="redaction-group">
      {enable}
      <p className="hint">{t('redaction.globalScope')}</p>
    </div>}
    <div className="redaction-group">
      <div className="redaction-heading">
        <div className="redaction-title-row">
          <h3>{t('redaction.protections')}</h3>
          <HelpTip side={helpSide} label={t('redaction.rulesHelpLabel')} content={t('redaction.rulesHelp')} />
        </div>
        {!baseline && <Button aria-expanded={editingProtection} onClick={() => setEditingProtection(!editingProtection)}>
          {t(editingProtection ? 'redaction.collapseProtection' : 'redaction.editProtection')}
        </Button>}
      </div>
      {showProtection ? <>
        <div className="actions redaction-categories">
          {categories.map(key => <label key={key}>
            <input type="checkbox" disabled={locked} checked={values[key]} onChange={event => change({ [key]: event.currentTarget.checked })} />
            {t(`redaction.${key}`)}
          </label>)}
        </div>
        <ExceptionField label={t('redaction.exceptions')} entries={values.exceptions} disabled={locked}
          placeholder="8.8.8.8" error={exceptionsIssue} onChange={exceptions => change({ exceptions })} />
      </> : <>
        <div className="actions redaction-summary">
          <span>{t('redaction.secrets')}</span>
          {categories.map(key => values[key] && <span key={key}>{t(`redaction.${key}`)}</span>)}
          <span className="muted-inline">{t('redaction.exceptionCount', { count: nonBlank(values.exceptions).length })}</span>
        </div>
        {exceptionsIssue && <p className="redaction-field-error" role="alert">{t(exceptionsIssue)}</p>}
      </>}
    </div>
    <div className="redaction-group">
      <div className="redaction-heading">
        <h3>{t('redaction.custom')} <span className="badge">{values.rules.length} / 32</span></h3>
        <Button disabled={locked || values.rules.length >= 32} onClick={() => {
          focusNewRule.current = true;
          setExpanded(values.rules.length);
          change({ rules: [...values.rules, { name: '', pattern: '', exceptions: [] }] });
        }}><Plus className="icon" aria-hidden="true" />{t('redaction.add')}</Button>
      </div>
      <p className="hint">{t('redaction.ruleStorageConstraint')}</p>
      {values.rules.map((rule, index) => {
        const ruleErr = ruleErrors[index] ?? (expanded !== index ? preflight.ruleErrors[index] : undefined);
        const issue = ruleErr?.pattern ?? ruleErr?.name ?? ruleErr?.exceptions;
        return (
          <div className={issue ? 'redaction-rule is-invalid' : 'redaction-rule'} key={index} data-redaction-rule={index}>
            <button type="button" className="redaction-rule-toggle" aria-expanded={expanded === index}
              onClick={() => setExpanded(expanded === index ? null : index)}>
              <ChevronDown className="icon" aria-hidden="true" />
              <strong>{rule.name?.trim() || t('redaction.unnamed', { n: index + 1 })}</strong>
              <code dir="ltr">{rule.pattern}</code>
              <span className="muted-inline">{t('redaction.exceptionCount', { count: nonBlank(rule.exceptions).length })}</span>
            </button>
            {issue && expanded !== index && <p className="redaction-field-error" role="alert">{t(issue)}</p>}
            <div className="redaction-rule-editor" hidden={expanded !== index}>
              <div className="redaction-fields">
                <label className="field"><span>{t('redaction.name')}<OptionalMark /></span>
                  <input
                    ref={expanded === index ? ruleName : undefined}
                    disabled={locked}
                    maxLength={64}
                    placeholder={t('redaction.nameExample')}
                    value={rule.name ?? ''}
                    aria-invalid={ruleErr?.name ? true : undefined}
                    onChange={event => editRule(index, { name: event.currentTarget.value })}
                  />
                  {ruleErr?.name && <span className="redaction-field-error" role="alert">{t(ruleErr.name)}</span>}
                </label>
                <label className="field">{t('redaction.pattern')}
                  <input
                    dir="ltr"
                    spellCheck={false}
                    disabled={locked}
                    placeholder="corp-[0-9]{6}"
                    value={rule.pattern}
                    aria-invalid={ruleErr?.pattern ? true : undefined}
                    onChange={event => editRule(index, { pattern: event.currentTarget.value })}
                  />
                  {ruleErr?.pattern
                    ? <span className="redaction-field-error" role="alert">{t(ruleErr.pattern)}</span>
                    : <span className="hint">{t('redaction.patternLimit')}</span>}
                </label>
              </div>
              <ExceptionField label={t('redaction.ruleExceptions')} entries={rule.exceptions} disabled={locked}
                placeholder="corp-000000" error={ruleErr?.exceptions} onChange={exceptions => editRule(index, { exceptions })} />
              <Button variant="ghost" className="danger" disabled={locked} onClick={() => {
                setExpanded(null);
                change({ rules: values.rules.filter((_, i) => i !== index) });
              }}><Trash2 className="icon" aria-hidden="true" />{t('redaction.deleteRule')}</Button>
            </div>
          </div>
        );
      })}
    </div>
  </>;
  const resultLabel = activePreview && t(activePreview.preview === (baseline ? activePreview.baselinePreview : sample)
    ? 'redaction.previewUnchanged' : 'redaction.previewChanged');
  const body = <>
    <div ref={policy} className="redaction-policy" onFocusCapture={event => {
      if (event.target.matches('input, textarea, [role=switch], .redaction-rule-toggle')) lastControl.current = event.target;
    }}>
      {controls}
    </div>
    <div className="redaction-group" ref={previewSection}>
      <div className="redaction-heading">
        <h3>{baseline ? previewTitle : (
          <Button variant="ghost" className="redaction-preview-toggle" aria-expanded={previewOpen} disabled={previewing}
            onClick={() => setPreviewOpen(!previewOpen)}>
            <ChevronDown className="icon" aria-hidden="true" />{previewTitle}
          </Button>
        )}</h3>
      </div>
      {showPreview && <p className="hint">
        {t('redaction.previewHint')} {!baseline && !values.enabled && t('redaction.previewInactive')}
      </p>}
      {!showPreview && sampleOverLimit && (
        <p className="redaction-field-error" role="alert">{t('redaction.sampleTooLarge', { limit: MAX_REDACTION_SAMPLE_BYTES })}</p>
      )}
      {showPreview && <div className="redaction-fields">
        <label className="field redaction-wide">{t('redaction.sample')}
          <textarea
            rows={4}
            spellCheck={false}
            disabled={locked}
            value={sample}
            aria-invalid={sampleOverLimit || undefined}
            onChange={event => {
              setSample(event.currentTarget.value);
              setPreview(undefined);
              setPreviewError(null);
            }}
          />
          <span className="field-footnote">
            {sampleOverLimit && <span className="redaction-field-error" role="alert">{t('redaction.sampleTooLarge', { limit: MAX_REDACTION_SAMPLE_BYTES })}</span>}
            <span className={sampleOverLimit ? 'field-count over-limit' : 'field-count'}>
              {t('redaction.sampleBytes', { bytes: sampleBytes, limit: MAX_REDACTION_SAMPLE_BYTES })}
            </span>
          </span>
        </label>
      </div>}
      {showPreview && <div className="actions">
        <Button ref={previewButton} disabled={(locked && !previewing) || sample.trim() === '' || sampleOverLimit}
          aria-disabled={previewing} aria-live="polite" onClick={() => { void submit(false); }}>
          {t(previewing ? 'redaction.previewing' : 'redaction.preview')}
        </Button>
      </div>}
      {previewError !== null && (
        <div ref={previewFeedback} tabIndex={-1} role="group" aria-label={previewError}>
          <Notice error>
            <p>{previewError}</p>
            <div className="actions">
              <Button onClick={returnToRules}>{t('redaction.backToRules')}</Button>
              <Button variant="ghost" onClick={() => {
                setPreviewError(null);
                (showPreview ? previewButton.current! : previewSection.current!.querySelector('button')!).focus();
              }}>{t('redaction.dismissError')}</Button>
            </div>
          </Notice>
        </div>
      )}
      {showPreview && activePreview && (
        <div className="redaction-fields" ref={previewFeedback} tabIndex={-1} role="group" aria-label={resultLabel}>
          <div className="redaction-heading redaction-wide">
            <strong role="status" className="redaction-preview-status">
              <CircleCheck className="icon" aria-hidden="true" />{resultLabel}
            </strong>
            <Button variant="ghost" onClick={returnToRules}>{t('redaction.backToRules')}</Button>
          </div>
          {baseline && <label className="field">{t(baseline.enabled ? 'redaction.baselineResult' : 'redaction.unfilteredResult')}
            <textarea rows={2} readOnly value={activePreview.baselinePreview} />
          </label>}
          <label className={baseline ? 'field' : 'field redaction-wide'}>{t(baseline ? 'redaction.deviceResult' : 'redaction.result')}
            <textarea rows={baseline ? 2 : 3} readOnly value={activePreview.preview} />
          </label>
        </div>
      )}
    </div>
  </>;

  const footer = <>
    {!baseline && conflict}
    {saveError !== null && <Notice error onDismiss={() => setSaveError(null)}>{saveError}</Notice>}
    {!baseline && draft && <span className="hint">{t('adminSettings.unsaved')}</span>}
    {(!baseline || draft) && <Button variant={baseline ? 'ghost' : 'outline'} disabled={locked} onClick={() => {
      change(null);
      setExpanded(null);
      if (baseline) policy.current!.querySelector<HTMLElement>('[role=switch]')!.focus();
      else setOpen(false);
    }}>
      {t('common.cancel')}
    </Button>}
    <Button variant="primary" aria-label={baseline ? undefined : t('redaction.saveBaseline')}
      disabled={locked || !draft || hasConflictOrDrift} onClick={() => { void submit(true); }}>
      {t(baseline ? 'redaction.saveDevice' : 'common.save')}
    </Button>
  </>;

  if (renderLayout) {
    return <>{renderLayout({ body: <div className="output-redaction">{body}</div>, footer, dirty: draft !== null, busy: busy || reloading })}</>;
  }

  const summary = <>
    <span className={initial.enabled ? 'state-dot success' : 'state-dot'}>
      {t(initial.enabled ? 'adminSettings.baselineOn' : 'redaction.noBaseline')}
    </span>
    <span>{t('adminSettings.builtinCount', { count: 1 + categories.filter(key => initial[key]).length })}</span>
    {initial.rules.length > 0 && <span>{t('redaction.ruleCount', { count: initial.rules.length })}</span>}
  </>;
  return (
    <EditableSetting id="redaction-title" title={t('redaction.title')} summary={summary} help={t('redaction.scopeHelp')}
      open={open} onToggle={setOpen} busy={locked} dirty={draft !== null}>
      <div className="output-redaction">
        {body}
        <div className="actions actions-end redaction-footer">{footer}</div>
      </div>
    </EditableSetting>
  );
}
