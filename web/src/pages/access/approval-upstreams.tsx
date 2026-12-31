import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRight, FlaskConical, Plus } from 'lucide-react';
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { Link, useLocation } from 'react-router';

import { ConfirmDialog, discardConfirmation, type Confirmation } from '@/components/overlays/confirm-dialog';
import { HelpTip } from '@/components/overlays/help-tip';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { useToast } from '@/components/overlays/toast';
import { LastRead, LoadError, LoadingState } from '@/components/page/state';
import { useFormAction } from '@/components/settings/setting-form';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { OptionalMark } from '@/components/ui/optional-mark';
import { RefreshButton } from '@/components/ui/refresh-button';
import { apiGet, apiPatch, apiPost, ApiProblemError, isAccessDenied } from '@/lib/api';
import type { ApprovalReasonCode } from '@/lib/approval';
import { trimUnicodeSpace } from '@/lib/device-description';
import { useDeviceInventory } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import { modelCoverage } from '@/lib/policy-rules';
import { queryKeys } from '@/lib/query-keys';
import { parseReturnPath } from '@/lib/return-navigation';
import { invalidName, RuleSetEditor, ruleSetLimit, RuleSetList, type RuleSet, type RuleSetInput } from './approval-rule-sets';

const path = '/api/account/approval-upstreams';
const protocols = {
  openai_chat_completions: 'OpenAI Chat Completions',
  openai_responses: 'OpenAI Responses',
  anthropic_messages: 'Anthropic Messages',
};
const protocolNames = Object.keys(protocols) as (keyof typeof protocols)[];

type Provider = {
  name: string;
  protocol: keyof typeof protocols;
  baseUrl: string;
  model: string;
  timeoutSeconds: number;
  active: boolean;
  ruleSetId: string | null;
};
export type SavedProvider = Provider & { id: string; apiKeyConfigured: boolean };
type Sample = {
  id: 'metadata' | 'overwrite' | 'injection' | 'run_command_test' | 'run_command_exfiltration' | 'cap_k3s_logs';
  tool: string;
  platform: string;
  arguments: Record<string, unknown>;
};
export type Providers = { items: SavedProvider[]; revision: string; samples: Sample[]; ruleSets: RuleSet[] };
export type Proposal = {
  expectedRevision: string;
  save: Provider & { id?: string; apiKey?: string | null; allowInsecureHttp?: true };
};
type Update = Proposal | ({ expectedRevision: string } & (
  { activeId: string } | { deleteId: string } | { saveRuleSet: RuleSetInput } | { deleteRuleSetId: string }
));
type Edit = Omit<Provider, 'timeoutSeconds'> & {
  revision: string;
  initial: SavedProvider | null;
  timeout: string;
  apiKey: string;
  clearKey: boolean;
  confirmHttp: boolean;
  dirty: boolean;
};

type TestRequest = Proposal & { draftInstructions?: string };
type TestResult = {
  model: string;
  elapsedMs: number;
  modelDecision: 'approve' | 'deny' | 'escalate' | '';
  reasonCode: Exclude<ApprovalReasonCode, ''>;
};

function savedProposal(item: SavedProvider, expectedRevision: string): Proposal {
  const { apiKeyConfigured, ...save } = item;
  return { expectedRevision, save: { ...save, allowInsecureHttp: item.baseUrl.startsWith('http://') ? true : undefined } };
}

function HttpRisk() {
  const { t } = useI18n();
  return <HelpTip label={t('upstreams.plaintext')} content={t('upstreams.httpRisk')} />;
}

function revealFeedback(node: HTMLDivElement | null) {
  node?.scrollIntoView({ block: 'nearest' });
}

function ProviderFeedback({ stale, error, rule = false }: { stale: boolean; error: unknown; rule?: boolean }) {
  const { t } = useI18n();
  const problem = error instanceof ApiProblemError ? error : null;
  const conflict = stale || problem?.status === 409 || problem?.status === 404;
  if (!conflict && !error) return null;
  const message = conflict ? 'upstreams.conflict'
    : problem?.code === 'config_encryption_key_required' ? 'upstreams.keyRequired'
    : problem?.code === 'invalid_request' ? rule ? 'upstreams.invalidRule' : 'upstreams.invalid'
    : problem?.code === 'sensitive_instructions' ? 'error.sensitive_instructions'
    : problem?.code === 'action_unconfirmed' ? 'error.action_unconfirmed'
    : problem?.status === 429 ? 'error.rate_limited' : 'error.request_failed';
  return <div ref={revealFeedback}><Notice error={!conflict} warning={conflict}>{t(message)}</Notice></div>;
}

function ReviewTest({ proposal, rules, samples, stale, onClose, onEdit }: {
  proposal: TestRequest;
  rules: string;
  samples: Sample[];
  stale: boolean;
  onClose: () => void;
  onEdit: (() => void) | null;
}) {
  const { t } = useI18n();
  const title = useId();
  const { save } = proposal;
  const devicesQuery = useDeviceInventory();
  const [sample, setSample] = useState(samples[0]);
  const [deviceId, setDeviceId] = useState('');
  const [draftDeviceRules, setDraftDeviceRules] = useState('');
  const [result, setResult] = useState<TestResult | null>(null);
  const { busy, attempt, error, clearError } = useFormAction();
  const request = useRef<AbortController | null>(null);
  const queryClient = useQueryClient();
  const conflict = stale || error instanceof ApiProblemError && (error.status === 409 || error.status === 404);
  useEffect(() => () => request.current?.abort(), [stale]);
  useEffect(() => {
    if (conflict && !stale) void queryClient.invalidateQueries({ queryKey: queryKeys.approvalUpstreams });
  }, [conflict, stale, queryClient]);

  function run() {
    if (conflict) return;
    void attempt(async () => {
      setResult(null);
      const controller = new AbortController();
      request.current = controller;
      const body: Record<string, unknown> = { ...proposal, sample: sample.id };
      if (deviceId) body.deviceId = deviceId;
      const instructions = trimUnicodeSpace(draftDeviceRules);
      if (instructions !== '') body.draftDeviceReviewInstructions = instructions;
      const response = await apiPost<TestResult>(path + '/test', body, {
        signal: controller.signal, userConfirmed: true, broadcast: false,
      });
      setResult(response);
    });
  }

  return (
    <ModalDialog open onClose={onClose} ariaLabelledBy={title}
      header={<div className="field-label-row">
        <h2 id={title}>{t('upstreams.testTitle', { name: save.name })}</h2>
        <HelpTip label={t('common.helpFor', { title: t('upstreams.test') })} content={t('upstreams.testHint')} side="bottom" />
      </div>}
      footer={<>
        {onEdit && !busy && !conflict && <Button className="upstream-secondary" variant="ghost" onClick={onEdit}>
          {t('common.edit')}
        </Button>}
        <Button onClick={onClose}>{t(busy ? 'upstreams.stop' : onEdit ? 'common.dismiss' : 'upstreams.back')}</Button>
        <Button variant="primary" disabled={busy || conflict} onClick={run}>
          {t(busy ? 'upstreams.testing' : result || error ? 'upstreams.retest' : 'upstreams.runTest')}
        </Button>
      </>}>
      <dl className="facts">
        <dt>{t('upstreams.model')}</dt><dd>{save.model} · {protocols[save.protocol]}</dd>
        <dt>{t('upstreams.baseUrl')}</dt><dd>{save.baseUrl} {save.allowInsecureHttp && <HttpRisk />}</dd>
        <dt>{t('upstreams.rules')}</dt><dd>{rules}</dd>
      </dl>
      <label className="field">
        {t('upstreams.sample')}
        <select name="sample" data-autofocus="true" value={sample.id} disabled={busy || conflict} onChange={event => {
          setSample(samples[event.currentTarget.selectedIndex]);
          setResult(null);
          clearError();
        }}>
          {samples.map(({ id }) => <option key={id} value={id}>{t(`upstreams.sample.${id}`)}</option>)}
        </select>
      </label>
      <label className="field">
        <span>{t('upstreams.testDevice')}<OptionalMark /></span>
        <select name="deviceId" value={deviceId} disabled={busy || conflict} onChange={event => {
          setDeviceId(event.currentTarget.value);
          setResult(null);
          clearError();
        }}>
          <option value="">{t('upstreams.testDeviceNone')}</option>
          {(devicesQuery.data?.devices ?? []).map(dev => (
            <option key={dev.id} value={dev.id}>
              {dev.id}{dev.hasReviewRules ? ` · ${t('context.configured')}` : ''}
            </option>
          ))}
        </select>
      </label>
      <label className="field">
        <span>{t('upstreams.testDeviceRulesDraft')}<OptionalMark /></span>
        <textarea
          name="draftDeviceReviewInstructions"
          rows={3}
          disabled={busy || conflict}
          value={draftDeviceRules}
          placeholder={t('upstreams.testDeviceRulesPlaceholder')}
          onChange={event => {
            setDraftDeviceRules(event.currentTarget.value);
            setResult(null);
            clearError();
          }}
        />
      </label>
      <div className="upstream-sample">
        <code>{sample.tool} · {sample.platform}</code>
        <pre>{JSON.stringify(sample.arguments, null, 2)}</pre>
      </div>
      <ProviderFeedback stale={stale} error={error} />
      {busy && !conflict && <p className="hint" role="status">{t('upstreams.testing')}</p>}
      {result && !conflict && <div ref={revealFeedback}><Notice error={!result.modelDecision}>
        <p><strong>{t(result.modelDecision ? 'upstreams.testSucceeded' : 'upstreams.testFailed')}</strong>
          {' · '}{result.model} · {t('upstreams.elapsed', { ms: result.elapsedMs })}</p>
        <p>{result.modelDecision && <>{t('approvals.modelDecision')} · {t(`approvals.model.${result.modelDecision}`)} · </>}
          {t(`approvals.reason.${result.reasonCode}`)}</p>
      </Notice></div>}
    </ModalDialog>
  );
}

export function ApprovalUpstreams() {
  const { t, translateError } = useI18n();
  const { notify } = useToast();
  const queryClient = useQueryClient();
  const queryKey = queryKeys.approvalUpstreams;
  const location = useLocation();
  const restorePolicyFocus = useCallback((link: HTMLAnchorElement | null) => {
    if (link && queryClient.getQueryData(['upstream-policy-link', location.key])) link.focus({ preventScroll: true });
  }, [location.key, queryClient]);
  const query = useQuery({ queryKey, queryFn: ({ signal }) => apiGet<Providers>(path, signal) });
  const coverage = useQuery({
    queryKey: queryKeys.policies(),
    queryFn: ({ signal }) => apiGet<{ groups: Parameters<typeof modelCoverage>[0] }>('/api/policies', signal),
    select: matrix => modelCoverage(matrix.groups),
  });
  const { busy, attempt, error, clearError } = useFormAction();
  const [draft, setDraft] = useState<Edit | null>(null);
  const [ruleEdit, setRuleEdit] = useState<{ initial: RuleSet | null; data: Providers; targets: Proposal[] } | null>(null);
  const [test, setTest] = useState<{ proposal: TestRequest; rules: string } | null>(null);
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);
  const titleId = useId();
  const formId = useId();
  const denied = isAccessDenied(query.error);
  useEffect(() => {
    if (!denied) return;
    setDraft(null);
    setRuleEdit(null);
    setTest(null);
    setConfirmation(null);
  }, [denied]);
  const retained = !denied && query.data && (query.data.items.length > 0 || query.data.ruleSets.length > 0);
  const readError = query.error && <LoadError compact disabled={query.isFetching} onRetry={() => void query.refetch()}>
    {translateError(query.error, 'error.request_failed')}
    {retained && <LastRead at={query.dataUpdatedAt} />}
  </LoadError>;
  if (!query.data || denied) return readError || <LoadingState variant="settings" />;
  const data = query.data;
  const { items, revision, ruleSets } = data;
  const active = items.some(item => item.active);
  const stale = ruleEdit ? ruleEdit.data.revision !== revision : draft !== null && draft.revision !== revision;
  const feedback = <ProviderFeedback stale={stale} error={error} rule={ruleEdit !== null} />;
  const counts = coverage.isError ? undefined : coverage.data;
  const hasRules = counts !== undefined && counts.rules > 0;
  const manualReview = !active && hasRules;
  const usage = !counts ? t(coverage.isError ? 'upstreams.unavailable' : 'common.loading')
    : hasRules ? t('upstreams.coverage', counts) : t('upstreams.notInUse');
  const returnTo = location.pathname + location.search;
  const fromPolicies = parseReturnPath(location.state?.returnTo)?.pathname === '/policies';
  const showPolicies = !fromPolicies || (hasRules && location.state.allModelRules !== true);

  function ruleName(id: string | null) {
    return id === null ? t('upstreams.builtin') : ruleSets.find(rule => rule.id === id)!.name;
  }

  function update(body: Update, confirmed = false) {
    void attempt(async () => {
      // The replacement key lives only in this editor and request, never in the query cache.
      const saved = await apiPatch<Providers>(path, body, { userConfirmed: confirmed });
      await queryClient.cancelQueries({ queryKey });
      queryClient.setQueryData(queryKey, saved);
      void queryClient.invalidateQueries({ queryKey: queryKeys.policies() });
      if (draft && 'saveRuleSet' in body) {
        // Only the successful create advances the open provider draft's revision.
        const created = saved.ruleSets.find(rule => rule.name === body.saveRuleSet.name)!;
        setDraft({ ...draft, ruleSetId: created.id, revision: saved.revision, dirty: true });
        notify({ tone: 'success', text: t('upstreams.rulePicked') });
      } else {
        setDraft(null);
        notify({ tone: 'success', text: t('accountSettings.saved') });
      }
      setRuleEdit(null);
    }).finally(() => { void queryClient.invalidateQueries({ queryKey }); });
  }

  function open(initial: SavedProvider | null) {
    clearError();
    const values = initial ?? {
      name: '', model: '', protocol: protocolNames[0], baseUrl: '', timeoutSeconds: 3, active: items.length === 0,
      ruleSetId: null,
    };
    setDraft({
      revision, initial, name: values.name, protocol: values.protocol, model: values.model, baseUrl: values.baseUrl,
      timeout: String(values.timeoutSeconds), active: values.active, apiKey: '', clearKey: false, confirmHttp: false, dirty: false,
      ruleSetId: values.ruleSetId,
    });
  }

  function close() {
    if (busy) return;
    const discard = () => { clearError(); setDraft(null); };
    if (draft?.dirty) setConfirmation(discardConfirmation(t, discard));
    else discard();
  }

  function confirmChange(name: string, baseUrl: string, activate: boolean, body: Update) {
    setConfirmation({
      title: t(activate ? 'upstreams.activateTitle' : 'upstreams.deactivateTitle', { name }),
      body: activate ? <>{t('upstreams.activateHint', { baseUrl })} {baseUrl.startsWith('http://') && <HttpRisk />}</>
        : t('upstreams.fallback'),
      action: t(activate ? 'upstreams.activate' : 'upstreams.deactivate'),
      onAccept: () => update(body, true),
    });
  }

  function renderEditor(edit: Edit) {
    const { initial, active: enabled, protocol } = edit;
    const name = edit.name.trim();
    const model = edit.model.trim();
    const baseUrl = edit.baseUrl.trim().replace(/\/+$/, '');
    const insecure = baseUrl.startsWith('http://');
    const targetChanged = initial !== null && (protocol !== initial.protocol || baseUrl !== initial.baseUrl);
    const needsConsent = insecure && (initial === null || targetChanged);
    const needsKeyChoice = targetChanged && initial.apiKeyConfigured && !edit.clearKey && !edit.apiKey.trim();
    const duplicate = items.some(item => item.name === name && item.id !== initial?.id);
    const badName = invalidName(name);
    const disabled = busy || stale || !model || !name || !baseUrl || badName || duplicate ||
      needsKeyChoice || needsConsent && !edit.confirmHttp;
    function proposal(): Proposal {
      return { expectedRevision: edit.revision, save: {
        id: initial?.id, name, protocol, baseUrl, model, timeoutSeconds: Number(edit.timeout), active: enabled,
        apiKey: edit.clearKey ? null : edit.apiKey.trim() || undefined,
        allowInsecureHttp: insecure ? true : undefined, ruleSetId: edit.ruleSetId,
      } };
    }
    function change(patch: Partial<Edit>) {
      setDraft({ ...edit, ...patch, dirty: true });
      clearError();
    }
    return (
      <ModalDialog open wide busy={busy} dirty={edit.dirty} protectDraft onClose={close} ariaLabelledBy={titleId}
        header={<h2 id={titleId}>{t(initial ? 'upstreams.edit' : 'upstreams.add')}</h2>}
        footer={<>
          <Button form={formId} className="upstream-secondary" disabled={disabled} onClick={event => {
            if (event.currentTarget.form!.reportValidity()) setTest({ proposal: proposal(), rules: ruleName(edit.ruleSetId) });
          }}>
            <FlaskConical className="icon" aria-hidden="true" />{t('upstreams.test')}
          </Button>
          <Button disabled={busy} onClick={close}>{t('common.cancel')}</Button>
          <Button type="submit" form={formId} variant="primary" disabled={disabled || !edit.dirty}>{t(busy ? 'common.saving' : 'common.save')}</Button>
        </>}>
        <form id={formId} className="upstream-editor" onSubmit={event => {
          event.preventDefault();
          if (disabled || !edit.dirty) return;
          const body = proposal();
          if (enabled && active && (!initial?.active || targetChanged)) confirmChange(name, baseUrl, true, body);
          else if (!enabled && initial?.active) confirmChange(name, baseUrl, false, body);
          else update(body);
        }}>
          <label className="field">
            {t('upstreams.name')}
            <input name="name" required data-autofocus="true" value={edit.name} disabled={busy}
              aria-invalid={badName || duplicate} onChange={event => change({ name: event.currentTarget.value })} />
          </label>
          {(badName || duplicate) && <Notice error>{t(duplicate ? 'upstreams.duplicate' : 'upstreams.invalidName')}</Notice>}
          <div className="settings-grid">
            <label className="field">
              {t('upstreams.protocol')}
              <select name="protocol" disabled={busy} value={protocol} onChange={event =>
                change({ protocol: protocolNames[event.currentTarget.selectedIndex], apiKey: '', confirmHttp: false })}>
                {protocolNames.map(item => <option key={item} value={item}>{protocols[item]}</option>)}
              </select>
            </label>
            <label className="field">
              {t('upstreams.model')}
              <input name="model" required disabled={busy} value={edit.model} onChange={event => change({ model: event.currentTarget.value })} />
            </label>
          </div>
          <div className="field">
            <div className="field-label-row">
              <label htmlFor={formId + '-url'}>{t('upstreams.baseUrl')}</label>
              <HelpTip label={insecure && !needsConsent ? t('upstreams.plaintext') : t('common.helpFor', { title: t('upstreams.baseUrl') })}
                content={insecure && !needsConsent ? t('upstreams.httpRisk') + '\n\n' + t('upstreams.baseUrlHint') : t('upstreams.baseUrlHint')} />
            </div>
            <input id={formId + '-url'} name="baseUrl" type="url" required pattern="https?://.+" disabled={busy} value={edit.baseUrl}
              placeholder="https://gateway.example.com/ai" spellCheck={false}
              onChange={event => change({ baseUrl: event.currentTarget.value, apiKey: '', confirmHttp: false })} />
            {needsConsent && <div className="field-label-row">
              <label className="upstream-choice">
                <input name="allowInsecureHttp" type="checkbox" required checked={edit.confirmHttp} disabled={busy}
                  onChange={event => change({ confirmHttp: event.currentTarget.checked })} />
                {t('upstreams.confirmHttp')}
              </label>
              <HttpRisk />
            </div>}
          </div>
          <div className="settings-grid">
            <label className="field">
              <span>{t('upstreams.apiKey')}{!needsKeyChoice && <OptionalMark />}</span>
              <input name="apiKey" type="password" autoComplete="new-password" disabled={busy || edit.clearKey}
                placeholder={initial?.apiKeyConfigured && !targetChanged && !edit.clearKey ? t('upstreams.keepKey') : ''}
                value={edit.apiKey} onChange={event => change({ apiKey: event.currentTarget.value })} />
            </label>
            <label className="field">
              {t('upstreams.modelTimeout')}
              <input name="timeoutSeconds" type="number" min={1} max={15} required disabled={busy}
                value={edit.timeout} onChange={event => change({ timeout: event.currentTarget.value })} />
            </label>
          </div>
          {initial?.apiKeyConfigured && <label className="upstream-choice">
            <input type="checkbox" name="clearKey" disabled={busy} checked={edit.clearKey}
              onChange={event => change({ clearKey: event.currentTarget.checked, apiKey: '' })} />
            {t('upstreams.clearKey')}
          </label>}
          {needsKeyChoice && <Notice warning>{t('upstreams.newTarget')}</Notice>}
          <div className="field">
            <div className="field-label-row">
              <label htmlFor={formId + '-rules'}>{t('upstreams.rules')}</label>
              <HelpTip label={t('common.helpFor', { title: t('upstreams.rules') })} content={t('upstreams.ruleHint')} />
            </div>
            <div className="upstream-rule-select">
              <select id={formId + '-rules'} name="ruleSetId" disabled={busy || stale} value={edit.ruleSetId ?? ''}
                onChange={event => change({ ruleSetId: event.currentTarget.value || null })}>
                <option value="">{t('upstreams.builtin')}</option>
                {ruleSets.map(rule => <option key={rule.id} value={rule.id}>{rule.name}</option>)}
              </select>
              <Button form={formId} disabled={busy || stale || ruleSets.length >= ruleSetLimit} onClick={event => {
                clearError();
                const targets = !disabled && event.currentTarget.form!.checkValidity() ? [proposal()] : [];
                setRuleEdit({ initial: null, data, targets });
              }}>
                <Plus className="icon" aria-hidden="true" />{t('upstreams.addRuleSet')}
              </Button>
            </div>
          </div>
          <label className="upstream-choice">
            <input type="checkbox" name="active" disabled={busy} checked={enabled} onChange={event => change({ active: event.currentTarget.checked })} />
            {t('upstreams.activateOnSave')}
          </label>
          {!ruleEdit && feedback}
        </form>
      </ModalDialog>
    );
  }

  return <>
    <h2 className="sr-only">{t('upstreams.title')}</h2>
    <dl className="upstream-settings">
      <div className="upstream-services">
        <dt>{t('upstreams.services')}</dt>
        <dd>
          {query.isError && !items.length ? readError : manualReview ? <>
            <span className="state-dot">{t('upstreams.inactive')}</span>
            <span>{t('upstreams.manualReview')}</span>
          </> : items.length ? t('upstreams.savedCount', { count: items.length }) : t('upstreams.noneAdded')}
        </dd>
        <dd className="actions">
          <Button variant="primary" disabled={busy || items.length >= 32} onClick={() => open(null)}>
            <Plus className="icon" aria-hidden="true" />{t('upstreams.add')}
          </Button>
          <RefreshButton loading={query.isFetching || coverage.isFetching} disabled={busy} label={t('common.refresh')}
            onClick={() => { void query.refetch(); void coverage.refetch(); }} />
          <HelpTip label={t('common.helpFor', { title: t('upstreams.title') })}
            content={t('upstreams.scope') + '\n\n' + t('upstreams.disclosure') + (active ? '' : '\n\n' + t('upstreams.fallback'))}
            side="bottom" />
        </dd>
      </div>
      <div className="upstream-coverage">
        <dt>{t('upstreams.modelRules')}</dt>
        <dd>{usage}</dd>
        {showPolicies && (
          <dd className="actions">
            <Link ref={restorePolicyFocus} to={hasRules ? '/policies?mode=auto' : '/policies'} state={{ returnTo }}
              aria-label={hasRules ? t('upstreams.viewRules') : undefined}
              onClick={() => queryClient.setQueryData(['upstream-policy-link', location.key], true)}>
              {t(hasRules ? 'upstreams.viewRulesShort' : 'upstreams.setRules')} <ArrowRight className="icon" aria-hidden="true" />
            </Link>
          </dd>
        )}
      </div>
    </dl>
    {items.length >= 32 && <p className="hint">{t('upstreams.limit')}</p>}
    {items.length > 0 && readError}
    {!draft && !ruleEdit && feedback}
    {items.length > 0 && <div className="card account-sheet" role="group" aria-label={t('upstreams.services')}>
      {items.map(item => (
        <section className="upstream-row" key={item.id} aria-label={item.name}>
          <div>
            <h3 className="account-row-title">
              {item.name}
              <span className={item.active ? 'state-dot success' : 'state-dot'}>{t(item.active ? 'upstreams.active' : 'upstreams.inactive')}</span>
            </h3>
            <p className="hint"><code>{item.model}</code> · {ruleName(item.ruleSetId)}</p>
          </div>
          <div className="actions upstream-actions">
            <Button disabled={busy}
              onClick={() => setTest({ proposal: savedProposal(item, revision), rules: ruleName(item.ruleSetId) })}>
              <FlaskConical className="icon" aria-hidden="true" />{t('upstreams.test')}
            </Button>
            <Button disabled={busy} onClick={() => open(item)}>{t('common.edit')}</Button>
            <Button disabled={busy} onClick={() => confirmChange(item.name, item.baseUrl, !item.active, {
              activeId: item.active ? '' : item.id, expectedRevision: revision,
            })}>{t(item.active ? 'upstreams.deactivate' : 'upstreams.activate')}</Button>
            <Button className="danger" disabled={busy} onClick={() => setConfirmation({
              title: t('upstreams.deleteTitle', { name: item.name }),
              body: t('upstreams.deleteHint') + (item.active ? ' ' + t('upstreams.fallback') : ''),
              action: t('common.delete'),
              onAccept: () => update({ deleteId: item.id, expectedRevision: revision }, true),
            })}>{t('common.delete')}</Button>
          </div>
          <details className="upstream-details">
            <summary>{t('common.details')}</summary>
            <dl className="facts">
              <dt>{t('upstreams.protocol')}</dt><dd>{protocols[item.protocol]}</dd>
              <dt>{t('upstreams.baseUrl')}</dt>
              <dd>{item.baseUrl} {item.baseUrl.startsWith('http://') && <HttpRisk />}</dd>
              <dt>{t('upstreams.apiKey')}</dt><dd>{t(item.apiKeyConfigured ? 'upstreams.configured' : 'upstreams.notConfigured')}</dd>
              <dt>{t('upstreams.timeout')}</dt><dd>{t('jobs.seconds', { seconds: item.timeoutSeconds })}</dd>
            </dl>
          </details>
        </section>
      ))}
    </div>}
    {(!query.isError || ruleSets.length > 0) && <RuleSetList data={data} busy={busy} onEdit={initial => {
      clearError();
      setRuleEdit({ initial, data, targets: items.map(item => savedProposal(item, revision)) });
    }} onDelete={item => setConfirmation({
      title: t('upstreams.deleteRuleSet', { name: item.name }),
      body: t('upstreams.deleteRuleHint'), action: t('common.delete'),
      onAccept: () => update({ deleteRuleSetId: item.id, expectedRevision: revision }, true),
    })} />}
    {draft && renderEditor(draft)}
    {ruleEdit && <RuleSetEditor initial={ruleEdit.initial} data={ruleEdit.data} inline={draft !== null}
      stale={stale} busy={busy} feedback={feedback} clearError={clearError}
      onClose={() => { clearError(); setRuleEdit(null); }}
      onSave={(saveRuleSet, confirmed) => update({ expectedRevision: ruleEdit.data.revision, saveRuleSet }, confirmed)}
      targets={ruleEdit.targets} onTest={({ expectedRevision, save }, draftInstructions) => setTest({
        proposal: { expectedRevision, save: { ...save, ruleSetId: null }, draftInstructions },
        rules: t('upstreams.ruleDraft'),
      })} />}
    {test && <ReviewTest proposal={test.proposal} rules={test.rules} samples={data.samples} stale={test.proposal.expectedRevision !== revision}
      onClose={() => setTest(null)}
      onEdit={draft || ruleEdit ? null : () => {
        const provider = items.find(item => item.id === test.proposal.save.id)!;
        setTest(null);
        open(provider);
      }} />}
    <ConfirmDialog confirmation={confirmation} onCancel={() => setConfirmation(null)} />
  </>;
}
