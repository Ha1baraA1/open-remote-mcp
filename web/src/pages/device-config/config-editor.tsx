import { Plus, Trash2 } from 'lucide-react';
import { useId, type ReactNode } from 'react';

import { Timestamp } from '@/components/indicators/timestamp';
import { HelpTip } from '@/components/overlays/help-tip';
import { Button } from '@/components/ui/button';
import { OptionalMark } from '@/components/ui/optional-mark';
import { Switch } from '@/components/ui/switch';
import type { Draft, DraftFields, EnvRow } from '@/lib/device-config-draft';
import { useI18n } from '@/lib/i18n';
import { useConfigLabels } from './status-banners';
import type { Shell } from './types';

type SectionProps = { draft: Draft; onChange: (patch: Partial<DraftFields>) => void; disabled: boolean };

function ConfigSection({ group, disabled, children }: {
  group: 'files' | 'search' | 'terminal';
  disabled: boolean;
  children: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <fieldset className="card" disabled={disabled}>
      <legend className="field-label-row">
        {t(`deviceConfig.group.${group}`)}
        <HelpTip label={t(`deviceConfig.help.${group}Label`)} content={t(`deviceConfig.help.${group}Rules`)} />
      </legend>
      {children}
    </fieldset>
  );
}

function FilesSection({ draft, onChange, disabled, windows }: SectionProps & { windows: boolean }) {
  const { t } = useI18n();
  const pathHint = useId();
  const fields = [
    ['allowedRoots', t('deviceConfig.workspaceOnly')],
    ['denyNames', '.env\n.git'],
    ['denyPaths', windows ? 'C:\\work\\private' : '/srv/work/private'],
    ['readonlyPaths', windows ? 'C:\\work\\docs' : '/srv/work/docs'],
  ] as const;
  return (
    <ConfigSection group="files" disabled={disabled}>
      <label className="field">{t('deviceConfig.field.workspace')}
        <input value={draft.workspace} required spellCheck={false} aria-describedby={pathHint}
          onChange={event => onChange({ workspace: event.currentTarget.value })} />
      </label>
      <p className="hint" id={pathHint}>{t('deviceConfig.constraint.files')}</p>
      {fields.map(([name, placeholder]) => (
        <label className="field" key={name}>
          <span>{t(`deviceConfig.field.${name}`)}<OptionalMark /></span>
          <textarea rows={2} value={draft[name]} placeholder={placeholder} spellCheck={false}
            onChange={event => onChange({ [name]: event.currentTarget.value })} />
        </label>
      ))}
    </ConfigSection>
  );
}

function RemoveButton({ onClick }: { onClick: () => void }) {
  const { t } = useI18n();
  return <Button variant="ghost" aria-label={t('deviceConfig.remove')} onClick={onClick}><Trash2 className="icon" aria-hidden="true" /></Button>;
}

function SearchSection({ draft, onChange, disabled }: SectionProps) {
  const { t } = useI18n();
  function editFile(index: number, change: Partial<DraftFields['ignoreFiles'][number]>) {
    onChange({ ignoreFiles: draft.ignoreFiles.map((item, i) => i === index ? { ...item, ...change } : item) });
  }
  function editRule(index: number, change: Partial<DraftFields['ignoreRules'][number]>) {
    onChange({ ignoreRules: draft.ignoreRules.map((item, i) => i === index ? { ...item, ...change } : item) });
  }
  return (
    <ConfigSection group="search" disabled={disabled}>
      <label className="field">{t('deviceConfig.engine')}
        <select value={draft.engine} onChange={event => onChange({ engine: event.currentTarget.value })}>
          <option value="auto">{t('deviceConfig.engineAuto')}</option>
          <option value="native">{t('deviceConfig.engineNative')}</option>
          <option value="rg">{t('deviceConfig.engineRg')}</option>
        </select>
      </label>
      {draft.ignoreFiles.map((entry, index) => (
        <div className="config-entry" key={index}>
          <label className="field">{t('deviceConfig.ignoreRoot', { index: index + 1 })}
            <input value={entry.root} spellCheck={false} onChange={event => editFile(index, { root: event.currentTarget.value })} />
          </label>
          <label className="field">{t('deviceConfig.ignoreFile', { index: index + 1 })}
            <input value={entry.file} spellCheck={false} onChange={event => editFile(index, { file: event.currentTarget.value })} />
          </label>
          <RemoveButton onClick={() => onChange({ ignoreFiles: draft.ignoreFiles.filter((_, i) => i !== index) })} />
        </div>
      ))}
      <Button onClick={() => onChange({ ignoreFiles: [...draft.ignoreFiles, { root: '.', file: '' }] })}>
        <Plus className="icon" aria-hidden="true" />{t('deviceConfig.addFile')}
      </Button>
      {draft.ignoreRules.map((entry, index) => (
        <div className="config-entry" key={index}>
          <label className="field">{t('deviceConfig.rulePath', { index: index + 1 })}
            <input value={entry.path} spellCheck={false} onChange={event => editRule(index, { path: event.currentTarget.value })} />
          </label>
          <label className="field">{t('deviceConfig.ruleMode', { index: index + 1 })}
            <select value={entry.mode} onChange={event => editRule(index, { mode: event.currentTarget.value })}>
              <option value="respect">{t('deviceConfig.modeRespect')}</option>
              <option value="skip">{t('deviceConfig.modeSkip')}</option>
            </select>
          </label>
          <RemoveButton onClick={() => onChange({ ignoreRules: draft.ignoreRules.filter((_, i) => i !== index) })} />
        </div>
      ))}
      <Button onClick={() => onChange({ ignoreRules: [...draft.ignoreRules, { path: '', mode: 'skip' }] })}>
        <Plus className="icon" aria-hidden="true" />{t('deviceConfig.addRule')}
      </Button>
    </ConfigSection>
  );
}

function EnvEditorRow({ row, onChange, onRemove }: { row: EnvRow; onChange: (patch: Partial<EnvRow>) => void; onRemove: () => void }) {
  const { t } = useI18n();
  const labels = useConfigLabels();
  const { restore, mode } = row;
  const explicitEmpty = mode === 'value' && !row.requiresValue && row.value === '' && (row.hashed || Boolean(restore));
  return (
    <div className="config-env">
      <label className="field">{t('deviceConfig.envName')}
        <input value={row.name} disabled={row.mode !== 'value'} spellCheck={false} onChange={event => onChange({ name: event.currentTarget.value })} />
      </label>
      {mode === 'value' ? (
        <div className="field">
          <label className="field">
            <span>{t('deviceConfig.envValue')}{!row.hashed && !restore && <OptionalMark />}</span>
            <textarea aria-label={`${t('deviceConfig.envValue')} ${row.name}`} rows={2} value={row.value} spellCheck={false} autoComplete="off"
              placeholder={row.hashed ? t('deviceConfig.envRetype') : '${env:NAME}'} onChange={event => {
                const value = event.currentTarget.value;
                onChange({ value, requiresValue: value === '' && (row.hashed || Boolean(restore)) });
              }} />
          </label>
          {(row.requiresValue || explicitEmpty || restore) && <div className="actions">
            {explicitEmpty && <span className="badge">{t('deviceConfig.envEmptySelected')}</span>}
            {row.requiresValue && <Button onClick={() => onChange({ value: '', requiresValue: false })}>{t('deviceConfig.envUseEmpty')}</Button>}
            {explicitEmpty && <Button onClick={() => onChange({ value: '', requiresValue: true })}>{t('deviceConfig.envEditValue')}</Button>}
            {restore && <Button onClick={() => onChange({ ...restore, value: '', requiresValue: false, restore: undefined })}>{t('deviceConfig.envCancelReplace')}</Button>}
          </div>}
        </div>
      ) : (
        <div className="field">{t('deviceConfig.envValue')}
          <span className="hint">{t('deviceConfig.secretSet')}{row.meta && <>
            {' · '}{row.meta.uncertain && `${t('deviceConfig.envOriginSince')} `}
            <Timestamp value={row.meta.updatedAt} /> · {labels.source(row.meta.source)}
          </>}</span>
          <Button onClick={() => onChange({
            restore: { name: row.name, mode, fromVersion: row.fromVersion },
            mode: 'value', value: '', requiresValue: true,
          })}>{t('deviceConfig.envReplace')}</Button>
        </div>
      )}
      <RemoveButton onClick={onRemove} />
    </div>
  );
}

function TerminalEnvSection({ draft, onChange, disabled, shells }: SectionProps & { shells: Shell[] }) {
  const { t } = useI18n();
  const supportedShells = shells.filter(shell => shell.supported);
  const unsupportedShells = shells.filter(shell => !shell.supported);

  function addEnv() {
    const key = Math.max(0, ...draft.env.map(row => row.key)) + 1;
    onChange({ env: [...draft.env, { key, name: '', mode: 'value', value: '', fromVersion: 0, hashed: false, requiresValue: false }] });
  }

  function renderShellOption(shell: Shell) {
    return (
      <option key={shell.path} value={shell.path} disabled={!shell.supported || !shell.allowed}>
        {shell.path}{!shell.supported && ` (${t('deviceConfig.shellUnsupported')})`}{shell.auto && ` · ${t('deviceConfig.shellDetected')}`}
      </option>
    );
  }

  return (
    <ConfigSection group="terminal" disabled={disabled}>
      <label className="field">{t('deviceConfig.field.shell')}
        <select value={draft.shell} onChange={event => onChange({ shell: event.currentTarget.value })}>
          <option value="">{t('deviceConfig.shellAuto')}</option>
          {draft.shell && !shells.some(shell => shell.path === draft.shell) && (
            <option value={draft.shell} disabled>{draft.shell} ({t('deviceConfig.shellUnavailable')})</option>
          )}
          {unsupportedShells.length > 0 ? (
            <>
              {supportedShells.length > 0 && (
                <optgroup label={t('deviceConfig.shellSupportedGroup')}>
                  {supportedShells.map(renderShellOption)}
                </optgroup>
              )}
              <optgroup label={t('deviceConfig.shellUnsupportedGroup')}>
                {unsupportedShells.map(renderShellOption)}
              </optgroup>
            </>
          ) : (
            supportedShells.map(renderShellOption)
          )}
        </select>
      </label>
      <Switch checked={draft.loginEnv} onCheckedChange={loginEnv => onChange({ loginEnv })} label={t('deviceConfig.field.loginEnv')} />
      <div className="config-subgroup">
        <h3 className="field-label-row">
          {t('deviceConfig.field.env')}
          <HelpTip label={t('common.helpFor', { title: t('deviceConfig.field.env') })} content={t('deviceConfig.help.env')} />
        </h3>
        <p className="hint">{t('deviceConfig.constraint.env')}</p>
        {draft.env.map(row => <EnvEditorRow key={row.key} row={row}
          onChange={change => onChange({ env: draft.env.map(item => item.key === row.key ? { ...item, ...change } : item) })}
          onRemove={() => onChange({ env: draft.env.filter(item => item.key !== row.key) })}
        />)}
        <Button onClick={addEnv}><Plus className="icon" aria-hidden="true" />{t('deviceConfig.addEnv')}</Button>
      </div>
    </ConfigSection>
  );
}

type EditorProps = SectionProps & {
  formId: string; windows: boolean; shells: Shell[]; busy: boolean; canReview: boolean; onReview: () => void;
};

export function ConfigEditor({ formId, windows, shells, busy, canReview, onReview, ...fields }: EditorProps) {
  return (
    <form
      id={formId}
      className="card-list config-editor-form"
      aria-busy={busy}
      onKeyDown={event => {
        if (event.key === 'Enter' && !event.nativeEvent.isComposing && event.target instanceof HTMLInputElement) {
          event.preventDefault();
        }
      }}
      onSubmit={event => { event.preventDefault(); if (canReview) onReview(); }}
    >
      <FilesSection {...fields} windows={windows} />
      <SearchSection {...fields} />
      <TerminalEnvSection {...fields} shells={shells} />
    </form>
  );
}
