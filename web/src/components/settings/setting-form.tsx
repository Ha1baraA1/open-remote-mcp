import { useId, useLayoutEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';

import { ConfirmDialog, type Confirmation } from '@/components/overlays/confirm-dialog';
import { HelpTip } from '@/components/overlays/help-tip';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { OptionalMark } from '@/components/ui/optional-mark';
import { useLeaveProtection } from '@/hooks/use-leave-protection';
import { usePendingAction } from '@/hooks/use-pending-action';
import { isReauthCancelled } from '@/lib/api';
import { useI18n } from '@/lib/i18n';

export function useFormAction(reset?: () => void) {
  const { pending: busy, run } = usePendingAction();
  const [error, setError] = useState<unknown>(null);
  const clearError = () => setError(null);

  function attempt<T>(operation: () => Promise<T>) {
    return run(async () => {
      clearError();
      reset?.();
      try {
        return await operation();
      } catch (err) {
        if (!isReauthCancelled(err)) setError(err);
      }
    });
  }

  return { busy, error, clearError, attempt };
}

export function EditableSetting({ id, title, summary, help, open, onToggle, dirty, busy, children }: {
  id: string;
  title: string;
  summary: ReactNode;
  help?: string;
  open: boolean;
  onToggle: (open: boolean) => void;
  dirty: boolean;
  busy: boolean;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const toggle = useRef<HTMLButtonElement>(null);
  const editor = useRef<HTMLDivElement>(null);
  const wasOpen = useRef(false);
  useLayoutEffect(() => {
    if (open) {
      const first = editor.current!.querySelector<HTMLElement>('input, [role=switch]')!;
      first.focus({ preventScroll: true });
      editor.current!.scrollIntoView({ block: 'nearest' });
      first.scrollIntoView({ block: 'nearest' });
    } else if (wasOpen.current) {
      toggle.current!.focus();
    }
    wasOpen.current = open;
  }, [open]);
  return (
    <section className="settings-row" aria-labelledby={id}>
      <div className="settings-summary">
        <div className="field-label-row">
          <h2 id={id}>{title}</h2>
          {help && <HelpTip label={t('common.helpFor', { title })} content={help} />}
        </div>
        <div className="settings-value">{summary}</div>
        <Button ref={toggle} variant={open ? 'ghost' : 'outline'} disabled={busy}
          id={`${id}-toggle`} aria-labelledby={`${id}-toggle ${id}`} aria-expanded={open} aria-controls={`${id}-editor`}
          onClick={() => onToggle(!open)}>
          {t(open ? 'adminSettings.collapse' : dirty ? 'adminSettings.resume' : 'common.edit')}
        </Button>
      </div>
      <div className="settings-editor" id={`${id}-editor`} ref={editor} hidden={!open}
        onKeyDown={event => {
          if (event.key !== 'Escape' || busy || event.defaultPrevented || event.nativeEvent.isComposing ||
            event.currentTarget.querySelector('dialog[open], :popover-open')) return;
          event.preventDefault();
          onToggle(false);
        }}>
        {open && children}
      </div>
    </section>
  );
}

export function SettingForm({ name, label, placeholder, initial, disabled, onSave, onCancel, clearError, confirmChange, helpTip, type, maxLength, row }: {
  name: string;
  label: string;
  placeholder: string;
  initial: string;
  disabled: boolean;
  onSave: (value: string) => Promise<boolean | undefined>;
  onCancel?: () => void;
  clearError?: () => void;
  confirmChange?: (value: string) => Omit<Confirmation, 'onAccept'>;
  helpTip?: string;
  type: 'text' | 'url';
  maxLength?: number;
  row?: { id: string; title: string; summary: ReactNode; scope: string; error: ReactNode };
}) {
  const { t } = useI18n();
  const inputId = useId();
  const [draft, setDraft] = useState<{ value: string; original: string } | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [open, setOpen] = useState(false);
  const value = draft ? draft.value : initial;
  const stale = draft !== null && draft.original !== initial;
  useLeaveProtection(draft ? (disabled ? 'saving' : 'draft') : null);

  async function save() {
    if (await onSave(value)) {
      setDraft(null);
      setOpen(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (disabled || !draft || stale) return;
    if (confirmChange) setConfirming(true);
    else void save();
  }

  const form = (
    <form className="setting-form" onSubmit={submit}>
      <div className="field-label-row">
        <label htmlFor={inputId}>{label}<OptionalMark /></label>
        {helpTip && <HelpTip label={t('common.helpFor', { title: label })} content={helpTip} />}
      </div>
      <input id={inputId} name={name} type={type} value={value} placeholder={placeholder} maxLength={maxLength} disabled={disabled}
        autoFocus={Boolean(onCancel)} onChange={event => {
          const next = event.currentTarget.value;
          clearError?.();
          setDraft(next === initial ? null : { value: next, original: draft ? draft.original : initial });
          setConfirming(false);
        }} />
      {row && <p className="hint">{row.scope}</p>}
      {row && row.error}
      {stale && <Notice warning>{t('adminSettings.approvalConflict')}</Notice>}
      {(draft || onCancel || row) && <div className="actions actions-end">
        {draft && <span className="hint">{t('adminSettings.unsaved')}</span>}
        <Button disabled={disabled} onClick={() => {
          clearError?.();
          setDraft(null);
          setConfirming(false);
          setOpen(false);
          onCancel?.();
        }}>{t('common.cancel')}</Button>
        <Button type="submit" variant="primary" disabled={disabled || !draft || stale}>{t('common.save')}</Button>
      </div>}
      {confirmChange && confirming && !stale && !disabled && (
        <ConfirmDialog confirmation={{ ...confirmChange(value), onAccept: save }} onCancel={() => setConfirming(false)} />
      )}
    </form>
  );
  if (!row) return form;
  return <EditableSetting id={row.id} title={row.title} summary={row.summary} open={open} onToggle={setOpen}
    dirty={draft !== null} busy={disabled}>{form}</EditableSetting>;
}
