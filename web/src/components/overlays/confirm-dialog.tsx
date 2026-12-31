import { useId, useRef, useState, type ReactElement } from 'react';

import { Button } from '@/components/ui/button';
import { useI18n } from '@/lib/i18n';
import { ModalDialog } from './modal-dialog';

export type Confirmation = {
  title: string;
  body: string | ReactElement;
  action: string;
  target?: { kind: 'instance' | 'username' | 'phrase' | 'device'; value: string };
  onAccept: () => void;
};

export function discardConfirmation(t: ReturnType<typeof useI18n>['t'], onAccept: () => void): Confirmation {
  return {
    title: t('common.discardTitle'),
    body: t('common.discardBody'),
    action: t('common.discardAction'),
    onAccept,
  };
}

type ConfirmDialogProps = {
  confirmation: Confirmation | null;
  onCancel: () => void;
  onDismiss?: () => void;
};

export function ConfirmDialog({ confirmation, onCancel, onDismiss }: ConfirmDialogProps) {
  if (!confirmation) return null;
  const { target } = confirmation;
  // A different action or target must never inherit a previous match.
  const key = target ? JSON.stringify([target.kind, target.value, confirmation.action]) : confirmation.action;
  return <Prompt key={key} confirmation={confirmation} onCancel={onCancel} onDismiss={onDismiss} />;
}

function Prompt({ confirmation, onCancel, onDismiss }: ConfirmDialogProps & { confirmation: Confirmation }) {
  const { t } = useI18n();
  const id = useId();
  const { target } = confirmation;
  const [input, setInput] = useState('');
  const [composing, setComposing] = useState(false);
  const accepted = useRef(false);
  const matched = !target || (!composing && input.length > 0 && input === target.value);
  const mismatch = target && !composing && !target.value.startsWith(input);

  function accept() {
    if (!matched || accepted.current) return;
    accepted.current = true;
    (onDismiss ?? onCancel)();
    confirmation.onAccept();
  }

  return (
    <ModalDialog
      open
      onClose={onCancel}
      role="alertdialog"
      ariaLabelledBy={`${id}-title`}
      ariaDescribedBy={`${id}-body`}
      header={<h2 id={`${id}-title`}>{confirmation.title}</h2>}
      footer={(
        <>
          <Button data-autofocus="true" onClick={onCancel}>{t('common.cancel')}</Button>
          <Button className="danger" disabled={!matched} onClick={accept}>{confirmation.action}</Button>
        </>
      )}
    >
      <div id={`${id}-body`}>{confirmation.body}</div>
      {target && (
        <div className="field confirm-target">
          <label htmlFor={`${id}-input`}>{t(`confirm.${target.kind}`)}</label>
          <code id={`${id}-target`}>{target.value}</code>
          <input id={`${id}-input`} type="text" required value={input}
            autoComplete="off" autoCapitalize="none" autoCorrect="off" spellCheck={false}
            aria-invalid={mismatch} aria-describedby={`${id}-target ${id}-status`}
            onChange={event => setInput(event.currentTarget.value)}
            onCompositionStart={() => setComposing(true)}
            onCompositionEnd={event => { setInput(event.currentTarget.value); setComposing(false); }}
            onKeyDown={event => {
              if (event.key !== 'Enter') return;
              event.stopPropagation();
              if (!event.nativeEvent.isComposing) event.preventDefault();
            }}
          />
          <span id={`${id}-status`} role="status" className={matched ? 'matched' : mismatch ? 'mismatch' : undefined}>
            {t(matched ? 'confirm.match' : mismatch ? 'confirm.mismatch' : 'confirm.pending')}
          </span>
        </div>
      )}
    </ModalDialog>
  );
}
