import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Plus } from 'lucide-react';
import { useCallback, useId, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { useNavigate } from 'react-router';

import { ConfirmDialog, discardConfirmation } from '@/components/overlays/confirm-dialog';
import { ModalDialog } from '@/components/overlays/modal-dialog';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { useLeaveProtection } from '@/hooks/use-leave-protection';
import { useMountedRef } from '@/hooks/use-mounted';
import { usePendingAction } from '@/hooks/use-pending-action';
import { apiPost, ApiProblemError, isReauthCancelled, PROBLEM_CODES, type MutationResult } from '@/lib/api';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';

export type IssuedSecret = MutationResult & { secretPath: string };
export type Issuance = ReturnType<typeof useSecretIssuance>;

// Creating and rotating both leave the list to reveal a one-time secret.
// Hold the same guard through successful navigation so a second reply cannot be lost.
export function useSecretIssuance(resource: 'devices' | 'tokens') {
  const { pending, begin, end } = usePendingAction();
  const navigate = useNavigate();
  const destination = useRef<string | null>(null);
  useLeaveProtection(pending ? destination : null);
  const mounted = useMountedRef();
  const reveal = useCallback(({ secretPath, noticeCode }: Partial<IssuedSecret>) => {
    const prefix = resource === 'devices' ? '/devices/token/' : '/tokens/secret/';
    if (!secretPath?.startsWith(prefix) || !/^[\w-]+$/.test(secretPath.slice(prefix.length))) {
      throw new ApiProblemError(200, { code: PROBLEM_CODES.INVALID_RESPONSE });
    }
    if (mounted.current) {
      destination.current = secretPath;
      void navigate(secretPath, { state: { noticeCode } });
    }
  }, [mounted, navigate, resource]);
  return { pending, begin, end, reveal, resource };
}

export function CredentialField({ label, error, onChange, ...input }: {
  label: string;
  error: string;
  name: 'id' | 'name';
  pattern: string;
  maxLength: number;
  placeholder: string;
  readOnly: boolean;
  value: string;
  onChange: (value: string) => void;
}) {
  const id = useId();
  const [invalid, setInvalid] = useState(false);
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input
        {...input}
        id={id}
        data-autofocus="true"
        required
        aria-invalid={invalid || undefined}
        aria-describedby={invalid ? id + '-error' : undefined}
        onInvalid={event => {
          event.preventDefault();
          setInvalid(true);
          event.currentTarget.focus();
        }}
        onChange={event => {
          onChange(event.currentTarget.value);
          if (invalid && event.currentTarget.validity.valid) setInvalid(false);
        }}
      />
      {invalid && <span id={id + '-error'} role="alert" className="credential-field-error">{error}</span>}
    </div>
  );
}

export function CreateCredential({
  issuance,
  disabled,
  invalid,
  dirty,
  onOpen,
  body,
  summary,
  children,
}: {
  issuance: Issuance;
  disabled?: boolean;
  invalid: boolean;
  dirty: boolean;
  onOpen: () => void;
  body: () => object;
  summary?: ReactNode;
  children: (saving: boolean) => ReactNode;
}) {
  const { resource } = issuance;
  const shouldConfirmDiscard = resource === 'tokens';
  const { t, translateError } = useI18n();
  const client = useQueryClient();
  const titleId = useId();
  const formId = useId();
  const [open, setOpen] = useState(false);
  const [confirmingDiscard, setConfirmingDiscard] = useState(false);

  const { mutate, isPending: saving, error, reset } = useMutation({
    mutationFn: (data: object) => apiPost<IssuedSecret>(`/api/${resource}`, data),
    gcTime: 0,
    onSuccess: async result => {
      if (resource === 'devices') await client.cancelQueries({ queryKey: queryKeys.devices, exact: true });
      issuance.reveal(result);
      setConfirmingDiscard(false);
      setOpen(false);
    },
    onError: err => {
      issuance.end();
      if (isReauthCancelled(err)) reset();
    },
    onSettled: (result, err) => {
      if (result || (resource === 'tokens' && !isReauthCancelled(err))) void client.invalidateQueries({ queryKey: queryKeys[resource] });
    },
  });

  function show() {
    reset();
    setConfirmingDiscard(false);
    onOpen();
    setOpen(true);
  }

  function closeImmediately() {
    setConfirmingDiscard(false);
    setOpen(false);
  }

  function requestClose() {
    if (saving) return;
    if (dirty && shouldConfirmDiscard) {
      setConfirmingDiscard(true);
      return;
    }
    closeImmediately();
  }

  const blocked = disabled || issuance.pending;
  const submitDisabled = blocked || invalid || saving;
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitDisabled || !issuance.begin()) return;
    mutate(body());
  }

  return (
    <>
      <Button variant="primary" disabled={blocked} aria-label={t(`${resource}.new`)} onClick={show}>
        <Plus className="icon" aria-hidden="true" /><span className="create-label">{t(`${resource}.new`)}</span>
      </Button>
      <ModalDialog
        open={open}
        wide={resource === 'tokens'}
        busy={saving}
        dirty={dirty}
        protectDraft={shouldConfirmDiscard}
        ariaLabelledBy={titleId}
        onClose={requestClose}
        header={<h2 id={titleId}>{t(`${resource}.createTitle`)}</h2>}
        footer={
          <>
            {summary}
            <Button onClick={requestClose} disabled={saving}>{t('common.cancel')}</Button>
            <Button variant="primary" type="submit" form={formId} disabled={submitDisabled}>
              {saving ? t(`${resource}.creating`) : t(`${resource}.createSubmit`)}
            </Button>
          </>
        }
      >
        {error != null && !isReauthCancelled(error) && <Notice error>{translateError(error, `${resource}.createFailed`)}</Notice>}
        <form id={formId} className="stack credential-form" onSubmit={submit} aria-busy={saving}>
          {children(saving)}
          <p className="hint credential-claim-hint">{t(`${resource}.createHint`)}</p>
        </form>
      </ModalDialog>
      <ConfirmDialog
        confirmation={open && confirmingDiscard ? discardConfirmation(t, closeImmediately) : null}
        onCancel={() => setConfirmingDiscard(false)}
      />
    </>
  );
}
