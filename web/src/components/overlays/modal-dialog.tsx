import { X } from 'lucide-react';
import { useCallback, useEffect, useLayoutEffect, useRef, useSyncExternalStore } from 'react';
import type { ReactNode, RefObject } from 'react';

import { Button } from '@/components/ui/button';
import { useLeaveProtection } from '@/hooks/use-leave-protection';
import { useI18n } from '@/lib/i18n';

type ActiveDialogEntry = {
  dialog: HTMLDialogElement;
  variant: 'modal' | 'drawer';
  back: RefObject<(() => void) | null>;
};

type DialogHostSnapshot = {
  host: HTMLDialogElement | null;
  drawerOpen: boolean;
  epoch: number;
};

const activeDialogs: ActiveDialogEntry[] = [];
const listeners = new Set<() => void>();
const serverSnapshot: DialogHostSnapshot = { host: null, drawerOpen: false, epoch: 0 };
let currentSnapshot: DialogHostSnapshot = serverSnapshot;

function emitDialogStackChange() {
  activeDialogs.forEach(({ dialog }, index) => {
    dialog.classList.toggle('modal--underlay', index < activeDialogs.length - 1);
  });
  currentSnapshot = {
    host: activeDialogs.at(-1)?.dialog ?? null,
    drawerOpen: activeDialogs.some(entry => entry.variant === 'drawer'),
    epoch: currentSnapshot.epoch + 1,
  };
  for (const listener of listeners) listener();
}

function registerActiveDialog(dialog: HTMLDialogElement, variant: 'modal' | 'drawer', back: ActiveDialogEntry['back']) {
  const existing = activeDialogs.findIndex(entry => entry.dialog === dialog);
  if (existing !== -1) activeDialogs.splice(existing, 1);
  activeDialogs.push({ dialog, variant, back });
  emitDialogStackChange();
}

function unregisterActiveDialog(dialog: HTMLDialogElement) {
  const index = activeDialogs.findIndex(entry => entry.dialog === dialog);
  if (index === -1) return;
  activeDialogs.splice(index, 1);
  dialog.classList.remove('modal--underlay');
  emitDialogStackChange();
}

function subscribeDialogStack(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export function useActiveDialogHost(): DialogHostSnapshot {
  return useSyncExternalStore(subscribeDialogStack, () => currentSnapshot, () => serverSnapshot);
}

export function handleModalBack(routed: boolean): boolean {
  const top = activeDialogs.at(-1);
  if (top?.variant !== 'modal' || (!routed && top.dialog.getAttribute('role') !== 'alertdialog')) return false;
  // Keep the editor mounted while a write is awaiting reauthentication.
  if (!top.back.current) return activeDialogs.at(-2)?.variant === 'modal';
  top.back.current();
  return true;
}

function rememberOpener() {
  const target = document.activeElement;
  if (!(target instanceof HTMLElement) || target === document.body) return null;
  // Chromium restores input focus but resets the selection when closing a nested dialog.
  const selection = (target instanceof HTMLTextAreaElement || target instanceof HTMLInputElement) && target.selectionStart !== null
    ? { field: target, start: target.selectionStart, end: target.selectionEnd, direction: target.selectionDirection,
      top: target.scrollTop, left: target.scrollLeft } : null;
  return () => {
    if (!target.isConnected || target.closest('dialog') !== currentSnapshot.host) return;
    // Discard may also remove the editor beneath a still-open confirmation in the same commit.
    if (document.activeElement === document.body) {
      target.focus({ preventScroll: true });
      target.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
    if (selection && document.activeElement === selection.field) {
      selection.field.setSelectionRange(selection.start, selection.end, selection.direction ?? undefined);
      selection.field.scrollTop = selection.top;
      selection.field.scrollLeft = selection.left;
    }
  };
}

type ModalDialogProps = {
  open: boolean;
  onClose: () => void;
  onBack?: () => void;
  busy?: boolean;
  dirty?: boolean;
  protectDraft?: boolean;
  variant?: 'modal' | 'drawer';
  wide?: boolean;
  exiting?: boolean;
  dialogRef?: RefObject<HTMLDialogElement | null>;
  role?: 'dialog' | 'alertdialog';
  backdropDismiss?: boolean;
  ariaLabelledBy?: string;
  ariaDescribedBy?: string;
  header?: ReactNode;
  footer?: ReactNode;
  bodyClassName?: string;
  children: ReactNode;
};

export function ModalDialog({
  open,
  onClose,
  onBack,
  busy = false,
  dirty = false,
  protectDraft = false,
  variant = 'modal',
  wide = false,
  exiting = false,
  dialogRef: suppliedDialogRef,
  role,
  backdropDismiss = !dirty && role !== 'alertdialog',
  ariaLabelledBy,
  ariaDescribedBy,
  header,
  footer,
  bodyClassName,
  children,
}: ModalDialogProps) {
  const { t } = useI18n();
  useLeaveProtection(open && !exiting && dirty && protectDraft ? (busy ? 'saving' : 'draft') : null);
  const localDialogRef = useRef<HTMLDialogElement>(null);
  const dialogRef = suppliedDialogRef ?? localDialogRef;
  const mouseDownOnBackdrop = useRef(false);
  const pendingProgrammaticCloses = useRef(0);
  const restoreOpener = useRef<(() => void) | null>(null);
  const back = useRef<(() => void) | null>(null);
  const structured = variant === 'modal' && (header !== undefined || footer !== undefined);

  const close = useCallback((dialog: HTMLDialogElement) => {
    pendingProgrammaticCloses.current++;
    dialog.close();
    if (restoreOpener.current) queueMicrotask(restoreOpener.current);
    restoreOpener.current = null;
  }, []);

  useLayoutEffect(() => {
    back.current = busy ? () => {} : onBack ?? (role === 'alertdialog' || (dirty && protectDraft) ? onClose : null);
  }, [busy, dirty, onBack, onClose, protectDraft, role]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      const keyboardOpen = document.activeElement?.matches(':focus-visible');
      if (variant === 'modal') restoreOpener.current = rememberOpener();
      dialog.showModal();
      const initial = dialog.querySelector<HTMLElement>('[data-autofocus="true"]:not(:disabled)');
      if (initial) initial.focus({ preventScroll: true });
      else if (!keyboardOpen) dialog.focus({ preventScroll: true });
    } else if (!open && dialog.open) {
      close(dialog);
    }
    if (open && !exiting) {
      registerActiveDialog(dialog, variant, back);
    } else {
      unregisterActiveDialog(dialog);
    }
  }, [close, dialogRef, exiting, open, variant]);

  // Close before React removes the dialog so the browser can restore focus to its opener.
  useLayoutEffect(() => {
    const dialog = dialogRef.current;
    return () => {
      if (dialog) unregisterActiveDialog(dialog);
      if (dialog?.open) close(dialog);
    };
  }, [close, dialogRef]);

  const dismissLabel = t('common.dismiss');

  return (
    <dialog
      ref={dialogRef}
      className={[
        'modal',
        variant === 'drawer' && 'modal--drawer',
        wide && 'modal--wide',
        structured && 'modal--structured',
        exiting && 'modal--exiting',
      ].filter(Boolean).join(' ')}
      role={role}
      aria-labelledby={open ? ariaLabelledBy : undefined}
      aria-describedby={open ? ariaDescribedBy : undefined}
      onCancel={event => {
        if (event.target !== event.currentTarget) return;
        event.preventDefault();
        if (!busy) (onBack ?? onClose)();
      }}
      onClose={event => {
        if (event.target !== event.currentTarget) return;
        if (pendingProgrammaticCloses.current) {
          pendingProgrammaticCloses.current--;
          return;
        }
        if (!open || exiting) return;
        const dialog = dialogRef.current;
        if (dialog && !dialog.open) {
          dialog.showModal();
        }
        if (!busy) onClose();
      }}
      onMouseDown={event => {
        mouseDownOnBackdrop.current = event.button === 0 && event.target === event.currentTarget;
      }}
      onMouseUp={event => {
        const startedOnBackdrop = mouseDownOnBackdrop.current;
        mouseDownOnBackdrop.current = false;
        if (backdropDismiss && !busy && event.button === 0 && startedOnBackdrop && event.target === event.currentTarget) {
          onClose();
        }
      }}
    >
      {(open || variant === 'drawer') && (
        <div className="modal-content" inert={exiting || undefined}>
          {structured ? (
            <>
              {header !== undefined && (
                <header className="modal-header">
                  <div className="modal-header-copy">{header}</div>
                  {role !== 'alertdialog' && <Button
                    variant="ghost"
                    className="side-drawer-close"
                    aria-label={dismissLabel}
                    title={dismissLabel}
                    disabled={busy}
                    onClick={onClose}
                  >
                    <X className="icon" aria-hidden="true" />
                  </Button>}
                </header>
              )}
              <div className={['modal-body', bodyClassName].filter(Boolean).join(' ')}>{children}</div>
              {footer !== undefined && <footer className="modal-footer">{footer}</footer>}
            </>
          ) : children}
        </div>
      )}
    </dialog>
  );
}
