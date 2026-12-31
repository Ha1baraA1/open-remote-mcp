import { X } from 'lucide-react';
import { useEffect, useId, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { useLocation } from 'react-router';

import { Button } from '@/components/ui/button';
import { useI18n } from '@/lib/i18n';
import { ConfirmDialog, discardConfirmation } from './confirm-dialog';
import { ModalDialog } from './modal-dialog';

type SideDrawerProps = {
  title: string;
  heading: ReactNode;
  busy?: boolean;
  dirty?: boolean;
  confirmDiscard?: boolean;
  onClose: () => void;
  children: (close: (afterClose?: () => void) => void) => ReactNode;
};

export function SideDrawer({
  title,
  heading,
  busy = false,
  dirty = false,
  confirmDiscard = false,
  onClose,
  children,
}: SideDrawerProps) {
  const { t } = useI18n();
  const { key } = useLocation();
  const titleId = useId();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const closeTimer = useRef<number | undefined>(undefined);
  const [exiting, setExiting] = useState(false);
  const [confirmingDiscard, setConfirmingDiscard] = useState(false);

  useEffect(() => () => window.clearTimeout(closeTimer.current), []);

  // A lazy destination can own the history entry before React removes the previous drawer.
  function currentEntry() {
    return (window.history.state?.key ?? 'default') === key;
  }

  function requestClose(afterClose?: () => void) {
    if (busy || closeTimer.current !== undefined || !currentEntry()) return;
    setConfirmingDiscard(false);
    setExiting(true);
    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    // Keep the dialog modal while it slides out so the background stays inert.
    closeTimer.current = window.setTimeout(() => {
      if (!currentEntry()) {
        closeTimer.current = undefined;
        setExiting(false);
        return;
      }
      dialogRef.current?.close();
      onClose();
      afterClose?.();
    }, reducedMotion ? 0 : 230);
  }

  function attemptClose() {
    if (busy || closeTimer.current !== undefined) return;
    if (dirty && confirmDiscard) {
      setConfirmingDiscard(true);
      return;
    }
    requestClose();
  }

  return (
    <>
      <ModalDialog
        open
        variant="drawer"
        busy={busy}
        dirty={dirty}
        protectDraft={confirmDiscard}
        exiting={exiting}
        dialogRef={dialogRef}
        ariaLabelledBy={titleId}
        onClose={attemptClose}
      >
        <header className="side-drawer-header">
          <h2 id={titleId} className="sr-only" tabIndex={-1} data-autofocus="true">{title}</h2>
          <div className="side-drawer-heading">{heading}</div>
          <Button
            variant="ghost"
            className="side-drawer-close"
            aria-label={t('common.dismiss')}
            title={t('common.dismiss')}
            disabled={busy}
            onClick={attemptClose}
          >
            <X className="icon" aria-hidden="true" />
          </Button>
        </header>
        <div className="side-drawer-body">{children(requestClose)}</div>
      </ModalDialog>
      <ConfirmDialog
        confirmation={confirmingDiscard ? discardConfirmation(t, () => requestClose()) : null}
        onCancel={() => setConfirmingDiscard(false)}
      />
    </>
  );
}
