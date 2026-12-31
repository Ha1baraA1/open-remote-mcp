import { AlertTriangle, CircleAlert, CircleCheck, Info, X } from 'lucide-react';
import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Link } from 'react-router';

import { Button, buttonClassName } from '@/components/ui/button';
import { useI18n } from '@/lib/i18n';
import { useActiveDialogHost } from './modal-dialog';

type ToastTone = 'success' | 'info' | 'warning' | 'error';

type ToastInput = {
  tone?: ToastTone;
  text: string;
  action?: { label: string; to: string };
};

type ToastItem = {
  id: number;
  tone: ToastTone;
  text: string;
  action?: { label: string; to: string };
};

const defaultDuration: Record<ToastTone, number> = {
  success: 2800,
  info: 3500,
  warning: 5000,
  error: 6000,
};

type ToastPauseReason = 'hover' | 'focus';

type ToastTimer = {
  timer?: number;
  remaining: number;
  startedAt: number;
  hovered: boolean;
  focused: boolean;
};

const ToastActionsContext = createContext<{
  notify: (input: ToastInput) => void;
  dismiss: (id: number) => void;
  pause: (id: number, reason: ToastPauseReason) => void;
  resume: (id: number, reason: ToastPauseReason) => void;
}>({
  notify: () => {},
  dismiss: () => {},
  pause: () => {},
  resume: () => {},
});

const ToastStateContext = createContext<ToastItem[]>([]);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const nextId = useRef(1);
  const timers = useRef(new Map<number, ToastTimer>());

  const clearTimer = useCallback((id: number) => {
    const entry = timers.current.get(id);
    if (entry?.timer !== undefined) {
      window.clearTimeout(entry.timer);
    }
    timers.current.delete(id);
  }, []);

  const dismiss = useCallback((id: number) => {
    clearTimer(id);
    setToasts(current => current.filter(item => item.id !== id));
  }, [clearTimer]);

  const pause = useCallback((id: number, reason: ToastPauseReason) => {
    const entry = timers.current.get(id);
    if (!entry) return;
    if (reason === 'hover') entry.hovered = true;
    else entry.focused = true;
    if (entry.timer === undefined) return;
    window.clearTimeout(entry.timer);
    entry.timer = undefined;
    entry.remaining = Math.max(0, entry.remaining - (performance.now() - entry.startedAt));
  }, []);

  const resume = useCallback((id: number, reason: ToastPauseReason) => {
    const entry = timers.current.get(id);
    if (!entry) return;
    if (reason === 'hover') entry.hovered = false;
    else entry.focused = false;
    if (entry.hovered || entry.focused || entry.timer !== undefined) return;
    if (entry.remaining <= 0) {
      dismiss(id);
      return;
    }
    entry.timer = window.setTimeout(() => dismiss(id), entry.remaining);
    entry.startedAt = performance.now();
  }, [dismiss]);

  const notify = useCallback((input: ToastInput) => {
    const tone: ToastTone = input.tone ?? 'info';
    const duration = defaultDuration[tone];
    const id = nextId.current++;

    const nextItem: ToastItem = { id, tone, text: input.text, action: input.action };
    setToasts(current => {
      const kept = current.length >= 4 ? current.slice(current.length - 3) : current;
      return [...kept, nextItem];
    });
    const timer = window.setTimeout(() => dismiss(id), duration);
    timers.current.set(id, { timer, remaining: duration, startedAt: performance.now(), hovered: false, focused: false });
  }, [dismiss]);

  useEffect(() => {
    const active = new Set(toasts.map(item => item.id));
    for (const id of [...timers.current.keys()]) {
      if (!active.has(id)) clearTimer(id);
    }
  }, [toasts, clearTimer]);

  useEffect(() => () => {
    for (const entry of timers.current.values()) {
      if (entry.timer !== undefined) window.clearTimeout(entry.timer);
    }
    timers.current.clear();
  }, []);

  const actions = useMemo(() => ({ notify, dismiss, pause, resume }), [notify, dismiss, pause, resume]);

  return (
    <ToastActionsContext.Provider value={actions}>
      <ToastStateContext.Provider value={toasts}>
        {children}
      </ToastStateContext.Provider>
    </ToastActionsContext.Provider>
  );
}

export function useToast() {
  return useContext(ToastActionsContext);
}

function ToastIcon({ tone }: { tone: ToastTone }) {
  if (tone === 'success') return <CircleCheck className="icon" aria-hidden="true" />;
  if (tone === 'warning') return <AlertTriangle className="icon" aria-hidden="true" />;
  if (tone === 'error') return <CircleAlert className="icon" aria-hidden="true" />;
  return <Info className="icon" aria-hidden="true" />;
}

export function ToastStack({ hasBackToTop = false }: { hasBackToTop?: boolean }) {
  const toasts = useContext(ToastStateContext);
  const { dismiss, pause, resume } = useToast();
  const { t } = useI18n();
  const { host, drawerOpen, epoch } = useActiveDialogHost();
  const dockRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const el = dockRef.current;
    // Closing a dialog can detach its portal before the new host is published.
    if (!el?.isConnected || typeof el.showPopover !== 'function') return;
    if (toasts.length === 0) {
      if (el.matches(':popover-open')) el.hidePopover();
      return;
    }
    if (el.matches(':popover-open')) el.hidePopover();
    el.showPopover();
  }, [host, epoch, toasts.length]);

  const dock = (
    <div
      ref={dockRef}
      popover="manual"
      className="toast-dock"
      data-drawer-open={drawerOpen || undefined}
      data-has-back-to-top={(hasBackToTop && !drawerOpen) || undefined}
    >
      <div className="toast-stack" role="region" aria-label={t('toast.regionLabel')}>
        {toasts.map(item => (
          <div
            key={item.id}
            className={`toast toast-${item.tone}`}
            role={item.tone === 'error' ? 'alert' : 'status'}
            onMouseEnter={() => pause(item.id, 'hover')}
            onMouseLeave={() => resume(item.id, 'hover')}
            onFocus={() => pause(item.id, 'focus')}
            onBlur={event => {
              if (!event.currentTarget.contains(event.relatedTarget as Node | null)) {
                resume(item.id, 'focus');
              }
            }}
          >
            <ToastIcon tone={item.tone} />
            <p className="toast-text">{item.text}</p>
            {item.action && (
              <Link
                to={item.action.to}
                className={buttonClassName('ghost', 'toast-action')}
                onClick={() => dismiss(item.id)}
              >
                {item.action.label}
              </Link>
            )}
            <Button
              variant="ghost"
              className="toast-close"
              aria-label={t('toast.dismiss')}
              onClick={() => dismiss(item.id)}
            >
              <X className="icon" aria-hidden="true" />
            </Button>
          </div>
        ))}
      </div>
    </div>
  );

  return host ? createPortal(dock, host) : dock;
}
