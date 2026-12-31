import { useEffect, useState, useSyncExternalStore } from 'react';

import { useI18n } from '@/lib/i18n';
import { formatRelativeTime, formatTime, formatTimeFull } from '@/lib/time';

type ClockDocument = Pick<Document, 'visibilityState' | 'addEventListener' | 'removeEventListener'>;
type ClockWindow = Pick<Window, 'addEventListener' | 'removeEventListener'>;

export function createClock(
  interval: number,
  env: {
    now?: () => number;
    doc?: ClockDocument;
    win?: ClockWindow;
  } = {},
) {
  const readNow = env.now ?? Date.now;
  const listeners = new Set<() => void>();
  let now = readNow();
  let timer: ReturnType<typeof globalThis.setInterval> | undefined;

  function getDoc(): ClockDocument | undefined {
    return env.doc ?? (typeof document === 'undefined' ? undefined : document);
  }

  function getWin(): ClockWindow | undefined {
    return env.win ?? (typeof window === 'undefined' ? undefined : window);
  }

  function isVisible(): boolean {
    return getDoc()?.visibilityState !== 'hidden';
  }

  function tick() {
    now = readNow();
    listeners.forEach(listener => listener());
  }

  function stop() {
    if (timer !== undefined) globalThis.clearInterval(timer);
    timer = undefined;
  }

  function start() {
    if (timer === undefined && isVisible()) {
      timer = globalThis.setInterval(tick, interval);
    }
  }

  function onResume() {
    if (isVisible()) {
      tick();
      start();
    } else {
      stop();
    }
  }

  function subscribe(listener: () => void) {
    listeners.add(listener);
    if (listeners.size === 1) {
      now = readNow();
      const doc = getDoc();
      const win = getWin();
      doc?.addEventListener('visibilitychange', onResume);
      win?.addEventListener('focus', onResume);
      win?.addEventListener('pageshow', onResume);
      start();
    }
    return () => {
      listeners.delete(listener);
      if (listeners.size === 0) {
        stop();
        const doc = getDoc();
        const win = getWin();
        doc?.removeEventListener('visibilitychange', onResume);
        win?.removeEventListener('focus', onResume);
        win?.removeEventListener('pageshow', onResume);
      }
    };
  }

  return { subscribe, snapshot: () => now };
}

const clock = createClock(60_000);
const subMinuteClock = createClock(5_000);
const preciseClock = createClock(1_000);

export function useSecondsClock() {
  return useSyncExternalStore(preciseClock.subscribe, preciseClock.snapshot, preciseClock.snapshot);
}

function subscribeNever() { return () => {}; }

export function Timestamp({ value, relative = true, precise = false }: { value: string; relative?: boolean; precise?: boolean }) {
  const { locale, t } = useI18n();
  const parsed = Date.parse(value);
  const currentAge = Date.now() - parsed;
  const activeClock = precise
    ? preciseClock
    : currentAge >= 0 && currentAge < 60_000
      ? subMinuteClock
      : clock;
  // The shared clock schedules updates and wakes immediately on foreground resume.
  // A new value may also arrive between ticks.
  const clockNow = useSyncExternalStore(relative ? activeClock.subscribe : subscribeNever, activeClock.snapshot, activeClock.snapshot);
  const now = relative ? Math.max(clockNow, Date.now()) : 0;
  const age = now - parsed;
  const text = !relative ? formatTime(value)
    : !precise && age >= 0 && age < 1000 ? t('common.justNow')
    : formatRelativeTime(value, locale, now, precise ? 'second' : 'auto') || formatTime(value);
  return <time dateTime={value} title={formatTimeFull(value)}>{text}</time>;
}

export function Countdown({ value, label, className = 'hint' }: {
  value?: string | null;
  label: 'accountSettings.sudoRemaining' | 'maintenance.debugCountdown';
  className?: string;
}) {
  const { t } = useI18n();
  const expiresAt = value ? Date.parse(value) : NaN;
  const [now, setNow] = useState(Date.now);

  useEffect(() => {
    let timer: number | undefined;
    function tick() {
      window.clearTimeout(timer);
      const current = Date.now();
      setNow(current);
      if (current < expiresAt && document.visibilityState !== 'hidden') {
        timer = window.setTimeout(tick, Math.min(1_000, expiresAt - current));
      }
    }
    function onVisibilityChange() {
      if (document.visibilityState !== 'hidden') tick();
      else window.clearTimeout(timer);
    }
    tick();
    document.addEventListener('visibilitychange', onVisibilityChange);
    window.addEventListener('focus', onVisibilityChange);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      window.removeEventListener('focus', onVisibilityChange);
    };
  }, [expiresAt]);

  const seconds = Math.ceil((expiresAt - now) / 1_000);
  if (!value || !(seconds > 0)) return null;
  const remaining = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
  return <p className={className}>
    <time dateTime={value} title={formatTimeFull(value)}>{t(label, { time: remaining })}</time>
  </p>;
}
