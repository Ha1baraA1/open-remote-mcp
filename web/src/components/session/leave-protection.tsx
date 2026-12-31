import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { useBlocker } from 'react-router';

import { ConfirmDialog } from '@/components/overlays/confirm-dialog';
import { handleModalBack } from '@/components/overlays/modal-dialog';
import { LeaveProtectionContext, type Protection } from '@/hooks/use-leave-protection';
import { useI18n } from '@/lib/i18n';
import { instanceSettingsTab } from '@/lib/return-navigation';

type Entry = { guard: Protection };

// Install one blocker for the lifetime of these routes. Mounting it on the
// first edit is too late when Back immediately follows the input event.
// A context editor may also be open over a one-time claim.
export function LeaveProtection({ children }: { children: ReactNode }) {
  const { t } = useI18n();
  const entries = useRef(new Set<Entry>());
  const [guards, setGuards] = useState<Protection[]>([]);
  const register = useCallback((guard: Protection) => {
    const entry = { guard };
    const active = entries.current;
    active.add(entry);
    setGuards(Array.from(active, item => item.guard));
    return () => {
      active.delete(entry);
      setGuards(Array.from(active, item => item.guard));
    };
  }, []);

  const handledBack = useRef(false);
  const blocker = useBlocker(({ currentLocation, nextLocation, historyAction }) => {
    // A clean editor owns one history entry. Only nested steps, drafts and writes consume Back in place.
    const settings = instanceSettingsTab(currentLocation.pathname);
    const devicePage = currentLocation.pathname === '/devices' || currentLocation.pathname === '/versions';
    handledBack.current = historyAction === 'POP' &&
      (devicePage || settings !== null || currentLocation.pathname === '/account') &&
      handleModalBack(devicePage && currentLocation.state?.deviceModal === true);
    if (handledBack.current) return true;
    for (const { guard } of entries.current) {
      if (typeof guard === 'object') return nextLocation.pathname !== guard.current;
    }
    for (const { guard } of entries.current) {
      if (guard === 'draft' && settings && instanceSettingsTab(nextLocation.pathname)) continue;
      if (currentLocation.pathname !== nextLocation.pathname) return true;
      if (guard !== 'claim' && currentLocation.search !== nextLocation.search) return true;
    }
    return false;
  });
  const busy = guards.some(guard => guard === 'saving' || typeof guard === 'object');
  const claim = guards.includes('claim');
  const draft = guards.includes('draft');
  const active = guards.length > 0;
  useLayoutEffect(() => {
    if (!active) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [active]);
  useEffect(() => {
    // A blocked navigation must not be queued behind a write.
    if ((handledBack.current || busy || !active) && blocker.state === 'blocked') blocker.reset();
  }, [active, blocker, busy]);

  return (
    <LeaveProtectionContext.Provider value={register}>
      {children}
      {active && !busy && !handledBack.current && blocker.state === 'blocked' && (
        <ConfirmDialog
          confirmation={{
            title: t(claim ? 'secret.leaveTitle' : 'common.discardTitle'),
            body: [claim && t('secret.leaveBody'), draft && t('common.discardBody')].filter(Boolean).join(' '),
            action: t(claim ? 'secret.leaveAction' : 'common.discardAction'),
            onAccept: blocker.proceed,
          }}
          onDismiss={() => {}}
          onCancel={blocker.reset}
        />
      )}
    </LeaveProtectionContext.Provider>
  );
}
