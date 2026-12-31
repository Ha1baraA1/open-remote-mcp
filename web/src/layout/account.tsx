import * as Popover from '@radix-ui/react-popover';
import { ChevronDown, LogOut, Settings, UserRound } from 'lucide-react';
import { useState } from 'react';
import { Link, useLocation } from 'react-router';

import { useToast } from '@/components/overlays/toast';
import { Button, buttonClassName } from '@/components/ui/button';
import { apiPost, signOutAfter } from '@/lib/api';
import { useI18n, type MessageKey } from '@/lib/i18n';
import type { ConsoleAuthMethod } from '@/lib/session-account';

const authSourceKeys: Record<ConsoleAuthMethod, MessageKey> = {
  oidc: 'account.verifiedViaOIDC',
  password: 'account.verifiedViaLocal',
  proxy_header: 'account.verifiedViaProxy',
};

export function Account({
  displayName,
  authMethod,
  canLogout,
}: {
  displayName: string;
  authMethod: ConsoleAuthMethod;
  canLogout: boolean;
}) {
  const { t } = useI18n();
  const { notify } = useToast();
  const [signingOut, setSigningOut] = useState(false);
  const onAccount = useLocation().pathname === '/account';
  const identity = <>
    <span className="account-icon"><UserRound className="icon" aria-hidden="true" /></span>
    <span className="account-name">{displayName}</span>
  </>;

  if (!canLogout) {
    return onAccount
      ? <span className="account" role="img" aria-label={`${t('account.currentUser')} ${displayName}`} title={displayName}>{identity}</span>
      : <Link className={buttonClassName('ghost', 'account')} to="/account" aria-label={`${t('nav.account')} · ${displayName}`}>
          {identity}
        </Link>;
  }

  async function handleLogout() {
    if (signingOut) return;
    setSigningOut(true);
    try {
      await signOutAfter(() => apiPost('/api/auth/logout', {}, { broadcast: false }));
    } catch {
      setSigningOut(false);
      notify({ tone: 'error', text: t('account.signOutFailed') });
    }
  }

  return (
    <Popover.Root>
      <Popover.Trigger asChild>
        <Button variant="ghost" className="account" aria-label={`${t('account.currentUser')} ${displayName}`}>
          {identity}
          <ChevronDown className="icon account-caret" aria-hidden="true" />
        </Button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content align="end" sideOffset={8} className="popover-surface account-popover" aria-label={t('account.currentUser')}>
          <div className="account-popover-head">
            <span className="account-icon"><UserRound className="icon" aria-hidden="true" /></span>
            <div>
              <strong>{displayName}</strong>
              <p className="hint">{t(authSourceKeys[authMethod])}</p>
            </div>
          </div>
          <div className="account-popover-actions">
            {!onAccount && <Popover.Close asChild><Link className="menu-item" to="/account"><Settings className="icon" aria-hidden="true" />{t('nav.account')}</Link></Popover.Close>}
            <button
              type="button"
              className="menu-item"
              disabled={signingOut}
              onClick={() => { void handleLogout(); }}
            >
              <LogOut className="icon" aria-hidden="true" />
              <span>{t('account.signOut')}</span>
            </button>
          </div>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}
