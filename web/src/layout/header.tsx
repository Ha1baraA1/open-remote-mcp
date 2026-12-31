import * as Popover from '@radix-ui/react-popover';
import { ArrowUp, Check, Languages, Monitor, Moon, Sun } from 'lucide-react';
import { useContext, useState } from 'react';

import { useToast } from '@/components/overlays/toast';
import { Button, buttonClassName } from '@/components/ui/button';
import { useI18n, type Locale, type MessageKey } from '@/lib/i18n';
import { SessionContext } from '@/lib/session-account';
import { useTheme } from '@/lib/theme';
import { Account } from './account';
import { HeaderBreadcrumb } from './breadcrumb';

function LocaleSwitcher() {
  const { locale, localeMeta, locales, setLocale, t } = useI18n();
  const { notify } = useToast();
  const [open, setOpen] = useState(false);
  const [switching, setSwitching] = useState(false);

  async function switchLocale(next: Locale) {
    if (next === locale) {
      setOpen(false);
      return;
    }
    setSwitching(true);
    try {
      await setLocale(next);
      setOpen(false);
    } catch {
      notify({ tone: 'error', text: t('locale.loadFailed') });
    } finally {
      setSwitching(false);
    }
  }

  return (
    <Popover.Root open={open} onOpenChange={setOpen}>
      <Popover.Trigger asChild>
        <Button
          variant="ghost"
          className="header-tool-btn"
          aria-label={t('locale.switchAria')}
          title={t('locale.switchAria')}
        >
          <Languages className="icon" aria-hidden="true" />
          <span className="header-tool-label">{localeMeta.shortLabel}</span>
        </Button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content align="end" sideOffset={8} className="popover-surface menu-popover" aria-label={t('locale.menuLabel')} aria-busy={switching}>
          {locales.map(option => {
            const active = option.id === locale;
            return (
              <button
                key={option.id}
                type="button"
                className="menu-item"
                aria-current={active ? 'true' : undefined}
                disabled={switching}
                onClick={() => { void switchLocale(option.id); }}
              >
                <span>{option.nativeLabel}</span>
                {active && <Check className="icon" aria-hidden="true" />}
              </button>
            );
          })}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

function ThemeToggle() {
  const { t } = useI18n();
  const [announcement, setAnnouncement] = useState<MessageKey | null>(null);
  const { theme, cycleTheme } = useTheme();
  const ThemeIcon = theme === 'light' ? Sun : theme === 'dark' ? Moon : Monitor;
  const themeLabel = theme === 'light'
    ? t('theme.light')
    : theme === 'dark'
      ? t('theme.dark')
      : t('theme.system');

  return (
    <>
      <Button
        variant="ghost"
        className="header-tool-btn"
        aria-label={themeLabel}
        title={themeLabel}
        onClick={() => {
          const next = cycleTheme();
          setAnnouncement(next === 'light' ? 'theme.changedLight' : next === 'dark' ? 'theme.changedDark' : 'theme.changedSystem');
        }}
      >
        <ThemeIcon className="icon" aria-hidden="true" />
      </Button>
      <span className="sr-only" role="status">{announcement && t(announcement)}</span>
    </>
  );
}

function HeaderAccount() {
  const session = useContext(SessionContext);
  const { t } = useI18n();
  const name = session && [session.displayName, session.username].find(value => value && value !== session.userId);
  return (
    <div id="account-control">
      {session && <Account displayName={name || t('accountSettings.currentAccount')}
        authMethod={session.authMethod} canLogout={session.canLogout} />}
    </div>
  );
}

export function Header({ hasBackToTop, onBackToTop }: { hasBackToTop: boolean; onBackToTop: () => void }) {
  const { t } = useI18n();
  return (
    <header className="app-header">
      <HeaderBreadcrumb />
      <div className="header-controls">
        {hasBackToTop && (
          <Button
            variant="ghost"
            className="header-back-to-top"
            aria-label={t('app.backToTop')}
            title={t('app.backToTop')}
            onClick={onBackToTop}
          >
            <ArrowUp className="icon" aria-hidden="true" />
          </Button>
        )}
        <a className={buttonClassName('ghost', 'header-tool-btn')} href="https://github.com/Ha1baraA1/open-remote-mcp"
          target="_blank" rel="noopener noreferrer" aria-label={t('app.github')} title={t('app.github')}>
          <svg className="icon" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
            <path d="M8 0C3.58 0 0 3.58 0 8a8 8 0 0 0 5.47 7.59c.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82A7.65 7.65 0 0 1 8 3.86c.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8 8 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
          </svg>
        </a>
        <LocaleSwitcher />
        <ThemeToggle />
        <HeaderAccount />
      </div>
    </header>
  );
}
