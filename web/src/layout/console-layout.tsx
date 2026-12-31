import { ArrowUp } from 'lucide-react';
import { useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { useLocation } from 'react-router';

import { ToastStack } from '@/components/overlays/toast';
import { Button } from '@/components/ui/button';
import { useI18n } from '@/lib/i18n';
import { SessionContext } from '@/lib/session-account';
import { Header } from './header';
import { decodePathSegment, navigation, sectionPath } from './navigation';
import { Sidebar } from './sidebar';
import { useWorkspaceScroll } from './use-workspace-scroll';

export function ConsoleLayout({ children }: { children: ReactNode }) {
  const { pathname } = useLocation();
  const { t } = useI18n();
  const session = useContext(SessionContext);
  const pendingCount = session ? session.pendingApprovalCount : 0;
  const { main, hasBackToTop, scrollToTop } = useWorkspaceScroll();
  const [railSlim, setRailSlim] = useState(() => {
    try {
      return window.localStorage.getItem('remote-mcp.rail.slim') === '1';
    } catch {
      return false;
    }
  });

  const toggleRailSlim = useCallback(() => {
    setRailSlim(current => {
      const next = !current;
      try {
        if (next) window.localStorage.setItem('remote-mcp.rail.slim', '1');
        else window.localStorage.removeItem('remote-mcp.rail.slim');
      } catch {
        // Ignore storage restrictions.
      }
      return next;
    });
  }, []);

  useEffect(() => {
    const navItem = navigation.find(item => item.path === sectionPath(pathname));
    const configMatch = /^\/devices\/config\/([^/]+)$/.exec(pathname)
      ?? /^\/admin\/audit\/devices\/([^/]+)\/config$/.exec(pathname);
    const title = pathname.startsWith('/devices/token/')
      ? t('nav.deviceToken')
      : pathname.startsWith('/tokens/secret/')
        ? t('nav.accessTokenSecret')
        : configMatch
          ? t('deviceConfig.pageTitle', { id: decodePathSegment(configMatch[1]) })
          : navItem
            ? t(navItem.titleKey)
            : undefined;
    const badge = pendingCount > 0 ? `(${pendingCount})` : '';
    const heading = [badge, title].filter(Boolean).join(' ');
    document.title = heading ? `${heading} · Remote MCP` : 'Remote MCP';
  }, [pathname, pendingCount, t]);

  return (
    <div className={`app${railSlim ? ' is-rail-slim' : ''}`}>
      <a className="skip-link" href="#main-content" onClick={event => { event.preventDefault(); main.current?.focus({ preventScroll: true }); }}>
        {t('app.skipToMain')}
      </a>
      <Sidebar slim={railSlim} onToggleSlim={toggleRailSlim} />
      <Header hasBackToTop={hasBackToTop} onBackToTop={scrollToTop} />
      <main id="main-content" ref={main} tabIndex={-1}>
        <div className="page">{children}</div>
      </main>
      {hasBackToTop && (
        <div className="floating-dock">
          <Button
            className="back-to-top"
            aria-label={t('app.backToTop')}
            title={t('app.backToTop')}
            onClick={scrollToTop}
          >
            <ArrowUp className="icon" aria-hidden="true" />
          </Button>
        </div>
      )}
      <ToastStack hasBackToTop={hasBackToTop} />
    </div>
  );
}
