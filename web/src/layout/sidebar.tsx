import { ChevronDown, Ellipsis, PanelLeft } from 'lucide-react';
import { useContext, useEffect, useState } from 'react';
import { Link, NavLink, useLocation } from 'react-router';

import { ModalDialog } from '@/components/overlays/modal-dialog';
import { Button } from '@/components/ui/button';
import { useI18n } from '@/lib/i18n';
import { instanceSettingsTab } from '@/lib/return-navigation';
import { SessionContext } from '@/lib/session-account';
import { BrandMark } from './brand-mark';
import { navigationGroups, sectionPath, type NavItem } from './navigation';

const compactNavigation = window.matchMedia('(width < 61.25rem)');

export function Sidebar({
  slim,
  onToggleSlim,
}: {
  slim: boolean;
  onToggleSlim: () => void;
}) {
  const { pathname } = useLocation();
  const { t } = useI18n();
  const session = useContext(SessionContext);
  const pendingCount = session ? session.pendingApprovalCount : 0;
  const devices = session?.devices;
  const [compact, setCompact] = useState(compactNavigation.matches);
  const [moreOpen, setMoreOpen] = useState(false);
  const [folded, setFolded] = useState<Set<string>>(() => new Set());
  const onSecret = pathname.startsWith('/devices/token/') || pathname.startsWith('/devices/config/');
  const onTokenSecret = pathname.startsWith('/tokens/secret/');
  const onAuditConfig = pathname.startsWith('/admin/audit/devices/');

  useEffect(() => {
    const update = () => {
      setCompact(compactNavigation.matches);
      setMoreOpen(false);
    };
    compactNavigation.addEventListener('change', update);
    return () => compactNavigation.removeEventListener('change', update);
  }, []);

  // Automatically unfold a group if the user navigates into one of its pages.
  useEffect(() => {
    for (const group of navigationGroups) {
      const containsActive = group.items.some(
        item => item.path === sectionPath(pathname)
          || (onSecret && item.path === '/devices')
          || (onTokenSecret && item.path === '/tokens')
          || (onAuditConfig && item.path === '/admin/audit'),
      );
      if (containsActive) {
        setFolded(current => {
          if (!current.has(group.id)) return current;
          const next = new Set(current);
          next.delete(group.id);
          return next;
        });
      }
    }
  }, [onAuditConfig, onSecret, onTokenSecret, pathname]);

  function toggleGroup(id: string) {
    setFolded(current => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function link({ path, titleKey, icon: Icon, preload }: NavItem) {
    const handlePreload = preload ? () => { void preload(); } : undefined;
    const label = t(titleKey);
    const isParentActive = (onSecret && path === '/devices') || (onTokenSecret && path === '/tokens');
    if ((path === '/admin/audit' && (path === pathname || onAuditConfig)) ||
        (path === '/admin/settings' && instanceSettingsTab(pathname))) {
      return (
        <span key={path} className="nav-link" aria-current={onAuditConfig ? 'location' : 'page'} title={label}>
          <Icon className="icon" aria-hidden="true" />
          <span className="nav-link-label">{label}</span>
        </span>
      );
    }
    return (
      <NavLink
        key={path}
        className="nav-link"
        to={path}
        aria-label={slim && !compact ? label : undefined}
        title={slim && !compact ? label : undefined}
        aria-current={isParentActive ? 'location' : 'page'}
        onMouseEnter={handlePreload}
        onFocus={handlePreload}
        onClick={compact ? () => setMoreOpen(false) : undefined}
      >
        <Icon className="icon" aria-hidden="true" />
        <span className="nav-link-label">{label}</span>
        {path === '/devices' && devices && (
          <span className="nav-meta">{devices.filter(device => device.online).length}/{devices.length}</span>
        )}
        {path === '/approvals' && pendingCount > 0 && (
          <span
            className="badge warning nav-count"
            data-pending-approval-count
            aria-label={t('nav.pendingApprovalsAria', { count: pendingCount })}
          >
            {pendingCount}
          </span>
        )}
      </NavLink>
    );
  }

  const groups = navigationGroups.filter(group => !group.admin || session?.role === 'admin');
  const renderGroups = () => groups.map(group => {
    const isFolded = folded.has(group.id) && (!slim || compact);
    const listId = `nav-group-${group.id}`;
    const items = group.items.filter(item => !compact || !item.primary);
    return (
      <div
        key={group.id}
        className={`nav-group${isFolded ? ' is-folded' : ''}`}
        role="group"
        aria-label={t(group.labelKey)}
      >
        <button
          type="button"
          className="nav-group-toggle"
          aria-expanded={!isFolded}
          aria-controls={listId}
          onClick={() => toggleGroup(group.id)}
        >
          <span>{t(group.labelKey)}</span>
          <ChevronDown className="icon" aria-hidden="true" />
        </button>
        <div id={listId} className="nav-group-links">
          {items.map(link)}
        </div>
      </div>
    );
  });

  const toggleLabel = t(slim ? 'nav.expandSidebar' : 'nav.collapseSidebar');

  if (compact) {
    return (
      <>
        <nav className="sidebar" aria-label={t('app.consoleNav')}>
          {groups.flatMap(group => group.items).filter(item => item.primary).map(link)}
          <button type="button" className="nav-link nav-more" aria-haspopup="dialog" aria-expanded={moreOpen}
            onClick={() => setMoreOpen(true)}>
            <Ellipsis className="icon" aria-hidden="true" />{t('nav.more')}
          </button>
        </nav>
        <ModalDialog
          open={moreOpen}
          onClose={() => setMoreOpen(false)}
          ariaLabelledBy="nav-more-title"
          header={<h2 id="nav-more-title">{t('nav.more')}</h2>}
          bodyClassName="nav-sheet"
        >
          {renderGroups()}
        </ModalDialog>
      </>
    );
  }

  return (
    <aside className="sidebar-rail">
      <div className="sidebar-head">
        <Link className="brand" to="/devices">
          <span className="brand-mark"><BrandMark className="icon" /></span>
          <span>OpenRemoteMcp</span>
        </Link>
        <Button
          variant="ghost"
          className="rail-toggle"
          aria-controls="primary-console-nav"
          aria-label={toggleLabel}
          aria-expanded={!slim}
          title={toggleLabel}
          onClick={onToggleSlim}
        >
          <PanelLeft className="icon" aria-hidden="true" />
        </Button>
      </div>
      <nav id="primary-console-nav" className="sidebar sidebar-scroll" aria-label={t('app.consoleNav')}>
        {renderGroups()}
      </nav>
    </aside>
  );
}
