import * as Popover from '@radix-ui/react-popover';
import { ArrowLeft, Check, ChevronDown } from 'lucide-react';
import { useContext, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router';

import { useI18n, type MessageKey } from '@/lib/i18n';
import { configOrigin, parseReturnPath, policyDeviceOrigin, returnToOrigin } from '@/lib/return-navigation';
import { SessionContext } from '@/lib/session-account';
import { decodePathSegment, navigation, navigationGroups, sectionPath, type NavGroup, type NavItem } from './navigation';

const auditKinds = ['devices', 'jobs', 'approvals', 'grants', 'tokens'] as const;

type ReturnTarget = {
  path: string;
  titleKey: MessageKey;
  sectionKey?: MessageKey;
};

function auditReturnTarget(parsed: URL | null): ReturnTarget | null {
  if (parsed?.pathname !== '/admin/audit') return null;
  const name = parsed.searchParams.get('kind') ?? 'devices';
  const kind = auditKinds.find(value => value === name);
  return kind ? { path: parsed.pathname + parsed.search, titleKey: 'nav.audit', sectionKey: `adminAudit.kind.${kind}` } : null;
}

function resolveSafeReturnOrigin(state: unknown, currentPath: string, isAdmin: boolean): ReturnTarget | null {
  if (!state || typeof state !== 'object' || !('returnTo' in state)) return null;
  const parsed = parseReturnPath(state.returnTo);
  if (!parsed || (parsed.pathname.startsWith('/admin/') && !isAdmin)) return null;
  const navItem = navigation.find(item => item.path === parsed.pathname);
  if (!navItem) return null;
  const path = parsed.pathname + parsed.search;
  if (parsed.pathname === currentPath) {
    if (currentPath !== '/admin/audit' || !('auditOriginKey' in state) ||
        typeof state.auditOriginKey !== 'string' || !state.auditOriginKey) return null;
    return auditReturnTarget(parsed);
  }
  if (currentPath.startsWith('/devices/token/') || currentPath.startsWith('/tokens/secret/')) return null;
  const history = parsed.pathname === '/approvals' && parsed.searchParams.get('view') === 'history';
  return { path, titleKey: history ? 'nav.approvalHistory' : navItem.titleKey };
}

function SectionMenu({
  group,
  selectedPath,
  currentMode,
  triggerLabel,
  triggerAriaLabel,
}: {
  group: NavGroup;
  selectedPath: string;
  triggerAriaLabel: string;
} & ({ currentMode: 'page'; triggerLabel: string } | { currentMode: 'location'; triggerLabel?: never })) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);

  return (
    <Popover.Root open={open} onOpenChange={setOpen}>
      <Popover.Trigger asChild>
        <button
          type="button"
          className="crumb-switch"
          aria-current={currentMode === 'page' ? 'page' : undefined}
          aria-label={triggerAriaLabel}
        >
          {currentMode === 'page' && <>
            <span className="crumb-current">{triggerLabel}</span>
            <span className="crumb-section">{t(group.labelKey)}</span>
          </>}
          <ChevronDown className="icon" aria-hidden="true" />
        </button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content align="start" sideOffset={6} collisionPadding={12} className="popover-surface menu-popover" aria-label={t(group.labelKey)}>
          {group.items.map(item => {
            const Icon = item.icon;
            const active = item.path === selectedPath;
            const handlePreload = item.preload ? () => { void item.preload!(); } : undefined;
            if (active && (item.path === '/admin/audit' || item.path === '/admin/settings')) {
              return (
                <span key={item.path} className="menu-item" aria-current={currentMode}>
                  <Icon className="icon" aria-hidden="true" />
                  <span>{t(item.titleKey)}</span>
                  <Check className="icon" aria-hidden="true" />
                </span>
              );
            }
            return (
              <Popover.Close asChild key={item.path}>
                <Link
                  className="menu-item"
                  to={item.path}
                  aria-current={active ? currentMode : undefined}
                  onMouseEnter={handlePreload}
                  onFocus={handlePreload}
                >
                  <Icon className="icon" aria-hidden="true" />
                  <span>{t(item.titleKey)}</span>
                  {active && <Check className="icon" aria-hidden="true" />}
                </Link>
              </Popover.Close>
            );
          })}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

export function HeaderBreadcrumb() {
  const location = useLocation();
  const navigate = useNavigate();
  const { pathname } = location;
  const { t } = useI18n();
  const isAdmin = useContext(SessionContext)?.role === 'admin';
  const groups = navigationGroups.filter(group => !group.admin || isAdmin);

  const deviceConfigMatch = /^\/devices\/config\/([^/]+)$/.exec(pathname);
  const auditConfigMatch = /^\/admin\/audit\/devices\/([^/]+)\/config$/.exec(pathname);
  const onDeviceSecret = pathname.startsWith('/devices/token/');
  const onTokenSecret = pathname.startsWith('/tokens/secret/');

  const configId = deviceConfigMatch && decodePathSegment(deviceConfigMatch[1]);
  const configBack = configId ? { ...configOrigin(location.state, configId), id: configId } : null;
  const deviceBack = configBack ?? (pathname === '/policies' ? policyDeviceOrigin(location.state) : null);
  const returnTarget = auditConfigMatch && isAdmin
    ? auditReturnTarget(parseReturnPath(location.state?.auditBackTo))
    : deviceBack || auditConfigMatch ? null : resolveSafeReturnOrigin(location.state, pathname, isAdmin);

  let activeGroup: NavGroup | undefined;
  let activeItem: NavItem | undefined;
  for (const group of groups) {
    const found = group.items.find(item => item.path === sectionPath(pathname));
    if (found) {
      activeGroup = group;
      activeItem = found;
      break;
    }
  }

  const infraGroup = groups.find(group => group.id === 'infrastructure');
  const adminGroup = groups.find(group => group.id === 'admin');
  const systemGroup = groups.find(group => group.id === 'system');

  const returnPath = deviceBack?.path ?? returnTarget?.path;
  const returnLabel = deviceBack
    ? deviceBack.kind === 'list' ? t('deviceConfig.backList')
      : t(deviceBack.kind === 'versions' ? 'nav.backVersionDevice' : 'nav.backDeviceDetail', { id: deviceBack.id })
    : returnTarget ? t('nav.returnTo', {
    target: t(returnTarget.titleKey) + (returnTarget.sectionKey ? ' · ' + t(returnTarget.sectionKey) : ''),
  }) : null;

  function returnLink(path: string) {
    return {
      to: path,
      onClick(event: React.MouseEvent<HTMLAnchorElement>) {
        if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        returnToOrigin(navigate, location, path);
      },
    };
  }

  return (
    <div className="header-nav">
      {auditConfigMatch && isAdmin && !returnTarget && (
        <Link className="crumb-return" replace to="/admin/audit">
          <span>{t('nav.viewAuditDevices')}</span>
        </Link>
      )}
      {returnPath && returnLabel && (
        <button
          type="button"
          className="crumb-return"
          aria-label={returnLabel}
          title={returnLabel}
          onClick={() => returnToOrigin(navigate, location, returnPath)}
        >
          <ArrowLeft className="icon" aria-hidden="true" />
          <span className={returnTarget?.sectionKey ? 'crumb-return-full' : undefined}>{returnLabel}</span>
          {returnTarget?.sectionKey && (
            <span className="crumb-return-compact">{t('nav.auditShort')} · {t(returnTarget.sectionKey)}</span>
          )}
        </button>
      )}

      <nav className="crumb-trail" aria-label={t('nav.breadcrumbAria')}>
        {deviceConfigMatch && configBack && infraGroup ? (
          <>
            <span className="crumb-group">{t(infraGroup.labelKey)}</span>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <span className="crumb-parent">
              <Link className="crumb-link" {...returnLink(configBack.path)}>
                {t(configBack.kind === 'versions' ? 'nav.versions' : 'nav.devices')}
              </Link>
              <SectionMenu
                group={infraGroup}
                selectedPath={configBack.kind === 'versions' ? '/versions' : '/devices'}
                currentMode="location"
                triggerAriaLabel={t('nav.switchGroupAria', { group: t(infraGroup.labelKey) })}
              />
            </span>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <Link
              className="crumb-link crumb-device"
              {...(configBack.kind !== 'list' ? returnLink(configBack.path)
                : {
                  to: `/devices?device=${encodeURIComponent(configBack.id)}`,
                  state: { deviceGeneration: location.state?.deviceGeneration },
                })}
              aria-label={t('nav.viewDeviceAria', { id: configBack.id })}
              title={configBack.id}
            >
              {configBack.id}
            </Link>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <span className="crumb-current" aria-current="page">{t('nav.deviceConfigLabel')}</span>
          </>
        ) : auditConfigMatch && adminGroup ? (
          <>
            <span className="crumb-group">{t(adminGroup.labelKey)}</span>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <span className="crumb-parent">
              {t('nav.audit')}
              <SectionMenu
                group={adminGroup}
                selectedPath="/admin/audit"
                currentMode="location"
                triggerAriaLabel={t('nav.switchGroupAria', { group: t(adminGroup.labelKey) })}
              />
            </span>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <span className="crumb-device" title={decodePathSegment(auditConfigMatch[1])}>
              {decodePathSegment(auditConfigMatch[1])}
            </span>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <span className="crumb-current" aria-current="page">{t('nav.deviceConfigLabel')}</span>
          </>
        ) : onDeviceSecret && infraGroup ? (
          <>
            <span className="crumb-group">{t(infraGroup.labelKey)}</span>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <Link className="crumb-link" to="/devices">{t('nav.devices')}</Link>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <span className="crumb-current" aria-current="page">{t('nav.deviceToken')}</span>
          </>
        ) : onTokenSecret && systemGroup ? (
          <>
            <span className="crumb-group">{t(systemGroup.labelKey)}</span>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <Link className="crumb-link" to="/tokens">{t('nav.tokens')}</Link>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <span className="crumb-current" aria-current="page">{t('nav.accessTokenSecret')}</span>
          </>
        ) : activeGroup && activeItem ? (
          <>
            <span className="crumb-group">{t(activeGroup.labelKey)}</span>
            <span className="crumb-sep" aria-hidden="true">/</span>
            <SectionMenu
              group={activeGroup}
              selectedPath={activeItem.path}
              currentMode="page"
              triggerLabel={t(activeItem.titleKey)}
              triggerAriaLabel={t('nav.switchSectionAria', { group: t(activeGroup.labelKey), page: t(activeItem.titleKey) })}
            />
          </>
        ) : (
          <span className="crumb-current" aria-current="page">Remote MCP</span>
        )}
      </nav>
    </div>
  );
}
