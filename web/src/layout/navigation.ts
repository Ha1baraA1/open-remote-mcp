import { Activity, Clock, FileSearch, Fingerprint, KeySquare, Monitor, Package, Settings, Settings2, Shield, ShieldCheck, Terminal, UserCog, Users } from 'lucide-react';

import type { MessageKey } from '@/lib/i18n';
import { instanceSettingsTab } from '@/lib/return-navigation';

export const preload = {
  approvals: () => import('@/pages/workflows/approvals'),
  dashboard: () => import('@/pages/admin/dashboard'),
  jobs: () => import('@/pages/workflows/jobs'),
  grants: () => import('@/pages/access/grants'),
  tokens: () => import('@/pages/access/tokens'),
  settings: () => import('@/pages/admin/instance-settings'),
  policies: () => import('@/pages/workflows/policies'),
  versions: () => import('@/pages/devices/versions'),
};

export type NavItem = { path: string; titleKey: MessageKey; icon: typeof Monitor; primary?: boolean; preload?: () => Promise<unknown> };
export type NavGroup = { id: string; labelKey: MessageKey; items: NavItem[]; admin?: boolean };

export const navigationGroups: NavGroup[] = [
  {
    id: 'infrastructure',
    labelKey: 'nav.group.infrastructure',
    items: [
      { path: '/devices', titleKey: 'nav.devices', icon: Monitor, primary: true },
      { path: '/versions', titleKey: 'nav.versions', icon: Package, preload: preload.versions },
    ],
  },
  {
    id: 'execution',
    labelKey: 'nav.group.execution',
    items: [
      { path: '/policies', titleKey: 'nav.policies', icon: Settings2, preload: preload.policies },
      { path: '/approvals', titleKey: 'nav.approvals', icon: Clock, primary: true, preload: preload.approvals },
      { path: '/jobs', titleKey: 'nav.jobs', icon: Terminal, primary: true, preload: preload.jobs },
    ],
  },
  {
    id: 'system',
    labelKey: 'nav.group.system',
    items: [
      { path: '/grants', titleKey: 'nav.grants', icon: ShieldCheck, preload: preload.grants },
      { path: '/tokens', titleKey: 'nav.tokens', icon: KeySquare, preload: preload.tokens },
      { path: '/account', titleKey: 'nav.account', icon: UserCog },
    ],
  },
  {
    id: 'admin',
    labelKey: 'nav.group.admin',
    admin: true,
    items: [
      { path: '/admin/users', titleKey: 'nav.users', icon: Users },
      { path: '/admin/oidc-providers', titleKey: 'nav.oidcProviders', icon: Fingerprint },
      { path: '/admin/policies', titleKey: 'nav.globalPolicies', icon: Shield, preload: preload.policies },
      { path: '/admin/settings', titleKey: 'nav.settings', icon: Settings, preload: preload.settings },
      { path: '/admin/dashboard', titleKey: 'nav.dashboard', icon: Activity, preload: preload.dashboard },
      { path: '/admin/audit', titleKey: 'nav.audit', icon: FileSearch },
    ],
  },
];

export const navigation = navigationGroups.flatMap(group => group.items);
export const sectionPath = (path: string) => instanceSettingsTab(path) ? '/admin/settings' : path;

export function decodePathSegment(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}
