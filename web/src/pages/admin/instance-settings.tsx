import { useIsFetching, useIsMutating, useQueryClient } from '@tanstack/react-query';
import { useId, useLayoutEffect, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router';

import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { TabBar } from '@/components/page/tab-bar';
import { RefreshButton } from '@/components/ui/refresh-button';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { instanceSettingsTab } from '@/lib/return-navigation';
import { AdminSettingsPage as GeneralSettings } from './general-settings';
import { MaintenancePage as MaintenancePanel } from './maintenance';

export function InstanceSettingsPage() {
  const { t } = useI18n();
  const location = useLocation();
  const navigate = useNavigate();
  const active = instanceSettingsTab(location.pathname)!;
  const id = useId();
  const client = useQueryClient();
  const queryKey = active === 'general' ? queryKeys.adminSettings : queryKeys.adminMaint;
  const fetching = useIsFetching({ queryKey, exact: true });
  const saving = useIsMutating({ mutationKey: queryKey, exact: true });
  const refreshMaintenance = useRef<() => void>(null);
  const panel = useRef<HTMLDivElement>(null);
  const [visitedGeneral, setVisitedGeneral] = useState(active === 'general');
  const positions = useRef({ general: 0, maintenance: 0 });

  function refresh() {
    if (active === 'maintenance') refreshMaintenance.current!();
    else void client.refetchQueries({ queryKey, type: 'active', exact: true });
  }

  function select(next: typeof active) {
    if (next === active) return;
    positions.current[active] = panel.current!.closest('[data-page-scroll]')!.scrollTop;
    void navigate(next === 'general' ? '/admin/settings' : '/admin/maintenance',
      { replace: true, state: location.state });
  }

  useLayoutEffect(() => {
    if (active === 'general') setVisitedGeneral(true);
    panel.current!.closest('[data-page-scroll]')!.scrollTop = positions.current[active];
  }, [active]);

  return (
    <PageFrame layout="settings" busy={fetching > 0} heading={(
      <PageHeader title={t('nav.settings')} actions={
        <RefreshButton loading={fetching > 0} disabled={saving > 0} label={t('common.refresh')}
          description={t(active === 'general' ? 'nav.refreshGeneral' : 'nav.refreshMaintenance')} onClick={refresh} />
      } />
    )}
      tabs={<TabBar idPrefix={id} panelId={id + '-panel'} ariaLabel={t('nav.settings')} activeTab={active}
        tabs={[{ id: 'general', label: t('nav.generalSettings') }, { id: 'maintenance', label: t('nav.maintenance') }]}
        onSelect={select} preserveScroll />}>
      <div ref={panel} id={id + '-panel'} role="tabpanel" aria-labelledby={id + '-' + active}>
        {/* Keep drafts in memory, but always re-read maintenance state on entry. */}
        {(visitedGeneral || active === 'general') && <div hidden={active !== 'general'}><GeneralSettings /></div>}
        {active === 'maintenance' && <MaintenancePanel refreshRef={refreshMaintenance} />}
      </div>
    </PageFrame>
  );
}
