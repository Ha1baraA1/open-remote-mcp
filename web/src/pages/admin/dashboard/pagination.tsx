import { ChevronLeft, ChevronRight } from 'lucide-react';

import { Button } from '@/components/ui/button';
import { useI18n } from '@/lib/i18n';

export const overviewLimit = 5;
export const pageSize = 10;

export function DashboardPagination({ current, pages, onChange }: {
  current: number;
  pages: number;
  onChange: (page: number) => void;
}) {
  const { t } = useI18n();
  return (
    <div className="dashboard-page-controls">
      <Button aria-label={t('execution.previousPage')} disabled={current === 1} onClick={() => onChange(current - 1)}>
        <ChevronLeft className="icon" aria-hidden="true" /><span>{t('execution.previousPage')}</span>
      </Button>
      <span role="status">{current} / {pages}</span>
      <Button aria-label={t('execution.nextPage')} disabled={current === pages} onClick={() => onChange(current + 1)}>
        <span>{t('execution.nextPage')}</span><ChevronRight className="icon" aria-hidden="true" />
      </Button>
    </div>
  );
}
