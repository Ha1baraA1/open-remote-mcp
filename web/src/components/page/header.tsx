import type { ReactNode, Ref } from 'react';

import { HelpTip } from '@/components/overlays/help-tip';
import { useI18n } from '@/lib/i18n';

type PageHeaderProps = {
  title: string;
  titleRef?: Ref<HTMLHeadingElement>;
  help?: string;
  meta?: ReactNode;
  lead?: ReactNode;
  actions?: ReactNode;
};

export function PageHeader({ title, titleRef, help, meta, lead, actions }: PageHeaderProps) {
  const { t } = useI18n();
  return (
    <header className="page-heading">
      <div className="page-heading-copy">
        <div className="page-heading-title-row">
          <h1 ref={titleRef} tabIndex={titleRef ? -1 : undefined}>{title}</h1>
          {help && <HelpTip label={t('common.helpFor', { title })} content={help} side="bottom" />}
        </div>
        {meta != null && meta !== false && <span className="page-meta">{meta}</span>}
      </div>
      {actions && <div className="page-heading-actions">{actions}</div>}
      {lead && <div className="page-description">{lead}</div>}
    </header>
  );
}
