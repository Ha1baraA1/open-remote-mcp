import { CircleAlert, CircleCheck, Info } from 'lucide-react';
import type { ReactNode } from 'react';

import { useI18n } from '@/lib/i18n';
import { Button } from './button';

type NoticeProps = { error?: boolean; warning?: boolean; info?: boolean; children: ReactNode; onDismiss?: () => void };

export function Notice({ error, warning, info, children, onDismiss }: NoticeProps) {
  const { t } = useI18n();
  const Icon = error || warning ? CircleAlert : info ? Info : CircleCheck;
  const toneClass = error ? 'notice-error' : warning ? 'notice-warning' : info ? 'notice-info' : 'notice-success';
  return (
    <div className={`notice ${toneClass}`}>
      <Icon className="icon" aria-hidden="true" />
      <div className="notice-body" role={error ? 'alert' : 'status'}>{children}</div>
      {onDismiss && <Button variant="ghost" onClick={onDismiss}>{t('common.dismiss')}</Button>}
    </div>
  );
}
