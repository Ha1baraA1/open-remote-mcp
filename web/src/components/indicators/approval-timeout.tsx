import { useI18n } from '@/lib/i18n';

export const timeoutMessages = {
  allow: 'approvals.allowAtExpiry',
  deny: 'approvals.denyAtExpiry',
  '': 'approvals.stopAtExpiry',
} as const;

export function TimeoutBadge({ action }: { action: keyof typeof timeoutMessages }) {
  const { t } = useI18n();
  return <span className={action === 'allow' ? 'badge danger' : 'badge'}>
    {t(timeoutMessages[action])}
  </span>;
}
