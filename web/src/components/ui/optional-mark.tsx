import { useI18n } from '@/lib/i18n';

export function OptionalMark() {
  const { t } = useI18n();
  return <span className="optional-mark">{t('common.optional')}</span>;
}
