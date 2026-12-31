import { getDeviceStatus, type Device } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';

export function DeviceStatusIndicator({ device }: { device: Device }) {
  const { t } = useI18n();
  const status = getDeviceStatus(device);
  return <span className={`state-dot${status.tone ? ` ${status.tone}` : ''}`}>{t(status.label)}</span>;
}
