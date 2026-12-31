import { ChevronRight } from 'lucide-react';

import { Timestamp } from '@/components/indicators/timestamp';
import { Notice } from '@/components/ui/notice';
import type { Device, DeviceTelemetry } from '@/lib/device-status';
import { useI18n } from '@/lib/i18n';
import type { Locale } from '@/lib/i18n';

function formatBytes(bytes: number, number: Intl.NumberFormat): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];
  let value = bytes;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index++;
  }
  return `${number.format(value)} ${units[index]}`;
}

export function formatDeviceTelemetry(
  telemetry: DeviceTelemetry,
  locale: Locale,
  t: ReturnType<typeof useI18n>['t'],
) {
  const number = new Intl.NumberFormat(locale);
  const bytes = new Intl.NumberFormat(locale, { maximumFractionDigits: 2 });
  const duration = ([
    [Math.floor(telemetry.uptimeSec / 86_400), t('devices.uptimeDay')],
    [Math.floor(telemetry.uptimeSec / 3_600) % 24, t('devices.uptimeHour')],
    [Math.floor(telemetry.uptimeSec / 60) % 60, t('devices.uptimeMinute')],
    [telemetry.uptimeSec % 60, t('devices.uptimeSecond')],
  ] as const).filter(([value], index, units) => value > 0 || index === units.length - 1)
    .map(([value, unit]) => `${number.format(value)} ${unit}`);
  const memoryPercent = telemetry.memLimitBytes > 0 ? telemetry.memBytes / telemetry.memLimitBytes * 100 : null;
  return {
    lastHeartbeatAt: telemetry.lastHeartbeatAt,
    rtt: telemetry.rttMs < 1 ? '<1 ms' : `${number.format(telemetry.rttMs)} ms`,
    uptime: duration.join(' '),
    memory: formatBytes(telemetry.memBytes, bytes),
    memoryLimit: telemetry.memLimitBytes > 0 ? formatBytes(telemetry.memLimitBytes, bytes) : null,
    memoryPercent,
    memoryPercentLabel: memoryPercent === null ? null : new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(memoryPercent) + '%',
    goroutines: number.format(telemetry.goroutines),
    load: telemetry.activeCalls > 0 || telemetry.activeJobs > 0
      ? t('devices.loadSummary', { sync: number.format(telemetry.activeCalls), async: number.format(telemetry.activeJobs) })
      : null,
    pendingResults: number.format(telemetry.pendingResults),
    pendingResultBytes: formatBytes(telemetry.pendingResultBytes, bytes),
  };
}

export type FormattedDeviceTelemetry = ReturnType<typeof formatDeviceTelemetry>;

function DeviceMemoryMeter({ values }: { values: FormattedDeviceTelemetry }) {
  const { t } = useI18n();
  const { memory, memoryLimit, memoryPercent, memoryPercentLabel } = values;
  if (memoryPercent === null) return memory;
  const reading = `${memory} / ${memoryLimit} (${memoryPercentLabel})`;
  const percent = Math.max(0, Math.min(memoryPercent, 100));
  const tone = memoryPercent >= 92 ? ' is-danger' : memoryPercent >= 80 ? ' is-warning' : '';
  return (
    <span
      className={`device-memory-reading${tone}`}
      role="meter"
      aria-label={t('devices.memory')}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={Math.round(percent * 10) / 10}
      aria-valuetext={reading}
    >
      {reading}
    </span>
  );
}

export function DeviceTelemetryDetails({ device }: { device: Device }) {
  const { locale, t } = useI18n();
  const telemetry = device.online ? device.telemetry : undefined;
  const instanceId = device.hostEnv?.instanceId;
  if (!telemetry && !instanceId) return null;
  const values = telemetry && formatDeviceTelemetry(telemetry, locale, t);
  const pending = telemetry && telemetry.pendingResults > 0;
  return (
    <section className="device-detail-telemetry" aria-label={t(telemetry ? 'devices.healthHeading' : 'devices.diagnostics')}>
      {values && <>
        {pending && <Notice warning>{t('devices.pendingSummary', { count: values.pendingResults, bytes: values.pendingResultBytes })}</Notice>}
        <dl className="facts device-facts">
          <dt title={t('devices.heartbeat')} aria-label={t('devices.heartbeat')}>
            <span className="device-label-full">{t('devices.heartbeat')}</span>
            <span className="device-label-short">{t('devices.heartbeatShort')}</span>
          </dt>
          <dd>{values.rtt} · <Timestamp value={values.lastHeartbeatAt} relative precise /></dd>
          <dt title={t('devices.memory')} aria-label={t('devices.memory')}>
            <span className="device-label-full">{t('devices.memory')}</span>
            <span className="device-label-short">{t('devices.memoryShort')}</span>
          </dt>
          <dd><DeviceMemoryMeter values={values} /></dd>
          <dt>{t('devices.uptime')}</dt><dd>{values.uptime}</dd>
          {values.load && <><dt>{t('devices.load')}</dt><dd>{values.load}</dd></>}
        </dl>
      </>}
      <details className="device-disclosure" open={pending}>
        <summary><ChevronRight className="icon" aria-hidden="true" />{t('devices.diagnostics')}</summary>
        <dl className="facts device-facts">
          {values && <>
            <dt>{t('devices.goroutines')}</dt><dd>{values.goroutines}</dd>
            <dt>{t('devices.pendingResults')}</dt><dd>{values.pendingResults}</dd>
            <dt>{t('devices.pendingResultBytes')}</dt><dd>{values.pendingResultBytes}</dd>
          </>}
          {instanceId && <><dt>{t('devices.instanceId')}</dt><dd><code>{instanceId}</code></dd></>}
        </dl>
      </details>
    </section>
  );
}
