import { useQuery } from '@tanstack/react-query';

import { apiGet } from './api';
import type { Locale, MessageKey } from './i18n';
import { queryKeys } from './query-keys';

export type DeviceTelemetry = {
  lastHeartbeatAt: string;
  rttMs: number;
  uptimeSec: number;
  memBytes: number;
  memLimitBytes: number;
  goroutines: number;
  activeCalls: number;
  activeJobs: number;
  pendingResults: number;
  pendingResultBytes: number;
};

export type DeviceCapability = {
  name: string;
  summary: string;
  params?: string[];
  maxTimeoutSeconds: number;
  requireApproval?: boolean;
  effectiveMode: 'allow' | 'auto' | 'ask' | 'deny' | 'unavailable';
};

export type Device = {
  id: string;
  generation: string;
  description: string;
  hasContext: boolean;
  hasReviewRules?: boolean;
  platform: string;
  workspace: string;
  shell: string;
  allowedRoots?: string[];
  enabled: boolean;
  mcpVisible: boolean;
  redactionMode: 'off' | 'inherited' | 'device' | 'combined';
  online: boolean;
  configStatus: string;
  canRead: boolean;
  canEdit: boolean;
  canQueue: boolean;
  requiresOnline: boolean;
  offlineSince: string | null;
  connectedAt?: string;
  telemetry?: DeviceTelemetry;
  agent?: { version: string; os: string; arch: string; variant: string; canUpdate: boolean };
  targetVersion?: string;
  hostEnv?: { hostname?: string; osUser: string; instanceId: string };
  instanceConflict?: { replacedAt: string; previousInstanceId: string; previousHostname?: string };
  updateStatus?: {
    targetVersion: string;
    phase: 'idle' | 'preparing' | 'draining' | 'committed';
    lastAbort?: { version: string; stage: string; reason: string; message?: string; at: string };
  };
  capabilities?: DeviceCapability[];
};

// Device IDs can be reused. Keep open dialogs and selections bound to one creation.
export function deviceKey(device: Device): string {
  return `${device.id}:${device.generation}`;
}

export type DeviceInventory = {
  devices: Device[];
  hasGlobalContext: boolean;
  updatesConfigured: boolean;
  releaseSourceUrl: string;
  installerDownloadAvailable: boolean;
};

export type VersionSummary = {
  version: string;
  publishedAt: string;
  prerelease: boolean;
  selectionId: string;
};

export function useDeviceInventory(enabled = true) {
  return useQuery({
    enabled,
    queryKey: queryKeys.devices,
    queryFn: ({ signal }) => apiGet<DeviceInventory>('/api/devices', signal),
  });
}

type DeviceStatusKey =
  | 'devices.status.disabled'
  | 'devices.status.online'
  | 'devices.status.offline'
  | 'devices.status.neverConnected';

export function formatVersion(version: string): string {
  return /^\d/.test(version) ? `v${version}` : version;
}

export function formatReleaseOption(release: VersionSummary, locale: Locale, prereleaseLabel: string): string {
  const date = new Date(release.publishedAt);
  const published = Number.isNaN(date.getTime()) ? '' : date.toLocaleDateString(locale);
  return [formatVersion(release.version), release.prerelease ? prereleaseLabel : '', published].filter(Boolean).join(' · ');
}

export function resolveDevicePlatform(device: Device): string {
  return formatPlatform(device.platform || device.agent?.os || '');
}

export function formatPlatform(platform: string): string {
  switch (platform.toLowerCase()) {
    case 'linux': return 'Linux';
    case 'darwin':
    case 'macos': return 'macOS';
    case 'windows': return 'Windows';
    case 'android': return 'Android';
    case 'termux': return 'Termux';
    default: return platform;
  }
}

export function getDeviceStatus(device: {
  enabled: boolean;
  online: boolean;
  agent?: unknown;
  offlineSince?: string | null;
  lastSeenAt?: string | null;
}): { label: DeviceStatusKey; tone?: 'success' | 'warning' } {
  if (!device.enabled) return { label: 'devices.status.disabled' };
  if (device.online) return { label: 'devices.status.online', tone: 'success' };
  if (device.agent || device.offlineSince || device.lastSeenAt) return { label: 'devices.status.offline', tone: 'warning' };
  return { label: 'devices.status.neverConnected' };
}

const configStatusKeys: Record<string, MessageKey> = {
  unmanaged: 'deviceConfig.status.unmanaged', applied: 'deviceConfig.status.applied', queued: 'deviceConfig.status.queued', publishing: 'deviceConfig.status.publishing',
  rejected: 'deviceConfig.status.rejected', conflict: 'deviceConfig.status.conflict', unconfirmed: 'deviceConfig.status.unconfirmed', diverged: 'deviceConfig.status.diverged',
};

export function formatConfigStatus(t: (key: MessageKey) => string, status: string) {
  return Object.hasOwn(configStatusKeys, status) ? t(configStatusKeys[status]) : status;
}

export function configStatusIsError(status: string) {
  return status === 'rejected' || status === 'conflict' || status === 'diverged';
}

export function configStatusNeedsAttention(status: string) {
  return configStatusIsError(status) || status === 'unconfirmed';
}

export function isDeviceUpdatePending(device: Device): boolean {
  return Boolean(
    device.enabled &&
    device.agent?.canUpdate &&
    device.targetVersion &&
    device.agent.version !== device.targetVersion,
  );
}

const abortStageKeys: Record<string, MessageKey> = {
  prepare: 'devices.updateStage.prepare',
  drain: 'devices.updateStage.drain',
  draining: 'devices.updateStage.draining',
  ready: 'devices.updateStage.ready',
  activate: 'devices.updateStage.activate',
  commit: 'devices.updateStage.commit',
};

const abortReasonKeys: Record<string, MessageKey> = {
  invalid_offer: 'devices.updateReason.invalid_offer',
  signature_invalid: 'devices.updateReason.signature_invalid',
  download_failed: 'devices.updateReason.download_failed',
  checksum_mismatch: 'devices.updateReason.checksum_mismatch',
  version_mismatch: 'devices.updateReason.version_mismatch',
  io_error: 'devices.updateReason.io_error',
  drain_timeout: 'devices.updateReason.drain_timeout',
  timeout: 'devices.updateReason.timeout',
  evictions_changed: 'devices.updateReason.evictions_changed',
  activate_failed: 'devices.updateReason.activate_failed',
  canceled: 'devices.updateReason.canceled',
};

export function formatDeviceUpdateAbort(
  t: (key: MessageKey, params?: Record<string, string | number>) => string,
  abort: { version: string; stage: string; reason: string },
): string {
  const stageKey = abortStageKeys[abort.stage];
  const reasonKey = abortReasonKeys[abort.reason];
  return t('devices.updateAborted', {
    version: formatVersion(abort.version),
    stage: stageKey ? t(stageKey) : abort.stage,
    reason: reasonKey ? t(reasonKey) : abort.reason,
  });
}
