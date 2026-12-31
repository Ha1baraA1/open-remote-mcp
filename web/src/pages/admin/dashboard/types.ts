export const fleetFilters = ['all', 'online', 'offline', 'disabled'] as const;

export type DashboardFleetFilter = (typeof fleetFilters)[number];
export type DashboardDeviceKey = { deviceId: string; ownerUserId: string; generation: string };
export type DashboardDevice = DashboardDeviceKey & {
  ownerDisplayName: string;
  status: Exclude<DashboardFleetFilter, 'all'>;
};
export type DeviceMetrics = {
  calls: number;
  ok: number;
  nonzeroExit: number;
  exceptionCalls: number;
  truncated: number;
  failedJobs: number;
  p95Ms?: number;
};
export type DashboardRankedDevice = DashboardDevice & { metrics: DeviceMetrics };
export type DashboardOwners = ReadonlyMap<string, { label: string; search: string }>;
