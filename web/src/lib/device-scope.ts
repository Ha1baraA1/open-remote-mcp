export type DeviceScopeMode = 'all' | 'selected';
export type DeviceVisibilityMode = 'inherit' | 'visible' | 'hidden';

export type DeviceScopeRule = {
  visibility: DeviceVisibilityMode;
};

export type DeviceScope = {
  mode: DeviceScopeMode;
  devices: Record<string, DeviceScopeRule>;
};

export type ScopeDeviceSummary = {
  id: string;
  description: string;
  enabled: boolean;
  mcpVisible: boolean;
};

export type AllowedVisibilityMode =
  | 'inherit_visible'
  | 'inherit_hidden'
  | 'forced_visible'
  | 'forced_hidden';

type EffectiveDeviceVisibility =
  | { allowed: false; visible: false; mode: 'disallowed' }
  | { allowed: true; visible: boolean; mode: AllowedVisibilityMode };

export type DeviceScopeSummary = {
  authorizedCount: number;
  visibleCount: number;
  disabledAuthorizedCount: number;
};

export function defaultNewDeviceScope(devices: readonly ScopeDeviceSummary[]): DeviceScope {
  const selected: Record<string, DeviceScopeRule> = {};
  for (const device of devices) {
    if (device.enabled && device.mcpVisible) {
      selected[device.id] = { visibility: 'inherit' };
    }
  }
  return { mode: 'selected', devices: selected };
}

export function normalizeDeviceScope(scope: DeviceScope): DeviceScope {
  const devices: Record<string, DeviceScopeRule> = {};
  for (const [id, { visibility }] of Object.entries(scope.devices)) {
    if (scope.mode === 'all' && visibility === 'inherit') continue;
    devices[id] = { visibility };
  }
  return { mode: scope.mode, devices };
}

export function pruneDeviceScope(
  scope: DeviceScope,
  knownDevices: readonly Pick<ScopeDeviceSummary, 'id'>[],
): DeviceScope {
  const allowedIds = new Set(knownDevices.map(device => device.id));
  const devices: Record<string, DeviceScopeRule> = {};
  for (const [id, { visibility }] of Object.entries(scope.devices)) {
    if (!allowedIds.has(id) || (scope.mode === 'all' && visibility === 'inherit')) continue;
    devices[id] = { visibility };
  }
  return { mode: scope.mode, devices };
}

export function scopeAllowsDevice(scope: DeviceScope, deviceId: string): boolean {
  if (!deviceId) return false;
  return scope.mode === 'all' || Object.hasOwn(scope.devices, deviceId);
}

export function effectiveDeviceVisibility(
  scope: DeviceScope,
  device: Pick<ScopeDeviceSummary, 'id' | 'mcpVisible'>,
): EffectiveDeviceVisibility {
  if (!scopeAllowsDevice(scope, device.id)) {
    return { allowed: false, visible: false, mode: 'disallowed' };
  }
  const visibility = Object.hasOwn(scope.devices, device.id)
    ? scope.devices[device.id].visibility
    : 'inherit';
  if (visibility === 'visible') {
    return { allowed: true, visible: true, mode: 'forced_visible' };
  }
  if (visibility === 'hidden') {
    return { allowed: true, visible: false, mode: 'forced_hidden' };
  }
  return device.mcpVisible
    ? { allowed: true, visible: true, mode: 'inherit_visible' }
    : { allowed: true, visible: false, mode: 'inherit_hidden' };
}

export function summarizeDeviceScope(
  scope: DeviceScope,
  devices: readonly ScopeDeviceSummary[],
): DeviceScopeSummary {
  let authorizedCount = 0;
  let visibleCount = 0;
  let disabledAuthorizedCount = 0;
  for (const device of devices) {
    const effective = effectiveDeviceVisibility(scope, device);
    if (!effective.allowed) continue;
    if (!device.enabled) {
      disabledAuthorizedCount++;
      continue;
    }
    authorizedCount++;
    if (effective.visible) visibleCount++;
  }
  return { authorizedCount, visibleCount, disabledAuthorizedCount };
}

export function deviceScopeEquals(a: DeviceScope, b: DeviceScope): boolean {
  const left = normalizeDeviceScope(a);
  const right = normalizeDeviceScope(b);
  if (left.mode !== right.mode) return false;
  const leftKeys = Object.keys(left.devices);
  if (leftKeys.length !== Object.keys(right.devices).length) return false;
  return leftKeys.every(
    id => Object.hasOwn(right.devices, id) && left.devices[id].visibility === right.devices[id].visibility,
  );
}

export function countVisibilityOverrides(
  scope: DeviceScope,
  knownDevices: readonly Pick<ScopeDeviceSummary, 'id'>[],
): number {
  const knownIds = new Set(knownDevices.map(device => device.id));
  let count = 0;
  for (const [id, { visibility }] of Object.entries(scope.devices)) {
    if (!knownIds.has(id)) continue;
    if (visibility === 'visible' || visibility === 'hidden') count++;
  }
  return count;
}
