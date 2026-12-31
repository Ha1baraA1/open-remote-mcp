import type { DeviceScope, ScopeDeviceSummary } from './device-scope';

export type Grant = {
  id: string;
  ownerUserId: string;
  ownerDisplayName: string;
  email: string;
  issuedAt: string;
  lastUsedAt: string;
  expiresAt: string;
  absoluteExpiresAt: string;
  refreshable: boolean;
  deviceScope: DeviceScope;
  scopeRevision: string;
  client: {
    id: string;
    name: string;
    static: boolean;
    authMethod: string;
    redirectUris: string[] | null;
    grantTypes: string[] | null;
  };
};

export type GrantsPayload = {
  grants: Grant[];
  devices: ScopeDeviceSummary[];
  mcpUrl: string;
};

export type AccessToken = {
  id: string;
  grantId: string;
  name: string;
  ownerDisplayName: string;
  ownerUserId: string;
  deviceScope: DeviceScope;
  scopeRevision: string;
  allowedTools: string[];
  createdAt: string;
  expiresAt?: string;
  lastUsedAt?: string;
  expired: boolean;
};

export type ToolGroup = {
  id: string;
  tools: string[];
};

export type TokensPayload = {
  tokens: AccessToken[];
  devices: ScopeDeviceSummary[];
  toolGroups: ToolGroup[];
};
