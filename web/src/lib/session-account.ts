import { createContext } from 'react';

export const usernamePattern = '[A-Za-z0-9](?:[A-Za-z0-9._\\-]{0,62}[A-Za-z0-9])?';

export type ConsoleAuthMode = 'proxy_header' | 'builtin';
export type ConsoleAuthMethod = 'proxy_header' | 'password' | 'oidc';

type SessionDevice = { id: string; online: boolean };
export type SessionSummary = {
  pendingApprovalCount: number;
  devices: SessionDevice[];
  sudoUntil: string | null;
};

export type Session = SessionSummary & {
  authScope: string;
  userId: string;
  username: string;
  displayName: string;
  role: 'admin' | 'user';
  authMode: ConsoleAuthMode;
  authMethod: ConsoleAuthMethod;
  hasPassword: boolean;
  canLogout: boolean;
  mcpUrl: string;
};

export const SessionContext = createContext<Session | null>(null);

export function accountLogin(user: { userId: string; username: string; proxyUsername: string }, authMode: ConsoleAuthMode) {
  const proxy = authMode === 'proxy_header' && user.proxyUsername.trim();
  if (proxy && proxy !== user.userId) return proxy;
  const username = user.username.trim();
  return username === user.userId ? '' : username;
}

export function distinguishAccounts(labels: Map<string, string>, unavailable: string, logins: ReadonlyMap<string, string>) {
  const seen = new Set<string>();
  const duplicates = new Set<string>();
  for (const [id, value] of labels) {
    const display = value.trim();
    const label = display && display !== id ? display : logins.get(id) || unavailable;
    labels.set(id, label);
    if (seen.has(label)) duplicates.add(label);
    seen.add(label);
  }
  const groups = new Map<string, string[]>();
  for (const [id, label] of labels) {
    const login = logins.get(id);
    const name = duplicates.has(label) && login && login !== label ? `${label} (${login})` : label;
    labels.set(id, name);
    const ids = groups.get(name);
    if (ids) ids.push(id);
    else groups.set(name, [id]);
  }
  // Directory order and ranking order can change independently. Never expose the key used to break a tie.
  for (const [name, ids] of groups) {
    if (ids.length < 2) continue;
    let sequence = 1;
    for (const id of ids.sort()) {
      while (groups.has(`${name} (${sequence})`)) sequence++;
      labels.set(id, `${name} (${sequence++})`);
    }
  }
  return labels;
}
