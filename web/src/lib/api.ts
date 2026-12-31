import { getActiveLocale } from '@/locales/active';
import type { ConsoleAuthMode, Session } from './session-account';

export type MutationResult = { ok?: boolean; noticeCode?: string; warnings?: string[] };
type SessionProbeResult = { eventStreamLimit: boolean };

export type ReauthChallenge = {
  mode: ConsoleAuthMode;
  hasPassword?: boolean;
  providers?: { id: string; displayName: string }[];
};

export const PROBLEM_CODES = {
  AUTH_SCOPE_CHANGED: 'auth_scope_changed',
  REAUTH_REQUIRED: 'reauth_required',
  DEVICE_CHANGED: 'device_changed',
  INVALID_RESPONSE: 'invalid_response',
} as const;

export const WARNING_CODES = {
  JOB_INVALIDATION_DEFERRED: 'job_invalidation_deferred',
} as const;

type FieldProblem = { field: string; code: string; detail?: string };
export type Escalation = { field: string; detail?: string };
type Problem = {
  type?: string;
  title?: string;
  detail?: string;
  code?: string;
  retryAfter?: number;
  errors?: FieldProblem[];
  escalations?: Escalation[];
  fields?: string[];
  names?: string[];
  reauth?: ReauthChallenge;
};

export class ApiProblemError extends Error {
  readonly type: string | undefined;
  readonly title: string;
  readonly detail: string | undefined;
  readonly code: string;
  readonly retryAfter: number | undefined;
  readonly errors: FieldProblem[] | undefined;
  readonly escalations: Escalation[] | undefined;
  readonly fields: string[] | undefined;
  readonly names: string[] | undefined;
  readonly reauth: ReauthChallenge | undefined;

  constructor(public readonly status: number, problem?: Problem, retryAfter?: number) {
    super(problem?.detail || problem?.title || '');
    this.name = 'ApiProblemError';
    this.type = problem?.type;
    this.title = problem?.title ?? '';
    this.detail = problem?.detail;
    this.code = problem?.code ?? 'request_failed';
    this.retryAfter = problem?.retryAfter ?? retryAfter;
    this.errors = problem?.errors;
    this.escalations = problem?.escalations;
    this.fields = problem?.fields;
    this.names = problem?.names;
    this.reauth = problem?.reauth;
  }
}

export function isAccessDenied(error: unknown): boolean {
  return error instanceof ApiProblemError && (
    error.status === 401 || error.status === 403 || (error.status === 409 && error.code === PROBLEM_CODES.AUTH_SCOPE_CHANGED)
  );
}

export type ReauthResult = 'retry' | 'proxy' | 'cancel';
let reauthHandler: ((challenge: ReauthChallenge) => Promise<ReauthResult>) | undefined;

const scopeController = new AbortController();
export const consoleScopeSignal = scopeController.signal;
let scope: string | undefined;
let sessionAuthMode: ConsoleAuthMode | undefined;
let signOutActions = 0;

export class ReauthCancelledError extends Error {
  readonly isReauthCancel = true as const;
  constructor() {
    super('');
    this.name = 'ReauthCancelledError';
  }
}

export function isReauthCancelled(error: unknown): error is ReauthCancelledError {
  return error instanceof ReauthCancelledError;
}

export function closeConsoleScope(reason: 'changed' | 'revoked' | 'logout') {
  // A successful sign-out can revoke the SSE stream before the HTTP reply.
  scopeController.abort(reason === 'revoked' && signOutActions > 0 ? 'logout' : reason);
}

export async function signOutAfter(action: () => Promise<unknown>) {
  signOutActions++;
  try {
    await action();
    closeConsoleScope('logout');
  } finally {
    signOutActions--;
  }
}

export function bindConsoleScope({ authScope, authMode, authMethod }: Pick<Session, 'authScope' | 'authMode' | 'authMethod'>) {
  const validAuth = (authMode === 'proxy_header' && authMethod === 'proxy_header')
    || (authMode === 'builtin' && (authMethod === 'password' || authMethod === 'oidc'));
  if (!validAuth || !/^[A-Za-z0-9_-]{43}$/.test(authScope)) {
    // A failed refresh must not leave the previous login active in the query cache.
    if (scope !== undefined) closeConsoleScope('changed');
    throw new ApiProblemError(200, { code: PROBLEM_CODES.INVALID_RESPONSE });
  }
  if (scope !== undefined && scope !== authScope) closeConsoleScope('changed');
  consoleScopeSignal.throwIfAborted();
  scope = authScope;
  sessionAuthMode = authMode;
}

export function setReauthHandler(handler?: typeof reauthHandler) {
  reauthHandler = handler;
}

let writeBroadcaster: ((authScope: string) => void) | undefined;

export function setWriteBroadcaster(handler?: (authScope: string) => void) {
  writeBroadcaster = handler;
}

type RequestOptions = {
  signal?: AbortSignal;
  ifMatch?: string;
  timeoutMs?: number;
  userConfirmed?: boolean;
  skipReauthPrompt?: boolean;
  beforeRetry?: () => boolean | Promise<boolean>;
  broadcast?: boolean;
};

const DEFAULT_TIMEOUT_MS = 45_000;
const SESSION_PROBE_PATH = '/api/session/probe';
const EVENT_STREAM_LIMIT_HEADER = 'X-Console-Event-Stream-Limit';

const JSON_CONTENT_TYPE = /^application\/json(?:\s*;|$)/i;
const PROBLEM_CONTENT_TYPE = /^application\/problem\+json(?:\s*;|$)/i;

const passiveQueries = new WeakSet<AbortSignal>();
let startingPassiveRead = false;

// React Query starts active reads synchronously and shares one signal across
// retries and pages. Only mark those reads, never concurrent user actions.
export function refreshPassively<T>(refresh: () => T): T {
  const previous = startingPassiveRead;
  startingPassiveRead = true;
  try {
    return refresh();
  } finally {
    startingPassiveRead = previous;
  }
}

async function request<T>(
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
  path: string,
  body: string | undefined,
  { signal: callerSignal, timeoutMs = DEFAULT_TIMEOUT_MS, ifMatch, userConfirmed, skipReauthPrompt, beforeRetry, broadcast = true }: RequestOptions = {},
  reauth?: Exclude<ReauthResult, 'cancel'>,
): Promise<T> {
  const headers = new Headers({
    Accept: 'application/json',
    'Accept-Language': getActiveLocale(),
  });
  if (body !== undefined) headers.set('Content-Type', 'application/json');
  if (ifMatch !== undefined) headers.set('If-Match', ifMatch);
  if (callerSignal && (method === 'GET' || path === '/api/updates/compatible-versions')) {
    if (startingPassiveRead) passiveQueries.add(callerSignal);
    if (passiveQueries.has(callerSignal)) headers.set('X-Console-Passive', '1');
  }
  if (reauth === 'proxy' || (userConfirmed && sessionAuthMode === 'proxy_header')) {
    headers.set('X-Console-Reauth-Confirm', '1');
  }
  const expectedScope = scope;
  if (expectedScope !== undefined) headers.set('X-Console-Auth-Scope', expectedScope);

  const operationSignal = callerSignal ? AbortSignal.any([consoleScopeSignal, callerSignal]) : consoleScopeSignal;
  const signal = AbortSignal.any([operationSignal, AbortSignal.timeout(timeoutMs)]);
  const sessionProbe = path === SESSION_PROBE_PATH;
  signal.throwIfAborted();
  const response = await fetch(path, {
    method,
    body,
    signal,
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: sessionProbe ? 'manual' : 'error',
    referrerPolicy: method === 'GET' ? 'no-referrer' : 'strict-origin',
    headers,
  });
  signal.throwIfAborted();
  if (sessionProbe && response.type === 'opaqueredirect') {
    closeConsoleScope('revoked');
    throw new ApiProblemError(401, { code: 'unauthenticated' });
  }

  const contentType = response.headers.get('Content-Type') ?? '';
  if (!response.ok) {
    let problem: Problem | undefined;
    if (PROBLEM_CONTENT_TYPE.test(contentType)) {
      try {
        const payload: unknown = await response.json();
        if (payload && typeof payload === 'object' && !Array.isArray(payload)) problem = payload;
      } catch {
        signal.throwIfAborted();
      }
    }
    signal.throwIfAborted();
    const retryAfterHeader = response.headers.get('Retry-After');
    const error = new ApiProblemError(response.status, problem,
      retryAfterHeader && /^\d+$/.test(retryAfterHeader) ? Number(retryAfterHeader) : undefined);
    if (error.status === 409 && error.code === PROBLEM_CODES.AUTH_SCOPE_CHANGED) closeConsoleScope('changed');
    if (error.status === 401 || (expectedScope !== undefined && error.status === 403 && (path === '/api/session' || sessionProbe))) {
      closeConsoleScope('revoked');
    }
    if (expectedScope !== undefined && !reauth && !skipReauthPrompt && error.status === 403 && error.code === PROBLEM_CODES.REAUTH_REQUIRED && error.reauth && reauthHandler) {
      operationSignal.throwIfAborted();
      const result = await reauthHandler(error.reauth);
      operationSignal.throwIfAborted();
      if (result === 'cancel') throw new ReauthCancelledError();
      // Authentication can outlive the view or the target the user reviewed.
      if (beforeRetry) {
        const current = await beforeRetry();
        operationSignal.throwIfAborted();
        if (!current) throw new ReauthCancelledError();
      }
      return request<T>(method, path, body, { signal: callerSignal, timeoutMs, ifMatch, userConfirmed, broadcast }, result);
    }
    throw error;
  }

  const notifyWrite = () => {
    if (expectedScope === undefined || method === 'GET' || !broadcast) return;
    try {
      writeBroadcaster?.(expectedScope);
    } catch {
      // Cross-tab invalidation is best-effort; never discard a committed write's reply.
    }
  };
  if (response.status === 204) {
    notifyWrite();
    if (sessionProbe) {
      return { eventStreamLimit: response.headers.get(EVENT_STREAM_LIMIT_HEADER) === '1' } as T;
    }
    return undefined as T;
  }
  if (JSON_CONTENT_TYPE.test(contentType)) {
    let payload: T;
    try {
      payload = await response.json() as T;
    } catch {
      signal.throwIfAborted();
      throw new ApiProblemError(response.status, { code: PROBLEM_CODES.INVALID_RESPONSE });
    }
    signal.throwIfAborted();
    notifyWrite();
    return payload;
  }
  throw new ApiProblemError(response.status, { code: PROBLEM_CODES.INVALID_RESPONSE });
}

export async function apiGetBlob(path: string, callerSignal?: AbortSignal): Promise<Blob> {
  const headers = new Headers({
    Accept: 'application/octet-stream, application/problem+json',
    'Accept-Language': getActiveLocale(),
  });
  const expectedScope = scope;
  if (expectedScope !== undefined) headers.set('X-Console-Auth-Scope', expectedScope);

  const operationSignal = callerSignal ? AbortSignal.any([consoleScopeSignal, callerSignal]) : consoleScopeSignal;
  const signal = AbortSignal.any([operationSignal, AbortSignal.timeout(DEFAULT_TIMEOUT_MS)]);
  signal.throwIfAborted();
  const response = await fetch(path, {
    method: 'GET',
    signal,
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    headers,
  });
  signal.throwIfAborted();

  const contentType = response.headers.get('Content-Type') ?? '';
  if (!response.ok) {
    let problem: Problem | undefined;
    if (PROBLEM_CONTENT_TYPE.test(contentType)) {
      try {
        const payload: unknown = await response.json();
        if (payload && typeof payload === 'object' && !Array.isArray(payload)) problem = payload;
      } catch {
        signal.throwIfAborted();
      }
    }
    signal.throwIfAborted();
    const error = new ApiProblemError(response.status, problem);
    if (error.status === 409 && error.code === PROBLEM_CODES.AUTH_SCOPE_CHANGED) closeConsoleScope('changed');
    if (error.status === 401) closeConsoleScope('revoked');
    throw error;
  }

  const blob = await response.blob();
  signal.throwIfAborted();
  return blob;
}

export function apiGet<T>(path: string, signal?: AbortSignal): Promise<T> {
  return request<T>('GET', path, undefined, { signal });
}

export function probeConsoleSession(signal: AbortSignal): Promise<SessionProbeResult> {
  return apiGet<SessionProbeResult>(SESSION_PROBE_PATH, signal);
}

export function apiPost<T = MutationResult>(path: string, body: unknown = {}, options?: RequestOptions): Promise<T> {
  return request<T>('POST', path, JSON.stringify(body), options);
}

export function apiPut<T = MutationResult>(path: string, body: unknown = {}, options?: RequestOptions): Promise<T> {
  return request<T>('PUT', path, JSON.stringify(body), options);
}

export function apiPatch<T = MutationResult>(path: string, body: unknown = {}, options?: RequestOptions): Promise<T> {
  return request<T>('PATCH', path, JSON.stringify(body), options);
}

export function apiDelete<T = MutationResult>(path: string, options?: RequestOptions): Promise<T> {
  return request<T>('DELETE', path, undefined, options);
}
