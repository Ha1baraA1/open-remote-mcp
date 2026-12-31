export type ApprovalSource = 'auto' | 'human' | 'timeout';

export type ApprovalReasonCode =
  | '' | 'within_policy' | 'outside_scope' | 'destructive_action' | 'ambiguous_effect'
  | 'injection_suspected' | 'insufficient_context' | 'not_configured' | 'input_restricted'
  | 'model_timeout' | 'invalid_output' | 'upstream_unavailable' | 'interrupted'
  | 'upstream_connection' | 'upstream_tls' | 'upstream_auth' | 'upstream_forbidden'
  | 'upstream_not_found' | 'upstream_rate_limited' | 'upstream_bad_request' | 'upstream_server_error';

export type ApprovalDefaults = {
  syncHumanTimeoutSeconds: number;
  asyncHumanTimeoutSeconds: number;
};

export type ApprovalResult = {
  id: string;
  source: '' | ApprovalSource;
  outcome: 'approved' | 'denied' | 'expired' | 'cancelled' | 'invalidated' | 'failed';
};

export function approvalHistoryUrl(id: string) {
  return `/approvals?view=history&id=${encodeURIComponent(id)}`;
}
