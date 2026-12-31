import { createContext, useContext, useLayoutEffect, type RefObject } from 'react';

// A pending issuance only permits its validated, one-time destination.
export type Protection = 'draft' | 'saving' | 'claim' | RefObject<string | null>;
export const LeaveProtectionContext = createContext<((guard: Protection) => () => void) | null>(null);

export function useLeaveProtection(guard: Protection | null) {
  const register = useContext(LeaveProtectionContext);
  useLayoutEffect(() => {
    if (guard !== null) return register?.(guard);
  }, [guard, register]);
}
