import { useCallback, useRef, useState } from 'react';

import { useMountedRef } from './use-mounted';

export function usePendingAction() {
  const [pending, setPending] = useState(false);
  const pendingRef = useRef(false);
  const mounted = useMountedRef();

  const begin = useCallback(() => {
    if (pendingRef.current) return false;
    pendingRef.current = true;
    setPending(true);
    return true;
  }, []);

  const end = useCallback(() => {
    pendingRef.current = false;
    if (mounted.current) setPending(false);
  }, [mounted]);

  const run = useCallback(async <T,>(action: () => Promise<T>): Promise<T | undefined> => {
    if (!begin()) return undefined;
    try {
      return await action();
    } finally {
      end();
    }
  }, [begin, end]);

  return { pending, run, begin, end };
}
