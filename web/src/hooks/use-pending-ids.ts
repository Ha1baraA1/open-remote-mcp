import { useCallback, useRef, useState } from 'react';

import { useMountedRef } from './use-mounted';

export function usePendingIds() {
  const pendingRef = useRef(new Set<string>());
  const [ids, setIds] = useState<string[]>([]);
  const mounted = useMountedRef();

  const begin = useCallback((id: string): boolean => {
    if (pendingRef.current.has(id)) return false;
    pendingRef.current.add(id);
    if (mounted.current) setIds([...pendingRef.current]);
    return true;
  }, [mounted]);

  const end = useCallback((id: string): number => {
    if (pendingRef.current.delete(id) && mounted.current) {
      setIds([...pendingRef.current]);
    }
    return pendingRef.current.size;
  }, [mounted]);

  const has = useCallback((id: string) => ids.includes(id), [ids]);

  return { ids, has, any: ids.length > 0, begin, end };
}
