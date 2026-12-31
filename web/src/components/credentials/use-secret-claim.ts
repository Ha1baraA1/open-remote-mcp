import { useEffect, useState } from 'react';
import { flushSync } from 'react-dom';

import { ApiProblemError, apiPost, consoleScopeSignal } from '@/lib/api';

type Claim<T> =
  | { state: 'loading' }
  | { state: 'ready'; secret: T }
  | { state: 'unavailable' }
  | { state: 'error'; error: unknown; retry: () => void };

// Record paths only after an authoritative server claim reply (200 or 404/410)
// so transient network failures remain retryable without re-claiming consumed keys.
const attempted = new Set<string>();

export function useSecretClaim<T>(path: string) {
  const [claim, setClaim] = useState<Claim<T>>({ state: 'loading' });

  useEffect(() => {
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, consoleScopeSignal]);
    let inFlight = false;

    function clearClaim() {
      controller.abort();
      flushSync(() => setClaim({ state: 'unavailable' }));
    }

    async function submit() {
      if (signal.aborted || inFlight) return;
      inFlight = true;
      setClaim({ state: 'loading' });
      try {
        const secret = await apiPost<T>(path, {}, { signal, broadcast: false });
        attempted.add(path);
        if (!signal.aborted) setClaim({ state: 'ready', secret });
      } catch (error) {
        if (signal.aborted) return;
        if (error instanceof ApiProblemError && (error.status === 404 || error.status === 410)) {
          attempted.add(path);
          setClaim({ state: 'unavailable' });
          return;
        }

        let retried = false;
        function retry() {
          if (retried) return;
          retried = true;
          void submit();
        }
        setClaim({ state: 'error', error, retry });
      } finally {
        inFlight = false;
      }
    }

    window.addEventListener('pagehide', clearClaim);
    // The first setup under StrictMode is cleaned up before this starts a request.
    queueMicrotask(() => {
      if (signal.aborted) return;
      if (!path || attempted.has(path)) {
        setClaim({ state: 'unavailable' });
        return;
      }
      void submit();
    });

    return () => {
      window.removeEventListener('pagehide', clearClaim);
      controller.abort();
    };
  }, [path]);

  return claim;
}
