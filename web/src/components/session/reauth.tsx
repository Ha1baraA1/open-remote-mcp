import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';

import { ModalDialog } from '@/components/overlays/modal-dialog';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { apiPost, consoleScopeSignal, setReauthHandler, type ReauthChallenge, type ReauthResult } from '@/lib/api';
import { useI18n } from '@/lib/i18n';
import { queryKeys } from '@/lib/query-keys';
import { prepareReauthNavigation } from '@/lib/reauth-navigation';

type PendingChallenge = { challenge: ReauthChallenge; resolve: (result: ReauthResult) => void };

export function ReauthHost() {
  const { t, translateError } = useI18n();
  const client = useQueryClient();
  const [challenge, setChallenge] = useState<ReauthChallenge | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [navigationError, setNavigationError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const pending = useRef<PendingChallenge[]>([]);
  const action = useRef<AbortController | null>(null);

  useEffect(() => {
    function cancelPending() {
      action.current?.abort();
      for (const item of pending.current.splice(0)) item.resolve('cancel');
    }
    setReauthHandler(next => new Promise<ReauthResult>(resolve => {
      pending.current.push({ challenge: next, resolve });
      if (pending.current.length === 1) setChallenge(next);
    }));
    consoleScopeSignal.addEventListener('abort', cancelPending, { once: true });
    return () => {
      setReauthHandler();
      consoleScopeSignal.removeEventListener('abort', cancelPending);
      cancelPending();
    };
  }, []);

  function finish(result: ReauthResult) {
    if (result === 'retry') {
      // Password verification updates this session for all waiting writes.
      const builtin = pending.current.filter(item => item.challenge.mode === 'builtin');
      pending.current = pending.current.filter(item => item.challenge.mode !== 'builtin');
      for (const item of builtin) item.resolve('retry');
    } else {
      pending.current.shift()?.resolve(result);
    }
    setError(null);
    setNavigationError(null);
    setChallenge(pending.current[0]?.challenge ?? null);
  }

  async function password(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (action.current) return;
    const controller = new AbortController();
    action.current = controller;
    const value = String(new FormData(event.currentTarget).get('password') ?? '');
    setBusy(true);
    setError(null);
    setNavigationError(null);
    try {
      await apiPost('/api/account/reauth/password', { password: value }, { signal: controller.signal });
      void client.invalidateQueries({ queryKey: queryKeys.session });
      void client.invalidateQueries({ queryKey: queryKeys.account });
      finish('retry');
    } catch (err) {
      if (!controller.signal.aborted) setError(err);
    } finally {
      action.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  async function oidc(provider: string) {
    if (action.current) return;
    const controller = new AbortController();
    action.current = controller;
    setBusy(true);
    setError(null);
    setNavigationError(null);
    let cancelNavigation: void | (() => void) = undefined;
    try {
      const next = window.location.pathname + window.location.search;
      const result = await apiPost<{ location: string }>(`/api/account/reauth/oidc/${encodeURIComponent(provider)}`, { next }, { signal: controller.signal });
      if (!result.location) throw new Error('Missing reauthentication location');
      try {
        cancelNavigation = prepareReauthNavigation();
      } catch (err) {
        setNavigationError(err instanceof Error && err.message ? err.message : t('reauth.preserveFailed'));
        return;
      }
      window.location.assign(result.location);
      for (const item of pending.current.splice(0)) item.resolve('cancel');
      setChallenge(null);
      if (cancelNavigation) window.setTimeout(cancelNavigation, 1000);
    } catch (err) {
      cancelNavigation?.();
      if (!controller.signal.aborted) setError(err);
    } finally {
      action.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const proxy = challenge?.mode === 'proxy_header';
  const providers = challenge?.providers ?? [];
  return (
    <ModalDialog
      open={Boolean(challenge)}
      busy={busy}
      backdropDismiss={false}
      ariaLabelledBy="reauth-title"
      onClose={() => finish('cancel')}
      header={<h2 id="reauth-title">{t('reauth.title')}</h2>}
      footer={
        <>
          <Button disabled={busy} onClick={() => finish('cancel')}>{t('common.cancel')}</Button>
          {proxy && <Button variant="primary" disabled={busy} onClick={() => finish('proxy')}>{t('reauth.confirm')}</Button>}
          {!proxy && challenge?.hasPassword && (
            <Button type="submit" form="reauth-password-form" variant="primary" disabled={busy}>{t('reauth.verify')}</Button>
          )}
        </>
      }
    >
      <p className="hint">{t(proxy ? 'reauth.proxyHint' : 'reauth.builtinHint')}</p>
      {error != null && <Notice error>{translateError(error, 'error.request_failed')}</Notice>}
      {navigationError && <Notice error>{navigationError}</Notice>}
      {!proxy && (
        <>
          {challenge?.hasPassword && (
            <form id="reauth-password-form" className="stack" onSubmit={password}>
              <label className="field">
                {t('reauth.password')}
                <input name="password" type="password" autoComplete="current-password" required data-autofocus="true" />
              </label>
            </form>
          )}
          {providers.length > 0 && (
            <div className="stack">
              <p className="hint">{t('reauth.oidcHint')}</p>
              <div className="actions">
                {providers.map(provider => (
                  <Button key={provider.id} disabled={busy} onClick={() => { void oidc(provider.id); }}>
                    {provider.displayName}
                  </Button>
                ))}
              </div>
            </div>
          )}
          {!challenge?.hasPassword && providers.length === 0 && <p className="hint">{t('reauth.noMethods')}</p>}
        </>
      )}
    </ModalDialog>
  );
}
