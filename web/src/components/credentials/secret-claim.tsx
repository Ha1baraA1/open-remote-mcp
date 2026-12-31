import { Copy, KeyRound, KeySquare } from 'lucide-react';
import { useCallback, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { Link, useLocation, useParams } from 'react-router';

import { PageFrame } from '@/components/page/frame';
import { PageHeader } from '@/components/page/header';
import { nextTabIndex } from '@/components/page/tab-bar';
import { Button, buttonClassName } from '@/components/ui/button';
import { CopyButton } from '@/components/ui/copy-button';
import { Notice } from '@/components/ui/notice';
import { useCopyFeedback } from '@/hooks/use-copy';
import { useLeaveProtection } from '@/hooks/use-leave-protection';
import { useMountedRef } from '@/hooks/use-mounted';
import { useI18n } from '@/lib/i18n';
import { useSecretClaim } from './use-secret-claim';

export function CodeBlock({ content, label, onCopied }: { content: string; label: string; onCopied?: () => void }) {
  const { t } = useI18n();

  return (
    <div className="code-block">
      <CopyButton
        text={content}
        className="code-copy"
        ariaLabel={t('secret.copyAria', { label })}
        label={t('common.copy')}
        copiedLabel={t('common.copied')}
        timeoutMs={1800}
        onCopied={onCopied}
      />
      <pre>{content}</pre>
    </div>
  );
}

function TokenField({ token, device, onSaved }: { token: string; device: boolean; onSaved: () => void }) {
  const { t } = useI18n();
  const mounted = useMountedRef();
  const input = useRef<HTMLInputElement>(null);
  const { copied, copy } = useCopyFeedback(2000);
  const [manualFallback, setManualFallback] = useState(false);

  async function copyToken() {
    setManualFallback(false);
    const ok = await copy(token);
    if (ok) {
      onSaved();
      return;
    }
    if (mounted.current) {
      input.current?.select();
      setManualFallback(true);
    }
  }

  const message = copied ? t('common.copied') : manualFallback ? t('secret.copyManual') : '';

  return (
    <div className="token-field">
      <label className="field">
        {t(device ? 'secret.tokenLabel' : 'tokens.secretTokenLabel')}
        <input
          ref={input}
          id={device ? 'device-token' : 'access-token'}
          readOnly
          value={token}
          autoComplete="off"
          spellCheck={false}
          onCopy={event => {
            const el = event.currentTarget;
            const start = el.selectionStart ?? 0;
            const end = el.selectionEnd ?? 0;
            if (end - start === token.length) {
              setManualFallback(false);
              onSaved();
            }
          }}
        />
      </label>
      <Button variant="primary" id={device ? 'copy-token' : 'copy-access-token'} onClick={() => { void copyToken(); }}>
        <Copy className="icon" aria-hidden="true" />{t('secret.copyToken')}
      </Button>
      <span id="copy-status" className="hint" role="status">{message}</span>
    </div>
  );
}

export function GuideTabs<T extends string>({ group, label, tabs, value, onChange }: {
  group: 'setup' | 'usage';
  label: string;
  tabs: readonly { id: T; label: string }[];
  value: T;
  onChange: (id: T) => void;
}) {
  const buttons = useRef<(HTMLButtonElement | null)[]>([]);

  function handleKey(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    if (event.nativeEvent.isComposing || event.keyCode === 229) return;
    const next = nextTabIndex(event.key, index, tabs.length);
    if (next === undefined) return;
    event.preventDefault();
    onChange(tabs[next].id);
    buttons.current[next]?.focus();
  }

  return (
    <div className="tabs" role="tablist" aria-label={label}>
      {tabs.map(({ id, label }, index) => (
        <Button
          key={id}
          ref={element => { buttons.current[index] = element; }}
          id={`${group}-tab-${id}`}
          role="tab"
          className="tab"
          aria-selected={value === id}
          aria-controls={group === 'setup' ? 'setup-panel' : `usage-panel-${id}`}
          tabIndex={value === id ? 0 : -1}
          onClick={() => onChange(id)}
          onKeyDown={event => handleKey(event, index)}
        >
          {label}
        </Button>
      ))}
    </div>
  );
}

type SecretProps<T> = {
  kind: 'device' | 'token';
  heading: (secret: T) => string;
  children: (secret: T, noticeCode: string | undefined, markSaved: () => void) => ReactNode;
};

function Reveal<T extends { token: string }>({ id, kind, heading, children }: SecretProps<T> & { id: string }) {
  const { t, translateError, translateNotice } = useI18n();
  const { state } = useLocation();
  const noticeCode = typeof state?.noticeCode === 'string' ? state.noticeCode : undefined;
  const reveal = useSecretClaim<T>(id ? `/api/${kind}-secrets/${encodeURIComponent(id)}/claim` : '');
  const [showNotice, setShowNotice] = useState(true);
  const [saved, setSaved] = useState(false);
  const markSaved = useCallback(() => setSaved(true), []);
  const shouldGuardLeave = (reveal.state === 'loading' || reveal.state === 'ready') && !saved;
  const device = kind === 'device';
  const Icon = device ? KeyRound : KeySquare;

  useLeaveProtection(shouldGuardLeave ? 'claim' : null);

  if (reveal.state === 'loading') {
    return <p className="hint" role="status">{t('secret.claiming')}</p>;
  }
  if (reveal.state !== 'ready') {
    const failed = reveal.state === 'error';
    return (
      <>
        <Notice error>{failed ? translateError(reveal.error, 'secret.claimError') : t(device ? 'secret.unavailable' : 'tokens.secretUnavailable')}</Notice>
        <div className="actions">
          {failed && <Button onClick={reveal.retry}>{t('common.retry')}</Button>}
          <Link className={buttonClassName()} to={device ? '/devices' : '/tokens'}>
            {t(device ? 'secret.backToDevices' : 'tokens.backToTokens')}
          </Link>
        </div>
      </>
    );
  }
  const resolvedNotice = translateNotice(noticeCode);
  return (
    <>
      {resolvedNotice && showNotice && <Notice onDismiss={() => setShowNotice(false)}>{resolvedNotice}</Notice>}
      <section className="card">
        <div className="card-heading">
          <span className="card-icon"><Icon className="icon" aria-hidden="true" /></span>
          <h2>{heading(reveal.secret)}</h2>
        </div>
        <Notice warning>{t(device ? 'secret.oneTimeWarning' : 'tokens.secretOneTimeWarning')}</Notice>
        <TokenField token={reveal.secret.token} device={device} onSaved={markSaved} />
      </section>
      {children(reveal.secret, noticeCode, markSaved)}
    </>
  );
}

export function SecretClaim<T extends { token: string }>(props: SecretProps<T>) {
  const { t } = useI18n();
  const { id = '' } = useParams();
  return (
    <PageFrame
      layout="settings"
      heading={<PageHeader title={t(props.kind === 'device' ? 'nav.deviceToken' : 'nav.accessTokenSecret')} />}
    >
      <Reveal key={id} id={id} {...props} />
    </PageFrame>
  );
}
