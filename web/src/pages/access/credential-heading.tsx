import { KeySquare, ShieldCheck } from 'lucide-react';

import { Timestamp } from '@/components/indicators/timestamp';
import { Button } from '@/components/ui/button';
import { useI18n } from '@/lib/i18n';

type OpenDetail = (trigger: HTMLButtonElement) => void;
type CredentialHeadingProps = {
  kind: 'grant' | 'token';
  name: string;
  timestamp: string;
  hint: string | undefined;
} & ({ drawer: true; onOpen?: never } | { drawer?: false; onOpen: OpenDetail });

export function CredentialHeading({ kind, name, timestamp, hint, drawer, onOpen }: CredentialHeadingProps) {
  const { t } = useI18n();
  const Icon = kind === 'grant' ? ShieldCheck : KeySquare;
  return (
    <div className={drawer ? 'access-drawer-heading' : 'access-identity'}>
      <span className="card-icon"><Icon className="icon" aria-hidden="true" /></span>
      <div className={drawer ? undefined : 'access-identity-copy'}>
        {drawer ? <strong>{name}</strong> : (
          <button className="access-title" type="button" aria-haspopup="dialog" title={name}
            onClick={event => onOpen(event.currentTarget)}>
            {name}
          </button>
        )}
        <p className="hint">
          {t(kind === 'grant' ? 'grants.issuedAt' : 'tokens.createdAt')} · {hint ?? <Timestamp value={timestamp} relative={false} />}
        </p>
      </div>
      {!drawer && kind === 'grant' && <span className="state-dot success access-row-status">{t('tokens.statusActive')}</span>}
    </div>
  );
}

export function CredentialActions({ onOpen }: { onOpen: OpenDetail }) {
  const { t } = useI18n();
  return (
    <div className="access-actions">
      <Button className="compact" aria-haspopup="dialog" onClick={event => onOpen(event.currentTarget)}>{t('common.details')}</Button>
    </div>
  );
}
