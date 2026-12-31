import {
  Clock, Inbox, KeyRound, KeySquare, Link2, ListChecks, Monitor,
  SearchX, ShieldCheck, SlidersHorizontal, Users, Wrench,
} from 'lucide-react';
import type { ReactNode } from 'react';

import { Timestamp } from '@/components/indicators/timestamp';
import { Button } from '@/components/ui/button';
import { Notice } from '@/components/ui/notice';
import { RefreshButton } from '@/components/ui/refresh-button';
import { BrandMark } from '@/layout/brand-mark';
import { useI18n } from '@/lib/i18n';

export function LastRead({ at }: { at: number }) {
  const { t } = useI18n();
  if (!at) return null;
  return <span className="last-read"> {t('common.lastRead')} <Timestamp value={new Date(at).toISOString()} relative={false} /></span>;
}

export function LoadError({ children, disabled, compact, onRetry }: {
  children: ReactNode;
  disabled: boolean;
  compact?: boolean;
  onRetry: () => void;
}) {
  const { t } = useI18n();
  return (
    <Notice error>
      {children}{' '}
      <Button className={compact ? 'compact' : undefined} disabled={disabled} onClick={onRetry}>{t('common.retry')}</Button>
    </Notice>
  );
}

export function RefreshError({ children, loading, disabled, onRetry }: {
  children: ReactNode;
  loading: boolean;
  disabled?: boolean;
  onRetry: () => void;
}) {
  const { t } = useI18n();
  return (
    <Notice error>
      <div className="realtime-notice">
        <span>{children}</span>
        <RefreshButton loading={loading} disabled={disabled} label={t('common.retry')} onClick={onRetry} />
      </div>
    </Notice>
  );
}

const icons = {
  devices: Monitor,
  versions: Monitor,
  policies: SlidersHorizontal,
  approvals: Inbox,
  history: Clock,
  jobs: ListChecks,
  grants: ShieldCheck,
  tokens: KeySquare,
  users: Users,
  oidc: KeyRound,
  identities: Link2,
  tools: Wrench,
  search: SearchX,
};

type EmptyStateProps = {
  kind: keyof typeof icons;
  title: string;
  children?: ReactNode;
  compact?: boolean;
  className?: string;
};

export function EmptyState({ kind, title, children, compact = false, className }: EmptyStateProps) {
  const Icon = icons[kind];
  return (
    <div className={['empty-state', compact && 'compact', className].filter(Boolean).join(' ')} data-empty-kind={kind}>
      <Icon className="empty-icon" aria-hidden="true" strokeWidth={1.6} />
      <h2 aria-live="polite">{title}</h2>
      {children}
    </div>
  );
}

export function ToolbarPlaceholder() {
  return <div className="loading-toolbar" aria-hidden="true"><span /><span /></div>;
}

export function CountPlaceholder() {
  return <span className="loading-count loading-delay" aria-hidden="true" />;
}

type LoadingStateProps = {
  label?: string;
  variant?: 'list' | 'settings' | 'detail';
  className?: string;
};

export function LoadingState({ label, variant = 'list', className }: LoadingStateProps) {
  const { t } = useI18n();
  return (
    <div className={['loading-state', className].filter(Boolean).join(' ')} data-loading-kind={variant} role="status">
      {variant === 'list' && <BrandMark className="loading-mark" />}
      <span className={variant === 'list' ? 'loading-caption' : 'sr-only'}>{label ?? t('common.loading')}</span>
      {variant !== 'list' && <div aria-hidden="true" className="loading-rows">
        {[0, 1, 2].map(row => <div key={row}><span /><span /><span /></div>)}
      </div>}
    </div>
  );
}
