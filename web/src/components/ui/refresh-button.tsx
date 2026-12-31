import { RefreshCw } from 'lucide-react';
import type { MouseEventHandler } from 'react';

import { Button } from './button';

type RefreshButtonProps = {
  loading: boolean;
  label: string;
  description?: string;
  disabled?: boolean;
  className?: string;
  onClick: MouseEventHandler<HTMLButtonElement>;
};

export function RefreshButton({ loading, label, description, disabled, className, onClick }: RefreshButtonProps) {
  return (
    <Button
      type="button"
      className={className}
      title={description ?? label}
      aria-label={label}
      aria-description={description}
      onClick={event => { if (!loading && !disabled) onClick(event); }}
      disabled={disabled}
      aria-disabled={loading && !disabled ? true : undefined}
      aria-busy={loading}
    >
      <RefreshCw className={`icon${loading ? ' spin-refresh' : ''}`} aria-hidden="true" />
      <span className="refresh-label">{label}</span>
    </Button>
  );
}
