import { Check, Copy } from 'lucide-react';

import { useToast } from '@/components/overlays/toast';
import { useCopyFeedback } from '@/hooks/use-copy';
import { useI18n } from '@/lib/i18n';
import { Button, type ButtonVariant } from './button';

type CopyButtonProps = {
  text: string;
  label?: string;
  copiedLabel?: string;
  title?: string;
  copiedTitle?: string;
  ariaLabel?: string;
  className?: string;
  variant?: ButtonVariant;
  timeoutMs?: number;
  onCopied?: () => void;
};

export function CopyButton({
  text,
  label,
  copiedLabel,
  title,
  copiedTitle,
  ariaLabel,
  className,
  variant,
  timeoutMs,
  onCopied,
}: CopyButtonProps) {
  const { t } = useI18n();
  const { notify } = useToast();
  const { copied, copy } = useCopyFeedback(timeoutMs);

  async function handleCopy() {
    const ok = await copy(text);
    if (ok) {
      onCopied?.();
      return;
    }
    notify({ tone: 'error', text: t('common.copyFailed') });
  }

  return (
    <Button
      variant={variant}
      className={className}
      aria-label={copied ? (copiedTitle ?? copiedLabel ?? ariaLabel) : ariaLabel}
      title={copied ? (copiedTitle ?? title) : title}
      onClick={() => { void handleCopy(); }}
    >
      {copied ? <Check className="icon" aria-hidden="true" /> : <Copy className="icon" aria-hidden="true" />}
      {copied ? (copiedLabel ?? label) : label}
    </Button>
  );
}

export function CopyIdentifier({ value, copyAria, copyTitle, compact = false }: {
  value: string;
  copyAria: string;
  copyTitle: string;
  compact?: boolean;
}) {
  const { t } = useI18n();
  return (
    <span className={`inline-copy-row${compact ? ' grant-identifier-compact' : ''}`}>
      <code title={compact ? value : undefined}>{value}</code>
      <CopyButton
        text={value}
        variant="ghost"
        className="copy-inline"
        ariaLabel={copyAria}
        title={copyTitle}
        copiedTitle={t('common.copied')}
        label={compact ? undefined : t('common.copy')}
        copiedLabel={compact ? undefined : t('common.copied')}
      />
    </span>
  );
}
