import type { ComponentProps } from 'react';

export type ButtonVariant = 'outline' | 'primary' | 'ghost';

export function buttonClassName(variant: ButtonVariant = 'outline', className?: string): string {
  return ['button', variant !== 'outline' && variant, className].filter(Boolean).join(' ');
}

type ButtonProps = ComponentProps<'button'> & {
  variant?: ButtonVariant;
};

export function Button({ variant = 'outline', className, type = 'button', ...props }: ButtonProps) {
  return <button {...props} className={buttonClassName(variant, className)} type={type} />;
}
