import { CircleHelp } from 'lucide-react';
import { useId, useLayoutEffect, useRef, useState } from 'react';

export function HelpTip({
  label,
  content,
  side = 'top',
}: {
  label: string;
  content: string;
  side?: 'top' | 'bottom';
}) {
  const tipId = useId();
  const triggerRef = useRef<HTMLButtonElement>(null);
  const tipRef = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);

  useLayoutEffect(() => {
    if (!open) return;
    const anchor = triggerRef.current!;
    const tip = tipRef.current!;
    const main = document.querySelector('main')!;
    const position = () => {
      const rect = anchor.getBoundingClientRect();
      const width = tip.offsetWidth;
      const height = tip.offsetHeight;
      const margin = 12;
      const gap = 7;
      const spaceNeeded = height + margin + gap;
      const below = window.innerHeight - rect.bottom;
      const above = (side === 'top' && rect.top >= spaceNeeded) || (below < spaceNeeded && rect.top > below);
      const minLeft = Math.max(margin, main.getBoundingClientRect().left);
      const y = above ? rect.top - height - gap : rect.bottom + gap;
      tip.style.left = `${Math.max(minLeft, Math.min(rect.left, window.innerWidth - width - margin))}px`;
      tip.style.top = `${Math.max(margin, Math.min(y, window.innerHeight - height - margin))}px`;
    };
    // Radix menus move focus into a portal outside the native popover stack.
    const dismissOutside = (event: Event) => {
      const path = event.composedPath();
      if (!path.includes(anchor) && !path.includes(tip)) tip.hidePopover();
    };
    position();
    document.addEventListener('focusin', dismissOutside);
    document.addEventListener('click', dismissOutside, true);
    window.addEventListener('scroll', position, { capture: true, passive: true });
    window.addEventListener('resize', position);
    return () => {
      document.removeEventListener('focusin', dismissOutside);
      document.removeEventListener('click', dismissOutside, true);
      window.removeEventListener('scroll', position, true);
      window.removeEventListener('resize', position);
    };
  }, [open, side, content]);

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        className="help-icon-btn"
        aria-label={label}
        aria-describedby={open ? tipId : undefined}
        aria-expanded={open}
        popoverTarget={tipId}
        onClick={event => event.stopPropagation()}
      >
        <CircleHelp className="icon" aria-hidden="true" />
      </button>
      <div
        ref={tipRef}
        id={tipId}
        role="tooltip"
        popover="auto"
        className="floating-help-tip"
        onToggle={event => setOpen(event.newState === 'open')}
      >
        {content}
      </div>
    </>
  );
}
