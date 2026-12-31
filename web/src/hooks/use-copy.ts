import { useCallback, useEffect, useRef, useState } from 'react';

import { useMountedRef } from './use-mounted';

async function writeClipboard(text: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to the textarea execCommand fallback when clipboard access is denied or unfocused.
    }
  }
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.top = '0';
  textarea.style.left = '-9999px';
  textarea.style.opacity = '0';
  const container = document.querySelector<HTMLElement>('dialog[open]') ?? document.body;
  const previousActive = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  container.appendChild(textarea);
  const selection = document.getSelection();
  const previousRange = selection && selection.rangeCount > 0 ? selection.getRangeAt(0) : null;
  try {
    textarea.focus({ preventScroll: true });
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    return document.execCommand('copy');
  } finally {
    container.removeChild(textarea);
    if (selection) {
      selection.removeAllRanges();
      if (previousRange) selection.addRange(previousRange);
    }
    if (previousActive?.isConnected) {
      previousActive.focus({ preventScroll: true });
    }
  }
}

export function useCopyFeedback(timeoutMs = 1600) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  const mounted = useMountedRef();

  useEffect(() => () => {
    window.clearTimeout(timer.current);
  }, []);

  const copy = useCallback(async (text: string): Promise<boolean> => {
    try {
      const ok = await writeClipboard(text);
      if (!ok || !mounted.current) return false;
      setCopied(true);
      window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => {
        if (mounted.current) setCopied(false);
      }, timeoutMs);
      return true;
    } catch {
      return false;
    }
  }, [mounted, timeoutMs]);

  return { copied, copy };
}
