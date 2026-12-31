import { useCallback, useEffect, useRef, useState } from 'react';

type ThemeMode = 'system' | 'light' | 'dark';

const THEME_KEY = 'remote-mcp.theme';
const DARK_QUERY = '(prefers-color-scheme: dark)';

export function loadTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark' || saved === 'system') return saved;
  } catch {
    // Ignore storage errors.
  }
  return 'system';
}

function persistTheme(mode: ThemeMode) {
  try {
    window.localStorage.setItem(THEME_KEY, mode);
  } catch {
    // Ignore storage errors.
  }
}

function resolveTheme(mode: ThemeMode): 'light' | 'dark' {
  if (mode !== 'system') return mode;
  return window.matchMedia(DARK_QUERY).matches ? 'dark' : 'light';
}

export function applyTheme(mode: ThemeMode) {
  document.documentElement.dataset.theme = resolveTheme(mode);
}

export function useTheme() {
  const [theme, setThemeState] = useState<ThemeMode>(loadTheme);
  const currentTheme = useRef(theme);

  useEffect(() => {
    applyTheme(theme);
    if (theme !== 'system') return;
    const media = window.matchMedia(DARK_QUERY);
    const onChange = () => applyTheme('system');
    media.addEventListener('change', onChange);
    return () => media.removeEventListener('change', onChange);
  }, [theme]);

  const cycleTheme = useCallback(() => {
    const current = currentTheme.current;
    const next: ThemeMode = current === 'system' ? 'light' : current === 'light' ? 'dark' : 'system';
    currentTheme.current = next;
    persistTheme(next);
    setThemeState(next);
    return next;
  }, []);

  return { theme, cycleTheme };
}
