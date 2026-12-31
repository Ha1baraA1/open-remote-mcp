import { DEFAULT_LOCALE, matchLocale, type Locale } from './index';

const LOCALE_KEY = 'remote-mcp.locale';

function loadLocale(): Locale {
  try {
    const saved = matchLocale(window.localStorage.getItem(LOCALE_KEY));
    if (saved) return saved;
  } catch {
    // Ignore storage errors.
  }
  if (typeof navigator !== 'undefined') {
    const candidates = navigator.languages?.length ? navigator.languages : [navigator.language];
    for (const candidate of candidates) {
      const matched = matchLocale(candidate);
      if (matched) return matched;
    }
  }
  return DEFAULT_LOCALE;
}

let activeLocale: Locale = loadLocale();

export function getActiveLocale(): Locale {
  return activeLocale;
}

export function setActiveLocale(locale: Locale) {
  activeLocale = locale;
  try {
    window.localStorage.setItem(LOCALE_KEY, locale);
  } catch {
    // Ignore storage errors.
  }
}
