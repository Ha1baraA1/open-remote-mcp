import { createContext, Fragment, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';

import {
  getLocaleMeta,
  loadCatalog,
  LOCALES,
  type Locale,
  type MessageCatalog,
  type MessageKey,
} from '@/locales';
import { getActiveLocale, setActiveLocale } from '@/locales/active';
import { ApiProblemError, isReauthCancelled } from './api';

export type { Locale, MessageKey };

type TranslationParams = Record<string, string | number>;
type RichParams = Record<string, ReactNode>;
type LocalizedCatalog = { locale: Locale; catalog: MessageCatalog };

export async function loadInitialCatalog(): Promise<LocalizedCatalog> {
  const locale = getActiveLocale();
  return { locale, catalog: await loadCatalog(locale) };
}

function interpolate(template: string, params?: TranslationParams): string {
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) =>
    Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match,
  );
}

function interpolateRich(template: string, params: RichParams): ReactNode {
  const parts = template.split(/(\{\w+\})/g);
  return parts.map((part, index) => {
    const match = /^\{(\w+)\}$/.exec(part);
    if (match && Object.prototype.hasOwnProperty.call(params, match[1])) {
      return <Fragment key={index}>{params[match[1]]}</Fragment>;
    }
    return <Fragment key={index}>{part}</Fragment>;
  });
}

function hasKey(catalog: MessageCatalog, key: string): key is MessageKey {
  return Object.hasOwn(catalog, key);
}

type I18nContextValue = {
  locale: Locale;
  localeMeta: (typeof LOCALES)[number];
  locales: typeof LOCALES;
  setLocale: (next: Locale) => Promise<void>;
  t: (key: MessageKey, params?: TranslationParams) => string;
  tRich: (key: MessageKey, params: RichParams) => ReactNode;
  translateNotice: (noticeCode?: string, fallback?: string) => string | undefined;
  translateError: (error: unknown, fallbackKey: MessageKey, fallbackParams?: TranslationParams) => string;
  translateToolGroup: (groupId: string, fallbackName?: string) => string;
};

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ initialCatalog, children }: { initialCatalog: LocalizedCatalog; children: ReactNode }) {
  const [{ locale, catalog }, setLocalizedCatalog] = useState(initialCatalog);

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const setLocale = useCallback(async (next: Locale) => {
    const catalog = await loadCatalog(next);
    setActiveLocale(next);
    setLocalizedCatalog({ locale: next, catalog });
  }, []);

  const t = useCallback(
    (key: MessageKey, params?: TranslationParams) => interpolate(catalog[key] ?? key, params),
    [catalog],
  );

  const tRich = useCallback(
    (key: MessageKey, params: RichParams) => interpolateRich(catalog[key] ?? key, params),
    [catalog],
  );

  const translateNotice = useCallback(
    (noticeCode?: string, fallback?: string) => {
      if (noticeCode) {
        const key = `notice.${noticeCode}`;
        if (hasKey(catalog, key)) return t(key);
      }
      return fallback;
    },
    [catalog, t],
  );

  const translateError = useCallback(
    (error: unknown, fallbackKey: MessageKey, fallbackParams?: TranslationParams) => {
      if (isReauthCancelled(error)) return '';
      if (error && typeof error === 'object' && 'code' in error && typeof error.code === 'string') {
        const key = `error.${error.code}`;
        if (hasKey(catalog, key)) return t(key);
      }
      if (error instanceof ApiProblemError && error.message) {
        return error.message;
      }
      return t(fallbackKey, fallbackParams);
    },
    [catalog, t],
  );

  const translateToolGroup = useCallback(
    (groupId: string, fallbackName?: string) => {
      const key = `toolGroup.${groupId}`;
      if (hasKey(catalog, key)) return t(key);
      return fallbackName ?? groupId;
    },
    [catalog, t],
  );

  const value = useMemo<I18nContextValue>(
    () => ({
      locale,
      localeMeta: getLocaleMeta(locale),
      locales: LOCALES,
      setLocale,
      t,
      tRich,
      translateNotice,
      translateError,
      translateToolGroup,
    }),
    [locale, setLocale, t, tRich, translateNotice, translateError, translateToolGroup],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  const context = useContext(I18nContext);
  if (!context) throw new Error('I18nProvider is required');
  return context;
}
