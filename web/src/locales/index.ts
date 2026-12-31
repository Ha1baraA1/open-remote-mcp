import type { MessageCatalog, MessageKey } from './zh-CN';

export type { MessageCatalog, MessageKey };

export const LOCALES = [
  { id: 'zh-CN', shortLabel: '中文', nativeLabel: '简体中文' },
  { id: 'en', shortLabel: 'EN', nativeLabel: 'English' },
] as const;

export type Locale = (typeof LOCALES)[number]['id'];

export const catalogLoadFailure: Record<Locale, { error: string; reload: string }> = {
  'zh-CN': { error: '无法加载控制台语言。', reload: '重新加载' },
  en: { error: 'Unable to load the console language.', reload: 'Reload' },
};

export const DEFAULT_LOCALE: Locale = 'zh-CN';

const catalogImports = {
  'zh-CN': () => import('./zh-CN'),
  en: () => import('./en'),
};

export async function loadCatalog(locale: Locale): Promise<MessageCatalog> {
  return (await catalogImports[locale]()).default;
}

export function getLocaleMeta(locale: Locale): (typeof LOCALES)[number] {
  return LOCALES.find(entry => entry.id === locale) ?? LOCALES[0];
}

export function matchLocale(tag?: string | null): Locale | null {
  if (!tag) return null;
  const normalized = tag.trim().toLowerCase().replaceAll('_', '-');
  if (!normalized) return null;
  for (const entry of LOCALES) {
    if (entry.id.toLowerCase() === normalized) return entry.id;
  }
  const primary = normalized.split('-')[0];
  for (const entry of LOCALES) {
    if (entry.id.toLowerCase().split('-')[0] === primary) return entry.id;
  }
  return null;
}
