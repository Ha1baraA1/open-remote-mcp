import { DEFAULT_LOCALE, type Locale } from '@/locales';

const relativeTimeFormatters = new Map<Locale, Intl.RelativeTimeFormat>();

function getRelativeTimeFormatter(locale: Locale): Intl.RelativeTimeFormat {
  let formatter = relativeTimeFormatters.get(locale);
  if (!formatter) {
    formatter = new Intl.RelativeTimeFormat(locale, { numeric: 'auto', style: 'short' });
    relativeTimeFormatters.set(locale, formatter);
  }
  return formatter;
}

function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

export function formatJobDuration(ms: number): string {
  const clamped = Math.max(0, Math.round(ms));
  if (clamped < 1000) return `${clamped}ms`;
  if (clamped < 10_000) return `${(clamped / 1000).toFixed(1)}s`;
  const seconds = Math.floor(clamped / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ${pad2(seconds % 60)}s`;
  return `${Math.floor(minutes / 60)}h ${pad2(minutes % 60)}m`;
}

function getTimezoneParts(date: Date): { sign: '+' | '-'; hours: number; minutes: number } {
  const offsetMinutes = -date.getTimezoneOffset();
  const sign = offsetMinutes >= 0 ? '+' : '-';
  const abs = Math.abs(offsetMinutes);
  return { sign, hours: Math.floor(abs / 60), minutes: abs % 60 };
}

function formatDateLocal(d: Date): string {
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

function formatTimezoneOffset(date = new Date()): string {
  const { sign, hours, minutes } = getTimezoneParts(date);
  return `${sign}${pad2(hours)}:${pad2(minutes)}`;
}

export function formatTime(value?: string | null): string {
  const milliseconds = value ? Date.parse(value) : NaN;
  if (!Number.isFinite(milliseconds)) return '—';
  return formatDateLocal(new Date(milliseconds));
}

export function formatTimeFull(value?: string | null): string {
  const milliseconds = value ? Date.parse(value) : NaN;
  if (!Number.isFinite(milliseconds)) return '—';
  const d = new Date(milliseconds);
  return `${formatDateLocal(d)} ${formatTimezoneOffset(d)}`;
}

export function formatRelativeTime(value?: string | null, locale: Locale = DEFAULT_LOCALE, now = Date.now(), precision: 'auto' | 'second' = 'auto'): string {
  const milliseconds = value ? Date.parse(value) : NaN;
  if (!Number.isFinite(milliseconds)) return '';
  const diffSeconds = Math.round((milliseconds - now) / 1000);
  const abs = Math.abs(diffSeconds);
  const rtf = getRelativeTimeFormatter(locale);
  if (precision === 'second' || abs < 60) return rtf.format(diffSeconds, 'second');
  const minutes = Math.round(diffSeconds / 60);
  if (Math.abs(minutes) < 60) return rtf.format(minutes, 'minute');
  const hours = Math.round(diffSeconds / 3600);
  if (Math.abs(hours) < 24) return rtf.format(hours, 'hour');
  const days = Math.round(diffSeconds / 86400);
  if (Math.abs(days) < 30) return rtf.format(days, 'day');
  const months = Math.sign(days) * Math.max(1, Math.round(Math.abs(days) / 30));
  if (Math.abs(months) < 12) return rtf.format(months, 'month');
  const years = Math.sign(days) * Math.max(1, Math.round(Math.abs(days) / 365));
  return rtf.format(years, 'year');
}
