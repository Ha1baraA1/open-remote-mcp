export const maxDeviceDescriptionBytes = 256;
export const recommendedDeviceDescriptionBytes = 100;

// Go's unicode.IsSpace includes U+0085 and excludes U+FEFF.
export function trimUnicodeEnd(value: string): string {
  return value.replace(/(?<!\p{White_Space})\p{White_Space}+$/u, '');
}

export function trimUnicodeSpace(value: string): string {
  return trimUnicodeEnd(value.replace(/^\p{White_Space}+/u, ''));
}

export function deviceDescription(value: string) {
  const normalized = trimUnicodeSpace(value);
  return {
    normalized,
    bytes: new TextEncoder().encode(normalized).length,
    hasControlChars: /[\p{Cc}\u2028\u2029]/u.test(normalized),
  };
}
