import { formatTime } from '@/lib/time';

type Credential = { id: string; name: string; createdAt: string };

/** Disambiguate names against the inventory, independent of the current search. */
export function credentialHints(items: readonly Credential[]) {
  const byName = new Map<string, Credential[]>();
  for (const item of items) {
    const group = byName.get(item.name);
    if (group) group.push(item);
    else byName.set(item.name, [item]);
  }
  const hints = new Map<string, string>();
  for (const group of byName.values()) {
    if (group.length < 2) continue;
    const seen = new Map<string, string>();
    for (const { id, createdAt } of group) {
      const time = formatTime(createdAt);
      const other = seen.get(time);
      if (other) hints.set(other, `${time} · #${other.slice(-8)}`);
      hints.set(id, other ? `${time} · #${id.slice(-8)}` : time);
      seen.set(time, id);
    }
  }
  return hints;
}
