type DiffLine =
  | { kind: 'context' | 'remove' | 'add'; text: string }
  | { kind: 'omitted'; count: number };

// The Hub caps previews at 64 KiB, but even a small edit can contain thousands of short lines.
export function diffLines(oldText: string, newText: string): DiffLine[] | null {
  const before = oldText === '' ? [] : oldText.split('\n');
  const after = newText === '' ? [] : newText.split('\n');
  let start = 0;
  let oldEnd = before.length;
  let newEnd = after.length;
  while (start < oldEnd && start < newEnd && before[start] === after[start]) start++;
  while (oldEnd > start && newEnd > start && before[oldEnd - 1] === after[newEnd - 1]) {
    oldEnd--;
    newEnd--;
  }

  const n = oldEnd - start;
  const m = newEnd - start;
  if (n + m > 800 || n * m > 100_000) return null;

  // lcs[i][j] counts shared lines in the remaining suffixes of the changed block.
  const lcs = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      lcs[i][j] = before[start + i] === after[start + j]
        ? 1 + lcs[i + 1][j + 1]
        : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }

  const lines: DiffLine[] = [];
  const first = Math.max(0, start - 3);
  if (first > 0) lines.push({ kind: 'omitted', count: first });
  for (let i = first; i < start; i++) lines.push({ kind: 'context', text: before[i] });

  let i = 0;
  let j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && before[start + i] === after[start + j]) {
      lines.push({ kind: 'context', text: before[start + i] });
      i++;
      j++;
    } else if (j === m || (i < n && lcs[i + 1][j] >= lcs[i][j + 1])) {
      lines.push({ kind: 'remove', text: before[start + i] });
      i++;
    } else {
      lines.push({ kind: 'add', text: after[start + j] });
      j++;
    }
  }

  const last = Math.min(before.length, oldEnd + 3);
  for (let k = oldEnd; k < last; k++) lines.push({ kind: 'context', text: before[k] });
  if (last < before.length) lines.push({ kind: 'omitted', count: before.length - last });
  return lines;
}
