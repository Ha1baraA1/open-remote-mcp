export type JobOutput = { seq: number; stream: string; chunk: string };
export type JobProgress = { events: JobOutput[]; eventsTruncated: boolean; lastSeq: number; streamGeneration: string };

export type OutputView = 'live' | 'combined' | 'stdout' | 'stderr' | 'json';
export type TerminalOutput = { stdout: string; stderr: string };
export type ExecutionResult = { terminal: TerminalOutput | null; truncated: boolean; exitCode?: number };

export type LogStream = 'stdout' | 'stderr';

export type LogLineSegment = {
  text: string;
  stream: LogStream;
};

export type LogLine = {
  number: number;
  stream: LogStream;
  text: string;
  segments?: LogLineSegment[];
};

export type SplitLogResult = {
  lines: LogLine[];
  totalLines: number;
  fastMode: boolean;
  fastGutterText: string;
  gutterChars: number;
};

const maxProgressChars = 256 * 1024;
const maxMergedChunkChars = 4096;
export const MAX_RICH_LOG_LINES = 1500;

const utf8Encoder = new TextEncoder();

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// The stored result may be a plain tool value or the device's { value, meta } envelope.
export function parseExecutionResult(result: unknown): ExecutionResult {
  if (!isObject(result)) return { terminal: null, truncated: false };
  const value = isObject(result.value) ? result.value : result;
  const meta = isObject(result.meta) ? result.meta : undefined;
  const truncated = value.truncated === true || meta?.truncated === true;
  const stdout = typeof value.stdout === 'string' ? value.stdout : undefined;
  const stderr = typeof value.stderr === 'string' ? value.stderr : undefined;
  if (stdout === undefined && stderr === undefined) return { terminal: null, truncated };
  const exitCode = typeof meta?.exit_code === 'number' ? meta.exit_code
    : typeof value.exit_code === 'number' ? value.exit_code : undefined;
  return { terminal: { stdout: stdout ?? '', stderr: stderr ?? '' }, truncated, exitCode };
}

export function mergeProgress<T extends JobProgress>(previous: JobProgress | undefined, update: T): T {
  const restarted = previous !== undefined && update.streamGeneration !== previous.streamGeneration;
  const cursor = restarted ? 0 : previous?.lastSeq ?? 0;
  const retained = restarted ? [] : previous?.events ?? [];
  const incoming = update.events.filter(event => event.seq > cursor);
  const lastSeq = Math.max(cursor, update.lastSeq);
  const eventsTruncated = update.eventsTruncated || Boolean(previous?.eventsTruncated) || restarted;
  if (!incoming.length) return { ...update, lastSeq, events: retained, eventsTruncated };

  const events = retained.slice();
  let chars = events.reduce((total, event) => total + event.chunk.length, 0);
  for (const event of incoming) {
    chars += event.chunk.length;
    const last = events.at(-1);
    if (last && last.stream === event.stream && last.chunk.length + event.chunk.length <= maxMergedChunkChars) {
      events[events.length - 1] = { ...last, chunk: last.chunk + event.chunk };
    } else {
      events.push(event);
    }
  }
  let dropped = 0;
  while (chars > maxProgressChars && dropped < events.length - 1) {
    chars -= events[dropped].chunk.length;
    dropped++;
  }
  return { ...update, lastSeq, events: events.slice(dropped), eventsTruncated: eventsTruncated || dropped > 0 };
}

export function measureUtf8Bytes(text: string): number {
  return text ? utf8Encoder.encode(text).byteLength : 0;
}

export function formatByteSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function splitLogLines(
  chunks: readonly { stream: string; chunk: string }[],
  maxRichLines = MAX_RICH_LOG_LINES,
): SplitLogResult {
  let hasChars = false;
  let newlineCount = 0;
  let lastCharCode = -1;

  for (const item of chunks) {
    const s = item.chunk;
    if (!s) continue;
    hasChars = true;
    for (let i = 0; i < s.length; i++) {
      if (s.charCodeAt(i) === 10) newlineCount++;
    }
    lastCharCode = s.charCodeAt(s.length - 1);
  }

  if (!hasChars) {
    return { lines: [], totalLines: 0, fastMode: false, fastGutterText: '', gutterChars: 2 };
  }

  const endsWithNewline = lastCharCode === 10;
  const totalLines = newlineCount + (endsWithNewline ? 0 : 1);
  const gutterChars = Math.max(2, String(totalLines).length);

  if (totalLines > maxRichLines) {
    const nums = new Array<number>(totalLines);
    for (let i = 0; i < totalLines; i++) nums[i] = i + 1;
    return {
      lines: [],
      totalLines,
      fastMode: true,
      fastGutterText: nums.join('\n'),
      gutterChars,
    };
  }

  const lines: LogLine[] = [];
  let openSegments: LogLineSegment[] = [];
  let openHasStdout = false;
  let openHasStderr = false;

  function appendPiece(text: string, stream: LogStream) {
    if (!text) {
      if (stream === 'stderr') openHasStderr = true;
      else openHasStdout = true;
      return;
    }
    if (stream === 'stderr') openHasStderr = true;
    else openHasStdout = true;
    const prev = openSegments.at(-1);
    if (prev && prev.stream === stream) {
      prev.text += text;
    } else {
      openSegments.push({ text, stream });
    }
  }

  function flushLine() {
    const stream: LogStream = openHasStderr ? 'stderr' : 'stdout';
    const mixed = openHasStdout && openHasStderr && openSegments.length > 1;
    const text = openSegments.length === 0
      ? ''
      : openSegments.length === 1
        ? openSegments[0].text
        : openSegments.map(seg => seg.text).join('');
    lines.push({
      number: lines.length + 1,
      stream,
      text,
      ...(mixed ? { segments: openSegments } : {}),
    });
    openSegments = [];
    openHasStdout = false;
    openHasStderr = false;
  }

  function trimOpenTrailingCR() {
    const prev = openSegments.at(-1);
    if (prev && prev.text.endsWith('\r')) {
      prev.text = prev.text.slice(0, -1);
      if (!prev.text) openSegments.pop();
    }
  }

  for (const item of chunks) {
    const raw = item.chunk;
    if (!raw) continue;
    const stream: LogStream = item.stream === 'stderr' ? 'stderr' : 'stdout';
    if (raw.charCodeAt(0) === 10) trimOpenTrailingCR();
    const parts = raw.split('\n');
    for (let i = 0; i < parts.length; i++) {
      let piece = parts[i];
      if (i < parts.length - 1 && piece.endsWith('\r')) {
        piece = piece.slice(0, -1);
      }
      appendPiece(piece, stream);
      if (i < parts.length - 1) {
        flushLine();
      }
    }
  }

  if (!endsWithNewline) {
    trimOpenTrailingCR();
    flushLine();
  }

  return {
    lines,
    totalLines: lines.length,
    fastMode: false,
    fastGutterText: '',
    gutterChars,
  };
}

export function outputViews({ terminal, hasResult, running, failed, hasHistory }: {
  terminal: TerminalOutput | null;
  hasResult: boolean;
  running: boolean;
  failed: boolean;
  hasHistory: boolean;
}) {
  const streams: OutputView[] = [];
  if (terminal) {
    if (terminal.stdout && terminal.stderr) streams.push('combined', 'stdout', 'stderr');
    else streams.push(terminal.stderr ? 'stderr' : 'stdout');
  }
  const views = [...streams];
  if (running || hasHistory) views.push('live');
  if (hasResult) views.push('json');
  const preferred: OutputView | undefined = running ? 'live'
    : failed && terminal?.stderr ? 'stderr'
    : streams.at(0) ?? (hasResult ? 'json' : views.at(0));
  return { streams, views, preferred };
}
