import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router';

import { testServer } from '../vite.ts';
import {
  formatByteSize, MAX_RICH_LOG_LINES, measureUtf8Bytes, mergeProgress, outputViews,
  parseExecutionResult, splitLogLines, type JobProgress,
} from '#src/pages/workflows/job-progress.ts';

const previous: JobProgress = {
  streamGeneration: 'first', lastSeq: 10, eventsTruncated: false,
  events: [{ seq: 10, stream: 'stderr', chunk: 'only evidence before cancellation' }],
};

test('retains received output and the cursor when the server evicts a finished buffer', () => {
  const evicted = mergeProgress(previous, {
    streamGeneration: 'first', lastSeq: 0, eventsTruncated: true, events: [],
  });
  assert.deepEqual(evicted.events, previous.events);
  assert.equal(evicted.lastSeq, 10);
  assert.equal(evicted.eventsTruncated, true);
  assert.deepEqual(mergeProgress(evicted, previous).events, previous.events);
});

test('reads a different stream generation from its beginning', () => {
  for (const lastSeq of [8, 10, 12]) {
    const update: JobProgress = {
      streamGeneration: 'restarted', lastSeq, eventsTruncated: true,
      events: [{ seq: 7, stream: 'stderr', chunk: 'first fragment since restart' }],
    };
    const restarted = mergeProgress(previous, update);
    assert.deepEqual(restarted.events, update.events);
    assert.equal(restarted.lastSeq, lastSeq);
    assert.equal(restarted.eventsTruncated, true);
  }
});

test('splitLogLines handles empty, CRLF, mixed stream chunks, and fast-mode threshold', () => {
  assert.deepEqual(splitLogLines([]), {
    lines: [], totalLines: 0, fastMode: false, fastGutterText: '', gutterChars: 2,
  });

  const singleNewline = splitLogLines([{ stream: 'stdout', chunk: '\n' }]);
  assert.equal(singleNewline.totalLines, 1);
  assert.deepEqual(singleNewline.lines, [{ number: 1, stream: 'stdout', text: '' }]);

  const crlfSplitAcrossChunks = splitLogLines([
    { stream: 'stdout', chunk: 'compiling ' },
    { stream: 'stdout', chunk: 'main.go\r' },
    { stream: 'stdout', chunk: '\n' },
    { stream: 'stderr', chunk: 'warn: deprecated\r\nerr: failed\r\n' },
  ]);
  assert.equal(crlfSplitAcrossChunks.totalLines, 3);
  assert.deepEqual(crlfSplitAcrossChunks.lines, [
    { number: 1, stream: 'stdout', text: 'compiling main.go' },
    { number: 2, stream: 'stderr', text: 'warn: deprecated' },
    { number: 3, stream: 'stderr', text: 'err: failed' },
  ]);

  const mixedSameLine = splitLogLines([
    { stream: 'stdout', chunk: 'prefix: ' },
    { stream: 'stderr', chunk: 'inline-err\n' },
  ]);
  assert.equal(mixedSameLine.totalLines, 1);
  assert.equal(mixedSameLine.lines[0].stream, 'stderr');
  assert.equal(mixedSameLine.lines[0].text, 'prefix: inline-err');
  assert.deepEqual(mixedSameLine.lines[0].segments, [
    { text: 'prefix: ', stream: 'stdout' },
    { text: 'inline-err', stream: 'stderr' },
  ]);

  const large = splitLogLines([{ stream: 'stdout', chunk: 'row\n'.repeat(MAX_RICH_LOG_LINES + 5) }]);
  assert.equal(large.fastMode, true);
  assert.equal(large.totalLines, MAX_RICH_LOG_LINES + 5);
  assert.equal(large.lines.length, 0);
  assert.equal(large.gutterChars, 4);
  assert.ok(large.fastGutterText.startsWith('1\n2\n3\n'));
  assert.ok(large.fastGutterText.endsWith(`\n${MAX_RICH_LOG_LINES + 5}`));

  assert.equal(measureUtf8Bytes('你好'), 6);
  assert.equal(formatByteSize(512), '512 B');
  assert.equal(formatByteSize(2048), '2.0 KB');
});

test('terminal results and stored JSON carry truncation independently of the live stream', () => {
  assert.deepEqual(parseExecutionResult({ exit_code: 0, stdout: 'ok\n', stderr: '', truncated: true }), {
    terminal: { stdout: 'ok\n', stderr: '' }, exitCode: 0, truncated: true,
  });
  assert.deepEqual(parseExecutionResult({
    value: { stdout: 'ok\n', stderr: 'warn\n', exit_code: 0 },
    meta: { truncated: false },
  }), { terminal: { stdout: 'ok\n', stderr: 'warn\n' }, exitCode: 0, truncated: false });
  assert.deepEqual(parseExecutionResult({
    value: { stderr: 'boom\n', truncated: false },
    meta: { status: 'result_too_large', truncated: true, exit_code: 3 },
  }), { terminal: { stdout: '', stderr: 'boom\n' }, exitCode: 3, truncated: true });
  assert.deepEqual(parseExecutionResult({ value: { content: 'abc', truncated: true } }), { terminal: null, truncated: true });
  assert.deepEqual(parseExecutionResult({ value: { content: 'abc' }, meta: { truncated: true } }), { terminal: null, truncated: true });
  assert.deepEqual(parseExecutionResult({ path: 'a.txt', lines: 10 }), { terminal: null, truncated: false });
});

test('running jobs show live progress, completed jobs prefer the result and errors open stderr', () => {
  const running = { running: true, failed: false, hasResult: false, terminal: null, hasHistory: true };
  assert.deepEqual(outputViews(running), { streams: [], views: ['live'], preferred: 'live' });
  const done = {
    ...running, running: false, hasResult: true,
    terminal: { stdout: 'out', stderr: 'err' },
  };
  const streams = ['combined', 'stdout', 'stderr'];
  assert.deepEqual(outputViews(done), { streams, views: [...streams, 'live', 'json'], preferred: 'combined' });
  assert.equal(outputViews({ ...done, failed: true }).preferred, 'stderr');
  assert.equal(outputViews({ ...done, terminal: { stdout: 'ok', stderr: '' } }).preferred, 'stdout');
  assert.deepEqual(outputViews({ ...done, hasHistory: false }), {
    streams, views: [...streams, 'json'], preferred: 'combined',
  });
  const json = { ...done, terminal: null, hasHistory: false };
  assert.deepEqual(outputViews(json), { streams: [], views: ['json'], preferred: 'json' });
  assert.deepEqual(outputViews({ ...json, hasResult: false }), { streams: [], views: [], preferred: undefined });
});

test('execution details distinguish timestamps, IDs and single-view JSON output in both catalogs', async t => {
  const vite = await testServer(t);
  const { JobDetailPanel, SyncCallDetailPanel } = await vite.ssrLoadModule('/src/pages/workflows/job-detail.tsx');
  const { normalizeDeviceFilterInput } = await vite.ssrLoadModule('/src/components/execution/records.tsx');
  const { formatJobDuration } = await vite.ssrLoadModule('/src/lib/time.ts');
  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const { default: zhCatalog } = await vite.ssrLoadModule('/src/locales/zh-CN.ts');
  const { default: enCatalog } = await vite.ssrLoadModule('/src/locales/en.ts');

  assert.deepEqual(Object.keys(enCatalog).sort(), Object.keys(zhCatalog).sort());

  assert.deepEqual(normalizeDeviceFilterInput('  Workstation-01 '), { normalized: 'workstation-01', valid: true });
  assert.deepEqual(normalizeDeviceFilterInput('bad_id!'), { normalized: 'bad_id!', valid: false });
  assert.equal(formatJobDuration(450), '450ms');
  assert.equal(formatJobDuration(2400), '2.4s');
  assert.equal(formatJobDuration(21_000), '21s');
  assert.equal(formatJobDuration(123_000), '2m 03s');
  assert.equal(formatJobDuration(3_660_000), '1h 01m');

  const asyncJob = {
    mode: 'async' as const,
    id: 'job_42',
    deviceId: 'dev-pc',
    toolName: 'run_command',
    targetSummary: '[web] npm run build --token=[redacted]',
    grantId: 'g1',
    clientId: 'claude',
    clientName: 'Claude Code',
    ownerDisplayName: 'Alice',
    ownerUserId: 'u-admin',
    createdAt: '2026-12-24T10:00:00Z',
    queuedAt: '2026-12-24T10:00:00Z',
    startedAt: '2026-12-24T10:00:01Z',
    finishedAt: '2026-12-24T10:00:04Z',
    status: 'failed' as const,
    timeoutSeconds: 60,
    exitCode: 2,
    execMs: 3000,
    errorCode: 'nonzero_exit',
  };
  const syncCall = {
    mode: 'sync' as const,
    id: 'call_77',
    deviceId: 'dev-pc',
    toolName: 'read_file',
    targetSummary: 'internal/store/jobs.go:1-120',
    grantId: 'g1',
    clientId: 'claude',
    clientName: 'Claude Code',
    ownerDisplayName: 'Alice',
    ownerUserId: 'u-admin',
    createdAt: '2026-12-24T10:01:00Z',
    status: 'succeeded' as const,
    authType: 'oauth' as const,
    requestId: 'req_77',
    durationMs: 42,
    outcomeSource: 'executor',
    outcomeReason: 'ok',
    isError: false,
    truncated: false,
    redacted: false,
  };

  const common = { detailError: null, updatedAt: Date.parse(asyncJob.finishedAt), refreshing: false, onRetry() {}, wrapLines: false, onToggleWrap() {} };
  function render(element: ReturnType<typeof createElement>, locale: 'zh-CN' | 'en') {
    return renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(I18nProvider, { initialCatalog: { locale, catalog: locale === 'en' ? enCatalog : zhCatalog } }, element),
      ),
    );
  }
  const asyncHtml = render(createElement(JobDetailPanel, {
    ...common, cancelling: false, onRequestCancel() {},
    detail: {
      job: asyncJob,
      events: [{ seq: 1, stream: 'stdout', chunk: 'starting...\n' }],
      eventsTruncated: true, lastSeq: 1, streamGeneration: 'g1',
      result: { stdout: 'starting...\n', stderr: 'error: build failed\n', exit_code: 2 },
    },
  }), 'zh-CN');
  assert.match(asyncHtml, /data-ln="1"/);
  assert.match(asyncHtml, /error: build failed/);
  assert.doesNotMatch(asyncHtml, /starting\.\.\./);
  assert.match(asyncHtml, /进度记录不完整/);
  assert.match(asyncHtml, /排队耗时 1\.0s/);
  assert.match(asyncHtml, /执行耗时 3\.0s/);
  assert.match(asyncHtml, /完成于 <time dateTime="2026-12-24T10:00:04Z"/);
  assert.match(asyncHtml, /复制作业 ID/);
  assert.ok(asyncHtml.includes(asyncJob.targetSummary));

  const syncHtml = render(createElement(SyncCallDetailPanel, {
    ...common,
    detail: {
      call: syncCall,
      result: { value: { path: 'internal/store/jobs.go', content: 'package store\n' } },
    },
  }), 'en');
  assert.match(syncHtml, /Created at <time dateTime="2026-12-24T10:01:00Z"/);
  assert.match(syncHtml, /Copy call ID/);
  assert.match(syncHtml, /Copy request ID/);
  assert.match(syncHtml, /package store/);
  assert.ok(syncHtml.includes(syncCall.targetSummary));
  assert.doesNotMatch(syncHtml, /Stream history|Cancel job|<select/);
});
