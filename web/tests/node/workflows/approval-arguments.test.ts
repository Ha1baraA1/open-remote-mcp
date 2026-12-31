import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

import { testServer } from '../vite.ts';
import { diffLines } from '#src/pages/workflows/approval-diff.ts';

test('approval diff keeps internal matches, CR, blank lines and the final newline distinct', () => {
  assert.deepEqual(diffLines('start\nold\nkeep\n\nold\r', 'start\nnew\nkeep\n\nold\n'), [
    { kind: 'context', text: 'start' },
    { kind: 'remove', text: 'old' },
    { kind: 'add', text: 'new' },
    { kind: 'context', text: 'keep' },
    { kind: 'context', text: '' },
    { kind: 'remove', text: 'old\r' },
    { kind: 'add', text: 'old' },
    { kind: 'add', text: '' },
  ]);
  assert.deepEqual(diffLines('a\nb', ''), [{ kind: 'remove', text: 'a' }, { kind: 'remove', text: 'b' }]);
  assert.deepEqual(diffLines('a\nb', 'a\nx\nb'), [
    { kind: 'context', text: 'a' }, { kind: 'add', text: 'x' }, { kind: 'context', text: 'b' },
  ]);
  assert.deepEqual(diffLines('a\na', 'a'), [{ kind: 'context', text: 'a' }, { kind: 'remove', text: 'a' }]);
  assert.deepEqual(diffLines('unchanged', 'unchanged'), [{ kind: 'context', text: 'unchanged' }]);
});

test('approval diff trims common edges before computing the budget and reports omitted context', () => {
  const prefix = 'a\n'.repeat(5_000);
  const suffix = '\nb'.repeat(4_000);
  assert.deepEqual(diffLines(prefix + 'old' + suffix, prefix + 'new' + suffix), [
    { kind: 'omitted', count: 4_997 },
    ...Array(3).fill({ kind: 'context', text: 'a' }),
    { kind: 'remove', text: 'old' },
    { kind: 'add', text: 'new' },
    ...Array(3).fill({ kind: 'context', text: 'b' }),
    { kind: 'omitted', count: 3_997 },
  ]);
});

test('approval diff allows both exact limits and skips LCS when either budget is exceeded', () => {
  const block = (oldCount: number, newCount: number) =>
    diffLines(Array(oldCount).fill('old').join('\n'), Array(newCount).fill('new').join('\n'));
  assert.equal(block(799, 1)?.length, 800);
  assert.equal(block(800, 1), null);
  assert.equal(block(250, 400)?.length, 650);
  assert.equal(block(251, 400), null);
  assert.equal(block(8_000, 8_000), null);
});

test('approval argument previews', async t => {
  const vite = await testServer(t);
  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const { ApprovalArguments, approvalPreview } = await vite.ssrLoadModule('/src/pages/workflows/approval-arguments.tsx');
  const { default: en } = await vite.ssrLoadModule('/src/locales/en.ts');
  const { default: zhCN } = await vite.ssrLoadModule('/src/locales/zh-CN.ts');
  function render(toolName: string, raw: string, truncated = false, locale: 'en' | 'zh-CN' = 'en') {
    const catalog = locale === 'en' ? en : zhCN;
    return renderToStaticMarkup(createElement(I18nProvider, { initialCatalog: { locale, catalog } },
      createElement(ApprovalArguments, { toolName, preview: approvalPreview(toolName, raw), truncated })));
  }

  await t.test('single edit and batch edits render separate hunks, with a per-edit large block fallback', () => {
    const first = { old_text: 'a\r\nb', new_text: 'a\nb\u202e' };
    const single = render('edit_file', JSON.stringify({ path: 'one.txt', condition: 'if_revision', ...first }));
    assert.match(single, /<dt>condition<\/dt><dd>if_revision<\/dd>/);
    assert.match(single, /<dt>path<\/dt><dd>one\.txt<\/dd>/);
    assert.doesNotMatch(single, /<dt>edits|Edit 1/);
    assert.match(single, /data-change="remove".*a<mark[^>]*>&lt;CR&gt;/);
    assert.match(single, /data-change="add".*b<mark[^>]*>&lt;U\+202E&gt;/);
    const old = 'shared\n' + 'old\n'.repeat(801) + 'end';
    const edits = [first, { old_text: old, new_text: 'shared\nnew\x1b\nend' }];
    const batch = render('edit_file', JSON.stringify({ path: 'two.txt', edits }), false, 'zh-CN');
    assert.match(batch, /<dt>edits<\/dt><dd>2<\/dd>/);
    assert.match(batch, /第 1 处变更.*approval-diff.*第 2 处变更.*变更块较大，已折叠逐行 Diff/);
    assert.ok(batch.includes(old));
    assert.match(batch, /aria-label="new_text"[^>]*>shared\nnew<mark[^>]*>&lt;ESC&gt;<\/mark>\nend/);
    assert.match(batch, /<summary>原始 JSON<\/summary>/);

    const rangeDelete = render('edit_file', JSON.stringify({
      path: 'ViewerShell.cs',
      start_line: 1903,
      end_line: 3609,
      expected_start_prefix: '    private void Extracted',
      expected_end_prefix: '}',
      new_text: '',
    }));
    assert.match(rangeDelete, /<dt>lines<\/dt><dd>1903–3609<\/dd>/);
    assert.match(rangeDelete, /<dt>expected_start_prefix<\/dt><dd>    private void Extracted<\/dd>/);
    assert.match(rangeDelete, /notice-warning.*Intermediate lines/);
    assert.doesNotMatch(rangeDelete, /aria-label="new_text"/);

    const rangeReplace = render('edit_file', JSON.stringify({
      path: 'ViewerShell.cs',
      edits: [first, {
        start_line: 10,
        end_line: 15,
        expected_start_prefix: 'oldStart',
        expected_end_prefix: 'oldEnd',
        new_text: 'replacement\nbody',
      }],
    }), false, 'zh-CN');
    assert.match(rangeReplace, /<dt>lines<\/dt><dd>10–15<\/dd>.*行区间模式.*aria-label="new_text"[^>]*>replacement\nbody<\/pre>/);
  });

  await t.test('write_file preserves whitespace and warns about empty content only', () => {
    const full = render('write_file', JSON.stringify({ path: 'src/\u200fdata', mode: '0640', content: 'one\n\ttwo\n', condition: 'if_absent' }));
    assert.match(full, /<dt>condition<\/dt><dd>if_absent<\/dd>/);
    assert.match(full, /src\/<mark[^>]*>&lt;U\+200F&gt;<\/mark>data/);
    assert.match(full, /<dt>mode<\/dt><dd>0640<\/dd>/);
    assert.match(full, /aria-label="content"[^>]*>one\n\ttwo\n<\/pre>/);
    assert.doesNotMatch(full, /notice-warning/);
    const empty = render('write_file', '{"path":"target","content":""}');
    assert.match(empty, /notice-warning.*Empty content.*erase/);
    assert.match(empty, /<summary>Raw JSON<\/summary>/);
  });

  await t.test('run_command labels command and nonempty stdin and exposes cwd, timeout and every env entry', () => {
    const html = render('run_command', JSON.stringify({
      cwd: '/work', timeout_seconds: 30, env: { TERM: 'xterm', VAR: 'xy\u061c', EMPTY: '' },
      command: 'echo <test>\ncat', stdin: 'a\n\tb',
    }));
    const [view, disclosure] = html.split('<details');
    assert.match(view, /<dt>cwd<\/dt><dd>\/work<\/dd>.*<dt>timeout_seconds<\/dt><dd>30<\/dd>/);
    assert.match(view, /TERM=xterm.*VAR=xy<mark[^>]*>&lt;U\+061C&gt;.*EMPTY=/);
    assert.match(view, /aria-label="command"[^>]*>echo &lt;test&gt;\ncat<\/pre>/);
    assert.match(view, /aria-label="stdin"[^>]*>a\n\tb<\/pre>/);
    assert.match(disclosure, /Raw JSON.*>\{\n  &quot;cwd&quot;: &quot;\/work&quot;/);
    assert.doesNotMatch(render('run_command', '{"command":"pwd","stdin":""}'), /aria-label="stdin"/);
  });

  await t.test('session_send warns on embedded LF or CR only when enter is false or omitted', () => {
    for (const input of [{ text: 'ls\npwd', enter: false }, { text: 'ls\r' }]) {
      const html = render('session_send', JSON.stringify({ name: 'work', ...input }));
      assert.match(html, /<dt>enter<\/dt><dd>false<\/dd>.*notice-warning.*tmux send-keys -l.*Enter/);
      assert.match(html, /aria-label="text"/);
    }
    const explicit = render('session_send', JSON.stringify({ name: 'work', text: 'ls\n', enter: true }));
    assert.match(explicit, /<dt>enter<\/dt><dd>true<\/dd>/);
    assert.doesNotMatch(explicit, /notice-warning/);
    assert.doesNotMatch(render('session_send', '{"name":"shell","text":"ls"}'), /notice-warning/);
    const key = render('session_send', '{"name":"shell","key":"C-c"}');
    assert.match(key, /<dt>name<\/dt><dd>shell<\/dd>.*<dt>key<\/dt><dd>C-c<\/dd>.*<dd>false<\/dd>/);
    assert.doesNotMatch(key, /aria-label="text"|notice-warning/);
  });

  await t.test('invalid shapes and other tools show only indented JSON, even for partial batches', () => {
    for (const [tool, raw] of [
      ['read_file', '{"path":"a","start_line":1}'],
      ['edit_file', '{"path":"a","old_text":"x"}'],
      ['edit_file', '{"path":"a","old_text":"x","new_text":"z","condition":"if_absent"}'],
      ['edit_file', '{"path":"a","edits":[]}'],
      ['edit_file', '{"path":"a","edits":[{"old_text":"x","new_text":"y"},null]}'],
      ['edit_file', '{"path":"a","edits":[{"old_text":"x","new_text":"y"}],"old_text":"z"}'],
      ['edit_file', '{"path":"a","start_line":10,"end_line":5,"expected_start_prefix":"a","expected_end_prefix":"b","new_text":""}'],
      ['edit_file', '{"path":"a","start_line":1,"end_line":5,"expected_start_prefix":"a\\nb","expected_end_prefix":"b","new_text":""}'],
      ['edit_file', '{"path":"a","old_text":"x","start_line":1,"end_line":2,"expected_start_prefix":"a","expected_end_prefix":"b","new_text":""}'],
      ['write_file', '{"path":"a","content":false}'],
      ['write_file', '{"path":"a","content":"x","other":"unreviewed"}'],
      ['run_command', '{"command":"pwd","env":{"A":false}}'],
      ['run_command', '{"command":"pwd","timeout_seconds":"5"}'],
      ['run_command', '[{"command":"pwd"}]'],
      ['session_send', '{"name":"shell","text":"a","enter":"false"}'],
      ['session_send', '{"name":"shell","text":"a","key":"Enter"}'],
      ['session_send', 'null'],
    ]) {
      const html = render(tool, raw);
      assert.match(html, /<pre [^>]*role="region" aria-label="Arguments"/);
      assert.doesNotMatch(html, /<details|approval-diff|approval-meta|notice-warning/);
      assert.ok(html.includes(JSON.stringify(JSON.parse(raw), null, 2).replaceAll('"', '&quot;')), raw);
    }
  });

  await t.test('truncated previews never use a structured view, even if all required fields survived', () => {
    for (const [tool, raw] of [
      ['edit_file', '{"path":"a","old_text":"x","new_text":"y"}'],
      ['write_file', '{"path":"a","content":""}'],
      ['run_command', '{"cwd":"/work","command":"pwd"}'],
      ['session_send', '{"name":"work","text":"pwd\\n"}'],
    ]) {
      const html = render(tool, raw, true);
      assert.match(html, /<pre [^>]*>\{\n  &quot;/);
      assert.doesNotMatch(html, /<details|approval-meta|approval-diff|notice-warning/);
    }
  });

  await t.test('commands, JSON, and malformed raw previews mark every control family without misreading literal escapes', () => {
    const unsafe = '\x00\b\f\r\x1b\x1f\x7f\x80\x9f\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069';
    const labels = ['U+0000', 'U+0008', 'U+000C', 'CR', 'ESC', 'U+001F', 'U+007F', 'U+0080', 'U+009F',
      'U+061C', 'U+200E', 'U+200F', 'U+202A', 'U+202B', 'U+202C', 'U+202D', 'U+202E', 'U+2066', 'U+2067', 'U+2068', 'U+2069'];
    const command = 'a\n\tb\\r\\u001b' + unsafe;
    const raw = JSON.stringify({ command });
    for (const html of [
      ...render('run_command', raw).split('<details'), render('read_file', raw), render('run_command', raw, true),
      render('run_command', command), render('run_command', command, true),
    ]) {
      const badges = Array.from(html.matchAll(/<mark[^>]*>&lt;([^&]+)&gt;<\/mark>/g), match => match[1]);
      assert.deepEqual(badges, labels);
      for (const char of unsafe) assert.ok(!html.includes(char));
    }
  });

  await t.test('cap.* payloads strip internal contract_hash and render clean scalar arguments', () => {
    const hash = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const html = render('cap.k3s_logs', JSON.stringify({
      contract_hash: hash,
      arguments: { namespace: 'prod', pod: 'api-0', tail: 100, previous: false, note: 'line1\nline2' },
      timeout_seconds: 30,
    }));
    const [view, disclosure] = html.split('<details');
    assert.ok(!html.includes(hash), 'contract_hash leaked into rendered approval arguments');
    assert.ok(!html.includes('contract_hash'), 'contract_hash key leaked into rendered approval arguments');
    assert.match(view, /<dt>timeout_seconds<\/dt><dd>30<\/dd>/);
    assert.match(view, /<dt>namespace<\/dt><dd>prod<\/dd>/);
    assert.match(view, /<dt>pod<\/dt><dd>api-0<\/dd>/);
    assert.match(view, /<dt>tail<\/dt><dd>100<\/dd>/);
    assert.match(view, /<dt>previous<\/dt><dd>false<\/dd>/);
    assert.match(view, /aria-label="note"[^>]*>line1\nline2<\/pre>/);
    assert.match(disclosure, /Raw JSON.*&quot;namespace&quot;: &quot;prod&quot;/s);

    const empty = render('cap.k3s_nodes', JSON.stringify({ contract_hash: hash, arguments: {} }));
    assert.ok(!empty.includes(hash));
    assert.match(empty, /No capability parameters provided/);

    const truncated = render('cap.k3s_logs', JSON.stringify({ contract_hash: hash, arguments: { pod: 'api-0' } }), true);
    assert.doesNotMatch(truncated, /<details|approval-meta/);
    assert.doesNotMatch(truncated, /contract_hash|0123456789abcdef/);
    assert.match(truncated, /api-0/);
  });

  await t.test('capability previews and clipboard preserve int64, mark defaults and remove only the envelope hash', () => {
    const raw = '{"arguments":{"id":9007199254740993,"contract_hash":"user-value"},"defaults":{"force":true,"min":-9223372036854775808},"contract_hash":"private"}';
    const [view, disclosure] = render('cap.lookup', raw).split('<details');
    assert.match(view, /<dt>id<\/dt><dd>9007199254740993<\/dd>/);
    assert.match(view, /Defaults applied at execution.*<dt>force<\/dt><dd>true<\/dd>.*<dt>min<\/dt><dd>-9223372036854775808<\/dd>/);
    for (const text of [disclosure.replaceAll('&quot;', '"'), approvalPreview('cap.lookup', raw).copy]) {
      assert.match(text, /"id": 9007199254740993/);
      assert.match(text, /"min": -9223372036854775808/);
      assert.match(text, /"contract_hash": "user-value"/);
      assert.doesNotMatch(text, /private/);
    }
    const defaults = render('cap.lookup', '{"arguments":{},"defaults":{"force":true}}', false, 'zh-CN');
    assert.match(defaults, /执行时生效的默认参数.*<dt>force<\/dt><dd>true<\/dd>/);
    assert.doesNotMatch(defaults, /未传入专有能力参数/);
    assert.equal(approvalPreview('cap.lookup', '{"contract_hash":"private"'), null);
  });

  await t.test('without raw number support an unsafe integer is shown verbatim', t => {
    const original = Object.getOwnPropertyDescriptor(JSON, 'rawJSON')!;
    t.after(() => Object.defineProperty(JSON, 'rawJSON', original));
    Object.defineProperty(JSON, 'rawJSON', { value: undefined });
    const raw = '{"arguments":{"id":9007199254740993}}';
    const html = render('cap.lookup', raw);
    assert.match(html, /9007199254740993/);
    assert.doesNotMatch(html, /9007199254740992|approval-meta/);
    assert.equal(approvalPreview('cap.lookup', raw).copy, raw);
    assert.equal(approvalPreview('cap.lookup', '{"contract_hash":"private","arguments":{"id":9007199254740993}}'), null);
  });
});
