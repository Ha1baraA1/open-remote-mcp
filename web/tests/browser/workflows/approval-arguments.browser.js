// Serve web/ with Vite, then run playwright-cli run-code --filename=tests/browser/workflows/approval-arguments.browser.js
async page => {
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(5000);
  const errors = [];
  tab.on('pageerror', error => errors.push(error.message));
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const raw = ' { "command" : "echo ok\\ncat\\r\\u001b\\u202e", "env" : {"LANG":"C"}, "stdin":"one\\ntwo" } ';
  const preview = '{"path":"partial","old_text":"x","new_text":"y"}';
  const approvals = [
    { id: 'shell', toolName: 'run_command', arguments: raw },
    { id: 'edit', toolName: 'edit_file', arguments: JSON.stringify({
      path: 'src/' + 'a'.repeat(120) + '.ts',
      edits: [{ old_text: 'first\nold\r\nlast', new_text: 'first\nnew\nlast' }, { old_text: 'remove', new_text: '' }],
    }) },
    { id: 'empty', toolName: 'write_file', arguments: '{"path":"file","content":""}' },
    { id: 'send', toolName: 'session_send', arguments: '{"name":"test","text":"ls\\npwd"}' },
    { id: 'cut', toolName: 'edit_file', arguments: preview, argumentsTruncated: true, argumentsBytes: 70000 },
    { id: 'cap', toolName: 'cap.lookup', arguments: '{"arguments":{"id":9007199254740993},"defaults":{"min":-9223372036854775808}}' },
    { id: 'cap-cut', toolName: 'cap.lookup', arguments: '{"arguments":{"text":"prefix"},"contract_hash":"private"}',
      argumentsTruncated: true, argumentsBytes: 70000 },
    { id: 'cap-invalid', toolName: 'cap.lookup', arguments: '{"contract_hash":"private"' },
  ].map(item => ({
    ...item, mode: 'sync', deviceId: 'pc', clientId: 'cli', clientName: 'CLI', ownerUserId: 'owner',
    ownerDisplayName: 'Owner', expiresAt: '2099-01-01T00:00:00Z', onTimeout: 'deny', reasonCode: '',
  }));
  const session = {
    authScope: 'a'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user', devices: [],
    canLogout: false, hasPassword: false, mcpUrl: origin + '/mcp',
    authMode: 'proxy_header', authMethod: 'proxy_header', pendingApprovalCount: approvals.length, sudoUntil: null,
  };
  const card = id => tab.locator('[data-approval-id="' + id + '"]');
  const region = id => card(id).getByRole('region', { name: 'Arguments' });
  const title = expected => tab.waitForFunction(value => document.title === value, expected);
  async function updateCount(count) {
    const delta = count - session.pendingApprovalCount;
    session.pendingApprovalCount = count;
    await tab.evaluate(payload => window.emit('approvals', payload), { pendingCount: count, delta });
  }
  try {
    await tab.addInitScript(authScope => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.theme', 'system');
      Object.defineProperty(navigator, 'clipboard', { value: { writeText: async text => { window.copied = text; } } });
      window.EventSource = class extends EventTarget {
        constructor() {
          super();
          window.emit = (name, payload) => this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(payload) }));
          queueMicrotask(() => window.emit('ready', { authScope }));
        }
        close() {}
      };
    }, session.authScope);
    await tab.route('**/api/**', route => {
      const request = route.request();
      const { pathname } = new URL(request.url());
      if (request.method() !== 'GET') errors.push('Unexpected write to ' + pathname);
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/approvals') return route.fulfill({ json: { approvals } });
      return route.fulfill({ status: 404 });
    });
    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.goto(origin + '/approvals');
    await title('(' + approvals.length + ') Approvals · Remote MCP');
    await region('shell').waitFor();
    check(await tab.getByRole('region', { name: 'Arguments' }).count() === 1, 'More than one request rendered its arguments');
    const select = id => tab.locator('[data-request-id="' + id + '"]').click();
    check(await region('shell').locator('pre[aria-label="command"]').textContent() === 'echo ok\ncat<CR><ESC><U+202E>', 'Command controls were hidden');
    check(await region('shell').locator('pre[aria-label="stdin"]').textContent() === 'one\ntwo', 'stdin lost its line break');
    const original = region('shell').locator('details pre');
    check(!await original.isVisible(), 'Raw JSON should start collapsed');
    await region('shell').getByText('Raw JSON').click();
    await original.waitFor();
    check(await original.locator('mark').count() === 3, 'The disclosure must also flag control characters');
    await card('shell').getByRole('button', { name: 'Copy args' }).click();
    check(await tab.evaluate(() => window.copied) === raw, 'Copy changed the original argument bytes');
    await select('empty');
    await region('empty').getByRole('status').filter({ hasText: 'Empty content' }).waitFor();
    await select('send');
    await region('send').getByText(/tmux send-keys -l/).waitFor();
    await select('cut');
    await card('cut').getByText(/70000 bytes/).waitFor();
    check(await region('cut').textContent() === JSON.stringify(JSON.parse(preview), null, 2), 'Truncated payload rendered as a diff');
    await card('cut').getByRole('button', { name: 'Copy preview snippet' }).click();
    await tab.getByText(/Copied argument preview snippet/).waitFor();
    check(await tab.evaluate(() => window.copied) === preview, 'Copy changed the preview snippet');
    await tab.getByRole('button', { name: 'Dismiss notification' }).click();
    await select('cap');
    await region('cap').getByText('Defaults applied at execution').waitFor();
    await region('cap').getByText('9007199254740993', { exact: true }).waitFor();
    await region('cap').getByText('-9223372036854775808', { exact: true }).waitFor();
    await card('cap').getByRole('button', { name: 'Copy args' }).click();
    const copied = await tab.evaluate(() => window.copied);
    check(copied.includes('9007199254740993') && copied.includes('-9223372036854775808'), 'Copy rounded a capability integer');
    await select('cap-cut');
    await card('cap-cut').getByRole('button', { name: 'Copy preview snippet' }).click();
    const snippet = await region('cap-cut').textContent();
    check(snippet.includes('prefix') && !snippet.includes('private') && !snippet.includes('contract_hash'), 'Preview exposed the envelope hash');
    check(await tab.evaluate(() => window.copied) === snippet, 'Copy exposed the unprojected preview');
    await tab.getByRole('button', { name: 'Dismiss notification' }).click();
    await select('cap-invalid');
    const invalid = card('cap-invalid');
    check(!await invalid.getByRole('button', { name: 'Copy args' }).count(), 'Unreadable capability can be copied');
    check(await invalid.getByRole('button', { name: 'Approve once' }).isDisabled(), 'Unreadable capability can be approved');
    check(await invalid.getByRole('button', { name: 'Deny' }).isEnabled(), 'Unreadable capability cannot be denied');

    await select('edit');
    await tab.setViewportSize({ width: 375, height: 812 });
    for (const colorScheme of ['light', 'dark']) {
      await tab.emulateMedia({ colorScheme });
      await tab.waitForFunction(theme => document.documentElement.dataset.theme === theme, colorScheme);
      const edit = region('edit');
      check(await edit.locator('pre:visible').count() === 2, 'Expected two edit hunks');
      const colors = await edit.locator('[data-change]').evaluateAll(rows =>
        Object.fromEntries(rows.map(row => [row.dataset.change, getComputedStyle(row).color])));
      check(new Set(Object.values(colors)).size === 3, 'Diff colors were indistinguishable in ' + colorScheme);
      check(await tab.locator('#approval-panel, [data-approval-id], .approval-parameters').evaluateAll(nodes =>
        nodes.every(node => node.scrollWidth <= node.clientWidth)), 'Narrow approval preview overflowed in ' + colorScheme);
    }

    await tab.getByRole('button', { name: 'Switch language' }).click();
    await tab.getByRole('button', { name: '简体中文' }).click();
    await title('(' + approvals.length + ') 待审批 · Remote MCP');
    await updateCount(2);
    await title('(2) 待审批 · Remote MCP');
    await updateCount(0);
    await title('待审批 · Remote MCP');
    await tab.goto(origin + '/unknown-route');
    await tab.waitForFunction(() => typeof window.emit === 'function');
    await title('Remote MCP');
    await updateCount(3);
    await title('(3) · Remote MCP');
    check(!errors.length, errors.join('\n'));
    return 'Verified argument regions, controls, copy fidelity, truncation, mobile themes and live titles';
  } finally {
    await tab.close();
  }
}
