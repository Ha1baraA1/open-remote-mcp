// Serve the Console with Vite and use playwright-cli run-code --filename=tests/browser/devices/device-telemetry.browser.js.
async page => {
  const authScope = 'a'.repeat(43);
  const telemetry = {
    lastHeartbeatAt: new Date(Date.now() - 65_000).toISOString(), rttMs: 0, uptimeSec: 90_061,
    memBytes: 67_108_864, memLimitBytes: 134_217_728, goroutines: 0,
    activeCalls: 0, activeJobs: 0, pendingResults: 0, pendingResultBytes: 0,
  };
  const base = {
    description: 'Test Agent', platform: 'linux', workspace: '/home/pc', shell: '/bin/sh',
    generation: 'first', canRead: true, canEdit: true, configStatus: 'applied',
    enabled: true, online: true, mcpVisible: true, redactionMode: 'off', offlineSince: null,
  };
  const pc = {
    ...base, id: 'pc', telemetry, hasContext: true, hostEnv: { osUser: 'owner', instanceId: 'current-instance' },
    agent: { os: 'linux', arch: 'amd64', variant: 'standard', version: '1.0.0', canUpdate: true },
  };
  const offline = {
    ...base, id: 'offline', online: false, mcpVisible: false, canEdit: false, requiresOnline: true, configStatus: 'diverged',
    telemetry,
    hostEnv: { osUser: 'owner', instanceId: 'last-instance' },
  };
  const devices = [pc, offline];
  const summary = { authScope, devices, pendingApprovalCount: 0, sudoUntil: null };
  const session = { ...summary, userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user', authMode: 'proxy_header', authMethod: 'proxy_header' };
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  let activeReads = 0;
  const writes = [];
  const errors = [];
  tab.on('pageerror', error => errors.push(error.message));
  tab.setDefaultTimeout(5000);

  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const card = id => tab.locator('#device-' + id);
  const dialog = tab.getByRole('dialog', { name: 'pc', exact: true });
  try {
    await tab.setViewportSize({ width: 1440, height: 850 });
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.devices.view', 'cards');
      const originalSetInterval = window.setInterval;
      window.setInterval = (handler, delay, ...args) => originalSetInterval(handler, delay === 15_000 ? 100 : delay, ...args);
      // No SSE event is delivered: the changing telemetry must come from polling.
      window.EventSource = class extends EventTarget { close() {} };
    });
    await tab.route('**/api/**', async route => {
      const request = route.request();
      const { pathname, searchParams } = new URL(request.url());
      if (request.method() !== 'GET') {
        writes.push({ method: request.method(), pathname, generation: request.headers()['if-match'] });
      }
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/grants') return route.fulfill({ json: { grants: [], devices: [] } });
      if (pathname === '/api/tokens') return route.fulfill({ json: { tokens: [], devices: [], toolGroups: [] } });
      if (pathname === '/api/devices') {
        if (searchParams.has('passive')) throw new Error('Polling URL must not carry ?passive=1');
        if (request.headers()['x-console-passive'] !== '1') activeReads++;
        return route.fulfill({ json: { devices, updatesConfigured: true } });
      }
      if (pathname === '/api/devices/pc' && request.method() === 'PATCH') {
        pc.description = request.postDataJSON().description;
        return route.fulfill({ json: { device: pc } });
      }
      if (pathname === '/api/devices/pc' && request.method() === 'DELETE') {
        devices.splice(devices.indexOf(pc), 1);
        return route.fulfill({ json: { ok: true, noticeCode: 'device_deleted' } });
      }
      if (pathname === '/api/devices/offline' && request.method() === 'PATCH') {
        offline.mcpVisible = request.postDataJSON().mcpVisible;
        return route.fulfill({ json: { device: offline } });
      }
      return route.fulfill({ status: 404, json: { code: 'not_found' } });
    });
    await tab.goto(origin + '/devices');

    await card('offline').waitFor();
    const filters = tab.getByRole('button', { name: /^Filters/ });
    for (const width of [390, 768, 1024]) {
      await tab.setViewportSize({ width, height: 844 });
      await filters.waitFor();
      check(await tab.locator('.device-controls').evaluate(bar => bar.clientHeight <= 44 && bar.scrollWidth <= bar.clientWidth),
        'Device toolbar wrapped or overflowed at ' + width);
    }
    await filters.click();
    await tab.getByRole('button', { name: 'Offline', exact: true }).click();
    await filters.click();
    await card('pc').waitFor({ state: 'detached' });
    await card('offline').waitFor();
    check(/Offline\s*1/.test(await filters.textContent()), 'Collapsed filters lost the selected status or count');
    check(!await card('offline').getByText(/50%/).count(), 'Offline card showed stale live memory');
    offline.online = true;
    await card('offline').waitFor({ state: 'detached' });
    check(/Offline\s*0/.test(await filters.textContent()), 'Last device came online and reset the active filter');
    offline.online = false;
    await card('offline').waitFor();
    await filters.click();
    await tab.getByRole('button', { name: 'All', exact: true }).click();
    await filters.click();
    await tab.setViewportSize({ width: 1440, height: 850 });
    await card('pc').getByText('50%').waitFor();
    check(!await card('pc').locator('[role="progressbar"], [role="meter"]').count(), 'An extra memory bar remains on the card');
    const metrics = card('pc').locator('.device-inline-metrics');
    check(await metrics.evaluate(node =>
      node.firstElementChild.offsetTop === node.lastElementChild.offsetTop), 'English telemetry wrapped in a three-column card');
    await metrics.click();
    check(!await dialog.count() && tab.url() === origin + '/devices', 'Reading telemetry opened details');
    const footerTops = await tab.locator('.device-card-footer').evaluateAll(footers =>
      footers.map(footer => footer.getBoundingClientRect().top));
    check(footerTops.length === 2 && Math.abs(footerTops[0] - footerTops[1]) < 1, 'Device card footers are misaligned');
    await card('pc').getByRole('button', { name: 'More actions', exact: true }).click();
    const menu = tab.locator('.menu-popover[data-device-menu="pc"]');
    await menu.waitFor();
    check(!await menu.getByRole('switch').count() && !await menu.getByRole('button', { name: /^(Runtime settings|Update version)$/ }).count(),
      'Drawer controls were duplicated in the card menu');
    await tab.keyboard.press('Escape');
    await menu.waitFor({ state: 'hidden' });
    check(!await dialog.count(), 'Opening the menu also opened device details');
    check(await card('offline').getByRole('link', { name: 'View snapshot', exact: true }).isEnabled(),
      'The last report must remain readable offline');
    await card('offline').locator('.device-card-heading').click({ position: { x: 8, y: 8 } });
    const offlineDialog = tab.getByRole('dialog', { name: 'offline', exact: true });
    await offlineDialog.getByText('Agent runtime details').click();
    await offlineDialog.getByText('last-instance').waitFor();
    check(!await offlineDialog.getByText('Runtime status').count(), 'Offline device showed live telemetry');
    await offlineDialog.getByRole('button', { name: 'Dismiss', exact: true }).click();

    await card('pc').getByText('Test Agent', { exact: true }).click();
    await dialog.getByRole('button', { name: 'Automatic review rules', exact: true }).waitFor();
    await dialog.getByRole('button', { name: 'Runtime settings', exact: true }).waitFor();
    await dialog.getByRole('button', { name: 'Update version', exact: true }).waitFor();
    const buttons = await dialog.locator('.device-environment-actions :is(button, a)').evaluateAll(items =>
      items.map(item => item.getBoundingClientRect().toJSON()));
    check(buttons.length === 7 && buttons.every((button, index) => button.x === buttons[0].x &&
      button.width === buttons[0].width && button.height >= 36 && (!index || button.top >= buttons[index - 1].bottom)),
      'Device management controls must be seven aligned, independently clickable rows');
    const health = dialog.getByRole('region', { name: 'Runtime status' });
    await health.getByText(/^<1 ms · /).waitFor();
    const main = health.locator(':scope > dl');
    check(await main.locator('dt').count() === 3, 'Idle devices should show three live readings');
    const memory = main.getByRole('meter');
    check(await memory.getAttribute('aria-valuenow') === '50', 'Wrong memory usage');
    const tone = () => memory.evaluate(node => getComputedStyle(node).color);
    const normal = await tone();
    telemetry.memBytes = 110 * 1024 * 1024;
    await main.getByText('110 MiB / 128 MiB (85.9%)', { exact: true }).waitFor();
    const warning = await tone();
    telemetry.memBytes = 123 * 1024 * 1024;
    await main.getByText('123 MiB / 128 MiB (96.1%)', { exact: true }).waitFor();
    check(new Set([normal, warning, await tone()]).size === 3, 'High memory readings lost warning or danger emphasis');
    telemetry.memBytes = 64 * 1024 * 1024;
    telemetry.memLimitBytes = 0;
    await main.getByText('64 MiB', { exact: true }).waitFor();
    check(!await main.getByRole('meter').count(), 'A memory percentage was shown without a limit');
    telemetry.memLimitBytes = 134_217_728;
    const diagnostics = health.locator('details');
    check(!await diagnostics.getByText('Goroutines').isVisible(), 'Idle diagnostics were expanded');
    await diagnostics.getByText('Agent runtime details').click();
    await diagnostics.getByText('current-instance').waitFor();
    await diagnostics.getByText('Agent runtime details').click();
    Object.assign(telemetry, { rttMs: 23, activeJobs: 2, pendingResults: 3, pendingResultBytes: 1536 });
    await health.getByText(/^23 ms · /).waitFor();
    await main.getByText('0 sync · 2 async').waitFor();
    await health.getByRole('status').getByText('3 pending · 1.5 KiB').waitFor();
    await card('pc').getByText('3 pending · 1.5 KiB').waitFor();
    await diagnostics.getByText('Goroutines').waitFor();
    Object.assign(telemetry, { activeCalls: 1, activeJobs: 0, pendingResults: 0, pendingResultBytes: 0 });
    await main.getByText('1 sync · 0 async').waitFor();
    check(!await health.getByRole('status').count(), 'Acknowledged results left a stale alert');
    await diagnostics.getByText('Goroutines').waitFor({ state: 'hidden' });
    check(activeReads === 1, 'Background telemetry refresh extended the active session');

    await dialog.getByRole('button', { name: 'Edit summary', exact: true }).click();
    await dialog.getByText('Esc to cancel · Ctrl/⌘+Enter to save').waitFor();
    const summaryEditor = dialog.getByRole('textbox', { name: /^Device summary/ });
    const saveSummary = dialog.getByRole('button', { name: 'Save summary', exact: true });
    check(await saveSummary.isDisabled(), 'Save enabled for an unchanged summary');
    await summaryEditor.press('Control+Enter');
    await summaryEditor.fill('中'.repeat(171));
    check(await saveSummary.isDisabled() && !writes.length, 'Summary validation allowed an empty change or excess UTF-8 bytes');
    await summaryEditor.fill('Discarded summary');
    await summaryEditor.press('Escape');
    await tab.getByRole('alertdialog').getByRole('button', { name: 'Discard changes', exact: true }).click();
    await dialog.getByText('Test Agent', { exact: true }).waitFor();
    await dialog.getByRole('button', { name: 'Edit summary', exact: true }).click();
    await summaryEditor.fill('Updated summary');
    await summaryEditor.press('Control+Enter');
    await dialog.getByText('Updated summary', { exact: true }).waitFor();
    await dialog.getByRole('button', { name: 'Dismiss', exact: true }).click();
    await card('pc').getByText('Updated summary', { exact: true }).waitFor();
    check(pc.description === 'Updated summary', 'Device summary was not persisted');

    await card('offline').getByRole('button', { name: 'More actions', exact: true }).click();
    await tab.getByRole('button', { name: 'Details', exact: true }).click();
    const visibility = offlineDialog.getByRole('switch', { name: 'Default MCP visibility', exact: true });
    await visibility.click();
    await offlineDialog.getByRole('switch', { name: 'Default MCP visibility', checked: true }).waitFor();
    check(offline.mcpVisible, 'Visibility change did not reach the selected device');
    await offlineDialog.getByRole('button', { name: 'Dismiss', exact: true }).click();
    await tab.getByRole('button', { name: 'Compact list', exact: true }).click();
    const widths = await card('pc').locator('.device-actions > *').evaluateAll(items => items.map(item => item.clientWidth));
    check(widths.length === 4 && widths[0] > 0 && new Set(widths).size === 1, 'Device action buttons have uneven widths');
    await tab.getByRole('button', { name: 'Card view', exact: true }).click();

    const confirm = tab.getByRole('alertdialog');
    const openDelete = async () => {
      await card('pc').getByRole('button', { name: 'More actions', exact: true }).click();
      await tab.getByRole('button', { name: 'Delete', exact: true }).click();
      await confirm.waitFor();
    };
    await openDelete();
    await confirm.getByRole('textbox').fill('pc');
    pc.generation = 'replacement';
    await confirm.waitFor({ state: 'hidden' });
    check(writes.length === 2 && writes.every(write => write.method === 'PATCH' && write.generation === '"first"'),
      'Stale confirmation submitted a delete or edits lost their generation');
    await openDelete();
    check(await confirm.getByRole('textbox').inputValue() === '', 'A new registration inherited a previous match');
    await confirm.getByRole('textbox').fill('pc');
    await confirm.getByRole('button', { name: 'Delete device', exact: true }).click();
    await card('pc').waitFor({ state: 'detached' });
    check(writes.length === 3 && writes[2].method === 'DELETE' && writes[2].pathname === '/api/devices/pc'
      && writes[2].generation === '"replacement"', 'Deletion did not target the replacement generation');
    check(!errors.length, errors.join('\n'));
    return 'Passive telemetry, device edits and generation-bound deletion passed';
  } finally {
    await tab.close();
  }
}
