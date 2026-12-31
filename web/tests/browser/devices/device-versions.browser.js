// Serve the Console with Vite and use playwright-cli run-code --filename=tests/browser/devices/device-versions.browser.js.
async page => {
  const abortMessage = 'The previous update stopped while waiting for the Agent to restart.';
  const device = {
    id: 'pc', generation: 'original', description: 'Test Agent', platform: 'linux', workspace: '/home/pc', shell: '/bin/sh',
    enabled: true, online: true, mcpVisible: true, redactionMode: 'off', offlineSince: null,
    agent: { version: 'v1.0.0', os: 'linux', arch: 'amd64', variant: 'standard', canUpdate: true },
    targetVersion: 'v2.0.0',
    updateStatus: {
      phase: 'draining', targetVersion: 'v2.0.0',
      lastAbort: { version: 'v1.5.0', stage: 'commit', reason: 'timeout', message: abortMessage, at: '2026-01-01T00:00:00Z' },
    },
  };
  const sample = (id, platform, agent = {}) => ({
    ...device, id, platform, updateStatus: { phase: 'idle', targetVersion: '' }, targetVersion: undefined,
    agent: { ...device.agent, os: platform, ...agent },
  });
  const win = sample('win-a', 'windows');
  const dev = { ...sample('dev', 'linux', { version: 'v2.8.0' }), targetVersion: 'v3.0.0', online: false };
  const longId = 'android-' + 'x'.repeat(24);
  const devices = [
    device, dev, sample('manual', 'linux', { canUpdate: false }), win, sample('win-b', 'windows'),
    sample('studio', 'darwin'), sample(longId, 'android', { version: 'v3.0.0-' + 'rc'.repeat(25) }),
  ];
  const releases = ['v3.0.0', 'v1.0.0', 'v0.9.0'].map(version => ({
    version, selectionId: 'release-' + version, publishedAt: '2026-01-01T00:00:00Z', prerelease: false,
  }));
  const session = {
    authScope: 'a'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user',
    authMode: 'proxy_header', authMethod: 'proxy_header', devices, pendingApprovalCount: 0, sudoUntil: null,
  };
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(4000);
  let catalogRequest;
  const errors = [];
  const writes = [];
  function check(ok, message) { if (!ok) throw new Error(message); }
  const refreshInventory = () => tab.evaluate(authScope => {
    const channel = new BroadcastChannel('remote-mcp.console-session');
    channel.postMessage({ type: 'invalidate', authScope });
    channel.close();
  }, session.authScope);
  tab.on('pageerror', err => errors.push(err.message));
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget { close() {} };
    });
    await tab.route('**/api/**', route => {
      const request = route.request();
      const { pathname } = new URL(request.url());
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/devices') return route.fulfill({ json: {
        devices, updatesConfigured: true, releaseSourceUrl: 'https://releases.example.test/',
      } });
      if (pathname === '/api/devices/pc/releases') return route.fulfill({ json: { versions: releases } });
      if (pathname === '/api/updates/compatible-versions' && request.method() === 'POST') {
        catalogRequest = request.postDataJSON();
        return route.fulfill({ json: { versions: catalogRequest.deviceIds.includes('studio') ? [] : releases } });
      }
      if (pathname === '/api/updates/targets' && request.method() === 'PUT') {
        writes.push(request.postDataJSON());
        return route.fulfill({ json: { noticeCode: 'agent_targets_saved' } });
      }
      return route.fulfill({ status: 404 });
    });

    const table = tab.getByRole('table', { name: 'Device versions' });
    const button = name => tab.getByRole('button', { name, exact: true });
    const checkbox = id => table.getByRole('checkbox', { name: 'Select device ' + id, exact: true });
    const selectAll = table.getByRole('columnheader').getByRole('checkbox', { name: /^Select all/ });
    const platform = tab.getByRole('combobox', { name: 'Platform' });
    const current = tab.getByRole('combobox', { name: 'Current version' });
    const status = tab.getByRole('combobox', { name: 'Update status' });
    const search = tab.getByRole('searchbox', { name: 'Search device ID' });
    const choose = button('Set target…');
    const target = tab.locator('select[name="version"]');
    const selection = tab.getByRole('button', { name: /^View selected/ });
    const dialog = tab.getByRole('dialog');
    const drawer = tab.getByRole('dialog', { name: 'pc', exact: true });
    const columnStarts = () => table.getByRole('columnheader').evaluateAll(nodes => nodes.map(node => node.getBoundingClientRect().left));
    const rowIds = () => table.locator('tbody .device-identity-button').allTextContents();
    const checkWidth = async () => {
      const overflows = await tab.locator('.version-toolbar, .version-batch-bar, .version-device-table, .modal-body, [data-page-scroll]').evaluateAll(
        items => items.filter(item => item.scrollWidth > item.clientWidth + 1).map(item => item.className),
      );
      check(!overflows.length, 'Horizontal overflow in ' + overflows.join(', '));
    };
    const sizes = [{ width: 1366, height: 768 }, { width: 390, height: 844 }];
    for (const colorScheme of ['light', 'dark']) {
      for (const size of sizes) {
        await tab.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
        await tab.setViewportSize(size);
        await tab.goto(origin + '/versions');
        await checkbox('pc').waitFor();
        await tab.locator('html[data-theme="' + colorScheme + '"]').waitFor();
        await checkWidth();
        const narrow = size.width === 390;
        if (narrow) await button('Filters').click();
        const columns = await columnStarts();
        const top = (await table.boundingBox()).y;
        await platform.selectOption('Linux');
        await tab.getByText('Matches 3 · Self-update support 2', { exact: true }).waitFor();
        check((await rowIds()).join() === 'pc,dev,manual', 'Platform filtering did not use the displayed platform');
        check(await checkbox('manual').isDisabled(), 'Unsupported device is selectable');
        await checkbox('pc').press('Space');
        check(await selectAll.evaluate(input => input.indeterminate), 'Missing partial selection');
        check(await table.getByRole('button', { name: 'Switch version' }).first().isDisabled(), 'Single update stayed enabled');
        check((await table.boundingBox()).y === top, 'Selection moved the table');
        if (!narrow) {
          check((await columnStarts()).join() === columns.join(), 'Filter or selection moved columns');
          check(Math.abs((await selectAll.boundingBox()).x - (await checkbox('pc').boundingBox()).x) <= 1, 'Misaligned checkboxes');
        }
        await selectAll.check();
        check(await checkbox('dev').isChecked() && !await checkbox('manual').isChecked(), 'Select all scope');
        await selectAll.uncheck();
        check(!await checkbox('pc').isChecked() && !await checkbox('dev').isChecked(), 'Unselect visible scope');
        await status.selectOption('pending');
        await current.selectOption('v2.8.0');
        check((await rowIds()).join() === 'dev', 'Platform, reported version and pending status did not intersect');
        await table.getByText('Last reported', { exact: true }).waitFor();
        check(!await current.locator('option[value="v2.0.0"]').count(), 'Assigned target leaked into current versions');
        await current.selectOption('');
        await status.selectOption('switching');
        check((await rowIds()).join() === 'pc', 'Switching incorrectly grouped with pending');
        await status.selectOption('aborted');
        check((await rowIds()).join() === 'pc', 'Abort diagnostic filter missed a device');
        await status.selectOption('');
        await platform.selectOption('Windows');
        await selectAll.check();
        await platform.selectOption('Linux');
        await search.fill('dev');
        check((await rowIds()).join() === 'dev', 'Search did not restrict to device ID');
        await selection.getByText('2 outside filter').waitFor();
        if (narrow) await tab.getByRole('button', { name: /^Filters/ }).click();
        const barTop = (await choose.boundingBox()).y;
        await selection.click();
        await dialog.getByText('win-a', { exact: true }).waitFor();
        await button('Remove device win-b').click();
        await button('Back to list').click();
        if (narrow) await tab.getByRole('button', { name: /^Filters/ }).click();
        check(await search.inputValue() === 'dev' && await platform.inputValue() === 'Linux', 'Selection review lost filters');
        if (narrow) await tab.getByRole('button', { name: /^Filters/ }).click();
        await selection.getByText('1 outside filter').waitFor();
        await selectAll.check();
        await selectAll.uncheck();
        await selection.getByText('1 outside filter').waitFor();
        await search.fill('amd64');
        await tab.getByRole('heading', { name: 'No matching devices' }).waitFor();
        await button('Clear filters').click();
        await checkbox('win-a').waitFor();
        check(await checkbox('win-a').isChecked() && !await checkbox('win-b').isChecked(), 'Unexpected selection after clearing filters');
        await checkbox(longId).scrollIntoViewIfNeeded();
        check((await choose.boundingBox()).y === barTop, 'Batch action followed the last result');
        await checkWidth();
        await button('Clear selection').click();
        await choose.waitFor({ state: 'detached' });
      }
    }

    await tab.setViewportSize(sizes[0]);
    await table.getByText('Draining', { exact: true }).waitFor();
    check(!await table.getByText(abortMessage, { exact: true }).count(), 'Row showed full abort diagnostic');
    await table.getByRole('row').filter({ has: button('pc') }).getByRole('button', { name: 'Switch version' }).click();
    await target.selectOption('release-v3.0.0');
    await button('Review changes').click();
    check(await button('Cancel').evaluate(node => node === document.activeElement), 'Review did not focus Cancel');
    device.targetVersion = 'v2.1.0';
    await refreshInventory();
    await dialog.getByText(/Device or release information has changed/).waitFor();
    check(await button('Confirm switch').isDisabled(), 'A live change left the previous confirmation active');
    await button('Cancel').click();
    await checkbox('pc').check();
    await table.getByRole('button', { name: 'pc', exact: true }).click();
    await drawer.getByRole('button', { name: 'Dismiss', exact: true }).click();
    await drawer.waitFor({ state: 'hidden' });
    await table.getByText('Update aborted', { exact: true }).click();
    check(!await drawer.count() && await checkbox('pc').isChecked(), 'Reading an abort status changed the selection or opened the drawer');
    await table.getByRole('button', { name: 'pc', exact: true }).press('Enter');
    await drawer.getByText(abortMessage, { exact: true }).waitFor();
    check(!await drawer.locator('form').count() && !await drawer.getByRole('button', { name: 'Runtime settings' }).count(),
      'The versions drawer exposed single-device mutations');
    await tab.keyboard.press('Escape');
    await drawer.waitFor({ state: 'hidden' });
    check(await checkbox('pc').isChecked() && !writes.length, 'Opening device details changed the batch draft');
    await checkbox('dev').check();
    await checkbox('win-a').check();
    await checkbox('studio').check();
    await platform.selectOption('Linux');
    await choose.click();
    await dialog.getByText(/No compatible release covers/).waitFor();
    check(await button('Review changes').isDisabled(), 'Can review without a common version');
    await button('Cancel').click();
    await selection.click();
    await button('Remove device studio').click();
    await button('Back to list').click();
    await choose.click();
    await target.selectOption('release-v0.9.0');
    await button('Review changes').click();
    check(catalogRequest.deviceIds.join() === 'pc,dev,win-a', 'Hidden device missing from the catalog request');
    await dialog.getByText('Downgrade', { exact: true }).first().waitFor();
    await dialog.getByText('Outside filter', { exact: true }).waitFor();
    await dialog.getByText('Takes effect on reconnect').waitFor();
    await dialog.getByText(/Current version outside catalog/).waitFor();
    check(await dialog.getByText('v0.9.0', { exact: true }).count() === 3, 'A proposed version was missing');
    await tab.setViewportSize(sizes[1]);
    await checkWidth();
    await button('Cancel').click();
    check(!writes.length && await checkbox('pc').isChecked(), 'Cancellation submitted a change or lost selection');
    await choose.click();
    await button('Clear assigned versions (2 affected)').click();
    await dialog.getByText('No target, unchanged').waitFor();
    check(!writes.length, 'Clearing targets skipped confirmation');
    // No SSE arrives between confirmation and dispatch. A hidden device has been disabled.
    win.enabled = false;
    await button('Confirm removal').click();
    await dialog.waitFor({ state: 'hidden' });
    check(!writes.length && await checkbox('pc').isChecked() && await checkbox('dev').isChecked(),
      'Stale review was applied to a reduced scope');
    await choose.click();
    await button('Clear assigned versions (2 affected)').click();
    await button('Confirm removal').click();
    await dialog.waitFor({ state: 'hidden' });
    check(writes.length === 1 && writes[0].deviceIds.join() === 'pc,dev' && writes[0].version === null &&
      !('selectionId' in writes[0]), 'Clear request touched unassigned devices or retained the release ID');

    await tab.setViewportSize(sizes[0]);
    await checkbox('pc').check();
    await choose.click();
    await target.selectOption('release-v3.0.0');
    await button('Review changes').click();
    device.generation = 'new-device';
    await refreshInventory();
    await dialog.waitFor({ state: 'hidden' });
    check(!await checkbox('pc').isChecked(), 'The replacement device inherited the old selection');
    await checkbox('dev').check();
    await choose.click();
    await target.selectOption('release-v0.9.0');
    await button('Review changes').click();
    dev.agent.canUpdate = false;
    await button('Confirm switch').click();
    await dialog.waitFor({ state: 'hidden' });
    check(await checkbox('dev').isDisabled() && !await checkbox('dev').isChecked() && writes.length === 1,
      'Dispatch ignored a silent update capability change');
    await checkbox('pc').check();
    await choose.click();
    await target.selectOption('release-v3.0.0');
    await button('Review changes').click();
    await button('Confirm switch').click();
    await dialog.waitFor({ state: 'hidden' });
    check(catalogRequest.deviceIds.join() === 'pc' && writes.length === 2 && writes[1].deviceIds.join() === 'pc' &&
      writes[1].version === 'v3.0.0' && writes[1].selectionId === 'release-v3.0.0' && writes[1].generations.pc === 'new-device',
      'The batch submission did not preserve the selected device and release');
    check(!errors.length, errors.join('\n'));
    return 'Version filters, stable controls, scoped selection, generation guards, review and submission passed on desktop and phone.';
  } catch (error) {
    throw new Error(`${error.message}\n${await tab.locator('body').innerText()}`);
  } finally {
    await tab.close();
  }
}
