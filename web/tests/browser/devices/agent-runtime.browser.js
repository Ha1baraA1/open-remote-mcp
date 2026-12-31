// Serve the Console with Vite and use playwright-cli run-code --filename=tests/browser/devices/agent-runtime.browser.js.
async page => {
  const authScope = 'a'.repeat(43);
  const device = {
    id: 'pc', description: 'Test Agent', platform: 'linux', workspace: '/home/pc', shell: '/bin/sh',
    enabled: true, online: true, mcpVisible: true, redactionMode: 'off', offlineSince: null,
  };
  const summary = { authScope, devices: [device], pendingApprovalCount: 0, sudoUntil: null };
  const session = { ...summary, userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user', authMode: 'proxy_header', authMethod: 'proxy_header' };
  const logFile = '/logs/agent.log';
  const acknowledged = {
    revision: 'ack', state: { debug: true, logOutput: 'file', logDirectory: '/logs', logFile },
  };
  let current = { revision: 'initial', state: { ...acknowledged.state, debug: false } };
  const releaseWrite = Promise.withResolvers();
  const releaseInventory = Promise.withResolvers();
  const initial = { ...device };
  let activeDeviceReads = 0;
  const runtime = '/api/devices/pc/runtime';
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(4000);
  try {
    await tab.addInitScript(summary => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.devices.view', 'cards');
      window.EventSource = class extends EventTarget {
        static CLOSED = 2;
        readyState = 1;
        constructor() {
          super();
          window.deliverFixtureEvent = (name, data) => this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(data) }));
          queueMicrotask(() => {
            window.deliverFixtureEvent('ready', summary);
            window.fixtureEventsReady = true;
          });
        }
        close() { this.readyState = window.EventSource.CLOSED; }
      };
    }, summary);
    await tab.route('**/api/**', async route => {
      const request = route.request();
      const { pathname } = new URL(request.url());
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/devices') {
        const passive = request.headers()['x-console-passive'] === '1';
        if (!passive) {
          activeDeviceReads++;
          if (activeDeviceReads > 1) await releaseInventory.promise;
        }
        return route.fulfill({ json: { devices: [passive ? device : initial] } });
      }
      if (pathname === runtime && request.method() === 'GET') return route.fulfill({ json: current });
      if (pathname === runtime && request.method() === 'PUT') {
        await releaseWrite.promise;
        return route.fulfill({ json: acknowledged });
      }
      return route.fulfill({ status: 404 });
    });

    await tab.goto(origin + '/devices');
    await tab.waitForFunction(() => window.fixtureEventsReady);
    const refreshDevices = tab.getByRole('button', { name: 'Refresh', exact: true });
    await Promise.all([
      tab.waitForRequest(request => request.url() === origin + '/api/devices'),
      refreshDevices.click(),
    ]);
    device.description = 'Updated Agent';
    await tab.evaluate(() => window.deliverFixtureEvent('devices', { deviceId: 'pc', kind: 'updated' }));
    const updated = tab.getByText(device.description, { exact: true });
    await updated.waitFor();
    releaseInventory.resolve();
    await refreshDevices.and(tab.locator('[aria-busy="false"]')).waitFor();
    if (!await updated.isVisible()) throw new Error('a late manual refresh replaced newer device data');

    await tab.locator('#device-pc .device-identity-button').click();
    const details = tab.getByRole('dialog', { name: 'pc', exact: true });
    await details.waitFor();
    const drawerUrl = tab.url();
    if (!await details.evaluate(el => el.contains(document.activeElement) && getComputedStyle(el).outlineStyle === 'none')) {
      throw new Error('Opening a drawer must move focus inside without outlining the entire dialog');
    }
    await details.getByRole('button', { name: 'Runtime settings', exact: true }).click();
    const runtimeDialog = tab.getByRole('dialog', { name: 'Agent runtime settings', exact: true });
    await runtimeDialog.waitFor();
    if (tab.url() !== drawerUrl || await tab.locator('dialog[open]').count() !== 2 ||
        !await details.evaluate(el => getComputedStyle(el, '::backdrop').backgroundColor === 'rgba(0, 0, 0, 0)')) {
      throw new Error('The runtime settings dialog did not stack above the mounted device drawer');
    }
    await tab.getByText(logFile, { exact: true }).waitFor();
    if (await runtimeDialog.getByRole('button', { name: 'Apply', exact: true }).isEnabled()) {
      throw new Error('Unmodified runtime settings must not be submittable');
    }
    await tab.getByRole('switch', { name: 'DEBUG logging' }).click();
    const [put] = await Promise.all([
      tab.waitForRequest(req => req.method() === 'PUT' && new URL(req.url()).pathname === runtime),
      tab.getByRole('button', { name: 'Apply', exact: true }).click(),
    ]);
    const submitted = put.postDataJSON();
    if (submitted.revision !== 'initial' || submitted.logOutput !== 'file') {
      throw new Error('the settings submission did not use the file revision');
    }
    current = { revision: 'fallback', logFallback: true, state: { debug: true, logOutput: 'stdout' } };
    const refresh = tab.waitForResponse(res => res.request().method() === 'GET' && new URL(res.url()).pathname === runtime);
    await tab.evaluate(() => window.deliverFixtureEvent('devices', { deviceId: 'pc', kind: 'updated' }));
    await (await refresh).finished();
    releaseWrite.resolve();

    await tab.getByText('Agent runtime settings applied.', { exact: true }).waitFor();
    const output = await tab.getByLabel('Log output', { exact: true }).inputValue();
    if (output !== 'stdout' || await tab.getByText(logFile, { exact: true }).count() !== 0) {
      throw new Error('the late settings reply hid the live fallback');
    }
    await tab.getByText('File logging failed. The Agent is writing only INFO and higher to stdout.', { exact: true }).waitFor();
    await runtimeDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    await details.waitFor();
    if (await tab.locator('dialog[open]').count() !== 1) {
      throw new Error('Closing the stacked runtime dialog did not return directly to the open device drawer');
    }
    return 'Late replies cannot overwrite the updated device list or runtime fallback';
  } finally {
    releaseInventory.resolve();
    releaseWrite.resolve();
    await tab.close();
  }
}
