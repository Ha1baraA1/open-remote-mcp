// Serve web/ with Vite and run playwright-cli run-code --filename=tests/browser/shared/hub-theme.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(8000);
  const errors = [];
  tab.on('pageerror', error => errors.push(error.message));
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const session = {
    authScope: 't'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner', role: 'admin',
    authMode: 'builtin', authMethod: 'password', hasPassword: true, devices: [], pendingApprovalCount: 0, sudoUntil: null,
  };
  const devices = ['pc', 'nas', 'offline'].map(id => ({
    id, generation: 'gen-' + id, description: id, platform: 'linux', workspace: '/work', shell: '/bin/sh',
    enabled: true, online: id !== 'offline', mcpVisible: true, redactionMode: 'off', configStatus: 'unmanaged',
    agent: { version: 'v1.0.0', os: 'linux', arch: 'amd64', variant: 'standard', canUpdate: id !== 'offline' },
  }));
  const approvalDefaults = { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 };
  const responses = new Map([
    ['/api/session', session],
    ['/api/admin/maintenance', { paused: true, debugAvailable: true, debugEnabled: false }],
    ['/api/admin/settings', {
      allowSelfRegistration: false, selfRegistrationAvailable: true, agentReleaseConfigured: false, agentReleaseUrl: '',
      approvalDefaults, approvalDefaultsRevision: 'd1',
      executionRetention: { retentionDays: 7, maxRetainedJobs: 500 }, executionRetentionRevision: 'ret1',
      outputRedactionRevision: 'r1',
      outputRedaction: { enabled: false, phones: true, publicIPs: true, privateIPs: false, exceptions: [], rules: [] },
    }],
    ['/api/admin/policies', { approvalDefaults, scopes: [{ id: '*', name: 'Global' }], groups: [] }],
    ['/api/account', { ...session, oauthEnabled: true, providers: [], identities: [] }],
    ['/api/account/approval-upstreams', { revision: 'r1', items: [], samples: [], ruleSets: [] }],
    ['/api/tokens', { tokens: [], devices, toolGroups: [] }],
    ['/api/grants', { grants: [], devices, toolGroups: [] }],
    ['/api/policies', { groups: [] }],
    ['/api/devices', { devices, updatesConfigured: true }],
  ]);
  // Hold actual network boundaries so every intermediate layout is observable even on a fast machine.
  const gates = new Map([
    '/src/locales/en.ts', '/api/session', '/src/pages/admin/maintenance.tsx', '/api/admin/maintenance',
  ].map(path => [path, Promise.withResolvers()]));
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.theme', 'dark');
      localStorage.setItem('remote-mcp.rail.slim', '1');
      window.EventSource = class extends EventTarget { close() {} };
    });
    await tab.route('**/*', async route => {
      const request = route.request();
      const { pathname } = new URL(request.url());
      const gate = gates.get(pathname);
      if (gate) await gate.promise;
      if (!pathname.startsWith('/api/')) return route.continue();
      if (request.method() !== 'GET' || !responses.has(pathname)) {
        errors.push(request.method() + ' ' + pathname);
        return route.fulfill({ status: 404 });
      }
      return route.fulfill({ json: responses.get(pathname) });
    });
    await tab.emulateMedia({ colorScheme: 'light' });
    const frames = new Map();
    async function checkShell(stage) {
      check(await tab.locator('html').getAttribute('data-theme') === 'dark', 'Lost the saved theme at ' + stage);
      for (const width of [390, 1366]) {
        await tab.setViewportSize({ width, height: width === 390 ? 844 : 768 });
        await tab.locator(width === 390 ? '.app > .sidebar' : '.app > .sidebar-rail').waitFor();
        const shell = await tab.locator('.app').evaluate(root => {
          const main = root.querySelector('main');
          const box = main.getBoundingClientRect();
          return [getComputedStyle(main).backgroundColor, getComputedStyle(root.querySelector('.app-header')).backgroundColor,
            box.left, box.top, box.right, box.bottom];
        });
        if (!frames.has(width)) frames.set(width, shell.join());
        check(frames.get(width) === shell.join(), 'Shell moved at ' + stage + ': ' + shell);
      }
    }
    const requests = new Set();
    tab.on('request', request => requests.add(new URL(request.url()).pathname));
    await tab.goto(origin + '/admin/maintenance', { waitUntil: 'commit' });
    for (const [path, gate] of gates) {
      if (!requests.has(path)) await tab.waitForRequest(request => new URL(request.url()).pathname === path);
      await checkShell(path);
      gate.resolve();
    }

    const resume = tab.locator('.maintenance-panel .button.primary');
    await resume.waitFor();
    await checkShell('loaded');
    const surface = () => tab.locator('main').evaluate(el => getComputedStyle(el).backgroundColor);
    const darkSurface = await surface();
    const toggle = tab.getByRole('banner').getByRole('button', { name: /theme \(click to switch\)/ });
    await toggle.click();
    check(await tab.evaluate(() => localStorage.getItem('remote-mcp.theme')) === 'system', 'Theme did not return to system mode');
    for (const [colorScheme, width, height] of [['light', 320, 720], ['dark', 1366, 768]]) {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ colorScheme });
      await tab.locator('html[data-theme="' + colorScheme + '"]').waitFor();
      check((await surface() === darkSurface) === (colorScheme === 'dark'), 'Page did not follow the system theme');
      check(await tab.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'Maintenance overflow at ' + width);
    }
    await toggle.click();
    await tab.locator('html[data-theme="light"]').waitFor();
    check(await tab.evaluate(() => localStorage.getItem('remote-mcp.theme')) === 'light', 'Explicit theme was not saved');

    async function settingsColumn(width) {
      const rows = tab.locator('.page-frame-heading, .page-frame-controls, .page-frame-body, .page-frame-dock');
      const rects = await rows.evaluateAll(elements => elements.map(row => {
        const rect = row.getBoundingClientRect();
        return { x: rect.x, width: rect.width, y: rect.y };
      }));
      check(rects.length >= 2 && rects.every(rect => rect.x === rects[0].x && rect.width === rects[0].width &&
        rect.x + rect.width <= width), tab.url() + ' misaligned at ' + width + ': ' + JSON.stringify(rects));
      return (await tab.locator('.page-frame-body').boundingBox()).y;
    }
    for (const [path, selector] of [
      ['/admin/maintenance', '.maintenance-panel'], ['/admin/settings', '.admin-settings .settings-row'], ['/admin/policies', '.policy-toolbar'],
    ]) {
      await tab.goto(origin + path);
      await tab.locator(selector).first().waitFor();
      for (const width of [390, 1366, 1656]) {
        await tab.setViewportSize({ width, height: width === 390 ? 844 : 768 });
        if (width === 1366) await tab.locator('.rail-toggle').click();
        await settingsColumn(width);
      }
    }
    await tab.goto(origin + '/account');
    const tabs = tab.getByRole('tab');
    await tabs.first().waitFor();
    for (const width of [1656, 1366, 390]) {
      await tab.setViewportSize({ width, height: width === 390 ? 844 : 768 });
      if (width === 1366) await tab.locator('.rail-toggle').click();
      const tops = [];
      for (let i = 0; i < 3; ++i) {
        await tabs.nth(i).click();
        await tabs.nth(i).and(tab.locator('[aria-selected=true]')).waitFor();
        await tab.getByRole('tabpanel').waitFor();
        tops.push(await settingsColumn(width));
      }
      check(tops.every(top => top === tops[0]), 'Account tabs moved results at ' + width + ': ' + tops);
    }

    await tab.goto(origin + '/versions');
    const table = tab.locator('.version-device-table');
    const head = table.locator('thead input[type=checkbox]');
    const checks = table.locator('tbody input[type=checkbox]');
    const first = checks.first();
    await first.waitFor();
    check(await checks.count() === 3 && await checks.last().isDisabled(), 'Missing disabled selection');
    for (const width of [390, 1366]) {
      await tab.setViewportSize({ width, height: width === 390 ? 844 : 768 });
      await head.focus();
      await tab.keyboard.press('Tab');
      check(await first.evaluate(el => el.matches(':focus-visible')), 'Tab did not focus the first device');
      await tab.keyboard.press('Space');
      await table.locator('thead input:indeterminate').waitFor();
      check(await head.evaluate(el => getComputedStyle(el, '::after').visibility === 'visible'), 'Missing partial selection mark');
      check(await first.isChecked() && await first.evaluate(el => getComputedStyle(el, '::after').visibility === 'visible'),
        'Keyboard selection did not show a check mark');
      await first.press('Space');
      check(!await first.isChecked() && await first.evaluate(el => el.matches(':focus-visible')), 'Keyboard selection or focus failed');
    }
    await tab.emulateMedia({ forcedColors: 'active' });
    await first.check();
    check(await first.evaluate(el => getComputedStyle(el).appearance === 'auto' &&
      getComputedStyle(el, '::after').display === 'none'), 'Forced colors did not restore the native checkbox');
    check(!errors.length, errors.join('\n'));
    return 'Staged startup, theme preference, settings column and native checkboxes passed';
  } finally {
    for (const gate of gates.values()) gate.resolve();
    await tab.close();
  }
}
