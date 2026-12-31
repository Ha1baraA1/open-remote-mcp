// Serve web/ with Vite and run with playwright-cli run-code --filename=tests/browser/shared/console-layout-a11y.browser.js
async page => {
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(5000);
  const errors = [];
  tab.on('pageerror', error => errors.push(error.message));
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const devices = ['pc', 'nas'].map(id => ({
    id, generation: 'gen-' + id, description: id, platform: 'linux', workspace: '/work', shell: '/bin/sh',
    enabled: true, online: true, mcpVisible: true, redactionMode: 'off', configStatus: 'unmanaged',
  }));
  const session = {
    authScope: 'v'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner', role: 'admin',
    authMode: 'builtin', authMethod: 'password', hasPassword: true, canLogout: true, devices, pendingApprovalCount: 1, sudoUntil: null,
  };
  const owner = { ownerUserId: 'owner', ownerDisplayName: 'Owner', clientId: 'client', clientName: 'Client' };
  const admin = { userId: 'owner', username: 'owner', displayName: 'Owner', proxyUsername: 'proxy-owner', role: 'admin', status: 'active' };
  const proxyWrites = [];
  const jobs = devices.map(({ id }) => ({
    ...owner, mode: 'async', id: 'job_' + id, deviceId: id, toolName: 'run_command', status: 'running',
    grantId: 'grant', createdAt: '2026-12-01T00:00:00Z', timeoutSeconds: 60,
  }));
  const approval = {
    ...owner, id: 'request', mode: 'sync', deviceId: 'pc', toolName: 'read_file',
    expiresAt: '2099-12-31T23:59:59Z', arguments: '{"path":"README.md"}', reasonCode: '', onTimeout: '',
  };

  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget { close() {} };
    });
    await tab.route('**/api/**', route => {
      const request = route.request();
      const { pathname } = new URL(request.url());
      if (pathname === '/api/admin/users/owner/proxy-username' && request.method() === 'PUT') {
        admin.proxyUsername = request.postDataJSON().proxyUsername;
        proxyWrites.push([admin.proxyUsername, request.headers()['x-console-reauth-confirm']]);
        return route.fulfill({ json: { ok: true, noticeCode: 'user_updated' } });
      }
      if (request.method() !== 'GET') {
        errors.push('Unexpected write to ' + pathname);
        return route.fulfill({ status: 405 });
      }
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/admin/users') return route.fulfill({ json: { users: [admin] } });
      if (pathname === '/api/admin/audit/devices') return route.fulfill({ json: { devices: [] } });
      if (pathname === '/api/devices') return route.fulfill({ json: { devices, updatesConfigured: false } });
      if (pathname === '/api/context') return route.fulfill({ json: { instructions: 'Test', maxBytes: 4096, recommendedChars: 1100, updatedAt: '2026-12-01T00:00:00Z' } });
      if (pathname === '/api/approvals') return route.fulfill({ json: { approvals: [approval] } });
      if (pathname === '/api/jobs') {
        const q = new URL(request.url()).searchParams.get('q');
        const records = jobs.filter(job => !q || job.deviceId.includes(q));
        return route.fulfill({ json: { jobs: records, page: 1, total: records.length } });
      }
      const job = jobs.find(item => pathname === '/api/jobs/' + item.id);
      if (job) return route.fulfill({ json: { job, events: [], eventsTruncated: false, lastSeq: 0, streamGeneration: 'g' } });
      if (pathname === '/api/account') return route.fulfill({ json: { ...session, oauthEnabled: true, providers: [], identities: [] } });
      if (pathname === '/api/tokens') return route.fulfill({ json: { tokens: [], devices, toolGroups: [] } });
      if (pathname === '/api/grants') return route.fulfill({ json: { grants: [], devices, mcpUrl: '' } });
      return route.fulfill({ status: 404 });
    });

    // Filtering must never leave a different job's cancel action available.
    await tab.setViewportSize({ width: 1280, height: 800 });
    await tab.emulateMedia({ colorScheme: 'light', reducedMotion: 'no-preference' });
    await tab.goto(origin + '/jobs');
    const search = tab.getByRole('searchbox', { name: 'Search all matching records' });
    const detail = tab.locator('.jobs-detail');
    const cancel = tab.getByRole('button', { name: 'Cancel job', exact: true });
    await tab.locator('.job-list-item').first().click();
    await detail.locator('.jobs-detail-identity').getByText('pc', { exact: true }).waitFor();
    await cancel.waitFor();

    // A late screenshot misses low-contrast frames during a theme change.
    await tab.evaluate(() => {
      window.themeTransitions = [];
      document.addEventListener('transitionrun', event => {
        if (event.propertyName.endsWith('color') && event.target.closest('button, a, input, select, textarea')) {
          window.themeTransitions.push(event.target.className + ' ' + event.propertyName);
        }
      });
    });
    for (const colorScheme of ['dark', 'light']) {
      await tab.emulateMedia({ colorScheme });
      await tab.waitForFunction(theme => document.documentElement.dataset.theme === theme, colorScheme);
      await tab.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      const transitions = await tab.evaluate(() => window.themeTransitions);
      check(!transitions.length, 'Control colors lagged behind ' + colorScheme + ' theme: ' + transitions.slice(0, 4));
    }

    await search.fill('nas');
    await tab.locator('.job-list-item').filter({ hasText: 'pc' }).waitFor({ state: 'detached' });
    check(!await cancel.count(), 'Hidden job retained its cancel action');
    await tab.locator('.job-list-item').click();
    await detail.locator('.jobs-detail-identity').getByText('nas', { exact: true }).waitFor();
    await search.fill('no-such-job');
    await detail.waitFor({ state: 'detached' });
    check(!await cancel.count(), 'Cancel action survived an empty search');

    await tab.setViewportSize({ width: 390, height: 844 });
    await tab.goto(origin + '/admin/users');
    const selfNote = tab.locator('.admin-self-lock-note');
    const note = await selfNote.boundingBox();
    const headerActions = await tab.locator('.page-heading-actions .button').evaluateAll(buttons =>
      buttons.map(button => [button.offsetTop, button.offsetHeight]));
    check(headerActions.length === 2 && headerActions[0].every((value, i) => value === headerActions[1][i]),
      'Refresh and create buttons should align');
    // Theme feedback must leave the switch available for the next click on narrow screens.
    const header = tab.getByRole('banner');
    for (const mode of ['light', 'dark', 'system']) {
      await header.getByRole('button', { name: /theme \(click to switch\)/ }).click();
      await header.getByText('Switched to the ' + mode + ' theme.', { exact: true }).waitFor();
    }
    const actions = await tab.locator('.admin-users-table tbody td:last-child').getByRole('button')
      .evaluateAll(buttons => buttons.map(button => button.getBoundingClientRect().top));
    check(actions.length === 3 && actions.every(top => top === actions[0]) && actions[0] >= note.y + note.height,
      'Account protection note should occupy its own row above the action buttons');
    check(!await tab.locator('.view-toggle').isVisible(), 'Mobile users table exposed a redundant view toggle');
    const createUser = tab.getByRole('button', { name: 'Create user', exact: true });
    await createUser.click();
    const create = tab.getByRole('dialog', { name: 'Create user' });
    await create.waitFor();
    check(!await tab.locator('[name="proxyUsername"]').count(), 'Built-in login exposed proxy settings');
    const submit = create.getByRole('button', { name: 'Create user' });
    check(await submit.isDisabled(), 'A blank user can be submitted');
    await create.locator('[name="username"]').fill('demo');
    check(await submit.isEnabled(), 'Built-in user needs only a username');
    await tab.keyboard.press('Escape');

    session.authMode = 'proxy_header';
    session.canLogout = false;
    session.authMethod = 'proxy_header';
    await tab.reload();
    const editBinding = tab.getByRole('button', { name: 'Edit binding', exact: true });
    await editBinding.click();
    const binding = tab.locator('.setting-form input[name="proxyUsername"]');
    await binding.fill('owner-new');
    await tab.getByText('Unsaved changes', { exact: true }).waitFor();
    await binding.press('Enter');
    const confirm = tab.getByRole('alertdialog');
    const message = await confirm.innerText();
    check(['Owner', 'proxy-owner', 'owner-new'].every(text => message.includes(text)), 'Binding change omitted the account or names');
    await confirm.getByRole('button', { name: 'Cancel' }).click();
    check(!proxyWrites.length && await binding.inputValue() === 'owner-new', 'Cancel wrote a binding or lost the draft');
    await binding.press('Enter');
    await confirm.getByRole('button', { name: 'Confirm change' }).click();
    await binding.waitFor({ state: 'detached' });
    check(proxyWrites.length === 1 && proxyWrites[0][0] === 'owner-new' && proxyWrites[0][1] === '1',
      'Expected a single explicitly confirmed binding write');
    await editBinding.click();
    await binding.fill('');
    await binding.press('Enter');
    await confirm.getByText(/will no longer be able to sign in/).waitFor();
    await tab.keyboard.press('Escape');
    check(proxyWrites.length === 1, 'Cancelling removal cleared the binding');
    await tab.locator('.setting-form').getByRole('button', { name: 'Cancel' }).click();
    session.authMode = 'builtin';
    session.canLogout = true;
    session.authMethod = 'password';

    await tab.goto(origin + '/admin/audit');
    const tabs = tab.getByRole('tablist');
    await tabs.and(tab.locator('[data-scroll-right]')).waitFor();
    check(await tabs.evaluate(el => getComputedStyle(el).scrollbarWidth === 'none' && !el.hasAttribute('data-scroll-left')),
      'Overflow tabs should indicate only the scrollable edge');
    await tabs.evaluate(el => { el.scrollLeft = el.scrollWidth; });
    await tabs.and(tab.locator('[data-scroll-left]:not([data-scroll-right])')).waitFor();

    for (const [path, selector] of [
      ['/jobs', '.job-list-item'],
      ['/approvals', '.approval-actions'],
      ['/devices', '#device-pc'],
    ]) {
      await tab.goto(origin + path);
      await tab.locator(selector).first().waitFor();
      check(await tab.evaluate(() => document.documentElement.scrollWidth <= innerWidth), path + ' overflows the viewport');
      if (path === '/jobs') {
        await tab.getByRole('button', { name: 'Filters', exact: true }).click();
        const dialog = tab.getByRole('dialog', { name: 'Filters' });
        const status = dialog.getByRole('combobox', { name: 'Filter by execution status' });
        const before = await status.boundingBox();
        await status.selectOption('active');
        check(JSON.stringify(await status.boundingBox()) === JSON.stringify(before), 'Selecting a status moved the control');
        await tab.setViewportSize({ width: 540, height: 844 });
        await status.selectOption('all');
        await dialog.getByRole('button', { name: 'Show results' }).click();
        await tab.setViewportSize({ width: 390, height: 844 });
      }
    }
    await tab.locator('.device-global-context-btn').click();
    const context = tab.getByRole('dialog', { name: 'Global context' });
    await context.getByText(/MCP clients receive the exact text/).waitFor();
    await context.getByText(/Last updated \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/).waitFor();
    check(!await context.getByText(/Ctrl\/⌘/).count(), 'Global context still advertises browser shortcuts');
    await tab.keyboard.press('Escape');
    await context.waitFor({ state: 'hidden' });
    const more = tab.getByRole('navigation', { name: 'Console' }).getByRole('button', { name: 'More' });
    const menu = tab.getByRole('dialog', { name: 'More' });
    await more.press('Enter');
    await menu.getByRole('link', { name: 'Dashboard' }).waitFor();
    check(await menu.evaluate(el => {
      const bounds = el.getBoundingClientRect();
      const body = el.querySelector('.modal-body');
      return Math.abs(bounds.bottom - innerHeight) <= 1 && bounds.height <= innerHeight * .78 + 1
        && getComputedStyle(el, '::backdrop').backgroundColor !== 'rgba(0, 0, 0, 0)'
        && body.scrollHeight > body.clientHeight;
    }), 'Admin navigation should be a bounded, scrollable bottom sheet with a backdrop');
    await tab.keyboard.press('Escape');
    await menu.waitFor({ state: 'hidden' });
    check(await more.evaluate(el => document.activeElement === el), 'More did not regain focus');

    await tab.setViewportSize({ width: 1440, height: 900 });
    const help = tab.locator('.page-heading .help-icon-btn');
    await help.click();
    const tip = tab.getByRole('tooltip');
    await tip.waitFor();
    check(Math.abs((await tip.boundingBox()).x - (await help.boundingBox()).x) < 1,
      'Heading tooltip crossed the navigation rail');
    await tab.locator('.app-header .account').click();
    await tab.locator('.account-popover').waitFor();
    await tip.waitFor({ state: 'hidden' });
    await tab.keyboard.press('Escape');
    await tab.setViewportSize({ width: 390, height: 844 });

    session.role = 'user';
    await tab.goto(origin + '/account');
    await more.click();
    await menu.waitFor();
    check(!await menu.locator('a[href^="/admin/"]').count(), 'User navigation exposed admin links');
    await tab.keyboard.press('Escape');
    await tab.locator('[role="tabpanel"] a[href="/tokens"]').click();
    await tab.locator('.crumb-return').click();
    await tab.waitForURL('**/account');
    // An unrelated entry before the return button must never decide its destination.
    await tab.evaluate(() => {
      history.pushState({ idx: history.state.idx + 1, key: 'unrelated', usr: { returnTo: '/devices?status=online' } }, '', '/tokens');
      window.dispatchEvent(new PopStateEvent('popstate'));
    });
    await tab.getByRole('button', { name: 'Back to Devices', exact: true }).click();
    await tab.waitForURL(origin + '/devices?status=online');
    await tab.locator('#device-pc').waitFor();
    await tab.goBack();
    await tab.waitForURL(origin + '/account');
    for (const [path, returnTo] of [['/tokens', 'https://evil.example/phish'], ['/account', '/admin/users'],
      ['/tokens', '/approvals?view=history&q=private'], ['/account', '/tokens/secret/private']]) {
      await tab.evaluate(({ path, returnTo }) => {
        window.history.pushState({ usr: { returnTo } }, '', path);
        window.dispatchEvent(new PopStateEvent('popstate'));
      }, { path, returnTo });
      await tab.locator(path === '/tokens' ? '.empty-state' : '[role="tabpanel"]').waitFor();
      check(!await tab.locator('.crumb-return').count(), 'Unsafe returnTo accepted: ' + returnTo);
    }

    session.role = 'admin';
    delete session.authMode;
    await tab.goto(origin + '/admin/users');
    await tab.locator('main [role="alert"]').waitFor();
    check(!await tab.locator('.admin-users-table, .app-header .account').count(),
      'A session without an authentication mode exposed an account or user controls');
    check(!errors.length, errors.join('\n'));
    return 'Theme changes, job selection, narrow workflows and role-scoped navigation passed';
  } finally {
    await tab.close();
  }
}
