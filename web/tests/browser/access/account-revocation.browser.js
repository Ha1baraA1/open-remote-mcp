// Serve web/ with Vite, then run playwright-cli run-code --filename=tests/browser/access/account-revocation.browser.js
async page => {
  const tab = await page.context().newPage();
  const origin = new URL(page.url()).origin;
  tab.setDefaultTimeout(6000);
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const errors = [], writes = [];
  const revoke = '/api/account/tokens/revoke-all', signOut = '/api/account/sessions/revoke-all';
  const verify = '/api/account/reauth/password';
  const session = {
    authScope: 's'.repeat(43), userId: 'id-' + 'LongAccount'.repeat(8), username: '', displayName: 'Same name',
    role: 'user', authMode: 'proxy_header', authMethod: 'proxy_header', canLogout: false,
    hasPassword: false, devices: [], pendingApprovalCount: 0, sudoUntil: null,
  };
  const button = (parent, name) => parent.getByRole('button', { name, exact: true });
  const trigger = button(tab, 'Revoke all');
  const dialog = tab.getByRole('alertdialog', { name: 'Revoke all my MCP access?' });
  const accept = button(dialog, 'Revoke all my MCP access');
  const input = dialog.getByRole('textbox');
  const challenge = tab.getByRole('dialog', { name: 'Verify your identity' });
  const warning = tab.locator('.danger-zone [role="status"]');
  const phrase = 'Revoke all access for this account';
  const target = () => session.username && session.username !== session.userId ? session.username : phrase;
  let account = {}, outcome = 'ok', issued = true, readFailure = false;
  let patReads = 0, grantReads = 0, holdAccount, holdWrite;

  async function open() {
    await trigger.click();
    await dialog.getByText(target(), { exact: true }).waitFor();
    await dialog.getByRole('textbox', { name: target() === phrase ? 'Enter the confirmation phrase' : 'Enter your username' }).waitFor();
    if (target() === phrase) await dialog.getByText(session.displayName, { exact: true }).waitFor();
    check(!(await dialog.innerText()).includes(session.userId), 'The confirmation displayed a database ID');
    check(await input.inputValue() === '' && await accept.isDisabled(), 'A previous match survived reopening');
  }

  async function submit() {
    await open();
    await input.fill(target());
    await accept.click();
  }

  tab.on('pageerror', error => errors.push(error.message));
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget {
        constructor() {
          super();
          const send = (type, data) => this.dispatchEvent(new MessageEvent(type, { data: JSON.stringify(data) }));
          window.refreshLogin = () => send('session', { action: 'sudo_updated' });
          queueMicrotask(() => send('ready', { authScope: 's'.repeat(43) }));
        }
        close() {}
      };
    });
    await tab.route('**/auth/login**', route => route.fulfill({ contentType: 'text/html', body: '<h1>Login</h1>' }));
    await tab.route('**/api/**', async route => {
      const request = route.request();
      const { pathname, search } = new URL(request.url());
      if (request.method() === 'GET') {
        if (pathname === '/api/session') return route.fulfill({ json: session });
        if (pathname === '/api/account') {
          if (holdAccount) await holdAccount.promise;
          return route.fulfill({ json: { ...session, status: 'active', providers: [], identities: [], oauthEnabled: true, ...account } });
        }
        if (pathname === '/api/tokens') {
          patReads++;
          return route.fulfill({ json: { tokens: [{ expired: true }, ...(issued ? [{ expired: false }] : [])] } });
        }
        if (pathname === '/api/grants') {
          grantReads++;
          if (readFailure) return route.fulfill({ status: 400 });
          return route.fulfill({ json: { grants: issued ? [{ id: 'test-grant' }] : [] } });
        }
        if (pathname === '/api/devices') return route.fulfill({ json: { devices: [] } });
        return route.fulfill({ status: 404 });
      }
      writes.push(pathname);
      const headers = request.headers();
      if (headers['x-console-auth-scope'] !== session.authScope || request.method() !== 'POST' || search
        || headers['x-console-reauth-confirm'] !== (session.authMode === 'proxy_header' ? '1' : undefined)) {
        errors.push('Incorrect request scope for ' + pathname);
      }
      if (pathname === verify) {
        session.sudoUntil = new Date(Date.now() + 600_000).toISOString();
        return route.fulfill({ json: { ok: true } });
      }
      if (request.postData() !== '{}') errors.push('Confirmation text entered the API payload');
      if (pathname === signOut) return route.fulfill({ json: { ok: true, noticeCode: 'sessions_revoked' } });
      if (pathname !== revoke) return route.fulfill({ status: 405 });
      if (session.authMode === 'builtin' && !session.sudoUntil) return route.fulfill({
        status: 403, contentType: 'application/problem+json',
        json: { code: 'reauth_required', reauth: { mode: 'builtin', hasPassword: true } },
      });
      if (holdWrite) await holdWrite.promise;
      if (outcome === 'deny') return route.fulfill({ status: 403 });
      if (outcome === 'timeout') return route.fulfill({ status: 408 });
      issued = false;
      if (outcome === 'lost') return route.abort('connectionreset');
      return route.fulfill({ json: { ok: true, noticeCode: 'tokens_revoked', warnings: ['job_invalidation_deferred'] } });
    });

    await tab.setViewportSize({ width: 320, height: 640 });
    await tab.goto(origin + '/account');
    for (const colorScheme of ['dark', 'light']) {
      await tab.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      await tab.locator('html[data-theme="' + colorScheme + '"]').waitFor();
      await open();
      await dialog.getByText(/running jobs receive cancellation requests.*Console sessions stay active.*Other users are unaffected/).waitFor();
      check(await dialog.evaluate(node => Array.from(node.querySelectorAll('code, .modal-body, .modal-footer')).every(el =>
        el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth)), 'Narrow dialog clipped the confirmation phrase');
      check(await button(dialog, 'Cancel').evaluate(el => el === document.activeElement), 'Cancel was not focused');
      const feedback = dialog.getByRole('status');
      check(await input.evaluate(node => node.ariaDescribedByElements.map(el => el.textContent).join(' ')) ===
        phrase + ' Type or paste the full value.', 'Target and instructions were not associated with the input');
      for (const value of [session.displayName, session.userId, '吊销本账户全部授权']) {
        await input.fill(value);
        check(await accept.isDisabled() && await input.getAttribute('aria-invalid') === 'true' &&
          (await feedback.textContent()).includes('No match'), 'Invalid phrase accepted or missing feedback');
      }
      await input.fill(phrase);
      check(await feedback.textContent() === 'Exact match.' && await input.getAttribute('aria-invalid') === 'false',
        'A valid phrase was not announced');
      await input.press('Enter');
      check(await accept.isEnabled() && !writes.length, 'Enter submitted the input');
      await input.press('Escape');
      await trigger.and(tab.locator(':focus')).waitFor();
    }

    // Let a language change finish after the prompt has opened and matched.
    await tab.setViewportSize({ width: 1366, height: 768 });
    const catalog = Promise.withResolvers();
    const localePath = /\/zh-CN(?:-[A-Za-z0-9_-]+)?\.(?:ts|js)(?:\?.*)?$/;
    await tab.route(localePath, async route => {
      await catalog.promise;
      await route.continue();
    });
    try {
      await button(tab, 'Switch language').click();
      const loading = tab.waitForRequest(localePath);
      await button(tab, '简体中文').click();
      await loading;
      await open();
      await input.fill(phrase);
    } finally {
      catalog.resolve();
    }
    await tab.locator('html[lang="zh-CN"]').waitFor();
    await tab.getByRole('alertdialog').waitFor({ state: 'hidden' });
    await button(tab, '全部吊销').click();
    const translated = tab.getByRole('textbox', { name: '输入确认短语' });
    check(await translated.inputValue() === '', 'Changing language retained a completed confirmation');
    await translated.fill(phrase);
    check(await button(tab, '吊销本账户全部 MCP 授权').isDisabled(), 'English phrase accepted under Chinese locale');
    await translated.press('Escape');
    await button(tab, '切换界面语言').click();
    await button(tab, 'English').click();
    await tab.locator('html[lang="en"]').waitFor();

    session.username = session.userId;
    await tab.goto(origin + '/account');
    await tab.locator('.account-profile-main').waitFor();
    check(!(await tab.locator('.account-profile-main').innerText()).includes(session.userId), 'Account profile displayed a fallback ID');
    await open();
    await input.fill(phrase);
    session.username = '';
    session.userId = 'another-owner';
    await tab.evaluate(() => window.refreshLogin());
    await dialog.waitFor({ state: 'hidden' });
    check(!writes.length, 'A different account with the same display name reused the old phrase');

    await open();
    await input.fill(phrase);
    session.displayName = 'Renamed account';
    await tab.evaluate(() => window.refreshLogin());
    await dialog.waitFor({ state: 'hidden' });
    await tab.locator('.account-profile-main').getByText(session.displayName, { exact: true }).waitFor();
    check(!writes.length, 'Renaming an account submitted the old phrase');
    await open();
    await input.fill(phrase);
    account = { userId: '' };
    await tab.evaluate(() => window.refreshLogin());
    await dialog.waitFor({ state: 'hidden' });
    await warning.filter({ hasText: 'Unable to verify' }).waitFor();
    check(await trigger.isDisabled() && !writes.length, 'A missing target did not invalidate the prompt');
    account = {};
    session.username = 'Proxy.Owner';
    await button(tab.locator('.danger-zone'), 'Refresh').click();
    await open();
    for (const value of [session.username.toLowerCase(), ' ' + session.username, session.username + ' ', session.userId]) {
      await input.fill(value);
      check(await accept.isDisabled(), 'Accepted an inexact username');
    }
    await input.fill(session.username);
    await input.dispatchEvent('compositionstart');
    check(await accept.isDisabled(), 'Composition left submit enabled');
    await input.dispatchEvent('compositionend');
    holdWrite = Promise.withResolvers();
    const sent = tab.waitForRequest(origin + revoke);
    await accept.press('Enter');
    await sent;
    check(await trigger.isDisabled(), 'A pending revocation could be repeated');
    holdWrite.resolve();
    holdWrite = undefined;
    await tab.getByText('Job cancellation is still being processed.').waitFor();
    check(writes.join() === revoke, 'Unexpected proxy write count');

    await tab.setViewportSize({ width: 1366, height: 768 });
    for (const [result, message] of [
      ['timeout', 'Active PATs or OAuth grants were found'],
      ['lost', 'No active PATs or OAuth grants were found'],
      ['lost', 'We could not read your access details'],
      ['deny', 'The server rejected'],
    ]) {
      outcome = result;
      issued = true;
      readFailure = message.includes('could not read');
      const before = writes.length, previousPats = patReads, previousGrants = grantReads;
      await submit();
      await warning.filter({ hasText: message }).waitFor();
      if (result !== 'deny') check(patReads > previousPats && grantReads > previousGrants, 'Uncertain result reused old lists');
      if (readFailure) {
        check(await trigger.isDisabled(), 'Unresolved result allowed immediate replay');
        readFailure = false;
        await button(warning, 'Check access again').click();
        await warning.filter({ hasText: 'No active PATs' }).waitFor();
      }
      check(writes.length === before + 1, 'Reconciliation repeated a write');
    }

    // Returning through the SPA must not unlock a write that is still in flight.
    outcome = 'lost';
    holdWrite = Promise.withResolvers();
    const pending = tab.waitForRequest(origin + revoke);
    await submit();
    await pending;
    await tab.locator('.sidebar a[href="/devices"]').click();
    await tab.waitForURL(origin + '/devices');
    await tab.locator('.account-settings').waitFor({ state: 'detached' });
    await tab.goBack();
    await tab.waitForURL(origin + '/account');
    check(await trigger.isDisabled(), 'Returning to the account unlocked a pending write');
    readFailure = true;
    holdWrite.resolve();
    holdWrite = undefined;
    await warning.filter({ hasText: 'We could not read your access details' }).waitFor();
    check(await trigger.isDisabled(), 'Returning to the account discarded an unresolved write');
    readFailure = false;
    await button(warning, 'Check access again').click();
    await trigger.and(tab.locator(':enabled')).waitFor();

    outcome = 'ok';
    Object.assign(session, { authMode: 'builtin', authMethod: 'password', canLogout: true, hasPassword: true });
    for (const changed of [{ role: 'admin' }, { userId: 'another' }, { username: 'different' }, { displayName: 'New name' }, null]) {
      account = {};
      session.username = 'Builtin.Owner';
      session.sudoUntil = null;
      issued = true;
      await tab.goto(origin + '/account');
      const before = writes.length;
      await submit();
      await challenge.getByLabel('Password').fill('fixture-only');
      if (changed) account = changed;
      holdAccount = Promise.withResolvers();
      const reread = tab.waitForRequest(origin + '/api/account');
      await button(challenge, 'Verify').click();
      await reread;
      check(writes.slice(before).join() === [revoke, verify].join(), 'Retried before the account refresh');
      holdAccount.resolve();
      holdAccount = undefined;
      if (changed) {
        await warning.filter({ hasText: 'Unable to verify' }).waitFor();
        check(writes.length === before + 2 && await trigger.isDisabled(), 'An old confirmation applied to a changed account');
      } else {
        await tab.getByText('Job cancellation is still being processed.').waitFor();
        check(writes.slice(before).join() === [revoke, verify, revoke].join(), 'Password verification did not resume exactly once');
      }
    }
    const before = writes.length;
    Object.assign(session, { authMethod: 'oidc', username: '', hasPassword: false });
    await tab.goto(origin + '/account');
    await submit();
    await tab.getByText('Job cancellation is still being processed.').waitFor();
    check(writes.slice(before).join() === revoke, 'A valid L1 window prompted again');
    await button(tab, 'Sign out all sessions').click();
    const logout = tab.getByRole('alertdialog', { name: 'Sign out all my Console sessions?' });
    check(!await logout.locator('input').count(), 'Sign-out required typing');
    await logout.getByText(/sign in again.*MCP tokens stay valid/).waitFor();
    await button(logout, 'Sign out all sessions').click();
    await tab.waitForURL(origin + '/auth/login');
    check(writes.slice(before).join() === [revoke, signOut].join(), 'Sign-out revoked tokens or repeated a write');
    check(!errors.length, errors.join('\n'));
    return 'Personal revocation targets, 320 px themes, L1 rechecks, unknown outcomes and session-only sign-out passed';
  } finally {
    holdAccount?.resolve();
    holdWrite?.resolve();
    await tab.close();
  }
}
