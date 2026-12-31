// Serve web/ with Vite and run playwright-cli run-code --filename=tests/browser/admin/maintenance.browser.js.
async page => {
  const { origin, hash } = new URL(page.url());
  const reports = [];
  const host = 'maintenance-' + 'a'.repeat(48) + '.long-host.example.test:8443';
  for (const [locale, theme, width, height] of [
    ['zh-CN', 'light', 320, 640], ['en', 'dark', 320, 640], ['zh-CN', 'dark', 390, 844],
    ['zh-CN', 'light', 1366, 768], ['en', 'dark', 1864, 1033], ['en', 'light', 1366, 768],
  ]) {
    const context = await page.context().browser().newContext({
      viewport: { width, height }, hasTouch: width < 500, reducedMotion: 'reduce',
    });
    const tab = await context.newPage();
    const label = [locale, theme, width].join('-');
    const check = (ok, reason) => { if (!ok) throw new Error(label + ': ' + reason); };
    const text = (zh, en) => locale === 'zh-CN' ? zh : en;
    const screenshot = async step => {
      if (hash === '#maintenance-shots') await tab.screenshot({ path: '.playwright-cli/maintenance-' + label + '-' + step + '.png' });
    };
    const fits = async () => check(await tab.evaluate(() => document.documentElement.scrollWidth <= innerWidth &&
      [...document.querySelectorAll('[data-page-scroll], .maintenance-panel, .settings-summary, dialog[open], .modal-body, .modal-footer, .confirm-target code')]
        .every(node => node.scrollWidth <= node.clientWidth + 1)), 'overflow');
    const oneDivider = async () => check(await tab.locator('.maintenance-danger').evaluate(node =>
      getComputedStyle(node).borderTopWidth === '1px' &&
      getComputedStyle(node.previousElementSibling).borderBottomWidth === '0px'), 'missing or double divider');
    const errors = [], writes = [], reads = [];
    tab.setDefaultTimeout(5000);
    tab.on('pageerror', error => errors.push(error.message));
    const summary = { authScope: 'm'.repeat(43), devices: [], pendingApprovalCount: 0, sudoUntil: null };
    const builtin = width === 1864;
    const session = { ...summary, role: 'admin', userId: 'admin', username: 'admin', displayName: 'Manager',
      authMode: builtin ? 'builtin' : 'proxy_header', authMethod: builtin ? 'password' : 'proxy_header',
      canLogout: false, hasPassword: builtin };
    const state = { debugEnabled: false, debugAvailable: width !== 320, paused: false };
    const path = '/api/admin/maintenance';
    let failure = 0;
    let mode = 'ok';
    let unblock;
    const button = (name, scope = tab) => scope.getByRole('button', { name, exact: true });
    const panel = tab.locator('.maintenance-panel');
    const confirm = tab.getByRole('alertdialog');
    const auth = tab.getByRole('dialog', { name: 'Verify your identity' });
    const revokeName = text('吊销全实例授权', 'Revoke all grants instance-wide');
    const revoke = button(revokeName, panel.locator('.maintenance-danger'));
    const accept = button(revokeName, confirm);
    const input = confirm.getByRole('textbox', { name: text('输入实例地址', 'Enter the instance address') });
    const pauseName = text('全局暂停', 'Pause globally');
    const pause = button(pauseName, panel.locator('.settings-summary'));
    const refresh = button(text('刷新', 'Refresh'), tab.locator('.page-heading-actions'));
    const emit = () => tab.evaluate(() => window.maintenanceEvent('resync'));
    const switchAccount = async id => {
      session.userId = id;
      session.displayName = id === 'admin' ? 'Manager' : 'Reviewer';
      await tab.evaluate(() => window.maintenanceEvent('session', { action: 'sudo_updated' }));
      await tab.getByText(session.displayName, { exact: true }).and(tab.locator('.account-name')).waitFor();
    };
    const ready = () => tab.locator('.maintenance-danger button:enabled').waitFor();
    const review = async () => { await revoke.click(); await input.fill(state.instanceHost); };
    try {
      if (builtin) await tab.clock.install();
      await tab.addInitScript(({ locale, theme, summary }) => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', theme);
        window.EventSource = class extends EventTarget {
          constructor() {
            super();
            window.maintenanceEvent = (name, body = {}) => this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(body) }));
            queueMicrotask(() => window.maintenanceEvent('ready', summary));
          }
          close() {}
        };
      }, { locale, theme, summary });
      await tab.route('**/api/**', async route => {
        const req = route.request();
        const { pathname } = new URL(req.url());
        const json = value => route.fulfill({ json: value });
        const problem = (status, code, extra = {}) => route.fulfill({
          status, contentType: 'application/problem+json', json: { code, ...extra },
        });
        if (req.method() === 'GET') {
          if (pathname === '/api/session') return json(session);
          if (pathname === '/api/admin/settings') return json({
            allowSelfRegistration: false, selfRegistrationAvailable: false, agentReleaseConfigured: false, agentReleaseUrl: '',
            approvalDefaults: { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 }, approvalDefaultsRevision: 'd1',
            executionRetention: { retentionDays: 7, maxRetainedJobs: 500 }, executionRetentionRevision: 'r1',
            outputRedactionRevision: 'o1',
            outputRedaction: { enabled: false, phones: true, publicIPs: false, privateIPs: false, exceptions: [], rules: [] },
          });
          if (pathname === '/api/admin/audit/tokens' || pathname === '/api/admin/audit/grants') {
            if (req.headers()['x-console-passive'] !== '1') errors.push('Active audit request');
            if (mode === 'invalid') return problem(503, 'action_unconfirmed');
            if (pathname.endsWith('/tokens')) return json({ tokens: mode === 'timeout' ? [{}, {}] : [] });
            return json({ grants: mode === 'timeout' ? [{}] : [] });
          }
          if (pathname === path) {
            reads.push(req.headers()['x-console-passive']);
            return failure ? problem(failure, failure === 403 ? 'forbidden' : 'maintenance_unavailable') : json(state);
          }
          return route.fulfill({ status: 404 });
        }
        if (req.headers()['x-console-auth-scope'] !== session.authScope) errors.push('Missing session scope');
        if (pathname === '/api/account/reauth/password') {
          session.sudoUntil = new Date(Date.now() + 600_000).toISOString();
          return json({ ok: true });
        }
        const body = req.postDataJSON();
        writes.push({ pathname, method: req.method(), body, confirmed: req.headers()['x-console-reauth-confirm'] });
        if (builtin && !session.sudoUntil) return problem(403, 'reauth_required', { reauth: { mode: 'builtin', hasPassword: true } });
        if (mode === 'reauth') return problem(403, 'reauth_required', { reauth: { mode: 'proxy_header' } });
        if (mode === 'offline') return route.abort('internetdisconnected');
        if (mode === 'timeout') return route.abort('timedout');
        if (mode === 'unknown') return problem(503, 'action_unconfirmed');
        if (mode === 'invalid') return json({});
        if (mode === 'denied') return problem(403, 'forbidden');
        if (mode === 'hold') await new Promise(resolve => { unblock = resolve; });
        if (req.method() === 'POST' && pathname === path + '/revoke-all') return json({ ok: true, noticeCode: 'revoke_all' });
        if (req.method() === 'PUT' && pathname === path + '/paused') {
          state.paused = body.paused;
          return json(state.paused ? { paused: true, noticeCode: 'paused', warnings: ['job_invalidation_deferred'] }
            : { paused: false, noticeCode: 'resumed' });
        }
        if (req.method() === 'PUT' && pathname === path + '/log-level') {
          state.debugEnabled = body.level === 'debug';
          if (state.debugEnabled) state.debugUntil = new Date(Date.now() + 900_000).toISOString();
          else delete state.debugUntil;
          return json({ debugEnabled: state.debugEnabled, debugUntil: state.debugUntil, noticeCode: 'log_' + body.level });
        }
        errors.push('Unexpected write to ' + pathname);
        return route.fulfill({ status: 405 });
      });
      await tab.goto(origin + '/admin/maintenance');
      await panel.getByText(text(/请升级 Hub/, /Upgrade the Hub/)).waitFor({ timeout: 12000 });
      check(await revoke.isDisabled() && await pause.isEnabled(), 'legacy host must lock only revocation');
      check(!await panel.getByRole('switch').count(), 'ambiguous log switch returned');
      check(await panel.locator('.settings-row').count() === (state.debugAvailable ? 3 : 2), 'wrong rows for capabilities');
      await oneDivider();
      await fits();

      state.debugAvailable = true;
      state.instanceHost = host;
      await refresh.click();
      await ready();
      await oneDivider();
      check(!await panel.locator('time, .settings-toolbar').count(), 'healthy panel has its own refresh row or timestamp');
      await fits();
      await screenshot('panel');
      await revoke.click();
      await input.waitFor();
      const cancel = button(text('取消', 'Cancel'), confirm);
      check(await cancel.evaluate(el => el === document.activeElement), 'dangerous action had focus');
      check(await confirm.locator('code').innerText() === host, 'target lost its host or port');
      check(await accept.isDisabled(), 'blank review was accepted');
      await fits();
      await screenshot('review');
      for (const value of [host.slice(0, -1), host.toUpperCase(), ' ' + host, host + ' ', new URL(origin).host]) {
        await input.fill(value);
        check(await accept.isDisabled(), 'unmatched address was accepted');
      }
      await input.dispatchEvent('compositionstart');
      await input.fill(host);
      check(await accept.isDisabled(), 'IME composition unlocked revocation');
      await input.dispatchEvent('compositionend');
      await confirm.getByRole('status').filter({ hasText: text('已匹配。', 'Exact match.') }).waitFor();
      await input.press('Enter');
      check(await accept.isEnabled() && !writes.length, 'Enter submitted the address');
      await input.press('Backspace');
      check(await accept.isDisabled(), 'editing the address retained confirmation');
      await input.press('Escape');
      await confirm.waitFor({ state: 'hidden' });
      check(await revoke.evaluate(el => el === document.activeElement), 'Escape did not return focus');
      await revoke.click();
      check(await input.inputValue() === '' && await accept.isDisabled(), 'address was remembered');
      if (builtin) {
        await confirm.locator('code').evaluate(target => {
          const range = document.createRange();
          range.selectNodeContents(target);
          const selection = window.getSelection();
          selection.removeAllRanges();
          selection.addRange(range);
        });
        await tab.keyboard.press('Control+c');
        await input.focus();
        await tab.keyboard.press('Control+v');
        check(await accept.isEnabled() && !writes.length, 'paste did not unlock safely');
      } else await input.fill(host);
      await cancel.click();
      check(!writes.length, 'cancellation wrote to the Hub');
      await review();
      await accept.focus();
      await tab.keyboard.press('Enter');
      if (builtin) {
        await button('Cancel', auth).click();
        await ready();
        check(writes.length === 1, 'cancelled authentication retried');
        await review();
        await accept.click();
        await auth.locator('input[type=password]').fill('fixture-only');
        await button('Verify', auth).click();
        await auth.waitFor({ state: 'hidden' });
      }
      await tab.getByText(text('已吊销全实例授权。', 'Grants revoked across the instance.'), { exact: true }).first().waitFor();
      await ready();
      if (builtin) {
        await review();
        await accept.click();
        await ready();
        reports.push('paste, cancelled, expired and recent builtin authentication');
      }
      check(writes.length === (builtin ? 4 : 1) && writes.every(item =>
        item.confirmed === (builtin ? undefined : '1') && item.pathname === path + '/revoke-all' &&
        JSON.stringify(item.body) === '{}'), 'incorrect revocation scope, body or request count');
      if (builtin) {
        const before = reads.length;
        await review();
        await tab.clock.fastForward(61_000);
        await confirm.waitFor({ state: 'hidden' });
        await panel.getByText(/Maintenance status expired/).waitFor();
        check(await revoke.isDisabled() && await pause.isDisabled() && await panel.getByText(/Last checked/).isVisible() &&
          reads.length === before, 'expiry did not lock stale controls or introduced a poll');
        await button('Retry').click();
        await ready();
        // A suspended tab can resume with a new wall time before any queued timer runs.
        await tab.clock.setSystemTime(new Date(await tab.evaluate(() => Date.now()) + 61_000));
        const rechecked = tab.waitForResponse(res => res.url().endsWith(path));
        await button('Enable DEBUG for 15 minutes').evaluate(el => el.click());
        await rechecked;
        await ready();
        check(writes.length === 4, 'a delayed timer allowed a stale action');
        session.sudoUntil = null;
        await review();
        await accept.click();
        await auth.waitFor();
        await tab.clock.fastForward(61_000);
        await auth.locator('input[type=password]').fill('fixture-only');
        await button('Verify', auth).click();
        await auth.waitFor({ state: 'hidden' });
        await ready();
        check(writes.length === 5, 'verification replayed an expired confirmation');
        reports.push('idle expiry, suspended timer and expiry during verification');
      }
      check(!errors.length, errors.join('\n'));
      reports.push(label);
      if (locale !== 'en' || width !== 1366) continue;

      await pause.click();
      check(!await confirm.locator('input').count() && (await confirm.innerText()).includes('cancellation requests'),
        'emergency pause must confirm impact without typing');
      await button(pauseName, confirm).click();
      await panel.getByText(/still retrying/).waitFor();
      check(!await tab.getByText('Global tool execution paused.', { exact: true }).count(), 'contradictory feedback');
      await button('Resume execution').click();
      await pause.waitFor();
      check(writes[1].body.paused === true && writes[2].body.paused === false, 'incorrect pause or resume action');
      const enable = button('Enable DEBUG for 15 minutes');
      await enable.click();
      await panel.locator('.maintenance-countdown').waitFor();
      await button('Restore INFO').click();
      await enable.waitFor();
      check(writes[3].body.level === 'debug' && writes[4].body.level === 'info', 'incorrect log requests');
      state.debugEnabled = true;
      state.debugUntil = new Date(Date.now() + 900).toISOString();
      await emit();
      await panel.locator('.maintenance-countdown').waitFor();
      state.debugEnabled = false;
      delete state.debugUntil;
      await enable.waitFor();
      check(reads.at(-1) === '1' && writes.length === 5, 'DEBUG expiry sent a write or an active read');
      reports.push('pause, resume, log levels, passive expiry');

      await review();
      state.instanceHost = 'replacement.example.test';
      await emit();
      await confirm.waitFor({ state: 'hidden' });
      await ready();
      mode = 'reauth';
      await review();
      await accept.click();
      await auth.waitFor();
      state.instanceHost = host;
      mode = 'ok';
      await button('Confirm', auth).click();
      await tab.getByText(/maintenance status changed/).first().waitFor();
      await ready();
      check(writes.length === 6, 'replayed against a different host');
      mode = 'reauth';
      await review();
      await accept.click();
      await auth.waitFor();
      mode = 'ok';
      await button('Confirm', auth).click();
      await ready();
      check(writes.length === 8 && writes[7].confirmed === '1', 'valid verification was lost');
      mode = 'reauth';
      await review();
      await accept.click();
      await auth.waitFor();
      await switchAccount('another-admin');
      await switchAccount('admin');
      mode = 'ok';
      await button('Confirm', auth).click();
      await ready();
      check(writes.length === 9, 'temporary account change retained a pending authentication');
      reports.push('host and account changes during reauthentication');

      for (const outcome of ['unknown', 'invalid', 'offline', 'timeout']) {
        mode = outcome;
        const before = writes.length;
        await review();
        if (mode === 'offline') await tab.evaluate(() => window.dispatchEvent(new Event('offline')));
        await accept.click();
        const warning = panel.getByText(/Revocation could not be confirmed/);
        await warning.waitFor();
        if (mode === 'offline') await tab.evaluate(() => window.dispatchEvent(new Event('online')));
        await emit();
        await tab.locator('.page-heading-actions button:enabled[aria-busy=false]').waitFor();
        const snapshot = mode === 'invalid' ? /Active credentials could not be checked/
          : mode === 'timeout' ? /2 active PATs and 1 active OAuth/ : /0 active PATs and 0 active OAuth/;
        await warning.filter({ hasText: snapshot }).waitFor();
        if (mode === 'timeout') {
          await tab.getByRole('tab', { name: 'General' }).click();
          await panel.waitFor({ state: 'hidden' });
          await tab.getByRole('tab', { name: 'Maintenance' }).click();
          await warning.filter({ hasText: snapshot }).waitFor();
          check(await revoke.isDisabled(), 'tab change discarded a pending revocation');
          failure = 503;
          await refresh.click();
          await panel.getByText(/Status unconfirmed/).waitFor();
          failure = 0;
          await emit();
          await panel.getByText(/Status unconfirmed/).waitFor({ state: 'hidden' });
          check(await revoke.isDisabled() && await warning.isVisible(), 'failed manual or successful automatic read unlocked');
          await switchAccount('another-admin');
          await ready();
          check(!await warning.count(), 'another account inherited an unconfirmed revocation');
          await switchAccount('admin');
          await warning.filter({ hasText: snapshot }).waitFor();
          reports.push('lock across tabs, failed refresh, background reads and account changes');
        }
        check(await revoke.isDisabled() && writes.length === before + 1, 'unconfirmed revocation was replayed');
        await refresh.click();
        await ready();
        check(!await warning.count() && writes.length === before + 1, 'refresh replayed an unknown result');
      }
      mode = 'denied';
      await review();
      await accept.click();
      await panel.getByText(/change was not applied/).waitFor();
      await ready();
      reports.push('unknown, malformed success, offline, timeout, denial');

      mode = 'hold';
      await review();
      const posted = tab.waitForRequest(req => req.url().endsWith('/maintenance/revoke-all'));
      const before = writes.length;
      await accept.evaluate(button => { button.click(); button.click(); });
      await posted;
      await panel.locator('.maintenance-danger button:disabled').waitFor();
      await tab.getByRole('tab', { name: 'General' }).click();
      check(tab.url().endsWith('/admin/maintenance') && await pause.isDisabled() && writes.length === before + 1,
        'pending revocation allowed navigation or duplicate writes');
      unblock();
      await ready();
      mode = 'ok';
      failure = 503;
      await refresh.click();
      await panel.getByText(/Status unconfirmed/).waitFor();
      check(await panel.getByText(/Last checked/).isVisible(), 'failed refresh lacks last successful read');
      check(await revoke.isDisabled() && await pause.isDisabled() && await enable.isDisabled(), 'stale status was writable');
      failure = 0;
      await button('Retry').click();
      await ready();
      await review();
      failure = 403;
      await emit();
      await confirm.waitFor({ state: 'hidden' });
      await panel.getByText(/Status unconfirmed/).waitFor();
      failure = 503;
      const unavailable = tab.waitForResponse(res => res.url().endsWith(path) && res.status() === 503);
      await button('Retry').click();
      await unavailable;
      await tab.locator('.page-heading-actions button[aria-busy=false]').waitFor();
      check(!await panel.locator('.settings-row').count(), 'denied snapshot came back after 503');
      failure = 0;
      await button('Retry').click();
      await ready();
      await review();
      session.role = 'user';
      await emit();
      await panel.waitFor({ state: 'hidden' });
      check(!await confirm.count() && writes.length === before + 1, 'lost privileges kept a live review');
      check(!errors.length, errors.join('\n'));
      reports.push('pending lock, refresh failures, permission changes');
    } finally {
      if (unblock) unblock();
      await context.close();
    }
  }
  return reports;
}
