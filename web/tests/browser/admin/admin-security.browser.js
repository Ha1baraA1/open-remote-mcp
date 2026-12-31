// Serve the Console with Vite, then run playwright-cli run-code --filename=tests/browser/admin/admin-security.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const check = (condition, message) => { if (!condition) throw new Error(message); };
  const passed = [];
  for (const theme of ['light', 'dark']) {
    for (const [width, height] of [[1366, 768], [390, 844]]) {
      const tab = await page.context().newPage();
      const errors = [], writes = [], previews = [];
      tab.on('pageerror', error => errors.push(error.message));
      tab.setDefaultTimeout(5000);
      const session = {
        authScope: 's'.repeat(43), userId: 'me', username: 'me', displayName: 'Manager', role: 'admin',
        authMode: 'builtin', authMethod: 'password', hasPassword: true, canLogout: true, devices: [],
        pendingApprovalCount: 0, sudoUntil: null,
      };
      const users = [{ userId: 'me', username: 'me', displayName: 'Manager', proxyUsername: 'proxy-me', role: 'admin', status: 'active' }];
      const settings = {
        allowSelfRegistration: false, selfRegistrationAvailable: true, agentReleaseConfigured: true, agentReleaseUrl: '',
        approvalDefaults: { syncHumanTimeoutSeconds: 60, asyncHumanTimeoutSeconds: 900 }, approvalDefaultsRevision: 'd1',
        executionRetention: { retentionDays: 14, maxRetainedJobs: 500 }, executionRetentionRevision: 'r1',
        outputRedactionRevision: 'o1',
        outputRedaction: { enabled: false, phones: true, publicIPs: false, privateIPs: false, exceptions: [], rules: [] },
      };
      const maintenance = { paused: false, debugAvailable: true, debugEnabled: false, instanceHost: 'console.example.test:8443' };
      let maintenanceError = 0;
      let usersError = 0;
      const expiresAt = '2099-01-01T00:00:00Z';
      const link = id => 'https://hub.example.test/auth/reset-password?token=' + id + '-synthetic';
      const button = (name, scope = tab) => scope.getByRole('button', { name, exact: true });
      const row = name => tab.getByRole('row').filter({ hasText: name });
      const field = name => tab.locator('[name="' + name + '"]');
      const confirm = tab.getByRole('alertdialog');
      const maintenanceTab = tab.getByRole('tab', { name: 'Maintenance', exact: true });
      const generalTab = tab.getByRole('tab', { name: 'General', exact: true });
      const edit = group => tab.locator('#' + group + '-title-toggle[aria-expanded=false]').click();
      async function navigate(path) {
        if (width < 980) await button('More').click();
        await tab.locator('a.nav-link[href="/admin/' + path + '"]').click();
      }
      const fits = async () => check(await tab.evaluate(() => document.documentElement.scrollWidth <= innerWidth &&
        [...document.querySelectorAll('[data-page-scroll], .modal-body')].every(el => el.scrollWidth <= el.clientWidth + 1)),
      'Horizontal overflow on ' + tab.url() + ' at ' + width);
      async function checkLink(name, purpose, id) {
        const dialog = tab.getByRole('dialog', { name: purpose });
        await dialog.getByText('Recipient account is ' + name + ' (' + id + ')', { exact: true }).waitFor();
        check(await dialog.locator('time').getAttribute('datetime') === expiresAt, 'Missing link expiry');
        await button('Copy', dialog).click();
        await tab.waitForFunction(expected => window.copied === expected, link(id));
        await fits();
        await tab.keyboard.press('Escape');
        await dialog.waitFor({ state: 'detached' });
        check(!await tab.getByText(link(id)).count(), 'Link remained visible after dismissal');
      }
      try {
        await tab.setViewportSize({ width, height });
        await tab.emulateMedia({ reducedMotion: 'reduce' });
        await tab.addInitScript(theme => {
          localStorage.setItem('remote-mcp.locale', 'en');
          localStorage.setItem('remote-mcp.theme', theme);
          localStorage.setItem('remote-mcp.admin-users.view', 'compact');
          Object.defineProperty(navigator, 'clipboard', { value: { writeText: async text => { window.copied = text; } } });
          window.EventSource = class extends EventTarget {
            constructor() {
              super();
              window.resync = () => this.dispatchEvent(new MessageEvent('resync', { data: '{}' }));
              queueMicrotask(() => this.dispatchEvent(new MessageEvent('ready', {
                data: JSON.stringify({ authScope: 's'.repeat(43), pendingApprovalCount: 0, devices: [], sudoUntil: null }),
              })));
            }
            close() {}
          };
        }, theme);
        await tab.route('**/api/**', route => {
          const req = route.request();
          const { pathname } = new URL(req.url());
          const json = data => route.fulfill({ json: data });
          if (req.method() === 'GET') {
            if (pathname === '/api/session') return json(session);
            if (pathname === '/api/admin/users') return usersError ? route.fulfill({ status: usersError }) : json({ users });
            if (pathname === '/api/admin/settings') return json(settings);
            if (pathname === '/api/admin/maintenance') return maintenanceError ? route.fulfill({ status: maintenanceError }) : json(maintenance);
            return route.fulfill({ status: 404 });
          }
          const body = req.postDataJSON();
          if (pathname === '/api/admin/settings/preview-redaction') {
            previews.push(body);
            return json({ preview: 'masked sample' });
          }
          writes.push({ pathname, body, confirmed: req.headers()['x-console-reauth-confirm'] });
          if (pathname === '/api/admin/users') {
            const user = { ...body, role: 'user', userId: 'usr_' + body.username, status: 'active', proxyUsername: 'proxy-' + body.username };
            users.push(user);
            return json({ user, resetLink: link(user.username), expiresAt });
          }
          if (pathname.startsWith('/api/admin/users/')) {
            const userId = pathname.split('/')[4];
            const user = users.find(user => user.userId === userId);
            if (pathname.endsWith('/reset-link')) return json({ userId, resetLink: link(user.username), expiresAt });
            Object.assign(user, body);
            return json({ ok: true });
          }
          if (pathname === '/api/admin/settings') {
            const key = Object.keys(body).find(name => name !== 'expectedRevision');
            const revision = key + 'Revision';
            if (body.expectedRevision !== settings[revision]) return route.fulfill({ status: 409 });
            settings[key] = body[key];
            if (revision in settings) settings[revision] += 'x';
            // Cleanup failures do not change the response contract. A PATCH only confirms the saved policy.
            return json(settings);
          }
          if (pathname.endsWith('/maintenance/paused')) {
            maintenance.paused = body.paused;
            return json({ paused: true, noticeCode: 'paused', warnings: ['job_invalidation_deferred'] });
          }
          if (pathname.endsWith('/maintenance/revoke-all')) return json({ ok: true, noticeCode: 'revoke_all' });
          errors.push('Unexpected write to ' + pathname);
          return route.fulfill({ status: 405 });
        });

        await tab.goto(origin + '/admin/maintenance');
        await navigate('users');
        await button('Create user').waitFor();
        check(await tab.locator('html').getAttribute('data-theme') === theme, 'Wrong theme');
        await button('Create user').click();
        await field('username').fill('unsaved');
        await tab.goBack();
        await button('Cancel', confirm).click();
        check(await field('username').inputValue() === 'unsaved', 'Back lost the new account draft');
        await tab.goBack();
        await button('Discard changes', confirm).click();
        await tab.waitForURL(origin + '/admin/maintenance');
        await button('Pause globally').waitFor();
        await navigate('users');
        for (const [name, id] of [['Alice', 'alice'], ['Bob', 'bob']]) {
          await button('Create user').click();
          const create = tab.getByRole('dialog', { name: 'Create user' });
          await field('username').fill(id);
          await field('displayName').fill(name);
          await button('Create user', create).click();
          await checkLink(name, 'Activate account and set password', id);
        }
        await button('Create user').click();
        await button('Cancel', tab.getByRole('dialog')).click();
        check(!await tab.getByText(/synthetic/).count(), 'A previous link resurfaced');
        await button('Issue reset link', row('Alice')).click();
        await button('Cancel', confirm).click();
        check(writes.length === 2, 'Canceled reset issued a link');
        await button('Issue reset link', row('Bob')).click();
        await button('Issue reset link', confirm).click();
        await checkLink('Bob', 'Password reset link', 'bob');
        check(await button('Make user', row('Manager')).isDisabled() && await button('Disable', row('Manager')).isDisabled(),
          'An administrator could demote or disable their own account');
        await button('Make admin', row('Alice')).click();
        check((await confirm.innerText()).includes('Alice (alice) from User to Admin'), 'Promotion omitted the account or roles');
        check(!(await confirm.innerText()).includes('usr_alice'), 'Promotion showed an internal ID');
        await button('Make admin', confirm).click();
        await button('Make user', row('Alice')).click();
        check((await confirm.innerText()).includes('Alice (alice) from Admin to User'), 'Demotion omitted the account or roles');
        await button('Cancel', confirm).click();
        check(users[1].role === 'admin' && writes.length === 4, 'Canceled demotion was submitted');
        await button('Make user', row('Alice')).click();
        await button('Make user', confirm).click();
        await button('Make admin', row('Alice')).waitFor();
        check(users[1].role === 'user' && writes.at(-1).body.role === 'user', 'Wrong demotion target');
        await fits();
        await button('Issue reset link', row('Alice')).click();
        await button('Issue reset link', confirm).click();
        const resetDialog = tab.getByRole('dialog', { name: 'Password reset link' });
        await resetDialog.waitFor();
        usersError = 403;
        await tab.evaluate(() => window.resync());
        await resetDialog.waitFor({ state: 'hidden' });
        check(!await row('Alice').count() && !await tab.getByText(link('alice')).count(), 'Revoked access left a reset link or user row');
        usersError = 0;

        session.authMode = session.authMethod = 'proxy_header';
        await tab.reload();
        await button('Create user').click();
        check(await tab.getByRole('dialog').locator('input').first().getAttribute('name') === 'proxyUsername',
          'The required proxy username must come first');
        await tab.keyboard.press('Escape');
        await button('Edit binding', row('Alice')).click();
        const binding = field('proxyUsername');
        await binding.fill('new-login');
        await tab.getByRole('searchbox').fill('bob');
        await row('Alice').waitFor({ state: 'hidden' });
        await tab.getByRole('searchbox').clear();
        if (width > 1000) {
          await button('Card view').click();
          await button('Compact list').click();
        }
        await navigate('settings');
        await button('Cancel', confirm).click();
        await confirm.waitFor({ state: 'hidden' });
        check(await binding.inputValue() === 'new-login', 'Filter or view change lost the binding draft');
        await binding.focus();
        await binding.press('Enter');
        const message = await confirm.innerText();
        check(['Alice', 'proxy-alice', 'new-login', 'sign in'].every(text => message.includes(text)), 'Missing binding impact in ' + message);
        await button('Cancel', confirm).click();
        check(await binding.inputValue() === 'new-login' && !writes.some(item => item.pathname.endsWith('/proxy-username')),
          'Cancel lost or submitted the draft');
        await binding.press('Enter');
        await button('Confirm change', confirm).click();
        await binding.waitFor({ state: 'detached' });
        check(writes.at(-1).confirmed === '1' && users[1].proxyUsername === 'new-login', 'Wrong binding or confirmation');
        await button('Edit binding', row('Bob')).click();
        await binding.fill('discard-login');
        await navigate('settings');
        await button('Discard changes', confirm).click();
        await maintenanceTab.click();
        await tab.waitForURL(origin + '/admin/maintenance');
        await button('Pause globally').waitFor();
        check(users[2].proxyUsername === 'proxy-bob', 'Leaving the editor saved a discarded binding');
        await fits();

        session.authMode = 'builtin';
        session.authMethod = 'password';
        await tab.goto(origin + '/admin/settings');
        const source = field('agentReleaseUrl');
        const days = field('retentionDays');
        const jobs = field('maxRetainedJobs');
        await edit('release-source');
        await source.fill('https://example.test/releases/');
        await edit('approval-defaults');
        await field('syncHumanTimeoutSeconds').fill('40');
        await edit('execution-retention');
        await days.fill('7');
        await maintenanceTab.click();
        await button('Pause globally').waitFor();
        check(!await confirm.count() && !await days.isVisible(), 'Changing tabs exposed the editor or discarded it');
        await navigate('users');
        await button('Cancel', confirm).click();
        await confirm.waitFor({ state: 'hidden' });
        await generalTab.click();
        await days.waitFor();
        check(await source.inputValue() === 'https://example.test/releases/' && await days.inputValue() === '7',
          'Canceling navigation lost another group’s draft');
        await button('Cancel', tab.locator('.setting-form')).click();
        check(!await source.count() && await days.inputValue() === '7', 'Source cancel touched another setting');
        await button('Save timeouts').click();
        const shortening = await confirm.innerText();
        check(['60 s', '40 s', 'inherit', 'sooner', 'expiry'].every(word => shortening.includes(word)), 'Timeout review omitted the impact');
        await button('Cancel', confirm).click();
        check(!writes.some(item => 'approvalDefaults' in item.body) && await field('syncHumanTimeoutSeconds').inputValue() === '40',
          'Canceled approval change was written or lost');
        await button('Save timeouts').click();
        await button('Save timeouts', confirm).click();
        await tab.getByText('Settings saved.', { exact: true }).first().waitFor();
        check(writes.at(-1).body.expectedRevision === 'd1' && !('executionRetention' in writes.at(-1).body) &&
          await days.inputValue() === '7', 'Saving timeouts committed or reset the retention draft');
        for (const [nextDays, nextJobs] of [[7, 500], [14, 150], [18, 150]]) {
          await days.fill(String(nextDays));
          await jobs.fill(String(nextJobs));
          await button('Save retention').click();
          const text = await confirm.innerText();
          check(text.includes('cannot be recovered') && (nextDays === 14 || text.includes('from 14 days to ' + nextDays)) &&
            (nextJobs === 500 || text.includes('from 500 to ' + nextJobs)), 'Incorrect scope or values in retention review');
          await button('Cancel', confirm).click();
          check(!writes.some(item => 'executionRetention' in item.body), 'Canceled cleanup changed retention');
        }
        await button('Save retention').click();
        await button('Save retention', confirm).click();
        await tab.getByText('Retention policy saved.', { exact: true }).first().waitFor();
        check(writes.at(-1).body.expectedRevision === 'r1' && settings.executionRetention.maxRetainedJobs === 150,
          'Retention save omitted the revision or used the wrong draft');
        await edit('execution-retention');
        await jobs.fill('300');
        await button('Save retention').click();
        await jobs.waitFor({ state: 'detached' });
        check(settings.executionRetention.maxRetainedJobs === 300, 'Relaxing the limit unnecessarily required cleanup review');
        await edit('execution-retention');
        await days.fill('5');
        settings.executionRetentionRevision = 'other-admin';
        settings.executionRetention.retentionDays = 21;
        await button('Save retention').click();
        await button('Save retention', confirm).click();
        await button('Discard draft and reload').click();
        await tab.waitForFunction(() => document.querySelector('[name="retentionDays"]').value === '21');
        const baseline = tab.getByRole('switch', { name: 'Enable global baseline' });
        await edit('redaction');
        await baseline.click();
        const saveBaseline = button('Save global baseline');
        check(await saveBaseline.evaluate(el => {
          const bounds = el.getBoundingClientRect();
          return bounds.top > 0 && bounds.bottom <= innerHeight;
        }), 'Draft actions are off screen at the redaction switch');
        await button('Preview draft').click();
        await button('Preview redaction').click();
        await tab.locator('.output-redaction textarea[readonly]').filter({ visible: true }).waitFor();
        await tab.waitForFunction(() => document.querySelector('.output-redaction textarea[readonly]').value === 'masked sample');
        check(previews.length === 1 && previews[0].outputRedaction.enabled && !settings.outputRedaction.enabled,
          'Preview persisted the draft or used the saved baseline');
        await button('Cancel', tab.locator('.redaction-footer')).click();
        await tab.getByRole('switch', { name: 'Allow self-registration' }).click();
        await tab.getByRole('switch', { name: 'Allow self-registration', checked: true }).waitFor();
        check(!('expectedRevision' in writes.at(-1).body), 'Immediate registration switch sent a revision');
        settings.selfRegistrationAvailable = false;
        session.authMode = session.authMethod = 'proxy_header';
        await tab.reload();
        await tab.locator('section').filter({ hasText: 'Self-registration' }).getByText(/Unavailable in this authentication mode/).waitFor();
        await fits();

        await edit('redaction');
        await baseline.click();
        await maintenanceTab.click();
        await navigate('users');
        await button('Discard changes', confirm).click();
        await button('Create user').waitFor();
        await navigate('settings');
        await maintenanceTab.click();
        await tab.waitForURL(origin + '/admin/maintenance');
        check(!settings.outputRedaction.enabled, 'Leaving the settings page saved an uncommitted draft');
        const revoke = button('Revoke all grants instance-wide');
        const refresh = button('Refresh');
        await revoke.click();
        const impact = await confirm.innerText();
        check(['entire instance', 'PATs', 'OAuth', 'Pending approvals', 'queued jobs', 'running jobs', 'cannot be undone']
          .every(item => impact.includes(item)), 'Incomplete instance-wide revocation warning');
        check(await button('Cancel', confirm).evaluate(el => document.activeElement === el), 'Dangerous action had initial focus');
        await button('Cancel', confirm).click();
        check(!writes.some(item => item.pathname.endsWith('revoke-all')), 'Cancel revoked grants');
        await revoke.click();
        await confirm.getByRole('textbox').fill(maintenance.instanceHost);
        await button('Revoke all grants instance-wide', confirm).click();
        await tab.getByText('Grants revoked across the instance.').first().waitFor();
        check(writes.at(-1).confirmed === '1', 'Missing proxy confirmation');
        maintenanceError = 503;
        await refresh.click();
        await tab.getByText(/Status unconfirmed/).waitFor();
        const enableDebug = button('Enable DEBUG for 15 minutes');
        check(await revoke.isDisabled() && await button('Pause globally').isDisabled() && await enableDebug.isDisabled(),
          'A stale maintenance screen still allows writes');
        maintenanceError = 0;
        maintenance.paused = true;
        await button('Retry').click();
        await button('Resume execution').waitFor();
        await tab.getByText(/will not retry automatically/).waitFor();
        maintenance.paused = false;
        await tab.evaluate(() => window.resync());
        await button('Pause globally').click();
        await confirm.waitFor();
        maintenance.paused = true;
        await tab.evaluate(() => window.resync());
        await confirm.waitFor({ state: 'hidden' });
        await button('Resume execution').waitFor();
        check(!writes.some(item => item.pathname.endsWith('/maintenance/paused')), 'An obsolete pause review was submitted');
        maintenance.paused = false;
        await tab.evaluate(() => window.resync());
        await button('Pause globally').click();
        await button('Pause globally', confirm).click();
        await tab.locator('.notice-warning').filter({ hasText: 'Global tool execution paused.' }).getByText(/still retrying/).waitFor();
        check(!await tab.getByText('Global tool execution paused.', { exact: true }).count(), 'Separate success contradicts the retry warning');
        maintenance.debugEnabled = true;
        maintenance.debugUntil = new Date(Date.now() + 650).toISOString();
        await tab.evaluate(() => window.resync());
        await button('Restore INFO').waitFor();
        maintenance.debugEnabled = false;
        await enableDebug.waitFor();
        await fits();
        await revoke.click();
        await confirm.waitFor();
        maintenanceError = 403;
        await tab.evaluate(() => window.resync());
        await tab.getByText(/Status unconfirmed/).waitFor();
        check(!await revoke.count() && !await confirm.count() && !await enableDebug.count(),
          'Revoked access left maintenance data or confirmation controls visible');
        maintenanceError = 503;
        const retry = button('Retry');
        const unavailable = tab.waitForResponse(res => res.url().endsWith('/api/admin/maintenance') && res.status() === 503);
        await retry.click();
        await unavailable;
        await tab.waitForFunction(() => document.querySelector('.page-heading-actions button[aria-busy="false"]'));
        check(!await revoke.count() && !await enableDebug.count(),
          'A transient failure after access denial restored the earlier privileged snapshot');
        check(!errors.length, errors.join('\n'));
        passed.push(theme + ' ' + width + 'x' + height);
      } finally {
        await tab.close();
      }
    }
  }
  return passed;
}
