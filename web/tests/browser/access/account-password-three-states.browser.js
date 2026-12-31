// Serve web/ with Vite and run with playwright-cli run-code --filename=tests/browser/access/account-password-three-states.browser.js
async page => {
  const origin = new URL(page.url()).origin;
  const scopeBuiltin = 'b'.repeat(43);
  const scopeProxy = 'p'.repeat(43);

  const assert = (cond, msg) => {
    if (!cond) throw new Error(msg);
  };

  async function assertZeroStoredSecret(tab, secretSubstring) {
    const leaked = await tab.evaluate(sub => {
      for (const store of [window.localStorage, window.sessionStorage]) {
        for (let i = 0; i < store.length; i++) {
          const k = store.key(i) ?? '';
          const v = store.getItem(k) ?? '';
          if (k.includes(sub) || v.includes(sub)) return true;
        }
      }
      return false;
    }, secretSubstring);
    assert(!leaked, 'Password substring must never be written to localStorage or sessionStorage');
  }

  // Scenario 1: builtin mode with existing password (expired L1 window -> inline reauth + PUT without duplicate modal; active L1 window -> direct PUT)
  {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(6000);
    let sudoUntil = null;
    let sessionRevoked = false;
    const reauthCalls = [];
    const putCalls = [];

    try {
      await tab.setViewportSize({ width: 1440, height: 900 });
      await tab.addInitScript(scope => {
        localStorage.setItem('remote-mcp.locale', 'en');
        window.EventSource = class extends EventTarget {
          static CLOSED = 2;
          readyState = 1;
          constructor() {
            super();
            queueMicrotask(() => {
              this.dispatchEvent(new MessageEvent('ready', {
                data: JSON.stringify({ authScope: scope, devices: [], pendingApprovalCount: 0, sudoUntil: null }),
              }));
              window.a2BuiltinReady = true;
            });
          }
          close() {
            this.readyState = 2;
          }
        };
      }, scopeBuiltin);

      await tab.route('**/api/**', async route => {
        const req = route.request();
        const { pathname } = new URL(req.url());
        if (pathname === '/api/session') {
          if (sessionRevoked) {
            return route.fulfill({
              status: 401,
              contentType: 'application/problem+json',
              body: JSON.stringify({ status: 401, code: 'unauthenticated' }),
            });
          }
          return route.fulfill({
            json: {
              authScope: scopeBuiltin,
              userId: 'u-builtin',
              username: 'alice',
              displayName: 'Alice',
              role: 'admin',
              authMode: 'builtin',
              authMethod: 'password',
              hasPassword: true,
              canLogout: true,
              devices: [],
              pendingApprovalCount: 0,
              sudoUntil,
            },
          });
        }
        if (pathname === '/api/account' && req.method() === 'GET') {
          return route.fulfill({
            json: {
              userId: 'u-builtin',
              username: 'alice',
              displayName: 'Alice',
              role: 'admin',
              status: 'active',
              hasPassword: true,
              oauthEnabled: true,
              sudoUntil,
              providers: [{
                id: 'one', displayName: 'Example SSO', linked: true, enabled: true, enabledForConsole: true, enabledForOAuth: true,
              }],
              identities: [{
                providerId: 'one', issuer: 'https://id.example', subject: '1', displayName: 'Alice', email: 'alice@example.com',
                createdAt: '2026-12-01T00:00:00Z',
              }],
            },
          });
        }
        if (pathname === '/api/grants' && req.method() === 'GET') return route.fulfill({ json: { grants: [] } });
        if (pathname === '/api/tokens' && req.method() === 'GET') {
          return route.fulfill({ json: { tokens: [], devices: [], toolGroups: [] } });
        }
        if (pathname === '/api/account/reauth/password' && req.method() === 'POST') {
          const body = req.postDataJSON();
          reauthCalls.push(body);
          if (body.password !== 'old-secret-pass-123') {
            return route.fulfill({
              status: 403,
              contentType: 'application/problem+json',
              body: JSON.stringify({ status: 403, code: 'invalid_credentials' }),
            });
          }
          sudoUntil = new Date(Date.now() + 10 * 60 * 1000).toISOString();
          return route.fulfill({ json: { sudoUntil } });
        }
        if (pathname === '/api/account/password' && req.method() === 'PUT') {
          const body = req.postDataJSON();
          putCalls.push({ body, confirmHeader: req.headers()['x-console-reauth-confirm'] });
          if (!sudoUntil) {
            return route.fulfill({
              status: 403,
              contentType: 'application/problem+json',
              body: JSON.stringify({
                status: 403,
                code: 'reauth_required',
                reauth: { mode: 'builtin', hasPassword: true },
              }),
            });
          }
          if (body.currentPassword !== 'old-secret-pass-123') {
            return route.fulfill({
              status: 403,
              contentType: 'application/problem+json',
              body: JSON.stringify({ status: 403, code: 'invalid_credentials' }),
            });
          }
          sessionRevoked = true;
          return route.fulfill({ json: { ok: true, noticeCode: 'password_updated' } });
        }
        return route.fulfill({ status: 404, json: { code: 'not_found' } });
      });

      await tab.route('**/auth/login**', route => route.fulfill({ status: 200, contentType: 'text/html', body: '<h1>Sign In</h1>' }));

      await tab.goto(`${origin}/account`);
      await tab.waitForFunction(() => window.a2BuiltinReady);
      await tab.getByText('Access tokens (PATs)', { exact: true }).waitFor();
      const heading = tab.getByRole('heading', { name: 'Account settings', exact: true });
      const before = await heading.boundingBox();
      await tab.getByRole('tab', { name: /OIDC Identities/ }).click();
      const identities = tab.getByRole('table', { name: 'OIDC Identities' });
      await identities.waitFor();
      assert((await heading.boundingBox()).x === before.x, 'Identity tab shifted the page title');
      const layout = () => identities.evaluate(table => getComputedStyle(table).display);
      assert(await layout() === 'table', 'Desktop identity list must use table columns');
      await tab.setViewportSize({ width: 1024, height: 768 });
      assert(await layout() === 'table', 'Identity list collapsed too early on a narrow desktop');
      await tab.setViewportSize({ width: 390, height: 844 });
      assert(await layout() === 'grid', 'Phone identity rows must collapse');
      const unlink = identities.getByRole('button', { name: 'Unlink', exact: true });
      assert(await unlink.evaluate(button => {
        const row = button.closest('tr');
        const rect = row.getBoundingClientRect(), action = button.getBoundingClientRect();
        return action.right <= rect.right && Math.abs(action.top + action.height / 2 - rect.top - rect.height / 2) < 2;
      }), 'Phone identity actions should be centered at the row end');
      await tab.setViewportSize({ width: 1440, height: 900 });
      await tab.getByRole('tab', { name: 'Security' }).click();
      await tab.getByRole('button', { name: 'Change password', exact: true }).click();

      const modal = tab.getByRole('dialog', { name: 'Change password', exact: true });
      await modal.waitFor();
      assert((await modal.locator('input[name="currentPassword"]').count()) === 1, 'Expected currentPassword field');
      assert((await modal.locator('input[name="password"]').count()) === 1, 'Expected new password field');
      assert((await modal.locator('input[name="confirm"]').count()) === 1, 'Expected confirm field');
      assert((await modal.locator('input[name="username"]').count()) === 0, 'Must not show username field when username exists');

      // Local mismatch & byte-length checks before any network requests.
      const save = modal.getByRole('button', { name: 'Save password', exact: true });
      assert(await save.isDisabled(), 'Empty password form must not submit');
      await modal.locator('input[name="currentPassword"]').fill('old-secret-pass-123');
      await modal.locator('input[name="password"]').fill('new-secret-pass-456');
      assert(await save.isDisabled(), 'Unconfirmed password must not submit');
      await modal.locator('input[name="confirm"]').fill('mismatch-pass-456');
      await save.click();
      await modal.getByText('Passwords do not match.').waitFor();
      assert(reauthCalls.length === 0 && putCalls.length === 0, 'Mismatch must not send network requests');

      await modal.locator('input[name="password"]').fill('short-pass');
      await modal.locator('input[name="confirm"]').fill('short-pass');
      await save.click();
      await modal.getByRole('alert').filter({ hasText: /^The password must be 12–1024 bytes\.$/ }).waitFor();
      assert(reauthCalls.length === 0 && putCalls.length === 0, 'Short password must not send network requests');

      // Wrong currentPassword with expired L1 window fails inline without opening generic ReauthHost dialog.
      await modal.locator('input[name="currentPassword"]').fill('wrong-old-pass-000');
      await modal.locator('input[name="password"]').fill('new-secret-pass-456');
      await modal.locator('input[name="confirm"]').fill('new-secret-pass-456');
      await save.click();
      await modal.getByText('Invalid username or password.').waitFor();
      assert((await tab.getByRole('dialog', { name: 'Verify your identity' }).count()) === 0, 'Must not open duplicate generic password modal');
      assert(reauthCalls.length === 1 && putCalls.length === 0, 'Failed pre-reauth must stop before PUT');

      // Correct currentPassword runs reauth/password + PUT with single password field and signs out builtin session.
      await modal.locator('input[name="currentPassword"]').fill('old-secret-pass-123');
      await save.click();
      await tab.waitForFunction(() => window.location.pathname.startsWith('/auth/login'));

      assert(reauthCalls.length === 2, `Expected 2 reauth calls total, got ${reauthCalls.length}`);
      assert(putCalls.length === 1, `Expected 1 PUT call, got ${putCalls.length}`);
      assert(
        Object.keys(putCalls[0].body).sort().join(',') === 'currentPassword,password'
          && putCalls[0].body.currentPassword === 'old-secret-pass-123'
          && putCalls[0].body.password === 'new-secret-pass-456',
        `Unexpected PUT payload: ${JSON.stringify(putCalls[0].body)}`,
      );
      await assertZeroStoredSecret(tab, 'secret-pass');
    } finally {
      await tab.close();
    }
  }

  // Scenario 2: proxy_header mode across all 3 credential states + explicit X-Console-Reauth-Confirm: 1 + DOM unmount on close
  {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(6000);
    let username = '';
    let hasPassword = false;
    const putCalls = [];
    let reauthCalls = 0;

    try {
      await tab.setViewportSize({ width: 1280, height: 800 });
      await tab.addInitScript(scope => {
        localStorage.setItem('remote-mcp.locale', 'en');
        window.EventSource = class extends EventTarget {
          static CLOSED = 2;
          readyState = 1;
          constructor() {
            super();
            queueMicrotask(() => {
              this.dispatchEvent(new MessageEvent('ready', {
                data: JSON.stringify({ authScope: scope, devices: [], pendingApprovalCount: 0, sudoUntil: null }),
              }));
              window.a2ProxyReady = true;
            });
          }
          close() {
            this.readyState = 2;
          }
        };
      }, scopeProxy);

      await tab.route('**/api/**', async route => {
        const req = route.request();
        const { pathname } = new URL(req.url());
        if (pathname === '/api/session') {
          return route.fulfill({
            json: {
              authScope: scopeProxy,
              userId: 'u-proxy',
              username,
              displayName: 'Cara Proxy',
              role: 'user',
              authMode: 'proxy_header',
              authMethod: 'proxy_header',
              hasPassword,
              canLogout: false,
              devices: [],
              pendingApprovalCount: 0,
              sudoUntil: null,
            },
          });
        }
        if (pathname === '/api/account' && req.method() === 'GET') {
          return route.fulfill({
            json: {
              userId: 'u-proxy',
              username,
              displayName: 'Cara Proxy',
              role: 'user',
              status: 'active',
              hasPassword,
              oauthEnabled: true,
              sudoUntil: null,
              providers: [],
              identities: [],
            },
          });
        }
        if (pathname === '/api/grants' && req.method() === 'GET') return route.fulfill({ json: { grants: [] } });
        if (pathname === '/api/tokens' && req.method() === 'GET') {
          return route.fulfill({ json: { tokens: [], devices: [], toolGroups: [] } });
        }
        if (pathname === '/api/account/reauth/password') {
          reauthCalls++;
          return route.fulfill({ status: 404 });
        }
        if (pathname === '/api/account/password' && req.method() === 'PUT') {
          const confirmHeader = req.headers()['x-console-reauth-confirm'];
          const body = req.postDataJSON();
          putCalls.push({ body, confirmHeader });
          if (confirmHeader !== '1') {
            return route.fulfill({
              status: 403,
              contentType: 'application/problem+json',
              body: JSON.stringify({ status: 403, code: 'reauth_required', reauth: { mode: 'proxy_header' } }),
            });
          }
          if (!username && body.username) username = body.username;
          hasPassword = true;
          return route.fulfill({ json: { ok: true, noticeCode: 'password_updated' } });
        }
        if (pathname === '/api/account/password' && req.method() === 'DELETE') {
          hasPassword = false;
          return route.fulfill({ json: { ok: true, noticeCode: 'password_cleared' } });
        }
        return route.fulfill({ status: 404, json: { code: 'not_found' } });
      });

      await tab.goto(`${origin}/account`);
      await tab.waitForFunction(() => window.a2ProxyReady);

      // Branch 3: no username, no password -> 3 fields (username, password, confirm) -> {username, password}
      await tab.getByRole('button', { name: 'Set password', exact: true }).click();
      let modal = tab.getByRole('dialog', { name: 'Set password', exact: true });
      await modal.waitFor();
      assert((await modal.locator('input[name="username"]').count()) === 1, 'Branch 3 requires username field');
      assert((await modal.locator('input[name="currentPassword"]').count()) === 0, 'Branch 3 must omit currentPassword');
      await modal.locator('input[name="username"]').fill('cara_local');
      await modal.locator('input[name="password"]').fill('proxy-first-pass-123');
      await modal.locator('input[name="confirm"]').fill('proxy-first-pass-123');
      await modal.getByRole('button', { name: 'Save password', exact: true }).click();
      await modal.waitFor({ state: 'hidden' });

      assert(putCalls.length === 1 && putCalls[0].confirmHeader === '1', 'Proxy PUT must carry X-Console-Reauth-Confirm: 1');
      assert(
        Object.keys(putCalls[0].body).sort().join(',') === 'password,username'
          && putCalls[0].body.username === 'cara_local',
        `Branch 3 payload mismatch: ${JSON.stringify(putCalls[0].body)}`,
      );
      assert((await tab.locator('input[type="password"]').count()) === 0, 'Closed modal must unmount password inputs');

      // Branch 1: has username + has password -> 3 fields (currentPassword, password, confirm) -> {currentPassword, password}
      await tab.getByRole('button', { name: 'Change password', exact: true }).click();
      modal = tab.getByRole('dialog', { name: 'Change password', exact: true });
      await modal.waitFor();
      assert((await modal.locator('input[name="currentPassword"]').count()) === 1, 'Branch 1 requires currentPassword');
      assert((await modal.locator('input[name="username"]').count()) === 0, 'Branch 1 must omit username');
      await modal.locator('input[name="currentPassword"]').fill('proxy-first-pass-123');
      await modal.locator('input[name="password"]').fill('proxy-second-pass-456');
      await modal.locator('input[name="confirm"]').fill('proxy-second-pass-456');
      await modal.getByRole('button', { name: 'Save password', exact: true }).click();
      await modal.waitFor({ state: 'hidden' });

      assert(putCalls.length === 2 && putCalls[1].confirmHeader === '1', 'Branch 1 proxy PUT must carry X-Console-Reauth-Confirm: 1');
      assert(
        Object.keys(putCalls[1].body).sort().join(',') === 'currentPassword,password'
          && putCalls[1].body.currentPassword === 'proxy-first-pass-123',
        `Branch 1 payload mismatch: ${JSON.stringify(putCalls[1].body)}`,
      );

      // Clear password -> transitions to Branch 2 (has username, no password) -> 2 fields (password, confirm) -> {password}
      await tab.getByRole('button', { name: 'More password actions', exact: true }).click();
      await tab.getByRole('button', { name: 'Clear password', exact: true }).click();
      await tab.getByRole('alertdialog').getByRole('button', { name: 'Confirm', exact: true }).click();
      await tab.getByRole('button', { name: 'Set password', exact: true }).waitFor();

      await tab.getByRole('button', { name: 'Set password', exact: true }).click();
      modal = tab.getByRole('dialog', { name: 'Set password', exact: true });
      await modal.waitFor();
      assert((await modal.locator('input[name="username"]').count()) === 0, 'Branch 2 must omit username');
      assert((await modal.locator('input[name="currentPassword"]').count()) === 0, 'Branch 2 must omit currentPassword');
      assert((await modal.locator('input[name="password"]').count()) === 1, 'Branch 2 requires password');
      assert((await modal.locator('input[name="confirm"]').count()) === 1, 'Branch 2 requires confirm');
      await modal.locator('input[name="password"]').fill('proxy-third-pass-789');
      await modal.locator('input[name="confirm"]').fill('proxy-third-pass-789');
      await modal.getByRole('button', { name: 'Save password', exact: true }).click();
      await modal.waitFor({ state: 'hidden' });

      assert(putCalls.length === 3 && putCalls[2].confirmHeader === '1', 'Branch 2 proxy PUT must carry X-Console-Reauth-Confirm: 1');
      assert(
        Object.keys(putCalls[2].body).join(',') === 'password'
          && putCalls[2].body.password === 'proxy-third-pass-789',
        `Branch 2 payload mismatch: ${JSON.stringify(putCalls[2].body)}`,
      );
      assert(reauthCalls === 0, 'Proxy mode must never invoke builtin /api/account/reauth/password');
      await assertZeroStoredSecret(tab, 'proxy-');
    } finally {
      await tab.close();
    }
  }

  return 'Verified responsive OIDC identities, three-state account password updates and inline reauthentication';
}
