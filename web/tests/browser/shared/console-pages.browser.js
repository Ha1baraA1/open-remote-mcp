// Serve web/ with Vite and use playwright-cli run-code --filename=tests/browser/shared/console-pages.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const authScope = 'b'.repeat(43);
  const session = {
    authScope,
    userId: 'u-admin',
    username: 'admin',
    displayName: 'Admin',
    role: 'admin',
    authMode: 'proxy_header',
    authMethod: 'proxy_header',
    hasPassword: false,
    canLogout: false,
    devices: [
      { id: 'pc1', online: true },
      { id: 'pc2', online: true },
    ],
    pendingApprovalCount: 0,
    sudoUntil: null,
  };

  let delayDeviceMetadata = null;
  let delayTest = null;
  let grants = [
    {
      id: 'grant-drift-1',
      ownerUserId: 'u-admin',
      ownerDisplayName: 'Admin',
      email: 'admin@example.test',
      issuedAt: '2026-12-01T00:00:00Z',
      lastUsedAt: '2026-12-15T00:00:00Z',
      expiresAt: '2026-12-30T00:00:00Z',
      absoluteExpiresAt: '2027-06-01T00:00:00Z',
      refreshable: true,
      scopeRevision: 'srev_grant_drift_1',
      deviceScope: { mode: 'all', devices: {} },
      client: {
        id: 'claude-desktop',
        name: 'Claude Desktop',
        static: false,
        authMethod: 'none',
        redirectUris: ['http://127.0.0.1:4321/callback'],
        grantTypes: ['authorization_code', 'refresh_token'],
      },
    },
  ];
  let grantPutCalls = 0;

  const scopes = [
    { id: '*', name: 'Global' },
    { id: 'pc1', name: 'pc1', generation: 'gen-1' },
    { id: 'pc2', name: 'pc2', generation: 'gen-2' },
  ];
  let delayPolicies;
  const policyWrites = [];

  const oidcProviders = [
    {
      providerId: 'sso',
      displayName: 'Corporate SSO',
      issuer: 'https://auth.example.test',
      clientId: 'mcp-hub',
      clientSecretEnv: 'OIDC_SECRET',
      scopes: ['openid', 'profile'],
      groupsClaim: 'groups',
      usernameClaim: 'preferred_username',
      allowedGroups: [],
      allowedEmails: [],
      enabled: true,
      enabledForConsole: true,
      enabledForOAuth: true,
      allowSignup: false,
      configVersion: 1,
      redirectUris: ['https://console.example.test/auth/oidc/sso/callback'],
      etag: '"v1"',
    },
  ];

  const assert = (cond, msg) => {
    if (!cond) throw new Error(msg);
  };

  const tab = await page.context().newPage();
  tab.setDefaultTimeout(5000);
  try {
    await tab.setViewportSize({ width: 1280, height: 800 });
    await tab.addInitScript(summary => {
      localStorage.setItem('remote-mcp.locale', 'en');
      window.EventSource = class extends EventTarget {
        static CLOSED = 2;
        readyState = 1;
        constructor() {
          super();
          window.emitConsoleEvent = (name, payload = {}) => {
            this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(payload) }));
          };
          queueMicrotask(() => {
            window.emitConsoleEvent('ready', summary);
          });
        }
        close() {
          this.readyState = 2;
        }
      };
    }, { authScope, devices: session.devices, pendingApprovalCount: 0, sudoUntil: null });

    await tab.route('**/api/**', async route => {
      const req = route.request();
      const { pathname } = new URL(req.url());
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/policies') {
        if (delayPolicies) await delayPolicies.promise;
        const approvalDefaults = { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 };
        const inherited = { mode: 'allow', ...approvalDefaults };
        return route.fulfill({ json: { scopes, approvalDefaults, approvalUpstream: { configured: false, model: '' }, groups: [{
          id: 'files', name: 'File Tools',
          tools: ['read_file', 'write_file'].map(name => ({
            name, cells: scopes.map(({ id: scope }) => ({
              scope, revision: 'rev-' + scope, explicit: { mode: '', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
              inherited, effective: inherited, agentDisabled: false, agentAsk: false,
            })),
          })),
        }] } });
      }
      if (pathname.startsWith('/api/policies/')) {
        policyWrites.push({ pathname, method: req.method(), generation: req.headers()['if-match'] });
        return route.fulfill({ status: 204 });
      }
      if (pathname === '/api/grants' && req.method() === 'GET') {
        return route.fulfill({
          json: {
            mcpUrl: `${origin}/mcp`,
            grants,
            devices: [
              { id: 'pc1', description: 'Host 1', enabled: true, mcpVisible: true },
              { id: 'pc2', description: 'Host 2', enabled: true, mcpVisible: true },
            ],
          },
        });
      }
      if (pathname === '/api/grants/grant-drift-1/device-scope' && req.method() === 'PUT') {
        grantPutCalls++;
        return route.fulfill({ json: { ok: true, noticeCode: 'grant_scope_updated', scopeRevision: 'srev_grant_drift_saved' } });
      }
      if (pathname === '/api/admin/users') {
        return route.fulfill({ json: { users: [
          { userId: 'u-bob', displayName: 'Bob Dev', username: 'bob', proxyUsername: 'bob', role: 'user', status: 'active' },
          { userId: 'u-sue', displayName: 'Sue', username: 'sue', proxyUsername: 'sue', role: 'user', status: 'active' },
        ] } });
      }
      if (pathname === '/api/admin/audit/jobs') {
        return route.fulfill({
          json: {
            page: 1, total: 1, jobs: [
              {
                mode: 'async',
                id: 'job_99',
                ownerUserId: 'u-bob',
                ownerDisplayName: 'Bob Dev',
                deviceId: 'bob-pc',
                toolName: 'run_command',
                grantId: 'pat:pat_alpha',
                clientId: 'pat:pat_alpha',
                clientName: 'Bob CLI',
                status: 'failed',
                createdAt: '2026-12-15T10:00:00Z',
                timeoutSeconds: 60,
                exitCode: 2,
                errorCode: 'nonzero_exit',
              },
            ],
          },
        });
      }
      if (pathname === '/api/admin/audit/approvals') {
        const approval = {
          deviceId: 'bob-pc', mode: 'async', toolName: 'read_file', onTimeout: 'deny',
          clientId: 'client', clientName: 'Client', expiresAt: '2030-12-30T12:34:56Z',
        };
        return route.fulfill({ json: { approvals: [
          { ...approval, id: 'pending-remote', ownerUserId: 'u-bob', ownerDisplayName: 'Bob Dev' },
          { ...approval, id: 'pending-other', ownerUserId: 'u-sue', ownerDisplayName: 'Sue' },
        ] } });
      }
      if (pathname === '/api/admin/audit/tokens') {
        return route.fulfill({ json: { tokens: [
          { id: 'pat_alpha', grantId: 'pat:pat_alpha', ownerUserId: 'u-sue', ownerDisplayName: 'Sue', name: 'Sue CLI' },
          { id: 'pat_alpha', grantId: 'pat:pat_alpha', ownerUserId: 'u-bob', ownerDisplayName: 'Bob Dev', name: 'Bob CLI' },
        ] } });
      }
      if (pathname === '/api/admin/audit/devices') {
        if (delayDeviceMetadata) await delayDeviceMetadata.promise;
        return route.fulfill({
          json: {
            devices: [
              {
                id: 'bob-pc',
                ownerUserId: 'u-bob',
                ownerDisplayName: 'Bob Dev',
                enabled: true,
                platform: 'linux',
                online: true,
                createdAt: '2026-12-10T00:00:00Z',
                updatedAt: '2026-12-15T00:00:00Z',
              },
            ],
          },
        });
      }
      if (pathname === '/api/account') return route.fulfill({ json: { ...session, providers: [], identities: [], oauthEnabled: false } });
      if (pathname === '/api/admin/oidc-providers' && req.method() === 'GET') {
        return route.fulfill({ json: { providers: oidcProviders, canEncryptSecrets: true } });
      }
      if (pathname === '/api/admin/oidc-providers/sso/test' && req.method() === 'POST') {
        if (delayTest) await delayTest.promise;
        return route.fulfill({ json: { ok: true } });
      }
      return route.fulfill({ status: 404, json: { code: 'not_found' } });
    });

    // Choose a single device before editing. Scope and grouped changes stay explicit at each width.
    await tab.goto(origin + '/policies');
    const viewPolicies = tab.getByRole('button', { name: 'View policies for pc2', exact: true });
    await viewPolicies.waitFor();
    assert(!await tab.locator('select[name="mode"]').count(), 'Device list exposed policy controls');
    for (const width of [390, 768, 1024, 1280]) {
      await tab.setViewportSize({ width, height: 800 });
      const toolbar = tab.locator('.policy-toolbar');
      assert(await toolbar.evaluate(bar => bar.scrollWidth <= bar.clientWidth), 'Policy toolbar overflowed at ' + width);
    }
    await tab.getByRole('searchbox', { name: 'Filter devices' }).fill('pc2');
    await viewPolicies.click();
    const groupBatch = tab.locator('[data-policy-group="files"] .policy-batch');
    await groupBatch.waitFor();
    const toolSearch = tab.getByPlaceholder('Filter tools…');
    await toolSearch.fill('read_file');
    await tab.getByText('Filtered subset shown').waitFor();
    assert(!await groupBatch.count(), 'Filtered group allowed changes to hidden tools');
    await toolSearch.fill('');
    const stageRead = async () => {
      await tab.getByRole('button', { name: 'Edit pc2 · read_file' }).click();
      await tab.locator('.policy-editor select[name="mode"]').selectOption('deny');
      await tab.getByRole('button', { name: 'Stage changes' }).click();
    };
    await stageRead();
    const draft = tab.locator('[data-policy-draft-dock]');
    await draft.getByRole('button', { name: 'Review changes (1)' }).click();
    assert(policyWrites.length === 0 && new URL(tab.url()).searchParams.get('device') === 'pc2',
      'Staging a change must preserve its device without writing');
    await tab.getByRole('dialog').getByRole('button', { name: 'Save changes (1)' }).click();
    await tab.locator('.toast-success').getByText(/Saved 1 policy/).waitFor();
    assert(policyWrites.length === 1 && policyWrites[0].pathname === '/api/policies/pc2'
      && policyWrites[0].method === 'PATCH' && policyWrites[0].generation === '"gen-2"', 'Wrong policy target or generation');
    await tab.goto(origin + '/policies?device=pc2');
    await stageRead();
    await draft.waitFor();
    scopes.pop();
    await tab.getByRole('button', { name: 'Refresh', exact: true }).click();
    const unavailable = tab.locator('[data-policy-target-unavailable]');
    await unavailable.waitFor();
    const controls = tab.locator('[data-policy-matrix], .policy-toolbar, .policy-editor');
    assert(!await controls.count() && !await draft.count() && new URL(tab.url()).searchParams.get('device') === 'pc2',
      'Lost device exposed other devices or retained a stale draft');

    delayPolicies = Promise.withResolvers();
    try {
      await tab.goto(origin + '/policies?device=pc2', { waitUntil: 'domcontentloaded' });
      await tab.getByText('Loading policies…', { exact: true }).waitFor();
      assert(!await controls.count(), 'Unresolved deep link allowed editing other devices');
    } finally {
      delayPolicies.resolve();
    }
    await unavailable.waitFor();
    assert(!await controls.count() && policyWrites.length === 1, 'Missing device exposed controls or submitted a draft');

    // Background scope drift blocks stale grant writes.
    await tab.goto(`${origin}/grants`);
    await tab.getByRole('button', { name: 'Details', exact: true }).click();
    const drawer = tab.getByRole('dialog', { name: 'Claude Desktop', exact: true });
    await drawer.waitFor();
    await drawer.getByRole('button', { name: 'Edit', exact: true }).click();
    await drawer.locator('input[type="radio"][value="selected"]').click();
    grants = [
      {
        ...grants[0],
        scopeRevision: 'srev_grant_drift_2',
        deviceScope: { mode: 'selected', devices: { pc1: { visibility: 'inherit' } } },
      },
    ];
    await tab.evaluate(() => window.emitConsoleEvent('grants'));
    await drawer.getByText(/device scope changed while you were editing/).waitFor();
    assert(await drawer.getByRole('button', { name: 'Save', exact: true }).isDisabled(), 'Drifted grant scope draft must disable Save');
    assert(grantPutCalls === 0, 'Drifted grant scope must not issue PUT');
    await drawer.getByRole('button', { name: 'Cancel', exact: true }).click();
    await drawer.getByRole('button', { name: 'Dismiss', exact: true }).click();
    await drawer.waitFor({ state: 'hidden' });

    // Cold links must work without ever opening Devices. Missing metadata means plain text.
    for (const kind of ['jobs', 'approvals']) {
      delayDeviceMetadata = Promise.withResolvers();
      await tab.goto(origin + '/admin/audit?kind=' + kind);
      const auditTable = tab.locator('#admin-audit-panel table');
      await auditTable.getByText('bob-pc', { exact: true }).first().waitFor();
      const configLinks = auditTable.locator('a[href$="/config"]');
      assert(await configLinks.count() === 0, 'An unknown device became a configuration link');
      delayDeviceMetadata.resolve();
      await configLinks.first().waitFor();
      assert(await configLinks.count() === 1, 'Mismatched owner received a link');
      assert(await configLinks.first().getAttribute('href') === '/admin/audit/devices/bob-pc/config',
        'Remote configuration link did not resolve after loading metadata');
      if (kind === 'jobs') {
        const details = auditTable.locator('.admin-audit-extra');
        const metadata = tab.getByRole('dialog', { name: 'Execution details' });
        await auditTable.getByRole('button', { name: 'Execution details' }).click();
        const identifiers = metadata.locator('.audit-identifiers > summary');
        await identifiers.waitFor();
        assert(!await metadata.getByText('job_99', { exact: true }).isVisible(), 'Raw job ID was shown before expansion');
        await identifiers.click();
        await metadata.getByText('job_99', { exact: true }).waitFor();
        await metadata.getByText('pat:pat_alpha', { exact: true }).waitFor();
        await metadata.getByRole('button', { name: 'Dismiss' }).click();
        await metadata.waitFor({ state: 'hidden' });

        // Reuse the loaded job. Identical token and grant IDs must still match the owner.
        await tab.getByRole('tab', { name: 'Access tokens' }).click();
        await auditTable.getByRole('row', { name: /Sue CLI/ }).getByRole('button').click();
        await details.locator('.audit-identifiers > summary').click();
        await details.getByText('u-sue', { exact: true }).waitFor();
        assert(!await details.getByText(/Matching async jobs/).count(), 'Another owner’s job was linked to Sue’s token');
        await auditTable.getByRole('row', { name: /Bob CLI/ }).getByRole('button').click();
        await details.locator('.audit-identifiers > summary').click();
        await details.getByText('u-bob', { exact: true }).waitFor();
        await details.getByText('Matching async jobs · 1', { exact: true }).waitFor();
        await details.getByRole('button', { name: 'View all async jobs for this user' }).waitFor();
      }
    }

    await tab.goto(origin + '/admin/oidc-providers');
    await tab.getByRole('button', { name: 'Edit', exact: true }).click();
    const editor = tab.locator('dialog[aria-labelledby="oidc-editor-title"]');
    await editor.waitFor();
    const save = editor.getByRole('button', { name: 'Save', exact: true });
    const clientId = editor.locator('input[name="clientId"]');
    const issuer = editor.locator('input[name="issuer"]');
    const secret = editor.locator('input[name="clientSecret"]');
    const secretEnv = editor.locator('input[name="clientSecretEnv"]');
    assert(await save.isDisabled(), 'Unchanged OIDC provider allowed a save');
    assert(!await editor.locator('input[name="providerId"]').isEditable(), 'Existing provider ID became editable');
    await clientId.fill('updated');
    assert(await save.isEnabled(), 'Changed OIDC provider cannot be saved');
    await clientId.fill('   ');
    assert(await save.isDisabled(), 'Empty client ID allowed a save');
    await clientId.fill(oidcProviders[0].clientId);
    assert(await save.isDisabled(), 'Restoring the client ID left a dirty draft');
    await secret.fill('test-only');
    await issuer.fill('https://other.example.test');
    assert(!await secret.inputValue() && await save.isDisabled(), 'Secret followed a changed issuer origin');
    await secretEnv.fill('OTHER_SECRET');
    assert(await save.isEnabled(), 'New issuer credential did not enable Save');
    await issuer.fill(oidcProviders[0].issuer);
    assert(!await secretEnv.inputValue() && await save.isDisabled(), 'Restored issuer kept a credential or dirty state');
    const testButton = editor.getByRole('button', { name: 'Test connection', exact: true });
    delayTest = Promise.withResolvers();
    await testButton.click();
    await editor.locator('form[inert][aria-busy="true"]').waitFor();
    // Autofill can change a value after submission even while keyboard input is blocked.
    await clientId.evaluate(input => {
      input.setRangeText('-autofilled', input.value.length, input.value.length);
      input.dispatchEvent(new InputEvent('input', { bubbles: true }));
    });
    delayTest.resolve();
    await editor.locator('form:not([inert])').waitFor();
    const testSuccess = editor.getByText(/Provider metadata retrieved/);
    assert(await testSuccess.count() === 0, 'Stale test success applied to a newer edit');
    await testButton.click();
    await testSuccess.waitFor();
    await clientId.fill('mcp-hub-v2');
    await testSuccess.waitFor({ state: 'detached' });
    await editor.getByRole('button', { name: 'Cancel', exact: true }).click();
    await tab.getByRole('alertdialog').locator('button').last().click();
    await editor.waitFor({ state: 'hidden' });

    return 'Policy target safety, grant drift, audit owner isolation and OIDC controls passed';
  } finally {
    await tab.close();
  }
}
