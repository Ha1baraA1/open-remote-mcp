// Serve web/ with REMOTE_MCP_PREVIEW=0 npm run dev
// playwright-cli run-code --filename=tests/browser/shared/scope-redaction-concurrency.browser.js
async rootPage => {
  const origin = new URL(rootPage.url()).origin;
  const authScope = 's'.repeat(43);
  const errors = [];

  const check = (cond, msg) => {
    if (!cond) throw new Error(msg);
  };

  const devicesList = [
    {
      id: 'pc1',
      generation: 'gen-1',
      description: 'Primary workstation',
      platform: 'linux',
      workspace: '/home/pc1',
      shell: '/bin/zsh',
      enabled: true,
      online: true,
      mcpVisible: true,
      hasContext: false,
      canRead: true,
      canEdit: true,
      canQueue: true,
      requiresOnline: false,
      configStatus: 'applied',
      redactionMode: 'inherited',
      offlineSince: null,
    },
    {
      id: 'pc2',
      generation: 'gen-2',
      description: 'Build server',
      platform: 'linux',
      workspace: '/home/pc2',
      shell: '/bin/bash',
      enabled: true,
      online: true,
      mcpVisible: true,
      hasContext: false,
      canRead: true,
      canEdit: true,
      canQueue: true,
      requiresOnline: false,
      configStatus: 'applied',
      redactionMode: 'inherited',
      offlineSince: null,
    },
    {
      id: 'nas',
      generation: 'gen-3',
      description: 'Storage host',
      platform: 'linux',
      workspace: '/srv/nas',
      shell: '/bin/sh',
      enabled: true,
      online: true,
      mcpVisible: false,
      hasContext: false,
      canRead: true,
      canEdit: true,
      canQueue: true,
      requiresOnline: false,
      configStatus: 'applied',
      redactionMode: 'inherited',
      offlineSince: null,
    },
  ];

  const scopeDevices = devicesList.map(({ id, description, enabled, mcpVisible }) => ({
    id,
    description,
    enabled,
    mcpVisible,
  }));

  let grantSeq = 1;
  let grants = [
    {
      id: 'grant-1',
      ownerUserId: 'u-admin',
      ownerDisplayName: 'Admin',
      email: 'admin@example.test',
      issuedAt: '2026-12-01T00:00:00Z',
      lastUsedAt: '2026-12-15T00:00:00Z',
      expiresAt: '2027-01-15T00:00:00Z',
      absoluteExpiresAt: '2027-06-01T00:00:00Z',
      refreshable: true,
      scopeRevision: `srev_grant_${grantSeq}`,
      deviceScope: {
        mode: 'selected',
        devices: { pc1: { visibility: 'inherit' } },
      },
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

  let patSeq = 1;
  let patItems = [
    {
      id: 'pat-1',
      grantId: 'grant-pat-1',
      name: 'CI Runner',
      ownerDisplayName: 'Admin',
      ownerUserId: 'u-admin',
      scopeRevision: `srev_pat_${patSeq}`,
      deviceScope: { mode: 'all', devices: {} },
      allowedTools: [],
      createdAt: '2026-12-01T00:00:00Z',
      expiresAt: '2027-06-01T00:00:00Z',
      expired: false,
    },
  ];

  let globalRedactionSeq = 1;
  let allowSelfRegistration = false;
  let globalRedaction = {
    enabled: true,
    phones: true,
    publicIPs: false,
    privateIPs: false,
    exceptions: [],
    rules: [{ name: 'Corp ID', pattern: 'CORP-[0-9]{4}', exceptions: [] }],
  };

  let deviceRedactionSeq = 1;
  let pc1Generation = 'gen-1';
  let replaceOnSave = false;
  let deviceRedaction = {
    enabled: false,
    phones: false,
    publicIPs: false,
    privateIPs: false,
    exceptions: [],
    rules: [],
  };

  const currentDeviceRevision = () => `rrev_dev_${pc1Generation}_g${globalRedactionSeq}_d${deviceRedactionSeq}`;
  const currentGlobalRevision = () => `rrev_global_${globalRedactionSeq}`;
  const currentBaselineSummary = () => ({
    enabled: globalRedaction.enabled,
    phones: globalRedaction.phones,
    publicIPs: globalRedaction.publicIPs,
    privateIPs: globalRedaction.privateIPs,
    ruleCount: globalRedaction.rules.length,
  });

  const grantWrites = [];
  const patWrites = [];
  const deviceRedactionWrites = [];
  const adminSettingsWrites = [];

  async function makeTab() {
    const tab = await rootPage.context().newPage();
    tab.setDefaultTimeout(5000);
    tab.on('pageerror', err => errors.push(err.message));

    await tab.setViewportSize({ width: 1280, height: 840 });
    await tab.emulateMedia({ reducedMotion: 'reduce' });
    await tab.addInitScript(scope => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.devices.view', 'cards');
      // Isolate BroadcastChannel per tab when testing stale cross-client races before explicit reload/SSE.
      window.BroadcastChannel = class {
        postMessage() {}
        close() {}
      };
      window.EventSource = class extends EventTarget {
        static CLOSED = 2;
        readyState = 1;
        constructor() {
          super();
          window.emitA3SSE = (name, payload = {}) => {
            this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(payload) }));
          };
          queueMicrotask(() => {
            window.emitA3SSE('ready', {
              authScope: scope,
              devices: [
                { id: 'pc1', online: true },
                { id: 'pc2', online: true },
                { id: 'nas', online: true },
              ],
              pendingApprovalCount: 0,
              sudoUntil: null,
            });
            window.a3EventsReady = true;
          });
        }
        close() {
          this.readyState = 2;
        }
      };
    }, authScope);

    await tab.route('**/api/**', async route => {
      const req = route.request();
      const { pathname } = new URL(req.url());
      const method = req.method();

      if (pathname === '/api/session') {
        return route.fulfill({
          json: {
            authScope,
            userId: 'u-admin',
            username: 'admin',
            displayName: 'Admin',
            role: 'admin',
            authMode: 'proxy_header',
            authMethod: 'proxy_header',
            hasPassword: false,
            canLogout: false,
            mcpUrl: `${origin}/mcp`,
            devices: devicesList.map(d => ({ id: d.id, online: d.online })),
            pendingApprovalCount: 0,
            sudoUntil: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
          },
        });
      }
      if (pathname === '/api/session/probe' || pathname === '/api/events') {
        return route.fulfill({ status: 204 });
      }
      if (pathname === '/api/devices' && method === 'GET') {
        return route.fulfill({
          json: {
            devices: devicesList.map(d => (d.id === 'pc1' ? { ...d, generation: pc1Generation } : d)),
            hasGlobalContext: false,
            updatesConfigured: false,
            installerDownloadAvailable: false,
          },
        });
      }
      if (pathname === '/api/grants' && method === 'GET') {
        return route.fulfill({
          json: {
            mcpUrl: `${origin}/mcp`,
            grants,
            devices: scopeDevices,
          },
        });
      }
      if (pathname === '/api/grants/grant-1/device-scope' && method === 'PUT') {
        const body = req.postDataJSON();
        grantWrites.push(body);
        if (!body.expectedScopeRevision) {
          return route.fulfill({
            status: 400,
            contentType: 'application/problem+json',
            body: JSON.stringify({ status: 400, code: 'invalid_request' }),
          });
        }
        if (body.expectedScopeRevision !== grants[0].scopeRevision) {
          return route.fulfill({
            status: 409,
            contentType: 'application/problem+json',
            body: JSON.stringify({ status: 409, code: 'device_scope_conflict' }),
          });
        }
        grantSeq++;
        const nextRev = `srev_grant_${grantSeq}`;
        grants = [{ ...grants[0], deviceScope: body.deviceScope, scopeRevision: nextRev }];
        return route.fulfill({
          json: { ok: true, noticeCode: 'grant_scope_updated', scopeRevision: nextRev },
        });
      }
      if (pathname === '/api/tokens' && method === 'GET') {
        return route.fulfill({
          json: {
            tokens: patItems,
            devices: scopeDevices,
            toolGroups: [],
          },
        });
      }
      if (pathname === '/api/tokens/pat-1/device-scope' && method === 'PUT') {
        const body = req.postDataJSON();
        patWrites.push(body);
        if (!body.expectedScopeRevision) {
          return route.fulfill({
            status: 400,
            contentType: 'application/problem+json',
            body: JSON.stringify({ status: 400, code: 'invalid_request' }),
          });
        }
        if (body.expectedScopeRevision !== patItems[0].scopeRevision) {
          return route.fulfill({
            status: 409,
            contentType: 'application/problem+json',
            body: JSON.stringify({ status: 409, code: 'device_scope_conflict' }),
          });
        }
        patSeq++;
        const nextRev = `srev_pat_${patSeq}`;
        patItems = [{ ...patItems[0], deviceScope: body.deviceScope, scopeRevision: nextRev }];
        return route.fulfill({
          json: { ok: true, noticeCode: 'access_token_scope_updated', scopeRevision: nextRev },
        });
      }
      if (pathname === '/api/admin/settings' && method === 'GET') {
        return route.fulfill({
          json: {
            allowSelfRegistration,
            selfRegistrationAvailable: true,
            agentReleaseUrl: '',
            agentReleaseConfigured: false,
            approvalDefaults: { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 },
            approvalDefaultsRevision: 'defaults1',
            executionRetention: { retentionDays: 7, maxRetainedJobs: 500 },
            executionRetentionRevision: 'ret1',
            outputRedaction: globalRedaction,
            outputRedactionRevision: currentGlobalRevision(),
          },
        });
      }
      if (pathname === '/api/admin/settings' && method === 'PATCH') {
        const body = req.postDataJSON();
        adminSettingsWrites.push(body);
        if ('outputRedaction' in body) {
          if (!body.expectedRevision) {
            return route.fulfill({
              status: 400,
              contentType: 'application/problem+json',
              body: JSON.stringify({ status: 400, code: 'invalid_request' }),
            });
          }
          if (body.expectedRevision !== currentGlobalRevision()) {
            return route.fulfill({
              status: 409,
              contentType: 'application/problem+json',
              body: JSON.stringify({ status: 409, code: 'output_redaction_conflict' }),
            });
          }
          globalRedaction = body.outputRedaction;
          globalRedactionSeq++;
        } else if ('allowSelfRegistration' in body) {
          if ('expectedRevision' in body) {
            return route.fulfill({
              status: 400,
              contentType: 'application/problem+json',
              body: JSON.stringify({ status: 400, code: 'invalid_request' }),
            });
          }
          allowSelfRegistration = Boolean(body.allowSelfRegistration);
        }
        return route.fulfill({
          json: {
            allowSelfRegistration,
            selfRegistrationAvailable: true,
            agentReleaseUrl: '',
            agentReleaseConfigured: false,
            approvalDefaults: { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 },
            approvalDefaultsRevision: 'defaults1',
            executionRetention: { retentionDays: 7, maxRetainedJobs: 500 },
            executionRetentionRevision: 'ret1',
            outputRedaction: globalRedaction,
            outputRedactionRevision: currentGlobalRevision(),
          },
        });
      }
      if (pathname === '/api/devices/pc1/output-redaction' && method === 'GET') {
        return route.fulfill({
          json: {
            outputRedaction: deviceRedaction,
            baseline: currentBaselineSummary(),
            revision: currentDeviceRevision(),
          },
        });
      }
      if (pathname === '/api/devices/pc1/output-redaction/preview' && method === 'POST') {
        const body = req.postDataJSON();
        return route.fulfill({
          json: {
            baselinePreview: `[baseline:${globalRedactionSeq}] ${body.sample}`,
            preview: `[combined:${globalRedactionSeq}] ${body.sample}`,
            revision: currentDeviceRevision(),
          },
        });
      }
      if (pathname === '/api/devices/pc1/output-redaction' && method === 'PUT') {
        const ifMatch = req.headers()['if-match'] ?? '';
        const body = req.postDataJSON();
        deviceRedactionWrites.push({ ifMatch, body });
        // Replace at commit so a background inventory poll cannot preempt the 412.
        if (replaceOnSave) pc1Generation = 'gen-replaced';
        if (ifMatch !== `"${pc1Generation}"`) {
          return route.fulfill({
            status: 412,
            contentType: 'application/problem+json',
            body: JSON.stringify({ status: 412, code: 'device_changed' }),
          });
        }
        if (!body.expectedRevision) {
          return route.fulfill({
            status: 400,
            contentType: 'application/problem+json',
            body: JSON.stringify({ status: 400, code: 'invalid_request' }),
          });
        }
        if (body.expectedRevision !== currentDeviceRevision()) {
          return route.fulfill({
            status: 409,
            contentType: 'application/problem+json',
            body: JSON.stringify({ status: 409, code: 'output_redaction_conflict' }),
          });
        }
        deviceRedaction = body.outputRedaction;
        deviceRedactionSeq++;
        return route.fulfill({
          json: {
            outputRedaction: deviceRedaction,
            baseline: currentBaselineSummary(),
            revision: currentDeviceRevision(),
          },
        });
      }
      return route.fulfill({ status: 404, json: { code: 'not_found' } });
    });

    return tab;
  }

  const tabA = await makeTab();
  const tabB = await makeTab();

  try {
    // =========================================================================
    // 1. Dual-tab concurrent editing of the same OAuth Grant device scope
    // =========================================================================
    await Promise.all([tabA.goto(`${origin}/grants`), tabB.goto(`${origin}/grants`)]);
    await Promise.all([
      tabA.waitForFunction(() => window.a3EventsReady),
      tabB.waitForFunction(() => window.a3EventsReady),
    ]);

    await tabA.getByRole('button', { name: 'Details', exact: true }).click();
    await tabB.getByRole('button', { name: 'Details', exact: true }).click();
    const drawerA = tabA.getByRole('dialog', { name: 'Claude Desktop', exact: true });
    const drawerB = tabB.getByRole('dialog', { name: 'Claude Desktop', exact: true });
    await Promise.all([drawerA.waitFor(), drawerB.waitFor()]);

    await drawerA.getByRole('button', { name: 'Edit', exact: true }).click();
    await drawerB.getByRole('button', { name: 'Edit', exact: true }).click();

    // Tab B adds pc2 and commits first (srev_grant_1 -> srev_grant_2).
    await drawerB.locator('[data-scope-device="pc2"] input[type="checkbox"]').check();
    await drawerB.getByRole('button', { name: 'Save', exact: true }).click();
    await tabB.waitForFunction(() => !document.querySelector('dialog.modal--drawer .device-scope-editor'));
    check(grantWrites.length === 1, `Expected 1 grant write after Tab B save, got ${grantWrites.length}`);
    check(grantWrites[0].expectedScopeRevision === 'srev_grant_1', `Tab B expectedScopeRevision mismatch: ${grantWrites[0].expectedScopeRevision}`);

    // Tab A modifies its stale baseline (uncheck pc1, check nas) and attempts Save -> 409 conflict.
    const pc1CheckA = drawerA.locator('[data-scope-device="pc1"] input[type="checkbox"]');
    const pc2CheckA = drawerA.locator('[data-scope-device="pc2"] input[type="checkbox"]');
    const nasCheckA = drawerA.locator('[data-scope-device="nas"] input[type="checkbox"]');
    await pc1CheckA.uncheck();
    await nasCheckA.check();
    await drawerA.getByRole('button', { name: 'Save', exact: true }).click();

    await drawerA.locator('[data-scope-conflict]').waitFor();
    check(grantWrites.length === 2, `Expected zero silent replay after 409 (total 2 PUTs), got ${grantWrites.length}`);
    check(grantWrites[1].expectedScopeRevision === 'srev_grant_1', 'Tab A must send pinned srev_grant_1');
    // Draft in Tab A must be preserved (pc1 unchecked, pc2 unchecked, nas checked) and Save disabled!
    check(!(await pc1CheckA.isChecked()) && !(await pc2CheckA.isChecked()) && await nasCheckA.isChecked(),
      'Tab A draft was overwritten on 409 conflict instead of preserved');
    check(await drawerA.getByRole('button', { name: 'Save', exact: true }).isDisabled(),
      'Tab A Save button must remain disabled while conflict is unresolved');

    // Explicit Reload and review loads server baseline { pc1, pc2 } at srev_grant_2.
    await drawerA.getByRole('button', { name: 'Reload and review', exact: true }).click();
    await drawerA.locator('[data-scope-conflict]').waitFor({ state: 'detached' });
    check(await pc1CheckA.isChecked() && await pc2CheckA.isChecked() && !(await nasCheckA.isChecked()),
      'Reload and review did not load committed server baseline { pc1, pc2 }');

    // Tab A now consciously adds nas on top of { pc1, pc2 } and saves cleanly with srev_grant_2.
    await nasCheckA.check();
    await drawerA.getByRole('button', { name: 'Save', exact: true }).click();
    await drawerA.locator('.device-scope-editor').waitFor({ state: 'detached' });
    check(grantWrites.length === 3 && grantWrites[2].expectedScopeRevision === 'srev_grant_2',
      `Expected clean post-reload save with srev_grant_2, got ${JSON.stringify(grantWrites[2])}`);
    await drawerA.getByRole('button', { name: 'Dismiss', exact: true }).click();
    await drawerA.waitFor({ state: 'hidden' });

    // =========================================================================
    // 2. PAT rotation invalidating an open scope editor (dirty 409 + untouched auto-close)
    // =========================================================================
    await tabA.goto(`${origin}/tokens`);
    await tabA.getByRole('button', { name: 'Details', exact: true }).click();
    await tabA.getByRole('button', { name: 'Edit device scope', exact: true }).click();
    const tokenDrawer = tabA.getByRole('dialog', { name: 'Edit device scope: CI Runner', exact: true });
    await tokenDrawer.waitFor();

    // Dirty edit in TokenScopeDrawer (switch mode from 'all' to 'selected')
    const selectedRadio = tokenDrawer.locator('input[type="radio"][value="selected"]');
    await selectedRadio.click();
    check(await selectedRadio.isChecked(), 'Selected devices mode should be checked in draft');

    // PAT rotates on server (grant-pat-1 -> grant-pat-2, srev_pat_1 -> srev_pat_2) before Save
    patSeq++;
    patItems = [
      {
        ...patItems[0],
        grantId: 'grant-pat-2',
        scopeRevision: `srev_pat_${patSeq}`,
      },
    ];

    await tokenDrawer.getByRole('button', { name: 'Save', exact: true }).click();
    await tokenDrawer.locator('[data-scope-conflict]').waitFor();
    check(patWrites.length === 1 && patWrites[0].expectedScopeRevision === 'srev_pat_1',
      `Expected single PAT PUT with srev_pat_1 and zero auto-replay, got ${JSON.stringify(patWrites)}`);
    check(await selectedRadio.isChecked(), 'TokenScopeDrawer must preserve dirty draft on 409 after PAT rotation');
    check(await tokenDrawer.getByRole('button', { name: 'Save', exact: true }).isDisabled(),
      'TokenScopeDrawer Save must be disabled on 409 conflict');

    // Reload and review updates baseline to rotated PAT (grant-pat-2, srev_pat_2), allowing reviewed save
    await tokenDrawer.getByRole('button', { name: 'Reload and review', exact: true }).click();
    await tokenDrawer.locator('[data-scope-conflict]').waitFor({ state: 'detached' });
    check(await tokenDrawer.isVisible() && !await selectedRadio.isChecked(),
      'Explicit reload must keep the PAT editor open and restore the server scope');
    check(patWrites.length === 1 && await tokenDrawer.getByRole('button', { name: 'Save', exact: true }).isDisabled(),
      'Reloading a rotated PAT must require a fresh edit before saving');
    await selectedRadio.click();
    await tokenDrawer.getByRole('button', { name: 'Save', exact: true }).click();
    await tokenDrawer.waitFor({ state: 'hidden' });
    check(patWrites.length === 2 && patWrites[1].expectedScopeRevision === 'srev_pat_2',
      `Expected reviewed PAT save with srev_pat_2, got ${JSON.stringify(patWrites[1])}`);

    // Reopen TokenScopeDrawer untouched; when PAT rotates via SSE, stale drawer closes automatically
    await tabA.getByRole('button', { name: 'Edit device scope', exact: true }).click();
    await tokenDrawer.waitFor();
    patSeq++;
    patItems = [
      {
        ...patItems[0],
        grantId: 'grant-pat-3',
        scopeRevision: `srev_pat_${patSeq}`,
      },
    ];
    await tabA.evaluate(() => window.emitA3SSE('tokens', {}));
    await tokenDrawer.waitFor({ state: 'hidden' });
    await tabA.getByText(/access token was rotated/i).waitFor();

    // =========================================================================
    // 3. Admin updates global output-redaction baseline while device redaction editor is open
    // =========================================================================
    await Promise.all([tabA.goto(`${origin}/devices`), tabB.goto(`${origin}/admin/settings`)]);
    await tabA.locator('#device-pc1').waitFor();
    await tabB.getByRole('heading', { name: 'MCP tool output redaction', exact: true }).waitFor();

    // Verify non-redaction PATCH /api/admin/settings omits expectedRevision, while outputRedaction PATCH includes it.
    await tabB.getByRole('switch', { name: 'Allow self-registration', exact: true }).click();
    await tabB.getByRole('switch', { name: 'Allow self-registration', exact: true, checked: true }).waitFor();
    check(adminSettingsWrites.length === 1 && !('expectedRevision' in adminSettingsWrites[0]),
      `Non-redaction settings PATCH must omit expectedRevision: ${JSON.stringify(adminSettingsWrites[0])}`);

    // Tab A opens DeviceRedactionDialog for pc1 (captures rrev_dev_gen-1_g1_d1)
    await tabA.locator('button[data-device-menu="pc1"]').click();
    await tabA.locator('.menu-popover[data-device-menu="pc1"]').getByRole('button', { name: 'Output redaction', exact: true }).click();
    const redactionModal = tabA.getByRole('dialog', { name: /MCP tool output redaction · pc1/i });
    await redactionModal.waitFor();
    check(!(await redactionModal.locator('.redaction-inherited').innerText()).includes('Public IPs'),
      'Initial inherited baseline should not include Public IPs yet');

    // Tab A enables device rules and adds custom rule draft DEV-[0-9]{4}
    await redactionModal.getByRole('switch', { name: 'Enable device rules', exact: true }).click();
    await redactionModal.getByRole('button', { name: 'Add rule', exact: true }).click();
    const ruleNameInput = redactionModal.getByLabel('Rule name (optional)');
    const rulePatternInput = redactionModal.getByLabel('Go regular expression');
    await ruleNameInput.fill('Device ticket');
    await rulePatternInput.fill('DEV-[0-9]{4}');

    // Tab B (admin) enables Public IPs in global baseline and saves -> globalRedactionSeq advances to 2
    await tabB.locator('[aria-labelledby=redaction-title] .settings-summary > button').click();
    await tabB.getByRole('button', { name: 'Edit protection', exact: true }).click();
    await tabB.getByRole('checkbox', { name: 'Public IPs', exact: true }).check();
    await tabB.getByRole('button', { name: 'Save global baseline', exact: true }).click();
    await tabB.waitForFunction(() => !document.querySelector('.output-redaction button.primary:not([disabled])'));
    check(adminSettingsWrites.length === 2 && adminSettingsWrites[1].expectedRevision === 'rrev_global_1',
      `Admin redaction PATCH must send expectedRevision rrev_global_1: ${JSON.stringify(adminSettingsWrites[1])}`);

    // Tab A saves device rules -> hits 409 output_redaction_conflict because global baseline changed
    const saveDeviceBtn = redactionModal.getByRole('button', { name: 'Save device rules', exact: true });
    await saveDeviceBtn.click();
    await redactionModal.locator('[data-redaction-conflict]').waitFor();
    check(deviceRedactionWrites.length === 1,
      `Device redaction must not auto-replay on 409, got ${deviceRedactionWrites.length} writes`);
    check(
      deviceRedactionWrites[0].ifMatch === '"gen-1"'
      && deviceRedactionWrites[0].body.expectedRevision === 'rrev_dev_gen-1_g1_d1',
      `Unexpected first device redaction PUT headers/body: ${JSON.stringify(deviceRedactionWrites[0])}`,
    );
    // Custom rule draft and switch state in Tab A must be preserved, and Save must be blocked!
    check(
      (await ruleNameInput.inputValue()) === 'Device ticket'
      && (await rulePatternInput.inputValue()) === 'DEV-[0-9]{4}'
      && (await redactionModal.getByRole('switch', { name: 'Enable device rules', exact: true }).getAttribute('aria-checked')) === 'true',
      'DeviceRedactionDialog failed to preserve draft on 409 conflict',
    );
    check(await saveDeviceBtn.isDisabled(), 'Save device rules must be disabled until Reload and review');

    // Clicking Reload and review refreshes inherited global baseline (now showing Public IPs) while keeping device draft
    await redactionModal.getByRole('button', { name: 'Reload and review', exact: true }).click();
    await redactionModal.locator('[data-redaction-conflict]').waitFor({ state: 'detached' });
    await redactionModal.locator('.redaction-inherited').getByText('Public IPs', { exact: true }).waitFor();
    check(
      (await ruleNameInput.inputValue()) === 'Device ticket'
      && (await rulePatternInput.inputValue()) === 'DEV-[0-9]{4}',
      'Reload and review when only inherited baseline changed should retain local device rule draft for review',
    );
    check(!(await saveDeviceBtn.isDisabled()), 'Save device rules should re-enable after Reload and review');

    // Reviewed save now sends expectedRevision: rrev_dev_gen-1_g2_d1 + If-Match: "gen-1" and succeeds!
    const devicesReadCountBeforeSave = await (async () => {
      let postSaveDevicesFetched = false;
      const onResp = resp => {
        if (new URL(resp.url()).pathname === '/api/devices' && resp.request().method() === 'GET') {
          postSaveDevicesFetched = true;
        }
      };
      tabA.on('response', onResp);
      try {
        await saveDeviceBtn.click();
        await tabA.waitForFunction(() => {
          const input = document.querySelector('.device-redaction .redaction-rule-editor input');
          const saveBtn = Array.from(document.querySelectorAll('dialog button')).find(el => el.textContent === 'Save device rules');
          return Boolean(input && !input.disabled && saveBtn && saveBtn.disabled);
        });
        for (let i = 0; i < 20 && !postSaveDevicesFetched; i++) {
          await new Promise(resolve => setTimeout(resolve, 25));
        }
      } finally {
        tabA.off('response', onResp);
      }
      return postSaveDevicesFetched;
    })();
    check(devicesReadCountBeforeSave, 'Expected post-save /api/devices invalidation refetch');
    check(
      deviceRedactionWrites.length === 2
      && deviceRedactionWrites[1].ifMatch === '"gen-1"'
      && deviceRedactionWrites[1].body.expectedRevision === 'rrev_dev_gen-1_g2_d1',
      `Expected reviewed device redaction PUT with updated baseline revision, got ${JSON.stringify(deviceRedactionWrites[1])}`,
    );

    // If-Match generation replacement (412 device_changed) closes the stale DeviceRedactionDialog
    replaceOnSave = true;
    await rulePatternInput.fill('DEV-[0-9]{5}');
    await saveDeviceBtn.click();
    await redactionModal.waitFor({ state: 'hidden' });
    check(deviceRedactionWrites.length === 3 && deviceRedactionWrites[2].ifMatch === '"gen-1"',
      'Replacement must reject the stale generation at save without retrying');

    check(errors.length === 0, `Page errors: ${errors.join('; ')}`);
    return 'A3 dual-tab scope conflict, PAT rotation invalidation, and global-baseline device redaction 409/412 review flows passed';
  } finally {
    await Promise.all([tabA.close(), tabB.close()]);
  }
}
