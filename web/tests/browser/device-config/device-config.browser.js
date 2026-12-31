// Build the Console and open its Vite preview in an isolated Chrome session.
// Run this file with playwright-cli run-code --filename=tests/browser/device-config/device-config.browser.js.
async (page) => {
  const context = page.context();
  const origin = new URL(page.url()).origin;
  const url = origin + '/devices/config/pc';
  const path = '/api/devices/pc/config';
  const scope = 'a'.repeat(43);
  const storageKey = 'remote-mcp.device-config.reauth-draft';
  const lines = ' first line\nsecond line\n';
  const reported = {
    workspace: '/home/pc', files: { allowed_roots: null, deny_names: null, deny_paths: null, readonly_paths: null },
    search: {}, terminal: { shell: '', login_env: true, env: {} },
  };
  const desired = {
    version: 1, source: 'published', createdBy: 'user-a', createdAt: '2026-01-01T00:00:00Z',
    config: { ...reported, files: { ...reported.files, deny_names: ['.blocked'] } }, envMeta: {},
    unsupportedFields: [], missingFields: [],
  };
  const overview = {
    deviceId: 'pc', generation: 'generation-a', online: true, status: 'unmanaged', stateRevision: 1, desiredVersion: 0,
    appliedVersion: 0, reportedVersion: 0, managedState: 'absent', desired: null, reported,
    startupConfig: null, startupDiff: [], fallbacks: [], isolatedPaths: [], pendingChanges: [],
    localRestrictions: null, localRestrictionsSet: false,
    capabilities: { configSchema: 1, managedFields: [], shells: [] },
    canRead: true, canEdit: true, canQueue: false, requiresOnline: false,
  };
  const session = {
    authScope: scope, userId: 'user-a', username: 'alice', displayName: 'Alice', role: 'user',
    authMode: 'builtin', authMethod: 'oidc', hasPassword: false, canLogout: true,
    pendingApprovalCount: 0, devices: [], sudoUntil: null,
  };
  const plan = { valid: true, fields: [], unsupportedFields: [], missingFields: [], escalations: [], changes: [] };
  let fixture;

  function initConfigPage(authScope) {
    if (location.protocol === 'about:') return;
    localStorage.setItem('remote-mcp.locale', 'en');
    localStorage.setItem('remote-mcp.devices.view', 'cards');
    window.EventSource = class extends EventTarget {
      constructor() {
        super();
        window.configFixtureEvent = (name, data) => this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(data) }));
        queueMicrotask(() => window.configFixtureEvent('ready', { authScope }));
      }
      close() {}
    };
  }
  async function serveConfig(route) {
    const request = route.request();
    const pathname = new URL(request.url()).pathname;
    const body = request.postDataJSON();
    const reply = (json, status = 200) => route.fulfill({ status, json });
    const problem = (status, code, detail = {}) => route.fulfill({
      status, json: { status, code, ...detail }, contentType: 'application/problem+json',
    });
    if (pathname === '/api/session') return reply(session);
    if (pathname === '/api/devices') return reply({ devices: [{
      ...fixture.overview, id: 'pc', description: 'PC', platform: 'linux', workspace: '/home/pc', shell: '/bin/bash',
      enabled: true, mcpVisible: true, redactionMode: 'off', configStatus: fixture.overview.status,
    }] });
    if (pathname.startsWith(path) && request.method() !== 'GET') {
      if (request.headers()['if-match'] !== JSON.stringify(fixture.overview.generation)) failures.push('Missing device precondition ' + pathname);
    }
    if (pathname === path && request.method() === 'GET') {
      if (fixture.readStatus !== 200) return problem(fixture.readStatus, 'action_unconfirmed');
      return reply(fixture.overview);
    }
    if (pathname === path && request.method() === 'PUT') {
      fixture.published.push(body);
      if (fixture.reauth) return problem(403, 'reauth_required', {
        reauth: { mode: 'builtin', providers: [{ id: 'fixture', displayName: 'Fixture OIDC' }] },
      });
      return reply({ version: 2, stateRevision: 2, status: 'queued' });
    }
    if (pathname === path + '/check') {
      fixture.checked = body;
      const matchesDesired = fixture.overview.desired !== null && Boolean(body.config?.files?.deny_names?.includes('.blocked'));
      const changes = matchesDesired ? [{ field: 'files.deny_names', op: 'add', after: '.blocked' }] : [];
      return reply({ ...plan, matchesDesired, changes });
    }
    if (pathname === path + '/adopt') {
      fixture.adopted = body;
      return reply({ version: 1, stateRevision: 2, status: 'applied' });
    }
    if (pathname === path + '/rollback') {
      fixture.rolledBack = body;
      return reply({ version: 2, stateRevision: 2, status: 'applied' });
    }
    if (pathname === path + '/versions') return reply({ versions: [{ ...desired, changes: [] }] });
    if (pathname === path + '/versions/1') {
      return reply({ version: { ...desired, unsupportedFields: ['files.deny_names'] }, changes: [] });
    }
    if (pathname === path + '/strip-unsupported') {
      fixture.stripStarted(body);
      await fixture.stripRelease;
      return reply({
        config: { ...reported, workspace: '/home/stale', terminal: { ...reported.terminal, env: {} } },
        removed: ['files.deny_names'], envMeta: {},
      });
    }
    if (pathname === '/api/account/reauth/oidc/fixture') return reply({ location: '/auth/fixture' });
    return problem(404, 'not_found');
  }

  const review = () => page.getByRole('alertdialog');
  const leave = () => page.getByRole('alertdialog', { name: 'Discard unpublished changes?' });
  const button = name => page.getByRole('button', { name, exact: true });
  const configLink = () => page.getByRole('link', { name: 'Config', exact: true });
  const workspace = () => page.getByLabel('Workspace', { exact: true });
  const expect = (condition, message) => { if (!condition) throw new Error(message); };
  const results = [];
  const failures = [];
  async function run(name, state, test) {
    fixture = { readStatus: 200, overview, published: [], ...state };
    page = await context.newPage();
    page.setDefaultTimeout(4500);
    try {
      await page.addInitScript(initConfigPage, scope);
      await page.route('**/api/**', serveConfig);
      await page.route('**/auth/fixture', route => {
        fixture.readStatus = 503;
        return route.fulfill({ status: 303, headers: { location: '/devices/config/pc?returned=1' } });
      });
      if (fixture.fromList) {
        await page.goto(origin + '/devices');
        await configLink().click();
        await page.waitForURL(url);
      } else await page.goto(url);
      await test();
      results.push(name);
    } catch (error) {
      failures.push(name + ': ' + error.message);
    } finally {
      await page.close();
    }
  }
  async function edit() {
    await page.getByRole('tab', { name: 'Edit', exact: true }).click();
  }
  async function addVariable(name, value) {
    await button('Add variable').click();
    await page.getByLabel('Name', { exact: true }).fill(name);
    await page.getByLabel('Value ' + name, { exact: true }).fill(value);
  }

  await run('offline read-only snapshot', { overview: {
    ...overview, online: false, canEdit: false, requiresOnline: true, status: 'diverged',
  } }, async () => {
    await page.getByText(/Reconnect the device to resolve/).waitFor();
    await page.getByText('/home/pc', { exact: true }).waitFor();
    expect(!await page.getByRole('tab', { name: 'Edit' }).count(), 'read-only snapshot exposed the editor');
    expect(await button('Adopt host configuration').isDisabled(), 'offline divergence allowed adoption');
    await button('Back to device list').click();
    await page.waitForURL(origin + '/devices');
  });

  await run('offline adoption and host restrictions', { overview: {
    ...overview, platform: 'windows', online: false, canQueue: true,
    localRestrictionsSet: true, isolatedPaths: ['C:\\agent'],
    localRestrictions: { root_boundaries: null, deny_names: ['.env'], deny_paths: null, readonly_paths: null, deny_tools: null, shells: null },
  } }, async () => {
    const queue = button('Queue host configuration adoption');
    await queue.click();
    await review().getByText(/Changes are queued/).waitFor();
    await review().getByRole('button', { name: 'Cancel' }).click();
    const panel = page.getByRole('tabpanel');
    await panel.getByText('Windows', { exact: true }).waitFor();
    await panel.getByText('C:\\agent', { exact: true }).waitFor();
    await edit();
    await panel.getByText('.env', { exact: true }).waitFor();
    await panel.getByText('C:\\agent', { exact: true }).waitFor();
    await panel.getByPlaceholder('C:\\work\\private').waitFor();
    await panel.getByPlaceholder('C:\\work\\docs').waitFor();
  });

  await run('cancel leave via link, sidebar and back, then discard', { fromList: true }, async () => {
    await edit();
    await workspace().fill('/home/local-draft');
    for (const navigate of [
      () => button('Back to device list').click(),
      () => page.getByRole('navigation', { name: 'Breadcrumb' }).getByRole('link', { name: 'Devices', exact: true }).click(),
      () => page.getByRole('link', { name: 'Executions', exact: true }).click(),
      () => page.goBack(),
    ]) {
      await navigate();
      const cancel = leave().getByRole('button', { name: 'Cancel' });
      await cancel.waitFor();
      expect(await cancel.evaluate(button => button === document.activeElement), 'discard confirmation did not focus Cancel');
      await cancel.click();
      await page.waitForURL(url);
      expect(await workspace().inputValue() === '/home/local-draft', 'cancelled navigation lost the draft');
    }
    await page.goBack();
    await leave().getByRole('button', { name: 'Discard and leave' }).click();
    await page.waitForURL(origin + '/devices');
  });

  await run('forward to config cannot open a replacement device', { fromList: true }, async () => {
    await edit();
    await button('Back to device list').click();
    await page.waitForURL(origin + '/devices');
    await configLink().waitFor();
    fixture.overview = { ...overview, generation: 'replacement', reported: { ...reported, workspace: '/home/new-device' } };
    await page.goForward();
    await page.waitForURL(url);
    await page.getByText(/This device has been removed or replaced/).waitFor();
    expect(!await page.getByRole('tab').count(), 'replacement opened configuration from an old history entry');
    await page.reload();
    await page.getByText(/This device has been removed or replaced/).waitFor();
    await page.getByRole('link', { name: 'View device details pc' }).click();
    await page.waitForURL(origin + '/devices');
    await configLink().waitFor();
    expect(!await page.getByRole('dialog').count(), 'breadcrumb opened a replacement device');
    await page.goBack();
    await page.getByText(/This device has been removed or replaced/).waitFor();
    await button('Back to device list').click();
    await page.waitForURL(origin + '/devices');
    await configLink().click();
    await edit();
    expect(await workspace().inputValue() === '/home/new-device', 'reselecting the current device failed');
  });

  await run('recreated device retires review and draft', {}, async () => {
    await edit();
    await workspace().fill('/home/old-device');
    await button('Review changes').click();
    await review().waitFor();
    fixture.overview = { ...overview, generation: 'generation-b', reported: { ...reported, workspace: '/home/recreated' } };
    await page.evaluate(() => window.configFixtureEvent('device_config', { deviceId: 'pc' }));
    await review().waitFor({ state: 'hidden' });
    await edit();
    expect(await workspace().inputValue() === '/home/recreated', 'new device inherited an old draft');
    await workspace().fill('/home/new-device');
    await button('Review changes').click();
    await review().getByRole('button', { name: 'Publish', exact: true }).click();
    await review().waitFor({ state: 'hidden' });
    expect(fixture.published.length === 1 && fixture.published[0].config.workspace === '/home/new-device', 'unexpected publication');
  });

  await run('queued desired replacement', { overview: { ...overview, online: false, canQueue: true, status: 'queued', desired, desiredVersion: 1 } }, async () => {
    await edit();
    const denied = page.getByLabel(/^Denied names/);
    expect(await denied.inputValue() === '.blocked', 'the editor did not start from the queued desired version');
    await page.getByText('No unsaved changes', { exact: true }).waitFor();
    expect(await button('Review changes').isDisabled(), 'an untouched draft allowed review');
    await denied.fill('.temporary');
    await page.getByText('Unsaved changes', { exact: true }).waitFor();
    await denied.fill('.blocked');
    await page.getByText('No unsaved changes', { exact: true }).waitFor();
    expect(await button('Review changes').isDisabled() && await button('Discard changes').isDisabled(), 'reverting the edit left a dirty draft');
    await denied.fill('.blocked\n');
    await button('Review changes').click();
    await page.getByText('The draft matches the current desired version.').waitFor();
    expect(!await review().isVisible(), 'an unchanged queued desired version opened a publication review');
    await denied.fill('');
    await button('Review changes').click();
    await review().getByText(/Changes are queued/).waitFor();
    await review().getByText('The Agent already reports this configuration.').waitFor();
    await review().getByRole('button', { name: 'Publish', exact: true }).click();
    await review().waitFor({ state: 'hidden' });
    expect(fixture.published.length === 1 && fixture.published[0].expectedVersion === 1 &&
      fixture.published[0].config.files.deny_names.length === 0, 'the reported values did not replace the first desired version');
  });

  await run('republish after startup drift', { overview: { ...overview, status: 'diverged', desired, desiredVersion: 1 } }, async () => {
    await button('Republish').click();
    await review().getByRole('button', { name: 'Publish', exact: true }).click();
    await review().waitFor({ state: 'hidden' });
    expect(fixture.rolledBack?.version === 1, 'republish did not submit the reviewed version');
  });

  await run('late strip', { overview: { ...overview, desired, desiredVersion: 1 } }, async () => {
    const started = new Promise(resolve => { fixture.stripStarted = resolve; });
    let release;
    fixture.stripRelease = new Promise(resolve => { release = resolve; });
    await edit();
    await workspace().fill('/home/newer-draft');
    await page.getByRole('tab', { name: 'History', exact: true }).click();
    await page.getByRole('columnheader', { name: 'Actions' }).waitFor({ state: 'attached' });
    await button('View').click();
    await button('Remove them and edit').click();
    const strip = page.getByRole('dialog', { name: 'Unsupported fields' });
    await strip.getByRole('button', { name: 'Remove them and edit' }).click();
    const sent = await started;
    try {
      fixture.overview = { ...fixture.overview, stateRevision: 2 };
      await page.evaluate(() => window.configFixtureEvent('device_config', { deviceId: 'pc' }));
      await strip.getByText(/configuration state changed during review/).waitFor({ timeout: 3000 });
    } finally {
      release();
    }
    await strip.waitFor({ state: 'hidden' });
    await edit();
    expect(await workspace().inputValue() === '/home/newer-draft', 'the stale response replaced the existing draft');
    expect(sent.expectedVersion === 1 && sent.stateRevision === 1, 'the strip request omitted the reviewed baseline');
  });

  await run('multiline edit', {}, async () => {
    await edit();
    await addVariable('TEMP', lines);
    await button('Remove').click();
    expect(await button('Review changes').isDisabled(), 'removing a newly added variable left a dirty draft');
    await addVariable('DESCRIPTION', lines);
    await button('Review changes').click();
    await review().getByRole('button', { name: 'Publish', exact: true }).click();
    await review().waitFor({ state: 'hidden' });
    expect(fixture.checked.config.terminal.env.DESCRIPTION.value === lines, 'preview changed the multiline value');
    expect(fixture.published[0]?.config.terminal.env.DESCRIPTION.value === lines, 'publication changed the multiline value');
  });

  await run('multiline adoption', {
    fromList: true,
    overview: { ...overview, status: 'diverged', reported: {
      ...reported, terminal: { ...reported.terminal, env: { DESCRIPTION: { set: true } } },
    } },
  }, async () => {
    await button('Adopt host configuration').click();
    const value = review().getByLabel('DESCRIPTION', { exact: true });
    await value.fill(lines);
    await page.goBack();
    await leave().getByRole('button', { name: 'Cancel' }).click();
    await page.waitForURL(url);
    expect(await value.inputValue() === lines, 'cancelled navigation lost the adoption value');
    expect(await page.evaluate(key => sessionStorage.getItem(key), storageKey) === null, 'navigation saved adoption input');
    const masked = () => value.evaluate(node => node.type === 'password' || getComputedStyle(node).webkitTextSecurity === 'disc' ||
      getComputedStyle(node).color === 'rgba(0, 0, 0, 0)');
    expect(await masked(), 'the adoption value is visible by default');
    await review().getByRole('button', { name: 'Show secret' }).click();
    expect(!await masked() && await value.inputValue() === lines, 'showing the adoption value changed the contents');
    await review().getByRole('button', { name: 'Hide secret' }).click();
    expect(await masked() && await value.inputValue() === lines, 'hiding the adoption value changed the contents');
    await review().getByRole('button', { name: 'Publish', exact: true }).click();
    await review().waitFor({ state: 'hidden' });
    expect(fixture.adopted?.secrets.DESCRIPTION === lines, 'adoption changed the multiline value');
  });

  await run('recovery after failed read', { reauth: true }, async () => {
    await edit();
    await workspace().fill('/home/recovered');
    await addVariable('TOKEN', 'fixture-literal');
    await button('Review changes').click();
    await review().getByRole('button', { name: 'Publish', exact: true }).click();
    await page.evaluate(() => {
      let confirmations = 0;
      window.confirm = () => ++confirmations === 2;
    });
    await button('Fixture OIDC').click();
    await page.getByText('Navigation was cancelled. The draft remains on this page.').waitFor({ timeout: 2500 });
    expect(await workspace().inputValue() === '/home/recovered', 'declining navigation dropped the draft');
    await button('Fixture OIDC').click();
    await page.waitForURL(url + '?returned=1');
    results.push('OIDC retry');
    const failed = page.getByText(/Unable to confirm the result right now/);
    await failed.waitFor({ timeout: 4000 });
    const saved = () => page.evaluate(key => sessionStorage.getItem(key), storageKey);
    const record = await saved();
    expect(record?.includes('/home/recovered') && !record.includes('fixture-literal'), 'the first failed read consumed the safe draft');
    await page.reload();
    await failed.waitFor({ timeout: 4000 });
    fixture.readStatus = 200;
    await button('Refresh').click();
    await page.getByText(/The safely saved draft was restored/).waitFor({ timeout: 3000 });
    expect(await workspace().inputValue() === '/home/recovered', 'the safe draft was not restored after retry');
    expect(await page.getByLabel('Value TOKEN', { exact: true }).inputValue() === '', 'a literal was restored');
    expect(await saved() === null && fixture.published.length === 1, 'recovery did not consume the record exactly once or replayed the write');
  });

  await run('session navigation retry', {}, async () => {
    await edit();
    await workspace().fill('/home/previous-session');
    let navigations = 0;
    await page.route(url, route => ++navigations === 1 ? route.abort('aborted') : route.continue());
    fixture.readStatus = 401;
    await button('Refresh').click();
    await page.getByText('Your Console session changed. Refresh the page to continue.').waitFor();
    expect(await workspace().count() === 0, 'the old draft is still shown after the session ended');
    fixture.readStatus = 200;
    await button('Refresh').click();
    await edit();
    expect(navigations === 2 && await workspace().inputValue() === '/home/pc', 'the blocked reload prevented reopening the Console');
  });

  if (failures.length) throw new Error([...results, ...failures].join('\n'));
  return results.join('\n');
}
