// Serve the app from web/ with local fixtures supplied by browser routing.
// REMOTE_MCP_PREVIEW=0 npm run dev -- --host 127.0.0.1 --port 4175 --strictPort
// playwright-cli open http://127.0.0.1:4175 --browser=chrome
// playwright-cli run-code --filename=tests/browser/shared/secret-flows.browser.js
async rootPage => {
  const origin = new URL(rootPage.url()).origin;
  const page = await rootPage.context().newPage();
  const authScope = 'a'.repeat(43);
  const session = {
    authScope, userId: 'owner', displayName: 'Test User', role: 'user',
    authMode: 'proxy_header', authMethod: 'proxy_header', devices: [], pendingApprovalCount: 0,
  };
  const tokens = ['first', 'second'].map(id => ({
    id, name: id, ownerUserId: session.userId, grantId: `grant-${id}`,
    scopeRevision: `srev_${id}_1`,
    deviceScope: { mode: 'all', devices: {} },
    allowedTools: [], expired: false, createdAt: '2026-01-01T00:00:00Z',
  }));
  const devices = tokens.map(({ id }) => ({ id, generation: id, description: '', enabled: true, mcpVisible: true, redactionMode: 'off' }));
  const claims = new Map();
  const consumed = new Set();
  const writes = [];
  const writeWaiters = new Map();
  const failures = [];
  const passed = [];

  function check(condition, message) {
    if (!condition) throw new Error(message);
  }

  async function scenario(name, run) {
    try {
      await run();
      passed.push(name);
    } catch (error) {
      failures.push(`${name}: ${error.message}`);
    } finally {
      for (const write of writes.splice(0)) write.reply.resolve({ status: 500 });
    }
  }

  try {
  await page.addInitScript(() => {
    localStorage.setItem('remote-mcp.locale', 'en');
    localStorage.setItem('remote-mcp.devices.view', 'cards');
  });
  page.on('dialog', dialog => {
    if (dialog.type() === 'beforeunload') void dialog.accept();
  });
  page.setDefaultTimeout(3500);
  await page.route('**/api/**', async route => {
    const request = route.request();
    const { pathname } = new URL(request.url());
    if (pathname === '/api/session') return route.fulfill({ json: session });
    if (pathname === '/api/account/reauth/password') return route.fulfill({ status: 204 });
    if (pathname === '/api/events' || pathname === '/api/session/probe') return route.fulfill({ status: 204 });
    if (pathname === '/api/devices' && request.method() === 'GET') return route.fulfill({ json: { devices, installerDownloadAvailable: false } });
    if (pathname === '/api/tokens' && request.method() === 'GET') {
      const scopeDevices = devices.map(({ id, description, enabled, mcpVisible }) => ({ id, description, enabled, mcpVisible }));
      return route.fulfill({ json: { tokens, devices: scopeDevices, toolGroups: [] } });
    }
    const claim = pathname.match(/^\/api\/(token|device)-secrets\/([^/]+)\/claim$/);
    if (claim) {
      const [, kind, key] = claim;
      check(request.method() === 'POST' && request.headers()['x-console-auth-scope'] === authScope,
        'claims must be scoped POSTs');
      const count = (claims.get(key) ?? 0) + 1;
      claims.set(key, count);
      if (count === 1 && key.includes('-lost-')) {
        if (key.endsWith('-consumed')) consumed.add(key);
        return route.abort('connectionreset');
      }
      if (consumed.has(key)) {
        return route.fulfill({ status: 404, contentType: 'application/problem+json', body: '{"code":"token_unavailable"}' });
      }
      consumed.add(key);
      const token = `fixture-secret-${key}`;
      return route.fulfill({ json: kind === 'token' ? {
        tokenId: key, name: key, grantId: `grant-${key}`, token, mcpUrl: `${origin}/mcp`,
        envSnippet: `export REMOTE_MCP_TOKEN="${token}"`,
        curlExample: `curl -sS -X POST "${origin}/mcp" -H "Authorization: Bearer \${REMOTE_MCP_TOKEN}"`,
        mcpClientConfig: JSON.stringify({
          mcpServers: {
            'ha1bara-remote-mcp': {
              type: 'http',
              url: `${origin}/mcp`,
              headers: { Authorization: 'Bearer ${REMOTE_MCP_TOKEN}' },
            },
          },
        }, null, 2),
      } : { deviceId: key, token, environment: `REMOTE_MCP_AGENT_TOKEN=${token}\n`, config: '{}' } });
    }
    if (request.method() === 'POST' && /^\/api\/(tokens(?:\/[^/]+\/rotate)?|devices(?:\/[^/]+\/rotate-token)?)$/.test(pathname)) {
      const write = { pathname, body: request.postDataJSON(), reply: Promise.withResolvers() };
      writes.push(write);
      writeWaiters.get(pathname)?.resolve(write);
      return route.fulfill(await write.reply.promise);
    }
    return route.fulfill({ status: 404 });
  });

  for (const [kind, base, input, back] of [
    ['PAT', '/tokens/secret/', '#access-token', /Back to Access Tokens/],
    ['device', '/devices/token/', '#device-token', /Back to Devices/],
  ]) {
    for (const lost of ['before-delivery', 'consumed']) {
      await scenario(`${kind} claim response lost ${lost}`, async () => {
        const key = `${kind}-lost-${lost}`;
        await page.goto(origin + base + key);
        await page.getByRole('alert').filter({ hasText: /could not be retrieved/ }).waitFor();
        const retry = page.getByRole('button', { name: 'Retry', exact: true });
        await retry.evaluate(button => { button.click(); button.click(); });

        if (lost === 'consumed') {
          await page.getByRole('alert').filter({ hasText: /Token unavailable/ }).waitFor();
          check(await retry.count() === 0, 'an unavailable secret still offers retry');
          check(await page.locator(input).count() === 0, 'the consumed secret was displayed');
        } else {
          check(await page.locator(input).inputValue() === `fixture-secret-${key}`, 'the retry did not reveal the secret');
          await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));
          await page.locator(input).waitFor({ state: 'detached' });
          await page.getByRole('link', { name: back }).first().click();
          await page.goBack();
          await page.getByRole('alert').filter({ hasText: /Token unavailable/ }).waitFor();
        }
        check(claims.get(key) === 2, 'the retry or route remount submitted another claim');
      });
    }
  }

  await scenario('PAT usage tabs show env export before env-backed curl and MCP client JSON', async () => {
    await page.goto(origin + '/tokens/secret/usage-tabs');
    const token = 'fixture-secret-usage-tabs';
    const envLine = `export REMOTE_MCP_TOKEN="${token}"`;
    await page.getByText('Usage Examples', { exact: true }).click();
    const tabs = page.getByRole('tablist', { name: 'Usage Examples' });
    await tabs.waitFor();

    const curlBlocks = await page.locator('#usage-panel-curl pre').allTextContents();
    check(curlBlocks.length === 2 && curlBlocks[0] === envLine && curlBlocks[1].includes('${REMOTE_MCP_TOKEN}') && !curlBlocks[1].includes(token),
      `unexpected curl usage blocks: ${JSON.stringify(curlBlocks)}`);

    await tabs.getByRole('tab', { name: 'MCP Client JSON' }).click();
    const mcpBlocks = await page.locator('#usage-panel-mcp pre').allTextContents();
    check(mcpBlocks.length === 2 && mcpBlocks[0] === envLine && !mcpBlocks[1].includes(token),
      `unexpected MCP usage blocks: ${JSON.stringify(mcpBlocks)}`);
    const parsed = JSON.parse(mcpBlocks[1]);
    check(parsed.mcpServers['ha1bara-remote-mcp'].headers.Authorization === 'Bearer ${REMOTE_MCP_TOKEN}',
      `MCP client JSON did not reference REMOTE_MCP_TOKEN: ${mcpBlocks[1]}`);

    await tabs.getByRole('tab', { name: 'Environment' }).click();
    const envBlocks = await page.locator('#usage-panel-env pre').allTextContents();
    check(envBlocks.length === 1 && envBlocks[0] === envLine,
      `unexpected Environment usage blocks: ${JSON.stringify(envBlocks)}`);
  });

  await scenario('device setup tabs do not reuse clipboard feedback', async () => {
    await page.goto(origin + '/devices/token/setup-copy');
    const tabs = page.getByRole('tablist', { name: 'Target platform' });
    await tabs.waitFor();
    await page.evaluate(() => {
      Object.defineProperty(navigator, 'clipboard', { value: { writeText: async () => {} } });
    });
    await page.locator('details summary').click();
    await page.getByRole('button', { name: 'Copy versioned installation command' }).click();
    await page.getByRole('button', { name: 'Copied', exact: true }).waitFor();
    await tabs.getByRole('tab', { name: /Linux/ }).press('ArrowRight');
    await tabs.getByRole('tab', { name: /macOS/, selected: true }).press('ArrowRight');
    await tabs.getByRole('tab', { name: /Windows/, selected: true }).waitFor();
    check(await page.getByRole('button', { name: 'Copied', exact: true }).count() === 0,
      'a Windows command appeared copied after copying its Linux counterpart');
  });

  const rotate = page.getByRole('dialog').getByRole('button', { name: 'Rotate token', exact: true });
  const openToken = index => page.locator(`#token-${tokens[index].id}`).getByRole('button', { name: 'Details', exact: true }).click();
  const confirm = page.getByRole('alertdialog');
  const newToken = page.getByRole('button', { name: 'New token', exact: true });

  async function captureWrite(pathname, submit) {
    const ready = Promise.withResolvers();
    writeWaiters.set(pathname, ready);
    const timeout = setTimeout(() => ready.reject(new Error(`Expected a POST to ${pathname}`)), 3500);
    try {
      const [write] = await Promise.all([ready.promise, submit()]);
      return write;
    } finally {
      clearTimeout(timeout);
      writeWaiters.delete(pathname);
    }
  }

  async function submitRotation(index) {
    await openToken(index);
    await rotate.click();
    const write = await captureWrite(`/api/tokens/${tokens[index].id}/rotate`,
      () => confirm.getByRole('button', { name: 'Rotate', exact: true }).click());
    await confirm.waitFor({ state: 'hidden' });
    return write;
  }

  function issue(write, key) {
    write.reply.resolve({ json: { secretPath: `/tokens/secret/${key}` } });
  }

  await scenario('device creation resets the draft and requires an ID and a valid summary', async () => {
    await page.goto(origin + '/devices');
    const open = page.getByRole('button', { name: 'New Device', exact: true });
    await open.click();
    const modal = page.getByRole('dialog', { name: 'Create Device' });
    const create = modal.getByRole('button', { name: 'Create & Generate Token' });
    const id = modal.getByLabel('Device ID');
    const summary = modal.getByRole('textbox', { name: /Device summary.*\(optional\)/ });
    check(await create.isDisabled(), 'device creation enabled without an ID');
    await id.fill('pc');
    check(await create.isEnabled(), 'optional summary blocked creation');
    await summary.fill('界'.repeat(171));
    await modal.getByText('513 B (recommended ≤ 100 B, max 256 B)', { exact: true }).waitFor();
    check(await create.isDisabled(), 'over-limit summary did not block creation');
    await modal.getByRole('button', { name: 'Cancel', exact: true }).click();
    await open.click();
    check(await create.isDisabled() && !await id.inputValue() && !await summary.inputValue(), 'device draft survived reopening');
    await id.fill('pc');
    await summary.fill('Work PC');
    const write = await captureWrite('/api/devices', () => create.click());
    check(write.body.id === 'pc' && write.body.description === 'Work PC', 'device creation lost the submitted draft');
    write.reply.resolve({ json: { secretPath: '/devices/token/created-device' } });
    await page.waitForURL('**/devices/token/created-device');
  });

  await scenario('device token issuance is serialized across devices', async () => {
    await page.goto(origin + '/devices');
    const menu = id => page.locator(`#device-${id}`).getByRole('button', { name: 'More actions' });
    const rotateDevice = page.getByRole('button', { name: 'Rotate token', exact: true });
    await menu('first').click();
    await rotateDevice.click();
    const write = await captureWrite('/api/devices/first/rotate-token',
      () => confirm.getByRole('button', { name: 'Rotate token' }).click());
    await menu('second').click();
    check(await rotateDevice.isDisabled(), 'concurrent rotations can lose a one-time device token');
    check(await page.getByRole('button', { name: 'New Device' }).isDisabled(), 'creation available during rotation');
    check(await page.getByRole('button', { name: 'Disable', exact: true }).isEnabled(), 'rotation blocked unrelated actions');
    write.reply.resolve({ json: { secretPath: '/devices/token/rotated-device' } });
    check(await page.locator('#device-token').inputValue() === 'fixture-secret-rotated-device', 'device token was not revealed');
  });

  await scenario('PAT rotations cannot submit concurrently', async () => {
    await page.goto(origin + '/tokens');
    const first = await submitRotation(0);
    const createBlocked = await newToken.isDisabled();
    await openToken(1);
    const blocked = await rotate.isDisabled();
    const canRevoke = await page.getByRole('button', { name: 'Revoke token', exact: true }).isEnabled();
    issue(first, 'rotated-first');
    await page.waitForURL('**/tokens/secret/rotated-first');
    check(await page.locator('#access-token').inputValue() === 'fixture-secret-rotated-first', 'the rotated token was not revealed');
    check(blocked && createBlocked && writes.length === 1, 'another token issuance was available during rotation');
    check(canRevoke, 'rotation disabled revoking a different token');
    check(await page.evaluate(() => !JSON.stringify(history.state).includes('fixture-secret-')),
      'the one-time token was copied to history');
    await page.goBack();
    await confirm.getByRole('button', { name: 'Leave anyway', exact: true }).click();
    await page.waitForURL(origin + '/tokens');
    await newToken.waitFor();
    check(!await page.getByRole('dialog').count() && !await page.locator('#access-token').count(),
      'Back restored an inspection drawer or secret from a pending rotation');
    await page.goForward();
    await page.getByRole('alert').filter({ hasText: /Token unavailable/ }).waitFor();
    check(!await page.locator('#access-token').count() && claims.get('rotated-first') === 1 && writes.length === 1,
      'Forward reissued a rotation, retried a consumed claim or revealed a one-time token');
  });

  await scenario('dirty PAT creation retains focus and input after a cancelled Back', async () => {
    await page.goto(origin + '/devices');
    await page.locator('.sidebar-rail a.nav-link[href="/tokens"]').click();
    await newToken.click();
    const name = page.getByRole('dialog').getByLabel('Name / Purpose');
    await name.waitFor();
    check(await name.evaluate(el => document.activeElement === el), 'creation did not focus the name field');
    const create = page.getByRole('button', { name: 'Create token', exact: true });
    check(await create.isDisabled(), 'token creation enabled without a name');
    await name.fill('   ');
    check(await create.isDisabled(), 'a blank name enabled token creation');
    await name.fill('unsaved');
    check(await create.isEnabled(), 'valid token name did not enable creation');
    await page.goBack();
    await confirm.getByRole('button', { name: 'Cancel', exact: true }).click();
    check(await name.inputValue() === 'unsaved', 'cancelling Back lost an unsaved name');
    await page.goBack();
    await confirm.getByRole('button', { name: 'Discard changes', exact: true }).click();
    await page.waitForURL('**/devices');
    check(writes.length === 0, 'discarding a draft must not submit');
  });

  await scenario('Back during reauthentication and issuance cannot lose the result', async () => {
    await page.goto(origin + '/devices');
    await page.locator('.sidebar-rail a.nav-link[href="/tokens"]').click();
    const first = await submitRotation(0);
    first.reply.resolve({
      status: 403, contentType: 'application/problem+json',
      body: JSON.stringify({ code: 'reauth_required', reauth: { mode: 'builtin', hasPassword: true } }),
    });
    const field = page.locator('#reauth-password-form input');
    await field.waitFor();
    check(await field.evaluate(el => document.activeElement === el), 'reauthentication did not focus its field');
    await page.goBack();
    await page.waitForURL('**/tokens');
    check(await field.isVisible(), 'Back dropped the reauthentication prompt');
    await field.fill('fixture-only');
    const retry = await captureWrite('/api/tokens/first/rotate',
      () => page.locator('button[form="reauth-password-form"]').click());
    await page.goBack();
    await page.waitForURL('**/tokens');
    check(await page.evaluate(() => !window.dispatchEvent(new Event('beforeunload', { cancelable: true }))),
      'pending issuance did not protect hard navigation');
    issue(retry, 'after-back');
    await page.waitForURL('**/tokens/secret/after-back');
    await page.locator('#access-token').waitFor();
    check(writes.length === 2 && claims.get('after-back') === 1, 'expected one retry and one claim');
  });

  await scenario('PAT failures and reauthentication cancellation release issuance', async () => {
    await page.goto(origin + '/tokens');
    await newToken.click();
    const modal = page.getByRole('dialog');
    await modal.getByLabel('Name / Purpose').fill(' replacement ');
    await modal.getByLabel('Expiration').selectOption('30');
    const creation = await captureWrite('/api/tokens',
      () => modal.getByRole('button', { name: 'Create token', exact: true }).click());
    check(creation.body.name === 'replacement' && creation.body.expiresInDays === 30, 'wrong token name or expiry submitted');
    check(await modal.getByRole('button', { name: 'Creating…' }).isDisabled() && !await rotate.isVisible(),
      'creation left another issuance available');
    creation.reply.resolve({ status: 500 });
    await modal.getByRole('alert').waitFor();
    await modal.getByRole('button', { name: 'Cancel', exact: true }).click();
    await confirm.getByRole('button', { name: 'Discard changes', exact: true }).click();

    await openToken(0);
    await rotate.click();
    await confirm.getByRole('button', { name: 'Cancel', exact: true }).click();
    check(writes.length === 1, 'cancelling the confirmation submitted a rotation');

    const challenged = await submitRotation(1);
    challenged.reply.resolve({
      status: 403, contentType: 'application/problem+json',
      body: JSON.stringify({ code: 'reauth_required', reauth: { mode: 'proxy_header' } }),
    });
    await page.getByRole('dialog').getByRole('button', { name: 'Cancel', exact: true }).click();

    const failed = await submitRotation(1);
    check(writes.length === 3, 'cancelling the reauthentication replayed the pending rotation');
    failed.reply.resolve({ status: 500 });
    issue(await submitRotation(0), 'rotated-retry');
    await page.waitForURL('**/tokens/secret/rotated-retry');
    check(await page.locator('#access-token').inputValue() === 'fixture-secret-rotated-retry', 'the issued token was not revealed');
  });

  if (failures.length) throw new Error(failures.join('\n'));
  return passed;
  } finally {
    await page.close();
  }
}
