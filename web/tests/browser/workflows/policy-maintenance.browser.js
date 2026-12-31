// Serve web/ with Vite and run in an isolated browser.
// REMOTE_MCP_PREVIEW=0 npm run dev -- --host 127.0.0.1 --port 4175 --strictPort
// playwright-cli open http://127.0.0.1:4175 --browser=chrome
// playwright-cli run-code --filename=tests/browser/workflows/policy-maintenance.browser.js
async page => {
  const origin = new URL(page.url()).origin;
  const authScope = 'a'.repeat(43);
  const summary = { authScope, devices: [], pendingApprovalCount: 0, sudoUntil: null };
  const session = { ...summary, userId: 'alice', username: 'alice', displayName: 'Alice', role: 'admin', authMode: 'proxy_header', authMethod: 'proxy_header' };
  const rules = new Map();
  const scopes = [{ id: '*', name: 'Global' }, { id: 'pc1', name: 'pc1', generation: 'created-1' }];
  let debugEnabled = true;
  let level;
  const debugUntil = new Date(Date.now() + 15 * 60 * 1000).toISOString();
  const approvalDefaults = { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 };
  const matrix = admin => ({
    approvalDefaults,
    ...(!admin && { approvalUpstream: { configured: false, model: '' } }),
    scopes: admin ? scopes.slice(0, 1) : scopes,
    groups: ['files', 'commands', 'search', 'terminal', 'jobs', 'system', 'network'].map(id => {
      return { id, name: id, tools: [{
        name: id + '_tool',
        cells: (admin ? scopes.slice(0, 1) : scopes).map(({ id: scope }) => {
          const explicit = rules.get(scope + ':' + id) ?? '';
          const inherited = (scope === '*' ? 'allow' : rules.get('*:' + id)) || 'allow';
          const effective = inherited === 'deny' ? 'deny' : explicit || inherited;
          return {
            scope, revision: `rev-${scope}-${id}-${explicit}-${inherited}`,
            explicit: { mode: explicit, syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
            inherited: { mode: inherited, ...approvalDefaults }, effective: { mode: effective, ...approvalDefaults },
            agentDisabled: false, agentAsk: false,
          };
        }),
      }] };
    }),
  });
  let writes = 0;
  let context;
  const matrixReads = new Map();
  async function stageGroup(tab, group, mode) {
    await tab.locator(`[data-policy-group="${group}"] .policy-batch`).click();
    await tab.locator('.policy-editor select[name="mode"]').selectOption(mode);
    await tab.getByRole('button', { name: 'Stage changes' }).click();
  }
  const expect = (condition, error) => { if (!condition) throw new Error(error); };
  const visibleValue = (tab, scope, group, value) => tab.waitForFunction(({ group, scope, value }) =>
    document.querySelector('[data-policy-tool="' + group + '_tool"][data-policy-scope="' + scope + '"]')?.dataset.policyValue === value,
  { group, scope, value }, { timeout: 2500 });
  const emit = (tab, name, data = {}) => tab.evaluate(args => window.deliverFixtureEvent(...args), [name, data]);

  async function makeTab({ realtime = true } = {}) {
    const tab = await context.newPage();
    tab.setDefaultTimeout(3500);
    await tab.addInitScript(({ summary, realtime }) => {
      localStorage.setItem('remote-mcp.locale', 'en');
      window.EventSource = class extends EventTarget {
        static CLOSED = 2;
        readyState = 1;
        constructor() {
          super();
          window.deliverFixtureEvent = (name, message) => this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(message) }));
          if (realtime) queueMicrotask(() => {
            window.deliverFixtureEvent('ready', summary);
            window.fixtureEventsReady = true;
          });
        }
        close() { this.readyState = window.EventSource.CLOSED; }
      };
    }, { summary, realtime });
    await tab.route('**/api/**', async route => {
      const request = route.request();
      const { pathname } = new URL(request.url());
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/devices') return route.fulfill({ json: { devices: [] } });
      if (pathname === '/api/policies' || pathname === '/api/admin/policies') {
        matrixReads.set(tab, (matrixReads.get(tab) ?? 0) + 1);
        return route.fulfill({ json: matrix(pathname === '/api/admin/policies') });
      }
      if (request.method() === 'PATCH' && pathname.startsWith('/api/policies/')) {
        const { changes } = request.postDataJSON();
        const id = pathname.split('/').at(-1);
        if (request.headers()['if-match'] !== `"${scopes.find(scope => scope.id === id).generation}"`) return route.fulfill({ status: 412 });
        for (const { tool, mode } of changes) rules.set(id + ':' + tool.replace(/_tool$/, ''), mode);
        writes++;
        return route.fulfill({ status: 503, contentType: 'application/problem+json', body: '{"code":"policy_saved_recheck"}' });
      }
      if (pathname === '/api/admin/maintenance') return route.fulfill({ json: {
        instanceHost: 'hub.example.test', paused: false, debugAvailable: true, debugEnabled, ...(debugEnabled && { debugUntil }),
      } });
      if (pathname === '/api/admin/maintenance/log-level') {
        level = request.postDataJSON().level;
        debugEnabled = level === 'debug';
        return route.fulfill({ json: { debugEnabled, noticeCode: 'log_' + level } });
      }
      return route.fulfill({ status: 404 });
    });
    return tab;
  }

  const failures = [];
  const passed = [];
  async function scenario(name, test) {
    // Playwright's clock applies to every tab in the context, including future tabs.
    context = await page.context().browser().newContext();
    try {
      await test();
      passed.push(name);
    } catch (error) {
      failures.push(name + ': ' + error.message);
    } finally {
      await context.close();
      matrixReads.clear();
      rules.clear();
      debugEnabled = true;
      level = undefined;
    }
  }

  await scenario('two device groups save together without SSE', async () => {
    const tab = await makeTab({ realtime: false });
    await tab.goto(origin + '/policies');
    await tab.getByRole('button', { name: 'View policies for pc1', exact: true }).click();
    await visibleValue(tab, 'pc1', 'files', '');
    const before = matrixReads.get(tab);
    await stageGroup(tab, 'files', 'allow');
    await tab.locator('[data-policy-draft-dock]').waitFor();
    await stageGroup(tab, 'commands', 'ask');
    await tab.getByRole('button', { name: 'Review changes (2)' }).click();
    expect(!writes, 'Editing the matrix saved without review');
    await tab.getByRole('button', { name: 'Save changes (2)' }).click();
    await tab.getByRole('dialog').waitFor({ state: 'hidden' });
    await tab.waitForFunction(() => !document.querySelector('[data-policy-matrix] [data-draft], [data-policy-matrix] [aria-busy="true"]'));
    expect(matrixReads.get(tab) > before, 'the committed policies were not fetched');
    await visibleValue(tab, 'pc1', 'files', 'allow');
    await visibleValue(tab, 'pc1', 'commands', 'ask');
    expect(writes === 1, 'Already committed policy writes were replayed');
  });

  await scenario('global policy draft actions stay available while scrolling', async () => {
    const tab = await makeTab();
    const dock = tab.locator('[data-policy-draft-dock]');
    for (const [width, height] of [[1366, 768], [390, 844]]) {
      await tab.setViewportSize({ width, height });
      await tab.goto(origin + '/admin/policies');
      await stageGroup(tab, 'files', 'deny');
      const top = (await dock.boundingBox()).y;
      const scrolled = await tab.locator('[data-page-scroll]').evaluate(el => {
        const start = el.scrollTop;
        el.scrollTop = el.scrollHeight;
        return el.scrollTop > start;
      });
      expect(scrolled && Math.abs((await dock.boundingBox()).y - top) < 1, 'Draft actions moved or list did not scroll at ' + width);
      await dock.getByRole('button', { name: 'Review changes (1)' }).click({ trial: true });
      await dock.getByRole('button', { name: 'Discard changes' }).click();
      await dock.waitFor({ state: 'detached' });
    }
  });

  await scenario('open tabs apply global deny to personal policies', async () => {
    const personal = await makeTab();
    const admin = await makeTab();
    await Promise.all([
      personal.goto(origin + '/policies?device=pc1'),
      admin.goto(origin + '/admin/policies'),
    ]);
    await visibleValue(personal, 'pc1', 'files', '');
    await visibleValue(admin, '*', 'files', '');
    await admin.setViewportSize({ width: 1366, height: 768 });
    expect(await admin.locator('.page-heading .refresh-label').isVisible(), 'Global policy refresh label hidden on desktop');
    const globalMatrix = admin.locator('[data-policy-matrix]');
    expect(await globalMatrix.evaluate(el => el.scrollHeight <= el.clientHeight + 1), 'Global policies have a nested scrollbar');
    await admin.mouse.move(1300, 600);
    await admin.mouse.wheel(0, 300);
    await admin.waitForFunction(() => document.querySelector('[data-page-scroll]').scrollTop > 0);
    expect(await globalMatrix.evaluate(el => {
      const heading = el.querySelector('thead th').getBoundingClientRect();
      return Math.abs(heading.top - el.closest('[data-page-scroll]').getBoundingClientRect().top) <= 1;
    }), 'Global policy heading did not stay visible during page scrolling');
    await Promise.all([personal, admin].map(tab => tab.waitForFunction(() => window.fixtureEventsReady)));
    const adminReads = matrixReads.get(admin);
    rules.set('pc1:files', 'allow');
    await emit(personal, 'policies', { scope: 'device' });
    await visibleValue(personal, 'pc1', 'files', 'allow');
    expect(matrixReads.get(admin) === adminReads, 'device event refreshed the global matrix');
    rules.set('*:files', 'deny');
    await Promise.all([personal, admin].map(tab => emit(tab, 'policies', { scope: 'global' })));
    await visibleValue(admin, '*', 'files', 'deny');
    await personal.waitForFunction(() => document.querySelector('[data-policy-tool="files_tool"][data-policy-scope="pc1"]')?.dataset.effective === 'deny',
      undefined, { timeout: 2500 });
  });

  await scenario('losing policy access closes the review and discards stale controls', async () => {
    const tab = await makeTab();
    await tab.goto(origin + '/policies?device=pc1');
    await stageGroup(tab, 'files', 'ask');
    await tab.getByRole('button', { name: 'Review changes (1)' }).click();
    const save = tab.getByRole('button', { name: 'Save changes (1)' });
    await save.waitFor();
    await tab.route('**/api/policies', route => route.fulfill({ status: 403, json: { code: 'forbidden' } }));
    const before = writes;
    await emit(tab, 'policies', { scope: 'device' });
    await save.waitFor({ state: 'detached' });
    expect(!await tab.locator('[data-policy-matrix], [data-policy-draft-dock], .policy-editor').count(), 'Old policy data remained after a 403');
    expect(writes === before, 'Denied review submitted stale policies');
  });

  await scenario('server expiry refreshes the DEBUG action', async () => {
    const tab = await makeTab();
    await tab.goto(origin + '/admin/maintenance');
    await tab.getByRole('button', { name: 'Restore INFO' }).waitFor();
    debugEnabled = false;
    await emit(tab, 'resync');
    await tab.getByRole('button', { name: 'Enable DEBUG for 15 minutes' }).waitFor();
  });

  await scenario('fast client clock still switches DEBUG off', async () => {
    const tab = await makeTab();
    await tab.clock.setFixedTime(new Date('2099-01-01T00:00:00Z'));
    await tab.goto(origin + '/admin/maintenance');
    const wrote = tab.waitForResponse(res => new URL(res.url()).pathname === '/api/admin/maintenance/log-level');
    await tab.getByRole('button', { name: 'Restore INFO' }).click();
    await wrote;
    expect(level === 'info', 'server DEBUG, requested=' + level);
    await tab.getByRole('button', { name: 'Enable DEBUG for 15 minutes' }).waitFor();
  });

  if (failures.length) throw new Error(failures.join('\n'));
  return passed;
}
