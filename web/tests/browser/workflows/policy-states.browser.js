// Serve web/ with Vite, then use playwright-cli run-code --filename=tests/browser/workflows/policy-states.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const results = [];
  const device = {
    id: 'pc', generation: 'pc-1', enabled: true, online: true, platform: 'linux',
    shell: '/bin/sh', workspace: '/work', canRead: true, canEdit: true, redactionMode: 'off', mcpVisible: true,
  };
  const session = {
    authScope: 'm'.repeat(43), role: 'admin', userId: 'alice', username: 'alice', displayName: 'Alice',
    authMode: 'proxy_header', authMethod: 'proxy_header', pendingApprovalCount: 0, sudoUntil: null, devices: [device],
  };
  const defaults = { mode: 'allow', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 };
  for (const [width, height, locale, theme, admin] of [
    [1366, 768, 'zh-CN', 'dark', false], [390, 844, 'en', 'light', false],
    [1366, 768, 'en', 'light', true], [320, 640, 'zh-CN', 'dark', true],
  ]) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(6000);
    const errors = [];
    tab.on('pageerror', error => errors.push(error.message));
    const en = locale === 'en';
    const path = admin ? '/admin/policies' : '/policies';
    const scope = admin ? '*' : 'pc';
    const check = (ok, message) => { if (!ok) throw new Error([width, tab.url(), message].join(' · ')); };
    const frame = tab.locator('.policy-workspace');
    const loading = frame.locator('[data-loading-kind]');
    const matrix = frame.locator('[data-policy-matrix]');
    const empty = frame.locator('[data-empty-kind]');
    const error = frame.getByRole('alert');
    const lastRead = en ? 'Last checked' : '上次成功读取于';
    const row = frame.locator('[data-policy-scope="' + scope + '"][data-policy-tool="read_file"]');
    const draft = frame.locator('[data-policy-draft-dock]');
    const refresh = frame.getByRole('button', { name: en ? 'Refresh' : '刷新策略', exact: true });
    const search = frame.locator('.policy-conditions input');
    const clearSearch = frame.locator('.policy-conditions').getByRole('button', { name: en ? 'Clear search' : '清空搜索', exact: true });
    const busy = value => frame.locator('.page-frame-body[aria-busy="' + value + '"]').waitFor();
    let gate = Promise.withResolvers();
    let response = 'full', reads = 0;
    function policies() {
      const scopes = [{ id: '*', name: 'Global' }];
      if (!admin && response === 'full') scopes.push({ id: 'pc', generation: 'pc-1', name: 'pc' });
      const cells = scopes.map(({ id }) => ({
        scope: id, revision: 'r-' + id, agentAsk: false, agentDisabled: false,
        explicit: { mode: '', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
        effective: defaults, inherited: defaults,
      }));
      return {
        scopes, ...(!admin && { approvalUpstream: { configured: false, model: '' } }),
        groups: response === 'empty' ? [] : [{ id: 'files', name: 'Files', tools: [{ name: 'read_file', cells }] }],
      };
    }
    async function expectEmpty(kind, canReset = false) {
      const panel = frame.locator('[data-empty-kind="' + kind + '"]');
      await panel.getByRole('heading').waitFor();
      check(await panel.locator('.empty-icon[aria-hidden="true"]').isVisible() &&
        await panel.getByRole('button').count() === Number(canReset) &&
        !await loading.count() && !await error.count(), 'Wrong icon, action or conflicting state for ' + kind);
    }
    async function failRefresh(status) {
      response = status;
      const before = reads;
      await refresh.click();
      await error.waitFor();
      await busy(false);
      check(reads - before === (status === 503 ? 2 : 1) && !await loading.count() && !await empty.count(),
        'A failed refresh showed an empty result, stayed busy or retried a denial');
    }
    try {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ reducedMotion: 'reduce' });
      await tab.addInitScript(({ locale, theme }) => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', theme);
        window.EventSource = class extends EventTarget { close() {} };
      }, { locale, theme });
      await tab.route('**/api/**', async route => {
        const req = route.request(), { pathname } = new URL(req.url());
        if (req.method() !== 'GET') {
          errors.push(req.method() + ' ' + pathname);
          return route.fulfill({ status: 405 });
        }
        if (pathname === '/api/session') return route.fulfill({ json: session });
        if (pathname === '/api/devices') return route.fulfill({ json: { devices: [device] } });
        if (pathname === '/api' + path) {
          reads++;
          await gate.promise;
          if (response === 403 || response === 503) return route.fulfill({
            status: response, contentType: 'application/problem+json',
            json: { status: response, code: response === 403 ? 'forbidden' : 'policies_unavailable' },
          });
          return route.fulfill({ json: policies() });
        }
        return route.fulfill({ status: 404 });
      });
      await tab.goto(origin + path, { waitUntil: 'domcontentloaded' });
      await loading.waitFor();
      await busy(true);
      check(await frame.getByRole('heading', { level: 1 }).isVisible() && await refresh.isDisabled() &&
        await frame.locator('.loading-toolbar:visible').count() === (admin ? 1 : width < 768 ? 3 : 2) &&
        !await empty.count() && !await matrix.count() && !await search.count(), 'Cold load exposed controls or missing placeholders');
      const start = await loading.boundingBox();
      gate.resolve();
      await matrix.waitFor();
      await busy(false);
      check(Math.abs((await matrix.boundingBox()).y - start.y) <= 1, 'Loading moved the matrix vertically');

      await search.fill('MISSING');
      await expectEmpty('search');
      await clearSearch.click();
      await search.and(tab.locator(':focus:placeholder-shown')).waitFor();
      check(!await empty.count(), 'Clearing the keyword did not restore the list');

      const picker = frame.locator('.policy-conditions .policy-filter-picker');
      if (await picker.isVisible()) await picker.selectOption('auto');
      else await frame.locator('.policy-conditions .filter-chip').last().click();
      await search.fill('MISSING');
      await expectEmpty('search', true);
      await clearSearch.click();
      await search.and(tab.locator(':focus:placeholder-shown')).waitFor();
      await expectEmpty('search', true);
      check(await picker.inputValue() === 'auto', 'Clearing the keyword also dropped the model review filter');
      await search.fill('MISSING');
      check(!await frame.getByRole('button', { name: en ? 'Show all devices' : '显示全部设备' }).count(),
        'No matches offered two equivalent reset actions');
      await empty.getByRole('button').click();
      await search.and(tab.locator(':focus:placeholder-shown')).waitFor();
      check(!await empty.count() && !tab.url().includes('mode=auto'), 'Reset retained the filter or search');
      if (!admin) await frame.locator('[data-policy-device="pc"]').click();
      await row.locator('.policy-actions button').last().click();
      await tab.locator('.policy-editor select[name="mode"]').selectOption('deny');
      await tab.getByRole('button', { name: en ? 'Stage changes' : '暂存更改', exact: true }).click();
      await draft.waitFor();
      await search.fill('MISSING');
      await expectEmpty('search');
      await clearSearch.click();
      await search.and(tab.locator(':focus:placeholder-shown')).waitFor();
      check(await draft.isVisible() && await row.getAttribute('data-draft') === '', 'Clearing the keyword discarded staged edits');
      await search.fill('READ');
      if (!admin && width >= 1280) {
        const pane = frame.locator('.policy-device-pane');
        await pane.getByRole('searchbox').fill('MISSING');
        await expectEmpty('search');
        const deviceFilter = pane.getByRole('combobox');
        await deviceFilter.selectOption('auto');
        await expectEmpty('search', true);
        await pane.locator('[data-empty-kind] button').click();
        await pane.getByRole('searchbox').and(tab.locator(':focus:placeholder-shown')).waitFor();
        check(await deviceFilter.inputValue() === 'all' && await search.inputValue() === 'READ' &&
          await row.isVisible() && await draft.isVisible(), 'Resetting the device pane changed the tool query or draft');
      }
      gate = Promise.withResolvers();
      await refresh.click();
      await busy(true);
      check(await draft.isVisible() && await row.isVisible() && !await loading.count() && !await empty.count(),
        'Background refresh replaced the matrix or draft');
      gate.resolve();
      await busy(false);
      await failRefresh(503);
      check((await error.innerText()).includes(lastRead) && await search.inputValue() === 'READ' &&
        await row.getAttribute('data-draft') === '' && await draft.isVisible(), '503 dropped an existing draft or its snapshot date');
      response = 'full';
      await refresh.click();
      await error.waitFor({ state: 'hidden' });
      check(await row.getAttribute('data-draft') === '', 'Recovery lost the original draft');
      await failRefresh(403);
      check(!await draft.count() && !await matrix.count() && !await search.count() &&
        !(await error.innerText()).includes(lastRead), 'A denied snapshot or draft remained accessible');
      response = 'full';
      await refresh.click();
      await row.waitFor();
      check(!await draft.count() && !await error.count(), 'Restored access replayed a denied draft');

      response = 'empty';
      await tab.goto(origin + path);
      const kind = admin ? 'policies' : 'devices';
      await expectEmpty(kind);
      await failRefresh(503);
      response = 'empty';
      await refresh.click();
      await expectEmpty(kind);
      if (!admin) {
        response = 'defaults';
        await refresh.click();
        const readOnly = frame.locator('[data-policy-scope="*"][data-policy-tool="read_file"]');
        await readOnly.waitFor();
        check(!await empty.count() && !await readOnly.locator('.policy-actions button').count(), 'Missing devices hid or unlocked global defaults');
        await tab.goto(origin + path + '?device=absent');
        await frame.locator('[data-policy-target-unavailable]').waitFor();
        check(!await matrix.count() && !await empty.count() && !await loading.count(), 'An unavailable target displayed fallback rules');
      }
      response = 503;
      await tab.goto(origin + path);
      await error.waitFor();
      check(!await matrix.count() && !await empty.count() && !await search.count() &&
        !await loading.count() && !(await error.innerText()).includes(lastRead), 'Initial failure fabricated a previous result');
      response = 'full';
      await refresh.click();
      await matrix.waitFor();
      check(!await error.count() && !await empty.count(), 'Retry after initial failure did not restore the matrix');
      check(!errors.length, errors.join('\n'));
      results.push({ width, height, locale, theme, path });
    } finally {
      gate.resolve();
      await tab.close();
    }
  }
  return results;
}
