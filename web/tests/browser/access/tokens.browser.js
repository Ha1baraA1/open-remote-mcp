// Run against local Vite with playwright-cli run-code --filename=tests/browser/access/tokens.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(5000);
  const errors = [];
  tab.on('pageerror', error => errors.push(error.message));
  const assert = (condition, message) => { if (!condition) throw new Error(message); };
  const session = {
    authScope: 't'.repeat(43), userId: 'owner', displayName: 'Owner', role: 'user',
    authMode: 'proxy_header', authMethod: 'proxy_header', devices: [], pendingApprovalCount: 0,
  };
  const devices = Array.from({ length: 20 }, (_, index) => ({
    id: `pc-${index}`, description: 'Workstation', enabled: index !== 5, mcpVisible: index !== 0,
  }));
  const toolGroups = [
    { id: 'files', tools: ['read_file', 'write_file'] },
    { id: 'capabilities', tools: ['run_capability', 'cap.logs'] },
  ];
  const token = {
    id: 'pat-12345678', grantId: 'grant-primary', scopeRevision: 'v1',
    name: 'Release job for ' + 'long-name-'.repeat(10),
    ownerUserId: session.userId, ownerDisplayName: session.displayName,
    deviceScope: { mode: 'selected', devices: Object.fromEntries(devices.slice(0, 6).map(({ id }, i) =>
      [id, { visibility: i === 0 ? 'visible' : i === 1 ? 'hidden' : 'inherit' }])) },
    allowedTools: ['read_file', 'cap.logs'], expired: false, createdAt: '2026-01-02T12:34:56Z',
  };
  const twin = { ...token, id: 'pat-87654321', grantId: 'grant-second', createdAt: '2026-01-02T12:34:56.12Z' };
  let tokens = [token, twin];
  let readStatus = 200;
  const writes = [];
  const sizes = [];
  const dialog = tab.getByRole('dialog');
  const first = tab.locator(`#token-${token.id}`);
  const search = tab.getByRole('searchbox', { name: '搜索访问令牌' });
  const button = (host, name) => host.getByRole('button', { name, exact: true });
  const refresh = () => tab.evaluate(() => window.emitTokenEvent('tokens', {}));

  try {
    await tab.addInitScript(summary => {
      localStorage.setItem('remote-mcp.locale', 'zh-CN');
      localStorage.setItem('remote-mcp.theme', 'system');
      localStorage.setItem('remote-mcp.tokens.view', 'compact');
      window.EventSource = class extends EventTarget {
        constructor() {
          super();
          window.emitTokenEvent = (name, data) => this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(data) }));
          queueMicrotask(() => window.emitTokenEvent('ready', summary));
        }
        close() {}
      };
    }, session);
    await tab.route('**/api/**', async route => {
      const request = route.request();
      const { pathname } = new URL(request.url());
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/grants') return route.fulfill({ json: { grants: [], devices, mcpUrl: origin + '/mcp' } });
      if (pathname === '/api/tokens' && request.method() === 'GET') {
        if (readStatus !== 200) return route.fulfill({
          status: readStatus, contentType: 'application/problem+json',
          json: { code: readStatus === 403 ? 'forbidden' : 'request_failed' },
        });
        return route.fulfill({ json: { tokens, devices, toolGroups } });
      }
      if (request.method() === 'POST' && pathname === '/api/tokens') {
        writes.push(request.postDataJSON());
        return route.fulfill({ status: 400, contentType: 'application/problem+json', json: { code: 'invalid_request' } });
      }
      if (request.method() !== 'GET') errors.push(`Unexpected write to ${pathname}`);
      return route.fulfill({ status: 404, json: { code: 'not_found' } });
    });
    for (const colorScheme of ['light', 'dark']) {
      await tab.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      await tab.goto(origin + '/tokens');
      await first.waitFor();
      assert(await tab.locator('html').getAttribute('data-theme') === colorScheme, 'Theme mismatch');
      assert(!await button(first, '编辑设备范围').count(), 'Inventory should open in read-only mode');
      await tab.setViewportSize({ width: 1366, height: 768 });
      const toolbar = tab.locator('.token-toolbar');
      const searchBox = await search.boundingBox();
      const tableTop = (await tab.locator('.table-surface').boundingBox()).y;
      await toolbar.getByRole('button', { name: /已过期/ }).click();
      const empty = tab.locator('.empty-state');
      await empty.waitFor();
      const emptySearch = await search.boundingBox();
      assert(searchBox.x === emptySearch.x && searchBox.y === emptySearch.y &&
        Math.abs(tableTop - (await empty.boundingBox()).y) < 1, 'Empty result shifted the search or inventory');
      await toolbar.getByRole('button', { name: /全部/ }).click();
      await first.waitFor();
      for (const [width, height] of [[1366, 768], [1200, 800], [970, 768], [768, 844], [390, 844], [320, 670]]) {
        await tab.setViewportSize({ width, height });
        const row = await first.boundingBox();
        const toolbarOverflow = await toolbar.evaluate(el => el.scrollWidth - el.clientWidth);
        const table = await tab.locator('.table-surface').evaluate(el => el.scrollWidth - el.clientWidth);
        sizes.push([colorScheme, width, row.height]);
        assert(row.height < 145 && toolbarOverflow <= 1 && table <= 1, `Overflow at ${width}: ${row.height}, ${toolbarOverflow}, ${table}`);
      }
      const filter = tab.getByRole('combobox', { name: '按状态筛选访问令牌' });
      await filter.selectOption('expired');
      await tab.getByText('没有过期令牌').waitFor();
      await filter.selectOption('active');
      await search.fill('unmatched');
      await tab.getByText('没有匹配的令牌').waitFor();
      await button(tab, '清空搜索').click();
      assert(await filter.inputValue() === 'active', 'Clearing search reset the status');
      await search.fill(token.id);
      await tab.setViewportSize({ width: 390, height: 844 });
      await button(first, token.name).press('Enter');
      await dialog.waitFor();
      assert((await dialog.innerText()).includes('#12345678'), 'Missing duplicate-name identity');
      assert(await dialog.locator('[data-scope-device]').count() === 6, 'Read-only detail must show all granted devices');
      await dialog.getByText('强制可见', { exact: true }).waitFor();
      await dialog.getByText('强制隐藏', { exact: true }).waitFor();
      await dialog.getByText('启用前不可访问', { exact: true }).waitFor();
      await dialog.getByText('已授权 5', { exact: true }).waitFor();
      await dialog.getByText('可见 4', { exact: true }).waitFor();
      await dialog.locator('.token-tools summary').click();
      await dialog.getByText('read_file, cap.logs', { exact: true }).waitFor();
      await button(dialog, '编辑设备范围').click();
      assert(await button(dialog, '轮换令牌').count() === 0, 'Rotation was available while editing');
      await dialog.locator('[data-scope-device="pc-19"] input').check();
      await dialog.getByText(/新增 1 台/).waitFor();
      await button(dialog, '取消').click();
      await button(dialog, '轮换令牌').click();
      const confirm = tab.getByRole('alertdialog');
      await confirm.waitFor();
      const warning = await confirm.innerText();
      assert(warning.includes('#12345678') && warning.includes('只显示一次') && warning.includes('取消请求'), 'Rotation warning is incomplete');
      await button(confirm, '取消').click();
      await confirm.waitFor({ state: 'hidden' });
      await tab.setViewportSize({ width: 1366, height: 768 });
      await button(tab, '新建令牌').click();
      const summary = dialog.locator('.token-create-summary');
      const verifySummary = async (width, height, expected) => {
        await tab.setViewportSize({ width, height });
        const box = await summary.boundingBox();
        const value = await summary.innerText();
        const submit = await button(dialog, '创建令牌').boundingBox();
        assert(expected.every(label => value.includes(label)), `Unexpected summary: ${value}`);
        assert(box.y >= 0 && box.y + box.height <= submit.y && submit.y + submit.height <= height, 'Submission scope is not visible');
      };
      await verifySummary(1366, 768, ['指定 18 台设备', '90 天', '当前和未来']);
      await verifySummary(390, 844, ['指定 18 台设备', '90 天', '当前和未来']);
      assert(await button(dialog, '创建令牌').isDisabled(), 'Blank token name allowed submission');
      await dialog.getByLabel('名称 / 用途').fill('Demo');
      await dialog.locator('.token-devices summary').click();
      await dialog.locator('[data-scope-device="pc-19"] input').uncheck();
      assert(await dialog.locator('.device-scope-list').evaluate(el => el.scrollHeight <= el.clientHeight + 1), 'Nested device scroll');
      await verifySummary(390, 844, ['指定 17 台设备', '90 天', '当前和未来']);
      await dialog.getByLabel('有效期').selectOption('30');
      const submit = async () => {
        const count = writes.length;
        await button(dialog, '创建令牌').click();
        await dialog.getByRole('alert').waitFor();
        assert(writes.length === count + 1, 'Expected one mocked creation');
        const body = writes.at(-1);
        assert(body.name === 'Demo' && body.expiresInDays === 30 && body.deviceScope.mode === 'selected'
          && Object.keys(body.deviceScope.devices).length === 17 && !('pc-19' in body.deviceScope.devices), 'Summary and submitted scope differ');
        return body.allowedTools;
      };
      assert((await submit()).length === 0, 'Default tool scope must remain unrestricted');
      await dialog.getByRole('radio', { name: '仅只读文件与搜索' }).check();
      await verifySummary(390, 844, ['指定 17 台设备', '30 天', '仅只读文件与搜索']);
      const readOnly = await submit();
      assert(readOnly.length === 6 && readOnly.includes('read_file') && !readOnly.includes('write_file'), 'Read-only preset mismatch');
      await dialog.getByRole('radio', { name: '自定义工具' }).check();
      assert(await button(dialog, '创建令牌').isDisabled(), 'Unselected custom tools became wildcard');
      await dialog.getByRole('checkbox', { name: 'cap.logs' }).check();
      await verifySummary(390, 844, ['指定 17 台设备', '30 天', '1 个工具']);
      assert((await submit()).join(',') === 'cap.logs', 'Custom capability mismatch');
      await dialog.getByRole('checkbox', { name: /run_capability/ }).check();
      await verifySummary(320, 670, ['2 个工具', '当前和未来']);
      assert((await submit()).includes('run_capability'), 'Wildcard summary mismatch');
      await button(dialog, '取消').click();
      await button(confirm, '放弃修改').click();
      await dialog.waitFor({ state: 'hidden' });
    }
    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.goto(origin + '/grants');
    await tab.locator('.sidebar-rail a.nav-link[href="/tokens"]').click();
    await button(first, '详情').click();
    await button(dialog, '编辑设备范围').click();
    const extra = dialog.locator('[data-scope-device="pc-6"] input');
    await extra.check();
    await tab.goBack();
    await button(tab.getByRole('alertdialog'), '取消').click();
    assert(await extra.isChecked(), 'Back cancellation discarded the scope draft');
    await button(dialog, '取消').click();
    await button(dialog, '轮换令牌').click();
    const confirm = tab.getByRole('alertdialog');
    await confirm.waitFor();
    tokens = [{ ...token, grantId: 'grant-replacement', scopeRevision: 'v2', allowedTools: ['write_file'] },
      { ...twin, expired: true }];
    await refresh();
    await first.getByText('write_file', { exact: true }).waitFor();
    await button(confirm, '确认轮换').click();
    await tab.getByText(/此令牌已变化或失效/).waitFor();
    await button(tab, '卡片视图').click();
    await tab.locator(`section#token-${twin.id}`).getByRole('button', { name: '详情' }).click();
    await dialog.getByText(/此令牌已过期/).waitFor();
    assert(!await button(dialog, '编辑设备范围').count() && !await button(dialog, '轮换令牌').count(),
      'Expired token exposes editing or rotation');
    await button(dialog, '关闭').click();
    await dialog.waitFor({ state: 'hidden' });
    await button(first, token.name).click();
    await dialog.getByText('write_file', { exact: true }).waitFor();
    await button(dialog, '吊销令牌').click();
    await tab.getByRole('alertdialog').waitFor();
    readStatus = 403;
    await refresh();
    await first.waitFor({ state: 'detached' });
    assert(!await tab.getByRole('alertdialog').count() && !await button(tab, '新建令牌').count(), 'Forbidden data retained actions');
    readStatus = 503;
    await refresh();
    await tab.getByRole('alert').filter({ hasText: /请求失败/ }).waitFor();
    assert(!await first.count() && !await button(tab, '新建令牌').count(), 'Failed retry restored forbidden credentials');
    readStatus = 200;
    tokens = [];
    await refresh();
    await tab.getByText('暂无访问令牌').waitFor();
    assert(!errors.length, errors.join('\n'));
    return { sizes, creationChecks: writes.length };
  } finally {
    await tab.close();
  }
}
