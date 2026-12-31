// Serve the Console with Vite and run with playwright-cli run-code --filename=tests/browser/shared/realtime-sync.browser.js.
async page => {
  const authScope = 'c'.repeat(43);
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(5000);
  const errors = [];
  tab.on('pageerror', error => errors.push(error.message));

  const device = {
    id: 'pc', description: 'Workstation', platform: 'linux', workspace: '/work', shell: '/bin/sh',
    generation: 'g1', enabled: true, online: true, mcpVisible: true, redactionMode: 'inherited',
  };
  const summary = { authScope, devices: [{ id: 'pc', online: true }], pendingApprovalCount: 0, sudoUntil: null };
  const session = { ...summary, userId: 'owner', username: 'alex', displayName: 'Alex', role: 'user',
    authMode: 'proxy_header', authMethod: 'proxy_header' };
  const rules = { deviceId: 'pc', instructions: 'original', revision: 'r1', maxRunes: 500, recommendedBytes: 200 };
  const ruleWrites = [];
  let failReload = false;
  const upstreams = { revision: 'a1', items: [], ruleSets: [], samples: [] };
  const token = {
    id: 'pat', grantId: 'grant', ownerUserId: 'owner', name: 'full', deviceScope: { mode: 'all', devices: {} },
    scopeRevision: 's1', allowedTools: [], expired: false, createdAt: '2026-01-01T00:00:00Z',
  };
  const capabilities = { id: 'capabilities', tools: ['run_capability', 'cap.logs'] };
  const emitDevice = kind => tab.evaluate(kind => {
    window.activeEventSource.dispatchEvent(new MessageEvent('devices', { data: JSON.stringify({ deviceId: 'pc', kind }) }));
  }, kind);
  let streamLimit = false;

  try {
    await tab.setViewportSize({ width: 1440, height: 900 });
    await tab.addInitScript(initialSummary => {
      localStorage.setItem('remote-mcp.locale', 'zh-CN');
      localStorage.setItem('remote-mcp.devices.view', 'cards');
      window.fixtureStreamCount = 0;
      window.fixtureStreamFail = false;
      window.EventSource = class extends EventTarget {
        static CLOSED = 2;
        readyState = 1;
        constructor() {
          super();
          window.fixtureStreamCount++;
          window.activeEventSource = this;
          queueMicrotask(() => {
            if (this.readyState === 2) return;
            if (window.fixtureStreamFail) {
              if (typeof this.onerror === 'function') this.onerror(new Event('error'));
              return;
            }
            this.dispatchEvent(new MessageEvent('ready', { data: JSON.stringify(initialSummary) }));
            window.fixtureInitialReady = true;
          });
        }
        close() {
          this.readyState = 2;
        }
      };
    }, summary);

    await tab.route('**/api/**', async route => {
      const { pathname } = new URL(route.request().url());
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/session/probe') {
        return route.fulfill({
          status: 204,
          headers: streamLimit ? { 'X-Console-Event-Stream-Limit': '1' } : {},
        });
      }
      if (pathname === '/api/devices') return route.fulfill({ json: { devices: [device], updatesConfigured: false } });
      if (pathname === '/api/context') return route.fulfill({ json: { instructions: '', maxBytes: 8192, recommendedChars: 1100 } });
      if (pathname === '/api/devices/pc' && route.request().method() === 'PATCH') {
        device.description = route.request().postDataJSON().description;
        return route.fulfill({ json: { device, noticeCode: 'description_saved' } });
      }
      if (pathname === '/api/devices/pc/context') return route.fulfill({ json: { context: '', maxBytes: 32768, recommendedBytes: 1000 } });
      if (pathname === '/api/devices/pc/review-rules') {
        if (route.request().method() === 'PUT') {
          const body = route.request().postDataJSON();
          ruleWrites.push(body);
          if (body.expectedRevision !== rules.revision) {
            return route.fulfill({ status: 409, contentType: 'application/problem+json', json: { code: 'conflict' } });
          }
          rules.instructions = body.instructions;
          rules.revision = 'saved';
        } else if (failReload) return route.fulfill({ status: 404 });
        return route.fulfill({ json: rules });
      }
      if (pathname === '/api/account') return route.fulfill({ json: { ...session, status: 'active', providers: [], identities: [] } });
      if (pathname === '/api/grants') return route.fulfill({ json: { grants: [], devices: [device] } });
      if (pathname === '/api/account/approval-upstreams') return route.fulfill({ json: upstreams });
      if (pathname === '/api/policies') return route.fulfill({ json: { groups: [] } });
      if (pathname === '/api/tokens' && route.request().method() === 'GET') {
        return route.fulfill({ json: { tokens: [token], devices: [device], toolGroups: [capabilities] } });
      }
      if (route.request().method() !== 'GET') errors.push('Unexpected write to ' + pathname);
      return route.fulfill({ status: 404 });
    });

    await tab.goto(origin + '/devices');
    await tab.waitForFunction(() => window.fixtureInitialReady);
    await tab.getByText('Workstation', { exact: true }).waitFor();

    device.description = 'Updated in another tab';
    await page.evaluate(scope => {
      const channel = new BroadcastChannel('remote-mcp.console-session');
      channel.postMessage({ type: 'invalidate', authScope: scope });
      channel.close();
    }, authScope);
    await tab.getByText(device.description, { exact: true }).waitFor();

    // Multi-tab 429 event_stream_limit probe detection and immediate manual reconnect on Refresh click.
    streamLimit = true;
    await tab.evaluate(() => {
      window.fixtureStreamFail = true;
      window.activeEventSource.onerror(new Event('error'));
    });
    const limitBanner = tab.getByText('当前账号实时连接标签页已达上限，关闭多余标签页或手动刷新。', { exact: true });
    await limitBanner.waitFor();

    // Release stream limit and click banner Refresh -> immediately reconnects without waiting 30s backoff!
    streamLimit = false;
    const streamsBeforeClick = await tab.evaluate(() => window.fixtureStreamCount);
    await tab.evaluate(() => { window.fixtureStreamFail = false; });
    await tab.locator('.realtime-notice').getByRole('button', { name: '刷新', exact: true }).click();
    await limitBanner.waitFor({ state: 'detached' });
    const streamsAfterClick = await tab.evaluate(() => window.fixtureStreamCount);
    if (streamsAfterClick <= streamsBeforeClick) {
      throw new Error('Clicking banner Refresh did not immediately trigger SSE reconnect');
    }

    const dialog = tab.getByRole('dialog');
    const context = dialog.getByRole('textbox', { name: /上下文内容/ });
    await tab.getByRole('button', { name: '全局上下文' }).click();
    await context.fill('a\x00b');
    await dialog.getByRole('alert').filter({ hasText: 'NUL' }).waitFor();
    if (!await dialog.getByRole('button', { name: '保存', exact: true }).isDisabled()) throw new Error('NUL allowed in global context');
    await context.clear();
    await dialog.getByRole('button', { name: '取消' }).click();
    const drawer = tab.getByRole('dialog', { name: 'pc', exact: true });
    await tab.locator('#device-pc .device-identity-button').click();
    await drawer.getByRole('button', { name: '编辑简介' }).click();
    const description = drawer.getByRole('textbox', { name: /选机简介/ });
    await description.fill('one\u2028two');
    if (!await dialog.getByRole('button', { name: '保存简介' }).isDisabled()) throw new Error('Multiline summary allowed');
    await description.fill('local description');
    await dialog.getByRole('button', { name: '保存简介' }).click();
    await tab.getByText('选机简介已保存。').waitFor();
    await drawer.getByRole('button', { name: /设备上下文/ }).click();
    const deviceContext = tab.getByRole('dialog', { name: '设备上下文', exact: true });
    await context.fill('a\x00b');
    await dialog.getByRole('alert').filter({ hasText: 'NUL' }).waitFor();
    if (!await deviceContext.getByRole('button', { name: '保存', exact: true }).isDisabled()) throw new Error('NUL allowed in device context');
    await context.clear();
    await deviceContext.getByRole('button', { name: '取消' }).click();

    // A refresh must update a saved description without rebasing a pending review draft.
    await drawer.getByRole('button', { name: '自动审查规则' }).click();
    const reviewDialog = tab.getByRole('dialog', { name: '自动审查规则', exact: true });
    const review = reviewDialog.getByRole('textbox', { name: /设备专属审查约束/ });
    const save = reviewDialog.getByRole('button', { name: '保存', exact: true });
    const reload = reviewDialog.getByRole('button', { name: '放弃草稿并重新加载' });
    await review.fill('my draft');
    device.description = 'remote description';
    Object.assign(rules, { instructions: 'remote rules', revision: 'r2' });
    await emitDevice('updated');
    await reload.waitFor();
    await tab.locator('.device-detail-description').getByText('remote description', { exact: true }).waitFor();
    if (await review.inputValue() !== 'my draft' || !await save.isDisabled()) throw new Error('SSE rebased review draft');
    await review.fill('edited draft');
    if (!await save.isDisabled()) throw new Error('Editing after SSE removed the conflict');
    failReload = true;
    await reload.click();
    await reviewDialog.getByRole('alert').getByRole('button', { name: '刷新' }).waitFor();
    if (await review.inputValue() !== 'edited draft') throw new Error('Failed reload discarded review draft');
    failReload = false;
    await reload.click();
    await reload.waitFor({ state: 'hidden' });
    if (await review.inputValue() !== 'remote rules') throw new Error('Reload missed updated rules');

    // A concurrent change without SSE must still fail CAS, keeping the draft until explicit reload.
    await review.fill('second draft');
    Object.assign(rules, { instructions: 'newer rules', revision: 'r3' });
    await save.click();
    await reload.waitFor();
    if (ruleWrites.length !== 1 || ruleWrites[0].expectedRevision !== 'r2' || !await save.isDisabled()
        || await review.inputValue() !== 'second draft') throw new Error('409 did not preserve the stale draft');
    await reload.click();
    await reload.waitFor({ state: 'hidden' });
    await review.fill('\u0085final\ufeff\u0085');
    await save.click();
    await tab.getByText('设备审查规则已保存。').waitFor();
    if (ruleWrites.length !== 2 || ruleWrites[1].expectedRevision !== 'r3' || rules.instructions !== 'final\ufeff') {
      throw new Error('Reload did not restore the expected CAS revision or Unicode normalization');
    }

    await tab.goto(origin + '/account?section=approval-upstreams');
    await tab.getByRole('button', { name: '添加上游' }).click();
    upstreams.revision = 'a2';
    await emitDevice('updated');
    await dialog.getByText(/上游或规则已在别处更改/).waitFor();

    await tab.goto(origin + '/tokens');
    const allTools = '全部内置工具及当前和未来的全部专有能力';
    await tab.getByText(allTools, { exact: true }).waitFor();
    await tab.getByRole('button', { name: '新建令牌' }).click();
    await dialog.getByLabel('名称 / 用途').fill('CLI');
    if (!await dialog.getByRole('radio', { name: allTools }).isChecked()) throw new Error('Default PAT scope is unclear');
    await dialog.getByRole('radio', { name: '自定义工具' }).check();
    await dialog.getByRole('checkbox', { name: 'cap.logs' }).check();
    const create = dialog.getByRole('button', { name: '创建令牌', exact: true });
    if (!await create.isEnabled()) throw new Error('Cannot issue PAT for an available capability');
    capabilities.tools = ['run_capability', 'cap.status'];
    await emitDevice('online');
    const remove = dialog.getByRole('button', { name: '移除不可用工具' });
    await remove.waitFor();
    if (!await create.isDisabled()) throw new Error('PAT can be submitted with a hidden capability');
    await remove.click();
    if (!await create.isDisabled()) throw new Error('Empty custom selection silently became all tools');
    await dialog.getByRole('checkbox', { name: 'cap.status' }).check();
    if (!await create.isEnabled()) throw new Error('Newly reported capability unavailable after reconnect');

    if (errors.length) throw new Error(errors.join('\n'));
    return 'Cross-tab refresh, manual reconnect, device review CAS, upstream invalidation and PAT capability refresh passed';
  } finally {
    await tab.close();
  }
}
