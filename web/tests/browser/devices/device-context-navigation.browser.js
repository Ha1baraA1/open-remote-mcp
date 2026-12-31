// Serve web/ with Vite, then run playwright-cli run-code --filename=tests/browser/devices/device-context-navigation.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const results = [];
  for (const [width, height] of [[1366, 768], [390, 844]]) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(6000);
    const check = (ok, message) => { if (!ok) throw new Error(width + ' · ' + message + ' · ' + tab.url()); };
    const errors = [];
    tab.on('pageerror', error => errors.push(error.message));
    const devices = ['workstation', 'workstation-two'].map((id, i) => ({
      id, generation: 'g' + (i + 1), description: 'Original summary', workspace: '/work/private-' + i,
      shell: '/bin/sh', platform: 'linux', canRead: true, canEdit: true,
      enabled: true, online: true, mcpVisible: true, redactionMode: 'off',
    }));
    const [device] = devices;
    device.capabilities = [{
      name: 'logs', params: ['service'], summary: '按服务名读取日志',
      maxTimeoutSeconds: 45, effectiveMode: 'ask', requireApproval: true,
    }];
    const session = {
      authScope: 'a'.repeat(43), userId: 'me', username: 'me', displayName: 'Me', role: 'user',
      authMode: 'proxy_header', authMethod: 'proxy_header', devices, pendingApprovalCount: 0, sudoUntil: null,
    };
    const context = { context: '', maxBytes: 1024, recommendedBytes: 32 };
    const rules = { deviceId: device.id, instructions: '', revision: 'r1', maxRunes: 80, recommendedBytes: 32 };
    const contextPath = '/api/devices/workstation/context';
    const reviewPath = '/api/devices/workstation/review-rules';
    const writes = [];
    let reviewReads = 0;
    let requireReauth = true;
    let hold;
    let denied = false;
    const search = tab.locator('.device-page').getByRole('searchbox');
    const row = tab.locator('#device-workstation');
    const name = row.locator('.device-identity-button');
    const drawer = tab.getByRole('dialog', { name: 'workstation', exact: true });
    const editSummary = drawer.getByRole('button', { name: '编辑简介' });
    const summary = drawer.getByRole('textbox', { name: /选机简介/ });
    const editContext = drawer.getByRole('button', { name: /设备上下文/ });
    const editRules = drawer.getByRole('button', { name: '自动审查规则' });
    const editor = tab.locator('dialog:has(.device-text-editor)');
    const field = editor.getByRole('textbox');
    const save = editor.getByRole('button', { name: '保存', exact: true });
    const confirm = tab.getByRole('alertdialog');
    const cancel = confirm.getByRole('button', { name: '取消' });
    const discard = confirm.getByRole('button', { name: '放弃修改' });
    const policies = drawer.getByRole('link', { name: '工具策略' });
    const policyTarget = tab.locator('[data-policy-scope="workstation"][data-policy-tool="read_file"]');
    const back = tab.locator('.crumb-return');
    const focused = target => target.and(tab.locator(':focus')).waitFor();
    const checkPrivate = async () => check(await tab.evaluate(() => {
      const entries = navigation.entries().map(item => [item.url, item.getState()]);
      return !/private-|draft-|temporary-/.test(location.href + JSON.stringify([history.state, entries]));
    }), 'A search term or draft was persisted in history');
    const openEditor = async (button, title) => {
      await button.click();
      await tab.getByRole('dialog', { name: title, exact: true }).getByRole('textbox').waitFor();
      check(await field.count() === 1 && await save.isDisabled(), 'Expected one unchanged editor');
      check(!await editor.locator('a, [role="tab"], .context-budget, .device-capabilities-subsection').count(),
        'Editor still includes unrelated navigation or budget controls');
      const box = await editor.evaluate(node => {
        const body = node.querySelector('.modal-body');
        const input = node.querySelector('textarea').getBoundingClientRect();
        const footer = node.querySelector('.modal-footer').getBoundingClientRect();
        return {
          visible: body.scrollWidth <= body.clientWidth && input.top >= body.getBoundingClientRect().top &&
            input.bottom <= footer.top && footer.bottom <= window.innerHeight,
          width: Math.round(input.width), height: Math.round(input.height), footer: footer.top,
        };
      });
      check(box.visible && box.width >= (width === 390 ? 300 : 650), 'The input or save action is clipped');
      return box;
    };

    try {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ reducedMotion: 'reduce' });
      await tab.addInitScript(() => {
        localStorage.setItem('remote-mcp.locale', 'zh-CN');
        localStorage.setItem('remote-mcp.devices.view', 'cards');
        window.EventSource = class extends EventTarget { close() {} };
      });
      await tab.route('**/api/**', async route => {
        const request = route.request();
        const { pathname } = new URL(request.url());
        if (request.method() === 'GET') {
          if (pathname === '/api/session') return route.fulfill({ json: session });
          if (pathname === '/api/devices') {
            if (denied) return route.fulfill({ status: 403, json: { code: 'forbidden' } });
            return route.fulfill({ json: { devices, hasGlobalContext: false } });
          }
          if (pathname === contextPath) return route.fulfill({ json: context });
          if (pathname === reviewPath) {
            reviewReads++;
            return route.fulfill({ json: rules });
          }
          if (pathname === '/api/tokens') return route.fulfill({ json: { tokens: [], devices, toolGroups: [] } });
          if (pathname === '/api/grants') return route.fulfill({ json: { grants: [], devices } });
          if (pathname === '/api/policies') {
            const scopes = [{ id: '*', name: '全局' }, ...devices.map(({ id, generation }) => ({ id, generation, name: id }))];
            const defaults = { mode: 'allow', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 };
            return route.fulfill({ json: {
              scopes, approvalUpstream: { configured: false, model: '' },
              groups: [{ id: 'files', name: '文件', tools: [{ name: 'read_file', cells: scopes.map(({ id: scope }) => ({
                scope, revision: 'r1', inherited: defaults, effective: defaults,
                explicit: { mode: '', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
              })) }] }],
            } });
          }
          return route.fulfill({ status: 404 });
        }
        const body = request.postDataJSON();
        const headers = request.headers();
        writes.push({ pathname, body, headers });
        if (request.method() === 'PUT' && pathname === contextPath) {
          if (hold) await hold.promise;
          context.context = body.context;
          return route.fulfill({ json: context });
        }
        if (request.method() === 'PUT' && pathname === reviewPath) {
          if (requireReauth) return route.fulfill({
            status: 403, contentType: 'application/problem+json',
            json: { code: 'reauth_required', reauth: { mode: 'proxy_header' } },
          });
          Object.assign(rules, { revision: 'r2', instructions: body.instructions });
          return route.fulfill({ json: rules });
        }
        return route.fulfill({ status: 405 });
      });

      await tab.goto(origin + '/devices');
      await search.fill(device.workspace);
      await name.click();
      await drawer.locator('.device-detail-paths summary').click();
      const capabilities = drawer.locator('.device-detail-capabilities');
      await capabilities.waitFor();
      const details = await capabilities.innerText();
      check(['logs(service)', '按服务名读取日志', '最长 45 秒', 'Agent 要求审批'].every(text => details.includes(text)),
        'Environment omitted the capability signature, description, timeout or approval requirement');
      await editSummary.click();
      await summary.fill('draft-summary');
      await tab.goBack();
      await cancel.click();
      check(await summary.inputValue() === 'draft-summary', 'Back lost the summary draft');

      // A draft in the underlying drawer must survive both cancelling and discarding the top editor.
      const box = await openEditor(editContext, '设备上下文');
      const clientText = await editor.innerText();
      check(!reviewReads && clientText.includes('MCP 客户端') && !/logs\(service\)|按服务名读取日志|宿主专有能力/.test(clientText),
        'Context opened review data or included host capabilities');
      await editor.getByRole('button', { name: '插入模板' }).click();
      check((await field.inputValue()).includes('##') && await save.isEnabled(), 'Template did not enter an editable draft');
      await field.fill('文'.repeat(342));
      check(await save.isDisabled() && await field.getAttribute('aria-invalid') === 'true', 'UTF-8 limit was ignored');
      const draft = 'draft-' + '上'.repeat(9);
      await field.fill(draft);
      check(await save.isEnabled() && (await editor.getByRole('status').innerText()).includes('33 / 1024'), '33-byte draft was blocked');
      check((await editor.locator('.modal-footer').boundingBox()).y === box.footer, 'Footer moved when typing');
      await tab.goBack();
      await cancel.click();
      await focused(field);
      check(await field.inputValue() === draft, 'Cancelling Back lost 33 bytes');
      await checkPrivate();
      await field.fill('draft-lines\n'.repeat(60));
      const top = await field.evaluate(input => {
        input.setSelectionRange(120, 126);
        input.scrollTop = 140;
        return input.scrollTop;
      });
      await tab.keyboard.press('Escape');
      await cancel.click();
      await focused(field);
      check(top > 0 && await field.evaluate((input, top) => input.scrollTop === top &&
        input.selectionStart === 120 && input.selectionEnd === 126, top), 'Cancel moved the selection or the scroll position');
      await tab.keyboard.press('Escape');
      await discard.click();
      await focused(editContext);
      check(await summary.inputValue() === 'draft-summary', 'Discarding context also discarded the summary');

      await openEditor(editRules, '自动审查规则');
      check((await editor.innerText()).includes('审查模型') && (await editor.innerText()).includes('验证身份'),
        'Review disclosure or authentication warning missing');
      await field.fill('🧪'.repeat(81));
      check(await save.isDisabled(), 'Rules exceeded the character limit');
      await field.fill('draft-rules');
      await tab.keyboard.press('Escape');
      await cancel.click();
      await focused(field);
      check(await field.inputValue() === 'draft-rules', 'Cancelling Escape lost review rules');
      await tab.goBack();
      await discard.click();
      await focused(editRules);
      await policies.click();
      await cancel.click();
      check(await summary.inputValue() === 'draft-summary', 'Cancelling policy navigation lost the summary');
      await policies.click();
      await discard.click();
      await policyTarget.waitFor();
      check(await back.getAttribute('aria-label') === '返回 workstation 详情', 'Wrong policy origin');
      check(await tab.evaluate(() => history.state.usr.policyDeviceGeneration) === 'g1', 'Wrong policy generation');
      await back.click();
      await focused(policies);
      check(!await editor.count() && !await summary.count() && !writes.length, 'Discarded drafts were saved or reopened');
      await checkPrivate();

      await openEditor(editContext, '设备上下文');
      check(await field.inputValue() === '', 'Discarded context was replayed');
      await field.fill('temporary-context   ');
      hold = Promise.withResolvers();
      await Promise.all([tab.waitForRequest(r => r.method() === 'PUT' && r.url() === origin + contextPath), save.click()]);
      await editor.locator('textarea[readonly]').waitFor();
      await tab.keyboard.press('Escape');
      await tab.goBack();
      check(await field.isVisible() && !await confirm.count(), 'Back interrupted a pending save');
      hold.resolve();
      await focused(editContext);
      check(writes.length === 1 && writes[0].body.context === 'temporary-context' && Object.keys(writes[0].body).length === 1,
        'Saving context wrote another section or submitted twice');

      await openEditor(editRules, '自动审查规则');
      await field.fill('  temporary-rules  ');
      const reauth = tab.getByRole('dialog', { name: '重新验证身份' });
      await save.click();
      await reauth.getByRole('button', { name: '取消' }).click();
      await editor.locator('button[type="submit"]:enabled').waitFor();
      check(writes.length === 2 && await field.inputValue() === '  temporary-rules  ', 'Cancel reauth lost the draft or retried');
      await save.click();
      await reauth.waitFor();
      requireReauth = false;
      await reauth.getByRole('button', { name: '确认' }).click();
      await focused(editRules);
      check(writes.length === 4 && writes.every(w => w.headers['if-match'] === '"g1"') &&
        writes.slice(1).every(w => w.pathname === reviewPath && w.headers['x-console-reauth-confirm'] === '1' &&
          w.body.instructions === 'temporary-rules' && w.body.expectedRevision === 'r1' && Object.keys(w.body).length === 2),
        'Review did not preserve scope, revision, confirmation or generation');

      await policies.click();
      await policyTarget.waitFor();
      await tab.goBack();
      await focused(policies);
      await tab.keyboard.press('Escape');
      await focused(name);
      check(await search.inputValue() === device.workspace, 'Returning through the drawer lost search');
      await row.locator('.device-more-btn').click();
      await openEditor(tab.getByRole('button', { name: '设备上下文', exact: true }), '设备上下文 · workstation');
      check(await field.inputValue() === 'temporary-context', 'Direct entry missed the saved context');
      await tab.goBack();
      await focused(row.locator('.device-more-btn'));
      await tab.goForward();
      await field.waitFor();
      check(await field.inputValue() === 'temporary-context' && !await confirm.count(), 'Forward replayed discarded edits');
      await tab.keyboard.press('Escape');
      await focused(row.locator('.device-more-btn'));
      await checkPrivate();

      await name.click();
      await policies.click();
      await policyTarget.waitFor();
      device.generation = 'new-generation';
      await back.click();
      await tab.waitForURL(origin + '/devices');
      await name.waitFor();
      check(!await editor.count() && !await drawer.count(), 'Same-name registration inherited the old drawer');
      await name.click();
      await policies.click();
      await policyTarget.waitFor();
      denied = true;
      await tab.goBack();
      await tab.locator('.device-page [role="alert"]').waitFor();
      check(!await row.count() && !await drawer.count() && !await editor.count(), 'Revoked data was restored');
      check(!errors.length && writes.length === 4, errors.join('\n') || 'Unexpected additional writes');
      results.push({ width, input: box, writes: writes.length });
    } finally {
      hold?.resolve();
      await tab.close();
    }
  }
  return results;
}
