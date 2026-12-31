// Serve web/ with Vite, then use playwright-cli run-code --filename=tests/browser/workflows/policy-navigation.browser.js
async page => {
  const origin = new URL(page.url()).origin;
  const results = [];
  for (const [width, height] of [[1366, 768], [390, 844]]) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(6000);
    const errors = [];
    const writes = [];
    const check = (ok, message) => { if (!ok) throw new Error(`${width} · ${message} · ${tab.url()}`); };
    const devices = Array.from({ length: 25 }, (_, i) => ({
      id: 'pc' + (i + 1), generation: 'original-' + i, description: 'Workstation ' + i,
      platform: 'linux', enabled: true, canRead: true, canEdit: true, canQueue: true,
      shell: '/bin/sh', workspace: '/work', mcpVisible: true, redactionMode: 'off', online: true,
    }));
    const session = {
      authScope: 'a'.repeat(43), role: 'user', userId: 'test', username: 'test', displayName: 'Test',
      authMode: 'proxy_header', authMethod: 'proxy_header', pendingApprovalCount: 0, devices, sudoUntil: null,
    };
    function policies() {
      const scopes = [{ id: '*', name: 'Global' }, ...devices.map(({ id, generation }) => ({ id, name: id, generation }))];
      const defaults = { mode: 'allow', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 };
      const groups = [
        ['files', ['read_file', 'read_image', 'write_file', 'edit_file', 'list_directory', 'get_file_info', 'move_file']],
        ['search', ['search_files', 'search_content']],
        ['terminal', ['run_command', 'session_start', 'session_send', 'session_read', 'session_list', 'session_kill']],
      ].map(([id, tools]) => ({
        id, name: id, tools: tools.map(name => ({
          name, cells: scopes.map(scope => ({
            scope: scope.id, revision: 'revision-' + scope.id, inherited: defaults, effective: defaults,
            explicit: { mode: '', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
          })),
        })),
      }));
      return { scopes, groups, approvalUpstream: { configured: false, model: '' } };
    }
    const button = name => tab.getByRole('button', { name, exact: true });
    const source = tab.locator('.crumb-return');
    const detailLink = tab.getByRole('link', { name: '查看设备详情' });
    const deviceFilter = tab.getByRole('searchbox', { name: '搜索设备 ID', exact: true });
    const toolFilter = tab.getByRole('searchbox', { name: '搜索工具名称…', exact: true });
    const policyList = button('返回策略列表');
    const viewList = button('查看策略列表');
    const row = tab.locator('.policy-devices, [data-policy-comparison]').getByRole('button', { name: '查看 pc25 的策略', exact: true });
    const device = tab.locator('[data-policy-scope="pc25"][data-policy-tool="run_command"]');
    const viewport = tab.locator('[data-page-scroll]');
    const currentTop = () => viewport.evaluate(host => host.scrollTop);
    const focused = target => target.evaluate(el => el === document.activeElement);
    const checkSearchPrivate = async () => check(await tab.evaluate(() => {
      const entries = navigation.entries().map(entry => [entry.url, entry.getState()]);
      const data = JSON.stringify([location.href, history.state, entries, localStorage, sessionStorage]);
      return !data.includes('PC2') && !data.includes('RUN_COM');
    }), 'The URL, history or storage would expose the typed search');
    tab.on('pageerror', error => errors.push(error.message));
    try {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ reducedMotion: 'reduce' });
      await tab.addInitScript(() => {
        localStorage.setItem('remote-mcp.locale', 'zh-CN');
        localStorage.setItem('remote-mcp.devices.view', 'cards');
        window.EventSource = class extends EventTarget { close() {} };
      });
      await tab.route('**/api/**', route => {
        const request = route.request();
        const { pathname } = new URL(request.url());
        if (request.method() !== 'GET') {
          writes.push(pathname);
          return route.fulfill({ status: 405 });
        }
        if (pathname === '/api/session') return route.fulfill({ json: session });
        if (pathname === '/api/devices') return route.fulfill({ json: { devices, hasGlobalContext: false } });
        if (pathname === '/api/policies') return route.fulfill({ json: policies() });
        if (pathname === '/api/account') return route.fulfill({ json: { ...session, oauthEnabled: true, identities: [], providers: [] } });
        if (pathname === '/api/account/approval-upstreams') return route.fulfill({ json: {
          items: Array.from({ length: 10 }, (_, i) => ({
            id: 'p' + i, name: 'Provider ' + i, active: false, model: 'test', protocol: 'openai_responses',
            baseUrl: 'https://example.test', apiKeyConfigured: false, ruleSetId: null, timeoutSeconds: 5,
          })), samples: [], revision: 'u1', ruleSets: [],
        } });
        if (pathname === '/api/tokens') return route.fulfill({ json: { tokens: [], devices: [], toolGroups: [] } });
        if (pathname === '/api/grants') return route.fulfill({ json: { grants: [], devices: [] } });
        return route.fulfill({ status: 404 });
      });

      // N04. Only the header goes to the external origin. Device details are a separate visit.
      await tab.goto(origin + '/devices');
      await tab.locator('button[data-device-menu="pc25"]').click();
      await tab.locator('.menu-popover a[href="/policies?device=pc25"]').click();
      await device.waitFor();
      await button('返回设备列表').waitFor();
      check(!await tab.locator('.policy-workspace').getByText('返回设备列表', { exact: true }).count(),
        'Policy controls reused the external return label');
      check(!await policyList.count() && !await viewList.locator('svg').count(), 'Device entry implied prior policy list history');
      await viewList.click();
      await row.waitFor();
      check(tab.url() === origin + '/policies', 'Switching devices exited the policy index');
      await row.click();
      await device.waitFor();
      await policyList.locator('svg').waitFor();
      await button('返回设备列表').click();
      await tab.locator('#device-pc25').waitFor();
      check(tab.url() === origin + '/devices', 'The external origin stopped on the policy index');
      // V37. The heading follows the source registration, independent of the selected policy.
      const opener = tab.locator('#device-pc25 .device-identity-button');
      const drawer = id => tab.getByRole('dialog', { name: id, exact: true });
      const original = drawer('pc25').getByRole('link', { name: '工具策略' });
      await opener.click();
      await original.click();
      await device.waitFor();
      await button('返回 pc25 详情').waitFor();
      check(!await detailLink.count(), 'The same source drawer could be entered twice');
      await viewList.click();
      await button('查看 pc24 的策略').click();
      await tab.locator('[data-policy-scope="pc24"][data-policy-tool="run_command"]').waitFor();
      check(await source.innerText() === '返回 pc25 详情' && await detailLink.getAttribute('href') === '/devices?device=pc24',
        'The original drawer and the current device are ambiguous');
      for (const action of ['Escape', 'policy', 'back']) {
        await detailLink.click();
        await drawer('pc24').waitFor();
        if (action === 'Escape') await tab.keyboard.press('Escape');
        else if (action === 'policy') await drawer('pc24').getByRole('link', { name: '工具策略' }).click();
        else await tab.goBack();
        await detailLink.and(tab.locator(':focus')).waitFor();
        check(tab.url() === origin + '/policies?device=pc24', 'Closing a visit left a detached device list');
      }
      await button('返回 pc25 详情').click();
      await original.and(tab.locator(':focus')).waitFor();
      check(tab.url() === origin + '/devices?device=pc25', 'The source followed the newly selected device');
      await tab.goBack();
      await opener.and(tab.locator(':focus')).waitFor();
      check(tab.url() === origin + '/devices' && !await source.count(), 'Second Back looped through policies');
      await tab.goto(origin + '/policies?device=pc25');
      await device.waitFor();
      check(!await source.count() && await viewList.isVisible() && !await viewList.locator('svg').count(),
        'Direct visit manufactured an origin');
      await detailLink.click();
      await tab.getByRole('dialog', { name: 'pc25', exact: true }).waitFor();
      check(tab.url() === origin + '/devices?device=pc25', 'Device details selected another device');
      await tab.goBack();
      await device.waitFor();
      check(await focused(detailLink) && !await source.count(), 'Closing the device visit lost its policy source');

      // N08. A cancelled leave preserves the staged policy. Confirming leaves a read-only view on return.
      await tab.locator('[data-policy-group="search"] .policy-group-toggle').click();
      const stageDeny = async () => {
        await device.locator('.policy-actions button').last().click();
        await tab.locator('.policy-editor select[name="mode"]').selectOption('deny');
        await button('暂存更改').click();
      };
      await stageDeny();
      const draft = tab.locator('[data-policy-draft-dock]');
      await draft.waitFor();
      const manage = tab.getByRole('link', { name: '审批上游设置', exact: true });
      await manage.click();
      await tab.getByRole('alertdialog').getByRole('button', { name: '取消' }).click();
      await manage.and(tab.locator(':focus')).waitFor();
      check(tab.url() === origin + '/policies?device=pc25' && await draft.isVisible() &&
        await device.getAttribute('data-draft') === '', 'Cancelling navigation lost the policy draft');
      await manage.click();
      await tab.getByRole('alertdialog').getByRole('button', { name: '放弃草稿' }).click();
      await tab.waitForURL(origin + '/account?section=approval-upstreams');
      await tab.getByRole('tab', { name: '审批上游', selected: true }).waitFor();
      await tab.getByRole('tab', { name: /OIDC 身份/ }).click();
      await tab.waitForURL(origin + '/account?section=identities');
      await tab.getByRole('tab', { name: '审批上游' }).click();
      await tab.waitForURL(origin + '/account?section=approval-upstreams');
      await button('返回 工具策略').click();
      await manage.and(tab.locator(':focus')).waitFor();
      check(tab.url() === origin + '/policies?device=pc25' && await device.isVisible() &&
        !await draft.count(), 'Returning restored a discarded draft or lost the selected device');
      check(await tab.locator('[data-policy-group="search"] .policy-group-toggle').getAttribute('aria-expanded') === 'false',
        'Returning expanded a collapsed tool group');
      check(await currentTop() > 0, 'Returning to review providers scrolled to the beginning');

      // V55. When no rule uses a model the header is the only way back to the originating view.
      const accountUrl = origin + '/account?section=approval-upstreams';
      const configure = tab.getByRole('link', { name: '配置工具策略', exact: true });
      const accountBack = button('返回 账户设置');
      await toolFilter.fill('RUN_COM');
      await manage.click();
      await tab.locator('.upstream-coverage').waitFor();
      check(tab.url() === accountUrl && !await configure.count(), 'An account link reopened all devices instead of returning to the tool');
      await tab.goBack();
      await manage.and(tab.locator(':focus')).waitFor();
      check(await toolFilter.inputValue() === 'RUN_COM' && await device.isVisible(), 'Back lost the selected device or query');
      await tab.goForward();
      await tab.locator('.upstream-coverage').waitFor();
      check(!await configure.count(), 'Forward added a second path back to policies');
      await button('返回 工具策略').click();
      await manage.and(tab.locator(':focus')).waitFor();
      check(await toolFilter.inputValue() === 'RUN_COM' && await device.isVisible(), 'Header return reset the filtered device');
      await checkSearchPrivate();

      await tab.goto(accountUrl);
      await configure.waitFor();
      await viewport.evaluate(el => { el.scrollTop = 36; });
      await configure.scrollIntoViewIfNeeded();
      await configure.focus();
      const accountTop = await currentTop();
      check(accountTop > 0, 'The account page did not scroll');
      await configure.press('Enter');
      await row.waitFor();
      check(tab.url() === origin + '/policies' && !await manage.count() && !await tab.locator('.policy-links').count(),
        'Policies offered a duplicate provider visit or an empty footer');
      // V56. Forward revisits the filtered workspace, while a new sidebar visit starts fresh.
      await deviceFilter.fill('PC25');
      await tab.goBack();
      await configure.and(tab.locator(':focus')).waitFor();
      check(tab.url() === accountUrl && Math.abs(await currentTop() - accountTop) <= 1, 'Back lost the account reading position');
      await tab.goForward();
      await row.waitFor();
      check(await deviceFilter.inputValue() === 'PC25' && await focused(deviceFilter) && !await manage.count()
        && await tab.locator('[data-policy-device]').count() === 1, 'Forward lost the device search, results or focus');
      await checkSearchPrivate();
      await row.click();
      await device.waitFor();
      check(!await manage.count(), 'Device drill-down reopened the account loop');
      await toolFilter.fill('RUN_COM');
      await tab.goBack();
      await row.and(tab.locator(':focus')).waitFor();
      await tab.goForward();
      await device.waitFor();
      check(await toolFilter.inputValue() === 'RUN_COM' && await focused(toolFilter)
        && await tab.locator('[data-policy-tool]').count() === 1, 'Forward lost the single-device tool search or focus');
      if (width >= 1366) {
        await deviceFilter.fill('PC2');
        await tab.goBack();
        await row.waitFor();
        await tab.goForward();
        await device.waitFor();
        check(await focused(deviceFilter) && await deviceFilter.inputValue() === 'PC2' && await toolFilter.inputValue() === 'RUN_COM',
          'Forward confused the device pane search with the tool search');
      }
      await checkSearchPrivate();
      await accountBack.click();
      await configure.and(tab.locator(':focus')).waitFor();
      check(tab.url() === accountUrl && Math.abs(await currentTop() - accountTop) <= 1, 'Header did not return to the original account link');
      await configure.click();
      await row.waitFor();
      await button('按工具对比').click();
      await toolFilter.fill('RUN_COM');
      await tab.goBack();
      await configure.and(tab.locator(':focus')).waitFor();
      await tab.goForward();
      await tab.locator('.policy-choose').getByRole('button', { name: 'run_command' }).waitFor();
      check(await toolFilter.inputValue() === 'RUN_COM' && await focused(toolFilter)
        && await tab.locator('.policy-choose tbody tr').count() === 1, 'Forward lost the comparison search or focus');
      await checkSearchPrivate();
      await tab.goBack();
      await configure.and(tab.locator(':focus')).waitFor();
      if (width === 390) await tab.locator('.nav-more').click();
      await tab.locator('.nav-link[href="/policies"]').click();
      await row.waitFor();
      check(await deviceFilter.inputValue() === '' && await tab.locator('[data-policy-device]').count() === devices.length,
        'A new sidebar visit inherited a device search');
      await button('按工具对比').click();
      check(await toolFilter.inputValue() === '' && await tab.locator('.policy-choose tbody tr').count() === 15,
        'A new sidebar visit inherited a tool search');

      // N16. Both axes push a single entry per device. Search and view changes do not create history steps.
      for (const comparing of [false, true]) {
        await tab.goto(origin + '/tokens');
        await tab.locator('main .empty-state').waitFor();
        if (width === 390) await tab.locator('.nav-more').click();
        await tab.locator('.nav-link[href="/policies"]').click();
        await row.waitFor();
        if (comparing) {
          await button('按工具对比').click();
          await toolFilter.pressSequentially('RUN_COM');
          await tab.locator('.policy-choose').getByRole('button', { name: 'run_command' }).click();
          await tab.locator('[data-policy-comparison]').waitFor();
        }
        await deviceFilter.pressSequentially('PC25');
        const listUrl = origin + (comparing ? '/policies?axis=tool&tool=run_command' : '/policies');
        const detailUrl = origin + '/policies?device=pc25' + (comparing ? '&fromTool=run_command' : '');
        const checkList = async () => {
          await row.waitFor();
          check(tab.url() === listUrl && await deviceFilter.inputValue() === 'PC25', 'Returning lost the device search or selected tool');
          check(await tab.locator('[data-policy-device]').count() === 1 && await focused(row), 'Focus was not restored to the single matching device');
          if (comparing) check(await tab.locator('.policy-tool-select').inputValue() === 'run_command', 'Comparison selected another tool');
          await checkSearchPrivate();
        };
        await row.press('Enter');
        await device.waitFor();
        check(tab.url() === detailUrl, 'Opening a device lost the drill-down target');
        await checkSearchPrivate();
        if (comparing) {
          await detailLink.click();
          await tab.getByRole('dialog', { name: 'pc25', exact: true }).waitFor();
          check(tab.url() === origin + '/devices?device=pc25', 'Comparison linked to another device');
          await tab.goBack();
          await device.waitFor();
          check(tab.url() === detailUrl && await focused(detailLink) && await toolFilter.inputValue() === 'run_command',
            'Returning from device details lost its tool or source');
          await tab.goBack();
        } else {
          const mode = tab.locator('.policy-editor select[name="mode"]');
          const confirm = tab.getByRole('alertdialog');
          await device.locator('.policy-actions button').last().click();
          await mode.selectOption('deny');
          await tab.goBack();
          await confirm.getByText(/pc25 · run_command 的修改尚未暂存/).waitFor();
          check(!await draft.count(), 'An open editor was counted as a staged change');
          await confirm.getByRole('button', { name: '取消' }).click();
          check(tab.url() === detailUrl && await mode.inputValue() === 'deny', 'Cancelling browser Back reset the editor');
          await tab.goBack();
          await confirm.getByRole('button', { name: '放弃草稿' }).click();
          await checkList();
          await tab.goForward();
          await device.waitFor();
          check(!await mode.count() && !await draft.count(), 'Forward reopened a discarded editor');
          await device.locator('.policy-actions button').last().click();
          await mode.selectOption('deny');
          await mode.selectOption('');
          await tab.goBack();
          await checkList();
          check(!await confirm.count(), 'Restoring the original rule still prompted for discard');
          await tab.goForward();
          await device.waitFor();
          await stageDeny();
          await device.locator('.policy-actions button').last().click();
          await mode.selectOption('ask');
          await tab.goBack();
          await confirm.getByText(/尚未暂存.*1 项未保存/).waitFor();
          await confirm.getByRole('button', { name: '取消' }).click();
          check(tab.url() === detailUrl && await mode.inputValue() === 'ask' && await draft.isVisible(),
            'Cancelling browser Back discarded editor changes or the underlying draft');
          await tab.getByRole('dialog').getByRole('button', { name: '取消' }).click();
          await policyList.click();
          await tab.getByRole('alertdialog').getByRole('button', { name: '放弃草稿' }).click();
        }
        await checkList();
        await tab.goForward();
        await device.waitFor();
        check(tab.url() === detailUrl && !await draft.count() && (!comparing || await toolFilter.inputValue() === 'run_command'),
          'Forward lost the original device or tool, or restored a discarded draft');
        await button(comparing ? '对比此工具' : '返回策略列表').click();
        await checkList();
        await tab.goBack();
        await tab.locator('main .empty-state').waitFor();
        check(tab.url() === origin + '/tokens', 'Second Back did not reach the page before policies');
        await tab.goForward();
        await checkList();
        await tab.goForward();
        await device.waitFor();
        check(tab.url() === detailUrl && (!comparing || await toolFilter.inputValue() === 'run_command'), 'Forward after remount lost the drill-down');
        await tab.goBack();
        await checkList();
      }
      devices.at(-1).generation = 'new-generation';
      await button('刷新策略').click();
      await tab.locator('[data-policy-device="pc25"][data-generation="new-generation"]').waitFor();
      await tab.goForward();
      await tab.locator('[data-policy-target-unavailable]').waitFor();
      check(!await tab.locator('[data-policy-tool]').count(), 'Forward retargeted rules to a recreated device');
      await button('对比此工具').click();
      await row.waitFor();
      check(!await focused(row), 'Returning gave focus to a different generation');
      check(!writes.length && !errors.length, JSON.stringify({ writes, errors }));
      results.push({ width, height, paths: ['source', 'direct', 'providers', 'account', 'index', 'comparison', 'generation'] });
    } finally {
      await tab.close();
    }
  }
  return results;
}
