// Serve web/ with Vite, then run playwright-cli run-code --filename=tests/browser/workflows/policy-workspace.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const results = [];
  const a = 'workstation', b = 'workstation-remote';
  const unused = 'unlinked-laptop-from-west-branch', long = 'branch-very-long-device-name-009';
  const devices = [a, b, unused, long, 'build-01', 'build-02', 'build-03'].map((id, index) => ({
    id, generation: 'generation-' + index, platform: 'linux', workspace: '/project', shell: '/bin/sh',
    enabled: id !== long, online: id === a, offlineSince: id === b ? '2026-12-01T00:00:00Z' : null,
    description: '', canRead: true, canEdit: true, redactionMode: 'off', mcpVisible: true,
  }));
  const scopes = [{ id: '*', name: 'Global' }, ...devices.map(({ id, generation }) => ({ id, name: id, generation }))];
  const session = {
    authScope: 'p'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user',
    authMode: 'proxy_header', authMethod: 'proxy_header', devices, pendingApprovalCount: 0, sudoUntil: null,
  };
  const inherited = { mode: 'allow', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 };
  const groups = [
    ['files', ['read_file', 'read_image', 'write_file', 'edit_file', 'list_directory', 'get_file_info', 'move_file']],
    ['search', ['search_files', 'search_content']],
    ['terminal', ['run_command', 'session_start', 'session_send', 'session_read', 'session_list', 'session_kill']],
    ['capabilities', ['cap.logs']],
  ].map(([id, tools]) => ({
    id, name: id, tools: tools.map(name => ({
      name, cells: scopes.map(({ id: scope }) => {
        const mode = scope === a && name === 'run_command' ? 'deny' : '';
        const agentDisabled = scope === a && name === 'write_file';
        const agentAsk = scope === b && name === 'write_file';
        return {
          scope, revision: 'r1-' + name + scope, inherited, agentDisabled, agentAsk,
          unsupported: name === 'cap.logs' && scope !== a,
          explicit: { mode, syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
          effective: { ...inherited, mode: agentDisabled ? 'deny' : agentAsk ? 'ask' : mode || 'allow' },
        };
      }),
    })),
  }));
  const matrix = { scopes, groups, approvalUpstream: { configured: false, model: '' } };
  for (const [width, height, locale, theme] of [
    [1656, 1033, 'zh-CN', 'dark'], [1366, 768, 'en', 'light'],
    [390, 844, 'zh-CN', 'light'], [390, 844, 'en', 'light'],
    [320, 640, 'en', 'dark'], [320, 640, 'zh-CN', 'dark'],
    [844, 390, 'en', 'light'], [844, 390, 'zh-CN', 'dark'], [1024, 768, 'zh-CN', 'light'],
  ]) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(5000);
    const errors = [];
    tab.on('pageerror', error => errors.push(error.message));
    const check = (ok, message) => { if (!ok) throw new Error(width + ' ' + locale + ' · ' + message + ' · ' + tab.url()); };
    const en = locale === 'en';
    const statuses = en ? ['Online', 'Offline', 'Never connected', 'Disabled'] : ['在线', '离线', '尚未连接', '已禁用'];
    const button = name => tab.getByRole('button', { name, exact: true });
    const view = id => button(en ? 'View policies for ' + id : '查看 ' + id + ' 的策略');
    const index = tab.locator('.policy-devices');
    const pane = tab.locator('.policy-device-pane');
    const tools = tab.locator('.policy-tools');
    const comparison = tab.locator('[data-policy-comparison]');
    const devicesQuery = tab.getByRole('searchbox', { name: en ? 'Filter devices' : '搜索设备 ID', exact: true });
    const toolsQuery = tab.getByRole('searchbox', { name: en ? 'Filter tools…' : '搜索工具名称…', exact: true });
    const cell = (id, tool) => tools.locator('[data-policy-scope="' + id + '"][data-policy-tool="' + tool + '"]');
    const dock = tab.locator('[data-policy-draft-dock]');
    const back = button(en ? 'Back to policy list' : '返回策略列表');
    const viewList = button(en ? 'View policy list' : '查看策略列表');
    const target = tab.locator('.policy-context code');
    const focused = async control => {
      await control.and(tab.locator(':focus')).waitFor();
      await tab.waitForFunction(() => {
        const el = document.activeElement;
        const box = el.getBoundingClientRect();
        return el.contains(document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2));
      });
    };
    const checkFits = async () => check(await tab.evaluate(() => {
      const selectors = '[data-page-scroll],.policy-device-pane,.policy-table,.policy-matrix,.policy-toolbar,.policy-navigation,.policy-conditions,.policy-context';
      return document.documentElement.scrollWidth <= innerWidth && [...document.querySelectorAll(selectors)].every(el =>
        el.scrollWidth <= el.clientWidth + 1);
    }), 'The policy workspace requires horizontal scrolling');
    const privateSearch = async () => check(await tab.evaluate(() => {
      const entries = navigation.entries().map(item => [item.url, item.getState()]);
      return !/WORK|READ_|MISSING|REMOTE/.test(location.href + JSON.stringify([history.state, entries]));
    }), 'Search text leaked into the URL or history');

    async function checkRows(table) {
      const url = tab.url();
      const positions = [];
      for (const [i, label] of statuses.entries()) {
        const id = devices[i].id;
        const row = table.locator('tbody tr').filter({ has: view(id) });
        const state = row.locator('.state-dot');
        await state.waitFor();
        check(await state.innerText() === label && await state.evaluate(el =>
          !el.closest('button, a, [role="button"]') && el.tabIndex < 0), 'Interactive or incorrect state for ' + id);
        check(await view(id).getAttribute('data-policy-device') === id && !await row.locator('.lucide-chevron-right').count(),
          'Missing a named action or retained a status chevron for ' + id);
        positions.push((await state.boundingBox()).x);
        await state.click();
        check(tab.url() === url && !await tools.count() && !await dock.count(), 'Clicking ' + label + ' entered policy editing');
      }
      if (width >= 1366) {
        check(Math.max(...positions) - Math.min(...positions) <= 1, 'Statuses shift with the device name');
      }
      if (width <= 390 && table === index) {
        for (const row of await index.locator('tbody tr').all()) {
          const fits = await row.evaluate(el => {
            const action = el.querySelector('.policy-view button').getBoundingClientRect();
            const counts = [...el.querySelectorAll('td[data-label]')];
            return counts.length === 3 && counts.every(td => {
              const box = td.getBoundingClientRect();
              return box.height <= parseFloat(getComputedStyle(td).lineHeight) + 1 &&
                Math.abs(box.y + box.height / 2 - action.y - action.height / 2) < 1 &&
                box.right <= action.left && td.scrollWidth <= td.clientWidth + 1;
            });
          });
          check(fits, 'The summary counts wrapped or collided with the action on ' + await row.locator('th').innerText());
        }
      }
      await checkFits();
    }

    try {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ reducedMotion: 'reduce' });
      await tab.addInitScript(({ locale, theme }) => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', theme);
        window.EventSource = class extends EventTarget { close() {} };
      }, { locale, theme });
      await tab.route('**/api/**', route => {
        const req = route.request();
        const { pathname } = new URL(req.url());
        if (req.method() !== 'GET') {
          errors.push(req.method() + ' ' + pathname);
          return route.fulfill({ status: 405 });
        }
        if (pathname === '/api/session') return route.fulfill({ json: session });
        if (pathname === '/api/devices') return route.fulfill({ json: { devices } });
        if (pathname === '/api/policies') return route.fulfill({ json: matrix });
        return route.fulfill({ status: 404 });
      });

      await tab.goto(origin + '/policies');
      await index.waitFor();
      check(!await tools.count() && !await index.locator('[aria-current="true"]').count(),
        'The policy index preselected a device');
      await checkRows(index);
      const summary = index.locator('tbody tr').filter({ has: view(a) });
      const counts = await summary.locator('td').allInnerTexts();
      check(counts.filter(text => /^\d+$/.test(text.trim())).join() === '1,2,1',
        'The overview lost the configured, different or restricted counts');

      await devicesQuery.fill('WORK');
      await view(a).press('Enter');
      await cell(a, 'write_file').waitFor();
      check(await cell(a, 'write_file').getAttribute('data-effective') === 'deny' &&
        (await cell(a, 'write_file').innerText()).includes(en ? 'Agent disabled' : 'Agent 已禁用'),
        'The effective rule or reason is missing');
      await focused(width >= 1366 ? view(a) : back);
      check(await target.innerText() === a && await back.locator('svg').isVisible(),
        'The current device or return action is missing after selection');
      await checkFits();

      if (width >= 1366) {
        await pane.waitFor();
        const paneBox = await pane.boundingBox();
        check(paneBox.x + paneBox.width <= (await tools.boundingBox()).x + 1, 'The device list is not beside the tools');
        check(await devicesQuery.inputValue() === 'WORK' && await toolsQuery.inputValue() === '' &&
          await pane.locator('[data-policy-device]').count() === 2 && await view(a).getAttribute('aria-current') === 'true',
          'Opening the workspace lost the device search or selection');
        check(await tab.locator('.policy-workspace .state-dot:visible').filter({ hasText: statuses[0] }).count() === 1,
          'The current device status was duplicated');

        await toolsQuery.fill('READ_');
        await devicesQuery.fill('MISSING');
        await pane.getByText(en ? 'No matching devices' : '没有匹配的设备').waitFor();
        await privateSearch();
        check(await target.innerText() === a && await cell(a, 'read_file').isVisible() && await toolsQuery.inputValue() === 'READ_',
          'Empty device search replaced or reset the tools');
        const clearSearch = { name: en ? 'Clear search' : '清空搜索', exact: true };
        check(!await pane.locator('.empty-state button').count(), 'Device keyword offered a redundant reset');
        await pane.getByRole('button', clearSearch).click();
        await devicesQuery.and(tab.locator(':focus:placeholder-shown')).waitFor();
        check(await devicesQuery.inputValue() === '' && await toolsQuery.inputValue() === 'READ_',
          'Clearing the device search reset the tools');
        await devicesQuery.fill('WORK');
        await toolsQuery.fill('MISSING');
        const emptyTools = tab.locator('.empty-state').filter({ hasText: en ? 'No matching tool policies' : '没有匹配的工具策略' });
        await emptyTools.waitFor();
        check(!await emptyTools.getByRole('button').count(), 'Tool keyword offered a redundant reset');
        await tab.locator('.policy-conditions').getByRole('button', clearSearch).click();
        await toolsQuery.and(tab.locator(':focus:placeholder-shown')).waitFor();
        check(await toolsQuery.inputValue() === '' && await devicesQuery.inputValue() === 'WORK',
          'Clearing tool search reset the device filter');
        const picker = pane.getByRole('combobox');
        await picker.selectOption('configured');
        check(!await view(b).count() && await cell(a, 'read_file').isVisible(),
          'Filtering configured devices also filtered tools');
        await picker.selectOption('restricted');
        check(await view(b).isVisible(), 'The Agent restriction filter omitted a device');
        const toolsFilters = tab.locator('.policy-conditions').filter({ has: toolsQuery });
        const toolPicker = toolsFilters.locator('.policy-filter-picker');
        if (await toolPicker.isVisible()) await toolPicker.selectOption('configured');
        else await toolsFilters.getByRole('button', { name: en ? /Device overrides/ : /设备已单独设置/ }).click();
        check(await cell(a, 'run_command').isVisible() && !await cell(a, 'read_file').count() &&
          await picker.inputValue() === 'restricted' && await view(b).isVisible(),
          'Filtering tools changed the device selection or restrictions');
        if (await toolPicker.isVisible()) await toolPicker.selectOption('all');
        else await toolsFilters.getByRole('button', { name: en ? /^All/ : /^全部/ }).click();
        await toolsQuery.fill('READ_');
        await cell(a, 'read_file').locator('.policy-actions button').last().click();
        await tab.locator('.policy-editor select[name="mode"]').selectOption('deny');
        await button(en ? 'Stage changes' : '暂存更改').click();
        await dock.waitFor();
        const detailUrl = tab.url();
        await pane.locator('.state-dot').filter({ hasText: statuses[1] }).click();
        check(tab.url() === detailUrl && await dock.isVisible() && !await tab.getByRole('alertdialog').count(),
          'An inactive device status changed the selection or draft');
        await view(b).click();
        const confirm = tab.getByRole('alertdialog');
        await confirm.getByRole('button', { name: en ? 'Cancel' : '取消', exact: true }).click();
        check(await cell(a, 'read_file').getAttribute('data-draft') === '' && await dock.isVisible(),
          'Cancelling a device switch discarded the draft');
        await view(b).press('Enter');
        await confirm.getByRole('button', { name: en ? 'Discard draft' : '放弃草稿', exact: true }).click();
        await cell(b, 'read_file').waitFor();
        await focused(view(b));
        check(await view(b).getAttribute('aria-current') === 'true' && await toolsQuery.inputValue() === 'READ_' &&
          await devicesQuery.inputValue() === 'WORK' && await picker.inputValue() === 'restricted' &&
          !await dock.count() && !await cell(a, 'read_file').count(), 'A→B mixed tools, filters or draft state');
        await privateSearch();
        await tab.goBack();
        await index.waitFor();
        await focused(view(b));
        check(tab.url() === origin + '/policies' && await devicesQuery.inputValue() === 'WORK' &&
          await tab.locator('.policy-conditions .policy-filter-picker').inputValue() === 'restricted' &&
          await index.locator('tbody tr').count() === 2, 'Back did not restore the latest matching policy index');
        await tab.goForward();
        await cell(b, 'read_file').waitFor();
        check(!await dock.count() && await toolsQuery.inputValue() === 'READ_', 'Forward restored edits or dropped tool search');
        await devicesQuery.fill('MISSING');
        await back.click();
        await index.waitFor();
        await focused(devicesQuery);
        check(await devicesQuery.inputValue() === 'MISSING', 'Returning focused a hidden device or lost the latest query');
      } else {
        check(!await pane.isVisible() && await back.isVisible(), 'Narrow workspace lacks an explicit list action');
        await back.click();
        await index.waitFor();
        await focused(view(a));
        check(await devicesQuery.inputValue() === 'WORK', 'Narrow list lost its search');
      }

      await tab.goto(origin + '/policies?axis=tool&tool=run_command');
      await comparison.waitFor();
      await checkRows(comparison);
      await devicesQuery.fill('WORK');
      await view(a).press('Enter');
      await cell(a, 'run_command').waitFor();
      check(await toolsQuery.inputValue() === 'run_command', 'Comparison drill-down lost the tool');
      if (width >= 1366) {
        await devicesQuery.fill('REMOTE');
        await view(b).click();
        await cell(b, 'run_command').waitFor();
        check(await target.innerText() === b && await devicesQuery.inputValue() === 'REMOTE' &&
          await toolsQuery.inputValue() === 'run_command', 'Switching devices broke the comparison drill-down');
        await privateSearch();
      }
      await button(en ? 'Compare this tool' : '对比此工具').click();
      await comparison.waitFor();
      await focused(view(a));
      check(await devicesQuery.inputValue() === 'WORK' && await comparison.locator('tbody tr').count() === 3,
        'Returning from a drill-down lost the comparison or global row');
      await tab.locator('.policy-tool-select').selectOption('cap.logs');
      await comparison.getByText(en ? 'This capability is not declared on this scope.' : '该范围未声明此专有能力。').first().waitFor();
      const unsupported = comparison.locator('tbody tr').filter({ hasText: b });
      await unsupported.waitFor();
      check(await view(a).isVisible() && !await unsupported.locator('[data-policy-device]').count(),
        'Undeclared host capability exposed a drill-down');
      await tab.goto(origin + '/policies?device=' + long);
      await cell(long, 'read_file').waitFor();
      await checkFits();
      check(await target.innerText() === long && !await tab.locator('.crumb-return').count() &&
        await viewList.isVisible() && !await viewList.locator('svg').count(), 'Direct policy URL invented an external origin');
      if (width >= 1366) {
        await view(a).click();
        await cell(a, 'read_file').waitFor();
        check(!await back.count() && !await viewList.locator('svg').count(), 'Switching from a direct visit invented a prior list');
      }
      await viewList.click();
      await index.waitFor();
      await view(unused).click();
      await cell(unused, 'read_file').waitFor();
      await checkFits();
      check(await target.innerText() === unused && await target.evaluate(el => {
        const row = el.closest('.policy-context').getBoundingClientRect();
        const id = el.getBoundingClientRect();
        return id.width > 0 && id.left >= row.left - 1 && id.right <= row.right + 1 &&
          id.top >= row.top - 1 && id.bottom <= row.bottom + 1;
      }), 'The long device ID is clipped beside the status or details link');
      check(!errors.length, errors.join('\n'));
      results.push({ width, height, locale, theme });
    } finally {
      await tab.close();
    }
  }
  return results;
}
