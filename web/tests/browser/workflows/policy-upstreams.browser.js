// Serve web/ with Vite, then use playwright-cli run-code --filename=tests/browser/workflows/policy-upstreams.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const results = [];
  const longModel = 'mock-review/' + 'x'.repeat(110);
  const ids = ['spare', ...Array.from({ length: 25 }, (_, index) => 'pc' + (index + 1))];
  const devices = ids.map(id => ({
    id, generation: 'gen-' + id, enabled: true, online: true, platform: 'linux', shell: '/bin/sh',
    workspace: '/work', canRead: true, canEdit: true, redactionMode: 'off', mcpVisible: true,
  }));
  const defaults = { mode: 'allow', syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 };
  for (const [width, height, locale, theme, role] of [
    [1656, 1033, 'zh-CN', 'dark', 'admin'], [1366, 768, 'en', 'light', 'user'],
    [390, 844, 'zh-CN', 'light', 'user'], [390, 844, 'en', 'dark', 'admin'],
    [320, 640, 'zh-CN', 'dark', 'admin'], [320, 640, 'en', 'light', 'admin'],
  ]) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(5000);
    const errors = [];
    tab.on('pageerror', error => errors.push(error.message));
    const en = locale === 'en';
    const providerName = en ? 'LongReviewProvider'.repeat(3) : '应用开发与运行维护审批上游'.repeat(2);
    const check = (ok, message) => { if (!ok) throw new Error([width, locale, tab.url(), message].join(' · ')); };
    const session = {
      authScope: 'u'.repeat(43), role, userId: 'alice', username: 'alice', displayName: 'Alice',
      authMode: 'proxy_header', authMethod: 'proxy_header', pendingApprovalCount: 0, sudoUntil: null, devices,
    };
    let model = '', enabled = false, providerCount = 12;
    function matrix(global) {
      const scopes = [{ id: '*', name: 'Global' }];
      if (!global) scopes.push(...devices.map(({ id, generation }) => ({ id, name: id, generation })));
      const tools = ['read_file', 'write_file', 'edit_file'].map(name => ({
        name, cells: scopes.map(({ id: scope }) => {
          const auto = enabled && scope === 'pc1' && name !== 'write_file';
          const agentAsk = auto && name === 'edit_file';
          const mode = auto ? 'auto' : name === 'edit_file' && scope === 'pc1' ? 'ask' : '';
          const rule = auto ? { mode, onTimeout: 'deny' } : { mode };
          return {
            scope, revision: 'r-' + name + scope, agentAsk, agentDisabled: false, inherited: defaults,
            explicit: { ...rule, syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
            effective: mode === '' ? defaults : agentAsk ? { ...defaults, mode: 'ask' } : { ...defaults, ...rule },
          };
        }),
      }));
      return { scopes, groups: [{ id: 'files', name: 'Files', tools }],
        ...(!global && { approvalUpstream: { configured: Boolean(model), model } }) };
    }
    const button = name => tab.getByRole('button', { name, exact: true });
    const links = tab.getByRole('navigation', { name: en ? 'Related settings' : '相关设置', exact: true });
    const settings = links.getByRole('link', { name: en ? 'Review provider settings' : '审批上游设置', exact: true });
    const global = links.getByRole('link', { name: en ? 'Global policies' : '全局工具策略', exact: true });
    const row = tool => tab.locator('[data-policy-tool="' + tool + '"][data-policy-scope="pc1"]');
    const noModel = en ? 'No provider is active' : '未启用审批上游';
    const expiry = en ? 'Deny on expiry' : '到期拒绝';
    const checkFits = async () => check(await tab.evaluate(() => {
      const selectors = '[data-page-scroll], .policy-matrix, .policy-links, .policy-disclosure, .upstream-settings, .upstream-row, dialog[open], [role="tooltip"]:popover-open';
      return document.documentElement.scrollWidth <= innerWidth && [...document.querySelectorAll(selectors)].every(el =>
        el.scrollWidth <= el.clientWidth + 1);
    }), 'Policy content requires horizontal scrolling');
    async function checkLinks() {
      await settings.waitFor();
      check(await links.getByRole('link').count() === (role === 'admin' ? 2 : 1) &&
        await global.isVisible() === (role === 'admin'), 'Incorrect global policy access');
      check(!await tab.locator('.policy-matrix details').count(), 'Settings still require an extra disclosure');
      const layout = await links.evaluate(nav => {
        const box = nav.getBoundingClientRect();
        const table = nav.closest('.policy-matrix.table-surface');
        const links = [...nav.querySelectorAll('a')].map(a => a.getBoundingClientRect());
        const separate = links.length === 1 || links[1].top >= links[0].bottom || links[1].x - links[0].right >= 16;
        return {
          inside: table && table.lastElementChild === nav && getComputedStyle(nav).borderTopWidth === '1px',
          inset: links[0].x - box.x, height: box.height, separate,
          fits: links.every(link => link.height >= 30 && link.left >= box.x && link.right <= box.right + 1),
        };
      });
      check(layout.inside && layout.separate && layout.fits && layout.inset === (width <= 390 ? 10 : 12),
        'Settings links are detached or crowded ' + JSON.stringify(layout));
      await checkFits();
      return layout.height;
    }
    async function disclosure(dialog) {
      const info = dialog.locator('.policy-disclosure');
      const text = await info.innerText();
      check(text.includes(model || noModel) && text.includes(en ? 'Inconclusive decisions' : '无法裁决时转人工') &&
        text.includes(en ? 'private code' : '私有代码') && (await dialog.innerText()).includes(expiry),
        'Editing or review omitted the provider, fallback, disclosure or expiry');
      await info.locator('summary').click();
      await info.getByText('path, content, mode', { exact: true }).waitFor();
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
        const request = route.request();
        const { pathname } = new URL(request.url());
        if (request.method() !== 'GET') {
          errors.push(request.method() + ' ' + pathname);
          return route.fulfill({ status: 405 });
        }
        if (pathname === '/api/session') return route.fulfill({ json: session });
        if (pathname === '/api/devices') return route.fulfill({ json: { devices } });
        if (pathname === '/api/policies') return route.fulfill({ json: matrix(false) });
        if (pathname === '/api/admin/policies' && role === 'admin') return route.fulfill({ json: matrix(true) });
        if (pathname === '/api/account') return route.fulfill({ json: { ...session, oauthEnabled: true, providers: [], identities: [] } });
        if (pathname === '/api/account/approval-upstreams') return route.fulfill({ json: {
          items: Array.from({ length: providerCount }, (_, index) => ({
            id: 'mock-' + index, name: index === 0 ? providerName : 'Backup ' + index, active: index === 0 && Boolean(model),
            model: index === 0 && model ? model : 'mock-review/backup', protocol: 'openai_responses', baseUrl: 'https://example.test',
            apiKeyConfigured: false, ruleSetId: null, timeoutSeconds: 5,
          })),
          ruleSets: [], samples: [], revision: 'r1',
        } });
        if (pathname === '/api/tokens') return route.fulfill({ json: { tokens: [], devices: [], toolGroups: [] } });
        if (pathname === '/api/grants') return route.fulfill({ json: { grants: [], devices: [] } });
        return route.fulfill({ status: 404 });
      });

      const heights = new Set();
      for ([enabled, model] of [[false, ''], [false, longModel], [true, ''], [true, longModel]]) {
        await tab.goto(origin + '/policies?device=pc1');
        await row('read_file').waitFor();
        heights.add(await checkLinks());
        const text = await tab.locator('.policy-workspace').innerText();
        check(!text.includes(noModel) && !text.includes(longModel), 'Provider details leaked into the permanent layout');
        for (const tool of enabled ? ['read_file', 'edit_file'] : ['edit_file']) {
          await row(tool).getByRole('button', { name: en ? /View approval settings/ : /查看审批设置/ }).click();
          const tip = tab.getByRole('tooltip');
          const detail = await tip.innerText();
          check(tool === 'read_file' ? detail.includes(model || noModel) && detail.includes(expiry)
            : !detail.includes(noModel) && !detail.includes(longModel), 'The effective rule describes the wrong provider');
          await checkFits();
          await tab.keyboard.press('Escape');
        }
        if (enabled === Boolean(model)) continue;
        await row('write_file').getByRole('button', { name: en ? /^Edit / : /^编辑 / }).click();
        const dialog = tab.getByRole('dialog');
        const mode = dialog.locator('select[name="mode"]');
        check(!await dialog.locator('.policy-disclosure').count(), 'Allow displayed a model warning');
        await mode.selectOption('auto');
        await disclosure(dialog);
        await button(en ? 'Stage changes' : '暂存更改').click();
        await button(en ? 'Review changes (1)' : '复核并保存（1）').click();
        await disclosure(dialog);
        await button(en ? 'Keep editing' : '继续编辑').click();
        await button(en ? 'Discard changes' : '放弃修改').click();
      }
      check(heights.size === 1, 'An unused or long provider name changed the navigation height');

      const url = origin + '/policies?axis=tool&tool=read_file';
      await tab.goto(url);
      const query = tab.getByRole('searchbox', { name: en ? 'Filter devices' : '搜索设备 ID' });
      await query.fill('MISSING');
      await tab.locator('.policy-matrix .empty-state').waitFor();
      await checkLinks();
      await query.fill('PC');
      await tab.locator('[data-policy-device="pc25"]').waitFor();
      const scroll = tab.locator('[data-page-scroll]');
      const back = button(en ? 'Back to Policies' : '返回 工具策略');
      const allRules = tab.getByRole('link', { name: en ? 'View all model review rules' : '查看全部模型审批规则', exact: true });
      const rulesUrl = origin + '/policies?mode=auto';
      const panel = tab.getByRole('tabpanel');
      const services = panel.locator('.upstream-services');
      const coverage = panel.locator('.upstream-coverage');
      const counts = coverage.getByText(en ? 'Devices 1 · Rules 1' : '1 台设备 · 1 项规则', { exact: true });
      const provider = panel.getByRole('region', { name: providerName, exact: true });
      for (const link of role === 'admin' ? [settings, global] : [settings]) {
        await link.scrollIntoViewIfNeeded();
        await link.focus();
        const top = await scroll.evaluate(el => el.scrollTop);
        check(top > 0, 'The long comparison never scrolled');
        await link.press('Enter');
        if (link === settings) {
          await tab.waitForURL(origin + '/account?section=approval-upstreams');
          const name = en ? 'Review providers' : '审批上游';
          await tab.getByRole('tab', { name, selected: true }).waitFor();
          await tab.getByRole('tab', { name: /OIDC/ }).click();
          await tab.waitForURL(origin + '/account?section=identities');
          await tab.getByRole('tab', { name }).click();
          await counts.waitFor();
          const title = panel.getByRole('heading', { name, level: 2, exact: true });
          check(await title.evaluate(el => el.offsetHeight <= 1), 'The tab title is repeated above the settings');
          await services.getByText(en ? '12 saved' : '已配置 12 个', { exact: true }).waitFor();
          const list = panel.getByRole('group', { name: en ? 'Providers' : '上游服务', exact: true });
          check(await list.getByRole('region').count() === providerCount && await list.locator('.state-dot.success').count() === 1 &&
            await provider.locator('.account-row-title .state-dot.success').isVisible() &&
            (await provider.locator('.account-row-title').innerText()).includes(providerName) &&
            !(await panel.locator('.upstream-settings').innerText()).includes(providerName),
            'The provider list lost or duplicated the active provider');
          const rulesBox = await coverage.boundingBox();
          check(rulesBox.y > 0 && rulesBox.y + rulesBox.height <= Math.min(height, (await list.boundingBox()).y),
            'The long provider list pushed rule coverage off screen');
          check(await provider.locator('.upstream-actions').evaluate(el => {
            const rows = Array.from(el.children, action => action.offsetTop);
            return rows[0] === rows[1] && rows[2] === rows[3];
          }), 'One provider action sits on a line of its own');
          await checkFits();
          await allRules.click();
          await tab.waitForURL(rulesUrl);
          await tab.locator('[data-policy-device="pc1"]').waitFor();
          check(await tab.locator('[data-policy-device]').count() === 1 && !await settings.count() &&
            await global.isVisible() === (role === 'admin'), 'All rules opened the wrong list or duplicated provider settings');
          await button(en ? 'Back to Account settings' : '返回 账户设置').click();
          await allRules.and(tab.locator(':focus')).waitFor();
          await back.click();
        } else {
          await tab.waitForURL(origin + '/admin/policies');
          await tab.locator('[data-policy-scope="*"][data-policy-tool="read_file"]').waitFor();
          check(!await links.count(), 'Global policy editing exposed the personal provider link');
          await tab.goBack();
        }
        await link.and(tab.locator(':focus')).waitFor();
        check(tab.url() === url && await query.inputValue() === 'PC' &&
          await tab.locator('.policy-tool-select').inputValue() === 'read_file' &&
          Math.abs(top - await scroll.evaluate(el => el.scrollTop)) <= 1,
          'Returning lost the comparison, query or reading position');
      }
      // A private search narrows the auto index without changing its URL.
      await tab.goto(rulesUrl);
      await settings.click();
      await tab.locator('.upstream-coverage').waitFor();
      check(!await allRules.count(), 'Account offered to reopen the same full model review index');
      await tab.goBack();
      await settings.and(tab.locator(':focus')).waitFor();
      await query.fill('PC1');
      await settings.click();
      await allRules.waitFor();
      check(await tab.evaluate(() => !JSON.stringify(history.state).includes('PC1')), 'Account history exposed the device search');
      await back.click();
      await settings.and(tab.locator(':focus')).waitFor();
      check(tab.url() === rulesUrl && await query.inputValue() === 'PC1', 'Back lost the filtered model review index');

      model = '';
      providerCount = 0;
      const accountUrl = origin + '/account?section=approval-upstreams';
      await tab.goto(accountUrl);
      await allRules.waitFor();
      const fallback = services.getByText(en ? 'Model reviews go to a person' : '模型审批将转人工', { exact: true });
      await fallback.waitFor();
      check(await services.getByText(en ? 'Inactive' : '未启用', { exact: true }).isVisible() &&
        !await panel.locator('.card').count(), 'The inactive provider state is missing or has an empty card');
      check(await panel.locator('.upstream-settings').evaluate(el => {
        const [services, rules] = el.children;
        const textSize = getComputedStyle(document.body).fontSize;
        return services.children[1].offsetLeft === rules.children[1].offsetLeft && [services, rules].every(row => {
          const [label, value, actions] = row.children;
          const l = label.getBoundingClientRect(), v = value.getBoundingClientRect(), a = actions.getBoundingClientRect();
          return getComputedStyle(label).fontSize === textSize && getComputedStyle(value).fontSize === textSize &&
            l.right < v.left && l.bottom > v.top && l.top < v.bottom &&
            (innerWidth <= 390 ? a.top >= v.bottom && a.left === l.left : a.left >= v.right && a.right === row.getBoundingClientRect().right);
        });
      }), 'Setting labels, values or actions do not align');
      const singleLine = el => el.offsetHeight <= parseFloat(getComputedStyle(el).lineHeight) + 1;
      check(await counts.evaluate(singleLine) && (en || await services.locator('dd').first().evaluate(singleLine)),
        'Rule counts or Chinese fallback wrapped');
      await checkFits();
      providerCount = 1;
      await tab.reload();
      await fallback.waitFor();
      await provider.getByText(en ? 'Inactive' : '未启用', { exact: true }).waitFor();
      enabled = false;
      await tab.reload();
      const noRules = coverage.getByText(en ? 'No rules' : '暂无规则', { exact: true });
      await noRules.waitFor();
      await services.getByText(en ? '1 saved' : '已配置 1 个', { exact: true }).waitFor();
      check(!await allRules.count() && !await fallback.count() &&
        await provider.getByText(en ? 'Inactive' : '未启用', { exact: true }).isVisible(),
        'An inactive provider with no rules lost its status or still warns about model review');
      providerCount = 0;
      await tab.reload();
      await noRules.waitFor();
      await services.getByText(en ? 'None added' : '未添加', { exact: true }).waitFor();
      check(!await panel.locator('.card').count() && await coverage.locator('a[href="/policies"]').isVisible(),
        'No providers left an empty surface or removed the configuration link');
      await checkFits();
      check(!errors.length, errors.join('\n'));
      results.push({ width, height, locale, theme, role, footer: [...heights][0] });
    } finally {
      await tab.close();
    }
  }
  return results;
}
