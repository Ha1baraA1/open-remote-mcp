// Run with playwright-cli run-code --filename=tests/browser/devices/device-drawer.browser.js against Vite.
// Open /#drawer-shots first to also save screenshots under .playwright-cli/device-drawer/.
async page => {
  const { origin, hash } = new URL(page.url());
  const results = [];
  const now = Date.now();
  const workspace = '/home/owner/projects/' + 'continuous-path-'.repeat(7) + 'workspace';
  const roots = ['/home/owner/src', '/opt/toolchains', '/srv/exports', '/mnt/资料', '/var/log/builds', '/mnt/' + 'longpath'.repeat(18)];
  const grantName = 'Workspace client · ' + 'continuous'.repeat(6);
  const tokenName = '连续集成与部署工具 · ' + 'release'.repeat(9);
  const telemetry = {
    lastHeartbeatAt: new Date(now - 5000).toISOString(), rttMs: 23, uptimeSec: 90061,
    memBytes: 67108864, memLimitBytes: 134217728, goroutines: 21,
    activeCalls: 0, activeJobs: 0, pendingResults: 0, pendingResultBytes: 0,
  };
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  for (const [locale, theme, width, height, deep] of [
    ['zh-CN', 'dark', 1366, 768, true],
    ['en', 'light', 390, 844, true],
    ['zh-CN', 'light', 320, 640, false],
  ]) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(4500);
    const label = locale + '-' + theme + '-' + width;
    const zh = locale === 'zh-CN';
    const shot = async stage => {
      if (hash === '#drawer-shots') await tab.screenshot({ path: '.playwright-cli/device-drawer/' + label + '-' + stage + '.png' });
    };
    const errors = [];
    tab.on('pageerror', error => errors.push(error.message));
    const main = {
      id: 'workstation', generation: 'generation-a', platform: 'linux',
      description: zh ? '构建、测试与发布环境' : 'Build, test and release environment',
      workspace, shell: '/bin/bash', allowedRoots: roots, enabled: true, mcpVisible: true, online: true,
      connectedAt: new Date(now - 3600000).toISOString(), offlineSince: null, telemetry,
      agent: { version: 'v1.2.3', os: 'linux', arch: 'amd64', variant: 'standard', canUpdate: true },
      hostEnv: { hostname: 'workstation.local', osUser: 'owner', instanceId: 'workstation-instance' },
      hasContext: true, redactionMode: 'combined', canRead: true, canEdit: true, configStatus: 'unmanaged',
      targetVersion: 'v1.2.4',
    };
    const offline = {
      ...main, id: 'build-' + 'x'.repeat(26), online: false, connectedAt: undefined, configStatus: 'unconfirmed',
      description: zh
        ? '这台设备主要负责桌面端构建、自动化测试和发布前检查。共享项目需在指定工作目录运行，其他项目请切换到开发设备。夜间任务结束后请及时释放资源，避免影响第二天的验证。'
        : 'integration-buildrunner-' + 'build-and-release'.repeat(13),
      offlineSince: new Date(now - 7200000).toISOString(), canEdit: false, requiresOnline: true, allowedRoots: [roots[5]],
    };
    const disabled = { ...offline, id: 'retired', enabled: false, allowedRoots: [] };
    const archive = {
      id: 'archive', generation: 'generation-b', description: '', platform: '', workspace: '', shell: '',
      enabled: true, mcpVisible: false, online: false, canRead: false, canEdit: false,
      offlineSince: null, hasContext: false, redactionMode: 'off',
    };
    const devices = [main, offline, disabled, archive];
    const session = {
      authScope: 'a'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user',
      authMode: 'proxy_header', authMethod: 'proxy_header', devices, pendingApprovalCount: 0, sudoUntil: null,
    };
    const scope = visibility => ({ mode: 'selected', devices: { workstation: { visibility }, retired: { visibility } } });
    const grant = {
      id: 'build-client', ownerUserId: 'owner', ownerDisplayName: 'Owner', issuedAt: '2026-03-01T00:00:00Z',
      lastUsedAt: '2026-03-02T00:00:00Z', expiresAt: '2030-01-01T00:00:00Z', absoluteExpiresAt: '2030-01-02T00:00:00Z',
      refreshable: true, scopeRevision: 'grant-1', deviceScope: scope('inherit'),
      client: { id: 'app-a', name: grantName, static: true, authMethod: 'none', redirectUris: [], grantTypes: ['authorization_code'] },
    };
    const token = {
      id: 'ci', grantId: 'grant-ci', name: tokenName, createdAt: grant.issuedAt, expired: false, scopeRevision: 'r1',
      ownerDisplayName: 'Owner', ownerUserId: 'owner', allowedTools: [], deviceScope: scope('hidden'),
    };
    grant.deviceScope.devices[offline.id] = { visibility: 'inherit' };
    const tokens = [
      token, { ...token, id: 'nightly', grantId: 'grant-nightly', name: 'Nightly backup · ' + 'archive-'.repeat(7), deviceScope: scope('visible') },
      ...Array.from({ length: 21 }, (_, index) => ({
        ...token, id: 'job-' + index, grantId: 'grant-job-' + index, deviceScope: scope('inherit'),
        name: ['Demo Desktop', 'Demo Desktop', 'Build Console', grantName, 'Runner', 'Runner'][index] || 'Job ' + index,
        createdAt: index === 5 ? '2026-03-02T00:00:00Z' : token.createdAt,
      })),
      { ...token, id: 'expired', name: 'Expired credential', expired: true },
      { ...token, id: 'excluded', name: 'Out of scope', deviceScope: { mode: 'selected', devices: {} } },
    ];
    const writes = [];
    let slowTokens = deep ? Promise.withResolvers() : null;
    let tokenError = false;
    const drawer = device => tab.getByRole('dialog', { name: device.id, exact: true });
    const opener = device => tab.locator('#device-' + device.id + ' .device-identity-button');
    const focused = locator => locator.and(tab.locator(':focus')).waitFor();
    const detail = drawer(main);
    const body = detail.locator('.side-drawer-body');
    const policy = detail.locator('a[href="/policies?device=workstation"]');
    const lifecycle = detail.locator('details.device-detail-lifecycle');
    const authRows = detail.locator('.device-auth-list > li');
    const authToggle = device => drawer(device).locator('.device-auth-toggle');
    const verifyCount = async (device, total, types) => {
      const toggle = authToggle(device);
      await toggle.waitFor();
      check((await toggle.innerText()).includes('(' + total + ')') && await toggle.getAttribute('aria-expanded') === 'false',
        'Wrong default authorization count or disclosure state for ' + device.id);
      const parts = toggle.locator('.device-auth-count');
      check(types ? await parts.innerText() === types : !await parts.count(), 'Authorization breakdown includes an empty type');
      check(!await drawer(device).locator('.device-auth-list').isVisible(), 'An unopened list exposed credentials');
    };
    const visibility = detail.getByRole('switch', { name: zh ? '默认在 MCP 列表中显示' : 'Default MCP visibility', exact: true });
    const runtime = zh ? '运行设置' : 'Runtime settings';
    const update = zh ? '版本更新' : 'Update version';
    const cancel = tab.getByRole('alertdialog').getByRole('button', { name: zh ? '取消' : 'Cancel', exact: true });
    const risk = zh ? ['轮换令牌', '禁用', '删除'] : ['Rotate token', 'Disable', 'Delete'];
    const firstScreen = async locator => {
      const box = await locator.boundingBox();
      check(box && box.x >= 0 && box.y >= 0 && box.x + box.width <= width + 1 && box.y + box.height <= height + 1,
        'Outside first screen: ' + locator + ' ' + JSON.stringify(box));
    };
    const noOverflow = async dialog => {
      const bad = await dialog.locator('.side-drawer-body, .side-drawer-header, .device-card-summary, dd, li, summary, a, button, code').evaluateAll(
        items => items.filter(item => item.clientWidth > 0 && item.scrollWidth > item.clientWidth + 1)
          .map(item => [item.className, item.clientWidth, item.scrollWidth]));
      check(!bad.length, 'Horizontal overflow: ' + JSON.stringify(bad));
    };
    const verifyLongSummary = async (device, readOnly) => {
      const reported = drawer(device);
      const summary = reported.locator('.device-card-summary');
      const expand = reported.locator('.device-summary-toggle');
      const edit = reported.locator('.device-note-button');
      await expand.waitFor();
      check(await expand.getAttribute('aria-expanded') === 'false' && await summary.evaluate(node => node.scrollHeight > node.clientHeight),
        'Long summary did not start collapsed');
      check(await edit.count() === (readOnly ? 0 : 1), 'Read-only summary edit permissions changed');
      await expand.press('Enter');
      await focused(expand);
      check(await expand.innerText() === (zh ? '收起简介' : 'Collapse summary'), 'Missing visible collapse action');
      check(await summary.innerText() === device.description && await summary.evaluate(node =>
        getComputedStyle(node).userSelect !== 'none' && node.scrollHeight <= node.clientHeight + 1),
        'Expanded summary lost text or remained clipped');
      await noOverflow(reported);
      await shot(readOnly ? 'summary-readonly' : 'summary');
      await expand.press('Space');
      await focused(expand);
      check(await expand.getAttribute('aria-expanded') === 'false', 'Keyboard collapse failed');
    };
    const statuses = zh ? ['在线', '离线', '已禁用', '尚未连接'] : ['Online', 'Offline', 'Disabled', 'Never connected'];
    const readStatus = async locator => {
      const source = tab.url();
      const layers = await tab.locator('dialog[open]').count();
      check(await locator.evaluate(node => !node.closest('a, button') && getComputedStyle(node).userSelect !== 'none'),
        'A read-only status became an action');
      await locator.click();
      await locator.selectText();
      check(await locator.evaluate(node => window.getSelection().toString().trim() === node.textContent.trim()),
        'Status text cannot be selected');
      check(tab.url() === source && await tab.locator('dialog[open]').count() === layers, 'Reading a status changed the page or dialog');
    };
    const verifyList = async compact => {
      const list = tab.locator('#device-inventory');
      await list.locator(compact ? '.device-row' : '.device-card').first().waitFor();
      const overflow = await list.locator('[data-device-card], td, .state-dot, .badge, .device-config-cell').evaluateAll(nodes =>
        nodes.filter(node => node.scrollWidth > node.clientWidth + 1).map(node => [node.className, node.clientWidth, node.scrollWidth]));
      check(!overflow.length, 'Clipped device fields: ' + JSON.stringify(overflow));
      for (const [index, device] of devices.entries()) {
        const row = list.locator('#device-' + device.id);
        const status = row.locator('.state-dot');
        check(await status.innerText() === statuses[index], 'Wrong device status');
        if (!index || deep) await readStatus(status);
        check(await row.locator('a[href^="/devices/config/"]').count() === Number(device.canRead),
          'Configuration link ignored device permissions');
      }
      if (compact) {
        const cell = list.locator('#device-workstation .device-config-cell');
        await readStatus(cell.getByText(zh ? '未托管' : 'Unmanaged', { exact: true }));
        await cell.getByRole('link', { name: zh ? '查看 workstation 的配置' : 'View configuration for workstation', exact: true }).waitFor();
        const snapshot = zh ? '查看 ' + offline.id + ' 的配置快照' : 'View snapshot for ' + offline.id;
        await list.getByRole('link', { name: snapshot, exact: true }).waitFor();
      } else {
        await readStatus(list.locator('#device-workstation .device-update-badge'));
        await readStatus(list.locator('#device-' + offline.id + ' .device-alerts .badge:not(.device-update-badge)'));
      }
      await shot(compact ? 'compact' : 'cards');
    };
    const cycleStatus = async () => {
      for (const [index, next] of [[1, offline], [2, disabled], [3, archive], [0, main]]) {
        devices[0] = { ...next, id: main.id, generation: main.generation, mcpVisible: main.mcpVisible };
        await tab.evaluate(() => window.refreshDevice());
        await detail.locator('.side-drawer-header').getByText(statuses[index], { exact: true }).waitFor();
        check(await detail.getByRole('meter').count() === (index === 0 ? 1 : 0), 'Stale live telemetry after status change');
        check(await detail.locator('.device-report-empty').count() === (index === 3 ? 1 : 0), 'Incorrect report state on refresh');
      }
      devices[0] = main;
    };
    const overview = async readOnly => {
      await verifyCount(main, 24, 'OAuth 1 · PAT 23');
      check(await body.evaluate(element => element.scrollTop) === 0, 'Drawer opened below the summary');
      for (const locator of [
        detail.locator('.device-identity-name'), detail.locator('.copy-inline'), detail.locator('.side-drawer-close'),
        detail.getByText(zh ? '在线' : 'Online', { exact: true }), detail.getByText(main.agent.version, { exact: true }),
        detail.locator('time[datetime="' + main.connectedAt + '"]'), detail.getByText(/64 MiB.*50%/),
      ]) await firstScreen(locator);
      const management = detail.locator('.device-environment-actions');
      check(await management.getByRole('link').count() === (readOnly ? 3 : 2) &&
        await management.locator('button[aria-haspopup="dialog"]').count() === (readOnly ? 0 : 5),
        'Wrong management actions for device permissions');
      const badges = management.locator(':scope > .badge');
      check(await badges.evaluateAll(nodes => nodes.every(node =>
        node.previousElementSibling.getAttribute('aria-describedby') === node.id)),
        'Management status lost its accessible association');
      await policy.waitFor();
      await detail.getByText(zh ? /隐藏不会撤销授权/ : /Hiding a device keeps access intact/).waitFor();
      check(await detail.locator('.device-config-button').isEnabled(), 'Missing configuration link');
      for (const name of [runtime, update]) {
        check(await detail.getByRole('button', { name, exact: true }).count() === (readOnly ? 0 : 1), 'Wrong permissions: ' + name);
      }
      if (readOnly) {
        check(!await detail.locator('form, .device-note-button, .device-indicator-button, [role=switch], .device-detail-lifecycle').count(),
          'Version details exposed device mutations');
        await detail.locator('a[href="/devices?device=workstation"]').waitFor();
        await detail.getByText(main.mcpVisible ? (zh ? 'MCP 默认可见' : 'MCP visible by default')
          : (zh ? 'MCP 默认隐藏' : 'MCP hidden by default'), { exact: true }).waitFor();
      } else {
        check(await detail.locator('.device-indicator-button').count() === 2, 'Missing context or redaction');
        check(!await lifecycle.evaluate(node => node.open), 'Lifecycle actions expanded on open');
        for (const name of risk) check(!await detail.getByRole('button', { name, exact: true }).count(), 'Exposed ' + name);
      }
      await noOverflow(detail);
      await shot(readOnly ? 'versions' : 'overview');
      if (deep) for (const badge of await badges.all()) await readStatus(badge);
      if (deep) await cycleStatus();
    };
    const followPolicy = async () => {
      await policy.click();
      await tab.waitForURL(origin + '/policies?device=workstation');
      await tab.locator('[data-policy-tool="read_file"][data-policy-scope="workstation"]').waitFor();
      await tab.locator('.crumb-return').click();
      await focused(policy);
      await firstScreen(policy);
    };
    const verifyAuthNavigation = async () => {
      const source = tab.url();
      const sourceKey = await tab.evaluate(() => history.state.key);
      for (const [index, name, href, exit] of [
        [0, grantName, '/grants?grant=build-client', 'Escape'],
        [1, tokenName, '/tokens?token=ci', 'Escape'],
        [4, 'Demo Desktop', '/tokens?token=job-1', 'Close'],
        [22, 'Job 19', '/tokens?token=job-19', 'Back'],
      ]) {
        const row = authRows.nth(index);
        const fields = await row.locator('.device-auth-kind, .device-auth-access, .device-auth-hint').all();
        check(fields.length === (index === 4 ? 3 : 2), 'Incomplete credential metadata');
        for (const text of fields) {
          await text.click();
          check(tab.url() === source && await detail.isVisible() && await text.evaluate(el =>
            !el.closest('a, button') && getComputedStyle(el).cursor !== 'pointer'), 'Reading credential metadata navigated');
        }
        const link = row.getByRole('link', { name, exact: true });
        check(await link.getAttribute('href') === href, 'Credential name targets the wrong object');
        await link.scrollIntoViewIfNeeded();
        const top = await body.evaluate(el => el.scrollTop);
        if (exit === 'Back') await link.press('Enter');
        else await link.click();
        await tab.waitForURL(origin + href);
        const credential = tab.getByRole('dialog');
        await credential.locator('.access-drawer-heading').getByText(name, { exact: true }).waitFor();
        if (index === 4) await credential.locator('.access-drawer-heading').getByText(/#job-1$/).waitFor();
        if (exit === 'Escape') await tab.keyboard.press('Escape');
        else if (exit === 'Close') await credential.locator('.side-drawer-close').click();
        else await tab.goBack();
        await tab.waitForURL(source);
        await focused(link);
        await firstScreen(link);
        check(await tab.evaluate(() => history.state.key) === sourceKey &&
          await authToggle(main).getAttribute('aria-expanded') === 'true' &&
          Math.abs(await body.evaluate(el => el.scrollTop) - top) <= 1, 'Authorization return lost the source entry, group or scroll');
      }
    };
    try {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' });
      await tab.addInitScript(({ locale, authScope }) => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', 'system');
        localStorage.setItem('remote-mcp.devices.view', 'cards');
        window.EventSource = class extends EventTarget {
          constructor() {
            super();
            const emit = (name, data) => this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(data) }));
            queueMicrotask(() => emit('ready', { authScope }));
            window.refreshDevice = () => emit('devices', { deviceId: 'workstation', kind: 'updated' });
          }
          close() {}
        };
        Object.defineProperty(navigator, 'clipboard', { value: { writeText: async value => { window.copied = value; } } });
      }, { locale, authScope: session.authScope });
      await tab.route('**/api/**', async route => {
        const request = route.request();
        const { pathname } = new URL(request.url());
        if (request.method() !== 'GET') {
          writes.push([request.method(), pathname, request.headers()['if-match'], request.postDataJSON()]);
          if (request.method() !== 'PATCH' || pathname !== '/api/devices/workstation') return route.fulfill({ status: 405 });
          Object.assign(main, request.postDataJSON());
          return route.fulfill({ json: { device: main } });
        }
        if (pathname === '/api/session') return route.fulfill({ json: session });
        if (pathname === '/api/devices') return route.fulfill({ json: {
          devices, updatesConfigured: true, releaseSourceUrl: 'https://releases.example.test/',
        } });
        if (pathname === '/api/grants') return route.fulfill({ json: { grants: [grant], devices } });
        if (pathname === '/api/tokens') {
          if (slowTokens) await slowTokens.promise;
          if (tokenError) return route.fulfill({ status: 503 });
          return route.fulfill({ json: { tokens, devices, toolGroups: [] } });
        }
        if (pathname === '/api/policies') {
          const defaults = { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 };
          const scopes = [{ id: '*', name: 'Default' }, { id: main.id, name: main.id, generation: main.generation }];
          return route.fulfill({ json: {
            approvalDefaults: defaults, approvalUpstream: { configured: false, model: '' }, scopes,
            groups: [{ id: 'files', name: 'Files', tools: [{ name: 'read_file', cells: scopes.map(({ id: scope }) => ({
              scope, revision: 'r1', explicit: { mode: '', syncHumanTimeoutSeconds: null, asyncHumanTimeoutSeconds: null },
              inherited: { mode: 'allow', ...defaults }, effective: { mode: 'allow', ...defaults }, agentDisabled: false, agentAsk: false,
            })) }] }],
          } });
        }
        return route.fulfill({ status: 404 });
      });
      await tab.goto(origin + '/devices');
      await tab.locator('html[data-theme="' + theme + '"]').waitFor();
      await verifyList(false);
      await tab.getByRole('button', { name: zh ? '紧凑列表' : 'Compact list', exact: true }).click();
      await verifyList(true);
      await tab.getByRole('button', { name: zh ? '卡片视图' : 'Card view', exact: true }).click();
      const search = tab.locator('.device-page').getByRole('searchbox');
      await search.fill('worksta');
      await opener(main).press('Enter');
      if (slowTokens) {
        await detail.getByText(zh ? /正在读取关联授权/ : /Loading associated authorizations/).waitFor();
        check(!await authToggle(main).count(), 'An incomplete request displayed a partial or zero count');
        slowTokens.resolve();
        slowTokens = null;
      }
      await overview(false);
      check(!await detail.locator('.device-summary-toggle').count(), 'A short summary received an unnecessary toggle');
      const paths = detail.locator('details.device-detail-paths');
      const pathsToggle = paths.locator('summary');
      check(!await paths.evaluate(node => node.open) && (await pathsToggle.innerText()).includes('6'), 'Root count or default disclosure');
      await detail.getByText(workspace, { exact: true }).waitFor();
      await pathsToggle.press('Enter');
      for (const path of roots) await detail.getByText(path, { exact: true }).waitFor();
      const lastRoot = detail.getByText(roots[5], { exact: true });
      await lastRoot.scrollIntoViewIfNeeded();
      check(await lastRoot.evaluate(node => {
        const range = document.createRange();
        range.selectNodeContents(node);
        const style = getComputedStyle(node);
        return style.userSelect !== 'none' && range.toString() === node.textContent && node.scrollHeight <= node.clientHeight + 1;
      }), 'Long root path cannot be selected or is clipped');
      await noOverflow(detail);
      await shot('paths');
      await pathsToggle.click();
      await authToggle(main).scrollIntoViewIfNeeded();
      await shot('access-collapsed');
      await authToggle(main).press('Enter');
      await authRows.last().waitFor();
      check(!writes.length && await visibility.isChecked(), 'Expanding authorizations changed default visibility');
      check(await authToggle(main).getAttribute('aria-expanded') === 'true', 'Authorization disclosure did not expand');
      check(await authRows.count() === 24 && !await detail.getByText(/Expired credential|Out of scope/).count(),
        'Expired or excluded credentials appeared as authorized');
      for (const [index, text] of (zh ? ['继承（可见）', '强制隐藏', '强制可见'] : ['Inherited (visible)', 'Forced hidden', 'Forced visible']).entries()) {
        const row = authRows.nth(index);
        await row.getByText(text, { exact: true }).waitFor();
        await row.getByText(index ? 'PAT' : 'OAuth', { exact: true }).waitFor();
        check((await row.innerText()).includes(index ? tokens[index - 1].name : grantName), 'Missing full authorization name');
      }
      const distinct = authRows.nth(5);
      for (const i of [0, 1]) {
        await authRows.nth(i + 3).locator('.device-auth-hint').getByText(new RegExp('#job-' + i + '$')).waitFor();
      }
      check(!await distinct.locator('.device-auth-hint').count() && !await authRows.nth(6).locator('.device-auth-hint').count(),
        'Unique names or different credential types gained a redundant date');
      const times = await Promise.all([7, 8].map(index => authRows.nth(index).locator('.device-auth-hint').innerText()));
      check(times[0] !== times[1] && times.every(time => !time.includes('#')), 'Different issue times still exposed identifiers');
      await noOverflow(detail);
      await distinct.scrollIntoViewIfNeeded();
      await shot('authorizations');
      if (deep) {
        await verifyAuthNavigation();
        const edit = detail.getByRole('button', { name: zh ? '编辑简介' : 'Edit summary', exact: true });
        await edit.click();
        const editor = detail.getByRole('textbox');
        await editor.fill('Draft');
        await detail.locator('.side-drawer-close').click();
        await focused(cancel);
        await cancel.click();
        check(await editor.inputValue() === 'Draft', 'Cancel lost the summary draft');
        await editor.press('Escape');
        await focused(cancel);
        await cancel.click();
        await focused(editor);
        check(await editor.inputValue() === 'Draft', 'Cancel did not retain the summary or input focus');
        await editor.press('Escape');
        await tab.getByRole('alertdialog').getByRole('button', { name: zh ? '放弃修改' : 'Discard changes' }).click();
        await focused(edit);
        check(!writes.length, 'Discarding the summary submitted a write');
        await edit.click();
        await editor.fill('x'.repeat(256));
        await editor.press('Control+Enter');
        await detail.locator('.device-summary-toggle').waitFor();
        await verifyLongSummary(main, false);
        await edit.click();
        await editor.fill('Short note');
        await editor.press('Control+Enter');
        await detail.getByText('Short note', { exact: true }).waitFor();
        check(!await detail.locator('.device-summary-toggle').count(), 'Saved short summary retained the expanded control');
        await authToggle(main).click();
        await visibility.click();
        await detail.locator('[role=switch][aria-checked=false]').waitFor();
        await verifyCount(main, 24, 'OAuth 1 · PAT 23');
        await authToggle(main).click();
        await authRows.first().getByText(zh ? '继承（隐藏）' : 'Inherited (hidden)', { exact: true }).waitFor();
        check(await authRows.count() === 24 && await visibility.getAttribute('aria-checked') === 'false', 'Hiding revoked access');
        await authRows.nth(2).getByText(zh ? '强制可见' : 'Forced visible', { exact: true }).waitFor();
        await lifecycle.locator('summary').press('Enter');
        for (const name of risk) {
          const action = lifecycle.getByRole('button', { name, exact: true });
          await action.press('Enter');
          await focused(cancel);
          check((await tab.getByRole('alertdialog').innerText()).includes(main.id), 'Missing confirmation target');
          await cancel.click();
          await focused(action);
        }
        await noOverflow(detail);
        await shot('lifecycle');
        await followPolicy();
      }
      await tab.keyboard.press('Escape');
      await focused(opener(main));
      check(await search.inputValue() === 'worksta' && await tab.locator('[data-device-card]').count() === 1, 'Device filters lost');
      await search.fill('');

      const card = tab.locator('#device-' + offline.id);
      await card.locator('.device-summary-toggle').press('Enter');
      check(await card.locator('.device-card-summary[data-expanded]').innerText() === offline.description,
        'The list card lost summary text');
      await card.locator('.device-summary-toggle').press('Enter');
      await opener(offline).click();
      const reported = drawer(offline);
      await firstScreen(reported.locator('.side-drawer-close'));
      await firstScreen(reported.locator('.copy-inline'));
      const id = reported.locator('.device-identity-name');
      await firstScreen(id);
      check(await id.innerText() === offline.id, 'Long device ID was truncated');
      const nameBox = await id.boundingBox();
      const actions = await reported.locator('.copy-inline, .side-drawer-close').evaluateAll(nodes =>
        nodes.map(node => node.getBoundingClientRect().toJSON()));
      check(nameBox.x + nameBox.width <= actions[0].left && actions[0].right <= actions[1].left,
        'Long device ID overlaps Copy or Close');
      await firstScreen(reported.getByText(main.agent.version, { exact: true }));
      await firstScreen(reported.locator('time[datetime="' + offline.offlineSince + '"]'));
      await reported.locator('.copy-inline').click();
      check(await tab.evaluate(() => window.copied) === offline.id, 'Copy lost the long device ID');
      await verifyLongSummary(offline, false);
      await verifyCount(offline, 1, 'OAuth 1');
      await authToggle(offline).press('Enter');
      await reported.locator('.device-auth-link[href="/grants?grant=build-client"]').waitFor();
      check(!await reported.getByRole('meter').count() && !await reported.getByRole('button', { name: runtime }).count(),
        'Offline device exposed a live reading or runtime settings');
      await reported.getByRole('link', { name: zh ? /查看快照/ : /View snapshot/ }).waitFor();
      const singlePath = reported.locator('.device-detail-paths summary');
      check((await singlePath.innerText()).includes('1'), 'Single root count missing');
      await singlePath.click();
      await reported.getByText(roots[5], { exact: true }).waitFor();
      await noOverflow(reported);
      await tab.keyboard.press('Escape');
      await opener(disabled).click();
      await drawer(disabled).getByText(zh ? '未配置额外根目录' : 'No additional roots', { exact: true }).waitFor();
      await verifyCount(disabled, 24, 'OAuth 1 · PAT 23');
      await drawer(disabled).getByText(zh ? /访问已暂停/ : /Access is paused/).waitFor();
      await authToggle(disabled).click();
      await drawer(disabled).getByText(zh ? '启用后强制可见' : 'When enabled · Forced visible', { exact: true }).waitFor();
      await tab.keyboard.press('Escape');
      await opener(archive).click();
      const never = drawer(archive);
      await never.locator('.device-report-empty').waitFor();
      await verifyCount(archive, 0, '');
      await authToggle(archive).click();
      await never.getByText(zh ? /当前没有可访问此设备/ : /No active OAuth grants/).waitFor();
      check(!await never.getByText('—', { exact: true }).count() && !await never.locator('time, .device-auth-list').count(),
        'Never-connected device shows empty report rows or unrelated grants');
      check(!await never.locator('.device-config-button:is(:enabled, a[href])').count(), 'Unreported configuration became actionable');
      await noOverflow(never);
      await shot('never');

      await tab.goto(origin + '/versions');
      const versionSearch = tab.locator('.versions-page').getByRole('searchbox');
      await versionSearch.fill('worksta');
      const name = tab.getByRole('button', { name: main.id, exact: true });
      await name.press('Enter');
      await overview(true);
      if (deep) {
        await followPolicy();
        await authToggle(main).click();
        await verifyAuthNavigation();
      }
      await tab.keyboard.press('Escape');
      await focused(name);
      check(await versionSearch.inputValue() === 'worksta' && await tab.locator('#version-device-list tbody tr').count() === 1, 'Version filters lost');
      await versionSearch.fill(offline.id);
      const offlineName = tab.getByRole('button', { name: offline.id, exact: true });
      await offlineName.click();
      await verifyLongSummary(offline, true);
      await verifyCount(offline, 1, 'OAuth 1');
      await tab.keyboard.press('Escape');
      await focused(offlineName);
      await versionSearch.fill(archive.id);
      const archiveName = tab.getByRole('button', { name: archive.id, exact: true });
      await archiveName.click();
      await verifyCount(archive, 0, '');
      await authToggle(archive).click();
      await never.getByText(zh ? /当前没有可访问此设备/ : /No active OAuth grants/).waitFor();
      check(!await never.getByRole('switch').count(), 'A read-only empty list exposed visibility editing');
      await tab.keyboard.press('Escape');
      await focused(archiveName);
      if (deep) {
        tokenError = true;
        await tab.goto(origin + '/devices?device=workstation');
        await detail.locator('.device-detail-authorizations [role=alert]').waitFor();
        check(!await authToggle(main).count() && !await authRows.count(), 'A failed read displayed an empty or stale list');
        await visibility.waitFor();
      }
      const expected = deep ? [{ description: 'x'.repeat(256) }, { description: 'Short note' }, { mcpVisible: false }]
        .map(payload => ['PATCH', '/api/devices/workstation', '"generation-a"', payload]) : [];
      check(JSON.stringify(writes) === JSON.stringify(expected), 'Unexpected device change: ' + JSON.stringify(writes));
      check(!errors.length, errors.join('\n'));
      results.push(label);
    } catch (error) {
      throw new Error(label + ' ' + tab.url() + ' ' + error.message + '\n' + errors.join('\n') + '\n' +
        await tab.locator('body').innerText());
    } finally {
      slowTokens?.resolve();
      await tab.close();
    }
  }
  return results;
}
