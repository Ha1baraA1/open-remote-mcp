// Run against Vite with playwright-cli run-code --filename=tests/browser/device-config/device-config-layout.browser.js.
async page => {
  const { origin, hash } = new URL(page.url());
  const id = 'workstation';
  const path = '/api/devices/' + id + '/config';
  const url = origin + '/devices/config/' + id;
  const reported = {
    workspace: '/srv/project', files: { allowed_roots: null, deny_names: null, deny_paths: null, readonly_paths: null },
    search: {}, terminal: { shell: '', login_env: true, env: {} },
  };
  const local = {
    deviceId: id, generation: 'gen-a', online: true, platform: 'linux', status: 'unmanaged', stateRevision: 1,
    desiredVersion: 0, appliedVersion: 0, reportedVersion: 0, managedState: 'absent', desired: null, reported,
    reportedAt: new Date(Date.now() - 480000).toISOString(), startupConfig: null, startupDiff: [], fallbacks: [],
    isolatedPaths: [], pendingChanges: [], localRestrictions: null, localRestrictionsSet: false,
    capabilities: { configSchema: 1, managedFields: [], shells: [] },
    canRead: true, canEdit: true, canQueue: true, requiresOnline: false,
  };
  const device = {
    id, generation: local.generation, platform: 'linux', description: 'Build host', workspace: reported.workspace,
    shell: '/bin/bash', enabled: true, mcpVisible: true, online: true, offlineSince: null,
    canRead: true, canEdit: true, configStatus: local.status, redactionMode: 'off',
  };
  const session = {
    authScope: 'v'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner', role: 'user',
    authMode: 'proxy_header', authMethod: 'proxy_header', devices: [device], pendingApprovalCount: 0, sudoUntil: null,
  };
  const desired = {
    version: 1, source: 'published', createdBy: 'owner', createdAt: local.reportedAt,
    config: { ...reported, workspace: '/srv/desired' }, envMeta: {}, unsupportedFields: [], missingFields: [],
  };
  const results = [];
  for (const [width, height] of [[320, 640], [390, 844], [1366, 768]]) {
    for (const locale of ['zh-CN', 'en']) for (const colorScheme of ['dark', 'light']) {
      const context = await page.context().browser().newContext({
        viewport: { width, height }, colorScheme, reducedMotion: 'reduce', hasTouch: width < 500,
      });
      const tab = await context.newPage();
      const label = locale + '-' + colorScheme + '-' + width;
      const text = (zh, en) => locale === 'zh-CN' ? zh : en;
      const check = (ok, why) => { if (!ok) throw new Error(why); };
      const button = name => tab.getByRole('button', { name, exact: true });
      const edit = tab.getByRole('tab', { name: text('编辑', 'Edit'), exact: true });
      const effective = tab.getByRole('tab', { name: text('生效配置', 'Effective'), exact: true });
      const history = tab.getByRole('tab', { name: text('版本历史', 'History'), exact: true });
      const adopt = button(text('纳管当前本机配置', 'Adopt current host configuration'));
      const workspace = tab.getByLabel(text('工作目录', 'Workspace'), { exact: true });
      const discard = button(text('放弃修改', 'Discard changes'));
      const review = button(text('检查并预览差异', 'Review changes'));
      const dialog = tab.getByRole('alertdialog');
      const cancel = dialog.getByRole('button', { name: text('取消', 'Cancel'), exact: true });
      const body = tab.locator('.device-config .page-frame-body');
      const source = tab.locator('.config-edit-source');
      const scroll = tab.locator('.device-config [data-page-scroll]');
      const shot = async step => {
        if (hash === '#config-shots') await tab.screenshot({ path: '.playwright-cli/config-' + label + '-' + step + '.png' });
      };
      const fits = async () => {
        const wide = await tab.locator('main, [data-page-scroll], .page-frame-body, .page-frame-dock, .config-summary, .config-editor-form, .modal-body')
          .evaluateAll(nodes => nodes.filter(n => n.clientWidth && n.scrollWidth > n.clientWidth + 1).map(n => n.className));
        check(!wide.length, 'Horizontal overflow ' + wide.join(', '));
      };
      const verifyFirstField = async () => {
        await workspace.waitFor();
        const box = await workspace.boundingBox();
        const viewport = await scroll.boundingBox();
        check(await scroll.evaluate(el => el.scrollTop) === 0 && box.y >= viewport.y &&
          box.y + box.height <= viewport.y + viewport.height && box.height >= 32 && await workspace.isEditable(),
        'Workspace is outside the initial scroll area ' + JSON.stringify({ box, viewport }));
        await fits();
        return Math.round(viewport.height);
      };
      let snapshot = local;
      let historyStatus = 200;
      let audit = false;
      let pending;
      const checks = [], errors = [];
      tab.setDefaultTimeout(5000);
      tab.on('pageerror', error => errors.push(error.message));
      try {
        await tab.addInitScript(({ locale, id, authScope }) => {
          localStorage.setItem('remote-mcp.locale', locale);
          localStorage.setItem('remote-mcp.theme', 'system');
          localStorage.setItem('remote-mcp.devices.view', 'cards');
          window.EventSource = class extends EventTarget {
            constructor() {
              super();
              const emit = (type, data) => this.dispatchEvent(new MessageEvent(type, { data: JSON.stringify(data) }));
              window.emitConfig = () => emit('device_config', { deviceId: id });
              queueMicrotask(() => emit('ready', { authScope }));
            }
            close() {}
          };
        }, { locale, id, authScope: session.authScope });
        await tab.route('**/api/**', async route => {
          const request = route.request();
          const { pathname } = new URL(request.url());
          const reply = json => route.fulfill({ json });
          if (request.method() === 'GET') {
            if (pathname === '/api/session') return reply(audit ? { ...session, role: 'admin' } : session);
            if (pathname === '/api/session/probe') return reply({ eventStreamLimit: false });
            if (pathname === '/api/devices') return reply({ devices: [device] });
            if (pathname === '/api/grants') return reply({ grants: [], devices: [device] });
            if (pathname === '/api/tokens') return reply({ tokens: [], devices: [device], toolGroups: [] });
            if (pathname === path) return reply(snapshot);
            if (pathname === path + '/versions') return historyStatus === 200
              ? reply({ versions: [] }) : route.fulfill({ status: historyStatus });
            if (audit && pathname === '/api/admin/audit/devices/workstation/config') return reply({
              ...local, ownerUserId: 'owner-b', ownerDisplayName: 'Orchard', canEdit: false, canRead: false, canQueue: false,
              reported: null, capabilities: null, managedState: 'ok', status: 'applied', reportedVersion: 2, desiredVersion: 2, appliedVersion: 2,
            });
          }
          if (request.method() === 'POST' && pathname === path + '/check') {
            const input = request.postDataJSON();
            checks.push(input);
            if (request.headers()['if-match'] !== JSON.stringify(snapshot.generation) ||
              input.expectedVersion !== snapshot.desiredVersion || input.stateRevision !== snapshot.stateRevision) {
              errors.push('Incorrect preview preconditions');
            }
            if (pending) await pending;
            return reply({
              valid: true, matchesDesired: false, fields: [], unsupportedFields: [], missingFields: [],
              escalations: input.adopt ? [] : [{ field: 'workspace' }],
              changes: input.adopt ? [] : [{ field: 'workspace', op: 'change', before: reported.workspace, after: input.config.workspace }],
            });
          }
          errors.push(request.method() + ' ' + pathname);
          return route.fulfill({ status: 405 });
        });

        await tab.goto(origin + '/devices');
        await tab.locator('#device-workstation .device-identity-button').click();
        const opener = tab.getByRole('dialog', { name: id }).locator('.device-config-button');
        await opener.click();
        await tab.waitForURL(url);
        await tab.locator('html[lang="' + locale + '"][data-theme="' + colorScheme + '"]').waitFor();
        await adopt.waitFor();
        check(!(await body.innerText()).includes('v0') && (await body.innerText()).includes(text('本机启动配置', 'Local startup configuration')),
          'Local configuration appeared as a managed version');
        await fits();
        await shot('effective');
        await adopt.click();
        await cancel.waitFor();
        check(checks.length === 1 && checks[0].adopt && !('config' in checks[0]), 'Adoption preview sent an edited configuration');
        await cancel.click();
        await scroll.evaluate(el => { el.scrollTop = el.scrollHeight; });
        await edit.click();
        const bodyHeight = await verifyFirstField();
        check((await source.innerText()).includes(text('本机配置', 'local configuration')) &&
          !await adopt.count() && !await body.locator('.config-summary').count(), 'Unmanaged edit mixed adoption and publishing');
        check(await review.isDisabled() && await discard.isDisabled(), 'Clean draft allowed submission');
        await shot('edit');
        await workspace.fill('/srv/draft');
        await workspace.press('Enter');
        check(checks.length === 1 && await review.isEnabled(), 'Enter bypassed the review button');
        await verifyFirstField();
        await review.click();
        await dialog.getByText('/srv/draft', { exact: true }).waitFor();
        await dialog.getByText(text(/扩大 Agent/, /widens what/)).waitFor();
        check(checks.length === 2 && checks[1].config.workspace === '/srv/draft' && !checks[1].adopt, 'Wrong review payload');
        await cancel.click();
        await history.click();
        await body.getByText(text(/还没有版本/, /No versions yet/)).waitFor();
        check(!await body.locator('.config-summary, .notice, form').count() && !await adopt.count(), 'History repeated editing controls');
        await shot('history');
        if (width === 320 && colorScheme === 'dark') {
          const empty = body.locator('[data-empty-kind="history"]');
          await empty.waitFor();
          historyStatus = 503;
          await button(text('刷新', 'Refresh')).click();
          const retry = body.getByRole('alert').getByRole('button', { name: text('重试', 'Retry') });
          await retry.waitFor();
          check(!await empty.count(), 'Failed configuration history refresh still claimed no versions');
          historyStatus = 200;
          await retry.click();
          await empty.waitFor();
          check(!await body.getByRole('alert').count(), 'History did not recover on retry');
        }
        await effective.click();
        await adopt.click();
        await dialog.getByText(text(/替换当前草稿/, /replace the current draft/)).waitFor();
        await cancel.click();
        await edit.click();
        const back = tab.locator('.crumb-return');
        check((await back.getAttribute('aria-label')).includes(id), 'Return target omitted the device');
        await back.click();
        await cancel.and(tab.locator(':focus')).waitFor();
        await cancel.click();
        check(await workspace.inputValue() === '/srv/draft', 'Cancel lost the draft');
        await tab.goBack();
        await dialog.getByRole('button', { name: text('放弃并离开', 'Discard and leave') }).click();
        await opener.and(tab.locator(':focus')).waitFor();

        if (width === 320) {
          snapshot = { ...local, status: 'applied', desiredVersion: 1, appliedVersion: 1, reportedVersion: 1,
            desired, reported: desired.config, managedState: 'ok', localRestrictionsSet: true,
            localRestrictions: { root_boundaries: ['/srv'], deny_names: null, deny_paths: null, readonly_paths: null, deny_tools: null, shells: null },
          };
          await tab.goto(url);
          await body.getByText(text('托管配置 v1', 'Managed configuration v1'), { exact: true }).waitFor();
          check((await body.locator('.config-summary').innerText()).match(/v1/g).length === 1, 'Repeated an aligned version');
          await edit.click();
          await verifyFirstField();
          await body.getByText('/srv', { exact: true }).waitFor();
          check((await source.innerText()).includes('v1') && await workspace.inputValue() === desired.config.workspace, 'Managed edit used the wrong base');
          await workspace.fill('/srv/review');
          let resume;
          pending = new Promise(resolve => { resume = resolve; });
          try {
            await review.click();
            await tab.locator('form[aria-busy=true]').waitFor();
            await back.click();
            await tab.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
            check(tab.url() === url && !await dialog.count() && await workspace.isDisabled(), 'Preview allowed a competing navigation or edit');
          } finally {
            resume();
            pending = undefined;
          }
          const publish = dialog.getByRole('button', { name: text('确认并发布', 'Confirm and publish') });
          await publish.waitFor();
          check(await publish.isEnabled(), 'A valid review was blocked');
          snapshot = { ...snapshot, stateRevision: 2 };
          await tab.evaluate(() => window.emitConfig());
          await dialog.getByText(text(/复核期间配置状态已变化/, /configuration state changed during review/)).waitFor();
          check(await publish.isDisabled(), 'An outdated preview allowed publication');
          await cancel.click();
          check(await review.isDisabled() && await workspace.inputValue() === '/srv/review', 'A conflicting draft was accepted or dropped');
          await discard.click();
          snapshot = { ...local, status: 'queued', online: false, desiredVersion: 1, desired,
            pendingChanges: [{ field: 'workspace', op: 'change', before: reported.workspace, after: desired.config.workspace }],
          };
          await tab.reload();
          await edit.click();
          await body.getByText(text(/重新确认/, /review it again/)).waitFor();
          check(!(await body.innerText()).includes('v0') && await workspace.inputValue() === desired.config.workspace, 'Queue mixed host and target');
          await verifyFirstField();
          await shot('queued');
          await body.locator('details summary').click();
          await body.getByText(reported.workspace, { exact: true }).waitFor();
          snapshot = { ...snapshot, status: 'diverged', requiresOnline: true, canEdit: false, canQueue: false, managedState: 'reset' };
          await tab.reload();
          await body.getByText(text(/Hub 不会自动覆盖/, /will not overwrite/)).waitFor();
          check(!await edit.count() && await button(text('重新发布', 'Republish')).isDisabled(), 'Read-only divergence allowed edits');
          snapshot = { ...local, status: 'rejected', desiredVersion: 1, desired,
            attempt: { version: 1, state: 'rejected', error: { result: 'rejected', message: 'Outside configured boundary' } },
            fallbacks: [{ field: 'terminal.shell', configured: '/bin/zsh', effective: '/bin/sh', reason: 'shell_unavailable' }],
          };
          await tab.reload();
          await edit.click();
          await body.getByRole('alert').getByText(/Outside configured boundary/).waitFor();
          await body.getByText('shell_unavailable', { exact: true }).waitFor();
          await fits();
          snapshot = { ...local, online: false, canRead: false, canEdit: false, canQueue: false, reported: null, reportedAt: undefined, managedState: '' };
          await tab.reload();
          await body.getByText(text(/尚未上报配置/, /has not reported/)).waitFor();
          check(!await edit.count() && !await adopt.count() && !await body.locator('.config-summary h2').count(), 'Invented a local configuration');
          audit = true;
          await tab.goto(origin + '/admin/audit/devices/workstation/config');
          await body.getByText('Orchard', { exact: true }).waitFor();
          await body.getByText(text('托管配置 v2', 'Managed configuration v2'), { exact: true }).waitFor();
          check(!await edit.count() && !await adopt.count() && !await body.locator('form').count() &&
            !(await body.innerText()).includes(reported.workspace), 'Read-only audit exposed private configuration or actions');
        }
        check(!errors.length, errors.join(', '));
        results.push({ label, bodyHeight });
      } catch (error) {
        throw new Error([label, tab.url(), ...errors, error.message].join(' '));
      } finally {
        await context.close();
      }
    }
  }
  return results;
}
