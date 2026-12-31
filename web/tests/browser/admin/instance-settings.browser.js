// Serve web/ with Vite, then run playwright-cli run-code --filename=tests/browser/admin/instance-settings.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const reports = [];
  for (const locale of ['zh-CN', 'en']) for (const theme of ['light', 'dark']) {
    for (const [width, height] of [[1366, 768], [1440, 900], [1864, 1033], [390, 844], [320, 640]]) {
      const context = await page.context().browser().newContext({ viewport: { width, height },
        hasTouch: width < 500, reducedMotion: 'reduce' });
      const tab = await context.newPage();
      const id = [locale, theme, width].join(' ');
      const check = (ok, message) => { if (!ok) throw new Error(id + ' ' + message); };
      const label = (zh, en) => locale === 'zh-CN' ? zh : en;
      const errors = [], writes = [], previews = [];
      const authScope = 's'.repeat(43);
      const settings = {
        allowSelfRegistration: false, selfRegistrationAvailable: false, agentReleaseUrl: '', agentReleaseConfigured: true,
        approvalDefaults: { syncHumanTimeoutSeconds: 60, asyncHumanTimeoutSeconds: 900 }, approvalDefaultsRevision: 'd1',
        executionRetention: { retentionDays: 14, maxRetainedJobs: 500 }, executionRetentionRevision: 'r1',
        outputRedaction: {
          enabled: false, phones: true, publicIPs: false, privateIPs: false, exceptions: ['127.0.0.1'],
          rules: ['A', 'B', 'C'].map(name => ({ name: 'Reference ' + name, pattern: name + '-[0-9]{4}', exceptions: [] })),
        },
        outputRedactionRevision: 'o1',
      };
      tab.setDefaultTimeout(5000);
      tab.on('pageerror', e => errors.push(e.message));
      const group = tab.locator('.output-redaction');
      const button = (name, scope = tab) => scope.getByRole('button', { name, exact: true });
      const cancel = scope => button(label('取消', 'Cancel'), scope).click();
      const preview = group.locator('.redaction-preview-toggle');
      const protection = group.getByRole('button', { name: /^(编辑内置保护|收起内置保护|Edit protection|Collapse protection)$/ });
      const source = tab.locator('[name=agentReleaseUrl]');
      const timeout = tab.locator('[name=syncHumanTimeoutSeconds]');
      const save = group.locator('.redaction-footer .primary');
      const rule = group.locator('[data-redaction-rule="1"]');
      const pattern = rule.locator('input[dir=ltr]');
      const sample = group.locator('.redaction-fields > label > textarea:not([readonly])');
      const result = group.locator('textarea[readonly]');
      const confirm = tab.getByRole('alertdialog');
      const row = id => tab.locator('[aria-labelledby=' + id + '-title]');
      const toggle = id => row(id).locator('.settings-summary > button');
      const editRedaction = toggle('redaction');
      const refresh = button(label('刷新', 'Refresh'));
      const activate = async control => {
        if (theme === 'dark') {
          await control.focus();
          await tab.keyboard.press('Enter');
        } else if (width < 500) await control.tap();
        else await control.click();
      };
      async function visibleField(input) {
        const bounds = await input.evaluate(el => {
          const scroll = el.closest('[data-page-scroll]').getBoundingClientRect();
          const actions = document.querySelector('.redaction-footer').getBoundingClientRect();
          const field = el.getBoundingClientRect();
          return { y: Math.round(field.top), bottom: Math.ceil(field.bottom), start: Math.max(0, scroll.top),
            end: Math.min(innerHeight, scroll.bottom, actions.top) };
        });
        check(bounds.y >= bounds.start - 1 && bounds.bottom <= bounds.end + 1, 'field hidden ' + JSON.stringify(bounds));
        return bounds.y;
      }
      const fits = async () => check(await tab.evaluate(() => document.documentElement.scrollWidth <= innerWidth &&
        [...document.querySelectorAll('[data-page-scroll], .admin-settings, .settings-row, .settings-summary, .redaction-group, .redaction-footer')]
          .every(el => el.scrollWidth <= el.clientWidth + 1)), 'content overflows');
      async function navigateAway() {
        if (width < 980) await button(label('更多', 'More')).click();
        await tab.locator('a.nav-link[href="/admin/users"]:visible').click();
      }
      try {
        await tab.addInitScript(({ locale, theme }) => {
          localStorage.setItem('remote-mcp.locale', locale);
          localStorage.setItem('remote-mcp.theme', theme);
          window.EventSource = class extends EventTarget {
            constructor() {
              super();
              queueMicrotask(() => this.dispatchEvent(new MessageEvent('ready', {
                data: JSON.stringify({ authScope: 's'.repeat(43), devices: [], pendingApprovalCount: 0, sudoUntil: null }),
              })));
            }
            close() {}
          };
        }, { locale, theme });
        await tab.route('**/api/**', route => {
          const req = route.request();
          const path = new URL(req.url()).pathname;
          const json = value => route.fulfill({ json: value });
          if (req.method() === 'GET') {
            if (path === '/api/session') return json({
              authScope, userId: 'admin', username: 'admin', displayName: 'Manager', role: 'admin', authMode: 'proxy_header',
              authMethod: 'proxy_header', hasPassword: false, canLogout: false, devices: [], pendingApprovalCount: 0, sudoUntil: null,
            });
            if (path === '/api/admin/settings') return json(settings);
            if (path === '/api/admin/maintenance') return json({ paused: false, debugAvailable: false, debugEnabled: false, instanceHost: 'hub.example.test' });
            if (path === '/api/admin/users') return json({ users: [] });
            return route.fulfill({ status: 404 });
          }
          const body = req.postDataJSON();
          if (path === '/api/admin/settings/preview-redaction' && req.method() === 'POST') {
            previews.push(body);
            if (body.outputRedaction.rules[1].pattern === '[') return route.fulfill({
              status: 400, contentType: 'application/problem+json',
              json: { code: 'output_redaction_invalid', errors: [{ field: 'rules[1].pattern', code: 'invalid' }] },
            });
            return json({ preview: 'masked B' });
          }
          if (path !== '/api/admin/settings' || req.method() !== 'PATCH') return route.fulfill({ status: 405 });
          writes.push(body);
          if (body.agentReleaseUrl === 'http://example.test/releases/') return route.fulfill({ status: 400 });
          if ('agentReleaseUrl' in body) settings.agentReleaseUrl = body.agentReleaseUrl;
          else if ('outputRedaction' in body) {
            if (body.expectedRevision !== settings.outputRedactionRevision) return route.fulfill({ status: 409 });
            settings.outputRedaction = body.outputRedaction;
            settings.outputRedactionRevision += 'x';
          } else return route.fulfill({ status: 400 });
          return json(settings);
        });
        await tab.goto(origin + '/admin/settings');
        await editRedaction.waitFor({ timeout: 12000 });
        check(await tab.locator('html').getAttribute('data-theme') === theme, 'wrong theme');
        const summary = await tab.locator('.admin-settings').evaluate(el => ({
          rows: [...el.children].map(item => item.offsetHeight),
          actions: el.querySelectorAll('.primary').length,
          cards: el.querySelectorAll('.card').length,
        }));
        check(!summary.actions && !summary.cards && !await tab.locator('.admin-settings input, .admin-settings textarea').count() &&
          summary.rows.length === 5 && await tab.locator('.settings-summary > button[aria-expanded=false]').count() === 4,
          'summary opened editors, cards or redundant actions');
        check((await row('approval-defaults').innerText()).includes(label('异步 15 分钟', 'Async 15 min')) &&
          (await row('execution-retention').innerText()).includes('500') &&
          (await row('redaction').innerText()).includes(label('自定义正则 3 条', 'Custom patterns (3)')), 'Missing saved values');
        check(!await tab.locator('[aria-labelledby=registration-title] [role=switch]').count(), 'read-only registration allows changes');
        check(await refresh.count() === 1 && await refresh.evaluate(el => Boolean(el.closest('.page-heading-actions'))) &&
          !await tab.locator('.settings-toolbar').count(), 'Refresh should only occupy the page heading');
        await fits();
        if (width < 500) await tab.locator('[data-page-scroll]').evaluate(el => { el.scrollTop = el.scrollHeight; });
        await activate(editRedaction);
        await group.getByRole('switch').and(tab.locator(':focus')).waitFor();
        await visibleField(group.getByRole('switch'));
        check(await save.isDisabled() && await group.locator('.redaction-rule-toggle').count() === 3,
          'Editing without changes enabled save or hid existing rules');
        const addRule = button(label('添加规则', 'Add rule'));
        await activate(addRule);
        const added = group.locator('[data-redaction-rule="3"]');
        const name = added.locator('input').first();
        check(await name.evaluate(el => el === document.activeElement) && !await added.locator('[aria-invalid=true]').count(),
          'new rule lacked focus or was marked invalid before entry');
        const nameY = await visibleField(name);
        await tab.keyboard.type('Reference D');
        await tab.keyboard.press('Tab');
        check(await added.locator('input[dir=ltr]').evaluate(el => el === document.activeElement), 'Tab skipped the new rule pattern');
        await tab.keyboard.type('D-[0-9]+');
        await activate(preview);
        const sampleY = await visibleField(sample);
        await visibleField(group.getByText(label(/发送至当前 Hub/, /sends the sample and rules to this Hub/)));
        check(!previews.length && !writes.length && await name.inputValue() === 'Reference D', 'expansion submitted or lost a draft');
        await activate(preview);
        await cancel(group.locator('.redaction-footer'));
        check(!await added.count(), 'cancel did not remove new rule');
        await editRedaction.and(tab.locator(':focus')).waitFor();
        const help = tab.locator('[aria-labelledby=execution-retention-title] .help-icon-btn');
        await help.focus();
        await tab.keyboard.press('Enter');
        await tab.getByRole('tooltip').getByText(label(/已决审批/, /resolved approvals/)).waitFor();
        await tab.keyboard.press('Escape');

        await activate(editRedaction);
        await group.getByRole('switch').click();
        check(await save.evaluate(el => el.getBoundingClientRect().bottom <= innerHeight && el.getBoundingClientRect().top > 0),
          'draft save out of view at switch');
        await protection.click();
        const exception = group.locator('.redaction-group > .field textarea');
        check(await exception.inputValue() === '127.0.0.1', 'missing saved exception');
        await exception.fill('x'.repeat(513));
        await protection.click();
        await group.locator('.redaction-group > .redaction-field-error').waitFor();
        await protection.click();
        await exception.fill('192.0.2.4');
        await group.getByRole('checkbox', { name: label('公网 IP', 'Public IPs') }).check();
        await protection.click();
        await activate(addRule);
        await button(label('删除规则', 'Delete rule'), added).click();
        check(!await added.count() && await group.locator('.redaction-summary').getByText(label('公网 IP', 'Public IPs')).isVisible(),
          'discarding a new rule lost earlier draft changes');
        await rule.locator('button.redaction-rule-toggle').click();
        await pattern.fill('[');
        await rule.locator('button.redaction-rule-toggle').click();
        await preview.click();
        await group.getByText(label(/发送至当前 Hub/, /sends the sample and rules to this Hub/)).waitFor();
        await sample.fill('B-1234');
        const run = button(label('预览脱敏', 'Preview redaction'));
        await run.click();
        await rule.locator('input[aria-invalid=true]').waitFor();
        await rule.locator('button.redaction-rule-toggle').click();
        await preview.click();
        await rule.locator('p[role=alert]').waitFor();
        await group.locator('.notice-error').waitFor();
        await fits();
        await rule.locator('button.redaction-rule-toggle').click();
        check(await pattern.inputValue() === '[', 'rule error discarded input');
        await pattern.fill('B-[0-9]+');
        await preview.click();
        check(await sample.inputValue() === 'B-1234', 'sample lost after collapse');
        await run.click();
        await result.waitFor();
        check(await result.inputValue() === 'masked B' && await group.locator('.redaction-fields[role=group]').evaluate(el =>
          document.activeElement === el), 'preview did not reveal the result');
        await visibleField(result);
        check(previews.length === 2 && previews[1].sample === 'B-1234' && previews[1].outputRedaction.publicIPs &&
          previews[1].outputRedaction.rules[1].pattern === 'B-[0-9]+' && !writes.length, 'preview changed settings or missed draft');
        await fits();
        await pattern.fill('B-[0-9]{3,6}');
        check(!await result.count(), 'outdated preview remained after edit');
        await preview.click();
        const release = row('release-source');
        await activate(toggle('release-source'));
        for (const undo of ['cancel', 'clear']) {
          await source.fill('http://example.test/releases/');
          await release.locator('.primary').click();
          await release.locator('[role=alert]').waitFor();
          if (undo === 'cancel') {
            await cancel(release);
            await activate(toggle('release-source'));
          }
          else await source.fill('');
          await release.locator('[role=alert]').waitFor({ state: 'hidden' });
          check(await release.locator('.primary').isDisabled() && await source.inputValue() === '', 'source error or draft remained after undo');
        }
        await source.fill('https://example.test/releases/');
        await activate(toggle('approval-defaults'));
        await timeout.fill('42');
        await timeout.press('Escape');
        check(await toggle('approval-defaults').innerText() === label('继续编辑', 'Resume editing') &&
          (await row('approval-defaults').innerText()).includes(label('同步 60 秒', 'Sync 60 s')), 'Collapse lost or published draft');
        await activate(toggle('approval-defaults'));
        await timeout.and(tab.locator(':focus')).waitFor();
        check(await timeout.inputValue() === '42', 'Timeout draft lost on collapse');
        settings.executionRetention.maxRetainedJobs = 750;
        settings.executionRetentionRevision = 'r2';
        await refresh.click();
        await row('execution-retention').locator('.settings-value').filter({ hasText: '750' }).waitFor();
        check(await source.inputValue() === 'https://example.test/releases/' && await pattern.inputValue() === 'B-[0-9]{3,6}' &&
          await timeout.inputValue() === '42', 'Header refresh overwrote an independent draft');
        await tab.getByRole('tab', { name: label('运行维护', 'Maintenance') }).click();
        await tab.waitForURL(origin + '/admin/maintenance');
        await tab.getByRole('tab', { name: label('运行维护', 'Maintenance'), selected: true }).waitFor();
        check(!await confirm.count() && !await group.isVisible(), 'Tab change discarded or exposed drafts');
        await tab.getByRole('tab', { name: label('常规设置', 'General') }).click();
        await tab.waitForURL(origin + '/admin/settings');
        await tab.getByRole('tab', { name: label('常规设置', 'General'), selected: true }).waitFor();
        check(await source.inputValue() === 'https://example.test/releases/' && await pattern.inputValue() === 'B-[0-9]{3,6}' &&
          await timeout.inputValue() === '42' && !await confirm.count(), 'Tab change cleared another group');
        await tab.locator('.setting-form .primary').click();
        await tab.locator('.setting-form .primary').waitFor({ state: 'hidden' });
        check(writes.length === 3 && Object.keys(writes[2]).length === 1 && writes[2].agentReleaseUrl === 'https://example.test/releases/' &&
          await pattern.inputValue() === 'B-[0-9]{3,6}' && await timeout.inputValue() === '42', 'release save crossed group boundaries');
        await cancel(tab.locator('[aria-labelledby=approval-defaults-title]'));
        await navigateAway();
        await cancel(confirm);
        await confirm.waitFor({ state: 'hidden' });
        check(!await timeout.count() && await pattern.inputValue() === 'B-[0-9]{3,6}', 'navigation cancel lost draft');
        await save.click();
        await save.waitFor({ state: 'hidden' });
        const saved = writes.at(-1);
        check(writes.length === 4 && Object.keys(saved).length === 2 && saved.expectedRevision === 'o1' &&
          saved.outputRedaction.enabled && saved.outputRedaction.publicIPs &&
          saved.outputRedaction.exceptions[0] === '192.0.2.4' && !JSON.stringify(saved).includes('B-1234'),
          'baseline save lost changes, included sample or omitted revision');
        await activate(editRedaction);
        await group.getByRole('switch').click();
        await cancel(group.locator('.redaction-footer'));
        await activate(editRedaction);
        await group.getByRole('switch', { checked: true }).waitFor();
        await group.getByRole('switch').click();
        await navigateAway();
        await button(label('放弃修改', 'Discard changes'), confirm).click();
        await tab.waitForURL(origin + '/admin/users');
        check(writes.length === 4 && !errors.length, 'discard submitted data or client errors occurred ' + errors.join('\n'));
        reports.push({ id, rows: summary.rows, nameY, sampleY });
      } catch (error) {
        throw new Error([id, ...errors, error.message].join('\n'));
      } finally {
        await context.close();
      }
    }
  }
  return reports;
}
