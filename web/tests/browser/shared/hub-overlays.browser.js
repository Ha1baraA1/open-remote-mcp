// Run against local Vite with playwright-cli run-code --filename=tests/browser/shared/hub-overlays.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const devices = [{
    id: 'workstation', generation: 'fixture-1', description: 'Linux build host', platform: 'linux',
    workspace: '/work', shell: '/bin/sh', enabled: true, online: true, mcpVisible: true,
    redactionMode: 'off', configStatus: 'applied', canRead: true, canEdit: true, hasContext: true,
    agent: { version: 'v1.2.3', os: 'linux', arch: 'amd64', variant: 'standard', canUpdate: true },
  }];
  const redaction = { enabled: false, publicIPs: false, privateIPs: false, phones: false };
  const fixtures = {
    '/api/session': {
      devices, userId: 'owner', displayName: 'Owner', role: 'user', pendingApprovalCount: 0,
      authScope: 'a'.repeat(43), authMode: 'proxy_header', authMethod: 'proxy_header',
    },
    '/api/devices': { devices, updatesConfigured: true, releaseSourceUrl: 'https://example.test/releases/' },
    '/api/grants': { devices, grants: [], mcpUrl: origin + '/mcp' },
    '/api/tokens': { devices, tokens: [], toolGroups: [] },
    '/api/devices/workstation/context': { context: 'Build output in /work/dist.', maxBytes: 4096, recommendedBytes: 1000 },
    '/api/devices/workstation/runtime': { revision: 'r1', state: { debug: false, logOutput: 'stdout' } },
    '/api/devices/workstation/output-redaction': {
      revision: 'r1', baseline: { ...redaction, ruleCount: 0 }, outputRedaction: { ...redaction, rules: [], exceptions: [] },
    },
    '/api/devices/workstation/releases': { versions: [
      { version: 'v1.4.0', selectionId: 'release-1', publishedAt: '2026-11-04T12:00:00Z', prerelease: false },
    ] },
  };
  const results = [];
  for (const locale of ['zh-CN', 'en']) {
    const tab = await page.context().newPage();
    const errors = [];
    tab.setDefaultTimeout(5000);
    tab.on('pageerror', error => errors.push(error.message));
    const drawer = tab.getByRole('dialog', { name: 'workstation', exact: true });
    const editor = tab.locator('dialog[open].modal--structured:not([role=alertdialog])');
    const confirm = tab.getByRole('alertdialog');
    const button = (scope, name) => scope.getByRole('button', { name });
    const check = (ok, message) => { if (!ok) throw new Error(message); };
    let scenario;
    try {
      await tab.addInitScript(locale => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', 'system');
        localStorage.setItem('remote-mcp.devices.view', 'cards');
        window.EventSource = class extends EventTarget { close() {} };
      }, locale);
      await tab.route('**/api/**', route => {
        const req = route.request();
        const { pathname } = new URL(req.url());
        if (req.method() === 'GET' && Object.hasOwn(fixtures, pathname)) return route.fulfill({ json: fixtures[pathname] });
        errors.push(req.method() + ' ' + pathname);
        return route.fulfill({ status: 404 });
      });

      for (const [theme, width, height] of [['dark', 1366, 768], ['light', 320, 568]]) {
        scenario = [locale, theme, width].join('-');
        await tab.setViewportSize({ width, height });
        await tab.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' });
        await tab.goto(origin + '/devices');
        const open = tab.locator('#device-workstation .device-identity-button');
        await open.waitFor();

        async function inspect(layer, name, depth) {
          const issues = await layer.evaluate((dialog, depth) => {
            const failures = [];
            const bounds = dialog.getBoundingClientRect();
            if (document.querySelectorAll('dialog[open]').length !== depth ||
              !dialog.contains(document.elementFromPoint(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2))) {
              failures.push('wrong active dialog');
            }
            if (bounds.left < 0 || bounds.top < 0 || bounds.right > innerWidth || bounds.bottom > innerHeight) failures.push('off screen');
            for (const el of dialog.querySelectorAll('header, .modal-body, .side-drawer-body, footer')) {
              if (el.scrollWidth > el.clientWidth + 1) failures.push('horizontal scroll ' + el.className);
            }
            for (const el of dialog.querySelectorAll('header .side-drawer-close, footer .button')) {
              const rect = el.getBoundingClientRect();
              if (rect.top < bounds.top || rect.bottom > bounds.bottom || rect.left < bounds.left || rect.right > bounds.right ||
                el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1) failures.push('clipped ' + el.textContent);
            }
            return failures;
          }, depth);
          check(!issues.length, name + ' ' + issues.join(', '));
        }

        await button(tab, /^(创建设备|New Device)$/).first().click();
        await inspect(editor, 'new device', 1);
        await editor.locator('.side-drawer-close').click();
        await open.click();
        await inspect(drawer, 'drawer', 1);
        await button(drawer, /设备上下文|Device context/).click();
        const text = editor.locator('textarea[name=context]');
        const draft = 'Build output in /work/dist.\n' + 'artifact'.repeat(150);
        await text.fill(draft);
        await inspect(editor, 'context', 2);
        await tab.keyboard.press('Escape');
        await inspect(confirm, 'confirm', 3);
        const cancel = button(confirm, /^(取消|Cancel)$/);
        check(await cancel.evaluate(el => document.activeElement === el), 'Unsafe initial focus');
        await tab.mouse.click(2, 2);
        check(await confirm.isVisible(), 'Backdrop dismissed an alert');
        await cancel.click();
        check(await text.inputValue() === draft, 'Cancelled discard lost the draft');
        await inspect(editor, 'resumed context', 2);
        await editor.locator('.side-drawer-close').click();
        await button(confirm, /^(放弃修改|Discard changes)$/).click();
        await editor.waitFor({ state: 'hidden' });
        await inspect(drawer, 'resumed drawer', 1);
        for (const [label, ready] of [
          [/运行设置|Runtime settings/, '.agent-runtime-current'],
          [/输出脱敏|Output redaction/, '.device-redaction textarea'],
          [/版本更新|Update version/, 'select[name=version]'],
        ]) {
          await button(drawer, label).click();
          await editor.locator(ready).first().waitFor();
          await inspect(editor, ready, 2);
          await editor.locator('.side-drawer-close').click();
          await editor.waitFor({ state: 'hidden' });
        }

        await tab.goto(origin + '/tokens');
        await button(tab, /^(新建令牌|New token)$/).first().click();
        await inspect(editor, 'new token', 1);
        check(await editor.locator('input[name=tool_preset]').first().evaluate(el =>
          el.getBoundingClientRect().bottom > el.nextElementSibling.getBoundingClientRect().top), 'Detached radio label');
        await editor.locator('.side-drawer-close').click();
        check(!errors.length, errors.join('\n'));
        results.push(scenario);
      }
    } catch (error) {
      throw new Error(scenario + ' ' + error.message + '\n' + errors.join('\n'));
    } finally {
      await tab.close();
    }
  }
  return results;
}
