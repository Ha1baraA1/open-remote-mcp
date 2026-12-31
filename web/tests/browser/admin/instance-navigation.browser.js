// Run with playwright-cli run-code --filename=tests/browser/admin/instance-navigation.browser.js against an isolated Console.
async page => {
  const origin = new URL(page.url()).origin;
  const reports = [];
  for (const [width, height] of [[1366, 768], [390, 844], [320, 640]]) {
    const context = await page.context().browser().newContext({ viewport: { width, height }, reducedMotion: 'reduce' });
    const tab = await context.newPage();
    tab.setDefaultTimeout(5000);
    const check = (ok, message) => { if (!ok) throw new Error(width + ' ' + message); };
    const errors = [], reads = [];
    const settings = {
      allowSelfRegistration: false, selfRegistrationAvailable: true, agentReleaseUrl: '', agentReleaseConfigured: true,
      approvalDefaults: { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 900 }, approvalDefaultsRevision: 'a1',
      executionRetention: { retentionDays: 14, maxRetainedJobs: 500 }, executionRetentionRevision: 'r1',
      outputRedaction: { enabled: false, phones: false, publicIPs: false, privateIPs: false, exceptions: [], rules: [] },
      outputRedactionRevision: 'o1',
    };
    const maintenance = { paused: false, debugEnabled: false, debugAvailable: true, instanceHost: 'hub.example.test:8443' };
    let role = 'admin', failSettings = false;
    const refresh = tab.getByRole('button', { name: '刷新', exact: true });
    const select = name => tab.getByRole('tab', { name, exact: true }).click();
    const position = async description => {
      const button = tab.locator('.page-heading-actions button[aria-busy=false]');
      await button.waitFor();
      check(await refresh.count() === 1 && await refresh.getAttribute('title') === description, 'missing or ambiguous refresh');
      const { x, y, width, height } = await button.boundingBox();
      return [x, y, width, height].join(',');
    };
    tab.on('pageerror', error => errors.push(error.message));
    try {
      await tab.addInitScript(() => {
        localStorage.setItem('remote-mcp.locale', 'zh-CN');
        localStorage.setItem('remote-mcp.theme', 'dark');
        window.EventSource = class extends EventTarget { close() {} };
      });
      await tab.route('**/api/**', route => {
        const req = route.request();
        const path = new URL(req.url()).pathname;
        if (req.method() !== 'GET') errors.push('unexpected write ' + path);
        if (path === '/api/session') return route.fulfill({ json: {
          authScope: 'a'.repeat(43), userId: 'user-a', username: 'alice', displayName: 'Alice', role,
          authMode: 'proxy_header', authMethod: 'proxy_header', pendingApprovalCount: 0, devices: [], sudoUntil: null,
        } });
        reads.push(path);
        if (path === '/api/admin/settings') return route.fulfill(failSettings
          ? { status: 503, json: { code: 'service_unavailable' } } : { json: settings });
        if (path === '/api/admin/maintenance') return route.fulfill({ json: maintenance });
        return route.fulfill({ status: 404 });
      });
      await tab.goto(origin + '/admin/maintenance');
      await tab.getByRole('tab', { name: '运行维护', selected: true }).waitFor();
      await tab.locator('.maintenance-danger button:enabled').waitFor();
      const anchor = await position('重新读取运行维护状态');
      check(reads.join() === '/api/admin/maintenance', 'legacy link fetched unrelated settings');
      if (width === 1366) {
        await tab.locator('.nav-link[aria-current=page]').getByText('实例设置').waitFor();
        check(!await tab.locator('.nav-link').getByText('运行维护').count(), 'extra maintenance navigation');
      }
      await select('常规设置');
      await tab.locator('.admin-settings').waitFor();
      check(anchor === await position('刷新常规设置，保留未保存的修改'), 'header moved on tab switch');
      await tab.locator('#approval-defaults-title-toggle').click();
      await tab.locator('[name=syncHumanTimeoutSeconds]').fill('75');
      await select('运行维护');
      await tab.locator('.maintenance-danger button:enabled').waitFor();
      reads.length = 0;
      maintenance.paused = true;
      await refresh.click();
      await tab.getByRole('button', { name: '恢复工具执行' }).waitFor();
      check(reads.join() === '/api/admin/maintenance', 'maintenance refresh crossed into settings');
      await select('常规设置');
      await tab.locator('[name=syncHumanTimeoutSeconds]').waitFor();
      reads.length = 0;
      settings.approvalDefaultsRevision = 'a2';
      settings.approvalDefaults.syncHumanTimeoutSeconds = 80;
      await refresh.click();
      await tab.getByText(/此设置已在别处修改/).waitFor();
      check(reads.join() === '/api/admin/settings', 'settings refresh crossed into maintenance');
      check(await tab.getByRole('button', { name: '保存审批期限' }).isDisabled(), 'stale draft writable');
      failSettings = true;
      await refresh.click();
      const retry = tab.getByRole('alert').getByRole('button', { name: '重试' });
      await retry.waitFor();
      failSettings = false;
      await retry.click();
      await retry.waitFor({ state: 'hidden' });
      check(await tab.locator('[name=syncHumanTimeoutSeconds]').inputValue() === '75', 'draft lost on retry');
      await tab.getByText(/此设置已在别处修改/).waitFor();
      await tab.locator('[aria-labelledby=approval-defaults-title] .actions button:not(.primary)').click();
      await tab.getByText(/此设置已在别处修改/).waitFor({ state: 'hidden' });
      check(await tab.locator('[name=syncHumanTimeoutSeconds]').inputValue() === '80', 'did not reload latest value');
      role = 'user';
      reads.length = 0;
      for (const path of ['/admin/settings', '/admin/maintenance']) {
        await tab.goto(origin + path);
        await tab.getByText('无权访问此页面。').waitFor();
        check(!reads.length, 'non-admin triggered privileged requests');
      }
      check(!errors.length, errors.join(' '));
      reports.push({ width, anchor });
    } finally {
      await context.close();
    }
  }
  return reports;
}
