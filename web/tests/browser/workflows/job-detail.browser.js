// Run against Vite in Chrome with playwright-cli run-code --filename=tests/browser/workflows/job-detail.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const errors = [];
  const measurements = [];
  const shared = {
    ownerDisplayName: 'Test operator', ownerUserId: 'test-user', clientId: 'test-client', clientName: 'Example desktop',
    deviceId: 'test-workstation', grantId: 'grant-' + 'example-'.repeat(10), createdAt: '2026-01-10T10:00:00Z',
  };
  const targetSummary = 'cd /workspace/example\n' + 'echo test-run --token=[redacted]\n'.repeat(110) + 'npm test';
  const job = {
    ...shared, mode: 'async', id: 'job_verify', toolName: 'run_command', status: 'running', targetSummary,
    queuedAt: shared.createdAt, startedAt: '2026-01-10T10:30:00Z', timeoutSeconds: 60,
  };
  const call = {
    ...shared, mode: 'sync', id: 'call_verify', requestId: 'req_987', status: 'succeeded', toolName: 'read_file',
    targetSummary: 'src/index.ts', authType: 'oauth', outcomeSource: 'executor', outcomeReason: 'ok',
    isError: false, truncated: true, redacted: true, durationMs: 42,
  };
  const completed = {
    ...job, status: 'failed', finishedAt: '2026-01-10T10:30:03Z', execMs: 3000, exitCode: 3, errorCode: 'nonzero_exit',
    approvedAt: shared.createdAt, approvedBy: 'test-user', approvalSource: 'human',
  };
  const result = {
    value: { stdout: 'building\n'.repeat(130), stderr: 'error in test fixture\n'.repeat(205) + 'last stderr line' },
    meta: { exit_code: 3, truncated: true },
  };
  const events = [
    { seq: 1, stream: 'stderr', chunk: 'first event\n' },
    { seq: 2, stream: 'stdout', chunk: 'second event\n' },
  ];
  for (const viewport of [{ width: 1366, height: 768 }, { width: 390, height: 844 }]) {
    for (const colorScheme of ['light', 'dark']) {
      const mobile = viewport.width === 390;
      const context = await page.context().browser().newContext({ viewport, colorScheme, hasTouch: mobile, reducedMotion: 'reduce' });
      try {
        const tab = await context.newPage();
        tab.setDefaultTimeout(5000);
        tab.on('pageerror', error => errors.push(error.message));
        await tab.addInitScript(() => {
          localStorage.setItem('remote-mcp.locale', 'zh-CN');
          localStorage.setItem('remote-mcp.theme', 'system');
          Object.defineProperty(navigator, 'clipboard', { value: { writeText: async text => { window.copied = text; } } });
          window.EventSource = class extends EventTarget {
            constructor() {
              super();
              window.sendEvent = (name, data) => this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(data) }));
              queueMicrotask(() => window.sendEvent('ready', { authScope: 'b'.repeat(43) }));
            }
            close() {}
          };
        });
        let finished = false;
        let detailUnavailable = false;
        const firstRead = Promise.withResolvers();
        await tab.route('**/api/**', async route => {
          const { pathname, searchParams } = new URL(route.request().url());
          const current = finished ? completed : job;
          if (pathname === '/api/session') return route.fulfill({ json: {
            authScope: 'b'.repeat(43), userId: 'test-user', role: 'user', authMode: 'proxy_header', authMethod: 'proxy_header',
            devices: [], pendingApprovalCount: 0,
          } });
          if (pathname === '/api/jobs') return route.fulfill({ json: { jobs: [current, call], page: 1, total: 2 } });
          if (pathname === '/api/jobs/job_verify') await firstRead.promise;
          if (pathname === '/api/jobs/job_verify' && detailUnavailable) {
            return route.fulfill({ status: 503, contentType: 'application/problem+json', json: { code: 'action_unconfirmed' } });
          }
          if (pathname === '/api/jobs/job_verify') return route.fulfill({ json: {
            job: current, events: searchParams.get('since_seq') === '2' ? [] : events,
            lastSeq: 2, eventsTruncated: finished, streamGeneration: 'one', result: finished ? result : undefined,
          } });
          if (pathname === '/api/jobs/calls/call_verify') return route.fulfill({ json: { call, result: { value: { content: 'JSON only' } } } });
          errors.push('Unexpected API call ' + pathname);
          return route.fulfill({ status: 404 });
        });
        const detail = tab.locator('.jobs-detail');
        const log = detail.locator('.jobs-viewer-viewport');
        const view = detail.getByRole('combobox', { name: '输出内容' });
        const target = detail.getByRole('tabpanel', { name: '执行目标' });
        const timeline = detail.getByRole('tabpanel', { name: '时间线与标识' });
        const tabByName = name => detail.getByRole('tab', { name, exact: true });
        const copy = async (name, text) => {
          await detail.getByRole('button', { name, exact: true }).click();
          check(await tab.evaluate(() => window.copied) === text, name + ' copied the wrong value');
        };
        const atBottom = async locator => {
          await tab.waitForFunction(el => el.scrollHeight - el.scrollTop - el.clientHeight < 2, await locator.elementHandle());
        };
        try {
          await tab.goto(origin + '/jobs?mode=all&job=job_verify');
          await detail.locator('[data-loading-kind="detail"]').waitFor();
          check(await detail.getAttribute('aria-busy') === 'true' && !await log.count() && !await detail.locator('.empty-state').count(),
            'Loading an execution rendered an empty result or a log too early');
        } finally {
          firstRead.resolve();
        }
        await log.getByText('second event', { exact: true }).waitFor();
        check(await tab.locator('html').getAttribute('data-theme') === colorScheme, 'Incorrect system theme');
        check(!await view.count(), 'Live output with no alternatives has a single-choice control');
        finished = true;
        await tab.evaluate(() => window.sendEvent('jobs', { jobId: 'job_verify' }));
        await log.getByText('last stderr line').waitFor();
        check(await view.inputValue() === 'stderr', 'Completed failure should open stderr');
        const summary = await detail.locator('.jobs-detail-times').innerText();
        for (const label of ['完成于', '排队耗时 30m 00s', '执行耗时 3.0s', '输出已截断', '进度记录不完整']) {
          check(summary.includes(label), 'Missing detail field ' + label);
        }
        const geometry = await log.evaluate(el => {
          const panel = el.closest('.jobs-detail');
          const bounds = el.getBoundingClientRect();
          return {
            height: Math.round(bounds.height),
            clipped: bounds.bottom > Math.min(innerHeight, panel.getBoundingClientRect().bottom) + 1,
            overflow: panel.scrollWidth > panel.clientWidth || document.documentElement.scrollWidth > innerWidth,
          };
        });
        measurements.push({ width: viewport.width, colorScheme, ...geometry });
        check(!geometry.clipped && !geometry.overflow && geometry.height >= 160, JSON.stringify(geometry));
        await copy('复制当前输出', result.value.stderr);
        await log.press('End');
        await atBottom(log);
        await log.evaluate(el => { el.scrollTop = 0; });
        if (mobile) {
          // Keep the last lines just below the viewport, then reveal them with a touch swipe.
          await log.evaluate(el => { el.scrollTop = el.scrollHeight - el.clientHeight - 85; });
          const box = await log.boundingBox();
          const cdp = await context.newCDPSession(tab);
          const point = delta => [{ x: box.x + box.width / 2, y: box.y + box.height - delta }];
          await cdp.send('Input.dispatchTouchEvent', { type: 'touchStart', touchPoints: point(12) });
          for (let delta = 32; delta < 160; delta += 20) {
            await cdp.send('Input.dispatchTouchEvent', { type: 'touchMove', touchPoints: point(delta) });
          }
          await cdp.send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
          await cdp.detach();
        } else {
          await log.hover();
          await tab.mouse.wheel(0, 20000);
        }
        await atBottom(log);
        const readPosition = await log.evaluate(el => el.scrollTop);
        await tabByName('输出').press('ArrowRight');
        await target.waitFor();
        await copy('复制执行目标', targetSummary);
        await target.press('End');
        await atBottom(target);
        const targetPosition = await target.evaluate(el => el.scrollTop);
        check(targetPosition > 0, 'Long target is not scrollable');
        await tabByName('执行目标').press('End');
        await timeline.waitFor();
        await copy('复制作业 ID', job.id);
        const timelinePosition = await timeline.evaluate(el => el.scrollTop);
        await tabByName('时间线与标识').press('Home');
        await log.waitFor();
        check(await log.evaluate(el => el.scrollTop) === readPosition, 'Lost output position after reading metadata');
        await detail.getByRole('button', { name: '查看目标', exact: true }).click();
        check(await target.evaluate(el => el.scrollTop) === targetPosition, 'Lost target position');
        await tabByName('时间线与标识').click();
        check(await timeline.evaluate(el => el.scrollTop) === timelinePosition, 'Lost timeline position');
        await tabByName('输出').click();
        await view.selectOption('combined');
        await detail.getByText(/无法还原发生顺序/).waitFor();
        await copy('复制当前输出', result.value.stdout + result.value.stderr);
        await view.selectOption('live');
        await detail.getByText(/按接收顺序显示/).waitFor();
        await copy('复制当前输出', 'first event\nsecond event\n');
        await view.selectOption('json');
        await copy('复制原始 JSON', JSON.stringify(result, null, 2));
        await view.selectOption('stderr');
        check(await log.evaluate(el => el.scrollTop) === readPosition, 'Output filter lost stderr position');
        if (!mobile && colorScheme === 'dark') {
          detailUnavailable = true;
          await tab.evaluate(() => window.sendEvent('jobs', { jobId: 'job_verify', progressOnly: true }));
          const alert = detail.getByRole('alert');
          await alert.filter({ hasText: /上次成功读取于 \d{4}/ }).locator('time').waitFor();
          check(await view.inputValue() === 'stderr' && await log.evaluate(el => el.scrollTop) === readPosition,
            'Refresh failure replaced the last successful output');
          detailUnavailable = false;
          await alert.getByRole('button', { name: '重试' }).click();
          await alert.waitFor({ state: 'hidden' });
          await log.getByText('last stderr line').waitFor();
        }
        await tab.goto(origin + '/jobs?mode=all&call=call_verify');
        await log.getByText(/JSON only/).waitFor();
        await detail.getByText(/控制台保留原始输出/).waitFor();
        check(!await view.count(), 'JSON-only output offered a single-choice control');
        await tabByName('时间线与标识').click();
        await copy('复制请求 ID', call.requestId);
        await copy('复制调用 ID', call.id);
      } finally {
        await context.close();
      }
    }
  }
  check(!errors.length, errors.join('\n'));
  return measurements;
}
