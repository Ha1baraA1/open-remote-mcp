// Serve web/ with Vite, then run playwright-cli run-code --filename=tests/browser/workflows/approval-queue.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(5000);
  const errors = [];
  const measurements = [];
  const decisions = [];
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  tab.on('pageerror', error => errors.push(error.message));
  const start = Date.now() + 120000;
  const entries = Array.from({ length: 100 }, (_, i) => ({
    id: 'req-' + (i + 1), deviceId: 'dev-' + i, toolName: ['run_command', 'edit_file', 'write_file', 'read_file'][i % 4],
    mode: 'sync', ownerUserId: 'owner', ownerDisplayName: 'Owner', clientId: 'cli', clientName: 'Desktop',
    scope: { workspace: '/work', allowedRootsSha256: '0'.repeat(64), allowedRootCount: 1, platform: 'linux' },
    credentialBound: true, reasonCode: 'model_timeout', expiresAt: new Date(start + i * 1000).toISOString(),
    onTimeout: ['allow', 'deny', '', 'deny'][i % 4],
    arguments: JSON.stringify([
      { command: 'git status --short' },
      { path: 'src/' + i + '.ts', old_text: 'before', new_text: 'after' },
      { path: 'file-' + i, content: 'x\n'.repeat(400) + 'last line' },
      { path: 'notes/' + i + '.md' },
    ][i % 4]),
  }));
  let approvals = [];
  let denied = false;
  const history = entries.slice(0, 12).map((item, i) => ({
    id: item.id, mode: 'sync', deviceId: item.deviceId, toolName: item.toolName, clientId: item.clientId,
    createdAt: item.expiresAt, resolvedAt: item.expiresAt, requestId: 'rq-' + i, reasonCode: 'within_policy',
    model: 'review-' + i, modelDecision: 'approve', source: 'auto', outcome: 'approved', onTimeout: 'deny',
    upstreamName: 'Example', decidedBy: '', humanTimeoutSeconds: 30, executionId: 'call_' + i, executionStatus: 'failed',
  }));
  const session = {
    authScope: 'b'.repeat(43), userId: 'owner', username: 'owner', displayName: 'Owner',
    role: 'user', devices: [], canLogout: false, hasPassword: false, authMode: 'proxy_header',
    authMethod: 'proxy_header', mcpUrl: origin + '/mcp', sudoUntil: null,
  };
  const rows = tab.locator('.approval-queue-row');
  const row = id => tab.locator('[data-request-id="' + id + '"]');
  const detail = id => tab.locator('[data-approval-id="' + id + '"]');
  const search = tab.getByRole('searchbox');
  const geometry = () => tab.evaluate(() => ['.page-heading', '.tab-bar', '.approval-toolbar input[type=search]', '#approval-panel']
    .map(selector => {
      const { x, y, width } = document.querySelector(selector).getBoundingClientRect();
      return [x, y, width];
    }));
  const refresh = async () => {
    const response = tab.waitForResponse(response => new URL(response.url()).pathname === '/api/approvals');
    await tab.locator('.page-heading-actions button').click();
    await response;
  };
  try {
    await tab.addInitScript(authScope => {
      localStorage.setItem('remote-mcp.locale', 'zh-CN');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget {
        constructor() {
          super();
          window.notifyReviewChange = () => this.dispatchEvent(new MessageEvent('approvals', {
            data: JSON.stringify({ pendingCount: 0, delta: -1 }),
          }));
          queueMicrotask(() => this.dispatchEvent(new MessageEvent('ready', { data: JSON.stringify({ authScope }) })));
        }
        close() {}
      };
    }, session.authScope);
    await tab.route('**/api/**', route => {
      const request = route.request();
      const { pathname, searchParams } = new URL(request.url());
      if (request.method() === 'POST' && pathname === '/api/approvals/req-2/resolve') {
        decisions.push(request.postDataJSON().decision);
        approvals = approvals.filter(item => item.id !== 'req-2');
        return route.fulfill({ json: { ok: true, noticeCode: 'approval_denied' } });
      }
      if (request.method() !== 'GET') errors.push('Unexpected write to ' + pathname);
      if (pathname === '/api/session') return route.fulfill({ json: { ...session, pendingApprovalCount: approvals.length } });
      if (denied) return route.fulfill({ status: 403, json: { code: 'forbidden' } });
      if (pathname === '/api/approvals') return route.fulfill({ json: { approvals } });
      if (pathname === '/api/approvals/history') {
        const q = searchParams.get('q');
        return route.fulfill({ json: { items: history.filter(item => !q || item.model === q) } });
      }
      return route.fulfill({ status: 404 });
    });
    for (const width of [1366, 390]) {
      const mobile = width === 390;
      await tab.setViewportSize({ width, height: mobile ? 844 : 768 });
      for (const colorScheme of ['light', 'dark']) {
        await tab.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
        approvals = [entries[0]];
        await tab.goto(origin + '/approvals');
        await detail('req-1').waitFor();
        await tab.waitForFunction(theme => document.documentElement.dataset.theme === theme, colorScheme);
        const layout = JSON.stringify(await geometry());
        const stable = async stage => check(JSON.stringify(await geometry()) === layout, 'Controls moved at ' + stage + ': ' +
          JSON.stringify(await geometry()) + ' vs ' + layout);
        const visibleTogether = await detail('req-1').evaluate(el => {
          const rect = el.getBoundingClientRect();
          const body = el.querySelector('.approval-scroll').getBoundingClientRect();
          const command = el.querySelector('[aria-label="command"]').getBoundingClientRect();
          return rect.bottom <= innerHeight && command.top >= body.top && command.bottom <= body.bottom &&
            el.querySelector('.approval-actions').getBoundingClientRect().bottom <= rect.bottom;
        });
        check(visibleTogether, width + 'px short command not visible with its actions');
        await detail('req-1').getByText('绑定提交请求时的设备凭据').waitFor();
        for (const count of [20, 100]) {
          approvals = entries.slice(0, count);
          await tab.reload();
          await rows.first().waitFor();
          await stable('queue ' + count);
          const complete = await rows.evaluateAll(items => {
            const list = items[0].parentElement.getBoundingClientRect();
            return items.filter(el => {
              const row = el.getBoundingClientRect();
              return row.top >= list.top && row.bottom <= Math.min(list.bottom, innerHeight);
            }).length;
          });
          measurements.push({ width, colorScheme, count, complete });
          check(complete >= (mobile ? 6 : 8), 'Too few complete rows ' + JSON.stringify(measurements.at(-1)));
          check(await rows.first().getAttribute('data-request-id') === 'req-1', 'Earliest expiry is not first');
          check(await tab.locator('.approval-args-block').count() <= 1, 'More than one argument viewer');
          await search.fill('edit_file');
          check(await rows.count() === count / 4, 'Tool search missed requests');
          await search.fill('到期允许');
          check(await rows.count() === count / 4, 'Expiry search missed requests');
          await search.fill('req-19');
          await stable('one result');
          await search.fill('missing');
          await tab.getByText('没有匹配的待审批请求', { exact: true }).waitFor();
          await stable('no results');
          await search.fill('');
          const allow = tab.getByRole('checkbox', { name: '仅到期允许' });
          await allow.focus();
          await allow.press('Space');
          check(await rows.count() === count / 4, 'Allow-only filter did not select the expected requests');
          await allow.uncheck();
          await row('req-9').press('Enter');
          await detail('req-9').waitFor();
          await detail('req-9').getByText('到期时间、标识与目录摘要').click();
          approvals = [{ ...entries[0], id: 'new', expiresAt: new Date(start - 1000).toISOString() }, ...approvals];
          await refresh();
          await tab.getByText('新增 1 条待审批请求，请在队列中查看。').waitFor();
          check(await detail('req-9').locator('details[open]').count() === 1, 'Queue insertion replaced the reviewed request');
          approvals = approvals.filter(item => item.id !== 'req-2');
          await refresh();
          await row('req-2').waitFor({ state: 'detached' });
          check(await detail('req-9').locator('details[open]').count() === 1, 'Unrelated removal lost disclosure state');
          if (mobile) {
            await tab.getByRole('button', { name: '返回队列' }).press('Escape');
            await row('req-9').waitFor();
            await tab.waitForFunction(() => document.activeElement.dataset.requestId === 'req-9');
          }
          check(await row('req-9').evaluate(el => {
            const rect = el.getBoundingClientRect(), list = el.parentElement.getBoundingClientRect();
            return rect.top >= list.top && rect.bottom <= list.bottom;
          }), 'Reviewed row left the visible queue');
          await row('req-11').click();
          const body = detail('req-11').locator('.approval-scroll');
          await body.focus();
          await body.press('End');
          const atEnd = () => {
            const el = document.querySelector('[data-approval-id="req-11"] .approval-scroll');
            return el.scrollTop > 0 && el.scrollTop + el.clientHeight >= el.scrollHeight - 1;
          };
          await tab.waitForFunction(atEnd);
          approvals = approvals.filter(item => item.id !== 'req-1');
          await refresh();
          await row('req-1').waitFor({ state: 'detached' });
          check(await tab.evaluate(atEnd), 'Refresh lost the reading position');
          check(await body.evaluate(el => {
            const area = el.getBoundingClientRect();
            return el.querySelector('pre').getBoundingClientRect().bottom <= area.bottom &&
              el.parentElement.querySelector('.approval-actions').getBoundingClientRect().top >= area.bottom;
          }), 'Actions obscure the end of the arguments');
          await search.fill('edit_file');
          check(!await tab.locator('.approval-actions:visible').count(), 'Filtered request retained live actions');
          await search.fill('');
          if (mobile && await row('req-11').isVisible()) await row('req-11').click();
          approvals = [{ ...entries[10], expiresAt: new Date(0).toISOString() }, ...approvals.filter(item => item.id !== 'req-11')];
          await refresh();
          await detail('req-11').getByRole('link', { name: '查看审批详情' }).waitFor();
          check(await detail('req-11').getByRole('button', { name: '批准本次调用' }).isDisabled(), 'Expired request can be approved');
          approvals = approvals.filter(item => item.id !== 'req-11');
          await refresh();
          await tab.getByText('此请求已不在你的待审批队列中。').waitFor();
          check(!await tab.locator('.approval-actions').count(), 'Another request took over the decision buttons');
          check(!await tab.evaluate(() => document.documentElement.scrollWidth > innerWidth || document.querySelector('#approval-panel').scrollWidth > document.querySelector('#approval-panel').clientWidth), 'Queue overflowed');
        }
        approvals = [];
        await tab.reload();
        await tab.getByText('没有待审批请求', { exact: true }).waitFor();
        await stable('empty queue');
        approvals = [entries[0]];
        await refresh();
        await row('req-1').waitFor();
        await stable('first arrival');
        approvals = [];
        await refresh();
        await row('req-1').waitFor({ state: 'detached' });
        await stable('last removed');
        await tab.getByRole('tab', { name: '审批历史' }).click();
        const historyRows = tab.locator('.approval-history-row');
        await historyRows.first().waitFor();
        await stable('history');
        const first = historyRows.first();
        check(await first.getByText('已批准').isVisible() && await first.getByText('失败', { exact: true }).isVisible(), 'Review and execution results conflated');
        const before = await first.boundingBox();
        await historyRows.last().click();
        await tab.locator('.approval-history').getByText('review-11', { exact: true }).waitFor();
        await tab.keyboard.press('Escape');
        await tab.getByRole('dialog').waitFor({ state: 'hidden' });
        check((await first.boundingBox()).height === before.height, 'History rows changed height after opening details');
        check(await tab.locator('#approval-panel').evaluate(el => el.scrollWidth <= el.clientWidth), 'History overflowed');
      }
    }
    approvals = entries.slice(0, 3);
    await tab.goto(origin + '/approvals');
    await row('req-2').click();
    await detail('req-2').getByRole('button', { name: '拒绝', exact: true }).click();
    await tab.getByText('此请求已不在你的待审批队列中。').waitFor();
    check(decisions.join() === 'deny' && !await tab.locator('.approval-actions').count(), 'Decision retargeted another request');
    await tab.goto(origin + '/approvals?view=history&review=req-1');
    await tab.locator('.approval-history').waitFor();
    denied = true;
    await tab.evaluate(() => window.notifyReviewChange());
    await tab.locator('#approval-panel [role=alert]').waitFor();
    check(!await tab.locator('.approval-history-row, .approval-history').count(), 'Forbidden history retained stale metadata');
    denied = false;
    approvals = [entries[0]];
    await tab.goto(origin + '/approvals');
    await detail('req-1').waitFor();
    denied = true;
    await refresh();
    await tab.locator('#approval-panel [role=alert]').waitFor();
    check(!await tab.locator('.approval-queue-row, .approval-detail, .approval-actions').count(), 'Forbidden pending queue retained stale arguments');
    check(!errors.length, errors.join('\n'));
    return measurements;
  } finally {
    await tab.close();
  }
}
