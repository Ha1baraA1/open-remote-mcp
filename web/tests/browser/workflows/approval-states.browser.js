// Serve web/ with Vite, then run playwright-cli run-code --filename=tests/browser/workflows/approval-states.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const errors = [];
  const results = [];
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const pending = [0, 1].map(i => ({
    id: 'request-' + i, mode: 'sync', deviceId: 'node-' + i, toolName: 'read_file', clientId: 'client',
    ownerDisplayName: 'Reviewer', ownerUserId: 'me', clientName: 'Desktop', reasonCode: '',
    arguments: '{"path":"notes.txt"}', onTimeout: 'deny', expiresAt: new Date(Date.now() + 300000).toISOString(),
  }));
  const reviews = pending.map(({ id, deviceId, toolName, clientId }) => ({
    id, mode: 'sync', deviceId, toolName, clientId, requestId: 'review-' + id, reasonCode: 'within_policy',
    createdAt: '2026-01-10T12:00:00Z', resolvedAt: '2026-01-10T12:00:01Z', model: '', modelDecision: '', source: 'human',
    outcome: 'approved', decidedBy: 'me', upstreamName: '', onTimeout: 'deny', humanTimeoutSeconds: 30,
    executionId: 'call_' + id, executionStatus: 'succeeded',
  }));
  for (const [width, height, locale, colorScheme] of [[1366, 768, 'zh-CN', 'dark'], [390, 844, 'en', 'light'], [320, 680, 'zh-CN', 'light']]) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(6000);
    tab.on('pageerror', error => errors.push(error.message));
    let status = 200;
    let failReview = false;
    let empty = true;
    let reads = 0;
    let held;
    let release;
    function pauseReads() {
      held = new Promise(resolve => { release = resolve; });
    }
    const panel = tab.locator('#approval-panel');
    const body = tab.locator('.page-frame-body');
    const search = tab.locator('.approval-toolbar input[type=search]');
    const checkbox = tab.locator('.approval-filter input');
    const refresh = tab.locator('.page-heading-actions button');
    const error = panel.getByRole('alert');
    const loading = panel.locator('[data-loading-kind]');
    const normal = panel.locator('[data-empty-kind]');
    const queueRows = panel.locator('.approval-queue-row');
    const historyRows = panel.locator('.approval-history-row');
    const geometry = () => tab.evaluate(() => ['.page-heading', '.tab-bar', '.approval-toolbar input[type=search]', '#approval-panel']
      .map(selector => {
        const { x, y, width } = document.querySelector(selector).getBoundingClientRect();
        return [x, y, width];
      }));
    const settled = async () => {
      await tab.locator('.page-frame-body[aria-busy=false]').waitFor();
      check(!await loading.count(), 'Loading indicator visible after response');
    };
    try {
      await tab.setViewportSize({ width, height });
      await tab.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      await tab.addInitScript(locale => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', 'system');
        window.EventSource = class extends EventTarget {
          constructor() {
            super();
            queueMicrotask(() => this.dispatchEvent(new MessageEvent('ready', { data: JSON.stringify({ authScope: 'a'.repeat(43) }) })));
          }
          close() {}
        };
      }, locale);
      await tab.route('**/api/**', async route => {
        const request = route.request();
        const { pathname, searchParams } = new URL(request.url());
        if (request.method() !== 'GET') errors.push('Unexpected write to ' + pathname);
        if (pathname === '/api/session') return route.fulfill({ json: {
          authScope: 'a'.repeat(43), userId: 'me', role: 'user', authMode: 'proxy_header', authMethod: 'proxy_header',
          devices: [], pendingApprovalCount: empty ? 0 : pending.length,
        } });
        if (pathname !== '/api/approvals' && pathname !== '/api/approvals/history') {
          errors.push('Unexpected read at ' + pathname);
          return route.fulfill({ status: 404 });
        }
        reads++;
        await held;
        if (status !== 200) return route.fulfill({ status, json: { code: status === 503 ? 'action_unconfirmed' : 'forbidden' } });
        if (pathname === '/api/approvals') return route.fulfill({ json: { approvals: empty ? [] : pending } });
        const q = searchParams.get('q'), id = searchParams.get('id');
        if (id && failReview) return route.fulfill({ status: 503, json: { code: 'action_unconfirmed' } });
        return route.fulfill({ json: { items: empty ? [] : reviews.filter(item =>
          (!q || item.deviceId.includes(q)) && (!id || item.id === id)) } });
      });
      let initial;
      for (const history of [false, true]) {
        const kind = history ? 'history' : 'approvals';
        const rows = history ? historyRows : queueRows;
        const ordinary = panel.locator('[data-empty-kind="' + kind + '"]');
        const noMatches = panel.locator('[data-empty-kind=search]');
        const stable = async stage => {
          check(JSON.stringify(await geometry()) === initial, width + 'px shifted ' + kind + ' controls at ' + stage);
          check(await tab.evaluate(() => [document.documentElement, document.querySelector('.approval-toolbar'), document.querySelector('#approval-panel')]
            .every(el => el.scrollWidth <= el.clientWidth + 1)), width + 'px overflow at ' + stage);
        };
        empty = true;
        status = 200;
        pauseReads();
        if (history) await tab.locator('#approval-tab-history').click();
        else await tab.goto(origin + '/approvals');
        await loading.waitFor();
        await search.waitFor();
        if (!history) initial = JSON.stringify(await geometry());
        check(await body.getAttribute('aria-busy') === 'true', 'First read missing busy state');
        check(!await panel.locator('.approval-queue-row, .approval-history-row, .approval-actions, [data-empty-kind]').count(),
          'Old results or empty state appeared before the requested scope loaded');
        await stable('first read');
        release();
        await ordinary.waitFor();
        await settled();
        await stable('empty');
        if (!history) {
          check(await ordinary.locator('a[href="/jobs"]').count() === 1 && !await ordinary.locator('a[href="/policies"]').count(),
            'An empty queue should lead to executions, not policy editing');
        }
        const before = reads;
        status = 503;
        await refresh.click();
        await error.waitFor();
        await settled();
        check(reads === before + 2, 'Failed refresh did not complete its retry');
        check(!await normal.count() && !await error.locator('time').count(), 'Failed refresh of zero records still claims a valid empty snapshot');
        await stable('failed empty refresh');
        status = 200;
        await refresh.click();
        await ordinary.waitFor();
        await settled();
        check(!await error.count(), 'Retry left the failure visible');
        empty = false;
        await refresh.click();
        await rows.first().waitFor();
        await settled();
        check(await rows.count() === 2, 'Expected two records after a successful refresh');
        await stable('records');
        if (!history) {
          await checkbox.check();
          await noMatches.waitFor();
          await search.fill('missing');
        } else {
          pauseReads();
          await search.fill('missing');
          await loading.waitFor();
          check(!await historyRows.count(), 'New search still shows rows from the last scope');
          release();
        }
        await noMatches.waitFor();
        await settled();
        await stable('no matches');
        check(!await noMatches.locator('button, a').count(), 'No matches duplicates the toolbar reset');
        await tab.locator('.approval-toolbar .search-field-clear').press('Enter');
        check(await search.evaluate(el => el === document.activeElement && !el.value), 'Clearing search lost keyboard focus');
        if (!history) {
          check(await checkbox.isChecked(), 'Clearing a keyword erased the independent queue filter');
          await noMatches.waitFor();
          await checkbox.uncheck();
        }
        await rows.first().waitFor();
        await settled();
        check(await search.inputValue() === '' && (history || !await checkbox.isChecked()), 'Reset left active filters');
        check(await rows.count() === 2, 'Reset changed the list scope');
        if (history) {
          pauseReads();
          const firstLookup = tab.waitForRequest(request => new URL(request.url()).searchParams.get('q') === 'node-0');
          await search.fill('node-0');
          await firstLookup;
          held = undefined;
        } else if (width === 1366) {
          await panel.locator('.approval-inspector .detail-hint').waitFor();
          check(!await normal.count(), 'An unselected detail appeared as a second empty card');
        }
        await search.fill('node-1');
        await tab.waitForFunction(() => document.querySelectorAll('.approval-history-row, .approval-queue-row').length === 1);
        await settled();
        if (history) release();
        else {
          await rows.click();
          await panel.locator('[data-approval-id="request-1"] .approval-actions button:enabled').first().waitFor();
        }
        pauseReads();
        await refresh.click();
        await tab.locator('.page-frame-body[aria-busy=true]').waitFor();
        check(await search.inputValue() === 'node-1' && await rows.count() === 1 && !await loading.count(), 'Refresh erased the current search or results');
        check((await rows.textContent()).includes('node-1'), 'Wrong snapshot during refresh');
        await stable('retained refresh');
        status = 503;
        release();
        await error.locator('time').waitFor();
        await settled();
        check(await rows.count() === 1 && !await normal.count(), 'Failed refresh removed the nonempty snapshot');
        check(!await panel.locator('.approval-actions button:enabled').count(), 'Stale pending data allows a decision');
        if (!history) check(await panel.locator('.approval-actions button:disabled').count() === 2, 'Lost the pending review on failure');
        await stable('failed refresh with rows');
        status = 200;
        await refresh.click();
        await error.waitFor({ state: 'detached' });
        await settled();
        check(await search.inputValue() === 'node-1' && await rows.count() === 1, 'Retry lost the filter');
        if (!history) check(await panel.locator('.approval-actions button:enabled').count() === 2, 'Retry did not restore current decisions');
        status = 403;
        await refresh.click();
        await error.waitFor();
        await settled();
        check(!await panel.locator('time, .approval-history-row, .approval-queue-row, .approval-detail, .approval-actions, [data-empty-kind]').count(),
          'Forbidden response kept a timestamp, private data or an empty result');
        await stable('denied');
        results.push({ width, locale, kind });
      }
      if (width === 1366) {
        for (const path of ['/approvals', '/approvals?view=history']) {
          status = 503;
          await tab.goto(origin + path);
          await error.waitFor();
          await settled();
          check(!await panel.locator('time, [data-empty-kind], .approval-actions').count(), 'A failed first read showed old data');
          status = 200;
          await refresh.click();
          await panel.locator('.approval-queue-row, .approval-history-row').first().waitFor();
          await settled();
        }
        failReview = true;
        await tab.goto(origin + '/approvals?view=history&review=gone');
        const drawer = tab.locator('dialog[open]');
        const retry = drawer.getByRole('alert').getByRole('button');
        await retry.waitFor();
        check(!await drawer.locator('.notice-warning, .empty-state, .approval-history').count(), 'A failed detail read is not an expired record');
        failReview = false;
        await retry.click();
        await drawer.locator('.notice-warning').waitFor();
        check(!await drawer.getByRole('alert').count(), 'Successful detail retry did not clear the error');
      }
      status = 200;
      for (const path of ['/approvals?id=gone', '/approvals?view=history&id=gone']) {
        pauseReads();
        await tab.goto(origin + path);
        await panel.locator('[data-loading-kind=detail]').waitFor();
        release();
        await panel.locator('.notice-warning').waitFor();
        check(!await normal.count() && !await panel.locator('.approval-actions').count(), 'Missing direct request appeared as ordinary empty data');
      }
    } finally {
      release();
      await tab.close();
    }
  }
  check(!errors.length, errors.join('\n'));
  return results;
}
