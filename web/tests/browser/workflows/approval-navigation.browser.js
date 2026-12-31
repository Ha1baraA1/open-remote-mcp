// Serve web/ with Vite, then run playwright-cli run-code --filename=tests/browser/workflows/approval-navigation.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const errors = [];
  const results = [];
  const historyTerm = 'history-private-model';
  const queueTerm = 'private-queue-client';
  const createdAt = '2026-01-10T12:00:00.000Z';
  const expiresAt = new Date(Date.now() + 300000).toISOString();
  const owner = { ownerDisplayName: 'Reviewer', ownerUserId: 'me', clientId: 'client', clientName: queueTerm, grantId: 'grant' };
  const pending = Array.from({ length: 4 }, (_, i) => ({
    ...owner, id: 'job_pending_' + i, mode: 'async', deviceId: 'pending-' + i, toolName: 'run_command',
    expiresAt, reasonCode: '', arguments: '{"command":"echo test"}', onTimeout: i === 2 ? 'deny' : 'allow',
    clientName: i === 3 ? 'Other' : queueTerm,
  }));
  const reviews = Array.from({ length: 30 }, (_, i) => ({
    id: 'job_review_' + i, mode: 'async', deviceId: 'review-' + i, toolName: 'run_command', clientId: 'client',
    createdAt, resolvedAt: createdAt, requestId: 'request-' + i, reasonCode: 'within_policy',
    model: i >= 15 ? 'Other' : historyTerm, modelDecision: 'approve', source: 'auto', outcome: 'approved',
    onTimeout: 'deny', upstreamName: 'Example', decidedBy: '', humanTimeoutSeconds: 30,
    executionId: 'job_review_' + i, executionStatus: 'succeeded',
  }));
  const target = reviews[12];
  const jobs = [target, ...pending].map(({ id, mode, deviceId, toolName }) => ({
    ...owner, id, mode, deviceId, toolName, createdAt, timeoutSeconds: 30,
    ...(id.startsWith('job_pending_') ? { status: 'pending_approval', approvalExpiresAt: expiresAt }
      : { status: 'succeeded', startedAt: createdAt, finishedAt: createdAt }),
  }));
  const waiting = pending[1];
  const listPath = '/approvals?view=history';
  const reviewPath = listPath + '&review=' + target.id;

  for (const locale of ['zh-CN', 'en']) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(5000);
    tab.on('pageerror', error => errors.push(error.message));
    let approvals = pending;
    let records = reviews;
    let delayed;
    let denied = false;
    try {
      await tab.emulateMedia({ reducedMotion: 'reduce' });
      await tab.addInitScript(locale => {
        localStorage.setItem('remote-mcp.locale', locale);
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
          devices: [], pendingApprovalCount: approvals.length,
        } });
        if (pathname.startsWith('/api/approvals')) {
          await delayed;
          if (denied) return route.fulfill({ status: 403, json: { code: 'forbidden' } });
        }
        if (pathname === '/api/approvals') return route.fulfill({ json: { approvals } });
        if (pathname === '/api/approvals/history') {
          const id = searchParams.get('id');
          const q = searchParams.get('q');
          const cursor = Number(searchParams.get('cursor'));
          const limit = Number(searchParams.get('limit') || 100);
          check(!id || (!q && !cursor), 'A direct lookup also sent search filters or a cursor');
          const items = records.filter(item => (!id || item.id === id) && (!q || item.model === q));
          const nextCursor = cursor + limit < items.length ? String(cursor + limit) : undefined;
          return route.fulfill({ json: { items: items.slice(cursor, cursor + limit), nextCursor } });
        }
        if (pathname === '/api/jobs') return route.fulfill({ json: { jobs, total: jobs.length, page: 1 } });
        const job = jobs.find(item => pathname === '/api/jobs/' + item.id);
        if (job) return route.fulfill({ json: { job, events: [], eventsTruncated: false, lastSeq: 0, streamGeneration: 'g', result: null } });
        errors.push('Unexpected request to ' + pathname);
        return route.fulfill({ status: 404 });
      });
      const search = tab.locator('.approval-toolbar input[type=search]');
      const allowOnly = tab.locator('.approval-filter input');
      const row = tab.locator('.approval-history-row').filter({ hasText: target.deviceId });
      const historyLink = tab.locator('.approval-history a');
      const pendingLink = tab.locator('[data-approval-id="' + waiting.id + '"] a[href^="/jobs"]');
      const drawer = tab.locator('dialog[open]');
      const assertPath = async path => {
        await tab.waitForURL(origin + path);
        const state = await tab.evaluate(() => JSON.stringify(history.state));
        for (const term of [historyTerm, queueTerm]) {
          check(!tab.url().includes(term) && !state.includes(term), 'A search term reached the address or history state');
        }
      };
      const assertTab = async id => tab.locator('#approval-tab-' + id + '[aria-selected="true"]').waitFor();
      const assertFocus = async element => {
        await element.waitFor();
        await tab.waitForFunction(el => el === document.activeElement, await element.elementHandle());
      };
      const assertReview = async () => {
        await assertPath(reviewPath);
        await assertTab('history');
        await drawer.locator('.approval-history').getByText(target.id, { exact: true }).waitFor();
        check(await search.inputValue() === historyTerm, 'The review lost the search term');
      };
      const assertList = async (count = 15) => {
        await assertPath(listPath);
        await assertTab('history');
        await drawer.waitFor({ state: 'hidden' });
        await assertFocus(row);
        check(await search.inputValue() === historyTerm && await tab.locator('.approval-history-row').count() === count, 'History filter was lost');
        await tab.waitForFunction(el => {
          const rect = el.getBoundingClientRect(), frame = el.closest('[data-page-scroll]').getBoundingClientRect();
          return rect.top >= frame.top - 1 && rect.bottom <= frame.bottom + 1;
        }, await row.elementHandle());
      };
      const assertQueue = async () => {
        await assertPath('/approvals');
        await assertTab('pending');
        await tab.locator('[data-request-id="' + waiting.id + '"]').waitFor({ state: 'attached' });
        check(await search.inputValue() === queueTerm && await allowOnly.isChecked(), 'Pending filters changed');
        check(await tab.locator('.approval-queue-row').count() === 2, 'Pending results changed');
      };
      const openHistory = async () => {
        await tab.locator('#approval-tab-history').click();
        await assertPath(listPath);
        await assertTab('history');
        await tab.waitForFunction(() => document.querySelectorAll('.approval-history-row').length === 25);
        await search.fill(historyTerm);
        await tab.waitForFunction(() => document.querySelectorAll('.approval-history-row').length === 15);
        await assertPath(listPath);
        await row.click();
        await assertReview();
      };
      for (const width of [1366, 390]) {
        const mobile = width === 390;
        await tab.setViewportSize({ width, height: mobile ? 844 : 768 });
        const returnFromJob = async (item, path, label) => {
          await assertPath('/jobs?job=' + item.id);
          await tab.locator('.jobs-detail-identity').getByText(item.deviceId, { exact: true }).waitFor();
          check(await tab.evaluate(() => history.state.usr.returnTo) === path, 'Incorrect source URL for ' + item.id);
          if (mobile) {
            await tab.keyboard.press('Escape');
            await drawer.waitFor({ state: 'hidden' });
          }
          const back = tab.getByRole('button', { name: label, exact: true });
          let release;
          delayed = new Promise(resolve => { release = resolve; });
          try {
            const request = tab.waitForRequest(request => new URL(request.url()).pathname.startsWith('/api/approvals'));
            await back.click();
            await assertPath(path);
            await request;
            await tab.locator('.page-frame-body[aria-busy=true] #approval-panel > .loading-state[role=status]').waitFor();
            check(!await tab.locator('.approval-actions, .approval-detail, .approval-queue-row, .approval-history, .approval-history-row').count(),
              'Cached approvals appeared before checking permissions');
          } finally {
            delayed = undefined;
            release();
          }
        };
        const historyLabel = locale === 'zh-CN' ? '返回 审批历史' : 'Back to Approval history';
        const pendingLabel = locale === 'zh-CN' ? '返回 待审批' : 'Back to Approvals';
        approvals = pending;
        records = reviews;
        await tab.goto(origin + '/approvals');
        await tab.locator('.approval-queue-row').first().waitFor();
        await search.fill(queueTerm);
        await allowOnly.check();
        await assertQueue();

        // N13: no execution page between the two approval tabs and the review.
        await openHistory();
        await tab.goBack();
        await assertList();
        await tab.goBack();
        await assertQueue();
        await tab.goForward();
        await assertPath(listPath);
        await tab.goForward();
        await assertReview();
        await tab.keyboard.press('Escape');
        await assertList();
        await tab.goForward();
        await assertReview();
        await drawer.locator('.side-drawer-close').click();
        await assertList();
        records = reviews.filter(item => item !== target);
        await tab.locator('.page-heading-actions button').click();
        await row.waitFor({ state: 'detached' });
        await tab.goForward();
        await assertPath(reviewPath);
        await drawer.getByText(locale === 'zh-CN' ? /此审批记录已过期/ : /This review has expired/).waitFor();
        check(!await drawer.locator('a, .approval-actions').count(), 'A deleted review opened another request');
        await tab.goBack();
        await assertPath(listPath);
        await drawer.waitFor({ state: 'hidden' });
        check(!await tab.locator('.approval-history-row:focus').count(), 'Deleted row focus moved to another request');
        await tab.goBack();
        await assertQueue();

        // N09: same job detail route, different sources, including a direct review.
        records = reviews;
        await openHistory();
        await historyLink.click();
        records = [...reviews.slice(0, 8).map(item => ({ ...item, id: 'new_' + item.id })), ...reviews];
        await returnFromJob(target, reviewPath, historyLabel);
        await assertReview();
        await assertFocus(historyLink);
        await tab.goBack();
        await assertList(23);
        await tab.goBack();
        await assertQueue();
        records = reviews;
        await tab.locator('[data-request-id="' + waiting.id + '"]').click();
        await pendingLink.click();
        await returnFromJob(waiting, '/approvals', pendingLabel);
        await assertQueue();
        await assertFocus(pendingLink);
        await pendingLink.click();
        approvals = pending.filter(item => item !== waiting);
        await returnFromJob(waiting, '/approvals', pendingLabel);
        await tab.getByText(locale === 'zh-CN' ? /此请求已不在/ : /no longer in your review queue/).waitFor();
        check(!await tab.locator('.approval-actions').count(), 'A removed request enabled another approval');
        const direct = listPath + '&id=' + target.id;
        await tab.goto(origin + direct);
        await historyLink.click();
        await returnFromJob(target, direct, historyLabel);
        await assertFocus(historyLink);
        check(!await drawer.count() && !await search.count(), 'Direct review became a drawer or search result');
        await historyLink.click();
        denied = true;
        await returnFromJob(target, direct, historyLabel);
        await tab.locator('#approval-panel [role=alert]').waitFor();
        check(!await tab.locator('.approval-history, .approval-actions').count(), 'Forbidden review retained cached data');
        denied = false;
        await tab.goto(origin + reviewPath + '&q=' + historyTerm);
        await assertPath(reviewPath);
        await drawer.locator('.side-drawer-close').click();
        await assertPath(listPath);
        await assertFocus(row);
        check(await search.inputValue() === '', 'Direct link inherited private search state');

        const older = reviews[25];
        approvals = pending;
        await tab.goto(origin + '/approvals');
        await tab.locator('#approval-tab-history').click();
        await tab.getByRole('button', { name: locale === 'zh-CN' ? '加载更多' : 'Load more' }).click();
        await tab.locator('.approval-history-row').filter({ hasText: older.deviceId }).click();
        await drawer.getByText(older.id, { exact: true }).waitFor();
        const lookup = tab.waitForResponse(response => new URL(response.url()).searchParams.get('id') === older.id);
        await tab.reload();
        await lookup;
        await assertPath(listPath + '&review=' + older.id);
        await drawer.getByText(older.id, { exact: true }).waitFor();
        check(await historyLink.getAttribute('href') === '/jobs?job=' + older.id, 'A reloaded review points to another job');
        await tab.keyboard.press('Escape');
        await assertPath(listPath);
        await tab.goBack();
        await assertPath('/approvals');
        await assertTab('pending');
        await tab.locator('[data-request-id="' + waiting.id + '"]').click();
        const source = await tab.evaluate(() => ({ key: history.state.key || 'default', idx: history.state.idx }));
        await pendingLink.click();
        await assertPath('/jobs?job=' + waiting.id);
        check(await tab.evaluate(source => {
          const previous = navigation.entries()[navigation.currentEntry.index - 1];
          return previous.getState().consoleRoute.key === source.key && history.state.idx === source.idx + 1;
        }, source), 'Marking the pending ID changed the router entry');
        await tab.reload();
        await returnFromJob(waiting, '/approvals', pendingLabel);
        await assertFocus(pendingLink);
        check(await tab.locator('.approval-detail').getAttribute('data-approval-id') === waiting.id,
          'Reloading the job retargeted the first request');
        check(await tab.evaluate(source => history.state.idx === source.idx && (history.state.key || 'default') === source.key &&
          navigation.currentEntry.getState().consoleRoute.key === source.key, source), 'The original approval entry was replaced');
        await tab.reload();
        await tab.locator('.approval-queue-row').first().waitFor();
        check(!await tab.locator('.approval-actions').count(), 'A missing return ID silently enabled another decision');
        results.push({ locale, width, historyLabel, pendingLabel });
      }
    } finally {
      await tab.close();
    }
  }
  check(!errors.length, errors.join('\n'));
  return results;
}
