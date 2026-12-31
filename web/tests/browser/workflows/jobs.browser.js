// Serve the Console with Vite and run playwright-cli run-code --filename=tests/browser/workflows/jobs.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(5000);
  const errors = [];
  const reads = [];
  tab.on('pageerror', error => errors.push(error.message));
  const createdAt = '2026-01-10T12:00:00.123456789Z';
  const owner = { ownerDisplayName: 'Me', ownerUserId: 'me', clientId: 'client', clientName: 'Desktop', grantId: 'grant' };
  const job = {
    ...owner, mode: 'async', id: 'job_101', deviceId: 'pc', toolName: 'run_command', status: 'failed',
    createdAt, startedAt: createdAt, timeoutSeconds: 30, errorCode: 'nonzero_exit',
    approvalSource: 'human', approvedBy: 'me', approvedAt: createdAt,
  };
  const unknown = { ...job, id: 'job_unknown', toolName: 'edit_file', errorCode: 'execution_outcome_unknown' };
  const stopped = { ...job, id: 'job_cancelled', status: 'cancelled', errorCode: 'revoked' };
  const running = {
    ...owner, mode: 'async', id: 'job_running', deviceId: 'pc', toolName: 'write_file', status: 'running',
    createdAt, startedAt: createdAt, timeoutSeconds: 30,
  };
  const finishing = { ...running, id: 'job_finishing', toolName: 'search_files' };
  const expiresAt = new Date(Date.now() + 120000).toISOString();
  const pendingJob = {
    ...owner, mode: 'async', id: 'job_pending', deviceId: 'pc', toolName: 'run_command', status: 'pending_approval',
    createdAt, approvalExpiresAt: expiresAt, timeoutSeconds: 30,
  };
  const jobs = [job, unknown, stopped, running, finishing, pendingJob];
  const call = {
    ...owner, mode: 'sync', id: 'call_1', deviceId: 'pc', toolName: 'read_file', status: 'failed', createdAt,
    authType: 'oauth', requestId: 'req_1', outcomeSource: 'executor', outcomeReason: 'tool_error', durationMs: 157862,
    isError: true, errorCode: 'invalid_path', truncated: true, redacted: true,
  };
  const olderCall = { ...call, id: 'call_older', requestId: 'older', toolName: 'get_file_info' };
  // A review link targets a call beyond the initial 20 sync records.
  const calls = [call, ...Array.from({ length: 19 }, (_, index) => ({
    ...call, id: 'call_filler_' + index, requestId: 'filler_' + index, toolName: 'list_files',
  })), olderCall];
  const approved = {
    id: 'review-older', mode: 'sync', toolName: olderCall.toolName, requestId: olderCall.requestId,
    deviceId: 'pc', clientId: 'client', createdAt, resolvedAt: '2026-01-10T12:00:02.123Z',
    model: 'archived-model', upstreamName: '', modelDecision: 'approve', reasonCode: 'within_policy',
    source: 'auto', outcome: 'approved', decidedBy: '', onTimeout: 'deny', humanTimeoutSeconds: 30,
    executionId: olderCall.id, executionStatus: olderCall.status,
  };
  const reviewedJob = {
    ...approved, id: job.id, mode: 'async', toolName: job.toolName, requestId: 'async',
    model: '', modelDecision: '', reasonCode: '', source: 'human', decidedBy: 'me', humanStartedAt: createdAt,
    executionId: job.id, executionStatus: job.status,
  };
  const waiting = {
    ...owner, mode: 'sync', id: 'waiting', deviceId: 'pc', toolName: 'read_file',
    arguments: '{"path":"test.txt"}', reasonCode: '', onTimeout: 'deny', expiresAt,
  };
  let resolved;
  let jobDecision;
  let cancellations = 0;
  const drawer = tab.getByRole('dialog').filter({ has: tab.locator('.jobs-detail') });
  const rows = tab.locator('.job-list-item');
  const detail = tab.locator('.jobs-detail');
  const timeline = detail.getByRole('tab', { name: 'Timeline & IDs' });
  try {
    await tab.setViewportSize({ width: 390, height: 844 });
    await tab.emulateMedia({ reducedMotion: 'reduce' });
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      window.EventSource = class extends EventTarget {
        constructor() {
          super();
          window.emitJobEvent = (name, data) => this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(data) }));
          queueMicrotask(() => window.emitJobEvent('ready', { authScope: 'a'.repeat(43) }));
        }
        close() {}
      };
    });
    await tab.route('**/api/**', async route => {
      const request = route.request();
      const { pathname, searchParams } = new URL(request.url());
      if (pathname.startsWith('/api/jobs') && request.method() === 'GET') {
        reads.push({ pathname, passive: request.headers()['x-console-passive'] === '1' });
      }
      if (pathname !== '/api/session' && request.headers()['x-console-auth-scope'] !== 'a'.repeat(43)) {
        errors.push('Missing session scope on ' + pathname);
      }
      if (pathname === '/api/session') return route.fulfill({ json: {
        authScope: 'a'.repeat(43), userId: 'me', role: 'user', authMode: 'proxy_header', authMethod: 'proxy_header', devices: [], pendingApprovalCount: 0,
      } });
      if (pathname.endsWith('/resolve') && (request.method() !== 'POST' || request.postDataJSON().decision !== 'approve')) {
        errors.push('Wrong approval decision on ' + pathname);
      }
      if (pathname === '/api/approvals') return route.fulfill({ json: { approvals: [
        ...(jobDecision ? [] : [{ ...waiting, id: pendingJob.id, mode: 'async', toolName: pendingJob.toolName, arguments: '{"command":"echo test"}' }]),
        ...(resolved ? [] : [waiting]),
      ] } });
      if (pathname === '/api/approvals/job_pending/resolve') {
        jobDecision = { ...reviewedJob, id: pendingJob.id, executionId: pendingJob.id, executionStatus: 'running' };
        pendingJob.status = 'running';
        pendingJob.approval = { id: pendingJob.id, outcome: 'approved', source: 'human' };
        return route.fulfill({ json: { ok: true, noticeCode: 'approval_approved' } });
      }
      if (pathname === '/api/approvals/waiting/resolve') {
        resolved = {
          ...approved, id: waiting.id, model: '', modelDecision: '', reasonCode: '', source: 'human', decidedBy: 'me',
          resolvedAt: new Date().toISOString(), requestId: call.requestId, toolName: call.toolName,
          executionId: '', executionStatus: '',
        };
        return route.fulfill({ json: { ok: true, noticeCode: 'approval_approved' } });
      }
      if (pathname === '/api/approvals/history') {
        const id = searchParams.get('id');
        const q = searchParams.get('q');
        if (id === 'waiting' && request.headers()['x-console-passive'] === '1') {
          Object.assign(resolved, { executionId: call.id, executionStatus: call.status });
        }
        const items = [approved, reviewedJob, resolved, jobDecision].filter(item => item && (!id || item.id === id) && (!q || item.model === q));
        return route.fulfill({ json: { items } });
      }
      if (pathname.startsWith('/api/jobs/calls/')) {
        const id = decodeURIComponent(pathname.slice('/api/jobs/calls/'.length));
        const selected = calls.find(item => item.id === id);
        if (!selected) return route.fulfill({ status: 404, json: { code: 'not_found' } });
        const review = selected === olderCall ? approved : selected === call ? resolved : undefined;
        const approval = review && { id: review.id, source: review.source, outcome: review.outcome };
        const result = selected === call
          ? { value: { device: 'pc', error: 'invalid path', status: 'invalid_path' }, is_error: true }
          : { value: { device: 'pc', path: '/tmp/older.txt', size: 42 } };
        return route.fulfill({ json: { call: { ...selected, approval }, result } });
      }
      if (pathname === '/api/jobs') {
        const mode = searchParams.get('mode');
        const limit = Number(searchParams.get('limit'));
        const requested = Number(searchParams.get('page'));
        if (!requested || !limit || searchParams.has('cursor')) {
          errors.push('Expected numbered execution page');
          return route.fulfill({ status: 400 });
        }
        const records = mode === 'sync' ? calls : mode === 'all' ? [...jobs, ...calls] : jobs;
        const index = records.findIndex(record => record.id === searchParams.get('anchor'));
        const page = index < 0 ? requested : Math.floor(index / limit) + 1;
        return route.fulfill({ json: {
          jobs: records.slice((page - 1) * limit, page * limit), total: records.length, page,
        } });
      }
      if (pathname === '/api/jobs/job_running/cancel' && request.method() === 'POST') {
        cancellations++;
        if (request.headers()['x-console-reauth-confirm'] !== '1') errors.push('Missing proxy cancellation confirmation');
        running.status = 'cancelled';
        return route.fulfill({ json: { job: running, noticeCode: 'job_cancelled' } });
      }
      const selectedJob = jobs.find(item => pathname === '/api/jobs/' + item.id);
      if (selectedJob && request.method() === 'GET') return route.fulfill({ json: {
        job: selectedJob === job ? { ...job, approval: { id: job.id, source: 'human', outcome: 'approved' } } : selectedJob,
        events: [], eventsTruncated: selectedJob === job, lastSeq: 0, streamGeneration: 'g',
        result: selectedJob === job ? { stdout: 'output\n'.repeat(60), stderr: '' } : null,
      } });
      errors.push(request.method() + ' ' + request.url());
      return route.fulfill({ status: 400 });
    });

    await tab.goto(origin + '/jobs');
    const lost = rows.filter({ hasText: 'edit_file' });
    await lost.focus();
    if (reads.some(read => read.pathname !== '/api/jobs')) throw new Error('Opened a detail without selecting a record');
    const listPosition = await lost.evaluate(row => row.getBoundingClientRect().top);
    await tab.keyboard.press('Enter');
    await drawer.getByText(/The outcome is unknown/).waitFor();
    await drawer.getByText('No final output was recorded.', { exact: true }).waitFor();
    if (await drawer.locator('.side-drawer-body').evaluate(body => body.scrollWidth > body.clientWidth)) throw new Error('Job details overflow');
    await tab.keyboard.press('Escape');
    await drawer.waitFor({ state: 'detached' });
    await tab.waitForFunction(() => document.activeElement?.classList.contains('job-list-item'));
    if (!await lost.evaluate((row, top) => row === document.activeElement && row.getBoundingClientRect().top === top, listPosition)) {
      throw new Error('Closing job details lost focus or scroll position');
    }
    await rows.getByText('Canceled', { exact: true }).click();
    await drawer.getByText(/could not confirm that the device stopped it/).waitFor();
    await drawer.getByRole('button', { name: 'Dismiss', exact: true }).click();
    await drawer.waitFor({ state: 'detached' });

    await tab.setViewportSize({ width: 1366, height: 768 });
    await rows.filter({ hasText: 'run_command' }).filter({ hasText: 'Failed' }).click();
    await detail.getByRole('combobox', { name: 'Output view' }).selectOption('live');
    await detail.getByText(/Progress history is incomplete.*Refer to the final result/).waitFor();
    await timeline.click();
    await detail.getByText('job_101', { exact: true }).waitFor();
    await detail.getByText('Human', { exact: true }).first().waitFor();
    if (await drawer.count()) throw new Error('Desktop detail should be inline');

    const refresh = tab.getByRole('button', { name: 'Refresh', exact: true });
    async function verifyReads(trigger, paths, passive) {
      reads.length = 0;
      const replies = paths.map(path => tab.waitForResponse(reply => new URL(reply.url()).pathname === path));
      await trigger();
      for (const reply of await Promise.all(replies)) await reply.finished();
      await tab.waitForFunction(() => !document.querySelector('button[aria-busy="true"]'));
      if (reads.length !== paths.length || reads.some(read => read.passive !== passive)) throw new Error(JSON.stringify(reads));
      await detail.getByText('job_101', { exact: true }).waitFor();
    }
    await verifyReads(() => tab.evaluate(() => {
      window.emitJobEvent('jobs', { jobId: 'job_cancelled', progressOnly: true });
      window.emitJobEvent('jobs', { jobId: 'job_101', progressOnly: true });
    }), ['/api/jobs/job_101'], true);
    const openReads = ['/api/jobs', '/api/jobs/job_101'];
    await verifyReads(() => tab.evaluate(() => window.emitJobEvent('resync', {})), openReads, true);
    await verifyReads(() => refresh.click(), openReads, false);

    const cancelJob = detail.getByRole('button', { name: 'Cancel job', exact: true });
    const confirm = tab.getByRole('alertdialog', { name: 'Cancel this job?' });
    await rows.filter({ hasText: 'search_files' }).click();
    await cancelJob.click();
    await confirm.getByText(/search_files.*pc/).waitFor();
    finishing.status = 'succeeded';
    await tab.evaluate(() => window.emitJobEvent('jobs', { jobId: 'job_finishing' }));
    await detail.getByText('Succeeded', { exact: true }).waitFor();
    await confirm.waitFor({ state: 'hidden' });
    if (await cancelJob.count()) throw new Error('An already finished job still allowed cancellation');

    await rows.filter({ hasText: 'write_file' }).click();
    await cancelJob.click();
    await confirm.getByText(/write_file.*pc/).waitFor();
    await tab.keyboard.press('Escape');
    await confirm.waitFor({ state: 'hidden' });
    if (cancellations !== 0) throw new Error('Dismissing confirmation canceled the job');
    await cancelJob.click();
    await confirm.getByRole('button', { name: 'Cancel job', exact: true }).click();
    await detail.getByText('Canceled', { exact: true }).waitFor();
    if (cancellations !== 1 || await cancelJob.count()) throw new Error('Confirmed cancellation did not target one active job');

    await rows.filter({ hasText: 'read_file' }).click();
    await detail.getByText('invalid path').waitFor();
    if (await detail.getByRole('combobox', { name: 'Output view' }).count() || await cancelJob.count()) {
      throw new Error('Sync JSON result exposed stream selection or cancellation');
    }
    await detail.getByText('Output truncated').first().waitFor();
    await detail.getByText(/MCP output was redacted/).waitFor();
    await timeline.click();
    const meta = detail.locator('.jobs-meta-panel');
    for (const text of ['call_1', 'req_1', 'OAuth', 'tool_error', 'invalid_path']) {
      await meta.getByText(text, { exact: true }).waitFor();
    }
    if (await drawer.count()) throw new Error('Desktop sync selection should remain inline');

    // Links must work for records outside the list, including after a reload.
    await tab.setViewportSize({ width: 390, height: 844 });
    await tab.goto(origin + '/approvals?view=history');
    const search = tab.getByRole('searchbox', { name: 'Search review history' });
    const history = tab.locator('.approval-history');
    const historyRows = tab.locator('.approval-history-row');
    const jobHistory = historyRows.filter({ hasText: 'run_command' });
    await jobHistory.waitFor();
    await search.fill('archived-model');
    await jobHistory.waitFor({ state: 'detached' });
    const olderReview = historyRows.filter({ hasText: 'get_file_info' });
    await olderReview.click();
    const reviewUrl = origin + '/approvals?view=history&review=review-older';
    await tab.waitForURL(reviewUrl);
    if (await tab.evaluate(() => JSON.stringify(history.state).includes('archived-model'))) {
      throw new Error('Review search leaked into browser history');
    }
    const execution = history.getByRole('link', { name: 'View execution' });
    const reviewLink = { name: 'View review details' };
    await history.getByText('Approved', { exact: true }).waitFor();
    await history.getByText('Failed', { exact: true }).waitFor();
    await history.getByText('2.0s', { exact: true }).waitFor();
    await execution.click();
    await drawer.getByText('/tmp/older.txt').waitFor();
    await tab.keyboard.press('Escape');
    await rows.filter({ hasText: 'get_file_info' }).waitFor();
    await tab.getByRole('button', { name: 'Back to Approval history', exact: true }).click();
    await tab.waitForURL(reviewUrl);
    await history.getByText('review-older', { exact: true }).waitFor();
    await tab.waitForFunction(() => document.activeElement?.matches('.approval-history a'));
    if (!await execution.evaluate(link => link === document.activeElement) || await search.inputValue() !== 'archived-model' ||
        await jobHistory.count()) throw new Error('Lost review, search or execution link focus on return');
    await tab.keyboard.press('Escape');
    await tab.waitForURL(origin + '/approvals?view=history');
    await history.waitFor({ state: 'detached' });
    if (!await olderReview.evaluate(row => row === document.activeElement)) throw new Error('Lost approval row focus');
    await olderReview.click();
    await execution.click();
    await drawer.getByText('/tmp/older.txt').waitFor();
    await tab.goBack();
    await tab.waitForURL(reviewUrl);
    await history.getByText('review-older', { exact: true }).waitFor();
    await tab.waitForFunction(() => document.activeElement?.matches('.approval-history a'));
    await execution.click();
    await drawer.getByText('/tmp/older.txt').waitFor();
    await tab.reload();
    await drawer.getByRole('link', reviewLink).click();
    await history.getByText('archived-model').waitFor();
    await tab.getByRole('button', { name: 'Back to Executions' }).waitFor();
    if (await history.count() !== 1 || await history.evaluate(card => card.scrollWidth > card.clientWidth)) {
      throw new Error('A direct approval opened unrelated reviews or overflowed');
    }
    await tab.getByRole('link', { name: 'View all reviews' }).click();
    await jobHistory.click();
    await execution.click();
    await drawer.getByRole('link', reviewLink).click();
    await history.getByText('run_command').waitFor();
    if (await history.count() !== 1) throw new Error('Async job review was not isolated');
    await tab.goto(origin + '/jobs?job=job_pending');
    await drawer.getByRole('link', { name: 'Review request' }).click();
    await tab.locator('[data-approval-id="job_pending"]').waitFor();
    if (await tab.locator('[data-approval-id]').count() !== 1) throw new Error('Wrong pending request opened');
    const pendingExecution = tab.getByRole('link', { name: 'View executions', exact: true });
    await pendingExecution.click();
    await drawer.getByRole('link', { name: 'Review request' }).waitFor();
    await tab.keyboard.press('Escape');
    await drawer.waitFor({ state: 'detached' });
    await tab.getByRole('button', { name: 'Back to Approvals', exact: true }).click();
    await tab.waitForURL(origin + '/approvals?id=job_pending');
    await tab.waitForFunction(() => document.activeElement?.matches('[data-approval-id="job_pending"] a'));
    if (!await pendingExecution.evaluate(link => link === document.activeElement)) throw new Error('Lost pending execution link focus');
    await tab.getByRole('button', { name: 'Approve once' }).click();
    await tab.locator('.toast').getByRole('link', reviewLink).click();
    await history.getByText('Running', { exact: true }).waitFor();
    await execution.click();
    await drawer.getByText('Running', { exact: true }).waitFor();
    await drawer.getByRole('link', reviewLink).click();
    await history.getByText('Running', { exact: true }).waitFor();
    pendingJob.status = 'succeeded';
    jobDecision.executionStatus = 'succeeded';
    await tab.evaluate(() => window.emitJobEvent('jobs', { jobId: 'job_pending' }));
    await history.getByText('Succeeded', { exact: true }).waitFor();
    await tab.goto(origin + '/approvals?id=job_pending');
    await tab.getByRole('link', { name: 'View all pending requests' }).click();
    await tab.locator('[data-approval-id="waiting"]').getByRole('button', { name: 'Approve once' }).click();
    await tab.locator('.toast').getByRole('link', reviewLink).click();
    await history.getByText('No execution record available').waitFor();
    await execution.click();
    await drawer.getByText('invalid path').waitFor();
    await tab.goto(origin + '/jobs?mode=sync&call=call_missing');
    await tab.getByText(/This call has expired/).waitFor();
    if (await tab.locator('.jobs-terminal-card, .jobs-cancel-button').count()) throw new Error('Missing call fell back to another record');
    await tab.goto(origin + '/approvals?id=waiting');
    await tab.getByText(/no longer in your review queue/).waitFor();
    await tab.getByRole('link', reviewLink).click();
    await history.getByText('Failed', { exact: true }).waitFor();
    await tab.goto(origin + '/approvals?view=history&id=unknown');
    await tab.getByText(/This review has expired/).waitFor();
    if (errors.length) throw new Error(errors.join('\n'));
    return 'Execution details, focus, scoped cancellation, review links and passive refresh passed';
  } finally {
    await tab.close();
  }
}
