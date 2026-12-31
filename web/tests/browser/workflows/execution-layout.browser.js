// Run with playwright-cli run-code --filename=tests/browser/workflows/execution-layout.browser.js against the local Console.
async page => {
  const origin = new URL(page.url()).origin;
  const check = (ok, reason) => { if (!ok) throw new Error(reason); };
  const results = [];
  const errors = [];
  const root = '/workspace/' + 'shared/modules/'.repeat(12);
  const executable = root + 'release-check';
  const file = root + 'test-case/main.ts';
  const total = { all: 17432, failed: 1176, cancelled: 4001, succeeded: 7 };
  const record = (n, status) => ({
    id: (n === 1 ? 'job_' : 'call_') + n, ownerUserId: 'me', ownerDisplayName: 'Example', deviceId: 'workstation',
    clientId: 'cli', clientName: 'CLI', grantId: 'grant', timeoutSeconds: 30, createdAt: '2026-12-25T12:13:14.000Z',
    status, exitCode: status === 'failed' ? 2 : 0, execMs: n,
    ...n === 1 ? { mode: 'async' } : {
      mode: 'sync', durationMs: n, requestId: 'req_' + n, authType: 'oauth', isError: status === 'failed',
      outcomeSource: 'executor', outcomeReason: 'tool_error', redacted: false, truncated: true,
    },
    toolName: n === 2 ? 'read_file' : n === 3 ? 'search_files' : 'run_command',
    targetSummary: n === 1 ? executable : n === 4 ? undefined : n < 4 ? file : 'go test ' + root + 'pkg-' + n + ' -v',
  });
  for (const locale of ['zh-CN', 'en']) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(5000);
    tab.on('pageerror', error => errors.push(error.message));
    const requests = [];
    let devices = [{ id: 'workstation', online: true }];
    const rows = tab.locator('.job-list-item');
    const range = tab.locator('.execution-range');
    const summary = tab.locator('.execution-filter-summary');
    const filters = tab.locator('.execution-filter-button');
    const modal = tab.getByRole('dialog');
    const status = modal.locator('select').last();
    const apply = modal.locator('.modal-footer .primary');
    const pager = tab.locator('.execution-pagination');
    const picker = pager.locator('.execution-page-picker :is(select, input)');
    const waitCount = count => range.filter({ hasText: String(count) }).waitFor();
    try {
      await tab.addInitScript(locale => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', 'system');
        localStorage.removeItem('remote-mcp.jobs.wrap');
        window.EventSource = class extends EventTarget { close() {} };
      }, locale);
      await tab.route('**/api/**', route => {
        const { pathname, searchParams: args } = new URL(route.request().url());
        check(route.request().method() === 'GET', 'Unexpected write');
        if (pathname === '/api/session') return route.fulfill({ json: {
          authScope: 'd'.repeat(43), userId: 'me', displayName: 'Example', authMode: 'proxy_header',
          role: 'user', authMethod: 'proxy_header', pendingApprovalCount: 0, devices,
        } });
        if (pathname === '/api/jobs') {
          requests.push(args);
          const page = Number(args.get('page')), limit = Number(args.get('limit'));
          const status = args.get('status') || 'all';
          const start = (page - 1) * limit;
          const jobs = Array.from({ length: Math.min(limit, total[status] - start) },
            (_, i) => record(start + i + 1, status === 'all' ? 'failed' : status));
          return route.fulfill({ json: { page, total: total[status], jobs } });
        }
        if (pathname === '/api/jobs/job_1') return route.fulfill({ json: {
          job: record(1, 'failed'), events: [], eventsTruncated: false, lastSeq: 0, streamGeneration: 'g',
          result: { stdout: 'process · ' + 'very-long-line'.repeat(100), stderr: '', exit_code: 2 },
        } });
        errors.push(pathname);
        return route.fulfill({ status: 404 });
      });
      await tab.setViewportSize({ width: 390, height: 844 });
      await tab.emulateMedia({ reducedMotion: 'reduce' });
      await tab.goto(origin + '/jobs');
      await waitCount(total.all);
      await pager.locator('.execution-page-controls > button').last().click();
      await rows.first().filter({ hasText: 'pkg-21' }).waitFor();
      const before = requests.length;
      await filters.click();
      await status.selectOption('failed');
      await modal.locator('.jobs-device-select').selectOption('workstation');
      await modal.getByRole('checkbox').check();
      await tab.keyboard.press('Escape');
      await modal.waitFor({ state: 'hidden' });
      await filters.click();
      check(await status.inputValue() === 'all' && await modal.locator('.jobs-device-select').inputValue() === '' &&
        !await modal.getByRole('checkbox').isChecked(), 'Dismissed edits persisted');
      await status.selectOption('succeeded');
      await modal.locator('.side-drawer-close').click();
      await modal.waitFor({ state: 'hidden' });
      check(requests.length === before && tab.url() === origin + '/jobs' && !await summary.count(), 'Dismissal queried a draft');
      await filters.click();
      await status.selectOption('failed');
      await apply.click();
      await waitCount(total.failed);
      const failed = locale === 'en' ? 'Failed' : '失败';
      check(requests.length === before + 1 && await summary.isVisible() && (await summary.innerText()).includes(failed),
        'Applied status is ambiguous or submission triggered duplicate reads');
      await filters.click();
      await modal.locator('.modal-footer button').first().click();
      await tab.keyboard.press('Escape');
      await modal.waitFor({ state: 'hidden' });
      check(await summary.isVisible() && requests.length === before + 1, 'Cancel applied a draft reset');
      await summary.getByRole('button').click();
      await waitCount(total.all);

      const measure = async () => tab.evaluate(() => {
        const list = document.querySelector('#jobs-list').getBoundingClientRect();
        const rows = [...document.querySelectorAll('.job-list-item')];
        const head = document.querySelector('.jobs-table-head');
        const row = rows[0];
        const rect = el => el.getBoundingClientRect();
        const bounds = rect(row);
        const count = rows.filter(el => rect(el).top >= list.top - 1 && rect(el).bottom <= list.bottom + 1).length;
        const checkTable = head.querySelector('.job-target').offsetWidth > 0;
        const sortLabel = head.querySelector('.jobs-sort-label').offsetWidth > 0;
        if (checkTable === sortLabel) throw new Error('Sort strip confused with column headings');
        if (checkTable) {
          const headers = [head.querySelector('button'), ...head.querySelector('.job-target').children];
          const cells = [row.querySelector('time'), ...row.querySelector('.job-target').children];
          if (cells.some((cell, i) => Math.abs(rect(cell).left - rect(headers[i]).left) > 1) ||
            Math.abs(rect(head.querySelector('button:last-child')).right - rect(row.querySelector('.job-duration')).right) > 1) {
            throw new Error('Time, tool, target or duration misaligned');
          }
          if (cells.some(cell => Math.abs(rect(cell).top - rect(cells[0]).top) > 1)) throw new Error('Split a table record across rows');
          const flagged = rows[1].querySelector('.job-result');
          if (rect(flagged).height > rect(flagged.querySelector('.badge')).height + 1 ||
              flagged.querySelector('small').scrollWidth > flagged.querySelector('small').clientWidth + 1) {
            throw new Error('Exit code or truncation flag wrapped or clipped');
          }
        }
        for (const item of rows) {
          const time = item.querySelector('time');
          if (!/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(time.textContent) || time.scrollWidth > time.clientWidth + 1 ||
              rect(time).height > parseFloat(getComputedStyle(time).lineHeight) + 1) throw new Error('Incomplete or wrapped timestamp');
        }
        for (const item of rows.slice(0, 3)) {
          const tool = item.querySelector('.job-target code');
          const tail = item.querySelector('.jobs-tail');
          if (!tool.clientWidth || tool.scrollWidth > tool.clientWidth + 1) throw new Error('Tool hidden ' + tool.textContent);
          const range = document.createRange();
          const node = tail.querySelector('bdi').firstChild;
          range.setStart(node, node.textContent.lastIndexOf('/') + 1);
          range.setEnd(node, node.length);
          if (rect(range).left < rect(tail).left || rect(range).right > rect(tail).right + 1) throw new Error('Target suffix hidden');
        }
        const overflow = [...document.querySelectorAll('html, main, .execution-toolbar, #jobs-list, .job-list-item, .jobs-table-head, .jobs-detail, .jobs-detail-tabs, .execution-pagination')]
          .filter(el => el.scrollWidth > el.clientWidth + 1);
        if (overflow.length) throw new Error('Overflow ' + overflow[0].className);
        return { list: Math.round(list.width), row: Math.round(bounds.height), count, table: checkTable };
      });
      for (const theme of ['light', 'dark']) {
        await tab.emulateMedia({ colorScheme: theme });
        await tab.locator('html[data-theme=' + theme + ']').waitFor();
        for (const [width, height] of [[1366, 768], [1864, 1033], [2560, 1440], [390, 844], [320, 844]]) {
          await tab.setViewportSize({ width, height });
          await tab.goto(origin + '/jobs?status=failed');
          await rows.nth(19).waitFor();
          await tab.evaluate(() => document.fonts.ready);
          const single = await measure();
          await rows.first().click();
          const log = tab.locator('.jobs-viewer-viewport');
          const wrap = tab.locator('.jobs-toolbar-btn[aria-pressed]');
          await log.waitFor();
          const split = await measure();
          if (width >= 1864) {
            check(single.list >= width - 310 && split.table && split.count === single.count && split.count >= 15,
              'Wasted wide screen or reduced visible records');
          } else if (width === 1366) {
            check(single.table && !split.table && split.count >= 8, 'Notebook split lost readable rows');
          }
          check(await log.evaluate(el => { el.scrollLeft = 200; return el.scrollLeft > 0; }), 'Unwrapped log cannot scroll');
          await wrap.click();
          check(await log.evaluate(el => el.scrollWidth === el.clientWidth), 'Wrapping did not constrain the log');
          await tab.locator('.jobs-target-bar').click();
          const target = tab.locator('.jobs-target-summary');
          check(await target.innerText() === executable && await target.evaluate(el => el.scrollWidth <= el.clientWidth + 1),
            'Lost the expanded target');
          await tab.locator('.jobs-detail-tabs button').first().click();
          check(await wrap.getAttribute('aria-pressed') === 'true', 'Target tab changed the wrapping preference');
          await wrap.click();
          check(await log.evaluate(el => el.scrollWidth > el.clientWidth), 'Cannot disable wrapping');
          if (width < 1000) await tab.keyboard.press('Escape');
          else await tab.locator('.jobs-navigation button').last().click();
          await tab.waitForFunction(() => document.activeElement?.matches('.job-list-item[aria-current]'));
          results.push([locale, theme, width, single.list, split.list, single.count, split.count, split.row]);
        }

        for (const [statusName, count] of Object.entries(total)) {
          await tab.goto(origin + '/jobs' + (statusName === 'all' ? '' : '?status=' + statusName));
          await waitCount(count);
          for (const width of [320, 375, 390, 412]) {
            await tab.setViewportSize({ width, height: 844 });
            const ok = await pager.evaluate((el, count) => {
              const controls = el.querySelector('.execution-page-controls');
              const items = [el.querySelector('.execution-range'), el.querySelector('.execution-page-size'), controls.firstElementChild,
                controls.querySelector('.execution-page-picker :is(select, input)'), controls.lastElementChild];
              const rect = el.getBoundingClientRect();
              const boxes = items.map(item => item.getBoundingClientRect());
              return (items[3].tagName === 'INPUT') === (count > 4000) && items[0].innerText.includes(String(count)) &&
                el.scrollWidth <= el.clientWidth + 1 && rect.height <= 56 && rect.bottom <= innerHeight &&
                boxes.every((box, i) => box.width > 0 && box.top < rect.top + rect.height / 2 && box.bottom > rect.top + rect.height / 2 &&
                  (i === 0 || box.left >= boxes[i - 1].right - 1));
            }, count);
            check(ok, 'Broken pagination at ' + width + 'px, total ' + count);
          }
          if (count <= 20) continue;
          await tab.setViewportSize({ width: 320, height: 844 });
          if (count > 4000) {
            await picker.fill('3');
            await picker.press('Enter');
          } else await picker.selectOption('3');
          await rows.first().filter({ hasText: 'pkg-41' }).waitFor();
          await pager.locator('.execution-page-controls > button').last().click();
          await rows.first().filter({ hasText: 'pkg-61' }).waitFor();
          await pager.locator('.execution-page-controls > button').first().click();
          await rows.first().filter({ hasText: 'pkg-41' }).waitFor();
        }
      }
      devices = [];
      await tab.goto(origin + '/jobs');
      await waitCount(total.all);
      await filters.click();
      const deviceInput = modal.locator('input[type=text]');
      const initial = requests.length;
      await deviceInput.fill('unlisted');
      await deviceInput.press('Escape');
      await modal.waitFor({ state: 'hidden' });
      await filters.click();
      check(await deviceInput.inputValue() === '' && requests.length === initial, 'Esc kept the free-text device filter');
      await deviceInput.fill('!invalid');
      check(await apply.isDisabled(), 'Invalid device can be applied');
      await deviceInput.fill('workstation');
      await status.selectOption('failed');
      await apply.click();
      await waitCount(total.failed);
      check(requests.length === initial + 1 && requests.at(-1).get('device') === 'workstation' &&
        (await summary.innerText()).includes('workstation'), 'Device and status were not applied together');
      check(!errors.length, errors.join(', '));
    } catch (error) {
      throw new Error([locale, tab.url(), JSON.stringify(tab.viewportSize()), error.message, ...errors].join(' · '));
    } finally {
      await tab.close();
    }
  }
  return results;
}
