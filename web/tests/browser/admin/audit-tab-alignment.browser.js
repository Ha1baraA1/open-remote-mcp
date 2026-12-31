// Serve the Console with Vite, then run playwright-cli run-code --filename=tests/browser/admin/audit-tab-alignment.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const kinds = ['devices', 'jobs', 'approvals', 'tokens', 'grants'];
  const users = [
    { userId: 'usr_abcde0aa_01234-56789012345678901234', displayName: 'Demo · Alice', username: 'alice', proxyUsername: 'alice' },
    { userId: 'other', displayName: 'Bob', username: 'bob', proxyUsername: 'bob-' + 'a'.repeat(48) },
    { userId: 'long', displayName: 'Team · ' + 'Very long name '.repeat(4) + 'Carol', username: 'carol', proxyUsername: 'carol' },
  ];
  const unknown = 'usr_' + 'a'.repeat(48);
  const createdAt = '2026-12-20T10:00:00Z';
  const expiresAt = new Date(Date.now() + 3600000).toISOString();
  const owner = i => {
    const user = users[i % users.length];
    return { ownerUserId: user.userId, ownerDisplayName: user.displayName };
  };
  const records = Array.from({ length: 46 }, (_, i) => ({
    ...owner(i), id: 'job_' + i, deviceId: 'pc-' + i, clientId: 'client-' + i, clientName: 'CLI ' + i,
    grantId: 'grant-' + i, mode: 'async', status: 'succeeded', toolName: 'read_file', timeoutSeconds: 30,
    createdAt, execMs: i + 17, targetSummary: '/fixture/' + i + '.txt',
  }));
  const snapshots = {
    devices: [...records, { ownerUserId: unknown, ownerDisplayName: '', deviceId: 'pc-unknown' }]
      .map(({ ownerUserId, ownerDisplayName, deviceId }) => ({
        ownerUserId, ownerDisplayName, id: deviceId, online: true, enabled: true, platform: 'linux', offlineSince: null, createdAt,
      })),
    approvals: records.filter(row => row.ownerUserId === 'other').map(({ id, deviceId, toolName, clientName, clientId }) => ({
      ...owner(1), id, deviceId, toolName, clientName, clientId, mode: 'async', expiresAt, onTimeout: 'deny',
    })),
    tokens: records.map(({ grantId }, i) => ({ ...owner(i), id: 'pat-' + i, name: 'PAT ' + i, grantId, createdAt })),
    grants: records.map(({ grantId, clientName, clientId }, i) => ({
      ...owner(i), id: grantId, clientName, clientId, issuedAt: createdAt, lastUsedAt: createdAt, expiresAt,
    })),
  };
  const results = [];
  for (const [locale, colorScheme] of [['zh-CN', 'dark'], ['en', 'light']]) {
    const tab = await page.context().newPage();
    tab.setDefaultTimeout(6000);
    const errors = [];
    let gate;
    let expectedOwner = null;
    tab.on('pageerror', error => errors.push(error.message));
    try {
      await tab.addInitScript(locale => {
        localStorage.setItem('remote-mcp.locale', locale);
        localStorage.setItem('remote-mcp.theme', 'system');
        window.EventSource = class extends EventTarget { close() {} };
      }, locale);
      await tab.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      await tab.route('**/api/**', async route => {
        const request = route.request();
        const { pathname, searchParams } = new URL(request.url());
        const json = value => route.fulfill({ json: value });
        if (request.method() !== 'GET') errors.push(request.method() + ' ' + pathname);
        if (pathname === '/api/session') return json({
          role: 'admin', authMode: 'proxy_header', authMethod: 'proxy_header', userId: 'admin', displayName: 'Admin',
          authScope: 'a'.repeat(43), pendingApprovalCount: 0, devices: [],
        });
        if (pathname === '/api/admin/users') return json({ users });
        if (gate && pathname === '/api/admin/audit/' + gate.kind) await gate.promise;
        if (pathname === '/api/admin/audit/jobs' || pathname === '/api/jobs') {
          const page = Number(searchParams.get('page')), limit = Number(searchParams.get('limit'));
          const id = searchParams.get('userId');
          if (id !== expectedOwner) errors.push('Wrong owner scope: ' + request.url());
          const matching = id ? records.filter(row => row.ownerUserId === id) : records;
          return json({ jobs: matching.slice((page - 1) * limit, page * limit), page, total: matching.length });
        }
        const kind = pathname.split('/').at(-1);
        if (pathname === '/api/admin/audit/' + kind && Object.hasOwn(snapshots, kind)) return json({ [kind]: snapshots[kind] });
        errors.push('Unexpected route ' + pathname);
        return route.fulfill({ status: 404 });
      });
      const frame = tab.locator('.audit-frame');
      const measure = async (ownerId = '', empty = false) => frame.evaluate(async (root, { ownerId, empty }) => {
        await document.fonts.ready;
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        const find = selector => root.querySelector(selector);
        const box = el => el.getBoundingClientRect();
        const bounds = el => {
          const { x, y, width, height } = box(el);
          return [x, y, width, height];
        };
        const search = find('.audit-scope > .search-field input');
        const user = find('.audit-scope > select.admin-toolbar-select');
        const reset = find('.audit-scope > .audit-reset');
        if (search.value || user.value !== ownerId || reset.disabled !== !ownerId) throw new Error('Unexpected audit filters');
        if (user.scrollWidth > user.clientWidth + 1 || getComputedStyle(user).textOverflow !== 'ellipsis') {
          throw new Error('Owner label can cover the picker arrow or reset button');
        }
        const scope = box(find('.audit-scope'));
        const summary = box(find('.audit-summary'));
        if (summary.top < scope.top - 1 || summary.bottom > scope.bottom + 1 ||
          [...root.querySelectorAll('.audit-scope > :not(.audit-summary)')].map(box).some(control =>
            control.left < summary.right && control.right > summary.left &&
            control.top < summary.bottom && control.bottom > summary.top)) {
          throw new Error('Audit summary overlapped the toolbar');
        }
        const panel = find('.audit-results');
        const host = panel.closest('[data-page-scroll]');
        if (root.querySelectorAll('[data-page-scroll]').length !== 1 || host.scrollTop !== 0) {
          throw new Error('Expected a single scroll area at its initial position');
        }
        const top = el => bounds(el).slice(0, 3);
        const overflow = [...document.querySelectorAll(
          'html, main, [data-page-scroll], .audit-controls, .audit-scope, .audit-results, .audit-table, .execution-pagination'
        )].filter(el => el.scrollWidth > el.clientWidth + 1);
        if (overflow.length) throw new Error('Horizontal overflow in ' + overflow.map(el => el.className).join(', '));
        const viewport = box(host);
        if (viewport.left < -1 || viewport.right > innerWidth + 1) throw new Error('Scroll area exceeds the viewport');
        const anchors = { search: bounds(search), user: bounds(user), reset: bounds(reset), scroll: top(host), results: top(panel) };
        const layout = {
          anchors, mode: root.dataset.scrollMode, height: viewport.height,
          label: user.selectedOptions[0].textContent, title: user.title,
        };
        if (empty) return layout;
        const table = find('.audit-table');
        const rows = [...table.tBodies[0].rows];
        const count = rows.filter(row => box(row).top >= viewport.top - 1 && box(row).bottom <= viewport.bottom + 1).length;
        if (!rows[0].classList.contains('audit-loading')) {
          const action = rows[0].querySelector('.admin-audit-expand-btn');
          const { x, y, width, height } = box(action);
          if (width < 32 || height < 32 || !action.contains(document.elementFromPoint(x + width / 2, y + height / 2))) {
            throw new Error('First result details button is too small or obstructed');
          }
        }
        const dock = find('.page-frame-dock');
        const pager = find('.execution-pagination');
        let pagination = null;
        if (pager) {
          const outer = getComputedStyle(dock), inner = getComputedStyle(pager);
          pagination = {
            borders: parseFloat(outer.borderTopWidth) + parseFloat(inner.borderTopWidth),
            padding: [outer, inner].filter(css => parseFloat(css.paddingTop) || parseFloat(css.paddingBottom)).length,
            height: box(dock).height, gap: box(dock).top - viewport.bottom,
          };
        }
        return {
          ...layout, anchors: { ...anchors, table: top(table), rowTop: [box(rows[0]).top] },
          count, row: box(rows[0]).height, pagination,
        };
      }, { ownerId, empty });
      for (const [width, height] of [
        [1656, 1033], [1366, 830], [1366, 768], [1280, 720], [1180, 820], [980, 768], [390, 844], [320, 844], [320, 640],
      ]) {
        await tab.setViewportSize({ width, height });
        const label = [locale, width + '×' + height].join(' ');
        const check = (ok, message) => { if (!ok) throw new Error(label + ' · ' + message); };
        let baseline;
        const visible = [];
        let footer;
        const aligned = (sample, step) => {
          for (const [name, actual] of Object.entries(sample.anchors)) {
            const expected = baseline.anchors[name];
            check(actual.every((v, i) => Math.abs(v - expected[i]) <= 1),
              step + ' moved ' + name + ' from ' + expected + ' to ' + actual);
          }
          for (const name of ['search', 'user', 'reset']) {
            const [x, y, w, h] = sample.anchors[name];
            check(x >= 0 && x + w <= width + 1 && y > 0 && w >= 32 && h >= 32, step + ' hid or clipped ' + name);
          }
          check(sample.mode === (width < 768 ? 'controls' : 'body'), step + ' changed the scroll area');
        };
        for (const kind of kinds) {
          // Hold the first read for this tab so cached metadata cannot mask layout shifts during loading.
          gate = { kind, ...Promise.withResolvers() };
          if (kind === 'devices') await tab.goto(origin + '/admin/audit');
          else await tab.locator('#admin-audit-tab-' + kind).click();
          await tab.locator('#admin-audit-tab-' + kind + '[aria-selected=true]').waitFor();
          const table = frame.locator('.audit-table.audit-' + kind);
          await table.locator('.audit-loading').waitFor();
          const loading = await measure();
          if (kind === 'devices') baseline = loading;
          aligned(loading, kind + ' loading');
          gate.resolve();
          gate = null;
          await table.locator('.admin-audit-expand-btn').first().waitFor();
          const loaded = await measure();
          aligned(loaded, kind);
          check(loaded.count >= 2 && loaded.height >= height * .45,
            kind + ' left too little space for records: ' + JSON.stringify(loaded));
          check(loaded.row <= 120, kind + ' row height ' + loaded.row);
          visible.push(loaded.count);
          if (kind === 'jobs') {
            footer = loaded.pagination;
            check(footer.borders === 1 && footer.padding === 1 && footer.height <= 60 && Math.abs(footer.gap) <= 1,
              'Expected a single compact divider above pagination: ' + JSON.stringify(footer));
          } else check(!loaded.pagination, kind + ' inherited execution pagination');
        }
        await tab.getByRole('tab', { selected: true }).press('Home');
        await frame.locator('.audit-devices .admin-audit-expand-btn').first().waitFor();
        aligned(await measure(), 'keyboard return to devices');

        if (height === 830 || height === 640) {
          const select = frame.locator('.audit-scope > select.admin-toolbar-select');
          const selected = async (id, name, kind, empty = false) => {
            await tab.locator('#admin-audit-tab-' + kind + '[aria-selected=true]').waitFor();
            if (empty) await frame.locator('.audit-results .empty-state').waitFor();
            else await frame.locator('.audit-' + kind + ' .admin-audit-expand-btn').first().waitFor();
            const sample = await measure(id, empty);
            aligned(sample, kind + ' selected ' + id);
            check(sample.label === name && sample.title === name && new URL(tab.url()).searchParams.get('userId') === id,
              kind + ' lost the selected owner label or scope: ' + sample.label + ' / ' + sample.title);
            if (empty) {
              const panel = frame.locator('.audit-results .empty-state');
              check(await panel.locator('button:visible').count() === 0, kind + ' repeats the toolbar reset');
              check(await panel.locator('summary').count() === (id === unknown ? 1 : 0),
                kind + ' should only offer identity verification for an unavailable name');
              return;
            }
            const shown = await frame.locator('.audit-table td[data-field="ownerDisplayName"]').allTextContents();
            check(shown.length && shown.every(value => value === name), kind + ' showed another owner');
            check(sample.row <= 120 && sample.count >= Math.min(2, shown.length),
              kind + ' lost visible records for a long owner name');
          };
          for (const { userId, displayName } of [users[0], users[2]]) {
            expectedOwner = userId;
            await select.selectOption(userId);
            await tab.waitForURL(url => url.searchParams.get('userId') === userId);
            await selected(userId, displayName, 'devices');
            await tab.locator('#admin-audit-tab-jobs').click();
            await selected(userId, displayName, 'jobs');
            const toggle = frame.locator('.audit-options-toggle');
            await toggle.click();
            check(await toggle.getAttribute('aria-expanded') === 'true' &&
              (await toggle.innerText()).trim() === (locale === 'zh-CN' ? '收起筛选' : 'Hide filters'),
              'Expanded execution options should show a collapse action');
            await toggle.click();
            await tab.locator('#admin-audit-tab-approvals').click();
            await selected(userId, displayName, 'approvals', true);
            await tab.locator('#admin-audit-tab-devices').click();
            await selected(userId, displayName, 'devices');
          }
          const unavailable = locale === 'zh-CN' ? '名称不可用' : 'Name unavailable';
          const verifyIdentifier = async section => {
            const details = frame.locator(section);
            const disclosure = details.locator('summary');
            check(!(await frame.innerText()).includes(unknown), 'Technical ID used as a display name');
            await disclosure.click();
            check((await details.innerText()).includes(unknown), 'Cannot verify the selected user ID');
            check(await details.evaluate(el => [el, el.closest('.audit-results'), el.closest('[data-page-scroll]')]
              .every(node => node.scrollWidth <= node.clientWidth + 1)), 'Technical ID overflows in ' + section);
            await disclosure.click();
          };
          expectedOwner = unknown;
          await tab.goto(origin + '/admin/audit?kind=approvals&userId=' + unknown);
          await selected(unknown, unavailable, 'approvals', true);
          await verifyIdentifier('.audit-owner-info');
          await tab.locator('#admin-audit-tab-jobs').click();
          await selected(unknown, unavailable, 'jobs', true);
          await verifyIdentifier('.audit-owner-info');
          await tab.locator('#admin-audit-tab-devices').click();
          await selected(unknown, unavailable, 'devices');
          const resource = frame.locator('.audit-devices .audit-resource-row');
          check(await resource.count() === 1 && (await resource.innerText()).includes('pc-unknown'),
            'Unavailable owner was confused with another account');
          await resource.locator('.admin-audit-expand-btn').click();
          check((await frame.locator('.admin-audit-extra-facts').first().innerText()).includes(unavailable),
            'Missing account status in device detail');
          await verifyIdentifier('.audit-identifiers');
          expectedOwner = null;
          await frame.locator('.audit-reset').click();
          await resource.nth(1).waitFor();
          aligned(await measure(), 'cleared unknown owner');
        }

        await tab.goto(origin + '/jobs');
        await tab.locator('#jobs-list .job-list-item').nth(19).waitFor();
        const standalone = tab.locator('.jobs-list-panel .execution-pagination');
        check(await standalone.evaluate(el => {
          const css = getComputedStyle(el);
          return css.borderTopWidth === '1px' && parseFloat(css.paddingTop) > 0 &&
            el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().height <= 60;
        }), 'Standalone execution pagination changed');
        await standalone.locator('.execution-page-controls > button').last().click();
        await tab.locator('#jobs-list .job-list-item').first().filter({ hasText: 'pc-20' }).waitFor();
        check(!errors.length, errors.join('\n'));
        results.push({ label, visible, tableTop: Math.round(baseline.anchors.table[1]), footer: footer.height });
      }
    } finally {
      if (gate) gate.resolve();
      await tab.close();
    }
  }
  return results;
}
