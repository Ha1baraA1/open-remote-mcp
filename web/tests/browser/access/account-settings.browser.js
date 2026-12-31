// Serve web/ with Vite, then run playwright-cli run-code --filename=tests/browser/access/account-settings.browser.js
async page => {
  const origin = new URL(page.url()).origin;
  const tab = await page.context().newPage();
  tab.setDefaultTimeout(6000);
  const errors = [], writes = [];
  const check = (ok, message) => { if (!ok) throw new Error(message); };
  const session = {
    authScope: 'p'.repeat(43), userId: 'test-account', username: 'alex', displayName: '陈默',
    role: 'user', authMode: 'proxy_header', authMethod: 'proxy_header', canLogout: false,
    hasPassword: true, devices: [], pendingApprovalCount: 0, sudoUntil: null,
  };
  const providers = Array.from({ length: 5 }, (_, i) => ({
    id: 'p' + i, displayName: i === 4 ? 'LongProvider'.repeat(10) : 'SSO ' + i,
    linked: i === 0, enabled: true, enabledForConsole: true, enabledForOAuth: true,
  }));
  const identities = [{
    providerId: 'p0', email: 'alex@example.test', displayName: 'Alex', issuer: 'https://sso.example.test',
    subject: 'example-user', createdAt: '2026-01-01T00:00:00Z',
  }];
  const review = {
    id: 'gateway', name: '开发网关', active: true, model: 'review-1', protocol: 'openai_responses',
    baseUrl: 'https://example.test', apiKeyConfigured: true, ruleSetId: 'policy', timeoutSeconds: 3,
  };
  const scopes = [
    { id: '*', name: 'Global' },
    { id: 'spare', name: 'spare', generation: 'spare-1' },
    ...Array.from({ length: 24 }, (_, i) => ({ id: 'pc' + i, name: 'pc' + i, generation: 'g' + i })),
  ];
  let identityCount = 5, hasUpstream = true, coverage = 'none', patCount = 1, grantCount = 1;
  const panel = tab.getByRole('tabpanel');
  const accountTab = name => tab.getByRole('tab', { name });
  const button = name => tab.getByRole('button', { name, exact: true });
  const checkLayout = () => panel.evaluate(el => {
    const tabs = document.querySelector('.account-settings .tab-bar');
    const list = tabs.querySelector('[role="tablist"]');
    const content = el.getBoundingClientRect(), controls = tabs.getBoundingClientRect();
    if (list.scrollWidth > list.clientWidth + 1 || el.scrollWidth > el.clientWidth + 1
      || Math.abs(content.right - controls.right) > 1 || Math.abs(content.x - controls.x) > 1
      || content.width > 896 || content.right > innerWidth) {
      throw new Error(JSON.stringify({ width: innerWidth, content, controls, tabWidth: list.scrollWidth, panelWidth: el.scrollWidth }));
    }
    return content.y;
  });
  tab.on('pageerror', error => errors.push(error.message));
  try {
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'zh-CN');
      localStorage.setItem('remote-mcp.theme', 'system');
      localStorage.removeItem('remote-mcp.rail.slim');
      window.EventSource = class extends EventTarget {
        constructor() {
          super();
          const emit = (type, payload) => this.dispatchEvent(new MessageEvent(type, { data: JSON.stringify(payload) }));
          window.refreshAccount = () => emit('session', { action: 'sudo_updated' });
          window.resync = () => emit('resync', {});
          queueMicrotask(() => emit('ready', { authScope: 'p'.repeat(43) }));
        }
        close() {}
      };
    });
    await tab.route('**/auth/login**', route => route.fulfill({ contentType: 'text/html', body: '<h1>Login</h1>' }));
    await tab.route('**/api/**', route => {
      const req = route.request(), { pathname } = new URL(req.url());
      if (req.method() !== 'GET') {
        writes.push([req.method(), pathname, req.headers()['x-console-reauth-confirm']]);
        if (pathname === '/api/auth/logout') return route.fulfill({ json: { ok: true } });
        if (pathname !== '/api/account/tokens/revoke-all') return route.fulfill({ status: 405 });
        if (session.canLogout) return route.fulfill({
          status: 403, contentType: 'application/problem+json',
          json: { code: 'reauth_required', reauth: { mode: 'builtin', providers: [providers[0]], hasPassword: false } },
        });
        patCount = grantCount = 0;
        return route.fulfill({ json: { ok: true, noticeCode: 'tokens_revoked' } });
      }
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/devices') return route.fulfill({ json: { devices: [], hasGlobalContext: false } });
      if (pathname === '/api/account') return route.fulfill({ json: {
        ...session, status: 'active', oauthEnabled: true, providers: providers.slice(0, identityCount), identities: identityCount ? identities : [],
      } });
      if (pathname === '/api/grants') return route.fulfill({ json: {
        grants: Array.from({ length: grantCount }, (_, id) => ({ id: String(id) })), devices: [],
      } });
      if (pathname === '/api/tokens') return route.fulfill({ json: {
        tokens: [{ expired: true }, ...Array.from({ length: patCount }, () => ({ expired: false }))], devices: [],
      } });
      if (pathname === '/api/account/approval-upstreams') return route.fulfill({ json: {
        items: hasUpstream ? [review] : [], samples: [], revision: 'u1',
        ruleSets: [{ id: 'policy', name: '内部复核', instructions: '审查写入' }],
      } });
      if (pathname === '/api/policies') return coverage === 'failed' ? route.fulfill({ status: 503 })
        : route.fulfill({ json: {
          scopes, approvalUpstream: { configured: hasUpstream, model: review.model },
          groups: coverage === 'none' ? [] : [{ tools: [{ cells: [{ scope: 'pc0', effective: { mode: 'auto' } }] }] }],
        } });
      return route.fulfill({ status: 404 });
    });

    const scroll = tab.locator('[data-page-scroll]');
    const row = tab.getByRole('region', { name: review.name });
    const back = button('返回 工具策略');
    const manage = tab.getByRole('link', { name: '审批上游设置', exact: true });
    const policiesQuery = tab.locator('.policy-toolbar').getByRole('searchbox');
    const upstreamUrl = origin + '/account?section=approval-upstreams';
    const upstreamApi = '**/api/account/approval-upstreams';
    const loading = Promise.withResolvers();
    await tab.route(upstreamApi, async route => {
      await loading.promise;
      await route.fulfill({ status: 503 });
    });
    try {
      await tab.goto(upstreamUrl);
      await tab.getByRole('tab', { name: '审批上游', selected: true }).waitFor();
      await panel.locator('[data-loading-kind="settings"]').getByText('正在加载…').waitFor();
      await tab.locator('.account-settings .page-frame-body[aria-busy="true"]').waitFor();
    } finally {
      loading.resolve();
    }
    const retry = panel.getByRole('alert').getByRole('button', { name: '重试', exact: true });
    await retry.waitFor();
    check(!await panel.locator('.upstream-row').count(), 'A failed provider read displayed saved rows');
    await tab.unroute(upstreamApi);
    await retry.click();
    await row.waitFor();
    check(!await panel.getByRole('alert').count(), 'Retry retained the provider read error');
    await row.getByRole('button', { name: '编辑', exact: true }).click();
    const modelDraft = tab.getByRole('dialog').locator('[name=model]');
    await modelDraft.fill('keep-until-access-denied');
    await tab.route(upstreamApi, route => route.fulfill({ status: 503 }));
    await tab.evaluate(() => window.resync());
    await panel.locator('.notice-error').filter({ hasText: '上次成功读取于' }).waitFor();
    check(await panel.locator('.upstream-row').count() === 1 && await modelDraft.inputValue() === 'keep-until-access-denied',
      'Failed upstream refresh erased the last read or editor draft');
    await tab.unroute(upstreamApi);
    await tab.route(upstreamApi, route => route.fulfill({ status: 403 }));
    await tab.evaluate(() => window.resync());
    await modelDraft.waitFor({ state: 'detached' });
    await retry.waitFor();
    check(!await panel.locator('.upstream-row').count() && !await panel.getByText(/上次成功读取于/).count(),
      'Denied upstream access retained the old list');
    await tab.unroute(upstreamApi);
    await retry.click();
    await row.waitFor();
    check(!await modelDraft.count(), 'A previous draft reopened after access was restored');
    for (const [width, height] of [[1366, 768], [390, 844]]) {
      await tab.setViewportSize({ width, height });
      await tab.goto(origin + '/devices');
      if (width === 390) await button('更多').click();
      await tab.getByRole('link', { name: '工具策略', exact: true }).click();
      await tab.waitForURL(origin + '/policies');
      await button('查看 spare 的策略').waitFor();
      await policiesQuery.fill('pc');
      await button('查看 spare 的策略').waitFor({ state: 'hidden' });
      await manage.scrollIntoViewIfNeeded();
      await manage.focus();
      const top = await scroll.evaluate(el => el.scrollTop);
      check(top > 0, 'Policy page was too short to test return position');
      await manage.click();
      await tab.waitForURL(upstreamUrl);
      await tab.getByRole('tab', { name: '审批上游', selected: true }).waitFor();
      await row.waitFor();
      await back.waitFor();
      await accountTab(/OIDC 身份/).click();
      await tab.waitForURL(origin + '/account?section=identities');
      await tab.getByRole('tab', { name: /OIDC 身份/, selected: true }).waitFor();
      await panel.getByText('SSO 0', { exact: true }).waitFor();
      await back.waitFor();
      await accountTab('审批上游').click();
      await tab.waitForURL(upstreamUrl);
      await tab.getByRole('tab', { name: '审批上游', selected: true }).waitFor();
      await row.waitFor();
      await back.waitFor();
      if (width === 390) {
        await row.getByRole('button', { name: '编辑', exact: true }).click();
        const model = tab.getByRole('dialog').locator('[name=model]');
        await model.fill('unsaved-model');
        const discard = tab.getByRole('alertdialog', { name: '放弃未保存的修改？' });
        await tab.goBack();
        await discard.getByRole('button', { name: '取消' }).click();
        await discard.waitFor({ state: 'hidden' });
        check(await model.inputValue() === 'unsaved-model' && tab.url() === upstreamUrl, 'Cancelling Back lost the provider draft');
        check(await model.evaluate(el => document.activeElement === el), 'Cancelling Back lost focus in the provider editor');
        await tab.goBack();
        await discard.getByRole('button', { name: '放弃修改' }).click();
      } else {
        await back.click();
      }
      await tab.waitForURL(origin + '/policies');
      await manage.and(tab.locator(':focus')).waitFor();
      check(await manage.isVisible() && await policiesQuery.inputValue() === 'pc' && !await button('查看 spare 的策略').count(),
        'Returning from account lost the original policy search or group');
      check(Math.abs(await scroll.evaluate(el => el.scrollTop) - top) <= 1, 'Returning from account lost the policy reading position');
      await tab.goBack();
      await tab.waitForURL(origin + '/devices');
      await tab.locator('.sidebar a[href="/devices"][aria-current="page"]').waitFor();
      check(!writes.length, 'Navigating with a draft submitted a write');
    }

    await tab.setViewportSize({ width: 390, height: 844 });
    await tab.goto(origin + '/devices');
    await tab.getByRole('link', { name: '账户设置 · 陈默' }).press('Enter');
    await panel.getByText('此密码仅用于 MCP OAuth 授权，不影响控制台登录。').waitFor();
    check(!await back.count(), 'Fresh account entry kept an unrelated policy origin');
    check(!await tab.locator('#account-control :is(a,button)').count(), 'Current account link would reset the tab');
    for (const colorScheme of ['light', 'dark']) {
      await tab.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      await tab.locator('html[data-theme="' + colorScheme + '"]').waitFor();
      for (const [width, height] of [[1656, 900], [1366, 768], [390, 844], [320, 640]]) {
        await tab.setViewportSize({ width, height });
        await accountTab('账户安全').click();
        await panel.getByRole('heading', { name: '个人资料' }).waitFor();
        const top = await checkLayout();
        if (width >= 1366) {
          await button('收起侧栏').click();
          await checkLayout();
          await button('展开侧栏').click();
        }
        await accountTab('账户安全').press('ArrowRight');
        await panel.getByText('已绑定 1 个身份').waitFor();
        check(await checkLayout() === top, 'OIDC changed the panel position');
        await accountTab('审批上游').click();
        await panel.getByText('暂无规则', { exact: true }).waitFor();
        check(await checkLayout() === top, 'Review providers changed the panel position');
      }
    }
    await accountTab(/OIDC 身份/).click();
    const search = panel.getByRole('searchbox');
    await search.fill('longprovider');
    check(await panel.locator('tbody tr').count() === 1, 'Identity search selected the wrong provider');
    await search.press('Escape');
    await panel.locator('tbody tr').nth(4).waitFor();
    const offset = await scroll.evaluate(el => { el.scrollTop = 180; return el.scrollTop; });
    await accountTab('账户安全').click();
    await panel.getByText('访问令牌（PAT）').waitFor();
    await accountTab(/OIDC 身份/).click();
    await panel.locator('tbody tr').nth(4).waitFor();
    check(offset > 0 && await scroll.evaluate(el => el.scrollTop) === offset, 'Identity scroll was lost');
    check(await panel.locator('.identity-routes').first().innerText() === 'MCP OAuth', 'Proxy account showed Console sign-in');

    await tab.setViewportSize({ width: 1366, height: 768 });
    await accountTab('审批上游').click();
    await panel.getByText('我的补充规则（1）').click();
    check(await row.evaluate(el => el.getBoundingClientRect().bottom <= innerHeight), 'Opening rule sets hid provider actions');
    check(!await row.getByText(review.baseUrl).isVisible(), 'Provider address must be in details');
    await row.locator('summary').press('Enter');
    await row.getByText(review.baseUrl).waitFor();
    coverage = 'used';
    await button('刷新').click();
    await panel.getByText('1 台设备 · 1 项规则', { exact: true }).waitFor();
    await panel.locator('a[href="/policies?mode=auto"]').waitFor();
    coverage = 'failed';
    await button('刷新').click();
    await panel.getByText(/暂时无法读取工具策略/).waitFor();
    check(!await panel.getByText(/1 台设备 · 1 项规则|暂无规则/).count()
      && !await panel.locator('a[href="/policies?mode=auto"]').count(), 'Failure reported empty or stale coverage');
    hasUpstream = false;
    coverage = 'none';
    await button('刷新').click();
    await panel.getByText('未添加', { exact: true }).waitFor();
    check(!await panel.locator('.card').count(), 'Removing the last provider left an empty surface');
    await tab.setViewportSize({ width: 320, height: 640 });
    await tab.route(upstreamApi, route => route.fulfill({ status: 503 }));
    await button('刷新').click();
    await retry.waitFor();
    check(!await panel.getByText('未添加', { exact: true }).count() && !await panel.locator('.empty-state').count(),
      'A failed read was presented as a confirmed empty upstream list');
    await panel.locator('.upstream-coverage').getByText('暂无规则', { exact: true }).waitFor();
    await checkLayout();
    await tab.unroute(upstreamApi);
    await retry.click();
    await panel.getByText('未添加', { exact: true }).waitFor();

    identityCount = 0;
    const accountApi = '**/api/account';
    const accountLoading = Promise.withResolvers();
    await tab.route(accountApi, async route => { await accountLoading.promise; await route.fallback(); });
    try {
      await tab.goto(origin + '/account?section=identities');
      await tab.getByRole('tab', { name: /OIDC 身份/, selected: true }).waitFor();
      await panel.locator('[data-loading-kind="list"]').waitFor();
      await panel.locator('.loading-toolbar[aria-hidden="true"]').waitFor();
      await checkLayout();
      check(!await panel.locator('.empty-state, button').count(), 'Loading identities showed an empty state or active toolbar');
    } finally {
      accountLoading.resolve();
    }
    await panel.locator('[data-empty-kind="identities"]').getByRole('heading', { name: '暂无可用的 OIDC 身份', exact: true }).waitFor();
    await tab.unroute(accountApi);
    await tab.route(accountApi, route => route.fulfill({ status: 503 }));
    await tab.evaluate(() => window.refreshAccount());
    await retry.waitFor();
    check(!await panel.locator('.empty-state').count() && !await panel.getByText(/已绑定 0 个身份|上次成功读取于/).count(),
      'A failed identity refresh kept a misleading empty state');
    await tab.unroute(accountApi);
    identityCount = 5;
    await retry.click();
    await search.fill('no-provider');
    await panel.locator('[data-empty-kind="search"]').waitFor();
    const clear = panel.getByRole('button', { name: '清空筛选' });
    check(await clear.count() === 1, 'No-match state duplicated the clear-search action');
    await clear.press('Enter');
    await search.and(tab.locator(':focus')).waitFor();
    await search.fill('SSO 0');
    await tab.route(accountApi, route => route.fulfill({ status: 503 }));
    await tab.evaluate(() => window.refreshAccount());
    await retry.waitFor();
    await panel.getByRole('alert').filter({ hasText: '上次成功读取于' }).waitFor();
    await checkLayout();
    check(await search.inputValue() === 'SSO 0' && await panel.locator('tbody tr').count() === 1,
      'A refresh failure lost the identity search or its last matching result');
    await search.fill('no-provider');
    check(!await panel.locator('.empty-state').count(), 'Search on a failed read reported a confirmed empty result');
    await tab.unroute(accountApi);
    await tab.route(accountApi, route => route.fulfill({ status: 403 }));
    await tab.evaluate(() => window.refreshAccount());
    await search.waitFor({ state: 'detached' });
    check(!await panel.locator('tbody tr, .empty-state').count(), 'An access denial retained identity results');
    await tab.unroute(accountApi);
    await retry.click();
    await panel.locator('tbody tr').nth(4).waitFor();
    check(await search.inputValue() === '' && !await panel.getByRole('alert').count(), 'The denied search was restored');
    check(!writes.length, 'State and permission checks sent a write');
    await tab.setViewportSize({ width: 390, height: 844 });
    for (const [pats, grants] of [[1, 0], [0, 2], [1, 2]]) {
      patCount = pats;
      grantCount = grants;
      await tab.goto(origin + '/account');
      const tokenRow = panel.locator('.account-row').filter({ hasText: '访问令牌（PAT）' });
      const grantRow = panel.locator('.account-row').filter({ hasText: '管理授权' });
      await tokenRow.getByText(pats + ' 个有效').waitFor();
      await grantRow.getByText(grants + ' 个有效').waitFor();
      check(!await tokenRow.getByRole('button').count(), 'PAT row includes a cross-credential action');
      await button('全部吊销').click();
      const danger = tab.getByRole('alertdialog', { name: '吊销本账户全部 MCP 授权？' });
      await danger.getByText('alex', { exact: true }).waitFor();
      await danger.getByText(/排队作业取消，运行中的作业收到取消请求/).waitFor();
      check(await button('取消').evaluate(el => document.activeElement === el), 'Unsafe initial focus');
      await tab.keyboard.press('Enter');
      await danger.waitFor({ state: 'hidden' });
      check(!writes.length, 'Cancelling submitted a credential change');
    }
    await button('全部吊销').click();
    await tab.getByRole('textbox', { name: '输入用户名' }).fill(session.username);
    await button('吊销本账户全部 MCP 授权').click();
    await panel.locator('.account-row').filter({ hasText: '管理授权' }).getByText('0 个有效').waitFor();
    check(writes.length === 1 && writes[0].join(' ') === 'POST /api/account/tokens/revoke-all 1', 'Wrong proxy confirmation scope');

    Object.assign(session, { authMode: 'builtin', authMethod: 'oidc', username: '', canLogout: true, hasPassword: false });
    identityCount = 1;
    await tab.goto(origin + '/account?section=identities');
    check(await button('解绑').isDisabled(), 'Last Console identity allowed unlinking');
    await accountTab('账户安全').click();
    await button('退出全部会话').click();
    const signOut = tab.getByRole('alertdialog', { name: '退出本账户全部控制台会话？' });
    await signOut.getByText(/包括当前会话。之后需重新登录，MCP 令牌继续有效/).waitFor();
    check(!await signOut.locator('input').count(), 'Signing out required a typed target');
    await button('取消').click();
    check(writes.length === 1, 'Cancelled sign-out changed the session');
    await button('全部吊销').click();
    const personal = tab.getByRole('alertdialog');
    await personal.getByText('陈默', { exact: true }).waitFor();
    await personal.getByText('吊销本账户全部授权', { exact: true }).waitFor();
    const phrase = personal.getByRole('textbox', { name: '输入确认短语' });
    await phrase.fill(session.userId);
    check(await button('吊销本账户全部 MCP 授权').isDisabled(), 'Database ID accepted in place of the confirmation phrase');
    await phrase.fill('吊销本账户全部授权');
    await button('吊销本账户全部 MCP 授权').click();
    const verify = tab.getByRole('dialog', { name: '重新验证身份' });
    await verify.getByRole('button', { name: 'SSO 0' }).waitFor();
    await verify.getByRole('button', { name: '取消' }).click();
    await tab.locator('#account-control button').click();
    await button('退出登录').click();
    await tab.waitForURL(origin + '/auth/login');
    check(writes.length === 3 && !writes[1][2] && writes[2][1] === '/api/auth/logout', 'Builtin cancellation replayed a write');
    check(!errors.length, errors.join('\n'));
    return 'Account safety, identities, provider usage, responsive tabs, policy return and draft protection passed';
  } finally {
    await tab.close();
  }
}
