import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createMemoryRouter, MemoryRouter, RouterProvider } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

import { testServer } from '../vite.ts';

test('account localization, admin user self-lockout protection, and cross-user audit views', async t => {
  const vite = await testServer(t);

  const { AccountSettingsPage } = await vite.ssrLoadModule('/src/pages/access/account-settings.tsx');
  const { AdminUsersPage } = await vite.ssrLoadModule('/src/pages/admin/users.tsx');
  const { AdminAuditPage, parseAuditKindParam, parseAuditJobStatusParam } = await vite.ssrLoadModule('/src/pages/admin/audit.tsx');
  const { DeviceConfigPage } = await vite.ssrLoadModule('/src/pages/device-config/index.tsx');
  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const { formatTime } = await vite.ssrLoadModule('/src/lib/time.ts');
  const { SessionContext } = await vite.ssrLoadModule('/src/lib/session-account.ts');
  const { default: zhCatalog } = await vite.ssrLoadModule('/src/locales/zh-CN.ts');
  const { default: enCatalog } = await vite.ssrLoadModule('/src/locales/en.ts');

  // Boundary parser assertions for /admin/audit query params
  assert.equal(parseAuditKindParam(null), 'devices');
  assert.equal(parseAuditKindParam('unknown'), 'devices');
  assert.equal(parseAuditKindParam('jobs'), 'jobs');
  assert.equal(parseAuditKindParam('tokens'), 'tokens');
  assert.equal(parseAuditJobStatusParam(null), '');
  assert.equal(parseAuditJobStatusParam('failed'), 'failed');
  assert.equal(parseAuditJobStatusParam('failed,denied'), 'failed,denied');
  assert.equal(parseAuditJobStatusParam('failed,invalid_status'), '');
  assert.equal(parseAuditJobStatusParam('failed,failed'), '');

  const client = new QueryClient();

  // /account localizes role badges, explains proxy_header vs MCP OAuth boundaries, and styles destructive actions.
  client.setQueryData(['account'], {
    userId: 'u-admin',
    username: 'alice',
    displayName: 'Alice',
    role: 'admin',
    hasPassword: true,
    oauthEnabled: true,
    sudoUntil: null,
    providers: [{
      id: 'sso',
      displayName: 'Corporate SSO',
      enabled: true,
      enabledForConsole: true,
      enabledForOAuth: true,
      linked: true,
    }],
    identities: [
      {
        providerId: 'sso',
        issuer: 'https://auth.example.com',
        subject: '8f01c2a4-subject-uuid',
        createdAt: '2026-12-14T12:00:00Z',
        email: '',
        displayName: '8f01c2a4-subject-uuid',
      },
      {
        providerId: 'sso',
        issuer: 'https://auth.example.com',
        subject: 'legacy-empty-display-subject',
        createdAt: '2026-12-15T12:00:00Z',
        email: '',
        displayName: '',
      },
    ],
  });

  for (const [locale, catalog, expectedRole, expectedUnlink] of [
    ['zh-CN', zhCatalog, '管理员', '解绑'],
    ['en', enCatalog, 'Admin', 'Unlink'],
  ] as const) {
    const securityHtml = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/account'] },
        createElement(
          QueryClientProvider,
          { client },
          createElement(
            I18nProvider,
            { initialCatalog: { locale, catalog } },
            createElement(AccountSettingsPage, { authMode: 'proxy_header' }),
          ),
        ),
      ),
    );
    assert.ok(securityHtml.includes(`<dd>${expectedRole}</dd>`), `expected localized role ${expectedRole}`);
    assert.ok(!securityHtml.includes('<dd>admin</dd>'), 'raw role enum leaked in /account');
    assert.ok(!securityHtml.includes('spin-refresh'), '/account must not include a RefreshButton');
    assert.ok(securityHtml.includes('MCP OAuth'), 'missing reverse-proxy vs MCP OAuth boundary hint');
    assert.ok(securityHtml.includes('role="tablist"'), '/account must render shared TabBar');
    assert.ok(!securityHtml.includes('tab-actions'), 'security tab must not render identity tabActions');

    const identitiesHtml = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/account?section=identities'] },
        createElement(
          QueryClientProvider,
          { client },
          createElement(
            I18nProvider,
            { initialCatalog: { locale, catalog } },
            createElement(AccountSettingsPage, { authMode: 'proxy_header' }),
          ),
        ),
      ),
    );
    for (const createdAt of ['2026-12-14T12:00:00Z', '2026-12-15T12:00:00Z']) {
      const linkedAt = catalog['accountSettings.linkedAt'].replace('{time}', formatTime(createdAt));
      assert.ok(identitiesHtml.includes(`<span class="identity-caption">${linkedAt}</span>`), 'missing link time for identity without a readable name');
    }
    assert.doesNotMatch(identitiesHtml, /8f01c2a4-subject-uuid|legacy-empty-display-subject/);
    assert.match(identitiesHtml, new RegExp(`<button[^>]*class="[^"]*danger[^"]*"[^>]*>${expectedUnlink}</button>`));
    assert.ok(!identitiesHtml.includes('tab-actions'), 'identity controls must leave the tab bar stable');
    assert.match(identitiesHtml, /class="data-table identity-table"/);
  }

  // /admin/users disables self-demotion and self-deactivation on the signed-in administrator account.
  client.setQueryData(['admin', 'users'], {
    users: [
      { userId: 'u-admin', username: 'alice', displayName: 'Alice', role: 'admin', status: 'active', proxyUsername: 'alice' },
      { userId: 'u-bob', username: 'bob', displayName: 'Bob', role: 'admin', status: 'active', proxyUsername: 'proxy-bob' },
      { userId: 'u-sue', username: '', displayName: 'Sue', role: 'user', status: 'active', proxyUsername: 'proxy-sue' },
    ],
  });

  const sessionAccount = {
    authScope: 'scope-1',
    displayName: 'Alice',
    userId: 'u-admin',
    role: 'admin' as const,
    devices: [],
    authMode: 'proxy_header' as const,
    authMethod: 'proxy_header',
    hasPassword: true,
    canLogout: false,
    mcpUrl: 'https://mcp.example.com/mcp',
  };

  const renderUsers = (authMode: 'proxy_header' | 'builtin') => renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/admin/users'] },
      createElement(
        QueryClientProvider,
        { client },
        createElement(
          SessionContext.Provider,
          { value: { ...sessionAccount, authMode, authMethod: authMode === 'builtin' ? 'password' : 'proxy_header' } },
          createElement(
            I18nProvider,
            { initialCatalog: { locale: 'zh-CN', catalog: zhCatalog } },
            createElement(AdminUsersPage),
          ),
        ),
      ),
    ),
  );
  const builtinUsers = renderUsers('builtin');
  assert.doesNotMatch(builtinUsers, /反代用户名|proxyUsername|proxy-bob|proxy-sue/);
  assert.match(builtinUsers, /<strong>Bob \(bob\)<\/strong>/);
  assert.match(builtinUsers, /<strong>Sue<\/strong>/);
  const compactUsers = renderUsers('proxy_header');
  assert.match(compactUsers, /<strong>Bob \(proxy-bob\)<\/strong>/);
  assert.doesNotMatch(compactUsers, /name="proxyUsername"/);
  assert.equal(compactUsers.match(/>编辑绑定<\/button>/g)?.length, 3);
  assert.match(compactUsers, /<table class="data-table admin-users-table"/);
  assert.equal(compactUsers.match(/disabled=""[^>]*aria-describedby="self-lock-row-u-admin"/g)?.length, 2);
  assert.ok(compactUsers.includes(`<span id="self-lock-row-u-admin" class="hint admin-self-lock-note">${zhCatalog['adminUsers.selfLockoutHint']}</span></td>`));
  // An explicit card preference must still win over the new compact default.
  Object.defineProperty(globalThis, 'window', {
    configurable: true, value: { localStorage: { getItem: (key: string) => key === 'remote-mcp.admin-users.view' ? 'cards' : null } },
  });
  const usersHtml = (() => {
    try { return renderUsers('proxy_header'); }
    finally { Reflect.deleteProperty(globalThis, 'window'); }
  })();
  // Header action order: Refresh appears before primary Create user button
  const headerIdxRefresh = usersHtml.indexOf('aria-label="刷新"');
  const headerIdxCreate = usersHtml.indexOf('aria-label="创建用户"');
  assert.ok(headerIdxRefresh > 0 && headerIdxCreate > headerIdxRefresh, 'expected Refresh before primary Create user CTA');
  // Self card has disabled Make user and Disable buttons linked via aria-describedby to a visible self-lockout explanation (never relying solely on disabled button title), while Bob's card remains enabled
  const disabledMakeUserMatches = [...usersHtml.matchAll(/<button[^>]*disabled=""[^>]*aria-describedby="self-lock-card-u-admin"[^>]*>设为普通用户<\/button>/g)];
  const disabledSelfDisableMatches = [...usersHtml.matchAll(/<button[^>]*disabled=""[^>]*aria-describedby="self-lock-card-u-admin"[^>]*>禁用<\/button>/g)];
  assert.equal(disabledMakeUserMatches.length, 1, 'self admin account must disable Make user button with aria-describedby');
  assert.equal(disabledSelfDisableMatches.length, 1, 'self admin account must disable Disable button with aria-describedby');
  assert.ok(
    usersHtml.includes(`<span id="self-lock-card-u-admin" class="hint admin-self-lock-note">${zhCatalog['adminUsers.selfLockoutHint']}</span>`),
    'self admin card must render visible keyboard- and touch-perceivable self-lockout explanation',
  );

  // /admin/audit?kind=devices renders owner attribution and live diagnostic badges.
  client.setQueryData(['admin', 'audit', 'devices'], {
    devices: [
      {
        id: 'bob-pc',
        ownerUserId: 'u-bob',
        ownerDisplayName: 'Bob Dev',
        enabled: true,
        platform: 'linux',
        online: true,
        offlineSince: null,
        instanceConflict: { replacedAt: '2026-12-14T10:00:00Z' },
        updateStatus: {
          targetVersion: 'v1.3.0',
          phase: 'idle',
          lastAbort: { version: 'v1.3.0', stage: 'activate', reason: 'checksum_mismatch', at: '2026-12-14T10:05:00Z' },
        },
      },
    ],
  });

  const auditDevicesHtml = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/admin/audit'] },
      createElement(
        QueryClientProvider,
        { client },
        createElement(
          I18nProvider,
          { initialCatalog: { locale: 'zh-CN', catalog: zhCatalog } },
          createElement(SessionContext.Provider, { value: sessionAccount }, createElement(AdminAuditPage)),
        ),
      ),
    ),
  );
  assert.match(auditDevicesHtml, /data-field="ownerDisplayName"[^>]*>Bob<\/td>/,
    'devices must use the same current directory name as other audit tabs');
  assert.doesNotMatch(auditDevicesHtml, /Bob Dev|Bob \(proxy-bob\)/);
  assert.ok(auditDevicesHtml.includes('<span class="badge">Linux</span>'));
  assert.ok(auditDevicesHtml.includes('href="/admin/audit/devices/bob-pc/config"'), 'device ID must link to read-only config');
  assert.ok(auditDevicesHtml.includes('实例冲突'), 'missing instanceConflict badge');
  assert.ok(auditDevicesHtml.includes('更新中止'), 'missing updateAbortedShort badge');

  // /admin/audit?kind=jobs binds URL query filters, StatusBadge, resolved clientName, and read-only device config links.
  client.setQueryData(['admin', 'audit', 'jobs',
    'mode=async&page=1&limit=20&sort=created_desc&status=failed&device=bob-pc&userId=u-bob', '',
  ], {
    page: 1, total: 1,
    jobs: [{
      mode: 'async',
      id: 'job_42',
      ownerUserId: 'u-bob',
      ownerDisplayName: 'Bob Dev',
      deviceId: 'bob-pc',
      toolName: 'run_command',
      clientId: 'oauth-client-hash',
      clientName: 'Claude Desktop',
      status: 'failed',
      createdAt: '2026-12-14T12:00:00Z',
      startedAt: '2026-12-14T13:00:00Z',
      finishedAt: '2026-12-14T13:00:21Z',
    }],
  });

  const auditJobsHtml = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/admin/audit?kind=jobs&status=failed&device=bob-pc&userId=u-bob'] },
      createElement(
        QueryClientProvider,
        { client },
        createElement(
          I18nProvider,
          { initialCatalog: { locale: 'zh-CN', catalog: zhCatalog } },
          createElement(SessionContext.Provider, { value: sessionAccount }, createElement(AdminAuditPage)),
        ),
      ),
    ),
  );
  assert.ok(auditJobsHtml.includes('run_command'), 'deep-linked jobs query did not match URL filter parameters');
  assert.match(auditJobsHtml, /data-field="ownerDisplayName"[^>]*>Bob<\/td>/);
  assert.ok(auditJobsHtml.includes('<span class="badge danger">失败</span>'), 'jobs audit status must render StatusBadge');
  assert.ok(auditJobsHtml.includes('>Claude Desktop</td>'), 'jobs audit missing readable clientName');
  assert.ok(auditJobsHtml.includes('>21s</td>'));
  assert.doesNotMatch(auditJobsHtml, /job_42|oauth-client-hash/, 'job and client IDs belong in expanded details');
  assert.ok(auditJobsHtml.includes('href="/admin/audit/devices/bob-pc/config"'), 'jobs audit deviceId must link to /admin/audit/devices/:id/config');

  // A sub-millisecond interval must remain distinct from the unbounded query in the cache.
  const from = '2026-12-14T12:00:00.123456781Z';
  const to = '2026-12-14T12:00:00.123456782Z';
  const windowParams = new URLSearchParams({ finishedFrom: from, finishedTo: to });
  const renderWindow = (query: string) => renderToStaticMarkup(
    createElement(MemoryRouter, { initialEntries: ['/admin/audit?kind=jobs&' + query] },
      createElement(QueryClientProvider, { client },
        createElement(I18nProvider, { initialCatalog: { locale: 'zh-CN', catalog: zhCatalog } },
          createElement(SessionContext.Provider, { value: sessionAccount }, createElement(AdminAuditPage)),
        ),
      ),
    ),
  );
  const query = 'mode=async&status=failed&' + windowParams;
  client.setQueryData(['admin', 'audit', 'jobs', 'mode=async&page=1&limit=20&sort=finished_desc&status=failed&' + windowParams, ''], {
    page: 1, total: 1, finishedFrom: from, finishedTo: to, jobs: [{
      mode: 'async', status: 'failed', id: 'job_window', ownerUserId: 'u-bob', ownerDisplayName: 'Bob Dev',
      deviceId: 'bob-pc', toolName: 'window_job', clientId: 'client', clientName: 'CLI',
      createdAt: '2026-12-13T12:00:00Z', finishedAt: to,
    }],
  });
  const bounded = renderWindow(query);
  assert.ok(bounded.includes('作业完成时段') && bounded.includes('全部终态') && bounded.includes('window_job'));
  assert.match(bounded, /value="finished_desc" selected="">完成时间降序/);
  assert.match(bounded, /value="finished_asc">完成时间升序/);
  assert.ok(bounded.includes('data-field="finishedAt"') && bounded.includes('dateTime="' + to + '"'));
  assert.doesNotMatch(bounded, /data-field="createdAt"|<option value="running"|value="created_(desc|asc)"/);
  const registration = '&device=bob-pc&userId=u-bob&generation=gen-one';
  const pinned = query + registration;
  const generationKey = 'mode=async&page=1&limit=20&sort=finished_desc&status=failed&' + windowParams + registration;
  client.setQueryData(['admin', 'audit', 'jobs', generationKey, ''], {
    page: 1, total: 1, finishedFrom: from, finishedTo: to, generation: 'gen-one', jobs: [{
      mode: 'async', status: 'failed', id: 'job_pinned', ownerUserId: 'u-bob', ownerDisplayName: 'Bob Dev',
      deviceId: 'bob-pc', toolName: 'current_device_tool', clientId: 'client', clientName: 'CLI',
      createdAt: '2026-12-13T12:00:00Z', finishedAt: to,
    }],
  });
  const pinnedHtml = renderWindow(pinned);
  assert.match(pinnedHtml, /bob-pc · 本次注册/);
  assert.match(pinnedHtml, /current_device_tool/);
  assert.doesNotMatch(pinnedHtml, /window_job|bob-pc\/config|gen-one/);
  assert.doesNotMatch(renderWindow(pinned.replace('gen-one', 'gen-two')), /current_device_tool|window_job/);
  for (const invalid of [
    query + '&generation=one', pinned + '&generation=two', pinned + '&device=bob-pc',
    pinned.replace('gen-one', ''), pinned.replace('gen-one', 'bad%2Bvalue'), pinned.replace('gen-one', 'x'.repeat(129)),
    pinned.replace('u-bob', ''), pinned.replace('u-bob', ' user '), pinned.replace('u-bob', 'x'.repeat(129)),
    pinned.replace('bob-pc', 'BOB-PC'), pinned.replace('bob-pc', ' a '), pinned.replace('bob-pc', 'pc%2Fother'),
    pinned.replace('&device=bob-pc', ''), pinned.replace('&userId=u-bob', ''), 'mode=async' + registration,
  ]) {
    const invalidHtml = renderWindow(invalid);
    assert.ok(invalidHtml.includes(zhCatalog['adminAudit.invalidRegistration']), invalid);
    assert.doesNotMatch(invalidHtml, /current_device_tool|window_job|execution-pagination|audit-jobs/);
  }
  for (const invalid of [
    query + '&mode=async', query + '&finishedFrom=' + from, query + '&cursor=abc', query + '&includeHub=true',
    query + '&device=', query + '&userId=+', query + '&userId=alice&userId=bob',
    query.replace('async', 'sync'), query.replace('async', 'all'), query.replace('mode=async&', ''),
    query.replace('failed', 'running'), query.replace('failed', 'failed,denied,failed'), query.replace('failed', 'unknown'),
    'mode=async&finishedTo=' + to, 'mode=async&finishedFrom=' + from,
    query.replace('123456781', '123456783'), query.replace('123456781', '123456782'),
    query.replace('123456781', '1234567810'), query.replace('12-14T', '02-31T'), query.replace('12-14T', '13-01T'),
  ]) {
    const invalidHtml = renderWindow(invalid);
    assert.ok(invalidHtml.includes(zhCatalog['adminAudit.invalidWindow']), invalid);
    assert.doesNotMatch(invalidHtml, /window_job|execution-pagination|audit-jobs/);
  }

  const renderSnapshot = (kind: string, rows: object[]) => {
    client.setQueryData(['admin', 'audit', kind], { [kind]: rows });
    return renderToStaticMarkup(
      createElement(MemoryRouter, { initialEntries: ['/admin/audit?kind=' + kind] },
        createElement(QueryClientProvider, { client },
          createElement(I18nProvider, { initialCatalog: { locale: 'zh-CN', catalog: zhCatalog } },
            createElement(SessionContext.Provider, { value: sessionAccount }, createElement(AdminAuditPage)),
          ),
        ),
      ),
    );
  };
  const owner = { ownerUserId: 'u-bob', ownerDisplayName: 'Bob' };
  const expiry = '2038-01-01T12:30:00Z';
  const pending = renderSnapshot('approvals', ['allow', 'deny', ''].map((onTimeout, i) => ({
    ...owner, id: 'approval-' + i, mode: 'sync', expiresAt: expiry, onTimeout,
    toolName: 'list_files', deviceId: 'bob-pc', clientName: 'Client', clientId: 'client',
  })));
  for (const label of ['到期允许', '到期拒绝', '到期不执行']) assert.ok(pending.includes(label));
  assert.doesNotMatch(pending, /\/resolve|approval-arguments|approval-actions/);
  const pat = renderSnapshot('tokens', [{ ...owner, id: 'tok-1', name: 'CLI', grantId: 'pat:tok-1', createdAt: expiry }]);
  assert.match(pat, /未过期 PAT.*尚未使用.*永不过期/);
  const oauth = renderSnapshot('grants', [{
    ...owner, id: 'grant-1', clientName: 'CLI', clientId: 'client', issuedAt: expiry, lastUsedAt: expiry,
    expiresAt: expiry, absoluteExpiresAt: expiry, refreshable: true,
  }]);
  assert.match(oauth, /有效 OAuth 授权.*最后签发\/刷新/);
  assert.doesNotMatch(oauth, /最后使用/);

  // /admin/audit/devices/:id/config displays cross-user read-only owner attribution banner.
  const auditConfig = {
    deviceId: 'bob-pc',
    ownerUserId: 'u-bob',
    ownerDisplayName: 'Bob Dev',
    generation: 'gen-1',
    online: true,
    platform: 'linux',
    status: 'applied',
    stateRevision: 1,
    desiredVersion: 1,
    appliedVersion: 1,
    reportedVersion: 1,
    managedState: 'ok',
    startupConfig: null,
    startupDiff: [],
    fallbacks: [],
    isolatedPaths: [],
    reported: null,
    desired: null,
    pendingChanges: [],
    localRestrictions: null,
    localRestrictionsSet: true,
    capabilities: null,
    canRead: false,
    canEdit: false,
    canQueue: false,
    requiresOnline: false,
  };
  client.setQueryData(['device-config', 'audit', 'bob-pc'], auditConfig);

  const auditConfigRouter = createMemoryRouter(
    [{ path: '/admin/audit/devices/:id/config', element: createElement(DeviceConfigPage, { audit: true }) }],
    { initialEntries: ['/admin/audit/devices/bob-pc/config'] },
  );

  const renderAuditConfig = () => renderToStaticMarkup(
    createElement(
      QueryClientProvider,
      { client },
      createElement(
        SessionContext.Provider,
        { value: sessionAccount },
        createElement(
          I18nProvider,
          { initialCatalog: { locale: 'zh-CN', catalog: zhCatalog } },
          createElement(RouterProvider, { router: auditConfigRouter }),
        ),
      ),
    ),
  );
  const auditConfigHtml = renderAuditConfig();
  assert.ok(auditConfigHtml.includes('跨用户只读审计'), 'missing cross-user audit attribution banner');
  assert.ok(auditConfigHtml.includes('notice-warning'), 'cross-user audit attribution banner must use warning/info tone rather than success checkmark');
  assert.ok(!auditConfigHtml.includes('notice-success'), 'cross-user audit attribution banner must not render as notice-success');
  assert.ok(auditConfigHtml.includes('<strong>Bob Dev</strong>'), 'missing owner display name in audit config banner');
  for (const ownerDisplayName of ['', 'u-bob']) {
    client.setQueryData(['device-config', 'audit', 'bob-pc'], { ...auditConfig, ownerDisplayName });
    assert.match(renderAuditConfig(), /<strong>名称不可用<\/strong>/);
    assert.doesNotMatch(renderAuditConfig(), /u-bob/);
  }
  for (const invalid of [{ deviceId: 'wrong-pc' }, { ownerUserId: '' }, { generation: '' }]) {
    client.setQueryData(['device-config', 'audit', 'bob-pc'], { ...auditConfig, ...invalid });
    const rejected = renderAuditConfig();
    assert.match(rejected, /设备已移除或重建/);
    assert.doesNotMatch(rejected, /Bob Dev|role="tablist"/);
  }
});
