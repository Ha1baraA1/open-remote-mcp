import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

import { testServer } from '../vite.ts';

test('Console pages respect policy targets, owner scope, and available login routes', async t => {
  const vite = await testServer(t);

  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const { SessionContext } = await vite.ssrLoadModule('/src/lib/session-account.ts');
  const { ToastProvider } = await vite.ssrLoadModule('/src/components/overlays/toast.tsx');
  const { default: zhCatalog } = await vite.ssrLoadModule('/src/locales/zh-CN.ts');
  const { default: enCatalog } = await vite.ssrLoadModule('/src/locales/en.ts');

  const { PoliciesPage } = await vite.ssrLoadModule('/src/pages/workflows/policies.tsx');
  const { PolicyEditor } = await vite.ssrLoadModule('/src/pages/workflows/policy-editor.tsx');
  const { ApprovalsPage } = await vite.ssrLoadModule('/src/pages/workflows/approvals.tsx');
  const { JobsPage } = await vite.ssrLoadModule('/src/pages/workflows/jobs.tsx');
  const { AccountSettingsPage } = await vite.ssrLoadModule('/src/pages/access/account-settings.tsx');
  const { AdminAuditPage } = await vite.ssrLoadModule('/src/pages/admin/audit.tsx');
  const { InstanceSettingsPage } = await vite.ssrLoadModule('/src/pages/admin/instance-settings.tsx');
  const { AdminOIDCPage } = await vite.ssrLoadModule('/src/pages/admin/oidc.tsx');

  const sessionAccount = {
    authScope: 'user:u-admin',
    displayName: 'Alice',
    userId: 'u-admin',
    role: 'admin' as const,
    devices: [],
    authMode: 'proxy_header' as const,
    authMethod: 'proxy_header',
    hasPassword: false,
    canLogout: false,
    mcpUrl: 'https://mcp.example.com/mcp',
  };

  function renderPage(
    element: ReturnType<typeof createElement>,
    initialEntry: string,
    client: QueryClient,
    locale: 'zh-CN' | 'en' = 'zh-CN',
  ): string {
    const catalog = locale === 'zh-CN' ? zhCatalog : enCatalog;
    const router = createMemoryRouter(
      [{ path: '*', element: createElement(ToastProvider, null, element) }],
      { initialEntries: [initialEntry] },
    );
    return renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client },
        createElement(
          SessionContext.Provider,
          { value: sessionAccount },
          createElement(
            I18nProvider,
            { initialCatalog: { locale, catalog } },
            createElement(RouterProvider, { router }),
          ),
        ),
      ),
    );
  }

  // Personal policies require a target before editing.
  const policyClient = new QueryClient();
  const defaults = { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 };
  function policyCell(scope: string, mode = '', sync: number | null = null) {
    return {
      scope, revision: 'rev-' + scope,
      explicit: { mode, syncHumanTimeoutSeconds: sync, asyncHumanTimeoutSeconds: null },
      inherited: { mode: 'allow', ...defaults },
      effective: { mode: mode || 'allow', ...defaults, syncHumanTimeoutSeconds: sync ?? defaults.syncHumanTimeoutSeconds },
      agentDisabled: false, agentAsk: false,
    };
  }
  const multiScopeMatrix = {
    approvalUpstream: { configured: false, model: '' },
    approvalDefaults: defaults,
    scopes: [
      { id: '*', name: 'Global' },
      { id: 'pc-alpha', name: 'pc-alpha', generation: 'gen-a' },
      { id: 'pc-beta', name: 'pc-beta', generation: 'gen-b' },
    ],
    groups: [
      {
        id: 'files',
        name: '文件工具',
        tools: [
          {
            name: 'read_file',
            cells: [policyCell('*'), policyCell('pc-alpha', 'allow'), policyCell('pc-beta')],
          },
          {
            name: 'write_file',
            cells: [policyCell('*'), policyCell('pc-alpha', 'ask', 30), policyCell('pc-beta')],
          },
        ],
      },
    ],
  };
  policyClient.setQueryData(['policies', 'own'], multiScopeMatrix);
  policyClient.setQueryData(['devices'], { devices: [
    { id: 'pc-alpha', generation: 'gen-a', platform: 'linux', enabled: true, online: true },
    { id: 'pc-beta', generation: 'replaced', platform: 'linux', enabled: false, online: false },
  ] });
  policyClient.setQueryData(['policies', 'admin'], {
    approvalDefaults: defaults,
    approvalUpstream: null,
    scopes: [{ id: '*', name: 'Global' }],
    groups: multiScopeMatrix.groups.map(group => ({
      ...group,
      tools: group.tools.map(tool => ({ ...tool, cells: tool.cells.slice(0, 1) })),
    })),
  });

  const personalPolicyHtml = renderPage(createElement(PoliciesPage), '/policies', policyClient);
  assert.match(personalPolicyHtml, /aria-label="查看 pc-alpha 的策略"/);
  assert.match(personalPolicyHtml, /aria-label="查看 pc-beta 的策略"/);
  assert.match(personalPolicyHtml, /在线/);
  assert.doesNotMatch(personalPolicyHtml, /已禁用/, 'A different registration must not supply a live status');
  assert.doesNotMatch(personalPolicyHtml, /data-policy-tool|data-policy-draft-dock|name="mode"|0 项模型审批策略/);
  assert.match(personalPolicyHtml, /href="\/account\?section=approval-upstreams"/);
  const devicePolicyHtml = renderPage(createElement(PoliciesPage), '/policies?device=pc-alpha', policyClient);
  assert.match(devicePolicyHtml, /批量设置 2 项/);
  assert.match(devicePolicyHtml, /编辑 pc-alpha · write_file/);
  assert.match(devicePolicyHtml, /同步 30 s（设备） · 异步 1800 s（实例默认） · 到期不执行/);
  assert.doesNotMatch(devicePolicyHtml, /name="mode"|data-policy-draft-dock/);

  const adminPolicyHtml = renderPage(createElement(PoliciesPage, { admin: true }), '/admin/policies', policyClient);
  assert.match(adminPolicyHtml, /全局禁止适用于所有设备/);
  assert.match(adminPolicyHtml, /批量设置 2 项/);
  assert.doesNotMatch(adminPolicyHtml, /approval-upstreams/);

  policyClient.setQueryData(['policies', 'own'], {
    ...multiScopeMatrix,
    groups: [{
      id: 'capabilities', name: 'Capabilities',
      tools: [{
        name: 'cap.backup', title: 'backup',
        cells: [
          { ...policyCell('*'), unsupported: true },
          { ...policyCell('pc-alpha'), summary: 'Back up local files' },
          { ...policyCell('pc-beta'), summary: 'Export cloud data' },
        ],
      }],
    }],
  });
  const focused = renderPage(createElement(PoliciesPage), '/policies?device=pc-beta', policyClient);
  assert.match(focused, /Export cloud data/);
  assert.doesNotMatch(focused, /Back up local files/);
  const comparison = renderPage(createElement(PoliciesPage), '/policies?axis=tool&tool=cap.backup', policyClient);
  const rows = comparison.split('</tr>');
  assert.ok(rows.some(row => row.includes('pc-alpha') && row.includes('Back up local files') && !row.includes('Export cloud data')));
  assert.ok(rows.some(row => row.includes('pc-beta') && row.includes('Export cloud data') && !row.includes('Back up local files')));
  assert.match(comparison, /aria-label="查看 pc-alpha 的策略"/);
  assert.match(comparison, /aria-label="查看 pc-beta 的策略"/);

  const cell = policyCell('pc-alpha');
  const edits = ['run_command', 'session_start', 'read_file', 'write_file', 'edit_file', 'cap.backup'].map(tool => ({
    tool, cell, global: cell.explicit, rule: { ...cell.explicit, mode: 'auto', onTimeout: 'allow' },
  }));
  for (const [locale, catalog] of [['zh-CN', zhCatalog], ['en', enCatalog]] as const) {
    const editor = renderPage(createElement(PolicyEditor, {
      title: 'pc-alpha', group: true, edits, upstream: multiScopeMatrix.approvalUpstream, stale: false,
      onApply() {}, onClose() {}, onDirtyChange() {},
    }), '/policies', policyClient, locale);
    assert.match(editor, /command, cwd, stdin, env, timeout_seconds/);
    assert.match(editor, /name, cwd, env/);
    assert.match(editor, /tail_lines, include_total_lines, line_numbers, allow_lossy/);
    assert.match(editor, /path, condition \(if_absent \/ if_revision\), content, mode/);
    assert.match(editor, /path, condition \(if_revision\), old_text, new_text/);
    assert.match(editor, /arguments[^<]*defaults[^<]*timeout_seconds/);
    assert.match(editor, /\[redacted\]/);
    for (const key of ['privateCode', 'envHint', 'fileConditionHint', 'confirmAllow']) {
      assert.ok(editor.includes(catalog['policies.' + key]), `missing ${locale} model disclosure ${key}`);
    }
  }

  // Collapsed audit rows should not expose resource identifiers.
  const auditClient = new QueryClient();
  auditClient.setQueryData(['admin', 'audit', 'tokens'], {
    tokens: [
      {
        id: 'pat_1',
        ownerUserId: 'u-bob',
        ownerDisplayName: 'Bob',
        name: 'CI Token',
        grantId: 'pat:pat_1',
        createdAt: '2026-12-15T01:00:00Z',
      },
    ],
  });
  const unlinkedTokensAuditHtml = renderPage(createElement(AdminAuditPage), '/admin/audit?kind=tokens', auditClient);
  assert.match(unlinkedTokensAuditHtml, /aria-expanded="false"/);
  assert.ok(unlinkedTokensAuditHtml.includes('CI Token'));
  assert.ok(!unlinkedTokensAuditHtml.includes('pat_1'), 'collapsed token row should leave IDs in details');

  const invalidAuditJobsHtml = renderPage(createElement(AdminAuditPage), '/admin/audit?kind=jobs&device=INVALID_UPPER', auditClient);
  assert.ok(invalidAuditJobsHtml.includes(zhCatalog['error.device_id_invalid']));

  // Behind a proxy a configured Console provider is only available for MCP OAuth.
  const oidcClient = new QueryClient();
  oidcClient.setQueryData(['account'], { oauthEnabled: true });
  oidcClient.setQueryData(['admin', 'oidc-providers'], {
    canEncryptSecrets: true,
    providers: [
      {
        providerId: 'sso',
        displayName: 'Corporate SSO',
        issuer: 'https://auth.example.com',
        clientId: 'mcp-console',
        clientSecretEnv: '',
        scopes: ['openid', 'profile'],
        groupsClaim: 'groups',
        usernameClaim: 'preferred_username',
        allowedGroups: [],
        allowedEmails: [],
        enabled: true,
        enabledForConsole: true,
        enabledForOAuth: true,
        allowSignup: false,
        configVersion: 1,
        redirectUris: ['https://console.example.com/auth/oidc/sso/callback', 'https://mcp.example.com/oidc/sso/callback'],
        etag: '"v1"',
      },
    ],
  });
  const oidcHtml = renderPage(createElement(AdminOIDCPage), '/admin/oidc-providers', oidcClient);
  assert.match(oidcHtml, /Corporate SSO/);
  assert.match(oidcHtml, /当前可用.*MCP OAuth.*已配置未生效.*控制台/s);
  assert.match(oidcHtml, /为什么这些入口不可用？/);

  const miscClient = new QueryClient();
  miscClient.setQueryData(['approvals'], { approvals: [] });
  miscClient.setQueryData(['jobs', 'page=1&limit=20&sort=created_desc&mode=all', ''], { jobs: [], page: 1, total: 0 });
  miscClient.setQueryData(['admin', 'settings'], {
    allowSelfRegistration: false,
    agentReleaseUrl: '',
    agentReleaseConfigured: false,
    selfRegistrationAvailable: true,
    approvalDefaults: { syncHumanTimeoutSeconds: 30, asyncHumanTimeoutSeconds: 600 },
    approvalDefaultsRevision: 'defaults1',
    executionRetention: { retentionDays: 14, maxRetainedJobs: 1200 },
    executionRetentionRevision: 'rret_1',
    outputRedactionRevision: 'rrev_global_1',
    outputRedaction: { enabled: false, phones: true, publicIPs: true, privateIPs: false, exceptions: [], rules: [] },
  });
  miscClient.setQueryData(['admin', 'maintenance'], {
    paused: false,
    debugAvailable: true,
    debugEnabled: false,
  });

  miscClient.setQueryData(['approvals', 'history', null, ''], {
    pageParams: [''],
    pages: [{ items: [{
      id: 'review-1', mode: 'sync', deviceId: 'pc-beta', clientId: 'desktop', toolName: 'read_file',
      requestId: 'req_1', createdAt: '2026-12-20T10:00:00Z', resolvedAt: '2026-12-20T10:00:01Z',
      upstreamName: 'mock-gateway', model: 'mock-reviewer', modelDecision: 'approve', reasonCode: 'within_policy', source: 'auto', outcome: 'approved',
      decidedBy: '', onTimeout: 'deny', humanTimeoutSeconds: 30, executionId: 'call_req_1', executionStatus: 'failed',
    }] }],
  });
  const historyList = renderPage(createElement(ApprovalsPage), '/approvals?view=history', miscClient);
  assert.match(historyList, /read_file.*已批准.*失败/);
  assert.doesNotMatch(historyList, /mock-reviewer|mock-gateway|approval-actions/);
  const history = renderPage(createElement(ApprovalsPage), '/approvals?view=history&review=review-1', miscClient);
  assert.match(history, /mock-gateway/);
  assert.match(history, /mock-reviewer/);
  assert.match(history, /符合审批规则/);
  assert.match(history, /审批结果.*已批准.*执行状态.*失败/);
  assert.match(history, /模型审批耗时.*1\.0s/);
  assert.match(history, /href="\/jobs\?mode=sync&amp;call=call_req_1"/);
  assert.doesNotMatch(history, /approval-actions|approval-parameters|转入人工审批/);
  assert.ok(renderPage(createElement(JobsPage), '/jobs?device=INVALID!!', miscClient).includes(zhCatalog['error.device_id_invalid']));
  const executionPage = {
    page: 1, total: 1, jobs: [{
      mode: 'sync', id: 'call_1', ownerUserId: 'u-admin', ownerDisplayName: 'Alice',
      deviceId: '', toolName: 'list_devices', clientId: 'desktop', clientName: 'Desktop',
      createdAt: '2026-12-20T10:00:00Z', status: 'succeeded', durationMs: 0, redacted: true, truncated: true,
      grantId: 'g', authType: 'oauth', requestId: 'req_1', outcomeSource: 'none', outcomeReason: 'ok', isError: false,
    }],
  };
  miscClient.setQueryData(['jobs', 'page=1&limit=20&sort=created_desc&mode=sync&includeHub=true', ''], executionPage);
  miscClient.setQueryData(['admin', 'audit', 'jobs',
    'mode=sync&page=1&limit=20&sort=created_desc&includeHub=true', '',
  ], executionPage);
  const mixedDefault = renderPage(createElement(JobsPage), '/jobs', miscClient);
  assert.match(mixedDefault, /aria-pressed="true"[^>]*>全部模式/);
  assert.match(mixedDefault, /显示 Hub 控制面工具/);
  assert.doesNotMatch(mixedDefault, /list_devices|jobs-detail/);
  const calls = renderPage(createElement(JobsPage), '/jobs?mode=sync&includeHub=true', miscClient);
  const callAudit = renderPage(createElement(AdminAuditPage), '/admin/audit?kind=jobs&mode=sync&includeHub=true', miscClient);
  for (const html of [calls, callAudit]) {
    assert.match(html, /list_devices/);
    assert.match(html, />控制面</);
    assert.match(html, /输出已截断/);
    assert.match(html, /已脱敏/);
    assert.doesNotMatch(html, /req_1|call_1|jobs-progress|jobs-cancel-button/);
  }
  assert.match(calls, /placeholder="搜索（不含输出）"/);
  const settings = renderPage(createElement(InstanceSettingsPage), '/admin/settings', miscClient);
  assert.match(settings, /常规设置[\s\S]*运行维护/);
  assert.match(settings, /同步 30 秒[\s\S]*异步 10 分钟/);
  assert.match(settings, /保留 14 天[\s\S]*最多 1200 条/);
  assert.doesNotMatch(settings, /name="syncHumanTimeoutSeconds"|name="retentionDays"|maintenance-danger/);
  assert.doesNotMatch(settings, /name="apiKey"|name="timeoutSeconds"|OpenAI Chat Completions|Anthropic Messages/);
  miscClient.setQueryData(['account'], { ...sessionAccount, username: 'alice', providers: [], identities: [], oauthEnabled: true });
  miscClient.setQueryData(['approval-upstreams'], { revision: 'u1', ruleSets: [], samples: [
    { id: 'metadata', tool: 'get_file_info', platform: 'linux', arguments: { path: 'docs/guide.md' } },
  ], items: [{
    id: 'first', name: 'Home gateway', model: 'review-model', protocol: 'openai_responses',
    baseUrl: 'http://10.1.2.3', timeoutSeconds: 3, apiKeyConfigured: true, active: true, ruleSetId: null,
  }] });
  for (const [locale, catalog] of [['zh-CN', zhCatalog], ['en', enCatalog]] as const) {
    const account = renderPage(createElement(AccountSettingsPage, { authMode: 'proxy_header' }), '/account?section=approval-upstreams', miscClient, locale);
    assert.match(account, /Home gateway[\s\S]*review-model[\s\S]*OpenAI Responses/);
    for (const key of ['title', 'active', 'plaintext', 'configured', 'add', 'deactivate']) {
      assert.ok(account.includes(catalog['upstreams.' + key]), `missing ${locale} upstream label ${key}`);
    }
    assert.ok(!account.includes(catalog['upstreams.fallback']));
    assert.doesNotMatch(account, /type="password"/);
  }
  const maintenance = renderPage(createElement(InstanceSettingsPage), '/admin/maintenance', miscClient);
  assert.match(maintenance, /运行维护/);
  assert.doesNotMatch(maintenance, /name="retentionDays"/);

  const { DevicesPage } = await vite.ssrLoadModule('/src/pages/devices/index.tsx');
  const { resolveMatchedDevicePath } = await vite.ssrLoadModule('/src/pages/devices/device-item.tsx');
  const devicesClient = new QueryClient();
  const baseDevice = {
    description: '', hasContext: false, platform: 'linux', workspace: '/var/work', shell: '/bin/sh',
    enabled: true, mcpVisible: true, redactionMode: 'off' as const, online: false, configStatus: 'unmanaged',
    canRead: false, canEdit: false, canQueue: false, requiresOnline: false, offlineSince: null,
  };
  const sampleDevices = [
    {
      ...baseDevice, id: 'demo-builder-northeast-primary-01', generation: 'g1', description: '主力构建节点',
      hasContext: true, workspace: '/srv/build', allowedRoots: ['/srv/build', '/opt/cache'], online: true,
      configStatus: 'applied', canRead: true, canEdit: true, canQueue: true,
      telemetry: {
        lastHeartbeatAt: '2026-12-15T00:00:00Z', rttMs: 12, uptimeSec: 3600, memBytes: 50_331_648,
        memLimitBytes: 100_663_296, goroutines: 10, activeCalls: 1, activeJobs: 2, pendingResults: 0, pendingResultBytes: 0,
      },
      agent: { version: '1.2.3', os: 'linux', arch: 'amd64', variant: 'standard', canUpdate: true },
    },
    { ...baseDevice, id: 'hidden-pc', generation: 'g4', mcpVisible: false, online: true },
    { ...baseDevice, id: 'fresh-edge', generation: 'g2' },
    {
      ...baseDevice, id: 'paused-mobile', generation: 'g3', description: '已停用测试机', platform: 'android',
      enabled: false, configStatus: 'applied', canRead: true, requiresOnline: true,
    },
  ];
  devicesClient.setQueryData(['devices'], {
    devices: sampleDevices,
    hasGlobalContext: true,
    updatesConfigured: true,
    releaseSourceUrl: '',
    installerDownloadAvailable: true,
  });

  const devicesHtml = renderPage(createElement(DevicesPage, { listSnapshot: { current: new Map() } }), '/devices', devicesClient);
  assert.match(devicesHtml, /12 ms/);
  assert.match(devicesHtml, /50%/);
  assert.match(devicesHtml, /等待首次连接/);
  assert.match(devicesHtml, /已暂停连接/);
  assert.ok(devicesHtml.includes(zhCatalog['devices.defaultHidden']));
  for (const device of sampleDevices) {
    assert.equal(devicesHtml.includes('href="/devices/config/' + device.id + '"'), device.canRead,
      'Configuration link ignored read permission for ' + device.id);
  }
  assert.equal(resolveMatchedDevicePath(sampleDevices[0], '/opt/cache'), '/opt/cache', 'path query must resolve matched allowedRoot');
  assert.equal(resolveMatchedDevicePath(sampleDevices[0], 'northeast'), null, 'ID match must not override normal summary with path');
});
