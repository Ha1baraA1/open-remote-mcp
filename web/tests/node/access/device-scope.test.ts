import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router';

import { testServer } from '../vite.ts';
import {
  countVisibilityOverrides,
  defaultNewDeviceScope,
  deviceScopeEquals,
  effectiveDeviceVisibility,
  normalizeDeviceScope,
  pruneDeviceScope,
  scopeAllowsDevice,
  summarizeDeviceScope,
  type DeviceScope,
  type ScopeDeviceSummary,
} from '#src/lib/device-scope.ts';

const sampleDevices: ScopeDeviceSummary[] = [
  { id: 'dev-pc', description: 'Main Linux workstation', enabled: true, mcpVisible: true },
  { id: 'server', description: 'Build host', enabled: true, mcpVisible: true },
  { id: 'nas', description: 'Storage box', enabled: true, mcpVisible: false },
  { id: 'old-laptop', description: 'Retired device', enabled: false, mcpVisible: true },
  { id: 'hidden-host', description: 'Hidden host', enabled: true, mcpVisible: false },
];

test('defaultNewDeviceScope selects only enabled and default-visible devices without escalating to all', () => {
  const scope = defaultNewDeviceScope(sampleDevices);
  assert.deepEqual(scope, {
    mode: 'selected',
    devices: {
      'dev-pc': { visibility: 'inherit' },
      server: { visibility: 'inherit' },
    },
  });

  // Empty inventory or only hidden/disabled devices must remain selected:{}, never mode:'all'.
  assert.deepEqual(defaultNewDeviceScope([]), { mode: 'selected', devices: {} });
  assert.deepEqual(
    defaultNewDeviceScope(sampleDevices.filter(d => !d.enabled || !d.mcpVisible)),
    { mode: 'selected', devices: {} },
  );
});

test('normalizeDeviceScope and pruneDeviceScope enforce canonical JSON structure', () => {
  const allWithRedundant: DeviceScope = {
    mode: 'all',
    devices: {
      'dev-pc': { visibility: 'inherit' },
      server: { visibility: 'hidden' },
      nas: { visibility: 'visible' },
    },
  };
  const normalizedAll = normalizeDeviceScope(allWithRedundant);
  assert.deepEqual(normalizedAll, {
    mode: 'all',
    devices: {
      server: { visibility: 'hidden' },
      nas: { visibility: 'visible' },
    },
  });
  assert.notEqual(normalizedAll.devices, allWithRedundant.devices);

  const selectedWithInherit: DeviceScope = {
    mode: 'selected',
    devices: {
      'dev-pc': { visibility: 'inherit' },
      ghost: { visibility: 'visible' },
    },
  };
  assert.deepEqual(normalizeDeviceScope(selectedWithInherit), {
    mode: 'selected',
    devices: {
      'dev-pc': { visibility: 'inherit' },
      ghost: { visibility: 'visible' },
    },
  });
  assert.deepEqual(pruneDeviceScope(selectedWithInherit, sampleDevices), {
    mode: 'selected',
    devices: {
      'dev-pc': { visibility: 'inherit' },
    },
  });
});

test('scopeAllowsDevice and effectiveDeviceVisibility handle all access and visibility combinations', () => {
  const emptySelected: DeviceScope = { mode: 'selected', devices: {} };
  assert.equal(scopeAllowsDevice(emptySelected, 'dev-pc'), false);
  assert.equal(scopeAllowsDevice(emptySelected, ''), false);
  assert.deepEqual(
    effectiveDeviceVisibility(emptySelected, { id: 'dev-pc', mcpVisible: true }),
    { allowed: false, visible: false, mode: 'disallowed' },
  );

  const allScope: DeviceScope = {
    mode: 'all',
    devices: {
      server: { visibility: 'hidden' },
      nas: { visibility: 'visible' },
    },
  };
  assert.equal(scopeAllowsDevice(allScope, 'dev-pc'), true);
  assert.equal(scopeAllowsDevice(allScope, 'future-device'), true);
  assert.equal(scopeAllowsDevice(allScope, ''), false);

  assert.deepEqual(
    effectiveDeviceVisibility(allScope, { id: 'dev-pc', mcpVisible: true }),
    { allowed: true, visible: true, mode: 'inherit_visible' },
  );
  assert.deepEqual(
    effectiveDeviceVisibility(allScope, { id: 'hidden-host', mcpVisible: false }),
    { allowed: true, visible: false, mode: 'inherit_hidden' },
  );
  assert.deepEqual(
    effectiveDeviceVisibility(allScope, { id: 'server', mcpVisible: true }),
    { allowed: true, visible: false, mode: 'forced_hidden' },
  );
  assert.deepEqual(
    effectiveDeviceVisibility(allScope, { id: 'nas', mcpVisible: false }),
    { allowed: true, visible: true, mode: 'forced_visible' },
  );
});

test('summarizeDeviceScope excludes disabled and unknown devices from accessible and visible counts', () => {
  // sampleDevices has 4 enabled devices (2 default-visible: dev-pc, server; 2 default-hidden: nas, hidden-host)
  // and 1 disabled device (old-laptop).
  const allDefault: DeviceScope = { mode: 'all', devices: {} };
  assert.deepEqual(summarizeDeviceScope(allDefault, sampleDevices), {
    authorizedCount: 4,
    visibleCount: 2,
    disabledAuthorizedCount: 1,
  });

  const allOverrides: DeviceScope = {
    mode: 'all',
    devices: {
      server: { visibility: 'hidden' },
      nas: { visibility: 'visible' },
      'hidden-host': { visibility: 'visible' },
      'old-laptop': { visibility: 'visible' }, // disabled device still cannot be visible!
    },
  };
  assert.deepEqual(summarizeDeviceScope(allOverrides, sampleDevices), {
    authorizedCount: 4,
    visibleCount: 3, // dev-pc + nas + hidden-host
    disabledAuthorizedCount: 1,
  });

  const selectedEmpty: DeviceScope = { mode: 'selected', devices: {} };
  assert.deepEqual(summarizeDeviceScope(selectedEmpty, sampleDevices), {
    authorizedCount: 0,
    visibleCount: 0,
    disabledAuthorizedCount: 0,
  });

  const selectedDisabledAndGhost: DeviceScope = {
    mode: 'selected',
    devices: {
      'old-laptop': { visibility: 'visible' },
      'removed-device': { visibility: 'visible' },
    },
  };
  assert.deepEqual(summarizeDeviceScope(selectedDisabledAndGhost, sampleDevices), {
    authorizedCount: 0,
    visibleCount: 0,
    disabledAuthorizedCount: 1,
  });

  assert.equal(countVisibilityOverrides(allOverrides, sampleDevices), 4);
  assert.equal(countVisibilityOverrides(allOverrides, []), 0);
  assert.equal(countVisibilityOverrides(selectedDisabledAndGhost, sampleDevices), 1);
});

test('deviceScopeEquals compares normalized semantics regardless of key order or redundant inherit rules', () => {
  assert.equal(
    deviceScopeEquals(
      { mode: 'all', devices: { 'dev-pc': { visibility: 'inherit' }, server: { visibility: 'hidden' } } },
      { mode: 'all', devices: { server: { visibility: 'hidden' } } },
    ),
    true,
  );
  assert.equal(
    deviceScopeEquals(
      { mode: 'selected', devices: { a: { visibility: 'inherit' }, b: { visibility: 'visible' } } },
      { mode: 'selected', devices: { b: { visibility: 'visible' }, a: { visibility: 'inherit' } } },
    ),
    true,
  );
  assert.equal(
    deviceScopeEquals(
      { mode: 'all', devices: {} },
      { mode: 'selected', devices: {} },
    ),
    false,
  );
  assert.equal(
    deviceScopeEquals(
      { mode: 'selected', devices: { a: { visibility: 'inherit' } } },
      { mode: 'selected', devices: { a: { visibility: 'hidden' } } },
    ),
    false,
  );
});

test('locale catalogs have identical keys and render DeviceScopeEditor, Grants, Tokens, and DeviceDetailDrawer in both languages', async t => {
  const vite = await testServer(t);

  const { default: zhCatalog } = await vite.ssrLoadModule('/src/locales/zh-CN.ts');
  const { default: enCatalog } = await vite.ssrLoadModule('/src/locales/en.ts');
  assert.deepEqual(Object.keys(zhCatalog).sort(), Object.keys(enCatalog).sort());

  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const { ToastProvider } = await vite.ssrLoadModule('/src/components/overlays/toast.tsx');
  const {
    DeviceScopeConflictNotice,
    DeviceScopeEditor,
    DeviceScopeInlineSummary,
  } = await vite.ssrLoadModule('/src/pages/access/device-scope-editor.tsx');
  const { ApiProblemError } = await vite.ssrLoadModule('/src/lib/api.ts');
  const { GrantsPage } = await vite.ssrLoadModule('/src/pages/access/grants.tsx');
  const { TokensPage } = await vite.ssrLoadModule('/src/pages/access/tokens.tsx');
  const { DeviceDetailDrawer } = await vite.ssrLoadModule('/src/pages/devices/device-detail-drawer.tsx');

  const client = new QueryClient();
  client.setQueryData(['grants'], {
    devices: sampleDevices,
    grants: [
      {
        id: 'grant-1',
        ownerUserId: 'u-1',
        ownerDisplayName: 'Alice',
        email: 'alice@example.test',
        issuedAt: '2026-12-01T00:00:00Z',
        lastUsedAt: '2026-12-12T00:00:00Z',
        expiresAt: '2027-01-01T00:00:00Z',
        absoluteExpiresAt: '2027-06-01T00:00:00Z',
        refreshable: true,
        scopeRevision: 'srev_grant_1',
        deviceScope: {
          mode: 'selected',
          devices: {
            'dev-pc': { visibility: 'inherit' },
            nas: { visibility: 'visible' },
          },
        },
        client: {
          id: 'gemini-cli',
          name: 'Gemini CLI',
          static: false,
          authMethod: 'none',
          redirectUris: ['http://127.0.0.1:8080/callback'],
          grantTypes: ['authorization_code', 'refresh_token'],
        },
      },
    ],
  });

  client.setQueryData(['tokens'], {
    devices: sampleDevices,
    toolGroups: [{ id: 'files', tools: ['read_file', 'write_file'] }],
    tokens: [
      {
        id: 'pat-active',
        grantId: 'grant-pat-active',
        name: 'CI Runner',
        ownerDisplayName: 'Alice',
        ownerUserId: 'u-1',
        scopeRevision: 'srev_pat_active',
        deviceScope: { mode: 'all', devices: { 'dev-pc': { visibility: 'hidden' } } },
        allowedTools: ['read_file'],
        createdAt: '2026-12-01T00:00:00Z',
        expired: false,
      },
      {
        id: 'pat-expired',
        grantId: 'grant-pat-expired',
        name: 'Old Script',
        ownerDisplayName: 'Alice',
        ownerUserId: 'u-1',
        scopeRevision: 'srev_pat_expired',
        deviceScope: { mode: 'selected', devices: {} },
        allowedTools: [],
        createdAt: '2026-01-01T00:00:00Z',
        expired: true,
      },
    ],
  });

  const wrap = (locale: 'zh-CN' | 'en', catalog: Record<string, string>, url: string, element: ReturnType<typeof createElement>) =>
    renderToStaticMarkup(
      createElement(
        ToastProvider,
        null,
        createElement(
          QueryClientProvider,
          { client },
          createElement(
            I18nProvider,
            { initialCatalog: { locale, catalog } },
            createElement(MemoryRouter, { initialEntries: [url] }, element),
          ),
        ),
      ),
    );

  for (const [locale, catalog] of [['zh-CN', zhCatalog], ['en', enCatalog]] as const) {
    const editorHtml = wrap(
      locale,
      catalog,
      '/tokens',
      createElement(DeviceScopeEditor, {
        devices: sampleDevices,
        value: { mode: 'selected', devices: { 'dev-pc': { visibility: 'inherit' }, nas: { visibility: 'visible' } } },
        onChange: () => {},
      }),
    );
    for (const expected of [
      catalog['deviceScope.modeAll'],
      catalog['deviceScope.modeSelected'],
      catalog['deviceScope.inheritVisible'],
      catalog['deviceScope.inheritHidden'],
      catalog['deviceScope.defaultHiddenBadge'],
      catalog['devices.status.disabled'],
      catalog['deviceScope.statAuthorized'].replace('{count}', '2'),
      catalog['deviceScope.statVisible'].replace('{count}', '2'),
      catalog['deviceScope.statHidden'].replace('{count}', '0'),
      catalog['deviceScope.overrideCount'].replace('{count}', '1'),
    ]) {
      assert.ok(editorHtml.includes(expected), `[${locale}] editor missing ${expected}`);
    }

    const grantsHtml = wrap(locale, catalog, '/grants', createElement(GrantsPage));
    assert.ok(grantsHtml.includes('Gemini CLI'));
    assert.ok(grantsHtml.includes('dev-pc'));
    assert.ok(grantsHtml.includes('nas'));

    const tokensHtml = wrap(locale, catalog, '/tokens', createElement(TokensPage));
    assert.ok(tokensHtml.includes('CI Runner'));
    assert.ok(!tokensHtml.includes(catalog['tokens.editScopeAction']));
    assert.ok(!tokensHtml.includes(catalog['tokens.revokeAction']));
    assert.ok(tokensHtml.includes(catalog['deviceScope.noneAuthorized']));
    const activeDetails = wrap(locale, catalog, '/tokens?token=pat-active', createElement(TokensPage));
    assert.ok(activeDetails.includes(catalog['tokens.editScopeAction']));
    assert.ok(activeDetails.includes(catalog['deviceScope.effective.forced_hidden']));
    assert.ok(!activeDetails.includes('class="device-scope-editor"'));
    const expiredDetails = wrap(locale, catalog, '/tokens?token=pat-expired', createElement(TokensPage));
    assert.ok(expiredDetails.includes(catalog['tokens.expiredScopeNotice']));
    assert.ok(!expiredDetails.includes(catalog['tokens.editScopeAction']));
    assert.ok(!expiredDetails.includes(catalog['tokens.rotateAction']));

    const drawerHtml = wrap(
      locale,
      catalog,
      '/devices',
      createElement(DeviceDetailDrawer, {
        device: {
          id: 'dev-pc',
          generation: 'g1',
          description: 'Main Linux workstation',
          hasContext: false,
          platform: 'linux',
          workspace: '/home/alice/dev',
          shell: '/bin/bash',
          enabled: true,
          mcpVisible: true,
          redactionMode: 'off',
          online: true,
          configStatus: 'applied',
          canRead: true,
          canEdit: true,
          canQueue: true,
          requiresOnline: false,
          offlineSince: null,
        },
        onClose: () => {},
      }),
    );
    assert.ok(drawerHtml.includes(catalog['devices.authorizationsHeading']));
    assert.ok(drawerHtml.includes('Gemini CLI'));
    assert.ok(drawerHtml.includes('/grants?grant=grant-1'));
    assert.ok(drawerHtml.includes('CI Runner'));
    assert.ok(drawerHtml.includes('/tokens?token=pat-active'));
    assert.ok(!drawerHtml.includes('Old Script'), 'expired PAT must not appear in associated authorizations');
    assert.ok(drawerHtml.includes(catalog['deviceScope.effective.inherit_visible']));
    assert.ok(drawerHtml.includes(catalog['deviceScope.effective.forced_hidden']));

    // Empty devices=[] must not fall back to counting stale overrides in inline summary.
    const emptyDevicesInlineHtml = wrap(
      locale,
      catalog,
      '/tokens',
      createElement(DeviceScopeInlineSummary, {
        scope: { mode: 'all', devices: { 'deleted-pc': { visibility: 'hidden' } } },
        devices: [],
      }),
    );
    assert.ok(emptyDevicesInlineHtml.includes(catalog['deviceScope.modeAllShort']));
    assert.ok(!emptyDevicesInlineHtml.includes('badge'), 'stale override badge rendered when devices=[]');

    // Partial loading (grants resolved with 0 matches while tokens is still pending) shows authLoading, never fake authEmpty.
    const partialClient = new QueryClient();
    partialClient.setQueryData(['grants'], { devices: sampleDevices, grants: [] });
    const partialDrawerHtml = renderToStaticMarkup(
      createElement(
        ToastProvider,
        null,
        createElement(
          QueryClientProvider,
          { client: partialClient },
          createElement(
            I18nProvider,
            { initialCatalog: { locale, catalog } },
            createElement(
              MemoryRouter,
              { initialEntries: ['/devices'] },
              createElement(DeviceDetailDrawer, {
                device: {
                  id: 'dev-pc',
                  generation: 'g1',
                  description: 'Main Linux workstation',
                  hasContext: false,
                  platform: 'linux',
                  workspace: '/home/alice/dev',
                  shell: '/bin/bash',
                  enabled: true,
                  mcpVisible: true,
                  redactionMode: 'off',
                  online: true,
                  configStatus: 'applied',
                  canRead: true,
                  canEdit: true,
                  canQueue: true,
                  requiresOnline: false,
                  offlineSince: null,
                },
                onClose: () => {},
              }),
            ),
          ),
        ),
      ),
    );
    assert.ok(partialDrawerHtml.includes(catalog['devices.authLoading']));
    assert.ok(!partialDrawerHtml.includes(catalog['devices.authEmpty']));

    const conflictHtml = wrap(
      locale,
      catalog,
      '/grants',
      createElement(DeviceScopeConflictNotice, {
        conflictError: new ApiProblemError(409, { code: 'device_scope_conflict' }),
        baselineDrifted: false,
        saveError: null,
        reloading: false,
        saving: false,
        driftMessageKey: 'grants.baselineDrifted',
        fallbackErrorKey: 'grants.saveScopeFailed',
        onReload: () => {},
        onDismissError: () => {},
      }),
    );
    assert.ok(conflictHtml.includes('data-scope-conflict=""'));
    assert.ok(conflictHtml.includes(catalog['error.device_scope_conflict']));
    assert.ok(conflictHtml.includes(catalog['deviceScope.reloadAndReview']));

    const driftHtml = wrap(
      locale,
      catalog,
      '/tokens',
      createElement(DeviceScopeConflictNotice, {
        conflictError: null,
        baselineDrifted: true,
        saveError: null,
        reloading: false,
        saving: false,
        driftMessageKey: 'tokens.baselineDrifted',
        fallbackErrorKey: 'tokens.saveScopeFailed',
        onReload: () => {},
        onDismissError: () => {},
      }),
    );
    assert.ok(driftHtml.includes('data-scope-drift=""'));
    assert.ok(driftHtml.includes(catalog['tokens.baselineDrifted']));
    assert.ok(driftHtml.includes(catalog['deviceScope.reloadAndReview']));
  }
});
