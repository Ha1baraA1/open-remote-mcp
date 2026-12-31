import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createMemoryRouter, RouterProvider } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

import { testServer } from '../vite.ts';

test('macOS (darwin) platform labels, icon, versions filter, and zsh install.sh setup guide', async t => {
  const vite = await testServer(t);

  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const { SessionContext } = await vite.ssrLoadModule('/src/lib/session-account.ts');
  const { ToastProvider } = await vite.ssrLoadModule('/src/components/overlays/toast.tsx');
  const { default: zhCatalog } = await vite.ssrLoadModule('/src/locales/zh-CN.ts');
  const { default: enCatalog } = await vite.ssrLoadModule('/src/locales/en.ts');
  const { formatPlatform, resolveDevicePlatform } = await vite.ssrLoadModule('/src/lib/device-status.ts');
  const { PlatformIcon } = await vite.ssrLoadModule('/src/components/indicators/platform-icon.tsx');
  const { VersionsPage } = await vite.ssrLoadModule('/src/pages/devices/versions.tsx');
  const {
    SetupGuide,
    formatPlatformConfig,
    inferDevicePlatformTab,
    installCommandForPlatform,
    installerEndpointForPlatform,
  } = await vite.ssrLoadModule('/src/pages/devices/secret.tsx');

  // 1. Platform formatting & icon
  assert.equal(formatPlatform('darwin'), 'macOS');
  assert.equal(formatPlatform('DARWIN'), 'macOS');
  assert.equal(formatPlatform('macos'), 'macOS');
  const macDevice = {
    id: 'macbook-pro',
    generation: 'gen-mac',
    description: 'Apple Silicon Mac',
    hasContext: false,
    platform: 'darwin',
    workspace: '/Users/alice/dev',
    shell: '/bin/zsh',
    enabled: true,
    mcpVisible: true,
    redactionMode: 'inherited',
    online: true,
    configStatus: 'ok',
    canRead: true,
    canEdit: true,
    canQueue: true,
    requiresOnline: false,
    offlineSince: null,
    agent: { version: 'v1.2.0', os: 'darwin', arch: 'arm64', variant: 'standard', canUpdate: true },
  };
  assert.equal(resolveDevicePlatform(macDevice), 'macOS');
  const iconSvg = renderToStaticMarkup(createElement(PlatformIcon, { platform: 'darwin' }));
  assert.ok(iconSvg.includes('<svg'), 'PlatformIcon renders SVG for darwin');

  // 2. Setup wizard helpers & SSR markup for macOS (launchd)
  assert.equal(inferDevicePlatformTab(macDevice), 'darwin');
  assert.equal(installCommandForPlatform('darwin'), 'zsh install.sh');
  assert.equal(installerEndpointForPlatform('darwin'), '/api/agent/installers/darwin');

  const rawCfg = '{\n  "workspace": "/home/CHANGE_ME/dev",\n  "token_env": "REMOTE_MCP_AGENT_TOKEN"\n}';
  const macCfg = formatPlatformConfig(rawCfg, 'darwin');
  assert.ok(macCfg.includes('"/Users/CHANGE_ME/dev"'), `expected /Users/CHANGE_ME/dev, got ${macCfg}`);
  assert.ok(!macCfg.includes('/home/CHANGE_ME/dev'));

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

  function renderWithProviders(element: ReturnType<typeof createElement>, client: QueryClient, locale: 'zh-CN' | 'en' = 'en'): string {
    const catalog = locale === 'zh-CN' ? zhCatalog : enCatalog;
    const router = createMemoryRouter(
      [{ path: '*', element: createElement(ToastProvider, null, element) }],
      { initialEntries: ['/'] },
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

  const secretMarkup = renderWithProviders(
    createElement(SetupGuide, {
      secret: {
        deviceId: 'macbook-pro',
        token: 't'.repeat(40),
        environment: 'export REMOTE_MCP_AGENT_TOKEN=' + 't'.repeat(40),
        config: rawCfg,
      },
      defaultPlatform: 'darwin',
      installerAvailable: true,
      rotation: true,
      onSaved: () => {},
    }),
    new QueryClient(),
    'en',
  );
  assert.ok(secretMarkup.includes('macOS (launchd)'), 'SetupGuide renders macOS (launchd) tab');
  assert.ok(secretMarkup.includes('zsh install.sh'), 'SetupGuide uses zsh install.sh on macOS');
  assert.ok(secretMarkup.includes('zsh install.sh --set-token'), 'SetupGuide rotation uses zsh install.sh --set-token');
  assert.ok(secretMarkup.includes('zsh install.sh --binary ./agent'), 'Advanced offline install uses zsh install.sh');
  assert.ok(!secretMarkup.includes('bash install.sh'), 'macOS panel must never render bash install.sh');

  // 3. VersionsPage platform filter
  const versionsClient = new QueryClient();
  versionsClient.setQueryData(['devices'], {
    devices: [macDevice],
    hasGlobalContext: false,
    updatesConfigured: true,
    releaseSourceUrl: 'https://releases.example.test',
    installerDownloadAvailable: true,
  });
  const versionsMarkupZh = renderWithProviders(createElement(VersionsPage), versionsClient, 'zh-CN');
  assert.ok(versionsMarkupZh.includes('macOS / arm64'), 'VersionsPage row displays macOS / arm64');
  assert.ok(versionsMarkupZh.includes('<option value="macOS">macOS</option>'), 'VersionsPage offers macOS when a darwin device exists');
});
