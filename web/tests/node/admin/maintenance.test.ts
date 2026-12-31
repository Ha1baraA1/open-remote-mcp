import assert from 'node:assert/strict';
import { test } from 'node:test';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

import { testServer } from '../vite.ts';

test('maintenance waits for a fresh status on entry and follows the Hub logging capabilities', async t => {
  const vite = await testServer(t);
  const { MaintenancePage } = await vite.ssrLoadModule('/src/pages/admin/maintenance.tsx');
  const { SessionContext } = await vite.ssrLoadModule('/src/lib/session-account.ts');
  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const { default: catalog } = await vite.ssrLoadModule('/src/locales/en.ts');
  const session = { authScope: 'm'.repeat(43), userId: 'admin', role: 'admin' };
  function enter(status: object) {
    const client = new QueryClient();
    client.setQueryData(['session'], session);
    client.setQueryData(['admin', 'maintenance'], status);
    const html = renderToStaticMarkup(createElement(QueryClientProvider, { client },
      createElement(I18nProvider, { initialCatalog: { locale: 'en', catalog } },
        createElement(SessionContext.Provider, { value: session }, createElement(MaintenancePage, { refreshRef: null })))));
    assert.match(html, /Revoke all grants instance-wide/);
    assert.doesNotMatch(html, /<button(?![^>]*disabled)|<h1|Last checked|>Refresh<|role="switch"/);
    return html;
  }

  const legacy = enter({ paused: false, debugAvailable: false, debugEnabled: false });
  assert.match(legacy, /Pause globally.*Upgrade the Hub/);
  assert.doesNotMatch(legacy, /Hub Logs|DEBUG|INFO/);

  const state = { instanceHost: 'hub.example.test:8443', paused: true, debugAvailable: true };
  const startup = enter({ ...state, debugEnabled: true });
  assert.match(startup, /Resume execution.*will not retry automatically.*DEBUG.*Restore INFO/);
  assert.doesNotMatch(startup, /Restores INFO in|Upgrade the Hub/);
  assert.match(enter({ ...state, debugEnabled: false }), /INFO.*Enable DEBUG for 15 minutes/);
  const temporary = enter({ ...state, debugEnabled: true, debugUntil: new Date(Date.now() + 900_000).toISOString() });
  assert.match(temporary, /Restores INFO in.*Restore INFO/);
});
