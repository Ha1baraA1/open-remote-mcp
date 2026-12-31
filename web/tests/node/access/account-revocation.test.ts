import assert from 'node:assert/strict';
import { test } from 'node:test';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MemoryRouter } from 'react-router';

import { testServer } from '../vite.ts';

test('only a verified active account can open a personal revocation prompt', async t => {
  const vite = await testServer(t);
  const { AccountSettingsPage } = await vite.ssrLoadModule('/src/pages/access/account-settings.tsx');
  const { SessionContext } = await vite.ssrLoadModule('/src/lib/session-account.ts');
  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const { default: catalog } = await vite.ssrLoadModule('/src/locales/en.ts');
  const session = { authScope: 'p'.repeat(43), userId: 'owner', username: 'Pat', displayName: 'Same name', role: 'user' };

  for (const authMode of ['builtin', 'proxy_header']) {
    for (const [username, changes, enabled] of [
      ['', {}, true],
      ['Pat', {}, true],
      ['owner', {}, true],
      ['', { userId: '' }, false],
      ['Pat', { userId: 'other' }, false],
      ['Pat', { username: 'pat' }, false],
      ['', { displayName: 'Renamed' }, false],
      ['Pat', { status: 'disabled' }, false],
      ['Pat', { role: 'admin' }, false],
    ] as const) {
      const client = new QueryClient();
      const current = { ...session, username, authMode };
      client.setQueryData(['session'], current);
      client.setQueryData(['account'], {
        ...current, status: 'active', hasPassword: false, oauthEnabled: true, providers: [], identities: [], ...changes,
      });
      const html = renderToStaticMarkup(createElement(MemoryRouter, { initialEntries: ['/account'] },
        createElement(QueryClientProvider, { client },
          createElement(I18nProvider, { initialCatalog: { locale: 'en', catalog } },
            createElement(SessionContext.Provider, { value: current }, createElement(AccountSettingsPage, { authMode }))))));
      const button = html.match(/<button[^>]*>Revoke all<\/button>/);
      assert.ok(button);
      assert.equal(button[0].includes('disabled'), !enabled, JSON.stringify({ authMode, username, changes }));
      assert.equal(html.includes(catalog['accountSettings.revokeNoTarget']), !enabled);
      assert.equal(html.includes('Sign out all sessions'), authMode === 'builtin');
      assert.ok(!html.includes('>owner<'), 'A database key was offered as a username');
    }
  }
});
