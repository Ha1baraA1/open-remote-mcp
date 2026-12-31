import assert from 'node:assert/strict';
import { test } from 'node:test';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

import { testServer } from '../vite.ts';

test('runtime settings wait for a fresh connection snapshot before showing paths or actions', async t => {
  const vite = await testServer(t);
  const { AgentRuntimeDialog } = await vite.ssrLoadModule('/src/pages/devices/agent-runtime.tsx');
  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const { queryKeys } = await vite.ssrLoadModule('/src/lib/query-keys.ts');
  const client = new QueryClient();
  client.setQueryData(queryKeys.deviceRuntime('fixture-agent'), {
    revision: 'previous-connection',
    state: { debug: true, logOutput: 'file', logDirectory: '/old', logFile: '/old/log.txt' },
  });

  for (const locale of ['zh-CN', 'en']) {
    const { default: catalog } = await vite.ssrLoadModule(`/src/locales/${locale}.ts`);
    const html = renderToStaticMarkup(createElement(QueryClientProvider, { client },
      createElement(I18nProvider, { initialCatalog: { locale, catalog } },
        createElement(AgentRuntimeDialog, { id: 'fixture-agent', fromDetail: false, onClose: () => {} }))));
    assert.ok(html.includes('fixture-agent'));
    assert.ok(html.includes(catalog['deviceRuntime.lifetime']));
    assert.doesNotMatch(html, /\/old|previous-connection|role="switch"|<select|type="submit"|agent-runtime-restore/);
  }
});
