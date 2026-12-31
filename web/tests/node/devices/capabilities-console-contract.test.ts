import assert from 'node:assert/strict';
import { test } from 'node:test';
import { QueryClient } from '@tanstack/react-query';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

import { testServer } from '../vite.ts';
import { queryKeys } from '#src/lib/query-keys.ts';

test('deviceReviewRulesAll invalidates all generations for one device without touching others', async () => {
  const client = new QueryClient();
  const nasG1 = queryKeys.deviceReviewRules('nas', 'g1');
  const nasG2 = queryKeys.deviceReviewRules('nas', 'g2');
  const pcG1 = queryKeys.deviceReviewRules('pc', 'g1');

  client.setQueryData(nasG1, { instructions: 'old' });
  client.setQueryData(nasG2, { instructions: 'new' });
  client.setQueryData(pcG1, { instructions: 'other' });

  await client.invalidateQueries({ queryKey: queryKeys.deviceReviewRulesAll('nas'), refetchType: 'none' });

  assert.equal(client.getQueryState(nasG1)?.isInvalidated, true);
  assert.equal(client.getQueryState(nasG2)?.isInvalidated, true);
  assert.equal(client.getQueryState(pcG1)?.isInvalidated, false);
  client.clear();
});

test('device review control validation and PAT run_capability wildcard notice enforce contracts', async t => {
  const vite = await testServer(t);

  const { default: zhCatalog } = await vite.ssrLoadModule('/src/locales/zh-CN.ts');
  const { default: enCatalog } = await vite.ssrLoadModule('/src/locales/en.ts');
  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const { hasInvalidReviewControls } = await vite.ssrLoadModule('/src/pages/devices/context-editor-dialog.tsx');
  const { TokenToolGroups } = await vite.ssrLoadModule('/src/pages/access/tokens.tsx');

  // Review rules allow multiline tabs/newlines/CR and reject C0, DEL, and C1 control characters.
  assert.equal(hasInvalidReviewControls('Line 1\n\tLine 2\r\n非断行\u00a0空格'), false);
  for (const sample of ['nul\x00', 'esc\x1b', 'us\x1f', 'del\x7f', 'c1\u0080', 'nel\u0085', 'apc\u009f']) {
    assert.equal(hasInvalidReviewControls(sample), true, `expected control char rejection for ${JSON.stringify(sample)}`);
  }

  const toolGroups = [
    { id: 'files', tools: ['read_file'] },
    { id: 'capabilities', tools: ['run_capability', 'cap.k3s_logs'] },
  ];

  const renderGroups = (
    locale: 'zh-CN' | 'en',
    catalog: Record<string, string>,
    selectedTools: string[],
  ) => renderToStaticMarkup(
    createElement(
      I18nProvider,
      { initialCatalog: { locale, catalog } },
      createElement(TokenToolGroups, {
        toolGroups,
        selectedTools,
        disabled: false,
        onToggle: () => {},
      }),
    ),
  );

  const escapeHtml = (text: string) => text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');

  for (const [locale, catalog] of [['zh-CN', zhCatalog], ['en', enCatalog]] as const) {
    const badge = escapeHtml(catalog['tokens.runCapabilityWildcardBadge']);
    const scopeHint = escapeHtml(catalog['tokens.capabilitiesScopeHint']);
    const warning = escapeHtml(catalog['tokens.runCapabilityWildcardWarning']);

    const unselectedHtml = renderGroups(locale, catalog, ['cap.k3s_logs']);
    assert.ok(unselectedHtml.includes(badge));
    assert.ok(unselectedHtml.includes(scopeHint));
    assert.equal(unselectedHtml.includes(warning), false);
    // Wildcard badge is attached only once (on run_capability), not on individual cap.* entries.
    assert.equal(unselectedHtml.split(badge).length - 1, 1);

    const selectedHtml = renderGroups(locale, catalog, ['run_capability']);
    assert.ok(selectedHtml.includes(badge));
    assert.ok(selectedHtml.includes(warning));
  }
});
