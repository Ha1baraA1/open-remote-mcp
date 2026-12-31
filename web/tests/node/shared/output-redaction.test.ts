import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

import { testServer } from '../vite.ts';

test('instance settings render the saved MCP redaction policy in both languages', async t => {
  const vite = await testServer(t);
  const { AdminSettingsPage } = await vite.ssrLoadModule('/src/pages/admin/general-settings.tsx');
  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const client = new QueryClient();
  client.setQueryData(['admin', 'settings'], {
    agentReleaseUrl: '', agentReleaseConfigured: false, selfRegistrationAvailable: false, allowSelfRegistration: false,
    approvalDefaults: { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 },
    approvalDefaultsRevision: 'defaults1',
    executionRetention: { retentionDays: 7, maxRetainedJobs: 500 },
    executionRetentionRevision: 'rret_1',
    outputRedactionRevision: 'rrev_global_1',
    outputRedaction: {
      enabled: true, phones: true, publicIPs: true, privateIPs: false,
      exceptions: ['1.1.1.1', '8.8.8.8', '127.0.0.1'], rules: [{ name: 'Test references', pattern: 'test-[0-9]+', exceptions: ['test-999'] }],
    },
  });
  for (const locale of ['zh-CN', 'en']) {
    const { default: catalog } = await vite.ssrLoadModule(`/src/locales/${locale}.ts`);
    const html = renderToStaticMarkup(createElement(QueryClientProvider, { client },
      createElement(I18nProvider, { initialCatalog: { locale, catalog } }, createElement(AdminSettingsPage))));
    for (const text of [catalog['redaction.title'], catalog['adminSettings.baselineOn'],
      catalog['adminSettings.builtinCount'].replace('{count}', '3'), catalog['redaction.ruleCount'].replace('{count}', '1'),
      catalog['adminSettings.syncSeconds'].replace('{count}', '90'), catalog['adminSettings.asyncMinutes'].replace('{count}', '30'),
      catalog['adminSettings.keepDays'].replace('{count}', '7'), catalog['adminSettings.keepJobs'].replace('{count}', '500')]) {
      assert.ok(html.includes(text), `missing ${text}`);
    }
    assert.equal(html.match(/class="settings-row"/g)?.length, 5);
    assert.equal(html.match(/class="settings-editor"/g)?.length, 3);
    assert.ok(html.includes(catalog['redaction.scopeHelp']));
    assert.doesNotMatch(html, /Test references|test-\[0-9\]|1\.1\.1\.1|role="switch"|<input|<textarea|redaction-footer|class="card /);
    assert.ok(html.includes(catalog['adminSettings.registrationUnavailable']));
    assert.ok(html.includes(catalog['adminSettings.releasesUnavailable']));
  }
});

test('device editor shows the inherited summary and sample without empty preview results', async t => {
  const vite = await testServer(t);
  const { DeviceRedactionDialog } = await vite.ssrLoadModule('/src/pages/devices/device-redaction.tsx');
  const { I18nProvider } = await vite.ssrLoadModule('/src/lib/i18n.tsx');
  const client = new QueryClient();
  const device = { id: 'laptop', generation: 'first' };
  const outputRedaction = {
    enabled: false, phones: false, publicIPs: false, privateIPs: true, exceptions: [],
    rules: [{ pattern: 'legacy-[0-9]+', exceptions: [] }, { name: 'Customer ID', pattern: 'customer-[0-9]+', exceptions: [] }],
  };
  for (const locale of ['zh-CN', 'en']) {
    const { default: catalog } = await vite.ssrLoadModule(`/src/locales/${locale}.ts`);
    for (const enabled of [true, false]) {
      client.setQueryData(['device-redaction', 'laptop:first'], {
        revision: 'rrev_device_1',
        outputRedaction, baseline: { enabled, phones: true, publicIPs: true, privateIPs: false, ruleCount: 3 },
      });
      const html = renderToStaticMarkup(createElement(QueryClientProvider, { client },
        createElement(I18nProvider, { initialCatalog: { locale, catalog } }, createElement(DeviceRedactionDialog, { device, fromDetail: false }))));
      for (const text of ['laptop', catalog[enabled ? 'redaction.inherited' : 'redaction.noBaseline'], catalog['redaction.enableDevice'],
        catalog['redaction.previewHint'], catalog['redaction.sample'], catalog['redaction.preview'], catalog['redaction.saveDevice'],
        catalog['redaction.unnamed'].replace('{n}', '1'), 'legacy-[0-9]+', 'Customer ID']) {
        assert.ok(html.includes(text), `missing ${text}`);
      }
      assert.match(html, /role="switch" aria-checked="false"/);
      assert.doesNotMatch(html, /textarea[^>]*readonly/);
      assert.equal(html.match(/role="tooltip"/g)?.length, 2);
      assert.ok(html.includes(catalog['redaction.deviceScopeHelp']));
      assert.equal(html.includes(catalog['redaction.ruleCount'].replace('{count}', '3')), enabled);
      assert.equal(html.match(/type="checkbox" checked=""/g)?.length, 1);
      assert.ok(!html.includes(catalog['redaction.saveBaseline']));
    }
  }
});

test('output redaction helpers validate rule indexes, UTF-8 byte counts, and backend problem errors', async t => {
  const vite = await testServer(t);
  const {
    MAX_REDACTION_SAMPLE_BYTES,
    utf8ByteLength,
    outputRedactionEquals,
    OutputRedactionCard,
    validateOutputRedactionDraft,
    parseRedactionProblemErrors,
  } = await vite.ssrLoadModule('/src/components/settings/output-redaction.tsx');
  const { ApiProblemError } = await vite.ssrLoadModule('/src/lib/api.ts');

  assert.equal(MAX_REDACTION_SAMPLE_BYTES, 8192);
  assert.equal(utf8ByteLength('测a'), 4);

  const baseRuleSet = {
    enabled: true, phones: true, publicIPs: false, privateIPs: false,
    exceptions: ['127.0.0.1'],
    rules: [{ name: 'Corp ID', pattern: 'corp-[0-9]+', exceptions: ['corp-0'] }],
  };
  assert.equal(outputRedactionEquals(baseRuleSet, {
    ...baseRuleSet,
    rules: [{ name: 'Corp ID', pattern: 'corp-[0-9]+', exceptions: ['corp-0'] }],
  }), true);
  assert.equal(outputRedactionEquals(baseRuleSet, {
    ...baseRuleSet,
    rules: [{ pattern: 'corp-[0-9]+', exceptions: ['corp-0'] }],
  }), false);

  // OutputRedactionCard stays fail-closed on fallback when revision snapshot is absent.
  const fallbackHtml = renderToStaticMarkup(createElement(OutputRedactionCard, {
    initial: baseRuleSet,
    revision: undefined,
    disabled: false,
    previewPath: '/api/admin/settings/preview-redaction',
    onSave: async () => ({}),
    fallback: createElement('span', { 'data-redaction-fallback': '' }, 'loading-revision'),
  }));
  assert.ok(fallbackHtml.includes('data-redaction-fallback=""'));

  const preflight = validateOutputRedactionDraft({
    enabled: true, phones: false, publicIPs: false, privateIPs: false,
    exceptions: [],
    rules: [
      { name: 'ok', pattern: 'corp-[0-9]+', exceptions: [] },
      { name: 'empty', pattern: '   ', exceptions: [] },
    ],
  });
  assert.equal(preflight.firstRuleIndex, 1);
  assert.equal(preflight.ruleErrors[1]?.pattern, 'redaction.rulePatternRequired');

  const parsed = parseRedactionProblemErrors(new ApiProblemError(400, {
    code: 'output_redaction_invalid',
    errors: [{ field: 'rules[2].pattern', code: 'invalid' }],
  }));
  assert.ok(parsed);
  assert.equal(parsed.firstRuleIndex, 2);
  assert.equal(parsed.ruleErrors[2]?.pattern, 'redaction.rulePatternInvalid');
});
