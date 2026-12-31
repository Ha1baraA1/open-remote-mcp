// Serve web/ with Vite and use playwright-cli run-code --filename=tests/browser/workflows/policy-single-device-batch.browser.js
async page => {
  const origin = new URL(page.url()).origin;
  const scopeToken = 's'.repeat(43);

  const devicesList = [1, 25].map(num => {
    const id = `pc${num}`;
    return {
      id,
      generation: `gen-${num}`,
      description: `Workstation ${num}`,
      hasContext: false,
      platform: 'linux',
      workspace: `/home/dev/${id}`,
      shell: '/bin/bash',
      enabled: true,
      mcpVisible: true,
      redactionMode: 'inherit',
      online: num === 25,
      offlineSince: num === 25 ? null : new Date(0).toISOString(),
      canRead: true,
      canEdit: true,
      canQueue: true,
      requiresOnline: false,
    };
  });

  let pendingApprovalCount = 2;
  let sessionReads = 0;
  let policyReads = 0;
  let patchCalls = [];
  const adminWrites = [];
  let putCalls = 0;
  let nextPatchMode = 'need_reauth_then_204';

  // Rules map: `${scope}:${tool}` -> explicit mode
  const explicitRules = new Map([
    ['pc25:read_file', 'deny'],
    ['*:session_kill', 'deny'],
  ]);
  const options = new Map();
  const approvalDefaults = { syncHumanTimeoutSeconds: 90, asyncHumanTimeoutSeconds: 1800 };
  let approvalUpstream = { configured: false, model: '' };
  let forceWriteReview = false;
  let mixedTerminal = false;
  let fullCatalog = false;

  function buildPolicyMatrix(admin = false) {
    const scopes = [
      { id: '*', name: 'Global' },
      ...(admin ? [] : devicesList.map(d => ({ id: d.id, name: d.id, generation: d.generation }))),
    ];
    const groupDefs = fullCatalog ? [
      { id: 'files', name: 'File Tools', tools: ['read_file', 'read_image', 'write_file', 'edit_file', 'list_directory', 'get_file_info', 'move_file'] },
      { id: 'search', name: 'Search', tools: ['search_files', 'search_content'] },
      { id: 'terminal', name: 'Terminal', tools: ['run_command', 'session_start', 'session_send', 'session_read', 'session_list', 'session_kill'] },
    ] : [
      { id: 'files', name: 'File Tools', tools: ['read_file', 'write_file', 'list_directory'] },
      { id: 'commands', name: 'Shell & Terminal', tools: ['run_command', 'session_list', 'session_start', 'session_kill', ...(mixedTerminal ? ['session_send'] : [])] },
      ...(!mixedTerminal ? [{ id: 'input', name: 'Input', tools: ['session_send'] }] : []),
    ];
    const groups = groupDefs.map(def => {
      const tools = def.tools.map(tool => ({
        name: tool,
        cells: scopes.map(s => {
          const globalMode = explicitRules.get(`*:${tool}`) ?? '';
          const explicit = explicitRules.get(`${s.id}:${tool}`) ?? '';
          const global = options.get(`*:${tool}`);
          const rule = options.get(`${s.id}:${tool}`);
          const inherited = s.id === '*' ? 'allow' : (globalMode || 'allow');
          const agentDisabled = s.id === 'pc25' && tool === 'session_start';
          const agentAsk = s.id === 'pc25' && (tool === 'session_send' || (forceWriteReview && tool === 'write_file'));
          const effective = globalMode === 'deny' || agentDisabled || explicit === 'deny'
            ? 'deny'
            : agentAsk ? 'ask' : (explicit || inherited);
          const base = {
            mode: inherited,
            syncHumanTimeoutSeconds: s.id !== '*' && global?.syncHumanTimeoutSeconds != null ? global.syncHumanTimeoutSeconds : approvalDefaults.syncHumanTimeoutSeconds,
            asyncHumanTimeoutSeconds: s.id !== '*' && global?.asyncHumanTimeoutSeconds != null ? global.asyncHumanTimeoutSeconds : approvalDefaults.asyncHumanTimeoutSeconds,
            onTimeout: inherited === 'auto' ? global.onTimeout : undefined,
          };
          const setting = {
            mode: explicit,
            syncHumanTimeoutSeconds: rule?.syncHumanTimeoutSeconds ?? null,
            asyncHumanTimeoutSeconds: rule?.asyncHumanTimeoutSeconds ?? null,
            onTimeout: explicit === 'auto' ? rule.onTimeout : undefined,
          };
          return {
            scope: s.id,
            revision: `rev-${s.id}-${tool}-${explicit}${approvalDefaults.syncHumanTimeoutSeconds === 90 ? '' : '-new-default'}`,
            explicit: setting,
            inherited: base,
            effective: {
              mode: effective,
              syncHumanTimeoutSeconds: setting.syncHumanTimeoutSeconds ?? base.syncHumanTimeoutSeconds,
              asyncHumanTimeoutSeconds: setting.asyncHumanTimeoutSeconds ?? base.asyncHumanTimeoutSeconds,
              onTimeout: effective === 'auto' ? setting.onTimeout ?? base.onTimeout : undefined,
            },
            agentDisabled,
            agentAsk,
          };
        }),
      }));
      return { id: def.id, name: def.name, tools };
    });
    return { scopes, groups, approvalDefaults, ...(!admin && { approvalUpstream }) };
  }

  const assert = (cond, msg) => {
    if (!cond) throw new Error(msg);
  };

  const tab = await page.context().newPage();
  tab.setDefaultTimeout(6000);

  try {
    await tab.setViewportSize({ width: 1366, height: 768 });
    await tab.addInitScript(summary => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.theme', 'system');
      window.EventSource = class extends EventTarget {
        static CLOSED = 2;
        readyState = 1;
        constructor() {
          super();
          window.emitA1SSE = (name, payload = {}) => {
            this.dispatchEvent(new MessageEvent(name, { data: JSON.stringify(payload) }));
          };
          queueMicrotask(() => {
            window.emitA1SSE('ready', summary);
            window.a1EventsReady = true;
          });
        }
        close() {
          this.readyState = 2;
        }
      };
    }, {
      authScope: scopeToken,
      devices: devicesList.map(({ id, online }) => ({ id, online })),
      pendingApprovalCount,
      sudoUntil: null,
    });

    await tab.route('**/api/**', async route => {
      const req = route.request();
      const { pathname } = new URL(req.url());

      if (pathname === '/api/session') {
        sessionReads++;
        return route.fulfill({
          json: {
            authScope: scopeToken,
            userId: 'u-alice',
            username: 'alice',
            displayName: 'Alice',
            role: 'admin',
            authMode: 'proxy_header',
            authMethod: 'proxy_header',
            hasPassword: false,
            canLogout: false,
            devices: devicesList.map(({ id, online }) => ({ id, online })),
            pendingApprovalCount,
            sudoUntil: null,
          },
        });
      }
      if (pathname === '/api/devices' && req.method() === 'GET') {
        return route.fulfill({ json: { devices: devicesList, agentReleasesConfigured: false } });
      }
      if (pathname === '/api/grants' && req.method() === 'GET') {
        return route.fulfill({ json: { mcpUrl: `${origin}/mcp`, grants: [], devices: [] } });
      }
      if (pathname === '/api/tokens' && req.method() === 'GET') {
        return route.fulfill({ json: { tokens: [], devices: [], toolGroups: [] } });
      }
      if (pathname === '/api/policies' && req.method() === 'GET') {
        policyReads++;
        return route.fulfill({ json: buildPolicyMatrix() });
      }
      if (pathname === '/api/admin/policies' && req.method() === 'GET') {
        return route.fulfill({ json: buildPolicyMatrix(true) });
      }
      if (pathname === '/api/admin/policies' && req.method() === 'PUT') {
        adminWrites.push(req.postDataJSON().changes);
        return route.fulfill({ status: 204 });
      }
      if (pathname.startsWith('/api/policies/') && req.method() === 'PUT') {
        putCalls++;
        return route.fulfill({ status: 500 });
      }
      if (pathname === '/api/policies/pc25' && req.method() === 'PATCH') {
        const body = req.postDataJSON();
        const ifMatch = req.headers()['if-match'];
        const reauthConfirm = req.headers()['x-console-reauth-confirm'];
        patchCalls.push({ body, ifMatch, reauthConfirm });

        if (ifMatch !== '"gen-25"') {
          return route.fulfill({
            status: 412,
            contentType: 'application/problem+json',
            body: JSON.stringify({ status: 412, code: 'device_changed' }),
          });
        }

        if (nextPatchMode === 'need_reauth_then_204' && reauthConfirm !== '1') {
          return route.fulfill({
            status: 403,
            contentType: 'application/problem+json',
            body: JSON.stringify({
              status: 403,
              code: 'reauth_required',
              reauth: { mode: 'proxy_header' },
            }),
          });
        }

        if (nextPatchMode === 'conflict') {
          return route.fulfill({
            status: 409,
            contentType: 'application/problem+json',
            body: JSON.stringify({ status: 409, code: 'policy_conflict' }),
          });
        }

        for (const item of body.changes) {
          if (item.mode === '') explicitRules.delete(`pc25:${item.tool}`);
          else explicitRules.set(`pc25:${item.tool}`, item.mode);
          options.set(`pc25:${item.tool}`, item);
        }
        pendingApprovalCount = 0;

        if (nextPatchMode === 'saved_recheck_503') {
          return route.fulfill({
            status: 503,
            contentType: 'application/problem+json',
            body: JSON.stringify({ status: 503, code: 'policy_saved_recheck' }),
          });
        }

        return route.fulfill({ status: 204, body: '' });
      }
      return route.fulfill({ status: 404, json: { code: 'not_found' } });
    });

    // 1. Enter target pc25 from the DeviceDetailDrawer.
    await tab.goto(`${origin}/devices?device=pc25`);
    await tab.waitForFunction(() => window.a1EventsReady);
    const drawer = tab.getByRole('dialog', { name: 'pc25', exact: true });
    await drawer.waitFor();
    await drawer.getByRole('link', { name: 'Policies', exact: true }).click();
    await tab.waitForFunction(() => window.location.pathname === '/policies' && new URLSearchParams(window.location.search).get('device') === 'pc25');
    const dock = tab.locator('[data-policy-draft-dock]');
    const expectCleanDraft = () => dock.waitFor({ state: 'hidden' });
    const editor = tab.locator('dialog[open]').filter({ has: tab.locator('.policy-editor') });
    const stage = editor.getByRole('button', { name: 'Stage changes' });
    const mode = editor.locator('select[name="mode"]');
    const deviceCell = tool => tab.locator(`[data-policy-tool="${tool}"][data-policy-scope="pc25"]`);
    const edit = tool => deviceCell(tool).getByRole('button', { name: /^Edit / }).click();
    const group = id => tab.locator(`[data-policy-group="${id}"] .policy-batch`).click();
    async function stageMode(tool, value) {
      await edit(tool);
      await mode.selectOption(value);
      await stage.click();
    }
    const deviceDetails = tab.getByRole('button', { name: 'Back to pc25 details', exact: true });
    await deviceDetails.waitFor();
    assert(!await tab.locator('.policy-device-link').count(), 'Policy added a duplicate link to its source drawer');
    await expectCleanDraft();
    const viewList = tab.getByRole('button', { name: 'View policy list', exact: true });
    const backToList = tab.getByRole('button', { name: 'Back to policy list', exact: true });
    const viewPc25 = tab.getByRole('button', { name: 'View policies for pc25', exact: true });
    await tab.locator('.policy-workspace').getByText('Online', { exact: true }).waitFor();

    // 2. Stage cross-group changes on pc25:
    // - Clear read_file override ('deny' -> '')
    // - Set write_file override ('' -> 'ask')
    // - Whole-group edit on 'commands' -> 'ask' (skips locked session_start [agentDisabled] and session_kill [global deny])
    await stageMode('read_file', '');
    await stageMode('write_file', 'ask');
    await group('commands');
    await mode.selectOption('ask');
    await editor.getByText(/Global deny/).waitFor();
    await editor.getByText(/Locked by Agent config/).waitFor();
    await stage.click();
    await deviceCell('read_file').getByText('After saving · Allow').waitFor();
    assert(await deviceCell('read_file').getAttribute('data-effective') === 'deny', 'Draft replaced saved effective mode');

    assert(putCalls === 0 && patchCalls.length === 0, 'Staging single-device draft must not emit immediate PUT or PATCH');
    await dock.getByText('4 policy changes staged for pc25').waitFor();
    await dock.getByText('2 tools skipped').waitFor();

    // 3. Filtering tools and collapsing groups preserves staged draft.
    const toolFilter = tab.getByPlaceholder('Filter tools…');
    await toolFilter.fill('read_file');
    await dock.getByText('4 policy changes staged for pc25').waitFor();
    await toolFilter.fill('');
    await tab.getByRole('button', { name: 'Toggle File Tools' }).click();
    await dock.getByText('4 policy changes staged for pc25').waitFor();
    await tab.getByRole('button', { name: 'Toggle File Tools' }).click();

    // Unrelated tool change on server does not block or overwrite draft.
    explicitRules.set('pc25:list_directory', 'deny');

    // 4. Attempting to switch perspective or leave triggers discard confirmation; refusing discard keeps draft.
    await viewList.click();
    const discardDialog = tab.getByRole('alertdialog');
    await discardDialog.waitFor();
    await discardDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    await discardDialog.waitFor({ state: 'hidden' });
    await dock.getByText('4 policy changes staged for pc25').waitFor();

    await tab.getByRole('button', { name: 'Compare by tool' }).click();
    await discardDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    await dock.getByText('4 policy changes staged for pc25').waitFor();

    await deviceDetails.click();
    await discardDialog.waitFor();
    await discardDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    await discardDialog.waitFor({ state: 'hidden' });

    // 5. Open Review once: verify exact 4 changed tools and 2 skipped locked tools.
    await dock.getByRole('button', { name: 'Review changes (4)', exact: true }).click();
    const reviewModal = tab.getByRole('dialog', { name: 'Review policy changes · pc25', exact: true });
    await reviewModal.waitFor();
    for (const tool of ['read_file', 'write_file', 'run_command', 'session_list']) {
      await reviewModal.locator(`[data-review-tool="${tool}"]`).waitFor();
    }
    for (const skipped of ['session_start', 'session_kill']) {
      await reviewModal.locator(`[data-review-skipped-tool="${skipped}"]`).waitFor();
    }

    // 6. Cancel L1 reauth -> zero persisted writes and draft remains open.
    await reviewModal.getByRole('button', { name: 'Save changes (4)', exact: true }).click();
    const reauthDialog = tab.getByRole('dialog', { name: 'Verify your identity' });
    await reauthDialog.waitFor();
    await reauthDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    await reauthDialog.waitFor({ state: 'hidden' });
    assert(patchCalls.length === 1 && patchCalls[0].reauthConfirm === undefined, 'Initial unconfirmed PATCH expected');
    assert(explicitRules.get('pc25:read_file') === 'deny', 'Cancelled reauth must write zero changes');
    patchCalls = [];

    // 7. Confirm Save once (with proxy reauth confirmation): assert single logical batch write (403 challenge + 1 confirmed PATCH) -> 204 + linked refresh.
    const policyReadsBefore = policyReads;
    const sessionReadsBefore = sessionReads;
    await reviewModal.getByRole('button', { name: 'Save changes (4)', exact: true }).click();
    await reauthDialog.waitFor();
    await reauthDialog.getByRole('button', { name: 'Confirm', exact: true }).click();

    await reviewModal.waitFor({ state: 'hidden' });
    await expectCleanDraft();
    const confirmedPatches = patchCalls.filter(c => c.reauthConfirm === '1');
    assert(confirmedPatches.length === 1, `Expected 1 confirmed PATCH, got ${confirmedPatches.length}`);
    assert(putCalls === 0, 'Single-device batch must not call PUT');

    const submitted = confirmedPatches[0].body.changes;
    assert(submitted.length === 4, `Expected 4 changes, got ${submitted.length}`);
    const byTool = new Map(submitted.map(item => [item.tool, item]));
    assert(byTool.get('read_file')?.mode === '' && byTool.get('read_file')?.expectedRevision === 'rev-pc25-read_file-deny', 'read_file clear mismatch');
    assert(byTool.get('write_file')?.mode === 'ask' && byTool.get('write_file')?.expectedRevision === 'rev-pc25-write_file-', 'write_file mismatch');
    assert(submitted.every(item => item.syncHumanTimeoutSeconds === null && item.asyncHumanTimeoutSeconds === null && !('onTimeout' in item)), 'Non-model rules must clear deadlines or inherit and omit onTimeout');
    assert(byTool.get('run_command')?.mode === 'ask' && !byTool.has('session_start') && !byTool.has('session_kill'), 'locked tools must be excluded');

    await tab.waitForFunction(() => document.querySelector('[data-policy-tool="read_file"][data-policy-scope="pc25"]')?.dataset.policyValue === '');
    assert(policyReads > policyReadsBefore, 'Matrix must refetch after 204');
    assert(sessionReads > sessionReadsBefore, 'Session approval badge must refresh after 204');

    // 8. Clean draft switches perspective without any confirmation dialog.
    await viewList.click();
    await dock.waitFor({ state: 'hidden' });
    await tab.locator('.policy-devices').getByText('Offline', { exact: true }).waitFor();
    assert((await tab.getByRole('alertdialog').count()) === 0, 'Clean draft must not prompt discard confirmation');
    await viewPc25.click();
    await deviceCell('read_file').waitFor();

    // 9. Replacing the requested device during a discard prompt must preserve the current draft.
    patchCalls = [];
    nextPatchMode = 'conflict';
    await stageMode('read_file', 'deny');
    const stagedUrl = tab.url();
    await tab.getByRole('button', { name: 'View policies for pc1', exact: true }).click();
    await discardDialog.waitFor();
    devicesList[0].generation = 'gen-1-recreated';
    await tab.evaluate(() => window.emitA1SSE('policies', { scope: 'device' }));
    await tab.locator('[data-policy-device="pc1"][data-generation="gen-1-recreated"]').waitFor();
    await discardDialog.getByRole('button', { name: 'Discard draft', exact: true }).click();
    await tab.getByText(/Device pc1 is not available/).waitFor();
    assert(tab.url() === stagedUrl && await viewPc25.getAttribute('aria-current') === 'true' &&
      await deviceCell('read_file').getAttribute('data-draft') === '' && !patchCalls.length && !putCalls,
      'A stale device switch discarded the staged change or targeted the new registration');

    // 409 policy_conflict preserves draft without overwriting. 503 policy_saved_recheck does not replay.
    await dock.getByRole('button', { name: 'Review changes (1)', exact: true }).click();
    await reviewModal.getByRole('button', { name: 'Save changes (1)', exact: true }).click();
    await reviewModal.getByText(/Tool policy changed while editing/).waitFor();
    assert(patchCalls.length === 1, '409 conflict must not auto-replay');
    await reviewModal.getByRole('button', { name: 'Keep editing', exact: true }).click();
    await dock.getByRole('button', { name: 'Discard changes', exact: true }).click();
    await expectCleanDraft();

    patchCalls = [];
    nextPatchMode = 'saved_recheck_503';
    await stageMode('read_file', 'deny');
    await dock.getByRole('button', { name: 'Review changes (1)', exact: true }).click();
    await reviewModal.getByRole('button', { name: 'Save changes (1)', exact: true }).click();
    await expectCleanDraft();
    assert(patchCalls.length === 1, '503 policy_saved_recheck must never replay committed batch');
    await tab.waitForFunction(() => document.querySelector('[data-policy-tool="read_file"][data-policy-scope="pc25"]')?.dataset.policyValue === 'deny');

    // 10. The comparison axis reads the same projection, including Agent restrictions.
    const countBeforeCompare = patchCalls.length;
    await tab.getByRole('button', { name: 'Compare by tool' }).click();
    const chooser = tab.getByRole('combobox', { name: 'Choose tool' });
    assert(await chooser.inputValue() === '', 'Multiple matches selected the first tool');
    await chooser.selectOption('session_start');
    await tab.reload();
    const comparison = tab.locator('[data-policy-comparison]');
    await comparison.waitFor();
    assert(await comparison.locator('tbody tr').count() === devicesList.length + 1, 'Comparison lost device scopes or the global row');
    const global = comparison.locator('tbody tr').first();
    assert(await global.locator('.policy-reason').innerText() === '—', 'Global defaults should not display an inherited mode');
    const pc25 = comparison.getByRole('row').filter({ hasText: 'pc25' });
    await pc25.getByText('Agent disabled').waitFor();
    await pc25.getByText('Deny', { exact: true }).locator('.policy-dot[data-mode="deny"]').waitFor();
    await tab.getByLabel('Filter devices').fill('pc25');
    assert(await comparison.locator('tbody tr').count() === 2, 'Comparison must retain global defaults while filtering');
    await pc25.getByRole('button', { name: 'View policies for pc25', exact: true }).click();
    await deviceCell('session_start').getByText('Agent disabled').waitFor();
    assert(!await deviceCell('session_start').getByRole('button', { name: /^Edit / }).count(), 'Agent-disabled tool exposed an editor');
    assert(await toolFilter.inputValue() === 'session_start', 'Opening a device lost the selected tool');
    assert(putCalls === 0 && patchCalls.length === countBeforeCompare, 'Comparing devices must never write policies');

    // 11. Inherited model review, independent durations, disclosure and timeout confirmation.
    patchCalls = [];
    nextPatchMode = 'success';
    explicitRules.set('*:read_file', 'auto');
    explicitRules.delete('pc25:read_file');
    options.set('*:read_file', { onTimeout: 'deny', asyncHumanTimeoutSeconds: 600 });
    options.set('pc25:read_file', { syncHumanTimeoutSeconds: 30 });
    await tab.goto(origin + '/policies?device=pc25');
    const read = deviceCell('read_file');
    const write = deviceCell('write_file');
    await read.getByRole('button', { name: /^Edit / }).waitFor();
    assert(!/Sync 30 s|Async 600 s/.test(await read.innerText()), 'The list repeated approval deadlines');
    await read.getByRole('button', { name: /View approval settings/ }).click();
    await read.getByRole('tooltip').filter({ hasText: /Sync 30 s .*Async 600 s/ }).waitFor();
    await tab.keyboard.press('Escape');
    for (const open of [() => edit('session_send'), () => group('input')]) {
      await open();
      assert(await mode.locator('option[value="auto"]').evaluate(option => option.disabled), 'session_send must block auto review');
      await editor.getByRole('button', { name: 'Cancel' }).click();
    }
    await group('commands');
    assert(await mode.locator('option[value="auto"]').evaluate(option => !option.disabled), 'Stateless commands can be reviewed as a group');
    await editor.getByRole('button', { name: 'Cancel' }).click();
    await edit('run_command');
    await mode.selectOption('auto');
    await editor.getByText(/commands, standard input/).waitFor();
    await editor.locator('summary').filter({ hasText: 'Arguments sent' }).click();
    await editor.getByText('command, cwd, stdin, env, timeout_seconds', { exact: true }).waitFor();
    await editor.getByText(/Hub masks values for sensitive variable names/).waitFor();
    await editor.getByRole('button', { name: 'Cancel' }).click();
    await edit('read_file');
    assert(await stage.isDisabled(), 'Unchanged approval settings enabled staging');
    await editor.getByText(/No provider is active/).waitFor();
    await editor.locator('summary').filter({ hasText: 'Arguments sent' }).click();
    await editor.getByText('path, start_line, end_line, tail_lines, include_total_lines, line_numbers, allow_lossy', { exact: true }).waitFor();
    await editor.getByRole('button', { name: 'About Approval settings' }).click();
    await editor.getByRole('tooltip').filter({ hasText: /Leave either field blank/ }).waitFor();
    await tab.keyboard.press('Escape');
    await editor.getByText(/Sync 30 s \(Device\).*Async 600 s \(Global default\)/).waitFor();
    await editor.locator('[name="syncHumanTimeoutSeconds"]').fill('');
    await editor.getByText(/Sync 90 s \(Instance default\).*Async 600 s \(Global default\)/).waitFor();
    await editor.getByRole('button', { name: 'Stage changes' }).click();
    approvalUpstream = { configured: true, model: 'mock-reviewer' };
    await tab.getByRole('button', { name: 'Refresh', exact: true }).click();
    await edit('write_file');
    await mode.selectOption('auto');
    await editor.getByText(/mock-reviewer/).waitFor();
    await editor.getByText(/private code/).waitFor();
    assert(!await editor.getByText('path, content, mode', { exact: true }).isVisible(), 'Disclosure must start collapsed');
    await editor.locator('summary').filter({ hasText: 'Arguments sent' }).click();
    await editor.getByText('path, content, mode', { exact: true }).waitFor();
    const action = editor.locator('[name="onTimeout"]');
    assert(await action.inputValue() === 'deny', 'New model rules must default to denial on expiry');
    await action.selectOption('allow');
    assert(await stage.isDisabled(), 'Timeout allow requires explicit confirmation');
    await editor.getByRole('checkbox', { name: /denied on expiry if the input is restricted or the model flags/ }).check();
    await editor.locator('[name="syncHumanTimeoutSeconds"]').fill('91');
    await stage.click();
    assert(await editor.isVisible(), 'Invalid sync duration was staged');
    await editor.locator('[name="syncHumanTimeoutSeconds"]').fill('15');
    await stage.click();
    await dock.getByRole('button', { name: 'Review changes (2)' }).click();
    await reviewModal.getByText(/private code/).waitFor();
    const inheritedSummary = reviewModal.locator('[data-review-tool="read_file"]');
    await inheritedSummary.getByText(/Sync 30 s \(Device\) → Sync 90 s \(Instance default\)/).waitFor();
    assert((await inheritedSummary.innerText()).includes('Async 600 s (Global default)'), 'Review omitted the inherited deadline');
    assert((await inheritedSummary.innerText()).match(/Inherit \(Model review\)/g).length === 1, 'Duration-only review duplicated the unchanged mode');
    await reviewModal.locator('[data-review-tool="write_file"]').getByText('Allow on expiry', { exact: true }).waitFor();
    await reviewModal.getByRole('button', { name: 'Save changes (2)' }).click();
    await expectCleanDraft();
    const [readChange, writeChange] = patchCalls[0].body.changes;
    assert(readChange.mode === '' && !('onTimeout' in readChange) && readChange.syncHumanTimeoutSeconds === null && readChange.asyncHumanTimeoutSeconds === null, 'Clearing one device duration changed inherited settings');
    assert(writeChange.mode === 'auto' && writeChange.onTimeout === 'allow' && writeChange.syncHumanTimeoutSeconds === 15 && writeChange.asyncHumanTimeoutSeconds === null, 'Review settings not saved atomically');

    // 12. Host-forced review can override durations while inheriting allow. An explicit allow cannot store them.
    const forced = deviceCell('session_send');
    await edit('session_send');
    assert(!await editor.locator('[name="onTimeout"]').count(), 'Host review must not expose a timeout action');
    await editor.locator('[name="syncHumanTimeoutSeconds"]').fill('42');
    await editor.getByText(/Sync 42 s \(Device\)/).waitFor();
    await stage.click();
    await dock.getByRole('button', { name: 'Review changes (1)' }).click();
    await reviewModal.getByRole('button', { name: 'Save changes (1)' }).click();
    await expectCleanDraft();
    const [forcedChange] = patchCalls.at(-1).body.changes;
    assert(forcedChange.mode === '' && forcedChange.syncHumanTimeoutSeconds === 42 && !('onTimeout' in forcedChange), 'Lost host-forced human duration override');
    assert(!(await forced.innerText()).includes('Sync 42 s'), 'Saved durations must stay out of the matrix');
    await edit('session_send');
    await mode.selectOption('allow');
    assert(!await editor.locator('input[type="number"]').count(), 'Explicit allow cannot store durations');
    await stage.click();
    await dock.getByRole('button', { name: 'Discard changes' }).click();

    // 13. Group edits reset only the chosen duration, leaving unrelated settings and tools untouched.
    await tab.setViewportSize({ width: 390, height: 844 });
    await group('files');
    const syncChoice = editor.getByRole('combobox', { name: /^Sync human review/ });
    const asyncChoice = editor.getByRole('combobox', { name: /^Async human review/ });
    assert(await syncChoice.inputValue() === 'keep' && await asyncChoice.inputValue() === 'keep', 'Group edits must preserve duration overrides by default');
    await syncChoice.selectOption('inherit');
    await editor.getByRole('checkbox').check();
    assert(await editor.evaluate(el => el.scrollWidth <= el.clientWidth), 'Mobile approval editor overflowed');
    await stage.click();
    await dock.getByRole('button', { name: 'Review changes (1)' }).click();
    await reviewModal.getByRole('button', { name: 'Save changes (1)' }).click();
    await expectCleanDraft();
    const [reset] = patchCalls.at(-1).body.changes;
    assert(reset.tool === 'write_file' && reset.mode === 'auto' && reset.onTimeout === 'allow' && reset.syncHumanTimeoutSeconds === null, 'Group reset changed unrelated approval settings');
    // 14. Effective coverage counts inherited rules and deep-links to the actual device/tool rows.
    await tab.goto(origin + '/policies?mode=auto');
    await viewPc25.click();
    await write.waitFor();
    assert(await tab.locator('[data-policy-tool]').count() === 2, 'The model filter should only show tools with effective model review');
    assert(!await tab.locator('.policy-batch').count(), 'Filtered tools exposed a partial batch');
    await tab.locator('.policy-conditions .policy-filter-picker:visible').selectOption('all');
    await deviceCell('list_directory').waitFor();

    // Real terminal groups contain both model-capable tools and session_send.
    mixedTerminal = true;
    await tab.goto(origin + '/policies?device=pc25');
    await stageMode('session_send', 'allow');
    await group('commands');
    await mode.selectOption('auto');
    await editor.getByText(/Model review is unavailable for session_send/).waitFor();
    await stage.click();
    await dock.getByRole('button', { name: 'Review changes (3)' }).click();
    await reviewModal.locator('[data-review-tool="session_send"]').waitFor();
    assert(!await reviewModal.locator('[data-review-skipped-tool="session_send"]').count(),
      'A preserved individual edit appeared among skipped tools in the final review');
    await reviewModal.getByRole('button', { name: 'Keep editing' }).click();
    await dock.getByRole('button', { name: 'Discard changes' }).click();

    // 15. Dormant overrides must be visible in review, including while the Agent forces human review.
    const writesBeforeDrift = patchCalls.length;
    explicitRules.delete('pc25:list_directory');
    options.set('pc25:list_directory', { syncHumanTimeoutSeconds: 18 });
    forceWriteReview = true;
    await tab.goto(origin + '/policies?device=pc25');
    await edit('list_directory');
    await editor.getByRole('button', { name: 'Restore inheritance' }).click();
    await stage.click();
    await edit('write_file');
    await action.selectOption('deny');
    await stage.click();
    await dock.getByRole('button', { name: 'Review changes (2)' }).click();
    await reviewModal.getByText('Sync 18 s (Device) → Restore inheritance').waitFor();
    await reviewModal.getByText(/Allow on expiry → Deny on expiry.*Agent requires approval/).waitFor();
    assert(await reviewModal.evaluate(el => el.scrollWidth <= el.clientWidth), 'Mobile review overflowed');
    forceWriteReview = false;
    await tab.evaluate(() => window.emitA1SSE('policies', { scope: 'device' }));
    await reviewModal.getByText(/Related tool policies changed/).waitFor();
    assert(await reviewModal.getByRole('button', { name: 'Save changes (2)' }).isDisabled(), 'Agent change did not block a stale draft');
    await reviewModal.getByRole('button', { name: 'Keep editing' }).click();
    await dock.getByRole('button', { name: 'Discard changes' }).click();
    await edit('write_file');
    await editor.waitFor();
    devicesList[1].generation = 'gen-25-recreated';
    await tab.evaluate(() => window.emitA1SSE('policies', { scope: 'device' }));
    await editor.waitFor({ state: 'hidden' });
    await tab.getByText(/Target device pc25 was recreated/).waitFor();
    assert(patchCalls.length === writesBeforeDrift, 'A stale editor submitted changes');

    // 16. The global group action expands every tool with its own revision and inherited duration.
    await tab.goto(origin + '/admin/policies');
    await group('files');
    await mode.selectOption('auto');
    await editor.getByText(/each user’s own active provider/).waitFor();
    assert(!await tab.locator('a[href="/account?section=approval-upstreams"]').count(), 'Global policies must not offer a personal provider editor');
    assert(!await editor.getByText(/mock-reviewer/).count(), 'Global policies leaked the current user’s model');
    await syncChoice.selectOption('');
    await editor.locator('[name="syncHumanTimeoutSeconds"]').fill('25');
    await stage.click();
    await dock.getByRole('button', { name: 'Review changes (3)' }).click();
    const globalReview = tab.getByRole('dialog', { name: 'Review policy changes · Global' });
    await globalReview.getByText(/defaults for all users/).waitFor();
    assert(adminWrites.length === 0, 'Global rules must wait for review');
    await globalReview.getByRole('button', { name: 'Save changes (3)' }).click();
    await tab.locator('.toast-success').getByText(/Saved 3 policy/).waitFor();
    assert(adminWrites.length === 1 && adminWrites[0].length === 3, 'Global group must be one atomic changes array');
    for (const item of adminWrites[0]) {
      assert(item.expectedRevision.startsWith(`rev-*-${item.tool}-`) && item.mode === 'auto' && item.onTimeout === 'deny', 'Global rule did not use the observed revision and safe default');
      assert(item.syncHumanTimeoutSeconds === 25 && item.asyncHumanTimeoutSeconds === (item.tool === 'read_file' ? 600 : null), 'Keeping one group duration overwrote an explicit value');
    }

    // The review includes final deadlines even when only the mode changed.
    const globalEdit = tool => tab.getByRole('button', { name: 'Edit Global · ' + tool }).click();
    const globalStage = async (tool, value) => {
      await globalEdit(tool);
      await mode.selectOption(value);
      await stage.click();
    };
    await globalStage('write_file', 'ask');
    await globalEdit('list_directory');
    await mode.selectOption('ask');
    await editor.locator('[name="asyncHumanTimeoutSeconds"]').fill('3600');
    await stage.click();
    await dock.getByRole('button', { name: 'Review changes (2)' }).click();
    await globalReview.locator('[data-review-tool="write_file"]').getByText(/Sync 90 s \(Instance default\).*Async 1800 s \(Instance default\).*No execution on expiry/).waitFor();
    await globalReview.locator('[data-review-tool="list_directory"]').getByText(/Sync 90 s \(Instance default\).*Async 3600 s \(Global default\).*No execution on expiry/).waitFor();
    approvalDefaults.syncHumanTimeoutSeconds = 75;
    await tab.evaluate(() => window.emitA1SSE('policies', { scope: 'global' }));
    await globalReview.getByText(/Related tool policies changed/).waitFor();
    assert(await globalReview.getByRole('button', { name: 'Save changes (2)' }).isDisabled(), 'Changing instance defaults left old review enabled');
    await globalReview.getByRole('button', { name: 'Keep editing' }).click();
    await dock.getByRole('button', { name: 'Discard changes' }).click();
    await globalStage('write_file', 'allow');
    await globalStage('read_file', '');
    await dock.getByRole('button', { name: 'Review changes (2)' }).click();
    await globalReview.locator('[data-review-tool="read_file"]').getByText('Allow · default').waitFor();
    await globalReview.locator('[data-review-tool="write_file"]').getByText('Allow', { exact: true }).waitFor();
    await globalReview.getByRole('button', { name: 'Keep editing' }).click();
    await dock.getByRole('button', { name: 'Discard changes' }).click();
    await group('files');
    await mode.selectOption('ask');
    await stage.click();
    await dock.getByRole('button', { name: 'Review changes (3)' }).click();
    assert(await globalReview.getByText(/Sync 75 s \(Instance default\).*No execution on expiry/).count() === 3, 'Group review lost a final inherited deadline');
    assert(adminWrites.length === 1, 'An unconfirmed global draft was submitted');
    await globalReview.getByRole('button', { name: 'Keep editing' }).click();
    await dock.getByRole('button', { name: 'Discard changes' }).click();

    // Check both axes with the normal 7-device, 15-tool catalog and a long device ID.
    fullCatalog = true;
    const longId = 'long-workstation-name-suffix-09';
    for (const id of [longId, 'pc2', 'pc3', 'pc4', 'pc5']) {
      devicesList.push({ ...devicesList[0], id, generation: 'generation-' + id });
    }
    const geometry = () => tab.evaluate(() => {
      const position = el => {
        const { x, y } = el.getBoundingClientRect();
        return { x: Math.round(x), y: Math.round(y) };
      };
      const visible = selector => [...document.querySelectorAll(selector)].filter(el => el.getClientRects().length);
      return {
        heading: position(document.querySelector('.page-heading h1')),
        navigation: position(document.querySelector('.policy-navigation .view-toggle')),
        searches: visible('.policy-workspace input[type="search"]').map(position).sort((a, b) => a.x - b.x),
        filters: visible('.policy-conditions .filter-chip:last-child, .policy-filter-picker').map(position),
        matrix: position(document.querySelector('.policy-matrix')),
      };
    });
    const assertFits = async () => {
      const fits = await tab.evaluate(() => [...document.querySelectorAll(
        '.policy-navigation, .policy-conditions, .policy-toolbar, .policy-table, .policy-matrix, .policy-group-bar, .policy-actions',
      )].every(el => el.scrollWidth <= el.clientWidth + 1));
      assert(fits, 'Policy controls or table overflowed');
    };
    for (const colorScheme of ['light', 'dark']) {
      await tab.emulateMedia({ colorScheme });
      for (const [width, height] of [[1366, 768], [390, 844]]) {
        await tab.setViewportSize({ width, height });
        await tab.goto(origin + '/policies');
        const devices = tab.getByRole('searchbox', { name: 'Filter devices' });
        await devices.waitFor();
        assert(await tab.locator('html').getAttribute('data-theme') === colorScheme, 'Wrong system appearance');
        const initial = await geometry();
        await assertFits();
        await devices.fill('does-not-match');
        await tab.getByText('No matching devices').waitFor();
        await tab.getByRole('button', { name: 'Clear search' }).click();
        await devices.fill('pc25');
        await viewPc25.press('Enter');
        await deviceCell('read_file').waitFor();
        const first = await deviceCell('read_file').locator('.policy-effective-value').boundingBox();
        assert(first.y + first.height < height - 56, 'First effective rule fell below the fold');
        assert(await tab.locator('[data-policy-tool]').count() === 15, 'Missing tool');
        await assertFits();
        const detail = await geometry();
        if (width === 1366) {
          assert(JSON.stringify(detail.heading) === JSON.stringify(initial.heading) &&
            JSON.stringify(detail.navigation) === JSON.stringify(initial.navigation),
            'Opening a split view moved the heading or navigation');
          assert(detail.searches.length === 2 && detail.searches[0].x === initial.searches[0].x &&
            detail.searches.every(search => search.y === initial.searches[0].y) &&
            detail.matrix.y === initial.matrix.y && detail.searches[1].x === detail.matrix.x,
            'Split searches or tool matrix are misaligned');
        } else {
          assert(JSON.stringify(detail) === JSON.stringify(initial),
            'Opening a device moved shared controls ' + JSON.stringify({ initial, detail }));
        }
        await stageMode('read_file', 'deny');
        await dock.waitFor();
        assert(JSON.stringify(await geometry()) === JSON.stringify(detail), 'Staging a draft moved shared controls');
        await dock.getByRole('button', { name: 'Discard changes' }).click();
        const viewport = tab.locator('.policy-workspace [data-page-scroll]');
        const storedTop = await viewport.evaluate((el, top) => {
          el.scrollTop = top;
          return el.scrollTop;
        }, width === 1366 ? 160 : 0);
        await tab.getByRole('button', { name: 'Read-only overview' }).click();
        const overview = tab.getByRole('dialog', { name: 'Read-only overview' });
        await overview.waitFor();
        assert(await overview.locator('tbody td').count() === 7 * 15, 'Incomplete read-only overview');
        assert(!await overview.locator('select, input, td button').count(), 'Overview exposed editable cells');
        await overview.getByRole('button', { name: 'read_file' }).click();
        await comparison.waitFor();
        assert(await chooser.inputValue() === 'read_file', 'Overview opened another tool');
        await tab.getByRole('button', { name: 'By device' }).click();
        await deviceCell('read_file').waitFor();
        if (width === 1366) {
          const restoredTop = await viewport.evaluate(el => el.scrollTop);
          assert(storedTop > 0 && restoredTop === storedTop, `Switching views changed device scroll from ${storedTop} to ${restoredTop}`);
          await tab.getByRole('button', { name: 'Compare by tool' }).click();
          await chooser.waitFor();
          await tab.getByRole('button', { name: 'By device' }).click();
          await deviceCell('read_file').waitFor();
          assert(await viewport.evaluate(el => el.scrollTop) === storedTop, 'Tool switch reset device scroll position');
          await toolFilter.fill('e');
          assert(await viewport.evaluate(el => el.scrollTop) === 0, 'Tool search did not reset scroll position');
        }
        await toolFilter.fill('run_com');
        assert(!await tab.locator('.policy-batch').count(), 'Subset search exposed batch editing');
        await tab.getByRole('button', { name: 'Compare by tool' }).click();
        await comparison.waitFor();
        assert(await chooser.inputValue() === 'run_command', 'Unique partial match selected a different tool');
        await assertFits();
        assert(JSON.stringify(await geometry()) === JSON.stringify(initial), 'Switching to comparison moved shared controls');
        await devices.fill('long-workstation');
        await comparison.getByRole('button', { name: 'View policies for ' + longId, exact: true }).click();
        await tab.locator('[data-policy-tool="run_command"]').waitFor();
        await assertFits();
        await tab.getByRole('button', { name: 'Compare this tool' }).click();
        await comparison.waitFor();
        assert(await devices.inputValue() === 'long-workstation', 'Returning lost comparison filters');
        await tab.getByRole('button', { name: 'By device' }).click();
        await deviceCell('run_command').waitFor();
        assert(await toolFilter.inputValue() === 'run_com', 'Returning from comparison reset the original search');
        await backToList.click();
        await tab.locator('.policy-devices').waitFor();
        assert(await devices.inputValue() === 'pc25', 'Returning lost the device filter');
        await tab.getByRole('button', { name: 'Show all devices' }).click();
        assert(await tab.locator('.policy-devices tbody tr').count() === 7, 'Show all did not clear device scope');
        await tab.goto(origin + '/admin/policies');
        const fileGroup = tab.locator('[data-policy-group="files"]');
        await fileGroup.getByText('Set 7 tools').waitFor();
        await assertFits();
        const header = await fileGroup.locator('.policy-group').boundingBox();
        assert(header.height <= 48, 'Batch header expanded on mobile');
        await fileGroup.locator('.policy-group-toggle').click();
        await fileGroup.getByText('Set 7 tools').waitFor();
        await toolFilter.fill('read_file');
        assert(!await fileGroup.locator('.policy-batch').count(), 'Filtered global group remained editable');
      }
    }
    return 'Single-device batch, model review, deadline changes, drift and both policy axes passed at 1366 and 390 in light and dark';
  } finally {
    await tab.close();
  }
}
