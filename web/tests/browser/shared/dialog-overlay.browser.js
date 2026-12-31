// Serve the Console with Vite and run with playwright-cli run-code --filename=tests/browser/shared/dialog-overlay.browser.js.
async page => {
  const origin = new URL(page.url()).origin;
  const authScope = 'a'.repeat(43);
  const devices = [
    {
      id: 'win-box', generation: 'g1', description: 'Windows workstation', platform: 'windows-amd64',
      workspace: 'C:\\work', shell: 'pwsh', enabled: true, online: true, mcpVisible: true,
      hasContext: false, redactionMode: 'off', canRead: true, canEdit: true, canQueue: true,
      requiresOnline: false, configStatus: 'applied', offlineSince: null,
      hostEnv: { hostname: 'WIN-BOX', osUser: 'alice', instanceId: 'i-1' },
      agent: { version: 'v1.2.0', os: 'windows', arch: 'amd64', variant: 'standard', canUpdate: true },
    },
  ];
  const session = {
    authScope, userId: 'admin-1', username: 'admin', displayName: 'Admin', role: 'admin',
    authMode: 'proxy_header', authMethod: 'proxy_header', hasPassword: false, canLogout: false,
    devices, pendingApprovalCount: 1, sudoUntil: null,
  };
  const rotations = [];
  const creations = [];

  function check(cond, msg) {
    if (!cond) throw new Error(msg);
  }

  const tab = await page.context().newPage();
  tab.setDefaultTimeout(4500);
  try {
    await tab.setViewportSize({ width: 1280, height: 800 });
    await tab.addInitScript(() => {
      localStorage.setItem('remote-mcp.locale', 'en');
      localStorage.setItem('remote-mcp.devices.view', 'cards');
      Object.defineProperty(navigator, 'clipboard', { value: { writeText: async () => {} } });
      window.EventSource = class extends EventTarget {
        static CLOSED = 2;
        readyState = 1;
        close() { this.readyState = 2; }
      };
    });
    await tab.route('**/api/**', async route => {
      const req = route.request();
      const { pathname } = new URL(req.url());
      if (pathname === '/api/session') return route.fulfill({ json: session });
      if (pathname === '/api/session/probe' || pathname === '/api/events') return route.fulfill({ status: 204 });
      if (pathname === '/api/devices' && req.method() === 'GET') {
        return route.fulfill({ json: { devices, hasGlobalContext: false, updatesConfigured: true, releaseSourceUrl: 'https://releases.example.com', installerDownloadAvailable: true } });
      }
      if (pathname === '/api/tokens' && req.method() === 'GET') return route.fulfill({ json: { tokens: [], devices: [], toolGroups: [] } });
      if (pathname === '/api/tokens' && req.method() === 'POST') {
        creations.push(req.headers()['x-console-reauth-confirm']);
        if (creations.at(-1) !== '1') {
          return route.fulfill({ status: 403, contentType: 'application/problem+json', body: JSON.stringify({ code: 'reauth_required', reauth: { mode: 'proxy_header' } }) });
        }
        return route.fulfill({ json: { secretPath: '/tokens/secret/pat-1', noticeCode: 'access_token_created' } });
      }
      if (pathname === '/api/devices/win-box/rotate-token' && req.method() === 'POST') {
        rotations.push(req.headers()['x-console-reauth-confirm']);
        return route.fulfill({ json: { secretPath: '/devices/token/dev-sec-1', noticeCode: 'token_rotated' } });
      }
      if (pathname === '/api/device-secrets/dev-sec-1/claim') {
        return route.fulfill({ json: {
          deviceId: 'win-box', token: 'rmcp_dev_secret', environment: 'REMOTE_MCP_AGENT_TOKEN=rmcp_dev_secret\n',
          config: '{\n  "workspace": "/home/CHANGE_ME/dev"\n}',
        } });
      }
      if (pathname === '/api/token-secrets/pat-1/claim') {
        return route.fulfill({ json: {
          tokenId: 't1', name: 'cli', grantId: 'g1', token: 'rmcp_pat_secret', mcpUrl: `${origin}/mcp`,
          envSnippet: "export REMOTE_MCP_TOKEN='rmcp_pat_secret'",
          curlExample: `curl -X POST "${origin}/mcp"`,
          mcpClientConfig: '{}',
        } });
      }
      if (pathname.startsWith('/api/agent/installers/')) {
        return route.fulfill({ status: 503, contentType: 'application/problem+json', body: JSON.stringify({ code: 'agent_installer_unavailable' }) });
      }
      return route.fulfill({ status: 404 });
    });

    await tab.goto(origin + '/devices');
    const moreBtn = tab.locator('#device-win-box .device-more-btn');
    await moreBtn.click();
    await tab.getByRole('button', { name: 'Rotate token', exact: true }).click();
    const rotateConfirm = tab.getByRole('alertdialog');
    await rotateConfirm.waitFor();
    await rotateConfirm.getByRole('button', { name: 'Cancel', exact: true }).click();
    await rotateConfirm.waitFor({ state: 'hidden' });
    check(!rotations.length, 'Cancelled rotation issued a write');

    await moreBtn.click();
    await tab.getByRole('button', { name: 'Rotate token', exact: true }).click();
    await rotateConfirm.getByRole('button', { name: 'Rotate token', exact: true }).click();
    await tab.waitForURL('**/devices/token/dev-sec-1');
    check(rotations.length === 1 && rotations[0] === '1', 'Rotation did not send exactly one confirmed write');

    await tab.getByRole('button', { name: 'Download Install-AgentTask.ps1' }).click();
    const installerAlert = tab.locator('.toast-dock .toast-error');
    await installerAlert.waitFor();
    check(await tab.locator('#device-token').inputValue() === 'rmcp_dev_secret', '503 installer download lost the plaintext device token');
    await installerAlert.getByRole('button', { name: 'Dismiss notification' }).click();

    // Leave blocker stays active after downloading non-secret agent.json, and releases only after copying the secret:
    await tab.getByRole('button', { name: 'Download agent.json' }).click();
    await tab.getByRole('link', { name: 'Back to Devices' }).click();
    const leaveDialog = tab.getByRole('alertdialog');
    await leaveDialog.waitFor();
    await leaveDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    await tab.locator('#copy-token').click();
    await tab.getByRole('link', { name: 'Back to Devices' }).click();
    await tab.waitForURL('**/devices');

    await tab.goto(`${origin}/tokens`);
    await tab.getByRole('button', { name: 'New token', exact: true }).first().click();
    const patModal = tab.getByRole('dialog', { name: 'Create Access Token' });
    await patModal.getByLabel('Name / Purpose').fill('my-cli');
    await patModal.getByRole('button', { name: 'Create token', exact: true }).click();
    const reauthDialog = tab.getByRole('dialog', { name: 'Verify your identity' });
    await reauthDialog.waitFor();
    await reauthDialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    await reauthDialog.waitFor({ state: 'hidden' });
    check(creations.length === 1 && creations[0] === undefined, 'Cancelling reauthentication issued a write');
    await patModal.getByRole('button', { name: 'Create token', exact: true }).click();
    await reauthDialog.getByRole('button', { name: 'Confirm', exact: true }).click();
    await tab.waitForURL('**/tokens/secret/pat-1');
    check(await tab.locator('#access-token').inputValue() === 'rmcp_pat_secret', 'Created token was not delivered');
    check(creations.length === 3 && creations[1] === undefined && creations[2] === '1', 'Expected a challenge and one confirmed creation');

    return 'Reauthentication, device token rotation and one-time secret handoff passed';
  } finally {
    await tab.close();
  }
}
