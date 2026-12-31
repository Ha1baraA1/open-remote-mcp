import assert from 'node:assert/strict';
import { test } from 'node:test';
import { resolveConfig } from 'vite';

test('only an explicit development opt-in activates the signed-in read-only preview', async () => {
  const original: Record<string, string | undefined> = {
    REMOTE_MCP_DEV_CONSOLE_ORIGIN: process.env.REMOTE_MCP_DEV_CONSOLE_ORIGIN,
    REMOTE_MCP_PREVIEW: process.env.REMOTE_MCP_PREVIEW,
  };
  const config = () => resolveConfig({ logLevel: 'silent' }, 'serve');
  try {
    process.env.REMOTE_MCP_DEV_CONSOLE_ORIGIN = 'https://example.test';
    delete process.env.REMOTE_MCP_PREVIEW;
    const normal = await config();
    assert.equal(normal.define?.['import.meta.env.VITE_CONSOLE_READ_ONLY_PREVIEW'], undefined);
    assert.equal(normal.plugins.some(plugin => plugin.name === 'remote-mcp-console-preview'), false);

    process.env.REMOTE_MCP_PREVIEW = '1';
    const preview = await config();
    assert.equal(preview.define?.['import.meta.env.VITE_CONSOLE_READ_ONLY_PREVIEW'], 'true');
    assert.ok(preview.plugins.some(plugin => plugin.name === 'remote-mcp-console-preview'));
    assert.equal(preview.server.host, '127.0.0.1');
  } finally {
    for (const name of ['REMOTE_MCP_DEV_CONSOLE_ORIGIN', 'REMOTE_MCP_PREVIEW']) {
      if (original[name] === undefined) delete process.env[name];
      else process.env[name] = original[name];
    }
  }
});
