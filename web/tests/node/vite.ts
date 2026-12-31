import type { TestContext } from 'node:test';
import { createServer } from 'vite';

export async function testServer(t: TestContext) {
  const vite = await createServer({
    configFile: false,
    resolve: { tsconfigPaths: true },
    logLevel: 'silent',
    server: { middlewareMode: true, watch: null, ws: false },
  });
  t.after(() => vite.close());
  return vite;
}
