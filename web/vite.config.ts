import { execFile } from 'node:child_process';
import type { ServerResponse } from 'node:http';
import { promisify } from 'node:util';
import { defineConfig, loadEnv } from 'vite';
import type { Plugin, UserConfig } from 'vite';

const run = promisify(execFile);
const loopback = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const secretClaim = /^\/api\/(?:device-secrets|token-secrets)(?:\/|$)/;

type ChromeTab = { targetId: string; url: string };
type ConsoleReply = { status: number; payload: unknown; contentType: string };

async function cdp<T>(...args: string[]): Promise<T> {
  const { stdout } = await run('cdp', args, { timeout: 9000, maxBuffer: 8 * 1024 * 1024 });
  return JSON.parse(stdout) as T;
}

// This function runs inside the signed-in Chrome tab.
async function fetchFromConsole(origin: string, path: string, locale: string): Promise<ConsoleReply> {
  if (location.origin !== origin) throw new Error('The Console tab changed');
  const response = await fetch(path, {
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    headers: { 'Accept': 'application/json', 'Accept-Language': locale },
    signal: AbortSignal.timeout(7000),
  });
  if (response.status === 401) throw new Error('The online Console needs a signed-in session');
  const contentType = response.headers.get('content-type') ?? '';
  if (!/^application\/(?:json|problem\+json)(?:\s*;|$)/i.test(contentType)) {
    throw new Error('Unexpected online Console response');
  }
  return { status: response.status, payload: await response.json(), contentType };
}

async function readConsole(origin: string, path: string, locale: string) {
  const tabs = await cdp<ChromeTab[]>('tabs', origin);
  const source = tabs.find(tab => tab.url === origin || tab.url.startsWith(origin + '/'));
  if (!source) throw new Error('No signed-in Console tab');

  const args = [origin, path, locale].map(value => JSON.stringify(value)).join(', ');
  return cdp<ConsoleReply>('eval', source.targetId, `(${fetchFromConsole.toString()})(${args})`, '--timeout', '8000');
}

function send(res: ServerResponse, status: number, payload: unknown, contentType: string) {
  res.writeHead(status, { 'Content-Type': contentType, 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(payload));
}

function problem(res: ServerResponse, status: number, code: string, title?: string) {
  return send(res, status, { type: `urn:rmcp:problem:${code}`, status, code, title }, 'application/problem+json; charset=utf-8');
}

function consolePreview(origin: string): Plugin {
  return {
    name: 'remote-mcp-console-preview',
    configureServer(server) {
      const port = server.config.server.port ?? 5173;
      const hosts = new Set([`localhost:${port}`, `127.0.0.1:${port}`, `[::1]:${port}`]);
      server.middlewares.use(async (req, res, next) => {
        const url = new URL(req.url ?? '/', 'http://localhost');
        const appWrite = req.method !== 'GET' && req.method !== 'HEAD' && req.headers.accept?.includes('application/json');
        if (!url.pathname.startsWith('/api/') && !appWrite) return next();

        const host = req.headers.host ?? '';
        const fetchSite = req.headers['sec-fetch-site'];
        if (!loopback.has(req.socket.remoteAddress ?? '') || !hosts.has(host) ||
            (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') ||
            (req.headers.origin && req.headers.origin !== 'http://' + host)) {
          return problem(res, 403, 'forbidden_origin');
        }

        const chinese = req.headers['accept-language']?.startsWith('zh') ?? false;
        let pathname: string;
        try {
          pathname = decodeURIComponent(url.pathname).replace(/\/{2,}/g, '/');
        } catch {
          return problem(res, 400, 'invalid_request');
        }
        if (secretClaim.test(pathname)) return problem(res, 403, 'local_dev_secret_unavailable');
        if (req.method !== 'GET') {
          return problem(res, 405, 'local_dev_read_only',
            chinese ? '本地预览只读取线上数据。' : 'The local preview reads live data.');
        }
        if (pathname === '/api/events') {
          res.writeHead(204, { 'Cache-Control': 'no-store' });
          return res.end();
        }

        try {
          const { status, payload, contentType } = await readConsole(origin, url.pathname + url.search, chinese ? 'zh-CN' : 'en');
          send(res, status, payload, contentType);
        } catch {
          problem(res, 503, 'local_dev_session_unavailable',
            chinese ? '请在 Chrome 保持线上 Console 已登录，然后刷新。' : 'Keep the online Console signed in in Chrome and refresh.');
        }
      });
    },
  };
}

const config = {
  resolve: { tsconfigPaths: true },
  html: { cspNonce: 'CONSOLE_CSP_NONCE' },
  css: { transformer: 'lightningcss' },
  build: {
    cssMinify: 'lightningcss',
    modulePreload: { polyfill: false },
    license: { fileName: 'licenses.md' },
    rolldownOptions: {
      checks: { moduleLevelDirective: false },
      output: {
        codeSplitting: {
          groups: [
            {
              name: 'vendor-react',
              test: /[\\/]node_modules[\\/](?:react|react-dom|scheduler)[\\/]/,
              priority: 30,
            },
            {
              name: 'vendor-router',
              test: /[\\/]node_modules[\\/]react-router[\\/]/,
              priority: 20,
            },
            {
              name: 'vendor-query',
              test: /[\\/]node_modules[\\/]@tanstack[\\/](?:query-core|react-query)[\\/]/,
              priority: 15,
            },
            {
              name: 'vendor-ui',
              test: /[\\/]node_modules[\\/](?:@radix-ui|@floating-ui)[\\/]/,
              priority: 10,
            },
          ],
        },
      },
    },
  },
} satisfies UserConfig;

export default defineConfig(({ command, mode, isPreview }) => {
  if (command !== 'serve' || isPreview || process.env.REMOTE_MCP_PREVIEW !== '1') return config;

  const { REMOTE_MCP_DEV_CONSOLE_ORIGIN } = loadEnv(mode, process.cwd(), 'REMOTE_MCP_DEV_');
  if (!REMOTE_MCP_DEV_CONSOLE_ORIGIN) throw new Error('Set REMOTE_MCP_DEV_CONSOLE_ORIGIN for read-only preview');
  const target = URL.parse(REMOTE_MCP_DEV_CONSOLE_ORIGIN);
  if (!target || (target.protocol !== 'http:' && target.protocol !== 'https:') || target.href !== target.origin + '/') {
    throw new Error('REMOTE_MCP_DEV_CONSOLE_ORIGIN must be an HTTP(S) origin');
  }

  return {
    ...config,
    define: { 'import.meta.env.VITE_CONSOLE_READ_ONLY_PREVIEW': 'true' },
    server: { host: '127.0.0.1', port: 5173, strictPort: true, cors: false },
    plugins: [consolePreview(target.origin)],
  };
});
