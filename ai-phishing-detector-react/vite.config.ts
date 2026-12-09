import path from 'path';
import { request } from 'node:https';
import { defineConfig, loadEnv, type Connect, type Plugin } from 'vite';
import { GEMINI_MODEL } from './services/geminiModel';

function geminiProxy(apiKey: string | undefined): Plugin {
  const middleware: Connect.NextHandleFunction = (req, res, next) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    if (!url.pathname.startsWith('/api/gemini/')) return next();

    const route = url.pathname.slice('/api/gemini'.length);
    const modelRoute = `/v1beta/models/${GEMINI_MODEL}`;
    const streaming = route === `${modelRoute}:streamGenerateContent`;
    if (route !== `${modelRoute}:generateContent` && !streaming) {
      res.writeHead(404).end();
      return;
    }
    if (req.method !== 'POST' || (req.headers['sec-fetch-site'] && req.headers['sec-fetch-site'] !== 'same-origin')) {
      res.writeHead(403).end();
      return;
    }
    if (!apiKey) {
      res.writeHead(503, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'Set GEMINI_API_KEY in .env.local and restart Vite.' } }));
      return;
    }

    const upstream = new URL(route, 'https://generativelanguage.googleapis.com');
    if (streaming) upstream.searchParams.set('alt', 'sse');
    const proxy = request(upstream, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-goog-api-key': apiKey },
      timeout: 60_000,
    }, (response) => {
      res.writeHead(response.statusCode ?? 502, {
        'content-type': response.headers['content-type'] ?? 'application/json',
      });
      response.pipe(res);
    });
    proxy.on('timeout', () => proxy.destroy(new Error('Gemini request timed out')));
    proxy.on('error', () => {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      res.writeHead(502, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'Unable to connect to Gemini.' } }));
    });
    res.on('close', () => proxy.destroy());
    req.pipe(proxy);
  };

  return {
    name: 'gemini-proxy',
    configureServer(server) {
      server.middlewares.use(middleware);
    },
    configurePreviewServer(server) {
      server.middlewares.use(middleware);
    },
  };
}

export default defineConfig(({ mode }) => {
    const env = loadEnv(mode, '.', '');
    return {
      plugins: [geminiProxy(env.GEMINI_API_KEY)],
      resolve: {
        alias: {
          '@': path.resolve(__dirname, '.'),
        }
      }
    };
});
