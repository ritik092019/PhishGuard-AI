import path from 'path';
import { request as httpRequest } from 'node:http';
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

function backendProxy(backendUrl: string): Plugin {
  const middleware: Connect.NextHandleFunction = (req, res, next) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    if (!url.pathname.startsWith('/api/dashboard') && !url.pathname.startsWith('/api/scan-file')) {
      return next();
    }

    const target = new URL(`${url.pathname}${url.search}`, backendUrl);
    const headers: Record<string, string | string[] | undefined> = { ...req.headers };
    delete headers.host;

    const proxy = httpRequest(
      target,
      { method: req.method, headers, timeout: 35_000 },
      (response) => {
        res.writeHead(response.statusCode ?? 502, response.headers);
        response.pipe(res);
      },
    );
    proxy.on('timeout', () => proxy.destroy(new Error('Backend API timed out')));
    proxy.on('error', () => {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      res.writeHead(503, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ detail: 'PhishGuard backend service is unavailable.' }));
    });
    res.on('close', () => proxy.destroy());
    req.pipe(proxy);
  };

  return {
    name: 'backend-proxy',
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
    const backendUrl = env.VITE_BACKEND_URL || 'http://127.0.0.1:5000';
    return {
      plugins: [geminiProxy(env.GEMINI_API_KEY), backendProxy(backendUrl)],
      resolve: {
        alias: {
          '@': path.resolve(__dirname, '.'),
        }
      }
    };
});
