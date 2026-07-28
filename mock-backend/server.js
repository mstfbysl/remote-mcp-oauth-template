#!/usr/bin/env node
/**
 * Mock backend + auth app for the remote MCP server template.
 *
 * Zero dependencies (node:http + node:crypto). Plays the two roles your real
 * stack plays in production:
 *
 *   1. Backend API — issues HS256 JWTs and serves demo data:
 *        POST /api/auth/login   { email, password } -> { token }
 *        GET  /api/auth/me      (Bearer)            -> user profile
 *        GET  /api/notes        (Bearer)            -> user's notes
 *        POST /api/notes        (Bearer)            -> create a note
 *
 *   2. Auth app — the login + consent page the MCP server redirects to:
 *        GET  /oauth/authorize?mcp_session=...      -> HTML page that calls
 *        the MCP server's /oauth/preflight, then /oauth/complete or
 *        /oauth/deny, and finally redirects the browser back to the client.
 *
 * Demo login: demo@example.com / demo (pre-filled on the page).
 *
 * In a real deployment both roles live in your existing product: the API you
 * already run, and a small /oauth/authorize route in your web app.
 */

import http from 'node:http';
import crypto from 'node:crypto';

const PORT = parseInt(process.env.MOCK_PORT || '3000', 10);
// Where the MCP server lives — the consent page calls its bridge endpoints.
const MCP_URL = (process.env.MCP_URL || 'http://localhost:4000').replace(/\/+$/, '');
const JWT_SECRET = process.env.MOCK_JWT_SECRET || 'mock-secret-do-not-use-in-prod';
const JWT_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days

const DEMO_USER = {
  id: 1,
  email: 'demo@example.com',
  password: 'demo',
  name: 'Demo User',
};

/** @type {Array<{id: number, userId: number, title: string, content: string, createdAt: string}>} */
const notes = [
  {
    id: 1,
    userId: 1,
    title: 'Welcome',
    content: 'This note comes from the mock backend. The MCP server fetched it with your JWT.',
    createdAt: new Date().toISOString(),
  },
  {
    id: 2,
    userId: 1,
    title: 'How this works',
    content: 'access_token === backend JWT. The MCP server holds no session state at all.',
    createdAt: new Date().toISOString(),
  },
];
let nextNoteId = 3;

// ---------------------------------------------------------------------------
// Minimal HS256 JWT (sign + verify) with node:crypto
// ---------------------------------------------------------------------------

const b64url = (buf) => Buffer.from(buf).toString('base64url');

function signJwt(payload) {
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64url(
    JSON.stringify({ ...payload, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + JWT_TTL_SECONDS })
  );
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}

function verifyJwt(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (typeof payload.exp !== 'number' || payload.exp < Date.now() / 1000) return null;
    return payload;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// HTTP plumbing
// ---------------------------------------------------------------------------

const json = (res, status, body) => {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
};

const readBody = (req) =>
  new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => (data += c));
    req.on('end', () => {
      try {
        resolve(JSON.parse(data || '{}'));
      } catch {
        resolve({});
      }
    });
  });

function bearerUser(req) {
  const match = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
  if (!match) return null;
  const payload = verifyJwt(match[1].trim());
  if (!payload || payload.sub !== DEMO_USER.id) return null;
  return DEMO_USER;
}

// ---------------------------------------------------------------------------
// Consent page (served at /oauth/authorize?mcp_session=...)
// ---------------------------------------------------------------------------

const consentPage = (mcpSession) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in — Mock Backend</title>
<style>
  body { font-family: system-ui, sans-serif; background: #f4f4f5; margin: 0;
         display: grid; place-items: center; min-height: 100vh; }
  .card { background: #fff; border-radius: 12px; padding: 32px; width: 340px;
          box-shadow: 0 4px 16px rgba(0,0,0,.08); }
  h1 { font-size: 18px; margin: 0 0 4px; }
  p  { color: #555; font-size: 14px; margin: 8px 0; }
  .client { background: #f0f7ff; border: 1px solid #cce0ff; border-radius: 8px;
            padding: 10px 12px; font-size: 13px; margin: 14px 0; }
  label { display: block; font-size: 13px; margin: 12px 0 4px; color: #333; }
  input { width: 100%; box-sizing: border-box; padding: 8px 10px; font-size: 14px;
          border: 1px solid #ccc; border-radius: 6px; }
  .row { display: flex; gap: 10px; margin-top: 20px; }
  button { flex: 1; padding: 10px 0; font-size: 14px; border-radius: 6px;
           border: 1px solid transparent; cursor: pointer; }
  .approve { background: #1a7f37; color: #fff; }
  .deny { background: #fff; color: #333; border-color: #ccc; }
  .err { color: #b91c1c; font-size: 13px; min-height: 18px; margin-top: 10px; }
  .hint { font-size: 12px; color: #888; margin-top: 14px; }
</style>
</head>
<body>
<div class="card">
  <h1>Mock Backend</h1>
  <p>An application is requesting access to your account.</p>
  <div class="client" id="client">Loading request…</div>
  <label for="email">Email</label>
  <input id="email" type="email" value="demo@example.com">
  <label for="password">Password</label>
  <input id="password" type="password" value="demo">
  <div class="row">
    <button class="deny" id="deny">Deny</button>
    <button class="approve" id="approve">Approve</button>
  </div>
  <div class="err" id="err"></div>
  <div class="hint">Demo credentials are pre-filled. This page is the piece you
  re-implement inside your own web app.</div>
</div>
<script>
  const MCP_URL = ${JSON.stringify(MCP_URL)};
  const SESSION = ${JSON.stringify(mcpSession)};
  const err = (m) => { document.getElementById('err').textContent = m; };

  fetch(MCP_URL + '/oauth/preflight?mcp_session=' + encodeURIComponent(SESSION))
    .then((r) => r.ok ? r.json() : Promise.reject(new Error('session expired — retry from your MCP client')))
    .then((meta) => {
      document.getElementById('client').textContent =
        (meta.client_name || 'MCP client') +
        (meta.client_origin ? ' (' + meta.client_origin + ')' : '') +
        ' wants to access your data' +
        (meta.scopes && meta.scopes.length ? ' — scopes: ' + meta.scopes.join(', ') : '');
    })
    .catch((e) => err(e.message));

  document.getElementById('approve').onclick = async () => {
    err('');
    try {
      const login = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: document.getElementById('email').value,
          password: document.getElementById('password').value,
        }),
      });
      if (!login.ok) throw new Error('Invalid credentials (hint: demo@example.com / demo)');
      const { token } = await login.json();

      const complete = await fetch(MCP_URL + '/oauth/complete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mcp_session: SESSION, jwt: token }),
      });
      if (!complete.ok) throw new Error('OAuth session invalid or expired — retry from your MCP client');
      const { redirect_url } = await complete.json();
      window.location.assign(redirect_url);
    } catch (e) {
      err(e.message);
    }
  };

  document.getElementById('deny').onclick = async () => {
    err('');
    try {
      const deny = await fetch(MCP_URL + '/oauth/deny', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mcp_session: SESSION }),
      });
      if (!deny.ok) throw new Error('OAuth session invalid or expired');
      const { redirect_url } = await deny.json();
      window.location.assign(redirect_url);
    } catch (e) {
      err(e.message);
    }
  };
</script>
</body>
</html>`;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);

  // Auth app: login + consent page
  if (req.method === 'GET' && url.pathname === '/oauth/authorize') {
    const session = url.searchParams.get('mcp_session') || '';
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(consentPage(session));
    return;
  }

  // Backend API: login
  if (req.method === 'POST' && url.pathname === '/api/auth/login') {
    const { email, password } = await readBody(req);
    if (email !== DEMO_USER.email || password !== DEMO_USER.password) {
      return json(res, 401, { message: 'Invalid email or password' });
    }
    return json(res, 200, { token: signJwt({ sub: DEMO_USER.id, email: DEMO_USER.email }) });
  }

  // Backend API: current user (also used by the MCP server to verify JWTs)
  if (req.method === 'GET' && url.pathname === '/api/auth/me') {
    const user = bearerUser(req);
    if (!user) return json(res, 401, { message: 'Invalid or expired token' });
    return json(res, 200, { user: { id: user.id, email: user.email, name: user.name } });
  }

  // Backend API: notes
  if (url.pathname === '/api/notes') {
    const user = bearerUser(req);
    if (!user) return json(res, 401, { message: 'Invalid or expired token' });

    if (req.method === 'GET') {
      return json(res, 200, { notes: notes.filter((n) => n.userId === user.id) });
    }
    if (req.method === 'POST') {
      const { title, content } = await readBody(req);
      if (!title || typeof title !== 'string') {
        return json(res, 400, { message: 'title is required' });
      }
      const note = {
        id: nextNoteId++,
        userId: user.id,
        title,
        content: typeof content === 'string' ? content : '',
        createdAt: new Date().toISOString(),
      };
      notes.push(note);
      return json(res, 201, { note });
    }
  }

  json(res, 404, { message: 'Not found' });
});

server.listen(PORT, () => {
  console.error(`[mock-backend] listening on :${PORT}`);
  console.error(`[mock-backend] consent page: http://localhost:${PORT}/oauth/authorize`);
  console.error(`[mock-backend] demo login:   ${DEMO_USER.email} / ${DEMO_USER.password}`);
});
