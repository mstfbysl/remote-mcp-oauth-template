/**
 * End-to-end smoke test for the delegated OAuth flow + MCP endpoint.
 *
 * Spins up:
 *   - A stub backend that handles GET /api/auth/me and /api/notes.
 *   - The MCP server (createApp from src/server.js) pointed at the stub.
 *
 * Then walks the full flow as if the auth app were calling us:
 *
 *   1. Register a Claude-like client.
 *   2. GET /oauth/authorize -> assert 302 to AUTH_APP_URL/oauth/authorize
 *      with mcp_session.
 *   3. GET /oauth/preflight -> assert metadata.
 *   4. POST /oauth/complete with a fake JWT -> assert redirect_url
 *      contains an auth code + state.
 *   5. POST /oauth/token with PKCE verifier -> assert access_token === JWT.
 *   6. Replaying /oauth/complete with the same session -> 404.
 *   7. Deny path: fresh authorize -> POST /oauth/deny -> assert
 *      redirect_url contains error=access_denied.
 *   8. MCP round-trip: POST /mcp tools/list and tools/call with the token.
 */

import http from 'node:http';
import crypto from 'node:crypto';

const FAKE_JWT = 'fake-jwt-' + crypto.randomBytes(8).toString('hex');
const REDIRECT_URI = 'https://claude.ai/api/mcp/auth_callback';

// --------------------------------------------------------------------------
// 1. Stub backend
// --------------------------------------------------------------------------
const backend = http.createServer((req, res) => {
  const authed = req.headers.authorization === `Bearer ${FAKE_JWT}`;
  if (req.method === 'GET' && req.url === '/api/auth/me') {
    if (authed) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ user: { id: 1, email: 'smoke@test' } }));
      return;
    }
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ message: 'Invalid token' }));
    return;
  }
  if (req.method === 'GET' && req.url === '/api/notes') {
    if (authed) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ notes: [{ id: 1, title: 'smoke note' }] }));
      return;
    }
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ message: 'Invalid token' }));
    return;
  }
  res.writeHead(404);
  res.end();
});
await new Promise((r) => backend.listen(0, '127.0.0.1', r));
const backendPort = backend.address().port;

// --------------------------------------------------------------------------
// 2. MCP server
// --------------------------------------------------------------------------
process.env.BACKEND_API_URL = `http://127.0.0.1:${backendPort}`;
process.env.MCP_PUBLIC_URL = `http://127.0.0.1:0`; // overridden after listen
process.env.AUTH_APP_URL = 'https://auth-app.test';
process.env.ALLOWED_ORIGINS = 'https://auth-app.test';

const { createApp } = await import('../src/server.js');
const { registerTools } = await import('../src/tools.js');
const app = createApp(registerTools);
const mcpServer = app.listen(0, '127.0.0.1');
await new Promise((r) => mcpServer.on('listening', r));
const mcpPort = mcpServer.address().port;
const MCP = `http://127.0.0.1:${mcpPort}`;
process.env.MCP_PUBLIC_URL = MCP;

let failed = 0;
const assert = (cond, msg) => {
  if (cond) {
    console.log(`  PASS  ${msg}`);
  } else {
    console.error(`  FAIL  ${msg}`);
    failed++;
  }
};
const heading = (s) => console.log(`\n${s}`);

const pkceVerifier = crypto.randomBytes(32).toString('base64url');
const pkceChallenge = crypto.createHash('sha256').update(pkceVerifier).digest('base64url');

/** POST a JSON-RPC message to /mcp and return the parsed response (JSON or SSE). */
async function mcpRpc(token, message) {
  const res = await fetch(`${MCP}/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(message),
  });
  const contentType = res.headers.get('content-type') || '';
  const raw = await res.text();
  if (contentType.includes('text/event-stream')) {
    const data = raw
      .split('\n')
      .filter((line) => line.startsWith('data:'))
      .map((line) => line.slice(5).trim())
      .pop();
    return { status: res.status, body: data ? JSON.parse(data) : null };
  }
  try {
    return { status: res.status, body: JSON.parse(raw) };
  } catch {
    return { status: res.status, body: null };
  }
}

try {
  // ----------------------------------------------------------------------
  // Register client
  // ----------------------------------------------------------------------
  heading('register');
  const reg = await fetch(`${MCP}/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: 'Claude (smoketest)',
      redirect_uris: [REDIRECT_URI],
    }),
  });
  assert(reg.status === 201, 'POST /oauth/register -> 201');
  const { client_id } = await reg.json();
  assert(typeof client_id === 'string' && client_id.startsWith('mcp-'), 'client_id returned');

  // ----------------------------------------------------------------------
  // Approve flow
  // ----------------------------------------------------------------------
  heading('approve flow');
  const authorizeUrl = new URL(`${MCP}/oauth/authorize`);
  authorizeUrl.searchParams.set('response_type', 'code');
  authorizeUrl.searchParams.set('client_id', client_id);
  authorizeUrl.searchParams.set('redirect_uri', REDIRECT_URI);
  authorizeUrl.searchParams.set('state', 'state-xyz');
  authorizeUrl.searchParams.set('code_challenge', pkceChallenge);
  authorizeUrl.searchParams.set('code_challenge_method', 'S256');
  authorizeUrl.searchParams.set('scope', 'mcp');

  const authorize = await fetch(authorizeUrl, { redirect: 'manual' });
  assert(authorize.status === 302, 'GET /oauth/authorize -> 302');
  const location = authorize.headers.get('location') || '';
  assert(location.startsWith('https://auth-app.test/oauth/authorize?'), 'redirect goes to auth app');
  const sessionId = new URL(location).searchParams.get('mcp_session');
  assert(typeof sessionId === 'string' && sessionId.length > 0, 'mcp_session present in redirect');

  const preflight = await fetch(
    `${MCP}/oauth/preflight?mcp_session=${encodeURIComponent(sessionId)}`
  );
  assert(preflight.status === 200, 'GET /oauth/preflight -> 200');
  const preflightJson = await preflight.json();
  assert(preflightJson.client_name === 'Claude (smoketest)', 'preflight returns client_name');
  assert(preflightJson.client_origin === 'https://claude.ai', 'preflight returns client origin');
  assert(preflightJson.expires_in_ms > 0, 'preflight returns ttl');

  const callback = await fetch(`${MCP}/oauth/complete`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mcp_session: sessionId, jwt: FAKE_JWT }),
  });
  assert(callback.status === 200, 'POST /oauth/complete -> 200');
  const callbackJson = await callback.json();
  const redirectUrl = new URL(callbackJson.redirect_url);
  assert(redirectUrl.origin + redirectUrl.pathname === REDIRECT_URI, 'redirect_url points at client');
  const code = redirectUrl.searchParams.get('code');
  assert(typeof code === 'string' && code.length > 0, 'redirect_url carries code');
  assert(redirectUrl.searchParams.get('state') === 'state-xyz', 'redirect_url carries state');

  // Replay protection
  const replay = await fetch(`${MCP}/oauth/complete`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mcp_session: sessionId, jwt: FAKE_JWT }),
  });
  assert(replay.status === 404, 'replay of /oauth/complete -> 404');

  // Token exchange
  const tokenForm = new URLSearchParams();
  tokenForm.set('grant_type', 'authorization_code');
  tokenForm.set('code', code);
  tokenForm.set('client_id', client_id);
  tokenForm.set('redirect_uri', REDIRECT_URI);
  tokenForm.set('code_verifier', pkceVerifier);
  const token = await fetch(`${MCP}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: tokenForm.toString(),
  });
  assert(token.status === 200, 'POST /oauth/token -> 200');
  const tokenJson = await token.json();
  assert(tokenJson.access_token === FAKE_JWT, 'access_token === supplied JWT');
  assert(tokenJson.token_type === 'Bearer', 'token_type Bearer');

  // ----------------------------------------------------------------------
  // Deny flow
  // ----------------------------------------------------------------------
  heading('deny flow');
  const authorize2 = await fetch(authorizeUrl, { redirect: 'manual' });
  const sessionId2 = new URL(authorize2.headers.get('location')).searchParams.get('mcp_session');
  assert(sessionId2 && sessionId2 !== sessionId, 'second authorize gives a fresh session');

  const deny = await fetch(`${MCP}/oauth/deny`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mcp_session: sessionId2 }),
  });
  assert(deny.status === 200, 'POST /oauth/deny -> 200');
  const denyJson = await deny.json();
  const denyUrl = new URL(denyJson.redirect_url);
  assert(denyUrl.searchParams.get('error') === 'access_denied', 'deny redirect_url carries access_denied');
  assert(denyUrl.searchParams.get('state') === 'state-xyz', 'deny redirect_url carries state');

  // ----------------------------------------------------------------------
  // Bad JWT path
  // ----------------------------------------------------------------------
  heading('bad jwt rejected');
  const authorize3 = await fetch(authorizeUrl, { redirect: 'manual' });
  const sessionId3 = new URL(authorize3.headers.get('location')).searchParams.get('mcp_session');
  const badJwt = await fetch(`${MCP}/oauth/complete`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mcp_session: sessionId3, jwt: 'not-a-real-jwt' }),
  });
  assert(badJwt.status === 401, 'bad jwt -> 401');

  // ----------------------------------------------------------------------
  // MCP round-trip with the access token
  // ----------------------------------------------------------------------
  heading('mcp endpoint');
  const noAuth = await fetch(`${MCP}/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 0, method: 'initialize', params: {} }),
  });
  assert(noAuth.status === 401, 'POST /mcp without token -> 401');
  assert(
    (noAuth.headers.get('www-authenticate') || '').includes('resource_metadata='),
    '401 carries WWW-Authenticate resource_metadata'
  );
  await noAuth.text();

  const init = await mcpRpc(FAKE_JWT, {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'smoketest', version: '0' },
    },
  });
  assert(init.status === 200, 'initialize -> 200');
  assert(init.body?.result?.serverInfo?.name === 'remote-mcp-oauth-template', 'initialize returns serverInfo');

  const list = await mcpRpc(FAKE_JWT, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  const toolNames = (list.body?.result?.tools || []).map((t) => t.name).sort();
  assert(
    JSON.stringify(toolNames) === JSON.stringify(['create_note', 'list_notes', 'whoami']),
    `tools/list returns the 3 demo tools (got: ${toolNames.join(', ') || 'none'})`
  );

  const call = await mcpRpc(FAKE_JWT, {
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'list_notes', arguments: {} },
  });
  const callText = call.body?.result?.content?.[0]?.text || '';
  assert(call.body?.result?.isError !== true, 'tools/call list_notes succeeds');
  assert(callText.includes('smoke note'), 'tools/call forwards the JWT to the backend');
} finally {
  mcpServer.close();
  backend.close();
}

console.log(`\n${failed === 0 ? 'all good' : `${failed} failure(s)`}`);
process.exit(failed === 0 ? 0 : 1);
