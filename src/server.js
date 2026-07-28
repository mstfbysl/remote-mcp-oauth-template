/**
 * Express app for the remote MCP server.
 *
 * Wires together:
 *   - OAuth 2.1 endpoints (discovery, registration, authorize, token)
 *   - Auth-app bridge endpoints (preflight, complete, deny)
 *   - Streamable HTTP MCP endpoint at POST /mcp (Bearer-auth required)
 *
 * The MCP tool registration itself lives in src/tools.js so this file stays
 * focused on transport + auth plumbing.
 */

import express from 'express';
import cors from 'cors';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';

import {
  issuerUrl,
  authAppUrl,
  registerClient,
  getClient,
  createAuthCode,
  consumeAuthCode,
  createMcpSession,
  peekMcpSession,
  consumeMcpSession,
  buildCallbackUrl,
  tokenLifetimeSeconds,
  requireBearer,
  OAuthError,
} from './oauth.js';
import { verifyJwtWithBackend } from './auth.js';

const env = (key, fallback = '') => process.env[key] || fallback;

/**
 * Build the Express app.
 *
 * @param {(server: McpServer) => void} registerTools
 *   Callback that registers MCP tools on a fresh McpServer instance.
 */
export function createApp(registerTools) {
  const app = express();
  app.disable('x-powered-by');

  // -------------------------------------------------------------------------
  // CORS
  // -------------------------------------------------------------------------
  const allowed = env(
    'ALLOWED_ORIGINS',
    'https://claude.ai,https://*.anthropic.com,https://*.claude.ai,http://localhost:3000'
  )
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const originRegexes = allowed.map(toOriginMatcher);

  const corsMw = cors({
    origin(origin, cb) {
      if (!origin) return cb(null, true); // non-browser / same-origin
      const ok = originRegexes.some((re) => re.test(origin));
      cb(null, ok);
    },
    credentials: false,
    exposedHeaders: ['WWW-Authenticate', 'Mcp-Session-Id'],
    allowedHeaders: ['Content-Type', 'Authorization', 'Mcp-Session-Id'],
  });
  app.use(corsMw);

  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: false, limit: '256kb' }));

  // -------------------------------------------------------------------------
  // Health
  // -------------------------------------------------------------------------
  app.get('/healthz', (_req, res) => res.json({ ok: true }));

  // -------------------------------------------------------------------------
  // OAuth 2.1 discovery (RFC 8414 + RFC 9728)
  // -------------------------------------------------------------------------
  app.get('/.well-known/oauth-protected-resource', (_req, res) => {
    const issuer = issuerUrl();
    res.json({
      resource: `${issuer}/mcp`,
      authorization_servers: [issuer],
      bearer_methods_supported: ['header'],
    });
  });

  app.get('/.well-known/oauth-authorization-server', (_req, res) => {
    const issuer = issuerUrl();
    res.json({
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      registration_endpoint: `${issuer}/oauth/register`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      scopes_supported: ['mcp'],
    });
  });

  // -------------------------------------------------------------------------
  // Dynamic client registration (RFC 7591)
  // -------------------------------------------------------------------------
  app.post('/oauth/register', (req, res) => {
    try {
      const reg = registerClient(req.body || {});
      res.status(201).json(reg);
    } catch (err) {
      if (err instanceof OAuthError) {
        return res.status(err.status).json(err.toJSON());
      }
      console.error('[oauth] register error:', err);
      res.status(500).json({ error: 'server_error' });
    }
  });

  // -------------------------------------------------------------------------
  // Authorization endpoint
  //
  //   GET /oauth/authorize -> validate the client's params, park them as an
  //   mcp_session, redirect the browser to the auth app for login + consent.
  // -------------------------------------------------------------------------
  app.get('/oauth/authorize', (req, res) => {
    const params = parseAuthorizeParams(req.query);
    const validation = validateAuthorize(params);
    if (validation.error) {
      return res.status(400).type('text/plain').send(validation.error);
    }

    const { id } = createMcpSession({
      clientId: params.clientId,
      redirectUri: params.redirectUri,
      codeChallenge: params.codeChallenge,
      codeChallengeMethod: params.codeChallengeMethod,
      scope: params.scope,
      state: params.state,
    });

    const target = new URL(`${authAppUrl()}/oauth/authorize`);
    target.searchParams.set('mcp_session', id);
    res.redirect(302, target.toString());
  });

  // -------------------------------------------------------------------------
  // Auth-app preflight
  //
  // The auth app's /oauth/authorize page calls this to render the consent
  // screen ("Claude (claude.ai) wants to access your data").
  // Read-only — does not consume the session.
  // -------------------------------------------------------------------------
  app.get('/oauth/preflight', (req, res) => {
    const id = str(req.query.mcp_session);
    if (!id) return res.status(400).json({ error: 'invalid_request' });

    const session = peekMcpSession(id);
    if (!session) return res.status(404).json({ error: 'session_not_found' });

    const client = getClient(session.clientId);
    let clientOrigin = null;
    try {
      clientOrigin = new URL(session.redirectUri).origin;
    } catch {
      clientOrigin = null;
    }

    res.json({
      client_name: client?.client_name || 'MCP client',
      client_origin: clientOrigin,
      scopes: session.scope ? session.scope.split(/\s+/).filter(Boolean) : [],
      expires_in_ms: Math.max(0, session.expiresAt - Date.now()),
    });
  });

  // -------------------------------------------------------------------------
  // Auth-app complete (Approve)
  //
  // The auth app POSTs the user's JWT here after they approve. We re-verify
  // the JWT against the backend, mint an auth code, and return the URL the
  // browser should navigate to (the client's redirect_uri with ?code=...).
  // -------------------------------------------------------------------------
  app.post('/oauth/complete', async (req, res) => {
    try {
      const id = str(req.body?.mcp_session);
      const jwt = str(req.body?.jwt);
      if (!id || !jwt) {
        return res.status(400).json({ error: 'invalid_request' });
      }

      const session = consumeMcpSession(id);
      if (!session) {
        return res.status(404).json({ error: 'session_not_found' });
      }

      const verified = await verifyJwtWithBackend(jwt);
      if (!verified.ok) {
        return res.status(401).json({
          error: 'invalid_jwt',
          error_description: verified.message,
        });
      }

      const code = createAuthCode({
        clientId: session.clientId,
        redirectUri: session.redirectUri,
        codeChallenge: session.codeChallenge,
        jwt,
      });

      const redirect_url = buildCallbackUrl(session.redirectUri, {
        code,
        state: session.state,
      });

      res.json({ redirect_url });
    } catch (err) {
      console.error('[oauth] complete error:', err);
      res.status(500).json({ error: 'server_error' });
    }
  });

  // -------------------------------------------------------------------------
  // Auth-app deny
  //
  // The auth app POSTs here when the user clicks Deny on the consent screen.
  // We return the client's redirect_uri with ?error=access_denied.
  // -------------------------------------------------------------------------
  app.post('/oauth/deny', (req, res) => {
    const id = str(req.body?.mcp_session);
    if (!id) return res.status(400).json({ error: 'invalid_request' });

    const session = consumeMcpSession(id);
    if (!session) return res.status(404).json({ error: 'session_not_found' });

    const redirect_url = buildCallbackUrl(session.redirectUri, {
      error: 'access_denied',
      error_description: 'User denied authorization',
      state: session.state,
    });

    res.json({ redirect_url });
  });

  // -------------------------------------------------------------------------
  // Token endpoint
  // -------------------------------------------------------------------------
  app.post('/oauth/token', (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.set('Pragma', 'no-cache');
    try {
      const {
        grant_type: grantType,
        code,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_verifier: codeVerifier,
      } = req.body || {};

      if (grantType !== 'authorization_code') {
        throw new OAuthError('unsupported_grant_type', 'Only authorization_code is supported');
      }
      if (!code || !clientId || !redirectUri) {
        throw new OAuthError('invalid_request', 'Missing code, client_id or redirect_uri');
      }
      if (!getClient(clientId)) {
        throw new OAuthError('invalid_client', 'Unknown client_id');
      }

      const { jwt } = consumeAuthCode({ code, clientId, redirectUri, codeVerifier });

      // We hand the backend JWT back as the OAuth access token.
      // expires_in mirrors the JWT's own exp claim when present.
      res.json({
        access_token: jwt,
        token_type: 'Bearer',
        expires_in: tokenLifetimeSeconds(jwt),
        scope: 'mcp',
      });
    } catch (err) {
      if (err instanceof OAuthError) {
        return res.status(err.status).json(err.toJSON());
      }
      console.error('[oauth] token error:', err);
      res.status(500).json({ error: 'server_error' });
    }
  });

  // -------------------------------------------------------------------------
  // MCP Streamable HTTP transport (Bearer-auth required)
  // -------------------------------------------------------------------------
  const handleMcp = async (req, res) => {
    // Stateless mode: build a fresh server + transport for every request.
    // Tools are stateless, so there's nothing to share across requests.
    const mcp = new McpServer(
      { name: 'remote-mcp-oauth-template', version: '1.0.0' },
      { capabilities: { tools: {} } }
    );
    registerTools(mcp);

    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined, // stateless
    });

    res.on('close', () => {
      transport.close().catch(() => {});
      mcp.close().catch(() => {});
    });

    try {
      await mcp.connect(transport);

      // Expose the JWT to tool handlers via extra.authInfo.
      req.auth = {
        token: req.jwt,
        clientId: 'remote-mcp-oauth-template',
        scopes: ['mcp'],
      };

      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      console.error('[mcp] handler error:', err);
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: '2.0',
          error: { code: -32603, message: 'Internal MCP error' },
          id: null,
        });
      }
    }
  };

  app.post('/mcp', requireBearer, handleMcp);
  app.get('/mcp', requireBearer, handleMcp);
  app.delete('/mcp', requireBearer, handleMcp);

  // 404
  app.use((_req, res) => res.status(404).json({ error: 'not_found' }));

  return app;
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function parseAuthorizeParams(src = {}) {
  return {
    clientId: str(src.client_id),
    redirectUri: str(src.redirect_uri),
    state: src.state ? str(src.state) : '',
    responseType: str(src.response_type),
    codeChallenge: str(src.code_challenge),
    codeChallengeMethod: str(src.code_challenge_method),
    scope: src.scope ? str(src.scope) : '',
  };
}

function validateAuthorize(p) {
  if (!p.clientId) return { error: 'Missing client_id' };
  if (!p.redirectUri) return { error: 'Missing redirect_uri' };
  if (p.responseType !== 'code') return { error: 'response_type must be "code"' };
  if (!p.codeChallenge) return { error: 'Missing code_challenge' };
  if (p.codeChallengeMethod !== 'S256') return { error: 'code_challenge_method must be S256' };

  const client = getClient(p.clientId);
  if (!client) return { error: 'Unknown client_id' };
  if (!client.redirect_uris.includes(p.redirectUri)) {
    return { error: 'redirect_uri is not registered for this client' };
  }
  return {};
}

function str(v) {
  return typeof v === 'string' ? v : '';
}

function toOriginMatcher(pattern) {
  // Supports exact origins and a single leading "*." wildcard, e.g. https://*.anthropic.com.
  const escaped = pattern
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\\\*/g, '[^/]+');
  return new RegExp(`^${escaped}$`);
}
