/**
 * Minimal OAuth 2.1 authorization server for a remote MCP server.
 *
 * Scope is intentionally tiny:
 *   - public clients only (no client_secret)
 *   - authorization_code grant only
 *   - PKCE S256 required
 *   - access_token === your backend's JWT (no refresh tokens, no token store)
 *   - in-memory client registry, mcp_session store, and auth-code store
 *
 * The user-facing login + consent lives in your own web app (AUTH_APP_URL).
 * The MCP server's /oauth/authorize parks the client's request as a
 * short-lived `mcp_session` and bounces the browser to your app, which calls
 * back with the user's JWT once they've approved.
 */

import crypto from 'node:crypto';

const env = (key, fallback = '') => process.env[key] || fallback;

export function issuerUrl() {
  const url = env('MCP_PUBLIC_URL', `http://localhost:${env('PORT', '4000')}`);
  return url.replace(/\/+$/, '');
}

export function apiUrl() {
  return env('BACKEND_API_URL', 'http://localhost:3000').replace(/\/+$/, '');
}

export function authAppUrl() {
  return env('AUTH_APP_URL', 'http://localhost:3000').replace(/\/+$/, '');
}

// ---------------------------------------------------------------------------
// Client registry (RFC 7591 dynamic client registration)
// ---------------------------------------------------------------------------

/** @type {Map<string, { client_id: string, redirect_uris: string[], client_name?: string, created_at: number }>} */
const clients = new Map();

export function registerClient(metadata = {}) {
  const redirectUris = Array.isArray(metadata.redirect_uris)
    ? metadata.redirect_uris.filter((u) => typeof u === 'string' && u.length > 0)
    : [];

  if (redirectUris.length === 0) {
    throw new OAuthError('invalid_redirect_uri', 'redirect_uris is required');
  }

  const clientId = `mcp-${crypto.randomBytes(12).toString('hex')}`;
  const record = {
    client_id: clientId,
    redirect_uris: redirectUris,
    client_name: typeof metadata.client_name === 'string' ? metadata.client_name : undefined,
    created_at: Date.now(),
  };
  clients.set(clientId, record);

  return {
    client_id: clientId,
    redirect_uris: redirectUris,
    client_name: record.client_name,
    token_endpoint_auth_method: 'none',
    grant_types: ['authorization_code'],
    response_types: ['code'],
  };
}

export function getClient(clientId) {
  return clients.get(clientId) || null;
}

// ---------------------------------------------------------------------------
// MCP sessions (in-flight OAuth requests waiting for user consent)
// ---------------------------------------------------------------------------

const SESSION_TTL_MS = 5 * 60 * 1000;

/**
 * @type {Map<string, {
 *   clientId: string,
 *   redirectUri: string,
 *   codeChallenge: string,
 *   codeChallengeMethod: string,
 *   scope: string,
 *   state: string,
 *   expiresAt: number,
 * }>}
 */
const mcpSessions = new Map();

export function createMcpSession(params) {
  const id = crypto.randomBytes(24).toString('base64url');
  mcpSessions.set(id, {
    ...params,
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  return { id, ttlMs: SESSION_TTL_MS };
}

/**
 * Read-only lookup. Used by /oauth/preflight to render the consent screen
 * without consuming the session.
 */
export function peekMcpSession(id) {
  const entry = mcpSessions.get(id);
  if (!entry) return null;
  if (entry.expiresAt < Date.now()) {
    mcpSessions.delete(id);
    return null;
  }
  return entry;
}

/**
 * Single-use lookup. Deletes the session before returning, so even if the
 * caller errors afterwards the session can't be replayed.
 */
export function consumeMcpSession(id) {
  const entry = mcpSessions.get(id);
  if (!entry) return null;
  mcpSessions.delete(id);
  if (entry.expiresAt < Date.now()) return null;
  return entry;
}

// ---------------------------------------------------------------------------
// Authorization codes (single-use, 60s TTL)
// ---------------------------------------------------------------------------

const CODE_TTL_MS = 60 * 1000;

/**
 * @type {Map<string, {
 *   clientId: string,
 *   redirectUri: string,
 *   codeChallenge: string,
 *   jwt: string,
 *   expiresAt: number,
 * }>}
 */
const codes = new Map();

export function createAuthCode({ clientId, redirectUri, codeChallenge, jwt }) {
  const code = crypto.randomBytes(32).toString('base64url');
  codes.set(code, {
    clientId,
    redirectUri,
    codeChallenge,
    jwt,
    expiresAt: Date.now() + CODE_TTL_MS,
  });
  return code;
}

export function consumeAuthCode({ code, clientId, redirectUri, codeVerifier }) {
  const entry = codes.get(code);
  if (!entry) {
    throw new OAuthError('invalid_grant', 'Unknown or already-used authorization code');
  }
  // Single-use, no matter what happens next.
  codes.delete(code);

  if (entry.expiresAt < Date.now()) {
    throw new OAuthError('invalid_grant', 'Authorization code expired');
  }
  if (entry.clientId !== clientId) {
    throw new OAuthError('invalid_grant', 'client_id mismatch');
  }
  if (entry.redirectUri !== redirectUri) {
    throw new OAuthError('invalid_grant', 'redirect_uri mismatch');
  }

  if (!codeVerifier || typeof codeVerifier !== 'string') {
    throw new OAuthError('invalid_grant', 'code_verifier is required');
  }
  const computed = crypto
    .createHash('sha256')
    .update(codeVerifier)
    .digest('base64url');
  if (computed !== entry.codeChallenge) {
    throw new OAuthError('invalid_grant', 'PKCE verification failed');
  }

  return { jwt: entry.jwt };
}

// Periodic sweep so the codes / sessions Maps cannot grow unbounded.
setInterval(() => {
  const now = Date.now();
  for (const [code, entry] of codes) {
    if (entry.expiresAt < now) codes.delete(code);
  }
  for (const [id, entry] of mcpSessions) {
    if (entry.expiresAt < now) mcpSessions.delete(id);
  }
}, 30_000).unref();

// ---------------------------------------------------------------------------
// Bearer middleware
// ---------------------------------------------------------------------------

export function requireBearer(req, res, next) {
  const header = req.headers.authorization || '';
  const match = /^Bearer\s+(.+)$/i.exec(header);

  if (!match) {
    const resourceMetadataUrl = `${issuerUrl()}/.well-known/oauth-protected-resource`;
    res.set(
      'WWW-Authenticate',
      `Bearer realm="mcp", resource_metadata="${resourceMetadataUrl}"`
    );
    return res.status(401).json({
      error: 'unauthorized',
      error_description: 'Missing Bearer token. Authenticate via OAuth.',
    });
  }

  req.jwt = match[1].trim();
  next();
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Build the OAuth callback URL to send the browser back to the MCP client.
 * Used by both Approve (returns code) and Deny (returns error).
 */
export function buildCallbackUrl(redirectUri, params) {
  const url = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v));
  }
  return url.toString();
}

/**
 * Best-effort read of a JWT's `exp` claim so /oauth/token can report an
 * accurate expires_in. Falls back to 30 days for opaque tokens.
 */
export function tokenLifetimeSeconds(jwt) {
  const fallback = 30 * 24 * 60 * 60;
  try {
    const payload = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'));
    if (typeof payload.exp === 'number') {
      return Math.max(1, Math.floor(payload.exp - Date.now() / 1000));
    }
  } catch {
    // Not a JWT — that's fine, any opaque bearer token works too.
  }
  return fallback;
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

export class OAuthError extends Error {
  constructor(code, description, status = 400) {
    super(description);
    this.code = code;
    this.description = description;
    this.status = status;
  }

  toJSON() {
    return { error: this.code, error_description: this.description };
  }
}
