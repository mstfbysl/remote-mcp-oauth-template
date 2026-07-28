/**
 * Thin authenticated client for your backend API.
 *
 * The MCP server never logs users in itself — each request is bound to the
 * JWT that came in via OAuth. We forward that JWT verbatim to the backend.
 *
 * `verifyJwtWithBackend` is used by the OAuth /oauth/complete handler to
 * confirm a JWT handed to us by the auth app is genuine and still valid
 * before we mint an auth code from it.
 */

import { apiUrl } from './oauth.js';

// The backend endpoint that returns the current user for a Bearer token.
// Point this at whatever your API uses (/api/auth/user, /me, /v1/session...).
const VERIFY_PATH = process.env.JWT_VERIFY_PATH || '/api/auth/me';

/**
 * Verify a JWT by hitting the backend's session endpoint with it. Returns
 *   { ok: true, user }  on success
 *   { ok: false, status, message } on failure
 */
export async function verifyJwtWithBackend(jwt) {
  if (typeof jwt !== 'string' || jwt.length === 0) {
    return { ok: false, status: 400, message: 'No JWT supplied' };
  }

  let res;
  try {
    res = await fetch(`${apiUrl()}${VERIFY_PATH}`, {
      headers: { Authorization: `Bearer ${jwt}` },
    });
  } catch (err) {
    return { ok: false, status: 502, message: `Backend unreachable: ${err.message}` };
  }

  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    return { ok: false, status: res.status, message: json?.message || `HTTP ${res.status}` };
  }
  return { ok: true, user: json?.data?.user || json?.user || json || null };
}

/**
 * Authenticated `fetch` against the backend API. Caller supplies the JWT.
 */
export async function apiFetch(jwt, path, init = {}) {
  const url = `${apiUrl()}${path.startsWith('/') ? path : `/${path}`}`;
  return fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init.headers || {}),
      Authorization: `Bearer ${jwt}`,
    },
  });
}
