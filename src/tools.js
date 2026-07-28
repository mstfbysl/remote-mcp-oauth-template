/**
 * MCP tool registrations.
 *
 * Each tool is a thin wrapper around a single backend endpoint. The shared
 * `apiCall` helper takes care of:
 *   - pulling the per-user JWT from `extra.authInfo.token`
 *   - calling apiFetch with the right method + body
 *   - returning the response as MCP text content (or an MCP error)
 *
 * The three demo tools below talk to the bundled mock backend
 * (mock-backend/server.js). Replace them with tools for your own API —
 * adding a new tool is ~5 lines: pick a name, declare the input schema,
 * and call `apiCall` with method + path.
 */

import { z } from 'zod';
import { apiFetch } from './auth.js';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const text = (s) => ({ content: [{ type: 'text', text: s }] });

const error = (msg) => ({
  isError: true,
  content: [{ type: 'text', text: msg }],
});

/**
 * Calls the backend API and returns an MCP tool result.
 *
 * @param {object} extra - The MCP tool handler's `extra` arg (carries authInfo).
 * @param {string} method - HTTP method.
 * @param {string} path - Path (with any params already interpolated).
 * @param {object} [body] - Optional JSON body.
 */
async function apiCall(extra, method, path, body) {
  const jwt = extra?.authInfo?.token;
  if (!jwt) return error('Not authenticated. OAuth flow did not complete.');

  const init = { method };
  if (body !== undefined) init.body = JSON.stringify(body);

  const res = await apiFetch(jwt, path, init);
  const raw = await res.text();
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    payload = { raw };
  }

  if (!res.ok) {
    const detail = payload?.message || payload?.error || raw || 'unknown error';
    return error(`Backend API error (HTTP ${res.status}): ${detail}`);
  }
  return text(JSON.stringify(payload, null, 2));
}

// ---------------------------------------------------------------------------
// Tool registry — demo tools against the mock backend
// ---------------------------------------------------------------------------

export function registerTools(mcp) {
  mcp.registerTool(
    'whoami',
    {
      title: 'Current user',
      description:
        'Return the profile of the authenticated user (GET /api/auth/me). ' +
        'Useful to confirm the OAuth flow completed and see who is logged in.',
      inputSchema: {},
    },
    (_args, extra) => apiCall(extra, 'GET', '/api/auth/me')
  );

  mcp.registerTool(
    'list_notes',
    {
      title: 'List notes',
      description:
        "List the authenticated user's notes (GET /api/notes). " +
        'Each note has id, title, content, and createdAt.',
      inputSchema: {},
    },
    (_args, extra) => apiCall(extra, 'GET', '/api/notes')
  );

  mcp.registerTool(
    'create_note',
    {
      title: 'Create a note',
      description: 'Create a note for the authenticated user (POST /api/notes).',
      inputSchema: {
        title: z.string().min(1).max(200).describe('Note title'),
        content: z.string().max(5000).optional().describe('Note body (optional)'),
      },
    },
    ({ title, content }, extra) =>
      apiCall(extra, 'POST', '/api/notes', { title, ...(content ? { content } : {}) })
  );
}
