#!/usr/bin/env node
/**
 * Remote MCP server entry point.
 *
 * Boots the Express app from src/server.js, registers MCP tools from
 * src/tools.js, and starts listening on PORT. Each MCP client session
 * authenticates via OAuth (browser flow) and the resulting backend JWT
 * is forwarded to the API on every tool call.
 */

import 'dotenv/config';

import { createApp } from './server.js';
import { registerTools } from './tools.js';

const port = parseInt(process.env.PORT || '4000', 10);
const app = createApp(registerTools);

app.listen(port, () => {
  const issuer = (process.env.MCP_PUBLIC_URL || `http://localhost:${port}`).replace(/\/+$/, '');
  console.error(`[mcp] listening on :${port}`);
  console.error(`[mcp] public URL: ${issuer}`);
  console.error(`[mcp] MCP endpoint: ${issuer}/mcp`);
});
