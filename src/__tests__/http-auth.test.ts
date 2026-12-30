import { createHmac } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { startHttpServer } from '../http.js';

const secret = 'a'.repeat(32);
let server: Server | undefined;

async function listen() {
  server = await startHttpServer();
  const { address, port } = server.address() as AddressInfo;
  expect(address).toBe('127.0.0.1');
  return `http://127.0.0.1:${port}`;
}

function listTools(base: string, key?: string) {
  const message = `t=${Math.floor(Date.now() / 1000)}`;
  return fetch(`${base}/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...(key && { 'X-Gateway-S2S': `${message},v1=${createHmac('sha256', key).update(message).digest('hex')}` }),
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  });
}

describe('HTTP authentication', () => {
  beforeEach(() => {
    vi.stubEnv('MCP_HTTP_HOST', '127.0.0.1');
    vi.stubEnv('MCP_HTTP_PORT', '0');
    vi.stubEnv('AUTH_MODE', undefined);
    vi.stubEnv('CONDUIT_S2S_SECRET', secret);
    vi.stubEnv('MCP_ALLOW_INSECURE_DEV', undefined);
  });

  afterEach(async () => {
    vi.unstubAllEnvs();
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
      server = undefined;
    }
  });

  it.each([undefined, '', '   '])('refuses a missing or blank secret (%j)', async (value) => {
    vi.stubEnv('CONDUIT_S2S_SECRET', value);
    await expect(listen()).rejects.toThrow(/CONDUIT_S2S_SECRET is empty/);
  });

  it.each([undefined, '1'])('rejects placeholders with dev flag %j', async (flag) => {
    vi.stubEnv('MCP_ALLOW_INSECURE_DEV', flag);
    vi.stubEnv('CONDUIT_S2S_SECRET', ' ChangeMe ');
    await expect(listen()).rejects.toThrow(/^Refusing to start HTTP transport: CONDUIT_S2S_SECRET is a known placeholder\.$/);
  });

  it.each([undefined, '1'])('refuses a 31-character secret after trimming with dev flag %j', async (flag) => {
    vi.stubEnv('MCP_ALLOW_INSECURE_DEV', flag);
    vi.stubEnv('CONDUIT_S2S_SECRET', ` ${'a'.repeat(31)} `);
    await expect(listen()).rejects.toThrow(
      /^Refusing to start HTTP transport: CONDUIT_S2S_SECRET is shorter than 32 characters\.$/,
    );
  });

  it('starts with a 32-character secret and verifies signatures with the trimmed key', async () => {
    vi.stubEnv('CONDUIT_S2S_SECRET', ` ${secret} `);
    expect((await listTools(await listen(), secret)).status).toBe(200);
  });

  it.each(['gatway', 'ENV', ' '])('refuses unknown AUTH_MODE %j', async (mode) => {
    vi.stubEnv('AUTH_MODE', mode);
    await expect(listen()).rejects.toThrow(/AUTH_MODE must be env or gateway/);
  });

  it('allows unsigned local development only on loopback with an empty secret', async () => {
    vi.stubEnv('MCP_HTTP_HOST', '0.0.0.0');
    vi.stubEnv('MCP_ALLOW_INSECURE_DEV', '1');
    vi.stubEnv('CONDUIT_S2S_SECRET', '');
    expect((await listTools(await listen())).status).toBe(200);
  });

  it.each([undefined, '', 'env', 'gateway'])('checks signatures and keeps health open with AUTH_MODE %j', async (mode) => {
    vi.stubEnv('AUTH_MODE', mode);
    vi.stubEnv('MCP_ALLOW_INSECURE_DEV', '1');
    const base = await listen();
    const health = await fetch(`${base}/health`);
    expect(health.status).toBe(200);
    expect(await health.json()).toMatchObject({ mode: mode === 'gateway' ? 'gateway' : 'standalone' });
    expect((await listTools(base)).status).toBe(401);
    expect((await listTools(base, 'b'.repeat(32))).status).toBe(401);
    const signed = await listTools(base, secret);
    expect(signed.status).toBe(200);
    expect(await signed.json()).toMatchObject({ result: { tools: expect.any(Array) } });
  });
});
