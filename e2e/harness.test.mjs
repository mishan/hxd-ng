/** The harness's own promise: a server it returns is the one it started. */

import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';

import { startServer } from './harness/server.mjs';

// A pinned block has no other to roll to.
delete process.env.HXD_E2E_PORT_BASE;

test('a port lost to another server, which answers on it first, is rolled again', async () => {
  let other;
  const rolled = [];
  // `config` is called between the probe of the ports and the start.
  const config = (ports) => {
    rolled.push(ports.ng);
    other ??= createServer((_, res) => res.end('{"name":"another"}')).listen(ports.ng, '127.0.0.1');
    return {};
  };
  let server;
  try {
    server = await startServer({ config });
    assert.ok(rolled.length > 1, 'the first roll was lost');
    assert.equal((await server.discovery()).name, server.name);
  } finally {
    await server?.stop();
    other?.close();
  }
});
