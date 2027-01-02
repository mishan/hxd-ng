/**
 * Device tokens: a client that stays logged in without its password
 * (docs/hotline-ng.md §6.1), through what only the binary does, a
 * restart on the same store and an operator's sign-out beside it.
 */

import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';

import { fleet } from './harness/client.mjs';
import { hxdCommand, startServer } from './harness/server.mjs';

/** Where a client keeps its token: here, for as long as the test. */
const keeper = () => ({
  token: null,
  get() {
    return this.token;
  },
  set(token) {
    this.token = token;
  },
});

describe('device tokens', () => {
  let server;
  const crew = fleet(() => server);

  before(async () => {
    server = await startServer({ accounts: { alice: 'name = "Alice"\npassword = "pw"\n[access]\nread_chat = true\n' } });
  });
  after(async () => {
    await crew.closeAll();
    await server?.stop();
  });

  const login = (deviceToken, password) => crew.connect({ login: 'alice', password, deviceToken });

  test('one outlives a restart of the server, and is good for nothing once logged out', async () => {
    const kept = keeper();
    const alice = await login(kept, 'pw');
    const { token } = kept;
    assert.ok(token, 'the login was given a token');

    const mark = alice.mark();
    await server.restart();
    // Its session went with the server, so its reconnect is a login.
    await alice.waitForState('online', { since: mark, timeout: 20_000 });
    const { data } = alice.log.findLast((r) => r.kind === 'req' && r.name === 'login');
    assert.ok('device_token' in data && !('password' in data), JSON.stringify(Object.keys(data)));
    assert.equal(kept.token, token);

    await alice.conn.logout();
    assert.equal(kept.token, null);
    kept.token = token;
    const { error } = await crew.refused({ login: 'alice', deviceToken: kept });
    assert.match(error.message, /Enter your password/);
    assert.equal(kept.token, null);
  });

  test('an operator signs out every device, and their tokens with them', async () => {
    const phone = keeper();
    const desk = keeper();
    const clients = [await login(phone, 'pw'), await login(desk, 'pw')];
    assert.notEqual(phone.token, desk.token);
    const { token } = desk;

    const r = hxdCommand(server, ['account', 'signout', 'alice']);
    assert.equal(r.status, 0, r.stderr);
    for (const c of clients) {
      await c.waitFor('signed_out', () => true);
      await c.waitForHook('onEnded');
    }
    assert.deepEqual([phone.token, desk.token], [null, null]);

    desk.token = token;
    const { error } = await crew.refused({ login: 'alice', deviceToken: desk });
    assert.match(error.message, /Enter your password/);
  });
});
