/**
 * Accounts as an operator keeps them, on the real binary: a directory of
 * account files there before the first start, and the command line
 * beside a running server. On the store (`HXD_E2E_STORE=1`) the first
 * start imports the directory and sets it aside, and a command reaches
 * the server over its admin socket; on the files the server reads the
 * directory and a command writes into it. Either way the accounts are
 * the server's at once.
 */

import assert from 'node:assert/strict';
import { existsSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';

import { fleet } from './harness/client.mjs';
import { STORE, hxdCommand, startServer } from './harness/server.mjs';

const KIM = 'name = "Kim"\npassword = "pw-kim"\n[access]\nread_chat = true\nsend_chat = true\n';

describe('accounts', () => {
  let server;
  const crew = fleet(() => server);

  after(async () => {
    await crew.closeAll();
    await server?.stop();
  });

  test('an accounts directory there before the first start logs in, imported and set aside on the store', async () => {
    server = await startServer({ beforehand: { kim: KIM } });
    const kim = await crew.connect({ login: 'kim', password: 'pw-kim', nick: 'Kim' });
    assert.equal(kim.conn.self.nick, 'Kim');
    assert.equal(existsSync(join(server.dir, 'accounts.imported', 'kim.toml')), STORE);
    assert.equal(existsSync(join(server.dir, 'accounts', 'kim.toml')), !STORE);
  });

  test('an account the command line makes beside the running server logs in at once', async () => {
    const pw = join(server.dir, 'lee.pw');
    writeFileSync(pw, 'pw-lee\n');
    const made = hxdCommand(server, ['account', 'add', 'lee', '--password-file', pw, '--access', 'read_chat']);
    assert.equal(made.status, 0, made.stderr);
    // Shown by its name, the login, as an account that may use no other.
    const lee = await crew.connect({ login: 'lee', password: 'pw-lee', nick: 'Lee' });
    assert.equal(lee.conn.self.nick, 'lee');
    // On the store the command was answered over the server's socket.
    assert.equal(existsSync(join(server.dir, 'hxd-ng.db.admin', 'sock')), STORE);
    const shown = hxdCommand(server, ['account', 'show', 'lee']);
    assert.match(shown.stdout, /^lee\n {2}name: lee\n {2}password: set\n/);
  });
});
