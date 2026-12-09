/**
 * Building, configuring, starting and stopping a real `hxd`.
 *
 * This is the whole reason the suite exists. `crates/hxd/tests/` builds
 * `Core`/`ServerCtx`/`NgCtx` by hand and spawns `serve` on an ephemeral
 * port, which is the right shape for what those tests prove and leaves
 * an entire layer unobserved: `Config::load` and `check_config`,
 * `build_ctx`, `voice::build`, the ng sweeper, the pruners,
 * `FileAuth::bootstrap`, the account audit, the server key that writes
 * itself on first run. All of that is `main.rs`, and until now nothing
 * ran `main.rs`.
 *
 * So: a real binary, a real config file it parses itself, a real
 * directory it bootstraps into, real sockets.
 */

import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';

import { findBlock } from './ports.mjs';
import { toToml } from './toml.mjs';

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

/** Whether the binary serves its accounts from the core file
 *  (`HXD_E2E_STORE=1`, which `npm test` builds `hxd/store-accounts` for),
 *  where they are imported over the admin socket rather than written into
 *  a directory the server reads. */
export const STORE = process.env.HXD_E2E_STORE === '1';

function bin(name) {
  const path = join(REPO, 'target', 'release', name);
  if (!existsSync(path)) {
    // Loudly, per the house rule. A missing binary is not an absent
    // optional dependency here — it is this repo's own artifact, and
    // skipping would report green for a suite that ran nothing.
    throw new Error(
      `${path} is missing.\n` +
        `Run: cargo build --release -p hxd -p hlid\n` +
        `(\`npm test\` in e2e/ does this for you.)`,
    );
  }
  return path;
}

async function waitForDiscovery(server, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    if (server.exitCode !== null) {
      throw new Error(`hxd exited ${server.exitCode} before it listened`);
    }
    try {
      const res = await fetch(`${server.httpBase}/.well-known/hotline`);
      if (res.ok) {
        const doc = await res.json();
        // The guard, and it is not paperwork. `Config::load` answers a
        // missing file with `Ok(Config::default())` — a *runnable*
        // server on 0.0.0.0:5500 with no `[ng]` section. Get the temp
        // path wrong and you would spawn a public server squatting the
        // real Hotline port while the test times out against something
        // else entirely. A per-server nonce in the name means we only
        // ever talk to the server we started.
        if (doc.name !== server.name) {
          throw new Error(
            `${server.httpBase} answered for "${doc.name}", not "${server.name}" — ` +
              `something else is on this port`,
          );
        }
        return doc;
      }
      last = `HTTP ${res.status}`;
    } catch (e) {
      if (/answered for/.test(String(e.message))) throw e;
      last = String(e);
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`${server.httpBase} did not answer within ${timeoutMs}ms (${last})`);
}

/**
 * A server under test.
 *
 * `log()` is the point of most of this: every failure a test reports
 * carries the server's own account of the same moment, which turns
 * "waitFor(chat) timed out" into something you can read.
 */
export class Server {
  constructor(proc, dir, ports, config, name) {
    this.dir = dir;
    this.ports = ports;
    this.config = config;
    this.name = name;
    this.lines = [];
    this.attach(proc);
  }

  attach(proc) {
    this.proc = proc;
    this.exitCode = null;
    const take = (d) => {
      for (const line of String(d).split('\n')) if (line) this.lines.push(line);
      // A ring, not an ever-growing string: a file's worth of tests on a
      // debug-traced server produces a lot of log, and only the tail
      // ever helps.
      if (this.lines.length > 400) this.lines.splice(0, this.lines.length - 400);
    };
    proc.stdout.on('data', take);
    proc.stderr.on('data', take);
    proc.on('exit', (code) => (this.exitCode = code));
  }

  /** Stop the process and start it again on the same directory, config
   *  and ports, as an operator's restart would: what it kept is what is
   *  on disk. */
  async restart() {
    if (this.exitCode === null) {
      this.proc.kill();
      await new Promise((r) => this.proc.once('exit', r));
    }
    this.attach(launch(this.dir));
    await waitForDiscovery(this, 15_000);
  }

  get httpBase() {
    return `http://127.0.0.1:${this.ports.ng}`;
  }

  get wsUrl() {
    return `ws://127.0.0.1:${this.ports.ng}/ng`;
  }

  /** Everything the server has said lately, indented for an assertion
   *  message. */
  log() {
    const tail = this.lines.slice(-30).map((l) => `    ${l}`);
    if (this.exitCode !== null) tail.push(`    (hxd has exited: ${this.exitCode})`);
    return tail.join('\n') || '    (the server said nothing)';
  }

  async discovery() {
    const res = await fetch(`${this.httpBase}/.well-known/hotline`);
    return res.json();
  }

  /** Make an account the way an operator would: on the files, its file
   *  written into the accounts directory the server bootstrapped for
   *  itself, picked up on the next login, since `FileAuth` reads the
   *  directory rather than caching it; on the store, the same file
   *  imported with `hxd account import`, over the server's socket. */
  account(login, toml) {
    if (!STORE) {
      writeFileSync(join(this.dir, 'accounts', `${login}.toml`), toml);
      return;
    }
    const file = join(this.dir, 'import', `${login}.toml`);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, toml);
    const r = hxdCommand(this, ['account', 'import', file]);
    if (r.status !== 0) throw new Error(`hxd account import ${login}: ${r.stderr}`);
  }

  /** How to get this exact server back, with the wire trace on. The two
   *  traces line up: `HXD_DEBUG=proto`'s format matches gtkhx's, and the
   *  client's own trace is in every failure message. */
  repro(file) {
    return `HXD_E2E_PORT_BASE=${this.ports.base} HXD_E2E_DEBUG=1 node --test ${file ?? 'e2e/'}`;
  }

  async stop() {
    if (this.exitCode === null) {
      this.proc.kill();
      await new Promise((r) => this.proc.once('exit', r));
    }
    rmSync(this.dir, { recursive: true, force: true });
  }
}

/** The config every test starts from: no optional feature turned on at
 *  all, so a test that wants one says so and a test that doesn't gets a
 *  build whose `caps` are honestly empty. */
function baseConfig(ports, name) {
  return {
    server: {
      bind: `127.0.0.1:${ports.legacy}`,
      name,
      version: 254,
      login_timeout: 10,
      // CI runs the suite once with a person's devices one user.
      coalesce: process.env.HXD_E2E_COALESCE === '1',
    },
    paths: { accounts: 'accounts' },
    ng: {
      bind: `127.0.0.1:${ports.ng}`,
      // The default is 2, and it is right for a deployment. It is wrong
      // for a suite where every client in a file is a different person
      // on 127.0.0.1: the cap is enforced by *eviction*, oldest first
      // (`roster.rs`), so a third detached session silently ends the
      // first and the test that owned it fails with `session_expired`
      // pointing at resume rather than at the cap. Raised here, and one
      // file lowers it back to 2 to assert the eviction on purpose.
      max_detached_per_addr: 64,
    },
    // Off, for the same reason: loopback is exempt from the per-address
    // limits but not from these, which are a session's and an account's
    // (`[limits]`), and one account posting all of a file's news, or
    // logging in and resuming as often as a file does, or one client
    // driven as fast as a script drives it, is not a flood.
    limits: {
      ng_requests: 0,
      news_posts: 0,
      reconnect_seconds: 0,
    },
  };
}

function materialize({ config, ports, name, guest, beforehand = {} }) {
  const merged = { ...baseConfig(ports, name) };
  for (const [section, body] of Object.entries(config)) {
    merged[section] = body === undefined ? undefined : { ...(merged[section] ?? {}), ...body };
  }
  // The core file named, as a server on the store requires: the file the
  // sections resolve it to without one, the inbox's, else history's, else
  // news's, else `hxd-ng.db` beside the accounts.
  const core = merged.inbox?.db ?? merged.history?.db ?? merged.news?.db ?? 'hxd-ng.db';
  merged.store = { path: core, ...merged.store };
  const dir = mkdtempSync(join(tmpdir(), 'hxd-e2e-'));
  // The accounts directory is deliberately left for the server to make.
  // `FileAuth::bootstrap` returns early if it already exists, so a
  // harness that helpfully creates it first produces a server with no
  // guest account — which is real behavior (an operator with an existing
  // directory does not get one silently added), and was worth an hour to
  // rediscover. `guest: false` asks for exactly that, by making the
  // directory ahead of the server: it is how `docs` says to turn guest
  // logins off, so it is worth being able to test.
  if (guest === false) mkdirSync(join(dir, 'accounts'), { recursive: true });
  // Account files there before the first start, as an existing server's
  // are, which also means no guest is made.
  for (const [login, toml] of Object.entries(beforehand)) {
    mkdirSync(join(dir, 'accounts'), { recursive: true });
    writeFileSync(join(dir, 'accounts', `${login}.toml`), toml);
  }
  writeFileSync(join(dir, 'hxd-ng.toml'), toToml(merged));
  // `merged.server.name` is what the readiness check compares against,
  // which is why a test is free to override it: the guard's job is to
  // notice we are talking to *the server whose config we just wrote*,
  // and the name the accident produces — plain `hxd-ng`, from
  // `Config::default()` — is not any of these.
  return { dir, merged };
}

function launch(dir) {
  // An absolute `--config`, always. A path `hxd` cannot find is not an
  // error to it: `Config::load` treats `NotFound` as "use the defaults",
  // and the defaults are a real server on a real port.
  return spawn(bin('hxd'), ['--config', join(dir, 'hxd-ng.toml')], {
    cwd: dir,
    stdio: 'pipe',
    env: process.env.HXD_E2E_DEBUG ? { ...process.env, HXD_DEBUG: 'proto' } : process.env,
  });
}

/**
 * Start a server and wait until it answers as itself.
 *
 * `config` is merged one section deep over {@link baseConfig}, so
 * `{ ng: { grace: 1 } }` keeps the bind address and `{ media: {} }` adds
 * a whole section. A section set to `undefined` is removed, which is how
 * a test asks for a server without one.
 *
 * `accounts` are made once the server is up ([`Server#account`]), so
 * first-run bootstrap and an operator's account are exercised together;
 * `beforehand` are account files there before the first start, as an
 * existing server's are.
 */
export async function startServer({ config = {}, accounts = {}, guest = true, beforehand = {} } = {}) {
  let lastError;
  for (let attempt = 0; attempt < 4; attempt++) {
    const ports = await findBlock();
    const nonce = `hxd-e2e-${randomUUID().slice(0, 8)}`;
    const resolvedConfig = typeof config === 'function' ? config(ports) : config;
    const { dir, merged } = materialize({ config: resolvedConfig, ports, name: nonce, guest, beforehand });
    const server = new Server(launch(dir), dir, ports, merged, merged.server.name);
    try {
      await waitForDiscovery(server, 15_000);
      // After the server has bootstrapped its own directory, never
      // before. `FileAuth` reads the directory per login rather than
      // caching it, so an account written now is live for the next one.
      for (const [login, toml] of Object.entries(accounts)) server.account(login, toml);
      return server;
    } catch (e) {
      lastError = new Error(`${e.message}\n${server.log()}`);
      const lost = server.lines.some((l) => /Address already in use/.test(l));
      await server.stop();
      // Losing the port race is the one failure worth another roll.
      // Anything else — a config the server refused, a panic — is the
      // answer, and retrying would only bury it.
      if (!lost) throw lastError;
    }
  }
  throw lastError;
}

/**
 * Start a server that is expected *not* to start, and return what it
 * said on the way out.
 *
 * Coverage nothing else in the tree can reach: `check_config`'s
 * cross-section rules, the feature-gated section errors, and every
 * `deny_unknown_fields` refusal are reachable only by handing the binary
 * a file and watching it exit.
 */
export async function startFailing({ config = {}, guest = true } = {}) {
  const ports = await findBlock();
  const nonce = `hxd-e2e-${randomUUID().slice(0, 8)}`;
  const resolvedConfig = typeof config === 'function' ? config(ports) : config;
  const { dir } = materialize({ config: resolvedConfig, ports, name: nonce, guest });
  const proc = launch(dir);
  let output = '';
  proc.stdout.on('data', (d) => (output += d));
  proc.stderr.on('data', (d) => (output += d));
  const code = await new Promise((resolve) => {
    const timer = setTimeout(() => {
      proc.kill();
      resolve('running');
    }, 15_000);
    // 'close', not 'exit': 'exit' can come before the pipes are read, and
    // the refusal with them.
    proc.on('close', (c) => {
      clearTimeout(timer);
      resolve(c);
    });
  });
  rmSync(dir, { recursive: true, force: true });
  if (code === 'running') {
    throw new Error(`expected hxd to refuse this config, but it started:\n${output}`);
  }
  return { code, output };
}

/** Run one of `hxd`'s own subcommands against a server's config file,
 *  the way an operator would beside the running process. Answers the
 *  exit status and what it printed, since refusing is one of the things
 *  a subcommand is tested for. */
export function hxdCommand(server, args) {
  const r = spawnSync(bin('hxd'), ['--config', join(server.dir, 'hxd-ng.toml'), ...args], {
    cwd: server.dir,
    encoding: 'utf8',
  });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

/** Run `hlid` with its own `$HLID_HOME`, so nothing lands in the home
 *  directory of whoever ran the suite — `hlid init` and every file flag
 *  fall back to `~/.hlid`, and a test that wrote there would quietly
 *  become the default for that person's own commands. */
export function hlid(cwd, args) {
  const r = spawnSync(bin('hlid'), args, {
    cwd,
    env: { ...process.env, HLID_HOME: cwd },
    encoding: 'utf8',
  });
  if (r.status !== 0) {
    throw new Error(`hlid ${args.join(' ')} failed (exit ${r.status}):\n${r.stderr}`);
  }
  return r.stdout;
}
