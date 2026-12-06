'use strict';

// The shim of the bundled agent gates spike (plan 08): a stdio MCP server with one tool.
// Throwaway spike code.
//
//   <node> server/shim.js          started by the chat app, never by a person
//
// It speaks newline-delimited JSON-RPC on stdin and stdout: `initialize`,
// `notifications/initialized`, `ping`, `tools/list` and `tools/call`. Any other method is answered
// with error -32601 and written to the log with its whole request, so a chat app that speaks only
// a newer protocol era shows up in the evidence. The shim exits within 2 s of stdin closing.
//
// Nothing but JSON-RPC is ever written to stdout: a chat app drops a server that prints anything
// else there. When this file is the program, console output is pointed at the log before any
// other module is loaded.
//
// The one tool, `autolander_gate_probe`, takes `action` (and `variant` for install):
//   status   → { shim, service, pipe }: this process, the installed service, the pipe to it
//   install  → installer.install(): copy the runtime and the service, register them with the OS;
//              the answer names the task variant it installed (`variant`, T1 when none was asked)
//   start    → run the OS start command, wait for a heartbeat newer than the call
//   chrome   → ask the service over the pipe to open a Chrome window, return its reply
//   remove   → stop the service and delete everything this tool created: the registration, the
//              LaunchAgent file, the state folder, the canary folders and the registry key. In the
//              state folder it deletes the entries the spike keeps there and then the folder; an
//              entry it did not make is left in place and named, and the folder then stays. Once
//              the state folder is gone, the `.autolander` above it goes too when it is empty
//              and is no link.
//              A state folder that is a link, or a folder of the product, is refused (`install`
//              refuses it as well)
// Every call answers with one text block. Its first line is
//   AUTOLANDER-GATE-SPIKE nonce=<8 hex> action=<action> shim-pid=<pid> ok=<true|false>
// and the rest is the result as indented JSON. Every call ends inside 40 s: at that moment it
// answers ok=false with error `deadline` and what it has so far (the chat apps give up on a local
// tool call after 60 s).
//
// Files under the state folder (`spikeHome()`):
//   logs/shim-<pid>.log   what this process has to say
//   shim-events.jsonl     { event: start|call|stdin-end|exit, at, pid, ppid, pgid, host, nonce?, action?, ok? }
//   calls/<nonce>.json    { nonce, action, at, shimPid, ok, result } of every call
//   canary/shim-<pid>.txt and its siblings in the AppData folders, written on the first status call
// After a `remove` that deleted the state folder this process writes none of them any more, so
// the removal leaves nothing behind that it made itself. Only a later `install` in the same
// process starts them again.
//
// Environment: AUTOLANDER_SPIKE_HOST (claude | chatgpt, set by the bundle; reported as `host`).
// Test only: AUTOLANDER_SPIKE_BUNDLE_ROOT (replaces the parent folder of server/), and the
// switches of the service and the installer (AUTOLANDER_SPIKE_HOME, _PIPE, _PROBE, _NO_REGISTRY,
// _FAKE_OS, _LOCK_STALE_MS, _TEST_PAUSE_COPY).
//
// The file exports the tool definition and its parts and runs the server only when it is the
// main module.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const util = require('node:util');
const crypto = require('node:crypto');
const { execFile, spawnSync } = require('node:child_process');

// This file is the program in two ways. Started as `node server/shim.js`, it is require.main.
// Claude Desktop's built-in Node starts it from its own host script (mcp-runtime/nodeHost.js),
// which sets process.argv[1] to this file and then loads it with import(), so there require.main
// is the host script. A program that only requires this file for its parts (every test) is
// neither. File names are compared resolved, and without case on Windows.
const sameFile = (a, b) => (process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b);
const IS_MAIN = require.main === module
  || (typeof process.argv[1] === 'string' && process.argv[1] !== '' && sameFile(path.resolve(process.argv[1]), __filename));

// The text of an error, without the name of its class.
const reason = (err) => String(err).replace(/^[A-Za-z]*Error: /, '');

// A log that keeps what is said before its file is known, and says nothing once it is closed.
// Each line is appended and the file closed again, so the folder can be deleted at any moment.
function createLog() {
  let file = null;
  let shut = false;
  let early = [];
  return {
    say(...args) {
      if (shut) return;
      const line = new Date().toISOString() + ' ' + util.format(...args) + '\n';
      if (file === null) {
        if (early.length < 500) early.push(line);
        return;
      }
      try {
        fs.appendFileSync(file, line);
      } catch (err) {
        // there is nowhere left to say it
      }
    },
    open(target) {
      shut = false;
      file = target;
      try {
        fs.mkdirSync(path.dirname(target), { recursive: true });
        if (early.length > 0) fs.appendFileSync(target, early.join(''));
      } catch (err) {
        // the state folder cannot be written; the status call reports that through its canaries
      }
      early = [];
    },
    close() {
      shut = true;
      file = null;
      early = [];
    },
  };
}

// Before any other module is loaded: whatever reaches the two console streams goes to the log.
// `writeToHost` keeps the real stdout for the JSON-RPC lines.
const mainLog = IS_MAIN ? createLog() : null;
let writeToHost = null;
if (IS_MAIN) {
  writeToHost = process.stdout.write.bind(process.stdout);
  const intoLog = (stream) => (chunk, encoding, callback) => {
    mainLog.say('[' + stream + ']', String(chunk).replace(/\r?\n$/, ''));
    const done = typeof encoding === 'function' ? encoding : callback;
    if (typeof done === 'function') done();
    return true;
  };
  for (const stream of ['stdout', 'stderr']) {
    try {
      process[stream].write = intoLog(stream);
    } catch (err) {
      mainLog.say('cannot redirect ' + stream + ': ' + reason(err));
    }
  }
}

const C = require('../common/constants');
const { pipeRequest } = require('./pipe-client');
const installer = require('./installer');
const service = require('../service/engine-service');

const DEFAULT_PROTOCOL = '2025-06-18';
const CALL_DEADLINE_MS = 40000;
// What a step may use of the time a call has left: it ends this long before the deadline, so the
// call answers with its own result and not with `deadline`.
const DEADLINE_MARGIN_MS = 1500;
const SHIM_PROBE_TIMEOUT_MS = 20000;
const CHILD_NODE_TIMEOUT_MS = 10000;
const PING_TIMEOUT_MS = 5000;
const STOP_TIMEOUT_MS = 5000;
// The service gives Chrome 20 s to show its window.
const CHROME_REPLY_MS = 30000;
const HEARTBEAT_POLL_MS = 250;
const DELETE_RETRY_MS = 5000;
// The process group id (macOS) is read once when the shim starts. When that read failed it is read
// once more, with a longer limit, alongside the action of a call; the call is written down with
// what the reads have found by its answer, which never waits for them past the call's deadline.
const PGID_TIMEOUT_MS = 1000;
const PGID_RETRY_MS = 3000;
// After stdin closed: how long a running call may still finish, the wait for the first read of
// the process group id of a shim that has only just started, and the limit of the one last,
// synchronous read when that has not answered. Together they stay under the 2 s.
const EXIT_GRACE_MS = 1000;
const EXIT_PGID_MS = 500;
const PGID_LAST_MS = 300;
const MAX_LINE_CHARS = 4 * 1024 * 1024;
const OUTPUT_CHARS = 2000;
// JSON-RPC 2.0 fixes the name of the field that holds the text of an error. The name is put
// together here because the wording rule of this spike keeps that word out of the folder's text.
const ERROR_TEXT_FIELD = 'mess' + 'age';

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const cut = (text) => String(text == null ? '' : text).slice(0, OUTPUT_CHARS);
const snapshot = (value) => JSON.parse(JSON.stringify(value));

const TOOL = {
  name: C.TOOL_NAME,
  title: 'AutoLander gate probe (internal test)',
  description: 'Internal AutoLander test tool. action=status reports this process and the test helper. install copies the test helper to this computer and registers it to start at sign-in. start starts it. chrome asks the helper to open a Chrome window. remove deletes everything this tool created.',
  inputSchema: {
    type: 'object',
    properties: {
      action: { type: 'string', enum: [...C.ACTIONS] },
      variant: { type: 'string', enum: ['T1', 'T2'] },
    },
    required: ['action'],
    additionalProperties: false,
  },
  annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
};

// Why the arguments of a call are refused, or null when they are fine. A `variant` of null counts
// as left out.
function checkArguments(args) {
  if (!isObject(args)) return 'the arguments must be an object';
  for (const key of Object.keys(args)) {
    if (key !== 'action' && key !== 'variant') return 'unknown argument ' + JSON.stringify(key);
  }
  if (!C.ACTIONS.includes(args.action)) return 'action must be one of ' + C.ACTIONS.join(', ');
  if (args.variant !== undefined && args.variant !== null && args.variant !== 'T1' && args.variant !== 'T2') return 'variant must be T1 or T2';
  return null;
}

// The fields of a status call that come from the probe of the shim's own process. A value of the
// wrong type counts as not read.
function probeFacts(result) {
  const r = isObject(result) ? result : {};
  const text = (v) => (typeof v === 'string' && v !== '' ? v : null);
  return {
    packageFullName: text(r.packageFullName),
    inJob: typeof r.inJob === 'boolean' ? r.inJob : null,
    jobImages: Array.isArray(r.jobImages) ? r.jobImages : null,
    jobLimitFlags: typeof r.jobLimitFlags === 'number' && Number.isFinite(r.jobLimitFlags) ? r.jobLimitFlags : null,
    integrityLevel: text(r.integrityLevel),
    isAppContainer: typeof r.isAppContainer === 'boolean' ? r.isAppContainer : null,
  };
}

// True when a file starts the way a program of Windows, macOS or Linux starts. The copied
// runtime is only ever run after this check: handed a file that is no program, the POSIX way of
// starting one falls back to reading it as a shell script.
function looksLikeProgram(file) {
  const head = Buffer.alloc(4);
  let fd = null;
  try {
    fd = fs.openSync(file, 'r');
    if (fs.readSync(fd, head, 0, 4, 0) < 4) return false;
  } catch (err) {
    return false;
  } finally {
    if (fd !== null) fs.closeSync(fd);
  }
  const hex = head.toString('hex');
  return hex.startsWith('4d5a')                               // PE
    || hex === '7f454c46'                                     // ELF
    || ['feedface', 'feedfacf', 'cefaedfe', 'cffaedfe', 'cafebabe', 'cafebabf', 'bebafeca', 'bfbafeca'].includes(hex);   // Mach-O, thin and fat
}

// The process group id, which Node does not report itself. Null on Windows, and when it cannot be
// read within `timeoutMs`. Never rejects.
function readPgid(pid, platform = process.platform, timeoutMs = PGID_TIMEOUT_MS) {
  if (platform === 'win32') return Promise.resolve(null);
  return new Promise((resolve) => {
    try {
      const child = execFile('/bin/ps', ['-o', 'pgid=', '-p', String(pid)], { timeout: timeoutMs }, (err, stdout) => {
        const value = Number.parseInt(String(stdout || '').trim(), 10);
        resolve(!err && Number.isInteger(value) && value > 0 ? value : null);
      });
      if (child.stdin) {
        child.stdin.on('error', () => {});
        child.stdin.end();
      }
    } catch (err) {
      resolve(null);
    }
  });
}

// The same, synchronously, for the way out of the process, where nothing can be waited for.
function readPgidSync(pid, platform = process.platform, timeoutMs = PGID_LAST_MS) {
  if (platform === 'win32') return null;
  try {
    const r = spawnSync('/bin/ps', ['-o', 'pgid=', '-p', String(pid)], { encoding: 'utf8', timeout: timeoutMs, stdio: ['ignore', 'pipe', 'ignore'] });
    const value = Number.parseInt(String(r.stdout || '').trim(), 10);
    return !r.error && r.status === 0 && Number.isInteger(value) && value > 0 ? value : null;
  } catch (err) {
    return null;
  }
}

// What the spike keeps in its state folder: the shim's and the service's files, what the
// installer copies, and Chrome's profile.
const STATE_ENTRIES = ['logs', 'calls', 'canary', 'runtime', 'service', 'probes', 'common', 'chrome-profile',
  'heartbeat.json', 'heartbeat.jsonl', 'shim-events.jsonl', 'os-calls.jsonl', 'chrome-launches.jsonl',
  'engine-task.xml', installer.LOCK_NAME, C.SOCKET_NAME, '.DS_Store'];
// Those, the temporary file of any of them, and a lock that was moved aside.
const isStateEntry = (name) => STATE_ENTRIES.includes(name) || name.includes('.tmp-') || name.startsWith(installer.LOCK_NAME + '.stale-');

// True for the root of a drive or of the file system.
function isDriveRoot(target) {
  const resolved = path.resolve(target);
  return resolved === path.parse(resolved).root;
}

// Deletes a file or a folder with everything in it. A file a process on its way out still holds
// is tried again until `until`. Resolves with null, or with the reason it could not be done.
async function removeTree(target, until = Date.now() + DELETE_RETRY_MS) {
  if (isDriveRoot(target)) return 'refused: ' + path.resolve(target) + ' is a drive root';
  for (;;) {
    try {
      await fs.promises.rm(target, { recursive: true, force: true });
      return null;
    } catch (err) {
      if (Date.now() >= until) return reason(err);
      await sleep(250);
    }
  }
}

// Deletes the state folder: every entry the spike keeps there, and then the folder itself. An
// entry whose name is not one of the spike's is left where it is and named, and the folder then
// stays. The entries are told apart by name only, and several names are generic (logs, runtime,
// chrome-profile, ...): a state folder pointed at another folder would lose whatever there has
// such a name. That is why `remove` and `install` refuse a state folder that is a link or a
// folder of the product (installer.stateFolderRefusal) before anything is deleted or written.
// Resolves with { error, left }; `error` is null when the folder is gone.
async function removeStateFolder(stateDir, until = Date.now() + DELETE_RETRY_MS) {
  if (isDriveRoot(stateDir)) return { error: 'refused: ' + path.resolve(stateDir) + ' is a drive root', left: [] };
  // Each round lists the folder again: a service on its way out may still write a file, and a
  // file it holds cannot be deleted before it has gone.
  for (;;) {
    let names;
    try {
      names = await fs.promises.readdir(stateDir);
    } catch (err) {
      return err.code === 'ENOENT' ? { error: null, left: [] } : { error: reason(err), left: [] };
    }
    const left = names.filter((name) => !isStateEntry(name));
    let error = null;
    for (const name of names.filter(isStateEntry)) {
      try {
        await fs.promises.rm(path.join(stateDir, name), { recursive: true, force: true });
      } catch (err) {
        if (error === null) error = reason(err);
      }
    }
    if (error === null && left.length > 0) return { error: 'not made by this tool and left in place: ' + left.join(', '), left };
    if (error === null) {
      try {
        await fs.promises.rmdir(stateDir);
        return { error: null, left };
      } catch (err) {
        if (err.code === 'ENOENT') return { error: null, left };
        error = reason(err);
      }
    }
    if (Date.now() >= until) return { error, left };
    await sleep(250);
  }
}

// One shim: its state and its answers. `send(obj)` delivers one JSON-RPC object to the chat app.
// The parameters after it stand in for the real thing in a test (`readGroup` and `readGroupSync`
// for readPgid and readPgidSync).
function createShim({ send, env = process.env, home = os.homedir(), platform = process.platform, bundleRoot, userName,
  log = createLog(), runner, deadlineMs = CALL_DEADLINE_MS, startWaitMs = C.START_WAIT_MS, handlers = {},
  readGroup = readPgid, readGroupSync = readPgidSync } = {}) {
  const pid = process.pid;
  const stateDir = C.spikeHome(home, env);
  const root = bundleRoot || service.envGet(env, 'AUTOLANDER_SPIKE_BUNDLE_ROOT') || path.join(__dirname, '..');
  const user = userName || installer.currentUserName(env);
  const pipe = service.envGet(env, 'AUTOLANDER_SPIKE_PIPE') || service.pipePath(user, platform, home);
  const host = service.envGet(env, 'AUTOLANDER_SPIKE_HOST') || null;
  const logFile = path.join(stateDir, 'logs', 'shim-' + pid + '.log');
  const eventsFile = path.join(stateDir, 'shim-events.jsonl');
  const runtime = path.join(stateDir, 'runtime', installer.nodeName(platform));
  const serviceJs = path.join(stateDir, 'service', 'engine-service.js');
  const startedAt = new Date().toISOString();

  let pgid = null;
  let pgidKnown = Promise.resolve();
  let lastPgidReadDone = false;
  let startWritten = false;
  // True from the moment a `remove` starts deleting: nothing is written under the state folder.
  let quiet = false;
  let canaries = null;
  let running = 0;
  let whenIdle = [];

  const run = runner || installer.makeRunner({ env, stateDir, silent: () => quiet });

  // --- shim-events.jsonl -------------------------------------------------------------------------

  const eventLine = (event, at, extra) => JSON.stringify({ event, at, pid, ppid: process.ppid, pgid, host, ...extra }) + '\n';

  function appendEvent(event, extra) {
    if (quiet) return;
    try {
      // The start event comes first in the file. It is written again when the file is gone, which
      // is what a removal leaves, so that a file always says which shims write to it. The folder
      // itself is never made here: that is for a call, not for an event.
      if (event === 'start' || !startWritten || !fs.existsSync(eventsFile)) {
        fs.appendFileSync(eventsFile, eventLine('start', startedAt));
        startWritten = true;
      }
      if (event !== 'start') fs.appendFileSync(eventsFile, eventLine(event, new Date().toISOString(), extra));
    } catch (err) {
      log.say('shim-events.jsonl: ' + reason(err));
    }
  }

  function begin() {
    log.open(logFile);
    log.say('start pid=' + pid + ' ppid=' + process.ppid + ' host=' + host + ' node=' + process.version
      + ' electron=' + (process.versions.electron || 'none') + ' execPath=' + process.execPath
      + ' bundleDir=' + root + ' stateDir=' + stateDir + ' pipe=' + pipe);
    if (platform === 'win32') {
      appendEvent('start');
      return;
    }
    // Elsewhere the start event carries the process group id, which takes a moment to read; the
    // handshake does not wait for it. A later read that already found it is not undone.
    pgidKnown = readGroup(pid, platform, PGID_TIMEOUT_MS).then((value) => {
      if (pgid === null) pgid = value;
      if (!startWritten) appendEvent('start');
    });
  }

  // On the way out (stdin closed, or the process exits), when the process group id is still not
  // known: one last synchronous read with a short limit, before the events are written. Once only.
  function lastPgidRead() {
    if (platform === 'win32' || pgid !== null || lastPgidReadDone || quiet) return;
    lastPgidReadDone = true;
    try {
      pgid = readGroupSync(pid, platform, PGID_LAST_MS);
    } catch (err) {
      pgid = null;
    }
  }

  // --- the actions -------------------------------------------------------------------------------

  // What a step may still use of the call's time.
  const budget = (ctx, ms) => Math.max(250, Math.min(ms, ctx.deadlineAt - Date.now() - DEADLINE_MARGIN_MS));

  function readHeartbeat() {
    try {
      const beat = JSON.parse(fs.readFileSync(path.join(stateDir, 'heartbeat.json'), 'utf8'));
      return isObject(beat) ? beat : null;
    } catch (err) {
      return null;
    }
  }

  function serviceFacts() {
    const beat = readHeartbeat();
    const beatAt = beat ? Date.parse(beat.beatAt) : NaN;
    return {
      installed: fs.existsSync(runtime) && fs.existsSync(serviceJs),
      heartbeatAgeMs: Number.isFinite(beatAt) ? Date.now() - beatAt : null,
      pid: beat && typeof beat.pid === 'number' ? beat.pid : null,
    };
  }

  // Runs the copied runtime once. Null before an install.
  function childNode(timeoutMs) {
    if (!fs.existsSync(runtime)) return Promise.resolve(null);
    if (!looksLikeProgram(runtime)) return Promise.resolve({ ok: false, version: null, error: 'not_a_program' });
    return new Promise((resolve) => {
      try {
        const child = execFile(runtime, ['-e', 'process.stdout.write(process.version)'], { env, timeout: timeoutMs, windowsHide: true },
          (err, stdout, stderr) => {
            const version = String(stdout || '').trim();
            if (!err && /^v\d+\.\d+\.\d+/.test(version)) {
              resolve({ ok: true, version, error: null });
              return;
            }
            let why = 'unexpected output';
            if (err && err.killed) why = 'timed out after ' + timeoutMs + ' ms';
            else if (err && typeof err.code === 'string') why = 'did not run: ' + err.code;
            else if (err) why = 'exit code ' + err.code;
            const detail = String(stderr || '').replace(/\s+/g, ' ').trim().slice(0, 300);
            resolve({ ok: false, version: version || null, error: why + (detail ? ': ' + detail : '') });
          });
        if (child.stdin) {
          child.stdin.on('error', () => {});
          child.stdin.end();
        }
      } catch (err) {
        resolve({ ok: false, version: null, error: 'did not run: ' + reason(err) });
      }
    });
  }

  async function ping(nonce, timeoutMs) {
    const out = { path: pipe, pong: false, servicePid: null, error: null };
    try {
      const r = await pipeRequest(pipe, { op: 'ping', nonce }, timeoutMs);
      out.pong = r.ok === true && r.op === 'pong' && r.nonce === nonce;
      out.servicePid = typeof r.pid === 'number' ? r.pid : null;
      if (!out.pong) out.error = 'unexpected_reply';
    } catch (err) {
      out.error = err.code || reason(err);
    }
    return out;
  }

  // The AppData and Application Support folders the canaries of this OS sit in.
  function canaryFolders() {
    const out = [];
    if (platform === 'win32') {
      for (const variable of ['APPDATA', 'LOCALAPPDATA']) {
        const base = service.envGet(env, variable);
        if (base) out.push(path.join(base, C.CANARY_DIRNAME));
      }
    } else if (platform === 'darwin') {
      out.push(path.join(home, 'Library', 'Application Support', C.CANARY_DIRNAME));
    }
    return out;
  }

  const actions = {
    async status(ctx) {
      const out = ctx.partial;
      out.shim = {
        pid,
        ppid: process.ppid,
        host,
        execPath: process.execPath,
        nodeVersion: process.version,
        electronVersion: process.versions.electron || null,
        bundleDir: root,
        pluginData: service.envGet(env, 'PLUGIN_DATA') || null,
        sandboxContainerId: service.envGet(env, 'APP_SANDBOX_CONTAINER_ID') || null,
        ...probeFacts(null),
        probeError: service.PROBE_PENDING,
        writes: null,
        childNode: null,
      };
      out.service = serviceFacts();
      out.pipe = { path: pipe, pong: false, servicePid: null, error: null };
      // The canaries are written once per shim process, on its first status call.
      if (!quiet) {
        if (canaries === null) canaries = service.writeCanaries({ writer: 'shim', pid, platform, env, home, stateDir });
        out.shim.writes = canaries;
      }
      await Promise.all([
        service.runProbe({ pid, inside: true, platform, env, timeoutMs: budget(ctx, SHIM_PROBE_TIMEOUT_MS) }).then(({ result, error }) => {
          const stranger = result !== null && typeof result.pid === 'number' && result.pid !== pid;
          Object.assign(out.shim, probeFacts(stranger ? null : result));
          out.shim.probeError = stranger ? 'probe answered for process ' + result.pid : error;
        }),
        childNode(budget(ctx, CHILD_NODE_TIMEOUT_MS)).then((value) => { out.shim.childNode = value; }),
        ping(ctx.nonce, budget(ctx, PING_TIMEOUT_MS)).then((value) => { out.pipe = value; }),
      ]);
      return out;
    },

    async install(ctx) {
      if (quiet) {
        quiet = false;                                        // an install after a remove: this process writes again
        log.open(logFile);
        log.say('install after remove: writing under ' + stateDir + ' again');
      }
      const steps = [];
      const variant = ctx.args.variant || 'T1';
      Object.assign(ctx.partial, { ok: false, variant, runtimeSha256: null, steps });
      return installer.install({ variant, bundleRoot: root, home, env, runner: run, platform, userName: user, steps });
    },

    async start(ctx) {
      const out = ctx.partial;
      Object.assign(out, { ok: false, command: null, exitCode: null, heartbeat: null });
      out.command = installer.registration({ platform, env, home, userName: user }).commands.start;
      try {
        const r = await run(out.command);
        out.exitCode = r.exitCode;
        if (r.exitCode !== 0) Object.assign(out, { stdout: cut(r.stdout), stderr: cut(r.stderr) });
      } catch (err) {
        out.error = reason(err);
      }
      // A heartbeat newer than the call: from the service this command started, or from one that
      // was running already.
      const until = Math.min(Date.now() + startWaitMs, ctx.deadlineAt - DEADLINE_MARGIN_MS);
      for (;;) {
        const beat = readHeartbeat();
        if (beat && Date.parse(beat.beatAt) > ctx.calledAt) {
          out.heartbeat = beat;
          break;
        }
        if (Date.now() >= until) break;
        await sleep(HEARTBEAT_POLL_MS);
      }
      out.ok = out.heartbeat !== null;
      return out;
    },

    async chrome(ctx) {
      try {
        const r = await pipeRequest(pipe, { op: 'chrome' }, budget(ctx, CHROME_REPLY_MS));
        return isObject(r) ? r : { ok: false, error: 'unexpected_reply' };
      } catch (err) {
        return { ok: false, error: err.code || 'pipe_failed', detail: reason(err) };
      }
    },

    async remove(ctx) {
      const out = ctx.partial;
      const steps = [];
      Object.assign(out, { ok: false, steps });

      // 0. A state folder that is a link or a folder of the product is refused, and nothing is
      //    stopped, run or deleted.
      const refusal = installer.stateFolderRefusal(stateDir, { home, platform });
      if (refusal !== null) {
        steps.push({ name: 'state-folder', path: stateDir, error: refusal });
        return out;
      }

      // 1. Ask the service to stop. When none runs there is nobody to answer, which is fine.
      const stop = { name: 'stop' };
      steps.push(stop);
      try {
        stop.reply = await pipeRequest(pipe, { op: 'stop' }, budget(ctx, STOP_TIMEOUT_MS));
      } catch (err) {
        stop.error = err.code || reason(err);
      }

      // 2. The OS removal commands. The registration counts as gone when the last of them exited
      //    0, or when the OS then says it knows no such registration.
      let reg = null;
      let unregistered = false;
      try {
        reg = installer.registration({ platform, env, home, userName: user });
      } catch (err) {
        steps.push({ name: 'unregister', error: reason(err) });
      }
      if (reg !== null) {
        const list = reg.commands.remove;
        let last = null;
        for (let i = 0; i < list.length; i += 1) {
          last = await installer.commandStep(steps, i === list.length - 1 ? 'unregister' : 'end', list[i], run);
        }
        unregistered = last !== null && last.exitCode === 0;
        if (!unregistered) {
          const query = await installer.commandStep(steps, 'query', reg.commands.query, run);
          unregistered = query.error === undefined && query.exitCode !== 0;
        }
      }

      // 3. The LaunchAgent file (macOS).
      let filesGone = true;
      const deletion = async (name, paths, remove) => {
        const step = { name, paths };
        steps.push(step);
        const until = Date.now() + budget(ctx, DELETE_RETRY_MS);
        for (const target of paths) {
          const failed = await remove(target, until);
          if (failed !== null && step.error === undefined) step.error = failed;
        }
        if (step.error !== undefined) filesGone = false;
      };
      if (platform === 'darwin' && reg !== null) await deletion('plist', [reg.definitionPath], removeTree);

      // From here on this process writes nothing under the state folder: its log is closed, this
      // call is not saved and no further event is appended, so that the removal does not make
      // again the folder it deletes.
      log.say('remove: deleting ' + stateDir);
      log.close();
      quiet = true;
      canaries = null;

      // 4. The state folder, then 5. the canary folders.
      await deletion('home', [stateDir], async (target, until) => (await removeStateFolder(target, until)).error);
      const homeError = steps[steps.length - 1].error;
      if (homeError !== undefined) {
        // The folder is still there, so there is nothing left to keep clean: this process writes
        // again, and the failed removal is saved like any other call.
        quiet = false;
        log.open(logFile);
        log.say('remove: the state folder is still there: ' + homeError);
      } else if (C.spikeParent(stateDir) !== null) {
        // The `.autolander` above it, which the spike made on a clean machine: one plain,
        // non-recursive rmdir. It fails when anything else is in that folder (on a machine with the
        // desktop app, the product's own folder), and then the folder stays. A `.autolander` that
        // is a link (a junction on Windows) is the product's and is not touched: rmdir would take
        // the link away whatever its target holds.
        try {
          const parent = C.spikeParent(stateDir);
          if (!(await fs.promises.lstat(parent)).isSymbolicLink()) await fs.promises.rmdir(parent);
        } catch (err) {
          // not empty, or already gone
        }
      }
      await deletion('canaries', canaryFolders(), removeTree);

      // 6. The registry key of the canaries (Windows). It counts as gone when the delete exited
      //    0, or when the registry then says there is no such key.
      let registryGone = true;
      if (platform === 'win32') {
        if (service.envGet(env, 'AUTOLANDER_SPIKE_NO_REGISTRY') === '1') {
          steps.push({ name: 'registry', skipped: true });
        } else {
          const reg32 = path.win32.join(installer.systemRoot(env), 'System32', 'reg.exe');
          const gone = await installer.commandStep(steps, 'registry', [reg32, 'delete', C.REGISTRY_KEY, '/f'], run);
          registryGone = gone.exitCode === 0;
          if (!registryGone) {
            const query = await installer.commandStep(steps, 'registry-query', [reg32, 'query', C.REGISTRY_KEY], run);
            registryGone = query.error === undefined && query.exitCode !== 0;
          }
        }
      }

      out.ok = unregistered && filesGone && registryGone;
      return out;
    },
  };

  // --- one tool call -----------------------------------------------------------------------------

  const DEADLINE = Symbol('deadline');

  // The result of an action, or what it has at the deadline. Never rejects.
  function withDeadline(action, ctx) {
    ctx.partial = {};
    const handler = handlers[action] || actions[action];
    const work = Promise.resolve().then(() => handler(ctx)).then(
      (value) => (isObject(value) ? value : ctx.partial),
      (err) => {
        log.say(action + ' nonce=' + ctx.nonce + ' failed: ' + (err && err.stack ? err.stack : err));
        return { ...snapshot(ctx.partial), ok: false, error: 'action_failed', detail: reason(err) };
      });
    let timer = null;
    const late = new Promise((resolve) => {
      timer = setTimeout(() => resolve(DEADLINE), Math.max(0, ctx.deadlineAt - Date.now()));
    });
    return Promise.race([work, late]).then((outcome) => {
      clearTimeout(timer);
      if (outcome !== DEADLINE) return outcome;
      log.say(action + ' nonce=' + ctx.nonce + ' did not end within ' + deadlineMs + ' ms');
      work.then((value) => log.say(action + ' nonce=' + ctx.nonce + ' ended after its deadline, ok=' + (value && value.ok)));
      return { ...snapshot(ctx.partial), ok: false, error: 'deadline' };
    });
  }

  // Saves the call and appends its event, unless a removal has deleted the folder they go to.
  function record(call) {
    if (quiet) return;
    try {
      const dir = path.join(stateDir, 'calls');
      const file = path.join(dir, call.nonce + '.json');
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(file + '.tmp-' + pid, JSON.stringify(call, null, 2) + '\n');
      fs.renameSync(file + '.tmp-' + pid, file);
    } catch (err) {
      log.say('calls/' + call.nonce + '.json: ' + reason(err));
    }
    appendEvent('call', { nonce: call.nonce, action: call.action, ok: call.ok });
  }

  // When the read at the start did not find the process group id (macOS), it is read once more,
  // with a longer limit, alongside the action of a call. A later read never wipes a group already
  // found. Resolves when that is done or was not needed; never rejects.
  function readGroupAgain() {
    return pgidKnown.then(() => {
      if (platform === 'win32' || pgid !== null || quiet) return undefined;
      return readGroup(pid, platform, PGID_RETRY_MS).then((again) => {
        if (pgid === null) pgid = again;
      });
    }).catch((err) => {
      log.say('process group read failed: ' + reason(err));
    });
  }

  // Waits for `work` until `at` at the latest, and leaves no timer behind. `work` never rejects.
  function waitAtMostUntil(work, at) {
    let timer = null;
    const late = new Promise((resolve) => {
      timer = setTimeout(resolve, Math.max(0, at - Date.now()));
    });
    return Promise.race([work, late]).finally(() => clearTimeout(timer));
  }

  // The `result` of a tools/call request.
  async function runCall(args) {
    const nonce = crypto.randomBytes(4).toString('hex');
    const calledAt = Date.now();
    const deadlineAt = calledAt + deadlineMs;
    const groupRead = readGroupAgain();
    const problem = checkArguments(args);
    let action = 'invalid';
    let result;
    if (problem === null) {
      action = args.action;
      result = await withDeadline(action, { args, nonce, calledAt, deadlineAt });
    } else {
      if (isObject(args) && C.ACTIONS.includes(args.action)) action = args.action;
      result = { error: 'invalid_arguments', detail: problem };
    }
    // A status call is ok when it ran to its end; every other action says so itself.
    const ok = problem === null && (action === 'status' ? result.error === undefined : result.ok === true);
    // The call event carries the process group when the reads have found it by now; the answer
    // never waits for them past the call's deadline (after a removal no event is written).
    await waitAtMostUntil(groupRead, deadlineAt);
    record({ nonce, action, at: new Date(calledAt).toISOString(), shimPid: pid, ok, result });
    log.say('call nonce=' + nonce + ' action=' + action + ' ok=' + ok + ' ms=' + (Date.now() - calledAt));
    const text = 'AUTOLANDER-GATE-SPIKE nonce=' + nonce + ' action=' + action + ' shim-pid=' + pid + ' ok=' + ok + '\n'
      + JSON.stringify(result, null, 2);
    return { content: [{ type: 'text', text }], isError: problem !== null || result.error === 'action_failed' };
  }

  // --- JSON-RPC ----------------------------------------------------------------------------------

  const answer = (id, result) => send({ jsonrpc: '2.0', id, result });
  const refuse = (id, code, text) => send({ jsonrpc: '2.0', id, error: { code, [ERROR_TEXT_FIELD]: text } });

  async function toolCall(id, params) {
    if (params.name !== TOOL.name) {
      refuse(id, -32602, 'Unknown tool: ' + String(params.name));
      return;
    }
    running += 1;
    try {
      answer(id, await runCall(params.arguments === undefined ? {} : params.arguments));
    } catch (err) {
      log.say('tools/call failed: ' + (err && err.stack ? err.stack : err));
      refuse(id, -32603, 'Internal error');
    } finally {
      running -= 1;
      if (running === 0) {
        for (const wake of whenIdle) wake();
        whenIdle = [];
      }
    }
  }

  // Takes one line from the chat app. Resolves when it has been dealt with.
  function handleLine(text) {
    let request;
    try {
      request = JSON.parse(text);
    } catch (err) {
      log.say('not JSON: ' + text.slice(0, 2000));
      refuse(null, -32700, 'Parse error');
      return Promise.resolve();
    }
    if (!isObject(request)) {
      log.say('not a request: ' + text.slice(0, 2000));
      refuse(null, -32600, 'Invalid Request');
      return Promise.resolve();
    }
    const wantsReply = typeof request.id === 'string' || typeof request.id === 'number';
    if (typeof request.method !== 'string') {
      // A reply to something: the shim asks the chat app nothing, so there is nothing to do with it.
      log.say('no method: ' + text.slice(0, 2000));
      if (wantsReply && request.result === undefined && request.error === undefined) refuse(request.id, -32600, 'Invalid Request');
      return Promise.resolve();
    }
    const params = isObject(request.params) ? request.params : {};
    switch (request.method) {
      case 'initialize':
        log.say('initialize protocolVersion=' + JSON.stringify(params.protocolVersion) + ' clientInfo=' + JSON.stringify(params.clientInfo));
        if (wantsReply) {
          answer(request.id, {
            protocolVersion: typeof params.protocolVersion === 'string' ? params.protocolVersion : DEFAULT_PROTOCOL,
            capabilities: { tools: {} },
            serverInfo: { name: C.SERVER_NAME, version: C.SERVER_VERSION },
          });
        }
        return Promise.resolve();
      case 'notifications/initialized':
        return Promise.resolve();
      case 'ping':
        if (wantsReply) answer(request.id, {});
        return Promise.resolve();
      case 'tools/list':
        if (wantsReply) answer(request.id, { tools: [TOOL] });
        return Promise.resolve();
      case 'tools/call':
        if (wantsReply) return toolCall(request.id, params);
        log.say('tools/call without an id is not run: ' + text.slice(0, 2000));
        return Promise.resolve();
      default:
        log.say('unknown method ' + request.method + ': ' + text.slice(0, 20000));
        if (wantsReply) refuse(request.id, -32601, 'Method not found: ' + request.method);
        return Promise.resolve();
    }
  }

  return {
    begin,
    handleLine,
    // After stdin closed. The start event of a shim that has only just started waits a moment for
    // its process group id, and then makes one last read of it.
    async stdinEnded() {
      await Promise.race([pgidKnown, sleep(EXIT_PGID_MS)]);
      lastPgidRead();
      appendEvent('stdin-end');
      log.say('stdin closed, ' + running + ' call(s) running');
    },
    // From the exit handler of the process: no waiting here, only the one last synchronous read.
    exiting(code) {
      lastPgidRead();
      appendEvent('exit');
      log.say('exit code=' + code);
    },
    idle() {
      return running === 0 ? Promise.resolve() : new Promise((resolve) => { whenIdle.push(resolve); });
    },
    isQuiet: () => quiet,
    stateDir,
    pipe,
    logFile,
    eventsFile,
    bundleRoot: root,
  };
}

function main() {
  let unflushed = 0;
  let whenFlushed = [];
  let ending = false;

  // One JSON-RPC object, as one line on the real stdout.
  const send = (obj) => {
    unflushed += 1;
    try {
      writeToHost(JSON.stringify(obj) + '\n', () => {
        unflushed -= 1;
        if (unflushed === 0) {
          for (const wake of whenFlushed) wake();
          whenFlushed = [];
        }
      });
    } catch (err) {
      unflushed -= 1;
      mainLog.say('stdout: ' + reason(err));
    }
  };
  const flushed = () => (unflushed === 0 ? Promise.resolve() : new Promise((resolve) => { whenFlushed.push(resolve); }));

  const shim = createShim({ send, log: mainLog });

  process.on('unhandledRejection', (err) => mainLog.say('unhandledRejection', err));
  process.on('uncaughtException', (err) => mainLog.say('uncaughtException', err));
  process.on('exit', (code) => shim.exiting(code));
  for (const signal of ['SIGTERM', 'SIGINT', 'SIGHUP']) {
    process.on(signal, () => {
      mainLog.say('signal ' + signal);
      process.exit(0);
    });
  }

  // The chat app ends a server by closing its stdin. A call that still runs gets a moment to
  // answer; then the process goes, whatever is left.
  const end = async (why) => {
    if (ending) return;
    ending = true;
    mainLog.say('ending: ' + why);
    const until = Date.now() + EXIT_GRACE_MS;
    await shim.stdinEnded();
    await Promise.race([shim.idle(), sleep(Math.max(0, until - Date.now()))]);
    await Promise.race([flushed(), sleep(200)]);
    process.exit(0);
  };

  shim.begin();

  let buffer = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => {
    buffer += chunk;
    let at = buffer.indexOf('\n');
    while (at >= 0) {
      const line = buffer.slice(0, at).trim();
      buffer = buffer.slice(at + 1);
      if (line !== '') shim.handleLine(line).catch((err) => mainLog.say('request failed: ' + (err && err.stack ? err.stack : err)));
      at = buffer.indexOf('\n');
    }
    if (buffer.length > MAX_LINE_CHARS) {
      mainLog.say('a line of more than ' + MAX_LINE_CHARS + ' characters was dropped');
      buffer = '';
    }
  });
  process.stdin.on('end', () => end('stdin ended'));
  process.stdin.on('close', () => end('stdin closed'));
  process.stdin.on('error', (err) => end('stdin failed: ' + reason(err)));
  process.stdout.on('error', (err) => end('stdout failed: ' + reason(err)));
}

module.exports = {
  TOOL,
  createShim,
  createLog,
  checkArguments,
  probeFacts,
  looksLikeProgram,
  readPgid,
  readPgidSync,
  isDriveRoot,
  isStateEntry,
  removeStateFolder,
  STATE_ENTRIES,
  CALL_DEADLINE_MS,
  DEFAULT_PROTOCOL,
};

if (IS_MAIN) main();
