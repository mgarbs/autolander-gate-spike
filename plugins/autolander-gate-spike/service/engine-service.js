'use strict';

// The stub engine service of the bundled agent gates spike (plan 08). Throwaway spike code.
//
//   <node> service/engine-service.js
//
// It takes no arguments. The installer registers it as a per-user task (Windows) or LaunchAgent
// (macOS), so it runs outside the chat app. All it does is prove where and how it runs:
//   - it writes a heartbeat with its own process facts every HEARTBEAT_MS,
//   - it writes canary files (and on Windows a registry value) and reports where they landed,
//   - it answers on a named pipe or socket, so the shim inside the chat app can reach it,
//   - on the pipe request `chrome` it starts Chrome with a window (chrome.js; gate G2),
//   - on the pipe request `stop` it ends the Chrome it started, answers and exits.
// The processes it starts (its probe, Chrome) run in the system temp folder, never in the state
// folder the OS starts it in, so that none of them holds that folder open.
//
// Start order: logs/ and the log file; canaries; pipe; first heartbeat; probe; then one beat every
// HEARTBEAT_MS and a new probe every PROBE_REFRESH_MS. The beat does not wait for the probe, and a
// finished probe writes a beat of its own, so the facts show up as soon as they are known.
//
// Files under the state folder (`spikeHome()`): heartbeat.json (the latest beat, replaced by
// rename), heartbeat.jsonl (one line per beat), logs/service.log, canary/service-<pid>.txt, and
// after a `chrome` request chrome-launches.jsonl (one line per reply) and chrome-profile/.
//
// Nothing is ever written to stdout or stderr: both end in logs/service.log.
//
// Test-only environment: AUTOLANDER_SPIKE_HOME (replaces the state folder), AUTOLANDER_SPIKE_PIPE
// (replaces the pipe path), AUTOLANDER_SPIKE_PROBE (path of a replacement probe),
// AUTOLANDER_SPIKE_NO_REGISTRY=1 (no registry canary; `writes.registry` stays null),
// AUTOLANDER_SPIKE_CHROME (a stand-in for Chrome; see chrome.js).
//
// The file exports its pure parts and runs the service only when it is the main module.

const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const util = require('node:util');
const { execFile, spawnSync } = require('node:child_process');
const C = require('../common/constants');
const { chromeOperation, outsideCwd } = require('./chrome');

const PROBES_DIR = path.join(__dirname, '..', 'probes');
const PROBE_TIMEOUT_MS = 10000;
// probeError of a heartbeat written before the first probe has answered. The identity and job
// facts of such a beat are null because nobody has looked yet, not because there is none.
const PROBE_PENDING = 'probe_pending';
const MAX_REQUEST_CHARS = 65536;
const IDLE_SOCKET_MS = 60000;

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
// The text of an error, without the name of its class.
const reason = (err) => String(err).replace(/^[A-Za-z]*Error: /, '');

// A variable of an environment that may be a plain copy. On Windows a variable has no fixed
// spelling (`SystemRoot`, `SYSTEMROOT`) and only process.env itself finds it either way.
function envGet(env, name) {
  if (!env) return undefined;
  if (env[name] !== undefined) return env[name];
  const lower = name.toLowerCase();
  for (const key of Object.keys(env)) {
    if (key.toLowerCase() === lower) return env[key];
  }
  return undefined;
}

function systemRoot(env) {
  return envGet(env, 'SystemRoot') || envGet(env, 'windir') || 'C:\\Windows';
}

// Where the service listens and the shim connects. Pure: the path is built for the target
// platform whatever the host. Callers pass os.userInfo().username, process.platform and
// os.homedir(), and let AUTOLANDER_SPIKE_PIPE replace the result.
function pipePath(username, platform, home) {
  if (platform === 'win32') return C.PIPE_PREFIX + C.sanitizeUser(username);
  return path.posix.join(home, '.autolander', 'agent-spike', C.SOCKET_NAME);
}

function listNames(dir) {
  try {
    return fs.readdirSync(dir);
  } catch (err) {
    return [];
  }
}

// A copy of an AppData or Application Support canary inside the private folder of a packaged or
// sandboxed app, or null. Only a canary in a folder named CANARY_DIRNAME has such a place: the
// profile canary must not be called redirected because an AppData canary of the same writer was.
function redirectedCopy(intended, platform, env, home) {
  const name = path.basename(intended);
  const folder = path.dirname(intended);
  if (path.basename(folder).toLowerCase() !== C.CANARY_DIRNAME.toLowerCase()) return null;
  if (platform === 'win32') {
    const local = envGet(env, 'LOCALAPPDATA') || path.join(home, 'AppData', 'Local');
    const packages = path.join(local, 'Packages');
    const parent = path.basename(path.dirname(folder)).toLowerCase();
    const kinds = parent === 'roaming' ? ['Roaming'] : parent === 'local' ? ['Local'] : ['Roaming', 'Local'];
    for (const pkg of listNames(packages)) {
      for (const kind of kinds) {
        const candidate = path.join(packages, pkg, 'LocalCache', kind, C.CANARY_DIRNAME, name);
        if (fs.existsSync(candidate)) return candidate;
      }
    }
  } else if (platform === 'darwin') {
    const containers = path.join(home, 'Library', 'Containers');
    for (const id of listNames(containers)) {
      const candidate = path.join(containers, id, 'Data', 'Library', 'Application Support', C.CANARY_DIRNAME, name);
      if (fs.existsSync(candidate)) return candidate;
    }
  }
  return null;
}

// True when the path itself lies inside such a private folder: a sandboxed process is handed a
// home inside its container, so the path it "intended" is already the redirected one.
function insidePrivateFolder(file, platform) {
  if (platform === 'win32') return /[\\/]Packages[\\/][^\\/]+[\\/]LocalCache[\\/]/i.test(file);
  if (platform === 'darwin') return /\/Library\/Containers\/[^/]+\/Data\//.test(file);
  return false;
}

// Where a canary file really is. `redirected` when a file of that name exists under
// %LOCALAPPDATA%\Packages\*\LocalCache\{Roaming,Local}\AutoLanderGateSpike\ (Windows) or
// ~/Library/Containers/*/Data/Library/Application Support/AutoLanderGateSpike/ (macOS). That is
// looked at first, because a packaged process also sees its redirected file at the intended
// path. It touches the file system, so it uses the host's `path` whatever `platform` says.
function classifyLanding({ intendedPath, platform = process.platform, env = process.env, home = os.homedir() } = {}) {
  const out = { intended: intendedPath == null ? null : String(intendedPath), landed: 'failed', actualPath: null, error: null };
  if (!out.intended) {
    out.error = 'no intended path';
    return out;
  }
  try {
    const hidden = redirectedCopy(out.intended, platform, env, home);
    if (hidden) {
      out.landed = 'redirected';
      out.actualPath = hidden;
    } else if (fs.existsSync(out.intended)) {
      out.landed = insidePrivateFolder(out.intended, platform) ? 'redirected' : 'real';
      out.actualPath = out.intended;
    } else {
      out.error = 'not found at the intended path';
    }
  } catch (err) {
    out.error = reason(err);
  }
  return out;
}

// Runs one command without a shell. The registry canary is the only caller.
function runCommandSync(argv) {
  const r = spawnSync(argv[0], argv.slice(1), { encoding: 'utf8', timeout: 10000, windowsHide: true });
  if (r.error) throw r.error;
  return { exitCode: r.status, stdout: r.stdout || '', stderr: r.stderr || '' };
}

// The registry canary: value <valueName> under REGISTRY_KEY, written with reg.exe add and read
// back with reg.exe query. From here it can only be `real` or `failed`: a packaged process reads
// its own redirected value back, so only the outside probe can call it redirected, by not
// finding the value.
function registryCanary({ valueName, env = process.env, runCommand = runCommandSync, now = new Date() } = {}) {
  const out = { intended: C.REGISTRY_KEY + '\\' + valueName, landed: 'failed', actualPath: null, error: null };
  const reg = path.win32.join(systemRoot(env), 'System32', 'reg.exe');
  const steps = [
    ['add', [reg, 'add', C.REGISTRY_KEY, '/v', valueName, '/t', 'REG_SZ', '/d', now.toISOString(), '/f']],
    ['query', [reg, 'query', C.REGISTRY_KEY, '/v', valueName]],
  ];
  try {
    for (const [name, argv] of steps) {
      const r = runCommand(argv);
      if (r.exitCode !== 0) {
        out.error = ('reg ' + name + ' exited with code ' + r.exitCode + ': ' + String(r.stderr || '').trim()).slice(0, 300);
        return out;
      }
    }
    out.landed = 'real';
  } catch (err) {
    out.error = reason(err);
  }
  return out;
}

// Writes the canaries of one process and reports where each landed:
//   profile          <stateDir>/canary/<writer>-<pid>.txt
//   appDataRoaming   %APPDATA%\AutoLanderGateSpike\<writer>-<pid>.txt             (Windows)
//   appDataLocal     %LOCALAPPDATA%\AutoLanderGateSpike\<writer>-<pid>.txt        (Windows)
//   registry         value <writer>-<pid> under REGISTRY_KEY                      (Windows)
//   appSupport       ~/Library/Application Support/AutoLanderGateSpike/<writer>-<pid>.txt   (macOS)
// A canary that does not exist on this OS is null, and so is the registry one under
// AUTOLANDER_SPIKE_NO_REGISTRY=1. The service writes them with writer `service`; the shim of
// Task 4 uses the same places with writer `shim`.
function writeCanaries({ writer = 'service', pid = process.pid, platform = process.platform, env = process.env,
  home = os.homedir(), stateDir = C.spikeHome(home, env), runCommand = runCommandSync, now = new Date() } = {}) {
  const name = writer + '-' + pid + '.txt';
  const writes = { profile: null, appDataRoaming: null, appDataLocal: null, appSupport: null, registry: null };

  const fileCanary = (intendedPath) => {
    try {
      fs.mkdirSync(path.dirname(intendedPath), { recursive: true });
      fs.writeFileSync(intendedPath, 'AutoLander gate spike canary\nwriter=' + writer + ' pid=' + pid + ' at=' + now.toISOString()
        + '\nintended=' + intendedPath + '\n');
    } catch (err) {
      return { intended: intendedPath, landed: 'failed', actualPath: null, error: reason(err) };
    }
    return classifyLanding({ intendedPath, platform, env, home });
  };
  const folderCanary = (variable) => {
    const base = envGet(env, variable);
    if (!base) return { intended: null, landed: 'failed', actualPath: null, error: variable + ' is not set' };
    return fileCanary(path.join(base, C.CANARY_DIRNAME, name));
  };

  writes.profile = fileCanary(path.join(stateDir, 'canary', name));
  if (platform === 'win32') {
    writes.appDataRoaming = folderCanary('APPDATA');
    writes.appDataLocal = folderCanary('LOCALAPPDATA');
    if (envGet(env, 'AUTOLANDER_SPIKE_NO_REGISTRY') !== '1') {
      writes.registry = registryCanary({ valueName: writer + '-' + pid, env, runCommand, now });
    }
  } else if (platform === 'darwin') {
    writes.appSupport = fileCanary(path.join(home, 'Library', 'Application Support', C.CANARY_DIRNAME, name));
  }
  return writes;
}

// The probe as an argv array, never a shell string. `inside` is for a process probing itself
// (the service, the shim); the outside probe of Task 8 passes `inside: false`.
function probeCommand({ pid, inside = true, platform = process.platform, env = process.env, probePath } = {}) {
  const id = Number(pid);
  if (!Number.isInteger(id) || id <= 0) throw new Error('invalid pid ' + pid);
  const replacement = probePath || envGet(env, 'AUTOLANDER_SPIKE_PROBE');
  if (platform === 'win32') {
    const powershell = path.win32.join(systemRoot(env), 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const argv = [powershell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File',
      replacement || path.join(PROBES_DIR, 'probe-process.ps1'), '-TargetPid', String(id)];
    if (inside) argv.push('-Inside');
    return argv;
  }
  return ['/bin/sh', replacement || path.join(PROBES_DIR, 'probe-process.sh'), String(id)];
}

// The JSON object a probe printed: its last line that is one. Null when there is none.
function parseProbeOutput(stdout) {
  const lines = String(stdout == null ? '' : stdout).replace(/^\uFEFF/, '').split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const text = lines[i].trim();
    if (!text.startsWith('{')) continue;
    try {
      const value = JSON.parse(text);
      if (isObject(value)) return value;
    } catch (err) {
      // not the line
    }
  }
  return null;
}

// Runs the probe for one process. Never rejects: `result` is what the probe printed, or null,
// and `error` says why the facts cannot be trusted (the probe's own `error`, or why it did not
// answer). The child is a plain, not detached, child with a hidden console: powershell.exe prints
// nothing at all when it is started without a console. It runs in the system temp folder, not in
// the folder of its caller: the OS starts the service in its state folder, and a probe that held
// that folder open would keep a removal from deleting it.
function runProbe({ pid = process.pid, inside = true, platform = process.platform, env = process.env, probePath,
  timeoutMs = PROBE_TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    let argv;
    try {
      argv = probeCommand({ pid, inside, platform, env, probePath });
    } catch (err) {
      resolve({ result: null, error: reason(err) });
      return;
    }
    try {
      const child = execFile(argv[0], argv.slice(1), { env, cwd: outsideCwd(), timeout: timeoutMs, windowsHide: true, maxBuffer: 4 * 1024 * 1024 },
        (err, stdout, stderr) => {
          const result = parseProbeOutput(stdout);
          if (result) {
            resolve({ result, error: result.error ? String(result.error) : null });
            return;
          }
          let why;
          if (err && err.killed) why = 'probe timed out after ' + timeoutMs + ' ms';
          else if (err && typeof err.code === 'string') why = 'probe did not run: ' + err.code;          // ENOENT, EACCES, ...
          else {
            const detail = String(stderr || '').replace(/\s+/g, ' ').trim().slice(0, 300);
            const ended = !err ? 'exit code 0' : err.code == null ? 'signal ' + err.signal : 'exit code ' + err.code;
            why = 'probe printed no JSON (' + ended + ')' + (detail ? ': ' + detail : '');
          }
          resolve({ result: null, error: why });
        });
      if (child.stdin) {
        child.stdin.on('error', () => {});
        child.stdin.end();
      }
    } catch (err) {
      resolve({ result: null, error: 'probe did not run: ' + reason(err) });
    }
  });
}

// The heartbeat fields that come from the probe. A value of the wrong type counts as not read.
function factsFromProbe(result) {
  const r = isObject(result) ? result : {};
  const text = (v) => (typeof v === 'string' && v !== '' ? v : null);
  const number = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  const list = (v) => (Array.isArray(v) ? v : null);
  return {
    parentImage: text(r.parentImage),
    ancestors: list(r.ancestors),
    sessionId: number(r.sessionId),
    packageIdentity: text(r.packageFullName),
    inJob: typeof r.inJob === 'boolean' ? r.inJob : null,
    jobPids: list(r.jobPids),
    jobImages: list(r.jobImages),
    jobLimitFlags: number(r.jobLimitFlags),
    pgid: number(r.pgid),
  };
}

// The heartbeat's hostVersions: the last version each chat app was seen with, null until it has
// been seen. A probe that could not read a version, or that found the app missing for a moment in
// the middle of an update, does not erase one: only another version replaces a version, so the
// first beat whose version differs from the beat before it is the first beat of the new version.
function mergeHostVersions(previous, reported) {
  const out = { claude: null, chatgpt: null };
  for (const app of Object.keys(out)) {
    const before = isObject(previous) ? previous[app] : null;
    const now = isObject(reported) ? reported[app] : null;
    if (typeof now === 'string' && now !== '') out[app] = now;
    else if (typeof before === 'string' && before !== '') out[app] = before;
  }
  return out;
}

function pauseSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

// Replaces a file through a temporary name and a rename, so a reader sees the old content or the
// new one. On Windows a reader that holds the file can make the rename fail for a moment.
function replaceFile(file, text) {
  const tmp = file + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, text);
  for (let attempt = 1; ; attempt += 1) {
    try {
      fs.renameSync(tmp, file);
      return;
    } catch (err) {
      if (attempt >= 5 || !['EPERM', 'EACCES', 'EBUSY'].includes(err.code)) {
        try {
          fs.unlinkSync(tmp);
        } catch (cleanupErr) {
          // nothing to clean up
        }
        throw err;
      }
      pauseSync(20 * attempt);
    }
  }
}

function runService() {
  const env = process.env;
  const home = os.homedir();
  const stateDir = C.spikeHome(home, env);
  const logFile = path.join(stateDir, 'logs', 'service.log');
  fs.mkdirSync(path.dirname(logFile), { recursive: true });

  const log = (...args) => {
    try {
      fs.appendFileSync(logFile, new Date().toISOString() + ' ' + util.format(...args) + '\n');
    } catch (err) {
      // there is nowhere left to say it
    }
  };
  // console.* writes to these two streams; whatever reaches them goes to the log instead.
  const toLog = (stream) => (chunk, encoding, callback) => {
    log('[' + stream + ']', String(chunk).replace(/\r?\n$/, ''));
    const done = typeof encoding === 'function' ? encoding : callback;
    if (typeof done === 'function') done();
    return true;
  };
  for (const stream of ['stdout', 'stderr']) {
    try {
      process[stream].write = toLog(stream);
    } catch (err) {
      log('cannot redirect ' + stream + ': ' + reason(err));  // a task started with no usable handle
    }
  }
  process.on('unhandledRejection', (err) => log('unhandledRejection', err));
  process.on('uncaughtException', (err) => log('uncaughtException', err));
  process.on('exit', (code) => log('exit code=' + code));

  const startedAt = new Date().toISOString();
  let userName;
  try {
    userName = os.userInfo().username;
  } catch (err) {
    userName = envGet(env, 'USERNAME') || envGet(env, 'USER') || 'user';
  }
  const pipe = envGet(env, 'AUTOLANDER_SPIKE_PIPE') || pipePath(userName, process.platform, home);
  const heartbeatFile = path.join(stateDir, 'heartbeat.json');
  const heartbeatLines = path.join(stateDir, 'heartbeat.jsonl');

  const state = {
    seq: 0,
    facts: factsFromProbe(null),
    probeError: PROBE_PENDING,
    hostVersions: { claude: null, chatgpt: null },
    writes: { profile: null, appDataRoaming: null, appDataLocal: null, appSupport: null, registry: null },
    listening: false,
  };
  let beatTimer = null;
  let probeTimer = null;
  let stopping = false;

  log('start pid=' + process.pid + ' ppid=' + process.ppid + ' node=' + process.version + ' execPath=' + process.execPath
    + ' stateDir=' + stateDir + ' pipe=' + pipe);

  function beat() {
    if (stopping) return;
    state.seq += 1;
    const line = JSON.stringify({
      schema: C.HEARTBEAT_SCHEMA,
      seq: state.seq,
      beatAt: new Date().toISOString(),
      startedAt,
      pid: process.pid,
      ppid: process.ppid,
      parentImage: state.facts.parentImage,
      ancestors: state.facts.ancestors,
      platform: process.platform,
      arch: process.arch,
      osRelease: os.release(),
      nodeVersion: process.version,
      execPath: process.execPath,
      sessionId: state.facts.sessionId,
      packageIdentity: state.facts.packageIdentity,
      inJob: state.facts.inJob,
      jobPids: state.facts.jobPids,
      jobImages: state.facts.jobImages,
      jobLimitFlags: state.facts.jobLimitFlags,
      pgid: state.facts.pgid,
      sandboxContainerId: env.APP_SANDBOX_CONTAINER_ID || null,
      writes: state.writes,
      pipe: { path: pipe, listening: state.listening },
      hostVersions: state.hostVersions,
      probeError: state.probeError,
    }) + '\n';
    try {
      fs.appendFileSync(heartbeatLines, line);
    } catch (err) {
      log('heartbeat.jsonl: ' + reason(err));
    }
    try {
      replaceFile(heartbeatFile, line);
    } catch (err) {
      log('heartbeat.json: ' + reason(err));
    }
  }

  // One probe at a time. A call made while a probe runs queues exactly one more run and resolves
  // when that run has written its beat, so a caller always gets facts newer than its call.
  let probeChain = Promise.resolve();
  let probeQueued = false;
  function refreshProbe() {
    if (probeQueued) return probeChain;
    probeQueued = true;
    probeChain = probeChain.then(async () => {
      probeQueued = false;
      const { result, error } = await runProbe({ pid: process.pid, inside: true, env });
      const stranger = result !== null && typeof result.pid === 'number' && result.pid !== process.pid;
      state.facts = factsFromProbe(stranger ? null : result);
      state.probeError = stranger ? 'probe answered for process ' + result.pid : error;
      state.hostVersions = mergeHostVersions(state.hostVersions, result === null ? null : result.hostVersions);
      log('probe: ' + (state.probeError === null ? 'ok' : state.probeError));
      beat();
    }).catch((err) => log('probe: ' + reason(err)));
    return probeChain;
  }

  function shutdown(code) {
    if (stopping) return;
    stopping = true;
    log('stopping');
    clearInterval(beatTimer);
    clearInterval(probeTimer);
    if (process.platform !== 'win32') {
      try {
        fs.unlinkSync(pipe);
      } catch (err) {
        // the socket file is already gone
      }
    }
    process.exit(code);
  }

  // `{ op: 'chrome' }`: Chrome with a window, on the profile <stateDir>/chrome-profile. After a
  // launch the probe runs again at once, and the beat it writes lists the new process in the job
  // of the service (G2-3) without the wait for the refresh of every minute. The reply does not
  // wait for that probe.
  const openChrome = chromeOperation({ env, home, stateDir, log, afterLaunch: () => { refreshProbe(); } });

  // The pipe protocol: one JSON object per line, one reply line per request. There is no
  // authentication; pipe security belongs to plan 09.
  const operations = {
    ping: (request) => ({
      ok: true,
      op: 'pong',
      nonce: request.nonce === undefined ? null : request.nonce,
      pid: process.pid,
      startedAt,
      seq: state.seq,
    }),
    chrome: () => openChrome(),
    // Before it exits, the service ends the browser it started (a Mac keeps Chrome running after
    // its last window is closed); `browsers` says what became of each, and is left out when this
    // service started none. Only this operation ends a browser.
    stop: async () => {
      const browsers = await openChrome.stop();
      return browsers.length > 0 ? { ok: true, browsers } : { ok: true };
    },
  };

  async function answer(socket, text) {
    let request = null;
    try {
      request = JSON.parse(text);
    } catch (err) {
      // answered as an unknown operation below
    }
    const op = isObject(request) && typeof request.op === 'string' ? request.op : null;
    const known = op !== null && Object.prototype.hasOwnProperty.call(operations, op);
    let reply;
    try {
      reply = known ? await operations[op](request) : { ok: false, error: 'unknown_op' };
    } catch (err) {
      reply = { ok: false, error: 'op_failed', detail: reason(err) };
    }
    log('pipe: op=' + (known ? op : 'unknown') + ' ok=' + (reply && reply.ok === true));
    const line = JSON.stringify(reply) + '\n';
    if (socket.destroyed) {
      if (known && op === 'stop') shutdown(0);
      return;
    }
    if (known && op === 'stop') {
      setTimeout(() => shutdown(0), 1000).unref();           // even if the reply cannot be delivered
      socket.end(line, () => shutdown(0));
    } else {
      socket.write(line);
    }
  }

  const server = net.createServer((socket) => {
    let buffer = '';
    let turn = Promise.resolve();                             // replies leave in the order of the requests
    socket.setEncoding('utf8');
    socket.setTimeout(IDLE_SOCKET_MS, () => socket.destroy());
    socket.on('error', () => {});
    socket.on('data', (chunk) => {
      buffer += chunk;
      let end = buffer.indexOf('\n');
      while (end >= 0) {
        const text = buffer.slice(0, end).trim();
        buffer = buffer.slice(end + 1);
        if (text) turn = turn.then(() => answer(socket, text)).catch((err) => log('pipe: ' + reason(err)));
        end = buffer.indexOf('\n');
      }
      if (buffer.length > MAX_REQUEST_CHARS) socket.destroy();
    });
  });

  function listen() {
    return new Promise((resolve) => {
      if (process.platform !== 'win32') {
        try {
          fs.unlinkSync(pipe);                                // a stale socket file from an earlier run
        } catch (err) {
          // there was none
        }
      }
      server.on('error', (err) => {
        log('pipe: ' + reason(err));
        resolve(false);
      });
      server.listen(pipe, () => {
        log('pipe: listening');
        resolve(true);
      });
    });
  }

  (async () => {
    try {
      state.writes = writeCanaries({ writer: 'service', pid: process.pid, env, home, stateDir });
    } catch (err) {
      log('canaries: ' + reason(err));
    }
    state.listening = await listen();
    beat();
    beatTimer = setInterval(beat, C.HEARTBEAT_MS);
    probeTimer = setInterval(refreshProbe, C.PROBE_REFRESH_MS);
    refreshProbe();
  })().catch((err) => log('start failed: ' + reason(err)));
}

module.exports = {
  pipePath,
  classifyLanding,
  writeCanaries,
  registryCanary,
  probeCommand,
  parseProbeOutput,
  runProbe,
  factsFromProbe,
  mergeHostVersions,
  envGet,
  PROBE_TIMEOUT_MS,
  PROBE_PENDING,
};

if (require.main === module) runService();
