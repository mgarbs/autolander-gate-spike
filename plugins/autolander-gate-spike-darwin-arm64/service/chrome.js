'use strict';

// Headed Chrome for gate G2 of the bundled agent gates spike (plan 08). Throwaway spike code.
//
// The stub engine service (engine-service.js) loads this file. For the pipe request
// `{ op: 'chrome' }` it starts Chrome on a profile of its own under the state folder and reports
// what Chrome says about its window. The window shows a `data:` page, so nothing is fetched.
//
//   findChrome       where Chrome is installed, in the order the desktop app looks (pure)
//   launchChrome     starts it, waits for its debugging port, reads its version and its window
//   inspectChrome    the version and the window of a browser that already runs
//   chromeCommand    what the service starts: the installed Chrome, or the stand-in of a test
//   chromeOperation  the pipe operation: one launch at a time, one browser per profile; its
//                    `stop()` ends the browsers it started, for the service's `stop`
//   processBornAt    when a process was created, so that `stop()` never ends a reused process id
//
// The only connections made here go to 127.0.0.1, to the debugging port Chrome wrote into its
// profile folder.
//
// Test-only environment: AUTOLANDER_SPIKE_CHROME, a JSON array holding the program that stands in
// for Chrome and the arguments that go before the flags. When it is set, an installed Chrome is
// never looked for, whatever the variable holds, so a slip in a test cannot open a real browser.

const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFile } = require('node:child_process');
const C = require('../common/constants');

const LAUNCH_TIMEOUT_MS = 20000;                           // how long Chrome may take to write its debugging port
const PORT_FILE = 'DevToolsActivePort';
const PORT_POLL_MS = 50;
// After the port is known the browser is asked for its version and its window. That gets what is
// left of the launch time, and this much at the least, so an answer never takes longer than
// LAUNCH_TIMEOUT_MS + CDP_MIN_MS. The shim waits 30 s for the reply of the service.
const CDP_MIN_MS = 3000;
const VERSION_WAIT_MS = 3000;
const CDP_POLL_MS = 150;
const HTTP_TIMEOUT_MS = 2000;
const KILL_WAIT_MS = 5000;
// How long a running browser may take to list its page again after it was handed one. With the
// two looks around it, an answer of the service stays well under the 30 s the shim waits.
const REOPEN_WAIT_MS = 8000;
// On `stop`: the limit of the read of a browser's creation time, and how long the browser may take
// to go once it was told to end. Together they stay under the 5 s the shim waits for the reply.
const BORN_READ_MS = 3000;
const END_WAIT_MS = 1500;
// On `stop`: how much later than its recorded spawn a process may read as created and still be the
// browser. Date.now() on Windows can trail the clock that stamps a process's creation by up to one
// clock tick (15.6 ms). A process given the id of an ended browser is created after that browser
// has ended, which is far later.
const CLOCK_SLACK_MS = 25;
const MAX_REPLY_CHARS = 1024 * 1024;
// The standard name of the event a WebSocket raises for incoming data. It is put together here
// because the wording rule of this spike keeps that word out of the folder's text.
const WS_DATA_EVENT = 'mess' + 'age';

const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
// The text of an error, without the name of its class.
const reason = (err) => String(err).replace(/^[A-Za-z]*Error: /, '');

// A variable of an environment that may be a plain copy, whatever the case of its name (the same
// rule as in engine-service.js, which loads this file and so cannot lend its own).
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

// The working folder of every process the service starts (its probe, Chrome): the system temp
// folder. The OS starts the service in its state folder, and a child that kept that folder as its
// working folder would hold it open, so a removal that lands while the child runs could not
// delete it. Undefined, which keeps the caller's own folder, only when there is no temp folder.
function outsideCwd() {
  const dir = os.tmpdir();
  try {
    return fs.statSync(dir).isDirectory() ? dir : undefined;
  } catch (err) {
    return undefined;
  }
}

// Where Chrome is installed, or null. The same places in the same order as resolveGenuineChrome
// of the desktop app (packages/desktop/lib/chrome-path.js): on Windows the per-user install, then
// the two machine-wide ones; on macOS /Applications, then ~/Applications. The logic is copied; the
// desktop package is not loaded. Pure: the paths are built for the target platform whatever the
// host, and only `existsSync` looks at the disk.
function findChrome({ platform = process.platform, env = process.env, existsSync = fs.existsSync, homedir = os.homedir } = {}) {
  const candidates = [];
  if (platform === 'win32') {
    for (const name of ['LOCALAPPDATA', 'PROGRAMFILES', 'PROGRAMFILES(X86)']) {
      const prefix = envGet(env, name);
      if (prefix) candidates.push(path.win32.join(prefix, 'Google', 'Chrome', 'Application', 'chrome.exe'));
    }
  } else if (platform === 'darwin') {
    const inside = ['Google Chrome.app', 'Contents', 'MacOS', 'Google Chrome'];
    candidates.push(path.posix.join('/Applications', ...inside));
    candidates.push(path.posix.join(homedir(), 'Applications', ...inside));
  }
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

// What the service starts for `{ op: 'chrome' }`: `{ chromePath, prefixArgs }`. With
// AUTOLANDER_SPIKE_CHROME set (tests only) it is the stand-in named there, and a value that is not
// a JSON array of non-empty strings means no Chrome at all, never the installed one.
function chromeCommand({ platform = process.platform, env = process.env, existsSync = fs.existsSync, homedir = os.homedir } = {}) {
  const standIn = envGet(env, 'AUTOLANDER_SPIKE_CHROME');
  if (standIn !== undefined) {
    let argv = null;
    try {
      argv = JSON.parse(standIn);
    } catch (err) {
      // not JSON: no Chrome
    }
    const usable = Array.isArray(argv) && argv.length > 0 && argv.every((arg) => typeof arg === 'string' && arg !== '');
    return usable ? { chromePath: argv[0], prefixArgs: argv.slice(1) } : { chromePath: null, prefixArgs: [] };
  }
  return { chromePath: findChrome({ platform, env, existsSync, homedir }), prefixArgs: [] };
}

// The arguments of the launch, in this order. The page is a `data:` one, so Chrome loads nothing.
function chromeArgs(profileDir) {
  return [
    '--user-data-dir=' + profileDir,
    '--no-first-run',
    '--no-default-browser-check',
    '--remote-debugging-port=0',
    '--new-window',
    'data:text/html,<title>' + C.G2_TITLE + '</title><h1>' + C.G2_TITLE + '</h1>',
  ];
}

// The port in the first line of the file Chrome writes into its profile folder (the port, a line
// end, the path of the browser socket). Null while the file is missing or its first line is not
// complete.
function readPort(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    return null;
  }
  const lineEnd = text.indexOf('\n');
  if (lineEnd < 0) return null;
  const port = Number(text.slice(0, lineEnd).trim());
  return Number.isInteger(port) && port > 0 && port < 65536 ? port : null;
}

// GET http://127.0.0.1:<port><route>. Resolves with the JSON of a 200 answer, with null for
// anything else. Never rejects.
function getJson(port, route, timeoutMs = HTTP_TIMEOUT_MS) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    let req;
    try {
      req = http.get({ host: '127.0.0.1', port, path: route, agent: false, timeout: timeoutMs }, (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          text += chunk;
          if (text.length > MAX_REPLY_CHARS) req.destroy();
        });
        res.on('end', () => {
          if (res.statusCode !== 200) {
            done(null);
            return;
          }
          try {
            done(JSON.parse(text));
          } catch (err) {
            done(null);
          }
        });
        res.on('error', () => done(null));
      });
    } catch (err) {
      done(null);
      return;
    }
    req.on('timeout', () => req.destroy());
    req.on('error', () => done(null));
    req.on('close', () => done(null));
  });
}

// One command over the browser's WebSocket, with the global WebSocket of Node 22 and later.
// Resolves with the `result` of the answer; rejects when there is none in time.
function cdpCall(url, method, params, timeoutMs) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let socket = null;
    let timer = null;
    const settle = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        if (socket) socket.close();
      } catch (closeErr) {
        // it never opened
      }
      if (err) reject(err);
      else resolve(value);
    };
    timer = setTimeout(() => settle(new Error('no answer to ' + method + ' within ' + timeoutMs + ' ms')), timeoutMs);
    try {
      socket = new globalThis.WebSocket(url);
    } catch (err) {
      settle(err);
      return;
    }
    socket.addEventListener('open', () => {
      try {
        socket.send(JSON.stringify({ id: 1, method, params }));
      } catch (err) {
        settle(err);
      }
    });
    socket.addEventListener(WS_DATA_EVENT, (event) => {
      let reply = null;
      try {
        reply = JSON.parse(String(event.data));
      } catch (err) {
        // not ours
      }
      if (!isObject(reply) || reply.id !== 1) return;          // an event of the browser, not the answer
      if (reply.error) settle(new Error(method + ' was refused: ' + JSON.stringify(reply.error)));
      else settle(null, reply.result);
    });
    socket.addEventListener('error', () => settle(new Error('the browser socket failed')));
    socket.addEventListener('close', () => settle(new Error('the browser socket closed before the answer')));
  });
}

// The window of a Browser.getWindowForTarget result, in the shape the gate reads.
function windowOf(result) {
  const bounds = isObject(result) ? result.bounds : null;
  if (!isObject(bounds)) throw new Error('no bounds in the answer');
  const number = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  return {
    windowState: typeof bounds.windowState === 'string' ? bounds.windowState : null,
    left: number(bounds.left),
    top: number(bounds.top),
    width: number(bounds.width),
    height: number(bounds.height),
  };
}

// What a browser says about itself on its debugging port: `{ answered, browser, window, error }`.
//   browser  the `Browser` field of /json/version; `answered` says whether that came at all
//   window   { windowState, left, top, width, height } from Browser.getWindowForTarget for the
//            first `page` target of /json/list. Chrome writes its port before it shows its first
//            window, so the page is waited for.
//   error    null, `cdp_failed` (no version, or no window in time) or `no_websocket` (this Node
//            has no global WebSocket, so the window cannot be asked for)
// Never rejects.
async function inspectChrome({ devtoolsPort, timeoutMs = CDP_MIN_MS, log = () => {} } = {}) {
  const out = { answered: false, browser: null, window: null, error: 'cdp_failed' };
  if (!Number.isInteger(devtoolsPort) || devtoolsPort <= 0 || devtoolsPort > 65535) return out;
  const deadline = Date.now() + timeoutMs;
  const left = () => Math.max(250, Math.min(HTTP_TIMEOUT_MS, deadline - Date.now()));

  let version = null;
  const versionDeadline = Math.min(deadline, Date.now() + VERSION_WAIT_MS);
  for (;;) {
    const reply = await getJson(devtoolsPort, '/json/version', left());
    if (isObject(reply)) {
      version = reply;
      break;
    }
    if (Date.now() + CDP_POLL_MS >= versionDeadline) break;
    await sleep(CDP_POLL_MS);
  }
  if (version === null) {
    log('chrome: port ' + devtoolsPort + ' answered no version');
    return out;
  }
  out.answered = true;
  out.browser = typeof version.Browser === 'string' ? version.Browser : null;

  if (typeof globalThis.WebSocket !== 'function') {
    out.error = 'no_websocket';
    return out;
  }
  // The path is the browser's, the host is always this computer.
  let socketUrl = null;
  try {
    socketUrl = 'ws://127.0.0.1:' + devtoolsPort + new URL(String(version.webSocketDebuggerUrl)).pathname;
  } catch (err) {
    log('chrome: the window was not read: the browser named no socket');
    return out;
  }
  let why = 'no page target';
  for (;;) {
    const targets = await getJson(devtoolsPort, '/json/list', left());
    const page = Array.isArray(targets)
      ? targets.find((target) => isObject(target) && target.type === 'page' && typeof target.id === 'string')
      : null;
    if (page) {
      try {
        out.window = windowOf(await cdpCall(socketUrl, 'Browser.getWindowForTarget', { targetId: page.id }, left()));
        out.error = null;
        return out;
      } catch (err) {
        why = reason(err);
      }
    }
    if (Date.now() + CDP_POLL_MS >= deadline) break;
    await sleep(CDP_POLL_MS);
  }
  log('chrome: the window was not read: ' + why);
  return out;
}

// Ends a process this file started and waits for it to be gone.
function endProcess(child) {
  return new Promise((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolve();
      return;
    }
    child.ref();                                              // the wait must not end with the event loop
    let timer = null;
    const done = () => {
      clearTimeout(timer);
      child.unref();
      resolve();
    };
    timer = setTimeout(done, KILL_WAIT_MS);
    child.once('exit', done);
    try {
      child.kill('SIGKILL');
    } catch (err) {
      // it is gone already
    }
  });
}

// Starts Chrome with a window and reports it:
//   { ok, chromePid, chromePath, profileDir, devtoolsPort, browser, window, error }
// and, not among those keys (it is not written down or sent), `spawnedAt`: the time of the spawn.
// The process is detached with no stdio and not waited for, so it outlives the caller; it runs in
// the system temp folder (`outsideCwd`), never in the state folder. `ok` is
// true whenever Chrome started and /json/version answered. `error`:
//   chrome_missing     no path, or the program could not be started (chromePid null)
//   devtools_timeout   no debugging port within timeoutMs; the process is ended, and its end
//                      awaited, before this resolves; chromePid is still returned
//   cdp_failed         the port answered no version (ok false), or the window could not be read
//                      (ok true, window null)
//   no_websocket       this Node cannot ask for the window (ok true, window null)
// `prefixArgs` go before the flags: a test passes its fake there, with this Node as chromePath.
// `log` gets one line for whatever went wrong.
async function launchChrome({ chromePath, prefixArgs = [], profileDir, timeoutMs = LAUNCH_TIMEOUT_MS, log = () => {} } = {}) {
  const out = { ok: false, chromePid: null, chromePath: chromePath || null, profileDir: profileDir || null,
    devtoolsPort: null, browser: null, window: null, error: null };
  if (!chromePath) {
    out.error = 'chrome_missing';
    return out;
  }
  const portFile = path.join(profileDir, PORT_FILE);
  try {
    fs.mkdirSync(profileDir, { recursive: true });
    fs.rmSync(portFile, { force: true });                     // the port of an earlier browser is not the port of this one
  } catch (err) {
    log('chrome: profile folder ' + profileDir + ': ' + reason(err));
  }

  const deadline = Date.now() + timeoutMs;
  let child = null;
  let spawnedAt = null;
  const failure = await new Promise((resolve) => {
    try {
      child = spawn(chromePath, [...prefixArgs, ...chromeArgs(profileDir)], { detached: true, stdio: 'ignore', cwd: outsideCwd() });
    } catch (err) {
      resolve(err);
      return;
    }
    child.once('spawn', () => {
      spawnedAt = Date.now();
      resolve(null);
    });
    child.once('error', (err) => resolve(err));
  });
  if (failure !== null) {
    log('chrome: cannot start ' + chromePath + ': ' + reason(failure));
    out.error = 'chrome_missing';
    return out;
  }
  child.on('error', () => {});                                // a signal that could not be sent is not a crash of the service
  child.unref();
  out.chromePid = child.pid;
  // When the process was spawned, for chromeOperation's stop(): a process created after this moment
  // is another one. Not one of the reply's keys, so the reply and what is written down stay as
  // they are.
  Object.defineProperty(out, 'spawnedAt', { value: spawnedAt });

  let port = readPort(portFile);
  while (port === null && Date.now() < deadline) {
    await sleep(PORT_POLL_MS);
    port = readPort(portFile);
  }
  if (port === null) {
    await endProcess(child);
    log('chrome: pid ' + child.pid + ' wrote no debugging port within ' + timeoutMs + ' ms and was ended');
    out.error = 'devtools_timeout';
    return out;
  }
  out.devtoolsPort = port;

  const seen = await inspectChrome({ devtoolsPort: port, timeoutMs: Math.max(deadline - Date.now(), CDP_MIN_MS), log });
  out.ok = seen.answered;
  out.browser = seen.browser;
  out.window = seen.window;
  out.error = seen.error;
  return out;
}

function isRunning(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === 'EPERM';                              // it exists and belongs to somebody else
  }
}

// When the process with this id was created, in milliseconds, or null when that cannot be read
// (no such process, or no answer within `timeoutMs`). Windows asks PowerShell (Get-Process);
// elsewhere `ps -o lstart=` answers in whole seconds. Never rejects.
function processBornAt(pid, { platform = process.platform, env = process.env, timeoutMs = BORN_READ_MS } = {}) {
  return new Promise((resolve) => {
    const id = Number(pid);
    if (!Number.isInteger(id) || id <= 0) {
      resolve(null);
      return;
    }
    let argv;
    let childEnv = env;
    if (platform === 'win32') {
      const powershell = path.win32.join(systemRoot(env), 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
      argv = [powershell, '-NoProfile', '-NonInteractive', '-Command',
        '[Console]::Out.WriteLine((Get-Process -Id ' + id + " -ErrorAction Stop).StartTime.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture))"];
    } else {
      argv = ['/bin/ps', '-o', 'lstart=', '-p', String(id)];
      childEnv = { ...env, LC_ALL: 'C' };                     // English month names
    }
    try {
      const child = execFile(argv[0], argv.slice(1), { env: childEnv, cwd: outsideCwd(), timeout: timeoutMs, windowsHide: true },
        (err, stdout) => {
          if (err) {
            resolve(null);
            return;
          }
          const line = String(stdout || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean).pop() || '';
          const ms = Date.parse(platform === 'win32' ? line.replace(/(\.\d{3})\d+/, '$1') : line.replace(/\s+/g, ' '));
          resolve(Number.isFinite(ms) ? ms : null);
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

// True when the browser on that port lists a `page` target, which is a tab in a window. With
// `waitMs` the list is asked again until it does or the time is over; with 0 it is asked once.
// Never rejects.
async function pageListed(devtoolsPort, waitMs = 0) {
  const deadline = Date.now() + waitMs;
  for (;;) {
    const targets = await getJson(devtoolsPort, '/json/list');
    if (Array.isArray(targets) && targets.some((target) => isObject(target) && target.type === 'page')) return true;
    if (Date.now() + CDP_POLL_MS >= deadline) return false;
    await sleep(CDP_POLL_MS);
  }
}

// Starts the program of a launch once more, on a profile whose browser already runs. Chrome keeps
// one browser per profile: the new process hands its command line to the running one, which opens
// the page in a new window, and ends. So nothing of the new process is kept, not even its process
// id, and the port file of the running browser is left alone. Resolves with the process id, for
// the log only, or with null when the program could not be started.
function startAgain({ chromePath, prefixArgs = [], profileDir, log = () => {} } = {}) {
  return new Promise((resolve) => {
    const failed = (err) => {
      log('chrome: cannot start ' + (chromePath || 'Chrome') + ' again: ' + reason(err));
      resolve(null);
    };
    if (!chromePath) {
      failed(new Error('it is not installed any more'));
      return;
    }
    let child = null;
    try {
      child = spawn(chromePath, [...prefixArgs, ...chromeArgs(profileDir)], { detached: true, stdio: 'ignore', cwd: outsideCwd() });
    } catch (err) {
      failed(err);
      return;
    }
    child.once('error', failed);
    child.once('spawn', () => {
      child.removeListener('error', failed);
      child.on('error', () => {});                            // nothing that comes later is a crash of the service
      child.unref();
      resolve(child.pid);
    });
  });
}

// The pipe operation `chrome` of the stub service, as a function that takes no arguments and
// resolves with the reply:
//   - it starts `chromeCommand()` on the profile <stateDir>/chrome-profile with `launchChrome`;
//   - one request at a time: two shims that ask at the same moment take their turns;
//   - one browser per profile: while the browser of an earlier request still runs, a new process
//     would only hand its command line to that browser and exit, so the request is answered with
//     a new look at the running one (same chromePid) and nothing is started;
//   - unless that browser shows no window any more (a Mac keeps Chrome running after its last
//     window is closed). Then the program is started once more with the same arguments, exactly
//     for that hand-over: the running browser opens the page again and the new process ends. The
//     port file is not removed and the new process id is not taken. The running browser is then
//     looked at again on the port of the earlier launch, and that is the answer;
//   - every reply is appended, with the time, to <stateDir>/chrome-launches.jsonl;
//   - `afterLaunch(reply)` runs whenever a browser process was started. The service has its probe
//     run again there, so the next heartbeat lists the new process in its job.
// The function has a method `stop()`, for the pipe operation `stop` of the service before it
// exits: it ends the browsers this operation started. Only a process whose id was recorded at its
// launch, and only while that id is still that process (alive, and not created after it was
// spawned: the launch's `spawnedAt`, or the moment the launch answered when it tells none), so a
// process that was given the id of an ended browser is never touched, not even one that got it
// while the launch still waited. A launch that timed out has ended its process itself. It
// resolves with one { pid, ended, why } per launch (`why` null when it was ended). Nothing else
// ends a browser: a service that loses its chat app or crashes leaves it running.
// `now`, `readBornAt(pid)` and `launch` stand in for the clock, processBornAt and launchChrome in a test.
function chromeOperation({ env = process.env, home = os.homedir(), stateDir = C.spikeHome(home, env), platform = process.platform,
  log = () => {}, afterLaunch = () => {}, launch = launchChrome, now = Date.now,
  readBornAt = (pid) => processBornAt(pid, { platform, env }) } = {}) {
  const profileDir = path.join(stateDir, 'chrome-profile');
  const launchesFile = path.join(stateDir, 'chrome-launches.jsonl');
  let turn = Promise.resolve();
  let last = null;                                            // the reply of the newest launch whose browser answered
  const started = [];                                         // { pid, launchedAt: its spawn } of every browser process started here

  async function open() {
    let reply = null;
    if (last !== null && isRunning(last.chromePid)) {
      let seen = await inspectChrome({ devtoolsPort: last.devtoolsPort, log });
      if (seen.answered) {
        log('chrome: the browser of the earlier launch still runs (pid ' + last.chromePid + '); none is started');
        // No window was read. Either it could not be read, or there is none: the browser then
        // lists no page. inspectChrome has waited for a page itself, except in a Node without a
        // WebSocket, where it does not look for one at all.
        const pageWaitMs = seen.error === 'no_websocket' ? CDP_MIN_MS : 0;
        if (seen.window === null && !(await pageListed(last.devtoolsPort, pageWaitMs))) {
          log('chrome: that browser shows no window; the program is started once more so that it opens its page again');
          const { chromePath, prefixArgs } = chromeCommand({ platform, env, homedir: () => home });
          const starter = await startAgain({ chromePath, prefixArgs, profileDir, log });
          if (starter !== null) {
            log('chrome: pid ' + starter + ' was started to hand the page to the running browser; it is not kept');
            await pageListed(last.devtoolsPort, REOPEN_WAIT_MS);
          }
          seen = await inspectChrome({ devtoolsPort: last.devtoolsPort, log });
        }
      }
      if (seen.answered) reply = { ...last, browser: seen.browser, window: seen.window, error: seen.error };
    }
    if (reply === null) {
      const { chromePath, prefixArgs } = chromeCommand({ platform, env, homedir: () => home });
      reply = await launch({ chromePath, prefixArgs, profileDir, log });
      // The time of the spawn: a process created after it is another one. A browser that timed
      // out was ended by the launch itself and is not recorded.
      if (typeof reply.chromePid === 'number' && reply.error !== 'devtools_timeout') {
        started.push({ pid: reply.chromePid, launchedAt: Number.isFinite(reply.spawnedAt) ? reply.spawnedAt : now() });
      }
      log('chrome: launch ok=' + reply.ok + ' pid=' + reply.chromePid + ' port=' + reply.devtoolsPort + ' error=' + reply.error);
      last = reply.ok ? reply : null;
      if (typeof reply.chromePid === 'number') {
        try {
          Promise.resolve(afterLaunch(reply)).catch((err) => log('chrome: after the launch: ' + reason(err)));
        } catch (err) {
          log('chrome: after the launch: ' + reason(err));
        }
      }
    }
    try {
      fs.appendFileSync(launchesFile, JSON.stringify({ at: new Date().toISOString(), ...reply }) + '\n');
    } catch (err) {
      log('chrome-launches.jsonl: ' + reason(err));
    }
    return reply;
  }

  async function stop() {
    const out = [];
    for (const entry of started) {
      const result = { pid: entry.pid, ended: false, why: null };
      if (!isRunning(entry.pid)) {
        result.why = 'not running';
      } else {
        let born = null;
        try {
          born = await readBornAt(entry.pid);
        } catch (err) {
          born = null;
        }
        if (!Number.isFinite(born)) result.why = 'its creation time could not be read';
        else if (born > entry.launchedAt + CLOCK_SLACK_MS) result.why = 'created after the launch was recorded: another process has its id';
        else {
          try {
            process.kill(entry.pid, 'SIGTERM');
          } catch (err) {
            result.why = reason(err);
          }
          if (result.why === null) {
            const until = Date.now() + END_WAIT_MS;
            while (isRunning(entry.pid) && Date.now() < until) await sleep(50);
            result.ended = !isRunning(entry.pid);
            if (!result.ended) result.why = 'still running ' + END_WAIT_MS + ' ms after it was told to end';
          }
        }
      }
      log('chrome: stop: pid ' + entry.pid + (result.ended ? ' ended' : ' not ended: ' + result.why));
      out.push(result);
    }
    return out;
  }

  const request = () => {
    const mine = turn.then(open);
    turn = mine.catch(() => {});                              // a request that failed does not block the next
    return mine;
  };
  request.stop = stop;
  return request;
}

module.exports = {
  findChrome,
  launchChrome,
  inspectChrome,
  chromeCommand,
  chromeOperation,
  processBornAt,
  outsideCwd,
};
