'use strict';

// The installer of the bundled agent gates spike (plan 08). Throwaway spike code.
//
// `install()` runs inside the chat app, called by the shim. It copies the Node runtime and the
// stub engine service from the bundle to the state folder (`spikeHome()`), writes the task
// definition (Windows) or the LaunchAgent (macOS) and registers it with the operating system.
//
// Steps, in order. Each is reported as { name, argv?, exitCode?, stdout?, stderr?, error? }, and a
// step that fails ends the install:
//   state-folder  only when the state folder is refused (`stateFolderRefusal`): it is a link, or
//               it is or lies inside a folder of the product. Nothing else is done then.
//   lock        an exclusive mkdir of <spikeHome>/install.lock. A held lock is waited on for up to
//               20 s. A lock nobody has touched for LOCK_STALE_MS is taken over. Whoever gets the
//               lock deletes the leftover *.tmp-* files of an install that was cut short.
//   copy        the runtime, then service/, probes/ and common/. The runtime is
//               <bundleRoot>/runtime/<node name> when the bundle carries one, otherwise the binary
//               this process runs on, unless that is Electron (`runtime_missing`).
//   definition  <spikeHome>/engine-task.xml, or ~/Library/LaunchAgents/<label>.plist. On Windows
//               the user's SID comes from whoami.exe, run through the same runner as every other
//               OS command.
//   unload      macOS only, and only when the job is already loaded: `launchctl bootstrap` refuses
//               a loaded job. On Windows `/Create ... /F` replaces an existing task by itself.
//   register    the `register` command of os-registration.js.
//
// What holds whatever happens (a chat app starts two shims at the same moment, and ends a shim
// without warning):
//   - A file under the state folder is complete or absent, never half-written: every file is
//     written to <name>.tmp-<pid> and renamed into place.
//   - A destination whose SHA-256 already matches its source is left alone, so a second install
//     does not touch the binary a running service was started from.
//   - The lock is released in every outcome. A shim that dies while it holds the lock leaves a
//     lock that goes stale, and the next install takes it over.
//
// Every OS command is an argv array run without a shell, with a 20 s limit.
//
// Test-only environment, besides that of the service: AUTOLANDER_SPIKE_FAKE_OS=1 (every OS
// command is appended to <spikeHome>/os-calls.jsonl as { at, argv } and answered with exit code 0
// instead of being run), AUTOLANDER_SPIKE_LOCK_STALE_MS (replaces LOCK_STALE_MS),
// AUTOLANDER_SPIKE_TEST_PAUSE_COPY=1 (a wait of 60 s after half of the runtime's temporary file
// has been written).

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const C = require('../common/constants');
const { envGet } = require('../service/engine-service');
const { windowsTaskXml, encodeTaskXml, macPlist, registrationCommands, taskNameFor } = require('./os-registration');

const fsp = fs.promises;

const COMMAND_TIMEOUT_MS = 20000;
const LOCK_WAIT_MS = 20000;
const LOCK_POLL_MS = 50;
// How long a lock folder that cannot be made, and is not there either, is tried again. On Windows
// a folder that is being deleted refuses a new one of its name for a moment.
const LOCK_DENIED_MS = 2000;
const LOCK_NAME = 'install.lock';
const OWNER_NAME = 'owner.json';
const OUTPUT_CHARS = 2000;
const COPY_CHUNK_BYTES = 1024 * 1024;
const PAUSE_COPY_MS = 60000;
const COPIED_FOLDERS = ['service', 'probes', 'common'];
// What the fake runner answers for whoami.exe /user /fo csv /nh.
const FAKE_WHOAMI_ROW = '"x","S-1-5-21-0-0-0-1000"';
// A file another process holds for a moment (a virus scanner, a reader) fails with one of these.
const HELD_CODES = ['EPERM', 'EACCES', 'EBUSY'];
// launchd unloads a job in its own time, and `bootstrap` fails until it has.
const REGISTER_RETRIES = 3;
const REGISTER_RETRY_MS = 1000;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
// The text of an error, without the name of its class.
const reason = (err) => String(err).replace(/^[A-Za-z]*Error: /, '');
const cut = (text) => String(text == null ? '' : text).slice(0, OUTPUT_CHARS);
const nodeName = (platform = process.platform) => (platform === 'win32' ? 'node.exe' : 'node');

function systemRoot(env = process.env) {
  return envGet(env, 'SystemRoot') || envGet(env, 'windir') || 'C:\\Windows';
}

// The user name the task and the pipe are named after: the one the OS reports, as the service
// reads it too, so that both arrive at the same names.
function currentUserName(env = process.env) {
  try {
    return os.userInfo().username;
  } catch (err) {
    return envGet(env, 'USERNAME') || envGet(env, 'USER') || 'user';
  }
}

// --- the state folder ------------------------------------------------------------------------------

// The folders of the product under <home>/.autolander, which the spike never uses as its state folder.
const PRODUCT_FOLDERS = ['data', 'agent'];

// True when `child` is `base` or lies inside it. Windows and macOS ignore case in a path.
function liesInside(child, base, platform = process.platform) {
  const fold = (p) => (platform === 'win32' || platform === 'darwin' ? p.toLowerCase() : p);
  const rel = path.relative(fold(path.resolve(base)), fold(path.resolve(child)));
  return rel === '' || (rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel));
}

// Why `install` and `remove` refuse the state folder, or null. They tell the spike's entries apart
// by name only, so the state folder is never a link (a symbolic link, or a junction on Windows:
// what is written or deleted there would land in its target) and never is, nor lies inside, a
// folder of the product (<home>/.autolander/data, <home>/.autolander/agent).
function stateFolderRefusal(stateDir, { home = os.homedir(), platform = process.platform } = {}) {
  let stat = null;
  try {
    stat = fs.lstatSync(stateDir);
  } catch (err) {
    // not there yet
  }
  if (stat !== null && stat.isSymbolicLink()) return 'refused: the state folder ' + stateDir + ' is a link (a symbolic link or a junction)';
  for (const name of PRODUCT_FOLDERS) {
    const base = path.join(home, '.autolander', name);
    if (liesInside(stateDir, base, platform)) return 'refused: the state folder ' + stateDir + ' is or lies inside ' + base + ', a folder of the product';
  }
  return null;
}

// --- OS commands -----------------------------------------------------------------------------------

// Runs one command without a shell. Resolves with { exitCode, stdout, stderr } whenever the
// command ran to its end, whatever its exit code; rejects when it could not be started or was
// stopped at the time limit.
function realRunner(env = process.env, timeoutMs = COMMAND_TIMEOUT_MS) {
  return (argv) => new Promise((resolve, reject) => {
    let child;
    try {
      child = execFile(argv[0], argv.slice(1), { env, timeout: timeoutMs, windowsHide: true, maxBuffer: 4 * 1024 * 1024 },
        (err, stdout, stderr) => {
          if (!err) resolve({ exitCode: 0, stdout, stderr });
          else if (typeof err.code === 'number') resolve({ exitCode: err.code, stdout, stderr });
          else if (err.killed) reject(new Error('timed out after ' + timeoutMs + ' ms'));
          else reject(new Error('did not run: ' + (err.code || reason(err))));
        });
    } catch (err) {
      reject(new Error('did not run: ' + reason(err)));
      return;
    }
    if (child.stdin) {
      child.stdin.on('error', () => {});
      child.stdin.end();                                      // a command that asks a question gets no answer
    }
  });
}

// The runner of AUTOLANDER_SPIKE_FAKE_OS=1: nothing is run. Each command is written down in
// <stateDir>/os-calls.jsonl and answered with exit code 0, and whoami with a made-up SID.
// `silent()` is asked before each line: the shim says yes once it has removed the state folder.
function fakeRunner({ stateDir, silent = () => false }) {
  const journal = path.join(stateDir, 'os-calls.jsonl');
  return async (argv) => {
    if (!silent()) {
      fs.mkdirSync(stateDir, { recursive: true });
      fs.appendFileSync(journal, JSON.stringify({ at: new Date().toISOString(), argv }) + '\n');
    }
    const whoami = path.win32.basename(String(argv[0])).toLowerCase() === 'whoami.exe';
    return { exitCode: 0, stdout: whoami ? FAKE_WHOAMI_ROW + '\r\n' : '', stderr: '' };
  };
}

function makeRunner({ env = process.env, stateDir, silent } = {}) {
  if (envGet(env, 'AUTOLANDER_SPIKE_FAKE_OS') === '1') return fakeRunner({ stateDir, silent });
  return realRunner(env);
}

// Runs one command as a step. The step is in `steps` from the moment the command starts, so a
// caller that stops waiting still sees which command was running. Never rejects.
async function commandStep(steps, name, argv, runner) {
  const step = { name, argv };
  steps.push(step);
  try {
    const r = await runner(argv);
    step.exitCode = r.exitCode;
    step.stdout = cut(r.stdout);
    step.stderr = cut(r.stderr);
  } catch (err) {
    step.error = reason(err);
  }
  return step;
}

// Everything the operating system is told about the service of the current user: where the
// runtime and the service sit, where the definition is written, and the exact commands. The shim
// uses the same object for start and remove. Throws for an OS the spike does not cover.
function registration({ platform = process.platform, env = process.env, home = os.homedir(), userName, uid } = {}) {
  const stateDir = C.spikeHome(home, env);
  const base = {
    platform,
    stateDir,
    runtime: path.join(stateDir, 'runtime', nodeName(platform)),
    serviceJs: path.join(stateDir, 'service', 'engine-service.js'),
  };
  if (platform === 'win32') {
    const root = systemRoot(env);
    const taskName = taskNameFor(userName === undefined ? currentUserName(env) : userName);
    const definitionPath = path.join(stateDir, 'engine-task.xml');
    return { ...base, taskName, definitionPath, systemRoot: root,
      commands: registrationCommands({ platform, taskName, xmlPath: definitionPath, systemRoot: root }) };
  }
  if (platform === 'darwin') {
    const definitionPath = path.join(home, 'Library', 'LaunchAgents', C.LAUNCH_LABEL + '.plist');
    const id = uid !== undefined ? uid : typeof process.getuid === 'function' ? process.getuid() : null;
    return { ...base, taskName: null, definitionPath, systemRoot: null,
      commands: registrationCommands({ platform, plistPath: definitionPath, uid: id }) };
  }
  throw new Error('unsupported platform ' + String(platform));
}

// The SID in the output of `whoami /user /fo csv /nh`, which is one row: "<domain>\<user>","<SID>".
function sidFromWhoami(stdout) {
  for (const line of String(stdout == null ? '' : stdout).split(/\r?\n/)) {
    const found = /,\s*"?(S-1-\d+(?:-\d+)+)"?\s*$/.exec(line);
    if (found) return found[1];
  }
  return null;
}

// --- the lock --------------------------------------------------------------------------------------
//
// The lock is a folder, because making a folder either succeeds or fails with EEXIST for every
// caller at once. It holds owner.json with a token only its maker knows. The holder touches
// owner.json while it works; the age of a lock is the time since the newer of the folder's and
// that file's modification times.

function lockStaleMs(env = process.env) {
  const given = Number(envGet(env, 'AUTOLANDER_SPIKE_LOCK_STALE_MS'));
  return Number.isFinite(given) && given > 0 ? given : C.LOCK_STALE_MS;
}

// { ageMs, token } of a lock folder, or null when there is none.
function readLock(lockDir) {
  let newest;
  try {
    newest = fs.statSync(lockDir).mtimeMs;
  } catch (err) {
    return null;
  }
  let token = null;
  try {
    const owner = path.join(lockDir, OWNER_NAME);
    newest = Math.max(newest, fs.statSync(owner).mtimeMs);
    token = JSON.parse(fs.readFileSync(owner, 'utf8')).token;
  } catch (err) {
    // its maker died before it wrote the file, or is writing it now
  }
  return { ageMs: Date.now() - newest, token: typeof token === 'string' ? token : null };
}

// Moves a stale lock out of the way. A rename succeeds for one caller only, so of several shims
// that see the same stale lock one takes it over. True when the lock is gone.
function takeOverLock(lockDir, staleToken) {
  const aside = lockDir + '.stale-' + process.pid + '-' + crypto.randomBytes(4).toString('hex');
  try {
    fs.renameSync(lockDir, aside);
  } catch (err) {
    return false;                                             // released or taken over by another shim just now
  }
  const moved = readLock(aside);
  if (moved !== null && moved.token !== staleToken) {
    // Not the lock that was judged stale: another shim took that one over and made its own in
    // the meantime. It goes back where it was.
    try {
      fs.renameSync(aside, lockDir);
      return false;
    } catch (err) {
      // Its place is taken again. Its maker finds out when it releases and has worked without a
      // lock; the temporary names per process and the renames keep every file whole even then.
    }
  }
  try {
    fs.rmSync(aside, { recursive: true, force: true });
  } catch (err) {
    // The next holder of the lock deletes it with the other leftovers.
  }
  return true;
}

// Resolves with the lock once this process holds it. Rejects with `lock_busy` when another
// process still holds it after `waitMs`.
async function acquireLock(stateDir, { staleMs = C.LOCK_STALE_MS, waitMs = LOCK_WAIT_MS } = {}) {
  const lockDir = path.join(stateDir, LOCK_NAME);
  const owner = path.join(lockDir, OWNER_NAME);
  const token = process.pid + '-' + crypto.randomBytes(8).toString('hex');
  const askedAt = Date.now();
  let tookOver = false;
  let deniedSince = null;
  for (;;) {
    let made = false;
    try {
      fs.mkdirSync(lockDir);
      made = true;
    } catch (err) {
      if (err.code !== 'EEXIST' && !HELD_CODES.includes(err.code)) throw err;
      if (err.code !== 'EEXIST' && !fs.existsSync(lockDir)) {
        if (deniedSince === null) deniedSince = Date.now();
        if (Date.now() - deniedSince >= LOCK_DENIED_MS) throw err;      // the state folder cannot be written
      } else {
        deniedSince = null;
      }
    }
    if (made) {
      try {
        fs.writeFileSync(owner, JSON.stringify({ token, pid: process.pid, at: new Date().toISOString() }) + '\n');
      } catch (err) {
        fs.rmSync(lockDir, { recursive: true, force: true });
        throw err;
      }
      const lock = { lockDir, owner, token, tookOver, waitedMs: Date.now() - askedAt, timer: null, atExit: null };
      // While the holder works its lock stays fresh, however long a step takes.
      lock.timer = setInterval(() => {
        try {
          const now = new Date();
          fs.utimesSync(owner, now, now);
        } catch (err) {
          // the lock was taken away; the release finds out
        }
      }, Math.max(25, Math.floor(staleMs / 4)));
      lock.timer.unref();
      // A process that exits in the middle of an install (the chat app closed its stdin) gives the
      // lock back on its way out, so the next install does not have to wait for it to go stale.
      // Only a process that is ended from outside leaves its lock behind.
      lock.atExit = () => releaseLock(lock);
      process.once('exit', lock.atExit);
      return lock;
    }
    const seen = readLock(lockDir);
    if (seen !== null && seen.ageMs > staleMs && takeOverLock(lockDir, seen.token)) {
      tookOver = true;
      continue;
    }
    if (Date.now() - askedAt >= waitMs) throw new Error('lock_busy');
    await sleep(LOCK_POLL_MS);
  }
}

// Removes the lock when it is still this process's. False when it had been taken over.
function releaseLock(lock) {
  clearInterval(lock.timer);
  if (lock.atExit !== null) process.removeListener('exit', lock.atExit);
  try {
    if (JSON.parse(fs.readFileSync(lock.owner, 'utf8')).token !== lock.token) return false;
  } catch (err) {
    return false;
  }
  try {
    fs.rmSync(lock.lockDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  } catch (err) {
    return false;                                             // it goes stale and is taken over
  }
  return true;
}

function listNames(dir) {
  try {
    return fs.readdirSync(dir);
  } catch (err) {
    return [];
  }
}

// Deletes the entries of `dir` whose names start with `prefix`. Returns how many there were.
function removeNamed(dir, prefix) {
  let count = 0;
  for (const name of listNames(dir)) {
    if (!name.startsWith(prefix)) continue;
    count += 1;
    try {
      fs.rmSync(path.join(dir, name), { recursive: true, force: true });
    } catch (err) {
      // still held by a process that is on its way out; the next install tries again
    }
  }
  return count;
}

// True when the entry is a symbolic link or a junction. A missing entry is none.
function isLink(file) {
  try {
    return fs.lstatSync(file).isSymbolicLink();
  } catch (err) {
    return false;
  }
}

// Removes a link itself, never what it points to.
function unlinkOnly(file) {
  try {
    fs.unlinkSync(file);
  } catch (err) {
    try {
      fs.rmdirSync(file);                                     // a link to a folder, where unlink refuses one
    } catch (again) {
      // still held by a process that is on its way out; the next install tries again
    }
  }
}

// Deletes what an install that was cut short left behind: every *.tmp-* entry under the folders
// the installer writes, and a lock that was moved aside and never deleted. Only the holder of the
// lock calls this, so no entry it finds belongs to a running install. The heartbeat's own
// temporary file sits in the state folder itself and is not touched. It never follows a link: a
// copied folder, or an entry in one, that is a link is unlinked, not walked, so nothing outside
// the state folder is deleted; the copy then writes a folder of its own there.
function removeLeftovers(stateDir) {
  let count = removeNamed(stateDir, LOCK_NAME + '.stale-');
  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        count += 1;
        unlinkOnly(full);
      } else if (entry.name.includes('.tmp-')) {
        count += 1;
        try {
          fs.rmSync(full, { recursive: true, force: true });
        } catch (err) {
          // as above
        }
      } else if (entry.isDirectory()) {
        walk(full);
      }
    }
  };
  for (const folder of ['runtime', ...COPIED_FOLDERS]) {
    const top = path.join(stateDir, folder);
    if (isLink(top)) {
      count += 1;
      unlinkOnly(top);
    } else {
      walk(top);
    }
  }
  return count;
}

// --- copying ---------------------------------------------------------------------------------------

function sha256File(file) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    fs.createReadStream(file)
      .on('error', reject)
      .on('data', (chunk) => hash.update(chunk))
      .on('end', () => resolve(hash.digest('hex')));
  });
}

function isFile(file) {
  try {
    return fs.statSync(file).isFile();
  } catch (err) {
    return false;
  }
}

// The files under `dir`, as paths relative to it. Empty when there is no such folder.
function listFiles(dir, prefix = '') {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (err) {
    return [];
  }
  const out = [];
  for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
    if (entry.isDirectory()) out.push(...listFiles(path.join(dir, entry.name), path.join(prefix, entry.name)));
    else if (entry.isFile()) out.push(path.join(prefix, entry.name));
  }
  return out;
}

async function renameOver(tmp, dest) {
  for (let attempt = 1; ; attempt += 1) {
    try {
      await fsp.rename(tmp, dest);
      return;
    } catch (err) {
      if (attempt >= 6 || !HELD_CODES.includes(err.code)) throw err;
      await sleep(50 * attempt);
    }
  }
}

// Writes `data` to <dest>.tmp-<pid> and renames it into place.
async function writeWhole(dest, data) {
  await fsp.mkdir(path.dirname(dest), { recursive: true });
  const tmp = dest + '.tmp-' + process.pid;
  try {
    await fsp.writeFile(tmp, data);
    await renameOver(tmp, dest);
  } catch (err) {
    await fsp.rm(tmp, { force: true }).catch(() => {});
    throw err;
  }
}

// Copies `src` to `dest` unless `dest` already holds the same bytes. The copy goes chunk by chunk
// to <dest>.tmp-<pid>, is flushed to the disk and renamed, so `dest` is the old file or the whole
// new one at every moment. Resolves with true when it copied.
async function copyIfChanged(src, dest, { pauseAtHalf = false } = {}) {
  const size = (await fsp.stat(src)).size;
  let present = null;
  try {
    present = await fsp.stat(dest);
  } catch (err) {
    // nothing there yet
  }
  if (present !== null && present.isFile() && present.size === size && await sha256File(dest) === await sha256File(src)) return false;

  await fsp.mkdir(path.dirname(dest), { recursive: true });
  const tmp = dest + '.tmp-' + process.pid;
  try {
    const input = await fsp.open(src, 'r');
    try {
      const output = await fsp.open(tmp, 'w');
      try {
        const chunk = Buffer.allocUnsafe(COPY_CHUNK_BYTES);
        let written = 0;
        let paused = !pauseAtHalf;
        for (;;) {
          const { bytesRead } = await input.read(chunk, 0, chunk.length, null);
          if (bytesRead === 0) break;
          let offset = 0;
          while (offset < bytesRead) offset += (await output.write(chunk, offset, bytesRead - offset, null)).bytesWritten;
          written += bytesRead;
          if (!paused && written >= size / 2) {
            paused = true;
            await sleep(PAUSE_COPY_MS);                       // test only: here a test ends this process
          }
        }
        await output.sync();
      } finally {
        await output.close();
      }
    } finally {
      await input.close();
    }
    await renameOver(tmp, dest);
  } catch (err) {
    await fsp.rm(tmp, { force: true }).catch(() => {});
    throw err;
  }
  return true;
}

// The `copy` step. Resolves with the SHA-256 of the runtime as it now is in the state folder.
async function copyBundle({ bundleRoot, stateDir, platform, env, self, step }) {
  const name = nodeName(platform);
  const bundled = path.join(bundleRoot, 'runtime', name);
  let source;
  if (isFile(bundled)) {
    source = bundled;                                         // the Claude bundle carries the runtime
    step.runtimeSource = 'bundle';
  } else if (self.electron === undefined) {
    source = self.execPath;                                   // the ChatGPT launcher started the shim on the official binary
    step.runtimeSource = 'execPath';
  } else {
    throw new Error('runtime_missing');
  }
  step.copied = 0;
  step.unchanged = 0;
  const count = (copied) => {
    if (copied) step.copied += 1;
    else step.unchanged += 1;
  };

  const runtime = path.join(stateDir, 'runtime', name);
  count(await copyIfChanged(source, runtime, { pauseAtHalf: envGet(env, 'AUTOLANDER_SPIKE_TEST_PAUSE_COPY') === '1' }));
  // The modes inside a zip made on a Windows build machine are not trusted.
  if (platform !== 'win32') await fsp.chmod(runtime, 0o755);

  for (const folder of COPIED_FOLDERS) {
    const from = path.join(bundleRoot, folder);
    const files = listFiles(from);
    if (files.length === 0) throw new Error('bundle_incomplete: no files in ' + folder);
    for (const file of files) count(await copyIfChanged(path.join(from, file), path.join(stateDir, folder, file)));
  }
  return sha256File(runtime);
}

// The `definition` step.
async function writeDefinition({ reg, variant, runner, step }) {
  step.file = reg.definitionPath;
  removeNamed(path.dirname(reg.definitionPath), path.basename(reg.definitionPath) + '.tmp-');
  if (reg.platform === 'win32') {
    const whoami = [path.win32.join(reg.systemRoot, 'System32', 'whoami.exe'), '/user', '/fo', 'csv', '/nh'];
    step.argv = whoami;
    const r = await runner(whoami);
    step.exitCode = r.exitCode;                               // its output names the account and is not kept
    const userSid = r.exitCode === 0 ? sidFromWhoami(r.stdout) : null;
    if (userSid === null) {
      step.stderr = cut(r.stderr);
      throw new Error('sid_unavailable');
    }
    const xml = windowsTaskXml({ userSid, nodeExe: reg.runtime, serviceJs: reg.serviceJs, spikeHome: reg.stateDir,
      taskName: reg.taskName, variant, systemRoot: reg.systemRoot });
    await writeWhole(reg.definitionPath, encodeTaskXml(xml));
    return;
  }
  // launchd opens the two log files the plist names, but does not make their folder.
  await fsp.mkdir(path.join(reg.stateDir, 'logs'), { recursive: true });
  await writeWhole(reg.definitionPath, macPlist({ nodeBin: reg.runtime, serviceJs: reg.serviceJs, spikeHome: reg.stateDir }));
}

// The `register` step, and `unload` before it where it is needed. True when the registration
// command exited 0.
async function registerWithOs({ platform, commands, runner, steps, retryMs = REGISTER_RETRY_MS }) {
  if (!Array.isArray(commands.register) || commands.register.length === 0) {
    steps.push({ name: 'register', error: 'no registration command' });
    return false;
  }
  let unloaded = false;
  if (platform === 'darwin') {
    let loaded = false;
    try {
      loaded = (await runner(commands.query)).exitCode === 0;
    } catch (err) {
      // not known; `bootstrap` says so if the job is loaded
    }
    if (loaded) {
      unloaded = true;
      for (const argv of commands.remove) {
        if ((await commandStep(steps, 'unload', argv, runner)).error !== undefined) return false;
      }
    }
  }
  for (const argv of commands.register) {
    let step = await commandStep(steps, 'register', argv, runner);
    for (let attempts = 2; unloaded && step.error === undefined && step.exitCode !== 0 && attempts <= REGISTER_RETRIES + 1; attempts += 1) {
      await sleep(retryMs);
      steps.pop();
      step = await commandStep(steps, 'register', argv, runner);
      step.attempts = attempts;
    }
    if (step.error !== undefined || step.exitCode !== 0) return false;
  }
  return true;
}

// install({ variant, bundleRoot, home, env, runner }) → { ok, variant, runtimeSha256, steps }
//
// `ok` is true when no step has an `error` and `register` exited 0. `variant` is the task variant
// this install installs ('T1' or 'T2'), so the saved call says which definition a run measured.
// `runtimeSha256` is the hash of
// the runtime in the state folder after the copy, null when the copy did not get that far.
// Besides the five parameters above: `steps` is the array the steps are added to as they start
// (the shim reads it when a call runs out of time), and `platform`, `userName`, `lockWaitMs` and
// `self` (the binary this process runs on) stand in for the real thing in a test.
async function install({ variant = 'T1', bundleRoot, home = os.homedir(), env = process.env, runner, platform = process.platform,
  userName, steps = [], lockWaitMs = LOCK_WAIT_MS,
  self = { execPath: process.execPath, electron: process.versions.electron } } = {}) {
  if (variant !== 'T1' && variant !== 'T2') throw new Error('unknown task variant ' + String(variant));
  if (typeof bundleRoot !== 'string' || bundleRoot === '') throw new Error('a bundle root is needed');
  const stateDir = C.spikeHome(home, env);
  const result = { ok: false, variant, runtimeSha256: null, steps };
  const refusal = stateFolderRefusal(stateDir, { home, platform });
  if (refusal !== null) {
    steps.push({ name: 'state-folder', path: stateDir, error: refusal });
    return result;
  }
  const run = runner || makeRunner({ env, stateDir });
  let lock = null;
  let step = null;
  const begin = (name) => {
    step = { name };
    steps.push(step);
  };
  try {
    begin('lock');
    await fsp.mkdir(stateDir, { recursive: true });
    lock = await acquireLock(stateDir, { staleMs: lockStaleMs(env), waitMs: lockWaitMs });
    step.waitedMs = lock.waitedMs;
    step.tookOver = lock.tookOver;
    step.leftovers = removeLeftovers(stateDir);

    begin('copy');
    result.runtimeSha256 = await copyBundle({ bundleRoot, stateDir, platform, env, self, step });

    begin('definition');
    const reg = registration({ platform, env, home, userName });
    await writeDefinition({ reg, variant, runner: run, step });

    step = null;
    const registered = await registerWithOs({ platform, commands: reg.commands, runner: run, steps });
    result.ok = registered && steps.every((s) => s.error === undefined);
  } catch (err) {
    if (step !== null) step.error = reason(err);
    else steps.push({ name: 'register', error: reason(err) });
  } finally {
    if (lock !== null) releaseLock(lock);
  }
  return result;
}

module.exports = {
  install,
  registration,
  makeRunner,
  realRunner,
  fakeRunner,
  commandStep,
  registerWithOs,
  acquireLock,
  releaseLock,
  removeLeftovers,
  stateFolderRefusal,
  copyIfChanged,
  sha256File,
  sidFromWhoami,
  currentUserName,
  systemRoot,
  nodeName,
  COMMAND_TIMEOUT_MS,
  LOCK_WAIT_MS,
  LOCK_NAME,
};
