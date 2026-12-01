'use strict';

// The Windows task definition, the macOS LaunchAgent and the exact OS commands of the bundled
// agent gates spike (plan 08). Throwaway spike code.
//
// Everything here is pure: the only files read are the two templates in ../os/, and nothing is
// run. The installer writes the rendered definition to disk and runs the commands; the outside
// probe runs `query`. Every builder works for its target OS whatever the host is (path.win32 for
// Windows, path.posix for macOS), so the tests are the same on both.
//
// How the task definition (../os/engine-task.template.xml) maps to spec 10.4:
//   - starts at sign-in of that one user: LogonTrigger with the user's SID
//   - runs in the interactive session, never elevated: InteractiveToken, LeastPrivilege
//   - no time limit: ExecutionTimeLimit PT0S (the default is 72 hours)
//   - no battery condition: both battery settings false
//   - normal priority: 4 (the default 7 is below normal, and Chrome would inherit it)
//   - one instance: MultipleInstancesPolicy IgnoreNew
// The LaunchAgent (../os/engine-agent.template.plist) says the same in launchd's words: RunAtLoad
// in the user's gui domain, session type Aqua, ProcessType Interactive, one job per label.
// Neither restarts a service that died (no restart setting, KeepAlive false): a killed service
// stays dead, so the survival measurements mean something.
//
// Two rules keep a run from ever touching anything that is not the spike's own:
//   - a Windows command is built only for a task name made of TASK_PREFIX and a sanitized user name,
//   - a macOS command only ever names the job LAUNCH_LABEL.
// Every command is an argv array that starts with an absolute path, never a shell string, so a
// profile path with a space or an ampersand needs no quoting there.

const fs = require('node:fs');
const path = require('node:path');
const { TASK_PREFIX, LAUNCH_LABEL, sanitizeUser } = require('../common/constants');

const OS_DIR = path.join(__dirname, '..', 'os');
const TASK_TEMPLATE = 'engine-task.template.xml';
const PLIST_TEMPLATE = 'engine-agent.template.plist';
const LAUNCHCTL = '/bin/launchctl';

const XML_ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' };
// Characters XML 1.0 cannot carry at all, escaped or not.
const NOT_XML = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/;
// A security identifier as whoami prints it, for example S-1-5-21-1-2-3-1001.
const SID = /^S-1-\d+(?:-\d+)+$/;
// A drive path or a UNC path. path.win32.isAbsolute would also take a POSIX path such as /Users/x.
const WINDOWS_ABSOLUTE = /^(?:[A-Za-z]:[\\/]|\\\\[^\\/])/;

// A value as it is shown in an error.
const show = (value) => (typeof value === 'string' ? JSON.stringify(value) : String(value));

function windowsPath(name, value) {
  if (typeof value !== 'string' || !WINDOWS_ABSOLUTE.test(value)) throw new Error(name + ' must be an absolute path, got ' + show(value));
  return value;
}

function posixPath(name, value) {
  if (typeof value !== 'string' || !path.posix.isAbsolute(value)) throw new Error(name + ' must be an absolute path, got ' + show(value));
  return value;
}

// A path that can stand between double quotes on a Windows command line. No Windows path holds a
// double quote, and one that ends with a backslash would swallow the closing quote.
function quotablePath(name, value) {
  windowsPath(name, value);
  if (value.includes('"') || value.endsWith('\\')) throw new Error(name + ' cannot be quoted on a command line: ' + show(value));
  return value;
}

// A parameter only some of the commands need: null when it was not given, checked when it was.
function optional(check, name, value) {
  return value === undefined || value === null ? null : check(name, value);
}

// Replaces every {{NAME}} with the XML-escaped value of vars.NAME, in one pass: a value is taken
// as it is, so a `$` in it means nothing and a `{{` in it is not expanded again. A placeholder
// without a value (a non-empty string or a finite number) throws an error that names it, and so
// does a value holding a character no XML document can carry.
function renderTemplate(text, vars) {
  if (typeof text !== 'string') throw new TypeError('the template must be a string');
  const own = (name) => (vars !== null && typeof vars === 'object' && Object.prototype.hasOwnProperty.call(vars, name) ? vars[name] : undefined);
  return text.replace(/\{\{([^{}]*)\}\}/g, (_, name) => {
    const value = own(name);
    const usable = (typeof value === 'string' && value !== '') || (typeof value === 'number' && Number.isFinite(value));
    if (!usable) throw new Error('no value for placeholder ' + name);
    const plain = String(value);
    if (NOT_XML.test(plain) || !plain.isWellFormed()) throw new Error('the value of placeholder ' + name + ' holds a character XML cannot carry');
    return plain.replace(/[&<>"']/g, (ch) => XML_ENTITIES[ch]);
  });
}

// A template as text with LF line ends and no byte-order mark, however git checked it out, so a
// rendered definition is the same text on every machine.
function readTemplate(name) {
  return fs.readFileSync(path.join(OS_DIR, name), 'utf8').replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
}

// A task name is valid for the commands below only when this function could have made it.
function isSpikeTaskName(name) {
  return typeof name === 'string' && name.startsWith(TASK_PREFIX) && /^[a-z0-9-]+$/.test(name.slice(TASK_PREFIX.length));
}

// The task sits in the root task folder, which every Windows user of the PC shares, so its name
// carries the user name. Callers pass the user name the OS reports for the current user.
function taskNameFor(username) {
  if (typeof username !== 'string' || username === '') throw new Error('a user name is needed for the task name, got ' + show(username));
  return TASK_PREFIX + sanitizeUser(username);
}

// The task definition as text. Variant T1 runs node directly. Variant T2 runs it under
// `conhost.exe --headless`, for a PC where T1 shows a console window on the desktop. A `taskName`
// may be passed for symmetry with registrationCommands; it is not written into the XML, because
// the name of a task is given on the command that registers it.
function windowsTaskXml({ userSid, nodeExe, serviceJs, spikeHome, variant, systemRoot } = {}) {
  if (variant !== 'T1' && variant !== 'T2') throw new Error('unknown task variant ' + String(variant));
  if (typeof userSid !== 'string' || !SID.test(userSid)) throw new Error('userSid must be a security identifier such as S-1-5-21-..., got ' + show(userSid));
  const node = quotablePath('nodeExe', nodeExe);
  const service = '"' + quotablePath('serviceJs', serviceJs) + '"';
  windowsPath('spikeHome', spikeHome);
  let command = node;
  let args = service;
  if (variant === 'T2') {
    command = path.win32.join(windowsPath('systemRoot', systemRoot), 'System32', 'conhost.exe');
    args = '--headless "' + node + '" ' + service;
  }
  return renderTemplate(readTemplate(TASK_TEMPLATE), { USER_SID: userSid, COMMAND: command, ARGUMENTS: args, SPIKE_HOME: spikeHome });
}

// UTF-16 little-endian with a byte-order mark: the template declares UTF-16, and `schtasks /XML`
// reads the file by that declaration.
function encodeTaskXml(xml) {
  if (typeof xml !== 'string') throw new TypeError('the task definition must be a string');
  return Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(xml, 'utf16le')]);
}

// The LaunchAgent as text. The caller writes it to ~/Library/LaunchAgents/<LAUNCH_LABEL>.plist.
function macPlist({ nodeBin, serviceJs, spikeHome } = {}) {
  return renderTemplate(readTemplate(PLIST_TEMPLATE), {
    NODE_BIN: posixPath('nodeBin', nodeBin),
    SERVICE_JS: posixPath('serviceJs', serviceJs),
    SPIKE_HOME: posixPath('spikeHome', spikeHome),
  });
}

// The exact OS commands, each an argv array:
//   { register: string[][] | null, start: string[], query: string[], remove: string[][] }
// Windows needs `taskName` and `systemRoot`; macOS needs `uid`. The definition path (`xmlPath` on
// Windows, `plistPath` on macOS) is needed by `register` alone: without it `register` is null, so
// a caller that only queries, starts or removes does not have to know it, and a caller that
// registers without it fails at once instead of running a command with a hole in it.
//
// Windows: `/Create ... /F` replaces an existing task of that name. `remove` ends the running
// instance, then deletes the task.
// macOS: `bootstrap` already starts the job (RunAtLoad), so `start` is a `kickstart` that does
// nothing when the job is running. `remove` holds only the `bootout`; deleting the plist file is
// the caller's step.
function registrationCommands({ platform, taskName, xmlPath, plistPath, uid, systemRoot } = {}) {
  if (platform === 'win32') {
    if (!isSpikeTaskName(taskName)) throw new Error('the task name must be ' + TASK_PREFIX + ' and a sanitized user name, got ' + show(taskName));
    const schtasks = path.win32.join(windowsPath('systemRoot', systemRoot), 'System32', 'schtasks.exe');
    const xml = optional(windowsPath, 'xmlPath', xmlPath);
    return {
      register: xml === null ? null : [[schtasks, '/Create', '/TN', taskName, '/XML', xml, '/F']],
      start: [schtasks, '/Run', '/TN', taskName],
      query: [schtasks, '/Query', '/TN', taskName, '/XML'],
      remove: [[schtasks, '/End', '/TN', taskName], [schtasks, '/Delete', '/TN', taskName, '/F']],
    };
  }
  if (platform === 'darwin') {
    const id = typeof uid === 'string' && /^\d+$/.test(uid) ? Number(uid) : uid;
    if (!Number.isSafeInteger(id) || id < 0) throw new Error('uid must be a whole number, zero or more, got ' + show(uid));
    const domain = 'gui/' + id;
    const job = domain + '/' + LAUNCH_LABEL;
    const plist = optional(posixPath, 'plistPath', plistPath);
    return {
      register: plist === null ? null : [[LAUNCHCTL, 'bootstrap', domain, plist]],
      start: [LAUNCHCTL, 'kickstart', job],
      query: [LAUNCHCTL, 'print', job],
      remove: [[LAUNCHCTL, 'bootout', job]],
    };
  }
  throw new Error('unsupported platform ' + String(platform));
}

module.exports = {
  renderTemplate,
  taskNameFor,
  windowsTaskXml,
  encodeTaskXml,
  macPlist,
  registrationCommands,
};
