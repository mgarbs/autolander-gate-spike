'use strict';

// Every shared name and number of the bundled agent gates spike (plan 08), and the test matrix
// as data. Throwaway spike code: nothing here ships, and none of these names may be reused by
// product code, so that a leftover on a test machine can never be mistaken for the product.

const os = require('node:os');
const path = require('node:path');

// The MCP server inside the bundle and its one tool.
const SERVER_NAME = 'autolander-gate-spike';
const SERVER_VERSION = '0.0.1';
const TOOL_NAME = 'autolander_gate_probe';
const ACTIONS = ['status', 'install', 'start', 'chrome', 'remove'];

// What the installer registers with the operating system, and how the shim reaches the service.
const TASK_PREFIX = 'AutoLanderGateSpike-';
const LAUNCH_LABEL = 'ai.autolander.gate-spike.engine';
const PIPE_PREFIX = '\\\\.\\pipe\\autolander-gate-spike-';
const SOCKET_NAME = 'service.sock';

// Where the canary writes go, and the title of the G2 window.
const CANARY_DIRNAME = 'AutoLanderGateSpike';
const REGISTRY_KEY = 'HKCU\\Software\\AutoLanderGateSpike';
const G2_TITLE = 'AutoLander gate spike G2';

// Timings, in milliseconds.
const HEARTBEAT_MS = 5000;
const PROBE_REFRESH_MS = 60000;
const MAX_GAP_MS = 15000;
const SURVIVE_BEFORE_MS = 10000;
const SURVIVE_AFTER_MS = 120000;
const START_WAIT_MS = 30000;
const LOCK_STALE_MS = 60000;

// Image names of the chat apps and their helper processes. Their background services
// (for example cowork-svc) are not the app and do not match.
const HOST_IMAGE_PATTERN = /^(claude|chatgpt|codex)( helper.*)?(\.exe)?$/i;

// <process.platform>-<process.arch> to the folder name of the official Node.js distribution.
const NODE_DIST = { 'win32-x64': 'win-x64', 'darwin-arm64': 'darwin-arm64', 'darwin-x64': 'darwin-x64' };

const CHATGPT_LIMITS = { compressedBytes: 100000000, entryBytes: 104857600, entries: 5000, extractedBytes: 536870912, depth: 20 };

const RUN_SCHEMA = 'autolander.gate-run/1';
const HEARTBEAT_SCHEMA = 'autolander.gate-heartbeat/1';

// The fixed sentence the operator types into the chat app.
function PROMPT(action) {
  return 'Use the AutoLander gate probe tool with action ' + action + ' and show me its raw output.';
}

// The state folder of the spike. Tests and the dry run replace it through the environment, so
// they never read or write the folder under the real profile.
function spikeHome(home = os.homedir(), env = process.env) {
  if (env && env.AUTOLANDER_SPIKE_HOME) return env.AUTOLANDER_SPIKE_HOME;
  return path.join(home, '.autolander', 'agent-spike');
}

// The folder above the state folder when it is the `.autolander` that spikeHome() puts it in, else
// null. On a clean machine the spike made that folder; on a machine with the desktop app it is the
// product's own folder. The removal deletes it only when it is empty and is no link (a junction
// on Windows), with a plain rmdir.
function spikeParent(stateDir) {
  const parent = path.dirname(path.resolve(String(stateDir)));
  return path.basename(parent) === '.autolander' ? parent : null;
}

// A user name made safe for a task name and a pipe name.
function sanitizeUser(name) {
  return String(name).toLowerCase().replace(/[^a-z0-9]/g, '-');
}

// The test matrix: one row per host variant, OS and account type. Every row is required.
// `windows` is the Windows release of a Windows row (10 or 11; a build from 22000 on is 11) and
// null on macOS: a run is held against it by tools/validate-run.js.
const ALL_GATES = ['G0', 'G1', 'G2'];
const row = (id, osName, windows, arch, app, variant, plan, gates) => ({ id, os: osName, windows, arch, app, variant, plan, gates: [...gates], required: true });
const ROWS = [
  row('W11-C-MSIX', 'windows', 11, 'x64', 'claude', 'msix', 'pro', ALL_GATES),
  row('W11-C-MSIX-FREE', 'windows', 11, 'x64', 'claude', 'msix', 'free', ['G0']),
  row('W10-C-MSIX', 'windows', 10, 'x64', 'claude', 'msix', 'pro', ALL_GATES),
  row('W11-C-LEGACY', 'windows', 11, 'x64', 'claude', 'legacy-exe', 'pro', ALL_GATES),
  row('W10-C-LEGACY', 'windows', 10, 'x64', 'claude', 'legacy-exe', 'free', ALL_GATES),
  row('W11-C-STORE', 'windows', 11, 'x64', 'claude', 'store', 'pro', ALL_GATES),
  row('W11-G-FREE', 'windows', 11, 'x64', 'chatgpt', 'store', 'free', ['G0']),
  row('W11-G-GO', 'windows', 11, 'x64', 'chatgpt', 'store', 'go', ['G0']),
  row('W11-G-PLUS', 'windows', 11, 'x64', 'chatgpt', 'store', 'plus', ALL_GATES),
  row('W10-G-PLUS', 'windows', 10, 'x64', 'chatgpt', 'store', 'plus', ALL_GATES),
  row('MAS-C', 'macos', null, 'arm64', 'claude', 'dmg', 'pro', ALL_GATES),
  row('MAS-C-FREE', 'macos', null, 'arm64', 'claude', 'dmg', 'free', ['G0']),
  row('MIN-C', 'macos', null, 'x64', 'claude', 'dmg', 'pro', ALL_GATES),
  row('MAS-G-FREE', 'macos', null, 'arm64', 'chatgpt', 'dmg', 'free', ['G0']),
  row('MAS-G-GO', 'macos', null, 'arm64', 'chatgpt', 'dmg', 'go', ['G0']),
  row('MAS-G-PLUS', 'macos', null, 'arm64', 'chatgpt', 'dmg', 'plus', ALL_GATES),
  row('MIN-G-PLUS', 'macos', null, 'x64', 'chatgpt', 'dmg', 'plus', ALL_GATES),
];

// The ids of the pass-criteria table, in table order.
const CRITERIA = {
  G0: ['G0-1', 'G0-2', 'G0-2a', 'G0-3', 'G0-4', 'G0-5'],
  G1: ['G1-1', 'G1-2', 'G1-3', 'G1-4', 'G1-5', 'G1-6', 'G1-7', 'G1-8', 'G1-9', 'G1-10', 'G1-11', 'G1-12'],
  G2: ['G2-1', 'G2-2', 'G2-3', 'G2-4'],
};

module.exports = {
  spikeHome,
  spikeParent,
  sanitizeUser,
  SERVER_NAME,
  SERVER_VERSION,
  TOOL_NAME,
  ACTIONS,
  TASK_PREFIX,
  LAUNCH_LABEL,
  PIPE_PREFIX,
  SOCKET_NAME,
  CANARY_DIRNAME,
  REGISTRY_KEY,
  G2_TITLE,
  HEARTBEAT_MS,
  PROBE_REFRESH_MS,
  MAX_GAP_MS,
  SURVIVE_BEFORE_MS,
  SURVIVE_AFTER_MS,
  START_WAIT_MS,
  LOCK_STALE_MS,
  HOST_IMAGE_PATTERN,
  NODE_DIST,
  CHATGPT_LIMITS,
  RUN_SCHEMA,
  HEARTBEAT_SCHEMA,
  PROMPT,
  ROWS,
  CRITERIA,
};
