'use strict';

// One request to the stub engine service over its named pipe (Windows) or socket (macOS).
// The protocol is one JSON object per line in each direction; there is no authentication
// (pipe security belongs to plan 09). Throwaway spike code.

const net = require('node:net');

function pipeError(code, text) {
  const err = new Error(text);
  err.code = code;
  return err;
}

// The text of an error, without the name of its class.
const reason = (err) => String(err).replace(/^[A-Za-z]*Error: /, '');

// Connects, writes `obj` as one JSON line, resolves with the first JSON line of the reply and
// closes. A reply line that is not a JSON object is skipped, and a JSON array is not one: the
// callers read named fields of the reply. Rejects with an error whose `code` is
//   PIPE_UNREACHABLE  nobody listens there, or the connection ended before a reply
//   PIPE_TIMEOUT      no reply within timeoutMs, counted from the call
function pipeRequest(pipe, obj, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let buffer = '';
    let socket = null;
    let timer = null;

    const settle = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (socket) socket.destroy();
      if (err) reject(err);
      else resolve(value);
    };

    timer = setTimeout(() => settle(pipeError('PIPE_TIMEOUT', 'no reply from ' + pipe + ' within ' + timeoutMs + ' ms')), timeoutMs);

    let line;
    try {
      line = JSON.stringify(obj) + '\n';
      socket = net.connect({ path: String(pipe) });
    } catch (err) {
      settle(pipeError('PIPE_UNREACHABLE', 'cannot connect to ' + pipe + ': ' + reason(err)));
      return;
    }

    socket.setEncoding('utf8');
    socket.on('connect', () => socket.write(line));
    socket.on('data', (chunk) => {
      buffer += chunk;
      let end = buffer.indexOf('\n');
      while (end >= 0 && !settled) {
        const text = buffer.slice(0, end);
        buffer = buffer.slice(end + 1);
        let reply = null;
        try {
          reply = JSON.parse(text);
        } catch (err) {
          // not a JSON line: keep reading
        }
        if (reply !== null && typeof reply === 'object' && !Array.isArray(reply)) settle(null, reply);
        end = buffer.indexOf('\n');
      }
    });
    socket.on('error', (err) => settle(pipeError('PIPE_UNREACHABLE', 'cannot reach ' + pipe + ': ' + (err.code || reason(err)))));
    socket.on('close', () => settle(pipeError('PIPE_UNREACHABLE', pipe + ' closed before a reply')));
  });
}

module.exports = { pipeRequest };
