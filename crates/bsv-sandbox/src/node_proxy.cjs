'use strict';
// Routes Node's built-in fetch through the session proxy on Node versions
// that predate NODE_USE_ENV_PROXY. Only the transport is replaced, so fetch
// keeps its own redirect, abort, and streaming behavior.

const KEY = Symbol.for('undici.globalDispatcher.1');

function install() {
  const proxy = process.env.HTTPS_PROXY || process.env.https_proxy;
  if (!proxy || typeof globalThis.fetch !== 'function') return;
  if (process.allowedNodeEnvironmentFlags.has('--use-env-proxy')) return;
  void globalThis.Headers; // loads the bundled undici and its dispatcher
  const native = globalThis[KEY];
  if (!native || typeof native.dispatch !== 'function') return;

  const http = require('node:http');
  const https = require('node:https');
  const tls = require('node:tls');
  const { Readable } = require('node:stream');
  const via = new URL(proxy);

  function tunnel(authority, done) {
    const req = http.request({
      host: via.hostname,
      port: via.port,
      method: 'CONNECT',
      path: authority,
      headers: { host: authority },
      agent: false,
    });
    req.once('connect', (res, socket, head) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        done(new Error('proxy refused CONNECT to ' + authority + ' (HTTP ' + res.statusCode + ')'));
        return;
      }
      if (head.length) socket.unshift(head);
      done(null, socket);
    });
    req.once('error', done);
    req.end();
    return req;
  }

  function toHeaders(input) {
    const out = {};
    const add = (k, v) => {
      const name = String(k).toLowerCase();
      if (name === 'host' || name === 'connection') return;
      if (out[name] === undefined) out[name] = v;
      else out[name] = [].concat(out[name], v);
    };
    if (Array.isArray(input)) {
      for (let i = 0; i + 1 < input.length; i += 2) add(input[i], input[i + 1]);
    } else if (input) {
      for (const k of Object.keys(input)) add(k, input[k]);
    }
    return out;
  }

  function dispatch(opts, handler) {
    const origin = new URL(String(opts.origin));
    if (origin.protocol !== 'https:' || opts.upgrade) return native.dispatch(opts, handler);

    let finished = false;
    let connectReq = null;
    let req = null;
    let socket = null;
    const cleanup = () => {
      if (connectReq) connectReq.destroy();
      if (req) req.destroy();
      if (socket) socket.destroy();
    };
    const fail = (err) => {
      if (finished) return;
      finished = true;
      cleanup();
      handler.onError(err instanceof Error ? err : new Error(String(err)));
    };

    try {
      handler.onConnect(fail);
    } catch (err) {
      fail(err);
      return true;
    }
    if (finished) return true;

    const host = origin.hostname.replace(/^\[|\]$/g, '');
    const port = origin.port || '443';
    connectReq = tunnel(origin.hostname + ':' + port, (err, raw) => {
      if (err) return fail(err);
      if (finished) return raw.destroy();
      socket = tls.connect({ socket: raw, servername: host, ALPNProtocols: ['http/1.1'] });
      socket.once('error', fail);
      const headers = toHeaders(opts.headers);
      headers.host = origin.host;
      headers.connection = 'close';
      req = https.request({
        host,
        port,
        method: opts.method,
        path: opts.path,
        headers,
        createConnection: () => socket,
      });
      req.once('error', fail);
      req.once('response', (res) => {
        try {
          const rawHeaders = res.rawHeaders.map((h) => Buffer.from(h, 'latin1'));
          handler.resume = () => res.resume();
          if (handler.onHeaders(res.statusCode, rawHeaders, () => res.resume(), res.statusMessage) === false) {
            res.pause();
          }
          res.on('data', (chunk) => {
            if (finished) return;
            try {
              if (handler.onData(chunk) === false) res.pause();
            } catch (e) {
              fail(e);
            }
          });
          res.once('error', fail);
          res.once('end', () => {
            if (finished) return;
            if (!res.complete) return fail(new Error('response ended early'));
            finished = true;
            handler.onComplete([]);
            cleanup();
          });
          res.once('close', () => fail(new Error('response ended early')));
        } catch (e) {
          fail(e);
        }
      });
      const body = opts.body;
      if (body === null || body === undefined) {
        req.end();
      } else if (typeof body === 'string' || body instanceof Uint8Array) {
        req.end(body);
      } else {
        const src = Readable.from(body, { objectMode: false });
        src.once('error', fail);
        src.pipe(req);
      }
    });
    return true;
  }

  globalThis[KEY] = {
    dispatch,
    close: (...args) => native.close(...args),
    destroy: (...args) => native.destroy(...args),
  };
}

try {
  install();
} catch (_) {
  // Leave Node's own fetch in place; the sandbox has no other route out.
}
