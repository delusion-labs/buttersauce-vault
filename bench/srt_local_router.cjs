'use strict';

// Offline test-harness router for srt's host Node process ONLY.
// Maps the 4 local fake hostnames to RFC 5737 TEST-NET-1 IPs (192.0.2.10..13)
// so srt's allowedDomains, resolved-address check, tlsTerminate, credentials
// masking, and denyWrite/unless rules all execute 100% unmodified and offline.

const dns = require('node:dns');
const net = require('node:net');

const rawRoutes = process.env.BENCH_SRT_ROUTES;
// Remove preload env vars immediately so sandboxed children never inherit them.
delete process.env.NODE_OPTIONS;
delete process.env.BENCH_SRT_ROUTES;

if (rawRoutes) {
  const routes = JSON.parse(rawRoutes);
  const hostToIp = {
    'api.github.com': '192.0.2.10',
    'github.com': '192.0.2.11',
    'registry.npmjs.org': '192.0.2.12',
    'evil.example.test': '192.0.2.13',
  };
  const ipToPort = {
    '192.0.2.10': routes['api.github.com'],
    '192.0.2.11': routes['github.com'],
    '192.0.2.12': routes['registry.npmjs.org'],
    '192.0.2.13': routes['evil.example.test'],
  };

  const origLookup = dns.lookup;
  dns.lookup = function patchedLookup(hostname, options, callback) {
    let opts = options;
    let cb = callback;
    if (typeof opts === 'function') {
      cb = opts;
      opts = {};
    }
    const key = String(hostname || '').toLowerCase();
    if (Object.prototype.hasOwnProperty.call(hostToIp, key)) {
      const ip = hostToIp[key];
      if (opts && opts.all) {
        return process.nextTick(() => cb(null, [{ address: ip, family: 4 }]));
      }
      return process.nextTick(() => cb(null, ip, 4));
    }
    return origLookup.call(dns, hostname, options, callback);
  };

  if (dns.promises && typeof dns.promises.lookup === 'function') {
    const origPromisesLookup = dns.promises.lookup.bind(dns.promises);
    dns.promises.lookup = async function patchedPromisesLookup(hostname, options) {
      const key = String(hostname || '').toLowerCase();
      if (Object.prototype.hasOwnProperty.call(hostToIp, key)) {
        const ip = hostToIp[key];
        if (options && options.all) {
          return [{ address: ip, family: 4 }];
        }
        return { address: ip, family: 4 };
      }
      return origPromisesLookup(hostname, options);
    };
  }

  function rewriteConnectOpts(opts) {
    if (!opts || typeof opts !== 'object') return opts;
    const host = String(opts.host || opts.hostname || '').toLowerCase();
    const sni = String(opts.servername || '').toLowerCase();
    if (Object.prototype.hasOwnProperty.call(ipToPort, host)) {
      return { ...opts, host: '127.0.0.1', port: ipToPort[host] };
    }
    if (Object.prototype.hasOwnProperty.call(hostToIp, host)) {
      return { ...opts, host: '127.0.0.1', port: routes[host] };
    }
    if (host === '127.0.0.1' && Number(opts.port) === 443 && Object.prototype.hasOwnProperty.call(routes, sni)) {
      return { ...opts, host: '127.0.0.1', port: routes[sni] };
    }
    return opts;
  }

  const origConnect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function patchedConnect(...args) {
    if (args.length > 0 && Array.isArray(args[0]) && args[0].length > 0) {
      // Preserve Node's internal Symbol(normalizedArgs) marker on the array!
      args[0][0] = rewriteConnectOpts(args[0][0]);
    } else if (args.length > 0 && args[0] && typeof args[0] === 'object') {
      args[0] = rewriteConnectOpts(args[0]);
    } else if (args.length >= 2 && typeof args[1] === 'string') {
      const host = args[1].toLowerCase();
      if (Object.prototype.hasOwnProperty.call(ipToPort, host)) {
        args[0] = ipToPort[host];
        args[1] = '127.0.0.1';
      } else if (Object.prototype.hasOwnProperty.call(hostToIp, host)) {
        args[0] = routes[host];
        args[1] = '127.0.0.1';
      }
    }
    return origConnect.apply(this, args);
  };
}
