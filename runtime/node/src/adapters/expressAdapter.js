// SPDX-License-Identifier: MPL-2.0
'use strict';

const { ShieldError } = require('../errors');
const { isPlainObject } = require('../PrivacyRedactor');

function defaultGetSource(req) {
  if (typeof req?.ip === 'string' && req.ip.trim() !== '') {
    return req.ip;
  }
  if (typeof req?.socket?.remoteAddress === 'string' && req.socket.remoteAddress.trim() !== '') {
    return req.socket.remoteAddress;
  }
  return null;
}

function defaultGetRoute(req) {
  if (req && req.route && typeof req.route.path === 'string') {
    const base = typeof req.baseUrl === 'string' ? req.baseUrl : '';
    return base + req.route.path;
  }
  if (typeof req?.path === 'string' && req.path !== '') {
    return req.path;
  }
  if (typeof req?.url === 'string' && req.url !== '') {
    return req.url;
  }
  return null;
}

function defaultClassifyEvent(_req, res, observeAllRequests) {
  const statusCode = Number(res?.statusCode);
  if (statusCode === 400) {
    return 'request.malformed';
  }
  if (statusCode === 403) {
    return 'authorization.denied';
  }
  return observeAllRequests ? 'request.observed' : null;
}

/**
 * Create a thin, zero-dependency Express / Node HTTP middleware adapter that records
 * privacy-minimized request outcomes into a ShieldRuntime instance without ever reading
 * raw request bodies, Authorization headers, cookies, or query-string tokens.
 *
 * @param {import('../ShieldRuntime').ShieldRuntime} runtime
 * @param {object} [options]
 * @param {boolean} [options.observeAllRequests=true]
 * @param {(req: any) => string|null} [options.getSource]
 * @param {(req: any) => string|null} [options.getAccount]
 * @param {(req: any) => string|null} [options.getSession]
 * @param {(req: any) => string|null} [options.getRoute]
 * @param {(req: any, res: any) => string|null} [options.classifyEvent]
 * @param {(req: any, res: any) => Record<string, any>} [options.getFeatures]
 * @param {(result: any, req: any, res: any) => void} [options.onResult]
 * @param {(err: Error, req: any, res: any) => void} [options.onError]
 * @returns {(req: any, res: any, next: Function) => void}
 */
function createExpressAdapter(runtime, options = {}) {
  if (!runtime || typeof runtime.record !== 'function') {
    throw new ShieldError('createExpressAdapter requires a valid ShieldRuntime instance.');
  }
  if (!isPlainObject(options)) {
    throw new ShieldError('createExpressAdapter options must be a plain object.');
  }

  const observeAllRequests = options.observeAllRequests !== false;
  const getSource = typeof options.getSource === 'function' ? options.getSource : defaultGetSource;
  const getAccount = typeof options.getAccount === 'function' ? options.getAccount : () => null;
  const getSession = typeof options.getSession === 'function' ? options.getSession : () => null;
  const getRoute = typeof options.getRoute === 'function' ? options.getRoute : defaultGetRoute;
  const classifyEvent =
    typeof options.classifyEvent === 'function'
      ? options.classifyEvent
      : (req, res) => defaultClassifyEvent(req, res, observeAllRequests);
  const getFeatures =
    typeof options.getFeatures === 'function' ? options.getFeatures : () => ({});
  const onResult = typeof options.onResult === 'function' ? options.onResult : null;
  const onError = typeof options.onError === 'function' ? options.onError : null;

  return function klyvexShieldMiddleware(req, res, next) {
    if (!req || !res || typeof res.once !== 'function') {
      if (typeof next === 'function') {
        next();
      }
      return;
    }

    res.once('finish', () => {
      try {
        const eventType = classifyEvent(req, res);
        if (!eventType) {
          return;
        }
        const statusCode = Number.isInteger(res.statusCode) && res.statusCode >= 100 && res.statusCode <= 599
          ? res.statusCode
          : null;

        const payload = {
          source: getSource(req),
          account: getAccount(req),
          session: getSession(req),
          route: getRoute(req),
          method: typeof req.method === 'string' ? req.method : null,
          status_code: statusCode,
          features: getFeatures(req, res) || {},
        };

        const result = runtime.record(eventType, payload);
        if (onResult) {
          onResult(result, req, res);
        }
      } catch (err) {
        if (onError) {
          onError(err, req, res);
        }
      }
    });

    if (typeof next === 'function') {
      next();
    }
  };
}

module.exports = {
  createExpressAdapter,
};
