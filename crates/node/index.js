'use strict';

const { platform, arch } = process;

function linuxLibc() {
  try {
    if (require('fs').readFileSync('/usr/bin/ldd', 'utf8').includes('musl')) return 'musl';
  } catch {}
  try {
    return process.report.getReport().header.glibcVersionRuntime ? 'gnu' : 'musl';
  } catch {
    return 'gnu';
  }
}

const platforms = {
  'win32-x64': 'win32-x64-msvc',
  'win32-arm64': 'win32-arm64-msvc',
  'linux-x64': `linux-x64-${platform === 'linux' ? linuxLibc() : 'gnu'}`,
  'linux-arm64': `linux-arm64-${platform === 'linux' ? linuxLibc() : 'gnu'}`,
  'darwin-x64': 'darwin-x64',
  'darwin-arm64': 'darwin-arm64',
};

const platformArch = `${platform}-${arch}`;
const target = platforms[platformArch];
const localFile = target && `./koon.${target}.node`;
const pkg = target && `@koonjs/${target}`;
if (!localFile) {
  throw new Error(
    `koon: unsupported platform ${platformArch}. ` +
      `Supported: ${Object.keys(platforms).join(', ')}`
  );
}

let native;
let localLoadError;
try {
  native = require(localFile);
} catch (err) {
  localLoadError = err;
}
if (!native) {
  try {
    native = require(pkg);
  } catch (err) {
    const combined = new Error(
      `koon: failed to load the native module for ${platformArch}.\n` +
        `Tried local build at ${localFile}: ${localLoadError.message}\n` +
        `Tried package ${pkg}: ${err.message}\n` +
        `Install the platform package: npm install ${pkg}`
    );
    combined.cause = err;
    throw combined;
  }
}

const warned = new Set();
function warnOnce(code, message) {
  if (warned.has(code)) return;
  warned.add(code);
  process.emitWarning(message, { code });
}

const thrownByHooks = new Map();
let lastHookErrorId = 0;

function reportHookError(name, err) {
  process.emitWarning(`koon: the Promise the '${name}' hook returned rejected: ${err && err.stack ? err.stack : err}`);
}

function safeHook(fn, name) {
  return function koonHook(...args) {
    let result;
    try {
      result = fn.apply(this, args);
    } catch (err) {
      lastHookErrorId += 1;
      thrownByHooks.set(lastHookErrorId, err);
      return lastHookErrorId;
    }
    if (result !== null && typeof result === 'object' && typeof result.then === 'function') {
      result.then(undefined, (err) => reportHookError(name, err));
      if (name === 'onRedirect') {
        warnOnce(
          'KOON_ASYNC_HOOK',
          "koon: 'onRedirect' returned a Promise; hooks are synchronous, so the redirect is followed. " +
            'Return true or false directly.'
        );
      }
    }
    return name !== 'onRedirect' || result !== false;
  };
}

function headerInit(headers) {
  if (
    headers !== null &&
    typeof headers === 'object' &&
    !Array.isArray(headers) &&
    !ArrayBuffer.isView(headers) &&
    typeof headers[Symbol.iterator] === 'function'
  ) {
    return Array.from(headers);
  }
  return headers;
}

function prepareOptions(options) {
  if (options === null || typeof options !== 'object' || Array.isArray(options) || ArrayBuffer.isView(options)) {
    return options;
  }
  let prepared = null;
  for (const name in options) {
    const value = options[name];
    const mapped = typeof value === 'function' ? safeHook(value, name) : headerInit(value);
    if (mapped !== value) {
      if (!prepared) {
        prepared = {};
        for (const key in options) prepared[key] = options[key];
      }
      prepared[name] = mapped;
    }
  }
  return prepared || options;
}

const NAPI_ARGUMENT_STATUS = /^(InvalidArg|[A-Za-z]+Expected)$/;

function attachErrorCode(err) {
  if (err instanceof Error) {
    const match = /^\[([A-Z0-9_]+)(?::([a-z]+))?\] /.exec(err.message);
    if (match) {
      err.code = match[1];
      if (match[2]) {
        err.phase = match[2];
        const prefix = `[${match[1]}:${match[2]}]`;
        err.message = `[${match[1]}]${err.message.slice(prefix.length)}`;
        if (typeof err.stack === 'string') err.stack = err.stack.replace(prefix, `[${match[1]}]`);
      }
    } else if (NAPI_ARGUMENT_STATUS.test(err.code)) {
      err.code = 'INVALID_ARGUMENT';
      err.message = `[INVALID_ARGUMENT] ${err.message}`;
    }
  }
  return err;
}

const HOOK_ERROR = /^\[HOOK_ERROR\] #(\d+)$/;

function settleError(err) {
  const match = err instanceof Error && HOOK_ERROR.exec(err.message);
  if (match && thrownByHooks.has(Number(match[1]))) {
    const thrown = thrownByHooks.get(Number(match[1]));
    thrownByHooks.delete(Number(match[1]));
    return thrown;
  }
  return attachErrorCode(err);
}

function callWithErrorCode(fn, self, args) {
  let result;
  try {
    result = fn.apply(self, args);
  } catch (err) {
    throw settleError(err);
  }
  if (result instanceof Promise) {
    return result.catch((err) => {
      throw settleError(err);
    });
  }
  return result;
}

for (const nativeClass of [
  native.Koon,
  native.KoonResponse,
  native.KoonStreamingResponse,
  native.KoonPendingResponse,
  native.KoonWebSocket,
  native.KoonProxy,
]) {
  const proto = nativeClass.prototype;
  const mapArgs = nativeClass === native.Koon ? (name, args) => args.map(prepareOptions) : (name, args) => args;
  for (const name of Object.getOwnPropertyNames(proto)) {
    const { value } = Object.getOwnPropertyDescriptor(proto, name);
    if (name === 'constructor' || name.startsWith('_try') || typeof value !== 'function') continue;
    proto[name] = {
      [name](...args) {
        return callWithErrorCode(value, this, mapArgs(name, args));
      },
    }[name];
  }
}

const PENDING = undefined;

function readFirst(proto, name, tryName) {
  const asynchronous = proto[name];
  const attempt = proto[tryName];
  proto[name] = {
    [name]() {
      let result;
      try {
        result = attempt.call(this);
      } catch (err) {
        return Promise.reject(settleError(err));
      }
      return result === PENDING ? asynchronous.call(this) : Promise.resolve(result);
    },
  }[name];
}
readFirst(native.KoonStreamingResponse.prototype, 'nextChunk', '_tryNextChunk');
readFirst(native.KoonWebSocket.prototype, 'receive', '_tryReceive');

function takeSignal(options) {
  if (options === null || typeof options !== 'object' || !('signal' in options)) {
    return { signal: null, rest: options };
  }
  const { signal } = options;
  if (
    signal !== undefined &&
    signal !== null &&
    (typeof signal.aborted !== 'boolean' || typeof signal.addEventListener !== 'function')
  ) {
    throw attachErrorCode(new Error('[INVALID_ARGUMENT] signal must be an AbortSignal'));
  }
  const rest = {};
  for (const key in options) {
    if (key !== 'signal') rest[key] = options[key];
  }
  return { signal: signal === undefined ? null : signal, rest };
}

const pendingResponse = native.KoonPendingResponse.prototype.response;
native.KoonPendingResponse.prototype.response = function response(signal) {
  if (!signal) return pendingResponse.call(this);
  if (signal.aborted) {
    this.abort();
    return Promise.reject(signal.reason);
  }
  let onAbort;
  const aborted = new Promise((_, reject) => {
    onAbort = () => {
      this.abort();
      reject(signal.reason);
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
  return Promise.race([pendingResponse.call(this), aborted]).finally(() => {
    signal.removeEventListener('abort', onAbort);
  });
};

function abortBodyOnSignal(response, signal) {
  if (signal.aborted) {
    response.cancel();
    throw signal.reason;
  }
  const proto = native.KoonStreamingResponse.prototype;
  let aborted = false;
  const onAbort = () => {
    aborted = true;
    response.cancel();
  };
  const release = () => signal.removeEventListener('abort', onAbort);
  const read = (method, isLast) =>
    async function readBody() {
      try {
        const result = await method.call(this);
        if (isLast(result)) release();
        return result;
      } catch (err) {
        release();
        throw aborted ? signal.reason : err;
      }
    };
  const own = (value) => ({ value, writable: true, configurable: true });
  Object.defineProperties(response, {
    nextChunk: own(read(proto.nextChunk, (chunk) => chunk === null)),
    collect: own(read(proto.collect, () => true)),
    cancel: own(function cancel() {
      release();
      proto.cancel.call(this);
    }),
  });
  signal.addEventListener('abort', onAbort, { once: true });
}

function sendRequest(options, start, streaming, send) {
  let taken;
  try {
    taken = takeSignal(options);
  } catch (err) {
    return Promise.reject(err);
  }
  const { signal, rest } = taken;
  if (!signal) {
    try {
      return send(rest);
    } catch (err) {
      return Promise.reject(err);
    }
  }
  return sendWithSignal(signal, rest, start, streaming);
}

async function sendWithSignal(signal, rest, start, streaming) {
  if (signal.aborted) throw signal.reason;
  const response = await start(rest).response(signal);
  if (streaming) abortBodyOnSignal(response, signal);
  return response;
}

native.KoonStreamingResponse.prototype[Symbol.asyncIterator] = async function* chunks() {
  let finished = false;
  try {
    for (let chunk = await this.nextChunk(); chunk !== null; chunk = await this.nextChunk()) {
      yield chunk;
    }
    finished = true;
  } finally {
    if (!finished) this.cancel();
  }
};

class Koon extends native.Koon {
  constructor(options) {
    try {
      super(prepareOptions(options));
    } catch (err) {
      throw attachErrorCode(err);
    }
  }

  websocket(url, headers) {
    return super.websocket(url, headerInit(headers));
  }

  request(method, url, body, options) {
    return sendRequest(
      options,
      (rest) => this._start(method, url, body, rest),
      false,
      (rest) => this._request(method, url, body, rest),
    );
  }

  postMultipart(url, fields, options) {
    return sendRequest(
      options,
      (rest) => this._startMultipart(url, fields, rest),
      false,
      (rest) => this._requestMultipart(url, fields, rest),
    );
  }

  requestStreaming(method, url, body, options) {
    return sendRequest(
      options,
      (rest) => this._startStreaming(method, url, body, rest),
      true,
      (rest) => this._requestStreaming(method, url, body, rest),
    );
  }

  get(url, options) {
    return this.request('GET', url, undefined, options);
  }

  post(url, body, options) {
    return this.request('POST', url, body, options);
  }

  put(url, body, options) {
    return this.request('PUT', url, body, options);
  }

  delete(url, options) {
    return this.request('DELETE', url, undefined, options);
  }

  patch(url, body, options) {
    return this.request('PATCH', url, body, options);
  }

  head(url, options) {
    return this.request('HEAD', url, undefined, options);
  }

  static async verify(browser = 'chrome', options = undefined) {
    return JSON.parse(await callWithErrorCode(native.verifyJson, undefined, [browser, prepareOptions(options)]));
  }
}

const nativeProxyStart = native.KoonProxy.start.bind(native.KoonProxy);
function KoonProxy() {
  throw new TypeError('KoonProxy has no public constructor; use KoonProxy.start() instead.');
}
KoonProxy.prototype = native.KoonProxy.prototype;
KoonProxy.start = function start(options) {
  return callWithErrorCode(nativeProxyStart, undefined, [prepareOptions(options)]);
};

function blockedBy(response, body) {
  let { headers } = response;
  if (headers !== null && typeof headers === 'object' && typeof headers[Symbol.iterator] === 'function') {
    headers = Array.from(headers, (entry) => (Array.isArray(entry) ? entry : [entry.name, entry.value]));
  }
  let bytes = body;
  if (typeof body === 'string') bytes = Buffer.from(body);
  else if (body instanceof ArrayBuffer) bytes = Buffer.from(body);
  else if (ArrayBuffer.isView(body)) bytes = Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  return callWithErrorCode(native.blockedBy, undefined, [response.status, headers, bytes, response.url]);
}

module.exports.Koon = Koon;
module.exports.KoonProxy = KoonProxy;
module.exports.KoonResponse = native.KoonResponse;
module.exports.KoonStreamingResponse = native.KoonStreamingResponse;
module.exports.KoonWebSocket = native.KoonWebSocket;
module.exports.koonFetch = require('./fetch.js').createKoonFetch(Koon);
module.exports.blockedBy = blockedBy;
