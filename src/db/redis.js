// Read-only Redis access over SSH. The connection is a forwarded channel from the server to Redis,
// so no port needs to be public, and the client below only ever sends commands from a fixed list
// that read. There is no way to pass a raw command through, so nothing here can change a key.
const ssh = require('../ssh');

const TIMEOUT_MS = 20000;
const MAX_REPLY = 16 * 1024 * 1024;
const SCAN_COUNT = 1000;
// How many keys the group list walks. Past that the counts are from a sample and say so.
const GROUP_SCAN_LIMIT = 50000;
// How many matching keys can be paged through, and how far a search walks to find them.
const MATCH_LIMIT = 10000;
const SEARCH_SCAN_LIMIT = 500000;
const TYPE_SAMPLE = 500;
const MAX_DATABASES = 256;
// How much of one value is shown.
const STRING_BYTES = 64 * 1024;
const ITEMS_SHOWN = 100;
const STREAM_ENTRIES = 20;
const ELEMENT_CHARS = 2000;
const SEPARATOR = 0x3a; // ':'

// Every command the explorer may send. All of them only read; CONFIG is held to CONFIG GET.
const ALLOWED = new Set([
  'AUTH', 'PING', 'INFO', 'SELECT', 'DBSIZE', 'SCAN', 'TYPE', 'PTTL', 'STRLEN', 'GETRANGE',
  'HLEN', 'HSCAN', 'LLEN', 'LRANGE', 'SCARD', 'SSCAN', 'ZCARD', 'ZRANGE', 'XLEN', 'XREVRANGE', 'CONFIG',
]);

class ReplyError extends Error {}

function checkCommand(args) {
  const name = String(args[0]).toUpperCase();
  if (!ALLOWED.has(name) || (name === 'CONFIG' && String(args[1]).toUpperCase() !== 'GET')) {
    throw new Error(`${name} is not on the explorer's list of read commands, so it is not sent.`);
  }
}

function encode(args) {
  const parts = [Buffer.from(`*${args.length}\r\n`)];
  for (const arg of args) {
    const b = Buffer.isBuffer(arg) ? arg : Buffer.from(String(arg));
    parts.push(Buffer.from(`$${b.length}\r\n`), b, Buffer.from('\r\n'));
  }
  return Buffer.concat(parts);
}

// One RESP2 reply from `start`: [value, end], or null while the buffer does not hold all of it.
// Bulk strings stay Buffers, because keys and values do not have to be text.
function parse(buf, start) {
  if (start >= buf.length) return null;
  const lineEnd = buf.indexOf('\r\n', start);
  if (lineEnd < 0) return null;
  const type = buf[start];
  const line = buf.toString('utf8', start + 1, lineEnd);
  const next = lineEnd + 2;
  if (type === 0x2b) return [line, next]; // +
  if (type === 0x2d) return [new ReplyError(line), next]; // -
  if (type === 0x3a) return [Number(line), next]; // :
  if (type === 0x24) {
    // $
    const len = Number(line);
    if (len < 0) return [null, next];
    if (len > MAX_REPLY) throw new Error('Redis sent a value too large to show.');
    if (buf.length < next + len + 2) return null;
    return [buf.subarray(next, next + len), next + len + 2];
  }
  if (type === 0x2a) {
    // *
    const n = Number(line);
    if (n < 0) return [null, next];
    const out = [];
    let pos = next;
    for (let i = 0; i < n; i += 1) {
      const r = parse(buf, pos);
      if (!r) return null;
      out.push(r[0]);
      pos = r[1];
    }
    return [out, pos];
  }
  throw new Error('Redis sent a reply the explorer does not understand.');
}

function friendly(err) {
  const message = String((err && (err.message || err.code || err.name)) || err);
  if (/administratively prohibited/i.test(message)) {
    return new Error('The server does not allow SSH port forwarding (AllowTcpForwarding is off in sshd_config).');
  }
  if (/open failed|refused|Channel open failure/i.test(message)) {
    return new Error('Could not reach Redis on the server. It may be stopped or listening on another address.');
  }
  return err instanceof Error ? err : new Error(message);
}

function friendlyReply(err) {
  if (!(err instanceof ReplyError)) return friendly(err);
  const m = err.message;
  if (/^WRONGPASS|invalid password|invalid username-password/i.test(m)) return new Error('Redis rejected the username or password.');
  if (/^NOAUTH/i.test(m)) return new Error('This Redis needs a password. Enter it and connect again.');
  if (/^NOPERM/i.test(m)) return new Error(`This Redis user is not allowed to do that: ${m.replace(/^NOPERM\s*/i, '')}`);
  return new Error(`Redis answered: ${m}`);
}

// A connection that sends commands in order and matches each reply to the command that asked.
// Calling send() several times before awaiting pipelines them.
async function connect(conn) {
  const stream = await ssh.forwardOut(conn.serverId, conn.host, conn.port).catch((err) => {
    throw friendly(err);
  });
  let buffer = Buffer.alloc(0);
  const pending = [];
  let closed = null;
  const fail = (err) => {
    if (closed) return;
    closed = err;
    while (pending.length) {
      const p = pending.shift();
      clearTimeout(p.timer);
      p.reject(err);
    }
    stream.destroy();
  };
  stream.on('data', (chunk) => {
    buffer = buffer.length ? Buffer.concat([buffer, chunk]) : chunk;
    try {
      let r;
      while (pending.length && (r = parse(buffer, 0))) {
        buffer = buffer.subarray(r[1]);
        const p = pending.shift();
        clearTimeout(p.timer);
        if (r[0] instanceof ReplyError) p.reject(r[0]);
        else p.resolve(r[0]);
      }
    } catch (err) {
      fail(err);
    }
  });
  stream.on('error', (err) => fail(friendly(err)));
  stream.on('close', () => fail(new Error('Redis closed the connection.')));
  return {
    get closed() {
      return closed;
    },
    send(args) {
      try {
        checkCommand(args);
      } catch (err) {
        return Promise.reject(err);
      }
      if (closed) return Promise.reject(closed);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => fail(new Error('Redis took too long to answer.')), TIMEOUT_MS);
        pending.push({ resolve, reject, timer });
        stream.write(encode(args));
      });
    },
    close() {
      fail(new Error('This database connection was closed. Open the explorer again.'));
    },
  };
}

async function login(c, conn) {
  if (!conn.password && !conn.username) return;
  const args = conn.username ? ['AUTH', conn.username, conn.password] : ['AUTH', conn.password];
  try {
    await c.send(args);
  } catch (err) {
    // A password kept in a note for a Redis that has none set: carry on without it.
    if (err instanceof ReplyError && /without any password configured/i.test(err.message)) return;
    throw err;
  }
}

// The connection is opened again after it drops (Redis's idle timeout, a network blip).
async function client(state) {
  if (!state.client || state.client.closed) {
    state.client = null;
    const c = await connect(state.conn);
    try {
      await login(c, state.conn);
    } catch (err) {
      c.close();
      throw err;
    }
    state.client = c;
    state.db = 0;
  }
  return state.client;
}

function dbIndex(database) {
  const m = /^db(\d{1,5})$/.exec(String(database || ''));
  if (!m) throw new Error('Invalid database.');
  return Number(m[1]);
}

// SELECT belongs to the connection, so work for one database runs to the end before the next starts.
function withDb(state, database, fn) {
  const run = state.lock.then(async () => {
    const index = dbIndex(database);
    try {
      const c = await client(state);
      if (state.db !== index) {
        await c.send(['SELECT', index]);
        state.db = index;
      }
      return await fn(c);
    } catch (err) {
      throw friendlyReply(err);
    }
  });
  state.lock = run.catch(() => {});
  return run;
}

const settle = (p) => p.then((value) => ({ value }), (error) => ({ error }));

// Bytes as text: UTF-8 when they are UTF-8, otherwise escaped the way redis-cli shows them.
function text(value, limit = Infinity) {
  if (value === null || value === undefined) return null;
  if (!Buffer.isBuffer(value)) return String(value);
  let s = value.toString('utf8');
  if (!Buffer.from(s, 'utf8').equals(value)) {
    s = '';
    for (const byte of value) {
      s += byte >= 0x20 && byte < 0x7f && byte !== 0x5c ? String.fromCharCode(byte) : `\\x${byte.toString(16).padStart(2, '0')}`;
    }
  }
  return s.length > limit ? `${s.slice(0, limit)}…` : s;
}

const element = (v) => text(v, ELEMENT_CHARS);

function parseInfo(raw) {
  const out = {};
  for (const line of String(raw || '').split(/\r?\n/)) {
    const i = line.indexOf(':');
    if (i > 0 && !line.startsWith('#')) out[line.slice(0, i)] = line.slice(i + 1).trim();
  }
  return out;
}

// A SCAN MATCH pattern that matches `bytes` literally.
function escapeGlob(bytes) {
  const out = [];
  for (const byte of bytes) {
    if (byte === 0x2a || byte === 0x3f || byte === 0x5b || byte === 0x5d || byte === 0x5c) out.push(0x5c);
    out.push(byte);
  }
  return Buffer.from(out);
}

// Keys matching `pattern`, deduplicated (SCAN may return a key twice). Stops at `limit` matches or
// after walking about `scanLimit` keys; `complete` says whether every key was looked at.
async function scanKeys(c, pattern, { accept = null, limit, scanLimit }) {
  const found = new Map();
  let cursor = '0';
  let walked = 0;
  let complete = false;
  const matchAll = Buffer.isBuffer(pattern) ? pattern.equals(Buffer.from('*')) : pattern === '*';
  do {
    const args = ['SCAN', cursor];
    if (!matchAll) args.push('MATCH', pattern);
    args.push('COUNT', SCAN_COUNT);
    const [next, batch] = await c.send(args);
    cursor = text(next);
    walked += SCAN_COUNT;
    for (const key of batch || []) {
      if (!accept || accept(key)) found.set(key.toString('latin1'), key);
    }
    complete = cursor === '0';
  } while (!complete && found.size < limit && walked < scanLimit);
  const keys = [...found.values()];
  return { keys: keys.slice(0, limit), complete: complete && keys.length <= limit, limited: keys.length >= limit };
}

// What a key group or a typed pattern selects: a SCAN pattern and, for keys without a prefix, a filter.
function selection(ref, query) {
  const typed = String(query || '').trim();
  if (typed) return { pattern: typed, accept: null };
  if (ref && typeof ref.prefix === 'string') return { pattern: Buffer.concat([escapeGlob(Buffer.from(ref.prefix, 'base64')), Buffer.from('*')]), accept: null };
  if (ref && ref.bare) return { pattern: '*', accept: (key) => !key.includes(SEPARATOR) };
  if (ref && ref.all) return { pattern: '*', accept: null };
  throw new Error('Pick a key group, or type a key pattern.');
}

const byText = (a, b) => {
  const x = text(a);
  const y = text(b);
  return x < y ? -1 : x > y ? 1 : 0;
};

// The commands that read a preview of each type, and how their replies are shown.
const READERS = {
  string: {
    commands: (k) => [['STRLEN', k], ['GETRANGE', k, 0, STRING_BYTES - 1]],
    shape: (size, value) => {
      const s = text(value);
      const out = { bytes: size };
      if (size <= STRING_BYTES && /^\s*[[{]/.test(s)) {
        try {
          out.value = JSON.parse(s);
          out.json = true;
          return out;
        } catch {
          // Not JSON after all; shown as text.
        }
      }
      out.value = s;
      if (size > STRING_BYTES) out.note = `Showing the first ${STRING_BYTES / 1024} KB of ${size.toLocaleString()} bytes.`;
      return out;
    },
  },
  hash: {
    commands: (k) => [['HLEN', k], ['HSCAN', k, 0, 'COUNT', ITEMS_SHOWN]],
    shape: (length, [, flat]) => {
      const pairs = [];
      for (let i = 0; i + 1 < (flat || []).length && pairs.length < ITEMS_SHOWN; i += 2) pairs.push([text(flat[i], ELEMENT_CHARS), element(flat[i + 1])]);
      return { length, value: Object.fromEntries(pairs), ...(pairs.length < length ? { note: `Showing ${pairs.length} of ${length.toLocaleString()} fields.` } : {}) };
    },
  },
  list: {
    commands: (k) => [['LLEN', k], ['LRANGE', k, 0, ITEMS_SHOWN - 1]],
    shape: (length, items) => ({ length, value: (items || []).map(element), ...(length > (items || []).length ? { note: `Showing the first ${(items || []).length} of ${length.toLocaleString()} items.` } : {}) }),
  },
  set: {
    commands: (k) => [['SCARD', k], ['SSCAN', k, 0, 'COUNT', ITEMS_SHOWN]],
    shape: (length, [, members]) => {
      const shown = (members || []).slice(0, ITEMS_SHOWN).map(element);
      return { length, value: shown, ...(length > shown.length ? { note: `Showing ${shown.length} of ${length.toLocaleString()} members.` } : {}) };
    },
  },
  zset: {
    commands: (k) => [['ZCARD', k], ['ZRANGE', k, 0, ITEMS_SHOWN - 1, 'WITHSCORES']],
    shape: (length, flat) => {
      const value = [];
      for (let i = 0; i + 1 < (flat || []).length; i += 2) value.push({ member: element(flat[i]), score: Number(text(flat[i + 1])) });
      return { length, value, ...(length > value.length ? { note: `Showing the lowest ${value.length} of ${length.toLocaleString()} members.` } : {}) };
    },
  },
  stream: {
    commands: (k) => [['XLEN', k], ['XREVRANGE', k, '+', '-', 'COUNT', STREAM_ENTRIES]],
    shape: (length, entries) => {
      const value = (entries || []).map(([id, flat]) => {
        const pairs = [];
        for (let i = 0; i + 1 < (flat || []).length; i += 2) pairs.push([text(flat[i], ELEMENT_CHARS), element(flat[i + 1])]);
        return { id: text(id), fields: Object.fromEntries(pairs) };
      });
      return { length, value, ...(length > value.length ? { note: `Showing the newest ${value.length} of ${length.toLocaleString()} entries.` } : {}) };
    },
  },
};

// Type, time to live and a preview of each key, in two pipelined round trips.
async function describe(c, keys) {
  const head = await Promise.all(keys.flatMap((k) => [settle(c.send(['TYPE', k])), settle(c.send(['PTTL', k]))]));
  if (c.closed) throw c.closed;
  const reads = keys.map((k, i) => {
    const type = head[i * 2].value;
    const reader = READERS[type];
    return reader ? Promise.all(reader.commands(k).map((args) => settle(c.send(args)))) : null;
  });
  const bodies = await Promise.all(reads);
  if (c.closed) throw c.closed;
  return keys.map((k, i) => {
    const [type, ttl] = [head[i * 2], head[i * 2 + 1]];
    if (type.error) return { id: text(k), source: { error: friendlyReply(type.error).message } };
    const source = { type: type.value };
    if (typeof ttl.value === 'number') source.ttlSeconds = ttl.value >= 0 ? Math.ceil(ttl.value / 1000) : null;
    if (type.value === 'none') return { id: text(k), source: { type: 'none', note: 'This key no longer exists.' } };
    const body = bodies[i];
    if (!body) return { id: text(k), source: { ...source, note: 'The explorer does not show values of this type.' } };
    const failed = body.find((r) => r.error);
    if (failed) return { id: text(k), source: { ...source, error: friendlyReply(failed.error).message } };
    // The value goes last, so a note about what was cut off is read before a long value.
    const { value, ...about } = READERS[type.value].shape(body[0].value, body[1].value);
    return { id: text(k), source: { ...source, ...about, value } };
  });
}

async function open(conn) {
  const state = { conn, client: null, db: 0, lock: Promise.resolve(), cache: null, cluster: false };
  try {
    const c = await client(state);
    let fields = {};
    try {
      fields = parseInfo(text(await c.send(['INFO', 'server'])));
    } catch (err) {
      // An ACL user may not be allowed INFO. PING still proves the login works.
      if (!(err instanceof ReplyError) || !/^NOPERM/i.test(err.message)) throw err;
      await c.send(['PING']);
    }
    state.cluster = fields.redis_mode === 'cluster';
    const valkey = fields.server_name === 'valkey' || Boolean(fields.valkey_version);
    const detail = state.cluster ? 'cluster mode: only the keys on this node are listed' : fields.redis_mode && fields.redis_mode !== 'standalone' ? `${fields.redis_mode} mode` : '';
    return { state, info: { product: valkey ? 'Valkey' : 'Redis', version: fields.valkey_version || fields.redis_version || '', detail } };
  } catch (err) {
    if (state.client) state.client.close();
    throw friendlyReply(err);
  }
}

async function close(state) {
  if (state.client) state.client.close();
}

async function databases(state) {
  return withDb(state, 'db0', async (c) => {
    const optional = async (args) => {
      try {
        return await c.send(args);
      } catch (err) {
        if (err instanceof ReplyError) return null;
        throw err;
      }
    };
    const keyspace = parseInfo(text(await optional(['INFO', 'keyspace'])));
    const configured = await optional(['CONFIG', 'GET', 'databases']);
    const keys = {};
    for (const [name, value] of Object.entries(keyspace)) {
      const m = /^db(\d+)$/.exec(name);
      if (m) keys[Number(m[1])] = Number((/keys=(\d+)/.exec(value) || [])[1]) || 0;
    }
    if (!Object.keys(keyspace).length) keys[0] = Number(await optional(['DBSIZE'])) || 0;
    const highest = Math.max(0, ...Object.keys(keys).map(Number));
    const count = state.cluster ? 1 : Math.min(MAX_DATABASES, Math.max(highest + 1, Number(text(configured && configured[1])) || 1));
    const anyKeys = Object.values(keys).some((n) => n > 0);
    const out = [];
    for (let i = 0; i < count; i += 1) {
      const n = keys[i] || 0;
      // Empty databases are tucked away, except db0 when every database is empty.
      out.push({ name: `db${i}`, count: n, hidden: n === 0 && (anyKeys || i !== 0) });
    }
    return out;
  });
}

// Keys grouped by the part before the first ':', the usual way Redis keys are named.
async function collections(state, database) {
  return withDb(state, database, async (c) => {
    const total = Number(await c.send(['DBSIZE'])) || 0;
    const { keys, complete } = await scanKeys(c, '*', { limit: GROUP_SCAN_LIMIT, scanLimit: GROUP_SCAN_LIMIT });
    const groups = new Map();
    let bare = 0;
    for (const key of keys) {
      const i = key.indexOf(SEPARATOR);
      if (i < 0) bare += 1;
      else {
        const prefix = key.subarray(0, i + 1).toString('base64');
        groups.set(prefix, (groups.get(prefix) || 0) + 1);
      }
    }
    const badge = complete ? '' : 'sampled';
    const list = [...groups]
      .map(([prefix, count]) => ({ name: `${text(Buffer.from(prefix, 'base64'))}*`, ref: { prefix }, count, badge }))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    if (bare) list.push({ name: "(keys without ':')", ref: { bare: true }, count: bare, badge });
    return [{ name: 'All keys', ref: { all: true }, count: total }, ...list];
  });
}

async function browse(state, { database, ref, query = '', from = 0, size = 20 } = {}) {
  const { pattern, accept } = selection(ref, query);
  return withDb(state, database, async (c) => {
    const pageSize = Math.max(1, Math.min(Number(size) || 20, 100));
    let start = Math.max(0, Math.floor(Number(from) || 0));
    const cacheKey = `${state.db}\n${Buffer.from(pattern).toString('latin1')}\n${accept ? 'bare' : ''}`;
    // Paging reuses the keys found by the first page; asking again from the start looks again.
    let found = start > 0 && state.cache && state.cache.key === cacheKey ? state.cache : null;
    if (!found) {
      found = { key: cacheKey, ...(await scanKeys(c, pattern, { accept, limit: MATCH_LIMIT, scanLimit: SEARCH_SCAN_LIMIT })) };
      found.keys.sort(byText);
      state.cache = found;
    }
    if (start >= found.keys.length) start = Math.max(0, found.keys.length - pageSize);
    const rows = await describe(c, found.keys.slice(start, start + pageSize));
    let note = '';
    if (found.limited) note = `Only the first ${MATCH_LIMIT.toLocaleString()} matching keys are listed. Narrow the pattern to reach the rest.`;
    else if (!found.complete) note = 'The search stopped before it looked at every key, so there may be more matches. Narrow the pattern to look further.';
    return { kind: 'documents', paged: true, total: found.keys.length, from: start, size: pageSize, maxFrom: Number.MAX_SAFE_INTEGER, rows, note };
  });
}

// Which types the keys in a group have and how many expire, from a sample.
async function schema(state, { database, ref } = {}) {
  const { pattern, accept } = selection(ref, '');
  return withDb(state, database, async (c) => {
    const { keys } = await scanKeys(c, pattern, { accept, limit: TYPE_SAMPLE, scanLimit: SEARCH_SCAN_LIMIT });
    keys.sort(byText);
    const head = await Promise.all(keys.flatMap((k) => [settle(c.send(['TYPE', k])), settle(c.send(['PTTL', k]))]));
    if (c.closed) throw c.closed;
    const types = {};
    let expiring = 0;
    for (let i = 0; i < keys.length; i += 1) {
      const type = head[i * 2].value || 'unknown';
      types[type] = (types[type] || 0) + 1;
      if (head[i * 2 + 1].value >= 0) expiring += 1;
    }
    return {
      sampledKeys: keys.length,
      types,
      withExpiry: expiring,
      withoutExpiry: keys.length - expiring,
      examples: keys.slice(0, 10).map((k) => text(k)),
    };
  });
}

module.exports = { levels: 2, open, close, databases, collections, browse, schema, checkCommand, parse, encode };
