// GYMVERSE server. No npm packages. Needs Node 22.5+ (uses built-in node:sqlite).
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = +process.env.PORT || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const DATA = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const PUBLIC = path.join(__dirname, 'public');
const SECURE_COOKIE = process.env.COOKIE_SECURE === '1'; // set to 1 when served over https
const MAX_JSON = 1024 * 1024;
const MAX_UPLOAD = 32 * 1024 * 1024;
const SESSION_DAYS = 30;
const UPLOAD_TYPES = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp', 'image/gif': 'gif', 'video/mp4': 'mp4', 'video/webm': 'webm' };

fs.mkdirSync(path.join(DATA, 'uploads'), { recursive: true });
const db = new DatabaseSync(path.join(DATA, 'app.db'));
db.exec(`
PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, mobile TEXT, salt TEXT NOT NULL, hash TEXT NOT NULL, rec_salt TEXT NOT NULL, rec_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS users_mobile ON users(mobile) WHERE mobile IS NOT NULL AND mobile<>'';
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS kv(user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, k TEXT NOT NULL, v TEXT NOT NULL, PRIMARY KEY(user_id,k));
CREATE TABLE IF NOT EXISTS profiles(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, json TEXT NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS shares(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, json TEXT NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS uploads(id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, mime TEXT NOT NULL, size INTEGER NOT NULL, created INTEGER NOT NULL);
`);
const q = (sql) => db.prepare(sql);
const now = () => Date.now();

// ---------- helpers ----------
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const rnd = (n) => crypto.randomBytes(n).toString('hex');
const scrypt = (pw, salt) => crypto.scryptSync(String(pw).normalize('NFKC'), salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
const same = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const digits = (v) => String(v || '').replace(/\D/g, '');
const normUser = (v) => String(v || '').trim().toLowerCase();
const mobileKey = (v) => { const d = digits(v); return d.length >= 10 ? d.slice(-10) : ''; };

const send = (res, code, obj, headers = {}) => {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers });
  res.end(body);
};
const fail = (res, code, msg) => send(res, code, { error: msg });
const readBody = (req, limit) => new Promise((ok, no) => {
  const parts = []; let n = 0;
  req.on('data', (c) => { n += c.length; if (n > limit) { no(Object.assign(new Error('too big'), { code: 413 })); req.destroy(); } else parts.push(c); });
  req.on('end', () => ok(Buffer.concat(parts)));
  req.on('error', no);
});
const readJSON = async (req) => { const b = await readBody(req, MAX_JSON); if (!b.length) return {}; try { const o = JSON.parse(b.toString('utf8')); return o && typeof o === 'object' ? o : {}; } catch { throw Object.assign(new Error('bad json'), { code: 400 }); } };

const cookies = (req) => Object.fromEntries(String(req.headers.cookie || '').split(';').map((s) => s.trim().split(/=(.*)/s).slice(0, 2)).filter((p) => p[0]));
const cookieHeader = (token, maxAge) => `sg=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${SECURE_COOKIE ? '; Secure' : ''}`;
function userOf(req) {
  const t = cookies(req).sg; if (!t || !/^[0-9a-f]{64}$/.test(t)) return null;
  const s = q('SELECT user_id,expires FROM sessions WHERE token=?').get(sha(t));
  if (!s) return null;
  if (s.expires < now()) { q('DELETE FROM sessions WHERE token=?').run(sha(t)); return null; }
  return q('SELECT id,username,mobile,is_admin FROM users WHERE id=?').get(s.user_id) || null;
}
function startSession(res, userId, extra) {
  const t = rnd(32);
  q('INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)').run(sha(t), userId, now() + SESSION_DAYS * 864e5);
  return { 'set-cookie': cookieHeader(t, SESSION_DAYS * 86400), ...extra };
}
const publicUser = (u) => ({ id: u.id, username: u.username, mobile: u.mobile || '', admin: !!u.is_admin });

// rate limit: failed attempts per key
const attempts = new Map();
function limited(key) { const a = attempts.get(key); return !!a && a.until > now(); }
function failed(key) { const a = attempts.get(key) || { n: 0, until: 0 }; if (++a.n >= 5) { a.n = 0; a.until = now() + 60000; } attempts.set(key, a); }
setInterval(() => { for (const [k, a] of attempts) if (a.until < now() && a.n === 0) attempts.delete(k); q('DELETE FROM sessions WHERE expires<?').run(now()); }, 600000).unref();
const ipOf = (req) => (process.env.TRUST_PROXY === '1' ? String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() : '') || req.socket.remoteAddress || '?';

const KEY_OK = /^[A-Za-z0-9_-]{1,40}$/;
const ID_OK = /^[0-9a-f]{16}$/;
const codeNew = () => { const a = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; return Array.from(crypto.randomBytes(8), (b) => a[b % a.length]).join(''); };

// ---------- API ----------
async function api(req, res, url) {
  const m = req.method, p = url.pathname;
  if (m !== 'GET' && m !== 'HEAD' && req.headers['x-app'] !== '1') return fail(res, 403, 'Bad request.');
  const me = userOf(req);

  if (p === '/api/me' && m === 'GET') return send(res, 200, { user: me ? publicUser(me) : null });

  if (p === '/api/signup' && m === 'POST') {
    const b = await readJSON(req), username = String(b.username || '').trim(), mobile = digits(b.mobile), pw = String(b.password || '');
    if (limited('s:' + ipOf(req))) return fail(res, 429, 'Too many tries. Wait a minute.');
    if (!/^[\p{L}\p{N}_. -]{3,30}$/u.test(username)) return fail(res, 400, 'Username needs 3 to 30 letters or digits.');
    if (mobile && (mobile.length < 10 || mobile.length > 15)) return fail(res, 400, 'Enter a valid mobile number, or leave it empty.');
    if (pw.length < 6 || pw.length > 64) return fail(res, 400, 'Password needs 6 to 64 characters.');
    const mk = mobile ? mobileKey(mobile) : '';
    if (q('SELECT 1 FROM users WHERE username=?').get(normUser(username))) { failed('s:' + ipOf(req)); return fail(res, 409, 'That username is taken.'); }
    if (mk && q('SELECT 1 FROM users WHERE mobile=?').get(mk)) { failed('s:' + ipOf(req)); return fail(res, 409, 'That mobile number already has an account.'); }
    const id = rnd(8), salt = rnd(16), rs = rnd(16), code = codeNew();
    const first = q('SELECT COUNT(*) c FROM users').get().c === 0;
    q('INSERT INTO users(id,username,mobile,salt,hash,rec_salt,rec_hash,is_admin,created) VALUES(?,?,?,?,?,?,?,?,?)').run(id, normUser(username), mk || null, salt, scrypt(pw, salt), rs, scrypt(code, rs), first ? 1 : 0, now());
    const h = startSession(res, id);
    return send(res, 200, { user: { id, username: normUser(username), mobile: mk, admin: first }, recovery: code }, h);
  }

  if (p === '/api/login' && m === 'POST') {
    const b = await readJSON(req), idv = normUser(b.id), pw = String(b.password || ''), key = 'l:' + ipOf(req) + ':' + idv;
    if (limited(key) || limited('l:' + ipOf(req))) return fail(res, 429, 'Too many wrong tries. Wait a minute.');
    const mk = mobileKey(idv);
    const u = q('SELECT * FROM users WHERE username=?').get(idv) || (mk && q('SELECT * FROM users WHERE mobile=?').get(mk));
    // always do the hash work so timing does not reveal whether the user exists
    const ok = u ? same(scrypt(pw, u.salt), u.hash) : (scrypt(pw, '00'), false);
    if (!ok) { failed(key); failed('l:' + ipOf(req)); return fail(res, 401, 'Wrong username, mobile number or password.'); }
    return send(res, 200, { user: publicUser(u) }, startSession(res, u.id));
  }

  if (p === '/api/logout' && m === 'POST') {
    const t = cookies(req).sg; if (t) q('DELETE FROM sessions WHERE token=?').run(sha(t));
    return send(res, 200, { ok: true }, { 'set-cookie': cookieHeader('', 0) });
  }

  if (p === '/api/reset' && m === 'POST') {
    const b = await readJSON(req), idv = normUser(b.id), code = String(b.code || '').trim().toUpperCase(), pw = String(b.password || ''), key = 'r:' + ipOf(req) + ':' + idv;
    if (limited(key) || limited('r:' + ipOf(req))) return fail(res, 429, 'Too many wrong tries. Wait a minute.');
    if (pw.length < 6 || pw.length > 64) return fail(res, 400, 'New password needs 6 to 64 characters.');
    const mk = mobileKey(idv);
    const u = q('SELECT * FROM users WHERE username=?').get(idv) || (mk && q('SELECT * FROM users WHERE mobile=?').get(mk));
    const ok = u ? same(scrypt(code, u.rec_salt), u.rec_hash) : (scrypt(code, '00'), false);
    if (!ok) { failed(key); failed('r:' + ipOf(req)); return fail(res, 401, 'Username or recovery code is wrong.'); }
    const salt = rnd(16), rs = rnd(16), nc = codeNew();
    q('UPDATE users SET salt=?,hash=?,rec_salt=?,rec_hash=? WHERE id=?').run(salt, scrypt(pw, salt), rs, scrypt(nc, rs), u.id);
    q('DELETE FROM sessions WHERE user_id=?').run(u.id);
    return send(res, 200, { user: publicUser(u), recovery: nc }, startSession(res, u.id));
  }

  if (!me) return fail(res, 401, 'Please log in.');

  if (p === '/api/password' && m === 'POST') {
    const b = await readJSON(req), old = String(b.old || ''), pw = String(b.password || ''), key = 'p:' + me.id;
    if (limited(key)) return fail(res, 429, 'Too many wrong tries. Wait a minute.');
    if (pw.length < 6 || pw.length > 64) return fail(res, 400, 'New password needs 6 to 64 characters.');
    const u = q('SELECT * FROM users WHERE id=?').get(me.id);
    if (!same(scrypt(old, u.salt), u.hash)) { failed(key); return fail(res, 401, 'Current password is wrong.'); }
    const salt = rnd(16); q('UPDATE users SET salt=?,hash=? WHERE id=?').run(salt, scrypt(pw, salt), me.id);
    const t = sha(cookies(req).sg); q('DELETE FROM sessions WHERE user_id=? AND token<>?').run(me.id, t);
    return send(res, 200, { ok: true });
  }

  if (p === '/api/account' && m === 'POST') { // change username / mobile
    const b = await readJSON(req), username = String(b.username || '').trim(), mobile = digits(b.mobile);
    if (!/^[\p{L}\p{N}_. -]{3,30}$/u.test(username)) return fail(res, 400, 'Username needs 3 to 30 letters or digits.');
    if (mobile && (mobile.length < 10 || mobile.length > 15)) return fail(res, 400, 'Enter a valid mobile number, or leave it empty.');
    const mk = mobile ? mobileKey(mobile) : '';
    const a = q('SELECT id FROM users WHERE username=?').get(normUser(username)); if (a && a.id !== me.id) return fail(res, 409, 'That username is taken.');
    const c = mk && q('SELECT id FROM users WHERE mobile=?').get(mk); if (c && c.id !== me.id) return fail(res, 409, 'That mobile number already has an account.');
    q('UPDATE users SET username=?,mobile=? WHERE id=?').run(normUser(username), mk || null, me.id);
    return send(res, 200, { user: publicUser({ ...me, username: normUser(username), mobile: mk }) });
  }

  if (p === '/api/account' && m === 'DELETE') { // delete everything of this user
    for (const r of q('SELECT id FROM uploads WHERE user_id=?').all(me.id)) fs.rm(path.join(DATA, 'uploads', r.id), { force: true }, () => {});
    q('DELETE FROM users WHERE id=?').run(me.id);
    return send(res, 200, { ok: true }, { 'set-cookie': cookieHeader('', 0) });
  }

  let r;
  // per-user key/value store (private)
  if ((r = p.match(/^\/api\/kv\/([^/]+)$/)) && KEY_OK.test(r[1] = decodeURIComponent(r[1]))) {
    if (m === 'GET') { const x = q('SELECT v FROM kv WHERE user_id=? AND k=?').get(me.id, r[1]); return send(res, 200, { value: x ? x.v : null }); }
    if (m === 'PUT') { const b = await readJSON(req); if (typeof b.value !== 'string' || b.value.length > 900000) return fail(res, 400, 'Bad value.'); q('INSERT INTO kv(user_id,k,v) VALUES(?,?,?) ON CONFLICT(user_id,k) DO UPDATE SET v=excluded.v').run(me.id, r[1], b.value); return send(res, 200, { ok: true }); }
    if (m === 'DELETE') { q('DELETE FROM kv WHERE user_id=? AND k=?').run(me.id, r[1]); return send(res, 200, { ok: true }); }
  }

  // public profiles: everyone logged in reads, only the owner writes their own
  if (p === '/api/profiles' && m === 'GET') return send(res, 200, { docs: q('SELECT user_id id,json FROM profiles').all() });
  if (p === '/api/profiles/me') {
    if (m === 'PUT') { const b = await readJSON(req); if (typeof b.json !== 'string' || b.json.length > 200000) return fail(res, 400, 'Bad value.'); q('INSERT INTO profiles(user_id,json,updated) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET json=excluded.json,updated=excluded.updated').run(me.id, b.json, now()); return send(res, 200, { ok: true }); }
    if (m === 'DELETE') { q('DELETE FROM profiles WHERE user_id=?').run(me.id); return send(res, 200, { ok: true }); }
  }
  // trainer reports: owner writes, only admin reads all
  if (p === '/api/shares' && m === 'GET') { if (!me.is_admin) return fail(res, 403, 'Admin only.'); return send(res, 200, { docs: q('SELECT user_id id,json FROM shares').all() }); }
  if (p === '/api/shares/me') {
    if (m === 'PUT') { const b = await readJSON(req); if (typeof b.json !== 'string' || b.json.length > 200000) return fail(res, 400, 'Bad value.'); q('INSERT INTO shares(user_id,json,updated) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET json=excluded.json,updated=excluded.updated').run(me.id, b.json, now()); return send(res, 200, { ok: true }); }
    if (m === 'DELETE') { q('DELETE FROM shares WHERE user_id=?').run(me.id); return send(res, 200, { ok: true }); }
  }

  // uploads
  if (p === '/api/upload' && m === 'POST') {
    const mime = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (!UPLOAD_TYPES[mime]) return fail(res, 415, 'Only png, jpeg, webp, gif, mp4 or webm files.');
    if (+req.headers['content-length'] > MAX_UPLOAD) return fail(res, 413, 'File is too big (32 MB max).');
    const body = await readBody(req, MAX_UPLOAD);
    if (!body.length) return fail(res, 400, 'Empty file.');
    const id = rnd(8);
    fs.writeFileSync(path.join(DATA, 'uploads', id), body);
    q('INSERT INTO uploads(id,user_id,mime,size,created) VALUES(?,?,?,?,?)').run(id, me.id, mime, body.length, now());
    return send(res, 200, { id });
  }
  if ((r = p.match(/^\/api\/upload\/([0-9a-f]{16})$/)) && m === 'DELETE') {
    const u = q('SELECT user_id FROM uploads WHERE id=?').get(r[1]);
    if (!u || u.user_id !== me.id) return fail(res, 404, 'Not found.');
    q('DELETE FROM uploads WHERE id=?').run(r[1]); fs.rm(path.join(DATA, 'uploads', r[1]), { force: true }, () => {});
    return send(res, 200, { ok: true });
  }
  return fail(res, 404, 'Not found.');
}

// ---------- static + blobs ----------
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.json': 'application/json', '.webmanifest': 'application/manifest+json' };
function serveBlob(req, res, id) {
  if (!userOf(req)) { res.writeHead(401); return res.end(); }
  const u = q('SELECT mime,size FROM uploads WHERE id=?').get(id);
  if (!u) { res.writeHead(404); return res.end(); }
  const file = path.join(DATA, 'uploads', id);
  const range = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
  const h = { 'content-type': u.mime, 'accept-ranges': 'bytes', 'cache-control': 'private, max-age=86400', 'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'; sandbox" };
  if (range && (range[1] || range[2])) {
    let a = range[1] ? +range[1] : u.size - +range[2], b = range[1] && range[2] ? +range[2] : u.size - 1;
    b = Math.min(b, u.size - 1);
    if (a > b || a < 0) { res.writeHead(416, { 'content-range': `bytes */${u.size}` }); return res.end(); }
    res.writeHead(206, { ...h, 'content-range': `bytes ${a}-${b}/${u.size}`, 'content-length': b - a + 1 });
    return fs.createReadStream(file, { start: a, end: b }).pipe(res);
  }
  res.writeHead(200, { ...h, 'content-length': u.size });
  fs.createReadStream(file).pipe(res);
}
function serveStatic(req, res, p) {
  let f = path.normalize(decodeURIComponent(p)); if (f.endsWith(path.sep) || f === '.') f = path.join(f, 'index.html');
  const full = path.join(PUBLIC, f);
  if (!full.startsWith(PUBLIC + path.sep) || !fs.existsSync(full) || !fs.statSync(full).isFile()) { res.writeHead(404, { 'content-type': 'text/plain' }); return res.end('Not found'); }
  res.writeHead(200, { 'content-type': MIME[path.extname(full)] || 'application/octet-stream', 'cache-control': 'no-cache' });
  fs.createReadStream(full).pipe(res);
}

const server = http.createServer(async (req, res) => {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'same-origin');
  res.setHeader('x-frame-options', 'DENY');
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    const b = url.pathname.match(/^\/_blob\/([0-9a-f]{16})$/);
    if (b) return serveBlob(req, res, b[1]);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    return serveStatic(req, res, url.pathname);
  } catch (e) {
    if (res.headersSent) return res.destroy();
    if (e && (e.code === 413 || e.code === 400)) return fail(res, e.code, e.code === 413 ? 'Too big.' : 'Bad request.');
    console.error(e); return fail(res, 500, 'Server error.');
  }
});
server.requestTimeout = 120000;
server.listen(PORT, HOST, () => console.log(`GYMVERSE running at http://localhost:${PORT}  (data in ${DATA})`));
for (const s of ['SIGINT', 'SIGTERM']) process.on(s, () => { server.close(); try { db.close(); } catch {} process.exit(0); });
