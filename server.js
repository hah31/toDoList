'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// --- Config & startup validation ---
const PORT = process.env.PORT || 3000;
const TODO_PASSWORD = process.env.TODO_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const DATA_FILE = path.join(__dirname, 'todo.txt');

if (!TODO_PASSWORD) {
  console.error('Error: TODO_PASSWORD environment variable is required.\n  Example: TODO_PASSWORD=yourpassword SESSION_SECRET=yoursecret node server.js');
  process.exit(1);
}
if (!SESSION_SECRET) {
  console.error('Error: SESSION_SECRET environment variable is required.\n  Example: TODO_PASSWORD=yourpassword SESSION_SECRET=yoursecret node server.js');
  process.exit(1);
}

// --- Load HTML into memory once at startup ---
const HTML = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
const HTML_ETAG = '"' + crypto.createHash('md5').update(HTML).digest('hex') + '"';

// --- Load todo content into memory at startup (zero disk I/O on reads) ---
let todoContent = '';
try {
  todoContent = fs.readFileSync(DATA_FILE, 'utf8');
} catch (e) {
  if (e.code !== 'ENOENT') throw e;
}

// --- Rate limiting ---
const loginAttempts = new Map(); // ip -> { count, resetAt }
const MAX_ATTEMPTS = 10;
const LOCKOUT_MS = 15 * 60 * 1000;

function checkRateLimit(ip) {
  const entry = loginAttempts.get(ip);
  if (!entry) return true;
  if (Date.now() > entry.resetAt) { loginAttempts.delete(ip); return true; }
  return entry.count < MAX_ATTEMPTS;
}

function recordFailedAttempt(ip) {
  const entry = loginAttempts.get(ip);
  if (!entry || Date.now() > entry.resetAt) {
    loginAttempts.set(ip, { count: 1, resetAt: Date.now() + LOCKOUT_MS });
  } else {
    entry.count++;
  }
}

// --- Security headers (applied to every response) ---
function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'none'; font-src 'none'; connect-src 'self'; frame-ancestors 'none'");
  res.setHeader('Cache-Control', 'no-store');
}

// --- Cookie helpers ---
function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie;
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function makeHmac(payload) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('hex');
}

function isAuthenticated(req) {
  const session = parseCookies(req).session;
  if (!session) return false;
  const dot = session.lastIndexOf('.');
  if (dot < 0) return false;
  const payload = session.slice(0, dot);
  const submitted = session.slice(dot + 1);
  if (!payload.startsWith('auth:')) return false;
  const ts = parseInt(payload.slice(5), 10);
  if (isNaN(ts)) return false;
  const age = Math.floor(Date.now() / 1000) - ts;
  if (age < 0 || age > 86400) return false;
  const expected = makeHmac(payload);
  try {
    return crypto.timingSafeEqual(Buffer.from(submitted, 'hex'), Buffer.from(expected, 'hex'));
  } catch { return false; }
}

function buildSessionCookie(ts) {
  const payload = 'auth:' + ts;
  return `session=${payload}.${makeHmac(payload)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400`;
}

function clearSessionCookie() {
  return 'session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0';
}

// --- Body reader with size limit ---
function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let body = '';
    let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > maxBytes) { req.destroy(); reject(new Error('too large')); return; }
      body += chunk;
    });
    req.on('end', () => resolve(body));
    req.on('error', reject);
  });
}

// --- Route handlers ---
function serveHTML(req, res) {
  setSecurityHeaders(res);
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  if (req.headers['if-none-match'] === HTML_ETAG) {
    res.setHeader('Cache-Control', 'private, max-age=3600');
    res.writeHead(304);
    res.end();
    return;
  }
  res.setHeader('Cache-Control', 'private, max-age=3600');
  res.setHeader('ETag', HTML_ETAG);
  res.writeHead(200);
  res.end(HTML);
}

async function handleLogin(req, res) {
  const ip = req.socket.remoteAddress;
  setSecurityHeaders(res);

  if (!checkRateLimit(ip)) {
    res.writeHead(429, { 'Content-Type': 'text/plain' });
    res.end('Too many attempts. Try again in 15 minutes.');
    return;
  }

  let body;
  try { body = await readBody(req, 1024); }
  catch { res.writeHead(400); res.end(); return; }

  const submitted = new URLSearchParams(body).get('password') || '';
  const h1 = crypto.createHash('sha256').update(TODO_PASSWORD).digest();
  const h2 = crypto.createHash('sha256').update(submitted).digest();
  const ok = crypto.timingSafeEqual(h1, h2);

  if (!ok) {
    recordFailedAttempt(ip);
    res.setHeader('Location', '/?error=1');
    res.writeHead(302);
    res.end();
    return;
  }

  loginAttempts.delete(ip);
  res.setHeader('Set-Cookie', buildSessionCookie(Math.floor(Date.now() / 1000)));
  res.setHeader('Location', '/');
  res.writeHead(302);
  res.end();
}

function handleLogout(req, res) {
  setSecurityHeaders(res);
  res.setHeader('Set-Cookie', clearSessionCookie());
  res.setHeader('Location', '/');
  res.writeHead(302);
  res.end();
}

function handleLoad(req, res) {
  setSecurityHeaders(res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.writeHead(200);
  res.end(JSON.stringify({ content: todoContent }));
}

async function handleSave(req, res) {
  setSecurityHeaders(res);

  let body;
  try { body = await readBody(req, 512 * 1024); }
  catch { res.writeHead(413); res.end(); return; }

  let parsed;
  try { parsed = JSON.parse(body); }
  catch { res.writeHead(400); res.end(); return; }

  if (typeof parsed.content !== 'string') { res.writeHead(400); res.end(); return; }

  todoContent = parsed.content;
  const tmp = DATA_FILE + '.tmp';
  fs.writeFile(tmp, todoContent, 'utf8', err => {
    if (!err) fs.rename(tmp, DATA_FILE, () => {});
  });

  res.setHeader('Content-Type', 'application/json');
  res.writeHead(200);
  res.end('{"ok":true}');
}

// --- Main dispatcher ---
async function handler(req, res) {
  const method = req.method;
  const pathname = (req.url || '/').split('?')[0];

  if (method === 'GET' && pathname === '/') {
    serveHTML(req, res);
  } else if (method === 'POST' && pathname === '/login') {
    await handleLogin(req, res);
  } else if (method === 'POST' && pathname === '/logout') {
    handleLogout(req, res);
  } else if (method === 'GET' && pathname === '/api/load') {
    if (!isAuthenticated(req)) {
      setSecurityHeaders(res);
      res.writeHead(401);
      res.end();
      return;
    }
    handleLoad(req, res);
  } else if (method === 'POST' && pathname === '/api/save') {
    if (!isAuthenticated(req)) {
      setSecurityHeaders(res);
      res.writeHead(401);
      res.end();
      return;
    }
    await handleSave(req, res);
  } else {
    setSecurityHeaders(res);
    res.writeHead(404);
    res.end();
  }
}

http.createServer(handler).listen(PORT, () => {
  console.log(`To-Do running at http://localhost:${PORT}`);
});
