// Cloudflare Worker — MDU BCA Faculty Auth, Approvals, Reset Links & Hop Graph
// Free tier (Cloudflare Workers + KV). Zero external dependencies.

const ALLOWED_HOSTS = new Set(['ashishdhillon.github.io', 'localhost', '127.0.0.1']);

function corsHeaders(req) {
  const origin = req.headers.get('Origin') || '';
  let allow = 'https://ashishdhillon.github.io';
  try {
    if (origin && ALLOWED_HOSTS.has(new URL(origin).hostname)) allow = origin;
  } catch {}
  return {
    'Access-Control-Allow-Origin': allow,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Vary': 'Origin'
  };
}

function json(req, data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders(req) }
  });
}

function toB64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function fromB64(str) {
  return Uint8Array.from(atob(str), c => c.charCodeAt(0));
}
function toUrlToken(bytes) {
  return toB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function hashPassword(password, saltBytes) {
  const salt = saltBytes || crypto.getRandomValues(new Uint8Array(16));
  const keyMat = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, keyMat, 256);
  return { salt: toB64(salt), hash: toB64(new Uint8Array(bits)) };
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function signToken(payload, secret) {
  const body = toUrlToken(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body)));
  return `${body}.${toUrlToken(sig)}`;
}

async function verifyToken(token, secret) {
  if (!token || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const expected = toUrlToken(new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body))));
  if (!timingSafeEqual(sig, expected)) return null;
  const padded = body.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((body.length + 3) % 4);
  const parsed = JSON.parse(atob(padded));
  if (parsed.exp && Date.now() > parsed.exp) return null;
  return parsed;
}

async function loadJson(kv, key, fallback) {
  const raw = await kv.get(key);
  if (!raw) return fallback;
  try { return JSON.parse(raw); } catch { return fallback; }
}

async function recordDeviceAndLog(env, { event, username, deviceId, parentRef, deviceLabel }) {
  const ts = Date.now();
  const cleanDev = String(deviceId || '').slice(0, 32);
  const cleanRef = String(parentRef || '').slice(0, 32);
  const cleanLabel = String(deviceLabel || 'Unknown device').slice(0, 80);

  if (cleanDev) {
    const devices = await loadJson(env.PORTAL_KV, 'devices', {});
    const existing = devices[cleanDev] || {
      deviceId: cleanDev,
      parentRef: cleanRef && cleanRef !== cleanDev ? cleanRef : '',
      deviceLabel: cleanLabel,
      firstSeen: ts,
      lastSeen: ts,
      opens: 0,
      users: []
    };
    existing.lastSeen = ts;
    existing.deviceLabel = cleanLabel;
    if (event === 'OPEN') existing.opens = (existing.opens || 0) + 1;
    if (!existing.parentRef && cleanRef && cleanRef !== cleanDev) existing.parentRef = cleanRef;
    if (username && !existing.users.includes(username)) existing.users.push(username);
    devices[cleanDev] = existing;
    await env.PORTAL_KV.put('devices', JSON.stringify(devices));
  }

  const logs = await loadJson(env.PORTAL_KV, 'logs', []);
  logs.unshift({ ts, event, username: username || '', deviceId: cleanDev, parentRef: cleanRef, deviceLabel: cleanLabel });
  await env.PORTAL_KV.put('logs', JSON.stringify(logs.slice(0, 250)));
}

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(req) });
    const url = new URL(req.url);
    const path = url.pathname;
    const adminUser = (env.ADMIN_USER || 'admin').trim();

    try {
      if (path === '/api/visit' && req.method === 'POST') {
        const b = await req.json();
        await recordDeviceAndLog(env, { event: 'OPEN', username: '', deviceId: b.deviceId, parentRef: b.parentRef, deviceLabel: b.deviceLabel });
        return json(req, { ok: true });
      }

      if (path === '/api/register' && req.method === 'POST') {
        const b = await req.json();
        const name = String(b.name || '').trim().slice(0, 60);
        const username = String(b.username || '').trim().slice(0, 32);
        const password = String(b.password || '');
        if (!name || !username || password.length < 6) return json(req, { error: 'Name, username, and 6+ char password required.' }, 400);
        if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username)) return json(req, { error: 'Username must be 3–32 letters, numbers, dots, or underscores.' }, 400);
        if (username.toLowerCase() === adminUser.toLowerCase()) return json(req, { error: 'That username is reserved.' }, 409);

        const users = await loadJson(env.PORTAL_KV, 'users', {});
        const exists = Object.keys(users).some(k => k.toLowerCase() === username.toLowerCase());
        if (exists) return json(req, { error: 'Username already registered.' }, 409);

        const hashed = await hashPassword(password);
        users[username] = {
          username, name, role: 'faculty', status: 'pending',
          salt: hashed.salt, hash: hashed.hash,
          createdAt: Date.now(), lastLogin: null, lastDevice: b.deviceLabel || '', devices: b.deviceId ? [b.deviceId] : []
        };
        await env.PORTAL_KV.put('users', JSON.stringify(users));
        await recordDeviceAndLog(env, { event: 'REGISTER', username, deviceId: b.deviceId, parentRef: b.parentRef, deviceLabel: b.deviceLabel });
        return json(req, { ok: true, status: 'pending' });
      }

      if (path === '/api/login' && req.method === 'POST') {
        const b = await req.json();
        const username = String(b.username || '').trim();
        const password = String(b.password || '');
        if (!username || !password) return json(req, { error: 'Username and password required.' }, 400);

        if (username.toLowerCase() === adminUser.toLowerCase()) {
          if (!timingSafeEqual(password, env.ADMIN_PASSWORD || '')) return json(req, { error: 'Incorrect username or password.' }, 401);
          const token = await signToken({ u: adminUser, role: 'admin', exp: Date.now() + 7 * 86400 * 1000 }, env.TOKEN_SECRET);
          await recordDeviceAndLog(env, { event: 'ADMIN_LOGIN', username: adminUser, deviceId: b.deviceId, parentRef: b.parentRef, deviceLabel: b.deviceLabel });
          return json(req, { token, role: 'admin', username: adminUser, name: 'Ashish Dhillon', dataKey: env.DATA_KEY_B64 });
        }

        const users = await loadJson(env.PORTAL_KV, 'users', {});
        const matchKey = Object.keys(users).find(k => k.toLowerCase() === username.toLowerCase());
        const u = matchKey ? users[matchKey] : null;
        if (!u) return json(req, { error: 'Incorrect username or password.' }, 401);

        const check = await hashPassword(password, fromB64(u.salt));
        if (!timingSafeEqual(check.hash, u.hash)) return json(req, { error: 'Incorrect username or password.' }, 401);

        if (u.status === 'pending') return json(req, { error: 'Your account is pending approval by Ashish Dhillon.' }, 403);
        if (u.status !== 'approved') return json(req, { error: 'Access revoked. Contact Ashish Dhillon.' }, 403);

        u.lastLogin = Date.now();
        u.lastDevice = b.deviceLabel || '';
        u.devices = Array.isArray(u.devices) ? u.devices : [];
        if (b.deviceId && !u.devices.includes(b.deviceId)) u.devices.push(b.deviceId);
        users[u.username] = u;
        await env.PORTAL_KV.put('users', JSON.stringify(users));
        await recordDeviceAndLog(env, { event: 'LOGIN', username: u.username, deviceId: b.deviceId, parentRef: b.parentRef, deviceLabel: b.deviceLabel });

        const token = await signToken({ u: u.username, role: 'faculty', exp: Date.now() + 7 * 86400 * 1000 }, env.TOKEN_SECRET);
        return json(req, { token, role: 'faculty', username: u.username, name: u.name, dataKey: env.DATA_KEY_B64 });
      }

      if (path === '/api/reset' && req.method === 'POST') {
        const b = await req.json();
        const token = String(b.token || '').trim();
        const newPassword = String(b.newPassword || '');
        if (!token || newPassword.length < 6) return json(req, { error: 'Valid reset link and 6+ char password required.' }, 400);

        const targetUser = await env.PORTAL_KV.get('reset:' + token);
        if (!targetUser) return json(req, { error: 'Reset link expired or already used. Ask Ashish for a new link.' }, 400);

        const users = await loadJson(env.PORTAL_KV, 'users', {});
        const u = users[targetUser];
        if (!u) return json(req, { error: 'Account not found.' }, 404);

        const hashed = await hashPassword(newPassword);
        u.salt = hashed.salt; u.hash = hashed.hash;
        users[targetUser] = u;
        await env.PORTAL_KV.put('users', JSON.stringify(users));
        await env.PORTAL_KV.delete('reset:' + token);
        await recordDeviceAndLog(env, { event: 'PASSWORD_RESET', username: targetUser, deviceId: '', parentRef: '', deviceLabel: '' });
        return json(req, { ok: true });
      }

      if (path.startsWith('/api/admin/')) {
        const auth = req.headers.get('Authorization') || '';
        const sess = await verifyToken(auth.replace(/^Bearer\s+/i, ''), env.TOKEN_SECRET);
        if (!sess || sess.role !== 'admin') return json(req, { error: 'Admin access required.' }, 403);

        if (path === '/api/admin/overview' && req.method === 'GET') {
          const usersObj = await loadJson(env.PORTAL_KV, 'users', {});
          const users = Object.values(usersObj).map(({ salt, hash, ...safe }) => safe);
          const devices = await loadJson(env.PORTAL_KV, 'devices', {});
          const logs = await loadJson(env.PORTAL_KV, 'logs', []);
          return json(req, { users, devices, logs });
        }

        if (path === '/api/admin/approve' && req.method === 'POST') {
          const { username } = await req.json();
          const users = await loadJson(env.PORTAL_KV, 'users', {});
          if (!users[username]) return json(req, { error: 'User not found.' }, 404);
          users[username].status = 'approved';
          await env.PORTAL_KV.put('users', JSON.stringify(users));
          await recordDeviceAndLog(env, { event: 'APPROVED', username, deviceId: '', parentRef: '', deviceLabel: 'By Admin' });
          return json(req, { ok: true });
        }

        if (path === '/api/admin/revoke' && req.method === 'POST') {
          const { username } = await req.json();
          const users = await loadJson(env.PORTAL_KV, 'users', {});
          if (!users[username]) return json(req, { error: 'User not found.' }, 404);
          users[username].status = 'revoked';
          await env.PORTAL_KV.put('users', JSON.stringify(users));
          await recordDeviceAndLog(env, { event: 'REVOKED', username, deviceId: '', parentRef: '', deviceLabel: 'By Admin' });
          return json(req, { ok: true });
        }

        if (path === '/api/admin/reset-link' && req.method === 'POST') {
          const { username } = await req.json();
          const users = await loadJson(env.PORTAL_KV, 'users', {});
          if (!users[username]) return json(req, { error: 'User not found.' }, 404);
          const token = toUrlToken(crypto.getRandomValues(new Uint8Array(24)));
          await env.PORTAL_KV.put('reset:' + token, username, { expirationTtl: 86400 });
          await recordDeviceAndLog(env, { event: 'RESET_LINK', username, deviceId: '', parentRef: '', deviceLabel: '24h link' });
          return json(req, { ok: true, token });
        }

        if (path === '/api/admin/clear' && req.method === 'POST') {
          const b = await req.json().catch(() => ({}));
          await env.PORTAL_KV.put('devices', JSON.stringify({}));
          await env.PORTAL_KV.put('logs', JSON.stringify([]));
          if (b.includeUsers) await env.PORTAL_KV.put('users', JSON.stringify({}));
          return json(req, { ok: true });
        }
      }

      return json(req, { error: 'Not found' }, 404);
    } catch (err) {
      return json(req, { error: 'Server error' }, 500);
    }
  }
};
