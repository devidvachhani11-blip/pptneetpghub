// PPTNEETPGHUB — private file gateway (Cloudflare Worker + R2)
//
//   GET    /api/file?key=...      members + admin: stream a private file
//   PUT    /api/upload?subject=&name=   admin only: upload a file, returns { key }
//   DELETE /api/file?key=...      admin only: delete a file
//   POST   /api/notify-payment    signed-in student: tell the admin on Telegram about a new payment
//
// Every call needs:  Authorization: Bearer <Firebase ID token>
// Members are verified by asking Firestore with the member's own token, so
// your Firestore security rules stay the single source of truth.

const JWK_URL = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const MAX_UPLOAD_BYTES = 90 * 1024 * 1024; // 90 MB
const MIME = {
  pdf: 'application/pdf',
  apkg: 'application/octet-stream',
  zip: 'application/zip',
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  webp: 'image/webp'
};

// Internal data kept in the same bucket. Only the admin can read these.
const RESERVED_PREFIXES = ['backups/', 'system/', 'tg-invites/', 'announce-queue/', 'gt-sessions/'];

class HttpError extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
  });
}

// ---------- Firebase ID token verification ----------
let jwkCache = { keys: null, exp: 0 };

async function getSigningKeys() {
  if (jwkCache.keys && Date.now() < jwkCache.exp) return jwkCache.keys;
  const res = await fetch(JWK_URL);
  if (!res.ok) throw new HttpError(503, 'Could not load signing keys');
  const data = await res.json();
  const m = /max-age=(\d+)/.exec(res.headers.get('cache-control') || '');
  jwkCache = { keys: data.keys, exp: Date.now() + (m ? Number(m[1]) * 1000 : 3600 * 1000) };
  return data.keys;
}

function b64urlToBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function verifyIdToken(token, env) {
  const parts = token.split('.');
  if (parts.length !== 3) throw new HttpError(401, 'Invalid token');
  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[1])));
  } catch (e) {
    throw new HttpError(401, 'Invalid token');
  }
  if (header.alg !== 'RS256' || !header.kid) throw new HttpError(401, 'Invalid token');

  const keys = await getSigningKeys();
  const jwk = keys.find(k => k.kid === header.kid);
  if (!jwk) throw new HttpError(401, 'Unknown signing key');

  const key = await crypto.subtle.importKey(
    'jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']
  );
  const valid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5', key, b64urlToBytes(parts[2]),
    new TextEncoder().encode(parts[0] + '.' + parts[1])
  );
  if (!valid) throw new HttpError(401, 'Bad token signature');

  const now = Math.floor(Date.now() / 1000);
  if (payload.aud !== env.PROJECT_ID) throw new HttpError(401, 'Wrong project');
  if (payload.iss !== 'https://securetoken.google.com/' + env.PROJECT_ID) throw new HttpError(401, 'Wrong issuer');
  if (!payload.exp || payload.exp < now) throw new HttpError(401, 'Session expired. Sign in again.');
  if (payload.iat && payload.iat > now + 300) throw new HttpError(401, 'Invalid token time');
  if (!payload.sub) throw new HttpError(401, 'Invalid token');
  if (!payload.email || payload.email_verified !== true) throw new HttpError(403, 'Verified email required');
  return payload;
}

async function requireUser(request, env) {
  const auth = request.headers.get('Authorization') || '';
  const m = /^Bearer\s+(.+)$/i.exec(auth);
  if (!m) throw new HttpError(401, 'Sign in required');
  const token = m[1];
  const payload = await verifyIdToken(token, env);
  const email = payload.email.toLowerCase();
  return { token, email, isAdmin: email === env.ADMIN_EMAIL.toLowerCase() };
}

// ---------- Membership (asks Firestore using the member's own token) ----------
const memberCache = new Map(); // email -> time until which "active" is trusted (positive results only)
const deviceCache = new Map(); // email|device -> time until which "registered" is trusted

const fsDoc = (env, path, user) => fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID +
  '/databases/(default)/documents/' + path, { headers: { Authorization: 'Bearer ' + user.token } });

// 'active' | 'expired' | 'none'. A member with no end date never expires.
async function memberStatus(user, env) {
  const hit = memberCache.get(user.email);
  if (hit && hit > Date.now()) return 'active';
  const res = await fsDoc(env, 'members/' + encodeURIComponent(user.email), user);
  if (res.status !== 200) return 'none';
  const f = ((await res.json()).fields) || {};
  const end = f.expiresAt && f.expiresAt.timestampValue ? Date.parse(f.expiresAt.timestampValue) : 0;
  if (end && end <= Date.now()) return 'expired';
  memberCache.set(user.email, Date.now() + 60 * 1000); // changes take effect within a minute
  return 'active';
}

// Each member may use a limited number of registered devices. The site registers a device on sign-in.
async function deviceAllowed(user, deviceId, env) {
  if (!/^[A-Za-z0-9-]{16,64}$/.test(deviceId || '')) return false;
  const key = user.email + '|' + deviceId;
  const hit = deviceCache.get(key);
  if (hit && hit > Date.now()) return true;
  const res = await fsDoc(env, 'devices/' + encodeURIComponent(user.email), user);
  if (res.status !== 200) return false;
  const f = ((await res.json()).fields) || {};
  const list = (f.list && f.list.arrayValue && f.list.arrayValue.values) || [];
  const ok = list.some(v => v.mapValue && v.mapValue.fields && v.mapValue.fields.id && v.mapValue.fields.id.stringValue === deviceId);
  if (ok) deviceCache.set(key, Date.now() + 60 * 1000);
  return ok;
}

// ---------- Helpers ----------
function cleanKey(raw) {
  const key = (raw || '').trim();
  if (!/^[a-z0-9][a-z0-9/_.-]{2,200}$/.test(key) || key.includes('..') || key.includes('//')) {
    throw new HttpError(400, 'Invalid file key');
  }
  return key;
}

function slug(s, fallback) {
  const out = String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);
  return out || fallback;
}

function randomId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(5)))
    .map(b => b.toString(16).padStart(2, '0')).join('');
}

// ---------- Routes ----------
async function handleGet(request, env, url) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) {
    const st = await memberStatus(user, env);
    if (st === 'expired') throw new HttpError(403, 'Your membership has ended. Renew to continue.', 'expired');
    if (st !== 'active') throw new HttpError(403, 'Premium members only', 'members');
    if (!(await deviceAllowed(user, request.headers.get('X-Device-Id'), env))) throw new HttpError(403, 'This device is not registered for your account.', 'device');
  }

  const key = cleanKey(url.searchParams.get('key'));
  if (!user.isAdmin && (RESERVED_PREFIXES.some(p => key.indexOf(p) === 0) || !MIME[key.split('.').pop()])) throw new HttpError(404, 'File not found');
  const obj = await env.FILES.get(key);
  if (!obj) throw new HttpError(404, 'File not found');

  const headers = new Headers();
  if (typeof obj.writeHttpMetadata === 'function') obj.writeHttpMetadata(headers);
  const ext = key.split('.').pop();
  if (!headers.get('Content-Type')) headers.set('Content-Type', MIME[ext] || 'application/octet-stream');
  headers.set('Cache-Control', 'private, no-store');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Content-Security-Policy', 'sandbox');
  headers.set('Content-Disposition', 'attachment');
  return new Response(obj.body, { headers });
}

// Free PDFs: any signed-in user may read files under free-pdf/ only (premium files stay members-only)
async function handleFreeFile(request, env, url) {
  const user = await requireUser(request, env);
  const key = cleanKey(url.searchParams.get('key'));
  if (key.indexOf('free-pdf/') !== 0 || key.split('.').pop() !== 'pdf') throw new HttpError(404, 'File not found');
  const obj = await env.FILES.get(key);
  if (!obj) throw new HttpError(404, 'File not found');
  const headers = new Headers();
  headers.set('Content-Type', 'application/pdf');
  headers.set('Cache-Control', 'private, no-store');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Content-Security-Policy', 'sandbox');
  headers.set('Content-Disposition', 'attachment');
  return new Response(obj.body, { headers });
}

// ---------- Free flashcards: signed-in users may read only the 2 cards per series the site lists in Firestore sample/freecards ----------
const freeCardsCache = { at: 0, keys: new Set() };
async function freeCardKeys(env) {
  if (Date.now() - freeCardsCache.at < 60 * 1000) return freeCardsCache.keys;
  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/sample/freecards');
  const keys = new Set();
  if (res.status === 200) {
    const f = ((await res.json()).fields) || {};
    const ser = (f.series && f.series.arrayValue && f.series.arrayValue.values) || [];
    ser.forEach(v => {
      const m = (v.mapValue && v.mapValue.fields) || {};
      const cs = (m.cards && m.cards.arrayValue && m.cards.arrayValue.values) || [];
      cs.slice(0, 2).forEach(c => { const cf = (c.mapValue && c.mapValue.fields) || {}; if (cf.key && cf.key.stringValue) keys.add(cf.key.stringValue); });
    });
  } else if (res.status !== 404) throw new HttpError(502, 'Could not read the free cards');
  freeCardsCache.at = Date.now(); freeCardsCache.keys = keys;
  return keys;
}
// ---------- Guest cards (app, no sign-in): the first free card of the 10 newest series ----------
// Same public list as the free cards (sample/freecards). A new series pushes the oldest one out of the 10.
const guestCardsCache = { at: 0, keys: new Set() };
async function guestCardKeys(env) {
  if (Date.now() - guestCardsCache.at < 60 * 1000) return guestCardsCache.keys;
  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/sample/freecards');
  const keys = new Set();
  if (res.status === 200) {
    const f = ((await res.json()).fields) || {};
    const ser = ((f.series && f.series.arrayValue && f.series.arrayValue.values) || []).map((v, i) => {
      const m = (v.mapValue && v.mapValue.fields) || {};
      const at = m.at ? Number(m.at.integerValue || m.at.doubleValue || 0) : 0;
      const cs = (m.cards && m.cards.arrayValue && m.cards.arrayValue.values) || [];
      const c0 = cs.length ? ((cs[0].mapValue && cs[0].mapValue.fields) || {}) : {};
      return { at: at, i: i, key: (c0.key && c0.key.stringValue) || '' };
    }).filter(x => x.key);
    ser.sort((a, b) => (b.at - a.at) || (a.i - b.i));
    ser.slice(0, 10).forEach(x => keys.add(x.key));
  } else if (res.status !== 404) throw new HttpError(502, 'Could not read the free cards');
  guestCardsCache.at = Date.now(); guestCardsCache.keys = keys;
  return keys;
}
async function handleGuestCard(env, url) {
  const key = cleanKey(url.searchParams.get('key'));
  const ext = key.split('.').pop().toLowerCase();
  if (RESERVED_PREFIXES.some(p => key.indexOf(p) === 0) || ['png', 'jpg', 'jpeg', 'webp'].indexOf(ext) === -1) throw new HttpError(404, 'File not found');
  if (!(await guestCardKeys(env)).has(key)) throw new HttpError(404, 'File not found');
  const obj = await env.FILES.get(key);
  if (!obj) throw new HttpError(404, 'File not found');
  return new Response(obj.body, { headers: { 'Content-Type': MIME[ext], 'Cache-Control': 'public, max-age=300', 'X-Content-Type-Options': 'nosniff' } });
}
async function handleFreeCard(request, env, url) {
  await requireUser(request, env);
  const key = cleanKey(url.searchParams.get('key'));
  const ext = key.split('.').pop().toLowerCase();
  if (RESERVED_PREFIXES.some(p => key.indexOf(p) === 0) || ['png', 'jpg', 'jpeg', 'webp'].indexOf(ext) === -1) throw new HttpError(404, 'File not found');
  if (!(await freeCardKeys(env)).has(key)) throw new HttpError(404, 'File not found');
  const obj = await env.FILES.get(key);
  if (!obj) throw new HttpError(404, 'File not found');
  return new Response(obj.body, { headers: { 'Content-Type': MIME[ext], 'Cache-Control': 'private, max-age=300', 'X-Content-Type-Options': 'nosniff' } });
}

// ---------- Free Anki starter deck: signed-in users download; only admin can replace the file ----------
const DECK_KEY = 'free-deck/starter.apkg';
async function handleFreeDeck(request, env) {
  const user = await requireUser(request, env);
  if (request.method === 'PUT') {
    if (!user.isAdmin) throw new HttpError(403, 'Admin only');
    const size = parseInt(request.headers.get('Content-Length') || '0', 10);
    if (!size) throw new HttpError(411, 'Empty or unknown file size');
    if (size > 20 * 1024 * 1024) throw new HttpError(413, 'Deck is larger than 20 MB');
    if (!request.body) throw new HttpError(400, 'No file received');
    await env.FILES.put(DECK_KEY, request.body, { httpMetadata: { contentType: 'application/octet-stream' } });
    return json({ ok: true });
  }
  const obj = await env.FILES.get(DECK_KEY);
  if (!obj) throw new HttpError(404, 'The deck is not available yet');
  const headers = new Headers();
  headers.set('Content-Type', 'application/octet-stream');
  headers.set('Content-Disposition', 'attachment; filename="NEET-PG-2027-Free-Anki-Starter-Deck-PPTNEETPGHUB.apkg"');
  headers.set('Cache-Control', 'private, no-store');
  headers.set('X-Content-Type-Options', 'nosniff');
  return new Response(obj.body, { headers });
}

async function handleUpload(request, env, url) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only');

  const name = url.searchParams.get('name') || '';
  const dot = name.lastIndexOf('.');
  const ext = dot > -1 ? name.slice(dot + 1).toLowerCase() : '';
  if (!MIME[ext]) throw new HttpError(400, 'Allowed files: ' + Object.keys(MIME).join(', '));

  const size = parseInt(request.headers.get('Content-Length') || '0', 10);
  if (!size) throw new HttpError(411, 'Empty or unknown file size');
  if (size > MAX_UPLOAD_BYTES) throw new HttpError(413, 'File is larger than 90 MB');
  if (!request.body) throw new HttpError(400, 'No file received');

  const folder = slug(url.searchParams.get('subject'), 'misc');
  const base = slug(name.slice(0, dot > -1 ? dot : name.length), 'file');
  const key = folder + '/' + base + '-' + randomId() + '.' + ext;

  await env.FILES.put(key, request.body, { httpMetadata: { contentType: MIME[ext] } });
  return json({ key });
}

// ---------- Telegram alert for a new payment ----------
// Needs two secrets in Cloudflare: TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID. Without them the site works as before.
const notifiedUtr = new Map();   // utr -> time, so one payment alerts once
const lastNotify = new Map();    // email -> time, so nobody can flood the admin

function trimMap(m, max) { if (m.size > max) { const first = m.keys().next().value; m.delete(first); } }

async function handleNotify(request, env, url) {
  const user = await requireUser(request, env);
  let body = null;
  try { body = await request.json(); } catch (e) { throw new HttpError(400, 'Bad request'); }
  const utr = String((body && body.utr) || '');
  if (!/^[0-9]{12}$/.test(utr)) throw new HttpError(400, 'Invalid UTR');
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return json({ ok: false, reason: 'not configured' });
  if (notifiedUtr.has(utr)) return json({ ok: true, duplicate: true });
  const last = lastNotify.get(user.email);
  if (last && Date.now() - last < 15000) throw new HttpError(429, 'Please wait a moment');

  // Read the payment with the student's own token: Firestore rules only let them read their own
  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID +
    '/databases/(default)/documents/payments/' + utr, { headers: { Authorization: 'Bearer ' + user.token } });
  if (res.status !== 200) throw new HttpError(404, 'Payment not found');
  const f = (await res.json()).fields || {};
  const val = (k) => { const v = f[k]; return v ? (v.stringValue !== undefined ? v.stringValue : v.integerValue !== undefined ? v.integerValue : v.doubleValue !== undefined ? v.doubleValue : '') : ''; };
  if (String(val('email')).toLowerCase() !== user.email || String(val('status')) !== 'pending') throw new HttpError(403, 'Not allowed');

  const text = 'New payment to check\n\n' +
    'Amount: Rs ' + val('amount') + '\n' +
    'UTR: ' + utr + '\n' +
    'Name: ' + (val('name') || '-') + '\n' +
    'Email: ' + user.email + '\n\n' +
    'Match the UTR in your UPI app, then approve it in the admin panel.';
  notifiedUtr.set(utr, Date.now()); trimMap(notifiedUtr, 500);
  lastNotify.set(user.email, Date.now()); trimMap(lastNotify, 500);
  const tg = await fetch('https://api.telegram.org/bot' + env.TELEGRAM_BOT_TOKEN + '/sendMessage', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: env.TELEGRAM_CHAT_ID, text, disable_web_page_preview: true,
      reply_markup: { inline_keyboard: [[{ text: 'Open admin panel', url: url.origin + '/admin.html' }]] }
    })
  });
  if (!tg.ok) { notifiedUtr.delete(utr); console.error('Telegram alert failed', tg.status); throw new HttpError(502, 'Could not send the alert'); }
  return json({ ok: true });
}

async function handleDelete(request, env, url) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only');
  const key = cleanKey(url.searchParams.get('key'));
  await env.FILES.delete(key);
  return json({ deleted: key });
}


// ---------- Public news and counselling pages ----------
// Rendered here on the server, so search engines get real HTML. The content comes from the
// "news" collection in Firestore (anyone may read published items, only the admin may write).
const NEWS_CATEGORIES = ['Government', 'NBEMS', 'INICET', 'Seat matrix', 'Exam notice', 'Other'];
const COUNSELLING_CATEGORIES = ['Central (MCC)', 'State counselling', 'Seat matrix', 'Dates and rounds', 'Documents', 'Other'];
const LEGACY_COUNSELLING_CATS = ['MCC', 'State counselling', 'Seat matrix'];   // items saved before the Counselling section existed
const TIP_CATEGORIES = ['Study plan', 'Revision', 'Mock tests and PYQs', 'Subject tips', 'Exam day', 'Motivation', 'Ranker Vault', '5-min Ward Revision'];
const FRESH_SECONDS = 120;

function h(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
// ---------- Coming soon mode ----------
// COMING_SOON = "1" (in wrangler.toml) hides the home page and every page except News, Counselling and Study tips.
// Nothing is deleted. Set it to "0" to show the whole website again.
const isOn = (v) => /^(1|true|on|yes)$/i.test(String(v || '').trim());
function siteOf(env, url) {
  const s = new String(String(env.SITE_URL || url.origin).replace(/\/$/, ''));
  s.soon = isOn(env.COMING_SOON);
  return s;
}
const PREVIEW_COOKIE = 'ppt_preview';
async function previewHash(key) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(key) + '|ppt-preview'));
  return Array.from(new Uint8Array(d)).map(b => b.toString(16).padStart(2, '0')).join('');
}
function sameText(a, b) { a = String(a); b = String(b); let r = a.length ^ b.length; for (let i = 0; i < Math.max(a.length, b.length); i++) r |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0); return r === 0; }
// Visiting /?preview=YOUR_KEY lets you (only) see the real website while Coming soon is on. /?preview=off ends it.
async function previewParam(env, url) {
  if (!url.searchParams.has('preview')) return null;
  const v = url.searchParams.get('preview') || '';
  const headers = new Headers({ Location: url.origin + '/', 'Cache-Control': 'no-store' });
  if (v === 'off') headers.append('Set-Cookie', PREVIEW_COOKIE + '=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax');
  else if (env.PREVIEW_KEY && String(env.PREVIEW_KEY).length >= 6 && sameText(v, env.PREVIEW_KEY)) headers.append('Set-Cookie', PREVIEW_COOKIE + '=' + await previewHash(env.PREVIEW_KEY) + '; Path=/; Max-Age=43200; HttpOnly; Secure; SameSite=Lax');
  return new Response(null, { status: 302, headers });
}
async function hasPreview(request, env) {
  if (!env.PREVIEW_KEY || String(env.PREVIEW_KEY).length < 6) return false;
  const m = new RegExp('(?:^|;\\s*)' + PREVIEW_COOKIE + '=([a-f0-9]{64})').exec(request.headers.get('Cookie') || '');
  return !!m && sameText(m[1], await previewHash(env.PREVIEW_KEY));
}
// Cloudflare Web Analytics (free, no cookies). Counts page views on the public pages.
const CF_BEACON = '<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon=\'{"token": "362cf34ae1ca4d419ca60743b0ca099f"}\'></script>';

function soonPage(env, url) {
  const site = String(siteOf(env, url));
  const css = '*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:Poppins,system-ui,sans-serif;color:#fff;background:radial-gradient(800px 460px at 88% -5%,rgba(212,175,85,.22),transparent 62%),radial-gradient(700px 520px at -5% 105%,rgba(15,143,131,.30),transparent 60%),#0A1830;display:flex;align-items:center;justify-content:center;padding:28px 20px}' +
    '.box{max-width:520px;width:100%;text-align:center}.lg{display:block;margin:0 auto;width:150px;height:150px;border-radius:50%;box-shadow:0 0 0 2px rgba(212,175,85,.6),0 14px 40px rgba(0,0,0,.4)}' +
    '.tag{display:inline-block;margin:22px 0 10px;background:#D4AF55;color:#0A1830;font-weight:800;font-size:12px;letter-spacing:1.4px;padding:6px 14px;border-radius:8px}' +
    'h1{margin:6px 0 8px;font-size:40px;line-height:1.1;font-weight:800}h1 span{color:#D4AF55}p{margin:0 auto 22px;max-width:420px;color:#C9D3E6;font-size:15.5px;line-height:1.6}' +
    '.row{display:flex;flex-direction:column;gap:10px;margin:0 auto;max-width:340px}.b{display:block;padding:14px 18px;border-radius:14px;font-weight:700;font-size:15px;text-decoration:none;text-align:center}' +
    '.g{background:linear-gradient(135deg,#C9A24B,#EACF85);color:#0A1830}.o{border:1.5px solid rgba(255,255,255,.35);color:#fff}.f{margin-top:28px;font-size:12.5px;letter-spacing:1.6px;text-transform:uppercase;color:#D4AF55;font-weight:700}';
  const html = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>PPTNEETPGHUB Premium | Coming soon</title><meta name="description" content="PPTNEETPGHUB Premium for NEET PG and INICET is coming soon. Read the latest news and counselling updates meanwhile.">' +
    '<meta name="robots" content="noindex,follow"><link rel="canonical" href="' + h(site) + '/"><meta name="theme-color" content="#0A1830">' +
    '<meta property="og:title" content="PPTNEETPGHUB Premium | Coming soon"><meta property="og:image" content="' + h(site) + '/icon-512.png">' +
    '<link rel="icon" href="/icon-192.png"><link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Poppins:wght@400;500;600;700;800&display=swap" rel="stylesheet">' +
    '<style>' + css + '</style>' + CF_BEACON + '</head><body><main class="box"><img class="lg" src="/logo-360.webp" width="150" height="150" alt="PPTNEETPGHUB Premium">' +
    '<div class="tag">NEET PG &middot; INICET</div><h1>Coming <span>soon</span></h1>' +
    '<p>Notes, tests and revision tools are getting ready. Until then, read the latest news and counselling updates.</p>' +
    '<div class="row"><a class="b g" href="/news">Latest news</a><a class="b o" href="/study-tips">Study tips</a><a class="b o" href="/counselling">Counselling updates</a><a class="b o" href="mailto:neetpghub111@gmail.com">Email us</a></div>' +
    '<div class="f">Pray. Patience. Trust.</div></main></body></html>';
  return new Response(html, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin' } });
}
// In Coming soon mode: the home page shows the Coming soon page; the other hidden pages send visitors back to it.
function soonRoute(request, env, url) {
  const p = url.pathname;
  if (p === '/' || p === '/index.html') return soonPage(env, url);
  if (POLICIES[p]) return new Response(null, { status: 302, headers: { Location: url.origin + '/', 'Cache-Control': 'no-store' } });
  return null;
}

function fsEq(field, value) {
  return { fieldFilter: { field: { fieldPath: field }, op: 'EQUAL', value: typeof value === 'boolean' ? { booleanValue: value } : { stringValue: value } } };
}
function parseRankerVideos(fv, legacy) {
  const out = [];
  const vals = (fv && fv.arrayValue && fv.arrayValue.values) || [];
  vals.forEach(v => {
    const m = (v.mapValue && v.mapValue.fields) || {};
    const g = (k) => (m[k] && m[k].stringValue) || '';
    const url = g('url');
    if (url && ytInfo(url)) out.push({ url, type: g('type') === 'short' ? 'short' : g('type') === 'long' ? 'long' : '', label: g('label').slice(0, 60) });
  });
  if (!out.length && legacy && ytInfo(legacy)) out.push({ url: legacy, type: '', label: '' });
  return out.slice(0, 15);
}
function rvCount(n) { return (n.rankerVideos || []).filter(v => { const y = ytInfo(v.url); return y && y.video; }).length; }
function decodeNews(doc) {
  const f = doc.fields || {};
  const s = (k) => (f[k] && f[k].stringValue !== undefined ? f[k].stringValue : '');
  const t = (k) => (f[k] && f[k].timestampValue ? f[k].timestampValue : '');
  const date = s('date');
  const n = {
    id: doc.name.split('/').pop(), title: s('title'), slug: s('slug'), type: s('type') || 'update',
    category: s('category') || 'Other', summary: s('summary'), body: s('body'),
    sourceUrl: s('sourceUrl'), sourceName: s('sourceName'), date,
    pinned: !!(f.pinned && f.pinned.booleanValue),
    rankerName: s('rankerName'), rankerRank: s('rankerRank'), rankerYear: s('rankerYear'), rankerInsta: s('rankerInsta'), rankerYoutube: s('rankerYoutube'), faq: s('faq'), mcq: s('mcq'), previews: s('previews'),
    updatedAt: t('updatedAt') || t('createdAt') || (date ? date + 'T00:00:00Z' : '')
  };
  // A ranker can have up to 15 YouTube links (newest first). Old items with one link keep working.
  n.rankerVideos = parseRankerVideos(f.rankerVideos, n.rankerYoutube);
  const pv = n.rankerVideos.find(v => { const y = ytInfo(v.url); return y && y.video; }) || n.rankerVideos[0];
  n.rankerYoutube = pv ? pv.url : n.rankerYoutube;
  // Which page it belongs to: news, counselling or tips. Older items without the field are sorted by their type and category.
  const raw = s('section');
  if (n.type === 'tip' || raw === 'tips') n.section = 'tips';
  else if (raw === 'drops') n.section = 'drops';
  else if (raw === 'news' || raw === 'counselling') n.section = raw;
  else if (n.slug === 'counselling') n.section = 'counselling';
  else if (n.type === 'guide') n.section = 'news';
  else n.section = LEGACY_COUNSELLING_CATS.indexOf(n.category) > -1 ? 'counselling' : 'news';
  if (n.section === 'counselling' && n.category === 'MCC') n.category = 'Central (MCC)';
  return n;
}
async function fsNews(env, filters) {
  const body = { structuredQuery: { from: [{ collectionId: 'news' }], where: filters.length === 1 ? filters[0] : { compositeFilter: { op: 'AND', filters } }, limit: 300 } };
  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents:runQuery', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
  });
  if (!res.ok) throw new Error('Firestore ' + res.status);
  return (await res.json()).filter(r => r.document).map(r => decodeNews(r.document));
}
function sortNews(list) {
  return list.slice().sort((a, b) => (b.date || '').localeCompare(a.date || '') || (b.updatedAt || '').localeCompare(a.updatedAt || ''));
}
const allPublished = (env) => fsNews(env, [fsEq('published', true)]).then(sortNews);

// Fresh for two minutes, and an older copy is kept as a fallback if Firestore is down
// Bump CACHE_V after changing page layout so the edge cache drops older copies at once
const CACHE_V = '20261207b';
async function cachedPage(request, ttl, produce) {
  if (request.__preview) return await produce();
  const cache = caches.default;
  const key = new Request(new URL(request.url).href + (request.url.includes('?') ? '&' : '?') + 'cv=' + CACHE_V, { method: 'GET' });
  const hit = await cache.match(key);
  const shortLived = (r, secs) => { const o = new Response(r.body, r); o.headers.set('Cache-Control', 'public, max-age=' + secs); return o; };
  if (hit && (Date.now() - Number(hit.headers.get('x-cached-at') || 0)) / 1000 < ttl) return shortLived(hit, ttl);
  try {
    const res = await produce();
    if (res.status !== 200) return res;
    const text = await res.text();
    const headers = new Headers(res.headers);
    headers.set('x-cached-at', String(Date.now()));
    headers.set('Cache-Control', 'public, max-age=86400');
    await cache.put(key, new Response(text, { status: 200, headers }));
    const out = new Headers(res.headers);
    out.set('Cache-Control', 'public, max-age=' + ttl);
    return new Response(text, { status: 200, headers: out });
  } catch (e) {
    if (hit) return shortLived(hit, 60);
    throw e;
  }
}

// Body text: "## Heading", "- bullet", blank line between paragraphs, **bold**, [text](https://link)
function inlineFmt(raw) {
  let t = h(raw);
  t = t.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, (m, label, href) => '<a href="' + href + '" target="_blank" rel="noopener">' + label + '</a>');
  return t.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
}
function renderBody(text) {
  // Line-based: headings, bullets and paragraphs work even without blank lines between them.
  const out = []; let ul = [], para = [];
  const flushUl = () => { if (ul.length) { out.push('<ul>' + ul.map(l => '<li>' + inlineFmt(l) + '</li>').join('') + '</ul>'); ul = []; } };
  const flushP = () => { if (para.length) { out.push('<p>' + para.map(inlineFmt).join('<br>') + '</p>'); para = []; } };
  String(text || '').replace(/\r/g, '').split('\n').forEach(raw => {
    const l = raw.trim();
    if (!l) { flushUl(); flushP(); return; }
    if (/^##\s+/.test(l)) { flushUl(); flushP(); out.push('<h2>' + inlineFmt(l.replace(/^##\s+/, '')) + '</h2>'); return; }
    if (/^[-*] /.test(l)) { flushP(); ul.push(l.slice(2)); return; }
    flushUl(); para.push(l);
  });
  flushUl(); flushP();
  return out.join('\n');
}
function niceDate(d) {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(d || '');
  if (!m) return '';
  return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])).toLocaleDateString('en-IN', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
}
const clip = (s, n) => (String(s).length > n ? String(s).slice(0, n - 1).trimEnd() + '…' : String(s));

const NEWS_CSS = `*{box-sizing:border-box}body{margin:0;font-family:'Poppins',system-ui,sans-serif;background:#FBF8F1;color:#141A22;-webkit-font-smoothing:antialiased;line-height:1.6}
a{color:#0F8F83}header.top{background:#0A1830;position:sticky;top:0;z-index:5}header.top .in{max-width:1000px;margin:0 auto;padding:12px 18px;display:flex;align-items:center;justify-content:space-between;gap:10px}
.brand{font-weight:800;color:#fff;text-decoration:none;font-size:16px;display:inline-flex;align-items:center}.brand i{font-style:normal;color:#D4AF55;margin:0 4px}
nav.m{display:flex;gap:18px;align-items:center}nav.m a{color:#B4C0D6;text-decoration:none;font-size:14px;font-weight:500}nav.m a:hover{color:#fff}
.btn{display:inline-block;background:linear-gradient(135deg,#C9A24B,#EACF85);color:#0A1830!important;font-weight:700;text-decoration:none;border-radius:20px;padding:8px 16px;font-size:13px}
main{max-width:760px;margin:0 auto;padding:26px 18px 70px}.crumbs{font-size:12.5px;color:#6E7A8A;margin-bottom:14px}.crumbs a{color:#6E7A8A}
h1{font-size:clamp(26px,5vw,36px);line-height:1.18;color:#0A1830;margin:6px 0 10px;letter-spacing:-.3px}h2{font-size:20px;color:#0A1830;margin:26px 0 6px}
.pill{display:inline-block;background:#E8EEF9;color:#27508F;font-size:12px;font-weight:700;border-radius:10px;padding:3px 10px;margin-right:6px}.pill.g{background:#FFF8E8;color:#8A6A1A}.pill.t{background:#DDF3EF;color:#0B6F66}
.meta{font-size:13px;color:#6E7A8A}.lead{font-size:16.5px;color:#3B4656;margin:10px 0 4px}.body p,.body li{font-size:16px}.body ul{padding-left:22px}
.body h2{margin-top:24px}.body p,.body li{line-height:1.65}.src{background:#fff;border:1px solid #E3DCC8;border-left:4px solid #0F8F83;border-radius:12px;padding:12px 14px;margin:22px 0;font-size:14px}
.cta{background:#0A1830;color:#fff;border-radius:18px;padding:22px;margin:30px 0;text-align:center}.cta b{display:block;font-size:19px;margin-bottom:6px}.cta p{color:#A9B6CE;margin:0 0 14px;font-size:14px}
.item{display:block;background:#fff;border:1px solid #E3DCC8;border-radius:14px;padding:14px 16px;margin-bottom:10px;text-decoration:none;color:inherit}.item:hover{border-color:#0F8F83}
.item b{display:block;color:#0A1830;font-size:16px;margin:6px 0 2px}.item span.s{font-size:14px;color:#4B5766}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:14px 0 18px}.chips a{background:#fff;border:1.5px solid #E3DCC8;color:#4B5766;text-decoration:none;border-radius:20px;padding:6px 13px;font-size:13px;font-weight:600}.chips a.on{background:#0A1830;color:#fff;border-color:#0A1830}
.note{font-size:12.5px;color:#6E7A8A;margin-top:26px}footer{background:#0A1830;color:#A9B6CE;text-align:center;padding:26px 16px;font-size:13px}footer a{color:#D4AF55;margin:0 8px;text-decoration:none}
details.menu{display:none;position:relative}details.menu summary{list-style:none;cursor:pointer;width:40px;height:36px;border:1.5px solid rgba(255,255,255,.3);border-radius:10px;display:grid;place-items:center;color:#fff}
details.menu summary::-webkit-details-marker{display:none}details.menu[open] summary{background:rgba(255,255,255,.12)}
details.menu .panel{position:absolute;right:0;top:calc(100% + 12px);width:min(84vw,270px);background:#0A1830;border:1px solid rgba(212,175,85,.55);border-radius:16px;padding:6px;box-shadow:0 16px 38px rgba(0,0,0,.4)}
details.menu .panel a{display:block;color:#E6EBF5;text-decoration:none;padding:13px 14px;border-radius:10px;font-size:15px;font-weight:500}details.menu .panel a:hover{background:rgba(255,255,255,.08)}
details.menu .panel hr{border:0;border-top:1px solid rgba(255,255,255,.12);margin:4px 6px}
@media(max-width:560px){nav.m a.hide{display:none}details.menu{display:block}.brand i,.brand .pr{display:none}nav.m{gap:10px}header.top .in{padding:12px 14px}}
.btn{white-space:nowrap;line-height:1.3}footer a{white-space:nowrap;display:inline-block;margin-bottom:4px}footer .legal{margin-top:6px}footer .legal a{font-size:12.5px;opacity:.9}.cta-row{display:flex;flex-wrap:wrap;gap:10px;justify-content:center}
@media(max-width:560px){header.top .btn{padding:8px 13px;font-size:12.5px}.cta-row{flex-direction:column;align-items:stretch}.cta-row .btn{display:block;text-align:center;padding:12px 16px;font-size:14px}}
/* long links, URLs and wide tables must never push the page sideways on a phone */html{overflow-x:hidden}body{overflow-wrap:anywhere}main,.body,.src,.item,.lead,.crumbs,.note,.cta{max-width:100%;min-width:0}.body a,.src a,.item,.crumbs,h1,h2,p,li{overflow-wrap:anywhere;word-break:break-word}.body img,main img{max-width:100%;height:auto}.body table,.body pre{display:block;max-width:100%;overflow-x:auto}
@media(max-width:350px){.brand{font-size:12.5px}.brand img{width:26px!important;height:26px!important;margin-right:6px!important}header.top .in{padding:10px 10px;gap:6px}header.top .btn{padding:7px 10px;font-size:12px}nav.m{gap:6px}details.menu summary{width:34px}}`;

function shell(site, o) {
  return soonify(site, shellFull(site, o));
}
function soonify(site, html) {
  if (!site.soon) return html;
  const drop = (s, x) => s.split(x).join('');      // every copy, not just the first
  let out = html;
  [ '<a class="hide" href="/calculators">Calculators</a>', '<a href="/calculators">Calculators</a>', '<a href="/sign">Signs</a>',
    '<a href="/#features">What you get</a>',
    '<a href="/#pricing">Pricing</a>',
    '<a href="/#faq">FAQ</a>',
    '<hr><a href="/" style="color:#D4AF55;font-weight:700">Member sign in</a>'
  ].forEach(x => { out = drop(out, x); });
  return out
    .replace(/<a class="btn" href="[^"]*">Go Premium<\/a>/g, '')
    .replace(/<div class="legal">.*?<\/div>/g, '')
    .replace(/<div class="cta"><b>Preparing for NEET PG\?<\/b>.*?<\/div>/g, '');
}
const GA_TAG = '<script async src="https://www.googletagmanager.com/gtag/js?id=G-0JCWHXMBWN"></script><script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}gtag("js",new Date());gtag("config","G-0JCWHXMBWN");</script>';
function shellFull(site, o) {
  const canonical = site + (o.path || '/');
  const ld = (o.ld || []).map(x => '<script type="application/ld+json">' + JSON.stringify(x).replace(/</g, '\\u003c') + '</script>').join('\n');
  return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' + GA_TAG +
    '<title>' + h(o.title) + '</title><meta name="description" content="' + h(o.desc) + '">' +
    '<link rel="canonical" href="' + h(canonical) + '">' +
    (o.noindex ? '<meta name="robots" content="noindex,follow">' : '<meta name="robots" content="index,follow,max-image-preview:large">') +
    '<meta property="og:type" content="' + (o.ogType || 'website') + '"><meta property="og:title" content="' + h(o.title) + '"><meta property="og:description" content="' + h(o.desc) + '"><meta property="og:url" content="' + h(canonical) + '"><meta property="og:site_name" content="PPTNEETPGHUB">' +
    '<meta name="twitter:card" content="summary"><meta name="theme-color" content="#0A1830">' +
    '<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Poppins:wght@400;500;600;700;800&display=swap" rel="stylesheet">' +
    '<style>' + NEWS_CSS + '</style>' + ld + CF_BEACON + '</head><body>' +
    '<header class="top"><div class="in"><a class="brand" href="/"><img src="/logo-96.webp" width="30" height="30" alt="" style="border-radius:50%;vertical-align:middle;margin-right:8px">PPTNEETPGHUB<i>&middot;</i><span class="pr">Premium</span></a><nav class="m"><a class="hide" href="/news">News</a><a class="hide" href="/study-tips">Study tips</a><a class="hide" href="/calculators">Calculators</a><a class="hide" href="/counselling">Counselling</a><a class="btn" href="/#join">Go Premium</a>' +
      '<details class="menu"><summary aria-label="Menu"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg></summary><div class="panel">' +
      '<a href="/">Home</a><a href="/#features">What you get</a><a href="/#pricing">Pricing</a><a href="/news">News</a><a href="/study-tips">Study tips</a><a href="/calculators">Calculators</a><a href="/counselling">Counselling</a><a href="/#faq">FAQ</a><hr><a href="/" style="color:#D4AF55;font-weight:700">Member sign in</a></div></details></nav></div></header>' +
    '<main>' + o.body + '</main>' +
    '<footer><div><a href="/">Home</a><a href="/drops">PDFs</a><a href="/news">News</a><a href="/study-tips">Study tips</a><a href="/calculators">Calculators</a><a href="/neet-pg-2027">NEET PG 2027</a><a href="/anki">Free Anki deck</a><a href="/inicet-2027">INI-CET 2027</a><a href="/sign">Signs</a><a href="/counselling">Counselling</a><a href="/#pricing">Pricing</a></div><div class="legal"><a href="/terms">Terms</a><a href="/privacy">Privacy</a><a href="/refund">Refunds</a></div><p>Summaries of official notices. Always confirm dates and rules on the official website before acting.</p></footer><script>document.addEventListener("click",function(e){var d=document.querySelector("details.menu");if(d&&d.open&&!d.contains(e.target))d.open=false;});</script></body></html>';
}
function ctaBox() {
  return '<div class="cta"><b>Preparing for NEET PG?</b><p>Notes, PYQs, flash cards and timed tests, released step by step.</p><a class="btn" href="/#join">Go Premium</a></div>';
}
function htmlResponse(html, status) {
  return new Response(html, { status: status || 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin' } });
}
function notFoundPage(site) {
  return htmlResponse(shell(site, { title: 'Page not found | PPTNEETPGHUB', desc: 'This page was not found.', path: '/news', noindex: true,
    body: '<h1>Page not found</h1><p class="lead">That update does not exist or is no longer published.</p><p><a href="/news">See all updates</a></p>' }), 404);
}
function pathOf(n) {
  if (n.section === 'drops') return '/drops/' + h(n.slug);
  if (n.section === 'tips') return '/study-tips/' + h(n.slug);
  if (n.section === 'counselling') return n.slug === 'counselling' ? '/counselling' : '/counselling/' + h(n.slug);
  return '/news/' + h(n.slug);
}
function itemCardBase(n) {
  return '<a class="item" href="' + pathOf(n) + '"><span class="pill' + (n.type === 'guide' ? ' g' : n.section === 'tips' ? ' t' : '') + '">' + h(n.type === 'guide' ? 'Guide' : n.category) + '</span><span class="meta">' + h(niceDate(n.date)) + '</span><b>' + h(n.title) + '</b><span class="s">' + h(clip(n.summary, 170)) + '</span></a>';
}
function itemCard(n) {
  let out = itemCardBase(n);
  const extra = n.category === '5-min Ward Revision' ? '<span class="pill">5 min</span>' : '';
  const by = n.rankerName ? '<span class="meta"> by ' + h(n.rankerName) + (n.rankerRank ? ' · ' + h(n.rankerRank) : '') + '</span>' : '';
  if (extra) out = out.replace('</span>', '</span>' + extra);
  if (by) out = out.replace('<b>', by + '<b>');
  return out;
}
function orgLd(site) { return { '@type': 'Organization', name: 'PPTNEETPGHUB', url: site }; }
function crumbLd(site, trail) {
  return { '@context': 'https://schema.org', '@type': 'BreadcrumbList', itemListElement: trail.map((t, i) => ({ '@type': 'ListItem', position: i + 1, name: t[0], item: site + t[1] })) };
}

async function newsListPage(env, url) {
  const site = siteOf(env, url);
  const cat = url.searchParams.get('c') || '';
  const all = await allPublished(env);
  const list = all.filter(n => n.section === 'news' && (!cat || n.category === cat));
  const pinned = list.filter(n => n.pinned && !cat), rest = list.filter(n => !(n.pinned && !cat));
  const chips = '<div class="chips"><a href="/news"' + (!cat ? ' class="on"' : '') + '>All</a>' +
    NEWS_CATEGORIES.map(c => '<a href="/news?c=' + encodeURIComponent(c) + '"' + (cat === c ? ' class="on"' : '') + '>' + h(c) + '</a>').join('') + '</div>';
  const body = '<div class="crumbs"><a href="/">Home</a> › News</div><h1>NEET PG and INICET news</h1>' +
    '<p class="lead">Government and exam notices, seat matrix and other NEET PG and INICET updates, summarised from official sources.</p>' +
    '<p class="meta">Looking for counselling dates and rounds? See <a href="/counselling">Counselling</a>.</p>' + chips +
    (list.length ? pinned.concat(rest).map(itemCard).join('') : '<p>No updates here yet. Check back soon.</p>') + ctaBox();
  return htmlResponse(shell(site, {
    title: 'NEET PG & INICET news and exam updates | PPTNEETPGHUB',
    desc: 'Latest NEET PG and INICET news: government and NBEMS notices, exam updates and seat matrix, with links to the official sources.',
    path: '/news', noindex: !!cat, body,
    ld: [crumbLd(site, [['Home', '/'], ['News', '/news']])]
  }));
}

async function articlePage(env, url, slug) {
  const site = siteOf(env, url);
  const rows = await fsNews(env, [fsEq('slug', slug), fsEq('published', true)]);
  const n = rows[0];
  if (!n) return notFoundPage(site);
  if (n.section !== 'news') return Response.redirect(site + pathOf(n), 301);
  const all = await allPublished(env);
  const related = all.filter(x => x.id !== n.id && x.section === 'news' && x.category === n.category).slice(0, 4);
  const path = '/news/' + n.slug;
  const updated = n.updatedAt ? n.updatedAt.slice(0, 10) : n.date;
  const body = '<div class="crumbs"><a href="/">Home</a> › <a href="/news">News</a> › ' + h(clip(n.title, 50)) + '</div>' +
    '<span class="pill' + (n.type === 'guide' ? ' g' : '') + '">' + h(n.type === 'guide' ? 'Guide' : n.category) + '</span>' +
    '<span class="meta">' + (n.date ? 'Date: ' + h(niceDate(n.date)) : '') + (updated && updated !== n.date ? ' · Last updated: ' + h(niceDate(updated)) : '') + '</span>' +
    '<h1>' + h(n.title) + '</h1><p class="lead">' + h(n.summary) + '</p><div class="body">' + renderBody(n.body) + '</div>' +
    (/^https?:\/\//.test(n.sourceUrl) ? '<div class="src"><b>Official source:</b> <a href="' + h(n.sourceUrl) + '" target="_blank" rel="noopener">' + h(n.sourceName || n.sourceUrl) + '</a><br><span class="meta">Always confirm on the official website.</span></div>' : '') +
    ctaBox() + (related.length ? '<h2>More ' + h(n.category) + ' news</h2>' + related.map(itemCard).join('') : '');
  return htmlResponse(shell(site, {
    title: clip(n.title, 60) + ' | PPTNEETPGHUB', desc: clip(n.summary || n.title, 160), path, ogType: 'article', body,
    ld: [{ '@context': 'https://schema.org', '@type': n.type === 'guide' ? 'Article' : 'NewsArticle', headline: clip(n.title, 110), description: clip(n.summary, 200),
      datePublished: n.date || undefined, dateModified: updated || n.date || undefined, mainEntityOfPage: site + path, author: orgLd(site), publisher: orgLd(site) },
      crumbLd(site, [['Home', '/'], ['News', '/news'], [clip(n.title, 60), path]])]
  }));
}

// ---------- Terms, Privacy and Refund pages ----------
const POLICY_UPDATED = '3 October 2026';
const POLICY_CONTACT = '<p><b>Contact:</b> <a href="mailto:neetpghub111@gmail.com">neetpghub111@gmail.com</a></p>';
const POLICIES = {
  '/terms': {
    title: 'Terms of Use',
    desc: 'Terms of use for PPTNEETPGHUB Premium: membership, payment, copyright of study resources and acceptable use.',
    body: `<p class="meta">Last updated: ${POLICY_UPDATED}</p>
<p class="lead">These terms apply when you sign in to, buy or use PPTNEETPGHUB Premium ("the website", "we", "us"). By signing in or paying, you agree to them. If you do not agree, please do not use the website.</p>
<h2>1. What we provide</h2>
<p>PPTNEETPGHUB is an online study resource for NEET PG and INICET preparation: notes, PDFs, flashcards, tests, question practice, and study and exam updates. We are an independent educational resource. We are not part of, and not endorsed by, NBEMS, NMC, MCC, AIIMS or any government body.</p>
<h2>2. Your account</h2>
<ul><li>You sign in with your Google account. You are responsible for everything done through your account.</li>
<li>An account is for <b>one person</b>. Do not share your login with anyone.</li>
<li>To protect the content, each account can use a limited number of registered devices (two by default). If you are signed in on more devices, new ones are blocked until you contact us.</li></ul>
<h2>3. Membership and payment</h2>
<ul><li>Membership is bought by UPI payment for the price and period shown on the website when you pay.</li>
<li>After you pay, you submit the UPI transaction ID (UTR). We check it and activate your access. This is done by a person, so it can take some time.</li>
<li>Access lasts for the period shown on your membership. Renewals are offered on the website, and the price and period shown at that time apply.</li>
<li>Please read the <a href="/refund">Refund Policy</a> before paying.</li></ul>
<h2>4. Copyright and ownership of the resources</h2>
<p>All study material on the website is protected by copyright. This includes notes, PDFs, flashcards and their pictures, tests, questions, answers and explanations, study tips, news and counselling write-ups, designs, the website itself, and the PPTNEETPGHUB name and logo. These belong to PPTNEETPGHUB and its creator, or are used with permission. All rights are reserved.</p>
<p>While your membership is active, we give you a limited, personal, non-exclusive and non-transferable licence to view and use the resources for your <b>own exam preparation only</b>.</p>
<p>You must <b>not</b>:</p>
<ul><li>copy, download, photograph, screenshot, screen-record or print the resources to share them with anyone;</li>
<li>send, post or upload them to Telegram, WhatsApp, Google Drive, YouTube, Instagram, any website, app or group, free or paid;</li>
<li>sell, rent, lend, resell or give them away, in full or in part, or use them in any coaching, course, group or business;</li>
<li>share your login, or use automated tools to copy or collect the content;</li>
<li>remove, hide or change any watermark, email mark or notice on the content.</li></ul>
<p>Resources may carry a mark with your email address so that a leaked copy can be traced to the account it came from. If you break these rules, we may close your account at once <b>without any refund</b>, and we may take legal action under the Copyright Act, 1957, the Information Technology Act, 2000 and other applicable laws.</p>
<p>If you believe something on the website copies your own work, please contact us with details and we will look into it quickly.</p>
<h2>5. Using the website properly</h2>
<ul><li>Do not try to break, bypass or overload the website, its payments, device limit or security.</li>
<li>Do not submit false payment details or UTRs.</li>
<li>Be respectful in the Telegram groups. We may remove anyone who spams or abuses others.</li></ul>
<h2>6. No guarantee of results</h2>
<p>We work to keep the content correct and useful, but we do not promise any rank, score, selection or result. Exam rules, dates, seat matrix and counselling details change, and our write-ups are summaries. Always confirm them on the official website before acting. If you find a mistake, use the "Report a mistake" button and we will fix it.</p>
<h2>7. Telegram channels</h2>
<p>Premium members may ask for invite links to our Telegram channels and group. Links are for one person and expire. Telegram's own terms apply there, and the copyright rules above apply to everything posted in them.</p>
<h2>8. Stopping or suspending access</h2>
<p>We may suspend or end access if these terms are broken, if a payment is found to be false or reversed, or if the account is shared. We may also change, pause or improve parts of the website. We will try to give notice of major changes.</p>
<h2>9. Limit of our responsibility</h2>
<p>The website is provided "as it is". To the extent allowed by law, we are not responsible for losses from interruptions, errors, exam outcomes or things outside our control, and our total responsibility for any claim is limited to the amount you paid for your membership.</p>
<h2>10. Changes to these terms</h2>
<p>We may update these terms. The date at the top shows the latest version. If you keep using the website after a change, you accept the new terms.</p>
<h2>11. Law and place of disputes</h2>
<p>These terms follow the laws of India. Any dispute is subject to the courts at Rajkot, Gujarat, India.</p>
<h2>12. Contact</h2>` + POLICY_CONTACT
  },
  '/privacy': {
    title: 'Privacy Policy',
    desc: 'How PPTNEETPGHUB collects, uses and protects your information: Google sign-in, payments, study activity and Telegram.',
    body: `<p class="meta">Last updated: ${POLICY_UPDATED}</p>
<p class="lead">This policy explains what information PPTNEETPGHUB collects when you use the website, why, and what you can ask us to do with it. We keep it to what is needed to run your membership.</p>
<h2>1. What we collect</h2>
<ul><li><b>Sign-in details:</b> your name and email address, from your Google account. We never see your Google password.</li>
<li><b>Payment details:</b> the UPI transaction ID (UTR) you submit, the amount, and the time. We do not receive or store your card or bank account details.</li>
<li><b>Membership details:</b> your start and end dates and notes we add when we approve you.</li>
<li><b>Device details:</b> a random device ID and a short device label (for example "Chrome on Android") so we can enforce the device limit.</li>
<li><b>Study activity:</b> your test attempts and scores, answers, mistake notebook, flashcard progress, the files and tests you open, and where you stopped reading. This powers "My progress" and "Continue where you left off".</li>
<li><b>Reports and messages:</b> mistake reports you send, and messages you send us on Telegram or WhatsApp.</li>
<li><b>Technical data:</b> basic request information such as IP address and browser type, handled by our hosting provider for security and to keep the website running.</li></ul>
<h2>2. How we use it</h2>
<ul><li>To sign you in, check your payment and activate and renew your membership.</li>
<li>To show your progress and save your work across your devices.</li>
<li>To protect the content from sharing, and to trace leaks. Files carry a mark with your email.</li>
<li>To fix mistakes, answer your messages, and improve the website, for example by seeing which files are opened most.</li>
<li>To send you the Telegram invite links you ask for, and to alert us about new payments and problems.</li></ul>
<h2>3. Who handles your data</h2>
<p>We do not sell your personal information and we show no ads. We use these services to run the website, and your data is processed by them under their own terms:</p>
<ul><li><b>Google (Firebase):</b> sign-in and the database that stores your account, progress and payments.</li>
<li><b>Cloudflare:</b> hosting, security and private storage of the study files.</li>
<li><b>Telegram:</b> alerts to us about payments and problems, and the optional member channels.</li>
<li><b>GitHub:</b> where the website's code is kept. It does not hold student data.</li></ul>
<p>Your data may be stored on servers outside India. We may also share information if the law requires it.</p>
<h2>4. Cookies and local storage</h2>
<p>We do not use advertising or tracking cookies. The website stores small items on your device, such as your device ID, your test in progress, your notebook and where you stopped reading, so the website works smoothly. Clearing your browser data removes them.</p>
<h2>5. How long we keep it</h2>
<p>We keep your account, payment and progress records while your membership is active and for a reasonable time afterwards, for accounts, disputes and the law. You can ask us to delete your data (see below).</p>
<h2>6. Your choices</h2>
<ul><li>You can ask us to show, correct or delete the personal information we hold about you.</li>
<li>You can stop using the website at any time and clear the data stored on your device.</li>
<li>Deleting your data may end your access, and payments already made are covered by the <a href="/refund">Refund Policy</a>.</li></ul>
<h2>7. Security</h2>
<p>Files are kept private and are only given to signed-in members with active access. Access to the database is limited by rules, and each student can see only their own progress. No online service is completely secure, so please keep your Google account safe.</p>
<h2>8. Children</h2>
<p>The website is made for medical graduates preparing for postgraduate entrance exams. It is not meant for anyone under 18.</p>
<h2>9. Changes</h2>
<p>We may update this policy. The date at the top shows the latest version.</p>
<h2>10. Contact</h2>` + POLICY_CONTACT
  },
  '/refund': {
    title: 'Refund Policy',
    desc: 'Refund policy for PPTNEETPGHUB Premium: when a refund is given, how to ask for one and how long it takes.',
    body: `<p class="meta">Last updated: ${POLICY_UPDATED}</p>
<p class="lead">PPTNEETPGHUB Premium is digital study material that you can use as soon as your access is activated. Please read this before you pay.</p>
<h2>1. General rule</h2>
<p>Because the content is delivered digitally and you can view it right away, <b>we do not give refunds once your access has been activated</b>, and we do not refund for reasons such as a change of mind, not having time to study, or a change in your exam plans.</p>
<h2>2. When we do refund</h2>
<ul><li><b>Duplicate payment:</b> you paid more than once for the same membership. We refund the extra payment.</li>
<li><b>Payment taken but no access:</b> money left your account, but your access was not activated within 48 hours of you submitting the payment, and we cannot sort it out.</li>
<li><b>Technical problem on our side:</b> you cannot use the website because of a fault that we could not fix within 7 days of you telling us.</li>
<li><b>Wrong amount or wrong account:</b> you paid the wrong amount by mistake. We refund the difference or the payment, as is correct.</li></ul>
<h2>3. When we do not refund</h2>
<ul><li>If your account is closed because the copyright or use rules in the <a href="/terms">Terms of Use</a> were broken, for example sharing the login or the content.</li>
<li>If the payment details you submitted were false.</li>
<li>For renewals after the membership period has started.</li></ul>
<h2>4. How to ask</h2>
<p>Message us within <b>7 days</b> of the payment. Please send the email you signed in with, the UTR, the date and amount, and a screenshot of the payment. We reply as soon as we can.</p>
<h2>5. How long it takes</h2>
<p>Approved refunds are sent back by UPI to the account that paid, usually within 7 working days. Your bank may take a little longer to show it.</p>
<h2>6. Questions</h2>` + POLICY_CONTACT
  }
};
async function policyPage(env, url, path) {
  const site = siteOf(env, url), p = POLICIES[path];
  const body = '<div class="crumbs"><a href="/">Home</a> › ' + h(p.title) + '</div><h1>' + h(p.title) + '</h1><div class="body">' + p.body + '</div>';
  return htmlResponse(shell(site, { title: p.title + ' | PPTNEETPGHUB', desc: p.desc, path, body, ld: [crumbLd(site, [['Home', '/'], [p.title, path]])] }));
}

// ---------- Study tips (the blog) ----------
function tipNotFound(site) {
  return htmlResponse(shell(site, { title: 'Page not found | PPTNEETPGHUB', desc: 'This page was not found.', path: '/study-tips', noindex: true,
    body: '<h1>Page not found</h1><p class="lead">That study tip does not exist or is no longer published.</p><p><a href="/study-tips">See all study tips</a></p>' }), 404);
}
function tipsCta() {
  return '<div class="cta"><b>Turn tips into marks.</b><p>Sign in with Gmail for 20 free questions every day and a free mock test every week.</p><div class="cta-row"><a class="btn" href="/#freeHub">Start free practice</a><a class="btn" href="/#join">Go Premium</a></div></div>';
}
const allTips = (env) => allPublished(env).then(list => list.filter(n => n.section === 'tips'));

// Premium look for the /study-tips list only. Everything is scoped under .tp so News and Counselling pages keep their own style.
const TIP_ICONS = {
  'Study plan': '<rect x="4" y="5" width="16" height="15" rx="2"/><path d="M8 3v4M16 3v4M4 10h16"/>',
  'Revision': '<path d="M20 12a8 8 0 1 1-2.3-5.6M20 4v5h-5"/>',
  'Mock tests and PYQs': '<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M9 8h6M9 12h6M9 16h3"/>',
  'Subject tips': '<path d="M12 3v18M4 7c3-2 6-2 8 0 2-2 5-2 8 0v12c-3-2-6-2-8 0-2-2-5-2-8 0z"/>',
  'Exam day': '<circle cx="12" cy="13" r="7"/><path d="M12 9v4l3 2M9 3h6"/>',
  'Motivation': '<path d="M13 3L5 14h6l-1 7 8-11h-6z"/>',
  'Ranker Vault': '<path d="M3 8l4 4 5-7 5 7 4-4-2 11H5z"/>',
  '5-min Ward Revision': '<path d="M12 4v16M4 12h16"/>'
};
const tipIcon = (c) => '<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' + (TIP_ICONS[c] || TIP_ICONS['Subject tips']) + '</svg>';
const TIPS_CSS = '.tp{--g:#D4AF55;--g2:#EACF85;--nv:#0A1830;--ln:#E9E0CC}' +
  '.tp .hero{margin:6px 0 0;border-radius:24px;background:radial-gradient(120% 90% at 100% 0%,#244a8f 0%,#16305f 40%,#0A1830 100%);padding:22px 20px 20px;color:#fff;position:relative;overflow:hidden;box-shadow:0 14px 30px -12px rgba(10,24,48,.55)}' +
  '.tp .hero:before{content:"";position:absolute;right:-60px;top:-60px;width:190px;height:190px;border-radius:50%;border:1px solid rgba(212,175,85,.35)}' +
  '.tp .hero:after{content:"";position:absolute;right:-20px;top:-20px;width:110px;height:110px;border-radius:50%;border:1px solid rgba(212,175,85,.25)}' +
  '.tp .kick{display:inline-block;font-size:10.5px;font-weight:600;letter-spacing:1.6px;color:var(--g2);background:rgba(212,175,85,.14);border:1px solid rgba(212,175,85,.35);padding:5px 11px;border-radius:999px;position:relative}' +
  '.tp .hero h1{color:#fff;font-size:clamp(27px,7vw,36px);line-height:1.15;margin:14px 0 8px;position:relative}.tp .hero h1 span{color:var(--g2)}' +
  '.tp .hero .lead{color:#c9d4ea;font-size:14px;max-width:420px;position:relative;margin:0}' +
  '.tp .srch{margin-top:16px;position:relative}.tp .srch input{width:100%;background:rgba(255,255,255,.1);border:1px solid rgba(255,255,255,.2);border-radius:14px;padding:12px 14px;font:inherit;font-size:14px;color:#fff;outline:none}.tp .srch input::placeholder{color:#b4c2de}.tp .srch input:focus{border-color:var(--g)}' +
  '.tp .rl{display:flex;justify-content:space-between;align-items:center;margin:20px 2px 10px;font-size:11px;font-weight:600;letter-spacing:1.5px;color:#8a7a4a}.tp .rl em{font-style:normal;letter-spacing:0;font-weight:500;color:#6E7A8A}' +
  '.tp .grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}' +
  '.tp .tile{display:flex;align-items:center;gap:10px;min-height:60px;padding:10px 12px;border-radius:18px;background:#fff;border:1.5px solid var(--ln);font-size:13px;font-weight:600;line-height:1.3;color:#26324a;text-decoration:none;box-shadow:0 8px 16px -14px rgba(10,24,48,.5)}' +
  '.tp .tile .ic{flex:none;width:34px;height:34px;border-radius:11px;background:#F6EFD9;display:grid;place-items:center}.tp .tile .ic svg{width:17px;height:17px;stroke:#9a7a1f}' +
  '.tp .tile small{display:block;font-size:10px;font-weight:600;letter-spacing:.6px;color:var(--g2);margin-top:1px}' +
  '.tp .tile.all{grid-column:1/-1;font-size:14.5px;font-weight:700;padding:12px 16px}' +
  '.tp .tile.on,.tp .tile.vault{background:linear-gradient(135deg,#0A1830,#16305f);color:#fff;border-color:rgba(212,175,85,.5);box-shadow:0 12px 22px -12px rgba(10,24,48,.65)}' +
  '.tp .tile.on .ic,.tp .tile.vault .ic{background:rgba(212,175,85,.2)}.tp .tile.on .ic svg,.tp .tile.vault .ic svg{stroke:var(--g2)}' +
  '.tp .tile.all.on .ic{background:var(--g)}.tp .tile.all.on .ic svg{stroke:var(--nv)}' +
  '.tp .sec{display:flex;justify-content:space-between;align-items:baseline;margin:24px 2px 10px}.tp .sec h2{margin:0;font-size:18px}.tp .sec span{font-size:12px;color:#6E7A8A}' +
  '.tp .item.tc{display:flex;gap:13px;border:1.5px solid var(--ln);border-radius:20px;padding:15px;margin-bottom:12px;box-shadow:0 8px 18px -14px rgba(10,24,48,.45);position:relative}.tp .item.tc:hover{border-color:var(--g)}' +
  '.tp .tc .ico{flex:none;width:46px;height:46px;border-radius:14px;display:grid;place-items:center;background:var(--nv)}.tp .tc .ico svg{width:22px;height:22px;stroke:var(--g2)}' +
  '.tp .tc .tcb{min-width:0;flex:1}.tp .tc .mrow{display:flex;flex-wrap:wrap;align-items:center;gap:6px 8px}.tp .tc .pill{margin:0;font-size:11px;border-radius:999px;padding:4px 11px}.tp .tc .pill.v{background:var(--nv);color:var(--g2)}' +
  '.tp .tc b{font-size:15.5px;line-height:1.35;margin:8px 0 5px}.tp .tc .s{font-size:13px;line-height:1.55;color:#5b6678}' +
  '.tp .item.tc.feat{display:block;padding:18px 18px 16px;background:linear-gradient(160deg,#fff 0%,#FFF8E6 100%);border-color:#E7D49A;box-shadow:0 14px 26px -16px rgba(154,122,31,.55)}.tp .tc.feat .ico{display:none}.tp .tc.feat b{font-size:20px;margin:12px 0 8px}.tp .tc.feat .s{font-size:14px}' +
  '.tp .badge{position:absolute;right:16px;top:-11px;background:linear-gradient(135deg,#D4AF55,#EACF85);color:#0A1830;font-size:10.5px;font-weight:700;letter-spacing:1px;padding:5px 12px;border-radius:999px;box-shadow:0 6px 12px -6px rgba(154,122,31,.8)}' +
  '.tp .rd{display:flex;align-items:center;justify-content:space-between;margin-top:14px;font-size:13px;font-weight:600;color:var(--nv)}.tp .rd i{width:34px;height:34px;border-radius:50%;background:var(--nv);display:grid;place-items:center;font-style:normal;color:var(--g2);font-size:16px}' +
  '.tp .cta{background:linear-gradient(135deg,#0A1830,#16305f);border:1px solid rgba(212,175,85,.4);border-radius:24px;position:relative;overflow:hidden;text-align:left;padding:24px 20px}.tp .cta b{font-size:19px}.tp .cta .cta-row{justify-content:flex-start}' +
  '.tp .none{display:none;text-align:center;color:#6E7A8A;padding:14px 0}' +
  '@media(min-width:640px){.tp .grid{grid-template-columns:repeat(4,1fr)}.tp .hero{padding:30px 28px 26px}}' +
  '@media(max-width:560px){.tp .cta .cta-row{align-items:stretch}}';
function tipCard(n, first, cat) {
  const isRank = n.category === 'Ranker Vault';
  const pill = '<span class="pill ' + (isRank ? 'v' : 't') + '">' + (isRank ? '&#9819; ' : '') + h(n.category) + '</span>';
  const extra = n.category === '5-min Ward Revision' ? '<span class="pill">5 min</span>' : '';
  const by = n.rankerName ? '<span class="meta">by ' + h(n.rankerName) + (n.rankerRank ? ' &middot; ' + h(n.rankerRank) : '') + '</span>' : '';
  const feat = first && !cat;
  const badge = feat ? '<span class="badge">' + (n.pinned ? 'PINNED' : 'LATEST') + '</span>' : '';
  const inner = '<span class="mrow">' + pill + extra + '<span class="meta">' + h(niceDate(n.date)) + '</span>' + by + '</span><b>' + h(n.title) + '</b><span class="s">' + h(clip(n.summary, 170)) + '</span>' +
    (feat ? '<span class="rd"><span>Read tip</span><i>&rarr;</i></span>' : '');
  return '<a class="item tc' + (feat ? ' feat' : '') + '" href="' + pathOf(n) + '">' + badge + (feat ? '' : '<span class="ico">' + tipIcon(n.category) + '</span>') + '<span class="tcb">' + inner + '</span></a>';
}

const SL_CSS = '.tp .rs{margin-top:24px}.tp .rsh{display:flex;align-items:center;gap:10px;margin:0 2px}' +
  '.tp .rsh .crown{width:38px;height:38px;border-radius:12px;background:linear-gradient(135deg,#D4AF55,#EACF85);display:grid;place-items:center;flex:none}.tp .rsh .crown svg{width:21px;height:21px;fill:#0A1830}' +
  '.tp .rsh b{font-family:Georgia,serif;font-size:21px;display:block;line-height:1.1;color:#0d1b36}.tp .rsh small{font-size:11.5px;color:#5b6678}.tp .rsh a.all{margin-left:auto;font-size:12px;font-weight:600;color:#9a7a1f;text-decoration:none;white-space:nowrap}' +
  '.tp .slw{position:relative}.tp .sl{display:flex;gap:12px;overflow-x:auto;scroll-snap-type:x mandatory;-webkit-overflow-scrolling:touch;scrollbar-width:none;padding:14px 2px 28px;margin:0 -2px -10px}.tp .sl::-webkit-scrollbar{display:none}' +
  '.tp .rc{flex:none;width:min(300px,82vw);scroll-snap-align:start;display:block;border-radius:26px;background:linear-gradient(160deg,#16305f 0%,#0d1f3e 60%,#0A1830 100%);border:1px solid rgba(212,175,85,.35);padding:18px 16px 16px;color:#fff;position:relative;overflow:hidden;box-shadow:0 16px 30px -14px rgba(10,24,48,.7);text-decoration:none}' +
  '.tp .rc:before{content:"";position:absolute;right:-60px;top:-60px;width:170px;height:170px;border-radius:50%;border:1px solid rgba(212,175,85,.28)}' +
  '.tp .rc .rtop{display:flex;align-items:center;gap:13px;position:relative}' +
  '.tp .rc .rv-rk{width:68px;height:68px;border-radius:50%;background:radial-gradient(circle at 30% 25%,#F7E3A4,#D4AF55 60%,#a8832c);display:flex;flex-direction:column;align-items:center;justify-content:center;color:#0A1830;flex:none;box-shadow:0 0 0 4px rgba(212,175,85,.16),0 8px 18px -6px #D4AF55aa;line-height:1;text-align:center}' +
  '.tp .rc .rv-rk small{font-size:9px;font-weight:700;letter-spacing:1.4px}.tp .rc .rv-rk b{font-family:Georgia,serif;font-size:21px}.tp .rc .rv-rk.t b{font-size:14px;padding:0 5px;line-height:1.15}' +
  '.tp .rc .nm{min-width:0}.tp .rc .nm small{font-size:9.5px;letter-spacing:1.5px;color:#EACF85;font-weight:600;display:block}.tp .rc .nm h3{font-size:18px;line-height:1.2;margin:2px 0 0;color:#fff;font-weight:700}' +
  '.tp .rc .nm h3:after{content:"";display:block;width:40px;height:3px;border-radius:2px;background:#D4AF55;margin-top:6px}.tp .rc .nm em{display:block;font-style:normal;font-size:11px;color:#9fb0cf;margin-top:6px}' +
  '.tp .rc .tt{font-family:Georgia,serif;font-size:19px;line-height:1.28;margin:16px 0 7px;font-weight:700;position:relative;color:#fff;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}' +
  '.tp .rc .sm{font-size:12.5px;line-height:1.55;color:#b8c6e0;position:relative;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}' +
  '.tp .rc .fo{display:flex;align-items:center;justify-content:space-between;margin-top:14px;position:relative}.tp .rc .rd{font-size:13px;font-weight:700;color:#EACF85}' +
  '.tp .rc .go{width:34px;height:34px;border-radius:50%;background:linear-gradient(135deg,#D4AF55,#EACF85);color:#0A1830;display:grid;place-items:center;font-weight:700}' +
  '.tp .rc .vchip{display:inline-flex;align-items:center;gap:6px;font-size:11px;font-weight:600;color:#fff;background:rgba(255,255,255,.09);border:1px solid rgba(255,255,255,.18);padding:5px 10px;border-radius:999px}.tp .rc .vchip i{color:#ff3355;font-style:normal}' +
  '.tp .dots{display:flex;justify-content:center;gap:7px;margin-top:-2px}.tp .dots button{width:7px;height:7px;border:0;padding:0;border-radius:4px;background:#d8cda8;cursor:pointer;transition:width .25s,background .25s}.tp .dots button.on{width:22px;background:#D4AF55}' +
  '.tp .slb{display:none}' +
  '@media(min-width:640px){.tp .slb{display:grid;place-items:center;position:absolute;top:50%;transform:translateY(-70%);width:38px;height:38px;border-radius:50%;border:1px solid rgba(212,175,85,.6);background:#0A1830;color:#EACF85;cursor:pointer;font-size:16px;z-index:2}.tp .slb.p{left:-10px}.tp .slb.n{right:-10px}}' +
  '.tp .item.tc.rkdup{display:none}';
function rankerSlider(list) {
  if (!list.length) return '';
  const cards = list.map(n => {
    const yt = ytInfo(n.rankerYoutube);
    const top = n.rankerName ? '<div class="rtop">' + rvRank(n.rankerRank) + '<div class="nm"><small>TIP BY</small><h3>' + h(n.rankerName) + '</h3>' + (n.rankerYear ? '<em>NEET PG ' + h(n.rankerYear) + '</em>' : '') + '</div></div>' : '';
    return '<a class="rc" href="' + pathOf(n) + '">' + top + '<span class="tt">' + h(n.title) + '</span><span class="sm">' + h(clip(n.summary, 130)) + '</span>' +
      '<span class="fo">' + (yt && yt.video ? '<span class="vchip"><i>&#9654;</i> ' + (rvCount(n) > 1 ? rvCount(n) + ' videos' : 'Video') + '</span>' : '<span class="rd">Read tip</span>') + '<span class="go">&rarr;</span></span></a>';
  }).join('');
  return '<div class="rs" id="rks"><div class="rsh"><span class="crown">' + RV_CROWN + '</span><div><b>Ranker Vault</b><small>How toppers prepared</small></div><a class="all" href="/rankers">View all &rarr;</a></div>' +
    '<div class="slw"><button class="slb p" type="button" aria-label="Previous">&#8249;</button><div class="sl" id="rksl">' + cards + '</div><button class="slb n" type="button" aria-label="Next">&#8250;</button></div>' +
    '<div class="dots" id="rkdots"></div></div>';
}
const SL_JS = '<script>(function(){var sl=document.getElementById("rksl");if(!sl)return;var cs=sl.querySelectorAll(".rc"),dots=document.getElementById("rkdots"),n=cs.length,cur=0,timer=null,pause=0;' +
  'function step(){return n>1?cs[1].offsetLeft-cs[0].offsetLeft:sl.clientWidth;}' +
  'for(var i=0;i<n;i++){(function(i){var b=document.createElement("button");b.type="button";b.setAttribute("aria-label","Tip "+(i+1));b.onclick=function(){go(i);hold();};dots.appendChild(b);})(i);}' +
  'function mark(){var k=Math.max(0,Math.min(n-1,Math.round(sl.scrollLeft/step())));cur=k;var d=dots.children;for(var j=0;j<d.length;j++)d[j].className=j===k?"on":"";}' +
  'function go(i){sl.scrollTo({left:i*step(),behavior:"smooth"});}' +
  'function hold(){pause=Date.now()+7000;}' +
  'sl.addEventListener("scroll",function(){mark();},{passive:true});' +
  '["touchstart","pointerdown","mouseenter","focusin"].forEach(function(e){sl.addEventListener(e,hold,{passive:true});});' +
  'var pb=document.querySelector(".slb.p"),nb=document.querySelector(".slb.n");if(pb)pb.onclick=function(){go(Math.max(0,cur-1));hold();};if(nb)nb.onclick=function(){go(Math.min(n-1,cur+1));hold();};' +
  'mark();if(n>1&&!(window.matchMedia&&matchMedia("(prefers-reduced-motion: reduce)").matches)){setInterval(function(){if(document.hidden||Date.now()<pause)return;go(cur>=n-1?0:cur+1);},4000);}' +
  '})();</script>';
async function tipsListPage(env, url) {
  const site = siteOf(env, url);
  const cat = url.searchParams.get('c') || '';
  const all = await allTips(env);
  const list = all.filter(n => !cat || n.category === cat);
  const rkAll = all.filter(n => n.category === RANKER_CAT);
  const rkSlides = cat ? [] : rkAll.filter(n => n.pinned).concat(rkAll.filter(n => !n.pinned)).slice(0, 10);
  const inSlider = new Set(rkSlides.map(n => n.id));
  const mainList = list.filter(n => !inSlider.has(n.id));
  const pinned = mainList.filter(n => n.pinned && !cat), rest = mainList.filter(n => !(n.pinned && !cat));
  const ordered = pinned.concat(rest);
  const dupHtml = rkSlides.map(n => tipCard(n, false, cat).replace('class="item tc', 'class="item tc rkdup')).join('');
  const tiles = '<a class="tile all' + (!cat ? ' on' : '') + '" href="/study-tips"><span class="ic"><svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/></svg></span>All tips</a>' +
    TIP_CATEGORIES.map(c => '<a class="tile' + (c === 'Ranker Vault' ? ' vault' : '') + (cat === c ? ' on' : '') + '" href="' + (CAT_PAGES[c] || ('/study-tips?c=' + encodeURIComponent(c))) + '"><span class="ic">' + tipIcon(c) + '</span><span>' + h(c) + (c === 'Ranker Vault' ? '<small>HOW TOPPERS PREPARED</small>' : '') + '</span></a>').join('');
  const body = '<style>' + TIPS_CSS + SL_CSS + '</style><div class="tp"><div class="crumbs"><a href="/">Home</a> › Study tips</div>' +
    '<div class="hero"><span class="kick">&#9733; STUDY TIPS</span><h1>NEET PG<br><span>study tips</span></h1>' +
    '<p class="lead">Simple, practical advice on planning, revision, mock tests and staying consistent.</p>' +
    '<div class="srch"><input id="tpq" type="search" placeholder="Search tips, subjects, revision..." aria-label="Search study tips" autocomplete="off"></div></div>' +
    '<div class="rl"><span>BROWSE BY TOPIC</span><em>' + TIP_CATEGORIES.length + ' topics</em></div><div class="grid">' + tiles + '</div>' +
    rankerSlider(rkSlides) +
    '<div class="sec"><h2>' + (cat ? h(cat) : 'Latest tips') + '</h2><span>Newest first</span></div>' +
    '<div id="tpl">' + (ordered.length ? ordered.map((n, i) => tipCard(n, i === 0, cat)).join('') : (rkSlides.length ? '' : '<p>No study tips here yet. Check back soon.</p>')) + dupHtml + '</div>' +
    '<p class="none" id="tpn">No tips match your search.</p>' + tipsCta() + '</div>' +
    '<script>(function(){var q=document.getElementById("tpq");if(!q)return;var items=document.querySelectorAll("#tpl .item"),none=document.getElementById("tpn"),rs=document.getElementById("rks");q.addEventListener("input",function(){var v=q.value.trim().toLowerCase(),shown=0;if(rs)rs.style.display=v?"none":"";items.forEach(function(e){var dup=e.classList.contains("rkdup"),ok=!v||e.textContent.toLowerCase().indexOf(v)>-1;if(dup)e.style.display=(v&&ok)?"flex":"none";else e.style.display=ok?"":"none";if(ok&&(!dup||v))shown++;});none.style.display=(v&&!shown)?"block":"none";});})();</script>' + SL_JS;
  return htmlResponse(shell(site, {
    title: 'NEET PG study tips: revision, mock tests, planning | PPTNEETPGHUB',
    desc: 'Practical NEET PG and INICET study tips: how to plan revision, use mock tests, remember more and stay consistent through a long preparation.',
    path: '/study-tips', noindex: !!cat, body,
    ld: [crumbLd(site, [['Home', '/'], ['Study tips', '/study-tips']])]
  }));
}

async function tipPage(env, url, slug) {
  const site = siteOf(env, url);
  const rows = await fsNews(env, [fsEq('slug', slug), fsEq('published', true)]);
  const n = rows[0];
  if (!n || n.section !== 'tips') return tipNotFound(site);
  const all = await allTips(env);
  const same = all.filter(x => x.id !== n.id && x.category === n.category);
  const related = same.concat(all.filter(x => x.id !== n.id && x.category !== n.category)).slice(0, 4);
  const path = '/study-tips/' + n.slug;
  const updated = n.updatedAt ? n.updatedAt.slice(0, 10) : n.date;
  const body = '<div class="crumbs"><a href="/">Home</a> › <a href="/study-tips">Study tips</a> › ' + h(clip(n.title, 50)) + '</div>' +
    '<span class="pill t">' + h(n.category) + '</span>' +
    '<span class="meta">' + (n.date ? h(niceDate(n.date)) : '') + (updated && updated !== n.date ? ' · Updated: ' + h(niceDate(updated)) : '') + '</span>' +
    '<h1>' + h(n.title) + '</h1><p class="lead">' + h(n.summary) + '</p>' + rankerBox(n) + '<div class="body">' + renderBody(n.body) + '</div>' +
    (/^https?:\/\//.test(n.sourceUrl) ? '<div class="src"><b>Source:</b> <a href="' + h(n.sourceUrl) + '" target="_blank" rel="noopener">' + h(n.sourceName || n.sourceUrl) + '</a></div>' : '') +
    tipsCta() + (related.length ? '<h2>More study tips</h2>' + related.map(itemCard).join('') : '');
  return htmlResponse(shell(site, {
    title: clip(n.title, 60) + ' | PPTNEETPGHUB', desc: clip(n.summary || n.title, 160), path, ogType: 'article', body,
    ld: [{ '@context': 'https://schema.org', '@type': 'Article', headline: clip(n.title, 110), description: clip(n.summary, 200),
      datePublished: n.date || undefined, dateModified: updated || n.date || undefined, mainEntityOfPage: site + path, author: authorLd(n, site), publisher: orgLd(site) },
      crumbLd(site, [['Home', '/'], ['Study tips', '/study-tips'], [clip(n.title, 60), path]])]
  }));
}
async function tipsLatestJson(env, url) {
  const n = Math.max(1, Math.min(10, parseInt(url.searchParams.get('limit') || '3', 10) || 3));
  const all = (await allTips(env)).slice(0, n);
  return new Response(JSON.stringify({ items: all.map(x => ({ title: x.title, slug: x.slug, category: x.category, date: x.date })) }), { status: 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' } });
}

async function counsellingPage(env, url) {
  const site = siteOf(env, url);
  const cat = url.searchParams.get('c') || '';
  const all = await allPublished(env);
  const guide = all.find(n => n.slug === 'counselling' && n.section === 'counselling');
  const items = all.filter(n => n.section === 'counselling' && n.slug !== 'counselling' && (!cat || n.category === cat));
  const pinned = items.filter(n => n.pinned && !cat), rest = items.filter(n => !(n.pinned && !cat));
  const updated = guide && guide.updatedAt ? guide.updatedAt.slice(0, 10) : '';
  const chips = '<div class="chips"><a href="/counselling#updates"' + (!cat ? ' class="on"' : '') + '>All</a>' +
    COUNSELLING_CATEGORIES.map(c => '<a href="/counselling?c=' + encodeURIComponent(c) + '#updates"' + (cat === c ? ' class="on"' : '') + '>' + h(c) + '</a>').join('') + '</div>';
  const body = '<div class="crumbs"><a href="/">Home</a> › Counselling</div>' +
    '<h1>' + h(guide ? guide.title : 'NEET PG counselling: rounds, seat matrix and updates') + '</h1>' +
    (guide ? '<p class="meta">' + (updated ? 'Last updated: ' + h(niceDate(updated)) : '') + '</p><p class="lead">' + h(guide.summary) + '</p><div class="body">' + renderBody(guide.body) + '</div>' +
      (/^https?:\/\//.test(guide.sourceUrl) ? '<div class="src"><b>Official source:</b> <a href="' + h(guide.sourceUrl) + '" target="_blank" rel="noopener">' + h(guide.sourceName || guide.sourceUrl) + '</a></div>' : '')
      : '<p class="lead">Counselling dates, rounds and seat matrix updates are listed below as soon as they are published.</p>') +
    '<h2 id="updates">Counselling updates</h2>' + chips +
    (items.length ? pinned.concat(rest).slice(0, 60).map(itemCard).join('') : '<p>No counselling updates here yet. Check back soon.</p>') +
    '<p><a href="/news">Government and exam news →</a></p>' + ctaBox();
  return htmlResponse(shell(site, {
    title: clip(guide ? guide.title : 'NEET PG counselling: rounds, seat matrix, updates', 60) + ' | PPTNEETPGHUB',
    desc: clip(guide && guide.summary ? guide.summary : 'NEET PG counselling guide: central (MCC) and state counselling rounds, seat matrix, documents and the latest updates with official links.', 160),
    path: '/counselling', noindex: !!cat, body, ld: [crumbLd(site, [['Home', '/'], ['Counselling', '/counselling']])]
  }));
}

function counsellingNotFound(site) {
  return htmlResponse(shell(site, { title: 'Page not found | PPTNEETPGHUB', desc: 'This page was not found.', path: '/counselling', noindex: true,
    body: '<h1>Page not found</h1><p class="lead">That counselling update does not exist or is no longer published.</p><p><a href="/counselling">See all counselling updates</a></p>' }), 404);
}
async function counsellingItemPage(env, url, slug) {
  const site = siteOf(env, url);
  const rows = await fsNews(env, [fsEq('slug', slug), fsEq('published', true)]);
  const n = rows[0];
  if (!n) return counsellingNotFound(site);
  if (n.section !== 'counselling') return Response.redirect(site + pathOf(n), 301);
  if (n.slug === 'counselling') return Response.redirect(site + '/counselling', 301);
  const all = await allPublished(env);
  const related = all.filter(x => x.id !== n.id && x.section === 'counselling' && x.slug !== 'counselling' && x.category === n.category).slice(0, 4);
  const path = '/counselling/' + n.slug;
  const updated = n.updatedAt ? n.updatedAt.slice(0, 10) : n.date;
  const body = '<div class="crumbs"><a href="/">Home</a> › <a href="/counselling">Counselling</a> › ' + h(clip(n.title, 50)) + '</div>' +
    '<span class="pill' + (n.type === 'guide' ? ' g' : '') + '">' + h(n.type === 'guide' ? 'Guide' : n.category) + '</span>' +
    '<span class="meta">' + (n.date ? 'Date: ' + h(niceDate(n.date)) : '') + (updated && updated !== n.date ? ' · Last updated: ' + h(niceDate(updated)) : '') + '</span>' +
    '<h1>' + h(n.title) + '</h1><p class="lead">' + h(n.summary) + '</p><div class="body">' + renderBody(n.body) + '</div>' +
    (/^https?:\/\//.test(n.sourceUrl) ? '<div class="src"><b>Official source:</b> <a href="' + h(n.sourceUrl) + '" target="_blank" rel="noopener">' + h(n.sourceName || n.sourceUrl) + '</a><br><span class="meta">Always confirm on the official website.</span></div>' : '') +
    ctaBox() + (related.length ? '<h2>More ' + h(n.category) + ' updates</h2>' + related.map(itemCard).join('') : '<p><a href="/counselling">All counselling updates →</a></p>');
  return htmlResponse(shell(site, {
    title: clip(n.title, 60) + ' | PPTNEETPGHUB', desc: clip(n.summary || n.title, 160), path, ogType: 'article', body,
    ld: [{ '@context': 'https://schema.org', '@type': n.type === 'guide' ? 'Article' : 'NewsArticle', headline: clip(n.title, 110), description: clip(n.summary, 200),
      datePublished: n.date || undefined, dateModified: updated || n.date || undefined, mainEntityOfPage: site + path, author: orgLd(site), publisher: orgLd(site) },
      crumbLd(site, [['Home', '/'], ['Counselling', '/counselling'], [clip(n.title, 60), path]])]
  }));
}

// ---------- Exam hubs: NEET PG 2027 and INI-CET 2027 ----------
// Dates are shown only when a row has a value taken from the OFFICIAL notice (natboard.edu.in or aiimsexams.ac.in).
// To publish a date: replace its null with the text exactly as the official notice gives it, then update "checked".
const HUBS = {
  'neet-pg-2027': {
    path: '/neet-pg-2027', short: 'NEET PG 2027', body: 'NBEMS', official: 'https://natboard.edu.in', officialName: 'natboard.edu.in', checked: '26 Nov 2026',
    title: 'NEET PG 2027: Exam Date, Pattern and Preparation Hub | PPTNEETPGHUB',
    desc: 'NEET PG 2027 hub: where to confirm the official dates, what the exam is, and free tools to practise: pace trainer, daily questions and previous-year topic sheets.',
    h1: 'NEET PG 2027: dates, exam basics and preparation hub',
    lead: 'One page for NEET PG 2027. Dates appear here only after they are published on the official NBEMS website, so you never revise a rumour.',
    dates: [['Information bulletin and notification', null], ['Application window', null], ['Exam date', null], ['Admit card', null], ['Result', null]],
    facts: [
      'NEET PG is an eligibility-cum-ranking examination. It is the single entrance examination for MD, MS and PG Diploma courses, as per Section 61(2) of the National Medical Commission Act, 2019.',
      'The exam is conducted by the National Board of Examinations in Medical Sciences (NBEMS).',
      'Every detail of eligibility, pattern, marking and fees is fixed in the official information bulletin for that year. Read the 2027 bulletin when NBEMS publishes it.',
      'NBEMS treats the contents of the exam as confidential under its non disclosure agreement. Our previous-year topic sheets list topics and original practice questions. They do not reproduce exam questions.'
    ],
    faq: [
      ['When is NEET PG 2027?', 'The exam date is announced by NBEMS on natboard.edu.in. This page shows the date in the table above once the official notice is out.'],
      ['Where do I apply for NEET PG 2027?', 'Only through the official NBEMS website, natboard.edu.in. Be careful with look-alike sites and agents.'],
      ['How should I start preparing before the date is announced?', 'Start with subject-wise practice, revise the most tested topics and train your speed. The free pace trainer and the daily practice questions on this site are made for that.'],
      ['Is PPTNEETPGHUB an official source?', 'No. We are an independent preparation website. For dates, rules and results, always confirm on the official NBEMS website.']
    ],
    tools: [['Free NEET PG pace trainer', '/calculators/neet-pg-pace-trainer', 'Practise your time per question section by section.'], ['Free Anki starter deck', '/anki', '104 high-yield flashcards for Anki, free with Gmail.'], ['NEET PG 2027 PDFs and PYT sheets', '/drops', 'Previous-year topic sheets with a free preview.'], ['Free daily practice', '/#freeHub', '20 questions a day after a free Gmail sign-in.']]
  },
  'inicet-2027': {
    path: '/inicet-2027', short: 'INI-CET 2027', body: 'AIIMS', official: 'https://aiimsexams.ac.in', officialName: 'aiimsexams.ac.in', checked: '26 Nov 2026',
    title: 'INI-CET July 2027: Dates, Exam Basics and Preparation Hub | PPTNEETPGHUB',
    desc: 'INI-CET 2027 hub: where to confirm the official AIIMS dates for the July 2027 session, what the exam is, and free tools to practise for it.',
    h1: 'INI-CET July 2027: dates, exam basics and preparation hub',
    lead: 'One page for INI-CET in 2027. Dates are added only after they appear on the official AIIMS website.',
    dates: [['July 2027 session: admission notice', null], ['July 2027 session: application window', null], ['July 2027 session: exam date', null], ['July 2027 session: admit card', null], ['July 2027 session: result', null]],
    facts: [
      'INI-CET is the Institute of National Importance Combined Entrance Test for PG courses. It is conducted by AIIMS, New Delhi.',
      'It is held for two admission sessions, January and July. The January 2027 session has its own information brochure on the AIIMS exam portal.',
      'The brochure of each session gives the courses, institutes, eligibility, internship cut-off date, marking scheme and the full schedule. Always read the brochure of the session you are applying for.',
      'INI-CET and NEET PG are separate exams with separate notices. Prepare for both, since the core MBBS syllabus is the same.'
    ],
    faq: [
      ['When is the INI-CET July 2027 exam?', 'AIIMS announces it in the admission notice for the session on aiimsexams.ac.in. The table above shows the date once the official notice is out.'],
      ['Where do I apply for INI-CET?', 'Only on the official AIIMS exam portal, aiimsexams.ac.in.'],
      ['Is INI-CET harder than NEET PG?', 'They are different exams with different patterns. Practise questions of both types, and check the pattern in the official brochure.'],
      ['Is PPTNEETPGHUB an official source?', 'No. We are an independent preparation website. For dates, rules and results, always confirm on the official AIIMS website.']
    ],
    tools: [['Free Anki starter deck', '/anki', '104 high-yield flashcards for Anki, free with Gmail.'], ['Free medical score calculators', '/calculators', 'Child-Pugh, Alvarado, Bishop, CURB-65 and more.'], ['PYT sheets and PDFs', '/drops', 'Previous-year topic sheets with a free preview.'], ['Free daily practice', '/#freeHub', '20 questions a day after a free Gmail sign-in.']]
  }
};
const HUB_CSS = '.hubt{width:100%;border-collapse:collapse;margin:12px 0 4px;font-size:15px}.hubt td,.hubt th{border-top:1px solid #E3DCC8;padding:10px 8px;text-align:left;vertical-align:top}.hubt th{font-size:12.5px;color:#666;text-transform:uppercase;letter-spacing:.04em}.hubt .tba{color:#8A5A00}.hubn{background:#FFF8E5;border:1px solid #E8D49A;border-radius:12px;padding:12px 14px;margin:14px 0;font-size:14.5px}.hubg{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px;margin:12px 0}';
async function hubPage(env, url, key) {
  const site = siteOf(env, url), H = HUBS[key];
  const rows = H.dates.map(d => '<tr><td><b>' + h(d[0]) + '</b></td><td>' + (d[1] ? h(d[1]) : '<span class="tba">Not shown yet. Confirm on <a href="' + h(H.official) + '" rel="noopener">' + h(H.officialName) + '</a></span>') + '</td></tr>').join('');
  const body = '<style>' + HUB_CSS + '</style><div class="crumbs"><a href="/">Home</a> › ' + h(H.short) + '</div>' +
    '<h1>' + h(H.h1) + '</h1><p class="lead">' + h(H.lead) + '</p>' +
    '<div class="hubn"><b>Last checked: ' + h(H.checked) + '.</b> We copy dates only from the official ' + h(H.body) + ' notice. Always confirm on <a href="' + h(H.official) + '" rel="noopener">' + h(H.officialName) + '</a> before you act.</div>' +
    '<h2>Important dates</h2><table class="hubt"><thead><tr><th>Event</th><th>Official date</th></tr></thead><tbody>' + rows + '</tbody></table>' +
    '<h2>Exam basics</h2><ul>' + H.facts.map(f => '<li>' + h(f) + '</li>').join('') + '</ul>' +
    '<h2>Free tools to start today</h2><div class="hubg">' + H.tools.map(t => '<a class="item" href="' + h(t[1]) + '"><b>' + h(t[0]) + '</b><span class="s">' + h(t[2]) + '</span></a>').join('') + '</div>' +
    '<h2>Frequently asked questions</h2>' + H.faq.map(f => '<p><strong>' + h(f[0]) + '</strong><br>' + h(f[1]) + '</p>').join('') +
    '<div class="cta"><b>Practise every day, not just before the exam.</b><p>Sign in with Gmail for 20 free questions a day, or go Premium for the full library.</p><div class="cta-row"><a class="btn" href="/#pricing">Go Premium</a><a class="btn" style="background:#fff" href="/?src=hub-' + h(key) + '#freeHub">Try free first</a></div></div>';
  const ld = [crumbLd(site, [['Home', '/'], [H.short, H.path]]),
    { '@context': 'https://schema.org', '@type': 'WebPage', name: H.title, url: site + H.path, description: H.desc, dateModified: '2026-11-26', publisher: orgLd(site) },
    { '@context': 'https://schema.org', '@type': 'FAQPage', mainEntity: H.faq.map(f => ({ '@type': 'Question', name: f[0], acceptedAnswer: { '@type': 'Answer', text: f[1] } })) }];
  return htmlResponse(shell(site, { title: H.title, desc: H.desc, path: H.path, body, ld }));
}

// ---------- Free Anki starter deck page (/anki) ----------
const ANKI_FAQ = [
  ['What is inside the free NEET PG 2027 Anki starter deck?', 'It has 104 high-yield flashcards across 19 subjects, from Anatomy to Radiology. The cards are mixed: exam traps, drugs, diagnoses, signs, numbers and one-liners.'],
  ['How do I import the .apkg file into Anki?', 'Install Anki (desktop or AnkiMobile or AnkiDroid), open it, then choose File > Import and select the .apkg file. Or just open the file with Anki on your phone.'],
  ['Is the deck really free?', 'Yes. Sign in once with Gmail and download it. There is no payment.'],
  ['Is this deck made from exam questions?', 'No. Each card is an original, short revision card on a commonly tested topic. We do not reproduce exam questions.'],
  ['Should I rely on it alone?', 'No. It is a starter deck. Use it with your standard textbooks and confirm exam details on the official NBEMS website.']
];
const ANKI_CSS = '<style>.ankg{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin:14px 0}.ankg img{width:100%;height:auto;border-radius:12px;border:1px solid #e3dcc8;display:block}.ankst{counter-reset:s;list-style:none;padding:0}.ankst li{counter-increment:s;margin:8px 0;padding-left:38px;position:relative}.ankst li:before{content:counter(s);position:absolute;left:0;top:0;width:26px;height:26px;border-radius:50%;background:#C9A24B;color:#0B1530;font-weight:700;text-align:center;line-height:26px;font-size:14px}.ankb{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}</style>';
async function ankiPage(env, url) {
  const site = siteOf(env, url);
  const body = ANKI_CSS + '<div class="crumbs"><a href="/">Home</a> › Free Anki deck</div>' +
    '<h1>Free NEET PG 2027 Anki starter deck (.apkg)</h1>' +
    '<p class="lead">104 high-yield flashcards across 19 subjects. Traps, drugs, diagnoses, signs and numbers, in one free deck for Anki.</p>' +
    '<div class="ankb"><a class="btn" href="/?src=anki-page&dl=anki#freeHub">Download free deck</a><a class="btn" style="background:#fff" href="#how">How to import</a></div>' +
    '<p class="pvn" style="font-size:13px;color:#666">Free. Sign in once with Gmail to download.</p>' +
    '<h2>What the cards look like</h2><div class="ankg"><img src="/anki-preview-1.png" alt="Anki card on axillary nerve injury" width="600" height="760" loading="lazy"><img src="/anki-preview-2.png" alt="Anki card on teratogenic drugs" width="600" height="760" loading="lazy"><img src="/anki-preview-3.png" alt="Anki card on Kawasaki disease" width="600" height="760" loading="lazy"></div>' +
    '<h2>What is inside</h2><ul><li><b>19 subjects:</b> Anatomy, Physiology, Biochemistry, Pathology, Pharmacology, Microbiology, Forensic Medicine, Community Medicine, Medicine, Surgery, Obstetrics and Gynaecology, Paediatrics, Orthopaedics, ENT, Ophthalmology, Dermatology, Psychiatry, Anaesthesia, Radiology.</li><li><b>Mixed card types:</b> exam traps, drugs and antidotes, classic diagnoses, clinical signs, numbers and cut-offs, mnemonics.</li><li>Every card ends with a short <b>Remember</b> line: the usual trap or a quick pearl.</li><li>Cards are shuffled across subjects, so each study session stays varied.</li></ul>' +
    '<h2 id="how">How to import it in Anki</h2><ol class="ankst"><li>Download the .apkg file from this page.</li><li>Install Anki: desktop, AnkiDroid (Android) or AnkiMobile (iPhone).</li><li>Open Anki and choose <b>File &gt; Import</b>, then pick the .apkg file. On a phone, open the file with Anki.</li><li>Study 20 new cards a day. Anki will bring each card back at the right time.</li></ol>' +
    '<h2>Frequently asked questions</h2>' + ANKI_FAQ.map(f => '<p><strong>' + h(f[0]) + '</strong><br>' + h(f[1]) + '</p>').join('') +
    '<div class="cta"><b>Want more than a starter deck?</b><p>Premium has the full flashcard library, question bank, tests and weekly PDFs.</p><div class="cta-row"><a class="btn" href="/#pricing">Go Premium</a><a class="btn" style="background:#fff" href="/?src=anki-page&dl=anki#freeHub">Get the free deck</a></div></div>';
  const ld = [crumbLd(site, [['Home', '/'], ['Free Anki deck', '/anki']]),
    { '@context': 'https://schema.org', '@type': 'WebPage', name: 'Free NEET PG 2027 Anki starter deck', url: site + '/anki', description: 'Free NEET PG 2027 Anki starter deck with 104 high-yield flashcards across 19 subjects.', dateModified: '2026-11-26', publisher: orgLd(site) },
    { '@context': 'https://schema.org', '@type': 'FAQPage', mainEntity: ANKI_FAQ.map(f => ({ '@type': 'Question', name: f[0], acceptedAnswer: { '@type': 'Answer', text: f[1] } })) }];
  return htmlResponse(shell(site, { title: 'Free NEET PG 2027 Anki Deck (.apkg): 104 High-Yield Cards | PPTNEETPGHUB',
    desc: 'Download a free NEET PG 2027 Anki starter deck: 104 high-yield flashcards across 19 subjects with exam traps, drugs, diagnoses and numbers.', path: '/anki', body, ld }));
}

// ---------- Public page for a Premium drop (made from the admin "Recent drops" tab) ----------
function dropFaq(raw) {
  return String(raw || '').split('\n').map(l => l.trim()).filter(Boolean).map(l => { const i = l.indexOf('|'); return i > 0 ? [l.slice(0, i).trim(), l.slice(i + 1).trim()] : null; }).filter(x => x && x[0] && x[1]).slice(0, 6);
}
// Free MCQs on a drop page. Saved by the admin as JSON text: [{q, o:[...], a:index, e}]. Up to 10 are shown.
function dropMcqs(raw) {
  let arr = [];
  try { arr = JSON.parse(String(raw || '[]')); } catch (e) { return []; }
  if (!Array.isArray(arr)) return [];
  return arr.map(x => ({ q: String((x && x.q) || ''), o: Array.isArray(x && x.o) ? x.o.map(String) : [], a: Number(x && x.a), e: String((x && x.e) || '') }))
    .filter(x => x.q && x.o.length >= 2 && x.o.length <= 6 && Number.isInteger(x.a) && x.a >= 0 && x.a < x.o.length).slice(0, 10);
}
function dropPreviews(raw) {
  return String(raw || '').split('\n').map(l => l.trim()).filter(k => /^drop-previews\/[a-z0-9._-]+\.(png|jpg|jpeg|webp)$/i.test(k)).slice(0, 3);
}
const PV_CSS = '<style>.pvs{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin:16px 0 6px}.pvs img{width:100%;height:auto;border-radius:10px;border:1px solid #e3e3e3;display:block;background:#f4f4f4}.pvn{font-size:12.5px;color:#666;margin:2px 0 12px}</style>';
async function handleDropPreview(env, key) {
  const k = decodeURIComponent(key || '');
  if (!/^drop-previews\/[a-z0-9._-]+\.(png|jpg|jpeg|webp)$/i.test(k)) return new Response('Not found', { status: 404 });
  const o = await env.FILES.get(k);
  if (!o) return new Response('Not found', { status: 404 });
  const ext = k.split('.').pop().toLowerCase();
  return new Response(o.body, { headers: { 'Content-Type': ext === 'png' ? 'image/png' : ext === 'webp' ? 'image/webp' : 'image/jpeg', 'Cache-Control': 'public, max-age=86400', 'X-Content-Type-Options': 'nosniff' } });
}
async function dropPage(env, url, slug) {
  const site = siteOf(env, url);
  const n = (await allPublished(env)).find(x => x.section === 'drops' && x.slug === slug);
  if (!n) return dropNotFound(site);
  const path = '/drops/' + n.slug;
  const faq = dropFaq(n.faq);
  const pv = dropPreviews(n.previews);
  const mcqs = dropMcqs(n.mcq);
  const others = (await allPublished(env)).filter(x => x.section === 'drops' && x.id !== n.id).slice(0, 4);
  const body = '<div class="crumbs"><a href="/">Home</a> › <a href="/drops">Premium drops</a> › ' + h(clip(n.title, 50)) + '</div>' +
    '<span class="pill g">Premium drop</span><span class="meta">' + (n.date ? 'Added: ' + h(niceDate(n.date)) : '') + '</span>' +
    '<h1>' + h(n.title) + '</h1><p class="lead">' + h(n.summary) + '</p>' + (pv.length ? PV_CSS + '<div class="pvs">' + pv.map((k, i) => '<img src="/dp/' + h(k) + '" alt="' + h(clip(n.title, 70)) + ' preview page ' + (i + 1) + '" loading="' + (i ? 'lazy' : 'eager') + '" width="600" height="848">').join('') + '</div><p class="pvn">Free preview pages. The complete file is inside Premium.</p><div class="cta-row" style="margin-bottom:14px"><a class="btn" href="/#pricing">Go Premium</a><a class="btn" style="background:#fff" href="/?src=drop-' + h(n.slug) + '#freeHub">Try free first</a></div>' : '') + '<div class="body">' + renderBody(n.body) + '</div>' +
    (mcqs.length ? '<h2>Free practice MCQs</h2><p class="meta">Try each question first, then open the answer. ' + mcqs.length + ' free questions from this resource.</p>' + mcqs.map((m, i) => mcqHtml((i + 1) + '. ' + m.q, m.o, m.a, m.e)).join('') : '') +
    (faq.length ? '<h2>Frequently asked questions</h2>' + faq.map(f => '<p><strong>' + h(f[0]) + '</strong><br>' + h(f[1]) + '</p>').join('') : '') +
    '<div class="cta"><b>Get the full resource in Premium</b><p>This page shows a short preview. The complete file, with the rest of the library, is inside PPTNEETPGHUB Premium.</p><div class="cta-row"><a class="btn" href="/#pricing">Go Premium</a><a class="btn" style="background:#fff" href="/?src=drop-' + h(n.slug) + '#freeHub">Try free first</a></div></div>' +
    (others.length ? '<h2>More Premium drops</h2>' + others.map(o => '<a class="item" href="/drops/' + h(o.slug) + '"><span class="pill g">Premium drop</span><b>' + h(o.title) + '</b><span class="s">' + h(clip(o.summary, 110)) + '</span></a>').join('') : '');
  const ld = [{ '@context': 'https://schema.org', '@type': 'Article', headline: clip(n.title, 110), description: clip(n.summary, 200), image: pv.length ? pv.map(k => site + '/dp/' + k) : undefined, datePublished: n.date || undefined, dateModified: (n.updatedAt || n.date || '').slice(0, 10) || undefined, mainEntityOfPage: site + path, author: orgLd(site), publisher: orgLd(site) },
    crumbLd(site, [['Home', '/'], ['Premium drops', '/drops'], [clip(n.title, 60), path]])];
  if (faq.length) ld.push({ '@context': 'https://schema.org', '@type': 'FAQPage', mainEntity: faq.map(f => ({ '@type': 'Question', name: f[0], acceptedAnswer: { '@type': 'Answer', text: f[1] } })) });
  if (mcqs.length) ld.push({ '@context': 'https://schema.org', '@type': 'Quiz', name: clip(n.title, 100) + ': free practice MCQs', educationalLevel: 'Postgraduate medical entrance', about: { '@type': 'Thing', name: clip(n.title, 100) },
    hasPart: mcqs.map(m => ({ '@type': 'Question', eduQuestionType: 'Multiple choice', name: m.q, text: m.q,
      suggestedAnswer: m.o.filter((o, k) => k !== m.a).map(o => ({ '@type': 'Answer', text: o })),
      acceptedAnswer: { '@type': 'Answer', text: m.o[m.a], comment: m.e ? { '@type': 'Comment', text: m.e } : undefined } })) });
  return htmlResponse(shell(site, { title: clip(n.title, 60) + ' | PPTNEETPGHUB', desc: clip(n.summary || n.title, 160), path, ogType: 'article', body, ld }));
}
async function dropsHubPage(env, url) {
  const site = siteOf(env, url);
  const list = (await allPublished(env)).filter(x => x.section === 'drops');
  const faq = [
    ['Where can I get NEET PG 2027 PDFs and notes?', 'PPTNEETPGHUB shares new high-yield PDFs and notes for NEET PG 2027. Each page here shows a free preview, and the complete files are inside Premium.'],
    ['Is there anything free?', 'Yes. Sign in with Gmail on the home page for the free section: 20 practice questions every day, a weekly mock test and a new short high-yield PDF every week.'],
    ['How often are new PDFs added?', 'New drops are added regularly. Premium members get more PDFs every week than the free section.'],
    ['What are PYT sheets?', 'PYT means Previous Year Topics. A PYT sheet lists the topics NEET PG asked most often in past years, with the key points to revise for each.']
  ];
  const body = '<div class="crumbs"><a href="/">Home</a> › Premium drops</div>' +
    '<h1>NEET PG 2027 PDFs, notes and high-yield sheets</h1>' +
    '<p class="lead">Every new PDF and high-yield sheet we add for NEET PG 2027, with a free preview on each page. The complete files are inside PPTNEETPGHUB Premium.</p>' +
    (list.length ? list.map(n => '<a class="item" href="/drops/' + h(n.slug) + '"><span class="pill g">Premium drop</span><span class="meta">' + h(niceDate(n.date)) + '</span><b>' + h(n.title) + '</b><span class="s">' + h(clip(n.summary, 150)) + '</span></a>').join('') : '<p>New drops will appear here soon.</p>') +
    '<h2>Frequently asked questions</h2>' + faq.map(f => '<p><strong>' + h(f[0]) + '</strong><br>' + h(f[1]) + '</p>').join('') +
    '<div class="cta"><b>Want every PDF in one place?</b><p>Premium has the full library, question bank, tests and flashcards. Or start free with 20 questions a day.</p><div class="cta-row"><a class="btn" href="/#pricing">Go Premium</a><a class="btn" style="background:#fff" href="/#freeHub">Try free first</a></div></div>';
  const ld = [crumbLd(site, [['Home', '/'], ['Premium drops', '/drops']]),
    { '@context': 'https://schema.org', '@type': 'FAQPage', mainEntity: faq.map(f => ({ '@type': 'Question', name: f[0], acceptedAnswer: { '@type': 'Answer', text: f[1] } })) }];
  if (list.length) ld.push({ '@context': 'https://schema.org', '@type': 'ItemList', itemListElement: list.slice(0, 50).map((n, i) => ({ '@type': 'ListItem', position: i + 1, url: site + '/drops/' + n.slug, name: n.title })) });
  return htmlResponse(shell(site, { title: 'NEET PG 2027 PDFs, Notes & High-Yield Sheets | PPTNEETPGHUB',
    desc: 'NEET PG 2027 PDFs, notes and high-yield PYT sheets with a free preview on every page. Full files inside PPTNEETPGHUB Premium.', path: '/drops', noindex: !list.length, body, ld }));
}
function dropNotFound(site) {
  return htmlResponse(shell(site, { title: 'Page not found | PPTNEETPGHUB', desc: 'This page was not found.', path: '/', noindex: true,
    body: '<h1>Page not found</h1><p class="lead">That page does not exist or is no longer published.</p><p><a href="/">Back to home</a></p>' }), 404);
}

async function sitemapXml(env, url) {
  const site = siteOf(env, url);
  const everything = await allPublished(env);
  const news = everything.filter(n => n.section === 'news');
  const coun = everything.filter(n => n.section === 'counselling' && n.slug !== 'counselling');
  const tips = everything.filter(n => n.section === 'tips');
  const guide = everything.find(n => n.slug === 'counselling' && n.section === 'counselling');
  const last = (l) => (l.length ? (l[0].updatedAt || '').slice(0, 10) : '');
  const rows = site.soon
    ? [{ loc: '/news', mod: last(news) }, { loc: '/counselling', mod: guide ? (guide.updatedAt || '').slice(0, 10) : last(coun) }, { loc: '/study-tips', mod: last(tips) }]
    : [{ loc: '/', mod: '' }, { loc: '/terms', mod: '' }, { loc: '/privacy', mod: '' }, { loc: '/refund', mod: '' }, { loc: '/calculators', mod: '' }, { loc: '/news', mod: last(news) }, { loc: '/counselling', mod: guide ? (guide.updatedAt || '').slice(0, 10) : last(coun) }, { loc: '/study-tips', mod: last(tips) }];
  if (!site.soon) CALCS.forEach(c => rows.push({ loc: '/calculators/' + c.slug, mod: '' }));
  if (!site.soon) rows.push({ loc: '/calculators/' + PACE_SLUG, mod: '' });
  if (!site.soon) rows.push({ loc: '/anki', mod: '2026-11-26' });
  if (!site.soon) { rows.push({ loc: '/neet-pg-2027', mod: '2026-11-26' }); rows.push({ loc: '/inicet-2027', mod: '2026-11-26' }); }
  if (!site.soon) { try { await addSeoRows(env, rows, tips); } catch (e) { /* the rest of the sitemap still works */ } }
  news.forEach(n => rows.push({ loc: '/news/' + n.slug, mod: (n.updatedAt || n.date || '').slice(0, 10) }));
  coun.forEach(n => rows.push({ loc: '/counselling/' + n.slug, mod: (n.updatedAt || n.date || '').slice(0, 10) }));
  tips.forEach(n => rows.push({ loc: '/study-tips/' + n.slug, mod: (n.updatedAt || n.date || '').slice(0, 10) }));
  if (!site.soon && everything.some(n => n.section === 'drops')) rows.push({ loc: '/drops', mod: (everything.filter(n => n.section === 'drops')[0].updatedAt || '').slice(0, 10) });
  everything.filter(n => n.section === 'drops').forEach(n => rows.push({ loc: '/drops/' + n.slug, mod: (n.updatedAt || n.date || '').slice(0, 10) }));
  const xml = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
    rows.map(r => '<url><loc>' + h(site + r.loc) + '</loc>' + (r.mod ? '<lastmod>' + h(r.mod) + '</lastmod>' : '') + '</url>').join('\n') + '\n</urlset>';
  return new Response(xml, { status: 200, headers: { 'Content-Type': 'application/xml; charset=utf-8' } });
}
function robotsTxt(env, url) {
  const site = siteOf(env, url);
  return new Response('User-agent: *\nAllow: /\nDisallow: /admin.html\nDisallow: /api/\nDisallow: /app/\n\nSitemap: ' + site + '/sitemap.xml\n', { status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'public, max-age=3600' } });
}
async function latestJson(env, url) {
  const n = Math.max(1, Math.min(10, parseInt(url.searchParams.get('limit') || '3', 10) || 3));
  const all = (await allPublished(env)).filter(x => x.section === 'news').slice(0, n);
  return new Response(JSON.stringify({ items: all.map(x => ({ title: x.title, slug: x.slug, category: x.category, date: x.date })) }), { status: 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' } });
}

// ---------- Quick calculators (free, no sign-in, runs in the browser) ----------
const CALC_DISCLAIMER = 'For exam practice and learning only. Not for clinical decisions. Always follow your hospital protocol and the treating team.';
const CALCS = [
  { slug: 'curb-65-calculator', name: 'CURB-65', type: 'check', unit: 'points',
    title: 'CURB-65 Calculator: Pneumonia Severity Score', short: 'CURB-65 pneumonia severity score',
    desc: 'Free CURB-65 calculator for community-acquired pneumonia. Tick Confusion, Urea, Respiratory rate, Blood pressure and Age 65 to get the score and the usual disposition.',
    lead: 'Tick every item that applies to the patient. The score and what it usually means appear below.',
    fields: [
      { l: 'Confusion', s: 'New disorientation to person, place or time', v: 1 },
      { l: 'Urea raised', s: 'Urea > 7 mmol/L (BUN > 19 mg/dL)', v: 1 },
      { l: 'Respiratory rate 30 or more', s: 'Breaths per minute', v: 1 },
      { l: 'Low blood pressure', s: 'Systolic < 90 or diastolic 60 or less mmHg', v: 1 },
      { l: 'Age 65 or more', s: 'Years', v: 1 }],
    what: ['CURB-65 is a 5-point score used to judge how serious community-acquired pneumonia (CAP) is. Each item that is present adds 1 point: Confusion, Urea, Respiratory rate, Blood pressure and age 65 or more.',
      'Score 0 to 1: low risk, usually outpatient treatment. Score 2: short inpatient stay or closely supervised treatment. Score 3 or more: severe pneumonia, consider ICU.'],
    pearl: 'NEET PG often asks the score cut-offs and the five items. Remember C-U-R-B-65 and that 3 or more is severe.',
    faq: [['What does CURB-65 stand for?', 'Confusion, Urea, Respiratory rate, Blood pressure, and age 65 or more.'],
      ['What is a high CURB-65 score?', 'A score of 3 or more is severe pneumonia, and ICU care should be considered.']] },
  { slug: 'wells-score-pulmonary-embolism-calculator', name: 'Wells score (PE)', type: 'check', unit: 'points',
    title: 'Wells Score Calculator for Pulmonary Embolism (PE)', short: 'Wells criteria for pulmonary embolism',
    desc: 'Free Wells score calculator for pulmonary embolism. Tick the criteria to get the score, PE likely or unlikely, and the usual next test.',
    lead: 'Tick every criterion that applies. The score and the usual next step appear below.',
    fields: [
      { l: 'Clinical signs of DVT', s: 'Leg swelling and pain on palpation of deep veins', v: 3 },
      { l: 'PE is the most likely diagnosis', s: 'An alternative diagnosis is less likely than PE', v: 3 },
      { l: 'Heart rate above 100', s: 'Beats per minute', v: 1.5 },
      { l: 'Immobilisation or recent surgery', s: 'Bed rest 3 days or more, or surgery in the past 4 weeks', v: 1.5 },
      { l: 'Previous DVT or PE', s: 'Earlier confirmed event', v: 1.5 },
      { l: 'Haemoptysis', s: 'Coughing up blood', v: 1 },
      { l: 'Malignancy', s: 'On treatment, treated in the last 6 months, or palliative', v: 1 }],
    what: ['The Wells score estimates how likely a pulmonary embolism (PE) is before any test is done. Seven criteria add up to a score of up to 12.5.',
      'Two-tier use: a score above 4 means PE likely, so go to CT pulmonary angiography (CTPA), the investigation of choice. A score of 4 or less means PE unlikely, and a D-dimer is the usual next step.',
      'Three-tier use: below 2 is low probability, 2 to 6 is moderate, and above 6 is high.'],
    pearl: 'Remember that the PE-likely cut-off is above 4. The classic S1Q3T3 ECG is insensitive, and sinus tachycardia is the most common ECG finding in PE.',
    faq: [['What Wells score means PE is likely?', 'Above 4 on the two-tier Wells score means PE likely, and CTPA is the usual next test.'],
      ['What is the maximum Wells score for PE?', 'The maximum is 12.5 points.']] },
  { slug: 'glasgow-coma-scale-calculator', name: 'Glasgow Coma Scale', type: 'radio', unit: '',
    title: 'Glasgow Coma Scale (GCS) Calculator', short: 'Glasgow Coma Scale score',
    desc: 'Free Glasgow Coma Scale calculator. Choose the best Eye, Verbal and Motor response to get the GCS total from 3 to 15 and its severity group.',
    lead: 'Choose the best response in each of the three groups. The total appears below.',
    groups: [
      { l: 'Eye opening (E)', n: 'e', o: [['Spontaneous', 4], ['To voice', 3], ['To pain', 2], ['None', 1]] },
      { l: 'Verbal response (V)', n: 'v', o: [['Oriented', 5], ['Confused', 4], ['Inappropriate words', 3], ['Incomprehensible sounds', 2], ['None', 1]] },
      { l: 'Motor response (M)', n: 'm', o: [['Obeys commands', 6], ['Localises pain', 5], ['Withdraws from pain', 4], ['Abnormal flexion (decorticate)', 3], ['Extension (decerebrate)', 2], ['None', 1]] }],
    what: ['The Glasgow Coma Scale (GCS) measures level of consciousness using three responses: Eye opening (1 to 4), Verbal (1 to 5) and Motor (1 to 6). The total runs from 3 to 15.',
      'Usual groups: 13 to 15 mild, 9 to 12 moderate, and 8 or less severe (coma). A GCS of 8 or less is the classic point to think about securing the airway.',
      'Write the score as its parts, for example E3 V4 M5 = 12. The motor score is the best response, and it is the strongest predictor of outcome.'],
    pearl: 'Lowest possible GCS is 3, not 0. Use the best motor response, and note the parts as well as the total.',
    faq: [['What is the lowest GCS score?', 'The lowest possible score is 3, with E1 V1 M1.'],
      ['What GCS is severe head injury?', 'A GCS of 8 or less is usually called severe.']] },
  { slug: 'apgar-score-calculator', name: 'Apgar score', type: 'radio', unit: '',
    title: 'Apgar Score Calculator for Newborns', short: 'Apgar score for the newborn',
    desc: 'Free Apgar score calculator. Score Appearance, Pulse, Grimace, Activity and Respiration to get the total out of 10 and what it usually means.',
    lead: 'Choose one option in each of the five groups. The total out of 10 appears below.',
    groups: [
      { l: 'Appearance (colour)', n: 'a', o: [['Blue or pale all over', 0], ['Body pink, hands and feet blue', 1], ['Pink all over', 2]] },
      { l: 'Pulse (heart rate)', n: 'p', o: [['Absent', 0], ['Below 100 per minute', 1], ['100 or more per minute', 2]] },
      { l: 'Grimace (reflex response)', n: 'g', o: [['No response', 0], ['Grimace or weak response', 1], ['Cry, cough or sneeze', 2]] },
      { l: 'Activity (muscle tone)', n: 'c', o: [['Limp', 0], ['Some flexion of limbs', 1], ['Active movement', 2]] },
      { l: 'Respiration (breathing)', n: 'r', o: [['Absent', 0], ['Weak or irregular', 1], ['Good, strong cry', 2]] }],
    what: ['The Apgar score is a quick check of a newborn. It is scored at 1 minute and again at 5 minutes. Each of the five signs gets 0, 1 or 2 points. APGAR stands for Appearance, Pulse, Grimace, Activity and Respiration.',
      'Usual groups: 7 to 10 reassuring, 4 to 6 moderately low (the baby may need help), and 0 to 3 very low (needs immediate resuscitation).',
      'The score should not delay resuscitation. Start resuscitation when needed, without waiting for the 1-minute score.'],
    pearl: 'Know the five signs in the APGAR order and the groups 7 to 10, 4 to 6 and 0 to 3. Heart rate and respiration are the signs that guide resuscitation first.',
    faq: [['What does APGAR stand for?', 'Appearance, Pulse, Grimace, Activity and Respiration.'],
      ['When is the Apgar score taken?', 'At 1 minute and 5 minutes after birth.']] }
  ,{ slug: 'child-pugh-score-calculator', name: 'Child-Pugh score', type: 'radio', unit: '',
    title: 'Child-Pugh Score Calculator for Cirrhosis', short: 'Child-Pugh class A, B or C',
    desc: 'Free Child-Pugh score calculator. Choose bilirubin, albumin, INR, ascites and encephalopathy to get the score and class A, B or C.',
    lead: 'Choose one option in each of the five groups. The score and class appear below.',
    groups: [
      { l: 'Bilirubin (mg/dL)', n: 'b', o: [['Below 2', 1], ['2 to 3', 2], ['Above 3', 3]] },
      { l: 'Albumin (g/dL)', n: 'a', o: [['Above 3.5', 1], ['2.8 to 3.5', 2], ['Below 2.8', 3]] },
      { l: 'INR', n: 'i', o: [['Below 1.7', 1], ['1.7 to 2.3', 2], ['Above 2.3', 3]] },
      { l: 'Ascites', n: 's', o: [['None', 1], ['Mild, or controlled with diuretics', 2], ['Moderate to severe, or refractory', 3]] },
      { l: 'Hepatic encephalopathy', n: 'e', o: [['None', 1], ['Grade 1 to 2, or controlled with drugs', 2], ['Grade 3 to 4, or refractory', 3]] }],
    what: ['The Child-Pugh score grades the severity of cirrhosis using five items: bilirubin, albumin, INR (or prothrombin time), ascites and encephalopathy. Each item scores 1 to 3, so the total runs from 5 to 15.',
      'Class A is 5 to 6 (well compensated), class B is 7 to 9 (significant functional compromise) and class C is 10 to 15 (decompensated, poor outcome).',
      'It is used to judge surgical risk in a cirrhotic patient and to guide transplant referral.'],
    pearl: 'Remember the cut-offs 5 to 6, 7 to 9 and 10 to 15, and the five items: bilirubin, albumin, INR, ascites, encephalopathy. Child-Pugh class C is a high-risk patient for elective surgery.',
    faq: [['What is the Child-Pugh score used for?', 'It grades the severity of cirrhosis and helps judge surgical risk and prognosis.'],
      ['Which Child-Pugh score is class C?', 'A total of 10 to 15 points is class C.']] }
  ,{ slug: 'alvarado-score-calculator', name: 'Alvarado score', type: 'check', unit: 'points',
    title: 'Alvarado Score Calculator for Appendicitis', short: 'Alvarado (MANTRELS) score for appendicitis',
    desc: 'Free Alvarado score calculator for acute appendicitis. Tick the MANTRELS features to get the score out of 10 and what it usually means.',
    lead: 'Tick every feature that is present. The score and the usual next step appear below.',
    fields: [
      { l: 'Migration of pain to the right iliac fossa', s: 'Pain starts around the umbilicus and moves', v: 1 },
      { l: 'Anorexia', s: 'Loss of appetite', v: 1 },
      { l: 'Nausea or vomiting', s: 'Either one', v: 1 },
      { l: 'Tenderness in the right iliac fossa', s: 'Counts 2 points', v: 2 },
      { l: 'Rebound tenderness', s: 'Pain on release of pressure', v: 1 },
      { l: 'Elevated temperature', s: 'Above 37.3 °C (99.1 °F)', v: 1 },
      { l: 'Leucocytosis', s: 'White cell count above 10,000 per µL (counts 2 points)', v: 2 },
      { l: 'Shift to the left', s: 'Neutrophils above 75%', v: 1 }],
    what: ['The Alvarado score (MANTRELS) estimates the probability of acute appendicitis from eight features. Two items count 2 points (tenderness in the right iliac fossa and leucocytosis) and six count 1 point, so the maximum is 10.',
      'Usual groups: 1 to 4 appendicitis unlikely, 5 to 6 possible (imaging such as ultrasound or CT helps), 7 to 8 probable, and 9 to 10 very probable. A score of 7 or more suggests high probability and surgical review.',
      'Ultrasound is the first-line imaging in children, young women and pregnancy.'],
    pearl: 'MANTRELS: Migration, Anorexia, Nausea, Tenderness (2), Rebound, Elevated temperature, Leucocytosis (2), Shift to left. A score of 7 or more means high probability.',
    faq: [['What does MANTRELS stand for?', 'Migration of pain, Anorexia, Nausea or vomiting, Tenderness in the right iliac fossa, Rebound tenderness, Elevated temperature, Leucocytosis, and Shift to the left.'],
      ['What is the maximum Alvarado score?', 'The maximum is 10 points.']] }
  ,{ slug: 'bishop-score-calculator', name: 'Bishop score', type: 'radio', unit: '',
    title: 'Bishop Score Calculator for Induction of Labour', short: 'Bishop score for cervical readiness',
    desc: 'Free Bishop score calculator. Score dilatation, effacement, station, consistency and position to see if the cervix is favourable for induction.',
    lead: 'Choose one option in each of the five groups. The score and the usual meaning appear below.',
    groups: [
      { l: 'Cervical dilatation', n: 'd', o: [['Closed', 0], ['1 to 2 cm', 1], ['3 to 4 cm', 2], ['5 cm or more', 3]] },
      { l: 'Effacement', n: 'e', o: [['0 to 30%', 0], ['40 to 50%', 1], ['60 to 70%', 2], ['80% or more', 3]] },
      { l: 'Station of the head', n: 's', o: [['−3', 0], ['−2', 1], ['−1 or 0', 2], ['+1 or +2', 3]] },
      { l: 'Cervical consistency', n: 'c', o: [['Firm', 0], ['Medium', 1], ['Soft', 2]] },
      { l: 'Cervical position', n: 'p', o: [['Posterior', 0], ['Mid-position', 1], ['Anterior', 2]] }],
    what: ['The Bishop score judges how ready the cervix is for labour using dilatation, effacement, station, consistency and position. The total runs from 0 to 13.',
      'A score of 8 or more is a favourable cervix, and induction is likely to succeed. A score of 5 or less is unfavourable, and the cervix is usually ripened first with a prostaglandin or a Foley catheter. 6 to 7 is intermediate.',
      'The modified Bishop score (Calkins) uses only dilatation, cervical length, station and consistency, so use the version your exam expects.'],
    pearl: 'Bishop 8 or more = favourable cervix, induce with oxytocin. Bishop 5 or less = unfavourable, ripen the cervix first (prostaglandin E2 or misoprostol, or Foley catheter).',
    faq: [['What Bishop score is favourable?', 'A score of 8 or more means a favourable cervix, and induction is likely to succeed.'],
      ['What do you do if the Bishop score is low?', 'Ripen the cervix first with a prostaglandin or a Foley catheter before oxytocin.']] }
];

// ---------- Calculator pages: scoring table, "what the score means" table and extra questions (SEO content) ----------
const CALC_RES = {
  'curb-65-calculator': { h: 'What the CURB-65 score means', rows: [['0 to 1', 'Low risk', 'Usually outpatient treatment'], ['2', 'Moderate risk', 'Short inpatient stay or closely supervised treatment'], ['3 to 5', 'Severe pneumonia', 'Consider ICU care']] },
  'wells-score-pulmonary-embolism-calculator': { h: 'What the Wells score means', rows: [['4 or less', 'PE unlikely (two-tier)', 'D-dimer is the usual next step'], ['Above 4', 'PE likely (two-tier)', 'CT pulmonary angiography (CTPA)'], ['Below 2', 'Low probability (three-tier)', ''], ['2 to 6', 'Moderate probability (three-tier)', ''], ['Above 6', 'High probability (three-tier)', '']] },
  'glasgow-coma-scale-calculator': { h: 'What the GCS total means', rows: [['13 to 15', 'Mild', ''], ['9 to 12', 'Moderate', ''], ['3 to 8', 'Severe (coma)', 'Think about securing the airway']] },
  'apgar-score-calculator': { h: 'What the Apgar score means', rows: [['7 to 10', 'Reassuring', 'Usually normal adaptation to life outside the womb'], ['4 to 6', 'Moderately low', 'The baby may need help with breathing or stimulation'], ['0 to 3', 'Very low', 'Needs immediate resuscitation']] },
  'child-pugh-score-calculator': { h: 'What the Child-Pugh class means', rows: [['5 to 6', 'Class A', 'Well compensated'], ['7 to 9', 'Class B', 'Significant functional compromise'], ['10 to 15', 'Class C', 'Decompensated, poor outcome, high surgical risk']] },
  'alvarado-score-calculator': { h: 'What the Alvarado score means', rows: [['1 to 4', 'Appendicitis unlikely', ''], ['5 to 6', 'Appendicitis possible', 'Imaging such as ultrasound or CT helps'], ['7 to 8', 'Appendicitis probable', 'Surgical review'], ['9 to 10', 'Appendicitis very probable', 'Surgical review']] },
  'bishop-score-calculator': { h: 'What the Bishop score means', rows: [['8 or more', 'Favourable cervix', 'Induction is likely to succeed'], ['6 to 7', 'Intermediate', ''], ['5 or less', 'Unfavourable cervix', 'Ripen first with a prostaglandin or a Foley catheter']] }
};
const CALC_FAQ2 = {
  'curb-65-calculator': [['Is CURB-65 used for hospital-acquired pneumonia?', 'No. It is meant for community-acquired pneumonia.'], ['What urea level counts in CURB-65?', 'Urea above 7 mmol/L (BUN above 19 mg/dL).'], ['What is CRB-65?', 'A version of the score without urea, so it can be used where blood tests are not available.']],
  'wells-score-pulmonary-embolism-calculator': [['What is the investigation of choice for pulmonary embolism?', 'CT pulmonary angiography (CTPA).'], ['What is the next test if PE is unlikely on the Wells score?', 'A D-dimer is the usual next step.'], ['What is the most common ECG finding in PE?', 'Sinus tachycardia. The classic S1Q3T3 pattern is insensitive.']],
  'glasgow-coma-scale-calculator': [['What is the highest GCS score?', '15, which is E4 V5 M6.'], ['Which part of the GCS predicts outcome best?', 'The best motor response.'], ['How should the GCS be written?', 'As its parts as well as the total, for example E3 V4 M5 = 12.']],
  'apgar-score-calculator': [['What Apgar score is normal?', 'A score of 7 to 10 is reassuring.'], ['Should resuscitation wait for the Apgar score?', 'No. Start resuscitation when needed, without waiting for the 1-minute score.'], ['Which Apgar signs guide resuscitation first?', 'Heart rate and respiration.']],
  'child-pugh-score-calculator': [['Which five items does the Child-Pugh score use?', 'Bilirubin, albumin, INR (or prothrombin time), ascites and hepatic encephalopathy.'], ['What is the range of the Child-Pugh score?', '5 to 15 points.'], ['Is Child-Pugh class C high risk for elective surgery?', 'Yes. Class C is a high-risk patient.']],
  'alvarado-score-calculator': [['Which Alvarado items count 2 points?', 'Tenderness in the right iliac fossa and leucocytosis.'], ['Which Alvarado score suggests surgical review?', 'A score of 7 or more suggests a high probability of appendicitis.'], ['Which imaging is first line for suspected appendicitis in children, young women and pregnancy?', 'Ultrasound.']],
  'bishop-score-calculator': [['What is the range of the Bishop score?', '0 to 13.'], ['What does a Bishop score of 6 to 7 mean?', 'It is intermediate, between an unfavourable and a favourable cervix.'], ['What is the modified Bishop score?', 'A version that uses only dilatation, cervical length, station and consistency.']]
};
const CALC_CSS2 = '.tw{overflow-x:auto;-webkit-overflow-scrolling:touch;margin:10px 0 18px}.ctbl{width:100%;border-collapse:collapse;font-size:14px;background:#fff;border:1px solid #E3DCC8}.ctbl th{background:#0A1830;color:#fff;text-align:left;padding:9px 10px;font-size:13px;vertical-align:bottom}.ctbl td{padding:9px 10px;border-top:1px solid #EFE8D6;vertical-align:top;line-height:1.4;word-break:normal;overflow-wrap:normal;hyphens:none}.ctbl th:last-child,.ctbl td:last-child.pt{white-space:nowrap;width:1%;text-align:center}.ctbl td.sc{white-space:nowrap;font-weight:700;color:#0B6F66}.ctbl td.it{font-weight:700;color:#0B6F66;width:34%}@media(max-width:480px){.ctbl{font-size:13px}.ctbl th,.ctbl td{padding:8px 7px}}';
function calcScoreTable(c) {
  const rows = c.type === 'check'
    ? c.fields.map(f => '<tr><td class="it">' + h(f.l) + '</td><td>' + h(f.s) + '</td><td class="pt">' + (f.v > 0 ? '+' + f.v : '0') + '</td></tr>').join('')
    : c.groups.map(g => g.o.map((o, i) => '<tr><td class="it">' + (i === 0 ? h(g.l) : '') + '</td><td>' + h(o[0]) + '</td><td class="pt">' + o[1] + '</td></tr>').join('')).join('');
  return '<h2>How the ' + h(c.name) + ' is calculated</h2><div class="tw"><table class="ctbl"><tr><th>' + (c.type === 'check' ? 'Item' : 'Parameter') + '</th><th>' + (c.type === 'check' ? 'Detail' : 'Finding') + '</th><th>Points</th></tr>' + rows + '</table></div>';
}
function calcResTable(c) {
  const r = CALC_RES[c.slug]; if (!r) return '';
  return '<h2>' + h(r.h) + '</h2><div class="tw"><table class="ctbl"><tr><th>Score</th><th>Meaning</th><th>Usual next step</th></tr>' +
    r.rows.map(x => '<tr><td class="sc">' + h(x[0]) + '</td><td>' + h(x[1]) + '</td><td>' + h(x[2] || '-') + '</td></tr>').join('') + '</table></div>';
}
const CALC_CSS = '.calc{margin:18px 0}.copt{display:flex;align-items:center;gap:12px;background:#fff;border:1.5px solid #E3DCC8;border-radius:14px;padding:13px 14px;margin-bottom:9px;cursor:pointer;-webkit-tap-highlight-color:transparent}.copt.on{border-color:#0F8F83;background:#EAF7F4}.copt input{width:20px;height:20px;accent-color:#0F8F83;flex:none;margin:0}.copt span{flex:1;min-width:0}.copt b{display:block;font-size:15px;color:#0A1830}.copt em{display:block;font-style:normal;font-size:12.5px;color:#6E7A8A;margin-top:1px}.copt i{font-style:normal;font-weight:700;font-size:13px;color:#0B6F66;background:#DDF3EF;border-radius:10px;padding:2px 9px;flex:none}fieldset.cgrp{border:0;margin:0 0 16px;padding:0;min-width:0}fieldset.cgrp legend{font-weight:700;color:#0A1830;font-size:15px;margin-bottom:8px;padding:0}.cres{position:sticky;bottom:10px;background:#0A1830;color:#fff;border-radius:18px;padding:16px 18px;margin:16px 0;box-shadow:0 10px 28px rgba(10,24,48,.3)}.cres .sc{font-size:38px;font-weight:800;line-height:1;color:#EACF85}.cres .sc small{font-size:15px;color:#A9B6CE;font-weight:600;margin-left:6px}.cres .lv{font-weight:700;font-size:16px;margin-top:6px}.cres p{margin:4px 0 0;font-size:14px;color:#C5CFE2}.cres .rs{margin-top:10px;background:transparent;border:1.5px solid rgba(255,255,255,.35);color:#fff;border-radius:20px;padding:6px 14px;font:inherit;font-size:13px;cursor:pointer}.pearlbox{background:#FFF8E8;border:1px solid #EADFC0;border-left:4px solid #C9A24B;border-radius:12px;padding:12px 14px;margin:18px 0;font-size:15px}.disc{font-size:12.5px;color:#6E7A8A;margin:14px 0}.cgrid{display:grid;gap:10px}';
const CALC_JS = `(function(){var root=document.getElementById('calc');if(!root)return;var kind=root.getAttribute('data-calc');var out=document.getElementById('cres');
function f(n){return (Math.round(n*10)/10).toString();}
function sum(){var t=0;root.querySelectorAll('input:checked').forEach(function(i){t+=parseFloat(i.value)||0;});return t;}
function pick(n){var e=root.querySelector('input[name="'+n+'"]:checked');return e?parseFloat(e.value):null;}
function show(sc,max,lv,tx){out.innerHTML='<div class="sc">'+sc+(max?'<small>/ '+max+'</small>':'')+'</div><div class="lv">'+lv+'</div><p>'+tx+'</p><button type="button" class="rs" id="crs">Reset</button>';document.getElementById('crs').onclick=reset;}
function wait(t){out.innerHTML='<div class="lv">'+t+'</div>';}
function reset(){root.querySelectorAll('input').forEach(function(i){i.checked=false;});paint();upd();window.scrollTo({top:root.offsetTop-70,behavior:'smooth'});}
function paint(){root.querySelectorAll('.copt').forEach(function(l){var i=l.querySelector('input');l.classList.toggle('on',!!(i&&i.checked));});}
function upd(){paint();
if(kind==='curb-65'){var s=sum();var lv,tx;if(s<=1){lv='Low risk';tx='Usually outpatient treatment.';}else if(s===2){lv='Moderate risk';tx='Short inpatient stay or closely supervised treatment.';}else{lv='Severe pneumonia';tx='Consider ICU care.';}show(f(s),5,lv,tx);}
else if(kind==='wells-pe'){var w=sum();var two=w>4?'PE likely. Go to CT pulmonary angiography (CTPA).':'PE unlikely. D-dimer is the usual next step.';var three=w<2?'Low':(w<=6?'Moderate':'High');show(f(w),12.5,w>4?'PE likely':'PE unlikely',two+' Three-tier group: '+three+' probability.');}
else if(kind==='gcs'){var e=pick('e'),v=pick('v'),m=pick('m');if(e===null||v===null||m===null){wait('Choose one option in each of the three groups.');return;}var g=e+v+m;var lv2=g>=13?'Mild':(g>=9?'Moderate':'Severe (coma)');var tx2='E'+e+' V'+v+' M'+m+' = '+g+'.'+(g<=8?' A GCS of 8 or less is the classic point to think about securing the airway.':'');show(g,15,lv2,tx2);}
else if(kind==='apgar'){var ks=['a','p','g','c','r'],t=0;for(var k=0;k<ks.length;k++){var x=pick(ks[k]);if(x===null){wait('Choose one option in each of the five groups.');return;}t+=x;}var lv3=t>=7?'Reassuring':(t>=4?'Moderately low':'Very low');var tx3=t>=7?'Usually normal adaptation to life outside the womb.':(t>=4?'The baby may need help with breathing or stimulation.':'Needs immediate resuscitation.');show(t,10,lv3,tx3);}
else if(kind==='child-pugh'){var kc=['b','a','i','s','e'],tc=0;for(var m=0;m<kc.length;m++){var y=pick(kc[m]);if(y===null){wait('Choose one option in each of the five groups.');return;}tc+=y;}var lc=tc<=6?'Class A':(tc<=9?'Class B':'Class C');var xc=tc<=6?'Well-compensated liver disease.':(tc<=9?'Significant functional compromise.':'Decompensated disease with a poor outcome. High risk for elective surgery.');show(tc,15,lc,xc);}
else if(kind==='alvarado'){var av=sum();var la=av<=4?'Appendicitis unlikely':(av<=6?'Appendicitis possible':(av<=8?'Appendicitis probable':'Appendicitis very probable'));var xa=av<=4?'Observe, and re-examine if symptoms continue.':(av<=6?'Imaging (ultrasound or CT) helps to decide.':'High probability. Surgical review is usually needed.');show(f(av),10,la,xa);}
else if(kind==='bishop'){var kb=['d','e','s','c','p'],tb=0;for(var n=0;n<kb.length;n++){var z=pick(kb[n]);if(z===null){wait('Choose one option in each of the five groups.');return;}tb+=z;}var lb=tb>=8?'Favourable cervix':(tb>=6?'Intermediate':'Unfavourable cervix');var xb=tb>=8?'Induction is likely to succeed.':(tb>=6?'Induction may work. Consider ripening.':'Ripen the cervix first (prostaglandin or Foley catheter).');show(tb,13,lb,xb);}}
root.addEventListener('change',upd);root.addEventListener('click',function(ev){var l=ev.target.closest&&ev.target.closest('.copt');if(l)setTimeout(upd,0);});upd();})();`;
const CALC_KIND = { 'curb-65-calculator': 'curb-65', 'wells-score-pulmonary-embolism-calculator': 'wells-pe', 'glasgow-coma-scale-calculator': 'gcs', 'apgar-score-calculator': 'apgar', 'child-pugh-score-calculator': 'child-pugh', 'alvarado-score-calculator': 'alvarado', 'bishop-score-calculator': 'bishop' };
function calcFormHtml(c) {
  const pt = (v) => (v > 0 ? '+' + v : '0');
  if (c.type === 'check') {
    return c.fields.map(f => '<label class="copt"><input type="checkbox" value="' + f.v + '"><span><b>' + h(f.l) + '</b><em>' + h(f.s) + '</em></span><i>' + pt(f.v) + '</i></label>').join('');
  }
  return c.groups.map(g => '<fieldset class="cgrp"><legend>' + h(g.l) + '</legend>' +
    g.o.map(o => '<label class="copt"><input type="radio" name="' + g.n + '" value="' + o[1] + '"><span><b>' + h(o[0]) + '</b></span><i>' + o[1] + '</i></label>').join('') + '</fieldset>').join('');
}
function calcCta() {
  return '<div class="cta"><b>Turn scores into marks.</b><p>Try the free daily questions, then practise by subject with instant answers.</p><div class="cta-row"><a class="btn" href="/?src=calculators#freeHub">Free daily practice</a><a class="btn" href="/anki">Free Anki deck</a><a class="btn" href="/#join">Go Premium</a></div></div>';
}
function calcNotFound(site) {
  return htmlResponse(shell(site, { title: 'Page not found | PPTNEETPGHUB', desc: 'This page was not found.', path: '/calculators', noindex: true,
    body: '<h1>Page not found</h1><p class="lead">That calculator does not exist.</p><p><a href="/calculators">See all calculators</a></p>' }), 404);
}
async function calcIndexPage(env, url) {
  const site = siteOf(env, url);
  const body = '<div class="crumbs"><a href="/">Home</a> › Calculators</div><h1>Free medical score calculators</h1>' +
    '<p class="lead">Quick calculators for scores that NEET PG and INICET ask again and again. They work on your phone, with no sign-in.</p>' +
    CALCS.map(c => '<a class="item" href="/calculators/' + c.slug + '"><span class="pill t">Calculator</span><b>' + h(c.title) + '</b><span class="s">' + h(c.desc) + '</span></a>').join('') +
    '<a class="item" href="/calculators/' + PACE_SLUG + '"><span class="pill t">Free tool</span><b>NEET PG Pace Trainer</b><span class="s">Live pace tracker for the 5 sections of 36 questions, 42 minutes each.</span></a>' +
    '<p class="disc">' + h(CALC_DISCLAIMER) + '</p>' + calcCta();
  return htmlResponse(shell(site, { title: 'Free Medical Score Calculators: Child-Pugh, Alvarado, Bishop, CURB-65, Wells, GCS, Apgar | PPTNEETPGHUB',
    desc: 'Free calculators for Child-Pugh, Alvarado, Bishop, CURB-65, Wells score for PE, Glasgow Coma Scale, Apgar and a NEET PG pace trainer. Made for NEET PG and INICET revision.', path: '/calculators', body,
    ld: [crumbLd(site, [['Home', '/'], ['Calculators', '/calculators']])] }));
}
async function calcPage(env, url, slug) {
  const site = siteOf(env, url);
  const c = CALCS.find(x => x.slug === slug);
  if (!c) return calcNotFound(site);
  const path = '/calculators/' + c.slug;
  const others = CALCS.filter(x => x.slug !== c.slug);
  const faqAll = c.faq.concat(CALC_FAQ2[c.slug] || []);
  const body = '<style>' + CALC_CSS + CALC_CSS2 + '</style><div class="crumbs"><a href="/">Home</a> › <a href="/calculators">Calculators</a> › ' + h(c.name) + '</div>' +
    '<span class="pill t">Calculator</span><h1>' + h(c.title) + '</h1><p class="lead">' + h(c.lead) + '</p>' +
    '<div class="calc" id="calc" data-calc="' + CALC_KIND[c.slug] + '">' + calcFormHtml(c) + '</div>' +
    '<div class="cres" id="cres" aria-live="polite"></div>' +
    '<p class="disc">' + h(CALC_DISCLAIMER) + '</p>' +
    '<div class="body"><h2>About the ' + h(c.name) + '</h2>' + c.what.map(t => '<p>' + h(t) + '</p>').join('') + '</div>' +
    '<div class="pearlbox"><b>NEET PG pearl:</b> ' + h(c.pearl) + '</div>' +
    '<div class="body">' + calcScoreTable(c) + calcResTable(c) + '</div>' +
    '<div class="body"><h2>Common questions</h2>' + faqAll.map(q => '<p><b>' + h(q[0]) + '</b><br>' + h(q[1]) + '</p>').join('') + '</div>' +
    '<p class="disc">Revising for the exam? See <a href="/study-tips">NEET PG study tips</a> and <a href="/ward-revision">5-minute ward revision</a>.</p>' +
    calcCta() + '<h2>More calculators</h2>' + others.map(o => '<a class="item" href="/calculators/' + o.slug + '"><b>' + h(o.title) + '</b><span class="s">' + h(o.short) + '</span></a>').join('') +
    '<script>' + CALC_JS + '</script>';
  return htmlResponse(shell(site, { title: c.title + ' | PPTNEETPGHUB', desc: c.desc, path, body,
    ld: [crumbLd(site, [['Home', '/'], ['Calculators', '/calculators'], [c.name, path]]),
      { '@context': 'https://schema.org', '@type': 'MedicalWebPage', name: c.title, url: site + path, description: c.desc, audience: { '@type': 'EducationalAudience', educationalRole: 'student' }, about: { '@type': 'MedicalEntity', name: c.name }, mainEntity: { '@type': 'WebApplication', name: c.title, applicationCategory: 'EducationalApplication', operatingSystem: 'Any (web browser)', url: site + path, isAccessibleForFree: true, offers: { '@type': 'Offer', price: '0', priceCurrency: 'INR' } } },
      { '@context': 'https://schema.org', '@type': 'FAQPage', mainEntity: faqAll.map(q => ({ '@type': 'Question', name: q[0], acceptedAnswer: { '@type': 'Answer', text: q[1] } })) }] }));
}

// ---------- Free tool: NEET PG Pace Trainer (public, no login, runs in the browser) ----------
const PACE_SLUG = 'neet-pg-pace-trainer';
const PACE_FAQ = [
  ['How many minutes per question in NEET PG?', 'About 1 minute 10 seconds. The NEET PG 2026 paper had 5 sections of 36 questions, with 42 minutes for each section.'],
  ['Does this tool give me questions?', 'No. Use your own book, question bank or mock test. The tool only keeps the time and shows whether your pace is on track.'],
  ['Is my data saved?', 'No. Everything runs in your browser and nothing is sent or stored.'],
  ['What should I do if I am behind pace?', 'Mark the long question, guess smartly, and move on. Come back at the end of the section if time is left.']
];
const PACE_CSS = '.pt{max-width:760px;margin:0 auto}.pt .pbox{background:#fff;border:1px solid #EBDDB8;border-radius:18px;padding:18px;box-shadow:0 10px 30px rgba(15,27,61,.12)}' +
  '.pt .psecs{display:flex;gap:8px;justify-content:center;flex-wrap:wrap;margin-bottom:14px}.pt .psecs button{border:0;border-radius:20px;padding:8px 15px;background:#EEE6D0;color:#14213D;font-weight:700;font-size:13px;cursor:pointer}.pt .psecs button.on{background:#0F1B3D;color:#fff}' +
  '.pt .prow{display:flex;gap:10px;flex-wrap:wrap}.pt .pst{flex:1;min-width:120px;background:#FBF6EA;border-radius:14px;padding:12px;text-align:center}.pt .pst b{display:block;font-size:28px;color:#0F1B3D;line-height:1.1}.pt .pst span{font-size:12px;color:#6B7280}.pt .pst.tm b{font-size:40px;color:#B8860B}' +
  '.pt .pbar{height:12px;background:#EEE6D0;border-radius:9px;margin:16px 0 6px;overflow:hidden}.pt .pbar i{display:block;height:100%;width:0;background:linear-gradient(90deg,#E9B949,#B8860B);transition:width .3s}' +
  '.pt .pnote{font-size:12px;color:#6B7280;text-align:center}.pt .pstat{margin:14px 0;padding:12px 14px;border-radius:12px;font-weight:700;text-align:center;background:#EEE6D0;color:#14213D}.pt .pstat.ok{background:#E8F7EF;color:#0F7A4B}.pt .pstat.mid{background:#FFF4DB;color:#8A5A00}.pt .pstat.bad{background:#FDECEC;color:#B42318}' +
  '.pt .pbtns{display:flex;gap:10px;margin-top:6px}.pt .pb{flex:1;border:0;border-radius:12px;padding:16px;font-weight:700;font-size:16px;cursor:pointer}.pt .pb.m{background:#0F1B3D;color:#fff}.pt .pb.s{background:#fff;border:2px solid #0F1B3D;color:#0F1B3D}.pt .pb[disabled]{opacity:.45;cursor:default}' +
  '.pt .pres{display:none;margin-top:16px;background:#0F1B3D;color:#fff;border-radius:16px;padding:18px;text-align:center}.pt .pres.on{display:block}.pt .pres small{letter-spacing:2px;font-size:11px;opacity:.8}.pt .pres .big{font-size:30px;font-weight:800;color:#E9B949;margin:6px 0}.pt .pres p{font-size:14px;opacity:.92;margin:6px 0}.pt .pres .pbtns{margin-top:12px}.pt .pres .pb.m{background:#E9B949;color:#0F1B3D}.pt .pres .pb.s{background:transparent;border-color:#fff;color:#fff}' +
  '.pt .ptable{width:100%;font-size:13px;margin:10px 0 0;border-collapse:collapse}.pt .ptable td{padding:4px 6px;border-top:1px solid rgba(255,255,255,.18);text-align:left}' +
  '.pt .ptcta{margin-top:22px;background:linear-gradient(120deg,#E9B949,#F4D27A);border-radius:14px;padding:16px;text-align:center;font-weight:700;color:#14213D}.pt .ptcta a{color:#0F1B3D}';
const PACE_JS = `(function(){var R=document.getElementById('pt');if(!R)return;
var Q=36,MIN=42,TOT=MIN*60,IDEAL=TOT/Q;var sec=1,q=1,run=false,paused=false,done=false,acc=0,t0=0,qStart=0,times=[];
var $=function(i){return document.getElementById(i);};
function now(){return acc+(run&&!paused?(performance.now()-t0)/1000:0);}
function mmss(s){s=Math.max(0,Math.round(s));var m=Math.floor(s/60),x=s%60;return m+':'+(x<10?'0':'')+x;}
function pace(){var done_=q-1,exp=done_*IDEAL,el=now(),d=exp-el;var c,tx;
if(done_===0&&el<IDEAL){c='ok';tx='Good start. Aim for about '+mmss(IDEAL)+' per question.';}
else if(d>=-20){c='ok';tx='\\u2713 On track'+(d>=0?' \\u00b7 '+Math.round(d)+' sec ahead':' \\u00b7 '+Math.round(-d)+' sec behind');}
else if(d>=-120){c='mid';tx='Slightly slow \\u00b7 '+Math.round(-d)+' sec behind. Speed up a little.';}
else{c='bad';tx='Behind pace \\u00b7 '+mmss(-d)+' behind. Skip the long ones and come back.';}
var s=$('pst');s.className='pstat '+c;s.textContent=tx;}
function paint(){var left=TOT-now();$('ptm').textContent=mmss(left);$('pq').textContent=Math.min(q,Q)+' / '+Q;$('pbar').style.width=((Math.min(q-1,Q))/Q*100)+'%';
var tg=Math.round(TOT-(q-1)*IDEAL);$('pnote').textContent='Target for question '+Math.min(q,Q)+': about '+mmss(tg)+' left';if(run&&!done)pace();}
var tick=null;function loop(){if(tick)clearInterval(tick);tick=setInterval(function(){if(!run||paused||done)return;if(TOT-now()<=0){finish();return;}paint();},250);}
function start(){if(run)return;run=true;paused=false;acc=0;t0=performance.now();qStart=0;q=1;times=[];done=false;$('pres').className='pres';$('pn').disabled=false;$('pp').disabled=false;$('pn').textContent='Next question';$('pp').textContent='Pause';paint();loop();}
var fAt=0;function next(){if(!run){if(Date.now()-fAt<900)return;start();return;}if(paused||done)return;var e=now();times.push(e-qStart);qStart=e;if(q>=Q){q=Q+1;finish();return;}q++;paint();}
function pause(){if(!run||done)return;if(!paused){acc=now();paused=true;$('pp').textContent='Resume';}else{t0=performance.now();paused=false;$('pp').textContent='Pause';}}
function finish(){if(done)return;var e=Math.min(now(),TOT);var out=(TOT-now()<=0);if(out&&times.length>0){e=qStart;}else if(qStart<e&&times.length<Q&&q<=Q)times.push(e-qStart);done=true;run=false;fAt=Date.now();$('pn').textContent='Start';$('pn').disabled=false;$('pp').disabled=true;$('pp').textContent='Pause';result(e);}
function result(e){var n=times.length,avg=n?e/n:0;var idx=times.map(function(v,i){return{v:v,i:i+1};}).sort(function(a,b){return b.v-a.v;}).slice(0,3);
var st=avg<=IDEAL+3?'On pace':(avg<=IDEAL+15?'Slightly slow':'Slow');var r=$('pres');
r.innerHTML='<small>SECTION '+sec+' RESULT</small><div class="big">'+mmss(avg)+' per question</div><p>'+n+' of '+Q+' questions in '+mmss(e)+' \\u00b7 '+st+'</p>'+(idx.length?'<table class="ptable">'+idx.map(function(o){return'<tr><td>Slowest: Q.'+o.i+'</td><td style="text-align:right">'+mmss(o.v)+'</td></tr>';}).join('')+'</table>':'')+'<div class="pbtns"><button type="button" class="pb m" id="psh">Share result image</button><button type="button" class="pb s" id="pag">Try again</button></div>';
r.className='pres on';var ps=$('pst');ps.className='pstat';ps.textContent='Section finished. See your result below.';$('pq').textContent=Math.min(n,Q)+' / '+Q;$('psh').onclick=function(){card(avg,n,e,st,idx);};$('pag').onclick=function(){start();};}
function card(avg,n,e,st,idx){var c=document.createElement('canvas');c.width=1080;c.height=1350;var x=c.getContext('2d');
var g=x.createLinearGradient(0,0,1080,1350);g.addColorStop(0,'#0F1B3D');g.addColorStop(1,'#1B2C5E');x.fillStyle=g;x.fillRect(0,0,1080,1350);
function go(img){x.textAlign='center';if(img){x.save();x.beginPath();x.arc(540,210,95,0,7);x.clip();x.drawImage(img,445,115,190,190);x.restore();}
x.fillStyle='#E9B949';x.font='700 34px Arial';x.fillText('NEET PG PACE TRAINER',540,370);
x.fillStyle='#fff';x.font='700 44px Arial';x.fillText('Section '+sec+' result',540,450);
x.fillStyle='#E9B949';x.font='800 150px Arial';x.fillText(mmss(avg),540,680);x.fillStyle='#fff';x.font='700 46px Arial';x.fillText('per question',540,750);
x.font='500 40px Arial';x.fillStyle='#D8DEEE';x.fillText(n+' of '+Q+' questions in '+mmss(e),540,850);x.fillText('Ideal pace: '+mmss(IDEAL)+' per question',540,915);
x.fillStyle=st==='On pace'?'#5BE3A0':(st==='Slow'?'#FF8E8E':'#FFD27A');x.font='800 64px Arial';x.fillText(st,540,1040);
x.fillStyle='#fff';x.font='600 36px Arial';x.fillText('Try it free: pptneetpghub.com',540,1220);x.fillStyle='#9FB0D8';x.font='500 28px Arial';x.fillText('Pray. Patience. Trust.',540,1275);
c.toBlob(function(b){var f=new File([b],'neet-pg-pace-result.png',{type:'image/png'});if(navigator.canShare&&navigator.canShare({files:[f]})){navigator.share({files:[f],title:'My NEET PG pace'}).catch(function(){});}else{var a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='neet-pg-pace-result.png';a.click();}});}
var im=new Image();im.onload=function(){go(im);};im.onerror=function(){go(null);};im.src='/logo-360.webp';}
var sb=R.querySelectorAll('.psecs button');sb.forEach(function(b){b.onclick=function(){if(run&&!done)return;sec=parseInt(b.getAttribute('data-s'),10);sb.forEach(function(z){z.classList.toggle('on',z===b);});};});
$('pn').onclick=next;$('pp').onclick=pause;document.addEventListener('keydown',function(ev){if(ev.code==='Space'&&run&&!paused&&!done&&document.activeElement&&document.activeElement.tagName!=='BUTTON'){ev.preventDefault();next();}});
$('pn').textContent='Start';$('pp').disabled=true;$('ptm').textContent=mmss(TOT);$('pq').textContent='1 / '+Q;$('pnote').textContent='Press Start when you begin the section.';})();`;
function paceBodyHtml() {
  return '<style>' + PACE_CSS + '</style><div class="crumbs"><a href="/">Home</a> › <a href="/calculators">Free tools</a> › Pace Trainer</div>' +
    '<span class="pill t">Free tool</span><h1>NEET PG Pace Trainer</h1><p class="lead">5 sections, 36 questions each, 42 minutes per section. Practise with your own book or mock test and see live whether your pace is on track.</p>' +
    '<div class="pt" id="pt"><div class="pbox"><div class="psecs">' + [1, 2, 3, 4, 5].map(i => '<button type="button" data-s="' + i + '"' + (i === 1 ? ' class="on"' : '') + '>Section ' + i + '</button>').join('') + '</div>' +
    '<div class="prow"><div class="pst tm"><b id="ptm">42:00</b><span>time left</span></div><div class="pst"><b id="pq">1 / 36</b><span>question</span></div><div class="pst"><b>1:10</b><span>ideal per question</span></div></div>' +
    '<div class="pbar"><i id="pbar"></i></div><div class="pnote" id="pnote"></div><div class="pstat" id="pst" aria-live="polite">Pace status will appear here.</div>' +
    '<div class="pbtns"><button type="button" class="pb m" id="pn">Start</button><button type="button" class="pb s" id="pp">Pause</button></div></div>' +
    '<div class="pres" id="pres" aria-live="polite"></div>' +
    '<noscript><p>This tool needs JavaScript. Ideal pace is about 1 minute 10 seconds per question.</p></noscript></div>' +
    '<div class="body"><h2>How to use the NEET PG pace trainer</h2><ul><li>Pick a section and press Start. The 42-minute timer begins.</li><li>Solve MCQs from your own book, question bank or mock. Tap Next question after each one (on a keyboard, press Space).</li><li>Watch your pace: on track, slightly slow or behind.</li><li>At the end, see your average time per question and your slowest questions, then share the result image.</li></ul>' +
    '<h2>Why pace matters in NEET PG</h2><p>The NEET PG 2026 paper had 180 questions in 5 sections of 36 questions, with 42 minutes for each section. Long clinical vignettes make time the real challenge, so practise your speed along with your knowledge. About 1 minute 10 seconds per question is the ideal average.</p>' +
    '<h2>Common questions</h2>' + PACE_FAQ.map(q => '<p><b>' + h(q[0]) + '</b><br>' + h(q[1]) + '</p>').join('') + '</div>' +
    '<div class="ptcta">Want timed full mocks with a score card? <a href="/#join">See Premium</a> or try the <a href="/#freeHub">free weekly mock</a>.</div>' +
    '<p class="disc">Pattern based on the NEET PG 2026 paper. Always check the official NBEMS notice for the current exam pattern.</p>' +
    '<script>' + PACE_JS + '</script>';
}
async function pacePage(env, url) {
  const site = siteOf(env, url);
  const path = '/calculators/' + PACE_SLUG;
  return htmlResponse(shell(site, { title: 'NEET PG Pace Trainer: Free Time Per Question Tool | PPTNEETPGHUB',
    desc: 'Free NEET PG pace trainer. 5 sections of 36 questions, 42 minutes each. See live if you are on track, get your time per question and share the result.',
    path, body: paceBodyHtml(),
    ld: [crumbLd(site, [['Home', '/'], ['Free tools', '/calculators'], ['Pace Trainer', path]]),
      { '@context': 'https://schema.org', '@type': 'WebApplication', name: 'NEET PG Pace Trainer', applicationCategory: 'EducationalApplication', operatingSystem: 'Any (web browser)', url: site + path, isAccessibleForFree: true, offers: { '@type': 'Offer', price: '0', priceCurrency: 'INR' } },
      { '@context': 'https://schema.org', '@type': 'FAQPage', mainEntity: PACE_FAQ.map(q => ({ '@type': 'Question', name: q[0], acceptedAnswer: { '@type': 'Answer', text: q[1] } })) }] }));
}

// ---------- SEO pages: Clinical signs, free questions, Ranker Vault, 5-min Ward Revision ----------
const RANKER_CAT = 'Ranker Vault', WARD_CAT = '5-min Ward Revision';
const CAT_PAGES = { 'Ranker Vault': '/rankers', '5-min Ward Revision': '/ward-revision' };
const CAT_PAGE_INFO = {
  '/rankers': { cat: RANKER_CAT, title: 'NEET PG ranker tips: how toppers prepared', h1: 'NEET PG Ranker Vault: how toppers prepared',
    desc: 'Detailed NEET PG preparation tips and strategies from rankers, in their own words and with credit: subject plans, revision and mock tests.',
    lead: 'Detailed tips and strategies from NEET PG rankers, in their own words and with credit. See how they planned subjects, revised and used mock tests.',
    empty: 'Ranker tips are coming soon. Check back shortly.' },
  '/ward-revision': { cat: WARD_CAT, title: '5-minute NEET PG revision cards for duty hours', h1: '5-min Ward Revision for NEET PG',
    desc: 'Short NEET PG revision cards you can finish in about 5 minutes between patients or duties. One topic, a few high-yield points.',
    lead: 'Short revision cards you can finish in about 5 minutes between patients or duties. One topic, a few high-yield points each.',
    empty: 'The first revision cards are coming soon. Check back shortly.' }
};
const SIGNS = [["Cullen sign", "Acute haemorrhagic pancreatitis", "Bluish discolouration around the umbilicus from retroperitoneal bleeding."], ["Grey Turner sign", "Acute haemorrhagic pancreatitis", "Bruising over the flanks from retroperitoneal bleeding."], ["Murphy sign", "Acute cholecystitis", "Breath stops on deep inspiration while the RUQ is pressed."], ["Courvoisier law", "Carcinoma head of pancreas / periampullary", "Palpable non-tender gallbladder with painless jaundice. Stones are unlikely."], ["Charcot triad", "Ascending cholangitis", "Fever, jaundice and RUQ pain."], ["Reynolds pentad", "Severe ascending cholangitis", "Charcot triad plus hypotension and altered mental status."], ["Rovsing sign", "Acute appendicitis", "Pain in the right iliac fossa when the left iliac fossa is pressed."], ["Psoas sign", "Retrocaecal appendicitis", "Pain on extending the right hip."], ["Obturator sign", "Pelvic appendicitis", "Pain on internal rotation of the flexed hip."], ["Kehr sign", "Splenic rupture", "Left shoulder tip pain from diaphragmatic irritation."], ["Trousseau sign (latent tetany)", "Hypocalcaemia", "Carpal spasm after inflating a BP cuff above systolic pressure for 3 minutes."], ["Chvostek sign", "Hypocalcaemia", "Facial twitch on tapping the facial nerve in front of the ear."], ["Kussmaul sign", "Constrictive pericarditis", "JVP rises instead of falling on inspiration."], ["Pulsus paradoxus", "Cardiac tamponade", "Systolic BP falls by more than 10 mmHg on inspiration."], ["Beck triad", "Cardiac tamponade", "Hypotension, raised JVP and muffled heart sounds."], ["Argyll Robertson pupil", "Neurosyphilis", "Pupil accommodates but does not react to light."], ["Cushing triad", "Raised intracranial pressure", "Hypertension, bradycardia and irregular breathing."], ["Babinski sign", "Upper motor neuron lesion", "Great toe goes up on stroking the sole."], ["Kernig sign", "Meningitis", "Cannot fully extend the knee when the hip is flexed."], ["Brudzinski sign", "Meningitis", "Bending the neck makes the hips and knees flex."], ["Romberg sign", "Sensory (dorsal column) ataxia", "Loses balance with eyes closed, but not with eyes open."], ["Gowers sign", "Duchenne muscular dystrophy", "Child climbs up his own legs to stand, from proximal muscle weakness."], ["Homan sign", "Deep vein thrombosis", "Calf pain on dorsiflexion of the foot. Not a reliable sign."], ["Hutchinson sign", "Herpes zoster ophthalmicus", "Vesicles on the tip of the nose show nasociliary nerve involvement."], ["Koplik spots", "Measles", "Small white spots on the buccal mucosa before the rash."], ["Auspitz sign", "Psoriasis", "Pinpoint bleeding when a scale is scraped off."], ["Nikolsky sign", "Pemphigus vulgaris", "Top layer of skin slips off with sideways pressure."], ["Lhermitte sign", "Multiple sclerosis", "Electric shock down the spine on bending the neck."], ["Trendelenburg sign", "Weak gluteus medius (superior gluteal nerve) or hip disease", "Pelvis drops on the opposite side when standing on the affected leg."], ["Dalrymple sign", "Graves disease (thyroid eye disease)", "Upper eyelid retraction that shows the white above the iris."]];
// extra teaching text per sign, same order as SIGNS. g = group (so two options never mean the same disease), r = related signs
const SIGN_X = [
  { g: 'panc', sub: 'Surgery', how: 'Look at the skin around the umbilicus. Blood from the inflamed retroperitoneum tracks along the falciform ligament to the umbilicus and shows as bluish discolouration.', pearl: 'Cullen = Centre (umbilicus). Both Cullen and Grey Turner signs are late and uncommon, and suggest severe necrotising pancreatitis. Cullen sign was first described in ruptured ectopic pregnancy.', r: ['Grey Turner sign'] },
  { g: 'panc', sub: 'Surgery', how: 'Look at the flanks. Blood tracks through the retroperitoneal planes to the flank skin and causes bruising.', pearl: 'Grey Turner = flank. It usually appears a day or more after the onset of pancreatitis, so its absence on day 1 does not rule out severe disease.', r: ['Cullen sign'] },
  { g: 'chole', sub: 'Surgery', how: 'Press the right subcostal area (gallbladder point) and ask the patient to breathe in deeply. The inflamed gallbladder touches the examining hand and the patient suddenly stops inspiring.', pearl: 'Positive Murphy sign = inspiratory arrest. The sonographic Murphy sign is the same test done with the ultrasound probe over the gallbladder.', r: ['Charcot triad', 'Courvoisier law'] },
  { g: 'pca', sub: 'Surgery', how: 'In a patient with jaundice, feel for the gallbladder in the right upper abdomen. It is felt as a smooth, non-tender, distended lump.', pearl: 'A gallbladder already scarred by stones cannot distend, so a palpable non-tender gallbladder with painless jaundice points to malignant obstruction such as carcinoma of the head of the pancreas. Exceptions exist, so it is a law, not an absolute rule.', r: ['Murphy sign'] },
  { g: 'angio', sub: 'Surgery', how: 'It is a clinical triad: fever (often with chills), jaundice and right upper quadrant pain.', pearl: 'Charcot triad = ascending cholangitis. Do not confuse it with the Charcot triad of multiple sclerosis (scanning speech, intention tremor, nystagmus).', r: ['Reynolds pentad'] },
  { g: 'angio', sub: 'Surgery', how: 'It is the Charcot triad plus hypotension and altered mental status.', pearl: 'Reynolds pentad marks severe (suppurative) cholangitis and needs urgent biliary drainage along with antibiotics and resuscitation.', r: ['Charcot triad'] },
  { g: 'app', sub: 'Surgery', how: 'Press deeply in the left iliac fossa. Pain is felt in the right iliac fossa. It is called indirect tenderness.', pearl: 'Rovsing sign is an indirect sign. The other classic appendicitis signs are the Psoas sign (retrocaecal) and the Obturator sign (pelvic).', r: ['Psoas sign', 'Obturator sign'] },
  { g: 'app', sub: 'Surgery', how: 'Lay the patient on the left side and extend the right hip. Pain suggests an inflamed appendix lying on the psoas muscle.', pearl: 'Psoas sign = retrocaecal (retroperitoneal) appendix. The patient often lies with the right hip flexed to ease the pain.', r: ['Rovsing sign', 'Obturator sign'] },
  { g: 'app', sub: 'Surgery', how: 'Flex the hip and knee, then rotate the hip internally. Pain in the hypogastrium points to an inflamed appendix touching the obturator internus.', pearl: 'Obturator sign = pelvic appendix. It can also be positive with other pelvic inflammation touching the obturator internus.', r: ['Psoas sign', 'Rovsing sign'] },
  { g: 'spleen', sub: 'Surgery', how: 'Ask about pain at the tip of the left shoulder. It is often noticed when the patient lies flat or with the legs raised.', pearl: 'Kehr sign is referred pain through the phrenic nerve (C3 to C5) from blood or irritation under the diaphragm. It can also occur with a ruptured ectopic pregnancy or other causes of diaphragmatic irritation.', r: [] },
  { g: 'ca', sub: 'Medicine', how: 'Inflate a blood pressure cuff above the systolic pressure for about 3 minutes. Carpal spasm follows, with flexed wrist and fingers and an adducted thumb (obstetrician hand).', pearl: 'Trousseau sign is more specific for hypocalcaemia than Chvostek sign. Do not confuse it with the Trousseau sign of malignancy (migratory thrombophlebitis).', r: ['Chvostek sign'] },
  { g: 'ca', sub: 'Medicine', how: 'Tap over the facial nerve just in front of the ear. The facial muscles on that side twitch.', pearl: 'Chvostek sign is less specific because some healthy people have it. Both signs show neuromuscular irritability from low ionised calcium.', r: ['Trousseau sign (latent tetany)'] },
  { g: 'peri', sub: 'Medicine', how: 'Watch the jugular venous pressure while the patient breathes. It rises, or fails to fall, during inspiration.', pearl: 'Kussmaul sign is seen in constrictive pericarditis, restrictive cardiomyopathy and right heart failure. Do not confuse it with Kussmaul breathing (deep, fast breathing of metabolic acidosis).', r: ['Pulsus paradoxus'] },
  { g: 'tamp', sub: 'Medicine', how: 'Measure the systolic pressure with a cuff while the patient breathes normally and compare it between expiration and inspiration. A fall of more than 10 mmHg on inspiration is abnormal.', pearl: 'Classic in cardiac tamponade. It is also seen in severe asthma and COPD. It is an exaggeration of a normal fall in pressure on inspiration, not a truly paradoxical pulse.', r: ['Beck triad', 'Kussmaul sign'] },
  { g: 'tamp', sub: 'Medicine', how: 'Look for three findings together: low blood pressure, raised jugular venous pressure and muffled heart sounds.', pearl: 'Beck triad is the classic picture of acute cardiac tamponade. Pericardiocentesis is the life-saving treatment.', r: ['Pulsus paradoxus'] },
  { g: 'syph', sub: 'Medicine', how: 'Shine a light in the eye, then ask the patient to look at a near object. The small, irregular pupil constricts for near but not to light (light-near dissociation).', pearl: 'Argyll Robertson pupil: the Accommodation Reflex is Present but the light reflex is absent (ARP). Neurosyphilis is the classic cause.', r: [] },
  { g: 'icp', sub: 'Medicine', how: 'Look for hypertension (often with a wide pulse pressure), bradycardia and irregular breathing.', pearl: 'Cushing triad is a late sign of raised intracranial pressure and impending herniation.', r: [] },
  { g: 'umn', sub: 'Medicine', how: 'Stroke the outer edge of the sole from the heel towards the toes. The great toe goes up (extends) and the other toes fan out.', pearl: 'A Babinski response is normal in infants up to about 2 years. In older children and adults it points to an upper motor neuron lesion.', r: [] },
  { g: 'mening', sub: 'Medicine', how: 'With the patient lying down, flex the hip and knee to 90 degrees, then try to extend the knee. Pain and hamstring resistance make it positive.', pearl: 'Kernig = Knee (leg). Brudzinski = neck. Both signs have low sensitivity, so a negative test does not rule out meningitis.', r: ['Brudzinski sign'] },
  { g: 'mening', sub: 'Medicine', how: 'Passively flex the patient neck. The hips and knees flex on their own.', pearl: 'Brudzinski neck sign = neck. Kernig sign = leg. Both are low-sensitivity signs of meningeal irritation.', r: ['Kernig sign'] },
  { g: 'ataxia', sub: 'Medicine', how: 'Ask the patient to stand with the feet together. Compare balance with eyes open and eyes closed. Swaying or falling with eyes closed is positive.', pearl: 'Positive Romberg = loss of proprioception (dorsal column disease such as tabes dorsalis or vitamin B12 deficiency). In cerebellar ataxia the patient is unsteady even with eyes open.', r: [] },
  { g: 'dmd', sub: 'Paediatrics', how: 'Ask the child to stand up from the floor. The child places the hands on the knees and thighs and pushes up.', pearl: 'Gowers sign shows proximal (pelvic girdle) muscle weakness. In Duchenne muscular dystrophy, look also for calf pseudohypertrophy and a very high serum CK.', r: [] },
  { g: 'dvt', sub: 'Surgery', how: 'With the knee straight, passively dorsiflex the foot. Pain in the calf is called a positive sign.', pearl: 'Homan sign is unreliable because it has low sensitivity and specificity. Diagnosis of DVT depends on the Wells score, D-dimer and a Doppler ultrasound.', r: [] },
  { g: 'hzo', sub: 'Medicine', how: 'In a patient with herpes zoster of the forehead, look at the tip and side of the nose for vesicles.', pearl: 'Hutchinson sign predicts eye involvement because the nasociliary nerve supplies both the nasal tip and the eye. Do not confuse it with Hutchinson teeth (congenital syphilis).', r: [] },
  { g: 'measles', sub: 'Paediatrics', how: 'Look at the inside of the cheek opposite the molars. Tiny white spots on a red base appear, often described as grains of salt.', pearl: 'Koplik spots are pathognomonic of measles and appear 1 to 2 days before the rash. The rash begins on the face and behind the ears.', r: [] },
  { g: 'psor', sub: 'Dermatology', how: 'Scrape a psoriatic scale gently. After the scale layers are removed, tiny bleeding points appear.', pearl: 'Auspitz sign is typical of psoriasis. Other classic signs are the candle grease sign and the Koebner phenomenon.', r: [] },
  { g: 'pem', sub: 'Dermatology', how: 'Apply sideways pressure to normal-looking skin near a blister. The top layer of the skin slips off.', pearl: 'Nikolsky sign is positive in pemphigus vulgaris, toxic epidermal necrolysis and staphylococcal scalded skin syndrome. It is usually negative in bullous pemphigoid.', r: [] },
  { g: 'ms', sub: 'Medicine', how: 'Flex the patient neck. An electric shock-like sensation runs down the spine and sometimes into the limbs.', pearl: 'Lhermitte sign comes from dorsal column (cervical cord) demyelination. It is seen in multiple sclerosis, and also in vitamin B12 deficiency, cervical spondylosis and radiation myelopathy.', r: [] },
  { g: 'trend', sub: 'Orthopaedics', how: 'Ask the patient to stand on one leg. In a positive test the pelvis drops on the opposite, unsupported side.', pearl: 'The weak side is the side of the standing leg (hip abductors, gluteus medius, superior gluteal nerve). It is seen in developmental dysplasia of the hip, polio and coxa vara.', r: [] },
  { g: 'graves', sub: 'Medicine', how: 'Look at the eyes. The upper eyelid sits higher than normal and the white of the eye (sclera) shows above the iris.', pearl: 'Dalrymple sign is lid retraction. Other thyroid eye signs are the Von Graefe sign (lid lag), Stellwag sign (infrequent blinking) and Joffroy sign (no forehead wrinkling on looking up).', r: [] }
];
function sSlug(name) { return String(name).replace(/\(.*?\)/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, ''); }
function signRows() { return SIGNS.map((s, i) => Object.assign({ i: i, slug: sSlug(s[0]), name: s[0], disease: s[1], desc: s[2] }, SIGN_X[i] || { g: 'x' + i, sub: 'Clinical', how: '', pearl: '', r: [] })); }

// ---- reading the public question pool (the same one that feeds Daily 10) ----
async function fsGetDoc(env, path) {
  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/' + path);
  if (res.status === 404) return null;
  if (!res.ok) throw new Error('Firestore ' + res.status);
  return await res.json();
}
function fsVal(v) {
  if (!v) return null;
  if ('stringValue' in v) return v.stringValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return Number(v.doubleValue);
  if ('booleanValue' in v) return v.booleanValue;
  if (v.arrayValue) return (v.arrayValue.values || []).map(fsVal);
  if (v.mapValue) { const o = {}; Object.keys(v.mapValue.fields || {}).forEach(k => { o[k] = fsVal(v.mapValue.fields[k]); }); return o; }
  return null;
}
// Admin switches (config/webpages). Signs are on unless switched off. Question pages stay off until you switch them on.
async function webFlags(env) {
  try {
    const d = await fsGetDoc(env, 'config/webpages');
    const f = d ? fsVal({ mapValue: { fields: d.fields || {} } }) : {};
    return { signs: f.signPages !== false, qs: f.qPages === true };
  } catch (e) { return { signs: true, qs: false }; }
}
async function freeQuestions(env) {
  const d = await fsGetDoc(env, 'sample/daily10');
  if (!d) return [];
  const f = fsVal({ mapValue: { fields: d.fields || {} } });
  return (Array.isArray(f.qs) ? f.qs : []).map((q, i) => ({ n: i + 1, q: String(q.q || ''), o: Array.isArray(q.o) ? q.o.map(String) : [], a: Number(q.a), e: String(q.e || ''), s: String(q.s || 'General') }))
    .filter(q => q.q && q.o.length >= 2 && Number.isInteger(q.a) && q.a >= 0 && q.a < q.o.length);
}
const LETTERS = ['A', 'B', 'C', 'D', 'E', 'F'];
function mcqHtml(q, opts, ans, expl) {
  return '<div class="item" style="cursor:default"><b>' + h(q) + '</b>' +
    '<ol type="A" style="margin:8px 0 6px 20px;padding:0">' + opts.map(o => '<li style="margin:3px 0">' + h(o) + '</li>').join('') + '</ol>' +
    '<details><summary style="cursor:pointer;font-weight:700;color:#0F8F83">Show answer</summary><p><b>Correct answer: ' + LETTERS[ans] + '. ' + h(opts[ans]) + '</b></p>' + (expl ? '<p>' + h(expl) + '</p>' : '') + '</details></div>';
}
function seoNotFound(site, path, what) {
  return htmlResponse(shell(site, { title: 'Page not found | PPTNEETPGHUB', desc: 'This page was not found.', path, noindex: true,
    body: '<h1>Page not found</h1><p class="lead">That ' + what + ' page does not exist or is not published.</p><p><a href="/">Back to home</a></p>' }), 404);
}

// ---- /sign and /sign/<name> ----
function signMcq(rows, s) {
  const pool = rows.filter(x => x.g !== s.g);
  const picked = [], seen = { [s.g]: 1 };
  for (let k = 0; k < pool.length * 2 && picked.length < 3; k++) {
    const x = pool[(s.i * 7 + k * 5) % pool.length];
    if (!seen[x.g]) { seen[x.g] = 1; picked.push(x.disease); }
  }
  const pos = s.i % 4, opts = picked.slice(); opts.splice(pos, 0, s.disease);
  return { opts, ans: pos };
}
async function signIndexPage(env, url) {
  const site = siteOf(env, url);
  if (!(await webFlags(env)).signs) return seoNotFound(site, '/sign', 'sign');
  const rows = signRows();
  const body = '<div class="crumbs"><a href="/">Home</a> › Clinical signs</div><h1>Clinical signs for NEET PG</h1>' +
    '<p class="lead">Classic named signs with the condition they point to, how they are elicited and a quick exam pearl. Open any sign for a one-minute revision and a practice question.</p>' +
    rows.map(s => '<a class="item" href="/sign/' + s.slug + '"><span class="pill t">' + h(s.sub) + '</span><b>' + h(s.name) + '</b><span class="s">' + h(s.disease) + '</span></a>').join('') + tipsCta();
  return htmlResponse(shell(site, { title: 'Clinical signs for NEET PG: quick revision | PPTNEETPGHUB',
    desc: 'Classic clinical signs for NEET PG with the condition, how to elicit each sign and an exam pearl. Quick one-minute revision pages with a practice question.',
    path: '/sign', body, ld: [crumbLd(site, [['Home', '/'], ['Clinical signs', '/sign']])] }));
}
async function signPage(env, url, slug) {
  const site = siteOf(env, url);
  if (!(await webFlags(env)).signs) return seoNotFound(site, '/sign', 'sign');
  const rows = signRows(), s = rows.find(x => x.slug === slug);
  if (!s) return seoNotFound(site, '/sign', 'sign');
  const path = '/sign/' + s.slug, mq = signMcq(rows, s);
  const rel = (s.r || []).map(n => rows.find(x => x.name === n)).filter(Boolean);
  const prev = rows[(s.i + rows.length - 1) % rows.length], next = rows[(s.i + 1) % rows.length];
  const body = '<div class="crumbs"><a href="/">Home</a> › <a href="/sign">Clinical signs</a> › ' + h(s.name) + '</div>' +
    '<span class="pill t">Clinical sign</span><span class="meta">' + h(s.sub) + '</span>' +
    '<h1>' + h(s.name) + '</h1><p class="lead">' + h(s.name) + ' is a classic finding seen in ' + h(s.disease) + '.</p>' +
    '<div class="body"><h2>What it means</h2><p>' + h(s.desc) + '</p>' +
    '<h2>How it is elicited or recognised</h2><p>' + h(s.how) + '</p></div>' +
    '<div class="src" style="border-left-color:#C9A24B"><b>NEET PG pearl:</b> ' + h(s.pearl) + '</div>' +
    '<div class="body"><h2>Quick answers</h2><p><b>What is the ' + h(s.name) + '?</b><br>' + h(s.desc) + '</p>' +
    '<p><b>Which condition is the ' + h(s.name) + ' linked to?</b><br>' + h(s.disease) + '.</p></div>' +
    (rel.length ? '<h2>Related signs</h2>' + rel.map(x => '<a class="item" href="/sign/' + x.slug + '"><b>' + h(x.name) + '</b><span class="s">' + h(x.disease) + '</span></a>').join('') : '') +
    '<h2>Practice question</h2>' + mcqHtml('Which condition is classically associated with the ' + s.name + '?', mq.opts, mq.ans, s.name + ': ' + s.desc) +
    '<p class="meta"><a href="/sign/' + prev.slug + '">← ' + h(prev.name) + '</a> · <a href="/sign">All signs</a> · <a href="/sign/' + next.slug + '">' + h(next.name) + ' →</a></p>' +
    '<p class="note">For exam revision only. Please cross-check with standard textbooks.</p>' + tipsCta();
  return htmlResponse(shell(site, { title: clip(s.name + ': meaning and NEET PG pearl', 60) + ' | PPTNEETPGHUB', desc: clip(s.name + ': ' + s.desc + ' Seen in ' + s.disease + '.', 160), path, body,
    ld: [crumbLd(site, [['Home', '/'], ['Clinical signs', '/sign'], [s.name, path]]),
      { '@context': 'https://schema.org', '@type': 'FAQPage', mainEntity: [
        { '@type': 'Question', name: 'What is the ' + s.name + '?', acceptedAnswer: { '@type': 'Answer', text: s.desc } },
        { '@type': 'Question', name: 'Which condition is the ' + s.name + ' linked to?', acceptedAnswer: { '@type': 'Answer', text: s.disease + '.' } }] }] }));
}

// ---- /q and /q/<number> (free questions, switched on from admin) ----
async function qIndexPage(env, url) {
  const site = siteOf(env, url);
  if (!(await webFlags(env)).qs) return seoNotFound(site, '/q', 'question');
  const qs = await freeQuestions(env);
  if (!qs.length) return seoNotFound(site, '/q', 'question');
  const subs = []; qs.forEach(q => { if (subs.indexOf(q.s) < 0) subs.push(q.s); });
  const body = '<div class="crumbs"><a href="/">Home</a> › Free questions</div><h1>Free NEET PG practice questions with answers</h1>' +
    '<p class="lead">' + qs.length + ' free questions with answers and short explanations, grouped by subject. Try each one first, then open the answer.</p>' +
    subs.map(sub => '<h2>' + h(sub) + '</h2>' + qs.filter(q => q.s === sub).map(q => '<a class="item" href="/q/' + q.n + '"><span class="meta">Question ' + q.n + '</span><b>' + h(clip(q.q, 110)) + '</b></a>').join('')).join('') + tipsCta();
  return htmlResponse(shell(site, { title: 'Free NEET PG practice questions with answers | PPTNEETPGHUB',
    desc: 'Free NEET PG practice questions with answers and short explanations, grouped by subject. Try each question first, then check the answer.',
    path: '/q', body, ld: [crumbLd(site, [['Home', '/'], ['Free questions', '/q']])] }));
}
async function qPage(env, url, n) {
  const site = siteOf(env, url);
  if (!(await webFlags(env)).qs) return seoNotFound(site, '/q', 'question');
  const qs = await freeQuestions(env), q = qs.find(x => x.n === n);
  if (!q) return seoNotFound(site, '/q', 'question');
  const path = '/q/' + q.n, same = qs.filter(x => x.s === q.s && x.n !== q.n).slice(0, 5);
  const idx = qs.indexOf(q), prev = qs[idx - 1], next = qs[idx + 1];
  const body = '<div class="crumbs"><a href="/">Home</a> › <a href="/q">Free questions</a> › Question ' + q.n + '</div>' +
    '<span class="pill t">' + h(q.s) + '</span><span class="meta">Question ' + q.n + '</span><h1>NEET PG practice question ' + q.n + '</h1>' +
    '<p class="lead">Try the question first, then open the answer and explanation.</p>' + mcqHtml(q.q, q.o, q.a, q.e) +
    (same.length ? '<h2>More ' + h(q.s) + ' questions</h2>' + same.map(x => '<a class="item" href="/q/' + x.n + '"><span class="meta">Question ' + x.n + '</span><b>' + h(clip(x.q, 110)) + '</b></a>').join('') : '') +
    '<p class="meta">' + (prev ? '<a href="/q/' + prev.n + '">← Question ' + prev.n + '</a> · ' : '') + '<a href="/q">All questions</a>' + (next ? ' · <a href="/q/' + next.n + '">Question ' + next.n + ' →</a>' : '') + '</p>' +
    '<p class="note">For exam practice only. Please cross-check with standard textbooks.</p>' + tipsCta();
  return htmlResponse(shell(site, { title: clip('NEET PG ' + q.s + ' question ' + q.n + ': ' + q.q, 60) + ' | PPTNEETPGHUB', desc: clip(q.q + ' Try it, then see the answer and explanation.', 160), path, body,
    ld: [crumbLd(site, [['Home', '/'], ['Free questions', '/q'], ['Question ' + q.n, path]])] }));
}

// ---- /rankers and /ward-revision (lists of study tips in one category) ----
async function catListPage(env, url, path) {
  const site = siteOf(env, url), info = CAT_PAGE_INFO[path];
  const list = (await allTips(env)).filter(n => n.category === info.cat);
  if (info.cat === RANKER_CAT) return rankersPage(site, info, path, list);
  const body = '<div class="crumbs"><a href="/">Home</a> › <a href="/study-tips">Study tips</a> › ' + h(info.h1) + '</div><h1>' + h(info.h1) + '</h1><p class="lead">' + h(info.lead) + '</p>' +
    (list.length ? list.map(itemCard).join('') : '<p>' + h(info.empty) + '</p>') + tipsCta();
  return htmlResponse(shell(site, { title: info.title + ' | PPTNEETPGHUB', desc: info.desc, path, body, noindex: !list.length,
    ld: [crumbLd(site, [['Home', '/'], ['Study tips', '/study-tips'], [info.h1, path]])] }));
}
const YT_RE = /^https:\/\/(www\.|m\.)?youtube\.com\/[A-Za-z0-9@._\/-]{2,120}$/;
// A ranker's YouTube link can be a channel/profile link or one video. Returns { video, id, url } or null.
function ytInfo(u) {
  u = String(u || '').trim();
  let m = u.match(/^https:\/\/(?:www\.|m\.)?youtube\.com\/watch\?(?:[^#\s]*&)?v=([A-Za-z0-9_-]{11})(?:[&#][^\s]*)?$/);
  if (!m) m = u.match(/^https:\/\/youtu\.be\/([A-Za-z0-9_-]{11})(?:[?#][^\s]*)?$/);
  if (!m) m = u.match(/^https:\/\/(?:www\.|m\.)?youtube\.com\/(?:shorts|live|embed)\/([A-Za-z0-9_-]{11})(?:[?#][^\s]*)?$/);
  if (m) return { video: true, id: m[1], url: 'https://www.youtube.com/watch?v=' + m[1] };
  if (YT_RE.test(u)) return { video: false, url: u };
  return null;
}
function rvRank(r) {
  r = String(r || '').trim();
  if (!r) return '';
  const m = r.match(/^(?:AIR|Rank)?[\s\-:#.]*(\d{1,6})$/i);
  return m ? '<span class="rv-rk"><small>AIR</small><b>' + h(m[1]) + '</b></span>' : '<span class="rv-rk t"><b>' + h(clip(r, 18)) + '</b></span>';
}
let RV_CSS = '.rv{--g:#D4AF55;--g2:#EACF85;background:#07101f radial-gradient(120% 40% at 100% 0%,#1d3f7c66,transparent 70%);border-radius:28px;padding:22px 16px 22px;color:#fff;margin:8px 0 18px;box-shadow:0 18px 40px -20px #000}' +
  '.rv *{box-sizing:border-box}.rv a{text-decoration:none;color:inherit}' +
  '.rv .rv-crown{width:52px;height:52px;border-radius:16px;background:linear-gradient(135deg,#D4AF55,#EACF85);display:grid;place-items:center;box-shadow:0 10px 26px -8px #D4AF55aa}.rv .rv-crown svg{width:28px;height:28px;fill:#0A1830}' +
  '.rv .rv-kick{display:block;margin-top:14px;font-size:10.5px;font-weight:600;letter-spacing:2px;color:var(--g2)}' +
  '.rv h1{font-family:Georgia,serif;font-size:clamp(28px,7.5vw,38px);line-height:1.12;margin:8px 0 10px;font-weight:700;color:#fff}.rv h1 span{color:var(--g);font-style:italic}' +
  '.rv .rv-lead{font-size:14px;line-height:1.6;color:#b8c6e0;margin:0}' +
  '.rv .rv-trust{display:flex;gap:8px;margin-top:14px;flex-wrap:wrap}.rv .rv-trust span{font-size:11px;font-weight:600;color:var(--g2);border:1px solid rgba(212,175,85,.28);background:rgba(212,175,85,.06);padding:6px 11px;border-radius:999px}' +
  '.rv .rv-lbl{margin:22px 4px 10px;font-size:11px;letter-spacing:2px;font-weight:600;color:#8d7d4d}' +
  '.rv .rv-card{border-radius:24px;background:linear-gradient(160deg,#16305f 0%,#0d1f3e 60%,#0A1830 100%);border:1px solid rgba(212,175,85,.3);padding:18px 16px 16px;position:relative;overflow:hidden}' +
  '.rv .rv-card:before{content:"";position:absolute;right:-70px;top:-70px;width:190px;height:190px;border-radius:50%;border:1px solid rgba(212,175,85,.27);pointer-events:none}' +
  '.rv .rv-top{display:flex;align-items:center;gap:14px;position:relative}' +
  '.rv .rv-rk{width:76px;height:76px;border-radius:50%;background:radial-gradient(circle at 30% 25%,#F7E3A4,#D4AF55 60%,#a8832c);display:flex;flex-direction:column;align-items:center;justify-content:center;color:#0A1830;box-shadow:0 0 0 5px rgba(212,175,85,.14),0 10px 22px -6px #D4AF55aa;flex:none;text-align:center;line-height:1}' +
  '.rv .rv-rk small{font-size:9.5px;font-weight:700;letter-spacing:1.5px}.rv .rv-rk b{font-family:Georgia,serif;font-size:26px}.rv .rv-rk.t b{font-size:15px;padding:0 6px;line-height:1.15}' +
  '.rv .rv-nm small{font-size:10px;letter-spacing:1.6px;color:var(--g2);font-weight:600;display:block}.rv .rv-nm h3{font-size:20px;line-height:1.2;margin:3px 0 0;font-weight:700;color:#fff}' +
  '.rv .rv-nm h3:after{content:"";display:block;width:46px;height:3px;border-radius:2px;background:var(--g);margin-top:7px}.rv .rv-nm em{display:block;font-style:normal;font-size:11.5px;color:#9fb0cf;margin-top:7px}' +
  '.rv .rv-ttl{font-family:Georgia,serif;font-size:21px;line-height:1.28;margin:16px 0 8px;font-weight:700;position:relative;color:#fff}' +
  '.rv .rv-sum{font-size:13px;line-height:1.6;color:#b8c6e0;margin:0;position:relative}' +
  '.rv .rv-vid{display:block;margin-top:14px;border-radius:16px;overflow:hidden;position:relative;aspect-ratio:16/9;background:#0b1a33;border:1px solid rgba(212,175,85,.25)}.rv .rv-vid img{width:100%;height:100%;object-fit:cover;display:block}' +
  '.rv .rv-play{position:absolute;left:50%;top:50%;transform:translate(-50%,-50%);width:60px;height:42px;border-radius:13px;background:#f03;display:grid;place-items:center;box-shadow:0 8px 22px -4px #f039}.rv .rv-play:after{content:"";border-left:15px solid #fff;border-top:9px solid transparent;border-bottom:9px solid transparent;margin-left:4px}' +
  '.rv .rv-vb{position:absolute;left:0;right:0;bottom:0;padding:24px 14px 10px;background:linear-gradient(transparent,rgba(0,0,0,.78));font-size:12px;font-weight:600}.rv .rv-vb small{display:block;font-weight:500;color:#cdd7ea;font-size:10.5px}' +
  '.rv .rv-if{display:block;width:100%;aspect-ratio:16/9;border:0;border-radius:16px;margin-top:14px;background:#000}' +
  '.rv .rv-btns{display:flex;gap:10px;margin-top:14px;position:relative}.rv .rv-b1,.rv .rv-b2{flex:1;text-align:center;font-weight:700;font-size:13px;padding:13px 8px;border-radius:14px}' +
  '.rv .rv-b1{background:linear-gradient(135deg,#D4AF55,#EACF85);color:#0A1830}.rv .rv-b2{background:rgba(255,255,255,.07);border:1px solid rgba(255,255,255,.17);color:#fff;font-weight:600}.rv .rv-b2 i{color:#ff3355;font-style:normal;margin-right:4px}' +
  '.rv .rv-ig{display:block;margin-top:12px;font-size:12px;color:var(--g2);text-align:center}' +
  '.rv .rv-row{display:flex;gap:12px;margin-top:12px;border-radius:20px;background:#0d1f3e;border:1px solid #22365c;padding:13px}.rv .rv-th{width:112px;height:70px;border-radius:12px;position:relative;flex:none;overflow:hidden;background:#0b1a33;border:1px solid rgba(212,175,85,.25)}.rv .rv-th img{width:100%;height:100%;object-fit:cover;display:block}' +
  '.rv .rv-th .rv-play{width:36px;height:26px;border-radius:8px}.rv .rv-th .rv-play:after{border-left-width:10px;border-top-width:6px;border-bottom-width:6px;margin-left:3px}.rv .rv-th.c{display:grid;place-items:center;background:linear-gradient(135deg,#1a2f57,#0b1a33)}.rv .rv-th.c svg{width:30px;height:30px;fill:var(--g)}' +
  '.rv .rv-rw{min-width:0}.rv .rv-pill{display:inline-block;font-size:10px;font-weight:700;letter-spacing:1px;color:#0A1830;background:linear-gradient(135deg,#D4AF55,#EACF85);padding:3px 9px;border-radius:999px}' +
  '.rv .rv-rw b{display:block;font-size:14px;margin:6px 0 2px;line-height:1.25;color:#fff}.rv .rv-rw span.m{font-size:11.5px;color:#9fb0cf;line-height:1.4;display:block}.rv .rv-rw em{display:block;margin-top:4px;font-style:normal;font-size:11px;color:var(--g2)}' +
  '.rv .rv-cta{margin-top:24px;border-radius:20px;border:1px dashed rgba(212,175,85,.3);padding:18px;text-align:center}.rv .rv-cta b{font-family:Georgia,serif;font-size:18px;display:block;color:#fff}.rv .rv-cta span{font-size:12.5px;color:#9fb0cf;display:block;margin:6px 0 0;line-height:1.5}' +
  '.rv .rv-none{color:#b8c6e0;margin:20px 4px 0}' +
  '.rv.rv-box{padding:16px 14px;margin:18px 0}.rv.rv-box .rv-card{padding:14px}.rv.rv-box .rv-top{margin-bottom:0}' +
  '@media(min-width:720px){.rv{padding:28px 26px}.rv .rv-feat{display:grid;grid-template-columns:1fr 1fr;gap:20px;align-items:center}.rv .rv-feat .rv-vid{margin-top:0}}';
RV_CSS += '.rv .rv-more{margin-top:16px;position:relative}.rv .rv-lbl2{font-size:10.5px;letter-spacing:1.6px;font-weight:600;color:var(--g2);margin-bottom:10px}.rv .rv-mg{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:10px}.rv .rv-mv{display:block}' +
  '.rv .rv-mt{display:block;position:relative;aspect-ratio:16/9;border-radius:12px;overflow:hidden;background:#0b1a33;border:1px solid rgba(212,175,85,.25)}.rv .rv-mt img{width:100%;height:100%;object-fit:cover;display:block}' +
  '.rv .rv-mt .rv-play{width:34px;height:24px;border-radius:8px}.rv .rv-mt .rv-play:after{border-left-width:9px;border-top-width:5px;border-bottom-width:5px;margin-left:3px}' +
  '.rv .rv-ty{position:absolute;left:6px;top:6px;font-size:9.5px;font-weight:700;letter-spacing:.8px;padding:3px 8px;border-radius:999px;background:#D4AF55;color:#0A1830}.rv .rv-ty.long{background:#fff}' +
  '.rv .rv-mv b{display:block;font-size:12px;line-height:1.3;margin-top:6px;color:#fff;font-weight:600}' +
  '.rv .rv-all{width:100%;margin-top:2px;background:rgba(255,255,255,.07);border:1px solid rgba(212,175,85,.4);color:var(--g2);border-radius:14px;padding:11px;font:inherit;font-size:13px;font-weight:700;cursor:pointer}' +
  '@media(min-width:720px){.rv .rv-mg{grid-template-columns:repeat(3,1fr)}}';
const RV_JS = '<script>document.addEventListener("click",function(e){var a=e.target.closest&&e.target.closest(".rv-vid[data-id]");if(!a)return;e.preventDefault();var f=document.createElement("iframe");f.src="https://www.youtube-nocookie.com/embed/"+a.getAttribute("data-id")+"?autoplay=1&rel=0";f.allow="autoplay; encrypted-media; picture-in-picture; fullscreen";f.setAttribute("allowfullscreen","");f.title="Video explanation";f.className="rv-if";a.replaceWith(f);});document.addEventListener("click",function(e){var b=e.target.closest&&e.target.closest(".rv-all");if(!b)return;var m=b.parentNode.querySelector(".rv-hid");if(m)m.style.display="grid";b.remove();});</script>';
const RV_CROWN = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 8l4 4 5-7 5 7 4-4-2 11H5z"/></svg>';
function rvThumb(yt, name) {
  return '<img src="https://i.ytimg.com/vi/' + yt.id + '/hqdefault.jpg" alt="' + h((name ? name + ': ' : '') + 'video explanation') + '" loading="lazy" width="480" height="270">';
}
function rvVideo(yt, name) {
  if (!yt || !yt.video) return '';
  return '<a class="rv-vid" href="' + h(yt.url) + '" data-id="' + yt.id + '" target="_blank" rel="noopener nofollow">' + rvThumb(yt, name) + '<span class="rv-play"></span><span class="rv-vb">Watch the full explanation<small>youtube.com' + (name ? ' · ' + h(name) : '') + '</small></span></a>';
}
function rvLinks(n, yt) {
  const insta = /^@?[A-Za-z0-9._]{2,40}$/.test(n.rankerInsta) ? '<a class="rv-ig" href="https://www.instagram.com/' + h(n.rankerInsta.replace(/^@/, '')) + '/" target="_blank" rel="noopener nofollow">@' + h(n.rankerInsta.replace(/^@/, '')) + ' on Instagram</a>' : '';
  return { insta, ytBtn: yt ? '<a class="rv-b2" href="' + h(yt.url) + '" target="_blank" rel="noopener nofollow"><i>&#9654;</i> ' + (yt.video ? 'Watch on YouTube' : 'YouTube channel') + '</a>' : '' };
}
function rvPerson(n) {
  return '<div class="rv-top">' + rvRank(n.rankerRank) + '<div class="rv-nm"><small>TIP BY</small><h3>' + h(n.rankerName) + '</h3>' + (n.rankerYear ? '<em>NEET PG ' + h(n.rankerYear) + '</em>' : '') + '</div></div>';
}
function rvMore(n, primary) {
  const items = (n.rankerVideos || []).map(v => Object.assign({ yt: ytInfo(v.url) }, v))
    .filter(x => x.yt && x.yt.video && !(primary && primary.video && x.yt.id === primary.id));
  if (!items.length) return '';
  const tile = (x) => '<a class="rv-mv" href="' + h(x.yt.url) + '" target="_blank" rel="noopener nofollow"><span class="rv-mt">' + rvThumb(x.yt, n.rankerName) + '<span class="rv-play"></span>' +
    (x.type ? '<span class="rv-ty ' + x.type + '">' + (x.type === 'short' ? 'SHORT' : 'LONG') + '</span>' : '') + '</span><b>' + h(x.label || (x.type === 'short' ? 'Short video' : 'Video')) + '</b></a>';
  const head = items.slice(0, 5), rest = items.slice(5);
  return '<div class="rv-more"><div class="rv-lbl2">MORE VIDEOS FROM ' + h(String(n.rankerName || 'THIS RANKER').toUpperCase()) + '</div><div class="rv-mg">' + head.map(tile).join('') + '</div>' +
    (rest.length ? '<div class="rv-mg rv-hid" style="display:none">' + rest.map(tile).join('') + '</div><button type="button" class="rv-all">Show all ' + (items.length + 1) + ' videos</button>' : '') + '</div>';
}
function rankerBox(n) {
  if (!n.rankerName) return '';
  const yt = ytInfo(n.rankerYoutube), lk = rvLinks(n, yt), more = rvMore(n, yt);
  const ch = (n.rankerVideos || []).map(v => ytInfo(v.url)).find(y => y && !y.video);
  const chBtn = ch && yt && yt.video ? '<div class="rv-btns"><a class="rv-b2" href="' + h(ch.url) + '" target="_blank" rel="noopener nofollow"><i>&#9654;</i> YouTube channel</a></div>' : '';
  return '<style>' + RV_CSS + '</style><div class="rv rv-box"><div class="rv-card">' + rvPerson(n) + rvVideo(yt, n.rankerName) +
    (lk.ytBtn && !(yt && yt.video) ? '<div class="rv-btns">' + lk.ytBtn + '</div>' : '') + more + chBtn + lk.insta + '</div></div>' + ((yt && yt.video) ? RV_JS : '');
}
function rvFeatured(n) {
  const yt = ytInfo(n.rankerYoutube), lk = rvLinks(n, yt), p = pathOf(n);
  return '<div class="rv-card"><div class="rv-feat"><div>' + (n.rankerName ? rvPerson(n) : '') + '<h2 class="rv-ttl"><a href="' + p + '">' + h(n.title) + '</a></h2><p class="rv-sum">' + h(clip(n.summary, 200)) + '</p></div>' +
    '<div>' + rvVideo(yt, n.rankerName) + '<div class="rv-btns"><a class="rv-b1" href="' + p + '">Read the tip</a>' + lk.ytBtn + '</div>' + lk.insta + '</div></div></div>';
}
function rvRow(n) {
  const yt = ytInfo(n.rankerYoutube), rk = String(n.rankerRank || '').trim();
  const th = yt && yt.video ? '<div class="rv-th">' + rvThumb(yt, n.rankerName) + '<span class="rv-play"></span></div>' : '<div class="rv-th c">' + RV_CROWN + '</div>';
  return '<a class="rv-row" href="' + pathOf(n) + '">' + th + '<div class="rv-rw">' + (rk ? '<span class="rv-pill">' + h(clip(rk, 18)) + '</span>' : '') + '<b>' + h(n.title) + '</b>' +
    '<span class="m">' + h([n.rankerName, n.rankerYear ? 'NEET PG ' + n.rankerYear : ''].filter(Boolean).join(' · ')) + '</span>' + (yt && yt.video ? '<em>&#9654; ' + (rvCount(n) > 1 ? rvCount(n) + ' videos' : 'Video explanation') + '</em>' : '') + '</div></a>';
}
function rankersPage(site, info, path, list) {
  const parts = info.h1.split(': ');
  const h1 = parts.length > 1 ? h(parts[0]) + ':<br><span>' + h(parts.slice(1).join(': ')) + '</span>' : h(info.h1);
  const body = '<style>' + RV_CSS + '</style><div class="crumbs"><a href="/">Home</a> › <a href="/study-tips">Study tips</a> › Ranker Vault</div>' +
    '<div class="rv"><div class="rv-crown">' + RV_CROWN + '</div><span class="rv-kick">RANKER VAULT</span><h1>' + h1 + '</h1><p class="rv-lead">' + h(info.lead) + '</p>' +
    '<div class="rv-trust"><span>Real rankers</span><span>Own words</span><span>Video explained</span></div>' +
    (list.length ? '<div class="rv-lbl">FEATURED RANKER TIP</div>' + rvFeatured(list[0]) + (list.length > 1 ? '<div class="rv-lbl">MORE FROM THE VAULT</div>' + list.slice(1).map(rvRow).join('') : '') : '<p class="rv-none">' + h(info.empty) + '</p>') +
    '</div>' + tipsCta() + RV_JS;
  return htmlResponse(shell(site, { title: info.title + ' | PPTNEETPGHUB', desc: info.desc, path, body, noindex: !list.length,
    ld: [crumbLd(site, [['Home', '/'], ['Study tips', '/study-tips'], [info.h1, path]])] }));
}
function authorLd(n, site) {
  if (!n.rankerName) return orgLd(site);
  const p = { '@type': 'Person', name: n.rankerName, description: [n.rankerRank, n.rankerYear ? 'NEET PG ' + n.rankerYear : ''].filter(Boolean).join(', ') };
  const same = [];
  if (/^@?[A-Za-z0-9._]{2,40}$/.test(n.rankerInsta)) same.push('https://www.instagram.com/' + n.rankerInsta.replace(/^@/, '') + '/');
  (n.rankerVideos || []).forEach(v => { const y = ytInfo(v.url); if (y && !y.video && same.indexOf(y.url) < 0) same.push(y.url); });
  if (same.length) p.sameAs = same.length === 1 ? same[0] : same;
  return p;
}
async function addSeoRows(env, rows, tips) {
  const flags = await webFlags(env);
  if (tips.some(n => n.category === RANKER_CAT)) rows.push({ loc: '/rankers', mod: (tips.filter(n => n.category === RANKER_CAT)[0].updatedAt || '').slice(0, 10) });
  if (tips.some(n => n.category === WARD_CAT)) rows.push({ loc: '/ward-revision', mod: (tips.filter(n => n.category === WARD_CAT)[0].updatedAt || '').slice(0, 10) });
  if (flags.signs) { rows.push({ loc: '/sign', mod: '' }); signRows().forEach(s => rows.push({ loc: '/sign/' + s.slug, mod: '' })); }
  if (flags.qs) {
    try { const qs = await freeQuestions(env); if (qs.length) { rows.push({ loc: '/q', mod: '' }); qs.forEach(q => rows.push({ loc: '/q/' + q.n, mod: '' })); } } catch (e) { /* skip */ }
  }
}


async function handlePublic(request, env, url) {
  const p = url.pathname;
  if (p.length > 1 && p.endsWith('/')) return Response.redirect(url.origin + p.replace(/\/+$/, '') + url.search, 301);
  if (p === '/robots.txt') return robotsTxt(env, url);
  const site = siteOf(env, url);
  try {
    if (p === '/sitemap.xml') return await cachedPage(request, FRESH_SECONDS, () => sitemapXml(env, url));
    if (p === '/api/news') return await cachedPage(request, 60, () => latestJson(env, url));
    if (POLICIES[p]) return await cachedPage(request, 3600, () => policyPage(env, url, p));
    if (!site.soon) {
      if (p === '/calculators') return await cachedPage(request, 3600, () => calcIndexPage(env, url));
      if (p === '/anki') return await cachedPage(request, 3600, () => ankiPage(env, url));
      if (p === '/neet-pg-2027') return await cachedPage(request, 3600, () => hubPage(env, url, 'neet-pg-2027'));
      if (p === '/inicet-2027') return await cachedPage(request, 3600, () => hubPage(env, url, 'inicet-2027'));
      if (p === '/calculators/' + PACE_SLUG) return await cachedPage(request, 3600, () => pacePage(env, url));
      const km = /^\/calculators\/([a-z0-9-]{3,80})$/.exec(p);
      if (km) return await cachedPage(request, 600, () => calcPage(env, url, km[1]));
      if (p.startsWith('/calculators/')) return calcNotFound(site);
      if (p === '/rankers' || p === '/ward-revision') return await cachedPage(request, FRESH_SECONDS, () => catListPage(env, url, p));
      if (p === '/sign') return await cachedPage(request, 3600, () => signIndexPage(env, url));
      const sgm = /^\/sign\/([a-z0-9-]{3,80})$/.exec(p);
      if (sgm) return await cachedPage(request, 3600, () => signPage(env, url, sgm[1]));
      if (p.startsWith('/sign/')) return seoNotFound(site, '/sign', 'sign');
      if (p === '/q') return await cachedPage(request, 600, () => qIndexPage(env, url));
      const qqm = /^\/q\/(\d{1,4})$/.exec(p);
      if (qqm) return await cachedPage(request, 600, () => qPage(env, url, Number(qqm[1])));
      if (p.startsWith('/q/')) return seoNotFound(site, '/q', 'question');
    }
    if (p === '/api/study-tips') return await cachedPage(request, 60, () => tipsLatestJson(env, url));
    if (p === '/study-tips') return await cachedPage(request, FRESH_SECONDS, () => tipsListPage(env, url));
    const tm = /^\/study-tips\/([a-z0-9-]{3,80})$/.exec(p);
    if (tm) return await cachedPage(request, FRESH_SECONDS, () => tipPage(env, url, tm[1]));
    if (p.startsWith('/study-tips/')) return tipNotFound(site);
    if (p === '/news') return await cachedPage(request, FRESH_SECONDS, () => newsListPage(env, url));
    if (p === '/counselling') return await cachedPage(request, FRESH_SECONDS, () => counsellingPage(env, url));
    const cm = /^\/counselling\/([a-z0-9-]{3,80})$/.exec(p);
    if (cm) return await cachedPage(request, FRESH_SECONDS, () => counsellingItemPage(env, url, cm[1]));
    if (p.startsWith('/counselling/')) return counsellingNotFound(site);
    if (p.startsWith('/dp/')) return await handleDropPreview(env, p.slice(4));
    if (p === '/drops') return await cachedPage(request, FRESH_SECONDS, () => dropsHubPage(env, url));
    const dm = /^\/drops\/([a-z0-9-]{3,80})$/.exec(p);
    if (dm) return await cachedPage(request, FRESH_SECONDS, () => dropPage(env, url, dm[1]));
    if (p.startsWith('/drops/')) return dropNotFound(site);
    const m = /^\/news\/([a-z0-9-]{3,80})$/.exec(p);
    if (m) return await cachedPage(request, FRESH_SECONDS, () => articlePage(env, url, m[1]));
    if (p.startsWith('/news/')) return notFoundPage(site);
  } catch (e) {
    console.error('News page failed', e);
    await tgAlert(env, 'public-pages', 'The public pages (/news, /counselling, /study-tips) could not load from the database: ' + String(e && e.message).slice(0, 120));
    return htmlResponse(shell(site, { title: 'Temporarily unavailable | PPTNEETPGHUB', desc: 'Please try again in a moment.', path: '/news', noindex: true,
      body: '<h1>Temporarily unavailable</h1><p class="lead">Updates could not be loaded just now. Please try again in a minute.</p><p><a href="/">Back to home</a></p>' }), 503);
  }
  return null;
}


// ---------- Alerts to the admin on Telegram when something breaks ----------
const alertSeen = new Map();   // key -> time, so the same problem is not repeated for a while
// ---------- Google Play purchase (app) ----------
// The app sends the Play purchase token here. We check it with Google Play, then give Premium the same way
// the admin's "Approve" does (payments + members), and acknowledge the purchase so Google does not refund it.
// Needs: secret PLAY_SA_JSON (service account JSON key with Play "View financial data" + "Manage orders" and
// the Firebase project role "Cloud Datastore User"). Optional var PLAY_PACKAGE (default com.pptneetpghub.app).
const PLAY_PRODUCT = 'premium_neetpg_2027';
const APP_PRICE = { 500: 599, 1000: 1199, 2000: 2399 };
let saTokenCache = { token: '', exp: 0 };

function bytesToB64url(bytes) {
  let s = ''; const b = new Uint8Array(bytes);
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function saAccessToken(env) {
  if (saTokenCache.token && saTokenCache.exp > Date.now() + 60000) return saTokenCache.token;
  if (!env.PLAY_SA_JSON) throw new HttpError(503, 'App payments are not set up yet.');
  const sa = JSON.parse(env.PLAY_SA_JSON);
  const now = Math.floor(Date.now() / 1000);
  const enc = o => bytesToB64url(new TextEncoder().encode(JSON.stringify(o)));
  const head = enc({ alg: 'RS256', typ: 'JWT' });
  const body = enc({ iss: sa.client_email, scope: 'https://www.googleapis.com/auth/androidpublisher https://www.googleapis.com/auth/datastore', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 });
  const pem = String(sa.private_key).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(pem), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(head + '.' + body));
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=' + head + '.' + body + '.' + bytesToB64url(sig)
  });
  const j = await res.json().catch(() => ({}));
  if (!res.ok || !j.access_token) throw new HttpError(502, 'Could not sign in to Google Play. Try again in a minute.');
  saTokenCache = { token: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000 };
  return j.access_token;
}

const FS_BASE = env => 'https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents';
async function fsGetSA(env, tok, path) {
  const r = await fetch(FS_BASE(env) + '/' + path, { headers: { Authorization: 'Bearer ' + tok } });
  if (r.status === 404) return null;
  if (!r.ok) throw new HttpError(502, 'Database error (' + r.status + ')');
  return (await r.json()).fields || {};
}

function istEndOfDay(ymd) { const t = Date.parse(ymd + 'T23:59:59+05:30'); return isNaN(t) ? 0 : t; }

async function handlePlayVerify(request, env) {
  const user = await requireUser(request, env);
  const uid = JSON.parse(new TextDecoder().decode(b64urlToBytes(user.token.split('.')[1]))).sub;
  const b = await request.json().catch(() => ({}));
  const token = String(b.purchaseToken || '');
  const product = String(b.productId || PLAY_PRODUCT);
  if (!token || token.length > 1000 || product !== PLAY_PRODUCT) throw new HttpError(400, 'Bad purchase.');
  const pkg = env.PLAY_PACKAGE || 'com.pptneetpghub.app';
  const tok = await saAccessToken(env);
  const gp = 'https://androidpublisher.googleapis.com/androidpublisher/v3/applications/' + pkg + '/purchases/products/' + product + '/tokens/' + encodeURIComponent(token);
  const pr = await fetch(gp, { headers: { Authorization: 'Bearer ' + tok } });
  if (!pr.ok) throw new HttpError(400, 'Google Play does not know this purchase.');
  const p = await pr.json();
  if (p.purchaseState === 2) return json({ ok: false, pending: true, message: 'Payment is pending. Premium opens as soon as Google confirms it.' });
  if (p.purchaseState !== 0) throw new HttpError(400, 'This purchase was cancelled or refunded.');
  if (p.obfuscatedExternalAccountId && p.obfuscatedExternalAccountId !== uid) throw new HttpError(403, 'This purchase belongs to another account. Sign in with the email you bought it with.');
  const orderId = String(p.orderId || ('T' + token.slice(-20))).replace(/[^A-Za-z0-9.-]/g, '');
  const payId = 'GP-' + orderId.replace(/\./g, '-');

  const old = await fsGetSA(env, tok, 'payments/' + payId);
  if (old && old.email && old.email.stringValue && old.email.stringValue !== user.email) throw new HttpError(403, 'This purchase is already used by another account.');
  const mem = await fsGetSA(env, tok, 'members/' + encodeURIComponent(user.email));
  let memberId = mem && mem.memberId && mem.memberId.stringValue || '';
  let until = mem && mem.expiresAt && mem.expiresAt.timestampValue ? Date.parse(mem.expiresAt.timestampValue) : 0;

  if (!old) {
    const cfg = await fsGetSA(env, tok, 'config/membership');
    const def = cfg && cfg.endDate && cfg.endDate.stringValue ? istEndOfDay(cfg.endDate.stringValue) : 0;
    let end = def || until;
    if (until && end && until > end) end = until;
    const pc = await fsGetSA(env, tok, 'config/pricing');
    const site = pc && pc.price ? Number(pc.price.integerValue || pc.price.doubleValue || 500) : 500;
    const amount = APP_PRICE[site] || 599;
    if (!memberId) {
      const used = new Set();
      let pageToken = '';
      do {
        const r = await fetch(FS_BASE(env) + '/members?pageSize=300&mask.fieldPaths=memberId' + (pageToken ? '&pageToken=' + encodeURIComponent(pageToken) : ''), { headers: { Authorization: 'Bearer ' + tok } });
        const j = await r.json().catch(() => ({}));
        (j.documents || []).forEach(d => { const v = d.fields && d.fields.memberId && d.fields.memberId.stringValue; if (v) used.add(v); });
        pageToken = j.nextPageToken || '';
      } while (pageToken);
      for (let i = 0; i < 1000 && !memberId; i++) { const id = String(10000 + Math.floor(Math.random() * 90000)); if (!used.has(id)) memberId = id; }
    }
    const nowIso = new Date().toISOString();
    const docName = path => 'projects/' + env.PROJECT_ID + '/databases/(default)/documents/' + path;
    const mFields = { utr: { stringValue: payId }, amount: { integerValue: String(amount) }, memberId: { stringValue: memberId },
      expiresAt: end ? { timestampValue: new Date(end).toISOString() } : { nullValue: null } };
    if (mem) mFields.renewedAt = { timestampValue: nowIso };
    else { mFields.addedAt = { timestampValue: nowIso }; mFields.note = { stringValue: 'Paid \u20B9' + amount + ' · Google Play ' + orderId }; }
    const writes = [
      { update: { name: docName('payments/' + payId), fields: {
          email: { stringValue: user.email }, name: { stringValue: '' }, utr: { stringValue: payId }, amount: { integerValue: String(amount) },
          status: { stringValue: 'approved' }, kind: { stringValue: 'play' }, via: { stringValue: 'googleplay' }, orderId: { stringValue: orderId },
          createdAt: { timestampValue: p.purchaseTimeMillis ? new Date(Number(p.purchaseTimeMillis)).toISOString() : nowIso }, reviewedAt: { timestampValue: nowIso } } },
        currentDocument: { exists: false } },
      { update: { name: docName('members/' + user.email), fields: mFields }, updateMask: { fieldPaths: Object.keys(mFields) } }
    ];
    const cr = await fetch(FS_BASE(env) + ':commit', { method: 'POST', headers: { Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json' }, body: JSON.stringify({ writes }) });
    if (!cr.ok) {
      const again = await fsGetSA(env, tok, 'payments/' + payId);   // another request may have just saved it
      if (!again) throw new HttpError(502, 'Could not save your Premium. Tap "Restore purchase" in a minute.');
    } else {
      until = end;
      memberCache.delete(user.email);
      try { await tgSend(env, env.TELEGRAM_CHAT_ID, '\uD83D\uDCB3 Google Play purchase: ' + user.email + ' · \u20B9' + amount + ' · ID ' + memberId, '', ''); } catch (e) {}
    }
  }
  if (p.acknowledgementState !== 1) {
    try { await fetch(gp + ':acknowledge', { method: 'POST', headers: { Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json' }, body: '{}' }); } catch (e) {}
  }
  return json({ ok: true, memberId: memberId, until: until });
}

// ---------- App launch switch (config/launch) ----------
// Before launch the iPhone / iPad web app at /app shows "Coming soon" to everyone except the admin and the preview emails.
// The website strip shows the Google Play and iPhone buttons only when the switch is on.
const PLAY_URL = 'https://play.google.com/store/apps/details?id=com.pptneetpghub.app';
let launchCache = { v: null, exp: 0 };
async function getLaunch(env, fresh) {
  if (!fresh && launchCache.v && launchCache.exp > Date.now()) return launchCache.v;
  const v = { android: false, ios: false, preview: [], updatedAt: '' };
  try {
    const tok = await saAccessToken(env);
    const f = await fsGetSA(env, tok, 'config/launch');
    if (f) {
      v.android = !!(f.android && f.android.booleanValue);
      v.ios = !!(f.ios && f.ios.booleanValue);
      const arr = f.preview && f.preview.arrayValue && f.preview.arrayValue.values || [];
      v.preview = arr.map(x => String(x.stringValue || '').trim().toLowerCase()).filter(Boolean);
      v.updatedAt = f.updatedAt && f.updatedAt.timestampValue || '';
    }
  } catch (e) {
    if (launchCache.v) return launchCache.v;   // keep the last known state if Google is slow
  }
  launchCache = { v, exp: Date.now() + 30000 };
  return v;
}

async function handleLaunch(request, env) {
  if (request.method === 'GET') {
    const L = await getLaunch(env, false);
    const out = { ok: true, android: L.android, ios: L.ios, playUrl: PLAY_URL, appUrl: '/app/' };
    if (request.headers.get('Authorization')) {
      try {
        const user = await requireUser(request, env);
        out.preview = user.isAdmin || L.preview.indexOf(user.email) > -1;
        out.admin = user.isAdmin;
        if (user.isAdmin) { out.previewList = L.preview; out.updatedAt = L.updatedAt; }
      } catch (e) { out.preview = false; }
    }
    return json(out);
  }
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only.');
  const b = await request.json().catch(() => ({}));
  const cur = await getLaunch(env, true);
  const next = { android: cur.android, ios: cur.ios, preview: cur.preview.slice() };
  if (typeof b.android === 'boolean') next.android = b.android;
  if (typeof b.ios === 'boolean') next.ios = b.ios;
  if (Array.isArray(b.preview)) {
    const ok = /^[^\s@]{1,64}@[^\s@]{1,190}\.[a-z]{2,}$/i;
    next.preview = Array.from(new Set(b.preview.map(x => String(x || '').trim().toLowerCase()).filter(x => ok.test(x)))).slice(0, 20);
  }
  const tok = await saAccessToken(env);
  const fields = {
    android: { booleanValue: next.android }, ios: { booleanValue: next.ios },
    preview: { arrayValue: { values: next.preview.map(x => ({ stringValue: x })) } },
    updatedAt: { timestampValue: new Date().toISOString() }, updatedBy: { stringValue: user.email }
  };
  const mask = Object.keys(fields).map(k => 'updateMask.fieldPaths=' + k).join('&');
  const r = await fetch(FS_BASE(env) + '/config/launch?' + mask, { method: 'PATCH', headers: { Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json' }, body: JSON.stringify({ fields }) });
  if (!r.ok) throw new HttpError(502, 'Could not save (' + r.status + '). Try again.');
  launchCache = { v: { android: next.android, ios: next.ios, preview: next.preview, updatedAt: fields.updatedAt.timestampValue }, exp: Date.now() + 30000 };
  const went = [];
  if (next.android && !cur.android) went.push('Android (Google Play button)');
  if (next.ios && !cur.ios) went.push('iPhone & iPad web app');
  if (went.length) { try { await tgSend(env, env.TELEGRAM_CHAT_ID, '\uD83D\uDE80 App launch is ON: ' + went.join(' + '), '', ''); } catch (e) {} }
  return json({ ok: true, android: next.android, ios: next.ios, previewList: next.preview });
}

async function tgAlert(env, key, text, gapMs) {
  try {
    if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return false;
    const gap = gapMs === undefined ? 30 * 60 * 1000 : gapMs;
    if (Date.now() - (alertSeen.get(key) || 0) < gap) return false;
    alertSeen.set(key, Date.now()); trimMap(alertSeen, 200);
    const site = String(env.SITE_URL || '').replace(/\/$/, '');
    return await tgSend(env, env.TELEGRAM_CHAT_ID, '\u26A0\uFE0F PPTNEETPGHUB problem\n' + text, site ? site + '/admin.html' : '', 'Open admin panel');
  } catch (e) { return false; }
}

// The app tells us when a student tries a screenshot in the PDF reader (Android 14+).
// One alert per student every 10 minutes; a second "repeat" alert when they keep trying.
const shotTimes = new Map();   // email -> recent attempt times
async function handleShotAlert(request, env) {
  const user = await requireUser(request, env);
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return json({ ok: true, skipped: true });
  let body = {}; try { body = await request.json(); } catch (e) {}
  const clean = (v, n) => String(v || '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, n);
  const title = clean(body.title, 140), device = clean(body.device, 80);
  const page = Math.max(0, Math.min(5000, parseInt(body.page, 10) || 0));
  const now = Date.now();
  const list = (shotTimes.get(user.email) || []).filter(t => now - t < 3600000);
  list.push(now); shotTimes.set(user.email, list.slice(-50)); trimMap(shotTimes, 500);
  const when = new Date(now).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata', day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' });
  const site = String(env.SITE_URL || '').replace(/\/$/, '');
  const admin = site ? site + '/admin.html' : '';
  let sent = false;
  const key = 'shot:' + user.email;
  if (now - (alertSeen.get(key) || 0) >= 10 * 60 * 1000) {
    alertSeen.set(key, now); trimMap(alertSeen, 200);
    const text = '\uD83D\uDCF8 Screenshot attempt (PPT app)\nUser: ' + user.email + '\nPDF: ' + (title || '-') + (page ? '\nPage: ' + page : '') +
      (device ? '\nDevice: ' + device : '') + '\nTime: ' + when + '\nBlocked: the screenshot was black';
    sent = await tgSend(env, env.TELEGRAM_CHAT_ID, text, admin, 'Open admin panel');
  }
  const in10 = list.filter(t => now - t < 10 * 60 * 1000).length;
  const rkey = 'shotrep:' + user.email;
  if (in10 >= 5 && now - (alertSeen.get(rkey) || 0) >= 60 * 60 * 1000) {
    alertSeen.set(rkey, now); trimMap(alertSeen, 200);
    await tgSend(env, env.TELEGRAM_CHAT_ID, '\u26A0\uFE0F Repeat screenshot attempts\n' + user.email + ' tried ' + in10 + ' times in 10 minutes.\nOpen admin to review this account.', admin, 'Open admin panel');
  }
  return json({ ok: true, sent });
}

// The website tells us when something failed for a student (payment not saved, library not loading).
const PROBLEM_LABELS = {
  'payment-save': 'A student could not save a payment',
  'library-load': 'A paid member\'s library did not load',
  'attempt-save': 'A test result could not be saved',
  'other': 'The website reported a problem'
};
const problemByUser = new Map();   // email -> times, per hour
let problemGlobal = [];
async function handleReportProblem(request, env) {
  const user = await requireUser(request, env);
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return json({ ok: true, skipped: true });
  let body = {}; try { body = await request.json(); } catch (e) {}
  const kind = PROBLEM_LABELS[body.kind] ? body.kind : 'other';
  const now = Date.now(), hour = 3600000;
  const mine = (problemByUser.get(user.email) || []).filter(t => now - t < hour);
  problemGlobal = problemGlobal.filter(t => now - t < hour);
  if (mine.length >= 3 || problemGlobal.length >= 20) return json({ ok: true, skipped: true });
  mine.push(now); problemGlobal.push(now); problemByUser.set(user.email, mine); trimMap(problemByUser, 500);
  const detail = String(body.detail || '').replace(/[\r\n]+/g, ' ').slice(0, 200);
  const sent = await tgSend(env, env.TELEGRAM_CHAT_ID, '\u26A0\uFE0F PPTNEETPGHUB problem\n' + PROBLEM_LABELS[kind] + '\nStudent: ' + user.email + (detail ? '\nDetail: ' + detail : ''), String(env.SITE_URL || '').replace(/\/$/, '') + '/admin.html', 'Open admin panel').catch(() => false);
  return json({ ok: true, sent: !!sent });
}

// Every 10 minutes: is the database reachable, is the file storage working? Alert after two failures in a row.
async function runHealth(env) {
  const checks = { firestore: false, r2: false };
  try {
    const r = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/config/pricing');
    checks.firestore = r.status === 200 || r.status === 404;
  } catch (e) {}
  let prev = { fails: {}, alerted: {} };
  try { const o = await env.FILES.get('system/health.json'); if (o) prev = JSON.parse(await o.text()); checks.r2 = true; } catch (e) {}
  if (!checks.r2) { try { await env.FILES.list({ limit: 1 }); checks.r2 = true; } catch (e) {} }
  const next = { fails: {}, alerted: {}, at: Date.now() };
  const names = { firestore: 'The database (Firestore) is not reachable from the website', r2: 'The private file storage (R2) is not working' };
  for (const k of Object.keys(checks)) {
    const fails = checks[k] ? 0 : ((prev.fails && prev.fails[k]) || 0) + 1;
    next.fails[k] = fails;
    const wasAlerted = !!(prev.alerted && prev.alerted[k]);
    if (fails >= 2 && !wasAlerted) { await tgAlert(env, 'health:' + k, names[k] + '. Students may not be able to use the website.', 0); next.alerted[k] = true; }
    else if (fails >= 2) next.alerted[k] = true;
    else if (checks[k] && wasAlerted) await tgAlert(env, 'health-ok:' + k, 'Recovered: ' + names[k].replace('is not', 'was not').replace(' not ', ' not ') + ', but it is working again.', 0);
  }
  try { await env.FILES.put('system/health.json', JSON.stringify(next), { httpMetadata: { contentType: 'application/json' } }); } catch (e) {}
  return checks;
}

// Admin: which settings are in place, plus a test message to Telegram
async function handleAdminHealth(request, env, url) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only');
  if (request.method === 'POST') {
    if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return json({ ok: false, reason: 'Telegram is not set up: add TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID.' });
    const ok = await tgSend(env, env.TELEGRAM_CHAT_ID, '\u2705 Test alert from PPTNEETPGHUB. Alerts to this chat are working.', String(env.SITE_URL || '').replace(/\/$/, '') + '/admin.html', 'Open admin panel');
    return json({ ok, reason: ok ? '' : 'Telegram refused the message. Check the bot token and that the bot can write to the chat.' });
  }
  let r2 = false; try { await env.FILES.list({ limit: 1 }); r2 = true; } catch (e) {}
  let fire = false;
  try { const r = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/config/pricing'); fire = r.status === 200 || r.status === 404; } catch (e) {}
  let health = null; try { const o = await env.FILES.get('system/health.json'); if (o) health = JSON.parse(await o.text()); } catch (e) {}
  const set = (k) => !!env[k];
  return json({
    ok: true, r2, firestore: fire,
    secrets: { TELEGRAM_BOT_TOKEN: set('TELEGRAM_BOT_TOKEN'), TELEGRAM_CHAT_ID: set('TELEGRAM_CHAT_ID'), TG_CHAT_PREMIUM: set('TG_CHAT_PREMIUM'), TG_CHAT_INICET: set('TG_CHAT_INICET'), TG_CHAT_DISCUSS: set('TG_CHAT_DISCUSS'), TELEGRAM_ANNOUNCE_CHAT_ID: set('TELEGRAM_ANNOUNCE_CHAT_ID') },
    vars: { SITE_URL: set('SITE_URL'), ADMIN_EMAIL: set('ADMIN_EMAIL'), PROJECT_ID: set('PROJECT_ID') },
    cronLastRun: health && health.at ? health.at : 0,
    comingSoon: isOn(env.COMING_SOON), previewKey: !!(env.PREVIEW_KEY && String(env.PREVIEW_KEY).length >= 6)
  });
}

// ---------- Backups kept in the private file storage ----------
const BACKUP_KEEP = 12, BACKUP_MAX_BYTES = 40 * 1024 * 1024;
async function handleBackup(request, env, url) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only');
  const reqKey = url.searchParams.get('key');
  const okKey = (k) => /^backups\/pptneetpghub-backup-\d{8}-\d{6}\.json$/.test(String(k || ''));
  if (request.method === 'POST') {
    const text = await request.text();
    if (!text || text.length > BACKUP_MAX_BYTES) throw new HttpError(413, 'The backup is empty or too large');
    let data; try { data = JSON.parse(text); } catch (e) { throw new HttpError(400, 'Not a valid backup'); }
    if (!data || data.app !== 'pptneetpghub' || !data.collections || typeof data.collections !== 'object') throw new HttpError(400, 'Not a PPTNEETPGHUB backup');
    const d = new Date(), z = (n, l) => String(n).padStart(l || 2, '0');
    const key = 'backups/pptneetpghub-backup-' + d.getUTCFullYear() + z(d.getUTCMonth() + 1) + z(d.getUTCDate()) + '-' + z(d.getUTCHours()) + z(d.getUTCMinutes()) + z(d.getUTCSeconds()) + '.json';
    await env.FILES.put(key, text, { httpMetadata: { contentType: 'application/json' } });
    const all = (await env.FILES.list({ prefix: 'backups/', limit: 200 })).objects.map(o => o.key).filter(okKey).sort().reverse();
    for (const old of all.slice(BACKUP_KEEP)) await env.FILES.delete(old);
    return json({ ok: true, key, size: text.length, kept: Math.min(all.length, BACKUP_KEEP) });
  }
  if (request.method === 'DELETE') {
    if (!okKey(reqKey)) throw new HttpError(400, 'Invalid backup name');
    await env.FILES.delete(reqKey);
    return json({ ok: true });
  }
  if (reqKey) {
    if (!okKey(reqKey)) throw new HttpError(400, 'Invalid backup name');
    const o = await env.FILES.get(reqKey);
    if (!o) throw new HttpError(404, 'Backup not found');
    return new Response(o.body, { headers: { 'Content-Type': 'application/json', 'Content-Disposition': 'attachment; filename="' + reqKey.split('/').pop() + '"', 'Cache-Control': 'private, no-store' } });
  }
  const list = (await env.FILES.list({ prefix: 'backups/', limit: 200 })).objects.filter(o => okKey(o.key)).map(o => ({ key: o.key, size: o.size, uploaded: o.uploaded ? new Date(o.uploaded).getTime() : 0 }));
  list.sort((a, b) => (a.key < b.key ? 1 : -1));
  return json({ ok: true, backups: list });
}

// ---------- Telegram helpers ----------
async function tgCall(env, method, payload) {
  const res = await fetch('https://api.telegram.org/bot' + env.TELEGRAM_BOT_TOKEN + '/' + method, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
  });
  let data = null;
  try { data = await res.json(); } catch (e) {}
  return { ok: res.ok && !!(data && data.ok !== false), data };
}
async function tgSend(env, chatId, text, url, label) {
  const body = { chat_id: chatId, text: String(text).slice(0, 4000), disable_web_page_preview: true };
  if (url) body.reply_markup = { inline_keyboard: [[{ text: label || 'Open', url }]] };
  return (await tgCall(env, 'sendMessage', body)).ok;
}
async function requireMember(request, env) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) {
    const st = await memberStatus(user, env);
    if (st === 'expired') throw new HttpError(403, 'Your membership has ended. Renew to continue.', 'expired');
    if (st !== 'active') throw new HttpError(403, 'Premium members only', 'members');
    if (!(await deviceAllowed(user, request.headers.get('X-Device-Id'), env))) throw new HttpError(403, 'This device is not registered for your account.', 'device');
  }
  return user;
}

// ---------- Real Test (GT): the server keeps the clock of each group ----------
// One small file per member and test in R2: when each group was started and ended, by the SERVER clock.
// Clearing the browser or changing the phone clock cannot restart a group or give extra time.
async function handleGtSession(request, env) {
  const user = await requireMember(request, env);
  let body = null;
  try { body = await request.json(); } catch (e) { throw new HttpError(400, 'Bad request'); }
  const testId = String((body && body.testId) || '');
  const action = String((body && body.action) || 'get');
  if (!/^[A-Za-z0-9_-]{4,64}$/.test(testId)) throw new HttpError(400, 'Bad test');
  if (['get', 'start', 'end', 'finish', 'reset'].indexOf(action) < 0) throw new HttpError(400, 'Bad action');

  // the test must really be a Real Test (read with the member's own sign-in, so the rules apply)
  const res = await fsDoc(env, 'tests/' + encodeURIComponent(testId), user);
  if (res.status !== 200) throw new HttpError(404, 'Test not found');
  const f = ((await res.json()).fields) || {};
  const num = (x) => Number(x && (x.integerValue || x.doubleValue)) || 0;
  const size = num(f.blockSize), mins = num(f.blockMinutes), count = num(f.count);
  if (!(f.gt && f.gt.booleanValue === true) || size < 1 || mins < 1 || count < 1) throw new HttpError(400, 'Not a Real Test');
  const blocks = Math.ceil(count / size), dur = mins * 60000;

  const key = 'gt-sessions/' + user.email + '/' + testId + '.json';
  const now = Date.now();
  let st = null;
  const obj = await env.FILES.get(key);
  if (obj) { try { st = JSON.parse(await obj.text()); } catch (e) { st = null; } }
  const fresh = () => ({ runId: randomId(), blocks, starts: new Array(blocks).fill(0), ends: new Array(blocks).fill(0), finished: false });
  let dirty = false;
  if (!st || st.blocks !== blocks || !Array.isArray(st.starts) || st.starts.length !== blocks || !Array.isArray(st.ends)) { st = fresh(); dirty = true; }
  const over = (j) => st.ends[j] > 0 || (st.starts[j] > 0 && now >= st.starts[j] + dur);
  const closeAt = (j) => { if (st.starts[j] > 0 && !(st.ends[j] > 0)) { st.ends[j] = Math.min(now, st.starts[j] + dur); dirty = true; } };

  if (action === 'start') {
    const k = Number(body.block);
    if (!Number.isInteger(k) || k < 0 || k >= blocks) throw new HttpError(400, 'Bad group');
    if (st.finished) throw new HttpError(409, 'This Real Test is finished.', 'finished');
    if (!(st.starts[k] > 0)) {
      if (k > 0 && !(st.starts[k - 1] > 0)) throw new HttpError(409, 'Groups open one after the other.', 'order');
      for (let j = 0; j < k; j++) closeAt(j);          // starting the next group ends the earlier ones
      st.starts[k] = now; dirty = true;
    }
  } else if (action === 'end') {
    const k = Number(body.block);
    if (!Number.isInteger(k) || k < 0 || k >= blocks) throw new HttpError(400, 'Bad group');
    closeAt(k);
  } else if (action === 'finish') {
    for (let j = 0; j < blocks; j++) closeAt(j);
    if (!st.finished) { st.finished = true; dirty = true; }
  } else if (action === 'reset') {
    const idle = !st.starts.some(x => x > 0);
    let all = true; for (let j = 0; j < blocks; j++) if (!over(j)) all = false;
    if (!(st.finished || idle || all)) throw new HttpError(409, 'Your last group is still running. Try again when its time is over.', 'running');
    st = fresh(); dirty = true;
  }
  if (!st.finished) { let all = true; for (let j = 0; j < blocks; j++) if (!over(j)) all = false; if (all && st.starts.some(x => x > 0)) { st.finished = true; dirty = true; } }
  if (dirty) await env.FILES.put(key, JSON.stringify(st), { httpMetadata: { contentType: 'application/json' } });
  return json({ ok: true, now, runId: st.runId, blocks, minutes: mins, starts: st.starts, ends: st.ends, ended: st.starts.map((x, j) => over(j)), finished: !!st.finished });
}

// ---------- New-content announcements (scheduled) ----------
// The admin panel queues a post; a cron job sends it to the Telegram channel when its time comes.
// Needs the secret TELEGRAM_ANNOUNCE_CHAT_ID (the bot must be an admin of that channel).
const MAX_ANNOUNCE_AGE = 7 * 86400000;

async function handleAnnounce(request, env) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only');
  let body = null;
  try { body = await request.json(); } catch (e) { throw new HttpError(400, 'Bad request'); }
  const items = (Array.isArray(body && body.items) ? body.items : []).slice(0, 100).map(x => ({
    title: String((x && x.title) || '').slice(0, 120), subject: String((x && x.subject) || '').slice(0, 40), tab: String((x && x.tab) || '').slice(0, 40)
  })).filter(x => x.title);
  if (!items.length) throw new HttpError(400, 'Nothing to announce');
  let at = Number(body.at) || Date.now();
  at = Math.min(Math.max(at, Date.now() - 60000), Date.now() + 90 * 86400000);
  const key = 'announce-queue/' + String(Math.floor(at)).padStart(14, '0') + '-' + randomId() + '.json';
  await env.FILES.put(key, JSON.stringify({ at, items }), { httpMetadata: { contentType: 'application/json' } });
  return json({ ok: true, queued: items.length, configured: !!(env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_ANNOUNCE_CHAT_ID) });
}

function buildAnnouncement(items, site) {
  const groups = new Map();
  items.forEach(x => { const k = (x.subject || 'General') + ' · ' + (x.tab || 'Update'); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(x.title); });
  let t = 'New on PPTNEETPGHUB\n';
  groups.forEach((titles, k) => {
    t += '\n' + k + ': ' + titles.length + ' new\n';
    const shown = titles.slice(0, 3).join(', ');
    t += shown + (titles.length > 3 ? ' and ' + (titles.length - 3) + ' more' : '') + '\n';
  });
  return t + '\nOpen your library: ' + site;
}

async function runAnnouncements(env) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_ANNOUNCE_CHAT_ID) return { sent: 0, reason: 'not configured' };
  const site = String(env.SITE_URL || '').replace(/\/$/, '') || 'https://pptneetpghub.com';
  const list = await env.FILES.list({ prefix: 'announce-queue/', limit: 50 });
  let sent = 0;
  for (const obj of list.objects) {
    const m = /announce-queue\/(\d{14})-/.exec(obj.key);
    if (!m) continue;
    const at = Number(m[1]);
    if (at > Date.now()) continue;
    try {
      const o = await env.FILES.get(obj.key);
      if (!o) continue;
      const data = JSON.parse(await o.text());
      const ok = await tgSend(env, env.TELEGRAM_ANNOUNCE_CHAT_ID, buildAnnouncement(data.items || [], site), site, 'Open the library');
      if (ok) { await env.FILES.delete(obj.key); sent++; }
      else if (Date.now() - at > MAX_ANNOUNCE_AGE) await env.FILES.delete(obj.key);   // give up after a week
    } catch (e) { console.error('Announcement failed', e); }
  }
  return { sent };
}

// ---------- One-time Telegram invite links for members ----------
// Needs TELEGRAM_BOT_TOKEN plus at least one of TG_CHAT_PREMIUM, TG_CHAT_INICET, TG_CHAT_DISCUSS
// (the bot must be an admin with the right to invite users in each of them).
const TG_ISSUES_MAX = 2, TG_ISSUES_WINDOW = 30 * 86400000, TG_LINK_LIFE = 2 * 86400;

async function handleTelegramLinks(request, env, url) {
  const user = await requireMember(request, env);
  const chats = [['Premium channel', env.TG_CHAT_PREMIUM], ['INICET bonus channel', env.TG_CHAT_INICET], ['Discussion group', env.TG_CHAT_DISCUSS]].filter(x => x[1]);

  if (request.method === 'DELETE') {                  // admin: let a member get fresh links
    if (!user.isAdmin) throw new HttpError(403, 'Admin only');
    const email = String(url.searchParams.get('email') || '').toLowerCase();
    if (!/^[^@\s]+@[^@\s]+$/.test(email)) throw new HttpError(400, 'Invalid email');
    await env.FILES.delete('tg-invites/' + email + '.json');
    return json({ ok: true });
  }
  if (!env.TELEGRAM_BOT_TOKEN || !chats.length) return json({ ok: false, reason: 'not configured' });

  const key = 'tg-invites/' + user.email + '.json';
  let issued = [];
  try { const o = await env.FILES.get(key); if (o) issued = (JSON.parse(await o.text()).issued || []).filter(t => Date.now() - t < TG_ISSUES_WINDOW); } catch (e) {}
  if (url.searchParams.get('check')) {                // only tells the site whether to show the button
    return json({ ok: true, configured: true, remaining: user.isAdmin ? TG_ISSUES_MAX : Math.max(0, TG_ISSUES_MAX - issued.length), next: issued.length ? Math.min.apply(null, issued) + TG_ISSUES_WINDOW : 0 });
  }
  if (!user.isAdmin && issued.length >= TG_ISSUES_MAX) return json({ ok: false, reason: 'limit', next: Math.min.apply(null, issued) + TG_ISSUES_WINDOW });

  const links = [];
  for (const c of chats) {
    const r = await tgCall(env, 'createChatInviteLink', { chat_id: c[1], name: ('web ' + user.email).slice(0, 32), expire_date: Math.floor(Date.now() / 1000) + TG_LINK_LIFE, member_limit: 1 });
    if (r.ok && r.data && r.data.result && r.data.result.invite_link) links.push({ label: c[0], url: r.data.result.invite_link });
    else console.error('Invite link failed for', c[0]);
  }
  if (!links.length) throw new HttpError(502, 'Could not create the links. Please message us.');
  issued.push(Date.now());
  await env.FILES.put(key, JSON.stringify({ issued }), { httpMetadata: { contentType: 'application/json' } });
  return json({ ok: true, links, remaining: Math.max(0, TG_ISSUES_MAX - issued.length), hours: TG_LINK_LIFE / 3600 });
}

// ---------- Alert for a new mistake report ----------
const notifiedReport = new Map();
const lastReport = new Map();
async function handleNotifyReport(request, env, url) {
  const user = await requireUser(request, env);
  let body = null;
  try { body = await request.json(); } catch (e) { throw new HttpError(400, 'Bad request'); }
  const id = String((body && body.id) || '');
  if (!/^[A-Za-z0-9]{10,40}$/.test(id)) throw new HttpError(400, 'Invalid report');
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) return json({ ok: false, reason: 'not configured' });
  if (notifiedReport.has(id)) return json({ ok: true, duplicate: true });

  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/reports/' + id, { headers: { Authorization: 'Bearer ' + user.token } });
  if (res.status !== 200) throw new HttpError(404, 'Report not found');
  const f = (await res.json()).fields || {};
  const val = (k) => (f[k] && f[k].stringValue !== undefined ? f[k].stringValue : f[k] && f[k].integerValue !== undefined ? f[k].integerValue : '');
  if (String(val('email')).toLowerCase() !== user.email) throw new HttpError(403, 'Not allowed');

  const last = lastReport.get(user.email);
  if (last && Date.now() - last < 8000) throw new HttpError(429, 'Please wait a moment');

  const what = val('kind') === 'resource' ? 'File: ' + val('title') + (val('page') ? ', page ' + val('page') : '') : 'Test: ' + val('title') + ', question ' + val('questionNo');
  const text = 'Mistake report\n\n' + what + '\nFrom: ' + user.email + '\n\n' + String(val('message')).slice(0, 400) + '\n\nOpen Admin → Reports to fix it.';
  notifiedReport.set(id, Date.now()); trimMap(notifiedReport, 500);
  lastReport.set(user.email, Date.now()); trimMap(lastReport, 500);
  const ok = await tgSend(env, env.TELEGRAM_CHAT_ID, text, url.origin + '/admin.html', 'Open admin panel');
  if (!ok) { notifiedReport.delete(id); throw new HttpError(502, 'Could not send the alert'); }
  return json({ ok: true });
}


// ---------- Home page sample cards (public: only the few cards the admin picked in Firestore sample/cards) ----------
const sampleCardsCache = { at: 0, keys: [] };
async function sampleCardKeys(env) {
  if (Date.now() - sampleCardsCache.at < 60 * 1000) return sampleCardsCache.keys;
  const res = await fetch('https://firestore.googleapis.com/v1/projects/' + env.PROJECT_ID + '/databases/(default)/documents/sample/cards');
  let keys = [];
  if (res.status === 200) {
    const f = ((await res.json()).fields) || {};
    const vals = (f.cards && f.cards.arrayValue && f.cards.arrayValue.values) || [];
    keys = vals.slice(0, 5).map(v => { const m = (v.mapValue && v.mapValue.fields) || {}; return (m.key && m.key.stringValue) || ''; });
  } else if (res.status !== 404) throw new HttpError(502, 'Could not read the sample cards');
  sampleCardsCache.at = Date.now(); sampleCardsCache.keys = keys;
  return keys;
}
async function handleSampleCard(env, url) {
  const i = parseInt(url.searchParams.get('i') || '', 10);
  if (!(i >= 0 && i < 5)) throw new HttpError(404, 'Not found');
  const key = (await sampleCardKeys(env))[i];
  const ext = key ? key.split('.').pop() : '';
  if (!key || RESERVED_PREFIXES.some(p => key.indexOf(p) === 0) || ['png', 'jpg', 'jpeg', 'webp'].indexOf(ext) === -1) throw new HttpError(404, 'Not found');
  const obj = await env.FILES.get(cleanKey(key));
  if (!obj) throw new HttpError(404, 'Not found');
  return new Response(obj.body, { headers: { 'Content-Type': MIME[ext], 'Cache-Control': 'public, max-age=300', 'X-Content-Type-Options': 'nosniff' } });
}

// ---------- Visitor stats: anonymous counts for the free sample and Daily Diagnosis ----------
// No names, emails or devices. Counts only, kept for 90 days in one small file.
const STAT_KEY = 'system/stats.json';
const statByIp = new Map(); let statGlobal = [];
function istDate(ms) { return new Date(ms + 19800000).toISOString().slice(0, 10); }
async function handleStat(request, env) {
  const ok = json({ ok: true });
  const ip = request.headers.get('CF-Connecting-IP') || 'x', now = Date.now(), hour = 3600000;
  const mine = (statByIp.get(ip) || []).filter(t => now - t < hour);
  statGlobal = statGlobal.filter(t => now - t < hour);
  if (mine.length >= 30 || statGlobal.length >= 3000) return ok;      // quietly ignore floods
  mine.push(now); statGlobal.push(now); statByIp.set(ip, mine); trimMap(statByIp, 500);
  let b; try { const txt = await request.text(); if (txt.length > 300) return ok; b = JSON.parse(txt); } catch (e) { return ok; }
  if (!b || typeof b !== 'object') return ok;
  const int = (v, lo, hi) => { v = Number(v); return Number.isInteger(v) && v >= lo && v <= hi ? v : null; };
  let st = { days: {}, puz: {} };
  try { const o = await env.FILES.get(STAT_KEY); if (o) st = JSON.parse(await o.text()); } catch (e) {}
  st.days = st.days || {}; st.puz = st.puz || {};
  const day = istDate(now);
  const d = st.days[day] = st.days[day] || { ss: 0, sd: 0, sc: 0, sn: 0, sg: 0, dq: 0, dw: 0, dc: [0, 0, 0, 0, 0, 0, 0] };
  const kk = (b.k === 's' || b.k === 'd') ? b.k : null;
  const kd = () => { d.k = d.k || {}; return d.k[kk] = d.k[kk] || { u: 0, t: 0, f: 0, c: 0, n: 0, g: 0 }; };
  if (b.e === 'ss') { d.ss++; if (kk) kd().u++; }
  else if (b.e === 'pt') { if (!kk) return ok; kd().t++; }
  else if (b.e === 'sd') {
    const n = int(b.n, 1, 50), c = int(b.c, 0, 50);
    if (n === null || c === null || c > n) return ok;
    d.sd++; d.sc += c; d.sn += n; if (c * 100 >= n * 70) d.sg++;
    if (kk) { const x = kd(); x.f++; x.c += c; x.n += n; if (c * 100 >= n * 70) x.g++; }
  } else if (b.e === 'dq') {
    const w = int(b.w, 0, 1), g = int(b.g, 1, 6), p = int(b.p, 1, 9999);
    if (w === null || g === null || p === null) return ok;
    d.dq++; if (w) { d.dw++; d.dc[g]++; } else d.dc[0]++;     // dc[0] = not solved, dc[k] = solved with k clues
    const pz = st.puz[p] = st.puz[p] || { n: 0, w: 0 }; pz.n++; if (w) pz.w++;
  } else if (b.e === 'ft' || b.e === 'ff') {
    // free tools: ft = one open (u:1 when it is this phone's first open today), ff = finished (Daily Match, with seconds)
    const n = ['mt', 'sg', 'pdf', 'tp'].indexOf(b.n) > -1 ? b.n : null;
    if (!n) return ok;
    d.f = d.f || {};
    const x = d.f[n] = d.f[n] || { u: 0, t: 0, f: 0, s: 0 };
    if (b.e === 'ft') { x.t++; if (b.u === 1) x.u++; }
    else { const s = int(Math.round(Number(b.s)), 1, 999); if (s === null) return ok; x.f++; x.s += s; }
  } else if (b.e === 'sv' || b.e === 'si') {
    // traffic sources: sv = a visit that arrived with ?src=label, si = that visitor then signed in with Gmail
    const lab = /^[a-z0-9-]{2,40}$/.test(String(b.s)) ? String(b.s) : null;
    if (!lab) return ok;
    d.src = d.src || {};
    if (!d.src[lab] && Object.keys(d.src).length >= 40) return ok;
    const x = d.src[lab] = d.src[lab] || { v: 0, i: 0 };
    if (b.e === 'sv') x.v++; else x.i++;
  } else if (b.e === 'rd') {
    // readiness check finished: exam, stage and weak subject (fixed lists only)
    const x = ['neet', 'inicet'].indexOf(b.x) > -1 ? b.x : null, g = ['intern', 'post', 'rep'].indexOf(b.g) > -1 ? b.g : null;
    const wk = /^[a-z-]{2,24}$/.test(String(b.w)) ? String(b.w) : 'not-sure-yet';
    if (!x || !g) return ok;
    d.rd = d.rd || {};
    const k = x + '|' + g + '|' + wk;
    if (!d.rd[k] && Object.keys(d.rd).length >= 120) return ok;
    d.rd[k] = (Number(d.rd[k]) || 0) + 1;
  } else return ok;
  const keys = Object.keys(st.days).sort(); while (keys.length > 90) delete st.days[keys.shift()];
  const pk = Object.keys(st.puz).map(Number).sort((x, y) => x - y); while (pk.length > 400) delete st.puz[pk.shift()];
  await env.FILES.put(STAT_KEY, JSON.stringify(st), { httpMetadata: { contentType: 'application/json' } });
  return ok;
}
async function handleStats(request, env) {
  const user = await requireUser(request, env);
  if (!user.isAdmin) throw new HttpError(403, 'Admin only');
  let st = { days: {}, puz: {} };
  try { const o = await env.FILES.get(STAT_KEY); if (o) st = JSON.parse(await o.text()); } catch (e) {}
  return json(st);
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    // Never serve repo/source files as public assets.
    { const lp = decodeURIComponent(url.pathname).toLowerCase();
      if (lp === '/worker.js' || lp === '/wrangler.toml' || lp === '/readme.md' || lp === '/.assetsignore' || lp === '/.git' || lp.startsWith('/.git/') || lp.startsWith('/.github')) return new Response('Not found', { status: 404 }); }
    // Google sign-in on iPhone/iPad: serve Firebase's sign-in helper pages from our own domain.
    if (url.pathname.startsWith('/__/auth/') || url.pathname.startsWith('/__/firebase/')) {
      const t = new URL(request.url); t.protocol = 'https:'; t.hostname = 'pptneetpghub.firebaseapp.com'; t.port = '';
      return fetch(new Request(t.toString(), request));
    }
    if (request.method === 'GET' || request.method === 'HEAD') {
      if (isOn(env.COMING_SOON)) {
        const pv = await previewParam(env, url);
        if (pv) return pv;
        if (await hasPreview(request, env)) {            // you, previewing: the whole real website, never cached for others
          env = Object.assign({}, env, { COMING_SOON: '0' });
          request = new Request(request); request.__preview = true;
        } else {
          const hidden = soonRoute(request, env, url);
          if (hidden) return hidden;
        }
      }
      const pub = await handlePublic(request, env, url);
      if (pub) return pub;
    }
    try {
      if (url.pathname === '/api/stat' && request.method === 'POST') return await handleStat(request, env);
      if (url.pathname === '/api/stats' && request.method === 'GET') return await handleStats(request, env);
      if (url.pathname === '/api/sample-card' && request.method === 'GET') return await handleSampleCard(env, url);
      if (url.pathname === '/api/free-deck' && (request.method === 'GET' || request.method === 'PUT')) return await handleFreeDeck(request, env);
      if (url.pathname === '/api/free-file' && request.method === 'GET') return await handleFreeFile(request, env, url);
      if (url.pathname === '/api/free-card' && request.method === 'GET') return await handleFreeCard(request, env, url);
      if (url.pathname === '/api/guest-card' && request.method === 'GET') return await handleGuestCard(env, url);
      if (url.pathname === '/api/play-verify' && request.method === 'POST') return await handlePlayVerify(request, env);
      if (url.pathname === '/api/launch' && (request.method === 'GET' || request.method === 'POST')) return await handleLaunch(request, env);
      if (url.pathname === '/api/file' && request.method === 'GET') return await handleGet(request, env, url);
      if (url.pathname === '/api/file' && request.method === 'DELETE') return await handleDelete(request, env, url);
      if (url.pathname === '/api/upload' && request.method === 'PUT') return await handleUpload(request, env, url);
      if (url.pathname === '/api/notify-payment' && request.method === 'POST') return await handleNotify(request, env, url);
      if (url.pathname === '/api/notify-report' && request.method === 'POST') return await handleNotifyReport(request, env, url);
      if (url.pathname === '/api/announce' && request.method === 'POST') return await handleAnnounce(request, env);
      if (url.pathname === '/api/gt-session' && request.method === 'POST') return await handleGtSession(request, env);
      if (url.pathname === '/api/report-problem' && request.method === 'POST') return await handleReportProblem(request, env);
      if (url.pathname === '/api/shot-alert' && request.method === 'POST') return await handleShotAlert(request, env);
      if (url.pathname === '/api/admin-health' && (request.method === 'GET' || request.method === 'POST')) return await handleAdminHealth(request, env, url);
      if (url.pathname === '/api/backup' && ['GET', 'POST', 'DELETE'].indexOf(request.method) > -1) return await handleBackup(request, env, url);
      if (url.pathname === '/api/telegram-links' && (request.method === 'POST' || request.method === 'DELETE')) return await handleTelegramLinks(request, env, url);
      if (url.pathname.startsWith('/api/')) throw new HttpError(404, 'Not found');
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message, code: e.code }, e.status);
      console.error('Worker error', e);
      const note = tgAlert(env, 'worker:' + url.pathname + ':' + String(e && e.message).slice(0, 40), 'Server error on ' + request.method + ' ' + url.pathname + '\n' + String(e && e.message).slice(0, 150));
      if (ctx && ctx.waitUntil) ctx.waitUntil(note); else await note;
      return json({ error: 'Server error' }, 500);
    }
    return env.ASSETS.fetch(request);
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runAnnouncements(env).catch(e => { console.error('Cron failed', e); return tgAlert(env, 'cron-announce', 'The scheduled announcements job failed: ' + String(e && e.message).slice(0, 150)); }));
    ctx.waitUntil(runHealth(env).catch(e => console.error('Health check failed', e)));
  }
};
