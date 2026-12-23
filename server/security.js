'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const SECRETS_FILE = path.join(__dirname, 'data', '.secrets.json');

/**
 * Loads or generates persistent server-side secrets (never exposed to clients).
 * Users never have to paste API/encryption keys on every login.
 */
function loadSecrets() {
  if (process.env.WEBDROP_SESSION_SECRET && process.env.WEBDROP_CHAT_KEY) {
    return {
      sessionSecret: process.env.WEBDROP_SESSION_SECRET,
      chatKeyHex: crypto.createHash('sha256').update(process.env.WEBDROP_CHAT_KEY).digest('hex')
    };
  }
  fs.mkdirSync(path.dirname(SECRETS_FILE), { recursive: true });
  if (fs.existsSync(SECRETS_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(SECRETS_FILE, 'utf8'));
      if (parsed.sessionSecret && parsed.chatKeyHex) return parsed;
    } catch (_) { /* regenerate below */ }
  }
  const generated = {
    sessionSecret: crypto.randomBytes(48).toString('hex'),
    chatKeyHex: crypto.randomBytes(32).toString('hex')
  };
  fs.writeFileSync(SECRETS_FILE, JSON.stringify(generated, null, 2), { mode: 0o600 });
  return generated;
}

const SECRETS = loadSecrets();
const CHAT_KEY = Buffer.from(SECRETS.chatKeyHex, 'hex');

// --- Password Hashing (scrypt + random salt + timing-safe compare) ---
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, keyHex] = stored.split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(String(password), salt, 64);
  const expected = Buffer.from(keyHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

// --- Session Tokens (HMAC-SHA256 signed, HttpOnly cookie) ---
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 14; // 14 days

function signSessionToken(userId, sessionId) {
  const payload = Buffer.from(JSON.stringify({
    uid: userId,
    sid: sessionId,
    exp: Date.now() + SESSION_TTL_MS
  })).toString('base64url');
  const sig = crypto.createHmac('sha256', SECRETS.sessionSecret).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SECRETS.sessionSecret).update(payload).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.uid || !data.sid || typeof data.exp !== 'number' || data.exp < Date.now()) return null;
    return data;
  } catch (_) {
    return null;
  }
}

// --- Chat Encryption at Rest (AES-256-GCM, per-message random IV) ---
function encryptMessage(plainText) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', CHAT_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(String(plainText), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ct: encrypted.toString('base64')
  };
}

function decryptMessage(enc) {
  if (!enc || !enc.iv || !enc.tag || !enc.ct) return '';
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', CHAT_KEY, Buffer.from(enc.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(enc.tag, 'base64'));
    const dec = Buffer.concat([
      decipher.update(Buffer.from(enc.ct, 'base64')),
      decipher.final()
    ]);
    return dec.toString('utf8');
  } catch (_) {
    return '[Encrypted message unavailable]';
  }
}

// --- Sliding Window Rate Limiter ---
function createRateLimiter({ windowMs, max, message }) {
  const buckets = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [key, list] of buckets.entries()) {
      const fresh = list.filter((t) => now - t < windowMs);
      if (fresh.length === 0) buckets.delete(key);
      else buckets.set(key, fresh);
    }
  }, Math.max(windowMs, 30_000)).unref();

  return (req, res, next) => {
    const key = `${req.ip || req.socket.remoteAddress || 'unknown'}:${req.baseUrl || ''}`;
    const now = Date.now();
    const list = (buckets.get(key) || []).filter((t) => now - t < windowMs);
    if (list.length >= max) {
      return res.status(429).json({ error: message || 'Too many requests. Please slow down.' });
    }
    list.push(now);
    buckets.set(key, list);
    return next();
  };
}

// --- Security Headers ---
function securityHeaders(_req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(self), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self';"
  );
  next();
}

// --- Cookie parser (zero-dep) ---
function parseCookies(header) {
  const out = {};
  if (!header || typeof header !== 'string') return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch (_) {
      out[k] = v;
    }
  }
  return out;
}

// --- Input Validators ---
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME_RE = /^[a-z0-9_]{3,24}$/;
const ALLOWED_GENDERS = new Set(['Woman', 'Man', 'Non-binary', 'Other', 'Prefer not to say']);
const ALLOWED_IMAGE_MIMES = new Map([
  ['image/jpeg', 'jpg'],
  ['image/jpg', 'jpg'],
  ['image/png', 'png'],
  ['image/webp', 'webp'],
  ['image/gif', 'gif']
]);

function cleanText(value, maxLen = 300) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim().slice(0, maxLen);
}

function validateEmail(email) {
  const clean = cleanText(email, 120).toLowerCase();
  return EMAIL_RE.test(clean) ? clean : null;
}

function validateUsername(username) {
  const clean = cleanText(username, 24).toLowerCase().replace(/^@/, '');
  return USERNAME_RE.test(clean) ? clean : null;
}

function validatePassword(pw) {
  if (typeof pw !== 'string' || pw.length < 8 || pw.length > 128) return false;
  return true;
}

function validateAge(age) {
  const n = Number(age);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < 18 || n > 120) return null;
  return n;
}

function validateGender(gender) {
  const clean = cleanText(gender, 30);
  return ALLOWED_GENDERS.has(clean) ? clean : null;
}

function validateSafeImageUrl(url) {
  if (!url || typeof url !== 'string') return '';
  const trimmed = url.trim();
  if (trimmed.startsWith('/uploads/') && !trimmed.includes('..') && /^\/uploads\/[a-zA-Z0-9._-]+$/.test(trimmed)) {
    return trimmed;
  }
  if (trimmed.startsWith('/assets/') && !trimmed.includes('..') && /^\/assets\/[a-zA-Z0-9._-]+$/.test(trimmed)) return trimmed;
  return '';
}

module.exports = {
  SESSION_TTL_MS,
  ALLOWED_IMAGE_MIMES,
  hashPassword,
  verifyPassword,
  signSessionToken,
  verifySessionToken,
  encryptMessage,
  decryptMessage,
  createRateLimiter,
  securityHeaders,
  parseCookies,
  cleanText,
  validateEmail,
  validateUsername,
  validatePassword,
  validateAge,
  validateGender,
  validateSafeImageUrl
};
