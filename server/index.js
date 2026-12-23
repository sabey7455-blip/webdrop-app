'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const express = require('express');
const QRCode = require('qrcode');

const {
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
} = require('./security');

const { loadDb, saveDb, publicUser, isBlockedBetween, deleteUserCascade } = require('./db');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const UPLOADS_DIR = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

app.disable('x-powered-by');
app.use(securityHeaders);
app.use(express.json({ limit: '6mb' }));

// Global & scoped rate limiters
const apiLimiter = createRateLimiter({ windowMs: 60_000, max: 180, message: 'Too many API requests.' });
const authLimiter = createRateLimiter({ windowMs: 15 * 60_000, max: 30, message: 'Too many auth attempts. Try again later.' });
const uploadLimiter = createRateLimiter({ windowMs: 60_000, max: 20, message: 'Upload rate limit reached.' });
const reportLimiter = createRateLimiter({ windowMs: 10 * 60_000, max: 10, message: 'Too many reports submitted.' });

app.use('/api', apiLimiter);

function setSessionCookie(res, token) {
  const isProd = process.env.NODE_ENV === 'production';
  const flags = [
    `wd_session=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
  ];
  if (isProd) flags.push('Secure');
  res.setHeader('Set-Cookie', flags.join('; '));
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'wd_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0');
}

function requireAuth(req, res, next) {
  const cookies = parseCookies(req.headers.cookie);
  const authHeader = req.headers.authorization;
  const bearer = authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  const token = cookies.wd_session || bearer;
  const verified = verifySessionToken(token);
  if (!verified) return res.status(401).json({ error: 'Authentication required' });

  const db = loadDb();
  const user = db.users.find((u) => u.id === verified.uid);
  if (!user || !Array.isArray(user.sessions) || !user.sessions.includes(verified.sid)) {
    return res.status(401).json({ error: 'Session expired or invalid' });
  }
  req.user = user;
  req.sessionId = verified.sid;
  next();
}

// --- Static files ---
app.use('/uploads', express.static(UPLOADS_DIR, {
  dotfiles: 'deny',
  index: false,
  maxAge: '7d',
  setHeaders(res) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none';");
  }
}));
app.use(express.static(path.join(__dirname, '..', 'public'), { index: 'index.html' }));

// --- Auth Routes ---
app.post('/api/auth/register', authLimiter, (req, res) => {
  const fullName = cleanText(req.body.fullName, 60);
  const email = validateEmail(req.body.email);
  const rawUser = req.body.username || (email ? email.split('@')[0].replace(/[^a-z0-9_]/gi, '_') : '');
  const username = validateUsername(rawUser);
  const password = req.body.password;
  const age = req.body.age ? validateAge(req.body.age) : 21;
  const country = cleanText(req.body.country, 50) || 'India';
  const gender = req.body.gender ? (validateGender(req.body.gender) || 'Prefer not to say') : 'Prefer not to say';

  if (fullName.length < 2) return res.status(400).json({ error: 'Please enter your full name.' });
  if (!email) return res.status(400).json({ error: 'Please enter a valid email address.' });
  if (!username) return res.status(400).json({ error: 'Username must be 3-24 chars (letters, numbers, _).' });
  if (!validatePassword(password)) return res.status(400).json({ error: 'Password must be at least 8 characters.' });
  if (req.body.age && age === null) return res.status(400).json({ error: 'Age must be between 18 and 120.' });

  const db = loadDb();
  if (db.users.some((u) => u.email === email)) return res.status(409).json({ error: 'Email already registered.' });
  if (db.users.some((u) => u.username === username)) return res.status(409).json({ error: 'Username already taken.' });

  const sessionId = crypto.randomUUID();
  const user = {
    id: `u-${crypto.randomUUID()}`,
    username,
    email,
    passwordHash: hashPassword(password),
    fullName,
    bio: '',
    age,
    country,
    gender,
    interests: [],
    avatarUrl: '',
    settings: { profilePublic: true, allowFriendRequests: true, allowPartnerRequests: true, showQr: true },
    sessions: [sessionId],
    createdAt: Date.now()
  };
  db.users.push(user);
  saveDb();

  const token = signSessionToken(user.id, sessionId);
  setSessionCookie(res, token);
  res.status(201).json({ user: publicUser(user, user.id, db) });
});

app.post('/api/auth/login', authLimiter, (req, res) => {
  const identifier = cleanText(req.body.email || req.body.username || '', 120).toLowerCase();
  const password = req.body.password;
  if (!identifier || typeof password !== 'string') {
    return res.status(400).json({ error: 'Email/username and password are required.' });
  }
  const db = loadDb();
  const user = db.users.find((u) => u.email === identifier || u.username === identifier);
  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid credentials.' });
  }
  const sessionId = crypto.randomUUID();
  user.sessions = [...(user.sessions || []).slice(-9), sessionId];
  saveDb();

  const token = signSessionToken(user.id, sessionId);
  setSessionCookie(res, token);
  res.json({ user: publicUser(user, user.id, db) });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.user.id);
  if (user) {
    user.sessions = (user.sessions || []).filter((sid) => sid !== req.sessionId);
    saveDb();
  }
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  const db = loadDb();
  res.json({ user: publicUser(req.user, req.user.id, db) });
});

app.post('/api/auth/change-password', requireAuth, authLimiter, (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (!verifyPassword(currentPassword, req.user.passwordHash)) {
    return res.status(400).json({ error: 'Current password is incorrect.' });
  }
  if (!validatePassword(newPassword)) {
    return res.status(400).json({ error: 'New password must be at least 8 characters.' });
  }
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.user.id);
  user.passwordHash = hashPassword(newPassword);
  user.sessions = [req.sessionId]; // invalidate other devices
  saveDb();
  res.json({ ok: true });
});

app.delete('/api/auth/account', requireAuth, (req, res) => {
  const db = loadDb();
  deleteUserCascade(db, req.user.id);
  saveDb();
  clearSessionCookie(res);
  res.json({ ok: true, deleted: true });
});

// --- Image Upload (strict MIME & size validation, UUID filename) ---
app.post('/api/upload', requireAuth, uploadLimiter, (req, res) => {
  const dataUrl = req.body?.dataUrl;
  if (typeof dataUrl !== 'string') return res.status(400).json({ error: 'Image data is required.' });
  const match = dataUrl.match(/^data:(image\/[a-zA-Z0-9.+-]+);base64,([A-Za-z0-9+/=\s]+)$/);
  if (!match) return res.status(400).json({ error: 'Invalid image format.' });
  const mime = match[1].toLowerCase();
  const ext = ALLOWED_IMAGE_MIMES.get(mime);
  if (!ext) return res.status(400).json({ error: 'Only JPG, PNG, WEBP, and GIF images are allowed.' });

  const buffer = Buffer.from(match[2], 'base64');
  if (buffer.length < 12 || buffer.length > 4 * 1024 * 1024) {
    return res.status(400).json({ error: 'Image must be smaller than 4 MB.' });
  }
  const isJpg = buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  const isPng = buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47;
  const isGif = buffer.subarray(0, 4).toString('ascii') === 'GIF8';
  const isWebp = buffer.subarray(0, 4).toString('ascii') === 'RIFF' && buffer.subarray(8, 12).toString('ascii') === 'WEBP';
  const validSig = (ext === 'jpg' && isJpg) || (ext === 'png' && isPng) || (ext === 'gif' && isGif) || (ext === 'webp' && isWebp);
  if (!validSig) {
    return res.status(400).json({ error: 'Uploaded file does not match a valid image signature.' });
  }

  const filename = `${crypto.randomUUID()}.${ext}`;
  fs.writeFileSync(path.join(UPLOADS_DIR, filename), buffer);
  res.status(201).json({ url: `/uploads/${filename}` });
});

// --- Profile, Settings & QR ---
app.patch('/api/profile', requireAuth, (req, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.user.id);
  if (req.body.fullName !== undefined) {
    const fn = cleanText(req.body.fullName, 60);
    if (fn.length < 2) return res.status(400).json({ error: 'Name is too short.' });
    user.fullName = fn;
  }
  if (req.body.bio !== undefined) user.bio = cleanText(req.body.bio, 260);
  if (req.body.country !== undefined) user.country = cleanText(req.body.country, 50);
  if (req.body.age !== undefined) {
    const age = validateAge(req.body.age);
    if (age === null) return res.status(400).json({ error: 'Age must be between 18 and 120.' });
    user.age = age;
  }
  if (req.body.gender !== undefined) {
    const g = validateGender(req.body.gender);
    if (!g) return res.status(400).json({ error: 'Invalid gender option.' });
    user.gender = g;
  }
  if (req.body.avatarUrl !== undefined) {
    user.avatarUrl = validateSafeImageUrl(req.body.avatarUrl);
  }
  if (Array.isArray(req.body.interests)) {
    user.interests = req.body.interests.map((x) => cleanText(x, 24)).filter(Boolean).slice(0, 8);
  }
  saveDb();
  res.json({ user: publicUser(user, user.id, db) });
});

app.patch('/api/settings', requireAuth, (req, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.user.id);
  user.settings = {
    profilePublic: req.body.profilePublic !== undefined ? Boolean(req.body.profilePublic) : user.settings.profilePublic,
    allowFriendRequests: req.body.allowFriendRequests !== undefined ? Boolean(req.body.allowFriendRequests) : user.settings.allowFriendRequests,
    allowPartnerRequests: req.body.allowPartnerRequests !== undefined ? Boolean(req.body.allowPartnerRequests) : user.settings.allowPartnerRequests,
    showQr: req.body.showQr !== undefined ? Boolean(req.body.showQr) : user.settings.showQr
  };
  saveDb();
  res.json({ settings: user.settings });
});

app.get('/api/users/:username', requireAuth, (req, res) => {
  const uname = validateUsername(req.params.username);
  if (!uname) return res.status(400).json({ error: 'Invalid username.' });
  const db = loadDb();
  const target = db.users.find((u) => u.username === uname);
  if (!target) return res.status(404).json({ error: 'Profile not found.' });
  if (isBlockedBetween(db, req.user.id, target.id)) {
    return res.status(403).json({ error: 'This profile is unavailable.' });
  }
  const posts = db.posts
    .filter((p) => p.userId === target.id)
    .sort((a, b) => b.createdAt - a.createdAt)
    .map((p) => formatPost(p, req.user.id, db));
  res.json({ user: publicUser(target, req.user.id, db), posts });
});

app.get('/api/users/:username/qr', requireAuth, async (req, res) => {
  const uname = validateUsername(req.params.username);
  if (!uname) return res.status(400).json({ error: 'Invalid username.' });
  const db = loadDb();
  const target = db.users.find((u) => u.username === uname);
  if (!target) return res.status(404).json({ error: 'User not found.' });
  if (target.id !== req.user.id && (target.settings?.showQr === false || isBlockedBetween(db, req.user.id, target.id))) {
    return res.status(403).json({ error: 'QR sharing is unavailable for this user.' });
  }
  const payload = `webdrop://u/${target.username}`;
  const dataUrl = await QRCode.toDataURL(payload, {
    width: 320,
    margin: 2,
    color: { dark: '#3A0913', light: '#FBF3E7' }
  });
  res.json({ payload, dataUrl, username: target.username });
});

// --- International Search & Filters ---
app.get('/api/search', requireAuth, (req, res) => {
  const q = cleanText(req.query.q || '', 60).toLowerCase();
  const country = cleanText(req.query.country || '', 50).toLowerCase();
  const gender = cleanText(req.query.gender || '', 30).toLowerCase();
  const minAge = req.query.minAge ? Number(req.query.minAge) : 18;
  const maxAge = req.query.maxAge ? Number(req.query.maxAge) : 120;

  const db = loadDb();
  const results = db.users
    .filter((u) => {
      if (u.id === req.user.id) return false;
      if (u.settings?.profilePublic === false) return false;
      if (isBlockedBetween(db, req.user.id, u.id)) return false;
      if (Number.isFinite(minAge) && u.age < minAge) return false;
      if (Number.isFinite(maxAge) && u.age > maxAge) return false;
      if (country && country !== 'all' && u.country.toLowerCase() !== country) return false;
      if (gender && gender !== 'all' && u.gender.toLowerCase() !== gender) return false;
      if (q) {
        const hay = `${u.username} ${u.fullName} ${u.bio} ${u.country} ${(u.interests || []).join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    })
    .map((u) => publicUser(u, req.user.id, db));

  const countries = [...new Set(db.users.map((u) => u.country))].sort();
  res.json({ results, countries });
});

// --- Social: Friends & Partners (BF/GF request-first) & Block ---
app.get('/api/social', requireAuth, (req, res) => {
  const db = loadDb();
  const uid = req.user.id;
  const mapUser = (id) => publicUser(db.users.find((u) => u.id === id), uid, db);

  const friends = db.friendships
    .filter((f) => f.users.includes(uid))
    .map((f) => mapUser(f.users.find((x) => x !== uid)))
    .filter(Boolean);

  const partners = db.partnerships
    .filter((p) => p.users.includes(uid))
    .map((p) => mapUser(p.users.find((x) => x !== uid)))
    .filter(Boolean);

  const incomingFriends = db.friendRequests
    .filter((r) => r.toId === uid)
    .map((r) => ({ id: r.id, from: mapUser(r.fromId), createdAt: r.createdAt }))
    .filter((r) => r.from);

  const outgoingFriends = db.friendRequests
    .filter((r) => r.fromId === uid)
    .map((r) => ({ id: r.id, to: mapUser(r.toId), createdAt: r.createdAt }))
    .filter((r) => r.to);

  const incomingPartners = db.partnerRequests
    .filter((r) => r.toId === uid)
    .map((r) => ({ id: r.id, from: mapUser(r.fromId), createdAt: r.createdAt }))
    .filter((r) => r.from);

  const outgoingPartners = db.partnerRequests
    .filter((r) => r.fromId === uid)
    .map((r) => ({ id: r.id, to: mapUser(r.toId), createdAt: r.createdAt }))
    .filter((r) => r.to);

  const blocked = db.blocks
    .filter((b) => b.blockerId === uid)
    .map((b) => mapUser(b.blockedId))
    .filter(Boolean);

  res.json({ friends, partners, incomingFriends, outgoingFriends, incomingPartners, outgoingPartners, blocked });
});

app.post('/api/friends/request/:userId', requireAuth, (req, res) => {
  const db = loadDb();
  const target = db.users.find((u) => u.id === req.params.userId);
  if (!target || target.id === req.user.id) return res.status(404).json({ error: 'User not found.' });
  if (isBlockedBetween(db, req.user.id, target.id)) return res.status(403).json({ error: 'Action not allowed.' });
  if (target.settings?.allowFriendRequests === false) return res.status(403).json({ error: 'User disabled friend requests.' });
  if (db.friendships.some((f) => f.users.includes(req.user.id) && f.users.includes(target.id))) {
    return res.status(409).json({ error: 'Already friends.' });
  }
  if (db.friendRequests.some((r) =>
    (r.fromId === req.user.id && r.toId === target.id) || (r.fromId === target.id && r.toId === req.user.id)
  )) {
    return res.status(409).json({ error: 'Friend request already pending.' });
  }
  db.friendRequests.push({ id: `fr-${crypto.randomUUID()}`, fromId: req.user.id, toId: target.id, createdAt: Date.now() });
  saveDb();
  res.status(201).json({ ok: true });
});

app.post('/api/friends/respond/:reqId', requireAuth, (req, res) => {
  const db = loadDb();
  const idx = db.friendRequests.findIndex((r) => r.id === req.params.reqId && r.toId === req.user.id);
  if (idx < 0) return res.status(404).json({ error: 'Request not found.' });
  const reqObj = db.friendRequests[idx];
  db.friendRequests.splice(idx, 1);
  if (req.body.accept) {
    db.friendships.push({ id: `f-${crypto.randomUUID()}`, users: [reqObj.fromId, reqObj.toId], createdAt: Date.now() });
  }
  saveDb();
  res.json({ ok: true });
});

app.delete('/api/friends/:userId', requireAuth, (req, res) => {
  const db = loadDb();
  db.friendships = db.friendships.filter((f) => !(f.users.includes(req.user.id) && f.users.includes(req.params.userId)));
  saveDb();
  res.json({ ok: true });
});

app.post('/api/partners/request/:userId', requireAuth, (req, res) => {
  const db = loadDb();
  const target = db.users.find((u) => u.id === req.params.userId);
  if (!target || target.id === req.user.id) return res.status(404).json({ error: 'User not found.' });
  if (isBlockedBetween(db, req.user.id, target.id)) return res.status(403).json({ error: 'Action not allowed.' });
  if (target.settings?.allowPartnerRequests === false) return res.status(403).json({ error: 'User disabled partner requests.' });
  if (db.partnerships.some((p) => p.users.includes(req.user.id) && p.users.includes(target.id))) {
    return res.status(409).json({ error: 'Already in Partner list.' });
  }
  if (db.partnerRequests.some((r) =>
    (r.fromId === req.user.id && r.toId === target.id) || (r.fromId === target.id && r.toId === req.user.id)
  )) {
    return res.status(409).json({ error: 'Partner request already pending.' });
  }
  db.partnerRequests.push({ id: `pr-${crypto.randomUUID()}`, fromId: req.user.id, toId: target.id, createdAt: Date.now() });
  saveDb();
  res.status(201).json({ ok: true });
});

app.post('/api/partners/respond/:reqId', requireAuth, (req, res) => {
  const db = loadDb();
  const idx = db.partnerRequests.findIndex((r) => r.id === req.params.reqId && r.toId === req.user.id);
  if (idx < 0) return res.status(404).json({ error: 'Partner request not found.' });
  const reqObj = db.partnerRequests[idx];
  db.partnerRequests.splice(idx, 1);
  if (req.body.accept) {
    db.partnerships.push({ id: `pt-${crypto.randomUUID()}`, users: [reqObj.fromId, reqObj.toId], createdAt: Date.now() });
  }
  saveDb();
  res.json({ ok: true });
});

app.delete('/api/partners/:userId', requireAuth, (req, res) => {
  const db = loadDb();
  db.partnerships = db.partnerships.filter((p) => !(p.users.includes(req.user.id) && p.users.includes(req.params.userId)));
  saveDb();
  res.json({ ok: true });
});

app.post('/api/block/:userId', requireAuth, (req, res) => {
  const db = loadDb();
  const targetId = req.params.userId;
  if (targetId === req.user.id || !db.users.some((u) => u.id === targetId)) {
    return res.status(404).json({ error: 'User not found.' });
  }
  if (!db.blocks.some((b) => b.blockerId === req.user.id && b.blockedId === targetId)) {
    db.blocks.push({ blockerId: req.user.id, blockedId: targetId, createdAt: Date.now() });
  }
  db.friendships = db.friendships.filter((f) => !(f.users.includes(req.user.id) && f.users.includes(targetId)));
  db.partnerships = db.partnerships.filter((p) => !(p.users.includes(req.user.id) && p.users.includes(targetId)));
  db.friendRequests = db.friendRequests.filter((r) => !((r.fromId === req.user.id && r.toId === targetId) || (r.fromId === targetId && r.toId === req.user.id)));
  db.partnerRequests = db.partnerRequests.filter((r) => !((r.fromId === req.user.id && r.toId === targetId) || (r.fromId === targetId && r.toId === req.user.id)));
  saveDb();
  res.json({ ok: true });
});

app.delete('/api/block/:userId', requireAuth, (req, res) => {
  const db = loadDb();
  db.blocks = db.blocks.filter((b) => !(b.blockerId === req.user.id && b.blockedId === req.params.userId));
  saveDb();
  res.json({ ok: true });
});

// --- Posts Feed ("old Insta style") ---
function formatPost(post, viewerId, db) {
  const author = db.users.find((u) => u.id === post.userId);
  return {
    id: post.id,
    caption: post.caption,
    imageUrl: post.imageUrl || '',
    author: publicUser(author, viewerId, db),
    likeCount: (post.likes || []).length,
    likedByMe: (post.likes || []).includes(viewerId),
    canDelete: post.userId === viewerId,
    comments: (post.comments || []).map((c) => {
      const cu = db.users.find((u) => u.id === c.userId);
      return {
        id: c.id,
        text: c.text,
        authorUsername: cu ? cu.username : 'deleted',
        createdAt: c.createdAt
      };
    }),
    createdAt: post.createdAt
  };
}

app.get('/api/posts', requireAuth, (req, res) => {
  const db = loadDb();
  const posts = db.posts
    .filter((p) => !isBlockedBetween(db, req.user.id, p.userId))
    .sort((a, b) => b.createdAt - a.createdAt)
    .map((p) => formatPost(p, req.user.id, db));
  res.json({ posts });
});

app.post('/api/posts', requireAuth, (req, res) => {
  const caption = cleanText(req.body.caption, 500);
  const imageUrl = validateSafeImageUrl(req.body.imageUrl);
  if (!caption && !imageUrl) return res.status(400).json({ error: 'Add a caption or image.' });

  const db = loadDb();
  const post = {
    id: `p-${crypto.randomUUID()}`,
    userId: req.user.id,
    caption,
    imageUrl,
    likes: [],
    comments: [],
    createdAt: Date.now()
  };
  db.posts.push(post);
  saveDb();
  res.status(201).json({ post: formatPost(post, req.user.id, db) });
});

app.post('/api/posts/:id/like', requireAuth, (req, res) => {
  const db = loadDb();
  const post = db.posts.find((p) => p.id === req.params.id);
  if (!post) return res.status(404).json({ error: 'Post not found.' });
  if (isBlockedBetween(db, req.user.id, post.userId)) return res.status(403).json({ error: 'Action not allowed.' });
  post.likes = post.likes || [];
  const i = post.likes.indexOf(req.user.id);
  if (i >= 0) post.likes.splice(i, 1);
  else post.likes.push(req.user.id);
  saveDb();
  res.json({ post: formatPost(post, req.user.id, db) });
});

app.post('/api/posts/:id/comment', requireAuth, (req, res) => {
  const text = cleanText(req.body.text, 300);
  if (!text) return res.status(400).json({ error: 'Comment cannot be empty.' });
  const db = loadDb();
  const post = db.posts.find((p) => p.id === req.params.id);
  if (!post) return res.status(404).json({ error: 'Post not found.' });
  if (isBlockedBetween(db, req.user.id, post.userId)) return res.status(403).json({ error: 'Action not allowed.' });
  post.comments = post.comments || [];
  post.comments.push({ id: `c-${crypto.randomUUID()}`, userId: req.user.id, text, createdAt: Date.now() });
  saveDb();
  res.status(201).json({ post: formatPost(post, req.user.id, db) });
});

app.delete('/api/posts/:id', requireAuth, (req, res) => {
  const db = loadDb();
  const post = db.posts.find((p) => p.id === req.params.id);
  if (!post) return res.status(404).json({ error: 'Post not found.' });
  if (post.userId !== req.user.id) return res.status(403).json({ error: 'You can only delete your own posts.' });
  db.posts = db.posts.filter((p) => p.id !== post.id);
  saveDb();
  res.json({ ok: true });
});

// --- Encrypted Chat (AES-256-GCM at rest + emojis + images + delete) ---
app.get('/api/chats', requireAuth, (req, res) => {
  const db = loadDb();
  const uid = req.user.id;
  const peers = new Map();

  for (const m of db.messages) {
    if (m.fromId !== uid && m.toId !== uid) continue;
    const peerId = m.fromId === uid ? m.toId : m.fromId;
    if (isBlockedBetween(db, uid, peerId)) continue;
    const existing = peers.get(peerId);
    if (!existing || m.createdAt > existing.createdAt) {
      peers.set(peerId, m);
    }
  }

  const threads = [...peers.entries()]
    .map(([peerId, last]) => {
      const peer = db.users.find((u) => u.id === peerId);
      if (!peer) return null;
      return {
        peer: publicUser(peer, uid, db),
        lastMessage: last.imageUrl ? '📷 Photo' : decryptMessage(last.encrypted),
        lastAt: last.createdAt
      };
    })
    .filter(Boolean)
    .sort((a, b) => b.lastAt - a.lastAt);

  res.json({ threads });
});

app.get('/api/chats/:peerId/messages', requireAuth, (req, res) => {
  const db = loadDb();
  const uid = req.user.id;
  const peerId = req.params.peerId;
  if (isBlockedBetween(db, uid, peerId)) return res.status(403).json({ error: 'Chat unavailable.' });
  const peer = db.users.find((u) => u.id === peerId);
  if (!peer) return res.status(404).json({ error: 'User not found.' });

  const messages = db.messages
    .filter((m) => (m.fromId === uid && m.toId === peerId) || (m.fromId === peerId && m.toId === uid))
    .sort((a, b) => a.createdAt - b.createdAt)
    .map((m) => ({
      id: m.id,
      fromId: m.fromId,
      toId: m.toId,
      mine: m.fromId === uid,
      text: m.encrypted ? decryptMessage(m.encrypted) : '',
      imageUrl: m.imageUrl || '',
      createdAt: m.createdAt
    }));

  res.json({ peer: publicUser(peer, uid, db), messages, encrypted: true });
});

app.post('/api/chats/:peerId/messages', requireAuth, (req, res) => {
  const db = loadDb();
  const uid = req.user.id;
  const peerId = req.params.peerId;
  if (peerId === uid) return res.status(400).json({ error: 'Cannot message yourself.' });
  if (isBlockedBetween(db, uid, peerId)) return res.status(403).json({ error: 'Cannot message this user.' });
  const peer = db.users.find((u) => u.id === peerId);
  if (!peer) return res.status(404).json({ error: 'User not found.' });

  const text = cleanText(req.body.text, 2000);
  const imageUrl = validateSafeImageUrl(req.body.imageUrl);
  if (!text && !imageUrl) return res.status(400).json({ error: 'Message cannot be empty.' });

  const msg = {
    id: `m-${crypto.randomUUID()}`,
    fromId: uid,
    toId: peerId,
    encrypted: text ? encryptMessage(text) : null,
    imageUrl,
    createdAt: Date.now()
  };
  db.messages.push(msg);
  saveDb();

  res.status(201).json({
    message: {
      id: msg.id,
      fromId: msg.fromId,
      toId: msg.toId,
      mine: true,
      text,
      imageUrl,
      createdAt: msg.createdAt
    }
  });
});

app.delete('/api/chats/:peerId/messages/:msgId', requireAuth, (req, res) => {
  const db = loadDb();
  const msg = db.messages.find((m) => m.id === req.params.msgId && m.toId === req.params.peerId);
  if (!msg) return res.status(404).json({ error: 'Message not found.' });
  if (msg.fromId !== req.user.id) return res.status(403).json({ error: 'You can only delete your own messages.' });
  db.messages = db.messages.filter((m) => m.id !== msg.id);
  saveDb();
  res.json({ ok: true });
});

app.delete('/api/chats/:peerId', requireAuth, (req, res) => {
  const db = loadDb();
  const uid = req.user.id;
  const peerId = req.params.peerId;
  db.messages = db.messages.filter(
    (m) => !((m.fromId === uid && m.toId === peerId) || (m.fromId === peerId && m.toId === uid))
  );
  saveDb();
  res.json({ ok: true });
});

// --- Safety Reports ---
app.post('/api/reports', requireAuth, reportLimiter, (req, res) => {
  const targetType = req.body.targetType === 'post' ? 'post' : 'user';
  const targetId = cleanText(req.body.targetId, 80);
  const reason = cleanText(req.body.reason, 80);
  const details = cleanText(req.body.details, 500);
  if (!targetId || !reason) return res.status(400).json({ error: 'Target and reason are required.' });

  const db = loadDb();
  db.reports.push({
    id: `r-${crypto.randomUUID()}`,
    reporterId: req.user.id,
    targetType,
    targetId,
    reason,
    details,
    createdAt: Date.now()
  });
  saveDb();
  res.status(201).json({ ok: true, message: 'Report submitted for review.' });
});

// --- Role-Based Access Control (Admin Only) ---
function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required.' });
  }
  next();
}

app.get('/api/admin/overview', requireAuth, requireAdmin, (_req, res) => {
  const db = loadDb();
  res.json({
    users: db.users.map((u) => ({
      id: u.id,
      username: u.username,
      email: u.email,
      role: u.role === 'admin' ? 'admin' : 'user',
      country: u.country,
      createdAt: u.createdAt
    })),
    reports: db.reports,
    stats: {
      totalUsers: db.users.length,
      totalPosts: db.posts.length,
      totalReports: db.reports.length,
      totalMessages: db.messages.length
    }
  });
});

app.delete('/api/admin/users/:userId', requireAuth, requireAdmin, (req, res) => {
  if (req.params.userId === req.user.id) {
    return res.status(400).json({ error: 'Admin cannot delete own account via admin endpoint.' });
  }
  const db = loadDb();
  const exists = db.users.some((u) => u.id === req.params.userId);
  if (!exists) return res.status(404).json({ error: 'User not found.' });
  deleteUserCascade(db, req.params.userId);
  saveDb();
  res.json({ ok: true });
});

app.delete('/api/admin/posts/:id', requireAuth, requireAdmin, (req, res) => {
  const db = loadDb();
  const before = db.posts.length;
  db.posts = db.posts.filter((p) => p.id !== req.params.id);
  if (db.posts.length === before) return res.status(404).json({ error: 'Post not found.' });
  saveDb();
  res.json({ ok: true });
});

app.delete('/api/admin/reports/:id', requireAuth, requireAdmin, (req, res) => {
  const db = loadDb();
  const before = db.reports.length;
  db.reports = db.reports.filter((r) => r.id !== req.params.id);
  if (db.reports.length === before) return res.status(404).json({ error: 'Report not found.' });
  saveDb();
  res.json({ ok: true });
});

// SPA fallback for direct profile URLs like /u/aria_velvet
app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'Not found' });
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

app.use((err, _req, res, _next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Invalid JSON payload.' });
  }
  console.error('Server error:', err.message);
  res.status(500).json({ error: 'Internal server error.' });
});

app.listen(PORT, () => {
  console.log(`WebDrop server running at http://localhost:${PORT}`);
});
