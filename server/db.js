'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { hashPassword } = require('./security');

const DB_PATH = path.join(__dirname, 'data', 'webdrop.db.json');

function createSeedData() {
  const demoPass = hashPassword('WebDropDemo!2026');
  const now = Date.now();
  const u1 = {
    id: 'u-aria',
    username: 'aria_velvet',
    email: 'aria@webdrop.demo',
    role: 'admin',
    passwordHash: demoPass,
    fullName: 'Aria Kapoor',
    bio: 'Film photography, late-night chai & velvet sunsets.',
    age: 23,
    country: 'India',
    gender: 'Woman',
    interests: ['Photography', 'Music', 'Travel'],
    avatarUrl: '',
    settings: { profilePublic: true, allowFriendRequests: true, allowPartnerRequests: true, showQr: true },
    sessions: [],
    createdAt: now - 86400000 * 12
  };
  const u2 = {
    id: 'u-jihoon',
    username: 'jihoon_seoul',
    email: 'jihoon@webdrop.demo',
    passwordHash: demoPass,
    fullName: 'Jihoon Park',
    bio: 'Vinyl collector & espresso nerd in Seoul.',
    age: 26,
    country: 'South Korea',
    gender: 'Man',
    interests: ['Coffee', 'Design', 'Gaming'],
    avatarUrl: '',
    settings: { profilePublic: true, allowFriendRequests: true, allowPartnerRequests: true, showQr: true },
    sessions: [],
    createdAt: now - 86400000 * 10
  };
  const u3 = {
    id: 'u-elena',
    username: 'elena_roma',
    email: 'elena@webdrop.demo',
    passwordHash: demoPass,
    fullName: 'Elena Conti',
    bio: 'Architecture student. Chasing golden hour in Rome.',
    age: 24,
    country: 'Italy',
    gender: 'Woman',
    interests: ['Art', 'Architecture', 'Cooking'],
    avatarUrl: '',
    settings: { profilePublic: true, allowFriendRequests: true, allowPartnerRequests: true, showQr: true },
    sessions: [],
    createdAt: now - 86400000 * 8
  };
  const u4 = {
    id: 'u-lucas',
    username: 'lucas_tokyo',
    email: 'lucas@webdrop.demo',
    passwordHash: demoPass,
    fullName: 'Lucas Sato',
    bio: 'Building indie web apps and shooting 35mm neon streets.',
    age: 28,
    country: 'Japan',
    gender: 'Man',
    interests: ['Coding', 'Photography', 'Anime'],
    avatarUrl: '',
    settings: { profilePublic: true, allowFriendRequests: true, allowPartnerRequests: true, showQr: true },
    sessions: [],
    createdAt: now - 86400000 * 6
  };
  const u5 = {
    id: 'u-maya',
    username: 'maya_nyc',
    email: 'maya@webdrop.demo',
    passwordHash: demoPass,
    fullName: 'Maya Lin',
    bio: 'Curating crimson palettes, books & cozy playlists.',
    age: 22,
    country: 'United States',
    gender: 'Non-binary',
    interests: ['Reading', 'Fashion', 'Playlists'],
    avatarUrl: '',
    settings: { profilePublic: true, allowFriendRequests: true, allowPartnerRequests: true, showQr: true },
    sessions: [],
    createdAt: now - 86400000 * 4
  };
  const u6 = {
    id: 'u-sofia',
    username: 'sofia_madrid',
    email: 'sofia@webdrop.demo',
    passwordHash: demoPass,
    fullName: 'Sofia Rivera',
    bio: 'Dancing, tapas & spontaneous weekend trips.',
    age: 25,
    country: 'Spain',
    gender: 'Woman',
    interests: ['Dance', 'Travel', 'Cinema'],
    avatarUrl: '',
    settings: { profilePublic: true, allowFriendRequests: true, allowPartnerRequests: true, showQr: true },
    sessions: [],
    createdAt: now - 86400000 * 2
  };

  return {
    users: [u1, u2, u3, u4, u5, u6],
    posts: [
      {
        id: 'p-welcome-1',
        userId: 'u-aria',
        caption: 'Welcome to WebDrop — deep crimson glass, encrypted chats, and instant QR connects.',
        imageUrl: '/assets/logo.jpg',
        likes: ['u-jihoon', 'u-elena', 'u-maya'],
        comments: [
          {
            id: 'c-1',
            userId: 'u-jihoon',
            text: 'Love this aesthetic!',
            createdAt: now - 3600000 * 10
          }
        ],
        createdAt: now - 3600000 * 18
      },
      {
        id: 'p-welcome-2',
        userId: 'u-elena',
        caption: 'Evening velvet skies inspired the new mood.',
        imageUrl: '',
        likes: ['u-aria', 'u-sofia'],
        comments: [],
        createdAt: now - 3600000 * 5
      }
    ],
    friendRequests: [],
    friendships: [],
    partnerRequests: [],
    partnerships: [],
    messages: [],
    blocks: [],
    reports: []
  };
}

let cache = null;

function loadDb() {
  if (cache) return cache;
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  if (!fs.existsSync(DB_PATH)) {
    cache = createSeedData();
    saveDb();
    return cache;
  }
  try {
    cache = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
  } catch (_) {
    cache = createSeedData();
    saveDb();
  }
  return cache;
}

function saveDb() {
  if (!cache) return;
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  const tmp = `${DB_PATH}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(cache, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DB_PATH);
}

function publicUser(u, viewerId = null, db = loadDb()) {
  if (!u) return null;
  const partnerEdge = db.partnerships.find((p) => p.users.includes(u.id));
  const partnerId = partnerEdge ? partnerEdge.users.find((id) => id !== u.id) : null;
  const partner = partnerId ? db.users.find((x) => x.id === partnerId) : null;
  const isFriend = viewerId ? db.friendships.some((f) => f.users.includes(u.id) && f.users.includes(viewerId)) : false;
  const isPartner = viewerId ? Boolean(partnerEdge && partnerEdge.users.includes(viewerId)) : false;
  const isBlocked = viewerId ? db.blocks.some((b) => b.blockerId === viewerId && b.blockedId === u.id) : false;

  return {
    id: u.id,
    username: u.username,
    fullName: u.fullName,
    bio: u.bio || '',
    age: u.age,
    country: u.country,
    gender: u.gender,
    interests: Array.isArray(u.interests) ? u.interests : [],
    avatarUrl: u.avatarUrl || '',
    partnerUsername: partner ? partner.username : null,
    partnerName: partner ? partner.fullName : null,
    settings: {
      profilePublic: u.settings?.profilePublic !== false,
      allowFriendRequests: u.settings?.allowFriendRequests !== false,
      allowPartnerRequests: u.settings?.allowPartnerRequests !== false,
      showQr: u.settings?.showQr !== false
    },
    relation: viewerId ? { isFriend, isPartner, isBlocked } : undefined,
    createdAt: u.createdAt
  };
}

function isBlockedBetween(db, aId, bId) {
  return db.blocks.some(
    (b) => (b.blockerId === aId && b.blockedId === bId) || (b.blockerId === bId && b.blockedId === aId)
  );
}

function deleteUserCascade(db, userId) {
  db.users = db.users.filter((u) => u.id !== userId);
  db.posts = db.posts.filter((p) => p.userId !== userId);
  db.posts.forEach((p) => {
    p.likes = (p.likes || []).filter((id) => id !== userId);
    p.comments = (p.comments || []).filter((c) => c.userId !== userId);
  });
  db.friendRequests = db.friendRequests.filter((r) => r.fromId !== userId && r.toId !== userId);
  db.friendships = db.friendships.filter((f) => !f.users.includes(userId));
  db.partnerRequests = db.partnerRequests.filter((r) => r.fromId !== userId && r.toId !== userId);
  db.partnerships = db.partnerships.filter((p) => !p.users.includes(userId));
  db.messages = db.messages.filter((m) => m.fromId !== userId && m.toId !== userId);
  db.blocks = db.blocks.filter((b) => b.blockerId !== userId && b.blockedId !== userId);
  db.reports = db.reports.filter((r) => r.reporterId !== userId);
}

module.exports = {
  loadDb,
  saveDb,
  publicUser,
  isBlockedBetween,
  deleteUserCascade
};
