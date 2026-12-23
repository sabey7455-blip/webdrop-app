'use strict';

(() => {
  const EMOJIS = [
    '😊', '❤️', '🔥', '✨', '🥰', '😂', '😍', '🥺',
    '🤝', '🎉', '🍷', '🌹', '🌙', '☕', '🎵', '📸',
    '💜', '🫶', '🙏', '👋', '😌', '😎', '🤔', '💯'
  ];

  const state = {
    user: null,
    activeTab: 'feed',
    posts: [],
    pendingPostImage: '',
    pendingChatImage: '',
    social: null,
    threads: [],
    activePeer: null,
    messages: [],
    qrDataUrl: '',
    qrPayload: '',
    scanStream: null,
    scanTimer: null,
    reportTarget: null,
    confirmCallback: null
  };

  // --- Security & DOM Helpers ---
  function esc(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function safeImgUrl(url) {
    if (typeof url !== 'string') return '';
    const t = url.trim();
    if (/^\/uploads\/[a-zA-Z0-9._-]+$/.test(t) && !t.includes('..')) return t;
    if (/^\/assets\/[a-zA-Z0-9._-]+$/.test(t) && !t.includes('..')) return t;
    if (/^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=\s]+$/i.test(t)) return t;
    return '';
  }

  function initials(name) {
    const parts = String(name || '?').trim().split(/\s+/).filter(Boolean);
    return (parts[0]?.[0] || '?') + (parts[1]?.[0] || '');
  }

  function avatarHtml(user, sizeClass = '') {
    const src = safeImgUrl(user?.avatarUrl);
    if (src) {
      return `<div class="avatar ${esc(sizeClass)}"><img src="${esc(src)}" alt="${esc(user?.fullName || 'User')}"></div>`;
    }
    return `<div class="avatar ${esc(sizeClass)}">${esc(initials(user?.fullName || user?.username))}</div>`;
  }

  function formatTime(ts) {
    if (!ts) return '';
    const diff = Date.now() - Number(ts);
    if (diff < 60_000) return 'just now';
    if (diff < 3_600_000) return `${Math.floor(diff / 60_000)}m ago`;
    if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)}h ago`;
    return new Date(ts).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  }

  function $(id) {
    return document.getElementById(id);
  }

  function toast(message, type = 'info') {
    const wrap = $('toast-container');
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = String(message || '');
    wrap.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  async function api(url, options = {}) {
    const opts = {
      method: options.method || 'GET',
      credentials: 'same-origin',
      headers: { ...(options.headers || {}) }
    };
    if (options.body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(options.body);
    }
    const res = await fetch(url, opts);
    let data = {};
    try {
      data = await res.json();
    } catch (_) {
      data = {};
    }
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function readFileAsDataUrl(file) {
    return new Promise((resolve, reject) => {
      if (!file) return reject(new Error('No file selected.'));
      if (file.size > 4 * 1024 * 1024) return reject(new Error('Image must be smaller than 4 MB.'));
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(new Error('Failed to read image.'));
      reader.readAsDataURL(file);
    });
  }

  async function uploadImageFile(file) {
    const dataUrl = await readFileAsDataUrl(file);
    const res = await api('/api/upload', { method: 'POST', body: { dataUrl } });
    return { url: res.url, preview: dataUrl };
  }

  // --- Modals ---
  function openModal(id) {
    $(id).hidden = false;
  }

  function closeModal(id) {
    $(id).hidden = true;
  }

  function askConfirm(title, message, onConfirm) {
    $('confirm-modal-title').textContent = title;
    $('confirm-modal-message').textContent = message;
    state.confirmCallback = onConfirm;
    openModal('confirm-modal');
  }

  function openReportModal(targetType, targetId, label) {
    state.reportTarget = { targetType, targetId };
    $('report-target-label').textContent = `Reporting ${targetType}: ${label}`;
    $('report-details').value = '';
    openModal('report-modal');
  }

  // --- Auth & Shell ---
  function setAuthMode(mode) {
    const isLogin = mode === 'login';
    document.querySelectorAll('.auth-tab').forEach((btn) => {
      const active = btn.dataset.authMode === mode;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', String(active));
    });
    $('login-form').hidden = !isLogin;
    $('register-form').hidden = isLogin;
    $('login-error').hidden = true;
    $('register-error').hidden = true;
  }

  function renderCurrentUserChrome() {
    const u = state.user;
    if (!u) return;
    $('sidebar-user').innerHTML = `
      ${avatarHtml(u, 'avatar-sm')}
      <div class="sidebar-user-meta">
        <span class="sidebar-user-name">${esc(u.fullName)}</span>
        <span class="sidebar-user-handle">@${esc(u.username)}</span>
      </div>
    `;
    $('mobile-user-chip').textContent = `@${u.username}`;
  }

  function showApp(user) {
    state.user = user;
    $('auth-view').hidden = true;
    $('app-view').hidden = false;
    renderCurrentUserChrome();
    populateSettingsForm();
    switchTab('feed');
    loadSocial();

    const pathMatch = window.location.pathname.match(/^\/u\/([a-z0-9_]{3,24})$/i);
    if (pathMatch) {
      openProfileModal(pathMatch[1]);
    }
  }

  function showAuth() {
    stopScanner();
    state.user = null;
    state.activePeer = null;
    state.messages = [];
    $('app-view').hidden = true;
    $('auth-view').hidden = false;
  }

  async function bootstrap() {
    buildEmojiPicker();
    try {
      const data = await api('/api/auth/me');
      showApp(data.user);
    } catch (_) {
      showAuth();
    }
  }

  function switchTab(tab) {
    state.activeTab = tab;
    if (tab !== 'qr') stopScanner();

    document.querySelectorAll('.tab-panel').forEach((panel) => {
      panel.hidden = panel.id !== `tab-${tab}`;
    });
    document.querySelectorAll('.nav-item, .mobile-nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tab === tab);
    });

    if (tab === 'feed') loadFeed();
    if (tab === 'explore') loadExplore();
    if (tab === 'qr') loadMyQr();
    if (tab === 'chats') loadChats();
    if (tab === 'social') loadSocial();
    if (tab === 'settings') populateSettingsForm();
  }

  // --- 1. Feed ---
  async function loadFeed() {
    const list = $('feed-list');
    try {
      const data = await api('/api/posts');
      state.posts = data.posts || [];
      renderFeed();
    } catch (err) {
      list.innerHTML = `<div class="glass-card empty-state">${esc(err.message)}</div>`;
    }
  }

  function renderFeed() {
    const list = $('feed-list');
    if (!state.posts.length) {
      list.innerHTML = `<div class="glass-card empty-state">No posts yet. Drop the first moment above.</div>`;
      return;
    }
    list.innerHTML = state.posts.map((p) => {
      const img = safeImgUrl(p.imageUrl);
      const author = p.author || { username: 'deleted', fullName: 'Deleted User', country: '' };
      const commentsHtml = (p.comments || []).map((c) => `
        <div class="comment-item">
          <span class="comment-author" data-action="open-profile" data-username="${esc(c.authorUsername)}">@${esc(c.authorUsername)}</span>
          <span>${esc(c.text)}</span>
        </div>
      `).join('');

      return `
        <article class="glass-card post-card" data-post-id="${esc(p.id)}">
          <div class="post-head">
            <button type="button" class="post-author-btn" data-action="open-profile" data-username="${esc(author.username)}">
              ${avatarHtml(author, 'avatar-sm')}
              <div>
                <div class="post-author-name">${esc(author.fullName)}</div>
                <div class="post-author-meta">@${esc(author.username)}${author.country ? ` · ${esc(author.country)}` : ''} · ${esc(formatTime(p.createdAt))}</div>
              </div>
            </button>
            <div class="btn-row">
              ${p.canDelete
                ? `<button type="button" class="btn btn-danger btn-sm" data-action="delete-post" data-id="${esc(p.id)}">Delete</button>`
                : `<button type="button" class="btn btn-ghost btn-sm" data-action="report-post" data-id="${esc(p.id)}" data-label="@${esc(author.username)}">Report</button>`}
            </div>
          </div>
          ${img ? `<div class="post-image-wrap"><img src="${esc(img)}" alt="Post photo" class="post-image"></div>` : ''}
          <div class="post-body">
            ${p.caption ? `<p class="post-caption">${esc(p.caption)}</p>` : ''}
            <div class="post-actions">
              <button type="button" class="btn btn-ghost btn-sm like-btn ${p.likedByMe ? 'liked' : ''}" data-action="toggle-like" data-id="${esc(p.id)}">
                ${p.likedByMe ? '&#9829;' : '&#9825;'} ${Number(p.likeCount) || 0}
              </button>
              <span class="muted-note">${(p.comments || []).length} comment${(p.comments || []).length === 1 ? '' : 's'}</span>
            </div>
            ${commentsHtml ? `<div class="comments-list">${commentsHtml}</div>` : ''}
            <form class="comment-form" data-post-id="${esc(p.id)}">
              <input type="text" name="comment" class="pill-input" maxlength="300" placeholder="Add a comment..." required>
              <button type="submit" class="btn btn-ghost btn-sm">Post</button>
            </form>
          </div>
        </article>
      `;
    }).join('');
  }

  // --- 2. Explore / International Search ---
  async function loadExplore() {
    const params = new URLSearchParams();
    const q = $('search-q').value.trim();
    const country = $('search-country').value;
    const gender = $('search-gender').value;
    const minAge = $('search-min-age').value;
    const maxAge = $('search-max-age').value;
    if (q) params.set('q', q);
    if (country && country !== 'all') params.set('country', country);
    if (gender && gender !== 'all') params.set('gender', gender);
    if (minAge) params.set('minAge', minAge);
    if (maxAge) params.set('maxAge', maxAge);

    const grid = $('explore-results');
    try {
      const data = await api(`/api/search?${params.toString()}`);
      populateCountrySelect(data.countries || []);
      const results = data.results || [];
      if (!results.length) {
        grid.innerHTML = `<div class="glass-card empty-state" style="grid-column:1/-1;">No matching profiles found. Try widening your filters.</div>`;
        return;
      }
      grid.innerHTML = results.map((u) => `
        <article class="glass-card user-card" data-action="open-profile" data-username="${esc(u.username)}">
          <div class="user-card-head">
            ${avatarHtml(u)}
            <div style="min-width:0;">
              <div class="user-card-name">${esc(u.fullName)}</div>
              <div class="user-card-meta">@${esc(u.username)} · ${esc(u.age)} · ${esc(u.country)}</div>
            </div>
          </div>
          ${u.bio ? `<p class="user-card-bio">${esc(u.bio)}</p>` : ''}
          <div class="chips-wrap">
            <span class="chip">${esc(u.gender)}</span>
            ${u.partnerUsername ? `<span class="chip chip-partner">&#9829; Partnered</span>` : ''}
            ${(u.interests || []).slice(0, 3).map((tag) => `<span class="chip">${esc(tag)}</span>`).join('')}
          </div>
        </article>
      `).join('');
    } catch (err) {
      grid.innerHTML = `<div class="glass-card empty-state" style="grid-column:1/-1;">${esc(err.message)}</div>`;
    }
  }

  function populateCountrySelect(countries) {
    const sel = $('search-country');
    const current = sel.value || 'all';
    const opts = ['<option value="all">All countries</option>'];
    countries.forEach((c) => {
      opts.push(`<option value="${esc(c)}">${esc(c)}</option>`);
    });
    sel.innerHTML = opts.join('');
    if ([...sel.options].some((o) => o.value === current)) {
      sel.value = current;
    }
  }

  // --- 3. QR & Scan ---
  async function loadMyQr() {
    if (!state.user) return;
    try {
      const data = await api(`/api/users/${encodeURIComponent(state.user.username)}/qr`);
      state.qrDataUrl = data.dataUrl;
      state.qrPayload = data.payload;
      $('my-qr-img').src = safeImgUrl(data.dataUrl);
      $('my-qr-payload').textContent = data.payload;
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function extractUsernameFromQr(raw) {
    const cleaned = String(raw || '').trim();
    const scheme = cleaned.match(/^webdrop:\/\/u\/([a-z0-9_]{3,24})$/i);
    if (scheme) return scheme[1].toLowerCase();
    const urlPath = cleaned.match(/\/u\/([a-z0-9_]{3,24})$/i);
    if (urlPath) return urlPath[1].toLowerCase();
    const handle = cleaned.replace(/^@/, '').toLowerCase();
    return /^[a-z0-9_]{3,24}$/.test(handle) ? handle : null;
  }

  function stopScanner() {
    if (state.scanTimer) {
      clearInterval(state.scanTimer);
      state.scanTimer = null;
    }
    if (state.scanStream) {
      state.scanStream.getTracks().forEach((t) => t.stop());
      state.scanStream = null;
    }
    $('qr-video').hidden = true;
    $('qr-video').srcObject = null;
    $('scanner-placeholder').hidden = false;
    $('qr-start-scan-btn').hidden = false;
    $('qr-stop-scan-btn').hidden = true;
  }

  async function startScanner() {
    const status = $('qr-scan-status');
    if (!('BarcodeDetector' in window) || !navigator.mediaDevices?.getUserMedia) {
      status.textContent = 'Camera QR detection is unavailable in this browser. Paste a username or webdrop://u/ link below.';
      return;
    }
    try {
      const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
      state.scanStream = stream;
      const video = $('qr-video');
      video.srcObject = stream;
      await video.play();
      video.hidden = false;
      $('scanner-placeholder').hidden = true;
      $('qr-start-scan-btn').hidden = true;
      $('qr-stop-scan-btn').hidden = false;
      status.textContent = 'Point camera at a WebDrop QR code...';

      state.scanTimer = setInterval(async () => {
        try {
          const codes = await detector.detect(video);
          if (codes && codes.length > 0) {
            const uname = extractUsernameFromQr(codes[0].rawValue);
            if (uname) {
              stopScanner();
              status.textContent = `Scanned @${uname}`;
              openProfileModal(uname);
            }
          }
        } catch (_) { /* ignore transient frame errors */ }
      }, 450);
    } catch (err) {
      status.textContent = 'Camera access denied or unavailable. Use manual lookup below.';
    }
  }

  // --- 4. Encrypted Chats ---
  function buildEmojiPicker() {
    const picker = $('emoji-picker');
    picker.innerHTML = EMOJIS.map((em) => (
      `<button type="button" class="emoji-btn" data-emoji="${esc(em)}">${esc(em)}</button>`
    )).join('');
  }

  async function loadChats() {
    try {
      const data = await api('/api/chats');
      state.threads = data.threads || [];
      renderChatThreads();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function renderChatThreads() {
    const container = $('chat-threads');
    if (!state.threads.length) {
      container.innerHTML = `<div class="empty-state">No chats yet. Open a profile and click Message.</div>`;
      return;
    }
    container.innerHTML = state.threads.map((t) => `
      <button type="button" class="thread-item ${state.activePeer?.id === t.peer.id ? 'active' : ''}" data-action="open-chat" data-peer-id="${esc(t.peer.id)}">
        ${avatarHtml(t.peer, 'avatar-sm')}
        <div class="thread-meta">
          <div class="thread-name">${esc(t.peer.fullName)}</div>
          <div class="thread-preview">${esc(t.lastMessage || '')}</div>
        </div>
      </button>
    `).join('');
  }

  async function openChatWithPeer(peerId) {
    if (state.activeTab !== 'chats') {
      switchTab('chats');
    }
    try {
      const data = await api(`/api/chats/${encodeURIComponent(peerId)}/messages`);
      state.activePeer = data.peer;
      state.messages = data.messages || [];
      $('chat-layout').classList.add('thread-open');
      $('chat-empty-state').hidden = true;
      $('chat-active').hidden = false;
      $('chat-peer-meta').innerHTML = `
        ${avatarHtml(data.peer, 'avatar-sm')}
        <div>
          <div class="post-author-name">${esc(data.peer.fullName)}</div>
          <div class="post-author-meta">@${esc(data.peer.username)}</div>
        </div>
      `;
      $('chat-peer-meta').dataset.username = data.peer.username;
      renderMessages();
      renderChatThreads();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function renderMessages() {
    const box = $('chat-messages');
    if (!state.messages.length) {
      box.innerHTML = `<div class="empty-state">Start an AES-256-GCM encrypted conversation.</div>`;
      return;
    }
    box.innerHTML = state.messages.map((m) => {
      const img = safeImgUrl(m.imageUrl);
      return `
        <div class="msg-row ${m.mine ? 'mine' : 'theirs'}">
          <div class="msg-bubble">
            ${img ? `<img src="${esc(img)}" alt="Chat photo" class="msg-image">` : ''}
            ${m.text ? `<div>${esc(m.text)}</div>` : ''}
          </div>
          <div class="msg-footer">
            <span>${esc(formatTime(m.createdAt))}</span>
            ${m.mine ? `<button type="button" class="msg-del-btn" data-action="delete-msg" data-id="${esc(m.id)}">Delete</button>` : ''}
          </div>
        </div>
      `;
    }).join('');
    box.scrollTop = box.scrollHeight;
  }

  // --- 5. Social (Friends, Partners BF/GF, Requests, Blocked) ---
  async function loadSocial() {
    try {
      const data = await api('/api/social');
      state.social = data;
      const incomingCount = (data.incomingFriends?.length || 0) + (data.incomingPartners?.length || 0);
      ['nav-social-badge', 'mobile-social-badge'].forEach((id) => {
        const el = $(id);
        el.hidden = incomingCount === 0;
        el.textContent = String(incomingCount);
      });
      if (state.activeTab === 'social') renderSocial();
    } catch (err) {
      if (state.activeTab === 'social') {
        $('social-content').innerHTML = `<div class="glass-card empty-state">${esc(err.message)}</div>`;
      }
    }
  }

  function socialPersonRow(user, actionsHtml) {
    return `
      <div class="social-row">
        <button type="button" class="social-person" data-action="open-profile" data-username="${esc(user.username)}">
          ${avatarHtml(user, 'avatar-sm')}
          <div>
            <div class="post-author-name">${esc(user.fullName)}</div>
            <div class="post-author-meta">@${esc(user.username)} · ${esc(user.country)}</div>
          </div>
        </button>
        <div class="btn-row">${actionsHtml}</div>
      </div>
    `;
  }

  function renderSocial() {
    const s = state.social;
    if (!s) return;
    const html = [];

    // Incoming Requests
    const incP = s.incomingPartners || [];
    const incF = s.incomingFriends || [];
    html.push(`
      <div class="glass-card social-card">
        <h3 class="social-card-title">Incoming Requests <span class="chip">${incP.length + incF.length}</span></h3>
        <div class="social-list">
          ${incP.map((r) => socialPersonRow(r.from, `
            <span class="chip chip-partner">Partner</span>
            <button type="button" class="btn btn-primary btn-sm" data-action="respond-partner" data-id="${esc(r.id)}" data-accept="true">Accept</button>
            <button type="button" class="btn btn-ghost btn-sm" data-action="respond-partner" data-id="${esc(r.id)}" data-accept="false">Decline</button>
          `)).join('')}
          ${incF.map((r) => socialPersonRow(r.from, `
            <span class="chip chip-friend">Friend</span>
            <button type="button" class="btn btn-primary btn-sm" data-action="respond-friend" data-id="${esc(r.id)}" data-accept="true">Accept</button>
            <button type="button" class="btn btn-ghost btn-sm" data-action="respond-friend" data-id="${esc(r.id)}" data-accept="false">Decline</button>
          `)).join('')}
          ${!incP.length && !incF.length ? `<div class="muted-note">No pending incoming requests.</div>` : ''}
        </div>
      </div>
    `);

    // Partners (BF/GF)
    const partners = s.partners || [];
    html.push(`
      <div class="glass-card social-card">
        <h3 class="social-card-title">&#9829; Partners (BF / GF) <span class="chip chip-partner">${partners.length}</span></h3>
        <div class="social-list">
          ${partners.map((u) => socialPersonRow(u, `
            <button type="button" class="btn btn-primary btn-sm" data-action="open-chat" data-peer-id="${esc(u.id)}">Message</button>
            <button type="button" class="btn btn-danger btn-sm" data-action="remove-partner" data-id="${esc(u.id)}">Remove</button>
          `)).join('') || `<div class="muted-note">No partners yet. Send a Partner request from a profile.</div>`}
        </div>
      </div>
    `);

    // Friends
    const friends = s.friends || [];
    html.push(`
      <div class="glass-card social-card">
        <h3 class="social-card-title">Friends <span class="chip">${friends.length}</span></h3>
        <div class="social-list">
          ${friends.map((u) => socialPersonRow(u, `
            <button type="button" class="btn btn-primary btn-sm" data-action="open-chat" data-peer-id="${esc(u.id)}">Message</button>
            <button type="button" class="btn btn-ghost btn-sm" data-action="remove-friend" data-id="${esc(u.id)}">Remove</button>
          `)).join('') || `<div class="muted-note">No friends yet. Explore or scan a QR code to connect.</div>`}
        </div>
      </div>
    `);

    // Outgoing Requests
    const outP = s.outgoingPartners || [];
    const outF = s.outgoingFriends || [];
    if (outP.length || outF.length) {
      html.push(`
        <div class="glass-card social-card">
          <h3 class="social-card-title">Outgoing Requests <span class="chip">${outP.length + outF.length}</span></h3>
          <div class="social-list">
            ${outP.map((r) => socialPersonRow(r.to, `<span class="chip chip-partner">Partner pending</span>`)).join('')}
            ${outF.map((r) => socialPersonRow(r.to, `<span class="chip">Friend pending</span>`)).join('')}
          </div>
        </div>
      `);
    }

    // Blocked List
    const blocked = s.blocked || [];
    html.push(`
      <div class="glass-card social-card">
        <h3 class="social-card-title">Blocked Users <span class="chip">${blocked.length}</span></h3>
        <div class="social-list">
          ${blocked.map((u) => socialPersonRow(u, `
            <button type="button" class="btn btn-ghost btn-sm" data-action="unblock-user" data-id="${esc(u.id)}">Unblock</button>
          `)).join('') || `<div class="muted-note">No blocked accounts.</div>`}
        </div>
      </div>
    `);

    $('social-content').innerHTML = html.join('');
  }

  // --- 6. Profile Modal ---
  async function openProfileModal(username) {
    const clean = String(username || '').trim().replace(/^@/, '');
    if (!clean) return;
    const body = $('profile-modal-body');
    body.innerHTML = `<div class="empty-state">Loading profile...</div>`;
    openModal('profile-modal');

    try {
      const data = await api(`/api/users/${encodeURIComponent(clean)}`);
      const u = data.user;
      const posts = data.posts || [];
      const isMe = state.user && u.id === state.user.id;
      const rel = u.relation || {};

      let actions = '';
      if (!isMe) {
        actions = `
          <div class="btn-row" style="margin:12px 0;">
            <button type="button" class="btn btn-primary btn-sm" data-action="modal-message" data-peer-id="${esc(u.id)}">Message</button>
            ${rel.isFriend
              ? `<button type="button" class="btn btn-ghost btn-sm" data-action="remove-friend" data-id="${esc(u.id)}" data-refresh-profile="${esc(u.username)}">Remove Friend</button>`
              : `<button type="button" class="btn btn-ghost btn-sm" data-action="req-friend" data-id="${esc(u.id)}">Send Friend Req</button>`}
            ${rel.isPartner
              ? `<button type="button" class="btn btn-danger btn-sm" data-action="remove-partner" data-id="${esc(u.id)}" data-refresh-profile="${esc(u.username)}">Remove Partner</button>`
              : `<button type="button" class="btn btn-ghost btn-sm" data-action="req-partner" data-id="${esc(u.id)}">Send Partner Req</button>`}
            ${rel.isBlocked
              ? `<button type="button" class="btn btn-ghost btn-sm" data-action="unblock-user" data-id="${esc(u.id)}" data-refresh-profile="${esc(u.username)}">Unblock</button>`
              : `<button type="button" class="btn btn-danger btn-sm" data-action="block-user" data-id="${esc(u.id)}">Block</button>`}
            <button type="button" class="btn btn-ghost btn-sm" data-action="report-user" data-id="${esc(u.id)}" data-label="@${esc(u.username)}">Report</button>
          </div>
        `;
      }

      const postsHtml = posts.length
        ? `<div class="profile-posts-grid">${posts.map((p) => {
            const img = safeImgUrl(p.imageUrl);
            return `
              <div class="mini-post">
                ${img ? `<img src="${esc(img)}" alt="Post image">` : ''}
                ${p.caption ? `<div class="mini-post-caption">${esc(p.caption)}</div>` : ''}
              </div>
            `;
          }).join('')}</div>`
        : `<p class="muted-note">No posts shared yet.</p>`;

      body.innerHTML = `
        <div class="profile-hero">
          ${avatarHtml(u, 'avatar-xl')}
          <div class="profile-hero-info">
            <h3 class="serif-title" style="font-size:1.55rem;">${esc(u.fullName)}</h3>
            <div class="post-author-meta">@${esc(u.username)} · ${esc(u.age)} · ${esc(u.country)} · ${esc(u.gender)}</div>
            <div class="chips-wrap" style="margin-top:8px;">
              ${rel.isPartner ? `<span class="chip chip-partner">&#9829; Your Partner</span>` : ''}
              ${rel.isFriend ? `<span class="chip chip-friend">Friend</span>` : ''}
              ${u.partnerUsername ? `<span class="chip chip-partner">&#9829; Partner: @${esc(u.partnerUsername)}</span>` : ''}
            </div>
          </div>
        </div>
        ${u.bio ? `<p class="profile-bio">${esc(u.bio)}</p>` : ''}
        ${(u.interests || []).length ? `<div class="chips-wrap">${u.interests.map((i) => `<span class="chip">${esc(i)}</span>`).join('')}</div>` : ''}
        ${actions}
        <hr class="glass-divider">
        <h4 class="card-heading" style="font-size:1.05rem;">Recent Drops</h4>
        ${postsHtml}
      `;
    } catch (err) {
      body.innerHTML = `<div class="empty-state">${esc(err.message)}</div>`;
    }
  }

  // --- 7. Settings ---
  function populateSettingsForm() {
    const u = state.user;
    if (!u) return;
    $('settings-avatar-preview').innerHTML = safeImgUrl(u.avatarUrl)
      ? `<img src="${esc(safeImgUrl(u.avatarUrl))}" alt="${esc(u.fullName)}">`
      : esc(initials(u.fullName));
    $('set-fullname').value = u.fullName || '';
    $('set-bio').value = u.bio || '';
    $('set-age').value = u.age || 21;
    $('set-country').value = u.country || '';
    $('set-gender').value = u.gender || 'Prefer not to say';
    $('set-interests').value = (u.interests || []).join(', ');

    const s = u.settings || {};
    $('tog-public').checked = s.profilePublic !== false;
    $('tog-friends').checked = s.allowFriendRequests !== false;
    $('tog-partners').checked = s.allowPartnerRequests !== false;
    $('tog-qr').checked = s.showQr !== false;
  }

  // --- Wire Event Listeners ---
  document.querySelectorAll('.auth-tab').forEach((btn) => {
    btn.addEventListener('click', () => setAuthMode(btn.dataset.authMode));
  });

  $('fill-demo-btn').addEventListener('click', () => {
    $('login-identifier').value = 'aria@webdrop.demo';
    $('login-password').value = 'WebDropDemo!2026';
  });

  $('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errBox = $('login-error');
    errBox.hidden = true;
    try {
      const data = await api('/api/auth/login', {
        method: 'POST',
        body: {
          email: $('login-identifier').value.trim(),
          password: $('login-password').value
        }
      });
      toast(`Welcome back, ${data.user.fullName}.`, 'success');
      showApp(data.user);
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  });

  $('register-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const errBox = $('register-error');
    errBox.hidden = true;
    try {
      const data = await api('/api/auth/register', {
        method: 'POST',
        body: {
          fullName: $('reg-fullname').value.trim(),
          username: $('reg-username').value.trim(),
          age: Number($('reg-age').value) || 21,
          email: $('reg-email').value.trim(),
          country: $('reg-country').value.trim(),
          gender: $('reg-gender').value,
          password: $('reg-password').value
        }
      });
      toast('Account created. Welcome to WebDrop!', 'success');
      showApp(data.user);
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  });

  // Navigation
  document.querySelectorAll('.nav-item, .mobile-nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  $('sidebar-user').addEventListener('click', () => {
    if (state.user) openProfileModal(state.user.username);
  });

  // Password show/hide toggles
  document.addEventListener('click', (e) => {
    const pwBtn = e.target.closest('[data-pw-toggle]');
    if (pwBtn) {
      const input = $(pwBtn.dataset.pwToggle);
      if (!input) return;
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      pwBtn.textContent = show ? 'Hide' : 'Show';
      return;
    }

    const closeBtn = e.target.closest('[data-close-modal]');
    if (closeBtn) {
      closeModal(closeBtn.dataset.closeModal);
      return;
    }

    const emojiBtn = e.target.closest('[data-emoji]');
    if (emojiBtn) {
      const input = $('chat-input');
      input.value += emojiBtn.dataset.emoji;
      input.focus();
      $('emoji-picker').hidden = true;
      return;
    }

    const actEl = e.target.closest('[data-action]');
    if (!actEl) return;
    handleAction(actEl);
  });

  // Close modal on backdrop click
  document.querySelectorAll('.modal-overlay').forEach((overlay) => {
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) overlay.hidden = true;
    });
  });

  async function handleAction(el) {
    const action = el.dataset.action;
    try {
      if (action === 'open-profile') {
        openProfileModal(el.dataset.username);
      } else if (action === 'toggle-like') {
        const res = await api(`/api/posts/${encodeURIComponent(el.dataset.id)}/like`, { method: 'POST' });
        state.posts = state.posts.map((p) => (p.id === res.post.id ? res.post : p));
        renderFeed();
      } else if (action === 'delete-post') {
        askConfirm('Delete Post', 'Remove this post permanently?', async () => {
          await api(`/api/posts/${encodeURIComponent(el.dataset.id)}`, { method: 'DELETE' });
          toast('Post deleted.');
          loadFeed();
        });
      } else if (action === 'report-post') {
        openReportModal('post', el.dataset.id, el.dataset.label || 'post');
      } else if (action === 'report-user') {
        openReportModal('user', el.dataset.id, el.dataset.label || 'user');
      } else if (action === 'req-friend') {
        await api(`/api/friends/request/${encodeURIComponent(el.dataset.id)}`, { method: 'POST' });
        toast('Friend request sent.', 'success');
        loadSocial();
      } else if (action === 'respond-friend') {
        await api(`/api/friends/respond/${encodeURIComponent(el.dataset.id)}`, {
          method: 'POST',
          body: { accept: el.dataset.accept === 'true' }
        });
        toast(el.dataset.accept === 'true' ? 'Friend added!' : 'Request declined.', 'success');
        loadSocial();
      } else if (action === 'remove-friend') {
        await api(`/api/friends/${encodeURIComponent(el.dataset.id)}`, { method: 'DELETE' });
        toast('Removed from friends.');
        loadSocial();
        if (el.dataset.refreshProfile) openProfileModal(el.dataset.refreshProfile);
      } else if (action === 'req-partner') {
        await api(`/api/partners/request/${encodeURIComponent(el.dataset.id)}`, { method: 'POST' });
        toast('Partner request sent.', 'success');
        loadSocial();
      } else if (action === 'respond-partner') {
        await api(`/api/partners/respond/${encodeURIComponent(el.dataset.id)}`, {
          method: 'POST',
          body: { accept: el.dataset.accept === 'true' }
        });
        toast(el.dataset.accept === 'true' ? 'Partner added!' : 'Partner request declined.', 'success');
        loadSocial();
      } else if (action === 'remove-partner') {
        await api(`/api/partners/${encodeURIComponent(el.dataset.id)}`, { method: 'DELETE' });
        toast('Removed from partner list.');
        loadSocial();
        if (el.dataset.refreshProfile) openProfileModal(el.dataset.refreshProfile);
      } else if (action === 'block-user') {
        await api(`/api/block/${encodeURIComponent(el.dataset.id)}`, { method: 'POST' });
        toast('User blocked.');
        closeModal('profile-modal');
        loadSocial();
        if (state.activeTab === 'feed') loadFeed();
        if (state.activeTab === 'explore') loadExplore();
      } else if (action === 'unblock-user') {
        await api(`/api/block/${encodeURIComponent(el.dataset.id)}`, { method: 'DELETE' });
        toast('User unblocked.', 'success');
        loadSocial();
        if (el.dataset.refreshProfile) openProfileModal(el.dataset.refreshProfile);
      } else if (action === 'open-chat' || action === 'modal-message') {
        closeModal('profile-modal');
        openChatWithPeer(el.dataset.peerId);
      } else if (action === 'delete-msg') {
        if (!state.activePeer) return;
        await api(`/api/chats/${encodeURIComponent(state.activePeer.id)}/messages/${encodeURIComponent(el.dataset.id)}`, { method: 'DELETE' });
        state.messages = state.messages.filter((m) => m.id !== el.dataset.id);
        renderMessages();
        loadChats();
      }
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // Feed composer
  $('refresh-feed-btn').addEventListener('click', loadFeed);

  $('post-image-input').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    $('post-upload-status').textContent = 'Uploading...';
    try {
      const { url, preview } = await uploadImageFile(file);
      state.pendingPostImage = url;
      $('post-image-preview').src = preview;
      $('post-image-preview-wrap').hidden = false;
      $('post-upload-status').textContent = 'Ready';
    } catch (err) {
      $('post-upload-status').textContent = '';
      toast(err.message, 'error');
    } finally {
      e.target.value = '';
    }
  });

  $('post-image-clear').addEventListener('click', () => {
    state.pendingPostImage = '';
    $('post-image-preview-wrap').hidden = true;
    $('post-upload-status').textContent = '';
  });

  $('post-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const caption = $('post-caption').value.trim();
    if (!caption && !state.pendingPostImage) {
      toast('Add a caption or photo first.', 'error');
      return;
    }
    try {
      await api('/api/posts', {
        method: 'POST',
        body: { caption, imageUrl: state.pendingPostImage }
      });
      $('post-caption').value = '';
      state.pendingPostImage = '';
      $('post-image-preview-wrap').hidden = true;
      $('post-upload-status').textContent = '';
      toast('Post dropped!', 'success');
      loadFeed();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Delegated comment submission
  document.addEventListener('submit', async (e) => {
    const form = e.target.closest('.comment-form');
    if (!form) return;
    e.preventDefault();
    const input = form.querySelector('input[name="comment"]');
    const text = input.value.trim();
    if (!text) return;
    try {
      const res = await api(`/api/posts/${encodeURIComponent(form.dataset.postId)}/comment`, {
        method: 'POST',
        body: { text }
      });
      state.posts = state.posts.map((p) => (p.id === res.post.id ? res.post : p));
      renderFeed();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Explore
  $('explore-form').addEventListener('submit', (e) => {
    e.preventDefault();
    loadExplore();
  });

  $('explore-reset-btn').addEventListener('click', () => {
    $('search-q').value = '';
    $('search-country').value = 'all';
    $('search-gender').value = 'all';
    $('search-min-age').value = '18';
    $('search-max-age').value = '99';
    loadExplore();
  });

  // QR
  $('qr-download-btn').addEventListener('click', () => {
    if (!state.qrDataUrl) return;
    const a = document.createElement('a');
    a.href = state.qrDataUrl;
    a.download = `webdrop-${state.user?.username || 'qr'}.png`;
    a.click();
  });

  $('qr-copy-btn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(state.qrPayload || `webdrop://u/${state.user?.username}`);
      toast('QR handle copied.', 'success');
    } catch (_) {
      toast(state.qrPayload || 'Copy failed');
    }
  });

  $('qr-start-scan-btn').addEventListener('click', startScanner);
  $('qr-stop-scan-btn').addEventListener('click', stopScanner);

  $('qr-lookup-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const uname = extractUsernameFromQr($('qr-lookup-input').value);
    if (!uname) {
      toast('Enter a valid username or webdrop://u/<username>.', 'error');
      return;
    }
    openProfileModal(uname);
  });

  // Chat
  $('chat-back-btn').addEventListener('click', () => {
    $('chat-layout').classList.remove('thread-open');
  });

  $('chat-peer-meta').addEventListener('click', () => {
    const uname = $('chat-peer-meta').dataset.username;
    if (uname) openProfileModal(uname);
  });

  $('emoji-toggle-btn').addEventListener('click', () => {
    $('emoji-picker').hidden = !$('emoji-picker').hidden;
  });

  $('chat-image-input').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const { url, preview } = await uploadImageFile(file);
      state.pendingChatImage = url;
      $('chat-image-preview').src = preview;
      $('chat-image-preview-wrap').hidden = false;
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      e.target.value = '';
    }
  });

  $('chat-image-clear').addEventListener('click', () => {
    state.pendingChatImage = '';
    $('chat-image-preview-wrap').hidden = true;
  });

  $('chat-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!state.activePeer) return;
    const text = $('chat-input').value.trim();
    if (!text && !state.pendingChatImage) return;
    try {
      const data = await api(`/api/chats/${encodeURIComponent(state.activePeer.id)}/messages`, {
        method: 'POST',
        body: { text, imageUrl: state.pendingChatImage }
      });
      state.messages.push(data.message);
      $('chat-input').value = '';
      state.pendingChatImage = '';
      $('chat-image-preview-wrap').hidden = true;
      $('emoji-picker').hidden = true;
      renderMessages();
      loadChats();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('chat-delete-thread-btn').addEventListener('click', () => {
    if (!state.activePeer) return;
    askConfirm(
      'Delete Entire Thread',
      `Delete all encrypted messages with @${state.activePeer.username}?`,
      async () => {
        await api(`/api/chats/${encodeURIComponent(state.activePeer.id)}`, { method: 'DELETE' });
        state.activePeer = null;
        state.messages = [];
        $('chat-active').hidden = true;
        $('chat-empty-state').hidden = false;
        $('chat-layout').classList.remove('thread-open');
        toast('Conversation deleted.');
        loadChats();
      }
    );
  });

  // Social
  $('refresh-social-btn').addEventListener('click', loadSocial);

  // Settings
  $('settings-avatar-input').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    $('settings-avatar-status').textContent = 'Uploading avatar...';
    try {
      const { url } = await uploadImageFile(file);
      const data = await api('/api/profile', { method: 'PATCH', body: { avatarUrl: url } });
      state.user = data.user;
      renderCurrentUserChrome();
      populateSettingsForm();
      $('settings-avatar-status').textContent = 'Avatar updated.';
      toast('Avatar updated!', 'success');
    } catch (err) {
      $('settings-avatar-status').textContent = '';
      toast(err.message, 'error');
    } finally {
      e.target.value = '';
    }
  });

  $('settings-avatar-clear').addEventListener('click', async () => {
    try {
      const data = await api('/api/profile', { method: 'PATCH', body: { avatarUrl: '' } });
      state.user = data.user;
      renderCurrentUserChrome();
      populateSettingsForm();
      toast('Avatar cleared.');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('profile-settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const interests = $('set-interests').value.split(',').map((s) => s.trim()).filter(Boolean);
      const data = await api('/api/profile', {
        method: 'PATCH',
        body: {
          fullName: $('set-fullname').value.trim(),
          bio: $('set-bio').value.trim(),
          age: Number($('set-age').value),
          country: $('set-country').value.trim(),
          gender: $('set-gender').value,
          interests
        }
      });
      state.user = data.user;
      renderCurrentUserChrome();
      toast('Profile saved!', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('privacy-settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const data = await api('/api/settings', {
        method: 'PATCH',
        body: {
          profilePublic: $('tog-public').checked,
          allowFriendRequests: $('tog-friends').checked,
          allowPartnerRequests: $('tog-partners').checked,
          showQr: $('tog-qr').checked
        }
      });
      state.user.settings = data.settings;
      toast('Privacy settings saved.', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('password-settings-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/auth/change-password', {
        method: 'POST',
        body: {
          currentPassword: $('pw-current').value,
          newPassword: $('pw-new').value
        }
      });
      $('pw-current').value = '';
      $('pw-new').value = '';
      toast('Password updated. Other sessions signed out.', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('logout-btn').addEventListener('click', async () => {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } catch (_) { /* ignore */ }
    showAuth();
    toast('Signed out.');
  });

  $('delete-account-btn').addEventListener('click', () => {
    askConfirm(
      'Delete Account Permanently',
      'This deletes your profile, posts, encrypted chats, friendships, and partnerships forever.',
      async () => {
        await api('/api/auth/account', { method: 'DELETE' });
        showAuth();
        toast('Account deleted.');
      }
    );
  });

  // Report modal submit
  $('report-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!state.reportTarget) return;
    try {
      await api('/api/reports', {
        method: 'POST',
        body: {
          targetType: state.reportTarget.targetType,
          targetId: state.reportTarget.targetId,
          reason: $('report-reason').value,
          details: $('report-details').value.trim()
        }
      });
      closeModal('report-modal');
      toast('Report submitted for review.', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  // Confirm modal
  $('confirm-cancel-btn').addEventListener('click', () => {
    state.confirmCallback = null;
    closeModal('confirm-modal');
  });

  $('confirm-ok-btn').addEventListener('click', async () => {
    const fn = state.confirmCallback;
    state.confirmCallback = null;
    closeModal('confirm-modal');
    if (fn) {
      try {
        await fn();
      } catch (err) {
        toast(err.message, 'error');
      }
    }
  });

  bootstrap();
})();
