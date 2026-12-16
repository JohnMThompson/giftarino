(() => {
  'use strict';
  let csrfToken = '';
  let currentUser = null;
  let authenticated = false;
  let authMode = 'login';
  let signupAllowed = true;
  const knownGiftIds = new Set();
  function localGet(key) { try { return localStorage.getItem(key); } catch (_) { return null; } }
  function localSet(key, value) { try { localStorage.setItem(key, value); } catch (_) { /* local persistence is optional for the signed-in app */ } }
  async function refreshCsrf() {
    const response = await fetch('/api/csrf', { credentials: 'same-origin' });
    const data = await response.json();
    csrfToken = data.csrfToken;
    signupAllowed = data.allowSignup;
  }
  async function api(path, options = {}) {
    const method = options.method || 'GET';
    const headers = { Accept: 'application/json' };
    if (options.body !== undefined) headers['Content-Type'] = 'application/json';
    if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) headers['X-CSRFToken'] = csrfToken;
    const response = await fetch(path, { method, headers, credentials: 'same-origin', body: options.body === undefined ? undefined : JSON.stringify(options.body) });
    const data = await response.json().catch(() => ({}));
    if (response.status === 400 && !options.csrfRetried && data.error?.includes('session expired')) {
      await refreshCsrf();
      return api(path, { ...options, csrfRetried: true });
    }
    if (response.status === 401 && authenticated) {
      authenticated = false;
      showAuth('Your session ended. Sign in again to continue.');
    }
    if (response.status === 403 && data.code === 'password_change_required') {
      showPasswordScreen();
      throw new Error(data.error);
    }
    if (!response.ok) throw new Error(data.error || 'Something went wrong. Please try again.');
    return data;
  }
  // All gift persistence goes through the authenticated API; browser localStorage is only read for one-time import.
  const store = {
    async all() { const gifts = await api('/api/gifts'); knownGiftIds.clear(); gifts.forEach(gift => knownGiftIds.add(gift.id)); return gifts; },
    async save(gift) {
      const exists = knownGiftIds.has(gift.id);
      const saved = await api(exists ? `/api/gifts/${encodeURIComponent(gift.id)}` : '/api/gifts', { method: exists ? 'PUT' : 'POST', body: gift });
      knownGiftIds.add(saved.id);
      return saved;
    },
    async remove(id) { await api(`/api/gifts/${encodeURIComponent(id)}`, { method: 'DELETE' }); knownGiftIds.delete(id); }
  };
  const $ = id => document.getElementById(id);
  function showAuth(message = '') {
    if (!signupAllowed && authMode === 'register') authMode = 'login';
    authenticated = false;
    $('appShell').hidden = true;
    $('passwordScreen').hidden = true;
    $('authScreen').hidden = false;
    $('authError').textContent = message;
    $('authError').hidden = !message;
    $('authTitle').textContent = authMode === 'login' ? 'Sign in' : 'Create an account';
    $('authEyebrow').textContent = authMode === 'login' ? 'YOUR GIFT LIST' : 'GETTING STARTED';
    $('authCopy').textContent = authMode === 'login' ? 'Sign in to see your saved gifts.' : 'Create an account. If you forget your password, the server admin will need to reset it.';
    $('authSubmit').textContent = authMode === 'login' ? 'Sign in' : 'Create account';
    $('authPassword').autocomplete = authMode === 'login' ? 'current-password' : 'new-password';
    $('authSwitch').hidden = !signupAllowed;
    $('authSwitch').innerHTML = authMode === 'login' ? 'New here? <button type="button" id="authToggle">Create an account</button>' : 'Already have an account? <button type="button" id="authToggle">Sign in</button>';
    if (signupAllowed) $('authToggle').addEventListener('click', () => { authMode = authMode === 'login' ? 'register' : 'login'; showAuth(); });
  }
  function showPasswordScreen() {
    authenticated = true;
    $('authScreen').hidden = true;
    $('appShell').hidden = true;
    $('passwordScreen').hidden = false;
  }
  async function openApp(user) {
    currentUser = user;
    authenticated = true;
    if (user.mustChangePassword) { showPasswordScreen(); return; }
    $('authScreen').hidden = true;
    $('passwordScreen').hidden = true;
    $('appShell').hidden = false;
    $('profileName').textContent = user.username;
    $('profileAvatar').textContent = user.username.slice(0, 1).toUpperCase();
    $('settingsUsersBtn').hidden = !user.isAdmin;
    await render();
    const importKey = `giftarino.imported.${user.id}`;
    let oldGifts = [];
    try { oldGifts = JSON.parse(localGet('giftarino.gifts') || '[]'); } catch (_) { oldGifts = []; }
    $('importNotice').hidden = localGet(importKey) === 'yes' || !Array.isArray(oldGifts) || oldGifts.length === 0;
    $('importGifts').onclick = async () => {
      try {
        const result = await api('/api/gifts/import', { method: 'POST', body: { gifts: oldGifts } });
        localSet(importKey, 'yes');
        $('importNotice').hidden = true;
        await render();
        alert(`Imported ${result.imported} gift${result.imported === 1 ? '' : 's'}.`);
      } catch (error) { alert(error.message); }
    };
    $('skipImport').onclick = () => { localSet(importKey, 'yes'); $('importNotice').hidden = true; };
  }
  $('authForm').addEventListener('submit', async event => {
    event.preventDefault();
    const button = $('authSubmit');
    button.disabled = true;
    $('authError').hidden = true;
    try {
      const route = authMode === 'login' ? '/api/login' : '/api/register';
      const user = await api(route, { method: 'POST', body: { username: $('authUsername').value.trim(), password: $('authPassword').value } });
      await refreshCsrf();
      $('authPassword').value = '';
      await openApp(user);
    } catch (error) { showAuth(error.message); }
    finally { button.disabled = false; }
  });
  $('passwordForm').addEventListener('submit', async event => {
    event.preventDefault();
    $('passwordSubmit').disabled = true;
    $('passwordError').hidden = true;
    try {
      const user = await api('/api/change-password', { method: 'POST', body: {
        currentPassword: $('currentPassword').value,
        newPassword: $('newPassword').value
      }});
      $('currentPassword').value = '';
      $('newPassword').value = '';
      await refreshCsrf();
      await openApp(user);
    } catch (error) {
      $('passwordError').textContent = error.message;
      $('passwordError').hidden = false;
    } finally { $('passwordSubmit').disabled = false; }
  });
  $('logoutBtn').addEventListener('click', async () => {
    try { await api('/api/logout', { method: 'POST', body: {} }); } catch (_) {}
    currentUser = null;
    authMode = 'login';
    showAuth();
  });
  function setSettingsMenu(open) {
    $('settingsMenu').hidden = !open;
    $('settingsToggle').setAttribute('aria-expanded', String(open));
  }
  $('settingsToggle').addEventListener('click', () => setSettingsMenu($('settingsMenu').hidden));
  $('settingsUsersBtn').addEventListener('click', () => {
    if (!currentUser?.isAdmin) return;
    state.view = 'admin';
    state.selectingGifts = false;
    state.selectedGiftIds.clear();
    setSettingsMenu(false);
    render();
  });
  document.addEventListener('click', event => {
    if (!event.target.closest('#settingsPanel')) setSettingsMenu(false);
  });
  $('exportBtn').addEventListener('click', async () => {
    try {
      const gifts = await store.all();
      const blob = new Blob([JSON.stringify({ format: 'giftarino', version: 1, gifts }, null, 2)], { type: 'application/json' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = `giftarino-gifts-${new Date().toISOString().slice(0, 10)}.json`;
      link.click();
      URL.revokeObjectURL(link.href);
    } catch (error) { alert(error.message); }
  });
  $('importFileBtn').addEventListener('click', () => $('giftImportFile').click());
  $('giftImportFile').addEventListener('change', async event => {
    const file = event.target.files[0];
    if (!file) return;
    try {
      const data = JSON.parse(await file.text());
      const gifts = Array.isArray(data) ? data : data?.gifts;
      if (!Array.isArray(gifts) || gifts.length > 500) throw new Error('Choose a Giftarino JSON file with up to 500 gifts.');
      const result = await api('/api/gifts/import', { method: 'POST', body: { gifts } });
      await render();
      alert(`Imported ${result.imported} gift${result.imported === 1 ? '' : 's'}. Existing gifts were kept.`);
    } catch (error) { alert(error.message || 'Could not read that gift file.'); }
    finally { event.target.value = ''; }
  });
  const escapeHTML = value => String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  const splitNames = value => value.split(',').map(name => name.trim()).filter(Boolean);
  const state = { view: 'ideas', search: '', recipient: '', status: '', selectingGifts: false, selectedGiftIds: new Set(), ideaSort: 'recipients', ideaSortDirection: 'asc' };
  const dialog = $('giftDialog');
  const shareDialog = $('shareDialog');
  let shareGiftIds = [];
  let shareMode = 'single';
  const views = {
    ideas: { title:'Gift ideas', eyebrow:'YOUR GIFT LIST', subtitle:'Save ideas here as they come to you.' },
    people: { title:'Gifts by people', eyebrow:'WHO’S GIVING WHAT TO WHOM', subtitle:'See how gifts are shared between recipients and the people giving them.' },
    shops: { title:'Shopping list', eyebrow:'WHERE TO SHOP', subtitle:'See planned gifts to pick up at each shop.' },
    wrapping: { title:'Wrapping planner', eyebrow:'WRAPPING SUPPLIES', subtitle:'See what kind of wrapping each gift needs.' },
    admin: { title:'User accounts', eyebrow:'ACCOUNT ADMIN', subtitle:'Add accounts for people who need a Giftarino list.' }
  };
  const allPeople = gifts => [...new Set(gifts.flatMap(g => g.recipients))].sort((a,b) => a.localeCompare(b));
  function ideaSortValue(gift, key) {
    if (key === 'recipients') return [...gift.recipients].sort((a,b)=>a.localeCompare(b,undefined,{sensitivity:'base'})).join(', ');
    if (key === 'givers') return [...gift.givers].sort((a,b)=>a.localeCompare(b,undefined,{sensitivity:'base'})).join(', ');
    if (key === 'wrapping') return [gift.wrapType, gift.wrapSize].filter(Boolean).join(' ');
    if (key === 'event') return gift.event || '';
    if (key === 'shop') return gift.shop || '';
    if (key === 'status') return gift.status || '';
    return gift.name || '';
  }
  function sortedIdeas(gifts) {
    const direction = state.ideaSortDirection === 'asc' ? 1 : -1;
    return [...gifts].sort((a,b)=>{
      const left=ideaSortValue(a,state.ideaSort), right=ideaSortValue(b,state.ideaSort);
      if(!left && right)return 1;
      if(left && !right)return -1;
      const comparison=left.localeCompare(right,undefined,{sensitivity:'base',numeric:true});
      return (comparison || a.name.localeCompare(b.name,undefined,{sensitivity:'base'}))*direction;
    });
  }
  function sortHeading(key, label) {
    const active=state.ideaSort===key;
    const arrow=active?(state.ideaSortDirection==='asc'?'↑':'↓'):'↕';
    const aria=active?(state.ideaSortDirection==='asc'?'ascending':'descending'):'none';
    return `<th aria-sort="${aria}"><button class="sort-heading${active?' active':''}" type="button" data-sort-ideas="${key}">${label}<span aria-hidden="true">${arrow}</span></button></th>`;
  }
  function filtered(gifts) {
    return gifts.filter(g => {
      const haystack = [g.name, g.comments, g.shop, g.event, g.wrapType, ...g.recipients, ...g.givers].join(' ').toLowerCase();
      const inView = state.view !== 'shops' || g.status === 'Plan';
      const statusMatch = state.view === 'shops' || !state.status || g.status === state.status;
      return inView && statusMatch && (!state.search || haystack.includes(state.search.toLowerCase())) && (!state.recipient || g.recipients.includes(state.recipient));
    });
  }
  const nameCell = arr => arr.length ? `<div class="person-pills">${arr.map(n=>`<span class="pill">${escapeHTML(n)}</span>`).join('')}</div>` : '<span class="muted">—</span>';
  const wrapIcons = { 'Gift bag':'🛍️', 'Wrapped Gift':'🎁', Envelope:'✉️', Other:'✨', 'Wrapping to decide':'❔' };
  const wrapIcon = label => {
    const type = label.split(' · ')[0];
    return wrapIcons[type] || wrapIcons['Wrapping to decide'];
  };
  function statusPill(status) { return `<span class="status ${status.toLowerCase()}">${escapeHTML(status)}</span>`; }
  function actions(g) { return `<div class="row-actions">${g.isOwner?`<button data-share="${escapeHTML(g.id)}" aria-label="Share ${escapeHTML(g.name)}" title="Share">♧</button>`:''}<button data-edit="${escapeHTML(g.id)}" aria-label="Edit ${escapeHTML(g.name)}" title="Edit">✎</button>${g.isOwner?`<button data-delete="${escapeHTML(g.id)}" aria-label="Delete ${escapeHTML(g.name)}" title="Delete">×</button>`:''}</div>`; }
  function empty(title, message) { return `<div class="empty-state"><div class="empty-icon">✳</div><h3>${title}</h3><p>${message}</p><button class="primary-btn" data-add><span>＋</span> Add a gift idea</button></div>`; }
  function shoppingView(gifts) {
    if (!gifts.length) return empty('Nothing planned for shopping yet', 'Set a gift to Plan and add a shop to see it here.');
    const shops = new Map();
    gifts.forEach(gift => {
      const shop = gift.shop || 'Shop to decide';
      if (!shops.has(shop)) shops.set(shop, []);
      shops.get(shop).push(gift);
    });
    return `<div class="group-list">${[...shops].sort((a,b)=>a[0].localeCompare(b[0])).map(([shop,items])=>`<section class="group-block"><div class="group-title">☷ ${escapeHTML(shop)} <span class="pill">${items.length} ${items.length===1?'gift':'gifts'}</span></div><ul class="shop-gift-list">${items.map(gift=>`<li class="shop-gift-row"><div class="shop-gift-info"><div class="gift-name">${escapeHTML(gift.name)}</div>${gift.comments?`<div class="shop-gift-description">${escapeHTML(gift.comments)}</div>`:''}<div class="shop-gift-people"><span><strong>For</strong> ${escapeHTML(gift.recipients.join(', ')||'—')}</span><span><strong>From</strong> ${escapeHTML(gift.givers.join(', ')||'—')}</span></div></div><button class="bought-btn" data-mark-bought="${escapeHTML(gift.id)}">✓ Mark bought</button></li>`).join('')}</ul></section>`).join('')}</div>`;
  }
  function ideaView(gifts) {
    if (!gifts.length) return empty(state.search || state.recipient || state.status ? 'No matching gifts' : 'No gift ideas yet', state.search || state.recipient || state.status ? 'Try changing your search or filters.' : 'Add a gift idea to get started.');
    const selectHeading = state.selectingGifts ? '<th class="select-cell">Select</th>' : '';
    return `<div class="table-scroll"><table class="gift-table"><thead><tr>${selectHeading}${sortHeading('name','Gift idea')}${sortHeading('event','Event')}${sortHeading('recipients','Recipient(s)')}${sortHeading('givers','From')}${sortHeading('shop','Shop')}${sortHeading('wrapping','Wrapping')}${sortHeading('status','Status')}<th></th></tr></thead><tbody>${sortedIdeas(gifts).map(g=>`<tr>${state.selectingGifts?`<td class="select-cell"><input type="checkbox" data-select-gift="${escapeHTML(g.id)}" aria-label="Select ${escapeHTML(g.name)}" ${g.isOwner?'':'disabled title="Only the owner can share this gift"'} ${state.selectedGiftIds.has(g.id)?'checked':''}></td>`:''}<td><div class="gift-name">${escapeHTML(g.name)}</div>${!g.isOwner?`<div class="gift-detail shared-label">Shared by ${escapeHTML(g.ownerUsername)}</div>`:''}${g.comments?`<div class="gift-detail">${escapeHTML(g.comments)}</div>`:''}</td><td>${escapeHTML(g.event||'—')}</td><td>${nameCell(g.recipients)}</td><td>${nameCell(g.givers)}</td><td>${escapeHTML(g.shop||'—')}</td><td>${g.wrapType?`${escapeHTML(g.wrapType)}${g.wrapSize?`<div class="gift-detail">${escapeHTML(g.wrapSize)}</div>`:''}`:'<span class="muted">—</span>'}</td><td>${statusPill(g.status)}</td><td>${actions(g)}</td></tr>`).join('')}</tbody></table></div>`;
  }
  function groupedView(gifts, type) {
    if (type === 'people') return peopleView(gifts);
    if (type === 'shops') return shoppingView(gifts);
    if (type === 'wrapping') return wrappingView(gifts);
    const groups = new Map();
    gifts.forEach(g => {
      const labels = type === 'shops' ? [g.shop || 'Shop to decide'] : [g.wrapType ? `${g.wrapType}${g.wrapSize ? ` · ${g.wrapSize}` : ''}` : 'Wrapping to decide'];
      labels.forEach(label => { if (!groups.has(label)) groups.set(label, []); groups.get(label).push(g); });
    });
    if (!groups.size) return empty(type === 'shops' ? 'Nothing to shop for yet' : 'No wrapping plans yet', type === 'shops' ? 'Set a gift to Plan or Bought and add a shop to see it here.' : 'Add a gift idea and it’ll show up here.');
    return `<div class="group-list">${[...groups].sort((a,b)=>a[0].localeCompare(b[0])).map(([label,items])=>`<div class="group-block"><div class="group-title">${type==='shops'?`⌖ ${escapeHTML(label)}`:`${wrapIcon(label)} ${escapeHTML(label)}`} <span class="pill">${items.length} ${items.length===1?'gift':'gifts'}</span></div>${type==='shops'?['Plan','Bought'].map(status=>{const statusItems=items.filter(g=>g.status===status);return statusItems.length?`<section class="shop-status-group"><h3 class="shop-status-title">${statusPill(status)}<span>${statusItems.length}</span></h3><div class="group-gifts">${statusItems.map(g=>`<article class="mini-card"><div><div class="gift-name">${escapeHTML(g.name)}</div>${g.comments?`<div class="gift-detail">${escapeHTML(g.comments)}</div>`:''}<div class="mini-meta">${g.event?`<span class="pill">${escapeHTML(g.event)}</span>`:''}${g.recipients.map(n=>`<span class="pill">For ${escapeHTML(n)}</span>`).join('')}${g.givers.map(n=>`<span class="pill">From ${escapeHTML(n)}</span>`).join('')}</div></div><div class="shop-card-actions">${status==='Plan'?`<button class="bought-btn" data-mark-bought="${escapeHTML(g.id)}">✓ Mark bought</button>`:''}${actions(g)}</div></article>`).join('')}</div></section>`:''}).join(''):`<div class="group-gifts">${items.map(g=>`<article class="mini-card"><div><div class="gift-name">${escapeHTML(g.name)}</div>${g.comments?`<div class="gift-detail">${escapeHTML(g.comments)}</div>`:''}<div class="mini-meta">${g.event?`<span class="pill">${escapeHTML(g.event)}</span>`:''}${g.recipients.map(n=>`<span class="pill">For ${escapeHTML(n)}</span>`).join('')}${g.givers.map(n=>`<span class="pill">From ${escapeHTML(n)}</span>`).join('')}${statusPill(g.status)}</div>${type==='wrapping'&&label==='Wrapping to decide'?`<div class="quick-wrap"><span>Choose wrapping:</span>${['Gift bag','Wrapped Gift','Envelope','Other'].map(w=>`<button data-wrap-type="${escapeHTML(w)}" data-wrap-gift="${escapeHTML(g.id)}" title="${escapeHTML(wrapIcon(w))} ${escapeHTML(w)}">${wrapIcon(w)} <span>${escapeHTML(w)}</span></button>`).join('')}</div>`:''}${type==='wrapping'&&label==='Gift bag'&&!g.wrapSize?`<div class="quick-wrap quick-size"><span>Choose bag size:</span>${['Small','Medium','Large'].map(size=>`<button data-wrap-size="${size}" data-wrap-gift="${escapeHTML(g.id)}">${size}</button>`).join('')}</div>`:''}</div>${actions(g)}</article>`).join('')}</div>`}</div>`).join('')}</div>`;
  }
  function peopleView(gifts) {
    if (!gifts.length) return empty('No recipients yet', 'Add a gift idea and it’ll show up here.');
    const groups = new Map();
    gifts.forEach(g => {
      // Shared gifts stay together under the full recipient combination.
      const recipients = g.recipients.length ? [...g.recipients].sort((a,b)=>a.localeCompare(b)).join(' & ') : 'No recipient yet';
      const giver = g.givers.length ? [...g.givers].sort((a,b)=>a.localeCompare(b)).join(' & ') : 'Giver to decide';
      if (!groups.has(recipients)) groups.set(recipients, new Map());
      if (!groups.get(recipients).has(giver)) groups.get(recipients).set(giver, []);
      groups.get(recipients).get(giver).push(g);
    });
    return `<div class="group-list">${[...groups].sort((a,b)=>a[0].localeCompare(b[0])).map(([recipients,byGiver])=>`<div class="group-block"><div class="group-title">♧ ${escapeHTML(recipients)} <span class="pill">${[...byGiver.values()].reduce((n,items)=>n+items.length,0)} gifts</span></div>${[...byGiver].sort((a,b)=>a[0].localeCompare(b[0])).map(([giver,items])=>`<section class="giver-subsection"><h3 class="giver-title">From ${escapeHTML(giver)}</h3><div class="group-gifts">${items.map(g=>`<article class="mini-card"><div><div class="gift-name">${escapeHTML(g.name)}</div>${!g.isOwner?`<div class="gift-detail shared-label">Shared by ${escapeHTML(g.ownerUsername)}</div>`:''}${g.comments?`<div class="gift-detail">${escapeHTML(g.comments)}</div>`:''}${g.event?`<div class="mini-meta"><span class="pill">${escapeHTML(g.event)}</span></div>`:''}</div></article>`).join('')}</div></section>`).join('')}</div>`).join('')}</div>`;
  }
  function wrappingView(gifts) {
    if (!gifts.length) return empty('No wrapping plans yet', 'Add a gift idea and it’ll show up here.');
    const groups = new Map();
    gifts.forEach(g => {
      const label = g.wrapType ? `${g.wrapType}${g.wrapSize ? ` · ${g.wrapSize}` : ''}` : 'Wrapping to decide';
      if (!groups.has(label)) groups.set(label, []);
      groups.get(label).push(g);
    });
    return `<div class="group-list">${[...groups].sort((a,b)=>a[0].localeCompare(b[0])).map(([label,items])=>`<section class="group-block"><div class="group-title">${wrapIcon(label)} ${escapeHTML(label)} <span class="pill">${items.length} ${items.length===1?'gift':'gifts'}</span></div><div class="group-gifts">${items.map(g=>`<article class="mini-card"><div><div class="gift-name">${escapeHTML(g.name)}</div>${!g.isOwner?`<div class="gift-detail shared-label">Shared by ${escapeHTML(g.ownerUsername)}</div>`:''}${g.comments?`<div class="gift-detail">${escapeHTML(g.comments)}</div>`:''}${g.recipients.length?`<div class="mini-meta">${g.recipients.map(n=>`<span class="pill">For ${escapeHTML(n)}</span>`).join('')}</div>`:''}${label==='Wrapping to decide'?`<div class="quick-wrap"><span>Choose wrapping:</span>${['Gift bag','Wrapped Gift','Envelope','Other'].map(w=>`<button data-wrap-type="${escapeHTML(w)}" data-wrap-gift="${escapeHTML(g.id)}" title="${escapeHTML(wrapIcon(w))} ${escapeHTML(w)}">${wrapIcon(w)} <span>${escapeHTML(w)}</span></button>`).join('')}</div>`:''}${label==='Gift bag'&&!g.wrapSize?`<div class="quick-wrap quick-size"><span>Choose bag size:</span>${['Small','Medium','Large'].map(size=>`<button data-wrap-size="${size}" data-wrap-gift="${escapeHTML(g.id)}">${size}</button>`).join('')}</div>`:''}</div></article>`).join('')}</div></section>`).join('')}</div>`;
  }
  async function adminView() {
    const users = await api('/api/admin/users');
    return `<div class="admin-page"><section class="admin-box"><div class="admin-box-head"><h3>Add a user</h3><p>Create an account and share the temporary password with them. They’ll choose a new password at first sign-in.</p></div><form id="adminCreateForm" class="admin-create-form"><label>Username<input id="newUsername" required minlength="3" maxlength="32" pattern="[A-Za-z0-9_.-]{3,32}" placeholder="e.g. Jen"></label><label>Temporary password<input id="newTemporaryPassword" type="password" required minlength="12" maxlength="256" autocomplete="new-password" placeholder="At least 12 characters"></label><button class="primary-btn" type="submit">Add user</button><p id="adminError" class="auth-error" role="alert" hidden></p></form></section><section class="admin-box"><div class="admin-box-head"><h3>Current users</h3><p>${users.length} ${users.length===1?'account':'accounts'}</p></div><div class="admin-user-list">${users.map(user=>`<article class="admin-user"><div class="avatar">${escapeHTML(user.username.slice(0,1).toUpperCase())}</div><div class="admin-user-name"><strong>${escapeHTML(user.username)}</strong><small>${user.isAdmin?'Administrator':'User'} · Added ${escapeHTML(user.createdAt.slice(0,10))}</small></div>${user.mustChangePassword?'<span class="status planning">Password setup pending</span>':'<span class="status bought">Active</span>'}</article>`).join('')}</div></section></div>`;
  }
  async function render() {
    const gifts = await store.all(), current = views[state.view];
    $('pageTitle').textContent=current.title; $('eyebrow').textContent=current.eyebrow; $('pageSubtitle').textContent=current.subtitle;
    const people=allPeople(gifts); $('ideaNavCount').textContent=gifts.length;
    $('filterRecipient').innerHTML='<option value="">Everyone</option>'+people.map(n=>`<option ${n===state.recipient?'selected':''}>${escapeHTML(n)}</option>`).join('');
    $('shopOptions').innerHTML=[...new Set(gifts.map(g=>g.shop).filter(Boolean))].sort().map(s=>`<option value="${escapeHTML(s)}">`).join('');
    const subset=filtered(gifts);
    const visibleIds = new Set(subset.map(g=>g.id));
    state.selectedGiftIds = new Set([...state.selectedGiftIds].filter(id=>visibleIds.has(id)));
    $('filterStatus').closest('label').hidden = ['shops','people','wrapping'].includes(state.view);
    $('filterRecipient').closest('label').hidden = state.view === 'people';
    $('filterBtn').hidden = state.view === 'people';
    if(state.view==='people')$('filterRow').hidden=true;
    $('selectionActions').hidden = state.view !== 'ideas';
    $('selectGiftsBtn').textContent = state.selectingGifts ? 'Done selecting' : 'Select gifts';
    $('shareSelectedBtn').hidden = !state.selectingGifts;
    $('shareSelectedBtn').disabled = state.selectedGiftIds.size === 0;
    $('shareSelectedBtn').textContent = `Share selected (${state.selectedGiftIds.size})`;
    $('viewContent').innerHTML=state.view==='admin'?await adminView():state.view==='ideas'?ideaView(subset):groupedView(subset,state.view);
    const sharedGifts = new Map(subset.filter(g=>!g.isOwner).map(g=>[g.id,g]));
    $('viewContent').querySelectorAll('[data-edit]').forEach(button=>{
      const gift=sharedGifts.get(button.dataset.edit);
      const card=button.closest('tr')||button.closest('.mini-card');
      const title=card?.querySelector('.gift-name');
      if(gift&&title&&!card.querySelector('.shared-label')){const label=document.createElement('div');label.className='gift-detail shared-label';label.textContent=`Shared by ${gift.ownerUsername}`;title.after(label);}
    });
    document.querySelectorAll('.nav-item').forEach(button=>button.classList.toggle('active',button.dataset.view===state.view));
  }
  function openForm(gift) {
    $('giftForm').reset(); $('giftId').value=gift?.id||''; $('dialogTitle').textContent=gift?'Edit gift idea':'Add a gift idea'; $('saveGift').innerHTML=gift?'Save changes <span>→</span>':'Save gift idea <span>→</span>';
    if(gift){$('giftName').value=gift.name;$('giftComments').value=gift.comments;$('giftEvent').value=gift.event||'';$('giftRecipients').value=gift.recipients.join(', ');$('giftGivers').value=gift.givers.join(', ');$('giftShop').value=gift.shop;$('giftStatus').value=gift.status;$('giftWrap').value=gift.wrapType;$('giftWrapSize').value=gift.wrapSize;}
    dialog.showModal(); $('giftName').focus();
  }
  document.querySelectorAll('.nav-item').forEach(button=>button.addEventListener('click',()=>{state.view=button.dataset.view;if(['shops','people','wrapping'].includes(state.view)){state.status='';$('filterStatus').value='';}if(state.view==='people'){state.recipient='';$('filterRecipient').value='';}state.selectingGifts=false;state.selectedGiftIds.clear();render();}));
  $('addGiftBtn').addEventListener('click',()=>openForm());
  $('selectGiftsBtn').addEventListener('click',()=>{state.selectingGifts=!state.selectingGifts;if(!state.selectingGifts)state.selectedGiftIds.clear();render();});
  $('shareSelectedBtn').addEventListener('click',async()=>{
    if(!state.selectedGiftIds.size)return;
    const gifts=await store.all();
    await openBulkShareDialog(gifts.filter(g=>state.selectedGiftIds.has(g.id)));
  });
  $('viewContent').addEventListener('change',event=>{
    const checkbox=event.target.closest('[data-select-gift]');
    if(!checkbox)return;
    if(checkbox.checked)state.selectedGiftIds.add(checkbox.dataset.selectGift);
    else state.selectedGiftIds.delete(checkbox.dataset.selectGift);
    render();
  });
  $('viewContent').addEventListener('click', async event => {
    try {
      const sort=event.target.closest('[data-sort-ideas]');
      if(sort){const key=sort.dataset.sortIdeas;if(state.ideaSort===key)state.ideaSortDirection=state.ideaSortDirection==='asc'?'desc':'asc';else{state.ideaSort=key;state.ideaSortDirection='asc';}await render();return;}
      const edit=event.target.closest('[data-edit]'), del=event.target.closest('[data-delete]'), share=event.target.closest('[data-share]'), markBought=event.target.closest('[data-mark-bought]'), chooseWrap=event.target.closest('[data-wrap-type]'), chooseSize=event.target.closest('[data-wrap-size]');
      if(event.target.closest('[data-add]')) return openForm();
      if(share){const gift=(await store.all()).find(g=>g.id===share.dataset.share);if(gift)await openShareDialog(gift);return;}
      if(chooseSize || chooseWrap || markBought) {
        const id = (chooseSize || chooseWrap || markBought).dataset.wrapGift || (chooseSize || chooseWrap || markBought).dataset.markBought;
        const gift=(await store.all()).find(g=>g.id===id);
        if(gift) {
          if(chooseSize) gift.wrapSize=chooseSize.dataset.wrapSize;
          if(chooseWrap) gift.wrapType=chooseWrap.dataset.wrapType;
          if(markBought) gift.status='Bought';
          gift.updatedAt=new Date().toISOString();
          await store.save(gift);
          await render();
        }
        return;
      }
      if(edit){const gift=(await store.all()).find(g=>g.id===edit.dataset.edit);if(gift)openForm(gift);}
      if(del){const gifts=await store.all(),gift=gifts.find(g=>g.id===del.dataset.delete);if(gift&&confirm(`Delete “${gift.name}”?`)){await store.remove(gift.id);await render();}}
    } catch (error) { alert(error.message); }
  });
  async function refreshShareList() {
    const users = await api(`/api/gifts/${encodeURIComponent(shareGiftIds[0])}/shares`);
    $('shareList').innerHTML = users.length ? users.map(user=>`<div class="share-user"><span class="avatar">${escapeHTML(user.username.slice(0,1).toUpperCase())}</span><strong>${escapeHTML(user.username)}</strong><button type="button" data-remove-share="${user.id}" aria-label="Remove ${escapeHTML(user.username)}'s access" title="Remove access">×</button></div>`).join('') : '<p class="share-empty">No one else has access yet.</p>';
  }
  async function openShareDialog(gift) {
    shareGiftIds = [gift.id];
    shareMode = 'single';
    $('shareUsers').hidden = false;
    $('bulkGiftSummary').hidden = true;
    $('shareTitle').textContent = `Share “${gift.name}”`;
    $('shareUsername').value = '';
    $('shareError').hidden = true;
    shareDialog.showModal();
    try { await refreshShareList(); }
    catch (error) { $('shareError').textContent = error.message; $('shareError').hidden = false; }
  }
  async function openBulkShareDialog(gifts) {
    if (!gifts.length) return;
    shareGiftIds = gifts.map(g=>g.id);
    shareMode = 'bulk';
    $('shareUsers').hidden = true;
    $('bulkGiftSummary').hidden = false;
    $('shareTitle').textContent = `Share ${gifts.length} gifts`;
    $('bulkGiftList').innerHTML = gifts.map(g=>`<li>${escapeHTML(g.name)}</li>`).join('');
    $('shareUsername').value = '';
    $('shareError').hidden = true;
    shareDialog.showModal();
  }
  $('shareForm').addEventListener('submit', async event => {
    event.preventDefault();
    $('shareError').hidden = true;
    try {
      if(shareMode==='bulk'){
        const result=await api('/api/gifts/shares', { method: 'POST', body: { giftIds: shareGiftIds, username: $('shareUsername').value.trim() } });
        shareDialog.close();
        state.selectingGifts=false;
        state.selectedGiftIds.clear();
        await render();
        alert(`Shared ${result.shared} gifts with ${result.username}.`);
        return;
      }
      await api(`/api/gifts/${encodeURIComponent(shareGiftIds[0])}/shares`, { method: 'POST', body: { username: $('shareUsername').value.trim() } });
      $('shareUsername').value = '';
      await refreshShareList();
    } catch (error) { $('shareError').textContent = error.message; $('shareError').hidden = false; }
  });
  $('shareList').addEventListener('click', async event => {
    const button = event.target.closest('[data-remove-share]');
    if (!button) return;
    try {
      await api(`/api/gifts/${encodeURIComponent(shareGiftIds[0])}/shares/${encodeURIComponent(button.dataset.removeShare)}`, { method: 'DELETE', body: {} });
      await refreshShareList();
    } catch (error) { $('shareError').textContent = error.message; $('shareError').hidden = false; }
  });
  $('viewContent').addEventListener('submit', async event => {
    if (event.target.id !== 'adminCreateForm') return;
    event.preventDefault();
    const errorEl = $('adminError');
    errorEl.hidden = true;
    try {
      await api('/api/admin/users', { method: 'POST', body: {
        username: $('newUsername').value.trim(),
        temporaryPassword: $('newTemporaryPassword').value
      }});
      await render();
      alert('User added. Share the temporary password with them; they must change it when they sign in.');
    } catch (error) {
      errorEl.textContent = error.message;
      errorEl.hidden = false;
    }
  });
  $('giftForm').addEventListener('submit',async event=>{
    event.preventDefault();
    const id=$('giftId').value||crypto.randomUUID();
    const gift={id,name:$('giftName').value.trim(),comments:$('giftComments').value.trim(),event:$('giftEvent').value.trim(),recipients:splitNames($('giftRecipients').value),givers:splitNames($('giftGivers').value),shop:$('giftShop').value.trim(),status:$('giftStatus').value,wrapType:$('giftWrap').value,wrapSize:$('giftWrapSize').value.trim(),updatedAt:new Date().toISOString()};
    if(!gift.name)return;
    try { await store.save(gift); dialog.close(); await render(); }
    catch (error) { alert(error.message); }
  });
  $('closeDialog').addEventListener('click',()=>dialog.close());$('cancelDialog').addEventListener('click',()=>dialog.close());$('closeShare').addEventListener('click',()=>shareDialog.close());$('searchInput').addEventListener('input',event=>{state.search=event.target.value;render();});$('filterBtn').addEventListener('click',()=>{const row=$('filterRow');row.hidden=!row.hidden;$('filterBtn').setAttribute('aria-expanded',String(!row.hidden));});$('filterRecipient').addEventListener('change',event=>{state.recipient=event.target.value;render();});$('filterStatus').addEventListener('change',event=>{state.status=event.target.value;render();});$('clearFilters').addEventListener('click',()=>{state.recipient='';state.status='';$('filterStatus').value='';render();});
  (async () => {
    try {
      await refreshCsrf();
      const user = await api('/api/me');
      await refreshCsrf();
      await openApp(user);
    } catch (_) { showAuth(); }
  })();
})();
