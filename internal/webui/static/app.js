(function () {
  'use strict';

  // Session token (X-VW-Token) is read from the URL fragment (#token=...) and
  // the fragment is immediately removed. Login session token (X-Auth-Token)
  // and all passwords/secrets exist ONLY in JS memory — never persisted to
  // browser storage, cookies or URLs.
  var sessionToken = '';
  var hashParams = new URLSearchParams(window.location.hash.slice(1));
  var initialToken = hashParams.get('token');
  if (initialToken) {
    sessionToken = initialToken;
  }
  if (window.location.hash) {
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
  }

  var authToken = '';
  var authRequired = true;
  var mustChangePassword = false;
  var secondaryPasswordSet = false;
  var secretsView = null;
  var lastStatus = null;

  var currentView = 'workspace';
  var currentSettingsTab = 'secrets';

  var currentPreviewId = null;
  var currentHard = false;
  var executing = false;
  var shuttingDown = false;
  var folderCatalog = [];
  var foldersLoaded = false;
  var loadingFolders = false;

  function el(id) { return document.getElementById(id); }

  function setText(id, text) {
    el(id).textContent = text == null ? '' : String(text);
  }

  function show(id, visible) {
    el(id).classList.toggle('hidden', !visible);
  }

  function setChip(id, text, cls) {
    var node = el(id);
    if (!node) { return; }
    node.textContent = text == null ? '-' : String(text);
    node.className = 'chip' + (cls && cls !== 'plain' ? ' ' + cls : '') + (cls === 'plain' ? ' chip-plain' : '');
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function makeCell(text) {
    var td = document.createElement('td');
    td.textContent = text == null ? '' : String(text);
    return td;
  }

  function clearInput(id) {
    var node = el(id);
    if (node) { node.value = ''; }
  }

  async function apiFetch(path, method, bodyObj, opts) {
    opts = opts || {};
    var headers = { 'X-VW-Token': sessionToken };
    if (authToken) {
      headers['X-Auth-Token'] = authToken;
    }
    if (bodyObj !== null && bodyObj !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    var resp = await fetch(path, {
      method: method,
      headers: headers,
      body: bodyObj !== null && bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined,
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer'
    });
    var data = {};
    try { data = await resp.json(); } catch (e) { data = {}; }
    if (resp.status === 401 && data && data.code === 'login_required' && !opts.skipAuthRedirect) {
      handleSessionLost();
    }
    if (resp.status === 403 && data && data.code === 'must_change_password' && !opts.skipAuthRedirect) {
      mustChangePassword = true;
      showForceChange();
    }
    if (!resp.ok) {
      var msg = (data && data.error) ? String(data.error) : ('请求失败（HTTP ' + resp.status + '）');
      var err = new Error(msg);
      err.status = resp.status;
      err.code = data ? data.code : '';
      err.result = data ? data.result : null;
      throw err;
    }
    return data;
  }

  function maskOrDash(s) {
    return s && String(s).trim() !== '' ? String(s) : '-';
  }

  function handleSessionLost() {
    authToken = '';
    mustChangePassword = false;
    hideSensitiveUI();
    showLogin('登录会话已失效，请重新输入登录密码。');
  }

  function resetFolderCatalogState() {
    folderCatalog = [];
    foldersLoaded = false;
    clearNode(el('folders-catalog-body'));
    show('folders-catalog-wrap', false);
    show('folder-filter', false);
    setText('folders-catalog-msg', '点击「加载 / 刷新我的文件夹列表」从 Vaultwarden 只读同步并解密文件夹。');
  }

  function hideSensitiveUI() {
    resetPreview();
    resetFolderCatalogState();
    lastStatus = null;
    show('app-body', false);
    show('main-nav', false);
    show('force-change-card', false);
    show('btn-logout', false);
  }

  function showLogin(msg) {
    hideSensitiveUI();
    show('login-card', true);
    setText('login-msg', msg || '');
    clearInput('login-password');
    if (el('login-password')) { el('login-password').focus(); }
  }

  function showForceChange() {
    show('login-card', false);
    show('app-body', false);
    show('main-nav', false);
    show('force-change-card', true);
    show('btn-logout', true);
    clearInput('force-old-password');
    clearInput('force-new-password');
    clearInput('force-confirm-password');
    setText('force-change-msg', '');
    if (el('force-old-password')) { el('force-old-password').focus(); }
  }

  function showView(name) {
    currentView = name === 'settings' ? 'settings' : 'workspace';
    var isSettings = currentView === 'settings';
    show('view-workspace', !isSettings);
    show('view-settings', isSettings);
    el('nav-workspace').classList.toggle('active', !isSettings);
    el('nav-settings').classList.toggle('active', isSettings);
    if (isSettings) {
      showSettingsTab(currentSettingsTab);
    } else {
      maybeAutoLoadFolders();
    }
  }

  function showSettingsTab(tab) {
    if (tab !== 'login' && tab !== 'secondary') { tab = 'secrets'; }
    currentSettingsTab = tab;
    show('settings-panel-secrets', tab === 'secrets');
    show('settings-panel-login', tab === 'login');
    show('settings-panel-secondary', tab === 'secondary');
    el('tab-secrets').classList.toggle('active', tab === 'secrets');
    el('tab-login').classList.toggle('active', tab === 'login');
    el('tab-secondary').classList.toggle('active', tab === 'secondary');
    if (tab === 'secrets') {
      loadSecrets();
    } else if (tab === 'secondary') {
      renderSecondaryStatus();
    }
  }

  function openSettings(tab) {
    if (tab === 'login' || tab === 'secondary' || tab === 'secrets') {
      currentSettingsTab = tab;
    }
    showView('settings');
  }

  function maybeAutoLoadFolders() {
    if (shuttingDown || !authToken || loadingFolders || foldersLoaded) { return; }
    if (lastStatus && lastStatus.credentialFound) {
      loadFolderCatalog();
    }
  }

  async function showApp() {
    show('login-card', false);
    show('force-change-card', false);
    show('app-body', true);
    show('main-nav', true);
    show('btn-logout', true);
    clearInput('login-password');
    showView('workspace');
    await loadStatus();
  }

  async function checkAuthState() {
    if (!sessionToken) {
      show('token-panel', true);
      setText('status-msg', '请从终端访问 URL 的 #token= 参数提供会话令牌。');
      show('login-card', false);
      show('app-body', false);
      show('main-nav', false);
      return;
    }
    try {
      var st = await apiFetch('/api/web/auth/state', 'GET', null, { skipAuthRedirect: true });
      authRequired = !!st.authRequired;
      if (!authRequired) {
        show('token-panel', false);
        showLogin('');
        show('login-card', false);
        await showApp();
        return;
      }
      if (st.authenticated) {
        authRequired = true;
        mustChangePassword = !!st.mustChangePassword;
        secondaryPasswordSet = !!st.secondaryPasswordSet;
        show('token-panel', false);
        if (mustChangePassword) {
          showForceChange();
        } else {
          await showApp();
        }
      } else {
        show('token-panel', false);
        showLogin('');
      }
    } catch (err) {
      show('token-panel', true);
      setText('status-msg', '认证状态读取失败：' + err.message);
    }
  }

  async function doLogin() {
    var pw = el('login-password').value;
    if (!pw) {
      setText('login-msg', '请输入登录密码。');
      return;
    }
    el('btn-login').disabled = true;
    setText('login-msg', '正在登录...');
    try {
      var data = await apiFetch('/api/web/login', 'POST', { password: pw }, { skipAuthRedirect: true });
      authToken = data.authToken || '';
      mustChangePassword = !!data.mustChangePassword;
      secondaryPasswordSet = !!data.secondaryPasswordSet;
      clearInput('login-password');
      show('token-panel', false);
      if (mustChangePassword) {
        showForceChange();
        setText('force-change-msg', '您正在使用默认密码 admin 登录，请立即修改登录密码。');
      } else {
        setText('login-msg', '');
        await showApp();
      }
    } catch (err) {
      clearInput('login-password');
      setText('login-msg', '登录失败：' + err.message);
    } finally {
      el('btn-login').disabled = false;
    }
  }

  async function doForceChange() {
    var oldPw = el('force-old-password').value;
    var newPw = el('force-new-password').value;
    var confirmPw = el('force-confirm-password').value;
    if (!oldPw || !newPw) {
      setText('force-change-msg', '请填写当前密码和新密码。');
      return;
    }
    if (newPw !== confirmPw) {
      setText('force-change-msg', '两次输入的新密码不一致。');
      return;
    }
    if (newPw.length < 8) {
      setText('force-change-msg', '新密码长度至少 8 个字符。');
      return;
    }
    el('btn-force-change').disabled = true;
    setText('force-change-msg', '正在修改密码...');
    try {
      await apiFetch('/api/web/auth/password', 'POST', {
        oldPassword: oldPw,
        newPassword: newPw
      }, { skipAuthRedirect: true });
      clearInput('force-old-password');
      clearInput('force-new-password');
      clearInput('force-confirm-password');
      mustChangePassword = false;
      setText('force-change-msg', '');
      await showApp();
      setText('status-msg', '默认密码已修改，登录会话保持有效。');
    } catch (err) {
      setText('force-change-msg', '修改失败：' + err.message);
    } finally {
      el('btn-force-change').disabled = false;
    }
  }

  async function doLogout() {
    try {
      await apiFetch('/api/web/auth/logout', 'POST', {}, { skipAuthRedirect: true });
    } catch (err) {
      // Ignore network errors on logout; clear local state regardless.
    }
    clearAllSensitiveInputs();
    handleSessionLost();
  }

  function clearAllSensitiveInputs() {
    [
      'login-password', 'force-old-password', 'force-new-password', 'force-confirm-password',
      'sec-client-secret', 'sec-master-password', 'cp-old', 'cp-new', 'cp-confirm',
      'sp-old', 'sp-new', 'sp-confirm', 'secondary-password-input', 'confirm-input'
    ].forEach(clearInput);
  }

  async function loadStatus() {
    if (shuttingDown || !authToken) { return; }
    setText('status-msg', '正在读取状态...');
    try {
      var st = await apiFetch('/api/web/status', 'GET');
      lastStatus = st;

      setChip('chip-cred', st.credentialFound ? '已就绪' : '未配置', st.credentialFound ? 'ok' : 'warn');

      var storageText = '-';
      var storageCls = 'warn';
      if (st.storageMode === 'windows_cred') {
        storageText = 'Windows 凭据 + SQLite 加密';
        storageCls = 'ok';
      } else if (st.storageMode === 'sqlite') {
        storageText = 'SQLite 加密';
        storageCls = 'ok';
      } else if (st.storageMode === 'env_legacy') {
        storageText = '旧版 .env 回退';
        storageCls = 'warn';
      }
      setChip('chip-storage', storageText, storageCls);

      secondaryPasswordSet = !!st.secondaryPasswordSet;
      setChip('chip-secondary', secondaryPasswordSet ? '已设置' : '未设置', secondaryPasswordSet ? 'ok' : 'warn');
      setChip('chip-host', maskOrDash(st.host), 'plain');

      renderSecondaryStatus();
      setText('sec-state-env', st.envLoaded ? 'VW_PRUNE_ENC_KEY 已就绪（.env）' : '未加载或无效');

      if (!st.credentialFound) {
        show('setup-cta', true);
        setText('setup-cta-text', st.message || '尚未完成机密信息配置，无法同步仓库。');
        setText('folders-catalog-msg', '请先前往「设置 → 机密信息」完成配置，再加载当前仓库的文件夹列表。');
      } else {
        show('setup-cta', false);
      }
      setText('status-msg', st.message || '');
      if (currentView === 'workspace') {
        maybeAutoLoadFolders();
      }
    } catch (err) {
      setText('status-msg', '状态读取失败：' + err.message);
    }
  }

  function renderSecondaryStatus() {
    var node = el('secondary-status');
    if (secondaryPasswordSet) {
      node.textContent = '当前状态：已设置二级密码（执行删除时必须输入）。';
      node.className = 'secondary-state ok';
    } else {
      node.textContent = '当前状态：尚未设置二级密码——执行任何删除操作前必须先在此设置。';
      node.className = 'secondary-state warn-text';
    }
    setChip('chip-secondary', secondaryPasswordSet ? '已设置' : '未设置', secondaryPasswordSet ? 'ok' : 'warn');
    var showCta = !!(lastStatus && lastStatus.credentialFound) && !secondaryPasswordSet;
    show('secondary-cta', showCta);
  }

  function selectedStorageMode() {
    if (el('mode-windows') && el('mode-windows').checked) { return 'windows_cred'; }
    return 'sqlite';
  }

  function setStorageMode(mode) {
    var isWin = mode === 'windows_cred';
    el('mode-windows').checked = isWin;
    el('mode-sqlite').checked = !isWin;
  }

  function updateStorageModeUI() {
    var mode = selectedStorageMode();
    var isWin = mode === 'windows_cred';
    show('target-name-row', isWin);
    if (isWin) {
      setText('storage-mode-hint',
        'Windows 凭据模式：主密码写入下方 TargetName 对应的 Windows 通用凭据（UserName=账号邮箱，CredentialBlob 以 UTF-16LE 保存主密码），SQLite 不保存主密码。主密码留空表示复用该 TargetName 下已有凭据（不会覆盖）；填写则写入/更新该凭据。client_secret 仍用 .env 密钥加密存入 SQLite。');
      el('sec-master-password').placeholder = '留空 = 复用该 TargetName 下已有凭据；填写 = 写入/更新凭据';
    } else {
      setText('storage-mode-hint',
        'SQLite 模式：主密码与 client_secret 都用 .env 中的 VW_PRUNE_ENC_KEY 以 AES-256-GCM 加密后存入 vw-prune.db；SQLite 中不保存这两个字段的明文。');
      if (secretsView && secretsView.hasMasterPassword && secretsView.storageMode === 'sqlite') {
        el('sec-master-password').placeholder = '已保存（留空保持不变）';
      } else {
        el('sec-master-password').placeholder = '尚未保存（首次请填写）';
      }
    }
  }

  async function loadSecrets() {
    if (shuttingDown || !authToken) { return; }
    try {
      var view = await apiFetch('/api/web/secrets', 'GET');
      secretsView = view;
      el('sec-host').value = view.host || '';
      el('sec-grant').value = view.grantType || 'client_credentials';
      el('sec-scope').value = view.scope || 'api';
      el('sec-client-id').value = view.clientId || '';
      el('sec-email').value = view.email || '';
      el('sec-target-name').value = view.targetName || '';
      el('sec-client-secret').value = '';
      el('sec-master-password').value = '';
      el('sec-client-secret').placeholder = view.hasClientSecret
        ? '已保存（留空保持不变）'
        : '尚未保存（首次请填写）';

      if (view.windowsCredSupported === false) {
        el('mode-windows').disabled = true;
        setStorageMode('sqlite');
      } else {
        el('mode-windows').disabled = false;
        setStorageMode(view.storageMode === 'windows_cred' ? 'windows_cred' : 'sqlite');
      }
      updateStorageModeUI();

      setText('sec-state-cred', view.host ? ('已配置' + (view.email ? '（' + view.email + '）' : '')) : '尚未配置');
      setText('sec-state-client', view.hasClientSecret ? '已保存（AES-256-GCM 密文，存 SQLite）' : '未保存');
      if (view.hasMasterPassword) {
        if (view.storageMode === 'windows_cred') {
          setText('sec-state-master', '已保存（Windows 凭据管理器' + (view.targetName ? '：' + view.targetName : '') + '）');
        } else {
          setText('sec-state-master', '已保存（AES-256-GCM 密文，存 SQLite）');
        }
      } else {
        setText('sec-state-master', '未保存');
      }
      show('legacy-env-warning', !!view.legacyEnvPlaintext);
      setText('cleanup-env-msg', '');

      if (view.windowsCredSupported === false) {
        setText('secrets-msg', '当前系统不支持写入 Windows 凭据管理器，仅可使用本地 SQLite 加密存储。');
      } else if (!view.host) {
        setText('secrets-msg', '尚未保存连接配置与机密信息。');
      } else {
        setText('secrets-msg', '已读取已保存的非敏感配置（机密字段不会回显）。');
      }
    } catch (err) {
      setText('secrets-msg', '读取机密配置失败：' + err.message);
    }
  }

  async function saveSecrets() {
    if (shuttingDown) { return; }
    var mode = selectedStorageMode();
    var targetName = el('sec-target-name').value.trim();
    if (mode === 'windows_cred' && !targetName) {
      setText('secrets-msg', '选择 Windows 凭据存储时必须明确填写凭据 TargetName。');
      el('sec-target-name').focus();
      return;
    }
    if (!el('sec-host').value.trim()) {
      setText('secrets-msg', '请填写 Vaultwarden 服务地址（host）。');
      return;
    }
    if (!el('sec-client-id').value.trim()) {
      setText('secrets-msg', '请填写 client_id。');
      return;
    }
    if (!el('sec-email').value.trim()) {
      setText('secrets-msg', '请填写账号邮箱（email）。');
      return;
    }
    var payload = {
      host: el('sec-host').value.trim(),
      grantType: el('sec-grant').value.trim(),
      scope: el('sec-scope').value.trim(),
      clientId: el('sec-client-id').value.trim(),
      clientSecret: el('sec-client-secret').value,
      email: el('sec-email').value.trim(),
      masterPassword: el('sec-master-password').value,
      storageMode: mode,
      targetName: targetName
    };
    el('btn-save-secrets').disabled = true;
    setText('secrets-msg', '正在加密保存机密配置...');
    try {
      var view = await apiFetch('/api/web/secrets', 'POST', payload);
      payload.clientSecret = '';
      payload.masterPassword = '';
      clearInput('sec-client-secret');
      clearInput('sec-master-password');
      secretsView = view;
      resetFolderCatalogState();
      await loadSecrets();
      await loadStatus();
      var savedMsg;
      if (mode === 'windows_cred') {
        savedMsg = '已保存：连接配置（明文）与 client_secret 密文存入 SQLite；主密码已写入 Windows 凭据管理器（TargetName=' + targetName + '），SQLite 未保存主密码。';
      } else {
        savedMsg = '已保存：连接配置（明文）存入 SQLite；client_secret 与主密码均已用 .env 密钥加密（AES-256-GCM）存入 SQLite。';
      }
      if (view.legacyEnvPlaintext) {
        savedMsg += ' 提示：.env 中仍保留旧版明文机密字段，可在上方「数据实际存放在哪里？」区域点击「清除 .env 旧版明文机密字段」按钮清理。';
      }
      setText('secrets-msg', savedMsg);
    } catch (err) {
      setText('secrets-msg', '保存失败：' + err.message);
    } finally {
      clearInput('sec-client-secret');
      clearInput('sec-master-password');
      el('btn-save-secrets').disabled = false;
    }
  }

  async function cleanupLegacyEnv() {
    if (shuttingDown) { return; }
    var ok = window.confirm('确定从 .env 中删除旧版明文机密字段吗？\n\n将删除 client_secret 与 target_name 两行，保留 VW_PRUNE_ENC_KEY 和其他配置行。\n已保存到 SQLite / Windows 凭据管理器中的机密不受影响。');
    if (!ok) { return; }
    el('btn-cleanup-env').disabled = true;
    setText('cleanup-env-msg', '正在清理 .env...');
    try {
      var data = await apiFetch('/api/web/secrets/cleanup-env', 'POST', {});
      var removed = Array.isArray(data.removedKeys) ? data.removedKeys : [];
      await loadSecrets();
      await loadStatus();
      if (removed.length === 0) {
        setText('secrets-msg', '未发现可清理的旧版明文字段。');
      } else {
        setText('secrets-msg', '已从 .env 删除旧版明文字段：' + removed.join('、') + '（已保留 VW_PRUNE_ENC_KEY 及其他配置行）。');
      }
    } catch (err) {
      setText('cleanup-env-msg', '清理失败：' + err.message);
    } finally {
      el('btn-cleanup-env').disabled = false;
    }
  }

  async function changeLoginPassword() {
    var oldPw = el('cp-old').value;
    var newPw = el('cp-new').value;
    var confirmPw = el('cp-confirm').value;
    if (!oldPw || !newPw) {
      setText('cp-msg', '请填写当前密码和新密码。');
      return;
    }
    if (newPw !== confirmPw) {
      setText('cp-msg', '两次输入的新密码不一致。');
      return;
    }
    if (newPw.length < 8) {
      setText('cp-msg', '新密码长度至少 8 个字符。');
      return;
    }
    el('btn-change-login-password').disabled = true;
    try {
      await apiFetch('/api/web/auth/password', 'POST', { oldPassword: oldPw, newPassword: newPw });
      setText('cp-msg', '登录密码已修改（其他已登录会话已失效）。');
    } catch (err) {
      setText('cp-msg', '修改失败：' + err.message);
    } finally {
      clearInput('cp-old');
      clearInput('cp-new');
      clearInput('cp-confirm');
      el('btn-change-login-password').disabled = false;
    }
  }

  async function saveSecondaryPassword() {
    var oldPw = el('sp-old').value;
    var newPw = el('sp-new').value;
    var confirmPw = el('sp-confirm').value;
    if (!newPw) {
      setText('sp-msg', '请填写新二级密码。');
      return;
    }
    if (newPw !== confirmPw) {
      setText('sp-msg', '两次输入的新二级密码不一致。');
      return;
    }
    if (newPw.length < 8) {
      setText('sp-msg', '二级密码长度至少 8 个字符。');
      return;
    }
    el('btn-save-secondary').disabled = true;
    try {
      await apiFetch('/api/web/secondary-password', 'POST', {
        oldSecondaryPassword: oldPw,
        newSecondaryPassword: newPw
      });
      secondaryPasswordSet = true;
      renderSecondaryStatus();
      await loadStatus();
      setText('sp-msg', '二级密码已保存（仅保存 PBKDF2-SHA256 哈希）。');
    } catch (err) {
      setText('sp-msg', '保存失败：' + err.message);
    } finally {
      clearInput('sp-old');
      clearInput('sp-new');
      clearInput('sp-confirm');
      el('btn-save-secondary').disabled = false;
    }
  }

  function renderFolderCatalog() {
    var kw = el('folder-filter').value.trim().toLowerCase();
    var tbody = el('folders-catalog-body');
    clearNode(tbody);
    var shown = 0;
    folderCatalog.forEach(function (f) {
      var name = f.name == null ? '' : String(f.name);
      if (kw && name.toLowerCase().indexOf(kw) === -1) { return; }
      shown++;

      var tr = document.createElement('tr');
      tr.appendChild(makeCell(name));
      var tdCount = makeCell(f.cipherCount || 0);
      tdCount.className = 'num-col';
      tr.appendChild(tdCount);

      var tdAct = document.createElement('td');
      tdAct.className = 'act-col';
      var btnFill = document.createElement('button');
      btnFill.type = 'button';
      btnFill.className = 'btn-xs';
      btnFill.textContent = '填入';
      btnFill.title = '将此文件夹路径填入匹配条件';
      btnFill.addEventListener('click', function () { applyFolderTarget(name); });

      var btnPrev = document.createElement('button');
      btnPrev.type = 'button';
      btnPrev.className = 'btn-xs preview-link';
      btnPrev.textContent = '预览';
      btnPrev.title = '直接为该文件夹生成 Dry-Run 预览（含子文件夹级联）';
      btnPrev.addEventListener('click', function () { previewFolderDirectly(name); });

      tdAct.appendChild(btnFill);
      tdAct.appendChild(btnPrev);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
    setText('folders-catalog-summary',
      '共 ' + folderCatalog.length + ' 个文件夹' + (kw ? '，当前筛选显示 ' + shown + ' 个' : '') +
      '。提示：「本级条目」仅统计该文件夹直属的可读非回收站条目；点「预览」会按路径前缀自动级联包含所有子文件夹，仍只读不会删除。');
  }

  async function loadFolderCatalog() {
    if (!sessionToken || !authToken || shuttingDown || loadingFolders) { return; }
    loadingFolders = true;
    el('btn-load-folders').disabled = true;
    setText('folders-catalog-msg', '正在从 Vaultwarden 同步并解密文件夹列表（只读，不会删除任何数据）…');
    try {
      var data = await apiFetch('/api/web/folders', 'POST', {});
      folderCatalog = Array.isArray(data.folders) ? data.folders : [];
      foldersLoaded = true;
      show('folders-catalog-wrap', true);
      show('folder-filter', true);
      setText('folders-catalog-msg', folderCatalog.length === 0 ? '当前仓库中没有个人文件夹。' : '文件夹列表已加载（仅显示在本地浏览器内存中）。点击右侧「填入」或「预览」即可选择目标：');
      renderFolderCatalog();
    } catch (err) {
      setText('folders-catalog-msg', '文件夹列表加载失败：' + err.message + '（请检查「设置 → 机密信息」中的配置，或手动输入路径）');
    } finally {
      loadingFolders = false;
      el('btn-load-folders').disabled = false;
    }
  }

  function applyFolderTarget(name) {
    if (shuttingDown || executing) { return; }
    resetPreview();
    el('target').value = name;
    el('mode').value = 'prefix';
    setText('preview-msg', '已填入文件夹路径「' + name + '」。核对无误后点击下方「生成预览（Dry-Run，只读）」。');
  }

  async function previewFolderDirectly(name) {
    if (shuttingDown || executing) { return; }
    resetPreview();
    el('target').value = name;
    el('mode').value = 'prefix';
    await runPreview();
    if (currentPreviewId) {
      el('preview-card').scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }

  function updateExecuteButton() {
    var confirmVal = el('confirm-input').value;
    var secondaryVal = el('secondary-password-input').value;
    var canRun = Boolean(currentPreviewId) && confirmVal === 'YES' && secondaryVal.length > 0 && !executing;
    el('btn-execute').disabled = !canRun;
    el('btn-shutdown').disabled = executing || shuttingDown;
  }

  function showServiceClosed() {
    currentPreviewId = null;
    authToken = '';
    lastStatus = null;
    clearAllSensitiveInputs();
    el('target').value = '';
    el('folder-filter').value = '';
    clearNode(el('folders-list'));
    clearNode(el('ciphers-body'));
    resetFolderCatalogState();
    show('token-panel', false);
    show('login-card', false);
    show('force-change-card', false);
    show('app-body', false);
    show('main-nav', false);
    show('btn-logout', false);
    show('closed-card', true);
  }

  async function shutdownService() {
    if (shuttingDown || executing) { return; }
    var ok = window.confirm('确定关闭 vw-prune 本地后台服务吗？\n\n关闭后内存中的密钥与缓存将被清理，当前页面将无法继续操作；下次使用请重新双击桌面快捷方式。');
    if (!ok) { return; }
    shuttingDown = true;
    updateExecuteButton();
    el('btn-preview').disabled = true;
    el('btn-shutdown').textContent = '正在关闭...';
    try {
      await apiFetch('/api/web/shutdown', 'POST', {});
    } catch (err) {
      // Even if the socket closed before the response arrived, the server is going down.
    }
    showServiceClosed();
  }

  function resetPreview() {
    currentPreviewId = null;
    el('confirm-input').value = '';
    el('secondary-password-input').value = '';
    clearNode(el('folders-list'));
    clearNode(el('ciphers-body'));
    setText('preview-summary', '');
    show('preview-card', false);
    updateExecuteButton();
  }

  async function runPreview() {
    if (shuttingDown) { return; }
    if (!sessionToken) {
      show('token-panel', true);
      setText('preview-msg', '会话令牌缺失，请先提供令牌。');
      return;
    }
    if (!authToken) {
      showLogin('');
      return;
    }
    var target = el('target').value;
    var mode = el('mode').value;
    var includeDeleted = el('include-deleted').checked;
    currentHard = el('hard').checked;

    if (!target.trim()) {
      setText('preview-msg', '请输入要匹配的文件夹路径或正则表达式。');
      return;
    }

    resetPreview();
    show('exec-card', false);
    el('btn-preview').disabled = true;
    setText('preview-msg', '正在连接 Vaultwarden、同步并解密名称（首次需派生密钥，请稍候）...');
    try {
      var data = await apiFetch('/api/web/preview', 'POST', {
        target: target,
        mode: mode,
        includeDeleted: includeDeleted
      });
      currentPreviewId = data.previewId;
      currentHard = el('hard').checked;

      setText('preview-summary',
        '共匹配 ' + data.folderCount + ' 个文件夹、' + data.cipherCount + ' 个待删除条目。' +
        (data.filteredTrashCount > 0 ? '已过滤回收站条目 ' + data.filteredTrashCount + ' 个。' : '') +
        (data.skippedOrgCount > 0 ? '已跳过无法解密的组织条目 ' + data.skippedOrgCount + ' 个。' : '') +
        (data.skippedUnreadableCount > 0 ? '已跳过名称无法解密的非标准条目 ' + data.skippedUnreadableCount + ' 个。' : '') +
        '预览票据有效期 ' + data.expiresInSeconds + ' 秒，且仅能使用一次。');
      setText('folder-count-label', data.folderCount);
      setText('cipher-count-label', data.cipherCount);
      show('preview-hard-note', currentHard);

      var ul = el('folders-list');
      (data.folders || []).forEach(function (f) {
        var li = document.createElement('li');
        li.textContent = f.name;
        ul.appendChild(li);
      });

      var tbody = el('ciphers-body');
      (data.ciphers || []).forEach(function (c) {
        var tr = document.createElement('tr');
        tr.appendChild(makeCell(c.name));
        tr.appendChild(makeCell(c.folderPath));
        tr.appendChild(makeCell(c.deleted ? '回收站中' : '正常'));
        tbody.appendChild(tr);
      });

      setText('preview-msg', '预览已生成（未向服务器发送任何删除请求）。请仔细核对下方列表。');
      show('preview-card', true);
      updateExecuteButton();
    } catch (err) {
      setText('preview-msg', '预览失败：' + err.message);
    } finally {
      el('btn-preview').disabled = false;
    }
  }

  async function runExecute() {
    var secondaryPw = el('secondary-password-input').value;
    if (!currentPreviewId || el('confirm-input').value !== 'YES' || !secondaryPw || executing) {
      return;
    }
    executing = true;
    var hard = currentHard;
    var previewId = currentPreviewId;
    updateExecuteButton();
    el('btn-execute').textContent = '正在删除...';
    el('btn-preview').disabled = true;
    setText('preview-msg', '正在校验二级密码并分批执行删除，请勿关闭或重复提交页面...');

    try {
      var data = await apiFetch('/api/web/execute', 'POST', {
        previewId: previewId,
        confirmText: 'YES',
        hard: hard,
        secondaryPassword: secondaryPw
      });
      var r = data.result || { ciphersDeleted: 0, foldersDeleted: 0, hard: hard };
      setText('exec-msg', '执行完成：已删除条目 ' + r.ciphersDeleted + ' 个，删除文件夹 ' + r.foldersDeleted + ' 个（' +
        (r.hard ? '彻底硬删除' : '软删除进回收站') + '）。请重新执行预览以刷新数据。');
      show('exec-card', true);
      resetPreview();
      setText('preview-msg', '上一次删除计划已执行并作废。如需继续操作请重新生成预览。');
    } catch (err) {
      if (err.code === 'bad_secondary_password' || err.code === 'secondary_password_not_set' || err.code === 'too_many_attempts') {
        // Preview ticket was NOT consumed server-side; let the user retry after fixing.
        setText('preview-msg', '未执行删除：' + err.message + (err.code === 'secondary_password_not_set' ? '（请先在「设置 → 二级密码」中设置二级密码）' : ''));
        if (err.code === 'secondary_password_not_set') {
          openSettings('secondary');
          setText('sp-msg', '执行删除前请先设置二级密码。');
        }
      } else {
        var partial = '';
        if (err.result) {
          partial = '（失败前已完成：条目 ' + (err.result.ciphersDeleted || 0) + ' 个，文件夹 ' + (err.result.foldersDeleted || 0) + ' 个）';
        }
        setText('exec-msg', '执行中止或失败' + partial + '：' + err.message + '。请重新预览后再操作。');
        show('exec-card', true);
        resetPreview();
        setText('preview-msg', '本次预览票据已失效，请重新生成预览。');
      }
    } finally {
      executing = false;
      clearInput('secondary-password-input');
      el('btn-execute').textContent = '执行删除';
      el('btn-preview').disabled = false;
      updateExecuteButton();
    }
  }

  el('btn-shutdown').addEventListener('click', shutdownService);
  el('btn-logout').addEventListener('click', doLogout);
  el('btn-login').addEventListener('click', doLogin);
  el('login-password').addEventListener('keydown', function (ev) {
    if (ev.key === 'Enter') { ev.preventDefault(); doLogin(); }
  });
  el('btn-force-change').addEventListener('click', doForceChange);
  el('btn-force-logout').addEventListener('click', doLogout);
  el('btn-save-secrets').addEventListener('click', saveSecrets);
  el('btn-reload-secrets').addEventListener('click', loadSecrets);
  el('btn-cleanup-env').addEventListener('click', cleanupLegacyEnv);
  el('mode-sqlite').addEventListener('change', updateStorageModeUI);
  el('mode-windows').addEventListener('change', updateStorageModeUI);
  el('btn-change-login-password').addEventListener('click', changeLoginPassword);
  el('btn-save-secondary').addEventListener('click', saveSecondaryPassword);
  el('nav-workspace').addEventListener('click', function () {
    if (shuttingDown) { return; }
    showView('workspace');
  });
  el('nav-settings').addEventListener('click', function () {
    if (shuttingDown) { return; }
    openSettings(currentSettingsTab);
  });
  el('tab-secrets').addEventListener('click', function () { showSettingsTab('secrets'); });
  el('tab-login').addEventListener('click', function () { showSettingsTab('login'); });
  el('tab-secondary').addEventListener('click', function () { showSettingsTab('secondary'); });
  el('btn-goto-secrets').addEventListener('click', function () { openSettings('secrets'); });
  el('btn-goto-secondary').addEventListener('click', function () { openSettings('secondary'); });
  el('hard').addEventListener('change', function () {
    show('mode-warning', el('hard').checked);
    if (currentPreviewId) {
      show('preview-hard-note', el('hard').checked);
    }
  });
  el('btn-refresh-status').addEventListener('click', loadStatus);
  el('btn-load-folders').addEventListener('click', loadFolderCatalog);
  el('folder-filter').addEventListener('input', renderFolderCatalog);
  el('btn-preview').addEventListener('click', runPreview);
  el('confirm-input').addEventListener('input', updateExecuteButton);
  el('secondary-password-input').addEventListener('input', updateExecuteButton);
  el('btn-execute').addEventListener('click', runExecute);
  el('btn-set-token').addEventListener('click', function () {
    var v = el('manual-token').value.trim();
    if (v) {
      sessionToken = v;
      el('manual-token').value = '';
      show('token-panel', false);
      checkAuthState();
    }
  });

  if (sessionToken) {
    checkAuthState();
  } else {
    show('token-panel', true);
    setText('status-msg', '请从终端访问 URL 的 #token= 参数提供会话令牌。');
  }
})();
