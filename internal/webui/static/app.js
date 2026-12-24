(function () {
  'use strict';

  // Session token is held ONLY in this closure variable. It is read from the
  // URL fragment (#token=...) and the fragment is immediately removed.
  var sessionToken = '';
  var hashParams = new URLSearchParams(window.location.hash.slice(1));
  var initialToken = hashParams.get('token');
  if (initialToken) {
    sessionToken = initialToken;
  }
  if (window.location.hash) {
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
  }

  var currentPreviewId = null;
  var currentHard = false;
  var executing = false;
  var shuttingDown = false;
  var folderCatalog = [];
  var loadingFolders = false;

  function el(id) { return document.getElementById(id); }

  function setText(id, text) {
    el(id).textContent = text == null ? '' : String(text);
  }

  function show(id, visible) {
    el(id).classList.toggle('hidden', !visible);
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

  async function apiFetch(path, method, bodyObj) {
    var headers = { 'X-VW-Token': sessionToken };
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
    if (resp.status === 401) {
      show('token-panel', true);
    }
    if (!resp.ok) {
      var msg = (data && data.error) ? String(data.error) : ('请求失败（HTTP ' + resp.status + '）');
      var err = new Error(msg);
      err.status = resp.status;
      err.result = data ? data.result : null;
      throw err;
    }
    return data;
  }

  function maskOrDash(s) {
    return s && String(s).trim() !== '' ? String(s) : '-';
  }

  async function loadStatus() {
    if (shuttingDown) { return; }
    if (!sessionToken) {
      show('token-panel', true);
      setText('status-msg', '请先输入会话令牌后再加载状态。');
      return;
    }
    setText('status-msg', '正在读取状态...');
    try {
      var st = await apiFetch('/api/web/status', 'GET');
      setText('status-host', maskOrDash(st.host));
      setText('status-env', st.envLoaded ? '已加载' : '未加载');
      setText('status-cred', st.credentialFound ? '已找到并加载到内存' : '未找到或读取失败');
      setText('status-email', maskOrDash(st.maskedEmail));
      setText('status-msg', st.message || '');
      if (st.envLoaded && st.credentialFound && folderCatalog.length === 0 && !loadingFolders) {
        loadFolderCatalog();
      }
    } catch (err) {
      setText('status-msg', '状态读取失败：' + err.message);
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
    if (!sessionToken || shuttingDown || loadingFolders) { return; }
    loadingFolders = true;
    el('btn-load-folders').disabled = true;
    setText('folders-catalog-msg', '正在从 Vaultwarden 同步并解密文件夹列表（只读，不会删除任何数据）…');
    try {
      var data = await apiFetch('/api/web/folders', 'POST', {});
      folderCatalog = Array.isArray(data.folders) ? data.folders : [];
      show('folders-catalog-wrap', true);
      show('folder-filter', true);
      setText('folders-catalog-msg', folderCatalog.length === 0 ? '当前仓库中没有个人文件夹。' : '文件夹列表已加载（仅显示在本地浏览器内存中）。点击右侧「填入」或「预览」即可选择目标：');
      renderFolderCatalog();
    } catch (err) {
      setText('folders-catalog-msg', '文件夹列表加载失败：' + err.message + '（可点击上方按钮重试，或手动在下方输入路径）');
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
    var canRun = Boolean(currentPreviewId) && confirmVal === 'YES' && !executing;
    el('btn-execute').disabled = !canRun;
    el('btn-shutdown').disabled = executing || shuttingDown;
  }

  function showServiceClosed() {
    currentPreviewId = null;
    folderCatalog = [];
    el('confirm-input').value = '';
    el('target').value = '';
    el('folder-filter').value = '';
    clearNode(el('folders-list'));
    clearNode(el('ciphers-body'));
    clearNode(el('folders-catalog-body'));
    show('folders-catalog-wrap', false);
    show('folder-filter', false);
    show('token-panel', false);
    show('app-body', false);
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
    if (!currentPreviewId || el('confirm-input').value !== 'YES' || executing) {
      return;
    }
    executing = true;
    var hard = currentHard;
    var previewId = currentPreviewId;
    updateExecuteButton();
    el('btn-execute').textContent = '正在删除...';
    el('btn-preview').disabled = true;
    setText('preview-msg', '正在分批执行删除，请勿关闭或重复提交页面...');

    try {
      var data = await apiFetch('/api/web/execute', 'POST', {
        previewId: previewId,
        confirmText: 'YES',
        hard: hard
      });
      var r = data.result || { ciphersDeleted: 0, foldersDeleted: 0, hard: hard };
      setText('exec-msg', '执行完成：已删除条目 ' + r.ciphersDeleted + ' 个，删除文件夹 ' + r.foldersDeleted + ' 个（' +
        (r.hard ? '彻底硬删除' : '软删除进回收站') + '）。请重新执行预览以刷新数据。');
      show('exec-card', true);
      resetPreview();
      setText('preview-msg', '上一次删除计划已执行并作废。如需继续操作请重新生成预览。');
    } catch (err) {
      var partial = '';
      if (err.result) {
        partial = '（失败前已完成：条目 ' + (err.result.ciphersDeleted || 0) + ' 个，文件夹 ' + (err.result.foldersDeleted || 0) + ' 个）';
      }
      setText('exec-msg', '执行中止或失败' + partial + '：' + err.message + '。请重新预览后再操作。');
      show('exec-card', true);
      resetPreview();
      setText('preview-msg', '本次预览票据已失效，请重新生成预览。');
    } finally {
      executing = false;
      el('btn-execute').textContent = '执行删除';
      el('btn-preview').disabled = false;
      updateExecuteButton();
    }
  }

  el('btn-shutdown').addEventListener('click', shutdownService);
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
  el('btn-execute').addEventListener('click', runExecute);
  el('btn-set-token').addEventListener('click', function () {
    var v = el('manual-token').value.trim();
    if (v) {
      sessionToken = v;
      el('manual-token').value = '';
      show('token-panel', false);
      loadStatus();
    }
  });

  if (sessionToken) {
    loadStatus();
  } else {
    show('token-panel', true);
    setText('status-msg', '请从终端访问 URL 的 #token= 参数提供会话令牌。');
  }
})();
