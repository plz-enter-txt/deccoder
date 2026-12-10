// ============================================================================
// dec-web.js — 网页界面逻辑
// 依赖：dec-core.js（.dec 格式）、rar5-store.mjs（RAR 写出）、fflate（ZIP）
// 说明：全流程在浏览器本地完成，文件不上传任何服务器。
// ============================================================================

import {
  readHeader, decryptBody, encryptBytes, DecErrorInfo, errorText,
  packArchive, unpackArchive, topLevelName,
} from './dec-core.js';
import { buildRar5 } from './rar5-store.mjs';
import { zipSync } from './vendor/fflate/fflate.mjs';

const $ = (id) => document.getElementById(id);

// ------------------------------------------------------------ 语言 --------
const I18N = {
  zh: {
    title: 'deccoder 网页版',
    subtitle: '在浏览器里完成 .dec 文件加解密，文件不离开你的设备',
    tabEncrypt: '加密', tabDecrypt: '解密', tabRead: '查看头部',
    dropText: '把文件或文件夹拖到这里', chooseFiles: '选择文件',
    chooseFolder: '选择文件夹', orText: '或',
    password: '密码', passwordHint: '留空表示不设密码',
    passwordConfirm: '确认密码', remarks: '备注',
    archiveFormat: '解密后打包为', cipher: '加密算法', start: '开始',
    working: '处理中…', done: '完成', failed: '失败',
    noInput: '请先选择文件', pwMismatch: '两次输入的密码不一致',
    chooseDecFiles: '选择 .dec 文件',
    needPw: '请输入密码', clear: '清空',
    results: '结果', downloadAll: '全部下载',
    notDecFile: '请选择 .dec 文件', alreadyDec: '已经是 .dec 文件',
    localOnly: '所有运算都在本机浏览器内完成',
    filesSelected: (n) => `已选 ${n} 项`,
    folderNote: '文件夹会打包成一个 .dec 归档',
    readHint: '输入密码（如文件需要）以查看头部信息',
    headerTitle: '加密头信息',
  },
  en: {
    title: 'deccoder web',
    subtitle: 'Encrypt and decrypt .dec files in your browser — nothing leaves your device',
    tabEncrypt: 'Encrypt', tabDecrypt: 'Decrypt', tabRead: 'Inspect header',
    dropText: 'Drop files or folders here', chooseFiles: 'Choose files',
    chooseFolder: 'Choose folder', orText: 'or',
    password: 'Password', passwordHint: 'Leave empty for no password',
    passwordConfirm: 'Confirm password', remarks: 'Remarks',
    archiveFormat: 'Pack decrypted folder as', cipher: 'Cipher', start: 'Start',
    working: 'Working…', done: 'Done', failed: 'Failed',
    noInput: 'Pick some files first', pwMismatch: 'Passwords do not match',
    chooseDecFiles: 'Choose .dec files',
    needPw: 'Password required', clear: 'Clear',
    results: 'Results', downloadAll: 'Download all',
    notDecFile: 'Please select .dec files', alreadyDec: 'Already a .dec file',
    localOnly: 'Everything runs locally in your browser',
    filesSelected: (n) => `${n} item(s) selected`,
    folderNote: 'A folder is packed into a single .dec archive',
    readHint: 'Enter the password (if required) to read the header',
    headerTitle: 'Encryption header',
  },
};

let lang = (navigator.language || 'en').toLowerCase().startsWith('zh') ? 'zh' : 'en';
const t = (k) => I18N[lang][k];

// ------------------------------------------------------------ 状态 --------
const state = {
  tab: 'encrypt',
  picked: [],          // 加密用：{ file, path }
  decFiles: [],        // 解密用：File[]
  format: 'zip',
  cipher: 'chacha20',
  busy: false,
};

// ------------------------------------------------------- 通用小工具 --------
function humanSize(n) {
  const u = ['B', 'KB', 'MB', 'GB'];
  let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
}

function downloadBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

function setStatus(msg, kind = 'info') {
  const el = $('status');
  el.textContent = msg;
  el.className = `status ${kind}`;
  el.hidden = !msg;
}

function nextFrame() {
  return new Promise((r) => requestAnimationFrame(() => r()));
}

// 相对路径：webkitRelativePath 或文件名
function relPath(file) {
  return file.webkitRelativePath || file.name;
}

// 读取 File 为 Uint8Array
async function readFile(file) {
  const buf = await file.arrayBuffer();
  return new Uint8Array(buf);
}

// ------------------------------------------------------------- 渲染 --------
function render() {
  document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
  $('title').textContent = t('title');
  $('subtitle').textContent = t('subtitle');
  $('tab-encrypt').textContent = t('tabEncrypt');
  $('tab-decrypt').textContent = t('tabDecrypt');
  $('tab-read').textContent = t('tabRead');
  $('drop-text').textContent = t('dropText');
  $('lbl-password').textContent = t('password');
  $('lbl-password-confirm').textContent = t('passwordConfirm');
  $('lbl-password-dec').textContent = t('password');
  $('lbl-password-read').textContent = t('password');
  $('lbl-remarks').textContent = t('remarks');
  $('lbl-format').textContent = t('archiveFormat');
  $('lbl-cipher').textContent = t('cipher');
  $('btn-start').textContent = t('start');
  $('local-note').textContent = t('localOnly');
  $('read-hint').textContent = t('readHint');
  $('folder-note').textContent = t('folderNote');
  $('pw-enc').placeholder = t('passwordHint');

  // 按钮随标签页变化：加密可选文件/文件夹，解密只能选 .dec
  const isEncrypt = state.tab === 'encrypt';
  $('btn-files').textContent = isEncrypt ? t('chooseFiles') : t('chooseDecFiles');
  $('btn-folder').hidden = !isEncrypt;

  document.querySelectorAll('.tab').forEach((el) => {
    el.classList.toggle('active', el.dataset.tab === state.tab);
  });
  document.querySelectorAll('.pane').forEach((el) => {
    el.hidden = el.dataset.pane !== state.tab;
  });

  // 加密页：密码确认栏在有密码时显示
  const hasPw = $('pw-enc').value.length > 0;
  $('confirm-row').hidden = !hasPw;

  // 选择情况
  const picked = isEncrypt ? state.picked : state.decFiles;
  $('picked').innerHTML = picked.length
    ? `<div class="picked-head">${t('filesSelected')(picked.length)}</div>` +
      `<ul class="filelist">${picked.slice(0, 50).map((p) => {
        const name = p.file ? relPath(p.file) : p.name;
        const size = p.file ? p.file.size : p.size;
        return `<li><span class="fname">${escapeHtml(name)}</span><span class="fsize">${humanSize(size)}</span></li>`;
      }).join('')}${picked.length > 50 ? '<li class="more">…</li>' : ''}</ul>`
    : '';
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// ---------------------------------------------------------- 选择输入 --------
function resetInputs() {
  state.picked = [];
  state.decFiles = [];
  $('file-input').value = '';
  $('dir-input').value = '';
  $('dec-input').value = '';
  $('results').innerHTML = '';
  setStatus('');
}

async function pickEncryptFiles(fileList) {
  state.picked = Array.from(fileList).map((f) => ({ file: f, path: relPath(f) }));
  state.tab = 'encrypt';
  render();
}

async function pickDecryptFiles(fileList) {
  state.decFiles = Array.from(fileList).filter((f) => f.name.toLowerCase().endsWith('.dec'));
  state.tab = 'decrypt';
  if (state.decFiles.length === 0 && fileList.length) {
    setStatus(t('notDecFile'), 'error');
  }
  render();
}

// ------------------------------------------------------------- 加密 --------
async function doEncrypt() {
  if (!state.picked.length) return setStatus(t('noInput'), 'error');

  const password = $('pw-enc').value;
  const confirm = $('pw-confirm').value;
  if (password && password !== confirm) return setStatus(t('pwMismatch'), 'error');
  const remarks = $('remarks').value;

  state.busy = true;
  $('btn-start').disabled = true;

  // 判断是单个文件还是文件夹/多文件
  const isFolder = state.picked.some((p) => p.file.webkitRelativePath);
  const single = state.picked.length === 1 && !isFolder;

  try {
    if (single) {
      const { file } = state.picked[0];
      setStatus(`${t('working')} ${file.name}`, 'info');
      await nextFrame();
      const plain = await readFile(file);
      const enc = encryptBytes(plain, {
        password, remarks, cipher: state.cipher,
        originalName: file.name,
        originalMtime: new Date(file.lastModified).toISOString().replace(/\.\d{3}Z$/, 'Z'),
      });
      addResult(`${file.name}.dec`, new Blob([enc], { type: 'application/octet-stream' }));
      setStatus(`${t('done')}: ${file.name}.dec`, 'ok');
    } else {
      // 文件夹（或多文件）：按 C++ 版规则打 TLV 归档后再加密。
      // 关键：C++ 的归档路径是「相对于被加密目录内部」的（fs::relative(p, srcDir)），
      // 解包时由 original_name 再套一层目录名。这里必须去掉顶层目录名，否则会多出一层。
      setStatus(`${t('working')} (${state.picked.length})`, 'info');
      await nextFrame();

      const archiveName = isFolder
        ? (state.picked[0].file.webkitRelativePath.split('/')[0] || 'archive')
        : 'archive';
      const prefix = isFolder ? `${archiveName}/` : '';

      const entries = [];
      const seenDirs = new Set();

      for (const p of state.picked) {
        const fullPath = p.path.replace(/\\/g, '/');
        const rel = prefix && fullPath.startsWith(prefix)
          ? fullPath.slice(prefix.length)
          : fullPath;
        if (!rel) continue;

        // 补齐父目录条目，与 C++ 逐级写入目录项的行为一致
        const parts = rel.split('/');
        for (let i = 1; i < parts.length; i++) {
          const dir = parts.slice(0, i).join('/');
          if (!seenDirs.has(dir)) {
            seenDirs.add(dir);
            entries.push({ path: dir, isDir: true, data: new Uint8Array(0) });
          }
        }

        const data = await readFile(p.file);
        entries.push({ path: rel, isDir: false, data, mtime: p.file.lastModified });
      }

      // 按路径排序，保证目录项在子项之前、结果稳定
      entries.sort((a, b) => (a.path === b.path ? 0 : a.path < b.path ? -1 : 1));

      const packed = packArchive(entries);
      const enc = encryptBytes(packed, {
        password, remarks, cipher: state.cipher,
        originalName: `${archiveName}.tmp`,
        isArchive: true,
      });
      addResult(`${archiveName}.dec`, new Blob([enc], { type: 'application/octet-stream' }));
      setStatus(`${t('done')}: ${archiveName}.dec`, 'ok');
    }
  } catch (e) {
    setStatus(`${t('failed')}: ${e.message}`, 'error');
  } finally {
    state.busy = false;
    $('btn-start').disabled = false;
  }
}

// ------------------------------------------------------------- 解密 --------
async function doDecrypt() {
  if (!state.decFiles.length) return setStatus(t('noInput'), 'error');
  const password = $('pw-dec').value;

  state.busy = true;
  $('btn-start').disabled = true;

  for (const file of state.decFiles) {
    try {
      setStatus(`${t('working')} ${file.name}`, 'info');
      await nextFrame();
      const raw = await readFile(file);
      const header = readHeader(raw, password);
      const plain = decryptBody(raw, header);

      if (header.json.is_archive) {
        const entries = unpackArchive(plain);
        const base = (header.json.original_name || file.name).replace(/\.tmp$/, '');
        const outName = `${base}.${state.format}`;
        const blob = await repack(entries, state.format);
        addResult(outName, blob, `${entries.filter((e) => !e.isDir).length} files`);
      } else {
        const outName = header.json.original_name || file.name.replace(/\.dec$/, '');
        addResult(outName, new Blob([plain], { type: 'application/octet-stream' }), humanSize(plain.length));
      }
      setStatus(`${t('done')}: ${file.name}`, 'ok');
    } catch (e) {
      const msg = e instanceof DecErrorInfo ? errorText(e.code, lang) : e.message;
      setStatus(`${file.name}: ${t('failed')} — ${msg}`, 'error');
    }
  }

  state.busy = false;
  $('btn-start').disabled = false;
}

// 用选定格式重新打包归档条目
async function repack(entries, format) {
  if (format === 'zip') {
    const obj = {};
    for (const e of entries) {
      if (e.isDir) obj[e.path.replace(/\/$/, '') + '/'] = new Uint8Array(0);
      else obj[e.path] = e.data;
    }
    const zipped = zipSync(obj, { level: 6 });
    return new Blob([zipped], { type: 'application/zip' });
  }

  if (format === 'rar') {
    const rarEntries = entries.map((e) => ({
      path: e.path, isDir: e.isDir, data: e.data, mtime: Date.now(),
    }));
    const built = buildRar5(rarEntries);
    return new Blob([built], { type: 'application/vnd.rar' });
  }

  if (format === '7z') {
    const sevenZip = await load7z();
    const VM = '/vm';
    // 每次重建虚拟机目录，避免上一轮残留
    const rmrf = (p) => {
      try {
        for (const name of VM.FS.readdir(p)) {
          if (name === '.' || name === '..') continue;
          const full = `${p}/${name}`;
          if (VM.FS.isDir(VM.FS.stat(full).mode)) { rmrf(full); VM.FS.rmdir(full); }
          else VM.FS.unlink(full);
        }
      } catch { /* 目录不存在 */ }
    };
    rmrf(VM);
    VM.FS.mkdir(VM);
    VM.FS.mkdir(`${VM}/in`);

    const enc7z = new TextEncoder();
    for (const e of entries) {
      const full = `${VM}/in/${e.path}`;
      const parts = e.path.split('/');
      let cur = `${VM}/in`;
      for (let i = 0; i < parts.length - (e.isDir ? 0 : 1); i++) {
        cur += '/' + parts[i];
        try { VM.FS.mkdir(cur); } catch { /* 已存在 */ }
      }
      if (e.isDir) {
        try { VM.FS.mkdir(full); } catch { /* 已存在 */ }
      } else {
        const st = VM.FS.open(full, 'w+');
        VM.FS.write(st, e.data, 0, e.data.length);
        VM.FS.close(st);
      }
    }
    void enc7z;

    VM.callMain(['a', '-t7z', `${VM}/out.7z`, `${VM}/in/*`, '-r', '-bso0', '-bsp0']);
    const out = VM.FS.readFile(`${VM}/out.7z`);
    return new Blob([out], { type: 'application/x-7z-compressed' });
  }

  throw new Error(`unknown format ${format}`);
}

// 7z-wasm 单例：wasm 约 1.6 MB，按需加载
let sevenZipPromise = null;
function load7z() {
  if (!sevenZipPromise) {
    sevenZipPromise = (async () => {
      const mod = await import('./vendor/7z-wasm/index.js');
      return mod.default({ locateFile: (f) => `./vendor/7z-wasm/${f}` });
    })();
  }
  return sevenZipPromise;
}

// ------------------------------------------------------------- 读头 --------
async function doRead() {
  if (!state.decFiles.length) return setStatus(t('noInput'), 'error');
  const password = $('pw-read').value;
  const file = state.decFiles[0];
  try {
    setStatus(`${t('working')} ${file.name}`, 'info');
    await nextFrame();
    const raw = await readFile(file);
    const header = readHeader(raw, password);
    const j = header.json;
    const rows = [
      ['format', j.format],
      ['original_name', j.original_name],
      ['original_size', j.original_size],
      ['remarks', j.remarks],
      ['source_ip', j.source_ip],
      ['encrypted_at', j.encrypted_at],
      ['modified_at', j.modified_at],
      ['is_archive', j.is_archive ? '1' : '0'],
      ['compressed', j.compression || '0'],
      ['cipher', j.cipher],
      ['kdf', j.kdf],
      ['kdf_iterations', header.iterations],
      ['has_password', header.hasPassword ? '1' : '0'],
    ];
    $('results').innerHTML = `<h3>${t('headerTitle')}</h3><table class="kv">${
      rows.map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td>${escapeHtml(String(v ?? ''))}</td></tr>`).join('')
    }</table>`;
    setStatus(`${t('done')}: ${file.name}`, 'ok');
  } catch (e) {
    const msg = e instanceof DecErrorInfo ? errorText(e.code, lang) : e.message;
    setStatus(`${t('failed')} — ${msg}`, 'error');
  }
}

// ----------------------------------------------------------- 结果列表 ------
const resultItems = [];
function addResult(name, blob, note = '') {
  resultItems.push({ name, blob });
  const li = document.createElement('div');
  li.className = 'result';
  const size = blob ? humanSize(blob.size) : '';
  li.innerHTML = `<span class="rname">${escapeHtml(name)}</span>
    <span class="rnote">${escapeHtml(note || size)}</span>
    <button class="dl">↓</button>`;
  li.querySelector('.dl').addEventListener('click', () => downloadBlob(blob, name));
  $('results').appendChild(li);
}

// ------------------------------------------------------------- 启动 --------
function wire() {
  document.querySelectorAll('.tab').forEach((el) => {
    el.addEventListener('click', () => {
      state.tab = el.dataset.tab;
      resetInputs();
      render();
    });
  });

  $('btn-files').addEventListener('click', () => {
    if (state.tab === 'encrypt') $('file-input').click();
    else $('dec-input').click();
  });
  $('btn-folder').addEventListener('click', () => $('dir-input').click());
  $('file-input').addEventListener('change', (e) => pickEncryptFiles(e.target.files));
  $('dir-input').addEventListener('change', (e) => pickEncryptFiles(e.target.files));
  $('dec-input').addEventListener('change', (e) => pickDecryptFiles(e.target.files));

  $('pw-enc').addEventListener('input', render);
  $('btn-start').addEventListener('click', () => {
    if (state.tab === 'encrypt') doEncrypt();
    else if (state.tab === 'decrypt') doDecrypt();
    else doRead();
  });

  document.querySelectorAll('input[name="fmt"]').forEach((r) => {
    r.addEventListener('change', () => { state.format = r.value; });
  });

  document.querySelectorAll('input[name="cipher"]').forEach((r) => {
    r.addEventListener('change', () => { state.cipher = r.value; });
  });

  // 拖放
  const drop = $('dropzone');
  ['dragenter', 'dragover'].forEach((ev) => drop.addEventListener(ev, (e) => {
    e.preventDefault(); drop.classList.add('over');
  }));
  ['dragleave', 'drop'].forEach((ev) => drop.addEventListener(ev, (e) => {
    e.preventDefault(); drop.classList.remove('over');
  }));
  drop.addEventListener('drop', async (e) => {
    const items = Array.from(e.dataTransfer.items || []);
    const files = [];
    const walk = async (entry, prefix) => {
      if (entry.isFile) {
        const f = await new Promise((res, rej) => entry.file(res, rej));
        Object.defineProperty(f, 'webkitRelativePath', { value: prefix + f.name, configurable: true });
        files.push(f);
      } else if (entry.isDirectory) {
        const reader = entry.createReader();
        const readAll = () => new Promise((res) => {
          const acc = [];
          const step = () => reader.readEntries((batch) => {
            if (!batch.length) return res(acc);
            acc.push(...batch); step();
          }, () => res(acc));
          step();
        });
        for (const child of await readAll()) {
          await walk(child, prefix + entry.name + '/');
        }
      }
    };
    for (const it of items) {
      const entry = it.webkitGetAsEntry && it.webkitGetAsEntry();
      if (entry) await walk(entry, '');
    }
    const dropped = files.length ? files : Array.from(e.dataTransfer.files || []);
    if (!dropped.length) return;
    if (state.tab === 'encrypt') await pickEncryptFiles(dropped);
    else await pickDecryptFiles(dropped);
  });
}

render();
wire();
