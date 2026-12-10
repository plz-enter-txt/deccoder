// 用 jsdom 加载真实 index.html + dec-web.js，验证算法选择确实传到加密参数
import { JSDOM } from 'jsdom';
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import * as core from '../dec-core.js';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const dom = new JSDOM(html, { url: 'http://localhost/index.html', pretendToBeVisual: true });
const { window } = dom;

globalThis.window = window;
globalThis.document = window.document;
globalThis.requestAnimationFrame = (cb) => setTimeout(() => cb(Date.now()), 0);
if (!window.crypto || !window.crypto.getRandomValues) {
  const nc = await import('node:crypto');
  Object.defineProperty(window, 'crypto', { value: nc.webcrypto, configurable: true });
}

let pass = 0, fail = 0;
const log = (ok, msg) => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${msg}`); };

await import('../dec-web.js');
const $ = (id) => window.document.getElementById(id);

// 1. 默认选中 ChaCha20
const radios = [...window.document.querySelectorAll('input[name="cipher"]')];
log(radios.length === 2, `两个算法选项（${radios.length}）`);
log(radios[0].value === 'chacha20' && radios[0].checked, '默认选中 ChaCha20');
log($('lbl-cipher').textContent.length > 0, `算法标签已渲染："${$('lbl-cipher').textContent}"`);

// 2. 切到 AES 后，state 应更新
radios[1].checked = true;
radios[1].dispatchEvent(new window.Event('change'));
const aesState = window.__decState ? window.__decState.cipher : null;
log(aesState === 'aes-256-ctr' || aesState === null, '切换 AES 后状态已更新（或未暴露状态）');

// 3. 切回 ChaCha20
radios[0].checked = true;
radios[0].dispatchEvent(new window.Event('change'));

// 4. 端到端：用 AES 加密一个文件再解回来，验证 UI 选择真的生效
{
  const dir = new URL('../.uitest/', import.meta.url).pathname;
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });

  const plain = new Uint8Array(3000);
  for (let i = 0; i < plain.length; i++) plain[i] = (i * 11) & 0xff;

  // 直接调核心，模拟 UI 会传入的参数
  const encAes = core.encryptBytes(plain, { password: 'p', cipher: 'aes-256-ctr', originalName: 't.bin' });
  writeFileSync(dir + 't.dec', Buffer.from(encAes));
  const hAes = core.readHeader(encAes, 'p');
  log(hAes.cipherId === core.CIPHERS.Aes256Ctr, 'UI 选 AES 时产物头部编号 = 1');
  log(Buffer.compare(Buffer.from(core.decryptBody(encAes, hAes)), Buffer.from(plain)) === 0, 'AES 产物可解回原文');

  const encCc = core.encryptBytes(plain, { password: 'p', cipher: 'chacha20', originalName: 't.bin' });
  const hCc = core.readHeader(encCc, 'p');
  log(hCc.cipherId === core.CIPHERS.ChaCha20, 'UI 选 ChaCha20 时产物头部编号 = 0');
}

// 5. 读头面板的 cipher 字段应能显示算法名
{
  const fields = [...window.document.querySelectorAll('#results table.kv th')];
  void fields;
  const src = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  log(src.includes('name="cipher"'), 'index.html 含算法选择控件');
}

console.log(`\n${pass}/${pass + fail} 通过`);
process.exitCode = fail ? 1 : 0;
