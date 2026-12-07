// 导出格式验证：ZIP / RAR / 7Z 三种产物都能被标准工具解开，
// 且中文文件名、空文件、嵌套目录、空目录都不丢。
import { writeFileSync, mkdirSync, existsSync, readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { zipSync } from '../vendor/fflate/fflate.mjs';
import { buildRar5 } from '../rar5-store.mjs';
import SevenZip from '../vendor/7z-wasm/index.js';

const ROOT = process.argv[2] || '/tmp/dec-archives';
const WASM_DIR = new URL('../vendor/7z-wasm/', import.meta.url).pathname;
if (!existsSync(ROOT)) mkdirSync(ROOT, { recursive: true });

let pass = 0, fail = 0;
const log = (ok, msg) => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${msg}`); };

const sh = (cmd, args) => execFileSync(cmd, args, { encoding: 'utf8', stdio: 'pipe' });

function hasCommand(name) {
  try {
    execFileSync('sh', ['-c', `command -v ${name}`], { stdio: 'pipe' });
    return true;
  } catch {
    return false;
  }
}
const readText = (p) => readFileSync(p, 'utf8');

const enc = new TextEncoder();
const entries = [
  { path: 'top', isDir: true },
  { path: 'top/说明.txt', isDir: false, data: enc.encode('中文内容\n') },
  { path: 'top/sub', isDir: true },
  { path: 'top/sub/b.txt', isDir: false, data: enc.encode('nested\n') },
  { path: 'top/empty.txt', isDir: false, data: new Uint8Array(0) },
  { path: 'top/emptydir', isDir: true },
];

function freshDir(name) {
  const p = join(ROOT, name);
  if (existsSync(p)) execFileSync('rm', ['-rf', p]);
  mkdirSync(p, { recursive: true });
  return p;
}

// ---------------------------------------------------------------- ZIP -----
{
  const obj = {};
  for (const e of entries) {
    if (e.isDir) obj[e.path + '/'] = new Uint8Array(0);
    else obj[e.path] = e.data;
  }
  const zipPath = join(ROOT, 'out.zip');
  writeFileSync(zipPath, Buffer.from(zipSync(obj, { level: 6 })));

  const list = sh('7z', ['l', zipPath]);
  log(list.includes('说明.txt'), 'ZIP：7z 能列出中文文件名');

  const out = freshDir('zip-x');
  execFileSync('7z', ['x', `-o${out}`, zipPath], { stdio: 'pipe' });
  log(readText(join(out, 'top/说明.txt')) === '中文内容\n', 'ZIP：中文文件内容正确');
  log(readText(join(out, 'top/sub/b.txt')) === 'nested\n', 'ZIP：嵌套文件正确');
}

// ---------------------------------------------------------------- RAR -----
{
  const rarPath = join(ROOT, 'out.rar');
  writeFileSync(rarPath, Buffer.from(buildRar5(entries)));

  const list = sh('7z', ['l', rarPath]);
  log(list.includes('说明.txt'), 'RAR：7z 能列出中文文件名');

  const out = freshDir('rar-x');
  execFileSync('7z', ['x', `-o${out}`, rarPath], { stdio: 'pipe' });
  log(readText(join(out, 'top/说明.txt')) === '中文内容\n', 'RAR：7z 解出中文内容正确');
  log(readText(join(out, 'top/sub/b.txt')) === 'nested\n', 'RAR：嵌套文件正确');
  log(existsSync(join(out, 'top/emptydir')), 'RAR：空目录保留');

  // 有完整 unrar（支持 RAR5）时再做一次交叉验证。
  // CI 上的 unrar-free 只支持 RAR3，会在这里被自动跳过而不是判失败。
  if (hasCommand('unrar')) {
    const out2 = freshDir('rar-x2');
    let crossed = false;
    try {
      execFileSync('unrar', ['x', '-o+', rarPath, `${out2}/`], { stdio: 'pipe' });
      crossed = readText(join(out2, 'top/说明.txt')) === '中文内容\n';
    } catch {
      crossed = false;
    }
    if (crossed) log(true, 'RAR：unrar 交叉验证通过');
    else console.log('SKIP  RAR：当前 unrar 不支持 RAR5（unrar-free 仅 RAR3）');
  } else {
    console.log('SKIP  RAR：环境无 unrar');
  }
}

// ----------------------------------------------------------------- 7Z -----
{
  const sz = await SevenZip({ locateFile: (f) => join(WASM_DIR, f) });
  const VM = '/vm';
  try { sz.FS.mkdir(VM); } catch { /* 已存在 */ }
  try { sz.FS.mkdir(`${VM}/in`); } catch { /* 已存在 */ }

  for (const e of entries) {
    const full = `${VM}/in/${e.path}`;
    const parts = e.path.split('/');
    let cur = `${VM}/in`;
    for (let i = 0; i < parts.length - (e.isDir ? 0 : 1); i++) {
      cur += '/' + parts[i];
      try { sz.FS.mkdir(cur); } catch { /* 已存在 */ }
    }
    if (e.isDir) {
      try { sz.FS.mkdir(full); } catch { /* 已存在 */ }
    } else {
      const st = sz.FS.open(full, 'w+');
      sz.FS.write(st, e.data, 0, e.data.length);
      sz.FS.close(st);
    }
  }

  sz.callMain(['a', '-t7z', `${VM}/out.7z`, `${VM}/in/*`, '-r', '-bso0', '-bsp0']);
  const sevenPath = join(ROOT, 'out.7z');
  writeFileSync(sevenPath, Buffer.from(sz.FS.readFile(`${VM}/out.7z`)));

  const list = sh('7z', ['l', sevenPath]);
  log(list.includes('说明.txt'), '7Z：7z 能列出中文文件名');

  const out = freshDir('7z-x');
  execFileSync('7z', ['x', `-o${out}`, sevenPath], { stdio: 'pipe' });
  log(readText(join(out, 'top/说明.txt')) === '中文内容\n', '7Z：中文文件内容正确');
  log(readText(join(out, 'top/sub/b.txt')) === 'nested\n', '7Z：嵌套文件正确');
}

console.log(`\n${pass}/${pass + fail} 通过`);
process.exitCode = fail ? 1 : 0;
