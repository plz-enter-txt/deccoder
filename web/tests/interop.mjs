// 互通测试：C++ 与浏览器端双向加解密（需要 ../build/deccoder）
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { readHeader, decryptBody, encryptBytes, unpackArchive, sha256, randomBytes } from '../dec-core.js';

// 二进制路径按调用者的当前工作目录解析，本地与 CI 都能work
const BIN = resolve(process.argv[2] || '../build/deccoder');
if (!existsSync(BIN)) {
  console.error(`找不到 C++ 参考二进制: ${BIN}`);
  process.exit(1);
}
const W = process.argv[3] || '/tmp/dec-interop';
if (!existsSync(W)) mkdirSync(W, { recursive: true });

let pass = 0, fail = 0;
const log = (ok, msg) => { ok ? pass++ : fail++; console.log(`${ok ? 'PASS' : 'FAIL'}  ${msg}`); };
const sh = (args) => execFileSync(BIN, args, { encoding: 'utf8' });

for (const s of ['', 'abc', 'x'.repeat(1000)]) {
  const mine = Buffer.from(sha256(new TextEncoder().encode(s))).toString('hex');
  const ref = createHash('sha256').update(s).digest('hex');
  log(mine === ref, `SHA-256("${s.slice(0, 8)}") 与 node:crypto 一致`);
}

{
  const src = `${W}/plain.bin`;
  const data = Buffer.alloc(200000);
  for (let i = 0; i < data.length; i++) data[i] = (i * 31 + 7) & 0xff;
  writeFileSync(src, data);
  sh(['-E', src, 'p@ss中文', '互通测试', '-f']);
  const dec = readFileSync(`${src}.dec`);
  const h = readHeader(dec, 'p@ss中文');
  const plain = decryptBody(dec, h);
  log(Buffer.compare(Buffer.from(plain), data) === 0, 'C++ 加密 → 网页端解密，200KB 字节一致');
  log(h.json.remarks === '互通测试', '头部 remarks 正确');
}

{
  const plain = new Uint8Array(150000);
  for (let i = 0; i < plain.length; i++) plain[i] = (i * 97 + 13) & 0xff;
  const enc = encryptBytes(plain, { password: '网页密码', remarks: '来自浏览器', originalName: 'from-web.bin' });
  writeFileSync(`${W}/from-web.bin.dec`, Buffer.from(enc));
  sh(['-D', `${W}/from-web.bin.dec`, '网页密码', '-o', `${W}/restored.bin`, '-f']);
  log(Buffer.compare(readFileSync(`${W}/restored.bin`), Buffer.from(plain)) === 0, '网页端加密 → C++ 解密，150KB 字节一致');
  log(sh(['-R', `${W}/from-web.bin.dec`, '网页密码']).includes('来自浏览器'), 'C++ -R 读出网页端备注');
}

{
  const enc = encryptBytes(new TextEncoder().encode('hello dec'), { originalName: 'nopw.txt' });
  writeFileSync(`${W}/nopw.txt.dec`, Buffer.from(enc));
  sh(['-D', `${W}/nopw.txt.dec`, '-o', `${W}/nopw-out.txt`, '-f']);
  log(readFileSync(`${W}/nopw-out.txt`, 'utf8') === 'hello dec', '无密码：网页端加密 → C++ 解密');
}

{
  mkdirSync(`${W}/fromcpp/sub`, { recursive: true });
  writeFileSync(`${W}/fromcpp/x.txt`, 'xx');
  writeFileSync(`${W}/fromcpp/sub/y.txt`, 'yy');
  sh(['-E', `${W}/fromcpp`, 'pw', '来自C++', '-f']);
  const h = readHeader(readFileSync(`${W}/fromcpp.dec`), 'pw');
  log(h.json.is_archive === 1, 'C++ 归档被识别为归档');
  const map = Object.fromEntries(
    unpackArchive(decryptBody(readFileSync(`${W}/fromcpp.dec`), h))
      .filter((e) => !e.isDir).map((e) => [e.path, new TextDecoder().decode(e.data)]),
  );
  log(map['x.txt'] === 'xx' && map['sub/y.txt'] === 'yy', 'C++ 归档在网页端正确解开');
}

{
  sh(['-E', `${W}/plain.bin`, 'pw', 'tamper', '-f']);
  const buf = Buffer.from(readFileSync(`${W}/plain.bin.dec`));
  buf[buf.length - 40] ^= 0xff;
  let code = null;
  try { decryptBody(buf, readHeader(buf, 'pw')); } catch (e) { code = e.code; }
  log(code === 'IntegrityFailed', '篡改一字节 → MAC 校验拒绝');
}

{
  sh(['-E', `${W}/plain.bin`, 'rightpw', 'x', '-f']);
  let code = null;
  try { readHeader(readFileSync(`${W}/plain.bin.dec`), 'wrongpw'); } catch (e) { code = e.code; }
  log(code === 'WrongPassword', '错密码 → 正确报错');
}

// ---- 7. AES-256-CTR 互通（C++ <-> 网页）----
{
  const src = `${W}/aes.bin`;
  const data = Buffer.alloc(400000);
  for (let i = 0; i < data.length; i++) data[i] = (i * 23 + 9) & 0xff;
  writeFileSync(src, data);

  // C++ 用 AES 加密
  sh(['-E', src, 'aespw', 'aes-test', '-c', 'aes-256-ctr', '-f']);
  const dec = readFileSync(`${src}.dec`);
  const h = readHeader(dec, 'aespw');
  log(h.cipherId === 1, 'C++ AES 文件：网页端识别出 aes-256-ctr');
  const plain = decryptBody(dec, h);
  log(Buffer.compare(Buffer.from(plain), data) === 0, 'C++ AES → 网页端解密，400KB 一致');

  // 网页端用 AES 加密
  const enc = encryptBytes(new Uint8Array(data), {
    password: 'webpw2', remarks: 'web-aes', originalName: 'web-aes.bin', cipher: 'aes-256-ctr',
  });
  writeFileSync(`${W}/web-aes.dec`, Buffer.from(enc));
  sh(['-D', `${W}/web-aes.dec`, 'webpw2', '-o', `${W}/web-aes-out.bin`, '-f']);
  log(Buffer.compare(readFileSync(`${W}/web-aes-out.bin`), data) === 0,
      '网页端 AES → C++ 解密，400KB 一致');

  // 旧文件（pre[7]=0）仍按 ChaCha20 处理
  sh(['-E', src, 'oldpw', 'old', '-f']);
  const oldBuf = readFileSync(`${src}.dec`);
  log(oldBuf[7] === 0, '默认算法写入 pre[7] = 0（旧文件兼容）');
  const oh = readHeader(oldBuf, 'oldpw');
  log(oh.cipherId === 0, '旧文件被识别为 ChaCha20');
  log(Buffer.compare(Buffer.from(decryptBody(oldBuf, oh)), data) === 0, '旧文件解密一致');
}

// ---- 8. 压缩互通 ----
{
  // 造一个高度可压缩的文本文件
  const lines = [];
  for (let i = 0; i < 5000; i++) lines.push(`line ${i}: the quick brown fox jumps over the lazy dog`);
  const text = lines.join('\n') + '\n';
  const data = Buffer.from(text, 'utf8');
  const src = `${W}/compressible.txt`;
  writeFileSync(src, data);

  sh(['-E', src, 'zpw', 'ztest', '--compress', '-f']);
  const dec = readFileSync(`${src}.dec`);
  const noComp = dec.length;

  // 与不压缩对比
  sh(['-E', src, 'zpw', 'ztest', '-o', `${W}/plain.dec`, '-f']);
  const plainSize = readFileSync(`${W}/plain.dec`).length;

  log(noComp < plainSize, `--compress 确实缩小体积（${plainSize} -> ${noComp}）`);

  const h = readHeader(dec, 'zpw');
  log(h.compressed === true, '网页端读到压缩标记');
  const out = decryptBody(dec, h);
  log(Buffer.compare(Buffer.from(out), data) === 0, 'C++ 压缩 → 网页端解开，内容一致');

  // 不可压缩数据应自动回退为不压缩
  const rnd = `${W}/random.bin`;
  // 必须用真正的随机数据：线性同余生成的字节流其实高度可压缩，
  // 拿它测"不可压缩"会得到假失败。
  const rbuf = randomBytes(200000);
  writeFileSync(rnd, rbuf);
  sh(['-E', rnd, 'zpw', 'z', '--compress', '-f']);
  const rh = readHeader(readFileSync(`${rnd}.dec`), 'zpw');
  log(rh.compressed === false, '不可压缩数据自动放弃压缩');
  log(Buffer.compare(Buffer.from(decryptBody(readFileSync(`${rnd}.dec`), rh)), rbuf) === 0,
      '随机数据往返一致');
}

console.log(`\n${pass}/${pass + fail} 通过`);
process.exitCode = fail ? 1 : 0;
