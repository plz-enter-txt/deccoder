// ============================================================================
// dec-core.js — deccoder 的浏览器端实现（与 C++ 版逐字节兼容）
// 契约基准：src/crypto.cpp、src/decfile.cpp、src/json.cpp
//   域分离标签 : "DECF-BODY-KEY" / "DECF-MAC-KEY"
//   KDF        : k=SHA256(pwd||salt); i=1..it-1: k=SHA256(k||salt||LE32(i))
//   ChaCha20   : 20 轮，counter 从 1 开始，状态字 12 为 32 位计数器
//   认证       : HMAC-SHA256(pre16 || headerBlock || 正文密文) 附在文件尾
// ============================================================================

export const FORMAT_VERSION = 2;
export const MAC_LEN = 32;
export const SALT_LEN = 16;
export const DEFAULT_ITERATIONS = 100000;

export const FLAG_HEADER_ENCRYPTED = 0x01;
export const FLAG_HAS_PASSWORD = 0x02;
export const FLAG_COMPRESSED = 0x04;

export const DecError = {
  Ok: 'Ok',
  NotDecFile: 'NotDecFile',
  VersionTooNew: 'VersionTooNew',
  NeedPassword: 'NeedPassword',
  WrongPassword: 'WrongPassword',
  BadHeader: 'BadHeader',
  IoError: 'IoError',
  IntegrityFailed: 'IntegrityFailed',
  UnknownCipher: 'UnknownCipher',
};

export class DecErrorInfo extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const TEXT = {
  zh: {
    NotDecFile: '这不是一个DEC加密文件',
    VersionTooNew: 'dec版本大于当前decoder版本：此版本不支持这个Dec文件',
    NeedPassword: '此文件需要密码',
    WrongPassword: '密码错误',
    BadHeader: 'DEC 文件头已损坏',
    IoError: '文件读写错误',
    IntegrityFailed: '文件已被篡改或损坏 (MAC 校验失败)',
    UnknownCipher: '文件使用的加密算法不被当前版本支持，请升级 deccoder',
  },
  en: {
    NotDecFile: 'This is not a DEC encrypted file',
    VersionTooNew: 'The .dec version is newer than this deccoder; this version cannot open it',
    NeedPassword: 'This file requires a password',
    WrongPassword: 'Wrong password',
    BadHeader: 'The DEC header is corrupted',
    IoError: 'File I/O error',
    IntegrityFailed: 'File has been tampered with or is corrupted (MAC verification failed)',
    UnknownCipher: 'The file uses an encryption algorithm this version does not support; please upgrade deccoder',
  },
};

export function errorText(code, lang = 'zh') {
  return (TEXT[lang] || TEXT.zh)[code] || String(code);
}

export function fail(code, lang = 'zh') {
  throw new DecErrorInfo(code, errorText(code, lang));
}

// ---------------------------------------------------------------- SHA-256 ---
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const rotr = (x, n) => (x >>> n) | (x << (32 - n));

export class Sha256 {
  constructor() {
    this.h = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    this.buf = new Uint8Array(64);
    this.bufLen = 0;
    this.total = 0; // 字节数，用 number（< 2^53 够用）
    this.w = new Uint32Array(64);
  }

  _block(p, off) {
    const w = this.w;
    const h = this.h;
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = (p[j] << 24) | (p[j + 1] << 16) | (p[j + 2] << 8) | p[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3);
      const s1 = rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h[0], b = h[1], c = h[2], d = h[3];
    let e = h[4], f = h[5], g = h[6], k = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (k + S1 + ch + K256[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      k = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + k) >>> 0;
  }

  update(data) {
    const p = data instanceof Uint8Array ? data : new Uint8Array(data);
    let len = p.length;
    let off = 0;
    this.total += len;
    while (len > 0) {
      const take = Math.min(64 - this.bufLen, len);
      this.buf.set(p.subarray(off, off + take), this.bufLen);
      this.bufLen += take; off += take; len -= take;
      if (this.bufLen === 64) { this._block(this.buf, 0); this.bufLen = 0; }
    }
    return this;
  }

  digest() {
    const bits = this.total * 8;
    // 0x80 之后补零到 56 字节（不足则跨块），再接 8 字节大端位长
    const padLen = this.bufLen < 56 ? 56 - this.bufLen : 120 - this.bufLen;
    const pad = new Uint8Array(padLen);
    pad[0] = 0x80;
    const totalSaved = this.total;
    this.update(pad);
    const lenBytes = new Uint8Array(8);
    const hi = Math.floor(bits / 0x100000000);
    const lo = bits >>> 0;
    lenBytes[0] = (hi >>> 24) & 255; lenBytes[1] = (hi >>> 16) & 255;
    lenBytes[2] = (hi >>> 8) & 255; lenBytes[3] = hi & 255;
    lenBytes[4] = (lo >>> 24) & 255; lenBytes[5] = (lo >>> 16) & 255;
    lenBytes[6] = (lo >>> 8) & 255; lenBytes[7] = lo & 255;
    this.update(lenBytes);
    this.total = totalSaved;
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      out[i * 4] = (this.h[i] >>> 24) & 255;
      out[i * 4 + 1] = (this.h[i] >>> 16) & 255;
      out[i * 4 + 2] = (this.h[i] >>> 8) & 255;
      out[i * 4 + 3] = this.h[i] & 255;
    }
    return out;
  }
}

export function sha256(data) {
  return new Sha256().update(data).digest();
}

// --------------------------------------------------------------- ChaCha20 ---
const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;

export class ChaCha20 {
  constructor(key, nonce, counter = 1) {
    this.state = new Uint32Array(16);
    this.state[0] = 0x61707865; this.state[1] = 0x3320646e;
    this.state[2] = 0x79622d32; this.state[3] = 0x6b206574;
    for (let i = 0; i < 8; i++) {
      const j = i * 4;
      this.state[4 + i] = (key[j] | (key[j + 1] << 8) | (key[j + 2] << 16) | (key[j + 3] << 24)) >>> 0;
    }
    this.state[12] = counter >>> 0;
    for (let i = 0; i < 3; i++) {
      const j = i * 4;
      this.state[13 + i] = (nonce[j] | (nonce[j + 1] << 8) | (nonce[j + 2] << 16) | (nonce[j + 3] << 24)) >>> 0;
    }
    this.keystream = new Uint8Array(64);
    this.pos = 64;
    this.block_ = new Uint32Array(16);
    this.work_ = new Uint32Array(16);
  }

  _refill() {
    const s = this.state, x = this.work_;
    x.set(s);
    for (let i = 0; i < 10; i++) {
      // 列
      x[0] = (x[0] + x[4]) >>> 0; x[12] ^= x[0]; x[12] = rotl(x[12], 16);
      x[8] = (x[8] + x[12]) >>> 0; x[4] ^= x[8]; x[4] = rotl(x[4], 12);
      x[0] = (x[0] + x[4]) >>> 0; x[12] ^= x[0]; x[12] = rotl(x[12], 8);
      x[8] = (x[8] + x[12]) >>> 0; x[4] ^= x[8]; x[4] = rotl(x[4], 7);

      x[1] = (x[1] + x[5]) >>> 0; x[13] ^= x[1]; x[13] = rotl(x[13], 16);
      x[9] = (x[9] + x[13]) >>> 0; x[5] ^= x[9]; x[5] = rotl(x[5], 12);
      x[1] = (x[1] + x[5]) >>> 0; x[13] ^= x[1]; x[13] = rotl(x[13], 8);
      x[9] = (x[9] + x[13]) >>> 0; x[5] ^= x[9]; x[5] = rotl(x[5], 7);

      x[2] = (x[2] + x[6]) >>> 0; x[14] ^= x[2]; x[14] = rotl(x[14], 16);
      x[10] = (x[10] + x[14]) >>> 0; x[6] ^= x[10]; x[6] = rotl(x[6], 12);
      x[2] = (x[2] + x[6]) >>> 0; x[14] ^= x[2]; x[14] = rotl(x[14], 8);
      x[10] = (x[10] + x[14]) >>> 0; x[6] ^= x[10]; x[6] = rotl(x[6], 7);

      x[3] = (x[3] + x[7]) >>> 0; x[15] ^= x[3]; x[15] = rotl(x[15], 16);
      x[11] = (x[11] + x[15]) >>> 0; x[7] ^= x[11]; x[7] = rotl(x[7], 12);
      x[3] = (x[3] + x[7]) >>> 0; x[15] ^= x[3]; x[15] = rotl(x[15], 8);
      x[11] = (x[11] + x[15]) >>> 0; x[7] ^= x[11]; x[7] = rotl(x[7], 7);

      // 对角
      x[0] = (x[0] + x[5]) >>> 0; x[15] ^= x[0]; x[15] = rotl(x[15], 16);
      x[10] = (x[10] + x[15]) >>> 0; x[5] ^= x[10]; x[5] = rotl(x[5], 12);
      x[0] = (x[0] + x[5]) >>> 0; x[15] ^= x[0]; x[15] = rotl(x[15], 8);
      x[10] = (x[10] + x[15]) >>> 0; x[5] ^= x[10]; x[5] = rotl(x[5], 7);

      x[1] = (x[1] + x[6]) >>> 0; x[12] ^= x[1]; x[12] = rotl(x[12], 16);
      x[11] = (x[11] + x[12]) >>> 0; x[6] ^= x[11]; x[6] = rotl(x[6], 12);
      x[1] = (x[1] + x[6]) >>> 0; x[12] ^= x[1]; x[12] = rotl(x[12], 8);
      x[11] = (x[11] + x[12]) >>> 0; x[6] ^= x[11]; x[6] = rotl(x[6], 7);

      x[2] = (x[2] + x[7]) >>> 0; x[13] ^= x[2]; x[13] = rotl(x[13], 16);
      x[8] = (x[8] + x[13]) >>> 0; x[7] ^= x[8]; x[7] = rotl(x[7], 12);
      x[2] = (x[2] + x[7]) >>> 0; x[13] ^= x[2]; x[13] = rotl(x[13], 8);
      x[8] = (x[8] + x[13]) >>> 0; x[7] ^= x[8]; x[7] = rotl(x[7], 7);

      x[3] = (x[3] + x[4]) >>> 0; x[14] ^= x[3]; x[14] = rotl(x[14], 16);
      x[9] = (x[9] + x[14]) >>> 0; x[4] ^= x[9]; x[4] = rotl(x[4], 12);
      x[3] = (x[3] + x[4]) >>> 0; x[14] ^= x[3]; x[14] = rotl(x[14], 8);
      x[9] = (x[9] + x[14]) >>> 0; x[4] ^= x[9]; x[4] = rotl(x[4], 7);
    }
    const ks = this.keystream;
    for (let i = 0; i < 16; i++) {
      const v = (x[i] + s[i]) >>> 0;
      ks[i * 4] = v & 255;
      ks[i * 4 + 1] = (v >>> 8) & 255;
      ks[i * 4 + 2] = (v >>> 16) & 255;
      ks[i * 4 + 3] = (v >>> 24) & 255;
    }
    s[12] = (s[12] + 1) >>> 0;
    this.pos = 0;
  }

  // 就地异或（返回新数组，便于链式使用）
  xor(data) {
    const out = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i++) {
      if (this.pos === 64) this._refill();
      out[i] = data[i] ^ this.keystream[this.pos++];
    }
    return out;
  }
}

// ------------------------------------------------------------- AES-256 -----
// FIPS-197 单块加密 + CTR 模式。只实现加密方向，CTR 只需要这个。
const AES_SBOX = new Uint8Array([
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]);
const AES_RCON = new Uint8Array([0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]);

function gmul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

export class Aes256 {
  constructor(key) {
    this.rk = new Uint8Array(240);
    this.rk.set(key.subarray(0, 32), 0);
    const Nk = 8, Nr = 14;
    const tmp = new Uint8Array(4);
    for (let i = Nk; i < 4 * (Nr + 1); i++) {
      tmp.set(this.rk.subarray(4 * (i - 1), 4 * i));
      if (i % Nk === 0) {
        const t0 = tmp[0];
        tmp[0] = AES_SBOX[tmp[1]] ^ AES_RCON[i / Nk];
        tmp[1] = AES_SBOX[tmp[2]];
        tmp[2] = AES_SBOX[tmp[3]];
        tmp[3] = AES_SBOX[t0];
      } else if (i % Nk === 4) {
        for (let k = 0; k < 4; k++) tmp[k] = AES_SBOX[tmp[k]];
      }
      for (let k = 0; k < 4; k++) {
        this.rk[4 * i + k] = this.rk[4 * (i - Nk) + k] ^ tmp[k];
      }
    }
  }

  encryptBlock(inp, out) {
    const s = this.out8 || (this.out8 = new Uint8Array(16));
    s.set(inp);
    const rk = this.rk;
    for (let i = 0; i < 16; i++) s[i] ^= rk[i];
    for (let round = 1; round <= 14; round++) {
      for (let i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];
      // ShiftRows
      let t;
      t = s[1];  s[1]  = s[5];  s[5]  = s[9];  s[9]  = s[13]; s[13] = t;
      t = s[2];  s[2]  = s[10]; s[10] = t;
      t = s[6];  s[6]  = s[14]; s[14] = t;
      t = s[15]; s[15] = s[11]; s[11] = s[7];  s[7]  = s[3];  s[3]  = t;
      if (round !== 14) {
        for (let c = 0; c < 4; c++) {
          const o = 4 * c;
          const a0 = s[o], a1 = s[o + 1], a2 = s[o + 2], a3 = s[o + 3];
          s[o]     = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
          s[o + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
          s[o + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
          s[o + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
        }
      }
      const k0 = 16 * round;
      for (let i = 0; i < 16; i++) s[i] ^= rk[k0 + i];
    }
    out.set(s);
  }
}

export class Aes256Ctr {
  constructor(key, nonce, counter = 1) {
    this.aes = new Aes256(key);
    this.ctr = new Uint8Array(16);
    this.ctr.set(nonce.subarray(0, 12), 0);
    this.ctr[12] = (counter >>> 24) & 255;
    this.ctr[13] = (counter >>> 16) & 255;
    this.ctr[14] = (counter >>> 8) & 255;
    this.ctr[15] = counter & 255;
    this.ks = new Uint8Array(16);
    this.block = new Uint8Array(16);
    this.pos = 16;
  }

  _refill() {
    this.aes.encryptBlock(this.ctr, this.ks);
    for (let i = 15; i >= 12; i--) {
      this.ctr[i] = (this.ctr[i] + 1) & 0xff;
      if (this.ctr[i] !== 0) break;
    }
    this.pos = 0;
  }

  xor(data) {
    const out = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i++) {
      if (this.pos === 16) this._refill();
      out[i] = data[i] ^ this.ks[this.pos++];
    }
    return out;
  }
}

// 算法登记：编号与 C++ 侧 pre[7] 一致。0 必须是 ChaCha20 以兼容旧文件。
export const CIPHERS = {
  ChaCha20: 0,
  Aes256Ctr: 1,
};

export function cipherName(id) {
  return id === CIPHERS.Aes256Ctr ? 'aes-256-ctr' : 'chacha20';
}

export function cipherFromName(name) {
  const s = String(name || '').toLowerCase();
  if (s === 'aes' || s === 'aes256' || s === 'aes-256' || s === 'aes-256-ctr' || s === 'aes256ctr') {
    return CIPHERS.Aes256Ctr;
  }
  return CIPHERS.ChaCha20;
}

export function makeCipher(id, key, nonce, counter = 1) {
  return id === CIPHERS.Aes256Ctr
    ? new Aes256Ctr(key, nonce, counter)
    : new ChaCha20(key, nonce, counter);
}


// ----------------------------------------------------- DEFLATE 解压 ------
// 只实现解压（RFC 1951）。加密端压缩由 CLI 完成，网页端可能收到
// 固定或动态 Huffman 块，三种块类型都要支持。
const LEN_BASE = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,
                  67,83,99,115,131,163,195,227,258];
const LEN_EXTRA = [0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
const DIST_BASE = [1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,
                   513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
const DIST_EXTRA = [0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];
const CLEN_ORDER = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];

function buildHuff(lengths, n) {
  const counts = new Uint16Array(16);
  for (let i = 0; i < n; i++) counts[lengths[i]]++;
  counts[0] = 0;
  const offs = new Uint16Array(16);
  for (let i = 1; i < 15; i++) offs[i + 1] = offs[i] + counts[i];
  const symbols = new Uint16Array(n);
  for (let i = 0; i < n; i++) {
    if (lengths[i]) symbols[offs[lengths[i]]++] = i;
  }
  return { counts, symbols };
}

export function inflateRawSync(data) {
  let pos = 0;
  let buf = 0;
  let nbits = 0;

  const need = (n) => {
    while (nbits < n) {
      if (pos >= data.length) throw new Error('DEFLATE 数据提前结束');
      buf |= data[pos++] << nbits;
      nbits += 8;
    }
  };
  const get = (n) => {
    need(n);
    const v = buf & ((1 << n) - 1);
    buf >>>= n;
    nbits -= n;
    return v;
  };
  const decodeSym = (h) => {
    let code = 0, first = 0, index = 0;
    for (let len = 1; len <= 15; len++) {
      code |= get(1);
      const count = h.counts[len];
      if (code - count < first) return h.symbols[index + (code - first)];
      index += count;
      first += count;
      first <<= 1;
      code <<= 1;
    }
    throw new Error('DEFLATE 非法 Huffman 码');
  };

  const out = [];
  let final = false;
  while (!final) {
    final = get(1) === 1;
    const type = get(2);

    if (type === 0) {
      // stored：丢弃到字节边界
      buf >>>= (nbits & 7);
      nbits -= (nbits & 7);
      const ln = get(16);
      const nln = get(16);
      if ((ln ^ 0xffff) !== nln) throw new Error('DEFLATE stored 块长度校验失败');
      for (let i = 0; i < ln; i++) out.push(get(8));
    } else if (type === 1 || type === 2) {
      let lit, dist;
      if (type === 1) {
        const l = new Uint8Array(288);
        for (let i = 0; i < 144; i++) l[i] = 8;
        for (let i = 144; i < 256; i++) l[i] = 9;
        for (let i = 256; i < 280; i++) l[i] = 7;
        for (let i = 280; i < 288; i++) l[i] = 8;
        lit = buildHuff(l, 288);
        const d = new Uint8Array(30).fill(5);
        dist = buildHuff(d, 30);
      } else {
        const hlit = get(5) + 257;
        const hdist = get(5) + 1;
        const hclen = get(4) + 4;
        const cl = new Uint8Array(19);
        for (let i = 0; i < hclen; i++) cl[CLEN_ORDER[i]] = get(3);
        const clHuff = buildHuff(cl, 19);

        const lengths = new Uint8Array(hlit + hdist);
        let n = 0;
        while (n < hlit + hdist) {
          const sym = decodeSym(clHuff);
          if (sym < 16) {
            lengths[n++] = sym;
          } else if (sym === 16) {
            if (n === 0) throw new Error('DEFLATE 重复码无前值');
            const rep = lengths[n - 1];
            let cnt = 3 + get(2);
            while (cnt-- && n < lengths.length) lengths[n++] = rep;
          } else if (sym === 17) {
            n += 3 + get(3);
          } else {
            n += 11 + get(7);
          }
        }
        lit = buildHuff(lengths.subarray(0, hlit), hlit);
        dist = buildHuff(lengths.subarray(hlit), hdist);
      }

      for (;;) {
        const sym = decodeSym(lit);
        if (sym < 256) {
          out.push(sym);
        } else if (sym === 256) {
          break;
        } else {
          const lc = sym - 257;
          const length = LEN_BASE[lc] + get(LEN_EXTRA[lc]);
          const dc = decodeSym(dist);
          const d = DIST_BASE[dc] + get(DIST_EXTRA[dc]);
          const start = out.length - d;
          if (start < 0) throw new Error('DEFLATE 距离越界');
          for (let k = 0; k < length; k++) out.push(out[start + k]);
        }
      }
    } else {
      throw new Error('DEFLATE 非法块类型');
    }
  }
  return new Uint8Array(out);
}

// ------------------------------------------------------------ Base64 -------
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function base64Encode(bytes) {
  let out = '';
  let i = 0;
  while (i + 2 < bytes.length) {
    const v = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += B64[(v >> 18) & 63] + B64[(v >> 12) & 63] + B64[(v >> 6) & 63] + B64[v & 63];
    i += 3;
  }
  if (i + 1 === bytes.length) {
    const v = bytes[i] << 16;
    out += B64[(v >> 18) & 63] + B64[(v >> 12) & 63] + '==';
  } else if (i + 2 === bytes.length) {
    const v = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += B64[(v >> 18) & 63] + B64[(v >> 12) & 63] + B64[(v >> 6) & 63] + '=';
  }
  return out;
}

export function base64Decode(str) {
  const rev = base64Decode._rev || (base64Decode._rev = (() => {
    const r = new Int16Array(256).fill(-1);
    for (let i = 0; i < 64; i++) r[B64.charCodeAt(i)] = i;
    return r;
  })());
  const out = [];
  let buf = 0, bits = 0;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    if (ch === 61 || ch === 10 || ch === 13 || ch === 32) continue;
    const v = rev[ch & 255];
    if (v < 0) return null;
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 0xff); }
  }
  return new Uint8Array(out);
}

// ------------------------------------------------------------------ KDF ----
export function deriveKey(password, salt, iterations) {
  const pw = new TextEncoder().encode(password || '');
  const first = new Uint8Array(pw.length + salt.length);
  first.set(pw, 0);
  first.set(salt, pw.length);
  let k = sha256(first);

  const it = iterations >>> 0;
  if (it > 1) {
    const buf = new Uint8Array(32 + salt.length + 4);
    buf.set(salt, 32);
    for (let i = 1; i < it; i++) {
      buf.set(k, 0);
      buf[32 + salt.length] = i & 255;
      buf[32 + salt.length + 1] = (i >>> 8) & 255;
      buf[32 + salt.length + 2] = (i >>> 16) & 255;
      buf[32 + salt.length + 3] = (i >>> 24) & 255;
      k = sha256(buf);
    }
  }
  return k;
}

// ----------------------------------------------------------------- HMAC ----
export class HmacSha256 {
  constructor(key) {
    const ipad = new Uint8Array(64);
    const opad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) {
      const k = i < key.length ? key[i] : 0;
      ipad[i] = k ^ 0x36;
      opad[i] = k ^ 0x5c;
    }
    this.inner = new Sha256().update(ipad);
    this.outer = new Sha256().update(opad);
  }
  update(data) { this.inner.update(data); return this; }
  digest() {
    const ih = this.inner.digest();
    return this.outer.update(ih).digest();
  }
}

export function hmacKeyFromMaster(masterKey) {
  const tag = new TextEncoder().encode('DECF-MAC-KEY');
  const b = new Uint8Array(tag.length + masterKey.length);
  b.set(tag, 0); b.set(masterKey, tag.length);
  return sha256(b);
}

export function bodyKey(masterKey) {
  const tag = new TextEncoder().encode('DECF-BODY-KEY');
  const b = new Uint8Array(tag.length + masterKey.length);
  b.set(tag, 0); b.set(masterKey, tag.length);
  return sha256(b);
}

export function checkOf(key) {
  return base64Encode(sha256(key).subarray(0, 8));
}

// ------------------------------------------------------------- 小工具 ------
export function randomBytes(n) {
  const b = new Uint8Array(n);
  // getRandomValues 单次最多 65536 字节，超出必须分块，
  // 否则大文件路径会抛 QuotaExceededError。
  const CHUNK = 65536;
  for (let off = 0; off < n; off += CHUNK) {
    crypto.getRandomValues(b.subarray(off, Math.min(off + CHUNK, n)));
  }
  return b;
}

export function concat(arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) { out.set(a, off); off += a.length; }
  return out;
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

const LE32 = (v) => new Uint8Array([v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255]);

function readLE32(b, off) {
  return (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0;
}

function buildPre(flags, headerLen, cipherId = CIPHERS.ChaCha20) {
  const pre = new Uint8Array(16);
  pre[0] = 0x44; pre[1] = 0x45; pre[2] = 0x43; pre[3] = 0x46; // "DECF"
  pre[4] = FORMAT_VERSION & 0xff;
  pre[5] = (FORMAT_VERSION >>> 8) & 0xff;
  pre[6] = flags;
  pre[7] = cipherId;
  pre[8] = headerLen & 255;
  pre[9] = (headerLen >>> 8) & 255;
  pre[10] = (headerLen >>> 16) & 255;
  pre[11] = (headerLen >>> 24) & 255;
  return pre;
}

function isoNow() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function headerJson(fields) {
  // 与 Json::dump(2) 的输出风格保持一致：2 空格缩进、"key": value
  const lines = Object.entries(fields).map(([k, v]) => {
    const val = typeof v === 'number' ? String(v) : JSON.stringify(v);
    return `  ${JSON.stringify(k)}: ${val}`;
  });
  return '{\n' + lines.join(',\n') + '\n}';
}


/**
 * 解压 CLI 压缩过的正文。
 *
 * 分块格式（2.4.0 起）：每块 = 16 字节头(原始长度8 + 压缩长度8, LE) + 该块 DEFLATE 流。
 * 为兼容 2.4.0 之前实验版，本函数也支持「整体一个 DEFLATE 流」的老格式：
 * 若数据不是分块格式，就整段按 DEFLATE 解。
 */
export function inflateCompressedSync(data) {
  const u8 = data instanceof Uint8Array ? data : new Uint8Array(data);

  // 判断是不是分块格式：至少要有一个完整块头，
  // 且第一个块头的压缩长度必须落在文件范围内。
  if (u8.length >= 16) {
    const rawLen = readLE64(u8, 0);
    const compLen = readLE64(u8, 8);
    const plausible = rawLen > 0 && rawLen <= (64 << 20) &&
                      compLen > 0 && compLen <= (64 << 20) &&
                      (16 + compLen) <= u8.length;
    if (plausible) {
      // 用数组收集各块再一次性拼接：
      // 逐字节 push 到一个大数组，140MB 就会因数组长度上限而抛 RangeError。
      const chunks = [];
      let off = 0;
      let total = 0;
      while (off + 16 <= u8.length) {
        const rLen = readLE64(u8, off);
        const cLen = readLE64(u8, off + 8);
        off += 16;
        if (rLen > (64 << 20) || cLen > (64 << 20) || (off + cLen) > u8.length) {
          throw new Error('压缩块长度非法');
        }
        const raw = inflateRawSync(u8.subarray(off, off + cLen));
        if (raw.length !== rLen) {
          throw new Error('压缩块长度与实际不符');
        }
        total += raw.length;
        chunks.push(raw);
        off += cLen;
      }
      const merged = new Uint8Array(total);
      let mo = 0;
      for (const c of chunks) { merged.set(c, mo); mo += c.length; }
      return merged;
    }
  }

  // 老格式：整段一个 DEFLATE 流
  return inflateRawSync(u8);
}

function readLE64(b, off) {
  let v = 0;
  for (let i = 7; i >= 0; i--) v = v * 256 + b[off + i];
  return v;
}

// ============================================================ 读取头部 =====
export function readHeader(buf, password) {
  const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  if (u8.length < 32) fail(DecError.NotDecFile);
  if (!(u8[0] === 0x44 && u8[1] === 0x45 && u8[2] === 0x43 && u8[3] === 0x46)) {
    fail(DecError.NotDecFile);
  }
  const version = u8[4] | (u8[5] << 8);
  if (version > FORMAT_VERSION) fail(DecError.VersionTooNew);

  const flags = u8[6];
  const compressed = (flags & FLAG_COMPRESSED) !== 0;
  // pre[7] 是正文算法编号；旧文件该字节恒为 0（= ChaCha20）
  const cipherId = u8[7];
  if (cipherId !== CIPHERS.ChaCha20 && cipherId !== CIPHERS.Aes256Ctr) {
    fail(DecError.UnknownCipher);
  }
  const headerLen = readLE32(u8, 8);
  if (headerLen < 32 || headerLen > (64 * 1024 * 1024)) fail(DecError.NotDecFile);
  if (16 + headerLen > u8.length) fail(DecError.NotDecFile);

  const hb = u8.subarray(16, 16 + headerLen);
  const hasPassword = (flags & FLAG_HAS_PASSWORD) !== 0;
  if (hasPassword && !password) fail(DecError.NeedPassword);
  const pwd = hasPassword ? password : '';

  const salt = hb.subarray(0, 16);
  const headerNonce = hb.subarray(16, 28);
  let iterations = readLE32(hb, 28);
  if (iterations === 0 || iterations > 5000000) iterations = DEFAULT_ITERATIONS;

  const key = deriveKey(pwd, salt, iterations);

  const plain = new ChaCha20(key, headerNonce, 1).xor(hb.subarray(32));
  let json;
  try {
    json = JSON.parse(new TextDecoder().decode(plain).replace(/\0+$/, ''));
  } catch {
    fail(DecError.WrongPassword);
  }
  if (json.check !== checkOf(key)) fail(DecError.WrongPassword);

  return {
    version,
    flags,
    headerLen,
    headerBlock: hb,
    salt,
    headerNonce,
    iterations,
    key,
    hasPassword,
    compressed,
    bodyOffset: 16 + headerLen,
    cipherId,
    json,
  };
}

// ========================================================== 解密正文 =======
export function decryptBody(buf, header, onProgress) {
  const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  const bNonce = base64Decode(header.json.body_nonce || '');
  if (!bNonce || bNonce.length !== 12) fail(DecError.BadHeader);

  const fileSize = u8.length;
  const hasMac = header.version >= 2 && fileSize >= header.bodyOffset + MAC_LEN;
  const cipherLen = fileSize - header.bodyOffset - (hasMac ? MAC_LEN : 0);
  if (cipherLen < 0) fail(DecError.BadHeader);

  const cipher = u8.subarray(header.bodyOffset, header.bodyOffset + cipherLen);

  if (hasMac) {
    const hmac = new HmacSha256(hmacKeyFromMaster(header.key));
    hmac.update(u8.subarray(0, 16));
    hmac.update(header.headerBlock);
    hmac.update(cipher);
    const expected = u8.subarray(fileSize - MAC_LEN);
    const actual = hmac.digest();
    if (!bytesEqual(expected, actual)) fail(DecError.IntegrityFailed);
    if (onProgress) onProgress(1);
  }

  let plain = makeCipher(header.cipherId, bodyKey(header.key), bNonce, 1).xor(cipher);

  // 正文若压缩过，解密得到的仍是 DEFLATE 流，需要再解压。
  // 没有这一步会把压缩流直接当成文件内容交给用户。
  if (header.compressed) {
    plain = inflateCompressedSync(plain);
  }
  return plain;
}

// ========================================================== 加密正文 =======
export function encryptBytes(plain, opts = {}) {
  const {
    password = '',
    remarks = '',
    originalName = 'file',
    isArchive = false,
    sourceIp = '',
    originalMtime = '',
    iterations = DEFAULT_ITERATIONS,
    cipher = 'chacha20',
  } = opts;

  const salt = randomBytes(SALT_LEN);
  const headerNonce = randomBytes(12);
  const bodyNonce = randomBytes(12);
  const key = deriveKey(password, salt, iterations);

  // 网页端只做解密压缩文件，不做压缩加密（压缩要把整个文件读进内存，
  // 浏览器里对大文件不划算）。因此这里从不写 FLAG_COMPRESSED。
  const js = headerJson({
    format: FORMAT_VERSION,
    remarks,
    source_ip: sourceIp,
    original_name: originalName,
    original_size: plain.length,
    original_mtime: originalMtime || isoNow(),
    encrypted_at: isoNow(),
    modified_at: isoNow(),
    cipher: cipherName(cipherFromName(cipher)),
    kdf: 'sha256-iter',
    body_nonce: base64Encode(bodyNonce),
    check: checkOf(key),
    ...(isArchive ? { is_archive: 1 } : {}),
  });

  const headerPlain = new TextEncoder().encode(js);
  const headerCipher = new ChaCha20(key, headerNonce, 1).xor(headerPlain);

  const hblock = concat([salt, headerNonce, LE32(iterations), headerCipher]);

  let flags = FLAG_HEADER_ENCRYPTED;
  if (password) flags |= FLAG_HAS_PASSWORD;
  const cid = cipherFromName(cipher);
  const pre = buildPre(flags, hblock.length, cid);

  const bodyCipher = makeCipher(cid, bodyKey(key), bodyNonce, 1).xor(plain);

  const hmac = new HmacSha256(hmacKeyFromMaster(key));
  hmac.update(pre);
  hmac.update(hblock);
  hmac.update(bodyCipher);
  const mac = hmac.digest();

  return concat([pre, hblock, bodyCipher, mac]);
}

// ==================================================== DECF 归档（TLV）=====
// 布局：type(1) | nameLen(4, LE) | name | size(8, LE) | [fileData]
//   type 0 = 普通文件, 1 = 目录
export function packArchive(entries) {
  const chunks = [];
  const enc = new TextEncoder();
  for (const e of entries) {
    const nameBytes = enc.encode(e.path.replace(/\\/g, '/'));
    const isDir = !!e.isDir;
    const data = e.data && e.data.length ? e.data : new Uint8Array(0);
    const head = new Uint8Array(1 + 4 + nameBytes.length + 8);
    head[0] = isDir ? 1 : 0;
    head.set(LE32(nameBytes.length), 1);
    head.set(nameBytes, 5);
    const size = isDir ? 0 : data.length;
    head[5 + nameBytes.length] = size & 255;
    head[5 + nameBytes.length + 1] = (size >>> 8) & 255;
    head[5 + nameBytes.length + 2] = (size >>> 16) & 255;
    head[5 + nameBytes.length + 3] = (size >>> 24) & 255;
    // size 高 32 位保持 0（浏览器端单文件上限远小于 4GB）
    chunks.push(head);
    if (!isDir && data.length) chunks.push(data);
  }
  return concat(chunks);
}

export function unpackArchive(buf) {
  const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  const entries = [];
  let off = 0;
  const dec = new TextDecoder();
  while (off < u8.length) {
    const type = u8[off];
    off += 1;
    if (off + 4 > u8.length) break;
    const nameLen = readLE32(u8, off);
    off += 4;
    if (off + nameLen + 8 > u8.length) break;
    const name = dec.decode(u8.subarray(off, off + nameLen));
    off += nameLen;
    const lo = readLE32(u8, off);
    const hi = readLE32(u8, off + 4);
    off += 8;
    const size = hi * 0x100000000 + lo;
    if (type === 1) {
      entries.push({ path: name, isDir: true, data: new Uint8Array(0) });
    } else {
      if (off + size > u8.length) break;
      entries.push({ path: name, isDir: false, data: u8.subarray(off, off + size) });
      off += size;
    }
  }
  return entries;
}

// 把归档条目整理成相对路径（去掉可能存在的顶层目录前缀）
export function topLevelName(entries, fallback = 'archive') {
  for (const e of entries) {
    if (!e.path) continue;
    const seg = e.path.split('/')[0];
    if (seg) return seg;
  }
  return fallback;
}
