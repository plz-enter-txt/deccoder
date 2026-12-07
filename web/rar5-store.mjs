// RAR5「仅存储」写入器（浏览器可用，零依赖）
//
// 格式依据 unrar technote（RAR 5.0 结构）：
//   block = CRC32(4) | HEAD_SIZE(vint) | HEAD_TYPE(vint) | HEAD_FLAGS(vint)
//           [EXTRA_SIZE(vint)]  当 HEAD_FLAGS & 0x0001
//           [DATA_SIZE(vint)]   当 HEAD_FLAGS & 0x0002
//           <类型专属字段> [extra area]
//   CRC32 覆盖 HEAD_SIZE 起的全部字节；HEAD_SIZE 统计 HEAD_SIZE 之后的字节数。
//
// 只写 store（CompressionInfo=0），不需要任何压缩算法实现。

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function vint(n) {
  const out = [];
  let v = n;
  for (;;) {
    const b = v % 128;
    v = Math.floor(v / 128);
    if (v) out.push(b | 0x80);
    else { out.push(b); break; }
  }
  return Uint8Array.from(out);
}

function le32(n) {
  const v = n >>> 0;
  return Uint8Array.from([v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255]);
}

function cat(arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) { out.set(a, off); off += a.length; }
  return out;
}

// 组装带 CRC 的完整块
function block(type, flags, { dataSize = 0, fields, extra }) {
  const parts = [vint(type), vint(flags)];
  if (flags & 0x0001) parts.push(vint(extra ? extra.length : 0));
  if (flags & 0x0002) parts.push(vint(dataSize));
  if (fields && fields.length) parts.push(fields);
  if (extra && extra.length) parts.push(extra);

  const body = cat(parts);
  const size = vint(body.length);
  const crc = crc32(cat([size, body]));
  return cat([le32(crc), size, body]);
}

const HEAD_EXTRA = 0x0001;
const HEAD_DATA = 0x0002;

const FILE_DIRECTORY = 0x0001;
const FILE_TIME = 0x0002;
const FILE_CRC = 0x0004;

// file time extra record：type=3，flags=0x13（Unix 时间 | mtime | 纳秒）
function timeRecord(mtimeMs) {
  const sec = Math.floor(mtimeMs / 1000);
  const ns = Math.floor((mtimeMs % 1000) * 1e6);
  const payload = cat([Uint8Array.from([0x03, 0x13]), le32(sec), le32(ns)]);
  return cat([vint(payload.length), payload]);
}

export function buildRar5(entries, options = {}) {
  const withTime = options.withTime !== false;
  const SIG = Uint8Array.from([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00]);
  const chunks = [SIG];

  // 主归档头：type=1，无 flag，ARCHIVE_FLAGS=0
  chunks.push(block(1, 0, { fields: vint(0) }));

  const enc = new TextEncoder();

  for (const e of entries) {
    const isDir = !!e.isDir;
    const nameBytes = enc.encode(e.path.replace(/\\/g, '/'));
    const data = isDir ? new Uint8Array(0) : (e.data || new Uint8Array(0));

    let fileFlags = 0;
    if (isDir) fileFlags |= FILE_DIRECTORY;
    if (withTime) fileFlags |= FILE_TIME;
    fileFlags |= FILE_CRC;

    const mtimeMs = e.mtime || Date.now();
    const unixMode = isDir ? 0o040755 : 0o100644;

    const fields = cat([
      vint(fileFlags),
      vint(isDir ? 0 : data.length),   // UnpackedSize
      vint(unixMode),                  // Attributes
      ...(withTime ? [le32(Math.floor(mtimeMs / 1000))] : []), // mtime（秒）
      le32(crc32(data)),               // DataCRC
      vint(0),                         // CompressionInfo = store
      vint(1),                         // HostOS = Unix
      vint(nameBytes.length),
      nameBytes,
    ]);

    const extra = withTime ? timeRecord(mtimeMs) : null;
    const hasExtra = !!(extra && extra.length);
    const hasData = !isDir && data.length > 0;

    let headFlags = 0;
    if (hasExtra) headFlags |= HEAD_EXTRA;
    if (hasData) headFlags |= HEAD_DATA;

    chunks.push(block(2, headFlags, { dataSize: hasData ? data.length : 0, fields, extra }));
    if (hasData) chunks.push(data);
  }

  // 归档结束：type=5，END_FLAGS=0
  chunks.push(block(5, 0, { fields: vint(0) }));

  return cat(chunks);
}
