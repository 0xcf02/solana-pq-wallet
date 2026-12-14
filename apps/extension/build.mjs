// Build the MV3 extension into dist/ and package it as
// apps/web/public/downloads/solana-pq-wallet-extension.zip (plus a copy in
// dist-zip/ for GitHub releases). No dependencies beyond esbuild.
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateRawSync, deflateSync } from 'node:zlib';

const here = dirname(fileURLToPath(import.meta.url));
const dist = resolve(here, 'dist');
const ZIP_NAME = 'solana-pq-wallet-extension.zip';

rmSync(dist, { recursive: true, force: true });
mkdirSync(join(dist, 'icons'), { recursive: true });

const common = {
  bundle: true,
  minify: true,
  sourcemap: false,
  target: ['chrome120'],
  platform: 'browser',
  define: { 'process.env.NODE_ENV': '"production"', global: 'globalThis' },
  inject: [resolve(here, 'src/buffer-shim.ts')],
  logLevel: 'warning',
  legalComments: 'none',
};
await build({ ...common, entryPoints: [resolve(here, 'src/background.ts')], outfile: join(dist, 'background.js'), format: 'esm' });
await build({ ...common, entryPoints: [resolve(here, 'src/popup.ts')], outfile: join(dist, 'popup.js'), format: 'esm' });
await build({ ...common, entryPoints: [resolve(here, 'src/content.ts')], outfile: join(dist, 'content.js'), format: 'iife' });
await build({ ...common, entryPoints: [resolve(here, 'src/inpage.ts')], outfile: join(dist, 'inpage.js'), format: 'iife' });

for (const f of ['manifest.json', 'popup.html', 'popup.css']) copyFileSync(resolve(here, 'static', f), join(dist, f));

// ---------------------------------------------------------------- CRC32
const CRC_TABLE = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// ---------------------------------------------------------------- PNG icons
const P = ['11110', '10001', '10001', '11110', '10000', '10000', '10000'];
const Q = ['01110', '10001', '10001', '10001', '10101', '10010', '01101'];
function icon(size) {
  const px = Buffer.alloc(size * size * 4);
  const r = Math.round(size * 0.22);
  const scale = Math.max(1, Math.floor((size * 0.62) / 11));
  const gw = 11 * scale;
  const gh = 7 * scale;
  const ox = Math.floor((size - gw) / 2);
  const oy = Math.floor((size - gh) / 2);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const cx = Math.min(x, size - 1 - x);
      const cy = Math.min(y, size - 1 - y);
      const inside = !(cx < r && cy < r && (r - cx) ** 2 + (r - cy) ** 2 > r * r);
      let on = false;
      const gx = Math.floor((x - ox) / scale);
      const gy = Math.floor((y - oy) / scale);
      if (x >= ox && y >= oy && gx < 11 && gy < 7) {
        on = gx < 5 ? P[gy][gx] === '1' : gx > 5 ? Q[gy][gx - 6] === '1' : false;
      }
      const i = (y * size + x) * 4;
      if (!inside) continue;
      const [cr, cg, cb] = on ? [7, 9, 13] : [94, 234, 212];
      px[i] = cr;
      px[i + 1] = cg;
      px[i + 2] = cb;
      px[i + 3] = 255;
    }
  }
  const raw = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y++) px.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  const chunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type), data]);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(td));
    return Buffer.concat([len, td, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}
for (const s of [16, 48, 128]) writeFileSync(join(dist, 'icons', `icon${s}.png`), icon(s));

// ---------------------------------------------------------------- ZIP
function walk(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}
function zip(files, root) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  const dosTime = 0;
  const dosDate = ((2026 - 1980) << 9) | (12 << 5) | 16;
  for (const file of files.sort()) {
    const name = Buffer.from(relative(root, file).split('\\').join('/'));
    const data = readFileSync(file);
    const comp = deflateRawSync(data, { level: 9 });
    const crc = crc32(data);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0, 6);
    lh.writeUInt16LE(8, 8);
    lh.writeUInt16LE(dosTime, 10);
    lh.writeUInt16LE(dosDate, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(comp.length, 18);
    lh.writeUInt32LE(data.length, 22);
    lh.writeUInt16LE(name.length, 26);
    lh.writeUInt16LE(0, 28);
    locals.push(lh, name, comp);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0, 8);
    ch.writeUInt16LE(8, 10);
    ch.writeUInt16LE(dosTime, 12);
    ch.writeUInt16LE(dosDate, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(comp.length, 20);
    ch.writeUInt32LE(data.length, 24);
    ch.writeUInt16LE(name.length, 28);
    ch.writeUInt32LE(offset, 42);
    centrals.push(ch, name);
    offset += 30 + name.length + comp.length;
  }
  const cd = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

const archive = zip(walk(dist), dist);
const outDirs = [resolve(here, '../web/public/downloads'), resolve(here, 'dist-zip')];
for (const d of outDirs) {
  mkdirSync(d, { recursive: true });
  writeFileSync(join(d, ZIP_NAME), archive);
}
const sha = createHash('sha256').update(archive).digest('hex');
writeFileSync(resolve(here, '../web/public/downloads/SHA256SUMS.txt'), `${sha}  ${ZIP_NAME}\n`);
console.log(`built ${relative(process.cwd(), dist)} and ${ZIP_NAME} (${archive.length} bytes, sha256 ${sha})`);
