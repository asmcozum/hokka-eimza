// SPDX-License-Identifier: GPL-3.0-or-later
// Dağıtılan programa giren paketlerin lisanslarını denetler ve metinlerini dist/THIRD-PARTY-LICENSES.txt dosyasında toplar.
// GPL-3.0-or-later ile uyumlu olmayan veya lisans metni bulunamayan paket varsa hata verir.
const { execFileSync } = require('child_process'), fs = require('fs'), path = require('path');
const target = process.argv[2];
if (!target) { console.error('kullanım: node scripts/lisanslar.js <hedef>'); process.exit(2); }
// LLVM-exception yalnızca ek izin verir. Apache-2.0 GPLv3 ile uyumludur, GPLv2 ile değildir.
const UYUMLU = new Set(['MIT', 'Apache-2.0', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', 'Unicode-3.0', 'Unlicense', 'Zlib', '0BSD', 'CC0-1.0']);
function uyumlu(ifade) {
  const kosul = (ifade || '-').replace(/ WITH LLVM-exception/g, '').replace(/\//g, ' OR ').replace(/[\w.+-]+/g, t => t === 'OR' ? '||' : t === 'AND' ? '&&' : UYUMLU.has(t) ? 'true' : 'false');
  return /^(true|false|[\s()&|])+$/.test(kosul) && !/(true|false)\s+(true|false)/.test(kosul) && Function(`return ${kosul}`)();
}
const run = (p, a) => execFileSync(p, a, { encoding: 'utf8', maxBuffer: 1 << 28 });
const used = new Set(run('cargo', ['tree', '--locked', '-e', 'normal', '--target', target, '--prefix', 'none', '-f', '{p}'])
  .split('\n').map(l => l.split(' ').slice(0, 2).join(' ').trim()).filter(Boolean));
const packages = JSON.parse(run('cargo', ['metadata', '--locked', '--format-version', '1'])).packages
  .filter(p => p.source && used.has(`${p.name} v${p.version}`)).sort((a, b) => a.name.localeCompare(b.name));

/// Alt klasörler de taranır: ring başka projelerden aldığı kodun lisansını orada tutar.
const texts = p => {
  const root = path.dirname(p.manifest_path);
  return fs.readdirSync(root, { recursive: true }).filter(f => /^(un)?licen[sc]e|^copying|^copyright|^notice/i.test(path.basename(f)) && !/\.(rs|js|py)$/.test(f)
    && fs.statSync(path.join(root, f)).isFile()).sort().map(f => [f.replace(/\\/g, '/'), fs.readFileSync(path.join(root, f), 'utf8').trim()]);
};
let out = `Hokka e-İmza ile dağıtılan ${packages.length} açık kaynak paket ve Rust standart kitaplığı\n`;
const errors = [];
// Paketinde lisans metni bulunmayanlar: metin, belirtilen deponun kendisinden alındı.
const EK = { 'https://github.com/bluetech/pcsc-rust': 'packaging/lisanslar/pcsc-rust.txt', 'https://github.com/madsmtm/objc2': 'packaging/lisanslar/objc2.txt' };
for (const p of packages) {
  if (!uyumlu(p.license)) errors.push(`${p.name}: GPL-3.0 ile uyumu bilinmeyen lisans (${p.license})`);
  let files = texts(p), note = '';
  if (!files.length) {
    // Aynı depodan yayımlanan kardeş paketin metni (ör. asn1-rs-impl için asn1-rs).
    const sibling = packages.find(o => o !== p && p.repository && o.repository === p.repository && texts(o).length);
    if (EK[p.repository]) { files = [['LICENSE-MIT', fs.readFileSync(EK[p.repository], 'utf8').trim()]]; note = 'Pakette metin yok; kaynak deposundan alındı.\n'; }
    else if (sibling) { files = texts(sibling); note = `Pakette metin yok; aynı depodaki ${sibling.name} paketinden alındı.\n`; }
    else errors.push(`${p.name}: lisans metni bulunamadı`);
  }
  out += `\n${'='.repeat(78)}\n${p.name} ${p.version}  (${p.license})\n${p.repository || ''}\n${note}`;
  for (const [f, text] of files) out += `\n--- ${f}\n${text}\n`;
}
// Standart kitaplık programa gömülür; bildirimi derleyiciyle birlikte gelir.
const std = path.join(run('rustc', ['--print', 'sysroot']).trim(), 'share/doc/rust/COPYRIGHT-library.html');
if (fs.existsSync(std)) {
  const entities = { lt: '<', gt: '>', quot: '"', amp: '&', '#39': "'", '#x27': "'", nbsp: ' ' };
  const text = fs.readFileSync(std, 'utf8').replace(/<style[\s\S]*?<\/style>/g, '').replace(/<[^>]+>/g, '')
    .replace(/&(#?\w+);/g, (m, e) => entities[e] ?? m).replace(/\n\s*\n\s*\n+/g, '\n\n').trim();
  out += `\n${'='.repeat(78)}\nRust standart kitaplığı\n\n${text}\n`;
} else errors.push('Rust standart kitaplığının lisans bildirimi bulunamadı');

if (errors.length) { console.error(errors.join('\n')); process.exit(1); }
fs.mkdirSync('dist', { recursive: true });
fs.writeFileSync('dist/THIRD-PARTY-LICENSES.txt', out);
console.log(`${target}: ${packages.length} paket, hepsi GPL-3.0 ile uyumlu, metinler tam`);
