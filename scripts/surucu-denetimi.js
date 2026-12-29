// SPDX-License-Identifier: GPL-3.0-or-later
// TÜBİTAK'ın indirme sayfasında Hokka'nın indirdiğinden yeni bir AKİS sürücüsü var mı: node scripts/surucu-denetimi.js
// Yenisi varsa listeler ve 1 koduyla çıkar; sayfa okunamazsa 2.
const fs = require("fs");
const PAGE = "https://akiskart.bilgem.tubitak.gov.tr/destek/";
const SYSTEMS = { Windows: /windows-x64/i, Linux: /linux/i, macOS: /arm/i };

const number = (v) => v.split(/[._]/).reduce((n, part) => n * 1000 + Number(part), 0);

(async () => {
  const used = fs.readFileSync("src/driver/download/mod.rs", "utf8").match(/const VERSION: &str = "([\d.]+)"/)[1];
  const reply = await fetch(PAGE, { signal: AbortSignal.timeout(30000) });
  if (!reply.ok) throw new Error(`${PAGE}: ${reply.status}`);
  const files = [...(await reply.text()).matchAll(/href="([^"]*\/(Akia_[^"\/]*\.zip))"/gi)].map((m) => ({ url: m[1], name: m[2] }));
  const fresh = [];
  for (const [system, pattern] of Object.entries(SYSTEMS)) {
    const found = files.filter((f) => pattern.test(f.name))
      .map((f) => ({ ...f, version: f.name.replace(/x64_/i, "").match(/\d+[._]\d+[._]\d+/)?.[0] })).filter((f) => f.version)
      .sort((a, b) => number(b.version) - number(a.version));
    if (!found.length) throw new Error(`${system} paketi sayfada bulunamadı; sayfa değişmiş olabilir.`);
    if (number(found[0].version) > number(used)) fresh.push(`- ${system}: ${found[0].version.replace(/_/g, ".")} ${new URL(found[0].url, PAGE)}`);
  }
  console.log(fresh.length ? `Hokka ${used} sürümünü indiriyor, yenisi var:\n${fresh.join("\n")}` : `AKİS sürücüsü ${used} güncel.`);
  process.exitCode = fresh.length ? 1 : 0;
})().catch((e) => {
  console.log(`Denetlenemedi: ${e.message}`);
  process.exitCode = 2;
});
