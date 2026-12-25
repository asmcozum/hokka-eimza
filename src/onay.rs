// SPDX-License-Identifier: GPL-3.0-or-later
//! Hangi sitenin ve programın karta erişebileceği. Bilinenler sorulmaz; ötekiler ilk istekte kullanıcıya sorulur.
//! Yanıtlar mühürlü bir dosyada saklanır ve menüden değiştirilebilir. Dosya Hokka dışında değişirse bütün yanıtlar
//! silinir ve yeniden sorulur.
use crate::{ayar, http, locked, muhur, tepsi, uyari};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

const FILE: &str = "izinler.dat";
/// Desteklenen sayfaların sunucuları; alt adları da kapsar.
const FAMILIAR: [&str; 7] = [
    "ogn.saglik.gov.tr",
    "ognportal.saglik.gov.tr",
    "utsuygulama.saglik.gov.tr",
    "enabiz.gov.tr",
    "sgk.gov.tr",
    "ebysegitim.meb.gov.tr",
    "e-belge.tarim.gov.tr",
];
/// Program izinlerinin başı; site adında boşluk bulunmaz.
const PROGRAM: &str = "program ";
pub const YES: &str = "Onayla";
pub const NO: &str = "Reddet";
/// İstek yanıtı en çok bu kadar bekler; sonra verilen yanıt da saklanır ve sayfa yenilenince geçerli olur.
const WAIT: Duration = Duration::from_secs(60);
/// Yanıtsız kapatılan soru bu süre dolmadan yinelenmez.
const AGAIN: Duration = Duration::from_secs(60);

#[derive(Default)]
struct State {
    /// Site adresi veya program satırı -> izin verildi mi.
    entries: BTreeMap<String, bool>,
    /// Dosyanın okunan ya da yazılan son hali.
    file: Option<Vec<u8>>,
    path: Option<PathBuf>,
    asking: Option<String>,
    unanswered: HashMap<String, Instant>,
    /// İsteği geri çevrilenler: sonradan verilen izin, sayfa yenilenince geçerli olur.
    refused: HashSet<String>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
static CHANGED: Condvar = Condvar::new();

impl State {
    /// Dosya son görülenden farklıysa yeniden okur; mührü bozuksa ya da silinmişse izinleri sıfırlar.
    fn check(&mut self) {
        let Some(path) = &self.path else { return };
        let found = match std::fs::read(path) {
            Ok(data) => Some(data),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(_) => return,
        };
        if found == self.file {
            return;
        }
        if let Some(entries) = found
            .as_deref()
            .and_then(muhur::open)
            .and_then(|d| serde_json::from_slice::<serde_json::Value>(&d).ok())
            .and_then(|v| v.as_object()?.iter().map(|(k, v)| Some((k.clone(), v.as_bool()?))).collect())
        {
            (self.entries, self.file) = (entries, found);
            return;
        }
        self.entries.clear();
        self.unanswered.clear();
        self.refused.clear();
        // Yazılamazsa aynı değişiklik için yeniden uyarılmaz.
        self.file = found;
        self.save();
        let text =
            "İzin dosyası Hokka dışında değiştirilmiş. Verdiğiniz izinler sıfırlandı; siteler ve programlar yeniden sorulacak.";
        println!("{text}");
        std::thread::spawn(move || tepsi::notify(text));
    }

    fn save(&mut self) {
        let Some(path) = &self.path else { return };
        let entries: serde_json::Map<_, _> = self.entries.iter().map(|(k, v)| (k.clone(), (*v).into())).collect();
        let sealed =
            muhur::seal(serde_json::Value::from(entries).to_string().as_bytes()).ok_or_else(|| std::io::Error::other("mühür"));
        match sealed.and_then(|data| ayar::write_file(path, &data).map(|_| data)) {
            Ok(data) => self.file = Some(data),
            Err(e) => println!("İzinler kaydedilemedi: {:?}", e.kind()),
        }
    }

    fn set(&mut self, site: &str, yes: bool) {
        // Programın eski sürümüne verilen yanıt kalmaz.
        if let Some(path) = program_path(site) {
            self.entries.retain(|s, _| program_path(s) != Some(path));
        }
        self.entries.insert(site.into(), yes);
        self.save();
        println!("İzin: {} -> {}", label(site), if yes { "verildi" } else { "verilmedi" });
        if !yes {
            uyari::just_denied(&label(site));
        } else if self.refused.remove(site) {
            uyari::allowed_late(&label(site), is_program(site));
        }
    }
}

/// "https://ad" -> "ad". Farklı kapı ayrı sitedir.
fn site(origin: &str) -> String {
    let name = origin.strip_prefix("https://").unwrap_or(origin).to_ascii_lowercase();
    name.strip_suffix(":443").map(String::from).unwrap_or(name)
}

/// Durum, dosyanın güncel haliyle.
fn current(state: &mut Option<State>) -> &mut State {
    // Testler kullanıcının dosyasına dokunmaz.
    let state = state.get_or_insert_with(|| State {
        path: ayar::config_dir().filter(|_| !cfg!(test)).map(|d| d.join(FILE)),
        ..State::default()
    });
    state.check();
    state
}

/// Dosyanın dışarıdan değişip değişmediğine bakar.
pub fn check() {
    current(&mut locked(&STATE));
}

/// Hokka'nın desteklediği sayfalar.
fn is_familiar(origin: &str) -> bool {
    http::is_under(origin, &FAMILIAR)
        || crate::uyap::is_allowed(origin)
        || crate::gib::ORIGINS.contains(&origin)
        || crate::tobb::ORIGIN == origin
        || crate::pwsigner::TOBB_PAGES.contains(&origin)
}

/// Programın izin satırı: "program <kimlik> <tam yol>". Kimlik değişirse (başka dosya, başka yayımcı) yeniden sorulur.
pub fn program(path: &str, identity: &str) -> String {
    format!("{PROGRAM}{identity} {path}")
}

fn program_path(entry: &str) -> Option<&str> {
    Some(entry.strip_prefix(PROGRAM)?.split_once(' ')?.1)
}

pub fn is_program(entry: &str) -> bool {
    program_path(entry).is_some()
}

/// Kullanıcıya gösterilen ad: site adresi veya programın dosya adı.
pub fn label(entry: &str) -> String {
    let name = program_path(entry).map_or(entry, |p| p.rsplit(['/', '\\']).next().unwrap_or(p)).replace(char::is_control, "?");
    // Uzun adın sonu gösterilir: sitenin gerçek sahibi oradadır.
    match name.char_indices().rev().nth(69) {
        Some((cut, _)) if cut > 0 => format!("…{}", &name[cut..]),
        _ => name,
    }
}

/// Sitenin kayıtlı yanıtı; yoksa ve `ask` ise kullanıcının yanıtı.
pub fn gate(origin: &str, ask: bool) -> Option<bool> {
    let site = site(origin);
    if site.contains(' ') {
        return None;
    }
    let answer = decide(site.clone(), is_familiar(origin), || ask);
    // `ask` ise kullanıcı az önce yanıtladı.
    if answer == Some(false) && !ask {
        uyari::denied(&label(&site));
    }
    answer
}

/// `ask` yalnızca kayıtlı yanıt yoksa çağrılır.
pub fn decide(site: String, familiar: bool, ask: impl Fn() -> bool) -> Option<bool> {
    let end = Instant::now() + WAIT;
    if !familiar && !current(&mut locked(&STATE)).entries.contains_key(&site) && !ask() {
        return None;
    }
    let mut guard = locked(&STATE);
    loop {
        let state = current(&mut guard);
        if let Some(&yes) = state.entries.get(&site) {
            if !yes {
                state.refused.insert(site);
            }
            return Some(yes);
        }
        if familiar {
            state.set(&site, true);
            return Some(true);
        }
        if state.unanswered.get(&site).is_some_and(|t| t.elapsed() < AGAIN) {
            return None;
        }
        // Aynı anda tek soru: ötekiler sırasını bekler.
        if state.asking.is_none() {
            state.asking = Some(site.clone());
            let site = site.clone();
            println!("İzin soruluyor: {}", label(&site));
            std::thread::spawn(move || {
                tepsi::refresh();
                answer(&site, tepsi::ask(&site));
            });
        }
        let Some(left) = end.checked_duration_since(Instant::now()) else {
            if state.asking.as_ref() == Some(&site) {
                state.refused.insert(site);
            }
            return None;
        };
        guard = CHANGED.wait_timeout(guard, left).unwrap_or_else(|e| e.into_inner()).0;
    }
}

/// `None`: soru yanıtlanmadan kapandı.
pub fn answer(site: &str, yes: Option<bool>) {
    let mut guard = locked(&STATE);
    let state = current(&mut guard);
    // Soru menüden yanıtlandıysa sonradan kapanan bildirim bir şey değiştirmez.
    if state.asking.as_deref() == Some(site) {
        state.asking = None;
        match yes {
            Some(yes) => state.set(site, yes),
            None => drop(state.unanswered.insert(site.into(), Instant::now())),
        }
    }
    drop(guard);
    CHANGED.notify_all();
    tepsi::refresh();
}

/// Yanıt bekleyen site veya program.
pub fn pending() -> Option<String> {
    current(&mut locked(&STATE)).asking.clone()
}

/// Kartı istemiş siteler ve programlar, ada göre sıralı. Yanıtsız kalanlar izin verilmemiş görünür.
pub fn sites() -> Vec<(String, bool)> {
    let mut guard = locked(&STATE);
    let state = current(&mut guard);
    let mut all = state.entries.clone();
    for site in state.unanswered.keys() {
        all.entry(site.clone()).or_insert(false);
    }
    all.into_iter().collect()
}

/// Menüden: izin verilmişse kaldırır, verilmemişse verir. Yeni durumu döndürür.
pub fn toggle(site: &str) -> bool {
    let mut guard = locked(&STATE);
    let state = current(&mut guard);
    let yes = !state.entries.get(site).copied().unwrap_or(false);
    state.set(site, yes);
    drop(guard);
    CHANGED.notify_all();
    tepsi::refresh();
    yes
}

/// Sorunun başlığı ve açıklaması.
pub fn question(site: &str) -> (String, String) {
    let title = format!("{} e-imza kartınıza erişmek istiyor", label(site));
    let what = "Onaylarsanız kart takılıyken adınızı ve T.C. kimlik numaranızı okuyabilir.";
    (
        title,
        match program_path(site) {
            Some(path) => format!("{what} Bu programı siz açmadıysanız reddedin: {}", path.replace(char::is_control, "?")),
            None if site.split(':').next().is_some_and(|name| name.ends_with(".gov.tr")) => {
                format!("{what} Siteyi siz açmadıysanız reddedin.")
            }
            None => format!("DİKKAT: gov.tr sitesi değildir. {what} Siteyi siz açmadıysanız veya tanımıyorsanız reddedin."),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_file_resets_answers() {
        let folder = std::env::temp_dir().join(format!("hokka-izin-{}", std::process::id()));
        let path = folder.join(FILE);
        let open = || State { path: Some(path.clone()), ..State::default() };
        let mut first = open();
        first.check();
        assert!(!path.exists(), "ilk açılışta dosya beklenmez");
        first.set("a.gov.tr", true);
        first.set("b.gov.tr", false);
        first.check();
        assert_eq!(first.entries.len(), 2);
        let good = std::fs::read(&path).unwrap();
        let mut second = open();
        second.check();
        assert_eq!(second.entries, first.entries, "yeniden açılışta izinler durur");
        for bad in [&b"{\"c.gov.tr\":true}"[..], b"", &good[1..]] {
            std::fs::write(&path, bad).unwrap();
            second.check();
            assert!(second.entries.is_empty() && std::fs::read(&path).unwrap() != bad, "sıfırlanıp yeniden yazılır");
            second.set("a.gov.tr", true);
        }
        std::fs::remove_file(&path).unwrap();
        second.check();
        assert!(second.entries.is_empty() && path.exists(), "çalışırken silinen dosya");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// Geri çevrilen istekten sonra verilen izin kullanıcıya bir kez söylenir; zamanında verilen söylenmez.
    #[test]
    fn late_permission_is_noticed() {
        let known = |site: &str| current(&mut locked(&STATE)).refused.contains(site);
        current(&mut locked(&STATE)).set("gec.gov.tr", false);
        assert!(!known("gec.gov.tr"), "istek gelmedi");
        assert_eq!(gate("https://gec.gov.tr", false), Some(false));
        assert!(known("gec.gov.tr"));
        assert!(toggle("gec.gov.tr") && !known("gec.gov.tr"));
        assert_eq!(gate("https://gec.gov.tr", false), Some(true));
        assert!(!known("gec.gov.tr"));
    }

    #[test]
    fn long_names_show_their_end() {
        let site = format!("ogn.saglik.gov.tr.{}.example", "a".repeat(80));
        assert!(label(&site).starts_with('…') && label(&site).ends_with(".example"));
        assert!(question(&site).1.starts_with("DİKKAT") && question("a.gov.tr:8443").1.starts_with("Onaylarsanız"));
    }

    #[test]
    fn familiar_sites() {
        for yes in [
            "https://ogn.saglik.gov.tr",
            "https://recetem.enabiz.gov.tr",
            "https://tgs.sgk.gov.tr",
            "https://giris.uyap.gov.tr",
            "https://portal.efatura.gov.tr",
            "https://eimza.tobb.org.tr",
            "https://medos.tobb.org.tr",
            "https://ebysegitim.meb.gov.tr",
            "https://e-belge.tarim.gov.tr",
        ] {
            assert!(is_familiar(yes), "{yes}");
        }
        for no in [
            "https://a.saglik.gov.tr",
            "https://xsgk.gov.tr",
            "https://meb.gov.tr",
            "https://tarim.gov.tr",
            "https://sgk.gov.tr.example",
            "http://ogn.saglik.gov.tr",
            "https://belediye.gov.tr",
            "https://a.gib.gov.tr",
            "",
        ] {
            assert!(!is_familiar(no), "{no}");
        }
    }

    #[test]
    fn program_entries() {
        let old = program(r"C:\Program Files\Deneme\a b.exe", "d1");
        let new = program(r"C:\Program Files\Deneme\a b.exe", "d2");
        assert_eq!((label(&old).as_str(), is_program(&old), is_program("a.gov.tr")), ("a b.exe", true, false));
        assert!(question(&old).1.ends_with(r"C:\Program Files\Deneme\a b.exe"));
        assert_eq!(decide(new, false, || false), None, "kimliği değişen programa sorulmadan izin verilmez");
        assert_eq!(gate(&format!("https://{old}"), true), None, "site adı program satırı sayılmaz");
    }

    #[test]
    fn site_names() {
        for (origin, name) in
            [("https://A.gov.tr", "a.gov.tr"), ("https://a.gov.tr:443", "a.gov.tr"), ("https://a.gov.tr:8443", "a.gov.tr:8443")]
        {
            assert_eq!(site(origin), name);
        }
    }
}
