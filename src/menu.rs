// SPDX-License-Identifier: GPL-3.0-or-later
//! Tepsi menüsünün içeriği ve işlemleri; bütün sistemlerde aynıdır, sistemler yalnızca çizer.
//! Ad, T.C. kimlik no, seri no gibi kişisel veri gösterilmez.
use crate::kartlar::Lines;
use crate::servis::Service;
use crate::surum::{self, State};
use crate::{gunluk, locked, onay, tepsi};
use std::sync::Arc;

pub const NAME: &str = concat!("Hokka e-İmza ", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    CheckVersion,
    OpenReleases,
    InstallDriver,
    Service(usize),
    Allow(String),
    Site(String),
    Log,
    Quit,
}

#[derive(Debug, PartialEq)]
pub enum Row {
    Line,
    Note(String),
    Item(String, Action),
    Check(String, bool, Action),
    Group(String, Vec<Row>),
}

pub struct Menu {
    pub services: Vec<Arc<Service>>,
    pub cards: Lines,
}

impl Menu {
    pub fn rows(&self) -> Vec<Row> {
        let note = |text: &str| Row::Note(text.into());
        let (status, action) = match surum::state() {
            State::Current => ("güncel".into(), Action::OpenReleases),
            State::Newer(v) => (format!("yeni sürüm var: {v}"), Action::OpenReleases),
            State::Unknown => ("güncellik bilinmiyor".to_string(), Action::CheckVersion),
        };
        let mut rows = vec![Row::Item(format!("{NAME} ({status})"), action), Row::Line, note("Takılı e-imzalar")];
        match locked(&self.cards).as_deref() {
            None => rows.push(note("    Okunuyor…")),
            Some([]) => rows.push(note("    Takılı e-imza yok")),
            Some(cards) => rows.extend(cards.iter().map(|c| Row::Note(format!("    {c}")))),
        }
        if crate::driver::download::state() == crate::driver::download::State::Failed {
            rows.push(Row::Item("AKİS sürücüsünü yeniden indir".into(), Action::InstallDriver));
        }
        rows.extend([Row::Line, note("e-İmza servisleri (açmak veya kapatmak için tıklayın)")]);
        rows.extend(self.services.iter().enumerate().map(|(i, s)| Row::Check(s.label(), s.is_on(), Action::Service(i))));
        rows.push(Row::Line);
        if let Some(site) = onay::pending() {
            rows.push(Row::Item(format!("{}: {}", onay::YES, onay::label(&site)), Action::Allow(site)));
        }
        let (programs, sites): (Vec<_>, Vec<_>) = onay::sites().into_iter().partition(|(entry, _)| onay::is_program(entry));
        let check = |(entry, yes): (String, bool)| Row::Check(onay::label(&entry), yes, Action::Site(entry));
        let mut list = vec![note(if sites.is_empty() {
            "e-İmzanıza erişen site yok"
        } else {
            "e-İmzanıza erişen siteler (değiştirmek için tıklayın)"
        })];
        list.extend(sites.into_iter().map(check));
        rows.push(Row::Group("Siteler".into(), list));
        if !programs.is_empty() {
            let mut list = vec![note("e-İmzanıza erişen programlar (değiştirmek için tıklayın)")];
            list.extend(programs.into_iter().map(check));
            rows.push(Row::Group("Programlar".into(), list));
        }
        if gunluk::path().is_some() {
            rows.push(Row::Item("Kayıtlar".into(), Action::Log));
        }
        rows.push(Row::Item("Çıkış".into(), Action::Quit));
        rows
    }

    /// Menü iş parçacığını bekletmeden yapılır. Çıkış sisteme özgüdür, burada işlenmez.
    pub fn perform(&self, action: Action) {
        let services = self.services.clone();
        std::thread::spawn(move || {
            match action {
                Action::CheckVersion => surum::requested(tepsi::refresh),
                Action::OpenReleases => tepsi::open(surum::PAGE),
                Action::InstallDriver => crate::driver::download::start(true),
                Action::Service(i) => {
                    if let Some(warning) = services.get(i).and_then(|s| s.toggle()) {
                        tepsi::notify(&warning);
                    }
                }
                Action::Allow(site) => {
                    onay::answer(&site, Some(true));
                }
                Action::Site(site) => {
                    // Site izni her istekte, program izni ise yalnızca bağlanırken sorulur: açık bağlantılar kesilir.
                    if !onay::toggle(&site) && onay::is_program(&site) {
                        services.iter().for_each(|s| s.disconnect());
                    }
                }
                Action::Log => {
                    if let Some(path) = gunluk::path() {
                        tepsi::open(&path.to_string_lossy());
                    }
                }
                Action::Quit => {}
            }
            tepsi::refresh();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_rows_everywhere() {
        let service = Arc::new(Service::new("Deneme", vec!["127.0.0.1:0".into()], 1, |_| {}));
        let menu = Menu { services: vec![service.clone()], cards: Lines::default() };
        assert!(service.start());
        let rows = menu.rows();
        assert!(matches!(&rows[0], Row::Item(text, _) if text.starts_with(NAME)));
        assert!(rows.contains(&Row::Note("    Okunuyor…".into())));
        assert!(rows.contains(&Row::Check("Deneme".into(), true, Action::Service(0))));
        assert_eq!(rows.last(), Some(&Row::Item("Çıkış".into(), Action::Quit)));
        *locked(&menu.cards) = Some(vec!["Okuyucu (geçerli)".into()]);
        assert!(menu.rows().contains(&Row::Note("    Okuyucu (geçerli)".into())));
        menu.perform(Action::Service(0));
        let started = std::time::Instant::now();
        while service.is_on() && started.elapsed().as_secs() < 5 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(menu.rows().contains(&Row::Check("Deneme".into(), false, Action::Service(0))));
    }
}
