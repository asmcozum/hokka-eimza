// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux tepsi simgesi (StatusNotifierItem: KDE, XFCE, Cinnamon; GNOME'da AppIndicator eklentisiyle).
use crate::durum;
use crate::menu::{Action, Menu, NAME, Row};
use crate::onay;
use crate::surum;
use crate::zaman::Moment;
use ksni::blocking::{Handle, TrayMethods};
use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
use ksni::{Icon, MenuItem, ToolTip};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{OnceLock, mpsc};
use std::time::Duration;

struct Tray {
    menu: Menu,
    quit: mpsc::Sender<()>,
}

static HANDLE: OnceLock<Handle<Tray>> = OnceLock::new();

/// Durum değişti: açık menü ve simge yeniden çizilir.
pub fn refresh() {
    if let Some(handle) = HANDLE.get() {
        handle.update(|_| ());
    }
}

/// Program ayrı çalışır; bitince artığı kalmasın diye beklenir.
fn launch(program: &'static str, args: &[&str]) {
    match crate::ayar::command(program).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
        Ok(mut child) => drop(std::thread::spawn(move || child.wait())),
        Err(e) => println!("{program} çalıştırılamadı: {:?}", e.kind()),
    }
}

/// Adresi veya dosyayı varsayılan programla açar.
pub fn open(target: &str) {
    launch("xdg-open", &[target]);
}

/// Masaüstü bildirimi.
pub fn notify(text: &str) {
    launch("notify-send", &["-a", "Hokka", "-i", "hokka", "Hokka e-İmza", text]);
}

const NOTIFICATIONS: &str = "org.freedesktop.Notifications";
const NOTIFICATIONS_PATH: &str = "/org/freedesktop/Notifications";
/// Yanıtlanmayan soru bu süre sonunda kapatılır.
const LIFE: Duration = Duration::from_secs(300);

/// Sitenin karta erişimini düğmeli bildirimle sorar; menüden de yanıtlanabilir.
pub fn ask(site: &str) -> Option<bool> {
    question(site).unwrap_or_else(|e| {
        println!("Bildirimle sorulamadı, menüden izin verilebilir: {e}");
        None
    })
}

fn question(site: &str) -> zbus::Result<Option<bool>> {
    use zbus::zvariant::Value;
    // Yanıt vermeyen bildirim sunucusu beklenmez.
    let bus = zbus::blocking::connection::Builder::session()?.method_timeout(Duration::from_secs(10)).build()?;
    let server = zbus::blocking::Proxy::new(&bus, NOTIFICATIONS, NOTIFICATIONS_PATH, NOTIFICATIONS)?;
    // Yanıt, bildirim gösterilir gösterilmez gelebilir: önce dinlenir.
    let signals = server.receive_all_signals()?;
    let actions = ["evet", onay::YES, "hayir", onay::NO];
    let (title, text) = onay::question(site);
    let hints = HashMap::from([("urgency", Value::U8(2)), ("desktop-entry", Value::from("hokka"))]);
    let id: u32 = server.call("Notify", &("Hokka e-İmza", 0u32, "hokka", title, text, &actions[..], hints, 0i32))?;
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        if let Some(answer) = signals.filter_map(|s| reply(&s, id)).next() {
            let _ = send.send(answer);
        }
    });
    let answer = wait_answer(&receive, LIFE, || onay::pending().as_deref() == Some(site));
    let _: zbus::Result<()> = server.call("CloseNotification", &(id,));
    // Dinleyen iş parçacığı bağlantıyla birlikte biter.
    let _ = bus.close();
    Ok(answer)
}

/// Bizim sorumuzun yanıtı; `Some(None)`: yanıtlanmadan kapandı.
fn reply(signal: &zbus::Message, id: u32) -> Option<Option<bool>> {
    let (header, body) = (signal.header(), signal.body());
    match header.member()?.as_str() {
        "ActionInvoked" => match body.deserialize::<(u32, String)>().ok()? {
            (n, key) if n == id && key == "evet" => Some(Some(true)),
            (n, key) if n == id && key == "hayir" => Some(Some(false)),
            _ => None,
        },
        "NotificationClosed" => (body.deserialize::<(u32, u32)>().ok()?.0 == id).then_some(None),
        _ => None,
    }
}

/// Yanıt gelene, soru menüden yanıtlanana (`wanted`) ya da süre dolana kadar bekler.
fn wait_answer(receive: &mpsc::Receiver<Option<bool>>, life: Duration, wanted: impl Fn() -> bool) -> Option<bool> {
    let shown = Moment::now();
    loop {
        match receive.recv_timeout(Duration::from_millis(300)) {
            Ok(answer) => return answer,
            Err(mpsc::RecvTimeoutError::Timeout) if wanted() && shown.elapsed() < life => {}
            Err(_) => return None,
        }
    }
}

/// `_` menüde kısayol harfi sayılır; sürücüden gelen adlarda çift yazılır.
fn text(label: &str) -> String {
    label.replace('_', "__")
}

fn activate(action: Action) -> Box<dyn Fn(&mut Tray) + Send> {
    Box::new(move |tray| match &action {
        Action::Quit => drop(tray.quit.send(())),
        action => tray.menu.perform(action.clone()),
    })
}

fn draw(row: Row) -> MenuItem<Tray> {
    match row {
        Row::Line => MenuItem::Separator,
        Row::Note(label) => StandardItem { label: text(&label), enabled: false, ..Default::default() }.into(),
        Row::Item(label, action) => StandardItem { label: text(&label), activate: activate(action), ..Default::default() }.into(),
        Row::Check(label, checked, action) => {
            CheckmarkItem { label: text(&label), checked, activate: activate(action), ..Default::default() }.into()
        }
        Row::Group(label, rows) => {
            SubMenu { label: text(&label), submenu: rows.into_iter().map(draw).collect(), ..Default::default() }.into()
        }
    }
}

impl ksni::Tray for Tray {
    /// Sol tık da menüyü açar.
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "hokka".into()
    }

    fn title(&self) -> String {
        NAME.into()
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        let icon = |size: i32, data: &[u8]| Icon { width: size, height: size, data: data.to_vec() };
        if durum::ready(&self.menu.services) {
            return vec![
                icon(32, include_bytes!(concat!(env!("OUT_DIR"), "/hokka-hazir-32.argb"))),
                icon(64, include_bytes!(concat!(env!("OUT_DIR"), "/hokka-hazir-64.argb"))),
            ];
        }
        vec![
            icon(32, include_bytes!(concat!(env!("OUT_DIR"), "/hokka-32.argb"))),
            icon(64, include_bytes!(concat!(env!("OUT_DIR"), "/hokka-64.argb"))),
        ]
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip { title: NAME.into(), ..Default::default() }
    }

    fn menu_about_to_show(&mut self) {
        surum::opened(refresh);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        self.menu.rows().into_iter().map(draw).collect()
    }
}

/// Simgeyi gösterir; kullanıcı çıkınca döner. Tepsi sonradan açılırsa simge o zaman görünür.
pub fn run(menu: Menu) {
    let (quit, wait) = mpsc::channel();
    let _open = quit.clone(); // simge oluşmasa da kanal kapanmasın
    match (Tray { menu, quit }).assume_sni_available(true).spawn() {
        Ok(handle) => {
            let _ = HANDLE.set(handle);
            refresh();
        }
        Err(e) => println!("Tepsi simgesi oluşturulamadı; servis simgesiz çalışıyor: {e}"),
    }
    let session = session_file().filter(|f| !session_ended(f));
    // Çıkış seçilene veya masaüstü oturumu kapanana kadar.
    while wait.recv_timeout(Duration::from_secs(2)).is_err() {
        if session.as_deref().is_some_and(session_ended) {
            println!("Oturum kapandı.");
            break;
        }
    }
}

/// Oturumun logind kaydı. Bazı masaüstleri oturum kapanırken programları kapatmaz.
fn session_file() -> Option<PathBuf> {
    let id = std::env::var("XDG_SESSION_ID").ok().filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))?;
    Some(Path::new("/run/systemd/sessions").join(id))
}

fn session_ended(file: &Path) -> bool {
    match std::fs::read_to_string(file) {
        Ok(text) => text.lines().any(|l| l == "STATE=closing"),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unanswered_question_ends() {
        let (send, receive) = mpsc::channel();
        assert_eq!(wait_answer(&receive, Duration::ZERO, || true), None, "süre doldu");
        assert_eq!(wait_answer(&receive, LIFE, || false), None, "menüden yanıtlandı");
        send.send(Some(true)).unwrap();
        assert_eq!(wait_answer(&receive, LIFE, || true), Some(true));
        drop(send);
        assert_eq!(wait_answer(&receive, LIFE, || true), None, "bildirim sunucusu kapandı");
    }

    #[test]
    fn session_end() {
        let file = std::env::temp_dir().join(format!("hokka-oturum-{}", std::process::id()));
        assert!(session_ended(&file));
        for (state, ended) in [("active", false), ("online", false), ("closing", true)] {
            std::fs::write(&file, format!("UID=1000\nSTATE={state}\nREMOTE=0\n")).unwrap();
            assert_eq!(session_ended(&file), ended, "{state}");
        }
        std::fs::remove_file(&file).unwrap();
    }
}
