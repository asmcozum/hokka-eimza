// SPDX-License-Identifier: GPL-3.0-or-later
//! Site ve program iznini Windows bildirimiyle sorar: Onayla / Reddet.
use crate::{onay, wide};
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};
use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{
    NotificationSetting, ToastActivatedEventArgs, ToastDismissalReason, ToastNotification, ToastNotificationManager,
};
use windows::core::{Error, HRESULT, HSTRING, Interface, Result};
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, REG_SZ, RegDeleteTreeW, RegSetKeyValueW};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// Windows bildirimin sahibini bu kayıttan tanır.
const ID: &str = "Hokka.eImza";
const KEY: &str = r"Software\Classes\AppUserModelId\Hokka.eImza";
const ICON: &[u8] = include_bytes!("../packaging/hokka.png");
/// Yanıtlanmayan bildirim bu süre sonunda kapatılır.
const LIFE: Duration = Duration::from_secs(300);

enum Reply {
    Button(String),
    Closed,
    Failed,
}

fn set(name: &str, value: &str) {
    let (key, name, value) = (wide(KEY), wide(name), wide(value));
    // SAFETY: metinler NUL ile biter; boyut NUL dahil bayt sayısıdır.
    unsafe {
        RegSetKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), REG_SZ, value.as_ptr().cast(), (value.len() * 2) as u32)
    };
}

fn icon() -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join(r"Hokka\hokka.png");
    std::fs::create_dir_all(path.parent()?).ok()?;
    std::fs::write(&path, ICON).ok()?;
    Some(path)
}

/// Bildirim kaydını yazar ve önceki çalışmadan kalan yanıtsız soruları ekrandan kaldırır.
pub fn register() {
    set("DisplayName", "Hokka e-İmza");
    if let Some(path) = icon() {
        set("IconUri", &path.to_string_lossy());
    }
    clear();
}

fn clear() {
    let _ = ToastNotificationManager::History().and_then(|h| h.ClearWithId(&HSTRING::from(ID)));
}

/// Bildirim kaydını siler (`--kaldir`).
pub fn unregister() {
    clear();
    let key = wide(KEY);
    // SAFETY: metin NUL ile biter; yalnızca Hokka'nın kendi anahtarı silinir.
    unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, key.as_ptr()) };
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// `reminder`: yanıtlanana kadar ekranda kalır.
fn content(site: &str) -> Result<XmlDocument> {
    let (title, text) = onay::question(site);
    let document = XmlDocument::new()?;
    document.LoadXml(&HSTRING::from(format!(
        "<toast scenario=\"reminder\"><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual>\
         <actions><action content=\"{}\" arguments=\"evet\"/><action content=\"{}\" arguments=\"hayir\"/></actions></toast>",
        escape(&title), escape(&text), onay::YES, onay::NO)))?;
    Ok(document)
}

fn listen(toast: &ToastNotification, reply: &Sender<Reply>) -> Result<()> {
    let (clicked, closed, failed) = (reply.clone(), reply.clone(), reply.clone());
    toast.Activated(&TypedEventHandler::new(move |_, detail: windows::core::Ref<windows::core::IInspectable>| {
        let button = detail.ok().and_then(|d| d.cast::<ToastActivatedEventArgs>()).and_then(|d| d.Arguments());
        let _ = clicked.send(Reply::Button(button.map(|b| b.to_string_lossy()).unwrap_or_default()));
        Ok(())
    }))?;
    toast.Dismissed(&TypedEventHandler::new(
        move |_, detail: windows::core::Ref<windows::UI::Notifications::ToastDismissedEventArgs>| {
            // Süresi dolan bildirim, bildirim merkezinden yanıtlanabilir.
            if detail.ok().and_then(|d| d.Reason()) != Ok(ToastDismissalReason::TimedOut) {
                let _ = closed.send(Reply::Closed);
            }
            Ok(())
        },
    ))?;
    toast.Failed(&TypedEventHandler::new(move |_, _| {
        let _ = failed.send(Reply::Failed);
        Ok(())
    }))?;
    Ok(())
}

fn notify(site: &str) -> Result<Option<bool>> {
    let refused = || Error::from(HRESULT(0x8007_0005_u32 as i32));
    let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(ID))?;
    // İlk bildirimden önce ayar okunamayabilir; o zaman açık sayılır.
    if notifier.Setting().is_ok_and(|s| s != NotificationSetting::Enabled) {
        return Err(refused());
    }
    let end = Instant::now() + LIFE;
    loop {
        let toast = ToastNotification::CreateToastNotification(&content(site)?)?;
        let (send, receive) = channel();
        listen(&toast, &send)?;
        notifier.Show(&toast)?;
        let reply = loop {
            match receive.recv_timeout(Duration::from_millis(300)) {
                Ok(reply) => break reply,
                // Menüden yanıtlanan soru kapatılır.
                Err(RecvTimeoutError::Timeout) if Instant::now() < end && onay::pending().as_deref() == Some(site) => {}
                Err(_) => break Reply::Closed,
            }
        };
        let _ = notifier.Hide(&toast);
        match reply {
            Reply::Button(b) if b == "evet" => return Ok(Some(true)),
            Reply::Button(b) if b == "hayir" => return Ok(Some(false)),
            // Düğme yerine bildirimin kendisine tıklandı: soru yeniden gösterilir.
            Reply::Button(_) => {}
            Reply::Closed => return Ok(None),
            Reply::Failed => return Err(refused()),
        }
    }
}

/// `None`: soru yanıtlanmadan kapandı.
pub fn ask(site: &str) -> Option<bool> {
    notify(site).unwrap_or_else(|e| {
        println!("Bildirim gösterilemedi, pencereyle soruluyor: {:#010x}", e.code().0);
        let (title, text) = onay::question(site);
        let (text, title) = (wide(format!("{title}\n\n{text}\n\nOnaylıyor musunuz?")), wide("Hokka e-İmza"));
        let style = MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION | MB_TOPMOST | MB_SETFOREGROUND;
        // SAFETY: iki metin de NUL ile biter ve çağrı boyunca yaşar.
        match unsafe { MessageBoxW(null_mut(), text.as_ptr(), title.as_ptr(), style) } {
            IDYES => Some(true),
            IDNO => Some(false),
            _ => None,
        }
    })
}
