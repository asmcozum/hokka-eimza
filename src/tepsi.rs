// SPDX-License-Identifier: GPL-3.0-or-later
//! Windows bildirim alanı simgesi ve menüsü.
pub use crate::bildirim::ask;
use crate::menu::{Action, Menu, NAME, Row};
use crate::surum;
use crate::{durum, locked, wide};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicPtr, Ordering::SeqCst};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const TRAY: u32 = WM_APP + 1;
const REFRESH: u32 = WM_APP + 2;
const ICON: u32 = 1;
/// build.rs'teki kaynak numaraları: kırmızı (exe simgesi) ve kart hazırken yeşil.
const RED: usize = 1;
const GREEN: usize = 2;

struct Tray {
    menu: Menu,
    /// Explorer yeniden başlayınca gelen ileti: simge yeniden eklenir.
    restarted: u32,
}

static STATE: OnceLock<Tray> = OnceLock::new();
static WINDOW: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(null_mut());

/// Pencere açılmadan istenen bildirimler; açılınca gösterilir.
static EARLY: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn copy(target: &mut [u16], text: &str) {
    let end = target.len() - 1;
    for (t, c) in target[..end].iter_mut().zip(text.encode_utf16()) {
        *t = c;
    }
}

/// `note`: simgenin yanında gösterilecek bildirim.
fn show(window: HWND, action: NOTIFY_ICON_MESSAGE, note: Option<&str>) {
    let icon = if STATE.get().is_some_and(|t| durum::ready(&t.menu.services)) { GREEN } else { RED };
    // SAFETY: yapı sıfırlanır, boyutu yazılır; metinler sabit dizilere NUL'suz taşmadan kopyalanır.
    unsafe {
        let mut data: NOTIFYICONDATAW = std::mem::zeroed();
        data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        data.hWnd = window;
        data.uID = ICON;
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        data.uCallbackMessage = TRAY;
        data.hIcon = LoadImageW(
            GetModuleHandleW(null()),
            icon as *const u16,
            IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON),
            GetSystemMetrics(SM_CYSMICON),
            LR_SHARED,
        );
        copy(&mut data.szTip, NAME);
        if let Some(note) = note {
            data.uFlags |= NIF_INFO;
            data.dwInfoFlags = NIIF_WARNING;
            copy(&mut data.szInfoTitle, "Hokka e-İmza");
            copy(&mut data.szInfo, note);
        }
        Shell_NotifyIconW(action, &data);
    }
}

/// `&` menüde kısayol harfi sayılır; sürücüden gelen adlarda çift yazılır.
fn add(menu: HMENU, flags: MENU_ITEM_FLAGS, id: usize, text: &str) {
    let text = wide(text.replace('&', "&&"));
    // SAFETY: menü bu iş parçacığında oluşturuldu, metin çağrı boyunca yaşar.
    unsafe { AppendMenuW(menu, flags, id, text.as_ptr()) };
}

/// Adresi veya dosyayı varsayılan programla açar.
pub fn open(target: &str) {
    let target = wide(target);
    // SAFETY: metinler NUL ile biter ve çağrı boyunca yaşar.
    unsafe { ShellExecuteW(null_mut(), wide("open").as_ptr(), target.as_ptr(), null(), null(), SW_SHOWNORMAL) };
}

/// Simgenin yanında bildirim gösterir.
pub fn notify(text: &str) {
    let mut early = locked(&EARLY);
    let window = WINDOW.load(SeqCst);
    if window.is_null() {
        early.push(text.into());
        return;
    }
    drop(early);
    show(window, NIM_MODIFY, Some(text));
}

fn number(actions: &mut Vec<Action>, action: Action) -> usize {
    actions.push(action);
    actions.len()
}

/// Satırları ekler; satırın kimliği `actions` içindeki sırasının bir fazlasıdır.
fn fill(menu: HMENU, rows: Vec<Row>, actions: &mut Vec<Action>) {
    for row in rows {
        match row {
            // SAFETY: menü bu iş parçacığında oluşturuldu.
            Row::Line => drop(unsafe { AppendMenuW(menu, MF_SEPARATOR, 0, null()) }),
            Row::Note(text) => add(menu, MF_GRAYED, 0, &text),
            Row::Item(text, action) => add(menu, MF_STRING, number(actions, action), &text),
            Row::Check(text, on, action) => add(menu, if on { MF_CHECKED } else { MF_UNCHECKED }, number(actions, action), &text),
            Row::Group(text, rows) => {
                // SAFETY: alt menü, bağlı olduğu menüyle birlikte yok edilir.
                let list = unsafe { CreatePopupMenu() };
                fill(list, rows, actions);
                add(menu, MF_POPUP, list as usize, &text);
            }
        }
    }
}

fn show_menu(window: HWND, tray: &Tray) {
    surum::opened(refresh);
    let mut actions = Vec::new();
    // SAFETY: menü burada oluşturulup burada yok edilir; pencere bu iş parçacığına aittir.
    let chosen = unsafe {
        let menu = CreatePopupMenu();
        fill(menu, tray.menu.rows(), &mut actions);
        let mut at = POINT { x: 0, y: 0 };
        GetCursorPos(&mut at);
        // One alınmazsa menü dışarı tıklayınca kapanmaz.
        SetForegroundWindow(window);
        let chosen = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, at.x, at.y, 0, window, null());
        PostMessageW(window, WM_NULL, 0, 0);
        DestroyMenu(menu);
        chosen as usize
    };
    match chosen.checked_sub(1).and_then(|i| actions.into_iter().nth(i)) {
        // SAFETY: pencere bu iş parçacığına aittir.
        Some(Action::Quit) => drop(unsafe { DestroyWindow(window) }),
        Some(action) => tray.menu.perform(action),
        None => {}
    }
}

unsafe extern "system" fn procedure(window: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if let Some(tray) = STATE.get() {
        if message == TRAY && matches!(l as u32, WM_RBUTTONUP | WM_LBUTTONUP) {
            show_menu(window, tray);
            return 0;
        }
        if message == REFRESH {
            show(window, NIM_MODIFY, None);
            return 0;
        }
        if message == tray.restarted {
            show(window, NIM_ADD, None);
            return 0;
        }
    }
    if message == WM_DESTROY {
        show(window, NIM_DELETE, None);
        // SAFETY: yalnızca bu iş parçacığının ileti döngüsünü bitirir.
        unsafe { PostQuitMessage(0) };
        return 0;
    }
    // SAFETY: işlenmeyen iletiler değiştirilmeden sisteme verilir.
    unsafe { DefWindowProcW(window, message, w, l) }
}

/// Durum değişti: simge yeniden seçilir. Menü zaten her açılışta yeniden kurulur.
pub fn refresh() {
    let window = WINDOW.load(SeqCst);
    if !window.is_null() {
        // SAFETY: başka iş parçacığından ileti bırakmak serbesttir; pencere kapanmışsa çağrı başarısız olur.
        unsafe { PostMessageW(window, REFRESH, 0, 0) };
    }
}

/// Simgeyi gösterir; kullanıcı çıkınca döner.
pub fn run(menu: Menu) {
    let class = wide("HokkaTepsi");
    // SAFETY: sınıf adı ve yapılar çağrılar boyunca yaşar; bütün çağrılar bu iş parçacığındadır.
    unsafe {
        let restarted = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
        let _ = STATE.set(Tray { menu, restarted });
        let instance = GetModuleHandleW(null());
        let mut kind: WNDCLASSW = std::mem::zeroed();
        kind.lpfnWndProc = Some(procedure);
        kind.hInstance = instance;
        kind.lpszClassName = class.as_ptr();
        RegisterClassW(&kind);
        // Görünmeyen ama üst düzey pencere: TaskbarCreated yalnızca üst düzey pencerelere gelir.
        let window = CreateWindowExW(
            0,
            class.as_ptr(),
            wide("Hokka e-İmza").as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if window.is_null() {
            println!("Tepsi simgesi oluşturulamadı; servis simgesiz çalışıyor.");
            loop {
                std::thread::park();
            }
        }
        show(window, NIM_ADD, None);
        let early = {
            let mut early = locked(&EARLY);
            WINDOW.store(window, SeqCst);
            std::mem::take(&mut *early)
        };
        // Simge eklenirken durum değişmiş olabilir.
        show(window, NIM_MODIFY, None);
        early.iter().for_each(|text| show(window, NIM_MODIFY, Some(text)));
        let mut message: MSG = std::mem::zeroed();
        while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
}
