// SPDX-License-Identifier: GPL-3.0-or-later
//! macOS menü çubuğu simgesi. Sorular ve uyarılar sistemin uyarı penceresiyle gösterilir.
use crate::menu::{Action, Menu, NAME, Row};
use crate::zaman::Moment;
use crate::{durum, onay, surum};
use core_foundation::base::TCFType;
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::{CFString, CFStringRef};
use core_foundation_sys::user_notification::*;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2::{AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::*;
use objc2_foundation::{NSData, NSObject, NSObjectProtocol, NSPoint, NSSize, NSString};
use std::cell::{OnceCell, RefCell};
use std::ffi::c_void;
use std::process::{Command, Stdio};
use std::ptr::null;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

/// Yanıtlanmayan soru bu süre sonunda kapanır.
const LIFE: u64 = 300;
/// Menü çubuğu simgesinin kenarı.
const SIZE: f64 = 18.0;

/// Açık soru pencereleri; program kapanırken onlar da kapatılır.
static OPEN: AtomicUsize = AtomicUsize::new(0);
static QUITTING: AtomicBool = AtomicBool::new(false);

struct State {
    menu: Menu,
    item: Retained<NSStatusItem>,
    red: Retained<NSImage>,
    green: Retained<NSImage>,
    /// Açık menüdeki işlemler; satırın `tag` değeri buradaki sırasıdır.
    actions: RefCell<Vec<Action>>,
}

define_class!(
    // SAFETY: NSObject alt sınıflardan bir şey istemez; Drop yoktur.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "HokkaTepsi"]
    #[ivars = State]
    struct Tray;

    // SAFETY: NSObjectProtocol ek koşul getirmez.
    unsafe impl NSObjectProtocol for Tray {}

    // SAFETY: imza NSMenuDelegate'teki ile aynıdır.
    unsafe impl NSMenuDelegate for Tray {
        #[unsafe(method(menuNeedsUpdate:))]
        fn needs_update(&self, menu: &NSMenu) {
            surum::opened(refresh);
            self.ivars().actions.borrow_mut().clear();
            menu.removeAllItems();
            self.fill(menu, self.ivars().menu.rows());
        }
    }

    impl Tray {
        // SAFETY: imza, hedef-işlem yönteminin beklediği gibidir.
        #[unsafe(method(chosen:))]
        fn chosen(&self, item: &NSMenuItem) {
            let action = usize::try_from(item.tag()).ok().and_then(|i| self.ivars().actions.borrow().get(i).cloned());
            match action {
                Some(Action::Quit) => stop(self.mtm()),
                Some(action) => self.ivars().menu.perform(action),
                None => {}
            }
        }
    }
);

impl Tray {
    fn new(mtm: MainThreadMarker, menu: Menu) -> Retained<Self> {
        let state = State {
            menu,
            item: NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength),
            red: image(include_bytes!("../packaging/hokka.png")),
            green: image(include_bytes!("../packaging/hokka-hazir.png")),
            actions: RefCell::default(),
        };
        let this = Self::alloc(mtm).set_ivars(state);
        // SAFETY: NSObject'in init yöntemi bu imzadadır.
        unsafe { msg_send![super(this), init] }
    }

    fn fill(&self, menu: &NSMenu, rows: Vec<Row>) {
        for row in rows {
            let item = match row {
                Row::Line => NSMenuItem::separatorItem(self.mtm()),
                Row::Note(text) => {
                    let item = self.item(&text, None);
                    item.setEnabled(false);
                    item
                }
                Row::Item(text, action) => self.item(&text, Some(action)),
                Row::Check(text, on, action) => {
                    let item = self.item(&text, Some(action));
                    item.setState(if on { NSControlStateValueOn } else { NSControlStateValueOff });
                    item
                }
                Row::Group(text, rows) => {
                    let (item, list) = (self.item(&text, None), NSMenu::new(self.mtm()));
                    list.setAutoenablesItems(false);
                    self.fill(&list, rows);
                    item.setSubmenu(Some(&list));
                    item
                }
            };
            menu.addItem(&item);
        }
    }

    fn item(&self, text: &str, action: Option<Action>) -> Retained<NSMenuItem> {
        let selector = action.is_some().then_some(sel!(chosen:));
        // SAFETY: `chosen:` bu sınıfta tanımlıdır.
        let item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                NSMenuItem::alloc(self.mtm()),
                &NSString::from_str(text),
                selector,
                &NSString::new(),
            )
        };
        if let Some(action) = action {
            let target: &AnyObject = self;
            // SAFETY: nesne program boyunca yaşar.
            unsafe { item.setTarget(Some(target)) };
            let mut actions = self.ivars().actions.borrow_mut();
            item.setTag(actions.len() as isize);
            actions.push(action);
        }
        item
    }

    fn redraw(&self) {
        let state = self.ivars();
        if let Some(button) = state.item.button(self.mtm()) {
            button.setImage(Some(if durum::ready(&state.menu.services) { &state.green } else { &state.red }));
        }
    }
}

fn image(png: &[u8]) -> Retained<NSImage> {
    let image = NSImage::initWithData(NSImage::alloc(), &NSData::with_bytes(png)).expect("simge");
    image.setSize(NSSize::new(SIZE, SIZE));
    image
}

/// Döngü ancak bir olaydan sonra durur; bunun için boş bir olay eklenir.
fn stop(mtm: MainThreadMarker) {
    let app = NSApplication::sharedApplication(mtm);
    app.stop(None);
    let event = NSEvent::otherEventWithType_location_modifierFlags_timestamp_windowNumber_context_subtype_data1_data2(
        NSEventType::ApplicationDefined,
        NSPoint::ZERO,
        NSEventModifierFlags::empty(),
        0.0,
        0,
        None,
        0,
        0,
        0,
    );
    if let Some(event) = event {
        app.postEvent_atStart(&event, true);
    }
}

thread_local! {
    static TRAY: OnceCell<Retained<Tray>> = const { OnceCell::new() };
}

unsafe extern "C" {
    static _dispatch_main_q: c_void;
    fn dispatch_async_f(queue: *const c_void, context: *mut c_void, work: extern "C" fn(*mut c_void));
}

extern "C" fn redraw(_: *mut c_void) {
    TRAY.with(|t| {
        if let Some(tray) = t.get() {
            tray.redraw();
        }
    });
}

/// Durum değişti: simge ana iş parçacığında yeniden seçilir. Menü zaten her açılışta yeniden kurulur.
pub fn refresh() {
    // SAFETY: kuyruk süreç boyunca yaşar; işlev bağlam kullanmaz.
    unsafe { dispatch_async_f(&raw const _dispatch_main_q, std::ptr::null_mut(), redraw) };
}

/// Simgeyi gösterir; kullanıcı çıkınca döner.
pub fn run(menu: Menu) {
    let mtm = MainThreadMarker::new().expect("ana iş parçacığı");
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let tray = Tray::new(mtm, menu);
    let list = NSMenu::new(mtm);
    list.setAutoenablesItems(false);
    list.setDelegate(Some(ProtocolObject::from_ref(&*tray)));
    tray.ivars().item.setMenu(Some(&list));
    if let Some(button) = tray.ivars().item.button(mtm) {
        button.setToolTip(Some(&NSString::from_str(NAME)));
    }
    tray.redraw();
    TRAY.with(|t| drop(t.set(tray)));
    app.run();
    QUITTING.store(true, SeqCst);
    let left = Moment::now();
    while OPEN.load(SeqCst) > 0 && left.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Adresi veya dosyayı varsayılan programla açar.
pub fn open(target: &str) {
    let status =
        Command::new("/usr/bin/open").arg(target).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    if !status.is_ok_and(|s| s.success()) {
        println!("Açılamadı: {target}");
    }
}

/// Uyarı penceresi; yanıt beklenmez.
pub fn notify(text: &str) {
    let [title, text] = ["Hokka e-İmza", text].map(CFString::new);
    // SAFETY: metinler çağrı boyunca yaşar; boş bırakılan adresler ve düğme isteğe bağlıdır.
    unsafe {
        CFUserNotificationDisplayNotice(
            0.0,
            kCFUserNotificationCautionAlertLevel,
            null(),
            null(),
            null(),
            title.as_concrete_TypeRef(),
            text.as_concrete_TypeRef(),
            null(),
        )
    };
}

/// İki düğmeli soru. Enter tuşu `no` düğmesine basar. `None`: yanıtlanmadan ya da `wanted` bitince kapandı.
pub fn choose(title: &str, text: &str, yes: &str, no: &str, wanted: impl Fn() -> bool) -> Option<bool> {
    // SAFETY: anahtarlar sistemin sabitleridir.
    let key = |k: CFStringRef| unsafe { CFString::wrap_under_get_rule(k) };
    // SAFETY: sistem sabitleri okunur.
    let keys = unsafe {
        [
            kCFUserNotificationAlertHeaderKey,
            kCFUserNotificationAlertMessageKey,
            kCFUserNotificationDefaultButtonTitleKey,
            kCFUserNotificationAlternateButtonTitleKey,
        ]
    };
    let pairs: Vec<_> = keys.into_iter().map(key).zip([title, text, no, yes].map(CFString::new)).collect();
    let (content, mut failed) = (CFDictionary::from_CFType_pairs(&pairs), 0);
    // SAFETY: sözlük çağrı boyunca yaşar; dönen nesne aşağıda bir kez bırakılır.
    let window = unsafe {
        CFUserNotificationCreate(null(), 0.0, kCFUserNotificationCautionAlertLevel, &mut failed, content.as_concrete_TypeRef())
    };
    if window.is_null() {
        println!("Soru penceresi açılamadı: {failed}");
        return None;
    }
    OPEN.fetch_add(1, SeqCst);
    let shown = Moment::now();
    let answer = loop {
        let mut flags = 0;
        // SAFETY: pencere açıktır; süre dolunca sıfırdan farklı değer döner.
        if unsafe { CFUserNotificationReceiveResponse(window, 0.3, &mut flags) } == 0 {
            // Alt iki bit basılan düğmedir.
            break match flags & 3 {
                n if n == kCFUserNotificationDefaultResponse => Some(false),
                n if n == kCFUserNotificationAlternateResponse => Some(true),
                _ => None,
            };
        }
        if !wanted() || QUITTING.load(SeqCst) || shown.elapsed().as_secs() >= LIFE {
            // SAFETY: pencere açıktır.
            unsafe { CFUserNotificationCancel(window) };
            break None;
        }
    };
    // SAFETY: nesne yukarıda oluşturuldu ve bir kez bırakılır.
    unsafe { core_foundation_sys::base::CFRelease(window as _) };
    OPEN.fetch_sub(1, SeqCst);
    answer
}

/// Sitenin karta erişimini sorar; menüden de yanıtlanabilir.
pub fn ask(site: &str) -> Option<bool> {
    let (title, text) = onay::question(site);
    choose(&title, &text, onay::YES, onay::NO, || onay::pending().as_deref() == Some(site))
}
