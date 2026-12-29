// SPDX-License-Identifier: GPL-3.0-or-later
//! Çalışırken açılıp kapanabilen yerel kapılar.
use crate::locked;
use std::cell::Cell;
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const HANDSHAKE: Duration = Duration::from_secs(5);
const REQUEST: Duration = Duration::from_secs(20);

/// Toplam süre sınırı: yavaş veri gönderen bağlantı kaynak tutamaz.
pub struct Timed {
    stream: Arc<TcpStream>,
    deadline: Instant,
    /// Yanıt, süre dolduktan sonra da bir kez `REQUEST` süresi alır: kullanıcı site sorusunu yanıtlıyor olabilir.
    late: bool,
    /// Uzun süren bağlantı (WebSocket): toplam süre yerine bu sessizlik süresi uygulanır.
    idle: Rc<Cell<Option<Duration>>>,
}

impl Timed {
    /// (bu programdaki uç, karşı uç).
    pub fn ends(&self) -> std::io::Result<(SocketAddr, SocketAddr)> {
        Ok((self.stream.local_addr()?, self.stream.peer_addr()?))
    }

    /// Karşı taraf veri gönderdi mi: yalnızca kapıyı yoklayan program için soru sorulmaz.
    pub fn has_data(&self) -> bool {
        let Ok(left) = self.remaining() else { return false };
        self.stream.set_read_timeout(Some(left)).is_ok() && self.stream.peek(&mut [0]).is_ok_and(|n| n > 0)
    }

    /// Program izninin sorulduğu süre bağlantının süresinden düşülmez.
    pub fn renew(&mut self) {
        self.deadline = Instant::now() + HANDSHAKE;
    }

    /// Bağlantı kuruldu, istek bekleniyor.
    pub fn begin_request(&mut self) {
        (self.deadline, self.late) = (Instant::now() + REQUEST, true);
    }

    /// Bağlantı TLS'e verildikten sonra da sessizlik süresine geçirebilen tutamaç.
    pub fn idle(&self) -> Rc<Cell<Option<Duration>>> {
        self.idle.clone()
    }

    fn remaining(&self) -> std::io::Result<Duration> {
        self.deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or_else(|| ErrorKind::TimedOut.into())
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(match self.idle.get() {
            Some(silence) => silence,
            None => self.remaining()?,
        }))?;
        (&*self.stream).read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.late && self.remaining().is_err() {
            self.late = false;
            self.deadline = Instant::now() + REQUEST;
        }
        self.stream.set_write_timeout(Some(if self.idle.get().is_some() { REQUEST } else { self.remaining()? }))?;
        (&*self.stream).write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        (&*self.stream).flush()
    }
}

type Work = Arc<dyn Fn(Timed) + Send + Sync>;

/// Bir açık dönemin ortak durumu; kapatınca bu dönemin bütün bağlantıları kesilir.
#[derive(Default)]
struct Session {
    stopped: AtomicBool,
    next: AtomicU64,
    connections: Mutex<HashMap<u64, Arc<TcpStream>>>,
}

impl Session {
    fn disconnect(&self) {
        for connection in locked(&self.connections).values() {
            let _ = connection.shutdown(Shutdown::Both);
        }
    }
}

/// Bırakılınca (iş parçacığı çökse de) bağlantı yerini geri verir.
struct Slot {
    active: Arc<AtomicUsize>,
    session: Arc<Session>,
    id: u64,
}

impl Drop for Slot {
    fn drop(&mut self) {
        locked(&self.session.connections).remove(&self.id);
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Running {
    session: Arc<Session>,
    doors: Vec<(SocketAddr, JoinHandle<()>)>,
}

/// Başka imza programı kapıyı bıraktı mı diye bakma aralığı.
const RECHECK: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Mode {
    /// Kullanıcı kapattı: kapı denetlenmez.
    Off,
    /// Açılışta kapı başkasındaydı; boşalınca açılır.
    Yielded,
    /// Kullanıcı açtı ama kapı başkasında; boşalınca açılır.
    Waiting,
    On,
}

struct State {
    mode: Mode,
    /// Kapıyı tutan program; bilinmiyorsa "başka program".
    holder: String,
    running: Option<Running>,
}

pub struct Service {
    pub name: &'static str,
    addresses: Vec<String>,
    /// Kapı başına eş zamanlı bağlantı sınırı: birini doldurmak ötekini durdurmaz.
    limit: usize,
    work: Work,
    state: Mutex<State>,
    warning: Mutex<Option<&'static str>>,
}

impl Service {
    pub fn new(name: &'static str, addresses: Vec<String>, limit: usize, work: impl Fn(Timed) + Send + Sync + 'static) -> Self {
        Service {
            name,
            addresses,
            limit,
            work: Arc::new(work),
            state: Mutex::new(State { mode: Mode::Off, holder: String::new(), running: None }),
            warning: Mutex::new(None),
        }
    }

    /// Menüde servisin yanında görünür ve simgeyi kırmızı yapar. Değiştiyse true döner.
    pub fn warn(&self, text: Option<&'static str>) -> bool {
        std::mem::replace(&mut *locked(&self.warning), text) != text
    }

    /// Kullanıcının açık bıraktığı servis çalışamıyor ya da uyarısı var: PIN başka bir programa gidebilir.
    pub fn is_blocked(&self) -> bool {
        match self.mode() {
            Mode::Off => false,
            Mode::On => locked(&self.warning).is_some(),
            Mode::Yielded | Mode::Waiting => true,
        }
    }

    pub fn is_on(&self) -> bool {
        self.mode() == Mode::On
    }

    pub fn mode(&self) -> Mode {
        locked(&self.state).mode
    }

    /// Menüde görünen ad.
    pub fn label(&self) -> String {
        let state = locked(&self.state);
        match (state.mode, *locked(&self.warning)) {
            (Mode::On, Some(warning)) => format!("{} ({warning})", self.name),
            (Mode::Off | Mode::On, _) => self.name.into(),
            (Mode::Yielded, _) => format!("{} ({} kullanıyor)", self.name, state.holder),
            (Mode::Waiting, _) => format!("{} (sırada bekliyor, {} kullanıyor)", self.name, state.holder),
        }
    }

    /// Açılış: kapı başka bir imza programındaysa çekilir ve sırasını bekler.
    pub fn start(&self) -> bool {
        self.enter(&mut locked(&self.state), Mode::Yielded)
    }

    /// Menüden tıklama. Kapı başkasındaysa kullanıcıya gösterilecek uyarı döner.
    pub fn toggle(&self) -> Option<String> {
        let mut state = locked(&self.state);
        if matches!(state.mode, Mode::On | Mode::Waiting) {
            self.leave(&mut state);
            return None;
        }
        (!self.enter(&mut state, Mode::Waiting))
            .then(|| format!("{} açılamadı: başka bir program kullanıyor. O kapanınca Hokka devreye girer.", self.name))
    }

    /// Sırasını bekleyen servis, kapı boşaldıysa açılır. Kapatılmış servise dokunulmaz.
    /// Menü satırı değiştiyse true döner.
    fn retry(&self) -> bool {
        let mut state = locked(&self.state);
        let (mode, holder) = (state.mode, state.holder.clone());
        matches!(mode, Mode::Yielded | Mode::Waiting) && (self.enter(&mut state, mode) || state.holder != holder)
    }

    fn holder(&self) -> String {
        if let Some(name) = self.addresses.iter().filter_map(|a| a.parse().ok()).find_map(crate::karsi::listener) {
            return name;
        }
        "başka program".into()
    }

    fn enter(&self, state: &mut State, otherwise: Mode) -> bool {
        if state.running.is_some() {
            return true;
        }
        let Some(listeners) = self.bind() else {
            let holder = self.holder();
            if state.mode != otherwise || state.holder != holder {
                println!("Kapı başka bir programda ({holder}), boşalması bekleniyor: {}", self.name);
            }
            (state.mode, state.holder) = (otherwise, holder);
            return false;
        };
        let session = Arc::new(Session::default());
        let doors = listeners
            .into_iter()
            .map(|(address, listener)| {
                println!("Dinleniyor: {address} ({})", self.name);
                let (work, session, limit) = (self.work.clone(), session.clone(), self.limit);
                (address, std::thread::spawn(move || serve(listener, limit, &work, &session)))
            })
            .collect();
        *state = State { mode: Mode::On, holder: String::new(), running: Some(Running { session, doors }) };
        true
    }

    /// Adreslerden biri bile başka programdaysa hiçbiri alınmaz: iki imza programı aynı işi paylaşmaz.
    fn bind(&self) -> Option<Vec<(SocketAddr, TcpListener)>> {
        let open = || {
            let mut listeners = Vec::new();
            for a in &self.addresses {
                match TcpListener::bind(a).and_then(|l| Ok((l.local_addr()?, l))) {
                    Ok(l) => listeners.push(l),
                    // Windows, kapıyı paylaşıma kapatan program için PermissionDenied verir.
                    Err(e) if matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::PermissionDenied) => return None,
                    Err(e) => println!("{a} dinlenemedi ({}): {:?}", self.name, e.kind()),
                }
            }
            (!listeners.is_empty()).then_some(listeners)
        };
        // Bütün adresleri (0.0.0.0) dinleyen program Windows ve macOS'ta yukarıdaki denemeyi engellemez;
        // kapılar bırakılıp bağlanılarak anlaşılır.
        drop(open()?);
        // Windows kapalı kapıyı hemen bildirmez, süre dolana kadar beklenir: adresler aynı anda denenir.
        let addresses = self.addresses.iter().filter_map(|a| a.parse::<SocketAddr>().ok()).filter(|a| a.port() != 0);
        let taken = std::thread::scope(|t| {
            let tries: Vec<_> =
                addresses.map(|a| t.spawn(move || TcpStream::connect_timeout(&a, Duration::from_millis(150)).is_ok())).collect();
            tries.into_iter().any(|h| h.join().unwrap_or(false))
        });
        if taken { None } else { open() }
    }

    /// Kapıları bırakır ve süren bağlantıları keser. Dönünce kapı başka programa açıktır.
    fn leave(&self, state: &mut State) {
        state.mode = Mode::Off;
        let Some(old) = state.running.take() else { return };
        old.session.stopped.store(true, Ordering::SeqCst);
        old.session.disconnect();
        for (address, door) in old.doors {
            // Bekleyen accept yalnızca yeni bağlantıyla uyanır.
            if TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_ok() {
                let _ = door.join();
            }
        }
        println!("Kapatıldı: {}", self.name);
    }

    /// Süren bağlantıları keser; kapılar açık kalır.
    pub fn disconnect(&self) {
        if let Some(running) = &locked(&self.state).running {
            running.session.disconnect();
        }
    }

    #[doc(hidden)]
    pub fn local_addresses(&self) -> Vec<SocketAddr> {
        locked(&self.state).running.iter().flat_map(|r| r.doors.iter().map(|d| d.0)).collect()
    }
}

/// Bağlantı başına iş parçacığı.
fn serve(listener: TcpListener, limit: usize, work: &Work, session: &Arc<Session>) {
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        if session.stopped.load(Ordering::SeqCst) {
            return;
        }
        let Ok(stream) = incoming else {
            std::thread::sleep(Duration::from_millis(200));
            continue;
        };
        // Küçük paketler karşı tarafın onayını beklemesin: yanıt Linux'ta yaklaşık 40 ms erken varır.
        let _ = stream.set_nodelay(true);
        // Soket kopyalanmaz: Windows bunun için süreci yeniden açar, `bellek::harden` buna izin vermez.
        let stream = Arc::new(stream);
        let id = session.next.fetch_add(1, Ordering::SeqCst);
        locked(&session.connections).insert(id, stream.clone());
        let full = active.fetch_add(1, Ordering::SeqCst) >= limit;
        let slot = Slot { active: active.clone(), session: session.clone(), id };
        // Kapatma kayıttan hemen önce çalıştıysa bu bağlantıyı görmemiştir.
        if full || session.stopped.load(Ordering::SeqCst) {
            continue;
        }
        let work = work.clone();
        std::thread::spawn(move || {
            let _slot = slot;
            work(Timed { stream, deadline: Instant::now() + HANDSHAKE, late: false, idle: Rc::default() });
        });
    }
}

/// Sırasını bekleyen servisleri açar; `changed` bir servisin durumu değişince çağrılır.
pub fn watch(services: Vec<Arc<Service>>, changed: impl Fn() + Send + 'static) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(RECHECK);
            if services.iter().filter(|s| s.retry()).count() > 0 {
                changed();
            }
        }
    });
}
