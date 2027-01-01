//! C ABI over `owly_awdl::Node`. `awdl.h` has the contract.
//! Times and retries follow owly-awdl's own driver, without its thread and clock.
#![no_std]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_int, c_void};
use core::ptr;
use owly_awdl::sync::{PERIOD_US, SLOT_US, UNICAST_GUARD_US};
use owly_awdl::{
    Action, Channel, Config, Frame, Input, Ipv6Packet, MacAddr, Node, Presence, RadioConstraints,
    TxRate, Time, UNICAST_QUEUE,
};

mod c {
    use super::c_void;
    unsafe extern "C" {
        pub fn malloc(size: usize) -> *mut c_void;
        pub fn free(p: *mut c_void);
        pub fn abort() -> !;
    }
}

/// Aligned to 16, which is all that malloc promises and more than anything here needs.
struct Malloc;
unsafe impl GlobalAlloc for Malloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() > 16 {
            return ptr::null_mut();
        }
        unsafe { c::malloc(l.size()).cast() }
    }
    unsafe fn dealloc(&self, p: *mut u8, _: Layout) {
        unsafe { c::free(p.cast()) }
    }
}
#[global_allocator]
static MALLOC: Malloc = Malloc;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { c::abort() }
}

const OK: c_int = 0;
const ARGUMENT: c_int = -120;
const CLOCK: c_int = -121;
const FULL: c_int = -122;
const NO_PEER: c_int = -123;

const PEER_UP: c_int = 1;
const PEER_DOWN: c_int = 2;
const PACKET: c_int = 3;

const TIME_MAX: u64 = 1 << 62;
const GAP_MAX: u64 = 3_600_000_000;
const RECEIVE_LATE: u64 = 100_000;
const PACKET_MAX: usize = 1500;
const EVENTS: usize = 256;
const ACTIONS: usize = 8;
/// An action frame announces the schedule as of its time, so it is soon wrong.
const ACTION_LATE: u64 = UNICAST_GUARD_US;
const MULTICAST_LATE: u64 = 100_000;
const UNICAST_LATE: u64 = 2_000_000;
/// Between echoes that keep a peer awake.
const ECHO: u64 = 20_000;
/// That of Owly's own echoes, so the node keeps the answers to itself.
const ECHO_ID: u16 = 0x4f77;

#[repr(C)]
pub struct CConfig {
    mac: [u8; 6],
    channel: u8,
    shared: u8,
    rssi_min: i8,
    accept_addba: u8,
    name: [u8; 32],
}

#[repr(C)]
pub struct CFrame {
    data: *const u8,
    length: usize,
    at: u64,
    until: u64,
    to: [u8; 6],
    channel: u8,
    rate: u8,
    no_ack: u8,
}

#[repr(C)]
pub struct CEvent {
    kind: c_int,
    mac: [u8; 6],
    data: *const u8,
    length: usize,
    rssi: i8,
}

#[repr(C)]
pub struct CStatus {
    master: [u8; 6],
    slot: u8,
    slot_left: u32,
    peers: u32,
    sent: u64,
    received: u64,
    malformed: u64,
    dropped: u64,
    late: u64,
    echoes: u64,
    offset: i64,
}

#[repr(C)]
pub struct CPeer {
    mac: [u8; 6],
    usable: u8,
    device_class: u8,
    rssi: i8,
    slots: u8,
    channels: [u8; 16],
    silent: u64,
    offset: i64,
}

struct KeepAwake {
    mac: MacAddr,
    next: u64,
    until: u64,
}

struct Event {
    kind: c_int,
    mac: MacAddr,
    data: Vec<u8>,
    rssi: i8,
}

pub struct Awdl {
    node: Node,
    last: u64,
    timer: u64,
    events: VecDeque<Event>,
    /// PSFs, MIFs and Block Ack answers, which go at any time.
    actions: VecDeque<(u64, Frame)>,
    data: VecDeque<(u64, Frame)>,
    dropped: u64,
    late: u64,
    echoes: u64,
    awake: Option<KeepAwake>,
    // Lent to the caller.
    frame: Vec<u8>,
    event: Vec<u8>,
}

impl Awdl {
    fn handle(&mut self, input: Input) {
        for action in self.node.handle(input) {
            match action {
                Action::Transmit { at, frame } if frame.is_action() => {
                    if self.actions.len() == ACTIONS {
                        self.actions.pop_front();
                        self.dropped += 1;
                    }
                    self.actions.push_back((at.0, frame));
                }
                Action::Transmit { at, frame } => self.data.push_back((at.0, frame)),
                Action::ArmTimer(t) => self.timer = t.0,
                Action::PeerUp(p) => self.events.push_back(Event {
                    kind: PEER_UP,
                    mac: p.mac,
                    data: p.name.into_bytes(),
                    rssi: p.rssi.unwrap_or(i8::MAX),
                }),
                Action::PeerDown(mac) => self.events.push_back(Event {
                    kind: PEER_DOWN,
                    mac,
                    data: Vec::new(),
                    rssi: i8::MAX,
                }),
                Action::Deliver(p) => self.events.push_back(Event {
                    kind: PACKET,
                    mac: p.src,
                    data: p.data,
                    rssi: i8::MAX,
                }),
            }
        }
        self.expire();
    }

    /// Drops what may never go any more. The queue is bounded because `aa_awdl_send`
    /// refuses packets while too many wait.
    fn expire(&mut self) {
        let (now, node) = (Time(self.last), &self.node);
        let before = self.actions.len() + self.data.len();
        self.actions.retain(|(at, _)| now.0.saturating_sub(*at) <= ACTION_LATE);
        self.data.retain(|(at, f)| {
            let limit = if f.to.is_multicast() { MULTICAST_LATE } else { UNICAST_LATE };
            now.0.saturating_sub(*at) <= limit && node.send_wait(f.to, now).is_some()
        });
        self.dropped += (before - self.actions.len() - self.data.len()) as u64;
    }

    /// Sends an echo if it is time for one and nothing else goes to the peer.
    fn keep_awake(&mut self) {
        let Some(k) = &mut self.awake else { return };
        let (now, to) = (self.last, k.mac);
        let wait = self.node.send_wait(to, Time(now));
        let Some(wait) = wait.filter(|_| now < k.until) else {
            self.awake = None;
            return;
        };
        if now < k.next {
            return;
        }
        k.next = now + if wait > 0 { wait } else { ECHO };
        if wait > 0 || self.node.backlog() > 0 || self.data.iter().any(|(_, f)| f.to == to) {
            return;
        }
        self.echoes += 1;
        let own = self.node.config().addr;
        let packet = Ipv6Packet::echo_request(own, to, ECHO_ID, self.echoes as u16, b"owly");
        self.handle(Input::Outbound { now: Time(now), packet });
    }

    /// Of the `us` before `now`, those in which unicast to a peer could go, by the schedule
    /// as it is known now.
    fn present(&self, to: MacAddr, now: u64, us: u64) -> u64 {
        // The schedule repeats, and the clock only counts forwards: look at later periods.
        let end = now + (us / PERIOD_US + 2) * PERIOD_US;
        let (mut t, mut sum) = (end - us, 0);
        while t < end {
            let left = self.node.clock().next_slot_us(Time(t));
            let step = left.min(end - t);
            let middle = Time(t + left - SLOT_US / 2); // clear of the guards
            if self.node.send_wait(to, middle).is_none_or(|w| w == 0) {
                sum += step;
            }
            t += step;
        }
        sum
    }

    /// Whether `now` is acceptable, which makes it the latest time.
    fn advance(&mut self, now: u64, late: u64) -> bool {
        if now > TIME_MAX || now.saturating_add(late) < self.last || now > self.last + GAP_MAX {
            return false;
        }
        self.last = self.last.max(now);
        true
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aa_awdl_create(config: *const CConfig, now: u64) -> *mut Awdl {
    let Some(c) = (unsafe { config.as_ref() }) else {
        return ptr::null_mut();
    };
    let mac = MacAddr(c.mac);
    let channel = Channel(c.channel);
    let name = c.name.iter().position(|&b| b == 0).map(|n| &c.name[..n]);
    let Some(Ok(name)) = name.map(core::str::from_utf8) else {
        return ptr::null_mut();
    };
    if mac.is_multicast()
        || mac == MacAddr::default()
        || !Channel::SOCIAL.contains(&channel)
        || c.shared > 2
        || c.accept_addba > 1
        || now > TIME_MAX
    {
        return ptr::null_mut();
    }
    let presence = if c.shared == 1 { Presence::Share } else { Presence::Fixed };
    let mut cfg = Config::new(mac, name, RadioConstraints { channel, presence });
    cfg.rssi_threshold = (c.rssi_min != 0).then_some(c.rssi_min);
    cfg.accept_addba = c.accept_addba == 1;
    if c.shared == 2 {
        cfg.no_ack = false;
    }
    Box::into_raw(Box::new(Awdl {
        node: Node::new(cfg, Time(now)),
        last: now,
        timer: now,
        events: VecDeque::new(),
        actions: VecDeque::new(),
        data: VecDeque::new(),
        dropped: 0,
        late: 0,
        echoes: 0,
        awake: None,
        frame: Vec::new(),
        event: Vec::new(),
    }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aa_awdl_destroy(a: *mut Awdl) {
    if !a.is_null() {
        drop(unsafe { Box::from_raw(a) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aa_awdl_receive(
    a: *mut Awdl,
    frame: *const u8,
    length: usize,
    at: u64,
    rssi: c_int,
) -> c_int {
    let Some(a) = (unsafe { a.as_mut() }) else {
        return ARGUMENT;
    };
    let strength = i8::try_from(rssi);
    if frame.is_null() || length > isize::MAX as usize || strength.is_err() {
        return ARGUMENT;
    }
    if a.events.len() >= EVENTS {
        return FULL;
    }
    if at.saturating_add(RECEIVE_LATE) < a.last {
        a.late += 1;
        return OK;
    }
    if !a.advance(at, RECEIVE_LATE) {
        return CLOCK;
    }
    a.handle(Input::Frame {
        rx_time: Time(at),
        rssi: strength.ok().filter(|&r| r != i8::MAX),
        bytes: unsafe { core::slice::from_raw_parts(frame, length) },
    });
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aa_awdl_tick(a: *mut Awdl, now: u64) -> c_int {
    let Some(a) = (unsafe { a.as_mut() }) else {
        return ARGUMENT;
    };
    if !a.advance(now, 0) {
        return CLOCK;
    }
    a.handle(Input::Timer(Time(now)));
    a.keep_awake();
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aa_awdl_keep_awake(
    a: *mut Awdl,
    mac: *const [u8; 6],
    now: u64,
    ms: u32,
) -> c_int {
    let (Some(a), Some(mac)) = (unsafe { a.as_mut() }, unsafe { mac.as_ref() }) else {
        return ARGUMENT;
    };
    let mac = MacAddr(*mac);
    let old = a.awake.take_if(|k| k.mac == mac);
    if ms == 0 {
        return OK;
    }
    if !a.node.peer(mac).is_some_and(|p| p.valid) {
        return NO_PEER;
    }
    let until = now.saturating_add(ms as u64 * 1000);
    a.awake = Some(KeepAwake { mac, next: old.map_or(now, |k| k.next), until });
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aa_awdl_present(
    a: *const Awdl,
    mac: *const [u8; 6],
    now: u64,
    ms: u32,
) -> u32 {
    match (unsafe { a.as_ref() }, unsafe { mac.as_ref() }) {
        (Some(a), Some(mac)) if now <= TIME_MAX => {
            (a.present(MacAddr(*mac), now, ms as u64 * 1000) / 1000) as u32
        }
        _ => ms,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aa_awdl_send(
    a: *mut Awdl,
    to: *const [u8; 6],
    packet: *const u8,
    length: usize,
    now: u64,
) -> c_int {
    let (Some(a), Some(to)) = (unsafe { a.as_mut() }, unsafe { to.as_ref() }) else {
        return ARGUMENT;
    };
    let to = MacAddr(*to);
    let own = a.node.config().addr;
    if packet.is_null()
        || !(40..=PACKET_MAX).contains(&length)
        || to == own
        || (to.is_multicast() && to.0[..2] != [0x33, 0x33])
    {
        return ARGUMENT;
    }
    let data = unsafe { core::slice::from_raw_parts(packet, length) };
    if data[0] >> 4 != 6 {
        return ARGUMENT;
    }
    if !a.advance(now, 0) {
        return CLOCK;
    }
    if !to.is_multicast() && a.node.peer(to).is_none() {
        return NO_PEER;
    }
    if a.node.backlog() + a.data.len() >= UNICAST_QUEUE {
        return FULL;
    }
    a.handle(Input::Outbound {
        now: Time(now),
        packet: Ipv6Packet { dst: to, src: own, data: data.to_vec() },
    });
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aa_awdl_take_frame(a: *mut Awdl, now: u64, out: *mut CFrame) -> c_int {
    let (Some(a), false) = (unsafe { a.as_mut() }, out.is_null()) else {
        return 0;
    };
    if !a.advance(now, 0) {
        return 0;
    }
    a.expire();
    let time = Time(now);
    let (at, until, frame) = if let Some((at, frame)) = a.actions.pop_front() {
        (at, at + ACTION_LATE, frame)
    } else {
        // In order for each receiver, as all frames to one wait equally long.
        let open = a.data.iter().position(|(_, f)| a.node.send_wait(f.to, time) == Some(0));
        let Some((at, frame)) = open.and_then(|i| a.data.remove(i)) else {
            return 0;
        };
        // Any data keeps the peer awake.
        if let Some(k) = a.awake.as_mut().filter(|k| k.mac == frame.to) {
            k.next = now + ECHO;
        }
        // To the end of this slot, or of the next one if the receiver stays for it.
        let end = now + a.node.clock().next_slot_us(time);
        let stays = a.node.send_wait(frame.to, Time(end)) == Some(0);
        (at, if stays { end + SLOT_US } else { end }, frame)
    };
    let rate = match frame.rate {
        TxRate::Legacy(r) => r,
        TxRate::Ht { .. } => 24, // never configured above
    };
    a.frame = frame.bytes;
    let frame = CFrame {
        data: a.frame.as_ptr(),
        length: a.frame.len(),
        at,
        until,
        to: frame.to.0,
        channel: a.node.config().radio.channel.0,
        rate,
        no_ack: frame.no_ack.into(),
    };
    unsafe { out.write(frame) };
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aa_awdl_take_event(a: *mut Awdl, out: *mut CEvent) -> c_int {
    let (Some(a), false) = (unsafe { a.as_mut() }, out.is_null()) else {
        return 0;
    };
    let Some(e) = a.events.pop_front() else {
        return 0;
    };
    a.event = e.data;
    let event = CEvent {
        kind: e.kind,
        mac: e.mac.0,
        data: a.event.as_ptr(),
        length: a.event.len(),
        rssi: e.rssi,
    };
    unsafe { out.write(event) };
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aa_awdl_deadline(a: *const Awdl) -> u64 {
    let Some(a) = (unsafe { a.as_ref() }) else {
        return u64::MAX;
    };
    let now = Time(a.last);
    let waits = a.data.iter().filter_map(|(_, f)| a.node.send_wait(f.to, now));
    let held = waits.filter(|&w| w > 0).min().map_or(u64::MAX, |w| a.last + w);
    a.timer.min(held).min(a.awake.as_ref().map_or(u64::MAX, |k| k.next))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aa_awdl_get_peer(
    a: *const Awdl,
    index: usize,
    now: u64,
    out: *mut CPeer,
) -> c_int {
    let (Some(a), false) = (unsafe { a.as_ref() }, out.is_null()) else {
        return 0;
    };
    let Some(p) = a.node.peers().nth(index) else {
        return 0;
    };
    let home = a.node.config().radio.channel.0;
    let peer = CPeer {
        mac: p.mac.0,
        usable: p.valid.into(),
        device_class: p.devclass,
        rssi: p.rssi.unwrap_or(i8::MAX),
        slots: p.sequence.map_or(0, |s| s.count(home)) as u8,
        channels: p.sequence.map_or([0; 16], |s| s.channels()),
        silent: now.saturating_sub(p.last_seen.0),
        offset: p.sync_offset_us.unwrap_or(0),
    };
    unsafe { out.write(peer) };
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aa_awdl_get_status(a: *const Awdl, now: u64, out: *mut CStatus) {
    let (Some(a), false) = (unsafe { a.as_ref() }, out.is_null()) else {
        return;
    };
    let (s, time) = (a.node.stats(), Time(now));
    let status = CStatus {
        master: a.node.election().master.0,
        slot: a.node.clock().slot(time) as u8,
        slot_left: a.node.clock().next_slot_us(time) as u32,
        peers: a.node.peers().filter(|p| p.valid).count() as u32,
        sent: s.tx_action + s.tx_unicast + s.tx_multicast,
        received: s.rx_action + s.rx_data,
        malformed: s.rx_malformed,
        dropped: a.dropped + s.dropped_no_peer + s.dropped_queue_full + s.dropped_expired,
        late: a.late,
        echoes: a.echoes,
        offset: a.node.peer(a.node.election().sync).and_then(|p| p.sync_offset_us).unwrap_or(0),
    };
    unsafe { out.write(status) };
}
