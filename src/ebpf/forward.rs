//! The eBPF programs that forward the sessions of a UPF. Userspace carries every
//! packet that they leave, by the same rules.
//!
//! | Program | Runs at | Takes |
//! | --- | --- | --- |
//! | `from_tunnel` | the ingress of a network interface | G-PDUs |
//! | `from_network` | the egress of a network device of the sessions | packets for the UEs |
//! | `from_tap` | the egress of the TAP of an Ethernet session | frames for the UE |
//! | `far_end` | the far end of the stage | what these two send there |
//! | `near_end` | the near end of the stage | merged TCP packets for a device |
//!
//! `from_tunnel` and `far_end` call the others for a source with filters: first
//! `classify` or `classify_frame`, then `take_rule` or `take_rule_at_far_end`. Each
//! has a stack of its own, and Linux checks it alone.
//!
//! `ebpf/build.sh` builds `forward.o` from this file.
#![no_std]
#![no_main]
// Atomic operations: core's atomic types have none on this target.
#![feature(core_intrinsics)]
#![allow(internal_features)]

use core::intrinsics::{AtomicOrdering, atomic_cxchg, atomic_xadd};
use core::ptr;

use aya_ebpf::Global;
use aya_ebpf::bindings::bpf_adj_room_mode::BPF_ADJ_ROOM_MAC;
use aya_ebpf::bindings::{
    BPF_F_ADJ_ROOM_DECAP_L3_IPV4, BPF_F_ADJ_ROOM_DECAP_L3_IPV6, BPF_F_ADJ_ROOM_ENCAP_L3_IPV4,
    BPF_F_ADJ_ROOM_ENCAP_L3_IPV6, BPF_F_ADJ_ROOM_ENCAP_L4_UDP, BPF_F_MMAPABLE, BPF_F_NO_PREALLOC,
    BPF_F_RECOMPUTE_CSUM, TC_ACT_SHOT,
};
use aya_ebpf::helpers::{
    bpf_ktime_get_coarse_ns, bpf_redirect, bpf_redirect_neigh, bpf_set_hash, bpf_skb_change_head, bpf_skb_change_type,
};
use aya_ebpf::macros::{classifier, map};
use aya_ebpf::maps::lpm_trie::{Key as Prefix, LpmTrie};
use aya_ebpf::maps::{Array, HashMap, PerCpuArray, PerCpuHashMap, ProgramArray};
use aya_ebpf::programs::TcContext;

#[path = "layout.rs"]
#[allow(dead_code)]
mod layout;
use layout::{DownlinkKey, ECHO_REPLIES, FRAMES as A_TAP};
#[path = "forward_layout.rs"]
#[allow(dead_code)]
mod forward_layout;
use forward_layout::*;
#[path = "packet.rs"]
#[allow(dead_code)]
mod packet;
use packet::*;
#[path = "outer6.rs"]
mod outer6;
use outer6::*;
#[path = "stage.rs"]
#[allow(dead_code)]
mod stage;
use stage::*;
#[path = "../filter/matcher.rs"]
#[allow(dead_code)]
mod matcher;
#[path = "../psc.rs"]
mod psc;
#[path = "../tun/sources/key.rs"]
#[allow(dead_code)]
mod key;
// For `layout`.
use key::Source;
use matcher::{EthernetFilter, Filter};

const SHOT: i32 = TC_ACT_SHOT as i32;

// The source of a tunnel, by its number in `SOURCES`.
#[map]
static TUNNELS: HashMap<DownlinkKey, u32> =
    HashMap::with_max_entries(SOURCES_MAX, BPF_F_NO_PREALLOC);

#[map]
static TUNNELS6: HashMap<Tunnel6Key, u32> =
    HashMap::with_max_entries(SOURCES_MAX, BPF_F_NO_PREALLOC);

// The source of the packets to an address of a UE.
#[map]
static ADDRESSES: HashMap<AddressKey, u32> =
    HashMap::with_max_entries(SOURCES_MAX, BPF_F_NO_PREALLOC);

// The source of the packets to another network behind a UE.
#[map]
static ROUTES: LpmTrie<RouteKey, u32> = LpmTrie::with_max_entries(SOURCES_MAX, BPF_F_NO_PREALLOC);

// The addresses of the endpoints, those of IPv4 as mapped ones.
#[map]
static HOSTS: HashMap<[u8; 16], u8> = HashMap::with_max_entries(HOSTS_MAX, 0);

#[map]
static FLAGS: Array<u32> = Array::with_max_entries(FLAGS_LEN, 0);

#[map]
static SOURCES: Array<SourceState> = Array::with_max_entries(SOURCES_MAX, 0);

#[map]
static PEERS: Array<Peer> = Array::with_max_entries(PEERS_MAX, 0);

#[map]
static RULE: Array<Rule> = Array::with_max_entries(RULES_MAX, 0);

// Only for sources that have such filters.
#[map]
static FRAME_FILTERS: HashMap<u32, FrameFilters> =
    HashMap::with_max_entries(RULES_MAX, BPF_F_NO_PREALLOC);

// The keys of the current frame. A map, because they do not fit on the stack.
#[map]
static FRAME_KEYS: PerCpuArray<FrameKeys> = PerCpuArray::with_max_entries(1, 0);

#[map]
static PROGRAMS: ProgramArray = ProgramArray::with_max_entries(PROGRAMS_LEN, 0);

// By `Action::counter`.
#[map]
static USAGE: PerCpuHashMap<u32, Usage> =
    PerCpuHashMap::with_max_entries(COUNTERS_MAX, BPF_F_NO_PREALLOC);

#[map]
static LIMITS: Array<Limit> = Array::with_max_entries(LIMITS_MAX, BPF_F_MMAPABLE);

#[map]
static COUNTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(COUNTS_LEN, 0);

// The two ends of the stage. `FAR` is 0 if the near end does not merge.
#[unsafe(no_mangle)]
static STAGE: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static FAR: Global<u32> = Global::new(0);

#[inline(always)]
fn count(counter: u32) {
    if let Some(value) = COUNTS.get_ptr_mut(counter) {
        // SAFETY: the map gives each CPU its own value.
        unsafe { *value += 1 };
    }
}

#[inline(always)]
fn flag(flag: u32) -> bool {
    // SAFETY: a map value.
    FLAGS.get_ptr(flag).is_some_and(|value| unsafe { *value } != 0)
}

#[inline(always)]
fn source(number: u32) -> Option<&'static SourceState> {
    // SAFETY: an element is only written while no program can read it.
    SOURCES.get_ptr(number).map(|source| unsafe { &*source })
}

// The length of the GTP-U header of a G-PDU, and the source of its tunnel.
#[inline(always)]
fn by_tunnel(ctx: &TcContext) -> Option<(usize, Option<(u32, &'static SourceState)>)> {
    Some(if is_ipv6(ctx) {
        let (gtp, key) = g_pdu6(at(ctx, 0)?)?;
        let source = numbered(TUNNELS6.get_ptr(key)).filter(|(_, source)| {
            (0..4).all(|at| word(&source.key, 4 * at) == word(&key.local, 4 * at))
                && word(&source.key, 16) == u32::from_ne_bytes(key.teid)
        });
        (gtp, source)
    } else {
        let (gtp, key) = g_pdu(at(ctx, 0)?)?;
        let source = numbered(TUNNELS.get_ptr(key)).filter(|(_, source)| {
            word(&source.key, 0) == u32::from_ne_bytes(key.local)
                && word(&source.key, 4) == u32::from_ne_bytes(key.teid)
        });
        (gtp, source)
    })
}

// The hash of the outer addresses and ports.
#[inline(always)]
fn flow(ctx: &TcContext) -> Option<u32> {
    if is_ipv6(ctx) {
        let h = at::<HEADERS6>(ctx, 0)?;
        let mut flow = mix(0, h, ETH + IPV6);
        let mut at = ETH + 8;
        while at < ETH + IPV6 {
            flow = mix(flow, h, at);
            at += 4;
        }
        return Some(flow);
    }
    let h = at::<HEADERS>(ctx, 0)?;
    Some(mix(mix(mix(0, h, ETH + 12), h, ETH + 16), h, ETH + IP))
}

#[inline(always)]
fn is_ipv6(ctx: &TcContext) -> bool {
    // SAFETY: the context is this program's packet.
    unsafe { (*ctx.skb.skb).protocol == u32::from(ETH_P_IPV6.to_be()) }
}

// The source whose number a map has. Its key can be another one: an element of a map
// can be used again while a program reads it.
#[inline(always)]
fn numbered(number: Option<*const u32>) -> Option<(u32, &'static SourceState)> {
    // SAFETY: a map value, valid for this run of the program.
    let number = unsafe { *number? };
    Some((number, source(number)?))
}

// What a G-PDU has around its packet.
struct Received {
    ipv6: bool,
    // The length of the outer headers, and of the GTP-U header among them.
    size: usize,
    gtp: usize,
    // The length of the packet in the tunnel.
    inner: u32,
    ecn: u8,
    // The first octet of the GTP-U header.
    flags: u8,
    // Whether it has a UDP checksum.
    checksum: bool,
    // The PDU Session Container as received, or 0.
    container: u32,
}

impl Received {
    // `gtp` is the length of the GTP-U header. `None` for a G-PDU that Linux or
    // userspace has to look at, as an invalid or an empty one.
    #[inline(always)]
    fn of(ctx: &TcContext, gtp: usize) -> Option<Self> {
        if is_ipv6(ctx) {
            let h = at(ctx, 0)?;
            Self::new(h, IPV6, gtp, outer_rules6(h, ctx.len())?)
        } else {
            let h = at(ctx, 0)?;
            Self::new(h, IP, gtp, outer_rules(h, ctx.len())?)
        }
    }

    // `ip` and `gtp` are the lengths of the IP and the GTP-U header. `total` is that of
    // the G-PDU with its IP header.
    #[inline(always)]
    fn new<const N: usize>(
        h: &[u8; N],
        ip: usize,
        gtp: usize,
        (total, ecn): (u32, u8),
    ) -> Option<Self> {
        let g = ETH + ip + UDP;
        let size = ip + UDP + gtp;
        if total <= size as u32 {
            return None;
        }
        Some(Self {
            ipv6: ip == IPV6,
            size,
            gtp,
            inner: total - size as u32,
            ecn,
            flags: h[g],
            checksum: half(h, ETH + ip + 6) != 0,
            container: if gtp == 16 {
                word(h, g + GTP_EXTENSION)
            } else {
                0
            },
        })
    }

    // The flags with which `adjust_room` removes the outer headers, whatever is behind
    // them: see `SHORTEST_FRAME`.
    #[inline(always)]
    fn removal(&self) -> u32 {
        if self.ipv6 {
            BPF_F_ADJ_ROOM_DECAP_L3_IPV4
        } else {
            0
        }
    }
}

// Ingress of a network interface that peers are behind.
#[classifier]
pub fn from_tunnel(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    // SAFETY: the context is this program's packet.
    let (protocol, kind, vlan) =
        unsafe { ((*skb).protocol, (*skb).pkt_type, (*skb).vlan_present) };
    // Linux drops a frame for another host, and gives a tagged frame to its VLAN
    // interface.
    let ipv6 = is_ipv6(&ctx);
    if !ipv6 && protocol != u32::from(ETH_P_IP.to_be()) || kind == PACKET_OTHERHOST || vlan != 0 {
        return NEXT;
    }
    let Some((returned, merged)) = arrival(skb, || STAGE.load()) else {
        return NEXT;
    };
    let more = if ipv6 { IPV6 - IP } else { 0 };
    let want = ctx.len().min((LINEAR + more) as u32);
    if ctx.data() + want as usize > ctx.data_end() && ctx.pull_data(want).is_err() {
        return NEXT;
    }
    let Some((gtp, source)) = by_tunnel(&ctx) else {
        return NEXT;
    };
    // Before the lengths: a merged datagram has those of all its parts. Without a source,
    // another one of them can be of a tunnel of a session.
    let in_order = source.is_some_and(|(number, source)| {
        let last = || last_merged(source);
        let set = |time| set_last_merged(number, time);
        if merged {
            keep_in_order(last, set);
        }
        !returned && is_kept_in_order(last, set)
    });
    if !returned && merged || in_order {
        let flow = || flow(&ctx).unwrap_or_default();
        return through_stage(skb, flow, merged, || STAGE.load());
    }
    let Some((number, source)) = source else {
        return NEXT;
    };
    let Some(received) = Received::of(&ctx, gtp) else {
        return NEXT;
    };
    if source.action.kind == BY_RULE {
        let qfi = match received.container {
            0 => NO_QFI,
            container => u32::from_be(container) >> 8 & 0x3f,
        };
        find_rule(&ctx, number, source, received.size, qfi);
        return NEXT;
    }
    act(&ctx, &received, source, &source.action)
}

// The words of a packet that the programs pass on: the source, its rule, the length of
// the outer headers, which is 0 at the far end, and the QFI.
const OF_SOURCE: usize = 0;
const OF_RULE: usize = 1;
const OUTER: usize = 2;
const QFI: usize = 3;
// A shift that gives no bit of `Rule::qfis`.
const NO_QFI: u32 = 64;

// Has another program find the rule of the packet behind `outer` octets of headers.
// Returns only after an error.
#[inline(always)]
fn find_rule(ctx: &TcContext, number: u32, source: &SourceState, outer: usize, qfi: u32) {
    // SAFETY: the context's packet, and a helper.
    unsafe {
        let words = &mut (*ctx.skb.skb).cb;
        words[OF_SOURCE] = number;
        words[OUTER] = outer as u32;
        words[QFI] = qfi;
        let _ = PROGRAMS.tail_call(ctx, u32::from(source.action.class));
    }
}

// Finds the rule of an IP packet.
#[classifier]
pub fn classify(ctx: TcContext) -> i32 {
    let found = behind(&ctx, ETH + IPV6 + EXTENSIONS * 8 + 8)
        .and_then(|packet| key_of(&packet, ETH))
        .and_then(|key| rule_of(&ctx, |_, rule| rule.filter.matches(&key)));
    take(&ctx, found)
}

// As `classify`, for a frame. The IP filters compare the packet behind the tags.
#[classifier]
pub fn classify_frame(ctx: TcContext) -> i32 {
    let want = ETH + ETH + matcher::TAGS * VLAN + IPV6 + EXTENSIONS * 8 + 8;
    let found = behind(&ctx, want).and_then(|packet| {
        // SAFETY: this CPU's value, which no other program of the CPU uses while this
        // one runs.
        let keys = unsafe { &mut *FRAME_KEYS.get_ptr_mut(0)? };
        read_frame(&packet, ETH, keys)?;
        let first = source(word_of(&ctx, OF_SOURCE))?.action.to;
        // SAFETY: a map value, which the loader deletes with the rules.
        let ethernet = unsafe { FRAME_FILTERS.get(first) };
        rule_of(&ctx, |index, rule| {
            rule.filter.matches(&keys.ip)
                && ethernet.is_none_or(|filters| {
                    (filters.entry.get(index)).is_some_and(|filter| filter.matches(&keys.ethernet))
                })
        })
    });
    take(&ctx, found)
}

#[inline(always)]
fn word_of(ctx: &TcContext, index: usize) -> u32 {
    // SAFETY: the context's packet.
    unsafe { (*ctx.skb.skb).cb[index] }
}

// The linear part behind a number of octets that only the running program knows.
//
// The verifier follows checks only from one address to constant offsets. So the
// compiler may not add such an offset to the number first: it cannot see through the
// volatile read.
struct Behind {
    data: usize,
    end: usize,
}

impl Behind {
    #[inline(always)]
    fn new(ctx: &TcContext, octets: usize) -> Self {
        let data = ctx.data() + octets;
        Self {
            // SAFETY: a local variable.
            data: unsafe { (&raw const data).read_volatile() },
            end: ctx.data_end(),
        }
    }
}

impl Linear for Behind {
    #[inline(always)]
    fn data(&self) -> usize {
        self.data
    }

    #[inline(always)]
    fn data_end(&self) -> usize {
        self.end
    }
}

// What is behind the outer headers: the packet or the frame is at `ETH`. Makes the
// first `want` octets linear.
#[inline(always)]
fn behind(ctx: &TcContext, want: usize) -> Option<Behind> {
    // The verifier needs the bound.
    let outer = (word_of(ctx, OUTER) & 127) as usize;
    let want = ctx.len().min((outer + want) as u32);
    if ctx.data() + want as usize > ctx.data_end() {
        ctx.pull_data(want).ok()?;
    }
    Some(Behind::new(ctx, outer))
}

// The number of the first rule that matches. `matches` also gets its place.
#[inline(always)]
fn rule_of(ctx: &TcContext, matches: impl Fn(usize, &Rule) -> bool) -> Option<u32> {
    let action = &source(word_of(ctx, OF_SOURCE))?.action;
    let qfi = 1u64.checked_shl(word_of(ctx, QFI)).unwrap_or(0);
    let mut index = 0;
    while index < RULES {
        if index >= u32::from(action.qfi) {
            break;
        }
        let rule = rule(action.to + index)?;
        if (rule.qfis == 0 || rule.qfis & qfi != 0) && matches(index as usize, rule) {
            return Some(action.to + index);
        }
        index += 1;
    }
    None
}

#[inline(always)]
fn rule(number: u32) -> Option<&'static Rule> {
    // SAFETY: an element is only written while no program can read it.
    RULE.get_ptr(number).map(|rule| unsafe { &*rule })
}

// Has another program take the rule. Without one, userspace takes the packet.
#[inline(always)]
fn take(ctx: &TcContext, found: Option<u32>) -> i32 {
    let far = word_of(ctx, OUTER) == 0;
    let program = if far {
        TAKE_RULE_AT_FAR_END
    } else {
        TAKE_RULE
    };
    if let Some(number) = found {
        // SAFETY: the context's packet, and a helper, which returns only after an
        // error.
        unsafe {
            (*ctx.skb.skb).cb[OF_RULE] = number;
            let _ = PROGRAMS.tail_call(ctx, program);
        }
    }
    if far {
        // SAFETY: the context's packet.
        to_reader(ctx, unsafe { (*ctx.skb.skb).mark })
    } else {
        NEXT
    }
}

// Does with a G-PDU what its rule says.
#[classifier]
pub fn take_rule(ctx: TcContext) -> i32 {
    let (Some(source), Some(rule)) = (
        source(word_of(&ctx, OF_SOURCE)),
        rule(word_of(&ctx, OF_RULE)),
    ) else {
        return NEXT;
    };
    let gtp = || {
        Some(match is_ipv6(&ctx) {
            true => g_pdu6(at(&ctx, 0)?)?.0,
            false => g_pdu(at(&ctx, 0)?)?.0,
        })
    };
    let received = gtp().and_then(|gtp| Received::of(&ctx, gtp));
    let Some(received) = received else {
        return NEXT;
    };
    act(&ctx, &received, source, &rule.action)
}

// Does with a packet of a network device what its rule says.
#[classifier]
pub fn take_rule_at_far_end(ctx: TcContext) -> i32 {
    // SAFETY: the context's packet.
    let mark = unsafe { (*ctx.skb.skb).mark };
    let Some(rule) = rule(word_of(&ctx, OF_RULE)) else {
        return to_reader(&ctx, mark);
    };
    into_tunnel(&ctx, mark, &rule.action)
}

#[inline(always)]
fn act(ctx: &TcContext, received: &Received, source: &SourceState, action: &Action) -> i32 {
    match action.kind {
        TUNNEL | TUNNEL_OF_FRAMES => relay(ctx, received, action),
        NETWORK => to_network(ctx, received, source, action),
        // Forwarded if it leaves the program.
        FRAMES => {
            let total = received.size as u32 + received.inner;
            let passes = || passes(action, received.inner);
            let flags = received.removal();
            frame_to_tap(ctx, received.size, total, action.to, flags, passes, || {
                count(FORWARDED);
                used(action, received.inner);
            })
        }
        DISCARD => {
            count(DISCARDED);
            used(action, received.inner);
            SHOT
        }
        _ => NEXT,
    }
}

// Counts the packet for its action.
#[inline(always)]
fn used(action: &Action, octets: u32) {
    if action.counter != 0
        && let Some(usage) = USAGE.get_ptr_mut(action.counter)
    {
        // SAFETY: the map gives each CPU its own value.
        unsafe {
            (*usage).packets += 1;
            (*usage).octets += u64::from(octets);
        }
    }
}

// Whether the limits of the action let the packet pass. The last step before the packet
// changes: userspace does the same for a packet that it takes.
#[inline(always)]
fn passes(action: &Action, octets: u32) -> bool {
    let Some(first) = limit(action.limits[0]) else {
        return true;
    };
    // Up to one tick of Linux behind the clock of userspace, which is little against the
    // shortest burst.
    // SAFETY: a helper.
    let now = unsafe { bpf_ktime_get_coarse_ns() };
    let passes = first.passes(octets, now)
        && match limit(action.limits[1]) {
            Some(second) if !second.passes(octets, now) => {
                first.add(first.time_of(octets).wrapping_neg());
                false
            }
            _ => true,
        };
    if !passes {
        count(LIMITED);
    }
    passes
}

#[inline(always)]
fn limit(number: u32) -> Option<SharedLimit> {
    if number == 0 {
        return None;
    }
    LIMITS.get_ptr_mut(number).map(SharedLimit)
}

// Does what `Schedule` of userspace does.
struct SharedLimit(*mut Limit);

impl SharedLimit {
    #[inline(always)]
    fn time_of(&self, octets: u32) -> u64 {
        // SAFETY: a map value.
        u64::from(octets).wrapping_mul(unsafe { (*self.0).octet }) >> 16
    }

    // Returns the former value of `next`.
    #[inline(always)]
    fn add(&self, time: u64) -> u64 {
        // SAFETY: a map value. All write this field with atomic operations.
        unsafe {
            let next = &raw mut (*self.0).next;
            atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(next, time)
        }
    }

    #[inline(always)]
    fn passes(&self, octets: u32, now: u64) -> bool {
        let time = self.time_of(octets);
        let before = self.add(time);
        // SAFETY: a map value.
        if before > now + unsafe { (*self.0).burst } {
            self.add(time.wrapping_neg());
            return false;
        }
        if before < now {
            // SAFETY: as in `add`.
            unsafe {
                let next = &raw mut (*self.0).next;
                atomic_cxchg::<u64, { AtomicOrdering::SeqCst }, { AtomicOrdering::SeqCst }>(
                    next,
                    before.wrapping_add(time),
                    now.wrapping_add(time),
                );
            }
        }
        true
    }
}

// The PDU Session Container to send in place of `received`, or 0 for none.
#[inline(always)]
fn container(action: &Action, received: u32) -> u32 {
    match action.container {
        REMOVE => 0,
        SET if received != 0 => {
            // The type and the other fields stay. An uplink container has another
            // field in the place of the RQI.
            let kept = u32::from_be(received) & !(0x3f << 8);
            let downlink = kept >> 20 & 0xf == u32::from(psc::DOWNLINK);
            let set = if downlink {
                action.qfi
            } else {
                action.qfi & 0x3f
            };
            (kept | u32::from(set) << 8).to_be()
        }
        // DL PDU SESSION INFORMATION (TS 38.415 §5.5.2.1).
        SET => (1 << 24 | u32::from(action.qfi) << 8).to_be(),
        _ => received,
    }
}

#[inline(always)]
fn peer(action: &Action) -> Option<&'static Peer> {
    // SAFETY: a map value. The loader changes the interface and the MTU of an
    // element that the programs read, and nothing else.
    PEERS.get_ptr(action.to).map(|peer| unsafe { &*peer })
}

// Sends the packet of a G-PDU in another tunnel.
#[inline(always)]
fn relay(ctx: &TcContext, received: &Received, action: &Action) -> i32 {
    let Some(peer) = peer(action) else {
        return NEXT;
    };
    let psc = container(action, received.container);
    let gtp = if psc != 0 {
        16
    } else if received.gtp == 12 {
        12
    } else {
        8
    };
    let to_ipv6 = peer.ipv6 != 0;
    let size = if to_ipv6 { IPV6 } else { IP } + UDP + gtp;
    let inner = received.inner;
    if inner + size as u32 > peer.mtu {
        return NEXT;
    }
    // A header of the same length, and no checksum to update: the headers change in
    // place. The octets between the TEID and the container, with the sequence
    // number, stay (TS 29.281 §4.3.1).
    if gtp == received.gtp && !received.checksum && !to_ipv6 {
        if !passes(action, inner) {
            return SHOT;
        }
        let h = headers(peer, action, inner, gtp as u32, received.flags, received.ecn);
        let recompute = u64::from(BPF_F_RECOMPUTE_CSUM);
        let mut stored = ctx.store(ETH, &h, recompute).is_ok();
        if psc != received.container {
            stored &= ctx
                .store(ETH + IP + UDP + GTP_EXTENSION, &psc, recompute)
                .is_ok();
        }
        return send(ctx, peer, action, inner, stored);
    }
    // These would be lost with the header.
    if received.flags & (GTP_OPTIONAL & !GTP_E) != 0 {
        return NEXT;
    }
    let frames = action.kind == TUNNEL_OF_FRAMES;
    let sum = if to_ipv6 {
        let Some(sum) = payload_sum(ctx, ETH + received.size, inner, frames) else {
            return NEXT;
        };
        sum
    } else {
        0
    };
    if !passes(action, inner) {
        return SHOT;
    }
    // Without the outer headers, Linux forgets a checksum that is not complete.
    let flags = u64::from(received.removal());
    if ctx
        .adjust_room(-(received.size as i32), BPF_ADJ_ROOM_MAC, flags)
        .is_err()
    {
        return NEXT;
    }
    // Not with the flags for an encapsulation: Linux refuses them for a packet that
    // another program of this host encapsulated. The change to IPv6 adds the
    // difference of the two headers.
    let room = if to_ipv6 { size - (IPV6 - IP) } else { size };
    let written = (!to_ipv6 || ctx.change_proto(ETH_P_IPV6.to_be(), 0).is_ok())
        && ctx.adjust_room(room as i32, BPF_ADJ_ROOM_MAC, 0).is_ok()
        && write(ctx, peer, action, inner, psc, received.ecn, sum);
    send(ctx, peer, action, inner, written)
}

// Sends the G-PDU to the peer, if it is `written`.
#[inline(always)]
fn send(_ctx: &TcContext, peer: &Peer, action: &Action, inner: u32, written: bool) -> i32 {
    if !written {
        count(LOST);
        return SHOT;
    }
    count(FORWARDED);
    used(action, inner);
    // SAFETY: a helper.
    unsafe { bpf_redirect_neigh(peer.interface, ptr::null_mut(), 0, 0) as i32 }
}

// The IPv4, UDP and GTP-U headers, up to the TEID. `gtp` is the length of the
// GTP-U header.
#[inline(always)]
fn headers(peer: &Peer, action: &Action, inner: u32, gtp: u32, flags: u8, ecn: u8) -> [u32; 9] {
    let datagram = inner + UDP as u32 + gtp;
    let total = datagram + IP as u32;
    let class = u32::from(action.class | ecn);
    let sum = !fold(peer.sum + class + total) & 0xffff;
    [
        (0x45 << 24 | class << 16 | total).to_be(),
        // Don't fragment.
        0x4000_u32.to_be(),
        (64 << 24 | u32::from(IPPROTO_UDP) << 16 | sum).to_be(),
        word(&peer.local, 0),
        word(&peer.address, 0),
        (u32::from(GTPU_PORT) << 16 | u32::from(GTPU_PORT)).to_be(),
        (datagram << 16).to_be(),
        (u32::from(flags) << 24 | u32::from(G_PDU) << 16 | (inner + gtp - 8)).to_be(),
        u32::from_ne_bytes(action.teid),
    ]
}

// Writes the outer headers into the room in front of the packet. `sum` is that of the
// packet, for a peer with an IPv6 address.
#[inline(always)]
fn write(
    ctx: &TcContext,
    peer: &Peer,
    action: &Action,
    inner: u32,
    psc: u32,
    ecn: u8,
    sum: u32,
) -> bool {
    if peer.ipv6 != 0 {
        return write6(ctx, peer, action, inner, psc, ecn, sum);
    }
    let (gtp, flags) = if psc != 0 {
        (16, GTP_V1 | GTP_E)
    } else {
        (8, GTP_V1)
    };
    let h = headers(peer, action, inner, gtp, flags, ecn);
    ctx.store(ETH, &h, 0).is_ok()
        && (psc == 0
            || ctx
                .store(ETH + 36, &[u32::from(PSC).to_be(), psc], 0)
                .is_ok())
}

// Gives the packet of a G-PDU to a network device, if the UE can send it.
#[inline(always)]
fn to_network(ctx: &TcContext, received: &Received, source: &SourceState, action: &Action) -> i32 {
    let offset = ETH + received.size;
    match may_send(ctx, offset, source, action.to) {
        Some(true) => {}
        Some(false) => {
            count(WRONG_ADDRESS);
            return SHOT;
        }
        None => return NEXT,
    }
    let Some((ipv4, tcp, marked)) = inner_rules(ctx, offset, received.ecn, ECHO_REPLIES) else {
        return NEXT;
    };
    // For the RPS of the device: the hash of the G-PDU is that of its outer flow.
    let Some(hash) = flow_hash(ctx, offset) else {
        return NEXT;
    };
    if !passes(action, received.inner) {
        return SHOT;
    }
    if let Some(([first, second], changed)) = marked {
        // As in `decap`: the checksum of IPv4 makes up for the new octet.
        let new = [first, changed];
        let (old, word) = (
            u16::from_ne_bytes([first, second]),
            u16::from_ne_bytes(new),
        );
        let changed = if ipv4 {
            ctx.store(offset + 1, &new[1], 0).is_ok()
                && ctx
                    .l3_csum_replace(offset + 10, old.into(), word.into(), 2)
                    .is_ok()
        } else {
            let recompute = u64::from(BPF_F_RECOMPUTE_CSUM);
            ctx.store(offset + 1, &new[1], recompute).is_ok()
        };
        if !changed {
            return NEXT;
        }
    }
    let flags = u64::from(if ipv4 {
        BPF_F_ADJ_ROOM_DECAP_L3_IPV4
    } else {
        BPF_F_ADJ_ROOM_DECAP_L3_IPV6
    });
    if ctx
        .adjust_room(-(received.size as i32), BPF_ADJ_ROOM_MAC, flags)
        .is_err()
    {
        return NEXT;
    }
    count(FORWARDED);
    used(action, received.inner);
    // SAFETY: a helper.
    unsafe { bpf_set_hash(ctx.skb.skb, hash) };
    let far = FAR.load();
    if tcp && far != 0 {
        // If the header cannot be written, the packet goes unmerged.
        let header = merge_header(action.to, ipv4);
        if ctx.store(0, &header, 0).is_ok() {
            // SAFETY: a helper.
            return unsafe { bpf_redirect(far, 0) as i32 };
        }
    }
    receive(ctx, action.to)
}

// Whether the packet at `offset` comes from an address of the session behind the
// device, and does not go to an endpoint. `None` leaves it to userspace.
#[inline(always)]
fn may_send(ctx: &TcContext, offset: usize, source: &SourceState, device: u32) -> Option<bool> {
    let owner = if at::<1>(ctx, offset)?[0] >> 4 == 4 {
        let ip = at::<IP>(ctx, offset)?;
        if is_host([0, 0, 0xffff_u32.to_be(), word(ip, 16)]) {
            return Some(false);
        }
        let address = word(ip, 12);
        if address == u32::from_ne_bytes(source.ipv4) && address != 0 {
            return Some(true);
        }
        by_address(device, Address::V4(address))
    } else {
        let ip = at::<IPV6>(ctx, offset)?;
        if ip[0] >> 4 != 6 {
            return None;
        }
        if is_host([word(ip, 24), word(ip, 28), word(ip, 32), word(ip, 36)]) {
            return Some(false);
        }
        if word(ip, 8) == word(&source.ipv6, 0)
            && word(ip, 12) == word(&source.ipv6, 4)
            && word(ip, 8) != 0
        {
            return Some(true);
        }
        let address = [word(ip, 8), word(ip, 12), word(ip, 16), word(ip, 20)];
        by_address(device, Address::V6(address))
    };
    match owner {
        None => Some(false),
        Some((_, owner)) if owner.session == source.session => Some(true),
        // The network of the other session can be a part of one of this session.
        Some(_) => None,
    }
}

#[inline(always)]
fn is_host([a, b, c, d]: [u32; 4]) -> bool {
    let mut key = [0; 16];
    for (octets, word) in key.chunks_exact_mut(4).zip([a, b, c, d]) {
        octets.copy_from_slice(&word.to_ne_bytes());
    }
    HOSTS.get_ptr(key).is_some()
}

enum Address {
    V4(u32),
    V6([u32; 4]),
    // All frames of a TAP.
    Frames,
}

// The source of the packets to an address behind a device: that of the longest
// prefix.
#[inline(always)]
fn by_address(device: u32, address: Address) -> Option<(u32, &'static SourceState)> {
    let (version, words, bits) = match address {
        Address::V4(address) => (4, [address, 0, 0, 0], 32),
        Address::V6(address) => (6, address, 128),
        Address::Frames => (0, [0; 4], 0),
    };
    let octets = |word: u32| word.to_ne_bytes();
    let ([a, b, c, d], [e, f, g, h]) = (octets(words[0]), octets(words[1]));
    let key = AddressKey {
        device,
        version,
        address: [a, b, c, d, e, f, g, h],
    };
    let known = numbered(ADDRESSES.get_ptr(key)).filter(|(_, source)| {
        word(&source.key, 0) == device
            && word(&source.key, 4) == version
            && word(&source.key, 8) == words[0]
            && word(&source.key, 12) == words[1]
    });
    if version == 0 || known.is_some() && (version == 4 || !flag(LONG_ROUTES)) {
        return known;
    }
    let mut route = RouteKey {
        device,
        version,
        address: [0; 16],
    };
    route.address[..8].copy_from_slice(&key.address);
    route.address[8..12].copy_from_slice(&octets(words[2]));
    route.address[12..].copy_from_slice(&octets(words[3]));
    let route = ROUTES.get(Prefix::new(ROUTE_BITS + bits, route));
    match numbered(route.map(ptr::from_ref)) {
        // The length of the prefix.
        Some(route) if known.is_none() || word(&route.1.key, 16) > 64 => Some(route),
        _ => known,
    }
}

// When a merged datagram of the tunnel arrived last.
#[inline(always)]
fn last_merged(source: &SourceState) -> u32 {
    // SAFETY: a field of a map value, which another CPU can write now.
    unsafe { (&raw const source.merged).read_volatile() }
}

#[inline(always)]
fn set_last_merged(number: u32, period: u32) {
    if let Some(source) = SOURCES.get_ptr_mut(number) {
        // SAFETY: a field of a map value. The programs write and read it whole.
        unsafe { (&raw mut (*source).merged).write_volatile(period) };
    }
}

// Egress of a network device. Gives its packets to the stage, which cuts large
// segments and completes checksums.
#[classifier]
pub fn from_network(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    // SAFETY: the context is this program's packet.
    let (device, mark, protocol) = unsafe { ((*skb).ifindex, (*skb).mark, (*skb).protocol) };
    if mark == TO_READER
        || protocol != u32::from(ETH_P_IP.to_be()) && protocol != u32::from(ETH_P_IPV6.to_be())
    {
        return NEXT;
    }
    // SAFETY: helpers on this program's packet. The first zeroes the header that it
    // adds, whose addresses no one reads. If Linux does not allow the packet to
    // grow, userspace takes it.
    unsafe {
        if bpf_skb_change_head(skb, ETH as u32, 0) != 0 {
            return NEXT;
        }
        // The EtherType is in network order already.
        if ctx.store(ETH - 2, &((*skb).protocol as u16), 0).is_err() {
            count(LOST);
            return SHOT;
        }
        (*skb).mark = device;
        bpf_redirect(STAGE.load(), 0) as i32
    }
}

// Egress of the TAP of an Ethernet session. Gives its frames to the stage.
#[classifier]
pub fn from_tap(ctx: TcContext) -> i32 {
    frame_to_stage(&ctx, |_| true, || STAGE.load(), || count(LOST))
}

// Ingress of the far end of the stage. Sends the packets of the network devices in
// their tunnels, and returns the datagrams of `from_tunnel`.
#[classifier]
pub fn far_end(ctx: TcContext) -> i32 {
    let skb = ctx.skb.skb;
    // SAFETY: the context is this program's packet.
    let mark = unsafe { (*skb).mark };
    if mark == 0 {
        // Sent by the stage itself.
        return SHOT;
    }
    if mark & (A_TAP | RETURN) == RETURN {
        return return_datagram(skb, mark, STAGE.load());
    }
    let want = ctx.len().min((ETH + IPV6 + EXTENSIONS * 8 + 8) as u32);
    if ctx.data() + want as usize > ctx.data_end() && ctx.pull_data(want).is_err() {
        return to_reader(&ctx, mark);
    }
    let to = if mark & A_TAP == 0 {
        destination(&ctx)
    // The stage has cut large segments. Linux would cut one behind these headers as an
    // IP packet. SAFETY: the context's packet.
    } else if unsafe { (*skb).gso_size } == 0 {
        Some(Address::Frames)
    } else {
        None
    };
    let Some(address) = to else {
        return to_reader(&ctx, mark);
    };
    let Some((number, source)) = by_address(mark & !A_TAP, address) else {
        if flag(OTHER_SESSIONS) {
            return to_reader(&ctx, mark);
        }
        count(UNKNOWN_ADDRESS);
        return SHOT;
    };
    if source.action.kind == BY_RULE {
        find_rule(&ctx, number, source, 0, NO_QFI);
        return to_reader(&ctx, mark);
    }
    into_tunnel(&ctx, mark, &source.action)
}

// Sends a packet of a network device, at `ETH`, in a tunnel.
#[inline(always)]
fn into_tunnel(ctx: &TcContext, mark: u32, action: &Action) -> i32 {
    let skb = ctx.skb.skb;
    let inner = ctx.len() - ETH as u32;
    if action.kind == DISCARD {
        count(DISCARDED);
        used(action, inner);
        return SHOT;
    }
    if action.kind != TUNNEL && action.kind != TUNNEL_OF_FRAMES {
        return to_reader(ctx, mark);
    }
    // The outer header copies the ECN field of the packet (RFC 6040 §4.1). A frame has
    // none.
    let ecn = match at::<2>(ctx, ETH) {
        _ if mark & A_TAP != 0 => 0,
        Some(first) if first[0] >> 4 == 4 => first[1] & 0b11,
        Some(first) => first[1] >> 4 & 0b11,
        None => 0,
    };
    let Some(peer) = peer(action) else {
        return to_reader(ctx, mark);
    };
    let psc = container(action, 0);
    let to_ipv6 = peer.ipv6 != 0;
    let size = if to_ipv6 { IPV6 } else { IP } + UDP + if psc != 0 { 16 } else { 8 };
    if inner + size as u32 > peer.mtu {
        return to_reader(ctx, mark);
    }
    let (sum, version) = if to_ipv6 {
        let Some(sum) = payload_sum(ctx, ETH, inner, mark & A_TAP != 0) else {
            return to_reader(ctx, mark);
        };
        (sum, BPF_F_ADJ_ROOM_ENCAP_L3_IPV6)
    } else {
        (0, BPF_F_ADJ_ROOM_ENCAP_L3_IPV4)
    };
    if !passes(action, inner) {
        return SHOT;
    }
    let flags = u64::from(BPF_F_ADJ_ROOM_ENCAP_L4_UDP | version);
    if ctx
        .adjust_room(size as i32, BPF_ADJ_ROOM_MAC, flags)
        .is_err()
    {
        return to_reader(ctx, mark);
    }
    // SAFETY: helpers on this program's packet. The far end took the frame for
    // another host's, as its destination address is all zeros: a loopback interface
    // would drop it as such.
    let written = write(ctx, peer, action, inner, psc, ecn, sum)
        && unsafe { bpf_skb_change_type(skb, PACKET_HOST) } == 0;
    // SAFETY: the context's packet.
    unsafe { (*skb).mark = 0 };
    send(ctx, peer, action, inner, written)
}

// Where the packet at `ETH` goes.
#[inline(always)]
fn destination(ctx: &TcContext) -> Option<Address> {
    if at::<1>(ctx, ETH)?[0] >> 4 == 4 {
        return Some(Address::V4(word(at::<IP>(ctx, ETH)?, 16)));
    }
    let ip = at::<IPV6>(ctx, ETH)?;
    let address = [word(ip, 24), word(ip, 28), word(ip, 32), word(ip, 36)];
    (ip[0] >> 4 == 6).then_some(Address::V6(address))
}

// Returns the packet to its device, for userspace: `from_network` and `from_tap`
// ignore the mark `TO_READER`. A TUN drops the stage's header itself. For a TAP, it is
// removed here.
#[inline(always)]
fn to_reader(ctx: &TcContext, mark: u32) -> i32 {
    if mark & A_TAP != 0 && !unstage(ctx) {
        count(LOST);
        return SHOT;
    }
    // SAFETY: the context's packet, and a helper.
    unsafe {
        (*ctx.skb.skb).mark = TO_READER;
        bpf_redirect(mark & !A_TAP, 0) as i32
    }
}

// Ingress of the near end. Gives the merged TCP packets of `to_network` to their
// device.
#[classifier]
pub fn near_end(ctx: TcContext) -> i32 {
    deliver_merged(&ctx)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 11] = *b"Apache-2.0\0";
