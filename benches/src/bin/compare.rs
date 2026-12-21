//! The side of this crate in the comparison with go-gtp, which
//! `benches/compare.sh` runs and tabulates: a fixed number of operations of
//! one case, and per operation the time, the allocations and their octets.
//! `compare.sh` reads the cycles and the instructions with `perf stat`.
//!
//! ```sh
//! cargo run --release --bin compare -- decode-container 10000000
//! ```
//!
//! The cases, each on a G-PDU with 1400 octets of payload, which starts on a
//! cache line, as go-gtp's side has them:
//!
//! - `encode-plain`, `encode-container`: a G-PDU without extension header,
//!   as on S1-U, and an uplink one with its PDU Session Container (QFI 9),
//!   as on N3, written into a buffer that is used again, from the start of a
//!   cache line: the payload's copy then lands 8 or 16 octets into one;
//! - `encode-plain-aligned`, `encode-container-aligned`: the same, the
//!   message written where its payload lands on a cache line;
//! - `decode-plain`, `decode-container`: the same octets read, the payload
//!   left in the datagram, and the TEID and the length of the payload read
//!   from the result, as go-gtp's side reads them;
//! - `round-trip`: a G-PDU from one endpoint to another over the loopback
//!   interface, which sends it back, without PDU Session Container as go-gtp
//!   has none.
//!
//! The packet inside is an IPv4 one that is not ECN-capable.
//!
//! Three cases are of this crate alone:
//!
//! - `encode-container-in-place`: the header of the uplink G-PDU written in
//!   front of its payload, where the payload lies, from a message built once
//!   for the tunnel: the payload is not copied;
//! - `decode-qfi`: a G-PDU with its PDU Session Container decoded and its
//!   QFI read: go-gtp keeps the container as octets;
//! - `round-trip-ect1`: `round-trip` with a packet that is marked ECT(1), as
//!   one of L4S is. The endpoint that sends it gives the mark to the outer
//!   header, and the one that receives it gives it back to the packet
//!   (RFC 6040), which go-gtp does not do.
//!
//! It prints `case iterations ns/op allocations/op octets/op max-rss-KiB`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use oxirush_gtp_u::{Endpoint, Packet, Payload, RemoteTunnel};

/// The system allocator, counting what it is asked for.
struct Counting;

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static OCTETS: AtomicU64 = AtomicU64::new(0);

// SAFETY: every call is passed on to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        OCTETS.fetch_add(layout.size() as u64, Ordering::Relaxed);
        // SAFETY: as the caller of this function promises.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        OCTETS.fetch_add(layout.size() as u64, Ordering::Relaxed);
        // SAFETY: as the caller of this function promises.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as the caller of this function promises.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        OCTETS.fetch_add(new_size as u64, Ordering::Relaxed);
        // SAFETY: as the caller of this function promises.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const TEID: u32 = 0x1234_5678;
const QFI: u8 = 9;
const OCTETS_OF_PAYLOAD: usize = 1400;
/// The octets of a cache line.
const LINE: usize = 64;

fn main() {
    let mut args = std::env::args().skip(1);
    let (Some(case), Some(iterations)) = (args.next(), args.next()) else {
        eprintln!("usage: compare <case> <iterations>");
        std::process::exit(2);
    };
    let iterations: u64 = iterations.parse().expect("a number of iterations");
    // The payload, on a cache line with a line of room in front of it.
    let mut room = vec![0_u8; OCTETS_OF_PAYLOAD + 2 * LINE];
    let at = room.as_ptr().align_offset(LINE) + LINE;
    let payload = &mut room[at..at + OCTETS_OF_PAYLOAD];
    // An IPv4 packet that is not ECN-capable, as most are, or is ECT(1).
    payload.fill(0x45);
    payload[1] = u8::from(case == "round-trip-ect1");
    let payload = &*payload;
    let plain = Packet::g_pdu(TEID, payload);
    let container = Packet::uplink(TEID, QFI, payload);
    let (plain_octets, container_octets) = (plain.encode().unwrap(), container.encode().unwrap());
    let mut buffer = Vec::<u8>::with_capacity(4096);
    let mut sum = 0_usize;

    // Each case is a function of its own, compiled apart from the others.
    let measured = match case.as_str() {
        "encode-plain" => encode(&plain, 0, &mut buffer, iterations, &mut sum),
        "encode-container" => encode(&container, 0, &mut buffer, iterations, &mut sum),
        "encode-plain-aligned" => {
            let before = plain_octets.len() - OCTETS_OF_PAYLOAD;
            encode(&plain, before, &mut buffer, iterations, &mut sum)
        }
        "encode-container-aligned" => {
            let before = container_octets.len() - OCTETS_OF_PAYLOAD;
            encode(&container, before, &mut buffer, iterations, &mut sum)
        }
        "encode-container-in-place" => encode_in_place(&mut room, iterations, &mut sum),
        "decode-plain" => decode(&plain_octets, iterations, &mut sum),
        "decode-container" => decode(&container_octets, iterations, &mut sum),
        "decode-qfi" => decode_qfi(&container_octets, iterations, &mut sum),
        "round-trip" | "round-trip-ect1" => round_trip(iterations, payload),
        _ => panic!("no case {case}"),
    };
    let per = |total: u64| total as f64 / iterations as f64;
    println!(
        "{case} {iterations} {:.1} {:.2} {:.1} {}",
        measured.elapsed.as_nanos() as f64 / iterations as f64,
        per(measured.allocations),
        per(measured.octets),
        max_rss(),
    );
    black_box(sum);
}

/// `packet` written `iterations` times into `buffer`, from where the octet
/// `before` octets ahead of that start is on a cache line.
#[inline(never)]
fn encode(
    packet: &Packet<'_>,
    before: usize,
    buffer: &mut Vec<u8>,
    iterations: u64,
    sum: &mut usize,
) -> Measured {
    let start = buffer.as_ptr().wrapping_add(before).align_offset(LINE);
    buffer.resize(start, 0);
    let meter = Meter::start();
    for _ in 0..iterations {
        buffer.truncate(start);
        black_box(packet).encode_into(buffer).unwrap();
        *sum += black_box(&*buffer).len();
    }
    meter.stop()
}

/// The header of the uplink G-PDU written `iterations` times in front of
/// the payload in `room`, which starts a line into it.
#[inline(never)]
fn encode_in_place(room: &mut [u8], iterations: u64, sum: &mut usize) -> Measured {
    let header = Packet::uplink(TEID, QFI, &[][..]);
    let at = room.as_ptr().align_offset(LINE) + LINE;
    let meter = Meter::start();
    for _ in 0..iterations {
        let headroom = &mut black_box(&mut *room)[..at];
        *sum += header.encode_header(OCTETS_OF_PAYLOAD, headroom).unwrap();
    }
    meter.stop()
}

/// `octets` decoded `iterations` times, and the TEID and the length of the
/// payload read.
#[inline(never)]
fn decode(octets: &[u8], iterations: u64, sum: &mut usize) -> Measured {
    let meter = Meter::start();
    for _ in 0..iterations {
        let packet = Packet::decode(black_box(octets)).unwrap();
        *sum += packet.teid as usize + packet.payload.len();
    }
    meter.stop()
}

/// `octets` decoded `iterations` times, and the QFI read.
#[inline(never)]
fn decode_qfi(octets: &[u8], iterations: u64, sum: &mut usize) -> Measured {
    let meter = Meter::start();
    for _ in 0..iterations {
        let packet = Packet::decode(black_box(octets)).unwrap();
        *sum += usize::from(packet.qfi().unwrap());
    }
    meter.stop()
}

/// The time, the allocations and their octets from its start.
struct Meter {
    start: Instant,
    allocations: u64,
    octets: u64,
}

struct Measured {
    elapsed: std::time::Duration,
    allocations: u64,
    octets: u64,
}

impl Meter {
    fn start() -> Self {
        Self {
            allocations: ALLOCATIONS.load(Ordering::Relaxed),
            octets: OCTETS.load(Ordering::Relaxed),
            start: Instant::now(),
        }
    }

    fn stop(self) -> Measured {
        Measured {
            elapsed: self.start.elapsed(),
            allocations: ALLOCATIONS.load(Ordering::Relaxed) - self.allocations,
            octets: OCTETS.load(Ordering::Relaxed) - self.octets,
        }
    }
}

/// `iterations` G-PDUs from an endpoint to another, which sends each back
/// on its tunnel, on one thread.
fn round_trip(iterations: u64, payload: &[u8]) -> Measured {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    runtime.block_on(async {
        let address = "127.0.0.1:0".parse().unwrap();
        let (gnb, mut received) = Endpoint::bind(address).await.unwrap();
        let (upf, mut uplinks) = Endpoint::bind(address).await.unwrap();
        let (gnb_address, upf_address) = (gnb.local_addr().unwrap(), upf.local_addr().unwrap());
        let s1u = |endpoint: &Endpoint, remote| {
            endpoint.install(1, 5, remote, None, Payload::Ip).unwrap()
        };
        let upf_teid = s1u(&upf, RemoteTunnel::new(gnb_address, 0));
        let gnb_teid = s1u(&gnb, RemoteTunnel::new(upf_address, upf_teid));
        s1u(&upf, RemoteTunnel::new(gnb_address, gnb_teid));
        let reflector = tokio::spawn(async move {
            while let Some(uplink) = uplinks.recv().await {
                upf.send(uplink.ran_id, uplink.session_id, uplink.packet.payload)
                    .await
                    .unwrap();
            }
        });
        let mut sum = 0;
        let meter = Meter::start();
        for _ in 0..iterations {
            gnb.send(1, 5, payload).await.unwrap();
            sum += received.recv().await.unwrap().packet.payload.len();
        }
        let measured = meter.stop();
        reflector.abort();
        black_box(sum);
        measured
    })
}

/// The most memory the process had, in KiB (`VmHWM`).
fn max_rss() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|value| value.trim().trim_end_matches(" kB").parse().ok())
        .unwrap_or(0)
}
