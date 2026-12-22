//! Runs one operation many times, for the comparison with go-gtp.
//! `benches/compare.sh` runs it and prints the table.
//!
//! ```sh
//! cargo run --release --bin compare -- decode-container 10000000
//! ```
//!
//! It prints `case iterations ns/op allocations/op octets/op max-rss-KiB`.
//! Every case handles a G-PDU of 1,400 octets of payload:
//!
//! | Case | Operation |
//! |---|---|
//! | `encode-plain` | Encodes a G-PDU without an extension header into a reused buffer |
//! | `encode-container` | The same with a PDU Session Container |
//! | `encode-plain-aligned`, `encode-container-aligned` | The same, with the payload copied to the start of a cache line |
//! | `decode-plain`, `decode-container` | Decodes a G-PDU and reads its TEID and the length of its payload |
//! | `round-trip` | Sends a G-PDU to another endpoint over loopback, and back |
//!
//! go-gtp has no counterpart for these:
//!
//! | Case | Operation |
//! |---|---|
//! | `encode-container-in-place` | Writes only the header, in front of the payload |
//! | `decode-qfi` | Decodes a G-PDU and reads its QFI |
//! | `round-trip-ect1` | `round-trip` with a packet marked ECT(1), whose mark goes to the outer header and back |
//!
//! In the other cases, the inner packet is not ECN-capable.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use oxirush_gtp_u::{Endpoint, Packet, Payload, RemoteTunnel};

// The system allocator, which counts the allocations and their octets.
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
// The size of a cache line.
const LINE: usize = 64;

fn main() {
    let mut args = std::env::args().skip(1);
    let (Some(case), Some(iterations)) = (args.next(), args.next()) else {
        eprintln!("usage: compare <case> <iterations>");
        std::process::exit(2);
    };
    let iterations: u64 = iterations.parse().expect("a number of iterations");
    // The payload starts on a cache line, with one more line in front of it.
    let mut room = vec![0_u8; OCTETS_OF_PAYLOAD + 2 * LINE];
    let at = room.as_ptr().align_offset(LINE) + LINE;
    let payload = &mut room[at..at + OCTETS_OF_PAYLOAD];
    // An IPv4 packet, either not ECN-capable or marked ECT(1).
    payload.fill(0x45);
    payload[1] = u8::from(case == "round-trip-ect1");
    let payload = &*payload;
    let plain = Packet::g_pdu(TEID, payload);
    let container = Packet::uplink(TEID, QFI, payload);
    let (plain_octets, container_octets) = (plain.encode().unwrap(), container.encode().unwrap());
    let mut buffer = Vec::<u8>::with_capacity(4096);
    let mut sum = 0_usize;

    // Each case is a function of its own, so that one does not change how
    // another is compiled.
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

// Encodes `packet` so that the octet at `before` is on a cache line.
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

// Writes the header in front of the payload, which starts one cache line into
// `room`.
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

#[inline(never)]
fn decode(octets: &[u8], iterations: u64, sum: &mut usize) -> Measured {
    let meter = Meter::start();
    for _ in 0..iterations {
        let packet = Packet::decode(black_box(octets)).unwrap();
        *sum += packet.teid as usize + packet.payload.len();
    }
    meter.stop()
}

#[inline(never)]
fn decode_qfi(octets: &[u8], iterations: u64, sum: &mut usize) -> Measured {
    let meter = Meter::start();
    for _ in 0..iterations {
        let packet = Packet::decode(black_box(octets)).unwrap();
        *sum += usize::from(packet.qfi().unwrap());
    }
    meter.stop()
}

// Measures the time and the allocations since its start.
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

// The second endpoint sends each G-PDU back. Both run on one thread.
fn round_trip(iterations: u64, payload: &[u8]) -> Measured {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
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

// The peak memory of the process, in KiB (`VmHWM`).
fn max_rss() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|value| value.trim().trim_end_matches(" kB").parse().ok())
        .unwrap_or(0)
}
