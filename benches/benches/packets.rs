//! Measures the codec and an endpoint.
//!
//! ```sh
//! cargo bench --bench packets                    # every case
//! cargo bench --bench packets -- decode          # those whose name has it
//! cargo bench --bench packets -- --profile-time 10 endpoint/round-trip/1400
//! go tool pprof -top target/criterion/endpoint/round-trip/1400/profile/profile.pb
//! ```
//!
//! A benchmark is named `group/case/octets`, for example `decode/container/64`.
//! `octets` is the size of the inner packet.
//!
//! With `--profile-time`, it writes a profile for `go tool pprof` instead. With
//! `PROFILE=flamegraph` in the environment, it writes `flamegraph.svg`.

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
use oxirush_gtp_u::{
    Endpoint, ExtensionHeader, ExtensionHeaderType, Packet, Payload, RemoteTunnel, ip,
};
use oxirush_gtp_u_benches::payload;
use pprof::criterion::{Output, PProfProfiler};
use std::hint::black_box;
use std::time::Duration;

const SIZES: [usize; 2] = [64, 1400];
const TEID: u32 = 0x1234_5678;
const QFI: u8 = 9;

// Builds and encodes an uplink G-PDU with a PDU Session Container.
fn encode(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("encode");
    for octets in SIZES {
        let inner = payload(octets);
        group.throughput(Throughput::Bytes(octets as u64));
        // A new buffer for each message
        group.bench_function(BenchmarkId::new("new-buffer", octets), |bencher| {
            bencher.iter(|| Packet::uplink(TEID, QFI, black_box(inner.as_slice())).encode())
        });
        // One buffer for all of them
        let mut buffer = Vec::with_capacity(octets + 64);
        group.bench_function(BenchmarkId::new("same-buffer", octets), |bencher| {
            bencher.iter(|| {
                buffer.clear();
                Packet::uplink(TEID, QFI, black_box(inner.as_slice())).encode_into(&mut buffer)
            })
        });
        // Only the header, in front of the payload
        let header = Packet::uplink(TEID, QFI, &[][..]);
        let mut room = vec![0; 64];
        room.extend_from_slice(&inner);
        group.bench_function(BenchmarkId::new("in-place", octets), |bencher| {
            bencher.iter(|| header.encode_header(black_box(octets), &mut room[..64]))
        });
    }
    group.finish();
}

// Encoded G-PDUs with no extension header, with a PDU Session Container, and
// with three extension headers. One of the three is of an unknown type.
fn chains(octets: usize) -> [(&'static str, Vec<u8>); 3] {
    let mut three = Packet::uplink(TEID, QFI, payload(octets));
    three.extension_headers.push(ExtensionHeader::UdpPort(2152));
    three.extension_headers.push(ExtensionHeader::Other {
        kind: ExtensionHeaderType(0x21),
        content: vec![7, 0].into(),
    });
    [
        ("no-header", Packet::g_pdu(TEID, payload(octets))),
        ("container", Packet::uplink(TEID, QFI, payload(octets))),
        ("three-headers", three),
    ]
    .map(|(chain, packet)| (chain, packet.encode().expect("the message encodes")))
}

// Decodes, and reads the TEID and the length of the payload.
fn decode(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("decode");
    for octets in SIZES {
        group.throughput(Throughput::Bytes(octets as u64));
        for (chain, datagram) in chains(octets) {
            group.bench_function(BenchmarkId::new(chain, octets), |bencher| {
                bencher.iter(|| {
                    let packet = Packet::decode(black_box(&datagram)).unwrap();
                    (packet.teid, packet.payload.len())
                })
            });
        }
    }
    group.finish();
}

// Decodes, and copies the message out of the datagram.
fn decode_owned(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("decode-owned");
    for octets in SIZES {
        group.throughput(Throughput::Bytes(octets as u64));
        for (chain, datagram) in chains(octets) {
            group.bench_function(BenchmarkId::new(chain, octets), |bencher| {
                bencher.iter(|| Packet::decode(black_box(&datagram)).unwrap().into_owned())
            });
        }
    }
    group.finish();
}

// Sends a packet to the test UPF over loopback, which echoes it.
fn endpoint(criterion: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let (gnb, mut received, _upf, _observed) = runtime.block_on(async {
        let (upf, observed) = UpfSimulator::bind("127.0.0.1:0".parse().unwrap())
            .await
            .expect("the test UPF binds");
        let (gnb, received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
            .await
            .expect("the endpoint binds");
        let remote = RemoteTunnel::new(upf.local_addr().unwrap(), 0x1001);
        let teid = gnb
            .install(1, 5, remote, Some(QFI), Payload::Ip)
            .expect("the tunnel");
        upf.set_session(Session::new(
            0x1001,
            RemoteTunnel::new(gnb.local_addr().unwrap(), teid),
            QFI,
        ))
        .unwrap();
        (gnb, received, upf, observed)
    });

    let mut group = criterion.benchmark_group("endpoint");
    let (ue, server) = (
        "10.45.0.2:4000".parse().unwrap(),
        "192.0.2.1:7".parse().unwrap(),
    );
    for octets in SIZES {
        // The inner packet is IPv4 and UDP around the octets
        let inner = ip::udp(ue, server, &payload(octets - 28)).expect("an inner packet");
        group.throughput(Throughput::Bytes(octets as u64));
        group.bench_function(BenchmarkId::new("round-trip", octets), |bencher| {
            bencher.iter(|| {
                runtime.block_on(async {
                    gnb.send(1, 5, black_box(inner.as_slice()))
                        .await
                        .expect("sent");
                    // The other receiver is not read: its queue drops what does not
                    // fit
                    received.recv().await.expect("the echo")
                })
            })
        });
    }
    group.finish();
}

// Two operations that go through all tunnels of an endpoint. The number in the
// name is the number of tunnels.
//
// - `unmatched-error-indication`: an Error Indication for no tunnel, then a
//   G-PDU, until the endpoint delivers it.
// - `install-remove-ran`: adds the tunnel of one more UE, and removes the UE.
fn tunnels(criterion: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let mut group = criterion.benchmark_group("tunnels");
    for tunnels in [1_000u32, 100_000] {
        let (gnb, mut received, peer) = runtime.block_on(async {
            let (gnb, received) = Endpoint::bind("127.0.0.1:0".parse().unwrap())
                .await
                .expect("the endpoint binds");
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("the peer binds");
            (gnb, received, peer)
        });
        let upf = "127.0.0.2:2152".parse().unwrap();
        let mut local_teid = 0;
        for ran_id in 0..tunnels {
            let remote = RemoteTunnel::new(upf, 0x1000_0000 + ran_id);
            local_teid = gnb
                .install(ran_id, 5, remote, Some(QFI), Payload::Ip)
                .expect("the tunnel");
        }
        let to = gnb.local_addr().unwrap();
        let indication = Packet::error_indication(0x0bad_f00d, upf.ip())
            .encode()
            .expect("the message encodes");
        let g_pdu = Packet::downlink(local_teid, QFI, payload(64))
            .encode()
            .expect("it encodes");
        group.bench_function(
            BenchmarkId::new("unmatched-error-indication", tunnels),
            |bencher| {
                bencher.iter(|| {
                    runtime.block_on(async {
                        peer.send_to(&indication, to).await.expect("sent");
                        peer.send_to(&g_pdu, to).await.expect("sent");
                        received.recv().await.expect("the G-PDU")
                    })
                })
            },
        );
        group.bench_function(BenchmarkId::new("install-remove-ran", tunnels), |bencher| {
            let remote = RemoteTunnel::new(upf, 1);
            bencher.iter(|| {
                gnb.install(u32::MAX, 5, remote, Some(QFI), Payload::Ip)
                    .expect("the tunnel");
                gnb.remove_ue(black_box(u32::MAX))
            })
        });
    }
    group.finish();
}

fn configuration() -> Criterion {
    let output = match std::env::var("PROFILE").as_deref() {
        Ok("flamegraph") => Output::Flamegraph(None),
        _ => Output::Protobuf,
    };
    Criterion::default()
        .warm_up_time(Duration::from_secs(1))
        .measurement_time(Duration::from_secs(3))
        .with_profiler(PProfProfiler::new(1000, output))
}

criterion_group! {
    name = benches;
    config = configuration();
    targets = encode, decode, decode_owned, endpoint, tunnels
}
criterion_main!(benches);
