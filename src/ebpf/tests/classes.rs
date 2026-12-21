//! The targets that `encap` gives the uplink packets, run on packets of
//! their own (`BPF_PROG_TEST_RUN`), against [`Shortcut::target`], and those
//! of a TAP's frames against [`Shortcut::target_frame`].

use std::net::SocketAddr;

use super::*;
use crate::filter::{Direction, FilterList, PacketFilter};
use crate::shortcut::corpus::{
    MACS, TEIDS, corpus, frame_corpus, frame_read_by_the_programs, ipv4, ipv6,
    read_by_the_programs, shortcut, transport,
};
use crate::shortcut::{Target as To, Tunnel};

/// What `encap` did with a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Done {
    /// A G-PDU to the tunnel of remote TEID `teid`, of QoS flow `qfi`.
    Sent {
        teid: u32,
        qfi: Option<u8>,
    },
    /// Handed to the TUN's reader, as it was.
    Reader,
    Discarded,
}

const TC_ACT_SHOT: u32 = 2;
const TC_ACT_REDIRECT: u32 = 7;
/// The shortest frame that `uplink_frame` hands to the stage.
const SHORTEST_FRAME: usize = 34;

/// Run program `fd` on `frame`, with the mark `mark`: its verdict, the
/// frame that it left, and the mark.
fn run(fd: i32, frame: &[u8], mark: u32) -> (u32, Vec<u8>, u32) {
    run_on(fd, frame, mark, 0, 0).unwrap_or_else(|error| panic!("test run: {error}"))
}

/// [`run`] on a packet of device `ifindex`, or of none for 0, which Linux
/// joined of segments of `gso_size` octets, or did not for 0; the error of
/// a test run that Linux refuses. Linux gives such a packet no GSO type.
fn run_on(
    fd: i32,
    frame: &[u8],
    mark: u32,
    ifindex: u32,
    gso_size: u32,
) -> io::Result<(u32, Vec<u8>, u32)> {
    // The fields of `test` in union bpf_attr, up to `batch_size`.
    #[repr(C, align(8))]
    struct TestRun {
        prog_fd: u32,
        retval: u32,
        data_size_in: u32,
        data_size_out: u32,
        data_in: u64,
        data_out: u64,
        repeat: u32,
        duration: u32,
        ctx_size_in: u32,
        ctx_size_out: u32,
        ctx_in: u64,
        ctx_out: u64,
        flags: u32,
        cpu: u32,
        batch_size: u32,
        padding: u32,
    }
    const BPF_PROG_TEST_RUN: libc::c_long = 10;
    // `struct __sk_buff` up to `gso_size`: `mark`, `ifindex` and
    // `gso_size` are given, and Linux refuses a value of most fields
    // between them.
    let mut context = [0u32; 45];
    (context[2], context[10], context[44]) = (mark, ifindex, gso_size);
    let mut context_out = [0u32; 64];
    let mut out = vec![0; frame.len() + 256];
    let mut attr = TestRun {
        prog_fd: fd as u32,
        retval: 0,
        data_size_in: frame.len() as u32,
        data_size_out: out.len() as u32,
        data_in: frame.as_ptr() as u64,
        data_out: out.as_mut_ptr() as u64,
        repeat: 1,
        duration: 0,
        ctx_size_in: size_of_val(&context) as u32,
        ctx_size_out: size_of_val(&context_out) as u32,
        ctx_in: context.as_ptr() as u64,
        ctx_out: context_out.as_mut_ptr() as u64,
        flags: 0,
        cpu: 0,
        batch_size: 0,
        padding: 0,
    };
    // SAFETY: the system call reads `attr` and the buffers that it points
    // to, and writes into `out` and `context_out` no more than their sizes.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_TEST_RUN,
            &raw mut attr,
            size_of::<TestRun>(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    out.truncate(attr.data_size_out as usize);
    Ok((attr.retval, out, context_out[2]))
}

/// What `encap` does with IP packet `packet` of TUN `tun`.
fn encap(fast_path: &FastPath, tun: u32, packet: &[u8]) -> Done {
    let fd = {
        let mut ebpf = lock(&fast_path.inner.programs);
        let encap = program(&mut ebpf, "encap").unwrap();
        encap.fd().unwrap().as_fd().as_raw_fd()
    };
    let ethertype: u16 = if packet[0] >> 4 == 6 { 0x86dd } else { 0x0800 };
    let mut frame = vec![0; 12];
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(packet);
    match run(fd, &frame, tun) {
        (TC_ACT_SHOT, ..) => Done::Discarded,
        (TC_ACT_REDIRECT, out, u32::MAX) => {
            assert_eq!(out, frame, "a frame to the reader was changed");
            Done::Reader
        }
        (TC_ACT_REDIRECT, out, _) => {
            // Ethernet, IPv4 and UDP, then the GTP-U header: its flags,
            // its TEID, and with the E flag the container's QFI.
            let gtp = 14 + 20 + 8;
            let teid = u32::from_be_bytes(out[gtp + 4..gtp + 8].try_into().unwrap());
            let qfi = (out[gtp] & 0x04 != 0).then(|| out[gtp + 14] & 0x3f);
            Done::Sent { teid, qfi }
        }
        (verdict, ..) => panic!("encap returned {verdict}"),
    }
}

/// What `encap` does with frame `frame` of TAP `tap`, which comes to it
/// behind the stage's header, as `uplink_frame` writes it. A G-PDU carries
/// the frame whole.
fn encap_frame(fast_path: &FastPath, tap: u32, frame: &[u8]) -> Done {
    let fd = {
        let mut ebpf = lock(&fast_path.inner.programs);
        let encap = program(&mut ebpf, "encap").unwrap();
        encap.fd().unwrap().as_fd().as_raw_fd()
    };
    let staged = [&[0; 12][..], &[0x08, 0x00], frame].concat();
    match run(fd, &staged, tap | FRAMES) {
        (TC_ACT_SHOT, ..) => Done::Discarded,
        (TC_ACT_REDIRECT, out, u32::MAX) => {
            assert_eq!(
                out, frame,
                "a frame to the reader is not as it left the TAP"
            );
            Done::Reader
        }
        (TC_ACT_REDIRECT, out, _) => {
            assert_eq!(out[14 + 1] & 0b11, 0, "a frame's G-PDU is not Not-ECT");
            let gtp = 14 + 20 + 8;
            let teid = u32::from_be_bytes(out[gtp + 4..gtp + 8].try_into().unwrap());
            let with_container = out[gtp] & 0x04 != 0;
            let qfi = with_container.then(|| out[gtp + 14] & 0x3f);
            let header = if with_container { 16 } else { 8 };
            assert_eq!(
                out[gtp + header..],
                *frame,
                "a G-PDU that does not carry its frame"
            );
            Done::Sent { teid, qfi }
        }
        (verdict, ..) => panic!("encap returned {verdict}"),
    }
}

/// Whether `uplink_frame` leaves frame `frame` of TAP `tap` to the TAP's
/// reader, rather than hand it to the stage. `None` for a frame of an
/// EtherType of IP shorter than its IP header, which a test run refuses:
/// the live tests of a TAP send such frames.
fn left_by_uplink_frame(fast_path: &FastPath, tap: u32, frame: &[u8]) -> Option<bool> {
    let fd = {
        let mut ebpf = lock(&fast_path.inner.programs);
        let uplink_frame = program(&mut ebpf, "uplink_frame").unwrap();
        uplink_frame.fd().unwrap().as_fd().as_raw_fd()
    };
    const TC_ACT_UNSPEC: u32 = -1i32 as u32;
    match run_on(fd, frame, 0, tap, 0) {
        Ok((TC_ACT_UNSPEC, ..)) => Some(true),
        Ok((TC_ACT_REDIRECT, ..)) => Some(false),
        Ok((verdict, ..)) => panic!("uplink_frame returned {verdict}"),
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
            let ip = [[0x08, 0x00], [0x86, 0xdd]].contains(&[frame[12], frame[13]]);
            assert!(ip, "test run: {error}");
            None
        }
        Err(error) => panic!("test run: {error}"),
    }
}

/// What `encap` is to do with `frame` of a TAP by `shortcut`: as userspace
/// classes it.
fn expected_frame(shortcut: &Shortcut, frame: &[u8]) -> Done {
    match shortcut.target_frame(frame) {
        To::Tunnel { index, qfi } => Done::Sent {
            teid: TEIDS[index],
            qfi,
        },
        To::Discard => Done::Discarded,
    }
}

/// What `encap` is to do with `packet` by `shortcut`: as userspace classes
/// it.
fn expected(shortcut: &Shortcut, packet: &[u8]) -> Done {
    match shortcut.target(packet) {
        To::Tunnel { index, qfi } => Done::Sent {
            teid: TEIDS[index],
            qfi,
        },
        To::Discard => Done::Discarded,
    }
}

/// A fast path in a namespace of this thread's, with a TUN on it.
fn fast_path() -> (FastPath, crate::tun::TunPort, tokio::runtime::Runtime) {
    fast_path_with(crate::tun::Routing::Upf {
        ue_address: Ipv4Addr::new(10, 45, 0, 2),
    })
}

/// A fast path in a namespace of this thread's, with a TAP on it.
fn tap_fast_path() -> (FastPath, crate::tun::TunPort, tokio::runtime::Runtime) {
    fast_path_with(crate::tun::Routing::UeEthernet { vrf: None })
}

/// A fast path in a namespace of this thread's, with a device of
/// `routing` on it.
fn fast_path_with(
    routing: crate::tun::Routing,
) -> (FastPath, crate::tun::TunPort, tokio::runtime::Runtime) {
    isolate();
    Netlink::new().unwrap().set_up(1).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let port = {
        let _runtime = runtime.enter();
        crate::tun::TunPort::create(crate::tun::TunConfig::new("oxc1", routing)).unwrap()
    };
    let fast_path = FastPath::load().unwrap();
    fast_path.add_tun(port.index()).unwrap();
    (fast_path, port, runtime)
}

/// Each component classes, in the order of the filters, and a packet that
/// none matches goes as the list says, or is discarded and counted; a
/// filter of the downlink alone is never evaluated; a packet whose headers
/// `encap` does not read far enough goes to the TUN's reader.
#[test]
#[ignore = "needs root"]
fn encap_classes_each_packet_by_the_first_filter_that_it_matches() {
    crate::bounded(|| {
        let (fast_path, port, _runtime) = fast_path();
        let tun = port.index();
        let sip = PacketFilter::new(Direction::Uplink)
            .protocol(17)
            .remote_ports(5060, 5061);
        let uplink = FilterList::new()
            // A filter of the downlink alone, which would take everything.
            .with(PacketFilter::new(Direction::Downlink), To::Discard)
            .with(
                sip,
                To::Tunnel {
                    index: 1,
                    qfi: Some(5),
                },
            )
            .with(
                PacketFilter::new(Direction::Bidirectional).traffic_class(0xb8, 0xfc),
                To::Tunnel {
                    index: 2,
                    qfi: Some(1),
                },
            )
            .with(
                PacketFilter::new(Direction::Uplink)
                    .remote_ipv6("2001:db8:ff::".parse().unwrap(), 48)
                    .flow_label(0x12345),
                To::Tunnel {
                    index: 2,
                    qfi: None,
                },
            )
            .with(
                PacketFilter::new(Direction::Uplink).security_parameter_index(0x200),
                To::Discard,
            )
            .otherwise(To::Tunnel {
                index: 0,
                qfi: Some(9),
            });
        fast_path.shortcut(tun, &shortcut(uplink)).unwrap();
        let (ue, server) = ([10, 45, 0, 2], [192, 0, 2, 1]);
        let udp = |port, tos| ipv4(ue, server, 17, tos, 0, &transport(17, [40000, port], 0));
        let sent = |teid, qfi| Done::Sent { teid, qfi };
        assert_eq!(encap(&fast_path, tun, &udp(5060, 0)), sent(0x200, Some(5)));
        assert_eq!(
            encap(&fast_path, tun, &udp(5061, 0xb8)),
            sent(0x200, Some(5))
        );
        assert_eq!(
            encap(&fast_path, tun, &udp(5062, 0xb8)),
            sent(0x300, Some(1))
        );
        assert_eq!(
            encap(&fast_path, tun, &udp(5062, 0xbb)),
            sent(0x300, Some(1))
        );
        assert_eq!(encap(&fast_path, tun, &udp(53, 0)), sent(0x100, Some(9)));
        // A fragment after the first has no ports.
        let fragment = ipv4(ue, server, 17, 0, 100, &transport(17, [40000, 5060], 0));
        assert_eq!(encap(&fast_path, tun, &fragment), sent(0x100, Some(9)));
        let (ue6, server6) = (
            "2001:db8:1::2".parse().unwrap(),
            "2001:db8:ff:1::1".parse().unwrap(),
        );
        let labelled = |label, extensions: &[(u8, [u8; 8])]| {
            ipv6(
                ue6,
                server6,
                0,
                label,
                extensions,
                6,
                &transport(6, [40000, 443], 0),
            )
        };
        assert_eq!(
            encap(&fast_path, tun, &labelled(0x12345, &[])),
            sent(0x300, None)
        );
        assert_eq!(
            encap(&fast_path, tun, &labelled(0x12346, &[])),
            sent(0x100, Some(9))
        );
        // The ports of UDP after a hop-by-hop and a destination options
        // header.
        let options = [(0, [0; 8]), (60, [0; 8])];
        let sip6 = ipv6(
            ue6,
            server6,
            0,
            0,
            &options,
            17,
            &transport(17, [40000, 5060], 0),
        );
        assert_eq!(encap(&fast_path, tun, &sip6), sent(0x200, Some(5)));
        let esp = ipv4(ue, server, 50, 0, 0, &transport(50, [0, 0], 0x200));
        assert_eq!(encap(&fast_path, tun, &esp), Done::Discarded);
        assert_eq!(fast_path.stats().uplink_discards, 1);
        let ah = ipv4(ue, server, 51, 0, 0, &transport(51, [0, 0], 0x200));
        assert_eq!(encap(&fast_path, tun, &ah), Done::Discarded);

        // Headers that `encap` does not read: five extension headers, and
        // UDP without its ports.
        let five = [
            (0, [0; 8]),
            (60, [0; 8]),
            (60, [0; 8]),
            (60, [0; 8]),
            (60, [0; 8]),
        ];
        let deep = ipv6(
            ue6,
            server6,
            0,
            0,
            &five,
            17,
            &transport(17, [40000, 5060], 0),
        );
        assert_eq!(encap(&fast_path, tun, &deep), Done::Reader);
        let truncated = ipv4(ue, server, 17, 0, 0, &[0x9c, 0x40]);
        assert_eq!(encap(&fast_path, tun, &truncated), Done::Reader);

        // Without a target of its own, a packet that matches none is
        // discarded.
        let uplink = FilterList::new().with(
            PacketFilter::new(Direction::Uplink).protocol(17),
            To::Tunnel {
                index: 1,
                qfi: None,
            },
        );
        fast_path.shortcut(tun, &shortcut(uplink)).unwrap();
        assert_eq!(encap(&fast_path, tun, &udp(53, 0)), sent(0x200, None));
        assert_eq!(encap(&fast_path, tun, &esp), Done::Discarded);
        assert_eq!(fast_path.stats().uplink_discards, 3);
        // Another TUN's mark finds no state of its own.
        assert_eq!(encap(&fast_path, tun + 1, &udp(53, 0)), Done::Reader);
    });
}

/// On lists and packets of every component, both families and every
/// direction, `encap` gives each packet the target that userspace gives
/// it, up to 32 filters of the uplink, and leaves to the TUN's reader,
/// which classes as userspace does, just the packets whose headers it does
/// not read. A list without a filter of the uplink reads no header.
#[test]
#[ignore = "needs root"]
fn encap_classes_as_userspace_does() {
    crate::bounded(|| {
        let (fast_path, port, _runtime) = fast_path();
        let tun = port.index();
        for (list, (shortcut, packets)) in corpus(FILTERS).iter().enumerate() {
            fast_path.shortcut(tun, shortcut).unwrap();
            let reads = (shortcut.uplink.entries().iter())
                .any(|(filter, _)| filter.direction().is_uplink());
            for packet in packets {
                let expected = if !reads || read_by_the_programs(packet) {
                    expected(shortcut, packet)
                } else {
                    Done::Reader
                };
                assert_eq!(
                    encap(&fast_path, tun, packet),
                    expected,
                    "list {list}: {:?}, packet {packet:02x?}",
                    shortcut.uplink
                );
            }
        }
    });
}

/// On lists of every component of IP and of Ethernet and frames of every
/// form, `encap` gives each frame of a TAP the target that userspace gives
/// it, and its G-PDU carries the frame whole; it leaves to the TAP's reader
/// just the frames whose headers it does not read, and `uplink_frame` the
/// frames shorter than 34 octets.
#[test]
#[ignore = "needs root"]
fn encap_classes_frames_as_userspace_does() {
    crate::bounded(|| {
        let (fast_path, port, _runtime) = tap_fast_path();
        let tap = port.index();
        for (list, (shortcut, frames)) in frame_corpus().iter().enumerate() {
            fast_path.shortcut(tap, shortcut).unwrap();
            let reads = (shortcut.uplink.entries().iter())
                .any(|(filter, _)| filter.direction().is_uplink());
            for frame in frames {
                // `uplink_frame` leaves a short frame before the stage.
                if frame.len() < SHORTEST_FRAME {
                    let left = left_by_uplink_frame(&fast_path, tap, frame);
                    assert_ne!(left, Some(false), "{frame:02x?}");
                    continue;
                }
                let expected = if !reads || frame_read_by_the_programs(frame) {
                    expected_frame(shortcut, frame)
                } else {
                    Done::Reader
                };
                assert_eq!(
                    encap_frame(&fast_path, tap, frame),
                    expected,
                    "list {list}: {:?}, frame {frame:02x?}",
                    shortcut.uplink
                );
            }
        }
    });
}

/// A frame whose short-cut is gone goes back to the TAP's reader as it
/// left the TAP, without the stage's header; with its short-cut it goes
/// to N3.
#[test]
#[ignore = "needs root"]
fn a_frame_without_its_short_cut_goes_to_the_reader_as_it_left_the_tap() {
    crate::bounded(|| {
        let (fast_path, port, _runtime) = tap_fast_path();
        let tap = port.index();
        let arp = [&MACS[2][..], &MACS[0], &[0x08, 0x06], &[1; 28]].concat();
        assert_eq!(encap_frame(&fast_path, tap, &arp), Done::Reader);
        let all = FilterList::new().otherwise(To::Tunnel {
            index: 1,
            qfi: None,
        });
        fast_path.shortcut(tap, &shortcut(all)).unwrap();
        let sent = Done::Sent {
            teid: TEIDS[1],
            qfi: None,
        };
        assert_eq!(encap_frame(&fast_path, tap, &arp), sent);
        fast_path.end_shortcut(tap);
        assert_eq!(encap_frame(&fast_path, tap, &arp), Done::Reader);
    });
}

/// A frame that Linux joined of segments (GSO) goes to the TAP's reader
/// before its length is checked against N3's MTU, so that it is not
/// counted oversized, and it is not segmented as an IP packet. A test run
/// gives it no GSO type, of which Linux lets a program take no header off:
/// such a frame is dropped and counted. One of TCP or UDP, which
/// `BPF_F_ADJ_ROOM_FIXED_GSO` lets the program take the stage's header off
/// with its segments' length kept, goes to the reader; no test run makes
/// one. `uplink_frame` leaves a GSO frame that is not TCP to the reader
/// before the stage.
#[test]
#[ignore = "needs root"]
fn a_gso_frame_goes_to_the_reader_before_its_length_is_checked() {
    crate::bounded(|| {
        let (fast_path, port, _runtime) = tap_fast_path();
        let tap = port.index();
        Netlink::new().unwrap().set_mtu(1, 1500).unwrap();
        let all = FilterList::new().otherwise(To::Tunnel {
            index: 1,
            qfi: None,
        });
        fast_path.shortcut(tap, &shortcut(all)).unwrap();
        let udp = ipv4([10, 45, 0, 2], [192, 0, 2, 1], 17, 0, 0, &[0; 1600]);
        let frame = [&MACS[2][..], &MACS[0], &[0x08, 0x00], &udp].concat();
        // Without GSO: oversized, and left to the reader.
        assert_eq!(encap_frame(&fast_path, tap, &frame), Done::Reader);
        assert_eq!(fast_path.stats().uplink_oversized, 1);

        let fd = {
            let mut ebpf = lock(&fast_path.inner.programs);
            let encap = program(&mut ebpf, "encap").unwrap();
            encap.fd().unwrap().as_fd().as_raw_fd()
        };
        let staged = [&[0; 12][..], &[0x08, 0x00], &frame].concat();
        let (verdict, ..) = run_on(fd, &staged, tap | FRAMES, 0, 1400).unwrap();
        assert_eq!(verdict, TC_ACT_SHOT);
        let stats = fast_path.stats();
        assert_eq!((stats.uplink_oversized, stats.uplink_drops), (1, 1));

        let fd = {
            let mut ebpf = lock(&fast_path.inner.programs);
            let uplink_frame = program(&mut ebpf, "uplink_frame").unwrap();
            uplink_frame.fd().unwrap().as_fd().as_raw_fd()
        };
        const TC_ACT_UNSPEC: u32 = -1i32 as u32;
        let (verdict, ..) = run_on(fd, &frame, 0, tap, 1400).unwrap();
        assert_eq!(verdict, TC_ACT_UNSPEC);
    });
}

/// A G-PDU from 192.0.2.2 to 127.0.0.1 for TEID `teid`, around `payload`.
fn g_pdu_of(teid: u32, payload: &[u8]) -> Vec<u8> {
    g_pdu_marked(teid, payload, 0)
}

/// [`g_pdu_of`] with outer ECN field `ecn`.
fn g_pdu_marked(teid: u32, payload: &[u8], ecn: u8) -> Vec<u8> {
    let mut gtp = vec![0x30, 0xff];
    gtp.extend((payload.len() as u16).to_be_bytes());
    gtp.extend(teid.to_be_bytes());
    gtp.extend(payload);
    let mut udp = vec![0x08, 0x68, 0x08, 0x68];
    udp.extend((8 + gtp.len() as u16).to_be_bytes());
    udp.extend([0, 0]);
    udp.extend(gtp);
    let mut ip = vec![
        0x45, ecn, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 2, 127, 0, 0, 1,
    ];
    ip[2..4].copy_from_slice(&(20 + udp.len() as u16).to_be_bytes());
    let sum = (ip.chunks(2)).fold(0u32, |sum, word| {
        sum + u32::from(u16::from_be_bytes([word[0], word[1]]))
    });
    let sum = (sum & 0xffff) + (sum >> 16);
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    ip.extend(udp);
    // To loopback's address, which a test run takes the frame on.
    [&[0; 6][..], &[2, 0, 0, 0, 0, 2], &[0x08, 0x00], &ip].concat()
}

/// `decap` hands a TAP the frame of its tunnel's G-PDU, tags and all, and
/// as it came under Congestion Experienced, which a frame does not take;
/// it leaves to userspace a frame shorter than the programs carry and a
/// G-PDU with octets after it.
#[test]
#[ignore = "needs root"]
fn decap_hands_a_tap_the_frame_of_its_tunnel() {
    crate::bounded(|| {
        let (fast_path, port, _runtime) = tap_fast_path();
        let all = FilterList::new().otherwise(To::Tunnel {
            index: 0,
            qfi: None,
        });
        fast_path.shortcut(port.index(), &shortcut(all)).unwrap();
        let fd = {
            let mut ebpf = lock(&fast_path.inner.programs);
            let decap = program(&mut ebpf, "decap").unwrap();
            decap.fd().unwrap().as_fd().as_raw_fd()
        };
        let packet = ipv4(
            [192, 0, 2, 1],
            [10, 45, 0, 2],
            17,
            0,
            0,
            &transport(17, [53, 4000], 0),
        );
        let tagged = [
            &MACS[0][..],
            &MACS[1],
            &[0x81, 0, 0x50, 100, 0x08, 0x00],
            &packet,
        ]
        .concat();
        let arp = [&MACS[2][..], &MACS[1], &[0x08, 0x06], &[1; 28]].concat();
        for frame in [tagged, arp] {
            let (verdict, out, _) = run(fd, &g_pdu_of(1, &frame), 0);
            assert_eq!((verdict, out), (TC_ACT_REDIRECT, frame));
        }
        // To addresses that read as an IPv4 header of Not-ECT and of ECT(1).
        for destination in [[0x46, 0, 0, 0, 0, 1], [0x46, 1, 0, 0, 0, 1]] {
            let frame = [&destination[..], &MACS[1], &[0x08, 0x00], &packet].concat();
            let (verdict, out, _) = run(fd, &g_pdu_marked(1, &frame, 0b11), 0);
            assert_eq!((verdict, out), (TC_ACT_REDIRECT, frame));
        }
        let short = [&MACS[0][..], &MACS[1], &[0x88, 0xcc], &[0; 19]].concat();
        let trailed = [
            g_pdu_of(
                1,
                &[&MACS[0][..], &MACS[1], &[0x88, 0xcc], &[0; 46]].concat(),
            ),
            vec![0; 2],
        ]
        .concat();
        for g_pdu in [g_pdu_of(1, &short), trailed] {
            let (verdict, out, _) = run(fd, &g_pdu, 0);
            assert_eq!((verdict, out), (u32::MAX, g_pdu));
        }
        assert_eq!(fast_path.stats().downlink_packets, 4);
    });
}

/// `steer` leaves the G-PDU of a TAP's tunnel whole, for `decap`, and
/// steers it while the steering is on.
#[test]
#[ignore = "needs root"]
fn steer_leaves_a_tap_s_g_pdu_whole() {
    crate::bounded(|| {
        let (fast_path, port, _runtime) = tap_fast_path();
        let all = FilterList::new().otherwise(To::Tunnel {
            index: 0,
            qfi: None,
        });
        fast_path.shortcut(port.index(), &shortcut(all)).unwrap();
        // A test run receives its frame on loopback, of index 1, and
        // `g_pdu_of` sends it to all zeros.
        let shortcuts = lock(&fast_path.inner.state).shortcuts.clone();
        (lock(&shortcuts).decapsulate_to(1, [0; 6])).unwrap();
        let fd = {
            let mut ebpf = lock(&fast_path.inner.programs);
            let cpus = ebpf.map_mut("CPUS").unwrap();
            let mut cpus: CpuMap<&mut MapData> = CpuMap::try_from(cpus).unwrap();
            cpus.set(0, CPU_QUEUE, None, 0).unwrap();
            let list = ebpf.map_mut("TARGETS").unwrap();
            let mut list: Array<&mut MapData, u32> = Array::try_from(list).unwrap();
            list.set(1, 0, 0).unwrap();
            list.set(0, 1, 0).unwrap();
            let steer = xdp(&mut ebpf, "steer").unwrap();
            steer.fd().unwrap().as_fd().as_raw_fd()
        };
        let packet = ipv4(
            [192, 0, 2, 1],
            [10, 45, 0, 2],
            17,
            0,
            0,
            &transport(17, [53, 4000], 0),
        );
        let frame = [&MACS[0][..], &MACS[1], &[0x08, 0x00], &packet].concat();
        let g_pdu = g_pdu_of(1, &frame);
        const XDP_PASS: u32 = 2;
        const XDP_REDIRECT: u32 = 4;
        for (on, verdict) in [(false, XDP_PASS), (true, XDP_REDIRECT)] {
            set_steering(&fast_path.inner, on).unwrap();
            assert_eq!(test_run(fd, &g_pdu), (verdict, g_pdu.clone()));
        }
        assert_eq!(fast_path.stats().downlink_packets, 0);
    });
}

/// More than 11 tunnels, or more than 32 filters of the uplink, are left
/// to userspace; filters of the downlink alone do not count.
#[test]
#[ignore = "needs root"]
fn a_short_cut_beyond_the_programs_limits_is_unsupported() {
    crate::bounded(|| {
        let (fast_path, port, _runtime) = fast_path();
        let tun = port.index();
        let local: SocketAddr = "127.0.0.1:2152".parse().unwrap();
        let remote = RemoteTunnel::new("127.0.0.9:2152".parse().unwrap(), 1);
        let otherwise = FilterList::new().otherwise(To::Tunnel {
            index: 0,
            qfi: None,
        });
        let tunnels = |count| (1..=count).map(|teid| Tunnel::new(teid, remote)).collect();
        let error = fast_path
            .shortcut(tun, &Shortcut::new(local, tunnels(12), otherwise.clone()))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        fast_path
            .shortcut(tun, &Shortcut::new(local, tunnels(11), otherwise))
            .unwrap();
        let filters = |direction, count| {
            let mut list = FilterList::new();
            for port in 0..count {
                list.push(
                    PacketFilter::new(direction).remote_ports(port, port),
                    To::Discard,
                );
            }
            list
        };
        let mut uplink = filters(Direction::Uplink, 32);
        for (filter, target) in filters(Direction::Downlink, 8).entries() {
            uplink.push(*filter, *target);
        }
        fast_path
            .shortcut(tun, &Shortcut::new(local, tunnels(1), uplink.clone()))
            .unwrap();
        uplink.push(PacketFilter::new(Direction::Bidirectional), To::Discard);
        let error = fast_path
            .shortcut(tun, &Shortcut::new(local, tunnels(1), uplink))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        // The TUN that it was for went back to userspace.
        assert!(
            !lock(&lock(&fast_path.inner.state).shortcuts)
                .tuns
                .contains_key(&tun)
        );
    });
}

/// A short-cut that finds no number of a state left, as when retired
/// states wait for their grace at 65,536 TUNs, is refused with
/// `OutOfMemory`, and its TUN goes back to its reader whole: the reader
/// that the endpoint attached classes the TUN's packets by the endpoint's
/// short-cut.
#[test]
#[ignore = "needs root"]
fn a_tun_whose_short_cut_finds_no_state_left_goes_to_its_reader_which_classes() {
    let _one = lock(&crate::data_path::SHARED);
    crate::bounded(|| {
        isolate();
        Netlink::new().unwrap().set_up(1).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let fast_path = FastPath::load().unwrap();
            let (gnb, _received) = crate::Endpoint::bind("127.0.0.1:2152".parse().unwrap())
                .await
                .unwrap();
            let peer = tokio::net::UdpSocket::bind("127.0.0.9:2152").await.unwrap();
            let remotes =
                [0x5301, 0x5302].map(|teid| RemoteTunnel::new(peer.local_addr().unwrap(), teid));
            let first = gnb.install(1, 5, remotes[0], None, Payload::Ip).unwrap();
            let second = gnb.install(1, 6, remotes[1], None, Payload::Ip).unwrap();
            let ue = Ipv4Addr::new(10, 45, 0, 2);
            let routing = crate::tun::Routing::UePolicy {
                addresses: crate::tun::Addresses::ipv4(ue),
                table: 29100,
                priority: 15100,
            };
            let config = crate::tun::TunConfig::new("oxc1", routing);
            let tun = gnb.attach_tun(1, 5, config).unwrap();
            fast_path.add_tun(tun).unwrap();
            while fast_path.stats().uplinks_waiting > 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let tunnels = vec![
                Tunnel::new(first, remotes[0]),
                Tunnel::new(second, remotes[1]),
            ];
            let uplink = FilterList::new().otherwise(To::Tunnel {
                index: 1,
                qfi: None,
            });
            let list = Shortcut::new(gnb.local_addr().unwrap(), tunnels, uplink);
            gnb.shortcut(1, 5, &list).unwrap();
            fast_path.shortcut(tun, &list).unwrap();
            {
                let state = lock(&fast_path.inner.state);
                let mut shortcuts = lock(&state.shortcuts);
                shortcuts.free.clear();
                shortcuts.next = STATE_NUMBERS;
            }
            let error = fast_path.shortcut(tun, &list).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
            let shortcuts = lock(&fast_path.inner.state).shortcuts.clone();
            assert!(!lock(&shortcuts).tuns.contains_key(&tun));

            let application = tokio::net::UdpSocket::bind((ue, 4000)).await.unwrap();
            application.send_to(b"data", "203.0.113.9:9").await.unwrap();
            let mut datagram = vec![0; 2048];
            let size = tokio::time::timeout(Duration::from_secs(3), peer.recv(&mut datagram))
                .await
                .expect("the G-PDU did not reach the peer")
                .unwrap();
            let packet = crate::Packet::decode(&datagram[..size]).unwrap();
            assert_eq!(packet.teid, 0x5302);
            assert_eq!(fast_path.stats().uplink_packets, 0);
        });
    });
}
