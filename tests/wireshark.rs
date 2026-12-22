//! Checks the encoder against Wireshark's GTP dissector, an independent
//! reading of TS 29.281 and TS 38.415, and the ICMPv6 encoder against its
//! ICMPv6 dissector, of RFC 4443, RFC 4861 and RFC 4191. Needs `tshark` 4.4.0 or later, the
//! first whose dissector has every field that the tests read (an older one
//! fails with "Some fields aren't valid"): `cargo test --test wireshark --
//! --ignored`. The property tests check that what decodes encodes again.

use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::process::{Command, Stdio};

use oxirush_gtp_u::icmp::{
    self, Icmpv6, NeighborAdvertisement, NeighborSolicitation, Preference, PrefixInformation,
    RouteInformation, RouterAdvertisement, RouterSolicitation,
};
use oxirush_gtp_u::{
    Cause, DownlinkPduSessionInformation, ExtensionHeader, ExtensionHeaderType, InformationElement,
    Packet, PduSessionContainer, UplinkPduSessionInformation, UplinkTimeStamps,
};

/// Dissect `packet`, sent in UDP to port 2152, and return `fields` as
/// tshark prints them, plus its expert info.
fn dissect(packet: &Packet<'_>, fields: &[&str]) -> (Vec<String>, String) {
    let gtp = packet.encode().unwrap();
    let ip = oxirush_gtp_u::ip::udp(
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 2152),
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 2152),
        &gtp,
    )
    .unwrap();
    dissect_ip(&ip, fields)
}

/// Dissect the IP packet `ip` and return `fields` as tshark prints them,
/// plus its expert info.
fn dissect_ip(ip: &[u8], fields: &[&str]) -> (Vec<String>, String) {
    // A pcap file with one raw IPv4 packet (link type 101), which tshark
    // reads from its standard input.
    let mut pcap = Vec::new();
    for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 101] {
        pcap.extend_from_slice(&word.to_le_bytes());
    }
    let length = u32::try_from(ip.len()).unwrap();
    for word in [0, 0, length, length] {
        pcap.extend_from_slice(&word.to_le_bytes());
    }
    pcap.extend_from_slice(ip);
    let mut command = Command::new("tshark");
    command.args([
        "-r",
        "-",
        "-T",
        "fields",
        "-E",
        "occurrence=a",
        "-E",
        "aggregator=,",
        "-e",
        "_ws.expert",
    ]);
    for field in fields {
        command.args(["-e", field]);
    }
    let mut tshark = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("tshark must be installed");
    tshark.stdin.take().unwrap().write_all(&pcap).unwrap();
    let output = tshark.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "tshark: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let line = String::from_utf8(output.stdout).unwrap();
    let mut values: Vec<String> = line
        .trim_end_matches('\n')
        .split('\t')
        .map(str::to_owned)
        .collect();
    let expert = values.remove(0);
    (values, expert)
}

/// Check `fields` of the ICMPv6 message `message`, whose checksum tshark
/// finds good.
fn check_icmpv6(message: &Icmpv6, expected: &[(&str, &str)]) {
    let mut fields = vec!["icmpv6.checksum.status"];
    fields.extend(expected.iter().map(|(field, _)| *field));
    let (values, expert) = dissect_ip(&message.encode().unwrap(), &fields);
    assert_eq!(expert, "", "Wireshark reports a problem with {message:?}");
    assert_eq!(values[0], "1", "the checksum of {message:?}");
    for ((field, want), got) in expected.iter().zip(&values[1..]) {
        assert_eq!(got, want, "{field} of {message:?}");
    }
}

#[test]
#[ignore = "needs tshark"]
fn router_solicitation_and_advertisement() {
    let ue: Ipv6Addr = "fe80::1111:2222:3333:4444".parse().unwrap();
    let router: Ipv6Addr = "fe80::1".parse().unwrap();
    let mut solicitation = RouterSolicitation::default();
    solicitation.source_link_layer_address = Some(vec![2, 0, 0, 0, 0, 2]);
    check_icmpv6(
        &Icmpv6::new(ue, icmp::ALL_ROUTERS, solicitation),
        &[
            ("ipv6.hlim", "255"),
            ("icmpv6.type", "133"),
            ("icmpv6.opt.src_linkaddr", "02:00:00:00:00:02"),
        ],
    );
    let mut advertisement = RouterAdvertisement::default();
    advertisement.cur_hop_limit = 64;
    advertisement.managed = true;
    advertisement.preference = Preference::Low;
    advertisement.router_lifetime = 1800;
    advertisement.reachable_time = 30_000;
    advertisement.retrans_timer = 1_000;
    advertisement.mtu = Some(1400);
    let mut prefix = PrefixInformation::new("2001:db8:64:1::".parse().unwrap(), 64);
    prefix.on_link = false;
    advertisement.prefixes.push(prefix);
    let mut route = RouteInformation::new("2001:db8:46::".parse().unwrap(), 48);
    route.preference = Preference::High;
    route.route_lifetime = 600;
    advertisement.routes.push(route);
    check_icmpv6(
        &Icmpv6::new(router, ue, advertisement),
        &[
            ("icmpv6.type", "134"),
            ("icmpv6.nd.ra.cur_hop_limit", "64"),
            ("icmpv6.nd.ra.flag.m", "True"),
            ("icmpv6.nd.ra.flag.o", "False"),
            ("icmpv6.nd.ra.flag.prf", "3"),
            ("icmpv6.nd.ra.router_lifetime", "1800"),
            ("icmpv6.nd.ra.reachable_time", "30000"),
            ("icmpv6.nd.ra.retrans_timer", "1000"),
            ("icmpv6.opt.mtu", "1400"),
            ("icmpv6.opt.prefix.length", "64,48"),
            ("icmpv6.opt.prefix.flag.l", "False"),
            ("icmpv6.opt.prefix.flag.a", "True"),
            ("icmpv6.opt.prefix.valid_lifetime", "2592000"),
            ("icmpv6.opt.prefix.preferred_lifetime", "604800"),
            ("icmpv6.opt.prefix", "2001:db8:64:1::,2001:db8:46::"),
            ("icmpv6.opt.route_info.flag.route_preference", "1"),
            ("icmpv6.opt.route_lifetime", "600"),
        ],
    );
}

#[test]
#[ignore = "needs tshark"]
fn neighbor_solicitation_and_advertisement_and_echo() {
    let ue: Ipv6Addr = "fe80::2".parse().unwrap();
    let router: Ipv6Addr = "fe80::1".parse().unwrap();
    let mut solicitation = NeighborSolicitation::new(router);
    solicitation.source_link_layer_address = Some(vec![2, 0, 0, 0, 0, 2]);
    check_icmpv6(
        &Icmpv6::new(ue, router, solicitation),
        &[
            ("icmpv6.type", "135"),
            ("icmpv6.nd.ns.target_address", "fe80::1"),
            ("icmpv6.opt.src_linkaddr", "02:00:00:00:00:02"),
        ],
    );
    let mut advertisement = NeighborAdvertisement::new(router);
    advertisement.router = true;
    advertisement.solicited = true;
    advertisement.target_link_layer_address = Some(vec![2, 0, 0, 0, 0, 1]);
    check_icmpv6(
        &Icmpv6::new(router, ue, advertisement),
        &[
            ("icmpv6.type", "136"),
            ("icmpv6.nd.na.flag.r", "True"),
            ("icmpv6.nd.na.flag.s", "True"),
            ("icmpv6.nd.na.flag.o", "False"),
            ("icmpv6.nd.na.target_address", "fe80::1"),
            ("icmpv6.opt.target_linkaddr", "02:00:00:00:00:01"),
        ],
    );
    let global: Ipv6Addr = "2001:db8:64:1::2".parse().unwrap();
    let request = icmp::echo_request(
        global.into(),
        "2001:db8:46::10".parse().unwrap(),
        0x4f58,
        7,
        b"ping",
    )
    .unwrap();
    let (values, expert) = dissect_ip(
        &request,
        &[
            "icmpv6.checksum.status",
            "icmpv6.type",
            "icmpv6.echo.identifier",
            "icmpv6.echo.sequence_number",
        ],
    );
    assert_eq!(expert, "");
    assert_eq!(values, ["1", "128", "0x4f58", "7"]);
}

fn check(packet: &Packet<'_>, expected: &[(&str, &str)]) {
    let fields: Vec<&str> = expected.iter().map(|(field, _)| *field).collect();
    let (values, expert) = dissect(packet, &fields);
    assert_eq!(expert, "", "Wireshark reports a problem with {packet:?}");
    for ((field, want), got) in expected.iter().zip(&values) {
        assert_eq!(got, want, "{field} of {packet:?}");
    }
}

#[test]
#[ignore = "needs tshark"]
fn downlink_burst_information() {
    let mut downlink = DownlinkPduSessionInformation::new(5);
    downlink.ppi = Some(3);
    downlink.burst_size = Some(0x01_0203);
    downlink.time_to_next_burst = Some(0x0405);
    let mut packet = Packet::g_pdu(1, vec![]);
    packet
        .extension_headers
        .push(ExtensionHeader::PduSessionContainer(
            PduSessionContainer::Downlink(downlink),
        ));
    // Wireshark 4.6 does not expose BSSI/TTNBI/BSSize/TTNB fields yet;
    // check the framing and independently decoded QFI/PPI, while the
    // specification-derived golden and combination tests check their bytes.
    check(
        &packet,
        &[
            ("gtp.length", "16"),
            ("gtp.ext_hdr.length", "3"),
            ("gtp.ext_hdr.pdu_ses_con.qos_flow_id", "5"),
            ("gtp.ext_hdr.pdu_ses_cont.ppi", "3"),
        ],
    );
}

#[test]
#[ignore = "needs tshark"]
fn path_management_messages() {
    check(
        &Packet::echo_request(5),
        &[
            ("gtp.flags", "0x32"),
            ("gtp.message", "0x01"),
            ("gtp.teid", "0x00000000"),
            ("gtp.seq_number", "0x0005"),
        ],
    );
    check(
        &Packet::echo_response(5),
        &[
            ("gtp.flags", "0x32"),
            ("gtp.message", "0x02"),
            ("gtp.seq_number", "0x0005"),
            ("gtp.recovery", "0"),
        ],
    );
    check(
        &Packet::supported_extension_headers_notification(&[
            ExtensionHeaderType::UDP_PORT,
            ExtensionHeaderType::PDU_SESSION_CONTAINER,
        ]),
        &[
            ("gtp.message", "0x1f"),
            ("gtp.num_ext_hdr_types", "2"),
            ("gtp.ext_hdr_type", "64,133"),
        ],
    );
}

#[test]
#[ignore = "needs tshark"]
fn echo_error_response() {
    let mut response = Packet::echo_response(77);
    response.payload = InformationElement::encode_all(&[
        InformationElement::Cause(Cause::INVALID_MESSAGE_FORMAT),
        InformationElement::Recovery(0),
    ])
    .unwrap()
    .into();
    check(
        &response,
        &[
            ("gtp.message", "0x02"),
            ("gtp.seq_number", "0x004d"),
            ("gtp.cause", "193"),
            ("gtp.recovery", "0"),
        ],
    );
}

#[test]
#[ignore = "needs tshark"]
fn tunnel_management_messages() {
    let mut indication = Packet::error_indication(42, Ipv4Addr::new(192, 0, 2, 2).into());
    indication
        .extension_headers
        .push(ExtensionHeader::UdpPort(40000));
    check(
        &indication,
        &[
            ("gtp.flags", "0x36"),
            ("gtp.message", "0x1a"),
            ("gtp.teid", "0x00000000"),
            ("gtp.ext_hdr.next", "0x40,0x00"),
            ("gtp.ext_hdr.udp_port", "40000"),
            ("gtp.teid_data", "0x0000002a"),
            ("gtp.gsn_ipv4", "192.0.2.2"),
        ],
    );
    check(
        &Packet::error_indication(7, "2001:db8::2".parse().unwrap()),
        &[
            ("gtp.teid_data", "0x00000007"),
            ("gtp.gsn_ipv6", "2001:db8::2"),
        ],
    );
    check(
        &Packet::end_marker(7),
        &[
            ("gtp.flags", "0x30"),
            ("gtp.message", "0xfe"),
            ("gtp.length", "0"),
            ("gtp.teid", "0x00000007"),
        ],
    );
}

#[test]
#[ignore = "needs tshark"]
fn g_pdus_with_a_pdu_session_container() {
    check(
        &Packet::uplink(0x1234_5678, 9, vec![0x45]),
        &[
            ("gtp.flags", "0x34"),
            ("gtp.message", "0xff"),
            ("gtp.length", "9"),
            ("gtp.teid", "0x12345678"),
            ("gtp.ext_hdr.next", "0x85,0x00"),
            ("gtp.ext_hdr.length", "1"),
            ("gtp.ext_hdr.pdu_ses_con.pdu_type", "1"),
            ("gtp.ext_hdr.pdu_ses_con.qos_flow_id", "9"),
        ],
    );
    check(
        &Packet::downlink(1, 63, vec![0x60]),
        &[
            ("gtp.ext_hdr.pdu_ses_con.pdu_type", "0"),
            ("gtp.ext_hdr.pdu_ses_con.qos_flow_id", "63"),
            ("gtp.ext_hdr.pdu_ses_cont.rqi", "False"),
            ("gtp.ext_hdr.pdu_ses_cont.ppp", "False"),
        ],
    );
}

#[test]
#[ignore = "needs tshark"]
fn every_downlink_field() {
    // 2020-01-01 00:00:00 UTC as a 64-bit NTP timestamp.
    let new_year = 3_786_825_600u64 << 32;
    let mut downlink = DownlinkPduSessionInformation::new(5);
    downlink.rqi = true;
    downlink.ppi = Some(3);
    downlink.dl_sending_time_stamp = Some(new_year);
    downlink.dl_qfi_sequence_number = Some(0x0a_0b0c);
    downlink.dl_mbs_qfi_sequence_number = Some(0x1122_3344);
    let mut packet = Packet::g_pdu(1, vec![]);
    packet
        .extension_headers
        .push(ExtensionHeader::PduSessionContainer(
            PduSessionContainer::Downlink(downlink),
        ));
    let (values, expert) = dissect(&packet, &["gtp.ext_hdr.pdu_ses_cont.dl_send_time_stamp"]);
    assert_eq!(expert, "");
    // "2020-01-01T00:00:00.000000000Z", or "Jan  1, 2020 00:00:00…" before 4.4.
    assert!(
        values[0].contains("2020") && values[0].contains("00:00:00.000000000"),
        "{values:?}"
    );
    check(
        &packet,
        &[
            ("gtp.ext_hdr.length", "5"),
            ("gtp.ext_hdr.pdu_ses_con.qmp", "True"),
            ("gtp.ext_hdr.pdu_ses_con.snp", "True"),
            ("gtp.ext_hdr.pdu_ses_con.msnp", "True"),
            ("gtp.ext_hdr.pdu_ses_cont.ppp", "True"),
            ("gtp.ext_hdr.pdu_ses_cont.rqi", "True"),
            ("gtp.ext_hdr.pdu_ses_con.qos_flow_id", "5"),
            ("gtp.ext_hdr.pdu_ses_cont.ppi", "3"),
            ("gtp.ext_hdr.pdu_ses_cont.dl_qfi_sn", "658188"),
            ("gtp.ext_hdr.pdu_ses_cont.dl_mbs_qfi_sn", "287454020"),
        ],
    );
}

#[test]
#[ignore = "needs tshark"]
fn every_uplink_field() {
    let mut uplink = UplinkPduSessionInformation::new(7);
    uplink.time_stamps = Some(UplinkTimeStamps {
        dl_sending_repeated: 1,
        dl_received: 2,
        ul_sending: 3,
    });
    uplink.dl_delay_result = Some(4);
    uplink.ul_delay_result = Some(5);
    uplink.ul_qfi_sequence_number = Some(6);
    uplink.n3_n9_delay_result = Some(7);
    uplink.d1_ul_pdcp_delay_result_ind = Some(true);
    let mut packet = Packet::g_pdu(1, vec![]);
    packet
        .extension_headers
        .push(ExtensionHeader::PduSessionContainer(
            PduSessionContainer::Uplink(uplink),
        ));
    check(
        &packet,
        &[
            ("gtp.ext_hdr.pdu_ses_con.pdu_type", "1"),
            ("gtp.ext_hdr.pdu_ses_con.qmp", "True"),
            ("gtp.ext_hdr.pdu_ses_con.dl_delay_ind", "True"),
            ("gtp.ext_hdr.pdu_ses_con.ul_delay_ind", "True"),
            ("gtp.ext_hdr.pdu_ses_con.snp", "True"),
            ("gtp.ext_hdr.pdu_ses_con.n3_n9_delay_ind", "True"),
            ("gtp.ext_hdr.pdu_ses_con.new_ie_flag", "True"),
            ("gtp.ext_hdr.pdu_ses_con.qos_flow_id", "7"),
            ("gtp.ext_hdr.pdu_ses_cont.dl_delay_result", "4"),
            ("gtp.ext_hdr.pdu_ses_cont.ul_delay_result", "5"),
            ("gtp.ext_hdr.pdu_ses_cont.ul_qfi_sn", "6"),
            ("gtp.ext_hdr.pdu_ses_cont.n3_n9_delay_result", "7"),
            ("gtp.ext_hdr.pdu_ses_cont.new_ie_flag_0", "True"),
            (
                "gtp.ext_hdr.pdu_ses_cont.d1_ul_pdcp_delay_result_ind",
                "True",
            ),
        ],
    );
}

/// Wireshark stops after the D1 UL PDCP Delay Result Ind, but reads the
/// New IE Flags of the congestion information and of the available
/// bitrates of TS 38.415 V19, and finds the end of the container that has
/// them.
#[test]
#[ignore = "needs tshark"]
fn uplink_congestion_information_and_available_bitrate_flags() {
    let mut uplink = UplinkPduSessionInformation::new(7);
    uplink.ul_available_bitrate = Some(1_000_000);
    uplink.dl_available_bitrate = Some(4_000_000_000);
    let mut packet = Packet::g_pdu(1, vec![0x45]);
    packet
        .extension_headers
        .push(ExtensionHeader::PduSessionContainer(
            PduSessionContainer::Uplink(uplink),
        ));
    check(
        &packet,
        &[
            ("gtp.ext_hdr.length", "4"),
            ("gtp.ext_hdr.next", "0x85,0x00"),
            ("gtp.ext_hdr.pdu_ses_con.new_ie_flag", "True"),
            ("gtp.ext_hdr.pdu_ses_cont.new_ie_flag_2", "False"),
            ("gtp.ext_hdr.pdu_ses_cont.new_ie_flag_3", "True"),
            ("gtp.ext_hdr.pdu_ses_cont.new_ie_flag_4", "True"),
            ("gtp.ext_hdr.pdu_ses_cont.new_ie_flag_5", "False"),
        ],
    );

    let mut uplink = UplinkPduSessionInformation::new(7);
    uplink.ul_congestion_information = Some(9574);
    uplink.dl_congestion_information = Some(1000);
    let mut packet = Packet::g_pdu(1, vec![]);
    packet
        .extension_headers
        .push(ExtensionHeader::PduSessionContainer(
            PduSessionContainer::Uplink(uplink),
        ));
    check(
        &packet,
        &[
            ("gtp.ext_hdr.pdu_ses_con.new_ie_flag", "True"),
            ("gtp.ext_hdr.pdu_ses_cont.new_ie_flag_0", "False"),
            ("gtp.ext_hdr.pdu_ses_cont.new_ie_flag_1", "True"),
            ("gtp.ext_hdr.pdu_ses_cont.new_ie_flag_2", "True"),
            ("gtp.ext_hdr.pdu_ses_cont.new_ie_flag_7", "False"),
        ],
    );
}

#[test]
#[ignore = "needs tshark"]
fn optional_fields_and_an_extension_header_chain() {
    let mut packet = Packet::g_pdu(3, vec![0xaa]);
    packet.sequence = Some(0x0102);
    packet.n_pdu_number = Some(0x33);
    packet.extension_headers = vec![
        ExtensionHeader::UdpPort(2152),
        ExtensionHeader::PduSessionContainer(PduSessionContainer::downlink(1)),
        ExtensionHeader::LongPdcpPduNumber {
            number: 0x01_0203,
            legacy_type: false,
        },
    ]
    .into();
    check(
        &packet,
        &[
            ("gtp.flags", "0x37"),
            ("gtp.seq_number", "0x0102"),
            ("gtp.npdu_number", "0x33"),
            ("gtp.ext_hdr.next", "0x40,0x85,0x03,0x00"),
            ("gtp.ext_hdr.length", "1,1,2"),
            ("gtp.ext_hdr.udp_port", "2152"),
            ("gtp.ext_hdr.pdu_ses_con.qos_flow_id", "1"),
        ],
    );
    // tshark 4.6 decodes the content of the legacy type only.
    packet.extension_headers.to_mut()[2] = ExtensionHeader::LongPdcpPduNumber {
        number: 0x01_0203,
        legacy_type: true,
    };
    check(
        &packet,
        &[
            ("gtp.ext_hdr.next", "0x40,0x85,0x82,0x00"),
            ("gtp.ext_hdr.long_pdcp_sn", "66051"),
        ],
    );
}

/// What a handover and the RAN protocols put in a G-PDU, as Wireshark reads
/// it: the PDCP PDU Number, the long one, and the containers whose content
/// it shows as octets. It has no field for the Service Class Indicator, the
/// NR RAN Container or the PDU Set Information Container, of which it finds
/// the place and the length.
#[test]
#[ignore = "needs tshark"]
fn handover_and_forwarding_headers() {
    let with = |headers: Vec<ExtensionHeader<'static>>| {
        let mut packet = Packet::g_pdu(0x2001, vec![0x45]);
        packet.extension_headers = headers.into();
        packet
    };
    check(
        &with(vec![ExtensionHeader::PdcpPduNumber(0x0abc)]),
        &[
            ("gtp.ext_hdr.next", "0xc0,0x00"),
            ("gtp.ext_hdr.length", "1"),
            ("gtp.ext_hdr.pdcp_sn", "2748"),
        ],
    );
    check(
        &with(vec![ExtensionHeader::LongPdcpPduNumber {
            number: 0x2_abcd,
            legacy_type: true,
        }]),
        &[
            ("gtp.ext_hdr.next", "0x82,0x00"),
            ("gtp.ext_hdr.length", "2"),
            ("gtp.ext_hdr.long_pdcp_sn", "175053"),
        ],
    );
    // tshark 4.6 shows a container with the octet of the next type, here
    // the 00 that ends the chain.
    check(
        &with(vec![ExtensionHeader::RanContainer(vec![0xaa, 0xbb].into())]),
        &[
            ("gtp.ext_hdr.next", "0x81,0x00"),
            ("gtp.ext_hdr.ran_cont", "aabb00"),
        ],
    );
    check(
        &with(vec![ExtensionHeader::XwRanContainer(
            vec![1, 2, 3, 4, 5, 6].into(),
        )]),
        &[
            ("gtp.ext_hdr.next", "0x83,0x00"),
            ("gtp.ext_hdr.length", "2"),
            ("gtp.ext_hdr.xw_ran_cont", "01020304050600"),
        ],
    );
    check(
        &with(vec![
            ExtensionHeader::PduSessionContainer(PduSessionContainer::downlink(9)),
            // DL PDU SET INFORMATION of QFI 9 with a PDU Set Size.
            ExtensionHeader::PduSetInformationContainer {
                content: vec![0x02, 0x24, 0, 0, 0, 1, 2, 3, 0, 0].into(),
                legacy_type: false,
            },
            ExtensionHeader::ServiceClassIndicator(7),
        ]),
        &[
            ("gtp.ext_hdr.next", "0x85,0x04,0x20,0x00"),
            ("gtp.ext_hdr.length", "1,3,1"),
            ("gtp.ext_hdr.pdu_ses_con.qos_flow_id", "9"),
        ],
    );
}

/// Chains of no extension header, one, two, three and four, the last of a
/// type that this crate keeps as octets and that Wireshark does not know
/// either: Wireshark finds each header of the chain where the encoder put
/// it, and the decoder gives the chain back.
#[test]
#[ignore = "needs tshark"]
fn chains_of_every_length_with_an_unknown_header() {
    let chain = [
        ExtensionHeader::PduSessionContainer(PduSessionContainer::uplink(9)),
        ExtensionHeader::UdpPort(2152),
        ExtensionHeader::LongPdcpPduNumber {
            number: 0x01_0203,
            legacy_type: true,
        },
        ExtensionHeader::Other {
            kind: ExtensionHeaderType(0x21),
            content: vec![0xaa, 0xbb].into(),
        },
    ];
    let next = ["0x85", "0x40", "0x82", "0x21"];
    let lengths = ["1", "1", "2", "1"];
    for length in 0..=chain.len() {
        let mut packet = Packet::g_pdu(7, vec![0x45]);
        packet
            .extension_headers
            .extend(chain[..length].iter().cloned());
        let (values, expert) = dissect(
            &packet,
            &["gtp.flags", "gtp.ext_hdr.next", "gtp.ext_hdr.length"],
        );
        assert_eq!(expert, "", "Wireshark reports a problem with {packet:?}");
        let (flags, types) = match length {
            0 => ("0x30", String::new()),
            _ => ("0x34", format!("{},0x00", next[..length].join(","))),
        };
        assert_eq!(values[0], flags, "{packet:?}");
        assert_eq!(values[1], types, "{packet:?}");
        assert_eq!(values[2], lengths[..length].join(","), "{packet:?}");
        let wire = packet.encode().unwrap();
        let decoded = Packet::decode(&wire).unwrap();
        assert_eq!(decoded.extension_headers, chain[..length]);
        assert_eq!(decoded, packet);
        assert_eq!(decoded.encode().unwrap(), wire);
    }
}
