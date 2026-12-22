//! A TUN with a tunnel at each of two base stations, as a UE with dual
//! connectivity has. Both tunnels have the same TEIDs, so that only the
//! addresses tell them apart.

#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use oxirush_gtp_u::data_path::DataPath;
use oxirush_gtp_u::filter::{Direction, FilterList, PacketFilter};
use oxirush_gtp_u::shortcut::{Shortcut, Target, Tunnel};
use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig, TunPort};
use oxirush_gtp_u::{Endpoint, Packet, Payload, ReceivedPacket, RemoteTunnel, ip};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;

const SECOND: Duration = Duration::from_secs(1);
const NODES: [&str; 2] = ["127.0.0.1:2152", "127.0.0.2:2152"];
const UPFS: [&str; 2] = ["127.0.0.8:2152", "127.0.0.9:2152"];
const UPLINK_TEID: u32 = 0x2001;
const DOWNLINK_TEID: u32 = 0x0101;
const UE: Ipv4Addr = Ipv4Addr::new(198, 19, 1, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
/// The port of the flow that moves between the tunnels.
const CALL: u16 = 5060;
/// The QFI of all other packets, which stay in the first tunnel.
const DATA_QFI: u8 = 9;

/// A master node, a secondary node, a UPF for each, and a TUN.
pub struct BaseStations {
    // They hold the tunnels.
    nodes: Vec<(Endpoint, mpsc::Receiver<ReceivedPacket>)>,
    upfs: Vec<UdpSocket>,
    tunnels: Vec<Tunnel>,
    pub tun: TunPort,
    ue: UdpSocket,
}

/// An uplink G-PDU at a UPF: its sender, its QFI, the port and the payload of
/// its packet.
type Uplink = (SocketAddr, Option<u8>, u16, Vec<u8>);

impl BaseStations {
    pub async fn new(data_path: &DataPath) -> Self {
        let (mut nodes, mut upfs, mut tunnels) = (Vec::new(), Vec::new(), Vec::new());
        for (node, upf) in NODES.iter().zip(UPFS) {
            let local = node.parse().unwrap();
            let (node, received) = Endpoint::bind(local).await.unwrap();
            data_path.add_endpoint(&node).unwrap();
            let remote = RemoteTunnel::new(upf.parse().unwrap(), UPLINK_TEID);
            node.install_with_teid(1, 1, DOWNLINK_TEID, remote, None, Payload::Ip)
                .unwrap();
            tunnels.push(Tunnel::new(DOWNLINK_TEID, remote).local(local));
            upfs.push(UdpSocket::bind(upf).await.unwrap());
            nodes.push((node, received));
        }
        let routing = Routing::UePolicy {
            addresses: Addresses::ipv4(UE),
            table: 29100,
            priority: 15100,
        };
        let tun = data_path
            .create_tun(TunConfig::new("oxd1", routing))
            .unwrap();
        let ue = UdpSocket::bind((UE, 4000)).await.unwrap();
        Self {
            nodes,
            upfs,
            tunnels,
            tun,
            ue,
        }
    }

    /// The call takes `qfi` in tunnel `index`, and the rest `DATA_QFI` in the
    /// first one.
    pub fn shortcut(&self, index: usize, qfi: u8) -> Shortcut {
        let to = |index, qfi| Target::Tunnel {
            index,
            qfi: Some(qfi),
        };
        let call = PacketFilter::new(Direction::Uplink)
            .protocol(17)
            .remote_ports(CALL, CALL);
        let uplink = FilterList::new()
            .with(call, to(index, qfi))
            .otherwise(to(0, DATA_QFI));
        Shortcut::new(NODES[0].parse().unwrap(), self.tunnels.clone(), uplink)
    }

    /// The next G-PDU at UPF `index`.
    async fn arrived(&self, index: usize) -> Uplink {
        let mut buffer = [0; 2048];
        let (size, from) = timeout(SECOND, self.upfs[index].recv_from(&mut buffer))
            .await
            .unwrap_or_else(|_| panic!("no uplink at UPF {index}"))
            .unwrap();
        let packet = Packet::decode(&buffer[..size]).unwrap();
        assert_eq!(packet.teid, UPLINK_TEID);
        let (_, to, payload) = ip::parse_udp(&packet.payload).unwrap();
        (from, packet.qfi(), to.port(), payload.to_vec())
    }

    /// Sends a downlink packet from UPF `index`.
    async fn down(&self, index: usize, payload: &[u8]) {
        let source = SocketAddrV4::new(SERVER, CALL);
        let datagram = ip::udp(source, SocketAddrV4::new(UE, 4000), payload).unwrap();
        let g_pdu = Packet::downlink(DOWNLINK_TEID, 5, datagram)
            .encode()
            .unwrap();
        self.upfs[index]
            .send_to(&g_pdu, NODES[index])
            .await
            .unwrap();
    }

    /// The next packet of the UE.
    async fn received(&self) -> Vec<u8> {
        let mut buffer = [0; 2048];
        let size = timeout(SECOND, self.ue.recv(&mut buffer))
            .await
            .expect("no downlink")
            .unwrap();
        buffer[..size].to_vec()
    }

    /// The call moves from the secondary node to the master node and back.
    /// Each uplink packet arrives at the UPF of its tunnel, from the node of
    /// the tunnel, and the downlink of both tunnels reaches the TUN.
    ///
    /// Returns the number of packets each way.
    pub async fn a_flow_moves(&self, set: impl Fn(&Shortcut)) -> (u64, u64) {
        let (mut up, mut down) = (0, 0);
        for index in [1, 0, 1] {
            set(&self.shortcut(index, 5));
            for (port, index, qfi) in [(9, 0, DATA_QFI), (CALL, index, 5)] {
                self.ue.send_to(b"up", (SERVER, port)).await.unwrap();
                let expected = (
                    NODES[index].parse().unwrap(),
                    Some(qfi),
                    port,
                    b"up".to_vec(),
                );
                assert_eq!(self.arrived(index).await, expected);
                up += 1;
            }
            for index in [0, 1] {
                self.down(index, NODES[index].as_bytes()).await;
                assert_eq!(self.received().await, NODES[index].as_bytes());
                down += 1;
            }
        }
        (up, down)
    }

    /// The call moves many times while it carries packets. None is lost, and
    /// none goes by the filters of one shortcut and the tunnels of another.
    ///
    /// Returns the number of packets each way.
    pub async fn a_flow_moves_under_traffic(
        &self,
        set: impl Fn(&Shortcut) + Send + 'static,
    ) -> (u64, u64) {
        // The QFI of the call in each tunnel.
        let qfis = [6, 5];
        let shortcuts = [0, 1].map(|index| self.shortcut(index, qfis[index]));
        set(&shortcuts[0]);
        let stop = Arc::new(AtomicBool::new(false));
        let moves = std::thread::spawn({
            let stop = stop.clone();
            move || {
                for shortcut in shortcuts.iter().cycle() {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    set(shortcut);
                    std::thread::yield_now();
                }
            }
        });
        let (mut up, mut down) = (0, 0);
        let mut seen = [0; 2];
        let until = std::time::Instant::now() + 10 * SECOND;
        while down < 400 || (seen.contains(&0) && std::time::Instant::now() < until) {
            for number in 0..8u8 {
                self.ue.send_to(&[number], (SERVER, CALL)).await.unwrap();
                self.down(usize::from(number % 2), &[number]).await;
            }
            let mut numbers = Vec::new();
            while numbers.len() < 8 {
                let (index, uplink) = tokio::select! {
                    uplink = self.arrived(0) => (0, uplink),
                    uplink = self.arrived(1) => (1, uplink),
                };
                let (from, qfi, port, payload) = uplink;
                let node: SocketAddr = NODES[index].parse().unwrap();
                assert_eq!((from, qfi, port), (node, Some(qfis[index]), CALL));
                seen[index] += 1;
                numbers.extend(payload);
            }
            numbers.sort_unstable();
            assert_eq!(numbers, (0..8).collect::<Vec<u8>>(), "the uplink");
            numbers.clear();
            while numbers.len() < 8 {
                numbers.extend(self.received().await);
            }
            numbers.sort_unstable();
            assert_eq!(numbers, (0..8).collect::<Vec<u8>>(), "the downlink");
            up += 8;
            down += 8;
        }
        stop.store(true, Ordering::Relaxed);
        moves.join().unwrap();
        assert!(!seen.contains(&0), "a tunnel carried nothing: {seen:?}");
        (up, down)
    }

    /// The secondary node's endpoint goes.
    pub async fn stop_the_secondary_node(&mut self) {
        let (node, _received) = self.nodes.pop().unwrap();
        node.shutdown().await.unwrap();
    }

    /// Whether the reader of the TUN gets the next uplink packet.
    pub async fn the_reader_gets_the_uplink(&self) -> bool {
        self.ue.send_to(b"read", (SERVER, 9)).await.unwrap();
        let mut buffer = [0; 2048];
        match timeout(SECOND, self.tun.recv(&mut buffer)).await {
            Ok(size) => ip::parse_udp(&buffer[..size.unwrap()]).unwrap().2 == b"read",
            Err(_) => false,
        }
    }
}
