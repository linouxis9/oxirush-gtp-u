//! The rtnetlink requests of the TUN module. Each waits for the kernel's
//! acknowledgement, which comes at once, and a second at most.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use netlink_packet_core::{
    DefaultNla, NLA_F_NESTED, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REPLACE,
    NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::address::{
    AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage, AddressScope,
};
use netlink_packet_route::link::{
    InfoData, InfoKind, InfoVrf, LinkAttribute, LinkFlags, LinkInfo, LinkMessage, Prop,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use netlink_packet_route::tc::{TcAttribute, TcHandle, TcMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::protocols::NETLINK_ROUTE;
use netlink_sys::{Socket, SocketAddr};

/// The main routing table.
pub(crate) const MAIN_TABLE: u32 = 254;

/// A policy routing rule: packets from `source/prefix` use `table`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    pub source: IpAddr,
    pub prefix: u8,
    pub table: u32,
    pub priority: u32,
}

/// A default route of IPv6 by source: what comes from `source/prefix`
/// leaves by link `index`, in `table`, with `metric`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SourceRoute {
    pub source: Ipv6Addr,
    pub prefix: u8,
    pub index: u32,
    pub table: u32,
    pub metric: u32,
}

/// The highest metric of a route: that of the unreachable default route of
/// a VRF's table, which every other route of the table goes before
/// (Documentation/networking/vrf.rst).
pub(crate) const LAST_METRIC: u32 = 4278198272;

/// A global IPv6 address of a link, as Linux announces it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ipv6Address {
    pub index: u32,
    pub address: Ipv6Addr,
    pub prefix: u8,
}

/// How long a request waits for the kernel's answer. The kernel answers
/// within the request's system call; an answer that does not come, as
/// when the socket's buffer was full, must not hold the caller for ever:
/// the calls of an endpoint run in a task of the caller's runtime.
const ANSWER: Duration = Duration::from_secs(1);

/// A NETLINK_ROUTE socket.
pub(crate) struct Netlink {
    socket: Socket,
    sequence: u32,
}

/// A socket whose receive waits [`ANSWER`] at most.
fn socket() -> io::Result<Socket> {
    let socket = Socket::new(NETLINK_ROUTE)?;
    let timeout = libc::timeval {
        tv_sec: ANSWER.as_secs() as libc::time_t,
        tv_usec: ANSWER.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: the option's value is a timeval, which outlives the call.
    let set = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if set != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

/// The next datagram from the kernel into `buffer`, within [`ANSWER`].
fn receive(socket: &Socket, buffer: &mut Vec<u8>) -> io::Result<()> {
    buffer.clear();
    match socket.recv(buffer, 0) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("no answer from rtnetlink within {ANSWER:?}"),
        )),
        Err(error) => Err(error),
    }
}

impl Netlink {
    pub fn new() -> io::Result<Self> {
        let mut socket = socket()?;
        socket.bind_auto()?;
        socket.connect(&SocketAddr::new(0, 0))?;
        Ok(Self {
            socket,
            sequence: 0,
        })
    }

    /// Another descriptor of the same socket, which stays in its network
    /// namespace. Two threads must not exchange on it at once.
    pub fn try_clone(&self) -> io::Result<Self> {
        // SAFETY: F_DUPFD_CLOEXEC duplicates a live descriptor; the new one
        // is owned by the socket made from it.
        let fd = unsafe { libc::fcntl(self.socket.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            // SAFETY: `fd` is open and owned by nothing else.
            socket: unsafe { Socket::from_raw_fd(fd) },
            sequence: self.sequence,
        })
    }

    /// The cookie of the socket's network namespace, the same for every
    /// socket of that namespace (Linux 5.14).
    pub fn namespace(&self) -> io::Result<u64> {
        let mut cookie = 0_u64;
        let mut length = size_of::<u64>() as libc::socklen_t;
        // SAFETY: the option's value is a u64, which outlives the call.
        let got = unsafe {
            libc::getsockopt(
                self.socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NETNS_COOKIE,
                (&raw mut cookie).cast(),
                &mut length,
            )
        };
        if got != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cookie)
    }

    /// The next datagram from the kernel, within [`ANSWER`].
    fn receive(&mut self, buffer: &mut Vec<u8>) -> io::Result<()> {
        receive(&self.socket, buffer)
    }

    /// Send `message` and wait for the kernel's acknowledgement.
    fn request(&mut self, message: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        self.exchange(message, flags).map(|_| ())
    }

    /// Send `message` and return what the kernel answers before its
    /// acknowledgement: the link or the route asked for.
    fn exchange(
        &mut self,
        message: RouteNetlinkMessage,
        flags: u16,
    ) -> io::Result<Option<RouteNetlinkMessage>> {
        self.sequence = self.sequence.wrapping_add(1);
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | NLM_F_ACK | flags;
        header.sequence_number = self.sequence;
        let mut request = NetlinkMessage::new(header, NetlinkPayload::from(message));
        request.finalize();
        let mut bytes = vec![0; request.buffer_len()];
        request.serialize(&mut bytes);
        self.socket.send(&bytes, 0)?;
        let mut buffer = Vec::with_capacity(65536);
        let mut answer = None;
        loop {
            self.receive(&mut buffer)?;
            let mut datagram = buffer.as_slice();
            while !datagram.is_empty() {
                let reply = NetlinkMessage::<RouteNetlinkMessage>::deserialize(datagram)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                if reply.header.sequence_number == self.sequence {
                    match reply.payload {
                        NetlinkPayload::Error(error) => {
                            return match error.code {
                                None => Ok(answer),
                                Some(_) => Err(error.to_io()),
                            };
                        }
                        NetlinkPayload::InnerMessage(message) => answer = Some(message),
                        _ => {}
                    }
                }
                // Messages are aligned to 4 octets.
                let length = (reply.header.length as usize + 3) & !3;
                if length == 0 || length >= datagram.len() {
                    break;
                }
                datagram = &datagram[length..];
            }
        }
    }

    /// Send the dump request `message` and return what the kernel answers,
    /// up to its end.
    fn dump(&mut self, message: RouteNetlinkMessage) -> io::Result<Vec<RouteNetlinkMessage>> {
        self.sequence = self.sequence.wrapping_add(1);
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | NLM_F_DUMP;
        header.sequence_number = self.sequence;
        let mut request = NetlinkMessage::new(header, NetlinkPayload::from(message));
        request.finalize();
        let mut bytes = vec![0; request.buffer_len()];
        request.serialize(&mut bytes);
        self.socket.send(&bytes, 0)?;
        let mut buffer = Vec::with_capacity(65536);
        let mut answers = Vec::new();
        loop {
            self.receive(&mut buffer)?;
            let mut datagram = buffer.as_slice();
            while !datagram.is_empty() {
                let reply = NetlinkMessage::<RouteNetlinkMessage>::deserialize(datagram)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                if reply.header.sequence_number == self.sequence {
                    match reply.payload {
                        NetlinkPayload::Done(_) => return Ok(answers),
                        NetlinkPayload::Error(error) => return Err(error.to_io()),
                        NetlinkPayload::InnerMessage(message) => answers.push(message),
                        _ => {}
                    }
                }
                // Messages are aligned to 4 octets.
                let length = (reply.header.length as usize + 3) & !3;
                if length == 0 || length >= datagram.len() {
                    break;
                }
                datagram = &datagram[length..];
            }
        }
    }

    /// Resolve a link in the namespace this socket was created in.
    fn get_link(&mut self, message: LinkMessage) -> io::Result<LinkMessage> {
        match self.exchange(RouteNetlinkMessage::GetLink(message), 0)? {
            Some(RouteNetlinkMessage::NewLink(link)) => Ok(link),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no link in the answer of rtnetlink",
            )),
        }
    }

    /// The interface through which Linux routes packets from the local
    /// address `source` to `destination`: loopback when both are this host's.
    #[cfg(fast_path)]
    pub fn route_interface(&mut self, source: Ipv4Addr, destination: Ipv4Addr) -> io::Result<u32> {
        let mut message = RouteMessage::default();
        message.header.address_family = AddressFamily::Inet;
        message.header.destination_prefix_length = 32;
        message.header.source_prefix_length = 32;
        message
            .attributes
            .push(RouteAttribute::Destination(RouteAddress::Inet(destination)));
        message
            .attributes
            .push(RouteAttribute::Source(RouteAddress::Inet(source)));
        let interface =
            match self.exchange(RouteNetlinkMessage::GetRoute(message), 0)? {
                Some(RouteNetlinkMessage::NewRoute(route)) => route
                    .attributes
                    .into_iter()
                    .find_map(|attribute| match attribute {
                        RouteAttribute::Oif(index) => Some(index),
                        _ => None,
                    }),
                _ => None,
            };
        interface.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                format!("no route from {source} to {destination}"),
            )
        })
    }

    pub fn index_of(&mut self, name: &str) -> io::Result<u32> {
        let mut message = LinkMessage::default();
        message
            .attributes
            .push(LinkAttribute::IfName(name.to_owned()));
        Ok(self.get_link(message)?.header.index)
    }

    pub fn name_of(&mut self, index: u32) -> io::Result<Option<String>> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        let link = match self.get_link(message) {
            Ok(link) => link,
            Err(error) if error.raw_os_error() == Some(libc::ENODEV) => return Ok(None),
            Err(error) => return Err(error),
        };
        link.attributes
            .into_iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::IfName(name) => Some(name),
                _ => None,
            })
            .map(Some)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "no link name in the answer of rtnetlink",
                )
            })
    }

    pub fn set_up(&mut self, index: u32) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message.header.flags = LinkFlags::Up;
        message.header.change_mask = LinkFlags::Up;
        self.request(RouteNetlinkMessage::SetLink(message), 0)
    }

    /// Set device `index` up, its reverse path filter of IPv4 loose
    /// (`rp_filter` 2) in the same message: Linux filters by the greater
    /// of the device's setting and that of `all`, so the filter is loose
    /// whatever the host's settings are.
    pub fn set_up_with_loose_rp_filter(&mut self, index: u32) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message.header.flags = LinkFlags::Up;
        message.header.change_mask = LinkFlags::Up;
        message
            .attributes
            .push(LinkAttribute::Other(loose_rp_filter()));
        self.request(RouteNetlinkMessage::SetLink(message), 0)
    }

    /// Give device `index` the root qdisc noqueue. While the device is
    /// down, Linux then makes no default qdisc for it as it comes up.
    pub fn set_noqueue(&mut self, index: u32) -> io::Result<()> {
        let mut message = TcMessage::default();
        message.header.index = index as i32;
        message.header.parent = TcHandle::ROOT;
        message
            .attributes
            .push(TcAttribute::Kind("noqueue".to_owned()));
        self.request(
            RouteNetlinkMessage::NewQueueDiscipline(message),
            NLM_F_CREATE | NLM_F_REPLACE,
        )
    }

    pub fn set_mtu(&mut self, index: u32, mtu: u32) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message.attributes.push(LinkAttribute::Mtu(mtu));
        self.request(RouteNetlinkMessage::SetLink(message), 0)
    }

    /// Give link `index` no IPv6 addresses, not even a link-local one.
    pub fn disable_ipv6_addresses(&mut self, index: u32) -> io::Result<()> {
        use netlink_packet_route::link::{AfSpecInet6, AfSpecUnspec, In6AddrGenMode};
        let mut message = LinkMessage::default();
        message.header.index = index;
        message
            .attributes
            .push(LinkAttribute::AfSpecUnspec(vec![AfSpecUnspec::Inet6(
                vec![AfSpecInet6::AddrGenMode(In6AddrGenMode::None)],
            )]));
        self.request(RouteNetlinkMessage::SetLink(message), 0)
    }

    /// Make link `index` a port of `controller`, such as a VRF.
    pub fn set_controller(&mut self, index: u32, controller: u32) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message
            .attributes
            .push(LinkAttribute::Controller(controller));
        self.request(RouteNetlinkMessage::SetLink(message), 0)
    }

    /// Create VRF `name` for `table` at `index`, or at the index that Linux
    /// gives where it is 0, and return its index.
    pub fn add_vrf(&mut self, name: &str, table: u32, index: u32) -> io::Result<u32> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message
            .attributes
            .push(LinkAttribute::IfName(name.to_owned()));
        message.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Vrf),
            LinkInfo::Data(InfoData::Vrf(vec![InfoVrf::TableId(table)])),
        ]));
        self.request(
            RouteNetlinkMessage::NewLink(message),
            NLM_F_CREATE | NLM_F_EXCL,
        )?;
        self.index_of(name)
    }

    /// Create veth `name` with its other end `peer`, both with the largest
    /// MTU: whatever enters one end must be let through the other. They
    /// have no ARP, and the addresses `02:01:00:00:00:01` and `…:02`.
    #[cfg(fast_path)]
    pub fn add_veth(&mut self, name: &str, peer: &str) -> io::Result<()> {
        use netlink_packet_route::link::InfoVeth;
        let mtu = u32::from(u16::MAX);
        let end = |name: &str, last: u8| {
            let mut end = LinkMessage::default();
            end.header.flags = LinkFlags::Noarp;
            end.header.change_mask = LinkFlags::Noarp;
            end.attributes.push(LinkAttribute::IfName(name.to_owned()));
            end.attributes.push(LinkAttribute::Mtu(mtu));
            (end.attributes).push(LinkAttribute::Address(vec![2, 1, 0, 0, 0, last]));
            end
        };
        let far = end(peer, 2);
        let mut message = end(name, 1);
        message.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Veth),
            LinkInfo::Data(InfoData::Veth(InfoVeth::Peer(far))),
        ]));
        self.request(
            RouteNetlinkMessage::NewLink(message),
            NLM_F_CREATE | NLM_F_EXCL,
        )
    }

    /// Whether Linux sends the packets of veth `index`, whose two ends are up.
    /// A moment passes until it does: a work of the kernel has to see the
    /// carrier first, and Linux drops the packets until then.
    #[cfg(fast_path)]
    pub fn sends(&mut self, index: u32) -> io::Result<bool> {
        use netlink_packet_route::link::State;
        let mut message = LinkMessage::default();
        message.header.index = index;
        let up = LinkAttribute::OperState(State::Up);
        Ok(self.get_link(message)?.attributes.contains(&up))
    }

    /// Whether link `index` is a veth that was set up, with `alias`.
    #[cfg(fast_path)]
    pub fn is_up_veth(&mut self, index: u32, alias: &str) -> bool {
        let mut message = LinkMessage::default();
        message.header.index = index;
        self.get_link(message).is_ok_and(|link| {
            link.header.flags.contains(LinkFlags::Up)
                && link.attributes.iter().any(|attribute| {
                    matches!(attribute, LinkAttribute::LinkInfo(info)
                        if info.contains(&LinkInfo::Kind(InfoKind::Veth)))
                })
                && link.attributes.iter().any(
                    |attribute| matches!(attribute, LinkAttribute::IfAlias(name) if name == alias),
                )
        })
    }

    /// The MTU of link `index`.
    #[cfg(fast_path)]
    pub fn mtu_of(&mut self, index: u32) -> io::Result<u32> {
        self.link(index).map(|link| link.mtu)
    }

    /// Link `index`, with its MTU and its Ethernet address.
    #[cfg(fast_path)]
    pub fn link(&mut self, index: u32) -> io::Result<Link> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        link_of(&self.get_link(message)?).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "no link MTU in the answer of rtnetlink",
            )
        })
    }

    /// Give link `index` the alias `alias` (`ip link set … alias`).
    pub fn set_alias(&mut self, index: u32, alias: &str) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message
            .attributes
            .push(LinkAttribute::IfAlias(alias.to_owned()));
        self.request(RouteNetlinkMessage::SetLink(message), 0)
    }

    /// Whether a link has `controller` as its controller (`ip link show
    /// master CONTROLLER`).
    /// The VRFs of the network namespace: their index, name and table.
    pub fn vrfs(&mut self) -> io::Result<Vec<(u32, String, u32)>> {
        let links = self.dump(RouteNetlinkMessage::GetLink(LinkMessage::default()))?;
        Ok(links
            .into_iter()
            .filter_map(|link| {
                let RouteNetlinkMessage::NewLink(link) = link else {
                    return None;
                };
                let (mut name, mut table) = (None, None);
                for attribute in &link.attributes {
                    match attribute {
                        LinkAttribute::IfName(ifname) => name = Some(ifname.clone()),
                        LinkAttribute::LinkInfo(info) => {
                            table = info.iter().find_map(|info| match info {
                                LinkInfo::Data(InfoData::Vrf(data)) => {
                                    data.iter().find_map(|data| match data {
                                        InfoVrf::TableId(table) => Some(*table),
                                        _ => None,
                                    })
                                }
                                _ => None,
                            });
                        }
                        _ => {}
                    }
                }
                Some((link.header.index, name?, table?))
            })
            .collect())
    }

    pub fn has_ports(&mut self, controller: u32) -> io::Result<bool> {
        let links = self.dump(RouteNetlinkMessage::GetLink(LinkMessage::default()))?;
        Ok(links.into_iter().any(|link| match link {
            RouteNetlinkMessage::NewLink(link) => link
                .attributes
                .contains(&LinkAttribute::Controller(controller)),
            _ => false,
        }))
    }

    /// The index and the alias of link `name`, if there is one.
    pub fn alias_of(&mut self, name: &str) -> io::Result<Option<(u32, Option<String>)>> {
        let mut message = LinkMessage::default();
        message
            .attributes
            .push(LinkAttribute::IfName(name.to_owned()));
        let link = match self.get_link(message) {
            Ok(link) => link,
            Err(error) if error.raw_os_error() == Some(libc::ENODEV) => return Ok(None),
            Err(error) => return Err(error),
        };
        let alias = link
            .attributes
            .into_iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::IfAlias(alias) => Some(alias),
                _ => None,
            });
        Ok(Some((link.header.index, alias)))
    }

    /// Give link `index` the alternative name `name` (`ip link property
    /// add … altname`).
    pub fn add_altname(&mut self, index: u32, name: &str) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message
            .attributes
            .push(LinkAttribute::PropList(vec![Prop::AltIfName(
                name.to_owned(),
            )]));
        self.request(
            RouteNetlinkMessage::NewLinkProp(message),
            NLM_F_CREATE | NLM_F_EXCL,
        )
    }

    /// Take the alternative name `name` from link `index` (`ip link
    /// property del … altname`).
    pub fn delete_altname(&mut self, index: u32, name: &str) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message
            .attributes
            .push(LinkAttribute::PropList(vec![Prop::AltIfName(
                name.to_owned(),
            )]));
        self.request(RouteNetlinkMessage::DelLinkProp(message), 0)
    }

    pub fn delete_link(&mut self, index: u32) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        self.request(RouteNetlinkMessage::DelLink(message), 0)
    }

    /// Put link `index` in device group `group` (`ip link set DEV group
    /// GROUP`).
    pub fn set_group(&mut self, index: u32, group: u32) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message.attributes.push(LinkAttribute::Group(group));
        self.request(RouteNetlinkMessage::SetLink(message), 0)
    }

    /// Remove every link of device group `group` at once (`ip link delete
    /// group GROUP`): a group without a link is an `ENODEV` error.
    pub fn delete_group(&mut self, group: u32) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.attributes.push(LinkAttribute::Group(group));
        self.request(RouteNetlinkMessage::DelLink(message), 0)
    }

    /// Give link `index` the address `address/prefix`; an IPv6 address
    /// without duplicate address detection, which a TUN does not run.
    pub fn add_address(&mut self, index: u32, address: IpAddr, prefix: u8) -> io::Result<()> {
        let mut message = AddressMessage::default();
        message.header.family = family(address);
        message.header.prefix_len = prefix;
        message.header.index = index;
        if address.is_ipv6() {
            message.header.flags = AddressHeaderFlags::Nodad;
            message
                .attributes
                .push(AddressAttribute::Flags(AddressFlags::Nodad));
        } else {
            message.attributes.push(AddressAttribute::Local(address));
        }
        message.attributes.push(AddressAttribute::Address(address));
        self.request(
            RouteNetlinkMessage::NewAddress(message),
            NLM_F_CREATE | NLM_F_EXCL,
        )
    }

    /// The global IPv6 addresses of every link.
    pub fn ipv6_addresses(&mut self) -> io::Result<Vec<Ipv6Address>> {
        let mut message = AddressMessage::default();
        message.header.family = AddressFamily::Inet6;
        let addresses = self
            .dump(RouteNetlinkMessage::GetAddress(message))?
            .iter()
            .filter_map(|message| match message {
                RouteNetlinkMessage::NewAddress(address) => global_ipv6(address),
                _ => None,
            })
            .collect();
        Ok(addresses)
    }

    /// Route `destination/32` through link `index` in `table`.
    pub fn add_route(&mut self, destination: Ipv4Addr, index: u32, table: u32) -> io::Result<()> {
        let mut message = route_message(AddressFamily::Inet, table, None);
        message.header.destination_prefix_length = 32;
        message
            .attributes
            .push(RouteAttribute::Destination(RouteAddress::Inet(destination)));
        message.attributes.push(RouteAttribute::Oif(index));
        self.request(
            RouteNetlinkMessage::NewRoute(message),
            NLM_F_CREATE | NLM_F_EXCL,
        )
    }

    /// Route everything of IPv4, or of IPv6, through link `index` in
    /// `table`, with `metric`.
    pub fn add_default_route(
        &mut self,
        ipv6: bool,
        index: u32,
        table: u32,
        metric: Option<u32>,
    ) -> io::Result<()> {
        let mut message = route_message(family_of(ipv6), table, metric);
        message.attributes.push(RouteAttribute::Oif(index));
        self.request(
            RouteNetlinkMessage::NewRoute(message),
            NLM_F_CREATE | NLM_F_EXCL,
        )
    }

    /// Make everything of IPv4, or of IPv6, unreachable in `table`, after
    /// any other route: [`LAST_METRIC`].
    /// Add the unreachable default route of `table`: an `EEXIST` error
    /// when the table has one, unless `replace`.
    pub fn add_unreachable_default_route(
        &mut self,
        ipv6: bool,
        table: u32,
        replace: bool,
    ) -> io::Result<()> {
        let replace = if replace { NLM_F_REPLACE } else { NLM_F_EXCL };
        self.request(
            RouteNetlinkMessage::NewRoute(unreachable_default(ipv6, table)),
            NLM_F_CREATE | replace,
        )
    }

    pub fn delete_unreachable_default_route(&mut self, ipv6: bool, table: u32) -> io::Result<()> {
        self.request(
            RouteNetlinkMessage::DelRoute(unreachable_default(ipv6, table)),
            0,
        )
    }

    pub fn add_rule(&mut self, rule: Rule) -> io::Result<()> {
        self.request(
            RouteNetlinkMessage::NewRule(rule_message(rule)),
            NLM_F_CREATE | NLM_F_EXCL,
        )
    }

    pub fn delete_rule(&mut self, rule: Rule) -> io::Result<()> {
        self.request(RouteNetlinkMessage::DelRule(rule_message(rule)), 0)
    }

    /// Route everything of IPv6 from `source/prefix` through link `index`
    /// in `table`, with `metric`: a route by source, which a kernel without
    /// `CONFIG_IPV6_SUBTREES` refuses with `EINVAL`.
    pub fn add_source_route(&mut self, route: SourceRoute) -> io::Result<()> {
        self.request(
            RouteNetlinkMessage::NewRoute(source_route_message(route)),
            NLM_F_CREATE | NLM_F_EXCL,
        )
    }

    pub fn delete_source_route(&mut self, route: SourceRoute) -> io::Result<()> {
        self.request(
            RouteNetlinkMessage::DelRoute(source_route_message(route)),
            0,
        )
    }
}

/// What Linux announces of the IPv6 addresses of the links of the network
/// namespace that it was made in (`RTNLGRP_IPV6_IFADDR`).
pub(crate) struct AddressEvents {
    socket: Socket,
    buffer: Vec<u8>,
}

impl AddressEvents {
    pub fn new() -> io::Result<Self> {
        let mut socket = socket()?;
        // The group of the IPv6 addresses, RTMGRP_IPV6_IFADDR.
        socket.bind(&SocketAddr::new(0, 0x100))?;
        Ok(Self {
            socket,
            buffer: Vec::with_capacity(65536),
        })
    }

    /// The global IPv6 addresses that the next datagram announces, each
    /// with whether it was added or removed, within [`ANSWER`]: `TimedOut`
    /// past it. `ENOBUFS` says that announcements were lost.
    pub fn next(&mut self) -> io::Result<Vec<(Ipv6Address, bool)>> {
        receive(&self.socket, &mut self.buffer)?;
        Ok(address_changes(&self.buffer))
    }
}

/// The global IPv6 addresses of the `RTM_NEWADDR` and `RTM_DELADDR`
/// messages of `datagram`, each with whether it was added.
fn address_changes(mut datagram: &[u8]) -> Vec<(Ipv6Address, bool)> {
    let mut changes = Vec::new();
    while let Some(length) = datagram
        .first_chunk::<4>()
        .map(|length| u32::from_ne_bytes(*length))
    {
        let change = match NetlinkMessage::<RouteNetlinkMessage>::deserialize(datagram) {
            Ok(NetlinkMessage {
                payload: NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(address)),
                ..
            }) => global_ipv6(&address).map(|address| (address, true)),
            Ok(NetlinkMessage {
                payload: NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelAddress(address)),
                ..
            }) => global_ipv6(&address).map(|address| (address, false)),
            _ => None,
        };
        changes.extend(change);
        // Messages are aligned to 4 octets.
        let length = (length as usize + 3) & !3;
        if length == 0 || length >= datagram.len() {
            break;
        }
        datagram = &datagram[length..];
    }
    changes
}

/// What Linux announces of the links of the network namespace that it was
/// made in (`RTNLGRP_LINK`).
#[cfg(fast_path)]
pub(crate) struct LinkEvents {
    socket: Socket,
    buffer: Vec<u8>,
}

#[cfg(fast_path)]
impl LinkEvents {
    pub fn new() -> io::Result<Self> {
        let mut socket = socket()?;
        // The group of the links, RTMGRP_LINK.
        socket.bind(&SocketAddr::new(0, 1))?;
        Ok(Self {
            socket,
            buffer: Vec::with_capacity(65536),
        })
    }

    /// The links whose announcement the next datagram has, within
    /// [`ANSWER`]: `TimedOut` past it. `ENOBUFS` says that announcements
    /// were lost.
    pub fn next(&mut self) -> io::Result<Vec<Link>> {
        receive(&self.socket, &mut self.buffer)?;
        Ok(announced(&self.buffer))
    }
}

/// A link as Linux gives it: its index, its MTU, and its Ethernet address
/// where it has one.
#[cfg(fast_path)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Link {
    pub index: u32,
    pub mtu: u32,
    pub address: Option<[u8; 6]>,
}

/// The link of `message`, if it has an MTU.
#[cfg(fast_path)]
fn link_of(message: &LinkMessage) -> Option<Link> {
    let (mut mtu, mut address) = (None, None);
    for attribute in &message.attributes {
        match attribute {
            LinkAttribute::Mtu(value) => mtu = Some(*value),
            LinkAttribute::Address(value) => address = <[u8; 6]>::try_from(&value[..]).ok(),
            _ => {}
        }
    }
    Some(Link {
        index: message.header.index,
        mtu: mtu?,
        address,
    })
}

/// The links of the `RTM_NEWLINK` messages of `datagram` that have an MTU.
#[cfg(fast_path)]
fn announced(mut datagram: &[u8]) -> Vec<Link> {
    let mut links = Vec::new();
    // Each message starts with its length, which a message that does not
    // parse still gives.
    while let Some(length) = datagram
        .first_chunk::<4>()
        .map(|length| u32::from_ne_bytes(*length))
    {
        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(datagram);
        if let Ok(NetlinkMessage {
            payload: NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)),
            ..
        }) = message
            && let Some(link) = link_of(&link)
        {
            links.push(link);
        }
        // Messages are aligned to 4 octets.
        let length = (length as usize + 3) & !3;
        if length == 0 || length >= datagram.len() {
            break;
        }
        datagram = &datagram[length..];
    }
    links
}

fn family(address: IpAddr) -> AddressFamily {
    family_of(address.is_ipv6())
}

fn family_of(ipv6: bool) -> AddressFamily {
    if ipv6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    }
}

/// A route of `family` to everything, in `table`, with `metric`.
fn unreachable_default(ipv6: bool, table: u32) -> RouteMessage {
    let mut message = route_message(family_of(ipv6), table, Some(LAST_METRIC));
    message.header.scope = RouteScope::Universe;
    message.header.kind = RouteType::Unreachable;
    message
}

fn route_message(family: AddressFamily, table: u32, metric: Option<u32>) -> RouteMessage {
    let mut message = RouteMessage::default();
    message.header.address_family = family;
    // Tables above 255 are only in the attribute.
    message.header.table = u8::try_from(table).unwrap_or(0);
    message.header.protocol = RouteProtocol::Boot;
    message.header.scope = RouteScope::Link;
    message.header.kind = RouteType::Unicast;
    message.attributes.push(RouteAttribute::Table(table));
    message
        .attributes
        .extend(metric.map(RouteAttribute::Priority));
    message
}

/// The global IPv6 address that `message` gives a link, if it does.
fn global_ipv6(message: &AddressMessage) -> Option<Ipv6Address> {
    if message.header.family != AddressFamily::Inet6
        || message.header.scope != AddressScope::Universe
    {
        return None;
    }
    message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            AddressAttribute::Address(IpAddr::V6(address)) => Some(Ipv6Address {
                index: message.header.index,
                address: *address,
                prefix: message.header.prefix_len,
            }),
            _ => None,
        })
}

fn rule_message(rule: Rule) -> RuleMessage {
    let mut message = RuleMessage::default();
    message.header.family = family(rule.source);
    message.header.src_len = rule.prefix;
    message.header.table = u8::try_from(rule.table).unwrap_or(0);
    message.header.action = RuleAction::ToTable;
    message
        .attributes
        .push(RuleAttribute::Priority(rule.priority));
    message.attributes.push(RuleAttribute::Source(rule.source));
    message.attributes.push(RuleAttribute::Table(rule.table));
    message
}

/// `IFLA_AF_SPEC`, whose `AF_INET` has `IFLA_INET_CONF` with
/// `IPV4_DEVCONF_RP_FILTER` 2 alone (include/uapi/linux/if_link.h and
/// ip.h): the netlink crate's own form of the configuration writes every
/// setting.
fn loose_rp_filter() -> DefaultNla {
    const IFLA_AF_SPEC: u16 = 26;
    const IFLA_INET_CONF: u16 = 1;
    const IPV4_DEVCONF_RP_FILTER: u16 = 8;
    let attribute = |kind: u16, value: &[u8]| {
        let mut attribute = Vec::with_capacity(4 + value.len());
        attribute.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
        attribute.extend_from_slice(&kind.to_ne_bytes());
        attribute.extend_from_slice(value);
        attribute
    };
    let setting = attribute(IPV4_DEVCONF_RP_FILTER, &2u32.to_ne_bytes());
    let settings = attribute(IFLA_INET_CONF | NLA_F_NESTED, &setting);
    let inet = attribute(libc::AF_INET as u16 | NLA_F_NESTED, &settings);
    DefaultNla::new(IFLA_AF_SPEC | NLA_F_NESTED, inet)
}

fn source_route_message(route: SourceRoute) -> RouteMessage {
    let mut message = route_message(AddressFamily::Inet6, route.table, Some(route.metric));
    message.header.source_prefix_length = route.prefix;
    message
        .attributes
        .push(RouteAttribute::Source(RouteAddress::Inet6(route.source)));
    message.attributes.push(RouteAttribute::Oif(route.index));
    message
}

/// The chains of Linux's table of a network namespace's devices by index
/// (`NETDEV_HASHENTRIES`, net/core/dev.c `dev_index_hash`): Linux finds a
/// device by its index in the chain of the index's last octet, newest device
/// first. A device made early, as N3, ends up last in its chain, and every
/// lookup of it walks the TUNs and VRFs made after it there.
const CHAINS: u32 = 256;

/// The chains that [`keep_chain`] kept, a bit each.
static KEPT_CHAINS: [AtomicU64; (CHAINS / 64) as usize] =
    [const { AtomicU64::new(0) }; (CHAINS / 64) as usize];

/// Keeps the chain of device `index` to it and the devices that it already
/// has: the TUNs and VRFs that the crate makes from now on take other
/// chains, so that Linux finds the device in as many steps whatever their
/// number. The chains are kept for the process, whatever the namespace.
#[cfg_attr(not(fast_path), allow(dead_code))]
pub(crate) fn keep_chain(index: u32) {
    let chain = index % CHAINS;
    KEPT_CHAINS[(chain / 64) as usize].fetch_or(1 << (chain % 64), Ordering::Relaxed);
}

/// Whether device `index` is on a chain that [`keep_chain`] kept.
pub(crate) fn chain_kept(index: u32) -> bool {
    let chain = index % CHAINS;
    KEPT_CHAINS[(chain / 64) as usize].load(Ordering::Relaxed) & 1 << (chain % 64) != 0
}

/// The index at which to make a device that the crate makes by netlink, off
/// every chain that [`keep_chain`] kept: the next of a range of this
/// process, far above the indexes that Linux gives, which stay for the TUNs.
/// 0, the index that Linux gives, while no chain is kept.
pub(crate) fn free_index() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    if KEPT_CHAINS
        .iter()
        .all(|chains| chains.load(Ordering::Relaxed) == 0)
    {
        return 0;
    }
    // A start of its own for each process: two processes in a namespace
    // seldom ask for the same index.
    use std::hash::{BuildHasher, Hasher};
    let start = 0x2000_0000
        | std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish() as u32
            & 0x0fff_0000;
    let _ = NEXT.compare_exchange(0, start, Ordering::Relaxed, Ordering::Relaxed);
    loop {
        let index = NEXT.fetch_add(1, Ordering::Relaxed);
        if !chain_kept(index) {
            return index;
        }
    }
}

/// The devices that the crate makes, at most, for one TUN of a chain that
/// no one kept: Linux gives each the next free index, and the last stays on
/// its chain whatever it is.
pub(crate) const CHAIN_ATTEMPTS: usize = 8;

#[cfg(test)]
mod tests {
    use super::*;

    /// The announcements of three links, one of which has no MTU and one an
    /// Ethernet address, and of an IP address, in one datagram.
    #[cfg(fast_path)]
    #[test]
    fn the_mtu_and_the_address_of_announced_links_are_read() {
        let message = |payload: RouteNetlinkMessage| {
            let mut message = NetlinkMessage::new(NetlinkHeader::default(), payload.into());
            message.finalize();
            let mut bytes = vec![0; message.buffer_len()];
            message.serialize(&mut bytes);
            bytes
        };
        let link = |index, mtu: Option<u32>, address: Option<Vec<u8>>| {
            let mut link = LinkMessage::default();
            link.header.index = index;
            link.attributes
                .push(LinkAttribute::IfName(format!("n3{index}")));
            link.attributes.extend(address.map(LinkAttribute::Address));
            link.attributes.extend(mtu.map(LinkAttribute::Mtu));
            RouteNetlinkMessage::NewLink(link)
        };
        let mut address = AddressMessage::default();
        address.header.index = 7;
        let datagram = [
            message(link(7, Some(1400), Some(vec![2, 0, 0, 0, 0, 7]))),
            message(RouteNetlinkMessage::NewAddress(address)),
            message(link(9, None, Some(vec![2, 0, 0, 0, 0, 9]))),
            message(link(1, Some(65536), Some(vec![0; 6]))),
            message(link(4, Some(1280), None)),
        ]
        .concat();
        let link = |index, mtu, address| Link {
            index,
            mtu,
            address,
        };
        assert_eq!(
            announced(&datagram),
            [
                link(7, 1400, Some([2, 0, 0, 0, 0, 7])),
                link(1, 65536, Some([0; 6])),
                link(4, 1280, None)
            ]
        );
        assert_eq!(announced(&datagram[..3]), []);
    }

    /// Linux announces the change of a link's MTU to the socket of the
    /// links' events, in the namespace that it was made in. In a network
    /// namespace of its own, as root or in a user namespace:
    /// `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="unshare --user
    /// --map-root-user --net --" cargo test --features ebpf --lib -- --ignored
    /// announced`.
    #[cfg(fast_path)]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn the_change_of_an_mtu_is_announced() {
        crate::bounded(|| {
            // SAFETY: unshare only changes this thread's namespace.
            assert_eq!(
                unsafe { libc::unshare(libc::CLONE_NEWNET) },
                0,
                "a network namespace of its own: {}",
                io::Error::last_os_error()
            );
            let mut events = LinkEvents::new().unwrap();
            let mut netlink = Netlink::new().unwrap();
            let lo = netlink.index_of("lo").unwrap();
            let status = std::process::Command::new("ip")
                .args(["link", "set", "lo", "mtu", "1400"])
                .status()
                .unwrap();
            assert!(status.success());
            let announced = loop {
                let changed = events.next().unwrap();
                if let Some(link) = changed.iter().find(|link| link.index == lo) {
                    break link.mtu;
                }
            };
            assert_eq!(announced, 1400);
            assert_eq!(netlink.mtu_of(lo).unwrap(), 1400);
        });
    }

    /// Move this thread to a network namespace of its own.
    fn isolate() {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "a network namespace of its own: {}",
            io::Error::last_os_error()
        );
    }

    /// A rule that is there already is refused, rather than added twice.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_rule_that_is_there_already_is_refused() {
        crate::bounded(|| {
            isolate();
            let mut netlink = Netlink::new().unwrap();
            let rule = Rule {
                source: Ipv4Addr::new(198, 19, 9, 1).into(),
                prefix: 32,
                table: 29200,
                priority: 15200,
            };
            netlink.add_rule(rule).unwrap();
            let error = netlink.add_rule(rule).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EEXIST));
        });
    }

    /// Announcements that found the socket's buffer full are said to be lost
    /// (`ENOBUFS`), and not to have taken too long.
    #[cfg(fast_path)]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn announcements_that_found_no_room_are_said_to_be_lost() {
        crate::bounded(|| {
            isolate();
            let mut events = LinkEvents::new().unwrap();
            // The smallest buffer that Linux gives a socket: two announcements
            // overflow it
            let size: libc::c_int = 0;
            // SAFETY: the option is an int, which `size` is, of its size.
            let set = unsafe {
                libc::setsockopt(
                    events.socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const size).cast(),
                    size_of_val(&size) as libc::socklen_t,
                )
            };
            assert_eq!(set, 0, "{}", io::Error::last_os_error());
            for mtu in 1400..1410 {
                let mtu = mtu.to_string();
                let status = std::process::Command::new("ip")
                    .args(["link", "set", "lo", "mtu", &mtu])
                    .status()
                    .unwrap();
                assert!(status.success());
            }
            let error = loop {
                if let Err(error) = events.next() {
                    break error;
                }
            };
            assert_eq!(error.raw_os_error(), Some(libc::ENOBUFS), "{error}");
        });
    }

    /// A request whose answer does not come returns an error, and does not
    /// hold its caller, a task of the runtime, for ever.
    #[test]
    fn waiting_for_an_answer_that_does_not_come_ends() {
        let (sender, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut netlink = Netlink::new().unwrap();
            let started = std::time::Instant::now();
            let error = netlink.receive(&mut Vec::with_capacity(4096)).unwrap_err();
            sender.send((error.kind(), started.elapsed())).unwrap();
        });
        let (kind, waited) = answer
            .recv_timeout(4 * ANSWER)
            .expect("still waiting for the kernel");
        assert_eq!(kind, io::ErrorKind::TimedOut);
        assert!(waited >= ANSWER / 2, "{waited:?}");
    }

    /// A kept chain holds every index of its last octet, and no other.
    #[test]
    fn a_kept_chain_is_that_of_the_last_octet_of_an_index() {
        // An index that no other test keeps: the chains are the process's.
        keep_chain(4 * 256 + 191);
        assert!(chain_kept(191));
        assert!(chain_kept(70 * 256 + 191));
        assert!(!chain_kept(190));
        assert!(!chain_kept(192));
    }
}
