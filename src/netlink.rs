// rtnetlink requests. Each waits for the kernel's answer, for at most one
// second.

use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use netlink_packet_core::{
    DefaultNla, NLA_F_NESTED, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_EXCL,
    NLM_F_REPLACE, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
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

pub(crate) const MAIN_TABLE: u32 = 254;

// Packets from `source/prefix` use `table`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    pub source: IpAddr,
    pub prefix: u8,
    pub table: u32,
    pub priority: u32,
}

// An IPv6 default route for packets from `source/prefix`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SourceRoute {
    pub source: Ipv6Addr,
    pub prefix: u8,
    pub index: u32,
    pub table: u32,
    pub metric: u32,
}

// The highest metric, for the unreachable default route of a VRF's table: every
// other route goes first (Documentation/networking/vrf.rst).
pub(crate) const LAST_METRIC: u32 = 4278198272;

// A global IPv6 address of a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ipv6Address {
    pub index: u32,
    pub address: Ipv6Addr,
    pub prefix: u8,
}

// How long a request waits. The kernel answers within the system call, but an
// answer can be lost if the socket's buffer is full. An endpoint calls this
// from a task of the caller's runtime, so it must not block for ever.
const ANSWER: Duration = Duration::from_secs(1);

// A `NETLINK_ROUTE` socket.
pub(crate) struct Netlink {
    socket: Socket,
    sequence: u32,
}

// Reads the next datagram into `buffer`. A signal does not end the wait, and does
// not make it longer.
fn receive(socket: &Socket, buffer: &mut Vec<u8>) -> io::Result<()> {
    buffer.clear();
    let until = Instant::now() + ANSWER;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        let mut ready = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let left = left.as_micros().div_ceil(1000) as libc::c_int;
        // SAFETY: one pollfd, which the call writes.
        let received = match unsafe { libc::poll(&raw mut ready, 1, left) } {
            0 => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("no answer from rtnetlink within {ANSWER:?}"),
                ));
            }
            1 => socket.recv(buffer, libc::MSG_DONTWAIT).map(drop),
            _ => Err(io::Error::last_os_error()),
        };
        match received {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            received => return received,
        }
    }
}

impl Netlink {
    pub fn new() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.connect(&SocketAddr::new(0, 0))?;
        Ok(Self {
            socket,
            sequence: 0,
        })
    }

    // A second descriptor of the same socket, which stays in its network
    // namespace. Two threads must not use the socket at once.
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

    // The cookie of the socket's network namespace (Linux 5.14).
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

    fn receive(&mut self, buffer: &mut Vec<u8>) -> io::Result<()> {
        receive(&self.socket, buffer)
    }

    // Sends `message` and waits for the acknowledgement.
    fn request(&mut self, message: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        self.exchange(message, flags).map(|_| ())
    }

    // Sends `message` and returns the link or route that Linux answers with.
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

    fn dump(&mut self, message: RouteNetlinkMessage) -> io::Result<Vec<RouteNetlinkMessage>> {
        // The kernel can change the table while sending a multipart reply.
        // Each attempt has its own sequence and starts with an empty list.
        for _ in 0..2 {
            match self.dump_once(message.clone()) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => return result,
            }
        }
        self.dump_once(message)
    }

    fn dump_once(&mut self, message: RouteNetlinkMessage) -> io::Result<Vec<RouteNetlinkMessage>> {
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
        let mut interrupted = false;
        loop {
            self.receive(&mut buffer)?;
            let mut datagram = buffer.as_slice();
            while !datagram.is_empty() {
                let reply = NetlinkMessage::<RouteNetlinkMessage>::deserialize(datagram)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                if reply.header.sequence_number == self.sequence {
                    // Drain through NLMSG_DONE even when an earlier message
                    // marked the dump inconsistent.
                    interrupted |= reply.header.flags & NLM_F_DUMP_INTR != 0;
                    match reply.payload {
                        NetlinkPayload::Done(done) if done.code != 0 => {
                            return Err(io::Error::from_raw_os_error(done.code.saturating_abs()));
                        }
                        NetlinkPayload::Done(_) if interrupted => {
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "incomplete rtnetlink dump",
                            ));
                        }
                        NetlinkPayload::Done(_) => return Ok(answers),
                        NetlinkPayload::Overrun(_) => interrupted = true,
                        NetlinkPayload::Error(error) => return Err(error.to_io()),
                        NetlinkPayload::InnerMessage(message) if !interrupted => {
                            answers.push(message)
                        }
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

    fn get_link(&mut self, message: LinkMessage) -> io::Result<LinkMessage> {
        match self.exchange(RouteNetlinkMessage::GetLink(message), 0)? {
            Some(RouteNetlinkMessage::NewLink(link)) => Ok(link),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no link in the answer of rtnetlink",
            )),
        }
    }

    // The interface of the route from `source` to `destination`, of one IP version.
    // Loopback if both are on this host.
    #[cfg(fast_path)]
    pub fn route_interface(
        &mut self,
        source: std::net::IpAddr,
        destination: std::net::IpAddr,
    ) -> io::Result<u32> {
        let mut message = RouteMessage::default();
        let (family, bits) = match source.is_ipv4() {
            true => (AddressFamily::Inet, 32),
            false => (AddressFamily::Inet6, 128),
        };
        message.header.address_family = family;
        message.header.destination_prefix_length = bits;
        message.header.source_prefix_length = bits;
        message
            .attributes
            .push(RouteAttribute::Destination(destination.into()));
        message
            .attributes
            .push(RouteAttribute::Source(source.into()));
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

    // Sets the device up with `rp_filter` 2 (loose). Linux uses the greater of
    // this setting and that of `all`, so the filter is loose whatever the host
    // sets.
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

    // On a device that is down, so that Linux creates no default qdisc when it
    // comes up.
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

    // Not even a link-local address.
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

    pub fn set_controller(&mut self, index: u32, controller: u32) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message
            .attributes
            .push(LinkAttribute::Controller(controller));
        self.request(RouteNetlinkMessage::SetLink(message), 0)
    }

    // Creates the VRF at `index`, or where Linux chooses for 0. Returns its
    // index.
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

    // Creates a veth pair with the largest MTU, without ARP, with the addresses
    // `02:01:00:00:00:01` and `…:02`.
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

    // Whether Linux sends the packets of veth `index`. It drops them until a
    // task of the kernel has seen the carrier, a moment after both ends are up.
    #[cfg(fast_path)]
    pub fn sends(&mut self, index: u32) -> io::Result<bool> {
        use netlink_packet_route::link::State;
        let mut message = LinkMessage::default();
        message.header.index = index;
        let up = LinkAttribute::OperState(State::Up);
        Ok(self.get_link(message)?.attributes.contains(&up))
    }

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

    #[cfg(fast_path)]
    pub fn mtu_of(&mut self, index: u32) -> io::Result<u32> {
        self.link(index).map(|link| link.mtu)
    }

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

    pub fn set_alias(&mut self, index: u32, alias: &str) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message
            .attributes
            .push(LinkAttribute::IfAlias(alias.to_owned()));
        self.request(RouteNetlinkMessage::SetLink(message), 0)
    }

    // The index, name and table of each VRF.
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

    pub fn set_group(&mut self, index: u32, group: u32) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.header.index = index;
        message.attributes.push(LinkAttribute::Group(group));
        self.request(RouteNetlinkMessage::SetLink(message), 0)
    }

    // Deletes all links of the group at once. `ENODEV` for an empty group.
    pub fn delete_group(&mut self, group: u32) -> io::Result<()> {
        let mut message = LinkMessage::default();
        message.attributes.push(LinkAttribute::Group(group));
        self.request(RouteNetlinkMessage::DelLink(message), 0)
    }

    // An IPv6 address gets no duplicate address detection, which a TUN cannot
    // do.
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

    pub fn ipv6_addresses(&mut self) -> io::Result<Vec<Ipv6Address>> {
        let mut message = AddressMessage::default();
        message.header.family = AddressFamily::Inet6;
        let addresses = self
            .dump(RouteNetlinkMessage::GetAddress(message))?
            .iter()
            .filter_map(|message| match message {
                RouteNetlinkMessage::NewAddress(address) => usable_ipv6(address),
                _ => None,
            })
            .collect();
        Ok(addresses)
    }

    // A route to the network of `address` with a prefix of `length` bits.
    pub fn add_route(
        &mut self,
        address: IpAddr,
        length: u8,
        index: u32,
        table: u32,
    ) -> io::Result<()> {
        let mut message = route_message(family(address), table, None);
        message.header.destination_prefix_length = length;
        // Linux refuses a route to an address with host bits.
        let destination = match address {
            IpAddr::V4(address) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0);
                RouteAddress::Inet((address.to_bits() & mask).into())
            }
            IpAddr::V6(address) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0);
                RouteAddress::Inet6((address.to_bits() & mask).into())
            }
        };
        (message.attributes).push(RouteAttribute::Destination(destination));
        message.attributes.push(RouteAttribute::Oif(index));
        self.request(
            RouteNetlinkMessage::NewRoute(message),
            NLM_F_CREATE | NLM_F_EXCL,
        )
    }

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

    // `EEXIST` if the table already has one, unless `replace`.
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

    // `EINVAL` on a kernel without `CONFIG_IPV6_SUBTREES`.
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

// Announcements of IPv6 addresses in this network namespace.
pub(crate) struct AddressEvents {
    socket: Socket,
    buffer: Vec<u8>,
}

impl AddressEvents {
    pub fn new() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        // The group of the IPv6 addresses, RTMGRP_IPV6_IFADDR.
        socket.bind(&SocketAddr::new(0, 0x100))?;
        Ok(Self {
            socket,
            buffer: Vec::with_capacity(65536),
        })
    }

    // The addresses of the next datagram, and whether each was added (or
    // removed). `TimedOut` after a second. `ENOBUFS`: announcements were lost.
    pub fn next(&mut self) -> io::Result<Vec<(Ipv6Address, bool)>> {
        receive(&self.socket, &mut self.buffer)?;
        Ok(address_changes(&self.buffer))
    }
}

// Each address, and whether it was added.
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
            }) => usable_ipv6(&address).map(|address| (address, true)),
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

// Announcements of links in this network namespace.
#[cfg(fast_path)]
pub(crate) struct LinkEvents {
    socket: Socket,
    buffer: Vec<u8>,
}

#[cfg(fast_path)]
impl LinkEvents {
    pub fn new() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        // The group of the links, RTMGRP_LINK.
        socket.bind(&SocketAddr::new(0, 1))?;
        Ok(Self {
            socket,
            buffer: Vec::with_capacity(65536),
        })
    }

    // The links of the next datagram. `TimedOut` after a second. `ENOBUFS`:
    // announcements were lost.
    pub fn next(&mut self) -> io::Result<Vec<LinkChange>> {
        receive(&self.socket, &mut self.buffer)?;
        Ok(announced(&self.buffer))
    }
}

#[cfg(fast_path)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Link {
    pub index: u32,
    pub mtu: u32,
}

#[cfg(fast_path)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkChange {
    Mtu(Link),
    Removed(u32),
}

// `None` without an MTU.
#[cfg(fast_path)]
fn link_of(message: &LinkMessage) -> Option<Link> {
    let mtu = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            LinkAttribute::Mtu(mtu) => Some(*mtu),
            _ => None,
        })?;
    Some(Link {
        index: message.header.index,
        mtu,
    })
}

// Keep deletions in order. A later link may have the same index and MTU.
#[cfg(fast_path)]
fn announced(mut datagram: &[u8]) -> Vec<LinkChange> {
    let mut links = Vec::new();
    // The length comes first, so a message that does not parse can be skipped.
    while let Some(length) = datagram
        .first_chunk::<4>()
        .map(|length| u32::from_ne_bytes(*length))
    {
        let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(datagram);
        if let Ok(NetlinkMessage {
            payload: NetlinkPayload::InnerMessage(change),
            ..
        }) = message
        {
            match change {
                RouteNetlinkMessage::NewLink(link) => {
                    links.extend(link_of(&link).map(LinkChange::Mtu));
                }
                // A port that leaves a bridge still exists.
                RouteNetlinkMessage::DelLink(link)
                    if link.header.interface_family != AddressFamily::Bridge =>
                {
                    links.push(LinkChange::Removed(link.header.index));
                }
                _ => {}
            }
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

// `None` while Linux still checks the address. It announces it again after that.
fn usable_ipv6(message: &AddressMessage) -> Option<Ipv6Address> {
    let tentative = (message.header.flags).contains(AddressHeaderFlags::Tentative);
    global_ipv6(message).filter(|_| !tentative)
}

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

// `IFLA_AF_SPEC` with only `IPV4_DEVCONF_RP_FILTER` set to 2. The type of the
// netlink crate would write every setting.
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

// Linux finds a device by its index in a hash table of 256 chains
// (`NETDEV_HASHENTRIES`, `dev_index_hash`), by the last octet of the index,
// newest device first. An old device, such as the network interface, would be
// behind all TUNs and VRFs of its chain.
const CHAINS: u32 = 256;

// One bit per chain.
type Chains = [AtomicU64; (CHAINS / 64) as usize];

static KEPT_CHAINS: Chains = [const { AtomicU64::new(0) }; (CHAINS / 64) as usize];

// Keeps new TUNs and VRFs of this process off the chain of device `index`, so
// that Linux finds it as fast with many TUNs.
#[cfg_attr(not(fast_path), allow(dead_code))]
pub(crate) fn keep_chain(index: u32) {
    let chain = index % CHAINS;
    KEPT_CHAINS[(chain / 64) as usize].fetch_or(1 << (chain % 64), Ordering::Relaxed);
}

pub(crate) fn chain_kept(index: u32) -> bool {
    is_kept(&KEPT_CHAINS, index)
}

fn is_kept(kept: &Chains, index: u32) -> bool {
    let chain = index % CHAINS;
    kept[(chain / 64) as usize].load(Ordering::Relaxed) & 1 << (chain % 64) != 0
}

// An index for a new device, off the kept chains: the next of a range of this
// process, far above those that Linux gives. 0 (Linux chooses) if no chain is
// kept, or every chain.
pub(crate) fn free_index() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    if KEPT_CHAINS
        .iter()
        .all(|chains| chains.load(Ordering::Relaxed) == 0)
    {
        return 0;
    }
    // A different start for each process, so that two processes seldom ask for
    // the same index.
    use std::hash::{BuildHasher, Hasher};
    let start = 0x2000_0000
        | std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish() as u32
            & 0x0fff_0000;
    let _ = NEXT.compare_exchange(0, start, Ordering::Relaxed, Ordering::Relaxed);
    index_off(&KEPT_CHAINS, &NEXT)
}

fn index_off(kept: &Chains, next: &AtomicU32) -> u32 {
    (0..CHAINS)
        .map(|_| next.fetch_add(1, Ordering::Relaxed))
        .find(|&index| !is_kept(kept, index))
        .unwrap_or(0)
}

// How often to create a TUN again until it is off the kept chains. Linux gives
// each the next free index.
pub(crate) const CHAIN_ATTEMPTS: usize = 8;

// A pair of local sockets. Tests provide the replies without changing the links
// or addresses of the host.
#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use netlink_packet_core::DoneMessage;
    use netlink_sys::protocols::NETLINK_USERSOCK;

    pub(crate) struct Replies(pub(crate) Socket);

    pub(crate) fn pair() -> (Netlink, Replies) {
        let mut socket = Socket::new(NETLINK_USERSOCK).unwrap();
        let mut peer = Socket::new(NETLINK_USERSOCK).unwrap();
        let local = socket.bind_auto().unwrap();
        let remote = peer.bind_auto().unwrap();
        socket.connect(&remote).unwrap();
        peer.connect(&local).unwrap();
        (
            Netlink {
                socket,
                sequence: 0,
            },
            Replies(peer),
        )
    }

    impl Replies {
        pub(crate) fn send(
            &self,
            sequence: u32,
            flags: u16,
            payload: NetlinkPayload<RouteNetlinkMessage>,
        ) {
            let mut header = NetlinkHeader::default();
            header.sequence_number = sequence;
            header.flags = flags;
            let mut message = NetlinkMessage::new(header, payload);
            message.finalize();
            let mut bytes = vec![0; message.buffer_len()];
            message.serialize(&mut bytes);
            self.0.send(&bytes, 0).unwrap();
        }

        pub(crate) fn done(&self, sequence: u32, flags: u16, code: i32) {
            let mut done = DoneMessage::default();
            done.code = code;
            self.send(sequence, flags, NetlinkPayload::Done(done));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_address_dump_replaces_the_snapshot() {
        let (mut requests, replies) = fixture::pair();
        let add = |sequence, flags, index| {
            let mut address = AddressMessage::default();
            address.header.index = index;
            address.header.family = AddressFamily::Inet6;
            address
                .attributes
                .push(AddressAttribute::Address("2001:db8::1".parse().unwrap()));
            replies.send(
                sequence,
                flags,
                RouteNetlinkMessage::NewAddress(address).into(),
            );
        };
        // An intermediate message, then the end of the next dump.
        add(1, NLM_F_DUMP_INTR, 2);
        replies.done(1, 0, 0);
        add(2, 0, 3);
        replies.done(2, NLM_F_DUMP_INTR, 0);
        add(3, 0, 7);
        replies.done(3, 0, 0);
        let addresses = requests.ipv6_addresses().unwrap();
        assert_eq!(addresses.len(), 1);
        assert_eq!(addresses[0].index, 7);
        assert_eq!(requests.sequence, 3);
        add(4, 0, 9);
        replies.done(4, 0, -libc::EIO);
        assert_eq!(
            requests.ipv6_addresses().unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        replies.done(5, 0, 0);
        assert!(requests.ipv6_addresses().unwrap().is_empty());
    }

    #[test]
    fn a_new_index_is_off_the_kept_chains() {
        let next = AtomicU32::new(0x2000_00fe);
        let kept = [const { AtomicU64::new(u64::MAX) }; 4];
        // Linux chooses if every chain is kept.
        assert_eq!(index_off(&kept, &next), 0);
        kept[1].store(!(1 << 5), Ordering::Relaxed);
        assert_eq!(index_off(&kept, &next) % CHAINS, 64 + 5);
        assert_eq!(index_off(&kept, &next) % CHAINS, 64 + 5);
    }

    // Nothing can be sent from an address that Linux still checks.
    #[test]
    fn a_tentative_address_is_not_added_yet() {
        let announced = |flags: AddressHeaderFlags| {
            let mut address = AddressMessage::default();
            address.header.family = AddressFamily::Inet6;
            address.header.flags = flags;
            let of = AddressAttribute::Address("2001:db8::1".parse().unwrap());
            address.attributes.push(of);
            let payload = RouteNetlinkMessage::NewAddress(address);
            let mut message = NetlinkMessage::new(NetlinkHeader::default(), payload.into());
            message.finalize();
            let mut bytes = vec![0; message.buffer_len()];
            message.serialize(&mut bytes);
            address_changes(&bytes).len()
        };
        assert_eq!(announced(AddressHeaderFlags::Tentative), 0);
        assert_eq!(announced(AddressHeaderFlags::empty()), 1);
    }

    // A bridge announces a port that leaves it as removed, with its own family.
    #[cfg(fast_path)]
    #[test]
    fn a_removed_link_is_announced_without_an_mtu_and_is_no_bridge_port() {
        let removed = |family| {
            let mut link = LinkMessage::default();
            link.header.interface_family = family;
            link.header.index = 47;
            let mut message = NetlinkMessage::<RouteNetlinkMessage>::new(
                NetlinkHeader::default(),
                RouteNetlinkMessage::DelLink(link).into(),
            );
            message.finalize();
            let mut bytes = vec![0; message.buffer_len()];
            message.serialize(&mut bytes);
            announced(&bytes)
        };
        assert_eq!(removed(AddressFamily::Unspec), [LinkChange::Removed(47)]);
        assert_eq!(removed(AddressFamily::Bridge), []);
    }

    // A link without an MTU is ignored. Removing and replacing one stays visible.
    #[cfg(fast_path)]
    #[test]
    fn the_mtu_of_announced_links_is_read() {
        let message = |payload: RouteNetlinkMessage| {
            let mut message = NetlinkMessage::new(NetlinkHeader::default(), payload.into());
            message.finalize();
            let mut bytes = vec![0; message.buffer_len()];
            message.serialize(&mut bytes);
            bytes
        };
        let link = |index, mtu: Option<u32>| {
            let mut link = LinkMessage::default();
            link.header.index = index;
            link.attributes
                .push(LinkAttribute::IfName(format!("n3{index}")));
            link.attributes.extend(mtu.map(LinkAttribute::Mtu));
            RouteNetlinkMessage::NewLink(link)
        };
        let mut address = AddressMessage::default();
        address.header.index = 7;
        let mut removed = LinkMessage::default();
        removed.header.index = 7;
        let datagram = [
            message(link(7, Some(1400))),
            message(RouteNetlinkMessage::NewAddress(address)),
            message(link(9, None)),
            message(RouteNetlinkMessage::DelLink(removed)),
            message(link(7, Some(1400))),
            message(link(1, Some(65536))),
        ]
        .concat();
        let link = |index, mtu| LinkChange::Mtu(Link { index, mtu });
        assert_eq!(
            announced(&datagram),
            [
                link(7, 1400),
                LinkChange::Removed(7),
                link(7, 1400),
                link(1, 65536)
            ]
        );
        assert_eq!(announced(&datagram[..3]), []);
    }

    // Needs root, or a user namespace:
    // `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="unshare --user
    // --map-root-user --net --" cargo test --features ebpf --lib -- --ignored
    // announced`.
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
                if let Some(mtu) = changed.iter().find_map(|change| match change {
                    LinkChange::Mtu(link) if link.index == lo => Some(link.mtu),
                    _ => None,
                }) {
                    break mtu;
                }
            };
            assert_eq!(announced, 1400);
            assert_eq!(netlink.mtu_of(lo).unwrap(), 1400);
        });
    }

    // Moves this thread to a new network namespace.
    fn isolate() {
        // SAFETY: unshare only changes this thread's namespace.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "a network namespace of its own: {}",
            io::Error::last_os_error()
        );
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn a_rule_that_is_there_already_is_refused() {
        crate::bounded(|| {
            isolate();
            let mut netlink = Netlink::new().unwrap();
            let rule = Rule {
                source: std::net::Ipv4Addr::new(198, 19, 9, 1).into(),
                prefix: 32,
                table: 29200,
                priority: 15200,
            };
            netlink.add_rule(rule).unwrap();
            let error = netlink.add_rule(rule).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(libc::EEXIST));
        });
    }

    // `ENOBUFS`, not `TimedOut`.
    #[cfg(fast_path)]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN"]
    fn announcements_that_found_no_room_are_said_to_be_lost() {
        crate::bounded(|| {
            isolate();
            let mut events = LinkEvents::new().unwrap();
            // The smallest buffer that Linux gives. Two announcements overflow it.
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

    // Signals come all the time. Each one interrupts the wait.
    #[test]
    fn waiting_for_an_answer_that_does_not_come_ends_in_time() {
        use std::os::unix::thread::JoinHandleExt;
        extern "C" fn nothing(_: libc::c_int) {}
        // SAFETY: plain data, then a handler that does nothing.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = nothing as extern "C" fn(libc::c_int) as usize;
            assert_eq!(
                libc::sigaction(libc::SIGUSR2, &action, std::ptr::null_mut()),
                0
            );
        }
        let (sender, answer) = std::sync::mpsc::channel();
        let waiting = std::thread::spawn(move || {
            let mut netlink = Netlink::new().unwrap();
            let started = Instant::now();
            let error = netlink.receive(&mut Vec::with_capacity(4096)).unwrap_err();
            sender.send((error.kind(), started.elapsed())).unwrap();
        });
        let (kind, waited) = (0..80)
            .find_map(|_| {
                // SAFETY: the thread is not joined, so its handle is valid.
                unsafe { libc::pthread_kill(waiting.as_pthread_t(), libc::SIGUSR2) };
                answer.recv_timeout(ANSWER / 20).ok()
            })
            .expect("still waiting for the kernel");
        assert_eq!(kind, io::ErrorKind::TimedOut);
        assert!(waited >= ANSWER, "{waited:?}");
    }

    #[test]
    fn a_kept_chain_is_that_of_the_last_octet_of_an_index() {
        // An index that no other test keeps: the process has one set of chains.
        keep_chain(4 * 256 + 191);
        assert!(chain_kept(191));
        assert!(chain_kept(70 * 256 + 191));
        assert!(!chain_kept(190));
        assert!(!chain_kept(192));
    }
}
