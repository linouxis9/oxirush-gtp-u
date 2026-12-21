//! Linux TUN devices and their routing, for UE and UPF sessions, and the
//! TAP of a UE's Ethernet session.
//!
//! `Endpoint::attach_tun` and `UpfSimulator::attach_tun` make a TUN and carry
//! its packets. [`TunPort::create`] makes one for a program that carries them
//! itself, with [`recv`](TunPort::recv) and [`send`](TunPort::send). Each
//! takes a [`TunConfig`] with one of four routings, which it sets up over
//! rtnetlink and needs `CAP_NET_ADMIN` for:
//!
//! - [`Routing::UePolicy`] gives the TUN a UE session's [`Addresses`], and
//!   rules send what comes from them to a table of its own, whose default
//!   routes are the TUN.
//! - [`Routing::UeVrf`] gives the TUN a UE session's addresses and puts it in
//!   the UE's [`Vrf`], whose table has the TUN as a default route of each
//!   family that the session has, with the session's metric. The UE's
//!   sessions share the VRF, and what a program in the VRF sends from a
//!   session's IPv6 address leaves by that session's TUN.
//! - [`Routing::Upf`] routes one UE address to the TUN in the main table, so
//!   that Linux is the network behind the test peer, as N6 is behind a UPF.
//!   To reach another network, enable IPv4 forwarding and add the routes or
//!   NAT that network needs.
//! - [`Routing::UeEthernet`] makes a TAP, whose packets are the Ethernet
//!   frames of a UE's Ethernet session, with no address, route or rule. It
//!   joins the UE's VRF if it is given one. What a user gives it then, an
//!   address or a bridge, is the user's.
//!
//! A TUN without IPv6 has none, so Linux sends nothing through it unasked,
//! even on a host that forwards IPv6. A session's IPv6 is one of two
//! [`Ipv6`]: an interface identifier, from which Linux makes the address
//! with the prefix of a Router Advertisement, or an address of its own. The
//! TUN of a session with IPv6 gets, while it is down, the IPv6 settings that
//! decide what Linux sends through it by itself and how it takes a Router
//! Advertisement, whatever the host's defaults are:
//!
//! - it sends no MLD report and joins no group of its own;
//! - once [`TunPort::add_link_local`] gives it `fe80::IID`, it sends Router
//!   Solicitations, as a host does by default, until a Router Advertisement
//!   comes;
//! - it makes one address, `PREFIX::IID`, from each prefix that the Router
//!   Advertisement gives, and takes its MTU, but no route of it: the TUN's
//!   default routes are the routing's.
//!
//! The TUN of a UE session of IPv4 has the loose reverse path filter
//! (`rp_filter` 2), which Linux takes over a strict one of the host: the
//! downlink of a session that is not its VRF's default comes from a source
//! that the VRF routes back by the default session.
//!
//! [`TunPort::ipv6_addresses`] says which global IPv6 addresses Linux gave
//! the TUN, once the prefix of each has its rule by source in policy mode,
//! or, in a VRF with more than one session of IPv6, its default route by
//! source.
//!
//! `recv` and `send` exchange raw IP packets with Linux, or a TAP's Ethernet
//! frames, without a preamble or a frame check sequence. A TAP gets the
//! IPv6 settings of a TUN with IPv6, but no link-local address: Linux sends
//! nothing through it by itself, as through a TUN. A [`TunPort`] is
//! `Clone`, for a task that reads it and one that writes. `close` removes
//! the TUN's rules at once and hands the TUN to a thread of the process,
//! and so does dropping the last clone, which logs what it could not
//! remove. The thread removes the devices of TUNs and VRFs in batches,
//! which takes a fraction of the time that removing each alone takes, and
//! [`retired`] waits for it. Removal happens in the network namespace of
//! the creation. A process that ends before its devices are removed, or
//! without running destructors, as on SIGKILL, leaves the rules or the VRF
//! behind; the TUN goes with the process, and [`Vrf::create`] removes the
//! VRF that such a process left.
//!
//! # Containers
//!
//! A container needs `CAP_NET_ADMIN` and the device `/dev/net/tun`.
//!
//! Container engines mount `/proc/sys` read-only by default. A session of
//! IPv4 works there. A session with IPv6 and a TAP need a writable
//! `/proc/sys`, and creating their device fails without one. Podman's option
//! `--security-opt unmask=/proc/sys` makes it writable.
//!
//! With a read-only `/proc/sys`, Linux keeps IPv6 on for the TUN of an IPv4
//! session. The crate drops every IPv6 packet sent into that TUN and does not
//! count it, so a program that uses IPv6 there gets no answer.

use crate::netlink::Netlink;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::sync::watch;

mod device;
mod error;
mod retire;
mod routing;
#[cfg_attr(not(fast_path), allow(dead_code))]
pub(crate) mod rps;
mod vrf;
mod watcher;
use device::TunDevice;
pub use retire::retired;
use routing::RoutingLease;
pub use vrf::Vrf;

/// Whether Linux refused the TUN device of `error` itself with EINVAL, as
/// it refuses a TUN of several queues (`TUNSETIFF`) or its offloads
/// (`TUNSETOFFLOAD`), and not its routing.
pub(crate) fn refused(error: &io::Error) -> bool {
    error::refused(error)
}

/// `error` as the creation of a TUN device gives it, with what failed,
/// `what`.
#[cfg(test)]
pub(crate) fn device_error(error: io::Error, what: &str) -> io::Error {
    error::device(error::context(error, what))
}

/// `error` as the routing of a TUN gives it, with what failed, `what`.
#[cfg(test)]
pub(crate) fn routing_error(error: io::Error, what: &str) -> io::Error {
    error::context(error, what)
}

/// The IPv6 of a UE session.
///
/// ```no_run
/// use std::net::Ipv4Addr;
///
/// use oxirush_gtp_u::Endpoint;
/// use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig, Vrf};
///
/// // The TUN of session 5 of RAN UE 1, of IPv4 and IPv6, in its UE's VRF
/// fn attach(gnb: &Endpoint, vrf: Vrf) -> std::io::Result<()> {
///     let identifier = Ipv6::InterfaceIdentifier(0x1111_2222_3333_4444);
///     let addresses = Addresses::ipv4v6(Ipv4Addr::new(10, 45, 0, 2), identifier);
///     let routing = Routing::UeVrf { vrf, addresses, metric: 1 };
///     gnb.attach_tun(1, 5, TunConfig::new("ue0", routing).with_mtu(1400))?;
///     Ok(())
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv6 {
    /// The interface identifier that the network gave the session for its
    /// link-local address (TS 23.501 §5.8.2.2.3, TS 23.401 §5.3.1.2.2).
    /// The TUN gets the
    /// link-local address `fe80::IID` from
    /// [`TunPort::add_link_local`]; Linux then asks for the prefix with a
    /// Router Solicitation, and makes `PREFIX::IID` from the Router
    /// Advertisement.
    InterfaceIdentifier(u64),
    /// An address that the TUN gets as it is, without a link-local
    /// address: Linux sends no Router Solicitation.
    Address(Ipv6Addr),
}

/// A UE session's addresses: IPv4, IPv6 or both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Addresses {
    /// The session's IPv4 address.
    pub ipv4: Option<Ipv4Addr>,
    /// The session's IPv6.
    pub ipv6: Option<Ipv6>,
}

impl Addresses {
    /// An IPv4 session's address.
    pub fn ipv4(address: Ipv4Addr) -> Self {
        Self {
            ipv4: Some(address),
            ipv6: None,
        }
    }

    /// An IPv6 session's.
    pub fn ipv6(ipv6: Ipv6) -> Self {
        Self {
            ipv4: None,
            ipv6: Some(ipv6),
        }
    }

    /// An IPv4v6 session's.
    pub fn ipv4v6(ipv4: Ipv4Addr, ipv6: Ipv6) -> Self {
        Self {
            ipv4: Some(ipv4),
            ipv6: Some(ipv6),
        }
    }
}

impl From<Ipv4Addr> for Addresses {
    fn from(address: Ipv4Addr) -> Self {
        Self::ipv4(address)
    }
}

impl From<Ipv6> for Addresses {
    fn from(ipv6: Ipv6) -> Self {
        Self::ipv6(ipv6)
    }
}

/// How Linux routes a TUN's traffic.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Routing {
    /// A UE session: the TUN gets `addresses`, and rules with `priority`
    /// send what comes from them to `table`, whose default routes are the
    /// TUN: a rule from the IPv4 address, and one from the prefix of each
    /// global IPv6 address that Linux gives the TUN.
    UePolicy {
        /// The session's addresses.
        addresses: Addresses,
        /// The session's routing table, not 0 or 253..=255.
        table: u32,
        /// The rules' priority, 1..=32765, before the main table's rule.
        priority: u32,
    },
    /// A UE session: the TUN gets `addresses` and joins the UE's `vrf`,
    /// whose table routes each family of the session to the TUN, with
    /// `metric`. The session with the lowest metric of a family is that
    /// family's default in the VRF. What a socket bound to the VRF sends
    /// from the session's IPv6 addresses leaves by the TUN, and so does all
    /// that a socket bound to the TUN sends ([`Vrf`] says how).
    UeVrf {
        /// The UE's VRF.
        vrf: Vrf,
        /// The session's addresses.
        addresses: Addresses,
        /// The metric of the session's default routes, below
        /// 4,278,198,272, that of the VRF's unreachable defaults.
        metric: u32,
    },
    /// A session of the test peer
    /// ([`UpfSimulator::attach_tun`](crate::upf_sim::UpfSimulator::attach_tun)):
    /// the main table routes `ue_address` to the TUN.
    Upf {
        /// The UE's address.
        ue_address: Ipv4Addr,
    },
    /// A UE's Ethernet session (TS 23.501 §5.6.10.2): the device is a TAP,
    /// whose packets are Ethernet frames, with no address, route or rule.
    /// With `vrf`, the TAP joins the UE's VRF, whose table gets no route of
    /// it. The eBPF fast path carries its frames as a TUN's packets.
    ///
    /// ```no_run
    /// use oxirush_gtp_u::Endpoint;
    /// use oxirush_gtp_u::tun::{Routing, TunConfig, Vrf};
    ///
    /// // The TAP of session 6 of RAN UE 1, whose tunnel is of `Payload::Ethernet`
    /// fn attach(gnb: &Endpoint, vrf: Vrf) -> std::io::Result<()> {
    ///     let routing = Routing::UeEthernet { vrf: Some(vrf) };
    ///     gnb.attach_tun(1, 6, TunConfig::new("ue1", routing).with_mtu(1500))?;
    ///     // Then, for instance: ip address add 192.168.1.2/24 dev ue1
    ///     Ok(())
    /// }
    /// ```
    UeEthernet {
        /// The UE's VRF, if the UE's sessions have one.
        vrf: Option<Vrf>,
    },
}

/// A TUN device to create, or a TAP for [`Routing::UeEthernet`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TunConfig {
    /// The interface name: 1 to 15 ASCII letters, digits, `_` or `-`.
    pub name: String,
    /// Its routing.
    pub routing: Routing,
    /// An alternative name, for a human: 1 to 127 octets, without `/`, `:`
    /// or white space. `ip link show` takes it. Many tools do not
    /// (`if_nametoindex`, `ping -I`, `tcpdump -i`), and a socket bound to
    /// a name of 16 octets or more (`SO_BINDTODEVICE`) is bound to the
    /// device of its first 15, or to none: they take the name.
    pub altname: Option<String>,
    /// The link MTU, which Linux gives IPv6 too; `None` keeps Linux's,
    /// 1,500. A TUN with IPv6 has at least 1,280, the least of IPv6
    /// (RFC 8200 §5): below it Linux turns IPv6 off on the device.
    pub mtu: Option<u32>,
}

impl TunConfig {
    /// A TUN named `name` with `routing`.
    pub fn new(name: impl Into<String>, routing: Routing) -> Self {
        Self {
            name: name.into(),
            routing,
            altname: None,
            mtu: None,
        }
    }

    /// The same TUN, with the alternative name `altname`.
    pub fn with_altname(mut self, altname: impl Into<String>) -> Self {
        self.altname = Some(altname.into());
        self
    }

    /// The same TUN, with the link MTU `mtu`: that which the network gives
    /// the session.
    pub fn with_mtu(mut self, mtu: u32) -> Self {
        self.mtu = Some(mtu);
        self
    }
}

/// A TUN device that exchanges raw IPv4 and IPv6 packets with Linux.
/// Clones share the device, as for a task that reads it and one that
/// writes; dropping the last one removes the TUN and its routing.
///
/// ```no_run
/// use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig, TunPort};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> std::io::Result<()> {
/// // A UE's TUN: Linux routes into it what is sent from the UE's address.
/// let routing = Routing::UePolicy {
///     addresses: Addresses::ipv4("10.45.0.2".parse().unwrap()),
///     table: 100,
///     priority: 100,
/// };
/// let tun = TunPort::create(TunConfig::new("ue0", routing))?;
///
/// let mut packet = vec![0; 65535];
/// let length = tun.recv(&mut packet).await?;
/// // `packet[..length]` goes into the UE's tunnel, and what the tunnel
/// // brings for the UE goes to Linux:
/// # let downlink = &packet[..length];
/// tun.send(downlink).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct TunPort {
    inner: Arc<Inner>,
}

/// The IP versions of the packets that a TUN carries, both ways: those of
/// its session, a bit for each number that the first four bits of a packet
/// can have. What is no IP packet is left to whoever takes the packet, and
/// so is a TAP's frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Versions(u16);

impl Versions {
    /// Those of a TAP, and of a TUN that this crate did not make.
    pub(crate) const ALL: Self = Self(!0);

    pub(crate) fn of(routing: &Routing) -> Self {
        let (ipv4, ipv6) = match routing {
            Routing::UePolicy { addresses, .. } | Routing::UeVrf { addresses, .. } => {
                (addresses.ipv4.is_some(), addresses.ipv6.is_some())
            }
            Routing::Upf { .. } => (true, false),
            Routing::UeEthernet { .. } => return Self::ALL,
        };
        Self(!(u16::from(!ipv4) << 4 | u16::from(!ipv6) << 6))
    }

    /// Whether the TUN carries packets of IP version `version`.
    pub(crate) fn has(self, version: u8) -> bool {
        self.0 >> version & 1 != 0
    }

    /// Whether the TUN carries `packet`.
    pub(crate) fn carry(self, packet: &[u8]) -> bool {
        packet.first().is_none_or(|first| self.has(first >> 4))
    }
}

/// The TUNs of this process that do not carry every IP version, by the cookie
/// of their network namespace and their index: the fast path knows a TUN by
/// its index alone.
#[cfg(fast_path)]
static LIMITED: std::sync::Mutex<std::collections::BTreeMap<(u64, u32), Versions>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The IP versions that TUN `index` of network namespace `namespace` carries.
#[cfg(fast_path)]
pub(crate) fn versions_of(namespace: u64, index: u32) -> Versions {
    let limited = crate::path::lock(&LIMITED);
    (limited.get(&(namespace, index)).copied()).unwrap_or(Versions::ALL)
}

/// A TUN's entry in [`LIMITED`], which goes with it.
#[cfg(fast_path)]
struct Limited(Option<(u64, u32)>);

#[cfg(fast_path)]
impl Limited {
    /// Linux without the cookie (before 5.14) has no fast path either.
    fn new(netlink: &Netlink, index: u32, versions: Versions) -> Self {
        let key = (versions != Versions::ALL)
            .then(|| netlink.namespace().ok())
            .flatten()
            .map(|namespace| (namespace, index));
        if let Some(key) = key {
            crate::path::lock(&LIMITED).insert(key, versions);
        }
        Self(key)
    }
}

#[cfg(fast_path)]
impl Drop for Limited {
    fn drop(&mut self) {
        if let Some(key) = self.0 {
            crate::path::lock(&LIMITED).remove(&key);
        }
    }
}

struct Inner {
    #[cfg(fast_path)]
    _limited: Limited,
    routing: RoutingLease,
    device: TunDevice,
    index: u32,
    versions: Versions,
    /// What a [`DataPath`](crate::data_path::DataPath) that reads the TUN
    /// leaves to the port's reader.
    left: Option<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Err(error) = self.routing.close(self.device.fd()) {
            tracing::warn!("{error}");
        }
    }
}

impl TunPort {
    /// Create the TUN and set up its routing. A name already in use is an
    /// [`AlreadyExists`](io::ErrorKind::AlreadyExists) error. On any error,
    /// what was set up is removed. A device of this process that waits to
    /// be removed, and has the name or the alternative name, or whose
    /// routes are in the table, goes first. Where the process has a fast
    /// path, the TUN takes no index on the chains of Linux's table of
    /// devices that hold the fast path's stage and N3 interfaces: Linux finds
    /// those for every packet of the uplink.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    pub fn create(config: TunConfig) -> io::Result<Self> {
        Self::create_with(config, 1, None, false)
    }

    /// Create the TUN with `queues` queues, whose reader gets the packets of
    /// `left` in place of the TUN's own, and with `offloads` a
    /// `virtio_net_hdr` on each packet of its queues, as
    /// [`create`](Self::create) does.
    pub(crate) fn create_with(
        config: TunConfig,
        queues: usize,
        left: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
        offloads: bool,
    ) -> io::Result<Self> {
        routing::validate(&config)?;
        let names: Vec<&str> = [Some(&*config.name), config.altname.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        retire::clear(&names, routing::table_of(&config.routing));
        let mut netlink = Netlink::new()?;
        let tap = matches!(config.routing, Routing::UeEthernet { .. });
        let create = || {
            rps::make_tun(|| TunDevice::create(&config.name, queues, offloads, tap))
                .map_err(error::device)
        };
        let mut device = create()?;
        let mut index = netlink.index_of(&config.name)?;
        // A TUN on a chain that the fast path keeps goes, and Linux gives
        // the next one the next free index.
        for _ in 1..crate::netlink::CHAIN_ATTEMPTS {
            if !crate::netlink::chain_kept(index) {
                break;
            }
            // Removed by its index, it goes at once, though a process that
            // this one starts may hold its descriptor for a while.
            netlink.delete_link(index)?;
            drop(device);
            device = create()?;
            index = netlink.index_of(&config.name)?;
        }
        let versions = Versions::of(&config.routing);
        #[cfg(fast_path)]
        let limited = Limited::new(&netlink, index, versions);
        let routing = RoutingLease::create(config, netlink, index, device.fd())?;
        Ok(Self {
            inner: Arc::new(Inner {
                #[cfg(fast_path)]
                _limited: limited,
                routing,
                device,
                index,
                versions,
                left: left.map(tokio::sync::Mutex::new),
            }),
        })
    }

    /// Whether each packet of the TUN's queues has a `virtio_net_hdr`, and
    /// whether the TUN takes UDP datagrams joined.
    pub(crate) fn offloads(&self) -> Option<bool> {
        self.inner.device.offloads()
    }

    /// The IP versions of the packets that the TUN carries.
    pub(crate) fn versions(&self) -> Versions {
        self.inner.versions
    }

    /// Whether the device is a TAP, whose packets are Ethernet frames.
    pub(crate) fn frames(&self) -> bool {
        self.inner.device.tap()
    }

    /// Whether Linux gives the TUN the UDP datagrams of a flow joined, as
    /// one packet (`TUN_F_USO4`), as it does a TUN of a
    /// [`DataPath`](crate::data_path::DataPath) from Linux 6.2. Linux then
    /// counts one drop of the TUN for all the datagrams of such a packet.
    pub fn takes_joined_udp(&self) -> bool {
        self.offloads() == Some(true)
    }

    /// The descriptors of the TUN's queues, the device's first.
    pub(crate) fn queues(&self) -> Vec<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd;
        let first = self.inner.device.fd().as_raw_fd();
        let others = self
            .inner
            .device
            .queues()
            .iter()
            .map(|queue| queue.as_raw_fd());
        std::iter::once(first).chain(others).collect()
    }

    /// The interface name.
    pub fn name(&self) -> &str {
        self.inner.routing.name()
    }

    /// The interface index, in the network namespace of its creation.
    pub fn index(&self) -> u32 {
        self.inner.index
    }

    /// Read a raw IPv4 or IPv6 packet that Linux routed to the TUN, or a
    /// frame that Linux sent out of the TAP. A packet longer than `buffer`
    /// is cut to it: 65,535 bytes hold any, and 1,500 those of a TUN whose
    /// MTU was not changed. A packet of an IP version that the session does
    /// not have is dropped.
    pub async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let Some(left) = &self.inner.left else {
            loop {
                let length = self.inner.device.recv(buffer).await?;
                if self.versions().carry(&buffer[..length]) {
                    return Ok(length);
                }
            }
        };
        let packet = (left.lock().await.recv().await).ok_or(io::ErrorKind::UnexpectedEof)?;
        let length = packet.len().min(buffer.len());
        buffer[..length].copy_from_slice(&packet[..length]);
        Ok(length)
    }

    /// Hand a raw IPv4 or IPv6 packet to Linux, as if the TUN received it,
    /// or a frame, as if the TAP received it. A packet of an IP version that
    /// the session does not have is dropped.
    pub async fn send(&self, packet: &[u8]) -> io::Result<()> {
        if !self.versions().carry(packet) {
            return Ok(());
        }
        self.inner.device.send(packet).await
    }

    /// Give the TUN of a session with an interface identifier its
    /// link-local address `fe80::IID/64`. Linux then sends Router
    /// Solicitations through the TUN, the first within a second: call it
    /// once what reads the TUN can carry them, as `Endpoint::attach_tun`
    /// does. A TUN of another session has nothing to add.
    pub fn add_link_local(&self) -> io::Result<()> {
        self.inner.routing.add_link_local()
    }

    /// The TUN's global IPv6 addresses, as Linux gives them and takes them
    /// back: a written address at once, and the address of a prefix once a
    /// Router Advertisement gives the prefix. Each is there once, however
    /// often a Router Advertisement refreshes it. A TUN without IPv6 has
    /// none, ever.
    pub fn ipv6_addresses(&self) -> watch::Receiver<Vec<Ipv6Addr>> {
        self.inner.routing.ipv6_addresses()
    }

    /// Give the TUN the alternative name `altname` in place of the one that
    /// it has (`TunConfig::with_altname`), or take its alternative name away
    /// with `None`: a name for a human that follows what the TUN carries.
    /// A name that Linux does not take, empty, of 128 bytes or more, `.`,
    /// `..`, or with `/`, `:` or white space, is an
    /// [`InvalidInput`](io::ErrorKind::InvalidInput) error, and the TUN keeps
    /// its name. This blocks while waiting for netlink acknowledgements and
    /// requires `CAP_NET_ADMIN` in the creation namespace.
    pub fn set_altname(&self, altname: Option<&str>) -> io::Result<()> {
        self.inner.routing.set_altname(altname)
    }

    /// Remove the TUN's rules, and hand the TUN, with its addresses and
    /// routes, to the thread that removes the devices of TUNs and VRFs in
    /// batches ([`retired`]), in the network namespace where it was
    /// created; its VRF goes with the last of its TUNs and clones. Once the
    /// TUN is removed, the other clones of the port observe `recv` and
    /// `send` errors.
    ///
    /// It tries each of them once, and returns the first failure: what
    /// could not be removed is not tried again. This blocks while waiting
    /// for netlink acknowledgements and requires `CAP_NET_ADMIN` in the
    /// creation namespace.
    pub fn close(&self) -> io::Result<()> {
        self.inner.routing.close(self.inner.device.fd())
    }
}

impl fmt::Debug for TunPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunPort")
            .field("name", &self.name())
            .finish()
    }
}

/// The MTU of the path along which Linux routes from `local` to `remote`,
/// which it tells for a connected socket.
pub(crate) fn path_mtu(
    local: std::net::SocketAddr,
    remote: std::net::SocketAddr,
) -> io::Result<u32> {
    let socket = std::net::UdpSocket::bind(local)?;
    socket.connect(remote)?;
    let (level, option) = match remote {
        std::net::SocketAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_MTU),
        std::net::SocketAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_MTU),
    };
    let mut mtu: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: an int and its length, which the call fills.
    let status = unsafe {
        libc::getsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&socket),
            level,
            option,
            (&raw mut mtu).cast(),
            &mut length,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(mtu as u32)
}

#[cfg(test)]
mod tests {
    use super::error::context;
    use super::*;

    #[test]
    fn context_preserves_the_original_io_error() {
        let error = context(io::Error::from_raw_os_error(libc::EPERM), "remove TUN");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "remove TUN: Operation not permitted (os error 1) \
             (TUN devices and their routing need CAP_NET_ADMIN)"
        );
        let source = error.get_ref().unwrap().source().unwrap();
        assert_eq!(
            source.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            Some(libc::EPERM)
        );
    }

    #[test]
    fn tun_port_can_be_shared_between_tasks() {
        fn assert_shared<T: Clone + Send + Sync>() {}
        assert_shared::<TunPort>();
    }
}
