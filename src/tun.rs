//! Creates Linux TUN and TAP devices and sets up their routing.
//!
//! [`Endpoint::attach_tun`](crate::Endpoint::attach_tun) creates a device and
//! carries its packets through a tunnel.
//! [`DataPath::create_tun`](crate::data_path::DataPath::create_tun) and
//! [`TunPort::create`] create a device that you connect yourself.
//!
//! Creating a device needs `CAP_NET_ADMIN` and a Tokio runtime.
//!
//! # Routing
//!
//! The [`Routing`] of a [`TunConfig`] says which packets Linux sends into the
//! device:
//!
//! | Routing | Use |
//! |---------|-----|
//! | [`UePolicy`](Routing::UePolicy) | A UE session. Packets sent from its addresses go to the TUN |
//! | [`UeVrf`](Routing::UeVrf) | A UE session in the UE's [`Vrf`]. Programs in the VRF use the TUN |
//! | [`Upf`](Routing::Upf) | A session of the test UPF. Packets sent to the UE go to the TUN |
//! | [`Network`](Routing::Network) | The network side of a UPF. Packets sent to the UEs of all sessions go to the TUN |
//! | [`UeEthernet`](Routing::UeEthernet) | An Ethernet session. The device is a TAP, without addresses or routes |
//!
//! # IPv6
//!
//! A TUN has IPv6 only if its [`Addresses`] do. [`Ipv6::Address`] gives it a
//! fixed address. With [`Ipv6::InterfaceIdentifier`], Linux solicits a router
//! and builds the address from the prefix that the router advertises.
//!
//! [`Endpoint::ipv6_addresses`](crate::Endpoint::ipv6_addresses) and
//! [`TunPort::ipv6_addresses`] report each address once its routing works. Wait
//! for them before you send: Linux shows an address earlier, and a packet sent
//! then does not go into the TUN.
//!
//! `attach_tun` and `create_tun` start the solicitation. For a device of
//! [`TunPort::create`], call [`TunPort::add_link_local`] once something carries
//! its packets. Without this call, the device gets no IPv6 address.
//!
//! The crate sets the IPv6 options of each device, so the defaults of the host
//! do not matter. Linux sends nothing through a TUN on its own, except these
//! Router Solicitations.
//!
//! # Large sends
//!
//! Before Linux 6.11, an application cannot send with `UDP_SEGMENT` through a TAP or
//! through a TUN of [`TunPort::create`]: they have no checksum offload, and Linux
//! returns the error `EIO`. It can through a TUN of `attach_tun` and `create_tun`.
//!
//! # Cleanup
//!
//! Dropping the last clone of a [`TunPort`] or a [`Vrf`] queues its removal.
//! Call [`wait_removed`] before exiting. A zero count means no work remains
//! in the queue or in progress. Check the log for failures.
//!
//! A process that is killed or calls `std::process::exit` leaves its VRFs and
//! routing rules behind. Ctrl-C kills a process too: wait for
//! `tokio::signal::ctrl_c`, and return from `main`. [`Vrf::create`] replaces an
//! old VRF of the same name.
//!
//! Remove the rules with `ip rule del priority N` and
//! `ip -6 rule del priority N`. Each call removes one rule, so repeat it until
//! none is left. Until then, creating a TUN with the same IPv4 address, table
//! and priority fails.
//!
//! # Containers
//!
//! A container needs `CAP_NET_ADMIN` and the device `/dev/net/tun`.
//!
//! In most containers, `/proc/sys` is read-only. A TUN of an IPv4 session works
//! there. A TUN with IPv6 and a TAP need a writable `/proc/sys`, and return an
//! error without it. With Podman, `--security-opt unmask=/proc/sys` makes it
//! writable.
//!
//! With a read-only `/proc/sys`, Linux keeps IPv6 on for the TUN of an IPv4
//! session. The crate drops all IPv6 packets of that session, in both
//! directions, so a program that uses IPv6 there gets no answer.
//!
//! # Examples
//!
//! A TUN for a UE. Programs on this host use it when they send from 10.45.0.2.
//!
//! ```no_run
//! use std::net::Ipv4Addr;
//! use std::time::Duration;
//!
//! use oxirush_gtp_u::tun::{self, Addresses, Routing, TunConfig, TunPort};
//!
//! #[tokio::main]
//! async fn main() -> std::io::Result<()> {
//!     let routing = Routing::UePolicy {
//!         addresses: Addresses::ipv4(Ipv4Addr::new(10, 45, 0, 2)),
//!         table: 100, // each session needs its own table
//!         priority: 100,
//!     };
//!     let port = TunPort::create(TunConfig::new("ue1", routing))?;
//!
//!     let mut buffer = vec![0; 1500];
//!     let length = port.recv(&mut buffer).await?;
//!     println!("a packet of {length} octets from the UE");
//!
//!     drop(port);
//!     let pending = tun::wait_removed(Duration::from_secs(1));
//!     if pending != 0 {
//!         eprintln!("{pending} devices still pending removal");
//!     }
//!     Ok(())
//! }
//! ```

use crate::netlink::Netlink;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::sync::watch;

pub(crate) mod device;
mod error;
#[cfg(test)]
mod mounts;
mod retire;
mod routing;
#[cfg_attr(not(fast_path), allow(dead_code))]
pub(crate) mod rps;
pub(crate) mod sources;
mod vrf;
mod watcher;
use device::TunDevice;
pub use retire::wait_removed;
use routing::RoutingLease;
pub use vrf::Vrf;
#[cfg(fast_path)]
pub(crate) use vrf::{is_random_name, random_name, without_ipv6};

// Whether Linux refused the device itself with EINVAL, and not its routing. It
// does this for multiple queues or offloads.
pub(crate) fn refused(error: &io::Error) -> bool {
    error::refused(error)
}

#[cfg(test)]
pub(crate) fn device_error(error: io::Error, what: &str) -> io::Error {
    error::device(error::context(error, what))
}

#[cfg(test)]
pub(crate) fn routing_error(error: io::Error, what: &str) -> io::Error {
    error::context(error, what)
}

/// How the TUN of a UE session gets its IPv6 address.
///
/// # Examples
///
/// ```no_run
/// use std::net::Ipv4Addr;
///
/// use oxirush_gtp_u::Endpoint;
/// use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig, Vrf};
///
/// // The TUN of session 5 of UE 1, with IPv4 and IPv6
/// fn attach(gnb: &Endpoint, vrf: Vrf) -> std::io::Result<()> {
///     let identifier = Ipv6::InterfaceIdentifier(0x1111_2222_3333_4444);
///     let addresses = Addresses::ipv4v6(Ipv4Addr::new(10, 45, 0, 2), identifier);
///     let routing = Routing::UeVrf { vrf, addresses, metric: 1 };
///     gnb.attach_tun(1, 5, TunConfig::new("ue0", routing).with_mtu(1400))?;
///     Ok(())
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Ipv6 {
    /// Linux builds the address from an advertised prefix and this interface
    /// identifier.
    ///
    /// The network gives the identifier to the UE when it sets up the session.
    /// [`Endpoint::attach_tun`](crate::Endpoint::attach_tun),
    /// [`DataPath::create_tun`](crate::data_path::DataPath::create_tun) or
    /// [`TunPort::add_link_local`] starts the process: Linux sends a Router
    /// Solicitation from `fe80::IID`, and the Router Advertisement brings the
    /// prefix.
    InterfaceIdentifier(u64),
    /// A fixed address. Linux sends no Router Solicitation.
    Address(Ipv6Addr),
}

/// The addresses of a UE session: IPv4, IPv6 or both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Addresses {
    /// The IPv4 address.
    pub ipv4: Option<Ipv4Addr>,
    /// The IPv6 address, or how to get it.
    pub ipv6: Option<Ipv6>,
}

impl Addresses {
    /// Creates the addresses of an IPv4 session.
    pub fn ipv4(address: Ipv4Addr) -> Self {
        Self {
            ipv4: Some(address),
            ipv6: None,
        }
    }

    /// Creates the addresses of an IPv6 session.
    pub fn ipv6(ipv6: Ipv6) -> Self {
        Self {
            ipv4: None,
            ipv6: Some(ipv6),
        }
    }

    /// Creates the addresses of a session with IPv4 and IPv6.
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

/// Which packets Linux sends into a device.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Routing {
    /// A UE session: packets sent from its addresses go to the TUN.
    ///
    /// This adds an `ip rule` for the IPv4 address and one for each IPv6
    /// prefix. The rules look up `table`, which has a default route through the
    /// TUN.
    ///
    /// A process that is killed leaves the rules behind. The [module
    /// text](self#cleanup) says how to remove them.
    UePolicy {
        /// The addresses of the session.
        addresses: Addresses,
        /// A routing table for this session only. Not 0 or 253 to 255.
        table: u32,
        /// The priority of the rules, 1 to 32765.
        priority: u32,
    },
    /// A UE session in the VRF of its UE: programs in the VRF send their
    /// packets to the TUN.
    ///
    /// If the VRF has several sessions, packets take the one with the lowest
    /// `metric`. In IPv6, packets from the address of another session take that
    /// session. See [`Vrf`].
    UeVrf {
        /// The VRF of the UE.
        vrf: Vrf,
        /// The addresses of the session.
        addresses: Addresses,
        /// The metric of the session's default routes. It must be less than
        /// 4,278,198,272.
        metric: u32,
    },
    /// A session of the test UPF: packets sent to `ue_address` go to the TUN.
    ///
    /// This adds a route to the main table. To let the UE reach another
    /// network, enable IPv4 forwarding, and add a route back or NAT.
    Upf {
        /// The IPv4 address of the UE.
        ue_address: Ipv4Addr,
    },
    /// The network side of a UPF: packets sent to the UEs of all its sessions go
    /// to the TUN.
    ///
    /// This adds a route to the main table for each pool. Which session has an
    /// address is up to
    /// [`DataPath::forward`](crate::data_path::DataPath::forward). To let the UEs
    /// reach another network, enable forwarding in Linux, and add routes back or
    /// NAT.
    ///
    /// The UEs also reach what else listens on this host, for example PFCP or SSH. With
    /// forwarding, they reach the nodes behind N3, N4 and N9 too, their GTP-U port
    /// included. Drop such packets in the firewall: those that come in through this
    /// device.
    ///
    /// Two devices cannot share a pool, or a part of it.
    ///
    /// For an Ethernet session, create a TAP with
    /// [`UeEthernet`](Self::UeEthernet) and add it to a bridge.
    Network {
        /// The addresses of the UEs, and of the networks behind them: IPv4 and
        /// IPv6 networks, each with its prefix length.
        pools: Vec<(IpAddr, u8)>,
    },
    /// An Ethernet session of a UE. The device is a TAP.
    ///
    /// The TAP gets no address and no route: add them yourself, or add the TAP
    /// to a bridge.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use oxirush_gtp_u::Endpoint;
    /// use oxirush_gtp_u::tun::{Routing, TunConfig, Vrf};
    ///
    /// // The TAP of session 6 of UE 1
    /// fn attach(gnb: &Endpoint, vrf: Vrf) -> std::io::Result<()> {
    ///     let routing = Routing::UeEthernet { vrf: Some(vrf) };
    ///     gnb.attach_tun(1, 6, TunConfig::new("ue1", routing).with_mtu(1500))?;
    ///     // Then, for example: ip address add 192.168.1.2/24 dev ue1
    ///     Ok(())
    /// }
    /// ```
    UeEthernet {
        /// The VRF of the UE, if the TAP should join one.
        vrf: Option<Vrf>,
    },
}

/// The settings of a device to create.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TunConfig {
    /// The interface name: 1 to 15 ASCII letters, digits, `_` or `-`.
    pub name: String,
    /// The routing of the device.
    pub routing: Routing,
    /// An alternative name for people, of 1 to 127 octets, without `/`, `:` or
    /// white space.
    ///
    /// `ip link show` accepts it. Many other tools accept only 15 octets, such as
    /// `ping -I` and `tcpdump -i`.
    pub altname: Option<String>,
    /// The MTU. With `None`, a TUN of
    /// [`Endpoint::attach_tun`](crate::Endpoint::attach_tun) gets the MTU of its
    /// tunnel. One of [`Routing::Network`] gets 1,436: the G-PDUs then fit network
    /// interfaces of 1,500 octets towards the base stations. Any other TUN gets the
    /// default of Linux, 1,500.
    ///
    /// A TUN with IPv6 needs at least 1,280.
    pub mtu: Option<u32>,
    /// Whether a [`DataPath`](crate::data_path::DataPath) and a
    /// [`FastPath`](crate::ebpf::FastPath) carry the ICMP and ICMPv6 Echo
    /// Replies of a TUN, and its fragments of ICMP messages.
    ///
    /// With `false`, they leave these packets to the endpoint. Your program can
    /// then read the replies to its own Echo Requests. A TUN of
    /// [`Endpoint::attach_tun`](crate::Endpoint::attach_tun) gets them either
    /// way.
    pub echo_replies: bool,
}

impl TunConfig {
    /// Creates the settings of a device with this name and routing.
    pub fn new(name: impl Into<String>, routing: Routing) -> Self {
        Self {
            name: name.into(),
            routing,
            altname: None,
            mtu: None,
            echo_replies: false,
        }
    }

    /// Sets the alternative name.
    pub fn with_altname(mut self, altname: impl Into<String>) -> Self {
        self.altname = Some(altname.into());
        self
    }

    /// Sets [`echo_replies`](Self::echo_replies). A `ping` through the TUN then
    /// gets its replies without your program.
    pub fn with_echo_replies(mut self) -> Self {
        self.echo_replies = true;
        self
    }

    /// Sets the MTU, for example the one that the network gives the session.
    pub fn with_mtu(mut self, mtu: u32) -> Self {
        self.mtu = Some(mtu);
        self
    }
}

/// A TUN or TAP device that you read and write.
///
/// [`recv`](Self::recv) returns the packets that Linux sends into the device,
/// and [`send`](Self::send) gives Linux packets. They are raw IP packets, or
/// Ethernet frames for a TAP.
///
/// Clones share the device. Dropping the last clone removes the device and its
/// routing.
///
/// # Examples
///
/// ```no_run
/// use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig, TunPort};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // A TUN of a UE: Linux sends packets from the UE's address into it
/// let routing = Routing::UePolicy {
///     addresses: Addresses::ipv4("10.45.0.2".parse()?),
///     table: 100,
///     priority: 100,
/// };
/// let tun = TunPort::create(TunConfig::new("ue0", routing))?;
///
/// let mut packet = vec![0; 65535];
/// let length = tun.recv(&mut packet).await?;
/// // Send `packet[..length]` in the UE's tunnel, and give Linux the packets that arrive for the UE
/// # let downlink = &packet[..length];
/// tun.send(downlink).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct TunPort {
    inner: Arc<Inner>,
}

// The IP versions that a TUN carries, in both directions. Each value of the
// first four bits of a packet has a bit here. Only the bits of IPv4 and IPv6 can
// be off: whoever takes a packet handles any other content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Versions(u16);

impl Versions {
    // For a TAP, and for a TUN of another program.
    pub(crate) const ALL: Self = Self(!0);

    pub(crate) fn of(routing: &Routing) -> Self {
        let (ipv4, ipv6) = match routing {
            Routing::UePolicy { addresses, .. } | Routing::UeVrf { addresses, .. } => {
                (addresses.ipv4.is_some(), addresses.ipv6.is_some())
            }
            Routing::Upf { .. } => (true, false),
            Routing::Network { pools } => (
                pools.iter().any(|(address, _)| address.is_ipv4()),
                pools.iter().any(|(address, _)| address.is_ipv6()),
            ),
            Routing::UeEthernet { .. } => return Self::ALL,
        };
        Self(!(u16::from(!ipv4) << 4 | u16::from(!ipv6) << 6))
    }

    // Without the content that is neither IPv4 nor IPv6.
    pub(crate) fn ip_only(self) -> Self {
        Self(self.0 & (1 << 4 | 1 << 6))
    }

    pub(crate) fn has(self, version: u8) -> bool {
        self.0 >> version & 1 != 0
    }

    pub(crate) fn carry(self, packet: &[u8]) -> bool {
        packet.first().is_none_or(|first| self.has(first >> 4))
    }

    // For a packet that Linux sends into the TUN.
    pub(crate) fn carry_sent(self, packet: &[u8]) -> bool {
        self.carry(&packet[tag_of(packet).len()..])
    }
}

// The length of the tag that `BoundSockets::tagged` puts before a packet.
pub(crate) const TAG: usize = 4;

// The tag of a packet that Linux sent into a TUN, or nothing. No IP version is
// 0, as the first four bits of a tag.
pub(crate) fn tag_of(packet: &[u8]) -> &[u8] {
    match packet.first() {
        Some(first) if first >> 4 == 0 => &packet[..packet.len().min(TAG)],
        _ => &[],
    }
}

// Each TUN of this process, by the cookie of its network namespace and its
// index. The fast path only knows the index.
#[cfg(fast_path)]
static MADE: std::sync::Mutex<std::collections::BTreeMap<(u64, u32), Known>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

#[cfg(fast_path)]
#[derive(Clone, Copy)]
pub(crate) struct Known {
    pub(crate) versions: Versions,
    pub(crate) echo_replies: bool,
    // Whether the caller has the port, and can read the TUN.
    readable: bool,
}

// `None` for a TUN of another program.
#[cfg(fast_path)]
pub(crate) fn made(namespace: u64, index: u32) -> Option<Known> {
    crate::path::lock(&MADE).get(&(namespace, index)).copied()
}

// `true` for a TUN of another program.
#[cfg(fast_path)]
pub(crate) fn readable(namespace: u64, index: u32) -> bool {
    made(namespace, index).is_none_or(|tun| tun.readable)
}

// Removes the entry of a TUN in [`MADE`] when it is dropped.
#[cfg(fast_path)]
struct Made(Option<(u64, u32)>);

#[cfg(fast_path)]
impl Made {
    // Linux before 5.14 has no such cookie, and no fast path.
    fn new(netlink: &Netlink, index: u32, versions: Versions, echo_replies: bool) -> Self {
        let key = (netlink.namespace().ok()).map(|namespace| (namespace, index));
        if let Some(key) = key {
            let tun = Known {
                versions,
                echo_replies,
                readable: true,
            };
            crate::path::lock(&MADE).insert(key, tun);
        }
        Self(key)
    }
}

#[cfg(fast_path)]
impl Drop for Made {
    fn drop(&mut self) {
        if let Some(key) = self.0 {
            crate::path::lock(&MADE).remove(&key);
        }
    }
}

struct Inner {
    #[cfg(fast_path)]
    made: Made,
    routing: RoutingLease,
    device: TunDevice,
    index: u32,
    versions: Versions,
    echo_replies: bool,
    // Whether the routing is `Routing::Network`.
    network: bool,
    // The packets of a `DataPath`'s TUN that the threads do not carry.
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
    /// Creates a device and sets up its routing.
    ///
    /// For a session with [`Ipv6::InterfaceIdentifier`], also call
    /// [`add_link_local`](Self::add_link_local). Otherwise, the device gets no
    /// IPv6 address.
    ///
    /// If a closed device with the same name or table is not removed yet, this
    /// waits for its removal. So you can use a name again at once.
    ///
    /// # Errors
    ///
    /// Nothing of the device stays after an error.
    ///
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): a setting of `config`
    ///   is invalid.
    /// - [`AlreadyExists`](io::ErrorKind::AlreadyExists): the name, the
    ///   alternative name, the table, the metric or the address is in use, or a
    ///   routing rule of a former process is still there.
    /// - [`NotFound`](io::ErrorKind::NotFound): the host or the container does
    ///   not have `/dev/net/tun`.
    /// - [`PermissionDenied`](io::ErrorKind::PermissionDenied): the process
    ///   does not have `CAP_NET_ADMIN`.
    /// - Any other error of Linux.
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime.
    pub fn create(config: TunConfig) -> io::Result<Self> {
        Self::create_with(config, 1, None, false)
    }

    // With `left`, the reader gets these packets instead of the TUN's own. With
    // `offloads`, each packet of a queue starts with a `virtio_net_hdr`.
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
        // An index on a chain of the fast path would slow down every uplink packet.
        // Try the next free index.
        for _ in 1..crate::netlink::CHAIN_ATTEMPTS {
            if !crate::netlink::chain_kept(index) {
                break;
            }
            // Closing the descriptor could remove it later: a child process may
            // hold a copy for a while.
            netlink.delete_link(index)?;
            drop(device);
            device = create()?;
            index = netlink.index_of(&config.name)?;
        }
        let versions = Versions::of(&config.routing);
        let echo_replies = config.echo_replies;
        let network = matches!(config.routing, Routing::Network { .. });
        #[cfg(fast_path)]
        let made = Made::new(&netlink, index, versions, echo_replies);
        let routing = RoutingLease::create(config, netlink, index, device.fd())?;
        Ok(Self {
            inner: Arc::new(Inner {
                #[cfg(fast_path)]
                made,
                routing,
                device,
                index,
                versions,
                echo_replies,
                network,
                left: left.map(tokio::sync::Mutex::new),
            }),
        })
    }

    // For a TUN of `attach_tun`, whose port the caller does not get.
    #[cfg(fast_path)]
    pub(crate) fn not_readable(&self) {
        if let Some(key) = &self.inner.made.0
            && let Some(tun) = crate::path::lock(&MADE).get_mut(key)
        {
            tun.readable = false;
        }
    }

    // `None` without a `virtio_net_hdr`, else whether the TUN takes joined UDP
    // datagrams.
    pub(crate) fn offloads(&self) -> Option<bool> {
        self.inner.device.offloads()
    }

    pub(crate) fn versions(&self) -> Versions {
        self.inner.versions
    }

    pub(crate) fn echo_replies(&self) -> bool {
        self.inner.echo_replies
    }

    // Whether it is the network side of a UPF.
    pub(crate) fn network(&self) -> bool {
        self.inner.network
    }

    // Whether the device is a TAP, whose packets are Ethernet frames.
    pub(crate) fn frames(&self) -> bool {
        self.inner.device.tap()
    }

    // Whether Linux joins the UDP datagrams of a flow into one packet for this
    // TUN. This is so for the TUN of a `DataPath` on Linux 6.2 or later, except
    // while a `FastPath` carries its uplink. For the tests.
    #[doc(hidden)]
    pub fn takes_joined_udp(&self) -> bool {
        self.offloads() == Some(true)
    }

    // The device's own descriptor is the first.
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

    /// Returns the interface name.
    pub fn name(&self) -> &str {
        self.inner.routing.name()
    }

    /// Returns the interface index, in the network namespace where the device
    /// was created.
    pub fn index(&self) -> u32 {
        self.inner.index
    }

    /// Waits for a packet that Linux sends into the device, and returns its
    /// length.
    ///
    /// Packets of an IP version that the session does not have are dropped. A
    /// packet from a program of
    #[cfg_attr(
        fast_path,
        doc = "[`BoundSockets::tagged`](crate::ebpf::BoundSockets::tagged)"
    )]
    #[cfg_attr(not(fast_path), doc = "`BoundSockets::tagged`")]
    /// begins with its tag.
    ///
    /// A longer packet is cut to the length of `buffer`. 65,535 octets are
    /// always enough, and 1,500 are enough for a TUN with the default MTU. A
    /// TAP also needs 14 octets for the Ethernet header, and 4 for each VLAN
    /// tag. A tag of `BoundSockets::tagged` needs 4.
    pub async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let Some(left) = &self.inner.left else {
            loop {
                let length = self.inner.device.recv(buffer).await?;
                if self.versions().carry_sent(&buffer[..length]) {
                    return Ok(length);
                }
            }
        };
        let packet = (left.lock().await.recv().await).ok_or(io::ErrorKind::UnexpectedEof)?;
        let length = packet.len().min(buffer.len());
        buffer[..length].copy_from_slice(&packet[..length]);
        Ok(length)
    }

    /// Gives Linux a packet, as if the device received it.
    ///
    /// A packet of an IP version that the session does not have is dropped.
    pub async fn send(&self, packet: &[u8]) -> io::Result<()> {
        if !self.versions().carry(packet) {
            return Ok(());
        }
        self.inner.device.send(packet).await
    }

    /// Adds the link-local address of a session with
    /// [`Ipv6::InterfaceIdentifier`].
    ///
    /// Linux then sends a Router Solicitation through the device, within a
    /// second. Call this for a device of [`create`](Self::create), once something
    /// carries its packets. For any other session, or if the device has the
    /// address already, this does nothing.
    ///
    /// # Errors
    ///
    /// - [`NotConnected`](io::ErrorKind::NotConnected): the device is closed.
    /// - Any other error of Linux.
    pub fn add_link_local(&self) -> io::Result<()> {
        self.inner.routing.add_link_local()
    }

    /// Returns a receiver of the device's global IPv6 addresses.
    ///
    /// It changes when Linux adds or removes an address, for example after a
    /// Router Advertisement. An address appears once packets from it go into
    /// the TUN.
    ///
    /// The receiver ends when the device closes: its methods that wait then
    /// return an error. It also ends if the crate can no longer follow the
    /// addresses; the log then has a warning. For a device without IPv6, it
    /// stays empty and has ended already.
    pub fn ipv6_addresses(&self) -> watch::Receiver<Vec<Ipv6Addr>> {
        self.inner.routing.ipv6_addresses()
    }

    /// Replaces the alternative name, or removes it with `None`.
    ///
    /// It blocks until Linux answers, and needs `CAP_NET_ADMIN` in the network
    /// namespace of the device.
    ///
    /// # Errors
    ///
    /// - [`InvalidInput`](io::ErrorKind::InvalidInput): the name is invalid. The
    ///   device keeps its former name.
    /// - [`AlreadyExists`](io::ErrorKind::AlreadyExists): another device has the
    ///   name. The device has lost its former name.
    /// - [`NotConnected`](io::ErrorKind::NotConnected): the device is closed.
    /// - Any other error of Linux.
    pub fn set_altname(&self, altname: Option<&str>) -> io::Result<()> {
        self.inner.routing.set_altname(altname)
    }

    /// Removes the device and its routing, also if there are other clones.
    ///
    /// Dropping the last clone does the same, but only logs an error. The
    /// removal runs on a background thread: [`wait_removed`] waits for it. After
    /// that, the other clones return errors.
    ///
    /// It blocks until Linux answers, and needs `CAP_NET_ADMIN` in the network
    /// namespace of the device.
    ///
    /// # Errors
    ///
    /// Returns the first error. Nothing is tried again.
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

// Linux tells the MTU of the path for a connected socket.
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
    fn the_ip_version_of_a_sent_packet_is_read_behind_its_tag() {
        let routing = |addresses| Routing::UePolicy {
            addresses,
            table: 100,
            priority: 100,
        };
        let ipv4 = Versions::of(&routing(Addresses::ipv4([10, 45, 0, 2].into())));
        assert!(ipv4.carry_sent(&[0x45, 0]));
        assert!(!ipv4.carry_sent(&[0x60, 0]));
        assert!(ipv4.carry_sent(&[0, 1, 5, 0, 0x45, 0]));
        assert!(!ipv4.carry_sent(&[0, 1, 5, 0, 0x60, 0]));
        // Neither has an IP version.
        assert!(ipv4.carry_sent(&[0, 1]));
        assert!(ipv4.carry_sent(&[0x20, 1, 5, 0, 0x60, 0]));
    }

    #[test]
    fn an_error_with_context_keeps_its_kind_and_names_the_right() {
        let error = context(io::Error::from_raw_os_error(libc::EPERM), "remove TUN");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "cannot remove TUN: Operation not permitted (os error 1) \
             (CAP_NET_ADMIN is needed)"
        );
    }

    #[test]
    fn tun_port_can_be_shared_between_tasks() {
        fn assert_shared<T: Clone + Send + Sync>() {}
        assert_shared::<TunPort>();
    }
}
