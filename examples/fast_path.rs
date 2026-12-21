//! The `tun` example with the eBPF fast path. It needs Linux 6.6 and root. Run
//! it in its own network namespace:
//!
//! ```sh
//! cargo build --features ebpf --example fast_path
//! sudo unshare --net sh -c 'ip link set lo up && target/debug/examples/fast_path'
//! ```

// The fast path does not run on 32-bit x86 or on big-endian machines.
#[cfg(all(
    target_os = "linux",
    target_endian = "little",
    not(target_arch = "x86")
))]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::net::{Ipv4Addr, SocketAddr};

    use oxirush_gtp_u::ebpf::FastPath;
    use oxirush_gtp_u::shortcut::Shortcut;
    use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
    use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
    use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};

    let local: SocketAddr = "127.0.0.1:2152".parse()?;
    let (upf, _observed) = UpfSimulator::bind("127.0.0.8:2152".parse()?).await?;
    let (gnb, _received) = Endpoint::bind(local).await?;
    let fast_path = FastPath::load()?;

    let remote = RemoteTunnel::new(upf.local_addr()?, 0x1001);
    let teid = gnb.install(1, 5, remote, Some(9), Payload::Ip)?;
    upf.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;

    // As in the `tun` example. Then the fast path carries the packets of the
    // TUN.
    let ue = Ipv4Addr::new(10, 45, 0, 2);
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(ue),
        table: 100,
        priority: 100,
    };
    let config = TunConfig::new("ue0", routing).with_mtu(gnb.tun_mtu(1, 5)?);
    let tun = gnb.attach_tun(1, 5, config)?;
    fast_path.add_tun(tun)?;
    // The endpoint still carries what the programs leave, such as ping replies.
    fast_path.shortcut(tun, &Shortcut::one(local, teid, remote, Some(9)))?;
    // `add_tun` returns before its program is attached. Until then, the
    // endpoint carries the packets.
    while fast_path.stats().uplinks_waiting > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }

    let socket = tokio::net::UdpSocket::bind((ue, 0)).await?;
    for _ in 0..5 {
        socket.send_to(b"hello", "192.0.2.1:7").await?;
        socket.recv_from(&mut [0; 16]).await?;
    }
    // `downlink_packets` can be lower than 5: userspace carries the downlink
    // until the program of the network interface is attached.
    println!("{:?}", fast_path.stats());
    Ok(())
}

#[cfg(not(all(
    target_os = "linux",
    target_endian = "little",
    not(target_arch = "x86")
)))]
fn main() {
    eprintln!("this example needs Linux, and no 32-bit x86 or big-endian machine");
}
