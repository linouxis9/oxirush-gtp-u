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
    use std::time::Duration;

    use oxirush_gtp_u::ebpf::FastPath;
    use oxirush_gtp_u::shortcut::Shortcut;
    use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
    use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
    use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};
    use tokio::time::timeout;

    let local: SocketAddr = "127.0.0.1:2152".parse()?;
    let (upf, _observed) = UpfSimulator::bind("127.0.0.8:2152".parse()?).await?;
    let (gnb, _received) = Endpoint::bind(local).await?;
    let fast_path = tokio::task::spawn_blocking(FastPath::load).await??;

    let remote = RemoteTunnel::new(upf.local_addr()?, 0x1001);
    let teid = gnb.install(1, 5, remote, Some(9), Payload::Ip)?;
    upf.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;

    // Install the same policy for the first packet and any userspace fallback.
    let policy = Shortcut::one(local, teid, remote, Some(9));
    gnb.shortcut(1, 5, &policy)?;
    let ue = Ipv4Addr::new(10, 45, 0, 2);
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(ue),
        table: 100,
        priority: 100,
    };
    let config = TunConfig::new("ue0", routing);
    let limit = Duration::from_secs(5);
    let server: SocketAddr = "192.0.2.1:7".parse()?;
    // Attach two devices in turn, keeping the tunnel and its userspace policy.
    for pass in 0u32..2 {
        let tun = gnb.attach_tun(1, 5, config.clone())?;
        fast_path.add_tun(tun)?;
        fast_path.shortcut(tun, &policy)?;
        timeout(limit, async {
            fast_path.attached(tun).await?;
            fast_path.downlink_attached(tun).await
        })
        .await??;

        let socket = tokio::net::UdpSocket::bind((ue, 0)).await?;
        for sequence in 0..5 {
            let sent = (pass * 5 + sequence).to_be_bytes();
            socket.send_to(&sent, server).await?;
            let mut reply = [0; 16];
            let (size, from) = timeout(limit, socket.recv_from(&mut reply)).await??;
            assert_eq!(from, server);
            assert_eq!(&reply[..size], sent);
        }
        println!("{:?}", fast_path.stats()?);

        drop(socket);
        gnb.drain().await;
        // The fast path uses the interface index. Release it before Linux
        // can give that index to a new device.
        let (path, endpoint) = (fast_path.clone(), gnb.clone());
        let pending = tokio::task::spawn_blocking(move || {
            path.remove_tun(tun);
            endpoint.detach_tun(1, 5)?;
            Ok::<_, std::io::Error>(oxirush_gtp_u::tun::wait_removed(limit))
        })
        .await??;
        if pending > 0 {
            return Err(format!("{pending} devices still pending removal").into());
        }
        assert_eq!(gnb.local_teid(1, 5), Some(teid));
    }
    gnb.remove(1, 5);
    upf.remove_session(remote.teid);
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
