//! Sends the packets of a TUN through a tunnel to the test UPF, and back.
//!
//! It needs Linux and `CAP_NET_ADMIN`. A user namespace gives this without
//! root:
//!
//! ```sh
//! cargo build --features tun --example tun
//! unshare --user --map-root-user --net sh -c 'ip link set lo up && target/debug/examples/tun'
//! ```
//!
//! If your distribution does not allow user namespaces, use `sudo unshare
//! --net`.

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::net::Ipv4Addr;

    use oxirush_gtp_u::tun::{Addresses, Routing, TunConfig};
    use oxirush_gtp_u::upf_sim::{Session, UpfSimulator};
    use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel};

    let (upf, _observed) = UpfSimulator::bind("127.0.0.8:2152".parse()?).await?;
    let (gnb, _received) = Endpoint::bind("127.0.0.1:2152".parse()?).await?;
    let teid = gnb.install(
        1,
        5,
        RemoteTunnel::new(upf.local_addr()?, 0x1001),
        Some(9),
        Payload::Ip,
    )?;
    upf.set_session(Session::new(0x1001, teid, gnb.local_addr()?, 9))?;

    // The TUN gets the address of the UE. Linux sends every packet from this
    // address into the TUN. The endpoint closes the TUN with the tunnel.
    let ue = Ipv4Addr::new(10, 45, 0, 2);
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv4(ue),
        table: 100,
        priority: 100,
    };
    // With this MTU, each packet fits in one G-PDU.
    let config = TunConfig::new("ue0", routing).with_mtu(gnb.tun_mtu(1, 5)?);
    gnb.attach_tun(1, 5, config)?;

    // This socket uses the address of the UE, so its packets go through the
    // tunnel. The test UPF echoes them, whatever their destination.
    let socket = tokio::net::UdpSocket::bind((ue, 0)).await?;
    socket.send_to(b"hello", "192.0.2.1:7").await?;
    let mut reply = [0; 16];
    let (length, from) = tokio::select! {
        received = socket.recv_from(&mut reply) => received?,
        // If the TUN closed, no reply would come.
        ended = gnb.data_path_ended() => return Ok(ended?),
    };
    let reply = String::from_utf8_lossy(&reply[..length]);
    println!("{from} answered {reply:?}");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("this example needs Linux");
}
