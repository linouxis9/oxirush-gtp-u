//! Forwards the session of a UE between a base station and a network, as a UPF.
//!
//! It needs Linux and `CAP_NET_ADMIN`. A user namespace gives this without
//! root:
//!
//! ```sh
//! cargo build --features tun --example upf
//! unshare --user --map-root-user --net sh -c \
//!   'ip link set lo up && ip address add 192.0.2.1 dev lo && target/debug/examples/upf'
//! ```
//!
//! If your distribution does not allow user namespaces, use `sudo unshare
//! --net`.

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::net::IpAddr;

    use oxirush_gtp_u::data_path::DataPath;
    use oxirush_gtp_u::forwarding::{Action, Forwarding};
    use oxirush_gtp_u::tun::{Routing, TunConfig};
    use oxirush_gtp_u::{Endpoint, Payload, RemoteTunnel, ip};

    // Numbers that you choose
    const SESSION: u64 = 7;
    const UPLINK: u16 = 1;
    const DOWNLINK: u16 = 2;

    // The UPF: its N3 address, and one TUN towards the network for all UEs.
    let n3 = "127.0.0.8:2152".parse()?;
    let (endpoint, _received) = Endpoint::bind(n3).await?;
    let data_path = DataPath::new()?;
    data_path.add_endpoint(&endpoint)?;
    let pools = vec![("10.45.0.0".parse()?, 16)];
    let n6 = data_path.create_tun(TunConfig::new("n6", Routing::Network { pools }))?;

    // The base station. It sends to TEID 0x1001 of the UPF.
    let (gnb, mut received) = Endpoint::bind("127.0.0.1:2152".parse()?).await?;
    let upf = RemoteTunnel::new(n3, 0x1001);
    let teid = gnb.install(1, 5, upf, Some(9), Payload::Ip)?;

    let ue: IpAddr = "10.45.0.2".parse()?;
    let to_gnb = RemoteTunnel::new(gnb.local_addr()?, teid);
    let down = Action::tunnel(n3, to_gnb).qfi(9).counter(DOWNLINK);
    let session = Forwarding::new()
        .from_tunnel(n3, 0x1001, Action::network(&n6).counter(UPLINK))
        .from_network(&n6, &[(ue, 32)], down);
    data_path.forward(SESSION, &session)?;

    // The UE asks a server of the network, which answers.
    let server = tokio::net::UdpSocket::bind("192.0.2.1:7").await?;
    let question = ip::udp("10.45.0.2:4000".parse()?, "192.0.2.1:7".parse()?, b"hello")?;
    gnb.send(1, 5, question).await?;
    let mut data = [0; 16];
    let (length, from) = server.recv_from(&mut data).await?;
    server.send_to(&data[..length], from).await?;
    let answer = received.recv().await.ok_or("the endpoint stopped")?;
    let (source, _, text) = ip::parse_udp(&answer.packet.payload)?;
    println!("{source} answered {:?}", String::from_utf8_lossy(text));

    let usage = data_path.end_forward(SESSION).await?;
    println!("uplink: {:?}", usage.counter(UPLINK));
    println!("downlink: {:?}", usage.counter(DOWNLINK));
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("this example needs Linux");
}
