//! What a TUN leaves behind when it goes, whatever ends it. These tests
//! need `CAP_NET_ADMIN`, as those of `tun_linux.rs`, and move their thread
//! to a network namespace of its own.

#![cfg(all(target_os = "linux", feature = "tun"))]

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;

use oxirush_gtp_u::tun::{self, Addresses, Routing, TunConfig, TunPort, Vrf};
use std::time::Duration;

fn isolate() {
    // SAFETY: only the calling test thread enters a fresh network namespace.
    assert_eq!(
        unsafe { libc::unshare(libc::CLONE_NEWNET) },
        0,
        "{}",
        io::Error::last_os_error()
    );
}

fn namespace() -> File {
    // SAFETY: gettid has no arguments and only returns this thread's ID.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    File::open(format!("/proc/self/task/{tid}/ns/net")).unwrap()
}

fn enter(namespace: &File) {
    // SAFETY: the live descriptor names a network namespace; only this thread moves.
    assert_eq!(
        unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) },
        0,
        "{}",
        io::Error::last_os_error()
    );
}

fn exists(name: &str) -> bool {
    let name = CString::new(name).unwrap();
    // SAFETY: the NUL-terminated name remains live during the call.
    unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
}

/// Whether device `name` is gone, once the devices that this process
/// dropped are removed.
fn gone(name: &str) -> bool {
    let left = oxirush_gtp_u::tun::wait_removed(std::time::Duration::from_secs(30));
    assert_eq!(left, 0, "{left} devices still to remove after 30 s");
    !exists(name)
}

fn ip(args: &[&str]) -> String {
    let output = std::process::Command::new("ip")
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn close_uses_the_creation_namespace_and_preserves_other_links() {
    isolate();
    let owner = namespace();
    let port = TunPort::create(TunConfig::new(
        "scope_tun",
        Routing::UePolicy {
            addresses: Addresses::ipv4(Ipv4Addr::new(198, 19, 0, 20)),
            table: 1000,
            priority: 1000,
        },
    ))
    .unwrap();
    isolate();
    let other = namespace();
    // Both fresh namespaces allocate index 2; equal names must not permit
    // cleanup to remove this unrelated interface in the caller's namespace.
    ip(&["link", "add", "scope_tun", "type", "dummy"]);
    port.close().unwrap();
    assert!(
        exists("scope_tun"),
        "cleanup removed an unrelated interface"
    );
    enter(&owner);
    assert!(gone("scope_tun"), "the original TUN was not removed");
    assert!(
        !ip(&["-4", "rule", "show"]).contains("198.19.0.20"),
        "the policy rule was not removed"
    );
    enter(&other);
}

#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn close_accepts_externally_removed_resources() {
    isolate();
    let port = TunPort::create(TunConfig::new(
        "gone_tun",
        Routing::UePolicy {
            addresses: Addresses::ipv4(Ipv4Addr::new(198, 19, 0, 22)),
            table: 1002,
            priority: 1002,
        },
    ))
    .unwrap();
    ip(&["link", "delete", "gone_tun"]);
    ip(&[
        "-4",
        "rule",
        "delete",
        "from",
        "198.19.0.22",
        "table",
        "1002",
        "priority",
        "1002",
    ]);
    ip(&["link", "add", "gone_tun", "type", "dummy"]);
    port.close().unwrap();
    port.close().unwrap();
    let left = tun::wait_removed(Duration::from_secs(30));
    assert_eq!(left, 0, "{left} devices still to remove after 30 s");
    assert!(
        exists("gone_tun"),
        "cleanup removed the replacement interface"
    );
}

/// TUN `oxrtI` in VRF `oxrvI`, of table `2000 + I`, with the alternative
/// name `ALTNAME` if any.
fn ue(i: u32, altname: Option<&str>) -> (Vrf, TunPort) {
    let vrf = Vrf::create(format!("oxrv{i}"), 2000 + i).unwrap();
    let routing = Routing::UeVrf {
        vrf: vrf.clone(),
        addresses: Addresses::ipv4(Ipv4Addr::new(198, 19, 1, i as u8)),
        metric: 1,
    };
    let mut config = TunConfig::new(format!("oxrt{i}"), routing);
    if let Some(altname) = altname {
        config = config.with_altname(altname);
    }
    (vrf, TunPort::create(config).unwrap())
}

const UES: u32 = 50;

/// The TUNs and VRFs that a process drops go in batches, each in the
/// namespace of its creation, with the routes of the VRFs' tables, and
/// `wait_removed` waits for them: a device of another program stays.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn dropped_tuns_and_vrfs_go_in_their_namespaces_and_wait_removed_waits_for_them() {
    isolate();
    let first = namespace();
    let mut ues: Vec<_> = (0..UES).map(|i| ue(i, None)).collect();
    isolate();
    let second = namespace();
    ues.extend((0..UES).map(|i| ue(i, None)));
    ip(&["link", "add", "oxkeep", "type", "dummy"]);
    ip(&["link", "set", "oxkeep", "group", "7"]);
    drop(ues);
    assert!(
        tun::wait_removed(Duration::ZERO) > 0,
        "the devices went before the drop returned"
    );
    assert_eq!(tun::wait_removed(Duration::from_secs(60)), 0);
    for namespace in [&first, &second] {
        enter(namespace);
        for i in 0..UES {
            assert!(!exists(&format!("oxrt{i}")), "TUN oxrt{i} is left");
            assert!(!exists(&format!("oxrv{i}")), "VRF oxrv{i} is left");
            let table = (2000 + i).to_string();
            assert!(
                !ip(&["-4", "route", "show", "table", &table]).contains("unreachable"),
                "the routes of table {table} are left"
            );
        }
    }
    assert!(exists("oxkeep"), "a device of another program went");
}

/// A TUN or a VRF made with the name, the alternative name or the table of
/// one that waits to be removed comes after it, at once.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn a_device_made_again_waits_for_the_one_that_goes() {
    isolate();
    let (vrf, port) = ue(60, Some("ims.1.oxr60"));
    drop((vrf, port));
    // The same names and table.
    let (vrf, port) = ue(60, Some("ims.1.oxr60"));
    assert_eq!(port.name(), "oxrt60");
    assert_eq!(vrf.table(), 2060);
    drop(port);
    // The same alternative name, on another TUN of the VRF.
    let routing = Routing::UeVrf {
        vrf: vrf.clone(),
        addresses: Addresses::ipv4(Ipv4Addr::new(198, 19, 2, 1)),
        metric: 2,
    };
    let other = TunPort::create(TunConfig::new("oxrt61", routing).with_altname("ims.1.oxr60"));
    other.unwrap();
}

// The thread that removes the devices starts in the namespace of the first TUN
// that closes. The namespace must be free afterwards.
#[tokio::test]
#[ignore = "needs CAP_NET_ADMIN"]
async fn no_thread_stays_in_the_namespace_of_a_removed_tun() {
    isolate();
    let home = namespace();
    isolate();
    let left = std::fs::read_link("/proc/thread-self/ns/net").unwrap();
    drop(ue(70, None));
    enter(&home);
    let threads = || {
        std::fs::read_dir("/proc/self/task")
            .unwrap()
            .filter(|task| {
                let namespace = task.as_ref().unwrap().path().join("ns/net");
                std::fs::read_link(namespace).is_ok_and(|namespace| namespace == left)
            })
            .count()
    };
    let started = std::time::Instant::now();
    while threads() > 0 {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "a thread stays"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
