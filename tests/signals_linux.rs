//! Signals to the threads that follow Linux's announcements. The tests need
//! root and Linux 6.6. They run apart from others, because their signals go to
//! threads of the process: `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo cargo test
//! --features ebpf --test signals_linux -- --ignored`.

#![cfg(fast_path)]

use std::time::Duration;

use oxirush_gtp_u::ebpf::FastPath;
use oxirush_gtp_u::tun::{Addresses, Ipv6, Routing, TunConfig, TunPort};
use tokio::time::{sleep, timeout};

// One test at a time.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn ip(args: &str) {
    let output = std::process::Command::new("ip")
        .args(args.split(' '))
        .output()
        .unwrap();
    assert!(output.status.success(), "ip {args}: {output:?}");
}

// A TUN whose address Linux chooses, in a new network namespace.
async fn session() -> TunPort {
    // SAFETY: unshare only changes this thread's namespace.
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
    ip("link set lo up");
    let routing = Routing::UePolicy {
        addresses: Addresses::ipv6(Ipv6::InterfaceIdentifier(1)),
        table: 29100,
        priority: 15100,
    };
    let tun = TunPort::create(TunConfig::new("oxs1", routing)).unwrap();
    // A thread takes its name when it starts to run.
    sleep(Duration::from_millis(100)).await;
    tun
}

// Whether the TUN gets to know an address that Linux adds now.
async fn learns_an_address(tun: &TunPort) -> bool {
    ip("-6 addr add 2001:db8::1/64 dev oxs1 nodad");
    let mut addresses = tun.ipv6_addresses();
    let known = async {
        while addresses.borrow_and_update().is_empty() {
            addresses.changed().await.unwrap();
        }
    };
    timeout(Duration::from_secs(3), known).await.is_ok()
}

// Sends two signals within a second to each thread with this name.
async fn interrupt(name: &str) {
    extern "C" fn nothing(_: libc::c_int) {}
    // SAFETY: plain data, then a handler that does nothing.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = nothing as extern "C" fn(libc::c_int) as usize;
        action.sa_flags = libc::SA_RESTART;
        assert_eq!(
            libc::sigaction(libc::SIGUSR2, &action, std::ptr::null_mut()),
            0
        );
    }
    let threads: Vec<i32> = std::fs::read_dir("/proc/self/task")
        .unwrap()
        .map(|task| task.unwrap())
        .filter(|task| {
            std::fs::read_to_string(task.path().join("comm"))
                .unwrap()
                .trim()
                == name
        })
        .map(|task| task.file_name().to_str().unwrap().parse().unwrap())
        .collect();
    assert!(!threads.is_empty(), "no thread {name}");
    for _ in 0..2 {
        for thread in &threads {
            // SAFETY: a signal with a handler, to a thread of this process.
            unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), *thread, libc::SIGUSR2) };
        }
        sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
#[ignore = "needs root"]
async fn two_signals_do_not_end_the_thread_that_follows_the_addresses() {
    let _one = ONE.lock().await;
    let tun = session().await;
    interrupt("gtp-u addresses").await;
    assert!(learns_an_address(&tun).await);
}

// As a debugger does. No handler runs, but the wait of the thread ends too.
// This test runs again in a process of its own: `sudo` stops for good when the
// process that it started stops.
#[tokio::test]
#[ignore = "needs root"]
async fn two_stops_do_not_end_the_thread_that_follows_the_addresses() {
    const CHILD: &str = "OXIRUSH_GTP_U_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let test = "two_stops_do_not_end_the_thread_that_follows_the_addresses";
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--include-ignored", "--exact", test])
            .env(CHILD, "")
            .output()
            .await
            .unwrap();
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(report.contains("1 passed"), "{report}");
        return;
    }
    let tun = session().await;
    let own = std::process::id();
    let stop = format!("kill -STOP {own}; sleep 0.1; kill -CONT {own}; sleep 0.2");
    let mut child = tokio::process::Command::new("sh")
        .args(["-c", &format!("{stop}; {stop}")])
        .spawn()
        .unwrap();
    assert!(child.wait().await.unwrap().success());
    assert!(learns_an_address(&tun).await);
}

#[tokio::test]
#[ignore = "needs root"]
async fn two_signals_do_not_end_the_thread_that_follows_the_mtus() {
    let _one = ONE.lock().await;
    let _tun = session().await;
    let fast_path = FastPath::load().unwrap();
    sleep(Duration::from_millis(100)).await;
    // Linux keeps 15 characters of a name.
    interrupt("gtp-u fast path").await;
    fast_path.follows_mtus().unwrap();
}
