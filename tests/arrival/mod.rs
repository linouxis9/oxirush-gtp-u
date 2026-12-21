//! Waits for a packet of a test. If it does not come in time, the failure says
//! what the crate and Linux counted meanwhile, and whether it came later.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const IN_TIME: Duration = Duration::from_secs(3);
const LATE: Duration = Duration::from_secs(10);

/// The counters before the packet was sent.
pub struct Before<F> {
    own: F,
    own_before: String,
    linux: BTreeMap<String, u64>,
}

impl<F: Fn() -> String> Before<F> {
    /// `own` returns the counters of the crate.
    pub fn now(own: F) -> Self {
        Self {
            own_before: own(),
            own,
            linux: linux(),
        }
    }

    /// Returns what `wait` returns within three seconds.
    pub async fn arrival<T>(&self, what: &str, wait: impl Future<Output = T>) -> T {
        let start = Instant::now();
        let mut wait = std::pin::pin!(wait);
        if let Ok(arrived) = tokio::time::timeout(IN_TIME, &mut wait).await {
            return arrived;
        }
        let (own, now, addresses) = ((self.own)(), linux(), unusable_addresses());
        let late = match tokio::time::timeout(LATE, wait).await {
            Ok(_) => format!("came after {:?}", start.elapsed()),
            Err(_) => format!("did not come within {:?}", start.elapsed()),
        };
        let changed: Vec<String> = (now.iter())
            .filter_map(|(name, value)| {
                let before = self.linux.get(name).copied().unwrap_or(0);
                (*value != before).then(|| format!("  {name}: {before} -> {value}"))
            })
            .collect();
        panic!(
            "{what} {late}. After {IN_TIME:?}:\n  before: {}\n  then:   {own}\n  addresses that \
             cannot be used: {addresses:?}\n{}",
            self.own_before,
            changed.join("\n")
        );
    }
}

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("/proc/thread-self/net/{name}")).unwrap_or_default()
}

// The counters of this network namespace, and of the receive queue of each CPU,
// which all namespaces share.
fn linux() -> BTreeMap<String, u64> {
    let mut counters = BTreeMap::new();
    let mut add = |name: String, value: &str, radix| {
        if let Ok(value) = u64::from_str_radix(value, radix) {
            counters.insert(name, value);
        }
    };
    const DEVICE: [&str; 15] = [
        "",
        "rx",
        "rx_errors",
        "rx_dropped",
        "rx_fifo",
        "rx_frame",
        "",
        "",
        "",
        "tx",
        "tx_errors",
        "tx_dropped",
        "tx_fifo",
        "",
        "tx_carrier",
    ];
    for line in read("dev").lines().skip(2) {
        let Some((device, values)) = line.split_once(':') else {
            continue;
        };
        for (name, value) in DEVICE.iter().zip(values.split_whitespace()) {
            if !name.is_empty() {
                add(format!("{} {name}", device.trim()), value, 10);
            }
        }
    }
    for line in read("snmp6").lines() {
        if let Some((name, value)) = line.split_once(char::is_whitespace) {
            add(name.into(), value.trim(), 10);
        }
    }
    // A line of names, then one of values.
    for file in ["snmp", "netstat"] {
        let text = read(file);
        let mut lines = text.lines();
        while let (Some(names), Some(values)) = (lines.next(), lines.next()) {
            let mut names = names.split_whitespace();
            let protocol = names.next().unwrap_or_default();
            for (name, value) in names.zip(values.split_whitespace().skip(1)) {
                add(format!("{protocol} {name}"), value, 10);
            }
        }
    }
    // Hexadecimal: see `softnet_seq_show` in net/core/net-procfs.c.
    for line in read("softnet_stat").lines() {
        let values: Vec<&str> = line.split_whitespace().collect();
        let Some(cpu) = (values.get(12)).and_then(|cpu| u32::from_str_radix(cpu, 16).ok()) else {
            continue;
        };
        for (at, name) in [
            (1, "dropped"),
            (2, "squeezed"),
            (10, "limited"),
            (11, "waiting"),
        ] {
            add(format!("cpu {cpu} {name}"), values[at], 16);
        }
    }
    counters
}

// The IPv6 addresses that are tentative (0x40) or duplicate (0x08), with their
// flags and device.
fn unusable_addresses() -> Vec<String> {
    (read("if_inet6").lines())
        .filter(|line| {
            let flags = line.split_whitespace().nth(4);
            flags
                .and_then(|flags| u32::from_str_radix(flags, 16).ok())
                .is_some_and(|flags| flags & 0x48 != 0)
        })
        .map(str::to_owned)
        .collect()
}
