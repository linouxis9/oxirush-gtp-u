//! Echo Requests, supervised paths and Supported Extension Headers
//! Notifications (TS 29.281 §7.2, §11, TS 23.007 §20.3.1).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{broadcast, oneshot};
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::datagram::{DatagramSocket, Lent};
use crate::path::lock;
use crate::{ExtensionHeaderType, InformationElement, OwnedPacket, Packet};

// Events that a receiver can fall behind by.
const EVENTS: usize = 64;

/// The timers of an endpoint's Echo Requests (TS 29.281 §11, §12).
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use oxirush_gtp_u::PathTimers;
///
/// let mut timers = PathTimers::default();
/// assert_eq!(timers.n3_requests, 5);
/// // Notice a lost peer within seconds
/// timers.interval = Duration::from_secs(5);
/// timers.t3_response = Duration::from_millis(500);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathTimers {
    /// The time to wait for a response before the request is sent again. 3
    /// seconds by default.
    pub t3_response: Duration,
    /// The number of times that a request is sent. 5 by default.
    pub n3_requests: u32,
    /// The time between the Echo Requests of a supervised path. 60 seconds by
    /// default.
    ///
    /// TS 29.281 §7.2.1 does not allow less than 60 seconds, but a test can use
    /// less.
    pub interval: Duration,
}

impl Default for PathTimers {
    fn default() -> Self {
        Self {
            t3_response: Duration::from_secs(3),
            n3_requests: 5,
            interval: Duration::from_secs(60),
        }
    }
}

/// The state of a path that [`Endpoint::supervise`](super::Endpoint::supervise)
/// checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathState {
    /// Whether the path is up.
    ///
    /// A path goes down when more than [`PathTimers::n3_requests`] requests in a
    /// row get no response. The next response brings it up again.
    pub up: bool,
    /// The number of requests without a response since the last response.
    pub unanswered: u32,
    /// The round-trip time of the last response.
    pub round_trip: Option<Duration>,
}

/// An event of a path, from
/// [`Endpoint::path_events`](super::Endpoint::path_events).
///
/// # Examples
///
/// ```
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use oxirush_gtp_u::upf_sim::UpfSimulator;
/// use oxirush_gtp_u::{Endpoint, PathEvent};
///
/// let (peer, _observed) = UpfSimulator::bind("127.0.0.1:0".parse()?).await?;
/// let (gnb, _received) = Endpoint::bind("127.0.0.1:0".parse()?).await?;
///
/// let mut events = gnb.path_events();
/// gnb.echo(peer.local_addr()?).await?;
/// match events.recv().await? {
///     PathEvent::EchoResponse { sequence, .. } => println!("Echo Response {sequence}"),
///     PathEvent::SupportedExtensionHeaders { from, types } => println!("{from}: {types:?}"),
///     PathEvent::Down { peer } => println!("the path to {peer} is down"),
///     PathEvent::Up { peer } => println!("the path to {peer} is up again"),
///     _ => {}
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathEvent {
    /// A peer answered an Echo Request.
    EchoResponse {
        /// The address of the peer.
        from: SocketAddr,
        /// The sequence number of the request.
        sequence: u16,
        /// The time since the request was last sent.
        round_trip: Duration,
        /// The Echo Response.
        packet: OwnedPacket,
    },
    /// A peer did not understand an extension header, and lists the types that
    /// it supports.
    ///
    /// Do not send this peer the other types again.
    SupportedExtensionHeaders {
        /// The address of the peer.
        from: SocketAddr,
        /// The types that the peer supports.
        types: Vec<ExtensionHeaderType>,
    },
    /// A supervised path went down.
    Down {
        /// The address that was given to
        /// [`Endpoint::supervise`](super::Endpoint::supervise).
        peer: SocketAddr,
    },
    /// A supervised path came back.
    Up {
        /// The address that was given to
        /// [`Endpoint::supervise`](super::Endpoint::supervise).
        peer: SocketAddr,
    },
}

pub(super) struct Paths {
    events: broadcast::Sender<PathEvent>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    timers: PathTimers,
    next_sequence: u16,
    // Echo Requests without a response yet, by sequence number.
    outstanding: HashMap<u16, Outstanding>,
    supervised: HashMap<SocketAddr, Supervised>,
    // The endpoint is shut down.
    ended: bool,
}

struct Outstanding {
    // Never an IPv4-mapped address.
    peer: IpAddr,
    sent: Instant,
    // `echo` or a supervised path.
    waiter: oneshot::Sender<Duration>,
}

struct Supervised {
    state: PathState,
    task: AbortHandle,
}

impl Paths {
    pub(super) fn new() -> Self {
        Self {
            events: broadcast::channel(EVENTS).0,
            state: Mutex::default(),
        }
    }

    pub(super) fn events(&self) -> broadcast::Receiver<PathEvent> {
        self.events.subscribe()
    }

    pub(super) fn timers(&self) -> PathTimers {
        lock(&self.state).timers
    }

    pub(super) fn set_timers(&self, timers: PathTimers) -> io::Result<()> {
        let zero = [
            ("t3_response", timers.t3_response.is_zero()),
            ("n3_requests", timers.n3_requests == 0),
            ("interval", timers.interval.is_zero()),
        ];
        if let Some((name, _)) = zero.iter().find(|(_, zero)| *zero) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid {name} of the path timers: expected more than 0, found 0"),
            ));
        }
        lock(&self.state).timers = timers;
        Ok(())
    }

    pub(super) fn path_state(&self, peer: SocketAddr) -> Option<PathState> {
        lock(&self.state)
            .supervised
            .get(&peer)
            .map(|path| path.state)
    }

    // `start` spawns the task, unless the path is supervised already.
    pub(super) fn supervise(
        &self,
        peer: SocketAddr,
        start: impl FnOnce() -> AbortHandle,
    ) -> io::Result<()> {
        let mut state = lock(&self.state);
        if state.ended {
            return Err(super::stopped());
        }
        state.supervised.entry(peer).or_insert_with(|| Supervised {
            state: PathState {
                up: true,
                unanswered: 0,
                round_trip: None,
            },
            task: start(),
        });
        Ok(())
    }

    pub(super) fn end_supervision(&self, peer: SocketAddr) {
        if let Some(path) = lock(&self.state).supervised.remove(&peer) {
            path.task.abort();
        }
    }

    // Ends each supervision, and each `echo` that waits. No other one starts.
    pub(super) fn end(&self) {
        let mut state = lock(&self.state);
        state.ended = true;
        state.outstanding.clear();
        for (_, path) in state.supervised.drain() {
            path.task.abort();
        }
    }

    // Picks an unused sequence number.
    fn register(&self, peer: IpAddr) -> io::Result<(u16, oneshot::Receiver<Duration>)> {
        let mut state = lock(&self.state);
        if state.ended {
            return Err(super::stopped());
        }
        let (sender, receiver) = oneshot::channel();
        for _ in 0..=u16::MAX {
            let sequence = state.next_sequence;
            state.next_sequence = sequence.wrapping_add(1);
            if let std::collections::hash_map::Entry::Vacant(entry) =
                state.outstanding.entry(sequence)
            {
                entry.insert(Outstanding {
                    peer,
                    sent: Instant::now(),
                    waiter: sender,
                });
                return Ok((sequence, receiver));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "too many outstanding Echo Requests",
        ))
    }

    fn sent(&self, sequence: u16) {
        if let Some(request) = lock(&self.state).outstanding.get_mut(&sequence) {
            request.sent = Instant::now();
        }
    }

    fn unregister(&self, sequence: u16) {
        lock(&self.state).outstanding.remove(&sequence);
    }

    // T3-RESPONSE expired.
    fn expired(&self, peer: IpAddr) {
        let mut state = lock(&self.state);
        let n3_requests = state.timers.n3_requests;
        for (path, supervised) in &mut state.supervised {
            if path.ip().to_canonical() != peer {
                continue;
            }
            let path_state = &mut supervised.state;
            path_state.unanswered = path_state.unanswered.saturating_add(1);
            if path_state.up && path_state.unanswered > n3_requests {
                path_state.up = false;
                let _ = self.events.send(PathEvent::Down { peer: *path });
            }
        }
    }

    // Returns `false` for a duplicate, or for a response from another peer.
    pub(super) fn echo_response(&self, packet: &Packet<'_>, from: SocketAddr) -> bool {
        let Some(sequence) = packet.sequence else {
            return false;
        };
        let peer = from.ip().to_canonical();
        let mut state = lock(&self.state);
        let request = match state.outstanding.entry(sequence) {
            std::collections::hash_map::Entry::Occupied(request) if request.get().peer == peer => {
                request.remove()
            }
            _ => return false,
        };
        let round_trip = request.sent.elapsed();
        let _ = request.waiter.send(round_trip);
        // Every Echo Response resets the counter.
        for (path, supervised) in &mut state.supervised {
            if path.ip().to_canonical() != peer {
                continue;
            }
            let path_state = &mut supervised.state;
            path_state.unanswered = 0;
            path_state.round_trip = Some(round_trip);
            if !path_state.up {
                path_state.up = true;
                let _ = self.events.send(PathEvent::Up { peer: *path });
            }
        }
        drop(state);
        let _ = self.events.send(PathEvent::EchoResponse {
            from,
            sequence,
            round_trip,
            packet: packet.clone().into_owned(),
        });
        true
    }

    // Returns `false` if the message has no Extension Header Type List.
    pub(super) fn notification(&self, packet: &Packet<'_>, from: SocketAddr) -> bool {
        let types = packet.information_elements().ok().and_then(|elements| {
            elements.into_iter().find_map(|element| match element {
                InformationElement::ExtensionHeaderTypeList(types) => Some(types),
                _ => None,
            })
        });
        let Some(types) = types else {
            return false;
        };
        let _ = self
            .events
            .send(PathEvent::SupportedExtensionHeaders { from, types });
        true
    }
}

// Sends a request up to N3-REQUESTS times, and returns the round-trip time.
// With `stop_on_error` a failed send ends it. Otherwise it counts as a lost
// request.
pub(super) async fn exchange(
    socket: &DatagramSocket,
    paths: &Paths,
    peer: SocketAddr,
    stop_on_error: bool,
) -> io::Result<Duration> {
    let timers = paths.timers();
    let target = peer.ip().to_canonical();
    let (sequence, mut answer) = paths.register(target)?;
    // Removes the request however this function ends.
    struct Registration<'a>(&'a Paths, u16);
    impl Drop for Registration<'_> {
        fn drop(&mut self) {
            self.0.unregister(self.1);
        }
    }
    let _registration = Registration(paths, sequence);
    let request = Packet::echo_request(sequence);
    for _ in 0..timers.n3_requests {
        paths.sent(sequence);
        if let Err(error) = socket.send(&request, peer).await
            && stop_on_error
        {
            return Err(error);
        }
        match tokio::time::timeout(timers.t3_response, &mut answer).await {
            Ok(Ok(round_trip)) => return Ok(round_trip),
            // `Paths::end` removed the registration.
            Ok(Err(_)) => return Err(super::stopped()),
            Err(_) => paths.expired(target),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "no Echo Response from {peer} to {} Echo Requests, sent every {:?}",
            timers.n3_requests, timers.t3_response
        ),
    ))
}

// Runs until the task is aborted.
pub(super) async fn supervise(socket: Lent, paths: Arc<Paths>, peer: SocketAddr) {
    loop {
        let start = Instant::now();
        let _ = exchange(&socket, &paths, peer, false).await;
        tokio::time::sleep_until(start + paths.timers().interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_round_trip_counts_from_the_last_send_of_its_request() {
        let paths = Paths::new();
        let peer: SocketAddr = "192.0.2.1:2152".parse().unwrap();
        let (sequence, answer) = paths.register(peer.ip()).unwrap();
        paths.sent(sequence);
        tokio::time::advance(Duration::from_secs(3)).await;
        // Sent again once T3-RESPONSE expired
        paths.sent(sequence);
        tokio::time::advance(Duration::from_millis(30)).await;
        let response = Packet::echo_response(sequence).encode().unwrap();
        let response = Packet::decode(&response).unwrap();
        assert!(paths.echo_response(&response, peer));
        let answer = tokio::time::timeout(Duration::from_secs(1), answer).await;
        assert_eq!(
            answer.expect("the answer comes").unwrap(),
            Duration::from_millis(30)
        );
    }

    #[tokio::test]
    async fn a_lagging_receiver_can_read_the_current_state_and_resume() {
        let paths = Paths::new();
        let peer = "192.0.2.1:2152".parse().unwrap();
        let task = tokio::spawn(std::future::pending::<()>());
        paths.supervise(peer, || task.abort_handle()).unwrap();
        let mut events = paths.events();
        let notification =
            Packet::supported_extension_headers_notification(&[ExtensionHeaderType::UDP_PORT]);
        for _ in 0..EVENTS + 2 {
            assert!(paths.notification(&notification, peer));
        }
        assert_eq!(
            events.recv().await,
            Err(broadcast::error::RecvError::Lagged(2))
        );
        assert!(paths.path_state(peer).unwrap().up);
        assert!(matches!(
            events.recv().await.unwrap(),
            PathEvent::SupportedExtensionHeaders { from, .. } if from == peer
        ));
        paths.end();
    }

    #[tokio::test]
    async fn an_echo_response_from_another_peer_answers_nothing() {
        let paths = Paths::new();
        let peer: SocketAddr = "192.0.2.1:2152".parse().unwrap();
        let (sequence, mut answer) = paths.register(peer.ip()).unwrap();
        paths.sent(sequence);
        let response = Packet::echo_response(sequence).encode().unwrap();
        let response = Packet::decode(&response).unwrap();
        let stranger = "192.0.2.9:2152".parse().unwrap();
        assert!(!paths.echo_response(&response, stranger));
        assert!(answer.try_recv().is_err());
        assert!(paths.echo_response(&response, peer));
        assert!(answer.await.is_ok());
    }

    #[tokio::test]
    async fn a_request_whose_exchange_ended_is_no_longer_awaited() {
        let socket = DatagramSocket::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let paths = Paths::new();
        let timers = PathTimers {
            t3_response: Duration::from_millis(10),
            n3_requests: 1,
            ..PathTimers::default()
        };
        paths.set_timers(timers).unwrap();
        // Otherwise the exchange waits 3 s five times
        assert_eq!(paths.timers(), timers);
        let peer = silent.local_addr().unwrap();
        let error = exchange(&socket, &paths, peer, true).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(lock(&paths.state).outstanding.is_empty());
    }

    #[tokio::test]
    async fn the_supervisions_and_requests_end_with_the_endpoint() {
        let paths = Paths::new();
        let peer: SocketAddr = "192.0.2.1:2152".parse().unwrap();
        let task = tokio::spawn(std::future::pending::<()>());
        paths.supervise(peer, || task.abort_handle()).unwrap();
        assert_eq!(lock(&paths.state).supervised.len(), 1);
        let (_, answer) = paths.register(peer.ip()).unwrap();
        paths.end();
        assert!(lock(&paths.state).supervised.is_empty());
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(answer.await.is_err());
        // One that starts while the endpoint shuts down
        let error = paths.register(peer.ip()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        let error = paths.supervise(peer, || panic!("no task")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }
}
