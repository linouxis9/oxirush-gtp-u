//! The events for the receiver of `DataPath::events`.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use tokio::sync::mpsc as channel;

use crate::forwarding::Event;
use crate::path::lock;

// The events that wait, of all sessions and of one.
const EVENTS: usize = 4096;
const OF_A_SESSION: usize = 128;

// `None` before the first call of `DataPath::events`.
pub(super) type Events = Mutex<Option<Queue>>;

// Whether the program takes the event.
pub(super) fn tell(events: &Events, event: Event) -> bool {
    (lock(events).as_mut()).is_some_and(|queue| queue.push(event))
}

pub(super) struct Queue {
    events: channel::Sender<Event>,
    // The sessions of the events that wait, in their order, and how many each has.
    waiting: VecDeque<u64>,
    counts: HashMap<u64, usize>,
}

impl Queue {
    pub(super) fn new() -> (Self, channel::Receiver<Event>) {
        let (events, receiver) = channel::channel(EVENTS);
        let queue = Self {
            events,
            waiting: VecDeque::new(),
            counts: HashMap::new(),
        };
        (queue, receiver)
    }

    // Whether there is a place for the event. A session with many of them leaves the
    // places of the others.
    fn push(&mut self, event: Event) -> bool {
        let waiting = self.events.max_capacity() - self.events.capacity();
        while self.waiting.len() > waiting {
            if let Some(session) = self.waiting.pop_front()
                && let Some(count) = self.counts.get_mut(&session)
            {
                *count -= 1;
                if *count == 0 {
                    self.counts.remove(&session);
                }
            }
        }
        let session = match &event {
            Event::Packet(packet) => packet.session(),
            Event::ErrorIndication { session, .. } => *session,
        };
        let count = self.counts.get(&session).copied().unwrap_or_default();
        if count == OF_A_SESSION || self.events.try_send(event).is_err() {
            return false;
        }
        self.counts.insert(session, count + 1);
        self.waiting.push_back(session);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RemoteTunnel;

    fn event(session: u64) -> Event {
        let remote = RemoteTunnel::new("192.0.2.9:2152".parse().unwrap(), 1);
        Event::ErrorIndication { session, remote }
    }

    #[test]
    fn a_session_has_its_part_of_the_places() {
        let (mut queue, mut receiver) = Queue::new();
        let mut told = |session| (0..200).filter(|_| queue.push(event(session))).count();
        assert_eq!((told(1), told(2)), (128, 128));
        // Each event that the program takes frees a place of its session.
        for _ in 0..3 {
            receiver.try_recv().unwrap();
        }
        assert_eq!((told(1), told(2)), (3, 0));
        for session in 3..=40 {
            told(session);
        }
        // All places are taken: 128 for each of 32 sessions.
        assert_eq!(told(41), 0);
        while receiver.try_recv().is_ok() {}
        assert_eq!((told(1), told(41)), (128, 128));
        assert_eq!(queue.waiting.len(), 256);
        assert_eq!(queue.counts.len(), 2);
        drop(receiver);
        assert!(!queue.push(event(5)));
    }
}
