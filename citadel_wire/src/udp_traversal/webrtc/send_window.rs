//! How much of the unreliable channel's data may be on its way at once.
//!
//! str0m counts what is queued and what is in flight as one amount, so the queue cannot be seen
//! directly. It shows in the time a datagram takes to be accounted for, which is the round trip
//! plus the wait: this window grows while that stays near the shortest seen, and shrinks when it
//! does not. Whoever sends then learns at once that the link is full, and decides what to leave
//! out, rather than finding out seconds later that everything is late.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::limits::MAX_BUFFERED_UNRELIABLE;

/// Always allowed: three full datagrams, so a loss can be noticed without a timer.
const LEAST: usize = 4 * 1024;
/// A wait this long adds nothing a listener hears.
const SHORT_WAIT: Duration = Duration::from_millis(25);
/// A wait past this is one the sender should be told of.
const LONG_WAIT: Duration = Duration::from_millis(60);
/// How long the shortest time seen is believed: a route can change.
const BASE_LIFE: Duration = Duration::from_secs(10);

pub(super) struct SendWindow {
    limit: usize,
    /// No wait has been seen yet, so the window may still double each round trip.
    opening: bool,
    total: u64,
    /// When the channel took each datagram, and the total sent once it had.
    sent: VecDeque<(Instant, u64)>,
    base: Shortest,
    shrunk: Option<Instant>,
}

/// The shortest time of this period and of the one before it.
#[derive(Default)]
struct Shortest {
    since: Option<Instant>,
    this: Option<Duration>,
    last: Option<Duration>,
}

impl Shortest {
    fn saw(&mut self, now: Instant, took: Duration) -> Duration {
        if *self.since.get_or_insert(now) + BASE_LIFE < now {
            (self.since, self.last, self.this) = (Some(now), self.this, None);
        }
        let this = self.this.map_or(took, |this| this.min(took));
        self.this = Some(this);
        self.last.map_or(this, |last| last.min(this))
    }
}

impl Default for SendWindow {
    fn default() -> Self {
        Self {
            limit: 4 * LEAST,
            opening: true,
            total: 0,
            sent: VecDeque::new(),
            base: Shortest::default(),
            shrunk: None,
        }
    }
}

impl SendWindow {
    /// Whether another datagram may follow the `buffered` bytes the channel still accounts for.
    pub(super) fn has_room(&self, buffered: usize) -> bool {
        buffered < self.limit
    }

    pub(super) fn sent(&mut self, now: Instant, len: usize) {
        self.total += len as u64;
        self.sent.push_back((now, self.total));
    }

    /// The channel now accounts for `buffered` bytes: the rest arrived, or was given up on.
    pub(super) fn released(&mut self, now: Instant, buffered: usize) {
        let done = self.total.saturating_sub(buffered as u64);
        let mut released = 0;
        let mut took = None;
        while let Some((at, total)) = self.sent.front().copied() {
            if total > done {
                break;
            }
            let next = self.sent.get(1).map_or(self.total, |(_, next)| *next);
            released += (next - total) as usize;
            took = Some(now.saturating_duration_since(at));
            self.sent.pop_front();
        }
        if let Some(took) = took {
            let full = buffered + released >= self.limit;
            self.learn(now, took, released, full);
        }
    }

    fn learn(&mut self, now: Instant, took: Duration, released: usize, full: bool) {
        let base = self.base.saw(now, took);
        let wait = took - base;
        if wait > LONG_WAIT {
            self.opening = false;
            // Once a round trip: what was sent before the last change still says nothing of it.
            if self.shrunk.is_none_or(|at| now >= at + took) {
                self.shrunk = Some(now);
                self.limit = (self.limit * 3 / 4).max(LEAST);
            }
        } else if wait < SHORT_WAIT && full {
            let grown = match self.opening {
                true => released,
                false => (released * LEAST / self.limit).max(1),
            };
            self.limit = (self.limit + grown).min(MAX_BUFFERED_UNRELIABLE);
        }
    }
}

#[cfg(test)]
#[path = "send_window_tests.rs"]
mod tests;
