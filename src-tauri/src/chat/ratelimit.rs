//! @file ratelimit.rs
//! @brief Sliding-window rate limiting for requests from peers we do not know yet.
//!
//! A contact request is the only thing a stranger can make us store, so it is the one
//! place where a hostile peer could fill the database or spam the UI. Two independent
//! limits apply, and a request must fit under both:
//!
//!  - per peer : one identity cannot hammer us (a legitimate sender re-sends its request
//!               whenever it reconnects, so this is generous but not unlimited),
//!  - global   : many throw-away identities together cannot flood us either.
//!
//! The limiter lives in memory only. A restart resets it, which is fine: the point is to
//! bound the rate, not to remember offenders.

use std::{
  collections::{ HashMap, VecDeque },
  sync::{ Mutex, MutexGuard },
  time::{ Duration, Instant },
};

/// @brief "At most `max` events per `window`."
#[derive(Clone, Copy, Debug)]
pub struct Quota {
  pub max: usize,
  pub window: Duration,
}

/// Timestamps of recent events, oldest first.
type Hits = VecDeque<Instant>;

/// Drops events that have left the window.
fn prune(hits: &mut Hits, now: Instant, window: Duration) {
  while let Some(&oldest) = hits.front() {
    if now.saturating_duration_since(oldest) >= window {
      hits.pop_front();
    } else {
      break;
    }
  }
}

/// @brief How long until `hits` has room again, or `None` if it already has.
fn wait_time(hits: &Hits, quota: Quota, now: Instant) -> Option<Duration> {
  if hits.len() < quota.max {
    return None;
  }
  // The slot that frees up first belongs to the oldest event still in the window.
  let oldest = *hits.front()?;
  Some(quota.window.saturating_sub(now.saturating_duration_since(oldest)))
}

#[derive(Default)]
struct Inner {
  per_peer: HashMap<String, Hits>,
  global: Hits,
}

/// @brief Keyed sliding-window limiter with an additional global budget.
pub struct RateLimiter {
  per_peer: Quota,
  global: Quota,
  inner: Mutex<Inner>,
}

impl RateLimiter {
  pub fn new(per_peer: Quota, global: Quota) -> Self {
    Self { per_peer, global, inner: Mutex::new(Inner::default()) }
  }

  fn lock(&self) -> MutexGuard<'_, Inner> {
    // The data is only counters; a panic elsewhere must not disable rate limiting.
    self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  /// @brief Records an event for `key` if both budgets allow it.
  /// @return `Err(wait)` with the time until a retry could succeed. A refused call is
  ///         NOT recorded, so hammering does not extend the wait.
  pub fn check(&self, key: &str) -> Result<(), Duration> {
    self.check_at(Instant::now(), key)
  }

  /// @brief `check` with an explicit clock (used by the tests).
  pub fn check_at(&self, now: Instant, key: &str) -> Result<(), Duration> {
    let mut inner = self.lock();
    let Inner { per_peer, global } = &mut *inner;

    prune(global, now, self.global.window);
    // Entries of peers that went quiet would otherwise pile up forever.
    per_peer.retain(|_, hits| {
      prune(hits, now, self.per_peer.window);
      !hits.is_empty()
    });

    let peer_hits = per_peer.entry(key.to_string()).or_default();
    let wait = [wait_time(peer_hits, self.per_peer, now), wait_time(global, self.global, now)]
      .into_iter()
      .flatten()
      .max();
    if let Some(wait) = wait {
      if peer_hits.is_empty() {
        per_peer.remove(key); // do not keep an entry for a peer that was never admitted
      }
      return Err(wait);
    }

    peer_hits.push_back(now);
    global.push_back(now);
    Ok(())
  }
}

/// @brief All limiters of one logged-in account.
pub struct Limits {
  /// Contact requests from people who are not (yet) in our contact list.
  pub contact_requests: RateLimiter,
}

/// Contact requests accepted from one stranger.
const REQUESTS_PER_PEER: Quota = Quota { max: 6, window: Duration::from_secs(10 * 60) };
/// Contact requests accepted from all strangers together.
const REQUESTS_GLOBAL: Quota = Quota { max: 30, window: Duration::from_secs(60 * 60) };

impl Default for Limits {
  fn default() -> Self {
    Self { contact_requests: RateLimiter::new(REQUESTS_PER_PEER, REQUESTS_GLOBAL) }
  }
}

/// @brief Human readable wait ("3 minutes") for the message shown to the sender.
pub fn describe_wait(wait: Duration) -> String {
  let minutes = (wait.as_secs() + 59) / 60;
  match minutes {
    0 | 1 => "a minute".to_string(),
    n => format!("{n} minutes"),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn limiter(per_peer: usize, global: usize) -> RateLimiter {
    RateLimiter::new(
      Quota { max: per_peer, window: Duration::from_secs(60) },
      Quota { max: global, window: Duration::from_secs(600) },
    )
  }

  #[test]
  fn per_peer_limit_applies_to_that_peer_only() {
    let rl = limiter(2, 100);
    let t0 = Instant::now();
    assert!(rl.check_at(t0, "a").is_ok());
    assert!(rl.check_at(t0, "a").is_ok());
    assert!(rl.check_at(t0, "a").is_err());
    assert!(rl.check_at(t0, "b").is_ok());
  }

  #[test]
  fn window_slides_and_reports_the_wait() {
    let rl = limiter(1, 100);
    let t0 = Instant::now();
    assert!(rl.check_at(t0, "a").is_ok());
    let wait = rl.check_at(t0 + Duration::from_secs(20), "a").unwrap_err();
    assert_eq!(wait, Duration::from_secs(40));
    assert!(rl.check_at(t0 + Duration::from_secs(60), "a").is_ok());
  }

  #[test]
  fn global_limit_stops_many_identities() {
    let rl = limiter(5, 3);
    let t0 = Instant::now();
    for key in ["a", "b", "c"] {
      assert!(rl.check_at(t0, key).is_ok());
    }
    assert!(rl.check_at(t0, "d").is_err());
    assert!(rl.check_at(t0 + Duration::from_secs(601), "d").is_ok());
  }

  #[test]
  fn refused_requests_are_not_counted() {
    let rl = limiter(1, 100);
    let t0 = Instant::now();
    assert!(rl.check_at(t0, "a").is_ok());
    for i in 1..50 {
      assert!(rl.check_at(t0 + Duration::from_secs(i), "a").is_err());
    }
    // Had the refusals been counted, the window would still be full here.
    assert!(rl.check_at(t0 + Duration::from_secs(60), "a").is_ok());
  }

  #[test]
  fn wait_text_rounds_up() {
    assert_eq!(describe_wait(Duration::from_secs(5)), "a minute");
    assert_eq!(describe_wait(Duration::from_secs(61)), "2 minutes");
  }
}
