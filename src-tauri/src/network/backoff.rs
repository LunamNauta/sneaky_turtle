//! @file backoff.rs
//! @brief Exponential back-off used for every "try again later" in the network layer.

use std::time::Duration;

/// @brief How long to wait after the `fails`-th consecutive failure.
///
/// `fails = 1` waits `base`, every further failure doubles the wait, and the result never
/// exceeds `cap`. `fails = 0` (no failure yet) waits nothing.
pub fn delay(fails: u32, base: Duration, cap: Duration) -> Duration {
  if fails == 0 {
    return Duration::ZERO;
  }
  // 2^20 already exceeds any sensible cap; clamping the shift avoids overflow.
  let factor = 1u32 << (fails - 1).min(20);
  base.saturating_mul(factor).min(cap)
}

#[cfg(test)]
mod tests {
  use super::*;

  const BASE: Duration = Duration::from_secs(5);
  const CAP: Duration = Duration::from_secs(300);

  #[test]
  fn no_failures_means_no_wait() {
    assert_eq!(delay(0, BASE, CAP), Duration::ZERO);
  }

  #[test]
  fn doubles_until_the_cap() {
    let waits: Vec<u64> = (1..=8).map(|n| delay(n, BASE, CAP).as_secs()).collect();
    assert_eq!(waits, vec![5, 10, 20, 40, 80, 160, 300, 300]);
  }

  #[test]
  fn huge_failure_counts_do_not_overflow() {
    assert_eq!(delay(u32::MAX, BASE, CAP), CAP);
  }
}
