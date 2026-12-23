//! How often one server may ask for something.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// A bucket of `burst` requests for each key, refilled at `per_second`. Kept
/// in memory: a restart fills every bucket.
pub struct Limiter {
    burst: f64,
    per_second: f64,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl Limiter {
    pub fn new(burst: u32, per_second: f64) -> Self {
        Self {
            burst: burst.into(),
            per_second,
            buckets: Mutex::default(),
        }
    }

    /// Counts a request of `key`'s, or says after how many seconds to ask
    /// again.
    pub fn take(&self, key: &str, now: Instant) -> Result<(), u64> {
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let (left, seen) = buckets.get(key).copied().unwrap_or((self.burst, now));
        let refill = now.saturating_duration_since(seen).as_secs_f64() * self.per_second;
        let left = (left + refill).min(self.burst);
        let (left, answer) = if left >= 1.0 {
            (left - 1.0, Ok(()))
        } else {
            let wait = ((1.0 - left) / self.per_second).ceil();
            (left, Err((wait as u64).max(1)))
        };
        buckets.insert(key.to_owned(), (left, now));
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_bucket_empties_and_fills_again() {
        let limiter = Limiter::new(2, 0.5);
        let start = Instant::now();
        assert_eq!(limiter.take("a", start), Ok(()));
        assert_eq!(limiter.take("a", start), Ok(()));
        assert_eq!(limiter.take("a", start), Err(2));
        // Another server's requests are its own.
        assert_eq!(limiter.take("b", start), Ok(()));
        let later = start + Duration::from_secs(2);
        assert_eq!(limiter.take("a", later), Ok(()));
        assert_eq!(limiter.take("a", later), Err(2));
        // It never holds more than a burst.
        let much_later = start + Duration::from_secs(3600);
        assert_eq!(limiter.take("a", much_later), Ok(()));
        assert_eq!(limiter.take("a", much_later), Ok(()));
        assert!(limiter.take("a", much_later).is_err());
    }
}
