use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

/// Bounded sliding-window rate limiter protecting auth, invitation, and signaling endpoints.
pub struct RateLimiter {
    window: Duration,
    max_requests: usize,
    max_buckets: usize,
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new(max_requests_per_minute: u32) -> Self {
        Self {
            window: Duration::from_secs(60),
            max_requests: max_requests_per_minute.max(1) as usize,
            max_buckets: 10_000,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if the request is allowed under the sliding window quota.
    pub fn check(&self, key: &str) -> bool {
        let now = Instant::now();
        let Ok(mut guard) = self.buckets.lock() else {
            return false;
        };

        if guard.len() >= self.max_buckets && !guard.contains_key(key) {
            let cutoff = now.checked_sub(self.window).unwrap_or(now);
            guard.retain(|_, q| q.back().is_some_and(|t| *t > cutoff));
            if guard.len() >= self.max_buckets {
                return false;
            }
        }

        let cutoff = now.checked_sub(self.window).unwrap_or(now);
        let queue = guard.entry(key.to_owned()).or_default();
        while queue.front().is_some_and(|t| *t <= cutoff) {
            queue.pop_front();
        }
        if queue.len() >= self.max_requests {
            return false;
        }
        queue.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_enforces_quota() {
        let limiter = RateLimiter::new(3);
        assert!(limiter.check("ip1:auth"));
        assert!(limiter.check("ip1:auth"));
        assert!(limiter.check("ip1:auth"));
        assert!(!limiter.check("ip1:auth"));
        assert!(limiter.check("ip2:auth"));
    }
}
