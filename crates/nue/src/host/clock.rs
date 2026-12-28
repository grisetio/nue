use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub trait Clock: Send + Sync {
    fn now(&self) -> Duration;
    fn unix_ms(&self) -> u64;
    fn sleep(&self, duration: Duration);
}

pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }

    fn unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
            .unwrap_or(0)
    }

    fn sleep(&self, duration: Duration) {
        thread::sleep(duration);
    }
}

pub fn wait_for<C: Clock + ?Sized, T>(
    clock: &C,
    patience: Duration,
    interval: Duration,
    mut probe: impl FnMut() -> Option<T>,
) -> Option<T> {
    let deadline = clock.now() + patience;
    loop {
        if let Some(found) = probe() {
            return Some(found);
        }
        let left = deadline.saturating_sub(clock.now());
        if left.is_zero() {
            return None;
        }
        clock.sleep(interval.min(left));
    }
}

#[cfg(test)]
pub mod fixtures {
    use super::Clock;
    use std::sync::Mutex;
    use std::time::Duration;

    const START_UNIX_MS: u64 = 1_800_000_000_000;

    #[derive(Default)]
    pub struct FakeClock {
        elapsed: Mutex<Duration>,
    }

    impl Clock for FakeClock {
        fn now(&self) -> Duration {
            *self.elapsed.lock().expect("clock")
        }

        fn unix_ms(&self) -> u64 {
            START_UNIX_MS + u64::try_from(self.now().as_millis()).expect("milliseconds")
        }

        fn sleep(&self, duration: Duration) {
            *self.elapsed.lock().expect("clock") += duration;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::FakeClock;
    use super::{Clock, SystemClock, wait_for};
    use std::time::Duration;

    #[test]
    fn waiting_stops_at_the_deadline_after_a_last_probe() {
        let clock = FakeClock::default();
        let mut probes = 0;
        let found: Option<()> = wait_for(
            &clock,
            Duration::from_millis(25),
            Duration::from_millis(10),
            || {
                probes += 1;
                None
            },
        );
        assert_eq!(found, None);
        assert_eq!(probes, 4);
        assert_eq!(clock.now(), Duration::from_millis(25));
    }

    #[test]
    fn waiting_returns_the_first_find() {
        let clock = FakeClock::default();
        let started = clock.unix_ms();
        let found = wait_for(
            &clock,
            Duration::from_secs(9),
            Duration::from_secs(1),
            || (clock.now() >= Duration::from_secs(3)).then(|| clock.unix_ms()),
        );
        assert_eq!(found, Some(started + 3000));
    }

    #[test]
    fn the_system_clock_advances() {
        let clock = SystemClock::new();
        let before = clock.now();
        clock.sleep(Duration::from_millis(1));
        assert!(clock.now() > before);
        assert!(clock.unix_ms() > 1_700_000_000_000);
    }
}
