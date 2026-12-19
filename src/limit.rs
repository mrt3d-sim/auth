//! Limit on sign-in attempts and refreshes. Client addresses are no help: behind Docker's proxy all clients have the
//! same one.
//!
//! An attempt counts before the password is checked, so a parallel burst gains nothing; a successful one is given back.
//! A browser that signed in before has its own allowance, so a flood of guesses does not lock out the owner.

use std::{
    hash::{BuildHasher, RandomState},
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::time::Instant;

/// `burst` attempts at once, and then one more after each `every`.
struct Rate {
    burst: u32,
    every: Duration,
}

const ONE_LOGIN: Rate = Rate {
    burst: 5,
    every: Duration::from_secs(60),
};
/// All logins together. Also one session that refreshes: every tab of a browser may do it at the same moment.
const MANY: Rate = Rate {
    burst: 30,
    every: Duration::from_secs(5),
};

/// Requests for a link by mail: each one can send a message to somebody who did not ask.
const ONE_LINK: Rate = Rate {
    burst: 3,
    every: Duration::from_secs(600),
};
const LINKS: Rate = Rate {
    burst: 20,
    every: Duration::from_secs(60),
};

/// Logins share these by a keyed hash: fixed memory, and nobody can aim at the slot of another login.
const SLOTS: usize = 1024;

#[derive(Debug, PartialEq)]
pub enum Taken {
    Yes,
    /// `first`: the last attempt with this allowance was still let through.
    No {
        first: bool,
    },
}

pub struct Limiter {
    slot: RandomState,
    used: Mutex<Used>,
}

struct Used {
    logins: Vec<Allowance>,
    devices: Vec<Allowance>,
    all: Allowance,
    sessions: Vec<Allowance>,
    unknown_refresh: Allowance,
    links: Vec<Allowance>,
    all_links: Allowance,
}

#[derive(Clone, Copy)]
struct Allowance {
    /// The time at which the full burst is available again.
    full: Instant,
    refused: bool,
}

impl Allowance {
    fn has_one(self, rate: &Rate, now: Instant) -> bool {
        self.full.saturating_duration_since(now) <= rate.every * (rate.burst - 1)
    }
    fn take(&mut self, rate: &Rate, now: Instant) {
        self.full = self.full.max(now) + rate.every;
        self.refused = false;
    }
    fn refuse(&mut self) -> Taken {
        let first = !self.refused;
        self.refused = true;
        Taken::No { first }
    }
    fn give_back(&mut self, rate: &Rate) {
        self.full -= rate.every;
    }
}

impl Default for Limiter {
    fn default() -> Self {
        let unused = Allowance {
            full: Instant::now(),
            refused: false,
        };
        Self {
            slot: RandomState::new(),
            used: Mutex::new(Used {
                logins: vec![unused; SLOTS],
                devices: vec![unused; SLOTS],
                all: unused,
                sessions: vec![unused; SLOTS],
                unknown_refresh: unused,
                links: vec![unused; SLOTS],
                all_links: unused,
            }),
        }
    }
}

impl Limiter {
    /// One attempt to sign in. The same for a login that does not exist.
    pub fn take(&self, login: &str, known_device: bool) -> Taken {
        let now = Instant::now();
        let slot = self.slot(login);
        let mut used = self.used();
        if known_device {
            if !used.devices[slot].has_one(&ONE_LOGIN, now) {
                return used.devices[slot].refuse();
            }
            used.devices[slot].take(&ONE_LOGIN, now);
            return Taken::Yes;
        }
        // Both or none, so that guesses at one login do not use up the attempts of all.
        if !used.logins[slot].has_one(&ONE_LOGIN, now) {
            return used.logins[slot].refuse();
        }
        if !used.all.has_one(&MANY, now) {
            return used.all.refuse();
        }
        used.logins[slot].take(&ONE_LOGIN, now);
        used.all.take(&MANY, now);
        Taken::Yes
    }

    /// Only after a `take` with the same arguments that returned `Yes`.
    pub fn give_back(&self, login: &str, known_device: bool) {
        let slot = self.slot(login);
        let mut used = self.used();
        if known_device {
            used.devices[slot].give_back(&ONE_LOGIN);
        } else {
            used.logins[slot].give_back(&ONE_LOGIN);
            used.all.give_back(&MANY);
        }
    }

    /// One refresh. `None`: with a token that belongs to no session; those share one allowance, so a flood of them
    /// does not touch the sessions of real people.
    pub fn take_refresh(&self, session: Option<&str>) -> bool {
        let now = Instant::now();
        let slot = session.map(|session| self.slot(session));
        let mut used = self.used();
        let allowance = match slot {
            Some(slot) => &mut used.sessions[slot],
            None => &mut used.unknown_refresh,
        };
        let allowed = allowance.has_one(&MANY, now);
        if allowed {
            allowance.take(&MANY, now);
        }
        allowed
    }

    /// One request for a link, by the name or address that somebody typed. The same for one that does not exist.
    pub fn take_link(&self, name: &str) -> bool {
        let now = Instant::now();
        let slot = self.slot(name);
        let mut used = self.used();
        let allowed =
            used.links[slot].has_one(&ONE_LINK, now) && used.all_links.has_one(&LINKS, now);
        if allowed {
            used.links[slot].take(&ONE_LINK, now);
            used.all_links.take(&LINKS, now);
        }
        allowed
    }

    /// Public for the tests, whose names must not meet in one slot by chance.
    pub fn slot(&self, login: &str) -> usize {
        self.slot.hash_one(login) as usize % SLOTS
    }

    fn used(&self) -> MutexGuard<'_, Used> {
        self.used.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::advance;

    use super::*;

    fn takes(limiter: &Limiter, login: &str, known_device: bool) -> usize {
        (0..100)
            .filter(|_| limiter.take(login, known_device) == Taken::Yes)
            .count()
    }

    #[tokio::test(start_paused = true)]
    async fn one_login_gets_a_burst_and_then_one_per_minute() {
        let limiter = Limiter::default();
        assert_eq!(takes(&limiter, "a", false), 5);
        advance(Duration::from_secs(59)).await;
        assert_eq!(takes(&limiter, "a", false), 0);
        advance(Duration::from_secs(1)).await;
        assert_eq!(takes(&limiter, "a", false), 1);
        advance(Duration::from_secs(3600)).await;
        assert_eq!(takes(&limiter, "a", false), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn many_logins_share_one_limit_but_a_known_device_gets_through() {
        let limiter = Limiter::default();
        let taken = (0..1000).filter(|i| limiter.take(&i.to_string(), false) == Taken::Yes);
        assert_eq!(taken.count(), 30);
        assert_ne!(limiter.take("owner", false), Taken::Yes);
        assert_eq!(takes(&limiter, "owner", true), 5);
        advance(Duration::from_secs(5)).await;
        assert_eq!(limiter.take("owner", false), Taken::Yes);
    }

    #[tokio::test(start_paused = true)]
    async fn guesses_at_one_login_leave_the_others_alone() {
        let limiter = Limiter::default();
        takes(&limiter, "a", false);
        let mut others = (0..).map(|i| format!("b{i}"));
        let other = others.find(|b| limiter.slot(b) != limiter.slot("a"));
        assert_eq!(limiter.take(&other.unwrap(), false), Taken::Yes);
    }

    #[tokio::test(start_paused = true)]
    async fn a_success_is_free() {
        let limiter = Limiter::default();
        for known_device in [false, true] {
            for _ in 0..100 {
                assert_eq!(limiter.take("a", known_device), Taken::Yes);
                limiter.give_back("a", known_device);
            }
            assert_eq!(takes(&limiter, "a", known_device), 5);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_first_refusal_in_a_row_is_marked() {
        let limiter = Limiter::default();
        takes(&limiter, "b", true);
        for _ in 0..5 {
            limiter.take("a", false);
        }
        assert_eq!(limiter.take("a", false), Taken::No { first: true });
        assert_eq!(limiter.take("a", false), Taken::No { first: false });
        advance(Duration::from_secs(60)).await;
        assert_eq!(limiter.take("a", false), Taken::Yes);
        assert_eq!(limiter.take("a", false), Taken::No { first: true });
    }

    #[tokio::test(start_paused = true)]
    async fn links_are_rare_per_name_and_over_all() {
        let limiter = Limiter::default();
        let count = |name: &str| (0..10).filter(|_| limiter.take_link(name)).count();
        assert_eq!(count("a"), 3);
        let others = (0..100).filter(|i| limiter.take_link(&i.to_string()));
        assert_eq!(others.count(), 17);
        advance(Duration::from_secs(600)).await;
        assert_eq!(count("a"), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn unknown_refresh_tokens_do_not_slow_a_session() {
        let limiter = Limiter::default();
        let count = |session| (0..100).filter(|_| limiter.take_refresh(session)).count();
        assert_eq!(count(None), 30);
        assert_eq!(count(Some("a")), 30);
        advance(Duration::from_secs(5)).await;
        assert!(limiter.take_refresh(None) && limiter.take_refresh(Some("a")));
    }
}
