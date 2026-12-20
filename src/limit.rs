//! Limits on sign-in attempts, refreshes, links and the steps of a sign-in with Google. Some allowances are shared by
//! everybody, some belong to a name, a session or a client address. The one of the client is asked first, so that one
//! client cannot use up what everybody shares. Where a proxy or Docker hides the addresses, all browsers are one client.
//!
//! An attempt counts before the password is checked, so a parallel burst gains nothing; a successful one is given back.
//! A browser that signed in before has its own allowance, so a flood of guesses does not lock out the owner.

use std::{
    hash::{BuildHasher, Hash, RandomState},
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::time::Instant;

use crate::client::Client;

/// `burst` attempts at once, and then one more after each `every`.
struct Rate {
    burst: u32,
    every: Duration,
}

const fn rate(burst: u32, seconds: u64) -> Rate {
    let every = Duration::from_secs(seconds);
    Rate { burst, every }
}

const ONE_LOGIN: Rate = rate(5, 60);
/// All logins together. Also one session that refreshes: every tab of a browser may do it at the same moment.
const MANY: Rate = rate(30, 5);

/// Requests for a link by mail: each one can send a message to somebody who did not ask.
const ONE_LINK: Rate = rate(3, 600);
const LINKS: Rate = rate(20, 60);

/// Everybody who leaves for Google. `google::MANY_FLOWS` counts on it.
const TO_GOOGLE: Rate = rate(60, 1);

/// What one client address has an allowance for.
#[derive(Clone, Copy, Debug, Hash)]
pub enum Step {
    SignIn,
    Forgot,
    /// To open or to use the page of a link that works once.
    Link,
    ToGoogle,
    FromGoogle,
}

impl Step {
    const fn rate(self) -> Rate {
        match self {
            Self::SignIn => rate(15, 10),
            Self::Forgot => rate(10, 120),
            Self::Link => rate(30, 5),
            Self::ToGoogle | Self::FromGoogle => rate(20, 10),
        }
    }
}

/// Logins share these by a keyed hash: fixed memory, and nobody can aim at the slot of another login.
const SLOTS: usize = 1024;

#[derive(Debug, PartialEq)]
pub enum Taken {
    Yes,
    No {
        /// The last attempt with this allowance was still let through.
        first: bool,
        /// Until there is one again.
        wait: Duration,
    },
}

pub struct Limiter {
    slot: RandomState,
    used: Mutex<Used>,
}

struct Used {
    clients: Vec<Allowance>,
    logins: Vec<Allowance>,
    devices: Vec<Allowance>,
    all: Allowance,
    sessions: Vec<Allowance>,
    unknown_refresh: Allowance,
    links: Vec<Allowance>,
    all_links: Allowance,
    to_google: Allowance,
}

#[derive(Clone, Copy)]
struct Allowance {
    /// The time at which the full burst is available again.
    full: Instant,
    refused: bool,
}

impl Allowance {
    fn wait(self, rate: &Rate, now: Instant) -> Duration {
        let until_full = self.full.saturating_duration_since(now);
        until_full.saturating_sub(rate.every * (rate.burst - 1))
    }
    fn give_back(&mut self, rate: &Rate) {
        self.full -= rate.every;
    }
}

/// One of each or none at all: what one of them refuses does not use up the others.
fn take_all(all: &mut [(&mut Allowance, &Rate)]) -> Taken {
    let now = Instant::now();
    for (allowance, rate) in all.iter_mut() {
        let wait = allowance.wait(rate, now);
        if !wait.is_zero() {
            let first = !allowance.refused;
            allowance.refused = true;
            return Taken::No { first, wait };
        }
    }
    for (allowance, rate) in all {
        allowance.full = allowance.full.max(now) + rate.every;
        allowance.refused = false;
    }
    Taken::Yes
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
                clients: vec![unused; SLOTS],
                logins: vec![unused; SLOTS],
                devices: vec![unused; SLOTS],
                all: unused,
                sessions: vec![unused; SLOTS],
                unknown_refresh: unused,
                links: vec![unused; SLOTS],
                all_links: unused,
                to_google: unused,
            }),
        }
    }
}

impl Limiter {
    /// One attempt to sign in. The same for a login that does not exist. `client`: not for somebody who is signed in.
    pub fn take(&self, login: &str, known_device: bool, client: Option<Client>) -> Taken {
        let slot = self.slot(login);
        let mut used = self.used();
        let used = &mut *used;
        if known_device {
            return take_all(&mut [(&mut used.devices[slot], &ONE_LOGIN)]);
        }
        let mut all = Vec::with_capacity(3);
        if let Some(client) = client {
            let slot = self.slot((Step::SignIn, client));
            all.push((&mut used.clients[slot], &const { Step::SignIn.rate() }));
        }
        all.push((&mut used.logins[slot], &ONE_LOGIN));
        all.push((&mut used.all, &MANY));
        take_all(&mut all)
    }

    /// Only after a `take` with the same arguments that returned `Yes`.
    pub fn give_back(&self, login: &str, known_device: bool, client: Option<Client>) {
        let slot = self.slot(login);
        let mut used = self.used();
        if known_device {
            used.devices[slot].give_back(&ONE_LOGIN);
            return;
        }
        if let Some(client) = client {
            let slot = self.slot((Step::SignIn, client));
            used.clients[slot].give_back(&Step::SignIn.rate());
        }
        used.logins[slot].give_back(&ONE_LOGIN);
        used.all.give_back(&MANY);
    }

    /// One refresh. `None`: with a token that belongs to no session; those share one allowance, so a flood of them
    /// does not touch the sessions of real people.
    pub fn take_refresh(&self, session: Option<&str>) -> bool {
        let slot = session.map(|session| self.slot(session));
        let mut used = self.used();
        let allowance = match slot {
            Some(slot) => &mut used.sessions[slot],
            None => &mut used.unknown_refresh,
        };
        take_all(&mut [(allowance, &MANY)]) == Taken::Yes
    }

    /// One request for a link, by the name or address that somebody typed, or by the id of the account that asks to change
    /// its address. The same for one that does not exist.
    pub fn take_link(&self, name: &str, client: Client) -> Taken {
        let (slot, client) = (self.slot(name), self.slot((Step::Forgot, client)));
        let mut used = self.used();
        let used = &mut *used;
        take_all(&mut [
            (&mut used.clients[client], &Step::Forgot.rate()),
            (&mut used.links[slot], &ONE_LINK),
            (&mut used.all_links, &LINKS),
        ])
    }

    /// One of the steps that need no name.
    pub fn take_step(&self, step: Step, client: Client) -> Taken {
        let slot = self.slot((step, client));
        let mut used = self.used();
        let used = &mut *used;
        let own = (&mut used.clients[slot], &step.rate());
        match step {
            Step::ToGoogle => take_all(&mut [own, (&mut used.to_google, &TO_GOOGLE)]),
            _ => take_all(&mut [own]),
        }
    }

    /// Public for the tests, whose names must not meet in one slot by chance.
    pub fn slot(&self, key: impl Hash) -> usize {
        self.slot.hash_one(key) as usize % SLOTS
    }

    fn used(&self) -> MutexGuard<'_, Used> {
        self.used.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashSet,
        net::{IpAddr, Ipv4Addr},
    };

    use tokio::time::advance;

    use super::*;

    fn takes(limiter: &Limiter, login: &str, known_device: bool) -> usize {
        (0..100)
            .filter(|_| limiter.take(login, known_device, None) == Taken::Yes)
            .count()
    }

    /// Client addresses that do not meet in a slot.
    fn others(limiter: &Limiter, step: Step) -> impl Iterator<Item = Client> {
        let mut slots = HashSet::new();
        let all = (0..).map(|i| Client::from(IpAddr::from(Ipv4Addr::from_bits(i))));
        all.filter(move |client| slots.insert(limiter.slot((step, *client))))
    }

    #[tokio::test(start_paused = true)]
    async fn one_client_leaves_enough_for_the_others() {
        for (step, own, shared) in [
            (Step::SignIn, 15, 30),
            (Step::Forgot, 10, 20),
            (Step::Link, 30, usize::MAX),
            (Step::ToGoogle, 20, 60),
            (Step::FromGoogle, 20, usize::MAX),
        ] {
            let limiter = Limiter::default();
            let mut names = (0..).map(|i: u32| i.to_string());
            let mut count = |client| {
                let take = |_: &u32| {
                    let name = &names.next().unwrap();
                    let taken = match step {
                        Step::SignIn => limiter.take(name, false, Some(client)),
                        Step::Forgot => limiter.take_link(name, client),
                        _ => limiter.take_step(step, client),
                    };
                    taken == Taken::Yes
                };
                (0..200).filter(take).count()
            };
            let mut clients = others(&limiter, step);
            assert_eq!(count(clients.next().unwrap()), own);
            let others: usize = clients.take(5).map(&mut count).sum();
            assert_eq!(others, (5 * own).min(shared - own));
        }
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
        let taken = (0..1000).filter(|i| limiter.take(&i.to_string(), false, None) == Taken::Yes);
        assert_eq!(taken.count(), 30);
        assert_ne!(limiter.take("owner", false, None), Taken::Yes);
        assert_eq!(takes(&limiter, "owner", true), 5);
        advance(Duration::from_secs(5)).await;
        assert_eq!(limiter.take("owner", false, None), Taken::Yes);
    }

    #[tokio::test(start_paused = true)]
    async fn guesses_at_one_login_leave_the_others_alone() {
        let limiter = Limiter::default();
        takes(&limiter, "a", false);
        let mut others = (0..).map(|i| format!("b{i}"));
        let other = others.find(|b| limiter.slot(b) != limiter.slot("a"));
        assert_eq!(limiter.take(&other.unwrap(), false, None), Taken::Yes);
    }

    #[tokio::test(start_paused = true)]
    async fn a_success_is_free() {
        let limiter = Limiter::default();
        for known_device in [false, true] {
            for _ in 0..100 {
                assert_eq!(limiter.take("a", known_device, None), Taken::Yes);
                limiter.give_back("a", known_device, None);
            }
            assert_eq!(takes(&limiter, "a", known_device), 5);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_first_refusal_in_a_row_is_marked() {
        let limiter = Limiter::default();
        takes(&limiter, "b", true);
        for _ in 0..5 {
            limiter.take("a", false, None);
        }
        let no = |first, wait| Taken::No {
            first,
            wait: Duration::from_secs(wait),
        };
        assert_eq!(limiter.take("a", false, None), no(true, 60));
        advance(Duration::from_secs(59)).await;
        assert_eq!(limiter.take("a", false, None), no(false, 1));
        advance(Duration::from_secs(1)).await;
        assert_eq!(limiter.take("a", false, None), Taken::Yes);
        assert_eq!(limiter.take("a", false, None), no(true, 60));
    }

    #[tokio::test(start_paused = true)]
    async fn links_are_rare_per_name_and_over_all() {
        let limiter = Limiter::default();
        // Each from an address of its own, so that only the other two count.
        let mut addresses = others(&limiter, Step::Forgot);
        let mut take = |name: &str| limiter.take_link(name, addresses.next().unwrap());
        let mut count = |name: &str| (0..10).filter(|_| take(name) == Taken::Yes).count();
        assert_eq!(count("a"), 3);
        let all: usize = (0..100).map(|i| count(&format!("b{i}"))).sum();
        assert_eq!(all, 17);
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
