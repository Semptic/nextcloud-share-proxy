//! Server-side unlock sessions: the visitor's cookie holds a random id, never the password.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_SESSIONS: usize = 2000;
/// One client address may hold only this many live sessions, so it cannot use up MAX_SESSIONS alone.
const MAX_PER_IP: usize = 20;
/// Longest session lifetime accepted from the configuration.
pub const MAX_TTL: Duration = Duration::from_secs(30 * 24 * 3600);

struct Session {
    token: String,
    password: String,
    ip: String,
    expires: Instant,
    seq: u64,
}

struct Store {
    map: HashMap<String, Session>,
    next_seq: u64,
}

pub struct Sessions {
    ttl: Duration,
    store: Mutex<Store>,
}

impl Sessions {
    /// `ttl` is capped at MAX_TTL.
    pub fn new(ttl: Duration) -> Self {
        Sessions {
            ttl: ttl.min(MAX_TTL),
            store: Mutex::new(Store {
                map: HashMap::new(),
                next_seq: 0,
            }),
        }
    }

    /// A new session for `ip`. When `ip` already holds `MAX_PER_IP` sessions, its oldest one is evicted so NAT/repeat
    /// unlocks keep working while memory per address stays bounded. When `MAX_SESSIONS` is full, the globally oldest
    /// session is evicted so new unlocks are not blocked across all shares.
    pub fn create(&self, token: &str, password: &str, ip: &str) -> Option<String> {
        let id = random_id()?;
        let mut store = self.store.lock().ok()?;
        let now = Instant::now();
        store.map.retain(|_, s| s.expires > now);
        while store.map.values().filter(|s| s.ip == ip).count() >= MAX_PER_IP {
            let oldest = store
                .map
                .iter()
                .filter(|(_, s)| s.ip == ip)
                .min_by_key(|(_, s)| (s.expires, s.seq))
                .map(|(k, _)| k.clone())?;
            store.map.remove(&oldest);
        }
        while store.map.len() >= MAX_SESSIONS {
            let oldest = store
                .map
                .iter()
                .min_by_key(|(_, s)| (s.expires, s.seq))
                .map(|(k, _)| k.clone())?;
            store.map.remove(&oldest);
        }
        let seq = store.next_seq;
        store.next_seq = store.next_seq.wrapping_add(1);
        store.map.insert(
            id.clone(),
            Session {
                token: token.to_string(),
                password: password.to_string(),
                ip: ip.to_string(),
                expires: now + self.ttl,
                seq,
            },
        );
        Some(id)
    }

    /// The password for this id, only if the session belongs to the same share token and has not expired.
    pub fn password(&self, id: &str, token: &str) -> Option<String> {
        let store = self.store.lock().ok()?;
        let s = store.map.get(id)?;
        (s.token == token && s.expires > Instant::now()).then(|| s.password.clone())
    }

    pub fn ttl_secs(&self) -> u64 {
        self.ttl.as_secs()
    }
}

fn random_id() -> Option<String> {
    static URANDOM: OnceLock<File> = OnceLock::new();
    let mut file = match URANDOM.get() {
        Some(f) => f,
        None => {
            let f = File::open("/dev/urandom").ok()?;
            URANDOM.get_or_init(|| f)
        }
    };
    let mut buf = [0u8; 32];
    file.read_exact(&mut buf).ok()?;
    Some(buf.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_is_bound_to_token_and_expires() {
        let s = Sessions::new(Duration::from_secs(60));
        let id = s.create("tokenA", "pw", "ip").unwrap();
        assert_eq!(id.len(), 64);
        assert_eq!(s.password(&id, "tokenA").as_deref(), Some("pw"));
        assert!(s.password(&id, "tokenB").is_none());
        assert!(s.password("nope", "tokenA").is_none());
        let short = Sessions::new(Duration::from_millis(0));
        let id = short.create("tokenA", "pw", "ip").unwrap();
        assert!(short.password(&id, "tokenA").is_none());
    }

    #[test]
    fn one_address_evicts_oldest_and_cannot_take_all_sessions() {
        let s = Sessions::new(Duration::from_secs(60));
        let mut ids = Vec::new();
        for _ in 0..MAX_PER_IP + 3 {
            ids.push(s.create("tokenA", "pw", "1.2.3.4").unwrap());
        }
        // the earliest 3 sessions were evicted; the newest MAX_PER_IP stay live
        for id in &ids[..3] {
            assert!(s.password(id, "tokenA").is_none());
        }
        for id in &ids[3..] {
            assert_eq!(s.password(id, "tokenA").as_deref(), Some("pw"));
        }
        assert_eq!(s.store.lock().unwrap().map.len(), MAX_PER_IP);
        assert!(s.create("tokenA", "pw", "5.6.7.8").is_some());
    }

    #[test]
    fn huge_ttl_is_capped_instead_of_overflowing() {
        let s = Sessions::new(Duration::from_secs(u64::MAX));
        assert_eq!(s.ttl_secs(), MAX_TTL.as_secs());
        assert!(s.create("tokenA", "pw", "ip").is_some());
    }

    #[test]
    fn full_store_evicts_globally_oldest_session() {
        let s = Sessions::new(Duration::from_secs(60));
        let extra = 5;
        let mut ids = Vec::with_capacity(MAX_SESSIONS + extra);
        for i in 0..MAX_SESSIONS + extra {
            let bucket = format!("client-{i}");
            ids.push(s.create("tokenA", "pw", &bucket).unwrap());
        }
        for id in &ids[..extra] {
            assert!(s.password(id, "tokenA").is_none());
        }
        for id in &ids[extra..] {
            assert_eq!(s.password(id, "tokenA").as_deref(), Some("pw"));
        }
        assert_eq!(s.store.lock().unwrap().map.len(), MAX_SESSIONS);
    }
}
