//! Server-side unlock sessions: the visitor's cookie holds a random id, never the password.

use std::collections::HashMap;
use std::io::Read;
use std::sync::Mutex;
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
}

pub struct Sessions {
    ttl: Duration,
    map: Mutex<HashMap<String, Session>>,
}

impl Sessions {
    /// `ttl` is capped at MAX_TTL.
    pub fn new(ttl: Duration) -> Self {
        Sessions {
            ttl: ttl.min(MAX_TTL),
            map: Mutex::new(HashMap::new()),
        }
    }

    /// A new session for `ip`, or None when the total or this address's limit is reached.
    pub fn create(&self, token: &str, password: &str, ip: &str) -> Option<String> {
        let id = random_id()?;
        let mut m = self.map.lock().ok()?;
        let now = Instant::now();
        m.retain(|_, s| s.expires > now);
        if m.len() >= MAX_SESSIONS || m.values().filter(|s| s.ip == ip).count() >= MAX_PER_IP {
            return None;
        }
        m.insert(
            id.clone(),
            Session {
                token: token.to_string(),
                password: password.to_string(),
                ip: ip.to_string(),
                expires: now + self.ttl,
            },
        );
        Some(id)
    }

    /// The password for this id, only if the session belongs to the same share token and has not expired.
    pub fn password(&self, id: &str, token: &str) -> Option<String> {
        let m = self.map.lock().ok()?;
        let s = m.get(id)?;
        (s.token == token && s.expires > Instant::now()).then(|| s.password.clone())
    }

    pub fn ttl_secs(&self) -> u64 {
        self.ttl.as_secs()
    }
}

fn random_id() -> Option<String> {
    let mut buf = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .ok()?
        .read_exact(&mut buf)
        .ok()?;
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
    fn one_address_cannot_take_all_sessions() {
        let s = Sessions::new(Duration::from_secs(60));
        for _ in 0..MAX_PER_IP {
            assert!(s.create("tokenA", "pw", "1.2.3.4").is_some());
        }
        assert!(s.create("tokenA", "pw", "1.2.3.4").is_none());
        assert!(s.create("tokenA", "pw", "5.6.7.8").is_some());
    }

    #[test]
    fn huge_ttl_is_capped_instead_of_overflowing() {
        let s = Sessions::new(Duration::from_secs(u64::MAX));
        assert_eq!(s.ttl_secs(), MAX_TTL.as_secs());
        assert!(s.create("tokenA", "pw", "ip").is_some());
    }
}
