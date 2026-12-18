//! Server-side unlock sessions: the visitor's cookie holds a random id, never the password.

use std::collections::HashMap;
use std::io::Read;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_SESSIONS: usize = 2000;

pub struct Sessions {
    ttl: Duration,
    map: Mutex<HashMap<String, (String, String, Instant)>>,
}

impl Sessions {
    pub fn new(ttl: Duration) -> Self {
        Sessions {
            ttl,
            map: Mutex::new(HashMap::new()),
        }
    }

    pub fn create(&self, token: &str, password: &str) -> Option<String> {
        let id = random_id()?;
        let mut m = self.map.lock().ok()?;
        let now = Instant::now();
        m.retain(|_, (_, _, exp)| *exp > now);
        if m.len() >= MAX_SESSIONS {
            return None;
        }
        m.insert(
            id.clone(),
            (token.to_string(), password.to_string(), now + self.ttl),
        );
        Some(id)
    }

    /// The password for this id, only if the session belongs to the same share token and has not expired.
    pub fn password(&self, id: &str, token: &str) -> Option<String> {
        let m = self.map.lock().ok()?;
        let (t, p, exp) = m.get(id)?;
        (t == token && *exp > Instant::now()).then(|| p.clone())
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
        let id = s.create("tokenA", "pw").unwrap();
        assert_eq!(id.len(), 64);
        assert_eq!(s.password(&id, "tokenA").as_deref(), Some("pw"));
        assert!(s.password(&id, "tokenB").is_none());
        assert!(s.password("nope", "tokenA").is_none());
        let short = Sessions::new(Duration::from_millis(0));
        let id = short.create("tokenA", "pw").unwrap();
        assert!(short.password(&id, "tokenA").is_none());
    }
}
