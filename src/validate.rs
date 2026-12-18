//! Input validation. Everything that reaches the upstream URL passes through here first.

/// Generated Nextcloud share tokens are 15 alphanumeric characters; custom link tokens can be shorter and may use `-` and
/// `_`. At most 32 (Nextcloud's column size). Never `/`, `.`, `%` or anything else that could change the upstream URL.
pub fn valid_token(token: &str) -> bool {
    (1..=32).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A path inside a share, as a list of decoded segments. Rejects anything that could leave the share.
pub fn parse_path(raw: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.len() > 255 {
            return None;
        }
        if seg
            .chars()
            .any(|c| c == '\\' || c == '\0' || c.is_control())
        {
            return None;
        }
        out.push(seg.to_string());
    }
    if out.len() > 32 {
        return None;
    }
    Some(out)
}

/// Percent-encode a segment: only unreserved characters stay as they are.
pub fn encode_segment(seg: &str) -> String {
    let mut s = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

pub fn encode_path(segments: &[String]) -> String {
    segments
        .iter()
        .map(|s| encode_segment(s))
        .collect::<Vec<_>>()
        .join("/")
}

/// Percent-decode a URL component (query value or href). Invalid UTF-8 or a bad escape returns None.
pub fn percent_decode(input: &str, plus_is_space: bool) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = input.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Only a single `bytes=a-b` range is forwarded; anything else is dropped.
pub fn valid_range(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("bytes=") else {
        return false;
    };
    let Some((a, b)) = rest.split_once('-') else {
        return false;
    };
    let digits = |s: &str| s.len() <= 18 && s.bytes().all(|c| c.is_ascii_digit());
    if !digits(a) || !digits(b) || (a.is_empty() && b.is_empty()) {
        return false;
    }
    let start = if a.is_empty() {
        None
    } else {
        match a.parse::<u64>() {
            Ok(n) => Some(n),
            Err(_) => return false,
        }
    };
    let end = if b.is_empty() {
        None
    } else {
        match b.parse::<u64>() {
            Ok(n) => Some(n),
            Err(_) => return false,
        }
    };
    !matches!((start, end), (Some(s), Some(e)) if s > e)
}

/// A file name that is safe in a Content-Disposition header (RFC 5987 encoded form).
pub fn disposition(name: &str) -> String {
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        ascii,
        encode_segment(name)
    )
}

pub fn escape_html(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        assert!(valid_token("abcdefghijklmno"));
        assert!(valid_token("family-photos_2"));
        assert!(!valid_token(""));
        assert!(!valid_token("a%2Fb"));
        assert!(!valid_token("abcdefghijklmn/"));
        assert!(!valid_token("abcdefghijklmn."));
        assert!(!valid_token(&"a".repeat(33)));
    }

    #[test]
    fn paths() {
        assert_eq!(parse_path("/a/b%.txt").unwrap(), vec!["a", "b%.txt"]);
        assert_eq!(parse_path("").unwrap(), Vec::<String>::new());
        assert!(parse_path("/a/../b").is_none());
        assert!(parse_path("/a/./b").is_none());
        assert!(parse_path("a\\b").is_none());
        assert!(parse_path("a/\0").is_none());
        assert!(parse_path("a/\n").is_none());
        assert!(parse_path("a/\r").is_none());
        assert!(parse_path("a/\x1b").is_none());
        assert!(parse_path(&"a/".repeat(40)).is_none());
    }

    #[test]
    fn encoding_roundtrip() {
        assert_eq!(encode_segment("a b/ü%"), "a%20b%2F%C3%BC%25");
        assert_eq!(percent_decode("a%20b%2F", false).unwrap(), "a b/");
        assert_eq!(percent_decode("a+b", true).unwrap(), "a b");
        assert!(percent_decode("%zz", false).is_none());
        assert!(percent_decode("%ff", false).is_none());
        // an encoded dot-dot decodes to a rejected segment
        assert!(parse_path(&percent_decode("/a/%2e%2e/b", false).unwrap()).is_none());
    }

    #[test]
    fn ranges() {
        assert!(valid_range("bytes=0-99"));
        assert!(valid_range("bytes=5-5"));
        assert!(valid_range("bytes=0-999999999999999999"));
        assert!(valid_range("bytes=100-"));
        assert!(valid_range("bytes=-500"));
        assert!(!valid_range("bytes=100-50"));
        assert!(!valid_range("bytes=0-9999999999999999999"));
        assert!(!valid_range("bytes=0-1,5-6"));
        assert!(!valid_range("bytes=-"));
        assert!(!valid_range("bytes=abc"));
        assert!(!valid_range("items=0-1"));
    }

    #[test]
    fn headers_and_html() {
        let d = disposition("x\"; evil=1.txt");
        assert!(!d.contains("\"; evil"));
        let ctrl = disposition("a\r\nb\x00\x1b.txt");
        assert!(!ctrl.chars().any(|c| c.is_control()));
        assert_eq!(
            escape_html("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
    }
}
