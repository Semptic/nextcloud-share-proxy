//! The only code that talks to Nextcloud. Every request is built here from validated parts: a fixed base URL,
//! the share token, an encoded path. Only PROPFIND and GET are sent, and no client header is forwarded
//! except a validated Range and the client address (X-Forwarded-For).

use crate::validate::{encode_path, percent_decode};
use quick_xml::events::Event;
use quick_xml::Reader;
use std::io::Read;
use std::time::Duration;

#[derive(Clone)]
pub struct Upstream {
    agent: ureq::Agent,
    base: String,
    host: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DavError {
    /// 401: a password is needed, or it was wrong
    Unauthorized,
    Forbidden,
    NotFound,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: String,
}

pub struct Download {
    pub status: u16,
    pub length: Option<u64>,
    pub content_range: Option<String>,
    pub reader: Box<dyn Read + Send + Sync + 'static>,
}

impl Upstream {
    pub fn new(base: &str, host: &str) -> Self {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(30))
            .timeout_write(Duration::from_secs(30))
            .build();
        Upstream {
            agent,
            base: base.trim_end_matches('/').to_string(),
            host: host.to_string(),
        }
    }

    fn url(&self, token: &str, segments: &[String]) -> String {
        let mut u = format!("{}/public.php/dav/files/{}", self.base, token);
        if !segments.is_empty() {
            u.push('/');
            u.push_str(&encode_path(segments));
        }
        u
    }

    fn auth(token: &str, password: &str) -> String {
        format!("Basic {}", base64(format!("{token}:{password}").as_bytes()))
    }

    fn map_err(e: ureq::Error) -> DavError {
        match e {
            ureq::Error::Status(401, _) => DavError::Unauthorized,
            ureq::Error::Status(403, _) => DavError::Forbidden,
            ureq::Error::Status(404, _) => DavError::NotFound,
            _ => DavError::Other,
        }
    }

    /// PROPFIND with Depth 0 (the item itself) or 1 (its children).
    pub fn propfind(
        &self,
        token: &str,
        password: &str,
        segments: &[String],
        depth: u8,
        client_ip: &str,
    ) -> Result<Vec<Entry>, DavError> {
        let body = r#"<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getcontentlength/><d:getlastmodified/></d:prop></d:propfind>"#;
        let resp = self
            .agent
            .request("PROPFIND", &self.url(token, segments))
            .set("Host", &self.host)
            .set("Authorization", &Self::auth(token, password))
            .set("Depth", if depth == 0 { "0" } else { "1" })
            .set("Content-Type", "application/xml")
            .set("X-Forwarded-For", client_ip)
            .send_string(body)
            .map_err(Self::map_err)?;
        let mut xml = String::new();
        resp.into_reader()
            .take(4 * 1024 * 1024)
            .read_to_string(&mut xml)
            .map_err(|_| DavError::Other)?;
        parse_multistatus(&xml, token).ok_or(DavError::Other)
    }

    pub fn get(
        &self,
        token: &str,
        password: &str,
        segments: &[String],
        range: Option<&str>,
        client_ip: &str,
    ) -> Result<Download, DavError> {
        let mut req = self
            .agent
            .get(&self.url(token, segments))
            .set("Host", &self.host)
            .set("Authorization", &Self::auth(token, password))
            .set("X-Forwarded-For", client_ip);
        if let Some(r) = range {
            req = req.set("Range", r);
        }
        let resp = req.call().map_err(Self::map_err)?;
        let status = resp.status();
        if status != 200 && status != 206 {
            return Err(DavError::Other);
        }
        let length = resp.header("Content-Length").and_then(|v| v.parse().ok());
        let content_range = resp.header("Content-Range").map(str::to_string);
        Ok(Download {
            status,
            length,
            content_range,
            reader: Box::new(resp.into_reader()),
        })
    }
}

/// Parse a WebDAV multistatus. The first response is the requested item itself, the rest are its children.
/// Returns entries with names relative to the share root, as the last path segment.
pub fn parse_multistatus(xml: &str, token: &str) -> Option<Vec<Entry>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut entries = Vec::new();
    let (mut href, mut is_dir, mut size, mut modified) =
        (String::new(), false, 0u64, String::new());
    let mut field = "";
    let mut in_response = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.local_name();
                match name.as_ref() {
                    b"response" => {
                        in_response = true;
                        href.clear();
                        is_dir = false;
                        size = 0;
                        modified.clear();
                    }
                    b"href" if in_response => field = "href",
                    b"getcontentlength" if in_response => field = "size",
                    b"getlastmodified" if in_response => field = "modified",
                    b"collection" if in_response => is_dir = true,
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                if e.local_name().as_ref() == b"collection" {
                    is_dir = true;
                }
            }
            Ok(Event::Text(t)) => {
                let text = t.unescape().ok()?.to_string();
                match field {
                    "href" => href = text,
                    "size" => size = text.parse().unwrap_or(0),
                    "modified" => modified = text,
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                field = "";
                if e.local_name().as_ref() == b"response" {
                    in_response = false;
                    entries.push(entry_from(&href, token, is_dir, size, &modified)?);
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }
    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

fn entry_from(href: &str, token: &str, is_dir: bool, size: u64, modified: &str) -> Option<Entry> {
    // href looks like /public.php/dav/files/<token>/a/b.txt (possibly with scheme and host); keep only the last segment
    let path = href
        .split("//")
        .last()
        .map(|h| h.find('/').map_or("", |i| &h[i..]))
        .unwrap_or(href);
    let path = if href.starts_with('/') { href } else { path };
    let decoded = percent_decode(path, false)?;
    let marker = format!("/public.php/dav/files/{token}");
    let rest = decoded.strip_prefix(&marker)?;
    let name = rest
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    Some(Entry {
        name,
        is_dir,
        size,
        modified: modified.to_string(),
    })
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_auth_encoding() {
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b"a"), "YQ==");
    }

    #[test]
    fn parses_folder_listing() {
        let t = "abcdefghijklmno";
        let xml = format!(
            r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/public.php/dav/files/{t}/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response><d:response><d:href>/public.php/dav/files/{t}/My%20File.txt</d:href><d:propstat><d:prop><d:resourcetype/><d:getcontentlength>12</d:getcontentlength><d:getlastmodified>Mon, 01 Jan 2026 00:00:00 GMT</d:getlastmodified></d:prop></d:propstat></d:response><d:response><d:href>/public.php/dav/files/{t}/sub/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response></d:multistatus>"#
        );
        let e = parse_multistatus(&xml, t).unwrap();
        assert_eq!(e.len(), 3);
        assert!(e[0].is_dir);
        assert_eq!(
            e[1],
            Entry {
                name: "My File.txt".into(),
                is_dir: false,
                size: 12,
                modified: "Mon, 01 Jan 2026 00:00:00 GMT".into()
            }
        );
        assert!(e[2].is_dir && e[2].name == "sub");
    }

    #[test]
    fn rejects_foreign_hrefs_and_garbage() {
        let xml = r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/remote.php/dav/files/admin/x</d:href></d:response></d:multistatus>"#;
        assert!(parse_multistatus(xml, "abcdefghijklmno").is_none());
        assert!(parse_multistatus("not xml <", "abcdefghijklmno").is_none());
    }
}
