//! The only code that talks to Nextcloud. Every request is built here from validated parts: a fixed base URL,
//! the share token, an encoded path. Only PROPFIND, GET and HEAD are sent, and no client header is forwarded
//! except a validated Range and the client address (X-Forwarded-For).

use crate::validate::{encode_path, percent_decode};
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::Event;
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::reader::NsReader;
use std::io::{self, BufRead, BufReader, Read};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Upstream {
    agent: ureq::Agent,
    base: String,
    host: String,
    /// path part of the base URL, so hrefs of a Nextcloud under a sub-path (`/nextcloud/public.php/...`) match
    base_path: String,
}

/// Largest multistatus body read from Nextcloud; a bigger one is refused instead of being cut short.
const MAX_PROPFIND_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum number of `<d:response>` entries accepted from a single PROPFIND response.
const MAX_ENTRIES: usize = 10_000;
/// Maximum byte length buffered for any single parsed XML text field.
const MAX_FIELD_BYTES: usize = 4096;
const DAV_NS: &str = "DAV:";
const NC_NS: &str = "http://nextcloud.org/ns";

#[derive(Debug)]
struct TooLargeError;

impl std::fmt::Display for TooLargeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PROPFIND response exceeded byte limit")
    }
}

impl std::error::Error for TooLargeError {}

struct LimitedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R> LimitedReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        LimitedReader {
            inner,
            remaining: max_bytes,
        }
    }
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // Allow reading at most `remaining + 1` bytes so hitting the cap is detected distinctly from EOF.
        let cap = (self.remaining.saturating_add(1)).min(buf.len() as u64) as usize;
        let n = self.inner.read(&mut buf[..cap])?;
        if n as u64 > self.remaining {
            return Err(io::Error::new(io::ErrorKind::InvalidData, TooLargeError));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum DavError {
    /// 401: a password is needed, or it was wrong
    Unauthorized,
    Forbidden,
    NotFound,
    /// 416, with the upstream Content-Range (`bytes */<size>`) if there was one
    RangeNotSatisfiable(Option<String>),
    /// 429, or 503 with MaxDelayReached: rate-limited by upstream
    TooManyRequests,
    /// the listing is larger than MAX_PROPFIND_BYTES
    TooLarge,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// the share has "hide download" set (Nextcloud's `nc:hide-download`)
    pub hide_download: bool,
}

pub struct Download {
    pub status: u16,
    pub length: Option<u64>,
    pub content_range: Option<String>,
    pub reader: Box<dyn Read + Send + Sync + 'static>,
}

impl Upstream {
    pub fn try_new(base: &str, host: &str) -> Result<Self, String> {
        let base_raw = base;
        let base_trimmed = base_raw.trim_end_matches('/');
        if base_trimmed.starts_with("https://") {
            return Err(format!(
                "NCSP_UPSTREAM must use plain http:// to a local or internal upstream (TLS is not supported), got {base_raw:?}"
            ));
        }
        let Some(after_scheme) = base_trimmed.strip_prefix("http://") else {
            return Err(format!(
                "NCSP_UPSTREAM must start with http://, got {base_raw:?}"
            ));
        };
        if base_raw
            .chars()
            .any(|c| c == '?' || c == '#' || c.is_whitespace() || c.is_ascii_control())
        {
            return Err(format!(
                "NCSP_UPSTREAM must not contain '?', '#', whitespace, or control characters, got {base_raw:?}"
            ));
        }
        let (authority, raw_path) = match after_scheme.find('/') {
            Some(i) => (&after_scheme[..i], &after_scheme[i..]),
            None => (after_scheme, ""),
        };
        if authority.is_empty() {
            return Err(format!(
                "NCSP_UPSTREAM must have a non-empty host after http://, got {base_raw:?}"
            ));
        }
        let base_path = percent_decode(raw_path, false).ok_or_else(|| {
            format!("NCSP_UPSTREAM path must be valid percent-encoded UTF-8, got {base_raw:?}")
        })?;
        if host.is_empty() || host.bytes().any(|b| b == b'/' || b <= 0x20 || b == 0x7f) {
            return Err(format!(
                "NCSP_UPSTREAM_HOST must be non-empty and must not contain '/', whitespace, or control characters, got {host:?}"
            ));
        }
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .allow_non_standard_methods(true)
            .timeout_resolve(Some(Duration::from_secs(5)))
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_send_request(Some(Duration::from_secs(30)))
            .timeout_send_body(Some(Duration::from_secs(30)))
            .timeout_recv_response(Some(Duration::from_secs(30)))
            .timeout_per_read(Some(Duration::from_secs(30)))
            .timeout_per_write(Some(Duration::from_secs(30)))
            .build()
            .into();
        Ok(Upstream {
            agent,
            base: base_trimmed.to_string(),
            host: host.to_string(),
            base_path,
        })
    }

    /// The href prefix Nextcloud uses for this share: `<base path>/public.php/dav/files/<token>`.
    fn marker(&self, token: &str) -> String {
        format!("{}/public.php/dav/files/{token}", self.base_path)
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

    fn map_status(resp: ureq::http::Response<ureq::Body>) -> DavError {
        match resp.status().as_u16() {
            401 => DavError::Unauthorized,
            403 | 405 => DavError::Forbidden,
            404 => DavError::NotFound,
            416 => DavError::RangeNotSatisfiable(
                resp.headers()
                    .get("Content-Range")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string),
            ),
            429 => DavError::TooManyRequests,
            // Nextcloud wraps two cases in a 503: an unknown share token (ServiceUnavailable around NotFound) and its
            // brute-force protection (MaxDelayReached); a 503 for any other reason stays an upstream failure
            503 => Self::map_unavailable(resp),
            _ => DavError::Other,
        }
    }

    fn map_unavailable(resp: ureq::http::Response<ureq::Body>) -> DavError {
        let mut head = String::new();
        let read = resp
            .into_body()
            .into_reader()
            .take(2048)
            .read_to_string(&mut head);
        match read {
            Ok(_) if head.contains("MaxDelayReached") => DavError::TooManyRequests,
            Ok(_) if head.contains("Exception\\NotFound") => DavError::NotFound,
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
        let body = r#"<?xml version="1.0"?><d:propfind xmlns:d="DAV:" xmlns:nc="http://nextcloud.org/ns"><d:prop><d:resourcetype/><d:getcontentlength/><d:displayname/><nc:hide-download/></d:prop></d:propfind>"#;
        let mut req = ureq::http::Request::builder()
            .method("PROPFIND")
            .uri(self.url(token, segments))
            .header("Host", &self.host)
            .header("X-Requested-With", "XMLHttpRequest")
            .header("Depth", if depth == 0 { "0" } else { "1" })
            .header("Content-Type", "application/xml")
            .header("X-Forwarded-For", client_ip);
        if !password.is_empty() {
            req = req.header("Authorization", Self::auth(token, password));
        }
        let req = req.body(body).map_err(|_| DavError::Other)?;
        let resp = self.agent.run(req).map_err(|_| DavError::Other)?;
        if resp.status().as_u16() != 207 {
            return Err(Self::map_status(resp));
        }
        let limited = LimitedReader::new(resp.into_body().into_reader(), MAX_PROPFIND_BYTES);
        let reader = BufReader::with_capacity(8192, limited);
        parse_multistatus_reader(reader, &self.marker(token))
    }

    /// GET the file, or HEAD it when `head` is set (then the reader yields nothing).
    pub fn get(
        &self,
        token: &str,
        password: &str,
        segments: &[String],
        range: Option<&str>,
        client_ip: &str,
        head: bool,
    ) -> Result<Download, DavError> {
        let url = self.url(token, segments);
        let mut req = if head {
            self.agent.head(&url)
        } else {
            self.agent.get(&url)
        }
        .header("Host", &self.host)
        .header("X-Requested-With", "XMLHttpRequest")
        .header("X-Forwarded-For", client_ip);
        if !password.is_empty() {
            req = req.header("Authorization", &Self::auth(token, password));
        }
        if let Some(r) = range {
            req = req.header("Range", r);
        }
        let resp = req.call().map_err(|_| DavError::Other)?;
        let status = resp.status().as_u16();
        if status != 200 && status != 206 {
            return Err(Self::map_status(resp));
        }
        let length = resp
            .headers()
            .get("Content-Length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        let content_range = resp
            .headers()
            .get("Content-Range")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        Ok(Download {
            status,
            length,
            content_range,
            reader: Box::new(resp.into_body().into_reader()),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    None,
    Href,
    Status,
    Size,
    Display,
    Hide,
}

fn is_ok_status(status: &str) -> bool {
    let trimmed = status.trim();
    if trimmed.is_empty() {
        return true;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(version) = parts.next() else {
        return true;
    };
    let Some(code) = parts.next() else {
        return false;
    };
    version.starts_with("HTTP/") && matches!(code.parse::<u16>(), Ok(200..=299))
}

fn is_safe_name(name: &str) -> bool {
    name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c == '\0' || c == '\\' || c == '/' || c.is_control())
}

fn append_field(target: &mut String, text: &str) -> Result<(), DavError> {
    if target.len().saturating_add(text.len()) > MAX_FIELD_BYTES {
        return Err(DavError::TooLarge);
    }
    target.push_str(text);
    Ok(())
}

/// Parse a WebDAV multistatus. The first response is the requested item itself, the rest are its children.
/// Returns entries named by the last path segment of their href (or `displayname` for the share root of a file share).
/// `marker` is the href prefix of the share, `<base path>/public.php/dav/files/<token>`.
pub fn parse_multistatus(xml: &str, marker: &str) -> Option<Vec<Entry>> {
    let limited = LimitedReader::new(xml.as_bytes(), MAX_PROPFIND_BYTES);
    parse_multistatus_reader(BufReader::with_capacity(8192, limited), marker).ok()
}

/// Stream-parse a WebDAV multistatus from a buffered reader without buffering the full XML document in memory.
pub fn parse_multistatus_reader<R: BufRead>(
    input: R,
    marker: &str,
) -> Result<Vec<Entry>, DavError> {
    let mut reader = NsReader::from_reader(input);
    let mut buf = Vec::new();
    let mut entries = Vec::new();
    let (mut href, mut is_dir, mut size) = (String::new(), false, 0u64);
    let (mut display, mut hide) = (String::new(), false);
    let (mut ps_status, mut ps_is_dir, mut ps_size) = (String::new(), false, String::new());
    let (mut ps_display, mut ps_hide) = (String::new(), String::new());
    let mut field = Field::None;
    let mut field_depth = 0usize;
    let mut depth = 0usize;
    let mut multistatus_depth: Option<usize> = None;
    let mut saw_multistatus = false;
    let mut response_depth: Option<usize> = None;
    let mut propstat_depth: Option<usize> = None;
    let mut prop_depth: Option<usize> = None;
    let mut resourcetype_depth: Option<usize> = None;
    loop {
        buf.clear();
        let (ns, event) = match reader.read_resolved_event_into(&mut buf) {
            Ok(ev) => ev,
            Err(quick_xml::Error::Io(ref e))
                if e.get_ref().is_some_and(|inner| inner.is::<TooLargeError>()) =>
            {
                return Err(DavError::TooLarge);
            }
            Err(_) => return Err(DavError::Other),
        };
        let ns_uri = match ns {
            ResolveResult::Bound(Namespace(uri)) => Some(uri),
            _ => None,
        };
        match event {
            Event::Start(e) => {
                let parent_depth = depth;
                depth += 1;
                if field != Field::None {
                    continue;
                }
                let local = e.local_name().into_inner();
                match (ns_uri, local) {
                    (Some(DAV_NS), "multistatus") => {
                        if multistatus_depth.is_some() || saw_multistatus {
                            return Err(DavError::Other);
                        }
                        multistatus_depth = Some(depth);
                    }
                    (Some(DAV_NS), "response")
                        if multistatus_depth == Some(parent_depth) && response_depth.is_none() =>
                    {
                        response_depth = Some(depth);
                        href.clear();
                        is_dir = false;
                        size = 0;
                        display.clear();
                        hide = false;
                    }
                    (Some(DAV_NS), "href")
                        if response_depth == Some(parent_depth) && href.is_empty() =>
                    {
                        field = Field::Href;
                        field_depth = depth;
                    }
                    (Some(DAV_NS), "propstat")
                        if response_depth == Some(parent_depth) && propstat_depth.is_none() =>
                    {
                        propstat_depth = Some(depth);
                        ps_status.clear();
                        ps_is_dir = false;
                        ps_size.clear();
                        ps_display.clear();
                        ps_hide.clear();
                    }
                    (Some(DAV_NS), "status") if propstat_depth == Some(parent_depth) => {
                        ps_status.clear();
                        field = Field::Status;
                        field_depth = depth;
                    }
                    (Some(DAV_NS), "prop")
                        if propstat_depth == Some(parent_depth) && prop_depth.is_none() =>
                    {
                        prop_depth = Some(depth);
                    }
                    (Some(DAV_NS), "resourcetype")
                        if prop_depth == Some(parent_depth) && resourcetype_depth.is_none() =>
                    {
                        resourcetype_depth = Some(depth);
                    }
                    (Some(DAV_NS), "collection") if resourcetype_depth == Some(parent_depth) => {
                        ps_is_dir = true;
                    }
                    (Some(DAV_NS), "getcontentlength") if prop_depth == Some(parent_depth) => {
                        ps_size.clear();
                        field = Field::Size;
                        field_depth = depth;
                    }
                    (Some(DAV_NS), "displayname") if prop_depth == Some(parent_depth) => {
                        ps_display.clear();
                        field = Field::Display;
                        field_depth = depth;
                    }
                    (Some(NC_NS), "hide-download") if prop_depth == Some(parent_depth) => {
                        ps_hide.clear();
                        field = Field::Hide;
                        field_depth = depth;
                    }
                    _ => {}
                }
            }
            Event::Empty(e) => {
                if field == Field::None
                    && ns_uri == Some(DAV_NS)
                    && e.local_name().into_inner() == "collection"
                    && resourcetype_depth == Some(depth)
                {
                    ps_is_dir = true;
                }
            }
            Event::Text(t) => {
                if field != Field::None && field_depth == depth {
                    let text = t.into_inner();
                    match field {
                        Field::Href => append_field(&mut href, &text)?,
                        Field::Status => append_field(&mut ps_status, &text)?,
                        Field::Size => append_field(&mut ps_size, &text)?,
                        Field::Display => append_field(&mut ps_display, &text)?,
                        Field::Hide => append_field(&mut ps_hide, &text)?,
                        Field::None => {}
                    }
                }
            }
            Event::GeneralRef(r) => {
                if field != Field::None && field_depth == depth {
                    let mut cbuf = [0u8; 4];
                    let text = match r.resolve_char_ref().map_err(|_| DavError::Other)? {
                        Some(ch) => ch.encode_utf8(&mut cbuf) as &str,
                        None => resolve_predefined_entity(&r).ok_or(DavError::Other)?,
                    };
                    match field {
                        Field::Href => append_field(&mut href, text)?,
                        Field::Status => append_field(&mut ps_status, text)?,
                        Field::Size => append_field(&mut ps_size, text)?,
                        Field::Display => append_field(&mut ps_display, text)?,
                        Field::Hide => append_field(&mut ps_hide, text)?,
                        Field::None => {}
                    }
                }
            }
            Event::CData(c) => {
                if field != Field::None && field_depth == depth {
                    let text = c.into_inner();
                    match field {
                        Field::Href => append_field(&mut href, &text)?,
                        Field::Status => append_field(&mut ps_status, &text)?,
                        Field::Size => append_field(&mut ps_size, &text)?,
                        Field::Display => append_field(&mut ps_display, &text)?,
                        Field::Hide => append_field(&mut ps_hide, &text)?,
                        Field::None => {}
                    }
                }
            }
            Event::End(_) => {
                if field != Field::None && field_depth == depth {
                    field = Field::None;
                    field_depth = 0;
                }
                if resourcetype_depth == Some(depth) {
                    resourcetype_depth = None;
                } else if prop_depth == Some(depth) {
                    prop_depth = None;
                } else if propstat_depth == Some(depth) {
                    propstat_depth = None;
                    if is_ok_status(&ps_status) {
                        if ps_is_dir {
                            is_dir = true;
                        }
                        if let Ok(n) = ps_size.trim().parse::<u64>() {
                            size = n;
                        }
                        if !ps_display.is_empty() {
                            display.clear();
                            display.push_str(&ps_display);
                        }
                        if matches!(ps_hide.trim(), "true" | "1") {
                            hide = true;
                        }
                    }
                } else if response_depth == Some(depth) {
                    response_depth = None;
                    if entries.len() >= MAX_ENTRIES {
                        return Err(DavError::TooLarge);
                    }
                    let mut entry =
                        entry_from(href.trim(), marker, is_dir, size).ok_or(DavError::Other)?;
                    if entry.name.is_empty() && !display.is_empty() {
                        if !is_safe_name(&display) {
                            return Err(DavError::Other);
                        }
                        entry.name = std::mem::take(&mut display);
                    }
                    entry.hide_download = hide;
                    entries.push(entry);
                } else if multistatus_depth == Some(depth) {
                    multistatus_depth = None;
                    saw_multistatus = true;
                }
                depth = depth.checked_sub(1).ok_or(DavError::Other)?;
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if depth == 0 && saw_multistatus && !entries.is_empty() {
        Ok(entries)
    } else {
        Err(DavError::Other)
    }
}

fn entry_from(href: &str, marker: &str, is_dir: bool, size: u64) -> Option<Entry> {
    // href looks like <marker>/a/b.txt (possibly with scheme and host); keep only the last segment
    let path = if href.starts_with('/') {
        href
    } else if let Some((_, after_scheme)) = href.split_once("://") {
        after_scheme.find('/').map_or("", |i| &after_scheme[i..])
    } else {
        return None;
    };
    let decoded = percent_decode(path, false)?;
    let rest = decoded.strip_prefix(marker)?;
    if !(rest.is_empty() || rest.starts_with('/')) {
        return None;
    }
    for seg in rest.split('/') {
        if !seg.is_empty() && !is_safe_name(seg) {
            return None;
        }
    }
    let name = rest
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    if !name.is_empty() && !is_safe_name(&name) {
        return None;
    }
    Some(Entry {
        name,
        is_dir,
        size,
        hide_download: false,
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
        let e = parse_multistatus(&xml, &format!("/public.php/dav/files/{t}")).unwrap();
        assert_eq!(e.len(), 3);
        assert!(e[0].is_dir);
        assert_eq!(
            e[1],
            Entry {
                name: "My File.txt".into(),
                is_dir: false,
                size: 12,
                hide_download: false,
            }
        );
        assert!(e[2].is_dir && e[2].name == "sub");
    }

    #[test]
    fn rejects_foreign_hrefs_and_garbage() {
        let xml = r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/remote.php/dav/files/admin/x</d:href></d:response></d:multistatus>"#;
        let m = "/public.php/dav/files/abcdefghijklmno";
        assert!(parse_multistatus(xml, m).is_none());
        assert!(parse_multistatus("not xml <", m).is_none());
        // a longer token that merely starts with this one is foreign too
        let xml = r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/public.php/dav/files/abcdefghijklmnoX/x</d:href></d:response></d:multistatus>"#;
        assert!(parse_multistatus(xml, m).is_none());
    }

    #[test]
    fn file_share_root_uses_displayname_and_hide_download() {
        let xml = r#"<d:multistatus xmlns:d="DAV:" xmlns:nc="http://nextcloud.org/ns"><d:response><d:href>/nextcloud/public.php/dav/files/abcdefghijklmno</d:href><d:propstat><d:prop><d:resourcetype/><d:getcontentlength>3</d:getcontentlength><d:displayname>report.pdf</d:displayname><nc:hide-download>true</nc:hide-download></d:prop></d:propstat></d:response></d:multistatus>"#;
        let e = parse_multistatus(xml, "/nextcloud/public.php/dav/files/abcdefghijklmno").unwrap();
        assert_eq!(e[0].name, "report.pdf");
        assert!(e[0].hide_download && !e[0].is_dir);
    }

    #[test]
    fn base_path_comes_from_the_base_url() {
        assert_eq!(
            Upstream::try_new("http://127.0.0.1/nextcloud/", "h")
                .unwrap()
                .marker("t"),
            "/nextcloud/public.php/dav/files/t"
        );
        assert_eq!(
            Upstream::try_new("http://127.0.0.1:8080", "h")
                .unwrap()
                .marker("t"),
            "/public.php/dav/files/t"
        );
        assert_eq!(
            Upstream::try_new("http://127.0.0.1/next%20cloud/", "h")
                .unwrap()
                .marker("t"),
            "/next cloud/public.php/dav/files/t"
        );
    }

    #[test]
    fn upstream_try_new_validates_base_and_host() {
        assert!(Upstream::try_new("http://127.0.0.1:8080/nextcloud", "my.example").is_ok());
        assert!(Upstream::try_new("http://[::1]:8080", "localhost").is_ok());
        let tls_err = Upstream::try_new("https://cloud.example", "cloud.example").unwrap_err();
        assert!(tls_err.contains("TLS"), "{tls_err}");
        for bad_base in [
            "",
            "127.0.0.1:8080",
            "ftp://127.0.0.1",
            "http://",
            "http:///nextcloud",
            "http://127.0.0.1?x=1",
            "http://127.0.0.1#frag",
            "http://127.0.0.1/bad path",
            "http://127.0.0.1/%zz",
        ] {
            assert!(
                Upstream::try_new(bad_base, "localhost").is_err(),
                "accepted bad base {bad_base:?}"
            );
        }
        for bad_host in ["", "a/b", "a b", "a\r\nb", "a\0b"] {
            assert!(
                Upstream::try_new("http://127.0.0.1", bad_host).is_err(),
                "accepted bad host {bad_host:?}"
            );
        }
    }

    #[test]
    fn preserves_spaces_in_displayname() {
        let m = "/public.php/dav/files/abcdefghijklmno";
        let xml = format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{m}</d:href><d:propstat><d:status>HTTP/1.1 200 OK</d:status><d:prop><d:displayname>  report 1.pdf </d:displayname></d:prop></d:propstat></d:response></d:multistatus>"#
        );
        let e = parse_multistatus(&xml, m).unwrap();
        assert_eq!(e[0].name, "  report 1.pdf ");
    }

    #[test]
    fn absolute_href_with_double_slash_in_path_still_parses() {
        let xml = r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>http://my.example/public.php/dav/files/abcdefghijklmno/sub//file.txt</d:href><d:propstat><d:prop><d:resourcetype/><d:getcontentlength>4</d:getcontentlength></d:prop></d:propstat></d:response></d:multistatus>"#;
        let e = parse_multistatus(xml, "/public.php/dav/files/abcdefghijklmno").unwrap();
        assert_eq!(e[0].name, "file.txt");
    }

    #[test]
    fn unescapes_entities_and_preserves_split_text() {
        let m = "/public.php/dav/files/abcdefghijklmno";
        let xml = format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{m}</d:href><d:propstat><d:prop><d:displayname>a &amp; b.txt</d:displayname><d:getcontentlength>12<!-- c -->34</d:getcontentlength></d:prop></d:propstat></d:response><d:response><d:href>{m}/x&amp;y.txt</d:href><d:propstat><d:prop><d:resourcetype/><d:getcontentlength>7</d:getcontentlength></d:prop></d:propstat></d:response></d:multistatus>"#
        );
        let e = parse_multistatus(&xml, m).unwrap();
        assert_eq!(e[0].name, "a & b.txt");
        assert_eq!(e[0].size, 1234);
        assert_eq!(e[1].name, "x&y.txt");
        assert_eq!(e[1].size, 7);
    }

    #[test]
    fn handles_cdata_without_unescaping() {
        let m = "/public.php/dav/files/abcdefghijklmno";
        let xml = format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{m}</d:href><d:propstat><d:prop><d:displayname><![CDATA[a&amp;b.txt]]></d:displayname></d:prop></d:propstat></d:response><d:response><d:href><![CDATA[{m}/c&d.txt]]></d:href><d:propstat><d:prop><d:resourcetype/></d:prop></d:propstat></d:response></d:multistatus>"#
        );
        let e = parse_multistatus(&xml, m).unwrap();
        assert_eq!(e[0].name, "a&amp;b.txt");
        assert_eq!(e[1].name, "c&d.txt");
    }

    #[test]
    fn ignores_non_2xx_propstat() {
        let m = "/public.php/dav/files/abcdefghijklmno";
        let xml = format!(
            r#"<d:multistatus xmlns:d="DAV:" xmlns:nc="http://nextcloud.org/ns"><d:response><d:href>{m}</d:href><d:propstat><d:status>HTTP/1.1 200 OK</d:status><d:prop><d:displayname>secret.pdf</d:displayname><d:getcontentlength>42</d:getcontentlength><nc:hide-download>true</nc:hide-download></d:prop></d:propstat><d:propstat><d:status>HTTP/1.1 404 Not Found</d:status><d:prop><d:displayname>other.pdf</d:displayname><d:getcontentlength>999</d:getcontentlength><nc:hide-download>false</nc:hide-download></d:prop></d:propstat></d:response></d:multistatus>"#
        );
        let e = parse_multistatus(&xml, m).unwrap();
        assert_eq!(e[0].name, "secret.pdf");
        assert_eq!(e[0].size, 42);
        assert!(e[0].hide_download);
    }

    #[test]
    fn ignores_wrong_xml_namespace() {
        let m = "/public.php/dav/files/abcdefghijklmno";
        let xml = format!(
            r#"<d:multistatus xmlns:d="DAV:" xmlns:nc="http://nextcloud.org/ns" xmlns:x="http://evil.example"><d:response><d:href>{m}/f.txt</d:href><d:propstat><d:status>HTTP/1.1 200 OK</d:status><d:prop><nc:hide-download>true</nc:hide-download><x:hide-download>false</x:hide-download></d:prop></d:propstat></d:response></d:multistatus>"#
        );
        let e = parse_multistatus(&xml, m).unwrap();
        assert!(e[0].hide_download);
    }

    #[test]
    fn nested_element_does_not_clear_field() {
        let m = "/public.php/dav/files/abcdefghijklmno";
        let xml = format!(
            r#"<d:multistatus xmlns:d="DAV:" xmlns:nc="http://nextcloud.org/ns"><d:response><d:href><a>ignored</a>{m}/ok.txt</d:href><d:propstat><d:status>HTTP/1.1 200 OK</d:status><d:prop><nc:hide-download><a>false</a>true</nc:hide-download></d:prop></d:propstat></d:response></d:multistatus>"#
        );
        let e = parse_multistatus(&xml, m).unwrap();
        assert_eq!(e[0].name, "ok.txt");
        assert!(e[0].hide_download);
    }

    #[test]
    fn rejects_unsafe_entry_names() {
        let m = "/public.php/dav/files/abcdefghijklmno";
        for bad_href in [
            format!("{m}/%00bad"),
            format!("{m}/a%5Cb"),
            format!("{m}/.."),
            format!("{m}/%2e%2e"),
            format!("{m}/a%0Ab"),
            format!("{m}/sub/../../etc/passwd"),
        ] {
            let xml = format!(
                r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{bad_href}</d:href><d:propstat><d:prop><d:resourcetype/></d:prop></d:propstat></d:response></d:multistatus>"#
            );
            assert!(parse_multistatus(&xml, m).is_none(), "{bad_href}");
        }
        for bad_display in ["..", ".", "a/b", "a\\b", "a\nb"] {
            let xml = format!(
                r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{m}</d:href><d:propstat><d:prop><d:displayname>{bad_display}</d:displayname></d:prop></d:propstat></d:response></d:multistatus>"#
            );
            assert!(parse_multistatus(&xml, m).is_none(), "{bad_display:?}");
        }
    }

    #[test]
    fn streaming_parser_enforces_byte_entry_and_field_limits() {
        let m = "/public.php/dav/files/abcdefghijklmno";

        // Byte limit enforced by LimitedReader without buffering the entire stream
        let xml = format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{m}/ok.txt</d:href><d:propstat><d:prop><d:resourcetype/></d:prop></d:propstat></d:response></d:multistatus>"#
        );
        let tiny = LimitedReader::new(xml.as_bytes(), 16);
        assert_eq!(
            parse_multistatus_reader(BufReader::with_capacity(8, tiny), m),
            Err(DavError::TooLarge)
        );

        // Exact limit succeeds
        let exact = LimitedReader::new(xml.as_bytes(), xml.len() as u64);
        assert!(parse_multistatus_reader(BufReader::with_capacity(64, exact), m).is_ok());

        // Entry limit enforced
        let mut many = String::from(r#"<d:multistatus xmlns:d="DAV:">"#);
        for i in 0..=MAX_ENTRIES {
            many.push_str(&format!(
                r#"<d:response><d:href>{m}/f{i}</d:href></d:response>"#
            ));
        }
        many.push_str("</d:multistatus>");
        assert_eq!(
            parse_multistatus_reader(BufReader::with_capacity(8192, many.as_bytes()), m),
            Err(DavError::TooLarge)
        );

        // Oversized field value rejected
        let long_name = "a".repeat(MAX_FIELD_BYTES + 1);
        let big_field = format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{m}</d:href><d:propstat><d:prop><d:displayname>{long_name}</d:displayname></d:prop></d:propstat></d:response></d:multistatus>"#
        );
        assert_eq!(
            parse_multistatus_reader(BufReader::with_capacity(8192, big_field.as_bytes()), m),
            Err(DavError::TooLarge)
        );
    }

    #[test]
    fn rejects_truncated_unclosed_or_duplicate_multistatus() {
        let m = "/public.php/dav/files/abcdefghijklmno";

        // Missing closing </d:multistatus>
        let unclosed_ms = format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{m}/a.txt</d:href><d:propstat><d:prop><d:resourcetype/></d:prop></d:propstat></d:response>"#
        );
        assert_eq!(
            parse_multistatus_reader(BufReader::new(unclosed_ms.as_bytes()), m),
            Err(DavError::Other)
        );
        assert!(parse_multistatus(&unclosed_ms, m).is_none());

        // Truncated mid-second <d:response> after one complete response
        let mid_second = format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{m}/a.txt</d:href><d:propstat><d:prop><d:resourcetype/></d:prop></d:propstat></d:response><d:response><d:href>{m}/b.txt"#
        );
        assert_eq!(
            parse_multistatus_reader(BufReader::new(mid_second.as_bytes()), m),
            Err(DavError::Other)
        );
        assert!(parse_multistatus(&mid_second, m).is_none());

        // Trailing unclosed tag after </d:multistatus>
        let trailing_unclosed = format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{m}/a.txt</d:href><d:propstat><d:prop><d:resourcetype/></d:prop></d:propstat></d:response></d:multistatus><d:extra>"#
        );
        assert_eq!(
            parse_multistatus_reader(BufReader::new(trailing_unclosed.as_bytes()), m),
            Err(DavError::Other)
        );
        assert!(parse_multistatus(&trailing_unclosed, m).is_none());

        // Second <d:multistatus> element
        let duplicate_ms = format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{m}/a.txt</d:href></d:response></d:multistatus><d:multistatus xmlns:d="DAV:"><d:response><d:href>{m}/b.txt</d:href></d:response></d:multistatus>"#
        );
        assert_eq!(
            parse_multistatus_reader(BufReader::new(duplicate_ms.as_bytes()), m),
            Err(DavError::Other)
        );
        assert!(parse_multistatus(&duplicate_ms, m).is_none());

        // Nested <d:multistatus> inside an open <d:multistatus>
        let nested_ms = format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:multistatus><d:response><d:href>{m}/a.txt</d:href></d:response></d:multistatus></d:multistatus>"#
        );
        assert_eq!(
            parse_multistatus_reader(BufReader::new(nested_ms.as_bytes()), m),
            Err(DavError::Other)
        );
        assert!(parse_multistatus(&nested_ms, m).is_none());
    }
}
