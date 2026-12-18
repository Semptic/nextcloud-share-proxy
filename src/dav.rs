//! The only code that talks to Nextcloud. Every request is built here from validated parts: a fixed base URL,
//! the share token, an encoded path. Only PROPFIND, GET and HEAD are sent, and no client header is forwarded
//! except a validated Range and the client address (X-Forwarded-For).

use crate::validate::{encode_path, percent_decode};
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::Event;
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::reader::NsReader;
use std::io::Read;
use std::time::Duration;

#[derive(Clone)]
pub struct Upstream {
    agent: ureq::Agent,
    base: String,
    host: String,
    /// path part of the base URL, so hrefs of a Nextcloud under a sub-path (`/nextcloud/public.php/...`) match
    base_path: String,
}

/// Largest multistatus body read from Nextcloud; a bigger one is refused instead of being cut short.
const MAX_PROPFIND_BYTES: u64 = 32 * 1024 * 1024;
const DAV_NS: &str = "DAV:";
const NC_NS: &str = "http://nextcloud.org/ns";

#[derive(Debug, PartialEq, Eq)]
pub enum DavError {
    /// 401: a password is needed, or it was wrong
    Unauthorized,
    Forbidden,
    NotFound,
    /// 416, with the upstream Content-Range (`bytes */<size>`) if there was one
    RangeNotSatisfiable(Option<String>),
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
    pub fn new(base: &str, host: &str) -> Self {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(30))
            .timeout_write(Duration::from_secs(30))
            .build();
        let base = base.trim_end_matches('/').to_string();
        let after_scheme = base.split_once("://").map_or(base.as_str(), |(_, r)| r);
        let base_path = after_scheme
            .find('/')
            .map_or(String::new(), |i| after_scheme[i..].to_string());
        Upstream {
            agent,
            base,
            host: host.to_string(),
            base_path,
        }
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

    fn map_err(e: ureq::Error) -> DavError {
        match e {
            ureq::Error::Status(401, _) => DavError::Unauthorized,
            ureq::Error::Status(403, _) => DavError::Forbidden,
            ureq::Error::Status(404, _) => DavError::NotFound,
            ureq::Error::Status(416, r) => {
                DavError::RangeNotSatisfiable(r.header("Content-Range").map(str::to_string))
            }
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
        if resp.status() != 207 {
            return Err(DavError::Other);
        }
        let mut raw = Vec::new();
        resp.into_reader()
            .take(MAX_PROPFIND_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|_| DavError::Other)?;
        if raw.len() as u64 > MAX_PROPFIND_BYTES {
            return Err(DavError::TooLarge);
        }
        let xml = String::from_utf8(raw).map_err(|_| DavError::Other)?;
        parse_multistatus(&xml, &self.marker(token)).ok_or(DavError::Other)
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

/// Parse a WebDAV multistatus. The first response is the requested item itself, the rest are its children.
/// Returns entries named by the last path segment of their href (or `displayname` for the share root of a file share).
/// `marker` is the href prefix of the share, `<base path>/public.php/dav/files/<token>`.
pub fn parse_multistatus(xml: &str, marker: &str) -> Option<Vec<Entry>> {
    let mut reader = NsReader::from_str(xml);
    let mut entries = Vec::new();
    let (mut href, mut is_dir, mut size) = (String::new(), false, 0u64);
    let (mut display, mut hide) = (String::new(), false);
    let (mut ps_status, mut ps_is_dir, mut ps_size) = (String::new(), false, String::new());
    let (mut ps_display, mut ps_hide) = (String::new(), String::new());
    let mut field = Field::None;
    let mut field_depth = 0usize;
    let mut depth = 0usize;
    let mut multistatus_depth: Option<usize> = None;
    let mut response_depth: Option<usize> = None;
    let mut propstat_depth: Option<usize> = None;
    let mut prop_depth: Option<usize> = None;
    let mut resourcetype_depth: Option<usize> = None;
    loop {
        let Ok((ns, event)) = reader.read_resolved_event() else {
            return None;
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
                    (Some(DAV_NS), "multistatus") if multistatus_depth.is_none() => {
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
                    (Some(DAV_NS), "href") if response_depth == Some(parent_depth) => {
                        href.clear();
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
                        Field::Href => href.push_str(&text),
                        Field::Status => ps_status.push_str(&text),
                        Field::Size => ps_size.push_str(&text),
                        Field::Display => ps_display.push_str(&text),
                        Field::Hide => ps_hide.push_str(&text),
                        Field::None => {}
                    }
                }
            }
            Event::GeneralRef(r) => {
                if field != Field::None && field_depth == depth {
                    let mut buf = [0u8; 4];
                    let text = match r.resolve_char_ref().ok()? {
                        Some(ch) => ch.encode_utf8(&mut buf) as &str,
                        None => resolve_predefined_entity(&r)?,
                    };
                    match field {
                        Field::Href => href.push_str(text),
                        Field::Status => ps_status.push_str(text),
                        Field::Size => ps_size.push_str(text),
                        Field::Display => ps_display.push_str(text),
                        Field::Hide => ps_hide.push_str(text),
                        Field::None => {}
                    }
                }
            }
            Event::CData(c) => {
                if field != Field::None && field_depth == depth {
                    let text = c.into_inner();
                    match field {
                        Field::Href => href.push_str(&text),
                        Field::Status => ps_status.push_str(&text),
                        Field::Size => ps_size.push_str(&text),
                        Field::Display => ps_display.push_str(&text),
                        Field::Hide => ps_hide.push_str(&text),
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
                        let ps_display_trimmed = ps_display.trim();
                        if !ps_display_trimmed.is_empty() {
                            display = ps_display_trimmed.to_string();
                        }
                        if matches!(ps_hide.trim(), "true" | "1") {
                            hide = true;
                        }
                    }
                } else if response_depth == Some(depth) {
                    response_depth = None;
                    let mut entry = entry_from(href.trim(), marker, is_dir, size)?;
                    if entry.name.is_empty() && !display.is_empty() {
                        if !is_safe_name(&display) {
                            return None;
                        }
                        entry.name = std::mem::take(&mut display);
                    }
                    entry.hide_download = hide;
                    entries.push(entry);
                } else if multistatus_depth == Some(depth) {
                    multistatus_depth = None;
                }
                depth = depth.checked_sub(1)?;
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if entries.is_empty() {
        None
    } else {
        Some(entries)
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
            Upstream::new("http://127.0.0.1/nextcloud/", "h").marker("t"),
            "/nextcloud/public.php/dav/files/t"
        );
        assert_eq!(
            Upstream::new("http://127.0.0.1:8080", "h").marker("t"),
            "/public.php/dav/files/t"
        );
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
}
