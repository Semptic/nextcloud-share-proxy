//! nextcloud-share-proxy: serves Nextcloud public shares (`/s/<token>`) without exposing Nextcloud to the internet.
//! Nextcloud only ever receives requests this program builds itself (see dav.rs). Read-only: no upload, no editing.

mod http;

use http::{Body, BodyError, Header, Method, Request, Response};
use nextcloud_share_proxy::{dav, session, validate};

use dav::{DavError, Entry, Upstream};
use session::Sessions;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use validate::{
    disposition, encode_path, escape_html, parse_path, percent_decode, valid_range, valid_token,
};

const MAX_CONCURRENT: usize = 64;
/// Extra worker threads dedicated to replying `503 Busy` when all `MAX_CONCURRENT` slots are taken,
/// so overload never spawns unbounded OS threads.
const BUSY_WORKERS: usize = 16;
/// Requests one client address may have running at once, so a few clients cannot hold every slot.
const MAX_PER_CLIENT: usize = 8;
/// How long we remember that a share token returned 401, so `unlock` does not send a redundant empty-password probe.
const PASSWORD_REQUIRED_TTL: Duration = Duration::from_secs(300);
const MAX_KNOWN_PROTECTED: usize = 2000;
const CSP_PAGE: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const CSP_FILE: &str = "sandbox; default-src 'none'";

struct App {
    up: Upstream,
    sessions: Sessions,
    trusted_proxy: Option<IpAddr>,
    per_client: Mutex<HashMap<String, usize>>,
    password_required: Mutex<HashMap<String, Instant>>,
}

impl App {
    fn note_password_required(&self, token: &str) {
        let Ok(mut m) = self.password_required.lock() else {
            return;
        };
        let now = Instant::now();
        m.retain(|_, exp| *exp > now);
        if m.len() >= MAX_KNOWN_PROTECTED && !m.contains_key(token) {
            if let Some(oldest) = m
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                m.remove(&oldest);
            }
        }
        m.insert(token.to_string(), now + PASSWORD_REQUIRED_TTL);
    }

    fn is_known_password_required(&self, token: &str) -> bool {
        let Ok(m) = self.password_required.lock() else {
            return false;
        };
        m.get(token).is_some_and(|exp| *exp > Instant::now())
    }
}

/// Holds one of a client's MAX_PER_CLIENT slots until dropped.
struct ClientSlot {
    app: Arc<App>,
    ip: String,
}

impl ClientSlot {
    fn take(app: &Arc<App>, ip: &str) -> Option<Self> {
        let mut m = app.per_client.lock().ok()?;
        let n = m.entry(ip.to_string()).or_insert(0);
        if *n >= MAX_PER_CLIENT {
            return None;
        }
        *n += 1;
        Some(ClientSlot {
            app: Arc::clone(app),
            ip: ip.to_string(),
        })
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        if let Ok(mut m) = self.app.per_client.lock() {
            if let Some(n) = m.get_mut(&self.ip) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&self.ip);
                }
            }
        }
    }
}

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Groups IPv6 addresses by `/64` prefix for rate limiting and per-client session quotas,
/// while unwrapping IPv4-mapped IPv6 addresses to IPv4.
fn rate_limit_key(ip: &str) -> String {
    let Ok(addr) = ip.parse::<IpAddr>() else {
        return ip.to_string();
    };
    match canonical_ip(addr) {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

fn main() {
    let listen = env("NCSP_LISTEN", "127.0.0.1:8081");
    let upstream = env("NCSP_UPSTREAM", "http://127.0.0.1");
    let host = env("NCSP_UPSTREAM_HOST", "localhost");
    let trusted_proxy = match std::env::var("NCSP_TRUSTED_PROXY") {
        Ok(v) if !v.is_empty() => match v.parse::<IpAddr>() {
            Ok(ip) => Some(canonical_ip(ip)),
            Err(_) => {
                eprintln!("NCSP_TRUSTED_PROXY must be an IP address, got {v:?}");
                std::process::exit(1);
            }
        },
        _ => None,
    };
    let ttl_raw = env("NCSP_SESSION_SECONDS", "3600");
    let ttl = match ttl_raw.parse::<u64>() {
        Ok(t) if t > 0 && t <= session::MAX_TTL.as_secs() => t,
        _ => {
            eprintln!(
                "NCSP_SESSION_SECONDS must be between 1 and {}, got {ttl_raw:?}",
                session::MAX_TTL.as_secs()
            );
            std::process::exit(1);
        }
    };
    let up = Upstream::try_new(&upstream, &host).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    let app = Arc::new(App {
        up,
        sessions: Sessions::new(Duration::from_secs(ttl)),
        trusted_proxy,
        per_client: Mutex::new(HashMap::new()),
        password_required: Mutex::new(HashMap::new()),
    });
    let listener = http::bind(&listen).unwrap_or_else(|e| {
        eprintln!("cannot listen on {listen}: {e}");
        std::process::exit(1);
    });
    let actual_addr = listener
        .local_addr()
        .map_or_else(|_| listen.clone(), |a| a.to_string());
    eprintln!("nextcloud-share-proxy listening on {actual_addr}, upstream {upstream} as {host}");
    let handler = Arc::new(move |req: Request| handle(&app, req));
    http::serve(
        listener,
        MAX_CONCURRENT,
        BUSY_WORKERS,
        handler,
        busy_response,
    );
}

fn busy_response() -> Response {
    plain(503, "Busy")
}

fn header(name: &str, value: &str) -> Option<Header> {
    Header::new(name, value)
}

fn with_security(mut headers: Vec<Header>, csp: &str) -> Vec<Header> {
    headers.extend(
        [
            header("Content-Security-Policy", csp),
            header("X-Content-Type-Options", "nosniff"),
            header("Referrer-Policy", "no-referrer"),
            header("Cross-Origin-Resource-Policy", "same-origin"),
        ]
        .into_iter()
        .flatten(),
    );
    headers
}

fn plain(status: u16, text: &str) -> Response {
    let h = with_security(
        vec![
            header("Content-Type", "text/plain; charset=utf-8"),
            header("Cache-Control", "no-store"),
        ]
        .into_iter()
        .flatten()
        .collect(),
        CSP_PAGE,
    );
    Response::new(status, h, Body::Bytes(text.as_bytes().to_vec()))
}

fn html_page<F>(status: u16, title: &str, extra: Vec<Header>, write_body: F) -> Response
where
    F: FnOnce(&mut String),
{
    let mut page = String::with_capacity(512);
    let _ = write!(
        page,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title><style>body{{font:16px system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem}}table{{width:100%;border-collapse:collapse}}td,th{{padding:.4rem .5rem;border-bottom:1px solid #8884;text-align:left}}td.n{{text-align:right;white-space:nowrap}}input,button{{font:inherit;padding:.4rem .6rem}}.err{{color:#b00020}}</style></head><body>",
        escape_html(title)
    );
    write_body(&mut page);
    page.push_str("</body></html>");
    let mut h: Vec<Header> = vec![
        header("Content-Type", "text/html; charset=utf-8"),
        header("Cache-Control", "no-store"),
    ]
    .into_iter()
    .flatten()
    .collect();
    h.extend(extra);
    Response::new(
        status,
        with_security(h, CSP_PAGE),
        Body::Bytes(page.into_bytes()),
    )
}

fn not_found() -> Response {
    plain(404, "Not found")
}

fn client_ip(app: &App, req: &Request) -> String {
    let peer = req.peer.map(canonical_ip);
    if peer.is_some() && peer == app.trusted_proxy {
        // the trusted proxy appends the address it saw; everything before that is whatever the client sent
        let forwarded = req
            .headers
            .iter()
            .rfind(|h| h.is("X-Forwarded-For"))
            .and_then(|h| h.value.rsplit(',').next().map(|s| s.trim().to_string()))
            .and_then(|s| s.parse::<IpAddr>().ok())
            .map(canonical_ip);
        if let Some(ip) = forwarded {
            return ip.to_string();
        }
    }
    peer.map_or_else(|| "127.0.0.1".to_string(), |p| p.to_string())
}

fn query_param(query: &str, key: &str) -> Result<Option<String>, ()> {
    let Some((_, v)) = query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == key)
    else {
        return Ok(None);
    };
    percent_decode(v, true).map(Some).ok_or(())
}

fn path_segments(query: &str) -> Option<Vec<String>> {
    let raw = query_param(query, "path").ok()?.unwrap_or_default();
    parse_path(&raw)
}

fn handle(app: &Arc<App>, mut request: Request) -> Response {
    let url = request.target.clone();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    let method = request.method;
    let ip = client_ip(app, &request);
    let key = rate_limit_key(&ip);
    let Some(slot) = ClientSlot::take(app, &key) else {
        return plain(503, "Busy");
    };
    let Some(rest) = path.strip_prefix('/') else {
        return not_found().with_guard(slot);
    };
    let parts: Vec<&str> = rest.split('/').collect();
    let read = matches!(method, Method::Get | Method::Head);
    let response = match (method, parts.as_slice()) {
        (_, ["s", token]) | (_, ["s", token, ""]) if read && valid_token(token) => {
            view(app, &request, token, query, &ip)
        }
        (_, ["s", token, "d"]) if read && valid_token(token) => {
            download(app, &request, token, query, &ip)
        }
        (Method::Post, ["s", token, "unlock"]) if valid_token(token) => {
            unlock(app, &mut request, token, &ip, &key)
        }
        _ => not_found(),
    };
    response.with_guard(slot)
}

/// The page for an upstream error. A 401 asks for the password.
fn dav_error(app: &App, token: &str, e: DavError) -> Response {
    match e {
        DavError::Unauthorized => {
            app.note_password_required(token);
            unlock_form(token, false)
        }
        DavError::Forbidden => plain(403, "Forbidden"),
        DavError::TooManyRequests => plain(429, "Too many attempts, try again later"),
        DavError::TooLarge => plain(502, "This folder is too large to list"),
        DavError::NotFound | DavError::RangeNotSatisfiable(_) => not_found(),
        DavError::Other => plain(502, "The file server did not answer, try again later"),
    }
}

fn password_for(app: &App, req: &Request, token: &str) -> String {
    let cookie_name = format!("ncsp_{token}");
    req.headers
        .iter()
        .filter(|h| h.is("Cookie"))
        .flat_map(|h| h.value.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .filter(|(k, _)| *k == cookie_name)
        .find_map(|(_, v)| app.sessions.password(v, token))
        .unwrap_or_default()
}

fn unlock_form(token: &str, wrong: bool) -> Response {
    let msg = if wrong {
        "<p class=\"err\">That password is not correct.</p>"
    } else {
        ""
    };
    html_page(401, "Password required", vec![], |out| {
        let _ = write!(
            out,
            "<h1>Password required</h1>{msg}<form method=\"post\" action=\"/s/{token}/unlock\"><p><input type=\"password\" name=\"password\" autocomplete=\"current-password\" autofocus required> <button>Open</button></p></form>"
        );
    })
}

fn check_hide_download(
    app: &App,
    token: &str,
    password: &str,
    segments: &[String],
    entry_hide: bool,
    ip: &str,
) -> Result<bool, DavError> {
    if entry_hide || segments.is_empty() {
        return Ok(entry_hide);
    }
    let root_entries = app.up.propfind(token, password, &[], 0, ip)?;
    Ok(root_entries.first().is_some_and(|r| r.hide_download))
}

fn view(app: &App, req: &Request, token: &str, query: &str, ip: &str) -> Response {
    let Some(segments) = path_segments(query) else {
        return not_found();
    };
    let password = password_for(app, req, token);
    let entries = match app.up.propfind(token, &password, &segments, 1, ip) {
        Ok(e) => e,
        Err(e) => return dav_error(app, token, e),
    };
    let me = &entries[0];
    let hide_download =
        match check_hide_download(app, token, &password, &segments, me.hide_download, ip) {
            Ok(h) => h,
            Err(e) => return dav_error(app, token, e),
        };
    let enc = encode_path(&segments);
    if !me.is_dir {
        let name = if me.name.is_empty() {
            "download"
        } else {
            &me.name
        };
        return html_page(200, name, vec![], |out| {
            let _ = write!(
                out,
                "<h1>{}</h1><p>{} bytes</p>",
                escape_html(name),
                me.size
            );
            if hide_download {
                out.push_str("<p>Downloading is disabled for this share.</p>");
            } else {
                let _ = write!(
                    out,
                    "<p><a href=\"/s/{token}/d?path={}\">Download</a></p>",
                    escape_q(&enc)
                );
            }
        });
    }
    html_page(200, "Shared folder", vec![], |out| {
        write_listing(out, token, &segments, &entries[1..], hide_download);
    })
}

fn escape_q(encoded_path: &str) -> String {
    // the path is already percent-encoded per segment; it goes into the query as one value
    let mut s = String::from("%2F");
    s.push_str(&encoded_path.replace('/', "%2F"));
    if encoded_path.is_empty() {
        s.clear();
    }
    s
}

fn write_listing(
    out: &mut String,
    token: &str,
    here: &[String],
    children: &[Entry],
    hide_download: bool,
) {
    out.push_str("<h1>Shared folder</h1><table>");
    if !here.is_empty() {
        let up = encode_path(&here[..here.len() - 1]);
        let _ = write!(
            out,
            "<tr><td><a href=\"/s/{token}?path={}\">..</a></td><td></td></tr>",
            escape_q(&up)
        );
    }
    for c in children {
        let mut p = here.to_vec();
        p.push(c.name.clone());
        let enc = escape_q(&encode_path(&p));
        if c.is_dir {
            let _ = write!(
                out,
                "<tr><td><a href=\"/s/{token}?path={enc}\">{}/</a></td><td class=\"n\"></td></tr>",
                escape_html(&c.name)
            );
        } else if hide_download || c.hide_download {
            let _ = write!(
                out,
                "<tr><td>{}</td><td class=\"n\">{} bytes</td></tr>",
                escape_html(&c.name),
                c.size
            );
        } else {
            let _ = write!(
                out,
                "<tr><td><a href=\"/s/{token}/d?path={enc}\">{}</a></td><td class=\"n\">{} bytes</td></tr>",
                escape_html(&c.name),
                c.size
            );
        }
    }
    out.push_str("</table>");
}

fn download(app: &App, req: &Request, token: &str, query: &str, ip: &str) -> Response {
    let Some(segments) = path_segments(query) else {
        return not_found();
    };
    let password = password_for(app, req, token);
    // ask first: the real name (also for a file share, whose path is empty), folders, and "hide download"
    let me = match app.up.propfind(token, &password, &segments, 0, ip) {
        Ok(mut e) => e.swap_remove(0),
        Err(e) => return dav_error(app, token, e),
    };
    if me.is_dir {
        return not_found();
    }
    let hide_download =
        match check_hide_download(app, token, &password, &segments, me.hide_download, ip) {
            Ok(h) => h,
            Err(e) => return dav_error(app, token, e),
        };
    if hide_download {
        return plain(403, "Downloading is disabled for this share");
    }
    let range = req
        .headers
        .iter()
        .find(|h| h.is("Range"))
        .map(|h| h.value.clone())
        .filter(|r| valid_range(r));
    let name = if me.name.is_empty() {
        segments
            .last()
            .cloned()
            .unwrap_or_else(|| "download".to_string())
    } else {
        me.name
    };
    let head = req.method == Method::Head;
    match app
        .up
        .get(token, &password, &segments, range.as_deref(), ip, head)
    {
        Ok(d) => {
            let mut h: Vec<Header> = vec![
                header("Content-Type", "application/octet-stream"),
                header("Content-Disposition", &disposition(&name)),
                header("Accept-Ranges", "bytes"),
                header("Cache-Control", "private, no-store"),
            ]
            .into_iter()
            .flatten()
            .collect();
            if let Some(cr) = d
                .content_range
                .as_deref()
                .and_then(|v| header("Content-Range", v))
            {
                h.push(cr);
            }
            let te_identity = req
                .headers
                .iter()
                .filter(|h| h.is("TE"))
                .any(|h| h.value.to_ascii_lowercase().contains("identity"));
            if d.length.is_none() && (req.version <= (1, 0) || te_identity) {
                drop(d);
                return plain(502, "The file server did not answer, try again later");
            }
            Response::new(
                d.status,
                with_security(h, CSP_FILE),
                Body::Stream {
                    reader: d.reader,
                    length: d.length,
                },
            )
        }
        Err(DavError::RangeNotSatisfiable(cr)) => {
            let mut r = plain(416, "Range not satisfiable");
            if let Some(h) = cr.as_deref().and_then(|v| header("Content-Range", v)) {
                r.add_header(h);
            }
            r
        }
        Err(e) => dav_error(app, token, e),
    }
}

fn unlock(app: &App, req: &mut Request, token: &str, ip: &str, client_key: &str) -> Response {
    if req
        .headers
        .iter()
        .any(|h| h.is("Sec-Fetch-Site") && !h.value.trim().eq_ignore_ascii_case("same-origin"))
    {
        return plain(403, "Forbidden");
    }
    if req.body_length().is_some_and(|l| l > 4096) {
        return unlock_form(token, true);
    }
    let body = match req.read_body_to_string(4096) {
        Ok(b) => b,
        Err(BodyError::TooLarge) => return unlock_form(token, true),
        Err(BodyError::Io) => return not_found(),
    };
    let Some(password) = body
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == "password")
        .and_then(|(_, v)| percent_decode(v, true))
    else {
        return unlock_form(token, true);
    };
    if password.is_empty() || password.len() > 512 {
        return unlock_form(token, true);
    }
    // check the submitted password first so a wrong password only hits Nextcloud once
    match app.up.propfind(token, &password, &[], 0, ip) {
        Ok(_) => {}
        Err(DavError::Unauthorized) => {
            app.note_password_required(token);
            return unlock_form(token, true);
        }
        Err(e) => return dav_error(app, token, e),
    }
    // a share that opens without a password gets no session; skip the probe if we already saw a 401 for this token
    if !app.is_known_password_required(token) {
        match app.up.propfind(token, "", &[], 0, ip) {
            Ok(_) => return see_other(token, None),
            Err(DavError::Unauthorized) => app.note_password_required(token),
            Err(e) => return dav_error(app, token, e),
        }
    }
    let Some(id) = app.sessions.create(token, &password, client_key) else {
        return plain(503, "Busy");
    };
    let cookie = format!(
        "ncsp_{token}={id}; Path=/s/{token}; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
        app.sessions.ttl_secs()
    );
    see_other(token, Some(&cookie))
}

/// 303 to the share page, optionally setting a cookie.
fn see_other(token: &str, cookie: Option<&str>) -> Response {
    let mut h: Vec<Header> = vec![
        header("Location", &format!("/s/{token}")),
        cookie.and_then(|c| header("Set-Cookie", c)),
        header("Cache-Control", "no-store"),
    ]
    .into_iter()
    .flatten()
    .collect();
    h = with_security(h, CSP_PAGE);
    Response::new(303, h, Body::Empty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_key_groups_ipv6_by_64_and_unwraps_mapped_v4() {
        assert_eq!(rate_limit_key("1.2.3.4"), "1.2.3.4");
        assert_eq!(rate_limit_key("::ffff:1.2.3.4"), "1.2.3.4");
        assert_eq!(
            rate_limit_key("2001:db8:abcd:0012::1"),
            "2001:db8:abcd:12::/64"
        );
        assert_eq!(
            rate_limit_key("2001:db8:abcd:0012:ffff:ffff:ffff:ffff"),
            "2001:db8:abcd:12::/64"
        );
        assert_ne!(
            rate_limit_key("2001:db8:abcd:12::1"),
            rate_limit_key("2001:db8:abcd:13::1")
        );
    }

    #[test]
    fn header_rejects_control_chars_and_accepts_normal_ascii() {
        assert!(header("Content-Type", "text/plain; charset=utf-8").is_some());
        assert!(header("X-Tab", "a\tb").is_some());
        for bad in ["a\rb", "a\nb", "a\0b", "a\r\nb", "a\x7fb"] {
            assert!(header("X-Test", bad).is_none(), "value {bad:?}");
            assert!(header(bad, "ok").is_none(), "name {bad:?}");
        }
        assert!(header("Bad Name", "ok").is_none());
    }
}
