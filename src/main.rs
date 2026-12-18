//! nextcloud-share-proxy: serves Nextcloud public shares (`/s/<token>`) without exposing Nextcloud to the internet.
//! Nextcloud only ever receives requests this program builds itself (see dav.rs). Read-only: no upload, no editing.

use nextcloud_share_proxy::{dav, session, validate};

use dav::{DavError, Entry, Upstream};
use session::Sessions;
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};
use validate::{
    disposition, encode_path, escape_html, parse_path, percent_decode, valid_range, valid_token,
};

type Resp = Response<Box<dyn Read + Send + 'static>>;

const MAX_CONCURRENT: usize = 64;
/// Extra worker threads dedicated to replying `503 Busy` when all `MAX_CONCURRENT` slots are taken,
/// so overload never spawns unbounded OS threads.
const BUSY_WORKERS: usize = 16;
/// Requests one client address may have running at once, so a few clients cannot hold every slot.
const MAX_PER_CLIENT: usize = 8;
/// Socket write timeout for client connections: clients that stop reading a download are dropped after this long.
/// (Read timeouts are not set on the listener because `SO_RCVTIMEO` on a listening socket also times out `accept(2)`
/// on Linux, which exits tiny_http's accept loop.)
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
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

/// Holds one of the global `MAX_CONCURRENT` slots until dropped.
struct ActiveSlot<'a> {
    active: &'a AtomicUsize,
}

impl<'a> ActiveSlot<'a> {
    fn take(active: &'a AtomicUsize) -> Option<Self> {
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT {
            active.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(ActiveSlot { active })
    }
}

impl Drop for ActiveSlot<'_> {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Holds one of a client's MAX_PER_CLIENT slots until dropped.
struct ClientSlot<'a> {
    app: &'a App,
    ip: String,
}

impl<'a> ClientSlot<'a> {
    fn take(app: &'a App, ip: &str) -> Option<Self> {
        let mut m = app.per_client.lock().ok()?;
        let n = m.entry(ip.to_string()).or_insert(0);
        if *n >= MAX_PER_CLIENT {
            return None;
        }
        *n += 1;
        Some(ClientSlot {
            app,
            ip: ip.to_string(),
        })
    }
}

impl Drop for ClientSlot<'_> {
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
    let server = listen_with_write_timeout(&listen)
        .and_then(|l| Server::from_listener(l, None).map_err(|e| e.to_string()))
        .unwrap_or_else(|e| {
            eprintln!("cannot listen on {listen}: {e}");
            std::process::exit(1);
        });
    eprintln!("nextcloud-share-proxy listening on {listen}, upstream {upstream} as {host}");
    let server = Arc::new(server);
    let active = Arc::new(AtomicUsize::new(0));
    let total_workers = MAX_CONCURRENT + BUSY_WORKERS;
    for _ in 1..total_workers {
        let (server, app, active) = (server.clone(), app.clone(), active.clone());
        std::thread::spawn(move || worker(&server, &app, &active));
    }
    worker(&server, &app, &active);
}

fn worker(server: &Server, app: &App, active: &AtomicUsize) {
    loop {
        let request = match server.recv() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("accept failed, exiting: {e}");
                std::process::exit(1);
            }
        };
        let Some(_slot) = ActiveSlot::take(active) else {
            let _ = request.respond(plain(503, "Busy"));
            continue;
        };
        handle(app, request);
    }
}

/// A listening socket with a write timeout, since tiny_http sets none on client connections itself. Linux copies
/// `SO_SNDTIMEO` from the listener to accepted sockets; macOS does not, and `SO_RCVTIMEO` must not be set on the
/// listener because Linux applies it to `accept(2)` too (which would exit tiny_http's accept thread on idle).
fn listen_with_write_timeout(addr: &str) -> Result<TcpListener, String> {
    use socket2::{Domain, Socket, Type};
    let addr: SocketAddr = addr.parse().map_err(|e| format!("{e}"))?;
    let socket =
        Socket::new(Domain::for_address(addr), Type::STREAM, None).map_err(|e| e.to_string())?;
    socket.set_reuse_address(true).map_err(|e| e.to_string())?;
    socket
        .set_write_timeout(Some(CLIENT_WRITE_TIMEOUT))
        .map_err(|e| e.to_string())?;
    socket.bind(&addr.into()).map_err(|e| e.to_string())?;
    socket.listen(1024).map_err(|e| e.to_string())?;
    Ok(socket.into())
}

fn header(name: &str, value: &str) -> Option<Header> {
    if name.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return None;
    }
    Header::from_bytes(name.as_bytes(), value.as_bytes()).ok()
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

fn plain(status: u16, text: &str) -> Resp {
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
    let body = text.as_bytes().to_vec();
    let len = body.len();
    Response::new(
        StatusCode(status),
        h,
        Box::new(Cursor::new(body)),
        Some(len),
        None,
    )
}

fn html(status: u16, title: &str, body: &str, extra: Vec<Header>) -> Resp {
    let page = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title><style>body{{font:16px system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem}}table{{width:100%;border-collapse:collapse}}td,th{{padding:.4rem .5rem;border-bottom:1px solid #8884;text-align:left}}td.n{{text-align:right;white-space:nowrap}}input,button{{font:inherit;padding:.4rem .6rem}}.err{{color:#b00020}}</style></head><body>{}</body></html>",
        escape_html(title),
        body
    );
    let mut h: Vec<Header> = vec![
        header("Content-Type", "text/html; charset=utf-8"),
        header("Cache-Control", "no-store"),
    ]
    .into_iter()
    .flatten()
    .collect();
    h.extend(extra);
    let bytes = page.into_bytes();
    let len = bytes.len();
    let reader: Box<dyn Read + Send> = Box::new(Cursor::new(bytes));
    Response::new(
        StatusCode(status),
        with_security(h, CSP_PAGE),
        reader,
        Some(len),
        None,
    )
    .with_chunked_threshold(usize::MAX)
}

fn not_found() -> Resp {
    plain(404, "Not found")
}

fn client_ip(app: &App, req: &Request) -> String {
    let peer = req.remote_addr().map(|a| canonical_ip(a.ip()));
    if peer.is_some() && peer == app.trusted_proxy {
        // the trusted proxy appends the address it saw; everything before that is whatever the client sent
        let forwarded = req
            .headers()
            .iter()
            .rfind(|h| h.field.equiv("X-Forwarded-For"))
            .and_then(|h| {
                h.value
                    .as_str()
                    .rsplit(',')
                    .next()
                    .map(|s| s.trim().to_string())
            })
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

fn handle(app: &App, mut request: Request) {
    let url = request.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    let method = request.method().clone();
    let ip = client_ip(app, &request);
    let key = rate_limit_key(&ip);
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let Some(_slot) = ClientSlot::take(app, &key) else {
        let _ = request.respond(plain(503, "Busy"));
        return;
    };
    let read = matches!(method, Method::Get | Method::Head);
    let response = match (&method, parts.as_slice()) {
        (_, ["s", token]) if read && valid_token(token) => view(app, &request, token, query, &ip),
        (_, ["s", token, "d"]) if read && valid_token(token) => {
            download(app, &request, token, query, &ip)
        }
        (Method::Post, ["s", token, "unlock"]) if valid_token(token) => {
            unlock(app, &mut request, token, &ip, &key)
        }
        _ => not_found(),
    };
    let _ = request.respond(response);
}

/// The page for an upstream error. A 401 asks for the password.
fn dav_error(app: &App, token: &str, e: DavError) -> Resp {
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
    req.headers()
        .iter()
        .filter(|h| h.field.equiv("Cookie"))
        .flat_map(|h| h.value.as_str().split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .filter(|(k, _)| *k == cookie_name)
        .find_map(|(_, v)| app.sessions.password(v, token))
        .unwrap_or_default()
}

fn unlock_form(token: &str, wrong: bool) -> Resp {
    let msg = if wrong {
        "<p class=\"err\">That password is not correct.</p>"
    } else {
        ""
    };
    let body = format!(
        "<h1>Password required</h1>{msg}<form method=\"post\" action=\"/s/{token}/unlock\"><p><input type=\"password\" name=\"password\" autocomplete=\"current-password\" autofocus required> <button>Open</button></p></form>"
    );
    html(401, "Password required", &body, vec![])
}

fn view(app: &App, req: &Request, token: &str, query: &str, ip: &str) -> Resp {
    let Some(segments) = path_segments(query) else {
        return not_found();
    };
    let password = password_for(app, req, token);
    let entries = match app.up.propfind(token, &password, &segments, 1, ip) {
        Ok(e) => e,
        Err(e) => return dav_error(app, token, e),
    };
    let me = &entries[0];
    let enc = encode_path(&segments);
    if !me.is_dir {
        let name = if me.name.is_empty() {
            "download".to_string()
        } else {
            me.name.clone()
        };
        let link = if me.hide_download {
            "<p>Downloading is disabled for this share.</p>".to_string()
        } else {
            format!(
                "<p><a href=\"/s/{token}/d?path={}\">Download</a></p>",
                escape_q(&enc)
            )
        };
        let body = format!(
            "<h1>{}</h1><p>{} bytes</p>{link}",
            escape_html(&name),
            me.size
        );
        return html(200, &name, &body, vec![]);
    }
    html(
        200,
        "Shared folder",
        &listing(token, &segments, &entries[1..], me.hide_download),
        vec![],
    )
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

fn listing(token: &str, here: &[String], children: &[Entry], hide_download: bool) -> String {
    let mut rows = String::new();
    if !here.is_empty() {
        let up = encode_path(&here[..here.len() - 1]);
        rows.push_str(&format!(
            "<tr><td><a href=\"/s/{token}?path={}\">..</a></td><td></td></tr>",
            escape_q(&up)
        ));
    }
    for c in children {
        let mut p = here.to_vec();
        p.push(c.name.clone());
        let enc = escape_q(&encode_path(&p));
        if c.is_dir {
            rows.push_str(&format!(
                "<tr><td><a href=\"/s/{token}?path={enc}\">{}/</a></td><td class=\"n\"></td></tr>",
                escape_html(&c.name)
            ));
        } else if hide_download || c.hide_download {
            rows.push_str(&format!(
                "<tr><td>{}</td><td class=\"n\">{} bytes</td></tr>",
                escape_html(&c.name),
                c.size
            ));
        } else {
            rows.push_str(&format!("<tr><td><a href=\"/s/{token}/d?path={enc}\">{}</a></td><td class=\"n\">{} bytes</td></tr>", escape_html(&c.name), c.size));
        }
    }
    format!("<h1>Shared folder</h1><table>{rows}</table>")
}

fn download(app: &App, req: &Request, token: &str, query: &str, ip: &str) -> Resp {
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
    if me.hide_download {
        return plain(403, "Downloading is disabled for this share");
    }
    let range = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Range"))
        .map(|h| h.value.as_str().to_string())
        .filter(|r| valid_range(r));
    let name = if me.name.is_empty() {
        segments
            .last()
            .cloned()
            .unwrap_or_else(|| "download".to_string())
    } else {
        me.name
    };
    let head = *req.method() == Method::Head;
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
            let length = d.length.and_then(|l| usize::try_from(l).ok());
            // tiny_http buffers unknown-length bodies in RAM when framing falls back to identity
            let te_identity = req
                .headers()
                .iter()
                .filter(|h| h.field.equiv("TE"))
                .any(|h| h.value.as_str().to_ascii_lowercase().contains("identity"));
            if length.is_none() && (*req.http_version() <= (1, 0) || te_identity) {
                drop(d);
                return plain(502, "The file server did not answer, try again later");
            }
            let reader: Box<dyn Read + Send> = Box::new(d.reader);
            let resp = Response::new(
                StatusCode(d.status),
                with_security(h, CSP_FILE),
                reader,
                length,
                None,
            );
            // keep Content-Length instead of switching to chunked encoding above tiny_http's 32 KiB default
            if length.is_some() {
                resp.with_chunked_threshold(usize::MAX)
            } else {
                resp
            }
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

fn unlock(app: &App, req: &mut Request, token: &str, ip: &str, client_key: &str) -> Resp {
    if req.headers().iter().any(|h| {
        h.field.equiv("Sec-Fetch-Site")
            && h.value.as_str().trim().eq_ignore_ascii_case("cross-site")
    }) {
        return plain(403, "Forbidden");
    }
    if req.body_length().is_some_and(|l| l > 4096) {
        return unlock_form(token, true);
    }
    let mut body = String::new();
    if req
        .as_reader()
        .take(4097)
        .read_to_string(&mut body)
        .is_err()
    {
        return not_found();
    }
    if body.len() > 4096 {
        return unlock_form(token, true);
    }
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
fn see_other(token: &str, cookie: Option<&str>) -> Resp {
    let mut h: Vec<Header> = vec![
        header("Location", &format!("/s/{token}")),
        cookie.and_then(|c| header("Set-Cookie", c)),
        header("Cache-Control", "no-store"),
    ]
    .into_iter()
    .flatten()
    .collect();
    h = with_security(h, CSP_PAGE);
    Response::new(
        StatusCode(303),
        h,
        Box::new(Cursor::new(Vec::new())),
        Some(0),
        None,
    )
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
