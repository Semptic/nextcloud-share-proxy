//! nextcloud-share-proxy: serves Nextcloud public shares (`/s/<token>`) without exposing Nextcloud to the internet.
//! Nextcloud only ever receives requests this program builds itself (see dav.rs). Read-only: no upload, no editing.

mod dav;
mod session;
mod validate;

use dav::{DavError, Entry, Upstream};
use session::Sessions;
use std::io::{Cursor, Read};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};
use validate::{
    disposition, encode_path, escape_html, parse_path, percent_decode, valid_range, valid_token,
};

type Resp = Response<Box<dyn Read + Send + 'static>>;

const MAX_CONCURRENT: usize = 64;
const CSP_PAGE: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const CSP_FILE: &str = "sandbox; default-src 'none'";

struct App {
    up: Upstream,
    sessions: Sessions,
    trusted_proxy: Option<IpAddr>,
}

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn main() {
    let listen = env("NCSP_LISTEN", "127.0.0.1:8081");
    let upstream = env("NCSP_UPSTREAM", "http://127.0.0.1");
    let host = env("NCSP_UPSTREAM_HOST", "localhost");
    let trusted_proxy = std::env::var("NCSP_TRUSTED_PROXY")
        .ok()
        .and_then(|v| v.parse().ok());
    let ttl: u64 = env("NCSP_SESSION_SECONDS", "3600").parse().unwrap_or(3600);
    let app = Arc::new(App {
        up: Upstream::new(&upstream, &host),
        sessions: Sessions::new(Duration::from_secs(ttl)),
        trusted_proxy,
    });
    let server = Server::http(&listen).unwrap_or_else(|e| {
        eprintln!("cannot listen on {listen}: {e}");
        std::process::exit(1);
    });
    eprintln!("nextcloud-share-proxy listening on {listen}, upstream {upstream} as {host}");
    let active = Arc::new(AtomicUsize::new(0));
    for request in server.incoming_requests() {
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT {
            active.fetch_sub(1, Ordering::SeqCst);
            let _ = request.respond(plain(503, "Busy"));
            continue;
        }
        let (app, active) = (app.clone(), active.clone());
        std::thread::spawn(move || {
            handle(&app, request);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn header(name: &str, value: &str) -> Option<Header> {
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
    Response::new(
        StatusCode(status),
        with_security(h, CSP_PAGE),
        Box::new(Cursor::new(bytes)),
        Some(len),
        None,
    )
}

fn not_found() -> Resp {
    plain(404, "Not found")
}

fn client_ip(app: &App, req: &Request) -> String {
    let peer = req.remote_addr().map(|a| a.ip());
    if peer.is_some() && peer == app.trusted_proxy {
        let forwarded = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("X-Forwarded-For"))
            .and_then(|h| {
                h.value
                    .as_str()
                    .split(',')
                    .next()
                    .map(|s| s.trim().to_string())
            })
            .and_then(|s| s.parse::<IpAddr>().ok());
        if let Some(ip) = forwarded {
            return ip.to_string();
        }
    }
    peer.map_or_else(|| "127.0.0.1".to_string(), |p| p.to_string())
}

fn cookie_value(req: &Request, name: &str) -> Option<String> {
    let all = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Cookie"))?
        .value
        .as_str()
        .to_string();
    all.split(';')
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == key)
        .and_then(|(_, v)| percent_decode(v, true))
}

fn handle(app: &App, mut request: Request) {
    let url = request.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    let method = request.method().clone();
    let ip = client_ip(app, &request);
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let response = match (&method, parts.as_slice()) {
        (Method::Get, ["s", token]) if valid_token(token) => view(app, &request, token, query, &ip),
        (Method::Get, ["s", token, "d"]) if valid_token(token) => {
            download(app, &request, token, query, &ip)
        }
        (Method::Post, ["s", token, "unlock"]) if valid_token(token) => {
            unlock(app, &mut request, token, &ip)
        }
        _ => not_found(),
    };
    let _ = request.respond(response);
}

fn password_for(app: &App, req: &Request, token: &str) -> String {
    cookie_value(req, &format!("ncsp_{token}"))
        .and_then(|id| app.sessions.password(&id, token))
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
    let Some(segments) = parse_path(&query_param(query, "path").unwrap_or_default()) else {
        return not_found();
    };
    let password = password_for(app, req, token);
    let entries = match app.up.propfind(token, &password, &segments, 0, ip) {
        Ok(e) => e,
        Err(DavError::Unauthorized) => return unlock_form(token, false),
        Err(DavError::Forbidden) => return plain(403, "Forbidden"),
        Err(_) => return not_found(),
    };
    let me = &entries[0];
    let enc = encode_path(&segments);
    if !me.is_dir {
        let name = if me.name.is_empty() {
            "download".to_string()
        } else {
            me.name.clone()
        };
        let body = format!(
            "<h1>{}</h1><p>{} bytes</p><p><a href=\"/s/{token}/d?path={}\">Download</a></p>",
            escape_html(&name),
            me.size,
            escape_q(&enc)
        );
        return html(200, &name, &body, vec![]);
    }
    let children = match app.up.propfind(token, &password, &segments, 1, ip) {
        Ok(e) => e,
        Err(_) => return not_found(),
    };
    html(
        200,
        "Shared folder",
        &listing(token, &segments, &children[1.min(children.len())..]),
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

fn listing(token: &str, here: &[String], children: &[Entry]) -> String {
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
        } else {
            rows.push_str(&format!("<tr><td><a href=\"/s/{token}/d?path={enc}\">{}</a></td><td class=\"n\">{} bytes</td></tr>", escape_html(&c.name), c.size));
        }
    }
    format!("<h1>Shared folder</h1><table>{rows}</table>")
}

fn download(app: &App, req: &Request, token: &str, query: &str, ip: &str) -> Resp {
    let Some(segments) = parse_path(&query_param(query, "path").unwrap_or_default()) else {
        return not_found();
    };
    let password = password_for(app, req, token);
    let range = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Range"))
        .map(|h| h.value.as_str().to_string())
        .filter(|r| valid_range(r));
    let name = segments
        .last()
        .cloned()
        .unwrap_or_else(|| "download".to_string());
    match app
        .up
        .get(token, &password, &segments, range.as_deref(), ip)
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
            let reader: Box<dyn Read + Send> = Box::new(d.reader);
            Response::new(
                StatusCode(d.status),
                with_security(h, CSP_FILE),
                reader,
                d.length.map(|l| l as usize),
                None,
            )
        }
        Err(DavError::Unauthorized) => unlock_form(token, false),
        Err(DavError::Forbidden) => plain(403, "Forbidden"),
        Err(_) => not_found(),
    }
}

fn unlock(app: &App, req: &mut Request, token: &str, ip: &str) -> Resp {
    let mut body = String::new();
    if req
        .as_reader()
        .take(4096)
        .read_to_string(&mut body)
        .is_err()
    {
        return not_found();
    }
    let Some(password) = body
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == "password")
        .and_then(|(_, v)| percent_decode(v, true))
    else {
        return unlock_form(token, true);
    };
    if password.is_empty()
        || password.len() > 512
        || app.up.propfind(token, &password, &[], 0, ip).is_err()
    {
        return unlock_form(token, true);
    }
    let Some(id) = app.sessions.create(token, &password) else {
        return plain(503, "Busy");
    };
    let cookie = format!(
        "ncsp_{token}={id}; Path=/s/{token}; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
        app.sessions.ttl_secs()
    );
    let mut h: Vec<Header> = vec![
        header("Location", &format!("/s/{token}")),
        header("Set-Cookie", &cookie),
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
