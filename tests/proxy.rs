use std::io::{Read, Write};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOKEN: &str = "abcdefghijklmno";
type Log = Arc<Mutex<Vec<(String, String, Vec<(String, String)>)>>>;

const PTOKEN: &str = "pppppppppppppppp";
const PTOKEN2: &str = "qqqqqqqqqqqqqqqq";
/// a share with "hide download" set
const HTOKEN: &str = "hhhhhhhhhhhhhhh";
/// an upload-only File Drop share (returns 405 on PROPFIND)
const DTOKEN: &str = "ddddddddddddddd";
/// a throttled share (returns 429)
const RTOKEN: &str = "rrrrrrrrrrrrrrr";
/// larger than tiny_http's 32 KiB default chunked_threshold
const BIG_LEN: usize = 40 * 1024;

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A fake Nextcloud: records (method, url, headers) of every request it gets.
fn fake_upstream(log: Log) -> u16 {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for req in server.incoming_requests() {
            let hdrs: Vec<(String, String)> = req
                .headers()
                .iter()
                .map(|h| (h.field.to_string(), h.value.to_string()))
                .collect();
            let auth = hdrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.clone());
            let xrw = hdrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-requested-with"))
                .map(|(_, v)| v.as_str());
            let url = req.url().to_string();
            let method = req.method().to_string();
            log.lock()
                .unwrap()
                .push((method.clone(), url.clone(), hdrs.clone()));
            if method != "GET" && xrw != Some("XMLHttpRequest") {
                let _ = req.respond(tiny_http::Response::empty(401));
                continue;
            }
            let matches_token = |t: &str| {
                let p = format!("/public.php/dav/files/{t}");
                url == p || url.starts_with(&format!("{p}/"))
            };
            // "pppp...:secret" -> cHBwcHBwcHBwcHBwcHBwcDpzZWNyZXQ=
            if matches_token(DTOKEN) {
                let _ = req.respond(tiny_http::Response::empty(405));
                continue;
            }
            if matches_token(RTOKEN) {
                let _ = req.respond(tiny_http::Response::empty(429));
                continue;
            }
            let protected = matches_token(PTOKEN);
            let protected2 = matches_token(PTOKEN2);
            let hidden = matches_token(HTOKEN);
            let open = matches_token(TOKEN);
            if !protected && !protected2 && !hidden && !open {
                let status = if auth.is_some() { 401 } else { 404 };
                let _ = req.respond(tiny_http::Response::empty(status));
                continue;
            }
            if protected && auth.as_deref() != Some("Basic cHBwcHBwcHBwcHBwcHBwcDpzZWNyZXQ=") {
                let _ = req.respond(tiny_http::Response::empty(401));
                continue;
            }
            if protected2 {
                let _ = req.respond(tiny_http::Response::empty(401));
                continue;
            }
            let base = format!(
                "/public.php/dav/files/{}",
                if protected {
                    PTOKEN
                } else if hidden {
                    HTOKEN
                } else {
                    TOKEN
                }
            );
            if !url.starts_with(&base) {
                let _ = req.respond(tiny_http::Response::empty(404));
                continue;
            }
            let rest = &url[base.len()..];
            if req.method().as_str() == "PROPFIND" {
                let res = |href: &str, dir: bool, size: u64| {
                    format!("<d:response><d:href>{href}</d:href><d:propstat><d:prop><d:resourcetype>{}</d:resourcetype><d:getcontentlength>{size}</d:getcontentlength><nc:hide-download>{hidden}</nc:hide-download></d:prop></d:propstat></d:response>", if dir { "<d:collection/>" } else { "" })
                };
                let body = match rest {
                    "" | "/" => format!(
                        "<d:multistatus xmlns:d=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">{}{}{}</d:multistatus>",
                        res(&format!("{base}/"), true, 0),
                        res(&format!("{base}/a%20%3Cb%3E.txt"), false, 5),
                        res(&format!("{base}/sub/"), true, 0)
                    ),
                    "/a%20%3Cb%3E.txt" => format!(
                        "<d:multistatus xmlns:d=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">{}</d:multistatus>",
                        res(&format!("{base}/a%20%3Cb%3E.txt"), false, 5)
                    ),
                    "/big.bin" => format!(
                        "<d:multistatus xmlns:d=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">{}</d:multistatus>",
                        res(&format!("{base}/big.bin"), false, BIG_LEN as u64)
                    ),
                    "/chunked.bin" => format!(
                        "<d:multistatus xmlns:d=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">{}</d:multistatus>",
                        res(&format!("{base}/chunked.bin"), false, 7)
                    ),
                    _ => {
                        let _ = req.respond(tiny_http::Response::empty(404));
                        continue;
                    }
                };
                let _ = req.respond(tiny_http::Response::from_string(body).with_status_code(207));
            } else if rest == "/a%20%3Cb%3E.txt" {
                let range = req
                    .headers()
                    .iter()
                    .find(|h| h.field.equiv("Range"))
                    .map(|h| h.value.to_string());
                if range.as_deref() == Some("bytes=100-") {
                    let cr = tiny_http::Header::from_bytes("Content-Range", "bytes */5").unwrap();
                    let _ = req.respond(tiny_http::Response::empty(416).with_header(cr));
                } else {
                    let _ = req.respond(tiny_http::Response::from_string("hello"));
                }
            } else if rest == "/big.bin" {
                let resp = tiny_http::Response::new(
                    tiny_http::StatusCode(200),
                    vec![],
                    std::io::Cursor::new(vec![b'x'; BIG_LEN]),
                    Some(BIG_LEN),
                    None,
                )
                .with_chunked_threshold(usize::MAX);
                let _ = req.respond(resp);
            } else if rest == "/chunked.bin" {
                let resp = tiny_http::Response::new(
                    tiny_http::StatusCode(200),
                    vec![],
                    std::io::Cursor::new(b"chunked".to_vec()),
                    None,
                    None,
                );
                let _ = req.respond(resp);
            } else {
                let _ = req.respond(tiny_http::Response::empty(404));
            }
        }
    });
    port
}

fn start() -> (Guard, u16, Log) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let up = fake_upstream(log.clone());
    let port = free_port();
    let child = Command::new(env!("CARGO_BIN_EXE_nextcloud-share-proxy"))
        .env("NCSP_LISTEN", format!("127.0.0.1:{port}"))
        .env("NCSP_UPSTREAM", format!("http://127.0.0.1:{up}"))
        .env("NCSP_UPSTREAM_HOST", "my.example")
        .env("NCSP_TRUSTED_PROXY", "127.0.0.1")
        .spawn()
        .unwrap();
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    (Guard(child), port, log)
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().redirects(0).build()
}

fn get(port: u16, path: &str) -> (u16, Vec<(String, String)>, String) {
    let r = match agent()
        .get(&format!("http://127.0.0.1:{port}{path}"))
        .set("Cookie", "nc_session=SECRETSESSION")
        .call()
    {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => panic!("{e}"),
    };
    let status = r.status();
    let headers = r
        .headers_names()
        .iter()
        .map(|n| (n.clone(), r.header(n).unwrap().to_string()))
        .collect();
    let mut body = String::new();
    r.into_reader().read_to_string(&mut body).unwrap();
    (status, headers, body)
}

#[test]
fn lists_a_folder_and_escapes_names() {
    let (_g, port, _) = start();
    let (status, headers, body) = get(port, &format!("/s/{TOKEN}"));
    assert_eq!(status, 200);
    assert!(body.contains("a &lt;b&gt;.txt"), "{body}");
    assert!(!body.contains("<b>"));
    assert!(headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-security-policy")
            && v.contains("default-src 'none'")));
}

#[test]
fn download_is_an_attachment_and_sandboxed() {
    let (_g, port, _) = start();
    let (status, headers, body) = get(port, &format!("/s/{TOKEN}/d?path=%2Fa%20%3Cb%3E.txt"));
    assert_eq!(status, 200);
    assert_eq!(body, "hello");
    let h = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    assert!(h("content-disposition").starts_with("attachment;"));
    assert_eq!(h("content-type"), "application/octet-stream");
    assert!(h("content-security-policy").starts_with("sandbox"));
    assert_eq!(h("x-content-type-options"), "nosniff");
}

#[test]
fn everything_else_is_404_and_never_reaches_upstream() {
    let (_g, port, log) = start();
    for p in [
        "/",
        "/login",
        "/index.php/login",
        "/ocs/v2.php/x",
        "/remote.php/dav",
        "/s/sh%2Ert",
        "/s/abc.efghijklmno",
        "/public.php/dav/files/abcdefghijklmno/",
        "/apps/files_sharing/x",
        &format!("/s/{TOKEN}/d?path=%2F..%2F..%2Fetc"),
        &format!("/s/{TOKEN}/d?path=%2F%2e%2e%2Fx"),
        &format!("/s/{TOKEN}?path=a%5Cb"),
        &format!("/s/{TOKEN}?path=%zz"),
        &format!("/s/{TOKEN}/d?path=%zz"),
        &format!("/s/{TOKEN}/authenticate"),
        &format!("/s/{TOKEN}/download"),
    ] {
        assert_eq!(get(port, p).0, 404, "{p}");
    }
    assert!(
        log.lock().unwrap().is_empty(),
        "upstream was contacted: {:?}",
        log.lock().unwrap()
    );
}

#[test]
fn upstream_gets_no_client_cookie_and_only_dav_requests() {
    let (_g, port, log) = start();
    get(port, &format!("/s/{TOKEN}"));
    get(port, &format!("/s/{TOKEN}/d?path=%2Fa%20%3Cb%3E.txt"));
    let log = log.lock().unwrap();
    assert!(!log.is_empty());
    for (method, url, hdrs) in log.iter() {
        assert!(method == "PROPFIND" || method == "GET");
        assert!(
            url.starts_with(&format!("/public.php/dav/files/{TOKEN}")),
            "{url}"
        );
        assert!(
            !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie")),
            "cookie forwarded"
        );
        assert!(
            !hdrs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization")),
            "authorization sent on unauthenticated request: {hdrs:?}"
        );
        assert!(
            hdrs.iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-requested-with") && v == "XMLHttpRequest"),
            "missing X-Requested-With: XMLHttpRequest: {hdrs:?}"
        );
        assert!(hdrs
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("host") && v == "my.example"));
    }
}

#[test]
fn nonexistent_share_returns_404_not_401() {
    let (_g, port, log) = start();
    let (status, _, _) = get(port, "/s/nonexistenttoken");
    assert_eq!(status, 404);
    let log = log.lock().unwrap();
    assert_eq!(log.len(), 1);
    let (method, url, hdrs) = &log[0];
    assert_eq!(method, "PROPFIND");
    assert_eq!(url, "/public.php/dav/files/nonexistenttoken");
    assert!(
        !hdrs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization")),
        "unexpected Authorization header: {hdrs:?}"
    );
    assert!(
        hdrs.iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-requested-with") && v == "XMLHttpRequest"),
        "missing X-Requested-With: {hdrs:?}"
    );
}

#[test]
fn password_flow() {
    let (_g, port, log) = start();
    let (status, _, body) = get(port, &format!("/s/{PTOKEN}"));
    assert_eq!(status, 401);
    assert!(body.contains("type=\"password\""));
    log.lock().unwrap().clear();
    // wrong password hits upstream only once (no extra empty-password probe)
    let wrong = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
        .send_string("password=nope");
    assert!(matches!(wrong, Err(ureq::Error::Status(401, _))));
    assert_eq!(log.lock().unwrap().len(), 1);
    log.lock().unwrap().clear();
    // right password sets a host-only session cookie, never the password, and skips redundant probe
    let ok = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
        .send_string("password=secret")
        .unwrap();
    assert_eq!(ok.status(), 303);
    assert_eq!(log.lock().unwrap().len(), 1);
    let cookie = ok.header("Set-Cookie").unwrap().to_string();
    assert!(
        cookie.contains("HttpOnly")
            && cookie.contains("Secure")
            && cookie.contains("SameSite=Strict")
    );
    assert!(!cookie.contains("Domain") && !cookie.contains("secret"));
    let pair = cookie.split(';').next().unwrap().to_string();
    let opened = agent()
        .get(&format!("http://127.0.0.1:{port}/s/{PTOKEN}"))
        .set("Cookie", &pair)
        .call()
        .unwrap();
    assert_eq!(opened.status(), 200);
    // the same cookie does not unlock another password-protected share
    let other = agent()
        .get(&format!("http://127.0.0.1:{port}/s/{PTOKEN2}"))
        .set("Cookie", &pair)
        .call();
    assert!(matches!(other, Err(ureq::Error::Status(401, _))));
    // also works when the session cookie arrives in a second Cookie header (e.g. HTTP/2 proxy)
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let raw_req = format!(
        "GET /s/{PTOKEN} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: nc_session=other\r\nCookie: {pair}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(raw_req.as_bytes()).unwrap();
    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp).unwrap();
    assert!(
        raw_resp.starts_with("HTTP/1.1 200"),
        "expected 200 with split Cookie headers, got: {raw_resp}"
    );
}

fn request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (u16, Vec<(String, String)>) {
    let mut req = agent().request(method, &format!("http://127.0.0.1:{port}{path}"));
    for (k, v) in headers {
        req = req.set(k, v);
    }
    let r = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => panic!("{e}"),
    };
    let headers = r
        .headers_names()
        .iter()
        .map(|n| (n.clone(), r.header(n).unwrap().to_string()))
        .collect();
    (r.status(), headers)
}

#[test]
fn forwards_the_address_the_trusted_proxy_appended() {
    let (_g, port, log) = start();
    request(
        port,
        "GET",
        &format!("/s/{TOKEN}"),
        &[("X-Forwarded-For", "6.6.6.6, 1.2.3.4")],
    );
    let log = log.lock().unwrap();
    let xff: Vec<&String> = log
        .iter()
        .flat_map(|(_, _, h)| h.iter())
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for"))
        .map(|(_, v)| v)
        .collect();
    assert!(
        !xff.is_empty() && xff.iter().all(|v| v.as_str() == "1.2.3.4"),
        "{xff:?}"
    );
}

#[test]
fn head_and_unsatisfiable_ranges() {
    let (_g, port, _) = start();
    let file = format!("/s/{TOKEN}/d?path=%2Fa%20%3Cb%3E.txt");
    let (status, headers) = request(port, "HEAD", &file, &[]);
    assert_eq!(status, 200);
    assert!(headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-disposition")
            && v.contains("filename=\"a _b_.txt\"")));
    let (status, headers) = request(port, "GET", &file, &[("Range", "bytes=100-")]);
    assert_eq!(status, 416);
    assert!(headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("content-range") && v == "bytes */5"));
}

#[test]
fn hidden_downloads_are_refused() {
    let (_g, port, _) = start();
    let (status, _, body) = get(port, &format!("/s/{HTOKEN}"));
    assert_eq!(status, 200);
    assert!(!body.contains("/d?path="), "{body}");
    let (status, _, _) = get(port, &format!("/s/{HTOKEN}/d?path=%2Fa%20%3Cb%3E.txt"));
    assert_eq!(status, 403);
}

#[test]
fn unlocking_a_share_without_password_creates_no_session() {
    let (_g, port, _) = start();
    let r = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{TOKEN}/unlock"))
        .send_string("password=anything")
        .unwrap();
    assert_eq!(r.status(), 303);
    assert!(r.header("Set-Cookie").is_none());
}

#[test]
fn large_download_preserves_content_length() {
    let (_g, port, _) = start();
    let path = format!("/s/{TOKEN}/d?path=%2Fbig.bin");
    for method in ["HEAD", "GET"] {
        let (status, headers) = request(port, method, &path, &[]);
        assert_eq!(status, 200, "{method}");
        assert!(
            headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-length")
                    && v == &BIG_LEN.to_string()),
            "{method} missing Content-Length: {headers:?}"
        );
    }
}

#[test]
fn invalid_trusted_proxy_stops_startup() {
    let port = free_port();
    let status = Command::new(env!("CARGO_BIN_EXE_nextcloud-share-proxy"))
        .env("NCSP_LISTEN", format!("127.0.0.1:{port}"))
        .env("NCSP_TRUSTED_PROXY", "not-an-ip")
        .status()
        .unwrap();
    assert!(!status.success());
}

#[test]
fn unlock_rejects_cross_site_fetch_metadata() {
    let (_g, port, log) = start();
    let cross = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
        .set("Sec-Fetch-Site", "cross-site")
        .send_string("password=secret");
    assert!(matches!(cross, Err(ureq::Error::Status(403, _))));
    assert!(
        log.lock().unwrap().is_empty(),
        "upstream was contacted: {:?}",
        log.lock().unwrap()
    );

    let same = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
        .set("Sec-Fetch-Site", "same-origin")
        .send_string("password=secret")
        .unwrap();
    assert_eq!(same.status(), 303);
    assert!(same.header("Set-Cookie").is_some());
}

#[test]
fn oversized_unlock_body_does_not_contact_upstream() {
    let (_g, port, log) = start();
    let payload = format!("padding={}&password=secret", "a".repeat(4096));
    assert!(payload.len() > 4096);
    let resp = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
        .send_string(&payload);
    assert!(matches!(resp, Err(ureq::Error::Status(401, _))));
    assert!(
        log.lock().unwrap().is_empty(),
        "upstream was contacted: {:?}",
        log.lock().unwrap()
    );
}

#[test]
fn invalid_upstream_and_host_stop_startup() {
    for bad_upstream in ["https://example.com", "not-a-url"] {
        let port = free_port();
        let status = Command::new(env!("CARGO_BIN_EXE_nextcloud-share-proxy"))
            .env("NCSP_LISTEN", format!("127.0.0.1:{port}"))
            .env("NCSP_UPSTREAM", bad_upstream)
            .status()
            .unwrap();
        assert!(!status.success(), "expected failure for {bad_upstream:?}");
    }
    for bad_host in ["", "bad/host", "bad host"] {
        let port = free_port();
        let status = Command::new(env!("CARGO_BIN_EXE_nextcloud-share-proxy"))
            .env("NCSP_LISTEN", format!("127.0.0.1:{port}"))
            .env("NCSP_UPSTREAM_HOST", bad_host)
            .status()
            .unwrap();
        assert!(!status.success(), "expected failure for host {bad_host:?}");
    }
}

#[test]
fn file_drop_405_and_throttled_429_are_mapped() {
    let (_g, port, _) = start();
    assert_eq!(get(port, &format!("/s/{DTOKEN}")).0, 403);
    assert_eq!(get(port, &format!("/s/{RTOKEN}")).0, 429);
}

#[test]
fn unknown_length_download_refuses_identity_buffering() {
    let (_g, port, _) = start();
    let path = format!("/s/{TOKEN}/d?path=%2Fchunked.bin");
    // HTTP/1.1 without TE: identity streams chunked
    let (status, _, body) = get(port, &path);
    assert_eq!(status, 200);
    assert_eq!(body, "chunked");

    // TE: identity with unknown upstream Content-Length is refused instead of buffering in RAM
    let (status, _) = request(port, "GET", &path, &[("TE", "identity")]);
    assert_eq!(status, 502);

    // HTTP/1.0 with unknown upstream Content-Length is also refused instead of buffering in RAM
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let raw_req = format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    stream.write_all(raw_req.as_bytes()).unwrap();
    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp).unwrap();
    assert!(
        raw_resp.starts_with("HTTP/1.0 502"),
        "expected HTTP/1.0 502, got: {raw_resp}"
    );
}
