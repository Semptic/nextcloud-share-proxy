use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOKEN: &str = "abcdefghijklmno";
type Log = Arc<Mutex<Vec<(String, String, Vec<(String, String)>)>>>;

const PTOKEN: &str = "pppppppppppppppp";
const PTOKEN2: &str = "qqqqqqqqqqqqqqqq";
/// a share with "hide download" set
const HTOKEN: &str = "hhhhhhhhhhhhhhh";
/// a folder share with "hide download" set only on the root entry (omitted on children)
const HROOTTOKEN: &str = "hroothroothroot";
/// an upload-only File Drop share (returns 405 on PROPFIND)
const DTOKEN: &str = "ddddddddddddddd";
/// a throttled share (returns 429)
const RTOKEN: &str = "rrrrrrrrrrrrrrr";
/// brute-force protection of Nextcloud: 503 with MaxDelayReached
const BTOKEN: &str = "bbbbbbbbbbbbbbb";
/// an unknown share token without a password: 503 around NotFound
const NTOKEN: &str = "nnnnnnnnnnnnnnn";
/// a 503 for another reason (maintenance)
const STOKEN: &str = "sssssssssssssss";
/// larger than tiny_http's 32 KiB default chunked_threshold
const BIG_LEN: usize = 40 * 1024;

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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
            if matches_token(BTOKEN) {
                let body = "<d:error xmlns:d=\"DAV:\"><s:exception>OCP\\Security\\Bruteforce\\MaxDelayReached</s:exception></d:error>";
                let _ = req.respond(tiny_http::Response::from_string(body).with_status_code(503));
                continue;
            }
            if matches_token(NTOKEN) {
                let body = "<d:error xmlns:d=\"DAV:\"><s:exception>Sabre\\DAV\\Exception\\ServiceUnavailable</s:exception><s:message>Sabre\\DAV\\Exception\\NotFound: </s:message></d:error>";
                let _ = req.respond(tiny_http::Response::from_string(body).with_status_code(503));
                continue;
            }
            if matches_token(STOKEN) {
                let _ = req
                    .respond(tiny_http::Response::from_string("maintenance").with_status_code(503));
                continue;
            }
            let protected = matches_token(PTOKEN);
            let protected2 = matches_token(PTOKEN2);
            let hidden = matches_token(HTOKEN);
            let hidden_root = matches_token(HROOTTOKEN);
            let open = matches_token(TOKEN);
            if !protected && !protected2 && !hidden && !hidden_root && !open {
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
                } else if hidden_root {
                    HROOTTOKEN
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
                let res_hide = |href: &str, dir: bool, size: u64, h: bool| {
                    let hide_tag = if h {
                        "<nc:hide-download>true</nc:hide-download>"
                    } else {
                        ""
                    };
                    format!("<d:response><d:href>{href}</d:href><d:propstat><d:prop><d:resourcetype>{}</d:resourcetype><d:getcontentlength>{size}</d:getcontentlength>{hide_tag}</d:prop></d:propstat></d:response>", if dir { "<d:collection/>" } else { "" })
                };
                let res = |href: &str, dir: bool, size: u64| res_hide(href, dir, size, hidden);
                let body = match rest {
                    "" | "/" => format!(
                        "<d:multistatus xmlns:d=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">{}{}{}</d:multistatus>",
                        res_hide(&format!("{base}/"), true, 0, hidden || hidden_root),
                        res(&format!("{base}/a%20%3Cb%3E.txt"), false, 5),
                        res(&format!("{base}/sub/"), true, 0)
                    ),
                    "/sub" | "/sub/" => format!(
                        "<d:multistatus xmlns:d=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">{}{}</d:multistatus>",
                        res(&format!("{base}/sub/"), true, 0),
                        res(&format!("{base}/sub/secret.txt"), false, 6)
                    ),
                    "/sub/secret.txt" => format!(
                        "<d:multistatus xmlns:d=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">{}</d:multistatus>",
                        res(&format!("{base}/sub/secret.txt"), false, 6)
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
            } else if rest == "/sub/secret.txt" {
                let _ = req.respond(tiny_http::Response::from_string("secret"));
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

fn spawn_proxy(upstream_port: u16) -> (Guard, u16) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nextcloud-share-proxy"))
        .env("NCSP_LISTEN", "127.0.0.1:0")
        .env("NCSP_UPSTREAM", format!("http://127.0.0.1:{upstream_port}"))
        .env("NCSP_UPSTREAM_HOST", "my.example")
        .env("NCSP_TRUSTED_PROXY", "127.0.0.1")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).unwrap();
    let addr_part = first_line
        .strip_prefix("nextcloud-share-proxy listening on ")
        .and_then(|s| s.split(',').next())
        .unwrap_or_else(|| panic!("unexpected startup stderr: {first_line:?}"));
    let port: u16 = addr_part
        .parse::<std::net::SocketAddr>()
        .unwrap_or_else(|e| panic!("bad listen addr {addr_part:?}: {e}"))
        .port();
    std::thread::spawn(move || {
        let mut sink = std::io::sink();
        let _ = std::io::copy(&mut reader, &mut sink);
    });
    (Guard(child), port)
}

fn start() -> (Guard, u16, Log) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let up = fake_upstream(log.clone());
    let (guard, port) = spawn_proxy(up);
    (guard, port, log)
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .allow_non_standard_methods(true)
        .build()
        .into()
}

fn collect_headers(r: &ureq::http::Response<ureq::Body>) -> Vec<(String, String)> {
    r.headers()
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.to_string(), s.to_string())))
        .collect()
}

fn get(port: u16, path: &str) -> (u16, Vec<(String, String)>, String) {
    let r = agent()
        .get(&format!("http://127.0.0.1:{port}{path}"))
        .header("Cookie", "nc_session=SECRETSESSION")
        .call()
        .unwrap();
    let status = r.status().as_u16();
    let headers = collect_headers(&r);
    let mut body = String::new();
    r.into_body()
        .into_reader()
        .read_to_string(&mut body)
        .unwrap();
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
        .send("password=nope")
        .unwrap();
    assert_eq!(wrong.status().as_u16(), 401);
    assert_eq!(log.lock().unwrap().len(), 1);
    log.lock().unwrap().clear();
    // right password sets a host-only session cookie, never the password, and skips redundant probe
    let ok = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
        .send("password=secret")
        .unwrap();
    assert_eq!(ok.status().as_u16(), 303);
    assert_eq!(log.lock().unwrap().len(), 1);
    let cookie = ok
        .headers()
        .get("Set-Cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        cookie.contains("HttpOnly")
            && cookie.contains("Secure")
            && cookie.contains("SameSite=Strict")
    );
    assert!(!cookie.contains("Domain") && !cookie.contains("secret"));
    let pair = cookie.split(';').next().unwrap().to_string();
    let opened = agent()
        .get(&format!("http://127.0.0.1:{port}/s/{PTOKEN}"))
        .header("Cookie", &pair)
        .call()
        .unwrap();
    assert_eq!(opened.status().as_u16(), 200);
    // the same cookie does not unlock another password-protected share
    let other = agent()
        .get(&format!("http://127.0.0.1:{port}/s/{PTOKEN2}"))
        .header("Cookie", &pair)
        .call()
        .unwrap();
    assert_eq!(other.status().as_u16(), 401);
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
    let mut req = ureq::http::Request::builder()
        .method(method)
        .uri(format!("http://127.0.0.1:{port}{path}"));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let r = agent().run(req.body(()).unwrap()).unwrap();
    (r.status().as_u16(), collect_headers(&r))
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
fn hidden_download_on_root_blocks_child_files_and_subfolders() {
    let (_g, port, _) = start();
    // Root listing hides download links
    let (status, _, body) = get(port, &format!("/s/{HROOTTOKEN}"));
    assert_eq!(status, 200);
    assert!(!body.contains("/d?path="), "{body}");

    // Subfolder listing must also check root and hide download links
    let (status, _, body) = get(port, &format!("/s/{HROOTTOKEN}?path=%2Fsub"));
    assert_eq!(status, 200);
    assert!(body.contains("secret.txt"), "{body}");
    assert!(!body.contains("/d?path="), "{body}");

    // Direct file view inside subfolder must suppress the download link
    let (status, _, body) = get(port, &format!("/s/{HROOTTOKEN}?path=%2Fsub%2Fsecret.txt"));
    assert_eq!(status, 200);
    assert!(body.contains("Downloading is disabled"), "{body}");
    assert!(!body.contains("/d?path="), "{body}");

    // Direct download of top-level and nested files must return 403
    assert_eq!(
        get(port, &format!("/s/{HROOTTOKEN}/d?path=%2Fa%20%3Cb%3E.txt")).0,
        403
    );
    assert_eq!(
        get(port, &format!("/s/{HROOTTOKEN}/d?path=%2Fsub%2Fsecret.txt")).0,
        403
    );
}

#[test]
fn strict_route_matching_rejects_extra_slashes() {
    let (_g, port, log) = start();
    // Single optional trailing slash on GET /s/<token>/ is allowed
    assert_eq!(get(port, &format!("/s/{TOKEN}/")).0, 200);
    log.lock().unwrap().clear();

    // Extra or leading slashes on GET routes are 404 without contacting upstream
    for bad_get in [
        format!("/s/{TOKEN}//"),
        format!("//s/{TOKEN}"),
        format!("/s//{TOKEN}"),
        format!("/s/{TOKEN}/d/"),
        format!("//s/{TOKEN}/d"),
        format!("/s/{TOKEN}/d//"),
    ] {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let raw = format!("GET {bad_get} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        stream.write_all(raw.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 404"),
            "expected 404 for GET {bad_get}, got: {resp}"
        );
    }

    // Trailing or leading slashes on POST /s/<token>/unlock are 404 without contacting upstream
    for bad_post in [
        format!("/s/{PTOKEN}/unlock/"),
        format!("/s/{PTOKEN}/unlock///"),
        format!("//s/{PTOKEN}/unlock"),
        format!("/s//{PTOKEN}/unlock"),
    ] {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let body = "password=secret";
        let raw = format!(
            "POST {bad_post} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(raw.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 404"),
            "expected 404 for POST {bad_post}, got: {resp}"
        );
    }

    assert!(
        log.lock().unwrap().is_empty(),
        "upstream was contacted: {:?}",
        log.lock().unwrap()
    );
}

#[test]
fn rejects_transfer_encoding_and_smuggling_attempts() {
    let (_g, port, log) = start();
    let send_raw = |raw: &[u8]| -> String {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(raw).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        resp
    };

    // 1. Chunked GET with a smuggled second request in the body
    let smuggled = format!(
        "GET /s/{TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /s/{TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Forwarded-For: 9.9.9.9\r\n\r\n"
    );
    let r = send_raw(smuggled.as_bytes());
    assert!(r.starts_with("HTTP/1.1 501"), "expected 501, got: {r}");
    assert!(r.contains("Connection: close\r\n"), "{r}");
    assert_eq!(r.matches("HTTP/1.1 ").count(), 1, "multiple responses: {r}");

    // 2. Oversized (>4 KiB) chunked POST /unlock with smuggled request
    let big_chunk = "a".repeat(5000);
    let chunked_post = format!(
        "POST /s/{PTOKEN}/unlock HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{big_chunk}\r\n0\r\n\r\nGET /s/{TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
        big_chunk.len()
    );
    let r = send_raw(chunked_post.as_bytes());
    assert!(r.starts_with("HTTP/1.1 501"), "expected 501, got: {r}");
    assert!(r.contains("Connection: close\r\n"), "{r}");
    assert_eq!(r.matches("HTTP/1.1 ").count(), 1, "multiple responses: {r}");

    // 3. Ambiguous Transfer-Encoding + Content-Length
    let te_cl = format!(
        "POST /s/{PTOKEN}/unlock HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nContent-Length: 15\r\n\r\npassword=secret"
    );
    let r = send_raw(te_cl.as_bytes());
    assert!(r.starts_with("HTTP/1.1 400"), "expected 400, got: {r}");
    assert!(r.contains("Connection: close\r\n"), "{r}");

    // 4. Conflicting duplicate Content-Length headers
    let dup_cl = format!(
        "POST /s/{PTOKEN}/unlock HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\nContent-Length: 15\r\n\r\npassword=secret"
    );
    let r = send_raw(dup_cl.as_bytes());
    assert!(r.starts_with("HTTP/1.1 400"), "expected 400, got: {r}");

    // 5. Duplicate Host header
    let dup_host =
        format!("GET /s/{TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: evil.example\r\n\r\n");
    let r = send_raw(dup_host.as_bytes());
    assert!(r.starts_with("HTTP/1.1 400"), "expected 400, got: {r}");

    // 6. Bare LF line ending
    let bare_lf = format!("GET /s/{TOKEN} HTTP/1.1\nHost: 127.0.0.1:{port}\n\n");
    let r = send_raw(bare_lf.as_bytes());
    assert!(r.starts_with("HTTP/1.1 400"), "expected 400, got: {r}");

    // None of the rejected requests may have reached upstream
    assert!(
        log.lock().unwrap().is_empty(),
        "upstream was contacted: {:?}",
        log.lock().unwrap()
    );

    // 7. Pipelined second request on Connection: keep-alive is never processed
    let pipelined = format!(
        "GET /s/{TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\nGET /s/{TOKEN}?path=%2Fsub HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
    );
    let r = send_raw(pipelined.as_bytes());
    assert!(r.starts_with("HTTP/1.1 200"), "expected 200, got: {r}");
    assert!(r.contains("Connection: close\r\n"), "{r}");
    assert_eq!(r.matches("HTTP/1.1 ").count(), 1, "multiple responses: {r}");
    assert_eq!(log.lock().unwrap().len(), 1);
}

#[test]
fn unlocking_a_share_without_password_creates_no_session() {
    let (_g, port, _) = start();
    let r = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{TOKEN}/unlock"))
        .send("password=anything")
        .unwrap();
    assert_eq!(r.status().as_u16(), 303);
    assert!(r.headers().get("Set-Cookie").is_none());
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
    let status = Command::new(env!("CARGO_BIN_EXE_nextcloud-share-proxy"))
        .env("NCSP_LISTEN", "127.0.0.1:0")
        .env("NCSP_TRUSTED_PROXY", "not-an-ip")
        .status()
        .unwrap();
    assert!(!status.success());
}

#[test]
fn unlock_rejects_cross_site_fetch_metadata() {
    let (_g, port, log) = start();
    for bad in ["cross-site", "same-site", "none", ""] {
        let resp = agent()
            .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
            .header("Sec-Fetch-Site", bad)
            .send("password=secret")
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            403,
            "expected 403 for Sec-Fetch-Site: {bad:?}, got {}",
            resp.status()
        );
    }
    assert!(
        log.lock().unwrap().is_empty(),
        "upstream was contacted: {:?}",
        log.lock().unwrap()
    );

    let same = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
        .header("Sec-Fetch-Site", "same-origin")
        .send("password=secret")
        .unwrap();
    assert_eq!(same.status().as_u16(), 303);
    assert!(same.headers().get("Set-Cookie").is_some());

    // Case-insensitive and trimmed same-origin is accepted
    let same_upper = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
        .header("Sec-Fetch-Site", " SAME-ORIGIN ")
        .send("password=secret")
        .unwrap();
    assert_eq!(same_upper.status().as_u16(), 303);
    assert!(same_upper.headers().get("Set-Cookie").is_some());

    // Missing Sec-Fetch-Site (non-browser clients) is still accepted
    let omitted = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
        .send("password=secret")
        .unwrap();
    assert_eq!(omitted.status().as_u16(), 303);
    assert!(omitted.headers().get("Set-Cookie").is_some());
}

#[test]
fn oversized_unlock_body_does_not_contact_upstream() {
    let (_g, port, log) = start();
    let payload = format!("padding={}&password=secret", "a".repeat(4096));
    assert!(payload.len() > 4096);
    let resp = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
        .send(payload.as_str())
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    assert!(
        log.lock().unwrap().is_empty(),
        "upstream was contacted: {:?}",
        log.lock().unwrap()
    );
}

#[test]
fn invalid_upstream_and_host_stop_startup() {
    for bad_upstream in ["https://example.com", "not-a-url"] {
        let status = Command::new(env!("CARGO_BIN_EXE_nextcloud-share-proxy"))
            .env("NCSP_LISTEN", "127.0.0.1:0")
            .env("NCSP_UPSTREAM", bad_upstream)
            .status()
            .unwrap();
        assert!(!status.success(), "expected failure for {bad_upstream:?}");
    }
    for bad_host in ["", "bad/host", "bad host"] {
        let status = Command::new(env!("CARGO_BIN_EXE_nextcloud-share-proxy"))
            .env("NCSP_LISTEN", "127.0.0.1:0")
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
fn nextcloud_503_is_mapped_by_its_cause() {
    let (_g, port, _) = start();
    assert_eq!(get(port, &format!("/s/{NTOKEN}")).0, 404);
    assert_eq!(get(port, &format!("/s/{BTOKEN}")).0, 429);
    assert_eq!(get(port, &format!("/s/{STOKEN}")).0, 502);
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

fn read_http_head(stream: &mut std::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut b).unwrap();
        assert!(n > 0, "unexpected EOF while reading headers");
        buf.push(b[0]);
    }
    String::from_utf8(buf).unwrap()
}

#[test]
fn per_client_limit_holds_slots_until_streaming_finishes() {
    use std::sync::mpsc;

    const MAX_PER_CLIENT: usize = 8;
    let (opened_tx, opened_rx) = mpsc::channel::<mpsc::Sender<()>>();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let up_port = listener.local_addr().unwrap().port();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_accept = Arc::clone(&stop);

    std::thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_accept.load(std::sync::atomic::Ordering::Relaxed) {
            let (mut conn, _) = match listener.accept() {
                Ok(c) => c,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(_) => break,
            };
            let _ = conn.set_nonblocking(false);
            let _ = conn.set_nodelay(true);
            let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
            let opened_tx = opened_tx.clone();
            std::thread::spawn(move || {
                let head = read_http_head(&mut conn);
                let mut lines = head.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let url = parts.next().unwrap_or("");
                let cl: usize = lines
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if cl > 0 {
                    let mut body = vec![0u8; cl];
                    let _ = conn.read_exact(&mut body);
                }

                let base = format!("/public.php/dav/files/{TOKEN}");
                if method == "PROPFIND" {
                    let body = if url == base || url == format!("{base}/") {
                        format!(
                            "<d:multistatus xmlns:d=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\"><d:response><d:href>{base}/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response></d:multistatus>"
                        )
                    } else if url == format!("{base}/slow.bin") {
                        format!(
                            "<d:multistatus xmlns:d=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\"><d:response><d:href>{base}/slow.bin</d:href><d:propstat><d:prop><d:resourcetype/><d:getcontentlength>100</d:getcontentlength></d:prop></d:propstat></d:response></d:multistatus>"
                        )
                    } else {
                        let _ = conn.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        return;
                    };
                    let resp = format!(
                        "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = conn.write_all(resp.as_bytes());
                } else if method == "GET" && url == format!("{base}/slow.bin") {
                    let _ = conn.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nhello",
                    );
                    let _ = conn.flush();
                    let (rel_tx, rel_rx) = mpsc::channel();
                    let _ = opened_tx.send(rel_tx);
                    let _ = rel_rx.recv_timeout(Duration::from_secs(10));
                    let _ = conn.write_all(&[b'x'; 95]);
                } else {
                    let _ = conn.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            });
        }
    });

    let (_g, port) = spawn_proxy(up_port);

    let mut clients = Vec::with_capacity(MAX_PER_CLIENT);
    let mut releases = Vec::with_capacity(MAX_PER_CLIENT);
    for _ in 0..MAX_PER_CLIENT {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req =
            format!("GET /s/{TOKEN}/d?path=%2Fslow.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let head = read_http_head(&mut s);
        assert!(head.starts_with("HTTP/1.1 200"), "unexpected head: {head}");
        releases.push(opened_rx.recv_timeout(Duration::from_secs(5)).unwrap());
        clients.push(s);
    }

    // 9th concurrent request from the same client IP must be rejected with 503 Busy.
    let (status, _, body) = get(port, &format!("/s/{TOKEN}"));
    assert_eq!(status, 503, "expected 503 Busy, got {status}: {body}");
    assert_eq!(body, "Busy");

    // Closing one streaming download frees a slot so a subsequent request succeeds.
    drop(clients.remove(0));
    let _ = releases.remove(0).send(());

    let mut recovered = false;
    for _ in 0..100 {
        if get(port, &format!("/s/{TOKEN}")).0 == 200 {
            recovered = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        recovered,
        "request did not succeed after closing one streaming download"
    );

    drop(clients);
    for tx in releases {
        let _ = tx.send(());
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
}
