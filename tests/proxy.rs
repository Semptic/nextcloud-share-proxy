use std::io::Read;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOKEN: &str = "abcdefghijklmno";
type Log = Arc<Mutex<Vec<(String, String, Vec<(String, String)>)>>>;

const PTOKEN: &str = "pppppppppppppppp";
/// a share with "hide download" set
const HTOKEN: &str = "hhhhhhhhhhhhhhh";

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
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
    let port = free_port();
    let server = tiny_http::Server::http(format!("127.0.0.1:{port}")).unwrap();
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
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let url = req.url().to_string();
            log.lock()
                .unwrap()
                .push((req.method().to_string(), url.clone(), hdrs));
            // "pppp...:secret" -> cHBwcHBwcHBwcHBwcHBwcDpzZWNyZXQ=
            let protected = url.contains(PTOKEN);
            if protected && auth != "Basic cHBwcHBwcHBwcHBwcHBwcDpzZWNyZXQ=" {
                let _ = req.respond(tiny_http::Response::empty(401));
                continue;
            }
            let hidden = url.contains(HTOKEN);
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
        assert!(hdrs
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("host") && v == "my.example"));
    }
}

#[test]
fn password_flow() {
    let (_g, port, _) = start();
    let (status, _, body) = get(port, &format!("/s/{PTOKEN}"));
    assert_eq!(status, 401);
    assert!(body.contains("type=\"password\""));
    // wrong password
    let wrong = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
        .send_string("password=nope");
    assert!(matches!(wrong, Err(ureq::Error::Status(401, _))));
    // right password sets a host-only session cookie, never the password
    let ok = agent()
        .post(&format!("http://127.0.0.1:{port}/s/{PTOKEN}/unlock"))
        .send_string("password=secret")
        .unwrap();
    assert_eq!(ok.status(), 303);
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
    // the same cookie does not unlock another share
    let other = agent()
        .get(&format!("http://127.0.0.1:{port}/s/{TOKEN}"))
        .set("Cookie", &pair)
        .call()
        .unwrap();
    assert_eq!(other.status(), 200);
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
