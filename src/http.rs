//! Minimal, strictly bounded HTTP/1.x server with one request per connection (`Connection: close`).
//!
//! Designed specifically for `nextcloud-share-proxy`:
//! - Fixed thread pool (`1` accept + `workers` + `busy_workers`), never spawns a thread per connection.
//! - Rejects `Transfer-Encoding` (`501`) and ambiguous `Transfer-Encoding` + `Content-Length` (`400`).
//! - Always replies with `Connection: close` and shuts down the socket after one response,
//!   eliminating HTTP/1.1 keep-alive desync and request smuggling.
//! - Enforces per-connection read and write timeouts directly on accepted sockets (Linux and macOS).

use socket2::{Domain, Socket, Type};
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const BUSY_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const LINGER_TIMEOUT: Duration = Duration::from_millis(250);
const BUSY_LINGER_TIMEOUT: Duration = Duration::from_millis(50);
const LINGER_MAX_BYTES: usize = 64 * 1024;
const CHUNK_BUF_SIZE: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
    Post,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

impl Header {
    pub fn new(name: &str, value: &str) -> Option<Self> {
        if !is_valid_header_name(name.as_bytes()) || !is_valid_header_value(value.as_bytes()) {
            return None;
        }
        Some(Header {
            name: name.to_string(),
            value: value.to_string(),
        })
    }

    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }
}

trait SetReadTimeout {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

impl SetReadTimeout for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }
}

/// Enforces a total read deadline across all underlying `read()` calls.
/// When wrapped in `BufReader`, buffered bytes are served without checking
/// the clock or calling `setsockopt`; the remaining budget is enforced whenever
/// `BufReader` refills from the socket (or bypasses its buffer).
struct DeadlineReader<R> {
    inner: R,
    deadline: Instant,
}

impl<R> DeadlineReader<R> {
    fn new(inner: R, deadline: Instant) -> Self {
        DeadlineReader { inner, deadline }
    }
}

impl<R: Read + SetReadTimeout> Read for DeadlineReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request read deadline exceeded",
            ));
        }
        self.inner.set_read_timeout(Some(remaining))?;
        self.inner.read(buf)
    }
}

pub struct Request {
    pub method: Method,
    pub target: String,
    pub version: (u8, u8),
    pub headers: Vec<Header>,
    pub peer: Option<IpAddr>,
    content_length: Option<u64>,
    reader: BufReader<DeadlineReader<TcpStream>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyError {
    TooLarge,
    Io,
}

impl Request {
    pub fn body_length(&self) -> Option<u64> {
        self.content_length
    }

    pub fn read_body_to_string(&mut self, max_bytes: usize) -> Result<String, BodyError> {
        let Some(len) = self.content_length else {
            return Ok(String::new());
        };
        if len == 0 {
            return Ok(String::new());
        }
        if len > max_bytes as u64 {
            return Err(BodyError::TooLarge);
        }
        let mut buf = Vec::with_capacity(len as usize);
        let mut limited = self.reader.by_ref().take(len);
        limited.read_to_end(&mut buf).map_err(|_| BodyError::Io)?;
        if buf.len() as u64 != len {
            return Err(BodyError::Io);
        }
        String::from_utf8(buf).map_err(|_| BodyError::Io)
    }
}

pub enum Body {
    Empty,
    Bytes(Vec<u8>),
    Stream {
        reader: Box<dyn Read + Send>,
        length: Option<u64>,
    },
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<Header>,
    pub body: Body,
    _guard: Option<Box<dyn Send>>,
}

impl Response {
    pub fn new(status: u16, headers: Vec<Header>, body: Body) -> Self {
        Response {
            status,
            headers,
            body,
            _guard: None,
        }
    }

    pub fn with_guard<G: Send + 'static>(mut self, guard: G) -> Self {
        self._guard = Some(Box::new(guard));
        self
    }

    fn take_guard(&mut self) -> Option<Box<dyn Send>> {
        self._guard.take()
    }

    pub fn add_header(&mut self, h: Header) {
        self.headers.push(h);
    }
}

struct PoolState {
    work: VecDeque<TcpStream>,
    idle: usize,
}

struct Pool {
    state: Mutex<PoolState>,
    cv: Condvar,
}

impl Pool {
    fn new() -> Arc<Self> {
        Arc::new(Pool {
            state: Mutex::new(PoolState {
                work: VecDeque::new(),
                idle: 0,
            }),
            cv: Condvar::new(),
        })
    }

    fn try_dispatch(&self, stream: TcpStream) -> Result<(), TcpStream> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.idle > 0 {
            state.idle -= 1;
            state.work.push_back(stream);
            self.cv.notify_one();
            Ok(())
        } else {
            Err(stream)
        }
    }

    fn take(&self) -> TcpStream {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.idle += 1;
        loop {
            if let Some(stream) = state.work.pop_front() {
                return stream;
            }
            state = self.cv.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}

pub fn bind(addr: &str) -> Result<TcpListener, String> {
    let addr: SocketAddr = addr.parse().map_err(|e| format!("{e}"))?;
    let socket =
        Socket::new(Domain::for_address(addr), Type::STREAM, None).map_err(|e| e.to_string())?;
    socket.set_reuse_address(true).map_err(|e| e.to_string())?;
    socket.bind(&addr.into()).map_err(|e| e.to_string())?;
    socket.listen(1024).map_err(|e| e.to_string())?;
    Ok(socket.into())
}

pub fn serve<F>(
    listener: TcpListener,
    workers: usize,
    busy_workers: usize,
    handler: Arc<F>,
    busy_response: fn() -> Response,
) where
    F: Fn(Request) -> Response + Send + Sync + 'static,
{
    let work_pool = Pool::new();
    let busy_pool = Pool::new();

    for _ in 0..workers {
        let pool = work_pool.clone();
        let handler = handler.clone();
        std::thread::spawn(move || loop {
            let stream = pool.take();
            let _ = catch_unwind(AssertUnwindSafe(|| {
                handle_connection(stream, handler.as_ref());
            }));
        });
    }

    for _ in 0..busy_workers {
        let pool = busy_pool.clone();
        std::thread::spawn(move || loop {
            let mut stream = pool.take();
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let _ = stream.set_write_timeout(Some(BUSY_WRITE_TIMEOUT));
                let _ = stream.set_nodelay(true);
                let resp = busy_response();
                let _ = write_response(&mut stream, (1, 1), false, resp);
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Write);
                linger_close(&mut stream, BUSY_LINGER_TIMEOUT);
            }));
        });
    }

    loop {
        let stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) => {
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::TimedOut
                ) {
                    continue;
                }
                eprintln!("accept error: {e}");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if let Err(stream) = work_pool.try_dispatch(stream) {
            // Try the bounded busy-worker pool; if full too, drop immediately.
            let _ = busy_pool.try_dispatch(stream);
        }
    }
}

fn handle_connection<F>(mut stream: TcpStream, handler: &F)
where
    F: Fn(Request) -> Response,
{
    let peer = stream.peer_addr().ok().map(|a| a.ip());
    let deadline = Instant::now() + READ_TIMEOUT;
    if stream.set_read_timeout(Some(READ_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(WRITE_TIMEOUT)).is_err()
    {
        return;
    }
    let _ = stream.set_nodelay(true);
    let read_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let reader = BufReader::with_capacity(8192, DeadlineReader::new(read_stream, deadline));

    let (version, is_head, mut response) = match read_request(reader, peer) {
        Ok(req) => {
            let ver = req.version;
            let head = req.method == Method::Head;
            (ver, head, handler(req))
        }
        Err(ParseError::Closed) => return,
        Err(ParseError::BadRequest(ver)) => (ver, false, error_response(400, "Bad request")),
        Err(ParseError::NotImplemented(ver)) => {
            (ver, false, error_response(501, "Not implemented"))
        }
        Err(ParseError::HttpVersionNotSupported) => (
            (1, 1),
            false,
            error_response(505, "HTTP version not supported"),
        ),
        Err(ParseError::HeaderTooLarge(ver)) => {
            (ver, false, error_response(431, "Request header too large"))
        }
    };

    // Keep any response guard (e.g. ClientSlot) alive until the full response is written and shut down.
    let guard = response.take_guard();
    let _ = write_response(&mut stream, version, is_head, response);
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
    drop(guard);
    linger_close(&mut stream, LINGER_TIMEOUT);
}

/// RFC 9112 §9.6 bounded lingering close: after `shutdown(Shutdown::Write)`, briefly drain
/// unread client bytes until EOF (`FIN`) so `close(2)` does not emit a TCP `RST` that destroys
/// an early response (`400`/`401`/`403`/`431`/`503`) before the client reads it.
fn linger_close(stream: &mut TcpStream, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    let mut drained = 0usize;
    let mut buf = [0u8; 4096];
    while drained < LINGER_MAX_BYTES {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < Duration::from_millis(1) {
            break;
        }
        if stream.set_read_timeout(Some(remaining)).is_err() {
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => drained += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

enum ParseError {
    Closed,
    BadRequest((u8, u8)),
    NotImplemented((u8, u8)),
    HttpVersionNotSupported,
    HeaderTooLarge((u8, u8)),
}

fn read_request(
    mut reader: BufReader<DeadlineReader<TcpStream>>,
    peer: Option<IpAddr>,
) -> Result<Request, ParseError> {
    let mut budget = MAX_HEADER_BYTES;
    let Some(req_line) = read_crlf_line(&mut reader, &mut budget).map_err(|e| match e {
        LineError::TooLarge => ParseError::HeaderTooLarge((1, 1)),
        LineError::Invalid => ParseError::BadRequest((1, 1)),
        LineError::Io => ParseError::Closed,
    })?
    else {
        return Err(ParseError::Closed);
    };

    let (method, target, version) = parse_request_line(&req_line)?;

    let mut headers = Vec::new();
    let mut has_te = false;
    let mut content_length: Option<u64> = None;
    let mut host_count = 0usize;

    loop {
        let Some(line) = read_crlf_line(&mut reader, &mut budget).map_err(|e| match e {
            LineError::TooLarge => ParseError::HeaderTooLarge(version),
            LineError::Invalid | LineError::Io => ParseError::BadRequest(version),
        })?
        else {
            return Err(ParseError::BadRequest(version));
        };
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(ParseError::HeaderTooLarge(version));
        }
        // Reject obsolete line folding (RFC 9112 §5.2).
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ParseError::BadRequest(version));
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err(ParseError::BadRequest(version));
        };
        if !is_valid_header_name(name.as_bytes()) {
            return Err(ParseError::BadRequest(version));
        }
        let value = raw_val.trim_matches(|c| c == ' ' || c == '\t');
        if !is_valid_header_value(value.as_bytes()) {
            return Err(ParseError::BadRequest(version));
        }

        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 {
                return Err(ParseError::BadRequest(version));
            }
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseError::BadRequest(version));
            }
            let n = value
                .parse::<u64>()
                .map_err(|_| ParseError::BadRequest(version))?;
            if let Some(prev) = content_length {
                if prev != n {
                    return Err(ParseError::BadRequest(version));
                }
            }
            content_length = Some(n);
        }

        headers.push(Header {
            name: name.to_string(),
            value: value.to_string(),
        });
    }

    if version == (1, 1) && host_count != 1 {
        return Err(ParseError::BadRequest(version));
    }
    // Reject ambiguous Transfer-Encoding + Content-Length (RFC 9112 §6.3).
    if has_te && content_length.is_some() {
        return Err(ParseError::BadRequest(version));
    }
    // Reject all Transfer-Encoding requests (RFC 9112 §6.1).
    if has_te {
        return Err(ParseError::NotImplemented(version));
    }

    Ok(Request {
        method,
        target,
        version,
        headers,
        peer,
        content_length,
        reader,
    })
}

#[derive(Debug)]
enum LineError {
    TooLarge,
    Invalid,
    Io,
}

fn read_crlf_line<R: BufRead>(
    reader: &mut R,
    budget: &mut usize,
) -> Result<Option<String>, LineError> {
    let mut line = Vec::new();
    loop {
        let avail = match reader.fill_buf() {
            Ok([]) => {
                if line.is_empty() {
                    return Ok(None);
                }
                return Err(LineError::Invalid);
            }
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(LineError::Io),
        };

        if let Some(pos) = avail.iter().position(|&b| b == b'\n' || b == b'\r') {
            let byte = avail[pos];
            if pos > *budget {
                return Err(LineError::TooLarge);
            }
            line.extend_from_slice(&avail[..pos]);
            *budget -= pos;
            if byte == b'\n' {
                // Bare LF without preceding CR is forbidden (RFC 9112 §2.2).
                reader.consume(pos + 1);
                return Err(LineError::Invalid);
            }
            // byte == b'\r': consume through '\r', require next byte to be '\n'.
            reader.consume(pos + 1);
            *budget = budget.checked_sub(1).ok_or(LineError::TooLarge)?;
            let next_avail = match reader.fill_buf() {
                Ok(b) if !b.is_empty() => b,
                Ok(_) => return Err(LineError::Invalid),
                Err(_) => return Err(LineError::Io),
            };
            if next_avail[0] != b'\n' {
                return Err(LineError::Invalid);
            }
            reader.consume(1);
            *budget = budget.checked_sub(1).ok_or(LineError::TooLarge)?;
            return String::from_utf8(line)
                .map(Some)
                .map_err(|_| LineError::Invalid);
        }

        if avail.len() > *budget {
            return Err(LineError::TooLarge);
        }
        line.extend_from_slice(avail);
        let used = avail.len();
        *budget -= used;
        reader.consume(used);
    }
}

fn parse_request_line(line: &str) -> Result<(Method, String, (u8, u8)), ParseError> {
    let mut parts = line.split(' ');
    let Some(method_s) = parts.next() else {
        return Err(ParseError::BadRequest((1, 1)));
    };
    let Some(target) = parts.next() else {
        return Err(ParseError::BadRequest((1, 1)));
    };
    let Some(ver_s) = parts.next() else {
        return Err(ParseError::BadRequest((1, 1)));
    };
    if parts.next().is_some() {
        return Err(ParseError::BadRequest((1, 1)));
    }
    if !is_valid_header_name(method_s.as_bytes()) {
        return Err(ParseError::BadRequest((1, 1)));
    }
    if !target.starts_with('/') || target.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'#') {
        return Err(ParseError::BadRequest((1, 1)));
    }
    let version = match ver_s {
        "HTTP/1.1" => (1, 1),
        "HTTP/1.0" => (1, 0),
        s if s.starts_with("HTTP/") => return Err(ParseError::HttpVersionNotSupported),
        _ => return Err(ParseError::BadRequest((1, 1))),
    };
    let method = match method_s {
        "GET" => Method::Get,
        "HEAD" => Method::Head,
        "POST" => Method::Post,
        _ => Method::Other,
    };
    Ok((method, target.to_string(), version))
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_header_name(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&b| is_tchar(b))
}

fn is_valid_header_value(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        206 => "Partial Content",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

fn error_response(status: u16, msg: &str) -> Response {
    let body = msg.as_bytes().to_vec();
    Response {
        status,
        headers: vec![
            Header {
                name: "Content-Type".to_string(),
                value: "text/plain; charset=utf-8".to_string(),
            },
            Header {
                name: "Cache-Control".to_string(),
                value: "no-store".to_string(),
            },
            Header {
                name: "X-Content-Type-Options".to_string(),
                value: "nosniff".to_string(),
            },
            Header {
                name: "Content-Security-Policy".to_string(),
                value: "default-src 'none'; frame-ancestors 'none'; base-uri 'none'".to_string(),
            },
            Header {
                name: "Referrer-Policy".to_string(),
                value: "no-referrer".to_string(),
            },
            Header {
                name: "Cross-Origin-Resource-Policy".to_string(),
                value: "same-origin".to_string(),
            },
        ],
        body: Body::Bytes(body),
        _guard: None,
    }
}

fn write_response<W: Write>(
    out: &mut W,
    version: (u8, u8),
    is_head: bool,
    resp: Response,
) -> io::Result<()> {
    let mut head = Vec::with_capacity(512);
    let ver = if version == (1, 0) { "1.0" } else { "1.1" };
    write!(
        head,
        "HTTP/{ver} {} {}\r\n",
        resp.status,
        reason_phrase(resp.status)
    )?;

    for h in &resp.headers {
        if is_valid_header_name(h.name.as_bytes())
            && is_valid_header_value(h.value.as_bytes())
            && !h.is("Connection")
            && !h.is("Content-Length")
            && !h.is("Transfer-Encoding")
        {
            head.extend_from_slice(h.name.as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(h.value.as_bytes());
            head.extend_from_slice(b"\r\n");
        }
    }

    let chunked = match &resp.body {
        Body::Empty => {
            head.extend_from_slice(b"Content-Length: 0\r\n");
            false
        }
        Body::Bytes(b) => {
            write!(head, "Content-Length: {}\r\n", b.len())?;
            false
        }
        Body::Stream {
            length: Some(l), ..
        } => {
            write!(head, "Content-Length: {l}\r\n")?;
            false
        }
        Body::Stream { length: None, .. } => {
            if !is_head {
                head.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
                true
            } else {
                false
            }
        }
    };

    head.extend_from_slice(b"Connection: close\r\n\r\n");
    out.write_all(&head)?;

    if is_head {
        return Ok(());
    }

    match resp.body {
        Body::Empty => Ok(()),
        Body::Bytes(b) => out.write_all(&b),
        Body::Stream {
            reader,
            length: Some(len),
        } => {
            let mut limited = reader.take(len);
            io::copy(&mut limited, out)?;
            Ok(())
        }
        Body::Stream {
            mut reader,
            length: None,
        } => {
            debug_assert!(chunked);
            let mut buf = [0u8; CHUNK_BUF_SIZE];
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                write!(out, "{n:x}\r\n")?;
                out.write_all(&buf[..n])?;
                out.write_all(b"\r\n")?;
            }
            out.write_all(b"0\r\n\r\n")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_valid_request_lines() {
        assert_eq!(
            parse_request_line("GET /s/abc HTTP/1.1").ok(),
            Some((Method::Get, "/s/abc".to_string(), (1, 1)))
        );
        assert_eq!(
            parse_request_line("HEAD /s/abc/d?path=%2Fx HTTP/1.0").ok(),
            Some((Method::Head, "/s/abc/d?path=%2Fx".to_string(), (1, 0)))
        );
        assert_eq!(
            parse_request_line("POST /s/abc/unlock HTTP/1.1").ok(),
            Some((Method::Post, "/s/abc/unlock".to_string(), (1, 1)))
        );
    }

    #[test]
    fn rejects_bad_request_lines() {
        for bad in [
            "",
            "GET / HTTP/1.1 extra",
            "GET  / HTTP/1.1",
            "GET http://evil/ HTTP/1.1",
            "GET /a#frag HTTP/1.1",
            "GET /a\tb HTTP/1.1",
            "G E / HTTP/1.1",
            "GET / BAD/1.1",
        ] {
            assert!(
                matches!(parse_request_line(bad), Err(ParseError::BadRequest(_))),
                "accepted bad line {bad:?}"
            );
        }
        assert!(matches!(
            parse_request_line("GET / HTTP/2.0"),
            Err(ParseError::HttpVersionNotSupported)
        ));
    }

    #[test]
    fn read_crlf_line_rejects_bare_lf_and_bare_cr() {
        let mut budget = 100;
        let mut ok = Cursor::new(b"GET / HTTP/1.1\r\n");
        assert_eq!(
            read_crlf_line(&mut ok, &mut budget)
                .ok()
                .flatten()
                .as_deref(),
            Some("GET / HTTP/1.1")
        );

        let mut budget = 100;
        let mut bare_lf = Cursor::new(b"GET / HTTP/1.1\n");
        assert!(matches!(
            read_crlf_line(&mut bare_lf, &mut budget),
            Err(LineError::Invalid)
        ));

        let mut budget = 100;
        let mut bare_cr = Cursor::new(b"GET / HTTP/1.1\rX");
        assert!(matches!(
            read_crlf_line(&mut bare_cr, &mut budget),
            Err(LineError::Invalid)
        ));

        let mut budget = 5;
        let mut too_long = Cursor::new(b"abcdef\r\n");
        assert!(matches!(
            read_crlf_line(&mut too_long, &mut budget),
            Err(LineError::TooLarge)
        ));
    }

    #[test]
    fn write_response_forces_connection_close_and_chunks_unknown_length() {
        let mut out = Vec::new();
        let resp = Response::new(
            200,
            vec![
                Header::new("Connection", "keep-alive").unwrap(),
                Header::new("X-Test", "ok").unwrap(),
            ],
            Body::Stream {
                reader: Box::new(Cursor::new(b"hello world".to_vec())),
                length: None,
            },
        );
        write_response(&mut out, (1, 1), false, resp).unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"), "{s}");
        assert!(s.contains("Connection: close\r\n"), "{s}");
        assert!(!s.contains("keep-alive"), "{s}");
        assert!(s.contains("Transfer-Encoding: chunked\r\n"), "{s}");
        assert!(s.ends_with("\r\n\r\nb\r\nhello world\r\n0\r\n\r\n"), "{s}");
    }

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let _ = client.set_nodelay(true);
        let _ = server.set_nodelay(true);
        (client, server)
    }

    #[test]
    fn deadline_reader_rejects_expired_deadline_immediately() {
        let (_client, server) = tcp_pair();
        let mut r = DeadlineReader::new(server, Instant::now());
        let mut buf = [0u8; 8];
        let err = r.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn read_crlf_line_times_out_on_trickling_headers() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (mut client, server) = tcp_pair();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_sender = Arc::clone(&stop);
        let sender = std::thread::spawn(move || {
            for _ in 0..20 {
                if stop_sender.load(Ordering::Relaxed) {
                    break;
                }
                if client.write_all(b"X").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(35));
            }
            let _ = client.write_all(b"\r\n");
        });

        let start = Instant::now();
        let deadline = start + Duration::from_millis(120);
        let mut reader = BufReader::with_capacity(64, DeadlineReader::new(server, deadline));
        let mut budget = 1024;
        let res = read_crlf_line(&mut reader, &mut budget);
        let elapsed = start.elapsed();
        stop.store(true, Ordering::Relaxed);
        drop(reader);
        let _ = sender.join();

        assert!(matches!(res, Err(LineError::Io)), "got {res:?}");
        assert!(
            elapsed < Duration::from_millis(500),
            "total deadline reset on trickling bytes: elapsed={elapsed:?}"
        );
    }

    #[test]
    fn read_body_to_string_times_out_on_trickling_body() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (mut client, server) = tcp_pair();
        // Send initial bytes so BufReader buffers them before subsequent reads block.
        client.write_all(b"ab").unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_sender = Arc::clone(&stop);
        let sender = std::thread::spawn(move || {
            for _ in 0..18 {
                if stop_sender.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(35));
                if client.write_all(b"x").is_err() {
                    break;
                }
            }
        });

        let start = Instant::now();
        let deadline = start + Duration::from_millis(120);
        let mut req = Request {
            method: Method::Post,
            target: "/s/test/unlock".to_string(),
            version: (1, 1),
            headers: vec![],
            peer: None,
            content_length: Some(20),
            reader: BufReader::with_capacity(64, DeadlineReader::new(server, deadline)),
        };
        let res = req.read_body_to_string(4096);
        let elapsed = start.elapsed();
        stop.store(true, Ordering::Relaxed);
        drop(req);
        let _ = sender.join();

        assert_eq!(res, Err(BodyError::Io));
        assert!(
            elapsed < Duration::from_millis(500),
            "total deadline reset on trickling body: elapsed={elapsed:?}"
        );
    }

    #[test]
    fn early_response_without_reading_post_body_does_not_reset_connection() {
        let (mut client, server) = tcp_pair();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let server_thread = std::thread::spawn(move || {
            handle_connection(server, &|_req| error_response(403, "Forbidden"));
        });

        let body = vec![b'a'; 16 * 1024];
        let head = format!(
            "POST /s/test/unlock HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        client.write_all(head.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(5));
        let _ = client.write_all(&body);
        let _ = client.shutdown(Shutdown::Write);

        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        server_thread.join().unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp}");
        assert!(resp.ends_with("\r\n\r\nForbidden"), "{resp}");
    }
}
