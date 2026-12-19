# nextcloud-share-proxy

A read-only front for Nextcloud public shares. The internet talks to this program, never to Nextcloud's PHP: Nextcloud only
receives requests that this program builds itself, from a validated share token and path. It is the Nextcloud counterpart of
[Immich Public Proxy](https://github.com/alangrainger/immich-public-proxy), and it keeps existing share links (`/s/<token>`) working.

Single static binary, no runtime, three small dependencies
(`ureq` without TLS, `quick-xml`, `socket2`) plus a minimal built-in HTTP/1.1 server.

## What it serves

| Route | Does |
| --- | --- |
| `GET`/`HEAD /s/<token>[/][?path=/dir]` | folder listing, or the file page of a single-file share (at most one optional trailing `/`) |
| `GET`/`HEAD /s/<token>/d?path=/dir/file` | the file, streamed, `Range` supported (`416` passed through; exact route, no trailing `/`) |
| `POST /s/<token>/unlock` | password form target; sets a host-only session cookie (exact route, no trailing `/`) |
| anything else | `404` |

Not served on purpose: upload and file drop, previews, zip downloads, editing, the Nextcloud UI and API.

## Security spec

- **Token** must match `^[A-Za-z0-9_-]{1,32}$` before anything else happens (generated tokens and custom link tokens).
- **Path** segments are decoded once, rejected if they are `.`/`..`, contain `\`, NUL or control characters, are longer than 255
  bytes, or the path is deeper than 32. They are re-encoded per segment into a fixed upstream URL
  `<base>/public.php/dav/files/<token>/<path>`.
- **Upstream requests** use only `PROPFIND`, `GET` and `HEAD`, with a fixed `Host` and `X-Requested-With: XMLHttpRequest` (so Nextcloud allows public DAV calls even when federated sharing is disabled), and send `Authorization` only when a share password is present. No client header is forwarded except a
  validated single `Range` (inverted ranges are rejected) and the full client IP as `X-Forwarded-For` (the last entry of the trusted proxy's header, the
  one it appended; earlier entries come from the client and are ignored). `Cookie`,
  `Authorization` and all other headers are never forwarded. Redirects are not followed.
- **Passwords** are checked against Nextcloud, then kept in server memory under a random 256-bit session id (TTL, capped
  at 2000 total and 20 per client key, with oldest evicted on overflow). Shares that open without a password never get a session. The cookie is `HttpOnly; Secure; SameSite=Strict`, host-only, `Path=/s/<token>`, and bound to that token. `POST /s/<token>/unlock` rejects any `Sec-Fetch-Site` header other than `same-origin` (missing header is still allowed for non-browser clients) and bodies over 4 KiB.
- **Same-origin safety** (when the proxy and the full app share a hostname, e.g. through split DNS): files are always served as
  `application/octet-stream`, `Content-Disposition: attachment`, `nosniff` and `CSP: sandbox`. All HTML is generated here and
  escaped; there is no JavaScript.
- **Hidden downloads:** before a download or listing, the proxy checks Nextcloud's `nc:hide-download` on the requested entry and (for files and subfolders inside a folder share) on the share root; when set, downloads return `403` and pages omit download links. `parse_multistatus` checks XML namespaces and `propstat` status codes before trusting parsed entries.
- **Resources & HTTP framing:** the built-in HTTP/1.1 server uses one request per connection (`Connection: close`, no keep-alive),
  rejects `Transfer-Encoding` (`501`) and `Transfer-Encoding`+`Content-Length` (`400`), requires strict CRLF line endings and a single
  `Host` on HTTP/1.1, enforces per-connection timeouts (10 s read, 30 s write), and runs a fixed pool of 1 accept thread + 64 worker
  threads + 16 busy-reply threads (`503` beyond that; 8 concurrent requests per client key). For both concurrency and session limits,
  IPv6 addresses are grouped by `/64` (the full client IP is still forwarded in `X-Forwarded-For`). Bodies are streamed (preserving
  `Content-Length`), upstream timeouts are set, and `PROPFIND` responses are stream-parsed with hard caps of 4 MiB, 10,000 entries,
  and 4 KiB per field.

Put it behind a reverse proxy that terminates TLS, rate-limits `POST /s/*/unlock` and the rest, runs an IP blocker, limits concurrent
connections (recommended cap well under 80 active connections so burst traffic hits the proxy's queue cleanly), and enforces client
read timeouts as defense in depth. The reverse proxy should also:

- cap request body sizes to a few KiB (e.g. `client_max_body_size 4k` in nginx / `request_body { max_size 4KB }` in Caddy);
- speak HTTP/1.1 upstream (`proxy_http_version 1.1` in nginx) and strip `TE`, so unknown-length bodies are never forced into
  HTTP/1.0 identity framing.

## Configuration (environment)

| Variable | Default | |
| --- | --- | --- |
| `NCSP_LISTEN` | `127.0.0.1:8081` | address to listen on |
| `NCSP_UPSTREAM` | `http://127.0.0.1` | Nextcloud base URL, plain `http://` only (TLS is not supported; invalid value stops startup); a sub-path such as `/nextcloud` works |
| `NCSP_UPSTREAM_HOST` | `localhost` | `Host` header sent to Nextcloud (must be a trusted domain; invalid value stops startup) |
| `NCSP_TRUSTED_PROXY` | unset | peer IP whose `X-Forwarded-For` is believed (invalid value stops startup) |
| `NCSP_SESSION_SECONDS` | `3600` | unlock session lifetime, 1 to 2592000 (30 days); anything else stops startup |

Nextcloud throttles failed share passwords per client IP. Set `trusted_proxies` to the proxy's address in Nextcloud's
`config.php`, or every visitor looks like `127.0.0.1` and one client can throttle all.

## Build and test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release --target x86_64-unknown-linux-musl   # static binary, what the release workflow publishes
```

## Container

A multi-arch (`linux/amd64`, `linux/arm64`) `FROM scratch` image is published to `ghcr.io/semptic/nextcloud-share-proxy` on pushes to `main` and published releases, or can be built locally:

```bash
docker build -t nextcloud-share-proxy .
```

The image contains only the static musl binary, runs as UID/GID `65532`, sets `NCSP_LISTEN=0.0.0.0:8081` by default, and runs cleanly with `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true`.

## Verify against a real Nextcloud

The tests use a fake Nextcloud. Before relying on it, try real shares: a file share, a folder share, a password share and a
share with download disabled (including nested files inside a folder share: check whether Nextcloud sets `nc:hide-download` on child entries or blocks `GET` with `403`).
Tested against the Nextcloud public WebDAV endpoint `/public.php/dav/files/<token>`.

For vulnerability reporting, security checks, and deployment hardening, see [SECURITY.md](SECURITY.md) and [deploy/nextcloud-share-proxy.service](deploy/nextcloud-share-proxy.service).
