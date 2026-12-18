# nextcloud-share-proxy

A read-only front for Nextcloud public shares. The internet talks to this program, never to Nextcloud's PHP: Nextcloud only
receives requests that this program builds itself, from a validated share token and path. It is the Nextcloud counterpart of
[Immich Public Proxy](https://github.com/alangrainger/immich-public-proxy), and it keeps existing share links (`/s/<token>`) working.

Single static binary, no runtime, four small dependencies
(`tiny_http`, `ureq` without TLS, `quick-xml`, `socket2`).

## What it serves

| Route | Does |
| --- | --- |
| `GET`/`HEAD /s/<token>[?path=/dir]` | folder listing, or the file page of a single-file share |
| `GET`/`HEAD /s/<token>/d?path=/dir/file` | the file, streamed, `Range` supported (`416` passed through) |
| `POST /s/<token>/unlock` | password form target; sets a host-only session cookie |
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
  at 2000 total and 20 per client key, with oldest evicted on overflow). Shares that open without a password never get a session. The cookie is `HttpOnly; Secure; SameSite=Strict`, host-only, `Path=/s/<token>`, and bound to that token. `POST /s/<token>/unlock` rejects `Sec-Fetch-Site: cross-site` and bodies over 4 KiB.
- **Same-origin safety** (when the proxy and the full app share a hostname, e.g. through split DNS): files are always served as
  `application/octet-stream`, `Content-Disposition: attachment`, `nosniff` and `CSP: sandbox`. All HTML is generated here and
  escaped; there is no JavaScript.
- **Hidden downloads:** before a download the proxy asks Nextcloud for `nc:hide-download` and refuses with `403` when it
  is set; the pages then show no download links. `parse_multistatus` checks XML namespaces and `propstat` status codes before trusting parsed entries.
- **Resources:** bodies are streamed (preserving `Content-Length`), upstream timeouts are set, PROPFIND answers over 32 MiB are refused, a fixed worker pool runs at most 64
  requests at once and 8 per client key (`503` beyond that). For both concurrency and session limits, IPv6 addresses are grouped by `/64` (the full client IP is still forwarded in `X-Forwarded-For`). Client sockets get 30 s write timeouts on Linux; enforce client read timeouts in the front reverse proxy.

Put it behind a reverse proxy that rate-limits `POST /s/*/unlock` and the rest, runs an IP blocker, limits connections,
and enforces client read timeouts (`tiny_http` starts one thread per open connection and does not expose per-client read
timeouts). The reverse proxy must also:

- cap request body sizes to a few KiB (e.g. `client_max_body_size 4k` in nginx / `request_body { max_size 4KB }` in Caddy),
  because `tiny_http` allocates and drains unread `Content-Length` bodies on drop;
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

## Verify against a real Nextcloud

The tests use a fake Nextcloud. Before relying on it, try real shares: a file share, a folder share, a password share and a
share with download disabled (including nested files inside a folder share: check whether Nextcloud sets `nc:hide-download` on child entries or blocks `GET` with `403`).
Tested against the Nextcloud public WebDAV endpoint `/public.php/dav/files/<token>`.

For vulnerability reporting, security checks, and deployment hardening, see [SECURITY.md](SECURITY.md) and [deploy/nextcloud-share-proxy.service](deploy/nextcloud-share-proxy.service).
