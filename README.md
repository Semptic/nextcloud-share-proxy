# nextcloud-share-proxy

A read-only front for Nextcloud public shares. The internet talks to this program, never to Nextcloud's PHP: Nextcloud only
receives requests that this program builds itself, from a validated share token and path. It is the Nextcloud counterpart of
[Immich Public Proxy](https://github.com/alangrainger/immich-public-proxy), and it keeps existing share links (`/s/<token>`) working.

Single static binary, no runtime, three small dependencies
(`tiny_http`, `ureq` without TLS, `quick-xml`).

## What it serves

| Route | Does |
| --- | --- |
| `GET /s/<token>[?path=/dir]` | folder listing, or the file page of a single-file share |
| `GET /s/<token>/d?path=/dir/file` | the file, streamed, `Range` supported |
| `POST /s/<token>/unlock` | password form target; sets a host-only session cookie |
| anything else | `404` |

Not served on purpose: upload and file drop, previews, zip downloads, editing, the Nextcloud UI and API.

## Security spec

- **Token** must match `^[A-Za-z0-9]{15,32}$` before anything else happens.
- **Path** segments are decoded once, rejected if they are `.`/`..`, contain `\`, NUL or control characters, are longer than 255
  bytes, or the path is deeper than 32. They are re-encoded per segment into a fixed upstream URL
  `<base>/public.php/dav/files/<token>/<path>`.
- **Upstream requests** use only `PROPFIND` and `GET`, with a fixed `Host`. No client header is forwarded except a validated
  single `Range` and the client address as `X-Forwarded-For` (taken from the trusted proxy's header only). `Cookie`,
  `Authorization` and all other headers are never forwarded. Redirects are not followed.
- **Passwords** are checked against Nextcloud, then kept in server memory under a random 256-bit session id (TTL, capped
  count). The cookie is `HttpOnly; Secure; SameSite=Strict`, host-only, `Path=/s/<token>`, and bound to that token.
- **Same-origin safety** (when the proxy and the full app share a hostname, e.g. through split DNS): files are always served as
  `application/octet-stream`, `Content-Disposition: attachment`, `nosniff` and `CSP: sandbox`. All HTML is generated here and
  escaped; there is no JavaScript.
- **Resources:** bodies are streamed, upstream timeouts are set, at most 64 requests run at once (`503` beyond that).

Put it behind a reverse proxy that rate-limits `POST /s/*/unlock` and the rest, and runs an IP blocker.

## Configuration (environment)

| Variable | Default | |
| --- | --- | --- |
| `NCSP_LISTEN` | `127.0.0.1:8081` | address to listen on |
| `NCSP_UPSTREAM` | `http://127.0.0.1` | Nextcloud base URL, plain HTTP on the same host is intended |
| `NCSP_UPSTREAM_HOST` | `localhost` | `Host` header sent to Nextcloud (must be a trusted domain) |
| `NCSP_TRUSTED_PROXY` | unset | peer IP whose `X-Forwarded-For` is believed |
| `NCSP_SESSION_SECONDS` | `3600` | unlock session lifetime |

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
share with download disabled (what Nextcloud returns for that one, and that the proxy does not hand the file out anyway).
Tested against the Nextcloud public WebDAV endpoint `/public.php/dav/files/<token>`.
