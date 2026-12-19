# Security

## Reporting vulnerabilities

Do not open a public issue for security vulnerabilities. Report them privately through GitHub's private vulnerability reporting (Security Advisories) for this repository, with steps to reproduce and affected versions.

## Deployment hardening

A hardened systemd unit is provided at [deploy/nextcloud-share-proxy.service](deploy/nextcloud-share-proxy.service). Put runtime configuration in `/etc/nextcloud-share-proxy.env` (mode `0600`, owned by `root:root`; systemd reads it before dropping privileges for `DynamicUser=yes`).

Run the proxy behind a reverse proxy that terminates TLS, rate-limits `POST /s/*/unlock` and general traffic, limits concurrent connections, enforces client read timeouts as defense in depth, caps request body sizes to a few KiB (`client_max_body_size 4k` / `request_body { max_size 4KB }`), and speaks HTTP/1.1 upstream (`proxy_http_version 1.1`) while stripping `TE`. The built-in HTTP/1.1 server uses a fixed 81-thread pool (`1` accept + `64` workers + `16` busy-reply), sets per-connection read/write timeouts (10 s / 30 s), always replies with `Connection: close`, and rejects `Transfer-Encoding` (`501`) and ambiguous `Transfer-Encoding`+`Content-Length` (`400`).

## Security verification

Dependabot checks Cargo dependencies (including `fuzz/`), the container builder image, and SHA-pinned GitHub Actions weekly and opens security updates immediately. CI runs `cargo audit` (against the unified workspace `Cargo.lock`, including `fuzz/`) and `cargo deny check` daily on a schedule, and before publishing releases or container images.

Run these checks locally or in CI against locked dependencies:

```bash
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo audit
cargo deny check
cargo geiger --locked
```

Fuzzing (nightly, `cargo-fuzz`):

```bash
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_STRIP=false cargo +nightly fuzz run parse_multistatus
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_STRIP=false cargo +nightly fuzz run validate
```

AddressSanitizer check (nightly, Linux):

```bash
RUSTFLAGS="-Zsanitizer=address" cargo +nightly test --target x86_64-unknown-linux-gnu --locked
```

## Dynamic deployment checklist

Before exposing the proxy to the internet, verify the deployed chain end-to-end:

- **HTTP request smuggling:** Test ambiguous `Content-Length` / `Transfer-Encoding` framing and malformed headers against the real reverse-proxy -> `nextcloud-share-proxy` chain.
- **Slowloris / slow clients:** Verify the front reverse proxy enforces client read and header timeouts and caps open connections before traffic reaches `nextcloud-share-proxy`.
- **`X-Forwarded-For` hop count:** The proxy reads only the *last* entry of `X-Forwarded-For` from `NCSP_TRUSTED_PROXY` (the entry that proxy appended). If there is an extra hop in front of it (such as a CDN or second load balancer), the last entry will be that upstream hop's IP instead of the real visitor, breaking per-client limits and Nextcloud password throttling.
- **Real Nextcloud shares:** Test a single-file share, a folder share, a password-protected share, and a share with download disabled (`nc:hide-download`), including nested files inside a folder share (confirm whether Nextcloud sets `nc:hide-download` on child entries or returns `403` on `GET`). Confirm Nextcloud's `trusted_proxies` includes the proxy's address so failed password throttling tracks individual visitors rather than `127.0.0.1`.
