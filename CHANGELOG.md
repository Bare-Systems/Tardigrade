# Changelog

All notable user-facing changes to Tardigrade are documented here.

## [0.10.0] - 2026-12-31

Native Automatic HTTPS release: pure-Zig ACME certificate management
(account lifecycle, HTTP-01, native TCP TLS-ALPN-01, multi-SNI order groups,
durable atomic activation, and automatic renewal) is now promoted to `stable`
for the `general` TLS profile and included in standard release binaries
without any experimental build flag. Automatic certificate management remains
opt-in via operator configuration, and the `appliance` TLS profile continues
to fail closed.

### Added

- **Native Automatic HTTPS (ACME) promoted to stable on the `general` TLS
  profile (#759, #836, #837).** Standard `general`-profile release binaries
  now include the pure-Zig ACME client and automatic-HTTPS runtime with no
  `-Dacme-experimental` flag required (`automatic_https` /
  `TARDIGRADE_TLS_AUTOMATIC_HTTPS` defaults to `false`). The `appliance`
  profile continues to reject automatic HTTPS fail-closed with exit code 2.
  Added runnable `examples/automatic-https/` configuration validated by
  `scripts/validate-examples.sh`.
- **Multi-SNI ACME TLS-ALPN-01 (`acme-tls/1`) integration (#940 / #836).**
  `TARDIGRADE_TLS_ACME_CHALLENGES` accepts `http-01`, `tls-alpn-01`, or both
  comma-separated in preference order without duplicates, enforcing strict
  no-fallback outside the configured policy. `src/acme/groups.zig` adds
  `ChallengeType`/`ChallengePolicy` and defense-in-depth duplicate rejection;
  `src/acme/orders.zig` and `src/acme_renewal.zig` drive binding-scoped
  RFC 8737 challenge activation and cleanup via the existing native TCP TLS
  registry (never UDP/H3); `src/edge_gateway.zig` skips binding the HTTP-01
  listener when only `tls-alpn-01` is configured without `https_redirect`; and
  `scripts/interop/run-acme-local-ca.sh a6` verifies real Pebble TLS-ALPN-01
  multi-SNI interoperability (validated in run `52991751774` on `b30da1189`:
  222/222 passing with mandatory HTTP/3 coverage).

### Changed

- **Removed the `-Dacme-experimental` build gate (#837).** Standard
  `general`-profile builds (`zig build`, release archives, DEB/RPM) now ship
  opt-in Automatic HTTPS directly, and `tardi version` no longer emits
  `acme-experimental=...`. `scripts/verify-release-identity.sh` accepts both
  legacy and new `general`-profile release identities while rejecting
  `acme-experimental=true` and `acme-renewal-test-hook=true`.
- **ACME local-CA release gate (#837).** `.github/workflows/acme-local-ca.yml`
  runs the independent Pebble A3–A6 matrix with mandatory HTTP/3 verification
  and uploads only redacted JSON/JUnit evidence. A3 and A4 now execute against
  the unmodified standard binary (no test hooks); A5 and A6 continue to use
  only `-Dacme-renewal-test-hook` for deterministic clock offsets.
- **CI job rename.** Renamed `acme-experimental-integration` to
  `acme-integration` in `.github/workflows/ci.yml` and dropped
  `-Dacme-experimental` from its test invocations.
- GitHub Actions now cache the complete Zig 0.16.0 distribution separately
  from build artifacts, verify pinned official checksums on every install,
  and support configurable HTTPS fallback mirrors, including Cloudflare R2.
  Shared provisioning reports cold/warm timings without adding CI jobs.
  Docker smoke builds consume the verified archive in offline mode; local
  provisioning serializes installs with an ownership-checked hard-link lock
  and atomically publishes complete generations.
  Linux release identity checks have permanent offline regression coverage.
- Temporarily restrict automatic validation to Linux (including required full
  coverage on x86_64 and ARM64); retain direct manual macOS validation and both
  native macOS release artifact builders. Keep the required CI result strict
  for every remaining job and correct workflow shell lint findings.

### Fixed

- Waited for live A6 certificate publication before running identity checks in
  the independent Pebble harness (#837, #994).

## [0.9.1] - 2026-11-06

### Fixed

- Native TLS listeners now allow RSA-PSS (`rsa_pss_rsae_sha256`) server
  signatures, so a multi-SNI deployment with an RSA identity no longer fails
  every handshake with `error.CredentialProviderFailed` (#969).

## [0.9.0] - 2026-11-01

WebSocket release: WebSocket proxying now works over HTTP/1.1 Upgrade,
HTTP/2 (RFC 8441), and HTTP/3 (RFC 9220), alongside the generic response
cache, ACME automatic HTTPS, and the other changes below.

### Documentation

- **Native automatic HTTPS design (#831).** New `docs/ACME_AUTOMATIC_HTTPS.md`
  specifies the ACME architecture for #759: code audit, operator config
  grammar, issuance/renewal state machine, secret/trust boundary, credential
  generation integration, and the A2–A7 work split. The design landed ahead of
  the implementation; see the ACME entries under Added for what shipped.
- **`proxy_pass` URI rewriting semantics (#800).** `docs/PROXY_SECURITY.md` §6a
  now documents how request paths map onto `proxy_pass` targets, including the
  intentional nginx divergences (non-segment prefix joins, prefix stripping for
  URI-less `proxy_pass`, regex locations with a URI). A table-driven test pins
  the behavior. No runtime change.

### Added

- **Downstream HTTP/2 WebSocket proxying via RFC 8441 Extended CONNECT
  (#864).** A connection advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`
  once any location has `proxy_websocket on`; a validated Extended CONNECT
  (`:method: CONNECT`, `:protocol: websocket`, with the ordinary
  `:scheme`/`:authority`/`:path` triple) then runs the identical admission
  pipeline an HTTP/1.1 WebSocket upgrade already enforces -- route opt-in,
  auth/ACL/`forward_auth`/rate limits, Origin policy, 0-RTT replay safety,
  and tunnel capacity -- before translating to a fresh, never-pooled
  HTTP/1.1 `ws://`/`wss://` origin handshake and answering the stream with a
  downstream `:status: 200`. There is no upstream HTTP/2 WebSocket support
  yet. An admitted tunnel relays opaque H2 DATA against the upstream socket
  on its own dedicated thread pair, independent of the HTTP/1.1 path's
  reactor-thread pool, and shares its upgrade/tunnel metrics and close
  semantics (idle, lifetime, shutdown, reload preserve/drain, RST_STREAM,
  GOAWAY). A non-negotiated or malformed Extended CONNECT is rejected with
  zero upstream side effects. HTTP/3 (RFC 9220) extended CONNECT is covered
  by the entry below.
- **Downstream HTTP/3 WebSocket proxying via RFC 9220 Extended CONNECT
  (#821, #957).** A negotiated HTTP/3 Extended CONNECT (`:protocol:
  websocket`) is now admitted under the same gates as the HTTP/1.1 and
  HTTP/2 paths -- route opt-in (`proxy_websocket on`), auth/ACL/`forward_auth`,
  rate limits, Origin policy, 0-RTT replay safety, tunnel capacity, and the
  circuit breaker -- then translated to a fresh, never-pooled HTTP/1.1
  `ws://`/`wss://` origin handshake. An admitted stream is bound to a bounded
  stream-owned session and relayed on a dedicated coordinator, with partial
  delivery under backpressure, charges against the connection's buffered-byte
  budget, and QUIC `RESET_STREAM`/`STOP_SENDING`/connection-close, reload
  (`preserve`/`drain`), and shutdown cleanup. Refused handshakes are answered
  with an ordinary HTTP/3 response and no upstream side effects. A new
  aioquic-based RFC 9220 interop client exercises the path in CI.
- **Synchronous stale revalidation and bounded collapsed fills for the generic
  response cache (#934).** An expired in-memory `GET` representation with an
  `ETag` or `Last-Modified` validator now sends an origin-only conditional
  request on H1, H2, and H3. An origin `304` refreshes permitted freshness
  metadata while retaining the cached `200` body; a changed `200` follows the
  ordinary replacement path. Concurrent initial fills and synchronous
  revalidations are collapsed per config generation and normalized
  representation: one owner performs origin I/O while at most 32 waiters per
  key and 256 globally wait for up to 2 seconds, then recheck the cache.
  HTTP/3 waiters are parked as reactor-owned continuations so QUIC reset,
  timers, and unrelated streams continue to make progress. Established H3
  requests, including the first request that becomes a fill owner, now run
  on a bounded worker executor rather than inline on the single-threaded UDP
  reactor, so a slow origin fetch no longer stalls unrelated H3 connections;
  a resumed parked continuation that has already passed its own cancellation
  or request deadline resets its stream instead of re-entering routing/auth
  or serving a stale cache hit. The live waiter and owner-flight counts are
  exposed as Prometheus gauges.
  Overflow, timeout, cancellation, owner failure, reload, and shutdown all
  fail open to the normal independent proxy path; no cache mutex is held over
  origin I/O.

- **Automatic HTTPS bootstrap, activation and HTTP→HTTPS redirect for
  experimental builds (#884, epic #759 phase A4, child of #834).** On a
  general-profile build compiled with `-Dacme-experimental`,
  `TARDIGRADE_TLS_AUTOMATIC_HTTPS=true` now drives a real, running `tardi
  run` end to end: the main listener selects native TLS from process start
  even before any certificate exists (handshakes for managed hostnames fail
  closed with `NoCredentialAvailable`, never plaintext, never a self-signed
  stand-in); a restart recovers and republishes the last committed
  generation from disk with no network access; a background bootstrap makes
  one issuance attempt per managed group still missing a certificate,
  verifying (§6.4: chain coherence, key binding, exact SAN match, validity
  window) and durably persisting before ever publishing; and a new optional
  `TARDIGRADE_TLS_HTTPS_REDIRECT` (directive `https_redirect`) serves a
  `308` HTTP→HTTPS redirect from the dedicated HTTP-01 listener for managed
  hosts only, only once published. A hostname configured both as a manual
  `TARDIGRADE_TLS_SNI_CERTS` entry and an ACME-managed domain is now a
  config error. `rejectAcmeRuntime`, the blanket `tardi run` refusal every
  ACME-enabled config hit regardless of build flags, is gone — the
  experimental build/general-profile gate is what is left. This is not the
  renewal worker (#835) or TLS-ALPN-01/multi-SNI (#836): no scheduler, no
  periodic renewal, no release/support claim (`-Dacme-experimental` stays
  off by default and `docs/SUPPORT_MATRIX.md` is unchanged until A7, #837).
- **Conservative in-memory `proxy_pass` response caching (#901).** Setting
  `TARDIGRADE_PROXY_CACHE_TTL_SECONDS` above `0` now turns on a bounded,
  shared, in-memory GET response cache for the generic reverse-proxy data
  plane (H1, H2 and H3) -- previously this knob, and the sibling
  `_PATH`/`_KEY_TEMPLATE`/`_STALE_WHILE_REVALIDATE_SECONDS` config, only fed
  an unused control-plane helper store with no live reader, so enabling it
  did nothing for ordinary `proxy_pass` traffic. The cache runs strictly
  after routing, rewrite, auth/mTLS/`forward_auth`/policy/rate gates (a
  denial is never answered from a cache); only complete, buffered `GET 200`
  responses with an explicit origin `max-age`/`s-maxage` are stored, capped
  by the TTL and by new `TARDIGRADE_PROXY_CACHE_MAX_OBJECT_BYTES`/
  `_MAX_ENTRIES`/`_MAX_TOTAL_BYTES` limits; `Authorization`/`Cookie`/verified
  client-certificate requests, `auth required`/`forward_auth`/policy-gated
  routes, `HEAD`/`Range`/conditional requests, and `Set-Cookie`/`Vary`/
  `no-store`/`private`/`no-cache` responses all bypass it outright. New
  `tardigrade_proxy_cache_outcome_total{outcome="hit"|"miss"|"bypass"|"fill_error"}`
  metric. `TARDIGRADE_PROXY_CACHE_PATH` and
  `_STALE_WHILE_REVALIDATE_SECONDS` (no disk tier or stale-while-revalidate
  serving yet) now fail `tardi check`/startup instead of silently doing
  nothing. See the Support Matrix for the full contract; `Vary`/conditional
  handling (#902) and a hardened disk tier (#903) are tracked separately.
- **`Vary: Accept-Encoding` variants, `ETag`/`Last-Modified` conditional
  revalidation, and `HEAD` support for the generic response cache (#902,
  slice of #900's C2).** The cache from #901 now stores a bounded,
  FIFO-capped set of distinct `Vary: Accept-Encoding` representations per
  resource (new `TARDIGRADE_PROXY_CACHE_MAX_VARY_VARIANTS`, default `8`,
  max `16`) keyed on a normalized, order/case/whitespace-insensitive, q=0
  aware discriminator -- every other `Vary` field name, and `Vary: *`, still
  bypass storage outright. `If-None-Match`/`If-Modified-Since` are now
  evaluated against an already-fresh entry's retained `ETag`/`Last-Modified`
  and answered with a `304 Not Modified` (RFC 9110 §15.4.5 allow-listed
  headers only, no body) entirely from the cache, with no origin round trip;
  a hit this cache cannot validate (no matching stored validator) falls
  through to the origin exactly like a miss. `HEAD` is now served from a
  stored `GET` entry's metadata (headers, no body) instead of bypassing
  outright, but a `HEAD` response itself never fills the cache. Upstream-
  initiated revalidation of a *stale* entry (the cache issuing its own
  conditional request to the origin) and bounded single-flight fill
  collapsing are not part of this slice; tracked in a follow-up issue.
- **Crash-safe disk tier and bounded stale-while-revalidate for the generic
  response cache (#903, C3 of #900).** `TARDIGRADE_PROXY_CACHE_PATH` (an
  absolute path) now persists eligible fills to disk: one content-addressed
  file per cache key, written atomically (exclusive-create temp + `fsync` +
  rename + `fsync` parent directory) via the same hardened, symlink-
  refusing, ownership/permission-checked primitive ACME native state uses.
  A memory miss consults the disk tier before falling through to the
  origin, and a fresh disk hit is hydrated back into memory. Every record
  is tagged with a stable fingerprint over the route/upstream/cache-policy
  configuration; a process restart with unchanged config serves a prior
  entry, while any fingerprint change, corruption, truncation, or wrong-key
  record is a safe miss (best-effort deleted), never a leak across
  configurations. Bounded independently by new
  `TARDIGRADE_PROXY_CACHE_DISK_MAX_ENTRIES`/`_MAX_TOTAL_BYTES` (LRU
  eviction) with one bounded startup reconciliation scan; disk faults fail
  open to memory-only caching. `TARDIGRADE_PROXY_CACHE_STALE_WHILE_REVALIDATE_SECONDS`
  (requires a nonzero TTL, capped at 7 days) now extends a cache entry's
  serving window past its freshness lifetime: a stale hit is still answered
  immediately, while triggering at most one bounded, single-flight (per
  key, and globally capped by new
  `TARDIGRADE_PROXY_CACHE_REVALIDATION_MAX_CONCURRENCY`, default `4`)
  background revalidation GET that reuses the entry's `ETag`/`Last-Modified`
  as conditional validators rather than a blind re-fetch. A response
  carrying `must-revalidate`/`proxy-revalidate` is never served stale. Both
  knobs previously failed `tardi check`/startup outright; new
  `tardigrade_proxy_cache_outcome_total{outcome="stale"|"revalidation_spawned"|"revalidation_skipped_concurrency"}`
  metrics. See the Support Matrix for the full contract; bounded
  simultaneous-miss fill collapsing remains a follow-up.

- **Native H2 `rewrite` support with `forward_auth` parity (#814).** The
  native HTTP/2 route path now runs a bounded effective-route loop for
  location `rewrite` actions, matching H1/H3: every location reached through
  a rewrite enforces its own `auth required`, `forward_auth` and path policy
  against the rewritten target, a self-rewrite falls back to the server root
  only after re-gating, a `?query` in the replacement replaces the request
  query, and chains longer than 4 locations fail closed with 508. Verifiers
  judge the client's original credentials, never an earlier hop's
  auth-asserted replacement, and forward_auth grants accumulate across hops
  but are dropped by any later denial. Previously an H2 `rewrite` location
  fell through to `else => return null` and answered with the default 404.

- **Finite HTTP/2 request execution off the connection frame loop (#866).**
  Downstream H2 route/auth/proxy/static handling now runs on a bounded,
  shared worker pool (`TARDIGRADE_H2_REQUEST_WORKER_THREADS`,
  `TARDIGRADE_H2_REQUEST_QUEUE_CAPACITY`) instead of the connection's own
  frame-reader loop, so one slow request no longer stops that connection
  from parsing sibling-stream frames, WINDOW_UPDATE, PING or RST_STREAM.
  Completions are relayed back through the #865 outbound scheduler's
  connection-owned wakeable wait; RST_STREAM/GOAWAY/shutdown cancel or drain
  outstanding jobs exactly once. A saturated per-connection or process-wide
  bound is a clean request-scoped rejection, never a fallback to inline
  execution. No persistent-stream, CONNECT, or WebSocket behavior is added.

- **Native ACME accounts, JWS transport and durable state (#832).** New
  `src/acme/` layer for epic #759 phase A2: P-256 account keys, ES256 JWS
  signing, a bounded HTTPS transport with a preloaded CA trust-anchor
  snapshot (`UpstreamTlsOptions.trust_anchors`), directory/nonce/newAccount
  handling with a finite `badNonce` retry budget, and a permission-checked,
  atomically-written, lock-protected state directory. No certificate is
  requested or activated. The §4 config grammar (`TARDIGRADE_TLS_AUTOMATIC_HTTPS`,
  `_ACME_AGREE_TOS`, `_ACME_STATE_DIR`, `_ACME_CA_BUNDLE_PATH`, ...) is now
  parsed and validated, but enabling it is still rejected in release builds;
  `-Dacme-experimental` builds add `tardi acme-account` (account bootstrap only).
  Tests: `zig build test-acme` (fake CA that verifies every signed request,
  plus `fuzz: ACME:` corpus targets).
- **Bounded, host-scoped native HTTP-01 challenge store (#877, epic #759
  phase A3 slice).** `src/http/acme_challenge_store.zig`'s `ChallengeStore`
  now keys entries by `(managed host, token)` instead of token alone, so a
  token minted for one managed hostname can never be used to retrieve the
  key authorization for a different, wrong, or malformed Host. Tokens are
  validated against `^[A-Za-z0-9_-]{16,128}$` and key authorizations capped
  at 256 bytes before any byte is retained; the store caps out at 128 live
  entries with a caller-supplied TTL, enforces expiry on every lookup (not
  only a sweep), and a full store rejects the new challenge rather than
  evicting an active one. `getCopy`/`put`/`remove`/`expire` take an explicit
  `now` so expiry is deterministic in tests, and `matchManagedHost` scopes a
  request Host against the configured managed set, rejecting userinfo and
  default-port tricks rather than normalizing them. No certificate is
  requested, issued or activated; the dedicated HTTP-01 listener and ACME
  order state machine remain out of scope (tracked in #833).
- **Isolated, bounded native HTTP-01 challenge listener (#881, epic #759
  phase A3 slice).** New `src/http/acme_http01_listener.zig`: a dedicated
  plaintext listener (`TARDIGRADE_TLS_ACME_HTTP01_LISTEN`, directive
  `acme_http01_listen`, default `0.0.0.0:80`) with its own small bounded
  accept pool (≤ 64 concurrent connections, excess accepted-and-closed; 8 KiB
  request-head cap; a 5 s head-read deadline and a 10 s total per-connection
  deadline; one request per connection, no bodies, upgrades, or keep-alive).
  It serves only `GET`/`HEAD /.well-known/acme-challenge/<token>` for a
  managed host from the existing `ChallengeStore` (#877) — `404` for a miss,
  `421` for an unmanaged Host — and never reaches application routing,
  proxying, auth or rewrite. Bound before the privilege drop/chroot, like the
  main listener; a bind failure fails startup, and the address is
  startup-fixed (a reload that changes it is rejected as restart-required).
  No certificate is requested, issued or activated, and `tardi run` still
  refuses every ACME-enabled config (`rejectAcmeRuntime`) regardless of this
  change.
- **Native ACME order/authorization/finalize/download engine, wired end to
  end through the real gateway HTTP-01 listener (#882, #883, epic #759 phase
  A3, closes #833's remaining children).** `src/acme/orders.zig`'s `obtain()`
  drives one RFC 8555 order group end to end (new-order, per-authorization
  HTTP-01 challenge ack/poll, finalize, download) over A2's `Client`,
  publishing each key authorization to the #877 `ChallengeStore` only
  immediately before the challenge-ready POST and removing it on every exit
  path -- success, CA failure, timeout, or cancellation. New
  `src/acme/live_http01_tests.zig` (`zig build test-acme`) proves this engine
  composes with the real, running #881 `Listener` and the real
  `ChallengeStore`: a live TCP HTTP-01 GET against the real listener (not an
  in-process fake) drives the fake CA's validation decision, exercising
  single-host issuance to an owned, unverified `IssuedChain`; that a token
  published for one managed host never answers for a sibling managed host;
  and that a key-authorization mismatch on the live fetch fails the
  authorization closed with no residue in either the store or the listener.
  No certificate is requested against a real CA, issued to, or activated for
  any live TLS identity -- `tardi run` still refuses every ACME-enabled
  config regardless of this change; A4 (#834/#879) owns verification,
  persistence and activation of the `IssuedChain` this engine returns.
- **WebSocket reactor lifecycle observability (#829, #827).** Tunnel close
  metrics now distinguish `client_error` from `upstream_error` (previously one
  `error` label; the access log keeps `error`). New gauges/counters:
  `tardigrade_websocket_reactor_rejected_total`, `_queue_depth`,
  `_queue_high_water` and `tardigrade_websocket_tunnel_slots_high_water`.
  Adds deterministic tests for admission-time reload policy resolution,
  repeated reloads and shutdown during handoff.

- **H1/H2 downstream mTLS interop (#763).** New `scripts/interop/run-h1-h2-mtls-interop.sh`
  (CI job `h1-h2-mtls-interop`) drives the real gateway with curl `--http1.1`,
  curl `--http2` and `openssl s_client`: required/optional modes, bad-certificate
  classes, verified identity and forged-header replacement, per-SNI two-CA policy
  with `421` on SNI/Host mismatch, and CA-bundle rotation via reload.

- **Certificate-aware routing and forward_auth identity (#763).** New location
  directives `client_cert required` and `client_cert_allow KIND VALUE`
  (`fingerprint`, `subject`, `issuer`, `san_dns`, `san_email`, `san_uri`) gate a
  route on the handshake-verified client certificate, so an optional-mTLS
  listener can leave most routes open and require identity only where needed.
  Anonymous requests get `403 client_certificate_required`; a verified but
  non-matching identity gets `403 client_certificate_denied`; the gate runs
  before `forward_auth` and behaves identically on H1, H2 and H3. `forward_auth`
  subrequests now receive the verified identity as `X-Tardigrade-Client-Cert-*`
  headers built from connection state; client-supplied copies are never
  forwarded. Certificate refusals are always `no-store`, and a response that
  passed a certificate gate is never shared-cacheable (`private` at most), even
  with a global `Cache-Control: public`. Fixes the H1 client-auth snapshot dropping the verified identity
  once an earlier hop's auth had asserted headers.

- **Per-SNI / per-server downstream mTLS policy and trust (#763).**
  `tls_client_verify`, `tls_client_verify_optional`, `tls_client_ca_path` and
  `tls_client_verify_depth` are now accepted inside `server { }` blocks. The
  policy is selected from the TLS ClientHello SNI before the
  `CertificateRequest` is emitted (never from the HTTP `Host`), so
  `api.example.com` can trust CA A and require a certificate while
  `admin.example.com` trusts CA B and another host has mTLS disabled; a
  certificate trusted for one host cannot authenticate to another. Each policy
  has its own trust generation, reload swaps the whole table atomically (a bad
  bundle rejects the reload; in-flight handshakes keep their pinned
  generation), absent/unmatched SNI falls back to the default server block or
  the listener-wide settings, and H1/H2/H3 behave identically. A request whose
  `Host` maps to a different client-auth policy than the connection's
  SNI-selected one is answered `421`. Enabling or changing client verification
  is now hot-reloadable (previously restart-owned on H3 and when first enabled).

- **Downstream mTLS client-certificate authentication on the native TLS
  listener (#763).** `TARDIGRADE_TLS_CLIENT_VERIFY=true` now sends a TLS 1.3
  `CertificateRequest` and verifies the client chain with the pure-Zig PKI path
  validator against `TARDIGRADE_TLS_CLIENT_CA_PATH` (no system-store fallback),
  requiring `clientAuth` EKU, key possession and a path within
  `TARDIGRADE_TLS_CLIENT_VERIFY_DEPTH`. `TARDIGRADE_TLS_CLIENT_VERIFY_OPTIONAL`
  admits certificate-less clients while still verifying any certificate that is
  presented. Verified identity is asserted to proxied upstreams as bounded,
  escaped `X-Tardigrade-Client-Cert-*` headers (fingerprint, subject, issuer,
  serial, first SAN of each type); every client-sent `X-Tardigrade-*` header is
  stripped. The CA bundle is rotated atomically on config reload (a bad bundle
  rejects the reload; in-flight handshakes keep their generation). Supported on
  HTTP/1.1 and HTTP/2. Revocation, per-SNI trust and certificate-aware routing
  are not yet implemented. See `docs/CONFIGURATION.md#downstream-mtls`.

- **Downstream mTLS on HTTP/3/QUIC (#763).** `TARDIGRADE_TLS_CLIENT_VERIFY`
  can now be combined with `TARDIGRADE_HTTP3_ENABLED`: the QUIC handshake sends
  the same `CertificateRequest`, validates against the same CA bundle with the
  same depth/EKU/required-or-optional rules, and proxied HTTP/3 requests carry
  the same verified `X-Tardigrade-Client-Cert-*` identity (client-supplied
  `X-Tardigrade-*` headers are stripped). The TCP and QUIC listeners share one
  trust store, so a reload rotates both. A rejected certificate closes the QUIC
  connection with a TLS alert and no request reaches the application. Covered
  by real-UDP runtime tests, fuzz targets for client-certificate chains and
  identity rendering, and an external-client (aioquic) interop run
  (`scripts/interop/run-h3-mtls-interop.sh`). The former config-validation
  rejection of this combination is removed. While HTTP/3 is enabled, changing
  the client-auth mode (`_CLIENT_VERIFY`/`_OPTIONAL`) requires a restart and a
  reload attempting it is rejected; CA bundle and depth still reload in place.

- **Pooled HTTP/2 SSE responses now enforce the long-lived response lifecycle
  (#843).** Decoded HTTP/2 response headers are classified before downstream
  commitment, so a full shared stream cap returns a pre-commit 503 while a
  healthy multiplexed sibling remains usable. Admitted streams retain their
  configuration generation, are interruptible at reload and process-published
  shutdown drain deadlines without weakening the normal upstream response
  deadline, reset only their own HTTP/2 stream on lifecycle closure, and
  release all queue and relay-buffer accounting exactly once.

- **Long-lived response streams now drain deterministically on reload and
  shutdown (#844).** A successful reload preserves streams admitted under
  `preserve`, while `drain` streams close at the deadline fixed by their first
  superseding generation; rejected and subsequent reloads cannot disturb or
  extend that deadline. Graceful shutdown actively terminates every admitted
  stream at its configured drain deadline, including quiet SSE peers, so a
  stream cannot leave the worker pool waiting forever. The access log now
  records `response_stream_close_reason` (`reload` or `shutdown`) alongside
  the corresponding fixed-label Prometheus close counter.

- **HTTP/1 SSE responses now enforce the shared long-lived response lifecycle
  (#842).** The streaming relay identifies `text/event-stream` from response
  metadata before committing the downstream head, admits it against the
  process-wide cap, and returns a deterministic 503 when capacity is exhausted.
  Admitted streams retain their configuration generation, honor its reload
  `preserve`/`drain` policy and drain deadline, and record exactly one close
  reason and duration for upstream close, client close, timeout, or reload.
  Existing relay-buffer reservations and slow-reader backpressure remain in
  force for plaintext and native-TLS HTTP/1 clients.

- **DNS SRV upstream discovery (#766).** `TARDIGRADE_UPSTREAM_SRV_NAME`
  resolves `_service._proto.name` SRV records, resolves each target to
  A/AAAA, and builds the upstream pool from SRV priority (lowest = primary,
  higher = ordered backups) and weight. Refresh follows the record TTL within
  configurable bounds with jitter, runs off the event loop, and swaps the live
  set atomically. DNS failures keep the last good set for a bounded stale
  window; NXDOMAIN clears it. TLS upstreams verify the logical service name.
  Discovery state is exported as `tardigrade_upstream_discovery_*` metrics.

- **Shared lifecycle controls for long-lived streamed HTTP responses (#841).**
  Added a strict process-wide active-stream cap (default 256), generation-bound
  reload `preserve`/`drain` policy with per-location overrides, and a 30-second
  default reload drain window. Admissions retain their exact configuration
  generation, use race-safe process-wide slot accounting, and are unaffected by
  failed reloads. New fixed-cardinality metrics report active streams,
  admission outcomes, closed-stream duration, and `client`, `upstream`,
  `timeout`, `reload`, `shutdown`, or `capacity` close reasons. This is the
  protocol-neutral control plane; HTTP/2-upstream relay integration remains
  tracked separately under #843.

### Fixed

- **Regex proxy locations no longer borrow strip prefixes from unrelated
  prefix locations (#799).** A request such as `/app/x.php` matched by
  `location ~ \.php$` now preserves the full request path when proxied, even
  if a separate `/app/` prefix location exists.

- DNS A/AAAA discovery now resolves hostnames (it previously only parsed IP
  literals), and discovered URL strings are no longer freed under in-flight
  requests when the set changes. Discovered endpoints now honour health state.

### Security

- **Native H2 rewrite targets are gated by the client's own credentials, never
  a prior hop's `forward_auth`-asserted header (#814).** Follow-up to #885:
  the bounded H2 rewrite loop's path-policy check (`auth_approval_routes`)
  evaluated the *mutated* request headers after `forward_auth_upstream_headers`
  had replaced a header for the origin, so a verifier-asserted
  `X-Approval-Token` (or any other asserted header an approval policy reads)
  could satisfy a rewritten location's approval requirement for a client that
  never presented one, and could just as easily deny a legitimate client whose
  own credential an earlier hop's assertion happened to overwrite. The check
  now always sees the client's original headers, matching the existing
  verifier/origin header separation. Rewritten `auth required`, rewritten-path
  policy and rewrite-budget refusals are also now explicitly `no-store`, and a
  `forward_auth` `Decision` is released on any error raised while recording it
  (preserving headers, applying upstream assertions, or adding it to the
  per-request grant set), instead of only on the ordinary deny/add paths.

- **Native H2 no longer double-frees an allowed `forward_auth` `Decision` on
  an allocation failure while adding it to the per-request grant set (#888).**
  `gateway_forward_auth.Grants.add` takes ownership of the `Decision` it is
  given whether it succeeds or fails, freeing its arena itself on error. The
  caller cleared its own "still owned" flag only after that call returned,
  so an `OutOfMemory` from `Grants.add` left the flag set and the caller's
  deferred cleanup freed the same arena a second time. The flag now clears
  before the call.

- **Every production secret wipe now uses the canonical zeroization helper,
  and the crypto-boundary audit enforces it (#784).** About 100 remaining
  wipes in the pure-Zig crypto provider and the TLS 1.3 backend
  (handshake secrets, PSK binders, key-exchange scalars, record buffers)
  called the standard library's `secureZero` directly. They now use the
  project's own helper, which cannot be optimized away and is far faster on
  x86_64 (see #750). `zig build audit-crypto-boundary` now fails if
  production crypto, TLS, QUIC, PKI or HTTP code calls
  `std.crypto.secureZero` in any spelling. It also fails if the
  secret-bearing TLS record queues or QUIC CRYPTO buffers are cleared with a
  plain `@memset`.

- **Session-ticket identity scratch buffers are now wiped reliably when
  released (#783).** TLS (native listener) and HTTP/3 session-ticket
  issuance zeroed the buffer holding the serialized ticket identity, then
  released it with an ordinary free. Safety builds overwrite freed memory
  with a poison pattern after the wipe, and ReleaseFast builds are allowed
  to drop the wipe entirely. Both issuers now release it through the
  canonical secure zero-and-free helper, so the allocator always receives
  zeroed memory, on success and failure paths alike.

### Changed

- **CI now runs in two changelog-driven modes, smoke and full (#806)** — PRs
  get a fast smoke run unless they add a numbered release heading to
  `CHANGELOG.md`, which (like a push promoting a release to `main`, or a manual
  `mode=full` dispatch) runs the complete suite. Require the single `CI result`
  check in branch protection; see `docs/CI.md`.

- **Bounded `zig build test-fast` developer/agent gate (#944).** Profiled
  the default `zig build test`'s 28 run artifacts and found its wall time
  dominated by two single RSA-3072/4096 keygen/sign test cases (~21s each in
  a Debug build's unoptimized bigint modexp) plus a handful of real-socket/
  subprocess/benchmark targets. `test-fast` skips just those two cases (via
  a new `TARDIGRADE_TEST_FAST` env var the full suite and CI leave unset)
  and omits the real-socket QUIC/H3 UDP smoke, the H3 soak, the OpenSSL
  differential, and the benchmark correctness smoke — each still reachable
  through its own existing step and the unmodified default `test`. New
  `-Dexe-test-filter=<substring>`/`test-exe-filtered` selects one named test
  out of the ~2000-case `exe_unit_tests` population without running the rest,
  guarded by a small static check against a filter matching zero tests
  (Zig's own test filtering has no such failure mode on its own). See
  CONTRIBUTING.md's "Test performance" section for the measured baseline.

- **WebSocket tunnels no longer hold a request worker each (#818).** A
  worker still runs the handshake and every admission check (auth,
  `forward_auth`, rate limits, Origin, 0-RTT, tunnel cap), then hands the
  established tunnel to a small fixed pool of WebSocket reactor threads and
  goes back to serving requests. Each reactor thread relays many tunnels
  from one `poll()` with the same fixed per-direction buffers,
  backpressure, idle/lifetime timeouts, reload `preserve`/`drain` behavior
  and shutdown drain as before. Idle tunnels cost no wakeups: a reactor
  thread sleeps until a socket is ready, a tunnel's own earliest deadline, a
  handoff, or a hot reload or shutdown (which wake it immediately). TLS work
  per tunnel per turn is bounded, so a peer that keeps the TLS record layer
  busy without sending data cannot stall the other tunnels on its thread. Plaintext and native TLS (`wss://`) clients are both handed
  off, and the handshake's access-log line is still written once, at close.
  New `proxy_websocket_reactor_threads` /
  `TARDIGRADE_PROXY_WEBSOCKET_REACTOR_THREADS` (default one per four CPUs,
  between 1 and 4; startup only). Because tunnels no longer take workers,
  the default `proxy_websocket_max_tunnels` is now a quarter of the
  descriptor soft limit (at most 4096) instead of half the worker threads,
  a single-worker process now accepts upgrades, and an open tunnel no longer
  counts against `max_in_flight_requests` (it still counts as an active
  connection). New metrics: `tardigrade_websocket_reactor_threads`,
  `_reactor_tunnels`, `_reactor_thread_tunnels_max`,
  `_reactor_handoffs_total` and `_reactor_wakeups_total`.

### Performance

- **Cheaper QUIC connection teardown (#782).** Closing a QUIC connection
  used to write over its ~530 KB TLS adapter state three times: once while
  wiping the handshake buffers, then with a second whole-struct wipe, then
  with a full reset. The buffers are now wiped exactly once and only the
  small remaining fields are reset, cutting adapter teardown by about 3x in
  ReleaseFast (≈22 µs to ≈7 µs on aarch64). Secrets are still securely
  wiped, and the adapter keeps its crypto provider for reuse.

## [0.8.2] - 2026-09-29

### Added

- **WebSocket relaying through `proxy_pass` (#812)** — a location with
  `proxy_websocket on;` relays HTTP/1.1 WebSocket connections (RFC 6455) to
  its origin, so applications behind Tardigrade can use WebSockets without a
  second proxy. The handshake runs every gate an ordinary request does (rate
  limits, ACLs, `auth required`, `forward_auth`, path policy) before a fresh
  upstream connection is opened; a denied handshake never reaches the origin,
  and a replay-exposed (0-RTT) handshake gets 425. Handshakes are validated
  strictly (GET over HTTP/1.1, `Connection: upgrade`, a 16-byte
  `Sec-WebSocket-Key`, version 13, no body or body framing): 400 otherwise,
  426 with `Sec-WebSocket-Version: 13` for another version. The origin gets
  the usual forwarding, request-ID, trace, identity and `proxy_set_header`
  headers with `Upgrade: websocket` and `Connection: Upgrade` set by
  Tardigrade; subprotocol and extension negotiation pass through. Its `101`
  must carry the matching `Sec-WebSocket-Accept` (502 otherwise); any other
  answer is relayed as an ordinary response. Upgrade connections are never
  pooled, retried, replayed or mirrored. After the `101`, bytes are tunneled
  both ways without frame parsing, with one fixed buffer per direction
  charged to the proxy-buffer limits, so a slow reader backpressures the
  sender instead of growing memory. Tunnels close on either side's close,
  after `proxy_websocket_idle_timeout_ms` (default 60 s), after the optional
  `proxy_websocket_max_lifetime_ms`, or at the end of the shutdown drain
  window. `proxy_websocket_origins` adds an `Origin` allowlist against
  cross-site WebSocket hijacking. Hot reload behavior is configurable with
  `proxy_websocket_reload` (top-level default, per-location override):
  `preserve` (the default) keeps open tunnels relaying under the
  configuration they were admitted with, even if the reload changed or
  removed their location, while `drain` closes them
  `proxy_websocket_reload_timeout_ms` (default 30 s) after the first
  successful reload that supersedes that configuration. The policy and
  timeout are fixed when the tunnel opens, later reloads never extend a
  drain deadline, failed reloads never affect open tunnels, and shutdown
  still closes every tunnel at the earlier of its reload and shutdown
  deadlines. Each tunnel holds a worker thread, so
  `proxy_websocket_max_tunnels` (`TARDIGRADE_PROXY_WEBSOCKET_MAX_TUNNELS`)
  caps them per process (default: half the worker threads, rounded down, so
  a single-worker process refuses upgrades instead of letting one tunnel
  block every other request) and an
  over-capacity handshake gets 503 before the origin is contacted. `wss://`
  works on both hops over the native TLS stack. HTTP/2 and HTTP/3 extended
  CONNECT are not supported and not advertised, so browsers use HTTP/1.1 for
  WebSockets. Without `proxy_websocket`, `Upgrade` is still stripped and an
  upstream `101` is still refused. New metrics:
  `tardigrade_websocket_upgrades_total{outcome}`,
  `tardigrade_websocket_tunnels_active`,
  `tardigrade_websocket_tunnel_bytes_total{direction}`,
  `tardigrade_websocket_tunnel_duration_seconds` and
  `tardigrade_websocket_tunnel_closes_total{reason}` (including `reload`);
  the handshake's access
  log line is written when the tunnel closes, with `tunnel_close_reason`,
  `tunnel_duration_ms` and byte counts. See
  [examples/websocket-proxy](examples/websocket-proxy/README.md).

### Fixed

- **`tardigrade_active_connections` no longer drifts upward under connection
  churn.** Plaintext and native-TLS connections closed their socket before
  releasing their connection slot, and slots are keyed by fd number, so a
  connection accepted in between could reuse the number and have its slot
  dropped by the late release. Each occurrence leaked one count, which also
  consumed `TARDIGRADE_MAX_ACTIVE_CONNECTIONS` headroom. Slots are now
  released before the socket is closed.
- **Pipelined HTTP/1.1 requests are no longer dropped.** When a client sent
  more than one request in a single write, only the first was answered: the
  bytes read behind it were discarded, and the connection then sat idle
  until its timeout. They are now kept and served in order. Moving those
  bytes to the front of the connection buffer now waits until the current
  request is finished, since its parsed path and headers point into that
  buffer.

### Documentation

- WebSocket and server-sent events (#762): `docs/CONFIGURATION.md` documents
  `proxy_websocket`, `docs/PROXY_STREAMING.md` documents proxying SSE as a
  streamed response (prompt flushing, bounded slow readers, upstream stalls,
  reconnects, and the shutdown caveat for long-lived streams), and
  `docs/SUPPORT_MATRIX.md` replaces the stale "WebSocket, SSE, and mux
  realtime paths" entry. The `TARDIGRADE_WEBSOCKET_*` and `TARDIGRADE_SSE_*`
  settings, left over from removed built-in endpoints, are documented as
  having no effect.

## [0.8.1] - 2026-09-28

### Added

- **Per-location external authentication with `forward_auth` (#761)** — a
  location can now ask an auth service (oauth2-proxy, Authelia, or your own)
  whether a request may proceed, the role NGINX `auth_request` and Caddy
  `forward_auth` fill. Tardigrade sends a bounded HTTP/1.1 subrequest carrying
  the client's end-to-end headers plus `X-Forwarded-Method/-Uri/-Host/-Proto/-For`,
  `X-Original-Method/-URI`, the request ID and a W3C `traceparent`. A 2xx
  allows the request, and `forward_auth_client_headers` (for example a
  refreshed `Set-Cookie`) are added to the response the client receives. A
  4xx, or a redirect with a `Location`, is relayed to the client with its
  body, `Location`, `WWW-Authenticate` and the same allowlisted headers; a
  304 or other non-redirect 3xx fails closed, and conditional/range headers
  are never sent to the auth service. Responses to allowed requests are
  never shared-cacheable, since a CDN would otherwise serve them without the
  auth check: `Cache-Control: no-store` when the auth service added headers
  such as a session cookie, otherwise the origin's directives (all
  `Cache-Control` fields, `no-store` winning) made `private`. CDN and
  surrogate cache fields (`CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`,
  `Surrogate-Control`, `Edge-Control`, `X-Accel-Expires`) are removed, a
  configured `Cache-Control` in `TARDIGRADE_ADD_HEADERS` cannot override the
  policy, and a response that cannot carry it is replaced by a 503. Auth
  denials, fail-closed errors and protected 425 responses likewise end with
  exactly one `no-store` and no CDN/surrogate field, even with such headers
  configured globally. Over HTTP/2, a `rewrite` action in a forward_auth
  location is not supported yet and answers 404 (#814).
  Every denial is
  `Cache-Control: no-store` (which the allowlists cannot name), and `HEAD`
  gets the head without a body.
  Timeouts, connect failures, 1xx/5xx and malformed responses fail closed with
  `forward_auth_failure_status` (default 503). `forward_auth_upstream_headers`
  copies auth-response headers (for example `X-Auth-Request-User`) to the
  upstream after removing any client-supplied copy, and cannot name
  Tardigrade-owned forwarding, identity or trace headers. Auth-response
  fields nominated by `Connection` are never copied, and client
  `X-Forwarded-*`/`X-Original-*` headers never reach the auth service. The
  client's `Authorization` and `Cookie` always reach it, even when also named
  as upstream headers, so a location can verify one token and send the
  origin another.
  Request bodies are not sent unless `forward_auth_body` sets a limit. Auth runs after rate
  limiting and `auth required`, before mirrors, retries and the location
  action, on HTTP/1.1, HTTP/2 and HTTP/3; protected locations reject
  replay-exposed 0-RTT, including HTTP/2 streams deferred until the handshake
  completes. HTTP/2 now also serves `root`/`alias` locations, which previously
  returned 404. New counter:
  `tardigrade_forward_auth_total{protocol,outcome}`. See
  [examples/forward-auth](examples/forward-auth/README.md).

### Fixed

- **A peer that disconnects at the wrong moment can no longer abort the
  gateway on macOS.** macOS returns `EINVAL` from `setsockopt` on a socket
  whose peer has already shut down, and Zig's `std.posix.setsockopt` treats
  `EINVAL` as unreachable, so setting a socket timeout or `TCP_NODELAY` on
  such a connection crashed the process. A `catch` around the call could not
  prevent this. It could hit accepted client connections, upstream and
  Unix-socket origins, FastCGI/SCGI/uWSGI adapters, and pooled connections,
  and it surfaced as an intermittent macOS CI abort. These calls now go
  through a setter that reports the failure: a best-effort timeout is skipped
  and the next read or write sees the closed connection, and a required one
  fails that connection or upstream request (502) instead of the process.
  HTTP/3's advisory UDP socket-option probes use the same setter, so a kernel
  that rejects an option reads as unsupported.

### Security

- **A location `rewrite` can no longer reach a protected resource around its
  gates.** On HTTP/1.1 a rewritten request was served from the server `root`
  without matching locations again, so `location = /go { rewrite ^
  /admin/secret.txt last; }` returned a file under a protected `/admin/`
  location with no `auth required` or `forward_auth` check. HTTP/1.1 now
  re-matches the rewritten target, as HTTP/3 already did. On both protocols
  every location in a rewrite chain enforces its own `auth`, `forward_auth`
  and path policy against the rewritten target, and `forward_auth` sees the
  rewritten URI. HTTP/3 keeps auth-asserted request headers across a
  rewrite instead of reverting to the client's, while every verifier in the
  chain (including built-in `auth required`) judges the client's original
  credentials, never a token an earlier hop minted for the origin. A rewrite
  back into the same location re-runs that location's gates against the
  rewritten target before the server `root` answers; a chain longer than 4
  locations fails with 508 instead of falling back to the static root. A
  `?query` in a location rewrite's replacement now replaces the request query
  on both protocols (HTTP/3 previously dropped it).

## [0.8.0] - 2026-09-28

### Added

- **`proxy_set_header` sets, overwrites or clears upstream request headers
  (#809)** — nginx-compatible, in `location` and `server` blocks, so a header
  pin such as Keycloak's `X-Forwarded-Proto https` no longer needs a separate
  proxy in front of the origin. Every copy of the header is replaced, whether
  the client sent it (duplicates and any case) or Tardigrade generated it
  (`X-Forwarded-*`, `X-Real-IP`, ...); `""` removes it. `Host` also sets the
  HTTP/2 `:authority`, and cannot be cleared: `proxy_set_header Host "";` is
  rejected, and a `Host` value that expands empty falls back to the
  `proxy_pass` host. Values can use `$host`, `$http_host`, `$remote_addr` (the
  resolved client IP), `$scheme`, `$proxy_add_x_forwarded_for` and
  `$request_id`. A location with its own rules replaces the server block's
  list. `tardi check` rejects invalid names, CR/LF and control characters,
  unknown variables, duplicate names, `Content-Length`, `Transfer-Encoding`,
  `Early-Data`, `X-Tardigrade-*`, and non-empty hop-by-hop headers. Applies to
  HTTP/1.1, HTTP/2 and HTTP/3 clients on the buffered and streaming proxy
  paths. See
  [CONFIGURATION.md](docs/CONFIGURATION.md#upstream-request-headers-proxy_set_header).

### Fixed

- **The streaming proxy no longer returns 502 for large upstream response
  heads (#809)** — with `TARDIGRADE_PROXY_STREAMING_MODE` enabled, a response
  head larger than `TARDIGRADE_PROXY_STREAM_BUFFER_SIZE` (16 KiB by default),
  such as a long `Location` plus several `Set-Cookie` headers from an identity
  provider, failed with `StreamTooLong`. Heads up to 64 KiB now relay; the
  overflow goes into a fixed side buffer charged in full to the proxy-buffer
  limits before allocation and released once the head is parsed. A spill those
  limits cannot admit fails with 503; heads over 64 KiB still fail with 502.

### Security

- **HTTP/2 and HTTP/3 clients resolve the client IP behind a trusted proxy
  tier (#809)** — both front ends keyed ACLs, rate limits, `X-Real-IP` and
  `X-Forwarded-For` on the connecting peer, so behind a CDN or tunnel every
  request appeared to come from the proxy. When the peer matches an explicitly
  configured `TARDIGRADE_TRUSTED_UPSTREAM_IDENTITIES` entry, the client IP is
  now resolved as on HTTP/1 (`TARDIGRADE_REAL_IP_HEADER`, then
  `X-Forwarded-For` walked from the right, then `X-Real-IP`). Without
  configured trust the transport peer stays authoritative, so a direct client
  still cannot choose its own address (#756). An untrusted peer's
  `X-Forwarded-For`, `X-Real-IP` and real-IP header are no longer forwarded to
  the origin.

## [0.7.4] - 2026-09-25

### Fixed

- **Non-idempotent requests are no longer replayed after an ambiguous failure
  on a pooled upstream connection (#785)** — 0.7.1 retried POST/PATCH on a
  fresh connection after any write error on a reused keep-alive connection
  (#787). A write can transmit part of a request before it fails, so the
  origin could already have acted on it. A non-idempotent request is now
  replayed at most once, and only when the first `write(2)` on a plain
  TCP/unix socket fails with zero bytes accepted (Linux only). Partial writes,
  TLS write errors, and a request written before the origin closed without a
  status line return 502 for non-idempotent methods, and idempotent methods
  still retry once. The same rule now covers the streaming proxy path and
  pooled HTTP/2 upstreams, which also replayed any method before. Idle
  connections the origin already closed are still retired at checkout before
  any byte is written, so the idle-gap 502s behind #787 stay fixed. New
  per-origin counters: `tardigrade_upstream_pool_stale_retries_zero_byte_total`,
  `..._stale_retries_idempotent_total`, and
  `..._stale_replay_refused_total`. HTTP/2 outcomes appear under the
  `h2:`/`h2c:` upstream label. See
  [UPSTREAM_POOLING.md](docs/UPSTREAM_POOLING.md#stale-connection-replay-policy-785).
- **An exact `location` with a full `proxy_pass` URI no longer doubles the path
  when a shorter prefix location exists (#798)** — with `location =
  /mcp/health { proxy_pass http://up/mcp/health; }` next to `location /mcp`,
  `GET /mcp/health` was sent upstream as `/mcp/health/health`. The exact
  block's URI is now forwarded unchanged; exact blocks targeting a bare origin
  keep the mount-prefix stripping used by split-upstream routes.

### Security

- **The client IP can no longer be spoofed through `X-Forwarded-For` behind a
  trusted proxy (#791)** — Tardigrade used the *leftmost* `X-Forwarded-For`
  entry, which the client controls because CDNs and proxies append the real
  address rather than replace it. Any client could therefore rotate its
  per-IP rate-limit bucket and forge the `client_ip` in access logs, even
  with `TARDIGRADE_TRUSTED_UPSTREAM_IDENTITIES` configured. The chain is now
  walked from the right, skipping only trusted proxy hops. New
  `TARDIGRADE_REAL_IP_HEADER` (for example `CF-Connecting-IP`) takes
  precedence when set, and `TARDIGRADE_TRUSTED_UPSTREAM_IDENTITIES` now
  accepts CIDR blocks.

## [0.7.3] - 2026-09-25

### Fixed

- **`proxy_pass` with a URI no longer appends a trailing slash when the request
  path equals the location prefix (#796)** — with `location /mcp {
  proxy_pass http://ekho-mcp:8000/mcp; }`, `POST /mcp` was forwarded as
  `/mcp/`, so frameworks such as Starlette/FastMCP answered with a 307 that
  leaked the internal upstream URL. An empty suffix now leaves the proxy_pass
  URI unchanged (`/mcp` → `/mcp`, `/mcp/` → `/mcp/`), including for an exact
  location that shares its path with a prefix location.

## [0.7.2] - 2026-09-24

### Fixed

- **Hostname upstreams are resolved again (#786)** — since 0.5.0, a
  `proxy_pass http://<name>:<port>` upstream failed every request with 502
  (`error.ParseFailed`) because upstream hosts were only accepted as IP
  literals. Host names are now resolved through /etc/hosts and the system DNS
  configuration (Docker Compose and Kubernetes service names), and each
  resolved address is tried in turn. The same fix applies to FastCGI, SCGI,
  uWSGI, memcached, mail, and approval-webhook upstreams addressed by name.

## [0.7.1] - 2026-09-24

### Fixed

- **Requests on a stale pooled upstream connection are retried on a fresh one
  for every method (#787)** — when a reused keep-alive connection fails while
  the request is being written, the upstream never saw it, so buffered proxying
  now retries once on a fresh connection instead of returning 502 for POST/PATCH.

## [0.7.0] - 2026-09-17

### Added

- **Fuzz-campaign orchestration and evidence capture are now available
  (#740, #741, #755)** — reproducible local and Proxmox campaign runners now
  record manifests, watchdog outcomes, exact crash inputs, provenance, and
  preservable fuzzer state. The control plane handles detached long-running
  rows, SSH keepalives, remote-stage cleanup, and evidence-integrity failures
  explicitly so a clean run, a finding, and an interrupted row remain
  distinguishable. The sustained #675 validation flow now pins each campaign
  to an explicitly requested published release tag and its resolved commit,
  rather than following a moving development branch.

### Changed

- **Release security hardening closes cross-protocol ambiguity, memory, and
  origin-crash paths (#756)** — HTTP/1 now rejects duplicate/malformed Host fields
  and absolute-form/Host authority disagreement. HTTP/2 validates the complete
  pseudo-header envelope and values before its HTTP/1 adapter, strips padding,
  ignores extension frames safely, validates SETTINGS, bounds HPACK state, and
  enforces concurrent-stream plus aggregate request-memory limits. HTTP/3 now
  applies equivalent header/framing checks and per-request plus aggregate
  request-memory ceilings. Valid unregistered origin status codes no longer
  trap response conversion, while malformed FastCGI/SCGI/uWSGI statuses fail
  closed instead of becoming 200. Persistent session and approval credentials
  are atomically written with owner-only permissions and temporary plaintext
  buffers are wiped. Authorization policy time windows now reject malformed or
  out-of-range hours, and device request authentication uses the documented
  HMAC-SHA256 construction with constant-time MAC verification. Policy regex
  compilation/execution failures and invalid approval booleans also deny the
  request instead of silently skipping the affected rule. Configured ACL and
  HSTS state is now prepared transactionally for startup/reload rather than
  being disabled on parse/allocation failure. Policy enforcement now runs on
  the production H1, H2, and H3 paths; denied H1 bodies are never mirrored,
  valid identities satisfy H2/H3 required-auth locations, and H3 ACL/rate-limit
  decisions use the QUIC transport peer rather than a spoofable `X-Real-IP`.
  Malformed policy/scope/approval mappings fail configuration validation.
  SMTP/IMAP upstream TLS now verifies hostname and CA without permitting
  truncation, mail replies are bounded, UDP proxy reads have deadlines, and
  memcached JSON/TTL parsing rejects invalid input without traps or leaks.
  Failed session, approval, and TLS ticket-key persistence also removes its
  owner-only temporary credential file instead of leaving secret/key material
  behind after write, sync, or rename errors. Transcript files are created
  owner-only atomically, closing the prior create-then-chmod exposure window.
  JWT and session-derived identity fields are validated at asserted-header
  boundaries, preventing CR/LF-bearing claims from injecting upstream HTTP or
  SMTP headers. Geo-blocking configurations now require an explicit trusted
  proxy/CDN source and reject country headers received from any other peer.
  Best-effort mirror delivery now uses bounded native HTTP/TLS transport and a
  bounded ignored response, preventing a stalled mirror from holding a worker
  indefinitely. The SMTP asserted-identity boundary rejects any inbound
  `X-Tardigrade-*` field in the message-header section — whether or not the
  request is authenticated — so a client can neither forge an identity nor
  suppress the authoritative one, with case-insensitive `DATA` and header
  matching. Trusted-peer matching compares parsed IP addresses instead of
  truncated text, closing a bypass where two IPv6 addresses differing only in
  the final hextet compared equal. Mirror targets must name `http` or `https`
  explicitly, rejected at startup/reload rather than silently downgraded to
  cleartext. IP access-control policy is now owned by the configuration
  generation a request leased, so a reload can neither free rules underneath an
  in-flight request nor let an older request skip a denial its own configuration
  requires. Approval persistence serializes snapshot and write under one lock so
  a delayed writer cannot overwrite newer approval state, and approval restore
  works at all (it previously failed on every non-empty store). Approval,
  session, and device-HMAC credential copies are wiped through the canonical
  `secureZero` path, and the device registry is created owner-only and refuses
  to append to a group/world-accessible file or serialize delimiter-bearing
  credential fields. Approved tokens now expire at their configured TTL and
  bind exactly to their issued method, path, and identity rather than treating
  request paths or `*` methods as patterns. Location `auth required` denials no
  longer mirror the denied request body. HTTP/2 gates inbound HEADERS and
  DATA on the stream state machine rather than request-assembly bookkeeping, so
  a peer cannot open a second request on a stream whose response is still
  outstanding, and CONNECT is refused at stream scope instead of failing inside
  the shared HTTP/1 adapter. Approval and command state mutations now remain
  atomic on allocation failure instead of retaining dangling pointers, and all
  related JSON — including command envelopes sent upstream — uses structural
  encoding rather than interpolating identities, paths, actors, errors, IDs,
  params, or upstream bodies. Structured/application logs,
  health/status responses, and Prometheus device labels likewise escape
  request-controlled data, preventing forged audit records and metrics.
  Authentication subrequests and approval webhooks now use bounded native
  transports; webhook payloads and response heads are capped, and both trust
  boundaries require certificate/URL-host verification. Auth subrequests cannot
  inherit a normal origin's verification bypass or SNI override.

- **Secret zeroization is now materially faster on x86_64, and the
  guarantee is now Tardigrade-owned (#741)** — `crypto.secrets.secureZero`
  no longer wraps `std.crypto.secureZero`, which is `@memset` over a
  volatile slice. LLVM drops the `volatile` there and lowers it to an
  ordinary `memset` libcall; on x86_64-linux that binds to
  `compiler_rt.memset`, a byte-at-a-time store loop, even with libc
  linked. The clear was always performed, so this was never a correctness
  or non-elision defect — but it made every bulk wipe roughly 22x more
  expensive on x86_64 than on aarch64. `secureZero` now writes through
  wide volatile vector stores, which cannot be merged, widened, or
  dropped. A QUIC connection teardown (`QuicTlsAdapter.deinit`, 529,944
  bytes of wipeable state, reachable by connection churn) drops from
  ~414 µs to ~254 µs of CPU on x86_64. Every production secret wipe now
  routes through the canonical helper, including
  `encrypted_stream.ByteQueue`'s plaintext cleanup, which previously used
  a plain `@memset`.

- **HTTP/2 and HTTP/3/QUIC are promoted to stable (#738)** — the support
  matrix and public/operator docs now describe the stable native downstream
  protocol contract for HTTP/1.1, HTTP/2, and HTTP/3/QUIC. The promotion is
  tied to the retained H2 baseline, #593/#699 real-H3 baseline, the v0.6.5
  installed-artifact #677 sweep, ngtcp2/GnuTLS plus aioquic black-box H3
  closeout, and the passing Public Homebrew Smoke run for the published
  artifact path. The docs also call out the stable-contract limits explicitly:
  H2 is TLS/ALPN-only downstream, H3 requires UDP reachability and
  Tardigrade-owned Alt-Svc advertisement, and H3 listener-owned transport
  changes require restart.

- **Fuzz verification is faster and keeps leak detection enabled (#757, #758,
  #774, #775)** — the TLS encrypted-stream cleanup oracle now compares storage in
  vector-sized byte chunks while retaining full-capacity clearing checks, and
  the HTTP/3 command-sequence target uses a target-local debug allocator that
  preserves leak checking without the otherwise unbounded diagnostic stack
  metadata cost during sustained fuzzing.

### Fixed

- **TLS and HTTP/3 error-state handling is stricter and remains bounded under
  hostile transitions (#741, #755)** — TLS 1.3 HelloRetryRequest key-share
  violations now return `illegal_parameter`; HTTP/3 stops accepting new state
  after close, rejects bytes after a request FIN, skips streams reset before
  first acceptance, and caps retained peer unidirectional-stream state with
  `H3_EXCESSIVE_LOAD`.

- **QUIC stream reassembly resists fragmented-input CPU and final-size attacks
  (#741, #749)** — per-stream out-of-order receive state now caps disjoint
  segments at 256, preventing a peer from growing the repeated-scan
  reassembly path into an O(n²) CPU denial of service. A STREAM FIN that
  undercuts already buffered out-of-order bytes is also rejected rather than
  resurrecting an invalid smaller final size.

- **TLS queue discard is now amortized O(1) without retaining stale plaintext
  copies (#741)** — `ByteQueue` and `PlaintextProvenanceQueue` advance a lazy
  read prefix instead of shifting every remaining byte on each discard.
  Subsequent compaction securely wipes the obsolete plaintext duplicate before
  reusing its backing storage.

- **HTTP/3/QPACK protocol validation now handles fragmented and malformed peer
  input without ambiguous state (#775)** — QPACK dynamic references fail when
  capacity is zero; fragmented unidirectional stream-type prefixes retain
  parser state; peer request streams require a header section; invalid
  response pseudo-headers and status values fail closed; informational
  responses do not complete a request; and transport/application close codes
  remain distinguishable.

### Testing

- **Campaign models and their independent oracles were hardened (#741, #755,
  #757, #758)** — TLS resumption and transcript models now match their actual
  contracts, bounded HTTP/3 stream-pressure paths have deterministic
  regressions, fuzz findings are detected even when the Zig runner exits zero,
  and the encrypted-stream cleanup oracle compares `bool` storage through an
  exact byte view on every supported architecture.

### Build

- **GitHub CodeQL SARIF upload action was updated (#703).**

## [0.6.5] - 2026-08-31

### Added

- **Benchmark evidence can now be uploaded to Google Drive (#720, #727,
  #732)** —
  historical benchmark baselines and large evidence artifacts were moved out of
  the repository, and `scripts/upload-benchmarks-gdrive.rb` now uploads
  performance results with regression coverage and dependency-audit allowlist
  support for the Google API libraries.

- **Proxmox KVM performance campaign tooling is available (#699)** —
  reproducible benchmark scripts and cross-machine competitive baselines now
  cover Tardigrade, Caddy, HAProxy, NGINX, and HTTP/3 listener-sharding
  scenarios on the Proxmox test environment.

### Changed

- **Streaming proxy responses keep upstream connections reusable and write more
  efficiently (#717, #719)** — streamed proxy responses now preserve keepalive
  when framing permits it and coalesce downstream writes, reducing the RTT-bound
  collapse observed in the post-0.6.4 streaming benchmark investigation.

### Fixed

- **HTTP/3 response backpressure resumes correctly over QUIC (#707)** — large
  H3 responses now continue after QUIC stream send-buffer backpressure instead
  of treating a temporarily full stream as terminal.

- **Client-RTT streaming benchmark measurements are isolated from origin RTT
  (#728, #729)** — the permanent streaming-proxy regression harness now keeps
  client-facing RTT evidence separate from origin RTT so performance checks
  measure the intended response path.

### Testing

- **Native upstream TLS reuse has deterministic hostile-record regression
  coverage (#697, #731)** — a socketpair-backed native TLS pool harness now
  completes a real TLS 1.3 handshake, proves clean persistent reuse, rejects
  complete unsolicited application data, quarantines fragmented protected
  application records across checkout, closes them after terminal hostile
  classification, and covers idle `close_notify` classification.

- **Native upstream TLS reuse soak coverage is now automated and less fixture
  sensitive (#721, #724, #730)** — the reuse test tolerates origin startup
  jitter, a dedicated soak workflow exercises native TLS pooling, and the
  documented stale-checkout investigation records the old nested-origin fixture
  lifecycle failure mode separately from production pool behavior.

- **Streaming proxy performance regressions produced diagnosis and verification
  evidence now archived in Drive (#715, #718)** — loopback and cross-machine
  benchmark evidence documented the RTT-collapse root cause and the post-fix
  behavior for the streamed response path before #720 moved large benchmark
  artifacts out of Git tracking.

## [0.6.4] - 2026-08-27

### Fixed
- **HTTP/3 responses larger than the QUIC per-stream send buffer now resume
  after backpressure (#701)** — H3 response writes now keep an explicit send
  cursor and the runtime parks/resumes large responses across event-loop
  passes instead of treating a full 256 KiB QUIC stream send buffer as a
  terminal failure.

- **TLS upstream pooling no longer discards healthy fragmented-record
  connections (#695)** — the post-release TLS staleness check added during the
  F-06 hardening campaign could treat a partial TLS record already buffered in
  the record layer as proof that application data was pending on an idle
  upstream connection. That made otherwise reusable TLS upstream connections
  look stale and closed them aggressively. The pool now distinguishes genuine
  application plaintext or peer shutdown from incomplete ciphertext, quarantines
  unresolved fragmented records instead of misclassifying them, and records
  clearer diagnostics for the quarantine path. Regression coverage exercises
  the reuse/staleness classifier so TLS pooling keeps working without reopening
  the ghost-response poisoning gap fixed in `0.6.3`.

- **HTTP/3 static fallback and HEAD response parity are now aligned with the
  stable H1/H2 behavior (#677, #694)** — the release sweep found H3-only gaps
  where paths that should fall through to the top-level static root returned
  `404`, and HEAD responses for static content could report a transmitted-body
  length of `0` or the uncompressed representation length instead of matching
  the equivalent GET response headers. H3 now applies the same top-level static
  fallback and GET-equivalent compression metadata used by the other stable
  paths while still suppressing the HEAD body.

- **Proxied HEAD responses preserve trustworthy upstream `Content-Length`
  metadata across H2/H3 paths (#677, #694)** — H2/H3 release-sweep work closed
  gaps where proxied HEAD responses could lose the upstream representation
  length, borrow it from short-lived parser storage, or preserve it before
  applying the upstream `Connection` nomination filter. The proxy now owns the
  value for later header encoding, fills it for h2c-origin buffered responses,
  and strips hop-by-hop-nominated lengths before they can cross the trust
  boundary.

### Testing
- **HTTP/2 and HTTP/3 release sweep coverage now exercises the published
  artifact contract (#677, #694)** — `scripts/run-http-release-sweep.sh` and
  the lower-level black-box harness now cover H2 proxied HEAD behavior, H3
  static fallback, H3 upstream error propagation, H3 cancellation/recovery,
  and H3 GOAWAY drain-boundary behavior against a selected `TARDI_BIN`. The
  committed evidence compares the published `v0.6.3` artifact with the fixed
  source build and documents the expected pre-release failures that this
  `0.6.4` cut is intended to publish.

- **Full TLS conformance is now a repeatable v0.6.x hardening gate (#674,
  #693)** — a scheduled and manually runnable `tls-conformance-full.yml`
  workflow runs the full OpenSSL/GnuTLS TLS interop profile and the pinned
  external H3/QUIC peer matrix, failing unless the required rows finish with
  zero unexplained failures or skips. The retained hardening evidence records
  116/116 full-profile rows passing and real external H3/QUIC peer coverage,
  including HelloRetryRequest scenarios in both directions.

## [0.6.3] - 2026-08-26

### Fixed
- **Twenty-eight auth/framing defects found by a live F-06 black-box campaign (#673)** —
  `scripts/run-f06-auth-framing-campaign.sh` fires raw HTTP/1.1 probes at a
  real local edge fronting a disposable upstream (plus a deliberately
  hostile one, on both the buffered and a forced-streaming proxy route) and
  found:
  - Upstream response `Connection` header could smuggle a header past
    hop-by-hop stripping: a malicious/misbehaving upstream sending
    `Connection: X-Foo` alongside `X-Foo: ...` could ride `X-Foo` through to
    the client. The request direction already honored client-nominated
    hop-by-hop headers (RFC 7230 §6.1); the response direction did not.
  - That same nomination check only consulted the first `Connection` field
    when the header was duplicated, in both directions -- and a first fix
    attempt that joined every occurrence into a fixed 4 KiB buffer was
    itself bypassable by padding earlier fields past the buffer boundary.
  - Duplicate `Authorization` fields were accepted whenever the field a
    given code path happened to read first was valid, silently ignoring a
    second, malformed field.
  - The client identity used to key rate-limit buckets and access logs
    could be freely rewritten via `X-Forwarded-For`/`X-Real-IP` from *any*
    client, even behind a correctly configured `trusted_upstream_identities`
    trust boundary, because that resolution never consulted it.
  - Upstream response headers were forwarded to the client with no
    control-character validation at all, unlike client request headers,
    letting a hostile/compromised upstream inject a bare CR or NUL into a
    header value the client received.
  - The buffered proxy path forwarded an illegal body for upstream
    `204`/`304`/`1xx` responses whenever the upstream included one, even
    though those statuses are bodiless by definition regardless of
    `Content-Length` -- a real response-splitting vector, since a
    downstream client would treat the illegal bytes as the start of the
    next response on the connection.
  - Both the buffered and streamed proxy paths could still return a
    bodiless upstream connection to the idle pool for reuse whenever
    nothing had trailed the header block *at the instant it was parsed* --
    a malicious/misbehaving upstream could send just the headers, wait
    until the connection was pooled, and only then send an illegal body or
    a full ghost response, poisoning whatever unrelated request checked
    the connection out next. The streamed path's own copy of this fix
    turned out not to run at all in production for exactly the response
    family it targeted (only inside a conditional that is false for
    bodiless responses), requiring a second, separate fix.
  - The first interim `1xx` response in a chain (e.g. `103 Early Hints`)
    was wrongly treated as the complete exchange on the buffered proxy
    path, silently discarding whatever actually followed -- including the
    real final response. The streamed proxy path had the same bug in a
    separate code path, fixed separately.
  - A duplicate upstream `Content-Length` resolved to whichever field
    happened to appear last instead of being rejected, so reversing field
    order could flip which (possibly smaller, leaving "extra" bytes past
    the parsed boundary) value won.
  - Upstream status-line parsing was not strict: a bare LF right after the
    status line could hide a `Connection`-nominated header from the
    nomination filter (buffered path) or get swallowed into the reason
    phrase and re-emitted to the client with the embedded LF intact
    (streaming path), and an unparseable status code silently defaulted to
    `200`/`0` instead of being rejected.
  - Even after the fix above, all three status-line-parsing call sites each
    kept their own independent boundary-finding logic that merely happened
    to agree; consolidated into one shared `parseStrictStatusLine()`.
  - Upstream `Transfer-Encoding` matching accepted any comma-separated list
    containing a `chunked` token (e.g. `chunked, gzip`) as plain chunked
    framing, silently discarding the unrecognized coding, and never
    rejected a duplicated `Transfer-Encoding` field the way duplicate
    `Content-Length` already was.
  - An upstream response carrying both `Transfer-Encoding: chunked` and
    `Content-Length` was deliberately allowed through with
    `Transfer-Encoding` given precedence -- the classic smuggling
    ambiguity RFC 7230 §3.3.3 says to reject outright, not resolve.
  - An upstream `101 Switching Protocols` response fell through to being
    re-serialized to the client as an ordinary bodiless final response by
    a generic reverse-proxy path with no actual protocol-tunnel support,
    leaving the client believing the connection had switched protocols
    while Tardigrade still parsed it as HTTP/1.1.
  - The buffered path's chunked-body decoder reported only the decoded
    payload, not how many input bytes it consumed, so the exchange loop
    marked the upstream connection reusable unconditionally the instant
    decoding succeeded -- even with extra/ghost bytes already sitting past
    the terminating chunk's trailer section in the same read (the
    chunked-body counterpart of the bodiless pool-poisoning fix above). It
    also skipped the two bytes after each chunk's data without checking
    they were a literal CRLF, and computed chunk boundaries with unchecked
    arithmetic a maliciously oversized hex chunk-size could overflow into
    a safety-checked panic.
  - The shared status-line parser required exactly three decimal digits
    but never checked they fell inside RFC 9110 §15's valid `100..599`
    status code range, so a value like `099` or `600` parsed successfully
    -- and on the buffered path, an unrejected `099` was later reformatted
    straight back out to the client as the invalid response line
    `HTTP/1.1 99 ...`.
  - The campaign's own request-framing smuggling oracle sent every
    malformed/ambiguous probe with no `Authorization` header, so "zero
    upstream hits" was equally explained by the `/protected` auth gate
    rejecting the request regardless of what the framing parser would have
    done -- masking whether the parser itself was actually correct on 15
    live cases.
  - Once probes carried valid auth, the REQUEST direction turned out to
    have the same `Transfer-Encoding` list-matching defect already fixed on
    the response direction: a coding list like `chunked, gzip` was accepted
    as plain chunked framing.
  - The request-side chunked-body decoder accepted EOF right after a
    nonzero chunk with no terminating zero-chunk ever seen (treating a
    truncated body as complete), never required the trailer section to
    reach its own blank-line terminator, and always reported the whole
    buffer as consumed regardless of where the chunked body's encoding
    actually ended -- silently swallowing a pipelined next request's bytes.
  - Neither chunked-body decoder (request or response direction) validated
    that a non-blank trailer line was actually `name: value` syntax; a line
    with no colon at all was accepted as "a trailer".
  - The buffered path's request-completeness check had no
    `Transfer-Encoding` awareness at all: a chunked request with no
    `Content-Length` was declared "complete" the instant its headers
    finished, before a single body byte arrived, handing the parser an
    empty body and treating the connection as ready for the next request
    while the real chunked body was still in flight on the wire.
  - The streaming path's interim-`1xx`-discarding loop had no cap on how
    many interim responses a hostile origin could drip-feed, no
    cancellation check inside the loop, and a shared arena across every
    iteration that never freed a discarded interim head's allocations
    until the whole request ended.
  - `UpstreamPool.checkout()` handed back an idle pooled connection without
    checking whether its peer had sent anything (or closed) since release
    -- so a "ghost" response delayed until after release, on a
    `Content-Length`/chunked response that legitimately landed on its
    declared boundary (not just the already-covered bodiless case), could
    still poison a later, unrelated request over the same connection. Fixed
    with a transport-aware staleness check: a raw-fd poll for plain
    connections (a raw-fd poll on TLS connections flagged routine
    post-handshake protocol chatter, e.g. session tickets, as staleness and
    broke TLS connection pooling outright -- caught before merge by the
    native-TLS integration suite), and for TLS connections, nonblockingly
    driving the record layer through everything already queued and
    checking whether genuine application plaintext or a clean shutdown
    emerges -- also failing closed if the record layer still owns
    unresolved ciphertext when the drive stalls, since a partial record is
    not proof nothing is pending. This went through two more rounds of
    scrutiny before landing: a first version broke TLS pooling on Linux ARM
    CI for reasons not fully explained, prompting an attempted revert that
    a documentation/code mismatch briefly failed to actually apply; a
    second review caught both the mismatch and a genuine false-clean gap in
    the drive logic itself. See `docs/SECURITY_TEST_PLAN.md` defect 27 for
    the full history.
  - The two newly-added chunked-body trailer checks validated only "does
    this line contain a colon", not real `field-name: value` syntax -- and
    two more production trailer-consuming implementations (the streaming
    request-upload reader and the streaming response-relay's trailer
    consumer) had no validation at all. Fixed with one shared validator
    used by all four.
  - That shared trailer validator's field-name check
    (`isValidHeaderName()`) claimed to implement RFC 7230's `token`/`tchar`
    grammar but only rejected control characters, space, DEL, and colon --
    every other ASCII separator (`()<>@,;"/[]?={}`) still passed, on every
    header-name validation site in the codebase, not just trailers. Fixed
    by making it an actual `tchar` validator.

  All twenty-eight fixed with regression coverage in `gateway_proxy_headers.zig`,
  `src/http/request.zig`, `src/http/request_context.zig`, `src/http/headers.zig`,
  `src/gateway_connection.zig`, `src/http/upstream_pool.zig`,
  `src/http/upstream_tls.zig`, `src/http/chunked_upload.zig`, and
  `gateway_proxy.zig`; see `docs/SECURITY_TEST_PLAN.md` (F-06) for the full
  campaign writeup.

### Testing
- **Linux release archive compatibility verification (#671)** — adds a new blocking `verify-linux-archive` job to the release CI pipeline that ensures `linux-x86_64` `.tar.gz` release artifacts can successfully start, serve traffic, and gracefully shut down on the project's required older userlands (Ubuntu 22.04 LTS and Rocky Linux 9). Release builds remain pinned to the `x86_64-linux-gnu.2.28` target, and a pull-request `linux-release-smoke.yml` workflow catches linkage or runtime regressions before merge.

## [0.6.2] - 2026-08-25

### Fixed
- **Linux release/DEB/RPM builds now pin a portable glibc floor** — the
  published `v0.6.1` `linux-x86_64`/`linux-aarch64` archives required
  `GLIBC_2.36`, newer than several still-supported distros ship. Confirmed
  on real hardware: the binaries failed to start on Ubuntu 22.04 LTS (glibc
  2.35, including inside official Homebrew's own `homebrew/brew` container)
  and Rocky Linux 9 (glibc 2.34). `release.yml`'s Linux matrix entries now
  build with `-Dtarget=<arch>-linux-gnu.2.28`, matching the established
  manylinux2014/RHEL8 portable-Linux-binary floor; Darwin builds and the
  Docker image (which bundles its own glibc) are unaffected. CI now asserts
  the floor stays pinned.

## [0.6.1] - 2026-08-25

### Fixed
- **Release/Docker builds now pin a portable CPU baseline** — the published
  `v0.6.0` `linux-x86_64`/`linux-aarch64` archives and the Docker image were
  built with a plain native `zig build`, which embeds the exact CPU feature
  set of the GitHub Actions runner that built them rather than a portable
  baseline. Confirmed on real (non-emulated) x86_64 and ARM64 hardware: the
  `v0.6.0` binaries crash with `Illegal instruction` on hardware that
  doesn't match the build runner's specific microarchitecture. `release.yml`
  and the `Dockerfile` now build with `-Dcpu=baseline`, and CI asserts both
  keep the flag.

## [0.6.0] - 2026-08-24

### Added
- **Production dependency boundary enforcement (#651)** — production source,
  build, package, container, and binary audits now enforce the project-wide
  native-only implementation boundary rather than the old TLS-library deny
  list. The source audit has fixtures for forbidden production FFI, system
  linkage, vendored C/C++, runtime loading, package metadata, multiline
  Docker installs, indirect build linkage, and nominally test-named helper
  bypasses; the binary audit rejects dynamic dependencies outside the narrow
  OS/runtime substrate allowlist.

- **Operator quickstart and canonical `tardi`/`tardigrade.conf` first-run
  contract (#157)** — `docs/QUICKSTART.md` is the canonical 5-minute
  walkthrough: install/build, `tardi init <profile>`, `tardi check`,
  `tardi run`, and a real request, for both the static-site and
  reverse-proxy profiles, plus the explicit `-c <path>` form. `tardi check`
  with no path now validates `./tardigrade.conf` directly instead of the
  stale `./tardigrade.toml`, matching the nginx-style filename `tardi run`,
  generated profiles, examples, and packaging already use (a
  `TARDIGRADE_CONFIG_PATH` override still takes precedence for `run`, as
  documented). Built-in `--help` now presents `tardi` as the canonical
  command throughout, with `tardigrade` named only as a compatibility
  alias. README gains a short Quickstart teaser and a prominent link
  instead of a second onboarding surface.

- **Profile-aware `tardi init <profile>` first-run config generator (#162)** —
  `tardi init static|proxy|tls|metrics|prod` writes a ready-to-check
  nginx-style `tardigrade.conf` starter to stdout only (no banner or status
  text, so `tardi init proxy > tardigrade.conf` produces a clean file), with
  descriptive aliases (`static-site`, `reverse-proxy`, `tls-termination`,
  `metrics-enabled`, `production-baseline`) resolving to byte-identical
  output. The existing `tardi config init` gains the same profiles via
  `--profile <profile>`; its file-writing behavior (positional output path,
  `--stdout`, `--force`, overwrite refusal, parent-directory creation) and
  the no-profile generic starter are unchanged. `tls`/`prod` profiles point
  at operator-owned certificate paths rather than embedding credentials, and
  `metrics` documents the existing `/status/metrics` endpoint instead of
  introducing new config syntax.

- **RFC 9002 packet pacing for HTTP/3 (#256-C)** — QUIC now spreads outbound
  application data across the round trip instead of writing until the
  congestion window is full. A window bounds how much data may be outstanding,
  not how fast it may leave, so a sender with plenty of nominal capacity could
  still hand its whole window to the first router in the path as one burst and
  take queue-overflow loss for it.

  The schedule is a leaky bucket filling at RFC 9002 §7.7's rate
  `N × congestion_window / smoothed_rtt`. Tardigrade uses `N` of 2 in slow
  start and 1.25 in congestion avoidance — a local policy carried over from the
  earlier QUIC recovery drafts, not an RFC requirement; RFC 9002 fixes the rate
  form and asks only that `N` be a small value above 1. Two things follow:
  datagrams leave one interval apart once the bucket is empty, and a burst is
  capped at a NewReno initial window for the current datagram size, which also
  caps what a connection returning from idle may send at once. BBR and other
  rate estimators remain out of scope.

  Only application data waits on the bucket. PTO probes, Initial/Handshake
  flights, DPLPMTUD probes, and path-validation probes are charged to it but
  never delayed by it — a probe is how a stalled connection recovers, and the
  handshake is already bounded by the initial window and by anti-amplification.
  Being exempt does not make them free: when one leaves an empty bucket the
  balance goes negative, and refill repays that debt before releasing ordinary
  traffic again. Pure ACKs are exempt outright, neither delayed nor charged,
  since an ACK-only packet is not congestion-controlled traffic and metering it
  would only add latency to the peer's loss recovery. Congestion control and
  anti-amplification stay the hard gates — pacing only ever delays a datagram,
  never authorises one.

  Packet construction never sleeps: `pollTransmitOnPath` declines to build
  paced data while the bucket is short, and the listener folds the connection's
  next release time into the same sleep it already computes from timers, so a
  paced connection neither spins nor sleeps past its own deadline. Because
  pacing intervals are routinely sub-millisecond — a 480 kB window over a 10 ms
  RTT is one datagram every ~20 µs — the QUIC listener now waits with `ppoll`
  on Linux and a `kqueue` timeout on the BSDs, falling back to millisecond
  `poll` elsewhere; without that, rounding each release up to 1 ms would have
  capped the listener at one burst per millisecond regardless of window and RTT.

  There is no operator knob — a pacing rate adjustable independently of the
  window would be a way to defeat congestion control rather than to tune it.
  See `docs/HTTP3_ROLLOUT.md`.
- **Explicit Congestion Notification for HTTP/3 (#256-E)** — the QUIC listener
  now marks outbound datagrams ECT(0), counts the codepoints on received
  packets, reports them to peers in ACK_ECN, and validates the counters peers
  report back. A congested router can mark a packet instead of dropping it, so
  congestion control reacts a round trip earlier and without a retransmission.

  ECN is validated per network path and only after the handshake is confirmed;
  a migration re-validates rather than inheriting an answer measured elsewhere.
  Because the peer's counters are an input to congestion control and reachable
  by anything on the path, they are checked against what was actually sent —
  counters that regress, exceed what was marked, report a codepoint this
  endpoint never sends, or fail to grow when marked packets are acknowledged
  all turn marking off for that path. CE reports drive congestion response only
  on a validated path, and the counters reported back come only from packets
  that passed AEAD authentication, so an off-path spoofer cannot inflate them.
  Every failure ends in ordinary non-ECN operation, never a connection error —
  which is the common outcome on the open internet, where a great deal of
  deployed gear clears or rewrites the field.

  Platform support is gated on verified per-OS socket constants (Linux, Darwin,
  FreeBSD); anywhere else the listener simply runs without ECN.
  `TARDIGRADE_HTTP3_ECN` (default `true`) disables it outright, for hosts where
  a middlebox drops marked traffic rather than clearing the marks — the one
  failure mode per-path validation cannot see. The runtime status snapshot
  publishes whether marking is actually running along with marked-sent,
  validated-path, disabled-path, and CE counts. See `docs/HTTP3_ROLLOUT.md`.
- **Tunable UDP socket buffers for the HTTP/3 listener (#256-D)** —
  `TARDIGRADE_HTTP3_UDP_RECV_BUFFER_BYTES` and
  `TARDIGRADE_HTTP3_UDP_SEND_BUFFER_BYTES` request `SO_RCVBUF`/`SO_SNDBUF` on
  the QUIC listener socket. Both default to `0`, leaving the kernel's own
  sizing alone. A full receive buffer drops datagrams that QUIC then treats as
  network loss — congestion control backs off for a reason nothing on the path
  caused — so hosts that measure drops under bursts can now raise it without
  patching.

  The request is advisory in both directions: a kernel that refuses or trims it
  still gets a listener that serves HTTP/3 correctly, since buffer sizing is a
  performance setting and not worth failing startup over. It is not, however,
  allowed to fail silently. The size is read back with `getsockopt` — Linux
  caps requests at `net.core.rmem_max` while `setsockopt` still reports
  success — so the listener logs and publishes what the kernel actually
  granted, distinguishing a grant from a clamp, an outright refusal, and an
  accepted-but-unreadable result. Linux stores and reports twice what was set
  (the other half is bookkeeping, not payload capacity), so that judgement is
  made on the reading restated in request units: a 256 KiB request capped at
  208 KiB reads back as 416 KiB, which is larger than the request and still a
  clamp. Effective
  values appear on the runtime status snapshot, and competitive benchmark runs
  now record the host's UDP buffer ceilings alongside their results.
- **QUIC discovers the path MTU instead of assuming one (#256-B)** — Tardigrade
  now runs DPLPMTUD (RFC 8899, RFC 9000 §14.3/§14.4) per network path. Every
  path starts at the 1200-byte size RFC 9000 §14 guarantees and rises only as
  far as a padded probe datagram is actually acknowledged; the first probe
  reaches straight for the ceiling, so a path that carries it is discovered in
  one round trip. Probe loss is not treated as congestion (§14.4), but probes
  are still congestion controlled and anti-amplification limited, with none of
  the RFC 9002 PTO exemptions. When a path stops carrying the discovered size —
  oversized datagrams lost while smaller ones arrive, or consecutive PTOs with
  nothing acknowledged — the send size falls back to 1200 rather than
  retransmitting the same oversized datagram until the idle timeout, and the
  RFC 8899 raise timer (10 minutes) later re-enters the search, discarding the
  previous failure bound — it described a path condition that may no longer
  hold — so a path that regains MTU is rediscovered rather than being stuck at
  the size that once failed. Discovery is per path *incarnation* and never
  inherited: a migration, or a tuple that has to be re-validated, starts over
  at 1200, and feedback still owed by a previous incarnation is dropped rather
  than applied to the new one.

  Discovery above 1200 additionally requires the listener socket to establish a
  no-IP-fragmentation contract (RFC 8899 §3): `IP_PMTUDISC_PROBE` on Linux,
  `IP_DONTFRAG` on Darwin and FreeBSD — whose IPv4 constants differ, so the
  BSDs are handled per-OS rather than as a family. Without it an acknowledged
  large probe would be measuring reassembly rather than the path, so where the
  contract cannot be established the send size stays at 1200 regardless of
  configuration. The QUIC transport's own default is 1200 for the same reason:
  it owns no socket, so discovery is opt-in by whichever composition root
  created one and can vouch for it.

  `TARDIGRADE_HTTP3_MAX_DATAGRAM_SIZE` changes meaning accordingly and now
  defaults to **2048**. It was an assertion — "this path carries this much" —
  and is now a *ceiling on what discovery may find*. Raising it can no longer
  put a size on the wire that nothing has measured, so the wider default is not
  a more aggressive one: the size actually emitted still starts at 1200.
  Lowering it is now the only reason to set it. See `docs/HTTP3_ROLLOUT.md`.

- **Native TLS negotiates `record_size_limit` and can pad records (#359)** —
  the record transport now offers and honors RFC 8449's `record_size_limit`
  extension in both roles. Each side advertises the largest inner plaintext it
  is willing to receive; outgoing protected records — application data and
  handshake fragments alike — are sized to whatever the peer advertised, and an
  arriving record that exceeds our own advertisement is refused before the AEAD
  open rather than after, so the bound actually caps the work an
  unauthenticated peer can cause. The default advertisement is the TLS 1.3
  protocol maximum, so the extension is offered but constrains nothing until an
  operator lowers `record_size_limit`; peers that do not implement RFC 8449
  (OpenSSL among them) simply omit it, which the RFC defines as the protocol
  maximum. Out-of-range values follow RFC 8449 §4's asymmetry exactly: below 64
  is `illegal_parameter` for both roles, while above the maximum a server
  clamps and a client rejects. The server's EncryptedExtensions answer is sent
  only in reply to a client that offered, per RFC 8446 §4.2's request/response
  rule, and offering is kept distinct from negotiating: a configured limit
  becomes an enforceable receive bound only once the round trip completes, so a
  peer that ignores the extension still gets ordinary protocol record sizes.
  TLS-over-QUIC has no TLS records: it never offers the extension, and a QUIC
  server ignores a client that does. 0-RTT records are exempt from the bound:
  RFC 8446 §4.2.10 puts early data in the client's first flight, before the
  server's answer exists, so enforcing the value the server later settles on
  would reject early data a conforming client could not have sized. Two GnuTLS interop rows assert the
  negotiated behaviour against an independent implementation in both roles —
  one proving we honour the peer's limit, one proving the peer honours ours.

  Separately and locally, `PureZigRecordStream.setRecordPadding` enables
  RFC 8446 §5.4 padding on application data, rounding each record's inner
  plaintext up to a block boundary so its length no longer reveals the content
  length. This is a traffic-analysis countermeasure, not a performance feature
  — it makes records larger on purpose — and it is off by default. Padding is
  clamped by the negotiated limit, never the reverse, so it can never push a
  record past what the peer agreed to accept. `docs/TLS_RECORD_TRANSPORT.md`
  documents the distinction, including why neither knob is record coalescing.
- **HTTP/1 origins are bounded per origin, not just per request and per process
  (#140)** — `TARDIGRADE_PROXY_BUFFER_PER_ORIGIN_HARD_LIMIT_BYTES` now applies
  to HTTP/1 relay buffers in both directions, closing the last aggregate gap in
  the proxy buffer accounting model. A fixed relay buffer bounds one request,
  but nothing bounded how many requests one origin had in flight, so a single
  slow origin could hold `concurrency × buffer` with every individual request
  looking perfectly well behaved; only the process-wide limit stood between
  that and the box. The account is keyed exactly as the connection pool keys
  origins, and an origin reached over TLS whose ALPN negotiated HTTP/1.1 is now
  charged under its HTTP/1 key rather than the HTTP/2 pool key it was acquired
  through — otherwise one origin's memory was split across two limits. An
  origin gets an account whenever it is proxied to, including when connection
  pooling is disabled, because the account bounds memory and pooling has no
  bearing on that.

  An HTTP/1 response can never meet a capacity refusal after commitment: its
  whole reservation is taken before the response head is written, so a refusal
  is always a clean pre-commitment `503 proxy_buffer_saturated`, never charged
  to the origin's health. Per-origin bytes and refusals are exported as
  `tardigrade_upstream_pool_buffered_bytes{upstream,direction}` and
  `tardigrade_upstream_pool_buffer_limit_exceeded_total{upstream,direction}`,
  the HTTP/1 counterparts of the existing h2 pool series and read from the
  account that does the enforcing, so either is directly comparable with the
  configured limit. Cardinality stays bounded at two fixed directions per
  configured origin. A reloaded limit applies immediately, including to origins
  already holding reservations.

  The HTTP/2 response relay buffer is now charged too. The relay copies
  queued DATA out of the stream into a per-request buffer, and the queue's own
  reservation is not released until *after* the downstream write — so while a
  slow client blocks in that write, the same bytes are owned twice, and
  charging only the queue let N concurrent slow responses hold roughly
  `N × buffer` beyond every configured ceiling with nothing in the accounting
  to show it. The reservation is taken before the response head is committed,
  so a refusal is still a clean pre-commit `503`, and it is released on every
  exit including the retry paths. Bodiless responses never touch the buffer and
  are not charged for it, matching HTTP/1.

  An HTTP/2 stream's queue and its relay buffer are bounded together by the
  per-stream hard limit rather than each getting one. They are live at the same
  time, so a limit each meant a single stream could own `per_stream_hard_limit`
  of queue *and* a relay buffer on top with neither reporting an exceedance —
  the per-stream hard limit was not, in fact, a limit on what one stream owns.
  It is enforced by holding the relay's size back from the queue's own limit
  when the stream opens, rather than by a budget object the two share: such an
  object would have to outlive both a worker's relay reservation and a stream
  the reader thread can still be inside. The queue keeps its own accounting of
  its logical length, since that is what drives the watermarks and
  `WINDOW_UPDATE` hysteresis.

  Relay memory is also no longer allocated before a reservation admits it, on
  either protocol. Matching the reservation's *size* was not enough: requests
  waiting on a slow origin each took a buffer before charging any scope, so
  concurrent traffic reached the very memory peak the aggregate limits exist to
  prevent and was refused only afterwards. On HTTP/1 the same buffer is what
  `readUpstreamHead` reads into — past the blank line, so response body bytes
  could already be sitting in it — which is why that path reserves before the
  buffer exists and has no bodiless exemption: the buffer is what discovers
  whether a body exists. On HTTP/2 a bodiless response allocates no relay
  buffer at all, and an upload's buffer is released at the upload/response
  boundary instead of being held empty through the response.

  Every per-stream decision for an HTTP/2 stream is now sourced from the policy
  its connection pinned when it was opened, not from the request's config
  snapshot. A pooled connection outlives reloads and its queue was already
  judged by the advertised policy, so sizing the relay headroom or the relay
  buffer from the current config put one stream under two generations at
  once — on a raise letting it own more than the hard limit it is documented to
  be measured against, on a shrink refusing a stream still operating inside the
  window that connection granted it, with the outcome depending on whether the
  request happened to reuse a pre-reload connection. Relatedly, the HTTP/2
  relay buffer is now *allocated* once the connection is acquired, at the size
  that connection's pinned policy can account for (never less than 16 KiB),
  rather than being allocated up front at the current
  `proxy_stream_buffer_size`. These limits bound retained allocation rather
  than populated bytes, so allocating the larger size and using only part of it
  would leave the remainder as real per-request memory charged to no scope —
  N concurrent streams times the difference, beyond every configured ceiling.
  The HTTP/1 path still allocates and charges at the current config's size,
  since an HTTP/1 connection pins no policy of its own.

  **Configuration change:** `TARDIGRADE_PROXY_BUFFER_PER_STREAM_HARD_LIMIT_BYTES`
  must now be at least
  `per_stream_high_watermark + max(proxy_stream_buffer_size, 16 KiB)`, and
  startup and reload reject a policy that is not. Without the headroom, an
  origin doing exactly what the advertised window invites would push the stream
  past its own hard limit and have its response truncated; a startup error is
  better than that surprise. The shipped defaults satisfy it with room to spare
  (768 KiB + 16 KiB ≤ 1 MiB), so a default deployment is unaffected, but a
  hand-tuned policy with `high` close to `hard` will need the gap widened.

  Reloading an aggregate hard limit is now linearizable against reservations,
  which makes the documented "applies immediately" guarantee exact. Previously
  `Aggregate.reserve` read the limit once before its compare-and-swap loop, so
  a reservation could read the old larger limit, be overtaken by a reload
  storing a smaller one, and still commit under a policy that no longer
  existed. A reload now waits for in-flight reservation attempts to finish and
  holds new ones at a gate before publishing, so each attempt's policy is
  stable across its own check-and-commit. Reservations still do not exclude one
  another — only a reload excludes them — and reloads happen on config reload,
  not per request.

  `docs/PROXY_STREAMING.md` gains practical tuning guidance for the per-stream
  low/high/hard watermarks and the per-origin and global hard limits, including
  protocol-aware sizing (HTTP/1's cost per request is a fixed relay buffer,
  HTTP/2's is a window plus a relay buffer), how to read each metric family
  against the limit it belongs to, and which gauge *not* to compare with the
  global limit. Benchmark scenarios (#149) and CI regression thresholds (#150)
  remain owned by those issues.

- **HTTP/2 proxy response buffering is bounded per stream *and* in aggregate
  (#140)** — the streaming receive window an HTTP/2 upstream connection
  advertises is now `TARDIGRADE_PROXY_BUFFER_PER_STREAM_HIGH_WATERMARK_BYTES`
  rather than a fixed 1 MiB, so the protocol's own flow control stops a
  well-behaved origin exactly where the buffer-accounting model says the
  stream's queue is full. Credit is returned with hysteresis: a queue that
  reached the high watermark is credited nothing until it drains below
  `TARDIGRADE_PROXY_BUFFER_PER_STREAM_LOW_WATERMARK_BYTES`, then receives one
  coalesced `WINDOW_UPDATE`. Crediting each consumed chunk would have let the
  origin refill immediately and the watermark band would never pause anything.
  Both transitions are now real signals on
  `tardigrade_buffer_read_pauses_total{side="upstream"}` and its resume
  counterpart, which previously only ever read zero.

  Because per-stream bounds alone let N concurrent slow streams retain N
  windows, `TARDIGRADE_PROXY_BUFFER_PER_ORIGIN_HARD_LIMIT_BYTES` and
  `TARDIGRADE_PROXY_BUFFER_GLOBAL_HARD_LIMIT_BYTES` are now enforced rather than
  merely validated. Reservations are taken before any memory is committed and
  track each queue's **retained allocation** rather than its logical length — a
  drained queue still owning its peak buffer would otherwise be invisible to
  these limits — and a queue's storage is released as soon as it drains empty.
  A refusal at one scope rolls back the other, so no scope is left holding bytes
  the stream never took. Both limits still default to `0` (unlimited), so
  existing deployments are unchanged until they opt in.

  Refusals are deterministic on both sides of the downstream commitment
  boundary, which is claimed under the connection's state lock rather than
  raced. Before the response head is written the request fails with `503` and
  the code `proxy_buffer_saturated` — including when an origin answers while a
  streaming upload is still being written, so the refusal surfaces through the
  next upload write; after commitment the stream is reset upstream, the
  response is truncated, and the event is logged. Either way this is *local*
  saturation and is never recorded against upstream health, so proxy memory
  pressure cannot trip a healthy origin's failure policy, and a refused stream
  becomes discard-only so one refusal cannot be re-counted. Unrelated streams,
  including others on the same connection, are untouched. An origin that
  overruns its advertised window is now also reset with
  `RST_STREAM(FLOW_CONTROL_ERROR)` instead of being left to keep sending on a
  stream the proxy had already failed.
  `tardigrade_buffer_limit_exceeded_total` now carries `scope="origin"` and
  `scope="global"` alongside `scope="stream"`; per-origin queued bytes are
  visible as `tardigrade_upstream_h2_pool_buffered_bytes{upstream}`; and a
  post-commitment truncation is counted as
  `tardigrade_proxy_local_capacity_aborts_total` rather than
  `tardigrade_proxy_upstream_aborts_total`, which means the *origin* aborted.

  The bytes the global hard limit is actually checked against are exported as
  `tardigrade_proxy_buffer_aggregate_bytes_current{direction,scope="global"}`,
  read from the enforcing account. This is the series to compare with the
  configured limit: `tardigrade_buffered_bytes_current{scope="global"}` is a
  roll-up across every proxy-owned buffer, including the bounded buffered
  compatibility path, which the limit does not govern.

- **Client uploads are accounted and bounded the same way, and a slow origin is
  now visible (#140)** — request-direction relay buffers on both HTTP/1 and
  HTTP/2 now clear `TARDIGRADE_PROXY_BUFFER_GLOBAL_HARD_LIMIT_BYTES` (and, on
  HTTP/2, the per-origin limit) before they are used, so concurrent uploads can
  no longer multiply upload memory past the configured ceiling. An HTTP/2 upload
  reserves its relay buffer once for the whole upload instead of reserving and
  releasing per DATA frame, which was a flicker no concurrent stream could ever
  have been bounded by. Bytes still held from the request head are accounted
  too: a `Content-Length` upload reserves the body bytes it will forward, and a
  chunked upload reserves the whole raw remainder the decoder borrows — framing
  octets included — releasing it as the decoder consumes it. Reservations are
  released on every exit — completion, client abort, cancellation, timeout,
  malformed chunk framing, upstream failure — so the gauges return to zero, and
  on HTTP/2 the request-direction claim ends at the upload/response boundary
  rather than lasting the whole exchange, so a slow response cannot occupy
  upload capacity that nothing is uploading into.

  The reservation is taken **before anything is sent upstream**: before the
  HTTP/1 request head is written and before HTTP/2 `HEADERS` go out. Reserving
  inside the relay meant a local refusal could only be raised once the origin
  had already received a real, possibly side-effecting request whose body then
  never arrived.

  Capacity refusals during an upload are now distinguished by what ran out,
  because the two mean different things to the client. This upload's in-flight
  bytes exceeding `TARDIGRADE_PROXY_BUFFER_PER_STREAM_HARD_LIMIT_BYTES` is a
  `413 payload_too_large`; the proxy being out of room for anybody is a
  `503 proxy_buffer_saturated`. Both are raised before the response head is
  committed, and neither is charged to upstream health. Previously an HTTP/1
  upload refusal surfaced as a `502` blamed on a healthy origin.

  `tardigrade_buffer_read_pauses_total{side="downstream"}` and its resume
  counterpart, which previously only ever read zero, now record the HTTP/1
  upload relay finding the origin's send buffer full. That path deliberately has
  no queue whose depth could cross a watermark — it reads the client again only
  once the upstream write goes through — so a blocked upstream write *is* its
  backpressure. Only a genuinely full send buffer counts: `poll` also reports a
  descriptor ready for `POLLERR`/`POLLHUP`/`POLLNVAL`, and treating that as a
  stall would make a dead origin look like a slow one. Only transitions are
  counted, and a relay torn down mid-stall still reports its resume, so the
  difference between the two counters reads as "how many uploads are stalled
  right now".

  `tardigrade_upstream_h2_pool_buffered_bytes` and
  `tardigrade_upstream_h2_pool_buffer_limit_exceeded_total` now carry a
  `direction` label. Uploads consume and refuse the same per-origin account as
  response queues, so reporting only responses let these read zero while the
  per-origin limit was actively bounding a request. Cardinality stays bounded at
  two fixed directions per configured origin.

  A high watermark that could not be advertised as an HTTP/2 window is rejected
  at startup and reload. On reload, aggregate hard limits apply immediately,
  including to origins already holding reservations; the per-stream policy
  applies to connections opened afterwards, because
  `SETTINGS_INITIAL_WINDOW_SIZE` is negotiated once per connection. Each
  connection pins the whole policy it advertised, so a peer is always judged by
  the credit it was actually granted rather than by a newer snapshot.

- **Streaming reverse proxy completes its request-upload and transport scope
  (#139)** — `proxy_streaming_mode full` (and the per-route `proxy_streaming
  full` override) now relays `Transfer-Encoding: chunked` client uploads
  incrementally instead of falling back to buffering. The client's framing is
  decoded a slice at a time and re-framed: chunked to an HTTP/1.1 upstream, and
  flow-controlled DATA frames terminated by `END_STREAM` — with no synthesized
  `Content-Length` — to an HTTP/2 upstream. Chunk extensions and trailers are
  consumed and dropped rather than forwarded. The decoded payload is counted
  against `TARDIGRADE_MAX_BODY_SIZE` while it is relayed, so an upload that
  outgrows the maximum is rejected with `413` and malformed chunk framing with
  `400`; neither counts against the origin's health.

  Unix-socket and upstream-mTLS targets stream as well. The streaming relay now
  owns AF_UNIX connect and keep-alive pooling directly, and it already used the
  same client certificate and key as the buffered path, so neither is a reason
  to buffer any more. A Unix-socket upstream always uses HTTP/1.1.

  New `docs/PROXY_STREAMING.md` documents the policy, the supported matrix, the
  fallback reasons, and the retry / body-dependent-middleware contract.

- **TLS-over-TCP post-handshake `KeyUpdate` (#357, research story 325-H)** —
  record-mode TLS 1.3 now sends and receives RFC 8446 §4.6.3 `KeyUpdate`,
  advancing one direction's application traffic secret at a time along §7.2's
  `"traffic upd"` chain. Receiving keys advance immediately after a valid
  update is processed; sending keys advance only *after* the outgoing
  `KeyUpdate` has been sealed, so the message that announces a transition is
  still readable under the generation it retires. `update_requested` draws
  exactly one reciprocal update, which always carries `update_not_requested`
  and therefore cannot start a loop. Each transition restarts that direction's
  record sequence at zero and zeroizes the keys and secret it replaced.

  `PureZigRecordStream.requestKeyUpdate` initiates one locally;
  `setKeyUpdateLimits`/`keyUpdateDue` expose a records-sealed threshold for
  proactive updates. The threshold reports only — nothing fires an update on
  its own, and it is disabled by default, so an existing connection's wire
  behaviour is unchanged until a caller opts in. `records` is a cap on the
  whole generation, counting the `KeyUpdate` that retires it: the predicate
  becomes due one record early, since that message is itself sealed under the
  keys it is retiring. A caller can therefore pass RFC 8446 §5.5's AES-GCM
  record limit directly and get that bound, rather than exceeding it by the
  one control record.

  `KeyUpdate` is record-mode only. RFC 9001 §6 removes it from TLS-over-QUIC,
  which carries its own key phase in the packet header, so a QUIC-profile
  engine neither offers a way to send one nor accepts one that arrives.
  Verified against OpenSSL in both client and server roles by three new rows in
  the shared interop matrix.

### Fixed
- **The HTTP/2 upstream pool could double-free an evicted origin key (#140)** —
  `H2ConnPool.evict` freed the key the connection map owned *before* removing
  the entry, so the removal probe compared the caller's key against bytes that
  had already been freed. On a hash collision it could fail to remove the entry
  at all, leaving a map entry whose key was freed — which teardown then freed a
  second time, and whose connection it released after that connection had been
  torn down, faulting on the refcount. `acquire` and `reapIdle` already used
  the correct fetch-then-free order; `evict` now matches them. Found by a new
  concurrent HTTP/2 test added in this change, which reproduced it as a
  segfault under parallel load.
- **Streaming mode could never negotiate HTTP/2 to a TLS upstream (#139)** —
  the streaming relay built its `UpstreamTlsOptions` without an `alpn_policy`,
  so it silently fell back to the `require_http1` default and offered an HTTPS
  origin only `http/1.1`. `TARDIGRADE_UPSTREAM_PROTOCOL=h2` (or `auto`)
  therefore had no effect once `proxy_streaming_mode` was on: every TLS
  exchange took the HTTP/1.1 relay on a fresh, unpooled connection. It now
  derives the policy from the configured protocol exactly as the buffered path
  does. Cleartext prior-knowledge `h2c` was unaffected.
- **A peer's `KeyUpdate` failed any connection that had not opted into session
  tickets (#357)** — post-handshake message reassembly always allocated, and
  the allocator is only installed by a client that configured a session-ticket
  consumer. Since any peer may send a `KeyUpdate` on any completed connection,
  an endpoint that simply did not use tickets would fail the connection the
  moment a conforming peer rotated its keys. Messages that fit inline (today,
  exactly `KeyUpdate`) now reassemble without an allocator. A `KeyUpdate`
  declaring a body of any other length is rejected as a framing error before a
  buffer is chosen — at *every* declared length, including one past the generic
  post-handshake size cap, which would otherwise have been classified as a
  buffer overflow and terminated the connection locally without the RFC's
  `decode_error` alert. The failure class therefore no longer depends on the
  declared length or on whether tickets were configured, and an attacker-chosen
  length is never buffered for a five-byte message.
- **HelloRetryRequest handshakes failed against compatibility-mode TLS clients
  (#338)** — RFC 8446 §5.1 has a client send `change_cipher_spec` immediately
  after receiving a HelloRetryRequest, before ClientHello2. An HRR flight
  derives no traffic secrets, so the record transport's "has a ClientHello been
  accepted yet?" test — which inferred the answer from encryption-epoch
  movement — still said no, and the legal record was rejected with
  `UnexpectedRecordContent`. In practice that meant the native TLS listener
  could not complete an HRR handshake with essentially any real client. The
  record transport now asks the backend whether it has sent an HRR
  (`Backend.helloRetryRequestSent`), which is likewise only true after a
  complete, accepted ClientHello — so a `change_cipher_spec` spliced into a
  *partial* ClientHello is still rejected exactly as before. Found by the new
  external conformance matrix and covered by socket-harness regressions in
  both directions.
- **No-overlap negotiation failures sent the wrong TLS alert (#338)** — no
  mutually supported cipher suite, named group, or signature scheme was
  reported as `illegal_parameter`, telling the peer its ClientHello was
  malformed when every value in it was legal. RFC 8446 §4.1.1 requires
  `handshake_failure` (or `insufficient_security`). Adds the distinct
  `NoMutualParameters` handshake failure for that case. The mapping is
  role-aware: a *client* rejecting a ServerHello selection it never offered
  keeps `illegal_parameter` per §4.1.3, since that is the server violating the
  protocol rather than the two endpoints having nothing in common.
- **A legacy TLS 1.2 ClientHello was rejected as malformed (#338)** — a
  ClientHello carrying no `supported_versions` extension was reported as
  `missing_extension`. RFC 8446 Appendix D.2 is explicit that this is a legal
  pre-1.3 hello, not a malformed one: the server negotiates
  `min(legacy_version, TLS 1.2)`, and a TLS-1.3-only endpoint then aborts with
  `protocol_version` per §4.2.1. Adds the distinct
  `UnsupportedProtocolVersion` handshake failure, covering both that case and
  a well-formed `supported_versions` naming no version this endpoint accepts.
  Verified against `openssl s_client -tls1_2`, which now reports the
  RFC-mandated alert 70 rather than alert 109.

### Testing
- **Shared TLS-engine interoperability and conformance suite (#338, research
  story 323-J)** — an automated external matrix that drives the one TLS 1.3
  engine as both client and server, over both the record and QUIC transports,
  against independent out-of-process implementations (OpenSSL and GnuTLS; no
  foreign code is linked in). `scripts/interop/run-tls-interop.sh` walks every
  supported cipher-suite × group × signature tuple in both roles and asserts on
  what was actually negotiated rather than merely that a handshake completed,
  exercises HelloRetryRequest in both directions, and pins the RFC 8446 §6
  failure class for the negative rows (ALPN/cipher/group/signature no-overlap,
  TLS 1.2 downgrade, absent SNI, wrong pinned certificate, and two malformed
  record-ordering cases). Both transports build their negotiation policy from a
  single shared vocabulary (`tests/tls_interop_matrix.zig`, derived from the
  engine's own `native_capabilities`), so a matrix row means the same engine
  configuration on either transport and a newly supported algorithm becomes a
  new row automatically — the shell runner derives its dimension lists from
  `tls_interop_tool list-capabilities` rather than keeping its own copy, and
  fails preflight loudly if it has no peer spelling for a new capability.
  Certificate *selection* is exercised separately: rows hand the server several
  credentials at once through the production SNI/signature-algorithm provider
  and assert which one the engine chose, read back from the new
  `negotiated_signature_scheme`, including a no-applicable-credential negative.
  Adds the `tls_interop_tool` record-transport driver (`zig build
  build-tls-interop`), matrix flags and policy-configurable QUIC constructors
  for the existing `h3_interop_tool`, one shared negotiated-tuple validator
  used by both transports, secret-free transcripts and reduced failure fixtures
  for every row, and a CI job running it on every PR. Both profiles cover every
  supported tuple in both roles and on both transports; `--profile ci` reduces
  only the second implementation's sweep. Documented in
  `docs/TLS_INTEROP_MATRIX.md`.
- **Shared crypto fuzzing contract and CryptoProvider fuzz targets (#376,
  epic #327-G)** — adds `docs/CRYPTO_FUZZ_CONTRACT.md`, the shared
  deterministic-reproduction/bounded-work/arithmetic-safety/lifetime/secret-
  diagnostics/regression-minimization contract that #491–#494's future
  protocol-level fuzzing stories consume, plus standalone `std.testing.Smith`
  fuzz targets and deterministic regressions in
  `tests/crypto_provider_fuzz.zig` for the `CryptoProvider` boundary itself:
  AEAD seal/open (wrong-length fields, tamper/zeroization-on-auth-failure,
  zero/bounded-max plaintext), key exchange (`generateKeyShare`/
  `deriveSharedSecret` wrong-length and output-buffer fuzzing for X25519 and
  secp256r1), signature verification (malformed key/signature encodings,
  tampered signatures, wrong message/key for Ed25519, ECDSA-P256/SHA-256, and
  RSA-PSS-RSAE/SHA-256), the software signing-key boundary (undersized output
  buffers, `deinit` zeroization), and the shared `FixedSecret`/`BoundedSecret`
  containers (including allocator-failure injection via
  `std.testing.FailingAllocator`). Wired into `zig build test` via the new
  `test-crypto-provider-fuzz` step and a `-Dcrypto-test-filter` build option
  for targeted longer coverage-guided runs.
- **TLS record codec and inner-plaintext fuzz targets (#493-A, epic
  #325-K)** — adds two `std.testing.Smith` fuzz targets in
  `src/tls/record_codec.zig` following the `docs/CRYPTO_FUZZ_CONTRACT.md`
  contract: `codec fragmentation, coalescing, and sink saturation preserve
  exact consumption` drives fuzzer-generated valid record streams through
  `Parser.feedOne` using fuzzer-chosen offered fragment sizes (so partial
  headers/bodies stay buffered across call boundaries), covers the
  legal/illegal initial-ClientHello `0x0301` compatibility window as part of
  the generated case, drives record-size boundaries up to the exact
  plaintext/ciphertext maxima plus a declared maximum-plus-one, and asserts
  exact per-record byte consumption, correct saturation/`drainReady`/`finish`
  backpressure semantics, and that arbitrary malformed bytes never panic;
  `inner plaintext framing, padding, and bounds remain transactional` fuzzes
  `encodeInnerPlaintext`/`decodeInnerPlaintext` round trips and raw-byte
  decoding against independent oracles over content/padding/output-capacity
  boundary matrices, asserting the exact expected typed error (computed
  before each call) and transactional output on every rejection. Also adds
  named deterministic companions pinning every `encodeInnerPlaintext`
  rejection stage and every `feedOne` header/payload split point, for the
  arms a seed-corpus replay cannot reliably reach. Also converts
  record-length-only arithmetic
  reachable from fuzzer-chosen scalar lengths (`record_codec.Parser`'s
  pending-bytes-needed helpers, `record_epoch_bridge.zig`'s handshake
  chunk/record-length helpers, `encrypted_stream.zig`'s
  `handshakeRecordCount`) to checked `std.math`-based arithmetic instead of
  idioms that could wrap on a synthetic near-`usize`-max input. Wired into
  `zig build test`/`zig build test-tls` (already run deterministically) via
  the new `test-tls-record-fuzz` step and `-Dtls-record-test-filter` build
  option for targeted longer coverage-guided runs.
- **TLS record protection and epoch/key-lifecycle fuzz targets (#493-B, epic
  #325-K)** — adds two more `std.testing.Smith` targets under the same
  `test-tls-record-fuzz` step. `protection tamper and sequence boundaries
  preserve authentication state` (in `src/tls/record_protection.zig`)
  classifies every `WriteState.seal` outcome before the call and asserts the
  exact typed error with an unchanged sequence and untouched destination on
  each rejection, over suite, traffic-secret-length, content, padding,
  output-capacity, and sequence matrices that reach the exact
  maximum sealed payload, one past it, a synthetic near-`usize`-max padding
  length, and both ends of the 64-bit sequence-exhaustion boundary. Each
  sealed record then runs a tamper battery (ciphertext and tag bit flips,
  tag truncation, associated-data type/version mutation, wrong read
  sequence, wrong traffic secret, wrong suite-derived keys,
  authenticated-but-malformed inner plaintext, exact-minus-one output
  buffer) against one shared read state, asserting that authentication
  failure never advances the sequence and never exposes unauthenticated
  plaintext, that preflight failures leave the caller's buffer untouched,
  and that a legitimate open still succeeds afterwards. A test-only
  capability-masking/fault-injecting provider wrapper makes the documented
  `UnsupportedCapability` and `InvalidInput` provider error classes
  reachable deterministically instead of inventing errors the record API
  cannot return. `epoch operation sequences preserve one-way key lifecycle`
  (in `src/tls/record_epoch_bridge.zig`) runs bounded programs of up to 48
  install/discard/complete/suite-update/seal/open/teardown operations against
  a `Bridge` and an independent reference model, comparing a full state
  snapshot — both direction phases, all discard and completion flags, the
  negotiated suite, and per-slot key presence *and* sequence — after every
  operation, so a premature, duplicate, or partially applied transition, a
  retained key after discard or teardown, or a read sequence consumed by a
  failed open all fail the property. Adds named deterministic companions
  pinning every seal/open rejection stage per suite, record-protection
  teardown zeroization, a scripted full epoch progression through teardown,
  and a 0-RTT reinstall regression for each of the two teardown paths behind
  the terminal-teardown defect recorded under Fixed below. The model states
  "a torn-down session never acquires key material again" as its own rule
  rather than re-deriving it from the bridge's per-epoch flags, which is
  what turns those defects into detected disagreements instead of matches.
- **Encrypted-stream and scripted-carrier fuzz targets (#493-C, epic
  #325-K)** — completes #493 with the final two `std.testing.Smith` targets
  under `test-tls-record-fuzz`, both in `src/tls/encrypted_stream.zig` and
  both entirely memory-backed: a private, fixed-array `ScriptedCarrier`
  implements the production `Carrier` vtable with a bounded inbound queue, a
  capture buffer, cyclic read/write action scripts (partial transfer,
  `WouldBlock`, zero-byte progress, `EndOfStream`, one typed carrier error),
  and call counters, so no fuzz callback opens a socket or touches the
  existing socket-pair helpers. `encrypted stream scripted carrier
  progression preserves bytes and terminal state` runs bounded programs of
  `drive`/`read`/`write`/`close`/enqueue/repeat/teardown operations against a
  real record-stream pair, checking every delivered byte against a generated
  stream oracle and asserting, around every `drive()`, exact outbound byte
  conservation across partial writes, the per-drive carrier byte budgets, a
  calls-versus-bytes bound that rules out spinning, that claimed progress
  always corresponds to a real byte or state change (and that no-progress
  moves nothing), and that reported readiness matches the stream's. Per
  operation it also pins queue watermarks and fixed capacities, plaintext/
  provenance agreement, at-most-once owned-carrier release, and exact
  backpressure pause/resume alternation. `encrypted stream cleanup preserves
  root errors across alerts and epoch transitions` covers the deferred
  fatal-alert flush under partial/blocked/zero-progress/failing writes, a
  record authentication failure behind already-delivered plaintext, a
  `.handshake` epoch discard landing on a partially buffered record, and
  teardown with every buffer, both parsers, and a pending terminal state
  populated at once and asserted nonzero first — asserting in each case that
  the root error latches unchanged and that every owned buffer, both parsers,
  the provenance shadow, and all key material are zeroed, not merely emptied.
  The validating peer's record errors are never swallowed, every case carries a
  mandatory floor of real traffic in both directions, and a two-stage
  deterministic epilogue drains what the scripts obstructed so the end-to-end
  byte accounting is actually reached. All four cleanup families run in every
  case rather than one being selected, so each is covered by the deterministic
  seed replay, and the authentication-failure family is staged so its genuine
  prelude reaches the application before the tampered record arrives. Adds eight named deterministic
  companions for the scripted classes a seed-corpus replay cannot reliably
  reach (one-byte reads/writes, permanent no-progress carriers, carrier EOF at
  every record boundary, partial-write suffix preservation, output and inbound
  saturation/recovery, close from every lifecycle state, and driver teardown on
  orderly close).

### Features
- **Certificate-status policy seam for revocation, OCSP, CRLs, and stapling
  (#349)** — the pure-Zig PKI path now has an explicit, testable
  certificate-status policy (`src/pki/revocation.zig`) with four modes:
  `disabled` (the default), `stapled_only`, `soft_fail`, and `strict`. Every
  accepted path carries a report naming, per certificate, what status evidence
  was checked and what was not, so an acceptance never implies revocation was
  verified — under the default policy the report says plainly that nothing was
  checked, and `disabled` never rejects on evidence either, so a peer cannot
  fail a handshake against a gateway with revocation switched off. RFC 7633
  must-staple is parsed (new TLS Feature extension support in the X.509 model)
  and enforced in every mode that consults status; the report distinguishes
  `enforced` from both unenforced cases rather than silently passing. The
  issuer form of the extension is enforced correctly as an RFC 7633 §4.2.2
  chain constraint — every certificate a TLS-Feature-carrying CA signs must
  assert the same feature set or a superset — rather than as a downward
  stapling obligation. Status evidence — stapled responses, cached answers, CRL
  sets, with freshness bounds, defect reasons, and an authentication flag — is
  supplied by the caller and keyed solely by SHA-256 certificate identity — never
  by path position — so one evidence set is safely shared across candidate paths
  of different shape and depth. The end-entity must-staple obligation is scoped
  by RFC 7633 §§4.1/4.3.3 to features the ClientHello actually offered: RFC 6961
  `status_request_v2` is unusable in TLS 1.3, and `status_request` itself is not
  yet sent by this stack, so such certificates are accepted and reported as
  `not_offered_by_client` rather than rejected. Wiring the extension is a matter
  of setting `offered_status_request` from the hello actually emitted. Unauthenticated evidence never
  counts as a completed check by default; the one exception is a peer-stapled
  revocation, which can only condemn the peer itself. A stale `certificateHold`
  does not outrank fresher evidence of its RFC 5280 §5.3.1 release. No
  validator code performs network or file I/O: a future fetch-and-cache
  provider implements `revocation.Provider`, runs before validation, and
  changes no TLS-handshake or path-validation signature. Certificate
  Authority Information Access and CRL distribution points are now surfaced
  through typed accessors. See
  [docs/PKI_REVOCATION.md](docs/PKI_REVOCATION.md) for the modes, the trust
  boundary, and the privacy/availability tradeoffs. Closes #349.
- **QUIC negotiated TLS suite packet protection (#566)** — Handshake, 0-RTT,
  and 1-RTT packet protection now follows the TLS 1.3 cipher suite negotiated
  by the native QUIC handshake (`TLS_AES_128_GCM_SHA256`,
  `TLS_AES_256_GCM_SHA384`, or `TLS_CHACHA20_POLY1305_SHA256`). Initial
  packets remain on RFC 9001's fixed AES-128-GCM/SHA-256 profile, while
  provider-backed key derivation, AEAD seal/open, header protection, key
  updates, capability checks, and live loopback coverage now exercise all
  three non-Initial profiles end to end.
- **HTTP/3 RFC 9218 priority hints (#254)** — the pure-Zig HTTP/3 path now
  parses and validates `priority` request headers, applies request
  `PRIORITY_UPDATE` frames on the peer control stream, exposes the effective
  urgency/incremental hint with completed requests, and carries that hint down
  to QUIC stream egress so lower-urgency response streams are sent first and
  equal-urgency streams rotate from a bounded cursor. Client-side receipt of
  any `PRIORITY_UPDATE`, invalid request targets, and push updates close the
  connection with the RFC 9114 error code because server push remains
  unsupported. Priority parse errors, invalid parameters, duplicate parameters,
  request updates, and retained pre-request updates are counted in the HTTP/3
  connection metrics.
- **QUIC Retry admission and migration-policy runtime wiring (#387 Slice 4)** —
  adds `TARDIGRADE_HTTP3_RETRY_POLICY=off|address_validation` for the native
  HTTP/3 listener. Address-validation mode sends stateless QUIC Retry for
  tokenless Initials without allocating connection state, accepts only valid
  address/version/Retry-SCID-bound tokens, records invalid tokens without
  issuing a second Retry, and initializes accepted retried connections with
  split original-destination, Retry-source, and Initial-secret DCID roles. The
  runtime now keeps process-lifetime Retry token keys, maps disabled migration
  to NAT-rebinding-only instead of fully disabled, exposes bounded Retry/path
  snapshot counters, and rejects Retry in the fixed appliance TLS profile.
- **Native H2 downstream `proxy_pass` assurance path for resumed TLS (#521,
  refs #369)** — the native HTTP/2 listener can now drive a bounded buffered
  `proxy_pass` request for policy-simple routes so #521 proves a real
  application request/response over an authoritatively resumed TLS connection.
  H2 proxy dispatch fails closed before upstream side effects for denied
  request policy and for proxy-orchestration features this narrow path does
  not yet share with H1/H3, and large H2 responses now pause and resume on
  WINDOW_UPDATE instead of being rewritten as gateway errors. The interop test
  checks upstream execution count and Tardigrade's typed resumption metric. The
  same slice closes the external TLS 1.3 cipher-mismatch row as unreachable
  under the current single-cipher production native TCP TLS profile, while
  preserving deterministic in-repo `ResumeMismatch.cipher_suite_mismatch`
  coverage.
- **Native TLS/QUIC 0-RTT anti-replay store: configuration, metrics, and
  distributed-store contract proof (#368)** — completes the process-local
  anti-replay store (#368 Slices 1–2) with an explicit operator-facing
  configuration surface, bounded Prometheus metrics, and deployment/security
  documentation. New `TARDIGRADE_TLS_NATIVE_EARLY_DATA_REPLAY_MODE`
  (`disabled` default, or `process_local`) and
  `TARDIGRADE_TLS_NATIVE_EARLY_DATA_REPLAY_MAX_ENTRIES` (bounded, independent
  of ordinary TLS resumption/session-cache configuration, no separately
  configurable replay TTL, strictly parsed so a malformed value fails
  startup instead of silently becoming the default) now gate whether the
  gateway composition root constructs the shared process-scoped `LocalStore`
  at all: `disabled` allocates no replay table and installs no gate, and a
  configured `process_local` store that fails to initialize refuses to start
  rather than silently falling back to an unprotected default. Both fields
  are restart-only — a config hot reload that changes either one is
  rejected outright, keeping the previous configuration and the
  already-installed store/gate coherent, since rebuilding the store in
  place would discard its replay history. Replay-store outcomes are
  exported as `tardigrade_tls_early_data_replay_total{outcome}` (`accepted`,
  `duplicate`, `capacity_rejected`, `expired`, `unavailable`,
  `startup_quarantine`), bridged from the store's existing closed observer
  vocabulary the same way native resumption metrics are, with observer
  callbacks running outside the store mutex. New deterministic scripted-fake
  `Store` test doubles (kept file-private, never part of the public
  `tls_core` API surface, since their simplified non-atomic semantics must
  not be mistaken for a real backend) prove the TLS/composition layer
  depends only on the existing atomic `Store.claim()` contract — never
  `LocalStore` internals — covering scripted commit, timeout, network-failure,
  and ambiguous-commit outcomes and confirming `duplicate`/`unavailable` map
  to `replay_rejected`/`replay_unavailable` while otherwise-valid 1-RTT PSK
  resumption is always preserved; no real networked backend (Redis/etcd/DB)
  is implemented. `docs/OBSERVABILITY.md` documents the exact process-local
  guarantee (at most one successful 0-RTT claim per replay key, per
  Tardigrade process, during the recording window), startup/restart
  quarantine, capacity behavior, and the cluster limitation: `process_local`
  is explicitly not cluster-safe or globally at-most-once, and operators
  requiring cluster-wide protection must leave 0-RTT disabled until an
  authoritative distributed backend exists.
- **TLS 1.3 session-resumption runtime foundation (#365)** — adds a
  mode-aware native resumption runtime for disabled, stateful, stateless, and
  hybrid policy. The runtime owns only the services selected by the configured
  mode, exposes client-ticket storage and server PSK resolver hooks, rejects
  unsupported `single_use` client storage until the offer-lease lifecycle lands,
  and initializes stateless ticket protection with a process-local ephemeral
  AES-128-GCM key that remains usable for the process lifetime while replacing
  old tickets on restart. Stateful `TDSH` handles and stateless `TDTK`
  identities dispatch by prefix without cross-dispatching malformed or unknown
  inputs; reusable stateful and stateless hits return no-op public leases, while
  only single-use stateful hits cross the owned exactly-once
  `StatefulServerCache -> ServerPskLease -> Tls13Backend` lease boundary.
  Tests cover runtime mode/resource ownership, stateless entropy and provider
  capability failures, key lifetime behavior beyond the ticket ceiling, backend
  lease commit/release ordering before PSK-selected `ServerHello` emission, and
  real single-use cache consumption or release after binder success/failure.
- **Fixed-profile Bare Systems appliance TLS credential provider (#392, epic
  #391)** — appliance-profile builds (`-Dtls-profile=appliance`) now load
  exactly one provisioned Ed25519 identity through a strict provisioning
  loader (`src/tls/appliance_credentials.zig`): strict RFC 7468 PEM
  certificate chains (leaf first, certificate blocks and whitespace only),
  exactly one unencrypted RFC 5958/8410 PKCS#8 `PRIVATE KEY` block, exact
  leaf/private public-key matching plus a sign/verify probe, and a TLS
  Certificate-flight preflight using the handshake writer's bounds — all
  validated before any TCP or UDP listener binds, with a deterministic
  operator-facing error taxonomy and typed secret zeroization on every path.
  The identity publishes through the existing reloadable SNI provider as one
  default bundle: exact `TARDIGRADE_TLS_SERVER_NAME` (new setting, also the
  `tls_server_name` directive) or absent SNI selects it, and any unknown SNI
  fails before HTTP parsing. The same borrowed `CredentialProvider` now
  authenticates native TCP TLS (`h2`/`http/1.1`) and native HTTP/3: the
  HTTP/3 runtime no longer loads or retains its own certificate/key material
  in any profile. `tardi check` performs the complete credential preflight
  without binding sockets, and hot reload rejects credential-affecting
  configuration changes in the appliance profile instead of silently keeping
  stale credentials — including turning TLS on or off relative to how the
  process started, independent of whether it happened to construct a
  credential owner at startup. `tardi run` performs the identical preflight
  before any daemon fork, PID file, or master/worker startup, so invalid
  credentials are reported synchronously with exit code 2 rather than as a
  false "started" daemon message or a master worker-respawn loop.
  Every certificate-chain entry beyond the leaf is now parsed and validated
  for chain coherence — issuer/subject linkage, CA `basicConstraints`/
  `keyUsage`, and inter-certificate signature verification — proving an
  independent client can actually walk the transmitted chain to a trusted
  root, not merely that each entry is individually well-formed DER; the
  leaf's SAN is bound to the configured server name (RFC 9525, SAN-only),
  and its SPKI AlgorithmIdentifier is required to carry no parameters at
  all. The Certificate-flight size preflight now reuses the handshake
  writer's own exported framing constants instead of an approximate
  headroom, proven writer-identical by tests driving the real writer at
  that exact boundary for both the native TCP and HTTP/3 profiles. The
  appliance profile also rejects, deterministically, active configuration
  its engine cannot honor (non-1.3 TLS versions, cipher selection, client
  certificate verification, OCSP/CRL/ACME, session resumption, and
  HTTP/3 0-RTT/connection migration or HTTP/3 without a complete identity).
  See `docs/BARE_APPLIANCE_TLS.md` for the full supported and unsupported
  contract.
- **Negotiated HTTPS protocol dispatch foundation (#356, refs #355, epic #325)** —
  adds a transport-neutral HTTP dispatch seam that receives only an
  authenticated encrypted byte stream plus a typed negotiated protocol
  (`http/1.1` or `h2`). OpenSSL downstream TLS now pins one listener protocol
  policy snapshot per accepted connection, advertises only enabled protocols
  with documented server preference, allows absent-ALPN HTTP/1.1 fallback only
  when explicitly configured, and rejects unknown, malformed, or no-overlap
  ALPN with `no_application_protocol` before HTTP parsing begins. Reloaded
  listener protocol policy is derived from the same config lease used by each
  connection, so in-flight handshakes keep their generation's policy while
  future connections observe the reloaded policy. A new
  `EncryptedStream`-backed HTTP adapter exposes the narrow read/write,
  readiness, pending, and buffer-snapshot surface needed by HTTP runtimes,
  delegates carrier progress to `EncryptedStream.drive()`, drains buffered
  plaintext before requesting carrier input, and preserves the TLS watermark
  accounting and pause/resume behavior introduced by #355. Tests now cover the
  OpenSSL ALPN policy matrix, strict and fallback absent-ALPN behavior,
  malformed on-wire ALPN alerts, reload-pinned negotiation, shared dispatch
  entrypoint shape, production native-listener HTTP/1.1 keepalive and HTTP/2
  request/response dispatch, unsupported-ALPN pre-dispatch rejection,
  encrypted-stream adapter conformance, and #355 backpressure propagation
  evidence.
- **Bounded TLS stream watermarks and backpressure (#355, epic #325)** — adds
  validated per-connection TLS buffer limits for inbound carrier ciphertext,
  decrypted plaintext, outbound ciphertext, and handshake bytes while
  preserving the fixed-capacity, allocation-free `PureZigRecordStream` queues.
  TLS readiness now uses latched high/low hysteresis for carrier reads and
  plaintext writes, exposes backend-neutral buffer snapshots with current and
  peak owned bytes plus pause/resume/stall/hard-limit counters, and documents
  the OpenSSL adapter accounting boundary for opaque backend-owned memory.
- **TLS-owned reusable TLS 1.3 engine (#442, epic #325)** — relocates the
  concrete native handshake engine from `src/quic/` to
  `src/tls/tls13_backend.zig`. An explicit transport profile now separates
  record mode from opaque transport extensions: TLS-over-TCP constructs the
  backend directly with configurable `h2` / `http/1.1` ALPN and never emits or
  parses QUIC transport parameters, while the thin QUIC adapter retains RFC
  9000 transport-parameter encoding/decoding, CID binding, `h3` policy, epoch
  translation, and QUIC error mapping. The former record-mode translation
  wrapper and mutable `omit_transport_parameters` test switch are removed;
  both transports use the same ClientHello/ServerHello, certificate,
  CertificateVerify, Finished, transcript, key-schedule, traffic-secret, and
  zeroization implementation. Direct socket-pair record tests now live under
  `src/tls/` and compile without importing QUIC.
- **Automated PKI mismatch minimization and reduced-corpus promotion (#348, epic #324)** —
  every unexplained differential mismatch now runs bounded deterministic
  delta debugging (`tests/pki_reduce.zig`) over each chain component — leaf,
  intermediates, and trust anchors — preserving Tardigrade's exact
  classification under one shared mismatch budget with per-component
  allowance so the leaf cannot monopolize the search. Component candidates are
  re-verified against OpenSSL and Go `crypto/x509` before selection, and
  immediately promotable reproductions outrank larger partial reductions; if
  none preserve the full observed tuple, the emitted fixture reverts to
  original bytes so it still reproduces the disagreement. The schema-v3
  artifact records the component, sizes, oracle budget and total calls,
  `budget_exhausted`/`one_minimal` flags, SHA-256, per-validator reduced
  decisions, the reverted candidate's decisions when applicable, and a
  `promotable` verdict, with deterministic offline serialization tests. A
  new promotion registry (`tests/vectors/pki/reduced/manifest.zig`) feeds
  every promoted seed into the DER and X.509 fuzz corpora automatically and
  pins its recorded outcome — exact parse error, or the full-pipeline class
  replayed in the source case's chain context; `zig build test-pki-reduce`
  (also part of `zig build test`) regenerates each seed from its documented
  source, requiring byte-for-byte equality and a completed 1-minimality
  proof. The reduced corpus is a closed directory enforced by
  `generate.sh`, and CI mismatch uploads now include the reduced inputs plus
  substituted root/intermediate bundles.
- **Three-way hostile Web PKI differential harness foundation (#348, epic #324)** —
  adds a bounded, provenance-backed certificate corpus that compares the
  pure-Zig parser, path builder, identity matcher, and RFC 5280 validator with
  out-of-process OpenSSL and Go `crypto/x509`. Thirteen stable CI cases and
  four extended cases cover valid and ambiguous cross-signed paths, malformed
  DER, duplicate and unknown critical extensions, wildcard identity edges,
  Name Constraints, path-length violations, and corrupt signatures. Every
  validator decision is explicit in an executable manifest; intentional
  policy differences require a written normalization, while unexplained
  mismatches persist bounded JSON artifacts with exact fixture paths and a
  one-case reproduction command. The core corpus runs on every PR and `main`
  push, with a weekly/manual extended workflow, deterministic project-owned
  Ed25519 fixtures, no checked-in private keys, and a reduced malformed DER
  seed wired into the PKI fuzz regression suite.
- **Provider-neutral PKI trust-store snapshots and bundle loading (#346, epic #324)** —
  adds `src/pki/trust_store.zig`, a pure-Zig trust-anchor store that loads
  configured PEM and DER root bundles, deduplicates anchors by exact DER with
  first-occurrence wins, rejects malformed or non-CA anchors typed, and hands
  immutable `[]const x509.Certificate` snapshots to the existing path builder
  and validator without exposing any OpenSSL or platform-native trust-store
  object. Reload swaps the active bundle without invalidating already-acquired
  snapshots, so in-flight validations keep their owned anchor bytes while the
  next validation can observe the updated store. A small provider-vtable seam
  is included so later system-store adapters can materialize the same owned
  snapshot contract without changing PKI callers. Covered under
  `zig build test-pki` with mixed PEM/DER loading, file-backed bundles,
  exact-DER dedup, typed malformed/non-CA rejection, and reload-safe
  validation against the RFC 5280 path-validation fixtures.
- **Deterministic RFC 5280 path-validation core (#345, epic #324)** — adds
  `src/pki/path_validator.zig`, an iterative, offline validator for
  `path_builder` candidate paths. It authenticates terminal anchors against
  the configured anchor source, verifies every child signature through the
  crypto-provider seam (without requiring an anchor self-signature), applies
  injected-time validity checks, enforces intermediate CA Basic Constraints,
  self-issued path-length accounting, issuer/leaf Key Usage, server-auth EKU,
  and fail-closed critical-extension handling, then delegates leaf DNS identity
  to the existing SAN matcher. Outcomes identify the leaf-first certificate,
  extension OID where relevant, and a stable reason rather than collapsing
  failures into one certificate error; alternate candidates continue until
  one validates, and accepted element slices have explicit ownership. Anchor
  validity is opt-in, while anchor certificate extensions are ignored as trust
  input and absent KU/EKU is unrestricted per RFC 5280. TLS 1.3 leaf KU, when
  present, must authorize `digitalSignature` even for RSA keys.
  Name Constraints now process directoryName, dNSName, rfc822Name, URI-host,
  IPv4, and IPv6 subtrees with bounded permitted-group intersection,
  cumulative exclusions, correct self-issued rollover handling, stable
  diagnostics, and explicit limits on paths, names, subtrees, comparisons,
  directory parsing, and URI work. Unsupported forms, malformed masks,
  noncritical CA constraints, and constraints on leaves fail closed. Fixed
  OpenSSL-generated fixtures and an opt-in `test-pki-openssl` differential
  target cover DNS, IP, directoryName, and leading-dot compatibility.
  Certificate-policy validation now parses `certificatePolicies`,
  `policyMappings`, `policyConstraints`, and `inhibitAnyPolicy` and processes
  them in anchor-to-target order with the bounded RFC 9618 policy graph rather
  than the obsolete exponential policy tree. Callers can configure an initial
  policy set and explicit-policy, mapping, or anyPolicy inhibition; accepted
  paths return deterministic authority- and user-constrained OID sets plus
  graph resource accounting. One node per OID/depth, shared parent edges,
  checked counters, configurable node/edge/operation/qualifier bounds, and
  structured failures keep adversarial mappings deterministic. CPS Pointer
  and User Notice qualifiers are syntax-checked but never fetched or shown;
  unsupported critical qualifiers fail closed. Signed synthetic chains and
  fixed OpenSSL fixtures cover intersections, mappings, constraints,
  self-issued rollover, final wrap-up, malformed DER, allocation failure, and
  OpenSSL differential decisions under `test-pki-policy-openssl`.
  Deterministic, real-signature Ed25519 fixtures plus independently
  OpenSSL-generated leaf/anchor chain cover valid/direct and alternate paths,
  signature defect classes, time boundaries, CA/KU/EKU,
  pathLen/self-issued behavior, extension criticality/duplicates, identity,
  malformed paths, configured-anchor provenance, bounds, and allocation
  failure under `zig build test-pki`.
- **Deterministic X.509 candidate-path construction (#344, epic #324)** — adds
  `src/pki/path_builder.zig`, which builds candidate certification paths from
  a leaf certificate, peer-supplied intermediates, and configured trust
  anchors, strictly separated from RFC 5280 policy validation (#324-G): no
  signature is verified and no path is accepted, only enumerated. Pools are
  deduplicated by exact DER and indexed by RFC 5280 §7.1 name chaining via a
  new canonical `x509.Name.chaining_key` (with `eqlForChaining`, also now
  used by `Certificate.isSelfIssued`) that compares RDN attribute sets,
  matches `domainComponent` case-insensitively per RFC 4517 §4.2.3
  (`caseIgnoreIA5Match`), and unifies primitive PrintableString/UTF8String
  values under one caseIgnore class using RFC 4518 stored-value
  preparation: RFC 3454 B.2 full case mapping (including one-to-many
  mappings), Unicode 3.2 Form KC normalization, mappings to nothing,
  prohibited/unassigned rejection, and RFC 4518 §2.6.1 insignificant-space
  handling. Every other value type is kept exact-bytes under its own tag.
  AKI/SKI key identifiers rank candidate issuers
  (RFC 4158-style hints) but never veto them. Enumeration
  is a documented total order — key-identifier agreement, then anchors
  before intermediates, then input index, walked depth-first without
  recursion — so straight, cross-signed, ambiguous, duplicate, cyclic, and
  incomplete chains all behave deterministically, anchors terminate paths
  rather than being traversed as intermediates, and a certificate never
  appears twice in one path. Search work is bounded by configurable
  path-length, per-node fanout, returned-path, and global candidate-visit
  limits that defeat adversarial chain explosions (the visit budget is
  charged per ranked candidate the traversal attempts, after sorting and
  fanout, so scan order can never starve a better-ranked candidate);
  truncated enumeration is reported distinctly
  (`truncated` flag, `SearchLimitExceeded`) from a provably exhausted search
  (`NoCandidatePath`), and the error set contains no parser/signature/policy
  variants by construction. Covered by straight/cross-signed/ambiguous/
  duplicate/cyclic/incomplete fixtures, determinism replays, limit
  enforcement, and allocation-failure leak checks under `zig build test-pki`.
- **TLS record-layer foundation audit remediation (#408, epic #325)** —
  resolves seven confirmed findings from a retrospective audit of the merged
  record-mode foundation (#393, #395, #397, #398, #404, #406), surfaced while
  integrating the encrypted stream (#407). `record_transport.zig`, a
  record-specific handshake transport contract that duplicated
  `tls.transport.Contract`'s guarantees without a production consumer, is
  removed; `tls.transport.Contract`/`ContractWithOptions` is now the single
  canonical contract QUIC and TCP record mode both instantiate, and it gained
  the ability to carry a terminal fatal alert
  (`Event.fatal_alert`/`emitFatalAlert`). `transport.EventSink` now securely
  zeroes its scratch range on `reset`/`deinit` (not just the counters), every
  `Driver` gained a `deinit()` that wipes its sink, and byte-bearing event
  emitters preflight capacity before copying so a rejected emit never leaves
  secret bytes in scratch. `record_codec.Parser` gained a first-class
  `feedOne`/`drainReady` exact-consumption API (`consumed` byte count plus
  emitted-record state) so record-stream callers no longer need a
  byte-at-a-time workaround under sink backpressure. `record_codec.parseHeader`
  now accepts the RFC 8446 §5.1 `0x0301` compatibility version, but only for
  the very first record a server-role initial-epoch parser consumes, never
  after. `record_epoch_bridge.Bridge.discardEpoch` is now a validated
  one-way state transition per epoch (initial/handshake/application) instead
  of a silent no-op: early, late, and duplicate discards are rejected,
  `markHandshakeComplete` requires the initial epoch to already be
  discarded, and the record-mode byte stream clears its initial-epoch parser
  state in lockstep with the discard event. `record_protection`'s
  known-answer coverage now includes vectors independently computed by a
  separate implementation (RFC 5869/RFC 8446 §7.1 HKDF from Python's stdlib
  `hmac`/`hashlib`, AEAD sealing via `pycryptodome`) for all three supported
  cipher suites, so a bug shared between the seal and open paths can no
  longer hide behind a self-consistent round trip. Finally, a new
  `src/quic/record_mode_handshake_test.zig` drives a real client/server TLS
  1.3 handshake (the production `Tls13Backend` engine, not a scripted
  fabricated backend) end-to-end through the merged record stack, with
  independently cross-checked first-record keys, sequence numbers, epoch
  discards, and cleanup on both the success and authentication-failure
  paths.
- **Certificate signature verification matrix (#343, epic #324)** — adds
  `src/pki/verify.zig`, which verifies an X.509 certificate's signature under
  an issuer's public key through the #327 crypto-provider seam and the #341
  parsed views, with no primitive named in PKI code and no OpenSSL fallback.
  It maps the certificate's `signatureAlgorithm` and issuer
  SubjectPublicKeyInfo to a provider signature scheme, enforcing conformant
  algorithm parameters (Ed25519/ECDSA signature parameters absent per RFC
  8410/5758; Ed25519 and rsaEncryption SPKI parameters), SEC1 EC points, DER
  `RSAPublicKey` structure with strictly-positive modulus and exponent,
  canonical ECDSA `SEQUENCE {r,s}` bounded to a P-256 scalar, RSASSA-PSS
  parameters (SHA-256/MGF1-SHA-256/salt-32), and BIT STRING octet-alignment
  before delegating to `CryptoProvider.verify`. Outcomes are typed and fail
  closed: unsupported algorithm/parameters/curve
  (`UnsupportedSignatureAlgorithm`), algorithm/key disagreement
  (`IssuerKeyMismatch`), malformed key or signature encodings, and
  cryptographically invalid signatures (`InvalidSignature`) are all distinct,
  and a capability check precedes any key handling. Identity matching and path
  policy stay in their own layers. To back the matrix through the provider
  boundary, the pure-Zig provider (`src/crypto/pure_zig.zig`) gains
  **ECDSA-P256/SHA-256** verification over `std.crypto`, and the codified
  capability profile (`src/crypto/profile.zig`) promotes that row from
  unavailable to supported (joining Ed25519). **RSA-PSS verification is
  deferred**: Zig 0.16's `std.crypto` EMSA-PSS-VERIFY does not validate the
  full PS zero-padding region (RFC 8017), so a crafted encoding could be
  accepted where OpenSSL rejects it; the PKI layer classifies RSA-PSS
  certificates but fails them closed until a conformant verifier backs the
  scheme. The secp256r1 ECDH group also remains deferred. Tested against
  OpenSSL-generated Ed25519 and P-256 fixtures (a differential check against
  OpenSSL's signer) plus tamper, wrong-key, issuer-key-mismatch, absent/NULL
  parameter, non-positive RSA key, oversized/non-canonical ECDSA, and
  RSA-PSS-parameter corpora under `zig build test-pki` and `zig build
  test-crypto`.
- **TLS dependency audit and pure-Zig cutover enforcement (#379, epic #327)** —
  Tardigrade's external-library policy is now enforced in source, build
  configuration, CI, and release artifacts rather than only documented. A new
  `-Dtls-profile` build option selects between two profiles: `general` (the
  default) links the single approved OpenSSL adapter as a compatibility
  backend, while `appliance` (the Bare Systems profile) forbids all foreign
  TLS/crypto linkage — `src/http/tls_backend.zig` swaps the OpenSSL adapter for
  a no-OpenSSL stub (`src/http/tls_termination_stub.zig`) at the module graph,
  so an appliance binary never analyzes `@cImport("openssl/...")`, never links
  `libssl`/`libcrypto`, and has no runtime fallback (the stub fails closed until
  the native TLS path lands under #391). `tardigrade version` now reports the
  built-in profile and backend so an artifact is self-identifying. Two audit
  scripts enforce the policy: `scripts/audit-dependencies.sh` fails if a
  forbidden dependency (ngtcp2, nghttp3, quiche, BoringSSL, mbedTLS, …) is
  configured, if an OpenSSL include escapes the adapter boundary, or if any
  `@cImport` appears in a native path (`src/tls`, `src/pki`, `src/quic`,
  `src/crypto`, `src/http3`); `scripts/audit-release-binary.sh` inspects a
  built binary's dynamic dependencies (`ldd`/`otool -L`), fails a forbidden
  linkage, and emits a machine-readable dependency inventory. CI gains a
  required `TLS dependency audit` job that builds and audits both profiles, and
  the release workflow audits each published binary and ships its inventory
  alongside the SBOM. See `docs/TLS_DEPENDENCY_POLICY.md` for the policy and the
  appliance/general cutover checklist. The stale `build.zig.zon` note about an
  optional ngtcp2/nghttp3 link path (removed in #328) is corrected.
- **Stable cryptographic-provider boundary (#370, epic #327)** — a new
  `src/crypto/` package defines the single narrow interface every TLS, QUIC,
  and PKI module will consume cryptography through, so protocol code never
  names a concrete primitive or a foreign TLS type. `provider.zig` is the
  boundary: a runtime-dispatched `CryptoProvider` (`context` + `*const VTable`,
  the same seam shape as the QUIC `TlsBackend`) covering HKDF extract/
  expand-label, AEAD seal/open, ECDH key-share generation and shared-secret
  derivation, signature verification, and injected-entropy random bytes, plus
  an opaque `SigningKey` handle (so a software key today and an HSM/remote
  signer later present the same interface), explicit `Capabilities` discovery
  with `select*` negotiation helpers, and a classified error taxonomy that
  distinguishes malformed input, unsupported capability, provider failure, and
  authentication failure. `pure_zig.zig` is the first backend, built entirely
  on `std.crypto`: HKDF over SHA-256/384, AES-128/256-GCM and
  ChaCha20-Poly1305, X25519, and Ed25519 (signing via `SoftwareSigningKey`),
  with secrets borrowed for the call only and scrubbed on the way out, entropy
  drawn from an injected source (never ambient), and declared-but-absent
  algorithms (secp256r1, ECDSA-P256, RSA-PSS) reported through capability
  discovery rather than silently missing. Cross-checked against
  `std.crypto`'s own HKDF/TLS helpers and exercised by seal/open, ECDH-agreement,
  and sign/verify round-trips under `zig build test-crypto`. The OpenSSL
  production adapter and migrating the existing QUIC/TLS modules onto the
  boundary are follow-ups (#323–#326); see `docs/CRYPTO_PROVIDER.md`.
- **SAN-only DNS and IP identity matching (#342, epic #324)** — adds
  `src/pki/identity.zig`, RFC 9525-style service identity verification over
  the #341 certificate model. DNS references match only DNS-ID
  `subjectAltName` entries and IP references only IP-address entries, with
  Common Name fallback disabled so CN-only certificates always fail.
  Wildcards are conservative: honored only as the complete left-most label,
  matching exactly one label, requiring at least two literal labels after
  the wildcard (`*.com` never matches), with partial-label and interior
  wildcards matching nothing. DNS references carry an explicit A-label/IDNA
  input contract — non-ASCII input is rejected rather than transformed —
  and are validated against LDH label syntax with consistent case and
  single-trailing-dot normalization on both sides; IPv4-shaped names that
  fail strict IP-literal parsing (octal, out-of-range) are rejected to
  prevent address confusion. Matching is a pure, allocation-free function
  independent of chain construction and signature validation; mismatches
  report only the caller's reference identity and a typed mismatch class
  (`no_subject_alt_name`, `no_entries_of_reference_type`,
  `no_matching_entry`). Tested against the #341 OpenSSL fixtures and
  synthetic hostile SANs under `zig build test-pki`.
- **Typed X.509 certificate model (#341, epic #324)** — adds
  `src/pki/x509.zig`, a policy-neutral parser that decodes a DER certificate
  into every field needed for identity matching, signature verification, path
  building, and RFC 5280 validation (#324-D through #324-G): version, serial,
  inner/outer signature algorithms (encoding-identity enforced per RFC 5280
  §4.1.2.3), issuer/subject names with structured RDNs and byte-exact `raw`
  views, validity times (UTCTime/GeneralizedTime with the 2050 cutoff), SPKI
  with RSA/P-256/P-384/P-521/Ed25519 key-type identification, unique
  identifiers, and the signature value. Exact TBSCertificate bytes are
  preserved for signature verification. Extensions decode into typed
  representations — SAN (with GeneralName variants), Basic Constraints, Key
  Usage (DER named-bit canonicality enforced), EKU, SKI, AKI, Name
  Constraints, AIA, CRL Distribution Points, and certificate policies —
  while unknown extensions are retained with criticality tracked and
  `hasUnhandledCriticalExtension` surfaces unknown critical extensions for
  fail-closed validation. Duplicate extension OIDs, DER-default violations
  (explicit v1, `critical FALSE`, `cA FALSE`), version/field mismatches
  (extensions on v1/v2, unique IDs on v1), and malformed names, times, SPKI,
  algorithms, and extensions fail with typed errors under configurable count
  limits. Certificates borrow the caller's DER and free internal collections
  through one arena-backed `deinit`; a `fuzzParseCertificate` entrypoint
  feeds #327-G. Tested against real OpenSSL-generated RSA-2048 CA (name
  constraints, GeneralizedTime expiry), P-256 leaf (SAN/EKU/AKI/AIA/CRLDP/
  policies), Ed25519, and v1 fixtures plus synthetic corpora for v1/v3 edge
  cases, inner/outer algorithm mismatch, duplicates, truncation sweeps, and
  allocation-failure leak checks under `zig build test-pki`.
- **Pure-Zig PEM and certificate-chain loader (#340, epic #324)** — adds
  `src/pki/pem.zig`, which loads X.509 certificates and ordered certificate
  chains from PEM or DER buffers/files without constructing OpenSSL objects.
  `CERTIFICATE` blocks are decoded with strict RFC 7468 handling — standard
  base64 alphabet only, canonical padding, zero trailing bits, no data after
  padding, and well-formed encapsulation boundaries — while surrounding text
  and non-certificate blocks (private keys, parameters) are tolerated the way
  real bundle files require, and LF/CRLF line endings both load. Every
  decoded certificate must be exactly one definite-length DER SEQUENCE
  (validated via `der.Reader`), exact DER bytes and input order are preserved
  for #341, and configurable limits bound input size, per-certificate size,
  and certificate count before any attacker-controlled allocation. Malformed
  labels, base64, padding, trailing junk, empty chains, and oversized input
  fail with typed errors; returned certificates own their DER copies and are
  freed with explicit `deinit`. Memory-buffer APIs come first with thin
  `std.Io`-based file helpers on top, plus a `fuzzLoadChainPem` entrypoint
  for #327-G. Mixed-text, line-ending, multi-block, hostile-input, and
  allocation-failure coverage runs under `zig build test-pki`.
- **Bounded ASN.1 DER decoder for X.509 (#339)** — adds `src/pki/` with a
  strict, allocation-aware DER foundation for the #324 Web PKI epic:
  `der.zig` provides a bounded `Reader` with typed decoders (SEQUENCE/SET,
  INTEGER, BOOLEAN, BIT/OCTET STRING, NULL, OID, string types, UTCTime,
  GeneralizedTime, and context-specific explicit/implicit tags), configurable
  limits, zero-copy content views, complete-consumption checks, typed errors,
  and a `fuzzParseInput` entrypoint for #376; `oid.zig` and `time.zig` cover
  OBJECT IDENTIFIER and time parsing. `zig build test-pki` runs the regression
  and adversarial corpora.
- **QUIC CID routing, path validation, and migration policy (#251)** — the
  pure-Zig transport gains connection-ID lifecycle and path handling:
  `cid.zig` adds caller-entropy CID generation, a DCID→connection
  `CidRoutingTable` (routing independent of the UDP 4-tuple, with hit/miss
  counters), a `LocalCidRegistry` for issued CIDs (NEW_CONNECTION_ID models
  with derived stateless-reset tokens, RETIRE_CONNECTION_ID consumption,
  peer active-CID-limit enforcement) and a `PeerCidPool` for received CIDs
  (RFC 9000 §19.15 validation, retire_prior_to sweeps, queued retirements,
  and fresh-CID claims for migration). `path.zig` adds a `PathManager` keyed
  by the (local, remote) address tuple: PATH_CHALLENGE/PATH_RESPONSE
  validation with deterministic expiry, NAT-rebinding vs. migration
  classification, gating by the configurable migration policy
  (disabled / NAT-rebinding-only / full), and metrics distinguishing
  rebinding, migration, validation failure, blocked attempts, and unknown-CID
  traffic. Real migrations (host change) reset RTT/congestion state via the
  new `RecoveryController.resetForPathMigration` (RFC 9000 §9.4); port-only
  rebindings keep it. Retired CIDs stop routing immediately, and a
  10k-iteration churn test pins the routing table against leaks.
- **Local pure-Zig H3 connection-driver smoke harness (#314)** — the first
  stitched end-to-end path for the pure-Zig QUIC stack under the #247
  validation umbrella: `tests/quic_h3_smoke.zig` drives a deterministic
  in-process client↔server exchange where a real TLS 1.3 handshake (#296)
  completes through `QuicTlsAdapter` inside protected QUIC v1 packets (long and
  short headers, AEAD packet protection, header protection, CRYPTO/STREAM
  frames), ALPN negotiates `h3`, authenticated transport parameters seed the
  stream/flow-control core (#245), and one HTTP/3 request/response (SETTINGS
  control streams, QPACK HEADERS, DATA) round-trips through the session layer
  (#246) with clean stream closure and drained buffers. The handshake driver
  now defers backend-requested key discards until a level's CRYPTO output is
  drained (RFC 9001 §4.9), so the ServerHello can be sealed with the Initial
  keys that protect it — the first integration seam this harness was built to
  surface. No UDP, ACK/loss recovery, timers, or migration yet; those remain
  #247/#251 follow-ups.
- **Pure Zig TLS 1.3 backend for QUIC (#296)** — adds
  `src/quic/tls_backend.zig`, a concrete TLS 1.3 engine operating in QUIC mode
  behind the `QuicTlsAdapter` seam: raw handshake messages per encryption level
  (no record layer), X25519 key exchange, the TLS_AES_128_GCM_SHA256 key
  schedule (validated against the RFC 8448 trace), Ed25519 server
  CertificateVerify with X.509 parsing via `std.crypto.Certificate`, the RFC
  9000 §18 `quic_transport_parameters` codec, ALPN `h3` negotiation, and
  pinned-certificate or explicit-insecure trust. A real client↔server handshake
  now completes end-to-end through the backend-agnostic handshake driver,
  installing matching Handshake and 1-RTT secrets on both sides, with
  deterministic typed failures for ALPN mismatch, certificate rejection,
  missing/invalid/duplicated transport parameters, duplicated TLS extensions,
  low-order X25519 key shares, tampered Finished/CertificateVerify, and
  CRYPTO-level misuse; fragmented post-handshake NewSessionTicket is tolerated
  and ignored. Session resumption, 0-RTT, HelloRetryRequest, additional cipher
  suites, web-PKI chain validation, and the connection-ID transport parameters
  (supplied by the connection layer at packet integration) remain follow-ups.
- **Dynamic QPACK table and blocked-stream accounting (#253)** — extends
  `src/http3/qpack.zig` beyond the static-only fallback with a bounded dynamic
  table, memory/capacity enforcement, eviction accounting, encoder-stream
  capacity/insert/duplicate instructions, decoder-stream section
  ack/cancel/insert-count instructions, dynamic field-section decoding, and
  explicit blocked-stream tracking/unblocking when Required Insert Count is
  ahead of received encoder instructions. The existing `encode`/`decode` API
  remains static-only and still rejects dynamic references deterministically.
- **Minimal pure Zig HTTP/3 frame and session layer (#246)** — adds the first
  HTTP/3 application-layer implementation in `src/http3/`: ALPN `h3`, the
  DATA/HEADERS/SETTINGS/GOAWAY frame codec, HTTP/3 unidirectional stream-type
  parsing, SETTINGS decoding with duplicate/reserved-setting rejection, and
  control-stream validation that requires SETTINGS first and rejects illegal
  DATA/HEADERS/PUSH_PROMISE placement. Request streams now decode static-QPACK
  HEADERS into the shared `stream_transport.Exchange` shape, append DATA chunks
  without hidden response buffering, validate required pseudo-headers, and
  expose response helpers for HEADERS/DATA/GOAWAY emission. Dynamic QPACK,
  priority, external interop, and downstream listener rollout remain tracked in
  #253, #254, #247, and #257.
- **Static-table-only QPACK (#252)** — implements RFC 9204 QPACK header
  compression in static-only mode in `src/http3/qpack.zig` for the first HTTP/3
  path: the full 99-entry static table, RFC 7541 prefix-integer codec, bounded
  RFC 7541 Huffman encode/decode for QPACK string literals, and an
  `encode`/scratch-backed `decode` API for the indexed,
  literal-with-name-reference, and literal-with-literal-name field lines.
  Dynamic-table references, a non-zero Required Insert Count/Base, out-of-range
  static indexes, malformed Huffman strings, scratch overflow, and truncated
  blocks all fail deterministically (no dynamic table, encoder/decoder streams,
  or blocked-stream state exist), and a `Metrics` counter records decode
  failures. The dynamic table and blocked-stream accounting remain #253.

### Reliability
- **Pure Zig QUIC stream and flow-control core (#245)** — replaces the
  `src/quic/stream.zig` skeleton with a bounded stream manager for HTTP/3:
  QUIC stream-ID helpers, local/peer stream creation, bidi/uni send/receive
  direction checks, stream-limit enforcement, STREAM-frame reassembly with
  duplicate-overlap validation, final-size enforcement, stream- and
  connection-level flow-control accounting, send grants, MAX_DATA /
  MAX_STREAM_DATA credit updates after application reads, RESET_STREAM and
  STOP_SENDING state propagation, and counters for blocked, credit, reset, and
  stop-sending events. The packet layer still owns wire encoding; this exposes
  the decoded-frame/read-write surface needed by the later connection and H3
  session drivers.
- **Pure Zig QUIC Retry, address validation, and anti-amplification (#250)** —
  adds the server safety mechanisms for unauthenticated UDP in `src/quic/path.zig`
  and `src/quic/cid.zig`: an `AntiAmplification` ledger enforcing the RFC 9000
  §8.1 3x send budget (saturating, so certificate/handshake bytes and
  retransmissions cannot overflow it); `RetryTokens`, versioned AEAD-sealed
  Retry tokens binding the original destination connection ID, QUIC version,
  and peer address (IPv6 scope id included) with timestamp/expiry, a
  future-issued guard, a rotating key ring, and tamper/unknown-key rejection —
  `validateRetry` returns the recovered ODCID/version for the connection layer;
  the RFC 9001 §5.8 Retry
  integrity tag (`retryIntegrityTag` / `verifyRetryIntegrity`), verified against
  the Appendix A.4 vector; stateless-reset token derivation and reset-packet
  construction (`statelessResetToken`, `StatelessReset`) with loop-safe sizing
  and eligibility; and a `Metrics` struct counting Retry packets sent, invalid
  tokens, amplification-blocked sends, stateless resets, and unknown-CID packets.
- **Pure Zig QUIC handshake driver (#296)** — adds `src/quic/tls_handshake.zig`,
  the backend-agnostic state machine that drives a TLS 1.3 handshake through the
  `QuicTlsAdapter` seam: it routes handshake bytes through per-level CRYPTO
  streams, installs traffic secrets at the correct Initial→Handshake→1-RTT phase
  (discarding superseded levels), withholds peer transport parameters until the
  handshake authenticates them, enforces ALPN `h3`, reports certificate state,
  and classifies failures into a typed `HandshakeError`. The concrete TLS engine
  is injected via a runtime `TlsBackend` interface (no backend type escapes into
  `src/quic/`); Zig 0.16's client-only, record-oriented `std.crypto.tls` cannot
  back QUIC, so a production backend is deferred (`docs/QUIC_TLS.md`). A
  deterministic in-memory `TestTlsBackend` proves a full client↔server handshake
  and the failure surfaces (ALPN mismatch, bad certificate, missing/invalid
  transport parameters, 0-RTT rejection) purely by pumping CRYPTO bytes.
- **Pure Zig QUIC TLS adapter completion — header protection, key updates,
  0-RTT guard (#249)** — finishes `QuicTlsAdapter`. Adds RFC 9001 §5.4 header
  protection (`applyHeaderProtection` / `removeHeaderProtection`) with
  packet-number reconstruction wired through `packet.decodePacketNumber` and
  RFC 9001 Appendix A.2 sample coverage; RFC 9001 §6 key updates
  (`deriveNextGenerationSecret`) with direction-independent phase tracking —
  `updateApplicationWriteKeys` rolls the local send secret and outgoing phase
  while `nextApplicationReadKeys` / `commitApplicationReadKeyUpdate` advance the
  receive secret only once a peer key update authenticates; peer transport
  parameters that are only exposed after the handshake authenticates them; a
  `config.zero_rtt_enabled` guard (default off) so the adapter refuses 0-RTT
  keys unless an operator opts in; ALPN and certificate-validation accessors;
  and an adapter-level `sealPacketPayload` / `openPacketPayload` seam with
  `Metrics` counters that deterministically count AEAD deprotection failures.
  Driving a concrete TLS 1.3 backend behind the seam is tracked in #296.
- **Pure Zig QUIC Handshake and 1-RTT packet protection (#249)** — generalizes
  packet protection beyond Initial. `PacketProtectionKeys` / `deriveAes128GcmKeys`
  derive AES-128-GCM protection keys for any encryption level from a TLS traffic
  secret, and `QuicTlsAdapter.protectionKeys(level, direction)` now serves
  Initial, Handshake, and 1-RTT (returning null for missing or wrong-length
  secrets), with per-level derivation, direction-selection, and seal/open
  round-trip tests in `src/quic/tls_adapter.zig`.
- **Pure Zig QUIC Initial packet protection (#249)** — adds AES-128-GCM
  sealing/opening helpers for QUIC v1 Initial payloads using the derived
  packet-protection keys, with RFC 9001 client Initial sample coverage and
  negative tests for wrong keys, truncated tags, and undersized output buffers.
- **Pure Zig QUIC Initial key derivation (#249)** — derives RFC 9001 QUIC v1
  Initial client/server secrets and AES-128-GCM packet-protection/header-
  protection material from the client Initial DCID, installs read/write Initial
  secrets by endpoint perspective, and verifies the RFC sample vector in
  `src/quic/tls_adapter.zig`.
- **Pure Zig QUIC TLS adapter foundation (#249)** — defines the internal
  `QuicTlsAdapter` boundary for QUIC transport parameters, ALPN, certificate
  state, per-level traffic secrets, and raw TLS handshake I/O without leaking
  backend TLS types above `src/quic/tls_adapter.zig`. Adds deterministic CRYPTO
  frame reassembly and outbound offset accounting per encryption level so
  Initial, Handshake, 0-RTT, and 1-RTT data stay isolated before later packet
  protection work.
- **Pure Zig QUIC recovery foundation (#244)** — adds deterministic ACK-range
  tracking, RTT/PTO calculations, packet-threshold/time-threshold loss
  detection, bytes-in-flight accounting, NewReno recovery-period guards, and
  pacing hints in `src/quic/recovery.zig`. ACK state is scoped per QUIC packet
  number space so Initial, Handshake, and Application ranges cannot merge.

### Fixed
- **A cleanly closed native TLS record stream no longer retains traffic keys
  or its handshake driver (#493-C, epic #325-K)** — `fail()` and `deinit()`
  each release the handshake driver and wipe every bridge key, but a stream
  that completed an orderly `close_notify` exchange only dropped its owned
  buffers and latched `.closed`. That left two holders of secret-bearing state
  alive until the caller happened to call `deinit()`: the bridge's application
  traffic keys, and the owned handshake driver, whose borrowed `EventSink` can
  still hold copied traffic-secret scratch until `Driver.deinit()`. A `.closed`
  stream rejects every entry point, so nothing could use either — this is
  retention without a purpose rather than an exploitable path — but the record
  contract's rule is that a torn-down session keeps no secret-bearing state.
  The five orderly close-completion sites now share a `finishClose()` helper
  that runs the same teardown order as `deinit()`/`fail()`: driver, then
  queues, then bridge. Found by #493-C's teardown property; pinned by
  `encrypted stream close is terminal and idempotent from every lifecycle
  state` and `encrypted stream orderly close releases the handshake driver and
  its secret scratch`.
- **TLS record epoch bridge teardown is now terminal (#493-B)** — found by
  review of the #493-B fuzz oracle. The record contract has two session
  teardown paths, and both reset `handshake_complete` to false — which was
  the *only* condition `installTrafficSecret(.zero_rtt, ...)` checked. After
  either one, a bridge could have fresh 0-RTT read and write keys installed
  and resume sealing and opening records on that epoch:
  - `Bridge.deinit()`, the unconditional wipe for an abandoned or failed
    handshake; and
  - `discardEpoch(.application)`, the *orderly* teardown of a completed
    session, which that function's own documentation calls session teardown.

  `Bridge` now carries a `torn_down` flag that both paths set and nothing
  clears, and `installTrafficSecret` rejects every epoch and direction once
  it is set; starting a new session remains `Bridge.init`, which yields a
  fresh value with the flag clear. 0-RTT discard is deliberately unaffected:
  it is epoch-scoped rather than session teardown, emitted whenever early
  data ends including mid-handshake. No production caller reused a bridge
  after either teardown path, so this only closes the resurrection paths.
- **Checked-in side-channel, secret-lifetime, and observability audit for
  native TLS/QUIC/PKI (#375)** — adds `docs/CRYPTO_SECURITY_AUDIT.md` (the
  audit matrix) and `docs/SECURITY_REVIEW_CHECKLIST.md` (the reusable
  review checklist), and routes the remaining raw `std.crypto.timing_safe`
  comparisons over secret/authentication-derived material — TLS PSK binder
  verification, TLS Finished verification (client and server), the QUIC
  Retry integrity tag (both the live `packet.zig` check and the unreachable
  `path.zig` duplicate), QUIC PATH_RESPONSE validation, and the RSA-PSS
  final hash comparison — through the canonical
  `crypto.secrets.constantTimeEqual`/`crypto.provider.constantTimeEqual`
  helper. Also routes several `std.crypto.secureZero` call sites in
  `ticket_key_snapshot.zig` and `sni_provider.zig` through the canonical
  `secureZero` wrapper for consistency. No comparison or zeroization
  semantics changed — every touched site already used a constant-time
  compare or a functionally equivalent zero call; this is helper-routing
  hygiene plus the audit trail proving it, not a behavior fix. Every other
  location the audit reviewed (ticket-protection key/fingerprint equality,
  QUIC Retry-token key ring and stateless-reset key lifecycle, session
  cache, credentials, identity loading) was already compliant, largely from
  #549's earlier secret-lifecycle hardening. Deferred: extending
  `scripts/audit_crypto_boundary.zig` to guard against regression (#554,
  done below) and consolidating the duplicate Retry-integrity-tag
  implementation (#555).
- **`audit_crypto_boundary` now guards #375's constant-time/zeroization
  findings, not just #490's provider boundary (#554)** — `zig build
  audit-crypto-boundary` fails if a raw `std.crypto.timing_safe`/
  `crypto.timing_safe` call (direct or captured into a local alias)
  reappears anywhere in `src/tls`, `src/quic`, `src/pki`, or `src/crypto`
  outside `secrets.zig`'s own `constantTimeEqual`; or if a `secureZero(...)`
  call's buffer — tracked through `sliceAsBytes`/`&`/rename indirection, not
  just by historical variable name — is later handed to a plain
  `allocator.free`/`.deinit()` instead of
  `secureZeroAndFree`/`secureZeroAndFreeAligned`, anywhere in that same
  scope. Applying the zero-then-free scan generally (not just to the three
  files #375 fixed) surfaced six more real instances of the identical defect
  that #375's own inventory missed — `identity_loader.zig`,
  `tls13_backend.zig`'s `PostHandshakeInput`/`NewSessionTicket` buffer,
  `transport.zig`'s `EventSink`, `quic/connection.zig`'s `CryptoTx`,
  `quic/tls_backend.zig`'s oversized-payload error path, and
  `session_cache_persistence.zig`'s `MemoryBackend`/save/load paths and test
  helpers — all fixed alongside the guard. Not a project-wide ban on the raw
  `std.crypto.secureZero` spelling on its own: most of `src/tls`/`src/quic`
  legitimately zeroes a stack-local buffer with nothing to free, and #375
  itself classifies several comparisons in this scope as public and
  correctly left ordinary. A second review round found the `timing_safe`
  needles still qualifier-dependent (aliasing `std.crypto` itself, one level
  higher, defeated them — fixed by matching the bare `timing_safe` token,
  qualifier-independent) and the zero-then-free scanner still defeated by a
  callee alias of `secureZero` or a buffer rename between the zero call and
  the free (fixed with one-hop alias resolution for both) and by
  `BoundedSecret.deinit`'s exact original regression reintroduced via a local
  rename that survives across its sibling `clearAll` method (fixed with a
  dedicated, asset-specific structural check for that one type). A third
  round found the scanner still forward-only (missing the ordinary
  `defer`-runs-LIFO idiom, where a free's `defer` written before a zero's
  `defer` still executes after it — fixed by widening the scan to the whole
  enclosing function), missing manual `@memset(buf, 0)` clears outside the
  `secureZero` wrapper entirely (added, scoped to skip `test` blocks, which
  zero-fill fixture data for reasons unrelated to secret hygiene in a way
  indistinguishable from a real wipe), returning only the first buffer
  rename instead of every one (a harmless first alias was shadowing the
  actually-freed second), and blacklisting known-bad `BoundedSecret` frees
  instead of positively requiring the canonical call (`allocator.rawFree`
  bypassed the blacklist entirely, being the *correct* spelling inside
  `secureZeroAndFree`'s own body). Widening the window also surfaced an
  identifier-suffix false positive (`self.selected_client_psk.deinit()`
  matching a candidate key `psk`), fixed with a token-boundary check.
- **Native TLS listener now tolerates the RFC 8446 Appendix D.4
  middlebox-compatibility `change_cipher_spec` record (#369)** — the
  record layer required every post-ClientHello record's outer wire type
  to be `application_data`, with no exception for the unprotected,
  single-byte `change_cipher_spec` record that TLS 1.3
  middlebox-compatibility mode sends during the handshake. Most
  real-world TLS 1.3 clients (OpenSSL included) send this by default, so
  any external client's connection to the native listener was torn down
  right after its final handshake flight — discovered while building
  external OpenSSL interoperability coverage, since existing tests only
  ever exercised the native listener against Tardigrade's own client.
- **Default static `index` fallback for `root`/`alias` locations (#437)** — a
  `location` block with `root` (or `alias`) set but no explicit `index`
  directive now defaults `index` to `index.html` (nginx-compatible) instead
  of 404ing on directory-style requests. The
  index candidate is resolved relative to the requested directory, not just
  the location root, so `GET /docs/` correctly checks `docs/index.html`
  rather than falling back to the root's `index.html`; a request for a
  nonexistent directory still 404s. `try_files` directory candidates and the
  final directory-style fallback both try the directory-relative index
  before falling back to `autoindex`, so an existing `index.html` takes
  priority over a directory listing. Set `index "";` to opt out of the
  default and rely solely on `try_files`/`autoindex`.

### Removed
- **Three reverse-proxy streaming fallback reasons that can no longer occur
  (#139)** — `tardigrade_proxy_streaming_fallback_total` no longer exports the
  `unix_socket_target`, `upstream_mtls_target`, or `chunked_request_upload`
  label series, because all three combinations now stream. The
  `early_data_retry_semantics` reason, which was emitted but had no counter,
  gains one. Dashboards or alerts referencing the removed series need updating.
- **OpenSSL production TLS backend (#649)** — `-Dtls-profile=native` is
  removed; its native-only implementation is merged into
  `-Dtls-profile=general`, now the default and, alongside `appliance`, the
  only build profile. No shipping `tardi` binary links `libssl`/`libcrypto`
  any more, and `tardi version` always reports `tls-backend=native` (the
  `tls-backend=openssl-adapter` string no longer exists). OpenSSL remains
  available only out of process, as an interoperability/differential-testing
  oracle.
- **OpenSSL from the local Docker image and standalone DEB/RPM packaging
  (#650)** — the root `Dockerfile` no longer installs `libssl-dev` in the
  build stage or `libssl3` in the runtime stage; `scripts/test-docker-image.sh`
  now extracts the exact runtime binary and audits it with
  `scripts/audit-release-binary.sh` instead of inferring composition from
  Dockerfile text. `packaging/deb/build.sh` and `packaging/rpm/build.sh` no
  longer accept `--tls-backend native|openssl-adapter`; every produced
  package's native identity is proven with `scripts/audit-release-binary.sh`
  (self-audited for a host-executable binary, or via a new SHA-256-bound
  `--audit-inventory` file for cross-architecture packaging) instead of a
  caller-supplied backend flag, and no package declares an OpenSSL runtime
  dependency any more — the RPM spec's conditional `Requires: openssl-libs`
  is removed outright.

## [0.5.0] - 2026-07-08

### Testing
- **Failure-mode / chaos harness (#169)** — a dedicated production-safety suite (`zig build test-failure`) that intentionally breaks origins and clients, then asserts the gateway fails safely. Built on the existing live-process integration harness (mock origins + a real `tardigrade` process) as `failure:`-prefixed tests in `tests/integration.zig`, filtered into a standalone `test-failure` build step. Covers: origin down before connect, origin accepting-but-never-responding (bounded 5xx), origin closing mid-response (buffered path asserted to never fabricate the advertised body; streaming aborts already covered), malformed upstream response headers (bounded 5xx, never passed through as success), client aborting mid-upload (worker recovers) and mid-download (recorded via `tardigrade_proxy_client_aborts_total`), unreachable access-log sink (requests still succeed), and the metrics endpoint scraped under concurrent proxy load. Each scenario also asserts no worker starvation (an unrelated `/healthz` route stays responsive) and no leaked client connections (bounded `tardigrade_active_connections` gauge). Reload-during-active-streams and graceful-shutdown-under-load remain covered by the `#170` tests in the same file; the suite runs as part of `test-integration` in CI. Two findings surfaced by the harness are addressed in the same release: buffered-mode premature-upstream-close now returns 502 (#269) and TLS-handshake stall/failure coverage was added (#270).
- **TLS handshake chaos coverage (#270)** — extends the failure-mode harness with the deferred "TLS handshake stalls or fails" scenario. A generic TLS listener (enabled via `TARDIGRADE_TLS_CERT_PATH`/`_KEY_PATH`) is hit with a burst of malformed handshakes (raw non-TLS bytes and a truncated TLS record header, each closed immediately) plus one partial `ClientHello` held open for the rest of the test. The assertions: a valid `curl -k` request still terminates end-to-end — which, on the harness's single worker, proves the held-open stall is bounded by `TARDIGRADE_TLS_HANDSHAKE_TIMEOUT_MS` rather than pinning the worker — the `tls handshake error` log signal is emitted, and `tardigrade_active_connections` stays bounded (no leaked half-open handshakes).
- **CI perf smoke now guards upstream connection reuse (#141)** — `benchmarks/ci-smoke.sh` scrapes the gateway metrics endpoint after the proxy run and fails if fewer than 80% of upstream connections were reused (`reused / (reused + new)`). This catches a regression to per-request connections — the exact failure mode that motivated the pool (#196 dropped reuse to zero). The smoke fixture gains a `metrics_path`.

### Documentation
- **Pure Zig QUIC config and UDP endpoint foundation defined (#248)** —
  `src/quic/config.zig` now captures the internal QUIC/H3 config defaults,
  validation rules, and transport-parameter mapping, while `src/quic/udp.zig`
  defines an HTTP-independent UDP endpoint contract with datagram metadata,
  ECN, buffer-tuning hooks, deterministic clocks, owned DCID route keys,
  binary endpoint addresses, and all-or-error datagram sends.
  `docs/CONCURRENCY.md` documents the `udp`, `quic`, `tls_adapter`, `http3`,
  and gateway stream-transport seams plus the upstream-H3-first rollout model.
- **Protocol-agnostic stream transport target defined (#241)** —
  `src/http/stream_transport.zig` now defines the shared h1/h2/h3 proxy stream
  contract for request heads, buffered or streaming request bodies,
  headers-first responses, pull-based body drains, protocol metadata, and retry
  boundaries. The contract also names the stream error domain and carries
  request/response finish reasons so adapters can distinguish clean drains from
  downstream cancellation and upstream errors. `docs/UPSTREAM_POOLING.md` maps
  the existing h1 buffered, h1 streaming, h2 buffered, and h2 streaming paths to
  that contract so future H3 work has a stable adapter target without a
  data-plane rewrite.
- **I/O abstraction boundary documented (#211)** — `docs/CONCURRENCY.md` now
  records the intended split between high-level `std.Io` / `zig_compat.zig`
  usage for config, files, CLI, cache, session, transcript, and utility code,
  and raw fd / `std.posix` ownership for listener, proxy, h2, FastCGI-style, and
  HTTP/3/UDP socket paths. The note also links the existing follow-up issues for
  the shared stream transport, QUIC replacement boundary, UDP endpoint model,
  and HTTP/3 foundation epic so future refactors have one target architecture.
- **Archived old HTTP server patterns research (#227)** — preserved the workspace-root `tardi-perf-maxxing.md` draft in a closed GitHub archive issue and removed the stale local research file. The active Tardigrade performance work remains tracked in the existing milestone-backed GitHub issues.

### Reliability
- **Buffered upstream premature-close now returns 502 instead of a truncated 200 (#269)** — when a proxied origin advertised a `Content-Length` (or chunked framing) but closed the connection before the body was complete, the buffered proxy path (`exchangeBoundedBufferedHttpRequest`) forwarded the bytes it had received and returned `200` with a short body — a silent truncation a downstream client could mistake for a complete response. The read loop now treats EOF before a `Content-Length`/chunked body reaches its declared end as `error.UpstreamProtocolError`, which the data-plane runtime maps to `502 Bad Gateway` (matching the streaming path, which already surfaces the abort). Close-delimited responses (no advertised length) and bodiless responses are unaffected. Surfaced by the failure-mode harness (#169) and now asserted by its buffered mid-response-close test.
- **Bounded TCP connect for FastCGI / SCGI / uWSGI upstreams (#171)** — the previous timeout pass bounded these protocols' request/response *exchange* but left the TCP `connect()` blocking, so a SYN-blackholed backend still pinned a worker for the kernel's ~2-minute limit. All three now route their TCP connect through `compat.connectBoundedTcp` (non-blocking connect + `poll` + `SO_ERROR`), bounded by `TARDIGRADE_UPSTREAM_CONNECT_TIMEOUT_MS` (default 5000); a timed-out connect surfaces as a 502. Unix-socket endpoints keep the local blocking connect (no SYN-blackhole exposure). Closes the "protocol-upstream TCP connect" gap documented in `docs/TIMEOUTS.md`; the remaining documented gaps are the cooperative request-total clock, downstream h2/h3 per-stream phases, and the soft shutdown drain.
- **Timeout policy: audit matrix + the three worst remaining unbounded waits closed (#171)** — new `docs/TIMEOUTS.md` documents every timeout class Tardigrade enforces (knob, default, mechanism, expiry behavior, honest status), refreshing the June audit against the post-#196/#141/#145 transports. Three genuinely unbounded worker-pinning waits found in the audit are fixed: **(1) upstream TCP connect** — `TARDIGRADE_UPSTREAM_CONNECT_TIMEOUT_MS` previously bounded only the handshake/write phases; the blocking `connect()` itself was uninterruptible, so a SYN-blackholed origin stalled a worker for the kernel's ~2-minute limit. `compat.connectBoundedTcp` (non-blocking connect + `poll` + `SO_ERROR`, blocking mode restored) now enforces it on the buffered, streaming, h2, and h2c paths; a timed-out connect maps to 504 `upstream_timeout`. **(2) h2/h2c pool TLS handshake** — the h2 pool handshook with no socket deadlines, so a TCP-accepting-but-silent origin hung the worker in `SSL_connect` indefinitely; the pool socket now gets `SO_RCVTIMEO`/`SO_SNDTIMEO` before the handshake (parity with the h1 paths). **(3) FastCGI / SCGI / uWSGI exchanges had no deadline at all** — a hung php-fpm/SCGI/uWSGI backend pinned a worker forever; all three now bound the request write and response reads with `TARDIGRADE_UPSTREAM_TIMEOUT_MS`. Tests: bounded-connect unit tests (blocking-mode restoration + round-trip; a saturated-backlog connect returns within the deadline instead of the kernel limit) and an h2-pool test against a TCP-accepting-but-silent TLS origin. Remaining documented gaps (cooperative request-total clock, downstream h2/h3 per-stream phases, protocol-upstream TCP connect, soft shutdown drain) are enumerated in the doc for follow-up PRs.
- **Event loop tolerates EINTR on kqueue (#145)** — the macOS/BSD `kevent` wait treated any failure as `error.Unexpected`, which surfaced as noisy "event loop wait error" logs once background worker threads (e.g. the new HTTP/2 upstream readers) started delivering signals that interrupt a blocking `kevent`. It now swallows `EINTR` and loops again (mirroring the epoll path, which already returned 0 on error), while still surfacing genuine failures. No functional impact on Linux.
- **FastCGI / SCGI / uWSGI no longer stall on the std.Io transport (#141, Phase 2)** — these protocols connected via the std.Io event-loop streams (`connectUnixSocket` / `tcpConnectToHost`), whose threaded backend can stall on a blocking request/response exchange (the same class of issue #196 settled for the data plane). They now use raw blocking sockets (`connectBlockingUnix` / `connectBlockingTcp` + `netStreamFromFd`). Verified end-to-end: FastCGI against php-fpm previously hung; it now returns correctly.
- **Bounded manual TCP/TLS transport for buffered upstream proxying (#196)** — the data-plane buffered proxy path (`executeBoundedBufferedHttpProxyRequest`) and the control-plane JSON proxy path no longer route through a shared `std.http.Client`, which did not expose the upstream socket fd and therefore silently ignored `TARDIGRADE_UPSTREAM_TIMEOUT_MS`, `TARDIGRADE_UPSTREAM_CONNECT_TIMEOUT_MS`, and `TARDIGRADE_UPSTREAM_RESPONSE_TIMEOUT_MS` on TCP and non-mTLS HTTPS upstreams — a hung TCP origin could block a worker indefinitely. Both paths now connect a plain blocking socket (`connectBlockingTcp` / `connectBlockingUnix`), optionally wrap it in TLS, and bound the response read with `poll(2)`. (`SO_RCVTIMEO` is honored on AF_UNIX sockets but silently ignored on the AF_INET upstream sockets created via the std.Io threaded backend, so `poll` is the authoritative read deadline.) Plain and mTLS HTTPS upstreams are now unified on the timeout-enforcing OpenSSL transport. The reader is framing-aware (Content-Length / chunked / bodiless / close-delimited) so it stops at the body boundary instead of waiting for EOF — required for keep-alive upstreams that hold the connection open. Also fixes a latent leak in `parseBufferedUpstreamResponse` where the response arena was copied into the returned struct before the in-literal `reason`/header allocations, leaking when a response carried only hop-by-hop headers.

### Performance
- **Upstream-pool Phase 1d completed: per-origin active cap, Unix-socket pooling, reuse benchmark (#239 / #141)** — the three deferred Phase 1d items land together. **(1) `TARDIGRADE_UPSTREAM_POOL_MAX_ACTIVE_PER_HOST`** (default 0 = unlimited) is now a real **fail-fast** hard cap on concurrently checked-out connections per origin: at the cap, requests are rejected with **503 `upstream_saturated`** instead of opening more connections. Fail-fast was chosen over queueing deliberately — in the thread-per-connection worker model, blocking until a slot frees would let one slow origin absorb the whole worker pool (the upstream-side worker-starvation tail documented on #141); queueing/watermark semantics are deferred to #140 where they couple with downstream admission control. Enforcement is race-free: the pool **reserves** the active slot under its mutex before the caller connects (`checkout`/`reserveSlot`/`releaseSlot`), so concurrent connects cannot exceed the cap. Saturation is a local policy rejection — it is **not** counted against passive upstream health or the circuit breaker, and does not burn the retry budget. New per-origin counter `tardigrade_upstream_pool_at_capacity_total{upstream}`. Applies to plain/TLS TCP, Unix-socket, and FastCGI checkouts (not the h2 pool, which is one multiplexed connection per origin bounded by `MAX_CONCURRENT_STREAMS`). **(2) Unix-socket upstream connections now pool** (keyed `unix:<path>`) on the buffered data-plane and control-plane paths, with the same keep-alive framing rules, stale-retry-once, idle/lifetime eviction, and metrics as TCP — previously every unix request opened a fresh `Connection: close` connection. **(3) `benchmarks/upstream-reuse.sh`** formalizes the reuse scenario (reuse ratio, new-connection count, local/cross-worker split, stale retries) and adds an active-cap demonstration phase against a new `/slow?ms=` fixture endpoint (503s at saturation, `at_capacity_total`, follow-up request proving health is untouched); the ≥80% reuse CI gate continues to live in `benchmarks/ci-smoke.sh`.
- **Cleartext h2c upstreams via prior knowledge (#237 / #145)** — `TARDIGRADE_UPSTREAM_PROTOCOL=h2c` makes plain-HTTP (`http://`) upstreams speak HTTP/2 with prior knowledge (RFC 9113 §3.3): the h2 preface goes out immediately on the plain socket — no ALPN, and no deprecated HTTP/1.1 `Upgrade: h2c` dance. Cleartext has no negotiation, so this is a deliberate explicit opt-in: `h2`/`auto` never imply it and existing plain-HTTP/1.1 upstreams are untouched (for HTTPS upstreams `h2c` behaves exactly like `h2`). h2c connections share the whole TLS-h2 machinery — the production connection type is now `H2Conn(*UpstreamH2Transport)`, a runtime union over the TLS transport and a plain socket — so multiplexing, the per-origin pool, refcounted lifecycle, idle/lifetime eviction, TCP_NODELAY, the buffered *and* streaming proxy paths, bounded streaming backpressure, and all h2 metrics apply unchanged; h2c origins appear under `h2c:host:port` keys in the per-origin series and count as `protocol="h2"`. Verified end-to-end against `nghttpd --no-tls`: buffered and streaming relays byte-for-byte (70 KB / 1.2 MB), ~9.2k `wrk` requests multiplexed over **one** cleartext upstream connection with zero non-2xx; the `http1` default still speaks HTTP/1.1 to plain upstreams (it fails with a clean 502 against this h2-only origin and is untouched for ordinary h1 origins, which the existing suite covers). Deferred within the h2 arc: streaming uploads over h2.
- **Per-origin HTTP/2 upstream metrics (#238 / #145)** — the h2 upstream series are now labelled by origin: `tardigrade_upstream_h2_pool_connections_active` / `…_streams_active` (gauges) and `…_stream_resets_total` / `…_goaway_total` (counters), all keyed `{upstream="h2:host:port"}` (the pool key, matching the scheme-prefixed h1 label convention), so operators can identify *which* origin is producing resets or GOAWAYs. Internally each `H2Conn` reader now bumps a persistent per-origin counter struct instead of the two pool-level atomics (same bump-before-publish ordering); the entries are created on first h2 connection to an origin and never removed while the pool lives, so an evicted origin keeps reporting its counters (with zeroed gauges) and the totals stay monotonic. The existing global series (`tardigrade_upstream_h2_connections_active` / `…_streams_active` / `…_stream_resets_total` / `…_goaway_total`) are unchanged and backward-compatible — the counter globals are now sums over the per-origin entries with identical values. The `_pool_` name prefix (mirroring the labelled h1 `tardigrade_upstream_pool_*` series) keeps a label-blind `sum()` over the labelled family from double-counting the bare globals. Verified end-to-end against two `nghttpd` origins: independent labelled series per origin, correct gauge transitions across connection eviction and reconnect, and label persistence after an origin died. Together with `tardigrade_upstream_request_latency_ms{protocol}` (shipped with the streaming-path PR), this completes #238's scope.
- **Streaming proxy path over HTTP/2 upstream multiplexing (#141, Phase 4b PR 4 / #145)** — the streaming reverse-proxy path (`TARDIGRADE_PROXY_STREAMING_MODE=response|full`) now multiplexes over the shared per-origin HTTP/2 upstream connection when `TARDIGRADE_UPSTREAM_PROTOCOL=h2|auto`, instead of always speaking HTTP/1.1. The `H2Conn` actor gains a streaming mode (`requestStreaming` / `readStreamingBody` / `finishStreaming`): the reader thread parks DATA frames in a bounded per-stream buffer and — unlike the buffered path, which replenishes flow-control windows immediately — replenishes the **stream-level** window only as the relay drains downstream, so the advertised 1 MiB initial stream window *is* the buffer bound and a slow downstream client backpressures its own stream at the origin (a window-overrunning peer is failed with `Http2FlowControlError` rather than buffered without bound). The **connection-level** window is always replenished promptly (and grown to 8 MiB at connection start), so one slow client cannot stall the other streams sharing the connection — measured: a 10 KB/s client mid-download did not move the ~7 ms latency of 40 concurrent fast requests on the same single upstream connection. Abandoned/aborted relays RST_STREAM their stream so the origin stops sending; response trailers are decoded (required for connection-wide HPACK dynamic-table consistency — previously a header block for an already-completed stream was skipped, which would desynchronize the decoder) and dropped, matching the h1 relay. Every worker wait on the shared connection is now deadline-bounded even while frames keep flowing for other streams (a reader-side sweep fails no-progress streams with `Http2Timeout`; progress extends the deadline — this also closes a latent starvation window in the buffered `request()` wait), and the request-body sender no longer holds the frame write mutex while waiting for send window (a latent deadlock: the reader needs that mutex for PING/SETTINGS acks; DATA frames from concurrent streams may now interleave). Also fixes reader-side signal-after-unlock races on per-stream condition variables and END_STREAM getting lost on a CONTINUATION-completed HEADERS block. Adds `tardigrade_upstream_request_latency_ms{protocol="h1"|"h2"}` (histogram of completed upstream exchanges — the last #145 metrics row, "upstream p99 by protocol"), and the streaming path now counts toward `tardigrade_upstream_protocol_requests_total`. Verified end-to-end against `nghttpd`: 70 KB / 200 KB / 1.2 MB bodies relayed byte-for-byte through the streaming h2 path (past both the 64 KiB default and 1 MiB advertised windows), ~31k `wrk` requests at ~3.1k req/s over **one** upstream connection with zero non-2xx and stable fds, slow+fast client isolation as above, and byte-correct ALPN `http/1.1` fallback and plain-HTTP h1 streaming. Streaming **uploads** (`full` mode request bodies) stay on the HTTP/1.1 path (deferred with cleartext h2c).
- **HTTP/2 upstream hardening: reset/GOAWAY metrics, idle eviction, TCP_NODELAY (#141, Phase 4b PR 3 / #145)** — completes the h2 upstream pool. **(1) Metrics:** two new counters surface protocol-level failures — `tardigrade_upstream_h2_stream_resets_total` (RST_STREAM frames received) and `tardigrade_upstream_h2_goaway_total` (GOAWAY frames received). These are pool-level monotonic atomics bumped by each connection's reader thread (via a pointer handed to `H2Conn.init`), so the totals **survive connection teardown** — a live-connection snapshot would lose them when an evicted conn is freed. **(2) Idle/lifetime eviction:** `H2ConnPool.reapIdle` now runs on the gateway maintenance tick (alongside `upstream_pool.reapIdle`), closing h2 connections that are idle past `TARDIGRADE_UPSTREAM_POOL_IDLE_TIMEOUT_MS`, past `TARDIGRADE_UPSTREAM_POOL_MAX_LIFETIME_MS`, or already dead (GOAWAY/errored). Eviction is refcount-safe: a connection with in-flight streams is never reaped (`activeStreamCount() == 0` gate), and the `release` that may tear a connection down runs *after* the pool mutex is dropped so a teardown never blocks the pool; each connection stamps `last_activity_ms` when a stream starts and finishes. **(3) TCP_NODELAY:** the h2 upstream socket now disables Nagle — h2 multiplexing issues many small frame writes (HEADERS / WINDOW_UPDATE) whose interaction with the peer's delayed ACK otherwise stalled each exchange ~40 ms and tripped response timeouts under concurrency. Verified end-to-end against `nghttpd` on Linux: enabling NODELAY took the buffered h2 proxy path from **24 req/s → 5.4k req/s** (single-request latency 35 ms → 0.7 ms) with the whole concurrent load multiplexed over **one** upstream connection, zero client-visible 5xx, and stable fds across repeated idle-reap cycles; the reset/GOAWAY counters and idle reaper were exercised directly. Adds `benchmarks/h1-vs-h2-upstream.sh` (h1 pool vs h2 multiplexed). Deferred: the streaming proxy path over h2 and cleartext h2c (later work).
- **HTTP/2 upstream multiplexing (#141, Phase 4b PR 2 / #145)** — many concurrent proxied requests now share a single upstream HTTP/2 connection. A per-connection actor (`H2Conn` in `src/http/upstream_h2.zig`) runs a dedicated reader thread that owns all socket reads and HPACK decoding (the dynamic table is connection-wide, so exactly one decoder), while worker threads call a blocking `request()` that opens a stream, writes HEADERS/DATA under a write mutex, and waits on a **per-stream** condition until the reader delivers its response. Connections are held in a refcounted per-origin pool (`H2ConnPool`, one connection per origin, keyed `h2:host:port`) so an evicted/dead connection stays alive until its last in-flight request drains; a connection-level failure evicts the connection and retries once on a fresh one. Full connection + stream flow control (WINDOW_UPDATE, INITIAL_WINDOW_SIZE deltas), CONTINUATION, `MAX_CONCURRENT_STREAMS` backpressure, and GOAWAY/RST_STREAM handling are implemented. New metrics: `tardigrade_upstream_h2_connections_active` and `tardigrade_upstream_h2_streams_active` (gauges). Verified end-to-end against `nghttpd`: **32 concurrent clients served ~98k requests over a single upstream h2 connection at ~12k req/s** (p50 331 µs), byte-correct, zero errors. Notable fix during bring-up: an initial single broadcast-condition design caused a thundering herd that collapsed throughput under concurrency (−c32 fell to ~477 req/s); switching to per-stream condition variables restored it to ~12k req/s (≈25×). Deferred to the next PR: reset/GOAWAY counters, idle/lifetime eviction of h2 connections, the streaming proxy path, and h1-vs-h2 benchmarks. TLS only (ALPN); cleartext h2c is not supported.
- **HTTP/2 upstream foundation: ALPN + single-stream h2 client (#141, Phase 4b PR 1 / #145)** — first step toward HTTP/2 upstream multiplexing, built entirely on the in-repo h2 stack (`http2_frame` + `hpack`), no external library. Upstream HTTPS connections can now negotiate HTTP/2 via ALPN: set `TARDIGRADE_UPSTREAM_PROTOCOL=h2` (or `auto`; default `http1`) and the buffered proxy path offers `h2,http/1.1`, uses HTTP/2 when the origin selects it, and transparently falls back to HTTP/1.1 otherwise. The new `src/http/upstream_h2.zig` performs a single request/response per connection (preface + SETTINGS + HEADERS/DATA, reading frames until the stream ends) with full connection/stream flow control (WINDOW_UPDATE), CONTINUATION, padding/priority, and SETTINGS/PING/GOAWAY/RST_STREAM handling; reads are `poll(2)`-bounded (plus `SSL_pending`) so a hung origin cannot block a worker. New metric `tardigrade_upstream_protocol_requests_total{protocol="h1"|"h2"}`. Verified end-to-end against `nghttpd`: 11/11 proxied requests negotiated h2 (`protocol="h2"` = 11), byte-correct bodies, zero errors; the default `http1` path is unchanged. **Limitations (this PR):** h2 connections are single-stream and not pooled — true multiplexing (many concurrent requests over one origin connection via a per-connection reader/demux), h2 connection pooling, and the streaming path are later PRs. TLS only (ALPN); cleartext h2c is not supported.
- **Cross-worker upstream-pool reuse: analysis, metrics, and benchmark (#141, Phase 4a / #147)** — confirmed that Tardigrade's single shared `UpstreamPool` already reuses idle upstream connections *across worker threads* rather than fragmenting an idle pool per worker (the Pingora/HAProxy failure mode #147 targets). Each pooled connection is now stamped with the worker thread that parked it (`PooledConn.released_by`) and reuses are classified on acquire, surfaced as new global + per-`{upstream}` series `tardigrade_upstream_connections_reused_local_total` and `…_reused_cross_worker_total` (same-worker vs different-worker reuse). A new `benchmarks/cross-worker.sh` drives uneven multi-route traffic through an N-thread gateway and reports the split: a representative 6-thread run opened **6 upstream connections, served ~338k reuses (99% reuse ratio), ~48% of them cross-worker** — and throughput was flat from 4→8 threads (upstream-bound, not lock-bound), so the single pool mutex is not a contention bottleneck at this scale. `docs/UPSTREAM_POOLING.md` gains a "Cross-worker sharing" section comparing the local-only / shared-global / sharded / stealing designs and documenting two deferred extensions with rationale: per-key **mutex sharding** (only if a high-core benchmark later shows lock contention) and cross-**process** sharing via SCM_RIGHTS fd-passing (a larger subsystem; deferred since the default single-process multi-threaded deployment already shares the pool).
- **Streaming proxy path off `std.http.Client`, now pooled and timeout-bounded (#141, Phase 3 / #196)** — the streaming reverse-proxy path (`executeStreamingHttpProxyRequest`, used when `TARDIGRADE_PROXY_STREAMING_MODE=response|full`) no longer routes through a shared `std.http.Client`. It now uses the same manual bounded TCP/TLS transport and shared upstream connection pool as the buffered path: the upstream socket fd is owned by Tardigrade, so per-phase timeouts (`TARDIGRADE_UPSTREAM_CONNECT_TIMEOUT_MS` / `…_RESPONSE_TIMEOUT_MS`) are now enforced via `poll(2)` on the streaming path too — closing the last #196 timeout gap (a hung streaming origin could previously block a worker indefinitely). The upstream response head and body are parsed and relayed with a manual, framing-aware reader (Content-Length / chunked / bodiless / close-delimited) that decodes the upstream body and re-chunks it downstream, with bounded buffering (`TARDIGRADE_PROXY_STREAM_BUFFER_SIZE`, min 16 KiB) and cancellation / client-abort handling. A stale pooled connection is retried once on a fresh one, but only before any downstream bytes are written and only for non-streaming-upload requests (a partially-relayed response cannot be safely retried). Verified end-to-end against a Python upstream: small responses, a **1 MiB body relayed byte-for-byte**, **16k streaming requests at `reuse_ratio` ~0.9995** (the streaming path now pools — previously `std.http.Client` pooled opaquely with no metrics), **64 KiB bodies at ~128 MB/s**, all with a stable fd count and zero errors. With this, `std.http.Client` is retired from the data plane entirely (it remains only on a control-plane path). SCGI/uWSGI remain unpooled one-request-per-connection protocols.
- **FastCGI keep-alive pooling unified onto the upstream pool (#141, Phase 2)** — FastCGI connections now reuse the shared upstream connection pool (keyed `fastcgi:<endpoint>`) instead of the former ad-hoc fixed-size (cap 4) pool, gaining idle-timeout / max-lifetime eviction and per-upstream pool metrics. The pool now stores a `compat.NetStream`, so it holds both raw-fd data-plane connections and FastCGI connections uniformly. Verified against php-fpm: **4 connections served 232k requests** (`reuse_ratio` 1.0) with a stable fd count and zero errors. (SCGI/uWSGI remain unpooled — they are one-request-per-connection protocols.)
- **TLS upstream connection pooling + control-plane keep-alive (#141, Phase 1c)** — the upstream connection pool now reuses **TLS** connections (the pooled entry owns the TLS transport, so the handshake is amortized across requests) in addition to plain HTTP, and the **control-plane** proxy path now pools too. Data-plane HTTPS is routed through the same pooled bounded transport as HTTP (the standalone `executeBoundedBufferedHttpsMtlsRequest` is removed; HTTPS now also gets the full proxy header set — forwarded/asserted-identity/trace headers — and per-phase timeout enforcement). Pool keys are scheme-prefixed (`http:`/`https:`) so plain and TLS connections to the same origin are never confused. Verified locally against an HTTPS upstream: **10 TLS handshakes served 368k requests** (`reuse_ratio` ~1.0) with a stable fd count and zero errors. Deferred on #141: a hard `_MAX_ACTIVE_PER_HOST` cap (backpressure, couples with #140) and Unix-socket pooling.
- **Per-upstream pool metrics and connect-latency histogram (#141, Phase 1b)** — the upstream connection pool now tracks counters per origin and exposes labelled Prometheus series: `tardigrade_upstream_pool_connections_new_total`, `…_reused_total`, `…_connections_idle`, `…_connections_active` (in-flight gauge), `…_stale_retries_total`, and `…_reuse_ratio`, all keyed by `{upstream="host:port"}`. Adds a `tardigrade_upstream_connect_latency_ms` histogram for upstream TCP connect time. The existing global counters are unchanged (aggregated from the per-origin map). Verified locally: `reuse_ratio` ~0.97 under sequential proxy load. (Deferred: a hard `_MAX_ACTIVE_PER_HOST` cap — the `active` gauge is tracked but enforcement needs backpressure coupled with #140.)
- **Upstream keep-alive connection pooling for plain HTTP (#141, Phase 1)** — proxied requests through the default buffered path now reuse upstream TCP connections via a shared, mutex-guarded per-origin pool (`src/http/upstream_pool.zig`) instead of opening a fresh `Connection: close` connection per request. This restores the keep-alive that #196's manual transport had traded away (which, under load, churned connections and overflowed origin accept backlogs). Idle connections are bounded by `TARDIGRADE_UPSTREAM_POOL_MAX_IDLE_PER_HOST` (32), `TARDIGRADE_UPSTREAM_POOL_IDLE_TIMEOUT_MS` (90s), and `TARDIGRADE_UPSTREAM_POOL_MAX_LIFETIME_MS` (0 = unlimited), reaped on the maintenance tick, and a dead reused connection is retried once on a fresh one. New metrics: `tardigrade_upstream_connections_new_total`, `…_reused_total`, `…_connections_idle`, `…_stale_retries_total`. Disable with `TARDIGRADE_UPSTREAM_POOL_ENABLED=false`. TLS/Unix pooling, the streaming path, and per-upstream-labelled metrics are deferred (see `docs/UPSTREAM_POOLING.md` and #141). Local smoke: reverse-proxy throughput ~11× with zero upstream connection failures.
- **Response compression now active for static file serving (#142)** — `compressResponse` (gzip via `std.compress.flate`; Brotli reserved until a native implementation exists) was implemented with full config wiring but never called when serving static responses. The buffered static path (TLS connections and any non-sendfile response) now compresses the response body when `TARDIGRADE_COMPRESSION_ENABLED=true` and the client advertises `Accept-Encoding: gzip`. Adds `Content-Encoding` and `Vary: Accept-Encoding` headers on compressed responses. File-backed sendfile responses are intentionally left uncompressed (they target the zero-copy plain-HTTP path). HTTP/3 static responses gain the same gzip compression.

### Tests
- **gateway_handlers and gateway_static_runtime tests now run** — both modules' tests were never wired into the test runner (510 → 522 tests). Added explicit `test {}` module-inclusion blocks following the existing pattern.
- **sendFileFd fallback test fixed for macOS (Zig 0.16)** — the non-Linux `sendFileFd` test used `std.posix.socketpair` which does not exist on macOS in Zig 0.16; changed to `std.c.socketpair`.
- **Bounded upstream transport tests (#196)** — added gateway_proxy unit tests covering the buffered request/response exchange, the `poll`-based response-read timeout against a silent peer, and end-to-end round-trips over a real TCP listener and a Unix-domain socket. Wired `gateway_proxy`, `gateway_proxy_runtime`, and `gateway_control_plane_proxy` into the unit-test runner so their tests execute.

## [0.4.8] - 2026-06-23

### Fixed
- **Linux release binaries target glibc 2.35** — release builds now pass explicit Zig targets (`x86_64-linux-gnu.2.35` and `aarch64-linux-gnu.2.35`) so the native Tardigrade binary runs on Ubuntu 22.04 Jetson systems instead of requiring glibc 2.36+ from the CI runner baseline.
- **Explicit Linux release targets find OpenSSL on CI** — the Zig build now adds Debian/Ubuntu multiarch OpenSSL include and library paths for `x86_64` and `aarch64` Linux targets, fixing release builds that no longer use Zig's native target autodetection.
- **h2load `errors` parser bug in benchmark runner** — `benchmarks/run.sh` now extracts `failed: N` specifically (was `grep "failed" | head -1`, which matched the `requests: N, ..., failed: 0` summary line and returned the total request count as the error count). Affects `run_h2load` and `run_h2load_h3`. Baselines captured before this fix have `errors` equal to the total request count, not actual failures.

### Documentation
- **Benchmark runbook in `benchmarks/README.md`** — added "Homelab benchmark workflow (Beelink)" section documenting the two-call `blink_test` process, the tool setup (h2load required — wrk not TLS-capable), and known h2load quirks (self-signed certs, null p99, errors field history).
- **Benchmark runbook in `BLINK.md`** — added "Running benchmarks" section with the exact `blink.toml` snippet, step-by-step process, and known limitations.

## [0.4.5] - 2026-06-23

### Deploy
- **Source tarball excludes `.zig` and `.zig-toolchain` dirs** — `blink.toml` tarball command now passes `--exclude=.zig --exclude=.zig-toolchain`, shrinking the upload from ~400 MB to ~500 KB. The Zig toolchain is installed separately on the Beelink at `$RUNTIME_DIR/.zig/` and reused across deploys.
- **Build script cleanup uses per-entry `rm -rf` instead of `find -delete`** — `deploy/blink/build_tardigrade.sh` now runs `find -maxdepth 1 -exec rm -rf {} +` on the top-level build directory entries rather than a recursive leaf-node delete, avoiding the multi-minute stall previously caused by deleting a 1.5 GB stale `.zig/` subtree via `find -depth -delete`.
- **v0.4.5 baseline captured on Beelink** (`benchmarks/baselines/v0.4.5.json`) — first canonical on-hardware baseline using h2load (nghttp2-client 1.64.0) against `https://127.0.0.1:8443`, 3 runs × 30 s × 50 connections. Results: static-http1 8,560 req/s (±320), proxy-http1 8,308 req/s (±446), keepalive 8,595 req/s (±153). Note: p99 not captured (h2load latency format differs from wrk); `errors` field reflects h2load HTTP/2 ALPN artifacts and is not a sign of real request failures. Tool change from wrk (no TLS) to h2load makes this baseline non-comparable with v0.32.0-18.

### Performance
- **Benchmark harness multi-run variance and idle check (#136)** — `benchmarks/run.sh` gains `--runs N` to repeat each scenario N times and report mean ± stddev / min / max for req/s and p99, and `--idle-check` to gate on machine load average (< 0.7 × CPU count) before starting. Both flags address the phantom-result problem documented in the issue: a 5× req/s swing from load contamination is now visible as high stddev rather than a misleading single number.
- **Worker queue wait time histogram (#136)** — `tardigrade_worker_queue_wait_us` Prometheus histogram (buckets: ≤100µs, ≤500µs, ≤1ms, ≤5ms, ≤10ms, ≤50ms, >50ms) measures the time a connection spends in the worker pool queue before dispatch. The `worker_pool` now timestamps each submitted entry and reports the wait to a metrics callback. `worker_queue_wait_count` and `worker_queue_wait_sum_us` appear in the JSON metrics endpoint.
- **Beelink canonical benchmark target (`benchmarks/targets/beelink.json`)** — documents the 4-core Debian LXC as the canonical performance measurement host, including hardware details, recommended flags (`--runs 3 --idle-check`), and notes on why macOS lap results are not comparable.
- **Zero-copy static file serving via `sendfile(2)` on Linux (#206)** — raw-TCP static responses now bypass the userspace read/write loop and transfer file bytes directly from the file descriptor to the socket inside the kernel. TLS connections continue to use the existing userspace encrypt-and-write path. Portable fallback loop retained for non-Linux platforms. No change in observable HTTP behaviour (headers, status codes, content type, range handling).

### Internals
- **Hot-path lock and cache-locality audit (#214)** — added `docs/CONCURRENCY.md` documenting every mutex, atomic, and cache-locality concern in the request hot path. Each lock is classified HOT/WARM/COLD with justification and improvement proposals. Prioritised follow-up items: replace `Metrics` plain-`u64` fields with atomics (removes `metrics_mutex` entirely), atomic round-robin for `upstream_rr_index`, move access-log `write()` outside the lock. Inline `[HOT]` markers and doc comments added to the four hot-path `GatewayState` methods (`metricsRecord`, `rateLimitAllow`, `nextUpstreamBaseUrl`, `metricsRecordLatencyMs`). No runtime changes.

### Reliability
- **Idle keepalive connections no longer occupy worker threads (#204)** — added an integration test proving that a pool of idle keepalive clients parked off the worker pool does not starve concurrent active requests. The test starts Tardigrade with 2 workers, parks 4 idle keepalive connections (2× the worker count), then fires 4 concurrent active requests from fresh connections and asserts all return 200 OK. Under the old blocking model the idle holders would have exhausted the worker pool. Added a `keepalive-starvation` k6 benchmark scenario (`benchmarks/scenarios/keepalive-starvation.js`) that runs idle-holder VUs alongside an active-burst group and reports `p(99)` / `p(99.9)` latency of the burst path as the starvation signal.

### Fixed
- **RPM smoke test mounts full Zig install directory** — the Rocky Linux container now mounts the host Zig install dir at `/opt/zig` (not just the binary) and installs `systemd-rpm-macros` so `zig build` and RPM spec systemd macros work in CI.

## [0.4.4] - 2026-06-18

### Removed
- **Docker container build removed** — `container.yml` and `Dockerfile` are deleted. Tardigrade is deployed as a native binary; the container image was never used and was burning two CI runners (amd64 + arm64) on every push to `main`. The release pipeline (`release.yml`) continues to produce `tardigrade-linux-x86_64.tar.gz` as a GitHub Release artifact.
- **macOS, DEB, and RPM release targets removed** — the release matrix is now Linux-only (`tardigrade-linux-x86_64` and `tardigrade-linux-aarch64`). macOS builds were failing due to missing OpenSSL on the runner and are not needed for the deployment target (Proxmox LXC on x86_64 hardware).

### Fixed
- **CI lint no longer runs hadolint after Docker removal** — the lint workflow now matches the native-binary-only repository layout instead of invoking hadolint on a deleted root `Dockerfile`.
- **Autoindex directory listing no longer panics with EBADF** — root cause was that `openDir` was called with default `OpenOptions{}` (`.iterate = false`), so the resulting `Dir` handle cannot be iterated on Linux in Zig 0.16's threaded I/O backend; `dirReadLinux` panics with EBADF when iteration is attempted. Fixed by opening with `.{ .iterate = true }`. (A prior partial fix changed `dir.iterate()` to `dir.iterateAssumeFirstIteration()` to avoid the redundant `lseek`, but that alone was not sufficient without the `iterate = true` flag.)
- **BearClaw fixture startup failures now produce visible diagnostics** — tardigrade was spawned with `.stderr = .ignore`, so any crash or panic before `configureErrorLog` redirected fd 2 to the log file was silently discarded, leaving an empty log and an opaque `error.CurlFailed` in test output. The harness now pre-creates the log file and passes it as the child's initial stderr (`.stderr = .{ .file = early_log_file }`), so all early output (panics, validation errors, OpenSSL failures) lands in the log and is printed on test failure. `configureErrorLog`'s subsequent `dup2` of the same underlying file is a no-op.
- **Graceful shutdown timing assertion removed** — the `elapsed < 8_000 ms` wall-clock assertion after `sendSignal(SIGTERM)` failed intermittently on GitHub Actions because `compat.milliTimestamp()` uses `CLOCK_REALTIME` (adjustable by NTP) and CI scheduler variance inflates elapsed time past the bound. `waitForPortClosed(port, 5_000)` already bounds shutdown time to 5 s and is the authoritative gate; the redundant elapsed check is removed.
- **BearClaw fixture integration tests no longer fail to start tardigrade** — `prepareBearClawFixture` loaded `examples/bearclaw/tardigrade.env.example` wholesale, including its placeholder `TARDIGRADE_AUTH_TOKEN_HASHES=replace-me-with-sha256-hash-of-bearer-token` (43 chars, not a valid 64-char hex SHA256 hash). `parseHashes` rejected it with `error.InvalidTokenHashLength`, causing tardigrade to exit immediately before the test could connect. The fixture now overrides the hash with the SHA256 of the test bearer token (`"integration-token"`).
- **`src/http/hpack.zig` reformatted** — `zig fmt --check` was failing in CI on code introduced in the timeout-policy audit commit.
- **TLS test fixture private keys committed** — `tests/fixtures/tls/*.key` were excluded by the `*.key` glob in `.gitignore`, so CI runners never had the key files. `validateOptionalFile` for `tls_key_path` would fail with `InvalidConfigPath` on every bearclaw fixture test. Negation rules added to `.gitignore` (matching the existing exceptions for `src/http/testdata/`) to track these test-only self-signed keys.

## [0.4.0] - 2026-07-03

### Reliability
- **Fuzz targets added for all HTTP parsing and path-normalization functions (#173)** — inline `test "fuzz: ..."` blocks now cover every public parser with coverage-guided fuzzing: `range.parseSingle` (asserts `start ≤ end_inclusive < file_size`), `dates.parseHttpDate` (no-crash), `hpack_huffman.decodeAlloc` (no-crash), `hpack.decode` (no-crash plus proper dealloc), `headers.parseHeaders` (asserts every returned name/value passes `isValidHeaderName`/`isValidHeaderValue`), `http.Request.parse` (no-crash across chunked and content-length bodies), `static_file.normalizeRelativePath` (security invariant: output contains no `..` segments and never begins with `/`), and `location_router.matchLocation` (no-crash across URI space with a representative block set). Running `zig build test` drives each target against its corpus once deterministically; `zig build test --fuzz` enables indefinite coverage-guided mutation. `normalizeRelativePath` was also promoted to `pub` so the fuzz target (and any future caller) can reach it directly.

### Fixed
- **Hot reload now warns when restart-only store paths change (#191)** — `TARDIGRADE_SESSION_STORE_PATH`, `TARDIGRADE_APPROVAL_STORE_PATH`, `TARDIGRADE_TRANSCRIPT_STORE_PATH`, and `TARDIGRADE_APPROVAL_ESCALATION_WEBHOOK` are bound once at startup and intentionally not rebound on SIGHUP reload (rebinding would silently split persisted data across files mid-session). Previously an operator who changed any of these values and sent SIGHUP would see the gateway keep using the old value with no indication that the change was ignored. `applyReloadedRuntimeConfig` now compares each field against the incoming config and emits a `WARN` log with the active and new values when they differ, so operators know a restart is required. Added an integration test asserting no spurious warnings fire when these fields are unchanged across a reload.

### Reliability
- **Graceful reload, drain, and shutdown are now verified under load and fully instrumented (#170)** — added integration coverage for the production reload/drain/shutdown scenarios: reloading while serving short static requests (a concurrent request stream sees zero dropped requests across a SIGHUP), reloading while a long ~48 KiB upstream response is in flight (the in-flight body arrives byte-for-byte on the old config while new requests use the new one), reloading mid-upload (a body sent in halves across a SIGHUP still completes intact at the upstream), reloading while active upstream health checks run, reloading without disrupting a parked/idle keepalive connection, graceful shutdown draining an active in-flight request before exit, graceful shutdown staying prompt with a stalled slow client, and an invalid reload leaving the previous config active (served traffic unchanged, reload-status `ok:false`). Also added a full static-website end-to-end test that serves HTML/CSS/JS plus binary PNG/JPEG image assets and verifies each loads with the correct `Content-Type` and exact bytes, including after a reload. New observability: `tardigrade_reload_attempts_total`, `tardigrade_reload_success_total`, `tardigrade_reload_failure_total`, `tardigrade_drain_total`, `tardigrade_drain_timeouts_total`, and `tardigrade_drain_forced_closes_total` (Prometheus + JSON), plus reload-start / drain-start / drain-timeout / forced-close runtime logs; `WorkerPool.shutdownAndJoin` now returns a `DrainResult` reporting whether the drain timed out and how many queued connections were force-closed. Documented the full reload/shutdown contract (signals, drain semantics, invalid-reload behavior, and the new signals) in `docs/OBSERVABILITY.md`.
- **Resource-exhaustion and overload behavior is now documented and the accept-time overload response is pinned (#172)** — `docs/OBSERVABILITY.md` gained a "Resource Limits and Overload Behavior" section that catalogs every configured limit (file descriptors, global / per-IP / memory connection slots, worker-queue saturation, in-flight requests, URI / header / body request limits, and parked keepalive backlog), the env var and default for each, the code path that enforces it, the deterministic outcome when it is reached, the metric/log that distinguishes the cause, and an operator troubleshooting table. The shared accept-time overload reply was hoisted to a named `gateway_accept.overload_response_503` constant — a fixed `503` with `Connection: close`, `Content-Length: 0`, and `Retry-After: 1` — and pinned with a regression test so every accept-time rejection (global, per-IP, memory, or queue-full) returns an identical, predictable response, with a clean socket close when no HTTP response is possible. Added fault-injection tests that drive the real accounting for each configured limit — global / per-IP / memory connection slots, in-flight request slots, the global worker-queue cap, the file-descriptor soft-limit helper, and the bounded buffer-pool cache — and assert both deterministic rejection and the no-leak / no-unbounded-growth invariants (the connection-slot tests run under `std.testing.allocator`, so any leaked per-IP bookkeeping fails the test; the memory-projection test covers `usize` overflow safety via the `u128` widening).
- **Overload fault-injection now covers the upstream-pool, pending-upstream, and log-sink-stall scenarios, completing #172 (#172)** — the remaining #172 overload scenarios that are *not* single env caps now have deterministic-behavior coverage. Upstream side: a test saturates a backend's pending-request accounting (`upstream_active_requests`) and asserts the least-connections balancer sheds to the least-loaded healthy backend and returns no candidate (deterministic shed, not unbounded queueing) when every backend is unhealthy, plus the count drains to zero leak-free; circuit-breaker tests drive the `GatewayState` wrappers open under failure pressure (requests fast-fail) and recover through a half-open probe. Log sink: access logging is now best-effort and non-blocking under a slow/unavailable sink — a fault-injecting-sink fixture (`access_log.sink_override`) drives the buffered path with a sink that accepts nothing and asserts the buffer stays bounded (it flushes at its threshold and clears regardless of the write outcome) and that dropped lines are counted (`access_log.droppedLines`) rather than silently lost. Hot-path allocation budgets are unchanged (`zig build bench-allocations` identical before/after; the sink-override check is branch-only and the drop counter is touched only on the failure path). `docs/OBSERVABILITY.md` documents the shedding/circuit-breaker determinism and the log-sink-stall contract, with operator troubleshooting rows for both.

### Documentation
- **`GatewayState` ownership, lifetime, and threading rules are now documented in-code (#153)** — added a comprehensive doc comment on the `GatewayState` struct in `src/gateway_state.zig` that classifies every non-trivial field by ownership (borrowed from the active `EdgeConfig` vs heap-owned-and-freed-in-`deinit` vs cfg-snapshot), names the synchronization mechanism for each shared field (a full mutex → field map plus the two lock-free atomics `in_flight_requests` and `health_probe_running`), distinguishes worker-accessible state from main-event-loop-only state, documents the `deinit` teardown ordering and its invariant (keys/values freed before the backing map), and records the reload/drain contract (which fields are re-derived or rebound on SIGHUP and which owned runtime state survives a reload). Each field declaration also carries a concise inline `[mutex]` / ownership tag so the classification stays next to the code. The audit surfaced that `session_store_path`, `approval_store_path`, `transcript_store_path`, and `approval_escalation_webhook` are bound once at startup and not rebound on reload (valid but stale-after-reload); filed as #191. No behavior change.
- **Removed dead links to `docs/ZIG_ENGINEERING_GUIDE.md`** — that guide was added in #83 but accidentally deleted in a later "remove agent files" commit, leaving four live references pointing at a missing file (the most prominent being the "read before you start" link in `CONTRIBUTING.md`). Scrubbed the dead reference from `CONTRIBUTING.md`, `README.md`'s documentation table, `docs/CODE_REVIEW_CHECKLIST.md` (two spots), and `.github/PULL_REQUEST_TEMPLATE.md` so contributors no longer hit a 404. The historical #83 changelog entry is left intact as a record.

### Fixed
- **`TARDIGRADE_MAX_HEADER_SIZE` was silently ignored (#172)** — the operator-configurable per-header size limit (`request_limits.max_header_size`, env `TARDIGRADE_MAX_HEADER_SIZE`) was wired into config and unit-tested via `request_limits.validateHeaderSize`, but the request validation chain in `gateway_handlers.zig` never called it — unlike its siblings (URI length, header count, headers-total size, body size), which were all enforced. The only per-header cap in effect was the HTTP parser's hard-coded 8 KiB backstop, so any stricter configured value did nothing. The handler now validates each header against the configured limit and rejects oversized headers with a deterministic `431` plus the same warn log / access-log status as the other request-limit rejections.
- **Request-total-timeout errors were recorded to a non-existent metric (#172)** — the request-deadline path called `recordErrorCode("request_timeout")`, but `Metrics` had no matching counter, so the `if`/`else` chain fell through and the error was silently dropped — request timeouts were invisible in both the Prometheus and JSON metrics. Added the `err_request_timeout` counter, exposed it as `tardigrade_error_request_timeout_total` (Prometheus) and `error_request_timeout` (JSON, in both the canonical `Metrics.toJson` and the served `GatewayState` JSON serializer), and added a counter test. (Audit follow-up surfaced while fixing the `"overloaded"` label below.)
- **In-flight-overload `503`s did not increment `tardigrade_error_overload_total` (#172)** — the in-flight request backpressure path (`TARDIGRADE_MAX_IN_FLIGHT_REQUESTS`) recorded its overload error under the label `"overloaded"`, but `Metrics.recordErrorCode` only matches the canonical `"overload"` (which every accept-time connection/queue rejection already uses), so the near-miss label was silently dropped and the counter never moved for in-flight rejections. Corrected the label to `"overload"` and added a metrics regression test that pins the canonical spelling so overload causes are observable consistently across all paths. (The client-facing API error code remains `"overloaded"`.)
- **The `GatewayState` JSON metrics serializer had drifted from the canonical one and carried a latent compile error (#172)** — `GatewayState.metricsToJson` hand-maintained its own copy of the full counter list, which had already drifted (it was missing `event_loop_iterations` and `health_probe_runs`) and would need re-syncing on every new counter; it also contained a dead `ArrayList.writer()` call that only fails to compile when the function is actually referenced. It now delegates the counter body to the canonical `Metrics.toJson` and appends only the served-only `mux_subscriptions_by_device` field, mirroring how `metricsToPrometheus` already delegates to `Metrics.toPrometheus` — a single source of truth that cannot drift. A regression test parses both serializers and asserts the served JSON contains every counter key the canonical one exposes (plus the mux device breakdown), failing the moment a future counter is added to only one.

### Performance
- **Idle keepalive connections no longer occupy a worker thread (#138)** — Tardigrade serves requests on a bounded worker pool with blocking I/O. Previously a worker stayed attached to a keepalive connection for its entire lifetime (blocked in `read()` between requests), so once concurrent connections exceeded the worker count the surplus connections starved and tail latency exploded. After serving a request, a keepalive connection is now parked off the worker pool: its state (fd, pooled session, optional TLS session) moves into a registry, its fd is watched by the event loop, and the worker returns to the pool. When the next request arrives the event loop hands the connection back to a worker, which serves one request and re-parks or closes. Active request handling still uses a worker with blocking I/O, so only the idle gap is decoupled. Measured on the 4-core deployment hardware at the default `worker_threads` = CPU count: **p90 dropped from 26.5 ms to 1.33 ms at 10 connections (20×), and from 412 ms to 6.2 ms at 100 connections (66×)**, with throughput up 10–27%. TLS connections are parked too (the OpenSSL session moves with the connection and `SSL_pending` buffered/pipelined data is served immediately); HTTP/2 is intentionally not parked (it multiplexes internally). New Prometheus metrics: `tardigrade_keepalive_parked_connections`, `tardigrade_keepalive_resumes_total`, `tardigrade_keepalive_timeouts_total`, `tardigrade_keepalive_closed_total`. With parking, sizing `worker_threads` to CPU count is correct again; the prior interim guidance to raise it to ~peak concurrent connections is only needed until this is deployed.

### Fixed
- **HTTP/2 requests no longer fail with `Http2CompressionError`, and h2 responses are now protocol-valid (#138)** — the HPACK decoder rejected every Huffman-encoded header string (`error.HuffmanUnsupported`), so any real HTTP/2 client (curl/nghttp2, browsers, h2load) — which Huffman-encode header fields by default — got a `GOAWAY(COMPRESSION_ERROR)` and an empty body before the request was ever served. Added a full RFC 7541 §5.2 / Appendix B Huffman decoder (`src/http/hpack_huffman.zig`, validated against the RFC C.4/C.6 test vectors) wired into `decodeStringAlloc`. Fixing decode then surfaced a second, previously-masked bug: the h2 response path emitted mixed-case `X-Request-ID` / `X-Correlation-ID` field names, which HTTP/2 forbids (RFC 7540 §8.1.2 requires lowercase), causing compliant clients to reject the response — those names are now lowercased before HPACK encoding. Verified end-to-end with curl `--http2`, `nghttp`, and `h2load` (200/200 requests, 0 protocol errors).
- **Proxied requests no longer return spurious `502`s when the upstream closes an idle keep-alive connection** — under sustained load, an upstream can close a pooled keep-alive connection between the moment Tardigrade selects it and the moment it would serve the request, which surfaces as `error.HttpConnectionClosing` (zero response bytes received). Because the request was never delivered, Tardigrade now transparently retries it on a fresh connection (up to 2 extra attempts), independent of the configured `TARDIGRADE_UPSTREAM_RETRY_ATTEMPTS` budget and without counting the close against upstream health / circuit-breaker state. The retry is gated by the existing idempotent-only guard, so non-idempotent methods (`POST`/`PATCH`) are only retried this way when `TARDIGRADE_UPSTREAM_RETRY_IDEMPOTENT_ONLY=false`. In a loopback proxy benchmark this cut the under-load `502` rate from ~1% (4,342 of ~438k requests) to 0.006% (28, all unrelated mid-stream `ReadFailed`) with no change to throughput or tail latency. Added 4 unit tests.
- **Proxied responses from gzip-capable upstreams no longer arrive garbled in the browser** — `Accept-Encoding` is now stripped from upstream requests so upstreams always send uncompressed bodies to Tardigrade. Previously the client's `Accept-Encoding: gzip` was forwarded to the upstream, which sent a gzip body, but Tardigrade unconditionally stripped the `Content-Encoding: gzip` response header before forwarding — leaving the browser with binary data it had no idea was compressed. Tardigrade is responsible for its own encoding negotiation with upstreams.
- **Buffered proxy responses no longer corrupt large upstream bodies at the 8 KiB scratch-buffer boundary (#135)** — when a proxied response head plus the first body chunk overflowed Tardigrade's internal response scratch buffer, the buffered write path replayed the entire upstream body instead of only the unwritten suffix. Large CSS, image, font, and other buffered proxy responses now preserve the upstream bytes exactly. Closes #135.
- **Proxy keep-alive recovery now drops dead pooled upstream sockets after backend replacement, and zero-length POST proxying no longer panics (#134)** — when a reused upstream keep-alive connection dies during a backend restart, Tardigrade now marks that socket non-reusable so later requests reconnect without requiring a gateway restart. Proxy requests that send an explicit empty POST body now emit a correct `Content-Length: 0` upstream request instead of tripping the raw proxy path assertion. Closes #134.
- **Workflow shell steps no longer inline GitHub expressions, and the remaining superfluous-action alert is gone (#117)** — the last direct `${{ ... }}` expansions inside `run:` commands now flow through `env:` first, including the release checksum verification path and container digest export path. The workflow set no longer relies on the previously flagged redundant action pattern, so the outstanding `zizmor` template-injection and superfluous-action drift is resolved. Closes #117.
- **Workflow artifact uploads now stage explicit temp-path outputs before `upload-artifact` (#116)** — CI, release, container, and scorecard workflows now copy intermediate files into dedicated temp artifact paths, upload exact files instead of workspace-relative globs, and set explicit retention windows for transient artifacts. This removes the remaining `artipacked`-style credential-persistence risk from GitHub Actions artifact handling while keeping release publishing and multi-job handoff behavior intact. Closes #116.
- **GitHub Actions token defaults now stay least-privilege across release, container, and scorecard workflows (#115)** — the remaining workflow-scope broad read default in `.github/workflows/scorecard.yml` now matches the repo policy of `permissions: contents: read`, while jobs that publish SARIF, tags, releases, or container images keep only their explicit job-level elevation. This aligns the workflow set with the intended least-privilege `GITHUB_TOKEN` model and clears the remaining permissions-policy drift. Closes #115.
- **Operator CLI now exposes `status` and `print-config`, and validation output is more actionable (#112)** — the CLI help text now documents diagnostic commands explicitly, `tardigrade validate` prints the resolved config path plus an effective-config summary on success, `tardigrade status` reports process state when a pid target is available, and `tardigrade print-config` / `tardigrade config print` expose a compact effective runtime summary without starting the gateway. The parser now prints clearer command-line errors before usage text. Closes #112.
- **Benchmark baselines now capture latency percentiles plus target CPU/RSS and regress on more than req/s (#110)** — `benchmarks/run.sh` now records p50/p95/p99/p999 per scenario and, when pointed at the live Tardigrade PID, samples average CPU and peak RSS into the saved JSON. Markdown benchmark reports now surface those fields, the CI smoke harness validates the richer artifact contract, and release/perf docs now describe how to capture reproducible process metrics alongside throughput. Closes #110.
- **Observability model now includes latency histograms and consistent request IDs in structured logs (#109)** — `/status/metrics` now exports a low-overhead global `tardigrade_request_latency_ms` histogram alongside the existing connection, worker, and event-loop gauges, and runtime JSON logs now emit `request_id` wherever `correlation_id` is present so component logs align with access-log fields. Added `docs/OBSERVABILITY.md` to describe the combined log/metric/trace contract, including `traceparent` propagation on proxied requests. Closes #109.
- **Connection model and worker-pool observability are now explicit (#108)** — documented the current runtime architecture as a non-blocking main-thread accept loop plus a bounded blocking worker pool rather than an async/hybrid request engine, and exported worker-pool gauges for active jobs, queued jobs, configured worker threads, and queue capacity through `/status/metrics`. This makes the chosen event-loop strategy visible to operators and benchmark runs without a broad concurrency rewrite. Closes #108.
- **Runtime allocator policy no longer uses `DebugAllocator` on the gateway hot path (#106)** — the `run` path now uses Zig 0.16's shared `std.heap.smp_allocator` for long-lived runtime state and HTTP/2 connection bookkeeping, while one-shot CLI/control-plane commands keep `DebugAllocator` leak diagnostics. Request scratch still flows through arenas and pooled buffers, and the engineering guide/agent docs now spell out the allocator ownership model explicitly. Closes #106.
- **Core v1 support contract is now explicit (#105)** — added `docs/SUPPORT_MATRIX.md` to define the stable Core v1 scope and classify the visible feature surface as `stable`, `experimental`, `adapter`, or `internal`. Updated `README.md` and `AGENTS.md` to point at the matrix, marked the BearClaw example/docs as example-scoped rather than a blanket production promise, and added a release-checklist reminder to update the support matrix when public behavior or maturity claims change. Closes #105.
- **Host-native release/install hardening (#86)** — Release archives now ship the operator-facing docs alongside the binary, alias, and license; the release workflow publishes `install.sh`, generates checksums for the install/bootstrap assets, and verifies the checksum manifest before publishing. `scripts/install.sh` now fails closed on missing or mismatched checksums, supports smoke-testable release mirrors, and stages installs via temp paths before moving them into place. Added `scripts/test-install.sh` and `scripts/test-deb-package.sh`, a CI packaging-smoke job, a packaged starter config, and DEB smoke coverage that validates the binary path, systemd unit, config/env files, ownership, and uninstall behavior. Closes #86.
- **Canonical perf target route set drifted from the benchmark harness (#100)** — the benchmark target only exposed `/proxy/payload-64k.bin` by default even though the harness and upstream fixture had already grown a `256 KiB` scenario. The canonical release-baseline metadata and docs now match the benchmark target route set, `release-baseline.sh` includes both payload-size scenarios by default, and the upstream fixture remains the required `tardigrade-upstream.service` backend for canonical runs. Closes #100.
- **Buffered proxy response size was coupled to inbound request parsing (#99)** — the plain HTTP/1 buffered proxy readers shared `MAX_REQUEST_SIZE` (`256 KiB`) with request parsing, so operators could not raise proxied response payload ceilings without also changing the parser constant in code. Added `TARDIGRADE_MAX_BUFFERED_UPSTREAM_RESPONSE_BYTES` (default `262144`) as a dedicated buffered-upstream limit, switched the HTTP/1 proxy readers to use it, and made oversized upstream bodies fail deterministically with a stable `502` path instead of relying on truncated partial reads. Added config validation, 1 unit test, and 3 integration tests. Closes #99.
- **CSP and X-Frame-Options missing from API-preset responses (#96)** — `SecurityHeaders.api` explicitly zeroed `content_security_policy` and `x_frame_options`, so any response rendered through the API preset (proxy pass, versioned API routes, error replies) silently omitted `Content-Security-Policy` and `X-Frame-Options`. Removed the overrides so `api` is now identical to `default`: every response carries `Content-Security-Policy: default-src 'self'` and `X-Frame-Options: DENY`. Operators who genuinely need a looser policy can override individual fields in config. Updated 1 unit test. Closes #96.
- **Server header disclosed version string (#97)** — All 5 `Server` header emission sites in `edge_gateway.zig` and both sites in `response.zig` emitted `Server: tardigrade/<version>`, leaking the precise release tag to unauthenticated clients. Removed the version suffix; header now reads `Server: tardigrade`. Updated 2 unit tests. Closes #97.

### Refactored
- **Split response writing and target resolution out of `gateway_proxy.zig` (#182)** — response serialization helpers now live in `src/gateway_proxy_response.zig`, and proxy target/query/redirect resolution helpers live in `src/gateway_proxy_target.zig`. `gateway_proxy.zig` keeps compatibility re-exports for existing callers while focusing on bounded-buffered and streaming proxy transports.
- **Reduced gateway compatibility aliasing (#156)** — `src/edge_gateway.zig` now calls gateway subsystems through their owning modules instead of broad compatibility aliases, keeps only documented local runtime state shorthands, and moves remaining gateway helper tests into the modules that own the tested behavior. Closes #156.
- **Separated control-plane proxy helpers from the data-plane reverse-proxy path (#154)** — bounded JSON/API helper proxying now lives in `src/gateway_control_plane_proxy.zig`, while general `proxy_pass` traffic enters through `src/gateway_proxy_runtime.zig`. Fully materialized upstream-response helpers are explicitly named as bounded-buffer paths, and the data-plane runtime has a single compatibility executor ready for future streaming/backpressure work without routing through control-plane helpers.
- **Split focused gateway runtime modules out of `edge_gateway.zig` (#152)** — listener accept/overload rejection now lives in `src/gateway_accept.zig`, socket/proxy-protocol/request-read helpers in `src/gateway_connection.zig`, static file/error-page handling in `src/gateway_static_runtime.zig`, reload/maintenance/probe work in `src/gateway_shutdown.zig`, proxy runtime glue in `src/gateway_proxy_runtime.zig`, and route/handler/HTTP/3 dispatch glue in `src/gateway_handlers.zig`. `edge_gateway.zig` is reduced to runtime setup, connection lifecycle, and HTTP/2 framing while preserving existing behavior.
- **Internal runtime queues now drain in O(1)** — worker-pool dispatch queues, SSE event retention, HPACK dynamic-table eviction, and transcript recent-window retention now use O(1) front-pop structures instead of `orderedRemove(0)` shifting. No public behavior or support-matrix contract changed.
- **Extracted `gateway_auth.zig` and `gateway_json_proxy.zig` from `edge_gateway.zig` (#103)** — continued the refactor: auth logic (`AuthResult`, `AuthFailureReason`, `authorizeRequest`, `resolveRequestConfig`, `evaluatePolicy`, `approvalPolicyError`, and all policy/device/token helpers) moved to `src/gateway_auth.zig`; JSON proxy execution (`ProxyResult`, `ProxyExecution`, `proxyJsonExecute`, `proxyJsonExecuteSingleAttempt`, `buildProxyCacheKey`, and cache-refresh helpers) moved to `src/gateway_json_proxy.zig`. `edge_gateway.zig` shrank from 5,925 to 4,653 lines. All 476 tests pass.
- **Extracted `gateway_proxy.zig` and `gateway_protocols.zig` from `edge_gateway.zig` (#103)** — continued the refactor: proxy transport types/execution (`UpstreamHeader`, `RawUpstreamResponse`, `executeRawHttpProxyRequest`, `executeUnixSocketHttpRequest`, `executeUpstreamHttpsWithMtls`, and ~30 response-writing/header utilities) moved to `src/gateway_proxy.zig`; FastCGI, SCGI, uWSGI, gRPC, mail, IMAP, and SMTP protocol handlers moved to `src/gateway_protocols.zig`. `edge_gateway.zig` shrank from 7,787 to 5,925 lines (24% further, 43% total reduction from 10,399). All 476 tests pass.
- **Extracted `gateway_state.zig` from `edge_gateway.zig` (#103)** — `src/edge_gateway.zig` shrank by 2,612 lines (25%, from 10,399 to 7,787) by extracting all runtime-state types (`GatewayState`, `WorkerContext`, `ReloadableConfigStore`, `ConnectionSessionPool`, and ~25 supporting types), the upstream selection and sticky-affinity helpers, the active-health config helper, and the proxy-cache disk helpers into a new focused module `src/gateway_state.zig`. `edge_gateway.zig` imports via const aliases so all existing call sites compile unchanged. Tests for `lcrngNext`, `selectUpstreamBaseUrl`, `selectUpstreamBaseUrlWeighted`, connection-session pool, and reloadable config store moved to the new module. No behavior changes; all 476 tests pass.

### Added
- **Bounded streaming reverse-proxy mode (#139)** — added `TARDIGRADE_PROXY_STREAMING_MODE=off|response|full` with a bounded `TARDIGRADE_PROXY_STREAM_BUFFER_SIZE` relay buffer so large upstream responses can stream without materializing the full body, and eligible fixed-length client uploads can relay without first fitting inside the request parser buffer. Streaming preserves filtered upstream headers, handles fixed-length/chunked/no-body/HEAD/204/304 responses, records proxy streaming/buffered byte and abort metrics plus upstream TTFB, and falls back to the bounded buffered compatibility path for retry-enabled routes, Unix-socket upstreams, custom upstream mTLS, rewrites, mirrors, and auth subrequests. Added live integration coverage for large downloads, chunked responses, no-body statuses, upstream truncation, and large uploads, plus benchmark scenarios for 1 MiB/16 MiB downloads and fixed-length upload testing. Closes #139.
- **Hot-path allocation regression budgets (#155)** — added `zig build bench-allocations`, an in-process benchmark that reports `allocations_per_request` and `bytes_allocated_per_request` for warm tiny static files, static 304s, warm proxy keep-alive helper work, and overload rejection. `zig build test` now enforces the same documented budgets so allocation-count and byte-count regressions fail with the scenario name and exceeded threshold. Closes #155.
- **Transfer throughput in benchmark JSON and reports (#102)** — `benchmarks/run.sh` now records `throughput_mbps` (MB/s) per scenario for wrk, h2load, and k6; fortio and scenarios where the tool does not report a transfer rate record `null`. `benchmarks/report.sh` adds a **MB/s** column to the markdown table, rendering `-` for older result files that predate the field. Backward-compatible: all existing saved JSON files continue to render correctly. Validation covered by the new `benchmarks/test-report.sh` script (8 tests).
- Proxy payload-scaling benchmark report and artifacts — added `benchmarks/results/2026-05-13/payload-scaling-loopback.md`, the saved JSON result set, and a syscall hotspot sample for the `256 KiB` proxy case to guide the next round of payload-path optimization work.
- Verify tests TC-TARDIGRADE-005/006/007 — `security-header-csp`, `security-header-x-frame-options`, and `security-header-server-no-version` confirm that CSP, X-Frame-Options, and a version-free Server header are present on every deploy.
- Payload-size benchmark coverage for the canonical perf flow — `benchmarks/run.sh` now supports `proxy-payload-64k` and `proxy-payload-256k` scenarios plus path overrides, `benchmarks/release-baseline.sh` includes those scenarios by default unless overridden, and `benchmarks/fixtures/upstream_server.py` now serves both fixture payload sizes. The `256 KiB` case rides the existing exact-match guest route via `/proxy/payload-64k.bin?size=256k`, which keeps the canonical benchmark target compatible without depending on extra out-of-repo location blocks. Larger payload benchmarks can now raise `TARDIGRADE_MAX_BUFFERED_UPSTREAM_RESPONSE_BYTES` on the benchmark target instead of depending on the inbound request parser constant.

## [0.3.0] - 2026-05-11

### Fixed
- **Static file serving broken when `root` is set without `try_files` (top-level config)** — `serveTryFilesFallback` exited immediately when `try_files` was empty (`if (cfg.doc_root.len == 0 or cfg.try_files.len == 0) return error.NoTryFiles`), so operators who set only `root /path;` at the server level could not serve static files — all unmatched paths returned 404 even when the file existed in the webroot. Fixed by defaulting `effective_try_files` to `"$uri"` when `doc_root` is non-empty but `try_files` is empty, so the exact request path is checked in the webroot. Files that exist are served; files that do not exist still 404 correctly. The `location / { root ...; }` block form is unaffected. Added 1 unit test validating both the defaulting logic and the full file-serve path. 475 tests total. Closes #92.
- **TRACE method accepted on all routes (XST / ASVS-14.5.1)** — `handleConnection()` had no global TRACE guard; the TRACE method was forwarded to location blocks and proxy upstreams, enabling Cross-Site Tracing attacks. Added a pre-routing TRACE rejection that returns `405 Method Not Allowed` before any dispatch, mirroring the Host header check added in #90. Static-return location blocks (`return_response`) now also enforce GET/HEAD-only for non-redirect responses — `DELETE /health → 200` was silently succeeding and could mislead clients. Redirect responses (3xx) are method-agnostic and are unaffected. Added corpus case `tests/corpus/http/request/trace_method.http` and 2 unit tests. 473 tests total. Closes #88.
- **Upstream connection drop returned bare TCP close instead of 502 Bad Gateway** — when a proxied upstream closed the connection before sending a complete HTTP response, `parseRawUpstreamResponse` returned `error.UnsupportedHttpMethod` (misnamed) and `handleLocationProxyPass` propagated it unhandled, causing Tardigrade to close the TCP connection to the client with no response. All connection-error paths in the proxy retry loop now synthesise a proper `502 Bad Gateway` (or `504 Gateway Timeout` for timeout errors) using `sendApiError`, so clients always receive a complete HTTP message. Renamed the parse-error to `error.UpstreamProtocolError` for clarity. Added 3 unit tests for partial/empty upstream response detection. 471 tests total. Closes #94.
- **Correlation-ID spoofing and log poisoning via client-supplied X-Request-ID / X-Correlation-ID** — `isValid()` in `correlation_id.zig` accepted any alphanumeric string, allowing clients to inject arbitrary trace IDs into responses and access logs. Narrowed the validation to enforce the Tardigrade format `tg-<decimal>-<lowercase-hex>` exactly: IDs not matching this pattern are discarded and a fresh ID is generated. Prevents spoofing of trace IDs and poisoning of structured logs with operator-controlled values. 6 updated/new unit tests. 468 tests total. Closes #91.
- **HTTP/1.1 requests without Host header accepted (RFC 7230 §5.4 violation)** — `handleConnection()` routed requests before checking for the Host header; a missing Host fell through to a name-mismatch 404 rather than the RFC-required 400 Bad Request. Added an explicit check immediately after correlation ID generation: HTTP/1.1 requests without Host now return `400 invalid_request` before any routing or proxying. HTTP/1.0 is exempt per RFC 1945. Also added corpus case `tests/corpus/http/request/no_host_http11.http` and a unit test for the condition logic. 467 tests total. Closes #90.
- **Upstream `Server` and `X-Powered-By` headers leaked through proxy responses** — `shouldSkipUpstreamResponseHeader()` did not include `server` or `x-powered-by`, causing upstream technology headers to appear alongside Tardigrade's own `Server` header in proxy responses. Fixed by adding both to the skip list and adding a defense-in-depth filter call inside `writeBufferedUpstreamResponse()`'s header loop. 9 new unit tests. 465 tests total. Closes #89.
- **HSTS missing after deploy** — `TARDIGRADE_HSTS_ENABLED` was absent from the deployment env file, causing the new binary to default to `false` and omit `Strict-Transport-Security`. Fixed by adding `TARDIGRADE_HSTS_ENABLED=true` to the env file and ensuring it is enforced on all future deploys.

### Added
- Security header hardening — `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin` added to `SecurityHeaders` struct, emitted by `writeSecurityHeaders()` in `edge_gateway.zig`, and covered by two new unit tests. Both headers are present on all responses including the `api` preset, reducing the missing-header count from 4 to 2 (CSP and X-Frame-Options remain intentionally absent from the API preset). 465 tests total.
- Performance regression framework and release baseline process: expanded `benchmarks/run.sh` and `benchmarks/remote-run.sh` to stamp richer metadata (driver label, worker count, config label, Zig/OS/kernel/CPU/RAM when available) and accept committed metadata overlays via `--meta-file`. Added `benchmarks/release-baseline.sh` to capture per-tag baseline JSON + markdown reports, `benchmarks/ci-smoke.sh` plus a tiny local upstream fixture for shared-runner smoke benchmarking, and benchmark-context metadata files under `benchmarks/targets/`. Added `docs/RELEASE_CHECKLIST.md`, a README performance report block, and a new CI `perf-smoke` job that uses conservative req/s and p99 gates to catch obvious regressions without requiring dedicated hardware. Closes #84.
- Engineering guide compliance audit: added inline comments to all 53 uncommented `catch {}` blocks across 14 files explaining why each silent swallow is acceptable (best-effort cache, sleep, log, cleanup, or TLS reload operations); replaced deprecated `std.mem.indexOf` with `std.mem.find` in `tests/security/request_parser_corpus.zig`; fixed a memory leak in `src/http/dns_discovery.zig` where a URL string was abandoned when `urls.append` failed — it is now freed in the catch handler.
- Zig 0.16 engineering guide and code review process: added `docs/ZIG_ENGINEERING_GUIDE.md` (Tardigrade-specific Zig 0.16 patterns, APIs to avoid, runtime architecture, allocator and error handling rules, security coding rules, and testing requirements) and `docs/CODE_REVIEW_CHECKLIST.md` (short build/memory/error/security/perf/docs checklist for every PR). Updated `AGENTS.md` to reference both documents. Expanded PR template with explicit Tests, Security impact, and Performance impact sections. Updated bug report and feature request templates to ask for security impact and test requirements. Added guide links to `CONTRIBUTING.md` and `README.md` documentation table. Closes #83.
- Security hardening and pentest program: added `docs/SECURITY_TEST_PLAN.md` and `docs/PENTEST_PLAYBOOK.md`, introduced a request parser corpus replay + deterministic mutation harness under `tests/security/` and `tests/corpus/`, expanded parser/path/header/auth regression coverage, and documented the first internal pentest workflow including `ursa-minor` usage boundaries. Closes #85.
- CI/CD pipeline validation fixes: removed `--multiline-errors` flag (invalid in fresh Zig 0.16.0 installs), replaced `gitleaks/gitleaks-action@v2` (paid license) with gitleaks CLI v8.30.1, added `.gitleaks.toml` to allowlist action SHA pins (false positives), set hadolint `failure-threshold: error` so DL3008 warnings don't block CI, upgraded `github/codeql-action` v3 → v4, fixed SC2129 shellcheck warning in `release.yml`, and added `continue-on-error: true` to `dependency-review` (requires Dependency Graph feature in repo settings). Discovered during PR pipeline validation.
- Professionalized CI/CD pipeline: expanded format, lint, security, and build validation across all jobs. Added `format`, `lint` (actionlint, shellcheck, hadolint), `security` (Gitleaks secret scanning, Trivy filesystem scan, zizmor GitHub Actions hardening), and `dependency-review` (PRs only) jobs to `ci.yml`. Expanded unit-test and build-validation matrices to Ubuntu x86_64, Ubuntu ARM64, and macOS ARM64; build matrix covers Debug, ReleaseSafe, and ReleaseFast optimization profiles. Updated `container.yml` with Trivy container image scan and SBOM generation. Updated `release.yml` with SBOM generation (archives + DEB packages), provenance attestation via `actions/attest-build-provenance`, and Trivy archive scan before publish. Added `scorecard.yml` for weekly OSSF Scorecard analysis with SARIF upload to the Security tab. Pinned all third-party GitHub Actions to full commit SHAs. Closes #82.
- WorkerPool design rationale: documented why Tardigrade uses manual `std.Thread.spawn` rather than `std.Io.Group` or the removed `std.Thread.Pool` — the blocking thread-per-connection model is incompatible with async group primitives. Added design rationale block comment to `worker_pool.zig` and summary to `AGENTS.md`. 7 existing tests confirmed covering submit, drain, shutdown, queue selection, and work-stealing. Closes #81.
- `std.c`/`std.posix` usage audit: reviewed all direct POSIX/C API usage across 11 modules. All usage confirmed intentional: sockets, kqueue/epoll, signal handling, OpenSSL C heap interop, QUIC binding, POSIX file-mode ops. No avoidable calls found. Findings documented in `AGENTS.md`. Closes #80.
- `compat.io()` migration pattern: refactored `autoindex.generateAutoIndex` to accept explicit `io: std.Io` instead of calling `compat.io()` internally — demonstrates the pattern for future migrations. Call site in `static_file.zig` passes `compat.io()` for now. Remaining sites and migration guidance documented in `AGENTS.md`. Closes #79.
- Canonical Zig 0.16 development commands: `CONTRIBUTING.md` updated with exact fmt, unit-test, integration-test, and release-build commands matching CI; README Testing section updated with verbose test flags. Closes #78.
- Zig formatting validation extended to `tests/` directory: `ci.yml` `zig fmt --check` now covers `build.zig`, `src/`, and `tests/`. README Formatting section added. Closes #77.
- CI gating for release and container workflows: `release.yml` now has a `test` job that must pass before `prepare-release` runs; `container.yml` runs unit tests before the binary build. Both use `--summary all --error-style verbose --multiline-errors`. Closes #76.
- Replaced `std.fs.cwd()` in `tests/http3_resumption_client.zig` with `compat.cwd()` — all filesystem access in the HTTP/3 resumption test now goes through the `zig_compat.zig` layer. Closes #75.
- `build.zig.zon` paths updated to include `tests`, `README.md`, and `LICENSE` — package contents are appropriate for Zig 0.16 package fetching. Closes #74.
- Zig 0.16 performance benchmarking: added `scripts/build-benchmarks.sh` to measure clean, incremental, and test build times and optionally save JSON records for tracking. Documented Zig 0.16 build characteristics (incremental compilation, cross-compilation, LTO), runtime performance targets, and known hot paths in `AGENTS.md`. Benchmarks confirmed no regressions — existing `benchmarks/run.sh` and `benchmarks/remote-run.sh` infrastructure covers regression tracking. Closes #73.
- Modern cryptography: adopted Zig 0.16 `std.crypto.aead.aes_gcm.Aes256Gcm` for secret storage. Added `encryptSecret`/`decryptSecret` in `secrets.zig` providing authenticated AES-256-GCM encryption (12-byte random nonce + ciphertext + 16-byte GCM tag). `loadOverrides` now decrypts `ENC2:<base64-blob>` values with AES-256-GCM; the legacy `ENC:<base64-xor>` format is still supported for backward compatibility. 4 new unit tests covering roundtrip, wrong-key rejection, nonce randomness, and base64 envelope. 451 tests total. Closes #72.
- Reader/Writer abstraction audit: eliminated heap allocations from `NetStream.Writer.print` and `TlsConnection.Writer.print` — both now format into a 4 KiB stack buffer instead of allocating from `page_allocator`. Added `TlsConnection.Writer.writeByte` for interface consistency. Added 3 unit tests in `response.zig` demonstrating that `Response.write()` and `Request.parse()` are transport-agnostic (work with any writer / `[]const u8` slice without live sockets). 447 tests total. Closes #70.
- Zig architecture and ownership audit: reviewed module sizes, allocator ownership, config lifecycle, and error-handling patterns. Confirmed no memory safety issues or concurrency races; all v0.2 hardening issues closed. Documented findings (module-size inventory, allocator ownership table, config lifecycle notes, errdefer coverage, outstanding structural debt) in `AGENTS.md`. 444 tests pass. Closes #60.
- Profiling workflow: added `scripts/profile.sh` with sub-commands for building profiling-optimised binaries (`ReleaseSafe`) and step-by-step CPU and memory profiling instructions for Linux (`perf`, flamegraph, Valgrind massif, heaptrack) and macOS (`sample`, Instruments Time Profiler, Allocations, Leaks). Documented known hot paths and a benchmark+profile workflow in `AGENTS.md`. No binary overhead — all profiling uses external OS tools. Closes #59.
- Event loop audit: active health probes moved from main event loop thread to a detached background thread (`activeHealthProbeThread`), eliminating blocking HTTP round-trips from the hot path. `GatewayState.health_probe_running` (atomic bool) prevents duplicate batches; probe thread holds a `ConfigLease` so hot-reload cannot free config during probing. Added `event_loop_iterations` and `health_probe_runs` Prometheus/JSON counters for event loop health observability. Documented event loop I/O model (level-triggered epoll/kqueue listener, thread-per-connection blocking workers, background probes) in `AGENTS.md`. Added 3 unit tests (444 total). Closes #58.
- Concurrency audit: inventoried all shared mutable state in `GatewayState` (12 mutex-protected domains). Confirmed no races: `lb_random_state` is always updated inside `Locked`-suffix helpers that require `upstream_mutex`; config pointer swaps use ref-counted `ReloadableConfigStore` so in-flight leases are never freed. Extracted PRNG step as public `lcrngNext` pure function. Added shared-state inventory table and reload-safety notes to `AGENTS.md`. Added 3 unit tests covering PRNG distinctness, determinism, and period sanity. 442 tests total. Closes #57.
- Transfer-Encoding / Content-Length conflict detection: requests containing both `Transfer-Encoding` and `Content-Length` now return `ConflictingHeaders` (400) per RFC 7230 §3.3.3, eliminating the request-smuggling vector. `Transfer-Encoding: chunked` requests are now decoded correctly via a new `decodeChunkedBody` helper; chunk extensions (`;name=value`) are stripped. Unsupported transfer codings are rejected. Added `ConflictingHeaders` and `InvalidChunkedBody` to `ParseError`. 5 unit tests covering TE+CL conflict, valid chunked decode, chunk extensions, malformed chunks, and body-size limit. 439 tests total. Closes #56.
- Sensitive header redaction: added `shouldRedactHeader` and `sanitizeHeaderValue` to `access_log.zig`. Default redaction list covers `authorization`, `cookie`, `set-cookie`, `x-api-key`, `proxy-authorization`, and `www-authenticate`. Override via `TARDIGRADE_REDACT_HEADERS` (comma-separated). Config field `log_redact_headers` threaded through `EdgeConfig` and both `access_log.init` call sites. 3 new unit tests covering default list, custom override, and value sanitization. 434 tests total. Closes #54.
- Request size limits: `too_many_headers` post-parse rejection now returns `431 Request Header Fields Too Large` instead of `400`; `HeadersTooLarge`, `HeaderTooLarge`, and `TooManyHeaders` parse errors from the request parser also return `431`; `BodyTooLarge` parse errors return `413`. Added `max_headers_total_size` field to `RequestLimits` (default 32 KB, configurable via `TARDIGRADE_MAX_HEADERS_TOTAL_SIZE`) with a `validateHeadersTotalSize` helper and a post-parse check in the request handler. Added 5 unit tests (431 total). Closes #53.
- Header injection defense: `parseHeaders` and `Headers.append` now validate names and values against RFC 7230 §3.2.6. Header names must be RFC token characters (no control chars, space, colon, or DEL); values must not contain CR, LF, NUL, or other control characters (HTAB and printable ASCII/obs-text are allowed). Returns `error.InvalidHeader` on violation. Added `isValidHeaderName` and `isValidHeaderValue` as public helpers. Added 5 unit tests covering injection attempts, control chars, and programmatic append paths. Closes #52.
- HTTP/3 0-RTT early-data safety: when `TARDIGRADE_HTTP3_ENABLE_0RTT` is enabled, streams arriving with `NGTCP2_STREAM_DATA_FLAG_0RTT` are tracked as early-data. Completed requests on those streams are checked for method safety; unsafe methods (POST, PUT, PATCH, DELETE, CONNECT) are rejected with `425 Too Early` instead of being forwarded to the handler. Safe methods (GET, HEAD, OPTIONS, TRACE) pass through normally. Added `isMethodSafe`, `markStreamEarlyData`, and `isStreamEarlyData` to `http3_session.zig`; added 3 unit tests. Documented HTTP/3 session resumption and 0-RTT operator caveats in `AGENTS.md`.
- Added `TARDIGRADE_UPSTREAM_RETRY_IDEMPOTENT_ONLY` (default `true`) — when enabled, only idempotent HTTP methods (GET, HEAD, PUT, DELETE, OPTIONS, TRACE) are retried on connection failure or 5xx; POST and PATCH are never retried. Added `TARDIGRADE_UPSTREAM_CONNECT_TIMEOUT_MS` (default 5 000 ms) as a separate connect-phase timeout applied to upstream sockets before the first send. `handleLocationProxyPass` (the general HTTP proxy path) now retries with the same attempt/budget logic as the JSON proxy path.
- Added 22 unit tests covering `range.zig` (open-ended range, clamping, reversed range, multi-range, `formatContentRange`), `etag.zig` (determinism, wildcard, list matching), and `static_file.zig` (206 partial content with exact body and `Content-Range`, suffix range, 416 for unsatisfiable range, 304 for matching `If-None-Match`, wildcard `If-None-Match`, non-matching `If-None-Match`, `If-Modified-Since` cache hit and miss, conditional-takes-precedence-over-range per RFC 9110 §13.1, and large-file 512 KB body integrity). Removed two orphaned test files that referenced non-existent APIs.
- Added `TARDIGRADE_SHUTDOWN_DRAIN_TIMEOUT_MS` config option (default 30 000 ms). On SIGTERM/SIGINT, tardigrade now waits up to this timeout for in-flight requests to finish before force-closing queued connections. Setting it to 0 reverts to immediate close behavior.
- TLS 1.0 and 1.1 are now explicitly rejected at config validation; only TLS 1.2 and 1.3 are accepted.
- Added `TARDIGRADE_HSTS_ENABLED`, `TARDIGRADE_HSTS_MAX_AGE`, `TARDIGRADE_HSTS_INCLUDE_SUBDOMAINS`, and `TARDIGRADE_HSTS_PRELOAD` config options. HSTS is emitted only on HTTPS responses and only when TLS is configured.
- Enabled `TCP_NODELAY` on accepted connections to remove keep-alive latency spikes.
- Added a remote benchmark driver and documented the dedicated performance-target workflow.
- Added a file-backed plain-HTTP static response path with unit and integration coverage for full-file and range handling.
- Added a configurable Prometheus metrics endpoint with optional auth gating and integration coverage for counter growth.
- Added `static-http2`, `static-http3`, and `proxy-http3` benchmark scenarios to `benchmarks/run.sh`. `static-http2` uses `h2load` (cleartext HTTP/2) or `k6` over TLS; `static-http3` and `proxy-http3` use `h2load --h3` and require TLS — both print a clear skip message when `h2load` lacks QUIC support or TLS is absent. Added `--h2-path` and `--h3-path` path overrides. The metadata block now records `h2_path` and `h3_path`. Updated `benchmarks/README.md` with a skip-condition table, tool capability notes, and example commands for HTTP/2 and HTTP/3 protocol runs.
- Improved config validation and added `warnRiskyConfig`: `validate()` now rejects mismatched TLS cert/key pairs, `tls_client_verify` without a CA path, `otel_sample_rate` outside 0–100, `compression_brotli_quality` outside 0–11, and `upstream_retry_attempts` of 0. A new `warnRiskyConfig` function logs operator warnings for insecure defaults such as disabled upstream TLS verification, disabled rate limiting, 0-RTT HTTP/3, ACME enabled with no domains, TLS without HSTS, and an ignored client CA path. Both `tardigrade validate` and `tardigrade run` now surface these warnings at startup and on reload. Added 5 unit tests covering the new validation helpers.
- Added unit tests covering `main.zig` core helpers: `parsePid`, `readPidFromFile`, `rotateLogFiles`, `parseCliCommand`, and `writeStarterConfig`; fixed `readPidFromFile` to use `allocRemaining` instead of `readAlloc` so it correctly reads pid files shorter than the buffer size.
- Added 14 unit tests covering `zig_compat.zig` compat functions (timestamp, random, stringify, fixedBufferStream, trimRight, fmtSliceHexLower, DirCompat file I/O), `http2_frame` writeSettings/writeSettingsAck/writeGoaway encoding, and `access_log` formatEntry JSON output including null upstream_status handling.

### Changed
- Modernized `build.zig` for Zig 0.16: removed boilerplate comments, extracted `configureSsl` helper to deduplicate OpenSSL/HTTP3 library setup across exe and test targets, removed unused `Io` import. Expanded `CONTRIBUTING.md` with a build-option table and common workflow examples.
- Added a Zig `0.16.0` compatibility module to the integration harness and refreshed live test process/socket helpers for the new stdlib process and I/O APIs.
- Replaced deprecated `std.fs.path.*` module access with `std.Io.Dir.path.*`; updated deprecated `std.Io.File.CreateFlags`/`OpenFlags` parameter types to `std.Io.Dir.CreateFileOptions`/`OpenFileOptions` across main.zig and filesystem helpers.
- Replaced deprecated `std.mem.indexOf*` and `std.mem.lastIndexOf*` family with the Zig 0.16 `find*` equivalents across 33 source files (256 call sites).
- Replaced deprecated `std.ArrayListUnmanaged` with `std.ArrayList` in config file parser; threaded explicit allocator through `http2_frame.writeSettings` and `writePushPromise` to remove hardcoded `page_allocator` usage.
- Simplified the root docs into a smaller public-facing set: `README.md`, `AGENTS.md`, `CONTRIBUTING.md`, and the example deployment bundle.
- Updated the benchmark runner to support explicit host and route overrides for named-vhost and proxied-route testing.
- Pinned the repository and CI workflows to Zig `0.16.0` as the first step of the Zig 0.16 migration.
- Completed the Zig 0.16.0 upgrade: migrated all `std.http.Client` call sites from `open()`/`send()`/`wait()` to `request()`/`sendBodyComplete()`/`receiveHead()`, replaced `std.json.stringify` with `std.json.Stringify.valueAlloc`, resolved all `ArrayList`/`Managed` type mismatches across `fastcgi`, `scgi`, `uwsgi`, and `http3_session`, replaced `accept4` with `accept`+`fcntl` for macOS compatibility, and fixed `UnixAddress.init` error propagation. All 357 tests pass on Zig 0.16.0.

### Fixed
- Plain HTTP `proxy_pass` routes now reuse the shared upstream `std.http.Client` path instead of opening a one-off `Connection: close` socket for every proxied request, while preserving hop-by-hop header stripping semantics for upstream requests.
- Shared-client proxy requests now suppress Zig's default `User-Agent` header so upstreams receive the caller's forwarded `User-Agent` without a duplicate runtime-injected value.
- Access logging now reuses in-memory formatting buffers and writes directly to stderr on the unbuffered path, reducing per-request allocator churn on hot routes.
- Runtime JSON logs now use a fixed-buffer fast path with direct stderr writes for typical log lines, keeping long-message fallback behavior while reducing writer overhead.
- Benchmark runner `wrk` percentile parsing now stops at the first matching percentile line, avoiding malformed saved JSON on noisy output.
- Generic `proxy_pass` responses now keep upstream header metadata in a short-lived arena, reducing small per-request GPA allocations on proxied requests.
- Generic proxy request helpers now borrow existing `X-Forwarded-For` and upstream URL values when no rewrite is needed, avoiding no-op per-request allocations on the common path.
- The main HTTP/1 proxy route now uses a request-scoped temp arena for sticky-affinity and target-resolution scratch data, reducing short-lived allocator churn without changing upstream response ownership.
- Proxy request header assembly now uses stack-fallback buffers before spilling to the GPA, keeping ordinary header sets off the heap on the common path.
- Proxy response heads are now serialized into a stack buffer, and small buffered proxy responses now emit headers plus body in a single write when they fit, reducing small-write syscall overhead on the common HTTP/1 proxy path.
- The bundled benchmark upstream fixture now speaks explicit HTTP/1.1 keep-alive, and benchmark docs now require that fixture instead of `python -m http.server` for canonical proxy baselines.
- CI now installs OpenSSL development headers explicitly and enforces formatting consistently.
- Unix-socket upstream probing/proxying no longer depends on removed `std.http.Client.connectUnix()` behavior under Zig `0.16.0`; Unix-socket compatibility paths now fall back to raw request/response handling where needed.
- Proxy requests now strip RFC hop-by-hop headers, including headers named by the incoming `Connection` field, before forwarding to upstreams.
- Static file serving now rejects percent-encoded traversal, separator-variant traversal, and symlink escapes outside the configured root.
- Rate limiting now resolves authenticated identity before middleware enforcement so JWT, bearer, and session traffic do not share an IP-only bucket.
- Hot reload now retires superseded configs after in-flight requests complete so repeated reloads do not accumulate stale config allocations.
- Request IDs now accept `X-Request-ID` input, echo both request-id headers on responses, propagate upstream, and enrich JSON access logs with upstream address, upstream status, and response byte counts.

## [0.2.0] - 2026-04-24

### Added
- Added per-location auth controls in config files and env-driven location blocks.
- Added identity-aware rate limiting, sticky upstream affinity, transcript browsing, and DNS-based upstream discovery.
- Added a benchmark harness, native package scaffolding, Kubernetes packaging, release checksum verification, trace-context propagation, reload-status reporting, and a public security policy.

### Changed
- Improved reload-status tracking and clarified which operational endpoints are built in versus operator-configured.

### Fixed
- Stripped inbound `X-Tardigrade-*` headers before proxying so clients cannot forge asserted identity headers.
- Corrected routing and auth behavior on prefixed API mounts and fixed root-doc endpoint descriptions.

## [0.1.3] - 2026-03-15

### Added
- Added HS256 JWT auth support with asserted identity headers for upstream services.
- Added automated release tagging, published multi-platform release assets, and embedded release versions in the binary.
- Expanded the example deployment bundle with clearer edge-contract documentation.
- Reworked the integration harness around generic server boots and example-driven fixtures.
- Refreshed the public documentation set and isolated integration-specific guidance under `examples/`.
- Added persisted approval workflows, escalation hooks, mux replay support, overflow handling, and channel-cap controls.
- Added the first full live integration suite covering proxying, TLS, auth, reloads, shutdown, and concurrency behavior.
- Added active upstream health checks and the first opt-in HTTP/3 runtime path with live QUIC test coverage.
- Added FastCGI, SCGI, uWSGI, and mail-relay bridge support, plus rewrite, `return`, and `location` routing foundations.
- Added authenticated WebSocket and SSE streaming support.
- Added Brotli and gzip response compression improvements.
- Added nginx-style config parsing, hot reload, secret management, and device/session policy controls.
- Added async command lifecycle handling, multiplexed streams, approval workflows, richer access logging, and admin observability endpoints.

### Changed
- Stopped tracking repo-local deployment notes and local-only runtime files in the public tree.

### Fixed
- Fixed prefixed API auth and routing behavior, including correct `401` versus `403` handling.
- Fixed config-driven proxy routing precedence, upstream redirect transparency, and mounted-path proxy behavior.
- Fixed QUIC/TLS bootstrap issues, backend protocol parsing, and several integration-harness stability problems.

## [0.1.2] - 2026-03-07

### Added
- Added proxy caching with purge, stale serving, and configurable cache keys.
- Added JWT validation, auth subrequests, geo blocking, and response-header controls.
- Added expanded TLS features including SNI, mTLS, OCSP stapling, session resumption, and dynamic reload checks.
- Added HTTP/2 foundations, richer upstream load-balancing modes, active/passive health tracking, PROXY protocol support, trusted-upstream signing, and Unix-socket upstreams.
- Added keep-alive request reuse, request pipelining support, and graceful connection draining.
- Added worker-queue load balancing, work stealing, reusable connection state, and tighter memory controls.
- Added upstream retries, timeout budgets, overload shedding, operational metrics, and multiple load-balancing strategies.

## [0.1.1] - 2026-03-01

### Fixed
- Fixed keep-alive timeout handling across macOS and Linux.

### Changed
- Standardized `Date`, `Server`, and `Allow` response headers.
- Updated the reported server version string.

### Added
- Added a modular HTTP/1.1 parser with HEAD support, MIME detection, robust error handling, and path-traversal protection.
- Initial HTTP server with static file serving and basic GET request handling.
- Added reusable HTTP response-builder and status-code modules.
- Added directory index resolution and trailing-slash redirects for directory requests.
- Added custom error pages for common client and server error responses.
- Added `Last-Modified`, `ETag`, conditional requests, and directory autoindex support for static files.
- Added `Accept-Encoding` negotiation groundwork for static responses.
- Introduced the authenticated edge gateway MVP with config loading, bearer auth, correlation IDs, request validation, and upstream proxying.
- Added token-bucket rate limiting, security headers, request-context propagation, API version routing, and idempotency-key replay support.
- Added session creation, listing, revocation, expiry, and session-token auth support.
- Added structured command routing, command-specific proxying, and command audit logging.
- Added HTTP Basic Auth support, structured JSON logging, browser cache-control helpers, and request-size/header validation.
- Added CIDR-based IP allow and deny rules.
- Added gzip response compression, JSON metrics output, and graceful shutdown signal handling.
- Added an upstream circuit breaker, Prometheus metrics output, and structured JSON access logs.
- Added the cross-platform async event-loop foundation with non-blocking accept handling and timer ticks.
- Added a fixed-size worker thread pool with bounded queue backpressure.
- Added standard forwarded upstream headers and upstream `Host` rewriting for proxy requests.
- Added graceful worker draining so queued and in-flight work completes during shutdown.
- Added streamed upstream response forwarding for successful proxy responses.
- Added per-IP active connection limiting for inbound client traffic.
- Added shared upstream HTTP client pooling so proxied requests can reuse backend connections.
- Added the initial `proxy_pass` routing model for chat and command upstreams.
- Added native HTTPS/TLS termination backed by OpenSSL.
- Added configurable socket timeouts for request headers and upstream send/receive operations.
- Added configurable keep-alive connection reuse and max-requests-per-connection limits.
- Switched request processing to a request-scoped arena allocator to reduce per-request allocation overhead.
