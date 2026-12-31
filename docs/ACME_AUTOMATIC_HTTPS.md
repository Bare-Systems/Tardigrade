# Native automatic HTTPS (ACME) — architecture and implementation contract (#831)

Started as phase **A1** of epic #759 (under #773), this document now records
the native ACME design, implementation boundaries, and release evidence.

> **Status: experimental, not shipped.** A general-profile build compiled
> with `-Dacme-experimental` drives native account creation, issuance,
> activation, persistence, renewal, multi-SNI, and HTTP-01/TLS-ALPN-01.
> Default release artifacts and the appliance profile reject
> `TARDIGRADE_TLS_ACME_ENABLED=true` at config validation. The A7 gate retains
> independent Pebble evidence and keeps the public maturity at
> `experimental`; it does not promote this feature to stable.

Contents: [1 History](#1-history-and-reuse-rule) ·
[2 Audit](#2-audit-of-current-code) ·
[3 Requirement map](#3-requirement-map-759) ·
[4 Operator config](#4-operator-configuration) ·
[5 State machine](#5-issuance-and-renewal-state-machine) ·
[6 Trust boundary](#6-secret-and-trust-boundary) ·
[7 Credential generations](#7-credential-generation-integration) ·
[8 Challenge routing](#8-challenge-routing-and-redirects) ·
[9 Limits and observability](#9-resource-limits-persistence-and-observability) ·
[10 Work split A2–A7](#10-work-split-a2a7) ·
[11 Test plan](#11-test-plan) ·
[12 Open questions](#12-open-questions)

## 1. History and reuse rule

PR #18 (merge `006d490c`, 2026-03-28, issue #16) shipped an OpenSSL-backed
ACME client: ES256 JWS, HTTP-01, CSR generation, atomic cert writes, and a
renewal trigger in the TLS maintenance loop. PR #654 / #649 (merge
`5e8877c2`, 2026-08-24) deleted it with the OpenSSL production backend. The
pure-Zig `ChallengeStore` survived.

Rule: **port the behavior, not the ownership.** The #18 code is a reference
for protocol semantics only. The table below records what to keep and what
the old design got wrong for the native stack.

| #18 behavior | Verdict | Native replacement |
| --- | --- | --- |
| Directory → `newNonce` → `newAccount` → `newOrder` → authz → challenge → finalize → download flow | **Keep** the sequence | State machine, §5 |
| ES256 JWS with `jwk` (new account) then `kid` (everything else) | **Keep** | `SoftwareEcdsaP256SigningKey` (`src/crypto/pure_zig.zig`) |
| Fresh nonce fetch before nearly every request; single JWS context mutated in place | **Replace** — nonce is per-request state with a `badNonce` retry, not a hand-threaded variable | §5.3 |
| `std.time.sleep(2s)` fixed polling inside one blocking `runOnce` | **Replace** — bounded, jittered, `Retry-After`-aware, cancellable | §5.4 |
| `std.http.Client` for CA traffic | **Replace** — outbound HTTPS goes through the native client transport | §2, gap G1 |
| `EC_KEY`/`X509_REQ` for keys and CSR | **Replace** — no OpenSSL types; pure-Zig key owner plus a DER CSR writer | gap G3, G4 |
| Cert/key written to `cert_dir`, then loaded into `TlsTerminator` (`SSL_CTX` swap) | **Replace** — validated bytes publish a new credential **generation**; files are durability only | §7 |
| Renewal trigger inside the TLS maintenance loop that also owned OCSP refresh | **Replace** — dedicated renewal worker with its own lifecycle | §5.5 |
| Operator config: directory URL, domains, email, account key path, cert dir, renew window | **Keep** the lineage, tighten validation | §4 |
| Challenge store shared with the gateway | **Keep**, add bounds and host scoping | §8, gap G5 |

## 2. Audit of current code

This is the original A1 audit, preserved as a historical snapshot of the
pre-A2 tree. Later phases replace its missing/stub entries; the current
implementation/evidence map is in §10.5–§10.6 and the A7 release gate below.

| Area | Location | Class | Notes |
| --- | --- | --- | --- |
| ACME client surface | `src/http/acme_client.zig` | **Stub** | `AcmeOptions`, `AcmeError`, `daysUntilExpiry` (returns `null`), `runOnce` (returns `error.AcmeProtocolError`). Imported by `src/http.zig`. The option shape is a starting point, not a contract; §10 replaces it. |
| HTTP-01 token store | `src/http/acme_challenge_store.zig` | **Reusable, needs bounds** | Mutex-guarded `StringHashMap`; `put/getCopy/remove`. No entry cap, no TTL, no host scoping, no value-length cap (G5). |
| Challenge route | `src/edge_gateway.zig` (`/.well-known/acme-challenge/`, after TRACE rejection) | **Reusable, needs precedence rules** | Serves `application/octet-stream`, returns TOO_EARLY for replay-exposed early data, records access log/metrics. Falls through to normal routing on a miss. Store is only constructed when `tls_acme_enabled and domains.len > 0` (`src/edge_gateway.zig:118`). |
| Config fields | `src/edge_config.zig` (`tls_acme_*`) | **Reusable** | `TARDIGRADE_TLS_ACME_{ENABLED,CERT_DIR,DIRECTORY_URL,DOMAINS,EMAIL,ACCOUNT_KEY_PATH,RENEW_DAYS_BEFORE_EXPIRY}`. No staging flag, no CA-trust field, no per-host constraints, no state-dir semantics beyond `validateOptionalDir`. |
| Validation gate | `validateNativeTlsBuildConfig` | **Reusable** | Rejects ACME *before* the TLS-files early return so ACME cannot become silently inert. Must keep that ordering (§4.5). |
| Downstream identity loading | `src/tls/identity_loader.zig`, `NativeCredentialStore` in `src/http/native_tls_connection.zig` | **Reusable** | File-path based: `prepareReloadFromFiles(default cert/key, sni specs)` → `commitPreparedReload`. Builds one `Snapshot` from a fixed bundle set. No bundle-from-bytes entry point (G2). |
| Generation provider | `sni_provider.ReloadableProvider` / `Snapshot` (`src/tls/sni_provider.zig`) | **Reusable — authoritative** | Immutable snapshots, monotonically increasing `generation`, atomic `install`, refcounted handles so in-flight handshakes keep their snapshot, `StaleSnapshotGeneration` rejection. Limits: 64 bundles, 16 patterns/bundle, 253-byte host patterns. |
| SNI selection policy | `UnknownSniPolicy.use_default_when_identity_matches` | **Reusable** | Exact and wildcard patterns win; default identity serves an unmapped SNI only if its SAN covers it (RFC 9525, `pki.identity`). |
| H1/H2/H3 sharing | `src/edge_gateway.zig` | **Reusable** | One `NativeCredentialStore` provider is handed to both `native_tls_provider` (TCP; H1 and H2 via ALPN) and `h3_credential_provider` (QUIC). One publish serves all three. |
| Hot reload | `src/gateway_shutdown.zig` (`prepareReloadFromFiles` → commit) | **Reusable pattern** | Prepare-then-publish; a failed prepare rejects the reload and leaves the serving generation. TLS topology (enable/disable) is startup-fixed and rejected on reload. |
| Appliance credentials | `src/tls/appliance_credentials.zig` | **Reusable pattern, not extended** | Strict single Ed25519 identity published through the same `ReloadableProvider`. Appliance ACME stays fail-closed (§4.6). |
| Outbound TLS client | `src/http/upstream_tls.zig` (`UpstreamTlsConn`) | **Reusable transport, missing HTTP layer** | Full verification via `webpki_verifier`; `ca_bundle_path` empty → system bundle candidates → `NoSystemTrustAnchors`. It is a raw connection owned by the proxy path. No bounded HTTP/1.1 request/response client with JSON bodies (G1; trust anchors loaded per connection, G10). |
| X.509 parsing, validity, SAN, SPKI | `src/pki/x509.zig`, `time.zig`, `identity.zig` | **Reusable** | Gives expiry (`Validity`), SAN match (`verifyHost`), SPKI for key/cert binding. |
| P-256 ECDSA signing, SHA-256, OS entropy | `src/crypto/pure_zig.zig`, `std.crypto` | **Reusable** | `SoftwareEcdsaP256SigningKey.fromSeed/fromScalarBytes`, SHA-256 for the JWK thumbprint (key authorization is plain concatenation, no further hash). |
| Key generation for a persistent P-256 key | — | **Missing** | Only ephemeral key-share generation exists (G3). |
| DER encoder / CSR writer | `src/pki/der.zig` is a parser | **Missing** | G4. |
| PKCS#8/SEC1 PEM writer, atomic secret-file writer | — | **Missing** | G6. |
| JSON, base64url, JWS framing | `std.json`, `std.base64.url_safe_no_pad` | **Reusable** | Must be bounded (§9). |
| Renewal scheduling, background worker | — | **Missing** | G7. |
| HTTP→HTTPS redirect | — | **Missing** | Only generic `internal_redirect_rules` exist. G8. |
| Second (plaintext) listener | — | **Missing** | Single top-level `listen_host/listen_port`; TLS startup-fixed. G9. |

### Gaps

| ID | Gap | Owner |
| --- | --- | --- |
| G1 | Bounded HTTPS request/response client for CA traffic (HEAD, POST, GET; status, `Replay-Nonce`, `Location`, `Retry-After`, `Link`; capped bodies; deadlines) built on `UpstreamTlsConn` (#832) | A2 |
| G2 | Publish a bundle set from in-memory DER chains and signer owners (not paths) into the live provider, preserving unrelated bundles | A4 |
| G3 | Persistent P-256 key generation (account and leaf) from OS entropy with scalar validation, wiped buffers, `crypto.secrets` ownership | A2 |
| G4 | DER writer sufficient for a PKCS#10 CSR (subject, SAN extension request, ECDSA-SHA256 signature) | A3 |
| G5 | Challenge store bounds: entry cap, value cap, TTL, host binding | A3 |
| G6 | PKCS#8 PEM writer and atomic `0600` file writer (temp → fsync → rename → fsync dir) | A2 |
| G7 | Renewal worker: scheduler, jitter, backoff, cancellation | A5 |
| G8 | Optional HTTP→HTTPS redirect (served by the G9 listener) | A4 |
| G9 | Dedicated bounded challenge-only HTTP-01 listener: config, bind-before-drop, lifecycle, limits (§8.0) | A3 |
| G10 | Preloaded refcounted CA trust-anchor snapshot and a `UpstreamTlsOptions` field to use it, so CA connections touch no filesystem post-drop (§9.3) | A2 |
| G11 | Automatic-HTTPS TLS topology: `automatic_https` itself makes the main listener TLS from process start (§7.4.1) | A4 |

## 3. Requirement map (#759)

#759's requirements, mapped to current code and the phase that closes them.

| Requirement | Existing | Closed by |
| --- | --- | --- |
| Opt-in, managed hostnames, directory URL incl. staging | config fields exist; gate rejects them | §4, A2 |
| Account creation and persistence | none | A2 |
| Order, HTTP-01, finalize, download | challenge store and route only | A3 |
| Certificate/key/domain verification before activation | `pki.x509`, `pki.identity`, appliance key-binding precedent | A4 |
| Atomic activation with uninterrupted connections | `ReloadableProvider` | A4 (G2) |
| Renewal with backoff and restart recovery | none | A5 |
| TLS-ALPN-01 and multi-SNI | Native RFC 8737 `acme-tls/1` challenge certs, ClientHello selector, per-group order wiring, and Pebble `a6` harness (experimental behind `-Dacme-experimental`, TCP TLS only) | A6 (#836 / #940) |
| No foreign TLS/crypto in production | `docs/TLS_DEPENDENCY_POLICY.md` mechanical gate | all; A7 re-verifies |
| Deterministic CI without a real CA | none | §11, A7 |
| Observability without secret leakage | metrics/log infrastructure | §9, A2–A5 |
| Appliance profile stays fail-closed | validation gate | §4.6 |

### Dependency graph

```mermaid
flowchart TD
  A1[A1 design contract - this doc] --> A2[A2 accounts, JWS, HTTPS transport, state]
  A1 --> A3[A3 orders, CSR, HTTP-01 listener]
  A2 --> A3
  A3 --> A4[A4 verify, persist, activate, redirect]
  A4 --> A5[A5 renewal scheduler and restart recovery]
  A4 --> A6[A6 TLS-ALPN-01 and multi-SNI]
  A5 --> A7[A7 interop and release gating]
  A6 --> A7
  subgraph reused[Reused as is]
    P1[pki.x509 / pki.identity]
    P2[sni_provider.ReloadableProvider]
    P3[crypto.pure_zig P-256 + SHA-256]
    P4[upstream_tls transport]
    P5[ChallengeStore + gateway route]
  end
  A2 -.-> P3
  A2 -.-> P4
  A3 -.-> P5
  A4 -.-> P1
  A4 -.-> P2
```

## 4. Operator configuration

### 4.1 Grammar

All settings keep the `TARDIGRADE_TLS_ACME_*` lineage. The opt-in gets a
clearer name and the old one remains an alias, so existing documentation and
muscle memory keep working.

| Env | Directive | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| `TARDIGRADE_TLS_AUTOMATIC_HTTPS` (alias `TARDIGRADE_TLS_ACME_ENABLED`) | `automatic_https` | bool | `false` | Master opt-in. Everything below is inert and rejected-if-set-without-it. |
| `TARDIGRADE_TLS_ACME_DOMAINS` | `acme_domains` | CSV | `[]` | Managed hostnames. Required non-empty when enabled. |
| `TARDIGRADE_TLS_ACME_DIRECTORY_URL` | `acme_directory_url` | URL | Let's Encrypt **production** | `https://` only (§4.3). Staging and test CAs are ordinary URLs. |
| `TARDIGRADE_TLS_ACME_AGREE_TOS` | `acme_agree_tos` | bool | `false` | Operator accepts the CA's terms of service. Required `true` when enabled (§12 Q1). |
| `TARDIGRADE_TLS_ACME_EMAIL` | `acme_email` | email | `""` | Account contact. Optional; sent as `mailto:`. |
| `TARDIGRADE_TLS_ACME_STATE_DIR` | `acme_state_dir` | path | required | Durable state root (§4.4). Replaces `..._CERT_DIR`, which remains an alias. |
| `TARDIGRADE_TLS_ACME_ACCOUNT_KEY_PATH` | `acme_account_key_path` | path | `<state_dir>/account.key` | Override only for operators who pre-provision a key. |
| `TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH` | `acme_ca_bundle_path` | path | `""` | Trust anchors used to verify the **ACME directory server**. Empty uses the system bundle. Required for private/test CAs. Loaded before privilege drop (§9.3). Never affects downstream client verification. |
| `TARDIGRADE_TLS_ACME_RENEW_DAYS_BEFORE_EXPIRY` | `acme_renew_days_before_expiry` | u32 | `30` | Renewal window; `1..=60`, and must be less than the certificate lifetime (§5.5). |
| `TARDIGRADE_TLS_ACME_CHALLENGES` | `acme_challenges` | enum CSV | `http-01` | `http-01`, `tls-alpn-01`, or both comma-separated in preference order (`http-01,tls-alpn-01`, `tls-alpn-01,http-01`). Experimental (`-Dacme-experimental`, general profile only); `tls-alpn-01` is native TCP TLS only, never UDP/H3. No fallback to unconfigured challenge types. |
| `TARDIGRADE_TLS_ACME_EAB_KID` / `_EAB_HMAC_KEY_PATH` | `acme_eab_*` | | unset | External account binding. **Out of scope for A2–A7**; reserved so the grammar does not change later. Set → config error until implemented. |
| `TARDIGRADE_TLS_ACME_HTTP01_LISTEN` | `acme_http01_listen` | `host:port` | `0.0.0.0:80` | Dedicated challenge listener (§8.0). Required (and cannot overlap the main listener) when `http-01` or `https_redirect` is enabled; not bound in `tls-alpn-01`-only mode with redirect off. Startup-fixed. |
| `TARDIGRADE_TLS_HTTPS_REDIRECT` | `https_redirect` | bool | `false` | Optional HTTP→HTTPS redirect (§8.3). Only valid with `automatic_https`. |

The default directory URL is production on purpose: it matches the existing
documented default. Safety comes from opt-in plus the validation below, not
from a surprising default.

### 4.2 Hostname rules

A managed hostname must be a DNS name, already lowercase (uppercase is rejected, not normalized), no trailing dot, 1–253
bytes, labels 1–63 bytes, validated by `tls/dns_name.zig` (the validator the
SNI provider already uses). Additionally:

- **No IP literals.** No `localhost`, `.local`, `.internal`, `.test`,
  `.invalid` names against a public CA; those are accepted only when the
  directory URL is non-default **and** `acme_ca_bundle_path` is set (a test
  CA).
- **No wildcards.** Wildcards require DNS-01, which is out of scope.
  `*.example.com` is a config error with a message that says why.
- At most **100** managed hostnames (CA SAN limit), and a hard cap of 64
  bundles matches `sni_provider.max_bundles`.
- Duplicates (after lowercasing) are a config error, not silently merged.

Per-host constraints: each managed hostname is covered by exactly one
**order group**. By default all hostnames share one certificate (one SAN
list). `acme_domains` may use `;` to separate groups, e.g.
`a.example.com,www.a.example.com;b.example.com`, which issues one
certificate per group. A group is the unit of order, renewal, and failure
isolation: one failing group never blocks another.

### 4.3 Directory URL

Must be `https://`, a host, no userinfo, no fragment, ≤ 2048 bytes. Plain
`http://` is rejected even for local test CAs; the deterministic local CA
(§11) serves HTTPS with its own trust anchor passed via
`acme_ca_bundle_path`.

### 4.4 State directory

```
<state_dir>/                 mode 0700, owned by the runtime user
  .lock                      advisory flock, one process per state dir
  account.key                0600, PKCS#8 PEM, P-256
  account.json               0600, {version: 2, directory, kid, key_thumbprint, created_at, contact_hash}
  groups/<group-id>/
    current                  0600, atomically replaced; one line: <gen-id>\n
    generations/<gen-id>/    immutable once `current` names it
      leaf.key               0600, PKCS#8 PEM, P-256
      chain.pem              0644-or-stricter, leaf-first
      meta.json              0600, {not_before, not_after, names, issued_at, last_attempt_at}
    pending/                 in-flight order only; removed on completion
```

`gen-id` is `<unix-seconds>-<8 random hex bytes>`: unique, sortable, and
unrelated to `Snapshot.generation` (the in-memory provider counter, which
restarts at 1 and is not persisted). `current` is the **only** commit
point: a generation directory is invisible to readers until `current`
names it, so key and chain can never be mixed across issuances.

`group-id` is a lowercase hex SHA-256 of the sorted name list truncated to 16
bytes, so renaming the config does not collide with other groups.
`account.json` records the directory URL; a state dir reused with a
different directory URL is a startup error, so a staging account can never
be mistaken for a production one.

Startup checks (fail closed, deterministic message, no secrets in it):
directory exists or is creatable with `0700`; not a symlink; owned by the
effective uid; mode has no group/other write; key files have no group/other
permission bits. Existing keys are never rewritten or loosened.

### 4.5 Validation order

1. `automatic_https` false → every `acme_*` and `https_redirect` setting set
   to a non-default is a config error (no silent inertness).
2. Enabled → run **before** the `hasTlsFiles` early return, as today, so ACME
   without a configured cert is meaningful rather than skipped.
3. Hostname, directory URL, state directory, trust path and numeric ranges
   per §4.1–4.4.
4. Profile gate (§4.6).
5. Interaction rules (§4.7).

The general profile accepts this configuration only with the build-time
`acme_experimental` option; it remains off in release artifacts. The appliance
profile and every build without that option fail with
`UnsupportedNativeTlsConfiguration`. A7 retains independent local-CA evidence
and documents the experimental boundary; it does not change the release gate.

### 4.6 Profile behavior

| Profile | Behavior |
| --- | --- |
| `general` | Experimental when compiled with `-Dacme-experimental`; default release artifacts reject it. |
| `appliance` | **Unsupported, fail closed**, unchanged. The appliance contract is exactly one operator-provisioned Ed25519 identity with a required `TARDIGRADE_TLS_SERVER_NAME` (`docs/BARE_APPLIANCE_TLS.md`); ACME issues ECDSA P-256 leaves and manages a dynamic bundle set. Supporting it would be a separate product decision with its own issue, not an extension of this track. The existing `tls_acme_enabled` rejection and its test stay. |

### 4.7 Manual certificate interaction

Manual and managed identities coexist deterministically:

- A hostname present in both `TARDIGRADE_TLS_SNI_CERTS` (or a server-block
  cert) **and** `acme_domains` is a config error. Silent precedence would
  hide an expired manual cert or a stale managed one.
- The default identity (`TARDIGRADE_TLS_CERT_PATH`/`KEY_PATH`) remains
  operator-owned. ACME never replaces or modifies it. Managed hostnames
  are added as named bundles beside it; an unmapped SNI keeps today's
  `use_default_when_identity_matches` behavior.
- ACME-only mode (no cert/key configured) is allowed: the main listener starts as TLS (§7.4.1, G11),
  the provider has no usable bundle for managed names until first issuance,
  and handshakes for them fail closed with a TLS alert, not plaintext (§7.4).
- Manual files are never read from or written to the state directory.

## 5. Issuance and renewal state machine

One state machine per order group, driven by a single renewal worker
(§5.5). All network and file I/O happens on that worker, never on request
paths or the handshake path.

```mermaid
stateDiagram-v2
  [*] --> Idle: startup, state loaded
  Idle --> CheckDue: timer / config change / SIGHUP
  CheckDue --> Idle: valid and outside window
  CheckDue --> EnsureAccount: no cert, or inside renew window
  EnsureAccount --> NewOrder: account kid known
  EnsureAccount --> Backoff: network / CA error
  NewOrder --> Authorize: order pending
  NewOrder --> Backoff: rejected / rate limited / badNonce exhausted
  Authorize --> Validating: challenge published, client signalled ready
  Authorize --> Backoff: authz invalid / timeout
  Validating --> Finalize: all authz valid
  Validating --> Backoff: invalid / timeout
  Finalize --> Download: order valid
  Finalize --> Backoff: order invalid / timeout
  Download --> Verify: chain bytes received
  Verify --> Persist: all checks pass
  Verify --> Backoff: mismatch (never activated)
  Persist --> Activate: durable on disk
  Activate --> Idle: generation published, challenges cleaned
  Backoff --> CheckDue: delay elapsed
  Backoff --> Idle: attempts exhausted for this window
  Idle --> [*]: shutdown (any state cancels cleanly)
```

### 5.1 Steps

1. **EnsureAccount.** Load `account.key`/`account.json`. Absent → generate a
   P-256 key (§6), `newAccount` with `termsOfServiceAgreed: true` only if
   `acme_agree_tos` was set (see §12 Q1), store `kid` from `Location`. A
   lost `account.json` with a present key is recovered with
   `onlyReturnExisting: true`. Directory mismatch is fatal (§4.4).
2. **NewOrder.** One order per group listing every name as a `dns`
   identifier. Persist the order URL in `pending/` so restart resumes
   rather than burning rate limit.
3. **Authorize.** For each authorization, pick the configured challenge
   type, compute `key_authorization = token || "." || thumbprint`, where
   `thumbprint = base64url(SHA-256(canonical_jwk))` (RFC 7638; hashed
   **once**),
   publish it to the challenge store (host-bound, TTL), then POST `{}` to the
   challenge URL.
4. **Validating.** POST-as-GET the authorization until `valid`, `invalid`, or
   the per-authz deadline. Remove the token from the store after each
   authorization leaves `pending`, success or failure.
5. **Finalize.** Generate a **fresh leaf key per issuance** (no key reuse
   across renewals), build the CSR, POST to `finalize`, poll the order to
   `valid`.
6. **Download.** GET the certificate URL with POST-as-GET, `Accept:
   application/pem-certificate-chain`, response capped (§9).
7. **Verify** (§6.4). **Persist** the new key and chain with atomic
   replacement. **Activate** (§7). Only after activation succeeds is the
   previous generation's material eligible for deletion.

### 5.2 Failure classes

| Class | Examples | Action |
| --- | --- | --- |
| Transient | connect/read timeout, 5xx, `badNonce`, 429 | Retry same step with backoff (§5.4). |
| Rate limited | `urn:ietf:params:acme:error:rateLimited`, `Retry-After` | Honor `Retry-After` up to the cap; do not retry earlier; metric increments. |
| Permanent for this attempt | `unauthorized`, `rejectedIdentifier`, authz `invalid`, order `invalid` | Abort attempt, drop pending order, backoff to the next attempt. Never loop a rejected identifier faster than the failure-floor interval. |
| Fatal configuration | directory mismatch, account key unusable, state dir unsafe | Stop the worker for the process lifetime, loud log, `acme_state` metric = `failed`. Serving continues on existing credentials. |
| Local verification failure | §6.4 mismatch | Treated as permanent for this attempt **and** raised to error severity; it indicates a CA or local bug. |

### 5.3 Nonces and JWS

A nonce is consumed per signed request. The client keeps at most one cached
nonce from the last response's `Replay-Nonce`; on absence or `badNonce` it
fetches `newNonce` and retries that single request **once**. Requests are
serialized, so no nonce pool is needed. The JWS protected header carries
`url`, `nonce`, and exactly one of `jwk` (newAccount, revoke-with-cert-key)
or `kid`. Only `ES256` is produced; any other algorithm in a CA-supplied
structure is ignored, never acted on.

### 5.4 Retry and backoff

- Per-step: up to 3 attempts, exponential 2 s → 8 s with ±25 % jitter.
- Poll interval: `Retry-After` if present (clamped to 1–30 s), else 2 s →
  10 s; per-authorization deadline default 120 s, per-order 300 s.
- Per-attempt failure: delay doubles from 5 min up to a 6 h ceiling, ±10 %
  jitter, reset on success. A **failure floor** of 5 min applies across
  restarts (persisted `last_attempt_at` in `meta.json`) so a crash loop
  cannot hammer the CA.
- A failed attempt never reduces the validity of what is being served.

### 5.5 Renewal, cancellation and restart

- **Due** means `now >= not_after - renew_days` **or** no certificate **or**
  the name set changed. `renew_days` must be strictly less than the
  observed certificate lifetime; if it is not (short-lived certificates),
  the effective window is one third of the lifetime and a warning is logged
  once.
- Wake-ups: startup, every 12 h ± jitter, config reload, and after backoff.
  A jittered start offset (0–10 min) avoids fleet thundering herds.
- **Cancellation.** Shutdown and reload set a cancel flag checked between
  every network call and every poll sleep; the worker waits on an
  interruptible condition, not an uninterruptible sleep. A cancelled
  attempt leaves `pending/` for resumption and publishes nothing.
- **Restart.** On start, load `meta.json` and `chain.pem`; if valid and
  verified (§6.4), publish the generation immediately — before any network
  access — so a restart during a CA outage still serves HTTPS. A `pending/`
  order younger than its expiry is resumed; older is discarded.
- **Reload.** Changing managed names or directory URL cancels in-flight work
  and re-evaluates `CheckDue`. Changing the state dir is a restart-required
  change (startup-owned, consistent with how TLS topology is treated).

## 6. Secret and trust boundary

### 6.1 Secret inventory

| Secret / sensitive input | Where it lives | Rules |
| --- | --- | --- |
| Account private key | `account.key`; in memory in a `crypto.secrets` owner | Created `0600` via exclusive-create; never regenerated if present; wiped on deinit. |
| Leaf private key | `leaf.key`; in memory only until handed to the signer owner | Fresh per issuance; the signer owner **is** the live credential (`SignAdapter.fromSigningKey` with owned release). No second copy is kept. |
| CSR | memory only | Contains only public data, but is built from validated names; never logged. |
| JWS signatures, nonces | memory only | Nonces are not secrets but are never logged in full. |
| Key authorization, tokens | challenge store | Tokens are public by design; the key authorization is not a secret but is bound to the account key, never written to disk. |
| CA responses (directory, order, authz, cert) | memory, capped | **Untrusted input** (§6.3). |
| `acme_email` | config, `account.json` stores only a hash | Not echoed by config dumps. |

### 6.2 Disclosure rules

- Logs, metrics, `/status`-style endpoints, config dumps and error
  messages **never** contain: key material (PEM or DER), JWS bodies,
  nonces, key authorizations, `kid` URLs with embedded account IDs
  (logged as a 4-byte hash), or the CSR.
- Allowed fields: group id, hostname list, state name, attempt counter,
  durations, failure class, ACME problem `type` URN (a closed set; unknown
  types are logged as `other`), `not_after`.
- Free-text `detail` and `instance` fields from the CA are **dropped**,
  not logged. They are CA-controlled strings and a log-injection vector.
- Metrics labels are group id and a closed enum. Never a hostname from the
  CA, never a URL.

### 6.3 CA-controlled inputs

Every byte from the CA is hostile until verified:

- All URLs from the CA (`newAccount`, `newOrder`, `finalize`, `Location`,
  authorization and challenge URLs, certificate URL, `Link` headers) must be
  `https://`, host-matched to the directory URL's host **or** explicitly
  allowed by the CA's own host suffix (Let's Encrypt serves everything from
  one host; the rule is "same registrable host as the directory unless the
  operator sets `acme_allow_cross_host_urls`", default off). This blocks SSRF
  into internal networks through a malicious or compromised directory.
- No redirects on CA traffic. A 3xx is a failure.
- Response size caps, JSON depth/size caps, string-length caps, and array
  caps (§9). Unknown fields are ignored; required fields are type-checked.
- Challenge `token` must match `^[A-Za-z0-9_-]{16,128}$` before it is used
  in a store key, a path segment or a log line.
- Challenge type is chosen by Tardigrade from its own config, never by
  accepting whatever the CA lists first.

### 6.4 Pre-activation verification

A downloaded chain is activated only if **all** of the following hold; any
failure aborts the attempt with the old generation untouched:

1. PEM is a strict leaf-first chain within `credentials.max_chain_entries`
   and the certificate-flight budget
   (`appliance_credentials.default_max_certificate_flight_bytes` is the
   precedent; A4 shares the same bound), every entry parses with `pki.x509`.
2. The leaf's SPKI is the P-256 public key derived from the **locally held**
   leaf private key (compare in constant time, then a sign/verify probe, the
   same defense-in-depth as `proofOfPossession`).
3. The leaf's SAN set **equals** the requested group name set (no missing
   name; an extra name is rejected, not trimmed). Matching uses
   `pki.identity.verifyHost` per requested name.
4. `not_before <= now` (with a 5 min skew allowance) and `not_after > now +
   min_remaining` (default 24 h; protects against a CA handing back an
   already-expiring cert), and `not_after - not_before` is within a sane
   upper bound (default 400 d).
5. The chain is internally coherent (each entry signs the one before it).
   Anchoring to a trust store is **not** required: clients, not Tardigrade,
   decide trust, and test CAs would otherwise need to be installed
   server-side. This is a deliberate non-check and is documented as such.
6. Certificate is not already known-bad: the SPKI must differ from the
   account key (never reuse the account key as a leaf key).

## 7. Credential-generation integration

**`sni_provider.ReloadableProvider` is the only live credential store.**
ACME introduces no certificate cache, no second mutable store, no parallel
reload path and no per-protocol copy. It produces *inputs* to the existing
prepare/publish cycle.

### 7.1 Publication

```mermaid
sequenceDiagram
  participant W as Renewal worker
  participant S as NativeCredentialStore
  participant P as ReloadableProvider
  participant H as Handshakes (H1/H2/H3)
  W->>W: verify chain + key (6.4), persist to state_dir
  W->>S: prepareReloadFromBundles(manual set + managed set)
  S->>P: buildSnapshot (off the handshake path)
  W->>S: commitPreparedReload
  S->>P: install(snapshot gen N+1) under short spin lock
  P-->>H: new selections use N+1
  Note over H: handles already holding gen N keep it until release
```

- A4 adds a bytes-based preparation entry point (G2) beside
  `prepareReloadFromFiles`. Both build the same
  `[]CredentialBundleConfig` and the same `Snapshot`; neither is a new
  store. `commitPreparedReload` is unchanged.
- The managed bundle set is rebuilt from **all** groups every publish:
  operator bundles + every group's current verified chain. A publish for
  group B therefore cannot drop group A.
- Pattern budget: each managed bundle contributes its names as exact
  patterns; the total must fit `max_bundles = 64` and
  `max_patterns_per_bundle = 16`. Larger SAN lists than 16 per group are a
  **config error** at validation time, not a runtime failure.
- Key kind is `ecdsa_p256`, scheme `ecdsa_secp256r1_sha256`; both are
  already handled by `keyKindForScheme` and the SNI selector. A client that
  offers no compatible scheme fails the handshake as it does today.

### 7.2 What handshakes see

- Selection takes the provider's short lock to retain the current snapshot,
  then selects with no lock held. ACME work never holds that lock; the only
  ACME-owned critical section is the single `install` pointer swap, the
  same cost as a SIGHUP reload today. There is no global lock around
  issuance, so a slow CA cannot stall handshakes.
- Established connections are untouched: TLS 1.3 has no post-handshake
  re-authentication, and live sessions hold their snapshot via the existing
  refcount.
- All three transports see one generation because they share one provider
  handle (`native_tls_provider` and `h3_credential_provider` are the same
  object today). A test must assert this explicitly (§11).

### 7.3 Resumption and 0-RTT

Resumption tickets are bound to the leaf **certificate DER** (see the comment
at `src/tls/session.zig:274`), not to `Snapshot.generation`. A renewed leaf
therefore invalidates tickets issued for the old leaf, which is the safe
direction (full handshake), and ACME adds no ticket logic. Early-data
anti-replay is unaffected.

### 7.4 Bootstrap and fallback

#### 7.4.1 Startup TLS topology (G11, A4)

Today the main listener is TLS only when `edge_config.hasTlsFiles(cfg)`
(cert **and** key set); `src/edge_gateway.zig` constructs
`NativeCredentialStore` and sets `native_tls_provider` /
`h3_credential_provider` only inside that branch. An ACME-only config would
therefore start as **plaintext** on the HTTPS port. A4's automatic-HTTPS
wiring must change this: `automatic_https` itself makes the main listener
TLS from process start, conceptually:

```zig
const tls_listener_enabled = edge_config.hasTlsFiles(cfg) or cfg.automatic_https;
if (tls_listener_enabled and is_general_profile) {
    native_credentials = NativeCredentialStore.init(allocator);
    if (edge_config.hasTlsFiles(cfg))
        try native_credentials.reloadFromFiles(...);
    // otherwise intentionally empty until persisted/issued credentials load
    native_tls_provider = native_credentials.provider();
    h3_credential_provider = native_credentials.provider();
}
```

The exact API may differ; the invariants may not: an empty provider fails
handshakes with `NoCredentialAvailable`; plaintext is never accepted on
the TLS port; `native_tls_provider` is non-null whenever `automatic_https`
is on (the existing `ClientTrustUnavailable` defensive check in startup
stays). Because TLS topology is startup-fixed, toggling `automatic_https`
on reload is rejected as restart-required, alongside the existing "enable or
disable native TLS" rejection.

Required tests (A4): ACME-only first boot accepts no plaintext on the
listener (a plaintext request gets a handshake failure, not an HTTP
response); a TLS handshake for a managed name fails closed before first
issuance and succeeds after a publish, without restart; reload that toggles
`automatic_https` is rejected; H3 uses the same provider handle.


- **ACME-only start (no cert yet).** The TLS listener binds with a provider
  that has no bundle for managed names. Handshakes for them fail with the
  existing `NoCredentialAvailable` path (a fatal alert), never plaintext and
  never a self-signed stand-in. Challenges are served by the dedicated
  `acme_http01_listen` listener (§8.0), which is what lets the first
  issuance happen. Config validation requires it whenever `http-01` is
  configured; whether the CA can actually reach it is an operator
  deployment concern surfaced by the failed-authorization metrics.
- **Renewal failure.** The serving generation is never touched. An expiring
  certificate keeps being served until it actually expires; there is no
  downgrade, no automatic fallback to another cert, no disabling TLS. The
  operator signal is `tardigrade_acme_not_after_seconds` plus alerts (§9).
- **Corrupt state on disk.** A generation that fails startup validation
  (§9.2) is renamed `*.corrupt-<ts>` (never deleted); the previous
  generation is used if it validates, otherwise the group has no
  certificate and is re-issued, subject to the failure floor.
- **Persist succeeds, publish fails** (OOM, `StaleSnapshotGeneration`):
  the on-disk state is already valid; the next wake-up republishes. The
  persisted pair is the truth the provider is rebuilt from at startup, so
  disk and live state cannot diverge permanently.
- **Publish succeeds, persist fails** is **not allowed**: persistence is
  ordered before activation. A persist failure aborts the attempt.

## 8. Challenge routing and redirects

### 8.0 Listener topology (decision)

Tardigrade has one top-level TCP listener (`listen_host`/`listen_port`),
and TLS is selected process-wide for it by whether a native credential
provider exists; TLS topology is startup-fixed. With `automatic_https` on,
that listener is the **TLS** listener (e.g. `:443`), so a CA validating
HTTP-01 on port 80 can never reach the existing challenge route, and the
config cannot currently express a second listener. This is gap **G9** and is
decided here:

**Automatic HTTPS owns a dedicated, bounded, challenge-only plaintext
listener** (`acme_http01_listen`, default `0.0.0.0:80`):

- **Routing.** It serves exactly `GET`/`HEAD
  /.well-known/acme-challenge/<token>` for managed hosts (host-bound store
  lookup, §8.2) and, when `https_redirect` is on, the §8.3 redirect for
  managed hosts. Everything else gets `404` (or `421` for an unmanaged
  Host). It never reaches location routing, proxying, auth, rewrite, static
  files or the application. This removes the §8.1 ordering questions for
  this listener entirely; there is no application route to precede.
- **Ownership and lifecycle.** Created by the same startup code that creates
  the TLS listener; **bound before the privilege drop/chroot** (port 80 is
  privileged); closed in the shutdown drain with the main listener. The
  address is startup-fixed: a reload that changes it, or toggles
  `automatic_https`, is rejected as restart-required, like TLS topology.
- **Limits.** ≤ 64 concurrent connections (excess accepted-and-closed), 8
  KiB request head, 5 s head-read deadline, 10 s total per connection, one
  request per connection (`Connection: close`), no request bodies, no
  upgrades, no proxy protocol, no keep-alive parking, per-IP accept cap
  shared with existing accept limits. A flood here cannot consume the main
  listener's worker budget: it has its own small bounded pool.
- **Bootstrap.** This listener plus an empty-provider TLS listener (§7.4) is
  the first-run topology; neither needs the other to exist first.
- **Port 80 unreachable.** If `acme_http01_listen` cannot be bound,
  startup fails (deterministic, names the address). It is never a silent
  downgrade.
- **External front proxy / load balancer.** Operators whose edge owns port
  80 set `acme_http01_listen` to an internal address (e.g. `127.0.0.1:8080`)
  and forward `/.well-known/acme-challenge/` to it, preserving `Host`. This
  is the supported alternative; running with no challenge listener at all is
  **not** supported in v1.
- **Main-listener route.** The existing in-gateway route
  (`src/edge_gateway.zig`, `acme_prefix`) is retired for the managed-host
  case once A3 lands; the challenge store becomes owned by the dedicated
  listener, not `GatewayState`.

### 8.1 Precedence (shared gateway request path; reference)

1. Request-line, Host and TRACE checks as today.
2. **ACME challenge** for `/.well-known/acme-challenge/<token>` when
   the store is enabled — *before* in-flight backpressure, request
   lifecycle, rewrite/`return` directives, internal redirects and route
   dispatch (this ordering is verified in `src/edge_gateway.zig` today).
   Where per-IP rate limiting and forward auth sit relative to this point
   was **not** audited here; A3 must confirm and pin it with a test.
3. HTTPS redirect (if enabled), which exempts the challenge path.
4. Normal routing.

The challenge route must be exempt from `https_redirect`, forward auth and
per-IP rate limiting (A3 verifies and tests each). A challenge for a hostname outside
`acme_domains` is never answered (host-bound lookup, §8.2). A **miss** falls
through to normal routing so an operator-owned `/.well-known/acme-challenge/`
location keeps working for non-managed hosts.

This section describes the pre-existing in-gateway route that A3 retires for
managed hosts (§8.0); it is kept as the audit record and for the miss-fall-through
rule if the route is retained for non-managed hosts. Requests that arrive as
TLS early data keep the current `425 Too Early` behavior; CA validation uses
fresh HTTP, so this never affects issuance.

### 8.2 Store hardening (G5)

The store key becomes `(host, token)`. Entries carry a TTL (default
10 min, ≤ the authz deadline) and are swept on `put` and by the worker.
Caps: 128 entries total, token ≤ 128 bytes, key authorization ≤ 256 bytes;
`put` over a cap fails the attempt rather than evicting an in-flight
challenge. `getCopy` stays allocation-bounded. Responses keep
`Content-Type: application/octet-stream` (RFC 8555 §8.3) and add
`Cache-Control: no-store`. The store is created whenever `automatic_https`
is on and `http-01` is configured, not only when domains are non-empty.

### 8.3 HTTP→HTTPS redirect (optional)

Off by default. Served by the dedicated listener (§8.0) — there is no other
plaintext listener to attach it to. When on: for hosts in `acme_domains` only, a plaintext
request outside the challenge path gets `308 Permanent Redirect` to
`https://<same host><same path+query>`. Rules: the target host comes from
the **validated** Host header already matched against the managed set (never
raw header echo); non-managed hosts are not redirected; `Host` ports are
rewritten to the configured HTTPS port; the redirect is skipped until the
host has a published certificate, so a first-run deployment never redirects
users to a closed door. This is A4's scope (#834) and ships behind the same
experimental gate. Health endpoints are not served on the challenge listener,
so no exemption is needed.

### 8.4 Multi-SNI and TLS-ALPN-01 (A6)

TLS-ALPN-01 needs a handshake-time hook that, for SNI = managed host and ALPN
= `acme-tls/1` only, selects a special self-signed validation certificate
with the `acmeIdentifier` extension. That is a **selector extension**, not a
second store: the validation cert is held in the same snapshot as a
`validation` bundle that is selectable only under that ALPN. It must not be
selectable for any other ALPN and must never leak into normal `h2`/`http/1.1`
selection. Detailed contract in A6; A1 fixes only the invariant.

## 9. Resource limits, persistence and observability

### 9.1 Limits

| Resource | Limit |
| --- | --- |
| Managed hostnames | 100 total, ≤ 16 per group, 64 bundles total |
| Concurrent CA connections | 1 (serialized worker) |
| Request deadline (connect + TLS + response) | 15 s |
| Response body cap | 64 KiB JSON; 128 KiB certificate chain |
| JSON | depth ≤ 8, strings ≤ 2 KiB, arrays ≤ 128, object keys ≤ 64 |
| Headers read from CA | ≤ 32 headers, ≤ 8 KiB total |
| Pending order lifetime | 7 d (CA order expiry wins if shorter) |
| Challenge store | 128 entries, TTL 10 min (§8.2) |
| Issuance attempts | per-group backoff and failure floor (§5.4) |
| Worker memory | one arena per attempt, freed at attempt end |

### 9.2 Persistence and atomicity

Single files (`account.key`, `account.json`) are written by: create temp in
the **same directory** (`O_CREAT|O_EXCL`, `0600`), write, `fsync`, `rename`
over the target, `fsync` the directory.

Key and chain are never replaced as two live files. Persisting a new
generation (A4):

1. Create `groups/<id>/generations/<gen-id>/` (`0700`), write `leaf.key`,
   `chain.pem`, `meta.json` with the single-file procedure; `fsync` each.
2. `fsync` the generation directory, then `generations/`.
3. Write `current.tmp` (`0600`, `<gen-id>\n`), `fsync`, `rename` to
   `current`, `fsync` the group directory. This rename is the commit.
4. Publish to the provider (§7.1). Only now may older generations be
   pruned (keep the newest 2, so a bad new generation has a fallback).

Startup strictly validates: `current` is a regular `0600` file of at most
64 bytes matching `^[0-9]+-[0-9a-f]{16}\n$`; the named directory exists and
is not a symlink; `leaf.key` and `chain.pem` pass §6.4 including the
key/cert binding. Any failure marks that generation corrupt (renamed
`*.corrupt-<ts>`, never deleted), falls back to the previous generation if it
validates, else treats the group as having no certificate. A crash at any
step leaves either the old `current` (steps 1–3 incomplete) or the new
one (step 3 complete) — never a mixture. Orphan generation directories not
named by `current` are removed at startup.

### 9.3 Privilege

The worker runs in the same process and uid as the gateway. It needs read/write
on `state_dir` and outbound HTTPS to the CA, and **no** extra privileges. The
dedicated HTTP-01 listener is bound by startup code **before** privilege
drop/chroot (§8.0), and a bind failure fails startup; after the drop the
worker only reads and writes challenge state in memory. If the process drops
privileges or chroots after startup (`src/main.zig` runtime identity), the
state dir must be inside the chroot and writable by the dropped uid;
validation checks this at startup, before the drop.

**CA trust anchors (model a: preloaded owner).** Today
`UpstreamTlsConn.connect()` calls `webpki_verifier.loadTrustAnchors(...,
ca_bundle_path)` on every connection, which would read the file after
`applyRuntimeIdentity()` has dropped privileges or chrooted. The design
therefore does **not** rely on the path staying readable. The ACME
transport owns an `AcmeTrustAnchors` snapshot (a refcounted
`webpki_verifier.TrustAnchors`):

- Loaded once at startup, **before** the privilege drop/chroot, from
  `acme_ca_bundle_path` or, when empty, the first readable
  `system_ca_bundle_candidates` entry. Failure is a startup error
  (`NoSystemTrustAnchors`/`VerifyConfigFailed`), not a first-use failure.
- Reloaded transactionally on config reload only when it is still readable
  (pre-drop processes); after a drop the snapshot is startup-fixed, and a
  changed `acme_ca_bundle_path` is rejected as restart-required, matching
  the TLS-topology rule.
- `UpstreamTlsOptions` gains a borrowed `trust_anchors` field (G10) used
  instead of `ca_bundle_path` when set, so `connect()` performs no
  filesystem access for ACME. Existing proxy callers are unchanged.
- The snapshot is refcounted so a reload cannot free anchors under an
  in-flight CA request.

### 9.4 Observability

Metrics (low-cardinality; labels: `group`, closed enums only):

| Metric | Type | Purpose |
| --- | --- | --- |
| `tardigrade_acme_enabled` | gauge | opt-in state |
| `tardigrade_acme_state{group,state}` | gauge | current state-machine state |
| `tardigrade_acme_not_after_seconds{group}` | gauge | expiry; the primary alerting signal |
| `tardigrade_acme_attempts_total{group,result}` | counter | `success`, `transient`, `rate_limited`, `rejected`, `verify_failed`, `cancelled` |
| `tardigrade_acme_last_success_timestamp_seconds{group}` | gauge | staleness |
| `tardigrade_acme_next_attempt_timestamp_seconds{group}` | gauge | backoff visibility |
| `tardigrade_acme_challenge_requests_total{result}` | counter | `hit`, `miss`, `rejected` |
| `tardigrade_acme_credential_generation` | gauge | published provider generation |

Logs: one structured line per state transition (§6.2 fields only); a single
`warn` per group when inside the renew window with a failing attempt; an
`error` when `not_after` is within 3 days and still not renewed.

## 10. Work split A2–A7

Each phase lands behind the experimental gate (§4.5), with tests, and
changes no operator-visible support claim until A7.

| Phase | Scope and API | Owns | Key security limits |
| --- | --- | --- | --- |
| **A2 Accounts and transport** (#832) | `src/acme/account.zig`: `AccountKey` (generate/load/save, G3, G6), `Jwk`, `Jwk.thumbprint()` (final base64url string, §5.1), `Jws.sign()` (ES256, `jwk`/`kid`), `StateDir` open/validate/atomic-write/lock helpers. `src/acme/transport.zig`: bounded native HTTPS client over `UpstreamTlsConn` (G1), `AcmeTrustAnchors` + `UpstreamTlsOptions.trust_anchors` (G10), directory fetch, nonce handling (§5.3), CA-URL rules (§6.3). Config grammar and validation (§4) with the gate still closed. | account key, state dir, CA transport, trust anchors | `0600` exclusive-create; wipe on deinit; no key in logs; directory-mismatch fatal; caps §9.1; no redirects; no post-drop file access. |
| **A3 Orders / HTTP-01** (#833) | `src/acme/orders.zig`: `Order`, `Authorization`, challenge, finalize, download using A2's transport; CSR writer (G4); `ChallengeStore` hardening (G5); dedicated challenge listener `acme_http01_listen` (G9, §8.0). Produces `IssuedChain{ key, chain_pem }`. Replaces the `acme_client.zig` stub surface. | protocol, CSR, challenge listener | token charset, host-bound store, listener limits §8.0, bind-before-drop, serialized CA traffic. |
| **A4 Activation** (#834) | startup TLS-topology change so `automatic_https` yields an initially-empty TLS provider (G11, §7.4.1); `src/acme/activate.zig`: `verifyIssued()` (§6.4), `persist()` generation model (§9.2), bytes-based `prepareReloadFromBundles` (G2) on `NativeCredentialStore`; automatic-HTTPS wiring and HTTP→HTTPS redirect (G8, §8.3). Publishes through the existing provider. | verification, persistence, publish, redirect | persist-before-publish; `current` is the only commit point; no independent store; constant-time key binding. |
| **A5 Renewal** (#835) | `src/acme/renewal_policy.zig`: pure due-date/backoff decision. `src/acme/renewal_state.zig`: durable per-group retry record. `src/acme_renewal.zig`: `Worker`, the single lifetime-managed scheduler (replaces A4's one-shot bootstrap thread), cancel/restart/reload (§5.4–5.5, G7); bounded status snapshot (§9.4). | worker lifecycle | failure floor across restarts; interruptible waits; no CA hammering. |
| **A6 TLS-ALPN-01 / multi-SNI** (#836 / #932 / #938 / #939 / #940) | Validation-cert bundle selectable only under exclusive `acme-tls/1` ALPN (§8.4); `ChallengePolicy` (`http-01`, `tls-alpn-01`, or both in preference order), per-group order wiring for multiple SNI names, binding-scoped cleanup, and Pebble `a6` harness. See §10.6 for the six-checkbox evidence map and operator runbook. | `src/acme/groups.zig`, `tls_alpn_challenges.zig`, `tls_alpn_identity.zig`, `tls_alpn_credential.zig`, `orders.zig`, `acme_renewal.zig` | native TCP TLS only (never UDP/H3); no fallback outside configured policy; validation cert never selectable for normal ALPN. |
| **A7 Interop / release gating** (#837) | Retained H3-required Pebble A3–A6 workflow (`.github/workflows/acme-local-ca.yml`), pinned H3 curl installer (`scripts/interop/install-h3-curl-ci.sh`), JSON/JUnit artifact validator (`scripts/interop/validate-acme-results.py`), A5 prior-generation secret-redaction and broken-initial-issuance negative-control checks, operator example/deployment docs, and §10.7 acceptance reconciliation. | release | preserves `experimental` maturity and the default-off release gate; production CA is never contacted by CI; no second runner or duplicate component tests. |

This split matches the existing child issues (#832 accounts/JWS/transport,
#833 orders and HTTP-01 routing, #834 persistence/activation and redirect
wiring, #835 renewal, #836 multi-SNI/TLS-ALPN-01, #837 gating); there is one
scope source of truth. Dependencies are those in the graph in §3. A3 depends
on A2's `Jws`, `AccountKey` and transport interfaces, which A2 must publish
first; A4's unit-tested persistence can proceed alongside A3.

### 10.1 A2 as implemented (#832)

Landed behind the closed gate; `TARDIGRADE_TLS_ACME_ENABLED=true` is still
rejected and no certificate is requested, issued or activated.

| File | What it provides |
| --- | --- |
| `src/acme/account.zig` | `AccountKey` (OS-entropy P-256 generation, strict PKCS#8 PEM load/save, wiped on `deinit`), `Jwk` + RFC 7638 thumbprint, `signJws` (ES256, `jwk` xor `kid`, POST-as-GET). |
| `src/acme/state.zig` | `StateDir`: `0700` dir, symlink/perm checks, `flock` single owner, atomic `0600` replace (temp, fsync, rename, fsync dir), stale-temp cleanup, versioned `account.json`, never-regenerate key policy. |
| `src/acme/json_limits.zig` | Bounded JSON admission (bytes, depth 8, strings 2 KiB, arrays 128, keys 64) before any typed parse. |
| `src/acme/url.zig` | CA URL grammar and same-origin pin (§6.3). |
| `src/acme/transport.zig` | Bounded HTTP/1.1 over an abstract `Connection`: header/body caps, chunked decoding, redirects rejected, one request deadline; refcounted `TrustAnchorSnapshot` (G10). |
| `src/http/acme_tls_dialer.zig` | Production `Dialer` over `UpstreamTlsConn` using `UpstreamTlsOptions.trust_anchors` (no filesystem access per dial). |
| `src/acme/client.zig` | Directory fetch, single-slot nonce cache (taken before signing, never restored), `signedPost` with a finite `badNonce` budget (default 1 retry, §5.3), `Session.open` (create/reuse account), `Diagnostics` with `FailureClass` (transport / protocol / persistence / resource). |
| `src/acme/fake_ca.zig`, `client_tests.zig` | In-process fake CA that verifies every JWS (nonce single-use, `url`, `jwk`/`kid`, ES256 signature) and can script hostile behavior. |

Behavior worth knowing:

- Opening with a persisted `account.json` performs **no network I/O**; the CA
  is only contacted when a request is made (restart during a CA outage keeps
  the account identity).
- If registration succeeds at the CA but writing `account.json` fails, the key
  is already durable, and the next open converges: `newAccount` is idempotent
  per key (200 with the existing account URL).
- `account.json` (version 2) stores the directory URL, account URL, the RFC 7638
  thumbprint of the key that registered it (a record for a different key fails
  `InconsistentState`), creation time and a SHA-256 of the contact; the email itself is never written.
- Config (§4) is parsed and validated in `edge_config.zig` before the final
  gate: `automatic_https` (primary name beats the `ACME_ENABLED` alias and the
  directive-normalized name), directory URL grammar, ToS, state dir
  (`STATE_DIR`, alias `CERT_DIR`), email, `acme_domains` (§4.2 via
  `src/acme/names.zig`: DNS syntax from `tls/dns_name.zig`, no wildcards/IPs,
  duplicates, 100-name/64-group/16-per-group caps, `;` order groups, private
  names only with a non-default directory plus CA bundle), renew window
  `1..=60`, `http-01` only, reserved EAB, pre-provisioned account key path,
  and with the opt-in off **every** non-default `acme_*` setting is an error.
  `acme_http01_listen` (§8.0) is validated as of #881 (§10.2). Still open for
  later phases: `https_redirect` (A4), and the §4.7 overlap rule with manual
  SNI certificates (A4).
- `acme_experimental` (`zig build -Dacme-experimental`, off by default and for
  release artifacts) is the §4.5 build gate. Only general-profile builds with
  it accept the validated opt-in, and `tardi acme-account` is the sole
  consumer: it opens the state dir, loads trust anchors, and creates or loads
  the account, then stops. `tardi run` refuses ACME-enabled configs in every
  build; nothing issues or activates a certificate.
- `TlsDialer` owns a retained trust-anchor reference for its lifetime.
- The atomic write path checks `close()` and has a `close_file` fault point.
- State-directory ownership (effective uid) and mode are validated on the
  opened descriptor; all OS calls live in `zig_compat.zig`, and a test in
  `src/acme_test_root.zig` fails if ACME production code references `std.c`,
  `std.posix`, or any C/OpenSSL interop.
- One absolute request deadline covers TCP connect, the TLS handshake and
  every later read/write (`UpstreamTlsOptions.deadline_ms` clamps each
  `poll()`), so a peer that dribbles bytes cannot stack per-wait timeouts.
- `badNonce` is retried once by default (§5.3), configurable per client.
- The TLS leg of the real dialer is covered by the existing `UpstreamTlsConn`
  and `webpki_verifier` suites; A2's fake CA replaces only the byte stream
  beneath HTTP. A loopback TLS CA is A7 interop work.

Run the focused gate with `zig build test-acme` (includes the
`fuzz: ACME: ...` corpus targets); the same tests also run under `zig build test`.

### 10.2 A3 as implemented (#881, #882, #883)

G9 (the dedicated challenge listener, §8.0) landed as a standalone,
independently testable component (#881), then the order/authorization engine
(#882), then its end-to-end wiring through a local CA fixture (#883). This
slice only adds the listener and its config; the order engine and the live
wiring proof are documented separately below.

| File | What it provides |
| --- | --- |
| `src/http/acme_http01_listener.zig` | `Listener`: binds `host:port`, a dedicated poll-driven accept loop (own thread, 250 ms shutdown check, matching `gateway_accept.zig`'s shard loop), an atomic admission counter capping concurrent connections (excess accepted-and-closed), and a per-connection handler with an 8 KiB fixed head buffer, a head-read deadline, and a total per-connection deadline. Serves `GET`/`HEAD /.well-known/acme-challenge/<token>` via the existing host-scoped `ChallengeStore` (#877); everything else is `404`, and an unmanaged Host is `421`. No bodies, upgrades, or keep-alive. |
| `src/edge_config.zig` | `tls_acme_http01_listen` (`TARDIGRADE_TLS_ACME_HTTP01_LISTEN`, directive `acme_http01_listen`, default `0.0.0.0:80`); `parseAcmeHttp01Listen` grammar check plus the "must not equal the main listener" rule (§8.0), wired into `validateAcmeConfig` and the non-default-without-opt-in check. |
| `src/gateway_shutdown.zig` | `acmeHttp01ListenerConfigChanged`: a reload that changes the address is rejected as restart-required, like the main and HTTP/3 listener topology checks. |
| `src/edge_gateway.zig` | Binds the listener next to the main listener, before `applyRuntimeIdentity` (privilege drop/chroot), when `cfg.tls_acme_enabled`; a bind failure fails startup with the attempted address. Torn down by the same `defer` ordering as every other startup-owned runtime object. |

Behavior worth knowing:

- As of A4 (#884) this bind code *is* reached by `tardi run` on an
  experimental general-profile build: `edge_config.rejectAcmeRuntime`, which
  used to refuse to start any server with ACME enabled regardless of
  `validateNativeTlsBuildConfig`'s own gate, is gone -- A4 was the phase that
  existed to lift it, and `validateNativeTlsBuildConfig`'s experimental/
  profile check is now the only gate `tardi run` has left to pass. See
  §10.4.
- The listener's own tests in `acme_http01_listener.zig` bind a real
  ephemeral-port socket and drive it with real TCP connections (not just
  `ChallengeStore` calls directly): correct host/token serving for GET and
  HEAD, `421` for an unmanaged Host, `404` for a path/token miss and for
  non-GET/HEAD methods, `400` for a request carrying a body, the admission
  counter's cap and release accounting, a stalled connection closing once its
  total deadline elapses, and a deterministic bind-failure path.
- `max_head_bytes` (8 KiB) is a compile-time constant sizing a fixed
  per-connection stack buffer; `max_connections` and both deadlines are
  `Options` fields defaulted to the §8.0 values but overridable, which is what
  lets the deadline tests run on a millisecond clock instead of the real 5s/10s
  budget.
- The listener does not read request bodies, so Transfer-Encoding/Content-Length
  are rejected as a protocol violation (`400`) rather than consumed.

### 10.3 A3 order engine and live-listener wiring (#882, #883)

`src/acme/orders.zig`'s `obtain()` (#882) drives one order group through RFC
8555 §7.1–7.4.2 end to end using A2's `client.Client` for every CA request
and #878's `csr.issue` for the leaf key/CSR, returning an owned, unactivated
`IssuedChain`. It publishes each authorization's key authorization to the
`ChallengeStore` only immediately before the challenge-ready POST and removes
it on every exit (success, CA failure, timeout, or cancellation).

#883 proves that engine, the real #877 `ChallengeStore` and the real #881
`Listener` compose into one working path, closing the last open A3 child:

- `src/acme/live_http01_tests.zig` starts a real `acme_http01_listener.Listener`
  bound to a real loopback TCP port, drives `orders.obtain()` against it with
  the real (not mocked) `ChallengeStore`, and wires `fake_ca.zig`'s new
  `live_validate` hook so the fake CA's authorization-poll decision is made
  by an actual TCP HTTP-01 GET against the live listener -- the same request
  shape an independent CA (Pebble or any other RFC 8555 peer) would send --
  instead of a scripted outcome. The ACME directory/account/order/finalize
  protocol itself still runs over `fake_ca.zig`'s in-memory `Connection` (the
  already-reviewed A2/A3 CA-transport fake); only the HTTP-01 validation leg
  crosses the real network, because that is the integration point #833's
  acceptance criteria actually require proof of.
- Covered: single-host issuance end to end (the live GET returns exactly the
  token the order engine published, the issued chain starts with
  `-----BEGIN CERTIFICATE-----`, the store and the live listener both have no
  residual entry afterward); a token published for one managed host never
  answers a live GET claiming a sibling managed host (host-scoped storage,
  not just the existing unmanaged-Host `421`); and a key-authorization
  mismatch on the live fetch (the CA got back the wrong bytes) fails the
  authorization closed (`AuthorizationInvalid`) with the same clean-store,
  clean-listener outcome as any other CA-reported failure.
- Run with `zig build test-acme` (this suite is also reachable from
  `zig build test` via `http.zig`'s existing `acme`/`acme_http01_listener`
  imports); no real CA, no live network beyond loopback, no activation --
  `IssuedChain` is still handed back owned and unverified, exactly as A4
  (#834/#879) expects to consume it.
- `src/acme/live_ca_server.zig` closes the one remaining gap in the above:
  a real loopback TCP listener terminating a real server-role TLS 1.3
  handshake (the same `Tls13Backend`/`PureZigRecordStream` pair the
  production listener and `tests/tls_interop_tool.zig`'s server role use,
  over the test-only identity in `tests/fixtures/tls/acme_live_ca/`), in
  front of `fake_ca.zig`'s unchanged `handle()` -- the same real JWS/nonce
  verification and directory/account/order/authz/finalize/certificate state
  machine as every other ACME test here, just reached over actual bytes
  instead of the in-memory `Connection`. `live_http01_tests.zig`'s
  `RealCaEnv` points the production `http/acme_tls_dialer.zig`
  (`UpstreamTlsConn`, real hostname/chain verification against a real
  trust anchor) at it, so every directory/account/order/authz/finalize/
  certificate exchange -- not just the HTTP-01 validation GET -- crosses a
  real socket and a real TLS handshake.
  - Covered: single-host issuance through the real CA and the real
    listener end to end, and a two-identifier order where both names are
    independently live-validated over real sockets (RFC 8555 §7.1.3
    multi-identifier orders).
  - Also covered (`Env`, the lighter real-listener/in-memory-CA harness):
    cancelling an outstanding order mid-poll, an authorization whose CA
    never finalizes it (bounded by the authorization's own deadline, not a
    CA response), and a listener stop/restart between two issuances --
    every case asserting the real `ChallengeStore` and `Listener` are left
    with no residual slot, token, or connection.
  - Run with `zig build test-acme` or `zig build test` (both reach this
    file through the same import `live_http01_tests.zig` already had);
    expect every test above to pass with no real network beyond loopback
    and no activation, same as the rest of this section.

### 10.4 A4 as implemented (#884)

A4 is the product-integration phase: it does not add a new verification or
publication primitive (#879 and #880 already own those), it wires what
existed into something `tardi run` can actually serve, and closes the one
remaining `NativeCredentialStore` gap #880 left open for exactly this phase.

| File | What it provides |
| --- | --- |
| `src/edge_gateway.zig` | §7.4.1 (G11): the native-TLS-provider branch condition becomes `hasTlsFiles(cfg) or cfg.tls_acme_enabled`, so `automatic_https` alone makes the main listener TLS from process start; when no manual cert/key is configured, `NativeCredentialStore.init` is never followed by a `reloadFromFiles` call, so the provider's `ReloadableProvider` never has an installed snapshot and every selection fails `NoCredentialAvailable` (fail-closed, never plaintext, never self-signed). Also runs the §5.5 "Restart" recovery (`acme_activation.recoverFromDisk`, synchronous, no network) before starting the renewal worker (`acme_renewal.Worker`, #835/A5, §10.5) that owns every managed group's issuance *and* ongoing renewal for the rest of the process lifetime. |
| `src/acme_activation.zig` | The A4 glue, reused by A5 rather than superseded: `PublishedHosts` (which managed hosts have ever been published, for §8.3's redirect gate), `loadManagedBundleSet` (rebuilds the complete current managed bundle set from disk via `activate.loadCommitted`, shared by the renewal worker and by `gateway_shutdown`'s reload path below) and `recoverFromDisk` (restart recovery, run once at startup before the worker's first pass). |
| `src/acme/groups.zig` | Re-splits an already-`names.validate`d `tls_acme_domains_spec` into its `;`/`,` order groups (which `names.validate` itself only counts, not keeps) and derives each group's durable `groupId` (§4.4: lowercase hex SHA-256 of the sorted name list, truncated to 16 bytes) -- the identifier `activate.verifyAndPersist`/`loadCommitted` key every generation under. |
| `src/http/native_tls_connection.zig` | G11's other half: `prepareReloadFromFilesAndBundles` no longer unconditionally loads a default identity -- `default_cert_path`/`_key_path` both empty means no default bundle at all (not "empty paths that happen to load"), and `SnapshotOptions`' absent/unknown-SNI policy becomes `fail_handshake` rather than `use_default*` when there is no default to fall back to, so `Snapshot.build` never demands a default bundle nobody asked for. |
| `src/gateway_shutdown.zig` | Closes the file-only-reload gap `NativeCredentialStore.has_managed_bundles`'s doc comment flagged since #880: `hotReloadConfig` now calls `reloadAcmeManagedCredentials` (rebuild the complete managed set via `acme_activation.loadManagedBundleSet`, publish via `prepareReloadFromBundles`) instead of `prepareReloadFromFiles` whenever `cfg.tls_acme_enabled`, so a routine SIGHUP reload and an active managed generation no longer have to choose between silently dropping every ACME-issued identity or rejecting the reload outright. `acmeHttp01ListenerConfigChanged` already covered rejecting a toggled `automatic_https` as restart-required (it compares `tls_acme_enabled`), so no new topology-change check was needed there. |
| `src/http/acme_http01_listener.zig` | G8/§8.3: `Options.https_redirect: ?HttpsRedirectOptions`, carrying a `PublishedCheck` ctx/fn-pointer callback (the same seam `orders.Cancel`/`orders.Waiter` use, so this leaf `http/` module stays free of a dependency on `acme_activation.zig`) and the HTTPS port. `dispatch` tries a redirect only on the branch that already means "not the challenge path"; a managed-but-unpublished or unmanaged host still falls through to the existing `404`/`421` behavior unchanged. |
| `src/edge_config.zig` | `tls_https_redirect` (`TARDIGRADE_TLS_HTTPS_REDIRECT`, directive `https_redirect`, §4.1 -- named to match the config-file directive's mechanical `TARDIGRADE_TLS_X` -> `TARDIGRADE_X` alias, not the doc's earlier `_HTTP_REDIRECT` typo), gated by the same "requires `automatic_https`" rule as every other `acme_*` setting; `validateAcmeManualOverlap` (§4.7): a hostname configured both as a manual `TARDIGRADE_TLS_SNI_CERTS` entry and an ACME-managed domain is a config error. `rejectAcmeRuntime` (the blanket "not implemented yet" `tardi run` refusal, independent of the experimental/profile gate) is deleted -- lifting it was A4's reason to exist. |

Behavior worth knowing:

- §9.3's "model a: preloaded owner" is honored: `edge_gateway.run()` loads
  the `acme.transport.TrustAnchorSnapshot` once, before
  `applyRuntimeIdentity`'s privilege drop/chroot, and hands the background
  bootstrap thread the already-loaded, refcounted snapshot rather than a
  `ca_bundle_path` string -- that thread (which starts after the drop) never
  touches the CA bundle path on the filesystem itself.
- A4 itself only ever obtains a certificate for a group that has none yet
  (or recovers one that already exists); it never re-issues a group whose
  generation is merely due for renewal. §10.5 (#835/A5) is what adds that:
  the renewal worker reuses this phase's `issueGroup`-equivalent step
  (verify/persist/publish) but decides *when* to run it from
  `renewal_policy.nextAttempt` against the committed certificate's own
  validity, not just "has none yet".
- The bootstrap thread's own failures (CA unreachable, an authorization that
  never validates, a `MalformedChain`/SAN-mismatch response) are logged and
  swallowed, never propagated out of `edge_gateway.run()`: a first boot
  against an unreachable CA still serves (fails closed) on the TLS listener
  and still answers ordinary HTTP/3-or-not traffic on every other route: only
  the managed hostnames' handshakes are affected.
- §6.4 verification is not bypassed for a CA-returned chain just because it
  came from a real network round trip: `fake_ca.zig`'s own certificate
  response is a scripted placeholder, not a parseable X.509 structure (#883's
  tests only ever assert its PEM header), so `issueGroup` calling
  `activate.verifyAndPersist` on it is expected to fail typed
  (`MalformedChain`) -- exactly the untrusted-CA-response defense §6.4 exists
  for, verified as its own test in `acme_activation.zig`.
  `src/acme/test_cert_builder.zig` (test-only, mirrors
  `activate_tests.zig`'s builder) produces a real, verifiable P-256 chain for
  the tests that need one for a reason other than exercising that CA-returns-
  garbage path.
- Run with `zig build test-acme` or `zig build test` (`acme_activation.zig`
  and `groups.zig` are both reached from `main.zig`'s/`acme/root.zig`'s test
  imports); `tests/integration.zig`'s "G11" test spawns the real `tardi`
  binary with ACME enabled and no manual cert against an unreachable CA
  directory, confirming a real, independently-dialed plaintext HTTP request
  against the main port never completes a plaintext HTTP response (requires
  `-Dacme-experimental`, skipped otherwise).

### 10.5 A5 as implemented (#835)

A5 replaces A4's one-shot bootstrap thread with a single lifetime-managed
worker that owns every managed group's issuance *and* ongoing renewal, and
adds the durable per-attempt state A4 never needed (a one-shot attempt has
no "next time" to remember).

| File | What it provides |
| --- | --- |
| `src/acme/renewal_policy.zig` | Pure, no-I/O due-date and backoff decision (landed first, #930): `nextAttempt` combines committed certificate validity, the configured renewal window (one-third-of-lifetime fallback for short-lived certificates), a cross-restart failure floor and a CA `Retry-After` hint into one deadline; `backoffSeconds` is the five-minute-to-six-hour doubling backoff with injectable ±10% jitter. |
| `src/acme/renewal_state.zig` | Durable per-group retry record (`groups/<id>/renewal.json`, sibling to -- never inside -- `activate.zig`'s `current`/`generations/` layout): last attempt time, consecutive failures, last failure's `client.FailureClass`, and a defensively capped `Retry-After` deadline. Same atomic-replace/strict-read discipline as every other ACME state file. A malformed record is `error.CorruptState`, never silently repaired; `loadOrConservativeDefault` turns that into a one-failure record dated "now" (applies the normal floor) rather than license to retry immediately. |
| `src/acme_renewal.zig` | `Worker`: one background thread, started at startup and stopped at shutdown, replacing `acme_activation.BootstrapCtx`. Each pass (`tick`) opens the state directory once, computes a due/sleep decision per group from `activate.loadCommitted` (a name-set mismatch is already "no certificate" -- immediately due, no separate change-tracking needed) and the durable retry record, then releases the lock before attempting any due group sequentially against one CA `Session` (design §9.1's "one serialized worker" *is* the bounded cross-group concurrency). A successful attempt resets the durable record and republishes the complete managed set exactly like A4's bootstrap did; a failed one is classified and recorded for the next pass's backoff. Sleeps are capped at 12h (re-validates the schedule against the wall clock periodically rather than trusting one computation for weeks) and are interruptible by the same `acme.orders.Cancel`/`Waiter` seam `orders.obtain` already uses for its own network waits, so shutdown settles promptly without waiting out a long sleep. |

Behavior worth knowing:

- `group_list` is fixed for the worker's life: `gateway_shutdown.acmeHttp01ListenerConfigChanged` already rejects any config reload that would change `tls_acme_domains_spec`, so the worker never needs to react to a changed managed-name set while running -- a reload's only ACME-related effect is `gateway_shutdown.reloadAcmeManagedCredentials` re-publishing whatever is already committed on disk, fully decoupled from the worker's own schedule.
- A cancelled attempt (`error.Cancelled` from `orders.obtain`, mid-shutdown) is dropped without writing a durable record: the next process start recomputes the schedule fresh from committed certificate validity alone, so there is nothing useful to persist, and a shutdown racing an attempt never gets charged an extra failure.
- A setup failure that makes every group's attempt in a pass moot (opening the ACME account) is itself classified with `client.classify`: a `persistence`-class failure (state-dir ownership/permissions, a corrupt or mismatched account record) is design §5.2's "Fatal configuration" and stops the worker for the process lifetime with a loud log, serving continuing on whatever was last published. Any other class is logged and retried no sooner than the bounded failure floor, so a transient setup failure (e.g. a momentarily unreachable CA) cannot hot-loop.
- Status is exposed through `Worker.snapshotStatus` (index-aligned with `group_list.slice()`) and exported as the low-cardinality `tardigrade_acme_renewal_*` metrics family (`src/http/metrics.zig`, `src/gateway_state.zig`): committed expiry, next attempt time, consecutive failures, last failure class (closed enum), and `activation_pending`, labeled only by the group's own `groups.groupId` hex digest -- never a raw hostname, CA URL, key, token, or nonce.
- Not implemented in A5 (at the time of #835): the design's "jittered 0–10 min start offset" fleet-thundering-herd mitigation (a single-instance deployment has no fleet to stagger against) and DNS-01 (out of scope). Native TCP TLS `tls-alpn-01` (`acme-tls/1`) was subsequently added in A6 (#836 / #940; see §10.6).
- Run with `zig build test-acme` or `zig build test` (`acme_renewal.zig` is reached from `edge_gateway.zig`'s import, `renewal_policy.zig`/`renewal_state.zig` from `acme/root.zig`); coverage includes deterministic fake-clock due/not-due/near-expiry/expired/renamed-group decisions, a simulated CA verification failure that durably records the failure without persisting or publishing anything, a corrupt retry record falling back to a conservative cooldown, a restart recovering a pre-crash failure floor from disk alone, two successive rotations against the same fake CA followed by a no-CA-contact restart recovery of the second generation, and a `start`/`stopAndJoin` cancellation test asserting shutdown returns promptly rather than blocking for a full wake interval.
- Independent local-CA shipping-gateway acceptance evidence lives in `scripts/interop/run-acme-local-ca.sh a5` (built with the test-only, default-off `-Dacme-renewal-test-hook` option for injectable clock offset and bounded wake interval; never enabled for release builds). It exercises `A -> B -> C` automatic renewal against Pebble with pinned HTTP/1.1 and HTTP/2 connections, overlapping `SIGHUP`, restart recovery during CA outage, `429`/`Retry-After`, authorization failure, corrupt `renewal.json`, persistence failure, `SIGTERM` mid-challenge, expired cert + unreachable CA fail-closed behavior, and secret-free metrics/logs. Multi-node coordination beyond a single Tardigrade instance remains out of scope; shared-storage or fleet deployments require external coordination.

### 10.6 A6 as implemented (#836 / #932 / #938 / #939 / #940)

A6 extends automatic HTTPS to multiple independent `;`-delimited SNI order
groups and native TCP TLS `tls-alpn-01` (`acme-tls/1`, RFC 8737) behind
`-Dacme-experimental` (default off, general TLS profile only; stable promotion
remains gated on #837/#759). No second scheduler or certificate store is added:
A6 reuses the serialized `acme_renewal.Worker` (#835), atomic
persist-before-publish `acme.activate` (#834), and the existing native TCP
`sni_provider.ReloadableProvider` (never `h3_credential_provider` / UDP HTTP/3).

#### Operator runbook (TLS-ALPN-01 and multi-SNI)

- **TCP challenge reachability**: `tls-alpn-01` is validated directly over the
  shipping native **TCP** TLS listener (`TARDIGRADE_LISTEN_HOST` /
  `TARDIGRADE_LISTEN_PORT`, typically `:443` in production). It is **not**
  served over UDP/QUIC HTTP/3. When `TARDIGRADE_TLS_ACME_CHALLENGES=tls-alpn-01`
  and `TARDIGRADE_TLS_HTTPS_REDIRECT=false`, the gateway does **not** bind or
  require `TARDIGRADE_TLS_ACME_HTTP01_LISTEN` (port 80).
- **Challenge policy & preference**: `TARDIGRADE_TLS_ACME_CHALLENGES` accepts
  canonical lowercase CSV `http-01`, `tls-alpn-01`, `http-01,tls-alpn-01`, or
  `tls-alpn-01,http-01`. No fallback outside the configured policy occurs.
  Duplicate, uppercase, empty, or unsupported entries (such as `dns-01`) fail
  `tardi check` with exit code 2.
- **Initial bootstrap behavior**: before a group's first certificate is
  committed, ordinary H1/H2/H3 and mixed-ALPN handshakes for that host fail
  closed (never presenting a temporary challenge certificate or a fallback
  identity). During active `tls-alpn-01` validation, only an exact matching
  SNI with an **exclusive** `acme-tls/1` ALPN offer receives the ephemeral
  RFC 8737 certificate.
- **Failure classes & recovery diagnostics**:
  - `protocol`: CA responded but offered no permitted challenge
    (`NoHttp01Challenge`, `NoTlsAlpn01Challenge`, `NoSupportedChallenge`),
    returned `429`/`Retry-After`, or rejected authorization/acknowledgement.
    Check CA challenge reachability and `TARDIGRADE_TLS_ACME_CHALLENGES`.
  - `resource`: local runtime/memory exhaustion or missing local TLS-ALPN
    challenge registry (`TlsAlpnRegistryUnavailable`).
  - `persistence`: state-directory permissions/ownership, corrupt state, or
    failed atomic commit (`chmod`, disk full). Existing committed `current`
    generations stay intact and live.
  - `transport`: dial, TLS, timeout, or CA outage. Backoff is persisted in
    `groups/<id>/renewal.json` and survives restarts; valid non-expired
    generations continue serving across restarts and `SIGHUP` reloads.
- **Manual-vs-managed SNI precedence**: overlap between `TARDIGRADE_TLS_SNI_CERTS`
  and `TARDIGRADE_TLS_ACME_DOMAINS` is rejected by `tardi check`. Unknown or
  absent SNI never obtains a managed or temporary identity.

#### Six-checkbox evidence map (#940)

Implementation PR #992 (`bbb384893`) merged the A6 multi-SNI TLS-ALPN-01 code
and Pebble `a6` suite. **Parent issue #836 remains open pending reconciliation
against its own six original acceptance criteria (see §10.7 below).**

| #940 checkbox | Code / earlier child evidence | Shipping-path `a6` & test evidence |
| --- | --- | --- |
| 1. Two independent managed hostnames issued/served with distinct certs; wrong/absent SNI fails closed | `src/acme/groups.zig` (`groupId is stable under reordering and distinguishes name sets`, `parse rejects duplicate names within a group and across groups`), `src/acme_renewal.zig` (`multi-SNI TLS-ALPN-01 (#940): two independent groups issue distinct certs via the ALPN registry with zero residue`), #932 (`TLS-ALPN registry selects only exact SNI and exclusive acme ALPN`) | `run-acme-local-ca.sh a6`: distinct SHA-256 group IDs, `alpha.a6.test` + `beta.a6.test` gen1/gen2 distinct fingerprints/SANs/chains, `unknown.a6.test` and absent SNI fail closed via `check_no_cert_presented` (live TCP + zero PEM cert + explicit TLS alert) |
| 2. Real independent CA completes `acme-tls/1` validation & issuance; active-challenge negatives, expiry, cancel & concurrent probes behave as required | #938 (`ACME TLS-ALPN identity: independent decode of every acceptance property`, `... unauthorized leases are rejected, wiped, and leave no identity slot held`), #939 (`selects exactly the registry's RFC 8737 identity for an exact SNI and exclusive acme-tls/1 offer`, `never falls through when a non-exclusive offer claims negotiated acme-tls/1`, `fails closed, never falling through, for an exclusive offer with no live authorized entry`), `src/acme/orders_tests.zig` (`ACME orders (#940): tls-alpn-01 publishes only to the ALPN registry...`, `... hostile tls-alpn-01 responses fail closed...`, `... expired tls-alpn-01 authorization becomes unselectable and times out cleanly`) | `run-acme-local-ca.sh a6` raw TCP bridge hold/drop barrier against Pebble `tlsPort`: while `alpha` validation is held, probes exact SNI+`acme-tls/1` (critical 32-byte `id-pe-acmeIdentifier`, single DNS SAN), rejects wrong/absent SNI, hides temp cert on mixed/ordinary/absent ALPN, runs 8 simultaneous probes with strict baseline/peak/post-settle FD/thread/time observations, rewrites pending authz `expires` to near-future RFC 3339 (`state_expiry` at `clock_offset=0`) verifying initial selectability then unselectability via strict `check_no_cert_presented` once elapsed while held, verifies drop/failure cleanup and `SIGTERM` mid-active-challenge cleanup + restart no-orphan check |
| 3. HTTP-01 functional for separate or same eligible group; redirect exempts only authorized HTTP-01; no fallback outside policy | `src/acme/orders_tests.zig` (`ACME orders (#940): challenge policy enforces strict no-fallback and preference order`), `src/acme_renewal.zig` (`multi-SNI TLS-ALPN-01 (#940): unpermitted challenge offer records protocol failure class and missing registry records resource`), `src/acme/client_tests.zig` (`failure classes distinguish transport, protocol, persistence and resource`) | `run-acme-local-ca.sh a6` Phase 4a (`http-01,tls-alpn-01` single process + `strip_challenges_by_host` forcing `alpha` to `tls-alpn-01` and `beta` to `http-01`, active hold verifying `200`/`404`/no pre-publish redirect and post-publish `308`), Phase 4b (`tls-alpn-01,http-01` reverse preference), Phase 5 (`gamma.a6.test` HTTP-01-only regression) |
| 4. Rotate both hosts, reload/restart, simulate CA outage/invalid cert/partial persistence; H1/H2 interop & H3 normal handshake regression | Reuse of A4 (`src/acme/activate.zig`) and A5 (`src/acme_renewal.zig`) paths without a second scheduler/store | `run-acme-local-ca.sh a6` Phase 2 (`gen1 -> gen2` rotation for both hosts with active-challenge isolation preserving `gen1` HTTPS leaves during renewal, H1/H2 healthz, H3 probes when H3 `curl` is installed with explicit `h3_evidence` rollup in `all` mode), Phase 3 (`corrupt_cert`, non-root `chmod 500 generations/` — explicitly fails if run as root, `drop`, `SIGHUP`, `SIGTERM`, expiry, offline outage restart keeping `gen2` unchanged) |
| 5. Bounded fd/thread/time under parallel probes, cancellation & shutdown; no stale leases, leaked secrets, or orphaned temp certs | #932 (`TLS-ALPN registry wipes secret material on remove, expire, deinit, and lease release`, `TLS-ALPN registry concurrent lookup, retirement, and reactivation stay generation-consistent`), #938 (`ACME TLS-ALPN identity: live identities are bounded and slots are returned`, `ACME TLS-ALPN identity: deinit wipes the key...`) | `run-acme-local-ca.sh a6`: bounded simultaneous active-challenge probe storm fails on observation error and records baseline, in-flight peak, and post-settle `elapsed`/`fd`/`thr` metrics; captures `/status/metrics` both during active renewal challenge and after `gen1`; `SIGTERM` exits within `<5s` with no `current.tmp` or orphaned challenge cert after restart; strict `check_logs_for_secrets` scans all gateway logs & metrics with mandatory non-empty samples for all account/leaf keys, HTTP-01 tokens/key_auths, raw TLS-ALPN-01 tokens/key_auths (captured into a `0600` cleanup-only fixture), and extracted `acmeIdentifier` hex digests |
| 6. Docs, reproducible commands, pinned CA config/version, CI artifacts & native dependency policy | `src/acme_test_root.zig` (`ACME implementation stays behind the native compat boundary (#832)`), `docs/CONFIGURATION.md`, `docs/SUPPORT_MATRIX.md` (`experimental` only), `scripts/interop/README.md`, `CHANGELOG.md` | Reproducible commands below; pinned Pebble image `ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef` (`PEBBLE_VA_NOSLEEP=1`, `PEBBLE_AUTHZREUSE=0`, `PEBBLE_WFE_NONCEREJECT=0`, pinned to Pebble's 90-day `default` profile, `tlsPort`/`httpPort` rewritten to ephemeral ports); durable results emitted to `ACME_INTEROP_RESULTS_DIR` (`a6-results.json`, `a6-results.junit.xml`, default `.zig-cache/acme-interop/`) with `source_sha`, `pebble_image`, `zig_version`, `os`, and `h3_evidence` |

#### Reproducible verification commands

```sh
# Formatting & shell helper regressions
zig fmt --check build.zig src/ tests/
shellcheck scripts/interop/run-acme-local-ca.sh scripts/interop/test-acme-local-ca-helpers.sh
bash scripts/interop/test-acme-local-ca-helpers.sh

# Pure-Zig experimental ACME, renewal/config, full suite & gateway smoke
./scripts/zig-build test-acme -Dacme-experimental --summary all --error-style verbose --test-timeout 60s
./scripts/zig-build test -Dacme-experimental --summary all --test-timeout 60s
./scripts/zig-build test-integration-acme-smoke -Dacme-experimental -Dacme-tls-alpn-test-hook --summary all --error-style verbose --test-timeout 60s
./scripts/zig-build test-exe-filtered -Dacme-experimental -Dacme-renewal-test-hook -Dexe-test-filter="multi-SNI TLS-ALPN-01" --summary all --test-timeout 60s

# Independent local-CA (Pebble) shipping-gateway A6 suite
# (requires Docker and non-root user; ACME_REQUIRE_H3=1 requires HTTP/3-capable curl)
./scripts/zig-build -Dacme-experimental -Dacme-renewal-test-hook --summary all
ACME_REQUIRE_H3=1 scripts/interop/run-acme-local-ca.sh a6
# Or run all modes with aggregated H3 evidence:
scripts/interop/run-acme-local-ca.sh all
```

### 10.7 Final A7 and epic acceptance reconciliation (#837, #833–#836, #759)

#### Historical lineage and maturity decision

- **Restored capability (PR #18, `006d490cb411eb7ea631bc6c5593f3d5643acb13`, 2026-03-28):**
  Tardigrade previously shipped OpenSSL-backed ACME issuance, ES256 JWS,
  HTTP-01 fulfillment, CSR generation, atomic cert writes, and renewal under
  #16 / PR #18. Native Tardigrade restores those operator behaviors in pure Zig
  plus adds multi-SNI order groups and native TCP TLS `tls-alpn-01`.
- **Native-only cutover preserved (PR #654, `5e8877c2027d7ab0d044bbe58b9f045c124e4a9e`, 2026-08-24):**
  No OpenSSL, libcrypto, or foreign TLS/QUIC/crypto library is reintroduced
  into `tardi`. Enforced by `src/acme_test_root.zig` (`ACME implementation stays behind the native compat boundary (#832)`)
  and CI job `Production dependency audit (Linux)`
  ([run 52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070)).
  The pinned Pebble CA and static HTTP/3 `curl` live exclusively inside
  `scripts/interop/` (outside the shipping build graph).
- **Explicit maturity decision (default-off / `experimental`):**
  Merging PR #993 **does not** enable automatic HTTPS in default release
  artifacts or promote it beyond `experimental` in `docs/SUPPORT_MATRIX.md`.
  Only a general-profile build compiled with `-Dacme-experimental` accepts
  validated `automatic_https` / `acme_*` configs; default releases and the
  `appliance` profile fail closed with exit code 2.
- **Workflow-dispatch status:** `.github/workflows/acme-local-ca.yml` requires
  `ACME_REQUIRE_H3=1` by default (and unconditionally on schedule), provisions
  a SHA-256-pinned HTTP/3-capable `curl` with OpenSSL `%{certs}` support
  (`scripts/interop/install-h3-curl-ci.sh`, verifying the binary SHA-256 before
  executing it and rejecting symlinks), disables core dumps (`ulimit -c 0`), and
  validates `{a3,a4,a5,a6,all}-results.{json,junit.xml}` (including UTC
  `started_at`, `zig_version`/`os` provenance, aggregate `(name, status, detail)`
  equality, and JUnit case parity) via `scripts/interop/validate-acme-results.py`.
  PR #993 is implementation-only (`Refs #837`); because this new workflow is
  not yet on `main`, an exact-HEAD `workflow_dispatch` artifact link is
  **blocked / pending post-merge dispatch**; do **not** close #837 (or #836 /
  #759) until that workflow run publishes a verified H3 artifact.

#### Per-checkbox acceptance map

Status legend: **pass** = verified by in-tree tests/CI on HEAD or merged
ancestor; **blocked** = awaiting retained exact-HEAD `acme-local-ca.yml`
`workflow_dispatch` artifact (with `ACME_REQUIRE_H3=1`) on `main`.

##### #833 (A3 — order lifecycle and HTTP-01, merged PR #989 `65de0bb73`)

| Original checkbox | Test / command | Result | Commit / artifact |
| --- | --- | --- | --- |
| 1. Independent local ACME server completes HTTP-01 issuance through shipping `tardi` | `scripts/interop/run-acme-local-ca.sh a3`; `src/acme/live_http01_tests.zig` (`ACME A3 (#883 P1): live issuance through a real independent TLS CA and the real gateway listener succeeds end to end`) | pass (unit/live CA); blocked (retained workflow artifact) | `65de0bb73` / PR #989; CI `test-acme` [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |
| 2. Non-challenge requests retain normal route/auth/redirect semantics | `src/http/acme_http01_listener.zig` (`Listener serves a managed host's live challenge for GET and HEAD, fails closed otherwise (#881)`); `run-acme-local-ca.sh a3` | pass (unit); blocked (retained workflow artifact) | `65de0bb73` / PR #989; CI `test-acme` [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |
| 3. Rejected/expired/incorrect challenge, invalid identifier, bad CSR, stuck authz, CA downtime bounded with cleanup/no secret leak | `src/acme/orders_tests.zig` (`... invalid authorization fails closed...`, `... authorization polling times out...`, `... rejected CSR (badCSR) fails...`); `src/acme/live_http01_tests.zig` (`... TTL ... 404s after it expires...`, `... key authorization mismatch...`); `run-acme-local-ca.sh a3` (`check_logs_for_secrets`) | pass (unit/live CA); blocked (retained workflow artifact) | `65de0bb73` / PR #989; CI `test-acme` [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |
| 4. Concurrent multi-host orders cannot cross-serve tokens, overwrite active certs, or leak challenge state | `src/acme/live_http01_tests.zig` (`... a live token never cross-serves to a sibling managed host`, `ACME A3 (#833): concurrent distinct-hostname orders stay isolated when one fails and the other succeeds`) | pass | `65de0bb73` / PR #989; CI `test-acme` [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |
| 5. Unit tests for state transitions + live integration + malformed/fuzzed CA responses | `src/acme/orders_tests.zig` (`... malformed authorization/new-order response fails closed`, `... oversized certificate response is rejected`); `src/acme/json_limits.zig` (`fuzz: ACME: bounded JSON admission and typed parse stay leak-free`); `src/acme/client_tests.zig` (`fuzz: ACME: untrusted directory documents...`, `fuzz: ACME: arbitrary account response bodies...`); `src/acme/live_http01_tests.zig` (`... malformed JSON from the real independent TLS CA...`) | pass | `65de0bb73` / PR #989; CI `test-acme` [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |
| 6. No silent automatic retry on errors requiring a fresh order/challenge | `src/acme/client_tests.zig` (`badNonce is retried with the fresh nonce within a finite budget`, `persistent badNonce fails after exactly the retry budget`, `a zero retry budget makes one attempt`); `src/acme/orders_tests.zig` (`... invalid order after finalize fails closed`) | pass | `65de0bb73` / PR #989; CI `test-acme` [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |

##### #834 (A4 — persist issued certs and atomic activation, merged PR #990 `9dbb86e0d`)

| Original checkbox | Test / command | Result | Commit / artifact |
| --- | --- | --- | --- |
| 1. Live shipping server atomically activates A3 cert and serves validated TLS handshake | `tests/integration.zig` (`automatic HTTPS (#884, G11)...`); `scripts/interop/run-acme-local-ca.sh a4` | pass (integration smoke); blocked (retained workflow artifact) | `9dbb86e0d` / PR #990; CI `acme-experimental-integration` [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |
| 2. Rotation during concurrent H1/H2 and supported H3 handshakes/connections preserves healthy traffic | `scripts/interop/run-acme-local-ca.sh a4` (with `ACME_REQUIRE_H3=1` verifying `gen1`, `gen2`, manual SNI over H1/H2/H3) | blocked (retained H3 workflow artifact) | `9dbb86e0d` / PR #990; `acme-local-ca.yml` |
| 3. Interrupted writes, mismatched key/cert/domain, malformed chain, unreadable state, failed reload retain prior identity; restart recovers last committed | `src/acme/activate_tests.zig` (`verifyChain rejects...`, `verifyAndPersist writes a recoverable generation...`, `loadCommitted never promotes...`); `run-acme-local-ca.sh a4` | pass (unit); blocked (retained workflow artifact) | `9dbb86e0d` / PR #990; CI `test-acme` [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |
| 4. Automatic-HTTPS redirect and HTTP-01 coexist with negative routing tests | `src/http/acme_http01_listener.zig` (`Listener's optional https_redirect (#884, design §8.3)...`, `... non-default HTTPS port...`); `run-acme-local-ca.sh a4` | pass (unit); blocked (retained workflow artifact) | `9dbb86e0d` / PR #990; CI `test-acme` [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |
| 5. Secrets securely stored/wiped and absent from logs/config dumps; bounded observability labels | `src/acme/client_tests.zig` (`secrets and CA text never appear in state files or diagnostics`); `run-acme-local-ca.sh a4` (`check_logs_for_secrets`) | pass (unit); blocked (retained workflow artifact) | `9dbb86e0d` / PR #990; CI `test-acme` [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |
| 6. Deterministic integration tests cover generation pinning, atomic replacement, manual-cert coexistence, restart | `src/acme_activation.zig` (`verifyAndPersist + loadManagedBundleSet + prepareReloadFromBundles...`, `recoverFromDisk publishes a manual SNI-only identity...`); `run-acme-local-ca.sh a4` | pass (unit); blocked (retained workflow artifact) | `9dbb86e0d` / PR #990; CI `test-acme` [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |

##### #835 (A5 — automatic renewal scheduler, bounded backoff, restart recovery, merged PR #991 `7457dfbb0`)

| Original checkbox | Test / command | Result | Commit / artifact |
| --- | --- | --- | --- |
| 1. Deterministic fake-clock tests cover not-yet-due, due, overlapping/reload, near-expiry, expired, success | `src/acme/renewal_policy.zig` and `src/acme_renewal.zig` tests via `./scripts/zig-build test-acme -Dacme-experimental` | pass | `7457dfbb0` / PR #991; CI `test-acme` [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |
| 2. Simulated CA outage, rate limiting, rejected order, corrupt state, persistence/activation failure retain last valid cert and schedule bounded retries | `src/acme_renewal.zig` tests; `run-acme-local-ca.sh a5` (429/`Retry-After`, authz fail, corrupt `renewal.json`, non-root `chmod 500 generations/`, expired+outage) | pass (unit); blocked (retained workflow artifact) | `7457dfbb0` / PR #991; `acme-local-ca.yml` |
| 3. Restart and hot reload restore state, avoid duplicate overlapping renewals; graceful shutdown settles active attempts | `tests/integration.zig` (`ACME automatic renewal scheduler (#835 A5)...`); `run-acme-local-ca.sh a5` (`SIGHUP` overlap, `SIGTERM` mid-challenge `<5s`, restart recovery during outage) | pass (integration); blocked (retained workflow artifact) | `7457dfbb0` / PR #991; `acme-local-ca.yml` |
| 4. Successful renewals activate atomically through A4 while established H1/H2/H3 connections retain prior generations | `run-acme-local-ca.sh a5` (`A -> B -> C` with pinned H1/H2 + `ACME_REQUIRE_H3=1` probes on `genA`, `genB`, `genC`) | blocked (retained H3 workflow artifact) | `7457dfbb0` / PR #991; `acme-local-ca.yml` |
| 5. Renewal status/next attempt/expiry/failure observable without key/token/hostname explosion | `run-acme-local-ca.sh a5` (`check_a5_renewal_metrics`, mandatory immediate `genA`/`genB`/`genC` + `account.key` + `extract_tap_tokens_and_auths` scan in `check_logs_for_secrets`); helper regressions in `scripts/interop/test-acme-local-ca-helpers.sh` | pass (helper regressions); blocked (retained workflow artifact) | PR #993 HEAD; `acme-local-ca.yml` |
| 6. Local CA integration verifies multiple successive rotations and restart recovery; docs cover limits/recovery | `run-acme-local-ca.sh a5` (`A -> B -> C` + restart recovery); `docs/ACME_AUTOMATIC_HTTPS.md` §10.5–10.6, `docs/DEPLOYMENT.md` | pass (docs); blocked (retained workflow artifact) | PR #993 HEAD; `acme-local-ca.yml` |

##### #836 (A6 — multi-SNI managed identities and TLS-ALPN-01 — **OPEN**, reconciled separately)

| Original checkbox | Test / command | Result | Commit / artifact |
| --- | --- | --- | --- |
| 1. Two+ independently managed SNI hostnames issued, selected, and renewed in one process without leakage/downtime | `src/acme_renewal.zig` (`multi-SNI TLS-ALPN-01 (#940): two independent groups issue distinct certs via the ALPN registry with zero residue`); `run-acme-local-ca.sh a6` | pass (unit); blocked (retained workflow artifact) | `bbb384893` / PR #992; §10.6 |
| 2. Independent local ACME peer completes TLS-ALPN-01 through shipping listener; negatives (wrong SNI, wrong/no ALPN, expired/cancelled, concurrent, normal HTTPS) | `src/acme/tls_alpn_identity.zig`, `src/acme/orders_tests.zig`, `run-acme-local-ca.sh a6` Phase 1–2 (hold/drop bridge, 8 parallel probes, `state_expiry`) | pass (unit); blocked (retained workflow artifact) | `bbb384893` / PR #992; §10.6 |
| 3. Temporary challenge creds never replace active identity, stay handshake-safe, and wipe/retire on completion/fail/reload | `src/acme/tls_alpn_identity.zig` (`deinit wipes the key...`, `unauthorized leases are rejected, wiped...`, `ABA`); `run-acme-local-ca.sh a6` Phase 6 secret scan | pass (unit); blocked (retained workflow artifact) | `bbb384893` / PR #992; §10.6 |
| 4. Explicit config validation and docs define challenge selection, listener requirements, precedence, profile limits | `src/edge_config.zig`; `docs/CONFIGURATION.md`; `docs/ACME_AUTOMATIC_HTTPS.md` §10.6; `docs/DEPLOYMENT.md` | pass | PR #993 HEAD |
| 5. Multi-SNI issuance/rotation/restart and native TLS paths pass deterministic integration/interop | `run-acme-local-ca.sh a6` (Phases 2–5, H1/H2/H3 with `ACME_REQUIRE_H3=1`) | blocked (retained H3 workflow artifact) | `bbb384893` / PR #992; `acme-local-ca.yml` |
| 6. Reuse existing TLS/PKI primitives without foreign production TLS dependencies | `src/acme_test_root.zig` (`ACME implementation stays behind the native compat boundary (#832)`); CI `Production dependency audit (Linux)` | pass | `bbb384893` / PR #992; CI [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |

##### #837 (A7 — release gate)

| Original checkbox | Test / command | Result | Commit / artifact |
| --- | --- | --- | --- |
| 1. Native shipping binary obtains, activates, persists, and renews test ACME cert with no foreign shipping TLS/crypto backend | `run-acme-local-ca.sh all`; `src/acme_test_root.zig`; CI `Production dependency audit (Linux)` | pass (audit/unit); blocked (retained workflow artifact) | PR #993 HEAD; CI [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) |
| 2. HTTP-01 and supported TLS-ALPN-01, single-/multi-host, and safe rotation pass independent local-CA and client interop | `ACME_REQUIRE_H3=1 scripts/interop/run-acme-local-ca.sh all` via `.github/workflows/acme-local-ca.yml` | blocked (workflow not yet dispatched on `main`) | PR #993 HEAD; `acme-local-ca.yml` |
| 3. Failure scenarios preserve last valid credential; no private material leaks to logs, metrics, crash artifacts, or test outputs | `ulimit -c 0`; `run-acme-local-ca.sh a5` immediate `genA`/`genB`/`genC` + `account.key` + mandatory `extract_tap_tokens_and_auths` scan; `run-acme-local-ca.sh a6` scan; helper regressions in `test-acme-local-ca-helpers.sh` | pass (helper regressions); blocked (retained workflow artifact) | PR #993 HEAD; `acme-local-ca.yml` |
| 4. Tests explicitly fail against at least one deliberate broken issuance/activation fixture on the real gateway/TLS path | `run-acme-local-ca.sh a5` Phase 0b (`state-broken` + CA proxy `corrupt_cert` mode requiring `wait_tardi_serving_cert` and `verify_sni_chain_and_identity` to exit nonzero and leave `current` absent) | pass (wired); blocked (retained workflow artifact) | PR #993 HEAD; `acme-local-ca.yml` |
| 5. Restart/reload, H1/H2/H3 claimed behavior, and listener/profile limits verified; unsupported combinations fail clearly | `tests/integration.zig` (`documented experimental automatic-HTTPS config example validates only on general -Dacme-experimental builds (#837)` wired into both `integration_acme_smoke_filters` and `integration_smoke_filters` in `build.zig`, `native TLS listener check rejects ACME on native builds even without credentials`); `run-acme-local-ca.sh all` with `ACME_REQUIRE_H3=1` | pass (config/profile gate); blocked (retained H3 workflow artifact) | PR #993 HEAD; `acme-local-ca.yml` |
| 6. Docs and `docs/SUPPORT_MATRIX.md` claim only validated maturity; no stable promotion solely from unit tests | `docs/SUPPORT_MATRIX.md` (`experimental`), `docs/TLS_DEPENDENCY_POLICY.md`, `docs/CONFIGURATION.md`, `docs/DEPLOYMENT.md`, `docs/RELEASE_CHECKLIST.md`, `CHANGELOG.md` | pass | PR #993 HEAD |
| 7. Existing manual TLS, reload, and downstream interop suites continue to pass | CI [52895525070](https://github.com/Bare-Systems/Tardigrade/actions/runs/52895525070) (`Integration tests`, `H1/H2 mTLS interop`, `H3 mTLS interop`, `Test general profile native TLS listener`) | pass (rerun on final PR HEAD required) | `32896c7b3` (re-check on new HEAD) |

##### #759 (Parent epic — native ACME and automatic HTTPS — **OPEN**)

| Epic requirement group | Primary evidence | Status |
| --- | --- | --- |
| Native Zig implementation, no OpenSSL/libcrypto (PR #18 behavior restored without reverting PR #654) | `src/acme_test_root.zig`; CI `Production dependency audit (Linux)` | pass |
| Account create/load/persistence, order lifecycle, HTTP-01, TLS-ALPN-01, multi-SNI | #832–#836 tables above; `test-acme -Dacme-experimental` | pass (unit); blocked (retained workflow artifact) |
| Durable atomic storage, credential-generation activation without dropping healthy traffic, renewal/backoff | `src/acme/activate_tests.zig`, `src/acme_renewal.zig`, `run-acme-local-ca.sh a4`/`a5`/`a6` | pass (unit); blocked (retained H3 workflow artifact) |
| Secret handling/zeroization, bounded CA response/retry/nonce handling, fuzz/corpus coverage | `src/acme/json_limits.zig`, `src/acme/transport.zig` (`body size caps...`, `header limits...`), `src/acme/client_tests.zig` (`badNonce` + fuzz), `src/acme/orders_tests.zig` (`oversized certificate response`), `ulimit -c 0` | pass (unit/corpus); blocked (retained workflow artifact) |
| Operator example, staging URL, optional 308 redirect, fail-closed default/appliance builds, support matrix | `docs/CONFIGURATION.md`, `docs/DEPLOYMENT.md`, `docs/SUPPORT_MATRIX.md`, `tests/integration.zig` (`#837` example smoke) | pass |
| Independent local-CA release gate with retained H3-verified artifacts | `.github/workflows/acme-local-ca.yml` + `scripts/interop/validate-acme-results.py` | **blocked** (pending first `main` dispatch with `ACME_REQUIRE_H3=1`) |

## 11. Test plan

- **Deterministic local CA.** An in-process, test-only ACME server written in
  Zig under `test/` (or a pinned Pebble in the interop job, outside the
  shipping graph, consistent with `TLS_DEPENDENCY_POLICY.md`: foreign
  implementations are allowed in interop scopes only). It serves HTTPS with
  its own root, issues from a fixed test intermediate, and can be scripted to
  inject: `badNonce`, 429 + `Retry-After`, authz `invalid`, slow/hanging
  responses, oversized bodies, cross-host URLs, redirects, wrong-key certs,
  wrong-SAN certs, expired/not-yet-valid certs, truncated chains.
- **No real CA in CI.** Let's Encrypt (production or staging) is never
  contacted by any automated job. A manual, opt-in, documented staging
  smoke runs only from a human-triggered workflow and is not a release gate
  dependency.
- **Unit and property tests.** JWS/JWK vectors from RFC 7515 Appendix A.3
  and RFC 8555 examples; thumbprint vector from RFC 7638; CSR round trip
  parsed by `pki.x509`; backoff arithmetic and jitter bounds; due-window
  logic including short-lived certs; state-dir permission checks.
- **Lifecycle tests.** Kill/restart at every state-machine edge resumes or
  cleanly discards; restart during a CA outage still serves the persisted
  cert before any network call; cancellation during poll; reload with
  changed names.
- **Credential-generation tests.** An in-flight handshake across a publish
  completes on the old generation; a new handshake gets the new one; **one
  publish is observed by H1, H2 and H3** through the shared provider; a
  failed verification publishes nothing and bumps no generation; publishing
  group B retains group A; handshake throughput during a stalled CA is
  unchanged (no lock coupling).
- **TLS client interoperability.** `openssl s_client`, curl, and the in-tree
  native client connect to an ACME-issued test cert with correct SNI and
  validate it against the test root (interop-scope tools only).
- **Negative and fuzz.** Fuzz targets: directory JSON, order/authz JSON,
  `Link`/`Retry-After`/`Replay-Nonce` header parsing, PEM chain download,
  challenge-token path, config grammar. Each follows `docs/FUZZ_CAMPAIGN.md`
  and `CRYPTO_FUZZ_CONTRACT.md` conventions. Negative suite for every row in
  §6.3 and §6.4.
- **Secret hygiene.** A test captures all log and metric output of a full
  issuance and asserts no PEM markers, no nonce, no key authorization, no
  `Authorization`-like material.
- **Gate tests.** Default release builds (`zig build` without
  `-Dacme-experimental`) and every `appliance`-profile build continue to reject
  `automatic_https` / `TARDIGRADE_TLS_ACME_ENABLED=true` deterministically with
  exit code 2. Only general-profile builds explicitly compiled with
  `-Dacme-experimental` accept validated configurations. Future promotion out of
  `experimental` / default-off requires a separate policy decision backed by
  retained `ACME_REQUIRE_H3=1` `acme-local-ca.yml` artifacts.

## 12. Open questions

Q3 is resolved (§8.0). The rest do not block A2–A3 but need an owner decision before A7.

1. **Terms of service.** Silent `termsOfServiceAgreed: true` is
   acceptance on the operator's behalf. Recommend a required
   `TARDIGRADE_TLS_ACME_AGREE_TOS=true` with the CA's terms URL logged.
2. **Staging vs production default.** §4.1 keeps production for continuity.
   Alternative: require the directory URL explicitly. Recommend keeping the
   default but logging the chosen directory at startup.
3. ~~Port 80 requirement~~ — **resolved in §8.0** (dedicated challenge
   listener). Remaining sub-question: whether a future release should allow
   a challenge-less deployment using only DNS-01 (out of scope here).
4. **OCSP stapling / must-staple.** Out of scope; ACME-issued certs do
   not request must-staple.
5. **ARI (RFC 9773) renewal hints.** Out of scope for A5; fixed-window
   renewal first.
6. **Multiple replicas sharing a state dir.** Unsupported in v1: one
   process owns a state dir (advisory `flock` on `state_dir/.lock`, fail
   closed if held). Clustered issuance is a separate design.
