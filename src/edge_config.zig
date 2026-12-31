const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const compat = @import("zig_compat");
const http = @import("http.zig");
const gaccept = @import("gateway_accept.zig");
const tls_core = @import("tls_core");

const encrypted_stream = tls_core.encrypted_stream;

var active_file_overrides: ?*const http.config_file.Overrides = null;
var active_secret_overrides: ?*const http.secrets.Overrides = null;

pub const UpstreamLbAlgorithm = enum {
    round_robin,
    least_connections,
    ip_hash,
    generic_hash,
    random_two_choices,

    pub fn parse(value: []const u8) ?UpstreamLbAlgorithm {
        if (std.ascii.eqlIgnoreCase(value, "round_robin") or std.ascii.eqlIgnoreCase(value, "round-robin")) return .round_robin;
        if (std.ascii.eqlIgnoreCase(value, "least_connections") or std.ascii.eqlIgnoreCase(value, "least-connections")) return .least_connections;
        if (std.ascii.eqlIgnoreCase(value, "ip_hash") or std.ascii.eqlIgnoreCase(value, "ip-hash")) return .ip_hash;
        if (std.ascii.eqlIgnoreCase(value, "generic_hash") or std.ascii.eqlIgnoreCase(value, "generic-hash")) return .generic_hash;
        if (std.ascii.eqlIgnoreCase(value, "random_two_choices") or std.ascii.eqlIgnoreCase(value, "random-two-choices")) return .random_two_choices;
        return null;
    }
};

pub const ProxyProtocolMode = enum {
    off,
    auto,
    v1,
    v2,

    pub fn parse(value: []const u8) ?ProxyProtocolMode {
        if (std.ascii.eqlIgnoreCase(value, "off")) return .off;
        if (std.ascii.eqlIgnoreCase(value, "auto")) return .auto;
        if (std.ascii.eqlIgnoreCase(value, "v1")) return .v1;
        if (std.ascii.eqlIgnoreCase(value, "v2")) return .v2;
        return null;
    }
};

pub const ProxyStreamingMode = enum {
    off,
    response,
    full,

    pub fn parse(value: []const u8) ?ProxyStreamingMode {
        if (std.ascii.eqlIgnoreCase(value, "off") or std.ascii.eqlIgnoreCase(value, "buffered")) return .off;
        if (std.ascii.eqlIgnoreCase(value, "response") or std.ascii.eqlIgnoreCase(value, "responses")) return .response;
        if (std.ascii.eqlIgnoreCase(value, "full") or std.ascii.eqlIgnoreCase(value, "request_response") or std.ascii.eqlIgnoreCase(value, "request-response")) return .full;
        return null;
    }

    pub fn responseStreamingEnabled(self: ProxyStreamingMode) bool {
        return self == .response or self == .full;
    }

    pub fn requestStreamingEnabled(self: ProxyStreamingMode) bool {
        return self == .full;
    }
};

/// Preferred application protocol for HTTPS upstream connections (#145).
/// `http1` requires HTTP/1.1 via ALPN, `h2` requires HTTP/2 via ALPN, and
/// `auto` prefers h2 while allowing HTTP/1.1 fallback. Only applies to TLS
/// upstreams (ALPN requires TLS).
pub const UpstreamProtocol = enum {
    http1,
    h2,
    auto,
    /// Like `h2` for HTTPS upstreams (ALPN), and additionally speaks
    /// **prior-knowledge cleartext h2c** to plain-HTTP upstreams (#237).
    /// A separate explicit value because cleartext has no negotiation: an
    /// h1-only plain origin would break under it, so `h2`/`auto` must never
    /// imply it.
    h2c,

    pub fn parse(value: []const u8) ?UpstreamProtocol {
        if (std.ascii.eqlIgnoreCase(value, "http1") or std.ascii.eqlIgnoreCase(value, "http/1.1") or std.ascii.eqlIgnoreCase(value, "h1")) return .http1;
        if (std.ascii.eqlIgnoreCase(value, "h2") or std.ascii.eqlIgnoreCase(value, "http2")) return .h2;
        if (std.ascii.eqlIgnoreCase(value, "auto")) return .auto;
        if (std.ascii.eqlIgnoreCase(value, "h2c")) return .h2c;
        return null;
    }

    /// Whether HTTP/2 should be offered via ALPN (HTTPS upstreams).
    pub fn offersH2(self: UpstreamProtocol) bool {
        return self != .http1;
    }

    /// Whether plain-HTTP upstreams speak prior-knowledge cleartext h2c.
    pub fn h2cPriorKnowledge(self: UpstreamProtocol) bool {
        return self == .h2c;
    }
};

/// #368 Slice 3: operator-facing anti-replay mode for the #368 process-local
/// 0-RTT replay store. `disabled` is the safe default: the replay gate stays
/// `.unavailable` and 0-RTT is never accepted. `process_local` guarantees at
/// most one successful 0-RTT claim per replay key per Tardigrade process,
/// during the recording window — it is explicitly not cluster-wide replay
/// protection (see docs/OBSERVABILITY.md). Distinct from
/// `tls_native_resumption_mode`, which governs ordinary PSK/session
/// resumption, not anti-replay.
pub const EarlyDataReplayMode = enum {
    disabled,
    process_local,

    pub fn parse(value: []const u8) ?EarlyDataReplayMode {
        if (std.ascii.eqlIgnoreCase(value, "disabled")) return .disabled;
        if (std.ascii.eqlIgnoreCase(value, "process_local") or std.ascii.eqlIgnoreCase(value, "process-local")) return .process_local;
        return null;
    }
};

pub const EdgeConfig = struct {
    pub const HealthStatusRange = struct {
        min: u16,
        max: u16,

        pub fn contains(self: HealthStatusRange, status_code: u16) bool {
            return status_code >= self.min and status_code <= self.max;
        }
    };
    pub const UpstreamHealthSuccessStatusOverride = struct {
        upstream_base_url: []const u8,
        range: HealthStatusRange,
    };
    pub const HeaderPair = struct {
        name: []const u8,
        value: []const u8,
    };
    pub const TlsSniCert = struct {
        server_name: []const u8,
        cert_path: []const u8,
        key_path: []const u8,
    };
    pub const RewriteRule = http.rewrite.RewriteRule;
    pub const ReturnRule = http.rewrite.ReturnRule;
    pub const ConditionalRule = http.rewrite.ConditionalRule;
    pub const LocationBlock = http.location_router.LocationBlock;
    pub const InternalRedirectRule = struct {
        method: []const u8,
        pattern: []const u8,
        target: []const u8,
    };
    pub const NamedLocation = struct {
        name: []const u8,
        path: []const u8,
    };
    pub const MirrorRule = struct {
        method: []const u8,
        pattern: []const u8,
        target_url: []const u8,
    };
    pub const ServerBlock = struct {
        server_names: [][]const u8,
        doc_root: []const u8,
        try_files: []const u8,
        location_blocks: []LocationBlock,
        tls_cert_path: []const u8,
        tls_key_path: []const u8,
        upstream_base_url: []const u8,
        proxy_pass_chat: []const u8,
        proxy_pass_commands_prefix: []const u8,
        /// Per-server downstream mTLS policy (#763). `null` inherits the
        /// listener-wide `tls_client_*` value; selected by ClientHello SNI.
        tls_client_verify: ?bool = null,
        tls_client_verify_optional: ?bool = null,
        tls_client_ca_path: ?[]const u8 = null,
        tls_client_verify_depth: ?u32 = null,

        pub fn deinit(self: *ServerBlock, allocator: std.mem.Allocator) void {
            if (self.tls_client_ca_path) |p| allocator.free(p);
            for (self.server_names) |name| allocator.free(name);
            allocator.free(self.server_names);
            allocator.free(self.doc_root);
            allocator.free(self.try_files);
            for (self.location_blocks) |*block| block.deinit(allocator);
            allocator.free(self.location_blocks);
            allocator.free(self.tls_cert_path);
            allocator.free(self.tls_key_path);
            allocator.free(self.upstream_base_url);
            allocator.free(self.proxy_pass_chat);
            allocator.free(self.proxy_pass_commands_prefix);
            self.* = undefined;
        }
    };

    /// Effective client-auth policy of one server block (or, for `null`, the
    /// listener-wide settings), inheriting every field the block leaves unset.
    pub fn clientAuthPolicy(self: *const EdgeConfig, block: ?*const ServerBlock) tls_core.client_trust.PolicySpec {
        const verify = if (block) |b| b.tls_client_verify orelse self.tls_client_verify else self.tls_client_verify;
        const optional = if (block) |b| b.tls_client_verify_optional orelse self.tls_client_verify_optional else self.tls_client_verify_optional;
        const ca = if (block) |b| b.tls_client_ca_path orelse self.tls_client_ca_path else self.tls_client_ca_path;
        const depth = if (block) |b| b.tls_client_verify_depth orelse self.tls_client_verify_depth else self.tls_client_verify_depth;
        return .{
            .names = if (block) |b| b.server_names else &.{},
            .mode = if (!verify) .disabled else if (optional) .optional else .required,
            .ca_path = ca,
            .max_path_length = depth,
        };
    }

    /// The policy table for the TLS layer: one spec per server block, in
    /// configuration order — the order routing walks — each matched with
    /// `hostMatchesPatterns` (the routing contract), so a name selects the
    /// same block's policy that its HTTP requests are later routed to. Names
    /// matching no block use the listener-wide settings (`fallback`). Caller
    /// frees `specs`; names borrow from this config.
    pub fn clientAuthPolicies(self: *const EdgeConfig, allocator: std.mem.Allocator) !ClientAuthPolicies {
        var specs = std.ArrayList(tls_core.client_trust.PolicySpec).empty;
        errdefer specs.deinit(allocator);
        for (self.server_blocks) |*block| try specs.append(allocator, self.clientAuthPolicy(block));
        var fallback = self.clientAuthPolicy(null);
        fallback.names = &.{};
        return .{ .fallback = fallback, .specs = try specs.toOwnedSlice(allocator) };
    }

    /// Whether any listener or server-block policy requests client certificates.
    pub fn anyClientAuth(self: *const EdgeConfig) bool {
        if (self.tls_client_verify) return true;
        for (self.server_blocks) |*b| {
            if (b.tls_client_verify orelse false) return true;
        }
        return false;
    }

    /// Load every client-auth policy's CA bundle into a prepared (unpublished)
    /// snapshot of `set`; a bad bundle fails the whole prepare.
    pub fn prepareClientPolicies(self: *const EdgeConfig, set: *tls_core.client_trust.PolicySet) !tls_core.client_trust.PolicySet.Prepared {
        const policies = try self.clientAuthPolicies(set.allocator);
        defer set.allocator.free(policies.specs);
        return set.prepare(policies.fallback, policies.specs, hostMatchesPatterns);
    }

    pub const ClientAuthPolicies = struct {
        fallback: tls_core.client_trust.PolicySpec,
        specs: []tls_core.client_trust.PolicySpec,
    };

    listen_host: []const u8,
    listen_port: u16,
    tls_cert_path: []const u8,
    tls_key_path: []const u8,
    tls_min_version: []const u8,
    tls_max_version: []const u8,
    tls_cipher_list: []const u8,
    tls_cipher_suites: []const u8,
    /// The one exact DNS host name served by the fixed appliance TLS identity
    /// (#392). Required (and strictly validated) in the appliance TLS profile;
    /// not used by the general profile.
    tls_server_name: []const u8,
    tls_sni_certs: []TlsSniCert,
    tls_session_cache_enabled: bool,
    tls_session_cache_size: u32,
    tls_session_timeout_seconds: u32,
    tls_session_tickets_enabled: bool,
    /// #488: native (pure-Zig) TLS/QUIC resumption runtime configuration.
    /// Deliberately distinct from the `tls_session_*`/`tls_session_tickets_*`
    /// fields above, which are retired legacy knobs rejected by native builds.
    /// These settings configure the native TLS-over-TCP and QUIC/H3 engines and
    /// remain separate from those unsupported compatibility fields.
    /// One of "disabled" (default), "stateful", "stateless", "hybrid"; see
    /// `nativeResumptionMode`.
    tls_native_resumption_mode: []const u8,
    tls_native_resumption_ticket_lifetime_seconds: u32,
    /// One of "reusable" (default) or "single_use"; see
    /// `nativeResumptionTicketUsage`.
    tls_native_resumption_ticket_usage: []const u8,
    /// Optional JSON snapshot path for persistent/reloadable native stateless
    /// ticket keys. Empty preserves startup-only ephemeral stateless keys.
    tls_native_ticket_keys_path: []const u8,
    /// #368 Slice 3: anti-replay mode for the process-local 0-RTT replay
    /// store. Distinct from `tls_native_resumption_mode` (ordinary PSK/
    /// session resumption) — see `EarlyDataReplayMode`. Defaults to the safe
    /// `disabled`.
    tls_native_early_data_replay_mode: EarlyDataReplayMode,
    /// Bounded replay-store capacity used only when
    /// `tls_native_early_data_replay_mode` is `process_local`. Must be
    /// nonzero and no greater than `tls_core.early_data_replay.hard_max_entries`
    /// (validated in `validateEarlyDataReplayConfig`). This is capacity only:
    /// the replay recording window/retention always comes from the existing
    /// TLS early-data age-skew/freshness policy, never an independently
    /// configurable replay TTL.
    tls_native_early_data_replay_max_entries: usize,
    tls_ocsp_stapling_enabled: bool,
    tls_ocsp_response_path: []const u8,
    tls_ocsp_auto_refresh: bool,
    tls_ocsp_refresh_interval_ms: u64,
    tls_ocsp_refresh_timeout_ms: u32,
    tls_client_ca_path: []const u8,
    tls_client_verify: bool,
    /// With `tls_client_verify`, accept a handshake that presents no client
    /// certificate (a presented one must still verify). #763
    tls_client_verify_optional: bool,
    tls_client_verify_depth: u32,
    tls_crl_path: []const u8,
    tls_crl_check: bool,
    tls_dynamic_reload_interval_ms: u64,
    tls_acme_enabled: bool,
    tls_acme_cert_dir: []const u8,
    /// ACME directory URL (e.g. Let's Encrypt production or staging).
    tls_acme_directory_url: []const u8,
    /// Comma-separated list of domain names to obtain/renew certificates for.
    tls_acme_domains: [][]const u8,
    /// Contact email for ACME account registration.
    tls_acme_email: []const u8,
    /// Path to the PEM-encoded ECDSA P-256 account private key (created on first run).
    tls_acme_account_key_path: []const u8,
    /// Days before certificate expiry at which renewal is triggered.
    tls_acme_renew_days_before_expiry: u32,
    /// Raw `TARDIGRADE_TLS_ACME_DOMAINS`, including `;` order-group
    /// boundaries (`tls_acme_domains` is the flat name list).
    tls_acme_domains_spec: []const u8,
    /// `TARDIGRADE_TLS_ACME_AGREE_TOS`: operator accepts the CA's terms
    /// (docs/ACME_AUTOMATIC_HTTPS.md §4.1, #832).
    tls_acme_agree_tos: bool,
    /// `TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH`: trust anchors for the ACME
    /// directory server only; empty selects the system bundle.
    tls_acme_ca_bundle_path: []const u8,
    /// `TARDIGRADE_TLS_ACME_CHALLENGES` (CSV): `http-01`, `tls-alpn-01`, or
    /// both in preference order (`http-01,tls-alpn-01` or
    /// `tls-alpn-01,http-01`).
    tls_acme_challenges: []const u8,
    /// `TARDIGRADE_TLS_ACME_EAB_KID` or `_EAB_HMAC_KEY_PATH` was set. External
    /// account binding is reserved and rejected until implemented.
    tls_acme_eab_requested: bool,
    /// `TARDIGRADE_TLS_ACME_HTTP01_LISTEN` (directive `acme_http01_listen`):
    /// `host:port` for the dedicated bounded HTTP-01 challenge listener
    /// (docs/ACME_AUTOMATIC_HTTPS.md §8.0, #881). Startup-fixed; must differ
    /// from the main listener.
    tls_acme_http01_listen: []const u8,
    /// `TARDIGRADE_ACME_TEST_TLS_ALPN_CHALLENGE` (`host:keyAuthorization`):
    /// test-only activation seam (#939) for the native TLS-ALPN-01 challenge
    /// registry, standing in for the order/activation orchestration that is
    /// still a later child -- publishes exactly one challenge at startup so
    /// an external TCP client can exercise the real shipping listener's
    /// exclusive `acme-tls/1` negotiation and credential selection
    /// end-to-end. Only ever read when `tls_acme_enabled` is also set, which
    /// already requires `-Dacme-experimental` on every non-appliance native
    /// build (see the `tls_acme_enabled` validation below); empty disables
    /// it. Never documented as a supported operator-facing directive.
    tls_acme_test_tls_alpn_challenge: []const u8,
    /// `TARDIGRADE_TLS_HTTPS_REDIRECT` (directive `https_redirect`, #884,
    /// design §8.3): optional `308` HTTP->HTTPS redirect served by the
    /// dedicated ACME HTTP-01 listener, for managed hosts only, only once
    /// published. Only valid with `tls_acme_enabled`.
    tls_https_redirect: bool,
    http1_enabled: bool,
    http2_enabled: bool,
    tls_http1_no_alpn_fallback: bool,
    /// Preferred application protocol for HTTPS upstream connections (#145).
    upstream_protocol: UpstreamProtocol,
    /// Verify TLS certificates presented by HTTPS upstream backends (default: true).
    upstream_tls_verify: bool,
    /// Path to a PEM CA bundle used to verify upstream TLS certificates.
    /// When empty, the system default CA bundle is used.
    upstream_tls_ca_bundle: []const u8,
    /// Override the SNI hostname sent to upstream HTTPS backends.
    /// When empty, the hostname from the upstream URL is used.
    upstream_tls_server_name: []const u8,
    /// Path to the PEM client certificate for upstream mTLS connections.
    upstream_tls_client_cert: []const u8,
    /// Path to the PEM client private key for upstream mTLS connections.
    upstream_tls_client_key: []const u8,
    http3_enabled: bool,
    quic_port: u16,
    http3_alt_svc: http.http3_handler.AltSvcMode,
    http3_alt_svc_max_age_seconds: u32,
    http3_enable_0rtt: bool,
    http3_connection_migration: bool,
    http3_retry_policy: http.quic.config.RetryPolicy,
    http3_max_datagram_size: usize,
    /// Optional `SO_RCVBUF`/`SO_SNDBUF` targets for the QUIC listener socket
    /// (#256-D). `0` — the default — leaves the kernel's own sizing alone.
    http3_udp_recv_buffer_bytes: usize,
    http3_udp_send_buffer_bytes: usize,
    /// Whether the QUIC listener runs ECN (#256-E). On by default and safe by
    /// construction — the runtime only turns it on where the kernel can report
    /// received codepoints, and the transport turns it off per path the moment
    /// the peer's feedback stops adding up. The escape hatch exists for hosts
    /// where a middlebox penalises marked traffic outright rather than merely
    /// clearing the marks, which per-path validation cannot detect.
    http3_ecn_enabled: bool,
    /// Debug-only qlog output directory for native QUIC/H3. Empty keeps qlog
    /// disabled; non-empty creates one `*.sqlog` trace per accepted connection.
    http3_qlog_dir: []const u8 = "",
    /// Debug-only NSS keylog output path for native QUIC/H3. Empty keeps TLS
    /// key logging disabled. Non-empty permits packet decryption and must be
    /// handled as sensitive material.
    http3_keylog_path: []const u8 = "",
    proxy_protocol_mode: ProxyProtocolMode,
    /// Gateway identity used in signed upstream trust headers.
    trust_gateway_id: []const u8,
    /// Shared secret used for upstream header signing/verification (empty = disabled).
    trust_shared_secret: []const u8,
    /// Trusted upstream identities accepted when signature verification is enabled.
    trusted_upstream_identities: [][]const u8,
    /// Whether to require signed upstream identity headers on responses.
    trust_require_upstream_identity: bool,
    /// Single-value header a trusted peer sets to the real client IP (e.g.
    /// `CF-Connecting-IP`); consulted before `X-Forwarded-For`. Empty = unused.
    real_ip_header: []const u8 = "",
    upstream_base_url: []const u8,
    upstream_base_urls: [][]const u8,
    upstream_base_url_weights: []u32,
    upstream_backup_base_urls: [][]const u8,
    upstream_chat_base_urls: [][]const u8,
    upstream_chat_base_url_weights: []u32,
    upstream_chat_backup_base_urls: [][]const u8,
    upstream_commands_base_urls: [][]const u8,
    upstream_commands_base_url_weights: []u32,
    upstream_commands_backup_base_urls: [][]const u8,
    upstream_lb_algorithm: UpstreamLbAlgorithm,
    upstream_timeout_ms: u32,
    auth_request_url: []const u8,
    jwt_secret: []const u8,
    jwt_issuer: []const u8,
    jwt_audience: []const u8,
    /// Requests per second per client IP (0 = disabled).
    rate_limit_rps: f64,
    /// Burst capacity for rate limiter.
    rate_limit_burst: u32,
    /// Whether to add security headers to responses.
    security_headers_enabled: bool,
    /// Emit Strict-Transport-Security header on HTTPS responses.
    /// Has no effect when TLS is not configured.
    hsts_enabled: bool,
    /// HSTS max-age in seconds (default: 31536000 = 1 year).
    hsts_max_age: u32,
    /// Include the includeSubDomains directive in the HSTS header.
    hsts_include_subdomains: bool,
    /// Include the preload directive in the HSTS header.
    hsts_preload: bool,
    /// Idempotency cache TTL in seconds (0 = disabled).
    idempotency_ttl_seconds: u32,
    /// Proxy response cache TTL in seconds (0 = disabled).
    proxy_cache_ttl_seconds: u32,
    /// Optional proxy cache path for disk-backed/tiered caching.
    proxy_cache_path: []const u8,
    /// Proxy cache key template, colon-separated tokens:
    /// method,path,payload_sha256,identity,api_version
    proxy_cache_key_template: []const u8,
    /// Additional stale serving window after TTL expiry (seconds).
    proxy_cache_stale_while_revalidate_seconds: u32,
    /// Max time to wait for another request populating the same cache key.
    proxy_cache_lock_timeout_ms: u32,
    /// Proxy cache manager maintenance interval in milliseconds.
    proxy_cache_manager_interval_ms: u64,
    /// Generic `proxy_pass` response-cache per-object byte cap (#901). Caps
    /// the accounted size (body + headers + overhead) of any one entry;
    /// larger responses bypass the cache rather than being truncated.
    proxy_response_cache_max_object_bytes: usize,
    /// Generic `proxy_pass` response-cache entry-count cap (#901).
    proxy_response_cache_max_entries: usize,
    /// Generic `proxy_pass` response-cache aggregate resident-byte cap (#901).
    proxy_response_cache_max_total_bytes: usize,
    /// Bounded count of distinct `Vary: Accept-Encoding` representations
    /// retained per resource (#902), clamped to
    /// `gateway_proxy_cache.hard_max_vary_variants`.
    proxy_response_cache_max_vary_variants: usize,
    /// Bounded disk-tier entry-count cap, independent of the in-memory
    /// `proxy_response_cache_max_entries` (#903). Only meaningful when
    /// `proxy_cache_path` is non-empty.
    proxy_response_cache_disk_max_entries: usize,
    /// Bounded disk-tier aggregate resident-byte cap (#903).
    proxy_response_cache_disk_max_total_bytes: usize,
    /// Stable hash over the config fields that determine route/upstream
    /// identity plus the generic cache's policy knobs, computed once at load
    /// time (#903). A disk-persisted entry recorded under a different
    /// fingerprint than the current process's is never served.
    proxy_response_cache_disk_fingerprint: u64,
    /// Bounds simultaneous single-flight stale-while-revalidate background
    /// refreshes across every cache key (#903).
    proxy_response_cache_revalidation_max_concurrency: u32,
    /// Optional comma-separated ISO country codes to block (requires external country header input).
    geo_blocked_countries: [][]const u8,
    /// Header containing country code provided by external edge/CDN.
    geo_country_header: []const u8,
    /// Additional response headers from add_header directive.
    add_headers: []HeaderPair,
    /// IP access control rules (empty = disabled).
    /// Format: "allow 10.0.0.0/8, deny 0.0.0.0/0"
    access_control_rules: []const u8,
    /// Parsed form of `access_control_rules`, borrowed from the configuration
    /// version that owns this `EdgeConfig` (see `ManagedConfigVersion`).
    ///
    /// Carried on the config — not on `GatewayState` — so a request enforces the
    /// ACL belonging to the exact configuration generation it leased, and so the
    /// rules cannot be freed while that lease is alive. Never owned or freed
    /// here; `deinit` deliberately ignores it.
    parsed_access_control: ?*const http.access_control.AccessControl = null,
    /// Request validation limits.
    request_limits: http.request_limits.RequestLimits,
    /// Basic auth credential hashes (SHA-256 of "user:password", empty = disabled).
    basic_auth_hashes: [][]const u8,
    /// Bearer token hashes (SHA-256 of the raw bearer token, empty = disabled).
    auth_token_hashes: [][]const u8,
    session_ttl_seconds: u32,
    session_max: u32,
    session_store_path: []const u8,
    device_registry_path: []const u8,
    policy_rules_raw: []const u8,
    policy_user_scopes_raw: []const u8,
    policy_approval_routes_raw: []const u8,
    /// Minimum log level (debug, info, warn, error).
    log_level: http.logger.Level,
    /// Optional error log destination path (`stderr` keeps current behavior).
    error_log_path: []const u8,
    /// Optional pid file path.
    pid_file: []const u8,
    /// Optional target user for post-bind privilege drop.
    run_user: []const u8,
    /// Optional target group for post-bind privilege drop.
    run_group: []const u8,
    /// Optional chroot directory applied after bind.
    chroot_dir: []const u8,
    /// Require runtime to be unprivileged after startup.
    require_unprivileged_user: bool,
    /// Optional accepted Host patterns for virtual-host matching.
    server_names: [][]const u8,
    /// Optional per-host server blocks loaded from config file.
    server_blocks: []ServerBlock = &.{},
    /// Optional document root for try_files/static fallback handling.
    doc_root: []const u8,
    /// Optional `try_files` candidate list (comma-separated paths; supports `$uri`).
    try_files: []const u8,
    /// Access log output format (json, plain, custom).
    access_log_format: http.access_log.Format,
    /// Access log custom template when format=custom.
    access_log_template: []const u8,
    /// Minimum status code required to emit access logs (0 = all).
    access_log_min_status: u16,
    /// Access log in-memory buffer size before flush (0 = no buffering).
    access_log_buffer_size: usize,
    /// Optional syslog UDP endpoint (host:port).
    access_log_syslog_udp: []const u8,
    /// Header names (lowercase) that must never appear in log output.
    /// Set via TARDIGRADE_REDACT_HEADERS (comma-separated).
    /// Defaults to the built-in redaction list when empty.
    log_redact_headers: []const []const u8,
    /// Prometheus metrics route path (empty disables the endpoint).
    metrics_path: []const u8,
    /// Require request auth before serving the metrics endpoint.
    metrics_require_auth: bool,
    /// Whether response compression is enabled.
    compression_enabled: bool,
    /// Minimum response body size to compress (bytes).
    compression_min_size: usize,
    /// Whether Brotli response compression is enabled.
    compression_brotli_enabled: bool,
    /// Brotli compression quality [0..11].
    compression_brotli_quality: u32,
    /// Whether to request gzip-compressed upstream responses and gunzip in gateway.
    upstream_gunzip_enabled: bool,
    /// Circuit breaker failure threshold (0 = disabled).
    cb_threshold: u32,
    /// Circuit breaker open timeout in milliseconds before half-open probe.
    cb_timeout_ms: u64,
    /// Number of worker threads for connection handling (0 = auto CPU count).
    worker_threads: u32,
    /// Number of listener shards (parallel accept loops) to start.
    /// When > 1 on a load-balanced reuse-port platform, binds N sockets and
    /// starts one accept loop per shard. 0 or 1 keeps the default
    /// single-listener behavior.
    /// Set via TARDIGRADE_LISTENER_SHARDS.
    listener_shards: u16,
    /// Maximum accepted connections to drain from a ready listener before
    /// returning to the event loop.
    /// Set via TARDIGRADE_ACCEPT_BATCH_LIMIT.
    accept_batch_limit: u32,
    /// Return to the event loop after this many accepts in one readiness turn,
    /// even if the batch cap is higher. 0 disables the extra fairness yield.
    /// Set via TARDIGRADE_ACCEPT_FAIRNESS_YIELD_EVERY.
    accept_fairness_yield_every: u32,
    /// Event-loop backend override (#148). `null` keeps the platform default
    /// (`epoll` on Linux, `kqueue` elsewhere), which is the shipped behavior.
    /// Setting this to `io_uring` opts into the Linux-only readiness-only
    /// `io_uring` poller; if its kernel capabilities cannot be established at
    /// startup the process fails to start rather than silently downgrading to
    /// `epoll`. Set via TARDIGRADE_EVENT_LOOP_BACKEND.
    /// See docs/EVENT_LOOP_BACKENDS.md.
    event_loop_backend: ?http.event_loop.Backend,
    /// Submission-queue depth for the `io_uring` backend. Ignored by the
    /// `epoll`/`kqueue` backends. Set via
    /// TARDIGRADE_EVENT_LOOP_IO_URING_ENTRIES.
    event_loop_io_uring_entries: u16,
    /// Enable master process supervision mode.
    master_process_enabled: bool,
    /// Number of worker processes when master mode is enabled.
    worker_processes: u32,
    /// Enable binary upgrade signaling path (SIGUSR2).
    binary_upgrade_enabled: bool,
    /// Worker recycle interval in seconds (0 = disabled).
    worker_recycle_seconds: u32,
    /// Optional cpu affinity list (`0,1,2`) for worker role pinning.
    worker_cpu_affinity: []const u8,
    /// Maximum queued accepted connections waiting for workers.
    worker_queue_size: usize,
    /// Maximum connections queued per individual worker thread (0 = no per-worker limit).
    /// When all worker queues are at this depth, new connections are rejected with 503.
    /// Set via TARDIGRADE_WORKER_MAX_QUEUE_DEPTH.
    worker_max_queue_depth: usize,
    /// Dedicated worker threads that execute finite HTTP/2 requests off the
    /// connection frame-reader loop (#866, 0 = auto: half of worker_threads,
    /// minimum 1). Set via TARDIGRADE_H2_REQUEST_WORKER_THREADS.
    h2_request_worker_threads: u32,
    /// Process-wide bound on HTTP/2 request jobs dispatched to the executor
    /// across every connection (#866). Set via
    /// TARDIGRADE_H2_REQUEST_QUEUE_CAPACITY.
    h2_request_queue_capacity: usize,
    /// Graceful shutdown drain timeout in milliseconds (TARDIGRADE_SHUTDOWN_DRAIN_TIMEOUT_MS).
    /// On shutdown signal, tardigrade waits up to this long for in-flight requests to complete
    /// before force-closing any remaining queued connections. 0 force-closes immediately.
    shutdown_drain_timeout_ms: u64,
    /// Desired soft file-descriptor limit (RLIMIT_NOFILE). 0 leaves OS default.
    fd_soft_limit: u64,
    /// Maximum active connections per client IP (0 = unlimited).
    max_connections_per_ip: u32,
    /// Maximum total active client connections across all IPs (0 = unlimited).
    max_active_connections: u32,
    /// Maximum concurrent in-flight HTTP requests across all connections (0 = unlimited).
    /// Distinct from max_active_connections: a single keep-alive connection counts as
    /// one connection but may serve many sequential requests.
    /// Returns 503 when exceeded. Set via TARDIGRADE_MAX_IN_FLIGHT_REQUESTS.
    max_in_flight_requests: u32,
    /// Maximum concurrent WebSocket tunnels (#812). Zero derives the cap from
    /// the descriptor limit (#818). Set via TARDIGRADE_PROXY_WEBSOCKET_MAX_TUNNELS.
    proxy_websocket_max_tunnels: u32 = 0,
    /// Threads that relay established WebSocket tunnels (#818). Zero picks
    /// one per four CPUs, between 1 and 4. Read at startup only. Set via
    /// TARDIGRADE_PROXY_WEBSOCKET_REACTOR_THREADS.
    proxy_websocket_reactor_threads: u32 = 0,
    /// What a hot reload does to WebSocket tunnels whose location sets no
    /// `proxy_websocket_reload` of its own (#812). Read from the configuration
    /// a tunnel was admitted under. Set via TARDIGRADE_PROXY_WEBSOCKET_RELOAD.
    proxy_websocket_reload: http.location_router.WebSocketReloadPolicy = .preserve,
    /// Drain window for `drain` tunnels, likewise overridable per location.
    /// Set via TARDIGRADE_PROXY_WEBSOCKET_RELOAD_TIMEOUT_MS.
    proxy_websocket_reload_timeout_ms: u32 = http.location_router.WebSocketProxy.DEFAULT_RELOAD_TIMEOUT_MS,
    /// Process-wide cap for active long-lived streamed HTTP responses (#841).
    /// Unlike the retired built-in SSE settings, this applies to generic
    /// responses identified from HTTP metadata by the proxy relay.
    proxy_response_stream_max_active: u32 = http.response_stream_lifecycle.DEFAULT_MAX_ACTIVE,
    /// Default reload policy and drain window for admitted response streams.
    proxy_response_stream_reload: http.response_stream_lifecycle.ReloadPolicy = .preserve,
    proxy_response_stream_reload_timeout_ms: u32 = http.response_stream_lifecycle.DEFAULT_RELOAD_TIMEOUT_MS,
    /// Idle keep-alive timeout for client connections (ms, 0 = disabled).
    keep_alive_timeout_ms: u32,
    /// Overall request deadline from first byte received to response fully written (ms, 0 = disabled).
    /// Caps all downstream work (auth, upstream calls, response streaming) for a single request.
    /// Set via TARDIGRADE_REQUEST_TOTAL_TIMEOUT_MS.
    request_total_timeout_ms: u32,
    /// TLS handshake timeout in milliseconds (TARDIGRADE_TLS_HANDSHAKE_TIMEOUT_MS).
    /// Applied as SO_RCVTIMEO before SSL_accept to bound slow or stalled clients.
    /// 0 falls back to keep_alive_timeout_ms. Default: 5000.
    tls_handshake_timeout_ms: u32,
    /// Runtime-effective TLS record-stream watermarks for the native pure-Zig
    /// listener path. Defaults are derived from the fixed record-stream queues.
    tls_buffer_limits: encrypted_stream.BufferLimits,
    /// Downstream write timeout in milliseconds (TARDIGRADE_DOWNSTREAM_WRITE_TIMEOUT_MS).
    /// Applied as SO_SNDTIMEO during response writes; distinct from read timeouts.
    /// 0 = no explicit write deadline. Default: 30000.
    downstream_write_timeout_ms: u32,
    /// Maximum requests served per client connection (0 = unlimited).
    max_requests_per_connection: u32,
    /// Maximum idle connection sessions cached for reuse.
    connection_pool_size: usize,
    /// Maximum in-memory bytes retained per active connection (0 = unlimited).
    max_connection_memory_bytes: usize,
    /// Maximum buffered bytes accepted from an upstream HTTP response body.
    max_buffered_upstream_response_bytes: usize,
    /// Shared proxy body-buffer watermarks and future aggregate hard limits.
    proxy_buffer_limits: http.proxy_buffer_account.Limits,
    /// Proxy streaming policy for data-plane HTTP proxy routes.
    proxy_streaming_mode: ProxyStreamingMode,
    /// Maximum relay buffer used per direction for streaming proxy transfers.
    proxy_stream_buffer_size: usize,
    /// Maximum estimated total connection memory across active clients (0 = unlimited).
    max_total_connection_memory_bytes: usize,
    /// Whether to stream all upstream statuses directly (including non-200) instead of mapping.
    proxy_stream_all_statuses: bool,
    /// Number of upstream attempt retries for proxy requests (minimum 1).
    upstream_retry_attempts: u32,
    /// When true, retries are limited to idempotent HTTP methods (GET, HEAD, PUT, DELETE, OPTIONS, TRACE).
    /// POST and PATCH are never retried when this is enabled (TARDIGRADE_UPSTREAM_RETRY_IDEMPOTENT_ONLY).
    upstream_retry_idempotent_only: bool,
    /// Connect timeout for upstream TCP connections in milliseconds (0 = no limit).
    /// Applied independently of the per-attempt read/write timeout (TARDIGRADE_UPSTREAM_CONNECT_TIMEOUT_MS).
    upstream_connect_timeout_ms: u32,
    /// Maximum time (ms) to wait for the upstream to begin sending a response after the
    /// request is fully sent (0 = disabled, falls back to upstream_timeout_ms).
    /// Only enforced on Unix socket upstreams. Set via TARDIGRADE_UPSTREAM_RESPONSE_TIMEOUT_MS.
    upstream_response_timeout_ms: u32,
    /// Total timeout budget across all upstream attempts for a request (ms, 0 = disabled).
    upstream_timeout_budget_ms: u64,
    /// Keep-alive pooling of plain-HTTP upstream connections (#141). When false,
    /// every proxied request opens a fresh `Connection: close` connection.
    upstream_pool_enabled: bool,
    /// Maximum idle upstream connections cached per origin.
    upstream_pool_max_idle_per_host: usize,
    /// Evict an idle upstream connection after this long unused (ms).
    upstream_pool_idle_timeout_ms: u64,
    /// Hard cap on total upstream connection age (ms, 0 = unlimited).
    upstream_pool_max_lifetime_ms: u64,
    /// Fail-fast cap on concurrently checked-out upstream connections per
    /// origin (0 = unlimited). At the cap, requests get 503 upstream_saturated
    /// instead of opening more connections (#239).
    upstream_pool_max_active_per_host: usize,
    /// Benchmark-only upstream-pool mutex wait counters.
    upstream_pool_lock_metrics: bool,
    /// Passive health threshold: mark upstream as failed after this many failed attempts (0 = disabled).
    upstream_max_fails: u32,
    /// Passive health timeout (ms) for failed upstreams before retry eligibility.
    upstream_fail_timeout_ms: u64,
    /// Active health-check probe interval (ms, 0 = disabled).
    upstream_active_health_interval_ms: u64,
    /// Active health-check probe path.
    upstream_active_health_path: []const u8,
    /// Active health-check per-probe timeout in ms.
    upstream_active_health_timeout_ms: u32,
    /// Consecutive active probe failures required before marking backend unhealthy.
    upstream_active_health_fail_threshold: u32,
    /// Consecutive active probe successes required before clearing unhealthy state.
    upstream_active_health_success_threshold: u32,
    /// Default success-status range used by active health probes.
    upstream_active_health_success_status: HealthStatusRange,
    /// Exact upstream URL overrides for active health probe success-status matching.
    upstream_active_health_success_status_overrides: []UpstreamHealthSuccessStatusOverride,
    /// Slow-start window (ms) for recovered upstreams before receiving full traffic (0 = disabled).
    upstream_slow_start_ms: u64,
    /// Rewrite rules evaluated before route dispatch.
    rewrite_rules: []RewriteRule,
    /// Return rules evaluated after rewrites and before route dispatch.
    return_rules: []ReturnRule,
    /// Conditional inline `if (...) return|rewrite` rules.
    conditional_rules: []ConditionalRule,
    /// Location blocks loaded from env/config for nginx-style route matching.
    location_blocks: []LocationBlock,
    /// Internal redirect rules evaluated before route dispatch.
    internal_redirect_rules: []InternalRedirectRule,
    /// Named location map for redirect targets prefixed with '@'.
    named_locations: []NamedLocation,
    /// Mirror request rules (best-effort asynchronous copies).
    mirror_rules: []MirrorRule,
    proxy_pass_chat: []const u8,
    proxy_pass_commands_prefix: []const u8,
    /// FastCGI upstream endpoint (`host:port`).
    fastcgi_upstream: []const u8,
    /// Additional `fastcgi_param` CGI variables injected into FastCGI requests.
    fastcgi_params: []HeaderPair,
    /// Default index script for directory-style FastCGI requests.
    fastcgi_index: []const u8,
    /// uWSGI upstream endpoint (`host:port`).
    uwsgi_upstream: []const u8,
    /// SCGI upstream endpoint (`host:port`).
    scgi_upstream: []const u8,
    /// gRPC upstream base URL (`http://host:port`).
    grpc_upstream: []const u8,
    /// Memcached endpoint (`host:port`).
    memcached_upstream: []const u8,
    /// SMTP upstream endpoint (`host:port`).
    smtp_upstream: []const u8,
    /// IMAP upstream endpoint (`host:port`).
    imap_upstream: []const u8,
    /// POP3 upstream endpoint (`host:port`).
    pop3_upstream: []const u8,
    /// Generic TCP proxy upstream endpoint (`host:port`).
    tcp_proxy_upstream: []const u8,
    /// Generic UDP proxy upstream endpoint (`host:port`).
    udp_proxy_upstream: []const u8,
    /// Enable stream-module SSL termination mode for stream proxy routes.
    stream_ssl_termination: bool,
    websocket_enabled: bool,
    websocket_idle_timeout_ms: u32,
    websocket_max_frame_size: usize,
    websocket_ping_interval_ms: u32,
    sse_enabled: bool,
    sse_max_events_per_topic: usize,
    sse_poll_interval_ms: u32,
    sse_max_backlog: u32,
    sse_idle_timeout_ms: u32,
    approval_store_path: []const u8,
    approval_escalation_webhook: []const u8,
    approval_ttl_ms: i64,
    approval_max_pending_per_identity: u32,
    transcript_store_path: []const u8,
    /// Enable W3C Trace Context propagation and OTLP export (TARDIGRADE_OTEL_ENABLED).
    otel_enabled: bool,
    /// OTLP/HTTP endpoint for span export, e.g. `http://jaeger:4318/v1/traces` (TARDIGRADE_OTEL_ENDPOINT).
    otel_endpoint: []const u8,
    /// Sampling rate as an integer percentage 0-100; 100 = sample everything (TARDIGRADE_OTEL_SAMPLE_RATE).
    otel_sample_rate: u32,
    /// Hostname for DNS A/AAAA-based upstream discovery (TARDIGRADE_UPSTREAM_DNS_DISCOVERY_HOST).
    /// When non-empty, Tardigrade periodically resolves this hostname and merges the resulting
    /// addresses into the upstream pool.
    upstream_dns_discovery_host: []const u8,
    /// Port to assign to DNS-discovered upstream addresses (TARDIGRADE_UPSTREAM_DNS_DISCOVERY_PORT).
    upstream_dns_discovery_port: u16,
    /// Whether to use HTTPS for DNS-discovered upstreams (TARDIGRADE_UPSTREAM_DNS_DISCOVERY_TLS).
    upstream_dns_discovery_tls: bool,
    /// How often to re-resolve the discovery hostname in milliseconds (TARDIGRADE_UPSTREAM_DNS_REFRESH_INTERVAL_MS).
    upstream_dns_refresh_interval_ms: u64,
    /// SRV owner name for DNS SRV upstream discovery, e.g. `_api._tcp.service.internal`
    /// (TARDIGRADE_UPSTREAM_SRV_NAME). Takes precedence over the A/AAAA host (#766).
    upstream_srv_name: []const u8,
    /// Use HTTPS for SRV-discovered upstreams (TARDIGRADE_UPSTREAM_SRV_TLS).
    upstream_srv_tls: bool,
    /// Lower bound of the TTL-derived SRV refresh interval (TARDIGRADE_UPSTREAM_SRV_MIN_REFRESH_MS).
    upstream_srv_min_refresh_ms: u64,
    /// How long the last good SRV set survives DNS failure (TARDIGRADE_UPSTREAM_SRV_STALE_MAX_MS).
    upstream_srv_stale_max_ms: u64,
    /// Per-nameserver SRV query timeout (TARDIGRADE_UPSTREAM_SRV_TIMEOUT_MS).
    upstream_srv_timeout_ms: u32,
    /// Comma-separated nameservers for SRV queries; empty uses /etc/resolv.conf
    /// (TARDIGRADE_UPSTREAM_SRV_NAMESERVERS).
    upstream_srv_nameservers: []const u8,

    pub fn deinit(self: *EdgeConfig, allocator: std.mem.Allocator) void {
        allocator.free(self.listen_host);
        allocator.free(self.tls_cert_path);
        allocator.free(self.tls_key_path);
        allocator.free(self.tls_min_version);
        allocator.free(self.tls_max_version);
        allocator.free(self.tls_cipher_list);
        allocator.free(self.tls_cipher_suites);
        allocator.free(self.tls_server_name);
        for (self.tls_sni_certs) |sc| {
            allocator.free(sc.server_name);
            allocator.free(sc.cert_path);
            allocator.free(sc.key_path);
        }
        allocator.free(self.tls_sni_certs);
        allocator.free(self.tls_native_resumption_mode);
        allocator.free(self.tls_native_resumption_ticket_usage);
        allocator.free(self.tls_native_ticket_keys_path);
        allocator.free(self.tls_ocsp_response_path);
        allocator.free(self.tls_acme_directory_url);
        for (self.tls_acme_domains) |d| allocator.free(d);
        allocator.free(self.tls_acme_domains);
        allocator.free(self.tls_acme_email);
        allocator.free(self.tls_acme_account_key_path);
        allocator.free(self.upstream_tls_ca_bundle);
        allocator.free(self.upstream_tls_server_name);
        allocator.free(self.upstream_tls_client_cert);
        allocator.free(self.upstream_tls_client_key);
        if (self.http3_qlog_dir.ptr != "".ptr) allocator.free(self.http3_qlog_dir);
        if (self.http3_keylog_path.ptr != "".ptr) allocator.free(self.http3_keylog_path);
        allocator.free(self.tls_client_ca_path);
        allocator.free(self.tls_crl_path);
        allocator.free(self.tls_acme_cert_dir);
        allocator.free(self.tls_acme_ca_bundle_path);
        allocator.free(self.tls_acme_domains_spec);
        allocator.free(self.tls_acme_challenges);
        allocator.free(self.tls_acme_http01_listen);
        allocator.free(self.tls_acme_test_tls_alpn_challenge);
        allocator.free(self.trust_gateway_id);
        allocator.free(self.trust_shared_secret);
        for (self.trusted_upstream_identities) |id| allocator.free(id);
        allocator.free(self.trusted_upstream_identities);
        if (self.real_ip_header.ptr != "".ptr) allocator.free(self.real_ip_header);
        allocator.free(self.upstream_base_url);
        for (self.upstream_base_urls) |u| allocator.free(u);
        allocator.free(self.upstream_base_urls);
        allocator.free(self.upstream_base_url_weights);
        for (self.upstream_backup_base_urls) |u| allocator.free(u);
        allocator.free(self.upstream_backup_base_urls);
        for (self.upstream_chat_base_urls) |u| allocator.free(u);
        allocator.free(self.upstream_chat_base_urls);
        allocator.free(self.upstream_chat_base_url_weights);
        for (self.upstream_chat_backup_base_urls) |u| allocator.free(u);
        allocator.free(self.upstream_chat_backup_base_urls);
        for (self.upstream_commands_base_urls) |u| allocator.free(u);
        allocator.free(self.upstream_commands_base_urls);
        allocator.free(self.upstream_commands_base_url_weights);
        for (self.upstream_commands_backup_base_urls) |u| allocator.free(u);
        allocator.free(self.upstream_commands_backup_base_urls);
        allocator.free(self.auth_request_url);
        allocator.free(self.jwt_secret);
        allocator.free(self.jwt_issuer);
        allocator.free(self.jwt_audience);
        allocator.free(self.access_control_rules);
        allocator.free(self.proxy_cache_path);
        allocator.free(self.proxy_cache_key_template);
        for (self.geo_blocked_countries) |c| allocator.free(c);
        allocator.free(self.geo_blocked_countries);
        allocator.free(self.geo_country_header);
        for (self.add_headers) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        allocator.free(self.add_headers);
        for (self.basic_auth_hashes) |h| allocator.free(h);
        allocator.free(self.basic_auth_hashes);
        for (self.auth_token_hashes) |h| allocator.free(h);
        allocator.free(self.auth_token_hashes);
        allocator.free(self.session_store_path);
        allocator.free(self.device_registry_path);
        allocator.free(self.policy_rules_raw);
        allocator.free(self.policy_user_scopes_raw);
        allocator.free(self.policy_approval_routes_raw);
        allocator.free(self.error_log_path);
        allocator.free(self.pid_file);
        allocator.free(self.run_user);
        allocator.free(self.run_group);
        allocator.free(self.chroot_dir);
        for (self.server_names) |name| allocator.free(name);
        allocator.free(self.server_names);
        for (self.server_blocks) |*block| block.deinit(allocator);
        if (self.server_blocks.len > 0) allocator.free(self.server_blocks);
        allocator.free(self.doc_root);
        allocator.free(self.try_files);
        allocator.free(self.access_log_template);
        allocator.free(self.access_log_syslog_udp);
        for (self.log_redact_headers) |name| allocator.free(name);
        allocator.free(self.log_redact_headers);
        allocator.free(self.metrics_path);
        allocator.free(self.worker_cpu_affinity);
        allocator.free(self.upstream_active_health_path);
        for (self.upstream_active_health_success_status_overrides) |entry| {
            allocator.free(entry.upstream_base_url);
        }
        allocator.free(self.upstream_active_health_success_status_overrides);
        for (self.rewrite_rules) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.replacement);
        }
        allocator.free(self.rewrite_rules);
        for (self.return_rules) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.body);
        }
        allocator.free(self.return_rules);
        for (self.conditional_rules) |rule| {
            allocator.free(rule.pattern);
            switch (rule.action) {
                .rewrite => |rw| allocator.free(rw.replacement),
                .returned => |ret| allocator.free(ret.body),
            }
        }
        allocator.free(self.conditional_rules);
        for (self.location_blocks) |*block| {
            block.deinit(allocator);
        }
        allocator.free(self.location_blocks);
        for (self.internal_redirect_rules) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.target);
        }
        allocator.free(self.internal_redirect_rules);
        for (self.named_locations) |entry| {
            allocator.free(entry.name);
            allocator.free(entry.path);
        }
        allocator.free(self.named_locations);
        for (self.mirror_rules) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.target_url);
        }
        allocator.free(self.mirror_rules);
        allocator.free(self.proxy_pass_chat);
        allocator.free(self.proxy_pass_commands_prefix);
        allocator.free(self.fastcgi_upstream);
        for (self.fastcgi_params) |pair| {
            allocator.free(pair.name);
            allocator.free(pair.value);
        }
        allocator.free(self.fastcgi_params);
        allocator.free(self.fastcgi_index);
        allocator.free(self.uwsgi_upstream);
        allocator.free(self.scgi_upstream);
        allocator.free(self.grpc_upstream);
        allocator.free(self.memcached_upstream);
        allocator.free(self.smtp_upstream);
        allocator.free(self.imap_upstream);
        allocator.free(self.pop3_upstream);
        allocator.free(self.tcp_proxy_upstream);
        allocator.free(self.udp_proxy_upstream);
        allocator.free(self.approval_store_path);
        allocator.free(self.approval_escalation_webhook);
        allocator.free(self.transcript_store_path);
        allocator.free(self.otel_endpoint);
        allocator.free(self.upstream_dns_discovery_host);
        allocator.free(self.upstream_srv_name);
        allocator.free(self.upstream_srv_nameservers);
        self.* = undefined;
    }
};

pub fn loadFromEnv(allocator: std.mem.Allocator) !EdgeConfig {
    var secret_overrides = try http.secrets.loadOverrides(allocator);
    defer secret_overrides.deinit(allocator);
    active_secret_overrides = &secret_overrides;
    defer active_secret_overrides = null;

    var file_overrides = try http.config_file.loadOverrides(allocator);
    defer file_overrides.deinit(allocator);
    active_file_overrides = &file_overrides;
    defer active_file_overrides = null;

    const listen_host = envOrDefault(allocator, "TARDIGRADE_LISTEN_HOST", "0.0.0.0") catch unreachable;
    errdefer allocator.free(listen_host);

    const listen_port_str = envOrDefault(allocator, "TARDIGRADE_LISTEN_PORT", "8069") catch unreachable;
    defer allocator.free(listen_port_str);
    const listen_port = try parseConfigPort("listen_port", listen_port_str);

    var tls_cert_path = envOrDefault(allocator, "TARDIGRADE_TLS_CERT_PATH", "") catch unreachable;
    errdefer allocator.free(tls_cert_path);

    var tls_key_path = envOrDefault(allocator, "TARDIGRADE_TLS_KEY_PATH", "") catch unreachable;
    errdefer allocator.free(tls_key_path);
    // The native engine is TLS 1.3-only regardless of this setting; default
    // it to "1.3" so an operator who never touches it gets a config that
    // accurately describes what the engine does, and an explicit override
    // to anything else is caught by validateNativeTlsBuildConfig.
    const tls_min_version = envOrDefault(allocator, "TARDIGRADE_TLS_MIN_VERSION", "1.3") catch unreachable;
    errdefer allocator.free(tls_min_version);
    const tls_max_version = envOrDefault(allocator, "TARDIGRADE_TLS_MAX_VERSION", "1.3") catch unreachable;
    errdefer allocator.free(tls_max_version);
    const tls_cipher_list = envOrDefault(allocator, "TARDIGRADE_TLS_CIPHER_LIST", "") catch unreachable;
    errdefer allocator.free(tls_cipher_list);
    const tls_cipher_suites = envOrDefault(allocator, "TARDIGRADE_TLS_CIPHER_SUITES", "") catch unreachable;
    errdefer allocator.free(tls_cipher_suites);
    const tls_server_name = envOrDefault(allocator, "TARDIGRADE_TLS_SERVER_NAME", "") catch unreachable;
    errdefer allocator.free(tls_server_name);
    const tls_sni_certs_raw = envOrDefault(allocator, "TARDIGRADE_TLS_SNI_CERTS", "") catch unreachable;
    defer allocator.free(tls_sni_certs_raw);
    var tls_sni_certs = try parseTlsSniCerts(allocator, tls_sni_certs_raw);
    errdefer {
        for (tls_sni_certs) |sc| {
            allocator.free(sc.server_name);
            allocator.free(sc.cert_path);
            allocator.free(sc.key_path);
        }
        allocator.free(tls_sni_certs);
    }
    // Session cache/tickets were OpenSSL-terminator-only features that the
    // native engine never constructs; default them off so an operator who
    // never touches these gets an accurate config, and an explicit
    // override to `true` is caught by validateNativeTlsBuildConfig.
    // Native resumption is the separate #488 `tls_native_*` surface below.
    const tls_session_cache_enabled = parseBoolEnv(allocator, "TARDIGRADE_TLS_SESSION_CACHE", false);
    const tls_session_cache_size = parseIntEnv(u32, allocator, "TARDIGRADE_TLS_SESSION_CACHE_SIZE", 20_480);
    const tls_session_timeout_seconds = parseIntEnv(u32, allocator, "TARDIGRADE_TLS_SESSION_TIMEOUT_SECONDS", 300);
    const tls_session_tickets_enabled = parseBoolEnv(allocator, "TARDIGRADE_TLS_SESSION_TICKETS", false);
    // #488: native resumption defaults to disabled/safe regardless of TLS
    // profile — this is a distinct opt-in surface from the OpenSSL-facing
    // `tls_session_*` settings above and is validated deterministically in
    // `validate()`, not silently coerced here.
    const tls_native_resumption_mode = envOrDefault(allocator, "TARDIGRADE_TLS_NATIVE_RESUMPTION_MODE", "disabled") catch unreachable;
    errdefer allocator.free(tls_native_resumption_mode);
    const tls_native_resumption_ticket_lifetime_seconds = parseIntEnv(u32, allocator, "TARDIGRADE_TLS_NATIVE_RESUMPTION_TICKET_LIFETIME_SECONDS", 86_400);
    const tls_native_resumption_ticket_usage = envOrDefault(allocator, "TARDIGRADE_TLS_NATIVE_RESUMPTION_TICKET_USAGE", "reusable") catch unreachable;
    errdefer allocator.free(tls_native_resumption_ticket_usage);
    const tls_native_ticket_keys_path = envOrDefault(allocator, "TARDIGRADE_TLS_NATIVE_TICKET_KEYS_PATH", "") catch unreachable;
    errdefer allocator.free(tls_native_ticket_keys_path);
    // #368 Slice 3: explicit replay mode/capacity — see `EarlyDataReplayMode`
    // and `validateEarlyDataReplayConfig`. An unrecognized mode fails at load
    // time (like `upstream_protocol`). Unlike most numeric settings, capacity
    // deliberately does NOT use the permissive `parseIntEnv` (which silently
    // falls back to the default on parse failure/overflow) — this is a
    // security-sensitive bound, so a malformed value must fail startup, not
    // silently become the default. See `parseEarlyDataReplayMaxEntriesConfig`.
    const tls_native_early_data_replay_mode_str = envOrDefault(allocator, "TARDIGRADE_TLS_NATIVE_EARLY_DATA_REPLAY_MODE", "disabled") catch unreachable;
    defer allocator.free(tls_native_early_data_replay_mode_str);
    const tls_native_early_data_replay_mode = try parseEarlyDataReplayModeConfig(tls_native_early_data_replay_mode_str);
    const tls_native_early_data_replay_max_entries_str = envOrDefault(allocator, "TARDIGRADE_TLS_NATIVE_EARLY_DATA_REPLAY_MAX_ENTRIES", "65536") catch unreachable;
    defer allocator.free(tls_native_early_data_replay_max_entries_str);
    const tls_native_early_data_replay_max_entries = try parseEarlyDataReplayMaxEntriesConfig(tls_native_early_data_replay_max_entries_str);
    const tls_ocsp_stapling_enabled = parseBoolEnv(allocator, "TARDIGRADE_TLS_OCSP_STAPLING", false);
    const tls_ocsp_response_path = envOrDefault(allocator, "TARDIGRADE_TLS_OCSP_RESPONSE_PATH", "") catch unreachable;
    errdefer allocator.free(tls_ocsp_response_path);
    const tls_ocsp_auto_refresh = parseBoolEnv(allocator, "TARDIGRADE_TLS_OCSP_AUTO_REFRESH", false);
    const tls_ocsp_refresh_interval_ms = parseIntEnv(u64, allocator, "TARDIGRADE_TLS_OCSP_REFRESH_INTERVAL_MS", 3_600_000);
    const tls_ocsp_refresh_timeout_ms = parseIntEnv(u32, allocator, "TARDIGRADE_TLS_OCSP_REFRESH_TIMEOUT_MS", 10_000);
    const tls_client_ca_path = envOrDefault(allocator, "TARDIGRADE_TLS_CLIENT_CA_PATH", "") catch unreachable;
    errdefer allocator.free(tls_client_ca_path);
    const tls_client_verify = parseBoolEnv(allocator, "TARDIGRADE_TLS_CLIENT_VERIFY", false);
    const tls_client_verify_optional = parseBoolEnv(allocator, "TARDIGRADE_TLS_CLIENT_VERIFY_OPTIONAL", false);
    const tls_client_verify_depth = parseIntEnv(u32, allocator, "TARDIGRADE_TLS_CLIENT_VERIFY_DEPTH", 3);
    const tls_crl_path = envOrDefault(allocator, "TARDIGRADE_TLS_CRL_PATH", "") catch unreachable;
    errdefer allocator.free(tls_crl_path);
    const tls_crl_check = parseBoolEnv(allocator, "TARDIGRADE_TLS_CRL_CHECK", false);
    // Dynamic file-watching was an OpenSSL-terminator-only feature that the
    // native engine never constructs (native credential rotation is the
    // explicit SIGHUP reload path); default it off so an operator who never
    // touches this gets an accurate config, and an explicit nonzero
    // override is caught by validateNativeTlsBuildConfig.
    const tls_dynamic_reload_interval_ms = parseIntEnv(u64, allocator, "TARDIGRADE_TLS_DYNAMIC_RELOAD_INTERVAL_MS", 0);
    // Automatic-HTTPS grammar (docs/ACME_AUTOMATIC_HTTPS.md §4.1, #832). For
    // each setting the first *present* name wins: the documented
    // `TARDIGRADE_TLS_*` name, then the native config-file directive's
    // normalized name (`acme_state_dir` -> `TARDIGRADE_ACME_STATE_DIR`), then
    // the legacy alias. A stale legacy value therefore cannot override an
    // explicit primary one.
    const tls_acme_enabled = acmeEnvBool(allocator, "TARDIGRADE_TLS_AUTOMATIC_HTTPS", "TARDIGRADE_TLS_ACME_ENABLED", false);
    const tls_acme_cert_dir = acmeEnvOwned(allocator, "TARDIGRADE_TLS_ACME_STATE_DIR", "TARDIGRADE_TLS_ACME_CERT_DIR", "") catch unreachable;
    errdefer allocator.free(tls_acme_cert_dir);
    const tls_acme_directory_url = acmeEnvOwned(allocator, "TARDIGRADE_TLS_ACME_DIRECTORY_URL", "", default_acme_directory_url) catch unreachable;
    errdefer allocator.free(tls_acme_directory_url);
    const tls_acme_domains_spec = acmeEnvOwned(allocator, "TARDIGRADE_TLS_ACME_DOMAINS", "", "") catch unreachable;
    errdefer allocator.free(tls_acme_domains_spec);
    // The flat list is every name; `;` order-group boundaries live only in
    // `tls_acme_domains_spec` and are validated there.
    const tls_acme_domains_flat = try allocator.dupe(u8, tls_acme_domains_spec);
    defer allocator.free(tls_acme_domains_flat);
    std.mem.replaceScalar(u8, tls_acme_domains_flat, ';', ',');
    const tls_acme_domains = try parseCsvValues(allocator, tls_acme_domains_flat);
    errdefer {
        for (tls_acme_domains) |d| allocator.free(d);
        allocator.free(tls_acme_domains);
    }
    const tls_acme_email = acmeEnvOwned(allocator, "TARDIGRADE_TLS_ACME_EMAIL", "", "") catch unreachable;
    errdefer allocator.free(tls_acme_email);
    const tls_acme_account_key_path = acmeEnvOwned(allocator, "TARDIGRADE_TLS_ACME_ACCOUNT_KEY_PATH", "", "") catch unreachable;
    errdefer allocator.free(tls_acme_account_key_path);
    const tls_acme_renew_days_before_expiry = blk: {
        const raw = acmeEnvOwned(allocator, "TARDIGRADE_TLS_ACME_RENEW_DAYS_BEFORE_EXPIRY", "", "") catch unreachable;
        defer allocator.free(raw);
        if (raw.len == 0) break :blk @as(u32, 30);
        // An unparsable value must not silently become the default.
        break :blk std.fmt.parseInt(u32, raw, 10) catch std.math.maxInt(u32);
    };
    const tls_acme_agree_tos = acmeEnvBool(allocator, "TARDIGRADE_TLS_ACME_AGREE_TOS", "", false);
    const tls_acme_ca_bundle_path = acmeEnvOwned(allocator, "TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH", "", "") catch unreachable;
    errdefer allocator.free(tls_acme_ca_bundle_path);
    const tls_acme_challenges = acmeEnvOwned(allocator, "TARDIGRADE_TLS_ACME_CHALLENGES", "", "http-01") catch unreachable;
    errdefer allocator.free(tls_acme_challenges);
    const tls_acme_eab_requested = blk: {
        for ([_][]const u8{ "TARDIGRADE_TLS_ACME_EAB_KID", "TARDIGRADE_TLS_ACME_EAB_HMAC_KEY_PATH" }) |key| {
            const value = acmeEnvOwned(allocator, key, "", "") catch unreachable;
            defer allocator.free(value);
            if (value.len > 0) break :blk true;
        }
        break :blk false;
    };
    const tls_acme_http01_listen = acmeEnvOwned(allocator, "TARDIGRADE_TLS_ACME_HTTP01_LISTEN", "", "0.0.0.0:80") catch unreachable;
    errdefer allocator.free(tls_acme_http01_listen);
    // The synthetic challenge registry is a process-test seam, never an
    // operator feature.  Compile its environment input out of normal and
    // release ACME binaries so an inherited variable cannot authorize an
    // arbitrary host.
    const tls_acme_test_tls_alpn_challenge = if (build_options.acme_tls_alpn_test_hook_enabled)
        acmeEnvOwned(allocator, "TARDIGRADE_ACME_TEST_TLS_ALPN_CHALLENGE", "", "") catch unreachable
    else
        allocator.dupe(u8, "") catch unreachable;
    errdefer allocator.free(tls_acme_test_tls_alpn_challenge);
    // #884 (G8/design §8.3): naming it `TARDIGRADE_TLS_HTTPS_REDIRECT`
    // (not `..._HTTP_REDIRECT`) keeps it consistent with the generic
    // config-file directive alias (`https_redirect` -> `TARDIGRADE_HTTPS_REDIRECT`
    // via `acmeDirectiveAlias`'s mechanical `TARDIGRADE_TLS_X` -> `TARDIGRADE_X`
    // stripping); a `TLS_HTTP_REDIRECT` name would silently never match the
    // directive-derived alias.
    const tls_https_redirect = acmeEnvBool(allocator, "TARDIGRADE_TLS_HTTPS_REDIRECT", "", false);
    const upstream_protocol_str = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_PROTOCOL", "http1") catch unreachable;
    defer allocator.free(upstream_protocol_str);
    const upstream_protocol = try parseUpstreamProtocolConfig(upstream_protocol_str);
    const upstream_tls_verify = parseBoolEnv(allocator, "TARDIGRADE_UPSTREAM_TLS_VERIFY", true);
    const upstream_tls_ca_bundle = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_TLS_CA_BUNDLE", "") catch unreachable;
    errdefer allocator.free(upstream_tls_ca_bundle);
    var upstream_tls_server_name = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_TLS_SERVER_NAME", "") catch unreachable;
    errdefer allocator.free(upstream_tls_server_name);
    // SRV TLS identity (#766): discovered endpoints are dialed by IP, so
    // verification needs an explicit name. Default to the logical service
    // name (the SRV owner name minus `_service._proto.`), not the SRV target.
    if (upstream_tls_server_name.len == 0 and parseBoolEnv(allocator, "TARDIGRADE_UPSTREAM_SRV_TLS", false)) {
        const srv = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_SRV_NAME", "") catch unreachable;
        defer allocator.free(srv);
        const logical = srvLogicalServiceName(srv);
        if (logical.len > 0) {
            allocator.free(upstream_tls_server_name);
            upstream_tls_server_name = allocator.dupe(u8, logical) catch unreachable;
        }
    }
    const upstream_tls_client_cert = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_TLS_CLIENT_CERT", "") catch unreachable;
    errdefer allocator.free(upstream_tls_client_cert);
    const upstream_tls_client_key = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_TLS_CLIENT_KEY", "") catch unreachable;
    errdefer allocator.free(upstream_tls_client_key);
    const http1_enabled = parseBoolEnv(allocator, "TARDIGRADE_HTTP1_ENABLED", true);
    const http2_enabled = parseBoolEnv(allocator, "TARDIGRADE_HTTP2_ENABLED", true);
    const tls_http1_no_alpn_fallback = parseBoolEnv(allocator, "TARDIGRADE_TLS_HTTP1_NO_ALPN_FALLBACK", false);
    const http3_enabled = parseBoolEnv(allocator, "TARDIGRADE_HTTP3_ENABLED", false);
    const quic_port_str = envOrDefault(allocator, "TARDIGRADE_QUIC_PORT", "443") catch unreachable;
    defer allocator.free(quic_port_str);
    const quic_port = try parseConfigPort("quic_port", quic_port_str);
    const http3_alt_svc_str = envOrDefault(allocator, "TARDIGRADE_HTTP3_ALT_SVC", "off") catch unreachable;
    defer allocator.free(http3_alt_svc_str);
    const http3_alt_svc = try parseHttp3AltSvcConfig(http3_alt_svc_str);
    const http3_alt_svc_max_age_seconds = parseIntEnv(u32, allocator, "TARDIGRADE_HTTP3_ALT_SVC_MAX_AGE_SECONDS", 300);
    const http3_enable_0rtt = parseBoolEnv(allocator, "TARDIGRADE_HTTP3_ENABLE_0RTT", false);
    const http3_connection_migration = parseBoolEnv(allocator, "TARDIGRADE_HTTP3_CONNECTION_MIGRATION", false);
    const http3_retry_policy_str = envOrDefault(allocator, "TARDIGRADE_HTTP3_RETRY_POLICY", "off") catch unreachable;
    defer allocator.free(http3_retry_policy_str);
    const http3_retry_policy = try parseHttp3RetryPolicyConfig(http3_retry_policy_str);
    // #256-A/#256-B: the ceiling on the **send** size, owned by
    // `quic.datagram`. This is not the `max_udp_payload_size` this endpoint
    // advertises — that is receive capacity, fixed by the transport's buffers.
    // Nor is it the size on the wire: DPLPMTUD starts every path at
    // `base_size` and raises it only as far as a probe is acknowledged, so
    // this bounds what discovery may find. The transport clamps it into
    // `[base_size, max_size]` and lowers it further whenever the peer
    // advertises smaller receive capacity.
    const http3_max_datagram_size = parseIntEnv(usize, allocator, "TARDIGRADE_HTTP3_MAX_DATAGRAM_SIZE", http.quic.datagram.max_size);
    // #256-D: advisory socket buffer targets for the QUIC listener. `0` (the
    // default) means "leave the kernel's sizing alone", which is what most
    // deployments should do — these exist for hosts whose default receive
    // buffer is small enough to drop datagrams in bursts. A request the
    // kernel refuses or trims is logged and published, never fatal.
    const http3_udp_recv_buffer_bytes = parseIntEnv(usize, allocator, "TARDIGRADE_HTTP3_UDP_RECV_BUFFER_BYTES", 0);
    const http3_udp_send_buffer_bytes = parseIntEnv(usize, allocator, "TARDIGRADE_HTTP3_UDP_SEND_BUFFER_BYTES", 0);
    // #256-E: ECN defaults on. Unlike the buffer knobs it costs nothing to
    // leave enabled — an unsupported platform never marks, and a path that
    // cannot carry markings turns itself off — so this exists to disable it,
    // not to enable it.
    const http3_ecn_enabled = parseBoolEnv(allocator, "TARDIGRADE_HTTP3_ECN", true);
    const http3_qlog_dir = envOrDefault(allocator, "TARDIGRADE_HTTP3_QLOG_DIR", "") catch unreachable;
    errdefer allocator.free(http3_qlog_dir);
    const http3_keylog_path = envOrDefault(allocator, "TARDIGRADE_HTTP3_KEYLOG_PATH", "") catch unreachable;
    errdefer allocator.free(http3_keylog_path);
    const proxy_protocol_mode_str = envOrDefault(allocator, "TARDIGRADE_PROXY_PROTOCOL", "off") catch unreachable;
    defer allocator.free(proxy_protocol_mode_str);
    const proxy_protocol_mode = try parseProxyProtocolModeConfig(proxy_protocol_mode_str);
    const trust_gateway_id = envOrDefault(allocator, "TARDIGRADE_TRUST_GATEWAY_ID", "tardigrade-edge") catch unreachable;
    errdefer allocator.free(trust_gateway_id);
    const trust_shared_secret = envOrDefault(allocator, "TARDIGRADE_TRUST_SHARED_SECRET", "") catch unreachable;
    errdefer allocator.free(trust_shared_secret);
    const trusted_upstream_identities_raw = envOrDefault(allocator, "TARDIGRADE_TRUSTED_UPSTREAM_IDENTITIES", "") catch unreachable;
    defer allocator.free(trusted_upstream_identities_raw);
    const trusted_upstream_identities = try parseCsvValues(allocator, trusted_upstream_identities_raw);
    errdefer {
        for (trusted_upstream_identities) |id| allocator.free(id);
        allocator.free(trusted_upstream_identities);
    }
    const trust_require_upstream_identity_str = envOrDefault(allocator, "TARDIGRADE_TRUST_REQUIRE_UPSTREAM_IDENTITY", "false") catch unreachable;
    defer allocator.free(trust_require_upstream_identity_str);
    const trust_require_upstream_identity = std.mem.eql(u8, trust_require_upstream_identity_str, "true") or std.mem.eql(u8, trust_require_upstream_identity_str, "1");
    const real_ip_header = envOrDefault(allocator, "TARDIGRADE_REAL_IP_HEADER", "") catch unreachable;
    errdefer allocator.free(real_ip_header);

    const upstream_base_url = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_BASE_URL", "http://127.0.0.1:8080") catch unreachable;
    errdefer allocator.free(upstream_base_url);
    const upstream_base_urls_raw = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_BASE_URLS", "") catch unreachable;
    defer allocator.free(upstream_base_urls_raw);
    const upstream_base_urls = try parseCsvValues(allocator, upstream_base_urls_raw);
    errdefer {
        for (upstream_base_urls) |u| allocator.free(u);
        allocator.free(upstream_base_urls);
    }
    const upstream_base_url_weights_raw = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_BASE_URL_WEIGHTS", "") catch unreachable;
    defer allocator.free(upstream_base_url_weights_raw);
    const upstream_base_url_weights = try parseCsvU32Values(allocator, upstream_base_url_weights_raw);
    errdefer allocator.free(upstream_base_url_weights);
    if (upstream_base_url_weights.len > 0 and upstream_base_url_weights.len != upstream_base_urls.len) {
        return error.InvalidUpstreamBaseUrlWeightsCount;
    }
    const upstream_backup_base_urls_raw = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_BACKUP_BASE_URLS", "") catch unreachable;
    defer allocator.free(upstream_backup_base_urls_raw);
    const upstream_backup_base_urls = try parseCsvValues(allocator, upstream_backup_base_urls_raw);
    errdefer {
        for (upstream_backup_base_urls) |u| allocator.free(u);
        allocator.free(upstream_backup_base_urls);
    }
    const upstream_chat_base_urls_raw = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_CHAT_BASE_URLS", "") catch unreachable;
    defer allocator.free(upstream_chat_base_urls_raw);
    const upstream_chat_base_urls = try parseCsvValues(allocator, upstream_chat_base_urls_raw);
    errdefer {
        for (upstream_chat_base_urls) |u| allocator.free(u);
        allocator.free(upstream_chat_base_urls);
    }
    const upstream_chat_base_url_weights_raw = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_CHAT_BASE_URL_WEIGHTS", "") catch unreachable;
    defer allocator.free(upstream_chat_base_url_weights_raw);
    const upstream_chat_base_url_weights = try parseCsvU32Values(allocator, upstream_chat_base_url_weights_raw);
    errdefer allocator.free(upstream_chat_base_url_weights);
    if (upstream_chat_base_url_weights.len > 0 and upstream_chat_base_url_weights.len != upstream_chat_base_urls.len) {
        return error.InvalidUpstreamBaseUrlWeightsCount;
    }
    const upstream_chat_backup_base_urls_raw = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_CHAT_BACKUP_BASE_URLS", "") catch unreachable;
    defer allocator.free(upstream_chat_backup_base_urls_raw);
    const upstream_chat_backup_base_urls = try parseCsvValues(allocator, upstream_chat_backup_base_urls_raw);
    errdefer {
        for (upstream_chat_backup_base_urls) |u| allocator.free(u);
        allocator.free(upstream_chat_backup_base_urls);
    }
    const upstream_commands_base_urls_raw = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_COMMANDS_BASE_URLS", "") catch unreachable;
    defer allocator.free(upstream_commands_base_urls_raw);
    const upstream_commands_base_urls = try parseCsvValues(allocator, upstream_commands_base_urls_raw);
    errdefer {
        for (upstream_commands_base_urls) |u| allocator.free(u);
        allocator.free(upstream_commands_base_urls);
    }
    const upstream_commands_base_url_weights_raw = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_COMMANDS_BASE_URL_WEIGHTS", "") catch unreachable;
    defer allocator.free(upstream_commands_base_url_weights_raw);
    const upstream_commands_base_url_weights = try parseCsvU32Values(allocator, upstream_commands_base_url_weights_raw);
    errdefer allocator.free(upstream_commands_base_url_weights);
    if (upstream_commands_base_url_weights.len > 0 and upstream_commands_base_url_weights.len != upstream_commands_base_urls.len) {
        return error.InvalidUpstreamBaseUrlWeightsCount;
    }
    const upstream_commands_backup_base_urls_raw = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_COMMANDS_BACKUP_BASE_URLS", "") catch unreachable;
    defer allocator.free(upstream_commands_backup_base_urls_raw);
    const upstream_commands_backup_base_urls = try parseCsvValues(allocator, upstream_commands_backup_base_urls_raw);
    errdefer {
        for (upstream_commands_backup_base_urls) |u| allocator.free(u);
        allocator.free(upstream_commands_backup_base_urls);
    }
    const lb_algo_str = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_LB_ALGORITHM", "round_robin") catch unreachable;
    defer allocator.free(lb_algo_str);
    const upstream_lb_algorithm = try parseUpstreamLbAlgorithmConfig(lb_algo_str);

    const timeout_str = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_TIMEOUT_MS", "10000") catch unreachable;
    defer allocator.free(timeout_str);
    const upstream_timeout_ms = std.fmt.parseInt(u32, timeout_str, 10) catch 10000;
    const auth_request_url = envOrDefault(allocator, "TARDIGRADE_AUTH_REQUEST_URL", "") catch unreachable;
    errdefer allocator.free(auth_request_url);
    const jwt_secret = envOrDefault(allocator, "TARDIGRADE_JWT_SECRET", "") catch unreachable;
    errdefer allocator.free(jwt_secret);
    const jwt_issuer = envOrDefault(allocator, "TARDIGRADE_JWT_ISSUER", "") catch unreachable;
    errdefer allocator.free(jwt_issuer);
    const jwt_audience = envOrDefault(allocator, "TARDIGRADE_JWT_AUDIENCE", "") catch unreachable;
    errdefer allocator.free(jwt_audience);

    const rate_rps_str = envOrDefault(allocator, "TARDIGRADE_RATE_LIMIT_RPS", "10") catch unreachable;
    defer allocator.free(rate_rps_str);
    const rate_limit_rps = std.fmt.parseFloat(f64, rate_rps_str) catch 10.0;

    const rate_burst_str = envOrDefault(allocator, "TARDIGRADE_RATE_LIMIT_BURST", "20") catch unreachable;
    defer allocator.free(rate_burst_str);
    const rate_limit_burst = std.fmt.parseInt(u32, rate_burst_str, 10) catch 20;

    const sec_headers_str = envOrDefault(allocator, "TARDIGRADE_SECURITY_HEADERS", "true") catch unreachable;
    defer allocator.free(sec_headers_str);
    const security_headers_enabled = std.mem.eql(u8, sec_headers_str, "true") or std.mem.eql(u8, sec_headers_str, "1");
    const hsts_enabled = parseBoolEnv(allocator, "TARDIGRADE_HSTS_ENABLED", false);
    const hsts_max_age = parseIntEnv(u32, allocator, "TARDIGRADE_HSTS_MAX_AGE", 31536000);
    const hsts_include_subdomains = parseBoolEnv(allocator, "TARDIGRADE_HSTS_INCLUDE_SUBDOMAINS", true);
    const hsts_preload = parseBoolEnv(allocator, "TARDIGRADE_HSTS_PRELOAD", false);

    const idem_ttl_str = envOrDefault(allocator, "TARDIGRADE_IDEMPOTENCY_TTL", "300") catch unreachable;
    defer allocator.free(idem_ttl_str);
    const idempotency_ttl_seconds = std.fmt.parseInt(u32, idem_ttl_str, 10) catch 300;
    const proxy_cache_ttl_str = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_TTL_SECONDS", "0") catch unreachable;
    defer allocator.free(proxy_cache_ttl_str);
    const proxy_cache_ttl_seconds = std.fmt.parseInt(u32, proxy_cache_ttl_str, 10) catch 0;
    const proxy_cache_path = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_PATH", "") catch unreachable;
    errdefer allocator.free(proxy_cache_path);
    const proxy_cache_key_template = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_KEY_TEMPLATE", "method:path:payload_sha256") catch unreachable;
    errdefer allocator.free(proxy_cache_key_template);
    const proxy_cache_stale_str = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_STALE_WHILE_REVALIDATE_SECONDS", "0") catch unreachable;
    defer allocator.free(proxy_cache_stale_str);
    const proxy_cache_stale_while_revalidate_seconds = std.fmt.parseInt(u32, proxy_cache_stale_str, 10) catch 0;
    const proxy_cache_lock_timeout_ms_str = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_LOCK_TIMEOUT_MS", "250") catch unreachable;
    defer allocator.free(proxy_cache_lock_timeout_ms_str);
    const proxy_cache_lock_timeout_ms = std.fmt.parseInt(u32, proxy_cache_lock_timeout_ms_str, 10) catch 250;
    const proxy_cache_manager_interval_ms_str = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_MANAGER_INTERVAL_MS", "30000") catch unreachable;
    defer allocator.free(proxy_cache_manager_interval_ms_str);
    const proxy_cache_manager_interval_ms = std.fmt.parseInt(u64, proxy_cache_manager_interval_ms_str, 10) catch 30_000;
    const proxy_response_cache_max_object_bytes_str = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_MAX_OBJECT_BYTES", "2097152") catch unreachable;
    defer allocator.free(proxy_response_cache_max_object_bytes_str);
    const proxy_response_cache_max_object_bytes = std.fmt.parseInt(usize, proxy_response_cache_max_object_bytes_str, 10) catch 2 * 1024 * 1024;
    const proxy_response_cache_max_entries_str = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_MAX_ENTRIES", "10000") catch unreachable;
    defer allocator.free(proxy_response_cache_max_entries_str);
    const proxy_response_cache_max_entries = std.fmt.parseInt(usize, proxy_response_cache_max_entries_str, 10) catch 10_000;
    const proxy_response_cache_max_total_bytes_str = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_MAX_TOTAL_BYTES", "67108864") catch unreachable;
    defer allocator.free(proxy_response_cache_max_total_bytes_str);
    const proxy_response_cache_max_total_bytes = std.fmt.parseInt(usize, proxy_response_cache_max_total_bytes_str, 10) catch 64 * 1024 * 1024;
    const proxy_response_cache_max_vary_variants_str = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_MAX_VARY_VARIANTS", "8") catch unreachable;
    defer allocator.free(proxy_response_cache_max_vary_variants_str);
    const proxy_response_cache_max_vary_variants = std.fmt.parseInt(usize, proxy_response_cache_max_vary_variants_str, 10) catch 8;
    // #903: bounded disk tier for the generic proxy_pass response cache.
    // `TARDIGRADE_PROXY_CACHE_PATH`/`_STALE_WHILE_REVALIDATE_SECONDS` above
    // already carry the operator-facing path/SWR window (shared with the
    // legacy control-plane cache); these two knobs bound the *new* disk
    // tier's own footprint independently of the in-memory caps above.
    const proxy_response_cache_disk_max_entries_str = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_DISK_MAX_ENTRIES", "2000") catch unreachable;
    defer allocator.free(proxy_response_cache_disk_max_entries_str);
    const proxy_response_cache_disk_max_entries = std.fmt.parseInt(usize, proxy_response_cache_disk_max_entries_str, 10) catch 2000;
    const proxy_response_cache_disk_max_total_bytes_str = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_DISK_MAX_TOTAL_BYTES", "268435456") catch unreachable;
    defer allocator.free(proxy_response_cache_disk_max_total_bytes_str);
    const proxy_response_cache_disk_max_total_bytes = std.fmt.parseInt(usize, proxy_response_cache_disk_max_total_bytes_str, 10) catch 256 * 1024 * 1024;
    // Bounds simultaneous single-flight background revalidations spawned by
    // stale-while-revalidate hits across every key, independent of the
    // per-key single-flight lock (#903).
    const proxy_response_cache_revalidation_max_concurrency_str = envOrDefault(allocator, "TARDIGRADE_PROXY_CACHE_REVALIDATION_MAX_CONCURRENCY", "4") catch unreachable;
    defer allocator.free(proxy_response_cache_revalidation_max_concurrency_str);
    const proxy_response_cache_revalidation_max_concurrency = std.fmt.parseInt(u32, proxy_response_cache_revalidation_max_concurrency_str, 10) catch 4;
    const geo_blocked_countries_raw = envOrDefault(allocator, "TARDIGRADE_GEO_BLOCKED_COUNTRIES", "") catch unreachable;
    defer allocator.free(geo_blocked_countries_raw);
    const geo_blocked_countries = try parseCsvValues(allocator, geo_blocked_countries_raw);
    errdefer {
        for (geo_blocked_countries) |c| allocator.free(c);
        allocator.free(geo_blocked_countries);
    }
    for (geo_blocked_countries) |c| {
        for (c) |ch| {
            if (!std.ascii.isAlphabetic(ch)) return error.InvalidGeoCountryCode;
        }
    }
    const geo_country_header = envOrDefault(allocator, "TARDIGRADE_GEO_COUNTRY_HEADER", "CF-IPCountry") catch unreachable;
    errdefer allocator.free(geo_country_header);
    const add_headers_raw = envOrDefault(allocator, "TARDIGRADE_ADD_HEADERS", "") catch unreachable;
    defer allocator.free(add_headers_raw);
    const add_headers = try parseHeaderPairs(allocator, add_headers_raw);
    errdefer {
        for (add_headers) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        allocator.free(add_headers);
    }
    const access_control_rules = envOrDefault(allocator, "TARDIGRADE_ACCESS_CONTROL", "") catch unreachable;
    errdefer allocator.free(access_control_rules);

    // Request limits
    const max_body_str = envOrDefault(allocator, "TARDIGRADE_MAX_BODY_SIZE", "0") catch unreachable;
    defer allocator.free(max_body_str);
    const max_body_size = std.fmt.parseInt(usize, max_body_str, 10) catch 0;

    const max_uri_str = envOrDefault(allocator, "TARDIGRADE_MAX_URI_LENGTH", "0") catch unreachable;
    defer allocator.free(max_uri_str);
    const max_uri_length = std.fmt.parseInt(usize, max_uri_str, 10) catch 0;

    const max_hdr_count_str = envOrDefault(allocator, "TARDIGRADE_MAX_HEADER_COUNT", "0") catch unreachable;
    defer allocator.free(max_hdr_count_str);
    const max_header_count = std.fmt.parseInt(usize, max_hdr_count_str, 10) catch 0;

    const max_hdr_size_str = envOrDefault(allocator, "TARDIGRADE_MAX_HEADER_SIZE", "0") catch unreachable;
    defer allocator.free(max_hdr_size_str);
    const max_header_size = std.fmt.parseInt(usize, max_hdr_size_str, 10) catch 0;

    const max_hdr_total_str = envOrDefault(allocator, "TARDIGRADE_MAX_HEADERS_TOTAL_SIZE", "0") catch unreachable;
    defer allocator.free(max_hdr_total_str);
    const max_headers_total_size = std.fmt.parseInt(usize, max_hdr_total_str, 10) catch 0;

    const body_timeout_str = envOrDefault(allocator, "TARDIGRADE_BODY_TIMEOUT_MS", "0") catch unreachable;
    defer allocator.free(body_timeout_str);
    const body_timeout_ms = std.fmt.parseInt(u32, body_timeout_str, 10) catch 0;

    const header_timeout_str = envOrDefault(allocator, "TARDIGRADE_HEADER_TIMEOUT_MS", "10000") catch unreachable;
    defer allocator.free(header_timeout_str);
    const header_timeout_ms = std.fmt.parseInt(u32, header_timeout_str, 10) catch 10_000;

    // Basic auth
    const raw_basic_hashes = envOrDefault(allocator, "TARDIGRADE_BASIC_AUTH_HASHES", "") catch unreachable;
    defer allocator.free(raw_basic_hashes);
    const basic_auth_hashes = try parseHashes(allocator, raw_basic_hashes);
    const raw_auth_token_hashes = envOrDefault(allocator, "TARDIGRADE_AUTH_TOKEN_HASHES", "") catch unreachable;
    defer allocator.free(raw_auth_token_hashes);
    const auth_token_hashes = try parseHashes(allocator, raw_auth_token_hashes);
    const session_ttl_seconds = parseIntEnv(u32, allocator, "TARDIGRADE_SESSION_TTL_SECONDS", 3600);
    const session_max = parseIntEnv(u32, allocator, "TARDIGRADE_SESSION_MAX", 128);
    const session_store_path = envOrDefault(allocator, "TARDIGRADE_SESSION_STORE_PATH", "") catch unreachable;
    errdefer allocator.free(session_store_path);
    const device_registry_path = envOrDefault(allocator, "TARDIGRADE_DEVICE_REGISTRY_PATH", "") catch unreachable;
    errdefer allocator.free(device_registry_path);
    const policy_rules_raw = envOrDefault(allocator, "TARDIGRADE_POLICY_RULES", "") catch unreachable;
    errdefer allocator.free(policy_rules_raw);
    const policy_user_scopes_raw = envOrDefault(allocator, "TARDIGRADE_POLICY_USER_SCOPES", "") catch unreachable;
    errdefer allocator.free(policy_user_scopes_raw);
    const policy_approval_routes_raw = envOrDefault(allocator, "TARDIGRADE_POLICY_APPROVAL_ROUTES", "") catch unreachable;
    errdefer allocator.free(policy_approval_routes_raw);

    // Log level
    const log_level_str = envOrDefault(allocator, "TARDIGRADE_LOG_LEVEL", "info") catch unreachable;
    defer allocator.free(log_level_str);
    const log_level = try parseLogLevelConfig(log_level_str);
    const error_log_path = envOrDefault(allocator, "TARDIGRADE_ERROR_LOG_PATH", "") catch unreachable;
    errdefer allocator.free(error_log_path);
    const pid_file = envOrDefault(allocator, "TARDIGRADE_PID_FILE", "") catch unreachable;
    errdefer allocator.free(pid_file);
    const run_user = envOrDefault(allocator, "TARDIGRADE_RUN_USER", "") catch unreachable;
    errdefer allocator.free(run_user);
    const run_group = envOrDefault(allocator, "TARDIGRADE_RUN_GROUP", "") catch unreachable;
    errdefer allocator.free(run_group);
    const chroot_dir = envOrDefault(allocator, "TARDIGRADE_CHROOT_DIR", "") catch unreachable;
    errdefer allocator.free(chroot_dir);
    const require_unprivileged_user = parseBoolEnv(allocator, "TARDIGRADE_REQUIRE_UNPRIVILEGED_USER", false);
    const server_names_raw = envOrDefault(allocator, "TARDIGRADE_SERVER_NAMES", "") catch unreachable;
    defer allocator.free(server_names_raw);
    const server_names = try parseServerNames(allocator, server_names_raw);
    errdefer {
        for (server_names) |name| allocator.free(name);
        allocator.free(server_names);
    }
    const server_blocks_raw = envOrDefault(allocator, "TARDIGRADE_SERVER_BLOCKS", "") catch unreachable;
    defer allocator.free(server_blocks_raw);
    const server_blocks = try parseServerBlocks(allocator, server_blocks_raw);
    errdefer {
        for (server_blocks) |*block| block.deinit(allocator);
        allocator.free(server_blocks);
    }
    try applyServerBlockTlsConfig(allocator, &tls_cert_path, &tls_key_path, &tls_sni_certs, server_blocks);
    const server_block_client_auth_raw = envOrDefault(allocator, "TARDIGRADE_SERVER_BLOCK_CLIENT_AUTH", "") catch unreachable;
    defer allocator.free(server_block_client_auth_raw);
    try applyServerBlockClientAuth(allocator, server_blocks, server_block_client_auth_raw);
    const doc_root = envOrDefault(allocator, "TARDIGRADE_DOC_ROOT", "") catch unreachable;
    errdefer allocator.free(doc_root);
    const try_files = envOrDefault(allocator, "TARDIGRADE_TRY_FILES", "") catch unreachable;
    errdefer allocator.free(try_files);
    const access_log_format_str = envOrDefault(allocator, "TARDIGRADE_ACCESS_LOG_FORMAT", "json") catch unreachable;
    defer allocator.free(access_log_format_str);
    const access_log_format = try parseAccessLogFormatConfig(access_log_format_str);
    const access_log_template = envOrDefault(allocator, "TARDIGRADE_ACCESS_LOG_TEMPLATE", "") catch unreachable;
    errdefer allocator.free(access_log_template);
    const access_log_min_status = parseIntEnv(u16, allocator, "TARDIGRADE_ACCESS_LOG_MIN_STATUS", 0);
    const access_log_buffer_size = parseIntEnv(usize, allocator, "TARDIGRADE_ACCESS_LOG_BUFFER_SIZE", 0);
    const access_log_syslog_udp = envOrDefault(allocator, "TARDIGRADE_ACCESS_LOG_SYSLOG_UDP", "") catch unreachable;
    errdefer allocator.free(access_log_syslog_udp);
    const log_redact_headers_raw = envOrDefault(allocator, "TARDIGRADE_REDACT_HEADERS", "") catch unreachable;
    defer allocator.free(log_redact_headers_raw);
    const log_redact_headers = try parseCsvValues(allocator, log_redact_headers_raw);
    errdefer {
        for (log_redact_headers) |name| allocator.free(name);
        allocator.free(log_redact_headers);
    }
    const metrics_path = envOrDefault(allocator, "TARDIGRADE_METRICS_PATH", "/status/metrics") catch unreachable;
    errdefer allocator.free(metrics_path);
    const metrics_require_auth = parseBoolEnv(allocator, "TARDIGRADE_METRICS_REQUIRE_AUTH", false);

    // Compression
    const comp_enabled_str = envOrDefault(allocator, "TARDIGRADE_COMPRESSION_ENABLED", "true") catch unreachable;
    defer allocator.free(comp_enabled_str);
    const compression_enabled = std.mem.eql(u8, comp_enabled_str, "true") or std.mem.eql(u8, comp_enabled_str, "1");

    const comp_min_str = envOrDefault(allocator, "TARDIGRADE_COMPRESSION_MIN_SIZE", "256") catch unreachable;
    defer allocator.free(comp_min_str);
    const compression_min_size = std.fmt.parseInt(usize, comp_min_str, 10) catch 256;
    const comp_br_enabled_str = envOrDefault(allocator, "TARDIGRADE_COMPRESSION_BROTLI_ENABLED", "false") catch unreachable;
    defer allocator.free(comp_br_enabled_str);
    const compression_brotli_enabled = std.mem.eql(u8, comp_br_enabled_str, "true") or std.mem.eql(u8, comp_br_enabled_str, "1");
    const comp_br_quality_str = envOrDefault(allocator, "TARDIGRADE_COMPRESSION_BROTLI_QUALITY", "5") catch unreachable;
    defer allocator.free(comp_br_quality_str);
    const compression_brotli_quality = std.fmt.parseInt(u32, comp_br_quality_str, 10) catch 5;
    const upstream_gunzip_enabled_str = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_GUNZIP_ENABLED", "true") catch unreachable;
    defer allocator.free(upstream_gunzip_enabled_str);
    const upstream_gunzip_enabled = std.mem.eql(u8, upstream_gunzip_enabled_str, "true") or std.mem.eql(u8, upstream_gunzip_enabled_str, "1");

    // Circuit breaker
    const cb_threshold_str = envOrDefault(allocator, "TARDIGRADE_CB_THRESHOLD", "0") catch unreachable;
    defer allocator.free(cb_threshold_str);
    const cb_threshold = std.fmt.parseInt(u32, cb_threshold_str, 10) catch 0;

    const cb_timeout_str = envOrDefault(allocator, "TARDIGRADE_CB_TIMEOUT_MS", "30000") catch unreachable;
    defer allocator.free(cb_timeout_str);
    const cb_timeout_ms = std.fmt.parseInt(u64, cb_timeout_str, 10) catch 30_000;

    // Worker pool
    const worker_threads_str = envOrDefault(allocator, "TARDIGRADE_WORKER_THREADS", "0") catch unreachable;
    defer allocator.free(worker_threads_str);
    const worker_threads = std.fmt.parseInt(u32, worker_threads_str, 10) catch 0;
    const listener_shards = parseIntEnv(u16, allocator, "TARDIGRADE_LISTENER_SHARDS", 0);
    const accept_batch_limit = @max(parseIntEnv(u32, allocator, "TARDIGRADE_ACCEPT_BATCH_LIMIT", gaccept.default_accept_batch_limit), 1);
    const accept_fairness_yield_every = parseIntEnv(u32, allocator, "TARDIGRADE_ACCEPT_FAIRNESS_YIELD_EVERY", 0);
    const event_loop_backend_str = envOrDefault(allocator, "TARDIGRADE_EVENT_LOOP_BACKEND", "default") catch unreachable;
    defer allocator.free(event_loop_backend_str);
    const event_loop_backend = try parseEventLoopBackendConfig(event_loop_backend_str);
    const event_loop_io_uring_entries = parseIntEnv(
        u16,
        allocator,
        "TARDIGRADE_EVENT_LOOP_IO_URING_ENTRIES",
        http.event_loop.default_io_uring_entries,
    );
    if (event_loop_io_uring_entries < http.event_loop.min_io_uring_entries or
        event_loop_io_uring_entries > http.event_loop.max_io_uring_entries)
    {
        logConfigDiagnostic("config validation failed: event_loop_io_uring_entries must be between {d} and {d}", .{
            http.event_loop.min_io_uring_entries,
            http.event_loop.max_io_uring_entries,
        });
        return error.InvalidConfigValue;
    }
    const master_process_enabled = parseBoolEnv(allocator, "TARDIGRADE_MASTER_PROCESS", false);
    const worker_processes = parseIntEnv(u32, allocator, "TARDIGRADE_WORKER_PROCESSES", 1);
    const binary_upgrade_enabled = parseBoolEnv(allocator, "TARDIGRADE_BINARY_UPGRADE", true);
    const worker_recycle_seconds = parseIntEnv(u32, allocator, "TARDIGRADE_WORKER_RECYCLE_SECONDS", 0);
    const worker_cpu_affinity = envOrDefault(allocator, "TARDIGRADE_WORKER_CPU_AFFINITY", "") catch unreachable;
    errdefer allocator.free(worker_cpu_affinity);

    const worker_queue_str = envOrDefault(allocator, "TARDIGRADE_WORKER_QUEUE_SIZE", "1024") catch unreachable;
    defer allocator.free(worker_queue_str);
    const worker_queue_size = std.fmt.parseInt(usize, worker_queue_str, 10) catch 1024;
    const worker_max_queue_depth = parseIntEnv(usize, allocator, "TARDIGRADE_WORKER_MAX_QUEUE_DEPTH", 0);
    const h2_request_worker_threads = parseIntEnv(u32, allocator, "TARDIGRADE_H2_REQUEST_WORKER_THREADS", 0);
    const h2_request_queue_capacity = @max(parseIntEnv(usize, allocator, "TARDIGRADE_H2_REQUEST_QUEUE_CAPACITY", 256), 1);
    const shutdown_drain_timeout_ms = parseIntEnv(u64, allocator, "TARDIGRADE_SHUTDOWN_DRAIN_TIMEOUT_MS", 30_000);
    const websocket_enabled = parseBoolEnv(allocator, "TARDIGRADE_WEBSOCKET_ENABLED", false);
    const websocket_idle_timeout_ms = parseIntEnv(u32, allocator, "TARDIGRADE_WEBSOCKET_IDLE_TIMEOUT_MS", 30_000);
    const websocket_max_frame_size = parseIntEnv(usize, allocator, "TARDIGRADE_WEBSOCKET_MAX_FRAME_SIZE", 64 * 1024);
    const websocket_ping_interval_ms = parseIntEnv(u32, allocator, "TARDIGRADE_WEBSOCKET_PING_INTERVAL_MS", 15_000);
    const sse_enabled = parseBoolEnv(allocator, "TARDIGRADE_SSE_ENABLED", false);
    const sse_max_events_per_topic = parseIntEnv(usize, allocator, "TARDIGRADE_SSE_MAX_EVENTS_PER_TOPIC", 128);
    const sse_poll_interval_ms = parseIntEnv(u32, allocator, "TARDIGRADE_SSE_POLL_INTERVAL_MS", 250);
    const sse_max_backlog = parseIntEnv(u32, allocator, "TARDIGRADE_SSE_MAX_BACKLOG", 128);
    const sse_idle_timeout_ms = parseIntEnv(u32, allocator, "TARDIGRADE_SSE_IDLE_TIMEOUT_MS", 30_000);
    const approval_store_path = envOrDefault(allocator, "TARDIGRADE_APPROVAL_STORE_PATH", "") catch unreachable;
    errdefer allocator.free(approval_store_path);
    const approval_escalation_webhook = envOrDefault(allocator, "TARDIGRADE_APPROVAL_ESCALATION_WEBHOOK", "") catch unreachable;
    errdefer allocator.free(approval_escalation_webhook);
    const approval_ttl_ms = parseIntEnv(i64, allocator, "TARDIGRADE_APPROVAL_TTL_MS", 300_000);
    const approval_max_pending_per_identity = parseIntEnv(u32, allocator, "TARDIGRADE_APPROVAL_MAX_PENDING_PER_IDENTITY", 0);
    const transcript_store_path = envOrDefault(allocator, "TARDIGRADE_TRANSCRIPT_STORE_PATH", "") catch unreachable;
    errdefer allocator.free(transcript_store_path);
    const otel_enabled = parseBoolEnv(allocator, "TARDIGRADE_OTEL_ENABLED", false);
    const otel_endpoint = envOrDefault(allocator, "TARDIGRADE_OTEL_ENDPOINT", "") catch unreachable;
    errdefer allocator.free(otel_endpoint);
    const otel_sample_rate = parseIntEnv(u32, allocator, "TARDIGRADE_OTEL_SAMPLE_RATE", 100);
    const upstream_dns_discovery_host = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_DNS_DISCOVERY_HOST", "") catch unreachable;
    errdefer allocator.free(upstream_dns_discovery_host);
    const upstream_dns_discovery_port = parseIntEnv(u16, allocator, "TARDIGRADE_UPSTREAM_DNS_DISCOVERY_PORT", 80);
    const upstream_dns_discovery_tls = parseBoolEnv(allocator, "TARDIGRADE_UPSTREAM_DNS_DISCOVERY_TLS", false);
    const upstream_dns_refresh_interval_ms = parseIntEnv(u64, allocator, "TARDIGRADE_UPSTREAM_DNS_REFRESH_INTERVAL_MS", 30_000);
    const upstream_srv_name = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_SRV_NAME", "") catch unreachable;
    errdefer allocator.free(upstream_srv_name);
    const upstream_srv_nameservers = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_SRV_NAMESERVERS", "") catch unreachable;
    errdefer allocator.free(upstream_srv_nameservers);
    // Reject a malformed explicit list at load/reload time (fail closed).
    if (http.dns_srv.parseNameserverList(allocator, upstream_srv_nameservers)) |parsed| {
        allocator.free(parsed);
    } else |_| return error.InvalidConfigValue;
    const upstream_srv_tls = parseBoolEnv(allocator, "TARDIGRADE_UPSTREAM_SRV_TLS", false);
    const upstream_srv_min_refresh_ms = parseIntEnv(u64, allocator, "TARDIGRADE_UPSTREAM_SRV_MIN_REFRESH_MS", 5_000);
    const upstream_srv_stale_max_ms = parseIntEnv(u64, allocator, "TARDIGRADE_UPSTREAM_SRV_STALE_MAX_MS", 300_000);
    const upstream_srv_timeout_ms = parseIntEnv(u32, allocator, "TARDIGRADE_UPSTREAM_SRV_TIMEOUT_MS", 2_000);

    const fd_soft_limit_str = envOrDefault(allocator, "TARDIGRADE_FD_SOFT_LIMIT", "0") catch unreachable;
    defer allocator.free(fd_soft_limit_str);
    const fd_soft_limit = std.fmt.parseInt(u64, fd_soft_limit_str, 10) catch 0;

    const max_conn_ip_str = envOrDefault(allocator, "TARDIGRADE_MAX_CONNECTIONS_PER_IP", "0") catch unreachable;
    defer allocator.free(max_conn_ip_str);
    const limit_conn_ip_str = envOrDefault(allocator, "TARDIGRADE_LIMIT_CONN_PER_IP", "") catch unreachable;
    defer allocator.free(limit_conn_ip_str);
    const max_connections_per_ip = if (limit_conn_ip_str.len > 0)
        (std.fmt.parseInt(u32, limit_conn_ip_str, 10) catch 0)
    else
        (std.fmt.parseInt(u32, max_conn_ip_str, 10) catch 0);

    const max_active_conn_str = envOrDefault(allocator, "TARDIGRADE_MAX_ACTIVE_CONNECTIONS", "0") catch unreachable;
    defer allocator.free(max_active_conn_str);
    const max_active_connections = std.fmt.parseInt(u32, max_active_conn_str, 10) catch 0;

    const max_in_flight_requests = parseIntEnv(u32, allocator, "TARDIGRADE_MAX_IN_FLIGHT_REQUESTS", 0);
    const proxy_websocket_max_tunnels = try parseStrictU32Env(allocator, "TARDIGRADE_PROXY_WEBSOCKET_MAX_TUNNELS", 0, "proxy_websocket_max_tunnels");
    const proxy_websocket_reactor_threads = try parseStrictU32Env(allocator, "TARDIGRADE_PROXY_WEBSOCKET_REACTOR_THREADS", 0, "proxy_websocket_reactor_threads");
    if (proxy_websocket_reactor_threads > max_websocket_reactor_threads) {
        logConfigDiagnostic("config validation failed: proxy_websocket_reactor_threads must be at most {d}, got {d}", .{ max_websocket_reactor_threads, proxy_websocket_reactor_threads });
        return error.InvalidConfigValue;
    }
    const proxy_websocket_reload_str = envOrDefault(allocator, "TARDIGRADE_PROXY_WEBSOCKET_RELOAD", "preserve") catch unreachable;
    defer allocator.free(proxy_websocket_reload_str);
    const proxy_websocket_reload = http.location_router.WebSocketReloadPolicy.parse(proxy_websocket_reload_str) orelse {
        logConfigDiagnostic("config validation failed: proxy_websocket_reload must be one of preserve, drain", .{});
        return error.InvalidConfigValue;
    };
    // Strict: a malformed value must fail config load (and so reject a hot
    // reload) rather than silently become the default, which would publish a
    // generation and start draining open `drain` tunnels (#812).
    const proxy_websocket_reload_timeout_ms = try parseStrictU32Env(allocator, "TARDIGRADE_PROXY_WEBSOCKET_RELOAD_TIMEOUT_MS", http.location_router.WebSocketProxy.DEFAULT_RELOAD_TIMEOUT_MS, "proxy_websocket_reload_timeout_ms");
    const response_stream_config = try responseStreamConfigFromEnv(allocator);

    const keep_alive_timeout_str = envOrDefault(allocator, "TARDIGRADE_KEEP_ALIVE_TIMEOUT_MS", "5000") catch unreachable;
    defer allocator.free(keep_alive_timeout_str);
    const keep_alive_timeout_ms = std.fmt.parseInt(u32, keep_alive_timeout_str, 10) catch 5000;

    const request_total_timeout_ms = parseIntEnv(u32, allocator, "TARDIGRADE_REQUEST_TOTAL_TIMEOUT_MS", 0);
    const tls_handshake_timeout_ms = parseIntEnv(u32, allocator, "TARDIGRADE_TLS_HANDSHAKE_TIMEOUT_MS", 5_000);
    const tls_buffer_limits = try tlsBufferLimitsFromEnv(allocator);
    const downstream_write_timeout_ms = parseIntEnv(u32, allocator, "TARDIGRADE_DOWNSTREAM_WRITE_TIMEOUT_MS", 30_000);

    const max_req_conn_str = envOrDefault(allocator, "TARDIGRADE_MAX_REQUESTS_PER_CONNECTION", "100") catch unreachable;
    defer allocator.free(max_req_conn_str);
    const max_requests_per_connection = std.fmt.parseInt(u32, max_req_conn_str, 10) catch 100;

    const conn_pool_size_str = envOrDefault(allocator, "TARDIGRADE_CONNECTION_POOL_SIZE", "256") catch unreachable;
    defer allocator.free(conn_pool_size_str);
    const connection_pool_size = std.fmt.parseInt(usize, conn_pool_size_str, 10) catch 256;

    const max_conn_mem_str = envOrDefault(allocator, "TARDIGRADE_MAX_CONNECTION_MEMORY_BYTES", "2097152") catch unreachable;
    defer allocator.free(max_conn_mem_str);
    const max_connection_memory_bytes = std.fmt.parseInt(usize, max_conn_mem_str, 10) catch 2 * 1024 * 1024;

    const max_buffered_upstream_resp_str = envOrDefault(allocator, "TARDIGRADE_MAX_BUFFERED_UPSTREAM_RESPONSE_BYTES", "262144") catch unreachable;
    defer allocator.free(max_buffered_upstream_resp_str);
    const max_buffered_upstream_response_bytes = std.fmt.parseInt(usize, max_buffered_upstream_resp_str, 10) catch 256 * 1024;
    const proxy_buffer_defaults = http.proxy_buffer_account.Limits.defaults();
    const proxy_buffer_limits = http.proxy_buffer_account.Limits{
        .per_stream_low_watermark = parseIntEnv(usize, allocator, "TARDIGRADE_PROXY_BUFFER_PER_STREAM_LOW_WATERMARK_BYTES", proxy_buffer_defaults.per_stream_low_watermark),
        .per_stream_high_watermark = parseIntEnv(usize, allocator, "TARDIGRADE_PROXY_BUFFER_PER_STREAM_HIGH_WATERMARK_BYTES", proxy_buffer_defaults.per_stream_high_watermark),
        .per_stream_hard_limit = parseIntEnv(usize, allocator, "TARDIGRADE_PROXY_BUFFER_PER_STREAM_HARD_LIMIT_BYTES", proxy_buffer_defaults.per_stream_hard_limit),
        .per_origin_hard_limit = parseIntEnv(usize, allocator, "TARDIGRADE_PROXY_BUFFER_PER_ORIGIN_HARD_LIMIT_BYTES", proxy_buffer_defaults.per_origin_hard_limit),
        .global_hard_limit = parseIntEnv(usize, allocator, "TARDIGRADE_PROXY_BUFFER_GLOBAL_HARD_LIMIT_BYTES", proxy_buffer_defaults.global_hard_limit),
    };

    const proxy_streaming_mode_str = envOrDefault(allocator, "TARDIGRADE_PROXY_STREAMING_MODE", "off") catch unreachable;
    defer allocator.free(proxy_streaming_mode_str);
    const proxy_streaming_mode = try parseProxyStreamingModeConfig(proxy_streaming_mode_str);
    const proxy_stream_buffer_size = parseIntEnv(usize, allocator, "TARDIGRADE_PROXY_STREAM_BUFFER_SIZE", 16 * 1024);

    const max_total_conn_mem_str = envOrDefault(allocator, "TARDIGRADE_MAX_TOTAL_CONNECTION_MEMORY_BYTES", "0") catch unreachable;
    defer allocator.free(max_total_conn_mem_str);
    const max_total_connection_memory_bytes = std.fmt.parseInt(usize, max_total_conn_mem_str, 10) catch 0;

    const stream_all_statuses_str = envOrDefault(allocator, "TARDIGRADE_PROXY_STREAM_ALL_STATUSES", "false") catch unreachable;
    defer allocator.free(stream_all_statuses_str);
    const proxy_stream_all_statuses = std.mem.eql(u8, stream_all_statuses_str, "true") or std.mem.eql(u8, stream_all_statuses_str, "1");

    const retry_attempts_str = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_RETRY_ATTEMPTS", "1") catch unreachable;
    defer allocator.free(retry_attempts_str);
    const upstream_retry_attempts = @max(std.fmt.parseInt(u32, retry_attempts_str, 10) catch 1, 1);
    const upstream_retry_idempotent_only = parseBoolEnv(allocator, "TARDIGRADE_UPSTREAM_RETRY_IDEMPOTENT_ONLY", true);
    const upstream_connect_timeout_ms = parseIntEnv(u32, allocator, "TARDIGRADE_UPSTREAM_CONNECT_TIMEOUT_MS", 5_000);
    const upstream_response_timeout_ms = parseIntEnv(u32, allocator, "TARDIGRADE_UPSTREAM_RESPONSE_TIMEOUT_MS", 0);

    const timeout_budget_str = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_TIMEOUT_BUDGET_MS", "0") catch unreachable;
    defer allocator.free(timeout_budget_str);
    const upstream_timeout_budget_ms = std.fmt.parseInt(u64, timeout_budget_str, 10) catch 0;

    const upstream_pool_enabled = parseBoolEnv(allocator, "TARDIGRADE_UPSTREAM_POOL_ENABLED", true);
    const upstream_pool_max_idle_per_host = parseIntEnv(usize, allocator, "TARDIGRADE_UPSTREAM_POOL_MAX_IDLE_PER_HOST", 32);
    const upstream_pool_idle_timeout_ms = parseIntEnv(u64, allocator, "TARDIGRADE_UPSTREAM_POOL_IDLE_TIMEOUT_MS", 90_000);
    const upstream_pool_max_lifetime_ms = parseIntEnv(u64, allocator, "TARDIGRADE_UPSTREAM_POOL_MAX_LIFETIME_MS", 0);
    const upstream_pool_max_active_per_host = parseIntEnv(usize, allocator, "TARDIGRADE_UPSTREAM_POOL_MAX_ACTIVE_PER_HOST", 0);
    const upstream_pool_lock_metrics = parseBoolEnv(allocator, "TARDIGRADE_UPSTREAM_POOL_LOCK_METRICS", false);

    const max_fails_str = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_MAX_FAILS", "0") catch unreachable;
    defer allocator.free(max_fails_str);
    const upstream_max_fails = std.fmt.parseInt(u32, max_fails_str, 10) catch 0;

    const fail_timeout_str = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_FAIL_TIMEOUT_MS", "10000") catch unreachable;
    defer allocator.free(fail_timeout_str);
    const upstream_fail_timeout_ms = std.fmt.parseInt(u64, fail_timeout_str, 10) catch 10_000;

    const active_health_interval_str = envOrDefaultAlias(
        allocator,
        "TARDIGRADE_UPSTREAM_PROBE_INTERVAL_MS",
        "TARDIGRADE_UPSTREAM_ACTIVE_PROBE_INTERVAL_MS",
        "0",
    ) catch unreachable;
    defer allocator.free(active_health_interval_str);
    const upstream_active_health_interval_ms = std.fmt.parseInt(u64, active_health_interval_str, 10) catch 0;

    const upstream_active_health_path = envOrDefaultAlias(
        allocator,
        "TARDIGRADE_UPSTREAM_PROBE_PATH",
        "TARDIGRADE_UPSTREAM_ACTIVE_PROBE_PATH",
        "/",
    ) catch unreachable;
    errdefer allocator.free(upstream_active_health_path);

    const active_health_timeout_str = envOrDefaultAlias(
        allocator,
        "TARDIGRADE_UPSTREAM_PROBE_TIMEOUT_MS",
        "TARDIGRADE_UPSTREAM_ACTIVE_PROBE_TIMEOUT_MS",
        "2000",
    ) catch unreachable;
    defer allocator.free(active_health_timeout_str);
    const upstream_active_health_timeout_ms = std.fmt.parseInt(u32, active_health_timeout_str, 10) catch 2000;

    const active_health_fail_threshold_str = envOrDefaultAlias(
        allocator,
        "TARDIGRADE_UPSTREAM_PROBE_FAIL_THRESHOLD",
        "TARDIGRADE_UPSTREAM_ACTIVE_PROBE_FAIL_THRESHOLD",
        "1",
    ) catch unreachable;
    defer allocator.free(active_health_fail_threshold_str);
    const upstream_active_health_fail_threshold = @max(std.fmt.parseInt(u32, active_health_fail_threshold_str, 10) catch 1, 1);

    const active_health_success_threshold_str = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_ACTIVE_PROBE_SUCCESS_THRESHOLD", "1") catch unreachable;
    defer allocator.free(active_health_success_threshold_str);
    const upstream_active_health_success_threshold = @max(std.fmt.parseInt(u32, active_health_success_threshold_str, 10) catch 1, 1);

    const active_health_success_status_str = envOrDefaultAlias(
        allocator,
        "TARDIGRADE_UPSTREAM_PROBE_SUCCESS_STATUS",
        "TARDIGRADE_UPSTREAM_ACTIVE_PROBE_SUCCESS_STATUS",
        "200-299",
    ) catch unreachable;
    defer allocator.free(active_health_success_status_str);
    const upstream_active_health_success_status = parseHealthStatusRange(active_health_success_status_str) catch EdgeConfig.HealthStatusRange{ .min = 200, .max = 299 };

    const active_health_success_status_overrides_raw = envOrDefaultAlias(
        allocator,
        "TARDIGRADE_UPSTREAM_PROBE_SUCCESS_STATUS_OVERRIDES",
        "TARDIGRADE_UPSTREAM_ACTIVE_PROBE_SUCCESS_STATUS_OVERRIDES",
        "",
    ) catch unreachable;
    defer allocator.free(active_health_success_status_overrides_raw);
    const upstream_active_health_success_status_overrides = try parseUpstreamHealthSuccessStatusOverrides(
        allocator,
        active_health_success_status_overrides_raw,
    );
    errdefer {
        for (upstream_active_health_success_status_overrides) |entry| {
            allocator.free(entry.upstream_base_url);
        }
        allocator.free(upstream_active_health_success_status_overrides);
    }

    const slow_start_str = envOrDefault(allocator, "TARDIGRADE_UPSTREAM_SLOW_START_MS", "0") catch unreachable;
    defer allocator.free(slow_start_str);
    const upstream_slow_start_ms = std.fmt.parseInt(u64, slow_start_str, 10) catch 0;
    const rewrite_rules_raw = envOrDefault(allocator, "TARDIGRADE_REWRITE_RULES", "") catch unreachable;
    defer allocator.free(rewrite_rules_raw);
    const rewrite_rules = try parseRewriteRules(allocator, rewrite_rules_raw);
    errdefer {
        for (rewrite_rules) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.replacement);
        }
        allocator.free(rewrite_rules);
    }
    const return_rules_raw = envOrDefault(allocator, "TARDIGRADE_RETURN_RULES", "") catch unreachable;
    defer allocator.free(return_rules_raw);
    const return_rules = try parseReturnRules(allocator, return_rules_raw);
    errdefer {
        for (return_rules) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.body);
        }
        allocator.free(return_rules);
    }
    const conditional_rules_raw = envOrDefault(allocator, "TARDIGRADE_CONDITIONAL_RULES", "") catch unreachable;
    defer allocator.free(conditional_rules_raw);
    const conditional_rules = try parseConditionalRules(allocator, conditional_rules_raw);
    errdefer {
        for (conditional_rules) |rule| {
            allocator.free(rule.pattern);
            switch (rule.action) {
                .rewrite => |rw| allocator.free(rw.replacement),
                .returned => |ret| allocator.free(ret.body),
            }
        }
        allocator.free(conditional_rules);
    }
    const location_blocks_raw = envOrDefault(allocator, "TARDIGRADE_LOCATION_BLOCKS", "") catch unreachable;
    defer allocator.free(location_blocks_raw);
    const location_blocks = try parseLocationBlocks(allocator, location_blocks_raw);
    errdefer {
        for (location_blocks) |*block| {
            block.deinit(allocator);
        }
        allocator.free(location_blocks);
    }
    const location_error_pages_raw = envOrDefault(allocator, "TARDIGRADE_LOCATION_ERROR_PAGES", "") catch unreachable;
    defer allocator.free(location_error_pages_raw);
    try applyLocationErrorPages(allocator, location_blocks, location_error_pages_raw);
    const internal_redirects_raw = envOrDefault(allocator, "TARDIGRADE_INTERNAL_REDIRECT_RULES", "") catch unreachable;
    defer allocator.free(internal_redirects_raw);
    const internal_redirect_rules = try parseInternalRedirectRules(allocator, internal_redirects_raw);
    errdefer {
        for (internal_redirect_rules) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.target);
        }
        allocator.free(internal_redirect_rules);
    }
    const named_locations_raw = envOrDefault(allocator, "TARDIGRADE_NAMED_LOCATIONS", "") catch unreachable;
    defer allocator.free(named_locations_raw);
    const named_locations = try parseNamedLocations(allocator, named_locations_raw);
    errdefer {
        for (named_locations) |entry| {
            allocator.free(entry.name);
            allocator.free(entry.path);
        }
        allocator.free(named_locations);
    }
    // #903: a stable (process-restart-surviving) fingerprint over the
    // config fields that determine route/upstream identity plus the cache
    // policy knobs themselves. A disk-persisted cache entry is only valid
    // for a process whose current fingerprint matches the one recorded when
    // it was written -- any change here (not just an in-process reload
    // generation bump, which resets to 0 every restart and so cannot by
    // itself gate cross-restart validity) invalidates the whole disk tier
    // rather than risk serving a stale representation from a retargeted
    // route/upstream or a shrunk freshness ceiling.
    const proxy_response_cache_disk_fingerprint = computeProxyCacheDiskFingerprint(
        &.{
            location_blocks_raw,
            named_locations_raw,
            location_error_pages_raw,
            upstream_base_url,
            upstream_base_urls_raw,
            upstream_backup_base_urls_raw,
            upstream_chat_base_urls_raw,
            upstream_chat_backup_base_urls_raw,
            upstream_commands_base_urls_raw,
            upstream_commands_backup_base_urls_raw,
        },
        &.{
            @as(u64, proxy_cache_ttl_seconds),
            @as(u64, proxy_cache_stale_while_revalidate_seconds),
            @as(u64, proxy_response_cache_max_object_bytes),
            @as(u64, proxy_response_cache_max_entries),
            @as(u64, proxy_response_cache_max_total_bytes),
            @as(u64, proxy_response_cache_max_vary_variants),
        },
    );
    const mirror_rules_raw = envOrDefault(allocator, "TARDIGRADE_MIRROR_RULES", "") catch unreachable;
    defer allocator.free(mirror_rules_raw);
    const mirror_rules = try parseMirrorRules(allocator, mirror_rules_raw);
    errdefer {
        for (mirror_rules) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.target_url);
        }
        allocator.free(mirror_rules);
    }
    const proxy_pass_chat = envOrDefault(allocator, "TARDIGRADE_PROXY_PASS_CHAT", "") catch unreachable;
    errdefer allocator.free(proxy_pass_chat);
    const proxy_pass_commands_prefix = envOrDefault(allocator, "TARDIGRADE_PROXY_PASS_COMMANDS_PREFIX", "") catch unreachable;
    errdefer allocator.free(proxy_pass_commands_prefix);
    const fastcgi_upstream = envOrDefault(allocator, "TARDIGRADE_FASTCGI_UPSTREAM", "") catch unreachable;
    errdefer allocator.free(fastcgi_upstream);
    const fastcgi_params_raw = envOrDefault(allocator, "TARDIGRADE_FASTCGI_PARAMS", "") catch unreachable;
    defer allocator.free(fastcgi_params_raw);
    const fastcgi_params = try parseFastcgiParams(allocator, fastcgi_params_raw);
    errdefer {
        for (fastcgi_params) |pair| {
            allocator.free(pair.name);
            allocator.free(pair.value);
        }
        allocator.free(fastcgi_params);
    }
    const fastcgi_index = envOrDefault(allocator, "TARDIGRADE_FASTCGI_INDEX", "index.php") catch unreachable;
    errdefer allocator.free(fastcgi_index);
    const uwsgi_upstream = envOrDefault(allocator, "TARDIGRADE_UWSGI_UPSTREAM", "") catch unreachable;
    errdefer allocator.free(uwsgi_upstream);
    const scgi_upstream = envOrDefault(allocator, "TARDIGRADE_SCGI_UPSTREAM", "") catch unreachable;
    errdefer allocator.free(scgi_upstream);
    const grpc_upstream = envOrDefault(allocator, "TARDIGRADE_GRPC_UPSTREAM", "") catch unreachable;
    errdefer allocator.free(grpc_upstream);
    const memcached_upstream = envOrDefault(allocator, "TARDIGRADE_MEMCACHED_UPSTREAM", "") catch unreachable;
    errdefer allocator.free(memcached_upstream);
    const smtp_upstream = envOrDefault(allocator, "TARDIGRADE_SMTP_UPSTREAM", "") catch unreachable;
    errdefer allocator.free(smtp_upstream);
    const imap_upstream = envOrDefault(allocator, "TARDIGRADE_IMAP_UPSTREAM", "") catch unreachable;
    errdefer allocator.free(imap_upstream);
    const pop3_upstream = envOrDefault(allocator, "TARDIGRADE_POP3_UPSTREAM", "") catch unreachable;
    errdefer allocator.free(pop3_upstream);
    const tcp_proxy_upstream = envOrDefault(allocator, "TARDIGRADE_TCP_PROXY_UPSTREAM", "") catch unreachable;
    errdefer allocator.free(tcp_proxy_upstream);
    const udp_proxy_upstream = envOrDefault(allocator, "TARDIGRADE_UDP_PROXY_UPSTREAM", "") catch unreachable;
    errdefer allocator.free(udp_proxy_upstream);
    const stream_ssl_termination = parseBoolEnv(allocator, "TARDIGRADE_STREAM_SSL_TERMINATION", false);

    return .{
        .listen_host = listen_host,
        .listen_port = listen_port,
        .tls_cert_path = tls_cert_path,
        .tls_key_path = tls_key_path,
        .tls_min_version = tls_min_version,
        .tls_max_version = tls_max_version,
        .tls_cipher_list = tls_cipher_list,
        .tls_cipher_suites = tls_cipher_suites,
        .tls_server_name = tls_server_name,
        .tls_sni_certs = tls_sni_certs,
        .tls_session_cache_enabled = tls_session_cache_enabled,
        .tls_session_cache_size = tls_session_cache_size,
        .tls_session_timeout_seconds = tls_session_timeout_seconds,
        .tls_session_tickets_enabled = tls_session_tickets_enabled,
        .tls_native_resumption_mode = tls_native_resumption_mode,
        .tls_native_resumption_ticket_lifetime_seconds = tls_native_resumption_ticket_lifetime_seconds,
        .tls_native_resumption_ticket_usage = tls_native_resumption_ticket_usage,
        .tls_native_ticket_keys_path = tls_native_ticket_keys_path,
        .tls_native_early_data_replay_mode = tls_native_early_data_replay_mode,
        .tls_native_early_data_replay_max_entries = tls_native_early_data_replay_max_entries,
        .tls_ocsp_stapling_enabled = tls_ocsp_stapling_enabled,
        .tls_ocsp_response_path = tls_ocsp_response_path,
        .tls_ocsp_auto_refresh = tls_ocsp_auto_refresh,
        .tls_ocsp_refresh_interval_ms = tls_ocsp_refresh_interval_ms,
        .tls_ocsp_refresh_timeout_ms = tls_ocsp_refresh_timeout_ms,
        .tls_client_ca_path = tls_client_ca_path,
        .tls_client_verify = tls_client_verify,
        .tls_client_verify_optional = tls_client_verify_optional,
        .tls_client_verify_depth = tls_client_verify_depth,
        .tls_crl_path = tls_crl_path,
        .tls_crl_check = tls_crl_check,
        .tls_dynamic_reload_interval_ms = tls_dynamic_reload_interval_ms,
        .tls_acme_enabled = tls_acme_enabled,
        .tls_acme_cert_dir = tls_acme_cert_dir,
        .tls_acme_directory_url = tls_acme_directory_url,
        .tls_acme_domains = tls_acme_domains,
        .tls_acme_email = tls_acme_email,
        .tls_acme_account_key_path = tls_acme_account_key_path,
        .tls_acme_renew_days_before_expiry = tls_acme_renew_days_before_expiry,
        .tls_acme_domains_spec = tls_acme_domains_spec,
        .tls_acme_agree_tos = tls_acme_agree_tos,
        .tls_acme_ca_bundle_path = tls_acme_ca_bundle_path,
        .tls_acme_challenges = tls_acme_challenges,
        .tls_acme_eab_requested = tls_acme_eab_requested,
        .tls_acme_http01_listen = tls_acme_http01_listen,
        .tls_acme_test_tls_alpn_challenge = tls_acme_test_tls_alpn_challenge,
        .tls_https_redirect = tls_https_redirect,
        .http1_enabled = http1_enabled,
        .http2_enabled = http2_enabled,
        .tls_http1_no_alpn_fallback = tls_http1_no_alpn_fallback,
        .upstream_protocol = upstream_protocol,
        .upstream_tls_verify = upstream_tls_verify,
        .upstream_tls_ca_bundle = upstream_tls_ca_bundle,
        .upstream_tls_server_name = upstream_tls_server_name,
        .upstream_tls_client_cert = upstream_tls_client_cert,
        .upstream_tls_client_key = upstream_tls_client_key,
        .http3_enabled = http3_enabled,
        .quic_port = quic_port,
        .http3_alt_svc = http3_alt_svc,
        .http3_alt_svc_max_age_seconds = http3_alt_svc_max_age_seconds,
        .http3_enable_0rtt = http3_enable_0rtt,
        .http3_connection_migration = http3_connection_migration,
        .http3_retry_policy = http3_retry_policy,
        .http3_max_datagram_size = http3_max_datagram_size,
        .http3_udp_recv_buffer_bytes = http3_udp_recv_buffer_bytes,
        .http3_udp_send_buffer_bytes = http3_udp_send_buffer_bytes,
        .http3_ecn_enabled = http3_ecn_enabled,
        .http3_qlog_dir = http3_qlog_dir,
        .http3_keylog_path = http3_keylog_path,
        .proxy_protocol_mode = proxy_protocol_mode,
        .trust_gateway_id = trust_gateway_id,
        .trust_shared_secret = trust_shared_secret,
        .trusted_upstream_identities = trusted_upstream_identities,
        .trust_require_upstream_identity = trust_require_upstream_identity,
        .real_ip_header = real_ip_header,
        .upstream_base_url = upstream_base_url,
        .upstream_base_urls = upstream_base_urls,
        .upstream_base_url_weights = upstream_base_url_weights,
        .upstream_backup_base_urls = upstream_backup_base_urls,
        .upstream_chat_base_urls = upstream_chat_base_urls,
        .upstream_chat_base_url_weights = upstream_chat_base_url_weights,
        .upstream_chat_backup_base_urls = upstream_chat_backup_base_urls,
        .upstream_commands_base_urls = upstream_commands_base_urls,
        .upstream_commands_base_url_weights = upstream_commands_base_url_weights,
        .upstream_commands_backup_base_urls = upstream_commands_backup_base_urls,
        .upstream_lb_algorithm = upstream_lb_algorithm,
        .upstream_timeout_ms = upstream_timeout_ms,
        .auth_request_url = auth_request_url,
        .jwt_secret = jwt_secret,
        .jwt_issuer = jwt_issuer,
        .jwt_audience = jwt_audience,
        .rate_limit_rps = rate_limit_rps,
        .rate_limit_burst = rate_limit_burst,
        .security_headers_enabled = security_headers_enabled,
        .hsts_enabled = hsts_enabled,
        .hsts_max_age = hsts_max_age,
        .hsts_include_subdomains = hsts_include_subdomains,
        .hsts_preload = hsts_preload,
        .idempotency_ttl_seconds = idempotency_ttl_seconds,
        .proxy_cache_ttl_seconds = proxy_cache_ttl_seconds,
        .proxy_cache_path = proxy_cache_path,
        .proxy_cache_key_template = proxy_cache_key_template,
        .proxy_cache_stale_while_revalidate_seconds = proxy_cache_stale_while_revalidate_seconds,
        .proxy_cache_lock_timeout_ms = proxy_cache_lock_timeout_ms,
        .proxy_cache_manager_interval_ms = proxy_cache_manager_interval_ms,
        .proxy_response_cache_max_object_bytes = proxy_response_cache_max_object_bytes,
        .proxy_response_cache_max_entries = proxy_response_cache_max_entries,
        .proxy_response_cache_max_total_bytes = proxy_response_cache_max_total_bytes,
        .proxy_response_cache_max_vary_variants = proxy_response_cache_max_vary_variants,
        .proxy_response_cache_disk_max_entries = proxy_response_cache_disk_max_entries,
        .proxy_response_cache_disk_max_total_bytes = proxy_response_cache_disk_max_total_bytes,
        .proxy_response_cache_disk_fingerprint = proxy_response_cache_disk_fingerprint,
        .proxy_response_cache_revalidation_max_concurrency = proxy_response_cache_revalidation_max_concurrency,
        .geo_blocked_countries = geo_blocked_countries,
        .geo_country_header = geo_country_header,
        .add_headers = add_headers,
        .access_control_rules = access_control_rules,
        .request_limits = .{
            .max_body_size = max_body_size,
            .max_uri_length = max_uri_length,
            .max_header_count = max_header_count,
            .max_header_size = max_header_size,
            .max_headers_total_size = max_headers_total_size,
            .body_timeout_ms = body_timeout_ms,
            .header_timeout_ms = header_timeout_ms,
        },
        .basic_auth_hashes = basic_auth_hashes,
        .auth_token_hashes = auth_token_hashes,
        .session_ttl_seconds = session_ttl_seconds,
        .session_max = session_max,
        .session_store_path = session_store_path,
        .device_registry_path = device_registry_path,
        .policy_rules_raw = policy_rules_raw,
        .policy_user_scopes_raw = policy_user_scopes_raw,
        .policy_approval_routes_raw = policy_approval_routes_raw,
        .log_level = log_level,
        .error_log_path = error_log_path,
        .pid_file = pid_file,
        .run_user = run_user,
        .run_group = run_group,
        .chroot_dir = chroot_dir,
        .require_unprivileged_user = require_unprivileged_user,
        .server_names = server_names,
        .server_blocks = server_blocks,
        .doc_root = doc_root,
        .try_files = try_files,
        .access_log_format = access_log_format,
        .access_log_template = access_log_template,
        .access_log_min_status = access_log_min_status,
        .access_log_buffer_size = access_log_buffer_size,
        .access_log_syslog_udp = access_log_syslog_udp,
        .log_redact_headers = log_redact_headers,
        .metrics_path = metrics_path,
        .metrics_require_auth = metrics_require_auth,
        .compression_enabled = compression_enabled,
        .compression_min_size = compression_min_size,
        .compression_brotli_enabled = compression_brotli_enabled,
        .compression_brotli_quality = compression_brotli_quality,
        .upstream_gunzip_enabled = upstream_gunzip_enabled,
        .cb_threshold = cb_threshold,
        .cb_timeout_ms = cb_timeout_ms,
        .worker_threads = worker_threads,
        .listener_shards = listener_shards,
        .accept_batch_limit = accept_batch_limit,
        .accept_fairness_yield_every = accept_fairness_yield_every,
        .event_loop_backend = event_loop_backend,
        .event_loop_io_uring_entries = event_loop_io_uring_entries,
        .master_process_enabled = master_process_enabled,
        .worker_processes = worker_processes,
        .binary_upgrade_enabled = binary_upgrade_enabled,
        .worker_recycle_seconds = worker_recycle_seconds,
        .worker_cpu_affinity = worker_cpu_affinity,
        .worker_queue_size = worker_queue_size,
        .worker_max_queue_depth = worker_max_queue_depth,
        .h2_request_worker_threads = h2_request_worker_threads,
        .h2_request_queue_capacity = h2_request_queue_capacity,
        .shutdown_drain_timeout_ms = shutdown_drain_timeout_ms,
        .fd_soft_limit = fd_soft_limit,
        .max_connections_per_ip = max_connections_per_ip,
        .max_active_connections = max_active_connections,
        .max_in_flight_requests = max_in_flight_requests,
        .proxy_websocket_max_tunnels = proxy_websocket_max_tunnels,
        .proxy_websocket_reactor_threads = proxy_websocket_reactor_threads,
        .proxy_websocket_reload = proxy_websocket_reload,
        .proxy_websocket_reload_timeout_ms = proxy_websocket_reload_timeout_ms,
        .proxy_response_stream_max_active = response_stream_config.max_active,
        .proxy_response_stream_reload = response_stream_config.reload,
        .proxy_response_stream_reload_timeout_ms = response_stream_config.reload_timeout_ms,
        .keep_alive_timeout_ms = keep_alive_timeout_ms,
        .request_total_timeout_ms = request_total_timeout_ms,
        .tls_handshake_timeout_ms = tls_handshake_timeout_ms,
        .tls_buffer_limits = tls_buffer_limits,
        .downstream_write_timeout_ms = downstream_write_timeout_ms,
        .max_requests_per_connection = max_requests_per_connection,
        .connection_pool_size = connection_pool_size,
        .max_connection_memory_bytes = max_connection_memory_bytes,
        .max_buffered_upstream_response_bytes = max_buffered_upstream_response_bytes,
        .proxy_buffer_limits = proxy_buffer_limits,
        .proxy_streaming_mode = proxy_streaming_mode,
        .proxy_stream_buffer_size = proxy_stream_buffer_size,
        .max_total_connection_memory_bytes = max_total_connection_memory_bytes,
        .proxy_stream_all_statuses = proxy_stream_all_statuses,
        .upstream_retry_attempts = upstream_retry_attempts,
        .upstream_retry_idempotent_only = upstream_retry_idempotent_only,
        .upstream_connect_timeout_ms = upstream_connect_timeout_ms,
        .upstream_response_timeout_ms = upstream_response_timeout_ms,
        .upstream_timeout_budget_ms = upstream_timeout_budget_ms,
        .upstream_pool_enabled = upstream_pool_enabled,
        .upstream_pool_max_idle_per_host = upstream_pool_max_idle_per_host,
        .upstream_pool_idle_timeout_ms = upstream_pool_idle_timeout_ms,
        .upstream_pool_max_lifetime_ms = upstream_pool_max_lifetime_ms,
        .upstream_pool_max_active_per_host = upstream_pool_max_active_per_host,
        .upstream_pool_lock_metrics = upstream_pool_lock_metrics,
        .upstream_max_fails = upstream_max_fails,
        .upstream_fail_timeout_ms = upstream_fail_timeout_ms,
        .upstream_active_health_interval_ms = upstream_active_health_interval_ms,
        .upstream_active_health_path = upstream_active_health_path,
        .upstream_active_health_timeout_ms = upstream_active_health_timeout_ms,
        .upstream_active_health_fail_threshold = upstream_active_health_fail_threshold,
        .upstream_active_health_success_threshold = upstream_active_health_success_threshold,
        .upstream_active_health_success_status = upstream_active_health_success_status,
        .upstream_active_health_success_status_overrides = upstream_active_health_success_status_overrides,
        .upstream_slow_start_ms = upstream_slow_start_ms,
        .rewrite_rules = rewrite_rules,
        .return_rules = return_rules,
        .conditional_rules = conditional_rules,
        .location_blocks = location_blocks,
        .internal_redirect_rules = internal_redirect_rules,
        .named_locations = named_locations,
        .mirror_rules = mirror_rules,
        .proxy_pass_chat = proxy_pass_chat,
        .proxy_pass_commands_prefix = proxy_pass_commands_prefix,
        .fastcgi_upstream = fastcgi_upstream,
        .fastcgi_params = fastcgi_params,
        .fastcgi_index = fastcgi_index,
        .uwsgi_upstream = uwsgi_upstream,
        .scgi_upstream = scgi_upstream,
        .grpc_upstream = grpc_upstream,
        .memcached_upstream = memcached_upstream,
        .smtp_upstream = smtp_upstream,
        .imap_upstream = imap_upstream,
        .pop3_upstream = pop3_upstream,
        .tcp_proxy_upstream = tcp_proxy_upstream,
        .udp_proxy_upstream = udp_proxy_upstream,
        .stream_ssl_termination = stream_ssl_termination,
        .websocket_enabled = websocket_enabled,
        .websocket_idle_timeout_ms = websocket_idle_timeout_ms,
        .websocket_max_frame_size = websocket_max_frame_size,
        .websocket_ping_interval_ms = websocket_ping_interval_ms,
        .sse_enabled = sse_enabled,
        .sse_max_events_per_topic = sse_max_events_per_topic,
        .sse_poll_interval_ms = sse_poll_interval_ms,
        .sse_max_backlog = sse_max_backlog,
        .sse_idle_timeout_ms = sse_idle_timeout_ms,
        .approval_store_path = approval_store_path,
        .approval_escalation_webhook = approval_escalation_webhook,
        .approval_ttl_ms = approval_ttl_ms,
        .approval_max_pending_per_identity = approval_max_pending_per_identity,
        .transcript_store_path = transcript_store_path,
        .otel_enabled = otel_enabled,
        .otel_endpoint = otel_endpoint,
        .otel_sample_rate = otel_sample_rate,
        .upstream_dns_discovery_host = upstream_dns_discovery_host,
        .upstream_dns_discovery_port = upstream_dns_discovery_port,
        .upstream_dns_discovery_tls = upstream_dns_discovery_tls,
        .upstream_dns_refresh_interval_ms = upstream_dns_refresh_interval_ms,
        .upstream_srv_name = upstream_srv_name,
        .upstream_srv_tls = upstream_srv_tls,
        .upstream_srv_min_refresh_ms = upstream_srv_min_refresh_ms,
        .upstream_srv_stale_max_ms = upstream_srv_stale_max_ms,
        .upstream_srv_timeout_ms = upstream_srv_timeout_ms,
        .upstream_srv_nameservers = upstream_srv_nameservers,
    };
}

const server_block_record_sep = "\x1e";
const server_block_field_sep = "\x1f";

fn parseServerBlocks(allocator: std.mem.Allocator, raw: []const u8) ![]EdgeConfig.ServerBlock {
    if (std.mem.trim(u8, raw, " \t\r\n").len == 0) return &.{};
    var out = std.ArrayList(EdgeConfig.ServerBlock).empty;
    errdefer {
        for (out.items) |*block| block.deinit(allocator);
        out.deinit(allocator);
    }
    var records = std.mem.splitSequence(u8, raw, server_block_record_sep);
    while (records.next()) |record| {
        if (record.len == 0) continue;
        var fields = std.mem.splitSequence(u8, record, server_block_field_sep);
        const names_raw = fields.next() orelse return error.InvalidServerBlockFormat;
        const doc_root = fields.next() orelse return error.InvalidServerBlockFormat;
        const try_files = fields.next() orelse return error.InvalidServerBlockFormat;
        const tls_cert_path = fields.next() orelse return error.InvalidServerBlockFormat;
        const tls_key_path = fields.next() orelse return error.InvalidServerBlockFormat;
        const upstream_base_url = fields.next() orelse return error.InvalidServerBlockFormat;
        const rem_a = fields.next() orelse return error.InvalidServerBlockFormat;
        const rem_b = fields.next();
        const rem_c = fields.next();
        if (fields.next() != null) return error.InvalidServerBlockFormat;

        const route_fields = try parseServerBlockRouteFields(rem_a, rem_b, rem_c);

        const names = try parseServerNames(allocator, names_raw);
        errdefer {
            for (names) |name| allocator.free(name);
            allocator.free(names);
        }
        const location_blocks = try parseLocationBlocks(allocator, route_fields.location_blocks_raw);
        errdefer {
            for (location_blocks) |*block| block.deinit(allocator);
            allocator.free(location_blocks);
        }
        try out.append(allocator, .{
            .server_names = names,
            .doc_root = try allocator.dupe(u8, doc_root),
            .try_files = try allocator.dupe(u8, try_files),
            .location_blocks = location_blocks,
            .tls_cert_path = try allocator.dupe(u8, tls_cert_path),
            .tls_key_path = try allocator.dupe(u8, tls_key_path),
            .upstream_base_url = try allocator.dupe(u8, upstream_base_url),
            .proxy_pass_chat = try allocator.dupe(u8, route_fields.proxy_pass_chat),
            .proxy_pass_commands_prefix = try allocator.dupe(u8, route_fields.proxy_pass_commands_prefix),
        });
    }
    return out.toOwnedSlice(allocator);
}

/// Parallel-to-`TARDIGRADE_SERVER_BLOCKS` records (one per block, in order) of
/// `verify \x1f optional \x1f ca_path \x1f depth`; an empty field inherits the
/// listener-wide value, `on`/`off` set the booleans (#763).
fn applyServerBlockClientAuth(allocator: std.mem.Allocator, blocks: []EdgeConfig.ServerBlock, raw: []const u8) !void {
    if (raw.len == 0) return;
    var records = std.mem.splitSequence(u8, raw, server_block_record_sep);
    var i: usize = 0;
    while (records.next()) |record| : (i += 1) {
        if (i >= blocks.len) return error.InvalidServerBlockFormat;
        var fields = std.mem.splitSequence(u8, record, server_block_field_sep);
        const verify = fields.next() orelse return error.InvalidServerBlockFormat;
        const optional = fields.next() orelse return error.InvalidServerBlockFormat;
        const ca = fields.next() orelse return error.InvalidServerBlockFormat;
        const depth = fields.next() orelse return error.InvalidServerBlockFormat;
        if (fields.next() != null) return error.InvalidServerBlockFormat;
        blocks[i].tls_client_verify = try parseOptionalOnOff(verify);
        blocks[i].tls_client_verify_optional = try parseOptionalOnOff(optional);
        if (ca.len > 0) blocks[i].tls_client_ca_path = try allocator.dupe(u8, ca);
        if (depth.len > 0) blocks[i].tls_client_verify_depth = std.fmt.parseInt(u32, depth, 10) catch return error.InvalidServerBlockFormat;
    }
    if (i != blocks.len) return error.InvalidServerBlockFormat;
}

fn parseOptionalOnOff(raw: []const u8) !?bool {
    if (raw.len == 0) return null;
    if (std.ascii.eqlIgnoreCase(raw, "on") or std.ascii.eqlIgnoreCase(raw, "true") or std.mem.eql(u8, raw, "1")) return true;
    if (std.ascii.eqlIgnoreCase(raw, "off") or std.ascii.eqlIgnoreCase(raw, "false") or std.mem.eql(u8, raw, "0")) return false;
    return error.InvalidServerBlockFormat;
}

const ParsedServerBlockRouteFields = struct {
    location_blocks_raw: []const u8,
    proxy_pass_chat: []const u8,
    proxy_pass_commands_prefix: []const u8,
};

fn parseServerBlockRouteFields(
    rem_a: []const u8,
    rem_b: ?[]const u8,
    rem_c: ?[]const u8,
) !ParsedServerBlockRouteFields {
    if (rem_b == null and rem_c == null) {
        return .{
            .location_blocks_raw = rem_a,
            .proxy_pass_chat = "",
            .proxy_pass_commands_prefix = "",
        };
    }

    if (rem_c) |location_blocks_raw| {
        return .{
            .location_blocks_raw = location_blocks_raw,
            .proxy_pass_chat = rem_a,
            .proxy_pass_commands_prefix = rem_b.?,
        };
    }

    if (rem_b) |value_b| {
        if (looksLikeLocationBlockBlob(rem_a)) {
            return .{
                .location_blocks_raw = rem_a,
                .proxy_pass_chat = value_b,
                .proxy_pass_commands_prefix = "",
            };
        }
        if (looksLikeLocationBlockBlob(value_b)) {
            return .{
                .location_blocks_raw = value_b,
                .proxy_pass_chat = rem_a,
                .proxy_pass_commands_prefix = "",
            };
        }
    }

    return error.InvalidServerBlockFormat;
}

fn looksLikeLocationBlockBlob(value: []const u8) bool {
    if (value.len == 0) return true;
    return std.mem.findScalar(u8, value, '|') != null;
}

fn applyServerBlockTlsConfig(
    allocator: std.mem.Allocator,
    tls_cert_path: *[]u8,
    tls_key_path: *[]u8,
    tls_sni_certs: *[]EdgeConfig.TlsSniCert,
    server_blocks: []const EdgeConfig.ServerBlock,
) !void {
    var extra_sni: usize = 0;
    var default_block: ?*const EdgeConfig.ServerBlock = null;
    for (server_blocks) |*block| {
        if (block.server_names.len == 0 and default_block == null) default_block = block;
        if (block.tls_cert_path.len == 0 and block.tls_key_path.len == 0) continue;
        if (block.server_names.len > 0) extra_sni += block.server_names.len;
    }

    if ((tls_cert_path.*.len == 0 or tls_key_path.*.len == 0) and default_block != null) {
        const block = default_block.?;
        if (block.tls_cert_path.len > 0 and block.tls_key_path.len > 0) {
            allocator.free(tls_cert_path.*);
            allocator.free(tls_key_path.*);
            tls_cert_path.* = try allocator.dupe(u8, block.tls_cert_path);
            tls_key_path.* = try allocator.dupe(u8, block.tls_key_path);
        }
    }

    if (extra_sni == 0) return;
    const existing = tls_sni_certs.*;
    const merged = try allocator.alloc(EdgeConfig.TlsSniCert, existing.len + extra_sni);
    errdefer allocator.free(merged);

    var idx: usize = 0;
    for (existing) |entry| {
        merged[idx] = .{
            .server_name = entry.server_name,
            .cert_path = entry.cert_path,
            .key_path = entry.key_path,
        };
        idx += 1;
    }
    for (server_blocks) |block| {
        if (block.server_names.len == 0) continue;
        if (block.tls_cert_path.len == 0 or block.tls_key_path.len == 0) continue;
        for (block.server_names) |name| {
            merged[idx] = .{
                .server_name = try allocator.dupe(u8, name),
                .cert_path = try allocator.dupe(u8, block.tls_cert_path),
                .key_path = try allocator.dupe(u8, block.tls_key_path),
            };
            idx += 1;
        }
    }
    allocator.free(existing);
    tls_sni_certs.* = merged;
}

fn parseConfigPort(label: []const u8, raw: []const u8) !u16 {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    const port = std.fmt.parseInt(u16, value, 10) catch {
        logConfigDiagnostic("config validation failed: {s} must be an integer port between 1 and 65535", .{label});
        return error.InvalidConfigPort;
    };
    if (port == 0) {
        logConfigDiagnostic("config validation failed: {s} must be between 1 and 65535", .{label});
        return error.InvalidConfigPort;
    }
    return port;
}

fn parseUpstreamProtocolConfig(raw: []const u8) !UpstreamProtocol {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    return UpstreamProtocol.parse(value) orelse {
        logConfigDiagnostic("config validation failed: upstream_protocol must be one of http1, h2, auto, h2c", .{});
        return error.InvalidConfigValue;
    };
}

fn parseProxyProtocolModeConfig(raw: []const u8) !ProxyProtocolMode {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    return ProxyProtocolMode.parse(value) orelse {
        logConfigDiagnostic("config validation failed: proxy_protocol must be one of off, auto, v1, v2", .{});
        return error.InvalidConfigValue;
    };
}

fn parseHttp3RetryPolicyConfig(raw: []const u8) !http.quic.config.RetryPolicy {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    if (std.ascii.eqlIgnoreCase(value, "off")) return .off;
    if (std.ascii.eqlIgnoreCase(value, "address_validation") or std.ascii.eqlIgnoreCase(value, "address-validation")) return .address_validation;
    logConfigDiagnostic("config validation failed: http3_retry_policy must be one of off, address_validation", .{});
    return error.InvalidConfigValue;
}

fn parseHttp3AltSvcConfig(raw: []const u8) !http.http3_handler.AltSvcMode {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    return http.http3_handler.AltSvcMode.parse(value) orelse {
        logConfigDiagnostic("config validation failed: http3_alt_svc must be one of off, auto", .{});
        return error.InvalidConfigValue;
    };
}

fn parseEarlyDataReplayModeConfig(raw: []const u8) !EarlyDataReplayMode {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    return EarlyDataReplayMode.parse(value) orelse {
        logConfigDiagnostic("config validation failed: tls_native_early_data_replay_mode must be one of disabled, process_local", .{});
        return error.InvalidConfigValue;
    };
}

/// #368 Slice 3: strict (not `parseIntEnv`-style permissive) parser for the
/// replay-store capacity bound. `parseIntEnv` silently falls back to its
/// default on parse failure or overflow, which would let a malformed value
/// like `garbage`, `-1`, or something too large for `usize` silently become
/// the default `65536` and pass validation — unacceptable for a
/// security-sensitive bound. Non-numeric input or overflow fails config
/// loading outright; `validateEarlyDataReplayConfig` still runs afterward
/// (and again from `validate()` as defense in depth for programmatically
/// constructed configs) to enforce the nonzero/hard-cap bound.
fn parseEarlyDataReplayMaxEntriesConfig(raw: []const u8) !usize {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    const parsed = std.fmt.parseInt(usize, value, 10) catch {
        logConfigDiagnostic("config validation failed: tls_native_early_data_replay_max_entries must be a positive integer <= {d}", .{tls_core.early_data_replay.hard_max_entries});
        return error.InvalidConfigValue;
    };
    validateEarlyDataReplayConfig(parsed) catch {
        logConfigDiagnostic("config validation failed: tls_native_early_data_replay_max_entries must be nonzero and <= {d} (got {d})", .{ tls_core.early_data_replay.hard_max_entries, parsed });
        return error.InvalidConfigValue;
    };
    return parsed;
}

fn parseUpstreamLbAlgorithmConfig(raw: []const u8) !UpstreamLbAlgorithm {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    return UpstreamLbAlgorithm.parse(value) orelse {
        logConfigDiagnostic("config validation failed: upstream_lb_algorithm must be one of round_robin, least_connections, ip_hash, generic_hash, random_two_choices", .{});
        return error.InvalidConfigValue;
    };
}

fn parseLogLevelConfig(raw: []const u8) !http.logger.Level {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    return http.logger.Level.parse(value) orelse {
        logConfigDiagnostic("config validation failed: log_level must be one of debug, info, warn, error", .{});
        return error.InvalidConfigValue;
    };
}

fn parseAccessLogFormatConfig(raw: []const u8) !http.access_log.Format {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    return http.access_log.Format.parse(value) orelse {
        logConfigDiagnostic("config validation failed: access_log_format must be one of json, plain, custom", .{});
        return error.InvalidConfigValue;
    };
}

/// `default` (the shipped behavior) leaves backend selection to the platform.
/// Any other value names an explicit backend, which fails closed at startup if
/// it is unavailable — see docs/EVENT_LOOP_BACKENDS.md.
fn parseEventLoopBackendConfig(raw: []const u8) !?http.event_loop.Backend {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    // `auto` is deliberately NOT accepted: the auto-detect-with-fallback mode
    // sketched in docs/EVENT_LOOP_BACKENDS.md is not implemented, and silently
    // treating it as `default` would misrepresent that.
    if (value.len == 0 or std.ascii.eqlIgnoreCase(value, "default")) return null;
    return http.event_loop.Backend.parse(value) orelse {
        logConfigDiagnostic("config validation failed: event_loop_backend must be one of default, epoll, kqueue, io_uring", .{});
        return error.InvalidConfigValue;
    };
}

fn parseProxyStreamingModeConfig(raw: []const u8) !ProxyStreamingMode {
    const value = std.mem.trim(u8, raw, " \t\r\n");
    return ProxyStreamingMode.parse(value) orelse {
        logConfigDiagnostic("config validation failed: proxy_streaming_mode must be one of off, buffered, response, full, request-response", .{});
        return error.InvalidConfigValue;
    };
}

/// The configured value of `key` with `envOrDefault`'s precedence
/// (environment, then config file, then secrets), or null when it is not
/// configured anywhere. Unlike a default sentinel, this keeps "set to an
/// empty value" distinct from "not set".
fn lookupConfigValue(allocator: std.mem.Allocator, key: []const u8) !?[]u8 {
    if (compat.getEnvVarOwned(allocator, key)) |owned| {
        return owned;
    } else |_| {}
    if (active_file_overrides) |ov| {
        if (ov.map.get(key)) |value| return try allocator.dupe(u8, value);
    }
    if (active_secret_overrides) |ov| {
        if (ov.map.get(key)) |value| return try allocator.dupe(u8, value);
    }
    return null;
}

/// An unsigned millisecond/count setting that rejects malformed values
/// instead of falling back to `default_value` like `parseIntEnv`. Only an
/// absent setting takes the default; an explicitly empty one is invalid.
/// Upper bound for `proxy_websocket_reactor_threads` (#818).
pub const max_websocket_reactor_threads: u32 = 64;

fn parseStrictU32Env(allocator: std.mem.Allocator, key: []const u8, default_value: u32, directive: []const u8) !u32 {
    const raw = (try lookupConfigValue(allocator, key)) orelse return default_value;
    defer allocator.free(raw);
    const value = std.mem.trim(u8, raw, " \t\r\n");
    return http.response_stream_lifecycle.parseStrictU32(value) orelse {
        logConfigDiagnostic("config validation failed: {s} must be an unsigned integer, got '{s}'", .{ directive, value });
        return error.InvalidConfigValue;
    };
}

fn responseStreamConfigFromEnv(allocator: std.mem.Allocator) !http.response_stream_lifecycle.Config {
    const max_active = try parseStrictU32Env(
        allocator,
        "TARDIGRADE_PROXY_RESPONSE_STREAM_MAX_ACTIVE",
        http.response_stream_lifecycle.DEFAULT_MAX_ACTIVE,
        "proxy_response_stream_max_active",
    );
    if (max_active == 0) {
        logConfigDiagnostic("config validation failed: proxy_response_stream_max_active must be greater than zero", .{});
        return error.InvalidConfigValue;
    }
    const reload_raw = envOrDefault(allocator, "TARDIGRADE_PROXY_RESPONSE_STREAM_RELOAD", "preserve") catch unreachable;
    defer allocator.free(reload_raw);
    const reload = http.response_stream_lifecycle.ReloadPolicy.parse(reload_raw) orelse {
        logConfigDiagnostic("config validation failed: proxy_response_stream_reload must be one of preserve, drain", .{});
        return error.InvalidConfigValue;
    };
    return .{
        .max_active = max_active,
        .reload = reload,
        .reload_timeout_ms = try parseStrictU32Env(
            allocator,
            "TARDIGRADE_PROXY_RESPONSE_STREAM_RELOAD_TIMEOUT_MS",
            http.response_stream_lifecycle.DEFAULT_RELOAD_TIMEOUT_MS,
            "proxy_response_stream_reload_timeout_ms",
        ),
    };
}

test "strict u32 settings reject malformed values and keep zero (#812)" {
    try std.testing.expectEqual(@as(?u32, 0), http.response_stream_lifecycle.parseStrictU32("0"));
    try std.testing.expectEqual(@as(?u32, 30000), http.response_stream_lifecycle.parseStrictU32("30000"));
    try std.testing.expectEqual(@as(?u32, null), http.response_stream_lifecycle.parseStrictU32("250ms"));
    try std.testing.expectEqual(@as(?u32, null), http.response_stream_lifecycle.parseStrictU32("-1"));
    try std.testing.expectEqual(@as(?u32, null), http.response_stream_lifecycle.parseStrictU32("+5"));
    try std.testing.expectEqual(@as(?u32, null), http.response_stream_lifecycle.parseStrictU32("99999999999"));
    try std.testing.expectEqual(@as(?u32, null), http.response_stream_lifecycle.parseStrictU32(""));
}

test "strict u32 settings default only when absent, and reject an explicit empty value (#812)" {
    const allocator = std.testing.allocator;
    var overrides = http.config_file.Overrides.init(allocator);
    defer overrides.deinit(allocator);
    const previous = active_file_overrides;
    defer active_file_overrides = previous;
    active_file_overrides = &overrides;

    const key = "TARDIGRADE_TEST_STRICT_U32_812";
    try std.testing.expectEqual(@as(u32, 30000), try parseStrictU32Env(allocator, key, 30000, "test"));
    try overrides.map.put(try allocator.dupe(u8, key), try allocator.dupe(u8, "0"));
    try std.testing.expectEqual(@as(u32, 0), try parseStrictU32Env(allocator, key, 30000, "test"));
    const entry = overrides.map.getEntry(key).?;
    allocator.free(entry.value_ptr.*);
    entry.value_ptr.* = try allocator.dupe(u8, "");
    try std.testing.expectError(error.InvalidConfigValue, parseStrictU32Env(allocator, key, 30000, "test"));
}

test "response-stream config defaults and strict values (#841)" {
    const allocator = std.testing.allocator;
    var overrides = http.config_file.Overrides.init(allocator);
    defer overrides.deinit(allocator);
    const previous = active_file_overrides;
    defer active_file_overrides = previous;
    active_file_overrides = &overrides;

    try std.testing.expectEqual(http.response_stream_lifecycle.Config{}, try responseStreamConfigFromEnv(allocator));
    try overrides.map.put(try allocator.dupe(u8, "TARDIGRADE_PROXY_RESPONSE_STREAM_MAX_ACTIVE"), try allocator.dupe(u8, "17"));
    try overrides.map.put(try allocator.dupe(u8, "TARDIGRADE_PROXY_RESPONSE_STREAM_RELOAD"), try allocator.dupe(u8, "drain"));
    try overrides.map.put(try allocator.dupe(u8, "TARDIGRADE_PROXY_RESPONSE_STREAM_RELOAD_TIMEOUT_MS"), try allocator.dupe(u8, "0"));
    try std.testing.expectEqual(
        http.response_stream_lifecycle.Config{ .max_active = 17, .reload = .drain, .reload_timeout_ms = 0 },
        try responseStreamConfigFromEnv(allocator),
    );
}

test "response-stream config rejects zero, malformed, and empty values (#841)" {
    const allocator = std.testing.allocator;
    const cases = [_]struct { key: []const u8, value: []const u8 }{
        .{ .key = "TARDIGRADE_PROXY_RESPONSE_STREAM_MAX_ACTIVE", .value = "0" },
        .{ .key = "TARDIGRADE_PROXY_RESPONSE_STREAM_MAX_ACTIVE", .value = "many" },
        .{ .key = "TARDIGRADE_PROXY_RESPONSE_STREAM_MAX_ACTIVE", .value = "" },
        .{ .key = "TARDIGRADE_PROXY_RESPONSE_STREAM_RELOAD", .value = "restart" },
        .{ .key = "TARDIGRADE_PROXY_RESPONSE_STREAM_RELOAD", .value = "" },
        .{ .key = "TARDIGRADE_PROXY_RESPONSE_STREAM_RELOAD_TIMEOUT_MS", .value = "30s" },
        .{ .key = "TARDIGRADE_PROXY_RESPONSE_STREAM_RELOAD_TIMEOUT_MS", .value = "" },
    };
    const previous = active_file_overrides;
    defer active_file_overrides = previous;
    for (cases) |case| {
        var overrides = http.config_file.Overrides.init(allocator);
        defer overrides.deinit(allocator);
        try overrides.map.put(try allocator.dupe(u8, case.key), try allocator.dupe(u8, case.value));
        active_file_overrides = &overrides;
        try std.testing.expectError(error.InvalidConfigValue, responseStreamConfigFromEnv(allocator));
    }
}

fn logConfigDiagnostic(comptime fmt: []const u8, args: anytype) void {
    if (!builtin.is_test) std.log.err(fmt, args);
}

/// `_api._tcp.service.internal` -> `service.internal`. Returns "" when the
/// name does not start with the `_service._proto.` labels.
pub fn srvLogicalServiceName(srv: []const u8) []const u8 {
    var rest = std.mem.trimEnd(u8, srv, ".");
    var labels: usize = 0;
    while (labels < 2 and rest.len > 0 and rest[0] == '_') : (labels += 1) {
        const dot = std.mem.findScalar(u8, rest, '.') orelse return "";
        rest = rest[dot + 1 ..];
    }
    return if (labels == 2) rest else "";
}

test "srvLogicalServiceName strips service and proto labels" {
    try std.testing.expectEqualStrings("service.internal", srvLogicalServiceName("_api._tcp.service.internal"));
    try std.testing.expectEqualStrings("service.internal", srvLogicalServiceName("_api._tcp.service.internal."));
    try std.testing.expectEqualStrings("", srvLogicalServiceName("service.internal"));
    try std.testing.expectEqualStrings("", srvLogicalServiceName("_api._tcp"));
}

fn envOrDefault(allocator: std.mem.Allocator, key: []const u8, default_value: []const u8) ![]u8 {
    if (compat.getEnvVarOwned(allocator, key)) |owned| {
        if (conflictingFileOverrideValue(key, owned)) |file_value| {
            std.log.warn("config override conflict for {s}: env value '{s}' overrides file-config value '{s}'", .{
                key,
                configValueForLog(key, owned),
                configValueForLog(key, file_value),
            });
        }
        return owned;
    } else |_| {}

    if (active_file_overrides) |ov| {
        if (ov.map.get(key)) |value| {
            return allocator.dupe(u8, value);
        }
    }
    if (active_secret_overrides) |ov| {
        if (ov.map.get(key)) |value| {
            return allocator.dupe(u8, value);
        }
    }
    return allocator.dupe(u8, default_value);
}

fn configValueForLog(key: []const u8, value: []const u8) []const u8 {
    return if (isSensitiveConfigKey(key)) "<redacted>" else value;
}

fn isSensitiveConfigKey(key: []const u8) bool {
    return std.mem.indexOf(u8, key, "SECRET") != null or
        std.mem.indexOf(u8, key, "TOKEN") != null or
        std.mem.indexOf(u8, key, "PASSWORD") != null or
        std.mem.indexOf(u8, key, "PRIVATE_KEY") != null or
        std.mem.indexOf(u8, key, "KEY_PATH") != null;
}

fn conflictingFileOverrideValue(key: []const u8, env_value: []const u8) ?[]const u8 {
    const overrides = active_file_overrides orelse return null;
    const file_value = overrides.map.get(key) orelse return null;
    if (std.mem.eql(u8, file_value, env_value)) return null;
    return file_value;
}

const default_acme_directory_url = "https://acme-v02.api.letsencrypt.org/directory";
const default_acme_http01_listen = "0.0.0.0:80";

/// A `host:port` dedicated-listener address (docs/ACME_AUTOMATIC_HTTPS.md
/// §8.0). Host and port are returned as-is (no normalization) so a caller
/// can both bind the address and compare it against `listen_host`/
/// `listen_port` for the "cannot equal the main listener" rule.
pub const AcmeHttp01ListenAddr = struct { host: []const u8, port: u16 };

pub fn parseAcmeHttp01Listen(raw: []const u8) !AcmeHttp01ListenAddr {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    const parts = splitHostPort(trimmed) orelse return error.InvalidConfigValue;
    if (parts[0].len == 0) return error.InvalidConfigValue;
    const port = std.fmt.parseInt(u16, parts[1], 10) catch return error.InvalidConfigValue;
    if (port == 0) return error.InvalidConfigValue;
    // #897 review: validate with the exact literal-IP-only parser
    // `Listener.start` binds with, so an unresolved hostname (`localhost`,
    // `not-an-ip-address`) that splits cleanly into host:port but can never
    // actually bind fails configuration validation here -- before any
    // socket opens (§8.0) -- instead of surfacing only as a late startup
    // bind error.
    _ = std.Io.net.IpAddress.parse(parts[0], port) catch return error.InvalidConfigValue;
    return .{ .host = parts[0], .port = port };
}

/// True when `a` and `b` are the same bindable endpoint, or when one is the
/// IPv4/IPv6 wildcard address on the same port as the other: a wildcard bind
/// also accepts connections addressed to every specific local address on
/// that port, so a dedicated listener on a specific address and a wildcard
/// listener on the main port cannot both bind separately (#897 review).
/// An IPv6 wildcard (`::`) is also reported as overlapping every IPv4
/// endpoint on the same port: Linux's (and most other platforms') default
/// `IPV6_V6ONLY=0` dual-stack behavior means an IPv6-wildcard bind already
/// reserves the IPv4 wildcard/specific endpoints on that port too, so the
/// later bind of a same-port IPv4 listener would fail even though this
/// raw-endpoint comparison alone would not otherwise flag it (#897 review).
/// A non-wildcard, family-specific IPv6 address is not modeled against IPv4
/// peers beyond that; neither listener binds IPv4-mapped IPv6 addresses.
fn listenAddressesOverlap(a: std.Io.net.IpAddress, b: std.Io.net.IpAddress) bool {
    if (a.getPort() != b.getPort()) return false;
    return switch (a) {
        .ip4 => |a4| switch (b) {
            .ip4 => |b4| a4.eql(b4) or isWildcardIp4(a4) or isWildcardIp4(b4),
            .ip6 => |b6| isWildcardIp6(b6),
        },
        .ip6 => |a6| switch (b) {
            .ip6 => |b6| a6.eql(b6) or isWildcardIp6(a6) or isWildcardIp6(b6),
            .ip4 => isWildcardIp6(a6),
        },
    };
}

fn isWildcardIp4(addr: std.Io.net.Ip4Address) bool {
    return std.mem.allEqual(u8, &addr.bytes, 0);
}

fn isWildcardIp6(addr: std.Io.net.Ip6Address) bool {
    return std.mem.allEqual(u8, &addr.bytes, 0);
}

/// `TARDIGRADE_TLS_X` -> `TARDIGRADE_X`: the name a native config-file
/// directive (`acme_state_dir`) normalizes to.
fn acmeDirectiveAlias(buf: []u8, primary: []const u8) ?[]const u8 {
    const prefix = "TARDIGRADE_TLS_";
    if (!std.mem.startsWith(u8, primary, prefix)) return null;
    return std.fmt.bufPrint(buf, "TARDIGRADE_{s}", .{primary[prefix.len..]}) catch null;
}

/// Resolve an ACME setting with the normal precedence of every other setting
/// (environment, then config-file directive, then secret override, then
/// default) and, *within each source*, name precedence: the documented
/// `TARDIGRADE_TLS_*` name, then the name a config-file directive normalizes
/// to (`acme_state_dir` -> `TARDIGRADE_ACME_STATE_DIR`), then `legacy` (when
/// non-empty). Presence, not truthiness, decides, so an explicit primary
/// `false`/empty beats a stale legacy value.
fn acmeEnvOwned(allocator: std.mem.Allocator, primary: []const u8, legacy: []const u8, default_value: []const u8) ![]u8 {
    var alias_buf: [128]u8 = undefined;
    const names = [_]?[]const u8{
        primary,
        acmeDirectiveAlias(&alias_buf, primary),
        if (legacy.len > 0) legacy else null,
    };
    for (names) |maybe| {
        const key = maybe orelse continue;
        if (compat.getEnvVarOwned(allocator, key)) |owned| return owned else |_| {}
    }
    if (active_file_overrides) |ov| {
        for (names) |maybe| {
            const key = maybe orelse continue;
            if (ov.map.get(key)) |value| return allocator.dupe(u8, value);
        }
    }
    if (active_secret_overrides) |ov| {
        for (names) |maybe| {
            const key = maybe orelse continue;
            if (ov.map.get(key)) |value| return allocator.dupe(u8, value);
        }
    }
    return allocator.dupe(u8, default_value);
}

fn acmeEnvBool(allocator: std.mem.Allocator, primary: []const u8, legacy: []const u8, default_value: bool) bool {
    const raw = acmeEnvOwned(allocator, primary, legacy, if (default_value) "true" else "false") catch return default_value;
    defer allocator.free(raw);
    return std.mem.eql(u8, raw, "true") or std.mem.eql(u8, raw, "1");
}

fn envOrDefaultAlias(allocator: std.mem.Allocator, primary_key: []const u8, fallback_key: []const u8, default_value: []const u8) ![]u8 {
    if (compat.getEnvVarOwned(allocator, primary_key)) |owned| {
        return owned;
    } else |_| {}

    return envOrDefault(allocator, fallback_key, default_value);
}

fn parseBoolEnv(allocator: std.mem.Allocator, key: []const u8, default_value: bool) bool {
    const raw = envOrDefault(allocator, key, if (default_value) "true" else "false") catch return default_value;
    defer allocator.free(raw);
    return std.mem.eql(u8, raw, "true") or std.mem.eql(u8, raw, "1");
}

fn parseIntEnv(comptime T: type, allocator: std.mem.Allocator, key: []const u8, default_value: T) T {
    const raw = envOrDefault(allocator, key, "") catch return default_value;
    defer allocator.free(raw);
    if (raw.len == 0) return default_value;
    return std.fmt.parseInt(T, raw, 10) catch default_value;
}

fn parseHashes(allocator: std.mem.Allocator, raw: []const u8) ![][]const u8 {
    var out = std.ArrayList([]const u8).empty;
    errdefer {
        for (out.items) |h| allocator.free(h);
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, ',');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t\r\n");
        if (trimmed.len == 0) continue;
        if (trimmed.len != 64) return error.InvalidTokenHashLength;

        var lower = try allocator.alloc(u8, trimmed.len);
        for (trimmed, 0..) |c, i| {
            if (!std.ascii.isHex(c)) {
                allocator.free(lower);
                return error.InvalidTokenHashHex;
            }
            lower[i] = std.ascii.toLower(c);
        }
        try out.append(allocator, lower);
    }

    return out.toOwnedSlice(allocator);
}

fn parseCsvValues(allocator: std.mem.Allocator, raw: []const u8) ![][]const u8 {
    var out = std.ArrayList([]const u8).empty;
    errdefer {
        for (out.items) |v| allocator.free(v);
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, ',');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t\r\n");
        if (trimmed.len == 0) continue;
        const duped = try allocator.dupe(u8, trimmed);
        try out.append(allocator, duped);
    }

    return out.toOwnedSlice(allocator);
}

fn parseServerNames(allocator: std.mem.Allocator, raw: []const u8) ![][]const u8 {
    var out = std.ArrayList([]const u8).empty;
    errdefer {
        for (out.items) |name| allocator.free(name);
        out.deinit(allocator);
    }

    var it = std.mem.tokenizeAny(u8, raw, ", \t\r\n");
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t\r\n");
        if (trimmed.len == 0) continue;
        try out.append(allocator, try allocator.dupe(u8, trimmed));
    }
    return out.toOwnedSlice(allocator);
}

fn parseCsvU32Values(allocator: std.mem.Allocator, raw: []const u8) ![]u32 {
    var out = std.ArrayList(u32).empty;
    errdefer out.deinit(allocator);

    var it = std.mem.splitScalar(u8, raw, ',');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t\r\n");
        if (trimmed.len == 0) continue;
        const value = try std.fmt.parseInt(u32, trimmed, 10);
        if (value == 0) return error.InvalidUpstreamBaseUrlWeight;
        try out.append(allocator, value);
    }

    return out.toOwnedSlice(allocator);
}

fn parseHealthStatusRange(raw: []const u8) !EdgeConfig.HealthStatusRange {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return error.InvalidHealthStatusRange;
    if (std.mem.findScalar(u8, trimmed, '-')) |dash| {
        const min_raw = std.mem.trim(u8, trimmed[0..dash], " \t\r\n");
        const max_raw = std.mem.trim(u8, trimmed[dash + 1 ..], " \t\r\n");
        const min = std.fmt.parseInt(u16, min_raw, 10) catch return error.InvalidHealthStatusRange;
        const max = std.fmt.parseInt(u16, max_raw, 10) catch return error.InvalidHealthStatusRange;
        if (min > max) return error.InvalidHealthStatusRange;
        return .{ .min = min, .max = max };
    }
    const code = std.fmt.parseInt(u16, trimmed, 10) catch return error.InvalidHealthStatusRange;
    return .{ .min = code, .max = code };
}

fn parseUpstreamHealthSuccessStatusOverrides(
    allocator: std.mem.Allocator,
    raw: []const u8,
) ![]EdgeConfig.UpstreamHealthSuccessStatusOverride {
    var out = std.ArrayList(EdgeConfig.UpstreamHealthSuccessStatusOverride).empty;
    errdefer {
        for (out.items) |entry| allocator.free(entry.upstream_base_url);
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, ';');
    while (it.next()) |entry_raw| {
        const entry = std.mem.trim(u8, entry_raw, " \t\r\n");
        if (entry.len == 0) continue;
        const sep = std.mem.findScalarLast(u8, entry, '|') orelse return error.InvalidHealthStatusOverride;
        const upstream_base_url = std.mem.trim(u8, entry[0..sep], " \t\r\n");
        const status_raw = std.mem.trim(u8, entry[sep + 1 ..], " \t\r\n");
        if (upstream_base_url.len == 0 or status_raw.len == 0) return error.InvalidHealthStatusOverride;
        try out.append(allocator, .{
            .upstream_base_url = try allocator.dupe(u8, upstream_base_url),
            .range = try parseHealthStatusRange(status_raw),
        });
    }
    return out.toOwnedSlice(allocator);
}

fn parseHeaderPairs(allocator: std.mem.Allocator, raw: []const u8) ![]EdgeConfig.HeaderPair {
    var out = std.ArrayList(EdgeConfig.HeaderPair).empty;
    errdefer {
        for (out.items) |pair| {
            allocator.free(pair.name);
            allocator.free(pair.value);
        }
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, '|');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t\r\n");
        if (trimmed.len == 0) continue;
        const colon = std.mem.findScalar(u8, trimmed, ':') orelse return error.InvalidAddHeaderFormat;
        const name_raw = std.mem.trim(u8, trimmed[0..colon], " \t\r\n");
        const value_raw = std.mem.trim(u8, trimmed[colon + 1 ..], " \t\r\n");
        if (name_raw.len == 0) return error.InvalidAddHeaderFormat;
        const name = try allocator.dupe(u8, name_raw);
        errdefer allocator.free(name);
        const value = try allocator.dupe(u8, value_raw);
        errdefer allocator.free(value);
        try out.append(allocator, .{ .name = name, .value = value });
    }
    return out.toOwnedSlice(allocator);
}

fn parseFastcgiParams(allocator: std.mem.Allocator, raw: []const u8) ![]EdgeConfig.HeaderPair {
    var out = std.ArrayList(EdgeConfig.HeaderPair).empty;
    errdefer {
        for (out.items) |pair| {
            allocator.free(pair.name);
            allocator.free(pair.value);
        }
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, '|');
    while (it.next()) |entry| {
        const trimmed = std.mem.trim(u8, entry, " \t\r\n");
        if (trimmed.len == 0) continue;
        const eq = std.mem.findScalar(u8, trimmed, '=') orelse return error.InvalidFastcgiParamFormat;
        const name = std.mem.trim(u8, trimmed[0..eq], " \t\r\n");
        const value = std.mem.trim(u8, trimmed[eq + 1 ..], " \t\r\n");
        if (name.len == 0) return error.InvalidFastcgiParamFormat;
        try out.append(allocator, .{
            .name = try allocator.dupe(u8, name),
            .value = try allocator.dupe(u8, value),
        });
    }
    return out.toOwnedSlice(allocator);
}

fn parseRewriteRules(allocator: std.mem.Allocator, raw: []const u8) ![]EdgeConfig.RewriteRule {
    var out = std.ArrayList(EdgeConfig.RewriteRule).empty;
    errdefer {
        for (out.items) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.replacement);
        }
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, ';');
    while (it.next()) |entry| {
        const trimmed = std.mem.trim(u8, entry, " \t\r\n");
        if (trimmed.len == 0) continue;
        var fields = std.mem.splitScalar(u8, trimmed, '|');
        const method_raw = fields.next() orelse return error.InvalidRewriteRuleFormat;
        const pattern_raw = fields.next() orelse return error.InvalidRewriteRuleFormat;
        const replacement_raw = fields.next() orelse return error.InvalidRewriteRuleFormat;
        const flag_raw = fields.next() orelse return error.InvalidRewriteRuleFormat;
        if (fields.next() != null) return error.InvalidRewriteRuleFormat;

        const method = std.mem.trim(u8, method_raw, " \t\r\n");
        const pattern = std.mem.trim(u8, pattern_raw, " \t\r\n");
        const replacement = std.mem.trim(u8, replacement_raw, " \t\r\n");
        const flag_name = std.mem.trim(u8, flag_raw, " \t\r\n");
        if (method.len == 0 or pattern.len == 0 or replacement.len == 0 or flag_name.len == 0) {
            return error.InvalidRewriteRuleFormat;
        }
        const flag = http.rewrite.RewriteFlag.parse(flag_name) orelse return error.InvalidRewriteRuleFlag;

        const owned_method = try allocator.dupe(u8, method);
        errdefer allocator.free(owned_method);
        const owned_pattern = try allocator.dupe(u8, pattern);
        errdefer allocator.free(owned_pattern);
        const owned_replacement = try allocator.dupe(u8, replacement);
        errdefer allocator.free(owned_replacement);
        try out.append(allocator, .{
            .method = owned_method,
            .pattern = owned_pattern,
            .replacement = owned_replacement,
            .flag = flag,
        });
    }
    return out.toOwnedSlice(allocator);
}

fn parseReturnRules(allocator: std.mem.Allocator, raw: []const u8) ![]EdgeConfig.ReturnRule {
    var out = std.ArrayList(EdgeConfig.ReturnRule).empty;
    errdefer {
        for (out.items) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.body);
        }
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, ';');
    while (it.next()) |entry| {
        const trimmed = std.mem.trim(u8, entry, " \t\r\n");
        if (trimmed.len == 0) continue;
        var fields = std.mem.splitScalar(u8, trimmed, '|');
        const method_raw = fields.next() orelse return error.InvalidReturnRuleFormat;
        const pattern_raw = fields.next() orelse return error.InvalidReturnRuleFormat;
        const status_raw = fields.next() orelse return error.InvalidReturnRuleFormat;
        const body_raw = fields.next() orelse return error.InvalidReturnRuleFormat;
        if (fields.next() != null) return error.InvalidReturnRuleFormat;

        const method = std.mem.trim(u8, method_raw, " \t\r\n");
        const pattern = std.mem.trim(u8, pattern_raw, " \t\r\n");
        const status_str = std.mem.trim(u8, status_raw, " \t\r\n");
        const body = std.mem.trim(u8, body_raw, " \t\r\n");
        if (method.len == 0 or pattern.len == 0 or status_str.len == 0) {
            return error.InvalidReturnRuleFormat;
        }
        const status = std.fmt.parseInt(u16, status_str, 10) catch return error.InvalidReturnRuleStatus;

        const owned_method = try allocator.dupe(u8, method);
        errdefer allocator.free(owned_method);
        const owned_pattern = try allocator.dupe(u8, pattern);
        errdefer allocator.free(owned_pattern);
        const owned_body = try allocator.dupe(u8, body);
        errdefer allocator.free(owned_body);
        try out.append(allocator, .{
            .method = owned_method,
            .pattern = owned_pattern,
            .status = status,
            .body = owned_body,
        });
    }
    return out.toOwnedSlice(allocator);
}

fn parseConditionalRules(allocator: std.mem.Allocator, raw: []const u8) ![]EdgeConfig.ConditionalRule {
    var out = std.ArrayList(EdgeConfig.ConditionalRule).empty;
    errdefer {
        for (out.items) |rule| {
            allocator.free(rule.pattern);
            switch (rule.action) {
                .rewrite => |rw| allocator.free(rw.replacement),
                .returned => |ret| allocator.free(ret.body),
            }
        }
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, ';');
    while (it.next()) |entry| {
        const trimmed = std.mem.trim(u8, entry, " \t\r\n");
        if (trimmed.len == 0) continue;
        var fields = std.mem.splitScalar(u8, trimmed, '|');
        const variable_raw = fields.next() orelse return error.InvalidConditionalRuleFormat;
        const sensitivity_raw = fields.next() orelse return error.InvalidConditionalRuleFormat;
        const pattern_raw = fields.next() orelse return error.InvalidConditionalRuleFormat;
        const action_raw = fields.next() orelse return error.InvalidConditionalRuleFormat;

        const variable_name = std.mem.trim(u8, variable_raw, " \t\r\n");
        const sensitivity_name = std.mem.trim(u8, sensitivity_raw, " \t\r\n");
        const pattern = std.mem.trim(u8, pattern_raw, " \t\r\n");
        const action_name = std.mem.trim(u8, action_raw, " \t\r\n");
        if (variable_name.len == 0 or sensitivity_name.len == 0 or pattern.len == 0 or action_name.len == 0) {
            return error.InvalidConditionalRuleFormat;
        }

        const variable = http.rewrite.ConditionalVariable.parse(variable_name) orelse return error.InvalidConditionalVariable;
        const case_insensitive = if (std.ascii.eqlIgnoreCase(sensitivity_name, "ci"))
            true
        else if (std.ascii.eqlIgnoreCase(sensitivity_name, "cs"))
            false
        else
            return error.InvalidConditionalRuleFormat;

        const owned_pattern = try allocator.dupe(u8, pattern);
        errdefer allocator.free(owned_pattern);

        if (std.ascii.eqlIgnoreCase(action_name, "rewrite")) {
            const replacement_raw = fields.next() orelse return error.InvalidConditionalRuleFormat;
            const flag_raw = fields.next() orelse return error.InvalidConditionalRuleFormat;
            if (fields.next() != null) return error.InvalidConditionalRuleFormat;
            const replacement = std.mem.trim(u8, replacement_raw, " \t\r\n");
            const flag_name = std.mem.trim(u8, flag_raw, " \t\r\n");
            if (replacement.len == 0 or flag_name.len == 0) return error.InvalidConditionalRuleFormat;
            const flag = http.rewrite.RewriteFlag.parse(flag_name) orelse return error.InvalidRewriteRuleFlag;
            const owned_replacement = try allocator.dupe(u8, replacement);
            errdefer allocator.free(owned_replacement);
            try out.append(allocator, .{
                .variable = variable,
                .case_insensitive = case_insensitive,
                .pattern = owned_pattern,
                .action = .{ .rewrite = .{
                    .replacement = owned_replacement,
                    .flag = flag,
                } },
            });
            continue;
        }

        if (std.ascii.eqlIgnoreCase(action_name, "return")) {
            const status_raw = fields.next() orelse return error.InvalidConditionalRuleFormat;
            const body_raw = fields.next() orelse return error.InvalidConditionalRuleFormat;
            if (fields.next() != null) return error.InvalidConditionalRuleFormat;
            const status_str = std.mem.trim(u8, status_raw, " \t\r\n");
            const body = std.mem.trim(u8, body_raw, " \t\r\n");
            if (status_str.len == 0) return error.InvalidConditionalRuleFormat;
            const status = std.fmt.parseInt(u16, status_str, 10) catch return error.InvalidReturnRuleStatus;
            const owned_body = try allocator.dupe(u8, body);
            errdefer allocator.free(owned_body);
            try out.append(allocator, .{
                .variable = variable,
                .case_insensitive = case_insensitive,
                .pattern = owned_pattern,
                .action = .{ .returned = .{
                    .status = status,
                    .body = owned_body,
                } },
            });
            continue;
        }

        return error.InvalidConditionalRuleFormat;
    }
    return out.toOwnedSlice(allocator);
}

fn parseLocationBlocks(allocator: std.mem.Allocator, raw: []const u8) ![]EdgeConfig.LocationBlock {
    var out = std.ArrayList(EdgeConfig.LocationBlock).empty;
    errdefer {
        for (out.items) |*block| {
            block.deinit(allocator);
        }
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, ';');
    var priority: usize = 0;
    while (it.next()) |entry_raw| : (priority += 1) {
        const entry = std.mem.trim(u8, entry_raw, " \t\r\n");
        if (entry.len == 0) continue;

        var fields = std.mem.splitScalar(u8, entry, '|');
        const match_type_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
        const pattern_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
        const action_kind_raw = fields.next() orelse return error.InvalidLocationBlockFormat;

        const match_type = http.location_router.MatchType.parse(std.mem.trim(u8, match_type_raw, " \t\r\n")) orelse return error.InvalidLocationBlockFormat;
        const pattern = std.mem.trim(u8, pattern_raw, " \t\r\n");
        const action_kind = std.mem.trim(u8, action_kind_raw, " \t\r\n");
        if (pattern.len == 0 or action_kind.len == 0) return error.InvalidLocationBlockFormat;

        var action: http.location_router.Action = undefined;
        var action_owned = false;
        errdefer if (action_owned) action.deinit(allocator);
        if (std.ascii.eqlIgnoreCase(action_kind, "proxy_pass")) {
            const target_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
            const target = std.mem.trim(u8, target_raw, " \t\r\n");
            if (target.len == 0) return error.InvalidLocationBlockFormat;
            action = .{ .proxy_pass = try allocator.dupe(u8, target) };
            action_owned = true;
        } else if (std.ascii.eqlIgnoreCase(action_kind, "fastcgi_pass")) {
            const target_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
            const target = std.mem.trim(u8, target_raw, " \t\r\n");
            if (target.len == 0) return error.InvalidLocationBlockFormat;
            action = .{ .fastcgi_pass = try allocator.dupe(u8, target) };
            action_owned = true;
        } else if (std.ascii.eqlIgnoreCase(action_kind, "return")) {
            const status_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
            const body_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
            const status = std.fmt.parseInt(u16, std.mem.trim(u8, status_raw, " \t\r\n"), 10) catch return error.InvalidLocationBlockFormat;
            action = .{ .return_response = .{
                .status = status,
                .body = try allocator.dupe(u8, std.mem.trim(u8, body_raw, " \t\r\n")),
            } };
            action_owned = true;
        } else if (std.ascii.eqlIgnoreCase(action_kind, "rewrite")) {
            const replacement_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
            const flag_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
            const replacement = std.mem.trim(u8, replacement_raw, " \t\r\n");
            const flag = http.rewrite.RewriteFlag.parse(std.mem.trim(u8, flag_raw, " \t\r\n")) orelse return error.InvalidLocationBlockFormat;
            if (replacement.len == 0) return error.InvalidLocationBlockFormat;
            action = .{ .rewrite = .{
                .replacement = try allocator.dupe(u8, replacement),
                .flag = flag,
            } };
            action_owned = true;
        } else if (std.ascii.eqlIgnoreCase(action_kind, "static_root")) {
            const root_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
            const alias_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
            const autoindex_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
            const index_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
            const try_files_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
            const root = std.mem.trim(u8, root_raw, " \t\r\n");
            if (root.len == 0) return error.InvalidLocationBlockFormat;
            const alias = parseBoolish(std.mem.trim(u8, alias_raw, " \t\r\n")) orelse return error.InvalidLocationBlockFormat;
            const autoindex = parseBoolish(std.mem.trim(u8, autoindex_raw, " \t\r\n")) orelse return error.InvalidLocationBlockFormat;
            action = .{ .static_root = .{
                .root = try allocator.dupe(u8, root),
                .alias = alias,
                .autoindex = autoindex,
                .index = try allocator.dupe(u8, std.mem.trim(u8, index_raw, " \t\r\n")),
                .try_files = try allocator.dupe(u8, std.mem.trim(u8, try_files_raw, " \t\r\n")),
            } };
            action_owned = true;
        } else {
            return error.InvalidLocationBlockFormat;
        }

        var auth: http.location_router.AuthMode = .off;
        var proxy_streaming_policy: http.location_router.ProxyStreamingPolicy = .inherit;
        var early_data: http.location_router.EarlyDataPolicy = .off;
        var proxy_early_data: http.location_router.ProxyEarlyDataPolicy = .off;
        var set_headers = std.ArrayList(http.location_router.ProxySetHeader).empty;
        errdefer {
            for (set_headers.items) |*rule| rule.deinit(allocator);
            set_headers.deinit(allocator);
        }
        var forward_auth: ?http.location_router.ForwardAuth = null;
        errdefer if (forward_auth) |*fa| fa.deinit(allocator);
        var fa_upstream_headers: ?[]const u8 = null;
        var fa_client_headers: ?[]const u8 = null;
        var fa_body: usize = 0;
        var fa_timeout_ms: u32 = 0;
        var fa_failure_status: u16 = http.location_router.ForwardAuth.DEFAULT_FAILURE_STATUS;
        var fa_options_seen = false;
        var client_cert: http.location_router.ClientCertPolicy = .{};
        errdefer client_cert.deinit(allocator);
        var cc_lists: [http.location_router.client_cert_matcher_kinds.len]std.ArrayList([]const u8) = @splat(.empty);
        defer for (&cc_lists) |*list| list.deinit(allocator);
        errdefer for (&cc_lists) |*list| for (list.items) |item| allocator.free(item);
        var websocket_on = false;
        var websocket: http.location_router.WebSocketProxy = .{};
        var websocket_origins: ?[]const u8 = null;
        var websocket_options_seen = false;
        var response_stream: http.response_stream_lifecycle.LocationOverrides = .{};
        var response_stream_options_seen = false;
        while (fields.next()) |option_raw| {
            const option = std.mem.trim(u8, option_raw, " \t\r\n");
            if (std.mem.eql(u8, option, "websocket:on")) {
                websocket_on = true;
            } else if (std.mem.startsWith(u8, option, "websocket_idle_timeout_ms:")) {
                websocket.idle_timeout_ms = std.fmt.parseInt(u32, option["websocket_idle_timeout_ms:".len..], 10) catch return error.InvalidLocationBlockFormat;
                if (websocket.idle_timeout_ms == 0) return error.InvalidLocationBlockFormat;
                websocket_options_seen = true;
            } else if (std.mem.startsWith(u8, option, "websocket_max_lifetime_ms:")) {
                websocket.max_lifetime_ms = std.fmt.parseInt(u32, option["websocket_max_lifetime_ms:".len..], 10) catch return error.InvalidLocationBlockFormat;
                websocket_options_seen = true;
            } else if (std.mem.startsWith(u8, option, "websocket_reload:")) {
                websocket.reload = http.location_router.WebSocketReloadPolicy.parse(option["websocket_reload:".len..]) orelse return error.InvalidLocationBlockFormat;
                websocket_options_seen = true;
            } else if (std.mem.startsWith(u8, option, "websocket_reload_timeout_ms:")) {
                websocket.reload_timeout_ms = std.fmt.parseInt(u32, option["websocket_reload_timeout_ms:".len..], 10) catch return error.InvalidLocationBlockFormat;
                websocket_options_seen = true;
            } else if (std.mem.startsWith(u8, option, "websocket_origins:")) {
                websocket_origins = option["websocket_origins:".len..];
                websocket_options_seen = true;
            } else if (std.mem.startsWith(u8, option, "response_stream_reload:")) {
                response_stream.reload = http.response_stream_lifecycle.ReloadPolicy.parse(option["response_stream_reload:".len..]) orelse return error.InvalidLocationBlockFormat;
                response_stream_options_seen = true;
            } else if (std.mem.startsWith(u8, option, "response_stream_reload_timeout_ms:")) {
                response_stream.reload_timeout_ms = http.response_stream_lifecycle.parseStrictU32(option["response_stream_reload_timeout_ms:".len..]) orelse return error.InvalidLocationBlockFormat;
                response_stream_options_seen = true;
            } else if (std.mem.startsWith(u8, option, "forward_auth:")) {
                const url = option["forward_auth:".len..];
                validateForwardAuthUrl(url) catch return error.InvalidLocationBlockFormat;
                if (forward_auth != null) return error.InvalidLocationBlockFormat;
                forward_auth = .{ .url = try allocator.dupe(u8, url) };
            } else if (std.mem.startsWith(u8, option, "forward_auth_upstream_headers:")) {
                fa_upstream_headers = option["forward_auth_upstream_headers:".len..];
                fa_options_seen = true;
            } else if (std.mem.startsWith(u8, option, "forward_auth_client_headers:")) {
                fa_client_headers = option["forward_auth_client_headers:".len..];
                fa_options_seen = true;
            } else if (std.mem.startsWith(u8, option, "forward_auth_body:")) {
                fa_body = std.fmt.parseInt(usize, option["forward_auth_body:".len..], 10) catch return error.InvalidLocationBlockFormat;
                fa_options_seen = true;
            } else if (std.mem.startsWith(u8, option, "forward_auth_timeout_ms:")) {
                fa_timeout_ms = std.fmt.parseInt(u32, option["forward_auth_timeout_ms:".len..], 10) catch return error.InvalidLocationBlockFormat;
                fa_options_seen = true;
            } else if (std.mem.startsWith(u8, option, "forward_auth_failure_status:")) {
                fa_failure_status = std.fmt.parseInt(u16, option["forward_auth_failure_status:".len..], 10) catch return error.InvalidLocationBlockFormat;
                switch (fa_failure_status) {
                    401, 403, 500, 502, 503, 504 => {},
                    else => return error.InvalidLocationBlockFormat,
                }
                fa_options_seen = true;
            } else if (std.mem.eql(u8, option, "client_cert:required")) {
                client_cert.required = true;
            } else if (std.mem.startsWith(u8, option, "client_cert_allow:")) {
                const spec = option["client_cert_allow:".len..];
                const sep = std.mem.findScalar(u8, spec, ':') orelse return error.InvalidLocationBlockFormat;
                const kind = http.location_router.clientCertMatcherKind(spec[0..sep]) orelse return error.InvalidLocationBlockFormat;
                const hex = spec[sep + 1 ..];
                if (hex.len == 0 or hex.len % 2 != 0) return error.InvalidLocationBlockFormat;
                const decoded = try allocator.alloc(u8, hex.len / 2);
                defer allocator.free(decoded);
                _ = std.fmt.hexToBytes(decoded, hex) catch return error.InvalidLocationBlockFormat;
                const value = http.location_router.normalizeClientCertMatcherValue(allocator, kind, decoded) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidClientCertMatcher => return error.InvalidLocationBlockFormat,
                };
                errdefer allocator.free(value);
                const idx = for (http.location_router.client_cert_matcher_kinds, 0..) |k, i| {
                    if (std.mem.eql(u8, k, kind)) break i;
                } else unreachable;
                try cc_lists[idx].append(allocator, value);
            } else if (std.mem.startsWith(u8, option, "auth:")) {
                auth = http.location_router.AuthMode.parse(option["auth:".len..]) orelse return error.InvalidLocationBlockFormat;
            } else if (std.mem.startsWith(u8, option, "stream:")) {
                proxy_streaming_policy = http.location_router.ProxyStreamingPolicy.parse(option["stream:".len..]) orelse return error.InvalidLocationBlockFormat;
            } else if (std.mem.startsWith(u8, option, "early_data:")) {
                early_data = http.location_router.EarlyDataPolicy.parse(option["early_data:".len..]) orelse return error.InvalidLocationBlockFormat;
            } else if (std.mem.startsWith(u8, option, "proxy_early_data:")) {
                proxy_early_data = http.location_router.ProxyEarlyDataPolicy.parse(option["proxy_early_data:".len..]) orelse return error.InvalidLocationBlockFormat;
            } else if (std.mem.startsWith(u8, option, "set_header:")) {
                try set_headers.ensureUnusedCapacity(allocator, 1);
                set_headers.appendAssumeCapacity(try parseProxySetHeaderOption(allocator, option["set_header:".len..], set_headers.items));
            } else {
                return error.InvalidLocationBlockFormat;
            }
        }
        if (proxy_early_data == .rfc8470 or set_headers.items.len > 0) switch (action) {
            .proxy_pass => {},
            else => return error.InvalidLocationBlockFormat,
        };
        {
            // Ownership moves into `client_cert`; its errdefer frees from here.
            const targets = .{ &client_cert.fingerprints, &client_cert.subjects, &client_cert.issuers, &client_cert.san_dns, &client_cert.san_emails, &client_cert.san_uris };
            inline for (targets, 0..) |target, i| {
                target.* = try cc_lists[i].toOwnedSlice(allocator);
            }
        }
        if (forward_auth) |*fa| {
            fa.max_body_bytes = fa_body;
            fa.timeout_ms = fa_timeout_ms;
            fa.failure_status = fa_failure_status;
            if (fa_upstream_headers) |raw_names| fa.upstream_headers = try parseForwardAuthHeaderNames(allocator, raw_names);
            if (fa_client_headers) |raw_names| fa.client_headers = try parseForwardAuthHeaderNames(allocator, raw_names);
        } else if (fa_options_seen) {
            return error.InvalidLocationBlockFormat;
        }
        if (websocket_on) switch (action) {
            .proxy_pass => {},
            else => return error.InvalidLocationBlockFormat,
        } else if (websocket_options_seen) return error.InvalidLocationBlockFormat;
        if (response_stream_options_seen) switch (action) {
            .proxy_pass => {},
            else => return error.InvalidLocationBlockFormat,
        };
        if (websocket_origins) |raw_origins| websocket.origins = try parseWebSocketOrigins(allocator, raw_origins);
        errdefer websocket.deinit(allocator);

        try out.append(allocator, .{
            .match_type = match_type,
            .pattern = try allocator.dupe(u8, pattern),
            .priority = priority,
            .action = action,
            .error_pages = &.{},
            .auth = auth,
            .proxy_streaming_policy = proxy_streaming_policy,
            .early_data = early_data,
            .proxy_early_data = proxy_early_data,
            .proxy_set_headers = &.{},
            .forward_auth = forward_auth,
            .client_cert = client_cert,
            .websocket = if (websocket_on) websocket else null,
            .response_stream = response_stream,
        });
        action_owned = false;
        forward_auth = null;
        client_cert = .{};
        websocket = .{};
        if (set_headers.items.len > 0) {
            out.items[out.items.len - 1].proxy_set_headers = try set_headers.toOwnedSlice(allocator);
        } else {
            set_headers.deinit(allocator);
        }
    }

    return out.toOwnedSlice(allocator);
}

/// Decode one `set_header:<hex name>:<hex value>` location option (#809) and
/// re-validate it, so a hand-written `TARDIGRADE_LOCATION_BLOCKS` value gets the
/// same checks as the config-file directive.
fn parseProxySetHeaderOption(
    allocator: std.mem.Allocator,
    encoded: []const u8,
    existing: []const http.location_router.ProxySetHeader,
) !http.location_router.ProxySetHeader {
    const sep = std.mem.findScalar(u8, encoded, ':') orelse return error.InvalidLocationBlockFormat;
    const name_hex = encoded[0..sep];
    const value_hex = encoded[sep + 1 ..];
    if (name_hex.len % 2 != 0 or value_hex.len % 2 != 0) return error.InvalidLocationBlockFormat;
    const name = try allocator.alloc(u8, name_hex.len / 2);
    errdefer allocator.free(name);
    _ = std.fmt.hexToBytes(name, name_hex) catch return error.InvalidLocationBlockFormat;
    const value = try allocator.alloc(u8, value_hex.len / 2);
    errdefer allocator.free(value);
    _ = std.fmt.hexToBytes(value, value_hex) catch return error.InvalidLocationBlockFormat;
    http.location_router.validateProxySetHeader(name, value) catch return error.InvalidLocationBlockFormat;
    for (existing) |rule| {
        if (std.ascii.eqlIgnoreCase(rule.name, name)) return error.InvalidLocationBlockFormat;
    }
    return .{ .name = name, .value = value };
}

/// `forward_auth` shares the reverse proxy's upstream URL rules (absolute
/// http/https, a host) and adds the auth-subrequest constraints: no userinfo
/// (it would silently change the auth contract), no fragment, and no bytes
/// that could split the request line.
fn validateForwardAuthUrl(raw: []const u8) !void {
    try validateMirrorTargetUrlChecked(raw);
    for (raw) |byte| {
        if (byte <= 0x20 or byte == 0x7f) return error.InvalidConfigUrl;
    }
    const uri = std.Uri.parse(raw) catch return error.InvalidConfigUrl;
    if (uri.user != null or uri.password != null or uri.fragment != null) return error.InvalidConfigUrl;
}

fn parseWebSocketOrigins(allocator: std.mem.Allocator, raw: []const u8) ![]const []const u8 {
    var origins = std.ArrayList([]const u8).empty;
    errdefer {
        for (origins.items) |origin| allocator.free(origin);
        origins.deinit(allocator);
    }
    var it = std.mem.tokenizeAny(u8, raw, ", \t");
    while (it.next()) |origin| {
        if (!http.location_router.isValidWebSocketOrigin(origin)) return error.InvalidLocationBlockFormat;
        try origins.append(allocator, try allocator.dupe(u8, origin));
    }
    if (origins.items.len == 0) return error.InvalidLocationBlockFormat;
    return origins.toOwnedSlice(allocator);
}

fn parseForwardAuthHeaderNames(allocator: std.mem.Allocator, raw: []const u8) ![]const []const u8 {
    var names = std.ArrayList([]const u8).empty;
    errdefer {
        for (names.items) |name| allocator.free(name);
        names.deinit(allocator);
    }
    var it = std.mem.tokenizeAny(u8, raw, ", \t");
    while (it.next()) |name| {
        if (!http.headers.isValidHeaderName(name) or http.location_router.isProtectedForwardAuthHeader(name)) {
            return error.InvalidLocationBlockFormat;
        }
        try names.append(allocator, try allocator.dupe(u8, name));
    }
    if (names.items.len == 0) return error.InvalidLocationBlockFormat;
    return names.toOwnedSlice(allocator);
}

fn applyLocationErrorPages(allocator: std.mem.Allocator, blocks: []EdgeConfig.LocationBlock, raw: []const u8) !void {
    var it = std.mem.splitScalar(u8, raw, ';');
    while (it.next()) |entry_raw| {
        const entry = std.mem.trim(u8, entry_raw, " \t\r\n");
        if (entry.len == 0) continue;

        var fields = std.mem.splitScalar(u8, entry, '|');
        const match_type_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
        const pattern_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
        const status_codes_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
        const target_raw = fields.next() orelse return error.InvalidLocationBlockFormat;
        if (fields.next() != null) return error.InvalidLocationBlockFormat;

        const match_type = http.location_router.MatchType.parse(std.mem.trim(u8, match_type_raw, " \t\r\n")) orelse return error.InvalidLocationBlockFormat;
        const pattern = std.mem.trim(u8, pattern_raw, " \t\r\n");
        const target = std.mem.trim(u8, target_raw, " \t\r\n");
        if (pattern.len == 0 or target.len == 0) return error.InvalidLocationBlockFormat;

        var code_tokens = std.mem.splitScalar(u8, status_codes_raw, ',');
        var status_codes = std.ArrayList(u16).empty;
        defer status_codes.deinit(allocator);
        while (code_tokens.next()) |code_raw| {
            const code = std.fmt.parseInt(u16, std.mem.trim(u8, code_raw, " \t\r\n"), 10) catch return error.InvalidLocationBlockFormat;
            try status_codes.append(allocator, code);
        }
        if (status_codes.items.len == 0) return error.InvalidLocationBlockFormat;

        var matched_block: ?*EdgeConfig.LocationBlock = null;
        for (blocks) |*block| {
            if (block.match_type == match_type and std.mem.eql(u8, block.pattern, pattern)) {
                matched_block = block;
                break;
            }
        }
        const block = matched_block orelse return error.InvalidLocationBlockFormat;

        const existing_len = block.error_pages.len;
        const merged = try allocator.alloc(http.location_router.ErrorPageRule, existing_len + 1);
        for (block.error_pages, 0..) |existing, idx| merged[idx] = existing;
        merged[existing_len] = .{
            .status_codes = try allocator.dupe(u16, status_codes.items),
            .target = try allocator.dupe(u8, target),
        };
        if (existing_len > 0) allocator.free(block.error_pages);
        block.error_pages = merged;
    }
}

fn parseBoolish(raw: []const u8) ?bool {
    if (std.ascii.eqlIgnoreCase(raw, "1") or std.ascii.eqlIgnoreCase(raw, "true") or std.ascii.eqlIgnoreCase(raw, "on") or std.ascii.eqlIgnoreCase(raw, "yes")) return true;
    if (std.ascii.eqlIgnoreCase(raw, "0") or std.ascii.eqlIgnoreCase(raw, "false") or std.ascii.eqlIgnoreCase(raw, "off") or std.ascii.eqlIgnoreCase(raw, "no")) return false;
    return null;
}

fn parseInternalRedirectRules(allocator: std.mem.Allocator, raw: []const u8) ![]EdgeConfig.InternalRedirectRule {
    var out = std.ArrayList(EdgeConfig.InternalRedirectRule).empty;
    errdefer {
        for (out.items) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.target);
        }
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, ';');
    while (it.next()) |entry| {
        const trimmed = std.mem.trim(u8, entry, " \t\r\n");
        if (trimmed.len == 0) continue;
        var fields = std.mem.splitScalar(u8, trimmed, '|');
        const method_raw = fields.next() orelse return error.InvalidInternalRedirectRuleFormat;
        const pattern_raw = fields.next() orelse return error.InvalidInternalRedirectRuleFormat;
        const target_raw = fields.next() orelse return error.InvalidInternalRedirectRuleFormat;
        if (fields.next() != null) return error.InvalidInternalRedirectRuleFormat;
        const method = std.mem.trim(u8, method_raw, " \t\r\n");
        const pattern = std.mem.trim(u8, pattern_raw, " \t\r\n");
        const target = std.mem.trim(u8, target_raw, " \t\r\n");
        if (method.len == 0 or pattern.len == 0 or target.len == 0) return error.InvalidInternalRedirectRuleFormat;
        try out.append(allocator, .{
            .method = try allocator.dupe(u8, method),
            .pattern = try allocator.dupe(u8, pattern),
            .target = try allocator.dupe(u8, target),
        });
    }
    return out.toOwnedSlice(allocator);
}

fn parseNamedLocations(allocator: std.mem.Allocator, raw: []const u8) ![]EdgeConfig.NamedLocation {
    var out = std.ArrayList(EdgeConfig.NamedLocation).empty;
    errdefer {
        for (out.items) |entry| {
            allocator.free(entry.name);
            allocator.free(entry.path);
        }
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, ';');
    while (it.next()) |entry_raw| {
        const entry = std.mem.trim(u8, entry_raw, " \t\r\n");
        if (entry.len == 0) continue;
        const sep = std.mem.findScalar(u8, entry, '|') orelse return error.InvalidNamedLocationFormat;
        const name = std.mem.trim(u8, entry[0..sep], " \t\r\n");
        const path = std.mem.trim(u8, entry[sep + 1 ..], " \t\r\n");
        if (name.len == 0 or path.len == 0) return error.InvalidNamedLocationFormat;
        try out.append(allocator, .{
            .name = try allocator.dupe(u8, name),
            .path = try allocator.dupe(u8, path),
        });
    }
    return out.toOwnedSlice(allocator);
}

fn parseMirrorRules(allocator: std.mem.Allocator, raw: []const u8) ![]EdgeConfig.MirrorRule {
    var out = std.ArrayList(EdgeConfig.MirrorRule).empty;
    errdefer {
        for (out.items) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.target_url);
        }
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, ';');
    while (it.next()) |entry| {
        const trimmed = std.mem.trim(u8, entry, " \t\r\n");
        if (trimmed.len == 0) continue;
        var fields = std.mem.splitScalar(u8, trimmed, '|');
        const method_raw = fields.next() orelse return error.InvalidMirrorRuleFormat;
        const pattern_raw = fields.next() orelse return error.InvalidMirrorRuleFormat;
        const target_raw = fields.next() orelse return error.InvalidMirrorRuleFormat;
        if (fields.next() != null) return error.InvalidMirrorRuleFormat;
        const method = std.mem.trim(u8, method_raw, " \t\r\n");
        const pattern = std.mem.trim(u8, pattern_raw, " \t\r\n");
        const target = std.mem.trim(u8, target_raw, " \t\r\n");
        if (method.len == 0 or pattern.len == 0 or target.len == 0) return error.InvalidMirrorRuleFormat;
        try out.append(allocator, .{
            .method = try allocator.dupe(u8, method),
            .pattern = try allocator.dupe(u8, pattern),
            .target_url = try allocator.dupe(u8, target),
        });
    }
    return out.toOwnedSlice(allocator);
}

fn parseTlsSniCerts(allocator: std.mem.Allocator, raw: []const u8) ![]EdgeConfig.TlsSniCert {
    var out = std.ArrayList(EdgeConfig.TlsSniCert).empty;
    errdefer {
        for (out.items) |sc| {
            allocator.free(sc.server_name);
            allocator.free(sc.cert_path);
            allocator.free(sc.key_path);
        }
        out.deinit(allocator);
    }

    var it = std.mem.splitScalar(u8, raw, '|');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t\r\n");
        if (trimmed.len == 0) continue;
        var fields = std.mem.splitScalar(u8, trimmed, ':');
        const host_raw = fields.next() orelse return error.InvalidTlsSniCertFormat;
        const cert_raw = fields.next() orelse return error.InvalidTlsSniCertFormat;
        const key_raw = fields.next() orelse return error.InvalidTlsSniCertFormat;
        if (fields.next() != null) return error.InvalidTlsSniCertFormat;
        const host = std.mem.trim(u8, host_raw, " \t\r\n");
        const cert = std.mem.trim(u8, cert_raw, " \t\r\n");
        const key = std.mem.trim(u8, key_raw, " \t\r\n");
        if (host.len == 0 or cert.len == 0 or key.len == 0) return error.InvalidTlsSniCertFormat;
        try out.append(allocator, .{
            .server_name = try allocator.dupe(u8, host),
            .cert_path = try allocator.dupe(u8, cert),
            .key_path = try allocator.dupe(u8, key),
        });
    }
    return out.toOwnedSlice(allocator);
}

pub fn hasTlsFiles(cfg: *const EdgeConfig) bool {
    return cfg.tls_cert_path.len > 0 and cfg.tls_key_path.len > 0;
}

/// Whether the main TCP listener is a native-TLS listener.  This is broader
/// than `hasTlsFiles`: automatic HTTPS deliberately starts native TLS before
/// it has obtained its first certificate, failing handshakes closed until a
/// credential generation is published.
pub fn usesNativeTls(cfg: *const EdgeConfig) bool {
    return hasTlsFiles(cfg) or cfg.tls_acme_enabled;
}

/// True when this binary was built with the Bare Systems appliance TLS
/// profile (#379/#392): pure-Zig TLS only, fixed single-identity credential
/// contract, no OpenSSL linkage.
pub const is_appliance_tls_profile =
    std.mem.eql(u8, build_options.tls_profile, "appliance");

/// #488: native (pure-Zig) resumption mode this config resolves to. Callers
/// must only rely on this after `validate()` has succeeded — an unrecognized
/// raw string falls back to `.disabled`, the safe default, rather than
/// silently picking some other mode.
pub fn nativeResumptionMode(cfg: *const EdgeConfig) tls_core.resumption_runtime.Mode {
    if (std.mem.eql(u8, cfg.tls_native_resumption_mode, "stateful")) return .stateful;
    if (std.mem.eql(u8, cfg.tls_native_resumption_mode, "stateless")) return .stateless;
    if (std.mem.eql(u8, cfg.tls_native_resumption_mode, "hybrid")) return .hybrid;
    return .disabled;
}

/// #488: native ticket usage policy this config resolves to. See
/// `nativeResumptionMode` for the same "only valid after `validate()`"
/// caveat.
pub fn nativeResumptionTicketUsage(cfg: *const EdgeConfig) tls_core.resumption_runtime.TicketUsage {
    if (std.mem.eql(u8, cfg.tls_native_resumption_ticket_usage, "single_use")) return .single_use;
    return .reusable;
}

/// #488: native resumption settings are a distinct configuration boundary
/// from the OpenSSL-facing `tls_session_*` fields — validated deterministically
/// here rather than silently coerced at load time, so an invalid mode,
/// usage, or ticket lifetime fails startup/reload instead of falling back.
/// Pure and logless (like `validateOtelSampleRate`); `validate()` logs the
/// specific reason at its call site.
fn validateNativeResumptionConfig(cfg: *const EdgeConfig) !void {
    const mode = cfg.tls_native_resumption_mode;
    if (!std.mem.eql(u8, mode, "disabled") and
        !std.mem.eql(u8, mode, "stateful") and
        !std.mem.eql(u8, mode, "stateless") and
        !std.mem.eql(u8, mode, "hybrid"))
    {
        return error.InvalidConfigValue;
    }

    const usage = cfg.tls_native_resumption_ticket_usage;
    if (!std.mem.eql(u8, usage, "reusable") and !std.mem.eql(u8, usage, "single_use")) {
        return error.InvalidConfigValue;
    }

    if (!std.mem.eql(u8, mode, "disabled")) {
        const lifetime = cfg.tls_native_resumption_ticket_lifetime_seconds;
        if (lifetime == 0 or lifetime > tls_core.session.max_lifetime_seconds) {
            return error.InvalidConfigValue;
        }
    }
}

fn validateNativeTicketKeyPathConfig(cfg: *const EdgeConfig) !void {
    if (cfg.tls_native_ticket_keys_path.len == 0) return;
    const mode = nativeResumptionMode(cfg);
    if (!(mode == .stateless or mode == .hybrid)) return error.InvalidConfigValue;
}

/// Server-name policy for the downstream TLS identity (#392). A configured
/// name must always be one valid, non-wildcard DNS host name. The appliance
/// profile additionally requires exactly one identity: a server name must be
/// present when TLS is enabled and the multi-identity `tls_sni_certs`
/// mechanism is rejected.
fn validateTlsServerNamePolicy(cfg: *const EdgeConfig) !void {
    if (cfg.tls_server_name.len > 0) {
        tls_core.appliance_credentials.validateServerName(cfg.tls_server_name) catch {
            std.log.err("config validation failed: TARDIGRADE_TLS_SERVER_NAME must be a single non-wildcard DNS host name", .{});
            return error.InvalidConfigValue;
        };
    }
    if (!is_appliance_tls_profile) return;

    // Self-contained cert/key cardinality check: the appliance profile must
    // never treat a cert-only or key-only configuration as "TLS disabled"
    // and silently fall through to plaintext. This does not rely on
    // `hasTlsFiles()` (AND semantics: false for either half missing) or on
    // `validateTlsCertKeyPair` running later in `validate()`.
    if ((cfg.tls_cert_path.len == 0) != (cfg.tls_key_path.len == 0)) {
        std.log.err("config validation failed: the appliance TLS profile requires TARDIGRADE_TLS_CERT_PATH and TARDIGRADE_TLS_KEY_PATH to both be set or both be empty", .{});
        return error.InvalidConfigPath;
    }

    // Exactly one identity, configured directly: no SNI bundle, and no
    // per-server-block TLS certificates (even a single "default" block,
    // which `applyServerBlockTlsConfig` folds into the top-level cert/key
    // path and would otherwise pass unnoticed).
    if (cfg.tls_sni_certs.len > 0) {
        std.log.err("config validation failed: the appliance TLS profile supports exactly one identity; TARDIGRADE_TLS_SNI_CERTS must be empty", .{});
        return error.InvalidConfigValue;
    }
    for (cfg.server_blocks) |block| {
        if (block.tls_cert_path.len > 0 or block.tls_key_path.len > 0) {
            std.log.err("config validation failed: the appliance TLS profile does not support per-server-block TLS certificates; configure TARDIGRADE_TLS_CERT_PATH/TARDIGRADE_TLS_KEY_PATH directly", .{});
            return error.InvalidConfigValue;
        }
    }

    if (hasTlsFiles(cfg) and cfg.tls_server_name.len == 0) {
        std.log.err("config validation failed: the appliance TLS profile requires TARDIGRADE_TLS_SERVER_NAME when TLS is enabled", .{});
        return error.InvalidConfigValue;
    }
}

/// Reject appliance-profile configuration that requests behavior the native
/// engine cannot honor, rather than silently accepting it and either
/// dropping every connection at runtime (client-cert verification), doing
/// nothing (OCSP/CRL/ACME/session resumption — all OpenSSL-terminator-only
/// features this owner never constructs), or binding a UDP socket that can
/// never bootstrap (HTTP/3 without a complete identity). Every check here
/// is a request the operator explicitly made — none of the fields checked
/// default to a rejected value in the appliance profile (`loadFromEnv` sets
/// appliance-appropriate defaults for `tls_min_version` and the session
/// cache/ticket flags), so a config that never touches these settings
/// always passes.
/// #634/#649: capability gate shared by every TLS profile — `general` and
/// `appliance` are both native-only builds. These are implementation
/// limits of the native TCP TLS path — settings only the retired OpenSSL
/// adapter implemented must fail deterministically at validation time
/// rather than being silently ignored. Appliance-only *product policy*
/// (single identity, required server name, HTTP/3 feature restrictions)
/// lives in `validateApplianceTlsProfile`/`validateTlsServerNamePolicy`
/// instead.
/// Mirrors `tls.credentials.max_chain_entries`: a deeper client chain could
/// never be presented to the verifier.
const max_client_verify_depth = 8;

/// Parse and validate the automatic-HTTPS grammar of
/// docs/ACME_AUTOMATIC_HTTPS.md §4 (#832, phase A2). Runs *before* the final
/// "not supported yet" gate so later phases consume a stable, validated
/// contract and invalid combinations fail deterministically; passing it never
/// enables ACME. Deterministic messages carry no secrets.
fn validateAcmeConfig(cfg: *const EdgeConfig) !void {
    const acme_url = @import("acme/url.zig");
    const acme_contact = @import("acme/contact.zig");
    const acme_groups = @import("acme/groups.zig");
    const acme_names = @import("acme/names.zig");
    if (cfg.tls_acme_eab_requested) {
        logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_ACME_EAB_KID/_EAB_HMAC_KEY_PATH (external account binding) is reserved and not implemented", .{});
        return error.InvalidConfigValue;
    }
    if (!cfg.tls_acme_enabled) {
        // §4.5 step 1: with the opt-in off, every non-default ACME setting is
        // an error so none can be silently inert.
        if (acmeSettingsNonDefault(cfg)) {
            logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_ACME_* settings require TARDIGRADE_TLS_AUTOMATIC_HTTPS=true", .{});
            return error.InvalidConfigValue;
        }
        return;
    }
    _ = acme_url.parse(cfg.tls_acme_directory_url) catch {
        logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_ACME_DIRECTORY_URL must be an https:// URL with a host, no userinfo or fragment, at most 2048 bytes", .{});
        return error.InvalidConfigValue;
    };
    if (!cfg.tls_acme_agree_tos) {
        logConfigDiagnostic("config validation failed: automatic HTTPS requires TARDIGRADE_TLS_ACME_AGREE_TOS=true (accept the CA's terms of service)", .{});
        return error.InvalidConfigValue;
    }
    if (cfg.tls_acme_cert_dir.len == 0) {
        logConfigDiagnostic("config validation failed: automatic HTTPS requires TARDIGRADE_TLS_ACME_STATE_DIR (or its alias TARDIGRADE_TLS_ACME_CERT_DIR)", .{});
        return error.InvalidConfigValue;
    }
    // Test names are meaningful only against a non-default directory with an
    // explicit trust bundle (§4.2).
    const private_ca = !std.mem.eql(u8, cfg.tls_acme_directory_url, default_acme_directory_url) and cfg.tls_acme_ca_bundle_path.len > 0;
    _ = acme_names.validate(cfg.tls_acme_domains_spec, private_ca) catch |err| {
        logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_ACME_DOMAINS is invalid ({s}); see docs/ACME_AUTOMATIC_HTTPS.md §4.2", .{@errorName(err)});
        return error.InvalidConfigValue;
    };
    if (cfg.tls_acme_email.len > 0 and !acme_contact.isPlausibleEmail(cfg.tls_acme_email)) {
        logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_ACME_EMAIL is not a plausible address", .{});
        return error.InvalidConfigValue;
    }
    if (cfg.tls_acme_renew_days_before_expiry < 1 or cfg.tls_acme_renew_days_before_expiry > 60) {
        logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_ACME_RENEW_DAYS_BEFORE_EXPIRY must be in 1..=60", .{});
        return error.InvalidConfigValue;
    }
    const challenge_policy = acme_groups.parseChallengePolicy(cfg.tls_acme_challenges) catch |err| {
        logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_ACME_CHALLENGES is invalid ({s}); accepted values are \"http-01\", \"tls-alpn-01\", or both comma-separated without duplicates", .{@errorName(err)});
        return error.InvalidConfigValue;
    };
    // A pre-provisioned account key must exist; it is read, never created.
    try validateOptionalFile(cfg.tls_acme_account_key_path, "tls_acme_account_key_path");
    try validateOptionalFile(cfg.tls_acme_ca_bundle_path, "tls_acme_ca_bundle_path");
    // §8.0: the dedicated HTTP-01 challenge listener address. Required when
    // `http-01` or `https_redirect` is enabled; startup-fixed and must not
    // collide with the main listener when bound (#881). In `tls-alpn-01`-only
    // mode without `https_redirect`, the listener is not bound, so only
    // address syntax is checked here.
    const http01_listen = parseAcmeHttp01Listen(cfg.tls_acme_http01_listen) catch {
        logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_ACME_HTTP01_LISTEN must be host:port with a literal, bindable IP address", .{});
        return error.InvalidConfigValue;
    };
    if (challenge_policy.http01 or cfg.tls_https_redirect) {
        // #897 review: compare normalized endpoints (catching wildcard overlap,
        // e.g. main `127.0.0.1:80` vs ACME `0.0.0.0:80`), not raw host strings.
        // `parseAcmeHttp01Listen` above already proved `http01_listen.host`
        // parses; `cfg.listen_host` is validated the same way at bind time
        // (`edge_gateway.run`), so a parse failure here just means that bind
        // will fail on its own and the raw-string fallback below still catches
        // the exact-match case.
        const http01_addr = std.Io.net.IpAddress.parse(http01_listen.host, http01_listen.port) catch unreachable;
        const overlaps = if (std.Io.net.IpAddress.parse(cfg.listen_host, cfg.listen_port)) |main_addr|
            listenAddressesOverlap(main_addr, http01_addr)
        else |_|
            std.mem.eql(u8, http01_listen.host, cfg.listen_host) and http01_listen.port == cfg.listen_port;
        if (overlaps) {
            logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_ACME_HTTP01_LISTEN must not overlap the main listener ({s}:{d})", .{ cfg.listen_host, cfg.listen_port });
            return error.InvalidConfigValue;
        }
    }
}

/// Any ACME setting that differs from its default.
fn acmeSettingsNonDefault(cfg: *const EdgeConfig) bool {
    return !std.mem.eql(u8, cfg.tls_acme_directory_url, default_acme_directory_url) or
        cfg.tls_acme_cert_dir.len != 0 or
        cfg.tls_acme_domains.len != 0 or
        cfg.tls_acme_domains_spec.len != 0 or
        cfg.tls_acme_email.len != 0 or
        cfg.tls_acme_account_key_path.len != 0 or
        cfg.tls_acme_renew_days_before_expiry != 30 or
        cfg.tls_acme_agree_tos or
        cfg.tls_acme_ca_bundle_path.len != 0 or
        !std.mem.eql(u8, cfg.tls_acme_challenges, "http-01") or
        !std.mem.eql(u8, cfg.tls_acme_http01_listen, default_acme_http01_listen) or
        cfg.tls_https_redirect;
}

/// Design §4.7: a hostname present in both a manual SNI mapping
/// (`TARDIGRADE_TLS_SNI_CERTS`) and `acme_domains` is a config error.
/// Silent precedence would hide an expired manual cert or a stale managed
/// one; the default identity (no hostname of its own) is unaffected and may
/// freely coexist with managed names (§4.7, §7.4).
fn validateAcmeManualOverlap(cfg: *const EdgeConfig) !void {
    if (!cfg.tls_acme_enabled) return;
    for (cfg.tls_sni_certs) |sni| {
        for (cfg.tls_acme_domains) |managed| {
            if (std.ascii.eqlIgnoreCase(sni.server_name, managed)) {
                logConfigDiagnostic("config validation failed: '{s}' is configured both as a manual TARDIGRADE_TLS_SNI_CERTS hostname and an ACME-managed TARDIGRADE_TLS_ACME_DOMAINS hostname; see docs/ACME_AUTOMATIC_HTTPS.md §4.7", .{sni.server_name});
                return error.InvalidConfigValue;
            }
        }
    }
}

fn validateNativeTlsBuildConfig(cfg: *const EdgeConfig) !void {
    // ACME is checked before the TLS-files gate below: enabling ACME is a
    // request to *obtain* credentials, so it is meaningful — and must fail
    // deterministically — precisely when no cert/key pair is configured
    // yet. Every check after the gate concerns behavior of an active local
    // identity and is inert without one.
    try validateAcmeConfig(cfg);
    try validateAcmeManualOverlap(cfg);
    // The profile gate (§4.6) and the experimental gate (§4.5): enabling
    // ACME is only accepted by general-profile builds compiled with
    // `-Dacme-experimental`; `tardi run` activates it for real (#884) once
    // this gate passes -- `rejectAcmeRuntime`'s blanket "not implemented
    // yet" refusal, which previously stopped every build here regardless of
    // this gate, is gone (the whole reason A4 existed was to lift it). The
    // experimental gate and the release-support claim in
    // `docs/SUPPORT_MATRIX.md` stay closed until A7 (#837).
    if (cfg.tls_acme_enabled and (!build_options.acme_experimental or is_appliance_tls_profile)) {
        logConfigDiagnostic("config validation failed: native-TLS builds do not support TARDIGRADE_TLS_ACME_ENABLED (ACME issuance/renewal is not implemented by native Tardigrade and #649 retired the only production build that ever supported it, #634)", .{});
        return error.UnsupportedNativeTlsConfiguration;
    }

    // Checked before the gate for the same reason as ACME: it is precisely
    // the no-identity case that must not fall through to plaintext.
    if (cfg.anyClientAuth() and !usesNativeTls(cfg)) {
        // Without a server identity the listener would serve plaintext, i.e.
        // unauthenticated, despite client verification being demanded.
        logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_CLIENT_VERIFY requires a native TLS listener (certificate/key files or automatic HTTPS)", .{});
        return error.UnsupportedNativeTlsConfiguration;
    }

    if (!usesNativeTls(cfg)) return;

    if (!std.mem.eql(u8, cfg.tls_min_version, "1.3") or !std.mem.eql(u8, cfg.tls_max_version, "1.3")) {
        logConfigDiagnostic("config validation failed: native-TLS builds are TLS 1.3-only; TARDIGRADE_TLS_MIN_VERSION and TARDIGRADE_TLS_MAX_VERSION must both be \"1.3\"", .{});
        return error.UnsupportedNativeTlsConfiguration;
    }
    if (cfg.tls_cipher_list.len > 0 or cfg.tls_cipher_suites.len > 0) {
        logConfigDiagnostic("config validation failed: native-TLS builds negotiate the built-in TLS 1.3 suite set; the OpenSSL-format TARDIGRADE_TLS_CIPHER_LIST/TARDIGRADE_TLS_CIPHER_SUITES overrides must be empty", .{});
        return error.UnsupportedNativeTlsConfiguration;
    }
    if (cfg.tls_client_verify and (cfg.tls_client_verify_depth == 0 or cfg.tls_client_verify_depth > max_client_verify_depth)) {
        logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_CLIENT_VERIFY_DEPTH must be between 1 and 8 (the TLS engine's peer-chain entry bound)", .{});
        return error.UnsupportedNativeTlsConfiguration;
    }
    for (cfg.server_blocks) |*block| {
        const depth = block.tls_client_verify_depth orelse continue;
        if (depth == 0 or depth > max_client_verify_depth) {
            logConfigDiagnostic("config validation failed: server block tls_client_verify_depth must be between 1 and 8 (the TLS engine's peer-chain entry bound)", .{});
            return error.UnsupportedNativeTlsConfiguration;
        }
    }
    if (cfg.tls_session_cache_enabled) {
        logConfigDiagnostic("config validation failed: native-TLS builds do not support TARDIGRADE_TLS_SESSION_CACHE (OpenSSL-terminator session cache); use TARDIGRADE_TLS_NATIVE_RESUMPTION_MODE instead", .{});
        return error.UnsupportedNativeTlsConfiguration;
    }
    if (cfg.tls_session_tickets_enabled) {
        logConfigDiagnostic("config validation failed: native-TLS builds do not support TARDIGRADE_TLS_SESSION_TICKETS (OpenSSL-terminator tickets); use TARDIGRADE_TLS_NATIVE_RESUMPTION_MODE instead", .{});
        return error.UnsupportedNativeTlsConfiguration;
    }
    if (cfg.tls_ocsp_stapling_enabled) {
        logConfigDiagnostic("config validation failed: native-TLS builds do not support TARDIGRADE_TLS_OCSP_STAPLING", .{});
        return error.UnsupportedNativeTlsConfiguration;
    }
    if (cfg.tls_crl_check) {
        logConfigDiagnostic("config validation failed: native-TLS builds do not support TARDIGRADE_TLS_CRL_CHECK", .{});
        return error.UnsupportedNativeTlsConfiguration;
    }
    if (cfg.tls_ocsp_auto_refresh) {
        logConfigDiagnostic("config validation failed: native-TLS builds do not support TARDIGRADE_TLS_OCSP_AUTO_REFRESH", .{});
        return error.UnsupportedNativeTlsConfiguration;
    }
    if (cfg.tls_dynamic_reload_interval_ms != 0) {
        logConfigDiagnostic("config validation failed: native-TLS builds do not support TARDIGRADE_TLS_DYNAMIC_RELOAD_INTERVAL_MS (no filesystem credential watcher; rotate credentials via SIGHUP reload or restart)", .{});
        return error.UnsupportedNativeTlsConfiguration;
    }
    if (cfg.proxy_protocol_mode != .off) {
        logConfigDiagnostic("config validation failed: native-TLS builds do not support TARDIGRADE_PROXY_PROTOCOL; the native TLS path closes every connection before the handshake when a PROXY preface is expected", .{});
        return error.UnsupportedNativeTlsConfiguration;
    }
}

fn validateApplianceTlsProfile(cfg: *const EdgeConfig) !void {
    if (!is_appliance_tls_profile) return;

    // A configured server name with no credential files is inert — the
    // owner is never constructed, so the appliance silently starts
    // plaintext despite `tls_server_name` implying TLS was intended.
    if (cfg.tls_server_name.len > 0 and !hasTlsFiles(cfg)) {
        logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_SERVER_NAME is set but TARDIGRADE_TLS_CERT_PATH/TARDIGRADE_TLS_KEY_PATH are not; the appliance profile would start in plaintext with an inert server-name setting", .{});
        return error.UnsupportedApplianceConfiguration;
    }

    if (cfg.http3_enabled and !hasTlsFiles(cfg)) {
        logConfigDiagnostic("config validation failed: the appliance TLS profile requires TARDIGRADE_TLS_CERT_PATH/TARDIGRADE_TLS_KEY_PATH when TARDIGRADE_HTTP3_ENABLED is true; HTTP/3 cannot bootstrap without a complete identity", .{});
        return error.UnsupportedApplianceConfiguration;
    }
    if (cfg.http3_enabled and cfg.http3_enable_0rtt) {
        logConfigDiagnostic("config validation failed: the appliance TLS profile does not support TARDIGRADE_HTTP3_ENABLE_0RTT", .{});
        return error.UnsupportedApplianceConfiguration;
    }
    if (cfg.http3_enabled and cfg.http3_connection_migration) {
        logConfigDiagnostic("config validation failed: the appliance TLS profile does not support TARDIGRADE_HTTP3_CONNECTION_MIGRATION", .{});
        return error.UnsupportedApplianceConfiguration;
    }
    if (cfg.http3_enabled and cfg.http3_retry_policy != .off) {
        logConfigDiagnostic("config validation failed: the appliance TLS profile does not support TARDIGRADE_HTTP3_RETRY_POLICY", .{});
        return error.UnsupportedApplianceConfiguration;
    }
}

fn validateGeoTrustConfig(blocked_country_count: usize, trust_required: bool, trusted_source_count: usize) !void {
    if (blocked_country_count == 0) return;
    if (!trust_required or trusted_source_count == 0) return error.InvalidGeoTrustConfig;
}

pub fn validate(cfg: *const EdgeConfig) !void {
    if (cfg.listen_port == 0) {
        std.log.err("config validation failed: listen_port must be between 1 and 65535", .{});
        return error.InvalidConfigPort;
    }
    if (cfg.http3_enabled and cfg.quic_port == 0) {
        std.log.err("config validation failed: quic_port must be between 1 and 65535 when HTTP/3 is enabled", .{});
        return error.InvalidConfigPort;
    }
    if (cfg.http3_alt_svc_max_age_seconds > 86_400) {
        std.log.err("config validation failed: http3_alt_svc_max_age_seconds must be <= 86400", .{});
        return error.InvalidConfigValue;
    }
    try validateListenerProtocolPolicy(cfg.http1_enabled, cfg.http2_enabled, usesNativeTls(cfg), true);

    validateAccessControlConfig(cfg.access_control_rules) catch |err| {
        std.log.err("config validation failed: TARDIGRADE_ACCESS_CONTROL contains an invalid rule: {}", .{err});
        return error.InvalidConfigValue;
    };
    validatePolicyConfig(cfg.policy_rules_raw, cfg.policy_user_scopes_raw, cfg.policy_approval_routes_raw) catch |err| {
        std.log.err("config validation failed: policy configuration contains an invalid entry: {}", .{err});
        return error.InvalidConfigValue;
    };
    if (cfg.real_ip_header.len > 0 and !http.headers.isValidHeaderName(cfg.real_ip_header)) {
        std.log.err("config validation failed: TARDIGRADE_REAL_IP_HEADER is not a valid header name", .{});
        return error.InvalidConfigValue;
    }
    // #903: the generic proxy_pass response cache now has a bounded,
    // crash-safe disk tier and bounded stale-while-revalidate serving, so
    // TARDIGRADE_PROXY_CACHE_PATH and
    // TARDIGRADE_PROXY_CACHE_STALE_WHILE_REVALIDATE_SECONDS are real again
    // (shared with the legacy control-plane cache's own disk helpers).
    validateProxyCacheDiskPath(cfg.proxy_cache_path) catch {
        std.log.err("config validation failed: TARDIGRADE_PROXY_CACHE_PATH must be an absolute path with no NUL byte", .{});
        return error.InvalidConfigValue;
    };
    validateProxyCacheStaleWhileRevalidate(cfg.proxy_cache_stale_while_revalidate_seconds, cfg.proxy_cache_ttl_seconds) catch {
        std.log.err("config validation failed: TARDIGRADE_PROXY_CACHE_STALE_WHILE_REVALIDATE_SECONDS requires a nonzero TARDIGRADE_PROXY_CACHE_TTL_SECONDS and must be <= 604800 (7 days)", .{});
        return error.InvalidConfigValue;
    };
    validateProxyResponseCacheBounds(
        cfg.proxy_cache_ttl_seconds,
        cfg.proxy_response_cache_max_object_bytes,
        cfg.proxy_response_cache_max_entries,
        cfg.proxy_response_cache_max_total_bytes,
    ) catch {
        std.log.err("config validation failed: TARDIGRADE_PROXY_CACHE_TTL_SECONDS is nonzero but TARDIGRADE_PROXY_CACHE_MAX_OBJECT_BYTES/_MAX_ENTRIES/_MAX_TOTAL_BYTES must all be nonzero to bound the response cache", .{});
        return error.InvalidConfigValue;
    };
    validateProxyResponseCacheMaxVaryVariants(cfg.proxy_cache_ttl_seconds, cfg.proxy_response_cache_max_vary_variants) catch {
        std.log.err("config validation failed: TARDIGRADE_PROXY_CACHE_MAX_VARY_VARIANTS must be nonzero and no greater than 16", .{});
        return error.InvalidConfigValue;
    };
    validateProxyResponseCacheDiskBounds(
        cfg.proxy_cache_path,
        cfg.proxy_response_cache_disk_max_entries,
        cfg.proxy_response_cache_disk_max_total_bytes,
    ) catch {
        std.log.err("config validation failed: TARDIGRADE_PROXY_CACHE_PATH is set but TARDIGRADE_PROXY_CACHE_DISK_MAX_ENTRIES/_MAX_TOTAL_BYTES must both be nonzero to bound the disk tier", .{});
        return error.InvalidConfigValue;
    };
    if (cfg.proxy_response_cache_revalidation_max_concurrency == 0) {
        std.log.err("config validation failed: TARDIGRADE_PROXY_CACHE_REVALIDATION_MAX_CONCURRENCY must be nonzero", .{});
        return error.InvalidConfigValue;
    }
    validateGeoTrustConfig(cfg.geo_blocked_countries.len, cfg.trust_require_upstream_identity, cfg.trusted_upstream_identities.len) catch {
        std.log.err("config validation failed: TARDIGRADE_GEO_BLOCKED_COUNTRIES requires TARDIGRADE_TRUST_REQUIRE_UPSTREAM_IDENTITY=true and at least one TARDIGRADE_TRUSTED_UPSTREAM_IDENTITIES entry", .{});
        return error.InvalidConfigValue;
    };

    if (std.mem.eql(u8, cfg.tls_min_version, "1.0") or std.mem.eql(u8, cfg.tls_min_version, "1.1") or
        std.mem.eql(u8, cfg.tls_max_version, "1.0") or std.mem.eql(u8, cfg.tls_max_version, "1.1"))
    {
        std.log.err("config validation failed: TLS 1.0 and 1.1 are not supported; set tls_min_version to 1.2 or 1.3", .{});
        return error.InvalidConfigTlsVersion;
    }
    try validateOptionalFile(cfg.tls_cert_path, "tls_cert_path");
    try validateOptionalFile(cfg.tls_key_path, "tls_key_path");
    validateNativeResumptionConfig(cfg) catch {
        std.log.err(
            "config validation failed: TARDIGRADE_TLS_NATIVE_RESUMPTION_MODE must be one of disabled/stateful/stateless/hybrid, TARDIGRADE_TLS_NATIVE_RESUMPTION_TICKET_USAGE must be reusable/single_use, and (once enabled) TARDIGRADE_TLS_NATIVE_RESUMPTION_TICKET_LIFETIME_SECONDS must be nonzero and <= {d} (mode='{s}' usage='{s}' lifetime={d})",
            .{ tls_core.session.max_lifetime_seconds, cfg.tls_native_resumption_mode, cfg.tls_native_resumption_ticket_usage, cfg.tls_native_resumption_ticket_lifetime_seconds },
        );
        return error.InvalidConfigValue;
    };
    if (cfg.tls_native_ticket_keys_path.len > 0) {
        try validateOptionalFile(cfg.tls_native_ticket_keys_path, "tls_native_ticket_keys_path");
        validateNativeTicketKeyPathConfig(cfg) catch {
            std.log.err("config validation failed: TARDIGRADE_TLS_NATIVE_TICKET_KEYS_PATH requires TARDIGRADE_TLS_NATIVE_RESUMPTION_MODE=stateless or hybrid", .{});
            return error.InvalidConfigValue;
        };
    }
    validateEarlyDataReplayConfig(cfg.tls_native_early_data_replay_max_entries) catch {
        std.log.err(
            "config validation failed: TARDIGRADE_TLS_NATIVE_EARLY_DATA_REPLAY_MAX_ENTRIES must be nonzero and <= {d} (got {d})",
            .{ tls_core.early_data_replay.hard_max_entries, cfg.tls_native_early_data_replay_max_entries },
        );
        return error.InvalidConfigValue;
    };
    try validateTlsServerNamePolicy(cfg);
    try validateNativeTlsBuildConfig(cfg);
    try validateApplianceTlsProfile(cfg);
    for (cfg.tls_sni_certs) |entry| {
        try validateOptionalFile(entry.cert_path, "tls_sni_cert.cert_path");
        try validateOptionalFile(entry.key_path, "tls_sni_cert.key_path");
    }
    for (cfg.server_blocks) |block| {
        if ((block.tls_cert_path.len == 0) != (block.tls_key_path.len == 0)) {
            std.log.err("config validation failed: server block TLS config requires both tls_cert_path and tls_key_path", .{});
            return error.InvalidConfigPath;
        }
        try validateOptionalFile(block.tls_cert_path, "server_block.tls_cert_path");
        try validateOptionalFile(block.tls_key_path, "server_block.tls_key_path");
        try validateOptionalUpstreamBaseUrl(block.upstream_base_url, "server_block.upstream_base_url");
        if (block.tls_client_ca_path) |ca| try validateOptionalFile(ca, "server_block.tls_client_ca_path");
        // #763: every effective policy that requests client certificates needs
        // its own (or the inherited) CA bundle; trust never falls back.
        const policy = cfg.clientAuthPolicy(&block);
        validateMtlsConsistency(policy.mode != .disabled, policy.ca_path) catch {
            std.log.err("config validation failed: server block enabling tls_client_verify requires tls_client_ca_path (its own or the listener-wide one)", .{});
            return error.InvalidConfigPath;
        };
    }
    try validateOptionalFile(cfg.tls_ocsp_response_path, "tls_ocsp_response_path");
    try validateOptionalFile(cfg.tls_client_ca_path, "tls_client_ca_path");
    try validateOptionalFile(cfg.tls_crl_path, "tls_crl_path");
    try validateOptionalDir(cfg.tls_acme_cert_dir, "tls_acme_cert_dir");
    try validateOptionalDir(cfg.chroot_dir, "chroot_dir");
    try validateOptionalPathForErrorLog(cfg.error_log_path, "error_log_path");
    for (cfg.location_blocks) |block| {
        if (block.error_pages.len > 0) switch (block.action) {
            .static_root => |root| try validateOptionalDir(root.root, "location.error_page_root"),
            else => {},
        };
        for (block.error_pages) |rule| {
            if (isAbsoluteHttpUrl(rule.target)) continue;
            if (rule.target.len == 0) {
                std.log.err("config validation failed: location error_page target must not be empty", .{});
                return error.InvalidConfigPath;
            }
        }
    }

    try validateOptionalUpstreamBaseUrl(cfg.upstream_base_url, "upstream_base_url");
    try validateUpstreamBaseUrlList(cfg.upstream_base_urls, "upstream_base_urls");
    try validateUpstreamBaseUrlList(cfg.upstream_backup_base_urls, "upstream_backup_base_urls");
    try validateOptionalAbsoluteUrl(cfg.grpc_upstream, "grpc_upstream");
    for (cfg.mirror_rules) |rule| try validateMirrorTargetUrl(rule.target_url);
    for (cfg.location_blocks) |block| {
        switch (block.action) {
            .proxy_pass => |target| if (isAbsoluteHttpUrl(target) or isUnixEndpoint(target)) try validateOptionalUpstreamBaseUrl(target, "location.proxy_pass"),
            .fastcgi_pass => |target| try validateOptionalSocketEndpoint(target, "location.fastcgi_pass"),
            else => if (block.proxy_early_data == .rfc8470) return error.InvalidConfigValue,
        }
    }

    try validateOptionalSocketEndpoint(cfg.fastcgi_upstream, "fastcgi_upstream");
    try validateOptionalSocketEndpoint(cfg.uwsgi_upstream, "uwsgi_upstream");
    try validateOptionalSocketEndpoint(cfg.scgi_upstream, "scgi_upstream");
    try validateOptionalSocketEndpoint(cfg.memcached_upstream, "memcached_upstream");
    try validateOptionalSocketEndpoint(cfg.smtp_upstream, "smtp_upstream");
    try validateOptionalSocketEndpoint(cfg.imap_upstream, "imap_upstream");
    try validateOptionalSocketEndpoint(cfg.pop3_upstream, "pop3_upstream");
    try validateOptionalSocketEndpoint(cfg.tcp_proxy_upstream, "tcp_proxy_upstream");
    try validateOptionalSocketEndpoint(cfg.udp_proxy_upstream, "udp_proxy_upstream");

    // TLS cert and key must both be present or both absent.
    validateTlsCertKeyPair(cfg.tls_cert_path, cfg.tls_key_path) catch {
        std.log.err("config validation failed: TARDIGRADE_TLS_CERT_PATH and TARDIGRADE_TLS_KEY_PATH must both be set or both be empty", .{});
        return error.InvalidConfigPath;
    };

    // mTLS: CA path required when client verification is enabled.
    validateMtlsConsistency(cfg.tls_client_verify, cfg.tls_client_ca_path) catch {
        std.log.err("config validation failed: TARDIGRADE_TLS_CLIENT_CA_PATH must be set when TARDIGRADE_TLS_CLIENT_VERIFY is enabled", .{});
        return error.InvalidConfigPath;
    };

    // Numeric range validations.
    validateOtelSampleRate(cfg.otel_sample_rate) catch {
        std.log.err("config validation failed: TARDIGRADE_OTEL_SAMPLE_RATE must be between 0 and 100 (got {})", .{cfg.otel_sample_rate});
        return error.InvalidConfigValue;
    };
    validateBrotliQuality(cfg.compression_brotli_quality) catch {
        std.log.err("config validation failed: TARDIGRADE_COMPRESSION_BROTLI_QUALITY must be between 0 and 11 (got {})", .{cfg.compression_brotli_quality});
        return error.InvalidConfigValue;
    };
    validateUpstreamRetryAttempts(cfg.upstream_retry_attempts) catch {
        std.log.err("config validation failed: TARDIGRADE_UPSTREAM_RETRY_ATTEMPTS must be at least 1", .{});
        return error.InvalidConfigValue;
    };
    validateBufferedUpstreamResponseLimit(cfg.max_buffered_upstream_response_bytes) catch {
        std.log.err("config validation failed: TARDIGRADE_MAX_BUFFERED_UPSTREAM_RESPONSE_BYTES must be at least 1", .{});
        return error.InvalidConfigValue;
    };
    cfg.tls_buffer_limits.validate() catch {
        std.log.err("config validation failed: TLS buffer watermarks must satisfy low < high <= hard, fit native queue capacity, and preserve record/handshake reserves", .{});
        return error.InvalidConfigValue;
    };
    cfg.proxy_buffer_limits.validate() catch {
        std.log.err("config validation failed: proxy buffer watermarks must satisfy low < high <= hard and aggregate hard limits must be 0 or at least the per-stream hard limit", .{});
        return error.InvalidConfigValue;
    };
    validateProxyStreamBufferSize(cfg.proxy_stream_buffer_size) catch {
        std.log.err("config validation failed: TARDIGRADE_PROXY_STREAM_BUFFER_SIZE must be between 1 and 1048576 bytes", .{});
        return error.InvalidConfigValue;
    };
    validateProxyBufferLimitsCoverRelayAllocations(cfg.proxy_buffer_limits, cfg.proxy_stream_buffer_size) catch {
        std.log.err("config validation failed: TARDIGRADE_PROXY_BUFFER_PER_STREAM_HARD_LIMIT_BYTES must be at least the effective streaming relay allocation", .{});
        return error.InvalidConfigValue;
    };

    // Timeout relationship sanity checks — warn only, these are not hard errors
    // because operators may have intentional unusual configurations.
    if (cfg.upstream_timeout_budget_ms > 0 and cfg.upstream_timeout_ms > 0 and
        cfg.upstream_timeout_budget_ms < cfg.upstream_timeout_ms)
    {
        std.log.warn("config: TARDIGRADE_UPSTREAM_TIMEOUT_BUDGET_MS ({d}) is less than TARDIGRADE_UPSTREAM_TIMEOUT_MS ({d}); budget expires before a single attempt can complete", .{
            cfg.upstream_timeout_budget_ms,
            cfg.upstream_timeout_ms,
        });
    }
    if (cfg.request_total_timeout_ms > 0 and cfg.upstream_timeout_budget_ms > 0 and
        cfg.request_total_timeout_ms < cfg.upstream_timeout_budget_ms)
    {
        std.log.warn("config: TARDIGRADE_REQUEST_TOTAL_TIMEOUT_MS ({d}) is less than TARDIGRADE_UPSTREAM_TIMEOUT_BUDGET_MS ({d}); request deadline fires before upstream budget is exhausted", .{
            cfg.request_total_timeout_ms,
            cfg.upstream_timeout_budget_ms,
        });
    }
}

fn validateTlsCertKeyPair(cert_path: []const u8, key_path: []const u8) !void {
    if ((cert_path.len == 0) != (key_path.len == 0)) return error.InvalidConfigPath;
}

fn validateMtlsConsistency(client_verify: bool, ca_path: []const u8) !void {
    if (client_verify and ca_path.len == 0) return error.InvalidConfigPath;
}

fn validateAccessControlConfig(rules: []const u8) !void {
    http.access_control.AccessControl.validateConfig(rules) catch return error.InvalidConfigValue;
}

fn validatePolicyConfig(rules_raw: []const u8, scopes_raw: []const u8, approval_routes_raw: []const u8) !void {
    if (std.mem.trim(u8, rules_raw, " \t\r\n").len > 0) {
        var rules = std.mem.splitScalar(u8, rules_raw, ';');
        while (rules.next()) |entry_raw| {
            const entry = std.mem.trim(u8, entry_raw, " \t\r\n");
            if (entry.len == 0) return error.InvalidPolicyRule;
            var parts = std.mem.splitScalar(u8, entry, '|');
            const method = std.mem.trim(u8, parts.next() orelse return error.InvalidPolicyRule, " \t");
            const pattern = std.mem.trim(u8, parts.next() orelse return error.InvalidPolicyRule, " \t");
            _ = parts.next() orelse return error.InvalidPolicyRule; // required scope (may be empty)
            const approval = std.mem.trim(u8, parts.next() orelse return error.InvalidPolicyRule, " \t");
            const hours = std.mem.trim(u8, parts.next() orelse return error.InvalidPolicyRule, " \t");
            const device_pattern = std.mem.trim(u8, parts.next() orelse return error.InvalidPolicyRule, " \t");
            if (parts.next() != null or method.len == 0 or pattern.len == 0) return error.InvalidPolicyRule;
            _ = http.rewrite.regexMatchesChecked(pattern, "/") catch return error.InvalidPolicyRule;
            if (!std.ascii.eqlIgnoreCase(approval, "true") and !std.ascii.eqlIgnoreCase(approval, "false")) return error.InvalidPolicyRule;
            if (hours.len > 0) try validatePolicyHours(hours);
            if (device_pattern.len > 0) _ = http.rewrite.regexMatchesChecked(device_pattern, "device") catch return error.InvalidPolicyRule;
        }
    }

    if (std.mem.trim(u8, scopes_raw, " \t\r\n").len > 0) {
        var mappings = std.mem.splitScalar(u8, scopes_raw, ';');
        while (mappings.next()) |entry_raw| {
            const entry = std.mem.trim(u8, entry_raw, " \t\r\n");
            if (entry.len == 0) return error.InvalidPolicyScopeMapping;
            const colon = std.mem.findScalar(u8, entry, ':') orelse return error.InvalidPolicyScopeMapping;
            if (std.mem.trim(u8, entry[0..colon], " \t").len == 0) return error.InvalidPolicyScopeMapping;
            var scopes = std.mem.splitScalar(u8, entry[colon + 1 ..], ',');
            var count: usize = 0;
            while (scopes.next()) |scope| {
                if (std.mem.trim(u8, scope, " \t").len == 0) return error.InvalidPolicyScopeMapping;
                count += 1;
            }
            if (count == 0) return error.InvalidPolicyScopeMapping;
        }
    }

    if (std.mem.trim(u8, approval_routes_raw, " \t\r\n").len > 0) {
        var routes = std.mem.splitScalar(u8, approval_routes_raw, ';');
        while (routes.next()) |entry_raw| {
            const entry = std.mem.trim(u8, entry_raw, " \t\r\n");
            if (entry.len == 0) return error.InvalidApprovalRoute;
            var parts = std.mem.splitScalar(u8, entry, '|');
            const method = std.mem.trim(u8, parts.next() orelse return error.InvalidApprovalRoute, " \t");
            const pattern = std.mem.trim(u8, parts.next() orelse return error.InvalidApprovalRoute, " \t");
            if (parts.next() != null or method.len == 0 or pattern.len == 0) return error.InvalidApprovalRoute;
            _ = http.rewrite.regexMatchesChecked(pattern, "/") catch return error.InvalidApprovalRoute;
        }
    }
}

fn validatePolicyHours(raw: []const u8) !void {
    const dash = std.mem.findScalar(u8, raw, '-') orelse return error.InvalidPolicyHours;
    if (std.mem.findScalar(u8, raw[dash + 1 ..], '-') != null) return error.InvalidPolicyHours;
    const start = std.fmt.parseInt(u8, std.mem.trim(u8, raw[0..dash], " \t"), 10) catch return error.InvalidPolicyHours;
    const stop = std.fmt.parseInt(u8, std.mem.trim(u8, raw[dash + 1 ..], " \t"), 10) catch return error.InvalidPolicyHours;
    if (start > 23 or stop > 24) return error.InvalidPolicyHours;
}

fn validateOtelSampleRate(rate: u32) !void {
    if (rate > 100) return error.InvalidConfigValue;
}

fn validateBrotliQuality(quality: u32) !void {
    if (quality > 11) return error.InvalidConfigValue;
}

fn validateUpstreamRetryAttempts(attempts: u32) !void {
    if (attempts == 0) return error.InvalidConfigValue;
}

fn validateBufferedUpstreamResponseLimit(limit: usize) !void {
    if (limit == 0) return error.InvalidConfigValue;
}

/// #368 Slice 3: replay-store capacity bound. The mode itself is already
/// validated at load time by `parseEarlyDataReplayModeConfig` (an
/// unrecognized mode never reaches `validate()`); this only bounds capacity,
/// independent of the recording window/TTL, which continues to come from the
/// existing TLS early-data age-skew/freshness policy.
fn validateEarlyDataReplayConfig(max_entries: usize) !void {
    if (max_entries == 0 or max_entries > tls_core.early_data_replay.hard_max_entries) {
        return error.InvalidConfigValue;
    }
}

fn tlsBufferLimitsFromEnv(allocator: std.mem.Allocator) !encrypted_stream.BufferLimits {
    const defaults = encrypted_stream.BufferLimits.defaults();
    const limits = encrypted_stream.BufferLimits{
        .inbound_ciphertext = try tlsWatermarkFromEnv(allocator, "TARDIGRADE_TLS_INBOUND_CIPHERTEXT", defaults.inbound_ciphertext),
        .inbound_plaintext = try tlsWatermarkFromEnv(allocator, "TARDIGRADE_TLS_INBOUND_PLAINTEXT", defaults.inbound_plaintext),
        .outbound_ciphertext = try tlsWatermarkFromEnv(allocator, "TARDIGRADE_TLS_OUTBOUND_CIPHERTEXT", defaults.outbound_ciphertext),
        .handshake = try tlsWatermarkFromEnv(allocator, "TARDIGRADE_TLS_HANDSHAKE", defaults.handshake),
    };
    limits.validate() catch |err| {
        logConfigDiagnostic("config validation failed: TARDIGRADE_TLS_* buffer limits are invalid: {}", .{err});
        return error.InvalidConfigValue;
    };
    return limits;
}

fn tlsWatermarkFromEnv(allocator: std.mem.Allocator, comptime prefix: []const u8, defaults: encrypted_stream.Watermark) !encrypted_stream.Watermark {
    return .{
        .low = try parseTlsLimitEnv(allocator, prefix ++ "_LOW_WATERMARK_BYTES", defaults.low),
        .high = try parseTlsLimitEnv(allocator, prefix ++ "_HIGH_WATERMARK_BYTES", defaults.high),
        .hard = try parseTlsLimitEnv(allocator, prefix ++ "_HARD_LIMIT_BYTES", defaults.hard),
    };
}

fn parseTlsLimitEnv(allocator: std.mem.Allocator, key: []const u8, default_value: usize) !usize {
    const raw = envOrDefault(allocator, key, "") catch return default_value;
    defer allocator.free(raw);
    const value = std.mem.trim(u8, raw, " \t\r\n");
    if (value.len == 0) return default_value;
    return std.fmt.parseInt(usize, value, 10) catch {
        logConfigDiagnostic("config validation failed: {s} must be a non-negative integer byte count", .{key});
        return error.InvalidConfigValue;
    };
}

fn validateProxyStreamBufferSize(size: usize) !void {
    if (size == 0 or size > 1024 * 1024) return error.InvalidConfigValue;
}

/// #903: an enabled disk path must be absolute (a relative path is ambiguous
/// once the process `chroot`s or changes its working directory) and must not
/// contain a NUL byte or exceed the platform path length.
fn validateProxyCacheDiskPath(path: []const u8) !void {
    if (path.len == 0) return;
    if (path.len >= std.fs.max_path_bytes) return error.InvalidConfigValue;
    if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidConfigValue;
    if (path[0] != '/') return error.InvalidConfigValue;
}

/// #903: stale-while-revalidate serving is only meaningful alongside an
/// enabled cache, and an unbounded window would let an operator keep serving
/// an arbitrarily old representation forever.
fn validateProxyCacheStaleWhileRevalidate(seconds: u32, ttl_seconds: u32) !void {
    if (seconds == 0) return;
    if (ttl_seconds == 0) return error.InvalidConfigValue;
    if (seconds > 604_800) return error.InvalidConfigValue;
}

/// #903: an enabled disk tier must itself be bounded on every axis, the same
/// contract `validateProxyResponseCacheBounds` applies to the in-memory tier.
fn validateProxyResponseCacheDiskBounds(path: []const u8, max_entries: usize, max_total_bytes: usize) !void {
    if (path.len == 0) return;
    if (max_entries == 0 or max_total_bytes == 0) return error.InvalidConfigValue;
}

/// #903: a stable, order-sensitive, length-prefixed hash over the fields
/// that determine route/upstream identity and cache policy. Length-prefixing
/// (rather than a plain delimiter) means no field-boundary ambiguity can make
/// two distinct configurations collide.
fn computeProxyCacheDiskFingerprint(parts: []const []const u8, numbers: []const u64) u64 {
    var hasher = std.hash.Wyhash.init(0x5441_5244_4947_4144);
    for (parts) |part| {
        var len_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &len_buf, part.len, .little);
        hasher.update(&len_buf);
        hasher.update(part);
    }
    for (numbers) |n| {
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, n, .little);
        hasher.update(&buf);
    }
    return hasher.final();
}

/// #901: an enabled generic response cache must be bounded on every axis.
fn validateProxyResponseCacheBounds(ttl_seconds: u32, max_object_bytes: usize, max_entries: usize, max_total_bytes: usize) !void {
    if (ttl_seconds > 0 and (max_object_bytes == 0 or max_entries == 0 or max_total_bytes == 0)) {
        return error.InvalidConfigValue;
    }
}

/// #902: the bounded `Vary: Accept-Encoding` variant cap must itself be
/// nonzero and no greater than `gateway_proxy_cache.hard_max_vary_variants`
/// (kept as a literal here rather than importing that module, to avoid a
/// config/cache import cycle for one constant).
fn validateProxyResponseCacheMaxVaryVariants(ttl_seconds: u32, max_vary_variants: usize) !void {
    const hard_cap: usize = 16;
    if (ttl_seconds > 0 and (max_vary_variants == 0 or max_vary_variants > hard_cap)) {
        return error.InvalidConfigValue;
    }
}

fn validateProxyBufferLimitsCoverRelayAllocations(limits: http.proxy_buffer_account.Limits, proxy_stream_buffer_size: usize) !void {
    const effective_relay_bytes = @max(proxy_stream_buffer_size, 16 * 1024);
    if (limits.per_stream_hard_limit < effective_relay_bytes) return error.InvalidConfigValue;
    // The per-stream hard limit bounds everything one stream owns at once, and
    // on an HTTP/2 response that is the queue *plus* the relay buffer the
    // consumer copies into: the queue's reservation is not released until after
    // the downstream write, so a slow client leaves both live. A policy that
    // fills its window to the high watermark therefore needs the relay buffer
    // to fit on top, or a compliant origin doing exactly what the advertised
    // window invites would push the stream over its own hard limit and get its
    // response truncated. Rejecting that here turns a surprise into a startup
    // error. The shipped defaults (768 KiB high + 16 KiB relay <= 1 MiB hard)
    // satisfy it.
    const stream_peak = std.math.add(usize, limits.per_stream_high_watermark, effective_relay_bytes) catch return error.InvalidConfigValue;
    if (limits.per_stream_hard_limit < stream_peak) return error.InvalidConfigValue;
}

/// Emit log warnings for configurations that are valid but operationally risky.
/// Call this after validate() succeeds.
pub fn warnRiskyConfig(cfg: *const EdgeConfig) void {
    if (!cfg.upstream_tls_verify) {
        std.log.warn("config warning: TARDIGRADE_UPSTREAM_TLS_VERIFY is false — upstream TLS certificates are not verified (MITM risk)", .{});
    }
    if (cfg.rate_limit_rps == 0) {
        std.log.warn("config warning: TARDIGRADE_RATE_LIMIT_RPS is 0 — rate limiting is disabled; consider enabling it to protect against DoS", .{});
    }
    if (cfg.http3_enable_0rtt) {
        std.log.warn("config warning: TARDIGRADE_HTTP3_ENABLE_0RTT is true — 0-RTT enables replay attacks; only use on idempotent services", .{});
    }
    if (cfg.tls_acme_enabled and cfg.tls_acme_domains.len == 0) {
        std.log.warn("config warning: TARDIGRADE_TLS_ACME_ENABLED is true but TARDIGRADE_TLS_ACME_DOMAINS is empty — ACME will not obtain any certificates", .{});
    }
    if (hasTlsFiles(cfg) and !cfg.hsts_enabled) {
        std.log.warn("config warning: TLS is configured but TARDIGRADE_HSTS_ENABLED is false — consider enabling HSTS to prevent downgrade attacks", .{});
    }
    if (cfg.tls_client_ca_path.len > 0 and !cfg.tls_client_verify) {
        std.log.warn("config warning: TARDIGRADE_TLS_CLIENT_CA_PATH is set but TARDIGRADE_TLS_CLIENT_VERIFY is false — the CA path is ignored", .{});
    }
    if (cfg.tls_client_verify_optional and !cfg.tls_client_verify) {
        std.log.warn("config warning: TARDIGRADE_TLS_CLIENT_VERIFY_OPTIONAL is set but TARDIGRADE_TLS_CLIENT_VERIFY is false — client certificates are not requested", .{});
    }
}

fn validateListenerProtocolPolicy(http1_enabled: bool, http2_enabled: bool, tls_enabled: bool, log_errors: bool) !void {
    if (!http1_enabled and !http2_enabled) {
        if (log_errors) std.log.err("config validation failed: at least one of HTTP/1.1 or HTTP/2 must be enabled", .{});
        return error.InvalidConfigValue;
    }
    if (!tls_enabled and !http1_enabled) {
        if (log_errors) std.log.err("config validation failed: plaintext listener requires HTTP/1.1; h2c is not supported", .{});
        return error.InvalidConfigValue;
    }
}

fn validateOptionalFile(path: []const u8, label: []const u8) !void {
    validateOptionalFileChecked(path) catch {
        std.log.err("config validation failed: {s} path does not exist: {s}", .{ label, path });
        return error.InvalidConfigPath;
    };
}

fn validateOptionalDir(path: []const u8, label: []const u8) !void {
    validateOptionalDirChecked(path) catch |err| {
        if (err == error.InvalidConfigPath) {
            std.log.err("config validation failed: {s} path does not exist: {s}", .{ label, path });
        } else {
            std.log.err("config validation failed: {s} must be a directory: {s}", .{ label, path });
        }
        return err;
    };
}

fn validateOptionalPathForErrorLog(path: []const u8, label: []const u8) !void {
    validateOptionalPathForErrorLogChecked(path) catch |err| {
        std.log.err("config validation failed: {s} directory must exist: {s}", .{ label, path });
        return err;
    };
}

fn validateUpstreamBaseUrlList(values: []const []const u8, label: []const u8) !void {
    for (values) |value| try validateOptionalUpstreamBaseUrl(value, label);
}

fn validateOptionalAbsoluteUrl(raw: []const u8, label: []const u8) !void {
    validateOptionalAbsoluteUrlChecked(raw) catch |err| {
        if (!isAbsoluteHttpUrl(raw)) {
            std.log.err("config validation failed: {s} must be an absolute http/https URL", .{label});
        } else {
            std.log.err("config validation failed: {s} is not a valid URL", .{label});
        }
        return err;
    };
}

/// A mirror target must name a transport explicitly.
///
/// Mirror rules replay the original request body, so an unsupported or missing
/// scheme has to prevent startup/reload rather than be silently treated as
/// cleartext HTTP at request time. Only `http://` and `https://` are supported.
fn validateMirrorTargetUrl(raw: []const u8) !void {
    validateMirrorTargetUrlChecked(raw) catch |err| {
        std.log.err(
            "config validation failed: mirror_rule.target_url must be an absolute http:// or https:// URL: {s}",
            .{raw},
        );
        return err;
    };
}

fn validateMirrorTargetUrlChecked(raw: []const u8) !void {
    if (raw.len == 0) return error.InvalidConfigUrl;
    if (!isAbsoluteHttpUrl(raw)) return error.InvalidConfigUrl;
    const uri = std.Uri.parse(raw) catch return error.InvalidConfigUrl;
    if (!std.ascii.eqlIgnoreCase(uri.scheme, "http") and !std.ascii.eqlIgnoreCase(uri.scheme, "https")) {
        return error.InvalidConfigUrl;
    }
    const host = uri.host orelse return error.InvalidConfigUrl;
    const host_bytes = switch (host) {
        .raw => |value| value,
        .percent_encoded => |value| value,
    };
    if (host_bytes.len == 0) return error.InvalidConfigUrl;
}

fn validateOptionalUpstreamBaseUrl(raw: []const u8, label: []const u8) !void {
    if (isUnixEndpoint(raw)) {
        validateUnixEndpoint(raw, label) catch |err| return err;
        return;
    }
    try validateOptionalAbsoluteUrl(raw, label);
}

fn validateOptionalSocketEndpoint(raw: []const u8, label: []const u8) !void {
    validateOptionalSocketEndpointChecked(raw) catch |err| {
        switch (err) {
            error.InvalidConfigPort => std.log.err("config validation failed: {s} port must be between 1 and 65535: {s}", .{ label, raw }),
            else => std.log.err("config validation failed: {s} must be host:port, unix:/path, starttls://host:port, or tls://host:port: {s}", .{ label, raw }),
        }
        return err;
    };
}

fn validateUnixEndpoint(raw: []const u8, label: []const u8) !void {
    validateUnixEndpointChecked(raw) catch |err| {
        std.log.err("config validation failed: {s} unix endpoint path must not be empty: {s}", .{ label, raw });
        return err;
    };
}

fn validateOptionalFileChecked(path: []const u8) !void {
    if (path.len == 0) return;
    var file = compat.cwd().openFile(path, .{}) catch return error.InvalidConfigPath;
    defer file.close();
}

fn validateOptionalDirChecked(path: []const u8) !void {
    if (path.len == 0) return;
    var dir = std.Io.Dir.cwd().openDir(compat.io(), path, .{}) catch return error.InvalidConfigPath;
    defer dir.close(compat.io());
}

fn validateOptionalPathForErrorLogChecked(path: []const u8) !void {
    if (path.len == 0 or std.ascii.eqlIgnoreCase(path, "stderr")) return;
    const dir_path = std.Io.Dir.path.dirname(path) orelse ".";
    try validateOptionalDirChecked(dir_path);
}

fn validateOptionalAbsoluteUrlChecked(raw: []const u8) !void {
    if (raw.len == 0) return;
    if (!isAbsoluteHttpUrl(raw)) {
        return error.InvalidConfigUrl;
    }
    _ = std.Uri.parse(raw) catch return error.InvalidConfigUrl;
}

fn validateOptionalSocketEndpointChecked(raw: []const u8) !void {
    if (raw.len == 0) return;
    if (isUnixEndpoint(raw)) {
        try validateUnixEndpointChecked(raw);
        return;
    }
    const normalized = if (std.mem.startsWith(u8, raw, "starttls://"))
        raw["starttls://".len..]
    else if (std.mem.startsWith(u8, raw, "smtp+starttls://"))
        raw["smtp+starttls://".len..]
    else if (std.mem.startsWith(u8, raw, "tls://"))
        raw["tls://".len..]
    else if (std.mem.startsWith(u8, raw, "smtps://"))
        raw["smtps://".len..]
    else
        raw;
    if (std.mem.findScalar(u8, normalized, ':') == null) {
        return error.InvalidConfigEndpoint;
    }
    const parts = splitHostPort(normalized) orelse return error.InvalidConfigEndpoint;
    if (parts[0].len == 0) {
        return error.InvalidConfigEndpoint;
    }
    if (std.fmt.parseInt(u16, parts[1], 10) catch 0 == 0) {
        return error.InvalidConfigPort;
    }
}

fn validateUnixEndpointChecked(raw: []const u8) !void {
    const path = if (std.mem.startsWith(u8, raw, "unix:///"))
        raw["unix://".len..]
    else if (std.mem.startsWith(u8, raw, "unix:/"))
        raw["unix:".len..]
    else
        raw[0..0];
    if (path.len == 0) {
        return error.InvalidConfigEndpoint;
    }
}

fn isAbsoluteHttpUrl(raw: []const u8) bool {
    return std.mem.startsWith(u8, raw, "http://") or std.mem.startsWith(u8, raw, "https://");
}

fn isUnixEndpoint(raw: []const u8) bool {
    return std.mem.startsWith(u8, raw, "unix:/");
}

fn splitHostPort(raw: []const u8) ?struct { []const u8, []const u8 } {
    const idx = std.mem.findScalarLast(u8, raw, ':') orelse return null;
    if (idx == 0 or idx + 1 >= raw.len) return null;
    return .{ std.mem.trim(u8, raw[0..idx], " \t\r\n"), std.mem.trim(u8, raw[idx + 1 ..], " \t\r\n") };
}

test "parseAcmeHttp01Listen parses host:port and rejects malformed addresses (#881)" {
    const addr = try parseAcmeHttp01Listen("0.0.0.0:80");
    try std.testing.expectEqualStrings("0.0.0.0", addr.host);
    try std.testing.expectEqual(@as(u16, 80), addr.port);

    const addr2 = try parseAcmeHttp01Listen("  127.0.0.1:8080  ");
    try std.testing.expectEqualStrings("127.0.0.1", addr2.host);
    try std.testing.expectEqual(@as(u16, 8080), addr2.port);

    try std.testing.expectError(error.InvalidConfigValue, parseAcmeHttp01Listen("no-port-here"));
    try std.testing.expectError(error.InvalidConfigValue, parseAcmeHttp01Listen(":80"));
    try std.testing.expectError(error.InvalidConfigValue, parseAcmeHttp01Listen("host:"));
    try std.testing.expectError(error.InvalidConfigValue, parseAcmeHttp01Listen("host:0"));
    try std.testing.expectError(error.InvalidConfigValue, parseAcmeHttp01Listen("host:not-a-number"));
    try std.testing.expectError(error.InvalidConfigValue, parseAcmeHttp01Listen("host:99999"));
}

test "parseAcmeHttp01Listen rejects unresolved hostnames (#897 review)" {
    // These split cleanly into host:port but are not literal IP addresses,
    // so `Listener.start`'s `std.Io.net.IpAddress.parse` can never bind
    // them; validation must reject them with the same parser.
    try std.testing.expectError(error.InvalidConfigValue, parseAcmeHttp01Listen("localhost:80"));
    try std.testing.expectError(error.InvalidConfigValue, parseAcmeHttp01Listen("not-an-ip-address:80"));
}

test "listenAddressesOverlap reports wildcard-vs-specific same-port overlap but not distinct addresses (#897 review)" {
    const wildcard4 = try std.Io.net.IpAddress.parse("0.0.0.0", 80);
    const specific4 = try std.Io.net.IpAddress.parse("127.0.0.1", 80);
    const other_specific4 = try std.Io.net.IpAddress.parse("10.0.0.1", 80);
    try std.testing.expect(listenAddressesOverlap(wildcard4, specific4));
    try std.testing.expect(listenAddressesOverlap(specific4, wildcard4));
    try std.testing.expect(listenAddressesOverlap(specific4, specific4));
    try std.testing.expect(!listenAddressesOverlap(specific4, other_specific4));

    const specific4_other_port = try std.Io.net.IpAddress.parse("127.0.0.1", 81);
    try std.testing.expect(!listenAddressesOverlap(specific4, specific4_other_port));

    const wildcard6 = try std.Io.net.IpAddress.parse("::", 80);
    const specific6 = try std.Io.net.IpAddress.parse("::1", 80);
    try std.testing.expect(listenAddressesOverlap(wildcard6, specific6));
    // A non-wildcard, family-specific pair is still never reported as
    // overlapping: only the IPv6 wildcard's dual-stack reservation is
    // modeled across families.
    try std.testing.expect(!listenAddressesOverlap(specific4, specific6));
}

test "listenAddressesOverlap reports IPv6-wildcard dual-stack collisions with IPv4 peers (#897 review)" {
    // Linux's (and most platforms') default IPV6_V6ONLY=0 means an IPv6
    // wildcard bind also reserves the IPv4 wildcard/specific endpoints on
    // the same port: a main `0.0.0.0:443` plus an ACME `:::443`, or a main
    // `[::]:80` plus an ACME `127.0.0.1:80`, would otherwise pass this
    // validator and only fail at the later bind.
    const wildcard4 = try std.Io.net.IpAddress.parse("0.0.0.0", 443);
    const wildcard6 = try std.Io.net.IpAddress.parse("::", 443);
    try std.testing.expect(listenAddressesOverlap(wildcard4, wildcard6));
    try std.testing.expect(listenAddressesOverlap(wildcard6, wildcard4));

    const wildcard6_80 = try std.Io.net.IpAddress.parse("::", 80);
    const specific4_80 = try std.Io.net.IpAddress.parse("127.0.0.1", 80);
    try std.testing.expect(listenAddressesOverlap(wildcard6_80, specific4_80));
    try std.testing.expect(listenAddressesOverlap(specific4_80, wildcard6_80));

    // A plain (non-wildcard) IPv6 address is not modeled as colliding with
    // any IPv4 endpoint.
    const specific6_80 = try std.Io.net.IpAddress.parse("::1", 80);
    try std.testing.expect(!listenAddressesOverlap(specific6_80, specific4_80));

    // Different ports never overlap, even with an IPv6 wildcard involved.
    const wildcard6_81 = try std.Io.net.IpAddress.parse("::", 81);
    try std.testing.expect(!listenAddressesOverlap(wildcard6_81, specific4_80));
}

test "parse token hashes from csv" {
    const allocator = std.testing.allocator;
    const hashes = try parseHashes(allocator, "aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11, BB22BB22BB22BB22BB22BB22BB22BB22BB22BB22BB22BB22BB22BB22BB22BB22");
    defer {
        for (hashes) |h| allocator.free(h);
        allocator.free(hashes);
    }

    try std.testing.expectEqual(@as(usize, 2), hashes.len);
    try std.testing.expectEqualStrings("bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22bb22", hashes[1]);
}

test "parse upstream lb algorithm aliases" {
    try std.testing.expectEqual(UpstreamLbAlgorithm.round_robin, UpstreamLbAlgorithm.parse("round_robin").?);
    try std.testing.expectEqual(UpstreamLbAlgorithm.least_connections, UpstreamLbAlgorithm.parse("least-connections").?);
    try std.testing.expectEqual(UpstreamLbAlgorithm.ip_hash, UpstreamLbAlgorithm.parse("ip-hash").?);
    try std.testing.expectEqual(UpstreamLbAlgorithm.generic_hash, UpstreamLbAlgorithm.parse("generic-hash").?);
    try std.testing.expectEqual(UpstreamLbAlgorithm.random_two_choices, UpstreamLbAlgorithm.parse("random_two_choices").?);
    try std.testing.expect(UpstreamLbAlgorithm.parse("unknown") == null);
}

test "parse event loop backend config" {
    // The default keeps the shipped epoll/kqueue behavior.
    try std.testing.expect(try parseEventLoopBackendConfig("default") == null);
    try std.testing.expect(try parseEventLoopBackendConfig("  ") == null);
    try std.testing.expect(try parseEventLoopBackendConfig("") == null);

    try std.testing.expectEqual(http.event_loop.Backend.io_uring, (try parseEventLoopBackendConfig("io_uring")).?);
    try std.testing.expectEqual(http.event_loop.Backend.io_uring, (try parseEventLoopBackendConfig(" IO-URING ")).?);
    try std.testing.expectEqual(http.event_loop.Backend.epoll, (try parseEventLoopBackendConfig("epoll")).?);

    // `auto` is rejected rather than aliased to `default`: the auto-detect
    // mode with epoll fallback described in docs/EVENT_LOOP_BACKENDS.md is
    // not implemented, and accepting the name would imply otherwise.
    try std.testing.expectError(error.InvalidConfigValue, parseEventLoopBackendConfig("auto"));
    try std.testing.expectError(error.InvalidConfigValue, parseEventLoopBackendConfig("uring"));
}

test "parse upstream base url weights csv" {
    const allocator = std.testing.allocator;
    const weights = try parseCsvU32Values(allocator, "3, 1,2");
    defer allocator.free(weights);

    try std.testing.expectEqual(@as(usize, 3), weights.len);
    try std.testing.expectEqual(@as(u32, 3), weights[0]);
    try std.testing.expectEqual(@as(u32, 1), weights[1]);
    try std.testing.expectEqual(@as(u32, 2), weights[2]);
    try std.testing.expectError(error.InvalidUpstreamBaseUrlWeight, parseCsvU32Values(allocator, "0"));
}

test "parse proxy protocol mode aliases" {
    try std.testing.expectEqual(ProxyProtocolMode.off, ProxyProtocolMode.parse("off").?);
    try std.testing.expectEqual(ProxyProtocolMode.auto, ProxyProtocolMode.parse("AUTO").?);
    try std.testing.expectEqual(ProxyProtocolMode.v1, ProxyProtocolMode.parse("v1").?);
    try std.testing.expectEqual(ProxyProtocolMode.v2, ProxyProtocolMode.parse("v2").?);
    try std.testing.expect(ProxyProtocolMode.parse("unknown") == null);
}

test "parse proxy streaming mode aliases" {
    try std.testing.expectEqual(ProxyStreamingMode.off, ProxyStreamingMode.parse("off").?);
    try std.testing.expectEqual(ProxyStreamingMode.off, ProxyStreamingMode.parse("buffered").?);
    try std.testing.expectEqual(ProxyStreamingMode.response, ProxyStreamingMode.parse("RESPONSE").?);
    try std.testing.expectEqual(ProxyStreamingMode.full, ProxyStreamingMode.parse("request-response").?);
    try std.testing.expect(ProxyStreamingMode.response.responseStreamingEnabled());
    try std.testing.expect(!ProxyStreamingMode.response.requestStreamingEnabled());
    try std.testing.expect(ProxyStreamingMode.full.responseStreamingEnabled());
    try std.testing.expect(ProxyStreamingMode.full.requestStreamingEnabled());
    try std.testing.expect(ProxyStreamingMode.parse("invalid") == null);
}

test "parse route proxy streaming policy aliases" {
    try std.testing.expectEqual(http.location_router.ProxyStreamingPolicy.inherit, http.location_router.ProxyStreamingPolicy.parse("inherit").?);
    try std.testing.expectEqual(http.location_router.ProxyStreamingPolicy.off, http.location_router.ProxyStreamingPolicy.parse("buffered").?);
    try std.testing.expectEqual(http.location_router.ProxyStreamingPolicy.response, http.location_router.ProxyStreamingPolicy.parse("responses").?);
    try std.testing.expectEqual(http.location_router.ProxyStreamingPolicy.full, http.location_router.ProxyStreamingPolicy.parse("request-response").?);
    try std.testing.expect(!http.location_router.ProxyStreamingPolicy.off.responseStreamingEnabled(true));
    try std.testing.expect(http.location_router.ProxyStreamingPolicy.inherit.responseStreamingEnabled(true));
    try std.testing.expect(http.location_router.ProxyStreamingPolicy.full.requestStreamingEnabled(false));
    try std.testing.expect(http.location_router.ProxyStreamingPolicy.parse("sometimes") == null);
}

test "config port parser rejects invalid listener values" {
    try std.testing.expectEqual(@as(u16, 8069), try parseConfigPort("listen_port", "8069"));
    try std.testing.expectError(error.InvalidConfigPort, parseConfigPort("listen_port", "0"));
    try std.testing.expectError(error.InvalidConfigPort, parseConfigPort("listen_port", "not-a-port"));
}

test "config enum parsers reject invalid values" {
    try std.testing.expectEqual(ProxyStreamingMode.full, try parseProxyStreamingModeConfig("request-response"));
    try std.testing.expectError(error.InvalidConfigValue, parseProxyStreamingModeConfig("streaming"));
    try std.testing.expectEqual(ProxyProtocolMode.v2, try parseProxyProtocolModeConfig("v2"));
    try std.testing.expectError(error.InvalidConfigValue, parseProxyProtocolModeConfig("v3"));
    try std.testing.expectEqual(http.quic.config.RetryPolicy.off, try parseHttp3RetryPolicyConfig("off"));
    try std.testing.expectEqual(http.quic.config.RetryPolicy.address_validation, try parseHttp3RetryPolicyConfig("address-validation"));
    try std.testing.expectError(error.InvalidConfigValue, parseHttp3RetryPolicyConfig("public"));
    try std.testing.expectEqual(UpstreamProtocol.h2c, try parseUpstreamProtocolConfig("h2c"));
    try std.testing.expectError(error.InvalidConfigValue, parseUpstreamProtocolConfig("spdy"));
}

test "listener protocol validation rejects plaintext h2-only" {
    try validateListenerProtocolPolicy(true, false, false, false);
    try validateListenerProtocolPolicy(true, true, false, false);
    try validateListenerProtocolPolicy(false, true, true, false);
    try std.testing.expectError(error.InvalidConfigValue, validateListenerProtocolPolicy(false, true, false, false));
    try std.testing.expectError(error.InvalidConfigValue, validateListenerProtocolPolicy(false, false, true, false));
}

test "sensitive config values are redacted for logs" {
    try std.testing.expectEqualStrings("<redacted>", configValueForLog("TARDIGRADE_JWT_SECRET", "super-secret"));
    try std.testing.expectEqualStrings("<redacted>", configValueForLog("TARDIGRADE_AUTH_TOKEN_HASHES", "abc"));
    try std.testing.expectEqualStrings("8069", configValueForLog("TARDIGRADE_LISTEN_PORT", "8069"));
}

test "UpstreamProtocol parses h2c and gates prior-knowledge separately from ALPN" {
    try std.testing.expectEqual(UpstreamProtocol.h2c, UpstreamProtocol.parse("h2c").?);
    try std.testing.expectEqual(UpstreamProtocol.h2c, UpstreamProtocol.parse("H2C").?);
    // h2c implies ALPN h2 for HTTPS upstreams...
    try std.testing.expect(UpstreamProtocol.h2c.offersH2());
    try std.testing.expect(UpstreamProtocol.h2c.h2cPriorKnowledge());
    // ...but h2/auto must never imply cleartext h2c (no negotiation exists,
    // an h1-only plain origin would break).
    try std.testing.expect(!UpstreamProtocol.h2.h2cPriorKnowledge());
    try std.testing.expect(!UpstreamProtocol.auto.h2cPriorKnowledge());
    try std.testing.expect(!UpstreamProtocol.http1.h2cPriorKnowledge());
    try std.testing.expect(!UpstreamProtocol.http1.offersH2());
}

test "parse health status range" {
    try std.testing.expectEqualDeep(
        EdgeConfig.HealthStatusRange{ .min = 200, .max = 299 },
        try parseHealthStatusRange("200-299"),
    );
    try std.testing.expectEqualDeep(
        EdgeConfig.HealthStatusRange{ .min = 304, .max = 304 },
        try parseHealthStatusRange("304"),
    );
    try std.testing.expectError(error.InvalidHealthStatusRange, parseHealthStatusRange("500-200"));
}

test "validate absolute upstream URL accepts http and rejects malformed input" {
    try validateOptionalAbsoluteUrlChecked("http://127.0.0.1:8080");
    try validateOptionalAbsoluteUrlChecked("https://example.com/api");
    try std.testing.expectError(error.InvalidConfigUrl, validateOptionalAbsoluteUrlChecked("127.0.0.1:8080"));
    try std.testing.expectError(error.InvalidConfigUrl, validateOptionalAbsoluteUrlChecked("http://"));
}

test "validate socket endpoint accepts host port, unix path, and tls schemes" {
    try validateOptionalSocketEndpointChecked("127.0.0.1:9000");
    try validateOptionalSocketEndpointChecked("unix:/tmp/php-fpm.sock");
    try validateOptionalSocketEndpointChecked("starttls://127.0.0.1:587");
    try validateOptionalSocketEndpointChecked("tls://127.0.0.1:465");
    try std.testing.expectError(error.InvalidConfigEndpoint, validateOptionalSocketEndpointChecked("missing-port"));
    try std.testing.expectError(error.InvalidConfigPort, validateOptionalSocketEndpointChecked("127.0.0.1:0"));
}

test "missing tls cert path helper returns InvalidConfigPath" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var file = try compat.wrapDir(tmp.dir).createFile("exists.pem", .{});
    file.close();

    const existing_path = try compat.wrapDir(tmp.dir).realpathAlloc(std.testing.allocator, "exists.pem");
    defer std.testing.allocator.free(existing_path);
    const missing_path = try compat.wrapDir(tmp.dir).realpathAlloc(std.testing.allocator, ".");
    defer std.testing.allocator.free(missing_path);
    const missing_file = try std.fmt.allocPrint(std.testing.allocator, "{s}/missing.pem", .{missing_path});
    defer std.testing.allocator.free(missing_file);

    try validateOptionalFileChecked(existing_path);
    try std.testing.expectError(error.InvalidConfigPath, validateOptionalFileChecked(missing_file));
}

test "parse server blocks" {
    const allocator = std.testing.allocator;
    const raw =
        "api.example.test" ++ "\x1f" ++ "/srv/api" ++ "\x1f" ++ "$uri /index.html" ++ "\x1f" ++ "/certs/api.crt" ++ "\x1f" ++ "/certs/api.key" ++ "\x1f" ++ "http://127.0.0.1:9101" ++ "\x1f" ++ "prefix|/|proxy_pass|http://127.0.0.1:9101";
    const blocks = try parseServerBlocks(allocator, raw);
    defer {
        for (blocks) |*block| block.deinit(allocator);
        allocator.free(blocks);
    }

    try std.testing.expectEqual(@as(usize, 1), blocks.len);
    try std.testing.expectEqual(@as(usize, 1), blocks[0].server_names.len);
    try std.testing.expectEqualStrings("api.example.test", blocks[0].server_names[0]);
    try std.testing.expectEqualStrings("/srv/api", blocks[0].doc_root);
    try std.testing.expectEqualStrings("$uri /index.html", blocks[0].try_files);
    try std.testing.expectEqualStrings("/certs/api.crt", blocks[0].tls_cert_path);
    try std.testing.expectEqualStrings("/certs/api.key", blocks[0].tls_key_path);
    try std.testing.expectEqualStrings("http://127.0.0.1:9101", blocks[0].upstream_base_url);
    try std.testing.expectEqual(@as(usize, 1), blocks[0].location_blocks.len);
}

test "parse server blocks with explicit proxy route fields" {
    const allocator = std.testing.allocator;
    const raw =
        "api.example.test" ++ "\x1f" ++ "/srv/api" ++ "\x1f" ++ "$uri /index.html" ++ "\x1f" ++ "/certs/api.crt" ++ "\x1f" ++ "/certs/api.key" ++ "\x1f" ++ "http://127.0.0.1:9101" ++ "\x1f" ++ "http://127.0.0.1:9201/v1/chat" ++ "\x1f" ++ "http://127.0.0.1:9202/v1" ++ "\x1f" ++ "prefix|/|proxy_pass|http://127.0.0.1:9101";
    const blocks = try parseServerBlocks(allocator, raw);
    defer {
        for (blocks) |*block| block.deinit(allocator);
        allocator.free(blocks);
    }

    try std.testing.expectEqual(@as(usize, 1), blocks.len);
    try std.testing.expectEqualStrings("http://127.0.0.1:9201/v1/chat", blocks[0].proxy_pass_chat);
    try std.testing.expectEqualStrings("http://127.0.0.1:9202/v1", blocks[0].proxy_pass_commands_prefix);
    try std.testing.expectEqual(@as(usize, 1), blocks[0].location_blocks.len);
}

test "conflicting file override value detects env/file mismatch" {
    const allocator = std.testing.allocator;
    var overrides = http.config_file.Overrides.init(allocator);
    defer overrides.deinit(allocator);

    try overrides.map.put(try allocator.dupe(u8, "TARDIGRADE_LISTEN_PORT"), try allocator.dupe(u8, "8069"));
    const previous = active_file_overrides;
    active_file_overrides = &overrides;
    defer active_file_overrides = previous;

    try std.testing.expectEqualStrings("8069", conflictingFileOverrideValue("TARDIGRADE_LISTEN_PORT", "18069").?);
    try std.testing.expect(conflictingFileOverrideValue("TARDIGRADE_LISTEN_PORT", "8069") == null);
    try std.testing.expect(conflictingFileOverrideValue("TARDIGRADE_WORKER_THREADS", "4") == null);
}

const TestConfigOverride = struct {
    key: []const u8,
    value: []const u8,
};

fn putTestOverride(allocator: std.mem.Allocator, overrides: *http.config_file.Overrides, key: []const u8, value: []const u8) !void {
    try overrides.map.put(try allocator.dupe(u8, key), try allocator.dupe(u8, value));
}

fn putTestOverrideFmt(
    allocator: std.mem.Allocator,
    overrides: *http.config_file.Overrides,
    key: []const u8,
    comptime fmt: []const u8,
    args: anytype,
) !void {
    try overrides.map.put(try allocator.dupe(u8, key), try std.fmt.allocPrint(allocator, fmt, args));
}

fn expectTlsLimitOverridesError(allocator: std.mem.Allocator, entries: []const TestConfigOverride) !void {
    var overrides = http.config_file.Overrides.init(allocator);
    defer overrides.deinit(allocator);
    for (entries) |entry| try putTestOverride(allocator, &overrides, entry.key, entry.value);

    const previous = active_file_overrides;
    active_file_overrides = &overrides;
    defer active_file_overrides = previous;

    try std.testing.expectError(error.InvalidConfigValue, tlsBufferLimitsFromEnv(allocator));
}

test "TLS buffer limits parse explicit override values" {
    const allocator = std.testing.allocator;
    const defaults = encrypted_stream.BufferLimits.defaults();
    var overrides = http.config_file.Overrides.init(allocator);
    defer overrides.deinit(allocator);

    try putTestOverrideFmt(allocator, &overrides, "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_LOW_WATERMARK_BYTES", "{d}", .{defaults.inbound_ciphertext.low + 1});
    try putTestOverrideFmt(allocator, &overrides, "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_HIGH_WATERMARK_BYTES", "{d}", .{defaults.inbound_ciphertext.high});
    try putTestOverrideFmt(allocator, &overrides, "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_HARD_LIMIT_BYTES", "{d}", .{defaults.inbound_ciphertext.hard});
    try putTestOverrideFmt(allocator, &overrides, "TARDIGRADE_TLS_INBOUND_PLAINTEXT_LOW_WATERMARK_BYTES", "{d}", .{defaults.inbound_plaintext.low + 1});
    try putTestOverrideFmt(allocator, &overrides, "TARDIGRADE_TLS_INBOUND_PLAINTEXT_HIGH_WATERMARK_BYTES", "{d}", .{defaults.inbound_plaintext.high});
    try putTestOverrideFmt(allocator, &overrides, "TARDIGRADE_TLS_INBOUND_PLAINTEXT_HARD_LIMIT_BYTES", "{d}", .{defaults.inbound_plaintext.hard});
    try putTestOverrideFmt(allocator, &overrides, "TARDIGRADE_TLS_OUTBOUND_CIPHERTEXT_LOW_WATERMARK_BYTES", "{d}", .{defaults.outbound_ciphertext.low + 1});
    try putTestOverrideFmt(allocator, &overrides, "TARDIGRADE_TLS_OUTBOUND_CIPHERTEXT_HIGH_WATERMARK_BYTES", "{d}", .{defaults.outbound_ciphertext.high});
    try putTestOverrideFmt(allocator, &overrides, "TARDIGRADE_TLS_OUTBOUND_CIPHERTEXT_HARD_LIMIT_BYTES", "{d}", .{defaults.outbound_ciphertext.hard});
    try putTestOverrideFmt(allocator, &overrides, "TARDIGRADE_TLS_HANDSHAKE_LOW_WATERMARK_BYTES", "{d}", .{defaults.handshake.low + 1});
    try putTestOverrideFmt(allocator, &overrides, "TARDIGRADE_TLS_HANDSHAKE_HIGH_WATERMARK_BYTES", "{d}", .{defaults.handshake.high});
    try putTestOverrideFmt(allocator, &overrides, "TARDIGRADE_TLS_HANDSHAKE_HARD_LIMIT_BYTES", "{d}", .{defaults.handshake.hard});

    const previous = active_file_overrides;
    active_file_overrides = &overrides;
    defer active_file_overrides = previous;

    const limits = try tlsBufferLimitsFromEnv(allocator);
    try std.testing.expectEqual(defaults.inbound_ciphertext.low + 1, limits.inbound_ciphertext.low);
    try std.testing.expectEqual(defaults.inbound_plaintext.low + 1, limits.inbound_plaintext.low);
    try std.testing.expectEqual(defaults.outbound_ciphertext.low + 1, limits.outbound_ciphertext.low);
    try std.testing.expectEqual(defaults.handshake.low + 1, limits.handshake.low);
}

test "TLS buffer limits reject malformed explicit override values" {
    const allocator = std.testing.allocator;
    try expectTlsLimitOverridesError(allocator, &.{.{ .key = "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_LOW_WATERMARK_BYTES", .value = "not-a-number" }});
    try expectTlsLimitOverridesError(allocator, &.{.{ .key = "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_LOW_WATERMARK_BYTES", .value = "-1" }});
    try expectTlsLimitOverridesError(allocator, &.{.{ .key = "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_LOW_WATERMARK_BYTES", .value = "184467440737095516160" }});
}

test "TLS buffer limits reject ordering capacity and reserve violations" {
    const allocator = std.testing.allocator;
    try expectTlsLimitOverridesError(allocator, &.{.{ .key = "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_LOW_WATERMARK_BYTES", .value = "0" }});
    try expectTlsLimitOverridesError(allocator, &.{
        .{ .key = "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_LOW_WATERMARK_BYTES", .value = "4096" },
        .{ .key = "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_HIGH_WATERMARK_BYTES", .value = "4096" },
    });
    try expectTlsLimitOverridesError(allocator, &.{
        .{ .key = "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_LOW_WATERMARK_BYTES", .value = "4096" },
        .{ .key = "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_HIGH_WATERMARK_BYTES", .value = "8192" },
        .{ .key = "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_HARD_LIMIT_BYTES", .value = "4096" },
    });
    try expectTlsLimitOverridesError(allocator, &.{
        .{ .key = "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_LOW_WATERMARK_BYTES", .value = "1" },
        .{ .key = "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_HIGH_WATERMARK_BYTES", .value = "2" },
        .{ .key = "TARDIGRADE_TLS_INBOUND_CIPHERTEXT_HARD_LIMIT_BYTES", .value = "18446744073709551615" },
    });
    try expectTlsLimitOverridesError(allocator, &.{
        .{ .key = "TARDIGRADE_TLS_OUTBOUND_CIPHERTEXT_LOW_WATERMARK_BYTES", .value = "1" },
        .{ .key = "TARDIGRADE_TLS_OUTBOUND_CIPHERTEXT_HIGH_WATERMARK_BYTES", .value = "2" },
        .{ .key = "TARDIGRADE_TLS_OUTBOUND_CIPHERTEXT_HARD_LIMIT_BYTES", .value = "3" },
    });
}

test "parse upstream health success status overrides" {
    const allocator = std.testing.allocator;
    const overrides = try parseUpstreamHealthSuccessStatusOverrides(
        allocator,
        "http://127.0.0.1:8080|304;http://127.0.0.1:8081|200-204",
    );
    defer {
        for (overrides) |entry| allocator.free(entry.upstream_base_url);
        allocator.free(overrides);
    }

    try std.testing.expectEqual(@as(usize, 2), overrides.len);
    try std.testing.expectEqualStrings("http://127.0.0.1:8080", overrides[0].upstream_base_url);
    try std.testing.expectEqualDeep(EdgeConfig.HealthStatusRange{ .min = 304, .max = 304 }, overrides[0].range);
    try std.testing.expectEqualDeep(EdgeConfig.HealthStatusRange{ .min = 200, .max = 204 }, overrides[1].range);
}

test "parse rewrite rules csv" {
    const allocator = std.testing.allocator;
    const rules = try parseRewriteRules(allocator, "GET|^/old$|/new|last;*|^/foo$|/bar|redirect");
    defer {
        for (rules) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.replacement);
        }
        allocator.free(rules);
    }
    try std.testing.expectEqual(@as(usize, 2), rules.len);
    try std.testing.expectEqualStrings("GET", rules[0].method);
    try std.testing.expectEqual(http.rewrite.RewriteFlag.last, rules[0].flag);
    try std.testing.expectEqual(http.rewrite.RewriteFlag.redirect, rules[1].flag);
}

test "parse return rules csv" {
    const allocator = std.testing.allocator;
    const rules = try parseReturnRules(allocator, "GET|^/healthz$|204|;*|^/blocked$|403|blocked");
    defer {
        for (rules) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.body);
        }
        allocator.free(rules);
    }
    try std.testing.expectEqual(@as(usize, 2), rules.len);
    try std.testing.expectEqual(@as(u16, 204), rules[0].status);
    try std.testing.expectEqualStrings("blocked", rules[1].body);
}

test "parse conditional rules csv" {
    const allocator = std.testing.allocator;
    const rules = try parseConditionalRules(
        allocator,
        "request_uri|ci|^/legacy/(.*)$|rewrite|/$1|last;http_host|ci|^admin\\.example\\.com$|return|301|https://example.com$request_uri",
    );
    defer {
        for (rules) |rule| {
            allocator.free(rule.pattern);
            switch (rule.action) {
                .rewrite => |rw| allocator.free(rw.replacement),
                .returned => |ret| allocator.free(ret.body),
            }
        }
        allocator.free(rules);
    }

    try std.testing.expectEqual(@as(usize, 2), rules.len);
    try std.testing.expectEqual(http.rewrite.ConditionalVariable.request_uri, rules[0].variable);
    try std.testing.expect(rules[0].case_insensitive);
    switch (rules[0].action) {
        .rewrite => |rw| try std.testing.expectEqual(http.rewrite.RewriteFlag.last, rw.flag),
        else => return error.UnexpectedTestResult,
    }
    try std.testing.expectEqual(http.rewrite.ConditionalVariable.http_host, rules[1].variable);
    switch (rules[1].action) {
        .returned => |ret| try std.testing.expectEqual(@as(u16, 301), ret.status),
        else => return error.UnexpectedTestResult,
    }
}

test "parse location blocks csv" {
    const allocator = std.testing.allocator;
    const blocks = try parseLocationBlocks(
        allocator,
        "exact|/health|return|200|ok;prefix_priority|/api/private/|proxy_pass|http://127.0.0.1:9001;regex_case_insensitive|^/assets/.*$|static_root|/srv/www|on|on|index.html|$uri",
    );
    defer {
        for (blocks) |*block| {
            block.deinit(allocator);
        }
        allocator.free(blocks);
    }

    try std.testing.expectEqual(@as(usize, 3), blocks.len);
    try std.testing.expectEqual(http.location_router.MatchType.exact, blocks[0].match_type);
    try std.testing.expectEqual(@as(usize, 1), blocks[1].priority);
    switch (blocks[0].action) {
        .return_response => |response| try std.testing.expectEqual(@as(u16, 200), response.status),
        else => return error.UnexpectedTestResult,
    }
    switch (blocks[2].action) {
        .static_root => |root| {
            try std.testing.expect(root.alias);
            try std.testing.expect(root.autoindex);
            try std.testing.expectEqualStrings("index.html", root.index);
        },
        else => return error.UnexpectedTestResult,
    }
}

test "parse location blocks include route streaming policy option" {
    const allocator = std.testing.allocator;
    const blocks = try parseLocationBlocks(
        allocator,
        "prefix|/buffered/|proxy_pass|http://127.0.0.1:9001|stream:off;prefix|/full/|proxy_pass|http://127.0.0.1:9002|auth:required|stream:full",
    );
    defer {
        for (blocks) |*block| {
            block.deinit(allocator);
        }
        allocator.free(blocks);
    }

    try std.testing.expectEqual(@as(usize, 2), blocks.len);
    try std.testing.expectEqual(http.location_router.ProxyStreamingPolicy.off, blocks[0].proxy_streaming_policy);
    try std.testing.expectEqual(http.location_router.ProxyStreamingPolicy.full, blocks[1].proxy_streaming_policy);
    try std.testing.expectEqual(http.location_router.AuthMode.required, blocks[1].auth);
}

test "parse location blocks decode proxy_set_header options (#809)" {
    const allocator = std.testing.allocator;
    // Host=auth.example, X-Forwarded-For="" (removal)
    const blocks = try parseLocationBlocks(
        allocator,
        "prefix|/auth/|proxy_pass|http://127.0.0.1:9002|set_header:486f7374:617574682e6578616d706c65|set_header:582d466f727761726465642d466f72:;prefix|/plain/|proxy_pass|http://127.0.0.1:9003",
    );
    defer {
        for (blocks) |*block| {
            block.deinit(allocator);
        }
        allocator.free(blocks);
    }

    try std.testing.expectEqual(@as(usize, 2), blocks.len);
    try std.testing.expectEqual(@as(usize, 2), blocks[0].proxy_set_headers.len);
    try std.testing.expectEqualStrings("Host", blocks[0].proxy_set_headers[0].name);
    try std.testing.expectEqualStrings("auth.example", blocks[0].proxy_set_headers[0].value);
    try std.testing.expectEqualStrings("X-Forwarded-For", blocks[0].proxy_set_headers[1].name);
    try std.testing.expectEqualStrings("", blocks[0].proxy_set_headers[1].value);
    try std.testing.expectEqual(@as(usize, 0), blocks[1].proxy_set_headers.len);
}

test "parse location blocks reject invalid proxy_set_header options (#809)" {
    const allocator = std.testing.allocator;
    const cases = [_][]const u8{
        // Not a proxy_pass location.
        "prefix|/local/|return|200|ok|set_header:582d41:61",
        // Odd-length / non-hex encodings.
        "prefix|/p/|proxy_pass|http://127.0.0.1:9002|set_header:582d4:61",
        "prefix|/p/|proxy_pass|http://127.0.0.1:9002|set_header:zz:61",
        "prefix|/p/|proxy_pass|http://127.0.0.1:9002|set_header:582d41",
        // X-A: "a\r\nX-B: 1" -- CR/LF smuggled through a hand-written env value.
        "prefix|/p/|proxy_pass|http://127.0.0.1:9002|set_header:582d41:610d0a582d423a2031",
        // Content-Length is a framing header.
        "prefix|/p/|proxy_pass|http://127.0.0.1:9002|set_header:436f6e74656e742d4c656e677468:30",
        // Duplicate name.
        "prefix|/p/|proxy_pass|http://127.0.0.1:9002|set_header:582d41:61|set_header:782d61:62",
    };
    for (cases) |raw| {
        try std.testing.expectError(error.InvalidLocationBlockFormat, parseLocationBlocks(allocator, raw));
    }
}

test "parse location blocks include early data policy options" {
    const allocator = std.testing.allocator;
    const blocks = try parseLocationBlocks(
        allocator,
        "prefix|/safe/|return|200|ok|early_data:replay_safe;prefix|/proxy/|proxy_pass|http://127.0.0.1:9002|early_data:replay_safe|proxy_early_data:rfc8470",
    );
    defer {
        for (blocks) |*block| {
            block.deinit(allocator);
        }
        allocator.free(blocks);
    }

    try std.testing.expectEqual(@as(usize, 2), blocks.len);
    try std.testing.expectEqual(http.location_router.EarlyDataPolicy.replay_safe, blocks[0].early_data);
    try std.testing.expectEqual(http.location_router.ProxyEarlyDataPolicy.off, blocks[0].proxy_early_data);
    try std.testing.expectEqual(http.location_router.EarlyDataPolicy.replay_safe, blocks[1].early_data);
    try std.testing.expectEqual(http.location_router.ProxyEarlyDataPolicy.rfc8470, blocks[1].proxy_early_data);
}

test "parse location blocks reject proxy early data on non proxy action" {
    try std.testing.expectError(
        error.InvalidLocationBlockFormat,
        parseLocationBlocks(std.testing.allocator, "prefix|/local/|return|200|ok|proxy_early_data:rfc8470"),
    );
}

test "parse location blocks read forward_auth options" {
    const allocator = std.testing.allocator;
    const blocks = try parseLocationBlocks(
        allocator,
        "prefix|/admin/|proxy_pass|http://127.0.0.1:9000|forward_auth:http://127.0.0.1:4180/oauth2/auth?rd=1" ++
            "|forward_auth_upstream_headers:X-Auth-Request-User,X-Auth-Request-Email" ++
            "|forward_auth_client_headers:Set-Cookie|forward_auth_body:1024|forward_auth_timeout_ms:750|forward_auth_failure_status:502" ++
            ";prefix|/open/|return|200|ok",
    );
    defer {
        for (blocks) |*block| block.deinit(allocator);
        allocator.free(blocks);
    }

    const fa = blocks[0].forward_auth.?;
    try std.testing.expectEqualStrings("http://127.0.0.1:4180/oauth2/auth?rd=1", fa.url);
    try std.testing.expectEqual(@as(usize, 2), fa.upstream_headers.len);
    try std.testing.expectEqualStrings("X-Auth-Request-Email", fa.upstream_headers[1]);
    try std.testing.expectEqualStrings("Set-Cookie", fa.client_headers[0]);
    try std.testing.expectEqual(@as(usize, 1024), fa.max_body_bytes);
    try std.testing.expectEqual(@as(u32, 750), fa.timeout_ms);
    try std.testing.expectEqual(@as(u16, 502), fa.failure_status);
    try std.testing.expect(blocks[1].forward_auth == null);
}

test "parse location blocks read client_cert policy (#763)" {
    const allocator = std.testing.allocator;
    // "CN=alice" and "alice.example.com" hex-encoded; fingerprint accepts colons/upper-case.
    const blocks = try parseLocationBlocks(
        allocator,
        "prefix|/admin/|return|200|ok|client_cert:required|client_cert_allow:subject:434e3d616c696365" ++
            "|client_cert_allow:san_dns:616c6963652e6578616d706c652e636f6d" ++
            ";prefix|/open/|return|200|ok",
    );
    defer {
        for (blocks) |*block| block.deinit(allocator);
        allocator.free(blocks);
    }
    try std.testing.expect(blocks[0].client_cert.required);
    try std.testing.expectEqualStrings("CN=alice", blocks[0].client_cert.subjects[0]);
    try std.testing.expectEqualStrings("alice.example.com", blocks[0].client_cert.san_dns[0]);
    try std.testing.expect(blocks[1].client_cert.isEmpty());

    try std.testing.expectError(error.InvalidLocationBlockFormat, parseLocationBlocks(allocator, "prefix|/a/|return|200|ok|client_cert_allow:fingerprint:6162"));
    try std.testing.expectError(error.InvalidLocationBlockFormat, parseLocationBlocks(allocator, "prefix|/a/|return|200|ok|client_cert_allow:bogus:6162"));
    try std.testing.expectError(error.InvalidLocationBlockFormat, parseLocationBlocks(allocator, "prefix|/a/|return|200|ok|client_cert_allow:subject:zz"));
}

test "parse location blocks read proxy_websocket options (#812)" {
    const allocator = std.testing.allocator;
    const blocks = try parseLocationBlocks(
        allocator,
        "prefix|/ws/|proxy_pass|http://127.0.0.1:9000|websocket:on|websocket_idle_timeout_ms:1500" ++
            "|websocket_max_lifetime_ms:60000|websocket_origins:https://app.example.test,http://127.0.0.1:8080" ++
            "|websocket_reload:drain|websocket_reload_timeout_ms:2500" ++
            ";prefix|/api/|proxy_pass|http://127.0.0.1:9000",
    );
    defer {
        for (blocks) |*block| block.deinit(allocator);
        allocator.free(blocks);
    }
    const ws = blocks[0].websocket.?;
    try std.testing.expectEqual(@as(u32, 1500), ws.idle_timeout_ms);
    try std.testing.expectEqual(@as(u32, 60000), ws.max_lifetime_ms);
    try std.testing.expectEqual(@as(usize, 2), ws.origins.len);
    try std.testing.expectEqualStrings("http://127.0.0.1:8080", ws.origins[1]);
    try std.testing.expectEqual(http.location_router.WebSocketReloadPolicy.drain, ws.reload.?);
    try std.testing.expectEqual(@as(u32, 2500), ws.reload_timeout_ms.?);
    try std.testing.expect(blocks[1].websocket == null);
}

test "parse location blocks read response-stream reload overrides (#841)" {
    const allocator = std.testing.allocator;
    const blocks = try parseLocationBlocks(
        allocator,
        "prefix|/events/|proxy_pass|http://127.0.0.1:9000|response_stream_reload:drain|response_stream_reload_timeout_ms:2500",
    );
    defer {
        for (blocks) |*block| block.deinit(allocator);
        allocator.free(blocks);
    }
    try std.testing.expectEqual(http.response_stream_lifecycle.ReloadPolicy.drain, blocks[0].response_stream.reload.?);
    try std.testing.expectEqual(@as(u32, 2500), blocks[0].response_stream.reload_timeout_ms.?);
}

test "parse location blocks reject invalid response-stream overrides (#841)" {
    const cases = [_][]const u8{
        "prefix|/events/|return|200|ok|response_stream_reload:drain",
        "prefix|/events/|proxy_pass|http://127.0.0.1:9000|response_stream_reload:restart",
        "prefix|/events/|proxy_pass|http://127.0.0.1:9000|response_stream_reload_timeout_ms:soon",
        "prefix|/events/|proxy_pass|http://127.0.0.1:9000|response_stream_reload_timeout_ms:+1",
        "prefix|/events/|proxy_pass|http://127.0.0.1:9000|response_stream_reload_timeout_ms:-0",
        "prefix|/events/|proxy_pass|http://127.0.0.1:9000|response_stream_reload_timeout_ms:1_000",
    };
    for (cases) |raw| try std.testing.expectError(error.InvalidLocationBlockFormat, parseLocationBlocks(std.testing.allocator, raw));
}

test "parse location blocks reject unsafe proxy_websocket configuration (#812)" {
    const cases = [_][]const u8{
        // Only proxy_pass locations can relay an upgrade.
        "prefix|/ws/|return|200|ok|websocket:on",
        // Options without the opt-in.
        "prefix|/ws/|proxy_pass|http://127.0.0.1:9000|websocket_idle_timeout_ms:10",
        "prefix|/ws/|proxy_pass|http://127.0.0.1:9000|websocket:on|websocket_idle_timeout_ms:0",
        "prefix|/ws/|proxy_pass|http://127.0.0.1:9000|websocket:on|websocket_origins:app.example.test",
        "prefix|/ws/|proxy_pass|http://127.0.0.1:9000|websocket:on|websocket_origins:",
        "prefix|/ws/|proxy_pass|http://127.0.0.1:9000|websocket:on|websocket_reload:sometimes",
        "prefix|/ws/|proxy_pass|http://127.0.0.1:9000|websocket_reload:drain",
    };
    for (cases) |raw| {
        try std.testing.expectError(error.InvalidLocationBlockFormat, parseLocationBlocks(std.testing.allocator, raw));
    }
}

test "parse location blocks reject unsafe forward_auth configuration" {
    const cases = [_][]const u8{
        // Userinfo would silently change the auth contract.
        "prefix|/a/|return|200|ok|forward_auth:http://user:pw@127.0.0.1:4180/verify",
        "prefix|/a/|return|200|ok|forward_auth:ftp://127.0.0.1/verify",
        "prefix|/a/|return|200|ok|forward_auth:/verify",
        // Options without the endpoint.
        "prefix|/a/|return|200|ok|forward_auth_body:10",
        // Auth responses may not assert Tardigrade-owned headers.
        "prefix|/a/|return|200|ok|forward_auth:http://127.0.0.1/v|forward_auth_upstream_headers:X-Tardigrade-User-ID",
        "prefix|/a/|return|200|ok|forward_auth:http://127.0.0.1/v|forward_auth_upstream_headers:X-Forwarded-For",
        "prefix|/a/|return|200|ok|forward_auth:http://127.0.0.1/v|forward_auth_failure_status:200",
    };
    for (cases) |raw| {
        try std.testing.expectError(error.InvalidLocationBlockFormat, parseLocationBlocks(std.testing.allocator, raw));
    }
}

test "apply location error pages csv" {
    const allocator = std.testing.allocator;
    const blocks = try parseLocationBlocks(
        allocator,
        "prefix|/|static_root|/srv/www|off|off|index.html|;exact|/health|return|200|ok",
    );
    defer {
        for (blocks) |*block| block.deinit(allocator);
        allocator.free(blocks);
    }

    try applyLocationErrorPages(allocator, blocks, "prefix|/|404|/errors/404.html;prefix|/|500,502,503,504|https://example.com/50x");

    try std.testing.expectEqual(@as(usize, 2), blocks[0].error_pages.len);
    try std.testing.expectEqual(@as(u16, 404), blocks[0].error_pages[0].status_codes[0]);
    try std.testing.expectEqualStrings("/errors/404.html", blocks[0].error_pages[0].target);
    try std.testing.expectEqual(@as(usize, 4), blocks[0].error_pages[1].status_codes.len);
    try std.testing.expectEqualStrings("https://example.com/50x", blocks[0].error_pages[1].target);
}

test "parse internal redirect rules csv" {
    const allocator = std.testing.allocator;
    const rules = try parseInternalRedirectRules(allocator, "GET|^/a$|/b;*|^/x$|@named");
    defer {
        for (rules) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.target);
        }
        allocator.free(rules);
    }
    try std.testing.expectEqual(@as(usize, 2), rules.len);
    try std.testing.expectEqualStrings("@named", rules[1].target);
}

test "parse named locations csv" {
    const allocator = std.testing.allocator;
    const entries = try parseNamedLocations(allocator, "admin|/api/messages;metrics|/status/metrics");
    defer {
        for (entries) |entry| {
            allocator.free(entry.name);
            allocator.free(entry.path);
        }
        allocator.free(entries);
    }
    try std.testing.expectEqual(@as(usize, 2), entries.len);
    try std.testing.expectEqualStrings("metrics", entries[1].name);
}

test "parse mirror rules csv" {
    const allocator = std.testing.allocator;
    const rules = try parseMirrorRules(allocator, "POST|^/api/messages$|http://127.0.0.1:9000/mirror");
    defer {
        for (rules) |rule| {
            allocator.free(rule.method);
            allocator.free(rule.pattern);
            allocator.free(rule.target_url);
        }
        allocator.free(rules);
    }
    try std.testing.expectEqual(@as(usize, 1), rules.len);
    try std.testing.expectEqualStrings("POST", rules[0].method);
}

test "parse server names" {
    const allocator = std.testing.allocator;
    const names = try parseServerNames(allocator, "example.com, *.example.org api.internal");
    defer {
        for (names) |name| allocator.free(name);
        allocator.free(names);
    }
    try std.testing.expectEqual(@as(usize, 3), names.len);
    try std.testing.expectEqualStrings("*.example.org", names[1]);
}

test "parse fastcgi params" {
    const allocator = std.testing.allocator;
    const params = try parseFastcgiParams(allocator, "APP_ENV=prod|APP_ROLE=api");
    defer {
        for (params) |pair| {
            allocator.free(pair.name);
            allocator.free(pair.value);
        }
        allocator.free(params);
    }

    try std.testing.expectEqual(@as(usize, 2), params.len);
    try std.testing.expectEqualStrings("APP_ENV", params[0].name);
    try std.testing.expectEqualStrings("prod", params[0].value);
    try std.testing.expectEqualStrings("APP_ROLE", params[1].name);
    try std.testing.expectEqualStrings("api", params[1].value);
}

test "validate TLS cert/key pair rejects mismatched presence" {
    try validateTlsCertKeyPair("", "");
    try validateTlsCertKeyPair("/cert.pem", "/key.pem");
    try std.testing.expectError(error.InvalidConfigPath, validateTlsCertKeyPair("/cert.pem", ""));
    try std.testing.expectError(error.InvalidConfigPath, validateTlsCertKeyPair("", "/key.pem"));
}

test "native resumption config defaults to disabled and validates cleanly" {
    const allocator = std.testing.allocator;
    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);

    try std.testing.expectEqualStrings("disabled", cfg.tls_native_resumption_mode);
    try std.testing.expectEqualStrings("reusable", cfg.tls_native_resumption_ticket_usage);
    try std.testing.expectEqualStrings("", cfg.tls_native_ticket_keys_path);
    try std.testing.expectEqual(tls_core.resumption_runtime.Mode.disabled, nativeResumptionMode(&cfg));
    try std.testing.expectEqual(tls_core.resumption_runtime.TicketUsage.reusable, nativeResumptionTicketUsage(&cfg));
    try validateNativeResumptionConfig(&cfg);
}

test "#512 native persistent ticket-key path requires stateless or hybrid resumption" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try compat.wrapDir(tmp.dir).writeFile(.{ .sub_path = "ticket-keys.json", .data = "{}" });
    const path = try compat.wrapDir(tmp.dir).realpathAlloc(allocator, "ticket-keys.json");
    defer allocator.free(path);

    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);
    allocator.free(cfg.tls_native_ticket_keys_path);
    cfg.tls_native_ticket_keys_path = try allocator.dupe(u8, path);

    try std.testing.expectError(error.InvalidConfigValue, validateNativeTicketKeyPathConfig(&cfg));

    allocator.free(cfg.tls_native_resumption_mode);
    cfg.tls_native_resumption_mode = try allocator.dupe(u8, "stateless");
    try validate(&cfg);

    allocator.free(cfg.tls_native_resumption_mode);
    cfg.tls_native_resumption_mode = try allocator.dupe(u8, "hybrid");
    try validate(&cfg);
}

test "validate accepts a bounded proxy cache disk path and stale-while-revalidate window (#903)" {
    try validateProxyCacheDiskPath("/var/cache/tardigrade/proxy");
    try validateProxyCacheDiskPath("");
    try std.testing.expectError(error.InvalidConfigValue, validateProxyCacheDiskPath("relative/path"));
    try std.testing.expectError(error.InvalidConfigValue, validateProxyCacheDiskPath("/has\x00nul"));

    try std.testing.expectError(error.InvalidConfigValue, validateProxyCacheStaleWhileRevalidate(30, 0));
    try validateProxyCacheStaleWhileRevalidate(30, 60);
    try validateProxyCacheStaleWhileRevalidate(0, 0);
    try std.testing.expectError(error.InvalidConfigValue, validateProxyCacheStaleWhileRevalidate(604_801, 60));

    try std.testing.expectError(error.InvalidConfigValue, validateProxyResponseCacheBounds(60, 0, 10, 10));
    try std.testing.expectError(error.InvalidConfigValue, validateProxyResponseCacheBounds(60, 10, 0, 10));
    try std.testing.expectError(error.InvalidConfigValue, validateProxyResponseCacheBounds(60, 10, 10, 0));
    // Disabled (TTL 0): bounds are irrelevant.
    try validateProxyResponseCacheBounds(0, 0, 0, 0);
    // Enabled with every bound intact.
    try validateProxyResponseCacheBounds(60, 10, 10, 10);

    try std.testing.expectError(error.InvalidConfigValue, validateProxyResponseCacheDiskBounds("/cache", 0, 10));
    try std.testing.expectError(error.InvalidConfigValue, validateProxyResponseCacheDiskBounds("/cache", 10, 0));
    try validateProxyResponseCacheDiskBounds("", 0, 0);
    try validateProxyResponseCacheDiskBounds("/cache", 10, 10);

    const allocator = std.testing.allocator;
    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);
    try validate(&cfg);
    cfg.proxy_cache_ttl_seconds = 60;
    try validate(&cfg);

    allocator.free(cfg.proxy_cache_path);
    cfg.proxy_cache_path = try allocator.dupe(u8, "/var/cache/tardigrade/proxy");
    try validate(&cfg);
    cfg.proxy_cache_stale_while_revalidate_seconds = 30;
    try validate(&cfg);
}

test "computeProxyCacheDiskFingerprint is deterministic and sensitive to every input" {
    const base = computeProxyCacheDiskFingerprint(&.{ "a", "b" }, &.{ 1, 2 });
    try std.testing.expectEqual(base, computeProxyCacheDiskFingerprint(&.{ "a", "b" }, &.{ 1, 2 }));
    try std.testing.expect(base != computeProxyCacheDiskFingerprint(&.{ "a", "c" }, &.{ 1, 2 }));
    try std.testing.expect(base != computeProxyCacheDiskFingerprint(&.{ "a", "b" }, &.{ 1, 3 }));
    // No delimiter ambiguity: "ab" split as one field differs from "a","b".
    try std.testing.expect(base != computeProxyCacheDiskFingerprint(&.{"ab"}, &.{ 1, 2 }));
}

test "native resumption config rejects an unrecognized mode or ticket usage" {
    const allocator = std.testing.allocator;
    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);

    allocator.free(cfg.tls_native_resumption_mode);
    cfg.tls_native_resumption_mode = try allocator.dupe(u8, "bogus");
    try std.testing.expectError(error.InvalidConfigValue, validateNativeResumptionConfig(&cfg));
    // An unrecognized mode falls back to the safe default rather than
    // panicking or picking an arbitrary other mode.
    try std.testing.expectEqual(tls_core.resumption_runtime.Mode.disabled, nativeResumptionMode(&cfg));

    allocator.free(cfg.tls_native_resumption_mode);
    cfg.tls_native_resumption_mode = try allocator.dupe(u8, "stateful");
    try validateNativeResumptionConfig(&cfg);

    allocator.free(cfg.tls_native_resumption_ticket_usage);
    cfg.tls_native_resumption_ticket_usage = try allocator.dupe(u8, "bogus");
    try std.testing.expectError(error.InvalidConfigValue, validateNativeResumptionConfig(&cfg));
}

test "native resumption ticket lifetime must be nonzero and within the ceiling, only once enabled" {
    const allocator = std.testing.allocator;
    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);

    // A zero/oversized lifetime is harmless while resumption stays disabled.
    cfg.tls_native_resumption_ticket_lifetime_seconds = 0;
    try validateNativeResumptionConfig(&cfg);

    allocator.free(cfg.tls_native_resumption_mode);
    cfg.tls_native_resumption_mode = try allocator.dupe(u8, "hybrid");
    try std.testing.expectError(error.InvalidConfigValue, validateNativeResumptionConfig(&cfg));

    cfg.tls_native_resumption_ticket_lifetime_seconds = tls_core.session.max_lifetime_seconds + 1;
    try std.testing.expectError(error.InvalidConfigValue, validateNativeResumptionConfig(&cfg));

    cfg.tls_native_resumption_ticket_lifetime_seconds = tls_core.session.max_lifetime_seconds;
    try validateNativeResumptionConfig(&cfg);
}

test "nativeResumptionMode and nativeResumptionTicketUsage cover every recognized value" {
    const allocator = std.testing.allocator;
    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);

    const modes = [_][]const u8{ "disabled", "stateful", "stateless", "hybrid" };
    const expected_modes = [_]tls_core.resumption_runtime.Mode{ .disabled, .stateful, .stateless, .hybrid };
    for (modes, expected_modes) |raw, expected| {
        allocator.free(cfg.tls_native_resumption_mode);
        cfg.tls_native_resumption_mode = try allocator.dupe(u8, raw);
        try std.testing.expectEqual(expected, nativeResumptionMode(&cfg));
    }

    allocator.free(cfg.tls_native_resumption_ticket_usage);
    cfg.tls_native_resumption_ticket_usage = try allocator.dupe(u8, "single_use");
    try std.testing.expectEqual(tls_core.resumption_runtime.TicketUsage.single_use, nativeResumptionTicketUsage(&cfg));
}

test "EarlyDataReplayMode.parse recognizes disabled/process_local and rejects unknown values" {
    try std.testing.expectEqual(EarlyDataReplayMode.disabled, EarlyDataReplayMode.parse("disabled").?);
    try std.testing.expectEqual(EarlyDataReplayMode.process_local, EarlyDataReplayMode.parse("process_local").?);
    try std.testing.expectEqual(EarlyDataReplayMode.process_local, EarlyDataReplayMode.parse("process-local").?);
    try std.testing.expectEqual(EarlyDataReplayMode.process_local, EarlyDataReplayMode.parse("PROCESS_LOCAL").?);
    try std.testing.expect(EarlyDataReplayMode.parse("cluster") == null);
    try std.testing.expect(EarlyDataReplayMode.parse("") == null);
}

test "#368 Slice 3: early-data replay config defaults to disabled with the store's default capacity and validates cleanly" {
    const allocator = std.testing.allocator;
    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);

    try std.testing.expectEqual(EarlyDataReplayMode.disabled, cfg.tls_native_early_data_replay_mode);
    try std.testing.expectEqual((tls_core.early_data_replay.Limits{}).max_entries, cfg.tls_native_early_data_replay_max_entries);
    try validateEarlyDataReplayConfig(cfg.tls_native_early_data_replay_max_entries);
}

test "#368 Slice 3: an unrecognized TARDIGRADE_TLS_NATIVE_EARLY_DATA_REPLAY_MODE fails at load time" {
    try std.testing.expectError(error.InvalidConfigValue, parseEarlyDataReplayModeConfig("cluster"));
    try std.testing.expectError(error.InvalidConfigValue, parseEarlyDataReplayModeConfig("bogus"));
    try std.testing.expectEqual(EarlyDataReplayMode.process_local, try parseEarlyDataReplayModeConfig("process_local"));
}

test "#368 Slice 3: validateEarlyDataReplayConfig rejects zero and above-hard-cap max_entries, accepts the hard-cap boundary" {
    try std.testing.expectError(error.InvalidConfigValue, validateEarlyDataReplayConfig(0));
    try std.testing.expectError(error.InvalidConfigValue, validateEarlyDataReplayConfig(tls_core.early_data_replay.hard_max_entries + 1));
    try validateEarlyDataReplayConfig(tls_core.early_data_replay.hard_max_entries);
    try validateEarlyDataReplayConfig(1);
    try validateEarlyDataReplayConfig((tls_core.early_data_replay.Limits{}).max_entries);
}

test "#368 Slice 3: parseEarlyDataReplayMaxEntriesConfig rejects malformed input instead of silently falling back to the default" {
    // Non-numeric, negative, and empty input must all fail loudly rather
    // than silently becoming the permissive `parseIntEnv` default — this is
    // a security-sensitive capacity bound.
    try std.testing.expectError(error.InvalidConfigValue, parseEarlyDataReplayMaxEntriesConfig("garbage"));
    try std.testing.expectError(error.InvalidConfigValue, parseEarlyDataReplayMaxEntriesConfig("-1"));
    try std.testing.expectError(error.InvalidConfigValue, parseEarlyDataReplayMaxEntriesConfig(""));
    try std.testing.expectError(error.InvalidConfigValue, parseEarlyDataReplayMaxEntriesConfig("12.5"));
    // A value that overflows `usize` must fail rather than wrapping or
    // silently truncating.
    try std.testing.expectError(error.InvalidConfigValue, parseEarlyDataReplayMaxEntriesConfig("99999999999999999999999999999999"));
    // Zero and above-hard-cap are well-formed integers but still rejected by
    // the bound check reused from `validateEarlyDataReplayConfig`.
    try std.testing.expectError(error.InvalidConfigValue, parseEarlyDataReplayMaxEntriesConfig("0"));
    const above_cap = std.fmt.allocPrint(std.testing.allocator, "{d}", .{tls_core.early_data_replay.hard_max_entries + 1}) catch unreachable;
    defer std.testing.allocator.free(above_cap);
    try std.testing.expectError(error.InvalidConfigValue, parseEarlyDataReplayMaxEntriesConfig(above_cap));

    // A well-formed, in-bounds value parses, including with surrounding
    // whitespace trimmed.
    try std.testing.expectEqual(@as(usize, 1024), try parseEarlyDataReplayMaxEntriesConfig("1024"));
    try std.testing.expectEqual(@as(usize, 1024), try parseEarlyDataReplayMaxEntriesConfig("  1024  "));
    try std.testing.expectEqual(tls_core.early_data_replay.hard_max_entries, try parseEarlyDataReplayMaxEntriesConfig("1048576"));
}

test "native-TLS build defaults never trip the native or appliance validation gates" {
    const allocator = std.testing.allocator;
    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);
    try validateNativeTlsBuildConfig(&cfg);
    try validateApplianceTlsProfile(&cfg);
}

test "native-TLS builds reject legacy OpenSSL-only TLS settings one at a time" {
    const allocator = std.testing.allocator;

    const cert_path = "tests/fixtures/tls/native_ed25519.crt";
    const key_path = "tests/fixtures/tls/native_ed25519.key";

    var base = try loadFromEnv(allocator);
    defer base.deinit(allocator);
    allocator.free(base.tls_cert_path);
    base.tls_cert_path = try allocator.dupe(u8, cert_path);
    allocator.free(base.tls_key_path);
    base.tls_key_path = try allocator.dupe(u8, key_path);
    allocator.free(base.tls_server_name);
    base.tls_server_name = try allocator.dupe(u8, "tardigrade.test");
    try validateNativeTlsBuildConfig(&base);

    {
        // `cfg` is a shallow copy of `base` (aliasing its owned slices); do
        // not free the aliased original, only the fresh override, so
        // `base.deinit` at the end of this test frees each allocation once.
        var cfg = base;
        cfg.tls_min_version = "1.2";
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
    }
    {
        var cfg = base;
        cfg.tls_cipher_list = "ECDHE-RSA-AES128-GCM-SHA256";
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
    }
    {
        var cfg = base;
        cfg.tls_cipher_suites = "TLS_AES_256_GCM_SHA384";
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
    }
    {
        // #763: downstream client verification is supported on H1/H2 and
        // HTTP/3 alike (one trust store, one policy).
        var cfg = base;
        cfg.tls_client_verify = true;
        // Client verification without a server identity would serve
        // plaintext: it must fail validation, not start.
        const cert_keep = cfg.tls_cert_path;
        const key_keep = cfg.tls_key_path;
        cfg.tls_cert_path = "";
        cfg.tls_key_path = "";
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
        cfg.tls_cert_path = cert_keep;
        cfg.tls_key_path = key_keep;
        try validateNativeTlsBuildConfig(&cfg);
        cfg.http3_enabled = true;
        try validateNativeTlsBuildConfig(&cfg);
        cfg.http3_enabled = false;
        cfg.tls_client_verify_depth = 0;
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
        cfg.tls_client_verify_depth = 9;
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
        cfg.tls_client_verify_depth = 8;
        try validateNativeTlsBuildConfig(&cfg);
    }
    {
        var cfg = base;
        cfg.tls_session_cache_enabled = true;
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
    }
    {
        var cfg = base;
        cfg.tls_session_tickets_enabled = true;
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
    }
    {
        var cfg = base;
        cfg.tls_ocsp_stapling_enabled = true;
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
    }
    {
        var cfg = base;
        cfg.tls_crl_check = true;
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
    }
    {
        // A fully valid automatic-HTTPS grammar passes validation outright
        // on an experimental general-profile build (#884); every other
        // build still hits the final "not supported yet" gate.
        var cfg = base;
        var domains = [_][]const u8{"example.com"};
        setValidAcmeForTest(&cfg, &domains);
        try expectAcmeGateForTest(&cfg);
    }
    {
        // #641 review: ACME is a request to *obtain* credentials, so it
        // must be rejected even when no cert/key pair is configured yet —
        // it must not slip past the TLS-files early return and become
        // silently inert.
        var cfg = base;
        cfg.tls_cert_path = "";
        cfg.tls_key_path = "";
        var domains = [_][]const u8{"example.com"};
        setValidAcmeForTest(&cfg, &domains);
        try expectAcmeGateForTest(&cfg);
    }
}

/// A valid automatic-HTTPS configuration is rejected by the support gate in
/// ordinary builds, and accepted (#884: including by `tardi run`, not just
/// validation) only by general-profile `-Dacme-experimental` builds.
fn expectAcmeGateForTest(cfg: *const EdgeConfig) !void {
    if (build_options.acme_experimental and !is_appliance_tls_profile) {
        try validateNativeTlsBuildConfig(cfg);
    } else {
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(cfg));
    }
}

fn setValidAcmeForTest(cfg: *EdgeConfig, domains: [][]const u8) void {
    cfg.tls_acme_enabled = true;
    cfg.tls_acme_directory_url = "https://localhost:14000/dir";
    cfg.tls_acme_agree_tos = true;
    cfg.tls_acme_cert_dir = "/tmp";
    cfg.tls_acme_domains = domains;
    cfg.tls_acme_domains_spec = "example.com";
    cfg.tls_acme_renew_days_before_expiry = 30;
    cfg.tls_acme_email = "";
    cfg.tls_acme_account_key_path = "";
    cfg.tls_acme_ca_bundle_path = "";
    cfg.tls_acme_challenges = "http-01";
    cfg.tls_acme_eab_requested = false;
}

test "automatic HTTPS grammar is validated before the support gate (#832)" {
    const allocator = std.testing.allocator;
    var base = try loadFromEnv(allocator);
    defer base.deinit(allocator);
    var domains = [_][]const u8{"example.com"};

    // Defaults are inert and valid.
    try validateAcmeConfig(&base);

    const Case = struct { mutate: *const fn (*EdgeConfig) void };
    const cases = [_]Case{
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_directory_url = "http://localhost:14000/dir";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_directory_url = "https://user@ca.test/dir";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_directory_url = "https://ca.test/dir#x";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_agree_tos = false;
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_cert_dir = "";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_email = "not-an-address";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_challenges = "";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_challenges = "tls-alpn-01,tls-alpn-01";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_challenges = "TLS-ALPN-01";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_challenges = "http-01,";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_challenges = "http-01,dns-01";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_eab_requested = true;
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_http01_listen = "not-a-host-port";
            }
        }.f },
        .{
            .mutate = struct {
                // §8.0: the dedicated listener cannot equal the main one.
                fn f(c: *EdgeConfig) void {
                    c.tls_acme_http01_listen = "0.0.0.0:8069";
                }
            }.f,
        },
        .{
            .mutate = struct {
                // #897 review: the main listener's "0.0.0.0" wildcard also
                // accepts connections addressed to every specific local
                // address on the same port, so a specific-address ACME
                // listener on the main port overlaps too, not only an exact
                // string match.
                fn f(c: *EdgeConfig) void {
                    c.tls_acme_http01_listen = "127.0.0.1:8069";
                }
            }.f,
        },
        .{
            .mutate = struct {
                // #897 review: an unresolved hostname splits cleanly into
                // host:port but can never bind; reject it here rather than
                // only failing much later at `Listener.start`.
                fn f(c: *EdgeConfig) void {
                    c.tls_acme_http01_listen = "localhost:80";
                }
            }.f,
        },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_domains_spec = "*.example.com";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_domains_spec = "a.example.com,A.example.com";
            }
        }.f },
        .{
            .mutate = struct {
                fn f(c: *EdgeConfig) void {
                    c.tls_acme_domains_spec = "localhost"; // public CA by default
                }
            }.f,
        },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_domains_spec = "10.0.0.1";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_domains_spec = "";
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_renew_days_before_expiry = 0;
            }
        }.f },
        .{ .mutate = struct {
            fn f(c: *EdgeConfig) void {
                c.tls_acme_renew_days_before_expiry = 61;
            }
        }.f },
    };
    for (cases) |case| {
        var cfg = base;
        setValidAcmeForTest(&cfg, &domains);
        try validateAcmeConfig(&cfg);
        case.mutate(&cfg);
        try std.testing.expectError(error.InvalidConfigValue, validateNativeTlsBuildConfig(&cfg));
    }
    // Valid challenge policies include `tls-alpn-01` and either preference
    // order with `http-01`; `tls-alpn-01`-only without `https_redirect` does
    // not bind the HTTP-01 listener and therefore does not conflict with the
    // main listener port.
    for ([_][]const u8{ "http-01", "tls-alpn-01", "http-01,tls-alpn-01", "tls-alpn-01,http-01" }) |policy_str| {
        var cfg = base;
        setValidAcmeForTest(&cfg, &domains);
        cfg.tls_acme_challenges = policy_str;
        try validateAcmeConfig(&cfg);
    }
    {
        var cfg = base;
        setValidAcmeForTest(&cfg, &domains);
        cfg.tls_acme_challenges = "tls-alpn-01";
        cfg.tls_acme_http01_listen = "127.0.0.1:8069";
        try validateAcmeConfig(&cfg);
        cfg.tls_https_redirect = true;
        try std.testing.expectError(error.InvalidConfigValue, validateNativeTlsBuildConfig(&cfg));
    }
    // Test names are accepted against a private CA (non-default directory
    // plus an explicit bundle), and groups parse.
    {
        var cfg = base;
        setValidAcmeForTest(&cfg, &domains);
        cfg.tls_acme_domains_spec = "a.example.com,www.a.example.com;b.example.com";
        try validateAcmeConfig(&cfg);
        cfg.tls_acme_domains_spec = "localhost,host.test";
        cfg.tls_acme_ca_bundle_path = "/etc/ssl/cert.pem";
        if (validateOptionalFileChecked("/etc/ssl/cert.pem")) |_| {
            try validateAcmeConfig(&cfg);
        } else |_| {}
    }
    // §4.5 step 1: with the opt-in off, every non-default ACME field is an
    // error, one field at a time; reserved EAB too.
    for (0..13) |which| {
        var cfg = base;
        switch (which) {
            0 => cfg.tls_acme_directory_url = "https://ca.example/dir",
            1 => cfg.tls_acme_cert_dir = "/tmp",
            2 => cfg.tls_acme_domains = &domains,
            3 => cfg.tls_acme_domains_spec = "example.com",
            4 => cfg.tls_acme_email = "ops@example.com",
            5 => cfg.tls_acme_account_key_path = "/tmp/k",
            6 => cfg.tls_acme_renew_days_before_expiry = 21,
            7 => cfg.tls_acme_agree_tos = true,
            8 => cfg.tls_acme_ca_bundle_path = "/etc/ssl/cert.pem",
            9 => cfg.tls_acme_challenges = "tls-alpn-01",
            10 => cfg.tls_acme_eab_requested = true,
            11 => cfg.tls_acme_http01_listen = "127.0.0.1:8080",
            // #884 (G8): `https_redirect` follows the same "requires
            // automatic_https" rule as every other `acme_*` setting.
            else => cfg.tls_https_redirect = true,
        }
        try std.testing.expectError(error.InvalidConfigValue, validateNativeTlsBuildConfig(&cfg));
    }
}

test "validateAcmeManualOverlap rejects a hostname configured both as a manual SNI cert and an ACME-managed domain (#884 §4.7)" {
    const allocator = std.testing.allocator;
    var base = try loadFromEnv(allocator);
    defer base.deinit(allocator);
    var domains = [_][]const u8{"a.example.com"};

    var cfg = base;
    setValidAcmeForTest(&cfg, &domains);
    cfg.tls_acme_domains_spec = "a.example.com";
    var sni_certs = [_]EdgeConfig.TlsSniCert{.{ .server_name = "A.Example.Com", .cert_path = "/tmp/a.crt", .key_path = "/tmp/a.key" }};
    cfg.tls_sni_certs = &sni_certs;
    try std.testing.expectError(error.InvalidConfigValue, validateNativeTlsBuildConfig(&cfg));

    // An unrelated manual hostname coexists fine.
    sni_certs[0].server_name = "manual.example.com";
    try validateAcmeManualOverlap(&cfg);
}

test "config-file ACME directives reach EdgeConfig and validate (#832)" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(compat.io(), &dir_buf);
    const state_dir = try std.fmt.allocPrint(allocator, "{s}", .{dir_buf[0..dir_len]});
    defer allocator.free(state_dir);
    const conf = try std.fmt.allocPrint(allocator,
        \\automatic_https true;
        \\acme_agree_tos true;
        \\acme_state_dir {s};
        \\acme_directory_url https://localhost:14000/dir;
        \\acme_domains a.example.com,www.a.example.com;b.example.com;
        \\acme_email ops@example.com;
        \\acme_renew_days_before_expiry 21;
        \\
    , .{state_dir});
    defer allocator.free(conf);
    const conf_path = try std.fmt.allocPrint(allocator, "{s}/tardigrade.conf", .{state_dir});
    defer allocator.free(conf_path);
    try compat.wrapDir(tmp.dir).writeFile(.{ .sub_path = "tardigrade.conf", .data = conf });

    const env_c = struct {
        extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
        extern "c" fn unsetenv(name: [*:0]const u8) c_int;
    };
    const conf_path_z = try allocator.dupeZ(u8, conf_path);
    defer allocator.free(conf_path_z);
    _ = env_c.setenv("TARDIGRADE_CONFIG_PATH", conf_path_z, 1);
    defer _ = env_c.unsetenv("TARDIGRADE_CONFIG_PATH");

    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);
    try std.testing.expect(cfg.tls_acme_enabled);
    try std.testing.expect(cfg.tls_acme_agree_tos);
    try std.testing.expectEqualStrings(state_dir, cfg.tls_acme_cert_dir);
    try std.testing.expectEqualStrings("https://localhost:14000/dir", cfg.tls_acme_directory_url);
    try std.testing.expectEqualStrings("a.example.com,www.a.example.com;b.example.com", cfg.tls_acme_domains_spec);
    try std.testing.expectEqual(@as(usize, 3), cfg.tls_acme_domains.len);
    try std.testing.expectEqualStrings("ops@example.com", cfg.tls_acme_email);
    try std.testing.expectEqual(@as(u32, 21), cfg.tls_acme_renew_days_before_expiry);
    try validateAcmeConfig(&cfg);

    // Environment still beats the file, name precedence inside each source.
    _ = env_c.setenv("TARDIGRADE_TLS_AUTOMATIC_HTTPS", "false", 1);
    defer _ = env_c.unsetenv("TARDIGRADE_TLS_AUTOMATIC_HTTPS");
    var overridden = try loadFromEnv(allocator);
    defer overridden.deinit(allocator);
    try std.testing.expect(!overridden.tls_acme_enabled);
}

test "automatic HTTPS opt-in: primary name beats legacy alias and directive name (#832)" {
    const allocator = std.testing.allocator;
    const env_c = struct {
        extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
        extern "c" fn unsetenv(name: [*:0]const u8) c_int;
    };
    const primary = "TARDIGRADE_TLS_AUTOMATIC_HTTPS";
    const directive = "TARDIGRADE_AUTOMATIC_HTTPS";
    const legacy = "TARDIGRADE_TLS_ACME_ENABLED";
    const names = [_][*:0]const u8{ primary, directive, legacy };
    for (names) |n| _ = env_c.unsetenv(n);
    defer for (names) |n| {
        _ = env_c.unsetenv(n);
    };

    const Case = struct { primary: ?[*:0]const u8, directive: ?[*:0]const u8, legacy: ?[*:0]const u8, expect: bool };
    const cases = [_]Case{
        .{ .primary = null, .directive = null, .legacy = null, .expect = false },
        .{ .primary = null, .directive = null, .legacy = "true", .expect = true },
        .{ .primary = "true", .directive = null, .legacy = null, .expect = true },
        .{ .primary = "false", .directive = null, .legacy = "true", .expect = false },
        .{ .primary = "true", .directive = null, .legacy = "false", .expect = true },
        .{ .primary = null, .directive = "true", .legacy = null, .expect = true },
        .{ .primary = null, .directive = "false", .legacy = "true", .expect = false },
        .{ .primary = "false", .directive = "true", .legacy = "true", .expect = false },
    };
    for (cases) |case| {
        for (names) |n| _ = env_c.unsetenv(n);
        if (case.primary) |v| _ = env_c.setenv(primary, v, 1);
        if (case.directive) |v| _ = env_c.setenv(directive, v, 1);
        if (case.legacy) |v| _ = env_c.setenv(legacy, v, 1);
        try std.testing.expectEqual(case.expect, acmeEnvBool(allocator, primary, legacy, false));
    }
}

test "appliance profile rejects unsupported HTTP/3 features one at a time" {
    if (!is_appliance_tls_profile) return;
    const allocator = std.testing.allocator;

    var base = try loadFromEnv(allocator);
    defer base.deinit(allocator);
    allocator.free(base.tls_cert_path);
    base.tls_cert_path = try allocator.dupe(u8, "tests/fixtures/tls/native_ed25519.crt");
    allocator.free(base.tls_key_path);
    base.tls_key_path = try allocator.dupe(u8, "tests/fixtures/tls/native_ed25519.key");
    allocator.free(base.tls_server_name);
    base.tls_server_name = try allocator.dupe(u8, "tardigrade.test");
    try validateApplianceTlsProfile(&base);

    {
        var cfg = base;
        cfg.http3_enabled = true;
        cfg.http3_enable_0rtt = true;
        try std.testing.expectError(error.UnsupportedApplianceConfiguration, validateApplianceTlsProfile(&cfg));
    }
    {
        var cfg = base;
        cfg.http3_enabled = true;
        cfg.http3_connection_migration = true;
        try std.testing.expectError(error.UnsupportedApplianceConfiguration, validateApplianceTlsProfile(&cfg));
    }
    {
        var cfg = base;
        cfg.http3_enabled = true;
        cfg.http3_retry_policy = .address_validation;
        try std.testing.expectError(error.UnsupportedApplianceConfiguration, validateApplianceTlsProfile(&cfg));
    }
}

test "appliance profile rejects HTTP/3 without a complete identity" {
    if (!is_appliance_tls_profile) return;
    const allocator = std.testing.allocator;
    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);
    cfg.http3_enabled = true;
    try std.testing.expectError(error.UnsupportedApplianceConfiguration, validateApplianceTlsProfile(&cfg));
}

test "appliance profile rejects a configured server name with no credential files" {
    if (!is_appliance_tls_profile) return;
    const allocator = std.testing.allocator;
    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), cfg.tls_cert_path.len);
    try std.testing.expectEqual(@as(usize, 0), cfg.tls_key_path.len);
    allocator.free(cfg.tls_server_name);
    cfg.tls_server_name = try allocator.dupe(u8, "tardigrade.test");
    try std.testing.expectError(error.UnsupportedApplianceConfiguration, validateApplianceTlsProfile(&cfg));
}

test "native-TLS builds reject PROXY protocol, credential watching, and OCSP auto-refresh with TLS active" {
    const allocator = std.testing.allocator;

    var base = try loadFromEnv(allocator);
    defer base.deinit(allocator);
    allocator.free(base.tls_cert_path);
    base.tls_cert_path = try allocator.dupe(u8, "tests/fixtures/tls/native_ed25519.crt");
    allocator.free(base.tls_key_path);
    base.tls_key_path = try allocator.dupe(u8, "tests/fixtures/tls/native_ed25519.key");
    allocator.free(base.tls_server_name);
    base.tls_server_name = try allocator.dupe(u8, "tardigrade.test");
    try validateNativeTlsBuildConfig(&base);

    {
        var cfg = base;
        cfg.proxy_protocol_mode = .v1;
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
    }
    {
        var cfg = base;
        cfg.tls_dynamic_reload_interval_ms = 5000;
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
    }
    {
        var cfg = base;
        cfg.tls_ocsp_auto_refresh = true;
        try std.testing.expectError(error.UnsupportedNativeTlsConfiguration, validateNativeTlsBuildConfig(&cfg));
    }
}

test "validate mTLS consistency requires CA path when verify is enabled" {
    try validateMtlsConsistency(false, "");
    try validateMtlsConsistency(false, "/ca.pem");
    try validateMtlsConsistency(true, "/ca.pem");
    try std.testing.expectError(error.InvalidConfigPath, validateMtlsConsistency(true, ""));
}

test "validate rejects malformed access control policy" {
    try validateAccessControlConfig("allow 10.0.0.0/8, deny 0.0.0.0/0");
    try std.testing.expectError(error.InvalidConfigValue, validateAccessControlConfig("allow 10.0.0.0/8, permit all"));
}

test "mirror targets accept only explicit http and https schemes" {
    try validateMirrorTargetUrlChecked("http://127.0.0.1:9000/mirror");
    try validateMirrorTargetUrlChecked("https://mirror.example/ingest");

    // Unsupported schemes must fail closed instead of being treated as
    // cleartext HTTP on port 80 while carrying the original request body.
    try std.testing.expectError(error.InvalidConfigUrl, validateMirrorTargetUrlChecked("ftp://mirror.example/path"));
    try std.testing.expectError(error.InvalidConfigUrl, validateMirrorTargetUrlChecked("file:///etc/passwd"));
    try std.testing.expectError(error.InvalidConfigUrl, validateMirrorTargetUrlChecked("gopher://mirror.example"));
    // Schemeless and empty targets.
    try std.testing.expectError(error.InvalidConfigUrl, validateMirrorTargetUrlChecked("mirror.example/path"));
    try std.testing.expectError(error.InvalidConfigUrl, validateMirrorTargetUrlChecked("//mirror.example/path"));
    try std.testing.expectError(error.InvalidConfigUrl, validateMirrorTargetUrlChecked(""));
    // A scheme with no host cannot be connected to.
    try std.testing.expectError(error.InvalidConfigUrl, validateMirrorTargetUrlChecked("http://"));
}

test "geo blocking requires an explicit trusted country-header source" {
    try validateGeoTrustConfig(0, false, 0);
    try std.testing.expectError(error.InvalidGeoTrustConfig, validateGeoTrustConfig(1, false, 1));
    try std.testing.expectError(error.InvalidGeoTrustConfig, validateGeoTrustConfig(1, true, 0));
    try validateGeoTrustConfig(1, true, 1);
}

test "policy configuration validation rejects silently skipped rules" {
    try validatePolicyConfig("", "", "");
    try validatePolicyConfig(
        "POST|^/deploy$|admin|true|8-18|^managed-;GET|^/status$||false||",
        "alice:admin,deploy;bob:read",
        "POST|^/deploy$;DELETE|^/tokens/[a-z]+$",
    );

    try std.testing.expectError(error.InvalidPolicyRule, validatePolicyConfig("role:admin=allow:*", "", ""));
    try std.testing.expectError(error.InvalidPolicyRule, validatePolicyConfig("POST|[|admin|false||", "", ""));
    try std.testing.expectError(error.InvalidPolicyRule, validatePolicyConfig("POST|^/deploy$|admin|sometimes||", "", ""));
    try std.testing.expectError(error.InvalidPolicyHours, validatePolicyConfig("POST|^/deploy$|admin|false|25-26|", "", ""));
    try std.testing.expectError(error.InvalidPolicyScopeMapping, validatePolicyConfig("", "alice=admin", ""));
    try std.testing.expectError(error.InvalidPolicyScopeMapping, validatePolicyConfig("", "alice:admin,", ""));
    try std.testing.expectError(error.InvalidApprovalRoute, validatePolicyConfig("", "", "POST:/deploy=required"));
    try std.testing.expectError(error.InvalidApprovalRoute, validatePolicyConfig("", "", "POST|["));
}

test "validate OTEL sample rate rejects values above 100" {
    try validateOtelSampleRate(0);
    try validateOtelSampleRate(50);
    try validateOtelSampleRate(100);
    try std.testing.expectError(error.InvalidConfigValue, validateOtelSampleRate(101));
    try std.testing.expectError(error.InvalidConfigValue, validateOtelSampleRate(200));
}

test "validate Brotli quality rejects values above 11" {
    try validateBrotliQuality(0);
    try validateBrotliQuality(6);
    try validateBrotliQuality(11);
    try std.testing.expectError(error.InvalidConfigValue, validateBrotliQuality(12));
}

test "validate upstream retry attempts rejects zero" {
    try validateUpstreamRetryAttempts(1);
    try validateUpstreamRetryAttempts(3);
    try std.testing.expectError(error.InvalidConfigValue, validateUpstreamRetryAttempts(0));
}

test "validate buffered upstream response limit rejects zero" {
    try validateBufferedUpstreamResponseLimit(256 * 1024);
    try validateBufferedUpstreamResponseLimit(1024 * 1024);
    try std.testing.expectError(error.InvalidConfigValue, validateBufferedUpstreamResponseLimit(0));
}

test "validate proxy stream buffer size rejects zero and oversized buffers" {
    try validateProxyStreamBufferSize(1);
    try validateProxyStreamBufferSize(16 * 1024);
    try validateProxyStreamBufferSize(1024 * 1024);
    try std.testing.expectError(error.InvalidConfigValue, validateProxyStreamBufferSize(0));
    try std.testing.expectError(error.InvalidConfigValue, validateProxyStreamBufferSize(1024 * 1024 + 1));
}

test "proxy buffer hard limit covers effective streaming relay allocation" {
    const limits = http.proxy_buffer_account.Limits{
        .per_stream_low_watermark = 1024,
        .per_stream_high_watermark = 2048,
        .per_stream_hard_limit = 4096,
        .per_origin_hard_limit = 0,
        .global_hard_limit = 0,
    };
    try std.testing.expectError(error.InvalidConfigValue, validateProxyBufferLimitsCoverRelayAllocations(limits, 16 * 1024));
}

test "proxy buffer limits validate low high hard ordering" {
    try (http.proxy_buffer_account.Limits{
        .per_stream_low_watermark = 256 * 1024,
        .per_stream_high_watermark = 768 * 1024,
        .per_stream_hard_limit = 1024 * 1024,
        .per_origin_hard_limit = 0,
        .global_hard_limit = 0,
    }).validate();

    try std.testing.expectError(error.InvalidBufferLimits, (http.proxy_buffer_account.Limits{
        .per_stream_low_watermark = 768 * 1024,
        .per_stream_high_watermark = 256 * 1024,
        .per_stream_hard_limit = 1024 * 1024,
        .per_origin_hard_limit = 0,
        .global_hard_limit = 0,
    }).validate());

    try std.testing.expectError(error.InvalidBufferLimits, (http.proxy_buffer_account.Limits{
        .per_stream_low_watermark = 256 * 1024,
        .per_stream_high_watermark = 768 * 1024,
        .per_stream_hard_limit = 1024 * 1024,
        .per_origin_hard_limit = 512 * 1024,
        .global_hard_limit = 0,
    }).validate());
}

test "per-stream hard limit must cover a full window plus its relay buffer" {
    const relay_bytes = 16 * 1024;
    // A stream can own its queue and the relay buffer at the same time, so a
    // hard limit that only covers the window is not enough: a compliant origin
    // filling the window it was advertised would push the stream over its own
    // limit and have its response truncated.
    try std.testing.expectError(error.InvalidConfigValue, validateProxyBufferLimitsCoverRelayAllocations(.{
        .per_stream_low_watermark = 32 * 1024,
        .per_stream_high_watermark = 64 * 1024,
        .per_stream_hard_limit = 64 * 1024, // high == hard: no room for the relay buffer
        .per_origin_hard_limit = 0,
        .global_hard_limit = 0,
    }, 4096));

    // Exactly enough room is enough.
    try validateProxyBufferLimitsCoverRelayAllocations(.{
        .per_stream_low_watermark = 32 * 1024,
        .per_stream_high_watermark = 64 * 1024,
        .per_stream_hard_limit = 64 * 1024 + relay_bytes,
        .per_origin_hard_limit = 0,
        .global_hard_limit = 0,
    }, 4096);

    // The shipped defaults satisfy it, so this tightening costs a default
    // deployment nothing.
    try validateProxyBufferLimitsCoverRelayAllocations(
        http.proxy_buffer_account.Limits.defaults(),
        16 * 1024,
    );
}

test "default proxy buffer limits produce the advertised HTTP/2 stream window" {
    const allocator = std.testing.allocator;
    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);

    // The window an h2 connection advertises is the configured high watermark,
    // not the protocol-independent default.
    try std.testing.expectEqual(
        @as(u31, 768 * 1024),
        http.proxy_buffer_account.streamReceiveWindow(cfg.proxy_buffer_limits),
    );
}

test "TLS buffer limits default from TLS core" {
    const allocator = std.testing.allocator;
    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);

    try std.testing.expectEqualDeep(encrypted_stream.BufferLimits.defaults(), cfg.tls_buffer_limits);
    cfg.tls_buffer_limits.inbound_plaintext.low = cfg.tls_buffer_limits.inbound_plaintext.high;
    try std.testing.expectError(error.InvalidBufferLimits, cfg.tls_buffer_limits.validate());
}

test "per-server client-auth policy inherits listener settings, honours overrides, and keeps routing order (#763)" {
    const allocator = std.testing.allocator;
    var cfg = try loadFromEnv(allocator);
    defer cfg.deinit(allocator);
    // Borrow literals for the listener-wide settings; restore before deinit.
    const owned_ca = cfg.tls_client_ca_path;
    defer cfg.tls_client_ca_path = owned_ca;
    cfg.tls_client_verify = true;
    cfg.tls_client_verify_optional = false;
    cfg.tls_client_ca_path = "/ca/listener.pem";
    cfg.tls_client_verify_depth = 3;

    var api_names = [_][]const u8{"api.example.test"};
    var admin_names = [_][]const u8{ "admin.example.test", "*.admin.example.test" };
    var open_names = [_][]const u8{"open.example.test"};
    var blank = [_]EdgeConfig.ServerBlock{
        .{ .server_names = &api_names, .doc_root = "", .try_files = "", .location_blocks = &.{}, .tls_cert_path = "", .tls_key_path = "", .upstream_base_url = "", .proxy_pass_chat = "", .proxy_pass_commands_prefix = "" },
        .{ .server_names = &admin_names, .doc_root = "", .try_files = "", .location_blocks = &.{}, .tls_cert_path = "", .tls_key_path = "", .upstream_base_url = "", .proxy_pass_chat = "", .proxy_pass_commands_prefix = "", .tls_client_ca_path = "/ca/admin.pem", .tls_client_verify_optional = true, .tls_client_verify_depth = 2 },
        .{ .server_names = &open_names, .doc_root = "", .try_files = "", .location_blocks = &.{}, .tls_cert_path = "", .tls_key_path = "", .upstream_base_url = "", .proxy_pass_chat = "", .proxy_pass_commands_prefix = "", .tls_client_verify = false },
        .{ .server_names = &.{}, .doc_root = "", .try_files = "", .location_blocks = &.{}, .tls_cert_path = "", .tls_key_path = "", .upstream_base_url = "", .proxy_pass_chat = "", .proxy_pass_commands_prefix = "", .tls_client_ca_path = "/ca/default.pem" },
    };
    const owned_blocks = cfg.server_blocks;
    defer cfg.server_blocks = owned_blocks;
    cfg.server_blocks = &blank;

    const policies = try cfg.clientAuthPolicies(allocator);
    defer allocator.free(policies.specs);
    // One spec per block, in configuration order (the order routing walks).
    try std.testing.expectEqual(@as(usize, 4), policies.specs.len);
    // api: no directives -> listener settings.
    try std.testing.expectEqual(tls_core.client_trust.Mode.required, policies.specs[0].mode);
    try std.testing.expectEqualStrings("/ca/listener.pem", policies.specs[0].ca_path);
    // admin: own CA, optional, depth 2.
    try std.testing.expectEqual(tls_core.client_trust.Mode.optional, policies.specs[1].mode);
    try std.testing.expectEqualStrings("/ca/admin.pem", policies.specs[1].ca_path);
    try std.testing.expectEqual(@as(usize, 2), policies.specs[1].max_path_length);
    try std.testing.expectEqual(@as(usize, 2), policies.specs[1].names.len);
    // open: explicitly disabled.
    try std.testing.expectEqual(tls_core.client_trust.Mode.disabled, policies.specs[2].mode);
    // The nameless block is a catch-all spec at its own position...
    try std.testing.expectEqual(@as(usize, 0), policies.specs[3].names.len);
    try std.testing.expectEqualStrings("/ca/default.pem", policies.specs[3].ca_path);
    // ...and names matching no block get the listener-wide settings.
    try std.testing.expectEqual(tls_core.client_trust.Mode.required, policies.fallback.mode);
    try std.testing.expectEqualStrings("/ca/listener.pem", policies.fallback.ca_path);
    try std.testing.expect(policies.fallback.names.len == 0);
    try std.testing.expect(cfg.anyClientAuth());

    // A server block alone can turn mTLS on while the listener leaves it off.
    cfg.tls_client_verify = false;
    cfg.server_blocks = blank[1..2];
    blank[1].tls_client_verify = true;
    try std.testing.expect(cfg.anyClientAuth());
    blank[1].tls_client_verify = null;
    try std.testing.expect(!cfg.anyClientAuth());
}

test "server block client-auth records parse onto the matching block and reject malformed input (#763)" {
    const allocator = std.testing.allocator;
    var blocks = [_]EdgeConfig.ServerBlock{
        .{ .server_names = &.{}, .doc_root = "", .try_files = "", .location_blocks = &.{}, .tls_cert_path = "", .tls_key_path = "", .upstream_base_url = "", .proxy_pass_chat = "", .proxy_pass_commands_prefix = "" },
        .{ .server_names = &.{}, .doc_root = "", .try_files = "", .location_blocks = &.{}, .tls_cert_path = "", .tls_key_path = "", .upstream_base_url = "", .proxy_pass_chat = "", .proxy_pass_commands_prefix = "" },
    };
    defer if (blocks[1].tls_client_ca_path) |p| allocator.free(p);
    const raw = "on" ++ server_block_field_sep ++ "off" ++ server_block_field_sep ++ "/ca/b.pem" ++ server_block_field_sep ++ "4";
    const empty = "" ++ server_block_field_sep ++ "" ++ server_block_field_sep ++ "" ++ server_block_field_sep;
    try applyServerBlockClientAuth(allocator, &blocks, empty ++ server_block_record_sep ++ raw);
    try std.testing.expect(blocks[0].tls_client_verify == null and blocks[0].tls_client_ca_path == null);
    try std.testing.expectEqual(@as(?bool, true), blocks[1].tls_client_verify);
    try std.testing.expectEqual(@as(?bool, false), blocks[1].tls_client_verify_optional);
    try std.testing.expectEqualStrings("/ca/b.pem", blocks[1].tls_client_ca_path.?);
    try std.testing.expectEqual(@as(?u32, 4), blocks[1].tls_client_verify_depth);

    try std.testing.expectError(error.InvalidServerBlockFormat, applyServerBlockClientAuth(allocator, &blocks, empty)); // too few records
    try std.testing.expectError(error.InvalidServerBlockFormat, applyServerBlockClientAuth(allocator, &blocks, "maybe" ++ server_block_field_sep ++ server_block_field_sep ++ server_block_field_sep ++ server_block_record_sep ++ empty));
}

/// Whether `raw_host` (a Host/:authority value with optional port, or a TLS
/// SNI name) matches any server-name pattern. This is the single server-name
/// matching contract: virtual-host routing and the per-SNI client-auth policy
/// table both call it, so the two can never disagree about which server block
/// a name belongs to (#763). An empty pattern list matches everything.
pub fn hostMatchesPatterns(patterns: []const []const u8, raw_host: ?[]const u8) bool {
    if (patterns.len == 0) return true;
    const host = stripHostPort(raw_host orelse return false);
    for (patterns) |pattern| {
        if (matchHostPattern(pattern, host)) return true;
    }
    return false;
}

pub fn stripHostPort(raw_host: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, raw_host, " \t\r\n");
    if (trimmed.len == 0) return trimmed;
    if (trimmed[0] == '[') {
        const end = std.mem.findScalar(u8, trimmed, ']') orelse return trimmed;
        return trimmed[1..end];
    }
    const colon = std.mem.findScalarLast(u8, trimmed, ':') orelse return trimmed;
    const head = trimmed[0..colon];
    if (std.mem.findScalar(u8, head, ':') != null) return trimmed;
    return head;
}

fn matchHostPattern(pattern_raw: []const u8, host: []const u8) bool {
    const pattern = std.mem.trim(u8, pattern_raw, " \t");
    if (pattern.len == 0) return false;
    if (pattern[0] == '~') {
        return http.rewrite.regexMatches(pattern[1..], host);
    }
    if (std.mem.startsWith(u8, pattern, "*.")) {
        const suffix = pattern[1..];
        return std.mem.endsWith(u8, host, suffix);
    }
    return std.ascii.eqlIgnoreCase(pattern, host);
}
