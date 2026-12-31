const http = @import("http.zig");
const edge_config = @import("edge_config.zig");
const build_options = @import("build_options");

pub fn listenerPolicyFromConfig(cfg: *const edge_config.EdgeConfig) http.negotiated_dispatch.ListenerProtocolPolicy {
    const challenge_policy = http.acme.groups.parseChallengePolicy(cfg.tls_acme_challenges) catch http.acme.groups.ChallengePolicy{};
    const test_hook_active = build_options.acme_tls_alpn_test_hook_enabled and cfg.tls_acme_test_tls_alpn_challenge.len > 0;
    return .{
        .http1_enabled = cfg.http1_enabled,
        .http2_enabled = cfg.http2_enabled,
        .allow_http1_without_alpn = cfg.tls_http1_no_alpn_fallback,
        // #939/#940: TLS-ALPN-01 is a native TCP TLS handshake (RFC 8737 S3),
        // never QUIC/H3 -- enabled only when ACME is on AND either the operator
        // configured `tls-alpn-01` or the test-only seeding hook is active.
        .acme_tls_alpn_enabled = cfg.tls_acme_enabled and (challenge_policy.tls_alpn01 or test_hook_active),
    };
}

test "listener policy follows acquired config lease across reload publication" {
    const std = @import("std");
    const gs = @import("gateway_state.zig");

    var cfg_a = std.mem.zeroInit(edge_config.EdgeConfig, .{
        .http1_enabled = true,
        .http2_enabled = false,
        .tls_http1_no_alpn_fallback = true,
    });
    var cfg_b = std.mem.zeroInit(edge_config.EdgeConfig, .{
        .http1_enabled = false,
        .http2_enabled = true,
        .tls_http1_no_alpn_fallback = false,
    });

    var store = try gs.ReloadableConfigStore.initBorrowed(std.testing.allocator, &cfg_a);
    defer store.deinit();

    var lease_a = store.acquire();
    defer lease_a.release();
    const policy_a = listenerPolicyFromConfig(lease_a.cfg);

    try store.retired.ensureUnusedCapacity(std.testing.allocator, 1);
    const version_b = try gs.ReloadableConfigStore.createBorrowedVersion(std.testing.allocator, &cfg_b);
    store.installPrepared(version_b);

    var lease_b = store.acquire();
    defer lease_b.release();
    const policy_b = listenerPolicyFromConfig(lease_b.cfg);

    try std.testing.expectEqual(http.negotiated_dispatch.NegotiatedProtocol.http1_1, try http.negotiated_dispatch.selectNegotiatedProtocol("http/1.1", policy_a));
    try std.testing.expectError(error.ProtocolDisabled, http.negotiated_dispatch.selectNegotiatedProtocol("h2", policy_a));
    try std.testing.expectEqual(http.negotiated_dispatch.NegotiatedProtocol.http2, try http.negotiated_dispatch.selectNegotiatedProtocol("h2", policy_b));
    try std.testing.expectError(error.ProtocolDisabled, http.negotiated_dispatch.selectNegotiatedProtocol("http/1.1", policy_b));
}
