const std = @import("std");

/// TLS/crypto build profile (#379, epic #327, cutover #634, retirement
/// #649). Both profiles are native-only builds: no OpenSSL configuration,
/// import, or linkage is reachable from any shipping `tardi` target —
/// `@cImport("openssl/...")` is never analyzed and `libssl`/`libcrypto`
/// are never linked for production compile steps. The two tags differ
/// only in native *product policy*, not implementation ownership:
/// `general` is the general-purpose native profile (multi-identity SNI,
/// generic credential loader) and the default; `appliance` additionally
/// applies the Bare Systems product policy (single Ed25519 identity,
/// required server name, fixed TLS 1.3 policy). There is no runtime
/// fallback between profiles, and no foreign-implementation backend is
/// selectable by any supported production build; the selection is
/// embedded in the binary and reported by `tardi version`. OpenSSL
/// remains available only as out-of-process interop/differential test
/// tooling (see the `test-crypto-openssl` step and `evp_oracle` below),
/// entirely outside this profile selection. See
/// docs/TLS_DEPENDENCY_POLICY.md.
const TlsProfile = enum { general, appliance };

/// Resolves the source revision embedded in benchmark/diagnostic metadata
/// (e.g. `crypto_bench`'s `_meta.tardigrade_commit`, #378's benchmark
/// contract). Runs `git rev-parse HEAD` at configure time and falls back to
/// `"unknown"` rather than failing the build when there is no `.git`
/// directory to inspect (a source archive, a shallow export, etc.) or `git`
/// itself is unavailable.
fn gitCommitSha(b: *std.Build) []const u8 {
    var code: u8 = undefined;
    const output = b.runAllowFail(&.{ "git", "rev-parse", "HEAD" }, &code, .ignore) catch return "unknown";
    const trimmed = std.mem.trim(u8, output, " \t\r\n");
    if (trimmed.len == 0) return "unknown";
    return trimmed;
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const prefer_static_system_libs = b.option(bool, "prefer-static-system-libs", "Prefer static linking for system libraries") orelse false;
    const require_static_system_libs = b.option(bool, "require-static-system-libs", "Require static linking for system libraries") orelse false;
    const static_executable = b.option(bool, "static-executable", "Build the tardi executable as a static binary") orelse false;
    const app_version = b.option([]const u8, "version", "Version string embedded in the tardi binary") orelse "dev";
    const commit_sha = b.option([]const u8, "commit", "Source commit SHA embedded in benchmark/diagnostic metadata (default: `git rev-parse HEAD`, or \"unknown\")") orelse gitCommitSha(b);
    const go_bin = b.option([]const u8, "go-bin", "Go command used to build the PKI crypto/x509 oracle") orelse "go";
    // #944: selects a named subsystem/test out of the ~2000-case
    // `exe_unit_tests` population (the `src/main.zig` test tree) for
    // `test-exe-filtered`, without compiling a second test runner and
    // without running the whole population. Required for that step (see its
    // definition below): the step fails closed, rather than silently running
    // (or silently skipping) everything, when this is omitted.
    const exe_test_filter = b.option([]const u8, "exe-test-filter", "Select a named subsystem/test from exe_unit_tests for the test-exe-filtered step (required for that step; fails the build if it matches zero tests)");
    const quic_test_filter = b.option([]const u8, "quic-test-filter", "Filter tests run by the test-quic step");
    const quic_test_filters: []const []const u8 = if (quic_test_filter) |filter| &.{filter} else &.{};
    const crypto_test_filter = b.option([]const u8, "crypto-test-filter", "Filter tests run by the test-crypto-provider-fuzz step");
    const crypto_test_filters: []const []const u8 = if (crypto_test_filter) |filter| &.{filter} else &.{};
    // #494: unlike the crypto/QUIC provider-fuzz steps, this step's root
    // module (tls_core_mod) is the *entire* pure-Zig TLS suite -- also run
    // unfiltered by `test-tls`/`test` -- not a dedicated fuzz-only root
    // file, so an unfiltered default here would just re-run the whole
    // suite under a second name. `tls_core_mod` also already contains
    // unrelated pre-existing "fuzz: ..." tests (sni_provider.zig,
    // ticket_key_snapshot.zig, ticket_protection.zig's own combined
    // identity/resolve target), so a bare "fuzz: " prefix would silently
    // pull those in too. Every #494-A target below is therefore named
    // "fuzz: TLS resumption: ..." and this defaults to that exact
    // namespace, scoping the step to only those targets; pass an explicit
    // filter to select one target for a longer local run.
    const tls_resumption_test_filter = b.option([]const u8, "tls-resumption-test-filter", "Filter tests run by the test-tls-resumption-fuzz step (default: \"fuzz: TLS resumption:\", i.e. only the #494 session/PSK/ticket/resumption fuzz targets)") orelse "fuzz: TLS resumption:";
    const tls_resumption_test_filters: []const []const u8 = &.{tls_resumption_test_filter};
    // Shared TLS protocol-engine fuzz targets (#491, epic #323-K):
    // handshake message/extension codecs, policy negotiation, transcript/HRR
    // state, and TLS-owned reassembly. Keep this namespace separate from
    // #494's resumption targets so local coverage-guided runs can select the
    // protocol boundary without also driving PSK/ticket/cache state.
    const tls_protocol_test_filter = b.option([]const u8, "tls-protocol-test-filter", "Filter tests run by the test-tls-protocol-fuzz step (default: \"fuzz: TLS protocol:\", i.e. only #491 shared TLS handshake/negotiation/transcript/reassembly fuzz targets)") orelse "fuzz: TLS protocol:";
    const tls_protocol_test_filters: []const []const u8 = &.{tls_protocol_test_filter};
    // TLS record / protection / epoch / encrypted-stream fuzz targets (#493,
    // epic #325-K). Same shape as #491/#494 above: a dedicated namespace so
    // local coverage-guided runs can select this boundary without also
    // driving the shared protocol engine or resumption state.
    const tls_record_test_filter = b.option(
        []const u8,
        "tls-record-test-filter",
        "Filter tests run by the test-tls-record-fuzz step (default: \"fuzz: TLS record:\", i.e. only #493 record/protection/epoch/encrypted-stream fuzz targets)",
    ) orelse "fuzz: TLS record:";
    const tls_record_test_filters: []const []const u8 = &.{tls_record_test_filter};
    // PKI parser/validator fuzz targets (#492, epic #324-K): DER decoding,
    // PEM/chain loading, the X.509 semantic model, and path building and
    // RFC 5280 validation. Same shape as the TLS steps above: the targets
    // live next to the code in `pki_mod`, which `test-pki`/`test` already
    // runs unfiltered, so this step exists to give them one stable,
    // individually filterable name for long coverage-guided runs.
    const pki_test_filter = b.option([]const u8, "pki-test-filter", "Filter tests run by the test-pki-fuzz step (default: \"fuzz: PKI:\", i.e. only #492 DER/PEM/X.509/path-validation fuzz targets)") orelse "fuzz: PKI:";
    const pki_test_filters: []const []const u8 = &.{pki_test_filter};
    const tls_profile = b.option(
        TlsProfile,
        "tls-profile",
        "TLS/crypto product policy: 'general' (default) is the general-purpose native profile; 'appliance' is the Bare Systems policy profile — both are pure-Zig native and forbid all foreign TLS/crypto linkage in production builds (#379, #634, #649)",
    ) orelse .general;

    const build_options = b.addOptions();
    build_options.addOption([]const u8, "version", app_version);
    build_options.addOption([]const u8, "commit", commit_sha);
    build_options.addOption([]const u8, "tls_profile", @tagName(tls_profile));
    // Native ACME implementation slices land behind this option before the
    // release-gating phase (docs/ACME_AUTOMATIC_HTTPS.md §4.5). Off by default
    // and never set for release artifacts.
    const acme_experimental = b.option(
        bool,
        "acme-experimental",
        "Enable native ACME implementation slices (account bootstrap, #832) before they are supported; never for release builds",
    ) orelse false;
    build_options.addOption(bool, "acme_experimental", acme_experimental);
    // #863 review: the real-process H2 session test hook (`run()`'s
    // `h2_session_test_hook` wiring in `edge_gateway.zig`) is reachable by
    // any *local* process on a shipping binary that happens to have
    // `TARDIGRADE_TEST_H2_SESSION_HOOK=1` set or inherited, bypassing
    // ordinary route/auth dispatch. Compiling that wiring out entirely
    // unless this flag is set keeps it out of every default/release build;
    // it is never set for release artifacts.
    const h2_test_hook = b.option(
        bool,
        "h2-test-hook",
        "Compile the #863 real-process H2 session test hook into the gateway binary; test-only, never for release builds",
    ) orelse false;
    build_options.addOption(bool, "h2_test_hook_enabled", h2_test_hook);
    const acme_tls_alpn_test_hook = b.option(
        bool,
        "acme-tls-alpn-test-hook",
        "Compile the #939 TLS-ALPN-01 synthetic activation hook; test-only, never for release builds",
    ) orelse false;
    build_options.addOption(bool, "acme_tls_alpn_test_hook_enabled", acme_tls_alpn_test_hook);
    // #835: compile-time-gated injectable clock offset and bounded wake
    // interval for the independent local-CA A5 renewal acceptance harness
    // (`scripts/interop/run-acme-local-ca.sh a5`). Off by default and never
    // set for release builds or ordinary `-Dacme-experimental` artifacts.
    const acme_renewal_test_hook = b.option(
        bool,
        "acme-renewal-test-hook",
        "Compile the #835 ACME renewal test clock/wake hook; test-only, never for release builds",
    ) orelse false;
    build_options.addOption(bool, "acme_renewal_test_hook_enabled", acme_renewal_test_hook);
    const compat_mod = b.createModule(.{
        .root_source_file = b.path("src/zig_compat.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    // QUIC varint codec as a shared module: it is consumed by the quic package,
    // the http3 package, and (transitively) the exe, and a Zig source file may
    // belong to exactly one module across a compilation graph.
    const quic_varint_mod = b.createModule(.{
        .root_source_file = b.path("src/quic/varint.zig"),
        .target = target,
        .optimize = optimize,
    });
    const crypto_secrets_mod = b.createModule(.{
        .root_source_file = b.path("src/crypto/secrets.zig"),
        .target = target,
        .optimize = optimize,
    });
    // These two leaf modules are also used by the real-process ACME
    // integration harness below, so construct them before that harness's
    // module graph is declared.
    const crypto_mod = b.createModule(.{
        .root_source_file = b.path("src/crypto/root.zig"),
        .target = target,
        .optimize = optimize,
        // #944: rsa.zig's own tests read `TARDIGRADE_TEST_FAST` via
        // `std.c.getenv` to skip the large-RSA-keygen cases under
        // `zig build test-fast`.
        .link_libc = true,
    });
    crypto_mod.addImport("crypto_secrets", crypto_secrets_mod);
    const pki_mod = b.createModule(.{
        .root_source_file = b.path("src/pki/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    pki_mod.addImport("crypto", crypto_mod);
    const tls_core_mod = b.createModule(.{
        .root_source_file = b.path("src/tls/root.zig"),
        .target = target,
        .optimize = optimize,
        // appliance_credentials.zig's own unit tests exercise the file-reading
        // path (std.c.close) directly inside this module's test binary,
        // unlike identity_loader.zig's file helpers which were previously
        // only reached through exe_mod (already link_libc = true).
        .link_libc = true,
    });
    tls_core_mod.addImport("crypto_secrets", crypto_secrets_mod);
    tls_core_mod.addImport("zig_compat", compat_mod);

    // Shared leaf modules. A Zig source file belongs to exactly one module,
    // so anything consumed by both the exe tree and the quic/http3 packages
    // (varint, huffman tables, the protocol-neutral stream contract) is a
    // named module everywhere.
    const hpack_huffman_mod = b.createModule(.{
        .root_source_file = b.path("src/http/hpack_huffman.zig"),
        .target = target,
        .optimize = optimize,
    });
    const hpack_mod = b.createModule(.{
        .root_source_file = b.path("src/http/hpack.zig"),
        .target = target,
        .optimize = optimize,
    });
    hpack_mod.addImport("hpack_huffman", hpack_huffman_mod);
    const stream_transport_mod = b.createModule(.{
        .root_source_file = b.path("src/http/stream_transport.zig"),
        .target = target,
        .optimize = optimize,
    });
    const http_encrypted_stream_connection_mod = b.createModule(.{
        .root_source_file = b.path("src/http/encrypted_stream_connection.zig"),
        .target = target,
        .optimize = optimize,
    });
    http_encrypted_stream_connection_mod.addImport("tls_core", tls_core_mod);
    const http_request_mod = b.createModule(.{
        .root_source_file = b.path("src/http/request.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Native QUIC transport and HTTP/3 packages (#240): the production
    // HTTP/3 backend since #328. No system libraries.
    const quic_mod = b.createModule(.{
        .root_source_file = b.path("src/quic/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    quic_mod.addImport("quic_varint", quic_varint_mod);
    quic_mod.addImport("tls_core", tls_core_mod);
    quic_mod.addImport("crypto_secrets", crypto_secrets_mod);

    // Test-only twin of quic_mod (#490 sixth-pass review), same shape as
    // exe_test_mod above: used only for quic_tests below, so quic_mod
    // itself -- the module every production consumer (exe_mod, http3_mod's
    // siblings, allocation_regression_mod, ...) actually imports -- never
    // resolves test_quic_crypto at all.
    const quic_test_mod = b.createModule(.{
        .root_source_file = b.path("src/quic/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    quic_test_mod.addImport("quic_varint", quic_varint_mod);
    quic_test_mod.addImport("tls_core", tls_core_mod);
    quic_test_mod.addImport("crypto_secrets", crypto_secrets_mod);
    const http3_mod = b.createModule(.{
        .root_source_file = b.path("src/http3/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    http3_mod.addImport("hpack_huffman", hpack_huffman_mod);
    http3_mod.addImport("stream_transport", stream_transport_mod);
    http3_mod.addImport("quic_varint", quic_varint_mod);

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    exe_mod.addImport("build_options", build_options.createModule());
    exe_mod.addImport("zig_compat", compat_mod);
    exe_mod.addImport("quic_varint", quic_varint_mod);
    exe_mod.addImport("hpack_huffman", hpack_huffman_mod);
    exe_mod.addImport("stream_transport", stream_transport_mod);
    exe_mod.addImport("quic", quic_mod);
    exe_mod.addImport("http3", http3_mod);
    exe_mod.addImport("tls_core", tls_core_mod);

    // Test-only twin of exe_mod (#490 sixth-pass review): same root file and
    // dependencies, used *only* for exe_unit_tests below. Production code
    // reachable from `exe`/`run_cmd` is exe_mod itself, which never gets the
    // test_quic_crypto import wired in (added further down, once
    // test_quic_crypto_mod exists) -- so referencing it from production
    // code, under any local binding name or via an inline `@import`, is a
    // compile error, not something a source-text scanner has to catch.
    // Zig's per-module "a source file belongs to exactly one module" rule is
    // scoped to one compilation graph; exe_mod (the `exe`/`exe_unit_tests`
    // graph) and exe_test_mod (its own independent `zig test` invocation)
    // never appear in the same graph together, so both rooting at
    // src/main.zig is not the ambiguity that rule guards against.
    const exe_test_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    exe_test_mod.addImport("build_options", build_options.createModule());
    exe_test_mod.addImport("zig_compat", compat_mod);
    exe_test_mod.addImport("quic_varint", quic_varint_mod);
    exe_test_mod.addImport("hpack_huffman", hpack_huffman_mod);
    exe_test_mod.addImport("stream_transport", stream_transport_mod);
    exe_test_mod.addImport("quic", quic_mod);
    exe_test_mod.addImport("http3", http3_mod);
    exe_test_mod.addImport("tls_core", tls_core_mod);

    const exe = b.addExecutable(.{
        .name = "tardi",
        .root_module = exe_mod,
        .linkage = if (static_executable) .static else null,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| run_cmd.addArgs(args);
    const run_step = b.step("run", "Run the app");
    run_step.dependOn(&run_cmd.step);

    const exe_unit_tests = b.addTest(.{
        .root_module = exe_test_mod,
    });
    const run_exe_unit_tests = b.addRunArtifact(exe_unit_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_exe_unit_tests.step);

    // WebSocket reactor foundation (#826): the tunnel reactor and relay unit
    // tests, tagged (#818) in their names, as a fast named gate for CI.
    const websocket_reactor_tests = b.addTest(.{ .root_module = exe_test_mod, .filters = &.{"(#818)"} });
    const run_websocket_reactor_tests = b.addRunArtifact(websocket_reactor_tests);
    const websocket_reactor_step = b.step("test-websocket-reactor", "Run WebSocket tunnel reactor foundation tests (#826)");
    websocket_reactor_step.dependOn(&run_websocket_reactor_tests.step);

    const tls_core_tests = b.addTest(.{ .root_module = tls_core_mod });
    const run_tls_core_tests = b.addRunArtifact(tls_core_tests);
    const tls_step = b.step("test-tls", "Run pure-Zig TLS core unit tests");
    tls_step.dependOn(&run_tls_core_tests.step);
    test_step.dependOn(&run_tls_core_tests.step);

    // zig_compat.zig is imported as a module by many test targets above but
    // was never itself a test root, so its own `test` blocks (connect/timeout
    // bounding, host-name resolution, writevAllWith short-write handling,
    // the default-SIGPIPE subprocess regression) never ran under `zig build
    // test` or CI (#793).
    const compat_tests = b.addTest(.{ .root_module = compat_mod });
    const run_compat_tests = b.addRunArtifact(compat_tests);
    test_step.dependOn(&run_compat_tests.step);

    // Session/PSK/ticket/resumption fuzz targets (#494, epic #326-K),
    // following the shared contract in docs/CRYPTO_FUZZ_CONTRACT.md and
    // #376's test-crypto-provider-fuzz naming pattern. The targets
    // themselves are inline `test "fuzz: ..."` blocks next to the code
    // they exercise (new_session_ticket.zig, session.zig,
    // pre_shared_key.zig, ticket_protection.zig) and already replay their
    // deterministic seed corpus under plain `test-tls`/`test`; this step
    // exists to give them a stable, individually filterable/long-runnable
    // name, matching #376's `-Dcrypto-test-filter` shape.
    const tls_resumption_fuzz_tests = b.addTest(.{ .root_module = tls_core_mod, .filters = tls_resumption_test_filters });
    const run_tls_resumption_fuzz_tests = b.addRunArtifact(tls_resumption_fuzz_tests);
    const tls_resumption_fuzz_step = b.step("test-tls-resumption-fuzz", "Run TLS session/PSK/ticket/resumption fuzz targets (#494)");
    tls_resumption_fuzz_step.dependOn(&run_tls_resumption_fuzz_tests.step);

    const tls_protocol_fuzz_tests = b.addTest(.{ .root_module = tls_core_mod, .filters = tls_protocol_test_filters });
    const run_tls_protocol_fuzz_tests = b.addRunArtifact(tls_protocol_fuzz_tests);
    const tls_protocol_fuzz_step = b.step("test-tls-protocol-fuzz", "Run shared TLS protocol-engine fuzz targets (#491)");
    tls_protocol_fuzz_step.dependOn(&run_tls_protocol_fuzz_tests.step);

    // Record codec, protection, epoch/key lifecycle, and encrypted-stream
    // fuzz targets (#493, epic #325-K). Like #494/#491 above, these are
    // inline `test "fuzz: ..."` blocks next to the code they exercise
    // (record_codec.zig, record_protection.zig, record_epoch_bridge.zig,
    // encrypted_stream.zig) and already replay their deterministic seed
    // corpus under plain `test-tls`/`test`; this step gives them a stable,
    // individually filterable/long-runnable name.
    const tls_record_fuzz_tests = b.addTest(.{ .root_module = tls_core_mod, .filters = tls_record_test_filters });
    const run_tls_record_fuzz_tests = b.addRunArtifact(tls_record_fuzz_tests);
    const tls_record_fuzz_step = b.step("test-tls-record-fuzz", "Run TLS record/protection/epoch/encrypted-stream fuzz targets (#493)");
    tls_record_fuzz_step.dependOn(&run_tls_record_fuzz_tests.step);

    const allocation_regression_mod = b.createModule(.{
        .root_source_file = b.path("src/allocation_regression.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    allocation_regression_mod.addImport("build_options", build_options.createModule());
    allocation_regression_mod.addImport("zig_compat", compat_mod);
    allocation_regression_mod.addImport("quic_varint", quic_varint_mod);
    allocation_regression_mod.addImport("hpack_huffman", hpack_huffman_mod);
    allocation_regression_mod.addImport("stream_transport", stream_transport_mod);
    allocation_regression_mod.addImport("quic", quic_mod);
    allocation_regression_mod.addImport("http3", http3_mod);
    allocation_regression_mod.addImport("tls_core", tls_core_mod);

    const allocation_regression_tests = b.addTest(.{
        .root_module = allocation_regression_mod,
        .filters = &.{"allocation"},
    });
    const run_allocation_regression_tests = b.addRunArtifact(allocation_regression_tests);
    test_step.dependOn(&run_allocation_regression_tests.step);

    const allocation_regression_exe = b.addExecutable(.{
        .name = "allocation_regression",
        .root_module = allocation_regression_mod,
    });
    const run_allocation_regression = b.addRunArtifact(allocation_regression_exe);
    const allocation_regression_step = b.step("bench-allocations", "Report hot-path allocation budgets as JSON");
    allocation_regression_step.dependOn(&run_allocation_regression.step);

    const integration_options = b.addOptions();
    integration_options.addOption(
        []const u8,
        "tardigrade_bin_path",
        b.option([]const u8, "tardigrade-bin-path", "Path to the tardi executable used by integration tests") orelse b.getInstallPath(.bin, "tardi"),
    );
    integration_options.addOption([]const u8, "h3_interop_tool_path", b.getInstallPath(.bin, "h3_interop_tool"));

    integration_options.addOption(bool, "acme_experimental", acme_experimental);
    integration_options.addOption(bool, "h2_test_hook_enabled", h2_test_hook);
    integration_options.addOption(bool, "acme_tls_alpn_test_hook_enabled", acme_tls_alpn_test_hook);

    const acme_integration_support_mod = b.createModule(.{
        .root_source_file = b.path("src/acme_integration_support.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    acme_integration_support_mod.addImport("crypto", crypto_mod);
    acme_integration_support_mod.addImport("zig_compat", compat_mod);
    acme_integration_support_mod.addImport("tls_core", tls_core_mod);
    acme_integration_support_mod.addImport("pki", pki_mod);
    acme_integration_support_mod.addImport("build_options", build_options.createModule());

    const integration_mod = b.createModule(.{
        .root_source_file = b.path("tests/integration.zig"),
        .target = target,
        .optimize = optimize,
    });
    integration_mod.addImport("integration_options", integration_options.createModule());
    integration_mod.addImport("build_options", build_options.createModule());
    integration_mod.addImport("zig_compat", compat_mod);
    integration_mod.addImport("hpack_huffman", hpack_huffman_mod);
    integration_mod.addImport("hpack", hpack_mod);
    integration_mod.addImport("tls_core", tls_core_mod);
    integration_mod.addImport("acme_test_support", acme_integration_support_mod);

    const integration_tests = b.addTest(.{
        .root_module = integration_mod,
        .filters = if (b.option([]const u8, "integration-test-filter", "Filter tests run by test-integration")) |f| &.{f} else &.{},
    });
    const run_integration_tests = b.addRunArtifact(integration_tests);
    run_integration_tests.step.dependOn(b.getInstallStep());

    const integration_step = b.step("test-integration", "Run live-process integration tests");
    integration_step.dependOn(&run_integration_tests.step);

    // #830: a compact, WebSocket-only live-process gate. Keep this separate
    // from the broader integration suite so PR CI can expose the reactor
    // ownership, capacity, churn, and resource-settle evidence directly.
    const websocket_reactor_smoke_tests = b.addTest(.{
        .root_module = integration_mod,
        .filters = &.{"proxy_websocket reactor smoke (#830)"},
    });
    const run_websocket_reactor_smoke_tests = b.addRunArtifact(websocket_reactor_smoke_tests);
    run_websocket_reactor_smoke_tests.step.dependOn(b.getInstallStep());
    const websocket_reactor_smoke_step = b.step("test-integration-websocket-reactor-smoke", "Run #830 focused WebSocket reactor smoke");
    websocket_reactor_smoke_step.dependOn(&run_websocket_reactor_smoke_tests.step);

    const native_listener_integration_tests = b.addTest(.{
        .root_module = integration_mod,
        // #634: "native upstream https" covers the native upstream HTTPS/TLS
        // client (`UpstreamTlsConn`) regressions alongside the pre-existing
        // downstream "native TLS listener" cases (which also include the
        // default-identity SAN/SNI eligibility tests) -- one step for every
        // native-profile TLS-specific real-process integration case, so CI
        // exercises both without needing the full (slower) `test-integration`
        // suite.
        .filters = &.{ "native TLS listener", "native upstream https" },
    });
    const run_native_listener_integration_tests = b.addRunArtifact(native_listener_integration_tests);
    run_native_listener_integration_tests.step.dependOn(b.getInstallStep());
    const native_listener_integration_step = b.step("test-integration-native-tls", "Run native TLS listener and upstream HTTPS integration tests");
    native_listener_integration_step.dependOn(&run_native_listener_integration_tests.step);

    // #162: `tardi init <profile>` / `config init --profile` real
    // generated-config validation -- spawns the built binary and runs the
    // actual `tardi check` path against every profile's output, so this
    // stays runnable on its own without the full (slower) integration suite.
    const init_profile_integration_tests = b.addTest(.{
        .root_module = integration_mod,
        .filters = &.{"init "},
    });
    const run_init_profile_integration_tests = b.addRunArtifact(init_profile_integration_tests);
    run_init_profile_integration_tests.step.dependOn(b.getInstallStep());
    const init_profile_integration_step = b.step("test-integration-init", "Run tardi init <profile> real generated-config validation");
    init_profile_integration_step.dependOn(&run_init_profile_integration_tests.step);

    // #163: `tardi explain <field>` real-binary regression tests, most
    // importantly the secret-leak checks -- spawns the built binary against
    // a real child environment containing a sentinel secret, so this stays
    // runnable on its own without the full (slower) integration suite.
    const explain_integration_tests = b.addTest(.{
        .root_module = integration_mod,
        .filters = &.{"explain "},
    });
    const run_explain_integration_tests = b.addRunArtifact(explain_integration_tests);
    run_explain_integration_tests.step.dependOn(b.getInstallStep());
    const explain_integration_step = b.step("test-integration-explain", "Run tardi explain <field> real-binary regression tests");
    explain_integration_step.dependOn(&run_explain_integration_tests.step);

    // #945: the curated PR-smoke live-process subset -- startup/health,
    // proxy round-trip, request-policy/auth-denied origin side effect,
    // invalid-config/reload, auth-gated cache isolation, one native
    // H1/H2/TLS boundary case plus bounded H1/H3 cache-collapse acceptance --
    // instead of the full `test-integration` suite on ordinary PRs (see
    // ci.yml's `integration-test` job and docs/CI.md). Each named filter
    // below is a stable, existing `tests/integration.zig` test name, not a
    // new test. Unlike `test-integration-native-tls`'s combined multi-name
    // `.filters` above, each name here gets its own #944
    // `count_named_exe_test_matches.zig` zero-match probe: a single
    // multi-name probe would stay nonzero (and silently pass) as long as
    // just one of the names below still matched something, letting a
    // rename/removal of any other named case quietly drop out of smoke
    // coverage instead of failing the build.
    //
    // The #863 real-process H2 transport validation gate is deliberately
    // NOT in this list: it requires `-Dh2-test-hook` (see
    // `test-integration-h2-transport-smoke` below), and this shared list's
    // binary is never built with that flag.
    const integration_smoke_filters = &[_][]const u8{
        "bearclaw edge prefix routes health without auth and enforces auth on v1 paths",
        "jwt auth rejects malformed bearer and invalid signature without proxying",
        "invalid reload leaves the previous config active (#170)",
        "native TLS listener dispatches ALPN h2 through HTTP/2 frames",
        "forward_auth responses are never shared-cacheable over h1",
        "generic proxy response cache collapses concurrent misses to one origin fill (#934)",
        "h3interop.cache_fill_reset releases waiter and unrelated QUIC request progresses before owner (#934)",
        "h3interop.rfc9220.gateway",
        "documented experimental automatic-HTTPS config example validates only on general -Dacme-experimental builds (#837)",
    };
    const integration_smoke_step = b.step("test-integration-smoke", "Run the curated PR-smoke live-process integration subset (#945), including deterministic H1/H3 cache-collapse acceptance; fails closed if any named case matches nothing");
    for (integration_smoke_filters) |filter_name| {
        const probe = b.addTest(.{
            .root_module = integration_mod,
            .filters = &.{filter_name},
            .test_runner = .{
                .path = b.path("scripts/count_named_exe_test_matches.zig"),
                .mode = .simple,
            },
        });
        integration_smoke_step.dependOn(&b.addRunArtifact(probe).step);
    }
    const integration_smoke_tests = b.addTest(.{
        .root_module = integration_mod,
        .filters = integration_smoke_filters,
    });
    const run_integration_smoke_tests = b.addRunArtifact(integration_smoke_tests);
    run_integration_smoke_tests.step.dependOn(b.getInstallStep());
    integration_smoke_step.dependOn(&run_integration_smoke_tests.step);

    // #863 review: the real-process H2 transport validation gate attaches
    // through the test-only `h2_session_test_hook` wiring in
    // `edge_gateway.zig`'s `run()`, which only exists in the built `tardi`
    // binary when `-Dh2-test-hook` is passed (kept out of every
    // default/release build otherwise). A dedicated step -- rather than
    // folding this case into `integration_smoke_filters` above -- lets the
    // build fail closed exactly like `test-integration-acme-smoke` does when
    // its own required flag is missing, instead of the target case quietly
    // skipping itself and reporting a false-green zero-coverage pass.
    const integration_h2_transport_smoke_filters = &[_][]const u8{
        "interop.h2.live-process transport validation: long-lived sessions, REST load, fault injection, and resource settle (#863)",
    };
    const integration_h2_transport_smoke_step = b.step("test-integration-h2-transport-smoke", "Run the #863 real-process H2 transport validation gate; requires -Dh2-test-hook and fails closed without it or if the filter matches nothing");
    if (!h2_test_hook) {
        const missing_h2_test_hook = b.addFail("test-integration-h2-transport-smoke requires -Dh2-test-hook; its target case skips itself (reporting success) without it, which would otherwise silently provide zero coverage");
        integration_h2_transport_smoke_step.dependOn(&missing_h2_test_hook.step);
    } else {
        for (integration_h2_transport_smoke_filters) |filter_name| {
            const probe = b.addTest(.{
                .root_module = integration_mod,
                .filters = &.{filter_name},
                .test_runner = .{
                    .path = b.path("scripts/count_named_exe_test_matches.zig"),
                    .mode = .simple,
                },
            });
            integration_h2_transport_smoke_step.dependOn(&b.addRunArtifact(probe).step);
        }
        const integration_h2_transport_smoke_tests = b.addTest(.{
            .root_module = integration_mod,
            .filters = integration_h2_transport_smoke_filters,
        });
        const run_integration_h2_transport_smoke_tests = b.addRunArtifact(integration_h2_transport_smoke_tests);
        run_integration_h2_transport_smoke_tests.step.dependOn(b.getInstallStep());
        integration_h2_transport_smoke_step.dependOn(&run_integration_h2_transport_smoke_tests.step);
    }

    // #945: the focused ACME-experimental smoke case for ordinary PRs --
    // the real HTTP-01 issuance -> CA-verified native TLS listener
    // acceptance test -- instead of the full `test-integration
    // -Dacme-experimental` suite (see ci.yml's `acme-experimental-integration`
    // job). Pair with `test-acme -Dacme-experimental` for the unit side.
    const integration_acme_smoke_filters = &[_][]const u8{
        "automatic HTTPS (#884): a live HTTP-01 issuance activates a CA-verified TLS listener",
        "native TLS listener negotiates RFC 8737 TLS-ALPN-01 for a seeded challenge and closes without HTTP dispatch (#939)",
        "documented experimental automatic-HTTPS config example validates only on general -Dacme-experimental builds (#837)",
    };
    const integration_acme_smoke_step = b.step("test-integration-acme-smoke", "Run the focused ACME-experimental PR-smoke case (#945): a live HTTP-01 issuance activating a CA-verified native TLS listener; requires -Dacme-experimental and fails closed without it or if the filter matches nothing");
    if (!acme_experimental or !acme_tls_alpn_test_hook) {
        // The target case checks `integration_options.acme_experimental` at
        // runtime and calls `return error.SkipZigTest` when it's unset, so
        // the #944 compiled-test-inventory zero-match guard below cannot see
        // this case: the filter still matches a real named test, which still
        // compiles and "passes" by skipping -- exactly the "skipped/success"
        // false-green #945 forbids for a curated smoke selection. Check the
        // flag directly instead of relying on the runtime skip to surface.
        const missing_acme_experimental = b.addFail("test-integration-acme-smoke requires -Dacme-experimental -Dacme-tls-alpn-test-hook; its target cases otherwise skip or cannot activate the test-only TLS-ALPN challenge");
        integration_acme_smoke_step.dependOn(&missing_acme_experimental.step);
    } else {
        // Guard every curated case independently.  An aggregate probe could
        // still pass when one of the filters was renamed or removed.
        for (integration_acme_smoke_filters) |filter_name| {
            const probe = b.addTest(.{
                .root_module = integration_mod,
                .filters = &.{filter_name},
                .test_runner = .{
                    .path = b.path("scripts/count_named_exe_test_matches.zig"),
                    .mode = .simple,
                },
            });
            integration_acme_smoke_step.dependOn(&b.addRunArtifact(probe).step);
        }
        const integration_acme_smoke_tests = b.addTest(.{
            .root_module = integration_mod,
            .filters = integration_acme_smoke_filters,
        });
        const run_integration_acme_smoke_tests = b.addRunArtifact(integration_acme_smoke_tests);
        run_integration_acme_smoke_tests.step.dependOn(b.getInstallStep());
        integration_acme_smoke_step.dependOn(&run_integration_acme_smoke_tests.step);
    }

    // Resumption/0-RTT external interop, restart, and soak suite (#369, and
    // #522's `h3interop.*` QUIC/H3 cases -- `h3interop.` contains the
    // `interop.` filter substring, so they run under this same step): the
    // same live-process harness filtered to the stable `interop.`/
    // `restart.`/`rotation.`/`soak.` case-ID prefixes (`rotation.` added by
    // #519 for the persistent ticket-key rotation/reload-atomicity/
    // certificate-binding composed proofs, which need the same real-process/
    // real-SIGHUP coverage on platforms where the full `test-integration`
    // suite is skipped -- see ci.yml). Kept as its own step (not folded into
    // `test-integration-native-tls`) so CI can budget it separately -- it
    // shells out to a real `openssl`/`gtlsclient` subprocess per case and
    // spawns/kills/SIGHUPs real Tardigrade processes for restart/rotation
    // coverage.
    const resumption_interop_tests = b.addTest(.{
        .root_module = integration_mod,
        .filters = &.{ "interop.", "restart.", "rotation.", "soak." },
    });
    const run_resumption_interop_tests = b.addRunArtifact(resumption_interop_tests);
    run_resumption_interop_tests.step.dependOn(b.getInstallStep());
    const resumption_interop_step = b.step("test-integration-resumption-interop", "Run #369 external OpenSSL interop, #522 QUIC/H3 interop, restart, #519 rotation, and soak cases");
    resumption_interop_step.dependOn(&run_resumption_interop_tests.step);

    // Failure-mode / chaos harness (#169): the same live-process harness filtered
    // to the `failure:`-prefixed tests so operators can exercise broken origins
    // and clients in isolation.
    const failure_mode_mod = b.createModule(.{
        .root_source_file = b.path("tests/integration.zig"),
        .target = target,
        .optimize = optimize,
    });
    failure_mode_mod.addImport("integration_options", integration_options.createModule());
    failure_mode_mod.addImport("build_options", build_options.createModule());
    failure_mode_mod.addImport("zig_compat", compat_mod);
    failure_mode_mod.addImport("hpack_huffman", hpack_huffman_mod);
    failure_mode_mod.addImport("hpack", hpack_mod);
    failure_mode_mod.addImport("tls_core", tls_core_mod);

    const failure_mode_tests = b.addTest(.{
        .root_module = failure_mode_mod,
        .filters = &.{"failure:"},
    });
    const run_failure_mode_tests = b.addRunArtifact(failure_mode_tests);
    run_failure_mode_tests.step.dependOn(b.getInstallStep());

    const failure_mode_step = b.step("test-failure", "Run failure-mode / chaos tests against broken origins and clients");
    failure_mode_step.dependOn(&run_failure_mode_tests.step);

    const security_corpus_mod = b.createModule(.{
        .root_source_file = b.path("tests/security/request_parser_corpus.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    security_corpus_mod.addImport("zig_compat", compat_mod);
    security_corpus_mod.addImport("request_mod", b.createModule(.{
        .root_source_file = b.path("src/http/request.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    }));

    const security_corpus_tests = b.addTest(.{
        .root_module = security_corpus_mod,
    });
    const run_security_corpus_tests = b.addRunArtifact(security_corpus_tests);
    const security_corpus_step = b.step("test-security-corpus", "Run request parser corpus regression tests");
    security_corpus_step.dependOn(&run_security_corpus_tests.step);

    // varint.zig lives in its own module, so its tests need their own run.
    const quic_varint_tests = b.addTest(.{ .root_module = quic_varint_mod, .filters = quic_test_filters });
    const run_quic_varint_tests = b.addRunArtifact(quic_varint_tests);
    const quic_tests = b.addTest(.{ .root_module = quic_test_mod, .filters = quic_test_filters });
    const run_quic_tests = b.addRunArtifact(quic_tests);
    const quic_step = b.step("test-quic", "Run pure-Zig QUIC/HTTP-3 unit tests");
    quic_step.dependOn(&run_quic_tests.step);
    quic_step.dependOn(&run_quic_varint_tests.step);
    // Also exercise them under the default `zig build test`.
    test_step.dependOn(&run_quic_tests.step);
    test_step.dependOn(&run_quic_varint_tests.step);

    // Pure-Zig cryptographic-provider package (#370, epic #327): the stable
    // provider boundary plus its first backend. Standalone test target and part
    // of the default `zig build test`. No system libraries.
    quic_mod.addImport("crypto", crypto_mod);
    quic_test_mod.addImport("crypto", crypto_mod);
    tls_core_mod.addImport("crypto", crypto_mod);
    exe_mod.addImport("crypto", crypto_mod);
    exe_test_mod.addImport("crypto", crypto_mod);
    // allocation_regression imports the same gateway state as the production
    // root. Keep its module graph complete when gateway state uses the crypto
    // package for credential zeroization.
    allocation_regression_mod.addImport("crypto", crypto_mod);

    // Test-only QUIC/H3 crypto provider composition (#490): owns concrete
    // `pure_zig.Provider` construction so `src/quic/` and the native HTTP/3
    // composition root never do. Wired only into explicit test/tool roots --
    // quic_test_mod and exe_test_mod (used solely by quic_tests/
    // exe_unit_tests below), the QUIC/H3 smoke/e2e/UDP test modules further
    // down, the test-only Runtime clone those UDP tests build against, and
    // the opt-in H3 interop tool -- never into quic_mod, exe_mod, or any
    // other module that feeds the shipped `tardi` build. Renaming the local
    // binding, using an inline `@import`, or any other indirection cannot
    // resolve a module this import isn't wired into: the compiler itself
    // enforces the boundary, not a source-text scanner trying to
    // approximate it (#490 sixth-pass review: a prior version of this
    // comment relied on `scripts/audit_crypto_boundary.zig` pattern-matching
    // for this, which a renamed binding or an inline `@import` bypassed, and
    // which couldn't see that Zig declarations are order-independent -- a
    // public production declaration can call a private helper physically
    // written after a "test boundary" marker, so no text-position heuristic
    // can make that region truly unreachable).
    const test_quic_crypto_mod = b.createModule(.{
        .root_source_file = b.path("tests/support/quic_crypto.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_quic_crypto_mod.addImport("crypto", crypto_mod);
    quic_test_mod.addImport("test_quic_crypto", test_quic_crypto_mod);
    exe_test_mod.addImport("test_quic_crypto", test_quic_crypto_mod);

    const crypto_tests = b.addTest(.{ .root_module = crypto_mod });
    const run_crypto_tests = b.addRunArtifact(crypto_tests);
    const crypto_secret_tests = b.addTest(.{ .root_module = crypto_secrets_mod });
    const run_crypto_secret_tests = b.addRunArtifact(crypto_secret_tests);
    const crypto_step = b.step("test-crypto", "Run pure-Zig cryptographic-provider unit tests");
    crypto_step.dependOn(&run_crypto_tests.step);
    crypto_step.dependOn(&run_crypto_secret_tests.step);
    test_step.dependOn(&run_crypto_tests.step);
    test_step.dependOn(&run_crypto_secret_tests.step);

    // Deterministic, dependency-free crypto-boundary audit (#490): a checked-in
    // Zig program rather than a shell script shelling out to an ambient `rg`,
    // so every CI runner and platform enforces it identically with nothing
    // extra to install. This is a source-audit build tool that inspects the
    // repository and must run on the machine doing the build, so it (and its
    // `zig_compat` dependency) are built for the build host, not the
    // user-selected `-Dtarget` — a cross build (e.g. `-Dtarget=aarch64-linux`
    // on an x86 host) would otherwise produce a foreign executable that
    // `addRunArtifact` cannot execute.
    const host_compat_mod = b.createModule(.{
        .root_source_file = b.path("src/zig_compat.zig"),
        .target = b.graph.host,
        .optimize = optimize,
        .link_libc = true,
    });
    const crypto_boundary_audit_mod = b.createModule(.{
        .root_source_file = b.path("scripts/audit_crypto_boundary.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    crypto_boundary_audit_mod.addImport("zig_compat", host_compat_mod);
    const crypto_boundary_audit_exe = b.addExecutable(.{
        .name = "audit_crypto_boundary",
        .root_module = crypto_boundary_audit_mod,
    });
    const crypto_boundary_audit_tests = b.addTest(.{ .root_module = crypto_boundary_audit_mod });
    const run_crypto_boundary_audit_tests = b.addRunArtifact(crypto_boundary_audit_tests);
    const crypto_boundary_audit = b.addRunArtifact(crypto_boundary_audit_exe);
    crypto_boundary_audit.addArg(".");
    crypto_boundary_audit.setCwd(b.path("."));
    const crypto_boundary_step = b.step("audit-crypto-boundary", "Audit direct keyed crypto usage outside provider-owned modules");
    crypto_boundary_step.dependOn(&run_crypto_boundary_audit_tests.step);
    crypto_boundary_step.dependOn(&crypto_boundary_audit.step);
    crypto_step.dependOn(&run_crypto_boundary_audit_tests.step);
    crypto_step.dependOn(&crypto_boundary_audit.step);
    test_step.dependOn(&run_crypto_boundary_audit_tests.step);
    test_step.dependOn(&crypto_boundary_audit.step);

    // #944: compiled-test-inventory zero-match guard for the new
    // `-Dexe-test-filter`/`test-exe-filtered` step below. See that tool's
    // doc comment for why this queries the compiler's own post-filter test
    // inventory for the exact `exe_test_mod` compilation `test-exe-filtered`
    // runs, rather than approximating it by walking source text.
    const exe_test_filter_guard_mod = b.createModule(.{
        .root_source_file = b.path("scripts/count_named_exe_test_matches.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    const exe_test_filter_guard_tests = b.addTest(.{ .root_module = exe_test_filter_guard_mod });
    const run_exe_test_filter_guard_tests = b.addRunArtifact(exe_test_filter_guard_tests);
    test_step.dependOn(&run_exe_test_filter_guard_tests.step);

    // End-to-end regression for the guard above: spawns the real `zig`
    // compiler against fixture files to prove it rejects a filter that only
    // reaches a comptime-unselected branch, accepts one that reaches a real
    // named test, and that an ordinary failing selected test still fails on
    // its own. See tests/exe_test_filter_guard_integration.zig.
    const exe_test_filter_guard_integration_options = b.addOptions();
    exe_test_filter_guard_integration_options.addOption([]const u8, "zig_exe_path", b.graph.zig_exe);
    exe_test_filter_guard_integration_options.addOption(
        []const u8,
        "count_named_exe_test_matches_path",
        b.pathFromRoot("scripts/count_named_exe_test_matches.zig"),
    );
    const exe_test_filter_guard_integration_mod = b.createModule(.{
        .root_source_file = b.path("tests/exe_test_filter_guard_integration.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    });
    exe_test_filter_guard_integration_mod.addImport("zig_compat", host_compat_mod);
    exe_test_filter_guard_integration_mod.addImport(
        "exe_test_filter_guard_integration_options",
        exe_test_filter_guard_integration_options.createModule(),
    );
    const exe_test_filter_guard_integration_tests = b.addTest(.{ .root_module = exe_test_filter_guard_integration_mod });
    const run_exe_test_filter_guard_integration_tests = b.addRunArtifact(exe_test_filter_guard_integration_tests);
    test_step.dependOn(&run_exe_test_filter_guard_integration_tests.step);

    // Bounded session-resumption cache (#364/#365). Kept as a standalone
    // test target for focused cache/persistence coverage, while also exported
    // through `tls_core` for the shared native resumption runtime.
    const session_cache_mod = b.createModule(.{
        .root_source_file = b.path("src/tls/session_cache.zig"),
        .target = target,
        .optimize = optimize,
        // Pulls in `zig_compat.Mutex` (std.Io.Mutex-backed, not a spin lock)
        // for the cache's own thread safety, same as `http/buffer_pool.zig`.
        .link_libc = true,
    });
    session_cache_mod.addImport("crypto", crypto_mod);
    session_cache_mod.addImport("zig_compat", compat_mod);
    const session_cache_tests = b.addTest(.{ .root_module = session_cache_mod });
    const run_session_cache_tests = b.addRunArtifact(session_cache_tests);
    const session_cache_step = b.step("test-session-cache", "Run bounded session-resumption cache unit tests (#364)");
    session_cache_step.dependOn(&run_session_cache_tests.step);
    test_step.dependOn(&run_session_cache_tests.step);

    const session_cache_persistence_mod = b.createModule(.{
        .root_source_file = b.path("src/tls/session_cache_persistence.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    session_cache_persistence_mod.addImport("crypto", crypto_mod);
    session_cache_persistence_mod.addImport("zig_compat", compat_mod);
    const session_cache_persistence_tests = b.addTest(.{ .root_module = session_cache_persistence_mod });
    const run_session_cache_persistence_tests = b.addRunArtifact(session_cache_persistence_tests);
    session_cache_step.dependOn(&run_session_cache_persistence_tests.step);
    test_step.dependOn(&run_session_cache_persistence_tests.step);

    // Deterministic crypto vector harness (#373): provider-neutral test
    // vectors, TLS 1.3 key schedule values, QUIC packet-protection material,
    // and explicit negative coverage for deferred capabilities.
    const crypto_vector_mod = b.createModule(.{
        .root_source_file = b.path("tests/crypto_vectors.zig"),
        .target = target,
        .optimize = optimize,
    });
    crypto_vector_mod.addImport("crypto", crypto_mod);
    crypto_vector_mod.addImport("tls_core", tls_core_mod);
    crypto_vector_mod.addImport("quic", quic_mod);
    const crypto_vector_tests = b.addTest(.{ .root_module = crypto_vector_mod });
    const run_crypto_vector_tests = b.addRunArtifact(crypto_vector_tests);
    const crypto_vector_step = b.step("test-crypto-vectors", "Run deterministic TLS/QUIC cryptographic vector harness");
    crypto_vector_step.dependOn(&run_crypto_vector_tests.step);
    crypto_step.dependOn(&run_crypto_vector_tests.step);
    test_step.dependOn(&run_crypto_vector_tests.step);

    // Differential OpenSSL oracle checks (#377): spawn the system `openssl`
    // command and a test-only EVP child process out-of-process for
    // deterministic TLS/QUIC derivation and primitive stages. This is
    // interop/differential test tooling only (#649) — it links system
    // `libcrypto` into its own standalone `evp_oracle` executable and test
    // module, entirely outside the `tls_profile`-selected production
    // module graph (`exe`/`exe_unit_tests` never import or link against
    // it), so it builds unconditionally regardless of TLS profile.
    const evp_oracle_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    evp_oracle_mod.addCSourceFile(.{ .file = b.path("tests/evp_oracle.c"), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Wno-deprecated-declarations" } });
    const evp_oracle = b.addExecutable(.{
        .name = "evp_oracle",
        .root_module = evp_oracle_mod,
    });
    configureSystemLibrarySearchPaths(evp_oracle, prefer_static_system_libs);
    linkSystemLibrary(evp_oracle, "crypto", prefer_static_system_libs, require_static_system_libs);
    const evp_oracle_install = b.addInstallArtifact(evp_oracle, .{});
    const crypto_openssl_diff_options = b.addOptions();
    crypto_openssl_diff_options.addOption([]const u8, "evp_oracle_path", b.getInstallPath(.bin, "evp_oracle"));

    const crypto_openssl_diff_mod = b.createModule(.{
        .root_source_file = b.path("tests/crypto_openssl_diff.zig"),
        .target = target,
        .optimize = optimize,
    });
    crypto_openssl_diff_mod.addImport("crypto_openssl_diff_options", crypto_openssl_diff_options.createModule());
    crypto_openssl_diff_mod.addImport("crypto", crypto_mod);
    crypto_openssl_diff_mod.addImport("tls_core", tls_core_mod);
    crypto_openssl_diff_mod.addImport("quic", quic_mod);
    crypto_openssl_diff_mod.addImport("zig_compat", compat_mod);
    const crypto_openssl_diff_tests = b.addTest(.{ .root_module = crypto_openssl_diff_mod });
    const run_crypto_openssl_diff_tests = b.addRunArtifact(crypto_openssl_diff_tests);
    run_crypto_openssl_diff_tests.step.dependOn(&evp_oracle_install.step);
    const crypto_openssl_diff_step = b.step("test-crypto-openssl", "Run out-of-process OpenSSL differential crypto checks");
    crypto_openssl_diff_step.dependOn(&run_crypto_openssl_diff_tests.step);
    crypto_step.dependOn(&run_crypto_openssl_diff_tests.step);
    test_step.dependOn(&run_crypto_openssl_diff_tests.step);

    // Bounded checked-in Wycheproof-style corpus (#374): reduced offline
    // negative/edge vectors for provider-supported pure-Zig operations.
    const crypto_corpus_mod = b.createModule(.{
        .root_source_file = b.path("tests/crypto_corpus.zig"),
        .target = target,
        .optimize = optimize,
    });
    crypto_corpus_mod.addImport("crypto", crypto_mod);
    const crypto_corpus_tests = b.addTest(.{ .root_module = crypto_corpus_mod });
    const run_crypto_corpus_tests = b.addRunArtifact(crypto_corpus_tests);
    const crypto_corpus_step = b.step("test-crypto-corpus", "Run bounded checked-in crypto corpus");
    crypto_corpus_step.dependOn(&run_crypto_corpus_tests.step);
    crypto_step.dependOn(&run_crypto_corpus_tests.step);
    test_step.dependOn(&run_crypto_corpus_tests.step);

    // Standalone CryptoProvider fuzz targets (#376, epic #327-G): AEAD,
    // key exchange, signature verification, signing-key boundary, and
    // shared secret container properties, following the shared fuzz
    // contract in docs/CRYPTO_FUZZ_CONTRACT.md. Deterministic seed-corpus
    // replay runs by default; `-Doptimize=ReleaseFast --fuzz=<N>` drives
    // real coverage-guided exploration, matching docs/QUIC_H3_FUZZ_MATRIX.md.
    const crypto_provider_fuzz_mod = b.createModule(.{
        .root_source_file = b.path("tests/crypto_provider_fuzz.zig"),
        .target = target,
        .optimize = optimize,
    });
    crypto_provider_fuzz_mod.addImport("crypto", crypto_mod);
    const crypto_provider_fuzz_tests = b.addTest(.{ .root_module = crypto_provider_fuzz_mod, .filters = crypto_test_filters });
    const run_crypto_provider_fuzz_tests = b.addRunArtifact(crypto_provider_fuzz_tests);
    const crypto_provider_fuzz_step = b.step("test-crypto-provider-fuzz", "Run standalone CryptoProvider AEAD/KEX/verify/signing-key/secret-helper fuzz targets (#376)");
    crypto_provider_fuzz_step.dependOn(&run_crypto_provider_fuzz_tests.step);
    crypto_step.dependOn(&run_crypto_provider_fuzz_tests.step);
    test_step.dependOn(&run_crypto_provider_fuzz_tests.step);

    // CryptoProvider/record/ticket-protection benchmark suite (#378, epic
    // #327-I): reports latency, throughput, and allocation measurements for
    // the shared crypto seam as JSON. `test-crypto-bench` runs every
    // workload at a tiny iteration count purely as a correctness smoke check
    // (crash/API-drift detection, not a timing signal), so it is safe to
    // include in the default `zig build test`; `bench-crypto` runs the same
    // suites at full iteration counts and prints the report.
    const crypto_bench_mod = b.createModule(.{
        .root_source_file = b.path("src/crypto_bench/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    crypto_bench_mod.addImport("build_options", build_options.createModule());
    crypto_bench_mod.addImport("zig_compat", compat_mod);
    crypto_bench_mod.addImport("crypto", crypto_mod);
    crypto_bench_mod.addImport("tls_core", tls_core_mod);

    const crypto_bench_tests = b.addTest(.{ .root_module = crypto_bench_mod });
    const run_crypto_bench_tests = b.addRunArtifact(crypto_bench_tests);
    const crypto_bench_test_step = b.step("test-crypto-bench", "Run the CryptoProvider/record/ticket-protection benchmark suite as a correctness smoke check (#378)");
    crypto_bench_test_step.dependOn(&run_crypto_bench_tests.step);
    crypto_step.dependOn(&run_crypto_bench_tests.step);
    test_step.dependOn(&run_crypto_bench_tests.step);

    const crypto_bench_exe = b.addExecutable(.{
        .name = "crypto_bench",
        .root_module = crypto_bench_mod,
    });
    const run_crypto_bench = b.addRunArtifact(crypto_bench_exe);
    const crypto_bench_step = b.step("bench-crypto", "Report CryptoProvider/record/ticket-protection benchmark measurements as JSON (#378)");
    crypto_bench_step.dependOn(&run_crypto_bench.step);

    // A direct TLS-owned backend handshake through the record stack. This is a
    // standalone module because it uses socket-pair carriers and the concrete
    // pure-Zig crypto provider in addition to the reusable tls_core module.
    const record_mode_handshake_test_mod = b.createModule(.{
        .root_source_file = b.path("src/tls/tls13_backend_tests.zig"),
        .target = target,
        .optimize = optimize,
    });
    record_mode_handshake_test_mod.addImport("tls_core", tls_core_mod);
    record_mode_handshake_test_mod.addImport("crypto_secrets", crypto_secrets_mod);
    record_mode_handshake_test_mod.addImport("crypto", crypto_mod);
    record_mode_handshake_test_mod.addImport("http_encrypted_stream_connection", http_encrypted_stream_connection_mod);
    record_mode_handshake_test_mod.addImport("http_request", http_request_mod);
    const record_mode_handshake_tests = b.addTest(.{ .root_module = record_mode_handshake_test_mod });
    const run_record_mode_handshake_tests = b.addRunArtifact(record_mode_handshake_tests);
    tls_step.dependOn(&run_record_mode_handshake_tests.step);
    quic_step.dependOn(&run_record_mode_handshake_tests.step);
    test_step.dependOn(&run_record_mode_handshake_tests.step);

    // Dedicated test-only root for key_schedule_tests.zig (#490 review): a
    // standalone module, structurally separate from tls_core_mod (src/tls/
    // root.zig, the production TLS module every native TLS/QUIC/HTTP/exe
    // consumer depends on). key_schedule_tests.zig carries approved direct-
    // crypto fixtures (a std.crypto.auth.hmac.sha2.HmacSha256 cross-check,
    // raw CryptoProvider vtable construction) that scripts/
    // audit_crypto_boundary.zig deliberately never scans, on the invariant
    // that no production code path can resolve the file that carries them —
    // this module is wired only into test artifacts below, never into
    // quic_mod/exe_mod/the tardi executable, so that invariant is structural
    // (a Zig compiler property), not merely a convention.
    const key_schedule_test_root_mod = b.createModule(.{
        .root_source_file = b.path("src/tls/key_schedule_test_root.zig"),
        .target = target,
        .optimize = optimize,
    });
    key_schedule_test_root_mod.addImport("tls_core", tls_core_mod);
    key_schedule_test_root_mod.addImport("crypto", crypto_mod);
    const key_schedule_tests_artifact = b.addTest(.{ .root_module = key_schedule_test_root_mod });
    const run_key_schedule_tests = b.addRunArtifact(key_schedule_tests_artifact);
    tls_step.dependOn(&run_key_schedule_tests.step);
    crypto_step.dependOn(&run_key_schedule_tests.step);
    test_step.dependOn(&run_key_schedule_tests.step);

    const http3_tests = b.addTest(.{ .root_module = http3_mod, .filters = quic_test_filters });
    const run_http3_tests = b.addRunArtifact(http3_tests);
    quic_step.dependOn(&run_http3_tests.step);
    test_step.dependOn(&run_http3_tests.step);

    // Local pure-Zig QUIC/TLS/H3 connection-driver smoke harness (#314): the
    // stitching layer lives outside src/quic/ and src/http3/ so neither package
    // learns about the other; it consumes both as modules.
    const quic_h3_smoke_mod = b.createModule(.{
        .root_source_file = b.path("tests/quic_h3_smoke.zig"),
        .target = target,
        .optimize = optimize,
    });
    quic_h3_smoke_mod.addImport("quic", quic_mod);
    quic_h3_smoke_mod.addImport("http3", http3_mod);
    quic_h3_smoke_mod.addImport("stream_transport", stream_transport_mod);
    quic_h3_smoke_mod.addImport("test_quic_crypto", test_quic_crypto_mod);
    const quic_h3_smoke_tests = b.addTest(.{ .root_module = quic_h3_smoke_mod, .filters = quic_test_filters });
    const run_quic_h3_smoke_tests = b.addRunArtifact(quic_h3_smoke_tests);
    quic_step.dependOn(&run_quic_h3_smoke_tests.step);
    test_step.dependOn(&run_quic_h3_smoke_tests.step);

    // Deterministic native QUIC/H3 end-to-end harness (#247): the connection
    // driver and H3 glue over a simulated network with controlled loss,
    // reordering, duplication, and delay.
    const quic_h3_e2e_mod = b.createModule(.{
        .root_source_file = b.path("tests/quic_h3_e2e.zig"),
        .target = target,
        .optimize = optimize,
    });
    quic_h3_e2e_mod.addImport("quic", quic_mod);
    quic_h3_e2e_mod.addImport("http3", http3_mod);
    quic_h3_e2e_mod.addImport("stream_transport", stream_transport_mod);
    quic_h3_e2e_mod.addImport("test_quic_crypto", test_quic_crypto_mod);
    const quic_h3_e2e_tests = b.addTest(.{ .root_module = quic_h3_e2e_mod, .filters = quic_test_filters });
    const run_quic_h3_e2e_tests = b.addRunArtifact(quic_h3_e2e_tests);
    const quic_h3_driver_step = b.step("test-quic-h3-driver", "Run deterministic native QUIC/H3 driver scenarios");
    quic_h3_driver_step.dependOn(&run_quic_h3_e2e_tests.step);
    quic_step.dependOn(&run_quic_h3_e2e_tests.step);
    test_step.dependOn(&run_quic_h3_e2e_tests.step);

    // Real-UDP smoke test (#247 phase 4): the same native stack over actual
    // loopback sockets with poll(2)-driven timers and DCID routing.
    const quic_h3_udp_mod = b.createModule(.{
        .root_source_file = b.path("tests/quic_h3_udp_smoke.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    quic_h3_udp_mod.addImport("quic", quic_mod);
    quic_h3_udp_mod.addImport("http3", http3_mod);
    quic_h3_udp_mod.addImport("stream_transport", stream_transport_mod);
    quic_h3_udp_mod.addImport("tls_core", tls_core_mod);
    quic_h3_udp_mod.addImport("zig_compat", compat_mod);
    quic_h3_udp_mod.addImport("build_options", build_options.createModule());
    quic_h3_udp_mod.addImport("test_quic_crypto", test_quic_crypto_mod);
    const udp_http3_runtime_mod = b.createModule(.{
        .root_source_file = b.path("src/http/http3_runtime.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    udp_http3_runtime_mod.addImport("zig_compat", compat_mod);
    udp_http3_runtime_mod.addImport("stream_transport", stream_transport_mod);
    udp_http3_runtime_mod.addImport("quic", quic_mod);
    udp_http3_runtime_mod.addImport("http3", http3_mod);
    udp_http3_runtime_mod.addImport("tls_core", tls_core_mod);
    udp_http3_runtime_mod.addImport("crypto", crypto_mod);
    udp_http3_runtime_mod.addImport("build_options", build_options.createModule());
    udp_http3_runtime_mod.addImport("test_quic_crypto", test_quic_crypto_mod);
    quic_h3_udp_mod.addImport("http3_runtime", udp_http3_runtime_mod);
    const quic_h3_udp_tests = b.addTest(.{ .root_module = quic_h3_udp_mod, .filters = quic_test_filters });
    const run_quic_h3_udp_tests = b.addRunArtifact(quic_h3_udp_tests);
    quic_step.dependOn(&run_quic_h3_udp_tests.step);
    test_step.dependOn(&run_quic_h3_udp_tests.step);

    // Bounded production H3 soak (#247 Lane B): concurrent real-UDP clients
    // driving repeated connect/request/close cycles against the same
    // `http3_runtime.Runtime` production module, with before/peak/
    // after-settle resource observations. PR-safe by default; scale to the
    // heavier tier locally/in scheduled runs with `TARDIGRADE_SOAK_HEAVY=1`.
    const http3_soak_mod = b.createModule(.{
        .root_source_file = b.path("tests/http3_soak.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    http3_soak_mod.addImport("quic", quic_mod);
    http3_soak_mod.addImport("http3", http3_mod);
    http3_soak_mod.addImport("tls_core", tls_core_mod);
    http3_soak_mod.addImport("zig_compat", compat_mod);
    http3_soak_mod.addImport("build_options", build_options.createModule());
    http3_soak_mod.addImport("test_quic_crypto", test_quic_crypto_mod);
    const soak_http3_runtime_mod = b.createModule(.{
        .root_source_file = b.path("src/http/http3_runtime.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    soak_http3_runtime_mod.addImport("zig_compat", compat_mod);
    soak_http3_runtime_mod.addImport("stream_transport", stream_transport_mod);
    soak_http3_runtime_mod.addImport("quic", quic_mod);
    soak_http3_runtime_mod.addImport("http3", http3_mod);
    soak_http3_runtime_mod.addImport("tls_core", tls_core_mod);
    soak_http3_runtime_mod.addImport("crypto", crypto_mod);
    soak_http3_runtime_mod.addImport("build_options", build_options.createModule());
    soak_http3_runtime_mod.addImport("test_quic_crypto", test_quic_crypto_mod);
    http3_soak_mod.addImport("http3_runtime", soak_http3_runtime_mod);
    const http3_soak_tests = b.addTest(.{ .root_module = http3_soak_mod, .filters = quic_test_filters });
    const run_http3_soak_tests = b.addRunArtifact(http3_soak_tests);
    quic_step.dependOn(&run_http3_soak_tests.step);
    test_step.dependOn(&run_http3_soak_tests.step);

    // Shared interop/conformance matrix vocabulary (#338): the single place
    // that maps a matrix row's cipher-suite/group/signature/ALPN names onto
    // an engine policy. Both interop tools import it, so a row means the
    // same thing on the record transport and on QUIC.
    const tls_interop_matrix_mod = b.createModule(.{
        .root_source_file = b.path("tests/tls_interop_matrix.zig"),
        .target = target,
        .optimize = optimize,
    });
    tls_interop_matrix_mod.addImport("tls_core", tls_core_mod);
    const tls_interop_matrix_tests = b.addTest(.{ .root_module = tls_interop_matrix_mod });
    const run_tls_interop_matrix_tests = b.addRunArtifact(tls_interop_matrix_tests);
    const tls_interop_matrix_step = b.step("test-tls-interop-matrix", "Run #338 interop matrix vocabulary unit tests");
    tls_interop_matrix_step.dependOn(&run_tls_interop_matrix_tests.step);
    test_step.dependOn(&run_tls_interop_matrix_tests.step);

    // Out-of-process interop client/server for #247 phase 5. Built on the
    // native driver only; external peers (ngtcp2/nghttp3, quiche, aioquic)
    // run as separate processes — see scripts/interop/README.md.
    const h3_interop_mod = b.createModule(.{
        .root_source_file = b.path("tests/h3_interop_tool.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    h3_interop_mod.addImport("quic", quic_mod);
    h3_interop_mod.addImport("http3", http3_mod);
    h3_interop_mod.addImport("stream_transport", stream_transport_mod);
    h3_interop_mod.addImport("tls_interop_matrix", tls_interop_matrix_mod);
    h3_interop_mod.addImport("zig_compat", compat_mod);
    const h3_interop_tool = b.addExecutable(.{
        .name = "h3_interop_tool",
        .root_module = h3_interop_mod,
    });
    const h3_interop_install = b.addInstallArtifact(h3_interop_tool, .{});
    run_integration_tests.step.dependOn(&h3_interop_install.step);
    run_integration_smoke_tests.step.dependOn(&h3_interop_install.step);
    run_resumption_interop_tests.step.dependOn(&h3_interop_install.step);
    const h3_interop_step = b.step("build-h3-interop", "Build the native HTTP/3 interop client/server tool");
    h3_interop_step.dependOn(&h3_interop_install.step);
    const h3_interop_tests = b.addTest(.{ .root_module = h3_interop_mod });
    const run_h3_interop_tests = b.addRunArtifact(h3_interop_tests);
    test_step.dependOn(&run_h3_interop_tests.step);

    // Out-of-process record-transport TLS conformance driver (#338). Runs
    // the shared engine as client or server against external peers
    // (`openssl s_server`/`s_client`, `gnutls-serv`/`gnutls-cli`) over a
    // real TCP socket — see scripts/interop/run-tls-interop.sh.
    const tls_interop_mod = b.createModule(.{
        .root_source_file = b.path("tests/tls_interop_tool.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    tls_interop_mod.addImport("tls_core", tls_core_mod);
    tls_interop_mod.addImport("crypto", crypto_mod);
    tls_interop_mod.addImport("tls_interop_matrix", tls_interop_matrix_mod);
    const tls_interop_tool = b.addExecutable(.{
        .name = "tls_interop_tool",
        .root_module = tls_interop_mod,
    });
    const tls_interop_install = b.addInstallArtifact(tls_interop_tool, .{});
    const tls_interop_step = b.step("build-tls-interop", "Build the shared-TLS-engine record-transport interop client/server tool");
    tls_interop_step.dependOn(&tls_interop_install.step);

    // Pure-Zig PKI foundation (#339): no system libraries. Consumes the
    // crypto-provider seam for certificate signature verification (#343).
    const pki_test_mod = b.createModule(.{
        .root_source_file = b.path("src/pki/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    pki_test_mod.addImport("crypto", crypto_mod);
    pki_test_mod.addAnonymousImport("pki_malformed_der", .{
        .root_source_file = b.path("tests/vectors/pki/malformed-truncated.der"),
    });
    // Shared between the PKI unit tests and the differential harness. Keep it
    // off pki_mod, which is reachable from the installed tardi graph.
    const pki_reduced_corpus_mod = b.createModule(.{
        .root_source_file = b.path("tests/vectors/pki/reduced/manifest.zig"),
        .target = target,
        .optimize = optimize,
    });
    pki_test_mod.addImport("pki_reduced_corpus", pki_reduced_corpus_mod);
    // The appliance credential loader (#392) reuses the PKI PEM/X.509
    // machinery; pki does not import tls_core, so this stays acyclic.
    tls_core_mod.addImport("pki", pki_mod);
    // `acme/activate.zig` (#879) reuses `pki.pem`/`pki.x509`/`pki.verify`/
    // `pki.identity`/`pki.path_validator` the same way `appliance_credentials`
    // does; it is reachable from both the exe graph (via `http.zig`) and the
    // dedicated ACME test graph, so both need the module wired directly.
    exe_mod.addImport("pki", pki_mod);
    exe_test_mod.addImport("pki", pki_mod);
    allocation_regression_mod.addImport("pki", pki_mod);
    // #634: `sni_provider.zig`'s default-identity SAN eligibility check
    // (`defaultIdentitySatisfiesSni`) reuses `pki.x509`/`pki.identity`.
    // `session_cache*_mod` build `session_cache.zig`/
    // `session_cache_persistence.zig` as standalone test roots (not through
    // `tls_core_mod`) but still reach `sni_provider.zig` transitively, so
    // they need the same "pki" module wired directly.
    session_cache_mod.addImport("pki", pki_mod);
    session_cache_persistence_mod.addImport("pki", pki_mod);
    // #878: the native PKCS#10 CSR writer in `src/acme/csr.zig` reuses
    // `pki.der`'s bounded TLV encode primitives and `pki.oid`; pki has no
    // reverse dependency on exe_mod, so this stays acyclic too.
    exe_mod.addImport("pki", pki_mod);
    exe_test_mod.addImport("pki", pki_mod);
    allocation_regression_mod.addImport("pki", pki_mod);
    const pki_tests = b.addTest(.{ .root_module = pki_test_mod });
    const run_pki_tests = b.addRunArtifact(pki_tests);
    const pki_step = b.step("test-pki", "Run pure-Zig PKI DER unit tests");
    pki_step.dependOn(&run_pki_tests.step);
    test_step.dependOn(&run_pki_tests.step);

    // Native ACME accounts, JWS transport and durable state (#832). The same
    // sources are already part of the exe test graph (`test`); this is the
    // fast, named gate for them (and the `fuzz: ACME:` corpus targets), built
    // as its own compilation so it is not also wired into `test`.
    const acme_test_mod = b.createModule(.{
        .root_source_file = b.path("src/acme_test_root.zig"),
        .target = target,
        .optimize = optimize,
    });
    acme_test_mod.addImport("crypto", crypto_mod);
    acme_test_mod.addImport("zig_compat", compat_mod);
    acme_test_mod.addImport("tls_core", tls_core_mod);
    acme_test_mod.addImport("pki", pki_mod);
    // #883: `acme/live_http01_tests.zig` wires the real gateway
    // `http/acme_http01_listener.zig` into this graph for the first time,
    // and that listener's `response.zig` dependency needs `build_options`
    // (already shared via `.createModule()` with every other module below).
    acme_test_mod.addImport("build_options", build_options.createModule());
    const acme_tests = b.addTest(.{ .root_module = acme_test_mod });
    const run_acme_tests = b.addRunArtifact(acme_tests);
    const acme_step = b.step("test-acme", "Run native ACME account/JWS/state unit and corpus tests (#832)");
    acme_step.dependOn(&run_acme_tests.step);

    // DER/PEM/X.509/path-validation fuzz targets (#492, epic #324-K). The
    // targets are inline `test "fuzz: PKI: ..."` blocks in der_tests.zig and
    // x509_tests.zig, reached via the same `src/pki/root.zig` root as
    // `test-pki` — so their deterministic seed-corpus replay is already part
    // of `test-pki` and `test`; this step only scopes them for `--fuzz=<N>`
    // runs. It must build from `pki_test_mod`, not `pki_mod`: those test
    // files also reference the `pki_malformed_der`/`pki_reduced_corpus`
    // test-only imports declared on `pki_test_mod` above, and `pki_mod`
    // deliberately excludes them (see the "reachable from the installed
    // tardi graph" comment above) since it feeds the production build graph
    // (#675 campaign finding: every disposable-VM Tier-1 pki row failed to
    // compile from a cold cache with "no module named 'pki_reduced_corpus'"
    // / a missing-file error for `pki_malformed_der`, because this step used
    // to build straight from `pki_mod`).
    const pki_fuzz_tests = b.addTest(.{ .root_module = pki_test_mod, .filters = pki_test_filters });
    const run_pki_fuzz_tests = b.addRunArtifact(pki_fuzz_tests);
    const pki_fuzz_step = b.step("test-pki-fuzz", "Run PKI DER/PEM/X.509/path-validation fuzz targets (#492)");
    pki_fuzz_step.dependOn(&run_pki_fuzz_tests.step);

    // Optional out-of-process OpenSSL differential checks for the fixed Name
    // Constraints and certificate-policy matrices. This is not part of the
    // ordinary offline `test` or `test-pki` targets.
    const pki_openssl_diff_mod = b.createModule(.{
        .root_source_file = b.path("tests/pki_openssl_diff.zig"),
        .target = target,
        .optimize = optimize,
    });
    pki_openssl_diff_mod.addImport("crypto", crypto_mod);
    pki_openssl_diff_mod.addImport("pki", pki_mod);
    pki_openssl_diff_mod.addImport("zig_compat", compat_mod);
    const pki_openssl_diff_tests = b.addTest(.{ .root_module = pki_openssl_diff_mod });
    const run_pki_openssl_diff_tests = b.addRunArtifact(pki_openssl_diff_tests);
    const pki_openssl_diff_step = b.step("test-pki-openssl", "Compare PKI validation fixtures with OpenSSL");
    pki_openssl_diff_step.dependOn(&run_pki_openssl_diff_tests.step);
    const pki_policy_openssl_diff_tests = b.addTest(.{
        .root_module = pki_openssl_diff_mod,
        .filters = &.{"certificate policy"},
    });
    const run_pki_policy_openssl_diff_tests = b.addRunArtifact(pki_policy_openssl_diff_tests);
    const pki_policy_openssl_diff_step = b.step("test-pki-policy-openssl", "Compare certificate-policy fixtures with OpenSSL");
    pki_policy_openssl_diff_step.dependOn(&run_pki_policy_openssl_diff_tests.step);

    // Three-way hostile-corpus validation (#348): Tardigrade runs in process;
    // OpenSSL and Go crypto/x509 are invoked as independent processes. These
    // targets stay opt-in because the external validators are test tools, not
    // production dependencies.
    const pki_process_helper_mod = b.createModule(.{
        .root_source_file = b.path("tests/pki_process_helper.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const pki_process_helper = b.addExecutable(.{
        .name = "pki_process_helper",
        .root_module = pki_process_helper_mod,
    });
    const pki_process_helper_install = b.addInstallArtifact(pki_process_helper, .{});
    const pki_go_validator_build = b.addSystemCommand(&.{ go_bin, "build", "-trimpath", "-o" });
    const pki_go_validator_output = pki_go_validator_build.addOutputFileArg("pki_go_validator");
    pki_go_validator_build.addFileArg(b.path("tests/pki_go_validator.go"));
    const pki_go_validator_install = b.addInstallBinFile(pki_go_validator_output, "pki_go_validator");
    const pki_go_validator_tests = b.addSystemCommand(&.{ go_bin, "test" });
    pki_go_validator_tests.addFileArg(b.path("tests/pki_go_validator.go"));
    pki_go_validator_tests.addFileArg(b.path("tests/pki_go_validator_test.go"));
    const pki_diff_options = b.addOptions();
    pki_diff_options.addOption([]const u8, "process_helper_path", b.getInstallPath(.bin, "pki_process_helper"));
    pki_diff_options.addOption([]const u8, "go_validator_path", b.getInstallPath(.bin, "pki_go_validator"));
    pki_diff_options.addOption([]const u8, "go_bin", go_bin);
    pki_diff_options.addOption(u32, "stable_validator_deadline_ms", 10_000);
    pki_diff_options.addOption(u32, "extended_validator_deadline_ms", 30_000);

    const pki_differential_mod = b.createModule(.{
        .root_source_file = b.path("tests/pki_differential.zig"),
        .target = target,
        .optimize = optimize,
    });
    pki_differential_mod.addImport("crypto", crypto_mod);
    pki_differential_mod.addImport("pki", pki_mod);
    pki_differential_mod.addImport("zig_compat", compat_mod);
    pki_differential_mod.addImport("pki_diff_options", pki_diff_options.createModule());
    pki_differential_mod.addAnonymousImport("pki_root_crt", .{
        .root_source_file = b.path("tests/vectors/pki/root.crt"),
    });
    pki_differential_mod.addAnonymousImport("pki_intermediate_crt", .{
        .root_source_file = b.path("tests/vectors/pki/intermediate.crt"),
    });
    pki_differential_mod.addAnonymousImport("pki_duplicate_extension_crt", .{
        .root_source_file = b.path("tests/vectors/pki/duplicate-extension-leaf.crt"),
    });
    pki_differential_mod.addAnonymousImport("pki_signature_corrupt_crt", .{
        .root_source_file = b.path("tests/vectors/pki/signature-corrupt-leaf.crt"),
    });
    pki_differential_mod.addAnonymousImport("pki_der_non_minimal_long_length_crt", .{
        .root_source_file = b.path("tests/vectors/pki/der-non-minimal-long-length.crt"),
    });
    pki_differential_mod.addAnonymousImport("pki_der_non_minimal_long_length_der", .{
        .root_source_file = b.path("tests/vectors/pki/der-non-minimal-long-length.der"),
    });
    pki_differential_mod.addImport("pki_reduced_corpus", pki_reduced_corpus_mod);
    const pki_differential_core_tests = b.addTest(.{
        .root_module = pki_differential_mod,
        .filters = &.{"pki differential core corpus"},
    });
    const run_pki_differential_core_tests = b.addRunArtifact(pki_differential_core_tests);
    run_pki_differential_core_tests.step.dependOn(&pki_go_validator_install.step);
    run_pki_differential_core_tests.step.dependOn(&pki_go_validator_tests.step);
    const pki_differential_step = b.step("test-pki-differential", "Run stable PKI differential corpus against OpenSSL and Go");
    pki_differential_step.dependOn(&run_pki_differential_core_tests.step);

    const pki_differential_full_tests = b.addTest(.{
        .root_module = pki_differential_mod,
        .filters = &.{"pki differential full corpus"},
    });
    const run_pki_differential_full_tests = b.addRunArtifact(pki_differential_full_tests);
    run_pki_differential_full_tests.step.dependOn(&pki_go_validator_install.step);
    run_pki_differential_full_tests.step.dependOn(&pki_go_validator_tests.step);
    const pki_differential_extended_step = b.step("test-pki-differential-extended", "Run full PKI differential corpus against OpenSSL and Go");
    pki_differential_extended_step.dependOn(&run_pki_differential_full_tests.step);

    // Offline mismatch-minimization tests (#348): the reducer itself plus the
    // harness oracle run fully in process, so they belong to the ordinary
    // `test` target even though they live in the differential module.
    const pki_reduce_tests = b.addTest(.{
        .root_module = pki_differential_mod,
        .filters = &.{"pki reduce"},
    });
    const run_pki_reduce_tests = b.addRunArtifact(pki_reduce_tests);
    run_pki_reduce_tests.step.dependOn(&pki_process_helper_install.step);
    const pki_reduce_step = b.step("test-pki-reduce", "Run offline PKI mismatch-minimization tests");
    pki_reduce_step.dependOn(&run_pki_reduce_tests.step);
    test_step.dependOn(&run_pki_reduce_tests.step);

    // #944: run a single named subsystem/test out of the ~2000-case
    // exe_unit_tests population (`src/main.zig`'s test tree) without
    // executing the whole population at runtime. `-Dexe-test-filter` is
    // required: an omitted filter fails the build via
    // `missing_exe_test_filter` instead of silently running (or silently
    // skipping) everything, and a filter that matches zero named tests
    // fails via the compiled-test-inventory guard built from
    // `scripts/count_named_exe_test_matches.zig` instead of silently
    // passing on the always-present unnamed `refAllDecls` smoke test (see
    // that tool's doc comment). An empty string is a distinct, realistic
    // misuse (e.g. an unset shell variable in
    // `-Dexe-test-filter="$TEST_NAME"`): Zig's own `.filters = &.{""}`
    // matches every test name via empty-substring semantics, so it is
    // rejected the same way as an omitted filter rather than silently
    // running the whole population.
    const test_exe_filtered_step = b.step("test-exe-filtered", "Run exactly the exe_unit_tests named by -Dexe-test-filter=<substring>, without running the whole src/main.zig test population (#944)");
    if (exe_test_filter) |filter| {
        if (std.mem.trim(u8, filter, " \t\r\n").len == 0) {
            const empty_exe_test_filter = b.addFail("test-exe-filtered requires a non-empty -Dexe-test-filter=<substring>; an empty filter would match every exe_unit_tests name instead of naming the test(s) to run");
            test_exe_filtered_step.dependOn(&empty_exe_test_filter.step);
        } else {
            const exe_test_filter_probe = b.addTest(.{
                .root_module = exe_test_mod,
                .filters = &.{filter},
                .test_runner = .{
                    .path = b.path("scripts/count_named_exe_test_matches.zig"),
                    .mode = .simple,
                },
            });
            const run_exe_test_filter_probe = b.addRunArtifact(exe_test_filter_probe);
            const exe_test_filtered = b.addTest(.{ .root_module = exe_test_mod, .filters = &.{filter} });
            const run_exe_test_filtered = b.addRunArtifact(exe_test_filtered);
            test_exe_filtered_step.dependOn(&run_exe_test_filter_probe.step);
            test_exe_filtered_step.dependOn(&run_exe_test_filtered.step);
        }
    } else {
        const missing_exe_test_filter = b.addFail("test-exe-filtered requires -Dexe-test-filter=<substring> naming the test(s) to run (e.g. `zig build test-exe-filtered -Dexe-test-filter=\"jwt\"`); omitting it would otherwise have to either run the entire population or silently skip it");
        test_exe_filtered_step.dependOn(&missing_exe_test_filter.step);
    }

    // #944: bounded fast developer/agent iteration gate. Every run artifact
    // below is the *same* one `test` depends on (nothing is recompiled or
    // re-specified with different semantics) except for two deliberate
    // differences, both documented in CONTRIBUTING.md's "Test performance"
    // section alongside the profiling evidence that motivated them:
    //
    //   1. `crypto_tests`/`record_mode_handshake_tests` are re-run (the
    //      already-built binaries, not recompiled) with
    //      `TARDIGRADE_TEST_FAST=1` set, which skips exactly the two
    //      large-RSA-3072/4096-keygen cases that otherwise dominate this
    //      run's wall time in a Debug build's unoptimized bigint modexp
    //      (~45s of the ~120s warm-cache baseline, combined). The same
    //      variable also trims a third, smaller `crypto/rsa.zig` negative
    //      test down to one representative mutation case instead of seven,
    //      rather than skipping it outright -- a malformed-key rejection
    //      stays covered in `test-fast`. The default `test`/`test-crypto`/
    //      `test-tls` steps leave the variable unset and still exercise
    //      every case every time.
    //   2. Four targets are omitted outright, each for a reason already
    //      documented at its own definition above and each still reachable
    //      through its existing dedicated/standalone step and the default
    //      `test` step: the real-socket QUIC/H3 UDP smoke test (timer/
    //      socket-bound, unreliable under sandboxed environments), the H3
    //      soak, the out-of-process OpenSSL differential (subprocess-spawn
    //      overhead), and the benchmark-suite correctness smoke (a
    //      benchmark workload, not a regression test).
    //
    // Nothing is deleted and `zig build test` is untouched: it is still the
    // complete, unfiltered gate every target above belongs to.
    const crypto_tests_fast = b.addRunArtifact(crypto_tests);
    crypto_tests_fast.setEnvironmentVariable("TARDIGRADE_TEST_FAST", "1");
    const record_mode_handshake_tests_fast = b.addRunArtifact(record_mode_handshake_tests);
    record_mode_handshake_tests_fast.setEnvironmentVariable("TARDIGRADE_TEST_FAST", "1");

    const test_fast_step = b.step("test-fast", "Bounded fast developer/agent test gate (#944): targets <2 minutes warm-cache on the reference machine documented in CONTRIBUTING.md's \"Test performance\" section; pair with --test-timeout to bound an individual hung test, e.g. `zig build test-fast --test-timeout 30s`");
    test_fast_step.dependOn(&run_exe_unit_tests.step);
    test_fast_step.dependOn(&run_tls_core_tests.step);
    test_fast_step.dependOn(&run_compat_tests.step);
    test_fast_step.dependOn(&run_allocation_regression_tests.step);
    test_fast_step.dependOn(&run_quic_tests.step);
    test_fast_step.dependOn(&run_quic_varint_tests.step);
    test_fast_step.dependOn(&crypto_tests_fast.step);
    test_fast_step.dependOn(&run_crypto_secret_tests.step);
    test_fast_step.dependOn(&run_crypto_boundary_audit_tests.step);
    test_fast_step.dependOn(&crypto_boundary_audit.step);
    test_fast_step.dependOn(&run_exe_test_filter_guard_tests.step);
    test_fast_step.dependOn(&run_session_cache_tests.step);
    test_fast_step.dependOn(&run_session_cache_persistence_tests.step);
    test_fast_step.dependOn(&run_crypto_vector_tests.step);
    test_fast_step.dependOn(&run_crypto_corpus_tests.step);
    test_fast_step.dependOn(&run_crypto_provider_fuzz_tests.step);
    test_fast_step.dependOn(&record_mode_handshake_tests_fast.step);
    test_fast_step.dependOn(&run_key_schedule_tests.step);
    test_fast_step.dependOn(&run_http3_tests.step);
    test_fast_step.dependOn(&run_quic_h3_smoke_tests.step);
    test_fast_step.dependOn(&run_quic_h3_e2e_tests.step);
    test_fast_step.dependOn(&run_tls_interop_matrix_tests.step);
    test_fast_step.dependOn(&run_h3_interop_tests.step);
    test_fast_step.dependOn(&run_pki_tests.step);
    test_fast_step.dependOn(&run_pki_reduce_tests.step);
}

fn pathExists(path: []const u8) bool {
    std.Io.Dir.accessAbsolute(std.Io.Threaded.global_single_threaded.io(), path, .{}) catch return false;
    return true;
}

fn linkSystemLibrary(
    compile: *std.Build.Step.Compile,
    name: []const u8,
    prefer_static_system_libs: bool,
    require_static_system_libs: bool,
) void {
    compile.root_module.linkSystemLibrary(name, .{
        .use_pkg_config = .no,
        .preferred_link_mode = if (prefer_static_system_libs) .static else .dynamic,
        .search_strategy = if (prefer_static_system_libs)
            (if (require_static_system_libs) .no_fallback else .mode_first)
        else
            .paths_first,
    });
}

fn configureSystemLibrarySearchPaths(
    compile: *std.Build.Step.Compile,
    prefer_static_system_libs: bool,
) void {
    const target = compile.rootModuleTarget();
    // Always add Homebrew paths on macOS so OpenSSL (not in Apple's SDK) is found.
    if (target.os.tag == .macos) {
        compile.root_module.addSystemIncludePath(.{ .cwd_relative = "/opt/homebrew/include" });
        if (pathExists("/usr/local/include")) compile.root_module.addSystemIncludePath(.{ .cwd_relative = "/usr/local/include" });
        compile.root_module.addSystemIncludePath(.{ .cwd_relative = "/opt/homebrew/opt/openssl@3/include" });
        if (pathExists("/usr/local/opt/openssl@3/include")) compile.root_module.addSystemIncludePath(.{ .cwd_relative = "/usr/local/opt/openssl@3/include" });
        compile.root_module.addLibraryPath(.{ .cwd_relative = "/opt/homebrew/lib" });
        if (pathExists("/usr/local/lib")) compile.root_module.addLibraryPath(.{ .cwd_relative = "/usr/local/lib" });
        compile.root_module.addLibraryPath(.{ .cwd_relative = "/opt/homebrew/opt/openssl@3/lib" });
        if (pathExists("/usr/local/opt/openssl@3/lib")) compile.root_module.addLibraryPath(.{ .cwd_relative = "/usr/local/opt/openssl@3/lib" });
    }
    if (target.os.tag == .linux) {
        if (pathExists("/usr/local/include")) compile.root_module.addSystemIncludePath(.{ .cwd_relative = "/usr/local/include" });
        compile.root_module.addSystemIncludePath(.{ .cwd_relative = "/usr/include" });
        if (pathExists("/usr/local/lib")) compile.root_module.addLibraryPath(.{ .cwd_relative = "/usr/local/lib" });
        switch (target.cpu.arch) {
            .aarch64 => {
                if (pathExists("/usr/include/aarch64-linux-gnu")) compile.root_module.addSystemIncludePath(.{ .cwd_relative = "/usr/include/aarch64-linux-gnu" });
                if (pathExists("/usr/lib/aarch64-linux-gnu")) compile.root_module.addLibraryPath(.{ .cwd_relative = "/usr/lib/aarch64-linux-gnu" });
                if (pathExists("/lib/aarch64-linux-gnu")) compile.root_module.addLibraryPath(.{ .cwd_relative = "/lib/aarch64-linux-gnu" });
            },
            .x86_64 => {
                if (pathExists("/usr/include/x86_64-linux-gnu")) compile.root_module.addSystemIncludePath(.{ .cwd_relative = "/usr/include/x86_64-linux-gnu" });
                if (pathExists("/usr/lib/x86_64-linux-gnu")) compile.root_module.addLibraryPath(.{ .cwd_relative = "/usr/lib/x86_64-linux-gnu" });
                if (pathExists("/lib/x86_64-linux-gnu")) compile.root_module.addLibraryPath(.{ .cwd_relative = "/lib/x86_64-linux-gnu" });
            },
            else => {},
        }
        // RHEL-family distros (Rocky, Alma, Fedora, CentOS) use a flat lib64
        // layout instead of Debian's multiarch triplet directories above —
        // without this, `configureSystemLibrarySearchPaths` never points the
        // linker at the real OpenSSL location on those distros at all.
        if (pathExists("/usr/lib64")) compile.root_module.addLibraryPath(.{ .cwd_relative = "/usr/lib64" });
        if (pathExists("/lib64")) compile.root_module.addLibraryPath(.{ .cwd_relative = "/lib64" });
        if (pathExists("/usr/lib")) compile.root_module.addLibraryPath(.{ .cwd_relative = "/usr/lib" });
        if (pathExists("/lib")) compile.root_module.addLibraryPath(.{ .cwd_relative = "/lib" });
    }
    if (!prefer_static_system_libs) return;
    compile.root_module.addSystemIncludePath(.{ .cwd_relative = "/usr/include" });
    compile.root_module.addLibraryPath(.{ .cwd_relative = "/lib" });
    compile.root_module.addLibraryPath(.{ .cwd_relative = "/usr/lib" });
    compile.root_module.addLibraryPath(.{ .cwd_relative = "/usr/local/lib" });
}
