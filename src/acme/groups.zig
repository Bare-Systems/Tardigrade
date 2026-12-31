//! Order-group parsing and stable identifiers for automatic HTTPS (#884, A4
//! of epic #759, design `docs/ACME_AUTOMATIC_HTTPS.md` §4.4).
//!
//! `tls_acme_domains_spec` has already passed `acme/names.zig`'s grammar
//! check (bounds, DNS syntax, no wildcards/IPs, dedup, per-group caps) by
//! the time anything here runs; `names.validate` reports only counts, not
//! the `;`/`,` boundaries themselves, so this module re-splits the same
//! grammar to recover the actual order groups, and derives each group's
//! durable on-disk identifier.

const std = @import("std");
const names_mod = @import("names.zig");

pub const max_groups = names_mod.max_groups;
pub const max_names_per_group = names_mod.max_names_per_group;
/// 16 bytes of SHA-256, hex-encoded (design §4.4).
pub const group_id_len = 32;

pub const ChallengeType = enum {
    http_01,
    tls_alpn_01,

    pub fn rfcName(self: ChallengeType) []const u8 {
        return switch (self) {
            .http_01 => "http-01",
            .tls_alpn_01 => "tls-alpn-01",
        };
    }
};

/// Operator-configured challenge selection policy parsed from
/// `TARDIGRADE_TLS_ACME_CHALLENGES` (#940, A6-4 of #759).
/// Preserves preference order and strictly forbids duplicates, empty entries,
/// uppercase names, and unsupported challenge types (such as `dns-01`).
pub const ChallengePolicy = struct {
    http01: bool = false,
    tls_alpn01: bool = false,
    preferred: ChallengeType = .http_01,

    pub fn defaultHttp01() ChallengePolicy {
        return .{ .http01 = true, .tls_alpn01 = false, .preferred = .http_01 };
    }

    pub fn allows(self: ChallengePolicy, challenge_type: ChallengeType) bool {
        return switch (challenge_type) {
            .http_01 => self.http01,
            .tls_alpn_01 => self.tls_alpn01,
        };
    }

    /// Returns the preferred permitted challenge type present in the offered
    /// flags, or null when no permitted type is offered. Never falls back to
    /// an unconfigured challenge type.
    pub fn select(self: ChallengePolicy, has_http01: bool, has_tls_alpn01: bool) ?ChallengeType {
        const order = if (self.preferred == .tls_alpn_01)
            [_]ChallengeType{ .tls_alpn_01, .http_01 }
        else
            [_]ChallengeType{ .http_01, .tls_alpn_01 };
        for (order) |candidate| {
            if (!self.allows(candidate)) continue;
            const offered = switch (candidate) {
                .http_01 => has_http01,
                .tls_alpn_01 => has_tls_alpn01,
            };
            if (offered) return candidate;
        }
        return null;
    }

    pub fn eql(a: ChallengePolicy, b: ChallengePolicy) bool {
        return a.http01 == b.http01 and a.tls_alpn01 == b.tls_alpn01 and a.preferred == b.preferred;
    }
};

pub const ChallengePolicyError = error{
    Empty,
    DuplicateChallenge,
    UnsupportedChallenge,
};

/// Parses canonical lowercase CSV `http-01`, `tls-alpn-01`, or both in either
/// preference order. Rejects empty entries, duplicates, uppercase, and any
/// unsupported type (including `dns-01`).
pub fn parseChallengePolicy(raw: []const u8) ChallengePolicyError!ChallengePolicy {
    if (std.mem.trim(u8, raw, " \t\r\n").len == 0) return error.Empty;
    var out = ChallengePolicy{};
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, raw, ',');
    while (it.next()) |item_raw| {
        const item = std.mem.trim(u8, item_raw, " \t\r\n");
        if (item.len == 0) return error.UnsupportedChallenge;
        const kind: ChallengeType = if (std.mem.eql(u8, item, "http-01"))
            .http_01
        else if (std.mem.eql(u8, item, "tls-alpn-01"))
            .tls_alpn_01
        else
            return error.UnsupportedChallenge;

        if (out.allows(kind)) return error.DuplicateChallenge;
        switch (kind) {
            .http_01 => out.http01 = true,
            .tls_alpn_01 => out.tls_alpn01 = true,
        }
        if (count == 0) out.preferred = kind;
        count += 1;
    }
    return out;
}

pub const Group = struct {
    names: [max_names_per_group][]const u8 = undefined,
    len: usize = 0,

    pub fn slice(self: *const Group) []const []const u8 {
        return self.names[0..self.len];
    }
};

pub const GroupList = struct {
    groups: [max_groups]Group = undefined,
    len: usize = 0,

    pub fn slice(self: *const GroupList) []const Group {
        return self.groups[0..self.len];
    }
};

/// Re-splits an already-`names.validate`d `domains_spec` into its
/// `;`-delimited order groups and `,`-delimited names (borrowed slices into
/// `domains_spec`, valid for as long as it is). A caller that skips
/// `names.validate` first still cannot read out of bounds or admit duplicate
/// names here -- structural checks (non-empty groups/names, caps) and
/// case-insensitive deduplication across and within groups are re-applied and
/// fail closed with `error.Invalid` -- but this function trusts (and does not
/// re-check) full DNS syntax, casing, or wildcard/IP rejection.
pub fn parse(domains_spec: []const u8) error{Invalid}!GroupList {
    var out = GroupList{};
    var group_it = std.mem.splitScalar(u8, domains_spec, ';');
    while (group_it.next()) |group_text| {
        const trimmed_group = std.mem.trim(u8, group_text, " \t\r\n");
        if (trimmed_group.len == 0) {
            // A trailing `;` is tolerated (mirrors `names.validate`); an
            // empty group in the middle is not.
            if (group_it.peek() == null) break;
            return error.Invalid;
        }
        if (out.len >= max_groups) return error.Invalid;
        var group = Group{};
        var name_it = std.mem.splitScalar(u8, trimmed_group, ',');
        while (name_it.next()) |name_text| {
            const name = std.mem.trim(u8, name_text, " \t\r\n");
            if (name.len == 0) continue;
            if (group.len >= max_names_per_group) return error.Invalid;
            // Reject duplicates within this group or across earlier groups.
            for (group.names[0..group.len]) |existing| {
                if (std.ascii.eqlIgnoreCase(existing, name)) return error.Invalid;
            }
            for (out.groups[0..out.len]) |prev_group| {
                for (prev_group.names[0..prev_group.len]) |existing| {
                    if (std.ascii.eqlIgnoreCase(existing, name)) return error.Invalid;
                }
            }
            group.names[group.len] = name;
            group.len += 1;
        }
        if (group.len == 0) return error.Invalid;
        out.groups[out.len] = group;
        out.len += 1;
    }
    if (out.len == 0) return error.Invalid;
    return out;
}

/// Design §4.4: "lowercase hex SHA-256 of the sorted name list truncated to
/// 16 bytes". Sorting makes the id independent of the order names were
/// written in the config; names are already canonical lowercase
/// (`names.validateName`), so this is a plain byte-order sort, not a
/// case-folding one. Names are joined with `,` (never a valid DNS-name
/// byte) before hashing so `{"ab","c"}` and `{"a","bc"}` cannot collide.
pub fn groupId(buf: *[group_id_len]u8, group_names: []const []const u8) []const u8 {
    var sorted_buf: [max_names_per_group][]const u8 = undefined;
    const sorted = sorted_buf[0..group_names.len];
    @memcpy(sorted, group_names);
    std.mem.sort([]const u8, sorted, {}, lessThanBytes);

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for (sorted, 0..) |name, i| {
        if (i > 0) hasher.update(",");
        hasher.update(name);
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return std.fmt.bufPrint(buf, "{x}", .{digest[0..16]}) catch unreachable;
}

fn lessThanBytes(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "parse splits `;` order groups and `,` names, tolerating a trailing `;`" {
    const list = try parse("a.example.com,www.a.example.com;b.example.com;");
    try testing.expectEqual(@as(usize, 2), list.len);
    try testing.expectEqual(@as(usize, 2), list.groups[0].len);
    try testing.expectEqualStrings("a.example.com", list.groups[0].names[0]);
    try testing.expectEqualStrings("www.a.example.com", list.groups[0].names[1]);
    try testing.expectEqual(@as(usize, 1), list.groups[1].len);
    try testing.expectEqualStrings("b.example.com", list.groups[1].names[0]);
}

test "parse rejects an empty group in the middle, an all-empty spec, or an oversize group" {
    try testing.expectError(error.Invalid, parse("a.example.com;;b.example.com"));
    try testing.expectError(error.Invalid, parse(""));
    try testing.expectError(error.Invalid, parse(";"));

    var spec_buf: [512]u8 = undefined;
    var spec_len: usize = 0;
    for (0..max_names_per_group + 1) |i| {
        if (i > 0) {
            spec_buf[spec_len] = ',';
            spec_len += 1;
        }
        const written = std.fmt.bufPrint(spec_buf[spec_len..], "n{d}.example.com", .{i}) catch unreachable;
        spec_len += written.len;
    }
    try testing.expectError(error.Invalid, parse(spec_buf[0..spec_len]));
}

test "groupId is stable under reordering and distinguishes name sets" {
    var buf_a: [group_id_len]u8 = undefined;
    var buf_b: [group_id_len]u8 = undefined;
    const a = groupId(&buf_a, &.{ "a.example.com", "b.example.com" });
    const b = groupId(&buf_b, &.{ "b.example.com", "a.example.com" });
    try testing.expectEqualStrings(a, b);

    var buf_c: [group_id_len]u8 = undefined;
    const c = groupId(&buf_c, &.{"a.example.com"});
    try testing.expect(!std.mem.eql(u8, a, c));

    // Separator-aware: {"ab","c"} must not collide with {"a","bc"}.
    var buf_d: [group_id_len]u8 = undefined;
    var buf_e: [group_id_len]u8 = undefined;
    const d = groupId(&buf_d, &.{ "ab.example.com", "c.example.com" });
    const e = groupId(&buf_e, &.{ "a.example.com", "bc.example.com" });
    try testing.expect(!std.mem.eql(u8, d, e));

    try testing.expectEqual(@as(usize, group_id_len), a.len);
    for (a) |ch| try testing.expect((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'));
}

test "parse rejects duplicate names within a group and across groups" {
    try testing.expectError(error.Invalid, parse("a.example.com,a.example.com"));
    try testing.expectError(error.Invalid, parse("a.example.com,A.EXAMPLE.COM"));
    try testing.expectError(error.Invalid, parse("a.example.com;b.example.com;a.example.com"));
    try testing.expectError(error.Invalid, parse("a.example.com;b.example.com,A.example.com"));
}

test "parseChallengePolicy parses valid policies and rejects invalid forms" {
    const http_only = try parseChallengePolicy("http-01");
    try testing.expect(http_only.http01 and !http_only.tls_alpn01);
    try testing.expectEqual(ChallengeType.http_01, http_only.preferred);
    try testing.expectEqual(@as(?ChallengeType, .http_01), http_only.select(true, true));
    try testing.expectEqual(@as(?ChallengeType, null), http_only.select(false, true));

    const alpn_only = try parseChallengePolicy("tls-alpn-01");
    try testing.expect(!alpn_only.http01 and alpn_only.tls_alpn01);
    try testing.expectEqual(ChallengeType.tls_alpn_01, alpn_only.preferred);
    try testing.expectEqual(@as(?ChallengeType, .tls_alpn_01), alpn_only.select(true, true));
    try testing.expectEqual(@as(?ChallengeType, null), alpn_only.select(true, false));

    const both_http_first = try parseChallengePolicy("http-01, tls-alpn-01");
    try testing.expect(both_http_first.http01 and both_http_first.tls_alpn01);
    try testing.expectEqual(ChallengeType.http_01, both_http_first.preferred);
    try testing.expectEqual(@as(?ChallengeType, .http_01), both_http_first.select(true, true));
    try testing.expectEqual(@as(?ChallengeType, .tls_alpn_01), both_http_first.select(false, true));

    const both_alpn_first = try parseChallengePolicy("tls-alpn-01,http-01");
    try testing.expect(both_alpn_first.http01 and both_alpn_first.tls_alpn01);
    try testing.expectEqual(ChallengeType.tls_alpn_01, both_alpn_first.preferred);
    try testing.expectEqual(@as(?ChallengeType, .tls_alpn_01), both_alpn_first.select(true, true));
    try testing.expectEqual(@as(?ChallengeType, .http_01), both_alpn_first.select(true, false));
    try testing.expect(!ChallengePolicy.eql(both_http_first, both_alpn_first));

    try testing.expectError(error.Empty, parseChallengePolicy(""));
    try testing.expectError(error.Empty, parseChallengePolicy("   "));
    try testing.expectError(error.DuplicateChallenge, parseChallengePolicy("http-01,http-01"));
    try testing.expectError(error.DuplicateChallenge, parseChallengePolicy("tls-alpn-01,tls-alpn-01"));
    try testing.expectError(error.UnsupportedChallenge, parseChallengePolicy("dns-01"));
    try testing.expectError(error.UnsupportedChallenge, parseChallengePolicy("http-01,dns-01"));
    try testing.expectError(error.UnsupportedChallenge, parseChallengePolicy("HTTP-01"));
    try testing.expectError(error.UnsupportedChallenge, parseChallengePolicy("TLS-ALPN-01"));
    try testing.expectError(error.UnsupportedChallenge, parseChallengePolicy("http-01,"));
    try testing.expectError(error.UnsupportedChallenge, parseChallengePolicy(",tls-alpn-01"));
}

test {
    std.testing.refAllDecls(@This());
}
