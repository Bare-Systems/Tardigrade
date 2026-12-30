#!/usr/bin/env bash
# Synthetic regression tests for scripts/interop/run-acme-local-ca.sh helpers.
# Covers PR #989 review findings without requiring Docker or Pebble:
#   - value-free redaction in stdout, JSON, and JUnit on failure paths
#   - leaf/account key comparison (missing/malformed account.key, reused key,
#     two-line `current` record)
#   - secret log scanning (no-match, match, PEM marker, leading-dash tokens,
#     missing/unreadable log files)
#   - KEEP_LOGS=1 strips credential-bearing artifacts
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
harness="$here/run-acme-local-ca.sh"

tmp="$(mktemp -d)"
chmod 700 "$tmp"
trap 'chmod -R u+w "$tmp" 2>/dev/null || true; rm -rf "$tmp"' EXIT

# shellcheck source=scripts/interop/run-acme-local-ca.sh
ACME_INTEROP_SOURCE_ONLY=1 source "$harness"

mode="a3-helpers"
results_dir="$tmp/results"

tests_run=0
tests_failed=0
assert_eq() {
  local desc="$1" got="$2" want="$3"
  tests_run=$((tests_run + 1))
  if [ "$got" != "$want" ]; then
    echo "FAIL: $desc (got '$got', want '$want')" >&2
    tests_failed=$((tests_failed + 1))
  fi
}

reset_counts() {
  pass=0
  fail=0
  result_rows=()
}

# 1. Redaction on failure paths (stdout + JSON + JUnit).
sentinel_tok="SENTINEL_TOK_989_ABC"
sentinel_h2_tok="SENTINEL_H2_TOK_989_XYZ"
sentinel_ka="${sentinel_tok}.SENTINEL_THUMB_989"

reset_counts
out_file="$tmp/redaction.out"
{
  check_distinct_observed_tokens "distinct missing" "$sentinel_tok" "" "" || true
  check_distinct_observed_tokens "distinct bare prefix" "$sentinel_tok" "/.well-known/acme-challenge/" "" || true
  check_distinct_observed_tokens "distinct duplicate" "$sentinel_tok" "/.well-known/acme-challenge/$sentinel_tok" "$sentinel_tok" || true
  check_distinct_observed_tokens "distinct ok" "$sentinel_tok" "/.well-known/acme-challenge/$sentinel_h2_tok" "$sentinel_h2_tok" || true
  check_key_auth_response "ka mismatch" "example.test" "$sentinel_tok" "WRONG_${sentinel_ka}" || true
  check_key_auth_response "ka empty" "example.test" "$sentinel_tok" "" || true
  check_key_auth_response "ka missing tok" "example.test" "" "$sentinel_ka" || true
  check_key_auth_response "ka ok" "example.test" "$sentinel_tok" "$sentinel_ka" || true
  write_results "2026-12-30T00:00:00Z"
} >"$out_file" 2>&1

assert_eq "redaction pass count" "$pass" "2"
assert_eq "redaction fail count" "$fail" "6"
for artifact in "$out_file" "$results_dir/$mode-results.json" "$results_dir/$mode-results.junit.xml"; do
  for secret in "$sentinel_tok" "$sentinel_h2_tok" "$sentinel_ka" "SENTINEL_THUMB_989"; do
    tests_run=$((tests_run + 1))
    if grep -Fq -- "$secret" "$artifact"; then
      echo "FAIL: sentinel leaked into $artifact" >&2
      tests_failed=$((tests_failed + 1))
    fi
  done
done

# 2. Leaf/account public-key check + two-line `current` record.
key_dir="$tmp/keys"
mkdir -p "$key_dir/groups/g1/generations/00000001" "$key_dir/groups/g1/generations/00000002"
openssl ecparam -name prime256v1 -genkey -noout -out "$key_dir/groups/g1/generations/00000001/leaf.key" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$key_dir/groups/g1/generations/00000002/leaf.key" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$key_dir/account.key" 2>/dev/null
openssl req -x509 -new -key "$key_dir/groups/g1/generations/00000002/leaf.key" \
  -subj "/CN=example.test" -days 1 -out "$key_dir/leaf.crt" 2>/dev/null
printf '00000002\n00000001\n' >"$key_dir/groups/g1/current"
printf 'not-a-valid-key\n' >"$key_dir/bad-account.key"
printf '../00000002\n\n' >"$key_dir/groups/g1/current-traversal"

# Valid distinct leaf key with two-line current file (must pick line 1 = 00000002).
reset_counts
verify_leaf_and_account_keys "keys valid" "$key_dir/leaf.crt" "$key_dir/groups/g1/current" "$key_dir/account.key" >/dev/null && rc=0 || rc=$?
assert_eq "keys valid rc" "$rc" "0"
assert_eq "keys valid pass" "$pass" "1"

# Missing account.key must fail (no empty-string false positive).
reset_counts
verify_leaf_and_account_keys "keys missing acct" "$key_dir/leaf.crt" "$key_dir/groups/g1/current" "$key_dir/does-not-exist.key" >/dev/null && rc=0 || rc=$?
assert_eq "keys missing acct rc" "$rc" "1"
assert_eq "keys missing acct fail" "$fail" "1"

# Malformed account.key must fail (no empty-string false positive).
reset_counts
verify_leaf_and_account_keys "keys bad acct" "$key_dir/leaf.crt" "$key_dir/groups/g1/current" "$key_dir/bad-account.key" >/dev/null && rc=0 || rc=$?
assert_eq "keys bad acct rc" "$rc" "1"
assert_eq "keys bad acct fail" "$fail" "1"

# Reused key (leaf.key == account.key) must fail.
reset_counts
verify_leaf_and_account_keys "keys reused" "$key_dir/leaf.crt" "$key_dir/groups/g1/current" "$key_dir/groups/g1/generations/00000002/leaf.key" >/dev/null && rc=0 || rc=$?
assert_eq "keys reused rc" "$rc" "1"
assert_eq "keys reused fail" "$fail" "1"

# Path traversal in current file must fail.
reset_counts
verify_leaf_and_account_keys "keys traversal" "$key_dir/leaf.crt" "$key_dir/groups/g1/current-traversal" "$key_dir/account.key" >/dev/null && rc=0 || rc=$?
assert_eq "keys traversal rc" "$rc" "1"
assert_eq "keys traversal fail" "$fail" "1"

# 3. Secret log scanning (clean, match, PEM marker, leading-dash token, missing/read error).
log_dir="$tmp/logs"
mkdir -p "$log_dir/adir"
printf 'ordinary gateway startup message\n' >"$log_dir/clean.log"
printf 'second clean line\n' >"$log_dir/clean.out"
printf 'leaked %s here\n' "$sentinel_tok" >"$log_dir/tok.log"
printf 'leaked -dash-tok-989 here\n' >"$log_dir/dash.log"
printf 'leaked --double-dash-tok-989 here\n' >"$log_dir/ddash.log"
printf '%s\n' '-----BEGIN EC PRIVATE KEY-----' >"$log_dir/pem.log"

reset_counts
check_logs_for_secrets "scan clean" "tok=$sentinel_tok" "dash=-dash-tok-989" "ddash=--not-present-989" -- "$log_dir/clean.log" "$log_dir/clean.out" >/dev/null && rc=0 || rc=$?
assert_eq "scan clean rc" "$rc" "0"

reset_counts
scan_out="$(check_logs_for_secrets "scan tok" "tok=$sentinel_tok" -- "$log_dir/tok.log" "$log_dir/clean.out")" && rc=0 || rc=$?
assert_eq "scan tok rc" "$rc" "1"
tests_run=$((tests_run + 1))
if printf '%s' "$scan_out" | grep -Fq -- "$sentinel_tok"; then
  echo "FAIL: scan tok output leaked matched bytes" >&2
  tests_failed=$((tests_failed + 1))
fi

reset_counts
check_logs_for_secrets "scan leading dash" "dash=-dash-tok-989" -- "$log_dir/dash.log" >/dev/null && rc=0 || rc=$?
assert_eq "scan leading dash rc" "$rc" "1"

reset_counts
check_logs_for_secrets "scan double dash" "ddash=--double-dash-tok-989" -- "$log_dir/ddash.log" >/dev/null && rc=0 || rc=$?
assert_eq "scan double dash rc" "$rc" "1"

reset_counts
check_logs_for_secrets "scan pem" "tok=$sentinel_tok" -- "$log_dir/pem.log" >/dev/null && rc=0 || rc=$?
assert_eq "scan pem rc" "$rc" "1"

reset_counts
check_logs_for_secrets "scan missing" "tok=$sentinel_tok" -- "$log_dir/missing.log" >/dev/null && rc=0 || rc=$?
assert_eq "scan missing rc" "$rc" "1"

reset_counts
check_logs_for_secrets "scan dir" "tok=$sentinel_tok" -- "$log_dir/adir" >/dev/null && rc=0 || rc=$?
assert_eq "scan dir rc" "$rc" "1"

if [ "$(id -u)" -ne 0 ]; then
  printf 'hidden\n' >"$log_dir/unreadable.log"
  chmod 000 "$log_dir/unreadable.log"
  reset_counts
  check_logs_for_secrets "scan unreadable" "tok=$sentinel_tok" -- "$log_dir/unreadable.log" >/dev/null && rc=0 || rc=$?
  assert_eq "scan unreadable rc" "$rc" "1"
  chmod 600 "$log_dir/unreadable.log"
fi

# 4. KEEP_LOGS=1 must strip credential-bearing files/dirs.
keep_work="$tmp/keep-work"
mkdir -p "$keep_work/state" "$keep_work/state-reject" "$keep_work/pebble-root"
: >"$keep_work/http01-tap.log"
: >"$keep_work/http01-tap-ready"
: >"$keep_work/tardi-initial.log"
: >"$keep_work/tardi-initial.out"
: >"$keep_work/pebble.log"
: >"$keep_work/stray.key"
: >"$keep_work/build.log"
a3_work="$keep_work"
KEEP_LOGS=1 cleanup >/dev/null
a3_work=""
for gone in state state-reject pebble-root http01-tap.log http01-tap-ready tardi-initial.log tardi-initial.out pebble.log stray.key; do
  tests_run=$((tests_run + 1))
  if [ -e "$keep_work/$gone" ]; then
    echo "FAIL: KEEP_LOGS=1 retained credential-bearing path $gone" >&2
    tests_failed=$((tests_failed + 1))
  fi
done
tests_run=$((tests_run + 1))
if [ ! -e "$keep_work/build.log" ]; then
  echo "FAIL: KEEP_LOGS=1 deleted non-credential build.log" >&2
  tests_failed=$((tests_failed + 1))
fi

echo "acme-local-ca helper tests: $((tests_run - tests_failed))/$tests_run passed"
[ "$tests_failed" -eq 0 ]
