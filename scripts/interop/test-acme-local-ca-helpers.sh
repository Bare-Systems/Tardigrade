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
  check_https_redirect "redirect wrong loc" "308" "https://example.test/${sentinel_tok}/${sentinel_ka}" "https://example.test/healthz" || true
  check_https_redirect "redirect wrong status and loc" "302" "https://example.test/${sentinel_ka}" "https://example.test/healthz" || true
  check_https_redirect "redirect malformed status" "BAD_${sentinel_tok}" "https://example.test/healthz" "https://example.test/healthz" || true
  check_https_redirect "redirect ok" "308" "https://example.test/healthz" "https://example.test/healthz" || true
  write_results "2026-12-30T00:00:00Z"
} >"$out_file" 2>&1

assert_eq "redaction pass count" "$pass" "3"
assert_eq "redaction fail count" "$fail" "9"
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

# 4. Additional PEM markers (RSA / PKCS8).
printf '%s\n' '-----BEGIN RSA PRIVATE KEY-----' >"$log_dir/pem-rsa.log"
printf '%s\n' '-----BEGIN PRIVATE KEY-----' >"$log_dir/pem-pkcs8.log"
reset_counts
check_logs_for_secrets "scan pem rsa" "tok=$sentinel_tok" -- "$log_dir/pem-rsa.log" >/dev/null && rc=0 || rc=$?
assert_eq "scan pem rsa rc" "$rc" "1"
reset_counts
check_logs_for_secrets "scan pem pkcs8" "tok=$sentinel_tok" -- "$log_dir/pem-pkcs8.log" >/dev/null && rc=0 || rc=$?
assert_eq "scan pem pkcs8 rc" "$rc" "1"

# 5. KEEP_LOGS=1 must retain only explicitly safe metadata (build.log, a3.conf)
#    and strip raw HTTP/TLS/CA outputs and credential-bearing files/dirs.
keep_work="$tmp/keep-work"
mkdir -p "$keep_work/state" "$keep_work/state-reject" "$keep_work/pebble-root"
: >"$keep_work/http01-tap.log"
: >"$keep_work/http01-tap-ready"
: >"$keep_work/http01-tap-timeout"
: >"$keep_work/tap.out"
: >"$keep_work/tap.err"
: >"$keep_work/reject-probe.body"
: >"$keep_work/final-probe.body"
printf '%s\n' "$sentinel_ka" >"$keep_work/served-h.test.out"
printf '%s\n' "$sentinel_ka" >"$keep_work/chain-h1.raw"
printf '%s\n' "$sentinel_ka" >"$keep_work/reject-tls.out"
printf '%s\n' "$sentinel_ka" >"$keep_work/unmanaged.out"
printf '%s\n' "$sentinel_ka" >"$keep_work/pebble-dir.json"
printf '%s\n' "$sentinel_ka" >"$keep_work/.hidden-secret"
: >"$keep_work/tardi-initial.log"
: >"$keep_work/tardi-initial.out"
: >"$keep_work/pebble.log"
: >"$keep_work/stray.key"
: >"$keep_work/build.log"
: >"$keep_work/a3.conf"
a3_work="$keep_work"
KEEP_LOGS=1 cleanup >/dev/null
a3_work=""
for gone in state state-reject pebble-root http01-tap.log http01-tap-ready http01-tap-timeout tap.out tap.err reject-probe.body final-probe.body served-h.test.out chain-h1.raw reject-tls.out unmanaged.out pebble-dir.json .hidden-secret tardi-initial.log tardi-initial.out pebble.log stray.key; do
  tests_run=$((tests_run + 1))
  if [ -e "$keep_work/$gone" ]; then
    echo "FAIL: KEEP_LOGS=1 retained disallowed path $gone" >&2
    tests_failed=$((tests_failed + 1))
  fi
done
for kept in build.log a3.conf; do
  tests_run=$((tests_run + 1))
  if [ ! -e "$keep_work/$kept" ]; then
    echo "FAIL: KEEP_LOGS=1 deleted allowlisted metadata $kept" >&2
    tests_failed=$((tests_failed + 1))
  fi
done

# 6. Tap hold gate fails closed on timeout, holds subsequent same-host requests,
#    and gates release on marker absence + exact live key-auth confirmation.
tap_dir="$tmp/tap-tests"
mkdir -p "$tap_dir"
backend_port="$(free_port)"
tap_hits="$tap_dir/backend-hits"
: >"$tap_hits"
expected_ka="${sentinel_tok}.SYNTH_THUMB_989"

python3 - "$backend_port" "$tap_hits" "$expected_ka" <<'PY' &
import http.server, sys
port, hits_path, ka = int(sys.argv[1]), sys.argv[2], sys.argv[3].encode()
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(hits_path, "a") as f:
            f.write(self.path + "\n")
        self.send_response(200)
        self.send_header("Content-Length", str(len(ka)))
        self.end_headers()
        self.wfile.write(ka)
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer.allow_reuse_address = True
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
PY
backend_pid=$!
stop_pid() { [ -n "${1:-}" ] && kill "$1" 2>/dev/null || true; [ -n "${1:-}" ] && wait "$1" 2>/dev/null || true; }
trap 'stop_pid "${a3_tap_pid:-}"; stop_pid "${backend_pid:-}"; chmod -R u+w "$tmp" 2>/dev/null || true; rm -rf "$tmp"' EXIT

wait_port() {
  local p="$1" i=0
  while [ "$i" -lt 40 ]; do
    python3 -c "import socket; socket.create_connection(('127.0.0.1', ${p}), timeout=0.1).close()" 2>/dev/null && return 0
    i=$((i + 1)); sleep 0.05
  done
  return 1
}
wait_port "$backend_port"

# 6a. Forced hold timeout: neither first nor concurrent second same-host request
#     may forward to backend; timeout marker is written and value-free.
t1_port="$(free_port)"
t1="$tap_dir/timeout"
mkdir -p "$t1"
: >"$t1/tap.log"; : >"$t1/rej.log"
start_http01_tap "127.0.0.1" "$t1_port" "$backend_port" \
  "$t1/tap.log" "hold.test" "$t1/ready" "$t1/release" "$t1/timeout" \
  "$t1/rej-mode" "$t1/rej.log" "$t1/rej-ready" "$t1/rej-release" "$t1/rej-timeout" \
  "0.4" "$t1/tap.out" "$t1/tap.err"
t1_pid="$a3_tap_pid"
wait_port "$t1_port"

curl -s --max-time 3 -o "$t1/r1.body" -w '%{http_code}' -H "Host: hold.test:${t1_port}" \
  "http://127.0.0.1:${t1_port}/.well-known/acme-challenge/${sentinel_tok}" >"$t1/r1.code" &
c1=$!
sleep 0.08
curl -s --max-time 3 -o "$t1/r2.body" -w '%{http_code}' -H "Host: hold.test:${t1_port}" \
  "http://127.0.0.1:${t1_port}/.well-known/acme-challenge/${sentinel_tok}" >"$t1/r2.code" &
c2=$!
wait "$c1" "$c2"
stop_pid "$t1_pid"; a3_tap_pid=""

assert_eq "tap timeout first status" "$(cat "$t1/r1.code")" "504"
assert_eq "tap timeout second status" "$(cat "$t1/r2.code")" "504"
assert_eq "tap timeout marker exists" "$([ -e "$t1/timeout" ] && echo yes || echo no)" "yes"
assert_eq "tap timeout backend hits" "$(wc -l <"$tap_hits" | tr -d '[:space:]')" "0"
assert_eq "tap timeout forwarded count" "$(awk -F'\t' '$3=="forwarded"{c++} END{print c+0}' "$t1/tap.log")" "0"
assert_eq "tap timeout timeout504 count" "$(awk -F'\t' '$3=="timeout504"{c++} END{print c+0}' "$t1/tap.log")" "2"
for f in "$t1/timeout" "$t1/r1.body" "$t1/r2.body" "$t1/tap.out" "$t1/tap.err"; do
  tests_run=$((tests_run + 1))
  if grep -Fq -- "$sentinel_tok" "$f"; then
    echo "FAIL: tap timeout artifact leaked token: $f" >&2
    tests_failed=$((tests_failed + 1))
  fi
done

reset_counts
check_tap_hold_gate "gate timeout" "$t1/timeout" "$backend_port" "hold.test" "/.well-known/acme-challenge/${sentinel_tok}" "$expected_ka" "$t1/final.body" >"$t1/gate.out" 2>&1 && rc=0 || rc=$?
assert_eq "gate timeout rc" "$rc" "1"
assert_eq "gate timeout fail" "$fail" "1"
tests_run=$((tests_run + 1))
if grep -Fq -- "$sentinel_tok" "$t1/gate.out"; then
  echo "FAIL: gate timeout output leaked token" >&2
  tests_failed=$((tests_failed + 1))
fi

# 6b. Normal hold + release before deadline: both concurrent same-host requests
#     are held until release, then forwarded; no timeout marker is written.
: >"$tap_hits"
t2_port="$(free_port)"
t2="$tap_dir/release"
mkdir -p "$t2"
: >"$t2/tap.log"; : >"$t2/rej.log"
start_http01_tap "127.0.0.1" "$t2_port" "$backend_port" \
  "$t2/tap.log" "hold.test" "$t2/ready" "$t2/release" "$t2/timeout" \
  "$t2/rej-mode" "$t2/rej.log" "$t2/rej-ready" "$t2/rej-release" "$t2/rej-timeout" \
  "3.0" "$t2/tap.out" "$t2/tap.err"
t2_pid="$a3_tap_pid"
wait_port "$t2_port"

curl -s --max-time 5 -o "$t2/r1.body" -w '%{http_code}' -H "Host: hold.test:${t2_port}" \
  "http://127.0.0.1:${t2_port}/.well-known/acme-challenge/${sentinel_tok}" >"$t2/r1.code" &
c1=$!
i=0
while [ "$i" -lt 40 ] && [ ! -s "$t2/ready" ]; do i=$((i + 1)); sleep 0.05; done
curl -s --max-time 5 -o "$t2/r2.body" -w '%{http_code}' -H "Host: hold.test:${t2_port}" \
  "http://127.0.0.1:${t2_port}/.well-known/acme-challenge/${sentinel_tok}" >"$t2/r2.code" &
c2=$!
sleep 0.15
assert_eq "tap holds both requests before release" "$(wc -l <"$tap_hits" | tr -d '[:space:]')" "0"

reset_counts
check_tap_hold_gate "gate ok" "$t2/timeout" "$backend_port" "hold.test" "/.well-known/acme-challenge/${sentinel_tok}" "$expected_ka" "$t2/final.body" >/dev/null && rc=0 || rc=$?
assert_eq "gate ok rc" "$rc" "0"
reset_counts
check_tap_hold_gate "gate mismatch" "$t2/timeout" "$backend_port" "hold.test" "/.well-known/acme-challenge/${sentinel_tok}" "WRONG_KA" "$t2/final.body" >"$t2/gate-mis.out" 2>&1 && rc=0 || rc=$?
assert_eq "gate mismatch rc" "$rc" "1"
assert_eq "gate mismatch fail" "$fail" "1"
tests_run=$((tests_run + 1))
if grep -Fq -- "$sentinel_tok" "$t2/gate-mis.out"; then
  echo "FAIL: gate mismatch output leaked token" >&2
  tests_failed=$((tests_failed + 1))
fi

: >"$t2/release"
wait "$c1" "$c2"
stop_pid "$t2_pid"; a3_tap_pid=""
assert_eq "tap release first status" "$(cat "$t2/r1.code")" "200"
assert_eq "tap release second status" "$(cat "$t2/r2.code")" "200"
assert_eq "tap release no timeout marker" "$([ -e "$t2/timeout" ] && echo yes || echo no)" "no"
assert_eq "tap release forwarded both requests" "$(wc -l <"$tap_hits" | tr -d '[:space:]')" "4"

# 6c. Reject-mode forced hold timeout writes reject timeout marker, returns 504,
#     logs timeout504, and records ZERO forced404 entries.
t3_port="$(free_port)"
t3="$tap_dir/rej-timeout"
mkdir -p "$t3"
: >"$t3/tap.log"; : >"$t3/rej.log"; : >"$t3/rej-mode"
start_http01_tap "127.0.0.1" "$t3_port" "$backend_port" \
  "$t3/tap.log" "hold.test" "$t3/ready" "$t3/release" "$t3/timeout" \
  "$t3/rej-mode" "$t3/rej.log" "$t3/rej-ready" "$t3/rej-release" "$t3/rej-timeout" \
  "0.3" "$t3/tap.out" "$t3/tap.err"
t3_pid="$a3_tap_pid"
wait_port "$t3_port"
rej_code="$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' -H "Host: hold.test:${t3_port}" \
  "http://127.0.0.1:${t3_port}/.well-known/acme-challenge/${sentinel_tok}")"
stop_pid "$t3_pid"; a3_tap_pid=""
assert_eq "tap reject timeout status" "$rej_code" "504"
assert_eq "tap reject timeout marker exists" "$([ -e "$t3/rej-timeout" ] && echo yes || echo no)" "yes"
assert_eq "tap reject timeout forced404 count" "$(awk -F'\t' '$3=="forced404"{c++} END{print c+0}' "$t3/rej.log")" "0"
assert_eq "tap reject timeout timeout504 count" "$(awk -F'\t' '$3=="timeout504"{c++} END{print c+0}' "$t3/rej.log")" "1"

# Terminal predicate must fail when timeout occurred after live probe.
reset_counts
check_reject_terminal_evidence "rej terminal timeout" \
  1 1 "$t3/rej.log" "$t3/rej-timeout" 1 "" 0 1 "hold.test" "/.well-known/acme-challenge/${sentinel_tok}" \
  >"$t3/term.out" 2>&1 && rc=0 || rc=$?
assert_eq "rej terminal timeout rc" "$rc" "1"
tests_run=$((tests_run + 1))
if grep -Fq -- "$sentinel_tok" "$t3/term.out"; then
  echo "FAIL: rej terminal timeout leaked token" >&2
  tests_failed=$((tests_failed + 1))
fi

# 6d. Reject-mode release before deadline returns 404 and logs actual forced404
#     (zero timeout504), passing terminal evidence.
t4_port="$(free_port)"
t4="$tap_dir/rej-release"
mkdir -p "$t4"
: >"$t4/tap.log"; : >"$t4/rej.log"; : >"$t4/rej-mode"
start_http01_tap "127.0.0.1" "$t4_port" "$backend_port" \
  "$t4/tap.log" "hold.test" "$t4/ready" "$t4/release" "$t4/timeout" \
  "$t4/rej-mode" "$t4/rej.log" "$t4/rej-ready" "$t4/rej-release" "$t4/rej-timeout" \
  "3.0" "$t4/tap.out" "$t4/tap.err"
t4_pid="$a3_tap_pid"
wait_port "$t4_port"
curl -s --max-time 5 -o /dev/null -w '%{http_code}' -H "Host: hold.test:1111" \
  "http://127.0.0.1:${t4_port}/.well-known/acme-challenge/${sentinel_tok}" >"$t4/r1.code" &
c1=$!
i=0
while [ "$i" -lt 40 ] && [ ! -s "$t4/rej-ready" ]; do i=$((i + 1)); sleep 0.05; done
curl -s --max-time 5 -o /dev/null -w '%{http_code}' -H "Host: hold.test:2222" \
  "http://127.0.0.1:${t4_port}/.well-known/acme-challenge/${sentinel_tok}" >"$t4/r2.code" &
c2=$!
sleep 0.1
: >"$t4/rej-release"
wait "$c1" "$c2"
stop_pid "$t4_pid"; a3_tap_pid=""
stop_pid "$backend_pid"; backend_pid=""

assert_eq "tap reject release first status" "$(cat "$t4/r1.code")" "404"
assert_eq "tap reject release second status" "$(cat "$t4/r2.code")" "404"
assert_eq "tap reject release forced404 count" "$(awk -F'\t' '$3=="forced404"{c++} END{print c+0}' "$t4/rej.log")" "2"
assert_eq "tap reject release timeout504 count" "$(awk -F'\t' '$3=="timeout504"{c++} END{print c+0}' "$t4/rej.log")" "0"

# Multi-perspective requests for the same canonical host/path pass.
reset_counts
check_reject_terminal_evidence "rej terminal ok" \
  1 1 "$t4/rej.log" "$t4/rej-timeout" 1 "" 0 1 "hold.test" "/.well-known/acme-challenge/${sentinel_tok}" \
  >/dev/null && rc=0 || rc=$?
assert_eq "rej terminal ok rc" "$rc" "0"

# Even if forced404 exists, timeout marker present after probe must fail closed.
: >"$t4/rej-timeout-late"
reset_counts
check_reject_terminal_evidence "rej terminal late marker" \
  1 1 "$t4/rej.log" "$t4/rej-timeout-late" 1 "" 0 1 "hold.test" "/.well-known/acme-challenge/${sentinel_tok}" \
  >/dev/null && rc=0 || rc=$?
assert_eq "rej terminal late marker rc" "$rc" "1"

# Missing live key-auth confirmation must fail closed.
reset_counts
check_reject_terminal_evidence "rej terminal ka not ok" \
  1 1 "$t4/rej.log" "$t4/rej-timeout" 0 "" 0 1 "hold.test" "/.well-known/acme-challenge/${sentinel_tok}" \
  >/dev/null && rc=0 || rc=$?
assert_eq "rej terminal ka not ok rc" "$rc" "1"

# Two distinct captured challenge paths must fail (cannot mask fresh challenge).
printf 'hold.test:1111\t/.well-known/acme-challenge/%s\tforced404\nhold.test:1111\t/.well-known/acme-challenge/%s\tforced404\n' \
  "$sentinel_tok" "$sentinel_h2_tok" >"$t4/rej-two-paths.log"
reset_counts
check_reject_terminal_evidence "rej terminal distinct targets" \
  1 1 "$t4/rej-two-paths.log" "$t4/rej-timeout" 1 "" 0 1 "hold.test" "/.well-known/acme-challenge/${sentinel_tok}" \
  >"$t4/two.out" 2>&1 && rc=0 || rc=$?
assert_eq "rej terminal distinct targets rc" "$rc" "1"
for secret in "$sentinel_tok" "$sentinel_h2_tok"; do
  tests_run=$((tests_run + 1))
  if grep -Fq -- "$secret" "$t4/two.out"; then
    echo "FAIL: rej terminal distinct targets leaked token" >&2
    tests_failed=$((tests_failed + 1))
  fi
done

# Single forced404 targeting a different path than the captured held request must fail.
reset_counts
check_reject_terminal_evidence "rej terminal target mismatch" \
  1 1 "$t4/rej.log" "$t4/rej-timeout" 1 "" 0 1 "hold.test" "/.well-known/acme-challenge/${sentinel_h2_tok}" \
  >"$t4/mis.out" 2>&1 && rc=0 || rc=$?
assert_eq "rej terminal target mismatch rc" "$rc" "1"
for secret in "$sentinel_tok" "$sentinel_h2_tok"; do
  tests_run=$((tests_run + 1))
  if grep -Fq -- "$secret" "$t4/mis.out"; then
    echo "FAIL: rej terminal target mismatch leaked token" >&2
    tests_failed=$((tests_failed + 1))
  fi
done

# 7. A4 helper regressions (no Docker/Pebble required).
reset_counts
check_http_status "http status ok" "308" "308" "ctx" >/dev/null && rc=0 || rc=$?
assert_eq "http status ok rc" "$rc" "0"
reset_counts
out_http="$(check_http_status "http status bad" "BAD_${sentinel_tok}" "308" "ctx")" && rc=0 || rc=$?
assert_eq "http status bad rc" "$rc" "1"
tests_run=$((tests_run + 1))
if printf '%s' "$out_http" | grep -Fq -- "$sentinel_tok"; then
  echo "FAIL: check_http_status leaked token" >&2
  tests_failed=$((tests_failed + 1))
fi

# State-dir permission/type/traversal checks.
perm_state="$tmp/perm-state"
mkdir -p "$perm_state/groups/g1/generations/1-0011223344556677"
chmod 700 "$perm_state" "$perm_state/groups" "$perm_state/groups/g1" \
  "$perm_state/groups/g1/generations" "$perm_state/groups/g1/generations/1-0011223344556677"
printf 'k\n' >"$perm_state/account.key"
printf '{}\n' >"$perm_state/account.json"
printf '1-0011223344556677\n\n' >"$perm_state/groups/g1/current"
printf 'k\n' >"$perm_state/groups/g1/generations/1-0011223344556677/leaf.key"
printf 'c\n' >"$perm_state/groups/g1/generations/1-0011223344556677/chain.pem"
printf '{}\n' >"$perm_state/groups/g1/generations/1-0011223344556677/meta.json"
chmod 600 "$perm_state/account.key" "$perm_state/account.json" "$perm_state/groups/g1/current" \
  "$perm_state/groups/g1/generations/1-0011223344556677/leaf.key" \
  "$perm_state/groups/g1/generations/1-0011223344556677/chain.pem" \
  "$perm_state/groups/g1/generations/1-0011223344556677/meta.json"

reset_counts
check_state_dir_permissions "perms valid" "$perm_state" "$perm_state/groups/g1/current" >/dev/null && rc=0 || rc=$?
assert_eq "perms valid rc" "$rc" "0"

chmod 644 "$perm_state/groups/g1/current"
reset_counts
check_state_dir_permissions "perms loose current" "$perm_state" "$perm_state/groups/g1/current" >/dev/null && rc=0 || rc=$?
assert_eq "perms loose current rc" "$rc" "1"
chmod 600 "$perm_state/groups/g1/current"

# Loose intermediate parent dirs must fail.
for parent_dir in "$perm_state/groups" "$perm_state/groups/g1" "$perm_state/groups/g1/generations"; do
  chmod 755 "$parent_dir"
  reset_counts
  check_state_dir_permissions "perms loose parent" "$perm_state" "$perm_state/groups/g1/current" >/dev/null && rc=0 || rc=$?
  assert_eq "perms loose parent $(basename "$parent_dir") rc" "$rc" "1"
  chmod 700 "$parent_dir"
done

# Stray *.tmp outside group_dir must fail (whole state tree scanned).
: >"$perm_state/account.json.tmp"
reset_counts
check_state_dir_permissions "perms stray root tmp" "$perm_state" "$perm_state/groups/g1/current" >/dev/null && rc=0 || rc=$?
assert_eq "perms stray root tmp rc" "$rc" "1"
rm -f "$perm_state/account.json.tmp"

: >"$perm_state/groups/g1/current.tmp"
reset_counts
check_state_dir_permissions "perms stray tmp" "$perm_state" "$perm_state/groups/g1/current" >/dev/null && rc=0 || rc=$?
assert_eq "perms stray tmp rc" "$rc" "1"
rm -f "$perm_state/groups/g1/current.tmp"

# Wrong file type: directory where regular file expected.
mv "$perm_state/account.json" "$perm_state/account.json.bak"
mkdir -p "$perm_state/account.json" && chmod 600 "$perm_state/account.json"
reset_counts
check_state_dir_permissions "perms wrong type dir" "$perm_state" "$perm_state/groups/g1/current" >/dev/null && rc=0 || rc=$?
assert_eq "perms wrong type dir rc" "$rc" "1"
rmdir "$perm_state/account.json" && mv "$perm_state/account.json.bak" "$perm_state/account.json"

# Wrong file type: FIFO where leaf.key expected.
mv "$perm_state/groups/g1/generations/1-0011223344556677/leaf.key" "$tmp/leaf.key.bak"
mkfifo -m 600 "$perm_state/groups/g1/generations/1-0011223344556677/leaf.key"
reset_counts
check_state_dir_permissions "perms wrong type fifo" "$perm_state" "$perm_state/groups/g1/current" >/dev/null && rc=0 || rc=$?
assert_eq "perms wrong type fifo rc" "$rc" "1"
rm -f "$perm_state/groups/g1/generations/1-0011223344556677/leaf.key"
mv "$tmp/leaf.key.bak" "$perm_state/groups/g1/generations/1-0011223344556677/leaf.key"

# Symlink file must fail.
mv "$perm_state/groups/g1/generations/1-0011223344556677/chain.pem" "$tmp/chain.pem.bak"
ln -s "$tmp/chain.pem.bak" "$perm_state/groups/g1/generations/1-0011223344556677/chain.pem"
reset_counts
check_state_dir_permissions "perms symlink file" "$perm_state" "$perm_state/groups/g1/current" >/dev/null && rc=0 || rc=$?
assert_eq "perms symlink file rc" "$rc" "1"
rm -f "$perm_state/groups/g1/generations/1-0011223344556677/chain.pem"
mv "$tmp/chain.pem.bak" "$perm_state/groups/g1/generations/1-0011223344556677/chain.pem"

# Traversal failure inside state_dir must fail closed (skipped as root).
if [ "$(id -u)" -ne 0 ]; then
  mkdir -p "$perm_state/unreadable-dir"
  chmod 000 "$perm_state/unreadable-dir"
  reset_counts
  check_state_dir_permissions "perms traversal fail" "$perm_state" "$perm_state/groups/g1/current" >/dev/null && rc=0 || rc=$?
  assert_eq "perms traversal fail rc" "$rc" "1"
  chmod 700 "$perm_state/unreadable-dir"
  rmdir "$perm_state/unreadable-dir"
fi

# Fingerprint match/mismatch helpers.
fp_key2="$tmp/fp2.key"
fp_crt2="$tmp/fp2.crt"
openssl ecparam -name prime256v1 -genkey -noout -out "$fp_key2" 2>/dev/null
openssl req -x509 -new -key "$fp_key2" -subj "/CN=other.test" -days 1 -out "$fp_crt2" 2>/dev/null
fp1="$(cert_fingerprint_sha256 "$key_dir/leaf.crt")"
fp2="$(cert_fingerprint_sha256 "$fp_crt2")"
reset_counts
check_cert_fingerprint_matches "fp match" "$key_dir/leaf.crt" "$fp1" >/dev/null && rc=0 || rc=$?
assert_eq "fp match rc" "$rc" "0"
reset_counts
check_cert_fingerprint_matches "fp mismatch" "$key_dir/leaf.crt" "$fp2" >/dev/null && rc=0 || rc=$?
assert_eq "fp mismatch rc" "$rc" "1"
reset_counts
check_cert_fingerprint_differs "fp differs ok" "$fp1" "$fp2" >/dev/null && rc=0 || rc=$?
assert_eq "fp differs ok rc" "$rc" "0"
reset_counts
check_cert_fingerprint_differs "fp differs same" "$fp1" "$fp1" >/dev/null && rc=0 || rc=$?
assert_eq "fp differs same rc" "$rc" "1"

# Exact DNS SAN set verification (no regex/dot/suffix/wildcard false positives).
san_dir="$tmp/sans"
mkdir -p "$san_dir"
make_san_cert() {
  local out="$1" san_ext="$2"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "${out}.key" -out "${out}.crt" -days 1 -subj "/CN=one.test" \
    -addext "subjectAltName=${san_ext}" >/dev/null 2>&1
}
make_san_cert "$san_dir/exact" "DNS:one.test,DNS:two.test"
make_san_cert "$san_dir/suffix" "DNS:one.test.evil.test,DNS:two.test"
make_san_cert "$san_dir/dot" "DNS:onex.test,DNS:two.test"
make_san_cert "$san_dir/extra" "DNS:one.test,DNS:two.test,DNS:extra.test"
make_san_cert "$san_dir/wild" "DNS:*.test,DNS:two.test"
make_san_cert "$san_dir/dup" "DNS:one.test,DNS:one.test"

reset_counts
check_cert_exact_sans "san exact order-indep" "$san_dir/exact.crt" "two.test" "ONE.test" >/dev/null && rc=0 || rc=$?
assert_eq "san exact rc" "$rc" "0"
for bad_case in suffix dot extra wild dup; do
  reset_counts
  check_cert_exact_sans "san bad $bad_case" "$san_dir/${bad_case}.crt" "one.test" "two.test" >/dev/null && rc=0 || rc=$?
  assert_eq "san bad $bad_case rc" "$rc" "1"
done
reset_counts
check_cert_exact_sans "san missing" "$san_dir/exact.crt" "one.test" "two.test" "three.test" >/dev/null && rc=0 || rc=$?
assert_eq "san missing rc" "$rc" "1"

# Config rejection helper (expected exit, timeout/signal/exec rejection, reason code, secret scan).
printf 'config validation failed: overlap reason-code-xyz\n' >"$tmp/cfg-clean.out"
printf 'config validation failed: unrelated error\n' >"$tmp/cfg-wrong-reason.out"
printf 'config validation failed: overlap reason-code-xyz %s\n' "$sentinel_tok" >"$tmp/cfg-leak.out"
reset_counts
check_config_rejected "cfg rejected zero rc" 0 "$tmp/cfg-clean.out" "reason-code-xyz" 1 >/dev/null && rc=0 || rc=$?
assert_eq "cfg rejected zero rc" "$rc" "1"
for bad_rc in 124 126 127 137 142 2; do
  reset_counts
  check_config_rejected "cfg rejected rc=$bad_rc" "$bad_rc" "$tmp/cfg-clean.out" "reason-code-xyz" 1 >/dev/null && rc=0 || rc=$?
  assert_eq "cfg rejected rc=$bad_rc" "$rc" "1"
done
reset_counts
check_config_rejected "cfg rejected wrong reason" 1 "$tmp/cfg-wrong-reason.out" "reason-code-xyz" 1 >/dev/null && rc=0 || rc=$?
assert_eq "cfg rejected wrong reason rc" "$rc" "1"
reset_counts
check_config_rejected "cfg rejected clean" 1 "$tmp/cfg-clean.out" "reason-code-xyz" 1 "tok=$sentinel_tok" >/dev/null && rc=0 || rc=$?
assert_eq "cfg rejected clean rc" "$rc" "0"
reset_counts
check_config_rejected "cfg rejected leak" 1 "$tmp/cfg-leak.out" "reason-code-xyz" 1 "tok=$sentinel_tok" >/dev/null && rc=0 || rc=$?
assert_eq "cfg rejected leak rc" "$rc" "1"
reset_counts
check_config_rejected "cfg rejected empty secret" 1 "$tmp/cfg-clean.out" "reason-code-xyz" 1 "tok=" >/dev/null && rc=0 || rc=$?
assert_eq "cfg rejected empty secret rc" "$rc" "1"

# Secret scanning regressions: raw private key samples, empty secret rejection, gen2 tokens & derived auths.
sec_dir="$tmp/sec-gen2"
mkdir -p "$sec_dir"
openssl ecparam -name prime256v1 -genkey -noout -out "$sec_dir/acct.key" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$sec_dir/leaf.key" 2>/dev/null
acct_sample="$(private_key_secret_sample "$sec_dir/acct.key")"
leaf_sample="$(private_key_secret_sample "$sec_dir/leaf.key")"
gen2_tok_h1="GEN2_TOK_H1_SENTINEL_990"
gen2_tok_h2="GEN2_TOK_H2_SENTINEL_990"
printf 'h1.test:1234\t/.well-known/acme-challenge/%s\tforwarded\nh2.test:1234\t/.well-known/acme-challenge/%s\tforwarded\n' \
  "$gen2_tok_h1" "$gen2_tok_h2" >"$sec_dir/tap-gen2.log"
gen2_extracted="$(extract_tap_tokens_and_auths "gen2" "$sec_dir/tap-gen2.log" "$sec_dir/acct.key" "h1.test" "h2.test")"
gen2_ka_h2="$(printf '%s\n' "$gen2_extracted" | awk -F= '/gen2_h2\.test_ka1=/{print $2}')"
assert_eq "gen2 derived ka nonempty" "$([ -n "$gen2_ka_h2" ] && echo yes || echo no)" "yes"

printf 'leaked raw acct %s\n' "$acct_sample" >"$sec_dir/leak-acct.log"
printf 'leaked raw leaf %s\n' "$leaf_sample" >"$sec_dir/leak-leaf.log"
printf 'leaked gen2 tok %s\n' "$gen2_tok_h2" >"$sec_dir/leak-g2tok.log"
printf 'leaked gen2 ka %s\n' "$gen2_ka_h2" >"$sec_dir/leak-g2ka.log"
printf 'clean log\n' >"$sec_dir/clean.log"

reset_counts
check_logs_for_secrets "scan empty secret rejected" "empty=" -- "$sec_dir/clean.log" >/dev/null && rc=0 || rc=$?
assert_eq "scan empty secret rejected rc" "$rc" "1"
reset_counts
check_logs_for_secrets "scan raw acct leak" "acct=$acct_sample" -- "$sec_dir/leak-acct.log" >/dev/null && rc=0 || rc=$?
assert_eq "scan raw acct leak rc" "$rc" "1"
reset_counts
check_logs_for_secrets "scan raw leaf leak" "leaf=$leaf_sample" -- "$sec_dir/leak-leaf.log" >/dev/null && rc=0 || rc=$?
assert_eq "scan raw leaf leak rc" "$rc" "1"
reset_counts
check_logs_for_secrets "scan gen2 tok leak" "g2tok=$gen2_tok_h2" -- "$sec_dir/leak-g2tok.log" >/dev/null && rc=0 || rc=$?
assert_eq "scan gen2 tok leak rc" "$rc" "1"
reset_counts
check_logs_for_secrets "scan gen2 ka leak" "g2ka=$gen2_ka_h2" -- "$sec_dir/leak-g2ka.log" >/dev/null && rc=0 || rc=$?
assert_eq "scan gen2 ka leak rc" "$rc" "1"

# Malformed HTTP/1.x response classifier must never emit raw peer-controlled bytes.
malformed_sentinel="SENTINEL_PEER_RAW_990"
malformed_out="$(printf 'HTTP/1.1 500 %s\r\nContent-Length: %d\r\n\r\n%s' "$malformed_sentinel" "${#malformed_sentinel}" "$malformed_sentinel" | classify_h1_response "acme-a4-ok" 2>&1)" && rc=0 || rc=$?
assert_eq "classify malformed rc" "$rc" "1"
tests_run=$((tests_run + 1))
if printf '%s' "$malformed_out" | grep -Fq -- "$malformed_sentinel"; then
  echo "FAIL: classify_h1_response leaked sentinel raw response bytes" >&2
  tests_failed=$((tests_failed + 1))
fi
ok_resp_out="$(printf 'HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nacme-a4-ok' | classify_h1_response "acme-a4-ok" "acme-a4-reloaded" 2>&1)" && rc=0 || rc=$?
assert_eq "classify valid rc" "$rc" "0"
assert_eq "classify valid out" "$ok_resp_out" "ok"

# Plaintext rejected & no-cert-presented helpers:
#   - closed port -> FAIL for both
#   - hung server (TCP accept, no reply) -> FAIL for both
#   - plaintext HTTP/1.1 200 -> FAIL for plaintext check
#   - clean TCP EOF close -> PASS for plaintext check
#   - actual TLS alert -> PASS for both
#   - real TLS cert presented -> FAIL for no-cert check
pt_http_port="$(free_port)"
pt_close_port="$(free_port)"
pt_eof_port="$(free_port)"
pt_hung_port="$(free_port)"
pt_tls_port="$(free_port)"
pt_closed_port="$(free_port)"

python3 - "$pt_http_port" "$pt_close_port" "$pt_eof_port" "$pt_hung_port" "$pt_tls_port" "$san_dir/exact.crt" "$san_dir/exact.key" <<'PY' &
import socket, ssl, sys, threading, time
p_http, p_alert, p_eof, p_hung, p_tls = [int(x) for x in sys.argv[1:6]]
cert_p, key_p = sys.argv[6], sys.argv[7]
stop = threading.Event()
def make_srv(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(8)
    s.settimeout(0.2)
    return s
def serve_payload(port, payload):
    s = make_srv(port)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except socket.timeout:
            continue
        try:
            c.settimeout(1)
            c.recv(1024)
            if payload:
                c.sendall(payload)
        except OSError:
            pass
        finally:
            c.close()
    s.close()
def serve_hang(port):
    s = make_srv(port)
    held = []
    while not stop.is_set():
        try:
            c, _ = s.accept()
            held.append(c)
        except socket.timeout:
            continue
    for c in held:
        c.close()
    s.close()
def serve_tls(port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_p, key_p)
    s = make_srv(port)
    while not stop.is_set():
        try:
            c, _ = s.accept()
        except socket.timeout:
            continue
        try:
            with ctx.wrap_socket(c, server_side=True) as tls:
                tls.recv(16)
        except OSError:
            pass
    s.close()
threads = [
    threading.Thread(target=serve_payload, args=(p_http, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")),
    threading.Thread(target=serve_payload, args=(p_alert, b"\x15\x03\x03\x00\x02\x02\x28")),
    threading.Thread(target=serve_payload, args=(p_eof, b"")),
    threading.Thread(target=serve_hang, args=(p_hung,)),
    threading.Thread(target=serve_tls, args=(p_tls,)),
]
for t in threads:
    t.start()
stop.wait(10)
PY
pt_pid=$!
stop_pt() { kill "$pt_pid" 2>/dev/null || true; wait "$pt_pid" 2>/dev/null || true; }
wait_port "$pt_http_port"
wait_port "$pt_close_port"
wait_port "$pt_eof_port"
wait_port "$pt_hung_port"
wait_port "$pt_tls_port"

reset_counts
check_plaintext_rejected "pt rejected fail on http" "$pt_http_port" "example.test" >/dev/null && rc=0 || rc=$?
assert_eq "pt rejected fail on http rc" "$rc" "1"
reset_counts
check_plaintext_rejected "pt rejected fail on closed port" "$pt_closed_port" "example.test" >/dev/null && rc=0 || rc=$?
assert_eq "pt rejected fail on closed rc" "$rc" "1"
reset_counts
check_plaintext_rejected "pt rejected fail on hang timeout" "$pt_hung_port" "example.test" >/dev/null && rc=0 || rc=$?
assert_eq "pt rejected fail on hang rc" "$rc" "1"
reset_counts
check_plaintext_rejected "pt rejected pass on eof" "$pt_eof_port" "example.test" >/dev/null && rc=0 || rc=$?
assert_eq "pt rejected pass on eof rc" "$rc" "0"
reset_counts
check_plaintext_rejected "pt rejected pass on tls alert" "$pt_close_port" "example.test" >/dev/null && rc=0 || rc=$?
assert_eq "pt rejected pass on tls alert rc" "$rc" "0"

reset_counts
check_no_cert_presented "nc fail on closed port" "$pt_closed_port" "example.test" "$tmp/nc1.out" "$tmp/nc1.err" >/dev/null && rc=0 || rc=$?
assert_eq "nc fail on closed port rc" "$rc" "1"
reset_counts
check_no_cert_presented "nc fail on cert presented" "$pt_tls_port" "one.test" "$tmp/nc2.out" "$tmp/nc2.err" >/dev/null && rc=0 || rc=$?
assert_eq "nc fail on cert presented rc" "$rc" "1"
reset_counts
check_no_cert_presented "nc pass on tls alert" "$pt_close_port" "example.test" "$tmp/nc3.out" "$tmp/nc3.err" >/dev/null && rc=0 || rc=$?
assert_eq "nc pass on tls alert rc" "$rc" "0"
reset_counts
check_no_cert_presented "nc fail on hung server" "$pt_hung_port" "example.test" "$tmp/nc4.out" "$tmp/nc4.err" >/dev/null && rc=0 || rc=$?
assert_eq "nc fail on hung server rc" "$rc" "1"
stop_pt

# Shared `all` mode subprocess isolation & cleanup lifecycle regression.
life_dir="$tmp/lifecycle"
mkdir -p "$life_dir/results"
life_a3_work="$life_dir/a3-work"
life_a4_work="$life_dir/a4-work"
life_a5_work="$life_dir/a5-work"
(
  results_dir="$life_dir/results"
  # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
  run_a3() {
    mkdir -p "$life_a3_work"
    a3_work="$life_a3_work"
    bad "a3: early fail" "simulated failure"
    return
  }
  # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
  run_a4() {
    if [ -e "$life_a3_work" ]; then
      bad "a4: saw leaked a3 work dir" "a3 cleanup did not run before a4"
    else
      ok "a4: a3 work dir already cleaned up"
    fi
    mkdir -p "$life_a4_work"
    a3_work="$life_a4_work"
    ok "a4: mock ok"
  }
  # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
  run_a5() {
    mkdir -p "$life_a5_work"
    a3_work="$life_a5_work"
    exit 42
  }
  # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
  run_a6() {
    if [ -e "$life_a4_work" ] || [ -e "$life_a5_work" ]; then
      bad "a6: saw leaked prior work dir" "cleanup failed after previous mode"
    else
      ok "a6: prior work dirs cleaned up"
    fi
  }
  reset_counts
  run_all_modes "2026-12-30T00:00:00Z" >/dev/null
  printf '%s\t%s\n' "$pass" "$fail" >"$life_dir/counts"
)
IFS=$'\t' read -r life_pass life_fail <"$life_dir/counts"
assert_eq "lifecycle a3 dir deleted" "$([ -e "$life_a3_work" ] && echo yes || echo no)" "no"
assert_eq "lifecycle a4 dir deleted" "$([ -e "$life_a4_work" ] && echo yes || echo no)" "no"
assert_eq "lifecycle a5 dir deleted" "$([ -e "$life_a5_work" ] && echo yes || echo no)" "no"
assert_eq "lifecycle pass count" "$life_pass" "3"
assert_eq "lifecycle fail count" "$life_fail" "2"

# KEEP_LOGS=1 must keep a4.conf and delete a4 credential-bearing artifacts.
keep_a4="$tmp/keep-a4"
mkdir -p "$keep_a4/gen1-backup" "$keep_a4/state-badperm"
: >"$keep_a4/a4.conf"
: >"$keep_a4/build.log"
: >"$keep_a4/manual.key"
: >"$keep_a4/manual.crt"
: >"$keep_a4/metrics-gen1.txt"
: >"$keep_a4/metrics-gen2.txt"
: >"$keep_a4/tardi-gen1.log"
a3_work="$keep_a4"
KEEP_LOGS=1 cleanup >/dev/null
a3_work=""
for gone in gen1-backup state-badperm manual.key manual.crt metrics-gen1.txt metrics-gen2.txt tardi-gen1.log; do
  tests_run=$((tests_run + 1))
  if [ -e "$keep_a4/$gone" ]; then
    echo "FAIL: KEEP_LOGS=1 retained disallowed a4 path $gone" >&2
    tests_failed=$((tests_failed + 1))
  fi
done
for kept in build.log a4.conf; do
  tests_run=$((tests_run + 1))
  if [ ! -e "$keep_a4/$kept" ]; then
    echo "FAIL: KEEP_LOGS=1 deleted allowlisted a4 metadata $kept" >&2
    tests_failed=$((tests_failed + 1))
  fi
done

# Durable generation staging regressions (PR #990 review).
stage_root="$tmp/stage-durable"
mkdir -p "$stage_root/src" "$stage_root/dst-parent" "$stage_root/src-sym" "$stage_root/src-miss"
printf 'leaf-key-bytes\n' >"$stage_root/src/leaf.key"
printf 'chain-pem-bytes\n' >"$stage_root/src/chain.pem"
printf '{"id":"gen2"}\n' >"$stage_root/src/meta.json"
chmod 644 "$stage_root/src/leaf.key" "$stage_root/src/chain.pem" "$stage_root/src/meta.json"

stage_out="$(stage_generation_durable "$stage_root/src" "$stage_root/dst-parent/gen2")" && rc=0 || rc=$?
assert_eq "stage durable valid rc" "$rc" "0"
assert_eq "stage durable valid out" "$stage_out" "ok"
assert_eq "stage durable dir mode" "$(file_mode_octal "$stage_root/dst-parent/gen2")" "700"
assert_eq "stage durable leaf mode" "$(file_mode_octal "$stage_root/dst-parent/gen2/leaf.key")" "600"
assert_eq "stage durable chain mode" "$(file_mode_octal "$stage_root/dst-parent/gen2/chain.pem")" "600"
assert_eq "stage durable meta mode" "$(file_mode_octal "$stage_root/dst-parent/gen2/meta.json")" "600"
assert_eq "stage durable content match" "$(cat "$stage_root/dst-parent/gen2/meta.json")" '{"id":"gen2"}'
assert_eq "stage durable no stray tmp" "$(find "$stage_root/dst-parent" -name '*.tmp*' | wc -l | tr -d '[:space:]')" "0"

# Refuse overwrite of existing destination.
stage_out="$(stage_generation_durable "$stage_root/src" "$stage_root/dst-parent/gen2")" && rc=0 || rc=$?
assert_eq "stage durable refuse overwrite rc" "$rc" "1"
assert_eq "stage durable refuse overwrite out" "$stage_out" "dst_exists"

# Refuse symlink inside source generation directory.
cp "$stage_root/src/chain.pem" "$stage_root/src/meta.json" "$stage_root/src-sym/"
ln -s "$stage_root/src/leaf.key" "$stage_root/src-sym/leaf.key"
stage_out="$(stage_generation_durable "$stage_root/src-sym" "$stage_root/dst-parent/gen-sym")" && rc=0 || rc=$?
assert_eq "stage durable refuse symlink rc" "$rc" "1"
assert_eq "stage durable refuse symlink out" "$stage_out" "src_symlink_rejected"
assert_eq "stage durable symlink left no dst" "$([ -e "$stage_root/dst-parent/gen-sym" ] && echo yes || echo no)" "no"

# Refuse missing required file.
cp "$stage_root/src/chain.pem" "$stage_root/src-miss/"
stage_out="$(stage_generation_durable "$stage_root/src-miss" "$stage_root/dst-parent/gen-miss")" && rc=0 || rc=$?
assert_eq "stage durable refuse missing rc" "$rc" "1"
assert_eq "stage durable refuse missing out" "$stage_out" "missing_leaf.key"
assert_eq "stage durable missing left no dst" "$([ -e "$stage_root/dst-parent/gen-miss" ] && echo yes || echo no)" "no"

# Stale submode JSON & inconsistent aggregation regressions (PR #990 review).
agg_dir="$tmp/agg-stale"
mkdir -p "$agg_dir/results"
head_sha="$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)"
cat >"$agg_dir/results/a3-results.json" <<JSON
{"schema_version":1,"mode":"a3","outcome":"pass","source_sha":"${head_sha}","started_at":"2026-12-30T00:00:00Z","pass":1,"fail":0,"cases":[{"name":"stale-pass","status":"pass","detail":""}]}
JSON
printf '<testsuite name="stale"/>\n' >"$agg_dir/results/a3-results.junit.xml"
(
  results_dir="$agg_dir/results"
  # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
  run_a3() { exit 9; }
  reset_counts
  run_mode_subprocess a3 "2026-12-30T01:00:00Z" >/dev/null && s_rc=0 || s_rc=$?
  printf '%s\t%s\t%s\n' "$s_rc" "$pass" "$fail" >"$agg_dir/stale-counts"
)
IFS=$'\t' read -r agg_rc agg_pass agg_fail <"$agg_dir/stale-counts"
assert_eq "stale json rc nonzero" "$([ "$agg_rc" -ne 0 ] && echo yes || echo no)" "yes"
assert_eq "stale json pass count zero" "$agg_pass" "0"
assert_eq "stale json fail count one" "$agg_fail" "1"
assert_eq "stale json deleted" "$([ -e "$agg_dir/results/a3-results.json" ] && echo yes || echo no)" "no"
assert_eq "stale junit deleted" "$([ -e "$agg_dir/results/a3-results.junit.xml" ] && echo yes || echo no)" "no"

# Wrong source_sha, wrong mode, empty cases, and mismatched totals must fail validation.
run_agg_case() {
  local label="$1" json_payload="$2"
  local case_dir="$agg_dir/$label"
  mkdir -p "$case_dir"
  (
    results_dir="$case_dir"
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a3() { printf '%s\n' "$json_payload" >"$results_dir/a3-results.json"; }
    reset_counts
    # Override write_results to preserve the injected malformed payload.
    write_results() { :; }
    run_mode_subprocess a3 "2026-12-30T01:00:00Z" >/dev/null && c_rc=0 || c_rc=$?
    printf '%s\t%s\t%s\n' "$c_rc" "$pass" "$fail" >"$case_dir/counts"
  )
  IFS=$'\t' read -r c_rc c_pass c_fail <"$case_dir/counts"
  assert_eq "agg reject $label rc" "$([ "$c_rc" -ne 0 ] && echo yes || echo no)" "yes"
  assert_eq "agg reject $label pass" "$c_pass" "0"
  assert_eq "agg reject $label fail" "$c_fail" "1"
}
run_agg_case "wrong-sha" '{"schema_version":1,"mode":"a3","outcome":"pass","source_sha":"deadbeef","started_at":"2026-12-30T01:00:00Z","pass":1,"fail":0,"cases":[{"name":"x","status":"pass","detail":""}]}'
run_agg_case "wrong-mode" "{\"schema_version\":1,\"mode\":\"a4\",\"outcome\":\"pass\",\"source_sha\":\"${head_sha}\",\"started_at\":\"2026-12-30T01:00:00Z\",\"pass\":1,\"fail\":0,\"cases\":[{\"name\":\"x\",\"status\":\"pass\",\"detail\":\"\"}]}"
run_agg_case "empty-cases" "{\"schema_version\":1,\"mode\":\"a3\",\"outcome\":\"pass\",\"source_sha\":\"${head_sha}\",\"started_at\":\"2026-12-30T01:00:00Z\",\"pass\":0,\"fail\":0,\"cases\":[]}"
run_agg_case "bad-totals" "{\"schema_version\":1,\"mode\":\"a3\",\"outcome\":\"pass\",\"source_sha\":\"${head_sha}\",\"started_at\":\"2026-12-30T01:00:00Z\",\"pass\":2,\"fail\":0,\"cases\":[{\"name\":\"x\",\"status\":\"pass\",\"detail\":\"\"}]}"
run_agg_case "bad-outcome" "{\"schema_version\":1,\"mode\":\"a3\",\"outcome\":\"fail\",\"source_sha\":\"${head_sha}\",\"started_at\":\"2026-12-30T01:00:00Z\",\"pass\":1,\"fail\":0,\"cases\":[{\"name\":\"x\",\"status\":\"pass\",\"detail\":\"\"}]}"
run_agg_case "wrong-started-at" "{\"schema_version\":1,\"mode\":\"a3\",\"outcome\":\"pass\",\"source_sha\":\"${head_sha}\",\"started_at\":\"2026-12-29T00:00:00Z\",\"pass\":1,\"fail\":0,\"cases\":[{\"name\":\"x\",\"status\":\"pass\",\"detail\":\"\"}]}"

# write_results emits explicit h3_evidence field.
h3_meta_dir="$tmp/h3-meta"
mkdir -p "$h3_meta_dir"
(
  results_dir="$h3_meta_dir"
  mode="a4"
  h3_evidence_status="unavailable_no_h3_curl"
  h3_evidence_detail="synthetic"
  reset_counts
  ok "a4: synthetic" >/dev/null
  write_results "2026-12-30T02:00:00Z" >/dev/null
)
h3_status_out="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["h3_evidence"]["status"])' "$h3_meta_dir/a4-results.json")"
assert_eq "write_results h3_evidence status" "$h3_status_out" "unavailable_no_h3_curl"

# `all` mode aggregation must preserve validated A4 h3_evidence (PR #990 review).
run_all_h3_case() {
  local label="$1" want_status="$2" want_detail="$3" a4_rc="${4:-0}"
  local case_dir="$tmp/all-h3-$label"
  mkdir -p "$case_dir/results"
  (
    results_dir="$case_dir/results"
    mode="all"
    h3_evidence_status="not_applicable"
    h3_evidence_detail=""
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a3() { ok "a3: ok"; }
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a4() {
      h3_evidence_status="$want_status"
      h3_evidence_detail="$want_detail"
      if [ "$a4_rc" -ne 0 ]; then
        bad "a4: h3 required" "$want_detail"
        write_results "2026-12-30T03:00:00Z" >/dev/null
        exit "$a4_rc"
      fi
      ok "a4: ok"
    }
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a5() {
      h3_evidence_status="$want_status"
      h3_evidence_detail="$want_detail"
      ok "a5: ok"
    }
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a6() {
      h3_evidence_status="$want_status"
      h3_evidence_detail="$want_detail"
      ok "a6: ok"
    }
    reset_counts
    run_all_modes "2026-12-30T03:00:00Z" >/dev/null
    write_results "2026-12-30T03:00:00Z" >/dev/null
  )
  local got_status="" got_detail=""
  got_status="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["h3_evidence"]["status"])' "$case_dir/results/all-results.json")"
  got_detail="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["h3_evidence"]["detail"], end="")' "$case_dir/results/all-results.json")"
  assert_eq "all h3 $label status" "$got_status" "$want_status"
  assert_eq "all h3 $label detail" "$got_detail" "$want_detail"
}
run_all_h3_case "verified" "verified" "live HTTP/3 probes verified gen1, gen2, and manual SNI" 0
run_all_h3_case "unavailable" "unavailable_no_h3_curl" $'no curl\tavailable' 0
run_all_h3_case "missing-required-nonzero" "missing_required" "ACME_REQUIRE_H3=1 but no HTTP/3-capable curl binary found" 7

# Missing, invalid, or crashed A4 h3_evidence must fail aggregation and not report not_applicable.
run_a4_h3_reject_case() {
  local label="$1" json_payload="$2"
  local case_dir="$tmp/all-h3-rej-$label"
  mkdir -p "$case_dir/results"
  (
    results_dir="$case_dir/results"
    mode="all"
    h3_evidence_status="not_applicable"
    h3_evidence_detail=""
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a4() {
      if [ -n "$json_payload" ]; then
        printf '%s\n' "$json_payload" >"$results_dir/a4-results.json"
      else
        exit 9
      fi
    }
    write_results() { :; }
    reset_counts
    run_mode_subprocess a4 "2026-12-30T03:00:00Z" >/dev/null && c_rc=0 || c_rc=$?
    printf '%s\t%s\t%s\t%s\n' "$c_rc" "$pass" "$fail" "$h3_evidence_status" >"$case_dir/out"
  )
  local c_rc="" c_pass="" c_fail="" c_h3=""
  IFS=$'\t' read -r c_rc c_pass c_fail c_h3 <"$case_dir/out"
  assert_eq "agg a4 h3 reject $label rc" "$([ "$c_rc" -ne 0 ] && echo yes || echo no)" "yes"
  assert_eq "agg a4 h3 reject $label pass" "$c_pass" "0"
  assert_eq "agg a4 h3 reject $label fail" "$c_fail" "1"
  assert_eq "agg a4 h3 reject $label status" "$c_h3" "failed"
}
run_a4_h3_reject_case "missing-field" "{\"schema_version\":1,\"mode\":\"a4\",\"outcome\":\"pass\",\"source_sha\":\"${head_sha}\",\"started_at\":\"2026-12-30T03:00:00Z\",\"pass\":1,\"fail\":0,\"cases\":[{\"name\":\"x\",\"status\":\"pass\",\"detail\":\"\"}]}"
run_a4_h3_reject_case "invalid-status" "{\"schema_version\":1,\"mode\":\"a4\",\"outcome\":\"pass\",\"source_sha\":\"${head_sha}\",\"started_at\":\"2026-12-30T03:00:00Z\",\"h3_evidence\":{\"status\":\"bogus\",\"detail\":\"\"},\"pass\":1,\"fail\":0,\"cases\":[{\"name\":\"x\",\"status\":\"pass\",\"detail\":\"\"}]}"
run_a4_h3_reject_case "crashed-no-json" ""

# `all` mode aggregation must preserve separate A4 and A5 H3 statuses (PR #991 review).
run_all_a4_a5_h3_case() {
  local label="$1" a4_st="$2" a5_st="$3" want_top="$4" a5_mode="${5:-normal}"
  local case_dir="$tmp/all-a4-a5-h3-$label"
  mkdir -p "$case_dir/results"
  (
    results_dir="$case_dir/results"
    mode="all"
    h3_evidence_status="not_applicable"
    h3_evidence_detail=""
    h3_evidence_a4_status="not_applicable"
    h3_evidence_a4_detail=""
    h3_evidence_a5_status="not_applicable"
    h3_evidence_a5_detail=""
    h3_evidence_a6_status="not_applicable"
    h3_evidence_a6_detail=""
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a3() { ok "a3: ok"; }
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a4() {
      h3_evidence_status="$a4_st"
      h3_evidence_detail="a4-$a4_st"
      ok "a4: ok"
    }
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a5() {
      case "$a5_mode" in
        crash) exit 9 ;;
        missing_h3)
          printf '{"schema_version":1,"mode":"a5","outcome":"pass","source_sha":"%s","started_at":"2026-12-30T03:00:00Z","pass":1,"fail":0,"cases":[{"name":"x","status":"pass","detail":""}]}\n' "$head_sha" >"$results_dir/a5-results.json"
          write_results() { :; }
          ;;
        invalid_h3)
          printf '{"schema_version":1,"mode":"a5","outcome":"pass","source_sha":"%s","started_at":"2026-12-30T03:00:00Z","h3_evidence":{"status":"bogus","detail":""},"pass":1,"fail":0,"cases":[{"name":"x","status":"pass","detail":""}]}\n' "$head_sha" >"$results_dir/a5-results.json"
          write_results() { :; }
          ;;
        *)
          h3_evidence_status="$a5_st"
          h3_evidence_detail="a5-$a5_st"
          ok "a5: ok"
          ;;
      esac
    }
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a6() {
      h3_evidence_status="verified"
      h3_evidence_detail="a6-verified"
      ok "a6: ok"
    }
    reset_counts
    run_all_modes "2026-12-30T03:00:00Z" >/dev/null
    write_results "2026-12-30T03:00:00Z" >/dev/null
  )
  local got_top="" got_a4="" got_a5="" got_fail=""
  IFS=$'\t' read -r got_top got_a4 got_a5 got_fail < <(python3 - "$case_dir/results/all-results.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
by = d["h3_evidence_by_mode"]
print(f"{d['h3_evidence']['status']}\t{by['a4']['status']}\t{by['a5']['status']}\t{d['fail']}")
PY
)
  assert_eq "all a4+a5 h3 $label top" "$got_top" "$want_top"
  assert_eq "all a4+a5 h3 $label a4" "$got_a4" "$a4_st"
  assert_eq "all a4+a5 h3 $label a5" "$got_a5" "$a5_st"
  if [ "$a5_mode" != "normal" ]; then
    assert_eq "all a4+a5 h3 $label fail>0" "$([ "$got_fail" -gt 0 ] && echo yes || echo no)" "yes"
  fi
}
run_all_a4_a5_h3_case "both-verified" "verified" "verified" "verified" "normal"
run_all_a4_a5_h3_case "a4-ver-a5-unavail" "verified" "unavailable_no_h3_curl" "unavailable_no_h3_curl" "normal"
run_all_a4_a5_h3_case "a4-ver-a5-failed" "verified" "failed" "failed" "normal"
run_all_a4_a5_h3_case "a4-ver-a5-crashed" "verified" "failed" "failed" "crash"
run_all_a4_a5_h3_case "a4-ver-a5-missing" "verified" "failed" "failed" "missing_h3"
run_all_a4_a5_h3_case "a4-ver-a5-invalid" "verified" "failed" "failed" "invalid_h3"

# `all` mode aggregation must preserve A6 H3 status (PR #992 review).
run_all_a4_a5_a6_h3_case() {
  local label="$1" a6_st="$2" want_top="$3" a6_mode="${4:-normal}"
  local case_dir="$tmp/all-a4-a5-a6-h3-$label"
  mkdir -p "$case_dir/results"
  (
    results_dir="$case_dir/results"
    mode="all"
    h3_evidence_status="not_applicable"
    h3_evidence_detail=""
    h3_evidence_a4_status="not_applicable"
    h3_evidence_a4_detail=""
    h3_evidence_a5_status="not_applicable"
    h3_evidence_a5_detail=""
    h3_evidence_a6_status="not_applicable"
    h3_evidence_a6_detail=""
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a3() { ok "a3: ok"; }
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a4() {
      h3_evidence_status="verified"
      h3_evidence_detail="a4-verified"
      ok "a4: ok"
    }
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a5() {
      h3_evidence_status="verified"
      h3_evidence_detail="a5-verified"
      ok "a5: ok"
    }
    # shellcheck disable=SC2329 # invoked indirectly by run_mode_subprocess
    run_a6() {
      case "$a6_mode" in
        crash) exit 9 ;;
        missing_h3)
          printf '{"schema_version":1,"mode":"a6","outcome":"pass","source_sha":"%s","started_at":"2026-12-30T03:00:00Z","pass":1,"fail":0,"cases":[{"name":"x","status":"pass","detail":""}]}\n' "$head_sha" >"$results_dir/a6-results.json"
          write_results() { :; }
          ;;
        invalid_h3)
          printf '{"schema_version":1,"mode":"a6","outcome":"pass","source_sha":"%s","started_at":"2026-12-30T03:00:00Z","h3_evidence":{"status":"bogus","detail":""},"pass":1,"fail":0,"cases":[{"name":"x","status":"pass","detail":""}]}\n' "$head_sha" >"$results_dir/a6-results.json"
          write_results() { :; }
          ;;
        *)
          h3_evidence_status="$a6_st"
          h3_evidence_detail="a6-$a6_st"
          ok "a6: ok"
          ;;
      esac
    }
    reset_counts
    run_all_modes "2026-12-30T03:00:00Z" >/dev/null
    write_results "2026-12-30T03:00:00Z" >/dev/null
  )
  local got_top="" got_a6="" got_fail=""
  IFS=$'\t' read -r got_top got_a6 got_fail < <(python3 - "$case_dir/results/all-results.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
by = d["h3_evidence_by_mode"]
print(f"{d['h3_evidence']['status']}\t{by['a6']['status']}\t{d['fail']}")
PY
)
  assert_eq "all a4+a5+a6 h3 $label top" "$got_top" "$want_top"
  assert_eq "all a4+a5+a6 h3 $label a6" "$got_a6" "$a6_st"
  if [ "$a6_mode" != "normal" ]; then
    assert_eq "all a4+a5+a6 h3 $label fail>0" "$([ "$got_fail" -gt 0 ] && echo yes || echo no)" "yes"
  fi
}
run_all_a4_a5_a6_h3_case "all-verified" "verified" "verified" "normal"
run_all_a4_a5_a6_h3_case "a6-unavail" "unavailable_no_h3_curl" "unavailable_no_h3_curl" "normal"
run_all_a4_a5_a6_h3_case "a6-failed" "failed" "failed" "normal"
run_all_a4_a5_a6_h3_case "a6-crashed" "failed" "failed" "crash"
run_all_a4_a5_a6_h3_case "a6-missing" "failed" "failed" "missing_h3"
run_all_a4_a5_a6_h3_case "a6-invalid" "failed" "failed" "invalid_h3"

# a5_proxy_stat & a5_check_serialized_worker regressions (PR #991 review):
# missing/truncated/invalid stats MUST fail nonzero and never silently return 0.
stats_dir="$tmp/a5-stats"
mkdir -p "$stats_dir"
printf '%s' '{"new_order_posts": 3, "max_concurrent_new_orders": 1, "outage_attempts": 0, "bool_field": true, "neg_field": -1, "str_field": "2"}' >"$stats_dir/valid.json"
printf '%s' '{"new_order_posts": 3' >"$stats_dir/truncated.json"
printf '%s' '[]' >"$stats_dir/array.json"
printf '%s' '{"new_order_posts": 0, "max_concurrent_new_orders": 0}' >"$stats_dir/zero.json"
printf '%s' '{"new_order_posts": 3, "max_concurrent_new_orders": 2}' >"$stats_dir/overlap.json"

stat_out="$(a5_proxy_stat "$stats_dir/valid.json" new_order_posts 2>/dev/null)" && rc=0 || rc=$?
assert_eq "a5_proxy_stat valid pos rc" "$rc" "0"
assert_eq "a5_proxy_stat valid pos val" "$stat_out" "3"
stat_out="$(a5_proxy_stat "$stats_dir/valid.json" outage_attempts 2>/dev/null)" && rc=0 || rc=$?
assert_eq "a5_proxy_stat valid zero rc" "$rc" "0"
assert_eq "a5_proxy_stat valid zero val" "$stat_out" "0"

for bad_spec in \
  "missing:$stats_dir/does-not-exist.json:new_order_posts" \
  "truncated:$stats_dir/truncated.json:new_order_posts" \
  "array:$stats_dir/array.json:new_order_posts" \
  "missing_field:$stats_dir/valid.json:nonexistent" \
  "bool:$stats_dir/valid.json:bool_field" \
  "negative:$stats_dir/valid.json:neg_field" \
  "string:$stats_dir/valid.json:str_field"; do
  IFS=: read -r b_label b_path b_field <<<"$bad_spec"
  a5_proxy_stat "$b_path" "$b_field" >/dev/null 2>&1 && rc=0 || rc=$?
  assert_eq "a5_proxy_stat rejects $b_label" "$([ "$rc" -ne 0 ] && echo yes || echo no)" "yes"
done

run_serial_case() {
  local label="$1" path="$2" want_rc="$3"
  (
    reset_counts
    a5_check_serialized_worker "serial:$label" "$path" >/dev/null
  ) && rc=0 || rc=$?
  assert_eq "a5_check_serialized_worker $label rc" "$rc" "$want_rc"
}
run_serial_case "valid" "$stats_dir/valid.json" "0"
run_serial_case "missing" "$stats_dir/does-not-exist.json" "1"
run_serial_case "truncated" "$stats_dir/truncated.json" "1"
run_serial_case "zero_orders" "$stats_dir/zero.json" "1"
run_serial_case "overlap" "$stats_dir/overlap.json" "1"

# a5_stop_pid_within_deadline regressions (PR #991 review):
# must enforce monotonic deadline, validate child exit status against Tardigrade's
# SIGTERM contract (exit 0), and never hang on SIGTERM-ignoring or slow children.
# Invoke directly in the parent shell (not inside $(...)) so wait() reaps the child.
sleep 10 &
fast_pid=$!
a5_stop_pid_within_deadline "$fast_pid" 3 "143" >/dev/null && rc=0 || rc=$?
fast_out="$a5_shutdown_status"
assert_eq "a5_stop fast-term-143 rc" "$rc" "0"
assert_eq "a5_stop fast-term-143 within_deadline" "$(printf '%s' "$fast_out" | grep -q 'exited=1 timed_out=0 wait_rc=143 status_ok=1 .*within_deadline=1' && echo yes || echo no)" "yes"
assert_eq "a5_stop fast-term-143 dead" "$(kill -0 "$fast_pid" 2>/dev/null && echo alive || echo dead)" "dead"

sleep 10 &
raw_term_pid=$!
a5_stop_pid_within_deadline "$raw_term_pid" 3 >/dev/null && rc=0 || rc=$?
raw_term_out="$a5_shutdown_status"
assert_eq "a5_stop default-rejects-143 rc" "$rc" "1"
assert_eq "a5_stop default-rejects-143 status" "$(printf '%s' "$raw_term_out" | grep -q 'exited=1 timed_out=0 wait_rc=143 status_ok=0 .*within_deadline=0' && echo yes || echo no)" "yes"
assert_eq "a5_stop default-rejects-143 dead" "$(kill -0 "$raw_term_pid" 2>/dev/null && echo alive || echo dead)" "dead"

bash -c "trap 'exit 0' TERM; sleep 10 & wait \$!" &
graceful_pid=$!
sleep 0.1
a5_stop_pid_within_deadline "$graceful_pid" 3 >/dev/null && rc=0 || rc=$?
graceful_out="$a5_shutdown_status"
assert_eq "a5_stop graceful-0 rc" "$rc" "0"
assert_eq "a5_stop graceful-0 within_deadline" "$(printf '%s' "$graceful_out" | grep -q 'exited=1 timed_out=0 wait_rc=0 status_ok=1 .*within_deadline=1' && echo yes || echo no)" "yes"
assert_eq "a5_stop graceful-0 dead" "$(kill -0 "$graceful_pid" 2>/dev/null && echo alive || echo dead)" "dead"

bash -c "trap 'exit 42' TERM; sleep 10 & wait \$!" &
badexit_pid=$!
sleep 0.1
a5_stop_pid_within_deadline "$badexit_pid" 3 >/dev/null && rc=0 || rc=$?
badexit_out="$a5_shutdown_status"
assert_eq "a5_stop exit-42 rc" "$rc" "1"
assert_eq "a5_stop exit-42 status" "$(printf '%s' "$badexit_out" | grep -q 'exited=1 timed_out=0 wait_rc=42 status_ok=0 .*within_deadline=0' && echo yes || echo no)" "yes"
assert_eq "a5_stop exit-42 dead" "$(kill -0 "$badexit_pid" 2>/dev/null && echo alive || echo dead)" "dead"

bash -c "trap 'kill -ABRT \$\$' TERM; sleep 10 & wait \$!" &
abort_pid=$!
sleep 0.1
a5_stop_pid_within_deadline "$abort_pid" 3 >/dev/null && rc=0 || rc=$?
abort_out="$a5_shutdown_status"
assert_eq "a5_stop sigabrt rc" "$rc" "1"
assert_eq "a5_stop sigabrt status" "$(printf '%s' "$abort_out" | grep -q 'exited=1 timed_out=0 wait_rc=134 status_ok=0 .*within_deadline=0' && echo yes || echo no)" "yes"
assert_eq "a5_stop sigabrt dead" "$(kill -0 "$abort_pid" 2>/dev/null && echo alive || echo dead)" "dead"

bash -c "trap '' TERM; while true; do sleep 1; done" &
ign_pid=$!
sleep 0.1
t0="$(python3 -c 'import time; print(f"{time.monotonic():.3f}")')"
a5_stop_pid_within_deadline "$ign_pid" 0.6 >/dev/null && rc=0 || rc=$?
ign_out="$a5_shutdown_status"
ign_bounded="$(python3 -c 'import sys,time; print("yes" if (time.monotonic()-float(sys.argv[1]))<2.5 else "no")' "$t0")"
assert_eq "a5_stop ignore-term rc" "$rc" "1"
assert_eq "a5_stop ignore-term timed_out" "$(printf '%s' "$ign_out" | grep -q 'exited=0 timed_out=1 .*within_deadline=0' && echo yes || echo no)" "yes"
assert_eq "a5_stop ignore-term bounded" "$ign_bounded" "yes"
assert_eq "a5_stop ignore-term dead" "$(kill -0 "$ign_pid" 2>/dev/null && echo alive || echo dead)" "dead"

bash -c "trap 'sleep 5; exit 0' TERM; while true; do sleep 1; done" &
slow_pid=$!
sleep 0.1
t0="$(python3 -c 'import time; print(f"{time.monotonic():.3f}")')"
a5_stop_pid_within_deadline "$slow_pid" 0.6 >/dev/null && rc=0 || rc=$?
slow_out="$a5_shutdown_status"
slow_bounded="$(python3 -c 'import sys,time; print("yes" if (time.monotonic()-float(sys.argv[1]))<2.5 else "no")' "$t0")"
assert_eq "a5_stop slow-term rc" "$rc" "1"
assert_eq "a5_stop slow-term timed_out" "$(printf '%s' "$slow_out" | grep -q 'exited=0 timed_out=1 .*within_deadline=0' && echo yes || echo no)" "yes"
assert_eq "a5_stop slow-term bounded" "$slow_bounded" "yes"
assert_eq "a5_stop slow-term dead" "$(kill -0 "$slow_pid" 2>/dev/null && echo alive || echo dead)" "dead"

# Delayed rejected-reload regression (PR #990 review):
# hold_rejected_reload MUST wait for the NEW rejection log event while keeping
# both H1 and H2 connections open, rather than sleeping 0.6s and exiting early.
rej_dir="$tmp/rej-reload"
mkdir -p "$rej_dir"
rej_port="$(free_port)"
rej_log="$rej_dir/tardi.log"
rej_cert="$rej_dir/srv.crt"
rej_key="$rej_dir/srv.key"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$rej_key" -out "$rej_cert" -days 2 \
  -subj "/CN=one.test" -addext "subjectAltName=DNS:one.test,DNS:two.test" \
  >/dev/null 2>&1

start_mock_rej_server() {
  local mode_arg="$1" log_arg="$2" ready_arg="$3" delay_s="$4"
  python3 - "$rej_port" "$rej_cert" "$rej_key" "$mode_arg" "$log_arg" "$ready_arg" "$delay_s" <<'PY' >/dev/null 2>&1 &
import os, signal, socket, ssl, struct, sys, threading, time

port = int(sys.argv[1])
cert_p, key_p = sys.argv[2], sys.argv[3]
behavior, log_path, ready_path = sys.argv[4], sys.argv[5], sys.argv[6]
delay_s = float(sys.argv[7])
stop = threading.Event()
h2_preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

def h2_frame(ftype, flags, sid, payload):
    return struct.pack("!I", len(payload))[1:] + bytes([ftype, flags]) + struct.pack("!I", sid & 0x7FFFFFFF) + payload

def recv_exact(conn, n):
    out = bytearray()
    while len(out) < n:
        ch = conn.recv(n - len(out))
        if not ch:
            return None
        out.extend(ch)
    return bytes(out)

def on_sighup(_sig, _frame):
    def emit():
        time.sleep(delay_s)
        msg = None
        if behavior == "delayed_match":
            msg = b"2026-12-30 rejected: EXPECTED_REJ_REASON\n"
        elif behavior == "wrong_reason":
            msg = b"2026-12-30 rejected: DIFFERENT_REASON\n"
        if msg is not None:
            with open(log_path, "ab") as f:
                f.write(msg)
                f.flush()
    threading.Thread(target=emit, daemon=True).start()

signal.signal(signal.SIGHUP, on_sighup)

def handle_h1(tls):
    buf = bytearray()
    body = b"acme-a4-reloaded"
    resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode() + body
    while not stop.is_set():
        ch = tls.recv(4096)
        if not ch:
            return
        buf.extend(ch)
        while b"\r\n\r\n" in buf:
            idx = buf.index(b"\r\n\r\n")
            del buf[:idx + 4]
            tls.sendall(resp)

def handle_h2(tls):
    pref = recv_exact(tls, len(h2_preface))
    if pref != h2_preface:
        return
    tls.sendall(h2_frame(4, 0, 0, b""))
    body = b"acme-a4-reloaded"
    # HPACK literal indexed :status 200 (0x88)
    hblock = b"\x88"
    while not stop.is_set():
        hdr = recv_exact(tls, 9)
        if hdr is None:
            return
        length = int.from_bytes(hdr[0:3], "big")
        ftype, flags = hdr[3], hdr[4]
        sid = int.from_bytes(hdr[5:9], "big") & 0x7FFFFFFF
        payload = recv_exact(tls, length) if length else b""
        if ftype == 4 and not (flags & 1):
            tls.sendall(h2_frame(4, 1, 0, b""))
        elif ftype == 6 and not (flags & 1):
            tls.sendall(h2_frame(6, 1, 0, payload))
        elif ftype == 1 and (flags & 1):
            tls.sendall(h2_frame(1, 0x04, sid, hblock))
            tls.sendall(h2_frame(0, 0x01, sid, body))

def handle_conn(raw, ctx):
    try:
        with ctx.wrap_socket(raw, server_side=True) as tls:
            tls.settimeout(8)
            alpn = tls.selected_alpn_protocol()
            if alpn == "h2":
                handle_h2(tls)
            else:
                handle_h1(tls)
    except OSError:
        pass

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(cert_p, key_p)
ctx.set_alpn_protocols(["h2", "http/1.1"])
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(16)
srv.settimeout(0.2)
with open(ready_path, "w") as rf:
    rf.write("ready\n")
try:
    while not stop.is_set():
        try:
            c, _ = srv.accept()
        except socket.timeout:
            continue
        except InterruptedError:
            continue
        threading.Thread(target=handle_conn, args=(c, ctx), daemon=True).start()
finally:
    srv.close()
PY
  echo $!
}

wait_file() {
  local f="$1" i=0
  while [ "$i" -lt 40 ]; do
    [ -s "$f" ] && return 0
    i=$((i + 1)); sleep 0.05
  done
  return 1
}

# 1. Delayed matching event (0.9s > old 0.6s sleep): must wait and succeed with rejected_seen=1.
: >"$rej_log"
printf '2026-12-30 pre-existing: EXPECTED_REJ_REASON\n' >>"$rej_log"
rej_pre_bytes="$(wc -c <"$rej_log" | tr -d '[:space:]')"
rej_ready="$rej_dir/ready1"
rej_pid="$(start_mock_rej_server delayed_match "$rej_log" "$rej_ready" 0.9)"
wait_file "$rej_ready"
t0="$(python3 -c 'import time; print(f"{time.monotonic():.3f}")')"
rej_res="$(run_a4_live_rotation_python \
  "$rej_port" "one.test" "two.test" "one.test" \
  "$rej_cert" "$rej_cert" "$rej_pid" "$rej_cert" "$rej_cert" \
  "$rej_dir/mock.conf" "$rej_dir/mock.pid" "$rej_dir/current" "g2" "g1" \
  "hold_rejected_reload" "$rej_log" "$rej_pre_bytes" "EXPECTED_REJ_REASON" "3.0")" && rc=0 || rc=$?
elapsed_ok="$(python3 -c 'import sys,time; t0=float(sys.argv[1]); print("yes" if (time.monotonic()-t0)>=0.8 else "no")' "$t0")"
kill "$rej_pid" 2>/dev/null || true; wait "$rej_pid" 2>/dev/null || true
assert_eq "delayed reject rc" "$rc" "0"
assert_eq "delayed reject waited" "$elapsed_ok" "yes"
assert_eq "delayed reject saw event" "$(printf '%s' "$rej_res" | grep -q '^errors=0 rejected_seen=1 ' && echo yes || echo no)" "yes"

# 2. Missing event (even though pre-offset log contained EXPECTED_REJ_REASON!): must fail.
: >"$rej_log"
printf '2026-12-30 pre-existing: EXPECTED_REJ_REASON\n' >>"$rej_log"
rej_pre_bytes="$(wc -c <"$rej_log" | tr -d '[:space:]')"
rej_port="$(free_port)"
rej_ready="$rej_dir/ready2"
rej_pid="$(start_mock_rej_server missing "$rej_log" "$rej_ready" 0.1)"
wait_file "$rej_ready"
rej_res="$(run_a4_live_rotation_python \
  "$rej_port" "one.test" "two.test" "one.test" \
  "$rej_cert" "$rej_cert" "$rej_pid" "$rej_cert" "$rej_cert" \
  "$rej_dir/mock.conf" "$rej_dir/mock.pid" "$rej_dir/current" "g2" "g1" \
  "hold_rejected_reload" "$rej_log" "$rej_pre_bytes" "EXPECTED_REJ_REASON" "0.6")" && rc=0 || rc=$?
kill "$rej_pid" 2>/dev/null || true; wait "$rej_pid" 2>/dev/null || true
assert_eq "missing reject rc" "$rc" "1"
assert_eq "missing reject timeout" "$(printf '%s' "$rej_res" | grep -q 'rejected_seen=0 first=rejection_event_timeout' && echo yes || echo no)" "yes"

# 3. Wrong reason written after pre-offset: must fail.
: >"$rej_log"
printf '2026-12-30 pre-existing: EXPECTED_REJ_REASON\n' >>"$rej_log"
rej_pre_bytes="$(wc -c <"$rej_log" | tr -d '[:space:]')"
rej_port="$(free_port)"
rej_ready="$rej_dir/ready3"
rej_pid="$(start_mock_rej_server wrong_reason "$rej_log" "$rej_ready" 0.1)"
wait_file "$rej_ready"
rej_res="$(run_a4_live_rotation_python \
  "$rej_port" "one.test" "two.test" "one.test" \
  "$rej_cert" "$rej_cert" "$rej_pid" "$rej_cert" "$rej_cert" \
  "$rej_dir/mock.conf" "$rej_dir/mock.pid" "$rej_dir/current" "g2" "g1" \
  "hold_rejected_reload" "$rej_log" "$rej_pre_bytes" "EXPECTED_REJ_REASON" "0.6")" && rc=0 || rc=$?
kill "$rej_pid" 2>/dev/null || true; wait "$rej_pid" 2>/dev/null || true
assert_eq "wrong reject rc" "$rc" "1"
assert_eq "wrong reject timeout" "$(printf '%s' "$rej_res" | grep -q 'rejected_seen=0 first=rejection_event_timeout' && echo yes || echo no)" "yes"

# run_a5_pinned_renewal_python H2 post-rotation regressions (PR #991 review):
# PING-only survival must NOT pass if post-rotation H2 requests fail or fresh H2 serves old cert.
a5_h2_dir="$tmp/a5-h2-mock"
mkdir -p "$a5_h2_dir"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$a5_h2_dir/c1.key" -out "$a5_h2_dir/c1.pem" -days 2 \
  -subj "/CN=a5.test" -addext "subjectAltName=DNS:a5.test" >/dev/null 2>&1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$a5_h2_dir/c2.key" -out "$a5_h2_dir/c2.pem" -days 2 \
  -subj "/CN=a5.test" -addext "subjectAltName=DNS:a5.test" >/dev/null 2>&1
cat "$a5_h2_dir/c1.pem" "$a5_h2_dir/c2.pem" >"$a5_h2_dir/trust.pem"
a5_fp1="$(openssl x509 -in "$a5_h2_dir/c1.pem" -noout -fingerprint -sha256 | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')"

run_a5_h2_mock_case() {
  local mode_arg="$1" want_rc="$2" want_pat="$3"
  local cdir="$a5_h2_dir/$mode_arg"
  mkdir -p "$cdir"
  local mport=""
  mport="$(free_port)"
  printf '0\n' >"$cdir/clock"
  printf '{"new_order_posts": 1}\n' >"$cdir/stats.json"
  : >"$cdir/tardi.log"
  python3 - "$mport" "$a5_h2_dir/c1.pem" "$a5_h2_dir/c1.key" "$a5_h2_dir/c2.pem" "$a5_h2_dir/c2.key" \
    "$cdir/clock" "$cdir/ready" "$cdir/release" "$cdir/srv_ready" "$mode_arg" <<'PY' >/dev/null 2>&1 &
import os, socket, ssl, struct, sys, threading, time

port = int(sys.argv[1])
c1_p, c1_k, c2_p, c2_k = sys.argv[2:6]
clock_p, ready_p, rel_p, srv_ready_p, behavior = sys.argv[6:11]
stop = threading.Event()
rotated = threading.Event()
h2_preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

def make_ctx(cert_p, key_p):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert_p, key_p)
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    return ctx

ctx1 = make_ctx(c1_p, c1_k)
ctx2 = make_ctx(c2_p, c2_k)

def h2_frame(ftype, flags, sid, payload):
    return struct.pack("!I", len(payload))[1:] + bytes([ftype, flags]) + struct.pack("!I", sid & 0x7FFFFFFF) + payload

def recv_exact(conn, n):
    out = bytearray()
    while len(out) < n:
        ch = conn.recv(n - len(out))
        if not ch:
            return None
        out.extend(ch)
    return bytes(out)

def watch_files():
    while not stop.is_set():
        try:
            if not os.path.exists(ready_p) and os.path.exists(clock_p):
                if open(clock_p).read().strip() == "123":
                    open(ready_p, "w").write("a5.test\t/.well-known/acme-challenge/tok\n")
            if not rotated.is_set() and os.path.exists(rel_p):
                rotated.set()
        except Exception:
            pass
        time.sleep(0.02)

def handle_h1(tls):
    body = b"acme-a5-ok"
    resp = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode() + body
    buf = bytearray()
    while not stop.is_set():
        ch = tls.recv(4096)
        if not ch:
            return
        buf.extend(ch)
        while b"\r\n\r\n" in buf:
            idx = buf.index(b"\r\n\r\n")
            del buf[:idx + 4]
            tls.sendall(resp)

def handle_h2(tls, is_held):
    if recv_exact(tls, len(h2_preface)) != h2_preface:
        return
    tls.sendall(h2_frame(4, 0, 0, b""))
    body = b"acme-a5-ok"
    while not stop.is_set():
        hdr = recv_exact(tls, 9)
        if hdr is None:
            return
        length = int.from_bytes(hdr[0:3], "big")
        ftype, flags = hdr[3], hdr[4]
        sid = int.from_bytes(hdr[5:9], "big") & 0x7FFFFFFF
        payload = recv_exact(tls, length) if length else b""
        if ftype == 4 and not (flags & 1):
            tls.sendall(h2_frame(4, 1, 0, b""))
        elif ftype == 6 and not (flags & 1):
            tls.sendall(h2_frame(6, 1, 0, payload))
        elif ftype == 1 and (flags & 1):
            if is_held and rotated.is_set():
                if behavior == "ping_only_rst":
                    tls.sendall(h2_frame(3, 0, sid, struct.pack("!I", 2)))
                    continue
                if behavior == "ping_only_goaway":
                    tls.sendall(h2_frame(7, 0, 0, struct.pack("!II", sid, 0)))
                    return
                if behavior == "ping_only_500":
                    tls.sendall(h2_frame(1, 0x04, sid, b"\x8e"))
                    tls.sendall(h2_frame(0, 0x01, sid, b"err"))
                    continue
            tls.sendall(h2_frame(1, 0x04, sid, b"\x88"))
            tls.sendall(h2_frame(0, 0x01, sid, body))

def handle_conn(raw):
    try:
        # Wrap with ctx1, pick ctx2 for new post-rotation conns (except fresh_h2_old_cert h2).
        is_rot_conn = rotated.is_set()
        use_ctx = ctx2 if is_rot_conn else ctx1
        if is_rot_conn and behavior == "fresh_h2_old_cert":
            # Peek ClientHello ALPN to serve ctx2 to H1 and ctx1 to H2.
            peek = raw.recv(1024, socket.MSG_PEEK)
            if b"\x02h2" in peek:
                use_ctx = ctx1
        with use_ctx.wrap_socket(raw, server_side=True) as tls:
            tls.settimeout(8)
            is_held = not is_rot_conn
            if tls.selected_alpn_protocol() == "h2":
                handle_h2(tls, is_held)
            else:
                handle_h1(tls)
    except OSError:
        pass

threading.Thread(target=watch_files, daemon=True).start()
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(16)
srv.settimeout(0.2)
open(srv_ready_p, "w").write("ready\n")
try:
    while not stop.is_set():
        try:
            c, _ = srv.accept()
        except socket.timeout:
            continue
        threading.Thread(target=handle_conn, args=(c,), daemon=True).start()
finally:
    stop.set()
    srv.close()
PY
  local mpid=$!
  wait_file "$cdir/srv_ready"
  local mres="" mrc=0
  mres="$(run_a5_pinned_renewal_python \
    "$mport" "a5.test" "$a5_h2_dir/trust.pem" "$mpid" \
    "$a5_fp1" "$cdir/clock" "123" \
    "$cdir/ready" "$cdir/release" "$cdir/timeout" \
    "$cdir/tardi.log" "$cdir/stats.json" "0")" || mrc=$?
  kill "$mpid" 2>/dev/null || true
  wait "$mpid" 2>/dev/null || true
  assert_eq "a5 h2 mock $mode_arg rc" "$mrc" "$want_rc"
  assert_eq "a5 h2 mock $mode_arg match" "$(printf '%s' "$mres" | grep -q "$want_pat" && echo yes || echo no)" "yes"
}
run_a5_h2_mock_case "ok" "0" "^ok=1 "
run_a5_h2_mock_case "ping_only_rst" "1" "h2_held_post_rst_stream"
run_a5_h2_mock_case "ping_only_500" "1" "h2_held_post_bad_status:500"
run_a5_h2_mock_case "ping_only_goaway" "1" "h2_held_post_goaway"
run_a5_h2_mock_case "fresh_h2_old_cert" "1" "fresh_h2_fp_mismatch"

# PR #992 review regressions: check_no_cert_presented ALPN/absent-SNI/leaked-cert/timeout,
# check_mixed_alpn_negotiates, and a6 secret sample strictness.
a6_helper_dir="$tmp/a6-helpers"
mkdir -p "$a6_helper_dir"
a6_mock_port="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"
python3 - "$a6_mock_port" "$a6_helper_dir/mock.ready" <<'PY' &
import socket, sys, time
port, ready = int(sys.argv[1]), sys.argv[2]
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(16)
open(ready, "w").write("ok\n")
try:
    while True:
        c, _ = srv.accept()
        c.close()
except OSError:
    pass
PY
a6_mock_pid=$!
wait_file "$a6_helper_dir/mock.ready"

# Fake openssl binary to deterministically test exit-code/cert-leak/ALPN edge cases.
a6_fake_bin="$a6_helper_dir/bin"
mkdir -p "$a6_fake_bin"
cat >"$a6_fake_bin/openssl" <<'EOF'
#!/usr/bin/env bash
if [ "$1" = "s_client" ]; then
  case "${A6_FAKE_OPENSSL_MODE:-}" in
    timeout) exit 124 ;;
    leak_nonzero)
      echo "-----BEGIN CERTIFICATE-----"
      echo "MIIBFAKE=="
      echo "-----END CERTIFICATE-----"
      echo "verify error:num=18:self signed certificate" >&2
      exit 1
      ;;
    alert_acme_tls1)
      # Require -alpn acme-tls/1 to be forwarded
      echo "$*" | grep -q -- "-alpn acme-tls/1" || exit 2
      echo "alert no application protocol" >&2
      exit 1
      ;;
    alert_nosni)
      # Require -noservername and NO -servername
      echo "$*" | grep -q -- "-noservername" || exit 2
      echo "$*" | grep -q -- "-servername" && exit 2
      echo "tlsv1 alert unrecognized name" >&2
      exit 1
      ;;
    mixed_h2_ok)
      echo "ALPN protocol: h2"
      exit 0
      ;;
    mixed_wrong_alpn)
      echo "ALPN protocol: acme-tls/1"
      exit 0
      ;;
  esac
fi
exec /opt/homebrew/bin/openssl "$@"
EOF
# Use real openssl path found on this system inside the fake wrapper.
real_openssl_bin="$(command -v openssl)"
sed -i.bak "s|/opt/homebrew/bin/openssl|${real_openssl_bin}|g" "$a6_fake_bin/openssl"
chmod +x "$a6_fake_bin/openssl"

reset_counts
A6_FAKE_OPENSSL_MODE=timeout PATH="$a6_fake_bin:$PATH" \
  check_no_cert_presented "a6 nc timeout" "$a6_mock_port" "alpha.a6.test" "$a6_helper_dir/t.out" "$a6_helper_dir/t.err" "acme-tls/1" "-tls1_3" >/dev/null && rc=0 || rc=$?
assert_eq "a6 nc timeout rc" "$rc" "1"

reset_counts
A6_FAKE_OPENSSL_MODE=leak_nonzero PATH="$a6_fake_bin:$PATH" \
  check_no_cert_presented "a6 nc leak nonzero" "$a6_mock_port" "alpha.a6.test" "$a6_helper_dir/l.out" "$a6_helper_dir/l.err" "acme-tls/1" "-tls1_3" >/dev/null && rc=0 || rc=$?
assert_eq "a6 nc leak nonzero rc" "$rc" "1"

reset_counts
A6_FAKE_OPENSSL_MODE=alert_acme_tls1 PATH="$a6_fake_bin:$PATH" \
  check_no_cert_presented "a6 nc alert acme-tls/1" "$a6_mock_port" "alpha.a6.test" "$a6_helper_dir/a.out" "$a6_helper_dir/a.err" "acme-tls/1" "-tls1_3" >/dev/null && rc=0 || rc=$?
assert_eq "a6 nc alert acme-tls/1 rc" "$rc" "0"

reset_counts
A6_FAKE_OPENSSL_MODE=alert_nosni PATH="$a6_fake_bin:$PATH" \
  check_no_cert_presented "a6 nc alert nosni" "$a6_mock_port" "" "$a6_helper_dir/n.out" "$a6_helper_dir/n.err" "acme-tls/1" "-tls1_3" >/dev/null && rc=0 || rc=$?
assert_eq "a6 nc alert nosni rc" "$rc" "0"

reset_counts
A6_FAKE_OPENSSL_MODE=mixed_h2_ok PATH="$a6_fake_bin:$PATH" \
  check_mixed_alpn_negotiates "a6 mixed h2 ok" "$a6_mock_port" "alpha.a6.test" "$a6_helper_dir/mock.ready" "h2" "h2,acme-tls/1" "" "$a6_helper_dir/m1.out" "$a6_helper_dir/m1.err" >/dev/null && rc=0 || rc=$?
assert_eq "a6 mixed h2 ok rc" "$rc" "0"

reset_counts
A6_FAKE_OPENSSL_MODE=mixed_wrong_alpn PATH="$a6_fake_bin:$PATH" \
  check_mixed_alpn_negotiates "a6 mixed wrong alpn" "$a6_mock_port" "alpha.a6.test" "$a6_helper_dir/mock.ready" "h2" "h2,acme-tls/1" "" "$a6_helper_dir/m2.out" "$a6_helper_dir/m2.err" >/dev/null && rc=0 || rc=$?
assert_eq "a6 mixed wrong alpn rc" "$rc" "1"

# Live mixed-ALPN fingerprint mismatch check against real TLS socket.
python3 - "$a6_helper_dir" "$a6_mock_port" <<'PY'
import subprocess, sys
d = sys.argv[1]
cfg = f"{d}/ext.cnf"
open(cfg, "w").write("[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=alpha.a6.test\n[v3]\nsubjectAltName=DNS:alpha.a6.test\n")
subprocess.check_call(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", f"{d}/k.pem", "-out", f"{d}/c.pem", "-days", "1", "-config", cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
PY
a6_real_fp="$(cert_fingerprint_sha256 "$a6_helper_dir/c.pem")"
a6_tls_port="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"
python3 - "$a6_tls_port" "$a6_helper_dir/c.pem" "$a6_helper_dir/k.pem" "$a6_helper_dir/tls.ready" <<'PY' &
import socket, ssl, sys
port, cert, key, ready = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.set_alpn_protocols(["h2", "http/1.1"])
ctx.load_cert_chain(certfile=cert, keyfile=key)
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(8)
open(ready, "w").write("ok\n")
try:
    while True:
        c, _ = srv.accept()
        try:
            with ctx.wrap_socket(c, server_side=True) as tls:
                tls.read(1)
        except Exception:
            pass
except OSError:
    pass
PY
a6_tls_pid=$!
wait_file "$a6_helper_dir/tls.ready"
reset_counts
check_mixed_alpn_negotiates "a6 live mixed h2 matching fp" "$a6_tls_port" "alpha.a6.test" "$a6_helper_dir/c.pem" "h2" "h2,acme-tls/1" "$a6_real_fp" "$a6_helper_dir/ml1.out" "$a6_helper_dir/ml1.err" >/dev/null && rc=0 || rc=$?
assert_eq "a6 live mixed h2 matching fp rc" "$rc" "0"
reset_counts
check_mixed_alpn_negotiates "a6 live mixed h2 wrong fp" "$a6_tls_port" "alpha.a6.test" "$a6_helper_dir/c.pem" "h2" "h2,acme-tls/1" "00:11:22:33" "$a6_helper_dir/ml2.out" "$a6_helper_dir/ml2.err" >/dev/null && rc=0 || rc=$?
assert_eq "a6 live mixed h2 wrong fp rc" "$rc" "1"
kill "$a6_tls_pid" "$a6_mock_pid" 2>/dev/null || true
wait "$a6_tls_pid" "$a6_mock_pid" 2>/dev/null || true

# Missing key sample and leaked challenge token must each fail check_logs_for_secrets.
printf 'clean log line\n' >"$a6_helper_dir/clean.log"
printf 'oops token=super-secret-a6-tok leaked\n' >"$a6_helper_dir/leaked.log"
reset_counts
check_logs_for_secrets "a6 missing key sample fails" \
  "gamma leaf key=$(private_key_secret_sample "$a6_helper_dir/does-not-exist.key" || true)" \
  -- "$a6_helper_dir/clean.log" >/dev/null && rc=0 || rc=$?
assert_eq "a6 missing key sample rc" "$rc" "1"
reset_counts
check_logs_for_secrets "a6 leaked token fails" \
  "http01 token 1=super-secret-a6-tok" \
  -- "$a6_helper_dir/leaked.log" >/dev/null && rc=0 || rc=$?
assert_eq "a6 leaked token rc" "$rc" "1"

# RFC 8737 DER extension parser: valid critical extension passes, wrong SAN & non-critical fail.
python3 - "$a6_helper_dir" <<'PY'
import hashlib, subprocess, sys
d = sys.argv[1]
digest = hashlib.sha256(b"key-auth-sample").hexdigest()
for name, san, crit in [
    ("valid", "alpha.a6.test", "critical,"),
    ("wrong_san", "beta.a6.test", "critical,"),
    ("not_crit", "alpha.a6.test", ""),
]:
    cnf = f"{d}/r8737-{name}.cnf"
    open(cnf, "w").write(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n"
        f"[dn]\nCN={san}\n"
        f"[v3]\nsubjectAltName=DNS:{san}\n"
        f"1.3.6.1.5.5.7.1.31={crit}DER:04:20:{digest}\n"
    )
    subprocess.check_call(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", f"{d}/r8737-{name}.key", "-out", f"{d}/r8737-{name}.der",
         "-outform", "DER", "-days", "1", "-config", cnf],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
PY
got_digest="$(a6_verify_challenge_cert_der "$a6_helper_dir/r8737-valid.der" "alpha.a6.test" 2>/dev/null)" && rc=0 || rc=$?
assert_eq "a6 r8737 valid rc" "$rc" "0"
assert_eq "a6 r8737 valid digest len" "${#got_digest}" "64"
a6_verify_challenge_cert_der "$a6_helper_dir/r8737-wrong_san.der" "alpha.a6.test" >/dev/null 2>&1 && rc=0 || rc=$?
assert_eq "a6 r8737 wrong san rc" "$rc" "1"
a6_verify_challenge_cert_der "$a6_helper_dir/r8737-not_crit.der" "alpha.a6.test" >/dev/null 2>&1 && rc=0 || rc=$?
assert_eq "a6 r8737 non-critical rc" "$rc" "1"

# Raw TLS-ALPN-01 token leak must fail independently of its SHA-256 acmeIdentifier hex digest.
a6_raw_tok="raw-tls-alpn01-secret-token-value-1234567890"
a6_raw_ka="${a6_raw_tok}.fakeThumbprintValueABCDEF"
a6_raw_digest="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())' "$a6_raw_ka")"
printf 'diagnostic line token=%s\n' "$a6_raw_tok" >"$a6_helper_dir/leaked-alpn-raw.log"
reset_counts
check_logs_for_secrets "a6 digest-only misses raw token" \
  "alpha acmeIdentifier=$a6_raw_digest" \
  -- "$a6_helper_dir/leaked-alpn-raw.log" >/dev/null && rc=0 || rc=$?
assert_eq "a6 digest-only misses raw token rc" "$rc" "0"
reset_counts
check_logs_for_secrets "a6 raw tls-alpn-01 token leak fails" \
  "alpha acmeIdentifier=$a6_raw_digest" \
  "tls-alpn-01 token alpn 1=$a6_raw_tok" \
  "tls-alpn-01 key_auth alpn 1=$a6_raw_ka" \
  -- "$a6_helper_dir/leaked-alpn-raw.log" >/dev/null && rc=0 || rc=$?
assert_eq "a6 raw tls-alpn-01 token leak rc" "$rc" "1"

# a6_fd_thread_counts must return positive numeric counts for a live PID and fail on a dead PID.
a6_live_obs="$(a6_fd_thread_counts "$$" 2>/dev/null)" && rc=0 || rc=$?
assert_eq "a6 fd_thread_counts live pid rc" "$rc" "0"
IFS=$'\t' read -r a6_live_fd a6_live_thr <<<"$a6_live_obs"
a6_live_valid=0
[[ "$a6_live_fd" =~ ^[1-9][0-9]*$ ]] && [[ "$a6_live_thr" =~ ^[1-9][0-9]*$ ]] && a6_live_valid=1
assert_eq "a6 fd_thread_counts live pid positive" "$a6_live_valid" "1"
a6_dead_obs="$(a6_fd_thread_counts 999999 2>/dev/null)" && rc=0 || rc=$?
assert_eq "a6 fd_thread_counts dead pid rc" "$rc" "1"
assert_eq "a6 fd_thread_counts dead pid no synthetic zero" "$a6_dead_obs" ""

# start_a5_ca_proxy captures selected tls-alpn-01 token into 0600 fixture and rewrites pending authz expires once.
a6_proxy_dir="$a6_helper_dir/proxy-test"
mkdir -p "$a6_proxy_dir/certs"
cat >"$a6_proxy_dir/certs/ca.cnf" <<'CNF'
[req]
distinguished_name=dn
x509_extensions=v3
prompt=no
[dn]
CN=A6 Test Proxy CA
[v3]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
CNF
cat >"$a6_proxy_dir/certs/ext.cnf" <<'CNF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
CNF
openssl ecparam -name prime256v1 -genkey -noout -out "$a6_proxy_dir/certs/ca.key" 2>/dev/null
openssl req -x509 -new -key "$a6_proxy_dir/certs/ca.key" -sha256 -days 2 -config "$a6_proxy_dir/certs/ca.cnf" -out "$a6_proxy_dir/certs/ca.pem" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$a6_proxy_dir/certs/server.key" 2>/dev/null
openssl req -new -key "$a6_proxy_dir/certs/server.key" -subj "/CN=127.0.0.1" -out "$a6_proxy_dir/certs/server.csr" 2>/dev/null
openssl x509 -req -in "$a6_proxy_dir/certs/server.csr" -CA "$a6_proxy_dir/certs/ca.pem" -CAkey "$a6_proxy_dir/certs/ca.key" -CAcreateserial \
  -days 2 -sha256 -extfile "$a6_proxy_dir/certs/ext.cnf" -out "$a6_proxy_dir/certs/server.pem" 2>/dev/null
a6_up_port="$(free_port)"
a6_px_port="$(free_port)"
a6_px_ctrl="$a6_proxy_dir/ctrl.json"
a6_px_stats="$a6_proxy_dir/stats.json"
a6_px_log="$a6_proxy_dir/proxy.log"
a6_px_tok="$a6_proxy_dir/tokens.tsv"
: >"$a6_px_log"
a5_write_json "$a6_px_ctrl" '{"mode":"passthrough","run_tag":"alpn","rewrite_authz_expires_host":"alpha.a6.test","rewrite_authz_expires_in_s":8,"rewrite_authz_expires_offset_s":100}'
python3 - "$a6_up_port" "$a6_proxy_dir/certs/server.pem" "$a6_proxy_dir/certs/server.key" "$a6_proxy_dir/up.ready" <<'PY' &
import http.server, json, ssl, sys
port, cert, key, ready = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/dir":
            body = json.dumps({"newOrder": f"https://127.0.0.1:{port}/new-order"}).encode()
        elif self.path == "/authz/1":
            body = json.dumps({
                "identifier": {"type": "dns", "value": "alpha.a6.test"},
                "status": "pending",
                "expires": "2099-01-01T00:00:00Z",
                "challenges": [
                    {"type": "tls-alpn-01", "url": f"https://127.0.0.1:{port}/chal/1", "token": "mock-alpn-tok-xyz-123456"}
                ],
            }).encode()
        else:
            self.send_response(404); self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        if ln: self.rfile.read(ln)
        body = json.dumps({"type": "tls-alpn-01", "status": "processing", "url": f"https://127.0.0.1:{port}/chal/1", "token": "mock-alpn-tok-xyz-123456"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
open(ready, "w").write("ok\n")
srv.serve_forever()
PY
a6_up_pid=$!
wait_file "$a6_proxy_dir/up.ready"
start_a5_ca_proxy "$a6_px_port" "$a6_up_port" "$a6_proxy_dir/certs/ca.pem" \
  "$a6_proxy_dir/certs/server.pem" "$a6_proxy_dir/certs/server.key" \
  "$a6_px_ctrl" "$a6_px_stats" "$a6_px_log" \
  "$a6_proxy_dir/px.out" "$a6_proxy_dir/px.err" "$a6_px_tok"
a6_px_pid="$a5_proxy_pid"
for _ in $(seq 1 40); do
  curl -s --cacert "$a6_proxy_dir/certs/ca.pem" --max-time 1 "https://127.0.0.1:${a6_px_port}/dir" >/dev/null 2>&1 && break
  sleep 0.1
done
a6_authz_1="$(curl -s --cacert "$a6_proxy_dir/certs/ca.pem" --max-time 2 "https://127.0.0.1:${a6_px_port}/authz/1")"
a6_authz_2="$(curl -s --cacert "$a6_proxy_dir/certs/ca.pem" --max-time 2 "https://127.0.0.1:${a6_px_port}/authz/1")"
curl -s --cacert "$a6_proxy_dir/certs/ca.pem" --max-time 2 -X POST -d '{}' "https://127.0.0.1:${a6_px_port}/chal/1" >/dev/null
kill "$a6_px_pid" "$a6_up_pid" 2>/dev/null || true
wait "$a6_px_pid" "$a6_up_pid" 2>/dev/null || true
a6_px_check="$(python3 - "$a6_authz_1" "$a6_authz_2" "$a6_px_stats" "$a6_px_tok" <<'PY'
import datetime, json, os, stat, sys
a1 = json.loads(sys.argv[1])
a2 = json.loads(sys.argv[2])
st = json.load(open(sys.argv[3]))
tok_path = sys.argv[4]
exp1 = datetime.datetime.strptime(a1["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
now = datetime.datetime.now(datetime.timezone.utc)
delta = (exp1 - now).total_seconds()
mode = stat.S_IMODE(os.stat(tok_path).st_mode)
tok_txt = open(tok_path).read().strip()
ok = (
    95 <= delta <= 118
    and a2["expires"] == "2099-01-01T00:00:00Z"
    and st["rewritten_authz_expires"] == 1
    and mode == 0o600
    and tok_txt == "alpn\talpha.a6.test\ttls-alpn-01\tmock-alpn-tok-xyz-123456"
)
print("ok" if ok else f"fail delta={delta:.1f} a2={a2['expires']} rw={st['rewritten_authz_expires']} mode={oct(mode)} tok={tok_txt!r}")
PY
)"
assert_eq "a6 proxy expiry rewrite once and 0600 token capture" "$a6_px_check" "ok"

# --- #837 regressions: A5 prior-gen key redaction, build metadata, validator ---
a5_red_dir="$tmp/a5-redaction"
mkdir -p "$a5_red_dir"
openssl ecparam -name prime256v1 -genkey -noout -out "$a5_red_dir/genA.key" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$a5_red_dir/account.key" 2>/dev/null
genA_sample="$(private_key_secret_sample "$a5_red_dir/genA.key")"
printf 'normal log line\n' >"$a5_red_dir/clean.log"
printf 'leaked prior gen key=%s\n' "$genA_sample" >"$a5_red_dir/leaked-genA.log"

# Missing prior-generation sample must fail (never silently dropped).
reset_counts
check_logs_for_secrets "a5 missing genA sample fails" \
  "genA leaf key=$(private_key_secret_sample "$a5_red_dir/pruned-genA.key" || true)" \
  -- "$a5_red_dir/clean.log" >/dev/null && rc=0 || rc=$?
assert_eq "a5 missing genA sample rc" "$rc" "1"

# Deliberately leaked prior-generation key must fail.
reset_counts
check_logs_for_secrets "a5 leaked genA key fails" \
  "genA leaf key=$genA_sample" \
  -- "$a5_red_dir/leaked-genA.log" >/dev/null && rc=0 || rc=$?
assert_eq "a5 leaked genA key rc" "$rc" "1"

# Missing/empty tap tokens must fail mandatory extraction and secret scan.
: >"$a5_red_dir/empty-tap.log"
extract_tap_tokens_and_auths "a5" "$a5_red_dir/empty-tap.log" "$a5_red_dir/account.key" "one.a5.test" >/dev/null 2>&1 && rc=0 || rc=$?
assert_eq "a5 empty tap extraction fails" "$rc" "2"
reset_counts
check_logs_for_secrets "a5 missing tap tokens sample fails" \
  "a5 tap tokens/key_auth=" \
  -- "$a5_red_dir/clean.log" >/dev/null && rc=0 || rc=$?
assert_eq "a5 missing tap tokens scan rc" "$rc" "1"

# record_tardi_metadata parses profile/experimental/hook into write_results.
reset_cleanup_globals
record_tardi_metadata "0.10.0 (tls-profile=general, tls-backend=native, commit=abc123, acme-renewal-test-hook=true)"
assert_eq "metadata profile" "$tardi_profile" "general"
assert_eq "metadata acme_experimental default false" "$tardi_acme_experimental" "false"
assert_eq "metadata renewal_test_hook" "$tardi_renewal_test_hook" "true"
reset_cleanup_globals
record_tardi_metadata "0.10.0 (tls-profile=general, tls-backend=native, commit=abc123)"
assert_eq "metadata renewal_test_hook default false" "$tardi_renewal_test_hook" "false"
assert_eq "metadata acme_experimental default false (standard)" "$tardi_acme_experimental" "false"
reset_cleanup_globals
record_tardi_metadata "0.9.1 (tls-profile=general, tls-backend=native, commit=abc123, acme-experimental=true)"
assert_eq "metadata legacy acme_experimental parsed" "$tardi_acme_experimental" "true"

# validate-acme-results.py enforces exact SHA, metadata, counts, JUnit, and required H3.
val_dir="$tmp/validate-results"
mkdir -p "$val_dir"
python3 - "$val_dir" <<'PY'
import json, os, sys
d = sys.argv[1]
sha = "0" * 40
img = "ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"
started = "2026-12-31T00:00:00Z"
def write_mode(m, h3_status, hook=True):
    data = {
        "schema_version": 1,
        "mode": m,
        "outcome": "pass",
        "source_sha": sha,
        "pebble_image": img,
        "profile": "general",
        "acme_experimental": False,
        "renewal_test_hook": hook,
        "zig_version": "0.16.0",
        "os": "Linux x86_64",
        "started_at": started,
        "h3_evidence": {"status": h3_status, "detail": "ok"},
        "pass": 1,
        "fail": 0,
        "cases": [{"name": f"{m} case", "status": "pass", "detail": ""}],
    }
    if m == "all":
        data["pass"] = 4
        data["cases"] = [{"name": f"{s} case", "status": "pass", "detail": ""} for s in ("a3", "a4", "a5", "a6")]
        data["h3_evidence_by_mode"] = {
            s: {"status": "verified", "detail": "ok"} for s in ("a4", "a5", "a6")
        }
    with open(os.path.join(d, f"{m}-results.json"), "w") as fh:
        json.dump(data, fh)
    tests = data["pass"]
    with open(os.path.join(d, f"{m}-results.junit.xml"), "w") as fh:
        fh.write(f'<?xml version="1.0" encoding="UTF-8"?>\n<testsuite name="acme-local-ca.{m}" tests="{tests}" failures="0">\n')
        for c in data["cases"]:
            fh.write(f'  <testcase name="{c["name"]}"/>\n')
        fh.write("</testsuite>\n")
write_mode("a3", "not_applicable", hook=False)
write_mode("a4", "verified", hook=False)
write_mode("a5", "verified", hook=True)
write_mode("a6", "verified", hook=True)
write_mode("all", "verified", hook=True)
PY
python3 "$here/validate-acme-results.py" "$val_dir" --expected-sha "0000000000000000000000000000000000000000" --require-h3 >/dev/null 2>&1 && rc=0 || rc=$?
assert_eq "validator accepts complete verified fixture" "$rc" "0"
python3 "$here/validate-acme-results.py" "$val_dir" --expected-sha "1111111111111111111111111111111111111111" --require-h3 >/dev/null 2>&1 && rc=0 || rc=$?
assert_eq "validator rejects wrong source_sha" "$rc" "1"
python3 - "$val_dir/all-results.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["h3_evidence_by_mode"]["a5"]["status"] = "unavailable_no_h3_curl"
json.dump(d, open(p, "w"))
PY
python3 "$here/validate-acme-results.py" "$val_dir" --expected-sha "0000000000000000000000000000000000000000" --require-h3 >/dev/null 2>&1 && rc=0 || rc=$?
assert_eq "validator rejects unavailable H3 when required" "$rc" "1"
python3 - "$val_dir/all-results.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["h3_evidence_by_mode"]["a5"]["status"] = "verified"
d["acme_experimental"] = True
json.dump(d, open(p, "w"))
PY
python3 "$here/validate-acme-results.py" "$val_dir" --expected-sha "0000000000000000000000000000000000000000" --require-h3 >/dev/null 2>&1 && rc=0 || rc=$?
assert_eq "validator rejects experimental metadata" "$rc" "1"
python3 - "$val_dir/all-results.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d["acme_experimental"] = False
json.dump(d, open(p, "w"))
PY
python3 "$here/validate-acme-results.py" "$val_dir" --expected-sha "0000000000000000000000000000000000000000" --require-h3 >/dev/null 2>&1 && rc=0 || rc=$?
assert_eq "validator accepts restored clean fixture" "$rc" "0"

# Isolated fixture mutations: equal-count case rename, detail mismatch, missing
# timestamps across all files, invalid timestamp, missing zig_version/os, and
# JUnit name/status mismatches must all exit 1 for the expected reason.
run_validator_mutation() {
  local label="$1" expected_err="$2" py_mutate="$3"
  local mdir="$tmp/val-mut"
  local err_out=""
  rm -rf "$mdir"
  cp -R "$val_dir" "$mdir"
  python3 - "$mdir" "$py_mutate" <<'PY'
import json, os, sys
d, expr = sys.argv[1], sys.argv[2]
exec(expr, {"d": d, "json": json, "os": os})
PY
  err_out="$(python3 "$here/validate-acme-results.py" "$mdir" --expected-sha "0000000000000000000000000000000000000000" --require-h3 2>&1)" && rc=0 || rc=$?
  assert_eq "$label rc" "$rc" "1"
  tests_run=$((tests_run + 1))
  if ! printf '%s' "$err_out" | grep -Fq -- "$expected_err"; then
    echo "FAIL: $label unexpected stderr: $err_out (want '$expected_err')" >&2
    tests_failed=$((tests_failed + 1))
  fi
}

run_validator_mutation "validator rejects renamed case in all with equal counts" "cases mismatch concatenated a3-a6 cases" '
p = os.path.join(d, "all-results.json")
obj = json.load(open(p))
obj["cases"][0]["name"] = "unrelated case"
json.dump(obj, open(p, "w"))
jp = os.path.join(d, "all-results.junit.xml")
txt = open(jp).read().replace("a3 case", "unrelated case", 1)
open(jp, "w").write(txt)
'
run_validator_mutation "validator rejects mismatched case detail in all" "cases mismatch concatenated a3-a6 cases" '
p = os.path.join(d, "all-results.json")
obj = json.load(open(p))
obj["cases"][1]["detail"] = "different detail"
json.dump(obj, open(p, "w"))
'
run_validator_mutation "validator rejects omitted started_at across all files" "missing or invalid UTC started_at" '
for m in ("a3", "a4", "a5", "a6", "all"):
    p = os.path.join(d, f"{m}-results.json")
    obj = json.load(open(p))
    del obj["started_at"]
    json.dump(obj, open(p, "w"))
'
run_validator_mutation "validator rejects invalid started_at format" "missing or invalid UTC started_at" '
for m in ("a3", "a4", "a5", "a6", "all"):
    p = os.path.join(d, f"{m}-results.json")
    obj = json.load(open(p))
    obj["started_at"] = "2026-1-1T00:00:00Z"
    json.dump(obj, open(p, "w"))
'
run_validator_mutation "validator rejects missing zig_version" "missing or unknown zig_version" '
p = os.path.join(d, "a3-results.json")
obj = json.load(open(p))
del obj["zig_version"]
json.dump(obj, open(p, "w"))
'
run_validator_mutation "validator rejects unknown os" "missing or unknown os" '
p = os.path.join(d, "a4-results.json")
obj = json.load(open(p))
obj["os"] = "unknown"
json.dump(obj, open(p, "w"))
'
run_validator_mutation "validator rejects JUnit testcase name mismatch" "JSON case name" '
jp = os.path.join(d, "a3-results.junit.xml")
txt = open(jp).read().replace("a3 case", "wrong junit name", 1)
open(jp, "w").write(txt)
'

# install-h3-curl-ci.sh must verify SHA-256 before executing any binary and
# must reject symlinks. A wrong-hash executable that writes a sentinel MUST NOT run.
h3_inst_dir="$tmp/h3-install"
mkdir -p "$h3_inst_dir"
sentinel_exec="$h3_inst_dir/exec-sentinel"
cat >"$h3_inst_dir/evil-curl" <<EOF
#!/usr/bin/env bash
touch "$sentinel_exec"
echo "curl 8.24.0 HTTP3 OpenSSL"
EOF
chmod 0755 "$h3_inst_dir/evil-curl"
ln -s "$h3_inst_dir/evil-curl" "$h3_inst_dir/link-curl"
(
  # shellcheck source=scripts/interop/install-h3-curl-ci.sh
  H3_CURL_INSTALL_SOURCE_ONLY=1 source "$here/install-h3-curl-ci.sh"
  verify_binary "$h3_inst_dir/evil-curl"
) >/dev/null 2>&1 && rc=0 || rc=$?
assert_eq "h3 curl verify rejects wrong-hash binary" "$rc" "1"
assert_eq "h3 curl wrong-hash binary was never executed" "$([ -e "$sentinel_exec" ] && echo ran || echo safe)" "safe"
(
  # shellcheck source=scripts/interop/install-h3-curl-ci.sh
  H3_CURL_INSTALL_SOURCE_ONLY=1 source "$here/install-h3-curl-ci.sh"
  verify_binary "$h3_inst_dir/link-curl"
) >/dev/null 2>&1 && rc=0 || rc=$?
assert_eq "h3 curl verify rejects symlink" "$rc" "1"
assert_eq "h3 curl symlink binary was never executed" "$([ -e "$sentinel_exec" ] && echo ran || echo safe)" "safe"

# Fresh install must exit 0 under set -u, export an executable CURL path,
# remove the temporary staging/archive directory, and leave no staging file behind.
h3_fresh_root="$tmp/h3-fresh"
h3_fresh_bin="$h3_fresh_root/mock-bin"
h3_fresh_install="$h3_fresh_root/install"
h3_fresh_tmpdir="$h3_fresh_root/tmpdir"
h3_fresh_env="$h3_fresh_root/github_env"
mkdir -p "$h3_fresh_bin" "$h3_fresh_tmpdir"
: >"$h3_fresh_env"
pinned_shas="$(
  # shellcheck source=scripts/interop/install-h3-curl-ci.sh
  H3_CURL_INSTALL_SOURCE_ONLY=1 source "$here/install-h3-curl-ci.sh"
  printf '%s %s\n' "$CURL_ARCHIVE_SHA256" "$CURL_BINARY_SHA256"
)"
pinned_archive_sha="${pinned_shas%% *}"
pinned_binary_sha="${pinned_shas#* }"
cat >"$h3_fresh_bin/uname" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  -s) echo "Linux" ;;
  -m) echo "x86_64" ;;
  *) echo "unexpected uname arg: ${1:-}" >&2; exit 1 ;;
esac
EOF
cat >"$h3_fresh_bin/curl" <<'EOF'
#!/usr/bin/env bash
out_file=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    out_file="$2"
    shift 2
  else
    shift
  fi
done
[ -n "$out_file" ] || exit 1
printf 'mock-archive\n' >"$out_file"
EOF
cat >"$h3_fresh_bin/tar" <<'EOF'
#!/usr/bin/env bash
out_dir=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-C" ]; then
    out_dir="$2"
    shift 2
  else
    shift
  fi
done
[ -n "$out_dir" ] || exit 1
cat >"$out_dir/curl" <<'MOCK'
#!/usr/bin/env bash
echo "curl 8.24.0 HTTP3 OpenSSL"
MOCK
chmod 0755 "$out_dir/curl"
EOF
cat >"$h3_fresh_bin/sha256sum" <<EOF
#!/usr/bin/env bash
case "\$1" in
  *.tar.xz) echo "$pinned_archive_sha  \$1" ;;
  *) echo "$pinned_binary_sha  \$1" ;;
esac
EOF
chmod 0755 "$h3_fresh_bin/uname" "$h3_fresh_bin/curl" "$h3_fresh_bin/tar" "$h3_fresh_bin/sha256sum"
h3_fresh_out=""
h3_fresh_err="$h3_fresh_root/stderr"
h3_fresh_out="$(
  PATH="$h3_fresh_bin:$PATH" \
  TMPDIR="$h3_fresh_tmpdir" \
  H3_CURL_INSTALL_DIR="$h3_fresh_install" \
  GITHUB_ENV="$h3_fresh_env" \
  bash "$here/install-h3-curl-ci.sh" 2>"$h3_fresh_err"
)" && rc=0 || rc=$?
assert_eq "h3 curl fresh install exits 0" "$rc" "0"
assert_eq "h3 curl fresh install stdout path" "$h3_fresh_out" "$h3_fresh_install/curl"
assert_eq "h3 curl fresh install exports CURL" "$(cat "$h3_fresh_env")" "CURL=$h3_fresh_install/curl"
assert_eq "h3 curl fresh install binary exists and is executable" "$([ ! -L "$h3_fresh_install/curl" ] && [ -f "$h3_fresh_install/curl" ] && [ -x "$h3_fresh_install/curl" ] && echo ok || echo bad)" "ok"
assert_eq "h3 curl fresh install removes temp dir" "$(ls -A "$h3_fresh_tmpdir")" ""
assert_eq "h3 curl fresh install leaves no staging files" "$(ls -A "$h3_fresh_install")" "curl"

# --- #837 regression: a6_wait_tardi_serving_sni live publication sync ---
# Build an ephemeral CA -> intermediate -> {alpha_gen1, alpha_gen2, beta_gen2}
# hierarchy so verify_sni_chain_and_identity checks full chains, CA trust,
# hostname, and exact DNS SAN sets identically to run_a6.
a6_sync_dir="$tmp/a6-sync"
mkdir -p "$a6_sync_dir"
openssl ecparam -name prime256v1 -genkey -noout -out "$a6_sync_dir/root.key" 2>/dev/null
openssl req -x509 -new -key "$a6_sync_dir/root.key" -subj "/CN=A6 Sync Test Root" -days 2 \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$a6_sync_dir/root.pem" >/dev/null 2>&1
openssl ecparam -name prime256v1 -genkey -noout -out "$a6_sync_dir/int.key" 2>/dev/null
openssl req -new -key "$a6_sync_dir/int.key" -subj "/CN=A6 Sync Test Intermediate" \
  -out "$a6_sync_dir/int.csr" >/dev/null 2>&1
cat >"$a6_sync_dir/int.ext" <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
EOF
openssl x509 -req -in "$a6_sync_dir/int.csr" -CA "$a6_sync_dir/root.pem" -CAkey "$a6_sync_dir/root.key" \
  -CAcreateserial -days 2 -extfile "$a6_sync_dir/int.ext" -out "$a6_sync_dir/int.pem" >/dev/null 2>&1

make_a6_sync_leaf() {
  local name="$1" san="$2"
  openssl ecparam -name prime256v1 -genkey -noout -out "$a6_sync_dir/${name}.key" 2>/dev/null
  openssl req -new -key "$a6_sync_dir/${name}.key" -subj "/CN=${san}" \
    -out "$a6_sync_dir/${name}.csr" >/dev/null 2>&1
  cat >"$a6_sync_dir/${name}.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:${san}
EOF
  openssl x509 -req -in "$a6_sync_dir/${name}.csr" -CA "$a6_sync_dir/int.pem" -CAkey "$a6_sync_dir/int.key" \
    -CAcreateserial -days 1 -extfile "$a6_sync_dir/${name}.ext" -out "$a6_sync_dir/${name}.leaf.pem" >/dev/null 2>&1
  cat "$a6_sync_dir/${name}.leaf.pem" "$a6_sync_dir/int.pem" >"$a6_sync_dir/${name}.chain.pem"
}
make_a6_sync_leaf "alpha-gen1" "alpha.a6.test"
make_a6_sync_leaf "alpha-gen2" "alpha.a6.test"
make_a6_sync_leaf "beta-gen2" "beta.a6.test"
a6_fp_a1="$(cert_fingerprint_sha256 "$a6_sync_dir/alpha-gen1.chain.pem")"
a6_fp_a2="$(cert_fingerprint_sha256 "$a6_sync_dir/alpha-gen2.chain.pem")"
a6_fp_b2="$(cert_fingerprint_sha256 "$a6_sync_dir/beta-gen2.chain.pem")"
reset_counts
check_cert_fingerprint_differs "a6 sync fixture gen1 vs gen2 differ" "$a6_fp_a1" "$a6_fp_a2" >/dev/null && rc=0 || rc=$?
assert_eq "a6 sync fixture gen1 vs gen2 differ rc" "$rc" "0"
reset_counts
check_cert_fingerprint_differs "a6 sync fixture alpha gen2 vs beta gen2 differ" "$a6_fp_a2" "$a6_fp_b2" >/dev/null && rc=0 || rc=$?
assert_eq "a6 sync fixture alpha gen2 vs beta gen2 differ rc" "$rc" "0"

start_a6_sync_server() {
  local port="$1" mode="$2" ready="$3" switch_after="$4"
  python3 - "$port" "$mode" "$ready" "$switch_after" "$a6_sync_dir" <<'PY' &
import http.server, os, socket, ssl, sys, threading, time
port, mode, ready, switch_after, d = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]

def make_ctx(name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(os.path.join(d, f"{name}.chain.pem"), os.path.join(d, f"{name}.key"))
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx

ctx_a1 = make_ctx("alpha-gen1")
ctx_a2 = make_ctx("alpha-gen2")
ctx_b2 = make_ctx("beta-gen2")
lock = threading.Lock()
state = {"handshakes": 0, "conns": 0}

if mode == "stall_second":
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    open(ready, "w").write("ok\n")
    while True:
        conn, _ = srv.accept()
        state["conns"] += 1
        if state["conns"] == 1:
            def serve_once(c):
                try:
                    sc = ctx_a1.wrap_socket(c, server_side=True)
                    sc.settimeout(2.0)
                    sc.recv(4096)
                    sc.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    sc.close()
                except Exception:
                    try:
                        c.close()
                    except Exception:
                        pass
            threading.Thread(target=serve_once, args=(conn,), daemon=True).start()
        else:
            def stall_conn(c):
                try:
                    time.sleep(10)
                finally:
                    c.close()
            threading.Thread(target=stall_conn, args=(conn,), daemon=True).start()

def sni_cb(ssl_sock, _sni, _initial_ctx):
    with lock:
        state["handshakes"] += 1
        n = state["handshakes"]
    if mode == "delayed" and n > switch_after:
        ssl_sock.context = ctx_a2
    elif mode == "cross_sni":
        ssl_sock.context = ctx_b2
    else:
        ssl_sock.context = ctx_a1

ctx_a1.sni_callback = sni_cb

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a):
        pass

http.server.ThreadingHTTPServer.allow_reuse_address = True
srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
srv.socket = ctx_a1.wrap_socket(srv.socket, server_side=True)
open(ready, "w").write("ok\n")
srv.serve_forever()
PY
  a6_sync_srv_pid=$!
}

# 8a. Delayed publication: initial probes see valid stale alpha-gen1 (reproducing
#     the exact CI failure), then a6_wait_tardi_serving_sni waits across the
#     delay until alpha-gen2 becomes active, and strict verification passes.
a6_sync_port="$(free_port)"
start_a6_sync_server "$a6_sync_port" "delayed" "$a6_sync_dir/delayed.ready" 4
a3_tardi_pid="$a6_sync_srv_pid"
wait_file "$a6_sync_dir/delayed.ready"

reset_counts
stale_out="$(verify_sni_chain_and_identity "a6 stale gen1" "$a6_sync_port" "alpha.a6.test" "$a6_sync_dir/root.pem" "$a6_fp_a2" "$a6_sync_dir/alpha-gen2.chain.pem" "$a6_sync_dir/stale-v2" "alpha.a6.test" 2>&1)" && rc=0 || rc=$?
assert_eq "a6 stale valid gen1 fails strict gen2 check" "$rc" "1"
tests_run=$((tests_run + 1))
if ! printf '%s' "$stale_out" | grep -Fq -- "served leaf fingerprint did not match expected generation"; then
  echo "FAIL: a6 stale gen1 unexpected failure detail: $stale_out" >&2
  tests_failed=$((tests_failed + 1))
fi

a6_wait_tardi_serving_sni "$a6_sync_port" "alpha.a6.test" "$a6_sync_dir/root.pem" "$a6_fp_a2" 10 0.02 && rc=0 || rc=$?
assert_eq "a6 wait converges across delayed publication" "$rc" "0"

reset_counts
verify_sni_chain_and_identity "a6 delayed gen2 ok" "$a6_sync_port" "alpha.a6.test" "$a6_sync_dir/root.pem" "$a6_fp_a2" "$a6_sync_dir/alpha-gen2.chain.pem" "$a6_sync_dir/delayed-v2" "alpha.a6.test" >/dev/null 2>&1 && rc=0 || rc=$?
assert_eq "a6 strict gen2 verification passes after convergence" "$rc" "0"

# Malformed fingerprint fails closed immediately.
a6_wait_tardi_serving_sni "$a6_sync_port" "alpha.a6.test" "$a6_sync_dir/root.pem" "not-a-sha256" 2 0.02 && rc=0 || rc=$?
assert_eq "a6 wait rejects malformed fingerprint" "$rc" "1"

stop_pid "$a6_sync_srv_pid"; a6_sync_srv_pid=""
# Exited gateway PID fails closed immediately.
a6_wait_tardi_serving_sni "$a6_sync_port" "alpha.a6.test" "$a6_sync_dir/root.pem" "$a6_fp_a2" 3 0.02 && rc=0 || rc=$?
assert_eq "a6 wait fails immediately when gateway PID exited" "$rc" "1"
a3_tardi_pid=""

# 8b. Generation never becomes active (keeps serving valid alpha-gen1): fails closed.
a6_never_port="$(free_port)"
start_a6_sync_server "$a6_never_port" "stuck" "$a6_sync_dir/stuck.ready" 0
a3_tardi_pid="$a6_sync_srv_pid"
wait_file "$a6_sync_dir/stuck.ready"
a6_wait_tardi_serving_sni "$a6_never_port" "alpha.a6.test" "$a6_sync_dir/root.pem" "$a6_fp_a2" 3 0.02 && rc=0 || rc=$?
assert_eq "a6 wait fails boundedly when gen2 never becomes active" "$rc" "1"
reset_counts
verify_sni_chain_and_identity "a6 stuck gen1" "$a6_never_port" "alpha.a6.test" "$a6_sync_dir/root.pem" "$a6_fp_a2" "$a6_sync_dir/alpha-gen2.chain.pem" "$a6_sync_dir/stuck-v2" "alpha.a6.test" >/dev/null 2>&1 && rc=0 || rc=$?
assert_eq "a6 strict gen2 verification fails when stuck on gen1" "$rc" "1"
stop_pid "$a6_sync_srv_pid"; a6_sync_srv_pid=""; a3_tardi_pid=""

# 8c. Cross-SNI certificate (valid CA-signed beta-gen2 served for alpha.a6.test)
#     fails both wait (even if expected fingerprint matches beta) and strict
#     verification with a hostname/chain error distinct from stale-gen mismatch.
a6_cross_port="$(free_port)"
start_a6_sync_server "$a6_cross_port" "cross_sni" "$a6_sync_dir/cross.ready" 0
a3_tardi_pid="$a6_sync_srv_pid"
wait_file "$a6_sync_dir/cross.ready"
a6_wait_tardi_serving_sni "$a6_cross_port" "alpha.a6.test" "$a6_sync_dir/root.pem" "$a6_fp_a2" 2 0.02 && rc=0 || rc=$?
assert_eq "a6 wait rejects cross-SNI cert for alpha fp" "$rc" "1"
a6_wait_tardi_serving_sni "$a6_cross_port" "alpha.a6.test" "$a6_sync_dir/root.pem" "$a6_fp_b2" 2 0.02 && rc=0 || rc=$?
assert_eq "a6 wait rejects cross-SNI cert even for matching beta fp" "$rc" "1"
reset_counts
cross_out="$(verify_sni_chain_and_identity "a6 cross-sni" "$a6_cross_port" "alpha.a6.test" "$a6_sync_dir/root.pem" "$a6_fp_b2" "$a6_sync_dir/beta-gen2.chain.pem" "$a6_sync_dir/cross-v2" "alpha.a6.test" 2>&1)" && rc=0 || rc=$?
assert_eq "a6 strict verification rejects cross-SNI cert" "$rc" "1"
tests_run=$((tests_run + 1))
if ! printf '%s' "$cross_out" | grep -Fq -- "openssl s_client TLS 1.3 verify failed"; then
  echo "FAIL: a6 cross-SNI unexpected failure detail: $cross_out" >&2
  tests_failed=$((tests_failed + 1))
fi
stop_pid "$a6_sync_srv_pid"; a6_sync_srv_pid=""; a3_tardi_pid=""

# 8d. Stalled TLS handshake on the openssl s_client probe times out boundedly.
a6_stall_port="$(free_port)"
start_a6_sync_server "$a6_stall_port" "stall_second" "$a6_sync_dir/stall.ready" 0
a3_tardi_pid="$a6_sync_srv_pid"
wait_file "$a6_sync_dir/stall.ready"
stall_t0="$(date +%s)"
a6_wait_tardi_serving_sni "$a6_stall_port" "alpha.a6.test" "$a6_sync_dir/root.pem" "$a6_fp_a2" 1 0.02 && rc=0 || rc=$?
stall_elapsed="$(( $(date +%s) - stall_t0 ))"
assert_eq "a6 wait times out on stalled openssl probe" "$rc" "1"
tests_run=$((tests_run + 1))
if [ "$stall_elapsed" -gt 9 ]; then
  echo "FAIL: a6 wait stalled probe exceeded bounded timeout (${stall_elapsed}s)" >&2
  tests_failed=$((tests_failed + 1))
fi
stop_pid "$a6_sync_srv_pid"; a6_sync_srv_pid=""; a3_tardi_pid=""

echo "acme-local-ca helper tests: $((tests_run - tests_failed))/$tests_run passed"
[ "$tests_failed" -eq 0 ]
