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

echo "acme-local-ca helper tests: $((tests_run - tests_failed))/$tests_run passed"
[ "$tests_failed" -eq 0 ]
