#!/usr/bin/env bash
# Independent local-CA shipping-gateway ACME acceptance harness (#941).
#
# Drives the real `tardi run` binary (standard general TLS profile build; no
# `-Dacme-experimental` flag) through a genuinely independent RFC 8555 server --
# the upstream Pebble test CA, pinned by digest and run as a *separate
# process* (a Docker container) -- rather than any in-tree Zig CA logic.
# `src/acme/fake_ca.zig` and `src/acme/live_ca_server.zig` are never used
# here: those back the existing component/composition suites
# (`src/acme/orders_tests.zig`, `src/acme/live_http01_tests.zig`,
# `tests/integration.zig`'s ACME cases), which this harness
# is deliberately independent evidence *on top of*, not a replacement for.
#
# Pebble's own HTTP-01 validation connection reaches a small logging/holding
# TCP proxy ("the tap") in front of the real shipping
# `acme_http01_listener.Listener`, not the listener directly: the listener
# always binds loopback-only, and the tap is the only part of this harness
# that needs to be reachable from inside the Pebble container. On Linux,
# Docker's `--add-host NAME:host-gateway` resolves to the bridge's own
# address as seen by the container, which a loopback-only process cannot
# receive; the tap instead binds the Docker bridge network's host-side
# gateway IP, and Pebble's hosts are mapped to that same address. On
# Darwin, Docker Desktop's VM makes `host-gateway` reach the host's real
# loopback services directly, so the tap binds 127.0.0.1 and `host-gateway`
# is used as before. No DNS server, no `pebble-challtestsrv`, and no code
# sharing with the system under test.
#
# Modes: a3, a4, a5, a6, all. All modes are implemented: A3 (#833), A4
# (#834), A5 (#835), and A6 (#836/#940). `all` runs every mode in a fresh
# subprocess and aggregates their redacted JSON/JUnit evidence for the A7
# (#837) release gate. See `docs/ACME_AUTOMATIC_HTTPS.md` for the evidence map.
#
# usage: scripts/interop/run-acme-local-ca.sh <a3|a4|a5|a6|all>
#   TARDI_BIN                 gateway binary (default zig-out/bin/tardi;
#                              standard general-profile build with no test hooks)
#   TARDI_A5_BIN              optional override for a5/a6 (built with
#                              -Dacme-renewal-test-hook only)
#   PEBBLE_IMAGE               pinned Pebble image reference (default below)
#   ACME_INTEROP_RESULTS_DIR   where JSON/JUnit evidence is written
#                              (default <repo>/.zig-cache/acme-interop)
#   KEEP_LOGS=1                keep only explicitly safe generated metadata
#                              (a3.conf, a4.conf, a5.conf, and build.log); raw
#                              HTTP/TLS/CA outputs, credential-bearing state,
#                              tap logs, private keys, and process logs are
#                              always deleted on exit
set -u

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
tardi="${TARDI_BIN:-$root/zig-out/bin/tardi}"
# Pinned by digest (letsencrypt/pebble, pulled 2026-11-11); override
# deliberately, not casually, and record why in the commit/PR that does.
pebble_image="${PEBBLE_IMAGE:-ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef}"
results_dir="${ACME_INTEROP_RESULTS_DIR:-$root/.zig-cache/acme-interop}"

mode=""
if [ "${ACME_INTEROP_SOURCE_ONLY:-0}" != "1" ]; then
  mode="${1:-}"
  case "$mode" in
    a3 | a4 | a5 | a6 | all) ;;
    *)
      echo "usage: $0 <a3|a4|a5|a6|all>" >&2
      exit 2
      ;;
  esac
fi

# Every local probe must stay hermetic even when HTTPS_PROXY/ALL_PROXY is
# set in the calling environment (CI runners and developer shells both do
# this sometimes): curl can otherwise route a `.test` hostname through an
# unrelated proxy instead of dialing 127.0.0.1 directly, producing a false
# timeout that has nothing to do with the behavior under test.
curl() { command curl --noproxy '*' "$@"; }

# timeout(1) is absent on stock macOS; fall back to a perl alarm (matches
# run-h1-h2-mtls-interop.sh's own helper).
with_timeout() {
  if command -v timeout >/dev/null 2>&1; then timeout "$@"
  elif command -v gtimeout >/dev/null 2>&1; then gtimeout "$@"
  else local s="$1"; shift; perl -e 'alarm shift; exec @ARGV' "$s" "$@"; fi
}

free_port() {
  python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
PY
}

free_udp_port() {
  python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
PY
}

# Script-scoped (not `local`, since `cleanup` below runs from the top-level
# EXIT trap, after any mode function has already returned): the active mode
# work dir, Pebble container name, and the gateway/tap PIDs, if any are
# currently up.
a3_work=""
a3_pebble_name=""
a3_extract_name=""
a3_tardi_pid=""
a3_tap_pid=""
a4_issuer_pid=""
a5_proxy_pid=""
a6_tls_bridge_pid=""
h3_evidence_status="not_applicable"
h3_evidence_detail=""
h3_evidence_a4_status="not_applicable"
h3_evidence_a4_detail=""
h3_evidence_a5_status="not_applicable"
h3_evidence_a5_detail=""
h3_evidence_a6_status="not_applicable"
h3_evidence_a6_detail=""
tardi_profile="unknown"
tardi_acme_experimental="null"
tardi_renewal_test_hook="null"
reset_cleanup_globals() {
  a3_work=""
  a3_pebble_name=""
  a3_extract_name=""
  a3_tardi_pid=""
  a3_tap_pid=""
  a4_issuer_pid=""
  a5_proxy_pid=""
  a6_tls_bridge_pid=""
  h3_evidence_status="not_applicable"
  h3_evidence_detail=""
  h3_evidence_a4_status="not_applicable"
  h3_evidence_a4_detail=""
  h3_evidence_a5_status="not_applicable"
  h3_evidence_a5_detail=""
  h3_evidence_a6_status="not_applicable"
  h3_evidence_a6_detail=""
  tardi_profile="unknown"
  tardi_acme_experimental="null"
  tardi_renewal_test_hook="null"
}
# Parse build/profile identity from `tardi version` output into globals so
# write_results records explicit release-gate metadata.
record_tardi_metadata() {
  local version_out="$1"
  local parsed=""
  parsed="$(python3 - "$version_out" <<'PY'
import re, sys
text = sys.argv[1]
prof = re.search(r'tls-profile=([a-zA-Z0-9_-]+)', text)
exp = re.search(r'acme-experimental=(true|false)', text)
hook = re.search(r'acme-renewal-test-hook=(true|false)', text)
print(prof.group(1) if prof else "unknown")
print(exp.group(1) if exp else "false")
print(hook.group(1) if hook else "false")
PY
)"
  {
    IFS= read -r tardi_profile
    IFS= read -r tardi_acme_experimental
    IFS= read -r tardi_renewal_test_hook
  } <<<"$parsed"
}
set_mode_h3_evidence() {
  local submode="$1" status="$2" detail="$3"
  h3_evidence_status="$status"
  h3_evidence_detail="$detail"
  case "$submode" in
    a4)
      h3_evidence_a4_status="$status"
      h3_evidence_a4_detail="$detail"
      ;;
    a5)
      h3_evidence_a5_status="$status"
      h3_evidence_a5_detail="$detail"
      ;;
    a6)
      h3_evidence_a6_status="$status"
      h3_evidence_a6_detail="$detail"
      ;;
  esac
}
cleanup() {
  [ -n "${a4_issuer_pid:-}" ] && kill "$a4_issuer_pid" 2>/dev/null
  [ -n "${a3_tardi_pid:-}" ] && kill "$a3_tardi_pid" 2>/dev/null
  [ -n "${a3_tap_pid:-}" ] && kill "$a3_tap_pid" 2>/dev/null
  [ -n "${a5_proxy_pid:-}" ] && kill "$a5_proxy_pid" 2>/dev/null
  [ -n "${a6_tls_bridge_pid:-}" ] && kill "$a6_tls_bridge_pid" 2>/dev/null
  [ -n "${a3_extract_name:-}" ] && docker rm -f "$a3_extract_name" >/dev/null 2>&1
  [ -n "${a3_pebble_name:-}" ] && docker rm -f "$a3_pebble_name" >/dev/null 2>&1
  wait 2>/dev/null
  if [ -n "${a3_work:-}" ]; then
    if [ "${KEEP_LOGS:-0}" = 1 ]; then
      # Allowlist-only retention: never retain raw HTTP/TLS/CA outputs,
      # credential-bearing state, tap captures, private keys, or process logs
      # even when KEEP_LOGS=1 is requested.
      local entry base
      for entry in "$a3_work"/* "$a3_work"/.[!.]* "$a3_work"/..?*; do
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        base="${entry##*/}"
        case "$base" in
          build.log | a3.conf | a4.conf | a5.conf | a6.conf) ;;
          *) rm -rf -- "$entry" ;;
        esac
      done
      echo "acme work dir kept (only safe metadata retained): $a3_work"
    else
      rm -rf "$a3_work"
    fi
  fi
  reset_cleanup_globals
}
if [ "${ACME_INTEROP_SOURCE_ONLY:-0}" != "1" ]; then
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
fi

pass=0
fail=0
declare -a result_rows=() # "name\toutcome\tdetail"
ok() {
  pass=$((pass + 1))
  echo "PASS $1"
  result_rows+=("$1"$'\t'"pass"$'\t'"")
}
bad() {
  fail=$((fail + 1))
  echo "FAIL $1: ${2:-}"
  result_rows+=("$1"$'\t'"fail"$'\t'"${2:-}")
}
skip_mode() {
  fail=$((fail + 1))
  echo "FAIL $1: $2"
  result_rows+=("$1"$'\t'"fail"$'\t'"$2")
}

write_results() {
  mkdir -p "$results_dir"
  local sha zig_v os_name started_at outcome
  sha="$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)"
  zig_v="$(zig version 2>/dev/null || echo unknown)"
  os_name="$(uname -sm)"
  started_at="$1"
  outcome="pass"
  [ "$fail" -gt 0 ] && outcome="fail"

  local json="$results_dir/$mode-results.json"
  local junit="$results_dir/$mode-results.junit.xml"
  local top_h3_status="$h3_evidence_status"
  local top_h3_detail="$h3_evidence_detail"
  if [ "$mode" = "all" ]; then
    local combined_h3=""
    combined_h3="$(python3 - "$h3_evidence_a4_status" "$h3_evidence_a4_detail" "$h3_evidence_a5_status" "$h3_evidence_a5_detail" "$h3_evidence_a6_status" "$h3_evidence_a6_detail" <<'PY'
import json, sys
a4_s, a4_d, a5_s, a5_d, a6_s, a6_d = sys.argv[1:7]
priority = (
    "failed",
    "missing_required",
    "enabled_pending",
    "unavailable_no_h3_curl",
    "not_applicable",
)
statuses = (a4_s, a5_s, a6_s)
status = "verified"
for cand in priority:
    if cand in statuses:
        status = cand
        break
if a4_s == a5_s == a6_s and a4_d == a5_d == a6_d:
    detail = a4_d
else:
    detail = f"a4={a4_s} ({a4_d}); a5={a5_s} ({a5_d}); a6={a6_s} ({a6_d})"
print(json.dumps({"status": status, "detail": detail}))
PY
)"
    top_h3_status="$(printf '%s' "$combined_h3" | python3 -c 'import json,sys; print(json.load(sys.stdin)["status"])')"
    top_h3_detail="$(printf '%s' "$combined_h3" | python3 -c 'import json,sys; print(json.load(sys.stdin)["detail"], end="")')"
  fi
  {
    printf '{\n'
    printf '  "schema_version": 1,\n'
    printf '  "mode": "%s",\n' "$mode"
    printf '  "outcome": "%s",\n' "$outcome"
    printf '  "source_sha": "%s",\n' "$sha"
    printf '  "pebble_image": "%s",\n' "$pebble_image"
    printf '  "profile": %s,\n' \
      "$(printf '%s' "$tardi_profile" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"
    printf '  "acme_experimental": %s,\n' "$tardi_acme_experimental"
    printf '  "renewal_test_hook": %s,\n' "$tardi_renewal_test_hook"
    printf '  "zig_version": "%s",\n' "$zig_v"
    printf '  "os": "%s",\n' "$os_name"
    printf '  "started_at": "%s",\n' "$started_at"
    printf '  "h3_evidence": {"status": %s, "detail": %s},\n' \
      "$(printf '%s' "$top_h3_status" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
      "$(printf '%s' "$top_h3_detail" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"
    if [ "$mode" = "all" ]; then
      printf '  "h3_evidence_by_mode": {\n'
      printf '    "a4": {"status": %s, "detail": %s},\n' \
        "$(printf '%s' "$h3_evidence_a4_status" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
        "$(printf '%s' "$h3_evidence_a4_detail" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"
      printf '    "a5": {"status": %s, "detail": %s},\n' \
        "$(printf '%s' "$h3_evidence_a5_status" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
        "$(printf '%s' "$h3_evidence_a5_detail" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"
      printf '    "a6": {"status": %s, "detail": %s}\n' \
        "$(printf '%s' "$h3_evidence_a6_status" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
        "$(printf '%s' "$h3_evidence_a6_detail" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"
      printf '  },\n'
    fi
    printf '  "pass": %d,\n' "$pass"
    printf '  "fail": %d,\n' "$fail"
    printf '  "cases": [\n'
    local i=0 n=${#result_rows[@]}
    for row in "${result_rows[@]+"${result_rows[@]}"}"; do
      i=$((i + 1))
      local name status detail
      IFS=$'\t' read -r name status detail <<<"$row"
      printf '    {"name": %s, "status": %s, "detail": %s}' \
        "$(printf '%s' "$name" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
        "$(printf '%s' "$status" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
        "$(printf '%s' "$detail" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"
      [ "$i" -lt "$n" ] && printf ',\n' || printf '\n'
    done
    printf '  ]\n'
    printf '}\n'
  } >"$json"

  {
    printf '<?xml version="1.0" encoding="UTF-8"?>\n'
    printf '<testsuite name="acme-local-ca.%s" tests="%d" failures="%d">\n' "$mode" "$((pass + fail))" "$fail"
    for row in "${result_rows[@]+"${result_rows[@]}"}"; do
      local name status detail
      IFS=$'\t' read -r name status detail <<<"$row"
      local esc_name esc_detail
      esc_name="$(printf '%s' "$name" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g')"
      esc_detail="$(printf '%s' "$detail" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')"
      if [ "$status" = fail ]; then
        printf '  <testcase name="%s"><failure>%s</failure></testcase>\n' "$esc_name" "$esc_detail"
      else
        printf '  <testcase name="%s"/>\n' "$esc_name"
      fi
    done
    printf '</testsuite>\n'
  } >"$junit"

  echo "evidence: $json"
  echo "evidence: $junit"
}

# Value-free bounded summary for a log file (never dumps raw log content).
log_summary() {
  local label="$1" path="$2"
  if [ ! -e "$path" ]; then
    printf '%s=missing' "$label"
  elif [ ! -r "$path" ]; then
    printf '%s=unreadable' "$label"
  else
    local lines
    lines="$(wc -l <"$path" 2>/dev/null | tr -d '[:space:]')"
    printf '%s=%s_lines' "$label" "${lines:-unknown}"
  fi
}

# Validate a live HTTP-01 key-authorization response without ever echoing the
# raw token or key authorization into stdout/JSON/JUnit.
check_key_auth_response() {
  local check_name="$1" host="$2" token="$3" resp="$4"
  if [ -n "$token" ] && [ "$resp" != "${resp#"$token".}" ]; then
    ok "$check_name"
    return 0
  fi
  local reason="mismatch"
  if [ -z "$token" ]; then
    reason="missing_token"
  elif [ -z "$resp" ]; then
    reason="empty_response"
  fi
  bad "$check_name" "unexpected HTTP-01 response ($reason; ${#resp} bytes) for Host $host"
  return 1
}

# Confirm both managed hostnames were observed with nonempty distinct challenge
# tokens without printing either path or token on failure.
check_distinct_observed_tokens() {
  local check_name="$1" h1_token="$2" h2_path="$3" h2_token="$4"
  if [ -n "$h1_token" ] && [ -n "$h2_path" ] && [ -n "$h2_token" ] && [ "$h2_token" != "$h1_token" ]; then
    ok "$check_name"
    return 0
  fi
  bad "$check_name" "missing or duplicate challenge token for the second hostname"
  return 1
}

# Confirm a published managed host's non-challenge HTTP request redirects with
# 308 to the exact expected HTTPS Location without ever printing the observed
# Location header into stdout/JSON/JUnit.
check_https_redirect() {
  local check_name="$1" redirect_code="$2" redirect_loc="$3" expected_loc="$4"
  if [ "$redirect_code" = "308" ] && [ "$redirect_loc" = "$expected_loc" ]; then
    ok "$check_name"
    return 0
  fi
  local safe_code="non_numeric"
  case "$redirect_code" in
    [0-9][0-9][0-9]) safe_code="$redirect_code" ;;
    "") safe_code="none" ;;
  esac
  local reason="location_mismatch"
  if [ "$redirect_code" != "308" ]; then
    if [ "$redirect_loc" != "$expected_loc" ]; then
      reason="status_and_location_mismatch"
    else
      reason="status_mismatch"
    fi
  fi
  bad "$check_name" "unexpected HTTPS redirect (status=$safe_code; $reason)"
  return 1
}

# Validate terminal evidence for the independent-CA rejected-authorization
# case. Requires the live-publication check to have passed, the reject tap
# hold timeout marker to be absent, zero timeout504 outcomes, 1..4 actual
# forced404 outcomes sent after release, and exactly one distinct captured
# (host, path) target matching the held validation request. Diagnostics are
# strictly classified/numeric and never emit hosts, paths, tokens, or bodies.
check_reject_terminal_evidence() {
  local check_name="$1" rej_cleaned="$2" rej_failures_after="$3"
  local tap_reject_log="$4" tap_reject_timeout="$5" reject_ka_ok="$6"
  local rej_committed="$7" rej_served_cert="$8" pebble_saw_invalid="$9"
  local expected_host="${10:-}" expected_path="${11:-}"

  local tap_timeout_absent=1
  [ -e "$tap_reject_timeout" ] && tap_timeout_absent=0

  local log_readable=0 forced_count=0 timeout_count=0 distinct_targets=0 matches_expected=0
  if [ -f "$tap_reject_log" ] && [ -r "$tap_reject_log" ]; then
    log_readable=1
    local stats=""
    stats="$(EXPECTED_HOST="$expected_host" EXPECTED_PATH="$expected_path" awk -F'\t' '
      BEGIN { eh = tolower(ENVIRON["EXPECTED_HOST"]); ep = ENVIRON["EXPECTED_PATH"] }
      $3 == "forced404" {
        fc++
        split($1, a, ":")
        h = tolower(a[1])
        key = h SUBSEP $2
        if (!(key in seen)) {
          seen[key] = 1
          dc++
          if (eh != "" && ep != "" && h == eh && $2 == ep) {
            me = 1
          }
        }
      }
      $3 == "timeout504" { tc++ }
      END { print (fc+0), (tc+0), (dc+0), (me+0) }
    ' "$tap_reject_log" 2>/dev/null || echo "0 0 0 0")"
    read -r forced_count timeout_count distinct_targets matches_expected <<<"$stats"
  fi

  local expected_ok=1
  if [ -n "$expected_host" ] || [ -n "$expected_path" ]; then
    if [ "$distinct_targets" -ne 1 ] || [ "$matches_expected" -ne 1 ]; then
      expected_ok=0
    fi
  fi

  if [ "$rej_cleaned" = "1" ] \
    && [ "$reject_ka_ok" = "1" ] \
    && [ "$rej_failures_after" = "1" ] \
    && [ "$log_readable" -eq 1 ] \
    && [ "$tap_timeout_absent" -eq 1 ] \
    && [ "$timeout_count" -eq 0 ] \
    && [ "$forced_count" -ge 1 ] && [ "$forced_count" -le 4 ] \
    && [ "$distinct_targets" -eq 1 ] \
    && [ "$expected_ok" -eq 1 ] \
    && [ -z "$rej_committed" ] \
    && [ "$rej_served_cert" = "0" ] \
    && [ "$pebble_saw_invalid" = "1" ]; then
    ok "$check_name"
    return 0
  fi

  local safe_failures="non_numeric"
  case "$rej_failures_after" in
    "" | *[!0-9]*) ;;
    *) safe_failures="$rej_failures_after" ;;
  esac
  bad "$check_name" \
    "cleaned=$rej_cleaned ka_ok=$reject_ka_ok failures=$safe_failures log_ok=$log_readable tap_timeout=$( [ "$tap_timeout_absent" -eq 1 ] && echo no || echo yes ) timeout504=$timeout_count forced404=$forced_count distinct_targets=$distinct_targets target_match=$expected_ok committed=$( [ -n "$rej_committed" ] && echo yes || echo no ) served_cert=$rej_served_cert pebble_invalid=$pebble_saw_invalid"
  return 1
}

# Read only line 1 (the current generation ID) of the two-line ACME `current`
# commit record (`<current>\n<previous-or-empty>\n`).
read_current_generation_id() {
  local current_file="$1" gen_id=""
  [ -f "$current_file" ] && [ -r "$current_file" ] || return 1
  if ! IFS= read -r gen_id <"$current_file"; then
    [ -n "$gen_id" ] || return 1
  fi
  gen_id="${gen_id%$'\r'}"
  case "$gen_id" in
    "" | */* | . | ..) return 1 ;;
  esac
  printf '%s' "$gen_id"
}

# Verify the served leaf certificate's public key matches the persisted leaf
# key (CSR public key correctness) and differs from account.key. Requires all
# three openssl calls to succeed and return nonempty public keys.
verify_leaf_and_account_keys() {
  local check_name="$1" cert_pem="$2" current_file="$3" account_key="$4"
  if [ ! -f "$current_file" ] || [ ! -r "$current_file" ] || [ ! -f "$cert_pem" ] || [ ! -r "$cert_pem" ]; then
    bad "$check_name" "missing or unreadable committed state current file or served leaf certificate"
    return 1
  fi
  local group_dir gen_id leaf_key_path
  group_dir="$(dirname "$current_file")"
  if ! gen_id="$(read_current_generation_id "$current_file")"; then
    bad "$check_name" "could not read current generation identifier"
    return 1
  fi
  leaf_key_path="$group_dir/generations/$gen_id/leaf.key"
  local served_pub="" leaf_pub="" account_pub=""
  if ! served_pub="$(openssl x509 -in "$cert_pem" -pubkey -noout 2>/dev/null)" || [ -z "$served_pub" ]; then
    bad "$check_name" "failed to extract public key from served leaf certificate"
    return 1
  fi
  if ! leaf_pub="$(openssl pkey -in "$leaf_key_path" -pubout 2>/dev/null)" || [ -z "$leaf_pub" ]; then
    bad "$check_name" "failed to extract public key from persisted leaf key"
    return 1
  fi
  if ! account_pub="$(openssl pkey -in "$account_key" -pubout 2>/dev/null)" || [ -z "$account_pub" ]; then
    bad "$check_name" "failed to extract public key from account key"
    return 1
  fi
  if [ "$served_pub" != "$leaf_pub" ]; then
    bad "$check_name" "served certificate public key does not match persisted leaf key"
    return 1
  fi
  if [ "$served_pub" = "$account_pub" ]; then
    bad "$check_name" "served certificate public key unexpectedly matches account key"
    return 1
  fi
  ok "$check_name"
  return 0
}

# Scan required readable log files for a pattern using `--` so leading-dash
# tokens cannot be parsed as grep options.
# Returns: 0 = clean (no match), 1 = leak matched, 2 = missing/unreadable/error.
scan_pattern_in_files() {
  local mode_flag="$1" pattern="$2"
  shift 2
  local f rc
  for f in "$@"; do
    if [ ! -f "$f" ] || [ ! -r "$f" ]; then
      return 2
    fi
    grep "$mode_flag" -q -- "$pattern" "$f" >/dev/null 2>&1
    rc=$?
    case "$rc" in
      0) return 1 ;;
      1) ;;
      *) return 2 ;;
    esac
  done
  return 0
}

# Verify required readable gateway logs contain no private key markers or
# literal challenge tokens/key authorizations.
# Usage: check_logs_for_secrets <check_name> <label=value ...> -- <file...>
check_logs_for_secrets() {
  local check_name="$1"
  shift
  local -a secrets=()
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--" ]; then
      shift
      break
    fi
    secrets+=("$1")
    shift
  done
  if [ "$#" -eq 0 ]; then
    bad "$check_name" "no log files provided for secret scan"
    return 1
  fi
  local f rc
  for f in "$@"; do
    if [ ! -f "$f" ] || [ ! -r "$f" ]; then
      bad "$check_name" "expected log file is missing or unreadable"
      return 1
    fi
  done
  scan_pattern_in_files -E 'BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY' "$@"
  rc=$?
  if [ "$rc" -eq 1 ]; then
    bad "$check_name" "found private key PEM marker in gateway logs"
    return 1
  elif [ "$rc" -ne 0 ]; then
    bad "$check_name" "secret scan failed while checking for private key PEM marker"
    return 1
  fi
  local entry label value
  for entry in "${secrets[@]+"${secrets[@]}"}"; do
    label="${entry%%=*}"
    value="${entry#*=}"
    if [ -z "$value" ]; then
      bad "$check_name" "missing or empty required secret sample for $label"
      return 1
    fi
    scan_pattern_in_files -F "$value" "$@"
    rc=$?
    if [ "$rc" -eq 1 ]; then
      bad "$check_name" "found $label in gateway logs"
      return 1
    elif [ "$rc" -ne 0 ]; then
      bad "$check_name" "secret scan failed while checking for $label"
      return 1
    fi
  done
  ok "$check_name"
  return 0
}

# Start the HTTP-01 logging/holding reverse proxy tap.
# Uses monotonic hold deadlines and a threading.Condition so *every* matching
# same-host validation request is held until release or deadline expiry. On
# hold timeout it fails closed: writes a value-free timeout marker and responds
# HTTP 504 instead of forwarding to the backend listener.
# Optional 17th argument: path to a file containing an alternate backend port
# (and optional 18th argument: alternate log file) so A4 can route a second
# independent issuer `tardi` process through the same Pebble HTTP port while
# the primary `tardi` gateway keeps running uninterrupted.
# Sets global `a3_tap_pid` to the background python3 PID.
start_http01_tap() {
  local listen_host="$1" listen_port="$2" backend_port="$3"
  local log_path="$4" hold_host="$5" ready_path="$6" release_path="$7" timeout_path="$8"
  local reject_mode_path="$9" reject_log_path="${10}" reject_ready_path="${11}" reject_release_path="${12}" reject_timeout_path="${13}"
  local hold_timeout_s="${14:-10}" tap_out="${15}" tap_err="${16}"
  local backend_port_file="${17:-}" alt_log_path="${18:-}"
  python3 - "$listen_host" "$listen_port" "$backend_port" "$log_path" "$hold_host" \
    "$ready_path" "$release_path" "$timeout_path" \
    "$reject_mode_path" "$reject_log_path" "$reject_ready_path" "$reject_release_path" "$reject_timeout_path" \
    "$hold_timeout_s" "$backend_port_file" "$alt_log_path" \
    >"$tap_out" 2>"$tap_err" <<'PY' &
import http.server, os, socket, sys, threading, time

(
    listen_host,
    listen_port,
    backend_port,
    log_path,
    hold_host,
    ready_path,
    release_path,
    timeout_path,
    reject_mode_path,
    reject_log_path,
    reject_ready_path,
    reject_release_path,
    reject_timeout_path,
    hold_timeout_s,
    backend_port_file,
    alt_log_path,
) = sys.argv[1:17]
listen_port = int(listen_port)
default_backend_port = int(backend_port)
hold_timeout_s = float(hold_timeout_s)

log_lock = threading.Lock()
hold_cond = threading.Condition()
hold_state = {"phase": "idle", "deadline": 0.0}
reject_cond = threading.Condition()
reject_state = {"phase": "idle", "deadline": 0.0}


def atomic_write(path, content):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.replace(tmp, path)


def wait_gate(cond, state, ready_p, release_p, timeout_p, host_only, path):
    with cond:
        if state["phase"] == "released":
            return True
        if state["phase"] == "timed_out":
            return False
        if state["phase"] == "idle":
            state["phase"] = "holding"
            state["deadline"] = time.monotonic() + hold_timeout_s
            atomic_write(ready_p, f"{host_only}\t{path}\n")
            cond.notify_all()
        while state["phase"] == "holding":
            remaining = state["deadline"] - time.monotonic()
            if remaining <= 0:
                state["phase"] = "timed_out"
                atomic_write(timeout_p, "hold_timeout\n")
                cond.notify_all()
                return False
            if os.path.exists(release_p):
                state["phase"] = "released"
                cond.notify_all()
                return True
            cond.wait(timeout=min(0.02, remaining))
        return state["phase"] == "released"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host_hdr = self.headers.get("Host", "")
        # Pebble includes the (non-default) validation port in its Host
        # header, e.g. "name.test:59758"; only the hostname identifies
        # which managed name this validation request is for.
        host_only = host_hdr.split(":", 1)[0]
        if os.path.exists(reject_mode_path) and self.path.startswith("/.well-known/acme-challenge/"):
            # Hold *every* validation request (Pebble issues concurrent
            # multi-perspective GETs) until released or timed out so one
            # unheld peer cannot fail the authorization before the
            # live-publication probe runs. Record the outcome only after
            # wait_gate resolves and the actual response is sent.
            if not wait_gate(
                reject_cond,
                reject_state,
                reject_ready_path,
                reject_release_path,
                reject_timeout_path,
                host_only,
                self.path,
            ):
                body = b"tap-hold-timeout\n"
                self.send_response(504)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                with log_lock:
                    with open(reject_log_path, "a") as f:
                        f.write(f"{host_hdr}\t{self.path}\ttimeout504\n")
                return
            body = b"forced-404\n"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            with log_lock:
                with open(reject_log_path, "a") as f:
                    f.write(f"{host_hdr}\t{self.path}\tforced404\n")
            return
        use_alt = False
        target_port = default_backend_port
        active_log = log_path
        if backend_port_file and os.path.exists(backend_port_file):
            try:
                raw_p = open(backend_port_file).read().strip()
                if raw_p:
                    target_port = int(raw_p)
                    use_alt = True
                    if alt_log_path:
                        active_log = alt_log_path
            except (OSError, ValueError):
                pass
        if (not use_alt) and host_only == hold_host and self.path.startswith("/.well-known/acme-challenge/"):
            if not wait_gate(
                hold_cond,
                hold_state,
                ready_path,
                release_path,
                timeout_path,
                host_only,
                self.path,
            ):
                body = b"tap-hold-timeout\n"
                self.send_response(504)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                with log_lock:
                    with open(active_log, "a") as f:
                        f.write(f"{host_hdr}\t{self.path}\ttimeout504\n")
                return
        with log_lock:
            with open(active_log, "a") as f:
                f.write(f"{host_hdr}\t{self.path}\tforwarded\n")
        self._forward(host_hdr, target_port)

    def _forward(self, host_hdr, target_port):
        try:
            s = socket.create_connection(("127.0.0.1", target_port), timeout=5)
        except OSError:
            body = b"tap: backend unreachable\n"
            self.send_response(502)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        try:
            s.sendall(
                f"GET {self.path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n".encode()
            )
            s.settimeout(5)
            data = b""
            while True:
                try:
                    chunk = s.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
        finally:
            s.close()
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        try:
            code = int(lines[0].split(b" ")[1])
        except (IndexError, ValueError):
            code = 502
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer.allow_reuse_address = True
srv = http.server.ThreadingHTTPServer((listen_host, listen_port), Handler)
srv.serve_forever()
PY
  a3_tap_pid=$!
}

# Verify the pre-issuance tap hold gate did not time out before all probes
# completed, AND that the exact expected key authorization is still live on the
# listener right before release. Never prints tokens or response bodies.
check_tap_hold_gate() {
  local check_name="$1" timeout_marker="$2" listener_port="$3" host="$4" path="$5" expected_resp="$6" body_file="$7"
  if [ -e "$timeout_marker" ]; then
    bad "$check_name" "HTTP-01 tap hold timed out before pre-issuance probes completed"
    return 1
  fi
  local final_code="" final_resp="" final_rc=0
  final_code="$(curl -s --max-time 1 -o "$body_file" -w '%{http_code}' -H "Host: ${host}" "http://127.0.0.1:${listener_port}${path}" 2>/dev/null)" || final_rc=$?
  if [ -r "$body_file" ]; then
    final_resp="$(cat "$body_file")"
    rm -f "$body_file"
  fi
  if [ -e "$timeout_marker" ]; then
    bad "$check_name" "HTTP-01 tap hold timed out during final live-token confirmation probe"
    return 1
  fi
  if [ "$final_code" != "200" ]; then
    bad "$check_name" "final live-token probe returned HTTP ${final_code:-none} (curl_rc=$final_rc) instead of 200 before tap release"
    return 1
  fi
  if [ -z "$expected_resp" ] || [ "$final_resp" != "$expected_resp" ]; then
    bad "$check_name" "final live-token probe body did not match expected key authorization (${#final_resp} bytes)"
    return 1
  fi
  ok "$check_name"
  return 0
}

# ---------------------------------------------------------------- a3 mode --
# #833's acceptance: a local independent ACME test server completes
# HTTP-01 end-to-end issuance through the shipping `tardi` gateway, with
# multi-host isolation, no residue after cleanup, and (since A4/#884 are
# already merged ahead of this harness) the issued certificate actually
# served over a real TLS 1.3 connection selected by SNI.
run_a3() {
  for bin in docker openssl curl python3 git; do
    if ! command -v "$bin" >/dev/null 2>&1; then
      skip_mode "a3: prerequisites" "required tool '$bin' not found on PATH"
      return
    fi
  done
  if ! docker info >/dev/null 2>&1; then
    skip_mode "a3: prerequisites" "docker daemon not reachable (docker info failed)"
    return
  fi

  local work
  work="$(mktemp -d)"
  chmod 700 "$work"
  a3_work="$work"
  a3_pebble_name="tardi-acme-pebble-$$"
  local pebble_name="$a3_pebble_name"

  # --- build (or verify) the exact shipping binary under test ------------
  # An executable bit alone proves nothing about which commit or build
  # options produced it: whatever happened to sit at zig-out/bin/tardi (or
  # wherever TARDI_BIN points) could be stale or compiled with test hooks,
  # while this JSON evidence still records the current `git rev-parse HEAD`.
  # The default path always rebuilds from the current worktree; a TARDI_BIN
  # override is assumed to be a deliberately prepared standard artifact, so
  # it skips the rebuild but is still required to prove its commit/profile
  # provenance below.
  if [ -z "${TARDI_BIN:-}" ]; then
    if ! (cd "$root" && with_timeout 180 ./scripts/zig-build) >"$work/build.log" 2>&1; then
      bad "a3: prerequisites" "bounded standard build failed or timed out: $(tail -20 "$work/build.log")"
      return
    fi
  fi
  if [ ! -x "$tardi" ]; then
    bad "a3: prerequisites" "gateway binary not found/executable at $tardi -- build with: ./scripts/zig-build"
    return
  fi
  local head_sha version_out
  head_sha="$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)"
  version_out="$("$tardi" version 2>/dev/null)"
  case "$version_out" in
    *"acme-experimental=true"* | *"acme-renewal-test-hook=true"*)
      bad "a3: prerequisites" "$tardi unexpectedly reports an experimental or renewal-hook flag (tardi version: '${version_out}'); a3 requires the standard general-profile binary"
      return
      ;;
    *"tls-profile=general, tls-backend=native, commit=${head_sha}"*) ;;
    *)
      bad "a3: prerequisites" "$tardi does not prove it was built from this commit on the general native profile (tardi version: '${version_out}'; expected tls-profile=general, tls-backend=native, commit=${head_sha}); set TARDI_BIN to a standard binary built from this exact commit, or unset TARDI_BIN to let this harness build one"
      return
      ;;
  esac
  ok "a3: the standard gateway binary under test is independently confirmed to be built from this exact commit with no experimental or test hooks"
  record_tardi_metadata "$version_out"

  local h1=tardigrade-acme-a3-one.test
  local h2=tardigrade-acme-a3-two.test
  local unmanaged=tardigrade-acme-a3-unmanaged.test

  # --- figure out an address the Pebble container can actually reach -----
  # On Linux, `--add-host NAME:host-gateway` resolves (from inside the
  # container) to the bridge's own gateway address, not the host's loopback
  # interface; a listener bound only to 127.0.0.1 on the host is therefore
  # unreachable from the container even though `curl https://127.0.0.1/...`
  # on the host itself works fine. Bind the tap -- the only thing the
  # container actually dials -- to that bridge gateway IP instead, and map
  # both Pebble hostnames to the same address.
  local http01_bind_host="127.0.0.1"
  local kernel
  kernel="$(uname -s)"
  if [ "$kernel" = "Linux" ]; then
    http01_bind_host="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}' 2>"$work/docker-net.log")"
    if [ -z "$http01_bind_host" ]; then
      bad "a3: prerequisites" "could not determine the Docker bridge network's gateway IP: $(cat "$work/docker-net.log")"
      return
    fi
  fi
  local -a pebble_add_host_args
  if [ "$kernel" = "Linux" ]; then
    pebble_add_host_args=(--add-host "${h1}:${http01_bind_host}" --add-host "${h2}:${http01_bind_host}")
  else
    pebble_add_host_args=(--add-host "${h1}:host-gateway" --add-host "${h2}:host-gateway")
  fi

  # --- stand up the independent CA as a separate process ------------------
  # Named (not anonymous) and tracked in a3_extract_name *before* the
  # `docker create` call returns, so the EXIT trap can remove it even if a
  # signal arrives during creation or the subsequent `docker cp`, instead of
  # leaking an orphaned extraction container on interruption.
  local extract_cid
  a3_extract_name="tardi-acme-extract-$$"
  extract_cid="$(docker create --name "$a3_extract_name" "$pebble_image" 2>"$work/pebble-pull.log")"
  if [ -z "$extract_cid" ]; then
    bad "a3: pebble image" "docker create failed: $(cat "$work/pebble-pull.log")"
    return
  fi
  docker cp "$extract_cid:/test" "$work/pebble-root" >/dev/null 2>&1
  docker rm -f "$a3_extract_name" >/dev/null 2>&1
  a3_extract_name=""
  if [ ! -f "$work/pebble-root/config/pebble-config.json" ]; then
    bad "a3: pebble image" "could not extract test/config/pebble-config.json from $pebble_image"
    return
  fi

  local http01_port http01_tardi_port pebble_dir_port pebble_mgmt_port main_port
  http01_port="$(free_port)"        # what Pebble is told to dial (the tap)
  http01_tardi_port="$(free_port)"  # what the shipping listener actually binds
  pebble_dir_port="$(free_port)"
  pebble_mgmt_port="$(free_port)"
  main_port="$(free_port)"

  # Only the HTTP-01 validation port is overridden: Pebble is told to make
  # every HTTP-01 validation connection to this port (not real port 80),
  # which the logging/holding tap below binds on the host.
  python3 - "$work/pebble-root/config/pebble-config.json" "$http01_port" <<'PY'
import json, sys
path, port = sys.argv[1], int(sys.argv[2])
with open(path) as f:
    cfg = json.load(f)
cfg["pebble"]["httpPort"] = port
with open(path, "w") as f:
    json.dump(cfg, f)
PY

  # --- the tap: a small logging/holding reverse proxy in front of the real
  # listener. It captures the Host and path (hence the real issued token)
  # of every HTTP-01 validation request Pebble actually makes, supports a
  # reject mode (used first to prove a real independent-CA authorization
  # failure by deliberately returning 404 for a held live challenge), and
  # in normal mode holds *every* validation request to the primary host
  # (bounded by a 10s monotonic deadline) until this script releases it.
  # If the hold ever expires before release, the tap fails closed (writes a
  # value-free timeout marker and responds HTTP 504 instead of forwarding).
  local tap_log="$work/http01-tap.log" tap_ready="$work/http01-tap-ready" tap_release="$work/http01-tap-release"
  local tap_timeout="$work/http01-tap-timeout"
  local tap_reject_mode="$work/http01-tap-reject-mode" tap_reject_log="$work/http01-tap-reject.log"
  local tap_reject_ready="$work/http01-tap-reject-ready" tap_reject_release="$work/http01-tap-reject-release"
  local tap_reject_timeout="$work/http01-tap-reject-timeout"
  local tap_hold_timeout_s="${ACME_TAP_HOLD_TIMEOUT_S:-10}"
  : >"$tap_log"
  : >"$tap_reject_log"
  start_http01_tap \
    "$http01_bind_host" "$http01_port" "$http01_tardi_port" \
    "$tap_log" "$h1" "$tap_ready" "$tap_release" "$tap_timeout" \
    "$tap_reject_mode" "$tap_reject_log" "$tap_reject_ready" "$tap_reject_release" "$tap_reject_timeout" \
    "$tap_hold_timeout_s" "$work/tap.out" "$work/tap.err"

  local tap_wait_i=0 tap_up=0
  while [ "$tap_wait_i" -lt 40 ]; do
    if python3 -c "import socket; socket.create_connection(('${http01_bind_host}', ${http01_port}), timeout=0.2).close()" 2>/dev/null; then
      tap_up=1
      break
    fi
    kill -0 "$a3_tap_pid" 2>/dev/null || break
    tap_wait_i=$((tap_wait_i + 1)); sleep 0.25
  done
  if [ "$tap_up" -ne 1 ]; then
    bad "a3: prerequisites" "the HTTP-01 logging tap never started listening on ${http01_bind_host}:${http01_port}: $(cat "$work/tap.err" 2>/dev/null)"
    return
  fi

  if ! docker run -d --name "$pebble_name" \
    -p "127.0.0.1:${pebble_dir_port}:14000" \
    -p "127.0.0.1:${pebble_mgmt_port}:15000" \
    "${pebble_add_host_args[@]}" \
    -v "$work/pebble-root:/test:ro" \
    -e PEBBLE_VA_NOSLEEP=1 \
    "$pebble_image" -config /test/config/pebble-config.json \
    >"$work/pebble-run.log" 2>&1; then
    bad "a3: pebble startup" "docker run failed: $(cat "$work/pebble-run.log")"
    return
  fi

  local minica="$work/pebble-root/certs/pebble.minica.pem"
  local i=0 pebble_ready=0
  while [ "$i" -lt 60 ]; do
    if curl -s --cacert "$minica" --max-time 2 "https://127.0.0.1:${pebble_dir_port}/dir" >"$work/pebble-dir.json" 2>/dev/null \
      && grep -q '"newOrder"' "$work/pebble-dir.json"; then
      pebble_ready=1
      break
    fi
    docker inspect -f '{{.State.Running}}' "$pebble_name" 2>/dev/null | grep -q true || break
    i=$((i + 1)); sleep 0.25
  done
  if [ "$pebble_ready" -ne 1 ]; then
    docker logs "$pebble_name" >"$work/pebble-startup.log" 2>&1 || true
    bad "a3: independent CA process became ready" "Pebble never served a valid ACME directory; $(log_summary pebble_startup "$work/pebble-startup.log")"
    return
  fi
  ok "a3: independent Pebble CA process is up and serving a real ACME directory over TLS"

  curl -s --cacert "$minica" --max-time 2 "https://127.0.0.1:${pebble_mgmt_port}/roots/0" -o "$work/pebble-issuing-root.pem" 2>/dev/null
  if ! openssl x509 -in "$work/pebble-issuing-root.pem" -noout 2>/dev/null; then
    bad "a3: fetched the independent CA's issuing root" "GET /roots/0 did not return a parseable certificate"
    return
  fi
  ok "a3: fetched the independent CA's real issuing root certificate over its management API"

  # --- launch helper for the shipping native gateway ----------------------
  # Each process lifetime writes to its own error log and stdout/stderr file
  # so logs are never overwritten/truncated before secret scanning runs.
  cat >"$work/a3.conf" <<CONF
pid $work/a3.pid;
location = /healthz {
    return 200 "acme-a3-ok";
}
CONF

  start_tardi() {
    local tag="$1" target_state_dir="$2"
    TARDIGRADE_CONFIG_PATH="$work/a3.conf" \
    TARDIGRADE_LISTEN_HOST=127.0.0.1 TARDIGRADE_LISTEN_PORT="$main_port" \
    TARDIGRADE_WORKER_THREADS=1 \
    TARDIGRADE_ERROR_LOG_PATH="$work/tardi-${tag}.log" \
    TARDIGRADE_TLS_AUTOMATIC_HTTPS=true \
    TARDIGRADE_TLS_ACME_AGREE_TOS=true \
    TARDIGRADE_TLS_ACME_STATE_DIR="$target_state_dir" \
    TARDIGRADE_TLS_ACME_DOMAINS="${h1},${h2}" \
    TARDIGRADE_TLS_ACME_DIRECTORY_URL="https://127.0.0.1:${pebble_dir_port}/dir" \
    TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH="$minica" \
    TARDIGRADE_TLS_ACME_HTTP01_LISTEN="127.0.0.1:${http01_tardi_port}" \
    TARDIGRADE_TLS_HTTPS_REDIRECT=true \
    "$tardi" >"$work/tardi-${tag}.out" 2>&1 &
    a3_tardi_pid=$!
  }

  # --- negative independent-CA path: rejected authorization via tap 404 ---
  # Run against an isolated state dir first so the failed attempt cannot
  # interfere with happy-path issuance. The tap holds Pebble's first live
  # HTTP-01 validation request while we verify tardi actually published it,
  # then deliberately returns HTTP 404 to Pebble. We assert bounded cleanup
  # of the actual token, terminal failure recording without immediate retry,
  # no committed/served certificate, and clean gateway logs.
  local reject_state_dir="$work/state-reject"
  mkdir -p "$reject_state_dir"
  chmod 700 "$reject_state_dir"
  : >"$tap_reject_mode"
  start_tardi "reject" "$reject_state_dir"

  local rej_wait_i=0 rej_ready_seen=0
  while [ "$rej_wait_i" -lt 160 ]; do
    [ -s "$tap_reject_ready" ] && { rej_ready_seen=1; break; }
    kill -0 "$a3_tardi_pid" 2>/dev/null || break
    rej_wait_i=$((rej_wait_i + 1)); sleep 0.25
  done
  if [ "$rej_ready_seen" -ne 1 ]; then
    docker logs "$pebble_name" >"$work/pebble-reject.log" 2>&1 || true
    bad "a3: independent-CA rejected authorization cleans up live challenge and emits no certificate" \
      "no live validation request observed in reject mode; $(log_summary tardi_reject "$work/tardi-reject.log") $(log_summary pebble_reject "$work/pebble-reject.log")"
    kill "$a3_tardi_pid" 2>/dev/null; wait "$a3_tardi_pid" 2>/dev/null; a3_tardi_pid=""
    rm -f "$tap_reject_mode"
  else
    local reject_host="" reject_path="" reject_token="" reject_resp="" reject_http_code="" reject_probe_rc=0 reject_ka_ok=0
    IFS=$'\t' read -r reject_host reject_path <"$tap_reject_ready"
    reject_token="${reject_path##*/}"
    reject_http_code="$(curl -s --max-time 1 -o "$work/reject-probe.body" -w '%{http_code}' -H "Host: ${reject_host}" "http://127.0.0.1:${http01_tardi_port}${reject_path}" 2>/dev/null)" || reject_probe_rc=$?
    if [ -r "$work/reject-probe.body" ]; then
      reject_resp="$(cat "$work/reject-probe.body")"
      rm -f "$work/reject-probe.body"
    fi
    if [ -e "$tap_reject_timeout" ]; then
      bad "a3: rejected-authorization probe confirms live challenge was published before tap returned 404" \
        "HTTP-01 tap reject hold timed out before live-publication probe completed"
    elif [ "$reject_http_code" = "200" ]; then
      if check_key_auth_response \
        "a3: rejected-authorization probe confirms live challenge was published before tap returned 404" \
        "$reject_host" "$reject_token" "$reject_resp"; then
        reject_ka_ok=1
      fi
    else
      bad "a3: rejected-authorization probe confirms live challenge was published before tap returned 404" \
        "expected HTTP 200 for live held challenge on Host $reject_host, got HTTP ${reject_http_code:-none} (curl_rc=$reject_probe_rc)"
    fi

    : >"$tap_reject_release"

    local rej_poll_i=0 rej_cleaned=0 rej_renewal_file="" rej_failures=0
    while [ "$rej_poll_i" -lt 80 ]; do
      local rej_code
      rej_code="$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' -H "Host: ${reject_host}" "http://127.0.0.1:${http01_tardi_port}${reject_path}" 2>/dev/null)"
      rej_renewal_file="$(find "$reject_state_dir/groups" -maxdepth 2 -name renewal.json 2>/dev/null | head -n 1)"
      if [ -n "$rej_renewal_file" ] && [ -r "$rej_renewal_file" ]; then
        rej_failures="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("failures", 0))' "$rej_renewal_file" 2>/dev/null || echo 0)"
      fi
      if [ "$rej_code" = "404" ] && [ "${rej_failures:-0}" -ge 1 ]; then
        rej_cleaned=1
        break
      fi
      kill -0 "$a3_tardi_pid" 2>/dev/null || break
      rej_poll_i=$((rej_poll_i + 1)); sleep 0.25
    done

    # Allow a brief settle window to verify the gateway does not immediately
    # retry the failed authorization.
    sleep 2
    local rej_failures_after=0 rej_committed=""
    if [ -n "$rej_renewal_file" ] && [ -r "$rej_renewal_file" ]; then
      rej_failures_after="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("failures", 0))' "$rej_renewal_file" 2>/dev/null || echo 0)"
    fi
    rej_committed="$(find "$reject_state_dir/groups" \( -name current -o -name chain.pem \) 2>/dev/null | head -n 1)"

    docker logs "$pebble_name" >"$work/pebble-reject.log" 2>&1 || true
    local pebble_saw_invalid=0
    if grep -Eiq -- 'invalid|404|non-200|status 404' "$work/pebble-reject.log" 2>/dev/null; then
      pebble_saw_invalid=1
    fi

    with_timeout 8 openssl s_client -connect "127.0.0.1:${main_port}" -servername "$h1" \
      -alpn http/1.1 </dev/null >"$work/reject-tls.out" 2>"$work/reject-tls.err"
    local rej_served_cert=0
    if grep -q -- 'BEGIN CERTIFICATE' "$work/reject-tls.out" "$work/reject-tls.err" 2>/dev/null; then
      rej_served_cert=1
    fi

    check_reject_terminal_evidence \
      "a3: independent-CA rejected authorization (forced 404) fails terminally, cleans up the live token, emits no certificate, and does not immediately retry" \
      "$rej_cleaned" "$rej_failures_after" "$tap_reject_log" "$tap_reject_timeout" \
      "$reject_ka_ok" "$rej_committed" "$rej_served_cert" "$pebble_saw_invalid" \
      "$reject_host" "$reject_path"

    local old_rej_pid="$a3_tardi_pid"
    kill "$old_rej_pid" 2>/dev/null; wait "$old_rej_pid" 2>/dev/null; a3_tardi_pid=""
    rm -f "$tap_reject_mode"

    local -a reject_scan_secrets=("rejected challenge token=$reject_token")
    if [ "$reject_ka_ok" -eq 1 ]; then
      reject_scan_secrets+=("rejected key authorization=$reject_resp")
    fi
    check_logs_for_secrets \
      "a3: rejected-authorization gateway logs leak no private key material, challenge token, or key authorization" \
      "${reject_scan_secrets[@]}" \
      -- "$work/tardi-reject.log" "$work/tardi-reject.out"
  fi

  # --- happy-path issuance against a fresh isolated state dir -------------
  local state_dir="$work/state"
  mkdir -p "$state_dir"
  chmod 700 "$state_dir"
  start_tardi "initial" "$state_dir"

  # chain_for HOST -> writes PEM cert blocks served for that SNI to
  # $work/chain-<host>-N.pem (leaf is N=0), for independent openssl
  # verification (never the production ACME client).
  chain_for() {
    local sni="$1" prefix="$2"
    with_timeout 8 openssl s_client -connect "127.0.0.1:${main_port}" -servername "$sni" \
      -alpn http/1.1 -showcerts </dev/null >"$work/${prefix}.raw" 2>"$work/${prefix}.err"
    python3 - "$work/${prefix}.raw" "$work/${prefix}" <<'PY'
import re, sys
data = open(sys.argv[1]).read()
blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", data, re.S)
for i, b in enumerate(blocks):
    open(f"{sys.argv[2]}-{i}.pem", "w").write(b + "\n")
print(len(blocks))
PY
  }

  wait_served() {
    local host="$1" deadline_s="$2"
    local started body_file="$work/served-$host.out" body=""
    started="$(date +%s)"
    while true; do
      if curl -s --fail --cacert "$work/pebble-issuing-root.pem" --resolve "${host}:${main_port}:127.0.0.1" \
        --max-time 3 "https://${host}:${main_port}/healthz" -o "$body_file" 2>/dev/null; then
        body="$(cat "$body_file" 2>/dev/null || true)"
        rm -f "$body_file"
        [ "$body" = acme-a3-ok ] && return 0
      fi
      rm -f "$body_file"
      kill -0 "$a3_tardi_pid" 2>/dev/null || return 1
      [ $(( $(date +%s) - started )) -ge "$deadline_s" ] && return 1
      sleep 0.5
    done
  }

  # --- observe the CA's *real* validation request for h1, with it still
  # held open at the tap, and independently probe the real listener with
  # the actual token/Host before letting the CA's own validation proceed.
  # This is the only thing in this harness that both (a) proves the CA
  # container's request genuinely reached the host-bound listener over the
  # Docker bridge, and (b) gives the challenge Host/token/cleanup checks
  # below something real to check, instead of an invented token that would
  # 404 regardless of whether cleanup actually happened.
  local tap_wait_i2=0 tap_ready_seen=0
  while [ "$tap_wait_i2" -lt 160 ]; do
    [ -s "$tap_ready" ] && { tap_ready_seen=1; break; }
    kill -0 "$a3_tardi_pid" 2>/dev/null || break
    tap_wait_i2=$((tap_wait_i2 + 1)); sleep 0.25
  done
  if [ "$tap_ready_seen" -ne 1 ]; then
    docker logs "$pebble_name" >"$work/pebble.log" 2>&1 || true
    bad "a3: real independent-CA HTTP-01 issuance served through the shipping gateway" \
      "the independent CA never attempted a real HTTP-01 validation request against the host-bound listener within 40s; $(log_summary tardi_initial "$work/tardi-initial.log") $(log_summary pebble "$work/pebble.log")"
    return
  fi

  local real_host real_path real_token
  IFS=$'\t' read -r real_host real_path <"$tap_ready"
  real_token="${real_path##*/}"

  if [ "$real_host" = "$h1" ]; then
    ok "a3: the independent CA's own real HTTP-01 validation request is independently observed reaching the host-bound listener for $h1 over the Docker bridge"
  else
    bad "a3: the independent CA's own real HTTP-01 validation request is independently observed reaching the host-bound listener for $h1 over the Docker bridge" \
      "captured validation request was for host '$real_host', expected $h1"
  fi

  # All pre-release probes are budgeted to --max-time 1 (6 probes + 1 final
  # confirmation probe = 7s worst-case, strictly below the 10s monotonic tap
  # hold deadline). check_tap_hold_gate fails closed if the hold expired or if
  # the exact key authorization is no longer live right before release.
  local correct_resp correct_ka_ok=0
  correct_resp="$(curl -s --max-time 1 -H "Host: ${h1}" "http://127.0.0.1:${http01_tardi_port}${real_path}" 2>/dev/null)"
  if check_key_auth_response \
    "a3: the real HTTP-01 listener serves the correct key authorization for the issued token under its correct Host" \
    "$h1" "$real_token" "$correct_resp"; then
    correct_ka_ok=1
  fi

  local cross_host_code
  cross_host_code="$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' -H "Host: ${h2}" "http://127.0.0.1:${http01_tardi_port}${real_path}" 2>/dev/null)"
  if [ "$cross_host_code" = "404" ]; then
    ok "a3: the real HTTP-01 listener does not serve the issued token's key authorization under a different managed Host"
  else
    bad "a3: the real HTTP-01 listener does not serve the issued token's key authorization under a different managed Host" \
      "GET for $h2 unexpectedly returned HTTP $cross_host_code instead of 404"
  fi

  local wrong_token_code unmanaged_host_code non_challenge_pre_code post_challenge_code
  wrong_token_code="$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' -H "Host: ${h1}" "http://127.0.0.1:${http01_tardi_port}/.well-known/acme-challenge/wrong-token-not-published" 2>/dev/null)"
  if [ "$wrong_token_code" = "404" ]; then
    ok "a3: the real HTTP-01 listener rejects an unpublished token under a managed Host with 404"
  else
    bad "a3: the real HTTP-01 listener rejects an unpublished token under a managed Host with 404" \
      "wrong token returned HTTP $wrong_token_code instead of 404"
  fi

  unmanaged_host_code="$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' -H "Host: ${unmanaged}" "http://127.0.0.1:${http01_tardi_port}${real_path}" 2>/dev/null)"
  if [ "$unmanaged_host_code" = "421" ]; then
    ok "a3: the real HTTP-01 listener rejects an unmanaged Host requesting a live challenge token with 421"
  else
    bad "a3: the real HTTP-01 listener rejects an unmanaged Host requesting a live challenge token with 421" \
      "unmanaged Host returned HTTP $unmanaged_host_code instead of 421"
  fi

  non_challenge_pre_code="$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' -H "Host: ${h1}" "http://127.0.0.1:${http01_tardi_port}/healthz" 2>/dev/null)"
  if [ "$non_challenge_pre_code" = "404" ]; then
    ok "a3: non-challenge HTTP requests for an unpublished managed Host return 404 rather than redirecting or exposing gateway routes"
  else
    bad "a3: non-challenge HTTP requests for an unpublished managed Host return 404 rather than redirecting or exposing gateway routes" \
      "GET /healthz pre-issuance returned HTTP $non_challenge_pre_code instead of 404"
  fi

  post_challenge_code="$(curl -s --max-time 1 -X POST -o /dev/null -w '%{http_code}' -H "Host: ${h1}" "http://127.0.0.1:${http01_tardi_port}${real_path}" 2>/dev/null)"
  if [ "$post_challenge_code" = "404" ]; then
    ok "a3: non-GET/HEAD methods on the real HTTP-01 challenge path are rejected with 404"
  else
    bad "a3: non-GET/HEAD methods on the real HTTP-01 challenge path are rejected with 404" \
      "POST challenge path returned HTTP $post_challenge_code instead of 404"
  fi

  if ! check_tap_hold_gate \
    "a3: pre-issuance HTTP-01 probes completed within the bounded tap hold before release" \
    "$tap_timeout" "$http01_tardi_port" "$h1" "$real_path" "$correct_resp" "$work/final-probe.body"; then
    return
  fi

  : >"$tap_release"

  if ! wait_served "$h1" 90; then
    if [ -e "$tap_timeout" ]; then
      bad "a3: pre-issuance HTTP-01 probes completed within the bounded tap hold before release" \
        "HTTP-01 tap hold timed out before release took effect"
      return
    fi
    docker logs "$pebble_name" >"$work/pebble.log" 2>&1 || true
    bad "a3: real independent-CA HTTP-01 issuance served through the shipping gateway" \
      "gateway never served a CA-verified certificate for $h1 in time; $(log_summary tardi_initial "$work/tardi-initial.log") $(log_summary pebble "$work/pebble.log")"
    return
  fi
  if [ -e "$tap_timeout" ]; then
    bad "a3: pre-issuance HTTP-01 probes completed within the bounded tap hold before release" \
      "HTTP-01 tap hold timed out before release took effect"
    return
  fi
  if ! wait_served "$h2" 20; then
    bad "a3: multi-identifier order (second SAN) served through the shipping gateway" \
      "gateway never served a CA-verified certificate for $h2; $(log_summary tardi_initial "$work/tardi-initial.log")"
    return
  fi
  ok "a3: real independent-CA HTTP-01 issuance of a multi-SAN order served end to end through the shipping gateway"

  # --- independent wire-level verification (plain TLS, not the ACME client) --
  if chain_for "$h1" "chain-h1" >/dev/null 2>&1 && [ -f "$work/chain-h1-0.pem" ]; then
    local san_text
    san_text="$(openssl x509 -in "$work/chain-h1-0.pem" -noout -text 2>/dev/null)"
    if echo "$san_text" | grep -q "DNS:${h1}" && echo "$san_text" | grep -q "DNS:${h2}"; then
      ok "a3: served certificate's SAN independently verified to cover both managed names"
    else
      bad "a3: served certificate's SAN independently verified to cover both managed names" "SAN did not list both $h1 and $h2"
    fi
    if [ -f "$work/chain-h1-1.pem" ]; then
      if openssl verify -CAfile "$work/pebble-issuing-root.pem" -untrusted "$work/chain-h1-1.pem" "$work/chain-h1-0.pem" >/dev/null 2>"$work/verify.err"; then
        ok "a3: served certificate chain independently verifies against the real CA's fetched issuing root"
      else
        bad "a3: served certificate chain independently verifies against the real CA's fetched issuing root" "openssl verify failed; $(log_summary verify_err "$work/verify.err")"
      fi
    else
      bad "a3: served certificate chain independently verifies against the real CA's fetched issuing root" "no intermediate certificate in the served chain"
    fi
  else
    bad "a3: served certificate's SAN independently verified to cover both managed names" "could not fetch the served chain over TLS"
  fi

  # Fail-closed: an SNI nobody issued for gets no credential at all (no
  # default identity is configured in this harness).
  with_timeout 8 openssl s_client -connect "127.0.0.1:${main_port}" -servername "$unmanaged" \
    -alpn http/1.1 </dev/null >"$work/unmanaged.out" 2>"$work/unmanaged.err"
  if ! grep -q 'BEGIN CERTIFICATE' "$work/unmanaged.out" "$work/unmanaged.err"; then
    ok "a3: an unmanaged SNI identity is refused rather than falling back to a managed certificate"
  else
    bad "a3: an unmanaged SNI identity is refused rather than falling back to a managed certificate" "handshake for $unmanaged unexpectedly presented a certificate"
  fi

  # The real HTTP-01 listener must not keep serving challenge material once
  # the order that published it is done -- checked against the *actual*
  # issued tokens for both hosts captured by the tap, not invented ones.
  local h2_path="" h2_token=""
  h2_path="$(awk -F'\t' -v h="$h2" '{split($1,a,":"); if (a[1]==h && $2 ~ /^\/\.well-known\/acme-challenge\//) {print $2; exit}}' "$tap_log")"
  h2_token="${h2_path##*/}"
  check_distinct_observed_tokens \
    "a3: the independent CA's own real HTTP-01 validation requests were observed for both managed hostnames with distinct tokens" \
    "$real_token" "$h2_path" "$h2_token"

  local residue_code residue_code_h2
  residue_code="$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' -H "Host: ${h1}" "http://127.0.0.1:${http01_tardi_port}${real_path}" 2>/dev/null)"
  if [ "$residue_code" = "404" ]; then
    ok "a3: the real HTTP-01 listener leaves no challenge residue for the actual issued token after issuance"
  else
    bad "a3: the real HTTP-01 listener leaves no challenge residue for the actual issued token after issuance" \
      "listener still answered the real issued token with HTTP $residue_code after issuance completed"
  fi

  if [ -n "$h2_path" ]; then
    residue_code_h2="$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' -H "Host: ${h2}" "http://127.0.0.1:${http01_tardi_port}${h2_path}" 2>/dev/null)"
    if [ "$residue_code_h2" = "404" ]; then
      ok "a3: the real HTTP-01 listener leaves no challenge residue for the second managed host's issued token"
    else
      bad "a3: the real HTTP-01 listener leaves no challenge residue for the second managed host's issued token" \
        "listener still answered $h2's issued token with HTTP $residue_code_h2 after issuance completed"
    fi
  fi

  # Verify post-issuance HTTPS redirect semantics on the HTTP-01 listener:
  # published managed hosts redirect non-challenge paths with 308 while
  # challenge paths stay exempt (checked above) and unmanaged hosts get 404.
  local redirect_headers redirect_code redirect_loc unmanaged_non_challenge_code
  redirect_headers="$(curl -s -D - -o /dev/null --max-time 3 -H "Host: ${h1}" "http://127.0.0.1:${http01_tardi_port}/healthz" 2>/dev/null)"
  redirect_code="$(printf '%s\n' "$redirect_headers" | awk 'NR==1{print $2}')"
  redirect_loc="$(printf '%s\n' "$redirect_headers" | awk 'tolower($1)=="location:"{sub(/\r$/,""); sub(/^[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:[ \t]*/,""); print; exit}')"
  check_https_redirect \
    "a3: non-challenge HTTP requests for a published managed Host redirect with 308 to the configured HTTPS port" \
    "$redirect_code" "$redirect_loc" "https://${h1}:${main_port}/healthz"
  unmanaged_non_challenge_code="$(curl -s --max-time 3 -o /dev/null -w '%{http_code}' -H "Host: ${unmanaged}" "http://127.0.0.1:${http01_tardi_port}/healthz" 2>/dev/null)"
  if [ "$unmanaged_non_challenge_code" = "404" ]; then
    ok "a3: non-challenge HTTP requests for an unmanaged Host are not redirected and return 404"
  else
    bad "a3: non-challenge HTTP requests for an unmanaged Host are not redirected and return 404" \
      "got HTTP $unmanaged_non_challenge_code instead of 404"
  fi

  # Verify the served leaf certificate's public key matches the persisted
  # leaf key (CSR public key correctness) and differs from account.key.
  local current_file
  current_file="$(find "$state_dir/groups" -maxdepth 2 -name current 2>/dev/null | head -n 1)"
  verify_leaf_and_account_keys \
    "a3: served certificate's public key matches the persisted leaf key and differs from the account key" \
    "$work/chain-h1-0.pem" "$current_file" "$state_dir/account.key"

  local -a main_scan_secrets=("h1 challenge token=$real_token" "h2 challenge token=$h2_token")
  if [ "$correct_ka_ok" -eq 1 ]; then
    main_scan_secrets+=("key authorization=$correct_resp")
  fi

  # --- restart recovery with the CA process stopped: no network needed ---
  local fingerprint_before fingerprint_after fingerprint_before_h2 fingerprint_after_h2
  fingerprint_before="$(openssl x509 -in "$work/chain-h1-0.pem" -noout -fingerprint -sha256 2>/dev/null)"
  chain_for "$h2" "chain-h2" >/dev/null 2>&1
  fingerprint_before_h2="$(openssl x509 -in "$work/chain-h2-0.pem" -noout -fingerprint -sha256 2>/dev/null)"
  local old_tardi_pid="$a3_tardi_pid"
  kill "$old_tardi_pid" 2>/dev/null; wait "$old_tardi_pid" 2>/dev/null; a3_tardi_pid=""

  # Scan the initial gateway lifetime logs *after* shutdown/wait so buffered
  # or teardown log lines cannot escape the secret-redaction gate.
  check_logs_for_secrets \
    "a3: gateway logs leak no private key material, challenge tokens, or key authorizations" \
    "${main_scan_secrets[@]}" \
    -- "$work/tardi-initial.log" "$work/tardi-initial.out"

  # The offline-restart claim only means something if the CA is actually
  # down: a failed or unconfirmed `docker stop` could leave Pebble reachable
  # and have it unintentionally re-serve the old certificate, falsely
  # passing a test that's supposed to prove recovery with no CA reachable.
  if ! docker stop --time 5 "$pebble_name" >/dev/null 2>"$work/pebble-stop.err"; then
    bad "a3: a restart recovers and serves the same committed certificate with the CA process stopped" \
      "could not stop the independent CA container to prove the restart test is actually offline: $(cat "$work/pebble-stop.err")"
    return
  fi
  if [ "$(docker inspect -f '{{.State.Running}}' "$pebble_name" 2>/dev/null)" != false ]; then
    bad "a3: a restart recovers and serves the same committed certificate with the CA process stopped" \
      "the independent CA container is not confirmed stopped; restart test would not prove offline recovery"
    return
  fi

  start_tardi "restart" "$state_dir"
  if kill -0 "$old_tardi_pid" 2>/dev/null; then
    bad "a3: a restart recovers and serves the same committed certificate with the CA process stopped" "the pre-restart gateway process ($old_tardi_pid) is still alive; restart test would be meaningless"
  elif wait_served "$h1" 15; then
    chain_for "$h1" "chain-h1-restart" >/dev/null 2>&1
    fingerprint_after="$(openssl x509 -in "$work/chain-h1-restart-0.pem" -noout -fingerprint -sha256 2>/dev/null)"
    if [ -n "$fingerprint_before" ] && [ "$fingerprint_before" = "$fingerprint_after" ]; then
      ok "a3: a restart recovers and serves the same committed certificate with the CA process stopped"
    else
      bad "a3: a restart recovers and serves the same committed certificate with the CA process stopped" "fingerprint changed or was empty across restart"
    fi

    # A regression in startup rehydration could restore only the first SNI;
    # independently confirm the second managed name also survives.
    if ! wait_served "$h2" 15; then
      bad "a3: a restart recovers and serves the second managed name's certificate with the CA process stopped" "$h2 not served after restart"
    else
      chain_for "$h2" "chain-h2-restart" >/dev/null 2>&1
      fingerprint_after_h2="$(openssl x509 -in "$work/chain-h2-restart-0.pem" -noout -fingerprint -sha256 2>/dev/null)"
      if [ -n "$fingerprint_before_h2" ] && [ "$fingerprint_before_h2" = "$fingerprint_after_h2" ]; then
        ok "a3: a restart recovers and serves the second managed name's certificate with the CA process stopped"
      else
        bad "a3: a restart recovers and serves the second managed name's certificate with the CA process stopped" "fingerprint differs or is missing for $h2 across restart"
      fi
    fi
  else
    bad "a3: a restart recovers and serves the same committed certificate with the CA process stopped" "gateway did not serve $h1 again after a restart with no CA reachable; $(log_summary tardi_restart "$work/tardi-restart.log")"
  fi

  # Stop the post-restart gateway and scan its logs as well so both process
  # lifetimes are covered by the secret-redaction gate.
  if [ -n "$a3_tardi_pid" ]; then
    kill "$a3_tardi_pid" 2>/dev/null; wait "$a3_tardi_pid" 2>/dev/null; a3_tardi_pid=""
  fi
  check_logs_for_secrets \
    "a3: post-restart gateway logs leak no private key material, challenge tokens, or key authorizations" \
    "${main_scan_secrets[@]}" \
    -- "$work/tardi-restart.log" "$work/tardi-restart.out"
  # Leave teardown (killing the gateway and tap, removing the Pebble
  # container, and the work dir) to the top-level `cleanup` EXIT trap,
  # which runs exactly once whether this mode succeeded, failed, or
  # returned early above.
}

# Check an HTTP status code with value-free diagnostics.
check_http_status() {
  local check_name="$1" got_code="$2" want_code="$3" context="${4:-}"
  if [ "$got_code" = "$want_code" ]; then
    ok "$check_name"
    return 0
  fi
  local safe_got="non_numeric"
  case "$got_code" in
    [0-9][0-9][0-9]) safe_got="$got_code" ;;
    "") safe_got="none" ;;
  esac
  if [ -n "$context" ]; then
    bad "$check_name" "expected HTTP $want_code, got HTTP $safe_got ($context)"
  else
    bad "$check_name" "expected HTTP $want_code, got HTTP $safe_got"
  fi
  return 1
}

# Verify durable ACME state-dir and committed-generation file types and
# permissions (design §4.4, §9.2):
#   - state_dir, groups, group_dir, generations, gen_dir: real dir (no symlink), mode 0700
#   - account.key, account.json, current, leaf.key, chain.pem, meta.json: real file (no symlink), mode 0600
#   - current_file lives directly inside state_dir/groups/<group_id>/
#   - entire state_dir tree traversal succeeds with zero symlinks and zero *.tmp entries
# Value-free diagnostics only.
file_mode_octal() {
  python3 - "$1" <<'PY'
import os, stat, sys
p = sys.argv[1]
try:
    st = os.lstat(p)
except OSError:
    print("missing")
    sys.exit(1)
if stat.S_ISLNK(st.st_mode):
    print("symlink")
    sys.exit(1)
print(format(stat.S_IMODE(st.st_mode), "03o"))
PY
}

check_state_dir_permissions() {
  local check_name="$1" state_dir="$2" current_file="$3"
  local gen_id="" report="" rc=0

  if ! gen_id="$(read_current_generation_id "$current_file")"; then
    bad "$check_name" "insecure or incomplete durable state (current_id=invalid)"
    return 1
  fi

  report="$(python3 - "$state_dir" "$current_file" "$gen_id" <<'PY'
import os, stat, sys

state_dir, current_file, gen_id = sys.argv[1:4]
failures = []

def check_entry(label, path, expect_dir, expect_mode):
    try:
        st = os.lstat(path)
    except OSError:
        failures.append(f"{label}=missing")
        return
    if stat.S_ISLNK(st.st_mode):
        failures.append(f"{label}=symlink")
        return
    if expect_dir:
        if not stat.S_ISDIR(st.st_mode):
            failures.append(f"{label}=not_dir")
            return
    else:
        if not stat.S_ISREG(st.st_mode):
            failures.append(f"{label}=not_reg")
            return
    mode = stat.S_IMODE(st.st_mode)
    if mode != expect_mode:
        failures.append(f"{label}={mode:03o}")

real_state = os.path.abspath(state_dir)
real_groups = os.path.abspath(os.path.join(real_state, "groups"))
real_current = os.path.abspath(current_file)
group_dir = os.path.dirname(real_current)
if os.path.dirname(group_dir) != real_groups:
    failures.append("current_parent=outside_groups")

generations_dir = os.path.join(group_dir, "generations")
gen_dir = os.path.join(generations_dir, gen_id)

check_entry("state_dir", real_state, True, 0o700)
check_entry("account.key", os.path.join(real_state, "account.key"), False, 0o600)
check_entry("account.json", os.path.join(real_state, "account.json"), False, 0o600)
check_entry("groups_dir", real_groups, True, 0o700)
check_entry("group_dir", group_dir, True, 0o700)
check_entry("current", real_current, False, 0o600)
check_entry("generations_dir", generations_dir, True, 0o700)
check_entry("gen_dir", gen_dir, True, 0o700)
for fname in ("leaf.key", "chain.pem", "meta.json"):
    check_entry(fname, os.path.join(gen_dir, fname), False, 0o600)

walk_errors = 0
symlink_count = 0
tmp_count = 0
def on_err(_err):
    global walk_errors
    walk_errors += 1

for root, dirs, files in os.walk(real_state, followlinks=False, onerror=on_err):
    for name in dirs:
        p = os.path.join(root, name)
        try:
            st = os.lstat(p)
        except OSError:
            walk_errors += 1
            continue
        if stat.S_ISLNK(st.st_mode):
            symlink_count += 1
        if name.endswith(".tmp"):
            tmp_count += 1
    for name in files:
        p = os.path.join(root, name)
        try:
            st = os.lstat(p)
        except OSError:
            walk_errors += 1
            continue
        if stat.S_ISLNK(st.st_mode):
            symlink_count += 1
        if name.endswith(".tmp"):
            tmp_count += 1

if walk_errors > 0:
    failures.append(f"walk_errors={walk_errors}")
if symlink_count > 0:
    failures.append(f"symlinks={symlink_count}")
if tmp_count > 0:
    failures.append(f"stray_tmp={tmp_count}")

if failures:
    print(" ".join(failures))
    sys.exit(1)
PY
)" || rc=$?

  if [ "$rc" -eq 0 ]; then
    ok "$check_name"
    return 0
  fi
  bad "$check_name" "insecure or incomplete durable state (${report:-validator_failed})"
  return 1
}

# Extract a certificate's SHA-256 fingerprint via openssl (fails closed if
# missing/unparseable/empty).
cert_fingerprint_sha256() {
  local cert_pem="$1" fp=""
  [ -f "$cert_pem" ] && [ -r "$cert_pem" ] || return 1
  fp="$(openssl x509 -in "$cert_pem" -noout -fingerprint -sha256 2>/dev/null)" || return 1
  [ -n "$fp" ] || return 1
  printf '%s' "$fp"
}

check_cert_fingerprint_matches() {
  local check_name="$1" cert_pem="$2" expected_fp="$3"
  local got_fp=""
  if [ -z "$expected_fp" ]; then
    bad "$check_name" "expected certificate fingerprint is empty"
    return 1
  fi
  if ! got_fp="$(cert_fingerprint_sha256 "$cert_pem")"; then
    bad "$check_name" "could not read served certificate fingerprint"
    return 1
  fi
  if [ "$got_fp" = "$expected_fp" ]; then
    ok "$check_name"
    return 0
  fi
  bad "$check_name" "certificate fingerprint mismatch"
  return 1
}

check_cert_fingerprint_differs() {
  local check_name="$1" fp_a="$2" fp_b="$3"
  if [ -z "$fp_a" ] || [ -z "$fp_b" ]; then
    bad "$check_name" "missing certificate fingerprint for comparison"
    return 1
  fi
  if [ "$fp_a" != "$fp_b" ]; then
    ok "$check_name"
    return 0
  fi
  bad "$check_name" "expected distinct certificates, but fingerprints matched"
  return 1
}

# Verify a raw plaintext HTTP request sent to a TLS port receives an explicit
# rejection (clean close, TCP reset, or TLS alert) -- never a plaintext HTTP
# response, never a connection failure, and never a silent read timeout.
check_plaintext_rejected() {
  local check_name="$1" port="$2" host="$3"
  local outcome="" py_rc=0
  outcome="$(python3 - "$port" "$host" <<'PY'
import socket, sys
port, host = int(sys.argv[1]), sys.argv[2]
try:
    s = socket.create_connection(("127.0.0.1", port), timeout=3)
except OSError:
    print("connect_failed")
    sys.exit(1)
try:
    s.settimeout(3)
    s.sendall(f"GET /healthz HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    data = b""
    timed_out = False
    reset = False
    while len(data) < 256:
        try:
            chunk = s.recv(256)
        except socket.timeout:
            timed_out = True
            break
        except OSError:
            reset = True
            break
        if not chunk:
            break
        data += chunk
finally:
    s.close()

if data.startswith(b"HTTP/") or b"HTTP/1.1 " in data or b"HTTP/1.0 " in data:
    print("plaintext_http_response")
elif len(data) >= 2 and data[0] == 0x15 and data[1] == 0x03:
    print("tls_alert")
elif data:
    print("unexpected_data")
elif timed_out:
    print("read_timeout")
elif reset:
    print("reset")
else:
    print("closed_no_data")
PY
)" || py_rc=$?
  if [ "$py_rc" -eq 0 ]; then
    case "$outcome" in
      tls_alert | closed_no_data | reset)
        ok "$check_name"
        return 0
        ;;
    esac
  fi
  bad "$check_name" "plaintext probe on TLS listener returned unexpected outcome (${outcome:-probe_error})"
  return 1
}

# Verify a TCP connection succeeds and a TLS handshake for a given SNI/ALPN
# explicitly fails closed without presenting a certificate (rejects closed
# port, timeout, signal termination, exec error, grep error, and ambiguous
# silence). Empty `sni` uses `-noservername`. Pass an explicit empty `alpn`
# (6th arg set to "") to omit `-alpn`; omitting the 6th arg defaults to
# `http/1.1` for backward compatibility. Value-free diagnostics only.
# Usage: check_no_cert_presented <name> <port> <sni> <out> <err> [alpn] [proto_flag]
check_no_cert_presented() {
  local check_name="$1" port="$2" sni="$3" out_file="$4" err_file="$5"
  local alpn="http/1.1"
  if [ "$#" -ge 6 ]; then
    alpn="$6"
  fi
  local proto_flag="${7:-}"
  if ! python3 - "$port" <<'PY' 2>/dev/null
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=3)
s.close()
PY
  then
    bad "$check_name" "tcp_connect_failed"
    return 1
  fi
  local -a sni_args=(-noservername)
  [ -n "$sni" ] && sni_args=(-servername "$sni")
  local -a alpn_args=()
  [ -n "$alpn" ] && alpn_args=(-alpn "$alpn")
  local -a proto_args=()
  [ -n "$proto_flag" ] && proto_args=("$proto_flag")
  local s_rc=0
  with_timeout 8 openssl s_client "${proto_args[@]+"${proto_args[@]}"}" -connect "127.0.0.1:${port}" "${sni_args[@]}" \
    "${alpn_args[@]+"${alpn_args[@]}"}" </dev/null >"$out_file" 2>"$err_file" || s_rc=$?
  if [ "$s_rc" -eq 124 ]; then
    bad "$check_name" "openssl_timeout (rc=$s_rc)"
    return 1
  fi
  if [ "$s_rc" -eq 126 ] || [ "$s_rc" -eq 127 ]; then
    bad "$check_name" "openssl_exec_error (rc=$s_rc)"
    return 1
  fi
  if [ "$s_rc" -ge 128 ]; then
    bad "$check_name" "openssl_signal (rc=$s_rc)"
    return 1
  fi
  if [ ! -f "$out_file" ] || [ ! -r "$out_file" ] || [ ! -f "$err_file" ] || [ ! -r "$err_file" ]; then
    bad "$check_name" "probe_output_missing_or_unreadable"
    return 1
  fi
  local cert_rc=0
  scan_pattern_in_files -F 'BEGIN CERTIFICATE' "$out_file" "$err_file" || cert_rc=$?
  if [ "$cert_rc" -eq 1 ]; then
    bad "$check_name" "unexpected_certificate_presented (rc=$s_rc)"
    return 1
  elif [ "$cert_rc" -ne 0 ]; then
    bad "$check_name" "certificate_scan_error (rc=$s_rc)"
    return 1
  fi
  local rej_rc=0
  scan_pattern_in_files -Ei 'no peer certificate available|alert (unrecognized name|handshake failure|internal error|no application protocol|protocol version|access denied|decode error)|tlsv1 alert|ssl[ /]tls alert|ssl3_read_bytes|alert number' "$out_file" "$err_file" || rej_rc=$?
  if [ "$rej_rc" -eq 1 ]; then
    ok "$check_name"
    return 0
  elif [ "$rej_rc" -eq 0 ]; then
    bad "$check_name" "missing_explicit_tls_rejection (rc=$s_rc)"
    return 1
  fi
  bad "$check_name" "rejection_scan_error (rc=$s_rc)"
  return 1
}

# Verify a mixed-ALPN ClientHello negotiates the expected ordinary ALPN,
# passes chain + hostname verification, and serves the expected leaf
# fingerprint (never a temporary challenge certificate).
# Usage: check_mixed_alpn_negotiates <name> <port> <sni> <ca_file> <want_alpn> <offer_alpn> <want_fp> <out> <err>
check_mixed_alpn_negotiates() {
  local check_name="$1" port="$2" sni="$3" ca_file="$4" want_alpn="$5" offer_alpn="$6" want_fp="$7" out_file="$8" err_file="$9"
  if ! python3 - "$port" <<'PY' 2>/dev/null
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=3)
s.close()
PY
  then
    bad "$check_name" "tcp_connect_failed"
    return 1
  fi
  local s_rc=0
  with_timeout 8 openssl s_client -tls1_3 -connect "127.0.0.1:${port}" \
    -servername "$sni" -alpn "$offer_alpn" \
    -CAfile "$ca_file" -verify_hostname "$sni" -verify_return_error \
    </dev/null >"$out_file" 2>"$err_file" || s_rc=$?
  if [ "$s_rc" -eq 124 ]; then
    bad "$check_name" "openssl_timeout (rc=$s_rc)"
    return 1
  fi
  if [ "$s_rc" -eq 126 ] || [ "$s_rc" -eq 127 ] || [ "$s_rc" -ge 128 ]; then
    bad "$check_name" "openssl_exec_or_signal (rc=$s_rc)"
    return 1
  fi
  if [ "$s_rc" -ne 0 ]; then
    bad "$check_name" "handshake_failed (rc=$s_rc)"
    return 1
  fi
  if ! grep -q "^ALPN protocol: ${want_alpn}$" "$out_file" 2>/dev/null; then
    local got_alpn=""
    got_alpn="$(awk -F': ' '/^ALPN protocol: /{print $2; exit}' "$out_file" 2>/dev/null || echo "")"
    bad "$check_name" "unexpected_alpn (got=${got_alpn:-none} want=${want_alpn})"
    return 1
  fi
  if [ -n "$want_fp" ]; then
    local got_fp="" want_norm=""
    want_norm="$(printf '%s' "$want_fp" | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')"
    got_fp="$(openssl x509 -in "$out_file" -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')"
    if [ -z "$got_fp" ] || [ "$got_fp" != "$want_norm" ]; then
      bad "$check_name" "unexpected_leaf_fingerprint"
      return 1
    fi
  fi
  ok "$check_name"
  return 0
}

# Verify a rejected startup/config validation exited with the expected normal
# exit code (never 0, timeout 124, exec error 126/127, or signal >=128),
# emitted the expected reason-coded diagnostic, and leaked no secret material
# or private key markers.
# Usage: check_config_rejected <check_name> <rc> <out_file> <expected_reason> <expected_rc> [label=value ...]
check_config_rejected() {
  local check_name="$1" rc="$2" out_file="$3" expected_reason="${4:-}" expected_rc="${5:-1}"
  shift 5
  local -a extra_secrets=("$@")
  case "$rc" in
    "" | *[!0-9]*)
      bad "$check_name" "non_numeric_exit_code"
      return 1
      ;;
  esac
  if [ "$rc" -eq 0 ]; then
    bad "$check_name" "expected exit $expected_rc for invalid configuration, got 0"
    return 1
  fi
  if [ "$rc" -eq 124 ]; then
    bad "$check_name" "config validation timed out (rc=124)"
    return 1
  fi
  if [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ]; then
    bad "$check_name" "config validation exec error (rc=$rc)"
    return 1
  fi
  if [ "$rc" -ge 128 ]; then
    bad "$check_name" "config validation terminated by signal (rc=$rc)"
    return 1
  fi
  if [ "$rc" -ne "$expected_rc" ]; then
    bad "$check_name" "expected exit $expected_rc, got $rc"
    return 1
  fi
  if [ ! -f "$out_file" ] || [ ! -r "$out_file" ]; then
    bad "$check_name" "config validation output file missing or unreadable"
    return 1
  fi
  if [ -n "$expected_reason" ]; then
    local reason_rc=0
    scan_pattern_in_files -F "$expected_reason" "$out_file" || reason_rc=$?
    if [ "$reason_rc" -eq 0 ]; then
      bad "$check_name" "config validation exited $rc without expected reason diagnostic"
      return 1
    elif [ "$reason_rc" -ne 1 ]; then
      bad "$check_name" "reason diagnostic scan failed"
      return 1
    fi
  fi
  scan_pattern_in_files -E 'BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY' "$out_file"
  local scan_rc=$?
  if [ "$scan_rc" -ne 0 ]; then
    bad "$check_name" "config validation output contained private key marker or scan failed"
    return 1
  fi
  local entry label value
  for entry in "${extra_secrets[@]+"${extra_secrets[@]}"}"; do
    label="${entry%%=*}"
    value="${entry#*=}"
    if [ -z "$value" ]; then
      bad "$check_name" "missing or empty required secret sample for $label"
      return 1
    fi
    scan_pattern_in_files -F "$value" "$out_file"
    scan_rc=$?
    if [ "$scan_rc" -ne 0 ]; then
      bad "$check_name" "config validation output leaked $label or scan failed"
      return 1
    fi
  done
  ok "$check_name"
  return 0
}

# Verify a certificate's X.509v3 Subject Alternative Name extension matches the
# exact expected set of DNS names (no substring/regex/suffix/wildcard matching,
# no duplicates, no unexpected SAN entry types). Value-free diagnostics only.
check_cert_exact_sans() {
  local check_name="$1" cert_pem="$2"
  shift 2
  if [ ! -f "$cert_pem" ] || [ ! -r "$cert_pem" ]; then
    bad "$check_name" "certificate file missing or unreadable"
    return 1
  fi
  local san_out="" o_rc=0
  san_out="$(openssl x509 -in "$cert_pem" -noout -ext subjectAltName 2>/dev/null)" || o_rc=$?
  if [ "$o_rc" -ne 0 ]; then
    bad "$check_name" "openssl failed to read subjectAltName extension (rc=$o_rc)"
    return 1
  fi
  local verdict="" v_rc=0
  verdict="$(python3 - "$san_out" "$@" <<'PY'
import sys
san_text = sys.argv[1]
expected_list = [h.strip().lower().rstrip(".") for h in sys.argv[2:]]
if not expected_list or any(not h for h in expected_list):
    print("empty_expected")
    sys.exit(1)
expected_set = set(expected_list)
if len(expected_set) != len(expected_list):
    print("duplicate_expected")
    sys.exit(1)
lines = [ln.strip() for ln in san_text.splitlines() if ln.strip()]
if not lines or "Subject Alternative Name" not in lines[0]:
    print("missing_san_extension")
    sys.exit(1)
entries_raw = ",".join(lines[1:])
if not entries_raw.strip():
    print("empty_san_extension")
    sys.exit(1)
actual_list = []
for item in entries_raw.split(","):
    part = item.strip()
    if not part.startswith("DNS:"):
        print("non_dns_san_entry")
        sys.exit(1)
    dns = part[4:].strip().lower().rstrip(".")
    if not dns or "*" in dns:
        print("invalid_or_wildcard_san")
        sys.exit(1)
    actual_list.append(dns)
actual_set = set(actual_list)
if len(actual_set) != len(actual_list):
    print("duplicate_san_entry")
    sys.exit(1)
if actual_set != expected_set:
    print(f"san_set_mismatch:actual={len(actual_set)}:expected={len(expected_set)}")
    sys.exit(1)
print("ok")
PY
)" || v_rc=$?
  if [ "$v_rc" -eq 0 ] && [ "$verdict" = "ok" ]; then
    ok "$check_name"
    return 0
  fi
  bad "$check_name" "exact SAN verification failed (${verdict:-parse_error})"
  return 1
}

# Fetch a served TLS 1.3 chain for a specific SNI with same-connection
# hostname & CA verification, require successful exit, compare exact served
# leaf/intermediate chain against committed chain.pem, check exact leaf
# fingerprint, and check exact DNS SAN set. Value-free diagnostics only.
verify_sni_chain_and_identity() {
  local check_name="$1" port="$2" sni="$3" cafile="$4" expected_fp="$5" committed_chain="$6" prefix="$7"
  shift 7
  local -a expected_sans=("$@")
  local raw="${prefix}.raw" err="${prefix}.err" s_rc=0
  with_timeout 8 openssl s_client -tls1_3 -connect "127.0.0.1:${port}" \
    -servername "$sni" -alpn http/1.1 -CAfile "$cafile" \
    -verify_hostname "$sni" -verify_return_error -showcerts \
    </dev/null >"$raw" 2>"$err" || s_rc=$?
  if [ "$s_rc" -ne 0 ]; then
    bad "$check_name" "openssl s_client TLS 1.3 verify failed (rc=$s_rc)"
    return 1
  fi
  local count=""
  count="$(python3 - "$raw" "$prefix" <<'PY'
import re, sys
data = open(sys.argv[1]).read()
blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", data, re.S)
for i, b in enumerate(blocks):
    open(f"{sys.argv[2]}-{i}.pem", "w").write(b + "\n")
print(len(blocks))
PY
)" || {
    bad "$check_name" "failed to extract served certificate chain"
    return 1
  }
  if [ "${count:-0}" -lt 2 ]; then
    bad "$check_name" "expected leaf and intermediate certificates, got ${count:-0}"
    return 1
  fi
  local got_fp=""
  if ! got_fp="$(cert_fingerprint_sha256 "${prefix}-0.pem")"; then
    bad "$check_name" "could not read served leaf fingerprint"
    return 1
  fi
  if [ -z "$expected_fp" ] || [ "$got_fp" != "$expected_fp" ]; then
    bad "$check_name" "served leaf fingerprint did not match expected generation"
    return 1
  fi
  local chain_match=""
  chain_match="$(python3 - "$committed_chain" "$raw" <<'PY'
import hashlib, re, ssl, sys
def ders(path):
    text = open(path).read()
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    return [hashlib.sha256(ssl.PEM_cert_to_DER_cert(b)).hexdigest() for b in blocks]
committed = ders(sys.argv[1])
served = ders(sys.argv[2])
if not committed or not served:
    print("empty_chain")
    sys.exit(1)
if committed != served:
    print(f"chain_mismatch:served={len(served)}:committed={len(committed)}")
    sys.exit(1)
print("ok")
PY
)" || {
    bad "$check_name" "served chain did not match committed generation (${chain_match:-error})"
    return 1
  }
  local v_rc=0
  openssl verify -CAfile "$cafile" -untrusted "${prefix}-1.pem" "${prefix}-0.pem" >/dev/null 2>"${prefix}.verify.err" || v_rc=$?
  if [ "$v_rc" -ne 0 ]; then
    bad "$check_name" "openssl verify against issuing root failed (rc=$v_rc; $(log_summary verify_err "${prefix}.verify.err"))"
    return 1
  fi
  if [ "${#expected_sans[@]}" -gt 0 ]; then
    local san_sub_out="" san_sub_rc=0
    san_sub_out="$(python3 - "${prefix}-0.pem" "${expected_sans[@]}" <<'PY'
import subprocess, sys
cert = sys.argv[1]
expected = [h.strip().lower().rstrip(".") for h in sys.argv[2:]]
p = subprocess.run(["openssl", "x509", "-in", cert, "-noout", "-ext", "subjectAltName"], capture_output=True, text=True)
if p.returncode != 0:
    print("ext_read_failed")
    sys.exit(1)
lines = [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]
if not lines or "Subject Alternative Name" not in lines[0]:
    print("missing_san_extension")
    sys.exit(1)
items = [x.strip() for x in ",".join(lines[1:]).split(",") if x.strip()]
actual = []
for item in items:
    if not item.startswith("DNS:"):
        print("non_dns_san_entry")
        sys.exit(1)
    dns = item[4:].strip().lower().rstrip(".")
    if not dns or "*" in dns:
        print("invalid_or_wildcard_san")
        sys.exit(1)
    actual.append(dns)
if len(set(actual)) != len(actual) or set(actual) != set(expected):
    print(f"san_set_mismatch:actual={len(set(actual))}:expected={len(set(expected))}")
    sys.exit(1)
print("ok")
PY
)" || san_sub_rc=$?
    if [ "$san_sub_rc" -ne 0 ]; then
      bad "$check_name" "exact SAN verification failed (${san_sub_out:-error})"
      return 1
    fi
  fi
  ok "$check_name"
  return 0
}

# Compute RFC 7638 / RFC 8555 JWK thumbprint for a P-256 EC private key file
# without emitting key material. Fails closed if unavailable or non-P-256.
compute_es256_jwk_thumbprint() {
  local key_file="$1"
  [ -f "$key_file" ] && [ -r "$key_file" ] || return 1
  python3 - "$key_file" <<'PY'
import base64, hashlib, json, subprocess, sys
p = subprocess.run(
    ["openssl", "pkey", "-in", sys.argv[1], "-pubout", "-outform", "DER"],
    capture_output=True,
)
if p.returncode != 0 or len(p.stdout) < 65:
    sys.exit(1)
der = p.stdout
# SubjectPublicKeyInfo for P-256 ends with 0x04 || x(32) || y(32) inside the BIT STRING.
pt = der[-65:]
if pt[0] != 0x04:
    sys.exit(1)
x = base64.urlsafe_b64encode(pt[1:33]).rstrip(b"=").decode("ascii")
y = base64.urlsafe_b64encode(pt[33:65]).rstrip(b"=").decode("ascii")
jwk = json.dumps({"crv": "P-256", "kty": "EC", "x": x, "y": y}, separators=(",", ":"), sort_keys=True)
thumb = base64.urlsafe_b64encode(hashlib.sha256(jwk.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
print(thumb)
PY
}

# Extract all distinct challenge tokens for a given host list from a tap log
# (tab-separated Host, path, outcome) and derive RFC 8555 key authorizations
# using the provided account key. Emits newline-separated `label=value` pairs.
extract_tap_tokens_and_auths() {
  local prefix="$1" tap_log="$2" account_key="$3"
  shift 3
  local thumb=""
  thumb="$(compute_es256_jwk_thumbprint "$account_key")" || return 1
  [ -n "$thumb" ] || return 1
  python3 - "$prefix" "$tap_log" "$thumb" "$@" <<'PY'
import sys
prefix, tap_log, thumb = sys.argv[1:4]
hosts = [h.lower() for h in sys.argv[4:]]
seen_tokens = {}
with open(tap_log, "r") as f:
    for line in f:
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 2:
            continue
        host_only = parts[0].split(":", 1)[0].lower()
        path = parts[1]
        if not path.startswith("/.well-known/acme-challenge/"):
            continue
        tok = path.rsplit("/", 1)[-1]
        if not tok:
            continue
        seen_tokens.setdefault(host_only, [])
        if tok not in seen_tokens[host_only]:
            seen_tokens[host_only].append(tok)

all_toks = set()
for h in hosts:
    toks = seen_tokens.get(h, [])
    if not toks:
        sys.exit(2)
    for idx, tok in enumerate(toks, 1):
        if tok in all_toks:
            sys.exit(3)
        all_toks.add(tok)
        print(f"{prefix}_{h}_tok{idx}={tok}")
        print(f"{prefix}_{h}_ka{idx}={tok}.{thumb}")
PY
}

# Locate an HTTP/3-capable curl binary (with OpenSSL/GnuTLS cert export).
find_h3_curl() {
  local candidate=""
  for candidate in "${CURL:-}" /opt/homebrew/opt/curl/bin/curl "$(command -v curl 2>/dev/null || true)"; do
    [ -n "$candidate" ] && [ -x "$candidate" ] || continue
    if "$candidate" --version 2>/dev/null | grep -qi 'HTTP3'; then
      printf '%s' "$candidate"
      return 0
    fi
  done
  return 1
}

# Verify a live HTTP/3 request negotiates HTTP/3 (`200:3:0`), validates TLS 1.3
# against the CA bundle, returns the exact expected body, and presents the
# exact expected leaf certificate DER SHA-256 fingerprint.
check_h3_identity_healthz() {
  local check_name="$1" h3_curl="$2" port="$3" sni="$4" cafile="$5" expected_body="$6" expected_fp="$7" work_prefix="$8"
  local meta_file="${work_prefix}.h3.meta" body_file="${work_prefix}.h3.body" err_file="${work_prefix}.h3.err"
  local c_rc=0
  "$h3_curl" --noproxy '*' -s --tlsv1.3 --http3-only \
    --cacert "$cafile" --resolve "${sni}:${port}:127.0.0.1" --max-time 5 \
    -o "$body_file" -w '%{http_code}:%{http_version}:%{ssl_verify_result}\n---CERTS---\n%{certs}' \
    "https://${sni}:${port}/healthz" >"$meta_file" 2>"$err_file" || c_rc=$?
  if [ "$c_rc" -ne 0 ]; then
    bad "$check_name" "curl HTTP/3 probe failed (rc=$c_rc)"
    return 1
  fi
  local verdict="" v_rc=0
  verdict="$(python3 - "$meta_file" "$body_file" "$expected_body" "$expected_fp" <<'PY'
import hashlib, re, ssl, sys
meta_text = open(sys.argv[1]).read()
body_text = open(sys.argv[2]).read()
want_body = sys.argv[3]
want_fp = sys.argv[4]
head, sep, certs = meta_text.partition("\n---CERTS---\n")
if not sep:
    print("missing_certs_marker")
    sys.exit(1)
parts = head.strip().split(":")
if len(parts) != 3 or parts[0] != "200" or parts[1] != "3" or parts[2] != "0":
    print(f"bad_status_or_proto:code={parts[0] if parts else 'none'}:ver={parts[1] if len(parts)>1 else 'none'}:vfy={parts[2] if len(parts)>2 else 'none'}")
    sys.exit(1)
if body_text != want_body:
    print(f"bad_body:blen={len(body_text)}")
    sys.exit(1)
blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", certs, re.S)
if not blocks:
    print("no_peer_cert")
    sys.exit(1)
der = ssl.PEM_cert_to_DER_cert(blocks[0])
digest = hashlib.sha256(der).hexdigest().upper()
got_fp = "sha256 Fingerprint=" + ":".join(digest[i:i+2] for i in range(0, len(digest), 2))
if got_fp != want_fp:
    print("cert_fingerprint_mismatch")
    sys.exit(1)
print("ok")
PY
)" || v_rc=$?
  if [ "$v_rc" -eq 0 ] && [ "$verdict" = "ok" ]; then
    ok "$check_name"
    return 0
  fi
  bad "$check_name" "HTTP/3 probe verification failed (${verdict:-error})"
  return 1
}

# Classify an HTTP/1.x response into a value-free outcome token (never emits
# raw response status line or body bytes).
classify_h1_response() {
  python3 -c '
import sys
raw = sys.stdin.buffer.read()
allowed = set(sys.argv[1:])
if not raw:
    print("empty_response")
    sys.exit(1)
head, sep, rest = raw.partition(b"\r\n\r\n")
if not sep:
    print(f"malformed_headers:len={len(raw)}")
    sys.exit(1)
lines = head.split(b"\r\n")
parts = lines[0].split(b" ")
if len(parts) < 2 or parts[0] not in (b"HTTP/1.1", b"HTTP/1.0"):
    print(f"bad_status_line:hlen={len(lines[0])}")
    sys.exit(1)
code_b = parts[1]
code = code_b.decode("ascii", "ignore") if len(code_b) == 3 and code_b.isdigit() else "non_numeric"
if code != "200":
    print(f"bad_status:code={code}:blen={len(rest)}")
    sys.exit(1)
headers = {}
for ln in lines[1:]:
    k, c, v = ln.partition(b":")
    if c:
        headers[k.strip().lower()] = v.strip()
body = rest
if headers.get(b"transfer-encoding", b"").lower() == b"chunked":
    out = bytearray()
    pos = 0
    while True:
        end = body.find(b"\r\n", pos)
        if end < 0:
            print(f"malformed_chunk:blen={len(body)}")
            sys.exit(1)
        size_txt = body[pos:end].split(b";", 1)[0].strip()
        try:
            n = int(size_txt, 16)
        except ValueError:
            print(f"malformed_chunk_len:blen={len(body)}")
            sys.exit(1)
        pos = end + 2
        if n == 0:
            break
        if pos + n > len(body):
            print(f"truncated_chunk:blen={len(body)}")
            sys.exit(1)
        out.extend(body[pos:pos+n])
        pos += n + 2
    body = bytes(out)
elif b"content-length" in headers:
    try:
        cl = int(headers[b"content-length"])
    except ValueError:
        print(f"bad_content_length:blen={len(body)}")
        sys.exit(1)
    if len(body) != cl:
        print(f"length_mismatch:got={len(body)}:want={cl}")
        sys.exit(1)
text = body.decode("utf-8", "replace")
if text not in allowed:
    print(f"bad_body:blen={len(body)}")
    sys.exit(1)
print("ok")
' "$@"
}

# Select a curl binary that supports TLS 1.3 + HTTP/2 (Homebrew curl on macOS,
# system curl on Linux). Returns 1 if none is available.
find_h2_curl() {
  if [ -n "${CURL:-}" ] && [ -x "${CURL}" ]; then
    printf '%s' "$CURL"
    return 0
  fi
  if [ -x /opt/homebrew/opt/curl/bin/curl ]; then
    printf '%s' /opt/homebrew/opt/curl/bin/curl
    return 0
  fi
  local sys_curl
  sys_curl="$(command -v curl 2>/dev/null || true)"
  if [ -n "$sys_curl" ] && "$sys_curl" --version 2>/dev/null | grep -qi 'HTTP2'; then
    printf '%s' "$sys_curl"
    return 0
  fi
  return 1
}

# Verify a strict TLS 1.3 connection negotiates the requested ALPN protocol
# (`http/1.1` or `h2`), validates against the supplied CA bundle, and serves
# the expected `/healthz` body.
check_tls13_alpn_healthz() {
  local check_name="$1" port="$2" sni="$3" alpn="$4" cafile="$5" expected_body="$6" work_prefix="$7"
  with_timeout 8 openssl s_client -tls1_3 -connect "127.0.0.1:${port}" \
    -servername "$sni" -alpn "$alpn" -CAfile "$cafile" -verify_return_error \
    </dev/null >"${work_prefix}.tls.out" 2>"${work_prefix}.tls.err"
  local s_rc=$?
  if [ "$s_rc" -ne 0 ]; then
    bad "$check_name" "openssl TLS 1.3 ALPN=$alpn handshake/verify failed (rc=$s_rc)"
    return 1
  fi
  if ! grep -Eq 'Protocol[[:space:]]*:[[:space:]]*TLSv1\.3' "${work_prefix}.tls.out" "${work_prefix}.tls.err"; then
    bad "$check_name" "negotiated protocol was not TLSv1.3"
    return 1
  fi
  if ! grep -Fq "ALPN protocol: ${alpn}" "${work_prefix}.tls.out" "${work_prefix}.tls.err"; then
    bad "$check_name" "ALPN negotiation did not select $alpn"
    return 1
  fi

  if [ "$alpn" = "http/1.1" ]; then
    local body_out=""
    printf 'GET /healthz HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$sni" | \
      with_timeout 8 openssl s_client -quiet -tls1_3 -connect "127.0.0.1:${port}" \
        -servername "$sni" -alpn http/1.1 -CAfile "$cafile" -verify_return_error \
        >"${work_prefix}.http.out" 2>"${work_prefix}.http.err"
    if ! grep -Eq '^HTTP/1\.[01] 200' "${work_prefix}.http.out"; then
      bad "$check_name" "TLS 1.3 HTTP/1.1 /healthz did not return 200"
      return 1
    fi
    body_out="$(awk 'BEGIN{body=0} body{print} /^\r?$/{body=1}' "${work_prefix}.http.out" | tr -d '\r\n')"
    if [ "$body_out" != "$expected_body" ]; then
      bad "$check_name" "TLS 1.3 HTTP/1.1 /healthz body mismatch (${#body_out} bytes)"
      return 1
    fi
    ok "$check_name"
    return 0
  fi

  if [ "$alpn" = "h2" ]; then
    local h2_curl="" http_ver="" body_out=""
    if ! h2_curl="$(find_h2_curl)"; then
      bad "$check_name" "no HTTP/2-capable curl binary found"
      return 1
    fi
    http_ver="$("$h2_curl" --noproxy '*' -s --tlsv1.3 --http2 \
      --cacert "$cafile" --resolve "${sni}:${port}:127.0.0.1" --max-time 5 \
      -o "${work_prefix}.h2.body" -w '%{http_code}:%{http_version}' \
      "https://${sni}:${port}/healthz" 2>"${work_prefix}.h2.err")"
    if [ "$http_ver" != "200:2" ]; then
      bad "$check_name" "TLS 1.3 HTTP/2 /healthz returned '${http_ver:-none}' instead of 200:2"
      return 1
    fi
    body_out="$(cat "${work_prefix}.h2.body" 2>/dev/null || true)"
    if [ "$body_out" != "$expected_body" ]; then
      bad "$check_name" "TLS 1.3 HTTP/2 /healthz body mismatch (${#body_out} bytes)"
      return 1
    fi
    ok "$check_name"
    return 0
  fi

  bad "$check_name" "unsupported ALPN check '$alpn'"
  return 1
}

# Verify a `run_a4` target binary matches the exact HEAD commit and is a
# standard general-profile native build with no experimental or test hooks.
ensure_tardi_bin() {
  local label="$1" work="$2"
  if [ -z "${TARDI_BIN:-}" ]; then
    if ! (cd "$root" && with_timeout 180 ./scripts/zig-build) >"$work/build.log" 2>&1; then
      bad "$label: prerequisites" "bounded standard build failed or timed out; $(log_summary build_log "$work/build.log")"
      return 1
    fi
  fi
  if [ ! -x "$tardi" ]; then
    bad "$label: prerequisites" "gateway binary not found/executable -- build with: ./scripts/zig-build"
    return 1
  fi
  local head_sha version_out
  head_sha="$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)"
  version_out="$("$tardi" version 2>/dev/null)"
  case "$version_out" in
    *"acme-experimental=true"* | *"acme-renewal-test-hook=true"*)
      bad "$label: prerequisites" "gateway binary unexpectedly reports an experimental or renewal-hook flag (version output length=${#version_out})"
      return 1
      ;;
    *"tls-profile=general, tls-backend=native, commit=${head_sha}"*) ;;
    *)
      bad "$label: prerequisites" "gateway binary does not prove it was built from commit=${head_sha} on the general native profile (version output length=${#version_out})"
      return 1
      ;;
  esac
  ok "$label: the standard gateway binary under test is independently confirmed to be built from this exact commit with no experimental or test hooks"
  record_tardi_metadata "$version_out"
  return 0
}

# Extract a middle base64 line from a PEM private key for secret-scan checks
# without printing it. Fails silently (returns 1) if unavailable.
private_key_secret_sample() {
  local key_file="$1"
  [ -f "$key_file" ] && [ -r "$key_file" ] || return 1
  local line=""
  line="$(awk '!/^-----/ && length($0) >= 24 { print; exit }' "$key_file" 2>/dev/null)"
  [ -n "$line" ] || return 1
  printf '%s' "$line"
}

# Durably stage an issued generation directory into <dst_gen_dir>:
# copies leaf.key/chain.pem/meta.json as regular files (refusing symlinks),
# applies 0600 modes and fsyncs each file, sets 0700 and fsyncs the staged
# directory, atomically renames it into place (refusing overwrite), and fsyncs
# the generations/ parent directory before `current` is ever touched.
stage_generation_durable() {
  local src_gen_dir="$1" dst_gen_dir="$2"
  python3 - "$src_gen_dir" "$dst_gen_dir" <<'PY'
import errno, os, shutil, stat, sys

src_dir, dst_dir = sys.argv[1], sys.argv[2]
REQUIRED = ("leaf.key", "chain.pem", "meta.json")
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)

def write_all(fd, data):
    view = memoryview(data)
    written = 0
    while written < len(data):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError(errno.EIO, "short write")
        written += n

def fsync_dir(path):
    dfd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)

try:
    st_src = os.lstat(src_dir)
except OSError:
    print("src_missing")
    sys.exit(1)
if not stat.S_ISDIR(st_src.st_mode):
    print("src_not_dir")
    sys.exit(1)

dst_parent = os.path.dirname(os.path.abspath(dst_dir))
try:
    st_parent = os.lstat(dst_parent)
except OSError:
    print("dst_parent_missing")
    sys.exit(1)
if not stat.S_ISDIR(st_parent.st_mode):
    print("dst_parent_not_dir")
    sys.exit(1)

if os.path.lexists(dst_dir):
    print("dst_exists")
    sys.exit(1)

for name in os.listdir(src_dir):
    st_e = os.lstat(os.path.join(src_dir, name))
    if stat.S_ISLNK(st_e.st_mode):
        print("src_symlink_rejected")
        sys.exit(1)

tmp_dir = f"{dst_dir}.tmp-{os.getpid()}"
if os.path.lexists(tmp_dir):
    print("tmp_exists")
    sys.exit(1)

os.mkdir(tmp_dir, 0o700)
try:
    for fname in REQUIRED:
        src_path = os.path.join(src_dir, fname)
        try:
            st_f = os.lstat(src_path)
        except OSError:
            print(f"missing_{fname}")
            sys.exit(1)
        if not stat.S_ISREG(st_f.st_mode):
            print(f"non_regular_{fname}")
            sys.exit(1)
        sfd = os.open(src_path, os.O_RDONLY | O_NOFOLLOW)
        try:
            if not stat.S_ISREG(os.fstat(sfd).st_mode):
                print(f"non_regular_{fname}")
                sys.exit(1)
            chunks = []
            while True:
                chunk = os.read(sfd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            payload = b"".join(chunks)
        finally:
            os.close(sfd)
        if not payload:
            print(f"empty_{fname}")
            sys.exit(1)
        dst_path = os.path.join(tmp_dir, fname)
        dfd = os.open(dst_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW, 0o600)
        try:
            write_all(dfd, payload)
            os.fchmod(dfd, 0o600)
            os.fsync(dfd)
        finally:
            os.close(dfd)
    os.chmod(tmp_dir, 0o700)
    fsync_dir(tmp_dir)
    if os.path.lexists(dst_dir):
        print("dst_exists")
        sys.exit(1)
    os.rename(tmp_dir, dst_dir)
    fsync_dir(dst_parent)
except BaseException:
    if os.path.lexists(tmp_dir):
        shutil.rmtree(tmp_dir, ignore_errors=True)
    raise

st_dst = os.lstat(dst_dir)
if not stat.S_ISDIR(st_dst.st_mode) or stat.S_IMODE(st_dst.st_mode) != 0o700:
    print("dst_dir_mode_invalid")
    sys.exit(1)
for fname in REQUIRED:
    st_df = os.lstat(os.path.join(dst_dir, fname))
    if not stat.S_ISREG(st_df.st_mode) or stat.S_IMODE(st_df.st_mode) != 0o600:
        print(f"dst_file_mode_invalid_{fname}")
        sys.exit(1)
print("ok")
PY
}

# Reusable pure-Python TLS 1.3 + HTTP/1.1 & HTTP/2 live-rotation verifier.
# Extracted as a helper so `test-acme-local-ca-helpers.sh` can exercise the
# exact response classification and H2 frame logic with malformed/sentinel
# inputs without needing Docker or Pebble.
run_a4_live_rotation_python() {
  python3 - "$@" <<'PY'
import hashlib, os, re, signal, socket, ssl, struct, sys, threading, time

(
    port_s,
    h1,
    h2,
    manual_host,
    cafile,
    manual_ca,
    pid_s,
    gen1_cert_path,
    gen2_cert_path,
    conf_path,
    pid_file_path,
    current_file,
    gen2_id,
    gen1_id,
    mode,
) = sys.argv[1:16]
extra_args = sys.argv[16:]

def first_cert_sha256(path):
    text = open(path).read()
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    if not blocks:
        raise ValueError("no_pem_cert")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(blocks[0])).digest()

port = int(port_s)
pid = int(pid_s)
gen1_sha = first_cert_sha256(gen1_cert_path)
gen2_sha = first_cert_sha256(gen2_cert_path)
manual_sha = first_cert_sha256(manual_ca)

ALLOWED_BODIES = {b"acme-a4-ok", b"acme-a4-reloaded"}
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

def classify_h1_bytes(raw, allowed_bodies):
    if not raw:
        return False, "empty_response"
    head, sep, rest = raw.partition(b"\r\n\r\n")
    if not sep:
        return False, f"malformed_headers:len={len(raw)}"
    lines = head.split(b"\r\n")
    parts = lines[0].split(b" ")
    if len(parts) < 2 or parts[0] not in (b"HTTP/1.1", b"HTTP/1.0"):
        return False, f"bad_status_line:hlen={len(lines[0])}"
    code_b = parts[1]
    code = code_b.decode("ascii", "ignore") if len(code_b) == 3 and code_b.isdigit() else "non_numeric"
    if code != "200":
        return False, f"bad_status:code={code}:blen={len(rest)}"
    headers = {}
    for ln in lines[1:]:
        k, c, v = ln.partition(b":")
        if c:
            headers[k.strip().lower()] = v.strip()
    body = rest
    if headers.get(b"transfer-encoding", b"").lower() == b"chunked":
        out = bytearray()
        pos = 0
        while True:
            end = body.find(b"\r\n", pos)
            if end < 0:
                return False, f"malformed_chunk:blen={len(body)}"
            size_txt = body[pos:end].split(b";", 1)[0].strip()
            try:
                n = int(size_txt, 16)
            except ValueError:
                return False, f"malformed_chunk_len:blen={len(body)}"
            pos = end + 2
            if n == 0:
                break
            if pos + n > len(body):
                return False, f"truncated_chunk:blen={len(body)}"
            out.extend(body[pos:pos + n])
            pos += n + 2
        body = bytes(out)
    elif b"content-length" in headers:
        try:
            cl = int(headers[b"content-length"])
        except ValueError:
            return False, f"bad_content_length:blen={len(body)}"
        if len(body) != cl:
            return False, f"length_mismatch:got={len(body)}:want={cl}"
    if body not in allowed_bodies:
        return False, f"bad_body:blen={len(body)}"
    return True, body.decode("ascii")

def read_h1_response(tls):
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = tls.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    head, sep, rest = bytes(buf).partition(b"\r\n\r\n")
    if not sep:
        return bytes(buf)
    headers = {}
    for ln in head.split(b"\r\n")[1:]:
        k, c, v = ln.partition(b":")
        if c:
            headers[k.strip().lower()] = v.strip()
    body = bytearray(rest)
    if headers.get(b"transfer-encoding", b"").lower() == b"chunked":
        while b"\r\n0\r\n\r\n" not in body and not body.startswith(b"0\r\n\r\n"):
            chunk = tls.recv(4096)
            if not chunk:
                break
            body.extend(chunk)
    elif b"content-length" in headers:
        try:
            cl = int(headers[b"content-length"])
        except ValueError:
            cl = 0
        while len(body) < cl:
            chunk = tls.recv(4096)
            if not chunk:
                break
            body.extend(chunk)
    else:
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            body.extend(chunk)
    return head + b"\r\n\r\n" + bytes(body)

def make_tls_ctx(trust, alpn):
    ctx = ssl.create_default_context(cafile=trust)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols([alpn])
    return ctx

def hpack_read_int(data, pos, prefix_bits):
    if pos >= len(data):
        raise ValueError("hpack_eof")
    mask = (1 << prefix_bits) - 1
    val = data[pos] & mask
    pos += 1
    if val < mask:
        return val, pos
    m = 0
    while True:
        if pos >= len(data):
            raise ValueError("hpack_eof")
        b = data[pos]
        pos += 1
        val += (b & 0x7F) << m
        if (b & 0x80) == 0:
            break
        m += 7
    return val, pos

def hpack_read_str(data, pos):
    if pos >= len(data):
        raise ValueError("hpack_eof")
    is_huff = (data[pos] & 0x80) != 0
    length, pos = hpack_read_int(data, pos, 7)
    end = pos + length
    if end > len(data):
        raise ValueError("hpack_eof")
    return is_huff, data[pos:end], end

def hpack_extract_status(block):
    STATIC_STATUS = {
        8: "200", 9: "204", 10: "206", 11: "304",
        12: "400", 13: "404", 14: "500",
    }
    pos = 0
    status = None
    while pos < len(block):
        b = block[pos]
        if b & 0x80:
            idx, pos = hpack_read_int(block, pos, 7)
            if idx in STATIC_STATUS:
                status = STATIC_STATUS[idx]
        elif (b & 0xC0) == 0x40:
            idx, pos = hpack_read_int(block, pos, 6)
            if idx == 0:
                _hn, name_b, pos = hpack_read_str(block, pos)
            else:
                name_b = b""
            hv, val_b, pos = hpack_read_str(block, pos)
            if idx in STATIC_STATUS or name_b == b":status":
                status = ("huff" if hv else val_b.decode("ascii", "ignore"))
        elif (b & 0xE0) == 0x20:
            _sz, pos = hpack_read_int(block, pos, 5)
        else:
            idx, pos = hpack_read_int(block, pos, 4)
            if idx == 0:
                _hn, name_b, pos = hpack_read_str(block, pos)
            else:
                name_b = b""
            hv, val_b, pos = hpack_read_str(block, pos)
            if idx in STATIC_STATUS or name_b == b":status":
                status = ("huff" if hv else val_b.decode("ascii", "ignore"))
    return status

def h2_encode_str(s):
    b = s.encode("ascii")
    if len(b) >= 127:
        raise ValueError("h2_str_too_long")
    return bytes([len(b)]) + b

def h2_frame(ftype, flags, stream_id, payload):
    return struct.pack("!I", len(payload))[1:] + bytes([ftype, flags]) + struct.pack("!I", stream_id & 0x7FFFFFFF) + payload

def h2_recv_exact(tls, n):
    out = bytearray()
    while len(out) < n:
        chunk = tls.recv(n - len(out))
        if not chunk:
            raise EOFError("h2_eof")
        out.extend(chunk)
    return bytes(out)

class MiniH2Client:
    def __init__(self, host, trust, port):
        self.host = host
        ctx = make_tls_ctx(trust, "h2")
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.tls = ctx.wrap_socket(raw, server_hostname=host)
        self.tls.settimeout(5)
        self.version = self.tls.version()
        self.alpn = self.tls.selected_alpn_protocol()
        self.peer_sha = hashlib.sha256(self.tls.getpeercert(binary_form=True)).digest()
        self.next_stream = 1
        self.tls.sendall(H2_PREFACE + h2_frame(4, 0, 0, b""))

    def request_get(self, path="/healthz"):
        sid = self.next_stream
        self.next_stream += 2
        # :method GET (0x82), :scheme https (0x87), :path literal, :authority literal
        hblock = bytes([0x82, 0x87])
        hblock += bytes([0x04]) + h2_encode_str(path)
        hblock += bytes([0x01]) + h2_encode_str(self.host)
        self.tls.sendall(h2_frame(1, 0x05, sid, hblock))

        status = None
        body = bytearray()
        hbuf = bytearray()
        got_end_headers = False
        got_end_stream = False
        while not got_end_stream:
            hdr = h2_recv_exact(self.tls, 9)
            length = int.from_bytes(hdr[0:3], "big")
            ftype = hdr[3]
            flags = hdr[4]
            stream_id = int.from_bytes(hdr[5:9], "big") & 0x7FFFFFFF
            payload = h2_recv_exact(self.tls, length) if length else b""
            if ftype == 4:  # SETTINGS
                if not (flags & 0x01):
                    self.tls.sendall(h2_frame(4, 0x01, 0, b""))
            elif ftype == 6:  # PING
                if not (flags & 0x01):
                    self.tls.sendall(h2_frame(6, 0x01, 0, payload))
            elif ftype == 8:  # WINDOW_UPDATE
                pass
            elif ftype == 7:  # GOAWAY
                raise RuntimeError("h2_goaway")
            elif ftype == 3 and stream_id == sid:  # RST_STREAM
                raise RuntimeError("h2_rst_stream")
            elif ftype == 1 and stream_id == sid:  # HEADERS
                frag = payload
                pad = 0
                if flags & 0x08:  # PADDED
                    pad = frag[0]
                    frag = frag[1:]
                if flags & 0x20:  # PRIORITY
                    frag = frag[5:]
                if pad:
                    frag = frag[:-pad]
                hbuf.extend(frag)
                if flags & 0x04:  # END_HEADERS
                    got_end_headers = True
                    status = hpack_extract_status(bytes(hbuf))
                if flags & 0x01:  # END_STREAM
                    got_end_stream = True
            elif ftype == 9 and stream_id == sid:  # CONTINUATION
                hbuf.extend(payload)
                if flags & 0x04:
                    got_end_headers = True
                    status = hpack_extract_status(bytes(hbuf))
            elif ftype == 0 and stream_id == sid:  # DATA
                frag = payload
                if flags & 0x08:
                    pad = frag[0]
                    frag = frag[1:-pad] if pad else frag[1:]
                body.extend(frag)
                if flags & 0x01:
                    got_end_stream = True
        if not got_end_headers:
            return False, "h2_missing_headers", b""
        if status != "200":
            code = status if (status and len(status) == 3 and status.isdigit()) else "non_numeric"
            return False, f"h2_bad_status:code={code}:blen={len(body)}", bytes(body)
        return True, "ok", bytes(body)

    def close(self):
        try:
            self.tls.close()
        except Exception:
            pass

def open_h1_keepalive(host, trust):
    ctx = make_tls_ctx(trust, "http/1.1")
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    tls = ctx.wrap_socket(raw, server_hostname=host)
    tls.settimeout(5)
    return tls

def h1_keepalive_get(tls, host):
    tls.sendall(f"GET /healthz HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n".encode())
    raw = read_h1_response(tls)
    return classify_h1_bytes(raw, ALLOWED_BODIES)

def persist_current_atomic(current_path, new_id, prev_id):
    parent = os.path.dirname(current_path)
    tmp_path = os.path.join(parent, "current.tmp")
    content = f"{new_id}\n{prev_id}\n".encode("ascii")
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | o_nofollow, 0o600)
    try:
        view = memoryview(content)
        written = 0
        while written < len(content):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise RuntimeError("current_short_write")
            written += n
        os.fchmod(fd, 0o600)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_path, current_path)
    dfd = os.open(parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    st = os.lstat(current_path)
    if (st.st_mode & 0o777) != 0o600:
        raise RuntimeError("current_mode_not_600")
    if open(current_path, "rb").read() != content:
        raise RuntimeError("current_content_mismatch")

if mode == "rotate":
    errors = []
    err_lock = threading.Lock()
    lock = threading.Lock()
    counts = {
        "h1_pre_gen1": 0, "h1_post_gen2": 0,
        "h2_pre_gen1": 0, "h2_post_gen2": 0,
        "manual_pre": 0, "manual_post": 0,
    }
    phase = {"triggered": False}
    ready_h1 = threading.Event()
    ready_h2 = threading.Event()
    ready_manual = threading.Event()
    h1_saw_gen2 = threading.Event()
    h2_saw_gen2 = threading.Event()
    h1_post_done = threading.Event()
    h2_post_done = threading.Event()
    manual_post_done = threading.Event()
    stop = threading.Event()

    def record_err(msg):
        with err_lock:
            if len(errors) < 10:
                errors.append(msg)

    # Hold established gen1 H1, gen1 H2, and manual H1 connections open across publication.
    held_h1 = None
    held_h2 = None
    held_manual = None
    try:
        held_h1 = open_h1_keepalive(h1, cafile)
        held_h1_sha = hashlib.sha256(held_h1.getpeercert(binary_form=True)).digest()
        if held_h1.version() != "TLSv1.3":
            print("errors=1 first=held_h1_pre_bad_ver")
            sys.exit(1)
        if held_h1.selected_alpn_protocol() != "http/1.1":
            print(f"errors=1 first=held_h1_pre_bad_alpn:{held_h1.selected_alpn_protocol()}")
            sys.exit(1)
        if held_h1_sha != gen1_sha:
            print("errors=1 first=held_h1_pre_bad_cert")
            sys.exit(1)
        ok1, b1 = h1_keepalive_get(held_h1, h1)
        if not ok1 or b1 != "acme-a4-ok":
            print(f"errors=1 first=held_h1_pre_{b1}")
            sys.exit(1)

        held_h2 = MiniH2Client(h2, cafile, port)
        if held_h2.version != "TLSv1.3":
            print("errors=1 first=held_h2_pre_bad_ver")
            sys.exit(1)
        if held_h2.alpn != "h2":
            print(f"errors=1 first=held_h2_pre_bad_alpn:{held_h2.alpn}")
            sys.exit(1)
        if held_h2.peer_sha != gen1_sha:
            print("errors=1 first=held_h2_pre_bad_cert")
            sys.exit(1)
        ok2, st2, body2 = held_h2.request_get("/healthz")
        if not ok2 or body2 != b"acme-a4-ok":
            print(f"errors=1 first=held_h2_pre_{st2}_blen={len(body2)}")
            sys.exit(1)

        held_manual = open_h1_keepalive(manual_host, manual_ca)
        held_manual_sha = hashlib.sha256(held_manual.getpeercert(binary_form=True)).digest()
        if held_manual.version() != "TLSv1.3":
            print("errors=1 first=held_manual_pre_bad_ver")
            sys.exit(1)
        if held_manual.selected_alpn_protocol() != "http/1.1":
            print(f"errors=1 first=held_manual_pre_bad_alpn:{held_manual.selected_alpn_protocol()}")
            sys.exit(1)
        if held_manual_sha != manual_sha:
            print("errors=1 first=held_manual_pre_bad_cert")
            sys.exit(1)
        okm, bm = h1_keepalive_get(held_manual, manual_host)
        if not okm or bm != "acme-a4-ok":
            print(f"errors=1 first=held_manual_pre_{bm}")
            sys.exit(1)
    except Exception as e:
        if held_h1 is not None:
            try: held_h1.close()
            except Exception: pass
        if held_h2 is not None:
            held_h2.close()
        if held_manual is not None:
            try: held_manual.close()
            except Exception: pass
        print(f"errors=1 first=held_setup_err:{type(e).__name__}")
        sys.exit(1)

    def worker_h1(host, trust, is_manual):
        try:
            ctx = make_tls_ctx(trust, "http/1.1")
            allowed_shas = {manual_sha} if is_manual else {gen1_sha, gen2_sha}
            while not stop.is_set():
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
                        with ctx.wrap_socket(raw, server_hostname=host) as tls:
                            tls.settimeout(3)
                            if tls.version() != "TLSv1.3":
                                record_err("h1_bad_tls_ver")
                                continue
                            if tls.selected_alpn_protocol() != "http/1.1":
                                record_err("h1_bad_alpn")
                                continue
                            psha = hashlib.sha256(tls.getpeercert(binary_form=True)).digest()
                            if psha not in allowed_shas:
                                record_err("manual_wrong_cert" if is_manual else "h1_wrong_cert")
                                continue
                            if not is_manual and not phase["triggered"] and psha != gen1_sha:
                                record_err("h1_early_unexpected_cert")
                                continue
                            tls.sendall(f"GET /healthz HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                            ok_r, info = classify_h1_bytes(read_h1_response(tls), ALLOWED_BODIES)
                            if not ok_r:
                                record_err(f"{'manual' if is_manual else 'h1'}_{info}")
                                continue
                            with lock:
                                if is_manual:
                                    if not phase["triggered"]:
                                        counts["manual_pre"] += 1
                                        if counts["manual_pre"] >= 2:
                                            ready_manual.set()
                                    elif info == "acme-a4-reloaded":
                                        counts["manual_post"] += 1
                                        if counts["manual_post"] >= 2:
                                            manual_post_done.set()
                                else:
                                    if not phase["triggered"] and psha == gen1_sha:
                                        counts["h1_pre_gen1"] += 1
                                        if counts["h1_pre_gen1"] >= 2:
                                            ready_h1.set()
                                    elif phase["triggered"] and psha == gen2_sha and info == "acme-a4-reloaded":
                                        h1_saw_gen2.set()
                                        counts["h1_post_gen2"] += 1
                                        if counts["h1_post_gen2"] >= 2:
                                            h1_post_done.set()
                except Exception as e:
                    record_err(f"{'manual' if is_manual else 'h1'}_err:{type(e).__name__}")
                time.sleep(0.015)
        except BaseException as e:
            record_err(f"{'manual' if is_manual else 'h1'}_fatal:{type(e).__name__}")

    def worker_h2():
        try:
            allowed_shas = {gen1_sha, gen2_sha}
            while not stop.is_set():
                client = None
                try:
                    client = MiniH2Client(h2, cafile, port)
                    if client.version != "TLSv1.3":
                        record_err("h2_bad_tls_ver")
                        continue
                    if client.alpn != "h2":
                        record_err("h2_bad_alpn")
                        continue
                    if client.peer_sha not in allowed_shas:
                        record_err("h2_wrong_cert")
                        continue
                    if not phase["triggered"] and client.peer_sha != gen1_sha:
                        record_err("h2_early_unexpected_cert")
                        continue
                    ok_r, st, body = client.request_get("/healthz")
                    if not ok_r:
                        record_err(st)
                        continue
                    if body not in ALLOWED_BODIES:
                        record_err(f"h2_bad_body:blen={len(body)}")
                        continue
                    btxt = body.decode("ascii")
                    with lock:
                        if not phase["triggered"] and client.peer_sha == gen1_sha:
                            counts["h2_pre_gen1"] += 1
                            if counts["h2_pre_gen1"] >= 2:
                                ready_h2.set()
                        elif phase["triggered"] and client.peer_sha == gen2_sha and btxt == "acme-a4-reloaded":
                            h2_saw_gen2.set()
                            counts["h2_post_gen2"] += 1
                            if counts["h2_post_gen2"] >= 2:
                                h2_post_done.set()
                except Exception as e:
                    record_err(f"h2_err:{type(e).__name__}")
                finally:
                    if client is not None:
                        client.close()
                time.sleep(0.02)
        except BaseException as e:
            record_err(f"h2_fatal:{type(e).__name__}")

    threads = [
        threading.Thread(target=worker_h1, args=(h1, cafile, False)),
        threading.Thread(target=worker_h1, args=(manual_host, manual_ca, True)),
        threading.Thread(target=worker_h2),
    ]
    for t in threads:
        t.start()

    try:
        if not (ready_h1.wait(5) and ready_h2.wait(5) and ready_manual.wait(5)):
            record_err("pre_rotation_ready_barrier_timeout")
        else:
            # Persist-before-publish: durably commit current pointing to gen2 (previous=gen1)
            # BEFORE signaling live activation.
            persist_current_atomic(current_file, gen2_id, gen1_id)
            with open(conf_path, "w") as cf:
                cf.write(f'pid {pid_file_path};\nlocation = /healthz {{\n    return 200 "acme-a4-reloaded";\n}}\n')
            phase["triggered"] = True
            os.kill(pid, signal.SIGHUP)
            if not (h1_saw_gen2.wait(10) and h2_saw_gen2.wait(10)):
                record_err("gen2_transition_barrier_timeout")
            if not (h1_post_done.wait(10) and h2_post_done.wait(10) and manual_post_done.wait(10)):
                record_err("post_rotation_barrier_timeout")

            # While new handshakes are serving gen2, verify the ALREADY-ESTABLISHED
            # gen1 H1, gen1 H2, and manual H1 connections remain uninterrupted!
            # H1 leases config per request while H2 pins its config lease per
            # session, so either valid body is accepted on the held connection
            # (whereas new gen2 connections above MUST return "acme-a4-reloaded").
            ok1_post, b1_post = h1_keepalive_get(held_h1, h1)
            if not ok1_post or b1_post not in ("acme-a4-ok", "acme-a4-reloaded"):
                record_err(f"held_h1_post_{b1_post}")
            if hashlib.sha256(held_h1.getpeercert(binary_form=True)).digest() != gen1_sha:
                record_err("held_h1_cert_changed")

            ok2_post, st2_post, body2_post = held_h2.request_get("/healthz")
            if not ok2_post or body2_post not in ALLOWED_BODIES:
                record_err(f"held_h2_post_{st2_post}_blen={len(body2_post)}")
            if held_h2.peer_sha != gen1_sha:
                record_err("held_h2_cert_changed")

            okm_post, bm_post = h1_keepalive_get(held_manual, manual_host)
            if not okm_post or bm_post not in ("acme-a4-ok", "acme-a4-reloaded"):
                record_err(f"held_manual_post_{bm_post}")
    except BaseException as e:
        record_err(f"coordinator_err:{type(e).__name__}")
    finally:
        stop.set()
        for t in threads:
            t.join(timeout=5)
            if t.is_alive():
                record_err("worker_thread_join_timeout")
        try:
            held_h1.close()
        except Exception:
            pass
        held_h2.close()
        try:
            held_manual.close()
        except Exception:
            pass

    print(
        f"errors={len(errors)} "
        f"h1_pre={counts['h1_pre_gen1']} h1_post={counts['h1_post_gen2']} "
        f"h2_pre={counts['h2_pre_gen1']} h2_post={counts['h2_post_gen2']} "
        f"manual_pre={counts['manual_pre']} manual_post={counts['manual_post']} "
        f"first={errors[0] if errors else 'none'}"
    )
    sys.exit(0 if not errors else 1)

elif mode == "hold_rejected_reload":
    # Hold established gen2 H1 & H2 connections across a rejected SIGHUP reload.
    # Requires log_path, pre_signal_byte_offset, and expected_reason (with
    # optional timeout_s) so we wait with a monotonic deadline for the NEW
    # rejection event WHILE keeping both connections open, before probing
    # held and fresh connections.
    if len(extra_args) < 3:
        print("errors=1 first=missing_rejection_wait_args")
        sys.exit(2)
    rej_log_path = extra_args[0]
    try:
        rej_pre_offset = int(extra_args[1])
    except ValueError:
        print("errors=1 first=invalid_log_offset")
        sys.exit(2)
    rej_expected = extra_args[2]
    try:
        rej_timeout_s = float(extra_args[3]) if len(extra_args) >= 4 else 5.0
    except ValueError:
        print("errors=1 first=invalid_rejection_timeout")
        sys.exit(2)
    if not rej_log_path or rej_pre_offset < 0 or not rej_expected or rej_timeout_s <= 0:
        print("errors=1 first=invalid_rejection_wait_args")
        sys.exit(2)
    rej_expected_b = rej_expected.encode("utf-8")

    def wait_for_rejection_event():
        deadline = time.monotonic() + rej_timeout_s
        while True:
            try:
                os.kill(pid, 0)
            except OSError:
                return False, "gateway_exited_during_reload"
            try:
                st = os.stat(rej_log_path)
                if st.st_size < rej_pre_offset:
                    return False, "log_truncated"
                if st.st_size > rej_pre_offset:
                    with open(rej_log_path, "rb") as lf:
                        lf.seek(rej_pre_offset)
                        delta = lf.read()
                    if rej_expected_b in delta:
                        return True, "ok"
            except FileNotFoundError:
                pass
            except OSError:
                return False, "log_read_error"
            if time.monotonic() >= deadline:
                return False, "rejection_event_timeout"
            time.sleep(0.05)

    errors = []
    held_h1 = None
    held_h2 = None
    rejected_seen = False
    try:
        held_h1 = open_h1_keepalive(h1, cafile)
        if held_h1.version() != "TLSv1.3":
            errors.append("held_h1_pre_bad_ver")
        if held_h1.selected_alpn_protocol() != "http/1.1":
            errors.append("held_h1_pre_bad_alpn")
        if hashlib.sha256(held_h1.getpeercert(binary_form=True)).digest() != gen2_sha:
            errors.append("held_h1_pre_not_gen2")
        held_h2 = MiniH2Client(h2, cafile, port)
        if held_h2.version != "TLSv1.3":
            errors.append("held_h2_pre_bad_ver")
        if held_h2.alpn != "h2":
            errors.append("held_h2_pre_bad_alpn")
        if held_h2.peer_sha != gen2_sha:
            errors.append("held_h2_pre_not_gen2")
        ok1, b1 = h1_keepalive_get(held_h1, h1)
        ok2, st2, body2 = held_h2.request_get("/healthz")
        if not ok1 or b1 != "acme-a4-reloaded":
            errors.append(f"held_h1_pre_{b1}")
        if not ok2 or body2 != b"acme-a4-reloaded":
            errors.append(f"held_h2_pre_{st2}")
        if not errors:
            os.kill(pid, signal.SIGHUP)
            rej_ok, rej_info = wait_for_rejection_event()
            if not rej_ok:
                errors.append(rej_info)
            else:
                rejected_seen = True
                # Both connections remained open throughout the entire wait for
                # the rejection event; verify they still serve gen2 uninterrupted.
                ok1p, b1p = h1_keepalive_get(held_h1, h1)
                ok2p, st2p, body2p = held_h2.request_get("/healthz")
                if not ok1p or b1p != "acme-a4-reloaded":
                    errors.append(f"held_h1_post_{b1p}")
                if hashlib.sha256(held_h1.getpeercert(binary_form=True)).digest() != gen2_sha:
                    errors.append("held_h1_cert_changed")
                if not ok2p or body2p != b"acme-a4-reloaded":
                    errors.append(f"held_h2_post_{st2p}")
                if held_h2.peer_sha != gen2_sha:
                    errors.append("held_h2_cert_changed")
                held_h1.close(); held_h1 = None
                held_h2.close(); held_h2 = None
                # Verify new H1 & H2 handshakes still serve gen2.
                new_h1 = open_h1_keepalive(h1, cafile)
                try:
                    if new_h1.version() != "TLSv1.3":
                        errors.append("new_h1_post_bad_ver")
                    if new_h1.selected_alpn_protocol() != "http/1.1":
                        errors.append("new_h1_post_bad_alpn")
                    if hashlib.sha256(new_h1.getpeercert(binary_form=True)).digest() != gen2_sha:
                        errors.append("new_h1_post_not_gen2")
                    okn1, bn1 = h1_keepalive_get(new_h1, h1)
                    if not okn1 or bn1 != "acme-a4-reloaded":
                        errors.append(f"new_h1_post_{bn1}")
                finally:
                    new_h1.close()
                new_h2 = MiniH2Client(h2, cafile, port)
                try:
                    if new_h2.version != "TLSv1.3":
                        errors.append("new_h2_post_bad_ver")
                    if new_h2.alpn != "h2":
                        errors.append("new_h2_post_bad_alpn")
                    if new_h2.peer_sha != gen2_sha:
                        errors.append("new_h2_post_not_gen2")
                    okn2, stn2, bodyn2 = new_h2.request_get("/healthz")
                    if not okn2 or bodyn2 != b"acme-a4-reloaded":
                        errors.append(f"new_h2_post_{stn2}")
                finally:
                    new_h2.close()
    except Exception as e:
        errors.append(f"hold_err:{type(e).__name__}")
    finally:
        if held_h1 is not None:
            try: held_h1.close()
            except Exception: pass
        if held_h2 is not None:
            held_h2.close()
    print(f"errors={len(errors)} rejected_seen={1 if rejected_seen else 0} first={errors[0] if errors else 'none'}")
    sys.exit(0 if not errors else 1)
else:
    print("errors=1 first=unknown_mode")
    sys.exit(2)
PY
}

run_a4() {
  for bin in docker openssl curl python3 git; do
    if ! command -v "$bin" >/dev/null 2>&1; then
      skip_mode "a4: prerequisites" "required tool '$bin' not found on PATH"
      return
    fi
  done
  if ! docker info >/dev/null 2>&1; then
    skip_mode "a4: prerequisites" "docker daemon not reachable (docker info failed)"
    return
  fi

  local work
  work="$(mktemp -d)"
  chmod 700 "$work"
  a3_work="$work"
  a3_pebble_name="tardi-acme-pebble-a4-$$"
  local pebble_name="$a3_pebble_name"

  if ! ensure_tardi_bin "a4" "$work"; then
    return
  fi

  local h1=tardigrade-acme-a4-one.test
  local h2=tardigrade-acme-a4-two.test
  local manual_host=tardigrade-acme-a4-manual.test
  local unmanaged=tardigrade-acme-a4-unmanaged.test

  # Ephemeral manual ECDSA P-256 identity for coexistence and valid control.
  local manual_key="$work/manual.key" manual_cert="$work/manual.crt" manual_fp="" manual_key_sample=""
  if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$manual_key" -out "$manual_cert" -days 7 \
    -subj "/CN=${manual_host}" -addext "subjectAltName=DNS:${manual_host}" \
    >"$work/manual-gen.log" 2>&1; then
    bad "a4: prerequisites" "failed to generate ephemeral manual P-256 SNI certificate"
    return
  fi
  chmod 600 "$manual_key"
  manual_fp="$(cert_fingerprint_sha256 "$manual_cert" 2>/dev/null || echo "")"
  manual_key_sample="$(private_key_secret_sample "$manual_key" 2>/dev/null || echo "")"
  if [ -z "$manual_fp" ] || [ -z "$manual_key_sample" ]; then
    bad "a4: prerequisites" "could not derive manual certificate fingerprint or key sample"
    return
  fi

  # Separate valid P-256 identity specifically matching h1 for the overlap test
  # so overlap validation cannot be masked by a hostname mismatch.
  local overlap_key="$work/overlap-h1.key" overlap_cert="$work/overlap-h1.crt" overlap_key_sample=""
  if ! openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$overlap_key" -out "$overlap_cert" -days 7 \
    -subj "/CN=${h1}" -addext "subjectAltName=DNS:${h1}" \
    >"$work/overlap-gen.log" 2>&1; then
    bad "a4: prerequisites" "failed to generate ephemeral overlap h1 P-256 SNI certificate"
    return
  fi
  chmod 600 "$overlap_key"
  overlap_key_sample="$(private_key_secret_sample "$overlap_key" 2>/dev/null || echo "")"
  if [ -z "$overlap_key_sample" ]; then
    bad "a4: prerequisites" "could not derive overlap h1 private key sample"
    return
  fi

  local http01_bind_host="127.0.0.1"
  local kernel
  kernel="$(uname -s)"
  if [ "$kernel" = "Linux" ]; then
    http01_bind_host="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}' 2>"$work/docker-net.log")"
    if [ -z "$http01_bind_host" ]; then
      bad "a4: prerequisites" "could not determine the Docker bridge network's gateway IP; $(log_summary docker_net "$work/docker-net.log")"
      return
    fi
  fi
  local -a pebble_add_host_args
  if [ "$kernel" = "Linux" ]; then
    pebble_add_host_args=(--add-host "${h1}:${http01_bind_host}" --add-host "${h2}:${http01_bind_host}")
  else
    pebble_add_host_args=(--add-host "${h1}:host-gateway" --add-host "${h2}:host-gateway")
  fi

  # Extract Pebble's test config/root and launch as an independent container.
  local extract_cid
  a3_extract_name="tardi-acme-extract-a4-$$"
  extract_cid="$(docker create --name "$a3_extract_name" "$pebble_image" 2>"$work/pebble-pull.log")"
  if [ -z "$extract_cid" ]; then
    bad "a4: pebble image" "docker create failed; $(log_summary pebble_pull "$work/pebble-pull.log")"
    return
  fi
  docker cp "$extract_cid:/test" "$work/pebble-root" >/dev/null 2>&1
  docker rm -f "$a3_extract_name" >/dev/null 2>&1
  a3_extract_name=""
  if [ ! -f "$work/pebble-root/config/pebble-config.json" ]; then
    bad "a4: pebble image" "could not extract test/config/pebble-config.json from $pebble_image"
    return
  fi

  local http01_port http01_tardi_port pebble_dir_port pebble_mgmt_port main_port quic_port
  http01_port="$(free_port)"
  http01_tardi_port="$(free_port)"
  pebble_dir_port="$(free_port)"
  pebble_mgmt_port="$(free_port)"
  main_port="$(free_port)"
  quic_port="$(free_udp_port)"

  python3 - "$work/pebble-root/config/pebble-config.json" "$http01_port" <<'PY'
import json, sys
path, port = sys.argv[1], int(sys.argv[2])
with open(path) as f:
    cfg = json.load(f)
cfg["pebble"]["httpPort"] = port
with open(path, "w") as f:
    json.dump(cfg, f)
PY

  local tap_log="$work/http01-tap.log" tap_gen2_log="$work/http01-tap-gen2.log"
  local tap_ready="$work/http01-tap-ready" tap_release="$work/http01-tap-release"
  local tap_timeout="$work/http01-tap-timeout"
  local tap_reject_mode="$work/http01-tap-reject-mode" tap_reject_log="$work/http01-tap-reject.log"
  local tap_reject_ready="$work/http01-tap-reject-ready" tap_reject_release="$work/http01-tap-reject-release"
  local tap_reject_timeout="$work/http01-tap-reject-timeout"
  local tap_backend_port_file="$work/http01-tap-backend-port"
  local tap_hold_timeout_s="${ACME_TAP_HOLD_TIMEOUT_S:-10}"
  : >"$tap_log"
  : >"$tap_gen2_log"
  : >"$tap_reject_log"
  start_http01_tap \
    "$http01_bind_host" "$http01_port" "$http01_tardi_port" \
    "$tap_log" "$h1" "$tap_ready" "$tap_release" "$tap_timeout" \
    "$tap_reject_mode" "$tap_reject_log" "$tap_reject_ready" "$tap_reject_release" "$tap_reject_timeout" \
    "$tap_hold_timeout_s" "$work/tap.out" "$work/tap.err" \
    "$tap_backend_port_file" "$tap_gen2_log"

  local tap_wait_i=0 tap_up=0
  while [ "$tap_wait_i" -lt 40 ]; do
    if python3 -c "import socket; socket.create_connection(('${http01_bind_host}', ${http01_port}), timeout=0.2).close()" 2>/dev/null; then
      tap_up=1
      break
    fi
    kill -0 "$a3_tap_pid" 2>/dev/null || break
    tap_wait_i=$((tap_wait_i + 1)); sleep 0.25
  done
  if [ "$tap_up" -ne 1 ]; then
    bad "a4: prerequisites" "HTTP-01 logging tap never started listening on ${http01_bind_host}:${http01_port}; $(log_summary tap_err "$work/tap.err")"
    return
  fi

  if ! docker run -d --name "$pebble_name" \
    -p "127.0.0.1:${pebble_dir_port}:14000" \
    -p "127.0.0.1:${pebble_mgmt_port}:15000" \
    "${pebble_add_host_args[@]}" \
    -v "$work/pebble-root:/test:ro" \
    -e PEBBLE_VA_NOSLEEP=1 \
    "$pebble_image" -config /test/config/pebble-config.json \
    >"$work/pebble-run.log" 2>&1; then
    bad "a4: pebble startup" "docker run failed; $(log_summary pebble_run "$work/pebble-run.log")"
    return
  fi

  local minica="$work/pebble-root/certs/pebble.minica.pem"
  local i=0 pebble_ready=0
  while [ "$i" -lt 60 ]; do
    if curl -s --cacert "$minica" --max-time 2 "https://127.0.0.1:${pebble_dir_port}/dir" >"$work/pebble-dir.json" 2>/dev/null \
      && grep -q '"newOrder"' "$work/pebble-dir.json"; then
      pebble_ready=1
      break
    fi
    docker inspect -f '{{.State.Running}}' "$pebble_name" 2>/dev/null | grep -q true || break
    i=$((i + 1)); sleep 0.25
  done
  if [ "$pebble_ready" -ne 1 ]; then
    docker logs "$pebble_name" >"$work/pebble-startup.log" 2>&1 || true
    bad "a4: independent CA process became ready" "Pebble never served a valid ACME directory; $(log_summary pebble_startup "$work/pebble-startup.log")"
    return
  fi
  ok "a4: independent Pebble CA process is up and serving a real ACME directory over TLS"

  curl -s --cacert "$minica" --max-time 2 "https://127.0.0.1:${pebble_mgmt_port}/roots/0" -o "$work/pebble-issuing-root.pem" 2>/dev/null
  if ! openssl x509 -in "$work/pebble-issuing-root.pem" -noout 2>/dev/null; then
    bad "a4: fetched the independent CA's issuing root" "GET /roots/0 did not return a parseable certificate"
    return
  fi

  cat >"$work/a4.conf" <<CONF
pid $work/a4.pid;
location = /healthz {
    return 200 "acme-a4-ok";
}
CONF

  local h3_curl="" h3_enabled_env="false" h3_failed=0
  if h3_curl="$(find_h3_curl 2>/dev/null)"; then
    h3_enabled_env="true"
    h3_evidence_status="enabled_pending"
    h3_evidence_detail="curl_http3"
  elif [ "${ACME_REQUIRE_H3:-0}" = "1" ]; then
    h3_evidence_status="missing_required"
    h3_evidence_detail="ACME_REQUIRE_H3=1 but no HTTP/3-capable curl binary found"
    bad "a4: HTTP/3 capability" "$h3_evidence_detail"
    return
  else
    h3_evidence_status="unavailable_no_h3_curl"
    h3_evidence_detail="no HTTP/3-capable curl binary on PATH; relying on sni_provider/native_tls_connection generation-lease unit tests"
    echo "INFO a4: h3_evidence=${h3_evidence_status} (${h3_evidence_detail})"
  fi

  local -a all_a4_logs=()

  # --- 1. Manual SNI overlap rejection (valid h1 cert + reason + control) --
  local overlap_state="$work/state-overlap"
  mkdir -p "$overlap_state" && chmod 700 "$overlap_state"
  with_timeout 10 env \
    TARDIGRADE_CONFIG_PATH="$work/a4.conf" \
    TARDIGRADE_LISTEN_HOST=127.0.0.1 TARDIGRADE_LISTEN_PORT="$main_port" \
    TARDIGRADE_WORKER_THREADS=1 \
    TARDIGRADE_ERROR_LOG_PATH="$work/tardi-overlap.log" \
    TARDIGRADE_TLS_AUTOMATIC_HTTPS=true \
    TARDIGRADE_TLS_ACME_AGREE_TOS=true \
    TARDIGRADE_TLS_ACME_STATE_DIR="$overlap_state" \
    TARDIGRADE_TLS_ACME_DOMAINS="${h1},${h2}" \
    TARDIGRADE_TLS_ACME_DIRECTORY_URL="https://127.0.0.1:${pebble_dir_port}/dir" \
    TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH="$minica" \
    TARDIGRADE_TLS_ACME_HTTP01_LISTEN="127.0.0.1:${http01_tardi_port}" \
    TARDIGRADE_TLS_SNI_CERTS="${h1}:${overlap_cert}:${overlap_key}" \
    "$tardi" >"$work/tardi-overlap.out" 2>&1
  local overlap_rc=$?
  cat "$work/tardi-overlap.out" >"$work/tardi-overlap.combined"
  if [ -f "$work/tardi-overlap.log" ]; then
    cat "$work/tardi-overlap.log" >>"$work/tardi-overlap.combined"
    all_a4_logs+=("$work/tardi-overlap.log")
  fi
  all_a4_logs+=("$work/tardi-overlap.out")
  check_config_rejected \
    "a4: explicit overlap between manual SNI cert (valid h1 identity) and managed ACME domain fails config validation with reason code" \
    "$overlap_rc" "$work/tardi-overlap.combined" \
    "both as a manual TARDIGRADE_TLS_SNI_CERTS hostname and an ACME-managed" 2 \
    "overlap private key=$overlap_key_sample"

  start_tardi_a4() {
    local tag="$1" target_state_dir="$2" redirect_flag="$3" sni_value="$4"
    TARDIGRADE_CONFIG_PATH="$work/a4.conf" \
    TARDIGRADE_LISTEN_HOST=127.0.0.1 TARDIGRADE_LISTEN_PORT="$main_port" \
    TARDIGRADE_QUIC_PORT="$quic_port" \
    TARDIGRADE_HTTP3_ENABLED="$h3_enabled_env" \
    TARDIGRADE_WORKER_THREADS=4 \
    TARDIGRADE_ERROR_LOG_PATH="$work/tardi-${tag}.log" \
    TARDIGRADE_TLS_AUTOMATIC_HTTPS=true \
    TARDIGRADE_TLS_ACME_AGREE_TOS=true \
    TARDIGRADE_TLS_ACME_STATE_DIR="$target_state_dir" \
    TARDIGRADE_TLS_ACME_DOMAINS="${h1},${h2}" \
    TARDIGRADE_TLS_ACME_DIRECTORY_URL="https://127.0.0.1:${pebble_dir_port}/dir" \
    TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH="$minica" \
    TARDIGRADE_TLS_ACME_HTTP01_LISTEN="127.0.0.1:${http01_tardi_port}" \
    TARDIGRADE_TLS_HTTPS_REDIRECT="$redirect_flag" \
    TARDIGRADE_TLS_SNI_CERTS="$sni_value" \
    TARDIGRADE_METRICS_PATH="/status/metrics" \
    TARDIGRADE_RATE_LIMIT_RPS=500 \
    TARDIGRADE_RATE_LIMIT_BURST=500 \
    "$tardi" >"$work/tardi-${tag}.out" 2>&1 &
    a3_tardi_pid=$!
  }

  stop_tardi_a4() {
    if [ -n "$a3_tardi_pid" ]; then
      kill "$a3_tardi_pid" 2>/dev/null || true
      wait "$a3_tardi_pid" 2>/dev/null || true
      a3_tardi_pid=""
    fi
  }

  stop_issuer_a4() {
    if [ -n "$a4_issuer_pid" ]; then
      kill "$a4_issuer_pid" 2>/dev/null || true
      wait "$a4_issuer_pid" 2>/dev/null || true
      a4_issuer_pid=""
    fi
  }

  chain_for_a4() {
    local sni="$1" prefix="$2" s_rc=0
    with_timeout 8 openssl s_client -tls1_3 -connect "127.0.0.1:${main_port}" -servername "$sni" \
      -alpn http/1.1 -showcerts </dev/null >"$work/${prefix}.raw" 2>"$work/${prefix}.err" || s_rc=$?
    [ "$s_rc" -eq 0 ] || return "$s_rc"
    python3 - "$work/${prefix}.raw" "$work/${prefix}" <<'PY'
import re, sys
data = open(sys.argv[1]).read()
blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", data, re.S)
for i, b in enumerate(blocks):
    open(f"{sys.argv[2]}-{i}.pem", "w").write(b + "\n")
print(len(blocks))
PY
  }

  wait_served_a4() {
    local host="$1" cafile="$2" expected="$3" deadline_s="$4"
    local started body_file="$work/served-$host.out" body=""
    started="$(date +%s)"
    while true; do
      if curl -s --fail --cacert "$cafile" --resolve "${host}:${main_port}:127.0.0.1" \
        --max-time 3 "https://${host}:${main_port}/healthz" -o "$body_file" 2>/dev/null; then
        body="$(cat "$body_file" 2>/dev/null || true)"
        rm -f "$body_file"
        [ "$body" = "$expected" ] && return 0
      fi
      rm -f "$body_file"
      kill -0 "$a3_tardi_pid" 2>/dev/null || return 1
      [ $(( $(date +%s) - started )) -ge "$deadline_s" ] && return 1
      sleep 0.4
    done
  }

  # Valid control differing only in TARDIGRADE_TLS_SNI_CERTS hostname (manual_host vs h1).
  local state_dir="$work/state"
  mkdir -p "$state_dir" && chmod 700 "$state_dir"
  local sni_manual="${manual_host}:${manual_cert}:${manual_key}"
  start_tardi_a4 "gen1" "$state_dir" "true" "$sni_manual"
  all_a4_logs+=("$work/tardi-gen1.log" "$work/tardi-gen1.out")

  # --- 2. Pre-issuance empty-managed-provider bootstrap (held at tap) -----
  local tap_wait_i2=0 tap_ready_seen=0
  while [ "$tap_wait_i2" -lt 160 ]; do
    [ -s "$tap_ready" ] && { tap_ready_seen=1; break; }
    kill -0 "$a3_tardi_pid" 2>/dev/null || break
    tap_wait_i2=$((tap_wait_i2 + 1)); sleep 0.25
  done
  if [ "$tap_ready_seen" -ne 1 ]; then
    docker logs "$pebble_name" >"$work/pebble.log" 2>&1 || true
    bad "a4: pre-issuance bootstrap" "Pebble never attempted HTTP-01 validation within 40s; $(log_summary tardi_gen1 "$work/tardi-gen1.log") $(log_summary pebble "$work/pebble.log")"
    return
  fi
  ok "a4: valid non-overlapping manual SNI control starts cleanly alongside managed ACME config"

  local real_host="" real_path="" real_token="" correct_resp="" correct_ka_ok=0
  IFS=$'\t' read -r real_host real_path <"$tap_ready"
  real_token="${real_path##*/}"

  check_plaintext_rejected \
    "a4: main listener rejects plaintext HTTP on the TLS port before first issuance" \
    "$main_port" "$h1"

  check_no_cert_presented \
    "a4: managed hostname without an activated certificate fails TLS closed (no fallback cert)" \
    "$main_port" "$h1" "$work/pre-h1.out" "$work/pre-h1.err"

  check_no_cert_presented \
    "a4: unmanaged hostname fails TLS closed before issuance" \
    "$main_port" "$unmanaged" "$work/pre-unmanaged.out" "$work/pre-unmanaged.err"

  if chain_for_a4 "$manual_host" "pre-manual" >/dev/null 2>&1 && [ -f "$work/pre-manual-0.pem" ]; then
    check_cert_fingerprint_matches \
      "a4: unrelated manual SNI host serves its manual certificate while ACME issuance is still pending" \
      "$work/pre-manual-0.pem" "$manual_fp"
  else
    bad "a4: unrelated manual SNI host serves its manual certificate while ACME issuance is still pending" \
      "could not fetch manual host certificate before issuance"
  fi

  correct_resp="$(curl -s --max-time 1 -H "Host: ${h1}" "http://127.0.0.1:${http01_tardi_port}${real_path}" 2>/dev/null)"
  if check_key_auth_response \
    "a4: HTTP-01 challenge request is exempt from redirect and serves live key authorization during bootstrap" \
    "$h1" "$real_token" "$correct_resp"; then
    correct_ka_ok=1
  fi

  local pre_redir_code=""
  pre_redir_code="$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' -H "Host: ${h1}" "http://127.0.0.1:${http01_tardi_port}/healthz" 2>/dev/null)"
  check_http_status \
    "a4: non-challenge HTTP request for unpublished managed host returns 404 rather than redirecting to a closed door" \
    "$pre_redir_code" "404" "pre-issuance managed host"

  if ! check_tap_hold_gate \
    "a4: pre-issuance probes completed within the bounded tap hold before release" \
    "$tap_timeout" "$http01_tardi_port" "$h1" "$real_path" "$correct_resp" "$work/final-probe.body"; then
    return
  fi
  : >"$tap_release"

  # --- 3. Post-issuance live TLS 1.3 identity (gen1: H1, H2, H3) ----------
  if ! wait_served_a4 "$h1" "$work/pebble-issuing-root.pem" "acme-a4-ok" 90; then
    docker logs "$pebble_name" >"$work/pebble.log" 2>&1 || true
    bad "a4: managed certificate issued and activated through shipping gateway" \
      "gateway never served a CA-verified cert for $h1; $(log_summary tardi_gen1 "$work/tardi-gen1.log") $(log_summary pebble "$work/pebble.log")"
    return
  fi
  if ! wait_served_a4 "$h2" "$work/pebble-issuing-root.pem" "acme-a4-ok" 20; then
    bad "a4: second managed SAN served through shipping gateway" "gateway never served a CA-verified cert for $h2"
    return
  fi
  ok "a4: independent Pebble CA issued and shipping gateway activated the multi-SAN identity"

  local current_file="" group_dir="" gen1_id="" gen1_chain="" fp_gen1=""
  current_file="$(find "$state_dir/groups" -maxdepth 2 -name current 2>/dev/null | head -n 1)"
  group_dir="$(dirname "$current_file")"
  gen1_id="$(read_current_generation_id "$current_file" 2>/dev/null || echo "")"
  gen1_chain="$group_dir/generations/$gen1_id/chain.pem"
  fp_gen1="$(cert_fingerprint_sha256 "$gen1_chain" 2>/dev/null || echo "")"

  verify_sni_chain_and_identity \
    "a4: gen1 primary managed SNI serves exact committed chain, fingerprint, root trust, and exact SAN set" \
    "$main_port" "$h1" "$work/pebble-issuing-root.pem" "$fp_gen1" "$gen1_chain" "$work/chain-gen1-h1" "$h1" "$h2"
  verify_sni_chain_and_identity \
    "a4: gen1 secondary managed SNI serves exact committed chain, fingerprint, root trust, and exact SAN set" \
    "$main_port" "$h2" "$work/pebble-issuing-root.pem" "$fp_gen1" "$gen1_chain" "$work/chain-gen1-h2" "$h1" "$h2"

  verify_leaf_and_account_keys \
    "a4: activated certificate public key matches committed leaf key and differs from account key" \
    "$work/chain-gen1-h1-0.pem" "$current_file" "$state_dir/account.key"

  check_state_dir_permissions \
    "a4: durable state directory and committed generation files enforce strict types/permissions with no stray temps" \
    "$state_dir" "$current_file"

  check_tls13_alpn_healthz \
    "a4: independent TLS 1.3 client negotiates HTTP/1.1 for primary managed SNI" \
    "$main_port" "$h1" "http/1.1" "$work/pebble-issuing-root.pem" "acme-a4-ok" "$work/h1-alpn1"
  check_tls13_alpn_healthz \
    "a4: independent TLS 1.3 client negotiates HTTP/2 for primary managed SNI" \
    "$main_port" "$h1" "h2" "$work/pebble-issuing-root.pem" "acme-a4-ok" "$work/h1-alpn2"
  check_tls13_alpn_healthz \
    "a4: independent TLS 1.3 client negotiates HTTP/1.1 for secondary managed SNI" \
    "$main_port" "$h2" "http/1.1" "$work/pebble-issuing-root.pem" "acme-a4-ok" "$work/h2-alpn1"
  check_tls13_alpn_healthz \
    "a4: independent TLS 1.3 client negotiates HTTP/2 for secondary managed SNI" \
    "$main_port" "$h2" "h2" "$work/pebble-issuing-root.pem" "acme-a4-ok" "$work/h2-alpn2"

  if [ -n "$h3_curl" ]; then
    check_h3_identity_healthz \
      "a4: live HTTP/3 client verifies gen1 identity for primary managed SNI" \
      "$h3_curl" "$quic_port" "$h1" "$work/pebble-issuing-root.pem" "acme-a4-ok" "$fp_gen1" "$work/h3-gen1-h1" || h3_failed=1
    check_h3_identity_healthz \
      "a4: live HTTP/3 client verifies gen1 identity for secondary managed SNI" \
      "$h3_curl" "$quic_port" "$h2" "$work/pebble-issuing-root.pem" "acme-a4-ok" "$fp_gen1" "$work/h3-gen1-h2" || h3_failed=1
  fi

  if chain_for_a4 "$manual_host" "post-manual" >/dev/null 2>&1 && [ -f "$work/post-manual-0.pem" ]; then
    check_cert_fingerprint_matches \
      "a4: unrelated manual SNI host continues serving its manual certificate after ACME activation" \
      "$work/post-manual-0.pem" "$manual_fp"
  else
    bad "a4: unrelated manual SNI host continues serving its manual certificate after ACME activation" \
      "could not fetch manual host certificate post-issuance"
  fi

  check_no_cert_presented \
    "a4: unmanaged SNI host still fails TLS closed after managed and manual identities are active" \
    "$main_port" "$unmanaged" "$work/post-unmanaged.out" "$work/post-unmanaged.err"

  check_plaintext_rejected \
    "a4: main listener continues rejecting plaintext HTTP on the TLS port after activation" \
    "$main_port" "$h1"

  # Collect gen1 key samples and ALL gen1 tap tokens/derived key authorizations before any corruption.
  local gen1_acct_sample="" gen1_leaf_sample=""
  gen1_acct_sample="$(private_key_secret_sample "$state_dir/account.key" 2>/dev/null || echo "")"
  gen1_leaf_sample="$(private_key_secret_sample "$group_dir/generations/$gen1_id/leaf.key" 2>/dev/null || echo "")"

  local -a a4_secrets=(
    "manual private key=$manual_key_sample"
    "overlap private key=$overlap_key_sample"
    "gen1 account key=$gen1_acct_sample"
    "gen1 leaf key=$gen1_leaf_sample"
  )
  local gen1_pairs=""
  if gen1_pairs="$(extract_tap_tokens_and_auths "gen1" "$tap_log" "$state_dir/account.key" "$h1" "$h2")"; then
    while IFS= read -r kv; do
      [ -n "$kv" ] && a4_secrets+=("$kv")
    done <<<"$gen1_pairs"
    ok "a4: captured distinct gen1 HTTP-01 tokens and derived key authorizations for both managed names"
  else
    bad "a4: captured distinct gen1 HTTP-01 tokens and derived key authorizations for both managed names" \
      "missing or duplicate gen1 challenge token for one or both managed names"
  fi
  if [ "$correct_ka_ok" -eq 1 ]; then
    a4_secrets+=("gen1 probed key authorization=$correct_resp")
  fi

  # Capture stage 1 /status/metrics (gen1 live).
  local metrics_code=""
  metrics_code="$(curl -s --cacert "$work/pebble-issuing-root.pem" --resolve "${h1}:${main_port}:127.0.0.1" \
    --max-time 5 -o "$work/metrics-gen1.txt" -w '%{http_code}' "https://${h1}:${main_port}/status/metrics" 2>/dev/null || echo "")"
  check_http_status "a4: /status/metrics reachable at gen1 stage" "$metrics_code" "200" "gen1 metrics"
  [ -f "$work/metrics-gen1.txt" ] && all_a4_logs+=("$work/metrics-gen1.txt")

  # --- 4. Redirect coexistence & negative routing matrix ------------------
  probe_redirect() {
    local host_hdr="$1" path="$2" method="${3:-GET}"
    local hdrs code loc
    hdrs="$(curl -s -X "$method" -D - -o /dev/null --max-time 3 -H "Host: ${host_hdr}" "http://127.0.0.1:${http01_tardi_port}${path}" 2>/dev/null)"
    code="$(printf '%s\n' "$hdrs" | awk 'NR==1{print $2}')"
    loc="$(printf '%s\n' "$hdrs" | awk 'tolower($1)=="location:"{sub(/\r$/,""); sub(/^[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:[ \t]*/,""); print; exit}')"
    printf '%s\t%s' "$code" "$loc"
  }

  local h2_path=""
  h2_path="$(awk -F'\t' -v h="$h2" '{split($1,a,":"); if (a[1]==h && $2 ~ /^\/\.well-known\/acme-challenge\//) {print $2; exit}}' "$tap_log")"

  local r_code="" r_loc=""
  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$h1" "$real_path")"
  check_http_status "a4: published h1 challenge path stays exempt from redirect and leaves no residue (404)" "$r_code" "404" "h1 live token"

  if [ -n "$h2_path" ]; then
    IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$h2" "$h2_path")"
    check_http_status "a4: published h2 challenge path stays exempt from redirect and leaves no residue (404)" "$r_code" "404" "h2 live token"
  fi

  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$h1" "/.well-known/acme-challenge/not-a-published-token")"
  check_http_status "a4: unpublished challenge token on managed host is not redirected (404)" "$r_code" "404" "unpublished token"

  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$h1" "/healthz?foo=bar&baz=1")"
  check_https_redirect \
    "a4: published managed host redirects GET with path and query using 308 to configured HTTPS port" \
    "$r_code" "$r_loc" "https://${h1}:${main_port}/healthz?foo=bar&baz=1"

  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "${h1}:80" "/healthz")"
  check_https_redirect \
    "a4: Host header with port is rewritten to configured HTTPS port in 308 Location" \
    "$r_code" "$r_loc" "https://${h1}:${main_port}/healthz"

  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$h2" "/healthz")"
  check_https_redirect \
    "a4: secondary managed SAN redirects with 308 to its canonical HTTPS host and port" \
    "$r_code" "$r_loc" "https://${h2}:${main_port}/healthz"

  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$h1" "/healthz" "HEAD")"
  check_https_redirect \
    "a4: HEAD request for published managed host redirects with 308" \
    "$r_code" "$r_loc" "https://${h1}:${main_port}/healthz"

  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$h1" "/healthz" "POST")"
  check_http_status "a4: non-GET/HEAD method on HTTP-01 listener is not redirected (404)" "$r_code" "404" "POST /healthz"

  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$unmanaged" "/healthz")"
  check_http_status "a4: wrong/unmanaged Host on non-challenge path is not redirected (404)" "$r_code" "404" "unmanaged host"

  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$unmanaged" "$real_path")"
  check_http_status "a4: wrong/unmanaged Host on challenge path fails closed with 421" "$r_code" "421" "unmanaged challenge"

  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$manual_host" "/healthz")"
  check_http_status "a4: manual SNI host on HTTP-01 listener is not redirected (404)" "$r_code" "404" "manual host"

  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "default.invalid" "/healthz")"
  check_http_status "a4: default/unknown Host on HTTP-01 listener is not redirected (404)" "$r_code" "404" "default vhost"

  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$h1" "/status/metrics")"
  check_https_redirect \
    "a4: security/metrics route on HTTP-01 listener is redirected to HTTPS instead of served plaintext" \
    "$r_code" "$r_loc" "https://${h1}:${main_port}/status/metrics"

  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$unmanaged" "/status/metrics")"
  check_http_status "a4: security/metrics route for unmanaged Host on HTTP-01 listener returns 404" "$r_code" "404" "unmanaged metrics"

  # --- 5. Obtain gen2 from Pebble WITHOUT stopping main gateway, then
  #        perform live atomic rotation (gen1 -> gen2) across held H1/H2! ---
  local issuer_state="$work/state-gen2-issuer" issuer_main_port="" issuer_http01_port=""
  mkdir -p "$issuer_state" && chmod 700 "$issuer_state"
  issuer_main_port="$(free_port)"
  issuer_http01_port="$(free_port)"
  printf '%s\n' "$issuer_http01_port" >"$tap_backend_port_file"

  TARDIGRADE_CONFIG_PATH="$work/a4.conf" \
  TARDIGRADE_LISTEN_HOST=127.0.0.1 TARDIGRADE_LISTEN_PORT="$issuer_main_port" \
  TARDIGRADE_WORKER_THREADS=1 \
  TARDIGRADE_ERROR_LOG_PATH="$work/tardi-gen2-issuer.log" \
  TARDIGRADE_TLS_AUTOMATIC_HTTPS=true \
  TARDIGRADE_TLS_ACME_AGREE_TOS=true \
  TARDIGRADE_TLS_ACME_STATE_DIR="$issuer_state" \
  TARDIGRADE_TLS_ACME_DOMAINS="${h1},${h2}" \
  TARDIGRADE_TLS_ACME_DIRECTORY_URL="https://127.0.0.1:${pebble_dir_port}/dir" \
  TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH="$minica" \
  TARDIGRADE_TLS_ACME_HTTP01_LISTEN="127.0.0.1:${issuer_http01_port}" \
  "$tardi" >"$work/tardi-gen2-issuer.out" 2>&1 &
  a4_issuer_pid=$!
  all_a4_logs+=("$work/tardi-gen2-issuer.log" "$work/tardi-gen2-issuer.out")

  local g2_wait=0 issuer_cur="" gen2_id="" fp_gen2=""
  while [ "$g2_wait" -lt 160 ]; do
    issuer_cur="$(find "$issuer_state/groups" -maxdepth 2 -name current 2>/dev/null | head -n 1)"
    if [ -n "$issuer_cur" ] && [ -f "$issuer_cur" ]; then
      gen2_id="$(read_current_generation_id "$issuer_cur" 2>/dev/null || echo "")"
      if [ -n "$gen2_id" ] && [ "$gen2_id" != "$gen1_id" ]; then
        local issuer_chain=""
        issuer_chain="$(dirname "$issuer_cur")/generations/$gen2_id/chain.pem"
        fp_gen2="$(cert_fingerprint_sha256 "$issuer_chain" 2>/dev/null || echo "")"
        [ -n "$fp_gen2" ] && break
      fi
    fi
    kill -0 "$a4_issuer_pid" 2>/dev/null || break
    g2_wait=$((g2_wait + 1)); sleep 0.25
  done
  stop_issuer_a4
  rm -f "$tap_backend_port_file"

  if [ -z "$issuer_cur" ] || [ -z "$gen2_id" ] || [ -z "$fp_gen2" ]; then
    bad "a4: second independent Pebble issuance produces a distinct certificate generation (gen2 != gen1)" \
      "gen2 issuer did not commit a distinct generation while main gateway kept running"
    return
  fi
  check_cert_fingerprint_differs \
    "a4: second independent Pebble issuance produces a distinct certificate generation (gen2 != gen1)" \
    "$fp_gen1" "$fp_gen2"

  local issuer_group_dir=""
  issuer_group_dir="$(dirname "$issuer_cur")"

  # Collect gen2 key samples and ALL gen2 tap tokens/key authorizations before any staging/corruption.
  local gen2_acct_sample="" gen2_leaf_sample=""
  gen2_acct_sample="$(private_key_secret_sample "$issuer_state/account.key" 2>/dev/null || echo "")"
  gen2_leaf_sample="$(private_key_secret_sample "$issuer_group_dir/generations/$gen2_id/leaf.key" 2>/dev/null || echo "")"
  a4_secrets+=("gen2 account key=$gen2_acct_sample" "gen2 leaf key=$gen2_leaf_sample")
  local gen2_pairs=""
  if gen2_pairs="$(extract_tap_tokens_and_auths "gen2" "$tap_gen2_log" "$issuer_state/account.key" "$h1" "$h2")"; then
    while IFS= read -r kv; do
      [ -n "$kv" ] && a4_secrets+=("$kv")
    done <<<"$gen2_pairs"
    ok "a4: captured distinct gen2 HTTP-01 tokens and derived key authorizations for both managed names"
  else
    bad "a4: captured distinct gen2 HTTP-01 tokens and derived key authorizations for both managed names" \
      "missing or duplicate gen2 challenge token for one or both managed names"
  fi

  # Verify gen2's exact SAN set before staging it for live rotation.
  check_cert_exact_sans \
    "a4: gen2 certificate SAN extension exactly covers both managed names" \
    "$issuer_group_dir/generations/$gen2_id/chain.pem" "$h1" "$h2"

  # Durably stage gen2 generation directory alongside gen1 in main gateway's
  # state dir (fsyncs each file after 0600 chmod, fsyncs temp gen dir, renames
  # atomically, and fsyncs generations/ parent). `current` STILL points to gen1;
  # main gateway is STILL running and serving gen1!
  # NOTE: This is harness-staged gen2 triggering the production live-reload
  # seam (SIGHUP -> reloadAcmeManagedCredentials -> loadManagedBundleSet ->
  # prepareReloadFromBundles -> commitPreparedReload); production
  # issuance-to-persist-to-commit ordering is separately covered by
  # src/acme/activate_tests.zig.
  local gen2_chain="$group_dir/generations/$gen2_id/chain.pem"
  local stage_verdict="" stage_rc=0
  stage_verdict="$(stage_generation_durable "$issuer_group_dir/generations/$gen2_id" "$group_dir/generations/$gen2_id")" || stage_rc=$?
  if [ "$stage_rc" -ne 0 ] || [ "$stage_verdict" != "ok" ]; then
    bad "a4: live rotation staging" "durable gen2 staging failed (${stage_verdict:-rc=$stage_rc})"
    return
  fi
  ok "a4: gen2 generation durably staged (0600/0700 files, directory, and parent fsynced) before committing current"

  # Confirm main gateway never stopped and is still serving gen1 right before live rotation.
  if ! kill -0 "$a3_tardi_pid" 2>/dev/null; then
    bad "a4: main gateway remains alive continuously from gen1 issuance through live gen2 rotation" \
      "main gateway PID exited unexpectedly before rotation"
    return
  fi
  ok "a4: main gateway remains alive continuously from gen1 issuance through live gen2 rotation"

  # Execute live atomic rotation via the existing SIGHUP -> reloadAcmeManagedCredentials
  # -> loadManagedBundleSet -> prepareReloadFromBundles -> commitPreparedReload seam!
  # Persists current=<gen2>\n<gen1>\n (fsync + 0600 + replace + dir fsync) BEFORE SIGHUP,
  # holds established gen1 H1/H2/manual sockets across publication, runs concurrent TLS 1.3
  # H1/H2/manual handshakes with strict ALPN/status/body/DER-SHA256 verification and
  # Event barriers, observes gen2 while held gen1 connections still succeed, and joins all threads.
  local rot_result="" rot_rc=0
  rot_result="$(run_a4_live_rotation_python \
    "$main_port" "$h1" "$h2" "$manual_host" \
    "$work/pebble-issuing-root.pem" "$manual_cert" \
    "$a3_tardi_pid" "$gen1_chain" "$gen2_chain" \
    "$work/a4.conf" "$work/a4.pid" "$current_file" "$gen2_id" "$gen1_id" \
    "rotate")" || rot_rc=$?
  if [ "$rot_rc" -eq 0 ] && printf '%s' "$rot_result" | grep -q '^errors=0 '; then
    ok "a4: live atomic rotation (gen1 -> gen2) succeeds across concurrent and held TLS 1.3 H1/H2/manual connections with persist-before-publish"
  else
    bad "a4: live atomic rotation (gen1 -> gen2) succeeds across concurrent and held TLS 1.3 H1/H2/manual connections with persist-before-publish" "$rot_result"
  fi

  # Verify both SNIs now serve the exact committed gen2 chain/fingerprint/SANs.
  verify_sni_chain_and_identity \
    "a4: post-rotation primary managed SNI serves exact committed gen2 chain, fingerprint, root trust, and exact SAN set" \
    "$main_port" "$h1" "$work/pebble-issuing-root.pem" "$fp_gen2" "$gen2_chain" "$work/chain-gen2-rot-h1" "$h1" "$h2"
  verify_sni_chain_and_identity \
    "a4: post-rotation secondary managed SNI serves exact committed gen2 chain, fingerprint, root trust, and exact SAN set" \
    "$main_port" "$h2" "$work/pebble-issuing-root.pem" "$fp_gen2" "$gen2_chain" "$work/chain-gen2-rot-h2" "$h1" "$h2"

  check_state_dir_permissions \
    "a4: durable state directory retains strict types/permissions after live rotation to gen2" \
    "$state_dir" "$current_file"

  if [ -n "$h3_curl" ]; then
    check_h3_identity_healthz \
      "a4: live HTTP/3 client verifies rotated gen2 identity for primary managed SNI" \
      "$h3_curl" "$quic_port" "$h1" "$work/pebble-issuing-root.pem" "acme-a4-reloaded" "$fp_gen2" "$work/h3-gen2-h1" || h3_failed=1
    check_h3_identity_healthz \
      "a4: live HTTP/3 client verifies rotated gen2 identity for secondary managed SNI" \
      "$h3_curl" "$quic_port" "$h2" "$work/pebble-issuing-root.pem" "acme-a4-reloaded" "$fp_gen2" "$work/h3-gen2-h2" || h3_failed=1
    check_h3_identity_healthz \
      "a4: live HTTP/3 client verifies manual SNI identity unchanged across rotation" \
      "$h3_curl" "$quic_port" "$manual_host" "$manual_cert" "acme-a4-reloaded" "$manual_fp" "$work/h3-gen2-manual" || h3_failed=1
    if [ "$h3_failed" -eq 0 ]; then
      h3_evidence_status="verified"
      h3_evidence_detail="live HTTP/3 probes verified gen1, gen2, and manual SNI"
    else
      h3_evidence_status="failed"
      h3_evidence_detail="one or more live HTTP/3 probes failed"
    fi
  fi

  # Capture stage 2 /status/metrics (post live rotation to gen2).
  metrics_code="$(curl -s --cacert "$work/pebble-issuing-root.pem" --resolve "${h1}:${main_port}:127.0.0.1" \
    --max-time 5 -o "$work/metrics-gen2.txt" -w '%{http_code}' "https://${h1}:${main_port}/status/metrics" 2>/dev/null || echo "")"
  check_http_status "a4: /status/metrics reachable at post-rotation gen2 stage" "$metrics_code" "200" "gen2 metrics"
  [ -f "$work/metrics-gen2.txt" ] && all_a4_logs+=("$work/metrics-gen2.txt")

  # Fault injection A (live): invalid config SIGHUP retains held gen2 H1/H2 connections and new handshakes.
  local pre_badcfg_bytes=0
  [ -f "$work/tardi-gen1.log" ] && pre_badcfg_bytes="$(wc -c <"$work/tardi-gen1.log" | tr -d '[:space:]')"
  printf 'this_is_not_a_valid_directive {{{{\n' >"$work/a4.conf"
  local badcfg_res="" badcfg_rc=0
  badcfg_res="$(run_a4_live_rotation_python \
    "$main_port" "$h1" "$h2" "$manual_host" \
    "$work/pebble-issuing-root.pem" "$manual_cert" \
    "$a3_tardi_pid" "$gen1_chain" "$gen2_chain" \
    "$work/a4.conf" "$work/a4.pid" "$current_file" "$gen2_id" "$gen1_id" \
    "hold_rejected_reload" \
    "$work/tardi-gen1.log" "$pre_badcfg_bytes" "config reload failed during load" "5")" || badcfg_rc=$?
  if [ "$badcfg_rc" -eq 0 ] && printf '%s' "$badcfg_res" | grep -q '^errors=0 rejected_seen=1 ' && kill -0 "$a3_tardi_pid" 2>/dev/null; then
    ok "a4: rejected invalid-config SIGHUP retains held gen2 H1/H2 connections and serves gen2 to new handshakes"
  else
    bad "a4: rejected invalid-config SIGHUP retains held gen2 H1/H2 connections and serves gen2 to new handshakes" "${badcfg_res}"
  fi

  # Fault injection B (live): insecure 0666 current file during SIGHUP retains held gen2 H1/H2 connections and new handshakes.
  local pre_badmode_bytes=0
  [ -f "$work/tardi-gen1.log" ] && pre_badmode_bytes="$(wc -c <"$work/tardi-gen1.log" | tr -d '[:space:]')"
  cat >"$work/a4.conf" <<CONF
pid $work/a4.pid;
location = /healthz {
    return 200 "acme-a4-reloaded";
}
CONF
  chmod 666 "$current_file"
  local badmode_res="" badmode_rc=0
  badmode_res="$(run_a4_live_rotation_python \
    "$main_port" "$h1" "$h2" "$manual_host" \
    "$work/pebble-issuing-root.pem" "$manual_cert" \
    "$a3_tardi_pid" "$gen1_chain" "$gen2_chain" \
    "$work/a4.conf" "$work/a4.pid" "$current_file" "$gen2_id" "$gen1_id" \
    "hold_rejected_reload" \
    "$work/tardi-gen1.log" "$pre_badmode_bytes" "InsecurePermissions" "5")" || badmode_rc=$?
  chmod 600 "$current_file"
  if [ "$badmode_rc" -eq 0 ] && printf '%s' "$badmode_res" | grep -q '^errors=0 rejected_seen=1 ' && kill -0 "$a3_tardi_pid" 2>/dev/null; then
    ok "a4: rejected insecure-mode (0666) current SIGHUP logs InsecurePermissions and retains held gen2 H1/H2 connections and new handshakes"
  else
    bad "a4: rejected insecure-mode (0666) current SIGHUP logs InsecurePermissions and retains held gen2 H1/H2 connections and new handshakes" "${badmode_res}"
  fi

  cat >"$work/a4.conf" <<CONF
pid $work/a4.pid;
location = /healthz {
    return 200 "acme-a4-ok";
}
CONF
  stop_tardi_a4

  # --- 6. Stop Pebble: all remaining recovery checks are strictly offline -
  if ! docker stop --time 5 "$pebble_name" >/dev/null 2>"$work/pebble-stop.err"; then
    bad "a4: offline recovery prerequisite" "could not stop Pebble container; $(log_summary pebble_stop "$work/pebble-stop.err")"
    return
  fi
  if [ "$(docker inspect -f '{{.State.Running}}' "$pebble_name" 2>/dev/null)" != false ]; then
    bad "a4: offline recovery prerequisite" "Pebble container is not confirmed stopped"
    return
  fi

  # 6a. Offline restart with redirect disabled serves gen2 on both SNIs & returns 404 on HTTP.
  start_tardi_a4 "offline-noredir" "$state_dir" "false" "$sni_manual"
  all_a4_logs+=("$work/tardi-offline-noredir.log" "$work/tardi-offline-noredir.out")
  if wait_served_a4 "$h1" "$work/pebble-issuing-root.pem" "acme-a4-ok" 15 \
    && wait_served_a4 "$h2" "$work/pebble-issuing-root.pem" "acme-a4-ok" 10; then
    verify_sni_chain_and_identity \
      "a4: offline restart with CA stopped recovers and serves committed gen2 for primary SNI" \
      "$main_port" "$h1" "$work/pebble-issuing-root.pem" "$fp_gen2" "$gen2_chain" "$work/chain-offline-gen2-h1" "$h1" "$h2"
    verify_sni_chain_and_identity \
      "a4: offline restart with CA stopped recovers and serves committed gen2 for secondary SNI" \
      "$main_port" "$h2" "$work/pebble-issuing-root.pem" "$fp_gen2" "$gen2_chain" "$work/chain-offline-gen2-h2" "$h1" "$h2"
    if chain_for_a4 "$manual_host" "chain-offline-manual" >/dev/null 2>&1; then
      check_cert_fingerprint_matches \
        "a4: offline restart continues serving the unrelated manual SNI certificate" \
        "$work/chain-offline-manual-0.pem" "$manual_fp"
    else
      bad "a4: offline restart continues serving the unrelated manual SNI certificate" "could not fetch manual cert offline"
    fi
    metrics_code="$(curl -s --cacert "$work/pebble-issuing-root.pem" --resolve "${h1}:${main_port}:127.0.0.1" \
      --max-time 5 -o "$work/metrics-offline.txt" -w '%{http_code}' "https://${h1}:${main_port}/status/metrics" 2>/dev/null || echo "")"
    check_http_status "a4: /status/metrics reachable at offline-restart stage" "$metrics_code" "200" "offline metrics"
    [ -f "$work/metrics-offline.txt" ] && all_a4_logs+=("$work/metrics-offline.txt")
  else
    bad "a4: offline restart with CA stopped recovers and serves committed gen2 for primary SNI" \
      "gateway did not serve managed hostnames offline"
  fi
  IFS=$'\t' read -r r_code r_loc <<<"$(probe_redirect "$h1" "/healthz")"
  check_http_status \
    "a4: with https_redirect=false, non-challenge HTTP requests for a published managed host return 404 (no redirect)" \
    "$r_code" "404" "redirect disabled"
  stop_tardi_a4

  # 6b. Insecure permissions on `current` fail startup closed with exact reason.
  local badperm_state="$work/state-badperm"
  cp -Rp "$state_dir" "$badperm_state"
  chmod 666 "$badperm_state/groups/$(basename "$group_dir")/current"
  with_timeout 10 env \
    TARDIGRADE_CONFIG_PATH="$work/a4.conf" \
    TARDIGRADE_LISTEN_HOST=127.0.0.1 TARDIGRADE_LISTEN_PORT="$main_port" \
    TARDIGRADE_WORKER_THREADS=1 \
    TARDIGRADE_ERROR_LOG_PATH="$work/tardi-badperm.log" \
    TARDIGRADE_TLS_AUTOMATIC_HTTPS=true \
    TARDIGRADE_TLS_ACME_AGREE_TOS=true \
    TARDIGRADE_TLS_ACME_STATE_DIR="$badperm_state" \
    TARDIGRADE_TLS_ACME_DOMAINS="${h1},${h2}" \
    TARDIGRADE_TLS_ACME_DIRECTORY_URL="https://127.0.0.1:${pebble_dir_port}/dir" \
    TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH="$minica" \
    TARDIGRADE_TLS_ACME_HTTP01_LISTEN="127.0.0.1:${http01_tardi_port}" \
    "$tardi" >"$work/tardi-badperm.out" 2>&1
  local badperm_rc=$?
  cat "$work/tardi-badperm.out" >"$work/tardi-badperm.combined"
  if [ -f "$work/tardi-badperm.log" ]; then
    cat "$work/tardi-badperm.log" >>"$work/tardi-badperm.combined"
    all_a4_logs+=("$work/tardi-badperm.log")
  fi
  all_a4_logs+=("$work/tardi-badperm.out")
  check_config_rejected \
    "a4: insecure permissions (0666) on committed current pointer fail startup closed with InsecurePermissions" \
    "$badperm_rc" "$work/tardi-badperm.combined" \
    "InsecurePermissions" 1 \
    "${a4_secrets[@]}"

  # 6c. Corrupt gen2's leaf.key with current=<gen2>\n<gen1>\n: offline restart
  # falls back to valid previous Pebble generation (gen1) on both SNIs and
  # quarantines gen2 to *.corrupt-*.
  printf 'corrupt-not-a-valid-key\n' >"$group_dir/generations/$gen2_id/leaf.key"
  chmod 600 "$group_dir/generations/$gen2_id/leaf.key"

  start_tardi_a4 "fallback" "$state_dir" "false" ""
  all_a4_logs+=("$work/tardi-fallback.log" "$work/tardi-fallback.out")
  if wait_served_a4 "$h1" "$work/pebble-issuing-root.pem" "acme-a4-ok" 15 \
    && wait_served_a4 "$h2" "$work/pebble-issuing-root.pem" "acme-a4-ok" 10; then
    verify_sni_chain_and_identity \
      "a4: offline restart with corrupt gen2 falls back to valid previous Pebble gen1 for primary SNI" \
      "$main_port" "$h1" "$work/pebble-issuing-root.pem" "$fp_gen1" "$gen1_chain" "$work/chain-fallback-gen1-h1" "$h1" "$h2"
    verify_sni_chain_and_identity \
      "a4: offline restart with corrupt gen2 falls back to valid previous Pebble gen1 for secondary SNI" \
      "$main_port" "$h2" "$work/pebble-issuing-root.pem" "$fp_gen1" "$gen1_chain" "$work/chain-fallback-gen1-h2" "$h1" "$h2"
    local corrupt_marked=""
    corrupt_marked="$(find "$group_dir/generations" -maxdepth 1 -name "${gen2_id}.corrupt-*" 2>/dev/null | head -n 1)"
    if [ -n "$corrupt_marked" ]; then
      ok "a4: corrupt current generation directory is quarantined (*.corrupt-*) rather than deleted"
    else
      bad "a4: corrupt current generation directory is quarantined (*.corrupt-*) rather than deleted" \
        "no ${gen2_id}.corrupt-* directory found"
    fi
    metrics_code="$(curl -s --cacert "$work/pebble-issuing-root.pem" --resolve "${h1}:${main_port}:127.0.0.1" \
      --max-time 5 -o "$work/metrics-fallback.txt" -w '%{http_code}' "https://${h1}:${main_port}/status/metrics" 2>/dev/null || echo "")"
    check_http_status "a4: /status/metrics reachable at post-fallback stage" "$metrics_code" "200" "fallback metrics"
    [ -f "$work/metrics-fallback.txt" ] && all_a4_logs+=("$work/metrics-fallback.txt")
  else
    bad "a4: offline restart with corrupt gen2 falls back to valid previous Pebble gen1 for primary SNI" \
      "gateway did not fall back and serve gen1 offline"
  fi
  stop_tardi_a4

  # 6d. Corrupt the final remaining generation (gen1): fails closed with explicit TLS rejection.
  printf 'corrupt-last-key\n' >"$group_dir/generations/$gen1_id/leaf.key"
  chmod 600 "$group_dir/generations/$gen1_id/leaf.key"
  start_tardi_a4 "all-corrupt" "$state_dir" "false" ""
  all_a4_logs+=("$work/tardi-all-corrupt.log" "$work/tardi-all-corrupt.out")
  local ac_wait=0
  while [ "$ac_wait" -lt 20 ]; do
    if python3 -c "import socket; socket.create_connection(('127.0.0.1', ${main_port}), timeout=0.2).close()" 2>/dev/null; then
      break
    fi
    kill -0 "$a3_tardi_pid" 2>/dev/null || break
    ac_wait=$((ac_wait + 1)); sleep 0.2
  done
  check_no_cert_presented \
    "a4: offline restart when all persisted generations are corrupt fails TLS closed (no self-signed fallback)" \
    "$main_port" "$h1" "$work/corrupt-all.out" "$work/corrupt-all.err"
  check_plaintext_rejected \
    "a4: offline restart when all persisted generations are corrupt still rejects plaintext HTTP" \
    "$main_port" "$h1"
  local gen1_corrupt_marked=""
  gen1_corrupt_marked="$(find "$group_dir/generations" -maxdepth 1 -name "${gen1_id}.corrupt-*" 2>/dev/null | head -n 1)"
  if [ -n "$gen1_corrupt_marked" ]; then
    ok "a4: last corrupt generation directory is also quarantined (*.corrupt-*)"
  else
    bad "a4: last corrupt generation directory is also quarantined (*.corrupt-*)" \
      "no ${gen1_id}.corrupt-* directory found"
  fi
  stop_tardi_a4

  # --- 7. Complete secret redaction across ALL lifetime outputs & metrics --
  check_logs_for_secrets \
    "a4: all gateway lifetime outputs and stage metrics leak no keys, tokens, key authorizations, or manual/overlap secrets" \
    "${a4_secrets[@]}" \
    -- "${all_a4_logs[@]}"
}

# ---------------------------------------------------------------- a5 mode --

a5_write_json() {
  local path="$1" json_body="$2"
  local tmp="${path}.tmp"
  printf '%s\n' "$json_body" >"$tmp"
  mv -f "$tmp" "$path"
}

a5_set_clock_offset() {
  local path="$1" offset_s="$2"
  local tmp="${path}.tmp"
  printf '%s\n' "$offset_s" >"$tmp"
  mv -f "$tmp" "$path"
}

a5_proxy_stat() {
  local stats_path="$1" field="$2"
  python3 - "$stats_path" "$field" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        d = json.load(f)
except Exception as exc:
    print(f"stats_read_error:{exc}", file=sys.stderr)
    sys.exit(1)
if not isinstance(d, dict):
    print("stats_not_object", file=sys.stderr)
    sys.exit(1)
field = sys.argv[2]
if field not in d:
    print(f"stats_missing_field:{field}", file=sys.stderr)
    sys.exit(1)
val = d[field]
if isinstance(val, bool) or not isinstance(val, int) or val < 0:
    print(f"stats_invalid_int:{field}={val!r}", file=sys.stderr)
    sys.exit(1)
print(val)
PY
}

a5_check_serialized_worker() {
  local label="$1" stats_path="$2"
  local max_conc="" max_conc_rc=0 total_orders="" total_orders_rc=0
  max_conc="$(a5_proxy_stat "$stats_path" max_concurrent_new_orders 2>/dev/null)" || max_conc_rc=$?
  total_orders="$(a5_proxy_stat "$stats_path" new_order_posts 2>/dev/null)" || total_orders_rc=$?
  if [ "$max_conc_rc" -ne 0 ] || [ "$total_orders_rc" -ne 0 ]; then
    bad "$label" "failed to read CA proxy stats (max_conc_rc=$max_conc_rc total_orders_rc=$total_orders_rc)"
    return 1
  fi
  if [ "$total_orders" -le 0 ]; then
    bad "$label" "no newOrder requests observed (new_order_posts=$total_orders)"
    return 1
  fi
  if [ "$max_conc" -ge 1 ] && [ "$max_conc" -le 1 ]; then
    ok "$label"
    return 0
  fi
  bad "$label" "observed overlapping newOrder requests (new_order_posts=$total_orders max_concurrent_new_orders=$max_conc)"
  return 1
}

a5_shutdown_status=""
a5_stop_pid_within_deadline() {
  local pid="$1" max_seconds="${2:-5}" allowed_rcs="${3:-0}"
  a5_shutdown_status=""
  local flag_file="" start_s="" end_s="" wd_pid="" timed_out=0 wait_rc=0
  flag_file="$(mktemp "${TMPDIR:-/tmp}/tardi-a5-shutdown.XXXXXX")"
  rm -f -- "$flag_file"
  start_s="$(python3 -c 'import time; print(f"{time.monotonic():.6f}")')"
  # Watchdog sends SIGKILL at the monotonic deadline so bash wait() cannot hang.
  python3 - "$pid" "$start_s" "$max_seconds" "$flag_file" </dev/null >/dev/null 2>&1 <<'PY' &
import os, signal, sys, time
pid = int(sys.argv[1])
start_s = float(sys.argv[2])
max_s = float(sys.argv[3])
flag_path = sys.argv[4]
deadline = start_s + max_s
while True:
    rem = deadline - time.monotonic()
    if rem <= 0:
        break
    time.sleep(min(0.05, rem))
try:
    os.kill(pid, 0)
except ProcessLookupError:
    sys.exit(0)
except PermissionError:
    pass
tmp_path = flag_path + ".tmp"
with open(tmp_path, "w", encoding="utf-8") as f:
    f.write("timeout\n")
os.replace(tmp_path, flag_path)
try:
    os.kill(pid, signal.SIGKILL)
except ProcessLookupError:
    pass
PY
  wd_pid=$!
  kill -TERM "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || wait_rc=$?
  end_s="$(python3 -c 'import time; print(f"{time.monotonic():.6f}")')"
  kill -TERM "$wd_pid" 2>/dev/null || true
  wait "$wd_pid" 2>/dev/null || true
  [ -s "$flag_file" ] && timed_out=1
  rm -f -- "$flag_file"
  local eval_out="" eval_rc=0
  eval_out="$(python3 - "$start_s" "$end_s" "$max_seconds" "$timed_out" "$wait_rc" "$allowed_rcs" <<'PY'
import sys
start_s, end_s, max_s = float(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3])
timed_out = sys.argv[4] == "1"
wait_rc = int(sys.argv[5])
allowed_raw = sys.argv[6]
allowed = set()
allowed_valid = True
for tok in allowed_raw.split(","):
    tok = tok.strip()
    if not tok:
        allowed_valid = False
        break
    try:
        v = int(tok, 10)
    except ValueError:
        allowed_valid = False
        break
    if v < 0 or v > 255:
        allowed_valid = False
        break
    allowed.add(v)
if not allowed:
    allowed_valid = False
elapsed = end_s - start_s
exited = not timed_out
status_ok = allowed_valid and (not timed_out) and (wait_rc in allowed)
within = status_ok and (elapsed < max_s)
print(
    f"exited={1 if exited else 0} timed_out={1 if timed_out else 0} "
    f"wait_rc={wait_rc} status_ok={1 if status_ok else 0} "
    f"elapsed={elapsed:.3f} within_deadline={1 if within else 0}"
)
sys.exit(0 if within else 1)
PY
)" || eval_rc=$?
  a5_shutdown_status="$eval_out"
  printf '%s\n' "$eval_out"
  return "$eval_rc"
}

a5_renewal_json_field() {
  local path="$1" field="$2"
  python3 - "$path" "$field" <<'PY'
import json, sys
try:
    with open(sys.argv[1]) as f:
        d = json.load(f)
    v = d.get(sys.argv[2], "")
    print("" if v is None else v)
except Exception:
    print("")
PY
}

ensure_tardi_a5_bin() {
  local work="$1" label="${2:-a5}"
  local bin="${TARDI_A5_BIN:-$tardi}"
  local need_build=0
  if [ "$label" = "a6" ] && [ -n "${TARDI_A6_BIN:-}" ]; then
    bin="$TARDI_A6_BIN"
    need_build=0
  elif [ -n "${TARDI_A5_BIN:-}" ]; then
    need_build=0
  elif [ -n "${TARDI_BIN:-}" ]; then
    need_build=0
  else
    need_build=1
  fi
  if [ "$need_build" -eq 1 ]; then
    local build_cmd=("zig" "build")
    if [ -x "$root/scripts/zig-build" ]; then
      build_cmd=("$root/scripts/zig-build")
    fi
    if ! (cd "$root" && with_timeout 180 "${build_cmd[@]}" -Dacme-renewal-test-hook) >"$work/build.log" 2>&1; then
      bad "$label: prerequisites" "bounded renewal-hook build failed or timed out; $(log_summary build_log "$work/build.log")"
      return 1
    fi
  fi
  if [ ! -x "$bin" ]; then
    bad "$label: prerequisites" "gateway binary not found/executable at $bin -- build with: ./scripts/zig-build -Dacme-renewal-test-hook"
    return 1
  fi
  local head_sha version_out
  head_sha="$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)"
  version_out="$("$bin" version 2>/dev/null)"
  case "$version_out" in
    *"acme-experimental=true"*)
      bad "$label: prerequisites" "gateway binary unexpectedly reports acme-experimental=true (version output length=${#version_out})"
      return 1
      ;;
    *"tls-profile=general, tls-backend=native, commit=${head_sha}"*"acme-renewal-test-hook=true"*) ;;
    *)
      bad "$label: prerequisites" "gateway binary does not prove it was built from commit=${head_sha} on the general native profile with -Dacme-renewal-test-hook (version output length=${#version_out})"
      return 1
      ;;
  esac
  ok "$label: the gateway binary under test is independently confirmed built from this commit on the general native profile with -Dacme-renewal-test-hook"
  record_tardi_metadata "$version_out"
  return 0
}

generate_a5_proxy_certs() {
  local out_dir="$1"
  mkdir -p "$out_dir"
  cat >"$out_dir/ext.cnf" <<'CNF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
CNF
  openssl ecparam -name prime256v1 -genkey -noout -out "$out_dir/ca.key" 2>/dev/null &&
  openssl req -x509 -new -key "$out_dir/ca.key" -sha256 -days 2 -subj "/CN=Tardigrade A5 Proxy CA" -out "$out_dir/ca.pem" 2>/dev/null &&
  openssl ecparam -name prime256v1 -genkey -noout -out "$out_dir/server.key" 2>/dev/null &&
  openssl req -new -key "$out_dir/server.key" -subj "/CN=127.0.0.1" -out "$out_dir/server.csr" 2>/dev/null &&
  openssl x509 -req -in "$out_dir/server.csr" -CA "$out_dir/ca.pem" -CAkey "$out_dir/ca.key" -CAcreateserial \
    -days 2 -sha256 -extfile "$out_dir/ext.cnf" -out "$out_dir/server.pem" 2>/dev/null
}

start_a5_ca_proxy() {
  local listen_port="$1" upstream_port="$2" upstream_ca="$3"
  local server_cert="$4" server_key="$5"
  local ctrl_path="$6" stats_path="$7" log_path="$8" out_path="$9" err_path="${10}"
  local token_log_path="${11:-}"
  python3 - "$listen_port" "$upstream_port" "$upstream_ca" \
    "$server_cert" "$server_key" "$ctrl_path" "$stats_path" "$log_path" "$token_log_path" \
    >"$out_path" 2>"$err_path" <<'PY' &
import base64, datetime, http.client, json, os, socket, ssl, sys, threading, urllib.parse

(
    listen_port,
    upstream_port,
    upstream_ca,
    server_cert,
    server_key,
    ctrl_path,
    stats_path,
    log_path,
    token_log_path,
) = sys.argv[1:10]
listen_port = int(listen_port)
upstream_port = int(upstream_port)

lock = threading.Lock()
stats = {
    "total_requests": 0,
    "new_order_posts": 0,
    "rate_limited_posts": 0,
    "outage_attempts": 0,
    "corrupt_cert_responses": 0,
    "rewritten_authz_expires": 0,
    "last_rewritten_expires_epoch": 0,
    "last_rewritten_expires_real_epoch": 0,
    "challenge_ack_total": 0,
    "challenge_acks": {},
    "active_new_orders": 0,
    "max_concurrent_new_orders": 0,
    "new_order_path": "",
}
challenge_url_map = {}
rewritten_authz_paths = set()
nonce_seq = {"n": 0}


def append_token_sample(run_tag, host, ch_type, token):
    if not token_log_path or not token or not ch_type or not host:
        return
    tag = str(run_tag or "default").replace("\t", "_").replace("\n", "_")
    h = str(host).replace("\t", "_").replace("\n", "_")
    t = str(ch_type).replace("\t", "_").replace("\n", "_")
    tok = str(token).replace("\t", "").replace("\n", "")
    line = f"{tag}\t{h}\t{t}\t{tok}\n".encode("utf-8")
    fd = os.open(token_log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, line)
    finally:
        os.close(fd)


def write_stats():
    tmp = stats_path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(stats, f)
    os.replace(tmp, stats_path)


def read_ctrl():
    try:
        with open(ctrl_path) as f:
            return json.load(f)
    except Exception:
        return {"mode": "passthrough", "retry_after": 900}


def log_line(msg):
    with open(log_path, "a") as f:
        f.write(msg + "\n")


def next_nonce():
    with lock:
        nonce_seq["n"] += 1
        raw = f"a5-rl-nonce-{nonce_seq['n']:08d}".encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def read_http_request(conn):
    conn.settimeout(10.0)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buf += chunk
        if len(buf) > 65536:
            return None
    head, rest = buf.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    parts = lines[0].decode("latin-1").split(" ")
    if len(parts) < 2:
        return None
    method, path = parts[0], parts[1]
    headers = []
    content_length = 0
    for line in lines[1:]:
        if b":" not in line:
            continue
        k, v = line.split(b":", 1)
        ks = k.decode("latin-1").strip()
        vs = v.decode("latin-1").strip()
        headers.append((ks, vs))
        if ks.lower() == "content-length":
            try:
                content_length = int(vs)
            except ValueError:
                return None
    body = rest
    while len(body) < content_length:
        chunk = conn.recv(4096)
        if not chunk:
            break
        body += chunk
    return method, path, headers, body[:content_length]


def send_http_response(conn, status, reason, headers, body):
    out = [f"HTTP/1.1 {status} {reason}\r\n".encode("latin-1")]
    for k, v in headers:
        kl = k.lower()
        if kl in ("transfer-encoding", "connection", "content-length"):
            continue
        out.append(f"{k}: {v}\r\n".encode("latin-1"))
    out.append(f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("latin-1"))
    out.append(body)
    conn.sendall(b"".join(out))


server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
server_ctx.set_alpn_protocols(["http/1.1"])
server_ctx.load_cert_chain(certfile=server_cert, keyfile=server_key)

upstream_ctx = ssl.create_default_context(cafile=upstream_ca)
upstream_ctx.minimum_version = ssl.TLSVersion.TLSv1_2

old_prefix = f"https://127.0.0.1:{upstream_port}".encode("ascii")
new_prefix = f"https://127.0.0.1:{listen_port}".encode("ascii")


def handle_client(raw_sock):
    ctrl = read_ctrl()
    if ctrl.get("mode") == "outage":
        with lock:
            stats["outage_attempts"] += 1
            write_stats()
            log_line("OUTAGE drop")
        try:
            raw_sock.close()
        except Exception:
            pass
        return
    tls_conn = None
    is_new_order = False
    try:
        tls_conn = server_ctx.wrap_socket(raw_sock, server_side=True)
        req = read_http_request(tls_conn)
        if req is None:
            return
        method, path, headers, body = req
        ctrl = read_ctrl()
        mode = ctrl.get("mode", "passthrough")
        if mode == "outage":
            with lock:
                stats["outage_attempts"] += 1
                write_stats()
                log_line(f"OUTAGE {method} {path}")
            return
        with lock:
            stats["total_requests"] += 1
            known_new_order = stats["new_order_path"]
            is_new_order = (method == "POST" and known_new_order and path == known_new_order)
            if is_new_order:
                stats["new_order_posts"] += 1
                stats["active_new_orders"] += 1
                if stats["active_new_orders"] > stats["max_concurrent_new_orders"]:
                    stats["max_concurrent_new_orders"] = stats["active_new_orders"]
            if method == "POST" and path in challenge_url_map:
                c_host, c_type, c_token = challenge_url_map[path]
                c_key = f"{c_host}:{c_type}"
                stats["challenge_ack_total"] += 1
                stats["challenge_acks"][c_key] = stats["challenge_acks"].get(c_key, 0) + 1
                append_token_sample(ctrl.get("run_tag", "default"), c_host, c_type, c_token)
            write_stats()

        if is_new_order and mode == "rate_limit":
            retry_after = int(ctrl.get("retry_after", 900))
            rl_body = json.dumps({
                "type": "urn:ietf:params:acme:error:rateLimited",
                "detail": "harness-injected 429",
            }).encode("utf-8")
            with lock:
                stats["rate_limited_posts"] += 1
                write_stats()
                log_line(f"{method} {path} 429 rate_limit retry_after={retry_after}")
            send_http_response(
                tls_conn,
                429,
                "Too Many Requests",
                [
                    ("Content-Type", "application/problem+json"),
                    ("Replay-Nonce", next_nonce()),
                    ("Retry-After", str(retry_after)),
                ],
                rl_body,
            )
            return

        fwd_headers = {}
        for k, v in headers:
            if k.lower() in ("connection", "content-length"):
                continue
            fwd_headers[k] = v
        up = http.client.HTTPSConnection("127.0.0.1", upstream_port, timeout=15, context=upstream_ctx)
        try:
            up.request(method, path, body=body if body else None, headers=fwd_headers)
            resp = up.getresponse()
            resp_body = resp.read()
            resp_headers = []
            for k, v in resp.getheaders():
                if k.lower() in ("location", "link"):
                    v = v.replace(old_prefix.decode("ascii"), new_prefix.decode("ascii"))
                resp_headers.append((k, v))
            if method == "GET" and resp.status == 200 and b'"newOrder"' in resp_body:
                try:
                    d = json.loads(resp_body.decode("utf-8"))
                    nu = d.get("newOrder", "")
                    if isinstance(nu, str) and nu:
                        parsed = urllib.parse.urlparse(nu)
                        if parsed.path:
                            with lock:
                                stats["new_order_path"] = parsed.path
                                write_stats()
                except Exception:
                    pass
            resp_body = resp_body.replace(old_prefix, new_prefix)
            ctype = ""
            for k, v in resp_headers:
                if k.lower() == "content-type":
                    ctype = v.lower()
                    break
            if mode == "corrupt_cert" and resp.status == 200 and (
                "application/pem-certificate-chain" in ctype or "application/pkix-cert" in ctype
            ):
                resp_body = (
                    b"-----BEGIN CERTIFICATE-----\n"
                    b"INVALID-CORRUPT-A6-TEST-CERT\n"
                    b"-----END CERTIFICATE-----\n"
                )
                with lock:
                    stats["corrupt_cert_responses"] += 1
                    write_stats()
                    log_line(f"{method} {path} 200 corrupt_cert_injected")
            elif resp.status == 200 and "application/json" in ctype and b'"challenges"' in resp_body:
                try:
                    authz_obj = json.loads(resp_body.decode("utf-8"))
                    ident = authz_obj.get("identifier") if isinstance(authz_obj, dict) else None
                    chals = authz_obj.get("challenges") if isinstance(authz_obj, dict) else None
                    host_val = ident.get("value", "") if isinstance(ident, dict) else ""
                    if isinstance(host_val, str) and host_val and isinstance(chals, list):
                        strip_map = ctrl.get("strip_challenges_by_host") or {}
                        strip_types = strip_map.get(host_val, [])
                        if isinstance(strip_types, str):
                            strip_types = [strip_types]
                        strip_set = set(strip_types)
                        filtered = []
                        authz_mutated = False
                        did_rewrite = False
                        exp_in_s = ctrl.get("rewrite_authz_expires_in_s", 0)
                        exp_host = str(ctrl.get("rewrite_authz_expires_host", "")).lower()
                        exp_offset_s = ctrl.get("rewrite_authz_expires_offset_s", 0)
                        with lock:
                            for ch in chals:
                                if not isinstance(ch, dict):
                                    filtered.append(ch)
                                    continue
                                ch_type = ch.get("type", "")
                                ch_url = ch.get("url", "")
                                ch_token = ch.get("token", "")
                                if isinstance(ch_url, str) and ch_url:
                                    ch_path = urllib.parse.urlparse(ch_url).path
                                    if ch_path and isinstance(ch_type, str):
                                        challenge_url_map[ch_path] = (
                                            host_val,
                                            ch_type,
                                            ch_token if isinstance(ch_token, str) else "",
                                        )
                                if ch_type in strip_set:
                                    continue
                                filtered.append(ch)
                            if (
                                isinstance(exp_in_s, int)
                                and not isinstance(exp_in_s, bool)
                                and exp_in_s > 0
                                and authz_obj.get("status") == "pending"
                                and path not in rewritten_authz_paths
                                and (not exp_host or host_val.lower() == exp_host)
                            ):
                                off_s = exp_offset_s if isinstance(exp_offset_s, int) and not isinstance(exp_offset_s, bool) else 0
                                real_target = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=exp_in_s)
                                target = real_target + datetime.timedelta(seconds=off_s)
                                authz_obj["expires"] = target.strftime("%Y-%m-%dT%H:%M:%SZ")
                                rewritten_authz_paths.add(path)
                                stats["rewritten_authz_expires"] += 1
                                stats["last_rewritten_expires_epoch"] = int(target.timestamp())
                                stats["last_rewritten_expires_real_epoch"] = int(real_target.timestamp())
                                write_stats()
                                authz_mutated = True
                                did_rewrite = True
                        if len(filtered) != len(chals):
                            authz_obj["challenges"] = filtered
                            authz_mutated = True
                        if authz_mutated:
                            resp_body = json.dumps(authz_obj).encode("utf-8")
                            with lock:
                                notes = []
                                if len(filtered) != len(chals):
                                    notes.append(f"stripped_challenges={','.join(sorted(strip_set))}")
                                if did_rewrite:
                                    notes.append(f"rewritten_expires_in_s={exp_in_s}")
                                log_line(f"{method} {path} 200 {' '.join(notes)}")
                except Exception:
                    pass
            with lock:
                log_line(f"{method} {path} {resp.status}")
            send_http_response(tls_conn, resp.status, resp.reason or "OK", resp_headers, resp_body)
        finally:
            up.close()
    except Exception as exc:
        with lock:
            log_line(f"ERR {type(exc).__name__}")
    finally:
        if is_new_order:
            with lock:
                stats["active_new_orders"] = max(0, stats["active_new_orders"] - 1)
                write_stats()
        try:
            if tls_conn is not None:
                tls_conn.close()
            else:
                raw_sock.close()
        except Exception:
            pass


write_stats()
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", listen_port))
srv.listen(32)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle_client, args=(c,), daemon=True).start()
PY
  a5_proxy_pid=$!
}

start_a5_http01_tap() {
  local listen_host="$1" listen_port="$2" backend_port="$3"
  local ctrl_path="$4" log_path="$5" hold_host="$6"
  local out_path="$7" err_path="$8"
  python3 - "$listen_host" "$listen_port" "$backend_port" \
    "$ctrl_path" "$log_path" "$hold_host" \
    >"$out_path" 2>"$err_path" <<'PY' &
import http.client, http.server, json, os, sys, threading, time

listen_host, listen_port, backend_port, ctrl_path, log_path, hold_host = sys.argv[1:7]
listen_port = int(listen_port)
backend_port = int(backend_port)

lock = threading.Lock()
cond = threading.Condition(lock)
round_states = {}


def atomic_write(path, content):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.replace(tmp, path)


def read_ctrl():
    try:
        with open(ctrl_path) as f:
            return json.load(f)
    except Exception:
        return {"mode": "pass", "round": 0}


def log_hit(host_only, path, status):
    with lock:
        with open(log_path, "a") as f:
            f.write(f"{host_only}\t{path}\t{status}\n")


def wait_round(ctrl, host_only, path):
    rnd = ctrl.get("round", 0)
    ready_p = ctrl.get("ready_path", "")
    release_p = ctrl.get("release_path", "")
    timeout_p = ctrl.get("timeout_path", "")
    timeout_s = float(ctrl.get("hold_timeout_s", 15.0))
    with cond:
        st = round_states.get(rnd)
        if st is None:
            st = {"phase": "holding", "deadline": time.monotonic() + timeout_s}
            round_states[rnd] = st
            if ready_p:
                atomic_write(ready_p, f"{host_only}\t{path}\n")
            cond.notify_all()
        if st["phase"] == "released":
            return True
        if st["phase"] == "timed_out":
            return False
        while st["phase"] == "holding":
            remaining = st["deadline"] - time.monotonic()
            if remaining <= 0:
                st["phase"] = "timed_out"
                if timeout_p:
                    atomic_write(timeout_p, "hold_timeout\n")
                cond.notify_all()
                return False
            if release_p and os.path.exists(release_p):
                st["phase"] = "released"
                cond.notify_all()
                return True
            cond.wait(timeout=min(0.02, remaining))
        return st["phase"] == "released"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host_hdr = self.headers.get("Host", "")
        host_only = host_hdr.split(":", 1)[0]
        ctrl = read_ctrl()
        mode = ctrl.get("mode", "pass")
        if self.path.startswith("/.well-known/acme-challenge/"):
            if mode == "hold" and host_only == hold_host:
                if not wait_round(ctrl, host_only, self.path):
                    log_hit(host_only, self.path, 504)
                    self.send_response(504)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
            elif mode == "reject":
                if not wait_round(ctrl, host_only, self.path):
                    log_hit(host_only, self.path, 504)
                    self.send_response(504)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                log_hit(host_only, self.path, 404)
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
        conn = http.client.HTTPConnection("127.0.0.1", backend_port, timeout=5)
        try:
            conn.request("GET", self.path, headers={"Host": host_hdr, "Connection": "close"})
            resp = conn.getresponse()
            body = resp.read()
            log_hit(host_only, self.path, resp.status)
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() in ("transfer-encoding", "connection", "content-length"):
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except Exception:
            log_hit(host_only, self.path, 502)
            self.send_response(502)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
        finally:
            conn.close()

    def log_message(self, format, *args):
        pass


class ThreadedHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


ThreadedHTTPServer((listen_host, listen_port), Handler).serve_forever()
PY
  a3_tap_pid=$!
}

run_a5_pinned_renewal_python() {
  local port="$1" host="$2" ca_pem="$3" tardi_pid="$4"
  local fp_old="$5" clock_file="$6" offset_due="$7"
  local ready_path="$8" release_path="$9" timeout_path="${10}"
  local log_path="${11}" stats_path="${12}" send_sighup="${13}"
  python3 - "$port" "$host" "$ca_pem" "$tardi_pid" "$fp_old" \
    "$clock_file" "$offset_due" "$ready_path" "$release_path" "$timeout_path" \
    "$log_path" "$stats_path" "$send_sighup" <<'PY'
import hashlib, json, os, signal, socket, ssl, struct, sys, time

(
    port,
    host,
    ca_pem,
    tardi_pid,
    fp_old,
    clock_file,
    offset_due,
    ready_path,
    release_path,
    timeout_path,
    log_path,
    stats_path,
    send_sighup,
) = sys.argv[1:14]
port = int(port)
tardi_pid = int(tardi_pid)
send_sighup = send_sighup == "1"


def make_ctx(alpn):
    ctx = ssl.create_default_context(cafile=ca_pem)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols([alpn])
    return ctx


def connect_tls(alpn):
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    ctx = make_ctx(alpn)
    sock = ctx.wrap_socket(raw, server_hostname=host)
    if sock.selected_alpn_protocol() != alpn:
        sock.close()
        raise RuntimeError(f"alpn_mismatch:{sock.selected_alpn_protocol()}")
    return sock


def normalize_fp(fp):
    if "=" in fp:
        fp = fp.split("=", 1)[1]
    return fp.replace(":", "").strip().lower()


def leaf_fp(sock):
    der = sock.getpeercert(binary_form=True)
    return hashlib.sha256(der).hexdigest()


def h1_healthz(sock, close=False):
    conn_hdr = "close" if close else "keep-alive"
    req = f"GET /healthz HTTP/1.1\r\nHost: {host}\r\nConnection: {conn_hdr}\r\n\r\n".encode("ascii")
    sock.sendall(req)
    sock.settimeout(5.0)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("h1_eof_headers")
        data += chunk
    head, rest = data.split(b"\r\n\r\n", 1)
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
    if " 200 " not in status_line:
        raise RuntimeError(f"h1_status:{status_line}")
    cl = 0
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            cl = int(line.split(b":", 1)[1].strip())
    body = rest
    while len(body) < cl:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("h1_eof_body")
        body += chunk
    if body[:cl] != b"acme-a5-ok":
        raise RuntimeError(f"h1_body_mismatch:{body[:cl]!r}")


def hpack_read_int(data, pos, prefix_bits):
    if pos >= len(data):
        raise ValueError("h2_hpack_eof")
    mask = (1 << prefix_bits) - 1
    val = data[pos] & mask
    pos += 1
    if val < mask:
        return val, pos
    m = 0
    while True:
        if pos >= len(data):
            raise ValueError("h2_hpack_eof")
        b = data[pos]
        pos += 1
        val += (b & 0x7F) << m
        if (b & 0x80) == 0:
            break
        m += 7
    return val, pos


def hpack_read_str(data, pos):
    if pos >= len(data):
        raise ValueError("h2_hpack_eof")
    is_huff = (data[pos] & 0x80) != 0
    length, pos = hpack_read_int(data, pos, 7)
    end = pos + length
    if end > len(data):
        raise ValueError("h2_hpack_eof")
    return is_huff, data[pos:end], end


def hpack_extract_status(block):
    static_status = {
        8: "200", 9: "204", 10: "206", 11: "304",
        12: "400", 13: "404", 14: "500",
    }
    pos = 0
    status = None
    while pos < len(block):
        b = block[pos]
        if b & 0x80:
            idx, pos = hpack_read_int(block, pos, 7)
            if idx in static_status:
                status = static_status[idx]
        elif (b & 0xC0) == 0x40:
            idx, pos = hpack_read_int(block, pos, 6)
            if idx == 0:
                _hn, name_b, pos = hpack_read_str(block, pos)
            else:
                name_b = b""
            hv, val_b, pos = hpack_read_str(block, pos)
            if idx in static_status or name_b == b":status":
                status = "huff" if hv else val_b.decode("ascii", "ignore")
        elif (b & 0xE0) == 0x20:
            _sz, pos = hpack_read_int(block, pos, 5)
        else:
            idx, pos = hpack_read_int(block, pos, 4)
            if idx == 0:
                _hn, name_b, pos = hpack_read_str(block, pos)
            else:
                name_b = b""
            hv, val_b, pos = hpack_read_str(block, pos)
            if idx in static_status or name_b == b":status":
                status = "huff" if hv else val_b.decode("ascii", "ignore")
    return status


def h2_encode_str(s):
    b = s.encode("ascii")
    if len(b) >= 127:
        raise ValueError("h2_str_too_long")
    return bytes([len(b)]) + b


def h2_send_frame(sock, typ, flags, stream_id, payload):
    length = len(payload)
    hdr = struct.pack("!I", (length << 8) | typ) + struct.pack("!BI", flags, stream_id & 0x7FFFFFFF)
    sock.sendall(hdr + payload)


def h2_read_frame(sock):
    sock.settimeout(5.0)
    buf = b""
    while len(buf) < 9:
        c = sock.recv(9 - len(buf))
        if not c:
            raise RuntimeError("h2_eof_hdr")
        buf += c
    length = (buf[0] << 16) | (buf[1] << 8) | buf[2]
    typ, flags = buf[3], buf[4]
    stream_id = struct.unpack("!I", buf[5:9])[0] & 0x7FFFFFFF
    payload = b""
    while len(payload) < length:
        c = sock.recv(length - len(payload))
        if not c:
            raise RuntimeError("h2_eof_payload")
        payload += c
    return typ, flags, stream_id, payload


class A5H2Client:
    def __init__(self, sock):
        self.sock = sock
        self.next_stream = 1
        sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        h2_send_frame(sock, 0x4, 0, 0, b"")
        saw_settings = False
        for _ in range(16):
            typ, flags, _sid, payload = h2_read_frame(sock)
            if typ == 0x4 and (flags & 0x1) == 0:
                h2_send_frame(sock, 0x4, 0x1, 0, b"")
                saw_settings = True
                break
            if typ == 0x6 and (flags & 0x1) == 0:
                h2_send_frame(sock, 0x6, 0x1, 0, payload)
            if typ == 0x7:
                raise RuntimeError("h2_goaway")
        if not saw_settings:
            raise RuntimeError("h2_no_settings")

    def request_get(self, path="/healthz", expected_body=b"acme-a5-ok", label="held"):
        sid = self.next_stream
        self.next_stream += 2
        hblock = bytes([0x82, 0x87])
        hblock += bytes([0x04]) + h2_encode_str(path)
        hblock += bytes([0x01]) + h2_encode_str(host)
        h2_send_frame(self.sock, 0x1, 0x05, sid, hblock)

        status = None
        body = bytearray()
        hbuf = bytearray()
        got_end_headers = False
        got_end_stream = False
        frames_seen = 0
        while not got_end_stream:
            frames_seen += 1
            if frames_seen > 64:
                raise RuntimeError(f"h2_{label}_frame_limit")
            typ, flags, stream_id, payload = h2_read_frame(self.sock)
            if typ == 0x4:
                if (flags & 0x1) == 0:
                    h2_send_frame(self.sock, 0x4, 0x1, 0, b"")
            elif typ == 0x6:
                if (flags & 0x1) == 0:
                    h2_send_frame(self.sock, 0x6, 0x1, 0, payload)
            elif typ == 0x8:
                pass
            elif typ == 0x7:
                raise RuntimeError(f"h2_{label}_goaway")
            elif typ == 0x3 and stream_id == sid:
                raise RuntimeError(f"h2_{label}_rst_stream")
            elif typ == 0x1 and stream_id == sid:
                frag = payload
                pad = 0
                if flags & 0x08:
                    pad = frag[0]
                    frag = frag[1:]
                if flags & 0x20:
                    frag = frag[5:]
                if pad:
                    frag = frag[:-pad]
                hbuf.extend(frag)
                if flags & 0x04:
                    got_end_headers = True
                    status = hpack_extract_status(bytes(hbuf))
                if flags & 0x01:
                    got_end_stream = True
            elif typ == 0x9 and stream_id == sid:
                hbuf.extend(payload)
                if flags & 0x04:
                    got_end_headers = True
                    status = hpack_extract_status(bytes(hbuf))
            elif typ == 0x0 and stream_id == sid:
                frag = payload
                if flags & 0x08:
                    pad = frag[0]
                    frag = frag[1:-pad] if pad else frag[1:]
                body.extend(frag)
                if flags & 0x01:
                    got_end_stream = True
        if not got_end_headers:
            raise RuntimeError(f"h2_{label}_missing_headers")
        if status != "200":
            code = status if (status and len(status) == 3 and status.isdigit()) else "non_numeric"
            raise RuntimeError(f"h2_{label}_bad_status:{code}")
        if bytes(body) != expected_body:
            raise RuntimeError(f"h2_{label}_body_mismatch:{bytes(body)!r}")


def write_clock(val):
    tmp = clock_file + ".tmp"
    with open(tmp, "w") as f:
        f.write(f"{val}\n")
    os.replace(tmp, clock_file)


def read_new_orders():
    with open(stats_path, "r", encoding="utf-8") as f:
        d = json.load(f)
    if not isinstance(d, dict) or "new_order_posts" not in d:
        raise RuntimeError("stats_missing_new_order_posts")
    val = d["new_order_posts"]
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise RuntimeError(f"stats_invalid_new_order_posts:{val!r}")
    return val


h1 = None
h2 = None
h2_fresh = None
fp_old_hex = normalize_fp(fp_old)
try:
    h1 = connect_tls("http/1.1")
    h2 = connect_tls("h2")
    if leaf_fp(h1) != fp_old_hex or leaf_fp(h2) != fp_old_hex:
        raise RuntimeError("pinned_initial_fp_mismatch")
    h1_healthz(h1, close=False)
    h2_client = A5H2Client(h2)
    h2_client.request_get("/healthz", label="held_pre")

    orders_before = read_new_orders()
    pre_log_bytes = os.path.getsize(log_path) if os.path.exists(log_path) else 0

    write_clock(offset_due)

    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        if os.path.exists(ready_path) and os.path.getsize(ready_path) > 0:
            break
        if os.path.exists(timeout_path):
            raise RuntimeError("tap_timeout_waiting_ready")
        time.sleep(0.05)
    else:
        raise RuntimeError("renewal_challenge_not_reached")

    write_clock("0")

    sighup_ok = 0
    if send_sighup:
        os.kill(tardi_pid, signal.SIGHUP)
        dl = time.monotonic() + 5.0
        while time.monotonic() < dl:
            with open(log_path, "rb") as f:
                f.seek(pre_log_bytes)
                chunk = f.read().decode("utf-8", errors="replace")
            if "configuration hot-reload applied" in chunk:
                sighup_ok = 1
                break
            time.sleep(0.05)
        if not sighup_ok:
            raise RuntimeError("sighup_not_applied_during_renewal")
        if read_new_orders() != orders_before + 1:
            raise RuntimeError(f"unexpected_order_count:{read_new_orders()}!={orders_before + 1}")
        probe_held = connect_tls("http/1.1")
        try:
            if leaf_fp(probe_held) != fp_old_hex:
                raise RuntimeError("cert_changed_before_tap_release")
        finally:
            probe_held.close()

    with open(release_path, "w") as f:
        f.write("go\n")

    fp_new = ""
    dl = time.monotonic() + 25.0
    while time.monotonic() < dl:
        p = connect_tls("http/1.1")
        try:
            cand = leaf_fp(p)
            if cand != fp_old_hex:
                fp_new = cand
                break
        finally:
            p.close()
        time.sleep(0.1)
    if not fp_new:
        raise RuntimeError("new_generation_never_served")

    h1_healthz(h1, close=True)
    if leaf_fp(h2) != fp_old_hex:
        raise RuntimeError("held_h2_fp_changed")
    h2_client.request_get("/healthz", label="held_post")

    h2_fresh = connect_tls("h2")
    if leaf_fp(h2_fresh) != fp_new:
        raise RuntimeError("fresh_h2_fp_mismatch")
    h2_fresh_client = A5H2Client(h2_fresh)
    h2_fresh_client.request_get("/healthz", label="fresh_post")

    print(f"ok=1 fp_new={fp_new} sighup_ok={sighup_ok} orders_delta={read_new_orders() - orders_before}")
except Exception as exc:
    print(f"ok=0 err={exc}")
    sys.exit(1)
finally:
    for s in (h1, h2, h2_fresh):
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
PY
}

check_a5_renewal_metrics() {
  local label="$1" metrics_file="$2" h1="$3" dir_url="$4"
  local want_min_failures="${5:-}" want_class="${6:-}" want_min_next="${7:-}" want_max_next="${8:-}"
  local res="" rc=0
  res="$(python3 - "$metrics_file" "$h1" "$dir_url" "$want_min_failures" "$want_class" "$want_min_next" "$want_max_next" <<'PY'
import re, sys
path, h1, dir_url, min_fail_s, want_class, min_next_s, max_next_s = sys.argv[1:8]
text = open(path, "r", encoding="utf-8", errors="replace").read()
required_metrics = [
    "tardigrade_acme_renewal_not_after_seconds",
    "tardigrade_acme_renewal_next_attempt_timestamp_seconds",
    "tardigrade_acme_renewal_consecutive_failures",
    "tardigrade_acme_renewal_last_failure",
    "tardigrade_acme_renewal_activation_pending",
]
for m in required_metrics:
    if m not in text:
        print(f"missing_metric:{m}")
        sys.exit(1)
if h1 in text:
    print("raw_hostname_leaked_in_metrics")
    sys.exit(1)
if dir_url in text:
    print("ca_url_leaked_in_metrics")
    sys.exit(1)
allowed_classes = {"transport", "protocol", "persistence", "resource"}
hex32 = re.compile(r"^[0-9a-f]{32}$")
groups = set()
failures_vals = []
next_vals = []
active_classes = set()
for line in text.splitlines():
    if not line.startswith("tardigrade_acme_renewal_"):
        continue
    m = re.match(r'^(tardigrade_acme_renewal_[a-z_]+)\{([^}]*)\}\s+(-?[0-9]+)$', line)
    if not m:
        print(f"unexpected_metric_line:{line}")
        sys.exit(1)
    name, labels_s, val_s = m.group(1), m.group(2), int(m.group(3))
    labels = dict(re.findall(r'([a-z_]+)="([^"]*)"', labels_s))
    gid = labels.get("group", "")
    if not hex32.match(gid):
        print(f"bad_group_label:{gid}")
        sys.exit(1)
    groups.add(gid)
    if "class" in labels and labels["class"] not in allowed_classes:
        print(f"bad_class_label:{labels['class']}")
        sys.exit(1)
    if name == "tardigrade_acme_renewal_consecutive_failures":
        failures_vals.append(val_s)
    elif name == "tardigrade_acme_renewal_next_attempt_timestamp_seconds":
        next_vals.append(val_s)
    elif name == "tardigrade_acme_renewal_last_failure" and val_s == 1:
        active_classes.add(labels.get("class", ""))
if not groups:
    print("no_group_samples")
    sys.exit(1)
if min_fail_s:
    want = int(min_fail_s)
    if not failures_vals or max(failures_vals) < want:
        print(f"failures_too_low:{failures_vals}<{want}")
        sys.exit(1)
if want_class and want_class not in active_classes:
    print(f"missing_active_class:{want_class}:got={sorted(active_classes)}")
    sys.exit(1)
if min_next_s:
    mn = int(min_next_s)
    if not next_vals or min(next_vals) < mn:
        print(f"next_too_low:{next_vals}<{mn}")
        sys.exit(1)
if max_next_s:
    mx = int(max_next_s)
    if not next_vals or max(next_vals) > mx:
        print(f"next_too_high:{next_vals}>{mx}")
        sys.exit(1)
print(f"ok groups={len(groups)} failures={failures_vals} classes={sorted(active_classes)}")
PY
)" || rc=$?
  if [ "$rc" -eq 0 ]; then
    ok "$label"
    return 0
  fi
  bad "$label" "${res:-metrics check failed}"
  return 1
}

run_a5() {
  local work
  work="$(mktemp -d "${TMPDIR:-/tmp}/tardi-acme-a5.XXXXXX")"
  chmod 700 "$work"
  a3_work="$work"
  local pebble_name="tardi-acme-a5-pebble-$$"
  a3_pebble_name="$pebble_name"
  local tardi_bin="${TARDI_A5_BIN:-$tardi}"
  local h1="tardigrade-acme-a5-one.test"
  local -a all_a5_logs=()
  local -a a5_secrets=()

  local h3_curl="" h3_failed=0
  h3_curl="$(find_h3_curl || true)"
  if [ -n "$h3_curl" ]; then
    h3_evidence_status="enabled_pending"
    h3_evidence_detail="HTTP/3-capable curl detected"
  elif [ "${ACME_REQUIRE_H3:-0}" = "1" ]; then
    h3_evidence_status="missing_required"
    h3_evidence_detail="ACME_REQUIRE_H3=1 but no HTTP/3-capable curl installed"
    bad "a5: HTTP/3 capability requirement" "$h3_evidence_detail"
    return
  else
    h3_evidence_status="unavailable_no_h3_curl"
    h3_evidence_detail="no HTTP/3-capable curl installed; lease ownership covered by unit tests"
  fi

  if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    bad "a5: prerequisites" "docker daemon is not reachable"
    return
  fi
  if ! command -v openssl >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
    bad "a5: prerequisites" "openssl, curl, and python3 are required"
    return
  fi
  if ! ensure_tardi_a5_bin "$work"; then
    return
  fi
  [ -f "$work/build.log" ] && all_a5_logs+=("$work/build.log")

  local http01_bind_host="127.0.0.1" kernel
  kernel="$(uname -s)"
  if [ "$kernel" = "Linux" ]; then
    http01_bind_host="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}' 2>"$work/docker-net.log")"
    if [ -z "$http01_bind_host" ]; then
      bad "a5: prerequisites" "could not determine Docker bridge gateway IP"
      return
    fi
  fi
  local -a pebble_add_host_args
  if [ "$kernel" = "Linux" ]; then
    pebble_add_host_args=(--add-host "${h1}:${http01_bind_host}")
  else
    pebble_add_host_args=(--add-host "${h1}:host-gateway")
  fi

  local extract_cid
  a3_extract_name="tardi-acme-a5-extract-$$"
  extract_cid="$(docker create --name "$a3_extract_name" "$pebble_image" 2>"$work/pebble-pull.log")"
  if [ -z "$extract_cid" ]; then
    bad "a5: pebble image" "docker create failed: $(cat "$work/pebble-pull.log")"
    return
  fi
  docker cp "$extract_cid:/test" "$work/pebble-root" >/dev/null 2>&1
  docker rm -f "$a3_extract_name" >/dev/null 2>&1
  a3_extract_name=""
  if [ ! -f "$work/pebble-root/config/pebble-config.json" ]; then
    bad "a5: pebble image" "could not extract pebble-config.json"
    return
  fi

  local http01_port http01_tardi_port pebble_dir_port pebble_mgmt_port proxy_port main_port quic_port
  http01_port="$(free_port)"
  http01_tardi_port="$(free_port)"
  pebble_dir_port="$(free_port)"
  pebble_mgmt_port="$(free_port)"
  proxy_port="$(free_port)"
  main_port="$(free_port)"
  quic_port="$(free_udp_port)"

  python3 - "$work/pebble-root/config/pebble-config.json" "$http01_port" <<'PY'
import json, sys
path, port = sys.argv[1], int(sys.argv[2])
with open(path) as f:
    cfg = json.load(f)
cfg["pebble"]["httpPort"] = port
# Pin Pebble to its 90-day default profile so renewal/expiry clock offsets are
# deterministic (Pebble otherwise picks between default and shortlived at random).
profiles = cfg["pebble"].get("profiles")
if isinstance(profiles, dict) and "default" in profiles:
    cfg["pebble"]["profiles"] = {"default": profiles["default"]}
with open(path, "w") as f:
    json.dump(cfg, f)
PY

  local proxy_certs="$work/proxy-certs"
  if ! generate_a5_proxy_certs "$proxy_certs"; then
    bad "a5: proxy certs" "failed to generate local TLS certs for CA fault-injection proxy"
    return
  fi

  local tap_ctrl="$work/tap-ctrl.json" tap_log="$work/http01-tap.log"
  : >"$tap_log"
  a5_write_json "$tap_ctrl" '{"mode":"pass","round":0}'
  start_a5_http01_tap \
    "$http01_bind_host" "$http01_port" "$http01_tardi_port" \
    "$tap_ctrl" "$tap_log" "$h1" "$work/tap.out" "$work/tap.err"
  local tap_wait_i=0 tap_up=0
  while [ "$tap_wait_i" -lt 40 ]; do
    if python3 -c "import socket; socket.create_connection(('${http01_bind_host}', ${http01_port}), timeout=0.2).close()" 2>/dev/null; then
      tap_up=1; break
    fi
    kill -0 "$a3_tap_pid" 2>/dev/null || break
    tap_wait_i=$((tap_wait_i + 1)); sleep 0.25
  done
  if [ "$tap_up" -ne 1 ]; then
    bad "a5: prerequisites" "HTTP-01 tap failed to start on ${http01_bind_host}:${http01_port}"
    return
  fi

  if ! docker run -d --name "$pebble_name" \
    -p "127.0.0.1:${pebble_dir_port}:14000" \
    -p "127.0.0.1:${pebble_mgmt_port}:15000" \
    "${pebble_add_host_args[@]}" \
    -v "$work/pebble-root:/test:ro" \
    -e PEBBLE_VA_NOSLEEP=1 \
    -e PEBBLE_AUTHZREUSE=0 \
    -e PEBBLE_WFE_NONCEREJECT=0 \
    "$pebble_image" -config /test/config/pebble-config.json \
    >"$work/pebble-run.log" 2>&1; then
    bad "a5: pebble startup" "docker run failed; $(log_summary pebble_run "$work/pebble-run.log")"
    return
  fi

  local minica="$work/pebble-root/certs/pebble.minica.pem"
  local i=0 pebble_ready=0
  while [ "$i" -lt 60 ]; do
    if curl -s --cacert "$minica" --max-time 2 "https://127.0.0.1:${pebble_dir_port}/dir" >"$work/pebble-dir.json" 2>/dev/null \
      && grep -q '"newOrder"' "$work/pebble-dir.json"; then
      pebble_ready=1; break
    fi
    docker inspect -f '{{.State.Running}}' "$pebble_name" 2>/dev/null | grep -q true || break
    i=$((i + 1)); sleep 0.25
  done
  if [ "$pebble_ready" -ne 1 ]; then
    bad "a5: independent CA ready" "Pebble never served ACME directory"
    return
  fi
  ok "a5: independent Pebble CA container is up and serving an ACME directory over TLS"

  curl -s --cacert "$minica" --max-time 2 "https://127.0.0.1:${pebble_mgmt_port}/roots/0" -o "$work/pebble-issuing-root.pem" 2>/dev/null
  if ! openssl x509 -in "$work/pebble-issuing-root.pem" -noout 2>/dev/null; then
    bad "a5: fetched Pebble issuing root" "GET /roots/0 did not return a valid certificate"
    return
  fi

  local proxy_ctrl="$work/proxy-ctrl.json" proxy_stats="$work/proxy-stats.json" proxy_log="$work/proxy.log"
  : >"$proxy_log"
  a5_write_json "$proxy_ctrl" '{"mode":"passthrough","retry_after":900}'
  start_a5_ca_proxy \
    "$proxy_port" "$pebble_dir_port" "$minica" \
    "$proxy_certs/server.pem" "$proxy_certs/server.key" \
    "$proxy_ctrl" "$proxy_stats" "$proxy_log" "$work/proxy.out" "$work/proxy.err"
  local proxy_up=0 pi=0
  while [ "$pi" -lt 40 ]; do
    if python3 -c "import socket; socket.create_connection(('127.0.0.1', ${proxy_port}), timeout=0.2).close()" 2>/dev/null; then
      proxy_up=1; break
    fi
    kill -0 "$a5_proxy_pid" 2>/dev/null || break
    pi=$((pi + 1)); sleep 0.25
  done
  if [ "$proxy_up" -ne 1 ]; then
    bad "a5: CA fault-injection proxy" "proxy failed to start on 127.0.0.1:${proxy_port}"
    return
  fi
  ok "a5: TLS CA fault-injection proxy is up in front of Pebble"

  local state_dir="$work/state"
  local clock_file="$work/clock-offset.txt"
  local dir_url="https://127.0.0.1:${proxy_port}/dir"
  local offset_due="5270400"      # 61 days (inside 30d renewal window of 90d cert)
  local offset_expired="7862400"  # 91 days (past 90d cert not_after)
  mkdir -p "$state_dir" && chmod 700 "$state_dir"
  a5_set_clock_offset "$clock_file" "0"

  cat >"$work/a5.conf" <<CONF
pid $work/a5.pid;
location = /healthz {
    return 200 "acme-a5-ok";
}
CONF

  start_tardi_a5() {
    local tag="$1"
    local use_state_dir="${2:-$state_dir}"
    local h3_enabled_env="false"
    [ -n "$h3_curl" ] && h3_enabled_env="true"
    TARDIGRADE_CONFIG_PATH="$work/a5.conf" \
    TARDIGRADE_LISTEN_HOST=127.0.0.1 TARDIGRADE_LISTEN_PORT="$main_port" \
    TARDIGRADE_QUIC_PORT="$quic_port" \
    TARDIGRADE_HTTP3_ENABLED="$h3_enabled_env" \
    TARDIGRADE_WORKER_THREADS=4 \
    TARDIGRADE_KEEP_ALIVE_TIMEOUT_MS=60000 \
    TARDIGRADE_HEADER_TIMEOUT_MS=60000 \
    TARDIGRADE_ERROR_LOG_PATH="$work/tardi-${tag}.log" \
    TARDIGRADE_TLS_AUTOMATIC_HTTPS=true \
    TARDIGRADE_TLS_ACME_AGREE_TOS=true \
    TARDIGRADE_TLS_ACME_STATE_DIR="$use_state_dir" \
    TARDIGRADE_TLS_ACME_DOMAINS="$h1" \
    TARDIGRADE_TLS_ACME_DIRECTORY_URL="$dir_url" \
    TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH="$proxy_certs/ca.pem" \
    TARDIGRADE_TLS_ACME_HTTP01_LISTEN="127.0.0.1:${http01_tardi_port}" \
    TARDIGRADE_TLS_ACME_RENEW_DAYS_BEFORE_EXPIRY=30 \
    TARDIGRADE_METRICS_PATH="/status/metrics" \
    TARDIGRADE_ACME_TEST_CLOCK_OFFSET_FILE="$clock_file" \
    TARDIGRADE_ACME_TEST_MAX_WAKE_SECONDS=1 \
    "$tardi_bin" >"$work/tardi-${tag}.out" 2>&1 &
    a3_tardi_pid=$!
    all_a5_logs+=("$work/tardi-${tag}.log" "$work/tardi-${tag}.out")
  }

  stop_tardi_a5() {
    if [ -n "${a3_tardi_pid:-}" ]; then
      kill -TERM "$a3_tardi_pid" 2>/dev/null || true
      wait "$a3_tardi_pid" 2>/dev/null || true
      a3_tardi_pid=""
    fi
  }

  wait_tardi_serving_cert() {
    local want_fp="$1" max_tries="${2:-120}"
    local want_fp_hex=""
    if [ -n "$want_fp" ]; then
      want_fp_hex="$(printf '%s' "$want_fp" | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')"
    fi
    local k=0 code=""
    while [ "$k" -lt "$max_tries" ]; do
      code="$(curl -s --cacert "$work/pebble-issuing-root.pem" --resolve "${h1}:${main_port}:127.0.0.1" \
        --max-time 2 -o /dev/null -w '%{http_code}' "https://${h1}:${main_port}/healthz" 2>/dev/null || echo "")"
      if [ "$code" = "200" ]; then
        if [ -z "$want_fp_hex" ]; then
          return 0
        fi
        local got_fp=""
        got_fp="$(openssl s_client -tls1_3 -alpn http/1.1 -connect "127.0.0.1:${main_port}" -servername "$h1" -CAfile "$work/pebble-issuing-root.pem" </dev/null 2>/dev/null \
          | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')"
        if [ "$got_fp" = "$want_fp_hex" ]; then
          return 0
        fi
      fi
      kill -0 "$a3_tardi_pid" 2>/dev/null || return 1
      k=$((k + 1)); sleep 0.25
    done
    return 1
  }

  # --- 0b. Negative control: deliberate broken initial issuance fixture ---
  # Run the real gateway with an isolated fresh state dir against the CA proxy
  # corrupting the initial certificate, and require the same live publication /
  # fingerprint assertion used for genA to exit nonzero.
  local broken_state="$work/state-broken"
  mkdir -p "$broken_state" && chmod 700 "$broken_state"
  local broken_cc_before=0 broken_cc_after=0 broken_cc_wait=0
  broken_cc_before="$(a5_proxy_stat "$proxy_stats" corrupt_cert_responses 2>/dev/null || echo 0)"
  a5_write_json "$proxy_ctrl" '{"mode":"corrupt_cert","retry_after":900}'
  start_tardi_a5 "broken-init" "$broken_state"
  while [ "$broken_cc_wait" -lt 120 ]; do
    broken_cc_after="$(a5_proxy_stat "$proxy_stats" corrupt_cert_responses 2>/dev/null || echo 0)"
    if [ "${broken_cc_after:-0}" -gt "${broken_cc_before:-0}" ]; then
      break
    fi
    kill -0 "$a3_tardi_pid" 2>/dev/null || break
    broken_cc_wait=$((broken_cc_wait + 1)); sleep 0.25
  done
  local broken_wait_rc=0 broken_verify_rc=0 broken_current=""
  wait_tardi_serving_cert "" 12 || broken_wait_rc=$?
  (
    pass=0; fail=0; result_rows=()
    verify_sni_chain_and_identity \
      "a5: negative-control probe" \
      "$main_port" "$h1" "$work/pebble-issuing-root.pem" "sha256 Fingerprint=00:00" "" "$work/chain-broken" "$h1" >/dev/null 2>&1
    [ "$fail" -eq 0 ]
  ) || broken_verify_rc=$?
  broken_current="$(find "$broken_state/groups" -maxdepth 2 -name current 2>/dev/null | head -n 1 || true)"
  if [ -f "$broken_state/account.key" ]; then
    a5_secrets+=("broken-init account key=$(private_key_secret_sample "$broken_state/account.key" || true)")
  fi
  stop_tardi_a5
  a5_write_json "$proxy_ctrl" '{"mode":"passthrough","retry_after":900}'
  if [ "${broken_cc_after:-0}" -gt "${broken_cc_before:-0}" ] && [ "$broken_wait_rc" -ne 0 ] && [ "$broken_verify_rc" -ne 0 ] && [ -z "$broken_current" ]; then
    ok "a5: deliberate broken initial issuance fixture causes positive live publication/fingerprint assertions to fail"
  else
    bad "a5: deliberate broken initial issuance fixture causes positive live publication/fingerprint assertions to fail" \
      "corrupt_before=${broken_cc_before:-err} corrupt_after=${broken_cc_after:-err} wait_rc=$broken_wait_rc verify_rc=$broken_verify_rc current_present=$([ -n "$broken_current" ] && echo 1 || echo 0)"
  fi

  # --- 1. Initial issuance (genA) at clock offset 0 ----------------------
  start_tardi_a5 "main"
  if ! wait_tardi_serving_cert "" 160; then
    bad "a5: initial issuance (genA)" "gateway did not begin serving TLS 1.3 with a Pebble-issued certificate"
    return
  fi

  local current_file="" group_dir="" genA_id="" genA_chain="" fp_A=""
  current_file="$(find "$state_dir/groups" -maxdepth 2 -name current 2>/dev/null | head -n 1)"
  if [ -z "$current_file" ] || [ ! -f "$current_file" ]; then
    bad "a5: initial issuance (genA)" "missing committed current file"
    return
  fi
  group_dir="$(dirname "$current_file")"
  genA_id="$(read_current_generation_id "$current_file" 2>/dev/null || echo "")"
  genA_chain="$group_dir/generations/$genA_id/chain.pem"
  fp_A="$(cert_fingerprint_sha256 "$genA_chain" 2>/dev/null || echo "")"
  if [ -z "$genA_id" ] || [ -z "$fp_A" ]; then
    bad "a5: initial issuance (genA)" "could not read genA id/fingerprint"
    return
  fi
  # Capture account and genA leaf key samples immediately, before later
  # rotations can prune genA (activate.verifyAndPersist retains only current + previous).
  a5_secrets+=("account key=$(private_key_secret_sample "$state_dir/account.key" || true)")
  a5_secrets+=("genA leaf key=$(private_key_secret_sample "$group_dir/generations/$genA_id/leaf.key" || true)")
  verify_sni_chain_and_identity \
    "a5: genA issued by independent Pebble CA serves valid TLS 1.3 chain and exact SAN" \
    "$main_port" "$h1" "$work/pebble-issuing-root.pem" "$fp_A" "$genA_chain" "$work/chain-a" "$h1"
  check_tls13_alpn_healthz "a5: genA serves TLS 1.3 HTTP/1.1" "$main_port" "$h1" "http/1.1" "$work/pebble-issuing-root.pem" "acme-a5-ok" "$work/alpn-a-h1"
  check_tls13_alpn_healthz "a5: genA serves TLS 1.3 HTTP/2" "$main_port" "$h1" "h2" "$work/pebble-issuing-root.pem" "acme-a5-ok" "$work/alpn-a-h2"
  if [ -n "$h3_curl" ]; then
    check_h3_identity_healthz "a5: genA serves HTTP/3" "$h3_curl" "$quic_port" "$h1" "$work/pebble-issuing-root.pem" "acme-a5-ok" "$fp_A" "$work/h3-a" || h3_failed=1
  fi

  local now_real=""
  now_real="$(date +%s)"

  local metrics_code=""
  metrics_code="$(curl -s --cacert "$work/pebble-issuing-root.pem" --resolve "${h1}:${main_port}:127.0.0.1" \
    --max-time 5 -o "$work/metrics-a.txt" -w '%{http_code}' "https://${h1}:${main_port}/status/metrics" 2>/dev/null || echo "")"
  check_http_status "a5: /status/metrics reachable after genA" "$metrics_code" "200" "genA metrics"
  [ -f "$work/metrics-a.txt" ] && all_a5_logs+=("$work/metrics-a.txt")
  check_a5_renewal_metrics "a5: genA renewal metrics expose only hex group digest and far-future next attempt" \
    "$work/metrics-a.txt" "$h1" "$dir_url" "" "" "$((now_real + 50 * 86400))" ""

  local orders_after_a="" orders_after_a_rc=0 orders_after_a_settle="" orders_after_a_settle_rc=0
  orders_after_a="$(a5_proxy_stat "$proxy_stats" new_order_posts 2>/dev/null)" || orders_after_a_rc=$?
  sleep 2
  orders_after_a_settle="$(a5_proxy_stat "$proxy_stats" new_order_posts 2>/dev/null)" || orders_after_a_settle_rc=$?
  if [ "$orders_after_a_rc" -eq 0 ] && [ "$orders_after_a_settle_rc" -eq 0 ] && [ "$orders_after_a_settle" = "$orders_after_a" ]; then
    ok "a5: scheduler settles after genA with zero extra CA orders"
  else
    bad "a5: scheduler settles after genA with zero extra CA orders" "before=${orders_after_a:-err}(rc=$orders_after_a_rc) after=${orders_after_a_settle:-err}(rc=$orders_after_a_settle_rc)"
  fi

  # --- 2. Automatic renewal A -> B with pinned H1/H2 + overlapping SIGHUP -
  a5_write_json "$tap_ctrl" "{\"mode\":\"hold\",\"round\":1,\"ready_path\":\"$work/tap-b-ready\",\"release_path\":\"$work/tap-b-release\",\"timeout_path\":\"$work/tap-b-timeout\",\"hold_timeout_s\":20}"
  local rot_b_res="" rot_b_rc=0
  rot_b_res="$(run_a5_pinned_renewal_python \
    "$main_port" "$h1" "$work/pebble-issuing-root.pem" "$a3_tardi_pid" \
    "$fp_A" "$clock_file" "$offset_due" \
    "$work/tap-b-ready" "$work/tap-b-release" "$work/tap-b-timeout" \
    "$work/tardi-main.log" "$proxy_stats" "1")" || rot_b_rc=$?
  a5_write_json "$tap_ctrl" '{"mode":"pass","round":0}'
  if [ "$rot_b_rc" -eq 0 ] && printf '%s' "$rot_b_res" | grep -q 'ok=1 '; then
    ok "a5: automatic renewal A->B completes with overlapping SIGHUP (no duplicate order) and keeps pinned H1/H2 connections alive"
  else
    bad "a5: automatic renewal A->B completes with overlapping SIGHUP (no duplicate order) and keeps pinned H1/H2 connections alive" "$rot_b_res"
    return
  fi
  local genB_id="" genB_chain="" fp_B=""
  genB_id="$(read_current_generation_id "$current_file" 2>/dev/null || echo "")"
  genB_chain="$group_dir/generations/$genB_id/chain.pem"
  fp_B="$(cert_fingerprint_sha256 "$genB_chain" 2>/dev/null || echo "")"
  # Capture genB leaf key sample immediately, before B->C prunes older generations.
  a5_secrets+=("genB leaf key=$(private_key_secret_sample "$group_dir/generations/$genB_id/leaf.key" || true)")
  check_cert_fingerprint_differs "a5: genB fingerprint differs from genA" "$fp_A" "$fp_B"
  verify_sni_chain_and_identity \
    "a5: genB serves valid TLS 1.3 chain, exact fingerprint, and exact SAN" \
    "$main_port" "$h1" "$work/pebble-issuing-root.pem" "$fp_B" "$genB_chain" "$work/chain-b" "$h1"
  if [ -n "$h3_curl" ]; then
    check_h3_identity_healthz "a5: genB serves HTTP/3" "$h3_curl" "$quic_port" "$h1" "$work/pebble-issuing-root.pem" "acme-a5-ok" "$fp_B" "$work/h3-b" || h3_failed=1
  fi

  # --- 3. Stop/start & SIGHUP between renewals with CA in outage mode ----
  stop_tardi_a5
  a5_write_json "$proxy_ctrl" '{"mode":"outage"}'
  local outage_before_restart="" outage_before_rc=0
  outage_before_restart="$(a5_proxy_stat "$proxy_stats" outage_attempts 2>/dev/null)" || outage_before_rc=$?
  start_tardi_a5 "restart-b"
  if wait_tardi_serving_cert "$fp_B" 80; then
    ok "a5: restart between renewals serves genB immediately from disk while CA is unreachable"
  else
    bad "a5: restart between renewals serves genB immediately from disk while CA is unreachable" "genB not served on restart with CA in outage"
  fi
  sleep 2
  local outage_after_restart="" outage_after_rc=0
  outage_after_restart="$(a5_proxy_stat "$proxy_stats" outage_attempts 2>/dev/null)" || outage_after_rc=$?
  if [ "$outage_before_rc" -eq 0 ] && [ "$outage_after_rc" -eq 0 ] && [ "$outage_after_restart" = "$outage_before_restart" ]; then
    ok "a5: restart with valid non-due genB makes zero CA network calls"
  else
    bad "a5: restart with valid non-due genB makes zero CA network calls" "before=${outage_before_restart:-err}(rc=$outage_before_rc) after=${outage_after_restart:-err}(rc=$outage_after_rc)"
  fi

  local pre_hup_b=0
  pre_hup_b="$(wc -c <"$work/tardi-restart-b.log" | tr -d '[:space:]')"
  kill -HUP "$a3_tardi_pid" 2>/dev/null || true
  local hup_wait=0 hup_seen=0
  while [ "$hup_wait" -lt 40 ]; do
    if tail -c "+$((pre_hup_b + 1))" "$work/tardi-restart-b.log" 2>/dev/null | grep -q "configuration hot-reload applied"; then
      hup_seen=1; break
    fi
    hup_wait=$((hup_wait + 1)); sleep 0.1
  done
  local outage_after_hup="" outage_hup_rc=0
  outage_after_hup="$(a5_proxy_stat "$proxy_stats" outage_attempts 2>/dev/null)" || outage_hup_rc=$?
  if [ "$hup_seen" -eq 1 ] && wait_tardi_serving_cert "$fp_B" 20 && [ "$outage_before_rc" -eq 0 ] && [ "$outage_hup_rc" -eq 0 ] && [ "$outage_after_hup" = "$outage_before_restart" ]; then
    ok "a5: SIGHUP between renewals retains genB with zero CA calls"
  else
    bad "a5: SIGHUP between renewals retains genB with zero CA calls" "hup_seen=$hup_seen before=${outage_before_restart:-err}(rc=$outage_before_rc) after=${outage_after_hup:-err}(rc=$outage_hup_rc)"
  fi

  # --- 4. Second automatic renewal B -> C with pinned H1/H2 --------------
  a5_write_json "$proxy_ctrl" '{"mode":"passthrough","retry_after":900}'
  a5_write_json "$tap_ctrl" "{\"mode\":\"hold\",\"round\":2,\"ready_path\":\"$work/tap-c-ready\",\"release_path\":\"$work/tap-c-release\",\"timeout_path\":\"$work/tap-c-timeout\",\"hold_timeout_s\":20}"
  local rot_c_res="" rot_c_rc=0
  rot_c_res="$(run_a5_pinned_renewal_python \
    "$main_port" "$h1" "$work/pebble-issuing-root.pem" "$a3_tardi_pid" \
    "$fp_B" "$clock_file" "$offset_due" \
    "$work/tap-c-ready" "$work/tap-c-release" "$work/tap-c-timeout" \
    "$work/tardi-restart-b.log" "$proxy_stats" "0")" || rot_c_rc=$?
  a5_write_json "$tap_ctrl" '{"mode":"pass","round":0}'
  if [ "$rot_c_rc" -eq 0 ] && printf '%s' "$rot_c_res" | grep -q 'ok=1 '; then
    ok "a5: second automatic renewal B->C completes and keeps pinned H1/H2 connections alive"
  else
    bad "a5: second automatic renewal B->C completes and keeps pinned H1/H2 connections alive" "$rot_c_res"
    return
  fi
  local genC_id="" genC_chain="" fp_C=""
  genC_id="$(read_current_generation_id "$current_file" 2>/dev/null || echo "")"
  genC_chain="$group_dir/generations/$genC_id/chain.pem"
  fp_C="$(cert_fingerprint_sha256 "$genC_chain" 2>/dev/null || echo "")"
  a5_secrets+=("genC leaf key=$(private_key_secret_sample "$group_dir/generations/$genC_id/leaf.key" || true)")
  if [ -n "$fp_C" ] && [ "$fp_C" != "$fp_B" ] && [ "$fp_C" != "$fp_A" ]; then
    ok "a5: A -> B -> C produced three distinct Pebble-issued certificate generations"
  else
    bad "a5: A -> B -> C produced three distinct Pebble-issued certificate generations" "fp_A=$fp_A fp_B=$fp_B fp_C=$fp_C"
  fi
  verify_sni_chain_and_identity \
    "a5: genC serves valid TLS 1.3 chain, exact fingerprint, and exact SAN" \
    "$main_port" "$h1" "$work/pebble-issuing-root.pem" "$fp_C" "$genC_chain" "$work/chain-c" "$h1"
  if [ -n "$h3_curl" ]; then
    check_h3_identity_healthz "a5: genC serves HTTP/3" "$h3_curl" "$quic_port" "$h1" "$work/pebble-issuing-root.pem" "acme-a5-ok" "$fp_C" "$work/h3-c" || h3_failed=1
    if [ "$h3_failed" -eq 0 ]; then
      h3_evidence_status="verified"
      h3_evidence_detail="live HTTP/3 probes verified genA, genB, and genC"
    else
      h3_evidence_status="failed"
      h3_evidence_detail="one or more live HTTP/3 probes failed"
    fi
  fi
  a5_check_serialized_worker "a5: single serialized worker enforced" "$proxy_stats" || true

  # --- 5. Fault: CA 429 + Retry-After + cross-restart floor --------------
  a5_write_json "$proxy_ctrl" '{"mode":"rate_limit","retry_after":900}'
  local rl_before="" rl_before_rc=0
  rl_before="$(a5_proxy_stat "$proxy_stats" rate_limited_posts 2>/dev/null)" || rl_before_rc=$?
  local now_due=""
  now_due="$(( $(date +%s) + offset_due ))"
  a5_set_clock_offset "$clock_file" "$offset_due"
  local rl_wait=0 rl_seen=0 rl_now="" rl_now_rc=0
  while [ "$rl_before_rc" -eq 0 ] && [ "$rl_wait" -lt 80 ]; do
    rl_now_rc=0
    rl_now="$(a5_proxy_stat "$proxy_stats" rate_limited_posts 2>/dev/null)" || rl_now_rc=$?
    if [ "$rl_now_rc" -ne 0 ]; then
      break
    fi
    if [ "$rl_now" -gt "$rl_before" ]; then
      rl_seen=1; break
    fi
    rl_wait=$((rl_wait + 1)); sleep 0.25
  done
  sleep 0.5
  local renewal_json="$group_dir/renewal.json"
  if [ "$rl_before_rc" -eq 0 ] && [ "$rl_now_rc" -eq 0 ] && [ "$rl_seen" -eq 1 ] && wait_tardi_serving_cert "$fp_C" 20; then
    ok "a5: CA 429/Retry-After preserves serving genC"
  else
    bad "a5: CA 429/Retry-After preserves serving genC" "rl_seen=$rl_seen before_rc=$rl_before_rc now_rc=$rl_now_rc"
  fi
  metrics_code="$(curl -s --cacert "$work/pebble-issuing-root.pem" --resolve "${h1}:${main_port}:127.0.0.1" \
    --max-time 5 -o "$work/metrics-429.txt" -w '%{http_code}' "https://${h1}:${main_port}/status/metrics" 2>/dev/null || echo "")"
  [ -f "$work/metrics-429.txt" ] && all_a5_logs+=("$work/metrics-429.txt")
  check_a5_renewal_metrics "a5: 429/Retry-After metrics record protocol failure and honor Retry-After bound" \
    "$work/metrics-429.txt" "$h1" "$dir_url" "1" "protocol" "$((now_due + 850))" ""

  local rl_after_settle="" rl_settle_rc=0 rl_after_wait="" rl_wait_rc=0
  rl_after_settle="$(a5_proxy_stat "$proxy_stats" rate_limited_posts 2>/dev/null)" || rl_settle_rc=$?
  sleep 2
  rl_after_wait="$(a5_proxy_stat "$proxy_stats" rate_limited_posts 2>/dev/null)" || rl_wait_rc=$?
  if [ "$rl_settle_rc" -eq 0 ] && [ "$rl_wait_rc" -eq 0 ] && [ "$rl_after_wait" = "$rl_after_settle" ]; then
    ok "a5: 429/Retry-After stops immediate retries (no hot loop)"
  else
    bad "a5: 429/Retry-After stops immediate retries (no hot loop)" "settle=${rl_after_settle:-err}(rc=$rl_settle_rc) after=${rl_after_wait:-err}(rc=$rl_wait_rc)"
  fi

  stop_tardi_a5
  start_tardi_a5 "restart-429"
  if wait_tardi_serving_cert "$fp_C" 80; then
    sleep 2
    local rl_after_restart="" rl_restart_rc=0
    rl_after_restart="$(a5_proxy_stat "$proxy_stats" rate_limited_posts 2>/dev/null)" || rl_restart_rc=$?
    if [ "$rl_settle_rc" -eq 0 ] && [ "$rl_restart_rc" -eq 0 ] && [ "$rl_after_restart" = "$rl_after_settle" ]; then
      ok "a5: durable 429/Retry-After floor survives restart with genC preserved and zero CA retries"
    else
      bad "a5: durable 429/Retry-After floor survives restart with genC preserved and zero CA retries" "settle=${rl_after_settle:-err}(rc=$rl_settle_rc) after=${rl_after_restart:-err}(rc=$rl_restart_rc)"
    fi
  else
    bad "a5: durable 429/Retry-After floor survives restart with genC preserved and zero CA retries" "genC not served after restart"
  fi
  stop_tardi_a5

  # --- 6. Fault: real Pebble authorization failure (tap 404) -------------
  rm -f "$renewal_json"
  a5_write_json "$proxy_ctrl" '{"mode":"passthrough","retry_after":900}'
  a5_write_json "$tap_ctrl" "{\"mode\":\"reject\",\"round\":3,\"ready_path\":\"$work/tap-rej-ready\",\"release_path\":\"$work/tap-rej-release\",\"timeout_path\":\"$work/tap-rej-timeout\",\"hold_timeout_s\":20}"
  rm -f "$work/tap-rej-ready" "$work/tap-rej-release" "$work/tap-rej-timeout"
  now_due="$(( $(date +%s) + offset_due ))"
  a5_set_clock_offset "$clock_file" "$offset_due"
  start_tardi_a5 "authz-fail"
  local rj_wait=0 rj_ready=0
  while [ "$rj_wait" -lt 80 ]; do
    [ -s "$work/tap-rej-ready" ] && { rj_ready=1; break; }
    rj_wait=$((rj_wait + 1)); sleep 0.25
  done
  local rj_host="" rj_path=""
  if [ "$rj_ready" -eq 1 ]; then
    IFS=$'\t' read -r rj_host rj_path <"$work/tap-rej-ready"
    printf 'go\n' >"$work/tap-rej-release"
  fi
  local rj_fail_wait=0 rj_failures=0
  while [ "$rj_fail_wait" -lt 80 ]; do
    if [ -r "$renewal_json" ]; then
      rj_failures="$(a5_renewal_json_field "$renewal_json" failures)"
      [ "${rj_failures:-0}" -ge 1 ] && break
    fi
    rj_fail_wait=$((rj_fail_wait + 1)); sleep 0.25
  done
  local rj_cleanup_code=""
  [ -n "$rj_path" ] && rj_cleanup_code="$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' -H "Host: ${rj_host}" "http://127.0.0.1:${http01_tardi_port}${rj_path}" 2>/dev/null || echo "")"
  a5_write_json "$tap_ctrl" '{"mode":"pass","round":0}'
  if [ "$rj_ready" -eq 1 ] && [ "${rj_failures:-0}" -ge 1 ] && [ "$rj_cleanup_code" = "404" ] && wait_tardi_serving_cert "$fp_C" 20; then
    ok "a5: Pebble authorization failure cleans up challenge token, records bounded failure, and preserves genC"
  else
    bad "a5: Pebble authorization failure cleans up challenge token, records bounded failure, and preserves genC" "rj_ready=$rj_ready failures=${rj_failures:-0} cleanup=$rj_cleanup_code"
  fi
  stop_tardi_a5

  # --- 7. Fault: corrupt renewal.json conservative cooldown --------------
  printf 'not json\n' >"$renewal_json"
  chmod 600 "$renewal_json"
  local orders_before_corrupt="" orders_corrupt_before_rc=0
  orders_before_corrupt="$(a5_proxy_stat "$proxy_stats" new_order_posts 2>/dev/null)" || orders_corrupt_before_rc=$?
  now_due="$(( $(date +%s) + offset_due ))"
  a5_set_clock_offset "$clock_file" "$offset_due"
  start_tardi_a5 "corrupt-retry"
  if ! wait_tardi_serving_cert "$fp_C" 80; then
    bad "a5: corrupt renewal.json preserves genC and applies conservative cooldown" "genC not served"
  else
    sleep 2
    metrics_code="$(curl -s --cacert "$work/pebble-issuing-root.pem" --resolve "${h1}:${main_port}:127.0.0.1" \
      --max-time 5 -o "$work/metrics-corrupt.txt" -w '%{http_code}' "https://${h1}:${main_port}/status/metrics" 2>/dev/null || echo "")"
    [ -f "$work/metrics-corrupt.txt" ] && all_a5_logs+=("$work/metrics-corrupt.txt")
    local orders_after_corrupt="" orders_corrupt_after_rc=0
    orders_after_corrupt="$(a5_proxy_stat "$proxy_stats" new_order_posts 2>/dev/null)" || orders_corrupt_after_rc=$?
    if [ "$orders_corrupt_before_rc" -eq 0 ] && [ "$orders_corrupt_after_rc" -eq 0 ] && [ "$orders_after_corrupt" = "$orders_before_corrupt" ]; then
      check_a5_renewal_metrics "a5: corrupt renewal.json applies 5-minute conservative cooldown with zero CA retries and genC preserved" \
        "$work/metrics-corrupt.txt" "$h1" "$dir_url" "1" "" "$((now_due + 250))" "$((now_due + 360))"
    else
      bad "a5: corrupt renewal.json applies 5-minute conservative cooldown with zero CA retries and genC preserved" "before=${orders_before_corrupt:-err}(rc=$orders_corrupt_before_rc) after=${orders_after_corrupt:-err}(rc=$orders_corrupt_after_rc)"
    fi
  fi
  stop_tardi_a5

  # --- 8. Fault: failed persistence (generations/ read-only) -------------
  rm -f "$renewal_json"
  if [ "$(id -u)" -ne 0 ]; then
    chmod 500 "$group_dir/generations"
    a5_set_clock_offset "$clock_file" "$offset_due"
    start_tardi_a5 "persist-fail"
    local pf_wait=0 pf_failures=0 pf_class=""
    while [ "$pf_wait" -lt 100 ]; do
      if [ -r "$renewal_json" ]; then
        pf_failures="$(a5_renewal_json_field "$renewal_json" failures)"
        pf_class="$(a5_renewal_json_field "$renewal_json" last_failure_class)"
        [ "${pf_failures:-0}" -ge 1 ] && break
      fi
      pf_wait=$((pf_wait + 1)); sleep 0.25
    done
    local pf_cur_id=""
    pf_cur_id="$(read_current_generation_id "$current_file" 2>/dev/null || echo "")"
    chmod 700 "$group_dir/generations"
    if [ "${pf_failures:-0}" -ge 1 ] && [ "$pf_class" = "persistence" ] && [ "$pf_cur_id" = "$genC_id" ] && wait_tardi_serving_cert "$fp_C" 20; then
      ok "a5: failed persistence preserves genC, records persistence failure class, and leaves current intact"
    else
      bad "a5: failed persistence preserves genC, records persistence failure class, and leaves current intact" "failures=${pf_failures:-0} class=$pf_class current=$pf_cur_id want=$genC_id"
    fi
    stop_tardi_a5
  else
    echo "note: running as root; skipping chmod 500 generations/ persistence-failure check" >&2
  fi

  # --- 9. Cancel during active challenge (deterministic shutdown) --------
  rm -f "$renewal_json"
  rm -f "$work/tap-cancel-ready" "$work/tap-cancel-release" "$work/tap-cancel-timeout"
  a5_write_json "$tap_ctrl" "{\"mode\":\"hold\",\"round\":4,\"ready_path\":\"$work/tap-cancel-ready\",\"release_path\":\"$work/tap-cancel-release\",\"timeout_path\":\"$work/tap-cancel-timeout\",\"hold_timeout_s\":20}"
  a5_set_clock_offset "$clock_file" "$offset_due"
  start_tardi_a5 "cancel-active"
  local cw=0 c_ready=0
  while [ "$cw" -lt 80 ]; do
    [ -s "$work/tap-cancel-ready" ] && { c_ready=1; break; }
    cw=$((cw + 1)); sleep 0.25
  done
  local c_host="" c_path="" c_live_code=""
  if [ "$c_ready" -eq 1 ]; then
    IFS=$'\t' read -r c_host c_path <"$work/tap-cancel-ready"
    c_live_code="$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' -H "Host: ${c_host}" "http://127.0.0.1:${http01_tardi_port}${c_path}" 2>/dev/null || echo "")"
  fi
  local cancel_pid="$a3_tardi_pid" shutdown_status="" shutdown_rc=0
  a5_stop_pid_within_deadline "$cancel_pid" 5 "0" >/dev/null || shutdown_rc=$?
  shutdown_status="$a5_shutdown_status"
  a3_tardi_pid=""
  printf 'go\n' >"$work/tap-cancel-release"
  a5_write_json "$tap_ctrl" '{"mode":"pass","round":0}'
  local post_cancel_id=""
  post_cancel_id="$(read_current_generation_id "$current_file" 2>/dev/null || echo "")"
  if [ "$c_ready" -eq 1 ] && [ "$c_live_code" = "200" ] && [ "$shutdown_rc" -eq 0 ] && [ "$post_cancel_id" = "$genC_id" ] && [ ! -e "$group_dir/current.tmp" ]; then
    ok "a5: SIGTERM during active HTTP-01 challenge shuts down cleanly (elapsed <5s) with genC intact"
  else
    bad "a5: SIGTERM during active HTTP-01 challenge shuts down cleanly (elapsed <5s) with genC intact" "ready=$c_ready live=$c_live_code shutdown_rc=$shutdown_rc $shutdown_status current=$post_cancel_id"
  fi

  # --- 10. Deliberately expired cert + unreachable CA (fail-closed) ------
  rm -f "$renewal_json"
  a5_write_json "$proxy_ctrl" '{"mode":"outage"}'
  local out_before_exp="" out_before_exp_rc=0
  out_before_exp="$(a5_proxy_stat "$proxy_stats" outage_attempts 2>/dev/null)" || out_before_exp_rc=$?
  a5_set_clock_offset "$clock_file" "$offset_expired"
  start_tardi_a5 "expired-outage"
  if [ -n "$c_path" ] && [ -n "$c_host" ]; then
    local c_restart_code="" cw_post=0
    while [ "$cw_post" -lt 40 ]; do
      c_restart_code="$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' -H "Host: ${c_host}" "http://127.0.0.1:${http01_tardi_port}${c_path}" 2>/dev/null || echo "")"
      [ -n "$c_restart_code" ] && [ "$c_restart_code" != "000" ] && break
      cw_post=$((cw_post + 1)); sleep 0.1
    done
    if [ "$c_restart_code" = "404" ]; then
      ok "a5: cancelled HTTP-01 challenge token is absent after restart"
    else
      bad "a5: cancelled HTTP-01 challenge token is absent after restart" "got HTTP status=${c_restart_code:-none}"
    fi
  else
    bad "a5: cancelled HTTP-01 challenge token is absent after restart" "missing cancelled challenge host/path"
  fi
  local ew=0 exp_failures=0 exp_class=""
  while [ "$ew" -lt 80 ]; do
    if [ -r "$renewal_json" ]; then
      exp_failures="$(a5_renewal_json_field "$renewal_json" failures)"
      exp_class="$(a5_renewal_json_field "$renewal_json" last_failure_class)"
      [ "${exp_failures:-0}" -ge 1 ] && break
    fi
    ew=$((ew + 1)); sleep 0.25
  done
  check_no_cert_presented "a5: expired cert with unreachable CA fails closed (no expired cert served)" "$main_port" "$h1" "$work/expired-tls.out" "$work/expired-tls.err"
  check_plaintext_rejected "a5: expired cert with unreachable CA still rejects plaintext" "$main_port" "$h1"
  local out_after_exp="" out_after_exp_rc=0 out_after_exp_wait="" out_wait_exp_rc=0
  out_after_exp="$(a5_proxy_stat "$proxy_stats" outage_attempts 2>/dev/null)" || out_after_exp_rc=$?
  sleep 2
  out_after_exp_wait="$(a5_proxy_stat "$proxy_stats" outage_attempts 2>/dev/null)" || out_wait_exp_rc=$?
  if [ "${exp_failures:-0}" -ge 1 ] && [ "$exp_class" = "transport" ] && [ "$out_before_exp_rc" -eq 0 ] && [ "$out_after_exp_rc" -eq 0 ] && [ "$out_wait_exp_rc" -eq 0 ] && [ "$out_after_exp" -gt "$out_before_exp" ] && [ "$out_after_exp_wait" = "$out_after_exp" ]; then
    ok "a5: expired cert with unreachable CA records transport failure and does not hot-retry"
  else
    bad "a5: expired cert with unreachable CA records transport failure and does not hot-retry" "failures=${exp_failures:-0} class=$exp_class before=${out_before_exp:-err}(rc=$out_before_exp_rc) after=${out_after_exp:-err}(rc=$out_after_exp_rc) now=${out_after_exp_wait:-err}(rc=$out_wait_exp_rc)"
  fi
  stop_tardi_a5

  # --- 11. Secret redaction across ALL a5 logs & metrics -----------------
  # Account and genA/genB/genC leaf key samples were already captured
  # immediately after each issuance/rotation (before pruning); require
  # mandatory non-empty token + key-authorization capture from tap_log too.
  local a5_tap_pairs=""
  if a5_tap_pairs="$(extract_tap_tokens_and_auths "a5" "$tap_log" "$state_dir/account.key" "$h1" 2>/dev/null)" && [ -n "$a5_tap_pairs" ]; then
    while IFS= read -r a5_pair; do
      [ -n "$a5_pair" ] && a5_secrets+=("$a5_pair")
    done <<<"$a5_tap_pairs"
  else
    a5_secrets+=("a5 tap tokens/key_auth=")
  fi
  check_logs_for_secrets \
    "a5: all gateway lifetime outputs and metrics leak no keys, tokens, or key authorizations" \
    "${a5_secrets[@]}" \
    -- "${all_a5_logs[@]}"
}
# Raw TCP forwarder in front of the real shipping TLS listener so Pebble inside
# Docker can negotiate TLS 1.3 + SNI + exclusive acme-tls/1 directly against
# `tardi run` on Linux Docker bridges without mutating any TLS bytes.
# Reads only enough of the initial TLS ClientHello record to inspect SNI for
# bounded hold/drop barriers, then forwards the exact unmodified bytes.
start_a6_tcp_bridge() {
  local listen_host="$1" listen_port="$2" backend_port_file="$3" ctrl_file="$4" stats_file="$5" log_out="$6" log_err="$7"
  python3 - "$listen_host" "$listen_port" "$backend_port_file" "$ctrl_file" "$stats_file" >"$log_out" 2>"$log_err" <<'PY' &
import json, os, socket, struct, sys, threading, time

listen_host, listen_port, backend_port_file, ctrl_file, stats_file = (
    sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
)

lock = threading.Lock()
cond = threading.Condition(lock)
round_states = {}
stats = {
    "total_connections": 0,
    "held_connections": 0,
    "dropped_connections": 0,
    "active_connections": 0,
    "max_concurrent_connections": 0,
    "last_sni": "",
}


def atomic_write(path, content):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.replace(tmp, path)


def write_stats():
    atomic_write(stats_file, json.dumps(stats))


def read_ctrl():
    try:
        with open(ctrl_file) as f:
            return json.load(f)
    except Exception:
        return {"mode": "pass", "round": 0}


def parse_client_hello_sni(data):
    try:
        if len(data) < 5 or data[0] != 0x16:
            return ""
        rec_len = struct.unpack("!H", data[3:5])[0]
        hs = data[5 : 5 + rec_len]
        if len(hs) < 42 or hs[0] != 0x01:
            return ""
        pos = 4 + 2 + 32  # type+len + legacy_version + random
        sid_len = hs[pos]
        pos += 1 + sid_len
        if pos + 2 > len(hs):
            return ""
        cs_len = struct.unpack("!H", hs[pos : pos + 2])[0]
        pos += 2 + cs_len
        if pos + 1 > len(hs):
            return ""
        cm_len = hs[pos]
        pos += 1 + cm_len
        if pos + 2 > len(hs):
            return ""
        ext_total = struct.unpack("!H", hs[pos : pos + 2])[0]
        pos += 2
        end = min(len(hs), pos + ext_total)
        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", hs[pos : pos + 4])
            pos += 4
            ext_data = hs[pos : pos + ext_len]
            pos += ext_len
            if ext_type == 0x0000 and len(ext_data) >= 5:
                list_len = struct.unpack("!H", ext_data[0:2])[0]
                ep = 2
                eend = min(len(ext_data), 2 + list_len)
                while ep + 3 <= eend:
                    name_type = ext_data[ep]
                    name_len = struct.unpack("!H", ext_data[ep + 1 : ep + 3])[0]
                    ep += 3
                    if name_type == 0 and ep + name_len <= eend:
                        return ext_data[ep : ep + name_len].decode("ascii", errors="ignore").lower()
                    ep += name_len
    except Exception:
        pass
    return ""


def read_initial_record(client):
    client.settimeout(3.0)
    buf = b""
    try:
        while len(buf) < 5:
            chunk = client.recv(5 - len(buf))
            if not chunk:
                return buf
            buf += chunk
        if buf[0] == 0x16:
            rec_len = struct.unpack("!H", buf[3:5])[0]
            if 0 < rec_len <= 16384:
                want = 5 + rec_len
                while len(buf) < want:
                    chunk = client.recv(min(4096, want - len(buf)))
                    if not chunk:
                        break
                    buf += chunk
    except OSError:
        pass
    finally:
        client.settimeout(None)
    return buf


def wait_hold_barrier(ctrl, sni):
    rnd = ctrl.get("round", 0)
    ready_p = ctrl.get("ready_path", "")
    release_p = ctrl.get("release_path", "")
    timeout_p = ctrl.get("timeout_path", "")
    timeout_s = float(ctrl.get("hold_timeout_s", 20.0))
    with cond:
        st = round_states.get(rnd)
        if st is None:
            st = {"phase": "holding", "deadline": time.monotonic() + timeout_s}
            round_states[rnd] = st
            stats["held_connections"] += 1
            write_stats()
            if ready_p:
                atomic_write(ready_p, json.dumps({"host": sni, "round": rnd}))
            cond.notify_all()
        if st["phase"] == "released":
            return True
        if st["phase"] == "timed_out":
            return False
        while st["phase"] == "holding":
            remaining = st["deadline"] - time.monotonic()
            if remaining <= 0:
                st["phase"] = "timed_out"
                if timeout_p:
                    atomic_write(timeout_p, "hold_timeout\n")
                cond.notify_all()
                return False
            if release_p and os.path.exists(release_p):
                st["phase"] = "released"
                cond.notify_all()
                return True
            cond.wait(timeout=min(0.02, remaining))
        return st["phase"] == "released"


def pipe(src, dst):
    try:
        while True:
            data = src.recv(16384)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client):
    backend = None
    with lock:
        stats["total_connections"] += 1
        stats["active_connections"] += 1
        if stats["active_connections"] > stats["max_concurrent_connections"]:
            stats["max_concurrent_connections"] = stats["active_connections"]
        write_stats()
    try:
        initial = read_initial_record(client)
        sni = parse_client_hello_sni(initial)
        if sni:
            with lock:
                stats["last_sni"] = sni
                write_stats()
        ctrl = read_ctrl()
        mode = ctrl.get("mode", "pass")
        hold_host = str(ctrl.get("hold_host", "")).lower()
        if mode == "drop" and (not hold_host or sni == hold_host):
            with lock:
                stats["dropped_connections"] += 1
                write_stats()
            return
        if mode == "hold" and (not hold_host or sni == hold_host):
            if not wait_hold_barrier(ctrl, sni):
                with lock:
                    stats["dropped_connections"] += 1
                    write_stats()
                return
        with open(backend_port_file, "r") as f:
            bport = int(f.read().strip())
        backend = socket.create_connection(("127.0.0.1", bport), timeout=5)
        if initial:
            backend.sendall(initial)
        t1 = threading.Thread(target=pipe, args=(client, backend), daemon=True)
        t2 = threading.Thread(target=pipe, args=(backend, client), daemon=True)
        t1.start(); t2.start()
        t1.join(timeout=20); t2.join(timeout=20)
    except OSError:
        pass
    finally:
        with lock:
            stats["active_connections"] = max(0, stats["active_connections"] - 1)
            write_stats()
        for s in (client, backend):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


write_stats()
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((listen_host, listen_port))
srv.listen(64)
srv.settimeout(0.5)
while True:
    try:
        conn, _ = srv.accept()
    except socket.timeout:
        continue
    except OSError:
        break
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PY
  a6_tls_bridge_pid=$!
}

a6_group_id() {
  python3 - "$1" <<'PY'
import hashlib, sys
names = sorted(n.strip() for n in sys.argv[1].split(",") if n.strip())
print(hashlib.sha256(",".join(names).encode("utf-8")).hexdigest()[:32])
PY
}

a6_wait_for_cert() {
  local state_dir="$1" gid="$2" timeout_s="${3:-45}"
  local cur_file="$state_dir/groups/$gid/current"
  local deadline=$((SECONDS + timeout_s))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if [ -s "$cur_file" ]; then
      return 0
    fi
    sleep 0.25
  done
  return 1
}

a6_wait_for_gen_change() {
  local state_dir="$1" gid="$2" old_gen="$3" timeout_s="${4:-60}"
  local cur_file="$state_dir/groups/$gid/current"
  local deadline=$((SECONDS + timeout_s))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if [ -s "$cur_file" ]; then
      local cur_gen=""
      cur_gen="$(read_current_generation_id "$cur_file" 2>/dev/null || echo "")"
      if [ -n "$cur_gen" ] && [ "$cur_gen" != "$old_gen" ]; then
        return 0
      fi
    fi
    sleep 0.2
  done
  return 1
}

a6_wait_for_file() {
  local path="$1" timeout_s="${2:-45}"
  local deadline=$((SECONDS + timeout_s))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if [ -s "$path" ]; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

a6_proxy_challenge_ack_count() {
  local stats_path="$1" key="$2"
  python3 - "$stats_path" "$key" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    acks = d.get("challenge_acks", {})
    v = acks.get(sys.argv[2], 0)
    print(v if isinstance(v, int) and not isinstance(v, bool) else 0)
except Exception:
    print(0)
PY
}

# Parse a DER-encoded X.509 certificate's extensions and verify RFC 8737:
#   - exact single DNS SAN == expected_host
#   - id-pe-acmeIdentifier (1.3.6.1.5.5.7.1.31) present, CRITICAL, DER OCTET STRING len 32
# Prints the 64-char lowercase hex SHA-256 acmeIdentifier digest on stdout.
a6_verify_challenge_cert_der() {
  local der_path="$1" expected_host="$2"
  python3 - "$der_path" "$expected_host" <<'PY'
import sys

der_path, want_host = sys.argv[1], sys.argv[2].lower()
data = open(der_path, "rb").read()

def read_tlv(buf, pos):
    if pos >= len(buf):
        raise ValueError("eof")
    tag = buf[pos]
    pos += 1
    if pos >= len(buf):
        raise ValueError("len_eof")
    lb = buf[pos]
    pos += 1
    if lb & 0x80:
        nbytes = lb & 0x7F
        if nbytes == 0 or pos + nbytes > len(buf):
            raise ValueError("bad_len")
        length = int.from_bytes(buf[pos : pos + nbytes], "big")
        pos += nbytes
    else:
        length = lb
    end = pos + length
    if end > len(buf):
        raise ValueError("trunc")
    return tag, pos, end, buf[pos:end]

def decode_oid(raw):
    if not raw:
        raise ValueError("empty_oid")
    out = [raw[0] // 40, raw[0] % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            out.append(val)
            val = 0
    return ".".join(str(x) for x in out)

# Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
tag, p, end, _ = read_tlv(data, 0)
assert tag == 0x30, "not_seq"
tag, tp, tend, _ = read_tlv(data, p)
assert tag == 0x30, "tbs_not_seq"

pos = tp
extensions_raw = None
while pos < tend:
    t, vp, vend, v = read_tlv(data, pos)
    if t == 0xA3:  # [3] EXPLICIT Extensions
        et, _, _, ev = read_tlv(v, 0)
        assert et == 0x30, "exts_not_seq"
        extensions_raw = ev
    pos = vend
assert extensions_raw is not None, "no_extensions"

san_dns = []
acme_id_found = False
acme_id_critical = False
acme_id_hex = ""
epos = 0
while epos < len(extensions_raw):
    et, vp, vend, ev = read_tlv(extensions_raw, epos)
    epos = vend
    assert et == 0x30, "ext_not_seq"
    p2 = 0
    ot, _, p2, oid_raw = read_tlv(ev, p2)
    assert ot == 0x06, "oid_tag"
    oid = decode_oid(oid_raw)
    critical = False
    nt, _, p2_next, nv = read_tlv(ev, p2)
    if nt == 0x01:  # BOOLEAN critical
        critical = (len(nv) == 1 and nv[0] != 0)
        p2 = p2_next
        nt, _, p2_next, nv = read_tlv(ev, p2)
    assert nt == 0x04, "extnValue_not_octet_string"
    if oid == "2.5.29.17":  # subjectAltName
        gt, _, _, gv = read_tlv(nv, 0)
        assert gt == 0x30, "san_not_seq"
        sp = 0
        while sp < len(gv):
            gnt, _, sp, gnv = read_tlv(gv, sp)
            if gnt == 0x82:  # dNSName
                san_dns.append(gnv.decode("ascii").lower())
            else:
                raise AssertionError(f"unexpected_san_type_{gnt:#x}")
    elif oid == "1.3.6.1.5.5.7.1.31":  # id-pe-acmeIdentifier
        assert not acme_id_found, "duplicate_acme_id"
        acme_id_found = True
        acme_id_critical = critical
        at, _, _, av = read_tlv(nv, 0)
        assert at == 0x04 and len(av) == 32, f"bad_acme_id_octet_len_{len(av)}"
        acme_id_hex = av.hex()

assert san_dns == [want_host], f"san_mismatch:{san_dns}"
assert acme_id_found, "missing_acme_id"
assert acme_id_critical, "acme_id_not_critical"
print(acme_id_hex)
PY
}

# Fetch the live RFC 8737 challenge cert over exclusive acme-tls/1, validate
# ALPN, single DNS SAN, and critical 32-byte acmeIdentifier extension.
# Writes PEM to cert_pem_out, prints "<fp_hex>\t<acme_id_hex>" on stdout.
a6_probe_active_challenge_cert() {
  local port="$1" host="$2" out_prefix="$3"
  local s_rc=0
  with_timeout 6 openssl s_client -tls1_3 -connect "127.0.0.1:${port}" \
    -servername "$host" -alpn acme-tls/1 \
    </dev/null >"${out_prefix}.raw" 2>"${out_prefix}.err" || s_rc=$?
  # Note: self-signed challenge cert returns nonzero verify status unless we
  # check ALPN + cert extraction explicitly; reject timeout/exec/signal.
  if [ "$s_rc" -eq 124 ] || [ "$s_rc" -eq 126 ] || [ "$s_rc" -eq 127 ] || [ "$s_rc" -ge 128 ]; then
    return 1
  fi
  grep -q "^ALPN protocol: acme-tls/1$" "${out_prefix}.raw" 2>/dev/null || return 1
  openssl x509 -in "${out_prefix}.raw" -out "${out_prefix}.pem" 2>/dev/null || return 1
  openssl x509 -in "${out_prefix}.pem" -outform DER -out "${out_prefix}.der" 2>/dev/null || return 1
  local acme_id_hex="" fp_hex=""
  acme_id_hex="$(a6_verify_challenge_cert_der "${out_prefix}.der" "$host" 2>/dev/null)" || return 1
  fp_hex="$(openssl x509 -in "${out_prefix}.pem" -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')"
  [ -n "$fp_hex" ] && [ -n "$acme_id_hex" ] || return 1
  printf '%s\t%s\n' "$fp_hex" "$acme_id_hex"
}

a6_fd_thread_counts() {
  local pid="$1"
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  local fds="" threads=""
  if [ -d "/proc/$pid/fd" ]; then
    fds="$(find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d '[:space:]')" || return 1
    threads="$(awk '/^Threads:/{print $2}' "/proc/$pid/status" 2>/dev/null)" || return 1
  else
    local lsof_out="" ps_out=""
    lsof_out="$(lsof -n -P -p "$pid" 2>/dev/null)" || return 1
    ps_out="$(ps -M -p "$pid" 2>/dev/null)" || return 1
    fds="$(printf '%s\n' "$lsof_out" | tail -n +2 | wc -l | tr -d '[:space:]')" || return 1
    threads="$(printf '%s\n' "$ps_out" | tail -n +2 | wc -l | tr -d '[:space:]')" || return 1
  fi
  [[ "$fds" =~ ^[1-9][0-9]*$ ]] || return 1
  [[ "$threads" =~ ^[1-9][0-9]*$ ]] || return 1
  printf '%s\t%s\n' "$fds" "$threads"
}

# Wait until the live gateway serves /healthz=200 over CA-verified TLS 1.3 for
# `host` and (when `want_fp` is non-empty) presents a hostname-verified leaf
# matching the exact SHA-256 fingerprint. Both probes carry explicit timeouts.
a6_wait_tardi_serving_sni() {
  local port="$1" host="$2" ca_pem="$3" want_fp="$4" max_tries="${5:-100}" poll_s="${6:-0.25}"
  local want_hex=""
  if [ -n "$want_fp" ]; then
    want_hex="$(printf '%s' "$want_fp" | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')"
    [[ "$want_hex" =~ ^[0-9a-f]{64}$ ]] || return 1
  fi
  local probe_timeout_s=5 k=0 code=""
  while [ "$k" -lt "$max_tries" ]; do
    code="$(curl -s --cacert "$ca_pem" --resolve "${host}:${port}:127.0.0.1" \
      --max-time 2 -o /dev/null -w '%{http_code}' "https://${host}:${port}/healthz" 2>/dev/null || echo "")"
    if [ "$code" = "200" ]; then
      if [ -z "$want_hex" ]; then
        return 0
      fi
      local s_rc=0 probe_out="" got_hex=""
      probe_out="$(with_timeout "$probe_timeout_s" openssl s_client -tls1_3 -alpn http/1.1 \
        -connect "127.0.0.1:${port}" -servername "$host" -CAfile "$ca_pem" \
        -verify_hostname "$host" -verify_return_error \
        </dev/null 2>/dev/null)" || s_rc=$?
      if [ "$s_rc" -eq 0 ] && [ -n "$probe_out" ]; then
        got_hex="$(printf '%s\n' "$probe_out" | openssl x509 -noout -fingerprint -sha256 2>/dev/null \
          | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]' || true)"
        if [ "$got_hex" = "$want_hex" ]; then
          return 0
        fi
      fi
    fi
    kill -0 "${a3_tardi_pid:-}" 2>/dev/null || return 1
    k=$((k + 1))
    [ "$k" -lt "$max_tries" ] && sleep "$poll_s"
  done
  return 1
}

# A6 (#940 / parent #836): multi-SNI managed identities + real independent-CA
# TLS-ALPN-01 (`acme-tls/1`) validation against the shipping `tardi run` binary.
run_a6() {
  local cmd
  for cmd in docker openssl curl python3; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      set_mode_h3_evidence "a6" "failed" "prerequisite missing: $cmd"
      bad "a6: prerequisites" "$cmd not found"
      return
    fi
  done

  local work
  work="$(mktemp -d "${TMPDIR:-/tmp}/tardi-acme-a6.XXXXXX")"
  a3_work="$work"
  if ! ensure_tardi_a5_bin "$work" "a6"; then
    set_mode_h3_evidence "a6" "failed" "gateway binary verification failed"
    return
  fi
  local tardi_bin="${TARDI_A6_BIN:-${TARDI_A5_BIN:-$tardi}}"

  local h3_curl="" h3_enabled_env="false" h3_failed=0
  if h3_curl="$(find_h3_curl 2>/dev/null)"; then
    h3_enabled_env="true"
    set_mode_h3_evidence "a6" "enabled_pending" "HTTP/3-capable curl detected"
  elif [ "${ACME_REQUIRE_H3:-0}" = "1" ]; then
    set_mode_h3_evidence "a6" "missing_required" "ACME_REQUIRE_H3=1 but no HTTP/3-capable curl installed"
    bad "a6: HTTP/3 capability requirement" "ACME_REQUIRE_H3=1 but no HTTP/3-capable curl installed"
  else
    set_mode_h3_evidence "a6" "unavailable_no_h3_curl" "no HTTP/3-capable curl installed; lease ownership covered by unit tests"
  fi

  local h1="alpha.a6.test" h2="beta.a6.test" h_http="gamma.a6.test" h_unknown="unknown.a6.test"
  local gid1 gid2 gid_http
  gid1="$(a6_group_id "$h1")"
  gid2="$(a6_group_id "$h2")"
  gid_http="$(a6_group_id "$h_http")"
  if [ "$gid1" = "$gid2" ]; then
    bad "a6: distinct group ids" "alpha and beta hashed to the same group id"
    return
  fi
  ok "a6: managed groups compute distinct SHA-256 group ids"

  local pebble_name="tardi-acme-pebble-a6-$$"
  a3_pebble_name="$pebble_name"

  local bridge_host="127.0.0.1"
  local -a pebble_add_host_args=(
    "--add-host" "${h1}:host-gateway"
    "--add-host" "${h2}:host-gateway"
    "--add-host" "${h_http}:host-gateway"
  )
  if [ "$(uname -s)" = "Linux" ]; then
    local docker_gw=""
    docker_gw="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null || echo "")"
    if [ -z "$docker_gw" ]; then
      bad "a6: prerequisites" "could not determine Docker bridge gateway IP on Linux"
      return
    fi
    bridge_host="$docker_gw"
    pebble_add_host_args=(
      "--add-host" "${h1}:${docker_gw}"
      "--add-host" "${h2}:${docker_gw}"
      "--add-host" "${h_http}:${docker_gw}"
    )
  fi

  local extract_cid
  a3_extract_name="tardi-acme-extract-a6-$$"
  extract_cid="$(docker create --name "$a3_extract_name" "$pebble_image" 2>"$work/pebble-pull.log")"
  if [ -z "$extract_cid" ]; then
    bad "a6: pebble image" "docker create failed: $(cat "$work/pebble-pull.log")"
    return
  fi
  docker cp "$extract_cid:/test" "$work/pebble-root" >/dev/null 2>&1
  docker rm -f "$a3_extract_name" >/dev/null 2>&1
  a3_extract_name=""
  if [ ! -f "$work/pebble-root/config/pebble-config.json" ]; then
    bad "a6: pebble image" "could not extract test/config/pebble-config.json from $pebble_image"
    return
  fi

  local tls_tap_port http01_port http01_tardi_port pebble_dir_port pebble_mgmt_port proxy_port main_port quic_port
  tls_tap_port="$(free_port)"
  http01_port="$(free_port)"
  http01_tardi_port="$(free_port)"
  pebble_dir_port="$(free_port)"
  pebble_mgmt_port="$(free_port)"
  proxy_port="$(free_port)"
  main_port="$(free_port)"
  quic_port="$(free_udp_port)"

  python3 - "$work/pebble-root/config/pebble-config.json" "$http01_port" "$tls_tap_port" <<'PY'
import json, sys
path, http_port, tls_port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
with open(path) as f:
    cfg = json.load(f)
cfg["pebble"]["httpPort"] = http_port
cfg["pebble"]["tlsPort"] = tls_port
# Pin to Pebble's 90-day default profile so renewal clock offsets are deterministic (matches a5).
profiles = cfg["pebble"].get("profiles")
if isinstance(profiles, dict) and "default" in profiles:
    cfg["pebble"]["profiles"] = {"default": profiles["default"]}
with open(path, "w") as f:
    json.dump(cfg, f)
PY

  local minica="$work/pebble-root/certs/pebble.minica.pem"

  # --- Config validation checks via `tardi check` -------------------------
  mkdir -p "$work/state-check"
  chmod 0700 "$work/state-check"
  local conf="$work/a6.conf"
  cat >"$conf" <<CONF
pid $work/a6.pid;
location = /healthz {
    return 200 "acme-a6-ok";
}
CONF
  local check_out="$work/check.out" check_rc=0
  local bad_policy
  for bad_policy in "dns-01" "tls-alpn-01,tls-alpn-01" "TLS-ALPN-01" "http-01," ""; do
    check_rc=0
    TARDIGRADE_LISTEN_HOST=127.0.0.1 \
    TARDIGRADE_LISTEN_PORT="$main_port" \
    TARDIGRADE_TLS_AUTOMATIC_HTTPS=true \
    TARDIGRADE_TLS_ACME_AGREE_TOS=true \
    TARDIGRADE_TLS_ACME_STATE_DIR="$work/state-check" \
    TARDIGRADE_TLS_ACME_DOMAINS="${h1};${h2}" \
    TARDIGRADE_TLS_ACME_DIRECTORY_URL="https://127.0.0.1:${pebble_dir_port}/dir" \
    TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH="$minica" \
    TARDIGRADE_TLS_ACME_CHALLENGES="$bad_policy" \
      with_timeout 10 "$tardi_bin" check -c "$conf" >"$check_out" 2>&1 || check_rc=$?
    check_config_rejected "a6: tardi check rejects invalid challenge policy '${bad_policy:-empty}'" "$check_rc" "$check_out" "TARDIGRADE_TLS_ACME_CHALLENGES" 2 || true
  done

  check_rc=0
  TARDIGRADE_LISTEN_HOST=127.0.0.1 \
  TARDIGRADE_LISTEN_PORT="$main_port" \
  TARDIGRADE_TLS_AUTOMATIC_HTTPS=true \
  TARDIGRADE_TLS_ACME_AGREE_TOS=true \
  TARDIGRADE_TLS_ACME_STATE_DIR="$work/state-check" \
  TARDIGRADE_TLS_ACME_DOMAINS="${h1};${h2}" \
  TARDIGRADE_TLS_ACME_DIRECTORY_URL="https://127.0.0.1:${pebble_dir_port}/dir" \
  TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH="$minica" \
  TARDIGRADE_TLS_ACME_CHALLENGES="tls-alpn-01" \
  TARDIGRADE_TLS_ACME_HTTP01_LISTEN="127.0.0.1:${main_port}" \
    with_timeout 10 "$tardi_bin" check -c "$conf" >"$check_out" 2>&1 || check_rc=$?
  if [ "$check_rc" -eq 0 ]; then
    ok "a6: tardi check accepts multi-SNI tls-alpn-01 without binding port 80"
  else
    bad "a6: tardi check accepts multi-SNI tls-alpn-01 without binding port 80" "rc=$check_rc $(log_summary check_out "$check_out")"
  fi

  local good_policy
  for good_policy in "http-01,tls-alpn-01" "tls-alpn-01,http-01"; do
    check_rc=0
    TARDIGRADE_LISTEN_HOST=127.0.0.1 \
    TARDIGRADE_LISTEN_PORT="$main_port" \
    TARDIGRADE_TLS_AUTOMATIC_HTTPS=true \
    TARDIGRADE_TLS_ACME_AGREE_TOS=true \
    TARDIGRADE_TLS_ACME_STATE_DIR="$work/state-check" \
    TARDIGRADE_TLS_ACME_DOMAINS="${h1};${h2}" \
    TARDIGRADE_TLS_ACME_DIRECTORY_URL="https://127.0.0.1:${pebble_dir_port}/dir" \
    TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH="$minica" \
    TARDIGRADE_TLS_ACME_CHALLENGES="$good_policy" \
    TARDIGRADE_TLS_ACME_HTTP01_LISTEN="127.0.0.1:${http01_tardi_port}" \
      with_timeout 10 "$tardi_bin" check -c "$conf" >"$check_out" 2>&1 || check_rc=$?
    if [ "$check_rc" -eq 0 ]; then
      ok "a6: tardi check accepts dual-mode policy '${good_policy}'"
    else
      bad "a6: tardi check accepts dual-mode policy '${good_policy}'" "rc=$check_rc $(log_summary check_out "$check_out")"
    fi
  done

  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$work/manual.key" -out "$work/manual.crt" -days 1 -subj "/CN=${h1}" >/dev/null 2>&1
  check_rc=0
  TARDIGRADE_LISTEN_HOST=127.0.0.1 \
  TARDIGRADE_LISTEN_PORT="$main_port" \
  TARDIGRADE_TLS_AUTOMATIC_HTTPS=true \
  TARDIGRADE_TLS_ACME_AGREE_TOS=true \
  TARDIGRADE_TLS_ACME_STATE_DIR="$work/state-check" \
  TARDIGRADE_TLS_ACME_DOMAINS="${h1};${h2}" \
  TARDIGRADE_TLS_ACME_DIRECTORY_URL="https://127.0.0.1:${pebble_dir_port}/dir" \
  TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH="$minica" \
  TARDIGRADE_TLS_ACME_CHALLENGES="tls-alpn-01" \
  TARDIGRADE_TLS_SNI_CERTS="${h1}:$work/manual.crt:$work/manual.key" \
    with_timeout 10 "$tardi_bin" check -c "$conf" >"$check_out" 2>&1 || check_rc=$?
  check_config_rejected "a6: tardi check rejects manual SNI overlap with ACME group" "$check_rc" "$check_out" "TARDIGRADE_TLS_SNI_CERTS" 2 || true

  # --- Start raw TLS bridge + HTTP-01 tap + CA proxy + Pebble -------------
  local backend_port_file="$work/tls-backend-port"
  local bridge_ctrl="$work/bridge-ctrl.json" bridge_stats="$work/bridge-stats.json"
  printf '%s\n' "$main_port" >"$backend_port_file"
  a5_write_json "$bridge_ctrl" '{"mode":"pass","round":0}'
  start_a6_tcp_bridge "$bridge_host" "$tls_tap_port" "$backend_port_file" "$bridge_ctrl" "$bridge_stats" "$work/tls-bridge.out" "$work/tls-bridge.err"
  local bw=0 bridge_up=0
  while [ "$bw" -lt 40 ]; do
    if python3 -c "import socket; socket.create_connection(('${bridge_host}', ${tls_tap_port}), timeout=0.2).close()" 2>/dev/null; then
      bridge_up=1; break
    fi
    kill -0 "$a6_tls_bridge_pid" 2>/dev/null || break
    bw=$((bw + 1)); sleep 0.25
  done
  if [ "$bridge_up" -ne 1 ]; then
    bad "a6: prerequisites" "TLS-ALPN-01 TCP bridge failed to start on ${bridge_host}:${tls_tap_port}"
    return
  fi

  local http_tap_ctrl="$work/http-tap-ctrl.json" http_tap_log="$work/http-tap.log"
  : >"$http_tap_log"
  a5_write_json "$http_tap_ctrl" '{"mode":"pass","round":0}'
  start_a5_http01_tap \
    "$bridge_host" "$http01_port" "$http01_tardi_port" \
    "$http_tap_ctrl" "$http_tap_log" "$h2" \
    "$work/http-tap.out" "$work/http-tap.err"

  if ! docker run -d --name "$pebble_name" \
    -p "127.0.0.1:${pebble_dir_port}:14000" \
    -p "127.0.0.1:${pebble_mgmt_port}:15000" \
    "${pebble_add_host_args[@]}" \
    -v "$work/pebble-root:/test:ro" \
    -e PEBBLE_VA_NOSLEEP=1 \
    -e PEBBLE_AUTHZREUSE=0 \
    -e PEBBLE_WFE_NONCEREJECT=0 \
    "$pebble_image" -config /test/config/pebble-config.json \
    >"$work/pebble-run.log" 2>&1; then
    bad "a6: pebble startup" "docker run failed: $(cat "$work/pebble-run.log")"
    return
  fi

  local i=0 pebble_ready=0
  while [ "$i" -lt 60 ]; do
    if curl -s --cacert "$minica" --max-time 2 "https://127.0.0.1:${pebble_dir_port}/dir" >"$work/pebble-dir.json" 2>/dev/null \
      && grep -q '"newOrder"' "$work/pebble-dir.json"; then
      pebble_ready=1; break
    fi
    docker inspect -f '{{.State.Running}}' "$pebble_name" 2>/dev/null | grep -q true || break
    i=$((i + 1)); sleep 0.25
  done
  if [ "$pebble_ready" -ne 1 ]; then
    docker logs "$pebble_name" >"$work/pebble-startup.log" 2>&1 || true
    bad "a6: independent CA ready" "Pebble never served ACME directory; $(log_summary pebble_startup "$work/pebble-startup.log")"
    return
  fi
  ok "a6: independent Pebble CA process is up with TLS-ALPN-01 tlsPort configured"

  curl -s --cacert "$minica" --max-time 2 "https://127.0.0.1:${pebble_mgmt_port}/roots/0" -o "$work/pebble-issuing-root.pem" 2>/dev/null
  if ! openssl x509 -in "$work/pebble-issuing-root.pem" -noout 2>/dev/null; then
    bad "a6: fetched Pebble issuing root" "GET /roots/0 did not return a parseable certificate"
    return
  fi
  local issuing_root="$work/pebble-issuing-root.pem"

  local proxy_certs="$work/proxy-certs"
  if ! generate_a5_proxy_certs "$proxy_certs"; then
    bad "a6: prerequisites" "failed to generate CA fault-injection proxy certs"
    return
  fi
  local proxy_ctrl="$work/proxy-ctrl.json" proxy_stats="$work/proxy-stats.json" proxy_log="$work/proxy.log"
  local a6_token_file="$work/private-acme-tokens.tsv"
  : >"$proxy_log"
  : >"$a6_token_file"
  chmod 0600 "$a6_token_file"
  a5_write_json "$proxy_ctrl" '{"mode":"passthrough","retry_after":900,"run_tag":"alpn"}'
  start_a5_ca_proxy \
    "$proxy_port" "$pebble_dir_port" "$minica" \
    "$proxy_certs/server.pem" "$proxy_certs/server.key" \
    "$proxy_ctrl" "$proxy_stats" "$proxy_log" \
    "$work/proxy.out" "$work/proxy.err" "$a6_token_file"
  local pw=0 proxy_up=0
  while [ "$pw" -lt 40 ]; do
    if curl -s --cacert "$proxy_certs/ca.pem" --max-time 2 "https://127.0.0.1:${proxy_port}/dir" >/dev/null 2>&1; then
      proxy_up=1; break
    fi
    pw=$((pw + 1)); sleep 0.25
  done
  if [ "$proxy_up" -ne 1 ]; then
    bad "a6: prerequisites" "CA proxy failed to start on 127.0.0.1:${proxy_port}"
    return
  fi
  local dir_url="https://127.0.0.1:${proxy_port}/dir"
  local clock_file="$work/acme-clock-offset"
  local offset_due="5270400"
  a5_set_clock_offset "$clock_file" "0"

  local -a all_a6_logs=()
  local -a a6_acme_id_digests=()

  start_tardi_a6() {
    local tag="$1" sdir="$2" domains="$3" challenges="$4" redirect="${5:-false}" extra_h3="${6:-false}"
    local err_log="$work/tardi-${tag}.log" out_log="$work/tardi-${tag}.out"
    TARDIGRADE_LISTEN_HOST=127.0.0.1 \
    TARDIGRADE_LISTEN_PORT="$main_port" \
    TARDIGRADE_ERROR_LOG_PATH="$err_log" \
    TARDIGRADE_TLS_AUTOMATIC_HTTPS=true \
    TARDIGRADE_TLS_ACME_AGREE_TOS=true \
    TARDIGRADE_TLS_ACME_STATE_DIR="$sdir" \
    TARDIGRADE_TLS_ACME_DOMAINS="$domains" \
    TARDIGRADE_TLS_ACME_DIRECTORY_URL="$dir_url" \
    TARDIGRADE_TLS_ACME_CA_BUNDLE_PATH="$proxy_certs/ca.pem" \
    TARDIGRADE_TLS_ACME_CHALLENGES="$challenges" \
    TARDIGRADE_TLS_ACME_HTTP01_LISTEN="127.0.0.1:${http01_tardi_port}" \
    TARDIGRADE_TLS_HTTPS_REDIRECT="$redirect" \
    TARDIGRADE_TLS_ACME_RENEW_DAYS_BEFORE_EXPIRY=30 \
    TARDIGRADE_METRICS_PATH="/status/metrics" \
    TARDIGRADE_HTTP2_ENABLED=true \
    TARDIGRADE_HTTP3_ENABLED="$extra_h3" \
    TARDIGRADE_QUIC_PORT="$quic_port" \
    TARDIGRADE_ACME_TEST_CLOCK_OFFSET_FILE="$clock_file" \
    TARDIGRADE_ACME_TEST_MAX_WAKE_SECONDS=1 \
      "$tardi_bin" run -c "$conf" >"$out_log" 2>&1 &
    a3_tardi_pid=$!
    all_a6_logs+=("$err_log" "$out_log")
  }

  stop_tardi_a6() {
    if [ -n "${a3_tardi_pid:-}" ]; then
      kill -TERM "$a3_tardi_pid" 2>/dev/null || true
      wait "$a3_tardi_pid" 2>/dev/null || true
      a3_tardi_pid=""
    fi
  }

  # --- Phase 1: Multi-SNI TLS-ALPN-01 issuance WITH active-challenge probes --
  local state_dir="$work/state"
  mkdir -p "$state_dir"
  chmod 0700 "$state_dir"
  a5_write_json "$bridge_ctrl" "{\"mode\":\"hold\",\"round\":1,\"hold_host\":\"$h1\",\"ready_path\":\"$work/b1-ready\",\"release_path\":\"$work/b1-release\",\"timeout_path\":\"$work/b1-timeout\",\"hold_timeout_s\":25}"
  start_tardi_a6 "alpn-1" "$state_dir" "${h1};${h2}" "tls-alpn-01" "false" "$h3_enabled_env"

  if a6_wait_for_file "$work/b1-ready" 45; then
    ok "a6: bridge held Pebble's active TLS-ALPN-01 validation connection for alpha.a6.test"
  else
    bad "a6: bridge held Pebble's active TLS-ALPN-01 validation connection for alpha.a6.test" "timed out waiting for active challenge; $(log_summary tardi_log "$work/tardi-alpn-1.log")"
    return
  fi

  local active1_res="" active1_fp="" active1_id=""
  if active1_res="$(a6_probe_active_challenge_cert "$main_port" "$h1" "$work/active1-alpha")"; then
    IFS=$'\t' read -r active1_fp active1_id <<<"$active1_res"
    a6_acme_id_digests+=("alpha gen1 acmeIdentifier=$active1_id")
    ok "a6: active TLS-ALPN-01 challenge serves exact alpha.a6.test SAN and critical 32-byte acmeIdentifier"
  else
    bad "a6: active TLS-ALPN-01 challenge serves exact alpha.a6.test SAN and critical 32-byte acmeIdentifier" "challenge cert probe or RFC 8737 validation failed"
  fi

  # Negative isolation probes WHILE alpha.a6.test's challenge is live in the registry.
  check_no_cert_presented "a6: active challenge rejects wrong SNI beta.a6.test with acme-tls/1" "$main_port" "$h2" "$work/act-neg-beta.out" "$work/act-neg-beta.err" "acme-tls/1" "-tls1_3" || true
  check_no_cert_presented "a6: active challenge rejects unknown SNI with acme-tls/1" "$main_port" "$h_unknown" "$work/act-neg-unk.out" "$work/act-neg-unk.err" "acme-tls/1" "-tls1_3" || true
  check_no_cert_presented "a6: active challenge rejects absent SNI with acme-tls/1" "$main_port" "" "$work/act-neg-nosni.out" "$work/act-neg-nosni.err" "acme-tls/1" "-tls1_3" || true
  check_no_cert_presented "a6: active challenge hides temp cert on mixed ALPN (h2,acme-tls/1)" "$main_port" "$h1" "$work/act-neg-mixed.out" "$work/act-neg-mixed.err" "h2,acme-tls/1" "-tls1_3" || true
  check_no_cert_presented "a6: active challenge hides temp cert on ordinary http/1.1" "$main_port" "$h1" "$work/act-neg-h1.out" "$work/act-neg-h1.err" "http/1.1" "-tls1_3" || true
  check_no_cert_presented "a6: active challenge hides temp cert on ordinary h2" "$main_port" "$h1" "$work/act-neg-h2.out" "$work/act-neg-h2.err" "h2" "-tls1_3" || true
  check_no_cert_presented "a6: active challenge hides temp cert when ALPN is absent" "$main_port" "$h1" "$work/act-neg-noalpn.out" "$work/act-neg-noalpn.err" "" "-tls1_3" || true

  # Bounded simultaneous probes during the active challenge with strict
  # baseline, in-flight peak, and post-settle FD/thread/time observations.
  local pre_obs="" pre_fds=0 pre_thr=0 pre_ok=0
  if pre_obs="$(a6_fd_thread_counts "$a3_tardi_pid")"; then
    IFS=$'\t' read -r pre_fds pre_thr <<<"$pre_obs"
    pre_ok=1
  fi
  local peak_fds="$pre_fds" peak_thr="$pre_thr" peak_samples=0 sample_err=0
  local storm_start_ms storm_end_ms storm_elapsed_ms
  storm_start_ms="$(python3 -c 'import time; print(int(time.monotonic()*1000))')"
  local -a storm_pids=()
  local storm_dir="$work/storm"
  mkdir -p "$storm_dir"
  local sp
  for sp in 1 2 3 4; do
    (
      res="$(a6_probe_active_challenge_cert "$main_port" "$h1" "$storm_dir/ok-$sp")" || exit 1
      IFS=$'\t' read -r _sfp sid <<<"$res"
      [ "$sid" = "$active1_id" ] || exit 1
    ) &
    storm_pids+=($!)
  done
  for sp in 1 2; do
    (
      check_no_cert_presented "storm-neg-beta-$sp" "$main_port" "$h2" "$storm_dir/neg-beta-$sp.out" "$storm_dir/neg-beta-$sp.err" "acme-tls/1" "-tls1_3" >/dev/null
    ) &
    storm_pids+=($!)
  done
  (
    check_no_cert_presented "storm-neg-nosni" "$main_port" "" "$storm_dir/neg-nosni.out" "$storm_dir/neg-nosni.err" "acme-tls/1" "-tls1_3" >/dev/null
  ) &
  storm_pids+=($!)
  (
    check_no_cert_presented "storm-neg-h2" "$main_port" "$h1" "$storm_dir/neg-h2.out" "$storm_dir/neg-h2.err" "h2" "-tls1_3" >/dev/null
  ) &
  storm_pids+=($!)
  # Sample peak FD/thread usage while probes are in flight (always take at least one sample).
  local s_obs="" s_fds=0 s_thr=0 any_alive=1 spid
  while :; do
    if s_obs="$(a6_fd_thread_counts "$a3_tardi_pid")"; then
      IFS=$'\t' read -r s_fds s_thr <<<"$s_obs"
      peak_samples=$((peak_samples + 1))
      [ "$s_fds" -gt "$peak_fds" ] && peak_fds="$s_fds"
      [ "$s_thr" -gt "$peak_thr" ] && peak_thr="$s_thr"
    else
      sample_err=$((sample_err + 1))
    fi
    any_alive=0
    for spid in "${storm_pids[@]}"; do
      if kill -0 "$spid" 2>/dev/null; then
        any_alive=1
        break
      fi
    done
    [ "$any_alive" -eq 1 ] || break
    sleep 0.02
  done
  local storm_fail=0
  for spid in "${storm_pids[@]}"; do
    wait "$spid" || storm_fail=$((storm_fail + 1))
  done
  storm_end_ms="$(python3 -c 'import time; print(int(time.monotonic()*1000))')"
  storm_elapsed_ms=$((storm_end_ms - storm_start_ms))
  # Bounded settle interval before final post-storm reading.
  sleep 0.5
  local post_obs="" post_fds=0 post_thr=0 post_ok=0
  if post_obs="$(a6_fd_thread_counts "$a3_tardi_pid")"; then
    IFS=$'\t' read -r post_fds post_thr <<<"$post_obs"
    post_ok=1
  fi
  local peak_fd_delta=$((peak_fds - pre_fds)) peak_thr_delta=$((peak_thr - pre_thr))
  local post_fd_delta=$((post_fds - pre_fds)) post_thr_delta=$((post_thr - pre_thr))
  local storm_metrics="elapsed=${storm_elapsed_ms}ms samples=${peak_samples} pre_fd=${pre_fds} peak_fd=${peak_fds} post_fd=${post_fds} (peak_d=${peak_fd_delta} post_d=${post_fd_delta}) pre_thr=${pre_thr} peak_thr=${peak_thr} post_thr=${post_thr} (peak_d=${peak_thr_delta} post_d=${post_thr_delta})"
  if [ "$pre_ok" -eq 1 ] && [ "$post_ok" -eq 1 ] && [ "$peak_samples" -ge 1 ] && [ "$sample_err" -eq 0 ] \
    && [ "$storm_fail" -eq 0 ] && [ "$storm_elapsed_ms" -lt 15000 ] \
    && [ "$peak_fd_delta" -le 32 ] && [ "$post_fd_delta" -le 32 ] \
    && [ "$peak_thr_delta" -le 8 ] && [ "$post_thr_delta" -le 8 ]; then
    ok "a6: bounded simultaneous active-challenge probes passed (${storm_metrics})"
  else
    bad "a6: bounded simultaneous active-challenge probes passed" "failures=$storm_fail pre_ok=$pre_ok post_ok=$post_ok sample_err=$sample_err ${storm_metrics}"
  fi

  # Release Pebble so alpha and beta complete gen1 issuance.
  printf 'go\n' >"$work/b1-release"
  if a6_wait_for_cert "$state_dir" "$gid1" 45 && a6_wait_for_cert "$state_dir" "$gid2" 45; then
    ok "a6: Pebble validated and issued both independent SNI groups via TLS-ALPN-01 (gen1)"
  else
    bad "a6: Pebble validated and issued both independent SNI groups via TLS-ALPN-01 (gen1)" "timed out waiting for committed generations; $(log_summary tardi_log "$work/tardi-alpn-1.log")"
    return
  fi
  a5_write_json "$bridge_ctrl" '{"mode":"pass","round":0}'

  local gen1_a gen1_b fp1_a fp1_b
  gen1_a="$(read_current_generation_id "$state_dir/groups/$gid1/current")"
  gen1_b="$(read_current_generation_id "$state_dir/groups/$gid2/current")"
  fp1_a="$(cert_fingerprint_sha256 "$state_dir/groups/$gid1/generations/$gen1_a/chain.pem")"
  fp1_b="$(cert_fingerprint_sha256 "$state_dir/groups/$gid2/generations/$gen1_b/chain.pem")"
  if [ -n "$fp1_a" ] && [ -n "$fp1_b" ] && [ "$fp1_a" != "$fp1_b" ]; then
    ok "a6: both managed groups have distinct committed gen1 TLS certificates"
  else
    bad "a6: both managed groups have distinct committed gen1 TLS certificates" "fingerprints missing or identical"
  fi
  if [ -n "$active1_fp" ] && [ "$active1_fp" != "$(printf '%s' "$fp1_a" | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')" ]; then
    ok "a6: alpha gen1 committed leaf differs from temporary challenge certificate"
  else
    bad "a6: alpha gen1 committed leaf differs from temporary challenge certificate" "temporary cert fingerprint matched or missing"
  fi

  # The worker persists each group's `current` pointer before atomically
  # publishing the complete managed credential set (`republishManagedSet`).
  # Wait boundedly for the live TLS provider to serve both gen1 fingerprints
  # before running strict identity and chain assertions.
  local gen1_pub_err=""
  if ! a6_wait_tardi_serving_sni "$main_port" "$h1" "$issuing_root" "$fp1_a" 80; then
    gen1_pub_err="alpha timed out waiting for live gen1 TLS publication"
  elif ! a6_wait_tardi_serving_sni "$main_port" "$h2" "$issuing_root" "$fp1_b" 20; then
    gen1_pub_err="beta timed out waiting for live gen1 TLS publication"
  fi
  if [ -z "$gen1_pub_err" ]; then
    ok "a6: both managed groups published and serve their committed gen1 fingerprints"
  else
    bad "a6: both managed groups published and serve their committed gen1 fingerprints" "${gen1_pub_err}; $(log_summary tardi_log "$work/tardi-alpn-1.log")"
  fi

  verify_sni_chain_and_identity "a6: alpha.a6.test serves its exact gen1 TLS 1.3 leaf and chain" "$main_port" "$h1" "$issuing_root" "$fp1_a" "$state_dir/groups/$gid1/generations/$gen1_a/chain.pem" "$work/alpha-v1" "$h1" || true
  verify_sni_chain_and_identity "a6: beta.a6.test serves its exact gen1 TLS 1.3 leaf and chain" "$main_port" "$h2" "$issuing_root" "$fp1_b" "$state_dir/groups/$gid2/generations/$gen1_b/chain.pem" "$work/beta-v1" "$h2" || true
  check_tls13_alpn_healthz "a6: alpha.a6.test gen1 H1 live healthz" "$main_port" "$h1" "http/1.1" "$issuing_root" "acme-a6-ok" "$work/alpha-h1" || true
  check_tls13_alpn_healthz "a6: alpha.a6.test gen1 H2 live healthz" "$main_port" "$h1" "h2" "$issuing_root" "acme-a6-ok" "$work/alpha-h2" || true
  check_tls13_alpn_healthz "a6: beta.a6.test gen1 H1 live healthz" "$main_port" "$h2" "http/1.1" "$issuing_root" "acme-a6-ok" "$work/beta-h1" || true
  check_tls13_alpn_healthz "a6: beta.a6.test gen1 H2 live healthz" "$main_port" "$h2" "h2" "$issuing_root" "acme-a6-ok" "$work/beta-h2" || true

  if [ -n "$h3_curl" ]; then
    check_h3_identity_healthz "a6: alpha.a6.test gen1 live HTTP/3 normal handshake regression" "$h3_curl" "$quic_port" "$h1" "$issuing_root" "acme-a6-ok" "$fp1_a" "$work/alpha-h3-v1" || h3_failed=1
    check_h3_identity_healthz "a6: beta.a6.test gen1 live HTTP/3 normal handshake regression" "$h3_curl" "$quic_port" "$h2" "$issuing_root" "acme-a6-ok" "$fp1_b" "$work/beta-h3-v1" || h3_failed=1
  fi

  # Post-issuance negative probes (strict TLS rejection + zero cert presented).
  check_no_cert_presented "a6: unknown SNI fails closed with no fallback cert" "$main_port" "$h_unknown" "$work/unknown-sni.out" "$work/unknown-sni.err" || true
  local alpn_probe_host
  for alpn_probe_host in "$h1" "$h2" "$h_unknown"; do
    check_no_cert_presented "a6: post-issuance exclusive acme-tls/1 rejected for ${alpn_probe_host}" "$main_port" "$alpn_probe_host" "$work/post-alpn-${alpn_probe_host}.out" "$work/post-alpn-${alpn_probe_host}.err" "acme-tls/1" "-tls1_3" || true
  done
  check_no_cert_presented "a6: post-issuance exclusive acme-tls/1 rejected with absent SNI" "$main_port" "" "$work/post-alpn-nosni.out" "$work/post-alpn-nosni.err" "acme-tls/1" "-tls1_3" || true

  # Mixed ALPN negotiates ordinary h2 and serves the committed gen1 leaf.
  check_mixed_alpn_negotiates "a6: mixed ALPN (h2,acme-tls/1) negotiates ordinary h2 with alpha gen1 cert" "$main_port" "$h1" "$issuing_root" "h2" "h2,acme-tls/1" "$fp1_a" "$work/mixed-alpn-a.out" "$work/mixed-alpn-a.err" || true
  check_mixed_alpn_negotiates "a6: mixed ALPN (h2,acme-tls/1) negotiates ordinary h2 with beta gen1 cert" "$main_port" "$h2" "$issuing_root" "h2" "h2,acme-tls/1" "$fp1_b" "$work/mixed-alpn-b.out" "$work/mixed-alpn-b.err" || true

  check_state_dir_permissions "a6: alpha state directory permissions are strict 0700/0600" "$state_dir" "$state_dir/groups/$gid1/current" || true
  check_state_dir_permissions "a6: beta state directory permissions are strict 0700/0600" "$state_dir" "$state_dir/groups/$gid2/current" || true
  verify_leaf_and_account_keys "a6: alpha gen1 leaf and account keys are valid distinct P-256 keys" "$work/alpha-v1-0.pem" "$state_dir/groups/$gid1/current" "$state_dir/account.key" || true
  verify_leaf_and_account_keys "a6: beta gen1 leaf and account keys are valid distinct P-256 keys" "$work/beta-v1-0.pem" "$state_dir/groups/$gid2/current" "$state_dir/account.key" || true

  # Sample gen1 leaf keys before any later rotation can prune older generations.
  local gen1_a_key_sample="" gen1_b_key_sample=""
  gen1_a_key_sample="$(private_key_secret_sample "$state_dir/groups/$gid1/generations/$gen1_a/leaf.key" || true)"
  gen1_b_key_sample="$(private_key_secret_sample "$state_dir/groups/$gid2/generations/$gen1_b/leaf.key" || true)"

  local metrics_code=""
  metrics_code="$(curl -s --cacert "$issuing_root" --resolve "${h1}:${main_port}:127.0.0.1" \
    --max-time 5 -o "$work/metrics-gen1.txt" -w '%{http_code}' "https://${h1}:${main_port}/status/metrics" 2>/dev/null || echo "")"
  [ -f "$work/metrics-gen1.txt" ] && all_a6_logs+=("$work/metrics-gen1.txt")
  check_http_status "a6: /status/metrics reachable after gen1" "$metrics_code" "200" "gen1 metrics"

  # --- Phase 2: Actual rotation gen1 -> gen2 for BOTH hosts ---------------
  a5_write_json "$bridge_ctrl" "{\"mode\":\"hold\",\"round\":2,\"hold_host\":\"$h1\",\"ready_path\":\"$work/b2-ready\",\"release_path\":\"$work/b2-release\",\"timeout_path\":\"$work/b2-timeout\",\"hold_timeout_s\":25}"
  a5_set_clock_offset "$clock_file" "$offset_due"

  if a6_wait_for_file "$work/b2-ready" 45; then
    ok "a6: renewal bridge held Pebble's active TLS-ALPN-01 validation for alpha.a6.test (gen2)"
  else
    bad "a6: renewal bridge held Pebble's active TLS-ALPN-01 validation for alpha.a6.test (gen2)" "timed out waiting for renewal challenge"
    set_mode_h3_evidence "a6" "failed" "a6 timed out waiting for gen2 renewal challenge"
    return
  fi

  local active2_res="" active2_fp="" active2_id=""
  if active2_res="$(a6_probe_active_challenge_cert "$main_port" "$h1" "$work/active2-alpha")" \
    && IFS=$'\t' read -r active2_fp active2_id <<<"$active2_res" \
    && [ -n "$active2_id" ] && [ "$active2_id" != "$active1_id" ] \
    && [ "$active2_fp" != "$(printf '%s' "$fp1_a" | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')" ]; then
    a6_acme_id_digests+=("alpha gen2 acmeIdentifier=$active2_id")
    ok "a6: renewal active challenge presents fresh RFC 8737 cert distinct from gen1"
  else
    bad "a6: renewal active challenge presents fresh RFC 8737 cert distinct from gen1" "challenge cert missing or reused"
  fi

  # While alpha's renewal challenge is active, ordinary HTTPS MUST keep serving gen1 leaves!
  verify_sni_chain_and_identity "a6: during alpha renewal, alpha ordinary HTTPS still serves gen1 leaf" "$main_port" "$h1" "$issuing_root" "$fp1_a" "$state_dir/groups/$gid1/generations/$gen1_a/chain.pem" "$work/alpha-during-ren" "$h1" || true
  verify_sni_chain_and_identity "a6: during alpha renewal, beta ordinary HTTPS still serves gen1 leaf" "$main_port" "$h2" "$issuing_root" "$fp1_b" "$state_dir/groups/$gid2/generations/$gen1_b/chain.pem" "$work/beta-during-ren" "$h2" || true
  check_mixed_alpn_negotiates "a6: during alpha renewal, mixed ALPN (h2,acme-tls/1) still serves alpha gen1 leaf" "$main_port" "$h1" "$issuing_root" "h2" "h2,acme-tls/1" "$fp1_a" "$work/mixed-ren-a.out" "$work/mixed-ren-a.err" || true
  check_no_cert_presented "a6: during alpha renewal, beta acme-tls/1 fails closed" "$main_port" "$h2" "$work/ren-neg-beta.out" "$work/ren-neg-beta.err" "acme-tls/1" "-tls1_3" || true
  check_no_cert_presented "a6: during alpha renewal, absent SNI acme-tls/1 fails closed" "$main_port" "" "$work/ren-neg-nosni.out" "$work/ren-neg-nosni.err" "acme-tls/1" "-tls1_3" || true
  local active_metrics_code=""
  active_metrics_code="$(curl -s --cacert "$issuing_root" --resolve "${h1}:${main_port}:127.0.0.1" \
    --max-time 5 -o "$work/metrics-active.txt" -w '%{http_code}' "https://${h1}:${main_port}/status/metrics" 2>/dev/null || echo "")"
  [ -f "$work/metrics-active.txt" ] && all_a6_logs+=("$work/metrics-active.txt")
  check_http_status "a6: /status/metrics reachable during active TLS-ALPN-01 challenge" "$active_metrics_code" "200" "active challenge metrics"

  # Arm a hold on beta BEFORE releasing alpha so we can reset clock_file=0
  # while beta is in flight, preventing a spurious gen3 rotation during gen2 verification.
  a5_write_json "$bridge_ctrl" "{\"mode\":\"hold\",\"round\":22,\"hold_host\":\"$h2\",\"ready_path\":\"$work/b2b-ready\",\"release_path\":\"$work/b2b-release\",\"timeout_path\":\"$work/b2b-timeout\",\"hold_timeout_s\":25}"
  printf 'go\n' >"$work/b2-release"
  if a6_wait_for_file "$work/b2b-ready" 45; then
    a5_set_clock_offset "$clock_file" "0"
    printf 'go\n' >"$work/b2b-release"
  else
    a5_set_clock_offset "$clock_file" "0"
    printf 'go\n' >"$work/b2b-release"
  fi
  a5_write_json "$bridge_ctrl" '{"mode":"pass","round":0}'
  local gen2_ok=0
  if a6_wait_for_gen_change "$state_dir" "$gid1" "$gen1_a" 60 \
    && a6_wait_for_gen_change "$state_dir" "$gid2" "$gen1_b" 60; then
    gen2_ok=1
    ok "a6: both managed groups rotated gen1 -> gen2 via real Pebble TLS-ALPN-01"
  else
    local g2_cur_a="" g2_cur_b="" g2_fa="" g2_fb="" g2_ca="" g2_cb="" g2_to=""
    g2_cur_a="$(read_current_generation_id "$state_dir/groups/$gid1/current" 2>/dev/null || echo "")"
    g2_cur_b="$(read_current_generation_id "$state_dir/groups/$gid2/current" 2>/dev/null || echo "")"
    g2_fa="$(a5_renewal_json_field "$state_dir/groups/$gid1/renewal.json" failures)"
    g2_fb="$(a5_renewal_json_field "$state_dir/groups/$gid2/renewal.json" failures)"
    g2_ca="$(a5_renewal_json_field "$state_dir/groups/$gid1/renewal.json" last_failure_class)"
    g2_cb="$(a5_renewal_json_field "$state_dir/groups/$gid2/renewal.json" last_failure_class)"
    [ -e "$work/b2-timeout" ] && g2_to="b2_timeout=1"
    bad "a6: both managed groups rotated gen1 -> gen2 via real Pebble TLS-ALPN-01" "timed out cur_a=${g2_cur_a}(old=${gen1_a},f=${g2_fa:-0},c=${g2_ca:-none}) cur_b=${g2_cur_b}(old=${gen1_b},f=${g2_fb:-0},c=${g2_cb:-none}) ${g2_to} $(log_summary tardi_log "$work/tardi-alpn-1.log")"
    [ "$h3_failed" -eq 0 ] && set_mode_h3_evidence "a6" "failed" "a6 exited before gen2 H3 checks completed"
  fi
  [ "$gen2_ok" -eq 1 ] || return

  local gen2_a gen2_b fp2_a fp2_b
  gen2_a="$(read_current_generation_id "$state_dir/groups/$gid1/current")"
  gen2_b="$(read_current_generation_id "$state_dir/groups/$gid2/current")"
  fp2_a="$(cert_fingerprint_sha256 "$state_dir/groups/$gid1/generations/$gen2_a/chain.pem")"
  fp2_b="$(cert_fingerprint_sha256 "$state_dir/groups/$gid2/generations/$gen2_b/chain.pem")"
  check_cert_fingerprint_differs "a6: alpha gen2 fingerprint differs from gen1" "$fp1_a" "$fp2_a"
  check_cert_fingerprint_differs "a6: beta gen2 fingerprint differs from gen1" "$fp1_b" "$fp2_b"
  check_cert_fingerprint_differs "a6: alpha gen2 and beta gen2 fingerprints differ" "$fp2_a" "$fp2_b"

  # Wait boundedly for the worker's atomic `republishManagedSet` snapshot swap
  # to expose both committed gen2 fingerprints on the live TLS listener.
  local gen2_pub_err=""
  if ! a6_wait_tardi_serving_sni "$main_port" "$h1" "$issuing_root" "$fp2_a" 80; then
    gen2_pub_err="alpha timed out waiting for live gen2 TLS publication"
  elif ! a6_wait_tardi_serving_sni "$main_port" "$h2" "$issuing_root" "$fp2_b" 20; then
    gen2_pub_err="beta timed out waiting for live gen2 TLS publication"
  fi
  if [ -z "$gen2_pub_err" ]; then
    ok "a6: both managed groups published and serve their committed gen2 fingerprints"
  else
    bad "a6: both managed groups published and serve their committed gen2 fingerprints" "${gen2_pub_err}; $(log_summary tardi_log "$work/tardi-alpn-1.log")"
  fi

  verify_sni_chain_and_identity "a6: alpha.a6.test serves its exact gen2 TLS 1.3 leaf and chain" "$main_port" "$h1" "$issuing_root" "$fp2_a" "$state_dir/groups/$gid1/generations/$gen2_a/chain.pem" "$work/alpha-v2" "$h1" || true
  verify_sni_chain_and_identity "a6: beta.a6.test serves its exact gen2 TLS 1.3 leaf and chain" "$main_port" "$h2" "$issuing_root" "$fp2_b" "$state_dir/groups/$gid2/generations/$gen2_b/chain.pem" "$work/beta-v2" "$h2" || true
  check_tls13_alpn_healthz "a6: alpha.a6.test gen2 H1 live healthz" "$main_port" "$h1" "http/1.1" "$issuing_root" "acme-a6-ok" "$work/alpha-v2-h1" || true
  check_tls13_alpn_healthz "a6: alpha.a6.test gen2 H2 live healthz" "$main_port" "$h1" "h2" "$issuing_root" "acme-a6-ok" "$work/alpha-v2-h2" || true
  check_tls13_alpn_healthz "a6: beta.a6.test gen2 H1 live healthz" "$main_port" "$h2" "http/1.1" "$issuing_root" "acme-a6-ok" "$work/beta-v2-h1" || true
  check_tls13_alpn_healthz "a6: beta.a6.test gen2 H2 live healthz" "$main_port" "$h2" "h2" "$issuing_root" "acme-a6-ok" "$work/beta-v2-h2" || true
  if [ -n "$h3_curl" ]; then
    check_h3_identity_healthz "a6: alpha.a6.test gen2 live HTTP/3 normal handshake regression" "$h3_curl" "$quic_port" "$h1" "$issuing_root" "acme-a6-ok" "$fp2_a" "$work/alpha-h3-v2" || h3_failed=1
    check_h3_identity_healthz "a6: beta.a6.test gen2 live HTTP/3 normal handshake regression" "$h3_curl" "$quic_port" "$h2" "$issuing_root" "acme-a6-ok" "$fp2_b" "$work/beta-h3-v2" || h3_failed=1
    if [ "$h3_failed" -eq 0 ]; then
      set_mode_h3_evidence "a6" "verified" "live HTTP/3 handshakes verified gen1 and gen2 for alpha.a6.test and beta.a6.test"
    else
      set_mode_h3_evidence "a6" "failed" "one or more live HTTP/3 probes failed"
    fi
  fi
  a5_check_serialized_worker "a6: single serialized worker enforced across multi-SNI rotation" "$proxy_stats" || true
  stop_tardi_a6

  # --- Phase 3a: Fault — invalid/corrupt issued cert ----------------------
  rm -f "$state_dir/groups/$gid1/renewal.json" "$state_dir/groups/$gid2/renewal.json"
  local cc_before=0 cc_after=0
  cc_before="$(a5_proxy_stat "$proxy_stats" corrupt_cert_responses 2>/dev/null || echo 0)"
  a5_write_json "$proxy_ctrl" '{"mode":"corrupt_cert","retry_after":900,"run_tag":"alpn"}'
  a5_set_clock_offset "$clock_file" "$offset_due"
  start_tardi_a6 "corrupt-cert" "$state_dir" "${h1};${h2}" "tls-alpn-01" "false" "false"
  local cc_wait=0 f_a=0 f_b=0
  while [ "$cc_wait" -lt 100 ]; do
    cc_after="$(a5_proxy_stat "$proxy_stats" corrupt_cert_responses 2>/dev/null || echo 0)"
    f_a="$(a5_renewal_json_field "$state_dir/groups/$gid1/renewal.json" failures)"
    f_b="$(a5_renewal_json_field "$state_dir/groups/$gid2/renewal.json" failures)"
    if [ "$cc_after" -ge $((cc_before + 2)) ] && [ "${f_a:-0}" -ge 1 ] && [ "${f_b:-0}" -ge 1 ]; then
      break
    fi
    cc_wait=$((cc_wait + 1)); sleep 0.25
  done
  a5_write_json "$proxy_ctrl" '{"mode":"passthrough","retry_after":900,"run_tag":"alpn"}'
  a5_set_clock_offset "$clock_file" "0"
  local cc_cur_a cc_cur_b
  cc_cur_a="$(read_current_generation_id "$state_dir/groups/$gid1/current")"
  cc_cur_b="$(read_current_generation_id "$state_dir/groups/$gid2/current")"
  if [ "$cc_after" -ge $((cc_before + 2)) ] && [ "${f_a:-0}" -ge 1 ] && [ "${f_b:-0}" -ge 1 ] \
    && [ "$cc_cur_a" = "$gen2_a" ] && [ "$cc_cur_b" = "$gen2_b" ] \
    && a6_wait_tardi_serving_sni "$main_port" "$h1" "$issuing_root" "$fp2_a" 20 \
    && a6_wait_tardi_serving_sni "$main_port" "$h2" "$issuing_root" "$fp2_b" 20; then
    ok "a6: corrupt issued cert rejected for both hosts; gen2 pointers and live fingerprints preserved"
  else
    bad "a6: corrupt issued cert rejected for both hosts; gen2 pointers and live fingerprints preserved" "cc_before=$cc_before cc_after=$cc_after f_a=${f_a:-0} f_b=${f_b:-0} cur_a=$cc_cur_a cur_b=$cc_cur_b"
  fi
  stop_tardi_a6

  # --- Phase 3b: Fault — partial persistence failure ----------------------
  if [ "$(id -u)" -ne 0 ]; then
    rm -f "$state_dir/groups/$gid1/renewal.json" "$state_dir/groups/$gid2/renewal.json"
    chmod 500 "$state_dir/groups/$gid1/generations" "$state_dir/groups/$gid2/generations"
    a5_set_clock_offset "$clock_file" "$offset_due"
    start_tardi_a6 "persist-fail" "$state_dir" "${h1};${h2}" "tls-alpn-01" "false" "false"
    local pf_wait=0 pf_a=0 pf_b=0 pc_a="" pc_b=""
    while [ "$pf_wait" -lt 100 ]; do
      pf_a="$(a5_renewal_json_field "$state_dir/groups/$gid1/renewal.json" failures)"
      pf_b="$(a5_renewal_json_field "$state_dir/groups/$gid2/renewal.json" failures)"
      pc_a="$(a5_renewal_json_field "$state_dir/groups/$gid1/renewal.json" last_failure_class)"
      pc_b="$(a5_renewal_json_field "$state_dir/groups/$gid2/renewal.json" last_failure_class)"
      if [ "${pf_a:-0}" -ge 1 ] && [ "${pf_b:-0}" -ge 1 ]; then
        break
      fi
      pf_wait=$((pf_wait + 1)); sleep 0.25
    done
    a5_set_clock_offset "$clock_file" "0"
    chmod 700 "$state_dir/groups/$gid1/generations" "$state_dir/groups/$gid2/generations"
    local pf_cur_a pf_cur_b
    pf_cur_a="$(read_current_generation_id "$state_dir/groups/$gid1/current")"
    pf_cur_b="$(read_current_generation_id "$state_dir/groups/$gid2/current")"
    if [ "${pf_a:-0}" -ge 1 ] && [ "${pf_b:-0}" -ge 1 ] \
      && [ "$pc_a" = "persistence" ] && [ "$pc_b" = "persistence" ] \
      && [ "$pf_cur_a" = "$gen2_a" ] && [ "$pf_cur_b" = "$gen2_b" ] \
      && [ ! -e "$state_dir/groups/$gid1/current.tmp" ] && [ ! -e "$state_dir/groups/$gid2/current.tmp" ] \
      && a6_wait_tardi_serving_sni "$main_port" "$h1" "$issuing_root" "$fp2_a" 20 \
      && a6_wait_tardi_serving_sni "$main_port" "$h2" "$issuing_root" "$fp2_b" 20; then
      ok "a6: partial persistence failure preserves gen2 pointers and live fingerprints for both hosts"
    else
      local pf_errs=""
      pf_errs="$(grep -oE 'class=[a-z]+, error=[A-Za-z0-9_]+' "$work/tardi-persist-fail.log" 2>/dev/null | tr '\n' ' ' || true)"
      bad "a6: partial persistence failure preserves gen2 pointers and live fingerprints for both hosts" "pf_a=${pf_a:-0} ($pc_a) pf_b=${pf_b:-0} ($pc_b) cur_a=$pf_cur_a cur_b=$pf_cur_b errs=[${pf_errs}]"
    fi
    stop_tardi_a6
  else
    bad "a6: partial persistence failure preserves gen2 pointers and live fingerprints for both hosts" "missing required non-root execution (running as uid=0 bypasses chmod 500 generations/)"
  fi

  # --- Phase 3c: Fault — validation drop/revocation cleanup ---------------
  rm -f "$state_dir/groups/$gid1/renewal.json" "$state_dir/groups/$gid2/renewal.json"
  local dr_before=0 dr_after=0
  dr_before="$(a5_proxy_stat "$bridge_stats" dropped_connections 2>/dev/null || echo 0)"
  a5_write_json "$bridge_ctrl" '{"mode":"drop","round":3,"hold_host":""}'
  a5_set_clock_offset "$clock_file" "$offset_due"
  start_tardi_a6 "drop-val" "$state_dir" "${h1};${h2}" "tls-alpn-01" "false" "false"
  local dr_wait=0 dr_f_a=0 dr_f_b=0
  while [ "$dr_wait" -lt 80 ]; do
    dr_after="$(a5_proxy_stat "$bridge_stats" dropped_connections 2>/dev/null || echo 0)"
    dr_f_a="$(a5_renewal_json_field "$state_dir/groups/$gid1/renewal.json" failures)"
    dr_f_b="$(a5_renewal_json_field "$state_dir/groups/$gid2/renewal.json" failures)"
    if [ "$dr_after" -gt "$dr_before" ] && [ "${dr_f_a:-0}" -ge 1 ] && [ "${dr_f_b:-0}" -ge 1 ]; then
      break
    fi
    dr_wait=$((dr_wait + 1)); sleep 0.25
  done
  a5_write_json "$bridge_ctrl" '{"mode":"pass","round":0}'
  a5_set_clock_offset "$clock_file" "0"
  check_no_cert_presented "a6: failed/dropped TLS-ALPN-01 validation leaves no selectable challenge cert" "$main_port" "$h1" "$work/drop-neg.out" "$work/drop-neg.err" "acme-tls/1" "-tls1_3" || true
  if [ "$dr_after" -gt "$dr_before" ] && [ "${dr_f_a:-0}" -ge 1 ] && [ "${dr_f_b:-0}" -ge 1 ] \
    && [ "$(read_current_generation_id "$state_dir/groups/$gid1/current")" = "$gen2_a" ] \
    && [ "$(read_current_generation_id "$state_dir/groups/$gid2/current")" = "$gen2_b" ]; then
    ok "a6: failed TLS-ALPN-01 validation records failure and preserves both gen2 identities"
  else
    bad "a6: failed TLS-ALPN-01 validation records failure and preserves both gen2 identities" "dr_before=$dr_before dr_after=$dr_after f_a=${dr_f_a:-0} f_b=${dr_f_b:-0} cur_a=$(read_current_generation_id "$state_dir/groups/$gid1/current") cur_b=$(read_current_generation_id "$state_dir/groups/$gid2/current")"
  fi

  # --- Phase 3d: SIGHUP reload preserves both gen2 identities -------------
  local pre_hup_sz=0
  pre_hup_sz="$(wc -c <"$work/tardi-drop-val.log" | tr -d '[:space:]')"
  kill -HUP "$a3_tardi_pid" 2>/dev/null || true
  local hup_wait=0 hup_seen=0
  while [ "$hup_wait" -lt 60 ]; do
    if tail -c "+$((pre_hup_sz + 1))" "$work/tardi-drop-val.log" 2>/dev/null | grep -q "configuration hot-reload applied"; then
      hup_seen=1; break
    fi
    hup_wait=$((hup_wait + 1)); sleep 0.1
  done
  if [ "$hup_seen" -eq 1 ] \
    && a6_wait_tardi_serving_sni "$main_port" "$h1" "$issuing_root" "$fp2_a" 20 \
    && a6_wait_tardi_serving_sni "$main_port" "$h2" "$issuing_root" "$fp2_b" 20; then
    ok "a6: SIGHUP reload preserves both gen2 SNI identities with no cross-host substitution"
  else
    bad "a6: SIGHUP reload preserves both gen2 SNI identities with no cross-host substitution" "hup_seen=$hup_seen $(log_summary tardi_log "$work/tardi-drop-val.log")"
  fi
  stop_tardi_a6

  # --- Phase 3e: SIGTERM cancellation mid-active TLS-ALPN-01 challenge ----
  rm -f "$state_dir/groups/$gid1/renewal.json" "$state_dir/groups/$gid2/renewal.json"
  a5_write_json "$bridge_ctrl" "{\"mode\":\"hold\",\"round\":4,\"hold_host\":\"$h1\",\"ready_path\":\"$work/b4-ready\",\"release_path\":\"$work/b4-release\",\"timeout_path\":\"$work/b4-timeout\",\"hold_timeout_s\":25}"
  a5_set_clock_offset "$clock_file" "$offset_due"
  start_tardi_a6 "cancel-active" "$state_dir" "${h1};${h2}" "tls-alpn-01" "false" "false"
  local cancel_ready=0 cancel_live=0
  if a6_wait_for_file "$work/b4-ready" 45; then
    cancel_ready=1
    if a6_probe_active_challenge_cert "$main_port" "$h1" "$work/cancel-alpha" >/dev/null; then
      cancel_live=1
    fi
  fi
  local cancel_pid="$a3_tardi_pid" cancel_rc=0 cancel_status=""
  a5_stop_pid_within_deadline "$cancel_pid" 5 "0" >/dev/null || cancel_rc=$?
  cancel_status="$a5_shutdown_status"
  a3_tardi_pid=""
  printf 'go\n' >"$work/b4-release"
  a5_write_json "$bridge_ctrl" '{"mode":"pass","round":0}'
  a5_set_clock_offset "$clock_file" "0"
  if [ "$cancel_ready" -eq 1 ] && [ "$cancel_live" -eq 1 ] && [ "$cancel_rc" -eq 0 ] \
    && [ "$(read_current_generation_id "$state_dir/groups/$gid1/current")" = "$gen2_a" ] \
    && [ "$(read_current_generation_id "$state_dir/groups/$gid2/current")" = "$gen2_b" ] \
    && [ ! -e "$state_dir/groups/$gid1/current.tmp" ] && [ ! -e "$state_dir/groups/$gid2/current.tmp" ]; then
    ok "a6: SIGTERM during active TLS-ALPN-01 challenge shuts down cleanly (<5s) with gen2 intact"
  else
    bad "a6: SIGTERM during active TLS-ALPN-01 challenge shuts down cleanly (<5s) with gen2 intact" "ready=$cancel_ready live=$cancel_live rc=$cancel_rc $cancel_status"
  fi

  # --- Phase 3e-expiry: Pending authz expires while held at shipping listener
  # Uses a fresh state_expiry dir with clock_offset=0 so orders.zig, the
  # TLS-ALPN registry expires_at, RFC 8737 notBefore/notAfter, and Pebble's
  # own wall clock all agree on real UTC time.
  local state_expiry="$work/state-expiry"
  mkdir -p "$state_expiry"
  chmod 0700 "$state_expiry"
  local exp_rw_before=0 exp_rw_after=0
  exp_rw_before="$(a5_proxy_stat "$proxy_stats" rewritten_authz_expires 2>/dev/null || echo 0)"
  a5_write_json "$proxy_ctrl" "{\"mode\":\"passthrough\",\"retry_after\":900,\"run_tag\":\"expiry\",\"rewrite_authz_expires_host\":\"$h1\",\"rewrite_authz_expires_in_s\":8,\"rewrite_authz_expires_offset_s\":0,\"strip_challenges_by_host\":{\"$h2\":[\"http-01\",\"tls-alpn-01\"]}}"
  a5_write_json "$bridge_ctrl" "{\"mode\":\"hold\",\"round\":5,\"hold_host\":\"$h1\",\"ready_path\":\"$work/b5-ready\",\"release_path\":\"$work/b5-release\",\"timeout_path\":\"$work/b5-timeout\",\"hold_timeout_s\":24}"
  a5_set_clock_offset "$clock_file" "0"
  start_tardi_a6 "expiry" "$state_expiry" "${h1};${h2}" "tls-alpn-01" "false" "false"
  local exp_ready=0 exp_live=0 exp_res="" exp_fp="" exp_id=""
  if a6_wait_for_file "$work/b5-ready" 45; then
    exp_ready=1
    if exp_res="$(a6_probe_active_challenge_cert "$main_port" "$h1" "$work/expiry-initial")"; then
      IFS=$'\t' read -r exp_fp exp_id <<<"$exp_res"
      a6_acme_id_digests+=("alpha expiry acmeIdentifier=$exp_id")
      if [ -n "$exp_fp" ] && [ "$exp_fp" != "$(printf '%s' "$fp2_a" | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')" ]; then
        exp_live=1
      fi
    fi
  fi
  if [ "$exp_ready" -eq 1 ] && [ "$exp_live" -eq 1 ]; then
    ok "a6: expiry test confirms exclusive acme-tls/1 challenge cert is initially selectable"
    check_no_cert_presented "a6: expiry test hides temp cert on ordinary h2 while held" "$main_port" "$h1" "$work/exp-neg-h2.out" "$work/exp-neg-h2.err" "h2" "-tls1_3" || true
    check_no_cert_presented "a6: expiry test rejects wrong SNI beta.a6.test with acme-tls/1" "$main_port" "$h2" "$work/exp-neg-beta.out" "$work/exp-neg-beta.err" "acme-tls/1" "-tls1_3" || true
    local exp_real_epoch=0 now_epoch=0 exp_wait_s=10
    exp_real_epoch="$(a5_proxy_stat "$proxy_stats" last_rewritten_expires_real_epoch 2>/dev/null || echo 0)"
    now_epoch="$(date +%s)"
    if [ "$exp_real_epoch" -gt "$now_epoch" ]; then
      exp_wait_s=$((exp_real_epoch - now_epoch + 2))
      [ "$exp_wait_s" -gt 16 ] && exp_wait_s=16
      [ "$exp_wait_s" -lt 2 ] && exp_wait_s=2
    fi
    sleep "$exp_wait_s"
    check_no_cert_presented "a6: expired active TLS-ALPN-01 challenge becomes unselectable while held" "$main_port" "$h1" "$work/expiry-after.out" "$work/expiry-after.err" "acme-tls/1" "-tls1_3" || true
  else
    bad "a6: expiry test confirms exclusive acme-tls/1 challenge cert is initially selectable" "ready=$exp_ready live=$exp_live $(log_summary tardi_log "$work/tardi-expiry.log")"
  fi
  a5_set_clock_offset "$clock_file" "0"
  printf 'go\n' >"$work/b5-release"
  a5_write_json "$bridge_ctrl" '{"mode":"pass","round":0}'
  a5_write_json "$proxy_ctrl" '{"mode":"passthrough","retry_after":900,"run_tag":"alpn"}'
  local exp_wait=0 exp_f_a=0 exp_cls_a=""
  while [ "$exp_wait" -lt 40 ]; do
    exp_f_a="$(a5_renewal_json_field "$state_expiry/groups/$gid1/renewal.json" failures)"
    exp_cls_a="$(a5_renewal_json_field "$state_expiry/groups/$gid1/renewal.json" last_failure_class)"
    [ "${exp_f_a:-0}" -ge 1 ] && break
    exp_wait=$((exp_wait + 1)); sleep 0.25
  done
  exp_rw_after="$(a5_proxy_stat "$proxy_stats" rewritten_authz_expires 2>/dev/null || echo 0)"
  if [ "$exp_rw_after" -gt "$exp_rw_before" ] && [ "${exp_f_a:-0}" -ge 1 ] \
    && [ ! -e "$state_expiry/groups/$gid1/current" ] \
    && [ "$(read_current_generation_id "$state_dir/groups/$gid1/current")" = "$gen2_a" ] \
    && [ "$(read_current_generation_id "$state_dir/groups/$gid2/current")" = "$gen2_b" ]; then
    ok "a6: expired TLS-ALPN-01 authz records failure (class=${exp_cls_a:-unknown}), commits nothing, and keeps gen2 intact"
  else
    bad "a6: expired TLS-ALPN-01 authz records failure, commits nothing, and keeps gen2 intact" "rw_before=$exp_rw_before rw_after=$exp_rw_after f_a=${exp_f_a:-0} cls=${exp_cls_a:-none} exp_cur=$([ -e "$state_expiry/groups/$gid1/current" ] && echo present || echo absent) cur_a=$(read_current_generation_id "$state_dir/groups/$gid1/current") cur_b=$(read_current_generation_id "$state_dir/groups/$gid2/current")"
  fi
  stop_tardi_a6

  # --- Phase 3f: Offline restart recovery (CA in outage mode) -------------
  a5_write_json "$proxy_ctrl" '{"mode":"outage","run_tag":"alpn"}'
  start_tardi_a6 "offline-restart" "$state_dir" "${h1};${h2}" "tls-alpn-01" "false" "false"
  if a6_wait_tardi_serving_sni "$main_port" "$h1" "$issuing_root" "$fp2_a" 80 \
    && a6_wait_tardi_serving_sni "$main_port" "$h2" "$issuing_root" "$fp2_b" 80; then
    ok "a6: offline restart during CA outage serves both gen2 identities unchanged"
  else
    bad "a6: offline restart during CA outage serves both gen2 identities unchanged" "restarted gateway did not serve both gen2 certs"
  fi
  check_no_cert_presented "a6: offline restart has no orphaned challenge cert after cancellation" "$main_port" "$h1" "$work/post-cancel-alpn.out" "$work/post-cancel-alpn.err" "acme-tls/1" "-tls1_3" || true
  stop_tardi_a6
  a5_write_json "$proxy_ctrl" '{"mode":"passthrough","retry_after":900,"run_tag":"alpn"}'

  # --- Phase 4a: Single-process dual-mode (http-01,tls-alpn-01) -----------
  local state_dual1="$work/state-dual1"
  mkdir -p "$state_dual1"
  chmod 0700 "$state_dual1"
  local d1_a_alpn_b d1_b_http_b d1_a_http_b d1_b_alpn_b
  d1_a_alpn_b="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h1}:tls-alpn-01")"
  d1_b_http_b="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h2}:http-01")"
  d1_a_http_b="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h1}:http-01")"
  d1_b_alpn_b="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h2}:tls-alpn-01")"
  a5_write_json "$proxy_ctrl" "{\"mode\":\"passthrough\",\"run_tag\":\"dual1\",\"strip_challenges_by_host\":{\"$h1\":[\"http-01\"]}}"
  a5_write_json "$http_tap_ctrl" "{\"mode\":\"hold\",\"round\":1,\"ready_path\":\"$work/d1-ready\",\"release_path\":\"$work/d1-release\",\"timeout_path\":\"$work/d1-timeout\",\"hold_timeout_s\":20}"
  start_tardi_a6 "dual-1" "$state_dual1" "${h1};${h2}" "http-01,tls-alpn-01" "true" "false"

  local d1_ready=0 d1_host="" d1_path=""
  if a6_wait_for_file "$work/d1-ready" 45; then
    d1_ready=1
    IFS=$'\t' read -r d1_host d1_path <"$work/d1-ready"
    local d1_good_code d1_wrong_host_code d1_wrong_tok_code d1_pre_redir_code
    d1_good_code="$(curl -s --max-time 2 -o "$work/d1-good.body" -w '%{http_code}' -H "Host: ${h2}" "http://127.0.0.1:${http01_tardi_port}${d1_path}" || echo "")"
    d1_wrong_host_code="$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' -H "Host: ${h1}" "http://127.0.0.1:${http01_tardi_port}${d1_path}" || echo "")"
    d1_wrong_tok_code="$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' -H "Host: ${h2}" "http://127.0.0.1:${http01_tardi_port}/.well-known/acme-challenge/nonexistent-token-a6" || echo "")"
    d1_pre_redir_code="$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' -H "Host: ${h2}" "http://127.0.0.1:${http01_tardi_port}/some/page" || echo "")"
    if [ "$d1_host" = "$h2" ] && [ "$d1_good_code" = "200" ] && [ "$d1_wrong_host_code" = "404" ] && [ "$d1_wrong_tok_code" = "404" ] && [ "$d1_pre_redir_code" = "404" ]; then
      ok "a6: dual-mode active HTTP-01 isolates host/token and defers redirect until publication"
    else
      bad "a6: dual-mode active HTTP-01 isolates host/token and defers redirect until publication" "host=$d1_host good=$d1_good_code wrong_host=$d1_wrong_host_code wrong_tok=$d1_wrong_tok_code pre_redir=$d1_pre_redir_code"
    fi
    printf 'go\n' >"$work/d1-release"
  else
    bad "a6: dual-mode active HTTP-01 isolates host/token and defers redirect until publication" "timed out waiting for beta HTTP-01 hold"
  fi
  a5_write_json "$http_tap_ctrl" '{"mode":"pass","round":0}'

  if [ "$d1_ready" -eq 1 ] && a6_wait_for_cert "$state_dual1" "$gid1" 45 && a6_wait_for_cert "$state_dual1" "$gid2" 45; then
    local d1_a_alpn_a d1_b_http_a d1_a_http_a d1_b_alpn_a
    d1_a_alpn_a="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h1}:tls-alpn-01")"
    d1_b_http_a="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h2}:http-01")"
    d1_a_http_a="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h1}:http-01")"
    d1_b_alpn_a="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h2}:tls-alpn-01")"
    if [ "$((d1_a_alpn_a - d1_a_alpn_b))" -ge 1 ] && [ "$((d1_b_http_a - d1_b_http_b))" -ge 1 ] \
      && [ "$((d1_a_http_a - d1_a_http_b))" -eq 0 ] && [ "$((d1_b_alpn_a - d1_b_alpn_b))" -eq 0 ]; then
      ok "a6: single-process dual-mode (http-01,tls-alpn-01) issued alpha via tls-alpn-01 and beta via http-01"
    else
      bad "a6: single-process dual-mode (http-01,tls-alpn-01) issued alpha via tls-alpn-01 and beta via http-01" "deltas a_alpn=$((d1_a_alpn_a - d1_a_alpn_b)) b_http=$((d1_b_http_a - d1_b_http_b)) a_http=$((d1_a_http_a - d1_a_http_b)) b_alpn=$((d1_b_alpn_a - d1_b_alpn_b))"
    fi
    local d1_redir_code d1_redir_loc
    d1_redir_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: ${h2}" "http://127.0.0.1:${http01_tardi_port}/some/page" || echo "")"
    d1_redir_loc="$(curl -s -D - -o /dev/null -H "Host: ${h2}" "http://127.0.0.1:${http01_tardi_port}/some/page" | awk 'tolower($1)=="location:"{print $2}' | tr -d '\r\n')"
    check_https_redirect "a6: dual-mode ordinary HTTP request redirects after publication" "$d1_redir_code" "$d1_redir_loc" "https://${h2}:${main_port}/some/page" || true
  else
    bad "a6: single-process dual-mode (http-01,tls-alpn-01) issuance" "timed out waiting for dual-mode certificates"
  fi
  local d1_gen_a="" d1_gen_b=""
  d1_gen_a="$(read_current_generation_id "$state_dual1/groups/$gid1/current" 2>/dev/null || echo "")"
  d1_gen_b="$(read_current_generation_id "$state_dual1/groups/$gid2/current" 2>/dev/null || echo "")"
  stop_tardi_a6

  # --- Phase 4b: Reverse dual-mode preference (tls-alpn-01,http-01) -------
  local state_dual2="$work/state-dual2"
  mkdir -p "$state_dual2"
  chmod 0700 "$state_dual2"
  local d2_a_alpn_b d2_b_http_b d2_a_http_b d2_b_alpn_b
  d2_a_alpn_b="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h1}:tls-alpn-01")"
  d2_b_http_b="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h2}:http-01")"
  d2_a_http_b="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h1}:http-01")"
  d2_b_alpn_b="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h2}:tls-alpn-01")"
  a5_write_json "$proxy_ctrl" "{\"mode\":\"passthrough\",\"run_tag\":\"dual2\",\"strip_challenges_by_host\":{\"$h2\":[\"tls-alpn-01\"]}}"
  start_tardi_a6 "dual-2" "$state_dual2" "${h1};${h2}" "tls-alpn-01,http-01" "false" "false"

  if a6_wait_for_cert "$state_dual2" "$gid1" 45 && a6_wait_for_cert "$state_dual2" "$gid2" 45; then
    local d2_a_alpn_a d2_b_http_a d2_a_http_a d2_b_alpn_a
    d2_a_alpn_a="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h1}:tls-alpn-01")"
    d2_b_http_a="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h2}:http-01")"
    d2_a_http_a="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h1}:http-01")"
    d2_b_alpn_a="$(a6_proxy_challenge_ack_count "$proxy_stats" "${h2}:tls-alpn-01")"
    if [ "$((d2_a_alpn_a - d2_a_alpn_b))" -ge 1 ] && [ "$((d2_b_http_a - d2_b_http_b))" -ge 1 ] \
      && [ "$((d2_a_http_a - d2_a_http_b))" -eq 0 ] && [ "$((d2_b_alpn_a - d2_b_alpn_b))" -eq 0 ]; then
      ok "a6: reverse dual-mode (tls-alpn-01,http-01) prefers tls-alpn-01 for alpha and uses http-01 for beta"
    else
      bad "a6: reverse dual-mode (tls-alpn-01,http-01) prefers tls-alpn-01 for alpha and uses http-01 for beta" "deltas a_alpn=$((d2_a_alpn_a - d2_a_alpn_b)) b_http=$((d2_b_http_a - d2_b_http_b)) a_http=$((d2_a_http_a - d2_a_http_b)) b_alpn=$((d2_b_alpn_a - d2_b_alpn_b))"
    fi
  else
    bad "a6: reverse dual-mode (tls-alpn-01,http-01) issuance" "timed out waiting for certificates"
  fi
  local d2_gen_a="" d2_gen_b=""
  d2_gen_a="$(read_current_generation_id "$state_dual2/groups/$gid1/current" 2>/dev/null || echo "")"
  d2_gen_b="$(read_current_generation_id "$state_dual2/groups/$gid2/current" 2>/dev/null || echo "")"
  stop_tardi_a6
  a5_write_json "$proxy_ctrl" '{"mode":"passthrough","retry_after":900,"run_tag":"http01"}'

  # --- Phase 5: Separate HTTP-01-only regression + redirect exemption -----
  local state_http01="$work/state-http01"
  mkdir -p "$state_http01"
  chmod 0700 "$state_http01"
  start_tardi_a6 "http01-only" "$state_http01" "$h_http" "http-01" "true" "false"
  if a6_wait_for_cert "$state_http01" "$gid_http" 45; then
    ok "a6: HTTP-01-only regression remains functional with HTTPS redirect enabled"
  else
    bad "a6: HTTP-01-only regression remains functional with HTTPS redirect enabled" "timed out waiting for gamma.a6.test certificate; $(log_summary tardi_log "$work/tardi-http01-only.log")"
  fi
  local redir_code redir_loc
  redir_code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: ${h_http}" "http://127.0.0.1:${http01_tardi_port}/some/page" || echo "")"
  redir_loc="$(curl -s -D - -o /dev/null -H "Host: ${h_http}" "http://127.0.0.1:${http01_tardi_port}/some/page" | awk 'tolower($1)=="location:"{print $2}' | tr -d '\r\n')"
  check_https_redirect "a6: ordinary HTTP request redirects to HTTPS" "$redir_code" "$redir_loc" "https://${h_http}:${main_port}/some/page" || true
  local gamma_gen=""
  gamma_gen="$(read_current_generation_id "$state_http01/groups/$gid_http/current" 2>/dev/null || echo "")"
  stop_tardi_a6

  # --- Phase 6: Strict secret-redaction scan across ALL logs & metrics ----
  local -a a6_secrets=(
    "alpn account key=$(private_key_secret_sample "$state_dir/account.key" || true)"
    "alpha gen1 leaf key=$gen1_a_key_sample"
    "beta gen1 leaf key=$gen1_b_key_sample"
    "alpha gen2 leaf key=$(private_key_secret_sample "$state_dir/groups/$gid1/generations/$gen2_a/leaf.key" || true)"
    "beta gen2 leaf key=$(private_key_secret_sample "$state_dir/groups/$gid2/generations/$gen2_b/leaf.key" || true)"
    "expiry account key=$(private_key_secret_sample "$state_expiry/account.key" || true)"
    "dual1 account key=$(private_key_secret_sample "$state_dual1/account.key" || true)"
    "dual1 alpha leaf key=$(private_key_secret_sample "$state_dual1/groups/$gid1/generations/$d1_gen_a/leaf.key" || true)"
    "dual1 beta leaf key=$(private_key_secret_sample "$state_dual1/groups/$gid2/generations/$d1_gen_b/leaf.key" || true)"
    "dual2 account key=$(private_key_secret_sample "$state_dual2/account.key" || true)"
    "dual2 alpha leaf key=$(private_key_secret_sample "$state_dual2/groups/$gid1/generations/$d2_gen_a/leaf.key" || true)"
    "dual2 beta leaf key=$(private_key_secret_sample "$state_dual2/groups/$gid2/generations/$d2_gen_b/leaf.key" || true)"
    "http01 account key=$(private_key_secret_sample "$state_http01/account.key" || true)"
    "gamma leaf key=$(private_key_secret_sample "$state_http01/groups/$gid_http/generations/$gamma_gen/leaf.key" || true)"
  )
  local dentry
  for dentry in "${a6_acme_id_digests[@]+"${a6_acme_id_digests[@]}"}"; do
    a6_secrets+=("$dentry")
  done
  local thumb_alpn="" thumb_exp="" thumb_d1="" thumb_d2="" thumb_h=""
  thumb_alpn="$(compute_es256_jwk_thumbprint "$state_dir/account.key" 2>/dev/null || echo "")"
  thumb_exp="$(compute_es256_jwk_thumbprint "$state_expiry/account.key" 2>/dev/null || echo "")"
  thumb_d1="$(compute_es256_jwk_thumbprint "$state_dual1/account.key" 2>/dev/null || echo "")"
  thumb_d2="$(compute_es256_jwk_thumbprint "$state_dual2/account.key" 2>/dev/null || echo "")"
  thumb_h="$(compute_es256_jwk_thumbprint "$state_http01/account.key" 2>/dev/null || echo "")"
  local alpn_tok_count=0 alpn_a_n=0 alpn_b_n=0 d1_a_n=0 d2_a_n=0
  if [ -r "$a6_token_file" ]; then
    while IFS=$'\t' read -r rtag thost ttype ttok; do
      [ -n "$ttok" ] || continue
      if [ "$ttype" = "tls-alpn-01" ]; then
        alpn_tok_count=$((alpn_tok_count + 1))
        local rthumb=""
        case "$rtag" in
          alpn)
            rthumb="$thumb_alpn"
            [ "$thost" = "$h1" ] && alpn_a_n=$((alpn_a_n + 1))
            [ "$thost" = "$h2" ] && alpn_b_n=$((alpn_b_n + 1))
            ;;
          expiry)
            rthumb="$thumb_exp"
            ;;
          dual1)
            rthumb="$thumb_d1"
            [ "$thost" = "$h1" ] && d1_a_n=$((d1_a_n + 1))
            ;;
          dual2)
            rthumb="$thumb_d2"
            [ "$thost" = "$h1" ] && d2_a_n=$((d2_a_n + 1))
            ;;
          http01)
            rthumb="$thumb_h"
            ;;
        esac
        a6_secrets+=("tls-alpn-01 token ${rtag} ${alpn_tok_count}=$ttok")
        a6_secrets+=("tls-alpn-01 key_auth ${rtag} ${alpn_tok_count}=${rthumb:+${ttok}.${rthumb}}")
      fi
    done < <(sort -u "$a6_token_file")
  fi
  [ "$alpn_a_n" -ge 1 ] || a6_secrets+=("tls-alpn-01 captured alpn alpha tokens=")
  [ "$alpn_b_n" -ge 1 ] || a6_secrets+=("tls-alpn-01 captured alpn beta tokens=")
  [ "$d1_a_n" -ge 1 ] || a6_secrets+=("tls-alpn-01 captured dual1 alpha tokens=")
  [ "$d2_a_n" -ge 1 ] || a6_secrets+=("tls-alpn-01 captured dual2 alpha tokens=")
  local tok_count=0
  if [ -r "$http_tap_log" ]; then
    while IFS=$'\t' read -r thost tpath _tstat; do
      case "$tpath" in
        /.well-known/acme-challenge/*)
          local tok="${tpath##*/}"
          [ -n "$tok" ] || continue
          tok_count=$((tok_count + 1))
          a6_secrets+=("http01 token $tok_count=$tok")
          [ "$thost" = "$h2" ] && a6_secrets+=("dual1 beta key_auth $tok_count=${thumb_d1:+${tok}.${thumb_d1}}")
          [ "$thost" = "$h2" ] && a6_secrets+=("dual2 beta key_auth $tok_count=${thumb_d2:+${tok}.${thumb_d2}}")
          [ "$thost" = "$h_http" ] && a6_secrets+=("gamma key_auth $tok_count=${thumb_h:+${tok}.${thumb_h}}")
          ;;
      esac
    done < <(sort -u "$http_tap_log")
  fi
  if [ "$tok_count" -eq 0 ]; then
    a6_secrets+=("http01 captured tokens=")
  fi
  check_logs_for_secrets \
    "a6: all gateway logs and metrics leak no keys, tokens, key authorizations, or acmeIdentifier digests" \
    "${a6_secrets[@]}" \
    -- "${all_a6_logs[@]}"
}

# Isolated subshell entrypoint for run_mode_subprocess so parent-shell
# variables (mode, pass, fail, result_rows) stay untouched across submodes.
run_mode_isolated() {
  local submode="$1" started_at="$2"
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  reset_cleanup_globals
  mode="$submode"
  pass=0
  fail=0
  result_rows=()
  "run_${submode}"
  write_results "$started_at"
}

# Run one mode inside an isolated subprocess with its own EXIT/INT/TERM trap
# so resources and globals from one mode can never leak into or lose cleanup
# ownership to another mode (even on early return or crash).
run_mode_subprocess() {
  local submode="$1" started_at="$2" sub_rc=0
  local sub_json="$results_dir/$submode-results.json"
  local sub_junit="$results_dir/$submode-results.junit.xml"
  local expected_sha=""
  expected_sha="$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)"

  # Remove any stale submode result files before launch so a subprocess that
  # crashes before writing results can never cause stale passes to be ingested.
  if [ -e "$sub_json" ] || [ -L "$sub_json" ]; then
    if ! rm -f -- "$sub_json" 2>/dev/null || [ -e "$sub_json" ] || [ -L "$sub_json" ]; then
      if [ "$submode" = "a4" ] || [ "$submode" = "a5" ] || [ "$submode" = "a6" ]; then
        set_mode_h3_evidence "$submode" "failed" "$submode submode results could not be cleared before launch"
      fi
      bad "$submode: mode aggregation" "failed to remove stale submode results JSON before launch"
      return 1
    fi
  fi
  if [ -e "$sub_junit" ] || [ -L "$sub_junit" ]; then
    if ! rm -f -- "$sub_junit" 2>/dev/null || [ -e "$sub_junit" ] || [ -L "$sub_junit" ]; then
      if [ "$submode" = "a4" ] || [ "$submode" = "a5" ] || [ "$submode" = "a6" ]; then
        set_mode_h3_evidence "$submode" "failed" "$submode submode results could not be cleared before launch"
      fi
      bad "$submode: mode aggregation" "failed to remove stale submode results JUnit before launch"
      return 1
    fi
  fi

  (run_mode_isolated "$submode" "$started_at") || sub_rc=$?

  if [ -L "$sub_json" ] || [ ! -f "$sub_json" ] || [ ! -r "$sub_json" ]; then
    if [ "$submode" = "a4" ] || [ "$submode" = "a5" ] || [ "$submode" = "a6" ]; then
      set_mode_h3_evidence "$submode" "failed" "$submode submode results missing or invalid"
    fi
    bad "$submode: mode execution" "subprocess exited without fresh regular results JSON (rc=$sub_rc)"
    return 1
  fi

  local h3_meta_tmp="" build_meta_tmp=""
  h3_meta_tmp="$(mktemp)"
  build_meta_tmp="$(mktemp)"
  local row_lines="" parse_rc=0
  row_lines="$(python3 - "$sub_json" "$submode" "$expected_sha" "$started_at" "$h3_meta_tmp" "$build_meta_tmp" <<'PY'
import json, sys
path, want_mode, want_sha, want_started, h3_out_path, build_out_path = sys.argv[1:7]
ALLOWED_H3_STATUSES = {
    "not_applicable",
    "enabled_pending",
    "missing_required",
    "unavailable_no_h3_curl",
    "verified",
    "failed",
}
try:
    data = json.load(open(path, "r"))
except Exception:
    print("ERR:invalid_json", file=sys.stderr)
    sys.exit(1)
if not isinstance(data, dict):
    print("ERR:not_object", file=sys.stderr)
    sys.exit(1)
if data.get("mode") != want_mode:
    print("ERR:mode_mismatch", file=sys.stderr)
    sys.exit(1)
if data.get("source_sha") != want_sha:
    print("ERR:source_sha_mismatch", file=sys.stderr)
    sys.exit(1)
if data.get("started_at") != want_started:
    print("ERR:started_at_mismatch", file=sys.stderr)
    sys.exit(1)
h3_present = "h3_evidence" in data
if want_mode in ("a4", "a5", "a6") and not h3_present:
    print("ERR:missing_h3_evidence", file=sys.stderr)
    sys.exit(1)
if h3_present:
    h3 = data.get("h3_evidence")
    if not isinstance(h3, dict):
        print("ERR:invalid_h3_evidence", file=sys.stderr)
        sys.exit(1)
    h3_status = h3.get("status")
    h3_detail = h3.get("detail")
    if not isinstance(h3_status, str) or h3_status not in ALLOWED_H3_STATUSES:
        print("ERR:invalid_h3_status", file=sys.stderr)
        sys.exit(1)
    if not isinstance(h3_detail, str):
        print("ERR:invalid_h3_detail", file=sys.stderr)
        sys.exit(1)
    if want_mode in ("a4", "a5", "a6"):
        with open(h3_out_path, "w") as hf:
            json.dump({"status": h3_status, "detail": h3_detail}, hf)
cases = data.get("cases")
if not isinstance(cases, list) or len(cases) == 0:
    print("ERR:empty_or_invalid_cases", file=sys.stderr)
    sys.exit(1)
pass_count = 0
fail_count = 0
out_rows = []
for c in cases:
    if not isinstance(c, dict):
        print("ERR:invalid_case_entry", file=sys.stderr)
        sys.exit(1)
    name = c.get("name")
    status = c.get("status")
    detail = c.get("detail", "")
    if not isinstance(name, str) or not name.strip():
        print("ERR:empty_case_name", file=sys.stderr)
        sys.exit(1)
    if status not in ("pass", "fail"):
        print("ERR:invalid_case_status", file=sys.stderr)
        sys.exit(1)
    if status == "pass":
        pass_count += 1
    else:
        fail_count += 1
    safe_name = name.replace("\t", " ").replace("\n", " ")
    safe_detail = str(detail).replace("\t", " ").replace("\n", " ")
    out_rows.append(f"{safe_name}\t{status}\t{safe_detail}")
want_pass = data.get("pass")
want_fail = data.get("fail")
if not isinstance(want_pass, int) or isinstance(want_pass, bool) or not isinstance(want_fail, int) or isinstance(want_fail, bool):
    print("ERR:invalid_totals_type", file=sys.stderr)
    sys.exit(1)
if want_pass != pass_count or want_fail != fail_count:
    print("ERR:totals_mismatch", file=sys.stderr)
    sys.exit(1)
want_outcome = "pass" if fail_count == 0 else "fail"
if data.get("outcome") != want_outcome:
    print("ERR:outcome_mismatch", file=sys.stderr)
    sys.exit(1)
with open(build_out_path, "w") as bf:
    json.dump(
        {
            "profile": data.get("profile", "unknown"),
            "acme_experimental": data.get("acme_experimental"),
            "renewal_test_hook": data.get("renewal_test_hook"),
        },
        bf,
    )
for row in out_rows:
    print(row)
PY
)" || parse_rc=$?
  if [ "$parse_rc" -ne 0 ] || [ -z "$row_lines" ]; then
    rm -f -- "$h3_meta_tmp" "$build_meta_tmp"
    if [ "$submode" = "a4" ] || [ "$submode" = "a5" ] || [ "$submode" = "a6" ]; then
      set_mode_h3_evidence "$submode" "failed" "$submode submode results failed validation"
    fi
    bad "$submode: mode aggregation" "submode results JSON failed freshness/consistency validation"
    return 1
  fi
  local sub_profile="" sub_exp="" sub_hook=""
  if [ -s "$build_meta_tmp" ]; then
    sub_profile="$(python3 -c 'import json,sys; v=json.load(open(sys.argv[1])).get("profile"); print(v if isinstance(v,str) else "unknown")' "$build_meta_tmp" 2>/dev/null || echo unknown)"
    sub_exp="$(python3 -c 'import json,sys; v=json.load(open(sys.argv[1])).get("acme_experimental"); print("true" if v is True else ("false" if v is False else "null"))' "$build_meta_tmp" 2>/dev/null || echo null)"
    sub_hook="$(python3 -c 'import json,sys; v=json.load(open(sys.argv[1])).get("renewal_test_hook"); print("true" if v is True else ("false" if v is False else "null"))' "$build_meta_tmp" 2>/dev/null || echo null)"
    if [ "$tardi_profile" = "unknown" ] || [ "$tardi_profile" = "$sub_profile" ]; then
      tardi_profile="$sub_profile"
    else
      tardi_profile="mixed"
    fi
    if [ "$sub_exp" = "true" ]; then
      tardi_acme_experimental="true"
    elif [ "$sub_exp" = "false" ] && [ "$tardi_acme_experimental" = "null" ]; then
      tardi_acme_experimental="false"
    fi
    if [ "$sub_hook" = "true" ]; then
      tardi_renewal_test_hook="true"
    elif [ "$sub_hook" = "false" ] && [ "$tardi_renewal_test_hook" = "null" ]; then
      tardi_renewal_test_hook="false"
    fi
  fi
  rm -f -- "$build_meta_tmp"
  if [ "$submode" = "a4" ] || [ "$submode" = "a5" ] || [ "$submode" = "a6" ]; then
    local parsed_h3_status="" parsed_h3_detail="" h3_read_rc=0
    parsed_h3_status="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["status"])' "$h3_meta_tmp" 2>/dev/null)" || h3_read_rc=$?
    if [ "$h3_read_rc" -eq 0 ]; then
      parsed_h3_detail="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["detail"], end="")' "$h3_meta_tmp" 2>/dev/null)" || h3_read_rc=$?
    fi
    rm -f -- "$h3_meta_tmp"
    if [ "$h3_read_rc" -ne 0 ] || [ -z "$parsed_h3_status" ]; then
      set_mode_h3_evidence "$submode" "failed" "$submode h3_evidence could not be extracted"
      bad "$submode: mode aggregation" "failed to read validated h3_evidence from $submode results JSON"
      return 1
    fi
    set_mode_h3_evidence "$submode" "$parsed_h3_status" "$parsed_h3_detail"
    h3_evidence_status="$parsed_h3_status"
    h3_evidence_detail="$parsed_h3_detail"
  else
    rm -f -- "$h3_meta_tmp"
  fi
  while IFS=$'\t' read -r r_name r_status r_detail; do
    if [ "$r_status" = "pass" ]; then
      pass=$((pass + 1))
    else
      fail=$((fail + 1))
    fi
    result_rows+=("$r_name"$'\t'"$r_status"$'\t'"$r_detail")
  done <<<"$row_lines"
  if [ "$sub_rc" -ne 0 ]; then
    bad "$submode: mode execution" "subprocess exited nonzero (rc=$sub_rc)"
    return 1
  fi
}

run_all_modes() {
  local started_at="$1" submode
  for submode in a3 a4 a5 a6; do
    run_mode_subprocess "$submode" "$started_at" || true
  done
}

if [ "${ACME_INTEROP_SOURCE_ONLY:-0}" != "1" ]; then
  # Prevent core dumps that could retain private keys, nonces, or tokens.
  ulimit -c 0 2>/dev/null || true
  started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  case "$mode" in
    a3) run_a3 ;;
    a4) run_a4 ;;
    a5) run_a5 ;;
    a6) run_a6 ;;
    all) run_all_modes "$started_at" ;;
  esac

  echo "acme local-CA interop ($mode): $pass passed, $fail failed"
  write_results "$started_at"
  [ "$fail" -eq 0 ]
fi
