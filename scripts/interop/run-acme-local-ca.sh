#!/usr/bin/env bash
# Independent local-CA shipping-gateway ACME acceptance harness (#941).
#
# Drives the real `tardi run` binary (built with `-Dacme-experimental`,
# general TLS profile) through a genuinely independent RFC 8555 server --
# the upstream Pebble test CA, pinned by digest and run as a *separate
# process* (a Docker container) -- rather than any in-tree Zig CA logic.
# `src/acme/fake_ca.zig` and `src/acme/live_ca_server.zig` are never used
# here: those back the existing component/composition suites
# (`src/acme/orders_tests.zig`, `src/acme/live_http01_tests.zig`,
# `tests/integration.zig`'s `acme-experimental` cases), which this harness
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
# Modes: a3, a4, a5, a6, all. Only `a3` is implemented today (#941's
# agreed first increment); `a4`/`a5`/`a6` are explicit, non-silent
# "not yet available" gates -- running them (directly or via `all`)
# reports FAIL and exits nonzero rather than reporting a false pass or
# being silently skipped. See `docs/ACME_AUTOMATIC_HTTPS.md` and the
# tracking issues (#833 a3, #834 a4, #835 a5, #940 a6, #837 release gate)
# for what each mode is meant to eventually cover; the top of this file's
# companion PR description records exactly what #941 deferred out of this
# first increment (CI wiring, the full adversarial/fault-injection matrix,
# multi-renewal A5 evidence, and TLS-ALPN-01 A6). This PR intentionally
# does not close #941 -- see the PR body for the reconciled scope.
#
# usage: scripts/interop/run-acme-local-ca.sh <a3|a4|a5|a6|all>
#   TARDI_BIN                 gateway binary (default zig-out/bin/tardi;
#                              must be built with -Dacme-experimental)
#   PEBBLE_IMAGE               pinned Pebble image reference (default below)
#   ACME_INTEROP_RESULTS_DIR   where JSON/JUnit evidence is written
#                              (default <repo>/.zig-cache/acme-interop)
#   KEEP_LOGS=1                keep only explicitly safe generated metadata
#                              (a3.conf and build.log); raw HTTP/TLS/CA
#                              outputs, credential-bearing state, tap logs,
#                              private keys, and process logs are always
#                              deleted on exit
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

# Script-scoped (not `local`, since `cleanup` below runs from the top-level
# EXIT trap, after any mode function has already returned): the active a3
# work dir, Pebble container name, and the gateway/tap PIDs, if any are
# currently up.
a3_work=""
a3_pebble_name=""
a3_extract_name=""
a3_tardi_pid=""
a3_tap_pid=""
cleanup() {
  [ -n "$a3_tardi_pid" ] && kill "$a3_tardi_pid" 2>/dev/null
  [ -n "$a3_tap_pid" ] && kill "$a3_tap_pid" 2>/dev/null
  [ -n "$a3_extract_name" ] && docker rm -f "$a3_extract_name" >/dev/null 2>&1
  [ -n "$a3_pebble_name" ] && docker rm -f "$a3_pebble_name" >/dev/null 2>&1
  wait 2>/dev/null
  if [ -n "$a3_work" ]; then
    if [ "${KEEP_LOGS:-0}" = 1 ]; then
      # Allowlist-only retention: never retain raw HTTP/TLS/CA outputs,
      # credential-bearing state, tap captures, private keys, or process logs
      # even when KEEP_LOGS=1 is requested.
      local entry base
      for entry in "$a3_work"/* "$a3_work"/.[!.]* "$a3_work"/..?*; do
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        base="${entry##*/}"
        case "$base" in
          build.log | a3.conf) ;;
          *) rm -rf -- "$entry" ;;
        esac
      done
      echo "a3 work dir kept (only safe metadata retained): $a3_work"
    else
      rm -rf "$a3_work"
    fi
  fi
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
  {
    printf '{\n'
    printf '  "schema_version": 1,\n'
    printf '  "mode": "%s",\n' "$mode"
    printf '  "outcome": "%s",\n' "$outcome"
    printf '  "source_sha": "%s",\n' "$sha"
    printf '  "pebble_image": "%s",\n' "$pebble_image"
    printf '  "zig_version": "%s",\n' "$zig_v"
    printf '  "os": "%s",\n' "$os_name"
    printf '  "started_at": "%s",\n' "$started_at"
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
    [ -n "$value" ] || continue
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
# Sets global `a3_tap_pid` to the background python3 PID.
start_http01_tap() {
  local listen_host="$1" listen_port="$2" backend_port="$3"
  local log_path="$4" hold_host="$5" ready_path="$6" release_path="$7" timeout_path="$8"
  local reject_mode_path="$9" reject_log_path="${10}" reject_ready_path="${11}" reject_release_path="${12}" reject_timeout_path="${13}"
  local hold_timeout_s="${14:-10}" tap_out="${15}" tap_err="${16}"
  python3 - "$listen_host" "$listen_port" "$backend_port" "$log_path" "$hold_host" \
    "$ready_path" "$release_path" "$timeout_path" \
    "$reject_mode_path" "$reject_log_path" "$reject_ready_path" "$reject_release_path" "$reject_timeout_path" \
    "$hold_timeout_s" \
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
) = sys.argv[1:15]
listen_port = int(listen_port)
backend_port = int(backend_port)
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
        if host_only == hold_host and self.path.startswith("/.well-known/acme-challenge/"):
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
                    with open(log_path, "a") as f:
                        f.write(f"{host_hdr}\t{self.path}\ttimeout504\n")
                return
        with log_lock:
            with open(log_path, "a") as f:
                f.write(f"{host_hdr}\t{self.path}\tforwarded\n")
        self._forward(host_hdr)

    def _forward(self, host_hdr):
        try:
            s = socket.create_connection(("127.0.0.1", backend_port), timeout=5)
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
  # wherever TARDI_BIN points) could be stale, or built without
  # -Dacme-experimental, while this JSON evidence still records the
  # current `git rev-parse HEAD`. The default path always rebuilds from
  # the current worktree; a TARDI_BIN override is assumed to be a
  # deliberately prepared artifact, so it skips the rebuild but is still
  # required to prove its own commit/acme-experimental provenance below.
  if [ -z "${TARDI_BIN:-}" ]; then
    if ! (cd "$root" && with_timeout 180 zig build -Dacme-experimental) >"$work/build.log" 2>&1; then
      bad "a3: prerequisites" "bounded experimental build failed or timed out: $(tail -20 "$work/build.log")"
      return
    fi
  fi
  if [ ! -x "$tardi" ]; then
    bad "a3: prerequisites" "gateway binary not found/executable at $tardi -- build with: zig build -Dacme-experimental"
    return
  fi
  local head_sha version_out
  head_sha="$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)"
  version_out="$("$tardi" version 2>/dev/null)"
  case "$version_out" in
    *"commit=${head_sha}"*"acme-experimental=true"*) ;;
    *)
      bad "a3: prerequisites" "$tardi does not prove it was built from this commit with -Dacme-experimental (tardi version: '${version_out}'; expected commit=${head_sha} and acme-experimental=true); set TARDI_BIN to a binary built from this exact commit with -Dacme-experimental, or unset TARDI_BIN to let this harness build one"
      return
      ;;
  esac
  ok "a3: the gateway binary under test is independently confirmed to be built from this exact commit with -Dacme-experimental"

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
      if openssl verify -CAfile "$work/pebble-issuing-root.pem" -untrusted "$work/chain-h1-1.pem" "$work/chain-h1-0.pem" 2>"$work/verify.err" | grep -q ': OK$'; then
        ok "a3: served certificate chain independently verifies against the real CA's fetched issuing root"
      else
        bad "a3: served certificate chain independently verifies against the real CA's fetched issuing root" "$(cat "$work/verify.err")"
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

run_a4() { skip_mode "a4: certificate publication/rotation/recovery" "not yet implemented by this harness (#941 first increment is a3-only; see the PR body for the deferred scope)"; }
run_a5() { skip_mode "a5: successive live renewal, restart and fault evidence" "not yet implemented by this harness (#941 first increment is a3-only; see the PR body for the deferred scope)"; }
run_a6() { skip_mode "a6: TLS-ALPN-01 interoperability" "not available: #938/#939/#940 (RFC 8737 challenge certs and ClientHello selector) have not landed yet"; }

if [ "${ACME_INTEROP_SOURCE_ONLY:-0}" != "1" ]; then
  started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  case "$mode" in
    a3) run_a3 ;;
    a4) run_a4 ;;
    a5) run_a5 ;;
    a6) run_a6 ;;
    all)
      run_a3
      run_a4
      run_a5
      run_a6
      ;;
  esac

  echo "acme local-CA interop ($mode): $pass passed, $fail failed"
  write_results "$started_at"
  [ "$fail" -eq 0 ]
fi
