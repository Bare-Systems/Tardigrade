#!/usr/bin/env bash
# Installs a pinned, HTTP/3-capable static curl binary for CI runs of
# scripts/interop/run-acme-local-ca.sh. Kept inside scripts/interop/, the
# audited external-peer boundary (scripts/audit-dependencies.sh), so peer
# implementation details never leak into workflows or shipping build files.
#
# Verifies the release archive SHA-256 and checks the extracted binary SHA-256
# before ever executing it, rejects symlinks, asserts `curl --version`
# advertises HTTP3, and checks that OpenSSL/GnuTLS certificate inspection
# (`%{certs}`) is supported (required by check_h3_identity_healthz in
# run-acme-local-ca.sh).
#
# Exports CURL=<path> to $GITHUB_ENV when running in GitHub Actions, and prints
# the installed executable path on stdout.
set -euo pipefail

readonly CURL_VERSION="8.24.0"
readonly CURL_RELEASE_BASE="https://github.com/stunnel/static-curl/releases/download/${CURL_VERSION}"
readonly CURL_ARCHIVE_NAME="curl-linux-x86_64-musl-${CURL_VERSION}.tar.xz"
readonly CURL_ARCHIVE_SHA256="baedef270fcafd7aa5cbf45a53848ac50d8ad26478a205bc1eb5c0c79155b7a6"
readonly CURL_BINARY_SHA256="1163713151c5c50a9c0bca1dfc3d9a1789d84fd99177ef81c94fbc6a1b1a885c"

sha256_file() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{print $1}'
  else
    echo "error: sha256sum (or shasum) is required" >&2
    return 1
  fi
}

verify_binary() {
  local path="$1"
  if [ -L "$path" ]; then
    echo "error: refusing symlinked binary path $path" >&2
    return 1
  fi
  [ -f "$path" ] || return 1
  [ -x "$path" ] || return 1

  # Hash verification MUST happen before executing the binary.
  local actual_sha=""
  actual_sha="$(sha256_file "$path")" || return 1
  if [ "$actual_sha" != "$CURL_BINARY_SHA256" ]; then
    echo "error: $path SHA-256 mismatch (got $actual_sha, want $CURL_BINARY_SHA256)" >&2
    return 1
  fi

  local version_out=""
  version_out="$("$path" --version)" || {
    echo "error: failed to run $path --version" >&2
    return 1
  }
  printf '%s\n' "$version_out" | grep -qi 'HTTP3' || {
    echo "error: $path does not advertise HTTP3 support" >&2
    return 1
  }
  printf '%s\n' "$version_out" | grep -qE 'OpenSSL|GnuTLS' || {
    echo "error: $path does not advertise OpenSSL/GnuTLS TLS backend required for %{certs}" >&2
    return 1
  }
}

main() (
  local install_dir="${H3_CURL_INSTALL_DIR:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/tardigrade-h3-curl-${CURL_VERSION}}"
  local bin_path="$install_dir/curl"

  local os_name="" arch_name=""
  os_name="$(uname -s)"
  arch_name="$(uname -m)"
  if [ "$os_name" != "Linux" ] || [ "$arch_name" != "x86_64" ]; then
    echo "error: install-h3-curl-ci.sh pins Linux x86_64 (got ${os_name} ${arch_name}); set CURL to a local HTTP/3-capable curl binary" >&2
    exit 1
  fi

  if [ -L "$install_dir" ]; then
    echo "error: refusing symlinked install directory $install_dir" >&2
    exit 1
  fi
  mkdir -p "$install_dir"
  if [ -L "$bin_path" ]; then
    echo "error: refusing symlinked binary path $bin_path" >&2
    exit 1
  fi

  if ! verify_binary "$bin_path" 2>/dev/null; then
    local tmp_dir="" staged_bin=""
    tmp_dir="$(mktemp -d)"
    chmod 700 "$tmp_dir"
    trap 'rm -rf "$tmp_dir" ${staged_bin:+"$staged_bin"}' EXIT
    local archive="$tmp_dir/$CURL_ARCHIVE_NAME"
    curl --fail --location --silent --show-error \
      --proto '=https' --tlsv1.2 \
      -o "$archive" \
      "${CURL_RELEASE_BASE}/${CURL_ARCHIVE_NAME}"
    local archive_sha=""
    archive_sha="$(sha256_file "$archive")"
    if [ "$archive_sha" != "$CURL_ARCHIVE_SHA256" ]; then
      echo "error: $archive SHA-256 mismatch (got $archive_sha, want $CURL_ARCHIVE_SHA256)" >&2
      exit 1
    fi
    tar -xJf "$archive" -C "$tmp_dir"
    if [ -L "$tmp_dir/curl" ] || [ ! -f "$tmp_dir/curl" ]; then
      echo "error: extracted curl binary is missing or not a regular file" >&2
      exit 1
    fi
    chmod 0755 "$tmp_dir/curl"
    # Verify extracted binary hash and features in private staging before installing.
    verify_binary "$tmp_dir/curl"
    staged_bin="$(mktemp "$install_dir/.curl.XXXXXX")"
    install -m 0755 "$tmp_dir/curl" "$staged_bin"
    verify_binary "$staged_bin"
    if [ -L "$bin_path" ]; then
      echo "error: refusing symlinked binary path $bin_path" >&2
      exit 1
    fi
    mv -f "$staged_bin" "$bin_path"
    staged_bin=""
  fi

  if [ -n "${GITHUB_ENV:-}" ]; then
    printf 'CURL=%s\n' "$bin_path" >>"$GITHUB_ENV"
  fi
  "$bin_path" --version >&2
  printf '%s\n' "$bin_path"
)

if [ "${H3_CURL_INSTALL_SOURCE_ONLY:-0}" != "1" ]; then
  main "$@"
fi
