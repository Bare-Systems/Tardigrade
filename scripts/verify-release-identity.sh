#!/bin/sh
# Shared by Linux compatibility smoke and offline identity regression tests.
set -eu

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <expected-version> <version-output>" >&2
    exit 2
fi

expected="$1 (tls-profile=general, tls-backend=native)"
actual="$2"

# Legacy published releases did not include provenance.
if [ "$actual" = "$expected" ]; then
    exit 0
fi

prefix="${expected%\)}, commit="
legacy_suffix=', acme-experimental=false)'
case "$actual" in
    "$prefix"*"$legacy_suffix")
        commit=${actual#"$prefix"}
        commit=${commit%"$legacy_suffix"}
        ;;
    "$prefix"*')')
        commit=${actual#"$prefix"}
        commit=${commit%')'}
        ;;
    *)
        echo "unexpected tardi version identity" >&2
        echo "expected: $expected (legacy or with valid commit; no test/experimental flags)" >&2
        echo "actual:   $actual" >&2
        exit 1
        ;;
esac
# Current releases report git rev-parse HEAD (SHA-1 or SHA-256),
# or "unknown" when the build context has no Git metadata.
case "$commit" in
    unknown) exit 0 ;;
    ''|*[!0-9a-f]*) ;;
    *)
        if [ "${#commit}" -eq 40 ] || [ "${#commit}" -eq 64 ]; then
            exit 0
        fi
        ;;
esac

echo "unexpected tardi version identity" >&2
echo "expected: $expected (legacy or with valid commit; no test/experimental flags)" >&2
echo "actual:   $actual" >&2
exit 1
