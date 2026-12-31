#!/usr/bin/env python3
"""Validate redacted ACME local-CA JSON and JUnit artifacts.

Used by `.github/workflows/acme-local-ca.yml` on the success path and covered
by `scripts/interop/test-acme-local-ca-helpers.sh`.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

DEFAULT_PEBBLE_IMAGE = (
    "ghcr.io/letsencrypt/pebble@sha256:"
    "0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"
)
MODES = ("a3", "a4", "a5", "a6", "all")
SUBMODES = ("a3", "a4", "a5", "a6")
H3_MODES = ("a4", "a5", "a6")
ALLOWED_CASE_STATUSES = {"pass", "fail"}
ALLOWED_H3_STATUSES = {
    "not_applicable",
    "enabled_pending",
    "missing_required",
    "unavailable_no_h3_curl",
    "verified",
    "failed",
}
UTC_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def is_valid_utc_timestamp(value: object) -> bool:
    if not isinstance(value, str) or not UTC_TIMESTAMP_RE.match(value):
        return False
    try:
        datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def is_nonempty_provenance(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip()) and value.strip() != "unknown"


def normalize_case_tuple(entry: dict) -> tuple[str, str, str]:
    name = entry["name"].replace("\t", " ").replace("\n", " ")
    status = entry["status"]
    detail = entry["detail"].replace("\t", " ").replace("\n", " ")
    return (name, status, detail)


def validate_junit(
    junit_path: str,
    mode: str,
    expected_cases: list[dict],
    expected_pass: int,
    expected_fail: int,
) -> None:
    if not os.path.isfile(junit_path) or os.path.islink(junit_path):
        fail(f"{junit_path}: missing or non-regular JUnit file")
    try:
        tree = ET.parse(junit_path)
    except ET.ParseError as exc:
        fail(f"{junit_path}: invalid XML ({exc})")
    root = tree.getroot()
    if root.tag != "testsuite":
        fail(f"{junit_path}: root tag is {root.tag!r}, expected 'testsuite'")
    if root.attrib.get("name") != f"acme-local-ca.{mode}":
        fail(f"{junit_path}: testsuite name mismatch ({root.attrib.get('name')!r})")
    want_tests = expected_pass + expected_fail
    if root.attrib.get("tests") != str(want_tests):
        fail(f"{junit_path}: tests={root.attrib.get('tests')!r}, expected {want_tests}")
    if root.attrib.get("failures") != str(expected_fail):
        fail(f"{junit_path}: failures={root.attrib.get('failures')!r}, expected {expected_fail}")
    cases = list(root.findall("testcase"))
    if len(cases) != want_tests:
        fail(f"{junit_path}: found {len(cases)} testcase elements, expected {want_tests}")
    failure_elems = sum(1 for tc in cases if tc.find("failure") is not None)
    if failure_elems != expected_fail:
        fail(f"{junit_path}: found {failure_elems} failure elements, expected {expected_fail}")
    for idx, (tc, entry) in enumerate(zip(cases, expected_cases)):
        tc_name = tc.attrib.get("name")
        want_name = entry["name"]
        if tc_name != want_name:
            fail(
                f"{junit_path}: testcase[{idx}] name {tc_name!r} != JSON case name {want_name!r}"
            )
        tc_failed = tc.find("failure") is not None
        want_failed = entry["status"] == "fail"
        if tc_failed != want_failed:
            fail(
                f"{junit_path}: testcase[{idx}] ({want_name!r}) failure presence "
                f"{tc_failed} != JSON status {entry['status']!r}"
            )


def validate_mode_json(
    results_dir: str,
    mode: str,
    expected_sha: str,
    expected_pebble_image: str,
    require_h3: bool,
) -> dict:
    json_path = os.path.join(results_dir, f"{mode}-results.json")
    junit_path = os.path.join(results_dir, f"{mode}-results.junit.xml")
    if not os.path.isfile(json_path) or os.path.islink(json_path):
        fail(f"{json_path}: missing or non-regular results JSON")
    try:
        with open(json_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        fail(f"{json_path}: invalid JSON ({exc})")
    if not isinstance(data, dict):
        fail(f"{json_path}: top-level value is not an object")
    if data.get("schema_version") != 1:
        fail(f"{json_path}: unexpected schema_version {data.get('schema_version')!r}")
    if data.get("mode") != mode:
        fail(f"{json_path}: mode {data.get('mode')!r} != {mode!r}")
    if data.get("source_sha") != expected_sha:
        fail(f"{json_path}: source_sha {data.get('source_sha')!r} != {expected_sha!r}")
    if data.get("pebble_image") != expected_pebble_image:
        fail(f"{json_path}: pebble_image mismatch ({data.get('pebble_image')!r})")

    if not is_valid_utc_timestamp(data.get("started_at")):
        fail(f"{json_path}: missing or invalid UTC started_at ({data.get('started_at')!r})")
    if not is_nonempty_provenance(data.get("zig_version")):
        fail(f"{json_path}: missing or unknown zig_version ({data.get('zig_version')!r})")
    if not is_nonempty_provenance(data.get("os")):
        fail(f"{json_path}: missing or unknown os ({data.get('os')!r})")

    if data.get("profile") != "general":
        fail(f"{json_path}: profile {data.get('profile')!r} != 'general'")
    if data.get("acme_experimental") is not False:
        fail(f"{json_path}: acme_experimental {data.get('acme_experimental')!r} != False")
    if mode in ("a3", "a4") and data.get("renewal_test_hook") is not False:
        fail(f"{json_path}: renewal_test_hook {data.get('renewal_test_hook')!r} != False for standard binary mode")
    if mode in ("a5", "a6", "all") and data.get("renewal_test_hook") is not True:
        fail(f"{json_path}: renewal_test_hook {data.get('renewal_test_hook')!r} != True")

    cases = data.get("cases")
    if not isinstance(cases, list) or len(cases) == 0:
        fail(f"{json_path}: cases must be a non-empty list")
    pass_count = 0
    fail_count = 0
    for idx, entry in enumerate(cases):
        if not isinstance(entry, dict):
            fail(f"{json_path}: case[{idx}] is not an object")
        name = entry.get("name")
        status = entry.get("status")
        detail = entry.get("detail")
        if not isinstance(name, str) or not name.strip():
            fail(f"{json_path}: case[{idx}] has empty name")
        if status not in ALLOWED_CASE_STATUSES:
            fail(f"{json_path}: case[{idx}] has invalid status {status!r}")
        if not isinstance(detail, str):
            fail(f"{json_path}: case[{idx}] detail must be a string")
        if status == "pass":
            pass_count += 1
        else:
            fail_count += 1

    got_pass = data.get("pass")
    got_fail = data.get("fail")
    if type(got_pass) is not int or type(got_fail) is not int:
        fail(f"{json_path}: pass/fail must be integers")
    if got_pass != pass_count or got_fail != fail_count:
        fail(f"{json_path}: totals ({got_pass}/{got_fail}) != counted ({pass_count}/{fail_count})")
    if data.get("outcome") != "pass" or fail_count != 0 or pass_count != len(cases):
        fail(
            f"{json_path}: expected passing result with zero failures "
            f"(outcome={data.get('outcome')!r}, pass={got_pass}, fail={got_fail})"
        )

    h3 = data.get("h3_evidence")
    if not isinstance(h3, dict):
        fail(f"{json_path}: missing h3_evidence object")
    h3_status = h3.get("status")
    h3_detail = h3.get("detail")
    if h3_status not in ALLOWED_H3_STATUSES or not isinstance(h3_detail, str):
        fail(f"{json_path}: invalid h3_evidence ({h3!r})")
    if require_h3 and mode in (*H3_MODES, "all") and h3_status != "verified":
        fail(f"{json_path}: required H3 evidence is {h3_status!r}, expected 'verified'")

    if mode == "all":
        by_mode = data.get("h3_evidence_by_mode")
        if not isinstance(by_mode, dict):
            fail(f"{json_path}: missing h3_evidence_by_mode object")
        for sub in H3_MODES:
            entry = by_mode.get(sub)
            if not isinstance(entry, dict):
                fail(f"{json_path}: missing h3_evidence_by_mode.{sub}")
            st = entry.get("status")
            dt = entry.get("detail")
            if st not in ALLOWED_H3_STATUSES or not isinstance(dt, str):
                fail(f"{json_path}: invalid h3_evidence_by_mode.{sub} ({entry!r})")
            if require_h3 and st != "verified":
                fail(
                    f"{json_path}: required h3_evidence_by_mode.{sub}.status is {st!r}, "
                    "expected 'verified'"
                )

    validate_junit(junit_path, mode, cases, pass_count, fail_count)
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results_dir", help="Directory containing {a3,a4,a5,a6,all}-results.{json,junit.xml}")
    parser.add_argument("--expected-sha", required=True, help="Expected source_sha commit SHA")
    parser.add_argument("--pebble-image", default=DEFAULT_PEBBLE_IMAGE, help="Expected pinned Pebble image digest")
    parser.add_argument("--require-h3", action="store_true", help="Require verified H3 evidence for a4, a5, a6, and all")
    args = parser.parse_args()

    loaded = {
        mode: validate_mode_json(
            args.results_dir,
            mode,
            args.expected_sha,
            args.pebble_image,
            args.require_h3,
        )
        for mode in MODES
    }

    all_data = loaded["all"]
    expected_total_pass = sum(loaded[m]["pass"] for m in SUBMODES)
    if all_data["pass"] != expected_total_pass:
        fail(
            f"all-results.json pass total ({all_data['pass']}) != sum of "
            f"a3-a6 pass totals ({expected_total_pass})"
        )

    expected_cases = [
        normalize_case_tuple(c)
        for m in SUBMODES
        for c in loaded[m]["cases"]
    ]
    actual_cases = [normalize_case_tuple(c) for c in all_data["cases"]]
    if actual_cases != expected_cases:
        mismatch_idx = next(
            (i for i, (a, b) in enumerate(zip(actual_cases, expected_cases)) if a != b),
            min(len(actual_cases), len(expected_cases)),
        )
        got = actual_cases[mismatch_idx] if mismatch_idx < len(actual_cases) else "<missing>"
        want = expected_cases[mismatch_idx] if mismatch_idx < len(expected_cases) else "<extra>"
        fail(
            f"all-results.json cases mismatch concatenated a3-a6 cases at index {mismatch_idx} "
            f"(got {got!r}, want {want!r})"
        )

    all_started = all_data["started_at"]
    for m in SUBMODES:
        if loaded[m]["started_at"] != all_started:
            fail(
                f"{m}-results.json started_at ({loaded[m]['started_at']!r}) != "
                f"all-results.json started_at ({all_started!r})"
            )
    for m in H3_MODES:
        sub_h3 = loaded[m]["h3_evidence"]
        agg_h3 = all_data["h3_evidence_by_mode"][m]
        if sub_h3 != agg_h3:
            fail(
                f"all-results.json h3_evidence_by_mode.{m} ({agg_h3!r}) != "
                f"{m}-results.json h3_evidence ({sub_h3!r})"
            )

    print(
        f"OK: validated {len(MODES)} JSON+JUnit pairs for {args.expected_sha} "
        f"(pass={all_data['pass']}, fail=0, h3={all_data['h3_evidence']['status']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
