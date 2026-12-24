#!/usr/bin/env python3
"""Check the temporary Linux-only hosted-validation policy against real workflows."""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
LINUX = ["ubuntu-latest", "ubuntu-24.04-arm"]
MAC = ["macos-15", "macos-15-intel"]


def workflow(name):
    path = WORKFLOWS / name
    try:
        import yaml
    except ImportError:
        # Lint already uses Ruby for Homebrew formula validation. Avoid
        # downloading any new Python dependencies on hosted runners.
        data = json.loads(subprocess.check_output(
            ["ruby", "-ryaml", "-rjson", "-e",
             "puts JSON.generate(YAML.safe_load_file(ARGV.fetch(0)))", str(path)],
            text=True,
        ))
    else:
        data = yaml.safe_load(path.read_text())
    # YAML 1.1 parsers interpret the Actions key "on" as boolean true.
    if "on" not in data:
        data["on"] = data.pop(True) if True in data else data.pop("true")
    return data


def matrix(job):
    return job["strategy"]["matrix"]


def choices(expression, condition):
    """Read the two literal JSON branches and assert their exact selector."""
    pattern = (r"\$\{\{\s*fromJSON\(" + re.escape(condition)
               + r"\s*&&\s*'([^']+)'\s*\|\|\s*'([^']+)'\)\s*\}\}")
    match = re.fullmatch(pattern, expression)
    if not match:
        raise AssertionError(f"Unexpected matrix selector: {expression!r}")
    return tuple(json.loads(branch) for branch in match.groups())


class CIPlatformPolicy(unittest.TestCase):
    def test_main_ci_linux_only(self):
        jobs = workflow("ci.yml")["jobs"]
        selector = jobs["mode"]["outputs"]["os_matrix"]
        match = re.fullmatch(
            r"\$\{\{\s*steps.mode.outputs.mode == 'full' && '([^']+)' \|\| '([^']+)'\s*\}\}",
            selector,
        )
        self.assertIsNotNone(match, selector)
        self.assertEqual([json.loads(value) for value in match.groups()],
                         [LINUX, LINUX[:1]])
        for name in ("test", "test-general-native-tls"):
            self.assertEqual(matrix(jobs[name])["os"],
                             "${{ fromJSON(needs.mode.outputs.os_matrix) }}")
        self.assertEqual(matrix(jobs["websocket-reactor"])["os"], LINUX[:1])
        self.assertEqual([row["os"] for row in matrix(jobs["test-appliance"])["include"]], LINUX)
        self.assertEqual(matrix(jobs["build"])["os"], LINUX)
        self.assertEqual(matrix(jobs["build"])["optimize"], ["Debug", "ReleaseSafe", "ReleaseFast"])
        self.assertEqual([row["os"] for row in matrix(jobs["homebrew-formula-smoke"])["include"]], LINUX)
        self.assertNotIn("dependency-audit-darwin", jobs)
        self.assertNotIn("darwin-release-smoke", jobs)

    def test_darwin_smoke_dispatch_only(self):
        darwin = workflow("darwin-release-smoke.yml")
        self.assertEqual(set(darwin["on"]), {"workflow_dispatch"})
        rows = matrix(darwin["jobs"]["darwin-release-smoke"])["include"]
        self.assertEqual({(row["os"], row["expected_arch"]) for row in rows},
                         {(MAC[0], "arm64"), (MAC[1], "x86_64")})

    def test_reuse_soak_only_direct_dispatch_adds_macos(self):
        soak = workflow("native-tls-reuse-soak.yml")
        self.assertTrue(soak["on"]["workflow_call"]["inputs"]["mode"]["required"])
        manual, regular = choices(matrix(soak["jobs"]["soak"])["include"],
                                  "github.event_name == 'workflow_dispatch' && inputs.mode == ''")
        self.assertEqual([row["os"] for row in regular], LINUX)
        self.assertEqual([row["os"] for row in manual], LINUX + MAC[:1])
        self.assertEqual(manual[:2], regular)
        ci = workflow("ci.yml")["jobs"]["native-tls-reuse-soak"]
        self.assertEqual(ci["with"]["mode"], "full")
        self.assertEqual(ci["if"], "needs.mode.outputs.mode == 'full'")

    def test_public_homebrew_schedule_linux_only(self):
        public = workflow("public-homebrew-smoke.yml")
        self.assertEqual(set(public["on"]), {"workflow_dispatch", "schedule"})
        axes = matrix(public["jobs"]["public-homebrew-smoke"])
        manual, scheduled = choices(axes["os"], "github.event_name == 'workflow_dispatch'")
        self.assertEqual(scheduled, LINUX)
        self.assertEqual(manual, LINUX + MAC)
        self.assertEqual(axes["install_mode"], ["qualified", "tap-short"])

    def test_other_workflows_do_not_schedule_mac_and_release_archives_remain(self):
        exceptions = {"darwin-release-smoke.yml", "native-tls-reuse-soak.yml",
                      "public-homebrew-smoke.yml", "release.yml"}
        for path in WORKFLOWS.glob("*.y*ml"):
            if path.name not in exceptions:
                with self.subTest(workflow=path.name):
                    self.assertNotRegex(path.read_text(), r"\bmacos-(?:latest|\d+)")
        rows = matrix(workflow("release.yml")["jobs"]["build-release"])["include"]
        self.assertEqual({(row["os"], row["archive_name"]) for row in rows}, {
            (LINUX[0], "tardigrade-linux-x86_64"),
            (LINUX[1], "tardigrade-linux-aarch64"),
            (MAC[0], "tardigrade-darwin-arm64"),
            (MAC[1], "tardigrade-darwin-x86_64"),
        })

    def test_actual_gate_requires_all_remaining_jobs(self):
        jobs = workflow("ci.yml")["jobs"]
        gate = jobs["ci-result"]
        self.assertEqual(gate["name"], "CI result")
        self.assertEqual(gate["if"], "always()")
        env = next(step["env"] for step in gate["steps"] if "FULL_JOBS" in step.get("env", {}))
        lists = {key: set(env[key].split()) for key in ("SMOKE_JOBS", "FULL_JOBS", "OPTIONAL_JOBS")}
        smoke, full, optional = (lists[key] for key in ("SMOKE_JOBS", "FULL_JOBS", "OPTIONAL_JOBS"))
        self.assertEqual(full, set("""
            test-appliance pki-differential build packaging-smoke homebrew-formula-smoke
            perf-smoke crypto-bench h3-resumption-interop tls-conformance-matrix
            linux-release-smoke native-tls-reuse-soak
        """.split()))
        self.assertEqual(smoke, set("""
            mode format lint dependency-audit test websocket-reactor test-general-native-tls
            examples security integration-test acme-experimental-integration h3-mtls-interop h1-h2-mtls-interop
        """.split()))
        self.assertEqual(optional, {"dependency-review"})
        self.assertEqual(env["PR_JOBS"], "dependency-review")
        self.assertEqual(set(gate["needs"]), set(jobs) - {"ci-result"})
        self.assertEqual(smoke | full | optional, set(gate["needs"]))
        self.assertFalse(smoke & full or smoke & optional or full & optional)

        with tempfile.TemporaryDirectory() as tmp:
            needs = Path(tmp) / "needs.json"
            gate_env = dict(os.environ, **{key: env[key] for key in
                            ("SMOKE_JOBS", "FULL_JOBS", "OPTIONAL_JOBS", "PR_JOBS")})

            def evaluate(mode, overrides, expected):
                results = {name: {"result": "success"} for name in gate["needs"]}
                if mode == "smoke":
                    for name in full:
                        results[name]["result"] = "skipped"
                for name, result in overrides.items():
                    results[name]["result"] = result
                needs.write_text(json.dumps(results))
                done = subprocess.run(
                    ["bash", str(ROOT / "scripts" / "ci-gate.sh"), mode, str(needs), "pull_request"],
                    env=gate_env, text=True, capture_output=True,
                )
                self.assertEqual(done.returncode, expected, done.stdout + done.stderr)

            evaluate("full", {}, 0)
            evaluate("smoke", {}, 0)
            for name in ("native-tls-reuse-soak", "linux-release-smoke", "packaging-smoke", "lint"):
                with self.subTest(required=name):
                    evaluate("full", {name: "failure"}, 1)
                    evaluate("full", {name: "skipped"}, 1)


if __name__ == "__main__":
    unittest.main()
