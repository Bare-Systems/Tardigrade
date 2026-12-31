#!/usr/bin/env python3
"""Exercise the actual predicate used inside the Linux release smoke container."""

from pathlib import Path
import subprocess
import unittest


class ReleaseIdentityTests(unittest.TestCase):
    def test_identity(self):
        version = "0.10.0"
        legacy = f"{version} (tls-profile=general, tls-backend=native)"
        prior_09x = legacy[:-1] + ", commit=unknown, acme-experimental=false)"
        current = legacy[:-1] + ", commit=unknown)"
        sha = "a1b2c3d4" * 5
        cases = [
            (legacy, True),
            (prior_09x, True),
            (prior_09x.replace("unknown", sha), True),
            (current, True),
            (current.replace("unknown", sha), True),
            (current.replace("unknown", "1" * 64), True),
            (legacy.replace(version, "0.9.1"), False),
            (current.replace(version, "0.9.1"), False),
            (current.replace("profile=general", "profile=appliance"), False),
            (current.replace("backend=native", "backend=openssl"), False),
            (prior_09x.replace("experimental=false", "experimental=true"), False),
            (current[:-1] + ", acme-experimental=true)", False),
            (current[:-1] + ", acme-renewal-test-hook=true)", False),
            (current.replace("unknown", ""), False),
            (current.replace("unknown", "not-a-sha"), False),
            (current.replace("unknown", "a" * 39), False),
            (current.replace("unknown", "unknown\n"), False),
            (current + " trailing", False),
            (current + "\n" + legacy, False),
        ]
        script = Path(__file__).with_name("verify-release-identity.sh")
        for output, accepted in cases:
            with self.subTest(output=output):
                result = subprocess.run(
                    ["sh", str(script), version, output], capture_output=True, text=True
                )
                self.assertEqual(result.returncode, 0 if accepted else 1, result.stderr)


if __name__ == "__main__":
    unittest.main()
