#!/usr/bin/env python3
"""Offline installer failure-path tests; no Zig downloads or compilation."""

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import time
import unittest


class InstallZigTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory(prefix="test-install-zig-")
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        self.scripts = self.root / "scripts"
        self.scripts.mkdir()
        shutil.copyfile(Path(__file__).with_name("install-zig.sh"), self.scripts / "install-zig.sh")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "requests"
        self.install = self.root / "install with spaces"
        self.env = dict(os.environ, PATH=f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                        GITHUB_PATH=str(self.root / "github-path"),
                        REQUEST_LOG=str(self.log), TEST_OS="Darwin", TEST_ARCH="arm64",
                        ZIG_DOWNLOAD_MIRRORS="", ZIG_OFFLINE="0", RESPONSES="{}")
        self.executable("uname", '#!/bin/sh\ncase "$1" in -s) echo "$TEST_OS";; -m) echo "$TEST_ARCH";; esac\n')
        self.executable("curl", """#!/usr/bin/env python3
import json, os, pathlib, shutil, sys
args = sys.argv[1:]
url = args[args.index('-o') - 1]
out = pathlib.Path(args[args.index('-o') + 1])
with open(os.environ['REQUEST_LOG'], 'a') as log:
    log.write(url + '\\n')
source = json.loads(os.environ['RESPONSES']).get(url)
if source is None:
    out.write_bytes(b'interrupted download')
    sys.exit(22)
shutil.copyfile(source, out)
""")
        self.archive = self.fixture()
        self.official = self.url("https://ziglang.org/download")
        self.env["RESPONSES"] = json.dumps({self.official: str(self.archive)})

    def executable(self, name, content):
        path = self.bin / name
        path.write_text(content)
        path.chmod(0o755)

    def fixture(self, target="aarch64-macos", reported_version="0.16.0"):
        name = f"zig-{target}-0.16.0"
        archive = self.root / f"{name}.tar.xz"
        with tarfile.open(archive, "w:xz") as tar:
            for relative, content, mode in [
                ("zig", f"#!/bin/sh\necho {reported_version}\n", 0o755),
                ("lib/std/std.zig", "// complete distribution fixture\n", 0o644),
                ("LICENSE", "fixture license\n", 0o644),
            ]:
                data = content.encode()
                entry = tarfile.TarInfo(f"{name}/{relative}")
                entry.mode, entry.size = mode, len(data)
                tar.addfile(entry, io.BytesIO(data))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        (self.scripts / "zig-checksums.txt").write_text(f"{digest}  {archive.name}\n")
        return archive

    def url(self, base):
        return f"{base}/0.16.0/{self.archive.name}"

    def run_installer(self, *args, success=True):
        result = subprocess.run(["sh", str(self.scripts / "install-zig.sh"), *args],
                                env=self.env, text=True, capture_output=True, timeout=15)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
        return result

    def install_zig(self, success=True):
        return self.run_installer("0.16.0", str(self.install), success=success)

    def requests(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_resolve_cache_path_has_no_network_or_filesystem_side_effects(self):
        result = self.run_installer("--print-cache-path", "0.16.0", str(self.install))
        self.assertEqual(Path(result.stdout.strip()), self.install / "downloads" / self.archive.name)
        self.assertFalse(self.install.exists())
        self.assertEqual(self.requests(), [])

    def test_cold_install_preserves_cli_stdout_and_github_path(self):
        result = self.install_zig()
        installed = Path(result.stdout.strip())
        self.assertEqual(installed, self.install / "0.16.0" / "zig-aarch64-macos-0.16.0")
        self.assertTrue((installed / "lib/std/std.zig").is_file())
        self.assertTrue((installed / "LICENSE").is_file())
        self.assertEqual((self.root / "github-path").read_text(), result.stdout)
        self.assertEqual(self.requests(), [self.official])
        self.assertFalse(list((self.install / "0.16.0").glob(".install-*")))

    def test_warm_cache_works_offline_and_repairs_extracted_files(self):
        installed = Path(self.install_zig().stdout.strip())
        (installed / "zig").write_text("#!/bin/sh\nexit 99\n")
        (installed / "lib/std/std.zig").unlink()
        self.env["RESPONSES"] = "{}"
        self.install_zig()
        self.assertTrue((installed / "lib/std/std.zig").is_file())
        self.assertEqual(self.requests(), [self.official])

    def test_concurrent_warm_installs_keep_published_generations_usable(self):
        installed = Path(self.install_zig().stdout.strip())
        old_generation = installed.resolve()
        self.env["RESPONSES"] = "{}"
        # Widen the extraction window to make overlap deterministic.
        real_tar = shutil.which("tar")
        self.executable("tar", f'#!/bin/sh\nsleep 1\nexec "{real_tar}" "$@"\n')
        command = ["sh", str(self.scripts / "install-zig.sh"), "0.16.0", str(self.install)]
        children = [subprocess.Popen(command, env=self.env, text=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    for _ in range(2)]
        try:
            for child in children:
                stdout, stderr = child.communicate(timeout=15)
                self.assertEqual(child.returncode, 0, stderr)
                self.assertEqual(Path(stdout.strip()), installed)
                self.assertEqual(subprocess.check_output([str(installed / "zig"), "version"],
                                                         text=True).strip(), "0.16.0")
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.communicate()
        self.assertTrue((old_generation / "lib/std/std.zig").exists())
        self.assertTrue((installed / "lib/std/std.zig").is_file())
        self.assertFalse((installed / installed.name).exists())
        self.assertEqual(self.requests(), [self.official])
        self.assertFalse(list(installed.parent.glob(".lock-*")))
        self.assertFalse(list(installed.parent.glob(".install-*")))

    def test_false_mkdir_success_cannot_release_active_installers_lock(self):
        installed = Path(self.install_zig().stdout.strip())
        old_generation = installed.resolve()
        lock = installed.parent / ".lock-aarch64-macos"
        ready = self.root / "owner-extracting"
        real_mkdir = shutil.which("mkdir")
        real_tar = shutil.which("tar")
        self.env.update(ZIG_OFFLINE="1", OWNER_READY=str(ready))
        # Model Ubuntu uutils mkdir returning success to the caller that
        # lost mkdir(2) with EEXIST. Target only the contested lock path.
        self.executable("mkdir", f'''#!/bin/sh
if [ "$#" -eq 1 ] && [ "${{1##*/}}" = .lock-aarch64-macos ] && [ -d "$1" ]; then
    exit 0
fi
exec "{real_mkdir}" "$@"
''')
        self.executable("tar", f'''#!/bin/sh
set -e
if [ "${{INSTALL_ROLE:-}}" != owner ]; then
    echo "waiting installer entered extraction" >&2
    exit 1
fi
touch "$OWNER_READY"
read -r release
exec "{real_tar}" "$@"
''')
        self.executable("sleep", '#!/bin/sh\necho "blocked on active lock" >&2\nexit 1\n')
        command = ["sh", str(self.scripts / "install-zig.sh"), "0.16.0", str(self.install)]
        owner = subprocess.Popen(command, env=dict(self.env, INSTALL_ROLE="owner"), text=True,
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while not ready.exists() and owner.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(ready.exists(), "owner did not reach the extraction barrier")
            lock_inode = lock.stat().st_ino
            waiter = self.install_zig(success=False)
            self.assertTrue(lock.exists(), "waiting installer removed the active owner's lock")
            self.assertEqual(lock.stat().st_ino, lock_inode)
            self.assertIn("blocked on active lock", waiter.stderr)
            self.assertEqual(installed.resolve(), old_generation)

            stdout, stderr = owner.communicate(input="release\n", timeout=15)
            self.assertEqual(owner.returncode, 0, stderr)
            self.assertEqual(Path(stdout.strip()), installed)
        finally:
            if owner.poll() is None:
                owner.kill()
            owner.communicate(timeout=5)
        self.assertNotEqual(installed.resolve(), old_generation)
        for generation in (old_generation, installed):
            self.assertTrue((generation / "lib/std/std.zig").is_file())
            self.assertEqual(subprocess.check_output([str(generation / "zig"), "version"],
                                                     text=True).strip(), "0.16.0")
        self.assertFalse(lock.exists())
        self.assertFalse(list(installed.parent.glob(".install-*")))
        self.assertEqual(self.requests(), [self.official])

    def test_term_during_acquisition_releases_own_lock_and_preserves_generation(self):
        installed = Path(self.install_zig().stdout.strip())
        old_generation = installed.resolve()
        real_link = shutil.which("link")
        # Signal the installer after the link exists, before link returns.
        self.executable("link", f'''#!/bin/sh
"{real_link}" "$@" || exit
kill -TERM "$PPID"
''')
        self.env["ZIG_OFFLINE"] = "1"
        self.install_zig(success=False)
        self.assertEqual(installed.resolve(), old_generation)
        self.assertTrue((installed / "lib/std/std.zig").is_file())
        self.assertFalse(list(installed.parent.glob(".lock-*")))
        self.assertFalse(list(installed.parent.glob(".install-*")))
        (self.bin / "link").unlink()
        self.install_zig()
        self.assertNotEqual(installed.resolve(), old_generation)
        self.assertEqual(self.requests(), [self.official])

    def test_lock_timeout_never_steals_another_installers_lock(self):
        lock = self.install / "0.16.0" / ".lock-aarch64-macos"
        lock.mkdir(parents=True)
        # Exercise the bounded loop without waiting 120 real seconds.
        self.executable("sleep", "#!/bin/sh\nexit 0\n")
        result = self.install_zig(success=False)
        self.assertIn("timed out waiting for Zig install lock", result.stderr)
        self.assertTrue(lock.is_dir())
        self.assertEqual(self.requests(), [])

    def test_failed_repair_leaves_existing_generation_published(self):
        installed = Path(self.install_zig().stdout.strip())
        old_generation = installed.resolve()
        self.fixture(reported_version="0.15.0")
        self.install_zig(success=False)
        self.assertEqual(installed.resolve(), old_generation)
        self.assertEqual(subprocess.check_output([str(installed / "zig"), "version"],
                                                 text=True).strip(), "0.16.0")
        self.assertFalse(list(installed.parent.glob(".lock-*")))
        self.assertFalse(list(installed.parent.glob(".install-*")))

    def test_legacy_directory_is_migrated(self):
        installed = self.install / "0.16.0" / "zig-aarch64-macos-0.16.0"
        installed.mkdir(parents=True)
        (installed / "old").touch()
        self.install_zig()
        self.assertTrue(installed.is_symlink())
        self.assertTrue((installed / "lib/std/std.zig").is_file())
        self.assertFalse((installed / "old").exists())

    def test_offline_seed_is_verified_without_curl(self):
        cache = self.install / "downloads" / self.archive.name
        cache.parent.mkdir(parents=True)
        shutil.copyfile(self.archive, cache)
        self.env.update(ZIG_OFFLINE="1", RESPONSES="{}")
        installed = Path(self.install_zig().stdout.strip())
        self.assertTrue((installed / "lib/std/std.zig").exists())
        self.assertEqual(self.requests(), [])

    def test_offline_corrupt_or_missing_seed_fails_without_curl(self):
        cache = self.install / "downloads" / self.archive.name
        cache.parent.mkdir(parents=True)
        cache.write_bytes(b"untrusted seed")
        self.env["ZIG_OFFLINE"] = "1"
        for _ in range(2):
            result = self.install_zig(success=False)
            self.assertIn("offline Zig install requires", result.stderr)
            self.assertFalse(cache.exists())
            self.assertFalse(list((self.install / "0.16.0").iterdir()))
        self.assertEqual(self.requests(), [])

    def test_failed_official_download_uses_r2_fallback(self):
        r2 = "https://zig.example.r2.dev"
        self.env["ZIG_DOWNLOAD_MIRRORS"] = f"\n{r2}/\n"
        self.env["RESPONSES"] = json.dumps({self.url(r2): str(self.archive)})
        self.install_zig()
        self.assertEqual(self.requests(), [self.official, self.url(r2)])

    def test_bad_mirror_checksum_is_rejected_before_valid_fallback(self):
        bad = self.root / "bad.tar.xz"
        bad.write_bytes(b"untrusted mirror contents")
        self.env["ZIG_DOWNLOAD_MIRRORS"] = "https://bad.example\nhttps://good.example"
        self.env["RESPONSES"] = json.dumps({self.url("https://bad.example"): str(bad),
                                            self.url("https://good.example"): str(self.archive)})
        result = self.install_zig()
        self.assertIn("SHA-256 mismatch", result.stderr)
        self.assertEqual(self.requests(), [self.official, self.url("https://bad.example"),
                                          self.url("https://good.example")])

    def test_corrupt_cache_is_replaced_with_verified_download(self):
        cache = self.install / "downloads" / self.archive.name
        cache.parent.mkdir(parents=True)
        cache.write_bytes(b"corrupt restored cache")
        self.assertIn("invalid SHA-256", self.install_zig().stderr)
        self.assertEqual(cache.read_bytes(), self.archive.read_bytes())

    def test_all_sources_fail_without_publishing_partial_install(self):
        self.env["RESPONSES"] = "{}"
        self.env["ZIG_DOWNLOAD_MIRRORS"] = "http://insecure.example\nhttps://offline.example"
        result = self.install_zig(success=False)
        self.assertIn("could not download a checksum-verified", result.stderr)
        self.assertFalse((self.install / "downloads" / self.archive.name).exists())
        self.assertFalse(list((self.install / "0.16.0").iterdir()))
        self.assertFalse((self.root / "github-path").exists())
        self.assertEqual(self.requests(), [self.official, self.url("https://offline.example")])

    def test_wrong_binary_version_is_rejected(self):
        self.fixture(reported_version="0.15.0")
        self.install_zig(success=False)
        self.assertFalse((self.install / "0.16.0" / "zig-aarch64-macos-0.16.0").exists())

    def test_unknown_version_fails_closed_before_downloading(self):
        self.run_installer("0.99.0", str(self.install), success=False)
        self.assertEqual(self.requests(), [])
        self.assertFalse(self.install.exists())

    def test_supported_platform_archive_names(self):
        for system, arch, target in [("Darwin", "x86_64", "x86_64-macos"),
                                     ("Darwin", "arm64", "aarch64-macos"),
                                     ("Linux", "amd64", "x86_64-linux"),
                                     ("Linux", "aarch64", "aarch64-linux")]:
            with self.subTest(system=system, arch=arch):
                archive = self.fixture(target)
                self.env.update(TEST_OS=system, TEST_ARCH=arch)
                result = self.run_installer("--print-cache-path", "0.16.0", str(self.install))
                self.assertEqual(Path(result.stdout.strip()).name, archive.name)

    def test_unsupported_platform_fails_before_downloading(self):
        for overrides in [dict(TEST_OS="Windows"), dict(TEST_ARCH="riscv64")]:
            with self.subTest(overrides=overrides):
                original = self.env.copy()
                self.env.update(overrides)
                self.install_zig(success=False)
                self.env = original
        self.assertEqual(self.requests(), [])


if __name__ == "__main__":
    unittest.main()
