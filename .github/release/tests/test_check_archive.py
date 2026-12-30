#!/usr/bin/env python3
"""Regression tests for final release archive validation (no builds/network)."""

import importlib.util
import io
import os
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[3]
CHECKER_PATH = REPO / ".github" / "release" / "archive" / "check_archive.py"
spec = importlib.util.spec_from_file_location("release_check_archive", CHECKER_PATH)
checker = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = checker
spec.loader.exec_module(checker)


class ReleaseArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="release-archive-tests-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.binary = self.root / "built-binary"
        self.binary.write_bytes(b"#!/bin/sh\nprintf 'tor-socks5 9.9.9\\n'\n")
        self.binary.chmod(0o700)
        self.tag = "v1.2.3"
        self.target = "x86_64-unknown-linux-gnu"
        self.name, self.archive_name = checker.layout(self.tag, self.target, "tar.gz")
        self.archive = self.root / self.archive_name

    def make_tar(self, entries):
        with tarfile.open(self.archive, "w:gz") as output:
            for name, data, mode in entries:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = mode
                output.addfile(info, io.BytesIO(data))

    def make_zip(self, entries):
        import zipfile
        with zipfile.ZipFile(self.archive, "w", compression=zipfile.ZIP_DEFLATED) as output:
            for name, data in entries:
                output.writestr(name, data)

    def valid_entries(self):
        return [(self.name, self.binary.read_bytes(), 0o755),
                ("LICENSE-MIT", (REPO / "LICENSE-MIT").read_bytes(), 0o644),
                ("LICENSE-APACHE", (REPO / "LICENSE-APACHE").read_bytes(), 0o644)]

    def verify(self, run_version=True):
        return checker.verify_archive(self.archive, self.binary, self.tag,
                                      self.target, "tar.gz", REPO,
                                      run_version=run_version)

    def test_release_workflow_checks_each_target_before_upload(self):
        workflow = (REPO / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8")
        build = workflow.split("  build:", 1)[1].split("\n  full-ci:", 1)[0]
        targets = re.findall(r"^\s+target: ([^\s]+)$", build, re.M)
        expected = {
            "x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl",
            "x86_64-pc-windows-msvc", "x86_64-apple-darwin",
            "aarch64-apple-darwin",
        }
        self.assertEqual(set(targets), expected)
        self.assertEqual(len(targets), len(expected))

        steps = re.split(r"(?m)^      - ", build)
        unix = next(step for step in steps if step.startswith("name: Package (unix)"))
        windows = next(step for step in steps if step.startswith("name: Package (windows)"))
        uploads = [i for i, step in enumerate(steps)
                   if "uses: actions/upload-artifact@" in step]
        self.assertEqual(len(uploads), 1)
        upload = uploads[0]
        unix_i, windows_i = steps.index(unix), steps.index(windows)
        self.assertLess(unix_i, upload)
        self.assertLess(windows_i, upload)
        self.assertIn("if: matrix.archive != 'zip'", unix)
        self.assertIn("if: matrix.archive == 'zip'", windows)
        self.assertIn("python3 -I .github/release/archive/check_archive.py", unix)
        self.assertIn("args+=(--installer-smoke)", unix)
        self.assertIn("args+=(--run-version --gnu-inspect)", unix)
        self.assertIn("python -I .github/release/archive/check_archive.py", windows)
        self.assertIn("--installer-smoke", windows)

    def test_accepts_exact_archive(self):
        self.binary.write_bytes(b"#!/bin/sh\nprintf 'tor-socks5 1.2.3\\n'\n")
        self.binary.chmod(0o700)
        self.make_tar(self.valid_entries())
        entries, name, archive_name = self.verify()
        self.assertEqual(name, self.name)
        self.assertEqual(archive_name, self.archive_name)
        self.assertEqual(entries[self.name], self.binary.read_bytes())

    def test_rejects_wrong_archive_name(self):
        self.archive = self.root / "wrong-name.tar.gz"
        self.make_tar(self.valid_entries())
        with self.assertRaisesRegex(checker.ArchiveError, "wrong archive name"):
            self.verify()

    def test_rejects_wrong_executable_entry_name(self):
        entries = self.valid_entries()
        entries[0] = ("wrong-executable", entries[0][1], entries[0][2])
        self.make_tar(entries)
        with self.assertRaisesRegex(checker.ArchiveError, "entries differ"):
            self.verify()

    def test_rejects_missing_license(self):
        self.make_tar(self.valid_entries()[:-1])
        with self.assertRaisesRegex(checker.ArchiveError, "entries differ"):
            self.verify()

    def test_rejects_empty_executable_input(self):
        self.binary.write_bytes(b"")
        self.make_tar(self.valid_entries())
        with self.assertRaisesRegex(checker.ArchiveError, "built executable input is missing or empty"):
            self.verify(run_version=False)

    def test_rejects_empty_archive(self):
        self.archive.write_bytes(b"")
        with self.assertRaisesRegex(checker.ArchiveError, "missing or empty"):
            self.verify()

    def test_rejects_empty_entry(self):
        entries = self.valid_entries()
        entries[1] = (entries[1][0], b"", entries[1][2])
        self.make_tar(entries)
        with self.assertRaisesRegex(checker.ArchiveError, "empty or not a regular file"):
            self.verify()

    def test_rejects_input_byte_mismatch(self):
        entries = self.valid_entries()
        entries[0] = (entries[0][0], b"different executable", entries[0][2])
        self.make_tar(entries)
        with self.assertRaisesRegex(checker.ArchiveError, "bytes differ from input"):
            self.verify()

    def test_rejects_reported_version_mismatch(self):
        self.make_tar(self.valid_entries())
        with self.assertRaisesRegex(checker.ArchiveError, "--version output mismatch"):
            self.verify()

    def test_accepts_reported_version_from_archived_executable(self):
        self.binary.write_bytes(b"#!/bin/sh\nprintf 'tor-socks5 1.2.3\\n'\n")
        self.binary.chmod(0o700)
        self.make_tar(self.valid_entries())
        checker.verify_archive(self.archive, self.binary, self.tag, self.target,
                               "tar.gz", REPO, run_version=True)

    def test_accepts_exact_zip_archive(self):
        target = "x86_64-pc-windows-msvc"
        binary_name, archive_name = checker.layout(self.tag, target, "zip")
        self.archive = self.root / archive_name
        self.make_zip([(binary_name, self.binary.read_bytes()),
                       ("LICENSE-MIT", (REPO / "LICENSE-MIT").read_bytes()),
                       ("LICENSE-APACHE", (REPO / "LICENSE-APACHE").read_bytes())])
        entries, name, actual_archive = checker.verify_archive(
            self.archive, self.binary, self.tag, target, "zip", REPO,
            run_version=False)
        self.assertEqual(name, binary_name)
        self.assertEqual(actual_archive, archive_name)
        self.assertEqual(entries[binary_name], self.binary.read_bytes())

    def test_rejects_missing_zip_license(self):
        target = "x86_64-pc-windows-msvc"
        binary_name, archive_name = checker.layout(self.tag, target, "zip")
        self.archive = self.root / archive_name
        self.make_zip([(binary_name, self.binary.read_bytes()),
                       ("LICENSE-MIT", (REPO / "LICENSE-MIT").read_bytes())])
        with self.assertRaisesRegex(checker.ArchiveError, "entries differ"):
            checker.verify_archive(self.archive, self.binary, self.tag, target,
                                   "zip", REPO, run_version=False)

    def test_rejects_reported_version_extra_output(self):
        with self.assertRaisesRegex(checker.ArchiveError, "--version output mismatch"):
            checker.validate_reported_version("tor-socks5 1.2.3\nwarning\n", self.tag)

    def native_musl_fixture(self):
        machine = platform.machine().lower()
        arch = {"x86_64": "x86_64", "amd64": "x86_64",
                "aarch64": "aarch64", "arm64": "aarch64"}.get(machine)
        if not sys.platform.startswith("linux") or arch is None:
            self.skipTest("requires a supported native Linux runner")
        self.target = arch + "-unknown-linux-musl"
        self.name, self.archive_name = checker.layout(self.tag, self.target, "tar.gz")
        self.archive = self.root / self.archive_name
        self.binary.write_bytes(
            b"#!/bin/sh\n[ \"$1\" = --version ] || exit 2\n"
            b"printf 'tor-socks5 1.2.3\\n'\n")
        self.binary.chmod(0o700)
        self.make_tar(self.valid_entries())

    def test_cli_runs_real_native_linux_musl_offline_installer_smoke(self):
        self.native_musl_fixture()
        result = subprocess.run(
            [sys.executable, "-I", str(CHECKER_PATH),
             "--archive", str(self.archive), "--binary", str(self.binary),
             "--tag", self.tag, "--target", self.target, "--format", "tar.gz",
             "--repo-root", str(REPO), "--installer-smoke"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("validated offline installer in isolated destination (PATH opt-out)",
                      result.stdout)

    def test_cli_smoke_dispatch_is_required(self):
        self.native_musl_fixture()
        args = ["--archive", str(self.archive), "--binary", str(self.binary),
                "--tag", self.tag, "--target", self.target, "--format", "tar.gz",
                "--repo-root", str(REPO), "--installer-smoke"]
        with patch.object(checker, "offline_install_smoke") as smoke:
            self.assertEqual(checker.main(args), 0)
        smoke.assert_called_once()


if __name__ == "__main__":
    unittest.main()
