#!/usr/bin/env python3
"""Offline guards: check-static-elf.sh, validate-tag.sh, nightly loop, workflow wiring.

CI (repo-root cwd): python3 -I .github/release/tests/test_guards.py
No cargo, no git writes, no network; file/readelf are mocked shell functions
and gh is never invoked (the nightly loop is replayed locally).
"""

import os
import re
import subprocess
import unittest

REPO = os.getcwd()
TMP_SH = ".github/release/tests/.tmp_guard.sh"
NIGHTLY = ".github/workflows/nightly.yml"
RELEASE = ".github/workflows/release.yml"
CI = ".github/workflows/ci.yml"


def bash_file(script):
    """Run a snippet from a repo-local temp script file (POSIX-safe path)."""
    with open(TMP_SH, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(script)
    try:
        p = subprocess.run(["bash", TMP_SH], capture_output=True,
                           text=True, encoding="utf-8", errors="replace")
        return p.returncode, p.stdout, p.stderr
    finally:
        os.unlink(TMP_SH)


def sh_quote(text):
    return "'" + text.replace("'", "'\\''") + "'"


def elf_guard(headers, dynamic):
    script = (
        "file(){ echo 'statically linked'; }\n"
        'readelf(){ if [ "$1" = -l ]; then echo "$HEADERS"; else echo "$DYNAMIC"; fi; }\n'
        f"HEADERS={sh_quote(headers)}\nDYNAMIC={sh_quote(dynamic)}\n"
        "source .github/release/check-static-elf.sh dummy\n"
    )
    return bash_file(script)


class ElfGuardTests(unittest.TestCase):
    def test_ok_static(self):
        rc, out, _ = elf_guard("  LOAD ...", "no dynamic")
        self.assertEqual(rc, 0)
        self.assertIn("is static (no INTERP, no NEEDED)", out)

    def test_interp_rejected(self):
        rc, _, err = elf_guard("  INTERP /lib/ld-musl-x86_64.so.1", "")
        self.assertEqual(rc, 1)
        self.assertIn("INTERP", err)

    def test_needed_rejected(self):
        rc, _, err = elf_guard("  LOAD", "  (NEEDED) Shared library: [libc.so]")
        self.assertEqual(rc, 1)
        self.assertIn("NEEDED", err)

    def test_readelf_failure(self):
        script = (
            "file(){ echo 'statically linked'; }\n"
            "readelf(){ return 1; }\n"
            "source .github/release/check-static-elf.sh dummy\n"
        )
        rc, _, err = bash_file(script)
        self.assertEqual(rc, 1)
        self.assertIn("readelf -l failed", err)


class ValidateTagTests(unittest.TestCase):
    def validate(self, tag, version):
        manifest = ".github/release/tests/.tmp_guard.toml"
        with open(manifest, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"[package]\nname = 'socks5-proxy'\nversion = '{version}'\n")
        posix = manifest
        try:
            p = subprocess.run(["bash", ".github/release/validate-tag.sh", tag, posix],
                               capture_output=True, text=True,
                               encoding="utf-8", errors="replace")
            return p.returncode, p.stdout, p.stderr
        finally:
            os.unlink(manifest)

    def test_matching(self):
        rc, out, err = self.validate("v1.2.3", "1.2.3")
        self.assertEqual(rc, 0, err)
        self.assertIn("tag=v1.2.3", out)
        self.assertIn("prerelease=false", out)

    def test_matching_prerelease(self):
        rc, out, err = self.validate("v0.3.10-rc.1", "0.3.10-rc.1")
        self.assertEqual(rc, 0, err)
        self.assertIn("tag=v0.3.10-rc.1", out)
        self.assertIn("prerelease=true", out)

    def test_mismatch(self):
        rc, out, _ = self.validate("v1.2.3", "9.9.9")
        self.assertEqual(rc, 1)
        self.assertNotIn("tag=", out)
        self.assertNotIn("prerelease=", out)


class NightlyLoopTests(unittest.TestCase):
    def loop(self, results):
        with open(NIGHTLY, encoding="utf-8") as fh:
            body = fh.read()
        snippet = body.split('failed_jobs=""', 1)[1].split("run_url=", 1)[0]
        for job, res in results.items():
            snippet = snippet.replace("${{ needs.%s.result }}" % job, res)
        snippet += '\nprintf "failed_jobs=%s\\n" "$failed_jobs"\n'
        rc, out, _ = bash_file(snippet)
        self.assertEqual(rc, 0)
        return re.search(r"^failed_jobs=(.*)$", out, re.M).group(1)

    def test_abandoned_and_skipped_fail(self):
        failed = self.loop({"flaky-hunt": "failure", "vendor-extra": "abandoned",
                            "features": "skipped", "license-audit": "cancelled"})
        self.assertEqual(failed, "flaky-hunt, vendor-extra, features, license-audit")

    def test_all_success_clean(self):
        failed = self.loop({j: "success" for j in
                            ("flaky-hunt", "vendor-extra", "features", "license-audit")})
        self.assertEqual(failed, "")


class WorkflowWiringTests(unittest.TestCase):
    @staticmethod
    def read(path):
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def test_full_ci_gates_build(self):
        rel = self.read(RELEASE)
        self.assertLess(rel.index("needs: [validate, full-ci]"),
                        rel.index("cargo build --locked --release"))

    def test_attest_before_publish(self):
        rel = self.read(RELEASE)
        self.assertLess(rel.index("uses: actions/attest@"),
                        rel.index("bash .github/release/publish.sh"))

    def test_nightly_advisories_locked(self):
        self.assertRegex(self.read(NIGHTLY), r"cargo deny --locked .* check advisories")

    def test_ci_wires_guard_suite(self):
        self.assertIn("python3 -I .github/release/tests/test_guards.py", self.read(CI))


if __name__ == "__main__":
    unittest.main(verbosity=2)
