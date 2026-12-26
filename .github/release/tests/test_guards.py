#!/usr/bin/env python3
"""Offline guards: check-static-elf.sh, validate-tag.sh, nightly loop, workflow wiring.

CI (repo-root cwd): python3 -I .github/release/tests/test_guards.py
No cargo, no git writes, no network; file/readelf are mocked shell functions
and gh is never invoked (the nightly loop is replayed locally).
"""

import glob
import os
import re
import subprocess
import unittest
from pathlib import Path

REPO = os.getcwd()
TMP_SH = ".github/release/tests/.tmp_guard.sh"
NIGHTLY = ".github/workflows/nightly.yml"
RELEASE = ".github/workflows/release.yml"
CI = ".github/workflows/ci.yml"
MANIFEST = "apps/socks5-proxy/Cargo.toml"


def read(path):
    return Path(path).read_text(encoding="utf-8")


def bash_file(script):
    """Run a snippet from a repo-local temp script file (POSIX-safe path)."""
    Path(TMP_SH).write_text(script, encoding="utf-8", newline="\n")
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
        Path(manifest).write_text(
            f"[package]\nname = 'socks5-proxy'\nversion = '{version}'\n",
            encoding="utf-8", newline="\n")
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
        body = read(NIGHTLY)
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


GLOB_WORKFLOWS = ".github/workflows/*.y*ml"
GLOB_ACTIONS = ".github/actions/**/action.y*ml"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)", re.M)
PINNED_SHA = re.compile(r"@[0-9a-f]{40}(?=\s|$)")


def unpinned_uses_text(text, origin="<mutated>"):
    bad = []
    for m in USES.finditer(text):
        ref = m.group(1)
        if not ref.startswith("./") and not HEX40.match(ref.split("@", 1)[-1]):
            bad.append(f"{origin}: {ref}")
    return bad


def unpinned_uses():
    """Collect pin violations across every workflow and local composite action.

    Third-party `uses:` refs must be pinned to a 40-hex commit SHA; local
    refs (starting with './', e.g. the reusable ci.yml call and composite
    actions in this repository) are exempt.
    """
    bad = []
    for path in sorted(glob.glob(GLOB_WORKFLOWS, recursive=True)
                       + glob.glob(GLOB_ACTIONS, recursive=True)):
        bad.extend(unpinned_uses_text(read(path), path))
    return bad


def validate_step_manifest(workflow_text):
    """The release validate step must hash the socks5-proxy manifest.

    Returns the manifest path from the validate-tag.sh invocation, or None.
    """
    m = re.search(
        r"validate-tag\.sh\s+\"\$\{?GH_REF_NAME\}?\"\s+(\S+)", workflow_text
    )
    return m.group(1) if m else None


class WorkflowGuardsMixin:
    """Shared positive assertions; negatives reuse them under assertRaises."""

    def assert_tag_overrides(self, text):
        """The plan step must force EVENT=workflow_dispatch and
        MODE=sprint-full on tag pushes (env lines, one occurrence each)."""
        def env_line(name, expr):
            lines = [l for l in text.splitlines() if expr in l]
            self.assertEqual(1, len(lines), f"expected one {name} line with: {expr}")
            self.assertTrue(lines[0].lstrip().startswith(f"{name}:"),
                            f"{name} must be an env entry: {lines[0]}")
            return lines[0]

        env_line("EVENT", TAG_EVENT_EXPR)
        env_line("MODE", TAG_MODE_EXPR)

    def assert_validate_step_manifest(self, text):
        self.assertEqual(MANIFEST, validate_step_manifest(text))

    def assert_attest_order(self, text):
        """Preflight first, attest consumes its subjects output, final publish last.

        The final publish is located via rindex and must not be the preflight
        invocation (which shares the publish.sh prefix).
        """
        def locate(needle):
            try:
                return text.index(needle)
            except ValueError:
                self.fail(f"missing required fragment: {needle!r}")

        preflight = locate("bash .github/release/publish.sh --preflight")
        subjects = locate("subject-path: ${{ steps.preflight.outputs.subjects }}")
        final = text.rindex("bash .github/release/publish.sh")
        self.assertLess(preflight, subjects, "preflight must precede attest subject-path")
        self.assertLess(subjects, final, "attest must precede the final publish")
        self.assertNotIn("--preflight", text[final:],
                         "rindex must land on the final publish, not the preflight")


TAG_EVENT_EXPR = "github.ref_type == 'tag' && 'workflow_dispatch'"
TAG_MODE_EXPR = "github.ref_type == 'tag' && 'sprint-full'"


class WorkflowWiringTests(WorkflowGuardsMixin, unittest.TestCase):
    def read(self, path):
        return read(path)

    def test_full_ci_gates_build(self):
        rel = self.read(RELEASE)
        self.assertLess(rel.index("needs: [validate, full-ci]"),
                        rel.index("cargo build --locked --release"))

    def test_attest_preflight_subjects_then_publish(self):
        self.assert_attest_order(self.read(RELEASE))

    def test_nightly_advisories_locked(self):
        self.assertRegex(self.read(NIGHTLY), r"cargo deny --locked .* check advisories")

    def test_ci_wires_guard_suite(self):
        self.assertIn("python3 -I .github/release/tests/test_guards.py", self.read(CI))


class WorkflowMutationTests(WorkflowGuardsMixin, unittest.TestCase):
    """Offline negative regressions: each guard must catch its mutation."""

    def read(self, path):
        return read(path)

    def test_all_workflows_pin_actions_to_40_hex(self):
        bad = unpinned_uses()
        self.assertEqual([], bad, "unpinned third-party uses: %s" % bad)

    def test_mutable_tag_pin_is_caught(self):
        ci = self.read(CI)
        mutated, n = PINNED_SHA.subn("@v7", ci, count=1)
        self.assertEqual(1, n, "expected a pinned checkout SHA to demote")
        bad = unpinned_uses_text(mutated)
        self.assertEqual(1, len(bad), bad)
        self.assertIn("checkout@v7", bad[0])

    def test_uppercase_sha_is_caught(self):
        bad = unpinned_uses_text("- uses: actions/checkout@" + "A" * 40)
        self.assertEqual(1, len(bad))

    def test_short_sha_is_caught(self):
        bad = unpinned_uses_text("- uses: actions/checkout@" + "a" * 12)
        self.assertEqual(1, len(bad))

    def test_local_workflow_ref_is_allowed(self):
        self.assertEqual([], unpinned_uses_text("      uses: ./.github/workflows/ci.yml"))

    def test_local_composite_action_ref_is_allowed(self):
        self.assertEqual([], unpinned_uses_text("      uses: ./.github/actions/setup/action.yml"))

    def test_release_full_ci_calls_local_ci_workflow(self):
        rel = self.read(RELEASE)
        m = re.search(r"^\s*uses:\s*(\S+)\s*$", rel[rel.index("full-ci:"):], re.M)
        self.assertIsNotNone(m)
        self.assertEqual("./.github/workflows/ci.yml", m.group(1))

    def test_release_full_ci_call_is_caught_when_repointed(self):
        rel = self.read(RELEASE)
        mutated = rel.replace("uses: ./.github/workflows/ci.yml",
                              "uses: evil/ci.yml@" + "a" * 40, 1)
        self.assertNotEqual(rel, mutated)
        m = re.search(r"^\s*uses:\s*(\S+)\s*$",
                      mutated[mutated.index("full-ci:"):], re.M)
        self.assertNotEqual("./.github/workflows/ci.yml", m.group(1))

    def test_tag_push_selects_sprint_full_mode(self):
        self.assert_tag_overrides(self.read(CI))

    def test_mode_mutation_is_caught(self):
        ci = self.read(CI)
        mutated = ci.replace(TAG_MODE_EXPR,
                             "github.ref_type == 'tag' && inputs.mode", 1)
        with self.assertRaises(AssertionError):
            self.assert_tag_overrides(mutated)

    def test_event_mutation_is_caught(self):
        # The planner-relevant EVENT must stay forced to workflow_dispatch
        # on tags; falling back to github.event_name unfixes the override.
        ci = self.read(CI)
        mutated = ci.replace(TAG_EVENT_EXPR, "github.event_name", 1)
        with self.assertRaises(AssertionError):
            self.assert_tag_overrides(mutated)

    def test_validate_step_hashes_socks5_proxy_manifest(self):
        self.assert_validate_step_manifest(self.read(RELEASE))

    def test_wrong_manifest_mutation_is_caught(self):
        rel = self.read(RELEASE)
        mutated = rel.replace(MANIFEST, "Cargo.toml", 1)
        with self.assertRaises(AssertionError):
            self.assert_validate_step_manifest(mutated)

    def test_missing_manifest_argument_mutation_is_caught(self):
        rel = self.read(RELEASE)
        mutated = rel.replace(
            'validate-tag.sh "$GH_REF_NAME" ' + MANIFEST,
            'validate-tag.sh "$GH_REF_NAME"', 1)
        with self.assertRaises(AssertionError):
            self.assert_validate_step_manifest(mutated)

    def test_attest_wildcard_subject_path_bypass_is_caught(self):
        # Attesting the artifact wildcard directly (no preflight subjects)
        # must fail the ordering guard.
        rel = self.read(RELEASE)
        mutated = rel.replace(
            "subject-path: ${{ steps.preflight.outputs.subjects }}",
            "subject-path: artifacts/tor-socks5-*", 1)
        with self.assertRaises(AssertionError):
            self.assert_attest_order(mutated)

    def test_attest_order_swap_is_caught(self):
        rel = self.read(RELEASE)
        preflight_line = "bash .github/release/publish.sh --preflight"
        i = rel.index(preflight_line)
        # Move the preflight invocation after the final publish.
        mutated = rel.replace(preflight_line + "\n", "", 1)
        mutated = mutated.rstrip("\n") + "\n          " + preflight_line + "\n"
        self.assertGreater(mutated.index(preflight_line), i)
        with self.assertRaises(AssertionError):
            self.assert_attest_order(mutated)


if __name__ == "__main__":
    unittest.main(verbosity=2)
