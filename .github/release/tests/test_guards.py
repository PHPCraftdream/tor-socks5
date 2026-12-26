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
GUARD_CMD = "python3 -I .github/release/tests/test_guards.py"
PLANNER = "scripts/testing/ci_planner.py"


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
JOB_RE = re.compile(r"^  ([A-Za-z][\w-]*):\s*$", re.M)
STEP_RE = re.compile(r"^      - ", re.M)
DISABLED_IF = re.compile(r"^\s+if:\s*(?:false|'false'|\"false\")\s*$", re.M)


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


def job_block(workflow_text, job_name):
    """Text of one top-level job (two-space indent), exclusive of the next job."""
    m = re.search(rf"^  {re.escape(job_name)}:\s*$", workflow_text, re.M)
    if not m:
        return None
    nxt = JOB_RE.search(workflow_text, m.end())
    end = nxt.start() if nxt else len(workflow_text)
    return workflow_text[m.start():end]


def steps_of(job_text):
    """Split a job body into its step texts (six-space '- ' list items)."""
    starts = [m.start() for m in STEP_RE.finditer(job_text)]
    starts.append(len(job_text))
    return [job_text[a:b] for a, b in zip(starts, starts[1:])]


def uncommented(step_text, needle):
    """Uncommented lines of a step containing `needle` (comment runs rejected)."""
    return [l for l in step_text.splitlines()
            if needle in l and not l.lstrip().startswith("#")]


def step_index(steps, predicate, what, testcase):
    found = [i for i, s in enumerate(steps) if predicate(s)]
    testcase.assertEqual(1, len(found), f"expected exactly one {what} step")
    return found[0]


def assert_enabled(testcase, step, what):
    testcase.assertFalse(DISABLED_IF.search(step), f"{what} step must not be disabled")


def validate_step_manifest(workflow_text):
    """The validate-job step must hash the socks5-proxy manifest.

    Scoped to the `validate` job so mutations elsewhere cannot satisfy it.
    Returns the manifest path from the validate-tag.sh invocation, or None.
    """
    job = job_block(workflow_text, "validate")
    if job is None:
        return None
    m = re.search(
        r"validate-tag\.sh\s+\"\$\{?GH_REF_NAME\}?\"\s+(\S+)", job
    )
    return m.group(1) if m else None


class WorkflowGuardsMixin:
    """Shared positive assertions; negatives reuse them under assertRaises."""

    def assert_plan_step_wiring(self, ci_text):
        """Tag env overrides and the actual planner run must live in the SAME
        `id: plan` step of the plan job, enabled, with the planner invoked
        forwarding --event "$EVENT" and --mode "$MODE"."""
        plan_job = job_block(ci_text, "plan")
        self.assertIsNotNone(plan_job, "ci.yml must have a plan job")
        steps = steps_of(plan_job)
        idx = step_index(steps, lambda s: "id: plan" in s,
                         "id: plan", self)
        step = steps[idx]
        assert_enabled(self, step, "plan")

        for name, expr in (("EVENT", TAG_EVENT_EXPR), ("MODE", TAG_MODE_EXPR)):
            lines = [l for l in step.splitlines() if expr in l]
            self.assertEqual(1, len(lines), f"expected one {name} line with: {expr}")
            self.assertTrue(lines[0].lstrip().startswith(f"{name}:"),
                            f"{name} must be an env entry: {lines[0]}")

        cmds = uncommented(step, PLANNER)
        self.assertEqual(1, len(cmds),
                         "exactly one uncommented ci_planner.py invocation required")
        line = cmds[0]
        code, _, comment = line.partition(" #")
        self.assertNotIn("echo", code, "planner command must be executed, not echoed")
        self.assertNotIn(PLANNER, comment, "inline # must not hide the planner command")

        # Anchor the real invocation: the whole command is the planner run
        # redirected to plan.json, with every workflow variable forwarded
        # exactly once; any extra/duplicate --event/--mode spelling, including
        # `--flag=value`, breaks the anchored regex (ci_planner.py:817-820).
        self.assertRegex(
            code,
            rf'^\s*python3? -I {re.escape(PLANNER)} --event "\$EVENT"'
            rf' --base "\$BASE" --head "\$HEAD" --base-ref "\$BASE_REF"'
            rf' --mode "\$MODE"\s*>\s*plan\.json\s*$',
            "planner must forward workflow variables exactly once")
        for flag in ("--event", "--mode"):
            self.assertNotIn(flag, comment,
                             "inline # must not hide planner arguments")

    def assert_guard_suite_in_plan_job(self, ci_text):
        """The guard suite must run unconditionally inside the plan job —
        never in a plan-gated job and never under a skipping `if:`."""
        plan_job = job_block(ci_text, "plan")
        self.assertIsNotNone(plan_job, "ci.yml must have a plan job")
        steps = steps_of(plan_job)
        hits = [i for i, s in enumerate(steps)
                if uncommented(s, GUARD_CMD)]
        self.assertEqual(1, len(hits),
                         f"expected exactly one {GUARD_CMD} step in the plan job")
        assert_enabled(self, steps[hits[0]], "guard suite")
        gated = [j for j in job_names(ci_text) if j != "plan"
                 for s in steps_of(job_block(ci_text, j) or "")
                 if uncommented(s, GUARD_CMD)]
        self.assertEqual([], gated,
                         f"guard suite must not run in gated jobs: {gated}")

    def assert_validate_step_manifest(self, text):
        self.assertEqual(MANIFEST, validate_step_manifest(text))

    def assert_release_chain(self, release_text):
        """Scoped to the release job: enabled preflight (id + --preflight run),
        enabled actions/attest@40hex consuming preflight subjects (if: and
        subject-path in the SAME step), then the final publish."""
        job = job_block(release_text, "release")
        self.assertIsNotNone(job, "release.yml must have a release job")
        steps = steps_of(job)

        pub_steps = [(i, publish_run_lines(s))
                     for i, s in enumerate(steps) if publish_run_lines(s)]
        self.assertEqual(2, len(pub_steps),
                         "release job must have exactly preflight + final publish")

        pre_i, pre_lines = pub_steps[0]
        pre = steps[pre_i]
        assert_enabled(self, pre, "preflight")
        self.assertEqual(1, len(pre_lines),
                         "preflight step must carry exactly one publish.sh run")
        self.assertEqual(" --preflight", pre_lines[0][1],
                         "preflight run must invoke publish.sh --preflight")
        self.assertIn("id: preflight", pre, "preflight step must carry id: preflight")

        att_i = step_index(
            steps,
            lambda s: any(re.match(r"^\s*-\s+uses:\s*actions/attest@[0-9a-f]{40}"
                                   r"(?:\s+#.*)?$", l)
                          for l in s.splitlines()),
            "active '- uses: actions/attest@40hex' line", self)
        att = steps[att_i]
        assert_enabled(self, att, "attest")
        att_uses = [l for l in att.splitlines()
                    if re.match(r"^\s*-\s+uses:\s*actions/attest@[0-9a-f]{40}"
                                r"(?:\s+#.*)?$", l)]
        self.assertEqual(1, len(att_uses),
                         "attest step must carry exactly one active uses: line")
        att_if = [l for l in att.splitlines()
                  if re.match(r"^\s*if: steps\.preflight\.outputs\.subjects != ''"
                              r"(?:\s+#.*)?$", l)]
        self.assertEqual(1, len(att_if),
                         "attest must carry the exact active subjects conditional "
                         "(no appended && false / comment)")
        att_path = [l for l in att.splitlines()
                    if re.match(r"^\s*subject-path: "
                                r"\$\{\{ steps\.preflight\.outputs\.subjects \}\}"
                                r"(?:\s+#.*)?$", l)]
        self.assertEqual(1, len(att_path),
                         "attest subject-path must consume preflight subjects "
                         "on an exact active line")

        final = steps[pub_steps[1][0]]
        assert_enabled(self, final, "final publish")
        final_lines = pub_steps[1][1]
        self.assertEqual(1, len(final_lines),
                         "final publish step must carry exactly one publish.sh run")
        self.assertEqual("", final_lines[0][1],
                         "final publish must be the bare publish.sh invocation, "
                         "not the preflight invocation")
        self.assertLess(pre_i, att_i, "preflight must precede attest")
        self.assertLess(att_i, pub_steps[1][0],
                        "attest must precede the final publish")


PUBLISH_RUN = re.compile(
    r"^\s*run:\s*bash \.github/release/publish\.sh( --preflight)?(?:\s+#.*)?$")


def publish_run_lines(step):
    """Active anchored `run:` lines invoking publish.sh, with their argv tail.

    An echoed command (`run: echo bash ...`) does not match, and an inline
    YAML comment is tolerated only after the exact anchored command.
    """
    hits = []
    for l in step.splitlines():
        if l.lstrip().startswith("#"):
            continue
        m = PUBLISH_RUN.match(l)
        if m:
            hits.append((l, m.group(1) or ""))
    return hits


def job_names(workflow_text):
    return JOB_RE.findall(workflow_text)


TAG_EVENT_EXPR = "github.ref_type == 'tag' && 'workflow_dispatch'"
TAG_MODE_EXPR = "github.ref_type == 'tag' && 'sprint-full'"


class WorkflowWiringTests(WorkflowGuardsMixin, unittest.TestCase):
    def read(self, path):
        return read(path)

    def test_full_ci_gates_build(self):
        rel = self.read(RELEASE)
        self.assertLess(rel.index("needs: [validate, full-ci]"),
                        rel.index("cargo build --locked --release"))

    def test_release_chain_preflight_attest_publish(self):
        self.assert_release_chain(self.read(RELEASE))

    def test_plan_step_wiring_tag_env_and_planner_args(self):
        self.assert_plan_step_wiring(self.read(CI))

    def test_guard_suite_runs_in_unconditional_plan_job(self):
        self.assert_guard_suite_in_plan_job(self.read(CI))

    def test_nightly_advisories_locked(self):
        self.assertRegex(self.read(NIGHTLY), r"cargo deny --locked .* check advisories")

    def test_ci_wires_guard_suite(self):
        self.assertIn(GUARD_CMD, self.read(CI))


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
        self.assert_plan_step_wiring(self.read(CI))

    def test_mode_mutation_is_caught(self):
        ci = self.read(CI)
        mutated = ci.replace(TAG_MODE_EXPR,
                             "github.ref_type == 'tag' && inputs.mode", 1)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_event_mutation_is_caught(self):
        # The planner-relevant EVENT must stay forced to workflow_dispatch
        # on tags; falling back to github.event_name unfixes the override.
        ci = self.read(CI)
        mutated = ci.replace(TAG_EVENT_EXPR, "github.event_name", 1)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_missing_mode_flag_is_caught(self):
        ci = self.read(CI)
        mutated = ci.replace(' --mode "$MODE"', "", 1)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_missing_event_flag_is_caught(self):
        ci = self.read(CI)
        mutated = ci.replace(' --event "$EVENT"', "", 1)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_hardcoded_mode_is_caught(self):
        ci = self.read(CI)
        mutated = ci.replace('--mode "$MODE"', "--mode affected", 1)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_hardcoded_event_is_caught(self):
        ci = self.read(CI)
        mutated = ci.replace('--event "$EVENT"', "--event workflow_dispatch", 1)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_commented_out_planner_run_is_caught(self):
        ci = self.read(CI)
        i = ci.index(PLANNER)
        line_start = ci.rindex("\n", 0, i) + 1
        mutated = ci[:line_start] + "# " + ci[line_start:]
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_echoed_planner_run_is_caught(self):
        ci = self.read(CI)
        mutated = ci.replace("python -I " + PLANNER,
                             "echo python -I " + PLANNER, 1)
        self.assertNotEqual(ci, mutated)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_inline_comment_hiding_mode_arg_is_caught(self):
        ci = self.read(CI)
        mutated = ci.replace('--mode "$MODE" > plan.json',
                             '# --mode "$MODE" > plan.json', 1)
        self.assertNotEqual(ci, mutated)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_duplicate_mode_flag_is_caught(self):
        ci = self.read(CI)
        mutated = ci.replace('--mode "$MODE"', '--mode "$MODE" --mode affected', 1)
        self.assertNotEqual(ci, mutated)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_duplicate_event_flag_is_caught(self):
        ci = self.read(CI)
        mutated = ci.replace('--event "$EVENT"',
                             '--event "$EVENT" --event workflow_dispatch', 1)
        self.assertNotEqual(ci, mutated)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_equals_mode_mutation_is_caught(self):
        # argparse `store` keeps the last --mode; an inserted --mode=affected
        # before the plan.json redirect must not slip past the anchor.
        ci = self.read(CI)
        mutated = ci.replace('--mode "$MODE" > plan.json',
                             '--mode "$MODE" --mode=affected > plan.json', 1)
        self.assertNotEqual(ci, mutated)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_equals_event_mutation_is_caught(self):
        # Same for --event=push: last occurrence would win in argparse.
        ci = self.read(CI)
        mutated = ci.replace('--event "$EVENT"',
                             '--event "$EVENT" --event=push', 1)
        self.assertNotEqual(ci, mutated)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_disabled_plan_step_is_caught(self):
        ci = self.read(CI)
        mutated = ci.replace("      - id: plan\n",
                             "      - id: plan\n        if: false\n", 1)
        self.assertNotEqual(ci, mutated)
        with self.assertRaises(AssertionError):
            self.assert_plan_step_wiring(mutated)

    def test_guard_suite_moved_out_of_plan_job_is_caught(self):
        ci = self.read(CI)
        plan = job_block(ci, "plan")
        guard_step = next(s for s in steps_of(plan) if uncommented(s, GUARD_CMD))
        without = ci.replace(guard_step, "", 1)
        with self.assertRaises(AssertionError):
            self.assert_guard_suite_in_plan_job(without)
        # Re-added under a disabling condition: still caught.
        disabled = ci.replace(guard_step,
                              guard_step.replace("shell: bash",
                                                 "if: false\n        shell: bash", 1), 1)
        self.assertNotEqual(ci, disabled)
        with self.assertRaises(AssertionError):
            self.assert_guard_suite_in_plan_job(disabled)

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

    def test_attest_removed_is_caught(self):
        rel = self.read(RELEASE)
        att = next(s for s in steps_of(job_block(rel, "release"))
                   if re.search(r"uses:\s*actions/attest@", s))
        with self.assertRaises(AssertionError):
            self.assert_release_chain(rel.replace(att, "", 1))

    def test_attest_replaced_with_other_action_is_caught(self):
        rel = self.read(RELEASE)
        mutated = rel.replace("uses: actions/attest@",
                              "uses: actions/attest-build-provenance@", 1)
        self.assertNotEqual(rel, mutated)
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)

    def test_attest_unpinned_is_caught(self):
        rel = self.read(RELEASE)
        mutated = re.sub(r"actions/attest@[0-9a-f]{40}",
                         "actions/attest@v4", rel, count=1)
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)

    def test_attest_disabled_is_caught(self):
        rel = self.read(RELEASE)
        mutated = rel.replace(
            "        if: steps.preflight.outputs.subjects != ''\n"
            "        with:\n"
            "          subject-path:",
            "        if: false\n"
            "        with:\n"
            "          subject-path:", 1)
        self.assertNotEqual(rel, mutated)
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)

    def test_attest_wrong_if_is_caught(self):
        rel = self.read(RELEASE)
        mutated = rel.replace(
            "if: steps.preflight.outputs.subjects != ''",
            "if: steps.preflight.outputs.subjects == ''", 1)
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)

    def test_attest_wildcard_subject_path_bypass_is_caught(self):
        # Attesting the artifact wildcard directly (no preflight subjects)
        # must fail the chain guard.
        rel = self.read(RELEASE)
        mutated = rel.replace(
            "subject-path: ${{ steps.preflight.outputs.subjects }}",
            "subject-path: artifacts/tor-socks5-*", 1)
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)

    def test_commented_attest_action_is_caught(self):
        rel = self.read(RELEASE)
        mutated = rel.replace("- uses: actions/attest@",
                              "# - uses: actions/attest@", 1)
        self.assertNotEqual(rel, mutated)
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)

    def test_attest_if_appended_and_false_is_caught(self):
        rel = self.read(RELEASE)
        mutated = rel.replace(
            "if: steps.preflight.outputs.subjects != ''",
            "if: steps.preflight.outputs.subjects != '' && false", 1)
        self.assertNotEqual(rel, mutated)
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)

    def test_attest_subject_path_commented_is_caught(self):
        rel = self.read(RELEASE)
        mutated = rel.replace(
            "          subject-path: ${{ steps.preflight.outputs.subjects }}",
            "          # subject-path: ${{ steps.preflight.outputs.subjects }}", 1)
        self.assertNotEqual(rel, mutated)
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)

    def test_attest_order_swap_is_caught(self):
        rel = self.read(RELEASE)
        job = job_block(rel, "release")
        steps = steps_of(job)
        pre = next(s for s in steps if "id: preflight" in s)
        att = next(s for s in steps
                   if re.search(r"^\s*-\s+uses:\s*actions/attest@", s, re.M))
        pos_pre, pos_att = rel.index(pre), rel.index(att)
        self.assertLess(pos_pre, pos_att)
        mutated = (rel[:pos_pre] + att + rel[pos_pre + len(pre):pos_att]
                   + pre + rel[pos_att + len(att):])
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)

    def test_preflight_broken_cli_args_are_caught(self):
        rel = self.read(RELEASE)
        mutated = rel.replace("--preflight", "--pre-flight", 1)
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)

    def test_preflight_removed_flag_is_caught(self):
        rel = self.read(RELEASE)
        mutated = rel.replace("publish.sh --preflight", "publish.sh", 1)
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)

    def test_preflight_echoed_run_is_caught(self):
        rel = self.read(RELEASE)
        mutated = rel.replace(
            "run: bash .github/release/publish.sh --preflight",
            "run: echo bash .github/release/publish.sh --preflight", 1)
        self.assertNotEqual(rel, mutated)
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)

    def test_preflight_disabled_is_caught(self):
        rel = self.read(RELEASE)
        mutated = rel.replace(
            "      - name: Preflight\n        id: preflight\n",
            "      - name: Preflight\n        id: preflight\n        if: false\n", 1)
        self.assertNotEqual(rel, mutated)
        with self.assertRaises(AssertionError):
            self.assert_release_chain(mutated)


if __name__ == "__main__":
    unittest.main(verbosity=2)
