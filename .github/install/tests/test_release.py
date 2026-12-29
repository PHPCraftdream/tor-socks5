# -*- coding: utf-8 -*-
"""Offline-тесты реальных release-хелперов (validate-tag.sh, publish.sh) как подпроцессов + узкая проверка wiring'а release.yml; gh — stub. Запуск: python3 -I .github/install/tests/test_release.py (Ubuntu)."""

import json
import os
import shlex
import shutil
import stat
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fixtures as fx
sys.path.insert(0, os.path.join(fx.REPO_ROOT, ".github", "release"))
import test_source_companion as source_tests
import source_companion as companion

REMOTE_REPO = "octo-cat/tor-socks5"
TAG = "v1.2.3"
UNIX_TARGETS = ("x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl",
                "aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl",
                "x86_64-apple-darwin", "aarch64-apple-darwin")
WIN_TARGETS = ("x86_64-pc-windows-msvc",)
GH = shutil.which("gh")  # настоящий gh не нужен: stub добавляется в PATH
COMBINED_SUMS = "SHA256SUMS"
UPLOADS29 = ["upload"] * 29
PUBLISHED_TAIL = ["get-by-id", "sha", "patch", "get-by-id"]


def expected_names(tag):
    """The 28 legacy release assets (binaries, source companions, sidecars)."""
    names = []
    for t in UNIX_TARGETS:
        names += ["tor-socks5-%s-%s.tar.gz" % (tag, t),
                  "tor-socks5-%s-%s.tar.gz.sha256" % (tag, t)]
    for t in WIN_TARGETS:
        names += ["tor-socks5-%s-%s.zip" % (tag, t),
                  "tor-socks5-%s-%s.zip.sha256" % (tag, t)]
    for t in UNIX_TARGETS + WIN_TARGETS:
        names += ["tor-socks5-%s-%s-source.tar.gz" % (tag, t),
                  "tor-socks5-%s-%s-source.tar.gz.sha256" % (tag, t)]
    return names


def release_names(tag):
    """Full 29-name set: the 28 legacy assets plus the combined SHA256SUMS."""
    return expected_names(tag) + [COMBINED_SUMS]


def combined_sums_text(d, tag):
    """Deterministic expected SHA256SUMS text: 14 sorted archives, LC_ALL=C."""
    archives = sorted(n for n in expected_names(tag)
                      if not n.endswith(".sha256"))
    self_check = len(archives)
    assert self_check == 14, archives
    return "".join(
        "%s  %s\n" % (fx.sha256_hex(fx.file_bytes(os.path.join(d, n))), n)
        for n in archives)


def read_state(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def parse_job_blocks(lines):
    """Split a workflow YAML into top-level job name -> block-text mapping."""
    jobs, cur = {}, None
    for line in lines:
        if (line.startswith("  ") and not line.startswith("   ")
                and line.rstrip().endswith(":")
                and ":" not in line.strip()[:-1]):
            cur = line.strip()[:-1]
            jobs[cur] = []
        elif cur is not None:
            jobs[cur].append(line)
    return {k: "\n".join(v) for k, v in jobs.items()}


def read_log(path):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8-sig") as f:
        return [json.loads(line) for line in f if line.strip()]


def mutations(log):
    return [r for r in log if r["mutation"]]


def call_kinds(log):
    """Фактическая последовательность вызовов gh по журналу."""
    kinds = []
    for r in log:
        a = r["argv"]
        if a[:2] == ["release", "create"]: kinds.append("create")
        elif a[:2] == ["release", "upload"]: kinds.append("upload")
        elif a[:1] != ["api"]: continue
        elif a[1:3] == ["--paginate", "--slurp"]: kinds.append("list")
        elif "--method" in a: kinds.append("patch")
        else:
            endpoints = [x for x in a if isinstance(x, str)
                         and x.startswith("repos/")]
            ep = endpoints[-1] if endpoints else ""
            kinds.append("sha" if "/commits/refs/tags/" in ep else
                         "get-by-tag" if "/releases/tags/" in ep
                         else "get-by-id")
    return kinds


def has_call(log, substr):
    return any(any(substr in x for x in r["argv"] if isinstance(x, str))
               for r in log)


class ValidateTagTests(unittest.TestCase):
    def setUp(self):
        self.area = fx.TempArea(self)

    def run_vt(self, argv=(), env_tag=None):
        env = dict(os.environ)
        env.pop("TAG", None)
        if env_tag is not None:
            env["TAG"] = env_tag
        return fx.run_cmd(["bash", fx.VALIDATE_TAG_SH] + list(argv), env=env)

    def test_valid_tags_exact_stdout(self):
        cases = [("v0.0.0", "false"), ("v0.3.10", "false"),
                 ("v10.20.300", "false"), ("v1.2.3-rc.1", "true"),
                 ("v1.2.3-0", "true"), ("v1.2.3-10", "true")]
        for tag, pre in cases:
            with self.subTest(tag=tag):
                p = self.run_vt([tag])
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(p.stdout.decode(), "tag=%s\nprerelease=%s\n"
                                 % (tag, pre))

    def test_env_tag_fallback(self):
        p = self.run_vt(env_tag="v0.3.10")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout.decode(), "tag=v0.3.10\nprerelease=false\n")

    def test_invalid_tags(self):
        bad = ["0.1.2", "v0.3", "v0.3.0.1", "v01.2.3", "v1.02.3", "v1.2.03",
               "v1.2.3+build", "v1.2.3-.rc", "v1.2.3-rc.", "v1.2.3-rc..1",
               "v1.2.3-01", "v1.2.3\n", 'v1.2.3"x', "v1.2.3 rc", ""]
        for tag in bad:
            with self.subTest(tag=repr(tag)):
                p = self.run_vt([tag])
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(p.stdout, b"")
        p = self.run_vt()
        self.assertNotEqual(p.returncode, 0)
        p = self.run_vt([""], env_tag="v1.2.3")
        self.assertNotEqual(p.returncode, 0)
        p = self.run_vt(env_tag="")
        self.assertNotEqual(p.returncode, 0)


class PublisherTests(unittest.TestCase):
    def setUp(self):
        self.area = fx.TempArea(self)
        bin_dir = self.area.subdir("bin")
        fx.write_executable(bin_dir, "gh", "\n" + fx._stub_source("gh_mock.py"))
        self.bin_dir = bin_dir
        self.source_fixture = source_tests.SourceFixture(self)
        self.source_fixture.install_cargo_stub(self.bin_dir)

    def gh_state(self, **kw):
        state = {"releases": kw.pop("releases", []),
                 "tags": kw.pop("tags", [TAG]), "next_id": kw.pop("next_id", 100),
                 "tag_sha": kw.pop("tag_sha", self.source_fixture.commit),
                 "latest_tag": kw.pop("latest_tag", "v0.9.0")}
        state.update(kw)
        path = os.path.join(self.area.path, "gh-state.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(state, f)
        return path

    def make_artifacts(self, tag, content_prefix=b"archive-marker"):
        """Build seven marker archives, checksums, and complete source companions."""
        d = self.area.subdir("artifacts")
        archives = [n for n in expected_names(tag) if not n.endswith(".sha256")
                    and "-source.tar.gz" not in n]
        self.assertEqual(len(archives), 7)
        for name in archives:
            data = content_prefix + b":" + name.encode("ascii") + b"\n"
            p = os.path.join(d, name)
            with open(p, "wb") as f:
                f.write(data)
            h = fx.sha256_hex(fx.file_bytes(p))
            sep, eol = (" *", "") if name.endswith(".zip") else ("  ", "\n")
            with open(p + ".sha256", "wb") as f:
                f.write(fx.checksum_text(h, name, sep=sep, eol=eol).encode("ascii"))
        for target in UNIX_TARGETS + WIN_TARGETS:
            companion.create_companion(d, tag, self.source_fixture.commit, target,
                                       self.source_fixture.project,
                                       self.source_fixture.vendor_root,
                                       self.source_fixture.native_material(target))
        sums = os.path.join(d, "SHA256SUMS")  # left by an earlier publish run
        if os.path.exists(sums): os.remove(sums)
        self.assertEqual(sorted(os.listdir(d)), sorted(expected_names(tag)))
        return d

    def run_publish(self, state_path, tag=TAG, prerelease="false",
                    artifacts_dir=None, preflight=False):
        env = dict(os.environ)
        env["PATH"] = self.bin_dir + os.pathsep + env["PATH"]
        env["GH_MOCK_STATE"] = state_path
        env["GH_MOCK_LOG"] = os.path.join(self.area.path, "gh-log.jsonl")
        env["TAG"] = tag
        env["PRERELEASE"] = prerelease
        env["ARTIFACTS_DIR"] = artifacts_dir or os.path.join(self.area.path,
                                                             "artifacts")
        env["REMOTE_REPO"] = REMOTE_REPO
        env["GH_TOKEN"] = "dummy-token-for-offline-tests"
        env["SOURCE_COMMIT"] = self.source_fixture.commit
        env["GITHUB_OUTPUT"] = os.path.join(self.area.path,
                                            "github-output.txt")
        log_path = os.path.join(self.area.path, "gh-log.jsonl")
        if os.path.exists(log_path):
            os.remove(log_path)
        argv = ["bash", fx.PUBLISH_SH] + (["--preflight"] if preflight else [])
        return fx.run_cmd(argv, env=env,
                          cwd=self.source_fixture.repo_root)

    def github_output(self):
        with open(os.path.join(self.area.path, "github-output.txt"),
                  encoding="utf-8") as f:
            return f.read()

    def assets_of(self, state, tag=TAG):
        for r in state["releases"]:
            if r["tag_name"] == tag:
                return r
        return None

    def published_release(self, assets):
        return {"id": 5, "tag_name": TAG, "draft": False,
                "prerelease": False, "assets": assets}

    def log(self):
        return read_log(os.path.join(self.area.path, "gh-log.jsonl"))

    def assert_no_mutations(self):
        self.assertEqual(mutations(self.log()), [])

    def draft_release(self, assets=None, **kw):
        """Standard draft release object used by resume-path tests."""
        rel = {"id": 7, "tag_name": TAG, "draft": True,
               "prerelease": False, "assets": assets or []}
        rel.update(kw)
        return rel

    def test_absent_create_upload_publish(self):
        d = self.make_artifacts(TAG)
        sp = self.gh_state()
        p = self.run_publish(sp)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertIn("Готово", p.stdout.decode())
        state = read_state(sp)
        rel = self.assets_of(state)
        self.assertIsNotNone(rel)
        self.assertFalse(rel["draft"])
        names = sorted(a["name"] for a in rel["assets"])
        self.assertEqual(names, sorted(release_names(TAG)))
        self.assertIn(COMBINED_SUMS, names)
        with open(os.path.join(d, COMBINED_SUMS), "rb") as f:
            generated = f.read()
        self.assertEqual(generated,
                         combined_sums_text(d, TAG).encode("ascii"))
        self.assertNotIn(b"\r", generated)
        self.assertTrue(generated.endswith(b"\n"))
        for target in UNIX_TARGETS + WIN_TARGETS:
            _, source_name = companion.names(TAG, target)
            members = source_tests._bundle_members(os.path.join(d, source_name))
            self.assertEqual(members["project.tar"], self.source_fixture.project)
        for asset in rel["assets"]:
            self.assertEqual(asset["state"], "uploaded")
            self.assertEqual(asset["size"],
                             os.path.getsize(os.path.join(d, asset["name"])))
        self.assertEqual(state["patch_body"],
                         {"draft": False, "prerelease": False,
                          "make_latest": "legacy"})
        self.assertEqual(state["make_latest"], "legacy")
        self.assertEqual(state["latest_tag"], TAG)
        self.assertIn("tor-socks5-%s-%s.tar.gz.sha256" % (TAG, UNIX_TARGETS[0]),
                      names)
        self.assertFalse(any("-target-" in n for n in names))
        log = self.log()
        self.assertEqual(len(mutations(log)), 31)
        create = mutations(log)[0]["argv"]
        self.assertIn("--draft", create)
        self.assertIn("--verify-tag", create)
        self.assertEqual(call_kinds(log),
                         ["list", "sha", "create", "list", "get-by-id"]
                         + UPLOADS29 + PUBLISHED_TAIL)
        self.assertFalse(has_call(log, "releases/tags/"))

    def test_draft_resume(self):
        d = self.make_artifacts(TAG)
        sp = self.gh_state(releases=[self.draft_release(
            assets=[{"name": expected_names(TAG)[0], "size": 1,
                     "state": "uploaded"}])])
        p = self.run_publish(sp)
        self.assertEqual(p.returncode, 0, p.stderr)
        state = read_state(sp)
        rel = self.assets_of(state)
        self.assertFalse(rel["draft"])
        self.assertEqual(len(rel["assets"]), 29)
        log = self.log()
        self.assertNotIn("create", mutations(log)[0]["argv"])
        self.assertEqual(call_kinds(log),
                         ["list", "sha", "get-by-id"] + UPLOADS29
                         + PUBLISHED_TAIL)
        self.assertFalse(has_call(log, "releases/tags/"))
        self.assertEqual(read_state(sp)["latest_tag"], TAG)

    def test_missing_source_companion_zero_gh_calls(self):
        artifacts = self.make_artifacts(TAG)
        source_name = companion.names(TAG, companion.TARGETS[0])[1]
        os.remove(os.path.join(artifacts, source_name))
        state_path = self.gh_state()
        result = self.run_publish(state_path, artifacts_dir=artifacts)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(read_log(os.path.join(self.area.path, "gh-log.jsonl")), [])

    def test_remote_missing_companion_fails_without_patch(self):
        artifacts = self.make_artifacts(TAG)
        assets = [{"name": name,
                   "size": os.path.getsize(os.path.join(artifacts, name)),
                   "state": "uploaded"}
                  for name in expected_names(TAG)
                  if name != companion.names(TAG, companion.TARGETS[0])[1]]
        state_path = self.gh_state(releases=[{"id": 7, "tag_name": TAG,
                                              "draft": False, "prerelease": False,
                                              "assets": assets}])
        result = self.run_publish(state_path, artifacts_dir=artifacts)
        self.assertNotEqual(result.returncode, 0)
        log = self.log()
        self.assertFalse(any("upload" in record["argv"] for record in log))
        self.assertFalse(any("--method" in record["argv"] for record in log))
        self.assertEqual(mutations(log), [])

    def test_published_noop_zero_mutations(self):
        d = self.make_artifacts(TAG)
        assets = [{"name": n, "size": os.path.getsize(os.path.join(d, n)) + 5,
                   "state": "uploaded"} for n in expected_names(TAG)]
        assets.append({"name": "user-notes.txt", "size": 3, "state": "uploaded"})
        sp = self.gh_state(releases=[{"id": 5, "tag_name": TAG, "draft": False,
                                      "prerelease": False, "assets": assets}])
        p = self.run_publish(sp)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("no-op", p.stdout.decode())
        self.assert_no_mutations()
        self.assertTrue(any(a["name"] == "user-notes.txt"
                            for a in read_state(sp)["releases"][0]["assets"]))

    def test_published_legacy_or_partial_fail_immutable(self):
        """Published releases with foreign legacy names or a partial asset prefix fail."""
        self.make_artifacts(TAG)
        legacy_targets = ("x86_64-unknown-linux-gnu", "x86_64-apple-darwin",
                          "aarch64-apple-darwin", *WIN_TARGETS)
        legacy_names = [
            name + suffix
            for target in legacy_targets
            for name in ("tor-socks5-%s-%s.%s"
                         % (TAG, target,
                            "zip" if target in WIN_TARGETS else "tar.gz"),)
            for suffix in ("", ".sha256")]
        cases = {
            "full-legacy-set": [{"name": n, "size": 10, "state": "uploaded"}
                                for n in legacy_names],
            "partial-prefix": [{"name": n, "size": 10, "state": "uploaded"}
                               for n in expected_names(TAG)[:8]],
        }
        for label, assets in cases.items():
            with self.subTest(case=label):
                sp = self.gh_state(releases=[self.published_release(assets)])
                p = self.run_publish(sp)
                self.assertNotEqual(p.returncode, 0)
                self.assert_no_mutations()

    def test_prerelease_patch_typed(self):
        self.make_artifacts("v2.0.0-rc.1")
        sp = self.gh_state(tags=["v2.0.0-rc.1"], create_prerelease=True)
        p = self.run_publish(sp, tag="v2.0.0-rc.1", prerelease="true")
        self.assertEqual(p.returncode, 0, p.stderr)
        state = read_state(sp)
        self.assertIs(state["patch_body"]["prerelease"], True)
        self.assertIs(state["patch_body"]["draft"], False)
        self.assertEqual(state["patch_body"]["make_latest"], "false")
        self.assertEqual(state["latest_tag"], "v0.9.0")

    def test_bad_local_artifacts_zero_gh_calls(self):
        tag = TAG
        d = self.make_artifacts(tag)
        names = expected_names(tag)

        def variant(name):
            v = self.area.subdir(name)
            shutil.copytree(d, v, dirs_exist_ok=True)
            return v

        def positive(label):
            sp0 = self.gh_state()
            self.assertEqual(
                self.run_publish(sp0, artifacts_dir=variant(label)).returncode,
                0)

        positive("clean-pre-symlink")
        variants = {}

        def patch(label, mutate):
            v = variant("v-" + label)
            mutate(v)
            variants[label] = v

        def wfile(label, name, data):
            patch(label, lambda v: _write(v, name, data))

        def _write(vdir, name, data):
            with open(os.path.join(vdir, name), "wb") as f:
                f.write(data)

        def symlink_real(v):
            target = os.path.join(v, names[1])
            os.remove(target)
            os.symlink(os.path.join(d, names[1]), target)

        def dangling(v):
            p = os.path.join(v, "dangling-extra-file")
            if os.path.lexists(p):
                os.remove(p)
            os.symlink("nowhere", p)  # не поверх required-файла

        wfile("bad-sha", names[0] + ".sha256",
              b"0" * 64 + b"  " + names[0].encode() + b"\n")
        wfile("bad-format", names[4] + ".sha256", b"zz" + names[4].encode())
        wfile("foreign-name", names[0] + ".sha256",
              fx.checksum_text(fx.sha256_hex(fx.file_bytes(
                  os.path.join(d, names[0]))), "someone-else.tar.gz").encode())

        for label, art in variants.items():
            with self.subTest(case=label):
                sp = self.gh_state()
                p = self.run_publish(sp, artifacts_dir=art)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(read_log(
                    os.path.join(self.area.path, "gh-log.jsonl")), [])

    def test_bad_api_states_fail_without_mutation(self):
        self.make_artifacts(TAG)
        sp_ok = self.gh_state()
        self.assertEqual(self.run_publish(sp_ok).returncode, 0)
        variants = [
            {"releases_raw": json.dumps({"a": 1})},              # не array
            {"releases_raw": json.dumps([{"tag_name": TAG}])},   # неверные типы
            {"wrong_types": True, "probe_tag": TAG},
            {"releases": [self.draft_release(id=1), self.draft_release(id=2)]},
        ]
        for i, kw in enumerate(variants):
            with self.subTest(variant=i):
                sp = self.gh_state(**kw)
                p = self.run_publish(sp)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(mutations(read_log(os.path.join(
                    self.area.path, "gh-log.jsonl"))), [])

    def test_published_incomplete_or_class_mismatch(self):
        d = self.make_artifacts(TAG)
        full = [{"name": n, "size": os.path.getsize(os.path.join(d, n)),
                 "state": "uploaded"} for n in expected_names(TAG)]
        missing = full[:-1]
        pending = [dict(full[0], state="pending")] + full[1:]

        def rel(assets, **kw):
            r = {"id": 9, "tag_name": TAG, "draft": False,
                 "prerelease": False, "assets": assets}
            r.update(kw)
            return r

        for label, r in (("missing", rel(missing)),
                         ("state-wrong", rel(pending)),
                         ("class-wrong", rel(full, prerelease=True))):
            with self.subTest(case=label):
                sp = self.gh_state(releases=[r])
                p = self.run_publish(sp)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(mutations(read_log(os.path.join(
                    self.area.path, "gh-log.jsonl"))), [])


    def test_tag_sha_failures_before_create(self):
        cases = {"mismatch": {"tag_sha": "0" * 40},
                 "network": {"tags": [], "tag_sha_fail_on_call": 1}}
        for label, kw in cases.items():
            with self.subTest(case=label):
                self.make_artifacts(TAG)
                sp = self.gh_state(**kw)
                p = self.run_publish(sp)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(call_kinds(self.log()), ["list", "sha"])
                self.assertEqual(mutations(self.log()), [])

    def test_tag_sha_rotates_mid_upload_fail_before_patch(self):
        d = self.make_artifacts(TAG)
        sp = self.gh_state(releases=[self.draft_release()],
                           tag_sha_after_first="1" * 40)
        p = self.run_publish(sp)
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn("Готово", p.stdout.decode())
        log = self.log()
        self.assertEqual(call_kinds(log),
                         ["list", "sha", "get-by-id"] + UPLOADS29
                         + ["get-by-id", "sha"])
        state = read_state(sp)
        self.assertTrue(self.assets_of(state)["draft"])
        self.assertNotIn("patched", state)
        self.assertEqual(state["latest_tag"], "v0.9.0")

    def test_upload_and_integrity_failures_keep_draft_no_patch(self):
        """Failed uploads, wrong remote sizes, and pending upload state abort before patch."""
        self.make_artifacts(TAG)
        cases = (
            ("upload-archive", {"fail_upload": [expected_names(TAG)[0]]}),
            ("upload-checksum", {"fail_upload": [expected_names(TAG)[1]]}),
            ("wrong-size", {"asset_size_override":
                            {expected_names(TAG)[0]: 12345}}),
            ("wrong-size-checksum", {"asset_size_override":
                                     {expected_names(TAG)[1]: 999}}),
            ("pending", {"upload_state": "pending"}),
        )
        for label, kw in cases:
            with self.subTest(case=label):
                sp = self.gh_state(releases=[self.draft_release()], **kw)
                p = self.run_publish(sp)
                self.assertNotEqual(p.returncode, 0)
                state = read_state(sp)
                self.assertTrue(self.assets_of(state)["draft"])
                self.assertNotIn("patched", state)
                self.assertEqual(state["latest_tag"], "v0.9.0")

    def test_fresh_get_variants_fail_before_upload(self):
        self.make_artifacts(TAG)
        base = {"id": 7, "tag_name": TAG, "draft": True,
                "prerelease": False}
        variants = {
            "already-published": dict(base, draft=False),
            "wrong-id": dict(base, id=8),
            "wrong-tag": dict(base, tag_name="v0.0.1"),
            "draft-string": dict(base, draft="yes"),
            "prerelease-number": dict(base, prerelease=1),
            "prerelease-string": dict(base, prerelease="false"),
        }
        for label, obj in variants.items():
            with self.subTest(case=label):
                sp = self.gh_state(releases=[dict(base, assets=[])],
                                   fresh_get_obj=dict(obj, assets=[]))
                p = self.run_publish(sp)
                self.assertNotEqual(p.returncode, 0)
                log = self.log()
                self.assertTrue(has_call(log, "releases/7"))
                self.assertFalse(any("upload" in r["argv"] or "--method" in r["argv"]
                                     for r in log))
                state = read_state(sp)
                self.assertTrue(self.assets_of(state)["draft"])
                self.assertEqual(state["latest_tag"], "v0.9.0")

    def test_readback_rejects_invalid_or_corrupt(self):
        """Typed readback after patch rejects invalid fields and corrupt get-after-patch."""
        d = self.make_artifacts(TAG)
        good_assets = [{"id": 500 + i, "name": n,
                        "size": os.path.getsize(os.path.join(d, n)),
                        "state": "uploaded"}
                       for i, n in enumerate(expected_names(TAG))]
        baseline = {"id": 7, "tag_name": TAG, "draft": False,
                    "prerelease": False, "assets": good_assets}
        variants = {
            "draft-string-false": {"readback_obj": dict(baseline, draft="false")},
            "prerelease-string-false": {"readback_obj":
                                        dict(baseline, prerelease="false")},
            "wrong-id": {"readback_obj": dict(baseline, id=8)},
            "string-id": {"readback_obj": dict(baseline, id="7")},
            "wrong-tag": {"readback_obj": dict(baseline, tag_name="v0.0.1")},
            "corrupt-get-after-patch": {"corrupt_get_after_patch": True},
        }
        for label, kw in variants.items():
            with self.subTest(case=label):
                sp = self.gh_state(releases=[self.draft_release()], **kw)
                p = self.run_publish(sp)
                self.assertNotEqual(p.returncode, 0)
                self.assertNotIn("Готово", p.stdout.decode())
                self.assertEqual(call_kinds(self.log()),
                                 ["list", "sha", "get-by-id"] + UPLOADS29
                                 + PUBLISHED_TAIL)
                state = read_state(sp)
                self.assertTrue(state["patched"])
                self.assertEqual(state["patch_body"],
                                 {"draft": False, "prerelease": False,
                                  "make_latest": "legacy"})

    def test_missing_remote_tag_create_failure_preserves_latest(self):
        self.make_artifacts(TAG)
        sp = self.gh_state(tags=[], releases=[], latest_tag="v0.9.0")
        p = self.run_publish(sp)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(call_kinds(self.log()), ["list", "sha", "create"])
        self.assertFalse(any("upload" in r["argv"] or "--method" in r["argv"]
                             for r in self.log()))
        self.assertNotIn("Готово", p.stdout.decode())
        state = read_state(sp)
        self.assertEqual(state["releases"], [])
        self.assertEqual(state["latest_tag"], "v0.9.0")

    def test_fresh_get_network_fail_no_uploads(self):
        self.make_artifacts(TAG)
        sp = self.gh_state(releases=[self.draft_release()],
                           get_by_id_fail=True)
        p = self.run_publish(sp)
        self.assertNotEqual(p.returncode, 0)
        log = self.log()
        self.assertFalse(any("upload" in r["argv"] for r in log))
        state = read_state(sp)
        self.assertTrue(self.assets_of(state)["draft"])
        self.assertEqual(state["latest_tag"], "v0.9.0")

    def test_patch_fail_no_publish_no_latest(self):
        self.make_artifacts(TAG)
        sp = self.gh_state(releases=[self.draft_release()], patch_fail=True)
        p = self.run_publish(sp)
        self.assertNotEqual(p.returncode, 0)
        state = read_state(sp)
        self.assertTrue(self.assets_of(state)["draft"])
        self.assertNotIn("patched", state)
        self.assertEqual(state["latest_tag"], "v0.9.0")

    def test_published_legacy_without_combined_is_noop(self):
        """Published release with the 28 legacy assets only: no-op, no mutations."""
        d = self.make_artifacts(TAG)
        assets = [{"name": n, "size": os.path.getsize(os.path.join(d, n)),
                   "state": "uploaded"} for n in expected_names(TAG)]
        sp = self.gh_state(releases=[self.published_release(assets)])
        p = self.run_publish(sp)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("no-op", p.stdout.decode())
        self.assert_no_mutations()

    def test_published_with_malformed_combined_fails_immutable(self):
        """A present-but-invalid combined SHA256SUMS asset on a published
        release can never be ignored: duplicates and bad state fail, no mutation."""
        d = self.make_artifacts(TAG)
        # The asset entry must reference a real local file: write expected content first.
        with open(os.path.join(d, COMBINED_SUMS), "wb") as f:
            f.write(combined_sums_text(d, TAG).encode("ascii"))
        sums_size = os.path.getsize(os.path.join(d, COMBINED_SUMS))
        assets = [{"name": n, "size": os.path.getsize(os.path.join(d, n)),
                   "state": "uploaded"} for n in expected_names(TAG)]
        good_sums = {"name": COMBINED_SUMS, "size": sums_size,
                     "state": "uploaded"}
        variants = {
            "duplicate": [dict(good_sums, size=10),
                          dict(good_sums, size=20)],
            "pending-state": [dict(good_sums, state="pending")],
            "empty": [dict(good_sums, size=0)],
        }
        for label, extra in variants.items():
            with self.subTest(case=label):
                sp = self.gh_state(
                    releases=[self.published_release(assets + extra)])
                p = self.run_publish(sp)
                self.assertNotEqual(p.returncode, 0)
                self.assert_no_mutations()

    def test_local_malformed_combined_zero_gh_calls(self):
        d = self.make_artifacts(TAG)
        with open(os.path.join(d, COMBINED_SUMS), "wb") as f:
            f.write(b"0" * 64 + b"  tor-socks5-wrong-name.tar.gz\n")
        sp = self.gh_state()
        p = self.run_publish(sp, artifacts_dir=d)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("SHA256SUMS", p.stderr.decode())
        self.assertEqual(self.log(), [])

    def test_preflight_rejects_tampered_combined(self):
        d = self.make_artifacts(TAG)  # first run generates real SHA256SUMS in d
        sp0 = self.gh_state()
        self.assertEqual(
            self.run_publish(sp0, artifacts_dir=d, preflight=True).returncode,
            0)
        tampered = self.area.subdir("tampered-sums")
        shutil.copytree(d, tampered, dirs_exist_ok=True)
        with open(os.path.join(tampered, COMBINED_SUMS), "ab") as f:
            f.write(b"extra-line\n")
        sp = self.gh_state()
        open(os.path.join(self.area.path, "github-output.txt"), "w").close()
        p = self.run_publish(sp, artifacts_dir=tampered, preflight=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.github_output(), "")
        self.assert_no_mutations()

    def test_preflight_output_and_failures(self):
        d = self.make_artifacts(TAG)
        delim = 'EOF'
        bad = self.area.subdir("bad-artifacts")
        shutil.copytree(d, bad, dirs_exist_ok=True)
        with open(os.path.join(bad, "extra.txt"), "wb") as f:
            f.write(b"unexpected")
        full = [{"name": n, "size": os.path.getsize(os.path.join(d, n)),
                 "state": "uploaded"} for n in expected_names(TAG)]
        cases = [
            ({}, d, True),
            ({"releases": [{"id": 7, "tag_name": TAG, "draft": True,
                            "prerelease": False, "assets": []}]}, d, True),
            ({"tag_sha": "0" * 40}, d, False),
            ({"releases": [self.published_release(full[:3])]}, d, False),
            ({}, bad, False),
        ]
        for kw, artifacts, ok in cases:
            sp = self.gh_state(**kw)
            out = os.path.join(self.area.path, "github-output.txt")
            open(out, "w").close()
            p = self.run_publish(sp, artifacts_dir=artifacts, preflight=True)
            if ok:
                self.assertEqual(p.returncode, 0, p.stderr)
                lines_ = self.github_output().splitlines()
                self.assertEqual(lines_[0], "subjects<<EOF")
                self.assertEqual(lines_[-1], delim)
                self.assertCountEqual(lines_[1:-1],
                                      [os.path.join(d, n)
                                       for n in release_names(TAG)])
            else:
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(self.github_output(), "")
            self.assert_no_mutations()

class ReleaseWorkflowWiring(unittest.TestCase):
    """Проверка реальных привязок release.yml/ci.yml: ассерты — про привязки."""

    def setUp(self):
        with open(fx.RELEASE_YML, "r", encoding="utf-8") as f:
            self.lines = f.read().splitlines()
        self.jobs = self._job_blocks()
        self.assertTrue({"validate", "build", "release"} <= set(self.jobs),
                        self.jobs.keys())

    def _job_blocks(self):
        return parse_job_blocks(self.lines)

    def _top_block(self, key):
        out, cur = [], False
        for line in self.lines:
            if line.strip() == key + ":":
                cur = True
                continue
            if cur and line and not line[0].isspace():
                break
            if cur:
                out.append(line)
        return "\n".join(out)

    def _code_lines(self, block):
        return [line.split("#", 1)[0] for line in block.splitlines()]

    def test_validate_step_bindings(self):
        val = self.jobs["validate"]
        steps = val.split("\n      - ")
        tag_steps = [s for s in steps if "validate-tag.sh" in s]
        self.assertEqual(len(tag_steps), 1)
        code = [c.strip() for c in self._code_lines(tag_steps[0])
                if c.strip()]
        self.assertIn("id: tag", code)
        self.assertIn("tag: ${{ steps.tag.outputs.tag }}", val)
        self.assertIn("prerelease: ${{ steps.tag.outputs.prerelease }}", val)

    def test_publisher_env_needs_permissions(self):
        rel = self.jobs["release"]
        for needle in ("needs: [validate, build]",
                       "TAG: ${{ needs.validate.outputs.tag }}",
                       "PRERELEASE: ${{ needs.validate.outputs.prerelease }}",
                       "REMOTE_REPO: ${{ github.repository }}",
                       "GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
                       "publish.sh", "contents: write"):
            self.assertIn(needle, rel)
        for job in ("validate", "build"):
            self.assertNotIn("contents: write", self.jobs[job])

    def test_preflight_attest_publish_order_and_combined_source(self):
        rel = self.jobs["release"]
        self.assertIn("publish.sh --preflight", rel)
        self.assertIn("steps.preflight.outputs.subjects", rel)
        self.assertLess(rel.index("publish.sh --preflight"),
                        rel.index("actions/attest@"))
        self.assertLess(rel.index("actions/attest@"),
                        rel.index("name: Publish (draft -> release)"))
        # Combined SHA256SUMS is generated/validated only by publish.sh.
        self.assertNotIn("SHA256SUMS", rel)

    def test_top_level_permissions_read(self):
        perms = self._top_block("permissions")
        self.assertIn("contents: read", perms)
        self.assertNotIn("contents: write", perms)

    def test_matrix_runner_target_mapping(self):
        expected = [
            ("ubuntu-latest", "x86_64-unknown-linux-gnu"),
            ("ubuntu-latest", "x86_64-unknown-linux-musl"),
            ("ubuntu-24.04-arm", "aarch64-unknown-linux-gnu"),
            ("ubuntu-24.04-arm", "aarch64-unknown-linux-musl"),
            ("windows-latest", "x86_64-pc-windows-msvc"),
            ("macos-15-intel", "x86_64-apple-darwin"),
            ("macos-15", "aarch64-apple-darwin")]
        entries, cur = [], None
        for raw in self._code_lines(self.jobs["build"]):
            s = raw.strip()
            if s.startswith("- runner:"):
                cur = {"runner": s.split(":", 1)[1].strip()}
                entries.append(cur)
            elif cur is not None and s.startswith("target:"):
                cur["target"] = s.split(":", 1)[1].strip()
        mapping = [(e["runner"], e.get("target")) for e in entries]
        self.assertEqual(mapping, expected)
        self.assertTrue(all(set(e) == {"runner", "target"}
                            for e in entries), entries)

    def test_portability_alpine_smoke_wiring(self):
        ci_path = os.path.join(fx.REPO_ROOT, ".github", "workflows", "ci.yml")
        ci = fx.file_bytes(ci_path).decode("utf-8")
        block = parse_job_blocks(ci.splitlines())["native-portability"]
        smoke_marker = 'name: Проверка статического ELF и Alpine'
        def assert_smoke_wiring(text):
            if smoke_marker not in text:
                raise AssertionError("missing Alpine smoke step")
            smoke = text.split(smoke_marker, 1)[1]
            for expected in (
                    'docker run --rm --network none --read-only',
                    'type=bind,source=$PWD/$bin,target=/app,readonly',
                    'alpine:3.22 /app --version', 'if: matrix.row.musl',
                    'bash .github/release/check-static-elf.sh "$bin"'):
                if expected not in smoke: raise AssertionError("missing Alpine smoke wiring: " + expected)
            for banned in ('readelf -l', 'readelf -d', '! grep -q INTERP', '! grep -q NEEDED'):
                if banned in smoke: raise AssertionError("banned ELF check returned: " + banned)
            for expected in (
                    'row: ${{ fromJSON(needs.plan.outputs.plan).native_rows }}',
                    'runs-on: ${{ matrix.row.runner }}',
                    'TARGET: ${{ matrix.row.target }}'):
                if expected not in text: raise AssertionError("missing native target wiring: " + expected)
        assert_smoke_wiring(block)
        before, smoke = block.split(smoke_marker, 1)
        for old, new in (("docker run", "podman run"),
                         ("--network none", "--network host"),
                         ("target=/app,readonly", "target=/app"),
                         ("if: matrix.row.musl", "if: false")):
            with self.subTest(mutation=old), self.assertRaises(AssertionError):
                assert_smoke_wiring(before + smoke_marker + smoke.replace(old, new, 1))
        import ast
        planner = os.path.join(fx.REPO_ROOT, "scripts", "testing", "ci_planner.py")
        with open(planner, "r", encoding="utf-8") as stream:
            statements = ast.parse(stream.read()).body
        node = next(item.value for item in statements if isinstance(item, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == "NATIVE_TARGETS"
                            for target in item.targets))
        rows = ast.literal_eval(node)
        for target, expected in (
                ("x86_64-unknown-linux-musl", ("ubuntu-latest", True)),
                ("aarch64-unknown-linux-musl", ("ubuntu-24.04-arm", True)),
                ("aarch64-unknown-linux-gnu", ("ubuntu-24.04-arm", False))):
            self.assertEqual(rows[target], expected)

    def test_source_companion_build_and_upload_bindings(self):
        build = self.jobs["build"]

        def assert_source_wiring(text):
            steps = text.split("      - ")
            vendor = [s for s in steps if "name: Vendor locked dependencies" in s]
            package = [s for s in steps if "name: Package and verify source companion" in s]
            upload = [s for s in steps if "actions/upload-artifact@" in s]
            if not (len(vendor) == len(package) == len(upload) == 1): raise AssertionError("expected one vendor, package, and upload step")
            vendor, package, upload = vendor[0], package[0], upload[0]
            if not (text.index("name: Vendor locked dependencies") <
                    text.index("name: Package and verify source companion") <
                    text.index("actions/upload-artifact@")):
                raise AssertionError("source vendor/package/upload steps are out of order")
            def code(step):
                return [line.split("#", 1)[0].strip() for line in step.splitlines()]
            def run_commands(step):
                block = step.split("run:", 1)[1].strip().splitlines()
                if block[0] == "|": block = block[1:]
                return [shlex.split(line.split("#", 1)[0].strip())
                        for line in block if line.split("#", 1)[0].strip()]
            if "if: false" in code(package): raise AssertionError("source packaging step is disabled")
            for binding in ("SOURCE_COMMIT: ${{ github.sha }}",
                            "SOURCE_TARGET: ${{ matrix.target }}",
                            "GH_REF_NAME: ${{ needs.validate.outputs.tag }}",
                            "VENDOR_ROOT: ${{ runner.temp }}/cargo-vendor-${{ matrix.target }}"):
                if binding not in code(package): raise AssertionError("missing package-step binding: " + binding)
            if "VENDOR_ROOT: ${{ runner.temp }}/cargo-vendor-${{ matrix.target }}" not in code(vendor):
                raise AssertionError("vendor directory must be target-scoped under runner.temp")
            if run_commands(vendor) != [["cargo", "vendor", "--locked", "--versioned-dirs", "$VENDOR_ROOT"]]:
                raise AssertionError("vendor step must use locked versioned directories")
            commands = [a for a in run_commands(package) if a != ["set", "-euo", "pipefail"]]
            expected = {
                "package": ["--repo-root", ".", "--vendor-root", "$VENDOR_ROOT",
                            "--artifacts-dir", ".", "--tag", "$GH_REF_NAME",
                            "--commit", "$SOURCE_COMMIT", "--target", "$SOURCE_TARGET"],
                "verify": ["--repo-root", ".", "--artifacts-dir", ".", "--tag",
                           "$GH_REF_NAME", "--commit", "$SOURCE_COMMIT",
                           "--target", "$SOURCE_TARGET", "--installed-native"],
            }
            if (len(commands) != 2 or [a[:3] for a in commands] !=
                    [["python", ".github/release/source_companion.py", "package"],
                     ["python", ".github/release/source_companion.py", "verify"]]):
                raise AssertionError("package and verify commands must both run in order")
            for args, operation in zip(commands, ("package", "verify")):
                if args[3:] != expected[operation]: raise AssertionError(operation + " CLI argument bindings differ")
            source_entries = [line.strip() for line in upload.splitlines()
                              if "-source.tar.gz" in line]
            wanted = ["tor-socks5-${{ needs.validate.outputs.tag }}-${{ matrix.target }}-source.tar.gz",
                      "tor-socks5-${{ needs.validate.outputs.tag }}-${{ matrix.target }}-source.tar.gz.sha256"]
            if source_entries != wanted: raise AssertionError("upload must include exactly archive and checksum")

        assert_source_wiring(build)
        for operation, options in (
                ("package", ("--repo-root", "--vendor-root", "--artifacts-dir",
                             "--tag", "--commit", "--target")),
                ("verify", ("--repo-root", "--artifacts-dir", "--tag",
                            "--commit", "--target", "--installed-native"))):
            for option in options:
                with self.subTest(operation=operation, missing=option):
                    line = next(x for x in build.splitlines()
                                if "source_companion.py " + operation in x)
                    args = shlex.split(line)
                    index = args.index(option)
                    del args[index:index + 2]
                    broken = build.replace(line, "          " + shlex.join(args), 1)
                    with self.assertRaises(AssertionError):
                        assert_source_wiring(broken)
        for old, new in (
                ("--repo-root .", "--repo-root wrong"),
                ("--artifacts-dir .", "--artifacts-dir wrong"),
                ('--vendor-root "$VENDOR_ROOT"', '--vendor-root wrong'),
                ('--tag "$GH_REF_NAME"', '--tag wrong'),
                ('--commit "$SOURCE_COMMIT"', '--commit wrong'),
                ('--target "$SOURCE_TARGET"', '--target wrong')):
            with self.subTest(binding=old), self.assertRaises(AssertionError):
                # Break the source companion line, not an earlier step.
                at = build.index("source_companion.py package")
                assert_source_wiring(build[:at] + build[at:].replace(old, new, 1))
        for old, new in (
                ("SOURCE_COMMIT: ${{ github.sha }}", "SOURCE_COMMIT: wrong"),
                ("SOURCE_TARGET: ${{ matrix.target }}", "SOURCE_TARGET: wrong"),
                ("GH_REF_NAME: ${{ needs.validate.outputs.tag }}", "GH_REF_NAME: wrong"),
                ("VENDOR_ROOT: ${{ runner.temp }}/cargo-vendor-${{ matrix.target }}",
                 "VENDOR_ROOT: wrong")):
            with self.subTest(env=old), self.assertRaises(AssertionError):
                assert_source_wiring(build.replace(old, new))
        package_marker = "      - name: Package and verify source companion\n"
        with self.assertRaises(AssertionError):
            assert_source_wiring(build.replace(package_marker,
                                               package_marker + "        if: false\n", 1))
        command_line = next(x for x in build.splitlines()
                           if "source_companion.py package" in x)
        with self.assertRaises(AssertionError):
            assert_source_wiring(build.replace(command_line, "          # " +
                                               command_line.lstrip(), 1))
        checksum_line = ("            tor-socks5-${{ needs.validate.outputs.tag }}-"
                         "${{ matrix.target }}-source.tar.gz.sha256\n")
        with self.assertRaises(AssertionError):
            assert_source_wiring(build.replace(checksum_line, "", 1))

        release = self.jobs["release"]
        self.assertIn("SOURCE_COMMIT: ${{ github.sha }}", release)
        self._require_sha_pin(release, "dtolnay/rust-toolchain")
        self.assertLess(release.index("dtolnay/rust-toolchain@"),
                        release.index("name: Publish (draft -> release)"))

    def _require_sha_pin(self, block, action):
        hits = [line.strip().removeprefix("- ") for line in self._code_lines(block)
                if line.strip().removeprefix("- ").startswith("uses: " + action + "@")]
        self.assertTrue(hits, action)
        for line in hits:
            self.assertRegex(line, r"^uses: " + action + r"@[0-9a-f]{40}$", line)

    def test_tag_only_trigger_and_targets_present(self):
        on_block = self._top_block("on")
        self.assertIn("tags:", on_block)
        self.assertIn("'v*'", on_block)
        self.assertNotIn("pull_request", on_block)
        self.assertNotIn("workflow_dispatch", on_block)
        self.assertNotIn("branches:", on_block)
        code = self._code_lines(self.jobs["build"])
        found = {x.split(":", 1)[1].strip()
                 for x in map(str.strip, code) if x.startswith("target:")}
        self.assertEqual(found, set(UNIX_TARGETS) | set(WIN_TARGETS))


class SourceCompanionTests(source_tests.SourceCompanionTests):
    """Include source-material coverage in the release test suite."""

if __name__ == "__main__":
    unittest.main(verbosity=2)
