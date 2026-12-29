# -*- coding: utf-8 -*-
"""Focused offline regressions for draft release asset inventories."""
import sys
import os
import unittest
from pathlib import Path
import tomllib

REPO = Path(__file__).resolve().parents[3]
INSTALL_TESTS = REPO / ".github" / "install" / "tests"
sys.path.insert(0, str(INSTALL_TESTS))

import fixtures as fx
import test_release as release


class ReleaseInventoryRegressionTests(unittest.TestCase):
    def setUp(self):
        # Reuse the established release fixture helpers without inheriting their
        # test methods, so this suite runs only its inventory-specific cases.
        self.publisher = release.PublisherTests("test_absent_create_upload_publish")
        self.publisher.setUp()
        self.addCleanup(self.publisher.doCleanups)

    def test_production_manifest_tag_match_and_suffix_only_mismatch(self):
        manifest = REPO / "apps" / "socks5-proxy" / "Cargo.toml"
        with manifest.open("rb") as stream:
            version = tomllib.load(stream)["package"]["version"]

        tag = "v" + version
        p = fx.run_cmd(["bash", fx.VALIDATE_TAG_SH, tag, str(manifest)])
        self.assertEqual(p.returncode, 0, p.stderr)
        prerelease = "true" if "-" in version else "false"
        self.assertEqual(p.stdout.decode(),
                         "tag=%s\nprerelease=%s\n" % (tag, prerelease))

        core = version.split("-", 1)[0]
        mismatch_tag = "v" + core + "-inventory.1"
        p = fx.run_cmd(["bash", fx.VALIDATE_TAG_SH, mismatch_tag, str(manifest)])
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(p.stdout, b"")
        self.assertIn("не совпадает".encode("utf-8"), p.stderr)

    def test_reserved_tag_rejected_with_matching_manifest_before_gh(self):
        manifest = self.publisher.area.file(
            "Cargo.toml", b'[package]\nname = "legacy"\nversion = "0.2.0"\n')
        p = fx.run_cmd(["bash", fx.VALIDATE_TAG_SH, "v0.2.0", manifest])
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(p.stdout, b"")
        self.assertIn("зарезервирован".encode("utf-8"), p.stderr)

        artifacts = self.publisher.make_artifacts(release.TAG)
        state = self.publisher.gh_state()
        p = self.publisher.run_publish(state, tag="v0.2.0", artifacts_dir=artifacts)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.publisher.log(), [])

    def test_resume_rejects_obsolete_asset_alongside_valid_29_without_mutation(self):
        p = self.publisher
        artifacts = p.make_artifacts(release.TAG)
        sums_path = os.path.join(artifacts, release.COMBINED_SUMS)
        with open(sums_path, "wb") as stream:
            stream.write(release.combined_sums_text(artifacts, release.TAG).encode("ascii"))
        assets = [
            {"name": name,
             "size": os.path.getsize(os.path.join(artifacts, name)),
             "state": "uploaded"}
            for name in release.release_names(release.TAG)
        ]
        assets.append({"name": "tor-socks5-v0.2.0-x86_64-unknown-linux-gnu.tar.gz",
                       "size": 17, "state": "uploaded"})
        state = p.gh_state(releases=[p.draft_release(assets=assets)])
        result = p.run_publish(state, artifacts_dir=artifacts)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tor-socks5-v0.2.0-x86_64-unknown-linux-gnu.tar.gz",
                      result.stderr.decode())
        self.assertEqual(release.call_kinds(p.log()), ["list", "sha", "get-by-id"])
        self.assertEqual(release.mutations(p.log()), [])
        self.assertTrue(p.assets_of(release.read_state(state))["draft"])

    def test_resume_rejects_duplicate_before_any_mutation(self):
        p = self.publisher
        p.make_artifacts(release.TAG)
        name = release.expected_names(release.TAG)[0]
        state = p.gh_state(releases=[p.draft_release(assets=[
            {"name": name, "size": 1, "state": "uploaded"},
            {"name": name, "size": 2, "state": "uploaded"},
        ])])
        result = p.run_publish(state)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate", result.stderr.decode())
        self.assertEqual(release.call_kinds(p.log()), ["list", "sha", "get-by-id"])
        self.assertEqual(release.mutations(p.log()), [])

    def test_late_extra_is_reported_and_blocks_patch_and_readback(self):
        p = self.publisher
        artifacts = p.make_artifacts(release.TAG)
        extra_name = "late-extra.dat"
        state = p.gh_state(
            releases=[p.draft_release()],
            inject_asset_after_first_upload={
                "id": 9999, "name": extra_name, "size": 1, "state": "uploaded"})
        result = p.run_publish(state, artifacts_dir=artifacts)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(extra_name, result.stderr.decode())
        log = p.log()
        self.assertTrue(all(isinstance(row, dict) and isinstance(row.get("argv"), list)
                            for row in log))
        uploads = [row for row in release.mutations(log)
                   if row["argv"][:2] == ["release", "upload"]]
        self.assertEqual(len(uploads), len(release.UPLOADS29))
        self.assertFalse(any("--method" in row["argv"] for row in log))
        self.assertTrue(p.assets_of(release.read_state(state))["draft"])

    def test_readback_reports_extra_filename_after_patch(self):
        p = self.publisher
        artifacts = p.make_artifacts(release.TAG)
        with open(os.path.join(artifacts, release.COMBINED_SUMS), "wb") as stream:
            stream.write(release.combined_sums_text(artifacts, release.TAG).encode("ascii"))
        assets = [
            {"id": 500 + index, "name": name,
             "size": os.path.getsize(os.path.join(artifacts, name)),
             "state": "uploaded"}
            for index, name in enumerate(release.release_names(release.TAG))
        ]
        extra_name = "readback-extra.dat"
        readback = {
            "id": 7, "tag_name": release.TAG, "draft": False,
            "prerelease": False,
            "assets": assets + [{"id": 9999, "name": extra_name,
                                 "size": 1, "state": "uploaded"}],
        }
        state = p.gh_state(releases=[p.draft_release()], readback_obj=readback)
        result = p.run_publish(state, artifacts_dir=artifacts)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(extra_name, result.stderr.decode())
        kinds = release.call_kinds(p.log())
        self.assertIn("patch", kinds)
        self.assertEqual(kinds[-1], "get-by-id")


if __name__ == "__main__":
    unittest.main(verbosity=2)
