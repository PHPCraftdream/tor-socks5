"""Build and publish runners must archive the checkout identically."""

import os
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from test_source_companion import SourceFixture, companion

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))


class ProjectArchiveTests(unittest.TestCase):
    def test_line_ending_settings_of_the_runner_change_nothing(self):
        source = SourceFixture(self)
        for setting in (("core.autocrlf", "true"), ("core.eol", "crlf")):
            subprocess.run(["git", "config", *setting], cwd=source.repo_root,
                           check=True)
        self.assertEqual(
            companion.git_project(source.repo_root, source.commit), source.project)

    def test_windows_checkout_keeps_the_committed_lock_bytes(self):
        source = SourceFixture(self)
        shutil.copyfile(os.path.join(REPO, ".gitattributes"),
                        os.path.join(source.repo_root, ".gitattributes"))
        subprocess.run(["git", "config", "core.autocrlf", "true"],
                       cwd=source.repo_root, check=True)
        lock = os.path.join(source.repo_root, "Cargo.lock")
        os.remove(lock)
        subprocess.run(["git", "checkout", "--", "Cargo.lock"],
                       cwd=source.repo_root, check=True)
        committed = companion.lock_data(
            companion.git_project(source.repo_root, source.commit))[0]
        with open(lock, "rb") as stream:
            self.assertEqual(stream.read(), committed["Cargo.lock"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
