"""Build and publish runners must archive the checkout identically."""

import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from test_source_companion import SourceFixture, companion


class ProjectArchiveTests(unittest.TestCase):
    def test_line_ending_settings_of_the_runner_change_nothing(self):
        source = SourceFixture(self)
        for setting in (("core.autocrlf", "true"), ("core.eol", "crlf")):
            subprocess.run(["git", "config", *setting], cwd=source.repo_root,
                           check=True)
        self.assertEqual(
            companion.git_project(source.repo_root, source.commit), source.project)


if __name__ == "__main__":
    unittest.main(verbosity=2)
