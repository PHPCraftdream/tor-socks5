"""publish.sh against a releases list that lags behind `gh release create`."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "install", "tests"))

import test_release as tr


class ListLagTests(unittest.TestCase):
    # Borrow the harness only: subclassing would rerun every publisher test.
    setUp = tr.PublisherTests.setUp
    gh_state = tr.PublisherTests.gh_state
    make_artifacts = tr.PublisherTests.make_artifacts
    run_publish = tr.PublisherTests.run_publish
    assets_of = tr.PublisherTests.assets_of
    log = tr.PublisherTests.log

    def publish(self, lag):
        self.make_artifacts(tr.TAG)
        state_path = self.gh_state(list_lag=lag)
        os.environ["PUBLISH_LIST_DELAYS"] = "0 0"
        self.addCleanup(os.environ.pop, "PUBLISH_LIST_DELAYS", None)
        return self.run_publish(state_path), tr.read_state(state_path)

    def test_late_draft_is_found_and_published(self):
        p, state = self.publish(lag=2)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        release = self.assets_of(state)
        self.assertFalse(release["draft"])
        self.assertEqual(len(release["assets"]), 29)
        kinds = tr.call_kinds(self.log())
        self.assertEqual(kinds[:7], ["list", "sha", "create",
                                     "list", "list", "list", "get-by-id"])
        self.assertEqual(kinds.count("create"), 1)

    def test_draft_that_never_appears_fails_without_upload(self):
        p, state = self.publish(lag=100)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.assets_of(state)["assets"], [])
        self.assertEqual(tr.call_kinds(self.log()),
                         ["list", "sha", "create", "list", "list", "list"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
