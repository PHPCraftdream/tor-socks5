#!/usr/bin/env python3
"""Offline regression tests for scripts/license/check_vendor_paths.py.

Everything is synthetic: the vendor checker module is loaded from the real
repository file, but no archive is downloaded and no vendor tree is read;
the path sets are compared against hand-built pristine/vendor mappings.
Run as `python -I scripts/license/test_vendor_paths.py`.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "scripts", "license"))

import check_vendor_paths as paths  # noqa: E402

MANIFEST = b'[package]\nname = "demo"\nlicense = "MIT OR Apache-2.0"\n'
README = b"# demo\nLicense: MIT OR Apache-2.0\n"
LIB = b"fn main() {}\n"
PATCHED = b"// tor-socks5 local patch: fix\n" + LIB
ADDED = b"// tor-socks5 local patch: new\nfn new() {}\n"

PRISTINE = {"Cargo.toml": MANIFEST, "README.md": README, "src/lib.rs": LIB, "src/extra.rs": LIB}


def vendor(mapping):
    files = dict(PRISTINE)
    files.update(mapping)
    return {path: data for path, data in files.items() if data is not None}


def problems(expected_only, expected_diff, vendored):
    return paths.check_path_sets("demo 1.0.0", set(expected_only), set(expected_diff), PRISTINE, vendored)


class ParsePathTable(unittest.TestCase):
    DOCUMENT = """# vendor provenance
## Comparison observations

| Crate | Vendor-only paths | Differing paths |
|---|---|---|
| `demo` | `.cargo-ok`, `src/new.rs` | `Cargo.toml`, `src/lib.rs` |
| `other` | none observed | `Cargo.toml` |

## Published license offers
"""

    def test_rows_are_parsed_into_path_sets(self):
        table = paths.parse_path_table(self.DOCUMENT)
        self.assertEqual(table, {"demo": ({".cargo-ok", "src/new.rs"}, {"Cargo.toml", "src/lib.rs"}),
                                 "other": (set(), {"Cargo.toml"})})

    def test_table_stops_at_the_next_heading(self):
        table = paths.parse_path_table(self.DOCUMENT)
        self.assertNotIn("offers", table)

    def test_a_missing_table_is_rejected(self):
        with self.assertRaises(paths.PathSetError):
            paths.parse_path_table("# no table here\n")

    def test_an_empty_table_is_rejected(self):
        with self.assertRaises(paths.PathSetError):
            paths.parse_path_table("## Comparison observations\n\n## next\n")

    def test_a_duplicated_crate_row_is_rejected(self):
        text = self.DOCUMENT.replace("| `other` |", "| `demo` | | |\n| `other` |")
        with self.assertRaises(paths.PathSetError):
            paths.parse_path_table(text)

    def test_the_real_provenance_table_parses(self):
        with open(os.path.join(ROOT, "vendor", "PROVENANCE.md"), encoding="utf8") as handle:
            table = paths.parse_path_table(handle.read())
        self.assertEqual(set(table), {"arti-client", "tor-chanmgr", "tor-circmgr",
                                      "tor-dirclient", "tor-dirmgr", "tor-guardmgr",
                                      "tor-ptmgr", "saturating-time"})
        self.assertEqual(table["tor-ptmgr"], (set(), {"Cargo.toml", "src/ipc.rs",
                                                      "src/lib.rs", "src/managed.rs"}))
        # .cargo-ok is recorded in the real table and is NOT exempt.
        cargo_ok = {name for name, (only, _) in table.items() if ".cargo-ok" in only}
        self.assertEqual(cargo_ok, {"arti-client", "tor-chanmgr", "tor-circmgr",
                                    "tor-dirclient", "tor-dirmgr", "tor-guardmgr",
                                    "saturating-time"})
        self.assertEqual(paths.SET_EXEMPT, {"LICENSE-MIT", "LICENSE-APACHE"})


class CheckPathSets(unittest.TestCase):
    def test_exact_table_passes(self):
        self.assertEqual(problems({"src/new.rs"}, {"Cargo.toml", "src/lib.rs"},
                                  vendor({"src/new.rs": ADDED, "src/lib.rs": PATCHED, "Cargo.toml": b"# p\n" + MANIFEST})), [])

    def test_an_untouched_crate_matches_a_row_that_records_nothing(self):
        self.assertEqual(problems(set(), set(), vendor({})), [])

    def test_an_unrecorded_vendor_only_file_fails(self):
        found = problems(set(), {"Cargo.toml"}, vendor({"src/new.rs": ADDED, "Cargo.toml": b"# p\n" + MANIFEST}))
        self.assertEqual(found, ["demo 1.0.0: src/new.rs is vendor-only but the PROVENANCE.md path table does not record it"])

    def test_a_recorded_vendor_only_path_that_vanished_fails(self):
        found = problems({"src/new.rs"}, set(), vendor({}))
        self.assertEqual(found, ["demo 1.0.0: src/new.rs is recorded as vendor-only but no longer differs from the archive"])

    def test_an_unrecorded_differing_file_fails(self):
        found = problems(set(), {"src/lib.rs"}, vendor({"src/lib.rs": PATCHED, "src/extra.rs": b"// p\n" + LIB}))
        self.assertEqual(found, ["demo 1.0.0: src/extra.rs differs from the archive but the PROVENANCE.md path table does not record it"])

    def test_a_lost_patch_inside_a_recorded_file_fails(self):
        found = problems(set(), {"src/lib.rs"}, vendor({}))
        self.assertEqual(found, ["demo 1.0.0: src/lib.rs is recorded as differing but now matches the archive (patch lost?)"])

    def test_a_missing_file_fails_even_without_upstream_notice_lines(self):
        found = problems(set(), {"Cargo.toml"}, vendor({"src/extra.rs": None, "Cargo.toml": b"# p\n" + MANIFEST}))
        self.assertEqual(found, ["demo 1.0.0: src/extra.rs is missing from vendor/"])

    def test_exempt_paths_are_ignored_on_both_sides(self):
        self.assertEqual(problems({".cargo-ok", "LICENSE-MIT"}, {"LICENSE-APACHE"},
                                  vendor({".cargo-ok": b"{}", "LICENSE-MIT": b"x", "LICENSE-APACHE": b"y"})), [])

    def test_problems_carry_the_crate_label(self):
        found = problems({"src/new.rs"}, set(), vendor({}))
        self.assertTrue(all(item.startswith("demo 1.0.0: ") for item in found))


class LoadChecker(unittest.TestCase):
    def test_the_real_notice_checker_is_importable(self):
        checker = paths.load_checker(ROOT)
        self.assertEqual(checker.parse_provenance.__name__, "parse_provenance")
        self.assertEqual(checker.read_archive.__name__, "read_archive")
        self.assertEqual(checker.read_vendor_tree.__name__, "read_vendor_tree")
        self.assertEqual(checker.check_crate.__name__, "check_crate")

    def test_set_exemptions_match_the_notice_check(self):
        checker = paths.load_checker(ROOT)
        self.assertLessEqual(paths.SET_EXEMPT, checker.CHANGE_NOTICE_EXEMPT)


if __name__ == "__main__":
    unittest.main()
