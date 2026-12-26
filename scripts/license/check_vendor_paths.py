#!/usr/bin/env python3
"""Check the vendored Arti crates' changed-file sets against PROVENANCE.md.

This is the path-set companion to ``.github/license/check_vendor_notices.py``:
it imports that module (via importlib), reuses its archive fetch, SHA-256
check, vendor-tree reader and notice check, and performs everything in one
pass so it can replace the notice check as the single CI command. On top of
the notice check it mechanically compares, for every baseline crate, the
*actual* sets of

* vendor-only paths (present in ``vendor/<crate>`` but not in the archive),
* differing paths (present in both, with different bytes),
* missing paths (present in the archive but absent from the vendor tree),

against the "Comparison observations" table of ``vendor/PROVENANCE.md``
(columns "Vendor-only paths" and "Differing paths"). Delivered license files
(``LICENSE-MIT`` / ``LICENSE-APACHE``) are exempt; Cargo's ``.cargo-ok`` and
everything else is compared. Every divergence between reality and the recorded
table is a failure, so a recorded-differing file that has silently reverted to
the archive bytes, or a dropped or undocumented file, can no longer pass CI
unnoticed. (This cannot detect a *partial* patch loss inside a file that still
differs from the archive; it only compares whole-file bytes.)

Like the notice check this decides nothing about legality; it only proves the
recorded divergence table is still exact.
"""
import argparse
import importlib.util
import os
import re
import sys
import tempfile

PATH_TABLE_HEADING = "Comparison observations"
PATH_ROW = re.compile(r"^\| `([^`]+)` \|([^|]*)\|([^|]*)\|$", re.MULTILINE)
# Table spellings for "this crate has no such paths".
NONE_CELL = re.compile(r"^(none observed\.?|)$", re.IGNORECASE)
# Paths excluded from both sides of the set comparison: the license texts are
# delivered separately from the archives (see PROVENANCE.md). Cargo's
# `.cargo-ok` is NOT exempt — the PROVENANCE.md table records it explicitly.
SET_EXEMPT = frozenset({"LICENSE-MIT", "LICENSE-APACHE"})
CHECKER_PATH = os.path.join(".github", "license", "check_vendor_notices.py")


class PathSetError(Exception):
    pass


def load_checker(repo_root):
    """Import the notice-check module and return it."""
    path = os.path.join(repo_root, CHECKER_PATH)
    spec = importlib.util.spec_from_file_location("check_vendor_notices", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parse_cell(cell):
    """Parse one table cell into a set of backtick-quoted paths."""
    if NONE_CELL.match(cell.strip()):
        return set()
    return {part.strip().strip("`") for part in cell.split(",") if part.strip()}


def parse_path_table(text):
    """Return {crate: (vendor-only paths, differing paths)} from PROVENANCE.md."""
    if PATH_TABLE_HEADING not in text:
        raise PathSetError("PROVENANCE.md has no '%s' table" % PATH_TABLE_HEADING)
    section = text.split(PATH_TABLE_HEADING, 1)[1]
    section = section.split("\n## ", 1)[0]
    table = {}
    for name, vendor_only, differing in PATH_ROW.findall(section):
        if name in table:
            raise PathSetError("PROVENANCE.md lists crate %r twice in the path table" % name)
        table[name] = (parse_cell(vendor_only), parse_cell(differing))
    if not table:
        raise PathSetError("PROVENANCE.md path table has no crate rows")
    return table


def actual_path_sets(pristine, vendor):
    """Return (vendor-only, differing, missing) relative-path sets, exempt paths dropped."""
    def keep(paths):
        return {p for p in paths if p not in SET_EXEMPT}
    vendor_only = keep(set(vendor) - set(pristine))
    differing = keep({p for p in set(pristine) & set(vendor) if pristine[p] != vendor[p]})
    missing = keep(set(pristine) - set(vendor))
    return vendor_only, differing, missing


def check_path_sets(label, expected_only, expected_diff, pristine, vendor):
    """Problems found by comparing the actual divergence with the recorded one."""
    expected_only -= SET_EXEMPT
    expected_diff -= SET_EXEMPT
    actual_only, actual_diff, actual_missing = actual_path_sets(pristine, vendor)
    problems = []
    for path in sorted(actual_only - expected_only):
        problems.append("%s: %s is vendor-only but the PROVENANCE.md path table does not record it" % (label, path))
    for path in sorted(expected_only - actual_only):
        problems.append("%s: %s is recorded as vendor-only but no longer differs from the archive" % (label, path))
    for path in sorted(actual_diff - expected_diff):
        problems.append("%s: %s differs from the archive but the PROVENANCE.md path table does not record it" % (label, path))
    for path in sorted(expected_diff - actual_diff):
        problems.append("%s: %s is recorded as differing but now matches the archive (patch lost?)" % (label, path))
    for path in sorted(actual_missing):
        problems.append("%s: %s is missing from vendor/" % (label, path))
    return problems


def run(repo_root, cache_dir):
    checker = load_checker(repo_root)
    with open(os.path.join(repo_root, "vendor", "PROVENANCE.md"), encoding="utf8") as handle:
        provenance = handle.read()
    crates, licenses = checker.parse_provenance(provenance)
    table = parse_path_table(provenance)
    problems = []
    for name in sorted(crates):
        if name not in table:
            raise PathSetError("PROVENANCE.md has no path-table row for baseline crate " + name)
    for name in sorted(table):
        if name not in crates:
            raise PathSetError("PROVENANCE.md path table lists %r, which is not in the baseline table" % name)
    for name, (version, sha) in sorted(crates.items()):
        label = "%s %s" % (name, version)
        vendor_dir = os.path.join(repo_root, "vendor", name)
        if not os.path.isdir(vendor_dir):
            problems.append("%s: vendor/%s is missing" % (label, name))
            continue
        pristine = checker.read_archive(checker.fetch_archive(name, version, cache_dir), sha, label)
        vendor = checker.read_vendor_tree(vendor_dir)
        problems.extend(checker.check_crate(label, pristine, vendor, licenses))
        expected_only, expected_diff = table[name]
        found = check_path_sets(label, expected_only, expected_diff, pristine, vendor)
        problems.extend(found)
        only, diff, missing = actual_path_sets(pristine, vendor)
        print("%s: %d archive files, %d vendor-only, %d differing, %d missing, %s" % (
            label, len(pristine), len(only), len(diff), len(missing),
            "ok" if not found else "%d problem(s)" % len(found)))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--archives", help="directory for downloaded archives (default: a temporary one)")
    args = parser.parse_args(argv)
    try:
        if args.archives:
            os.makedirs(args.archives, exist_ok=True)
            problems = run(args.repo_root, args.archives)
        else:
            with tempfile.TemporaryDirectory() as cache:
                problems = run(args.repo_root, cache)
    except PathSetError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2
    except Exception as error:  # the imported checker's CheckError and fetch failures
        if type(error).__name__ != "CheckError":
            raise
        print("error: %s" % error, file=sys.stderr)
        return 2
    for problem in problems:
        print("PROBLEM: " + problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
