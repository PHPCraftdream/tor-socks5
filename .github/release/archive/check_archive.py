#!/usr/bin/env python3
"""Validate release executable archives and optionally install them offline."""

import argparse
import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LICENSE_NAMES = ("LICENSE-MIT", "LICENSE-APACHE")


class ArchiveError(ValueError):
    pass


def layout(tag, target, archive_format):
    if not re.fullmatch(r"v[A-Za-z0-9][A-Za-z0-9.-]*", tag):
        raise ArchiveError("invalid release tag")
    if archive_format not in ("tar.gz", "zip"):
        raise ArchiveError("unsupported archive format")
    windows = target == "x86_64-pc-windows-msvc"
    if windows != (archive_format == "zip"):
        raise ArchiveError("archive format does not match target")
    binary = "tor-socks5.exe" if windows else "tor-socks5"
    archive = f"tor-socks5-{tag}-{target}.{archive_format}"
    return binary, archive


def validate_reported_version(output, tag):
    expected = f"tor-socks5 {tag[1:]}"
    if output.strip() != expected:
        raise ArchiveError(
            f"--version output mismatch: expected {expected!r}, got {output.strip()!r}")


def _payloads_from_archive(path, archive_format, expected_names):
    if not path.is_file() or path.stat().st_size == 0:
        raise ArchiveError("release archive is missing or empty")
    if archive_format == "zip":
        try:
            with zipfile.ZipFile(path) as archive:
                infos = archive.infolist()
                names = [item.filename for item in infos]
                if len(names) != len(set(names)):
                    raise ArchiveError("archive contains duplicate entries")
                if set(names) != set(expected_names):
                    raise ArchiveError(f"archive entries differ: {sorted(names)!r}")
                result = {}
                for item in infos:
                    if item.is_dir() or item.file_size <= 0:
                        raise ArchiveError(f"archive entry is empty or not a file: {item.filename}")
                    mode = (item.external_attr >> 16) & 0xFFFF
                    if mode and stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                        raise ArchiveError(f"archive entry is not a regular file: {item.filename}")
                    result[item.filename] = archive.read(item)
                return result
        except (OSError, zipfile.BadZipFile) as exc:
            raise ArchiveError(f"invalid ZIP archive: {exc}") from exc

    try:
        with tarfile.open(path, "r:gz") as archive:
            infos = archive.getmembers()
            names = [item.name for item in infos]
            if len(names) != len(set(names)):
                raise ArchiveError("archive contains duplicate entries")
            if set(names) != set(expected_names):
                raise ArchiveError(f"archive entries differ: {sorted(names)!r}")
            result = {}
            for item in infos:
                if not item.isfile() or item.size <= 0:
                    raise ArchiveError(f"archive entry is empty or not a regular file: {item.name}")
                if item.name == "tor-socks5" and not (item.mode & 0o111):
                    raise ArchiveError("tar executable has no executable bit")
                stream = archive.extractfile(item)
                if stream is None:
                    raise ArchiveError(f"cannot read archive entry: {item.name}")
                result[item.name] = stream.read()
            return result
    except (OSError, tarfile.TarError) as exc:
        raise ArchiveError(f"invalid tar.gz archive: {exc}") from exc


def verify_archive(archive, binary, tag, target, archive_format, repo_root=ROOT,
                   run_version=True):
    binary_name, expected_archive = layout(tag, target, archive_format)
    archive = Path(archive)
    binary = Path(binary)
    if archive.name != expected_archive:
        raise ArchiveError(f"wrong archive name: expected {expected_archive!r}, got {archive.name!r}")
    if not binary.is_file() or binary.stat().st_size == 0:
        raise ArchiveError("built executable input is missing or empty")
    expected = {binary_name: binary.read_bytes()}
    for name in LICENSE_NAMES:
        license_path = Path(repo_root) / name
        if not license_path.is_file() or license_path.stat().st_size == 0:
            raise ArchiveError(f"license input is missing or empty: {name}")
        expected[name] = license_path.read_bytes()
    entries = _payloads_from_archive(archive, archive_format, tuple(expected))
    for name, payload in expected.items():
        if entries[name] != payload:
            raise ArchiveError(f"archive bytes differ from input: {name}")
    if run_version:
        with tempfile.TemporaryDirectory(prefix="release-version-", dir=repo_root) as scratch:
            executable = Path(scratch) / binary_name
            executable.write_bytes(entries[binary_name])
            if os.name != "nt":
                executable.chmod(0o700)
            try:
                result = subprocess.run([str(executable), "--version"],
                                        capture_output=True, text=True,
                                        encoding="utf-8", errors="replace", timeout=30)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise ArchiveError(f"cannot run archived --version: {exc}") from exc
            if result.returncode != 0:
                raise ArchiveError(f"archived --version failed: {result.stderr.strip()}")
            validate_reported_version(result.stdout, tag)
    return entries, binary_name, expected_archive


def installer_selected(target):
    machine = platform.machine().lower()
    if target == "x86_64-pc-windows-msvc":
        return os.name == "nt" and machine in ("amd64", "x86_64")
    if target in ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"):
        expected = "x86_64" if target.startswith("x86_64-") else "aarch64"
        return sys.platform.startswith("linux") and (
            (expected == "x86_64" and machine in ("x86_64", "amd64")) or
            (expected == "aarch64" and machine in ("arm64", "aarch64")))
    if target.endswith("-apple-darwin"):
        return sys.platform == "darwin" and (
            (target.startswith("aarch64-") and machine in ("arm64", "aarch64")) or
            (target.startswith("x86_64-") and machine in ("x86_64", "amd64")))
    return False


def inspect_gnu_archive(entries, target, repo_root=ROOT):
    if target not in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"):
        raise ArchiveError("GNU inspection requested for a non-GNU target")
    expected_machine = ("Advanced Micro Devices X86-64" if target.startswith("x86_64-")
                        else "AArch64")
    with tempfile.TemporaryDirectory(prefix="release-gnu-inspect-", dir=repo_root) as scratch:
        executable = Path(scratch) / "tor-socks5"
        executable.write_bytes(entries["tor-socks5"])
        for command in (("file", str(executable)), ("readelf", "-h", str(executable)),
                        ("readelf", "-l", str(executable)), ("readelf", "-d", str(executable))):
            try:
                result = subprocess.run(command, capture_output=True, text=True,
                                        encoding="utf-8", errors="replace", timeout=30)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise ArchiveError(f"GNU inspection command failed: {command[0]}: {exc}") from exc
            if result.returncode != 0:
                raise ArchiveError(f"GNU inspection failed: {' '.join(command)}: {result.stderr.strip()}")
            output = result.stdout
            if command[0] == "file" and "ELF" not in output:
                raise ArchiveError("GNU release executable is not reported as ELF")
            if command[0] == "readelf" and command[1] == "-h" and expected_machine not in output:
                raise ArchiveError(f"GNU executable architecture does not match {target}")
            print(output.rstrip())


def offline_install_smoke(archive, binary, tag, target, archive_format, entries,
                          binary_name, expected_archive, repo_root=ROOT):
    if not installer_selected(target):
        raise ArchiveError(f"no native installer selection for {target} on this runner")
    with tempfile.TemporaryDirectory(prefix="release-installer-", dir=repo_root) as scratch:
        root = Path(scratch)
        source = root / "assets"
        destination = root / "installed"
        source.mkdir()
        destination.mkdir()
        copied_archive = source / expected_archive
        shutil.copyfile(archive, copied_archive)
        digest = hashlib.sha256(copied_archive.read_bytes()).hexdigest()
        (source / f"{expected_archive}.sha256").write_text(
            f"{digest}  {expected_archive}\n", encoding="ascii")
        env = os.environ.copy()
        for key in list(env):
            if key.upper().startswith("TOR_SOCKS5_"):
                env.pop(key)
        env["HOME"] = str(root / "home")
        Path(env["HOME"]).mkdir()
        home = Path(env["HOME"])
        profile_paths = [home / name for name in (".profile", ".bashrc", ".zshrc")]
        profiles_before = {path: path.read_bytes() if path.exists() else None
                           for path in profile_paths}
        temp_root = root / "installer-temp"
        temp_root.mkdir()
        env["TMPDIR"] = str(temp_root)
        env["TMP"] = str(temp_root)
        env["TEMP"] = str(temp_root)
        if target == "x86_64-pc-windows-msvc":
            env["TOR_SOCKS5_NO_PATH"] = "1"
            powershell = shutil.which("powershell") or shutil.which("pwsh")
            if not powershell:
                raise ArchiveError("PowerShell is unavailable for offline installer smoke")
            command = [powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                       "-File", str(Path(repo_root) / ".github/install/install.ps1"),
                       "-FromDir", str(source), "-Version", tag, "-InstallDir", str(destination),
                       "-NoAddToPath", "-Quiet"]
        else:
            command = ["sh", str(Path(repo_root) / ".github/install/install.sh"),
                       "--from-dir", str(source), "--version", tag,
                       "--install-dir", str(destination), "--no-path", "--quiet"]
        try:
            result = subprocess.run(command, env=env, capture_output=True, text=True,
                                    encoding="utf-8", errors="replace", timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ArchiveError(f"offline installer failed to start or timed out: {exc}") from exc
        if result.returncode != 0:
            raise ArchiveError(f"offline installer failed: {result.stderr.strip()} {result.stdout.strip()}")
        profiles_after = {path: path.read_bytes() if path.exists() else None
                          for path in profile_paths}
        if profiles_after != profiles_before:
            raise ArchiveError("offline installer changed an isolated shell profile")
        installed_binary = destination / binary_name
        if not installed_binary.is_file() or installed_binary.read_bytes() != entries[binary_name]:
            raise ArchiveError("offline installer did not install the exact executable")
        for name in LICENSE_NAMES:
            installed_license = destination / "tor-socks5-licenses" / name
            if not installed_license.is_file() or installed_license.read_bytes() != entries[name]:
                raise ArchiveError(f"offline installer did not install exact license: {name}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--format", choices=("tar.gz", "zip"), required=True)
    parser.add_argument("--repo-root", default=str(ROOT))
    parser.add_argument("--run-version", action="store_true")
    parser.add_argument("--installer-smoke", action="store_true")
    parser.add_argument("--gnu-inspect", action="store_true")
    args = parser.parse_args(argv)
    try:
        gnu_target = args.target in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu")
        if gnu_target and not (args.run_version and args.gnu_inspect):
            raise ArchiveError("GNU targets require --run-version and --gnu-inspect")
        if not gnu_target and not args.installer_smoke:
            raise ArchiveError("Windows and non-GNU targets require --installer-smoke")
        if gnu_target and args.installer_smoke:
            raise ArchiveError("GNU targets use GNU inspection, not installer smoke")
        run_version = args.run_version or args.installer_smoke
        entries, binary_name, expected_archive = verify_archive(
            args.archive, args.binary, args.tag, args.target, args.format,
            args.repo_root, run_version)
        if args.installer_smoke:
            offline_install_smoke(args.archive, args.binary, args.tag, args.target,
                                  args.format, entries, binary_name, expected_archive,
                                  args.repo_root)
        if args.gnu_inspect:
            inspect_gnu_archive(entries, args.target, args.repo_root)
        print(f"validated {expected_archive}: executable and both licenses match inputs")
        if run_version:
            print(f"validated archived --version against {args.tag}")
        if args.installer_smoke:
            print("validated offline installer in isolated destination (PATH opt-out)")
    except (ArchiveError, OSError) as exc:
        print(f"release archive check: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
