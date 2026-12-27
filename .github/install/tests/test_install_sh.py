# -*- coding: utf-8 -*-
"""Offline-тесты НАСТОЯЩЕГО установщика .github/install/install.sh как
дочернего процесса.

Транспорт подменяется ТОЛЬКО в harness: stub'ы curl/uname/sysctl в начале
PATH (curl_mock.py), урезанный PATH с реальными системными утилитами.

Запуск: python3 -I .github/install/tests/test_install_sh.py ShInstallTests

Тег latest в mock (v9.8.7) заведомо не совпадает с Cargo-тегами проекта.
Payload-байты — маркеры, НИКОГДА не исполняются. Все subprocess — с таймаутом.
Версия для PowerShell — test_install_ps.py.
"""

import json
import os
import shutil
import stat
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fixtures as fx

SH = shutil.which("sh")

# Неисполняемый marker (fx.MARKER) на uninstall НЕ годится: install.sh делает
# бинарник +x и вызывает 'disable --now' — сбой запуска прерывает удаление
# ДО любых изменений (по дизайну). Тесты uninstall-успеха используют
# stop-мок (журналирует argv в TORSOCKS5_STOP_LOG, завершается 0).
STOP_MOCK_OK = (
    b"#!/bin/sh\n"
    b"printf '%s\\n' \"$@\" >> \"$TORSOCKS5_STOP_LOG\"\n"
    b"exit 0\n"
)

class ShInstallTests(unittest.TestCase):
    """install.sh: POSIX sh, ubuntu-latest и macos-latest."""
    def setUp(self):
        self.area = fx.TempArea(self)
        self.tmp_root = self.area.subdir("tmp")   # TMPDIR дочернего процесса
        self._build_n = 0                          # счётчик уникальных namespace

    # --- helpers -------------------------------------------------------
    def build(self, os_name="Linux", machine="x86_64", sysctl_arm="0",
              hash_tools=None, member=None, checksum=None,
              scenario_kw=None, archive_kw=None, libc="gnu"):
        if hash_tools is None:  # на macOS runners нет coreutils
            hash_tools = (("sha256sum",) if shutil.which("sha256sum") else ("shasum",))
        # Неизвестная ОС: ассет-placeholder — валидный Linux, платформу отвергает installer
        target = {"Linux": "%s-unknown-linux-musl" %
                  ("aarch64" if machine in ("aarch64", "arm64") else "x86_64"),
                  "Darwin": "aarch64-apple-darwin" if
                  (machine in ("arm64", "aarch64") or sysctl_arm == "1")
                  else "x86_64-apple-darwin"}.get(os_name) \
            or "x86_64-unknown-linux-gnu"
        scenario_kw = scenario_kw or {}
        latest_url = scenario_kw.get("latest_final_url", "https://github.com/%s/%s/releases/tag/%s" %
                                    (fx.OWNER, fx.REPO, fx.MOCK_TAG))
        tag = latest_url.rsplit("/", 1)[-1]
        legacy = (os_name == "Linux" and machine in ("x86_64", "amd64")
                  and libc == "gnu" and tag == "v0.2.0")
        if legacy:
            target = "x86_64-unknown-linux-gnu"
        archive_name = "tor-socks5-%s-%s.tar.gz" % (tag, target)
        # Каждый build — НОВЫЙ уникальный namespace: без переиспользования.
        self._build_n += 1
        ns = self.area.subarea("build-%d" % self._build_n)
        dl = ns.subdir("dl")
        archive_path = os.path.join(dl, archive_name)
        if member is None:
            fx.make_tar_gz(archive_path, "tor-socks5", **(archive_kw or {}))
        else:
            fx.make_tar_gz_members(archive_path, member)
        with open(archive_path, "rb") as f:
            archive_bytes = f.read()
        if checksum is None:
            checksum = fx.checksum_text(fx.sha256_hex(archive_bytes), archive_name).encode("ascii")
        sum_path = ns.file("dl/%s.sha256" % archive_name, checksum if isinstance(checksum, bytes)
                           else checksum.encode("utf-8"))
        bin_dir, scen, log = fx.make_fakebin( ns, "bin", os_name=os_name, machine=machine,
            sysctl_arm=sysctl_arm, hash_tools=hash_tools, libc=libc)
        kw = {"files": {archive_name: archive_path, archive_name + ".sha256": sum_path}}
        kw.update(scenario_kw or {})
        fx.update_curl_scenario(scen, **kw)
        home = ns.subdir("home")
        # curl_mock требует ОБЕ переменные — wiring явный, без KeyError
        env = fx.restricted_env(bin_dir, {"TMPDIR": self.tmp_root, "HOME": home,
                                          "TORSOCKS_CURL_SCENARIO": scen,
                                          "TORSOCKS_CURL_LOG": log})
        return {"bin_dir": bin_dir, "log": log, "env": env, "home": home,
                "archive_name": archive_name, "target": target,
                "archive_bytes": archive_bytes}
    def install(self, ctx, *args, cwd=None):
        return fx.run_cmd([SH, fx.INSTALL_SH] + list(args), env=ctx["env"],
                          cwd=cwd or fx.REPO_ROOT)
    def curl_urls(self, ctx):
        return [r["url"] for r in fx.curl_log(ctx["log"])]
    def assert_installed(self, path, data=fx.MARKER, mode=0o755):
        self.assertEqual(fx.file_bytes(path), data)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), mode)
    def default_bin(self, ctx):
        return os.path.join(ctx["home"], ".local", "bin", "tor-socks5")

    # --- транспорт и happy path ----------------------------------------
    def test_happy_default_dir_and_real_requests(self):
        ctx = self.build()
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        dest = self.default_bin(ctx)
        self.assert_installed(dest)
        # запросы: ровно 4 — latest, archive, SHA256SUMS (404 -> fallback), .sha256
        recs = fx.curl_log(ctx["log"])
        self.assertEqual(len(recs), 4)
        base = "https://github.com/%s/%s/releases" % (fx.OWNER, fx.REPO)
        self.assertEqual(recs[0]["url"], base + "/latest")
        self.assertEqual(recs[1]["url"],
                         base + "/download/%s/%s" % (fx.MOCK_TAG, ctx["archive_name"]))
        self.assertEqual(recs[2]["url"], base + "/download/%s/SHA256SUMS" % fx.MOCK_TAG)
        self.assertEqual(recs[3]["url"], recs[1]["url"] + ".sha256")
        self.assertTrue(all(r["proto_ok"] for r in recs))
        # temp-каталоги установщика удалены из нашего TMPDIR
        self.assertEqual([n for n in os.listdir(self.tmp_root) if n.startswith("tor-socks5.")], [])
        self.assertEqual([n for n in os.listdir(os.path.dirname(dest))
                          if n.startswith(".tor-socks5.")
                          and n != ".tor-socks5-installer-state"], [])
    def test_foreign_tmpdir_entry_preserved(self):
        # cleanup удаляет ТОЛЬКО СВОЙ mktemp-каталог; чужие записи в TMPDIR нетронуты
        ctx = self.build()
        foreign = os.path.join(self.tmp_root, "tor-socks5.foreign-collision")
        os.makedirs(foreign)
        with open(os.path.join(foreign, "keep"), "wb") as f: f.write(b"foreign")
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(fx.file_bytes(os.path.join(foreign, "keep")), b"foreign")
    def test_tmpdir_is_file_real_mktemp_fails(self):
        # TMPDIR-файл мешает mktemp после latest, до скачивания assets.
        ctx = self.build()
        blocker = self.area.file("tmpdir-blocker", b"not a directory")
        ctx["env"]["TMPDIR"] = blocker
        p = self.install(ctx)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.curl_urls(ctx), [
            "https://github.com/%s/%s/releases/latest" % (fx.OWNER, fx.REPO)])
        self.assertEqual(fx.file_bytes(blocker), b"not a directory")
    def test_override_dir_with_spaces_and_brackets(self):
        ctx = self.build()
        dest_dir = os.path.join(self.area.path, "my dir[0]x")
        p = self.install(ctx, "--install-dir", dest_dir)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_installed(os.path.join(dest_dir, "tor-socks5"))
    def test_relative_and_leading_dash_dir(self):
        workdir = self.area.subdir("work")
        ctx = self.build()
        p = self.install(ctx, "--install-dir", "reldir", cwd=workdir)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_installed(os.path.join(workdir, "reldir", "tor-socks5"))
        ctx2 = self.build()
        p = self.install(ctx2, "--install-dir", "-dashdir", cwd=workdir)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_installed(os.path.join(workdir, "-dashdir", "tor-socks5"))
    def test_existing_inactive_binary_replaced_unrelated_kept(self):
        ctx = self.build()
        dest_dir = self.area.subdir("dest")
        old = os.path.join(dest_dir, "tor-socks5")
        with open(old, "wb") as f: f.write(fx.MARKER_OLD)
        os.chmod(old, 0o600)
        conf = os.path.join(dest_dir, "tor-socks5.conf")
        with open(conf, "wb") as f: f.write(b"key=value\n")
        p = self.install(ctx, "--install-dir", dest_dir)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_installed(old)
        self.assertEqual(fx.file_bytes(conf), b"key=value\n")

    # --- платформа/arch: fail ДО скачивания ----------------------------
    def test_wrong_platform_fails_before_download(self):
        for os_name, machine in (("SunOS", "x86_64"), ("Linux", "i686"), ("Darwin", "i386")):
            with self.subTest(platform="%s/%s" % (os_name, machine)):
                ctx = self.build(os_name=os_name, machine=machine)
                p = self.install(ctx)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(self.curl_urls(ctx), [])
    def test_target_selection(self):
        cases = [ # (os, machine, sysctl, libc, expected archive target)
            ("Linux", "x86_64", "0", "gnu", "x86_64-unknown-linux-musl"),
            ("Linux", "amd64", "0", "musl", "x86_64-unknown-linux-musl"),
            ("Linux", "aarch64", "0", "gnu", "aarch64-unknown-linux-musl"),
            ("Linux", "arm64", "0", "musl", "aarch64-unknown-linux-musl"),
            ("Darwin", "x86_64", "0", "gnu", "x86_64-apple-darwin"),
            ("Darwin", "x86_64", "1", "gnu", "aarch64-apple-darwin"),
            ("Darwin", "arm64", "0", "gnu", "aarch64-apple-darwin"),
        ]
        for os_name, machine, sysctl, libc, target in cases:
            with self.subTest(target=target):
                ctx = self.build(os_name=os_name, machine=machine, sysctl_arm=sysctl, libc=libc)
                p = self.install(ctx)
                self.assertEqual(p.returncode, 0, p.stderr)
                urls = self.curl_urls(ctx)
                self.assertEqual(len(urls), 4)
                dl = "https://github.com/%s/%s/releases/download/%s/" % \
                    (fx.OWNER, fx.REPO, fx.MOCK_TAG)
                self.assertEqual(urls[1], dl + "tor-socks5-%s-%s.tar.gz" % (fx.MOCK_TAG, target))
                self.assertEqual(urls[2], dl + "SHA256SUMS")
                self.assertEqual(urls[3], urls[1] + ".sha256")
                # архив под каждый target содержит член 'tor-socks5'
                self.assert_installed(self.default_bin(ctx))

        cases = [ ("Linux", "x86_64", "gnu", "x86_64-unknown-linux-musl"),
            ("Linux", "x86_64", "musl", "x86_64-unknown-linux-musl"),
            ("Linux", "amd64", "musl", "x86_64-unknown-linux-musl"),
            ("Linux", "aarch64", "gnu", "aarch64-unknown-linux-musl"),
            ("Linux", "aarch64", "musl", "aarch64-unknown-linux-musl"),
            ("Linux", "arm64", "musl", "aarch64-unknown-linux-musl"),
        ]
        for os_name, machine, libc, target in cases:
            with self.subTest(platform=(machine, libc)):
                ctx = self.build(os_name=os_name, machine=machine, libc=libc)
                p = self.install(ctx)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(self.curl_urls(ctx)[1],
                                 "https://github.com/%s/%s/releases/download/%s/tor-socks5-%s-%s.tar.gz" %
                                 (fx.OWNER, fx.REPO, fx.MOCK_TAG, fx.MOCK_TAG, target))

        for machine, libc in (("x86_64", "unknown"), ("aarch64", "unknown")):
            ctx = self.build(machine=machine, libc=libc)
            p = self.install(ctx)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("-unknown-linux-musl", self.curl_urls(ctx)[1])
    def test_linux_conflicting_libc_prefers_musl(self):
        ctx = self.build(machine="aarch64", libc="mixed",
                         member=[fx.tar_member("tor-socks5", b"aarch64-musl-payload")])
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr)
        expected_name = "tor-socks5-%s-aarch64-unknown-linux-musl.tar.gz" % fx.MOCK_TAG
        self.assertEqual(ctx["target"], "aarch64-unknown-linux-musl")
        self.assertEqual(ctx["archive_name"], expected_name)
        self.assertEqual(self.curl_urls(ctx)[1],
                         "https://github.com/%s/%s/releases/download/%s/%s" %
                         (fx.OWNER, fx.REPO, fx.MOCK_TAG, expected_name))
        self.assert_installed(self.default_bin(ctx), b"aarch64-musl-payload")
    def test_legacy_exact_tag_gnu_asset(self):
        tag_url = "https://github.com/%s/%s/releases/tag/v0.2.0" % (fx.OWNER, fx.REPO)
        ctx = self.build(machine="x86_64", libc="gnu", scenario_kw={"latest_final_url": tag_url})
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr)
        archive = "tor-socks5-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"
        urls = self.curl_urls(ctx)
        base = "https://github.com/%s/%s/releases/download/v0.2.0/" % (fx.OWNER, fx.REPO)
        self.assertEqual(urls[1:], [base + archive,
                                    "https://github.com/%s/%s/releases/download/v0.2.0/SHA256SUMS" % (fx.OWNER, fx.REPO),
                                    base + archive + ".sha256"])
        self.assert_installed(self.default_bin(ctx))
    def test_legacy_rejects_unconfirmed_libc_and_arm_preserving_destination(self):
        tag_url = "https://github.com/%s/%s/releases/tag/v0.2.0" % (fx.OWNER, fx.REPO)
        for machine, libc in (("x86_64", "musl"), ("x86_64", "unknown"),
                              ("aarch64", "gnu"), ("aarch64", "unknown")):
            with self.subTest(machine=machine, libc=libc):
                ctx = self.build(machine=machine, libc=libc,
                                 scenario_kw={"latest_final_url": tag_url})
                dest_dir = self.area.subdir("legacy-%s-%s" % (machine, libc))
                old = os.path.join(dest_dir, "tor-socks5")
                with open(old, "wb") as f: f.write(fx.MARKER_OLD)
                p = self.install(ctx, "--install-dir", dest_dir)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(fx.file_bytes(old), fx.MARKER_OLD)
                self.assertEqual(len(self.curl_urls(ctx)), 1)
                self.assertEqual(self.curl_urls(ctx)[0],
                                 "https://github.com/%s/%s/releases/latest" %
                                 (fx.OWNER, fx.REPO))
                self.assertIn("v0.2.0", p.stderr.decode("utf-8", "replace"))

    # --- latest tag: негативы -------------------------------------------
    def test_latest_url_negatives(self):
        good = "https://github.com/%s/%s/releases/tag/%s" % (fx.OWNER, fx.REPO, fx.MOCK_TAG)
        bad_tag = "https://github.com/%s/%s/releases/tag/v0.2.0%%2Fbad" % (fx.OWNER, fx.REPO)
        for kw in ({"latest_final_url": "https://evil.example/somewhere"},
                   {"latest_final_url": good.replace(fx.MOCK_TAG, "..%2Fx")},
                   {"latest_final_url": bad_tag},
                   {"latest_exit": 7}):
            with self.subTest(kw=kw):
                ctx = self.build(scenario_kw=kw)
                p = self.install(ctx)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(len(fx.curl_log(ctx["log"])), 1)
                self.assertEqual(self.curl_urls(ctx), [
                    "https://github.com/%s/%s/releases/latest" % (fx.OWNER, fx.REPO)])
    def test_legacy_download_failures_do_not_fallback_or_replace(self):
        tag_url = "https://github.com/%s/%s/releases/tag/v0.2.0" % (fx.OWNER, fx.REPO)
        archive = "tor-socks5-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"
        for failure in ({"fail_download": archive}, {"fail_status": {archive: 404}},
                        {"fail_status": {archive + ".sha256": 404}},
                        {"fail_exit": {archive + ".sha256": 35}}):
            with self.subTest(failure=failure):
                ctx = self.build(machine="x86_64", libc="gnu",
                                 scenario_kw={"latest_final_url": tag_url, **failure})
                dest_dir = self.area.subdir("legacy-failure-%d" % self._build_n)
                old = os.path.join(dest_dir, "tor-socks5")
                with open(old, "wb") as f: f.write(fx.MARKER_OLD)
                p = self.install(ctx, "--install-dir", dest_dir)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(fx.file_bytes(old), fx.MARKER_OLD)
                urls = self.curl_urls(ctx)
                # archive-failure -> 2 запроса; иначе 4 (SHA256SUMS 404 -> fallback)
                expected_calls = 2 if (failure.get("fail_download") == archive or
                                       failure.get("fail_status", {}).get(archive) or
                                       failure.get("fail_exit", {}).get(archive)) else 4
                self.assertEqual(len(urls), expected_calls)
                self.assertEqual(urls[1], "https://github.com/%s/%s/releases/download/v0.2.0/%s" %
                                 (fx.OWNER, fx.REPO, archive))
                if expected_calls == 4:
                    self.assertEqual(urls[2], "https://github.com/%s/%s/releases/download/v0.2.0/SHA256SUMS" %
                                     (fx.OWNER, fx.REPO))
                    self.assertEqual(urls[3], urls[1] + ".sha256")
                self.assertEqual(urls[0], "https://github.com/%s/%s/releases/latest" %
                                 (fx.OWNER, fx.REPO))
                self.assertTrue(all(r["proto_ok"] for r in fx.curl_log(ctx["log"])))
    def test_legacy_checksum_malformed_or_mismatched_preserves_target(self):
        tag_url = "https://github.com/%s/%s/releases/tag/v0.2.0" % (fx.OWNER, fx.REPO)
        legacy_name = "tor-socks5-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"
        for checksum in (b"not-a-checksum\n", b"0" * 64 + b"  wrong-name\n",
                         b"0" * 64 + b"  " + legacy_name.encode() + b"\n"):
            with self.subTest(checksum=checksum):
                ctx = self.build(machine="x86_64", libc="gnu", checksum=checksum,
                                 scenario_kw={"latest_final_url": tag_url})
                dest_dir = self.area.subdir("legacy-bad-sum-%d" % self._build_n)
                old = os.path.join(dest_dir, "tor-socks5")
                with open(old, "wb") as f: f.write(fx.MARKER_OLD)
                p = self.install(ctx, "--install-dir", dest_dir)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(fx.file_bytes(old), fx.MARKER_OLD)
                urls = self.curl_urls(ctx)
                self.assertEqual(len(urls), 4)
                self.assertEqual(urls[1], "https://github.com/%s/%s/releases/download/v0.2.0/%s" %
                                 (fx.OWNER, fx.REPO, ctx["archive_name"]))
                self.assertEqual(urls[2], "https://github.com/%s/%s/releases/download/%s/SHA256SUMS" %
                                 (fx.OWNER, fx.REPO, "v0.2.0"))
                self.assertEqual(urls[3], urls[1] + ".sha256")
                self.assertTrue(all(r["proto_ok"] for r in fx.curl_log(ctx["log"])))
    def test_latest_transport_failure_preserves_existing_target(self):
        for scenario in ({"latest_exit": 35},
                         {"latest_final_url": "https://github.com/%s/%s/releases/tag/v0.2.0" %
                          (fx.OWNER, fx.REPO),
                          "fail_download": "tor-socks5-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"}):
            ctx = self.build(machine="x86_64", libc="gnu", scenario_kw=scenario)
            dest_dir = self.area.subdir("transport-failure-%d" % self._build_n)
            old = os.path.join(dest_dir, "tor-socks5")
            with open(old, "wb") as f: f.write(fx.MARKER_OLD)
            p = self.install(ctx, "--install-dir", dest_dir)
            self.assertNotEqual(p.returncode, 0)
            self.assertEqual(fx.file_bytes(old), fx.MARKER_OLD)
            self.assertTrue(all(r["proto_ok"] for r in fx.curl_log(ctx["log"])))

    # --- checksum-файл: все допустимые и недопустимые формы -------------
    def test_checksum_valid_variants(self):
        ctx0 = self.build()
        digest = fx.sha256_hex(ctx0["archive_bytes"])
        variants = [
            fx.checksum_text(digest, ctx0["archive_name"]),                       # '  ' + LF
            fx.checksum_text(digest, ctx0["archive_name"], eol=""),               # без LF
            fx.checksum_text(digest, ctx0["archive_name"], sep=" *"),             # ' *' + LF
            fx.checksum_text(digest, ctx0["archive_name"], sep=" *", eol=""),
            fx.checksum_text(digest, ctx0["archive_name"], upper=True),           # HEX
            fx.checksum_text(digest, ctx0["archive_name"], sep=" *",
                             eol="\r\n"),                                          # CRLF
        ]
        for i, data in enumerate(variants):
            with self.subTest(variant=i):
                ctx = self.build(checksum=data.encode("ascii"))
                p = self.install(ctx, "--install-dir", os.path.join(self.area.path, "dest%d" % i))
                self.assertEqual(p.returncode, 0, p.stderr)
    def test_checksum_invalid_variants(self):
        ctx0 = self.build()
        digest = fx.sha256_hex(ctx0["archive_bytes"])
        name = ctx0["archive_name"]
        wrong = "0" * 64
        bad = [ b"",                                                  # empty
            fx.checksum_text(wrong, name).encode(),               # wronghash
            (fx.checksum_text(digest, "other.tar.gz").encode()),
            fx.checksum_text("0" * 64, name).encode(),
            (digest + "  " + name + "\r").encode(),               # bare CR
            (digest + "  " + name + "\n\n").encode(),             # extra blankline
            (digest + "  " + name + "\n" + digest + "  x\n").encode(),  # 2-я строка
            (digest[:63] + "  " + name + "\n").encode(),          # malformed hex
            ("z" * 64 + "  " + name + "\n").encode(),             # не hex
            (digest + "\t " + name + "\n").encode(),              # не те разделители
        ]
        for i, data in enumerate(bad):
            with self.subTest(variant=i):
                dest_dir = self.area.subdir("dest%d" % i)
                old = os.path.join(dest_dir, "tor-socks5")
                with open(old, "wb") as f: f.write(fx.MARKER_OLD)
                ctx = self.build(checksum=data)
                p = self.install(ctx, "--install-dir", dest_dir)
                self.assertNotEqual(p.returncode, 0)
                # старый бинарник byte-identical, staging/temp удалены
                self.assertEqual(fx.file_bytes(old), fx.MARKER_OLD)
                self.assertEqual([n for n in os.listdir(dest_dir)
                                  if n.startswith(".tor-socks5.")], [])
                self.assertEqual([n for n in os.listdir(self.tmp_root)
                                  if n.startswith("tor-socks5.")], [])
    def test_sha_fallback_tools(self):
        for tools, ok in ((("sha256sum",), True), (("shasum",), True),
                          (("openssl",), True), ((), False)):
            if tools and shutil.which(tools[0]) is None:
                continue  # утилита отсутствует на этой ОС
            with self.subTest(tools=tools):
                ctx = self.build(hash_tools=tools)
                dest_dir = self.area.subdir("dest-" + "-".join(tools or ["none"]))
                p = self.install(ctx, "--install-dir", dest_dir)
                self.assertEqual(p.returncode, 0 if ok else 1, p.stderr + p.stdout)
                if ok:
                    self.assert_installed(os.path.join(dest_dir, "tor-socks5"))

    # --- безопасный архив -----------------------------------------------
    def test_safe_archive_members(self):
        import tarfile as tf
        symlink = [fx.tar_member("tor-socks5", ttype=tf.SYMTYPE, linkname="/etc/passwd")]
        hardlink = [fx.tar_member("tor-socks5", ttype=tf.LNKTYPE, linkname="/etc/passwd")]
        # chardev: devmajor/devminor выставляются на готовом TarInfo
        _dev_ti = fx.tar_member("tor-socks5", ttype=tf.CHRTYPE)[0]
        _dev_ti.devmajor, _dev_ti.devminor = 1, 3
        chardev = [(_dev_ti, None)]
        # sentinel ПОД НАШИМ tempRoot: traversal/absolute member указывает сюда
        esc = self.area.subdir("tar-escape-sentinel")
        cases = [ ("positive-control", [fx.tar_member("tor-socks5")], True),
            ("duplicate-member", [fx.tar_member("tor-socks5"),
                                  fx.tar_member("tor-socks5")], False),
            ("extra-entry", [fx.tar_member("tor-socks5"), fx.tar_member("README")], False),
            ("traversal", [fx.tar_member("../tar-escape-sentinel/evil")], False),
            ("absolute-path", [fx.tar_member(os.path.join(esc, "evil"))], False),
            ("symlink-member", symlink, False),
            ("hardlink-member", hardlink, False),
            ("chardev-member", chardev, False),
            ("wrong-name", [fx.tar_member("tor-socks5d")], False),
            ("dir-member", [fx.tar_member("tor-socks5", ttype=tf.DIRTYPE)], False),
            ("empty-payload", [fx.tar_member("tor-socks5", data=b"")], False),
        ]
        for i, (label, members, ok) in enumerate(cases):
            with self.subTest(case=label):
                ctx = self.build(member=members)
                sentinel_parent = self.area.subdir("sentinel%d" % i)
                sentinel = os.path.join(sentinel_parent, "keep.txt")
                with open(sentinel, "wb") as f: f.write(b"keep")
                dest_dir = self.area.subdir("dest%d" % i)
                p = self.install(ctx, "--install-dir", dest_dir)
                self.assertEqual(p.returncode, 0 if ok else 1, p.stderr)
                # вне контролируемой зоны ничего не создано/не изменено
                self.assertEqual(os.listdir(sentinel_parent), ["keep.txt"])
                self.assertEqual(fx.file_bytes(sentinel), b"keep")
                self.assertEqual(os.listdir(esc), [])
                if ok:
                    self.assert_installed(os.path.join(dest_dir, "tor-socks5"))
                else:
                    self.assertEqual([n for n in os.listdir(dest_dir)
                                      if n.startswith(".tor-socks5.")], [])

    # --- отказы файловой системы ----------------------------------------
    def test_install_dir_is_file_fails_after_download(self):
        # «существует и не каталог» проверяется только ПОСЛЕ скачивания
        ctx = self.build()
        notdir = self.area.file("notadir", b"x")
        p = self.install(ctx, "--install-dir", notdir)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(len(self.curl_urls(ctx)), 4)
        self.assertEqual([n for n in os.listdir(self.tmp_root) if n.startswith("tor-socks5.")], [])
    def test_destination_is_directory_fails_after_download(self):
        ctx = self.build()
        dest_dir = self.area.subdir("dest")
        os.makedirs(os.path.join(dest_dir, "tor-socks5"))
        p = self.install(ctx, "--install-dir", dest_dir)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(len(self.curl_urls(ctx)), 4)
        self.assertEqual([n for n in os.listdir(self.tmp_root) if n.startswith("tor-socks5.")], [])
    def test_unwritable_destination_keeps_old(self):
        ctx = self.build()
        parent = self.area.subdir("ro")
        os.chmod(parent, 0o555)
        self.addCleanup(os.chmod, parent, 0o755)
        p = self.install(ctx, "--install-dir", os.path.join(parent, "bin"))
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(len(self.curl_urls(ctx)), 4)
        self.assertEqual([n for n in os.listdir(self.tmp_root) if n.startswith("tor-socks5.")], [])

    # --- --version / --base-url / --from-dir / --quiet / --uninstall -----
    # Контракт curl: checksum предпочтительно <base>/SHA256SUMS; fallback на
    # <base>/<archive>.sha256 ТОЛЬКО при HTTP 404 (curl -w '%{http_code}')
    # или локальном отсутствии; --base-url file:// и локальный путь: curl
    # НЕ вызывается вовсе. Custom --base-url требует явного --version.

    MIT_TEXT = b"MIT LICENSE TEXT (fixture marker)\n"
    APACHE_TEXT = b"APACHE LICENSE TEXT (fixture marker)\n"
    def expected_target(self, os_name="Linux", machine="x86_64", sysctl_arm="0", libc="gnu"):
        """Целевой triple без сети: дублирует правила build() детерминированно."""
        if os_name == "Darwin":
            if machine in ("arm64", "aarch64") or sysctl_arm == "1":
                return "aarch64-apple-darwin"
            return "x86_64-apple-darwin"
        # legacy-исключение (v0.2.0) в новых источниках не применяется
        return "%s-unknown-linux-musl" % ("aarch64" if machine in
                                          ("aarch64", "arm64") else "x86_64")
    def default_hash_tools(self):
        return (("sha256sum",) if shutil.which("sha256sum") else ("shasum",))
    def make_ctx(self, assets, os_name="Linux", machine="x86_64",
                 sysctl_arm="0", libc="gnu", hash_tools=None,
                 scenario_kw=None, base_url=None):
        """assets {имя: bytes|путь} ложатся и на диск, и в curl-сценарий."""
        if hash_tools is None:
            hash_tools = self.default_hash_tools()
        target = self.expected_target(os_name, machine, sysctl_arm, libc)
        self._build_n += 1
        ns = self.area.subarea("src-%d" % self._build_n)
        dl = ns.subdir("dl")
        files = {}
        for name, src in assets.items():
            if isinstance(src, bytes):
                p = os.path.join(dl, name)
                with open(p, "wb") as f: f.write(src)
            else:
                p = os.path.join(dl, name)
                shutil.copyfile(src, p)
            files[name] = p
        bin_dir, scen, log = fx.make_fakebin( ns, "bin", os_name=os_name, machine=machine,
            sysctl_arm=sysctl_arm, hash_tools=hash_tools, libc=libc)
        kw = dict(scenario_kw or {})
        if base_url is not None:
            kw["base_url"] = base_url
        kw.setdefault("files", {}).update(files)
        fx.update_curl_scenario(scen, **kw)
        home = ns.subdir("home")
        env = fx.restricted_env(bin_dir, {"TMPDIR": self.tmp_root, "HOME": home,
                                          "TORSOCKS_CURL_SCENARIO": scen,
                                          "TORSOCKS_CURL_LOG": log})
        return {"bin_dir": bin_dir, "log": log, "env": env, "home": home,
                "dl": dl, "target": target, "scen": scen}
    def sums_line(self, digest, name, sep="  ", eol="\n", upper=False):
        return fx.checksum_text(digest, name, sep=sep, eol=eol, upper=upper)
    def sums_bytes(self, archive_name, archive_bytes, extra_lines=(),
                   sep="  ", eol="\n", upper=False):
        """Многострочный SHA256SUMS: наша строка + decoy-строки."""
        digest = fx.sha256_hex(archive_bytes)
        lines = list(extra_lines) + [self.sums_line(digest, archive_name, sep=sep, eol=eol,
                                                    upper=upper)]
        return "".join(lines).encode("ascii")
    def flat_members(self, binary_data=fx.MARKER, mit=True, apache=True, extra=()):
        members = [fx.tar_member("tor-socks5", binary_data)]
        if mit:
            members.append(fx.tar_member("LICENSE-MIT", self.MIT_TEXT, mode=0o644))
        if apache:
            members.append(fx.tar_member("LICENSE-APACHE", self.APACHE_TEXT, mode=0o644))
        members.extend(extra)
        return members
    def source_ctx(self, tag="v9.8.7", members=None, sums={},
                   legacy_sums=None, extra_assets=None, base_url=None,
                   build_kw=None, flat=False, scenario_kw=None):
        """Источник с одним архивом под текущий target + checksum-файлы."""
        target = self.expected_target(**(build_kw or {}))
        archive_name = "tor-socks5-%s-%s.tar.gz" % (tag, target)
        archive_path = os.path.join(self.area.subdir( "arch-%d" % self._build_n), archive_name)
        self._build_n += 1
        if members is None:
            members = self.flat_members() if flat else [fx.tar_member("tor-socks5")]
        fx.make_tar_gz_members(archive_path, members)
        with open(archive_path, "rb") as f:
            archive_bytes = f.read()
        assets = {archive_name: archive_path}
        if sums is not None:
            assets["SHA256SUMS"] = sums if isinstance(sums, bytes) \
                else self.sums_bytes(archive_name, archive_bytes, **sums)
        if legacy_sums is not None:
            assets[archive_name + ".sha256"] = \
                legacy_sums if isinstance(legacy_sums, bytes) \
                else self.sums_bytes(archive_name, archive_bytes)
        assets.update(extra_assets or {})
        skw = dict(scenario_kw or {})
        # явный scenario_kw имеет приоритет над scenario_kw внутри build_kw
        skw.setdefault("files", {})
        ctx = self.make_ctx(assets, base_url=base_url, scenario_kw=skw, **(build_kw or {}))
        ctx["archive_name"] = archive_name
        ctx["archive_bytes"] = archive_bytes
        ctx["tag"] = tag
        return ctx, archive_name, archive_bytes
    def add_asset(self, ctx, name, path):
        with open(ctx["scen"], encoding="utf-8") as f:
            files = json.load(f).get("files", {})
        files[name] = path
        fx.update_curl_scenario(ctx["scen"], files=files)
    def mirror_base(self, tag="v9.8.7"):
        return "https://mirror.example/r/download/%s" % tag
    def assert_no_curl(self, ctx):
        self.assertEqual(fx.curl_log(ctx["log"]), [])
    def assert_clean_tmp(self):
        self.assertEqual([n for n in os.listdir(self.tmp_root) if n.startswith("tor-socks5.")], [])
    def test_version_explicit_with_and_without_leading_v(self):
        for version, tag in (("9.8.7", "v9.8.7"), ("v9.8.7", "v9.8.7")):
            with self.subTest(version=version):
                ctx, name, _ = self.source_ctx(tag=tag, base_url=self.mirror_base(tag))
                p = self.install(ctx, "--version", version, "--base-url", self.mirror_base(tag))
                self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
                urls = self.curl_urls(ctx)
                self.assertEqual(len(urls), 2)
                self.assertEqual(urls[0], "%s/%s" % (self.mirror_base(tag), name))
                self.assertEqual(urls[1], "%s/SHA256SUMS" % self.mirror_base(tag))
                self.assert_installed(self.default_bin(ctx))
                self.assert_clean_tmp()
    def test_version_skips_latest_resolution(self):
        # Явная версия: НИКАКИХ запросов к /releases/latest
        ctx, _, _ = self.source_ctx(base_url=self.mirror_base())
        p = self.install(ctx, "--version", "v9.8.7", "--base-url", self.mirror_base())
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(all("/releases/latest" not in u for u in self.curl_urls(ctx)))
    def test_version_invalid_values_rejected_before_network(self):
        for bad in ("", "v", "9.8.7 x", "../evil", "9.8.7/extra", "a\nb", "9.8.7?"):
            with self.subTest(bad=bad):
                ctx, _, _ = self.source_ctx(base_url=self.mirror_base())
                p = self.install(ctx, "--version", bad, "--base-url", self.mirror_base())
                self.assertNotEqual(p.returncode, 0)
                self.assert_no_curl(ctx)
    def test_version_missing_value_rejected(self):
        ctx, _, _ = self.source_ctx(base_url=self.mirror_base())
        p = self.install(ctx, "--version")
        self.assertNotEqual(p.returncode, 0)
        self.assert_no_curl(ctx)
    def test_env_vars_equivalent_to_flags_and_flags_win(self):
        # env эквивалент: TOR_SOCKS5_VERSION + INSTALL_DIR + BASE_URL
        ctx, name, _ = self.source_ctx(base_url=self.mirror_base())
        ctx["env"]["TOR_SOCKS5_VERSION"] = "9.8.7"
        ctx["env"]["INSTALL_DIR"] = os.path.join(self.area.path, "envdir")
        ctx["env"]["BASE_URL"] = self.mirror_base()
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assert_installed(os.path.join(self.area.path, "envdir", "tor-socks5"))
        # флаг побеждает env: BASE_URL — пустой mirror-2, --base-url — рабочий
        ctx2, _, _ = self.source_ctx(base_url=self.mirror_base())
        ctx2["env"]["BASE_URL"] = "https://mirror2.example/empty/v9.8.7"
        p = self.install(ctx2, "--base-url", self.mirror_base(), "--version", "v9.8.7")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
    def test_base_url_https_mirror_happy(self):
        ctx, name, _ = self.source_ctx(base_url=self.mirror_base())
        p = self.install(ctx, "--base-url", self.mirror_base(), "--version", "v9.8.7")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        recs = fx.curl_log(ctx["log"])
        self.assertEqual([r["url"] for r in recs], [self.mirror_base() + "/" + name,
                          self.mirror_base() + "/SHA256SUMS"])
        self.assertTrue(all(r["proto_ok"] for r in recs))
        self.assert_installed(self.default_bin(ctx))
        # trailing slash tolerated: ровно те же URL
        ctx2, name2, _ = self.source_ctx(base_url=self.mirror_base())
        p = self.install(ctx2, "--base-url", self.mirror_base() + "/", "--version", "v9.8.7")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(self.curl_urls(ctx2), [self.mirror_base() + "/" + name2,
                          self.mirror_base() + "/SHA256SUMS"])
    def test_base_url_http_scheme(self):
        base = "http://mirror.example/r/download/v9.8.7"
        ctx, name, _ = self.source_ctx(base_url=base, scenario_kw={"allow_http": True})
        p = self.install(ctx, "--base-url", base, "--version", "v9.8.7")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(self.curl_urls(ctx)[0], base + "/" + name)
        self.assert_installed(self.default_bin(ctx))
    def test_base_url_missing_asset_is_hard_failure(self):
        # ни SHA256SUMS, ни .sha256 не отдаются: полное отсутствие checksum — fail
        ctx, name, _ = self.source_ctx(base_url=self.mirror_base())
        ctx["env"]["BASE_URL"] = self.mirror_base()
        fx.update_curl_scenario(ctx["scen"], fail_status={"SHA256SUMS": 404,
                                             name + ".sha256": 404})
        p = self.install(ctx, "--base-url", self.mirror_base(), "--version", "v9.8.7")
        self.assertNotEqual(p.returncode, 0)
        urls = self.curl_urls(ctx)
        self.assertEqual(len(urls), 3)
        self.assertEqual(urls[2], self.mirror_base() + "/" + name + ".sha256")
    def test_sha256sums_multiline_variants_accepted(self):
        decoy = "0" * 64 + "  other-v1.0.0.tar.gz\n"
        variants = [ {"extra_lines": [decoy]},                                   # decoy до
            {"sep": " *"},                                              # binary sep
            {"upper": True},                                            # HEX
            {"eol": "\r\n"},                                            # CRLF
            {"extra_lines": [decoy], "sep": " *", "upper": True},
        ]
        for i, kw in enumerate(variants):
            with self.subTest(variant=i):
                ctx, _, _ = self.source_ctx(sums=kw, base_url=self.mirror_base())
                p = self.install(ctx, "--base-url", self.mirror_base(), "--version", "v9.8.7")
                self.assertEqual(p.returncode, 0, p.stderr)
    def test_sha256sums_mismatch_no_fallback_preserves_target(self):
        bad = ("1" * 64 + "  ").encode() + \
            b"tor-socks5-v9.8.7-%s.tar.gz\n" % \
            self.expected_target().encode("ascii")
        ctx, name, _ = self.source_ctx(sums=bad, base_url=self.mirror_base())
        # положим РАБОЧИЙ .sha256 рядом: fallback НЕ должен применяться
        legacy = os.path.join(ctx["dl"], name + ".sha256")
        with open(legacy, "wb") as f: f.write(self.sums_bytes(name, ctx["archive_bytes"]))
        self.add_asset(ctx, name + ".sha256", legacy)
        dest_dir = self.area.subdir("sums-mismatch")
        old = os.path.join(dest_dir, "tor-socks5")
        with open(old, "wb") as f: f.write(fx.MARKER_OLD)
        p = self.install(ctx, "--base-url", self.mirror_base(),
                         "--version", "v9.8.7", "--install-dir", dest_dir)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(fx.file_bytes(old), fx.MARKER_OLD)
        # ровно 2 запроса: archive + SHA256SUMS; третий (.sha256) НЕТ
        self.assertEqual(len(self.curl_urls(ctx)), 2)
        self.assert_clean_tmp()
    def test_sha256sums_wrong_name_no_fallback(self):
        wrong = (fx.sha256_hex(fx.MARKER) + "  other.tar.gz\n").encode()
        ctx, _, _ = self.source_ctx(sums=wrong, base_url=self.mirror_base())
        p = self.install(ctx, "--base-url", self.mirror_base(), "--version", "v9.8.7")
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(len(self.curl_urls(ctx)), 2)
    def test_sha256sums_malformed_is_failure_not_fallback(self):
        # мусорный SHA256SUMS при ДОСТУПНОМ .sha256 — это НЕ 404: падение
        ctx, name, _ = self.source_ctx(sums=b"garbage-not-a-checksum\n",
                                       base_url=self.mirror_base())
        legacy = os.path.join(ctx["dl"], name + ".sha256")
        with open(legacy, "wb") as f: f.write(self.sums_bytes(name, ctx["archive_bytes"]))
        self.add_asset(ctx, name + ".sha256", legacy)
        p = self.install(ctx, "--base-url", self.mirror_base(), "--version", "v9.8.7")
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(len(self.curl_urls(ctx)), 2)
    def test_sha256sums_500_and_network_failures_no_fallback(self):
        for kw in ({"fail_status": {"SHA256SUMS": 500}}, {"fail_exit": {"SHA256SUMS": 35}}):
            with self.subTest(kw=kw):
                ctx, _, _ = self.source_ctx(base_url=self.mirror_base(), scenario_kw=kw)
                p = self.install(ctx, "--base-url", self.mirror_base(), "--version", "v9.8.7")
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(len(self.curl_urls(ctx)), 2)
                self.assertTrue(all(r["proto_ok"] for r in fx.curl_log(ctx["log"])))
    def test_sha256sums_404_only_falls_back_to_dot_sha256(self):
        ctx, name, _ = self.source_ctx( base_url=self.mirror_base(),
            scenario_kw={"fail_status": {"SHA256SUMS": 404}})
        legacy = os.path.join(ctx["dl"], name + ".sha256")
        with open(legacy, "wb") as f: f.write(self.sums_bytes(name, ctx["archive_bytes"]))
        self.add_asset(ctx, name + ".sha256", legacy)
        p = self.install(ctx, "--base-url", self.mirror_base(), "--version", "v9.8.7")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(self.curl_urls(ctx), [self.mirror_base() + "/" + name,
                          self.mirror_base() + "/SHA256SUMS",
                          self.mirror_base() + "/" + name + ".sha256"])
        self.assert_installed(self.default_bin(ctx))
    def test_base_url_file_scheme_and_local_dir_bypass_curl(self):
        # file:// и голый путь: curl НЕ вызывается; --version обязателен
        for scheme in ("file://", ""):
            with self.subTest(scheme=scheme or "local-path"):
                ctx, name, _ = self.source_ctx()
                flat = self.area.subdir("flat-%s%d" % (scheme or "path", self._build_n))
                shutil.copy2(os.path.join(ctx["dl"], name), flat)
                shutil.copy2(os.path.join(ctx["dl"], "SHA256SUMS"), flat)
                p = self.install(ctx, "--base-url", scheme + flat, "--version", "v9.8.7")
                self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
                self.assert_no_curl(ctx)
                self.assert_installed(self.default_bin(ctx))
        # env BASE_URL с file:// эквивалентен флагу
        ctx, _, _ = self.source_ctx()
        flat = self.area.subdir("flat-env")
        shutil.copy2(os.path.join(ctx["dl"], ctx["archive_name"]), flat)
        shutil.copy2(os.path.join(ctx["dl"], "SHA256SUMS"), flat)
        ctx["env"]["BASE_URL"] = "file://" + flat
        p = self.install(ctx, "--version", "v9.8.7")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assert_no_curl(ctx)
    def test_from_dir_happy_sha256sums(self):
        ctx, _, _ = self.source_ctx(flat=True)
        p = self.install(ctx, "--from-dir", ctx["dl"])
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assert_no_curl(ctx)
        dest = self.default_bin(ctx)
        self.assert_installed(dest)
        self.assert_installed(os.path.join(os.path.dirname(dest), "tor-socks5-licenses",
                                           "LICENSE-MIT"), self.MIT_TEXT,
                              mode=0o644)
        # env FROM_DIR эквивалентен флагу
        ctx2, _, _ = self.source_ctx(flat=True)
        ctx2["env"]["FROM_DIR"] = ctx2["dl"]
        p = self.install(ctx2)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assert_no_curl(ctx2)
    def test_from_dir_falls_back_to_local_dot_sha256(self):
        # SHA256SUMS отсутствует ЛОКАЛЬНО → fallback на .sha256 (строгий)
        ctx, name, _ = self.source_ctx(flat=True, sums=None, legacy_sums=None)
        legacy = os.path.join(ctx["dl"], name + ".sha256")
        with open(legacy, "wb") as f: f.write(self.sums_bytes(name, ctx["archive_bytes"]))
        p = self.install(ctx, "--from-dir", ctx["dl"])
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assert_no_curl(ctx)
    def test_from_dir_without_any_checksum_fails(self):
        # offline-режим не отключает проверку: fail-closed без checksum
        ctx, _, _ = self.source_ctx(sums=None, legacy_sums=None)
        p = self.install(ctx, "--from-dir", ctx["dl"])
        self.assertNotEqual(p.returncode, 0)
        self.assert_no_curl(ctx)
    def test_from_dir_version_inference_unique(self):
        # без --version: ровно один архив → версия выводится из имени
        ctx, name, _ = self.source_ctx(tag="v7.7.7", sums=None, legacy_sums=None)
        legacy = os.path.join(ctx["dl"], name + ".sha256")
        with open(legacy, "wb") as f: f.write(self.sums_bytes(name, ctx["archive_bytes"]))
        p = self.install(ctx, "--from-dir", ctx["dl"])
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assert_installed(self.default_bin(ctx))
    def test_from_dir_inference_multiple_versions_requires_explicit(self):
        target = self.expected_target()
        n1 = "tor-socks5-v7.7.7-%s.tar.gz" % target
        n2 = "tor-socks5-v8.8.8-%s.tar.gz" % target
        d = self.area.subdir("inf-dir")
        for n, data in ((n1, b"payload-777"), (n2, b"payload-888")):
            a = os.path.join(d, n)
            fx.make_tar_gz(a, "tor-socks5", data=data)
            with open(a + ".sha256", "wb") as f: f.write(self.sums_bytes(n, fx.file_bytes(a)))
        ctx = self.make_ctx({})
        p = self.install(ctx, "--from-dir", d)
        self.assertNotEqual(p.returncode, 0)
        self.assert_no_curl(ctx)
        # явная версия снимает неоднозначность
        p = self.install(ctx, "--from-dir", d, "--version", "8.8.8")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assert_installed(self.default_bin(ctx), b"payload-888")
    def test_from_dir_same_version_other_targets_picked_away(self):
        target = self.expected_target()
        ours = "tor-socks5-v9.8.7-%s.tar.gz" % target
        other = "tor-socks5-v9.8.7-aarch64-apple-darwin.tar.gz"
        d = self.area.subdir("multitarget")
        for n in (ours, other):
            with open(os.path.join(d, n), "wb") as f: f.write(b"x")
        p = self.install(self.make_ctx({}), "--from-dir", d)
        self.assertNotEqual(p.returncode, 0)  # checksum-файлы отсутствуют
        # с checksum'ами: выбирается архив ДЛЯ НАШЕЙ платформы
        good = os.path.join(d, ours)
        fx.make_tar_gz(good, "tor-socks5", data=b"payload-ours")
        os.remove(os.path.join(d, other))  # чужой target убираем
        with open(good + ".sha256", "wb") as f:
            f.write(self.sums_bytes(ours, fx.file_bytes(good)))
        ctx = self.make_ctx({})
        p = self.install(ctx, "--from-dir", d)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assert_installed(self.default_bin(ctx), b"payload-ours")
    def test_from_dir_mutually_exclusive_with_base_url(self):
        for extra in (["--base-url", self.mirror_base()], ["--version", "v9.8.7", "--base-url",
                       self.mirror_base()]):
            with self.subTest(extra=extra[:2]):
                ctx = self.make_ctx({})
                p = self.install(ctx, "--from-dir", self.area.path, *extra)
                self.assertNotEqual(p.returncode, 0)
                self.assert_no_curl(ctx)
        # и на уровне env: FROM_DIR + BASE_URL вместе — ошибка
        ctx2, _, _ = self.source_ctx()
        ctx2["env"]["FROM_DIR"] = ctx2["dl"]
        ctx2["env"]["BASE_URL"] = self.mirror_base()
        p = self.install(ctx2)
        self.assertNotEqual(p.returncode, 0)
        self.assert_no_curl(ctx2)
    def test_from_dir_missing_or_empty_dir_fails(self):
        ctx = self.make_ctx({})
        p = self.install(ctx, "--from-dir", os.path.join(self.area.path, "no-such-dir"))
        self.assertNotEqual(p.returncode, 0)
        empty = self.area.subdir("empty-from")
        p = self.install(ctx, "--from-dir", empty)
        self.assertNotEqual(p.returncode, 0)
        self.assert_no_curl(ctx)
    def test_quiet_success_is_silent(self):
        ctx, _, _ = self.source_ctx(flat=True)
        p = self.install(ctx, "--from-dir", ctx["dl"], "--quiet")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, b"")
        self.assertEqual(p.stderr, b"")
        self.assert_installed(self.default_bin(ctx))
    def test_help_lists_all_options_and_does_nothing_else(self):
        ctx = self.make_ctx({})
        p = self.install(ctx, "--help")
        self.assertEqual(p.returncode, 0, p.stderr)
        out = p.stdout.decode("utf-8", "replace")
        for opt in ("--install-dir", "--version", "--base-url", "--from-dir",
                    "--quiet", "--uninstall"):
            self.assertIn(opt, out)
        self.assert_no_curl(ctx)
        self.assert_clean_tmp()
        p = self.install(ctx, "-h")  # -h синоним
        self.assertEqual(p.returncode, 0)
    def test_flat_tar_installs_licenses_next_to_binary(self):
        for src in ("from-dir", "base-url"):
            with self.subTest(src=src):
                ctx, _, _ = self.source_ctx(flat=True, base_url=self.mirror_base())
                if src == "from-dir":
                    p = self.install(ctx, "--from-dir", ctx["dl"])
                else:
                    p = self.install(ctx, "--base-url", self.mirror_base(), "--version", "v9.8.7")
                self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
                bindir = os.path.join(ctx["home"], ".local", "bin")
                self.assert_installed(os.path.join(bindir, "tor-socks5"))
                lic = os.path.join(bindir, "tor-socks5-licenses")
                self.assert_installed(os.path.join(lic, "LICENSE-MIT"), self.MIT_TEXT, mode=0o644)
                self.assert_installed(os.path.join(lic, "LICENSE-APACHE"),
                                      self.APACHE_TEXT, mode=0o644)
    def test_flat_tar_reinstall_updates_owned_licenses_dir(self):
        ctx, _, _ = self.source_ctx(flat=True)
        dest = os.path.join(ctx["home"], ".local", "bin")
        p = self.install(ctx, "--install-dir", dest)
        self.assertEqual(p.returncode, 0, p.stderr)
        # повторная установка в ТУ ЖЕ директорию: licenses обновляется
        ctx2, _, _ = self.source_ctx(flat=True)
        p = self.install(ctx2, "--install-dir", dest)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_installed(os.path.join(dest, "tor-socks5"))
        self.assert_installed(os.path.join(dest, "tor-socks5-licenses",
                                           "LICENSE-MIT"), self.MIT_TEXT, mode=0o644)
    def test_foreign_licenses_dir_blocks_install_and_preserves(self):
        # ЧУЖОЙ каталог tor-socks5-licenses: установка отвергается, файлы нетронуты
        ctx, _, _ = self.source_ctx(flat=True)
        dest = self.area.subdir("foreign-lic")
        old = os.path.join(dest, "tor-socks5")
        with open(old, "wb") as f: f.write(fx.MARKER_OLD)
        foreign = os.path.join(dest, "tor-socks5-licenses")
        os.makedirs(foreign)
        with open(os.path.join(foreign, "user-note.txt"), "wb") as f: f.write(b"keep me\n")
        p = self.install(ctx, "--install-dir", dest)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(fx.file_bytes(old), fx.MARKER_OLD)
        self.assertEqual(fx.file_bytes( os.path.join(foreign, "user-note.txt")), b"keep me\n")
        self.assertEqual(os.listdir(foreign), ["user-note.txt"])
    def test_bad_flat_archive_rolls_back_no_partial_licenses(self):
        # лишний член в flat-архиве → отказ, в dest НИЧЕГО не появляется
        members = self.flat_members(extra=[fx.tar_member("README", b"x")])
        ctx, _, _ = self.source_ctx(members=members)
        dest = self.area.subdir("rollback-dest")
        p = self.install(ctx, "--install-dir", dest)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(os.listdir(dest), [])
    def test_checksum_mismatch_on_flat_archive_nothing_installed(self):
        ctx, name, _ = self.source_ctx(flat=True)
        bad = (("2" * 64 + "  " + name + "\n").encode("ascii"))
        sums = os.path.join(ctx["dl"], "SHA256SUMS")
        with open(sums, "wb") as f: f.write(bad)
        dest = self.area.subdir("flat-bad-sum")
        p = self.install(ctx, "--from-dir", ctx["dl"], "--install-dir", dest)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(os.listdir(dest), [])
        self.assert_no_curl(ctx)
    def test_uninstall_removes_binary_and_owned_licenses_keeps_user_files(self):
        members = [fx.tar_member("tor-socks5", STOP_MOCK_OK),
                   fx.tar_member("LICENSE-MIT", self.MIT_TEXT, mode=0o644),
                   fx.tar_member("LICENSE-APACHE", self.APACHE_TEXT, mode=0o644)]
        ctx, _, _ = self.source_ctx(members=members)
        dest = os.path.join(ctx["home"], ".local", "bin")
        stop_log = ctx["env"]["TORSOCKS5_STOP_LOG"] = os.path.join(
            os.path.dirname(ctx["log"]), "stop-log")
        p = self.install(ctx, "--install-dir", dest)
        self.assertEqual(p.returncode, 0, p.stderr)
        conf = os.path.join(dest, "tor-socks5.conf")
        with open(conf, "wb") as f: f.write(b"key=value\n")
        user_lic = os.path.join(dest, "tor-socks5-licenses", "user-note.txt")
        with open(user_lic, "wb") as f: f.write(b"keep\n")
        network_calls = self.curl_urls(ctx)
        p = self.install(ctx, "--uninstall", "--install-dir", dest)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertFalse(os.path.exists(os.path.join(dest, "tor-socks5")))
        self.assertEqual(fx.file_bytes(conf), b"key=value\n")
        self.assertEqual(fx.file_bytes(user_lic), b"keep\n")
        self.assertEqual(self.curl_urls(ctx), network_calls)
        # uninstall через env INSTALL_DIR + --quiet: тихий и эквивалентный
        ctx2 = self.make_ctx({})
        ctx2["env"]["INSTALL_DIR"] = dest
        p = self.install(ctx2, "--uninstall", "--quiet")
        # всё уже удалено: маркера нет, untracked-инсталляция не снимается ->
        # отказ с ненулевым кодом (по дизайну), тихо (say подавлен)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(p.stdout, b"")
        self.assertFalse(os.path.exists(os.path.join(dest, "tor-socks5")))
        self.assertEqual(fx.file_bytes(conf), b"key=value\n")
        self.assertEqual(fx.file_bytes(user_lic), b"keep\n")
    def test_uninstall_without_installed_binary_fails_cleanly(self):
        ctx = self.make_ctx({})
        dest = self.area.subdir("nothing-here")
        with open(os.path.join(dest, "unrelated"), "wb") as f: f.write(b"x")
        p = self.install(ctx, "--uninstall", "--install-dir", dest)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(fx.file_bytes(os.path.join(dest, "unrelated")), b"x")
        self.assert_no_curl(ctx)
        self.assert_clean_tmp()

if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]] + sys.argv[1:], verbosity=2)
