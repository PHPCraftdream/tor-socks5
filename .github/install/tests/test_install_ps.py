# -*- coding: utf-8 -*-
"""Offline-тесты НАСТОЯЩЕГО установщика .github/install/install.ps1 как дочернего процесса.

Транспорт подменяется ТОЛЬКО в harness: powershell_mock.ps1 определяет mock Invoke-RestMethod / Invoke-WebRequest (и в узких сценариях Join-Path) и ПОЛНОСТЬЮ вызывает настоящий install.ps1. Запуск (python -I):
  python -I .github/install/tests/test_install_ps.py PowerShellInstallTests

Тег latest в mock (v9.8.7) заведомо не совпадает с Cargo-тегами проекта.

Windows-специфичный срез (Path/terminal-instructions/stop) выделен в
test_install_ps_windows.py — общий harness _PowerShellHarness лежит там же.
"""

import json
import os
import pathlib
import shutil
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fixtures as fx

PS_ENGINES = [e for e in ("powershell", "pwsh") if shutil.which(e)]
PS_WRAPPER = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "powershell", "powershell_mock.ps1")


from test_install_ps_windows import _PowerShellHarness


def read_log(path):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8-sig") as f:
        return [json.loads(line) for line in f if line.strip()]



class PowerShellInstallTests(_PowerShellHarness):
    """install.ps1: Windows PowerShell 5.1 (`powershell`) И PowerShell 7 (`pwsh`) — обе настоящие версии движка, одна не заменяет другую."""

    ARCHIVE_NAME = "tor-socks5-%s-x86_64-pc-windows-msvc.zip" % fx.MOCK_TAG

    # --- happy path -----------------------------------------------------

    def test_happy_override_and_default_dir(self):
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                ctx = self.build()
                dest_dir = self.area.subdir("dest my[1] dir")
                p = self.ps_run(ctx, dest_dir, engine=engine)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                exe = os.path.join(dest_dir, "tor-socks5.exe")
                self.assertEqual(fx.file_bytes(exe), fx.MARKER)
                log = self.ps_log(ctx)
                irm = [r for r in log if r["fn"] == "Invoke-RestMethod"]
                iwr = [r for r in log if r["fn"] == "Invoke-WebRequest"]
                self.assertEqual(len(irm), 1)
                self.assertEqual(irm[0]["uri"],
                                 "https://api.github.com/repos/%s/%s/releases/latest"
                                 % (fx.OWNER, fx.REPO))
                self.assertEqual(irm[0]["maximumRedirection"], 0)
                # оба ассета реально скачаны, каждый с MaximumRedirection 0
                self.assertEqual(sorted(r["uri"] for r in iwr),
                                 sorted([ctx["a_url"], ctx["s_url"]]))
                self.assertTrue(all(r["maximumRedirection"] == 0 for r in iwr))
                # default dir через LOCALAPPDATA
                ctx2 = self.build()
                p = self.ps_run(ctx2, "", engine=engine)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(
                    fx.file_bytes(os.path.join(self.area.path, "appdata",
                                               "Programs", "tor-socks5",
                                               "tor-socks5.exe")), fx.MARKER)

    def test_backup_cleanup_and_replace(self):
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                ctx = self.build()
                dest_dir = self.area.subdir("dest")
                exe = os.path.join(dest_dir, "tor-socks5.exe")
                with open(exe, "wb") as f:
                    f.write(fx.MARKER_OLD)
                old_backup = os.path.join(dest_dir,
                                          "tor-socks5.exe.old." + "a" * 32)
                with open(old_backup, "wb") as f:
                    f.write(b"stale backup")
                foreign_backup = os.path.join(dest_dir, "tor-socks5.exe.old.zzz")
                with open(foreign_backup, "wb") as f:
                    f.write(b"not ours")
                other = os.path.join(dest_dir, "readme.txt")
                with open(other, "wb") as f:
                    f.write(b"docs")
                p = self.ps_run(ctx, dest_dir, engine=engine)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(fx.file_bytes(exe), fx.MARKER)
                self.assertFalse(os.path.exists(old_backup))
                self.assertTrue(os.path.exists(foreign_backup))
                self.assertEqual(fx.file_bytes(other), b"docs")

    # --- arch detection --------------------------------------------------

    def test_arch_detection(self):
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                ctx = self.build()
                p = self.ps_run(ctx, self.area.subdir("d1"),
                                env_extra=fx.ps_arch_env("AMD64"), engine=engine)
                self.assertEqual(p.returncode, 0, p.stdout)
                # native WOW64: 32-битный процесс на 64-битной ОС
                ctx2 = self.build()
                p = self.ps_run(ctx2, self.area.subdir("d2"),
                                env_extra=fx.ps_arch_env("x86", wow64="AMD64"),
                                engine=engine)
                self.assertEqual(p.returncode, 0, p.stdout)
                # unsupported ARM / пустая arch: fail ДО любых обращений
                for extra in (fx.ps_arch_env("ARM64"),
                              {"PROCESSOR_ARCHITECTURE": ""}):
                    ctx3 = self.build()
                    p = self.ps_run(ctx3, self.area.subdir("d3"),
                                    env_extra=extra, engine=engine)
                    self.assertNotEqual(p.returncode, 0)
                    self.assertEqual(self.ps_log(ctx3), [])

    def test_fail_api_no_downloads(self):
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                ctx = self.build(fail_api=True)
                p = self.ps_run(ctx, self.area.subdir("d"), engine=engine)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(
                    [r for r in self.ps_log(ctx)
                     if r["fn"] == "Invoke-WebRequest"], [])

    # --- выбор ассета и URL ----------------------------------------------

    def test_asset_selection_negatives(self):
        a_url, s_url = self.asset_urls()
        dup = {"tag_name": fx.MOCK_TAG, "draft": False, "prerelease": False,
               "assets": [{"name": self.ARCHIVE_NAME, "browser_download_url": a_url},
                          {"name": self.ARCHIVE_NAME, "browser_download_url": a_url}]}
        missing = {"tag_name": fx.MOCK_TAG, "draft": False, "prerelease": False,
                   "assets": [{"name": self.ARCHIVE_NAME,
                               "browser_download_url": a_url}]}
        bad_tag = {"tag_name": "v1.2.3/x? ../", "draft": False,
                   "prerelease": False,
                   "assets": [{"name": self.ARCHIVE_NAME,
                               "browser_download_url": a_url}]}
        bad_url = {"tag_name": fx.MOCK_TAG, "draft": False, "prerelease": False,
                   "assets": [
                       {"name": self.ARCHIVE_NAME,
                        "browser_download_url": "http://github.com/x"},
                       {"name": self.ARCHIVE_NAME + ".sha256",
                        "browser_download_url": s_url}]}
        query_url = {"tag_name": fx.MOCK_TAG, "draft": False, "prerelease": False,
                     "assets": [
                         {"name": self.ARCHIVE_NAME,
                          "browser_download_url": a_url + "?X-Amz=1"},
                         {"name": self.ARCHIVE_NAME + ".sha256",
                          "browser_download_url": s_url}]}
        # ожидаемые IWR по кейсу: duplicate / unsafe-tag / non-https / query-in-url отклоняются ДО скачивания; missing-checksum успевает скачать архив (checksum не найден уже после Get-AssetFromSource).
        expected_iwr = {"duplicate": [], "unsafe-tag": [], "non-https": [],
                        "query-in-url": [], "missing-checksum": [a_url]}
        for label, release in (("duplicate", dup), ("missing-checksum", missing),
                               ("unsafe-tag", bad_tag), ("non-https", bad_url),
                               ("query-in-url", query_url)):
            for engine in self.for_each_engine():
                with self.subTest(case=label, engine=engine):
                    ctx = self.build(release=release)
                    dest = self.area.subdir("d")
                    exe = os.path.join(dest, "tor-socks5.exe")
                    with open(exe, "wb") as f:
                        f.write(fx.MARKER_OLD)
                    conf = os.path.join(dest, "tor-socks5.conf")
                    with open(conf, "wb") as f:
                        f.write(b"key=value\n")
                    p = self.ps_run(ctx, dest, engine=engine)
                    self.assertNotEqual(p.returncode, 0)
                    # latest API ДОСТИГНУТ, downloads НЕТ; старые файлы целы
                    log = self.ps_log(ctx)
                    irm = [r for r in log if r["fn"] == "Invoke-RestMethod"]
                    self.assertEqual(len(irm), 1)
                    self.assertEqual(irm[0]["uri"],
                                     "https://api.github.com/repos/%s/%s/releases/latest"
                                     % (fx.OWNER, fx.REPO))
                    self.assertEqual(
                        [r["uri"] for r in log if r["fn"] == "Invoke-WebRequest"],
                        expected_iwr[label])
                    self.assertEqual(fx.file_bytes(exe), fx.MARKER_OLD)
                    self.assertEqual(fx.file_bytes(conf), b"key=value\n")

    # --- ручные redirects -------------------------------------------------

    def cdn(self, suffix="a"):
        return ("https://release-assets.githubusercontent.com/"
                "repos/x/y/%s?X-Amz-Signature=abc" % suffix)

    def test_redirects_positive_both_shapes(self):
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                a_url, s_url = self.asset_urls()
                archive_path = self.area.file("dl/" + self.ARCHIVE_NAME, fx.MARKER)
                fx.make_zip(archive_path, [{"name": "tor-socks5.exe"}])
                # хеш от РЕАЛЬНЫХ байт zip-файла (сжат)
                archive_digest = fx.sha256_hex(fx.file_bytes(archive_path))
                sum_path = self.area.file(
                    "dl/%s.sha256" % self.ARCHIVE_NAME,
                    fx.checksum_text(archive_digest,
                                     self.ARCHIVE_NAME).encode("ascii"))
                downloads = {
                    a_url: {"file": archive_path, "redirects": [
                        {"status": 302, "location": self.cdn("archive"),
                         "shape": "ps51"}]},
                    s_url: {"file": sum_path, "redirects": [
                        {"status": 302, "location": self.cdn("checksum"),
                         "shape": "ps7"}]},
                    # терминальные CDN hop'ы тоже обслуживаются mock'ом (2xx)
                    self.cdn("archive"): {"file": archive_path, "redirects": []},
                    self.cdn("checksum"): {"file": sum_path, "redirects": []},
                }
                ctx = self.build(downloads=downloads)
                dest = self.area.subdir("dest")
                p = self.ps_run(ctx, dest, engine=engine)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(fx.file_bytes(
                    os.path.join(dest, "tor-socks5.exe")), fx.MARKER)
                # каждый redirect-hop сделан реальным вызовом mock (журнал)
                hops = [r["uri"] for r in self.ps_log(ctx)
                        if r["fn"] == "Invoke-WebRequest"]
                self.assertIn(self.cdn("archive"), hops)
                self.assertIn(self.cdn("checksum"), hops)

    def test_redirects_negatives(self):
        a_url, s_url = self.asset_urls()
        github_next = "https://github.com/%s/%s/releases/download/%s/%s" % (
            fx.OWNER, fx.REPO, fx.MOCK_TAG, self.ARCHIVE_NAME)
        cases = {
            "non-https": "http://release-assets.githubusercontent.com/a",
            "userinfo": "https://user:pw@release-assets.githubusercontent.com/a",
            "port": "https://release-assets.githubusercontent.com:8443/a",
            "foreign-host": "https://evil.example/a",
            "changed-github-path": github_next.replace(self.ARCHIVE_NAME, "other"),
            "loop-10-plus": None,      # особый случай ниже
            "missing-location": None,  # особый случай ниже
        }
        for label, location in cases.items():
            for engine in self.for_each_engine():
                with self.subTest(case=label, engine=engine):
                    if label == "missing-location":
                        redirects = [{"status": 302, "location": None,
                                      "shape": "ps51"}]
                    elif label == "loop-10-plus":
                        redirects = [{"status": 302, "location": github_next,
                                      "shape": "ps51"}] * 12
                    else:
                        redirects = [{"status": 302, "location": location,
                                      "shape": "ps51"}]
                    downloads = {a_url: {"file": self.area.file(
                                             "dl/x" + label, b""),
                                         "redirects": redirects},
                                 s_url: {"file": self.area.file(
                                     "dl/y" + label, b""), "redirects": []}}
                    ctx = self.build(downloads=downloads)
                    dest = self.area.subdir("dest")
                    p = self.ps_run(ctx, dest, engine=engine)
                    self.assertNotEqual(p.returncode, 0)
                    uris = [r["uri"] for r in self.ps_log(ctx)
                            if r["fn"] == "Invoke-WebRequest"]
                    if label == "loop-10-plus":
                        # граница: начальный вызов + максимум 10 hop'ов
                        self.assertEqual(len(uris), 11)
                        self.assertTrue(all(u == a_url for u in uris))
                        self.assertNotIn(s_url, uris)
                        continue
                    # РОВНО ожидаемый достигнутый префикс: единственный вызов — начальный download URL; forbidden hop отвергнут ДО вызова (журнал пишется mock'ом до его ошибки)
                    self.assertEqual(uris, [a_url])
                    forbidden = location if location else None
                    if forbidden:
                        self.assertNotIn(forbidden, uris)

    # --- checksum-файл (PS-парсер) ----------------------------------------

    def test_checksum_positive_forms(self):
        # '  '/' *', uppercase hex, LF/CRLF/без LF — все ДОПУСТИМЫ; digest от zip
        ctx0 = self.build()
        digest = fx.sha256_hex(fx.file_bytes(ctx0["archive_path"]))
        forms = [
            fx.checksum_text(digest, self.ARCHIVE_NAME),                       # '  ' + LF
            fx.checksum_text(digest, self.ARCHIVE_NAME, eol=""),               # '  ' без LF
            fx.checksum_text(digest, self.ARCHIVE_NAME, sep=" *"),             # ' *' + LF
            fx.checksum_text(digest, self.ARCHIVE_NAME, sep=" *", eol=""),     # ' *' без LF
            fx.checksum_text(digest, self.ARCHIVE_NAME, upper=True),           # HEX
            fx.checksum_text(digest, self.ARCHIVE_NAME, sep=" *", eol="\r\n"),# CRLF
        ]
        for i, data in enumerate(forms):
            for engine in self.for_each_engine():
                with self.subTest(form=i, engine=engine):
                    ctx = self.build(checksum=data.encode("ascii"))
                    dest = self.area.subdir("cf%d-%s" % (i, engine))
                    p = self.ps_run(ctx, dest, engine=engine)
                    self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                    self.assertEqual(fx.file_bytes(
                        os.path.join(dest, "tor-socks5.exe")), fx.MARKER)

    def test_checksum_variants(self):
        # digest — от реального zip, который собирает build()
        ctx0 = self.build()
        digest = fx.sha256_hex(fx.file_bytes(ctx0["archive_path"]))
        good = fx.checksum_text(digest, self.ARCHIVE_NAME)
        bad = [
            b"",
            fx.checksum_text("0" * 64, self.ARCHIVE_NAME).encode(),   # wronghash
            fx.checksum_text(digest, "other.zip").encode(),
            (good.rstrip("\n") + "\r").encode(),                       # bare CR
            (good + "\n").encode(),                                    # blankline
            ("z" * 64 + "  " + self.ARCHIVE_NAME + "\n").encode(),     # not hex
        ]
        for i, data in enumerate([good.encode()] + bad):
            ok = i == 0
            for engine in self.for_each_engine():
                with self.subTest(variant=i, engine=engine):
                    ctx = self.build(checksum=data)
                    dest = self.area.subdir("dest%d-%s" % (i, engine))
                    exe = os.path.join(dest, "tor-socks5.exe")
                    with open(exe, "wb") as f:
                        f.write(fx.MARKER_OLD)
                    p = self.ps_run(ctx, dest, engine=engine)
                    self.assertEqual(p.returncode, 0 if ok else 1, p.stdout)
                    if not ok:
                        self.assertEqual(fx.file_bytes(exe), fx.MARKER_OLD)

    # --- zip-контейнер -----------------------------------------------------

    def test_zip_entries(self):
        # sentinel ПОД НАШИМ tempRoot: traversal/absolute указывает сюда
        esc = self.area.subdir("zip-escape-sentinel")
        abs_name = os.path.join(esc, "evil.exe")
        cases = [
            ("windows-type0-0600-valid",
             [{"name": "tor-socks5.exe", "external_attr": 0o600 << 16}], True),
            ("missing-expected-name",
             [{"name": "other.exe"}], False),
            ("traversal-escape",
             [{"name": "../zip-escape-sentinel/evil.exe"}], False),
            ("absolute-path",
             [{"name": abs_name}], False),
            ("duplicate-entry",
             [{"name": "tor-socks5.exe"}, {"name": "tor-socks5.exe"}], False),
            ("extra-entry",
             [{"name": "tor-socks5.exe"}, {"name": "notes.txt"}], False),
            ("dos-dir-entry",
             [{"name": "tor-socks5.exe", "external_attr": 0x10}], False),
            ("symlink-entry",
             [{"name": "tor-socks5.exe", "external_attr": 0o120777 << 16}], False),
            ("empty-payload",
             [{"name": "tor-socks5.exe", "data": b""}], False),
        ]
        for i, (label, entries, ok) in enumerate(cases):
            for engine in self.for_each_engine():
                with self.subTest(case=label, engine=engine):
                    archive = self.area.file("z%d.zip" % i, b"")
                    fx.make_zip(archive, entries)
                    a_url, s_url = self.asset_urls()
                    sum_path = self.area.file(
                        "z%d.sha256" % i,
                        fx.checksum_text(fx.sha256_hex(fx.file_bytes(archive)),
                                         self.ARCHIVE_NAME).encode("ascii"))
                    downloads = {a_url: {"file": archive, "redirects": []},
                                 s_url: {"file": sum_path, "redirects": []}}
                    ctx = self.build(downloads=downloads)
                    dest = self.area.subdir("d%d-%s" % (i, engine))
                    exe = os.path.join(dest, "tor-socks5.exe")
                    with open(exe, "wb") as f:
                        f.write(fx.MARKER_OLD)
                    p = self.ps_run(ctx, dest, engine=engine)
                    self.assertEqual(p.returncode, 0 if ok else 1, p.stdout)
                    # traversal/absolute цель не изменена
                    self.assertEqual(os.listdir(esc), [])
                    if ok:
                        self.assertEqual(fx.file_bytes(exe), fx.MARKER)
                    else:
                        # старый файл не тронут, staging удалён
                        self.assertEqual(fx.file_bytes(exe), fx.MARKER_OLD)
                        self.assertEqual(
                            [n for n in os.listdir(dest)
                             if ".tmp-" in n], [])

    # --- файловые отказы: collision / rollback -----------------------------

    def test_temp_dir_collision_new_item_fails_foreign_kept(self):
        # НАСТОЯЩАЯ temp-коллизия: Join-Path mock возвращает СУЩЕСТВУЮЩИЙ
        # чужой каталог; New-Item без -Force отказывается, finally не трогает его
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                ctx = self.build()
                foreign = self.area.subdir("foreign-temp-" + engine)
                keep = os.path.join(foreign, "keep-marker.txt")
                with open(keep, "wb") as f:
                    f.write(b"foreign temp")
                pre = os.path.join(foreign, "pre-existing.txt")
                with open(pre, "wb") as f:
                    f.write(b"was here")
                ctx2 = self.build(joinpath_mode="temp-collision",
                                  joinpath_path=foreign)
                p = self.ps_run(ctx2, self.area.subdir("dest"), engine=engine)
                self.assertNotEqual(p.returncode, 0)
                # чужое содержимое НЕ тронуто
                self.assertEqual(fx.file_bytes(keep), b"foreign temp")
                self.assertEqual(fx.file_bytes(pre), b"was here")
                self.assertEqual(sorted(os.listdir(foreign)),
                                 ["keep-marker.txt", "pre-existing.txt"])
                # загрузки не было: API достигнут, downloads НЕТ
                log = self.ps_log(ctx2)
                self.assertEqual(
                    len([r for r in log if r["fn"] == "Invoke-RestMethod"]), 1)
                self.assertEqual(
                    [r for r in log if r["fn"] == "Invoke-WebRequest"], [])

    def test_candidate_collision_foreign_file_kept(self):
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                ctx = self.build()
                dest = self.area.subdir("dest")
                collision = os.path.join(dest, "foreign.tmp-file")
                with open(collision, "wb") as f:
                    f.write(b"foreign data")
                ctx2 = self.build(joinpath_mode="collision",
                                  joinpath_path=collision)
                p = self.ps_run(ctx2, dest, engine=engine)
                self.assertNotEqual(p.returncode, 0)
                # чужой pre-existing файл НЕ удалён cleanup'ом
                self.assertEqual(fx.file_bytes(collision), b"foreign data")

    def test_failed_final_move_rollback_restores_old(self):
        for engine in self.for_each_engine():
            with self.subTest(engine=engine, mode="delete-candidate"):
                ctx = self.build(joinpath_mode="delete-candidate")
                dest = self.area.subdir("dest")
                exe = os.path.join(dest, "tor-socks5.exe")
                with open(exe, "wb") as f:
                    f.write(fx.MARKER_OLD)
                p = self.ps_run(ctx, dest, engine=engine)
                self.assertNotEqual(p.returncode, 0)
                # rollback: старый бинарник восстановлен byte-identical
                self.assertEqual(fx.file_bytes(exe), fx.MARKER_OLD)
                self.assertEqual([n for n in os.listdir(dest)
                                  if ".old." in n or ".tmp-" in n], [])
            with self.subTest(engine=engine, mode="fail-backup"):
                ctx = self.build(joinpath_mode="fail-backup")
                dest = self.area.subdir("dest2")
                exe = os.path.join(dest, "tor-socks5.exe")
                with open(exe, "wb") as f:
                    f.write(fx.MARKER_OLD)
                p = self.ps_run(ctx, dest, engine=engine)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(fx.file_bytes(exe), fx.MARKER_OLD)

    def test_reparse_point_old_backup_skipped(self):
        # junction в reserved namespace (.old.<32hex>) не удаляется как файл;
        # установка успешна, junction и его цель целы. Создание junction не
        # требует привилегий — сбой создания = ошибка теста.
        import _winapi
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                ctx = self.build()
                dest = self.area.subdir("dest-" + engine)
                sentinel_dir = self.area.subdir("reparse-target-" + engine)
                keep = os.path.join(sentinel_dir, "keep.txt")
                with open(keep, "wb") as f:
                    f.write(b"keep")
                junction = os.path.join(
                    dest, "tor-socks5.exe.old." + "b" * 32)
                _winapi.CreateJunction(sentinel_dir, junction)
                p = self.ps_run(ctx, dest, engine=engine)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertTrue(os.path.exists(junction))
                self.assertEqual(fx.file_bytes(keep), b"keep")
                self.assertEqual(fx.file_bytes(
                    os.path.join(dest, "tor-socks5.exe")), fx.MARKER)

    def test_file_symlink_old_backup_skipped(self):
        # ФАЙЛОВЫЙ reparse point (symlink) в reserved namespace .old.<32hex>:
        # EnumerateFiles его ВИДИТ, ветка ReparsePoint обязана сработать.
        # Fixture создаёт python (os.symlink) — право CI-runner; сбой = ошибка.
        targets = ("c1" * 16, "c2" * 16)   # уникальные hex на каждый движок
        for idx, engine in enumerate(self.for_each_engine()):
            with self.subTest(engine=engine):
                ctx = self.build()
                dest = self.area.subdir("dest-fs-" + engine)
                target = self.area.file("symlink-target-" + engine,
                                        b"link-target-data")
                link = os.path.join(dest,
                                    "tor-socks5.exe.old." + targets[idx])
                os.symlink(target, link)
                p = self.ps_run(ctx, dest, engine=engine)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                # link не удалён, данные по цели не изменены
                self.assertTrue(os.path.islink(link))
                self.assertEqual(fx.file_bytes(target), b"link-target-data")
                self.assertEqual(fx.file_bytes(
                    os.path.join(dest, "tor-socks5.exe")), fx.MARKER)

    # --- -FromDir / fail-closed checksum ---------------------------------

    def test_fromdir_combined_manifest_success(self):
        # zip + SHA256SUMS + валидный sidecar; лицензии тоже ставятся; сеть не трогается
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                # digest нужен ДО сборки каталога: callable-хук получает его
                # из make_fromdir (аргументы вычисляются до присваивания)
                src, _ = self.make_fromdir(
                    [{"name": "tor-socks5.exe"},
                     {"name": "LICENSE-MIT", "data": b"MIT\n"},
                     {"name": "LICENSE-APACHE", "data": b"APACHE\n"}],
                    sums=lambda d: fx.checksum_text(d, self.fromdir_zip_name()),
                    sidecar=lambda d: fx.checksum_text(
                        d, self.fromdir_zip_name(), sep=" *"))
                dest = self.area.subdir("dest-fromdir-" + engine)
                ctx = self.build_fromdir()
                p = self.ps_run(ctx, dest, engine=engine, extra_args=["-FromDir", src])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(fx.file_bytes(
                    os.path.join(dest, "tor-socks5.exe")), fx.MARKER)
                self.assertEqual(fx.file_bytes(
                    os.path.join(dest, "tor-socks5-licenses", "LICENSE-MIT")),
                    b"MIT\n")
                self.assertEqual(fx.file_bytes(
                    os.path.join(dest, "tor-socks5-licenses", "LICENSE-APACHE")),
                    b"APACHE\n")
                self.assertTrue(os.path.exists(os.path.join(
                    dest, ".tor-socks5-installer")))
                # ни одного обращения к сети
                self.assertEqual(self.ps_log(ctx), [])

    def test_fromdir_malformed_sums_fail_closed_despite_valid_sidecar(self):
        # SHA256SUMS неразборчив: fail-closed, откат на валидный sidecar ЗАПРЕЩЁН
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                src, _ = self.make_fromdir(
                    [{"name": "tor-socks5.exe"}],
                    sums="zzzz-not-a-checksum-line\n",
                    sidecar=lambda d: fx.checksum_text(
                        d, self.fromdir_zip_name()))
                dest = self.area.subdir("dest-mal-" + engine)
                exe = os.path.join(dest, "tor-socks5.exe")
                with open(exe, "wb") as f:
                    f.write(fx.MARKER_OLD)
                conf = os.path.join(dest, "tor-socks5.conf")
                with open(conf, "wb") as f:
                    f.write(b"key=value\n")
                ctx = self.build_fromdir()
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-FromDir", src])
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(fx.file_bytes(exe), fx.MARKER_OLD)
                self.assertEqual(fx.file_bytes(conf), b"key=value\n")
                self.assertEqual(
                    [n for n in os.listdir(dest) if ".tmp-" in n], [])
                self.assertEqual(self.ps_log(ctx), [])

    def test_fromdir_checksum_mismatch_fails(self):
        # Манифест валиден по формату, но хеш от ДРУГИХ байт — Fail
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                src, _ = self.make_fromdir(
                    [{"name": "tor-socks5.exe"}],
                    sums=lambda d: fx.checksum_text(
                        "0" * 64, self.fromdir_zip_name()))
                dest = self.area.subdir("dest-mis-" + engine)
                exe = os.path.join(dest, "tor-socks5.exe")
                with open(exe, "wb") as f:
                    f.write(fx.MARKER_OLD)
                ctx = self.build_fromdir()
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-FromDir", src])
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(fx.file_bytes(exe), fx.MARKER_OLD)
                self.assertEqual(self.ps_log(ctx), [])

    def test_fromdir_version_param(self):
        # -Version перекрывает версию из имён файлов: отсутствующий архив = Fail
        src, _ = self.make_fromdir([{"name": "tor-socks5.exe"}])
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                dest = self.area.subdir("dest-ver-" + engine)
                ctx = self.build_fromdir()
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-FromDir", src,
                                            "-Version", "1.0.0"])
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(self.ps_log(ctx), [])

    def local_base_url(self, src):
        path = pathlib.Path(src).resolve().as_posix()
        return "file:///" + path.lstrip("/")

    def test_baseurl_requires_version_without_network(self):
        src, _ = self.make_fromdir(
            [{"name": "tor-socks5.exe"}],
            sums=lambda d: fx.checksum_text(d, self.fromdir_zip_name()))
        file_url = self.local_base_url(src)
        local_bases = [("file", file_url), ("directory", src)]
        for engine in self.for_each_engine():
            for label, base in [("https", self.MIRROR)] + local_bases:
                with self.subTest(engine=engine, source=label):
                    ctx = self.build_fromdir()
                    dest = self.area.subdir("missing-version-%s-%s" % (label, engine))
                    p = self.ps_run(ctx, dest, engine=engine,
                                    extra_args=["-BaseUrl", base])
                    self.assertNotEqual(p.returncode, 0)
                    self.assertIn("явный -Version", (p.stdout + p.stderr).decode("utf-8", "replace"))
                    self.assertEqual(self.ps_log(ctx), [])

    def test_local_baseurl_explicit_version_and_fromdir_inference_are_offline(self):
        src, _ = self.make_fromdir(
            [{"name": "tor-socks5.exe"}],
            sums=lambda d: fx.checksum_text(d, self.fromdir_zip_name()))
        file_url = self.local_base_url(src)
        local_bases = [("file", file_url), ("directory", src)]
        for engine in self.for_each_engine():
            for label, base in local_bases:
                with self.subTest(engine=engine, source=label):
                    ctx = self.build_fromdir()
                    dest = self.area.subdir("local-base-%s-%s" % (label, engine))
                    p = self.ps_run(ctx, dest, engine=engine,
                                    extra_args=["-BaseUrl", base, "-Version", "9.8.7"])
                    self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                    self.assertEqual(fx.file_bytes(os.path.join(dest, "tor-socks5.exe")), fx.MARKER)
                    self.assertEqual(self.ps_log(ctx), [])
            with self.subTest(engine=engine, source="fromdir-inferred"):
                ctx = self.build_fromdir()
                dest = self.area.subdir("fromdir-inferred-" + engine)
                p = self.ps_run(ctx, dest, engine=engine, extra_args=["-FromDir", src])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn("релиз v9.8.7", p.stdout.decode("utf-8", "replace"))
                self.assertEqual(self.ps_log(ctx), [])

    # --- -Version / -Quiet / -Help ----------------------------------------

    def test_version_param_targets_tag_api(self):
        # -Version 9.8.7 -> тег v9.8.7 -> tag API (не latest); архив MOCK_TAG совпадает
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                ctx = self.build()
                dest = self.area.subdir("dest-ver-" + engine)
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-Version", "9.8.7"])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(fx.file_bytes(
                    os.path.join(dest, "tor-socks5.exe")), fx.MARKER)
                irm = [r for r in self.ps_log(ctx)
                       if r["fn"] == "Invoke-RestMethod"]
                self.assertEqual(len(irm), 1)
                self.assertEqual(
                    irm[0]["uri"],
                    "https://api.github.com/repos/%s/%s/releases/tags/v9.8.7"
                    % (fx.OWNER, fx.REPO))
            with self.subTest(engine=engine, case="invalid-version"):
                # некорректный тег отвергается ДО любых сетевых вызовов
                ctx2 = self.build()
                p = self.ps_run(ctx2, self.area.subdir("dv2-" + engine),
                                engine=engine,
                                extra_args=["-Version", "1.0/../x"])
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(self.ps_log(ctx2), [])

    # --- зеркальный -BaseUrl (всегда с явным -Version, БЕЗ GitHub API) ------

    MIRROR = "https://mirror.example/base"

    def mirror_build(self, version="1.2.3", status404=None, sums=True,
                     sidecar=False):
        # Зеркало: fail_api=true, downloads на плоские '<base>/<asset>'
        self._build_n += 1
        tag = "v" + version.lstrip("v")
        archive_name = "tor-socks5-%s-x86_64-pc-windows-msvc.zip" % tag
        archive_path = self.area.file("dl/" + archive_name, fx.MARKER)
        fx.make_zip(archive_path, [
            {"name": "tor-socks5.exe"},
            {"name": "LICENSE-MIT", "data": b"MIT\n"},
            {"name": "LICENSE-APACHE", "data": b"APACHE\n"}])
        digest = fx.sha256_hex(fx.file_bytes(archive_path))
        downloads = {self.MIRROR + "/" + archive_name:
                     {"file": archive_path, "redirects": []}}
        if sums:
            sp = self.area.file("dl/%s-sums" % tag,
                                fx.checksum_text(digest, archive_name).encode("ascii"))
            downloads[self.MIRROR + "/SHA256SUMS"] = {"file": sp,
                                                      "redirects": []}
        if sidecar:
            cp = self.area.file("dl/%s-sidecar" % tag,
                                fx.checksum_text(digest, archive_name).encode("ascii"))
            downloads[self.MIRROR + "/" + archive_name + ".sha256"] = {
                "file": cp, "redirects": []}
        scen = {"fail_api": True, "downloads": downloads,
                "status404": status404 or [],
                "registry_store": self.reg_store,
                "log": os.path.join(self.area.path,
                                    "ps-log-%d.jsonl" % self._build_n)}
        scen_path = self.area.file(
            "scenario.json", json.dumps(scen, ensure_ascii=False).encode("utf-8"))
        return {"scen": scen_path, "log": scen["log"],
                "archive_name": archive_name}

    def assert_mirror_installed(self, p, ctx, dest, engine):
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(fx.file_bytes(
            os.path.join(dest, "tor-socks5.exe")), fx.MARKER)
        for lic, body in (("LICENSE-MIT", b"MIT\n"),
                          ("LICENSE-APACHE", b"APACHE\n")):
            self.assertEqual(fx.file_bytes(
                os.path.join(dest, "tor-socks5-licenses", lic)), body)
        self.assertTrue(os.path.exists(os.path.join(
            dest, ".tor-socks5-installer")))
        # Path добавлен по умолчанию — запись зафиксирована в fake-хранилище;
        # хранилище РАЗДЕЛЯЕТСЯ между движками (накапливает сегменты), поэтому
        # сравнивается ЧЛЕНСТВО сегмента, а не вся строка
        raw, kind = self._read_raw_path(self.reg_store)
        self.assertEqual(kind, "ExpandString")
        self.assertIn(dest, (raw or "").split(";"))
        log = self.ps_log(ctx)
        self.assertEqual([r for r in log if r["fn"] == "Invoke-RestMethod"], [])
        return log

    def test_mirror_baseurl_no_api_install(self):
        # -BaseUrl + -Version: SHA256SUMS в зеркале; GitHub API НИКОГДА не вызывается
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                ctx = self.mirror_build()
                dest = self.area.subdir("dest-mir-" + engine)
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-BaseUrl", self.MIRROR,
                                            "-Version", "1.2.3"])
                log = self.assert_mirror_installed(p, ctx, dest, engine)
                uris = sorted(r["uri"] for r in log
                              if r["fn"] == "Invoke-WebRequest")
                self.assertEqual(uris, sorted([
                    self.MIRROR + "/" + ctx["archive_name"],
                    self.MIRROR + "/SHA256SUMS"]))

    def test_mirror_sums_404_falls_back_to_sidecar(self):
        # SHA256SUMS -> 404 -> sidecar '<archive>.sha256'; ровно 3 IWR в порядке
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                ctx = self.mirror_build(sums=False, sidecar=True,
                                        status404=[self.MIRROR + "/SHA256SUMS"])
                dest = self.area.subdir("dest-mir404-" + engine)
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-BaseUrl", self.MIRROR,
                                            "-Version", "1.2.3"])
                self.assert_mirror_installed(p, ctx, dest, engine)
                uris = [r["uri"] for r in self.ps_log(ctx)
                        if r["fn"] == "Invoke-WebRequest"]
                self.assertEqual(uris, [
                    self.MIRROR + "/" + ctx["archive_name"],
                    self.MIRROR + "/SHA256SUMS",
                    self.MIRROR + "/" + ctx["archive_name"] + ".sha256"])

    def test_quiet_help_no_network(self):
        # -Quiet: только ошибки (пустой stdout); -Help: usage, без сети
        for engine in self.for_each_engine():
            with self.subTest(engine=engine, case="quiet"):
                ctx = self.build()
                dest = self.area.subdir("dest-q-" + engine)
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-Quiet"])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(p.stdout.strip(), b"")
                self.assertEqual(fx.file_bytes(
                    os.path.join(dest, "tor-socks5.exe")), fx.MARKER)
            with self.subTest(engine=engine, case="help"):
                ctx = self.build()
                p = self.ps_run(ctx, self.area.subdir("d"), engine=engine,
                                extra_args=["-Help"])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn("Использование", p.stdout.decode("utf-8", "replace"))
                self.assertEqual(self.ps_log(ctx), [])

    # --- -Proxy ------------------------------------------------------------
    def test_proxy_forwarded_to_all_transport_calls(self):
        # -Proxy доходит до КАЖДОГО сетевого вызова (API + оба download'а)
        proxy = "http://127.0.0.1:9050"
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                ctx = self.build()
                dest = self.area.subdir("dest-px-" + engine)
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-Proxy", proxy])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(fx.file_bytes(
                    os.path.join(dest, "tor-socks5.exe")), fx.MARKER)
                entries = self.ps_log(ctx)
                self.assertEqual(len(entries), 3)   # 1 IRM + 2 IWR
                self.assertTrue(all(e["proxy"] == proxy for e in entries),
                                entries)
                # контроль: без -Proxy поле пустое
                ctx2 = self.build()
                p = self.ps_run(ctx2, self.area.subdir("dest-px2-" + engine),
                                engine=engine)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                entries2 = self.ps_log(ctx2)
                self.assertEqual(len(entries2), 3)
                self.assertTrue(all(e["proxy"] == "" for e in entries2),
                                entries2)

    # --- -Uninstall ----------------------------------------------------------

    def test_uninstall_removes_only_tracked_files(self):
        # Установка (с лицензиями) + чужие файлы; -Uninstall удаляет ТОЛЬКО tracked
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                src, _ = self.make_fromdir(
                    [{"name": "tor-socks5.exe"},
                     {"name": "LICENSE-MIT", "data": b"MIT\n"},
                     {"name": "LICENSE-APACHE", "data": b"APACHE\n"}],
                    sums=lambda d: fx.checksum_text(
                        d, self.fromdir_zip_name()))
                dest = self.area.subdir("dest-un-" + engine)
                ctx = self.build_fromdir()
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-FromDir", src])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

                conf = os.path.join(dest, "tor-socks5.conf")
                with open(conf, "wb") as f:
                    f.write(b"key=value\n")
                logf = os.path.join(dest, "tor-socks5.log")
                with open(logf, "wb") as f:
                    f.write(b"log line\n")
                datafile = os.path.join(dest, "data", "state.bin")
                os.makedirs(os.path.dirname(datafile))
                with open(datafile, "wb") as f:
                    f.write(b"state")
                foreign_lic = os.path.join(dest, "tor-socks5-licenses",
                                           "NOTICE.txt")
                with open(foreign_lic, "wb") as f:
                    f.write(b"foreign license")

                ctx2 = self.build_fromdir()
                p = self.ps_run(ctx2, dest, engine=engine,
                                extra_args=["-Uninstall"])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertFalse(os.path.exists(
                    os.path.join(dest, "tor-socks5.exe")))
                self.assertFalse(os.path.exists(os.path.join(
                    dest, ".tor-socks5-installer")))
                self.assertFalse(os.path.exists(os.path.join(
                    dest, "tor-socks5-licenses", "LICENSE-MIT")))
                self.assertFalse(os.path.exists(os.path.join(
                    dest, "tor-socks5-licenses", "LICENSE-APACHE")))
                # чужое — НЕ тронуто; каталог лицензий не удалён (не пуст)
                self.assertEqual(fx.file_bytes(conf), b"key=value\n")
                self.assertEqual(fx.file_bytes(logf), b"log line\n")
                self.assertEqual(fx.file_bytes(datafile), b"state")
                self.assertEqual(fx.file_bytes(foreign_lic), b"foreign license")
                self.assertTrue(os.path.isdir(
                    os.path.join(dest, "tor-socks5-licenses")))
                # больше нечего удалять
                ctx3 = self.build_fromdir()
                p = self.ps_run(ctx3, dest, engine=engine,
                                extra_args=["-Uninstall"])
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(fx.file_bytes(foreign_lic),
                                 b"foreign license")
            with self.subTest(engine=engine, case="untracked-exe"):
                # бинарник без marker-файла не наш — удаление отклонено
                dest = self.area.subdir("dest-untr-" + engine)
                exe = os.path.join(dest, "tor-socks5.exe")
                with open(exe, "wb") as f:
                    f.write(fx.MARKER_OLD)
                conf = os.path.join(dest, "tor-socks5.conf")
                with open(conf, "wb") as f:
                    f.write(b"key=value\n")
                ctx = self.build_fromdir()
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-Uninstall"])
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(fx.file_bytes(exe), fx.MARKER_OLD)
                self.assertEqual(fx.file_bytes(conf), b"key=value\n")

    # --- -AddToPath: удалён (дубль Windows-среза). Реальный HKCU в тестах
    # не используется: registry-обращения install.ps1 подменяются fake-
    # хранилищем в temp-файле (см. powershell_mock.ps1 и test_install_ps_windows.py)



if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]] + sys.argv[1:], verbosity=2)
