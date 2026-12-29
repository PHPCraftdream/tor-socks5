# -*- coding: utf-8 -*-
"""Offline-тесты PATH-среза install.sh: добавление каталога установки одной
помеченной строкой в $HOME/.profile и $HOME/.bashrc (на macOS ещё и в
$HOME/.zshrc), владение строками через маркер установки (параметр может
содержать НЕСКОЛЬКО записей path-profile), точные инструкции для ТЕКУЩЕЙ
оболочки, вызов 'stop' при uninstall (matching registration отклоняется до
остановки; отказ stop прерывает удаление ДО отката PATH и каких-либо изменений).

Всё — на МОКАХ: curl/uname/sysctl — stub'ы (fixtures.make_fakebin), tor-socks5
в архиве — mock-скрипт, который только ЖУРНАЛИТ argv и завершается сам.
Никаких реальных процессов tor-socks5: ничего не запускается и не сигнализируется.

Запуск: python3 -I .github/install/tests/path/test_install_ShPath.py ShInstallPathTests
"""

import os
import shutil
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import fixtures as fx

SH = shutil.which("sh")

# Mock «установленного бинарника»: НЕ tor-socks5. Пишет argv в журнал
# (TORSOCKS5_STOP_LOG) и завершается с заданным кодом — только для того,
# чтобы проверить, что uninstall вызывает `stop` и падает от его
# сбоя ДО отката PATH и удаления.
STOP_MOCK_TMPL = (
    b"#!/bin/sh\n"
    b"printf '%%s\\n' \"$@\" >> \"$TORSOCKS5_STOP_LOG\"\n"
    b"exit %d\n"
)
STOP_MOCK_OK = STOP_MOCK_TMPL % 0
STOP_MOCK_FAIL = STOP_MOCK_TMPL % 3

# Неисполняемый marker (fx.MARKER) на uninstall НЕ годится: install.sh делает
# бинарник +x и вызывает 'stop' — сбой запуска прерывает удаление
# ДО любых изменений (по дизайну). Поэтому build() по умолчанию кладёт в архив
# УСПЕШНЫЙ stop-мок, а не fx.MARKER.

MIT_TEXT = b"MIT LICENSE TEXT (fixture marker)\n"
APACHE_TEXT = b"APACHE LICENSE TEXT (fixture marker)\n"


class ShInstallPathTests(unittest.TestCase):
    """install.sh PATH-срез: POSIX sh, ubuntu-latest и macos-latest."""

    def setUp(self):
        self.area = fx.TempArea(self)
        self.tmp_root = self.area.subdir("tmp")   # TMPDIR дочернего процесса
        self._build_n = 0

    # --- helpers -------------------------------------------------------
    def build(self, binary_data=STOP_MOCK_OK, mit=False, apache=False,
              os_name="Linux"):
        """Мок-окружение: curl-сценарий с одним archive+SHA256SUMS-fallback,
        урезанный PATH, свежий HOME. flat-архив с бинарником-моком."""
        self._build_n += 1
        ns = self.area.subarea("build-%d" % self._build_n)
        target = ("x86_64-apple-darwin" if os_name == "Darwin"
                  else "x86_64-unknown-linux-musl")
        tag = fx.MOCK_TAG
        archive_name = "tor-socks5-%s-%s.tar.gz" % (tag, target)
        dl = ns.subdir("dl")
        archive_path = os.path.join(dl, archive_name)
        members = [fx.tar_member("tor-socks5", binary_data)]
        if mit:
            members.append(fx.tar_member("LICENSE-MIT", MIT_TEXT, mode=0o644))
        if apache:
            members.append(fx.tar_member("LICENSE-APACHE", APACHE_TEXT, mode=0o644))
        fx.make_tar_gz_members(archive_path, members)
        with open(archive_path, "rb") as f:
            archive_bytes = f.read()
        sums = os.path.join(dl, archive_name + ".sha256")
        with open(sums, "wb") as f:
            f.write(fx.checksum_text(fx.sha256_hex(archive_bytes), archive_name).encode("ascii"))
        bin_dir, scen, log = fx.make_fakebin(
            ns, "bin", os_name=os_name,
            hash_tools=("sha256sum",) if shutil.which("sha256sum") else ("shasum",))
        fx.update_curl_scenario(scen, files={archive_name: archive_path,
                                             archive_name + ".sha256": sums})
        home = ns.subdir("home")
        stop_log = ns.file("stop-log", b"")
        env = fx.restricted_env(bin_dir, {"TMPDIR": self.tmp_root, "HOME": home,
                                          "TORSOCKS_CURL_SCENARIO": scen,
                                          "TORSOCKS_CURL_LOG": log,
                                          "TORSOCKS5_STOP_LOG": stop_log})
        return {"env": env, "home": home, "stop_log": stop_log,
                "archive_name": archive_name, "log": log,
                "scen": scen, "dl": dl}

    def install(self, ctx, *args):
        return fx.run_cmd([SH, fx.INSTALL_SH] + list(args), env=ctx["env"],
                          cwd=fx.REPO_ROOT)

    def profile_path(self, ctx):
        return os.path.join(ctx["home"], ".profile")

    def default_dir(self, ctx):
        return os.path.join(ctx["home"], ".local", "bin")

    def default_bin(self, ctx):
        return os.path.join(self.default_dir(ctx), "tor-socks5")

    def managed_profile_names(self, ctx, os_name="Linux"):
        """Профили, которые установщик ведёт для данной платформы."""
        names = [".profile", ".bashrc"]
        if os_name == "Darwin":
            names.append(".zshrc")
        return names

    def path_line(self, install_dir):
        return ('PATH="%s:$PATH"; export PATH  # tor-socks5-installer\n'
                % install_dir).encode()

    def marker_path(self, ctx, install_dir=None):
        return os.path.join(install_dir or self.default_dir(ctx),
                            ".tor-socks5-installer-state")

    def write_profile(self, ctx, data):
        with open(self.profile_path(ctx), "wb") as f:
            f.write(data)

    def profile_bytes(self, ctx):
        return fx.file_bytes(self.profile_path(ctx))

    def assert_managed_line_once(self, ctx, install_dir=None):
        line = self.path_line(install_dir or self.default_dir(ctx))
        data = self.profile_bytes(ctx)
        self.assertEqual(data.count(line), 1, data)

    # --- установка: строки в профилях и маркер ---------------------------
    def test_default_install_appends_profile_line_and_records_ownership(self):
        ctx = self.build()
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        install_dir = self.default_dir(ctx)
        # .profile создан и содержит РОВНО нашу строку
        self.assertEqual(self.profile_bytes(ctx), self.path_line(install_dir))
        # bash/zsh тоже получают постоянный PATH: .bashrc (и .zshrc на macOS)
        for name in self.managed_profile_names(ctx):
            self.assertEqual(fx.file_bytes(os.path.join(ctx["home"], name)),
                             self.path_line(install_dir))
        # владение каждой строкой записано в маркер (по одной записи на профиль)
        marker = fx.file_bytes(self.marker_path(ctx))
        for name in self.managed_profile_names(ctx):
            self.assertIn(("path-profile=%s" %
                           os.path.join(ctx["home"], name)).encode(), marker)
        # точная инструкция для ТЕКУЩЕЙ оболочки
        self.assertIn(('export PATH="%s:$PATH"' % install_dir).encode(), p.stdout)

    def test_existing_profile_preserved_with_line_appended(self):
        ctx = self.build()
        user = b"# my profile\nexport EDITOR=vi\n"
        self.write_profile(ctx, user)
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(self.profile_bytes(ctx),
                         user + self.path_line(self.default_dir(ctx)))

    def test_preexisting_matching_line_ownership_not_claimed(self):
        # строка уже была в профиле ДО установки (пользовательская/чужая):
        # владение НЕ заявляется (в маркере нет path-profile этой записи),
        # содержимое не дублируется
        ctx = self.build()
        line = self.path_line(self.default_dir(ctx))
        self.write_profile(ctx, b"# mine\n" + line)
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(self.profile_bytes(ctx), b"# mine\n" + line)
        marker = fx.file_bytes(self.marker_path(ctx))
        self.assertNotIn(b"path-profile=" + self.profile_path(ctx).encode(), marker)
        # uninstall: наша (не заявленная) строка остаётся на месте
        p = self.install(ctx, "--uninstall")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(self.profile_bytes(ctx), b"# mine\n" + line)

    def test_reinstall_keeps_single_line_and_marker(self):
        ctx = self.build()
        self.assertEqual(self.install(ctx).returncode, 0)
        self.assert_managed_line_once(ctx)
        # переустановка в ТОМ ЖЕ окружении (тот же HOME), а не свежий build
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assert_managed_line_once(ctx)
        marker = fx.file_bytes(self.marker_path(ctx))
        self.assertEqual(marker.count(b"path-profile="),
                         len(self.managed_profile_names(ctx)))
        # владение сохранено при переустановке: uninstall убирает строки
        p = self.install(ctx, "--uninstall")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertFalse(os.path.exists(self.profile_path(ctx)))

    def test_macos_zsh_persistent_path(self):
        # macOS (zsh — оболочка по умолчанию): строка также в $HOME/.zshrc
        ctx = self.build(os_name="Darwin")
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        line = self.path_line(self.default_dir(ctx))
        for name in (".profile", ".bashrc", ".zshrc"):
            self.assertEqual(fx.file_bytes(os.path.join(ctx["home"], name)), line)
        marker = fx.file_bytes(self.marker_path(ctx))
        self.assertEqual(marker.count(b"path-profile="), 3)
        # uninstall убирает строку из ВСЕХ профилей
        p = self.install(ctx, "--uninstall")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        for name in (".profile", ".bashrc", ".zshrc"):
            self.assertFalse(os.path.exists(os.path.join(ctx["home"], name)))

    def test_no_path_flag_opts_out(self):
        ctx = self.build()
        p = self.install(ctx, "--no-path")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        for name in (".profile", ".bashrc", ".zshrc"):
            self.assertFalse(os.path.exists(os.path.join(ctx["home"], name)))
        self.assertNotIn(b"path-profile=", fx.file_bytes(self.marker_path(ctx)))
        # opt-out всё равно печатает инструкцию для текущей оболочки
        self.assertIn(('export PATH="%s:$PATH"' % self.default_dir(ctx)).encode(),
                      p.stdout)

    def test_no_path_env_equivalent(self):
        ctx = self.build()
        ctx["env"]["TOR_SOCKS5_NO_PATH"] = "1"
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        for name in (".profile", ".bashrc", ".zshrc"):
            self.assertFalse(os.path.exists(os.path.join(ctx["home"], name)))
        # флаг сильнее env (оба opt-out) — проверки достаточно

    def test_dir_already_in_current_path_instructions_not_repeated(self):
        ctx = self.build()
        ctx["env"]["PATH"] = ctx["env"]["PATH"] + os.pathsep + self.default_dir(ctx)
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        # для будущих оболочек строка всё равно добавлена и записана в маркер
        self.assertEqual(self.profile_bytes(ctx), self.path_line(self.default_dir(ctx)))
        self.assertIn(b"path-profile=", fx.file_bytes(self.marker_path(ctx)))
        out = p.stdout.decode("utf-8")
        self.assertIn("уже есть в PATH текущей оболочки", out)
        # повторная инструкция export не печатается
        self.assertNotIn("export PATH=", out)

    def test_unsafe_dir_skips_profile_edit_but_installs(self):
        ctx = self.build()
        dest = os.path.join(self.area.path, "weird$dir\"x")
        p = self.install(ctx, "--install-dir", dest)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        for name in (".profile", ".bashrc", ".zshrc"):
            self.assertFalse(os.path.exists(os.path.join(ctx["home"], name)))
        self.assertNotIn(b"path-profile=", fx.file_bytes(self.marker_path(ctx, dest)))
        # ручная инструкция всё равно печатается — БЕЗОПАСНО процитированная
        # (одиночные кавычки: $ и " внутри литеральны, оболочка не развернёт)
        self.assertIn(("export PATH='%s':$PATH" % dest).encode(), p.stdout)

    def test_launch_instruction_quotes_spaces_and_apostrophe(self):
        # каталог с пробелом И апострофом: команда запуска печатается ЦЕЛИКОМ
        # в POSIX-цитировании (одиночные кавычки; ' -> '\''), без условия
        ctx = self.build()
        dest = os.path.join(self.area.path, "big dir'x")
        p = self.install(ctx, "--install-dir", dest)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        quoted = "'" + dest.replace("'", "'\\''") + "/tor-socks5'"
        self.assertIn(("Запуск: " + quoted).encode(), p.stdout)

    def test_no_path_reinstall_preserves_owned_profiles(self):
        # переустановка с opt-out НЕ сбрасывает владение строками PATH:
        # маркер сохраняет записи path-profile прежней установки, и uninstall
        # по-прежнему убирает строки
        ctx = self.build()
        self.assertEqual(self.install(ctx).returncode, 0)
        p = self.install(ctx, "--no-path")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        marker = fx.file_bytes(self.marker_path(ctx))
        self.assertEqual(marker.count(b"path-profile="),
                         len(self.managed_profile_names(ctx)))
        for name in self.managed_profile_names(ctx):
            self.assertEqual(fx.file_bytes(os.path.join(ctx["home"], name)),
                             self.path_line(self.default_dir(ctx)))
        p = self.install(ctx, "--uninstall")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        for name in self.managed_profile_names(ctx):
            self.assertFalse(os.path.exists(os.path.join(ctx["home"], name)))

    def test_failed_reinstall_never_deletes_previously_owned_profile(self):
        # .profile содержал ТОЛЬКО нашу строку и принадлежит предыдущей
        # установке (owned_prior): неудавшаяся переустановка в ТОМ ЖЕ HOME
        # НЕ удаляет его и не меняет
        ctx = self.build(mit=True)
        dest = self.default_dir(ctx)
        self.assertEqual(self.install(ctx).returncode, 0)
        with open(os.path.join(dest, "tor-socks5-licenses", "LICENSE-APACHE"),
                  "wb") as f:
            f.write(b"foreign-not-tracked\n")
        # тот же HOME/env, но в сценарии curl — архив ВТОРОЙ сборки (с APACHE):
        # commit_licenses откажет на чужой не-отслеживаемой лицензии
        ctx2 = self.build(mit=True, apache=True)
        an = ctx2["archive_name"]
        fx.update_curl_scenario(ctx["scen"], files={
            an: os.path.join(ctx2["dl"], an),
            an + ".sha256": os.path.join(ctx2["dl"], an + ".sha256")})
        p = self.install(ctx)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(fx.file_bytes(os.path.join(
            dest, "tor-socks5-licenses", "LICENSE-APACHE")),
            b"foreign-not-tracked\n")
        # owned_prior: строка осталась на месте, маркер прежней установки цел
        self.assertEqual(self.profile_bytes(ctx), self.path_line(dest))
        self.assertTrue(os.path.exists(self.marker_path(ctx, dest)))

    def test_marker_staging_failure_rolls_back_profile_edits(self):
        # сбой chmod на staging маркера (ПОСЛЕ правок PATH, внутри транзакции):
        # откат через cleanup/exit восстанавливает изменённые профили и
        # удаляет созданные нами, ничего не оставляя
        ctx = self.build(mit=True)
        user = b"# keep me\n"
        self.write_profile(ctx, user)
        # подменяем chmod: отказ ТОЛЬКО на chmod 644 маркера (.tor-socks5.*)
        stub = (
            "\nimport os, sys\n"
            "m = int(sys.argv[1], 8)\n"
            "p = sys.argv[2]\n"
            "if m == 0o644 and os.path.basename(p).startswith('.tor-socks5.'):\n"
            "    sys.exit(97)\n"
            "os.chmod(p, m)\n"
        )
        # PATH дочернего процесса — единственный каталог fakebin в env
        fx.write_executable(ctx["env"]["PATH"], "chmod", stub)
        dest = self.area.subdir("dest-chmod")
        p = self.install(ctx, "--install-dir", dest)
        self.assertNotEqual(p.returncode, 0)
        # изменённый профиль побайтово восстановлен; созданные удалены
        self.assertEqual(self.profile_bytes(ctx), user)
        for name in (".bashrc", ".zshrc"):
            self.assertFalse(os.path.exists(os.path.join(ctx["home"], name)))
        self.assertFalse(os.path.exists(os.path.join(dest, ".tor-socks5-installer-state")))
        self.assertFalse(os.path.exists(os.path.join(dest, "tor-socks5")))

    # --- rollback: неудавшаяся установка восстанавливает профиль ---------
    def test_profile_without_trailing_newline_gets_separator(self):
        # существующий профиль БЕЗ финального LF: установщик дописывает
        # перевод строки, наша строка НЕ приклеивается к строке пользователя
        ctx = self.build()
        self.write_profile(ctx, b"# my profile\nexport EDITOR=vi")
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(self.profile_bytes(ctx),
                         b"# my profile\nexport EDITOR=vi\n" +
                         self.path_line(self.default_dir(ctx)))

    def test_failed_install_rolls_back_profile_line(self):
        ctx = self.build(mit=True)
        dest = self.area.subdir("dest-mit")
        p = self.install(ctx, "--install-dir", dest, "--no-path")
        self.assertEqual(p.returncode, 0, p.stderr)
        # вторая установка: в каталоге лицензий чужой файл лицензии,
        # не отслеживаемый маркером → отказ commit_licenses → откат (в т.ч. профиля)
        foreign_apache = os.path.join(dest, "tor-socks5-licenses", "LICENSE-APACHE")
        with open(foreign_apache, "wb") as f:
            f.write(b"foreign-not-tracked\n")
        ctx2 = self.build(mit=True, apache=True)
        user = b"# keep me\n"
        self.write_profile(ctx2, user)
        p = self.install(ctx2, "--install-dir", dest)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(fx.file_bytes(foreign_apache), b"foreign-not-tracked\n")
        # профиль побайтово восстановлен, без нашей строки; созданные нами
        # .bashrc (и .zshrc на macOS) удалены целиком
        self.assertEqual(self.profile_bytes(ctx2), user)
        self.assertNotIn(b"tor-socks5-installer", self.profile_bytes(ctx2))
        for name in (".bashrc", ".zshrc"):
            self.assertFalse(os.path.exists(os.path.join(ctx2["home"], name)))
        # прежняя установка не тронута
        self.assertEqual(fx.file_bytes(os.path.join(dest, "tor-socks5")),
                         STOP_MOCK_OK)
        self.assertEqual(fx.file_bytes(os.path.join(dest, "tor-socks5-licenses",
                                                    "LICENSE-MIT")), MIT_TEXT)

    # --- uninstall: reversal, stop, сохранение данных --------------------
    def install_full(self, binary_data=STOP_MOCK_OK):
        """Установка с лицензиями + строка PATH + пользовательские файлы."""
        ctx = self.build(binary_data=binary_data, mit=True, apache=True)
        user = b"# my profile\nexport EDITOR=vi\n"
        self.write_profile(ctx, user)
        dest = self.default_dir(ctx)
        p = self.install(ctx)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        conf = os.path.join(dest, "tor-socks5.conf")
        with open(conf, "wb") as f:
            f.write(b"key=value\n")
        foreign_lic = os.path.join(dest, "tor-socks5-licenses", "user-note.txt")
        with open(foreign_lic, "wb") as f:
            f.write(b"keep\n")
        # снимок профиля ПОСЛЕ установки (user + наша строка):
        # при abort-сценариях сравнивать надо с ним, а не с raw user
        snapshot = self.profile_bytes(ctx)
        return ctx, dest, user, snapshot

    def test_uninstall_reverses_owned_path_line_and_preserves_data(self):
        ctx, dest, user, snapshot = self.install_full()
        p = self.install(ctx, "--uninstall")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        # профиль побайтово равен исходному пользовательскому содержимому
        self.assertEqual(self.profile_bytes(ctx), user)
        self.assertIn("Строка PATH убрана", p.stdout.decode("utf-8"))
        # бинарник, ОБЕ отслеженные лицензии и маркер удалены
        self.assertFalse(os.path.exists(self.default_bin(ctx)))
        self.assertFalse(os.path.exists(self.marker_path(ctx, dest)))
        self.assertFalse(os.path.exists(os.path.join(dest, "tor-socks5-licenses",
                                                     "LICENSE-MIT")))
        self.assertFalse(os.path.exists(os.path.join(dest, "tor-socks5-licenses",
                                                     "LICENSE-APACHE")))
        # строки PATH убраны из всех управляемых профилей, КРОМЕ .profile:
        # тот восстановлен до пользовательского содержимого и существует
        for name in self.managed_profile_names(ctx):
            if name == ".profile":
                continue
            self.assertFalse(os.path.exists(os.path.join(ctx["home"], name)))
        # пользовательские данные нетронуты
        self.assertEqual(fx.file_bytes(os.path.join(dest, "tor-socks5.conf")),
                         b"key=value\n")
        self.assertEqual(fx.file_bytes(os.path.join(dest, "tor-socks5-licenses",
                                                    "user-note.txt")), b"keep\n")

    def test_uninstall_invokes_service_stop_via_installed_binary(self):
        ctx, dest, user, snapshot = self.install_full(binary_data=STOP_MOCK_OK)
        self.assertEqual(self.install(ctx, "--uninstall").returncode, 0)
        # мок журналирует argv: ровно `stop`
        self.assertEqual(fx.file_bytes(ctx["stop_log"]), b"stop\n")
        self.assertFalse(os.path.exists(self.default_bin(ctx)))

    def test_uninstall_stop_failure_aborts_before_deletion(self):
        ctx, dest, user, snapshot = self.install_full(binary_data=STOP_MOCK_FAIL)
        p = self.install(ctx, "--uninstall")
        self.assertNotEqual(p.returncode, 0)
        # мок журналирует argv: ровно `stop` (как при успехе)
        self.assertEqual(fx.file_bytes(ctx["stop_log"]), b"stop\n")
        # abort ДО удаления: бинарник, маркер, лицензии и профиль не тронуты
        self.assertTrue(os.path.exists(self.default_bin(ctx)))
        self.assertTrue(os.path.exists(self.marker_path(ctx, dest)))
        self.assertTrue(os.path.exists(os.path.join(dest, "tor-socks5-licenses",
                                                    "LICENSE-MIT")))
        self.assertTrue(os.path.exists(os.path.join(dest, "tor-socks5-licenses",
                                                    "LICENSE-APACHE")))
        msg = p.stderr.decode("utf-8")
        self.assertIn("остановите службу вручную", msg)
        self.assertIn("обновите tor-socks5", msg)
        # abort ДО отката PATH: профиль равен снимку ПОСЛЕ установки
        # (user + наша строка)
        self.assertEqual(self.profile_bytes(ctx), snapshot)
        # Upgrade in the same install directory replaces the legacy binary;
        # retry then succeeds without changing the preserved user files.
        upgraded = self.build(binary_data=STOP_MOCK_OK)
        upgraded["env"]["HOME"] = ctx["home"]
        upgraded["env"]["TORSOCKS5_STOP_LOG"] = ctx["stop_log"]
        p = self.install(upgraded, "--from-dir", upgraded["dl"],
                         "--install-dir", dest, "--no-path")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(fx.file_bytes(os.path.join(dest, "tor-socks5")), STOP_MOCK_OK)
        p = self.install(upgraded, "--uninstall", "--install-dir", dest)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertFalse(os.path.exists(os.path.join(dest, "tor-socks5")))
        self.assertFalse(os.path.exists(self.marker_path(ctx, dest)))
        for license_name in ("LICENSE-MIT", "LICENSE-APACHE"):
            self.assertFalse(os.path.exists(os.path.join(
                dest, "tor-socks5-licenses", license_name)))
        self.assertEqual(fx.file_bytes(os.path.join(dest, "tor-socks5.conf")), b"key=value\n")
        self.assertEqual(fx.file_bytes(os.path.join(dest, "tor-socks5-licenses",
                                                     "user-note.txt")), b"keep\n")
        self.assertEqual(self.profile_bytes(ctx), user)

    def test_uninstall_missing_profile_succeeds(self):
        ctx, dest, user, snapshot = self.install_full()
        os.remove(self.profile_path(ctx))
        p = self.install(ctx, "--uninstall")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertFalse(os.path.exists(self.profile_path(ctx)))
        self.assertFalse(os.path.exists(self.default_bin(ctx)))

    def test_uninstall_user_edited_profile_line_still_uninstalls(self):
        # нашу строку пользователь удалил/заменил: uninstall НЕ падает,
        # чужое содержимое не трогается
        ctx, dest, user, snapshot = self.install_full()
        replaced = b"# user removed our line\nexport EDITOR=nano\n"
        self.write_profile(ctx, replaced)
        p = self.install(ctx, "--uninstall")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(self.profile_bytes(ctx), replaced)
        self.assertFalse(os.path.exists(self.default_bin(ctx)))

    def test_uninstall_foreign_install_touches_nothing(self):
        ctx = self.build()
        dest = self.area.subdir("foreign")
        old = os.path.join(dest, "tor-socks5")
        with open(old, "wb") as f:
            f.write(fx.MARKER_OLD)
        user = b"# foreign profile\n"
        self.write_profile(ctx, user)
        p = self.install(ctx, "--uninstall", "--install-dir", dest)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(fx.file_bytes(old), fx.MARKER_OLD)
        self.assertEqual(self.profile_bytes(ctx), user)

    def test_help_mentions_no_path(self):
        ctx = self.build()
        p = self.install(ctx, "--help")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(b"--no-path", p.stdout)
        self.assertEqual(fx.curl_log(ctx["log"]), [])


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]] + sys.argv[1:], verbosity=2)
