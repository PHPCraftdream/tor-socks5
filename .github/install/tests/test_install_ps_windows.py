# -*- coding: utf-8 -*-
"""Windows-специфичный срез offline-тестов install.ps1 (выделен из
test_install_ps.py, чтобы каждый файл оставался <= 1000 строк): Path ПО
УМОЛЧАНИЮ (-NoAddToPath opt-out) с ownership-aware отменой при -Uninstall,
ТОЧНЫЕ команды обновления Path ТЕКУЩЕГО терминала и остановка сервиса командой
"stop" УСТАНОВЛЕННОГО бинарника (без изменения автозапуска). Общий harness
лежит ЗДЕСЬ и импортируется основным файлом. Запуск (python -I):
  python -I .github/install/tests/test_install_ps_windows.py PowerShellWindowsSliceTests

Реальный HKCU НЕ затрагивается НИКОГДА (даже в CI): powershell_mock.ps1
заменяет точные registry-обращения в загруженном исходнике install.ps1 на
fake-хранилища Path и Run в temp-файлах теста.
"""

import json
import os
import shutil
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fixtures as fx

PS_ENGINES = [e for e in ("powershell", "pwsh") if shutil.which(e)]
PS_WRAPPER = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "powershell", "powershell_mock.ps1")


class _PowerShellHarness(unittest.TestCase):
    """Общий harness запускает настоящий install.ps1 через powershell_mock.ps1.
    HKCU Environment\\Path и Run calls заменяются fake-хранилищами в temp-файлах;
    реестр и реальные процессы не трогаются."""
    def setUp(self):
        fx.require_ci_gate()
        self.area = fx.TempArea(self)
        self._build_n = 0   # уникальный лог-путь на каждый build (JSONL)
        # fake-хранилище HKCU\Environment\Path этого теста (temp-файл);
        # все сборки сценария в рамках теста разделяют его (install -> uninstall)
        self.reg_store = os.path.join(self.area.path, "hkcu-environment.json")
        self.run_store = os.path.join(self.area.path, "hkcu-run.json")
        self._write_run_values({})

    # --- helpers -------------------------------------------------------

    def asset_urls(self):
        base = "https://github.com/%s/%s/releases/download/%s" % (
            fx.OWNER, fx.REPO, fx.MOCK_TAG)
        a = "%s/%s" % (base, self.ARCHIVE_NAME)
        return a, a + ".sha256"

    def build(self, release=None, downloads=None, checksum=None,
              joinpath_mode=None, joinpath_path=None, fail_api=False):
        self._build_n += 1
        archive_path = self.area.file("dl/" + self.ARCHIVE_NAME,
                                      fx.MARKER)
        fx.make_zip(archive_path, [{"name": "tor-socks5.exe"}])
        # хеш от РЕАЛЬНЫХ байт файла (zip сжат); default — только когда checksum is None
        archive_bytes = fx.file_bytes(archive_path)
        if checksum is None:
            checksum = fx.checksum_text(fx.sha256_hex(archive_bytes),
                                        self.ARCHIVE_NAME).encode("ascii")
        sum_path = self.area.file("dl/%s.sha256" % self.ARCHIVE_NAME,
                                  checksum if isinstance(checksum, bytes)
                                  else checksum.encode("utf-8"))
        a_url, s_url = self.asset_urls()
        if release is None:
            release = {"tag_name": fx.MOCK_TAG, "draft": False,
                       "prerelease": False,
                       "assets": [
                           {"name": self.ARCHIVE_NAME, "browser_download_url": a_url},
                           {"name": self.ARCHIVE_NAME + ".sha256",
                            "browser_download_url": s_url}]}
        if downloads is None:
            downloads = {a_url: {"file": archive_path, "redirects": []},
                         s_url: {"file": sum_path, "redirects": []}}
        scen = {"release": release, "downloads": downloads, "fail_api": fail_api,
                "joinpath_mode": joinpath_mode or "none",
                "joinpath_path": joinpath_path,
                "registry_store": self.reg_store,
                "run_store": self.run_store,
                "log": os.path.join(self.area.path,
                                    "ps-log-%d.jsonl" % self._build_n)}
        scen_path = self.area.file("scenario.json",
                                   json.dumps(scen, ensure_ascii=False).encode("utf-8"))
        return {"scen": scen_path, "log": scen["log"], "a_url": a_url,
                "s_url": s_url, "archive_path": archive_path}

    def ps_run(self, ctx, install_dir, env_extra=None, engine="powershell",
               extra_args=None):
        # Каждая оболочка строит собственный PSModulePath, не наследует модули pwsh.
        # TOR_SOCKS5_* вырезаются: это дефолты параметров install.ps1 и при утечке
        # из окружения раннера ломают герметичность (например, -FromDir + унаследованный
        # TOR_SOCKS5_BASE_URL = "взаимоисключающие") и подменяют сценарий теста.
        env = {key: value for key, value in os.environ.items()
               if key.upper() != "PSMODULEPATH"
               and not key.upper().startswith("TOR_SOCKS5_")}
        env.pop("PROCESSOR_ARCHITEW6432", None)
        env["LOCALAPPDATA"] = self.area.subdir("appdata")
        if env_extra:
            env.update(env_extra)
        exe = shutil.which(engine)
        return fx.run_cmd([exe, "-NoProfile", "-NonInteractive",
                           "-ExecutionPolicy", "Bypass", "-File", PS_WRAPPER,
                           "-ScenarioPath", ctx["scen"],
                           "-ScriptPath", fx.INSTALL_PS1,
                           "-InstallDir", install_dir] + (extra_args or []),
                          env=env)

    def ps_log(self, ctx):
        return read_log(ctx["log"])

    def for_each_engine(self):
        # обе версии ОБЯЗАТЕЛЬНЫ: отсутствие любой — ошибка (не skip)
        missing = [e for e in ("powershell", "pwsh") if shutil.which(e) is None]
        self.assertFalse(
            missing, "на windows-latest отсутствуют PS-движки: %s" % missing)
        return list(PS_ENGINES)


    @staticmethod
    def _read_raw_path(store):
        # fake-хранилище HKCU\Environment\Path: (raw, kind) — kind как строка
        # имени RegistryValueKind ('ExpandString') или None, если значения нет
        if not os.path.exists(store):
            return None, None
        with open(store, "r", encoding="utf-8") as f:
            st = json.load(f)
        if not st["exists"]:
            return None, None
        return st["raw"], st["kind"]

    @staticmethod
    def _write_raw_path(store, value, kind):
        # value None = удалить значение Path из fake-хранилища
        if value is None:
            data = {"exists": False, "kind": "", "raw": ""}
        else:
            data = {"exists": True, "kind": kind, "raw": value}
        with open(store, "w", encoding="utf-8") as f:
            json.dump(data, f)


    @staticmethod
    def extended_path(path):
        path = os.path.abspath(path)
        if path.startswith("\\\\"):
            return "\\\\?\\UNC\\" + path[2:]
        return "\\\\?\\" + path

    def _write_run_values(self, values):
        with open(self.run_store, "w", encoding="utf-8") as f:
            json.dump(values, f)

    def _read_run_values(self):
        with open(self.run_store, "r", encoding="utf-8") as f:
            return json.load(f)

    def unrelated_run_registration(self):
        exe = self.area.file("unrelated-proxy.exe", b"")
        config = self.area.file("unrelated-node.ktav", b"")
        return '"%s" "--config" "%s"' % (exe, config)

    def build_fromdir(self):
        # Сценарий БЕЗ release/downloads, fail_api=true: FromDir сеть не трогает
        self._build_n += 1
        scen = {"fail_api": True,
                "registry_store": self.reg_store,
                "run_store": self.run_store,
                "log": os.path.join(self.area.path,
                                    "ps-log-%d.jsonl" % self._build_n)}
        scen_path = self.area.file("scenario.json",
                                   json.dumps(scen).encode("utf-8"))
        return {"scen": scen_path, "log": scen["log"]}

    def fromdir_zip_name(self):
        return "tor-socks5-%s-x86_64-pc-windows-msvc.zip" % fx.MOCK_TAG

    def make_fromdir(self, zip_entries, sums=None, sidecar=None):
        """Каталог -FromDir: архив + SHA256SUMS + legacy sidecar (bytes/str/callable(digest)->str/None). Callable вызывается ПОСЛЕ подсчёта digest."""
        src = self.area.subdir("fromdir")
        archive = os.path.join(src, self.fromdir_zip_name())
        fx.make_zip(archive, zip_entries)
        digest = fx.sha256_hex(fx.file_bytes(archive))
        if callable(sums):
            sums = sums(digest)
        if callable(sidecar):
            sidecar = sidecar(digest)
        if sums is not None:
            self.area.file("fromdir/SHA256SUMS",
                           sums if isinstance(sums, bytes)
                           else sums.encode("utf-8"))
        if sidecar is not None:
            self.area.file("fromdir/%s.sha256" % self.fromdir_zip_name(),
                           sidecar if isinstance(sidecar, bytes)
                           else sidecar.encode("utf-8"))
        return src, digest


def read_log(path):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8-sig") as f:
        return [json.loads(line) for line in f if line.strip()]


class PowerShellWindowsSliceTests(_PowerShellHarness):
    """Срез Windows-установщика: Path ПО УМОЛЧАНИЮ (-NoAddToPath opt-out) с
    ownership-aware отменой при -Uninstall, ТОЧНЫЕ команды для ТЕКУЩЕГО
    терминала и остановка сервиса: только "stop" УСТАНОВЛЕННОГО бинарника,
    без побочного отключения автозапуска. LEGACY-бинарник — ненулевой код выхода
    2 (нет подкоманды "stop"): удаление продолжается. ГЕНУИННЫЙ сбой ЗАПУСКА
    Start-Process) и ГЕНУИННЫЙ сбой остановки (ненулевой код, таймаут)
    прерывают удаление, бинарник сохраняется. Остановка и реестр ПОЛНОСТЬЮ
    замоканы (powershell_mock.ps1):
    реальный tor-socks5 процесс не запускается и не сигналится; реальный
    HKCU не читается и не пишется."""

    SEEDED = "%SystemRoot%\\system32"
    SEEDED_KIND = "ExpandString"   # имя RegistryValueKind (REG_EXPAND_SZ)

    def snapshot_registry(self):
        # Сеем детерминированное значение в fake-хранилище HKCU (temp-файл)
        self._write_raw_path(self.reg_store, self.SEEDED, self.SEEDED_KIND)

    # --- marker helpers -----------------------------------------------------

    def marker_path(self, dest):
        return os.path.join(dest, ".tor-socks5-installer")

    def strip_marker_path_lines(self, dest):
        # Убрать записи path-added=/path-kind= из marker-файла (владение
        # записью Path "забыто") — маркер остаётся валидным для uninstall.
        path = self.marker_path(dest)
        with open(path, "r", encoding="utf-8-sig") as f:
            lines = [ln for ln in f.read().splitlines()
                     if not ln.startswith("path-added=")
                     and not ln.startswith("path-kind=")]
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write("\r\n".join(lines) + "\r\n")

    def install_no_add_to_path(self, engine, dest):
        # Установка БЕЗ записи Path (registry не затрагивается)
        src, _ = self.make_fromdir([{"name": "tor-socks5.exe"}],
                                   sums=lambda d: fx.checksum_text(
                                       d, self.fromdir_zip_name()))
        ctx = self.build_fromdir()
        p = self.ps_run(ctx, dest, engine=engine,
                        extra_args=["-FromDir", src, "-NoAddToPath"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(fx.file_bytes(
            os.path.join(dest, "tor-socks5.exe")), fx.MARKER)
        return ctx

    def test_install_under_inherited_pwsh_module_path(self):
        # Windows PowerShell, запущенный из pwsh 7 через промежуточный процесс,
        # наследует его PSModulePath (так запускает установщик релизная проверка).
        self.for_each_engine()
        clean = {key: value for key, value in os.environ.items()
                 if key.upper() != "PSMODULEPATH"}
        probe = fx.run_cmd([shutil.which("pwsh"), "-NoProfile", "-NonInteractive",
                            "-Command", "$env:PSModulePath"], env=clean)
        self.assertEqual(probe.returncode, 0, probe.stdout + probe.stderr)
        inherited = probe.stdout.decode("utf-8", "replace").strip()
        self.assertTrue(any(
            "windowspowershell" not in entry.lower() and os.path.isdir(
                os.path.join(entry, "Microsoft.PowerShell.Utility"))
            for entry in inherited.split(";")), inherited)
        src, _ = self.make_fromdir([{"name": "tor-socks5.exe"}],
                                   sums=lambda d: fx.checksum_text(
                                       d, self.fromdir_zip_name()))
        dest = self.area.subdir("dest-inherited-modules")
        p = self.ps_run(self.build_fromdir(), dest, engine="powershell",
                        env_extra={"PSModulePath": inherited},
                        extra_args=["-FromDir", src, "-NoAddToPath"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(fx.file_bytes(
            os.path.join(dest, "tor-socks5.exe")), fx.MARKER)

    def uninstall(self, engine, dest, stop_behavior=None, quiet=False,
                  destructive_default_config=None, env_extra=None):
        ctx = self.build_fromdir()
        if stop_behavior is not None or destructive_default_config is not None:
            with open(ctx["scen"], "r", encoding="utf-8") as f:
                scen = json.load(f)
            if stop_behavior is not None:
                scen["stop_behavior"] = stop_behavior
            if destructive_default_config is not None:
                scen["destructive_default_config"] = destructive_default_config
            with open(ctx["scen"], "w", encoding="utf-8") as f:
                json.dump(scen, f, ensure_ascii=False)
        args = ["-Uninstall"]
        if quiet:
            args.append("-Quiet")
        p = self.ps_run(ctx, dest, engine=engine, env_extra=env_extra,
                        extra_args=args)
        return p, ctx

    # --- Path по умолчанию + ТОЧНЫЕ инструкции текущего терминала ----------

    def test_path_added_by_default_with_exact_terminal_instructions(self):
        self.snapshot_registry()
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                src, _ = self.make_fromdir([{"name": "tor-socks5.exe"}],
                                           sums=lambda d: fx.checksum_text(
                                               d, self.fromdir_zip_name()))
                dest = self.area.subdir("dest-def-" + engine)
                ctx = self.build_fromdir()
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-FromDir", src])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                value, kind = self._read_raw_path(self.reg_store)
                self.assertEqual(kind, self.SEEDED_KIND)
                self.assertEqual(value, self.SEEDED + ";" + dest)
                # владение записью Path зафиксировано в marker-файле
                with open(self.marker_path(dest), "rb") as f:
                    marker = f.read()
                self.assertIn(("path-added=" + dest).encode(), marker)
                self.assertIn(b"path-kind=ExpandString", marker)
                # ТОЧНЫЕ команды для ТЕКУЩЕГО терминала (обе оболочки);
                # путь в PowerShell-команде — ОДНОКРОЧНЫЙ литерал; $env:Path
                # ДОПОЛНЯЕТСЯ существующим значением, не заменяется
                out = p.stdout.decode("utf-8", "replace")
                lit = "'" + dest + "'"
                self.assertIn(
                    '$env:Path = $env:Path + ";" + ' + lit, out)
                self.assertIn('set "PATH=%PATH%;' + dest + '"', out)
                # uninstall убирает ТОЛЬКО нашу запись, kind сохранён
                ctx2 = self.build_fromdir()
                p = self.ps_run(ctx2, dest, engine=engine,
                                extra_args=["-Uninstall"])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                value, kind = self._read_raw_path(self.reg_store)
                self.assertEqual(kind, self.SEEDED_KIND)
                self.assertEqual(value, self.SEEDED)
                # ТОЧНАЯ команда очистки Path ТЕКУЩЕГО терминала после удаления
                out = p.stdout.decode("utf-8", "replace")
                lit = "'" + dest + "'"
                self.assertIn(
                    '$env:Path = ($env:Path -split ";" | Where-Object '
                    '{ $_ -ne ' + lit + ' }) -join ";"', out)

    def test_path_opt_out_no_write_and_no_reversal(self):
        self.snapshot_registry()
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                dest = self.area.subdir("dest-opt-" + engine)
                self.install_no_add_to_path(engine, dest)
                value, kind = self._read_raw_path(self.reg_store)
                self.assertEqual((value, kind),
                                 (self.SEEDED, self.SEEDED_KIND))
                with open(self.marker_path(dest), "rb") as f:
                    marker = f.read()
                self.assertNotIn(b"path-added=", marker)
                # uninstall НЕ трогает Path вообще (нет записи во владении)
                ctx = self.build_fromdir()
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-Uninstall"])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(self._read_raw_path(self.reg_store),
                                 (self.SEEDED, self.SEEDED_KIND))

    def test_uninstall_reversal_is_ownership_aware(self):
        # Записи path-added= в marker-файле НЕТ — uninstall не удаляет
        # сегмент Path, даже если он совпадает с каталогом установки.
        self.snapshot_registry()
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                dest = self.area.subdir("dest-own-" + engine)
                self.install_no_add_to_path(engine, dest)
                # чужая запись Path, текстуально равная каталогу установки
                self._write_raw_path(self.reg_store, self.SEEDED + ";" + dest,
                                     self.SEEDED_KIND)
                self.strip_marker_path_lines(dest)
                ctx = self.build_fromdir()
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-Uninstall"])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(
                    self._read_raw_path(self.reg_store),
                    (self.SEEDED + ";" + dest, self.SEEDED_KIND))
                out = p.stdout.decode("utf-8", "replace")
                self.assertNotIn("Where-Object", out)

    def test_uninstall_custom_config_registration_refuses_removal(self):
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                dest = self.area.subdir("dest-custom-one-" + engine)
                self.install_no_add_to_path(engine, dest)
                exe = os.path.join(dest, "tor-socks5.exe")
                config = self.extended_path(self.area.file("custom-node.ktav", b""))
                stored_exe = self.extended_path(exe)
                values = {"tor-socks5-lc-custom": '"%s" "--config" "%s"' % (stored_exe, config)}
                self._write_run_values(values)
                p, ctx = self.uninstall(engine, dest, stop_behavior="exit0", quiet=True)
                self.assertNotEqual(p.returncode, 0)
                out = p.stdout.decode("utf-8", "replace")
                self.assertEqual(p.stderr, b"")
                self.assertIn("FAILED:", out)
                self.assertIn("Remaining per-user HKCU Run registrations reference this executable", out)
                self.assertIn("uninstall refused before stop", out)
                self.assertIn("Disable this registration: & '" + exe + "' --config '" + config + "' disable --now", out)
                self.assertTrue(os.path.exists(exe))
                self.assertEqual(self._read_run_values(), values)
                self.assertEqual(len(self.stop_log(ctx)), 0)

    def test_uninstall_custom_only_keeps_unrelated_run_registration(self):
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                dest = self.area.subdir("dest-custom-only-" + engine)
                self.install_no_add_to_path(engine, dest)
                unrelated = self.unrelated_run_registration()
                self._write_run_values({"unrelated-entry": unrelated})
                p, ctx = self.uninstall(engine, dest, stop_behavior="exit0")
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertFalse(os.path.exists(os.path.join(dest, "tor-socks5.exe")))
                self.assertEqual(self._read_run_values(), {"unrelated-entry": unrelated})

    def test_uninstall_refuses_remaining_configs_for_its_binary(self):
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                dest = self.area.subdir("dest-two-configs-" + engine)
                self.install_no_add_to_path(engine, dest)
                exe = os.path.join(dest, "tor-socks5.exe")
                first = self.extended_path(self.area.file("config-one.ktav", b""))
                second = self.extended_path(self.area.file("config-two.ktav", b""))
                first_exe = self.extended_path(exe)
                second_exe = self.extended_path(exe)
                values = {
                    "tor-socks5-lc-one": '"%s" "--config" "%s"' % (first_exe, first),
                    "tor-socks5-lc-two": '"%s" "--config" "%s"' % (second_exe, second),
                    "unrelated-entry": self.unrelated_run_registration(),
                }
                self._write_run_values(values)
                p, ctx = self.uninstall(engine, dest, stop_behavior="exit0")
                self.assertNotEqual(p.returncode, 0)
                out = p.stdout.decode("utf-8", "replace")
                self.assertEqual(p.stderr, b"")
                self.assertIn("FAILED:", out)
                self.assertIn("Remaining per-user HKCU Run registrations reference this executable", out)
                self.assertIn("uninstall refused before stop", out)
                self.assertIn(first, out)
                self.assertIn(second, out)
                self.assertIn("Disable this registration: & '" + exe + "' --config '" + first + "' disable --now", out)
                self.assertIn("Disable this registration: & '" + exe + "' --config '" + second + "' disable --now", out)
                self.assertTrue(os.path.exists(exe))
                self.assertTrue(os.path.exists(self.marker_path(dest)))
                self.assertEqual(self._read_run_values(), values)
                self.assertEqual(self.stop_log(ctx), [])

    # --- "stop" установленного бинарника -------------------------------

    def stop_log(self, ctx):
        return [r for r in self.ps_log(ctx) if r["fn"] == "Start-Process"]

    def assert_one_stop_call(self, ctx, dest):
        calls = self.stop_log(ctx)
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(calls[0]["filePath"].lower(),
                         os.path.join(dest, "tor-socks5.exe").lower())
        # uninstall uses stop only; it must not mutate any Run registration.
        self.assertEqual(calls[0]["argumentList"], ["stop"])

    def test_uninstall_stop_preserves_foreign_default_config_registration(self):
        # A default-config registration belongs to another executable. The old
        # disable --now uninstall command silently removed it by config identity;
        # this mock really deletes that fake Run value if those args are used.
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                dest = self.area.subdir("dest-foreign-default-" + engine)
                self.install_no_add_to_path(engine, dest)
                appdata = self.area.subdir("isolated-appdata-" + engine)
                default_config = os.path.join(
                    appdata, "tor-socks5", "tor-socks5.ktav")
                os.makedirs(os.path.dirname(default_config), exist_ok=True)
                with open(default_config, "wb") as f:
                    f.write(b"# isolated default config identity\n")
                foreign_exe = self.area.file(
                    "foreign-tor-socks5-" + engine + ".exe", b"foreign")
                foreign_registration = '"%s" "--config" "%s"' % (
                    self.extended_path(foreign_exe),
                    self.extended_path(default_config))
                values = {"foreign-default-config": foreign_registration}
                self._write_run_values(values)

                p, ctx = self.uninstall(
                    engine, dest, stop_behavior="destructive-disable-default",
                    destructive_default_config=self.extended_path(default_config),
                    env_extra={"APPDATA": appdata})
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assert_one_stop_call(ctx, dest)
                self.assertEqual(self._read_run_values(), values)
                self.assertNotIn("MockRemoveDefaultRunRegistration",
                                 [r["fn"] for r in self.ps_log(ctx)])
                self.assertFalse(os.path.exists(os.path.join(
                    dest, "tor-socks5.exe")))

    def test_uninstall_stop_invoked_then_binary_removed(self):
        # stop_behavior=exit0: единственный mocked вызов "<exe> stop",
        # затем бинарник удаляется
        for engine in self.for_each_engine():
            with self.subTest(engine=engine, behavior="exit0"):
                dest = self.area.subdir("dest-stop0-" + engine)
                self.install_no_add_to_path(engine, dest)
                p, ctx = self.uninstall(engine, dest, stop_behavior="exit0")
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assert_one_stop_call(ctx, dest)
                self.assertIn("сервис остановлен",
                              p.stdout.decode("utf-8", "replace"))
                self.assertFalse(os.path.exists(
                    os.path.join(dest, "tor-socks5.exe")))

    def test_uninstall_genuine_stop_failure_keeps_binary(self):
        # ГЕНУИННЫЙ сбой остановки: ненулевой код выхода и таймаут — удаление
        # ПРЕРЫВАЕТСЯ, бинарник и marker-файл сохраняются
        for engine in self.for_each_engine():
            for behavior in ("exit-nonzero", "timeout"):
                with self.subTest(engine=engine, behavior=behavior):
                    dest = self.area.subdir(
                        "dest-stop-%s-%s" % (behavior, engine))
                    self.install_no_add_to_path(engine, dest)
                    p, ctx = self.uninstall(engine, dest,
                                            stop_behavior=behavior)
                    self.assertNotEqual(p.returncode, 0)
                    self.assert_one_stop_call(ctx, dest)
                    out = p.stdout.decode("utf-8", "replace")
                    if behavior == "exit-nonzero":
                        self.assertIn("остановка вернула код 3", out)
                    if behavior == "timeout":
                        self.assertIn("не завершилась за 300", out)
                    self.assertIn("бинарник НЕ удалён", out)
                    self.assertTrue(os.path.exists(
                        os.path.join(dest, "tor-socks5.exe")))
                    self.assertTrue(os.path.exists(self.marker_path(dest)))

    def test_uninstall_late_license_delete_failure_restores_state(self):
        # ПОЗДНИЙ сбой удаления (после успешной остановки и переноса бинарника):
        # tracked-лицензия только для чтения (chmod в disposable temp-области
        # теста) -> [System.IO.File]::Delete бросает исключение, удаление
        # ПРЕРЫВАЕТСЯ: бинарник возвращён на место, marker и лицензии
        # сохранены, запись Path НЕ тронута. В finally read-only снимается.
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                # снимок внутри subTest: первый неудачный uninstall оставляет
                # свою запись, поэтому второй запуск должен сверяться заново
                self.snapshot_registry()
                src, _ = self.make_fromdir(
                    [{"name": "tor-socks5.exe"},
                     {"name": "LICENSE-MIT"}, {"name": "LICENSE-APACHE"}],
                    sums=lambda d: fx.checksum_text(
                        d, self.fromdir_zip_name()))
                dest = self.area.subdir("dest-latefail-" + engine)
                ctx = self.build_fromdir()
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-FromDir", src])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                lic = os.path.join(dest, "tor-socks5-licenses", "LICENSE-MIT")
                # запись установщика стоит НЕ последней: откат обязан вернуть
                # прежнее значение целиком, а не дописать сегмент в конец
                reordered = dest + ";" + self.SEEDED
                self._write_raw_path(self.reg_store, reordered, self.SEEDED_KIND)
                try:
                    os.chmod(lic, 0o444)
                    p, ctx2 = self.uninstall(engine, dest,
                                             stop_behavior="exit0")
                    self.assertNotEqual(p.returncode, 0)
                    out = p.stdout.decode("utf-8", "replace")
                    self.assertIn("удаление не завершено", out)
                    # остановка при этом прошла ("stop" — exit0)
                    self.assert_one_stop_call(ctx2, dest)
                    self.assertIn("сервис остановлен", out)
                    # бинарник, marker и лицензии сохранены
                    self.assertTrue(os.path.exists(
                        os.path.join(dest, "tor-socks5.exe")))
                    self.assertTrue(os.path.exists(self.marker_path(dest)))
                    self.assertTrue(os.path.exists(lic))
                    self.assertTrue(os.path.exists(os.path.join(
                        dest, "tor-socks5-licenses", "LICENSE-APACHE")))
                    # запись Path восстановлена (rollback) на прежнем месте
                    self.assertEqual(
                        self._read_raw_path(self.reg_store),
                        (reordered, self.SEEDED_KIND))
                finally:
                    os.chmod(lic, 0o666)

    def test_uninstall_legacy_exit_code_2_proceeds_removal(self):
        # LEGACY-бинарник моделируется как НЕнулевой код выхода 2 (нет
        # подкоманды "stop"): процесс не является запущенной службой,
        # код логируется и удаление ПРОДОЛЖАЕТСЯ
        for engine in self.for_each_engine():
            with self.subTest(engine=engine, behavior="legacy"):
                dest = self.area.subdir("dest-stop-legacy-" + engine)
                self.install_no_add_to_path(engine, dest)
                p, ctx = self.uninstall(engine, dest, stop_behavior="legacy")
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assert_one_stop_call(ctx, dest)
                out = p.stdout.decode("utf-8", "replace")
                self.assertIn("вернула код 2", out)
                self.assertIn("legacy-бинарник", out)
                self.assertFalse(os.path.exists(
                    os.path.join(dest, "tor-socks5.exe")))
                self.assertFalse(os.path.exists(self.marker_path(dest)))

    def test_uninstall_start_failure_aborts_removal(self):
        # ГЕНУИННЫЙ сбой ЗАПУСКА (stop_behavior=reject: Start-Process выбросил
        # исключение — неисполняемый файл и т.п.) прерывает удаление:
        # бинарник и marker-файл сохраняются
        for engine in self.for_each_engine():
            with self.subTest(engine=engine, behavior="reject"):
                dest = self.area.subdir("dest-stop-reject-" + engine)
                self.install_no_add_to_path(engine, dest)
                p, ctx = self.uninstall(engine, dest, stop_behavior="reject")
                self.assertNotEqual(p.returncode, 0)
                self.assert_one_stop_call(ctx, dest)
                out = p.stdout.decode("utf-8", "replace")
                self.assertIn("запуск остановки невозможен", out)
                self.assertIn("бинарник НЕ удалён", out)
                self.assertTrue(os.path.exists(
                    os.path.join(dest, "tor-socks5.exe")))
                self.assertTrue(os.path.exists(self.marker_path(dest)))

    def test_uninstall_no_stop_call_when_binary_or_marker_absent(self):
        # stop_behavior по умолчанию — exit0 (сервис остановлен): отсутствие
        # вызова Start-Process проверяется только по журналу mock'ов
        for engine in self.for_each_engine():
            with self.subTest(engine=engine, case="no-binary"):
                dest = self.area.subdir("dest-nobin-" + engine)
                self.install_no_add_to_path(engine, dest)
                os.remove(os.path.join(dest, "tor-socks5.exe"))
                p, ctx = self.uninstall(engine, dest)
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(self.stop_log(ctx), [])
            with self.subTest(engine=engine, case="no-marker"):
                dest = self.area.subdir("dest-nomark-" + engine)
                self.install_no_add_to_path(engine, dest)
                p, ctx = self.uninstall(engine, dest)   # первое удаление
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                ctx2 = self.build_fromdir()
                p = self.ps_run(ctx2, dest, engine=engine,
                                extra_args=["-Uninstall"])
                # marker-файла нет -> отказ ДО попытки остановки
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(self.stop_log(ctx2), [])
    # --- shell-safe инструкции: PowerShell-литерал, cmd только для безопасных

    def test_shell_safe_terminal_instructions(self):
        # каталог с апострофом и % : PowerShell-литерал экранируется ('' ),
        # cmd-строка НЕ печатается (спецсимволы cmd)
        self.snapshot_registry()
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                src, _ = self.make_fromdir([{"name": "tor-socks5.exe"}],
                                           sums=lambda d: fx.checksum_text(
                                               d, self.fromdir_zip_name()))
                dest = self.area.subdir("d'q%uote-" + engine)
                ctx = self.build_fromdir()
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-FromDir", src])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                out = p.stdout.decode("utf-8", "replace")
                lit = "'" + dest.replace("'", "''") + "'"
                self.assertIn(
                    '$env:Path = $env:Path + ";" + ' + lit, out)
                self.assertNotIn('set "PATH=', out)
                self.assertIn("откройте новый терминал", out)
                # существующее значение СОХРАНЕНО: наша запись добавлена в конец
                self.assertEqual(self._read_raw_path(self.reg_store),
                                 (self.SEEDED + ";" + dest,
                                  self.SEEDED_KIND))
                # uninstall по marker-файлу убирает именно эту запись
                ctx2 = self.build_fromdir()
                p = self.ps_run(ctx2, dest, engine=engine,
                                extra_args=["-Uninstall"])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertEqual(self._read_raw_path(self.reg_store),
                                 (self.SEEDED, self.SEEDED_KIND))

    # --- fake-хранилище по умолчанию, когда сценарий не задаёт registry_store

    def test_default_temp_store_when_scenario_omits_registry_store(self):
        # Wrapper обязан работать (и проверяться) даже без registry_store в
        # сценарии: используется '<scenario>.default-pathstore.json' в temp-
        # области теста; реальный HKCU по-прежнему не затрагивается
        for engine in self.for_each_engine():
            with self.subTest(engine=engine):
                src, _ = self.make_fromdir([{"name": "tor-socks5.exe"}],
                                           sums=lambda d: fx.checksum_text(
                                               d, self.fromdir_zip_name()))
                self._build_n += 1
                scen = {"fail_api": True,
                        "log": os.path.join(
                            self.area.path,
                            "ps-log-%d.jsonl" % self._build_n)}
                scen_path = self.area.file(
                    "scenario-nostore.json", json.dumps(scen).encode("utf-8"))
                default_store = scen_path + ".default-pathstore.json"
                ctx = {"scen": scen_path, "log": scen["log"]}
                dest = self.area.subdir("dest-nostore-" + engine)
                p = self.ps_run(ctx, dest, engine=engine,
                                extra_args=["-FromDir", src])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                # default-хранилище РАЗДЕЛЯЕТСЯ между движками: запись каждого
                # install накапливается сегментом — проверяем членство, не всю строку
                raw, kind = self._read_raw_path(default_store)
                self.assertEqual(kind, "ExpandString")
                self.assertIn(dest, (raw or "").split(";"))
                ctx2 = {"scen": scen_path, "log": scen["log"]}
                p = self.ps_run(ctx2, dest, engine=engine,
                                extra_args=["-Uninstall"])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIsNone(self._read_raw_path(default_store)[0])


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]] + sys.argv[1:], verbosity=2)
