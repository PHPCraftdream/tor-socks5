# -*- coding: utf-8 -*-
"""Offline regressions for the POSIX installer; all paths are temporary."""
import hashlib
import os
import shutil
import sys
import unittest

# This file lives in tests/path; fixtures.py is one directory above.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fixtures as fx

SH = shutil.which("sh")


def desktop_arg(value):
    """Match lifecycle/autostart/xdg.rs Exec quoting, not shell quoting."""
    value = value.replace("\\", "\\\\\\\\")
    for char in ('"', "$", "`"):
        value = value.replace(char, "\\\\" + char)
    return '"' + value.replace("%", "%%") + '"'


def xml_arg(value):
    return (value.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


class ShInstallRegressionTests(unittest.TestCase):
    def setUp(self):
        self.area = fx.TempArea(self)
        self.tmp = self.area.subdir("tmp")
        self.n = 0

    def source(self, tag="v9.8.7", os_name="Linux", binary=fx.MARKER):
        self.n += 1
        ns = self.area.subarea("source-%d" % self.n)
        target = ("x86_64-apple-darwin" if os_name == "Darwin"
                  else "x86_64-unknown-linux-musl")
        name = "tor-socks5-%s-%s.tar.gz" % (tag, target)
        assets = ns.subdir("assets")
        archive = os.path.join(assets, name)
        fx.make_tar_gz(archive, "tor-socks5", data=binary)
        with open(archive, "rb") as stream:
            digest = hashlib.sha256(stream.read()).hexdigest()
        with open(os.path.join(assets, "SHA256SUMS"), "w", encoding="ascii") as stream:
            stream.write("%s  %s\n" % (digest, name))
        hash_name = "sha256sum" if shutil.which("sha256sum") else "shasum"
        bin_dir, scenario, log = fx.make_fakebin(
            ns, "bin", os_name=os_name, hash_tools=(hash_name,))
        fx.update_curl_scenario(scenario, files={
            name: archive, "SHA256SUMS": os.path.join(assets, "SHA256SUMS")})
        home = ns.subdir("home")
        env = fx.restricted_env(bin_dir, {
            "TMPDIR": self.tmp, "HOME": home,
            "TORSOCKS_CURL_SCENARIO": scenario, "TORSOCKS_CURL_LOG": log})
        self.assertEqual(env["PATH"], bin_dir)
        self.assertTrue(os.path.isfile(os.path.join(bin_dir, "curl")))
        self.assertTrue(os.path.isfile(os.path.join(bin_dir, "awk")))
        self.assertEqual(shutil.which("awk", path=env["PATH"]),
                         os.path.join(bin_dir, "awk"))
        self.assertEqual(env["TORSOCKS_CURL_SCENARIO"], scenario)
        self.assertEqual(env["TORSOCKS_CURL_LOG"], log)
        self.assertTrue(os.path.isfile(scenario))
        return {"assets": assets, "home": home, "env": env, "log": log,
                "bin_dir": bin_dir}

    def install(self, ctx, *args):
        return fx.run_cmd([SH, fx.INSTALL_SH] + list(args), env=ctx["env"],
                          cwd=fx.REPO_ROOT)

    def install_for_uninstall_check(self, ctx, dest):
        p = self.install(ctx, "--from-dir", ctx["assets"],
                         "--install-dir", dest, "--no-path")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(fx.curl_log(ctx["log"]), [])
        binary = os.path.join(dest, "tor-socks5")
        self.assertEqual(fx.file_bytes(binary), fx.MARKER)
        self.assertTrue(os.path.isfile(os.path.join(dest, ".tor-socks5-installer-state")))
        return binary

    def make_registration(self, os_name, exe, config):
        argv = (exe, "--config", config)
        if os_name == "Linux":
            return ("[Desktop Entry]\nType=Application\nExec=" +
                    " ".join(desktop_arg(a) for a in argv) + "\n").encode()
        body = "".join("<string>%s</string>\n" % xml_arg(a) for a in argv)
        return ("<plist><dict><key>ProgramArguments</key><array>\n" +
                body + "</array></dict></plist>\n").encode()

    def register(self, ctx, os_name, configs, config_home=None):
        if os_name == "Linux":
            config_home = config_home or os.path.join(ctx["home"], "xdg-config")
            config_dir = os.path.join(config_home, "autostart")
            ctx["env"]["XDG_CONFIG_HOME"] = config_home
            names = ["tor-socks5-lc-%s.desktop" % n for n, _, _ in configs]
        else:
            config_dir = os.path.join(ctx["home"], "Library", "LaunchAgents")
            names = ["app.tor-socks5.lc-%s.plist" % n for n, _, _ in configs]
        os.makedirs(config_dir, exist_ok=True)
        paths = []
        for name, binary, config in configs:
            path = os.path.join(config_dir, names[len(paths)])
            # The binary registers its canonical path (lifecycle/autostart).
            program = os.path.realpath(binary)
            with open(path, "wb") as stream:
                stream.write(self.make_registration(os_name, program, config))
            paths.append(path)
        return paths

    def use_stop_mock(self, ctx, binary, label):
        stop_log = os.path.join(self.area.path, "stop-" + label)
        ctx["env"]["TORSOCKS5_STOP_LOG"] = stop_log
        stop = ("#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$TORSOCKS5_STOP_LOG\"\n"
                "exit 0\n")
        with open(binary, "wb") as stream:
            stream.write(stop.encode())
        os.chmod(binary, 0o755)
        return stop_log

    def test_base_url_requires_version_but_from_dir_may_infer(self):
        for base in ("https://mirror.example/r", "http://mirror.example/r"):
            ctx = self.source()
            fx.update_curl_scenario(
                os.path.join(os.path.dirname(ctx["log"]), "curl-scenario.json"),
                base_url=base, allow_http=base.startswith("http:"))
            p = self.install(ctx, "--base-url", base, "--no-path")
            self.assertNotEqual(p.returncode, 0)
            self.assertIn(b"--version", p.stderr)
            self.assertEqual(fx.curl_log(ctx["log"]), [])
            p = self.install(ctx, "--base-url", base, "--version", "9.8.7", "--no-path")
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            records = fx.curl_log(ctx["log"])
            self.assertEqual(len(records), 2)
            self.assertTrue(all(r["url"].startswith(base + "/") for r in records))
            self.assertEqual(records[0]["url"].rsplit("/", 1)[-1],
                             "tor-socks5-v9.8.7-x86_64-unknown-linux-musl.tar.gz")
            self.assertEqual(records[1]["url"], base + "/SHA256SUMS")
            if base.startswith("https:"):
                self.assertTrue(all(r["proto_ok"] for r in records))
            p = self.install(ctx, "--base-url", base, "--version", "v9.8.7", "--no-path")
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            self.assertEqual(len(fx.curl_log(ctx["log"])), 4)
        for scheme in ("file://", ""):
            ctx = self.source()
            base = scheme + ctx["assets"]
            p = self.install(ctx, "--base-url", base, "--no-path")
            self.assertNotEqual(p.returncode, 0)
            self.assertIn(b"--version", p.stderr)
            self.assertEqual(fx.curl_log(ctx["log"]), [])
            p = self.install(ctx, "--base-url", base, "--version", "v9.8.7", "--no-path")
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            self.assertEqual(fx.curl_log(ctx["log"]), [])
        ctx = self.source(tag="v7.7.7")
        p = self.install(ctx, "--from-dir", ctx["assets"], "--no-path")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(fx.curl_log(ctx["log"]), [])

    def test_help_states_source_version_rules(self):
        p = self.install(self.source(), "--help")
        self.assertEqual(p.returncode, 0, p.stderr)
        text = p.stdout.decode("utf-8", "replace")
        self.assertIn("для зеркал всегда укажите --version", text)
        self.assertIn("только здесь версия может выводиться", text)
        self.assertIn("обновите бинарник в том же каталоге", text)

    def test_uninstall_refuses_matching_registrations_before_stop(self):
        for os_name in ("Linux", "Darwin"):
            with self.subTest(os=os_name):
                ctx = self.source(os_name=os_name)
                dest = os.path.join(ctx["home"], "custom bin %'\"$`\\dir")
                binary = self.install_for_uninstall_check(ctx, dest)
                other_config = os.path.join(ctx["home"], "other &%\"$`\\.ktav")
                registrations = [
                    ("current", binary, "default.ktav"),
                    ("other", binary, other_config),
                    ("foreign", "/other/tor-socks5", "foreign.ktav"),
                ]
                current, other, foreign = self.register(ctx, os_name, registrations)
                before = {path: fx.file_bytes(path) for path in (current, other, foreign)}
                stop_log = self.use_stop_mock(ctx, binary, os_name)
                p = self.install(ctx, "--uninstall", "--install-dir", dest)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("для этого бинарника остались".encode(), p.stderr)
                config_lines = [line for line in p.stderr.splitlines()
                                if line.startswith(b"Config ")]
                self.assertEqual(len(config_lines), 2)
                self.assertIn(b"default.ktav", p.stderr)
                self.assertIn(os.fsencode(other_config), p.stderr)
                self.assertNotIn(b"foreign.ktav", p.stderr)
                for path, data in before.items():
                    self.assertEqual(fx.file_bytes(path), data)
                self.assertFalse(os.path.exists(stop_log))
                self.assertTrue(os.path.exists(binary))
                self.assertTrue(os.path.exists(os.path.join(
                    dest, ".tor-socks5-installer-state")))

    def test_uninstall_through_symlinked_directory_sees_registration(self):
        for os_name in ("Linux", "Darwin"):
            with self.subTest(os=os_name):
                ctx = self.source(os_name=os_name)
                real = os.path.join(ctx["home"], "real bin")
                os.makedirs(real)
                dest = os.path.join(ctx["home"], "linked bin")
                os.symlink(real, dest)
                binary = self.install_for_uninstall_check(ctx, dest)
                self.register(ctx, os_name, [("current", binary, "linked.ktav")])
                stop_log = self.use_stop_mock(ctx, binary, "linked-" + os_name)
                p = self.install(ctx, "--uninstall", "--install-dir", dest)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn(b"linked.ktav", p.stderr)
                self.assertFalse(os.path.exists(stop_log))
                self.assertTrue(os.path.exists(binary))

    def test_uninstall_refuses_single_custom_config_before_stop(self):
        for os_name in ("Linux", "Darwin"):
            with self.subTest(os=os_name):
                ctx = self.source(os_name=os_name)
                dest = os.path.join(ctx["home"], "custom bin")
                binary = self.install_for_uninstall_check(ctx, dest)
                config = os.path.join(ctx["home"], "custom config.ktav")
                custom_path, foreign = self.register(ctx, os_name, [
                    ("custom", binary, config),
                    ("foreign", "/other/tor-socks5", "foreign.ktav"),
                ])
                custom_before, foreign_before = fx.file_bytes(custom_path), fx.file_bytes(foreign)
                stop_log = self.use_stop_mock(ctx, binary, "custom-" + os_name)
                p = self.install(ctx, "--uninstall", "--install-dir", dest)
                self.assertNotEqual(p.returncode, 0)
                config_lines = [line for line in p.stderr.splitlines()
                                if line.startswith(b"Config ")]
                self.assertEqual(len(config_lines), 1)
                self.assertIn(os.fsencode(config), config_lines[0])
                self.assertNotIn(b"foreign.ktav", p.stderr)
                self.assertEqual(fx.file_bytes(custom_path), custom_before)
                self.assertEqual(fx.file_bytes(foreign), foreign_before)
                self.assertFalse(os.path.exists(stop_log))
                self.assertTrue(os.path.exists(binary))
                self.assertTrue(os.path.exists(os.path.join(
                    dest, ".tor-socks5-installer-state")))

    def test_absolute_xdg_config_home_is_checked_without_home(self):
        ctx = self.source()
        dest = os.path.join(ctx["home"], "managed")
        binary = self.install_for_uninstall_check(ctx, dest)
        xdg = os.path.join(self.area.path, "absolute-xdg")
        config = os.path.join(xdg, "tor-socks5", "tor-socks5.ktav")
        registration, = self.register(ctx, "Linux", [
            ("current", binary, config)], config_home=xdg)
        ctx["env"].pop("HOME", None)
        stop_log = self.use_stop_mock(ctx, binary, "absolute-xdg-unset-home")
        before = fx.file_bytes(registration)
        p = self.install(ctx, "--uninstall", "--install-dir", dest)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("для этого бинарника остались".encode(), p.stderr)
        self.assertEqual(fx.file_bytes(registration), before)
        self.assertFalse(os.path.exists(stop_log))
        self.assertTrue(os.path.exists(binary))

    def test_relative_and_empty_xdg_fall_back_to_home_config(self):
        for index, xdg_value in enumerate(("relative/config", "")):
            with self.subTest(xdg=xdg_value):
                ctx = self.source()
                dest = os.path.join(ctx["home"], "managed")
                binary = self.install_for_uninstall_check(ctx, dest)
                config_home = os.path.join(ctx["home"], ".config")
                config = os.path.join(config_home, "tor-socks5", "tor-socks5.ktav")
                registration, = self.register(ctx, "Linux", [
                    ("current", binary, config)], config_home=config_home)
                ctx["env"]["XDG_CONFIG_HOME"] = xdg_value
                stop_log = self.use_stop_mock(ctx, binary, "fallback-%d" % index)
                before = fx.file_bytes(registration)
                p = self.install(ctx, "--uninstall", "--install-dir", dest)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("для этого бинарника остались".encode(), p.stderr)
                self.assertEqual(fx.file_bytes(registration), before)
                self.assertFalse(os.path.exists(stop_log))
                self.assertTrue(os.path.exists(binary))

    def test_unusable_home_fails_closed_before_stop(self):
        ctx = self.source()
        dest = os.path.join(ctx["home"], "managed")
        binary = self.install_for_uninstall_check(ctx, dest)
        ctx["env"].pop("HOME", None)
        ctx["env"]["XDG_CONFIG_HOME"] = "relative/config"
        stop_log = self.use_stop_mock(ctx, binary, "unusable-home")
        p = self.install(ctx, "--uninstall", "--install-dir", dest)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn(b"XDG_CONFIG_HOME", p.stderr)
        self.assertFalse(os.path.exists(stop_log))
        self.assertTrue(os.path.exists(binary))
        self.assertTrue(os.path.exists(os.path.join(dest, ".tor-socks5-installer-state")))

    def test_foreign_executable_same_default_config_survives_stop(self):
        ctx = self.source()
        dest = os.path.join(ctx["home"], "managed")
        binary = self.install_for_uninstall_check(ctx, dest)
        xdg = os.path.join(self.area.path, "default-xdg")
        config = os.path.join(xdg, "tor-socks5", "tor-socks5.ktav")
        registration, = self.register(ctx, "Linux", [
            ("foreign", "/other/tor-socks5", config)], config_home=xdg)
        stop_log = os.path.join(self.area.path, "stop-foreign-default")
        ctx["env"]["TORSOCKS5_STOP_LOG"] = stop_log
        ctx["env"]["TORSOCKS5_REGISTRATION"] = registration
        destructive = ("#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$TORSOCKS5_STOP_LOG\"\n"
                       "if [ \"$1\" = disable ]; then rm -f \"$TORSOCKS5_REGISTRATION\"; fi\nexit 0\n")
        with open(binary, "w", encoding="utf-8") as stream:
            stream.write(destructive)
        os.chmod(binary, 0o755)
        before = fx.file_bytes(registration)
        p = self.install(ctx, "--uninstall", "--install-dir", dest)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertEqual(fx.file_bytes(stop_log), b"stop\n")
        self.assertEqual(fx.file_bytes(registration), before)

    def test_legacy_binary_rejecting_stop_and_disable_needs_upgrade(self):
        legacy = b'#!/bin/sh\ncase "$1" in stop|disable) exit 2;; esac\nexit 0\n'
        old = self.source(tag="v1.0.0", binary=legacy)
        dest = os.path.join(old["home"], "managed")
        p = self.install(old, "--from-dir", old["assets"], "--install-dir", dest,
                         "--no-path")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        binary = os.path.join(dest, "tor-socks5")
        marker = os.path.join(dest, ".tor-socks5-installer-state")
        snapshot = fx.file_bytes(binary), fx.file_bytes(marker)
        p = self.install(old, "--uninstall", "--install-dir", dest)
        self.assertNotEqual(p.returncode, 0)
        for text in ("остановите службу вручную", "обновите tor-socks5",
                     "повторите --uninstall"):
            self.assertIn(text.encode(), p.stderr)
        self.assertEqual((fx.file_bytes(binary), fx.file_bytes(marker)), snapshot)
        new = self.source(tag="v2.0.0", binary=b"#!/bin/sh\nexit 0\n")
        new["env"]["HOME"] = old["home"]
        p = self.install(new, "--from-dir", new["assets"], "--version", "v2.0.0",
                         "--install-dir", dest, "--no-path")
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        p = self.install(new, "--uninstall", "--install-dir", dest)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertFalse(os.path.exists(binary))
        self.assertFalse(os.path.exists(marker))
        self.assertFalse(os.path.exists(os.path.join(dest, "tor-socks5-licenses",
                                                     "LICENSE-MIT")))
        self.assertFalse(os.path.exists(os.path.join(dest, "tor-socks5-licenses",
                                                     "LICENSE-APACHE")))


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]] + sys.argv[1:], verbosity=2)
