"""Tests for the start-up checks and dependency bootstrap."""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest import mock

from c2p import bootstrap


class PythonChecks(unittest.TestCase):
    def test_minimum_version(self):
        self.assertFalse(bootstrap.python_supported((3, 8, 10)))
        self.assertTrue(bootstrap.python_supported((3, 9, 0)))
        self.assertTrue(bootstrap.python_supported((3, 13, 1)))

    def test_current_interpreter_is_supported(self):
        self.assertTrue(bootstrap.python_supported())

    def test_version_string_parsing(self):
        self.assertEqual(bootstrap._version_tuple("3.10.12"), (3, 10, 12))
        self.assertEqual(bootstrap._version_tuple("3.11"), (3, 11))

    def test_missing_imports_detects_gap(self):
        real = bootstrap.find_spec

        def fake(name):
            return None if name == "ssl" else real(name)

        with mock.patch.object(bootstrap, "find_spec", fake):
            self.assertEqual(bootstrap.missing_imports(), ["ssl"])

    def test_environment_has_required_imports(self):
        self.assertEqual(bootstrap.missing_imports(), [])


class PackageChecks(unittest.TestCase):
    def test_missing_packages(self):
        with mock.patch.object(bootstrap, "INSTALLABLE_PACKAGES", ("requests>=2",)), \
                mock.patch.object(bootstrap, "find_spec", lambda name: None):
            self.assertEqual(bootstrap.missing_packages(), ["requests>=2"])

    def test_package_available_strips_version_specifier(self):
        with mock.patch.object(bootstrap, "find_spec", lambda name: object()):
            self.assertTrue(bootstrap.package_available("requests>=2"))
        with mock.patch.object(bootstrap, "find_spec", lambda name: None):
            self.assertFalse(bootstrap.package_available("requests>=2"))

    def test_empty_package_list_is_noop(self):
        self.assertEqual(bootstrap.missing_packages(), [])


class InstallTests(unittest.TestCase):
    def test_install_packages_command(self):
        calls = []

        def runner(command):
            calls.append(list(command))
            return 0

        with mock.patch.object(bootstrap, "externally_managed", lambda python, runner=None: False), \
                mock.patch.object(bootstrap, "ensure_pip", lambda python, runner: True):
            result = bootstrap.install_packages(["requests"], "/usr/bin/python3", runner)
        self.assertEqual(result, 0)
        self.assertEqual(
            calls,
            [["/usr/bin/python3", "-m", "pip", "install", "--upgrade", "requests"]],
        )

    def test_install_packages_reports_failure(self):
        with mock.patch.object(bootstrap, "externally_managed", lambda python, runner=None: False), \
                mock.patch.object(bootstrap, "ensure_pip", lambda python, runner: True):
            self.assertEqual(bootstrap.install_packages(["requests"], "py", lambda command: 3), 3)

    def test_install_packages_without_pip(self):
        calls = []

        def runner(command):
            calls.append(list(command))
            return 1

        with mock.patch.object(bootstrap, "externally_managed", lambda python, runner=None: False):
            result = bootstrap.install_packages(["requests"], "py", runner)
        self.assertEqual(result, 127)
        self.assertEqual(
            calls,
            [
                ["py", "-m", "pip", "--version"],
                ["py", "-m", "ensurepip", "--upgrade"],
            ],
        )

    def test_ensure_pip_falls_back_to_ensurepip(self):
        calls = []

        def runner(command):
            calls.append(list(command))
            return 0 if command[-1] == "--upgrade" else 1

        self.assertTrue(bootstrap.ensure_pip("py", runner))
        self.assertEqual(calls[0], ["py", "-m", "pip", "--version"])
        self.assertEqual(calls[1], ["py", "-m", "ensurepip", "--upgrade"])

    def test_install_project_uses_local_checkout(self):
        calls = []

        def runner(command):
            calls.append(list(command))
            return 0

        root = Path("/tmp/c2p-project")
        self.assertEqual(bootstrap.install_project("py", runner, root), 0)
        self.assertEqual(
            calls[0],
            ["py", "-m", "pip", "install", "--no-build-isolation", "--no-deps", str(root)],
        )

    def test_install_project_falls_back_to_isolated_build(self):
        calls = []

        def runner(command):
            calls.append(list(command))
            return 1 if "--no-build-isolation" in command else 0

        self.assertEqual(bootstrap.install_project("py", runner, Path("/tmp/c2p-project")), 0)
        self.assertEqual(len(calls), 2)
        self.assertNotIn("--no-build-isolation", calls[1])

    def test_install_project_skips_pep668_environment(self):
        calls = []
        with mock.patch.object(bootstrap, "externally_managed", lambda python, runner=None: True):
            result = bootstrap.install_project("py", lambda command: calls.append(command) or 0, Path("/tmp/x"))
        self.assertEqual(result, 126)
        self.assertEqual(calls, [])


class LaunchTests(unittest.TestCase):
    def test_prefers_module_inside_checkout(self):
        root = Path(__file__).resolve().parent.parent
        self.assertEqual(
            bootstrap.launch_command("py", lambda name: "/usr/local/bin/c2p", root),
            ["py", "-m", "c2p"],
        )

    def test_uses_console_script_outside_checkout(self):
        self.assertEqual(
            bootstrap.launch_command("py", lambda name: "/usr/local/bin/c2p", Path("/nonexistent")),
            ["/usr/local/bin/c2p"],
        )

    def test_falls_back_to_module(self):
        self.assertEqual(
            bootstrap.launch_command("py", lambda name: None, Path("/nonexistent")),
            ["py", "-m", "c2p"],
        )


class PlatformTests(unittest.TestCase):
    def test_linux_without_iptables_warns(self):
        warnings = bootstrap.platform_warnings(
            platform="linux", which=lambda name: None, search_dirs=()
        )
        self.assertTrue(any("iptables" in warning for warning in warnings))
        self.assertTrue(any("ip6tables" in warning for warning in warnings))

    def test_linux_with_iptables_is_quiet(self):
        warnings = bootstrap.platform_warnings(
            platform="linux", which=lambda name: f"/usr/sbin/{name}", search_dirs=()
        )
        self.assertEqual(warnings, [])

    def test_macos_note(self):
        warnings = bootstrap.platform_warnings(platform="darwin", which=lambda name: None, search_dirs=())
        self.assertTrue(any("macOS" in warning for warning in warnings))


class MainTests(unittest.TestCase):
    def test_check_mode_reports_without_launching(self):
        calls = []
        with mock.patch.object(bootstrap, "python_supported", lambda version=None: True), \
                mock.patch.object(bootstrap, "missing_imports", lambda modules=None: []), \
                mock.patch.object(bootstrap, "missing_packages", lambda packages=None: []), \
                mock.patch.object(bootstrap, "project_installed", lambda: True), \
                mock.patch.object(bootstrap, "platform_warnings", lambda **kwargs: []):
            result = bootstrap.main(
                ["--check"],
                runner=lambda command: calls.append(list(command)) or 0,
                which=lambda name: None,
                python="py",
            )
        self.assertEqual(result, 0)
        self.assertEqual(calls, [])

    def test_installs_missing_package_then_launches(self):
        calls = []

        def runner(command):
            calls.append(list(command))
            return 0

        with mock.patch.object(bootstrap, "missing_packages", lambda packages=None: ["requests"]), \
                mock.patch.object(bootstrap, "project_installed", lambda: True), \
                mock.patch.object(bootstrap, "platform_warnings", lambda **kwargs: []):
            result = bootstrap.main(
                [],
                runner=runner,
                which=lambda name: None,
                python="py",
                project_root=Path("/nonexistent"),
            )
        self.assertEqual(result, 0)
        self.assertTrue(any(command[:4] == ["py", "-m", "pip", "install"] for command in calls))
        self.assertEqual(calls[-1][:3], ["py", "-m", "c2p"])

    def test_no_install_fails_when_package_missing(self):
        calls = []
        with mock.patch.object(bootstrap, "missing_packages", lambda packages=None: ["requests"]):
            result = bootstrap.main(
                ["--no-install"],
                runner=lambda command: calls.append(list(command)) or 0,
                which=lambda name: None,
            )
        self.assertEqual(result, 1)
        self.assertEqual(calls, [])

    def test_pep668_environment_stops_package_install(self):
        with mock.patch.object(bootstrap, "missing_packages", lambda packages=None: ["requests"]), \
                mock.patch.object(bootstrap, "install_packages", lambda *args: 126):
            result = bootstrap.main([], runner=lambda command: 0, which=lambda name: None)
        self.assertEqual(result, 1)

    def test_project_install_is_attempted_when_missing(self):
        with mock.patch.object(bootstrap, "missing_packages", lambda packages=None: []), \
                mock.patch.object(bootstrap, "project_installed", lambda: False), \
                mock.patch.object(bootstrap, "install_project", mock.Mock(return_value=0)) as install, \
                mock.patch.object(bootstrap, "platform_warnings", lambda **kwargs: []):
            result = bootstrap.main([], runner=lambda command: 0, which=lambda name: None, python="py")
        self.assertEqual(result, 0)
        install.assert_called_once()

    def test_project_install_failure_still_launches(self):
        calls = []
        with mock.patch.object(bootstrap, "missing_packages", lambda packages=None: []), \
                mock.patch.object(bootstrap, "project_installed", lambda: False), \
                mock.patch.object(bootstrap, "install_project", lambda *args, **kwargs: 1), \
                mock.patch.object(bootstrap, "platform_warnings", lambda **kwargs: []):
            result = bootstrap.main(
                [],
                runner=lambda command: calls.append(list(command)) or 0,
                which=lambda name: None,
                python="py",
                project_root=Path("/nonexistent"),
            )
        self.assertEqual(result, 0)
        self.assertEqual(calls[-1][:3], ["py", "-m", "c2p"])

    def test_forwards_arguments_to_serve(self):
        calls = []
        with mock.patch.object(bootstrap, "missing_packages", lambda packages=None: []), \
                mock.patch.object(bootstrap, "project_installed", lambda: True), \
                mock.patch.object(bootstrap, "platform_warnings", lambda **kwargs: []):
            result = bootstrap.main(
                ["--no-browser", "--port", "9000"],
                runner=lambda command: calls.append(list(command)) or 0,
                which=lambda name: None,
                python="py",
            )
        self.assertEqual(result, 0)
        self.assertEqual(calls[-1][-4:], ["serve", "--no-browser", "--port", "9000"])

    def test_parse_args_forwards_unknown_options(self):
        args = bootstrap.parse_args(["--check", "--no-browser"])
        self.assertTrue(args.check)
        self.assertEqual(args.forwarded, ["--no-browser"])


if __name__ == "__main__":
    unittest.main()
