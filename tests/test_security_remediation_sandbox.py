import io
import os
import platform
import shutil
import signal
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinel_core.remediation_sandbox import (
    MAX_CAPTURE_BYTES,
    SandboxValidationError,
    _build_bwrap_argv,
    _copy_source_tree,
    _run_one,
    _validate_candidate_path,
    _write_candidate,
    _validate_commands,
    run_remediation_sandbox,
)


class _FakeProcess:
    def __init__(self, returncode=0, stdout=b"ok", stderr=b"", timeout=False):
        self.pid = 43210
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(stderr)
        self.returncode = None
        self._returncode = returncode
        self._timeout = timeout
        self._waits = 0
        self.killed = False

    def wait(self, timeout=None):
        self._waits += 1
        if self._timeout and self._waits == 1:
            raise subprocess.TimeoutExpired(["bwrap"], timeout)
        self.returncode = self._returncode
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -signal.SIGKILL


class RemediationSandboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "repo"
        self.root.mkdir()
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text("old\n", encoding="utf-8")
        (self.root / ".env").write_text("SECRET=not-copied\n", encoding="utf-8")
        (self.root / "secret.json").write_text("should-not-copy\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _runtime(self, name):
        return f"/usr/bin/{name}"

    def test_candidate_temp_workspace_and_original_unchanged(self):
        def fake_run(workspace, command, index, timeout_seconds):
            self.assertEqual((workspace / "src/app.py").read_text(), "candidate\n")
            self.assertFalse((workspace / ".env").exists())
            self.assertFalse((workspace / "secret.json").exists())
            self.assertEqual(timeout_seconds, 10)
            return {
                "index": index, "command": command, "status": "pass", "returncode": 0,
                "stdout": "ok", "stderr": "",
            }

        with patch("sentinel_core.remediation_sandbox.platform.system", return_value="Linux"):
            with patch("sentinel_core.remediation_sandbox._resolve_binary", side_effect=self._runtime):
                with patch("sentinel_core.remediation_sandbox._run_one", side_effect=fake_run):
                    result = run_remediation_sandbox(
                        self.root, "src/app.py", "candidate\n", [["python3", "-m", "unittest"]],
                        timeout_seconds=10,
                    )
        self.assertEqual(result["status"], "pass")
        self.assertTrue(result["os_level_isolation"])
        self.assertEqual(result["sandbox_backend"], "bubblewrap")
        self.assertTrue(result["network_isolated"])
        self.assertFalse(result["original_repository_modified"])
        self.assertEqual((self.root / "src/app.py").read_text(), "old\n")

    def test_stops_on_first_failed_command(self):
        calls = []

        def fake_run(workspace, command, index, timeout_seconds):
            calls.append(command)
            return {
                "index": index, "command": command, "status": "fail", "returncode": 1,
                "stdout": "", "stderr": "failed",
            }

        with patch("sentinel_core.remediation_sandbox.platform.system", return_value="Linux"):
            with patch("sentinel_core.remediation_sandbox._resolve_binary", side_effect=self._runtime):
                with patch("sentinel_core.remediation_sandbox._run_one", side_effect=fake_run):
                    result = run_remediation_sandbox(
                        self.root, "src/app.py", "candidate\n",
                        [["python3", "-m", "unittest"], ["semgrep", "--version"]],
                    )
        self.assertEqual(result["status"], "fail")
        self.assertEqual(len(calls), 1)

    def test_rejects_shell_and_disallowed_executable(self):
        for command in (["bash", "-c", "echo x"], ["../python3", "--version"]):
            with self.subTest(command=command):
                with self.assertRaises(SandboxValidationError):
                    run_remediation_sandbox(self.root, "src/app.py", "candidate", [command])

    def test_shell_metacharacters_are_plain_argv_data(self):
        with patch("sentinel_core.remediation_sandbox._resolve_binary", side_effect=self._runtime):
            validated = _validate_commands([["python3", "-c", "print('x; y && z | q')"]])
        self.assertEqual(validated[0][0], "/usr/bin/python3")
        self.assertEqual(validated[0][2], "print('x; y && z | q')")

    def test_rejects_allowlisted_executable_name_with_absolute_or_relative_path(self):
        for executable in ("/tmp/evil/python", "./python", "bin/python3"):
            with self.subTest(executable=executable):
                with self.assertRaisesRegex(SandboxValidationError, "without a path"):
                    run_remediation_sandbox(
                        self.root, "src/app.py", "candidate", [[executable, "--version"]]
                    )

    def test_candidate_path_rejects_normalization_and_secret_aliases(self):
        for path in ("../outside.py", "src/../outside.py", "src//app.py", "./app.py",
                     "C:/temp/file.py", ".env", "secrets.json", "src/token_store.py", ".git/config"):
            with self.subTest(path=path):
                with self.assertRaises(SandboxValidationError):
                    _validate_candidate_path(path)

    def test_copy_does_not_follow_symlinks_or_copy_hardlinks(self):
        outside = Path(self.tmp.name) / "outside.txt"
        outside.write_text("outside-secret", encoding="utf-8")
        (self.root / "src" / "escape.py").symlink_to(outside)
        os.link(outside, self.root / "src" / "linked-data.txt")
        destination = Path(self.tmp.name) / "copy"
        destination.mkdir()

        report = _copy_source_tree(self.root.resolve(), destination)

        self.assertFalse((destination / "src/escape.py").exists())
        self.assertFalse((destination / "src/linked-data.txt").exists())
        self.assertFalse((destination / ".env").exists())
        self.assertFalse((destination / "secret.json").exists())
        self.assertEqual(report["skipped_symlinks"], 1)
        self.assertEqual(report["skipped_hardlinks"], 1)

    def test_directory_symlink_cannot_import_outside_workspace(self):
        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()
        (outside / "stolen.py").write_text("secret\n", encoding="utf-8")
        (self.root / "linked-dir").symlink_to(outside, target_is_directory=True)
        destination = Path(self.tmp.name) / "copy"
        destination.mkdir()

        report = _copy_source_tree(self.root.resolve(), destination)

        self.assertFalse((destination / "linked-dir").exists())
        self.assertEqual(report["skipped_symlinks"], 1)

    def test_candidate_destination_symlink_is_rejected(self):
        workspace = Path(self.tmp.name) / "workspace"
        workspace.mkdir()
        (workspace / "src").mkdir()
        outside = Path(self.tmp.name) / "outside-target"
        outside.write_text("unchanged", encoding="utf-8")
        (workspace / "src" / "app.py").symlink_to(outside)

        with self.assertRaises(SandboxValidationError):
            _write_candidate(workspace, ("src", "app.py"), "candidate")
        self.assertEqual(outside.read_text(encoding="utf-8"), "unchanged")

    def test_bwrap_configuration_requires_network_pid_user_and_filesystem_isolation(self):
        workspace = Path(self.tmp.name) / "workspace"
        workspace.mkdir()
        with patch("sentinel_core.remediation_sandbox._resolve_binary", side_effect=self._runtime):
            argv = _build_bwrap_argv(workspace, ["/usr/bin/python3", "--version"], 20)

        for required in (
            "--unshare-user", "--disable-userns", "--unshare-ipc", "--unshare-pid",
            "--unshare-net", "--unshare-uts", "--die-with-parent", "--new-session",
            "--cap-drop", "ALL", "--ro-bind", "/usr", "--tmpfs", "/tmp",
            "--clearenv", "--chdir", "/workspace", "--bind", str(workspace), "/workspace",
        ):
            self.assertIn(required, argv)
        self.assertNotIn("/", argv[argv.index("--ro-bind") + 1:])

    def test_timeout_kills_the_entire_host_process_group(self):
        workspace = Path(self.tmp.name) / "workspace"
        workspace.mkdir()
        process = _FakeProcess(returncode=-signal.SIGKILL, timeout=True)
        with patch("sentinel_core.remediation_sandbox._build_bwrap_argv", return_value=["bwrap"]):
            with patch("sentinel_core.remediation_sandbox.subprocess.Popen", return_value=process):
                with patch("sentinel_core.remediation_sandbox.os.killpg") as killpg:
                    result = _run_one(workspace, ["/usr/bin/python3"], 0, 1)
        self.assertEqual(result["status"], "timeout")
        killpg.assert_called_once_with(process.pid, signal.SIGKILL)

    def test_output_capture_is_bounded(self):
        workspace = Path(self.tmp.name) / "workspace"
        workspace.mkdir()
        process = _FakeProcess(stdout=b"x" * (MAX_CAPTURE_BYTES * 5))
        with patch("sentinel_core.remediation_sandbox._build_bwrap_argv", return_value=["bwrap"]):
            with patch("sentinel_core.remediation_sandbox.subprocess.Popen", return_value=process):
                result = _run_one(workspace, ["/usr/bin/python3"], 0, 5)
        self.assertEqual(len(result["stdout"].encode("utf-8")), MAX_CAPTURE_BYTES)

    def test_missing_bubblewrap_fails_closed_without_host_execution(self):
        with patch("sentinel_core.remediation_sandbox.platform.system", return_value="Linux"):
            with patch(
                "sentinel_core.remediation_sandbox._resolve_binary",
                side_effect=lambda name: (_ for _ in ()).throw(SandboxValidationError("bwrap unavailable"))
                if name == "bwrap" else self._runtime(name),
            ):
                with patch("sentinel_core.remediation_sandbox.subprocess.Popen") as spawn:
                    with self.assertRaisesRegex(SandboxValidationError, "bwrap unavailable"):
                        run_remediation_sandbox(
                            self.root, "src/app.py", "candidate", [["python3", "--version"]]
                        )
        spawn.assert_not_called()

    def test_non_linux_platform_fails_closed(self):
        with patch("sentinel_core.remediation_sandbox.platform.system", return_value="Windows"):
            with self.assertRaisesRegex(SandboxValidationError, "requires Linux"):
                run_remediation_sandbox(
                    self.root, "src/app.py", "candidate", [["python3", "--version"]]
                )

    @unittest.skipUnless(platform.system() == "Linux" and shutil.which("bwrap"),
                         "Bubblewrap is not installed on this host")
    def test_live_bubblewrap_hides_host_paths_and_network(self):
        outside = Path(self.tmp.name) / "host-only-secret.txt"
        outside.write_text("host secret", encoding="utf-8")
        code = (
            "import os,socket\n"
            f"assert not os.path.exists({str(outside)!r})\n"
            "assert not os.path.exists('/etc/shadow')\n"
            "assert not os.path.exists('/root')\n"
            "assert os.path.exists('/workspace/src/app.py')\n"
            "s=socket.socket()\n"
            "try:\n"
            " s.connect(('1.1.1.1',53))\n"
            " raise AssertionError('network unexpectedly available')\n"
            "except OSError:\n"
            " pass\n"
        )
        with patch("sentinel_core.remediation_sandbox.platform.system", return_value="Linux"):
            result = run_remediation_sandbox(
                self.root, "src/app.py", "candidate\n", [["python3", "-c", code]],
                timeout_seconds=15,
            )
        self.assertEqual(result["status"], "pass", result["commands"])
        self.assertTrue(result["network_isolated"])

    @unittest.skipUnless(platform.system() == "Linux" and shutil.which("bwrap"),
                         "Bubblewrap is not installed on this host")
    def test_live_bubblewrap_timeout_is_reported(self):
        code = "import subprocess,sys,time; subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); time.sleep(30)"
        with patch("sentinel_core.remediation_sandbox.platform.system", return_value="Linux"):
            result = run_remediation_sandbox(
                self.root, "src/app.py", "candidate\n", [["python3", "-c", code]],
                timeout_seconds=1,
            )
        self.assertEqual(result["commands"][0]["status"], "timeout")


if __name__ == "__main__":
    unittest.main()
