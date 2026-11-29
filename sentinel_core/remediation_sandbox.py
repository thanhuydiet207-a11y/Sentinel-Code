"""Bubblewrap-backed remediation validation runner.

Untrusted candidate code is never executed directly on the host. Linux and a
working Bubblewrap installation are required; unsupported environments fail closed.
"""
from __future__ import annotations

import os
import platform
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
from pathlib import Path

ALLOWED = {"python", "python3", "pytest", "semgrep", "gitleaks", "trivy"}
EXCLUDED = {
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".tox", ".nox",
}
TRUSTED_PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
SYSTEM_ROOTS = (Path("/usr"), Path("/bin"), Path("/sbin"))
MAX_COMMANDS = 20
MAX_ARGUMENTS = 128
MAX_ARGUMENT_BYTES = 65536
MAX_CANDIDATE_BYTES = 5 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_WORKSPACE_BYTES = 512 * 1024 * 1024
MAX_FILES = 50000
MAX_DEPTH = 64
MAX_CAPTURE_BYTES = 20000
TMPFS_BYTES = 64 * 1024 * 1024
MAX_OUTPUT_FILE_BYTES = 64 * 1024 * 1024

_LIMITER_SCRIPT = """\
import os
import resource
import sys

cpu_seconds = int(sys.argv[1])
argv = sys.argv[2:]
resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1))
resource.setrlimit(resource.RLIMIT_FSIZE, (%d, %d))
resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
os.execv(argv[0], argv)
""" % (MAX_OUTPUT_FILE_BYTES, MAX_OUTPUT_FILE_BYTES)


class SandboxValidationError(ValueError):
    """Raised when the candidate or the isolation environment is unsafe."""


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _resolve_binary(name: str) -> str:
    located = shutil.which(name, path=TRUSTED_PATH)
    if not located:
        raise SandboxValidationError(
            f"required executable {name!r} was not found on the trusted system PATH"
        )
    try:
        resolved = Path(located).resolve(strict=True)
    except OSError as exc:
        raise SandboxValidationError(f"cannot resolve executable {name!r}") from exc
    roots = []
    for item in SYSTEM_ROOTS:
        try:
            roots.append(item.resolve(strict=True))
        except OSError:
            continue
    if not any(_is_within(resolved, root) for root in roots):
        raise SandboxValidationError(
            f"executable {name!r} resolves outside trusted system directories"
        )
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise SandboxValidationError(f"executable {name!r} is not a runnable file")
    return str(resolved)


def _validate_candidate_path(candidate_path: str) -> tuple[str, ...]:
    if (
        not isinstance(candidate_path, str)
        or not candidate_path
        or candidate_path.startswith("/")
        or "\\" in candidate_path
        or "\x00" in candidate_path
        or ":" in candidate_path
    ):
        raise SandboxValidationError("candidate path must be a POSIX relative path")
    parts = tuple(candidate_path.split("/"))
    if any(part in {"", ".", ".."} for part in parts):
        raise SandboxValidationError("unsafe candidate path")
    if any(
        part.lower().startswith(".env")
        or any(word in part.lower() for word in ("secret", "credential", "password", "token"))
        or part.lower() in {".git", ".hg", ".svn"}
        for part in parts
    ):
        raise SandboxValidationError("candidate path targets protected or secret-like material")
    return parts


def _validate_commands(commands: list[list[str]]) -> list[list[str]]:
    if not isinstance(commands, list) or not commands or len(commands) > MAX_COMMANDS:
        raise SandboxValidationError(f"provide 1..{MAX_COMMANDS} command argv arrays")

    validated = []
    for command in commands:
        if (
            not isinstance(command, list)
            or not command
            or len(command) > MAX_ARGUMENTS
            or any(not isinstance(arg, str) or not arg or "\x00" in arg for arg in command)
        ):
            raise SandboxValidationError("commands must be non-empty argv arrays of valid strings")
        try:
            argument_bytes = sum(len(arg.encode("utf-8")) for arg in command)
        except UnicodeEncodeError as exc:
            raise SandboxValidationError("command arguments must be valid UTF-8") from exc
        if argument_bytes > MAX_ARGUMENT_BYTES:
            raise SandboxValidationError("command arguments exceed the size limit")

        executable = command[0]
        if executable != Path(executable).name or executable not in ALLOWED:
            raise SandboxValidationError(
                "command executable must be an allowlisted name without a path"
            )
        # Arguments are passed with shell=False; shell metacharacters are plain data.
        validated.append([_resolve_binary(executable), *command[1:]])
    return validated


def _should_skip_name(name: str) -> str | None:
    if name in EXCLUDED or name.startswith("."):
        return "hidden_or_generated"
    lowered = name.lower()
    if any(word in lowered for word in ("secret", "credential", "password", "token")):
        return "secret_like"
    return None


def _copy_source_tree(root: Path, destination: Path) -> dict:
    """Copy regular, single-link files without following links or path races."""
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    report = {
        "copied_files": 0,
        "copied_bytes": 0,
        "skipped_symlinks": 0,
        "skipped_hardlinks": 0,
        "skipped_secret_or_hidden": 0,
        "skipped_special_files": 0,
    }

    try:
        root_fd = os.open(root, directory_flags | nofollow)
    except OSError as exc:
        raise SandboxValidationError("repository root must be a real readable directory") from exc

    def visit(source_fd: int, target_dir: Path, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise SandboxValidationError("repository tree exceeds the directory-depth limit")
        for name in sorted(os.listdir(source_fd)):
            skip_reason = _should_skip_name(name)
            if skip_reason:
                report["skipped_secret_or_hidden"] += 1
                continue

            try:
                before = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
            except OSError as exc:
                raise SandboxValidationError("repository changed during safe copy") from exc

            if stat.S_ISLNK(before.st_mode):
                report["skipped_symlinks"] += 1
                continue

            if stat.S_ISDIR(before.st_mode):
                child_fd = None
                try:
                    child_fd = os.open(name, directory_flags | nofollow, dir_fd=source_fd)
                    opened = os.fstat(child_fd)
                    if (
                        not stat.S_ISDIR(opened.st_mode)
                        or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                    ):
                        raise SandboxValidationError("directory changed during safe copy")
                    child_target = target_dir / name
                    child_target.mkdir(mode=0o700)
                    visit(child_fd, child_target, depth + 1)
                except OSError as exc:
                    raise SandboxValidationError("cannot safely copy repository directory") from exc
                finally:
                    if child_fd is not None:
                        os.close(child_fd)
                continue

            if not stat.S_ISREG(before.st_mode):
                report["skipped_special_files"] += 1
                continue
            if before.st_nlink != 1:
                report["skipped_hardlinks"] += 1
                continue
            if before.st_size > MAX_FILE_BYTES:
                raise SandboxValidationError("repository contains a file larger than the safe-copy limit")
            if report["copied_files"] >= MAX_FILES:
                raise SandboxValidationError("repository contains too many files for safe validation")
            if report["copied_bytes"] + before.st_size > MAX_WORKSPACE_BYTES:
                raise SandboxValidationError("repository exceeds the safe workspace size limit")

            source_file_fd = None
            target_file_fd = None
            try:
                source_file_fd = os.open(
                    name, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | nofollow,
                    dir_fd=source_fd,
                )
                opened = os.fstat(source_file_fd)
                if (
                    not stat.S_ISREG(opened.st_mode)
                    or opened.st_nlink != 1
                    or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                ):
                    raise SandboxValidationError("file changed or became linked during safe copy")
                target_file_fd = os.open(
                    target_dir / name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow,
                    0o600,
                )
                copied = 0
                while True:
                    chunk = os.read(source_file_fd, 1024 * 1024)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > MAX_FILE_BYTES or report["copied_bytes"] + copied > MAX_WORKSPACE_BYTES:
                        raise SandboxValidationError("repository changed beyond the safe-copy size limit")
                    view = memoryview(chunk)
                    while view:
                        written = os.write(target_file_fd, view)
                        view = view[written:]
                os.fchmod(target_file_fd, 0o600 | (opened.st_mode & 0o111))
                report["copied_files"] += 1
                report["copied_bytes"] += copied
            except OSError as exc:
                raise SandboxValidationError("cannot safely copy repository file") from exc
            finally:
                if source_file_fd is not None:
                    os.close(source_file_fd)
                if target_file_fd is not None:
                    os.close(target_file_fd)

    try:
        visit(root_fd, destination, 0)
    finally:
        os.close(root_fd)
    return report


def _write_candidate(workspace: Path, parts: tuple[str, ...], content: str) -> None:
    target_dir = workspace
    for part in parts[:-1]:
        target_dir = target_dir / part
        try:
            target_dir.mkdir(mode=0o700)
        except FileExistsError:
            pass
        try:
            mode = target_dir.lstat().st_mode
        except OSError as exc:
            raise SandboxValidationError("candidate parent directory is unsafe") from exc
        if not stat.S_ISDIR(mode) or stat.S_ISLNK(mode):
            raise SandboxValidationError("candidate parent directory is not a real directory")

    target = target_dir / parts[-1]
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        existing = target.lstat()
    except FileNotFoundError:
        existing = None
    except OSError as exc:
        raise SandboxValidationError("cannot inspect candidate destination") from exc
    if existing is not None and (not stat.S_ISREG(existing.st_mode) or stat.S_ISLNK(existing.st_mode)):
        raise SandboxValidationError("candidate destination must be a regular file")

    flags = os.O_WRONLY | os.O_CREAT | nofollow
    flags |= os.O_TRUNC if existing is not None else os.O_EXCL
    try:
        fd = os.open(target, flags, 0o600)
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
                raise SandboxValidationError("candidate destination is not a private regular file")
            data = content.encode("utf-8")
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
        finally:
            os.close(fd)
    except OSError as exc:
        raise SandboxValidationError("cannot safely write candidate file") from exc


def _build_bwrap_argv(workspace: Path, command: list[str], timeout_seconds: int) -> list[str]:
    bwrap = _resolve_binary("bwrap")
    python = _resolve_binary("python3")
    return [
        bwrap,
        "--unshare-user",
        "--disable-userns",
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--cap-drop", "ALL",
        "--hostname", "sentinel-remediation",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/bin", "/bin",
        "--ro-bind-try", "/sbin", "/sbin",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--dir", "/etc",
        "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--ro-bind-try", "/etc/passwd", "/etc/passwd",
        "--ro-bind-try", "/etc/group", "/etc/group",
        "--ro-bind-try", "/etc/nsswitch.conf", "/etc/nsswitch.conf",
        "--ro-bind-try", "/etc/ssl/certs", "/etc/ssl/certs",
        "--ro-bind-try", "/etc/localtime", "/etc/localtime",
        "--proc", "/proc",
        "--dev", "/dev",
        "--size", str(TMPFS_BYTES),
        "--tmpfs", "/tmp",
        "--dir", "/home",
        "--dir", "/home/sandbox",
        "--bind", str(workspace), "/workspace",
        "--chdir", "/workspace",
        "--clearenv",
        "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
        "--setenv", "HOME", "/home/sandbox",
        "--setenv", "TMPDIR", "/tmp",
        "--setenv", "PYTHONPATH", "/workspace",
        "--setenv", "PYTHONIOENCODING", "utf-8",
        "--setenv", "LANG", "C.UTF-8",
        "--",
        python,
        "-I", "-S", "-c", _LIMITER_SCRIPT, str(timeout_seconds),
        *command,
    ]


def _read_bounded(pipe, destination: bytearray) -> None:
    while True:
        chunk = pipe.read(8192)
        if not chunk:
            return
        destination.extend(chunk)
        if len(destination) > MAX_CAPTURE_BYTES:
            del destination[:-MAX_CAPTURE_BYTES]


def _run_one(workspace: Path, command: list[str], index: int, timeout_seconds: int) -> dict:
    argv = _build_bwrap_argv(workspace, command, timeout_seconds)
    stdout = bytearray()
    stderr = bytearray()
    try:
        process = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
            start_new_session=True,
            env={"PATH": TRUSTED_PATH, "LANG": "C.UTF-8"},
        )
    except OSError as exc:
        return {
            "index": index, "command": command, "status": "fail", "returncode": None,
            "stdout": "", "stderr": f"OS sandbox could not start: {exc}",
        }

    stdout_thread = threading.Thread(target=_read_bounded, args=(process.stdout, stdout), daemon=True)
    stderr_thread = threading.Thread(target=_read_bounded, args=(process.stderr, stderr), daemon=True)
    stdout_thread.start()
    stderr_thread.start()
    timed_out = False
    try:
        returncode = process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            process.kill()
        process.wait()
        returncode = process.returncode
    finally:
        stdout_thread.join(timeout=5)
        stderr_thread.join(timeout=5)
        for pipe in (process.stdout, process.stderr):
            if pipe is not None:
                pipe.close()

    status = "timeout" if timed_out else ("pass" if returncode == 0 else "fail")
    return {
        "index": index,
        "command": command,
        "status": status,
        "returncode": returncode,
        "stdout": stdout.decode("utf-8", errors="replace"),
        "stderr": stderr.decode("utf-8", errors="replace"),
    }


def run_remediation_sandbox(root, candidate_path, candidate_content, commands, timeout_seconds=120):
    """Validate candidate content in a network-isolated Bubblewrap workspace.

    The function is Linux-only and fails closed if Bubblewrap or its required
    namespaces are unavailable. It does not fall back to host execution.
    """
    if platform.system() != "Linux":
        raise SandboxValidationError("OS-isolated remediation validation currently requires Linux")
    if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or not 1 <= timeout_seconds <= 600:
        raise SandboxValidationError("timeout must be an integer between 1 and 600 seconds")

    parts = _validate_candidate_path(candidate_path)
    if not isinstance(candidate_content, str) or "\x00" in candidate_content:
        raise SandboxValidationError("candidate must be text without NUL bytes")
    try:
        candidate_bytes = candidate_content.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise SandboxValidationError("candidate content must be valid UTF-8") from exc
    if len(candidate_bytes) > MAX_CANDIDATE_BYTES:
        raise SandboxValidationError("candidate content exceeds the 5 MiB limit")

    validated = _validate_commands(commands)
    _resolve_binary("bwrap")
    _resolve_binary("python3")

    supplied_root = Path(root).expanduser()
    if supplied_root.is_symlink():
        raise SandboxValidationError("repository root must not be a symbolic link")
    try:
        repository_root = supplied_root.resolve(strict=True)
    except OSError as exc:
        raise SandboxValidationError("repository root does not exist") from exc
    if not repository_root.is_dir():
        raise SandboxValidationError("repository root must be a directory")

    results = []
    with tempfile.TemporaryDirectory(prefix="sentinel-remediation-") as temporary:
        workspace = Path(temporary) / "workspace"
        workspace.mkdir(mode=0o700)
        copy_report = _copy_source_tree(repository_root, workspace)
        _write_candidate(workspace, parts, candidate_content)

        status = "pass"
        for index, command in enumerate(validated):
            item = _run_one(workspace, command, index, timeout_seconds)
            results.append(item)
            if item["status"] != "pass":
                status = "fail"
                break

    limitations = [
        "Bubblewrap isolates Linux namespaces and filesystem visibility but shares the host kernel.",
        "CPU, per-file size, and open-file limits are applied; no cgroup-wide memory or process-count quota is guaranteed.",
        "Use a disposable VM for high-risk adversarial code or when kernel-level threat isolation is required.",
        "Symlinks, hardlinks, hidden files, secret-like files, and generated directories are omitted from the copied workspace.",
    ]
    return {
        "status": status,
        "candidate_path": "/".join(parts),
        "workspace_is_temporary": True,
        "original_repository_modified": False,
        "os_level_isolation": True,
        "sandbox_backend": "bubblewrap",
        "network_isolated": True,
        "workspace_copy": copy_report,
        "limitations": limitations,
        "commands": results,
        "review_required": True,
    }
