# Remediation Test Sandbox (Phase 4B)

The remediation test runner executes candidate code only inside a Linux Bubblewrap namespace sandbox. It never falls back to direct host execution.

## Requirements and fail-closed behavior

- Linux host with Bubblewrap (bwrap) installed.
- Bubblewrap must be permitted to create the required user, mount, PID, IPC, UTS, and network namespaces.
- The trusted system executable directories must contain bwrap, python3, and any requested allowlisted tool.

Install Bubblewrap on Debian/Ubuntu with:

    sudo apt-get update
    sudo apt-get install --yes bubblewrap

Windows, macOS, missing Bubblewrap, and hosts that disallow required namespaces are rejected with SandboxValidationError or a failed sandbox invocation. The runner does not use subprocess.run directly and does not fall back to host execution.

## API

    from sentinel_core.remediation_sandbox import run_remediation_sandbox

    result = run_remediation_sandbox(
        root=".",
        candidate_path="src/example.py",
        candidate_content="candidate source",
        commands=[
            ["python3", "-m", "unittest", "discover", "-s", "tests"],
            ["semgrep", "scan", "--config", "auto", "."],
        ],
        timeout_seconds=120,
    )

Executable allowlist: python, python3, pytest, semgrep, gitleaks, and trivy. Executables are resolved from a fixed system PATH; path-qualified executable names are rejected. Commands are argv arrays, never shell strings. At most 20 commands, 128 arguments per command, and 64 KiB of arguments per command are accepted. The runner stops after the first non-zero exit or timeout.

## Isolation model

Bubblewrap creates a fresh mount namespace and separate user, PID, IPC, UTS, and network namespaces. Nested user namespaces are disabled, Linux capabilities are dropped, and the process receives a new session. The network namespace is unshared and is not given host network interfaces.

The sandbox filesystem is assembled from read-only system runtime directories and a temporary writable /workspace bind mount. The host home directories, root home, repository's original path, host /run, host /var, and host /tmp are not mounted. /tmp inside the sandbox is a bounded 64 MiB tmpfs. Only a small set of non-secret runtime files are mounted from /etc; /etc/shadow and host credentials are not exposed. Environment variables are cleared and rebuilt from a small allowlist.

Repository copying uses directory file descriptors and O_NOFOLLOW when opening entries. It does not follow symbolic links, does not copy multiply-linked files, and skips hidden/generated and secret-like paths. This avoids following symlinks and reduces hard-link and check-then-open race risks. Copy limits are 64 MiB per file, 512 MiB total, 50,000 files, and 64 directory levels. Candidate content is limited to 5 MiB. Oversized or changing files fail validation rather than silently producing an incomplete workspace.

The sandbox applies per-process CPU-time, per-file size, open-file, and core-dump limits. Captured stdout and stderr are each bounded to the final 20 KiB. On wall-clock timeout, the host process group is killed; Bubblewrap's die-with-parent behavior tears down the sandbox process tree.

## Result fields

- os_level_isolation: true only for this Bubblewrap-backed path.
- sandbox_backend: bubblewrap.
- network_isolated: true.
- workspace_copy: copied byte/file counts and omitted symlink, hard-link, secret/hidden, and special-file counts.
- commands: ordered command results with pass, fail, or timeout.
- limitations: explicit remaining threat-model constraints.

The original repository is never modified. The candidate is written only to the temporary workspace, and review_required remains true.

## Security limitations

Bubblewrap provides OS namespace and filesystem isolation, but it shares the host kernel. This implementation does not promise a hardened VM boundary and does not enforce cgroup-wide memory or process-count quotas. Per-process CPU limits do not create a single aggregate CPU budget for an entire process tree. A kernel, Bubblewrap, or host-runtime vulnerability can still undermine isolation.

Use a disposable VM or separately managed container runtime with cgroup quotas for high-risk adversarial code, especially when testing patches from untrusted parties on a machine holding sensitive credentials. Do not treat a successful test result as proof that the patch is safe, and do not auto-apply or merge candidate patches.
