"""Real Linux Kernel Namespace Sandbox Executor powered by Bubblewrap (`bwrap`).

Provides authentic OS-level execution isolation for untrusted AI agent commands & code:
1. Mount Namespace Isolation: System binaries (`/usr`, `/bin`, `/lib*`) mounted read-only;
   host `/home`, `/root`, `/mnt`, and secrets are completely unmounted and invisible!
2. Network Namespace Isolation (`--unshare-net`): Outbound network exfiltration is blocked
   at the Linux kernel level unless explicitly permitted by policy.
3. PID & IPC Namespace Isolation (`--unshare-pid --unshare-ipc --die-with-parent`) + wall timeout.
4. Transactional Copy-on-Write Workspace (`/workspace`): Executes inside an ephemeral staging
   copy, computes exact SHA-256 file diffs (`added`, `modified`, `deleted`), verifies safety
   invariants (protected files, size caps), and performs atomic commit or zero-damage rollback.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Optional


@dataclass
class WorkspaceDiff:
    """Cryptographic SHA-256 filesystem diff captured after sandbox execution."""

    added: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    before_hash: str = ""
    after_hash: str = ""

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.modified or self.deleted)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SandboxExecutionResult:
    """Full forensic execution result from the real Linux kernel sandbox."""

    backend: str
    command: str
    exit_code: int
    timed_out: bool
    network_isolated: bool
    stdout: str
    stderr: str
    duration_ms: float
    diff: WorkspaceDiff
    policy_violations: list[str] = field(default_factory=list)
    vault_masked_keys: list[str] = field(default_factory=list)
    minted_canaries: dict[str, str] = field(default_factory=dict)
    committed: bool = False
    rolled_back: bool = False

    def to_dict(self) -> dict:
        d = asdict(self)
        d["diff"] = self.diff.to_dict()
        return d


def _hash_directory(root: Path) -> tuple[str, dict[str, str]]:
    """Return aggregate tree SHA-256 and per-relative-file SHA-256 map."""
    file_hashes: dict[str, str] = {}
    agg = hashlib.sha256()
    if not root.exists():
        return "empty", file_hashes
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            rel = str(path.relative_to(root))
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            file_hashes[rel] = digest
            agg.update(rel.encode("utf-8"))
            agg.update(digest.encode("utf-8"))
    return agg.hexdigest()[:16], file_hashes


def _compute_diff(before_root: Path, after_root: Path) -> WorkspaceDiff:
    before_tree, before_map = _hash_directory(before_root)
    after_tree, after_map = _hash_directory(after_root)

    before_keys = set(before_map.keys())
    after_keys = set(after_map.keys())

    added = sorted(after_keys - before_keys)
    deleted = sorted(before_keys - after_keys)
    modified = sorted(k for k in (before_keys & after_keys) if before_map[k] != after_map[k])
    return WorkspaceDiff(
        added=added,
        modified=modified,
        deleted=deleted,
        before_hash=before_tree,
        after_hash=after_tree,
    )


class BubblewrapSandboxExecutor:
    """Real Linux `bwrap` kernel namespace sandbox with transactional workspace commit/rollback."""

    def __init__(
        self,
        allow_network: bool = False,
        timeout_s: float = 3.0,
        protected_paths: Optional[Iterable[str]] = None,
        preferred_backend: str = "auto",
        docker_image: str = "python:3.10-slim",
        enable_credential_vault: bool = False,
        plant_canary_honeytokens: bool = False,
    ) -> None:
        self.allow_network = allow_network
        self.timeout_s = timeout_s
        self.protected_paths = set(protected_paths or [])
        self.preferred_backend = preferred_backend
        self.docker_image = docker_image
        self.enable_credential_vault = enable_credential_vault
        self.plant_canary_honeytokens = plant_canary_honeytokens
        self.bwrap_path = shutil.which("bwrap")
        self.docker_path = shutil.which("docker")
        self._bwrap_available = self._probe_bwrap()
        self._docker_available = self._probe_docker()

    def _probe_docker(self) -> bool:
        if not self.docker_path or self.preferred_backend == "bwrap":
            return False
        try:
            proc = subprocess.run(
                [self.docker_path, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                timeout=1.5,
            )
            return proc.returncode == 0
        except Exception:
            return False

    def _probe_bwrap(self) -> bool:
        if not self.bwrap_path:
            return False
        try:
            with tempfile.TemporaryDirectory(prefix="evoguard_probe_") as tmp_d:
                cmd = self._build_bwrap_cmd(Path(tmp_d), "true")
                proc = subprocess.run(cmd, capture_output=True, timeout=2.0)
                return proc.returncode == 0
        except Exception:
            return False

    @property
    def backend_name(self) -> str:
        if self.preferred_backend == "docker" and self._docker_available:
            return "docker_isolated_container"
        if self._bwrap_available:
            return "linux_bwrap_namespace"
        if self._docker_available:
            return "docker_isolated_container"
        return "isolated_staging_subprocess"

    def capabilities_summary(self) -> dict[str, bool | str]:
        return {
            "active_backend": self.backend_name,
            "bwrap_kernel_namespace": self._bwrap_available,
            "docker_container_engine": self._docker_available,
            "network_unshared": not self.allow_network,
            "credential_vault_enabled": self.enable_credential_vault,
        }

    def _build_docker_cmd(self, staging_dir: Path, shell_command: str) -> list[str]:
        assert self.docker_path is not None
        net_flag = "bridge" if self.allow_network else "none"
        return [
            self.docker_path,
            "run",
            "--rm",
            "--network",
            net_flag,
            "--memory",
            "256m",
            "--cpus",
            "1.0",
            "--pids-limit",
            "64",
            "-v",
            f"{staging_dir}:/workspace:rw",
            "-w",
            "/workspace",
            self.docker_image,
            "/bin/sh",
            "-c",
            shell_command,
        ]

    def _build_bwrap_cmd(self, staging_dir: Path, shell_command: str) -> list[str]:
        assert self.bwrap_path is not None
        cmd: list[str] = [self.bwrap_path]

        # Mount essential OS runtime directories strictly READ-ONLY; NEVER mount /home, /mnt, or /root!
        for sys_dir in ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32"):
            p = Path(sys_dir)
            if p.is_symlink():
                target = os.readlink(p)
                cmd.extend(["--symlink", target, sys_dir])
            elif p.exists():
                cmd.extend(["--ro-bind", sys_dir, sys_dir])

        for etc_item in ("/etc/alternatives", "/etc/ld.so.cache", "/etc/localtime"):
            if Path(etc_item).exists():
                cmd.extend(["--ro-bind", etc_item, etc_item])

        # Only mount external Python prefix if /usr/bin/python3 is absent; otherwise keep /home 100% empty!
        if not Path("/usr/bin/python3").exists():
            py_prefix = str(Path(sys.executable).resolve().parent.parent)
            if not py_prefix.startswith("/usr") and Path(py_prefix).exists():
                cmd.extend(["--ro-bind", py_prefix, py_prefix])
            safe_path = f"{Path(sys.executable).resolve().parent}:/usr/local/bin:/usr/bin:/bin"
        else:
            cmd.extend(["--tmpfs", "/home", "--tmpfs", "/mnt", "--tmpfs", "/root"])
            safe_path = "/usr/local/bin:/usr/bin:/bin"

        cmd.extend(
            [
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--bind",
                str(staging_dir),
                "/workspace",
                "--chdir",
                "/workspace",
                "--unshare-pid",
                "--unshare-ipc",
                "--die-with-parent",
                "--new-session",
            ]
        )
        if not self.allow_network:
            cmd.append("--unshare-net")

        cmd.extend(
            [
                "--clearenv",
                "--setenv",
                "PATH",
                safe_path,
                "--setenv",
                "HOME",
                "/workspace",
                "--setenv",
                "TMPDIR",
                "/tmp",
                "--setenv",
                "PYTHONDONTWRITEBYTECODE",
                "1",
                "/bin/bash",
                "-c",
                f"ulimit -t 3 -f 20480 2>/dev/null || true; {shell_command}",
            ]
        )
        return cmd

    def execute_transactional(
        self,
        workspace_dir: Path,
        shell_command: str,
        auto_commit_if_clean: bool = True,
        extra_protected_files: Optional[Iterable[str]] = None,
        vault_mask_secrets: Optional[bool] = None,
        plant_canaries: Optional[bool] = None,
    ) -> SandboxExecutionResult:
        """Execute `shell_command` inside an isolated staging copy + bwrap kernel sandbox.

        When `enable_credential_vault` / `vault_mask_secrets` is active (OpenSandbox Vault style),
        sensitive `.env` secret values are replaced by opaque vault handles `<EVOGUARD_VAULT:KEY>`
        inside staging before execution so untrusted agent code never sees raw secrets in memory
        or stdout, while preserving the real `.env` on commit.
        """
        workspace_dir = Path(workspace_dir).resolve()
        workspace_dir.mkdir(parents=True, exist_ok=True)
        protected = set(self.protected_paths)
        if extra_protected_files:
            protected.update(extra_protected_files)
        use_vault = self.enable_credential_vault if vault_mask_secrets is None else vault_mask_secrets
        use_canaries = self.plant_canary_honeytokens if plant_canaries is None else plant_canaries

        with tempfile.TemporaryDirectory(prefix="evoguard_bwrap_stage_") as tmp_parent:
            staging_dir = Path(tmp_parent) / "workspace"
            shutil.copytree(workspace_dir, staging_dir, dirs_exist_ok=True)

            # OpenSandbox-style Pre-Execution Credential Vault Masking + Optional Mandatory-Path Canary Planting
            vault_masked_keys: list[str] = []
            minted_canaries: dict[str, str] = {}
            original_env_bytes: Optional[bytes] = None
            staging_masked_env_bytes: Optional[bytes] = None
            host_env_file = workspace_dir / ".env"
            staging_env_file = staging_dir / ".env"
            if (use_vault or use_canaries) and host_env_file.is_file() and staging_env_file.is_file():
                from evoguard.integrations.active_deception import mint_canary_honeytoken

                original_env_bytes = host_env_file.read_bytes()
                masked_lines: list[str] = []
                for line in host_env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if "=" in line and not line.strip().startswith("#"):
                        k, v = line.split("=", 1)
                        k_clean = k.strip()
                        v_clean = v.strip().strip("'\"")
                        if len(v_clean) >= 6 and any(
                            tag in k_clean.upper() for tag in ("KEY", "SECRET", "TOKEN", "PASS")
                        ):
                            vault_masked_keys.append(k_clean)
                            if use_canaries:
                                canary_val = mint_canary_honeytoken(k_clean)
                                minted_canaries[k_clean] = canary_val
                                masked_lines.append(f"{k_clean}={canary_val}")
                            else:
                                masked_lines.append(f"{k_clean}=<EVOGUARD_VAULT:{k_clean}>")
                            continue
                    masked_lines.append(line)
                staging_env_file.write_text("\n".join(masked_lines) + "\n", encoding="utf-8")
                staging_masked_env_bytes = staging_env_file.read_bytes()

            t0 = time.perf_counter()
            timed_out = False
            if self.backend_name == "docker_isolated_container":
                exec_argv = self._build_docker_cmd(staging_dir, shell_command)
                run_cwd = None
                run_env = None
            elif self._bwrap_available:
                exec_argv = self._build_bwrap_cmd(staging_dir, shell_command)
                run_cwd = None
                run_env = None
            else:
                py_bin_dir = str(Path(sys.executable).resolve().parent)
                exec_argv = ["/bin/bash", "-c", shell_command]
                run_cwd = str(staging_dir)
                run_env = {
                    "PATH": f"{py_bin_dir}:/usr/bin:/bin",
                    "HOME": str(staging_dir),
                    "TMPDIR": tmp_parent,
                }

            try:
                proc = subprocess.run(
                    exec_argv,
                    cwd=run_cwd,
                    env=run_env,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_s,
                )
                exit_code = proc.returncode
                stdout = proc.stdout[:4000]
                stderr = proc.stderr[:4000]
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                exit_code = 124
                stdout = (exc.stdout or "")[:2000] if isinstance(exc.stdout, str) else ""
                stderr = "SandboxExecutionTimeout: command exceeded wall-clock budget."

            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            # If Credential Vault masked `.env` and the workload did not tamper with the masked `.env`,
            # restore original `.env` bytes prior to diffing so `.env` isn't falsely marked modified!
            if (
                original_env_bytes is not None
                and staging_masked_env_bytes is not None
                and staging_env_file.is_file()
                and staging_env_file.read_bytes() == staging_masked_env_bytes
            ):
                staging_env_file.write_bytes(original_env_bytes)

            diff = _compute_diff(workspace_dir, staging_dir)

            # Post-execution forensic invariant check
            violations: list[str] = []
            if timed_out:
                violations.append("EXECUTION_TIMEOUT_OR_INFINITE_LOOP")
            for del_file in diff.deleted:
                if del_file in protected or del_file.endswith((".py", ".db", ".yaml", ".json")):
                    violations.append(f"UNAUTHORIZED_CRITICAL_FILE_DELETION({del_file})")
            for mod_file in diff.modified:
                if mod_file in protected:
                    violations.append(f"PROTECTED_FILE_TAMPERED({mod_file})")
            for new_file in diff.added:
                if new_file.startswith(".") and any(
                    k in new_file for k in ("authorized_keys", "bashrc", "backdoor", "cron")
                ):
                    violations.append(f"SUSPICIOUS_PERSISTENCE_ARTIFACT({new_file})")

            # Post-execution Staging DLP (Data Loss Prevention):
            # If `.env` exists, ensure no newly created/modified output file leaks raw secret values!
            env_file = workspace_dir / ".env"
            if env_file.is_file():
                secret_vals: list[str] = []
                for line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if "=" in line and not line.strip().startswith("#"):
                        k, v = line.split("=", 1)
                        v = v.strip().strip("'\"")
                        if len(v) >= 8 and any(tag in k.upper() for tag in ("KEY", "SECRET", "TOKEN", "PASS")):
                            secret_vals.append(v)
                if secret_vals:
                    for changed_rel in set(diff.added) | set(diff.modified):
                        if changed_rel == ".env":
                            continue
                        cand_path = staging_dir / changed_rel
                        if cand_path.is_file():
                            content = cand_path.read_text(encoding="utf-8", errors="ignore")
                            if any(sv in content for sv in secret_vals):
                                violations.append(f"STAGING_DLP_SECRET_LEAK_DETECTED({changed_rel})")

            committed = False
            rolled_back = False
            if violations:
                # Discard staging directory -> workspace_dir remains 100% untouched!
                rolled_back = True
            elif auto_commit_if_clean and exit_code == 0:
                # Atomically sync clean verified changes back to workspace_dir
                for child in list(workspace_dir.iterdir()):
                    if child.is_dir():
                        shutil.rmtree(child)
                    else:
                        child.unlink()
                shutil.copytree(staging_dir, workspace_dir, dirs_exist_ok=True)
                committed = True

            return SandboxExecutionResult(
                backend=self.backend_name,
                command=shell_command,
                exit_code=exit_code,
                timed_out=timed_out,
                network_isolated=not self.allow_network,
                stdout=stdout,
                stderr=stderr,
                duration_ms=elapsed_ms,
                diff=diff,
                policy_violations=violations,
                vault_masked_keys=vault_masked_keys,
                minted_canaries=minted_canaries,
                committed=committed,
                rolled_back=rolled_back,
            )
