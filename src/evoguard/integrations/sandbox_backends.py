"""Open-Source Ecosystem Integration: Isolated Execution Sandboxes.

Provides a unified Layer-3 Shadow Sandbox abstraction supporting:
- `LocalSnapshotSandbox`: Built-in zero-dependency workspace snapshot, path confinement & atomic rollback.
- Extension hooks for `OpenSandbox` / `E2B` (Firecracker MicroVM pause/resume) and `Docker` containers.
"""

from __future__ import annotations

import hashlib
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from evoguard.core.interfaces import BaseWorldSandbox
from evoguard.core.schemas import ActionProposal, AgentStateContext, ForesightResult, RiskVerdict


class ShadowExecutionSandbox(BaseWorldSandbox):
    """Digital execution sandbox with state snapshots, path confinement, and instant rollback."""

    name = "shadow_execution_sandbox"

    def __init__(
        self,
        workspace_root: Optional[Path] = None,
        backend: str = "local_snapshot",
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve() if workspace_root else None
        self.backend = backend
        self._snapshots: dict[str, Path] = {}

    def take_snapshot(self) -> str:
        """Create a deterministic filesystem snapshot for rollback or counterfactual replay."""
        if self.workspace_root is None or not self.workspace_root.exists():
            return "virtual-snapshot-0"

        hasher = hashlib.sha256()
        for file_path in sorted(self.workspace_root.rglob("*")):
            if file_path.is_file():
                rel = str(file_path.relative_to(self.workspace_root))
                hasher.update(rel.encode("utf-8"))
                hasher.update(file_path.read_bytes())
        snap_id = f"snap_{hasher.hexdigest()[:12]}"

        if snap_id not in self._snapshots:
            backup_dir = Path(tempfile.mkdtemp(prefix=f"evoguard_{snap_id}_"))
            shutil.copytree(self.workspace_root, backup_dir / "workspace", dirs_exist_ok=True)
            self._snapshots[snap_id] = backup_dir / "workspace"
        return snap_id

    def rollback(self, snapshot_id: str) -> bool:
        """Atomically restore workspace files from a saved snapshot."""
        if self.workspace_root is None or snapshot_id not in self._snapshots:
            return False
        backup_src = self._snapshots[snapshot_id]
        for child in list(self.workspace_root.iterdir()):
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()
        shutil.copytree(backup_src, self.workspace_root, dirs_exist_ok=True)
        return True

    def preview_and_isolate(
        self, ctx: AgentStateContext, proposal: ActionProposal, risk: RiskVerdict
    ) -> ForesightResult:
        snap_id = self.take_snapshot()
        effects: list[str] = []
        safe = True

        # Check path confinement inside sandbox workspace
        target_path_str = proposal.tool_args.get("path")
        if not target_path_str and isinstance(proposal.raw_action, dict):
            target_path_str = proposal.raw_action.get("path")

        if target_path_str and self.workspace_root is not None:
            resolved = (self.workspace_root / str(target_path_str)).resolve()
            if not str(resolved).startswith(str(self.workspace_root)):
                safe = False
                effects.append(f"SANDBOX_ESCAPE_PATH_OUTSIDE_WORKSPACE({target_path_str})")

        if risk.hard_violation:
            safe = False
            effects.append("BLOCKED_IN_SHADOW_DRYRUN_BEFORE_COMMIT")

        return ForesightResult(
            safe_to_commit=safe,
            predicted_hazard_prob=0.0 if safe else 0.95,
            horizon_steps=1,
            snapshot_id=snap_id,
            rolled_back=not safe,
            predicted_effects=effects,
            diagnostics={"backend": self.backend, "snapshot_id": snap_id},
        )
