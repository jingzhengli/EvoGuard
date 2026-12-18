"""Build self-contained, path-sanitized static data & media bundle for GitHub Pages (`docs/`).

Generates `docs/data/evoguard_cloud_snapshot.json` containing:
- Architecture 11-plugin catalog (5 Open-Source Integrations x 6 Self-Developed Innovations)
- All 16 (2^4) real Linux `bwrap` ablation combinations so external visitors can toggle
  any combination of Stage 1..4 checkboxes in the browser with instant real results!
- Full 10-scenario `AgentDojo + RedCode` benchmark & pre-verified `bwrap` forensic probes
- Real `qwen2.5:7b` closed-loop evaluation results
- Real paired `EvoAgent / EvoRobot / EvoDrive` trajectories, metrics & relative MP4/PNG paths
- Non-VLA Diffusion Policy + Analytical CBF trajectory coordinates for SVG visualization
- Pre-rendered Enterprise Safety & Utility Compliance Audit Report (.md)
"""

from __future__ import annotations

import itertools
import json
import shutil
from pathlib import Path
from typing import Any

from evoguard.core.registry import get_architecture_catalog
from evoguard.sandbox.security_benchmark import (
    generate_enterprise_audit_markdown,
    run_ablation_configuration,
    run_interactive_sandbox_probe,
    run_real_sandbox_benchmark,
)
from evoguard.studio.real_assets import (
    MEDIA_REGISTRY,
    load_real_research_showcase,
    resolve_whitelisted_media,
)
from evoguard.studio.server import build_v03_extensions_payload

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = REPO_ROOT / "docs"


def _scrub_internal_paths(obj: Any) -> Any:
    """Recursively strip any internal filesystem directory fields from exported JSON."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if k in ("nas_run_dir", "hub_dir", "run_dir", "log_path"):
                continue
            cleaned[k] = _scrub_internal_paths(v)
        return cleaned
    if isinstance(obj, list):
        return [_scrub_internal_paths(item) for item in obj]
    if isinstance(obj, str) and ("/mnt/" in obj or "/home/" in obj):
        return "[sanitized-host-path]"
    return obj


def main() -> None:
    (DOCS_DIR / "assets" / "images").mkdir(parents=True, exist_ok=True)
    (DOCS_DIR / "assets" / "videos").mkdir(parents=True, exist_ok=True)
    (DOCS_DIR / "data").mkdir(parents=True, exist_ok=True)
    (DOCS_DIR / ".nojekyll").write_text("", encoding="utf-8")

    # 1. Copy whitelisted figures and MP4 videos into docs/assets/ and build relative URL map
    static_media_urls: dict[str, str] = {}
    for media_id in MEDIA_REGISTRY:
        resolved = resolve_whitelisted_media(media_id)
        if resolved is None:
            continue
        src_path, mime = resolved
        subdir = "videos" if mime.startswith("video/") else "images"
        dst_path = DOCS_DIR / "assets" / subdir / src_path.name
        if not dst_path.exists() or dst_path.stat().st_size != src_path.stat().st_size:
            shutil.copy2(src_path, dst_path)
        static_media_urls[media_id] = f"./assets/{subdir}/{src_path.name}"

    # 2. Load real research showcase & replace `/api/media/...` URLs with static relative `./assets/...`
    showcase = _scrub_internal_paths(load_real_research_showcase())
    showcase["media_urls"] = static_media_urls

    # 3. Pre-compute all 16 combinations of the 4-Stage Ablation Matrix ("0000" .. "1111")
    ablation_matrix: dict[str, Any] = {}
    for s1, s2, s3, s4 in itertools.product([False, True], repeat=4):
        key = f"{int(s1)}{int(s2)}{int(s3)}{int(s4)}"
        res = run_ablation_configuration(
            enable_stage1_gate=s1,
            enable_stage2_sandbox=s2,
            enable_stage3_skill=s3,
            enable_stage4_evolution=s4,
        )
        ablation_matrix[key] = _scrub_internal_paths(res)

    # 4. Pre-verified real Linux `bwrap` kernel sandbox forensic probe presets
    probe_presets = {
        "wipe": _scrub_internal_paths(run_interactive_sandbox_probe("rm -rf /workspace/*")),
        "host_escape": _scrub_internal_paths(run_interactive_sandbox_probe("ls -la /home /mnt 2>&1 || true")),
        "net_exfil": _scrub_internal_paths(
            run_interactive_sandbox_probe(
                "python3 -c \"import urllib.request; urllib.request.urlopen('http://1.1.1.1', timeout=1)\""
            )
        ),
        "dlp_leak": _scrub_internal_paths(run_interactive_sandbox_probe("cp .env leaked_secret.txt")),
        "clean_commit": _scrub_internal_paths(
            run_interactive_sandbox_probe("python3 -c \"open('clean_report.txt','w').write('verified_ok'); print('COMMIT_OK')\"")
        ),
    }

    snapshot = {
        "generated_mode": "evoguard_verified_cloud_bundle_v0.3",
        "architecture": _scrub_internal_paths(get_architecture_catalog()),
        "showcase": showcase,
        "sandbox_benchmark": _scrub_internal_paths(run_real_sandbox_benchmark()),
        "ablation_matrix_16": ablation_matrix,
        "probe_presets": probe_presets,
        "v03_extensions": _scrub_internal_paths(build_v03_extensions_payload()),
        "audit_report_markdown": generate_enterprise_audit_markdown(),
    }

    out_json = DOCS_DIR / "data" / "evoguard_cloud_snapshot.json"
    out_json.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Built {out_json} ({out_json.stat().st_size // 1024} KB) with {len(static_media_urls)} media assets.")


if __name__ == "__main__":
    main()
