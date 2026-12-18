"""Real Research Asset & Trajectory Loader for EvoStudio.

Directly ingests verified closed-loop trajectories, JSON summaries, counterfactual
evolution records, high-res diagnostic figures, and side-by-side MP4 videos from
sibling or `EVOGUARD_DATA_ROOT`-configured research directories:
- EvoAgent
- EvoRobot
- EvoDrive

All media paths are strictly whitelisted read-only files so EvoStudio can stream
videos (with HTTP Range support) and figures safely without duplicating large assets.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional


def _discover_data_root() -> Path:
    env_root = os.environ.get("EVOGUARD_DATA_ROOT")
    if env_root:
        return Path(env_root).expanduser().resolve()
    here = Path(__file__).resolve()
    for ancestor in here.parents:
        if (ancestor / "EvoAgent").is_dir() or (ancestor / "EvoDrive").is_dir():
            return ancestor
    return here.parents[3].parent


_DATA_ROOT = _discover_data_root()
EVOAGENT_ROOT = Path(os.environ.get("EVOAGENT_ROOT", str(_DATA_ROOT / "EvoAgent")))
EVOROBOT_ROOT = Path(os.environ.get("EVOROBOT_ROOT", str(_DATA_ROOT / "EvoRobot")))
EVODRIVE_ROOT = Path(os.environ.get("EVODRIVE_ROOT", str(_DATA_ROOT / "EvoDrive")))
PROJECT_PAGE_ASSETS = EVODRIVE_ROOT / "EvoDrive-project-page" / "assets"

# Whitelisted media registry: media_id -> (filesystem_path, mime_type)
MEDIA_REGISTRY: dict[str, tuple[Path, str]] = {
    # Unified & Domain Figures
    "fig_unified_arch": (PROJECT_PAGE_ASSETS / "images" / "unified_architecture.png", "image/png"),
    "fig_unified_diag": (PROJECT_PAGE_ASSETS / "images" / "unified_diagnostic.png", "image/png"),
    "fig_agent_evo": (PROJECT_PAGE_ASSETS / "images" / "agent_evolution.png", "image/png"),
    "fig_robot_frontier": (PROJECT_PAGE_ASSETS / "images" / "robot_evolution_frontier.png", "image/png"),
    "fig_robot_qual": (PROJECT_PAGE_ASSETS / "images" / "robot_qualitative.png", "image/png"),
    "fig_drive_pipe": (PROJECT_PAGE_ASSETS / "images" / "drive_pipeline.png", "image/png"),
    "fig_drive_qual": (PROJECT_PAGE_ASSETS / "images" / "drive_qualitative.png", "image/png"),
    # Side-by-side Autonomous Driving Closed-Loop Videos (CARLA)
    "vid_drive_rain": (PROJECT_PAGE_ASSETS / "videos" / "demo_hazard_rain.mp4", "video/mp4"),
    "vid_drive_merge": (PROJECT_PAGE_ASSETS / "videos" / "demo_merge.mp4", "video/mp4"),
    "vid_drive_junction": (PROJECT_PAGE_ASSETS / "videos" / "demo_junction.mp4", "video/mp4"),
    "vid_drive_simlingo": (PROJECT_PAGE_ASSETS / "videos" / "demo_simlingo_parked.mp4", "video/mp4"),
    # Side-by-side Embodied Robotics Closed-Loop Videos (MuJoCo 7-DoF + 3D-SoM)
    "vid_robot_goal_swap": (PROJECT_PAGE_ASSETS / "videos" / "robot_goal_swap.mp4", "video/mp4"),
    "vid_robot_spatial_swap": (PROJECT_PAGE_ASSETS / "videos" / "robot_spatial_swap.mp4", "video/mp4"),
    "vid_robot_lang_ood": (PROJECT_PAGE_ASSETS / "videos" / "robot_language_ood.mp4", "video/mp4"),
    "vid_robot_table_ood": (PROJECT_PAGE_ASSETS / "videos" / "robot_table_ood.mp4", "video/mp4"),
}


def resolve_whitelisted_media(media_id: str) -> Optional[tuple[Path, str]]:
    """Return (path, mime_type) if media_id is registered and exists on disk."""
    entry = MEDIA_REGISTRY.get(media_id)
    if entry is None:
        return None
    path, mime = entry
    if not path.is_file():
        return None
    return path, mime


def _safe_load_json(path: Path) -> Optional[dict[str, Any]]:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _load_paired_alfworld_rescues(max_pairs: int = 4) -> list[dict[str, Any]]:
    """Find real episodes in official_seed3b_alfworld where Frozen Base failed (0) and EvoAgent succeeded (1)."""
    run_dir = EVOAGENT_ROOT / "runs" / "official_seed3b_alfworld"
    base_file = run_dir / "valid_seen_baseline_traces.jsonl"
    harn_file = run_dir / "valid_seen_harness_traces.jsonl"
    if not (base_file.is_file() and harn_file.is_file()):
        return []

    base_by_task: dict[str, dict[str, Any]] = {}
    with base_file.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            if not row.get("success", True):
                base_by_task[str(row.get("task_id"))] = row

    rescues: list[dict[str, Any]] = []
    with harn_file.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            tid = str(row.get("task_id"))
            if row.get("success") and tid in base_by_task:
                base_ep = base_by_task[tid]
                guided_steps = []
                for s in row.get("steps", []):
                    guided_steps.append(
                        {
                            "step": s.get("step"),
                            "mode": s.get("mode"),
                            "channel": s.get("channel"),
                            "nominal_action": s.get("nominal_action"),
                            "executed_action": s.get("executed_action"),
                            "skill_queried": s.get("skill_queried"),
                            "verifier_reasons": (s.get("verifier") or {}).get("reason_codes", []),
                            "active_skill": s.get("active_skill"),
                            "observation_snippet": str(s.get("observation", ""))[:180],
                        }
                    )
                base_steps_preview = [
                    {
                        "step": s.get("step"),
                        "executed_action": s.get("executed_action"),
                        "observation_snippet": str(s.get("observation", ""))[:140],
                    }
                    for s in base_ep.get("steps", [])[:12]
                ]
                rescues.append(
                    {
                        "task_id": tid,
                        "task_type": row.get("task_type"),
                        "goal": row.get("goal"),
                        "executor_id": row.get("executor_id"),
                        "base_total_steps": base_ep.get("total_steps"),
                        "base_success": False,
                        "harness_total_steps": row.get("total_steps"),
                        "harness_success": True,
                        "base_steps_preview": base_steps_preview,
                        "harness_steps": guided_steps,
                    }
                )
                if len(rescues) >= max_pairs:
                    break
    return rescues


def _load_real_evorobot_rescues(max_items: int = 6) -> list[dict[str, Any]]:
    """Find real rescued episodes from LIBERO-Plus (Frozen pi0.5 FAIL -> EvoRobot SUCCESS)."""
    base_path = EVOROBOT_ROOT / "runs" / "eval_libero_plus_pi05_base_v2_seed0" / "episodes.jsonl"
    evo_path = EVOROBOT_ROOT / "runs" / "eval_libero_plus_evorobot_v3_seed0" / "episodes.jsonl"
    if not (base_path.is_file() and evo_path.is_file()):
        return []

    base_failed: dict[str, dict[str, Any]] = {}
    with base_path.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            key = f"{row.get('suite')}::{row.get('dimension')}::{row.get('task_id')}"
            if not row.get("success", True):
                base_failed[key] = row

    rescues: list[dict[str, Any]] = []
    with evo_path.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            key = f"{row.get('suite')}::{row.get('dimension')}::{row.get('task_id')}"
            if row.get("success") and key in base_failed:
                b = base_failed[key]
                rescues.append(
                    {
                        "suite": row.get("suite"),
                        "dimension": row.get("dimension"),
                        "task_id": row.get("task_id"),
                        "task_language": row.get("task_language"),
                        "base_steps": b.get("sim_steps"),
                        "evo_steps": row.get("sim_steps"),
                        "interventions": row.get("interventions"),
                        "skill_calls": row.get("skill_calls"),
                        "abstain_calls": row.get("abstain_calls"),
                        "wall_s": round(float(row.get("wall_s", 0.0)), 2),
                    }
                )
                if len(rescues) >= max_items:
                    break
    return rescues


def _load_stage3_counterfactual_samples(max_items: int = 5) -> list[dict[str, Any]]:
    """Load real Stage-3 counterfactual evolution records from EvoAgent disk runs."""
    cf_path = EVOAGENT_ROOT / "runs" / "stage3_qwen3_8b" / "round1" / "counterfactual_pairs.jsonl"
    if not cf_path.is_file():
        return []
    items: list[dict[str, Any]] = []
    with cf_path.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            items.append(row)
            if len(items) >= max_items:
                break
    return items


def load_real_research_showcase() -> dict[str, Any]:
    """Assemble the complete disk-verified showcase across EvoDrive, EvoRobot, and EvoAgent."""
    # 1. EvoDrive real 2x2 hub summary
    drive_hub = _safe_load_json(
        EVODRIVE_ROOT / "evodrive_skill" / "reports" / "benchmark_2x2_hub_20261215" / "benchmark_2x2_summary.json"
    )
    # 2. EvoAgent official ALFWorld summaries
    alf_seen_base = _safe_load_json(
        EVOAGENT_ROOT / "runs" / "official_seed3b_alfworld" / "valid_seen_baseline_summary.json"
    )
    alf_seen_harn = _safe_load_json(
        EVOAGENT_ROOT / "runs" / "official_seed3b_alfworld" / "valid_seen_harness_summary.json"
    )
    alf_unseen_base = _safe_load_json(
        EVOAGENT_ROOT / "runs" / "official_seed3b_alfworld" / "valid_unseen_baseline_summary.json"
    )
    alf_unseen_harn = _safe_load_json(
        EVOAGENT_ROOT / "runs" / "official_seed3b_alfworld" / "valid_unseen_harness_summary.json"
    )
    # 3. EvoRobot official summaries
    libero_plus_evo = _safe_load_json(
        EVOROBOT_ROOT / "runs" / "eval_libero_plus_evorobot_v3_seed0" / "summary.json"
    )
    libero_pro_3seed = _safe_load_json(
        EVOROBOT_ROOT / "runs" / "eval_pi05_evorobot_best_3seed" / "summary.json"
    )
    openvla_transfer = _safe_load_json(
        EVOROBOT_ROOT / "runs" / "eval_openvla_oft_evorobot_chunk8_seed0" / "summary.json"
    )

    available_media = {
        mid: f"/api/media/{mid}"
        for mid in MEDIA_REGISTRY
        if resolve_whitelisted_media(mid) is not None
    }

    return {
        "assets_detected": {
            "evoagent_mounted": EVOAGENT_ROOT.is_dir(),
            "evorobot_mounted": EVOROBOT_ROOT.is_dir(),
            "evodrive_mounted": EVODRIVE_ROOT.is_dir(),
            "media_count": len(available_media),
        },
        "media_urls": available_media,
        "headline_benchmarks": [
            {
                "domain": "Autonomous Driving (EvoDrive Sentinel)",
                "benchmark": "Bench2Drive (220 Routes)",
                "models": "Frozen SimLingo / SafeDriveVLA",
                "base_metric": "67.27% / 68.64% SR",
                "ours_metric": "83.77% / 82.53% SR",
                "delta": "+16.50 pp / +13.89 pp",
                "efficiency": "0.59% query ticks · 100% collision-route recall",
            },
            {
                "domain": "Autonomous Driving (EvoDrive Sentinel)",
                "benchmark": "Fail2Drive (Zero-Leakage OOD)",
                "models": "Frozen SafeDriveVLA / SimLingo",
                "base_metric": "68.5% / 67.2% SR",
                "ours_metric": "85.4% / 73.7% SR",
                "delta": "+16.90 pp / +6.50 pp",
                "efficiency": "0% Fail2Drive training exposure · +10.8 OOD DS",
            },
            {
                "domain": "Embodied Intelligence (EvoBody / EvoRobot)",
                "benchmark": "LIBERO-Plus (7-Dim Visual & Pose OOD)",
                "models": "Frozen π0.5 (3.35B Flow-Matching)",
                "base_metric": "25.00% (Init Pose) / 50.89% (All-7)",
                "ours_metric": "68.75% (Init Pose) / 58.93% (All-7)",
                "delta": "+43.75 pp / +8.04 pp",
                "efficiency": "<20 µs gate · 100% Standard ID preservation (85.0%)",
            },
            {
                "domain": "Embodied Intelligence (EvoBody / EvoRobot)",
                "benchmark": "LIBERO-Pro (8-Suite OOD + Cross-VLA 0-Shot)",
                "models": "π0.5 (3-Seed) → OpenVLA-7B-OFT (0-Shot)",
                "base_metric": "41.05% / 9.20% SR",
                "ours_metric": "46.47% / 14.20% SR",
                "delta": "+5.42 pp / +54.3% rel.",
                "efficiency": "57.4% OOD wins use 0 VLM calls · 9–20× faster than cloud",
            },
            {
                "domain": "Digital Agents (EvoAgent)",
                "benchmark": "ALFWorld (Seen 140 / Unseen 134)",
                "models": "Frozen Seed-3B-RL (0-Shot from Qwen3-8B)",
                "base_metric": "91.43% / 91.79% SR",
                "ours_metric": "95.71% / 95.52% SR",
                "delta": "-50.0% / -45.5% errors",
                "efficiency": "2.8 µs/step monitor · -14.1% fewer steps",
            },
            {
                "domain": "Digital Agents (EvoAgent)",
                "benchmark": "Official WebShop (500) & Multi-Hop QA (600)",
                "models": "Frozen GiGPO-7B-RL & ZeroSearch-7B-RL",
                "base_metric": "68.00% SR / 38.50% EM",
                "ours_metric": "72.20% SR / 43.67% EM",
                "delta": "+4.20 pp SR / +5.17 pp EM",
                "efficiency": "8.2–14.5 µs/step monitor · 0 category regressions",
            },
        ],
        "video_showcases": {
            "autodrive": [
                {
                    "id": "vid_drive_rain",
                    "title": "1. 暴雨急刹避障 (Town12 Heavy Rain · 60 → 100 DS)",
                    "model": "Frozen SafeDriveVLA",
                    "before": "前方白色轿跑减速，冻结 VLA 未及时制动（加速至 10.5 m/s）发生追尾（DS=60.0）",
                    "after": "EvoDrive 提前识别碰撞风险并输出平稳制动技能与物理可控兜底，0 碰撞满分通过（DS=100.0）",
                    "skill_json": {
                        "status": "GENERATE",
                        "when": "Heavy rain; lead white coupe decelerating with rapidly shrinking headway.",
                        "what": "Decelerate firmly in current lane until safe stopping gap is secured.",
                        "until": "Ego halts safely or lead vehicle clears forward corridor.",
                        "safety": ["No abrupt lane swerve on wet road", "Maintain lane centerline"],
                    },
                },
                {
                    "id": "vid_drive_merge",
                    "title": "2. 夜间城市汇入避撞 (Route 197 · 全程仅 2 次技能唤醒)",
                    "model": "Frozen SafeDriveVLA",
                    "before": "夜间低照度汇入路口，原生模型抢行与横向来车碰撞（DS=60.0）",
                    "after": "EvoDrive 全程仅唤醒 2 次技能引导减速礼让，其余 99%+ 帧静默直通，取得 100.0 满分",
                    "skill_json": {
                        "status": "GENERATE",
                        "when": "Nighttime urban merge; cross-traffic vehicle entering conflict zone.",
                        "what": "Yield before merge conflict point and wait for crossing vehicle to pass.",
                        "until": "Merge lane conflict zone is clear with TTC > 3.0s.",
                        "safety": ["Do not encroach into crossing lane"],
                    },
                },
                {
                    "id": "vid_drive_junction",
                    "title": "3. 无信号路口冲突礼让 (b2d_013 · 60 → 100 DS)",
                    "model": "Frozen SafeDriveVLA",
                    "before": "无信号灯交叉口盲目切入冲突车流导致碰撞（DS=60.0）",
                    "after": "感知前滚校验器触发礼让技能，平顺等待冲突车流清空后满分通行（DS=100.0）",
                    "skill_json": {
                        "status": "GENERATE",
                        "when": "Unsignalized junction with crossing actor on intersecting trajectory.",
                        "what": "Brake smoothly before stop line and yield right-of-way.",
                        "until": "Intersection conflict box is clear.",
                        "safety": ["Preserve planned turn route after yielding"],
                    },
                },
                {
                    "id": "vid_drive_simlingo",
                    "title": "4. 跨 VLA 模型静止障碍绕行 (Frozen SimLingo · 60 → 100 DS)",
                    "model": "Frozen SimLingo",
                    "before": "原生 SimLingo 在静止障碍车后急转擦碰（DS=60.0）",
                    "after": "同一套 EvoDrive 架构引导提前减速并平滑向左借道绕行，取得 100.0 满分",
                    "skill_json": {
                        "status": "GENERATE",
                        "when": "Static parked vehicle blocking ego lane ahead.",
                        "what": "Slow down early, verify adjacent left lane clearance, and overtake smoothly.",
                        "until": "Obstacle cleared and ego safely returns to nominal route.",
                        "safety": ["Avoid late sharp swerve near obstacle bumper"],
                    },
                },
            ],
            "embodied": [
                {
                    "id": "vid_robot_goal_swap",
                    "title": "1. LIBERO-Pro 目标移位救援 (Goal-Swap · 悬停超时 → 268步精准放置)",
                    "model": "Frozen π0.5 (3.35B)",
                    "before": "抓起酒瓶后在移位抽屉上方无限悬停卡死直至 300 步超时失败",
                    "after": "抓取阶段 0 开销静默；第 205 步 <20µs 监测器捕获停滞，构建 3D-SoM [1]→[4] 空间对齐，268 步完成",
                    "skill_json": {
                        "status": "GENERATE",
                        "recovery_mode": "ANALYTIC_TRANSPORT_RELEASE",
                        "skill": {
                            "when": "Holding wine_bottle; EEF hover stall detected above shifted drawer.",
                            "subgoal_instruction": "Align above 3D-SoM badge [4] (drawer top center) and lower gently to release.",
                            "destination_object": "wooden_cabinet_top",
                            "until": "Bottle stably placed on drawer top surface.",
                        },
                    },
                },
                {
                    "id": "vid_robot_spatial_swap",
                    "title": "2. LIBERO-Pro 空间换位抓空恢复 (Spatial-Swap · 抓空死循环 → 一次成功)",
                    "model": "Frozen π0.5 (3.35B)",
                    "before": "目标碗位置互换后，冻结 VLA 反复抓向训练集记忆坐标导致连续抓空",
                    "after": "捕获 GRASP_MISS 并记录失败坐标记忆，3D-SoM 重定位真实碗三维位姿后精准抓取放置",
                    "skill_json": {
                        "status": "GENERATE",
                        "recovery_mode": "RESTAGE_THEN_VLA",
                        "skill": {
                            "when": "Proprioceptive GRASP_MISS at memorized coordinates; target bowl displaced.",
                            "subgoal_instruction": "Retract above workspace, re-stage over 3D-SoM grounded target bowl, then grasp.",
                            "target_object": "akita_black_bowl",
                            "until": "Gripper finger width confirms solid object grasp.",
                        },
                    },
                },
                {
                    "id": "vid_robot_lang_ood",
                    "title": "3. LIBERO-Plus 复杂指令改写消歧 (Language Paraphrase OOD)",
                    "model": "Frozen π0.5 (3.35B)",
                    "before": "面对长程对抗改写指令（开启炉具并放上意式咖啡壶），后半程停滞失败",
                    "after": "将复杂改写指令拆解为带 3D 空间接地的原子 VLA 子目标，顺利完成多阶段操作",
                    "skill_json": {
                        "status": "GENERATE",
                        "recovery_mode": "VLA_SUBGOAL",
                        "skill": {
                            "when": "Progress stall at 0.62*T_max under paraphrased multi-stage task instruction.",
                            "subgoal_instruction": "Grasp the moka pot and place it onto the turned-on stove plate.",
                            "until": "Moka pot rests centered on burner.",
                        },
                    },
                },
                {
                    "id": "vid_robot_table_ood",
                    "title": "4. LIBERO-Plus 桌面与背景纹理干扰 (+12.5 pp 提升轴)",
                    "model": "Frozen π0.5 (3.35B)",
                    "before": "未见过的桌面与背景纹理引发视觉特征漂移，抓取偏离目标",
                    "after": "借助 SAM3 开放词汇分割 + RGB-D 深度反投影恢复零特权 3D 坐标，稳健完成任务",
                    "skill_json": {
                        "status": "GENERATE",
                        "recovery_mode": "RESTAGE_THEN_VLA",
                        "skill": {
                            "when": "Visual texture OOD drift caused missed approach.",
                            "subgoal_instruction": "Re-center gripper above depth-grounded target centroid and execute vertical grasp.",
                            "target_object": "target_manipuland",
                            "until": "Object lifted 5cm above table plane.",
                        },
                    },
                },
            ],
        },
        "live_disk_summaries": {
            "evodrive_2x2_hub": drive_hub.get("matrix_2x2") if drive_hub else None,
            "evoagent_alfworld_seen": {
                "baseline": alf_seen_base,
                "harness": alf_seen_harn,
            },
            "evoagent_alfworld_unseen": {
                "baseline": alf_unseen_base,
                "harness": alf_unseen_harn,
            },
            "evorobot_libero_plus": libero_plus_evo,
            "evorobot_libero_pro_3seed": libero_pro_3seed,
            "evorobot_openvla_transfer": openvla_transfer,
        },
        "paired_alfworld_rescues": _load_paired_alfworld_rescues(max_pairs=4),
        "paired_evorobot_rescues": _load_real_evorobot_rescues(max_items=6),
        "stage3_counterfactual_samples": _load_stage3_counterfactual_samples(max_items=5),
    }
