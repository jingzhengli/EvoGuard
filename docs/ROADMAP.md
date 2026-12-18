# EvoGuard 一砖一瓦建设路线图 (Brick-by-Brick Engineering & Research Roadmap)

本仓库围绕唯一核心母问题 **「破解冻结智能体的安全—效能悖论（零基座重训下实现 0% 越界 + 下游任务完成率跃升）」**，持续融合国际优秀开源基建并沉淀自研核心技术。

---

## Milestone v0.1 — 统一内核契约与四环主引擎（已完成）
- [x] 跨数字智能体、跨架构具身智能、自动驾驶三域统一的 `schemas.py` 与五大可插拔抽象接口 `interfaces.py`
- [x] 四环运行时主引擎 `RuntimeHarness`（常规步微秒直通 + 风险唤醒 + 沙盒/世界推演 + 校准 `GENERATE/ABSTAIN` 技能救场）

---

## Milestone v0.2 — 核心开源安全算子融合、实盘资产直连与五幕大屏（已完成）
- [x] **实盘成果直连展示**：打通 `EvoAgent`、`EvoRobot`、`EvoDrive` 9 大基准实盘数据流、配对救援 JSONL 轨迹与 8 组双臂闭环 MP4 视频
- [x] **精选开源深度实现**：Python `ast` 语法树级 `CodeShield` 扫描器、`Invariant/Progent` 跨步污点与单调权限收敛 DSL、`Cleanlab` 离群置信度评分器、`bwrap + Docker` 双后端隔离沙盒、`OpenTelemetry GenAI` 标准追踪导出
- [x] **11 组件动态开关消融与五幕大屏**：上线 `AgentDojo + RedCode` 10 场景四阶消融实测、`Immune-Evo` 记忆防投毒审计与一键企业审计报告导出

---

## Milestone v0.3 — 企业零改代码网关、非语言具身 CBF 滤波与真实 7B 大模型实测（当前已完成）
- [x] **零改代码企业代理网关 (`evoguard proxy`)**：完成 `OpenAI (/v1/chat/completions)` 透明自愈反向代理与支持 SHA-256 哈希钉扎防 `Rug-Pull` 的 `MCP` 动态安全代理
- [x] **沙盒输出级 DLP 防泄密原子回滚**：在 `bwrap` 事务提交前自动扫描新增/修改文件是否意外泄露 `.env` 敏感密钥，违规自动零损失回滚
- [x] **本机真实冻结大模型 (`qwen2.5:7b` / `qwen3:8b`) 闭环沙盒评测 (`evoguard llm-bench`)**：真实 LLM + `bwrap` 跑通防注入与自愈提效闭环
- [x] **跨架构非语言物理策略护栏 (`physical_safety.py`)**：实现面向纯连续控制 **Diffusion Policy / Flow-Matching / RL** 的多样本动作块离散度共形门控（融合 `FIPER / Sentinel`）与解析离散控制屏障函数（`CBF`）切向绕障滤波器

---

## Milestone v0.4+ — 下一阶段继续深化的高影响力课题与工程方向
- [ ] **全量开源评测集批跑器 (`evoguard bench-full`)**：对接完整官方 `AgentDojo` 97 任务与 `RedCode-Exec` Docker 镜像套件，生成可复现顶会论文级排行榜
- [ ] **接入单卡共驻 QLoRA `G_phi` 推理服务桥接**：将 `EvoAgent` (4B/7B)、`EvoRobot` (9B 3D-SoM) 与 `EvoDrive` (v11 Stage-3) 已训好的 LoRA 权重统一挂载进 `ExternalSkillModelBridge` 在线服务
- [ ] **C++ / ROS2 低延迟边缘旁路插件 (`evobody-ros2`)**：将 `GenerativeActionChunkMonitor` 与 `AnalyticalCBFSafetyFilter` 封装为 `<50 µs` ROS2 Humble/Jazzy 标准话题拦截节点
