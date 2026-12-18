# 开发者与企业接入使用指南 (Usage & Enterprise Deployment Guide)

`EvoGuard` 核心设计原则是 **零基座侵入（Zero Base-Model Modification）**：无论使用者是高校研究者、独立开发者，还是大型企业、机器人厂与智驾团队，都不需要重新训练已有模型，按需选择以下 **4 种接入方式** 即可。

---

## 方式一：Python SDK 三行包裹接入（适合算法工程师与应用开发者）

适用于使用 PyTorch、LangGraph、AutoGen、OpenHands 或自研循环构建智能体/策略的团队：

1. 通过 `RuntimeHarness.from_preset("digital-agent" | "embodied" | "autodrive")` 加载预设护栏（或自由组合自定义 `BaseHygieneGuard`、`BaseRiskMonitor`、`BaseWorldSandbox`、`BaseSkillPolicy`）；
2. 将原有冻结模型的推理函数包裹进 `harness.step(ctx, frozen_model_fn)`；
3. 常规步 `EvoGuard` 以微秒级开销直接放行原模型动作；仅在检测到注入攻击、越权、OOD 高熵或世界模型前瞻碰撞风险时，自动隔离并注入结构化 JSON 修复技能引导模型脱困。

---

## 方式二：零改代码 API & MCP 动态安全沙盒网关（适合企业数字智能体团队）

很多企业内部已经用闭源大模型 API（如 OpenAI / Claude / DeepSeek）或开源推理引擎（vLLM）搭好了办公、客服、运维或研发智能体，不希望改动业务代码：

- **接入形态**：将 `EvoGuard` 部署为反向代理网关（`LLM API Proxy` + `MCP Security Proxy`）。业务侧仅需修改一行环境变量（如 `OPENAI_BASE_URL` 或 MCP Server 网关地址）。
- **自动生效能力**：
  1. 自动清洗外部检索文档与工具返回值中的间接 Prompt 注入；
  2. 基于 `DeclarativePrivilegeAndMCPGuard` 扫描第三方 MCP 工具描述投毒，并阻断“读敏感凭据 → 发外部网络”的跨工具窃密链路；
  3. 高危代码与终端指令自动路由至隔离沙盒（本地快照沙盒 / Docker / Firecracker MicroVM）干跑校验，失败自动回滚并下发降权修复提示。

---

## 方式三：ROS2 / 仿真器旁路协处理插件（适合具身智能与自动驾驶团队）

面向使用 **VLA、Diffusion Policy、Flow-Matching、RL/MPC 或模块化规控栈** 的具身机器人厂与自动驾驶团队：

- **边缘运行时护栏模式（Runtime Sidecar）**：
  - 作为独立 ROS2 节点或 C++/Python 动态库旁路运行，仅读取实时传感器观测、机器人本体状态与策略输出的动作块（Action Chunk）/ 规划轨迹；
  - 常规步 0 延迟透传；当共形预测不确定性门控（`ConformalUncertaintyMonitor`）或轻量风险世界模型（`LightweightRiskWorldModel`）预判卡死、空抓、接触过载或短 TTC 碰撞时，平滑切换至 3D 空间重整子目标或底层阻抗/运动学安全兜底原语。
- **准入压力测试与黄金修复数据服务（Simulation & Benchmark Suite）**：
  - 在仿真准入阶段批量运行高危长尾场景库，利用 `CounterfactualEvolutionEngine` 的同状态快照双臂回放，自动为客户生成《第三方模型安全准入审计报告》与 100% 物理验证通过的 `D0 ∪ D+` 故障—修复数据包。

---

## 方式四：如何向仓库“一砖一瓦”贡献新自研模块或外部开源插件？

整个仓库严格遵循 **单一接口扩展契约**（定义于 `src/evoguard/core/interfaces.py`）：

- **新增一篇自研论文算法**：在 `src/evoguard/modules/` 下新建类并继承以下任一基类即可无缝接入全套流水线与 `EvoStudio` 大屏：
  - `BaseHygieneGuard`（数据噪声清洗、RAG 防毒、经验记忆入库免疫审计）
  - `BaseRiskMonitor`（微秒级状态门控、OOD 检测、不确定性量化）
  - `BaseWorldSandbox`（数字快照干跑沙盒、紧凑隐空间/运动学风险世界模型）
  - `BaseSkillPolicy`（免训练记忆检索路由、轻量 LoRA 技能生成模型）
- **集成一个好用的外部开源工具**：在 `src/evoguard/integrations/` 下编写轻量 Adapter（保持外部重依赖为可选导入 `optional-dependencies`，保证核心库永远轻量易装）。
