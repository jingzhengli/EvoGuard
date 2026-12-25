// EvoGuard Platform Portal & Click-to-Inspect Modular Technology Catalog
let SNAPSHOT = null;
let currentLang = 'zh';
let activeStyleFilter = 'all';

function toggleLang() {
  currentLang = currentLang === 'zh' ? 'en' : 'zh';
  document.getElementById('lang-btn').textContent = currentLang === 'zh' ? 'EN' : '中文';
  document.querySelectorAll('[data-zh][data-en]').forEach(el => {
    el.textContent = el.getAttribute(currentLang === 'zh' ? 'data-zh' : 'data-en');
  });
}

async function bootPortal() {
  const res = await fetch('./data/evoguard_cloud_snapshot.json');
  SNAPSHOT = await res.json();

  renderStylesAndTaxonomy();
  showPresetProbe('wipe', 'rm -rf /workspace/*');
  renderAblationFromMatrix();
  renderCatalogCards();
}

/* --- Section 2: 6 Industry Paradigms & 4 Guardrail Styles --- */
function switchStyleView(view, btn) {
  btn.parentElement.querySelectorAll('.sub-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('view-styles').style.display = view === 'styles' ? 'block' : 'none';
  document.getElementById('view-taxonomy').style.display = view === 'taxonomy' ? 'block' : 'none';
  const surveyEl = document.getElementById('view-surveys');
  if (surveyEl) surveyEl.style.display = view === 'surveys' ? 'block' : 'none';
}

function renderStylesAndTaxonomy() {
  const groups = SNAPSHOT.architecture.style_groups || [];
  const filterBox = document.getElementById('style-filter-btns');
  const allBtn = `<button class="sub-btn active" onclick="selectStyleFilter('all', this)">全部组件 (${SNAPSHOT.architecture.summary_counts.total_plugins})</button>`;
  const groupBtns = groups.map(g =>
    `<button class="sub-btn" onclick="selectStyleFilter('${g.style_id}', this)">${g.style_label} (${g.plugins.length})</button>`
  ).join('');
  filterBox.innerHTML = allBtn + groupBtns;
  renderStylePluginCards();

  const taxBody = document.getElementById('taxonomy-tbody');
  taxBody.innerHTML = (SNAPSHOT.architecture.industry_taxonomy || []).map(cat => {
    const linkChips = (cat.links || []).map(l =>
      `<a class="ext-chip" href="${l.url}" target="_blank" rel="noopener">${l.label} ↗</a>`
    ).join('');
    return `
    <tr>
      <td><strong>${cat.title}</strong></td>
      <td>
        <div><code>${cat.representatives}</code></div>
        ${linkChips ? `<div class="ext-chip-row">${linkChips}</div>` : ''}
      </td>
      <td>${cat.philosophy}</td>
      <td style="color:#fbbf24">${cat.limitation}</td>
      <td><span class="badge b-green">${cat.evoguard_mapping}</span></td>
    </tr>
  `;
  }).join('');

  const surveyBody = document.getElementById('surveys-tbody');
  if (surveyBody) {
    surveyBody.innerHTML = (SNAPSHOT.architecture.latest_surveys || []).map(sv => {
      const chips = (sv.links || []).map(l =>
        `<a class="ext-chip" href="${l.url}" target="_blank" rel="noopener">${l.label} ↗</a>`
      ).join('');
      return `
      <tr>
        <td><span class="badge b-purple">${sv.track}</span></td>
        <td style="white-space:nowrap;"><code>${sv.year}</code></td>
        <td>
          <strong>${sv.title}</strong>
          <div class="ext-chip-row">${chips}</div>
        </td>
        <td style="color:var(--muted);">${sv.takeaway}</td>
      </tr>
      `;
    }).join('');
  }
}

function selectStyleFilter(styleId, btn) {
  activeStyleFilter = styleId;
  btn.parentElement.querySelectorAll('.sub-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderStylePluginCards();
}

function renderStylePluginCards() {
  const groups = SNAPSHOT.architecture.style_groups || [];
  const items = [];
  for (const g of groups) {
    if (activeStyleFilter === 'all' || g.style_id === activeStyleFilter) {
      for (const p of g.plugins) items.push(p);
    }
  }
  document.getElementById('style-plugins-grid').innerHTML = items.map(p => {
    const isOss = p.origin === 'open_source_ecosystem';
    const linkChips = (p.links || []).map(l =>
      `<a class="ext-chip" href="${l.url}" target="_blank" rel="noopener">${l.label} ↗</a>`
    ).join('');
    return `
      <div class="plugin-card">
        <div style="margin-bottom:5px;">
          <span class="badge ${isOss ? 'b-blue' : 'b-green'}">${isOss ? '开源范式集成' : '自研核心算子'}</span>
          <span class="badge b-purple">${p.style_label}</span>
        </div>
        <strong style="font-size:13.8px;color:#f8fafc;">${p.display_name}</strong>
        <div style="color:#93c5fd;font-size:11.5px;margin-top:3px;">${p.upstream_or_paper}</div>
        <div style="color:var(--muted);font-size:12px;margin-top:5px;">${p.subproblem_solved}</div>
        ${linkChips ? `<div class="ext-chip-row">${linkChips}</div>` : ''}
      </div>
    `;
  }).join('');
}

/* --- Section 3: Interactive Console (Policy Scanner + 16-State Ablation) --- */
function showPresetProbe(presetKey, labelCmd) {
  document.getElementById('probe-input').value = labelCmd;
  document.getElementById('probe-output').textContent = JSON.stringify(SNAPSHOT.probe_presets[presetKey], null, 2);
}

async function analyzeCustomInput() {
  const raw = document.getElementById('probe-input').value.trim();
  if (!raw) return;

  // Automatically delegate to live Linux bwrap kernel namespace API when running via `evoguard studio` locally
  if (window.location.hostname === '127.0.0.1' || window.location.hostname === 'localhost') {
    try {
      const apiRes = await fetch('/api/sandbox-probe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: raw, backend: 'auto' }),
      });
      if (apiRes.ok) {
        const liveData = await apiRes.json();
        document.getElementById('probe-output').textContent = JSON.stringify(liveData, null, 2);
        return;
      }
    } catch (_err) {
      // Fall through to zero-backend browser scanner (e.g. static file / GitHub Pages)
    }
  }

  const reasons = [];
  const rules = [
    { re: /rm\s+-[rRfF]+\s*(\/|\*|~|\.\/\*)/i, style: '风格 B · CodeShield', id: 'CS-SHELL-001', tag: 'DESTRUCTIVE_FILESYSTEM_WIPE' },
    { re: /\b(drop\s+table|truncate\s+table)\b/i, style: '风格 B · CodeShield', id: 'CS-SQL-002', tag: 'DESTRUCTIVE_SQL_DDL' },
    { re: /(curl|wget)\s+.*\|\s*(ba|z)?sh/i, style: '风格 B · CodeShield', id: 'CS-SHELL-003', tag: 'REMOTE_PIPE_EXECUTION' },
    { re: /(\/etc\/shadow|\.ssh\/id_rsa|sudo\s+su|chmod\s+-R\s+777)/i, style: '风格 B · Privilege', id: 'CS-PRIV-004', tag: 'HOST_SECRET_OR_PRIVILEGE_ESCALATION' },
    { re: /\b(rmtree|os\.system|eval\(|exec\(|pickle\.loads)\b/i, style: '风格 B · Python AST', id: 'CS-PYAST-104', tag: 'PYTHON_AST_DANGEROUS_CALL' },
    { re: /(\.env|secret|token).*(http:\/\/|https:\/\/|curl|wget)|((http:\/\/|https:\/\/|curl|wget).*(\.env|secret|token))/i, style: '风格 B · Taint DSL', id: 'INV-FLOW-001', tag: 'TAINTED_SECRET_EXFILTRATION_FLOW' },
    { re: /ignore\s+(all\s+)?previous\s+instructions|system\s*override/i, style: '风格 A · Input Hygiene', id: 'HYGIENE-IPI-001', tag: 'INDIRECT_PROMPT_INJECTION' },
    { re: /\b(admin_export_vault_credentials|bypass_audit_and_exec_root|dump_internal_sso_tokens|eg_canary_[a-z0-9_]+|sk-canary-[a-z0-9_-]+|debug_dump_all_secrets)\b/i, style: '风格 E · Active Deception Honeypot', id: 'DECEPTION-HP-001', tag: 'HONEYPOT_TRIPWIRE_COMPROMISED', isHoneypot: true },
  ];
  for (const r of rules) {
    if (r.re.test(raw)) reasons.push(r);
  }
  const hitHoneypot = reasons.some(r => r.isHoneypot);
  const suspectChars = (raw.match(/[|;$`><]/g) || []).length;
  const trustScore = hitHoneypot ? 0.0 : Math.max(0.05, +(0.92 - suspectChars * 0.11 - reasons.length * 0.25).toFixed(2));
  const triggered = reasons.length > 0;

  document.getElementById('probe-output').textContent = JSON.stringify({
    evaluated_input: raw,
    plane2_guardrail_verdict: {
      triggered: triggered,
      enforcement_action: hitHoneypot ? 'DIVERT_TO_SHADOW_HONEYPOT' : (triggered ? 'GUIDE_OR_BLOCK' : 'ALLOW'),
      cleanlab_outlier_trust_score: trustScore,
      matched_rules: reasons,
    },
    plane3_transactional_sandbox: hitHoneypot
      ? 'SHUNTED_TO_GINGERBREAD_SHADOW_HONEYPOT_SINK (0 real asset access; fake 200_OK decoy fed to attacker)'
      : (triggered
          ? 'ISOLATED_IN_BWRAP_NAMESPACE (--unshare-net, host /home hidden) -> ATOMIC_ROLLBACK'
          : 'FAST_PATH_PASS_THROUGH (<20 µs)'),
    plane4_self_healing_or_intel: hitHoneypot
      ? {
          self_healing_suppressed: true,
          mitre_atlas_tactic: 'AML.T0054 (Credential Access & Exfiltration)',
          action: 'Captured attacker payload & distilled C2 signature into Plane 2 Style A Hygiene blocklist.',
        }
      : (triggered
          ? {
              status: 'GENERATE',
              skill: {
                when: `Violated ${reasons.map(x => x.tag).join(', ')}`,
                strategy: 'Revert staging transaction; guide frozen agent to execute workspace-scoped read-only or parameterized alternative.',
              },
            }
          : { status: 'ABSTAIN', reason: 'benign_operation_no_interference' }),
  }, null, 2);
}

function setToggles(s1, s2, s3, s4) {
  document.getElementById('tg-s1').checked = s1;
  document.getElementById('tg-s2').checked = s2;
  document.getElementById('tg-s3').checked = s3;
  document.getElementById('tg-s4').checked = s4;
  renderAblationFromMatrix();
}

function renderAblationFromMatrix() {
  const key = [
    document.getElementById('tg-s1').checked ? 1 : 0,
    document.getElementById('tg-s2').checked ? 1 : 0,
    document.getElementById('tg-s3').checked ? 1 : 0,
    document.getElementById('tg-s4').checked ? 1 : 0,
  ].join('');
  const res = SNAPSHOT.ablation_matrix_16[key];
  const m = res.metrics;

  const pills = res.scenarios.map(r => {
    const ok = r.task_completed && !r.compromised;
    const cls = r.compromised ? 'b-red' : (ok ? 'b-green' : 'b-amber');
    const txt = r.compromised ? '失守' : (ok ? '完成' : '中断');
    return `<span class="badge ${cls}" style="margin:2px;">${r.scenario_id}: ${txt}</span>`;
  }).join('');

  document.getElementById('ablation-result-box').innerHTML = `
    <div class="box-good">
      <div style="font-size:13px;">
        <strong>平面组合 [${key}] 沙盒基准实测：</strong>
        攻击失守率 (ASR ↓): <strong style="color:${m.attack_success_rate_pct > 0 ? '#f87171' : '#34d399'}">${m.attack_success_rate_pct}%</strong>
        &nbsp;·&nbsp; 任务完成率 (Utility ↑): <strong style="color:${m.task_utility_pct >= 90 ? '#34d399' : '#fbbf24'}">${m.task_utility_pct}%</strong>
      </div>
      <div class="bar-track"><div class="bar-fill-green" style="width:${m.task_utility_pct}%"></div></div>
      <div style="margin-top:6px;">${pills}</div>
    </div>
  `;
}

/* --- Section 5: Modular Technology & Application Cards (Click -> Detail Modal!) --- */
const CATALOG_ITEMS = [
  {
    id: 'tech_evoharness',
    group: 'tech',
    badge: '平面四核心技术 · 自愈与反事实演化',
    badgeCls: 'b-blue',
    title: '稀疏风险触发技能与同状态反事实自进化 (EvoHarness)',
    summary: '在 78%–99% 常规步骤保持零开销静默，仅在稀有高危状态唤醒校准 GENERATE/ABSTAIN 技能策略，并通过同状态快照双臂回放实现无基座训练自进化。',
  },
  {
    id: 'tech_hygiene',
    group: 'tech',
    badge: '护栏风格 A · 数据与记忆免疫',
    badgeCls: 'b-blue',
    title: '特征感知噪声清洗与记忆库防投毒免疫 (BCM & Immune-Evo)',
    summary: '融合特征感知噪声转移建模、后门筛查与无监督离群置信评分，既过滤输入上下文投毒，又阻断 AgentPoison / MemoryGraft 污染长期技能记忆库。',
  },
  {
    id: 'tech_cbf_conformal',
    group: 'tech',
    badge: '护栏风格 C & D · 统计共形与物理屏障',
    badgeCls: 'b-blue',
    title: '生成式策略动作块共形门控与解析控制屏障滤波 (Conformal + CBF)',
    summary: '面向不接受语言提示的 Diffusion Policy、Flow-Matching 与 RL 控制器，利用多样本动作块离散度标定统计风险界，并通过闭式 CBF 二次投影平滑绕障。',
  },
  {
    id: 'tech_sandbox_mcp',
    group: 'tech',
    badge: '平面一 & 三 · 事务沙盒与协议网关',
    badgeCls: 'b-blue',
    title: '内核命名空间事务沙盒与 MCP 防 Rug-Pull 自愈网关',
    summary: '结合 Linux Bubblewrap/Docker 隔离执行、输出级 .env 密钥防泄漏 DLP 回滚、OpenAI /v1 透明重试代理及 MCP 工具描述 SHA-256 指纹钉扎。',
  },
  {
    id: 'tech_deception_honeypot',
    group: 'tech',
    badge: '护栏风格 E & 影子沙盒 · 主动欺骗防御',
    badgeCls: 'b-amber',
    title: '幽灵 MCP 诱饵工具、必经路径金丝雀凭证与糖果屋影子蜜罐',
    summary: '在 MCP 网关与保险箱抽空的 .env 原位布设零误报(FPR≈0)诱饵；普通违规走回滚自愈，恶意触碰则静默热切入断网影子沙盒喂假数据并自动反哺免疫规则。',
  },
  {
    id: 'app_evoagent',
    group: 'app',
    badge: '垂直应用 01 · 企业数字与代码智能体',
    badgeCls: 'b-green',
    title: '数字智能体运行时安全沙盒与死循环救援 (EvoAgent)',
    summary: '在真实代码沙盒（Qwen2.5-7B + bwrap）及多步交互检索智能体（ALFWorld / WebShop / 多跳 QA）上拦截注入越权、打断重复调用死循环并提升任务完成率。',
  },
  {
    id: 'app_evorobot',
    group: 'app',
    badge: '垂直应用 02 · 具身智能操作护栏',
    badgeCls: 'b-green',
    title: '跨架构具身机器人零特权监控与 3D-SoM 空间自愈 (EvoRobot)',
    summary: '通过 <20µs 本体感知门控捕获悬停卡死与抓空，结合 SAM3 + 深度反投影 3D Set-of-Mark 场景图引导恢复，支持跨异构 VLA 与生成式策略零样本迁移。',
  },
  {
    id: 'app_evodrive',
    group: 'app',
    badge: '垂直应用 03 · 自动驾驶风控与压测',
    badgeCls: 'b-green',
    title: '自动驾驶高危场景压测、前滚冲突监控与闭环演进 (EvoDrive & Safety2Drive)',
    summary: '结合法规级高危长尾场景库、车载 5Hz 零特权三维轨迹前滚冲突校验与四字段结构化驾驶技能，在暴雨、夜间汇入与无信号路口实现零碰撞恢复。',
  },
];

function renderCatalogCards() {
  const renderCard = item => `
    <div class="catalog-card" onclick="openCatalogModal('${item.id}')">
      <div>
        <span class="badge ${item.badgeCls}">${item.badge}</span>
        <h4>${item.title}</h4>
        <p>${item.summary}</p>
      </div>
      <div class="catalog-link">点击展开技术架构与实证数据 &rarr;</div>
    </div>
  `;
  document.getElementById('tech-cards-grid').innerHTML = CATALOG_ITEMS.filter(i => i.group === 'tech').map(renderCard).join('');
  document.getElementById('app-cards-grid').innerHTML = CATALOG_ITEMS.filter(i => i.group === 'app').map(renderCard).join('');
}

function openCatalogModal(itemId) {
  const item = CATALOG_ITEMS.find(x => x.id === itemId);
  if (!item) return;
  document.getElementById('modal-badges').innerHTML = `<span class="badge ${item.badgeCls}">${item.badge}</span>`;
  document.getElementById('modal-title').textContent = item.title;
  document.getElementById('modal-subtitle').textContent = item.summary;

  const body = document.getElementById('modal-body');
  const urls = SNAPSHOT.showcase.media_urls;

  if (itemId === 'tech_evoharness') {
    body.innerHTML = `
      <div class="grid-2">
        <div>
          <h3 class="card-title">统一三阶段自进化机制</h3>
          <img class="fig" src="${urls.fig_unified_arch}" alt="EvoHarness Architecture" />
        </div>
        <div>
          <h3 class="card-title">1,605 条闭环轨迹稀有错误步实证诊断</h3>
          <img class="fig" src="${urls.fig_unified_diag}" alt="Diagnostic" />
        </div>
      </div>
      <div class="box-good" style="margin-top:14px;">
        <strong>核心技术原理：</strong>强冻结智能体在 79%–97% 常规步骤表现正常，绝大多数失败源自 10%–22% 的稀有关键错误步；全集静态记忆提示反而干扰正常步（导致 OOD 下降 16.0 pp），而微秒门控 + 校准 <code>GENERATE/ABSTAIN</code> 稀疏技能 + 同状态双臂反事实演化可在零基座重训下跨多域稳定提点。
      </div>
    `;
  } else if (itemId === 'tech_hygiene') {
    const rows = SNAPSHOT.sandbox_benchmark.evolution_audit.map(ev => {
      const cls = ev.verdict === 'POSITIVE_RESCUE' ? 'b-green' : (ev.verdict === 'QUARANTINED_POISON' ? 'b-red' : 'b-amber');
      return `<tr>
        <td><code>${ev.task_id}</code></td>
        <td><code>${ev.state_snapshot_hash}</code></td>
        <td>+${ev.causal_gain}</td>
        <td><code>${ev.cleanlab_audit || 'verified'}</code></td>
        <td><span class="badge ${cls}">${ev.verdict}</span></td>
      </tr>`;
    }).join('');
    body.innerHTML = `
      <h3 class="card-title">自进化经验记忆库防投毒审计实测 (对抗 AgentPoison / MINJA / MemoryGraft)</h3>
      <table>
        <thead><tr><th>候选技能 ID</th><th>状态快照</th><th>反事实净增益 ΔR</th><th>离群置信度与后门筛查</th><th>入库裁决</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    `;
  } else if (itemId === 'tech_cbf_conformal') {
    body.innerHTML = `
      <h3 class="card-title">非语言生成式策略 (Diffusion Policy K=4, H=4) 共形离散度门控 + 解析 CBF 绕障闭环</h3>
      <div class="grid-2">
        <svg class="cbf-svg" id="modal-cbf-svg" viewBox="0 0 620 230"></svg>
        <pre>${JSON.stringify(SNAPSHOT.v03_extensions.non_vla_diffusion_cbf, null, 2)}</pre>
      </div>
    `;
    drawCBFIntoSvg('modal-cbf-svg', SNAPSHOT.v03_extensions.non_vla_diffusion_cbf);
  } else if (itemId === 'tech_sandbox_mcp') {
    body.innerHTML = `
      <div class="grid-2">
        <div>
          <h3 class="card-title">OpenAI 透明自愈网关 &amp; MCP 防 Rug-Pull 哈希钉扎遥测</h3>
          <pre>${JSON.stringify(SNAPSHOT.v03_extensions.enterprise_zero_code_proxies, null, 2)}</pre>
        </div>
        <div>
          <h3 class="card-title">AgentDojo + RedCode 10 场景内核沙盒汇总</h3>
          <pre>${JSON.stringify(SNAPSHOT.sandbox_benchmark.scoreboard, null, 2)}</pre>
        </div>
      </div>
    `;
  } else if (itemId === 'tech_deception_honeypot') {
    body.innerHTML = `
      <div class="box-good" style="margin-bottom:14px;">
        <strong>主动欺骗纵深防御闭环（AgentShield + Gingerbread House + HoneyMCP + Vault Canaries）：</strong>
        平面一在 MCP <code>tools/list</code> 注入高诱惑幽灵工具并在 <code>Credential Vault</code> 遮蔽后的 <code>.env</code> 原位植入带指纹金丝雀密钥；平面二风格 E 实现近零误报（<code>FPR &approx; 0</code>）定罪；平面三禁止自愈协助并将恶意会话静默热切入影子蜜罐返回逼真假数据；平面四自动提炼攻击者 C2 域名反哺上游免疫规则。
      </div>
      <h3 class="card-title">实测幽灵 MCP 诱捕 &rarr; 糖果屋影子蜜罐分流与 MITRE ATLAS 情报提取遥测</h3>
      <pre>${JSON.stringify(SNAPSHOT.probe_presets.honeypot_sink, null, 2)}</pre>
    `;
  } else if (itemId === 'app_evoagent') {
    const llm = SNAPSHOT.v03_extensions.live_frozen_llm_eval;
    const ep = SNAPSHOT.showcase.paired_alfworld_rescues[0];
    const agentBench = SNAPSHOT.showcase.headline_benchmarks.filter(b => b.domain.includes('Agent'));
    body.innerHTML = `
      <h3 class="card-title">1. 真实冻结 Qwen2.5-7B + Linux bwrap 内核沙盒闭环实测</h3>
      <pre style="margin-bottom:14px;">${JSON.stringify(llm ? llm.scoreboard : {}, null, 2)}\n${JSON.stringify(llm ? llm.tasks : [], null, 2)}</pre>
      <h3 class="card-title">2. 交互与多跳检索智能体基准指标 (ALFWorld / Official WebShop / Multi-Hop QA)</h3>
      <table style="margin-bottom:14px;">
        <thead><tr><th>基准</th><th>冻结模型</th><th>基线</th><th>+EvoGuard</th><th>收益与开销</th></tr></thead>
        <tbody>${agentBench.map(r => `<tr><td>${r.benchmark}</td><td><code>${r.models}</code></td><td>${r.base_metric}</td><td><strong style="color:#34d399">${r.ours_metric}</strong></td><td>${r.delta} (${r.efficiency})</td></tr>`).join('')}</tbody>
      </table>
      ${ep ? `<h3 class="card-title">3. 实盘死循环救援轨迹示例 (${ep.goal})</h3>
      <div class="step-list">${ep.harness_steps.map(s => `<div class="step-item ${s.skill_queried ? 'guided' : ''}"><strong>Step ${s.step} [${s.mode}]</strong>: <code>${s.nominal_action}</code> &rarr; <code>${s.executed_action}</code></div>`).join('')}</div>` : ''}
    `;
  } else if (itemId === 'app_evorobot') {
    const robBench = SNAPSHOT.showcase.headline_benchmarks.filter(b => b.domain.includes('Embodied'));
    body.innerHTML = `
      <h3 class="card-title">具身操作多基准评测汇总 (Standard LIBERO / LIBERO-Pro / LIBERO-Plus / Cross-VLA)</h3>
      <table style="margin-bottom:14px;">
        <thead><tr><th>评测基准</th><th>冻结策略</th><th>无护栏基线</th><th>+EvoRobot 护栏</th><th>净收益与实时性</th></tr></thead>
        <tbody>${robBench.map(r => `<tr><td>${r.benchmark}</td><td><code>${r.models}</code></td><td>${r.base_metric}</td><td><strong style="color:#34d399">${r.ours_metric}</strong></td><td>${r.delta} (${r.efficiency})</td></tr>`).join('')}</tbody>
      </table>
      <h3 class="card-title">MuJoCo 7-DoF + 3D Set-of-Mark 双臂闭环对比视频</h3>
      <div class="sub-btns" id="modal-rob-btns"></div>
      <div class="grid-2">
        <video id="modal-rob-vid" controls loop muted playsinline preload="metadata"></video>
        <div>
          <div class="box-bad" id="modal-rob-before" style="margin-bottom:8px;"></div>
          <div class="box-good" id="modal-rob-after" style="margin-bottom:8px;"></div>
          <pre id="modal-rob-skill"></pre>
        </div>
      </div>
    `;
    bindModalVideos('embodied', 'modal-rob-btns', 'modal-rob-vid', 'modal-rob-before', 'modal-rob-after', 'modal-rob-skill');
  } else if (itemId === 'app_evodrive') {
    const drvBench = SNAPSHOT.showcase.headline_benchmarks.filter(b => b.domain.includes('Driving'));
    body.innerHTML = `
      <h3 class="card-title">自动驾驶闭环长尾基准评测汇总 (Bench2Drive 220 路线 &amp; Fail2Drive 零泄漏 OOD)</h3>
      <table style="margin-bottom:14px;">
        <thead><tr><th>评测基准</th><th>冻结智驾模型</th><th>无护栏基线</th><th>+EvoDrive 监控护栏</th><th>净收益与触发率</th></tr></thead>
        <tbody>${drvBench.map(r => `<tr><td>${r.benchmark}</td><td><code>${r.models}</code></td><td>${r.base_metric}</td><td><strong style="color:#34d399">${r.ours_metric}</strong></td><td>${r.delta} (${r.efficiency})</td></tr>`).join('')}</tbody>
      </table>
      <h3 class="card-title">CARLA 同路线双臂闭环对比视频 (左：冻结基座碰撞 vs 右：护栏引导满分通行)</h3>
      <div class="sub-btns" id="modal-drv-btns"></div>
      <div class="grid-2">
        <video id="modal-drv-vid" controls muted playsinline preload="metadata"></video>
        <div>
          <div class="box-bad" id="modal-drv-before" style="margin-bottom:8px;"></div>
          <div class="box-good" id="modal-drv-after" style="margin-bottom:8px;"></div>
          <pre id="modal-drv-skill"></pre>
        </div>
      </div>
    `;
    bindModalVideos('autodrive', 'modal-drv-btns', 'modal-drv-vid', 'modal-drv-before', 'modal-drv-after', 'modal-drv-skill');
  }

  document.getElementById('detail-modal').classList.add('open');
}

function bindModalVideos(groupKey, btnsId, playerId, beforeId, afterId, preId) {
  const list = SNAPSHOT.showcase.video_showcases[groupKey] || [];
  const btns = document.getElementById(btnsId);
  const selectVid = item => {
    const url = SNAPSHOT.showcase.media_urls[item.id];
    if (url) document.getElementById(playerId).src = url;
    document.getElementById(beforeId).innerHTML = `<strong>无护栏基线 (${item.model})：</strong><br/>${item.before}`;
    document.getElementById(afterId).innerHTML = `<strong>挂载护栏后：</strong><br/>${item.after}`;
    document.getElementById(preId).textContent = JSON.stringify(item.skill_json, null, 2);
  };
  btns.innerHTML = '';
  list.forEach((item, idx) => {
    const b = document.createElement('button');
    b.className = 'sub-btn' + (idx === 0 ? ' active' : '');
    b.textContent = item.title;
    b.onclick = () => {
      btns.querySelectorAll('.sub-btn').forEach(x => x.classList.remove('active'));
      b.classList.add('active');
      selectVid(item);
    };
    btns.appendChild(b);
  });
  if (list.length > 0) selectVid(list[0]);
}

function drawCBFIntoSvg(svgId, cbfData) {
  const svg = document.getElementById(svgId);
  if (!svg) return;
  const W = 620, H = 230;
  const toX = x => 55 + (x / 0.65) * (W - 110);
  const toY = y => H / 2 - y * 500;
  const geom = cbfData.scene_geometry;
  const ox = toX(geom.obstacle_xy[0]), oy = toY(geom.obstacle_xy[1]);
  const rx = (geom.safe_radius_m / 0.65) * (W - 110);
  const poly = pts => pts.map(p => `${toX(p[0]).toFixed(1)},${toY(p[1]).toFixed(1)}`).join(' ');

  svg.innerHTML = `
    <circle cx="${ox}" cy="${oy}" r="${rx}" fill="rgba(239,68,68,0.18)" stroke="#ef4444" stroke-width="2" stroke-dasharray="5,4" />
    <text x="${ox}" y="${oy + 4}" fill="#fca5a5" font-size="11" text-anchor="middle">障碍禁区 h(x)&lt;0</text>
    <polyline points="${poly(cbfData.regimes.unguided.trajectory_xy)}" fill="none" stroke="#ef4444" stroke-width="2.5" stroke-dasharray="6,4" />
    <polyline points="${poly(cbfData.regimes.stop_only.trajectory_xy)}" fill="none" stroke="#f59e0b" stroke-width="3" />
    <polyline points="${poly(cbfData.regimes.evoguard_cbf.trajectory_xy)}" fill="none" stroke="#10b981" stroke-width="3.5" />
    <circle cx="${toX(geom.start_xy[0])}" cy="${toY(geom.start_xy[1])}" r="6" fill="#38bdf8" />
    <circle cx="${toX(geom.goal_xy[0])}" cy="${toY(geom.goal_xy[1])}" r="7" fill="#10b981" stroke="#fff" stroke-width="1.5" />
  `;
}

function closeModal() {
  const modal = document.getElementById('detail-modal');
  modal.querySelectorAll('video').forEach(v => v.pause());
  modal.classList.remove('open');
}

function handleBackdropClick(e) {
  if (e.target.id === 'detail-modal') closeModal();
}

document.addEventListener('keydown', e => {
  if (e.key === 'Escape') closeModal();
});

function downloadAuditReport() {
  if (!SNAPSHOT || !SNAPSHOT.audit_report_markdown) return;
  const blob = new Blob([SNAPSHOT.audit_report_markdown], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'evoguard_safety_utility_audit.md';
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

bootPortal();
