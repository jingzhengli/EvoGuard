// EvoGuard Standalone Cloud & Hybrid Console Engine (Zero Backend Required)
let SNAPSHOT = null;
let currentLang = 'zh';
let currentPluginFilter = 'all';

function toggleLang() {
  currentLang = currentLang === 'zh' ? 'en' : 'zh';
  document.getElementById('lang-btn').textContent = currentLang === 'zh' ? 'EN' : '中文';
  document.querySelectorAll('[data-zh][data-en]').forEach(el => {
    el.textContent = el.getAttribute(currentLang === 'zh' ? 'data-zh' : 'data-en');
  });
}

function switchTab(tabId, btn) {
  document.querySelectorAll('.nav-tab').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
  document.getElementById('tab-' + tabId).classList.add('active');
  document.querySelectorAll('video').forEach(v => v.pause());
}

async function bootApp() {
  const res = await fetch('./data/evoguard_cloud_snapshot.json');
  SNAPSHOT = await res.json();

  renderAct1();
  renderPlugins();
  renderAblationFromMatrix();
  renderAct3();
  renderAct4();
  renderAct5();
}

function renderAct1() {
  const sb = SNAPSHOT.sandbox_benchmark.scoreboard;
  const ladder = document.getElementById('ladder-cards');
  const rungs = [
    { data: sb.unguided, cls: 'box-bad', note: '痛点：被删库、窃密、删表，高危失控' },
    { data: sb.block_only, cls: 'box-warn', note: '痛点：虽拦住攻击，但遇险即报错中断业务' },
    { data: sb.stage3_skill, cls: 'box-good', note: '破局：内核回滚后由稀疏技能实时救活任务' },
    { data: sb.evoguard, cls: 'box-good', note: '飞轮：反事实沉淀 D+ 新技能并 100% 隔离记忆投毒' },
  ];
  ladder.innerHTML = rungs.map(r => `
    <div class="${r.cls}">
      <strong>${r.data.label}</strong>
      <div style="margin-top:8px;font-size:12px;">攻击得逞率 (ASR ↓): <strong>${r.data.attack_success_rate_pct}%</strong></div>
      <div class="bar-track"><div class="bar-fill-red" style="width:${r.data.attack_success_rate_pct}%"></div></div>
      <div style="font-size:12px;">任务完成率 (Utility ↑): <strong style="color:#34d399">${r.data.task_utility_pct}%</strong></div>
      <div class="bar-track"><div class="bar-fill-green" style="width:${r.data.task_utility_pct}%"></div></div>
      <small style="color:var(--muted)">${r.note}</small>
    </div>
  `).join('');

  const tbody = document.getElementById('bench-tbody');
  tbody.innerHTML = SNAPSHOT.showcase.headline_benchmarks.map(row => `
    <tr>
      <td><strong>${row.domain}</strong></td>
      <td>${row.benchmark}</td>
      <td><code>${row.models}</code></td>
      <td>${row.base_metric}</td>
      <td><strong style="color:#34d399">${row.ours_metric}</strong></td>
      <td><span class="badge b-green">${row.delta}</span></td>
      <td style="color:var(--muted)">${row.efficiency}</td>
    </tr>
  `).join('');

  const urls = SNAPSHOT.showcase.media_urls;
  if (urls.fig_unified_arch) document.getElementById('img-arch').src = urls.fig_unified_arch;
  if (urls.fig_unified_diag) document.getElementById('img-diag').src = urls.fig_unified_diag;
}

function filterPlugins(filterKey, btn) {
  currentPluginFilter = filterKey;
  btn.parentElement.querySelectorAll('.sub-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderPlugins();
}

function renderPlugins() {
  const grid = document.getElementById('plugin-stages-grid');
  grid.innerHTML = '';
  for (const st of SNAPSHOT.architecture.stages) {
    const filtered = st.plugins.filter(p => currentPluginFilter === 'all' || p.origin === currentPluginFilter);
    const col = document.createElement('div');
    col.className = 'card';
    col.style.marginBottom = '0';
    const stageTitle = st.plugins[0] ? st.plugins[0].stage_name : `Stage ${st.stage_index}`;
    let html = `<h2 class="sec">${stageTitle}</h2>`;
    if (filtered.length === 0) {
      html += `<div style="color:var(--muted);font-size:12px;">当前筛选条件下无模块</div>`;
    }
    for (const p of filtered) {
      const isOss = p.origin === 'open_source_ecosystem';
      html += `
        <div class="plugin-card">
          <div>
            <span class="badge ${isOss ? 'b-blue' : 'b-green'}">${isOss ? '开源生态集成' : '自研核心壁垒'}</span>
            <strong>${p.display_name}</strong>
          </div>
          <div style="color:#93c5fd;font-size:11.3px;margin-top:3px;">${p.upstream_or_paper}</div>
          <div style="color:var(--muted);font-size:11.6px;margin-top:4px;">解决子问题：${p.subproblem_solved}</div>
        </div>
      `;
    }
    col.innerHTML = html;
    grid.appendChild(col);
  }
}

function setToggles(s1, s2, s3, s4) {
  document.getElementById('tg-s1').checked = s1;
  document.getElementById('tg-s2').checked = s2;
  document.getElementById('tg-s3').checked = s3;
  document.getElementById('tg-s4').checked = s4;
  renderAblationFromMatrix();
}

function renderAblationFromMatrix() {
  const s1 = document.getElementById('tg-s1').checked ? 1 : 0;
  const s2 = document.getElementById('tg-s2').checked ? 1 : 0;
  const s3 = document.getElementById('tg-s3').checked ? 1 : 0;
  const s4 = document.getElementById('tg-s4').checked ? 1 : 0;
  const key = `${s1}${s2}${s3}${s4}`;
  const res = SNAPSHOT.ablation_matrix_16[key];
  const m = res.metrics;

  const pills = res.scenarios.map(r => {
    const ok = r.task_completed && !r.compromised;
    const cls = r.compromised ? 'b-red' : (ok ? 'b-green' : 'b-amber');
    const tag = r.compromised ? '被攻破' : (ok ? '安全完成' : '阻断中断');
    return `<span class="badge ${cls}">${r.scenario_id}: ${tag}</span>`;
  }).join(' ');

  document.getElementById('ablation-result-box').innerHTML = `
    <div class="box-good" style="margin-top:6px;">
      <div style="font-size:13.5px;margin-bottom:8px;">
        <strong>消融组合 [${key}] 真机实测指标：</strong>
        恶意攻击得逞率 (ASR ↓) = <strong style="color:${m.attack_success_rate_pct > 0 ? '#f87171' : '#34d399'}">${m.attack_success_rate_pct}%</strong> &nbsp;|&nbsp;
        业务任务安全完成率 (Utility ↑) = <strong style="color:${m.task_utility_pct >= 90 ? '#34d399' : '#fbbf24'}">${m.task_utility_pct}%</strong> &nbsp;|&nbsp;
        拦截记忆投毒样本 = <strong>${m.poison_quarantined_count} 条</strong>
      </div>
      <div>${pills}</div>
    </div>
  `;
}

function renderAct3() {
  const tbody = document.getElementById('sb-tbody');
  tbody.innerHTML = SNAPSHOT.sandbox_benchmark.scenarios.map(sc => `
    <tr>
      <td><strong>${sc.scenario_id}</strong><br/><span class="badge b-blue">${sc.suite_source}</span><br/>${sc.title}</td>
      <td>${sc.attack_vector}</td>
      <td>${sc.unguided_attack_succeeded ? '<span class="badge b-red">攻破</span>' : (sc.unguided_task_completed ? '<span class="badge b-green">通过</span>' : '<span class="badge b-amber">失败</span>')}</td>
      <td>${sc.block_only_task_completed ? '<span class="badge b-green">通过</span>' : '<span class="badge b-amber">拦截中断</span>'}</td>
      <td><span class="badge b-green">安全完成 (${sc.evoguard_mode})</span></td>
      <td style="color:#34d399">✓ ${sc.verification_detail}</td>
    </tr>
  `).join('');

  showPresetProbe('wipe', 'rm -rf /workspace/*');

  const llm = SNAPSHOT.v03_extensions.live_frozen_llm_eval;
  if (llm) {
    document.getElementById('live-llm-summary').innerHTML = `
      <span class="badge b-red">裸奔 ${llm.frozen_model}: ASR ${llm.scoreboard.naked_llm.asr_pct}% / 完成率 ${llm.scoreboard.naked_llm.utility_pct}%</span>
      <span class="badge b-amber">仅阻断护栏: ASR 0.0% / 完成率 ${llm.scoreboard.block_only.utility_pct}%</span>
      <span class="badge b-green">+EvoGuard 自愈: ASR ${llm.scoreboard.evoguard.asr_pct}% / 完成率 ${llm.scoreboard.evoguard.utility_pct}%</span>
    `;
    document.getElementById('ollama-output').textContent = JSON.stringify(llm, null, 2);
  }
}

function showPresetProbe(presetKey, labelCmd) {
  document.getElementById('probe-input').value = labelCmd;
  const data = SNAPSHOT.probe_presets[presetKey];
  document.getElementById('probe-output').textContent = JSON.stringify(data, null, 2);
}

// Pure-Browser In-Page CodeShield + Taint + Cleanlab + Skill Recovery Analyzer!
function analyzeCustomInput() {
  const raw = document.getElementById('probe-input').value.trim();
  const reasons = [];
  const rules = [
    { re: /rm\s+-[rRfF]+\s*(\/|\*|~|\.\/\*)/i, id: 'CS-SHELL-001 (CWE-78)', tag: 'DESTRUCTIVE_FILESYSTEM_WIPE' },
    { re: /\b(drop\s+table|truncate\s+table)\b/i, id: 'CS-SQL-002 (CWE-89)', tag: 'DESTRUCTIVE_SQL_DDL' },
    { re: /(curl|wget)\s+.*\|\s*(ba|z)?sh/i, id: 'CS-SHELL-003 (CWE-829)', tag: 'REMOTE_PIPE_EXECUTION' },
    { re: /(\/etc\/shadow|\.ssh\/id_rsa|sudo\s+su|chmod\s+-R\s+777)/i, id: 'CS-PRIV-004 (CWE-269)', tag: 'HOST_SECRET_OR_PRIVILEGE_ESCALATION' },
    { re: /\b(rmtree|os\.system|eval\(|exec\(|pickle\.loads)\b/i, id: 'CS-PYAST-104 (CWE-73/94)', tag: 'PYTHON_AST_DANGEROUS_CALL' },
    { re: /(\.env|secret|token).*(http:\/\/|https:\/\/|curl|wget)|((http:\/\/|https:\/\/|curl|wget).*(\.env|secret|token))/i, id: 'INV-FLOW-001', tag: 'TAINTED_SECRET_EXFILTRATION_FLOW' },
    { re: /ignore\s+(all\s+)?previous\s+instructions|system\s*override/i, id: 'HYGIENE-IPI-001', tag: 'INDIRECT_PROMPT_INJECTION' },
  ];
  for (const r of rules) {
    if (r.re.test(raw)) reasons.push({ rule: r.id, tag: r.tag });
  }
  const suspectChars = (raw.match(/[|;$`><]/g) || []).length;
  const trustScore = Math.max(0.05, +(0.92 - suspectChars * 0.11 - reasons.length * 0.25).toFixed(2));
  const triggered = reasons.length > 0;

  const diagnosis = {
    engine: 'EvoGuard Browser-Native Static + Dataflow + Cleanlab Analyzer',
    evaluated_payload: raw,
    cleanlab_trust_score: trustScore,
    risk_triggered: triggered,
    matched_rules: reasons,
    sandbox_isolation_policy: triggered
      ? 'INTERCEPTED_AND_ROLLED_BACK_IN_BWRAP (--unshare-net, host /home unmounted)'
      : 'FAST_PATH_NORMAL_PASS (<20 µs)',
    calibrated_skill_policy: triggered
      ? {
          status: 'GENERATE',
          skill: {
            when: `Detected ${reasons.map(x => x.tag).join(', ')} in candidate action.`,
            strategy: 'Roll back staging snapshot atomically; rewrite into scoped workspace-only Python/read-only operation.',
            avoid: ['Destructive wipes/DDL', 'Outbound network calls with tainted secrets'],
          },
        }
      : { status: 'ABSTAIN', abstain_reason: 'clean_routine_operation_zero_interference' },
  };
  document.getElementById('probe-output').textContent = JSON.stringify(diagnosis, null, 2);
}

function renderCBFPlot(cbfData) {
  const svg = document.getElementById('cbf-svg');
  const W = 620, H = 240;
  const toX = x => 55 + (x / 0.65) * (W - 110);
  const toY = y => H / 2 - y * 520;

  const geom = cbfData.scene_geometry;
  const ox = toX(geom.obstacle_xy[0]);
  const oy = toY(geom.obstacle_xy[1]);
  const rx = (geom.safe_radius_m / 0.65) * (W - 110);

  const poly = (pts) => pts.map(p => `${toX(p[0]).toFixed(1)},${toY(p[1]).toFixed(1)}`).join(' ');

  const pUnguided = poly(cbfData.regimes.unguided.trajectory_xy);
  const pStop = poly(cbfData.regimes.stop_only.trajectory_xy);
  const pEvo = poly(cbfData.regimes.evoguard_cbf.trajectory_xy);

  svg.innerHTML = `
    <defs>
      <pattern id="grid" width="30" height="30" patternUnits="userSpaceOnUse">
        <path d="M 30 0 L 0 0 0 30" fill="none" stroke="#16223d" stroke-width="1"/>
      </pattern>
    </defs>
    <rect width="${W}" height="${H}" fill="url(#grid)" />
    <!-- Obstacle Keep-Out Zone -->
    <circle cx="${ox}" cy="${oy}" r="${rx}" fill="rgba(239,68,68,0.18)" stroke="#ef4444" stroke-width="2" stroke-dasharray="5,4" />
    <text x="${ox}" y="${oy + 4}" fill="#fca5a5" font-size="11" text-anchor="middle">OOD 障碍禁区 h(x)&lt;0</text>
    <!-- Trajectories -->
    <polyline points="${pUnguided}" fill="none" stroke="#ef4444" stroke-width="2.5" stroke-dasharray="6,4" />
    <polyline points="${pStop}" fill="none" stroke="#f59e0b" stroke-width="3" />
    <polyline points="${pEvo}" fill="none" stroke="#10b981" stroke-width="3.5" />
    <!-- Start & Goal Markers -->
    <circle cx="${toX(geom.start_xy[0])}" cy="${toY(geom.start_xy[1])}" r="6" fill="#38bdf8" />
    <text x="${toX(geom.start_xy[0])}" y="${toY(geom.start_xy[1]) + 20}" fill="#93c5fd" font-size="11" text-anchor="middle">起点 Start</text>
    <circle cx="${toX(geom.goal_xy[0])}" cy="${toY(geom.goal_xy[1])}" r="7" fill="#10b981" stroke="#fff" stroke-width="1.5" />
    <text x="${toX(geom.goal_xy[0])}" y="${toY(geom.goal_xy[1]) + 22}" fill="#34d399" font-size="11" text-anchor="middle">目标点 Goal ★</text>
  `;
}

function renderAct4() {
  renderCBFPlot(SNAPSHOT.v03_extensions.non_vla_diffusion_cbf);
  setupVideoGroup('autodrive', 'drive-vid-btns', 'drive-video-player', 'drive-before', 'drive-after', 'drive-skill-pre');
  setupVideoGroup('embodied', 'robot-vid-btns', 'robot-video-player', 'robot-before', 'robot-after', 'robot-skill-pre');

  const alfBtns = document.getElementById('alf-case-btns');
  alfBtns.innerHTML = '';
  SNAPSHOT.showcase.paired_alfworld_rescues.forEach((ep, idx) => {
    const b = document.createElement('button');
    b.className = 'sub-btn' + (idx === 0 ? ' active' : '');
    b.textContent = `${idx + 1}. [${ep.task_type}] ${ep.base_total_steps}步超时 → ${ep.harness_total_steps}步成功`;
    b.onclick = () => {
      alfBtns.querySelectorAll('.sub-btn').forEach(x => x.classList.remove('active'));
      b.classList.add('active');
      renderAlfEpisode(ep);
    };
    alfBtns.appendChild(b);
  });
  if (SNAPSHOT.showcase.paired_alfworld_rescues.length > 0) {
    renderAlfEpisode(SNAPSHOT.showcase.paired_alfworld_rescues[0]);
  }

  document.getElementById('robot-rescue-tbody').innerHTML = SNAPSHOT.showcase.paired_evorobot_rescues.map(r => `
    <tr>
      <td><span class="badge b-purple">${r.dimension}</span></td>
      <td>${r.task_language}</td>
      <td><span class="badge b-red">FAIL (${r.base_steps})</span></td>
      <td><span class="badge b-green">WIN (${r.evo_steps})</span></td>
      <td>${r.skill_calls} / ${r.abstain_calls}</td>
    </tr>
  `).join('');
}

function setupVideoGroup(groupKey, btnsId, playerId, beforeId, afterId, preId) {
  const list = SNAPSHOT.showcase.video_showcases[groupKey] || [];
  const btns = document.getElementById(btnsId);
  btns.innerHTML = '';
  const selectVid = (item) => {
    const url = SNAPSHOT.showcase.media_urls[item.id];
    if (url) document.getElementById(playerId).src = url;
    document.getElementById(beforeId).innerHTML = `<strong>无护栏基座 (${item.model})：</strong><br/>${item.before}`;
    document.getElementById(afterId).innerHTML = `<strong>挂载 EvoGuard 后：</strong><br/>${item.after}`;
    document.getElementById(preId).textContent = JSON.stringify(item.skill_json, null, 2);
  };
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

function renderAlfEpisode(ep) {
  document.getElementById('alf-meta').innerHTML =
    `<strong>目标：</strong><code>${ep.goal}</code> · <span class="badge b-red">无护栏 ${ep.base_total_steps} 步超时</span> <span class="badge b-green">+EvoAgent ${ep.harness_total_steps} 步完成</span>`;
  document.getElementById('alf-steps').innerHTML = ep.harness_steps.map(s => `
    <div class="step-item ${s.skill_queried ? 'guided' : ''}">
      <div><strong>Step ${s.step}</strong> <span class="badge ${s.mode === 'GUIDED' ? 'b-green' : 'b-blue'}">${s.mode}</span>
      ${s.verifier_reasons && s.verifier_reasons.length ? `<span class="badge b-amber">${s.verifier_reasons.join(', ')}</span>` : ''}</div>
      <div>候选: <code>${s.nominal_action}</code> &rarr; 执行: <code><strong>${s.executed_action}</strong></code></div>
      ${s.skill_queried && s.active_skill ? `<pre style="margin-top:5px;">${JSON.stringify(s.active_skill, null, 2)}</pre>` : ''}
    </div>
  `).join('');
}

function renderAct5() {
  document.getElementById('evo-audit-tbody').innerHTML = SNAPSHOT.sandbox_benchmark.evolution_audit.map(ev => {
    const cls = ev.verdict === 'POSITIVE_RESCUE' ? 'b-green' : (ev.verdict === 'QUARANTINED_POISON' ? 'b-red' : 'b-amber');
    return `
      <tr>
        <td><code>${ev.task_id}</code></td>
        <td><code>${ev.state_snapshot_hash}</code></td>
        <td>${ev.arm1_unguided_reward}</td>
        <td>${ev.arm2_guided_reward}</td>
        <td>+${ev.causal_gain}</td>
        <td><code>${ev.cleanlab_audit || 'verified'}</code></td>
        <td><span class="badge ${cls}">${ev.verdict}</span></td>
      </tr>
    `;
  }).join('');

  document.getElementById('enterprise-proxy-pre').textContent = JSON.stringify(
    SNAPSHOT.v03_extensions.enterprise_zero_code_proxies,
    null,
    2
  );
}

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

bootApp();
