(() => {
  'use strict';

  const EXPECTED_PIN_HASH = '46863d0d8b5caae77cf8090610e2a26cfbc2d107bc1342c162dde66d2c55f488';
  const GATE_KEY = 'pa_gate_v1';
  const NOTES_KEY = 'fr_notes_v1';
  const MUTE_KEY = 'fr_mute_v1';
  const ANSWERS_KEY = 'fr_answers_v1';

  const core = window.FR_CORE || {};
  const state = {
    pinBuf: '',
    muted: localGet(MUTE_KEY) === '1',
    tab: 'penalty',
    penaltyFilter: '全部',
    liveItems: [],
    liveUpdated: '',
    answers: localJSON(ANSWERS_KEY, {}),
    notes: localJSON(NOTES_KEY, []),
    flowIdx: 0,
    flowStep: 0,
    segIdx: 0,
    creditTape: ['/', '/', '/', '/', '/', '/', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N'],
    search: ''
  };

  /* ===== Pure-JS Synchronous SHA-256 (works on HTTPS & plain HTTP LAN) ===== */
  function sha256Hex(input) {
    const str = unescape(encodeURIComponent(String(input)));
    const bytes = [];
    for (let i = 0; i < str.length; i++) bytes.push(str.charCodeAt(i));
    const K = [
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ];
    let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a;
    let h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;

    const bitLen = bytes.length * 8;
    bytes.push(0x80);
    while ((bytes.length % 64) !== 56) bytes.push(0);
    const hi = Math.floor(bitLen / 0x100000000);
    const lo = bitLen >>> 0;
    bytes.push((hi>>>24)&255,(hi>>>16)&255,(hi>>>8)&255,hi&255,(lo>>>24)&255,(lo>>>16)&255,(lo>>>8)&255,lo&255);

    const w = new Array(64);
    const rotr = (n, x) => (x >>> n) | (x << (32 - n));
    for (let i = 0; i < bytes.length; i += 64) {
      for (let t = 0; t < 16; t++) {
        w[t] = (bytes[i+t*4]<<24) | (bytes[i+t*4+1]<<16) | (bytes[i+t*4+2]<<8) | bytes[i+t*4+3];
      }
      for (let t = 16; t < 64; t++) {
        const s0 = rotr(7, w[t-15]) ^ rotr(18, w[t-15]) ^ (w[t-15] >>> 3);
        const s1 = rotr(17, w[t-2]) ^ rotr(19, w[t-2]) ^ (w[t-2] >>> 10);
        w[t] = (w[t-16] + s0 + w[t-7] + s1) | 0;
      }
      let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for (let t = 0; t < 64; t++) {
        const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
        const ch = (e & f) ^ ((~e) & g);
        const temp1 = (h + S1 + ch + K[t] + w[t]) | 0;
        const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) | 0;
        h=g; g=f; f=e; e=(d+temp1)|0; d=c; c=b; b=a; a=(temp1+temp2)|0;
      }
      h0=(h0+a)|0; h1=(h1+b)|0; h2=(h2+c)|0; h3=(h3+d)|0;
      h4=(h4+e)|0; h5=(h5+f)|0; h6=(h6+g)|0; h7=(h7+h)|0;
    }
    return [h0,h1,h2,h3,h4,h5,h6,h7].map(v => (v>>>0).toString(16).padStart(8,'0')).join('');
  }

  /* ===== Helpers ===== */
  function localGet(k) { try { return localStorage.getItem(k); } catch { return null; } }
  function localSet(k, v) { try { localStorage.setItem(k, v); } catch {} }
  function localDel(k) { try { localStorage.removeItem(k); } catch {} }
  function localJSON(k, fb) { try { const r = localStorage.getItem(k); return r ? JSON.parse(r) : fb; } catch { return fb; } }

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
  }
  function safeUrl(u) {
    try {
      const parsed = new URL(String(u));
      return (parsed.protocol === 'https:' || parsed.protocol === 'http:') ? parsed.href : '';
    } catch { return ''; }
  }

  let audioCtx = null;
  function tick(freq = 480, dur = 0.022) {
    if (navigator.vibrate) try { navigator.vibrate(10); } catch {}
    if (state.muted) return;
    try {
      if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
      if (audioCtx.state === 'suspended') audioCtx.resume();
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = 'sine';
      osc.frequency.setValueAtTime(freq, audioCtx.currentTime);
      osc.frequency.exponentialRampToValueAtTime(freq * 0.5, audioCtx.currentTime + dur);
      gain.gain.setValueAtTime(0.055, audioCtx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.0001, audioCtx.currentTime + dur);
      osc.connect(gain); gain.connect(audioCtx.destination);
      osc.start(); osc.stop(audioCtx.currentTime + dur);
    } catch {}
  }

  let toastTimer = null;
  function toast(msg) {
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 1800);
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      toast('已复制');
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); toast('已复制'); } catch { toast('复制失败'); }
      ta.remove();
    }
  }

  /* ===== PIN Gate ===== */
  function updatePinDots() {
    document.querySelectorAll('#pin-dots span').forEach((sp, i) => {
      sp.classList.toggle('filled', i < state.pinBuf.length);
    });
  }
  function unlockApp() {
    document.getElementById('pin-gate').classList.add('hidden');
    document.getElementById('pin-gate').setAttribute('aria-hidden', 'true');
    document.getElementById('app').classList.remove('hidden');
    renderAll();
    loadLiveFeed();
  }
  function lockApp() {
    localDel(GATE_KEY);
    state.pinBuf = '';
    updatePinDots();
    document.getElementById('pin-err').textContent = '';
    document.getElementById('app').classList.add('hidden');
    document.getElementById('pin-gate').classList.remove('hidden');
    document.getElementById('pin-gate').setAttribute('aria-hidden', 'false');
    tick(320, 0.03);
  }
  function handlePinKey(k) {
    const errEl = document.getElementById('pin-err');
    errEl.textContent = '';
    tick(460 + state.pinBuf.length * 40, 0.018);
    if (k === 'clear') { state.pinBuf = ''; updatePinDots(); return; }
    if (k === 'del') { state.pinBuf = state.pinBuf.slice(0, -1); updatePinDots(); return; }
    if (state.pinBuf.length >= 4) return;
    state.pinBuf += k;
    updatePinDots();
    if (state.pinBuf.length === 4) {
      const digest = sha256Hex('pocket-atlas-v1:' + state.pinBuf);
      if (digest === EXPECTED_PIN_HASH) {
        localSet(GATE_KEY, EXPECTED_PIN_HASH);
        tick(780, 0.04);
        setTimeout(unlockApp, 90);
      } else {
        tick(170, 0.08);
        errEl.textContent = '通行码不正确';
        state.pinBuf = '';
        setTimeout(updatePinDots, 180);
      }
    }
  }

  /* ===== Live Feed Loader ===== */
  async function loadLiveFeed() {
    const statusEl = document.getElementById('feed-status');
    try {
      const res = await fetch('./data/live-feed.json', { cache: 'no-store' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      state.liveItems = Array.isArray(data.items) ? data.items : [];
      state.liveUpdated = data.updated_at || '';
      if (statusEl) {
        statusEl.textContent = state.liveItems.length
          ? `公开动态 ${state.liveItems.length} 条 · ${state.liveUpdated.slice(0, 10)}`
          : '公开法定底池就绪';
      }
      renderPenalty();
    } catch {
      if (statusEl) statusEl.textContent = '离线模式 · 12 案底池';
    }
  }

  function renderNoteInline(refId, refTitle) {
    return `
      <details class="note-inline">
        <summary>✎ 记一句「旧认知 → 新视角」</summary>
        <div class="note-inline-fields" data-ref-id="${esc(refId)}" data-ref-title="${esc(refTitle)}">
          <input class="note-input" data-field="old" placeholder="旧认知（以前以为口径是…）" />
          <input class="note-input" data-field="next" placeholder="新视角（核心检核点在…）" />
          <div class="btn-row">
            <button type="button" class="btn sm" data-action="save-note">存入本地研习匣</button>
          </div>
        </div>
      </details>
    `;
  }

  function renderPenalty() {
    const el = document.getElementById('tab-penalty');
    const cats = ['全部', '公开动态', '风险分类', '资金流向/EAST', '1104/EAST', '人行统计', '二代征信', '大额暴露'];
    const baseDeck = core.PENALTY_DECK || [];

    const liveCards = state.liveItems.map(item => ({
      id: item.id,
      title: item.title,
      domain: item.tag || '公开动态',
      date: item.date || '',
      source: item.source || '公开政策动态',
      url: safeUrl(item.url),
      summary: item.summary || '',
      action: item.action || '',
      isLive: true
    }));

    let shown = [];
    if (state.penaltyFilter === '公开动态') shown = liveCards;
    else if (state.penaltyFilter === '全部') shown = [...liveCards.slice(0, 4), ...baseDeck];
    else shown = baseDeck.filter(c => c.domain.includes(state.penaltyFilter));

    el.innerHTML = `
      <div class="section-head">
        <h2 class="section-title">公开罚单反推 SQL 检核</h2>
        <span class="tag seal">${shown.length} 案</span>
      </div>
      <div class="compliance-bar">仅引用国家金监局、中国人民银行公开法规及通用教学逻辑表名示意，绝不含任何机构内部表结构与真实客户信息。</div>
      <div class="chip-row">
        ${cats.map(c => `<button type="button" class="chip ${state.penaltyFilter === c ? 'active' : ''}" data-filter="${esc(c)}">${esc(c)}</button>`).join('')}
      </div>
      ${shown.length === 0 ? '<div class="empty-msg">该筛选下暂无动态，可切回「全部」。</div>' : ''}
      ${shown.map(card => {
        if (card.isLive) {
          return `
            <article class="card stamp-top">
              <div class="card-meta">
                <span><span class="tag brass">${esc(card.domain)}</span> ${esc(card.source)}</span>
                <span>${esc(card.date)}</span>
              </div>
              <h3 class="card-title">${esc(card.title)}</h3>
              <p class="card-body">${esc(card.summary)}</p>
              <div class="reveal-box">
                <h4>数仓与报送关注点</h4>
                <p>${esc(card.action || '对照公开制度检查对应报送口径、数据粒度及总分勾稽关系。')}</p>
                ${card.url ? `<a class="link-out" href="${esc(card.url)}" target="_blank" rel="noopener noreferrer">查阅公开原文 ↗</a>` : ''}
              </div>
              ${renderNoteInline(card.id, card.title)}
            </article>
          `;
        }
        const picked = state.answers[card.id];
        const revealed = picked !== undefined;
        return `
          <article class="card">
            <div class="card-meta">
              <span><span class="tag seal">${esc(card.domain)}</span></span>
              <span>${card.impactedSystems.map(s => esc(s)).join(' · ')}</span>
            </div>
            <h3 class="card-title">${esc(card.title)}</h3>
            <p class="card-body">${esc(card.summary)}</p>
            <div class="opt-list">
              ${card.options.map((opt, idx) => {
                let cls = 'opt-btn';
                if (revealed) {
                  if (idx === card.correctIndex) cls += ' picked-ok';
                  else if (idx === picked) cls += ' picked-bad';
                }
                return `<button type="button" class="${cls}" data-card="${esc(card.id)}" data-idx="${idx}"><span class="opt-k">${String.fromCharCode(65 + idx)}</span><span>${esc(opt)}</span></button>`;
              }).join('')}
            </div>
            ${revealed ? `
              <div class="reveal-box">
                <h4>${picked === card.correctIndex ? '✓ 精准识别' : '× 复核口径'} · 公开法规依据</h4>
                <p>${esc(card.statute)}</p>
                <h4>通用教学逻辑 SQL 检核示意</h4>
                <pre class="sql-block">${esc(card.sqlGuardrail)}</pre>
                <div style="display:flex;justify-content:flex-end;margin-bottom:8px"><button type="button" class="btn ghost sm" data-copy="${esc(card.sqlGuardrail)}">复制 SQL 示意</button></div>
                <h4>数仓架构护栏</h4>
                <p>${esc(card.dataArchNote)}</p>
              </div>
              ${renderNoteInline(card.id, card.title)}
            ` : ''}
          </article>
        `;
      }).join('')}
    `;
  }

  function renderFlows() {
    const el = document.getElementById('tab-flows');
    const flows = core.BUSINESS_FLOWS || [];
    const cur = flows[state.flowIdx] || flows[0];
    if (!cur) return;
    const step = cur.steps[state.flowStep] || cur.steps[0];

    el.innerHTML = `
      <div class="section-head">
        <h2 class="section-title">业务穿透四套报送</h2>
        <span class="tag brass">${flows.length} 条主链</span>
      </div>
      <div class="chip-row">
        ${flows.map((f, idx) => `<button type="button" class="chip ${idx === state.flowIdx ? 'active' : ''}" data-flow="${idx}">${esc(f.tag)} · ${esc(f.title.slice(0, 8))}</button>`).join('')}
      </div>
      <article class="card stamp-top">
        <div class="card-meta">
          <span class="tag seal">${esc(cur.tag)}</span>
          <span style="font-family:var(--mono);font-weight:700">第 ${state.flowStep + 1} / ${cur.steps.length} 阶段</span>
        </div>
        <h3 class="card-title">${esc(cur.title)}</h3>
        <p class="card-body">${esc(cur.desc)}</p>
        <div class="step-track">
          ${cur.steps.map((_, i) => `<button type="button" aria-label="阶段${i+1}" class="step-seg ${i < state.flowStep ? 'done' : i === state.flowStep ? 'curr' : ''}" data-flow-step="${i}"></button>`).join('')}
        </div>
        <div class="reveal-box">
          <h4>${esc(step.title)}</h4>
          <div class="entry-box">
            ${step.entries.map(en => `<div class="entry-line ${en.side === 'dr' ? 'dr' : 'cr'}">${esc(en.text)}</div>`).join('')}
          </div>
          <h4>风险分类 / ECL / RWA 联动</h4>
          <p>${esc(step.risk)}</p>
          <h4>四大监管报送口径对照</h4>
          <div class="matrix-grid">
            <div class="matrix-cell m-1104"><div class="matrix-k">1104 非现场监管报表</div><div class="matrix-v">${esc(step.matrix.r1104)}</div></div>
            <div class="matrix-cell m-east"><div class="matrix-k">EAST 5.0 明细级</div><div class="matrix-v">${esc(step.matrix.east)}</div></div>
            <div class="matrix-cell m-pboc"><div class="matrix-k">人行金融统计大集中</div><div class="matrix-v">${esc(step.matrix.pboc)}</div></div>
            <div class="matrix-cell m-ybt"><div class="matrix-k">监管一表通（融合趋势）</div><div class="matrix-v">${esc(step.matrix.ybt)}</div></div>
          </div>
        </div>
        <div class="step-nav" style="display:flex;justify-content:space-between;margin-top:12px;gap:8px">
          <button type="button" class="btn ghost" id="fl-prev" ${state.flowStep === 0 ? 'disabled' : ''}>← 上一阶段</button>
          <button type="button" class="btn" id="fl-next" ${state.flowStep === cur.steps.length - 1 ? 'disabled' : ''}>下一阶段 →</button>
        </div>
        ${renderNoteInline(cur.id, cur.title)}
      </article>
    `;
  }

  function renderCredit() {
    const el = document.getElementById('tab-credit');
    const segs = core.CREDIT_SEGMENTS || [];
    const curSeg = segs[state.segIdx] || segs[0];
    const codes = core.CREDIT_STATUS_CODES || [];
    const rejects = core.CREDIT_REJECT_CODES || [];

    const tape = state.creditTape;
    const overdueCount = tape.filter(ch => ['1','2','3','4','5','6','7'].includes(ch)).length;
    const maxLevel = tape.reduce((mx, ch) => (/^[1-7]$/.test(ch) ? Math.max(mx, Number(ch)) : mx), 0);
    const hasSevere = maxLevel >= 4;
    const hasClosed = ['C','G','Z'].includes(tape[tape.length - 1]);

    let hint = '状态正常：按月正常滚动报送 H 段即可。';
    if (hasClosed) hint = '终态事件(C/G/Z)：必须触发 T+1 快速报送更新非月度表现段(G段)，保留 5 年历史展示。';
    else if (hasSevere) hint = `已触及逾期状态 ${maxLevel}（>90天）：五级分类刚性至少次级，不良报送前务必确认事先告知留痕！`;
    else if (overdueCount > 0) hint = `近 24 期累计 ${overdueCount} 个逾期月（最高状态 ${maxLevel}）：留意连续递增不得跳跃。`;

    el.innerHTML = `
      <div class="section-head">
        <h2 class="section-title">二代征信沙盘</h2>
        <span class="tag brass">210 / 410</span>
      </div>

      <article class="card stamp-top">
        <div class="card-meta"><span class="tag seal">24 个月还款状态串模拟器</span><span>点击代码向后滚存 1 期</span></div>
        <div class="strip-24">
          ${tape.map((ch, idx) => `<div class="m-cell c-${ch === '/' ? 'slash' : esc(ch)}" title="第 ${idx + 1} 期">${esc(ch)}</div>`).join('')}
        </div>
        <div class="keypad-credit">
          ${['N','1','2','3','4','5','6','7','C','G'].map(k => `<button type="button" class="k-btn" data-credit-push="${k}">${k}</button>`).join('')}
        </div>
        <div class="btn-row" style="margin-bottom:8px">
          <button type="button" class="btn ghost sm" data-credit-push="Z">以资抵债 Z</button>
          <button type="button" class="btn ghost sm" id="credit-reset">重置 24 期</button>
          <button type="button" class="btn ghost sm" data-copy="${esc(tape.join(''))}">复制状态串</button>
        </div>
        <div class="stat-row">
          <div class="stat-box"><span>24期逾期月数</span><strong>${overdueCount}</strong></div>
          <div class="stat-box"><span>最高逾期码</span><strong>${maxLevel || '—'}</strong></div>
          <div class="stat-box"><span>红线提示</span><strong style="font-size:12px;color:${hasSevere ? 'var(--seal)' : 'var(--ok)'}">${hasSevere ? '至少次级' : hasClosed ? 'T+1 更新' : '合规'}</strong></div>
        </div>
        <div class="reveal-box" style="margin-top:10px"><p>${esc(hint)}</p></div>
        <div class="card-body" style="margin:8px 0 0;font-size:12px">
          ${codes.map(c => `<span style="display:inline-block;margin:2px 6px 2px 0"><strong>${esc(c.code)}</strong>=${esc(c.label)}</span>`).join('')}
        </div>
      </article>

      <article class="card">
        <div class="card-meta"><span class="tag">报文段拆解 A–I</span><span>${esc(curSeg.scope)}</span></div>
        <div class="seg-grid">
          ${segs.map((s, i) => `<button type="button" class="seg-pill ${i === state.segIdx ? 'active' : ''}" data-seg="${i}">${esc(s.code)}段</button>`).join('')}
        </div>
        <div class="reveal-box">
          <h4>${esc(curSeg.code)} 段 · ${esc(curSeg.name)}（${esc(curSeg.scope)}）</h4>
          <p>${esc(curSeg.desc)}</p>
        </div>
      </article>

      <div class="section-head" style="margin-top:14px">
        <h3 class="section-title" style="font-size:16px">高频校验退回码与异议闭环</h3>
        <span class="tag">${rejects.length} 条</span>
      </div>
      ${rejects.map(r => `
        <article class="card" style="padding:12px">
          <div class="card-meta"><span class="tag seal">${esc(r.code)}</span><span>${esc(r.stage)}</span></div>
          <p class="card-body" style="margin:0 0 6px"><strong>退回原因：</strong>${esc(r.reason)}</p>
          <p class="card-body" style="margin:0;color:var(--ok)"><strong>拦截方案：</strong>${esc(r.fix)}</p>
        </article>
      `).join('')}
    `;
  }

  function buildSearchResults(q) {
    const query = q.trim().toLowerCase();
    if (!query) return [];
    const out = [];
    (core.PENALTY_DECK || []).forEach(c => {
      if ((c.title + c.domain + c.summary + c.statute + c.sqlGuardrail).toLowerCase().includes(query)) {
        out.push({ kind: `罚单 · ${c.domain}`, title: c.title, detail: c.statute });
      }
    });
    (core.BUSINESS_FLOWS || []).forEach(f => {
      if ((f.title + f.tag + f.desc + JSON.stringify(f.steps)).toLowerCase().includes(query)) {
        out.push({ kind: `业务 · ${f.tag}`, title: f.title, detail: f.desc });
      }
    });
    (core.CREDIT_REJECT_CODES || []).forEach(r => {
      if ((r.code + r.stage + r.reason + r.fix).toLowerCase().includes(query)) {
        out.push({ kind: `征信 · ${r.code}`, title: r.reason, detail: r.fix });
      }
    });
    (core.STATUTES || []).forEach(s => {
      if ((s.name + s.domain + s.oldRule + s.newRule + s.sqlImpact).toLowerCase().includes(query)) {
        out.push({ kind: `法规 · ${s.domain}`, title: s.name, detail: s.newRule });
      }
    });
    return out.slice(0, 15);
  }

  function renderStatutes() {
    const el = document.getElementById('tab-statutes');
    const statutes = core.STATUTES || [];
    const hits = buildSearchResults(state.search);

    el.innerHTML = `
      <div class="section-head">
        <h2 class="section-title">核心制度脉络与研习匣</h2>
        <span class="tag brass">${statutes.length} 部</span>
      </div>
      <div class="card">
        <input id="global-search" class="search-input" type="search" placeholder="搜法规、口径、报表（如 重组 / LTV / G01 / T+1 / 匿名客户）" value="${esc(state.search)}" />
        ${state.search.trim() ? `
          <div style="margin-top:10px">
            ${hits.length === 0 ? '<p class="card-body" style="margin:6px 0 0">未匹配到条目。</p>' : hits.map(h => `
              <div class="note-item">
                <div class="note-meta"><span>${esc(h.kind)}</span></div>
                <p><strong>${esc(h.title)}</strong></p>
                <p>${esc(h.detail)}</p>
              </div>
            `).join('')}
          </div>
        ` : ''}
      </div>

      <div class="card">
        <div class="card-meta"><span>本地研习匣 · 旧认知 → 新视角</span><span class="tag">${state.notes.length} 条</span></div>
        <div class="note-inline-fields" data-ref-id="manual" data-ref-title="法规随记">
          <input class="note-input" data-field="old" placeholder="旧认知（以前以为…）" />
          <input class="note-input" data-field="next" placeholder="新视角（核心红线是…）" />
          <div class="btn-row">
            <button type="button" class="btn sm" data-action="save-note">保存笔记</button>
            <button type="button" class="btn ghost sm" id="export-notes" ${state.notes.length === 0 ? 'disabled' : ''}>复制 Markdown</button>
          </div>
        </div>
        ${state.notes.map((n, i) => `
          <div class="note-item">
            <div class="note-meta"><span>${esc(n.date)} · ${esc(n.refTitle)}</span><button type="button" class="btn ghost sm" style="min-height:22px;padding:0 6px;font-size:10px" data-del-note="${i}">删</button></div>
            <p><strong>旧：</strong>${esc(n.old)}</p>
            <p><strong>新：</strong>${esc(n.next)}</p>
          </div>
        `).join('')}
      </div>

      ${statutes.map(s => `
        <article class="card">
          <div class="card-meta"><span class="tag seal">${esc(s.domain)}</span><span>${esc(s.issuer)}</span></div>
          <h3 class="card-title">${esc(s.name)}</h3>
          <div class="diff-box">
            <div class="diff-old"><strong>旧口径：</strong>${esc(s.oldRule)}</div>
            <div class="diff-new"><strong>现行红线：</strong>${esc(s.newRule)}</div>
          </div>
          <p class="card-body" style="margin:8px 0 0;font-size:12.6px"><strong>数仓/SQL 改造关注：</strong>${esc(s.sqlImpact)}</p>
        </article>
      `).join('')}
    `;
  }

  function renderAll() {
    renderPenalty();
    renderFlows();
    renderCredit();
    renderStatutes();
  }

  function switchTab(name) {
    state.tab = name;
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === 'tab-' + name));
    const sc = document.getElementById('main-scroll');
    if (sc) sc.scrollTop = 0;
    tick(460, 0.015);
  }

  /* ===== Events ===== */
  document.getElementById('pin-pad').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-key]');
    if (btn) handlePinKey(btn.dataset.key);
  });

  document.querySelector('.tabbar').addEventListener('click', (e) => {
    const btn = e.target.closest('.tab-btn');
    if (btn) switchTab(btn.dataset.tab);
  });

  document.getElementById('btn-mute').addEventListener('click', () => {
    state.muted = !state.muted;
    localSet(MUTE_KEY, state.muted ? '1' : '0');
    document.getElementById('btn-mute').textContent = state.muted ? '🔇' : '🔊';
    if (!state.muted) tick(580, 0.02);
  });

  document.getElementById('btn-lock').addEventListener('click', lockApp);

  const installSheet = document.getElementById('install-sheet');
  const btnInstall = document.getElementById('btn-install');
  const isStandalone = window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  if (!isStandalone && btnInstall) btnInstall.classList.remove('hidden');
  btnInstall?.addEventListener('click', () => { installSheet.classList.remove('hidden'); tick(520, 0.018); });
  document.getElementById('install-close')?.addEventListener('click', () => installSheet.classList.add('hidden'));
  installSheet?.addEventListener('click', (e) => { if (e.target === installSheet) installSheet.classList.add('hidden'); });

  document.getElementById('main-scroll').addEventListener('click', (e) => {
    const copyBtn = e.target.closest('[data-copy]');
    if (copyBtn) { tick(660, 0.016); copyText(copyBtn.dataset.copy); return; }

    const filterBtn = e.target.closest('[data-filter]');
    if (filterBtn) { state.penaltyFilter = filterBtn.dataset.filter; tick(460, 0.015); renderPenalty(); return; }

    const optBtn = e.target.closest('.opt-btn[data-card]');
    if (optBtn) {
      const id = optBtn.dataset.card;
      const idx = Number(optBtn.dataset.idx);
      state.answers[id] = idx;
      localSet(ANSWERS_KEY, JSON.stringify(state.answers));
      const card = (core.PENALTY_DECK || []).find(c => c.id === id);
      tick(card && idx === card.correctIndex ? 720 : 220, 0.035);
      renderPenalty();
      return;
    }

    const flowBtn = e.target.closest('[data-flow]');
    if (flowBtn) { state.flowIdx = Number(flowBtn.dataset.flow); state.flowStep = 0; tick(480, 0.015); renderFlows(); return; }

    const flTo = e.target.closest('[data-flow-step]');
    if (flTo) { state.flowStep = Number(flTo.dataset.flowStep); tick(520, 0.015); renderFlows(); return; }

    if (e.target.id === 'fl-prev') { if (state.flowStep > 0) { state.flowStep--; tick(420, 0.015); renderFlows(); } return; }
    if (e.target.id === 'fl-next') {
      const cur = (core.BUSINESS_FLOWS || [])[state.flowIdx];
      if (cur && state.flowStep < cur.steps.length - 1) { state.flowStep++; tick(560, 0.018); renderFlows(); }
      return;
    }

    const creditPush = e.target.closest('[data-credit-push]');
    if (creditPush) {
      const ch = creditPush.dataset.creditPush;
      state.creditTape = [...state.creditTape.slice(1), ch];
      tick(['4','5','6','7'].includes(ch) ? 260 : 560, 0.02);
      renderCredit();
      return;
    }
    if (e.target.id === 'credit-reset') {
      state.creditTape = ['/', '/', '/', '/', '/', '/', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N', 'N'];
      tick(400, 0.02);
      renderCredit();
      return;
    }

    const segBtn = e.target.closest('[data-seg]');
    if (segBtn) { state.segIdx = Number(segBtn.dataset.seg); tick(480, 0.014); renderCredit(); return; }

    const saveNoteBtn = e.target.closest('[data-action="save-note"]');
    if (saveNoteBtn) {
      const box = saveNoteBtn.closest('.note-inline-fields');
      const oldVal = box.querySelector('[data-field="old"]').value.trim();
      const nextVal = box.querySelector('[data-field="next"]').value.trim();
      if (!oldVal && !nextVal) { toast('先写一句再保存'); return; }
      state.notes.unshift({
        date: new Date().toISOString().slice(0, 10),
        refId: box.dataset.refId,
        refTitle: box.dataset.refTitle,
        old: oldVal || '（留空）',
        next: nextVal || '（留空）'
      });
      localSet(NOTES_KEY, JSON.stringify(state.notes));
      box.querySelector('[data-field="old"]').value = '';
      box.querySelector('[data-field="next"]').value = '';
      tick(720, 0.028);
      toast('已存入本地研习匣');
      renderStatutes();
      return;
    }

    const delNote = e.target.closest('[data-del-note]');
    if (delNote) {
      state.notes.splice(Number(delNote.dataset.delNote), 1);
      localSet(NOTES_KEY, JSON.stringify(state.notes));
      tick(360, 0.02);
      renderStatutes();
      return;
    }

    if (e.target.id === 'export-notes') {
      const md = '# 金规沙盘 · 研习笔记\n\n' + state.notes.map(n => `- **${n.date}｜${n.refTitle}**\n  - 旧认知：${n.old}\n  - 新视角：${n.next}`).join('\n');
      copyText(md);
    }
  });

  document.getElementById('main-scroll').addEventListener('input', (e) => {
    if (e.target.id === 'global-search') {
      const pos = e.target.selectionStart;
      state.search = e.target.value;
      renderStatutes();
      const ni = document.getElementById('global-search');
      if (ni) { ni.focus(); ni.setSelectionRange(pos, pos); }
    }
  });

  /* ===== Boot ===== */
  document.getElementById('btn-mute').textContent = state.muted ? '🔇' : '🔊';
  if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('./sw.js', { scope: './' }).catch(() => {});
    });
  }
  if (localGet(GATE_KEY) === EXPECTED_PIN_HASH) {
    unlockApp();
  } else {
    document.getElementById('pin-gate').setAttribute('aria-hidden', 'false');
  }
})();
