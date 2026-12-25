(() => {
  'use strict';

  const EXPECTED_PIN_HASH = '46863d0d8b5caae77cf8090610e2a26cfbc2d107bc1342c162dde66d2c55f488';
  const GATE_KEY = 'pa_gate_v1';
  const NOTES_KEY = 'tc_notes_v1';
  const MUTE_KEY = 'tc_mute_v1';
  const ANSWERS_KEY = 'tc_answers_v1';

  const core = window.TC_CORE || {};
  const state = {
    pinBuf: '',
    muted: localGet(MUTE_KEY) === '1',
    tab: 'mystery',
    mysteryFilter: '全部',
    liveItems: [],
    liveUpdated: '',
    answers: localJSON(ANSWERS_KEY, {}),
    notes: localJSON(NOTES_KEY, []),
    stepperIdx: 0,
    stepperStep: 0,
    langA: 'Rust',
    langB: 'Go',
    dimIdx: 0,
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
  function tick(freq = 640, dur = 0.022) {
    if (navigator.vibrate) try { navigator.vibrate(10); } catch {}
    if (state.muted) return;
    try {
      if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
      if (audioCtx.state === 'suspended') audioCtx.resume();
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = 'triangle';
      osc.frequency.setValueAtTime(freq, audioCtx.currentTime);
      osc.frequency.exponentialRampToValueAtTime(freq * 0.45, audioCtx.currentTime + dur);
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
    tick(340, 0.03);
  }
  function handlePinKey(k) {
    const errEl = document.getElementById('pin-err');
    errEl.textContent = '';
    tick(520 + state.pinBuf.length * 40, 0.018);
    if (k === 'clear') { state.pinBuf = ''; updatePinDots(); return; }
    if (k === 'del') { state.pinBuf = state.pinBuf.slice(0, -1); updatePinDots(); return; }
    if (state.pinBuf.length >= 4) return;
    state.pinBuf += k;
    updatePinDots();
    if (state.pinBuf.length === 4) {
      const digest = sha256Hex('pocket-atlas-v1:' + state.pinBuf);
      if (digest === EXPECTED_PIN_HASH) {
        localSet(GATE_KEY, EXPECTED_PIN_HASH);
        tick(880, 0.04);
        setTimeout(unlockApp, 90);
      } else {
        tick(180, 0.08);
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
          ? `活水 ${state.liveItems.length} 条 · ${state.liveUpdated.slice(0, 10)}`
          : '离线底池就绪';
      }
      renderMystery();
    } catch {
      if (statusEl) statusEl.textContent = '离线模式 · 内置 12 案';
    }
  }

  /* ===== Renderers ===== */
  function renderNoteInline(refId, refTitle) {
    return `
      <details class="note-inline">
        <summary>✎ 记一句「旧认知 → 新视角」</summary>
        <div class="note-inline-fields" data-ref-id="${esc(refId)}" data-ref-title="${esc(refTitle)}">
          <input class="note-input" data-field="old" placeholder="旧认知（以前我以为…）" />
          <input class="note-input" data-field="next" placeholder="新视角（现在明白了…）" />
          <div class="btn-row">
            <button type="button" class="btn sm" data-action="save-note">存入本地认知匣</button>
          </div>
        </div>
      </details>
    `;
  }

  function renderMystery() {
    const el = document.getElementById('tab-mystery');
    const cats = ['全部', '今日活水', 'Linux/容器', '网络/TCP', '网络安全', '分布式架构'];
    const baseDeck = core.MYSTERY_DECK || [];

    const liveCards = state.liveItems.map(item => ({
      id: item.id,
      title: item.title,
      category: '今日活水',
      tag: item.tag || 'LIVE',
      severity: item.severity || 'live',
      date: item.date || '',
      source: item.source || '公开情报',
      url: safeUrl(item.url),
      symptom: item.summary || '',
      guardrail: item.action || '',
      probeCmd: item.cmd || '',
      isLive: true
    }));

    let shown = [];
    if (state.mysteryFilter === '今日活水') {
      shown = liveCards;
    } else if (state.mysteryFilter === '全部') {
      shown = [...liveCards.slice(0, 6), ...baseDeck];
    } else {
      shown = baseDeck.filter(c => c.category === state.mysteryFilter);
    }

    el.innerHTML = `
      <div class="section-head">
        <h2 class="section-title">活水破案台</h2>
        <span class="tag">${shown.length} 张</span>
      </div>
      <div class="chip-row">
        ${cats.map(c => `<button type="button" class="chip ${state.mysteryFilter === c ? 'active' : ''}" data-filter="${esc(c)}">${esc(c)}</button>`).join('')}
      </div>
      ${shown.length === 0 ? '<div class="empty-msg">该分类暂无实时条目，切回「全部」可浏览全部内置破案卡。</div>' : ''}
      ${shown.map(card => {
        if (card.isLive) {
          return `
            <article class="card featured">
              <div class="card-meta">
                <span><span class="tag live">${esc(card.tag)}</span> ${esc(card.source)}</span>
                <span>${esc(card.date)}</span>
              </div>
              <h3 class="card-title">${esc(card.title)}</h3>
              <p class="card-body">${esc(card.symptom)}</p>
              ${card.guardrail ? `<div class="reveal-box"><h4>排查与防御要点</h4><p>${esc(card.guardrail)}</p>${card.probeCmd ? `<pre class="term">${esc(card.probeCmd)}</pre>` : ''}${card.url ? `<a class="link-out" href="${esc(card.url)}" target="_blank" rel="noopener noreferrer">查看公开原文 ↗</a>` : ''}</div>` : ''}
              ${renderNoteInline(card.id, card.title)}
            </article>
          `;
        }
        const picked = state.answers[card.id];
        const revealed = picked !== undefined;
        return `
          <article class="card">
            <div class="card-meta">
              <span><span class="tag ${card.severity === 'crit' ? 'crit' : ''}">${esc(card.tag)}</span> ${esc(card.category)}</span>
              <span>${esc(card.source)}</span>
            </div>
            <h3 class="card-title">${esc(card.title)}</h3>
            <p class="card-body">${esc(card.symptom)}</p>
            <div class="opt-list">
              ${card.hypotheses.map((opt, idx) => {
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
                <h4>${picked === card.correctIndex ? '✓ 命中根因' : '× 修正视角'} · 机理剖析</h4>
                <p>${esc(card.rootCause)}</p>
                <h4>防御护栏</h4>
                <p>${esc(card.guardrail)}</p>
                <pre class="term">${esc(card.probeCmd)}</pre>
                <div class="term-row"><button type="button" class="btn ghost sm" data-copy="${esc(card.probeCmd)}">复制命令</button></div>
              </div>
              ${renderNoteInline(card.id, card.title)}
            ` : ''}
          </article>
        `;
      }).join('')}
    `;
  }

  function renderStepper() {
    const el = document.getElementById('tab-stepper');
    const steppers = core.STEPPERS || [];
    const cur = steppers[state.stepperIdx] || steppers[0];
    if (!cur) return;
    const step = cur.steps[state.stepperStep] || cur.steps[0];
    const entries = Object.entries(step.state || {});

    el.innerHTML = `
      <div class="section-head">
        <h2 class="section-title">底层状态步进沙盘</h2>
        <span class="tag">${steppers.length} 套</span>
      </div>
      <div class="chip-row">
        ${steppers.map((s, idx) => `<button type="button" class="chip ${idx === state.stepperIdx ? 'active' : ''}" data-stepper="${idx}">${esc(s.tag)} · ${esc(s.title.slice(0, 10))}</button>`).join('')}
      </div>
      <article class="card featured">
        <div class="card-meta">
          <span class="tag">${esc(cur.tag)}</span>
          <span class="step-counter">第 ${state.stepperStep + 1} / ${cur.steps.length} 帧</span>
        </div>
        <h3 class="card-title">${esc(cur.title)}</h3>
        <p class="card-body">${esc(cur.desc)}</p>
        <div class="step-track">
          ${cur.steps.map((_, i) => `<button type="button" aria-label="第${i+1}步" class="step-seg ${i < state.stepperStep ? 'done' : i === state.stepperStep ? 'curr' : ''}" data-step-to="${i}"></button>`).join('')}
        </div>
        <div class="reveal-box">
          <h4>${esc(step.title)}</h4>
          <p>${esc(step.detail)}</p>
          <div class="state-grid">
            ${entries.map(([k, v]) => `<div class="state-cell"><span class="state-k">${esc(k)}</span><span class="state-v">${esc(v)}</span></div>`).join('')}
          </div>
          <pre class="term">${esc(step.cmd)}</pre>
          <div class="term-row"><button type="button" class="btn ghost sm" data-copy="${esc(step.cmd)}">复制命令</button></div>
        </div>
        <div class="step-nav">
          <button type="button" class="btn ghost" id="st-prev" ${state.stepperStep === 0 ? 'disabled' : ''}>← 上一帧</button>
          <button type="button" class="btn amber" id="st-next" ${state.stepperStep === cur.steps.length - 1 ? 'disabled' : ''}>下一帧 →</button>
        </div>
        ${renderNoteInline(cur.id, cur.title)}
      </article>
    `;
  }

  function renderLangs() {
    const el = document.getElementById('tab-langs');
    const dims = core.LANG_DIMENSIONS || [];
    const langs = core.LANGS || [];
    const sliceA = (core.LANG_SLICES?.[state.langA] || [])[state.dimIdx];
    const sliceB = (core.LANG_SLICES?.[state.langB] || [])[state.dimIdx];

    el.innerHTML = `
      <div class="section-head">
        <h2 class="section-title">六语横向切片盘</h2>
        <span class="tag">${langs.length}×${dims.length}=${langs.length * dims.length}</span>
      </div>
      <div class="chip-row">
        ${dims.map((d, idx) => `<button type="button" class="chip ${idx === state.dimIdx ? 'active' : ''}" data-dim="${idx}">${idx + 1}. ${esc(d)}</button>`).join('')}
      </div>
      <div class="card">
        <div class="card-meta"><span>主语言槽位 A</span><span class="tag">${esc(state.langA)}</span></div>
        <div class="lang-grid">
          ${langs.map(l => `<button type="button" class="lang-pill ${state.langA === l ? 'active' : ''}" data-lang-a="${esc(l)}">${esc(l)}</button>`).join('')}
        </div>
        <div class="card-meta"><span>对照语言槽位 B</span><span class="tag">${esc(state.langB)}</span></div>
        <div class="lang-grid" style="margin-bottom:0">
          ${langs.map(l => `<button type="button" class="lang-pill ${state.langB === l ? 'active' : ''}" data-lang-b="${esc(l)}">${esc(l)}</button>`).join('')}
        </div>
      </div>
      <div class="compare-pair">
        ${[[state.langA, sliceA], [state.langB, sliceB]].map(([lang, s]) => s ? `
          <article class="card">
            <div class="card-meta">
              <span class="tag">${esc(lang)}</span>
              <span>${esc(dims[state.dimIdx])}</span>
            </div>
            <h3 class="card-title">${esc(s.title)}</h3>
            <p class="card-body">${esc(s.note)}</p>
            <pre class="term">${esc(s.code)}</pre>
            <div class="term-row"><button type="button" class="btn ghost sm" data-copy="${esc(s.code)}">复制代码</button></div>
          </article>
        ` : '').join('')}
      </div>
    `;
  }

  function buildSearchResults(q) {
    const query = q.trim().toLowerCase();
    if (!query) return [];
    const out = [];
    (core.MYSTERY_DECK || []).forEach(c => {
      if ((c.title + c.symptom + c.rootCause + c.probeCmd + c.category).toLowerCase().includes(query)) {
        out.push({ kind: '破案卡', title: c.title, detail: c.guardrail, cmd: c.probeCmd });
      }
    });
    (core.STEPPERS || []).forEach(s => {
      if ((s.title + s.desc + s.tag + JSON.stringify(s.steps)).toLowerCase().includes(query)) {
        out.push({ kind: '步进沙盘', title: s.title, detail: s.desc, cmd: s.steps[0]?.cmd || '' });
      }
    });
    (core.LANGS || []).forEach(l => {
      (core.LANG_SLICES[l] || []).forEach((sl, i) => {
        if ((l + ' ' + sl.title + sl.note + sl.code + core.LANG_DIMENSIONS[i]).toLowerCase().includes(query)) {
          out.push({ kind: `${l} · ${core.LANG_DIMENSIONS[i]}`, title: sl.title, detail: sl.note, cmd: sl.code });
        }
      });
    });
    (core.EMERGENCY_PLAYBOOKS || []).forEach(p => {
      if ((p.area + p.title + p.cmd).toLowerCase().includes(query)) {
        out.push({ kind: `急救 · ${p.area}`, title: p.title, detail: '', cmd: p.cmd });
      }
    });
    return out.slice(0, 15);
  }

  function renderVault() {
    const el = document.getElementById('tab-vault');
    const playbooks = core.EMERGENCY_PLAYBOOKS || [];
    const hits = buildSearchResults(state.search);

    el.innerHTML = `
      <div class="section-head">
        <h2 class="section-title">30 秒急救与认知匣</h2>
        <span class="tag">${playbooks.length} 条</span>
      </div>
      <div class="card">
        <input id="global-search" class="search-input" type="search" placeholder="搜命令、关键字、协议（如 epoll / OOM / Rust / SSRF）" value="${esc(state.search)}" />
        ${state.search.trim() ? `
          <div style="margin-top:10px">
            ${hits.length === 0 ? '<p class="card-body" style="margin:6px 0 0">未匹配到条目。</p>' : hits.map(h => `
              <div class="note-item">
                <div class="note-meta"><span>${esc(h.kind)}</span></div>
                <p><strong>${esc(h.title)}</strong></p>
                ${h.detail ? `<p>${esc(h.detail)}</p>` : ''}
                ${h.cmd ? `<pre class="term">${esc(h.cmd)}</pre>` : ''}
              </div>
            `).join('')}
          </div>
        ` : ''}
      </div>

      <div class="card">
        <div class="card-meta"><span>本地认知匣 · 旧认知 → 新视角</span><span class="tag">${state.notes.length} 条</span></div>
        <div class="note-inline-fields" data-ref-id="manual" data-ref-title="随手记录">
          <input class="note-input" data-field="old" placeholder="旧认知（以前怎么想…）" />
          <input class="note-input" data-field="next" placeholder="新视角（今天顿悟…）" />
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

      ${playbooks.map(p => `
        <article class="card">
          <div class="card-meta"><span class="tag">${esc(p.area)}</span><span>30s 排查</span></div>
          <h3 class="card-title">${esc(p.title)}</h3>
          <pre class="term">${esc(p.cmd)}</pre>
          <div class="term-row"><button type="button" class="btn ghost sm" data-copy="${esc(p.cmd)}">复制清单</button></div>
        </article>
      `).join('')}
    `;
  }

  function renderAll() {
    renderMystery();
    renderStepper();
    renderLangs();
    renderVault();
  }

  function switchTab(name) {
    state.tab = name;
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === 'tab-' + name));
    const sc = document.getElementById('main-scroll');
    if (sc) sc.scrollTop = 0;
    tick(560, 0.015);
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
    if (!state.muted) tick(700, 0.02);
  });

  document.getElementById('btn-lock').addEventListener('click', lockApp);

  const installSheet = document.getElementById('install-sheet');
  const btnInstall = document.getElementById('btn-install');
  const isStandalone = window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  if (!isStandalone && btnInstall) btnInstall.classList.remove('hidden');
  btnInstall?.addEventListener('click', () => { installSheet.classList.remove('hidden'); tick(600, 0.018); });
  document.getElementById('install-close')?.addEventListener('click', () => installSheet.classList.add('hidden'));
  installSheet?.addEventListener('click', (e) => { if (e.target === installSheet) installSheet.classList.add('hidden'); });

  document.getElementById('main-scroll').addEventListener('click', (e) => {
    const copyBtn = e.target.closest('[data-copy]');
    if (copyBtn) { tick(760, 0.016); copyText(copyBtn.dataset.copy); return; }

    const filterBtn = e.target.closest('[data-filter]');
    if (filterBtn) { state.mysteryFilter = filterBtn.dataset.filter; tick(540, 0.015); renderMystery(); return; }

    const optBtn = e.target.closest('.opt-btn[data-card]');
    if (optBtn) {
      const id = optBtn.dataset.card;
      const idx = Number(optBtn.dataset.idx);
      state.answers[id] = idx;
      localSet(ANSWERS_KEY, JSON.stringify(state.answers));
      const card = (core.MYSTERY_DECK || []).find(c => c.id === id);
      tick(card && idx === card.correctIndex ? 820 : 240, 0.035);
      renderMystery();
      return;
    }

    const stBtn = e.target.closest('[data-stepper]');
    if (stBtn) { state.stepperIdx = Number(stBtn.dataset.stepper); state.stepperStep = 0; tick(580, 0.015); renderStepper(); return; }

    const stTo = e.target.closest('[data-step-to]');
    if (stTo) { state.stepperStep = Number(stTo.dataset.stepTo); tick(620, 0.015); renderStepper(); return; }

    if (e.target.id === 'st-prev') { if (state.stepperStep > 0) { state.stepperStep--; tick(480, 0.015); renderStepper(); } return; }
    if (e.target.id === 'st-next') {
      const cur = (core.STEPPERS || [])[state.stepperIdx];
      if (cur && state.stepperStep < cur.steps.length - 1) { state.stepperStep++; tick(680, 0.018); renderStepper(); }
      return;
    }

    const langA = e.target.closest('[data-lang-a]');
    if (langA) { state.langA = langA.dataset.langA; tick(580, 0.014); renderLangs(); return; }
    const langB = e.target.closest('[data-lang-b]');
    if (langB) { state.langB = langB.dataset.langB; tick(620, 0.014); renderLangs(); return; }
    const dimBtn = e.target.closest('[data-dim]');
    if (dimBtn) { state.dimIdx = Number(dimBtn.dataset.dim); tick(540, 0.014); renderLangs(); return; }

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
      tick(840, 0.028);
      toast('已存入本地认知匣');
      renderVault();
      return;
    }

    const delNote = e.target.closest('[data-del-note]');
    if (delNote) {
      state.notes.splice(Number(delNote.dataset.delNote), 1);
      localSet(NOTES_KEY, JSON.stringify(state.notes));
      tick(380, 0.02);
      renderVault();
      return;
    }

    if (e.target.id === 'export-notes') {
      const md = '# 极客沙盘 · 认知笔记\n\n' + state.notes.map(n => `- **${n.date}｜${n.refTitle}**\n  - 旧认知：${n.old}\n  - 新视角：${n.next}`).join('\n');
      copyText(md);
    }
  });

  document.getElementById('main-scroll').addEventListener('input', (e) => {
    if (e.target.id === 'global-search') {
      const pos = e.target.selectionStart;
      state.search = e.target.value;
      renderVault();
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
