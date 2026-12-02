/* 에듀브랜드랩 — 모바일 대시보드
 * 데이터는 data.enc.json (PBKDF2-SHA256 + AES-256-GCM) 에서 브라우저에서만 복호화한다.
 */
(() => {
  'use strict';

  const $ = (sel, root = document) => root.querySelector(sel);
  const WEEK = ['일', '월', '화', '수', '목', '금', '토'];

  const state = {
    env: null,
    data: null,
    pw: '',
    tab: 'schedule',
    seg: 'todo',
    todoFilter: '전체',
    mailFilter: 'major',
    mailLimit: 20,
    hiddenAt: 0,
  };

  /* ── 유틸 ───────────────────────────────────────────── */
  const pad = (n) => String(n).padStart(2, '0');
  const esc = (s) =>
    String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  function b64ToBytes(s) {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  function parseDay(s) {
    const [y, m, d] = String(s).split('-').map(Number);
    return new Date(y, m - 1, d);
  }

  function dayDiff(fromStr, toStr) {
    const a = parseDay(fromStr);
    const b = parseDay(toStr);
    return Math.round((b - a) / 86400000);
  }

  function fmtMD(s) {
    const d = parseDay(s);
    return `${d.getMonth() + 1}월 ${d.getDate()}일`;
  }

  function fmtDayLabel(s, today) {
    const d = parseDay(s);
    const diff = dayDiff(today, s);
    let tag = '';
    if (diff === 0) tag = '오늘';
    else if (diff === 1) tag = '내일';
    else if (diff > 1 && diff < 7) tag = `D-${diff}`;
    else if (diff < 0) tag = `D+${-diff}`;
    return {
      text: `${fmtMD(s)} ${WEEK[d.getDay()]}요일`,
      tag,
      isToday: diff === 0,
    };
  }

  function fmtMailTime(iso, today) {
    if (!iso) return '';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    const ds = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
    const diff = dayDiff(today, ds);
    const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
    if (diff === 0) return `오늘 ${hm}`;
    if (diff === -1) return `어제 ${hm}`;
    if (diff > -7) return `${diff * -1}일 전`;
    return `${d.getMonth() + 1}/${d.getDate()}`;
  }

  function nowMinutes() {
    const d = new Date();
    return d.getHours() * 60 + d.getMinutes();
  }

  function toMinutes(hhmm) {
    const [h, m] = String(hhmm || '0:0').split(':').map(Number);
    return h * 60 + m;
  }

  /* ── 복호화 ─────────────────────────────────────────── */
  async function loadEnvelope(force = false) {
    const url = `./data.enc.json${force ? `?t=${Date.now()}` : ''}`;
    const res = await fetch(url, { cache: force ? 'reload' : 'default' });
    if (!res.ok) throw new Error('데이터를 불러오지 못했습니다');
    return res.json();
  }

  async function deriveKey(password, kdf) {
    const base = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey'],
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: b64ToBytes(kdf.salt), iterations: kdf.iterations, hash: 'SHA-256' },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt'],
    );
  }

  async function decryptWith(password, env) {
    const key = await deriveKey(password, env.kdf);
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(env.iv) }, key, b64ToBytes(env.data),
    );
    return JSON.parse(new TextDecoder().decode(plain));
  }

  /* ── 잠금 화면 ──────────────────────────────────────── */
  const lockEl = $('#lock');
  const appEl = $('#app');
  const dots = [...document.querySelectorAll('#dots span')];
  const msgEl = $('#lockMsg');
  let buffer = '';
  let busy = false;

  function paintDots() {
    dots.forEach((d, i) => d.classList.toggle('on', i < buffer.length));
  }

  function resetInput(message) {
    buffer = '';
    paintDots();
    if (message) msgEl.textContent = message;
  }

  async function pressKey(key) {
    if (busy) return;
    msgEl.textContent = '';
    if (key === 'del') {
      buffer = buffer.slice(0, -1);
      paintDots();
      return;
    }
    if (key === 'clear') {
      resetInput('');
      return;
    }
    if (buffer.length >= 4) return;
    buffer += key;
    paintDots();
    if (buffer.length === 4) {
      busy = true;
      $('#lockSub').textContent = '여는 중…';
      try {
        const env = state.env || (state.env = await loadEnvelope());
        const data = await decryptWith(buffer, env);
        state.pw = buffer;
        state.data = data;
        openApp();
      } catch (err) {
        resetInput('비밀번호가 맞지 않습니다');
        const card = $('.lock-card');
        card.classList.remove('shake');
        void card.offsetWidth;
        card.classList.add('shake');
      } finally {
        busy = false;
        $('#lockSub').textContent = '비밀번호 4자리를 입력하세요';
      }
    }
  }

  $('#keypad').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-key]');
    if (btn) pressKey(btn.dataset.key);
  });

  document.addEventListener('keydown', (e) => {
    if (lockEl.hidden) return;
    if (/^[0-9]$/.test(e.key)) pressKey(e.key);
    else if (e.key === 'Backspace') pressKey('del');
    else if (e.key === 'Escape') pressKey('clear');
  });

  function openApp() {
    lockEl.hidden = true;
    lockEl.style.display = 'none';
    appEl.hidden = false;
    render();
    window.scrollTo(0, 0);
  }

  function lock() {
    state.data = null;
    state.pw = '';
    buffer = '';
    paintDots();
    msgEl.textContent = '';
    appEl.hidden = true;
    lockEl.hidden = false;
    lockEl.style.display = '';
    window.scrollTo(0, 0);
  }

  $('#lockBtn').addEventListener('click', lock);

  /* ── 렌더 ───────────────────────────────────────────── */
  const esc2 = (v) => esc(v);

  function render() {
    const d = state.data;
    if (!d) return;
    renderSchedule(d);
    renderTodo(d);
    renderOffice(d);
    document.querySelectorAll('.tab').forEach((t) => {
      t.classList.toggle('is-active', t.dataset.tab === state.tab);
    });
  }

  function counts(d) {
    const todayEvents = d.events.filter((e) => e.date === d.today).length;
    const openTodos = d.todos.length;
    const majorMails = d.mails.filter((m) => m.major).length;
    return { todayEvents, openTodos, majorMails };
  }

  /* 화면 1: 오늘·일정 */
  function renderSchedule(d) {
    const todayEvents = d.events.filter((e) => e.date === d.today);
    const upcoming = d.events.filter((e) => e.date > d.today);
    const c = counts(d);
    const now = nowMinutes();
    const dObj = parseDay(d.today);

    const timed = todayEvents.filter((e) => !e.allDay);
    const running = timed.find((e) => toMinutes(e.start) <= now && now <= toMinutes(e.end || e.start));
    const next = timed.find((e) => toMinutes(e.start) > now);
    let headline;
    if (running) headline = `지금, ${running.title}`;
    else if (next) headline = `${next.start}, ${next.title}`;
    else if (todayEvents.length) headline = `${todayEvents[0].title}${todayEvents.length > 1 ? ` 외 ${todayEvents.length - 1}건` : ''}`;
    else headline = '오늘은 일정이 없어요';
    const sub = running
      ? `${running.end ? running.end + '까지' : '진행 중'} · 오늘 일정 ${todayEvents.length}건`
      : next
        ? `다음 일정까지 ${Math.max(toMinutes(next.start) - now, 0)}분 · 오늘 일정 ${todayEvents.length}건`
        : `앞으로 ${upcoming.length}건의 일정이 기다리고 있어요`;

    const eventHtml = (e, isToday) => {
      const timeCell = e.allDay
        ? '<div class="time">종일</div>'
        : `<div class="time">${e.start}${e.end ? `<span class="end">${e.end}</span>` : ''}</div>`;
      const nowCls = isToday && !e.allDay && toMinutes(e.start) <= now && now <= toMinutes(e.end || e.start) ? ' is-now' : '';
      return `<article class="event${nowCls}">
        ${timeCell}
        <div>
          <div class="title">${esc2(e.title)}${e.days && e.days > 1 ? `<span class="pill-allday">${e.days}일</span>` : ''}</div>
          ${e.location ? `<div class="meta">${esc2(e.location)}</div>` : ''}
        </div>
      </article>`;
    };

    const groups = [];
    const byDate = new Map();
    upcoming.forEach((e) => {
      if (!byDate.has(e.date)) byDate.set(e.date, []);
      byDate.get(e.date).push(e);
    });
    byDate.forEach((list, date) => groups.push({ date, list }));

    $('#view-schedule').innerHTML = `
      <div>
        <p class="hero-date">오늘 · ${dObj.getFullYear()}년 ${dObj.getMonth() + 1}월 ${dObj.getDate()}일 ${WEEK[dObj.getDay()]}요일</p>
        <h1 class="hero-title">${esc2(headline)}</h1>
        <p class="hero-sub">${esc2(sub)}</p>
      </div>

      <div class="stat-row">
        <button class="stat" data-go="schedule"><b>${c.todayEvents}</b><span>오늘 일정</span></button>
        <button class="stat" data-go="todo"><b>${c.openTodos}</b><span>남은 할 일</span></button>
        <button class="stat" data-go="todo" data-seg="mail"><b>${c.majorMails}</b><span>확인 메일</span></button>
      </div>

      <div class="section-head"><h1>오늘 일정</h1><span class="count">${todayEvents.length}건</span></div>
      ${todayEvents.length
        ? `<div class="stack">${todayEvents.map((e) => eventHtml(e, true)).join('')}</div>`
        : '<div class="empty">오늘은 일정이 없습니다. 천천히 하루를 시작해 보세요.</div>'}

      <div class="section-head"><h1>앞으로의 일정</h1><span class="count">${upcoming.length}건</span></div>
      ${groups.length
        ? groups.slice(0, 12).map((g) => {
            const lab = fmtDayLabel(g.date, d.today);
            return `<div class="day-group">
              <div class="day-label">${lab.text}${lab.tag ? `<span class="dday${lab.isToday ? ' today' : ''}">${lab.tag}</span>` : ''}</div>
              ${g.list.map((e) => eventHtml(e, false)).join('')}
            </div>`;
          }).join('')
        : '<div class="empty">앞으로 2주간 등록된 일정이 없습니다.</div>'}
    `;
  }

  /* 화면 2: 할 일·메일 */
  function renderTodo(d) {
    const c = counts(d);
    const t = d.todos;
    const today = d.today;

    const filteredTodos = t.filter((item) => {
      if (state.todoFilter === '오늘까지') return item.due && item.due <= today;
      if (state.todoFilter === '이번 주') return item.due && item.due <= addDays(today, 7);
      if (state.todoFilter === '기한 없음') return !item.due;
      return true;
    });

    const todoHtml = filteredTodos.map((item) => {
      const diff = item.due ? dayDiff(today, item.due) : null;
      let dueText = '';
      if (item.due) {
        if (diff === 0) dueText = `오늘${item.dueTime ? ' ' + item.dueTime : ''}까지`;
        else if (diff === 1) dueText = `내일${item.dueTime ? ' ' + item.dueTime : ''}`;
        else if (diff > 1) dueText = `${fmtMD(item.due)}${item.dueTime ? ' ' + item.dueTime : ''} (D-${diff})`;
        else dueText = `${fmtMD(item.due)} 지남`;
      }
      const urgent = item.urgent || (diff !== null && diff <= 2);
      return `<article class="todo" data-todo="${item.id}" tabindex="0">
        <div class="todo-top">
          <div class="todo-title">${esc2(item.title)}</div>
        </div>
        ${item.detail ? `<div class="todo-detail">${esc2(item.detail)}</div>` : ''}
        <div class="todo-meta">
          ${dueText ? `<span class="badge due">${esc2(dueText)}</span>` : ''}
          ${urgent && item.due ? '<span class="badge urgent">챙겨야 함</span>' : ''}
          <span class="badge group">${esc2(item.group)}</span>
        </div>
      </article>`;
    }).join('');

    const mails = d.mails.filter((m) => (state.mailFilter === 'major' ? m.major : true));
    const shown = mails.slice(0, state.mailLimit);
    const mailHtml = shown.map((m) => `
      <article class="mail">
        <div class="mail-top">
          <span class="src ${m.source === 'Gmail' ? 'gmail' : 'naver'}">${m.source === 'Gmail' ? 'GMAIL' : '네이버'}</span>
          <span class="badge">${esc2(m.tag)}</span>
          <span class="when">${esc2(fmtMailTime(m.date, d.today))}</span>
        </div>
        <div class="subject">${esc2(m.subject)}</div>
        <div class="from">${esc2(m.fromName || m.from)}</div>
        ${m.summary ? `<div class="summary">${esc2(m.summary)}</div>` : ''}
        ${m.action ? `<span class="action">${esc2(m.action)}</span>` : ''}
      </article>`).join('');

    const sentHtml = (d.sent || []).slice(0, 6).map((s) => `
      <div class="sent-line">
        <span class="when">${esc2(fmtMailTime(s.date, d.today))}</span>
        <span class="subj">${esc2(s.subject)}</span>
      </div>`).join('');

    $('#view-todo').innerHTML = `
      <div class="segment" id="seg">
        <button data-seg="todo" class="${state.seg === 'todo' ? 'on' : ''}">할 일 ${t.length}</button>
        <button data-seg="mail" class="${state.seg === 'mail' ? 'on' : ''}">메일 ${c.majorMails}</button>
      </div>

      <div id="pane-todo" ${state.seg === 'todo' ? '' : 'hidden'}>
        <div class="chips" id="todoChips">
          ${['전체', '오늘까지', '이번 주', '기한 없음'].map((f) =>
            `<button class="chip ${state.todoFilter === f ? 'on' : ''}" data-filter="${f}">${f}</button>`).join('')}
        </div>
        <div class="stack" style="margin-top:12px">
          ${todoHtml || '<div class="empty">조건에 맞는 할 일이 없습니다.</div>'}
        </div>
      </div>

      <div id="pane-mail" ${state.seg === 'mail' ? '' : 'hidden'}>
        <div class="chips" id="mailChips">
          <button class="chip ${state.mailFilter === 'major' ? 'on' : ''}" data-mfilter="major">확인 필요 ${c.majorMails}</button>
          <button class="chip ${state.mailFilter === 'all' ? 'on' : ''}" data-mfilter="all">전체 ${d.mails.length}</button>
        </div>
        <div class="stack" style="margin-top:12px">${mailHtml || '<div class="empty">메일이 없습니다.</div>'}</div>
        ${mails.length > shown.length
          ? `<button class="icon-btn" id="moreMail" style="width:100%;height:38px;margin-top:10px;font-size:12px;font-weight:600;color:var(--ink-soft)">메일 더 보기 (${mails.length - shown.length})</button>`
          : ''}
        <div class="section-head" style="margin-top:18px"><h1>최근 보낸 메일</h1><span class="count">${(d.sent || []).length}건</span></div>
        <div class="card" style="margin-top:10px;padding:6px 14px">
          ${sentHtml || '<div class="empty" style="border:0;background:none">최근 보낸 메일이 없습니다.</div>'}
        </div>
      </div>
    `;
  }

  function addDays(dateStr, n) {
    const d = parseDay(dateStr);
    d.setDate(d.getDate() + n);
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }

  /* 화면 3: AI 오피스 */
  function renderOffice(d) {
    const c = counts(d);
    const todayEvents = d.events.filter((e) => e.date === d.today);
    const nextEvent = d.events.find((e) => e.date > d.today) || null;
    const topTodos = d.todos.filter((t) => t.due).slice(0, 2);
    const topMails = d.mails.filter((m) => m.major).slice(0, 1);
    const gen = new Date(d.generatedAt);
    const genText = `${gen.getMonth() + 1}월 ${gen.getDate()}일 ${pad(gen.getHours())}:${pad(gen.getMinutes())}`;

    $('#view-office').innerHTML = `
      <div>
        <p class="hero-date">AI 오피스</p>
        <h1 class="hero-title">우리 사무실</h1>
        <p class="hero-sub">1층 일정실 · 2층 소통실 · 3층 기획실이 오늘도 움직이고 있어요.</p>
      </div>

      <div class="stat-row">
        <button class="stat" data-go="schedule"><b>${c.todayEvents}</b><span>오늘 일정</span></button>
        <button class="stat" data-go="todo"><b>${c.openTodos}</b><span>남은 할 일</span></button>
        <button class="stat" data-go="todo" data-seg="mail"><b>${c.majorMails}</b><span>확인 메일</span></button>
      </div>

      <img class="office-art" src="./assets/office-3d.webp" alt="1층 일정실, 2층 소통실, 3층 기획실에서 일하는 연보라 마스코트들" loading="eager">

      <div class="stack">
        <button class="floor" data-go="schedule">
          <span class="floor-ico">🗓️</span>
          <span>
            <span class="floor-name">1층 · 일정 리셉션</span>
            <span class="floor-desc">${todayEvents.length ? esc2(todayEvents.map((e) => e.title).slice(0, 2).join(' · ')) : '오늘은 비어 있어요'}${nextEvent ? ` / 다음 ${fmtMD(nextEvent.date)} ${esc2(nextEvent.title)}` : ''}</span>
          </span>
          <span class="floor-num">${c.todayEvents}<small>건</small></span>
        </button>

        <button class="floor" data-go="todo" data-seg="mail">
          <span class="floor-ico">💌</span>
          <span>
            <span class="floor-name">2층 · 소통실</span>
            <span class="floor-desc">${topMails.length ? esc2(topMails[0].subject) : '새로 챙길 메일이 없어요'}</span>
          </span>
          <span class="floor-num">${c.majorMails}<small>건</small></span>
        </button>

        <button class="floor" data-go="todo">
          <span class="floor-ico">📚</span>
          <span>
            <span class="floor-name">3층 · 기획실</span>
            <span class="floor-desc">${topTodos.length ? esc2(topTodos.map((t) => t.title).join(' · ')) : '마감이 잡힌 일이 없어요'}</span>
          </span>
          <span class="floor-num">${c.openTodos}<small>건</small></span>
        </button>
      </div>

      <p class="notice">마지막 갱신 <b>${genText}</b> · 위 숫자는 암호를 풀어 읽은 실제 데이터입니다.</p>
    `;
  }

  /* ── 상호작용 ───────────────────────────────────────── */
  function switchTab(tab) {
    state.tab = tab;
    ['schedule', 'todo', 'office'].forEach((name) => {
      $(`#view-${name}`).hidden = name !== tab;
    });
    document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('is-active', t.dataset.tab === tab));
    window.scrollTo(0, 0);
  }

  document.querySelector('.tabbar').addEventListener('click', (e) => {
    const btn = e.target.closest('.tab');
    if (btn) switchTab(btn.dataset.tab);
  });

  document.body.addEventListener('click', (e) => {
    const go = e.target.closest('[data-go]');
    if (go) {
      switchTab(go.dataset.go);
      if (go.dataset.seg) {
        state.seg = go.dataset.seg;
        state.mailFilter = 'major';
        renderTodo(state.data);
      }
      return;
    }
    const todo = e.target.closest('[data-todo]');
    if (todo) {
      todo.classList.toggle('open');
      return;
    }
    const seg = e.target.closest('#seg button');
    if (seg) {
      state.seg = seg.dataset.seg;
      renderTodo(state.data);
      return;
    }
    const chip = e.target.closest('#todoChips .chip');
    if (chip) {
      state.todoFilter = chip.dataset.filter;
      renderTodo(state.data);
      return;
    }
    const mchip = e.target.closest('#mailChips .chip');
    if (mchip) {
      state.mailFilter = mchip.dataset.mfilter;
      state.mailLimit = 20;
      renderTodo(state.data);
      return;
    }
    if (e.target.closest('#moreMail')) {
      state.mailLimit += 30;
      renderTodo(state.data);
      return;
    }
  });

  /* ── 새로 고침 & 자동 잠금 ──────────────────────────── */
  $('#refreshBtn').addEventListener('click', async () => {
    const btn = $('#refreshBtn');
    btn.style.opacity = '.45';
    try {
      const env = await loadEnvelope(true);
      const data = await decryptWith(state.pw, env);
      state.env = env;
      state.data = data;
      render();
    } catch (err) {
      console.warn(err);
    } finally {
      btn.style.opacity = '';
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      state.hiddenAt = Date.now();
    } else if (state.hiddenAt && Date.now() - state.hiddenAt > 10 * 60 * 1000) {
      lock();
    }
  });

  /* ── 시작 ───────────────────────────────────────────── */
  if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('./sw.js').catch(() => {});
    });
  }

  loadEnvelope().then((env) => { state.env = env; }).catch(() => {
    msgEl.textContent = '데이터를 불러오지 못했습니다. 연결을 확인해 주세요.';
  });
})();
