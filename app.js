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

  /* ── 기준일: 기기 날짜 vs 데이터 갱신일 ───────────────
   * data.json 의 today 는 마지막 갱신일이라 자정이 지나면 어제로 남는다.
   * 기기 날짜가 그보다 뒤면 기기 날짜를 기준일로 쓴다.
   * (기기 시계가 뒤로 가 있어도 데이터 기준일보다 앞당기지는 않는다.) */
  function localToday() {
    const n = new Date();
    return `${n.getFullYear()}-${pad(n.getMonth() + 1)}-${pad(n.getDate())}`;
  }

  function effectiveToday(d) {
    const base = d && typeof d.today === 'string' ? d.today : '';
    const dev = localToday();
    return dev && dev > base ? dev : base;
  }

  /* 렌더링에 쓰는 사본: today 만 기기 날짜로 앞당긴다 */
  function viewData(d) {
    if (!d) return d;
    const today = effectiveToday(d);
    return today === d.today ? d : { ...d, today };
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
    // 기본 로드도 HTTP 캐시(10분)를 그대로 쓰지 않고 서버에 새 것을 확인한다.
    // 오프라인이면 서비스 워커가 캐시로 받쳐 준다.
    const res = await fetch(url, { cache: force ? 'reload' : 'no-cache' });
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

  /* ── 이 기기에 비밀번호 기억 ──────────────────────────
   * 한 번 맞는 비밀번호를 넣으면 이 폰에만 저장해 두고, 다음에 앱을 열 때
   * 비밀번호 화면 없이 바로 연다. 잠금 버튼을 누르면 저장값을 지운다. */
  const PW_KEY = 'ebl.pw.v1';

  function readSavedPw() {
    try { return localStorage.getItem(PW_KEY) || ''; } catch (err) { return ''; }
  }

  function savePw(pw) {
    try { localStorage.setItem(PW_KEY, pw); } catch (err) { /* 저장 못 해도 앱은 연다 */ }
  }

  function clearSavedPw() {
    try { localStorage.removeItem(PW_KEY); } catch (err) { /* 무시 */ }
  }

  /* ── 빠른 메모 (이 폰에만 저장) ─────────────────────── */
  const MEMO_KEY = 'ebl.memo.v1';

  function readMemos() {
    try {
      const arr = JSON.parse(localStorage.getItem(MEMO_KEY) || '[]');
      return Array.isArray(arr) ? arr.filter((m) => m && typeof m.text === 'string') : [];
    } catch (err) { return []; }
  }

  function writeMemos(list) {
    try { localStorage.setItem(MEMO_KEY, JSON.stringify(list.slice(0, 200))); } catch (err) { /* 무시 */ }
  }

  function addMemo(text) {
    const t = String(text == null ? '' : text).trim().slice(0, 200);
    if (!t) return;
    const list = readMemos();
    list.unshift({
      id: `m${Date.now().toString(36)}${Math.random().toString(36).slice(2, 5)}`,
      text: t,
      done: false,
      at: new Date().toISOString(),
    });
    writeMemos(list);
    renderMemos();
  }

  function toggleMemo(id) {
    const list = readMemos();
    const hit = list.find((m) => m.id === id);
    if (!hit) return;
    hit.done = !hit.done;
    writeMemos(list);
    renderMemos();
  }

  function deleteMemo(id) {
    writeMemos(readMemos().filter((m) => m.id !== id));
    renderMemos();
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
        savePw(buffer);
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

  function lock(forget = true) {
    if (forget) clearSavedPw();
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

  $('#lockBtn').addEventListener('click', () => lock());

  /* 저장된 비밀번호로 조용히 다시 열기 (10분 이상 앱을 떠났다 돌아왔을 때) */
  async function reopenWithSaved() {
    const saved = readSavedPw();
    if (!saved) { lock(false); return; }
    appEl.hidden = true;
    lockEl.hidden = false;
    lockEl.style.display = '';
    $('#lockSub').textContent = '여는 중…';
    try {
      const env = state.env || (state.env = await loadEnvelope());
      const data = await decryptWith(saved, env);
      state.env = env;
      state.pw = saved;
      state.data = data;
      buffer = '';
      paintDots();
      msgEl.textContent = '';
      $('#lockSub').textContent = '비밀번호 4자리를 입력하세요';
      openApp();
    } catch (err) {
      clearSavedPw();
      state.data = null;
      state.pw = '';
      buffer = '';
      paintDots();
      $('#lockSub').textContent = '비밀번호 4자리를 입력하세요';
      msgEl.textContent = '저장된 비밀번호로 열지 못했습니다. 다시 입력해 주세요';
    }
  }

  /* ── 렌더 ───────────────────────────────────────────── */
  const esc2 = (v) => esc(v);

  function render() {
    const d = viewData(state.data);
    if (!d) return;
    state.renderedToday = d.today;
    renderSchedule(d);
    renderTodo(d);
    renderSettle(d);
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

  /* 매월 day일 신고일 중 오늘 이후 가장 가까운 날짜 */
  function nextFilingDate(todayStr, day) {
    const t = parseDay(todayStr);
    if (Number.isNaN(t.getTime()) || !day) return '';
    const target = t.getDate() <= day
      ? new Date(t.getFullYear(), t.getMonth(), day)
      : new Date(t.getFullYear(), t.getMonth() + 1, day);
    return `${target.getFullYear()}-${pad(target.getMonth() + 1)}-${pad(target.getDate())}`;
  }

  /* 화면 3: 워크 — 출강 정산 · 바로가기 · 메모 */
  const won = (n) => (n == null ? '—' : `₩${Number(n).toLocaleString('ko-KR')}`);
  const monthShort = (m) => `${Number(String(m).slice(5, 7))}월`;
  const ST_CLASS = { '수업예정': 'plan', '서류제출': 'doc', '입금대기': 'wait', '입금완료': 'done' };

  const LINKS = [
    { name: '오산대 포털', url: 'https://portal.osan.ac.kr', ico: '🎓' },
    { name: '인천대 평생교육원', url: 'https://icpg.inu.ac.kr', ico: '🏫' },
    { name: '숲나들e', url: 'https://www.foresttrip.go.kr', ico: '🌲' },
    { name: '홈택스', url: 'https://www.hometax.go.kr', ico: '🧾' },
    { name: '청약홈', url: 'https://www.applyhome.co.kr', ico: '🏠' },
    { name: 'LH 청약플러스', url: 'https://apply.lh.or.kr', ico: '🔑' },
    { name: '구글 드라이브', url: 'https://drive.google.com', ico: '📁' },
    { name: '네이버 메일', url: 'https://mail.naver.com', ico: '✉️' },
  ];

  const EMPTY_MONTH = { count: 0, gross: 0, net: 0, tax: 0, paid: 0, waiting: 0, planned: 0, tbd: 0 };

  function lectureCard(it) {
    const dt = parseDay(it.date);
    const dtext = `${dt.getMonth() + 1}.${pad(dt.getDate())}(${WEEK[dt.getDay()]})`;
    const status = ST_CLASS[it.status] ? it.status : '수업예정';
    const money = it.amount == null
      ? '<b>금액 미정</b><span>강사료 확인 전</span>'
      : `<b>${won(it.amount)}</b><span>실수령 ${won(it.net)}</span>`;
    return `<article class="lecture">
      <div class="lecture-top">
        <span class="lecture-org">${esc(it.org)}</span>
        <span class="pill ${ST_CLASS[status]}">${esc(status)}</span>
      </div>
      ${it.title ? `<div class="lecture-title">${esc(it.title)}</div>` : ''}
      <div class="lecture-meta">${dtext}${it.sessions ? ` · ${esc(it.sessions)}` : ''} · ${it.taxRate ? `원천징수 ${it.taxRate}%` : '비과세'}</div>
      <div class="lecture-money">${money}</div>
    </article>`;
  }

  function renderSettle(d) {
    const L = d.lectures || { items: [], months: [], taxFiling: null, basis: '' };
    const items = L.items || [];
    const months = L.months || [];
    const nowMonth = d.today.slice(0, 7);
    const cur = months.find((m) => m.month === nowMonth) || EMPTY_MONTH;
    const unpaid = months.reduce((sum, m) => sum + (m.waiting || 0) + (m.planned || 0), 0);

    const groups = [];
    items.forEach((it) => {
      let g = groups[groups.length - 1];
      if (!g || g.month !== it.month) {
        g = { month: it.month, list: [] };
        groups.push(g);
      }
      g.list.push(it);
    });

    const tf = L.taxFiling;
    let ddayHtml = '';
    if (tf) {
      // 신고일은 매월 고정일이라, 수집 시점의 daysLeft 대신 기준일로 다시 센다
      const filingDay = Number(tf.day) || 10;
      const nextStr = nextFilingDate(d.today, filingDay) || tf.next;
      const left = nextStr ? dayDiff(d.today, nextStr) : tf.daysLeft;
      const tag = left === 0 ? 'D-DAY' : left > 0 ? `D-${left}` : `+${-left}`;
      const [, mm, dd] = String(nextStr || tf.next).split('-').map(Number);
      ddayHtml = `
        <div class="dday-banner">
          <span class="dday-tag">${tag}</span>
          <div class="dday-body">
            <b>원천세 신고일</b>
            <span>매월 ${tf.day}일 · ${mm}월 ${dd}일까지 신고·납부</span>
          </div>
        </div>`;
    }

    const monthRows = months.map((m) => `
      <div class="month-row">
        <div class="month-name">${monthShort(m.month)}<span>${m.count}건${m.tbd ? ` · 미정 ${m.tbd}` : ''}</span></div>
        <div class="month-money"><b>${won(m.gross)}</b><span>실수령 ${won(m.net)}</span></div>
      </div>`).join('');

    $('#view-settle').innerHTML = `
      <div>
        <p class="hero-date">워크 · ${monthShort(nowMonth)}</p>
        <h1 class="hero-title">이번 달 출강 ${cur.count}건</h1>
        <p class="hero-sub">세전 ${won(cur.gross)} · 실수령 예상 ${won(cur.net)}${cur.tbd ? ` · 금액 미정 ${cur.tbd}건` : ''}</p>
      </div>

      <div class="stat-row">
        <div class="stat money"><b>${won(cur.gross)}</b><span>${monthShort(nowMonth)} 세전</span></div>
        <div class="stat money"><b>${won(cur.net)}</b><span>실수령 예상</span></div>
        <div class="stat money"><b>${won(unpaid)}</b><span>미수금(대기·예정)</span></div>
      </div>

      ${ddayHtml}

      <div class="section-head"><h1>월별 요약</h1><span class="count">${L.basis ? `${L.basis} 기준` : ''}</span></div>
      <div class="card month-table">
        ${monthRows || '<div class="empty" style="border:0;background:none">출강 내역이 없습니다.</div>'}
      </div>

      <div class="section-head"><h1>출강 내역</h1><span class="count">${items.length}건</span></div>
      ${groups.length
        ? groups.map((g) => `
            <div class="day-group">
              <div class="day-label">${monthShort(g.month)} · ${g.list.length}건</div>
              ${g.list.map(lectureCard).join('')}
            </div>`).join('')
        : '<div class="empty">등록된 출강이 없습니다.</div>'}

      <div class="section-head"><h1>자주 가는 사이트</h1><span class="count">새 탭으로 열려요</span></div>
      <div class="link-grid">
        ${LINKS.map((l) => `<a class="link-item" href="${l.url}" target="_blank" rel="noopener noreferrer">
          <span class="link-ico">${l.ico}</span>
          <span class="link-name">${esc(l.name)}</span>
          <span class="link-go">↗</span>
        </a>`).join('')}
      </div>

      <div class="section-head"><h1>빠른 메모</h1><span class="count" id="memoCount"></span></div>
      <div class="memo-box">
        <div class="memo-add">
          <input id="memoInput" type="text" maxlength="200" placeholder="할 일이나 메모를 적어 두세요" autocomplete="off" enterkeyhint="done">
          <button type="button" data-memo-add aria-label="메모 추가">＋</button>
        </div>
        <ul class="memo-list" id="memoList"></ul>
      </div>

      <p class="notice">마지막 갱신 <b>${(() => { const gen = new Date(d.generatedAt); return `${gen.getMonth() + 1}월 ${gen.getDate()}일 ${pad(gen.getHours())}:${pad(gen.getMinutes())}`; })()}</b> · 금액은 세전 기준, 실수령은 원천징수 추정치입니다.</p>
    `;
    renderMemos();
  }

  function renderMemos() {
    const listEl = $('#memoList');
    if (!listEl) return;
    const list = readMemos();
    const doneCount = list.filter((m) => m.done).length;
    const countEl = $('#memoCount');
    if (countEl) countEl.textContent = list.length ? `${doneCount}/${list.length} 완료` : '';
    listEl.innerHTML = list.length
      ? list.map((m) => `<li class="memo-item${m.done ? ' is-done' : ''}">
          <button type="button" class="memo-check" data-memo-toggle="${m.id}" aria-pressed="${m.done}" aria-label="완료 표시"><span></span></button>
          <span class="memo-text">${esc(m.text)}</span>
          <button type="button" class="memo-del" data-memo-del="${m.id}" aria-label="삭제">✕</button>
        </li>`).join('')
      : '<li class="memo-empty">아직 메모가 없어요. 적어 두면 이 폰에만 저장됩니다.</li>';
  }

  /* ── 상호작용 ───────────────────────────────────────── */
  function switchTab(tab) {
    state.tab = tab;
    ['schedule', 'todo', 'settle'].forEach((name) => {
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
    if (e.target.closest('[data-memo-add]')) {
      const inp = $('#memoInput');
      addMemo(inp ? inp.value : '');
      if (inp) { inp.value = ''; inp.focus(); }
      return;
    }
    const mToggle = e.target.closest('[data-memo-toggle]');
    if (mToggle) { toggleMemo(mToggle.dataset.memoToggle); return; }
    const mDel = e.target.closest('[data-memo-del]');
    if (mDel) { deleteMemo(mDel.dataset.memoDel); return; }

    const go = e.target.closest('[data-go]');
    if (go) {
      switchTab(go.dataset.go);
      if (go.dataset.seg) {
        state.seg = go.dataset.seg;
        state.mailFilter = 'major';
        renderTodo(viewData(state.data));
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
      renderTodo(viewData(state.data));
      return;
    }
    const chip = e.target.closest('#todoChips .chip');
    if (chip) {
      state.todoFilter = chip.dataset.filter;
      renderTodo(viewData(state.data));
      return;
    }
    const mchip = e.target.closest('#mailChips .chip');
    if (mchip) {
      state.mailFilter = mchip.dataset.mfilter;
      state.mailLimit = 20;
      renderTodo(viewData(state.data));
      return;
    }
    if (e.target.closest('#moreMail')) {
      state.mailLimit += 30;
      renderTodo(viewData(state.data));
      return;
    }
  });

  document.body.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target && e.target.id === 'memoInput') {
      e.preventDefault();
      addMemo(e.target.value);
      e.target.value = '';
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
      return;
    }
    refreshIfDateChanged();
    if (state.hiddenAt && Date.now() - state.hiddenAt > 10 * 60 * 1000) {
      state.hiddenAt = 0;
      reopenWithSaved();
    }
  });

  /* 자정을 넘겨 앱을 켜 둔 경우에도 날짜 표기를 따라가게 한다 */
  function refreshIfDateChanged() {
    if (!state.data || appEl.hidden) return;
    if (state.renderedToday !== effectiveToday(state.data)) render();
  }
  setInterval(refreshIfDateChanged, 60 * 1000);

  /* ── 시작 ───────────────────────────────────────────── */
  if ('serviceWorker' in navigator) {
    // sw.js 는 HTTP 캐시(10분)를 건너뛰고 항상 새로 확인한다.
    // 그래야 새 버전을 올렸을 때 폰이 예전 화면을 계속 보여 주지 않는다.
    const hadController = !!navigator.serviceWorker.controller;
    let reloaded = false;
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' })
        .then((reg) => reg.update().catch(() => {}))
        .catch(() => {});
    });
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (!hadController || reloaded) return;
      reloaded = true;
      window.location.reload();
    });
  }

  /* 앱을 열면: 저장된 비밀번호가 있으면 비밀번호 화면 없이 바로 연다 */
  (async () => {
    const saved = readSavedPw();
    let env = null;
    try {
      env = await loadEnvelope();
      state.env = env;
    } catch (err) {
      if (!saved) msgEl.textContent = '데이터를 불러오지 못했습니다. 연결을 확인해 주세요.';
    }

    if (!saved) return;

    $('#lockSub').textContent = '여는 중…';
    if (!env) {
      // 오프라인 등으로 데이터를 못 받아온 경우: 저장값은 그대로 두고 잠금 화면에서 안내
      $('#lockSub').textContent = '비밀번호 4자리를 입력하세요';
      msgEl.textContent = '데이터를 불러오지 못했습니다. 연결을 확인해 주세요.';
      return;
    }

    try {
      const data = await decryptWith(saved, env);
      state.pw = saved;
      state.data = data;
      buffer = '';
      paintDots();
      $('#lockSub').textContent = '비밀번호 4자리를 입력하세요';
      msgEl.textContent = '';
      openApp();
    } catch (err) {
      // 비밀번호가 바뀐 경우 등: 저장값을 지우고 잠금 화면으로
      clearSavedPw();
      $('#lockSub').textContent = '비밀번호 4자리를 입력하세요';
      msgEl.textContent = '저장된 비밀번호가 맞지 않아 다시 입력해 주세요';
    }
  })();
})();
