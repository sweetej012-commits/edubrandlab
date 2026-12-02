# 에듀브랜드랩

송은주님의 일정 · 할 일 · 메일을 한 화면에서 보는 모바일 PWA.

## 구성
- `index.html` · `styles.css` · `app.js` — 화면 3개(오늘·일정 / 할 일·메일 / AI 오피스) + 잠금 화면
- `data.enc.json` — 개인 데이터. 브라우저에서만 **PBKDF2-SHA256(300,000회) + AES-256-GCM** 으로 복호화한다. 저장소에는 암호문만 있다.
- `sw.js` · `manifest.webmanifest` — 홈 화면에 추가할 수 있는 PWA

## 쓰는 법
1. 휴대폰 브라우저에서 이 사이트를 연다.
2. 비밀번호 4자리를 입력한다.
3. 브라우저 메뉴에서 **홈 화면에 추가**를 누르면 앱처럼 열린다.

데이터는 `documents/edubrandlab-dashboard/refresh.py` 로 갱신한다.
