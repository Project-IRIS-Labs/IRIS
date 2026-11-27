# IRIS SOC 관제 플랫폼

Sigma Alert와 Qwen 조사 결과를 보안 담당자가 사건 단위로 검토하는 웹 콘솔이다. 탐지·조사 SQLite 원장은 읽기 전용으로 사용하고, 담당자 검토 상태만 별도의 상태 DB에 저장한다.

## 제공 기능

- 전체 Alert, AI 판정, 보류, 영향 호스트 현황
- 탐지 흐름과 위험도 분포
- 평가 세트·Alert·호스트·룰 검색과 판정·위험도·처리 상태 필터
- 최초 Alert, 관련 로그 타임라인, AI 근거와 대응 권고 표시
- 담당자 상태, 최종 판정, 담당자와 분석 메모 저장
- Alert별 독립형 HTML 보고서 내보내기
- 기본 실시간 최근 1시간, 고정 시작~종료, 시작 시각+기간 방식의 시간 조회
- 원본 Windows 로그 JSON 펼쳐보기와 복사

## 파일

```text
IRIS/
├─ server.py
├─ static/
│  ├─ index.html
│  ├─ app.css
│  └─ app.js
└─ tests/
```

외부 Python 웹 프레임워크 없이 표준 라이브러리의 `ThreadingHTTPServer`와 정적 HTML·CSS·JavaScript로 구성했다.

## 필수 환경변수

```bash
export SOC_ELK_BASE=/opt/iris
export SOC_FINAL_LEDGER_GLOB='/opt/iris/final_eval/results_fixed_tree10m/set*/rule_plus_llm.sqlite'
export SOC_STATE_DB=/opt/iris/data/soc_platform.sqlite
export SOC_AUTH_FILE=/opt/iris/private/ui_password
export SOC_ES_URL=http://127.0.0.1:9200
export SOC_ES_API_KEY_FILE=/opt/iris/private/mcp_api_key
```

`SOC_FINAL_LEDGER_GLOB`은 최종 평가 세트 6개의 ledger를 읽는다. 특정 ledger만 연결하려면 `SOC_LEDGER_PATHS`에 콜론으로 구분한 파일 경로를 지정한다. 로그 조회는 `dedale-winlogbeat-final-11pc-5h-set01`부터 `set06`까지 허용한다.

아이디는 `SOC_USERNAME`으로 지정한다. 비밀번호는 코드에 저장하지 않고 `SOC_AUTH_FILE`이 가리키는 권한 제한 파일에서 읽는다.

## 실행

저장소 루트에서 다음 명령을 실행한다.

```bash
python3 platform/server.py --host 127.0.0.1 --port 8770
```

로컬 브라우저에서 접속할 때는 SSH 터널을 사용할 수 있다.

```bash
ssh -N -L 8770:127.0.0.1:8770 USER@SERVER
```

브라우저 주소는 `http://localhost:8770`이다.

## 검증

```bash
python3 -m unittest discover -s platform/tests -v
node --check platform/static/app.js
python3 -m py_compile platform/server.py
```

