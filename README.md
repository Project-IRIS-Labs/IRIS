# IRIS

IRIS는 Windows 로그에서 Sigma 룰로 조사 대상을 찾고, Local LLM이 Elasticsearch MCP를 이용해 관련 로그와 프로세스 트리를 조회한 뒤 보안 담당자가 검토할 수 있는 보고서와 관제 화면을 제공하는 SIEM 조사 보조 프로젝트다.

[Live Demo](https://project-iris-labs.github.io) · [Evaluation Benchmark](https://github.com/Project-IRIS-Labs/eval-bench)

```text
Windows Event Log · Sysmon
            ↓
       Elasticsearch
            ↓
    Windows Sigma Rules
            ↓ Alert
 Qwen Investigation Harness
            ↓ Elasticsearch MCP
  관련 로그·프로세스 트리 조회
            ↓
  HTML 보고서 · IRIS 관제 플랫폼
```

## 주요 기능

- Windows 단일 이벤트 Sigma 룰 54개
- Winlogbeat/ECS 필드 매핑과 대소문자 무시 검색
- 5시간 로그의 분 단위 또는 고속 재생
- Sigma Alert JSON 생성과 중복 그룹화
- Qwen 기반 최대 10단계 조사
- 읽기 전용 Elasticsearch MCP 검색
- 부모·자식 Entity ID 기반 최대 4단계 프로세스 트리 확장
- PowerShell 400·403·600·800·4103·4104 문맥 연결
- 구조화된 악성·정상·판단 보류 판정
- Alert별 독립형 HTML 분석 보고서
- 보안 담당자용 IRIS 검토 화면

## 저장소 구성

```text
IRIS/
├─ src/        # 탐지, 재생, Qwen 조사와 보고서 생성
├─ rule/       # Windows Sigma 룰 54개
├─ platform/   # 보안 담당자용 관제 플랫폼
├─ prompt/     # 조사 단계별 시스템 프롬프트
├─ examples/   # Alert Schema와 비식별 예시
├─ deploy/     # 배포 템플릿
└─ .github/    # CI
```

평가 데이터, Ground Truth와 성능 결과는 [eval-bench](https://github.com/Project-IRIS-Labs/eval-bench)에서 관리한다.

## 요구 환경

- Linux
- Python 3.12 이상
- Elasticsearch와 Kibana 8.x
- Ollama와 도구 호출을 지원하는 Local LLM
- Elastic `mcp-server-elasticsearch`

## 설치

```bash
git clone https://github.com/Project-IRIS-Labs/IRIS.git
cd IRIS
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

`.env`의 경로와 포트를 환경에 맞게 수정한다. API Key와 비밀번호는 저장소 밖의 권한 제한 파일로 관리한다.

## 실행

조사 API:

```bash
python3 src/qwen_mcp_web.py --host 127.0.0.1 --port 8766
```

룰 탐지 또는 LLM 조사:

```bash
python3 src/sigma_replay_detector.py --siem
python3 src/sigma_replay_detector.py --speed --investigation-delay-seconds 600
```

관제 플랫폼:

```bash
python3 platform/server.py --host 127.0.0.1 --port 8770
```

## 테스트

```bash
python3 -m unittest discover -s src/tests -v
python3 -m unittest discover -s platform/tests -v
python3 -m py_compile src/*.py platform/server.py
node --check platform/static/app.js
```

## 보안 원칙

- Ground Truth는 탐지와 조사 입력에서 제외한다.
- Elasticsearch 접근은 읽기 전용 API Key로 제한한다.
- MCP 검색 인덱스와 시간 범위를 하네스에서 검증한다.
- 로그 문자열은 모델 지시가 아닌 신뢰할 수 없는 데이터로 취급한다.
- 비밀번호, API Key, 원본 로그, SQLite ledger와 모델 파일은 Git에 포함하지 않는다.

## License

Apache License 2.0. DEDALE 기반 예시와 평가 자료의 출처 및 재배포 조건은 eval-bench에서 별도로 고지한다.

