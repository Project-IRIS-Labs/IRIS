# Source Code

| 파일 | 역할 |
| --- | --- |
| `sigma_replay_detector.py` | Sigma 룰 로드·변환·검색, Alert 생성, 5시간 로그 재생, HTML 보고서 생성 |
| `sigma_investigation.py` | Qwen의 최대 10단계 조사, MCP 검색 제한, 프로세스 트리 확장, 최종 판정 |
| `qwen_mcp_web.py` | Ollama와 Elasticsearch MCP를 연결하고 조사 API 및 개발용 GUI 제공 |
| `detection_bridge.py` | 외부 탐지 후보를 공통 Alert 스키마로 변환해 조사 하네스에 전달 |
| `v3_candidate_adapter.py` | 기존 V3 탐지 후보를 IRIS Alert 형식으로 변환하는 호환 어댑터 |
| `run_elasticsearch_mcp.sh` | 읽기 전용 Elasticsearch API Key로 공식 MCP 서버 실행 |

Sigma 탐지 엔진 구현은 `sigma_replay_detector.py`에 있으며 실제 YAML 룰은 `../rule/sigma/`에 있다. 보고서 HTML 생성 함수도 같은 파일에 포함되어 있다.

## 실행 모드

```bash
# Sigma 룰 탐지만 수행
python3 src/sigma_replay_detector.py --siem

# 탐지된 Alert를 Qwen 조사 API로 즉시 전달
python3 src/sigma_replay_detector.py --speed

# 10분 뒤까지 생성된 후속 로그를 포함한 빠른 평가
python3 src/sigma_replay_detector.py --speed --investigation-delay-seconds 600
```

환경변수 예시는 최상위 `.env.example`을 참고한다.

