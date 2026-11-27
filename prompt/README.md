# Prompt

IRIS 조사 하네스에서 사용한 최종 시스템 프롬프트를 보관한다.

| 파일 | 역할 |
| --- | --- |
| `query_planner.md` | 한 조사 단계에서 필요한 Elasticsearch 조회 계획 생성 |
| `stage_analyst.md` | 조회 결과 분석, 판정, 추가 조회 또는 종료 결정 |
| `mcp_chat.md` | 개발·검증용 Qwen MCP GUI의 기본 역할 정의 |

조사 단계의 최대 반복 수는 프롬프트가 아니라 Python 하네스에서 10회로 제한한다. Ground Truth는 모든 프롬프트와 조회 대상에서 제외하고 평가 단계에서만 사용했다.

