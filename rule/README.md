# Windows Sigma Rules

`sigma/`에는 IRIS가 사용하는 Windows 단일 이벤트 Sigma 시드 룰 54개가 있다. 룰은 DEDALE의 특정 파일명이나 IP를 직접 외우지 않고, 프로세스 실행·PowerShell·지속성·자격 증명 접근·방어 회피·수집과 같은 행위를 기준으로 작성했다.

탐지 엔진은 `../src/sigma_replay_detector.py`에 있다. 엔진은 표준 Sigma 필드를 Winlogbeat/ECS 필드로 변환하고 문자열 비교에 대소문자 무시를 적용한다.

주요 매핑은 다음과 같다.

| Sigma | Elasticsearch |
| --- | --- |
| `EventID` | `event.code` |
| `Image` | `process.executable.keyword` |
| `CommandLine` | `process.command_line.keyword` |
| `ParentImage` | `process.parent.executable.keyword` |
| `ScriptBlockText` | `powershell.file.script_block_text.keyword` |

긴 명령행에 `.keyword`가 생성되지 않은 경우 원본 text 필드의 `match_phrase`를 보조 검색으로 사용한다.

