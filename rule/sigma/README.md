# Windows 범용 자율조사 시드 룰팩

Windows 단말에서 발생한 단일 이벤트를 Qwen 조사 시작점으로 만드는 Sigma 룰 **54개**를 담고 있음.

```text
Windows Event / Sysmon / PowerShell
  → Sigma 단일 이벤트 Alert
  → Qwen 트리거
  → Elasticsearch MCP 관련 로그 반복 조회
  → 판정 및 보고서
```

## 범위

| 구분 | 룰 수 |
| --- | ---: |
| Critical | 7 |
| High | 24 |
| Medium | 22 |
| Low | 1 |
| 합계 | 54 |

주요 탐지 영역은 다음과 같음.

- PowerShell 다운로드·난독화·메모리 실행·AMSI 우회
- Office, WSH, WMIC 및 Windows LOLBin 실행
- Run Key, 예약 작업, 서비스, IFEO, 계정 생성 지속성
- LSASS, SAM/SYSTEM/SECURITY, NTDS 자격 증명 접근
- 사용자 쓰기 가능 경로의 의심 실행 파일
- 원격 서비스, 관리 공유, WinRM/WMI 횡적 이동
- 방화벽·로그·보안 기능 비활성화와 타임스탬프 변경
- 데이터 압축·스테이징·업로드와 복구 방해

## 필요한 로그

- Sysmon Event 1 Process Create
- Sysmon Event 10 Process Access
- PowerShell Operational Event 4104
- Security Event 4697, 4698, 4720, 4732
- Winlogbeat/ECS 프로세스 명령행과 부모 프로세스 필드

필요한 채널이 없으면 관련 룰은 0건으로 동작하지만 해당 행위는 탐지할 수 없음.

## 설계 원칙

- DEDALE 호스트명, IP, 해시, 악성 파일명을 조건에 사용하지 않음.
- Sigma 표준 Windows 필드를 사용하고 ECS 변환은 공통 백엔드에서 수행함.
- 룰 하나가 이벤트 하나만 Alert로 생성함.
- 문자열 비교는 Elasticsearch에서 대소문자를 무시함.
- 긴 명령행은 `.keyword`와 text phrase 보조 조회를 함께 사용함.
- `flattened` 필드에는 지원되지 않는 wildcard를 컴파일 단계에서 차단함.
- 모든 룰에 ATT&CK 태그, 참고 자료, 오탐 가능성, 심각도를 기록함.

## 실행

룰만 검사함.

```bash
python3 src/sigma_replay_detector.py --siem
```

현재 5시간 구간을 빠르게 탐지하고 Qwen 조사 API로 전달함.

```bash
python3 src/sigma_replay_detector.py --speed
```

다른 인덱스를 룰만 검사함.

```bash
python3 src/sigma_replay_detector.py --siem \
  --index 인덱스명 \
  --start 2025-01-03T09:00:00Z \
  --end 2025-01-03T14:00:00Z
```

## 실측 결과

| 시험 | 이벤트 | Alert | 결과 |
| --- | ---: | ---: | --- |
| DEDALE DEV 6대·5시간 | 878,146 | 9 | 양성 프로세스 5/6, 83.33% |
| DEDALE 정상 기준일 6대·5시간 | 799,318 | 0 | 시험 범위 Alert 0건 |
| DEDALE Validation 1대·1시간 | 25,254 | 2 | 양성 프로세스 1/1 |

이 수치는 현재 DEDALE 구간의 결과이며 실제 조직 전체의 Precision이나 오탐률을 보장하지 않음. 추가한 범용 룰 중 다수는 이 데이터에 해당 공격 표본이 없어 문법·쿼리·정상 기준일만 검증했음.

## 주의 사항

- 실제 조직에서는 관리 도구, 배포 서버, 백업 프로그램, 보안 제품을 기준으로 예외를 추가해야 함.
- 계정·서비스·예약 작업 생성 이벤트는 정상 운영에서도 발생할 수 있으므로 LLM이 주변 로그를 확인해야 함.
- 동일 이벤트가 여러 관점의 룰에 맞으면 룰별 Alert가 각각 생성됨.
- 필수 프로세스 트리 조회는 하네스가 보장하고, 추가 조회와 최종 판정은 Qwen이 수행함.
