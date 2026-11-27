# Security Policy

보안 취약점은 공개 Issue에 인증정보나 재현용 비밀값을 첨부하지 않고 Organization 소유자에게 비공개로 전달한다.

다음 자료는 Issue, Pull Request, 로그에 포함하지 않는다.

- Elasticsearch API Key
- UI 비밀번호와 세션 쿠키
- SSH 키와 서버 접속정보
- 공개 배포가 승인되지 않은 원본 로그

공개된 자격 증명을 발견하면 즉시 폐기하고 새 값으로 교체한 뒤 Git 기록에서도 제거한다.

