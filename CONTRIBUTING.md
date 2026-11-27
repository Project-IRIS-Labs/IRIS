# Contributing

1. 작업용 브랜치를 만든다.
2. 코드와 함께 관련 테스트를 수정한다.
3. 로컬 테스트와 비밀정보 검사를 통과시킨다.
4. 변경 목적과 검증 결과를 Pull Request에 작성한다.

```bash
python3 -m unittest discover -s src/tests -v
python3 -m unittest discover -s platform/tests -v
python3 -m py_compile src/*.py platform/server.py
node --check platform/static/app.js
```

Sigma 룰은 DEDALE 고유 파일명이나 IP가 아닌 Windows 행위 특성을 중심으로 작성한다.

