# 재개 기록

시각은 KST 기준이다. 공개 자료는 합성 입력만 포함한다. 실물 정보와 상세 로그는 관리 PC의 별도 검증 기록에 보관한다.

|시각|단계·대상|실행·기대|관측·판정|변경·복구|다음 행동|
|---|---|---|---|---|---|
|2026-12-30 22:50|M0 · main ba69048|시작점과 9개 마일스톤, 공급처, 실물 근거 구분|저장소와 조사 기록 확인 PASS. 실물 승인 BLOCKED|설정 변경 없음. 원격 main 재조회|M1 계획 검증|
|2026-12-30 22:50|M1 · schema 1|두 예시, 엄격한 조합, 실패 우선순위|NOT_RUN|문서와 빈 입력 양식. 시작 커밋에서 재현|합성 시험 실행|
|2026-12-30 22:54|M1 · schema 1|공통 CLI 구현 전 계획 4건 및 판정 24건 FAIL(종료 1), 구현 후 unittest discover -s tests -v|35건 PASS(종료 0). NEXT 2, STOP 14, LOCAL 4, SSH_ONLY 2, WAIT 2. 무승인 우선과 조합 경계 포함|bmkit/, schema/, defaults/, profiles/, roles/, nodes/, templates/, tests/. 공개 예시 복원 후 재검사|공개 목록과 이력 검사|
|2026-12-30 22:57|M1 · 0c4a95e 기반|공개 검사 구현 전 5건 FAIL(종료 1). git 임시 이력에서 삭제 비밀·목록 외 파일·개인 주소·링크·이진 파일 재현|5건 PASS(종료 0). actionlint PASS|tools/public.py, tests/test_publish.py, PUBLIC.txt, docs/publish.md, .github/workflows/verify.yml. 공개 목록 대조 후 재실행|새 커밋 전체 검사와 PR 제출|

재개할 때는 [작업 규칙](AGENTS.md)과 [로드맵](docs/roadmap.md)을 읽고 `git status -sb`, `git rev-parse HEAD`, 해당 PR의 head와 검사 판본을 대조한다. 표의 다음 행동은 마지막 행을 따른다.
