# 재개 기록

시각은 KST 기준이다. 공개 자료는 합성 입력만 포함한다. 실물 정보와 상세 로그는 관리 PC의 별도 검증 기록에 보관한다.

|시각|단계·대상|실행·기대|관측·판정|변경·복구|다음 행동|
|---|---|---|---|---|---|
|2026-12-30 22:50|M0 · main ba69048|시작점과 9개 마일스톤, 공급처, 실물 근거 구분|저장소와 조사 기록 확인 PASS. 실물 승인 BLOCKED|설정 변경 없음. 원격 main 재조회|M1 계획 검증|
|2026-12-30 22:50|M1 · schema 1|두 예시, 엄격한 조합, 실패 우선순위|NOT_RUN|문서와 빈 입력 양식. 시작 커밋에서 재현|합성 시험 실행|
|2026-12-30 22:54|M1 · schema 1|공통 CLI 구현 전 계획 4건 및 판정 24건 FAIL(종료 1), 구현 후 unittest discover -s tests -v|35건 PASS(종료 0). NEXT 2, STOP 14, LOCAL 4, SSH_ONLY 2, WAIT 2. 무승인 우선과 조합 경계 포함|bmkit/, schema/, defaults/, profiles/, roles/, nodes/, templates/, tests/. 공개 예시 복원 후 재검사|공개 목록과 이력 검사|
|2026-12-30 22:57|M1 · 0c4a95e 기반|공개 검사 구현 전 5건 FAIL(종료 1). git 임시 이력에서 삭제 비밀·목록 외 파일·개인 주소·링크·이진 파일 재현|5건 PASS(종료 0). actionlint PASS|tools/public.py, tests/test_publish.py, PUBLIC.txt, docs/publish.md, .github/workflows/verify.yml. 공개 목록 대조 후 재실행|새 커밋 전체 검사와 PR 제출|
|2026-12-30 22:59|M1 · [PR #1](https://github.com/ComBba/bm-node-kit/pull/1) `291253ce69e792001b5be6f902a0248bb1e084cb`|깨끗한 사본과 [GitHub 검사](https://github.com/ComBba/bm-node-kit/actions/runs/52764873053)에서 전체 시험·모의 빌드|40건 각 종료 0 PASS. 공개 목록 35개, 로컬 이력 3커밋 PASS|공통 계획과 검사. 이전 커밋에서 재현|main 결과 대조|
|2026-12-30 23:07|M1 · main `25cf232a310e99576c3e89da36cb486350770c04`|병합 트리 대조와 [main 검사](https://github.com/ComBba/bm-node-kit/actions/runs/52766314395)|동일 트리 `1ae56eaf7a35b7089eb4f5620536413b4cdebd8f`, 40건과 모의 빌드 PASS|PR #1 병합분. 복구 시 검증한 트리에서 재생성|후속 검토 항목 재현|
|2026-12-30 23:12|M1 보완 · 25cf232 기반|이력·대소문자 경로·복합 사유·배선 오류 재현 후 전체 시험|회귀 재현 FAIL(1), 수정 후 50건 PASS(0). Gitleaks 8.30.0·actionlint PASS. 실물 BLOCKED|bmkit/, tests/, defaults/, schema/, tools/public.py, CI와 문서. 문제가 있으면 공개를 멈추고 25cf232에서 재현|보완 PR의 호스팅 검사 확인|
|2026-12-30 23:21|[PR #2](https://github.com/ComBba/bm-node-kit/pull/2) · d6ebb25 후속|[초기 CI](https://github.com/ComBba/bm-node-kit/actions/runs/52767555609) 50건 PASS 뒤 출력 변이와 공개 검사 누락 재현|수정 전 stdout·stderr 변이가 각 24건 통과해 탐지 FAIL. 검사 복원 후 각 24건 모두 종료 1로 누출 탐지 PASS. 특수문자·접두사·같은 슬롯명 회귀와 복합 판정 포함 정상 59건 PASS(0)|tests/, tools/public.py, bmkit/plan.py. 문제가 있으면 게시 중단 후 합성 입력으로 재현|수정 판본의 전체 이력과 CI 재검사|
|2026-12-30 23:37|[PR #2](https://github.com/ComBba/bm-node-kit/pull/2) `79e0c458fd1dfe955782194b2774e85b5460d2dd` → main `a283dc5ac6aab4bbb6c806299f636dedf49a6a8b`|[수정 CI](https://github.com/ComBba/bm-node-kit/actions/runs/52769172013)와 [main CI](https://github.com/ComBba/bm-node-kit/actions/runs/52771608915) 대조|같은 트리 `a13a8aadbb313bf22f249afad1b550b563b35977`, 양쪽 59건·전체 공개 검사·모의 빌드 PASS|검증한 main에서 복구|긴 줄과 닫히지 않은 호출 회귀 재현|
|2026-12-30 23:39|M2 준비 · a283dc5 기반|닫히지 않은 값과 호출 뒤 문자는 현재·이력에서 거부, 250 KiB 한 줄 3종은 각 5초 이내|수정 전 4건 미탐·2건 시간 초과 FAIL(1). 다중 행 호출 오탐 보완 후 공개 시험 21건과 이력 PASS(0)|tools/public.py, tests/test_publish.py. 게시 중단 후 합성 이력으로 재현|고정 공급물의 서명·바이트와 설치 대조|
|2026-12-30 23:11|M2 · Ubuntu Desktop 24.04.5.1 amd64와 noble-r9700-v1|[서명 및 공급처](docs/supply.md)와 ISO 본문 6,250,332,160바이트, Ubuntu·Tailscale 인덱스와 도구 대조|ISO 전체 SHA256·분리 서명, APT InRelease 4개·인덱스 11개, deb 128개와 보조 7개 PASS. 초기 빈 캐시 설치 FAIL(100) 뒤 네트워크 차단 설치 PASS(0)|원본은 외부 캐시만 사용. 실패 시 새 컨테이너에서 재현|고정한 공급 경로로 별도 캐시 확보|
|2026-12-30 23:42|M2 · 2c52419 기반, noble-r9700-v1|서명된 고정 164개와 갱신되는 Sigstore 증명, 공통 판본·목록과 저장 경계 검사|영수증 해시 변화, CLI 인자, 불완전한 목록 고정 오류 FAIL(1) 후 보완. 새 캐시 재확보, 전체 82건, ShellCheck와 공급 검증 PASS(0). 실제 계정과 GPU NOT_RUN|bmkit/{supply,acquire,offline}.py, builder/offline.sh, locks/, tests/, docs/supply.md, 공개 목록과 README. 불일치 시 중단하고 별도 캐시 전체 재검증|커밋 사본에서 손상과 대체본·오프라인 설치 재검사|
|2026-12-30 23:50|M2 · cc15308c45eb68a6040cf5991b30d29b9ad78190 후속|기본 컨테이너 설치 PASS(0) 뒤 원본 Desktop 최소 패키지와 대조|단순 전체 적용 모의 시험은 의존성 충돌·삭제 필요로 FAIL(100). 새로 고정한 169개와 독립 사본 검증 PASS(0). Desktop 57개 선별 모의 검사 신규 44·갱신 13·삭제 0. 원본에서 추출한 격리 컨테이너의 실제 설치·실행 PASS(0). 부팅은 별도|bmkit/offline.py·supply.py, builder/offline.sh, locks/, tests/test_cache.py, 문서. 사본 손상 시 이전 원본을 보존하고 재검증|새 커밋 사본으로 두 설치 모드 검증|
|2026-12-30 23:51|M2 · 942ba9e71312676806ac7193e182b5baef308c45|두 모드 CLI와 추출 도구 실행|기본 회귀 PASS. Desktop 추출 시 liblzo2 경로 누락 FAIL(2). 실제 패키지 배치 대조 후 도구 재현 FAIL(1) → 4.6.1 실행 PASS(0)|bmkit/offline.py. 새 임시 사본으로 재시도|Desktop 모드 전체 재실행|

재개할 때는 [작업 규칙](AGENTS.md)과 [로드맵](docs/roadmap.md)을 읽고 `git status -sb`, `git rev-parse HEAD`, 해당 PR의 head와 검사 판본을 대조한다. 표의 다음 행동은 마지막 행을 따른다.
