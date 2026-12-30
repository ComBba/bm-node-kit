# 공개 전 확인

1. 저장소 밖에 로컬 자료를 보관한다. 새 파일은 내용과 권리를 확인하고 상대 경로 하나씩 `PUBLIC.txt`에 정렬해 등록한다. 전체 폴더 추가와 자동 목록 교체를 피한다.
2. `git diff --cached --check`와 `git diff --cached`로 변경을 검토한다. 이력에 남길 표시 이름과 GitHub 비공개 회신 주소를 확인한다.
3. 커밋 후 전체 이력이 있는 작업본에서 `python3 -B tools/public.py --history`를 실행한다. HEAD에서 명시 목록 밖, 링크, 이진 파일, 일부 민감한 패턴을 거부하고, 이력에서는 각 커밋의 공개 목록에 맞춰 이름 변경과 삭제를 판정한다. 중간에만 존재한 파일과 커밋 메시지도 검사한다. 최초 목록 도입 전의 두 커밋은 고정된 SHA로 식별하고 본문을 검사한다. 초기 시험 파일 한 판본의 합성 표시만 예외다.
4. `git log --format=fuller HEAD`, `git ls-files --stage`, `git status --ignored --short`와 이전 판본 대비 각 변경 내용을 비공개로 검토한다. 자동 검사는 임의의 이름, 시리얼, 모든 형태의 비밀을 판별할 수 없다. 공개 목록, 로그와 PR 본문을 사람이 다시 읽는다. 민감한 값이 보이면 내보내기를 멈춘다.
5. [Gitleaks 8.30.0](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.0)의 `gitleaks git --redact=100 --ignore-gitleaks-allow --log-opts=HEAD`로 전체 변경을 교차 검사한다. 임시 디렉터리에 `git archive HEAD`로 내보내고 README의 시험과 모의 빌드를 반복한다. 작업 사본의 미추적 자료는 포함하지 않는다.
6. 보호된 main을 기준으로 검증한 작업 브랜치 하나만 푸시한다. PR의 head와 실행 판본을 비교한다. 검사 이름은 `bm-node-kit-verify`다. GitHub 호스팅 Linux에서 공개 예시만 사용하며 checkout 자격 증명을 남기지 않는다. 전체 이력을 가져와 공개 목록을 검사하고, 해시를 고정한 Linux용 Gitleaks를 사용한다. 다운로드나 해시 확인에 실패하면 검사를 중단한다. 외부 PR에 사설 러너나 비밀을 연결하지 않는다. 검사 시작 차단, 실제 시험 실패, 성공을 구분한다.

2026-12-30 확인한 [보호 브랜치](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches), [릴리스 제한](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases), [릴리스 검증](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/verify-release-integrity)을 따른다. 릴리스 파일당 2 GiB 미만 조건과 재배포 권리를 확인한다. 캐시와 개인화 이미지는 공개하지 않는다.
