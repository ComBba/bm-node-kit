# BM Node Kit

**이 브랜치는 [Windows 인계용 보존본](docs/windows-handoff.md)이다.** 인수 전에는 문서의 판본과 중단 지점부터 확인한다. 후속 합성 검사에는 Node.js도 필요하다.

두 Ubuntu GPU 노드의 구성을 같은 명령으로 비교하고 설치 전 중단 사유를 재현한다. 공개 예시는 합성 식별자만 사용한다. **현재 실물 설치와 1호기 듀얼 GPU 전원 인가는 보류 중이다.**

## 1분 안에 계획 확인하기

저장소 루트에서 Python 3.12와 표준 라이브러리로 실행한다. 계획 확인에는 네트워크, 관리자 권한, 별도 패키지가 필요 없다. 전체 회귀 시험에는 Unix 환경과 OpenSSH 클라이언트가 필요하다.

```sh
python3 -B -m bmkit plan
python3 -B -m bmkit plan --node node02
python3 -B -m bmkit diff
python3 -B -m bmkit mock-build
python3 -B -m unittest discover -s tests -v
```

|항목|node01|node02|
|---|---|---|
|보드|ProArt B850-Creator WiFi Neo|B850 Eagle Ice|
|CPU|Ryzen 9 9900X|Ryzen 9 7900|
|R9700 32 GiB|2장 목표 · 듀얼 전원 보류|1장|
|워커와 역할|w01, w02 · 보관|w03 · 큐|
|시스템 NVMe 슬롯|M.2_1|M2A_CPU|
|유선 포트 정격|5 Gbps|2.5 Gbps|

`diff`의 각 배열은 위 표의 왼쪽 노드부터 읽는다. `mock-build`는 노드별 계획의 결정적 해시를 표시한다. USB와 ISO를 생성하지 않는다. `plan`의 종료 0은 계획 출력 성공이다. 실제 쓰기 허가는 항상 false이고 기본 판정은 STOP이다.

## 구성과 입력

1. `defaults/common.json`의 공통 판본·아키텍처와 관리 서비스를 읽는다.
2. `profiles/boards`, `profiles/gpus`의 등록 조합과 슬롯, 유선, 연산 대상을 확인한다.
3. `roles`에서 기능별 서비스를 더한다. 배타적인 역할이나 같은 설정의 충돌은 중단한다.
4. `nodes`의 두 예시를 전부 검증한다. 공통 판본이나 부품 제약을 노드에서 덮어쓸 수 없다. 한 노드만 출력해도 중복과 충돌은 전체에서 검사한다.

JSON Schema 2020-12의 사용 범위를 `schema`에 담았다. 초기 관리 환경과 복구 환경 모두에서 별도 파서 설치 없이 재현하고 중복 키를 거부하기 위해 JSON을 사용한다. 역할 변경 시 프로필과 호환성 시험을 함께 검토한다. 보드별 사양은 프로필에서만 관리한다. 공통 판본의 `board_sha256`은 Python의 `json.dumps(board, sort_keys=True, separators=(",", ":"))` 결과를 UTF-8로 인코딩한 바이트의 해시다. 변경 시 제조사 근거와 시험을 확인하고 함께 갱신한다.

로컬 대조가 필요할 때만 [빈 양식](templates/local.example.json)을 **저장소 밖 비공개 위치**로 복사한다. 두 항목에 SSD·USB 제조사 일련번호, 자산 구분값, 관리자 공개키의 SHA256 지문만 입력한다. 비어 있는 예시는 입력 검사에서 거부한다. 원본 키, 자격 증명, 승인 값과 네트워크 주소는 이 파일에 넣지 않는다. 아래 환경 변수는 파일 경로만 가리킨다.

```sh
python3 -B -m bmkit plan --local "$PRIVATE_INVENTORY"
```

## 판정과 다음 단계

`python3 -B -m unittest discover -s tests -k Matrix24 -v`로 24개 합성 조건을 재현한다. [시험](tests/test_decisions.py)은 임시 목록과 관측값을 만들어 `simulate --node node02 --local … --facts …` CLI를 호출한다. 입력 오류는 종료 2, 합성 쓰기 중단은 종료 3이다. 그 밖의 합성 판정은 종료 0이며 설치를 실행하지 않는다. SSH_ONLY와 WAIT도 원격 판본·서명 오류를 사유에 함께 남긴다. 무승인이 모든 후속 판정에 우선한다.

`power_steps`는 합성 시험의 필수 배선 확인 순서다. 양쪽 모두 전원 분리와 단일 16핀 확인이 필요하다. 1호기는 단일 POST 확인 뒤 다시 전원을 분리하고 제조사가 두 장에 허용한 배선을 확인하는 순서를 더 요구한다. 단계 누락과 순서 변경은 STOP이다. 모의 입력으로 실물 보류를 해제할 수 없다.

|판정|의미|합성 건수|
|---|---|---:|
|NEXT|다음 검사 가능|2|
|STOP|무승인이 최우선. 대상·기존 데이터·필수 파일·호환성 이상도 중단|14|
|LOCAL|외부 사용 불가. 같은 판본의 별도 검증 사본 필요|4|
|SSH_ONLY|GPU 또는 관리 런타임 복구 우선|2|
|WAIT|DHCP 또는 인증 대기|2|

## 오프라인 공급물 준비

[공급물 검증과 격리 설치](docs/supply.md)에서 `noble-r9700-v1`의 원본과 서명을 확인하고 저장소 밖에 캐시한다. `bmkit.acquire`는 누락분만 받고 `bmkit.supply`는 선택한 사본의 모든 파일을 검증한다. `bmkit.offline`은 외부망을 차단한 새 amd64 컨테이너에서 설치·실행을 확인한다. `--desktop`으로 원본 Desktop의 최소 파일 시스템에서도 반복한다. 이미지 부팅·장비 승인·계정 연결은 포함하지 않는다.

[UEFI 가상 설치와 거부 시험](docs/lab.md) · 실물 설치와 USB 기록은 지원하지 않는다.

[가상 노드 원격 진단과 도구 복원](docs/operations.md) · 새 SSH 명령, 작업 폴더, SFTP와 미등록 데몬을 확인한다. 기존 가상 설치에만 도구 변경과 복원을 시험한다. [세 차례 재부팅](docs/operations.md#설치-매체-없는-재부팅)은 원본과 같은 저장소의 새 가상 사본에 한정한다. 실제 LAN·VPN·Orca 연결과 계정 인증은 보류한다.

[조립과 배선](docs/assembly.md) · [마일스톤과 복구](docs/roadmap.md) · [진행 기록](STATUS.md) · [작업 규칙](AGENTS.md)

[공개 전 확인과 CI](docs/publish.md) · 보호 검사 이름은 `bm-node-kit-verify`다.
