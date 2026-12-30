# 오프라인 공급물 검증

판본은 `noble-r9700-v1`, 대상은 Ubuntu Desktop 24.04.5.1 amd64다. 공통 설정과 [잠금 목록](../locks/noble-r9700-v1.json)의 판본을 함께 관리한다. 파일별 배열은 바이트 수와 SHA256 순이다. 키순 정렬과 구분자 공백 제거 후 JSON 전체의 SHA256도 코드에 고정한다. 공통 판본·OS·아키텍처가 맞지 않으면 다운로드 전에 멈춘다. 잠금 목록과 코드는 검토를 마친 동일 커밋에서 사용한다. 최신판 자동 선택, 서명 검사 생략, 서로 다른 캐시의 부분 조합은 지원하지 않는다.

## 준비

Python 3.12, curl, GnuPG의 gpgv, [Cosign 3.1.7](https://github.com/sigstore/cosign/releases/tag/v3.1.7)이 필요하다. 실행 파일 출처와 해시를 먼저 확인한다. 격리 설치에는 Linux 컨테이너와 Docker의 amd64 실행 지원이 필요하다. ARM 호스트는 에뮬레이션 결과로 기록한다.

저장소 밖 접근이 제한된 작업 디렉터리를 사용한다. 아래 환경 변수에는 전용 디렉터리 경로만 지정한다. 개인 식별값, 키 원문과 계정 세션은 넣지 않는다. 공급 파일은 약 6.82 GB이며 임시 파일, Linux 이미지와 설치 공간이 별도로 필요하다.

```sh
umask 077
mkdir -p "$BM_CACHE"
python3 -B -m bmkit.acquire --release noble-r9700-v1 --cache "$BM_CACHE"
python3 -B -m bmkit.supply --release noble-r9700-v1 --cache "$BM_CACHE"
```

`acquire`는 외부망에서 누락 파일만 받아 임시 위치에서 검증한다. 기존 파일이 다르거나 현재 원본이 고정 해시와 다르면 종료 2로 중단한다. `supply`는 모든 바이트와 서명 체인을 다시 검증한다. 공개 CI는 두 명령으로 공급물을 받지 않는다. 재시작할 때도 인덱스의 유효성 및 공급사 보안 공지를 별도로 검토한다.

장애가 있으면 이전 공급물을 보존하고 동일 판본으로 독립 검증한 별도 캐시를 사용한다. 아래 명령은 주 캐시를 전부 검증하지 못할 때 대체본 전체를 처음부터 검사한다. 검증 실패 시 새 판본이나 다른 서버로 자동 승격하지 않는다.

```sh
python3 -B -m bmkit.supply --release noble-r9700-v1 \
  --cache "$BM_CACHE" --fallback "$BM_BACKUP"
```

## 망을 차단한 설치 시험

먼저 [고정한 Ubuntu 기반 이미지](https://hub.docker.com/_/ubuntu)를 받는다. 실행 단계는 로컬 이미지에만 접근한다. 스크립트는 전용 컨테이너에서만 동작하며 실제 호스트 등록이나 계정 인증을 수행하지 않는다.

```sh
docker pull --platform linux/amd64 ubuntu@sha256:2cdbdced2e493da98397988c0b9d4da21e8d4e4294a9bda51ee17d2df95e246a
python3 -B -m bmkit.offline --release noble-r9700-v1 --cache "$BM_CACHE"
```

호스트 검사 뒤 필요한 패키지 128개와 두 아카이브만 별도 임시 폴더에 복사한다. 컨테이너는 읽기 전용으로 받아 해시를 재검사한다. CPU 2개, 메모리 2 GiB로 제한하고 외부망을 끈다. APT는 외부 저장소를 읽지 않고 로컬 deb만 설치한다. 미완료 패키지, SSH 구성, SFTP 서버, 키 도구, Codex와 보조 파일, Tailscale, Node.js를 검사한다. 시험용 호스트키와 컨테이너는 종료 시 사라진다. 신규 SSH와 실제 전송, 부팅은 별도 단계에서 검증한다.

### 원본 Desktop 사용자 공간에서 다시 설치하기

기본 컨테이너와 설치 대상의 기본 패키지가 다르므로 두 시험을 모두 실행한다. 호스트에 xorriso가 필요하며 임시 공간 12 GiB 이상과 로컬 Docker의 별도 공간을 확보한다. 이 시험에서는 검증한 ISO의 `/casper/minimal.squashfs`만 꺼내고, 2,238,521,344바이트 및 별도 SHA256을 확인한다. 검증한 도구로 격리 컨테이너 안에서 풀어 새 로컬 이미지로 가져온다. 시험이 끝나면 새로 만든 이미지 하나만 제거한다.

```sh
python3 -B -m bmkit.offline --release noble-r9700-v1 --cache "$BM_CACHE" --desktop
```

원본의 패키지 상태를 APT로 모의 검사한 결과, 기본 컨테이너용 전체 패키지를 강제하면 GCC 버전 충돌이나 기존 데스크톱 패키지 삭제가 필요했다. 삭제 금지 조건을 유지하고, 같은 서명 인덱스에서 GCC 런타임과 libc6-dbg 등 4개를 추가 확보했다. Desktop은 기존 패키지와의 의존성에 맞는 57개만 사용한다. 이 중 53개는 기본 공급물과 공유한다. 저장소 안에는 169개의 고정 크기·해시와 검증 코드만 둔다.

이 절차는 실제 패키지 설치와 실행을 확인한다. 부팅, 확장 속성, systemd 시작, SSH 접속, NIC·GPU 실물은 별도 시험이 필요하다. Desktop 시험은 기존 SSH 클라이언트를 갱신하고 서버를 추가한다. 서버가 이미 있는 컨테이너에서는 시작하지 않는다.

### 검증 범위와 장치 설치의 차이

2026-12-31에 위 고정 ISO의 `/casper/install-sources.yaml`을 직접 읽었다. 해당 파일의 SHA256은 `3d3e0d097b51c21aeb8d3330de0220e33d29e694dd56c0de5797b8bbc6cb1ec9`다. 기본 항목 `ubuntu-desktop-minimal`이 가리키는 `minimal.squashfs`에만 57개 선택 결과를 적용한다. M3 설치기는 `source.id`를 이 값으로 명시한다. `ubuntu-desktop` 전체 설치본이나 다른 ISO에는 결과를 재사용하지 않는다.

컨테이너에서 확인한 기본 파일 시스템에는 설치 과정의 언어 계층과 커널 선택이 빠져 있다. M3는 실제 Subiquity 설치 후 부팅한 환경에서 커널, 언어 지원, 기존 패키지 보존, SSH·SFTP, Codex, 서비스 활성화와 재부팅을 따로 검증한다. 2026-12-31 첫 가상 설치본에서 커널과 영어 계층을 반영한 뒤에는 같은 57개 중 16개 갱신·39개 신규·2개 기존 판본 일치·삭제 0개를 관측했다. 두 패키지는 `libcrypt-dev`와 `rpcsvc-proto`다. 최소 파일 시스템만 푼 격리 시험의 13개 갱신·44개 신규와 차이가 있다. 설치 후 패키지별 이름·버전·아키텍처와 상태를 다시 대조한다. 이 기록은 자동 첫 부팅 서비스의 합격 판정과 분리한다.

[Subiquity의 source 및 early-commands](https://canonical-subiquity.readthedocs-hosted.com/en/latest/reference/autoinstall-reference.html)와 설치 이미지 내부의 항목을 함께 대조한다.

Docker는 실행마다 임의의 식별 라벨을 발급한다. 정상 종료, 시간 초과, 예외 뒤에는 해당 라벨로 찾은 단일 리소스만 정리한다. 생성할 때 받은 전체 ID와 맞지 않거나 조회 결과가 모호하면 삭제하지 않고 중단한다. Docker 데몬에 접근할 수 없는 경우에는 정리 성공을 가정하지 않는다. 다른 컨테이너와 기반 이미지를 일괄 정리하지 않는다.

생성 중에 CLI가 끊겨 ID 파일이 비어 있으면 ID는 미확정이다. 비어 있지 않은 ID가 다르면 삭제를 중단한다. 예외가 발생했고 최초 조회가 빈 경우에만 0.5초 간격으로 최대 10회 더 조회한다. 대기 합계는 최대 5초이며 Docker 명령 자체의 시간은 별도다. 마지막에도 보이지 않으면 원래 오류와 함께 해당 시험 라벨만 조회하는 명령을 출력한다. 오류 처리 중 최초 조회·재조회·정리 후 확인 자체가 실패해도 같은 조회 명령을 출력하고 해당 조회 실패를 전파한다. 데몬 복구 뒤 이 명령을 다시 실행해 라벨과 전체 ID를 확인한다. 목록이 모호하거나 ID가 다르면 자동 삭제를 재시도하지 않는다. 조회 창 뒤에 뒤늦게 나타나는 자원까지 정리가 보장되지는 않는다.

## 장애 재현

1. 저장소 밖의 다른 빈 디렉터리에 같은 판본을 확보하고 두 경로에 각각 `supply`를 실행한다. 별도 디렉터리에 만든 폐기용 사본만 변경한다. 하드링크·심볼릭링크는 허용하지 않는다.
2. ISO, SHA256SUMS.gpg, Codex 아카이브, OpenSSH 서버 deb를 매번 하나씩 같은 길이로 한 바이트 바꾼다. 사본만 지정하면 종료 2, 독립적으로 검증할 수 있는 대체본을 지정하면 `fallback`과 종료 0이어야 한다. 폐기용 사본의 해당 파일을 원상 복구한 뒤 매회 주 사본까지 재검사한다.
3. 변환된 Sigstore 증명은 본문과 별개로 손상시켜 거부를 확인한다. 증명이 없거나 두 사본 모두 실패하면 설치를 시도하지 않는다. 사본 간 개별 파일을 섞지 않는다.
4. 자동 시험은 임시 디렉터리와 합성 바이트로만 실행한다. 실제 공급 검증과 네트워크 격리 시험은 별도 환경의 결과로 남긴다.

## 출처와 판정 근거

다음 자료와 원본은 2026-12-30에 대조했다. 해시가 맞더라도 호환성이나 실제 설치 성공을 보장하지 않는다.

|공급물|확인한 범위|
|---|---|
|[Ubuntu Desktop 원본](https://releases.ubuntu.com/24.04.5/) · [서명 절차와 지문](https://documentation.ubuntu.com/security/software-integrity/image-verification/)|Ubuntu CD Image 키의 전체 지문, SHA256SUMS 분리 서명, 정확한 이름과 6,250,332,160바이트를 확인한다.|
|[Ubuntu Snapshot](https://snapshot.ubuntu.com/) · [Tailscale Noble](https://pkgs.tailscale.com/stable/#ubuntu-noble)|Ubuntu 기준 시각은 20261230T140000Z다. Ubuntu와 Tailscale의 키를 분리하고 InRelease 서명 4개, 인덱스별 SHA256, 각 패키지의 이름·epoch 포함 버전·아키텍처·크기·해시까지 연결한다. Tailscale 1.106.6을 고정했다. 공개 저장소가 회전하면 이전 캐시가 필요할 수 있다.|
|[Codex 0.180.0](https://github.com/openai/codex/releases/tag/rust-v0.180.0) · [설치](https://learn.chatgpt.com/docs/codex/cli) · [인증](https://learn.chatgpt.com/docs/auth?surface=cli)|Linux x86_64 musl 전체 패키지의 체크섬과 원본 서명, [Sigstore 검증](https://docs.sigstore.dev/cosign/verifying/verify/)용 신뢰 루트를 고정했다. 변환된 증명은 로그 체크포인트가 갱신되므로 매번 해당 태그의 워크플로 신원, 발급자, 서명과 증명을 검증한다. 보조 실행 파일과 리소스를 같은 디렉터리 구조로 보존한다. 인증과 추론은 별도다.|
|[Orca SSH](https://orca.dev/docs/ssh) · [Node.js 배포본](https://nodejs.org/dist/v24.22.3/) · [서명 키](https://github.com/nodejs/release-keys/tree/aa9c60e03ede6da1e133786ee621a6083b3a5e71)|Orca 1.4.326의 Linux x64 glibc 고정 런타임은 Node.js 24.22.3이다. 아카이브와 내부 실행 파일을 대조했다. 미러 루트는 캐시의 node 디렉터리이며 하위 경로는 v24.22.3/node-v24.22.3-linux-x64.tar.gz다. Orca 판본 변경 시 다시 확인한다. 실제 원격 서버 접속은 별도다.|
|[AMD 지원표](https://rocm.docs.amd.com/en/docs-10.2.0/compatibility/compatibility-matrix.html) · [설치](https://rocm.docs.amd.com/en/docs-10.2.0/install/rocm.html) · [릴리스 정보](https://rocm.docs.amd.com/en/latest/about/release-notes.html)|R9700의 gfx1201, Ubuntu 24.04.5 HWE 7.0, ROCm 10.2.0의 Radeon 항목을 확인했다. 원본 manifest의 커널은 7.0.0-31-generic이다. amdgpu 31.70.1은 후보이며 대상 기기의 실제 커널·모듈 서명·PyTorch 휠·워크플로 시험 전 설치하지 않는다.|

펌웨어와 마이크로코드, 압축 해제 및 UEFI 시험용 도구 8개는 apt/tools에 별도로 검증한다. 운영 커널 변경과 GPU 활성화는 포함하지 않는다. 실제 장비의 PCI ID·펌웨어 로그는 [Linux r8169](https://github.com/torvalds/linux/blob/master/drivers/net/ethernet/realtek/r8169_main.c) 및 대상 커널과 대조한다. [Secure Boot](https://documentation.ubuntu.com/security/security-features/platform-protections/secure-boot/)에서 서명이 불충분하면 자동으로 보안을 해제하지 않는다.
