# 서명 부팅과 일회성 설치 시험

이 절차의 대상은 **이번 실행에서 만든 새 QEMU 파일**이다. 실제 시스템 디스크, 외장 장치, 계정 등록이나 GPU 설치를 지원하지 않는다. 가상 응답과 합성 식별자는 실물 승인으로 사용할 수 없다. 두 노드의 공통 계획과 릴리스는 그대로 읽고 가상 장치 정보는 시험 경로 안에서만 사용한다.

## 준비와 부팅

[공급물 169개와 서명](supply.md)을 검증한 보존 사본이 필요하다. Python 3.12, OpenSSH 도구, GnuPG의 gpgv, Cosign 3.1.7, xorriso 1.5.6과 x86_64 QEMU를 준비한다. 시험은 관리자 권한 없이 수행한다. 아래 환경 변수는 저장소 밖의 접근이 제한된 전용 경로다. 부모 경로는 미리 만들고 `BM_OUT` 자체는 새 디렉터리 이름으로 둔다. 원본, 동시 시험, 가상 디스크의 최대 크기와 작업 여유를 함께 계산한다.

```sh
umask 077
python3 -B -m bmkit.supply --help
```

Linux에서는 다음 명령으로 시작한다. 임시 디렉터리와 이미지를 위한 여유가 12 GiB 미만이면 빌드를 시작하지 않는다. 출력 디렉터리에 생성하는 시험용 개인키와 공개키, 개인화 ISO와 영수증은 공개하지 않는다. 이미지 안에는 시험용 공개키만 넣는다.

```sh
python3 -B -m bmkit prepare --lab --node node02 --release noble-r9700-v1 \
  --cache "$BM_CACHE" --output "$BM_OUT"
```

Windows의 `PREPARE.cmd`는 시스템 디렉터리의 [WSL](https://learn.microsoft.com/en-us/windows/wsl/basic-commands)을 지정하고 같은 옵션을 Linux Python으로 전달해 종료 코드를 반환한다. 현재 위치의 같은 이름 프로그램은 검색하지 않는다. Windows에서는 미리 준비한 WSL의 기본 배포판에 Linux 빌더와 동일한 도구가 필요하다. 인수의 캐시와 출력은 WSL 파일 시스템의 경로를 쓴다. WSL이 없으면 종료 2다. 자동 설치나 USB 기록 도구 실행은 하지 않는다. 이 진입점의 Windows 실행 여부는 [현재 상태](../STATUS.md)와 별도로 대조한다. 아래 예시의 두 디렉터리는 [WSL 파일 시스템](https://learn.microsoft.com/en-us/windows/wsl/filesystems) 안의 예시 경로다.

```bat
PREPARE.cmd --lab --node node02 --release noble-r9700-v1 --cache /var/tmp/bm-example/cache --output /var/tmp/bm-example/new
```

Linux 호스트에서는 검증된 ovmf 패키지를 전용 디렉터리에 풀고 두 파일을 복사한다. 기본 코드와 인증서가 등록된 초기 변수의 바이트를 고정하고 VM마다 따로 복제한다. 펌웨어 변수를 공유하거나 호스트의 부팅 정책을 변경하지 않는다.

```sh
python3 -B -m bmkit.supply --release noble-r9700-v1 --cache "$BM_CACHE"
mkdir "$BM_FW"
dpkg-deb -x "$BM_CACHE"/apt/tools/ovmf_*.deb "$BM_FW/unpacked"
cp -L "$BM_FW/unpacked/usr/share/OVMF/OVMF_CODE_4M.ms.fd" "$BM_FW/"
cp -L "$BM_FW/unpacked/usr/share/OVMF/OVMF_VARS_4M.ms.fd" "$BM_FW/"
```

빌드 출력에서 확인한 ISO SHA256을 별도 관리 기록에 보관한다. 실행할 때 매체와 함께 있는 영수증만 읽어서 승인 해시를 선택하지 않는다. 아래 `BM_CONFIRMED`는 빌드 때 따로 확인한 값을 뜻한다.

```sh
python3 -B -m bmkit.lab --prepared "$BM_OUT" --firmware "$BM_FW" \
  --node node02 --release noble-r9700-v1 --sha256 "$BM_CONFIRMED" --case install
```

VM은 2 vCPU, 메모리 5 GiB, 새 32 GiB 희소 NVMe 하나, 유선 NIC 하나로 제한한다. 가상망은 외부 라우팅을 차단한다. 설치 성공 시험에서만 호스트의 루프백 임시 포트로 SSH를 전달한다. 입력이나 화면 조작 없이 첫 부팅까지 진행한다. SSH 검사는 실행 중인 같은 가상 머신에만 한다.

관측한 직렬 로그에 첫 부팅 표식이 나타나면 아래 명령을 실행한다. 설치기와 무관한 첫 접속에서 받아들일 공개키 지문은 전용 직렬 채널로 확인한다. 알려진 키가 달라지면 접속을 중단한다. 관리 PC의 전역 SSH 설정과 기존 에이전트를 사용하지 않는다. [ssh-keyscan](https://man.openbsd.org/ssh-keyscan.1)의 배너 주석을 제외한 단일 키만 허용한다. 별도 직렬 지문이나 기존 전용 신뢰 기록과 다르면 연결을 중단한다. 접속 전 이미지에 포함한 공개키 해시를 확인하고 [ssh-keygen](https://man.openbsd.org/ssh-keygen.1)으로 전용 시험 키의 짝을 비교한다. 다른 빌드의 키나 별도 인증서가 섞이면 중단한다. 호스트의 평소 접속 키는 사용하지 않는다.

연결에 쓰는 허가 직전의 계수, 소비 기록, 직렬 로그, 루프백 포트 파일은 관리 PC에서 현재 계정이 소유한 단일 일반 파일이어야 한다. 링크, 포트의 부호나 공백, 잘못된 개행을 거부한다. 공백이 있는 경로는 하나의 전용 신뢰 파일로 인용한다. SSH 설정에서 해석이 달라지는 제어 문자, 큰따옴표, 역슬래시, 퍼센트 또는 달러 기호가 들어간 경로에서는 연결을 시도하지 않는다.

```sh
python3 -B -m bmkit.labcheck --prepared "$BM_OUT" --node node02 \
  --release noble-r9700-v1 --sha256 "$BM_CONFIRMED"
```

시험을 모두 마친 뒤 같은 `labcheck`에 `--poweroff`를 붙인다. 모든 검사와 동기화가 성공해야 같은 설치 폴더에 종료 요청이 기록된다. 파일이 만들어진 직후에는 아직 내용이 기록되지 않았을 수 있다. 예상한 기록의 접두사만 보이면 전체 대기 기한을 연장하지 않고 다음 조회까지 기다린다. 기존 전용 폴더의 단일 일반 파일에 정확한 한 줄이 기록되면 실행기가 QEMU에 ACPI 전원 종료를 요청하고 게스트 종료를 기다린다. 요청만으로 설치 성공을 기록하지 않는다.

첫 부팅 서비스는 시험 사용자의 로그인 세션이 없고 공개키 방식과 SSH 서비스가 활성화됐는지 검사한다. 고정한 Ubuntu에선 사용자 및 SSH 준비가 `cloud-init.service`에서 이뤄진다. 첫 부팅 검사를 이 서비스와 `ssh.service` 뒤에 둔다. [systemd 대상의 기본 순서](https://www.freedesktop.org/software/systemd/man/latest/systemd.target.html)와 해당 이미지의 단위 파일을 대조했다. `multi-user.target`에 포함된 서비스가 이 대상보다 늦은 `cloud-final.service`까지 기다리면 순환이 생겨 검사가 빠졌다. 일회성 허가 소비, 설치 후반 성공, 로그인 전 확인, 호스트 신원과 SSH 준비가 직렬 로그에 이 순서로 각각 한 번만 있어야 한다.

명령은 새 SSH 연결로 사용자·호스트명, 실행 중인 커널, 영어 언어 계층, 삭제가 없는 APT 결과와 정확한 57개 패키지 상태, 서비스, Codex 및 관리용 런타임을 확인한다. SFTP는 임의 바이트만 별도 시험 폴더에 전송한 뒤 내려받아 대조한다. 실제 장치나 계정의 원격 등록을 수행하지 않는다.

## 쓰기 허용 조건

1. Ubuntu Desktop 24.04.5.1 amd64의 서명과 실제 바이트를 검증한다. 원본의 설치 원본 목록과 `ubuntu-desktop-minimal`을 고정한다. GRUB 메뉴는 `autoinstall`과 로컬 설정 경로를 지정한다. 기본 저장장치 항목은 어떤 실험 대상에도 일치하지 않는다.
2. 원본과 산출물의 EFI 부팅 영역, shim, GRUB, 커널을 대조한다. 새로 넣은 파일도 ISO에서 다시 읽고, 원본의 전체 SHA256을 다시 확인한다. 설치용 패키지의 실제 바이트와 고정 체크섬 목록은 빌드 때와 디스크 쓰기 전에 각각 대조한다. Secure Boot는 개인화 설정을 직접 인증하지 않으므로 호스트가 승인한 전체 이미지 해시와 내부 파일의 SHA256을 별도로 대조한다.
3. 호스트는 노드와 릴리스, 공통 계획, 이미지 크기·해시와 가상 장치 명세를 확인한다. 지정한 기존 디스크 파일은 받지 않는다. 전용 폴더를 배타적으로 만들고 빈 파일의 장치 번호와 inode를 보관한다.
4. 라이브 환경은 early-commands에서 Secure Boot, 제조사, 보드, CPU, NIC, NVMe 수, 전송 종류, 용량, 모델, udev 장치명·ID_SERIAL·ID_SERIAL_SHORT를 확인한다. 추가 드라이브, 파티션, 마운트, 파일 시스템과 서명은 거부한다. 호스트는 희소 파일의 할당 블록까지 확인해 서명 없는 기존 데이터도 거부한다.
5. 한 번만 연결되는 가상 직렬 채널로 일치 결과와 매니페스트 해시를 전달한다. 정상 설치는 이 시점에 VM을 정지하고, 호스트가 입력 영수증·공통 계획·ISO의 실제 바이트를 다시 대조한다. 쓰고 다시 버린 블록은 희소 파일의 할당 상태로만 구별하기 어려워 QMP 계수 8개가 모두 0인지 다시 확인한다. 소비 기록을 배타적으로 만든 뒤 파일과 디렉터리를 동기화하고 응답한다. 응답이 유실돼도 기존 허가는 소비된 상태다.
6. 실제 udev 전체 일련번호와 정확하게 일치하는 GPT·ESP·ext4 설정을 라이브 메모리에 교체한다. Subiquity가 설정을 다시 읽는다. 설치 후반에 삭제 금지 조건으로 로컬 패키지를 설치하고 SSH 구성과 SFTP를 먼저 검사한다. 새 계정과 키는 이 폐기용 시험에서만 생성한다. 기존 SSH 서버와 설치 경로가 있으면 인계를 중단한다.

## 설치기 실행 전의 디스크 보호

2026-12-31에 설치를 중간에 정지한 별도 가상 디스크를 재부팅했다. 이전 메뉴에서는 Subiquity의 첫 명령보다 앞서 라이브 부팅 중 ext4 저널 복구가 일어났다. [커널의 ext4 문서](https://docs.kernel.org/admin-guide/ext4.html)는 읽기 전용 마운트에서도 저널을 재생할 수 있다고 설명한다. 설치기의 저장장치 검증만으로는 이 쓰기를 막을 수 없다.

- [Ubuntu casper](https://manpages.ubuntu.com/manpages/noble/man7/casper.7.html)는 지정 매체가 준비되지 않으면 다른 장치도 탐색한다. 이 ISO의 `/casper/initrd` 안에 있는 `scripts/casper`를 대조했다. `find_livefs`를 0부터 59까지 실행하며 지정 매체 확인 뒤 `LIVEMEDIA_TIMEOUT`보다 작은 회차는 다른 장치를 탐색하지 않는다.
- 두 메뉴 모두 `live-media=/dev/sr0 LIVEMEDIA_TIMEOUT=60 nopersistent noresume`을 사용한다. 대문자 변수는 [커널이 init에 넘기는 환경 변수](https://docs.kernel.org/admin-guide/kernel-parameters.html)다. 이 동작은 확인한 initrd에만 적용한다. 다른 판본은 부팅 코드와 재시도 조건을 다시 확인한다.
- 서명된 ISO에서 확인한 initrd의 SHA256을 빌드 결과와 대조한다. 실행 전에 ISO에서 메뉴를 추출해 현재의 전체 메뉴와 매니페스트 양쪽에 맞는지 확인한다. 이전 메뉴의 이미지가 있으면 보존하고 새 폴더에서 다시 만든다. 라이브 환경에서도 고정 인수와 읽기 전용 ISO 9660 마운트를 실제 장치명과 대조한다.

## 실패와 재개

같은 명령에서 `--case`만 바꿔 각 시험을 실행한다. 정상 시험 폴더를 재사용하지 않는다.

|시험|확인할 결과|
|---|---|
| `extra`, `wrong-board`, `wrong-cpu`, `wrong-nic` |디스크 수, 보드, CPU 또는 유선 NIC가 다르면 해당 사유로 자동 정지|
| `wrong-disk`, `wrong-size`, `wrong-model` |udev 전체 일련번호, 바이트 수 또는 모델 불일치로 자동 정지|
|`existing`|서명이 없는 데이터 한 바이트도 보존|
|`missing`|허가가 없는 관리 PC가 명시적으로 거부해 저장장치 설정을 발급하지 않음|
|`interrupt` 다음 `replay`|응답 직전 중단 후 같은 빈 가상 디스크로 재부팅해도 허가 재사용 거부|
|`reuse`|완료된 설치본과 동일한 별도 복사본을 설치 매체와 함께 부팅한다. 파티션을 감지해 저장장치 설정 전에 중단한다|
|`changed`|부팅 후 별도 영수증이 바뀌어 호스트가 `INPUT_CHANGED`로 거부했는지 확인. 설치 응답은 항상 금지|
|빌드 후 입력 변경|다른 노드·판본·공통 계획, 매체 값 또는 바이트 변경 시 VM 시작 전 거부|

`existing`과 `replay`에서는 게스트가 60초 안에 호스트 응답을 받아야 한다. 요청을 받고 게스트를 먼저 정지해 매체를 재검사하는 동안 게스트가 먼저 종료되지 않도록 한다. 정지 구간의 추적도 허가 직전과 같은 조건으로 확인하고 거부한 뒤 게스트를 재개한다. `interrupt`는 재검사와 소비 기록을 마친 뒤 응답을 보내거나 재개하지 않고 종료한다.

정상 설치가 종료돼야 `reuse` 시험을 시작한다. 설치 전후의 계수 8개와 가상 디스크별 기록을 다시 읽는다. 설치 전에는 할당 블록이 없어야 한다. 설치 뒤에는 같은 inode와 크기를 유지하고 실제 쓰기와 전체 SHA256 변경이 있어야 한다. 일반 쓰기·unmap에서 실패나 무효로 기록된 계수 증가, 누락된 계수와 시각만 바뀐 결과는 거부한다. 설치본의 최종 기록과 실제 바이트가 여전히 같은지 확인하고 복사본에만 실험을 수행한다. 호스트가 Linux면 GNU cp의 희소 복사와 파일 시스템의 복제 기능을 이용하고 macOS면 복제 가능한 볼륨에서 실행한다. 기존 `run-install`에 같은 설치 명령을 다시 실행하면 새 VM을 열기 전에 `OUTPUT_EXISTS`와 종료 2를 반환한다. 이 경로에 끊어진 링크가 남았거나 설치 중 여유 공간이 줄어도 매체 검증 뒤 중복 실행을 먼저 구분한다.

이미 `run-reuse` 결과가 남아 있으면 기존 파일을 유지한다. 새 전용 폴더에 같은 승인 이미지와 영수증만 각각 별도 일반 파일로 복제한다. `--case reuse`에서만 실행기와 보고 명령 양쪽에 `--installed "$BM_OUT"`을 추가해 이전 정상 설치본이 있는 원래 준비 폴더를 별도로 지정할 수 있다. 이때 `--prepared`는 새 폴더다. 두 폴더를 중첩하지 않는다. 두 승인 입력, 계획, EFI·광학 이미지와 정상 설치 기록을 확인한 뒤 새 폴더의 복제에만 부팅한다. 원래 정상 설치의 추적이 없는 경우 새로 측정하는 범위는 복제의 재부팅뿐이다. 사후 보고는 종료한 두 가상 디스크의 실제 바이트도 각각 다시 읽는다.

새 설치와 Linux 시험에는 최소 16 GiB의 여유를 둔다. macOS의 거부·응답 중단 시험은 설치 허가를 전달할 수 없으므로 8 GiB를 남기고 한 번에 한 VM만 실행한다. 스캔 시작 전과 가상 CPU 실행 전에 다시 확인한다. 거부 시험에서는 조건이 맞는 응답이 와도 허가를 소비하지 않는다. `interrupt`에서만 거부 과정의 소비 표식을 만들고 응답을 보내기 전에 종료한다. 별도 복사본은 만들기 전과 만든 뒤에 남은 공간을 다시 잰다. Linux에서는 파일 시스템이 복제를 지원하지 않을 때를 대비해 원본의 실제 할당량까지 더한 공간을 먼저 확보한다. macOS에서 가상 설치본을 복제할 때도 8 GiB의 예비 공간을 둔다. 한 시험의 가상 메모리는 5 GiB이고 설치 디스크 전체를 다시 쓰지 않는 조건이다. [Apple의 cp](https://github.com/apple-oss-distributions/file_cmds/blob/main/cp/cp.1)는 복제 미지원 시 일반 복사로 바뀔 수 있어 [fclonefileat](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/clonefile.2)를 직접 쓴다. 2026-12-31에 두 명령의 동작과 실제 복제본을 대조했다. 원본과 별도 inode를 만들 수 없으면 부팅하지 않는다. 예비 공간은 실행 중 필요한 전체 용량을 보장하지 않는다. 각 시험의 CPU·메모리와 호스트 공간을 따로 확인한다.

정상 설치에서 허가를 소비하기 전의 기록은 `install.before-grant.json`이다. 이 파일은 한 번만 만들고 디스크에 동기화한다. 게스트가 정지한 동안 기록과 실제 계수가 모두 유효해야 허가를 소비하고 게스트를 재개한다. SSH 연결, 종료 결과와 설치본 복제에도 이 기록이 필요하다. 기록이 없는 예전 시험은 당시 실행기의 결과로만 보존한다. 빠진 계수에 0을 채워 새 판본을 통과시키지 않는다.

### QMP 계수의 범위

QEMU 11.1.2의 `query-blockstats`에서 `unmap_*` 값은 NVMe DSM의 해제 요청을 세지 않는다. 이력에 남긴 수치는 QMP 원계수다. `abd3682`까지의 모든 가상 시험에서 DSM 해제와 Write Zeroes는 NOT_RUN이다. 이 범위의 0건 판정은 일반 쓰기에만 해당한다. 이전 기록에 추적 결과를 소급하지 않는다.

2026-12-31에 QEMU 11.1.2의 [NVMe 명령 처리](https://github.com/qemu/qemu/blob/v11.1.2/hw/nvme/ctrl.c), [추적 정의](https://github.com/qemu/qemu/blob/v11.1.2/hw/nvme/trace-events), [블록 요청 처리](https://github.com/qemu/qemu/blob/v11.1.2/block/io.c), [추적 안내](https://www.qemu.org/docs/master/devel/tracing.html)를 대조했다. NVMe의 `nvme_dsm_cb`는 `BLOCK_ACCT_UNMAP`을 증가시키지 않고 블록 계층을 호출한다. 기본 드라이브에서 `BDRV_O_UNMAP`이 꺼져 있으면 블록 계층도 파일 변경 없이 반환할 수 있다. 전후 바이트가 같아도 해제 명령 부재를 추론할 수 없다. 이전 `labreport`의 디스크별 값은 그대로 보존하며, 별도 추적이 없으면 새 보고서는 `nvme.status=NOT_RUN`만 표시하고 해제 횟수를 채우지 않는다.

결과는 시험 폴더에서만 확인한다. 거부 시험은 직렬 중단 표식과 각 디스크의 inode·논리 크기·할당량·수정 시각과 전체 내용의 SHA256을 모두 대조한다. 각 시험의 `*.comparison.json`은 이 순서로 기록한 전후 값이고 `*.writes.json`은 전후의 일반 쓰기·QMP unmap 계수다. 희소 디스크도 논리 크기 전체를 읽으므로 실제 할당량과 읽기 비용은 다르다. [QEMU 모니터](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html)는 자식 프로세스 전용 파이프만 쓴다. 첫 명령을 실행하기 전과 정지 시점에 `query-blockstats`로 각 가상 NVMe의 일반 쓰기·QMP unmap 횟수와 바이트, 실패·잘못된 요청 횟수를 확인한다. 거부 시험에서 어느 항목이나 변하면 실패다. 정상 설치에서는 실제 쓰기가 있어야 한다. 이미 설치를 시작한 디스크를 지우거나 재시도하지 않는다. 실패한 설치물은 정지해 두고 별도 폴더에 새 시험을 준비한다.

### NVMe 명령 추적의 양성 대조

2026-12-31에 같은 QEMU 11.1.2 실행 파일, q35·TCG·2 vCPU·5 GiB, 동일한 NVMe 드라이브 설정과 서명 부팅을 사용했다. [명령 번호와 속성](https://github.com/qemu/qemu/blob/v11.1.2/include/block/nvme.h), [Linux의 NVMe 인터페이스](https://github.com/torvalds/linux/blob/master/include/uapi/linux/nvme_ioctl.h)와 실제 이벤트를 대조했다. 두 개의 작은 **시험 전용 가상 CD**에는 고정한 EFI 부팅 영역·커널과 시험용 초기 실행 환경을 넣었다. 이 이미지는 설치 매체와 별도로 보관한다. 이 시험은 GitHub CI나 실제 설치기에 들어 있지 않다.

1. 실행마다 새 전용 디렉터리와 별도 32 GiB 희소 파일을 배타적으로 만든다. 새 파일에 무작위 표식을 쓰고 그 값과 결합된 시험용 이미지를 만든다. 기존 파일이나 장치명을 인수로 받지 않는다.
2. 설치 경로·허가 채널을 사용하지 않는다. 게스트에서 Secure Boot, 전용 초기화 경로, QEMU 제조사·CPU·보드, 단일 NVMe·모델·일련번호·크기·블록 크기와 미사용 범위를 확인한다. 전용 표식과 배타적으로 연 동일 장치를 다시 대조한다. 불일치하면 전송 전에 중단한다.
3. 첫 가상 CD에서 DSM 두 건을 보낸다. 첫 명령은 해제 속성이 없고 두 번째는 해당 비트가 켜져 있다. 각 명령의 범위 수는 2다. 두 번째 CD는 다른 가상 파일에 Write Zeroes 한 건만 보낸다. 시험용 게스트가 성공으로 기록한 명령, QMP, 추적과 파일 전체를 교차 확인한다.

|별도 실험|게스트와 추적|QMP 원계수 8개|파일 정보와 내용|
|---|---|---|---|
|DSM|명령 2건 중 `attr 0x1`은 해제 아님. `attr 0x4` 1건과 해제 범위 2개 확인|모두 0|전후 정보와 전체 SHA256 동일|
|Write Zeroes|명령 0x08 1건과 `pci_nvme_write`의 `NVME_NVM_CMD_WRITE_ZEROES` 1건 일치|모두 0|전체 SHA256 동일. 할당량과 수정 시각 변경|

`pci_nvme_io_cmd`의 0x09 명령 수와 `pci_nvme_dsm`의 속성 행 수가 일치해야 한다. `attr & 4`가 참인 명령만 해제로 세고, 그 `nr` 총합을 `pci_nvme_dsm_deallocate`의 범위 수와 비교한다. 이 수치는 게스트의 요청이다. 블록 계층에서 실제로 지운 범위를 뜻하지 않는다. 쓰기 명령은 일반 쓰기와 Write Zeroes로 나누고 명령 ID·네임스페이스·종류를 별도 이벤트와 대조한다. 컨트롤러를 식별할 수 없는 범위 행이 있고 여러 장치가 같은 네임스페이스 번호를 쓸 수 있다. 명령 수는 VM 전체로만 집계한다. 각 디스크의 실제 쓰기 통계와 파일 대조는 계속 별개로 기록한다.

### 새 추적 기록

새 실험은 QEMU 11.1.2의 log 백엔드와 시각 접두사가 없는 표준 오류를 사용한다. 로그는 전용 폴더의 `<시험>.trace`에 배타적으로 연다. QMP는 자식 프로세스와 연결된 파이프에서 [이벤트별 활성 상태](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html#command-trace-event-get-state)를 확인한다. 2026-12-31 확인한 이 판본에서 `query-name` 호출이 실제 로그에 한 줄씩 남는 것을 디스크 없는 정지 상태와 두 양성 대조에서 검증했다.

- 첫 가상 CPU 실행 전, 설치 허가 직전의 정지 시점, 마지막 통계 수집 시점에 버전·이벤트 8개와 실제 로그 경계를 검사한다. 설치 허가 전 구간에서 일반 쓰기, Write Zeroes 또는 해제 명령이 하나라도 관측되면 허가를 보내지 않는다.
- 종료 후 시작·재개·마지막 표식과 종료 호출의 순서, 가상 컨트롤러 식별과 읽기 이벤트, 쓰기와 해제 명령의 대응을 다시 검사한다. 거부 시험에서는 쓰기·Write Zeroes·해제 명령이 하나라도 있으면 실패한다. 정상 설치에서는 일반 쓰기 명령 수가 QMP 일반 쓰기 횟수와 같아야 한다.
- `<시험>.nvme.json`에 추적 파일, 직렬 기록, QMP 원자료, 전후 비교 파일과 설치의 허가 전 기록을 해시로 묶는다. `labreport`는 추적 원문을 다시 읽어 `nvme`에 VM 전체의 수치를 표시한다. `disks`는 디스크별 QMP 원자료다. 원문이나 연결 기록 일부만 남거나 링크·절단·불명 이벤트·불일치가 있으면 중단한다. 두 파일이 모두 없는 과거 형식은 해제와 Write Zeroes를 NOT_RUN으로 표시한다. 기록 전체를 잃은 경우에 새 추적 성공을 주장할 수 없다.
- 전체 자료와 실행기 자체가 함께 변조되었거나 관측할 수 없는 지점에서 출력 자체가 누락된 상황까지 입증하지 않는다. 독립적으로 보관한 원자료와 실행 판본을 반드시 대조한다.

### 종료한 시험의 재확인

`labreport`는 외부 영수증, 별도로 보관한 승인 해시, ISO의 실제 바이트와 메뉴를 다시 읽는다. QEMU나 SSH를 시작하지 않는다. 저장한 직렬 기록, 일회성 소비 표식, 일반 쓰기·QMP unmap 계수와 전후 결과의 구조를 확인하고, 지정한 시험의 현재 가상 디스크 전체를 읽어 마지막 상태와 비교한다. 설치 중단, 다른 노드, 변경된 내용이나 불완전한 근거는 종료 2다. `interrupt`는 허가를 전달하기 전에 의도대로 정지하고 디스크가 비어 있어야 성공이다.

```sh
python3 -B -m bmkit.labreport --prepared "$BM_OUT" --node node02 \
  --release noble-r9700-v1 --sha256 "$BM_CONFIRMED" --case extra
```

`--case`에 위 시험 이름이나 `install`을 지정한다. `replay`는 중단 직후와 같은 디스크인지, `reuse`는 완료본과 내용이 같고 별도 파일인지도 대조한다. 새 매체는 별도 디렉터리에서 검사한다. 기존 서명·승인 절차와 독립적으로 안전하게 보관한 원기록은 계속 필요하다. 이 명령은 디스크와 기록 전부가 함께 바뀐 상황에서 원기록의 진위를 증명하지 않는다.

### 부팅 도중 승인 입력을 바꾸는 시험

시작 전 오류를 검증하는 시험과 분리한다. 이미 승인한 원본이나 정상 설치 폴더를 수정하지 않는다.

1. 새 전용 폴더에 시험용 `lab.iso`와 `receipt.json`의 별도 사본을 둔다. 원본과 실제 파일이 다른지, 전체 내용은 같은지 확인한다. 개인키는 이 시험에 필요하지 않다.
2. 별도 사본으로 `--case changed`를 시작한다. 해당 사본의 직렬 기록에 `Secure boot enabled`가 나타나고 `BM_PROBE_OK`가 나타나기 전에 영수증 원래 바이트를 별도 보존한다. 이 사본의 `plan`만 64자리의 0으로 바꾼다. 시점을 놓친 경우에는 변경하지 않고 결과를 미확인으로 둔다.
3. 장치와 공급물 확인 뒤 `NO_GRANT`로 중단해야 한다. 허가 소비 표식과 설치 후반 표식은 없어야 한다. 이 시험은 호스트가 재검사에서 실제로 `INPUT_CHANGED`를 관찰한 기록과 해당 실행의 정상적인 추적을 요구한다. 입력이 그대로이거나 다른 원인으로 거부하면 시험은 실패한다. 과거 `install`을 사용한 별도 실험의 `NO_IO` 결과는 당시 판본에서만 유효하다.
4. `changed.writes.json`의 각 계수가 0이고 VM의 쓰기·해제·Write Zeroes가 없는지, `changed.comparison.json`의 전후 정보와 현재 디스크 전체가 같은지 대조한다. 바뀐 입력으로는 `labcheck`와 `labreport` 모두 종료 2여야 한다. 원본 영수증과 이미지는 다시 대조해 별도 보존한다.

### 쓰기 시작 후 중단 시험

이 시험은 위 `interrupt`보다 늦은 시점에 중단한다. 시점 조절은 시험 코드에서만 한다. 실물 디스크나 이미 운영 중인 설치본은 받지 않는다.

1. 확인한 가상 매체와 영수증의 독립 사본을 새 전용 폴더에 두고 같은 매체 해시로 `lab.run`의 정상 설치를 시작한다. `wait_for_shutdown` 호출에만 시험용 콜백을 넣는다. 허가 성공을 확인한 뒤 가상 NVMe의 QMP `wr_bytes`가 처음 64 MiB를 넘을 때 게스트를 정지한다.
2. 정지 시 직렬 기록에 `BM_GRANT_CONSUMED`가 한 번 있고 `BM_LATE_START`는 없어야 한다. QEMU 종료 후 계수와 디스크 전체 비교 기록을 남긴다. 미완료 설치가 `BOOT`로 거부되고 같은 폴더에서 설치를 시작할 수 없는지 확인한다.
3. 중단 직후 디스크를 별도로 복제해 전체 SHA256을 대조한다. 허가 소비 표식, 원래 미완료 가상 디스크와 펌웨어 변수를 그대로 둔다. 같은 ISO로 `lab.qemu`의 `reuse` 부팅 순서를 적용한다. 호스트 응답과 통계는 `lab.serve`와 `Monitor`를 사용한다. 새 디스크나 새 허가를 제공하지 않는다.
4. 최초 CPU 실행 전부터 자동 정지까지 일반 쓰기·QMP unmap 관련 계수 8개가 모두 0이어야 한다. `DISK_USED`와 설치 오류 표식, 추가 허가 없음, 저널 복구 표식 없음, 전후 전체 SHA256과 파일 정보 일치를 함께 요구한다. 실패했어도 디스크를 정리하거나 재설치하지 않는다.

2026-12-31에 [Canonical 설치 설정](https://canonical-subiquity.readthedocs-hosted.com/en/latest/reference/autoinstall-reference.html), [Ubuntu Secure Boot](https://documentation.ubuntu.com/security/security-features/platform-protections/secure-boot/), [QEMU 실행 옵션](https://www.qemu.org/docs/master/system/invocation.html)과 원본의 ubuntu-desktop-bootstrap 24.04.5.1 구현을 대조했다. 실제 장비의 펌웨어, NVMe 일련번호와 배선은 별도 확인 대상이다.
