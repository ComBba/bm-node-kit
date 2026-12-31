# M4 가상 노드 원격 진단

목표는 화면 로그인 없이 **새 SSH 명령이 성공하는지** 확인하는 것이다. 대상은 [UEFI 시험](lab.md)의 전용 QEMU 한 대다. 실물 주소·포트·사용자·계정을 입력받지 않는다. 사설망 등록이나 장비 설치를 승인하는 기능은 없다.

## 재현

다른 실험의 영수증, 허가 소비 기록, 키, 직렬 로그를 섞지 않는다. 실행 중인 설치 VM에서 `bmkit.labcheck`가 성공한 뒤 종료 요청 전에 실행한다. `BM_OUT`은 해당 매체의 전용 폴더, `BM_CONFIRMED`는 별도로 확인한 동일 ISO의 SHA256이다. 여기서 쓰는 호스트와 파일 이름은 모두 가상 시험 전용이다.

```sh
set -- --lab --prepared "$BM_OUT" --node node02 --release noble-r9700-v1 --sha256 "$BM_CONFIRMED"
python3 -B -m bmkit doctor "$@"
```

1. 관리 PC에서 영수증·이미지·허가·가상 하드웨어와 시험 키 쌍을 확인한다. [ssh-keyscan](https://man.openbsd.org/ssh-keyscan.1) 결과는 독립 직렬 채널에서 얻은 단일 지문과 대조한다. 첫 일치 때만 전용 `known_hosts`를 생성한다. 기존 파일과 다르거나 직렬 근거가 없으면 중단한다.
2. [OpenSSH 설정](https://man.openbsd.org/ssh_config.5)으로 루프백 대상과 전용 신원 파일을 고정한다. 전역 설정·에이전트·기존 연결 재사용·비밀번호 입력을 차단한다. [ssh -G](https://man.openbsd.org/ssh.1)에서 시험 키가 사라져도 기본 키 경로로 돌아가지 않도록 `IdentityFile`을 쓴다. 원격 명령이 가상 제조사, 보드, 제어 장치, 호스트명, 사용자와 첫 부팅 서비스를 함께 확인해야 다음 시험을 시작한다.
3. [OpenSSH 서비스](https://ubuntu.com/os/docs/latest/how-to/security/ssh/openssh-server/) 활성·자동 시작과 DHCP 주소, 루트 장치, 홈에서 임시 프로그램 실행을 확인한다. `$HOME/bm-setup`은 새로 만들지 않고 소유자·실경로·읽기·쓰기·탐색 권한과 그룹·기타 사용자 쓰기 금지를 확인한다. 폴더가 없으면 해당 항목은 BLOCKED다. 홈에서 성공해도 프로젝트 성공으로 대체할 수 없다.
4. 비대화형 Codex CLI 판본, Node 미러 아카이브 해시와 설치본 판본, 미등록 VPN 서비스 상태를 각각 확인한다. [SFTP](https://man.openbsd.org/sftp.1)로 전용 임시 경로에서 임의의 16 KiB를 왕복해 바이트를 대조한다. 전달 검사는 게스트 내부 루프백의 SSH 포트에 한정한다. 관리 PC에 새 수신 포트를 열지 않는다. GPU와 큐의 기동 여부는 진단의 선행 조건이 아니다.

|종료|판정과 복구|
|---|---|
|1|FAIL. `HOST_KEY_MISMATCH`면 기존 신뢰 기록을 보존하고 독립 채널부터 다시 대조한다. `SSH_AUTH`면 시험 키 쌍, `NETWORK`·`SSH_TIMEOUT`이면 가상 NIC와 서비스부터 확인한다. 원문을 저장하지 않으며 해석할 수 없을 때는 해당 단계만 표시한다. 진단 중 재접속에서라도 호스트 키가 다르면 즉시 중단한다. 신원·첫 명령 실패 뒤의 검사는 NOT_RUN이다.|
|2|인수·로컬 근거·기록 오류 또는 동시 진단. `LOCAL_EVIDENCE`면 키 쌍·전용 신뢰 파일·직렬 설치 기록의 출처와 권한을 먼저 확인한다. 다른 작업을 중단하지 않고 경로와 판본을 재확인한다.|
|3|확인 가능한 가상 검사에 실패가 없다. 실물·등록·인증 등은 BLOCKED로 남는다. 실물 승격을 뜻하는 종료 0은 없다.|

결과는 표준 출력 JSON으로 반환한다. 같은 설치 매니페스트의 **항목별 마지막 성공 KST**만 전용 `run-install/last-good.json`에 원자적으로 기록한다. 이전 실험의 `orca_runtime` 시각은 검사 내용에 맞게 `node_mirror`에만 대응한다. 중복 시각 항목·미래 기록·링크를 거부한다. 진단 도중 호스트 키가 바뀌거나 기존 이력이 달라지면 정상 시각을 갱신하지 않는다. 일반적인 서비스 실패는 다른 독립 진단을 막지 않는다. 재시도는 새 세션으로 한다. SFTP 전송이 중단돼도 사용자의 기존 파일이나 다른 전송 폴더를 일괄 삭제하지 않는다.

## 사설 경로와 계정의 경계

[오프라인 공급물](supply.md) 검사 후 캐시에 해당 패키지가 있고 로컬 Docker에 고정한 amd64 기반 이미지가 있을 때만 다음을 실행한다.

```sh
python3 -B -m bmkit.vpnlab --lab --cache "$BM_CACHE" --release noble-r9700-v1
```

고정한 Tailscale 1.106.6 패키지만 표준 입력으로 전달한다. 외부망·호스트 마운트·추가 권한이 없는 읽기 전용 컨테이너에서 일반 사용자로 [사용자 공간 데몬](https://tailscale.com/docs/concepts/userspace-networking)을 실행한다. 메모리 상태로 시작해 [NeedsLogin](https://tailscale.com/docs/reference/tailscale-cli)을 확인하고 종료·조회 실패·재기동을 검증한다. 종료 1은 공급물·격리·검사 실패, 2는 인수 오류, 3은 재기동 PASS·등록 BLOCKED다.

- **VPN**은 사설 경로다. TCP 22번은 OpenSSH가 처리한다. 해당 포트를 가로채는 [Tailscale SSH](https://tailscale.com/docs/features/tailscale-ssh)는 활성화하지 않는다. 장애 때는 기존 SSH를 보존하고 데몬과 [등록 키·장치 만료](https://tailscale.com/docs/features/access-control/auth-keys), 경로·이름 해석을 구분한다. 실제 VPN 연결과 재접속은 미검증이다.
- **Orca**는 [Remote hosts 안내](https://orca.dev/docs/ssh)와 설치된 1.4.327의 CLI 가이드를 대조했다. 승인된 호스트가 있어야 원격 절대 경로를 열 수 있다. SSH가 정상이라면 홈 실행·전달·SFTP·고정 Node 미러를 점검한 뒤 관리 서버 설치·복구 상태와 새 터미널의 사용자·작업 경로를 별도로 확인한다. 서버 등록·업데이트·복원과 실제 터미널은 실행하지 않았다.
- **Codex**는 [CLI 설치](https://learn.chatgpt.com/docs/codex/cli)와 [계정 인증](https://learn.chatgpt.com/docs/auth?surface=cli)을 따로 판정한다. 버전 확인만 실행한다. 계정 로그인·인증 정보 복사·추론은 하지 않는다.

## 도구 변경과 복원

[기존 가상 설치](lab.md)에서 진단의 SSH·SFTP·도구가 정상인 경우에만 다음을 시험한다. 위 `set --`에서 정한 같은 실험의 인수를 사용한다. 실물·등록 항목 때문에 `doctor`가 3을 반환하더라도 개별 실패나 미실행을 무시하지 않는다.

```sh
python3 -B -m bmkit plan "$@" --runtime installed
python3 -B -m bmkit prepare "$@" --runtime installed
python3 -B -m bmkit apply "$@" --runtime installed
python3 -B -m bmkit plan "$@" --runtime mirror
python3 -B -m bmkit prepare "$@" --runtime mirror
python3 -B -m bmkit apply "$@" --runtime mirror
python3 -B -m bmkit rollback "$@"
python3 -B -m bmkit doctor "$@"
```

- `plan`은 현재·이전 판본과 예정 경로, 위험과 복구법, 재부팅 여부를 출력한다. `prepare`는 기존 설치를 지정하면 게스트의 시험 큐·현재 도구와 목표 경로를 확인하고 관리 PC의 전용 폴더에 제안을 남긴다. 목표 경로가 없으면 설치된 실행 파일이나 미러 원본의 해시를 먼저 대조한다. 이 단계에서는 게스트에 관리 폴더를 만들지 않는다. 매체 생성 옵션과 섞을 수 없다. 설치 이미지·매니페스트·노드·릴리스·공통 계획·현재 상태·목표·게스트 코드를 묶어 비교한다. 같은 제안이면 다시 쓰지 않는다. 기존 제안이 변조됐거나 다른 판본이면 보존하고 중단한다.
- 관리 PC의 실험 폴더는 `doctor`와 같은 잠금을 쓴다. 영수증·허가 소비 기록·포트·게스트 코드와 확인한 호스트 기록을 고정하고 새 연결 전마다 대조한다. `apply`는 준비한 제안도 다시 비교한다. 확정 전 불일치하면 기존 연결로 복원을 요청한다. 확정 응답이 온 뒤 불일치를 발견하면 성공으로 표시하지 않고 다시 조회한다.
- `installed`는 설치한 두 도구를 가리킨다. `mirror`는 서명 검증한 고정 아카이브에서 Linux x86_64용 Node 실행 파일만 별도로 복원한다. 두 경로 모두 Codex와 Node의 해시와 판본을 확인한다. 전용 사용자 경로 `~/.bmkit-lab/active`만 바꾼다. 시스템 서비스·사용자 셸·SSH 구성과 인증 자료는 수정하지 않는다.
- 변경 전 전용 디렉터리를 [잠그고](https://docs.python.org/3.12/library/fcntl.html#fcntl.flock) 작업 접수 표식이 없고 작업 목록이 비었는지 확인한다. 복원본과 대상 도구 검사가 끝나면 큐·활성 링크·확정 기록을 다시 확인한다. 도중에 미완료 기록이 생기면 보존하고 중단한다. 작업을 넣는 쪽도 같은 잠금 규칙을 지켜야 한다. 이 시험용 목록은 실제 큐 소진을 입증하지 않는다. 이전 경로의 바이트를 검증하고 유지한다. 활성·직전 경로를 담은 변경 전후 기록을 동기화한 뒤 활성 링크를 원자적으로 바꾼다.
- 기존 SSH를 유지하면서 **새 SSH와 SFTP**로 게스트·목표·판본·전송을 재확인한다. 이후에도 복원본과 새 도구, 작업 상태, 원래 기록을 검증한다. 반복 적용은 새 백업을 만들지 않는다. 정상 전환은 직전 활성 경로까지 정확해야 성공이다. `rollback`은 기록과 실물이 모두 남은 이전 도구만 선택한다.
- 새 SSH에서 Node와 Codex의 `--version` 두 줄을 각각 `v24.22.3`, `codex-cli 0.180.0`과 비교한다. 도구 해시와 활성 경로를 확인한 뒤 이 응답과 SFTP 왕복, 최종 상태가 모두 일치할 때만 성공을 출력한다. 관리 PC의 `run-install/last-operation.json`에 설치 근거와 작업 종류·활성 및 직전 경로·검사 버전·재접속 결과·KST 시각을 [원자적으로 기록](https://docs.python.org/3.12/library/os.html#os.replace)한다. 최초 전환 전 상태로 복구하면 활성 경로와 버전은 `null`이다. 이 기록은 마지막 성공의 관찰값으로만 쓰며 다음 작업을 승인하는 근거로 쓰지 않는다.
- 미확인 이력이 있으면 변경을 시작하지 않는다. 새 연결 검증에 실패하면 마지막 성공 기록을 갱신하지 않는다. 원격 확정 이후 로컬 기록이 실패하면 `RESULT_NOT_RECORDED`로 종료한다. 자동 재시도 없이 `plan`으로 현재 상태를 다시 확인한다.
- 새 연결 검증 실패·연결 유실·부분 응답이면 확정 전 상태로 복구한다. 요청과 응답의 [중복 필드](https://docs.python.org/3.12/library/json.html#repeated-names-within-an-object)를 거부하고 미완료 신호에는 불리언 `true`만 허용한다. 응답은 한 줄 단위로 [select](https://docs.python.org/3.12/library/select.html#select.select)와 [os.read](https://docs.python.org/3.12/library/os.html#os.read)를 사용한다. 조각마다 [단조 시계](https://docs.python.org/3.12/library/time.html#time.monotonic)의 남은 240초 기한을 적용한다. 첫 바이트로 기한을 갱신하지 않는다. 이 한도는 전체 작업 시간을 뜻하지 않는다.
- 운영 명령은 성공 시 0, 입력 오류·거부·통신 실패 시 2를 반환한다. `QUEUE`이면 작업 접수를 멈추고 남은 작업부터 끝낸다. `DIGEST`·`VERSION`이면 보관본과 실행 파일을 대조한다. `JOURNAL`·`STALE`이면 상태 및 미완료 기록을 보존한다. `RECONNECT`는 새 연결 검증 실패, `REMOTE_TIMEOUT`은 메시지 기한 초과다. 게스트의 임의 오류 원문은 출력하지 않는다. 관리 PC는 파이프를 닫은 뒤에도 남은 [자식 프로세스](https://docs.python.org/3.12/library/subprocess.html#subprocess.Popen.terminate)에만 종료를 요청한다.
- 응답 유실 시 실제 확정 여부가 불명확할 수 있다. 작업 접수를 멈춘 채 `plan`으로 다시 확인한다. 미완료 기록이 있다면 `rollback`이 확정된 상태와 미완료 기록, 실제 도구를 대조해 복구한다. 판본 불일치나 손상이 있으면 기록을 지우거나 임의로 전환하지 않는다. 정상 복원 뒤에도 `doctor`로 다시 확인한다.

### 합성 시험 재현

```sh
PYTHONPATH=tests python3 -B -m unittest -v test_ops_flow test_ops test_managed
```

`test_ops_flow`는 관리 PC와 게스트의 임시 디렉터리를 나누고 같은 설치 상태에 CLI를 연속 실행한다. 작은 합성 보관본의 추출·해시·백업·전환·확정·재실행과 중단본 복구는 실제 파일로 확인한다. 사용자 데이터와 인증을 대신하는 합성 파일의 내용·수정 시각·권한·파일 식별자를 전후 대조한다. 신원·네트워크·실행 파일의 응답 및 `doctor` 측정값은 합성한다. 실제 계정이나 네트워크의 성공 판정에는 쓰지 않는다.

### 이전 UEFI 실험과 재검사

2026-12-31 별도 보존한 node02 가상 실행본에서 두 경로의 계획·준비·적용과 복원 명령 일곱 개가 각각 종료 0이었다. 전송 단절·작업 진행·준비 내용 변경은 각각 종료 2로 차단됐다. 부분 응답은 실제 240초 대기 한도를 거쳐 약 244초에 복원됐다. 전환 중 강제 종료(73) 뒤 새 계획은 미완료로 중단(2)됐고 명시적 복구가 성공(0)했다. 인증 및 기존 자료 검사용 합성 항목 13개와 이후 추가한 항목 1개의 보존을 시점별로 대조했다.

이식 시점 `2cef672`의 게스트 프로그램은 이전 실험과 바이트가 같았다. 기존 정상 응답 7개를 읽어 명령 출력 일치를 확인했다. 이후 미완료 기록 처리·전환 직전 검사·버전 응답·관리 PC 이력을 바꿨다. 새 코드는 합성 시험으로 확인했다. 이전 판본의 제안을 새 코드에 사용하면 중단한다. 기존 자료를 보존하고 별도 검증용 가상 사본에서 새 제안을 준비한다. 준비 제안·복원 정보가 누락된 응답과 접속 실패 원인 처리는 합성 시험으로 확인했다. 추가 VM 실행과 실물 변경은 수행하지 않았다.

## 2026-12-31 KST 확인 범위

- 이전 가상 실행본과 이식 시점 `d8453b6`의 진단·격리 모듈을 대조했다. 이전 node02 VM에서 진단 두 차례 모두 당시 항목 12 PASS·5 BLOCKED(종료 3)였다. 별도 격리 데몬은 재기동 PASS·등록 BLOCKED(3)였다. 설치된 Orca 1.4.327의 Linux x64 glibc용 Node 실행 파일은 고정한 24.22.3 아카이브의 실행 파일과 일치했다.
- 변경 뒤에는 합성 장애, 임시 폴더와 신원 선택을 시험했다. OpenSSH 10.5p1에서 경로 5종 모두 시험 파일이 있을 때 전체 설정이 이전과 같았고 없을 때도 전용 경로 하나만 선택했다. 이전 VM 결과에는 새 작업 폴더·예외 분류를 소급 적용하지 않는다. SSH·SFTP·전달을 포함한 재접속 12단계에서 각각 신원 변경을 주입해 후속 연결 0건과 기존 이력 보존을 확인했다.
- 위 공식 문서와 설치본 가이드는 같은 날 확인했다. 실제 LAN·VPN·Orca·Codex 계정과 GPU·큐 장애 중 실장비 원격 복구는 BLOCKED다. 이전 [설치·추적 시험](lab.md)과 구분한다. 무입력 재부팅은 별도로 판정한다.
