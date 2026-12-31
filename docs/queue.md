# 합성 큐와 파일 복원 시험

현장 워커를 활성화하지 않고 로컬에서 중단과 재시도 절차를 확인한다. 실물 2호기와 1호기의 순차 실증, GPU별 실제 장치 격리, ComfyUI 생성, 저장장치 승인과 12~24시간 연속 운전은 별도 조건이다. 이 명령은 실제 Redis 주소, GPU, 보관 드라이브, 작업 입력이나 계정 정보를 받지 않는다.

## 준비

시험 전용 경로를 저장소 밖에 준비한다. 고정 커밋의 깨끗한 사본에서만 아래 절차를 수행한다. npm은 등록된 외부 서비스와 연결할 필요가 없다. 처음 패키지를 받을 때는 공개 레지스트리와 별도의 빈 캐시를 쓰고 그 뒤에는 `npm ci --offline --ignore-scripts --omit=optional --no-audit`로 같은 잠금을 확인한다. 잠금 목록이나 패키지 바이트가 다르면 중단한다. 통합 시험에 필요한 패키지와 빌드 결과는 커밋하지 않는다.

```sh
umask 077
git archive HEAD | tar -xf - -C "$TRIAL_TREE"
cd "$TRIAL_TREE"
node --test tests/queue_spec.cjs
npm --prefix queue ci --ignore-scripts --omit=optional --no-audit --no-fund
python3 -B -m bmkit.rehearsal --lab --folder "$TRIAL_DATA" --redis "$REDIS_BINARY"
```

`TRIAL_TREE`는 비어 있는 복사 대상 폴더다. `TRIAL_DATA`는 그 밖의 별도 비공개 상위 폴더다. 매 실행마다 새 `bm-queue-lab-*` 폴더를 만든다. `REDIS_BINARY`는 사전에 검증해 전용 공간에 빌드한 Redis 서버의 절대 경로다. Redis 8.12.2, BullMQ 6.9.10, ioredis 6.2.0을 고정했다. macOS arm64에서 Node.js 25.9.0, npm 11.12.1, Python 3.12, FFmpeg·ffprobe 9.0.2로 시험했다. 이 Node.js는 큐 실험에만 사용했다. M2의 고정된 Linux x86_64 관리 런타임은 그대로 유지한다.

2026-12-31 [Redis 원본](https://download.redis.io/releases/redis-8.12.2.tar.gz)과 [공식 체크섬](https://github.com/redis/redis-hashes/blob/master/README)에서 SHA256 `4e8d8d5d9922eff2357a1c091bf1dc88438c3cded5dd1a826b38d0a8dd667c00`을 확인했다. [공식 빌드 절차](https://redis.io/docs/latest/operate/oss_and_stack/install/build-stack/)와 대조해 전용 원본 폴더에서 `make -j2 MALLOC=libc BUILD_TLS=no BUILD_WITH_MODULES=no redis-server redis-cli`로 빌드했다. 시스템에 설치하지 않는다. 서버는 전용 Unix 소켓만 열고 TCP를 사용하지 않는다. 시험에서는 자신의 자식 프로세스만 중단한다.

## 실제로 확인하는 조건

1. 작업 10건의 합성 입력은 `inputs/<SHA256>`으로 찾는다. 요청 이름, 입력·모델·워크플로·후처리의 해시, 폭·높이·초당 프레임과 총 프레임 수를 직렬화해 [jobId](https://docs.bullmq.io/guide/jobs/job-ids)로 사용한다. 대용량 파일과 인증 자료는 큐에 넣지 않는다. 중복 제출 뒤 대기 작업은 10건이어야 한다.
2. 등록 직후 전용 서버를 강제로 종료한다. [AOF](https://redis.io/docs/latest/operate/oss_and_stack/management/persistence/)에 기록된 정확한 작업 수가 돌아와야 한다. 첫 워커는 작업을 가져간 직후 종료 71로 의도적으로 중단한다. 새 워커 3개에 동시성 1씩을 적용해 정체된 작업도 회수한다.
3. [제한 재시도](https://docs.bullmq.io/guide/retrying-failing-jobs)는 최초 시도 포함 최대 3회다. 일시 장애와 완료 응답 유실은 두 번째에 끝나야 한다. 영구 실패는 세 번 뒤 같은 ID로 별도 대기열에 격리한다. 전체 실패 기록과 처리 결과를 남긴다.
4. 합성 워커는 각자 별도 폴더를 쓴다. 1호기 w01·w02와 2호기 w03의 로컬 포트 매핑은 단위 시험만 한다. 실제 API에 접속하지 않는다. 테스트 영상은 무음 160×96, 12 fps, 24프레임이다. [ffprobe](https://ffmpeg.org/ffprobe.html)로 단일 영상 스트림의 크기·길이·프레임 수를 대조하고 [FFmpeg](https://ffmpeg.org/ffmpeg.html)로 끝까지 디코딩한다. 손상된 결과는 보관하지 않는다.
5. 보관 대상의 장치 번호와 inode를 대조한다. 대상이 사라졌거나 같은 이름의 다른 폴더라면 중단하고 원본을 남긴다. 임시 파일을 동기화하고 바이트를 검증한 뒤 기존 최종명을 덮어쓰지 않는 링크로 게시한다. 별도 완료 기록도 같은 방식으로 확정한다. 링크 확정 직후 중단되면 이름·inode·내용이 모두 같은 임시 링크만 회수한다. [중복 실행](https://docs.bullmq.io/patterns/idempotent-jobs) 시 이전 결과를 다시 검증한다.
6. 서버가 정상 종료된 뒤 이 시험에서 고정한 AOF 목록과 파일별 크기·해시를 저장한다. 백업과 복원 사본을 모두 대조한 뒤 새 서버에서 작업 전체를 재제출한다. 새 대기·진행 작업 0건, 완료 9건, 격리 1건이어야 한다. 모든 완료본과 원본·영수증을 다시 대조해 유실과 중복이 없는지 확인한다.

검증에 실패하면 원본, 완성본, 미완성 자료와 백업을 유지한다. 이름이 맞아도 해시가 다르면 재시도 전에 원인을 확인한다. 같은 파일 시스템의 사본은 고장에 대비한 별도 백업을 대신할 수 없다. 시험의 종료 0은 합성 시나리오 일치만 뜻한다. 실제 가동 조건은 항상 BLOCKED로 표시한다.
