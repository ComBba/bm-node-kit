# 조립 전 확인표

2호기 한 장을 먼저 실증한다. 같은 공통 판본으로 1호기 한 장을 확인하고 듀얼 구성을 별도로 평가한다. 이 목록은 현장 확인을 위한 자료다. 모든 항목의 실물 확인은 미완료다.

**1호기 듀얼 GPU 전원 인가 보류.** [GPU Rev. 1.1 사양](https://www.gigabyte.com/kr/Graphics-Card/GV-R9700AI-TOP-32GD-rev-11/sp)은 카드마다 16핀 하나를 요구하고, [전원 공급 장치 구성표](https://www.super-flower.com.tw/products-detail/LVII-G/)의 1300W 항목은 8+8 → 16핀 케이블 하나를 표시한다. 실제 SKU, 리비전, 동봉품과 제조사가 두 장에 허용한 배선 구성을 확인하기 전에는 두 번째 카드에 전원을 넣지 않는다. 다른 파워의 케이블, 임의 분기나 변환을 사용하지 않는다.

- [ ] 전원을 분리하고 정전기 방지 조치를 한다. 소켓, CPU 방향, AM5 부속, 필름, 서멀 재료, 쿨러와 메모리 간격, CPU 팬 단자를 대조한다.
- [ ] DDR5 두 개는 해당 설명서의 A2/B2 위치와 기본 속도를 확인한다. NVMe 식별자는 방열판 장착 전 로컬에만 기록한다. 패드 필름과 고정 나사를 점검한다. HDD는 분리한다.
- [ ] 스탠드오프, 24핀, EPS, 전면 패널, USB, 오디오, 팬 허브·풍향, GPU 고정과 커넥터 체결, 측판 압력, 전원 회로와 부하를 확인한다.
- [ ] 모니터를 외장 GPU에 연결하고 현장 키보드를 준비한다. 유선 포트 하나에만 DHCP망을 연결한다. 실제 PCI ID, 펌웨어와 협상 속도는 현장에서 기록한다.
- [ ] UEFI, CSM 해제, Secure Boot 유지, Above 4G, Re-Size BAR 및 PCIe 자동, 기본 PBO와 EXPO/XMP 해제, 온도·팬·메모리·NVMe 인식을 대조한다. 전원 복귀와 다음 SSD 부팅 순서는 현장 정책을 확인한다.

[ASUS 사양](https://www.asus.com/us/motherboards-components/motherboards/proart/proart-b850-creator-wifi-neo/techspec/)에서 1호기는 M.2_1과 두 Gen5 슬롯 부하 시 x8/x8을 확인한다. M.2_3은 초기 구성에서 비워 둔다. 이 슬롯이 공유하는 대상은 Gen4 슬롯이다. [GIGABYTE 사양](https://www.gigabyte.com/kr/Motherboard/B850-EAGLE-ICE/sp)에서 2호기는 M2A_CPU와 PCIEX16 부하 시 x16을 확인한다. 확인일은 2026-12-30이다.
