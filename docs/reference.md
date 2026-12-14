# Topolio 상세 레퍼런스

> 프로젝트 소개와 빠른 시작은 [README](../README.md)에 있습니다. 이 문서는 설정값, 계정·SNS 로그인, 실습 검증, 장비별 명령어를 자세히 적은 레퍼런스입니다.
> ACL, 포트 보안, 존 기반 방화벽, NF-5500 방화벽 장비, GRE·IPsec VPN, Telnet/SSH, SNMP, Syslog의 명령어는 각 소스 파일 맨 위 주석(`crates/sim/src/acl.rs`, `portsec.rs`, `firewall.rs`, `asa.rs`, `tunnel.rs`, `crypto.rs`, `mgmt.rs`, `snmp.rs`, `syslog.rs`)에 정리되어 있습니다.

패킷 트레이서 스타일의 웹 네트워크 시뮬레이터입니다. 시뮬레이션은 전부 Rust 서버에서 돌고,
브라우저는 웹소켓으로 상태를 받아 그리기만 합니다.

## 실행

필요한 것: Rust 1.80 이상, Node.js 20 이상

```bash
# 1) 클라이언트 빌드 (web/dist 생성)
cd web && npm install && npm run build && cd ..

# 2) 서버 실행 → http://127.0.0.1:8080
cargo run --release
```

개발할 때는 서버(`cargo run`)와 `cd web && npm run dev`를 같이 띄우고 http://localhost:5173 으로 접속하면
프론트 코드를 고칠 때마다 바로 반영됩니다. (Vite가 `/ws`, `/api`를 8080으로 넘겨줍니다.)

| 환경 변수 | 기본값 | 설명 |
| --- | --- | --- |
| `TOPOLIO_ADDR` | `127.0.0.1:8080` | 서버 주소 |
| `TOPOLIO_WEB_DIR` | `web/dist` | 빌드된 클라이언트 위치 |
| `TOPOLIO_DATA_DIR` | `./data` | 토폴로지 저장 위치 |
| `TOPOLIO_DB` | `<TOPOLIO_DATA_DIR>/topolio.db` | 계정·로그인·작업공간 SQLite 파일 |

예전 이름 `NETSIM_*` 환경 변수도 `TOPOLIO_*` 가 없으면 그대로 읽습니다. 예전 `data/netsim.db` 는 첫 시작 때 `topolio.db` 로 이름이 바뀌고(`-wal`/`-shm` 포함), 예전 쿠키 `netsim_session` 으로 된 로그인도 계속 인정됩니다.

### 계정과 작업공간

- 처음 실행하면 SQLite 테스트 DB가 만들어지고 테스트 계정 `user1` ~ `user10`(비밀번호 `1234`)이 생깁니다.
  로그인 전부터 있던 토폴로지(`default` 작업공간)는 user1의 "기본 작업공간"이 됩니다.
- 화면: `/` 메인 → `/login`, `/signup` → `/workspaces` 내 작업공간 목록 → `/w/{작업공간}/t/default` 편집기.
- 작업공간 목록에서 카드에 마우스를 올리면 나오는 연필 버튼으로 이름을 바꿀 수 있습니다
  (Enter 또는 바깥 클릭 저장, Esc 취소, `PATCH /api/workspaces/{ws}`).
- 작업공간은 사용자별입니다. 서버가 모든 작업공간 API와 웹소켓 접속에서 소유자를 확인하므로
  다른 사람의 작업공간은 주소를 알아도 열리지 않습니다(404).
- 로그인은 HttpOnly 쿠키 `topolio_session`(30일)이고 비밀번호는 Argon2로 해시해 저장합니다.
- SNS 로그인(OAuth 2.0, 인가 코드 + PKCE) 구조가 준비되어 있습니다. Google·카카오·네이버·GitHub는
  각 개발자 콘솔에서 받은 키만 넣으면 로그인 화면에 버튼이 생깁니다.
  ```bash
  TOPOLIO_PUBLIC_URL=https://내도메인        # 기본값 http://<TOPOLIO_ADDR>
  TOPOLIO_OAUTH_KAKAO_CLIENT_ID=...          # GOOGLE / KAKAO / NAVER / GITHUB
  TOPOLIO_OAUTH_KAKAO_CLIENT_SECRET=...
  ```
  제공자에 등록할 Redirect URI는 `<TOPOLIO_PUBLIC_URL>/api/auth/oauth/<kakao|google|naver|github>/callback`입니다.
  처음 SNS로 로그인하면 계정이 새로 만들어지고(`kakao_3f9a1c` 같은 아이디, 비밀번호 없음),
  이미 로그인한 상태에서 SNS 로그인을 하면 그 계정에 연결됩니다. 연결 정보는 DB의 `identities` 테이블에 있습니다.
  다른 제공자를 추가하려면 `crates/server/src/oauth.rs`의 `PRESETS`에 한 줄 추가하면 됩니다.
  실제 키 없이 흐름을 시험하려면 `tools/fake_oauth.py`(가짜 제공자, 127.0.0.1:8091)를 띄우고
  `TOPOLIO_OAUTH_GOOGLE_AUTH_URL=http://127.0.0.1:8091/google/authorize` 처럼 `_AUTH_URL`, `_TOKEN_URL`,
  `_USERINFO_URL`을 바꿔 주면 됩니다(클라이언트 시크릿은 `secret`).
- 시뮬레이션은 누군가 편집 화면을 열 때만 돌아갑니다. 마지막 탭이 닫히고 30초가 지나면
  저장 후 메모리에서 내립니다.

### 실습 검증 (검증값)

편집 화면의 설정(톱니바퀴) 메뉴 아래쪽 "실습 검증"에 버튼이 세 개 있습니다.

- **검증값 등록**: 완성된 토폴로지 문서 JSON과 해설을 입력해 저장합니다. 토폴로지 문서 안의
  `answer_key` 필드(`reference`, `explanation`, `updated_at`)로 함께 저장되므로 작업공간을 복사하면 같이 따라갑니다.
  "현재 문서로 채우기"로 지금 캔버스를 정답으로 넣을 수 있습니다.
- **검증**: 현재 토폴로지를 정답과 비교하고, 결과와 해설을 함께 보여 주는 창(드래그 이동, X로 닫기)을 엽니다.
- **현재 문서 JSON 보기**: 지금 문서 JSON을 보고 복사·다운로드합니다.

장비는 id·캔버스 이름·hostname·만든 순서가 아니라 **케이블 연결 구조**로 정답과 맞춥니다(`crates/sim/src/grade.rs`).
포트도 케이블 기준으로 대응시키므로 다른 포트 번호로 연결해도 설정이 그 케이블 포트에 있으면 맞습니다.
비교는 `show running-config`(PC·서버는 IP 설정과 서비스) 기준이고 hostname은 비교하지 않습니다.
API: `GET /api/workspaces/{ws}/topologies/{id}/document`, `GET|PUT|DELETE .../answer-key`, `POST .../check`.

테스트: `cargo test` (엔진: CLI 파서, 라우터 ping·정적 라우팅, 스위치를 거친 PC ping, 스패닝 트리, tracert 등)

## 구조

```
crates/sim      시뮬레이션 엔진 (네트워크/HTTP를 모르는 순수 Rust)
  addr.rs         MAC/IPv4 유틸
  packet.rs       이더넷 프레임, ARP, IPv4, ICMP
  interface.rs    모든 장치가 쓰는 포트(이름, MAC, 주소, 링크 상태)
  device.rs       장치 공통: Action/Timer, 장치 종류별 분기(Node)
  router.rs       라우터: 라우팅 테이블(관리 거리), ARP, 포워딩, ping
  ospf.rs         OSPF: Hello/DR 선출, DBD·LSR·LSU·LSAck, Router/Summary LSA, area별 SPF, ABR
  rip.rs          RIP v1/v2: 30초 업데이트, 트리거 업데이트, split horizon, auto-summary
  nat.rs          NAT/PAT(static, pool, overload)와 표준 access-list
  switch.rs       스위치: MAC 학습, 포워딩/플러딩, 스패닝 트리 결과 적용
  stp.rs          스패닝 트리 계산 (루트 선출, 포트 역할, 루프 차단)
  pc.rs           PC: IP 설정, 명령 프롬프트(ping, tracert, ipconfig, arp, cls)
  cli/            IOS 스타일 CLI, 라우터·스위치 공용
                    parser: 문법·약어·? 도움말·Tab 완성 / commands·show: 공통 명령
                    router·switch: 장비별 명령
  topology/       장치·케이블·시뮬레이션 시계·이벤트 큐·콘솔 기록 (mod.rs), 링크 상태(links.rs), 시나리오 테스트(tests.rs)
  lab/            실습 토폴로지 (lab.rs + servers.rs, routing.rs)
  grade.rs        실습 검증: 연결 구조로 장비·포트를 맞춘 뒤 설정 비교 (검증값 = answer_key)
  view.rs         클라이언트로 보내는 읽기 전용 스냅샷
crates/server   axum 서버
  domain.rs       사용자 → 워크스페이스 → 토폴로지 식별자
  db.rs           계정·로그인 세션·작업공간 (Database 트레이트 + SQLite 구현)
  auth.rs         세션 쿠키 → 현재 사용자
  oauth.rs        SNS 로그인(OAuth 2.0): 제공자 설정, PKCE, 토큰 교환, 프로필 읽기
  store.rs        저장소 인터페이스 + JSON 파일 구현
  session.rs      열려 있는 토폴로지 1개 = 세션 1개, 시계 구동·브로드캐스트·자동 저장
  protocol.rs     웹소켓 메시지 정의
web/            React + TypeScript + Vite
  src/api         프로토콜 타입, 웹소켓 연결(자동 재접속)
  src/store       Zustand 상태 (토폴로지, 도구, 이벤트 목록, 필터, 콘솔 창)
  src/components  캔버스, 팔레트, 패킷 애니메이션, 이벤트 패널, CLI 창
  src/pages       화면 단위: 메인, 로그인/회원가입, 작업공간 목록, 편집기
```

### 왜 서버에서 돌리나

Rust 서버는 기계어 바이너리로 컴파일되므로 소스가 배포되지 않습니다. 반면 브라우저 JS는 빌드해도
압축(minify)만 될 뿐 난독화가 아니라서 마음먹으면 읽을 수 있습니다. 그래서 라우팅·ARP·CLI 같은 로직은
전부 서버에 두고, 클라이언트는 화면과 입력만 담당합니다. 클라이언트가 받는 것은 `view.rs`의 스냅샷과
패킷 이벤트뿐입니다.

### 나중을 위한 자리

- 실제 DB(PostgreSQL 등): `db.rs`의 `Database` 트레이트를 구현하고 `main.rs`에서 `SqliteDb` 대신 넣으면 됩니다.
- 작업공간 안에 토폴로지 여러 개: URL이 이미 `/w/{workspace}/t/{topology}` 형태이고
  `GET /api/workspaces/{ws}/topologies`가 저장된 목록을 돌려줍니다.
- DB 저장: `TopologyStore` 트레이트를 구현하면 됩니다.
- 새 장치: `device.rs`의 `DeviceKind`와 `Node`에 추가합니다. 장치는 "할 일 목록"(`Action`)만
  돌려주고 토폴로지가 실행합니다. IOS CLI가 필요하면 `cli::IosDevice`를 구현하면 됩니다.
- 새 서버 서비스: `services.rs`에 설정과 응답 함수를, `pc/apps.rs`의 `handle_udp`/`handle_tcp`에 연결을,
  `ServicesPanel.tsx`에 화면을 추가합니다.

## 되는 것

- 라우터 NR-1000 (GigabitEthernet0/0~0/2, 기본 shutdown)
- L2 스위치 NS-2400 (FastEthernet0/1~0/24, GigabitEthernet0/1~0/2, 기본 켜짐): MAC 주소 학습(300초 에이징),
  모르는 목적지·브로드캐스트는 플러딩, 스패닝 트리로 루프 차단(가장 낮은 브리지 주소가 루트).
  CLI: `show mac address-table`, `clear mac address-table dynamic`, `show spanning-tree`, `hostname`,
  `interface`, `shutdown`, `description`, `show running-config`, `write memory` 등
- PC (FastEthernet0): 창의 "IP 설정" 탭에서 IP·서브넷 마스크·기본 게이트웨이·DNS 서버 설정(마스크는 클래스 기본값 자동 제안).
  "명령 프롬프트" 탭: `ping [-t] [-n 횟수] IP`, `tracert IP`, `ipconfig [/all]`, `ipconfig IP 마스크 [게이트웨이]`,
  `arp -a`, `arp -d`, `cls`, `help`. Ctrl+C로 실행 중인 ping/tracert를 멈춥니다(라우터 ping도 동일)
- 케이블: 자동 / 스트레이트 / 크로스오버. 스위치↔라우터·PC는 스트레이트, 같은 종류끼리와 라우터↔PC는
  크로스오버여야 링크가 올라옵니다. 포트 점: 초록 = up, 빨강 = down, 주황 = 스패닝 트리가 차단
- CLI: `enable`, `disable`, `configure terminal`, `hostname`, `interface`, `interface range fa0/1 - 4 , fa0/6`(`g0/1-2`, `fa0/1 - fa0/4`도 됨, 프롬프트 `(config-if-range)#`), `ip address`, `shutdown`,
  `description`, `ip route`, `no ...`, `do ...`, `end`, `exit`, `ping`, `show ip interface brief`,
  `show ip route`, `show arp`, `show interfaces`, `show running-config`, `show startup-config`,
  `show version`, `write memory`, `copy running-config startup-config`, `clear arp-cache`.
  약어(`sh ip int br`, `conf t`, `no sh`), `?` 도움말, Tab 완성, 방향키 히스토리, IOS식 오류 메시지
- VLAN (스위치): `vlan 10` / `name SALES`, `switchport mode access|trunk`, `switchport access vlan 10`
  (없으면 자동 생성), `switchport trunk native vlan N`, `show vlan brief`, `show interfaces trunk`.
  MAC 테이블은 VLAN별이고 프레임은 자기 VLAN 밖으로 나가지 않습니다. 트렁크는 802.1Q 태그(네이티브 VLAN 제외)
- 스패닝 트리: `spanning-tree mode pvst|rapid-pvst`. 트리 자체는 VLAN 공통으로 한 번 계산하고, `show spanning-tree`는
  VLAN별로 보여 줍니다. 지정 포트가 2초마다 BPDU(STP/RSTP)를 보내서 이벤트 목록에 신호로 보입니다
- EtherChannel / LACP (L2·L3 스위치): `channel-group N mode active|passive|on`, `interface port-channel N`
  (여기서 한 switchport 설정은 멤버 포트 모두에 적용), `no channel-group`, `show etherchannel summary`,
  `show lacp neighbor`. LACPDU가 3초마다 오가고(이벤트 목록 LACP), 한쪽이라도 active이고 상대가 응답하면 묶입니다.
  passive끼리는 안 묶이고(I) 각자 일반 포트로 동작합니다. 묶인 포트는 스패닝 트리와 MAC 테이블에서 `Po1` 하나로 보이고,
  프레임은 MAC 해시로 멤버 하나를 골라 나갑니다. 멤버 하나가 끊겨도 나머지로 계속 통신합니다
- L3 스위치 NS-3600: L2 스위치 기능 전부 + `ip routing`, SVI(`interface vlan N` → `ip address`, `shutdown`),
  `ip route ... 다음홉`, DHCP 서버(라우터와 같은 명령), `ping`, `show ip route`, `show ip interface brief`, `show arp`.
  SVI는 VLAN이 있고 그 VLAN의 포워딩 포트가 하나 이상일 때 up. `no ip routing`이면 SVI 자기 주소만 응답하고 VLAN 간 전달은 안 합니다.
  안쪽에 포트 없는 라우터 엔진을 두고 SVI를 그 인터페이스로 써서 라우터와 같은 코드로 동작합니다. (routed port `no switchport`는 아직 없음)
- HSRP v1 (라우터 인터페이스·서브인터페이스, L3 스위치 SVI): `standby N ip 가상IP`, `standby N priority P`, `standby N preempt`,
  `no standby N [preempt]`, `show standby [brief]`. Hello 3초 / Hold 10초, Speak → Standby/Active 선출(우선순위, 같으면 IP 큰 쪽),
  Active가 가상 MAC `0000.0c07.acNN`으로 ARP에 답하고 Hello를 보냅니다. Active가 10초 동안 안 보이면 Standby가 넘겨받고,
  preempt면 우선순위 높은 쪽이 돌아오자마자 Coup로 되찾습니다. 상태가 바뀌면 `%HSRP-6-STATECHANGE` 메시지
- 동적 라우팅 (라우터, L3 스위치). `show ip route`에 코드 `O`, `O IA`, `R`와 `[관리 거리/메트릭] via 다음홉, 경과 시간, 인터페이스`가 나오고,
  같은 경로는 관리 거리가 낮은 쪽(연결 0, static 1, OSPF 110, RIP 120)만 설치됩니다. `show ip protocols`
  - OSPF: `router ospf N`, `network 주소 와일드카드 area N`, `router-id`, `passive-interface 인터페이스`, 인터페이스의
    `ip ospf cost N` / `ip ospf priority N`, `clear ip ospf process`, `show ip ospf [neighbor | interface brief | database]`.
    Hello 10초 / Dead 40초(새 이웃에게는 바로 Hello로 답해 금방 수렴), area·마스크가 맞아야 이웃. 세그먼트마다 DR/BDR 선출
    (우선순위 → router-id, 대기 타이머 없이 바로), DR/BDR과만 FULL, 나머지는 2WAY/DROTHER. DBD → LSR → LSU → LSAck로 동기화.
    다중 area: 두 area 이상에 걸친 라우터가 ABR이 되어 각 area의 네트워크를 Type 3 Summary LSA로 다른 area에 알리고(`O IA`),
    ABR은 백본(area 0)에서 들은 요약만 씁니다. 가상 링크, stub/NSSA, 재분배(E1/E2), 인증은 없음
  - RIP: `router rip`, `version 1|2`, `network 클래스풀주소`, `no auto-summary`, `passive-interface`, `show ip rip database`.
    v2는 224.0.0.9 멀티캐스트(마스크 포함), v1은 브로드캐스트. 30초마다 전체 테이블, 바뀌면 바로 트리거 업데이트,
    split horizon, 180초 무응답이면 16(도달 불가) 후 240초에 삭제. 인터페이스가 내려가면 바로 16으로 알림
- NAT/PAT (라우터): 인터페이스 `ip nat inside|outside`, `access-list 1-99 permit|deny 주소 [와일드카드] | any | host 주소`,
  `ip nat inside source static 안쪽 바깥`, `ip nat pool 이름 시작 끝 netmask 마스크`,
  `ip nat inside source list N pool 이름 [overload]`, `ip nat inside source list N interface 인터페이스 overload`,
  `show ip nat translations`, `show ip nat statistics`, `show access-lists`, `clear ip nat translation *`.
  안→밖은 라우팅 후 출발지 변환, 밖→안은 변환 후 라우팅. ICMP는 ID, TCP/UDP는 포트로 구분하고 PAT는 원래 포트가 비어 있으면 그대로,
  아니면 1024부터 씁니다. 풀이 바닥나면 패킷을 버립니다. 바깥 인터페이스에서 풀·static 주소의 ARP에 라우터가 대신 응답합니다.
  유휴 시간 ICMP 60초, UDP 5분, TCP 24시간. (access-list는 NAT 대상 선택용이고 `ip access-group` 필터링은 아직 없음)
- 라우터 서브인터페이스(router-on-a-stick): `interface g0/0.10`, `encapsulation dot1Q 10`, `ip address ...`
- DHCP 서버(라우터): `ip dhcp excluded-address A [B]`, `ip dhcp pool NAME` → `network`, `default-router`,
  `dns-server`, `show ip dhcp binding`. 서브인터페이스까지 라우터가 붙은 모든 서브넷에 주소를 나눠 줍니다(릴레이 없음, 임대 무기한)
- PC DHCP: IP 설정 탭에서 "DHCP (자동)"을 고르면 DISCOVER/OFFER/REQUEST/ACK를 주고받고 상태(요청 중/성공/실패)를 보여 줍니다.
  명령 프롬프트의 `ipconfig /renew`, `ipconfig /release`도 됩니다
- 스패닝 트리 수렴: `pvst`(기본)는 새로 forwarding이 되는 포트가 listening 15초 + learning 15초 동안 막혀 있고(주황),
  `rapid-pvst`는 바로 넘어갑니다. 토폴로지가 바뀌면 모든 스위치가 MAC 테이블을 비우고 4초 동안 플러딩합니다
- 실습 토폴로지(`crates/sim/src/lab.rs`):
  - `cargo run -p topolio-sim --example vlan_lab -- 저장할경로.json`: VLAN 10/20/30 PC 3대 - 스위치 - 라우터(router-on-a-stick, DHCP)
  - `cargo run -p topolio-sim --example rstp_lab -- 저장할경로.json`: 스위치 3대 삼각형 루프 + PC 2대(RSTP)
  - `cargo run -p topolio-server --example install_labs -- data user1`: 아래 4개 실습을 user1 작업공간으로 설치(서버를 끄고 실행,
    다시 실행하면 토폴로지만 새로 쓰고 이전 파일은 `default.json.bak`). 각 실습 캔버스 메모에 테스트 방법이 있습니다
    - `wlab-l2-lacp` L2 LACP 실습: L2 스위치 2대를 Gi0/1·Gi0/2 LACP(active/passive) 트렁크로 묶음
    - `wlab-l3-svi` L3 스위치 SVI 실습: L3 스위치 SVI 3개로 VLAN 간 라우팅, L2 스위치 트렁크, L3 스위치 DHCP
    - `wlab-l3-hsrp` L3 스위치 HSRP 실습: L3 스위치 2대 HSRP(VLAN별 Active 나눔), 장애 전환과 preempt
    - `wlab-l3-lacp` L3 스위치 LACP 실습: L3 스위치 2대 Port-channel(LACP) 트렁크 + VLAN 99 SVI 정적 경로
    - `wlab-srv-dns`, `wlab-srv-dhcp`, `wlab-srv-web`, `wlab-srv-ntp`, `wlab-srv-all` 서버 실습 1~5: PC - SW1 - R1,
      스위치에 DNS(.10)·DHCP(.11)·WEB(.20)·NTP(.40) 서버. `ONLY=wlab-srv`를 붙이면 서버 실습만 설치합니다
    - `wlab-rt-rip` RIP v2 실습: R1-R2-R3 일렬, 장애 시 즉시 경로 철회, auto-summary·버전 실험
    - `wlab-rt-ospf` OSPF 단일 area 실습: 라우터 3대 삼각형, `ip ospf cost`로 경로 바꾸기, 링크 장애 전환
    - `wlab-rt-ospf-multi` OSPF 다중 area 실습: area 1 - 0 - 2, ABR 2대, 백본 LAN에서 L3 스위치와 DR/BDR 선출, `O IA`
    - `wlab-rt-nat-pat` NAT 실습 1: PAT(바깥 인터페이스 overload) + 안쪽 웹 서버 Static NAT, ISP 너머 웹 서버
    - `wlab-rt-nat-pool` NAT 실습 2: 주소 2개짜리 풀로 Dynamic NAT, 세 번째 PC 실패 → overload로 해결.
      `ONLY=wlab-rt`를 붙이면 라우팅·NAT 실습만 설치합니다
- 서버 SV-100 (FastEthernet0, `crates/sim/src/services.rs`, `pc/apps.rs`): 토폴로지 안에서만 동작하는 가상 서버입니다.
  호스트 PC의 포트를 열지 않고, 요청도 응답도 시뮬레이션 패킷입니다. 창의 "서비스" 탭에서 서비스별 On/Off와 데이터를 입력합니다
  - DNS(UDP 53): A 레코드(이름 → 주소). 없는 이름은 NXDOMAIN
  - DHCP(UDP 67): 풀(이름, 게이트웨이, DNS, 시작 IP, 마스크, 최대 사용자 수). 서버 자신의 서브넷 풀만 사용(릴레이 없음), 할당 목록 표시
  - HTTP(TCP 80): 파일(index.html 등)을 만들고 고침. 3-way 핸드셰이크 → GET → 200/404(FIN) → ACK. 꺼져 있으면 RST(연결 거부)
  - NTP(UDP 123): 서버 시각 = 이 컴퓨터 시각 + 차이값. 서비스 탭에서 날짜·시각을 바꾸거나 컴퓨터 시각으로 되돌림
- PC·서버 공통: IP 설정에 DNS 서버(DHCP로도 받음), `nslookup 이름 [서버]`, `ping 이름`, `tracert 이름`, `ipconfig /all`의 DNS Servers.
  "웹 브라우저" 탭: 주소창(`http://이름` 또는 `http://IP[:포트]/파일`), 뒤로·새로고침, 페이지 안 링크도 시뮬레이션으로 이동.
  페이지는 스크립트 없는 샌드박스 프레임에 보여 주고 외부 요청(이미지·CSS·폰트)을 모두 막아 실제 인터넷에 접속하지 않습니다
- 라우터 시계·NTP: `clock timezone KST 9`, `ntp server IP`, `show clock`(동기화 전엔 `*`와 1993-03-01부터), `show ntp status`,
  `show ntp associations`. 동기화 전 4초, 후 16초마다 요청하고, 3번 연속 응답이 없으면 unsynchronized
- 되돌리기/다시 실행: Ctrl+Z / Ctrl+Y(또는 Ctrl+Shift+Z), 상단 버튼. 장치 추가·이동·삭제, 케이블 연결·삭제가 대상이고
  (CLI 설정은 제외), 되돌리면 링크 상태와 스패닝 트리도 다시 계산됩니다. 서버에 있어서 같은 토폴로지를 연 사람이 함께 씁니다
- 캔버스: 빈 곳을 끌거나 휠 버튼으로 끌면 화면 이동, 마우스 휠로 확대/축소(25~300%), 오른쪽 아래에서 100%/화면 맞춤
- 라우터의 첫 ping은 ARP 때문에 `.!!!!`, 이후 `!!!!!`. PC는 ARP 동안 패킷을 잡아 두므로 첫 ping도 성공합니다
- 패킷 이벤트 목록(브라우저에 누적, 최대 5000개), 종류별 필터(ARP·ICMP·DHCP·STP·LACP·HSRP·DNS·TCP·HTTP·NTP·OSPF·RIP 버튼은 항상 보임), 애니메이션 on/off, 클릭하면 계층별 상세
- 저장: 저장 버튼 / Ctrl+S, 변경 후 5초 뒤 자동 저장. 서버를 재시작해도 장치·케이블·CLI 설정이 그대로 복원됩니다
  (ARP 테이블, 콘솔 기록, CLI 모드처럼 실제 장비 재부팅 시 사라지는 것은 저장하지 않습니다)
- 보기 설정(상단 톱니바퀴): 노드 크기, 격자에 맞추기(캔버스 도구 버튼 / 단축키 G), 격자 간격, 포트 이름, 패킷 애니메이션.
  브라우저에 저장되며, 계정이 생기면 사용자 프로필로 옮길 수 있게 `store/settings.ts`에 모아 두었습니다
- 같은 두 장치 사이에 케이블이 여러 개면 나란히 벌려서 그립니다

케이블 지연을 300ms로 일부러 늦춰서 패킷 움직임이 보이게 했습니다. 그래서 ping 왕복 시간도 케이블 하나당 600ms씩
나옵니다(PC→스위치→PC는 1200ms). 같은 이유로 응답 대기 시간도 실제 장비보다 길게 잡았습니다.
