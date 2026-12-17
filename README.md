# Topolio

**브라우저에서 라우터·스위치·방화벽을 배치하고 IOS 스타일 CLI로 설정해 보는 웹 네트워크 시뮬레이터**

> *A web-based network simulator. A Rust engine models routers, L2/L3 switches, firewalls, PCs and servers down to ARP, STP, OSPF and IPsec, and streams every packet over WebSocket to a React canvas where users configure devices through an IOS-style CLI.*

## 스크린샷

로컬 데모 계정 `user1`에 `install_labs`로 실습을 설치해 찍은 화면입니다.

**OSPF 실습과 패킷 캡처**

<img src="docs/screenshots/ospf-capture.png" alt="R1·R2·R3 삼각형 OSPF 실습 토폴로지와 패킷 이벤트 목록에 쌓인 OSPF Hello" width="900">

**GRE over IPsec 실습**

<img src="docs/screenshots/gre-ipsec.png" alt="PC1-R1-ISP-R2-PC2로 이어진 GRE over IPsec + OSPF 실습 토폴로지와 실습 안내 메모" width="900">

**작업공간**

<img src="docs/screenshots/workspaces.png" alt="user1에 설치한 실습 27개가 들어 있는 작업공간 목록" width="900">

**시작 화면**

<img src="docs/screenshots/landing.png" alt="Topolio 시작 화면과 로그인" width="900">

## 한눈에 보기

| 항목 | 내용 |
| --- | --- |
| 무엇을 | 패킷 트레이서처럼 장비를 놓고 케이블로 잇고, CLI로 설정하고, 패킷이 오가는 모습을 보며 네트워크를 실습하는 웹 앱 |
| 어떻게 | 시뮬레이션은 전부 Rust 서버에서 돌고, 브라우저는 웹소켓으로 받은 스냅샷과 패킷 이벤트를 그리기만 함 |
| 규모 | Rust 약 31,500줄(엔진 + 서버), TypeScript/React 약 7,000줄, 단위·시나리오 테스트 106개, 실습 토폴로지 27개 |
| 스택 | Rust · axum · tokio · SQLite(rusqlite) · Argon2 · React 19 · TypeScript · Vite · Zustand |

## 주요 기능

**장비**: 라우터(NR-1000), L2 스위치(NS-2400), L3 스위치(NS-3600), 방화벽(NF-5500), 서버(SV-100), PC

**L2 스위칭**
- VLAN, 802.1Q 트렁크(네이티브·허용 VLAN), VLAN별 MAC 학습과 에이징
- 스패닝 트리 PVST+ / Rapid-PVST: 루트 선출, 포트 역할, listening·learning 수렴 시간까지 재현
- EtherChannel(LACP active/passive/on), 포트 보안(static·sticky·dynamic, violation 모드)

**L3 라우팅**
- 정적 라우팅, 관리 거리 기반 경로 선택, router-on-a-stick, L3 스위치 SVI·routed port
- OSPFv2: Hello/DR·BDR 선출, DBD·LSR·LSU·LSAck 동기화, area별 SPF, ABR의 Type 3 Summary LSA(`O IA`)
- RIP v1/v2: 주기·트리거 업데이트, split horizon, 경로 철회
- HSRP v1: Active/Standby 선출, 가상 MAC, preempt와 장애 전환
- NAT/PAT: static, pool, overload

**보안·VPN**
- 표준·확장·이름 지정 ACL(`ip access-group`), 존 기반 정책 방화벽(ZBF)
- 방화벽 장비: security level, 상태 기반 검사(stateful inspection), object NAT
- GRE 터널, IKE/IPsec 사이트 간 VPN(crypto map), GRE over IPsec

**서비스·관리**
- 서버의 DNS·DHCP·HTTP·NTP 서비스, 라우터 DHCP 서버, PC의 DHCP 클라이언트와 시뮬레이션 안에서만 동작하는 웹 브라우저
- Telnet/SSH(VTY, 로컬 사용자, access-class), SNMP v2c 에이전트와 MIB 브라우저, Syslog
- PC 명령 프롬프트: `ping`, `tracert`, `ipconfig`, `arp`, `nslookup`

**편집기**
- IOS 스타일 CLI: 약어(`sh ip int br`), `?` 도움말, Tab 완성, 히스토리, `show running-config`
- 패킷 애니메이션과 이벤트 목록: 프로토콜별 필터, 클릭하면 계층별 헤더 상세
- 사용자별 작업공간, 되돌리기/다시 실행, 자동 저장, 캔버스 메모, 확대·이동·격자
- 실습 27개: LACP, SVI, HSRP, PVST, RIP, OSPF(단일·다중 area), NAT, ACL, 포트 보안, ZBF, 방화벽, GRE, IPsec, Telnet/SSH, SNMP/Syslog, 서버 서비스 등

## 아키텍처

```
 브라우저 (React + Zustand)                    Rust 서버 (axum + tokio)
┌──────────────────────────┐   WebSocket   ┌──────────────────────────────────────┐
│ 캔버스 · 패킷 애니메이션    │ ◀── 스냅샷 ── │ Session (열린 토폴로지 1개 = 1개)       │
│ CLI 콘솔 · 이벤트 패널      │ ◀── 패킷 ──── │   시계 구동 · 브로드캐스트 · 자동 저장  │
│ 작업공간 · 로그인 화면      │ ── 편집/명령 ▶ │        │                             │
└──────────────────────────┘     REST      │        ▼                             │
                                           │ topolio-sim (순수 Rust 엔진)           │
                                           │   장비 · 케이블 · 이벤트 큐 · CLI       │
                                           │ SQLite: 계정 · 세션 · 작업공간          │
                                           │ JSON 파일: 토폴로지 저장                │
                                           └──────────────────────────────────────┘
```

- **`crates/sim`**: 네트워크도 HTTP도 모르는 순수 Rust 시뮬레이션 엔진입니다. 의존성은 serde뿐이라 서버 없이 테스트와 예제로 바로 돌릴 수 있습니다.
- **`crates/server`**: axum 기반 HTTP·웹소켓 서버입니다. 토폴로지를 연 클라이언트가 있을 때만 세션을 띄우고, 모두 나가면 30초 뒤 저장하고 메모리에서 내립니다.
- **`web`**: React + TypeScript + Vite 클라이언트입니다. 서버 메시지 타입(`protocol.rs`)을 `protocol.ts`로 그대로 옮겨 두어 양쪽이 같은 형식을 씁니다.

## 기술적으로 신경 쓴 부분

- **로직은 서버에만 둠.** 라우팅·ARP·CLI 같은 핵심 로직은 컴파일된 서버 바이너리 안에 있고, 클라이언트는 읽기 전용 스냅샷(`view.rs`)과 패킷 이벤트만 받습니다. 브라우저 코드를 열어 봐도 시뮬레이션 로직은 없습니다.
- **장비는 "할 일"만 돌려줌.** 각 장비는 패킷을 받으면 `Action`(프레임 전송, 타이머 예약, 콘솔 출력) 목록만 돌려주고, 토폴로지가 시뮬레이션 시계와 이벤트 큐로 실행합니다. 장비끼리 서로를 직접 부르지 않아 새 장비를 추가하기 쉽고, 결과가 결정적이라 시나리오 테스트를 쓰기 좋습니다.
- **프로토콜을 패킷 단위로 구현.** OSPF 이웃 상태 기계, LSA 교환, HSRP 선출, DHCP DORA, TCP 3-way 핸드셰이크, IKE 협상이 실제로 프레임을 주고받으며 진행되고, 그 프레임이 화면에 그대로 애니메이션됩니다. 케이블 지연을 일부러 300ms로 늘려 움직임이 눈에 보이게 했습니다.
- **라우터 엔진 재사용.** L3 스위치는 포트 없는 라우터 엔진을 안에 두고 SVI를 그 인터페이스로 쓰며, 방화벽 장비도 라우터 위에 방화벽 규칙을 얹은 구조라 같은 코드로 동작합니다.
- **공용 CLI 파서.** 라우터·스위치·방화벽이 하나의 파서(문법 트리, 약어 해석, `?` 도움말, Tab 완성)를 공유하고, 장비별 명령만 따로 둡니다.
- **협업 가능한 상태 관리.** 되돌리기/다시 실행 기록이 서버에 있어 같은 토폴로지를 연 사람들이 함께 쓰고, 되돌리면 링크 상태와 스패닝 트리도 다시 계산됩니다.
- **계정과 격리.** 비밀번호는 Argon2 해시, 로그인은 HttpOnly 쿠키이며, 모든 작업공간 API와 웹소켓 접속에서 소유자를 확인합니다. SNS 로그인(OAuth 2.0 인가 코드 + PKCE) 구조도 준비되어 있습니다.
- **바꾸기 쉬운 저장소.** 계정 DB는 `Database` 트레이트, 토폴로지 저장은 `TopologyStore` 트레이트 뒤에 있어 PostgreSQL 같은 다른 저장소로 바꿀 때 구현체만 넣으면 됩니다.

## 빠른 시작

필요한 것: Rust 1.80 이상, Node.js 20 이상

```bash
# 1) 클라이언트 빌드 (web/dist 생성)
cd web && npm install && npm run build && cd ..

# 2) 서버 실행 → http://127.0.0.1:8080
cargo run --release
```

- 처음 실행하면 SQLite DB와 테스트 계정 `user1` ~ `user10`(비밀번호 `1234`)이 만들어집니다. 로컬 데모용 계정입니다.
- 실습 27개를 user1 작업공간에 설치하려면 서버를 끈 상태에서 실행합니다.
  ```bash
  cargo run -p topolio-server --example install_labs -- data user1
  ```
- 프론트엔드를 고치면서 보려면 서버(`cargo run`)와 `cd web && npm run dev`를 함께 띄우고 http://localhost:5173 으로 접속합니다. Vite가 `/ws`, `/api`를 8080으로 넘겨 줍니다.
- Windows에서는 `restart.ps1`(`-Build`, `-Port`, `-Visible`)과 `stop.ps1`로 서버를 다시 띄우거나 멈출 수 있습니다.

테스트:

```bash
cargo test
```

CLI 파서, 라우터 ping·정적 라우팅, 스패닝 트리, OSPF·RIP 수렴, NAT, ACL, VPN 등을 시나리오 단위로 검증합니다.

## 프로젝트 구조

```
crates/
  sim/            시뮬레이션 엔진
    src/
      topology/     장비·케이블·시뮬레이션 시계·이벤트 큐, 시나리오 테스트
      cli/          IOS 스타일 CLI 파서와 장비별 명령
      router.rs     라우팅 테이블, ARP, 포워딩
      switch.rs     VLAN, MAC 학습, EtherChannel   stp.rs  스패닝 트리
      ospf.rs rip.rs hsrp.rs nat.rs dhcp.rs ntp.rs
      acl.rs portsec.rs firewall.rs asa.rs tunnel.rs crypto.rs
      mgmt.rs remote.rs snmp.rs syslog.rs services.rs
      pc.rs pc/     PC 명령 프롬프트, 서버 앱, Telnet/SSH·SNMP 클라이언트
      lab/          실습 토폴로지 27개
      undo.rs       되돌리기/다시 실행
      view.rs       클라이언트로 보내는 스냅샷
  server/         axum 서버
    src/
      main.rs       라우터(HTTP·WebSocket) 구성
      session.rs    토폴로지 세션: 시계 구동, 브로드캐스트, 자동 저장
      protocol.rs   웹소켓 메시지 정의
      db.rs auth.rs oauth.rs   계정, 로그인 세션, SNS 로그인
      store.rs      토폴로지 저장소
    examples/     install_labs(실습 설치), copy_workspaces
web/              React + TypeScript + Vite
  src/
    api/          프로토콜 타입, 웹소켓 연결(자동 재접속), REST
    store/        Zustand 상태(편집기, 세션, 보기 설정)
    components/   캔버스, 패킷 애니메이션, CLI 콘솔, 이벤트 패널, 서비스 패널, MIB 브라우저
    pages/        메인, 로그인/회원가입, 작업공간 목록, 편집기
tools/            fake_oauth.py (SNS 로그인 흐름을 실제 키 없이 시험하는 가짜 제공자)
docs/             상세 레퍼런스
```

## 더 보기

환경 변수, SNS 로그인 설정, 장비별 지원 명령어와 동작 세부 사항은 [docs/reference.md](docs/reference.md)에 정리되어 있습니다.
